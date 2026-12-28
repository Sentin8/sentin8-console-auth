<!--
SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
SPDX-License-Identifier: Apache-2.0
-->

# Sentin8:Console:Auth - Detailed Design Document

## 1. Scope & Context

Sentin8:Console:Auth is a dev-plane forward-authentication front. It exists
so the pgAdmin console can be signed into with a platform identity while
the fleet keeps its FAPI 2.0 posture and the console keeps no OIDC client.

**It owns:** the OIDC round trip for the console, the session cookie that
carries the result, and the proxied hop to pgAdmin.

**It does NOT own:** identity (Sentin8:Auth is the only issuer and the only
JWKS authority), authorization decisions (Shield, on the target services),
the console's own user rows (pgAdmin's SQLite), or the database identity
(the console still presents the `m2m-postgres-ops` certificate directly to
PostgreSQL).

### System context

```mermaid
graph TD
    Op["Operator"] --> CA["sentin8-console-auth"]
    CA -->|"OIDC: PAR, token, userinfo"| Auth["Sentin8:Auth"]
    CA -->|"HTTP + REMOTE_USER + secret"| PG["pgAdmin 4"]
    PG -->|"hostssl cert identity"| DB[("PostgreSQL")]
    Proxy["sentin8-proxy"] -->|"SNI -> auth.ops.sys.<domain>"| Auth
```

The ingress is involved only in the browser's leg to Sentin8:Auth. The
front itself has no hostname and is never routed.

### Container view

| Layer | Module | Responsibility |
|---|---|---|
| HTTP | `server` | routes, cookie signing, proxy hop |
| Flow | `flow` | PAR, authorize redirect, callback, token, userinfo |
| Identity | `identity` | claim extraction, allow-list, cookie payload |
| Config | `config` | env-derived settings, secret loading |
| pgAdmin | `console` | upstream URL, header injection, trusted-peer alignment |

## 2. Runtime Architecture

```mermaid
graph LR
    subgraph proc["one process, loopback :5051"]
        R1["GET /login"]
        R2["GET /callback"]
        R3["ANY / -> proxy"]
        R4["GET /logout"]
        CK["HMAC cookie"]
        FAPI["sentin8-fapiclient"]
    end
    R1 --> FAPI
    R2 --> FAPI
    R2 --> CK
    R3 --> CK
    R3 -->|"X-Pgadmin-Webserver-Secret"| UP["pgAdmin :5050"]
```

### Request lifecycle - sign-in

```mermaid
sequenceDiagram
    autonumber
    participant Op as Browser
    participant CA as console-auth
    participant PAR as /oauth/par
    participant AZ as /oauth/authorize
    participant TK as /oauth/token
    participant UI as /oauth/userinfo
    participant PG as pgAdmin

    Op->>CA: GET /login
    CA->>CA: generate PKCE verifier + state
    CA->>PAR: POST (client_id, redirect_uri, scope, challenge, DPoP)
    PAR-->>CA: 201 request_uri
    CA-->>Op: 302 /oauth/authorize?request_uri=...
    Op->>AZ: GET (request_uri, client_id)
    AZ-->>Op: sign-in page, then 302 /callback?code&state
    Op->>CA: GET /callback?code&state
    CA->>CA: verify state, load verifier
    CA->>TK: POST code + verifier (DPoP)
    alt exchange succeeds
        TK-->>CA: access_token + id_token
        CA->>UI: GET userinfo (DPoP)
        UI-->>CA: email claim
        CA-->>Op: 302 / + Set-Cookie (HMAC-signed)
    else exchange fails
        TK-->>CA: 4xx
        CA-->>Op: 502 with the upstream error detail
    end
```

### Request lifecycle - authenticated proxy

```mermaid
sequenceDiagram
    autonumber
    participant Op as Browser
    participant CA as console-auth
    participant PG as pgAdmin

    Op->>CA: GET / (cookie)
    CA->>CA: verify HMAC + expiry
    alt cookie valid
        CA->>PG: forward, inject REMOTE_USER + secret
        PG->>PG: peer in TRUSTED_PROXIES and secret matches
        PG-->>CA: response
        CA-->>Op: response
    else missing or expired
        CA-->>Op: 302 /login
    end
```

## 3. Data Model

No database. The only durable state is:

| Artifact | Location | Lifetime | Contents |
|---|---|---|---|
| Session cookie | browser | 8h | `email`, `issued_at`, HMAC |
| DPoP key | `{state_dir}/console-auth/dpop.pem` | state | PKCS#8 private key |
| Cookie key | `{state_dir}/console-auth/cookie.key` | state | HMAC key |
| pgAdmin shared secret | `{state_dir}/console-auth/pgadmin.secret` | state | shared secret |

All three files are generated on first run, mode 0600, under the gitignored
state home (`~/.sentin8` by default). Nothing is committed.

### Session state

```mermaid
stateDiagram-v2
    [*] --> Anonymous
    Anonymous --> PendingAuth: GET /login
    PendingAuth --> Authenticated: callback exchange OK
    PendingAuth --> Anonymous: state mismatch or exchange failure
    Authenticated --> Anonymous: cookie expiry or /logout
    Authenticated --> Authenticated: any proxied request
```

## 4. API Surface

| Endpoint | Gate | Purpose |
|---|---|---|
| `GET /login` | none | start the flow; sets the PKCE/state cookie |
| `GET /callback` | state cookie | exchange the code, mint the session cookie |
| `GET /logout` | none | clear the cookie |
| `ANY /{*path}` | session cookie | proxy to pgAdmin with the identity header |
| `GET /health` | none | liveness |

There are no domain events: this component participates in no event
family. It is a request-path front, not a service.

### Identity handoff

```mermaid
flowchart LR
    T["access_token + id_token"] --> C["email claim"]
    C --> K["HMAC session cookie"]
    K --> H["REMOTE_USER header"]
    H --> V{"pgAdmin gate"}
    V -->|"peer trusted"| S{"secret match"}
    V -->|"peer untrusted"| X["rejected"]
    S -->|"match"| OK["session established"]
    S -->|"mismatch"| X
```

## 5. Cross-Cutting Concerns

- **Authentication.** The front is a relying party. It obtains tokens from
  Sentin8:Auth with PAR + PKCE + DPoP, validates the authorization
  response `iss`, and reads the identity from the userinfo endpoint. It
  never mints a token. The console admits platform operators only:
  the token must carry the `sys:admin` scope, the userinfo email must be
  present and `email_verified`, and the session cookies are `Secure`.
- **Tenant resolution.** Every URL derives from `SENTIN8_DOMAIN` in the
  tree-root `.env`; the front derives the auth host exactly as the rest of
  the fleet does.
- **Tenant context / RLS.** Not applicable - the front holds no database
  connection at all.
- **Idempotency.** `/login` regenerates state per call; a replayed
  `/callback` fails the state check.
- **Rate limiting.** The front adds none of its own; Sentin8:Auth's
  sign-in protection applies to the browser leg.
- **Audit.** Sentin8:Auth records the authorization and token issuance for
  the registered client, which is the audit trail that matters. The front
  logs its own failures without credentials.
- **TLS.** The front speaks plain HTTP on loopback. The browser leg to
  Sentin8:Auth is TLS through the ingress; the front verifies the platform
  CA from the OS trust store.
- **Graceful drain.** The process holds no long-lived connections beyond
  in-flight requests.

## 6. Failure Modes & Recovery

```mermaid
flowchart TD
    A["POST /oauth/par"] -->|"non-2xx"| F1["surface the error, no session"]
    B["GET /oauth/authorize"] -->|"error redirect"| F2["show the OAuth error"]
    C["POST /oauth/token"] -->|"4xx/5xx"| F3["502 + upstream detail"]
    D["GET /oauth/userinfo"] -->|"no email"| F4["deny - identity is the email claim"]
    E["proxy to pgAdmin"] -->|"5xx"| F5["pass through, keep the session"]
    G["cookie invalid/expired"] -->|"any"| F6["302 /login"]
```

| Failure | Behaviour |
|---|---|
| Sentin8:Auth unreachable | `/login` returns 502 with the upstream reason; no partial session |
| Token exchange rejected | no cookie is minted; the OAuth error is shown |
| pgAdmin restarted (new peer IP) | `WEBSERVER_TRUSTED_PROXIES` must cover the front's address; a stale CIDR is the one config that can silently break the hop |
| Secret rotated | both sides must be re-rendered together; `make infra-pgadmin` owns that |
| Cookie key lost | every session is invalidated; regeneration is the recovery |

## 7. Concurrency & Performance Model

```mermaid
graph LR
    L["listener :5051"] --> T1["task per request"]
    T1 --> H1["hyper client -> pgAdmin"]
    T1 --> H2["fapiclient -> Sentin8:Auth"]
    CACHE["discovery + JWKS cache"] --> H2
```

One process, one task per request, no shared mutable state beyond the
discovery/JWKS cache inside `sentin8-fapiclient`. The console hop is a
localhost round trip; the auth hop happens once per sign-in, not per
request.

## 8. Invariants, Insecure-Defaults Rejected, Unsafe Rationale

1. The front never asserts an identity it did not receive from
   Sentin8:Auth.
2. The front never mints, mutates or caches a token beyond its expiry.
3. The identity header is written only on the upstream hop; an inbound
   header of the same name is stripped first.
4. pgAdmin's peer check and shared-secret check are both configured; the
   front does not offer a mode that disables either.
5. Loopback only: no hostname, no ingress route.
6. No static password exists for the console, in any mode.
7. No `unsafe` code.

## 9. Testing Strategy

```mermaid
graph TD
    U["unit: cookie signing, state, claim extraction"] --> I["integration: stub issuer, full flow"]
    I --> E["e2e: real pgAdmin, real Sentin8:Auth"]
```

| Layer | Owns |
|---|---|
| unit | HMAC verify, expiry, state mismatch, header stripping |
| integration | PAR -> authorize -> callback with a stub issuer |
| e2e | one real sign-in against the dev fleet, asserting the pgAdmin session |

Deliberately not tested here: Sentin8:Auth's own posture enforcement,
which its own suite covers.

## 10. Implementation notes (verified live)

Four non-obvious details were found by running it, each now pinned in code:

1. **The identity header is `Remote-User`, not `REMOTE_USER`.** pgAdmin's
   `WEBSERVER_REMOTE_USER` is looked up through Werkzeug, which normalizes a
   header name to Title-Case-with-hyphens. Sending the literal CGI spelling
   never matches, and the only symptom is a generic "webserver is failed"
   log line.
2. **`WEBSERVER_TRUSTED_PROXIES` must carry the IPv4-mapped form.** Docker
   presents a bridge peer as `::ffff:172.18.0.1`, which Python's `ipaddress`
   classifies as VERSION 6 - a plain `172.16.0.0/12` entry never matches it,
   so every assertion is rejected while the peer looks perfectly ordinary in
   the access log. The generated config lists `::ffff:172.16.0.0/108`.
3. **The issuer needs an explicit trust anchor inside a container.** The FAPI
   client's reqwest uses built-in webpki roots, which do not include the
   platform CA and are not affected by `SSL_CERT_FILE`. `ClientOptions`
   therefore gained `ca_pem`, and the front points it at the mounted
   `acme-ca/root-ca.crt`. Without it discovery fails with an opaque
   connection error while `wget` against the same URL succeeds.
4. **The fleet's TLS posture must be passed to the container.** The ingress
   negotiates the FAPI cipher profile; a client offering the default suites
   is refused mid-handshake, again with no useful error. The compose service
   forwards `SENTIN8_TLS_PQ_MODE`, `SENTIN8_TLS_CIPHER_PROFILE` and
   `SENTIN8_MTLS_CLIENT_AUTH` from the tree env.

Verified: `/login` -> PAR (`request_uri`) -> platform sign-in `200`; an
anonymous request to the front redirects to `/login`; a forged identity
without the shared secret is denied (`302` away from `/browser/`); the
front's exact assertion is accepted (`/browser/` `200`).

The `/login` leg also proved that the PAR mandate needs no exemption: the
front's client is public + `sender_constrain=dpop`, and auth issued a
`request_uri` without complaint.

## 11. Operator promotion (automatic)

pgAdmin's webserver source auto-creates a row as `User` (`role: 2`), which
cannot manage the server: the browser lands on `/browser/` and is bounced
to the login page. Promotion to `Administrator` is a separate write, and
pgAdmin ships the supported surface for it:

```
setup.py add-external-user <email> --auth-source webserver --admin
```

That command is an idempotent UPSERT, not create-only: on an existing row it
still applies `--admin` while printing `User already exists`. The message
reads like a no-op when it is not, which is worth knowing before assuming
promotion failed.

`make infra-pgadmin` runs the promotion AFTER the console starts (the user
row does not exist before the first sign-in, and the command targets the
running container's SQLite volume). The email comes from
`CONSOLE_AUTH_ADMIN_EMAIL` in the tree-root `.env`, defaulting to the
seeded platform admin `a@m.n`. The step is best-effort: a failure prints a
warning and the console still works, just without server-manage rights on
that account. Operators other than the configured one are promoted by
running the same command by hand.

## 12. Open Questions

- Whether `/logout` should also terminate the pgAdmin session.
- Whether a second console (or a second front) should share the cookie key.
- Whether more than one operator should be auto-promoted (today it is one
  configured email; a list would need a small seed change).
