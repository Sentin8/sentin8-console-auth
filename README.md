<!--
SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
SPDX-License-Identifier: Apache-2.0
-->

# Sentin8:Console:Auth - forward-auth front for the pgAdmin console

**Website: [sentin8.dev](https://sentin8.dev/)** - the platform overview, the security model, and every service reference.

## 1. Summary

A small local front that performs a full OpenID Connect authorization-code
round trip against Sentin8:Auth, opens the pgAdmin session through the
webserver authentication source pgAdmin ships for exactly this shape, and
proxies the console behind a signed session cookie. pgAdmin therefore
holds no OIDC client at all: it trusts a header and session from a peer it
validates, and the whole FAPI 2.0 handshake lives in a component built for
it.

## 2. Motivation

The dev PostgreSQL console is a convenience plane, and the platform gives
its operators no static passwords. pgAdmin can consume OIDC directly, but
its bundled authlib has no pushed-authorization-request client, while the
fleet's default posture (`fapi_2`) mandates one. Two ways out exist:
weaken the fleet's posture for one client, or move the protocol work into a
component that can do it properly. This is the second.

The front is not a new identity authority. It is a relying party: it
obtains tokens from Sentin8:Auth exactly as any other client does, using
the platform's own FAPI client library, and it asserts nothing it did not
receive.

## 3. Architecture & High-Level Design

```mermaid
graph TD
    subgraph browser["Operator browser"]
        B["http://127.0.0.1:5051"]
    end

    subgraph front["sentin8-console-auth (loopback)"]
        F1["/login - start the flow"]
        F2["/callback - exchange the code"]
        F3["/ - authenticated proxy"]
        S["signed session cookie"]
    end

    subgraph auth["Sentin8:Auth"]
        A1["PAR - /oauth/par"]
        A2["authorize"]
        A3["token"]
        A4["userinfo"]
    end

    subgraph console["pgAdmin (loopback, internal)"]
        P["/ (webserver auth source)"]
    end

    B -->|"1 GET /login"| F1
    F1 -->|"2 PAR + PKCE + DPoP"| A1
    A1 -->|"request_uri"| F1
    F1 -->|"3 302 authorize"| B
    B -->|"4 authorize?request_uri"| A2
    A2 -->|"5 sign-in + 302 callback"| B
    B -->|"6 GET /callback?code"| F2
    F2 -->|"7 token exchange"| A3
    F2 -->|"8 userinfo"| A4
    F2 -->|"9 set cookie"| S
    B -->|"10 GET / (cookie)"| F3
    F3 -->|"11 POST /authenticate/login, then Remote-User + secret + pga4_session"| P
```

The webserver source authenticates only through `POST /authenticate/login`
(assertion headers on an ordinary request leave it anonymous). The front
runs that handshake once at callback, keeps the returned `pga4_session`
sealed inside its own HMAC cookie, and forwards it on every proxied
request - the browser never sees the pgAdmin session id.

The browser only ever talks to the front. pgAdmin is reachable only from
the front, so the header it trusts cannot be forged by a client.

## 4. Key Traits and Data Structures

- `Session` - a signed cookie carrying the operator's identity and expiry.
  HMAC-signed with a per-tree secret, so the front verifies it without a
  store and without a per-request call to Sentin8:Auth.
- `FrontendConfig` - the issuer URL, client id, DPoP key, the pgAdmin
  upstream, the identity header name, the shared secret, and the cookie
  key. Every value derived from the tree-root `.env`; no domain literal.
- `sentin8-fapiclient::Client` - the upstream OIDC engine. It performs PAR,
  PKCE and DPoP, and validates the authorization response's `iss`.

## 5. Rationale, Trade-offs, and Alternatives

- **A proxy rather than a redirecting shim.** pgAdmin's webserver source
  reads an identity on *every* request, and its trusted-peer gate is a
  socket address. If the browser could reach pgAdmin directly, a client
  could present a forged header from an untrusted peer - pgAdmin would
  reject it, but the console would still be exposed. Proxying keeps
  pgAdmin on loopback and makes the front the only peer.
- **A signed cookie rather than a server-side store.** The front owns no
  database and no cache. A cookie the front can verify statelessly keeps
  it to one small binary with no lifecycle of its own.
- **The platform's FAPI client rather than a third-party front.**
  `oauth2-proxy` does PKCE only: no PAR, no DPoP, no `private_key_jwt`. It
  would fail at the same gate pgAdmin fails at. Keycloak Gatekeeper /
  Louketo is archived; Kong and Envoy ship no FAPI relying party.
- **Rejected: relaxing the posture for the console client.** Tried and
  withdrawn. A console is not a reason to lower the fleet's default, and
  the platform already owns a client that satisfies it.
- **Rejected: pgAdmin's built-in login.** `PGADMIN_DEFAULT_EMAIL` /
  `PGADMIN_DEFAULT_PASSWORD` would work, but it reintroduces the static
  console password this design removed by intent. A generated
  `bootstrap-password` file satisfies only pgAdmin's first-boot check; its
  `internal` auth source is not in `AUTHENTICATION_SOURCES` and cannot
  sign anyone in.

## 6. Internal Implementation & Invariants

- The identity asserted to pgAdmin is the `email` claim of a token the
  front obtained from Sentin8:Auth. The front never invents an identity,
  never elevates one, and never caches a token past its expiry.
- The pgAdmin session id (`pga4_session`) lives only inside the front's
  signed cookie; the browser never receives it, and an upstream `Set-Cookie`
  for it is stripped.
- On an expired pgAdmin session (`401` or redirect to `/login`) the front
  re-runs the handshake once and replays the request.
- The shared secret travels in `X-Pgadmin-Webserver-Secret`; pgAdmin
  compares it with `hmac.compare_digest`, and also checks the peer address
  against `WEBSERVER_TRUSTED_PROXIES`. Both checks stay enabled.
- An unauthenticated request never reaches pgAdmin: the front answers the
  login redirect first.
- The front is loopback-only. It is not routed through the ingress and has
  no hostname.

## 7. Unresolved Questions / Future Designs

- Whether operators should also be granted pgAdmin *server* access beyond
  what `servers.json` pre-registers (the entry is a per-operator row, so
  only the preloaded operator sees it).
- Whether `/logout` should also terminate the pgAdmin session.
