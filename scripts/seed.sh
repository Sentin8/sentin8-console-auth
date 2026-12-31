#!/usr/bin/env bash
# SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
# SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
# SPDX-License-Identifier: Apache-2.0
# ── Console sign-in material + client registration ────────────────────────
#
# Renders everything the forward-auth front and pgAdmin need to talk to each
# other and to Sentin8:Auth, into `{state_dir}/console-auth/`:
#
#   dpop.pem          the front's DPoP private key (ES256)
#   cookie.key        the HMAC key for the session and pending cookies
#   pgadmin.secret    the shared secret pgAdmin compares
#   bootstrap-password  image first-boot credential (auth_source=internal,
#                     not in AUTHENTICATION_SOURCES - cannot sign in)
#   pgadmin.passfile  empty passfile the preloaded server names so pgAdmin
#                     does not prompt for a password the cert identity lacks
#   client.json       the registration, tagged with the domain it was minted
#   config_system.py  pgAdmin webserver-auth config (AUTHENTICATION_SOURCES,
#                     trusted proxies, shared secret, header name)
#
# and registers the front as an OAuth client (Dynamic Client Registration)
# with PKCE, `token_endpoint_auth_method=none` and `sender_constrain=dpop` -
# a public DPoP client, which is `fapi_2`-legal with no exemption.
#
# Idempotent and self-validating in the same way as the pgAdmin script: a
# stored registration is reused only when it was minted for the CURRENT
# domain and redirect URI AND its recorded issuer still answers discovery.
#
# Usage (called by `make infra-console-auth`):
#   ./sentin8-console-auth/scripts/seed.sh
#
# Environment:
#   SENTIN8_DOMAIN   platform root domain (from the tree-root .env)
#   CONSOLE_AUTH_PORT  the front's loopback port (default 5051)
#   FORCE=1          re-register even when a stored client already exists

set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$HERE/../.." && pwd)"
TREE_ROOT="$(cd "$REPO_ROOT/.." && pwd)"

env_from_file() {
  local key="$1" file="$TREE_ROOT/.env" value
  [[ -f "$file" ]] || return 0
  value="$(grep -h "^${key}=" "$file" 2>/dev/null | tail -1 | cut -d= -f2- | tr -d '\r')" || return 0
  value="${value%\"}"; value="${value#\"}"
  value="${value%\'}"; value="${value#\'}"
  [[ -n "$value" ]] && printf '%s' "$value"
  return 0
}

DOMAIN="${SENTIN8_DOMAIN:-$(env_from_file SENTIN8_DOMAIN)}"
if [[ -z "$DOMAIN" ]]; then
  echo "ERROR: SENTIN8_DOMAIN is unset (no env value, no tree-root .env)." >&2
  exit 1
fi

PORT="${CONSOLE_AUTH_PORT:-$(env_from_file CONSOLE_AUTH_PORT)}"
PORT="${PORT:-5051}"
REDIRECT_URI="http://127.0.0.1:${PORT}/callback"
AUTH_BASE="https://auth.ops.sys.${DOMAIN}"

say() { printf '[console-auth] %s\n' "$*"; }

STATE_HOME="${SENTIN8_STATE_DIR:-$HOME/.sentin8}"
OUT_DIR="$STATE_HOME/console-auth"
mkdir -p "$OUT_DIR"
umask 077

# ── Local material (generated once, reused thereafter) ───────────────────
COOKIE_KEY="$OUT_DIR/cookie.key"
if [[ ! -f "$COOKIE_KEY" ]]; then
  head -c 32 /dev/urandom > "$COOKIE_KEY"
  say "generated the session cookie key"
fi

SECRET_FILE="$OUT_DIR/pgadmin.secret"
if [[ ! -f "$SECRET_FILE" ]]; then
  head -c 32 /dev/urandom | base64 | tr -d '\n' > "$SECRET_FILE"
  say "generated the pgAdmin shared secret"
fi

# pgAdmin's /entrypoint.sh exits 1 on first boot unless it receives a
# bootstrap credential (`PGADMIN_DEFAULT_EMAIL` + either
# `PGADMIN_DEFAULT_PASSWORD` or `PGADMIN_DEFAULT_PASSWORD_FILE`). The row it
# seeds has `auth_source = internal`, which is not in this tree's
# `AUTHENTICATION_SOURCES` (`["webserver"]`), so the secret cannot sign
# anyone in - it exists only to let the image boot (DESIGN §10).
BOOTSTRAP_FILE="$OUT_DIR/bootstrap-password"
if [[ ! -s "$BOOTSTRAP_FILE" ]]; then
  head -c 32 /dev/urandom | base64 | tr -d '\n' > "$BOOTSTRAP_FILE"
  say "generated the pgAdmin bootstrap password (non-signing)"
fi
chmod 600 "$BOOTSTRAP_FILE"

# pgAdmin refuses to attempt a connection unless a password source
# (`save_password`, `passfile`, `passexec` or `service`) is set. The console
# identity is a client certificate and has no password, so the preloaded
# server points `passfile` at this empty file: libpq accepts an empty
# passfile when the server asks for no password (DESIGN §10).
PASSFILE="$OUT_DIR/pgadmin.passfile"
if [[ ! -f "$PASSFILE" ]]; then
  : > "$PASSFILE"
  say "generated the empty pgAdmin passfile (passwordless certificate identity)"
fi
chmod 600 "$PASSFILE"

DPOP_KEY="$OUT_DIR/dpop.pem"
# `-s` not `-f`: a previous failed run can leave a ZERO-BYTE file behind, and
# `-f` would then skip regeneration forever while every sign-in failed.
if [[ ! -s "$DPOP_KEY" ]]; then
  # The front generates its own key on first run; generate it here so the
  # registration and the key always exist together.
  # The crate is its own workspace root (REPO_ROOT/sentin8-console-auth).
  ( cd "$HERE/.." && SQLX_OFFLINE=true cargo run --quiet --bin console-auth-keygen \
      > "$DPOP_KEY" ) || {
    echo "ERROR: could not generate the DPoP key." >&2
    exit 1
  }
  say "generated the DPoP key (ES256)"
fi

chmod 600 "$COOKIE_KEY" "$SECRET_FILE" "$DPOP_KEY"

# ── Reuse an existing registration unless it is provably stale ───────────
reuse="0"
STATE="$OUT_DIR/client.json"
if [[ "${FORCE:-0}" != "1" ]] && [[ -f "$STATE" ]]; then
  if recorded_base="$(python3 - "$STATE" "$DOMAIN" "$REDIRECT_URI" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
if d.get("domain") == sys.argv[2] and d.get("redirect_uri") == sys.argv[3] and d.get("client_id"):
    print(d.get("auth_base") or "")
else:
    sys.exit(1)
PY
)"; then
    probe="$(curl -sS -o /dev/null -w '%{http_code}' --max-time 10 \
      "${recorded_base}/.well-known/openid-configuration" 2>/dev/null || true)"
    if [[ "$probe" == "200" ]]; then
      say "reusing the stored registration (issuer verified live; FORCE=1 to re-register)"
      reuse="1"
    else
      say "stored issuer answered '${probe:-no response}' - re-registering"
      rm -f "$STATE"
    fi
  else
    say "stored registration is for a different domain/redirect - re-registering"
    rm -f "$STATE"
  fi
fi

if [[ "$reuse" != "1" ]]; then
  say "registering the console client with ${AUTH_BASE}/oauth/register"

  payload="$(python3 - "$REDIRECT_URI" <<'PY'
import json, sys
print(json.dumps({
    "client_name": "Sentin8 console forward-auth",
    "redirect_uris": [sys.argv[1]],
    "grant_types": ["authorization_code", "refresh_token"],
    "response_types": ["code"],
    # Public + DPoP: fapi_2 admits `none` with a sender-constrained token,
    # and the front holds its own DPoP key. No secret to leak or rotate.
    "token_endpoint_auth_method": "none",
    "sender_constrain": "dpop",
    "scope": "openid email profile",
}))
PY
)"

  resp="$(curl -fsS --max-time 20 \
    -H 'content-type: application/json' \
    -X POST "${AUTH_BASE}/oauth/register" \
    --data-binary "$payload" 2>&1)" || {
      echo "ERROR: dynamic client registration failed." >&2
      echo "  endpoint: ${AUTH_BASE}/oauth/register" >&2
      echo "  response: ${resp:-<empty>}" >&2
      echo "  Is the fleet up and the CA trusted (make ca-trust)?" >&2
      exit 1
    }

  python3 - "$STATE" "$DOMAIN" "$REDIRECT_URI" "$AUTH_BASE" "$resp" <<'PY'
import json, sys
out, domain, redirect_uri, auth_base, raw = sys.argv[1:6]
state = json.loads(raw)
state.update({"domain": domain, "redirect_uri": redirect_uri, "auth_base": auth_base})
with open(out, "w") as f:
    json.dump(state, f, indent=2)
PY
  chmod 600 "$STATE"
fi

client_id="$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["client_id"])' "$STATE")"

# ── pgAdmin-side config fragment ────────────────────────────────────────
#
# pgAdmin's webserver source reads the identity from a REQUEST HEADER, which
# is inert unless WEBSERVER_REMOTE_USER_FROM_HEADER is True; it then requires
# the peer to be in WEBSERVER_TRUSTED_PROXIES and the secret to match.
cat > "$OUT_DIR/config_system.py" <<PYEOF
# GENERATED by sentin8-console-auth/scripts/seed.sh - do not edit by hand.
#
# Loaded LAST by pgAdmin (config_distro -> config_local -> config_system),
# so this wins over the image default 'internal'.
AUTHENTICATION_SOURCES = ["webserver"]
WEBSERVER_REMOTE_USER = "Remote-User"
# MANDATORY: without this the header path is inert and every login fails.
WEBSERVER_REMOTE_USER_FROM_HEADER = True
# The shared secret travels in this header; pgAdmin compares it with
# hmac.compare_digest and rejects a mismatch.
WEBSERVER_SHARED_SECRET = "$(cat "$SECRET_FILE")"
WEBSERVER_SHARED_SECRET_HEADER = "X-Pgadmin-Webserver-Secret"
# Only the front may assert an identity. Both loopback v4 and v6: the front
# and pgAdmin may be reached over either depending on the docker network.
# Docker presents a bridge peer as an IPv4-MAPPED IPv6 address
# (`::ffff:172.18.0.1`), which python's ipaddress treats as VERSION 6 - so a
# plain "172.16.0.0/12" entry never matches it and every assertion is
# rejected. Both forms are listed.
WEBSERVER_TRUSTED_PROXIES = [
    "127.0.0.1/32",
    "::1/128",
    "172.16.0.0/12",
    "::ffff:172.16.0.0/108",
]
# The row is created on first sign-in; operator promotion is a separate,
# deliberate step (setup.py add-external-user --auth-source webserver --admin).
WEBSERVER_AUTO_CREATE_USER = True
PYEOF
chmod 600 "$OUT_DIR/config_system.py"

ENV_FILE="$TREE_ROOT/.env"
if [[ -f "$ENV_FILE" ]]; then
  if grep -q '^CONSOLE_AUTH_CLIENT_ID=' "$ENV_FILE"; then
    sed -i "s|^CONSOLE_AUTH_CLIENT_ID=.*|CONSOLE_AUTH_CLIENT_ID=${client_id}|" "$ENV_FILE"
  else
    {
      printf '\n# Console forward-auth client (written by sentin8-console-auth/scripts/seed.sh)\n'
      printf 'CONSOLE_AUTH_CLIENT_ID=%s\n' "$client_id"
    } >> "$ENV_FILE"
  fi
  say "published CONSOLE_AUTH_CLIENT_ID to the tree-root .env"
fi

say "SSO configured for ${AUTH_BASE}"
say "  client_id : ${client_id:0:12}..."
say "  material  : ${OUT_DIR}"
say "next: make infra-console-auth"
