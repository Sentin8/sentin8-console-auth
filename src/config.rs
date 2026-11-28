// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-License-Identifier: Apache-2.0

//! Runtime configuration.
//!
//! Every value derives from the operator's environment or the generated
//! runtime material under `.run/console-auth/`. There is no domain literal
//! anywhere: the auth host is built from `SENTIN8_DOMAIN` exactly as the
//! rest of the fleet builds it (DESIGN §5).

use anyhow::{Context, Result};
use std::path::PathBuf;

/// Default loopback port the front listens on.
const DEFAULT_LISTEN_PORT: u16 = 5051;
/// Default pgAdmin upstream (loopback, the console's own published port).
const DEFAULT_UPSTREAM_PORT: u16 = 5050;

/// Everything the front needs to run.
///
/// Deliberately NOT `Debug`: it holds the pgAdmin shared secret and the
/// cookie key, and a derived impl would print both into any log line that
/// formats the config.
pub struct Config {
    /// The bind address, always loopback.
    pub listen_addr: String,
    /// The auth issuer URL, derived from `SENTIN8_DOMAIN`.
    pub issuer_url: String,
    /// The registered OAuth client id.
    pub client_id: String,
    /// The redirect URI registered for that client (this front's callback).
    pub redirect_uri: String,
    /// Scopes requested at authorize.
    pub scopes: String,
    /// PEM path for the DPoP key.
    pub dpop_key_path: PathBuf,
    /// The pgAdmin upstream base URL.
    pub upstream_url: String,
    /// The header pgAdmin reads the identity from.
    pub identity_header: String,
    /// The shared secret pgAdmin compares (must match its configured value).
    pub shared_secret: String,
    /// The header the shared secret travels in.
    pub shared_secret_header: String,
    /// HMAC key for the session cookie.
    pub cookie_key: Vec<u8>,
    /// Session lifetime in seconds.
    pub session_ttl_secs: i64,
    /// Optional PEM trust anchor for the issuer (a container has no host
    /// trust store, so the platform CA must be supplied explicitly).
    pub ca_pem: Option<PathBuf>,
}

/// Read a variable, falling back to the tree-root `.env` through dotenvy.
fn var(key: &str) -> Option<String> {
    std::env::var(key).ok().filter(|v| !v.trim().is_empty())
}

impl Config {
    /// Build the configuration from the environment.
    ///
    /// # Errors
    ///
    /// Fails when `SENTIN8_DOMAIN` is absent - a front that guesses its
    /// issuer would point at a fleet that does not exist.
    pub fn from_env() -> Result<Self> {
        let domain = var("SENTIN8_DOMAIN").context(
            "SENTIN8_DOMAIN is unset - the front derives its issuer from it",
        )?;
        // `CONSOLE_AUTH_MATERIAL` names the directory holding the generated
        // key/secret/cookie files. In the container it is the bind mount
        // itself; on the host it is the `.run/console-auth` directory. Kept
        // explicit so the container never has to guess a nested layout.
        let material = var("CONSOLE_AUTH_MATERIAL")
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                let run_dir =
                    var("SENTIN8_RUN_DIR").unwrap_or_else(|| ".run".to_string());
                PathBuf::from(run_dir).join("console-auth")
            });

        let listen_port = var("CONSOLE_AUTH_PORT")
            .and_then(|p| p.parse().ok())
            .unwrap_or(DEFAULT_LISTEN_PORT);
        // The BIND address is separate from the published one: inside a
        // container, binding 127.0.0.1 would accept only the container's own
        // loopback and the host could never reach it (the same mistake the
        // pgAdmin auth host made). The compose `ports:` entry still pins the
        // published side to host loopback, so the console is never exposed.
        let listen_host = var("CONSOLE_AUTH_BIND").unwrap_or_else(|| "0.0.0.0".to_string());
        let upstream_port = var("PGADMIN_PORT")
            .and_then(|p| p.parse().ok())
            .unwrap_or(DEFAULT_UPSTREAM_PORT);

        let client_id = var("CONSOLE_AUTH_CLIENT_ID")
            .context("CONSOLE_AUTH_CLIENT_ID is unset - run the seed first")?;
        let shared_secret = std::fs::read_to_string(material.join("pgadmin.secret"))
            .context("missing pgadmin.secret - regenerate the console material")?
            .trim()
            .to_string();
        let cookie_key = std::fs::read(material.join("cookie.key"))
            .context("missing cookie.key - regenerate the console material")?;

        Ok(Self {
            listen_addr: format!("{listen_host}:{listen_port}"),
            issuer_url: format!("https://auth.ops.sys.{domain}"),
            client_id,
            redirect_uri: format!("http://127.0.0.1:{listen_port}/callback"),
            scopes: "openid email profile".to_string(),
            dpop_key_path: material.join("dpop.pem"),
            upstream_url: format!("http://127.0.0.1:{upstream_port}"),
            // pgAdmin reads the identity header through Werkzeug, which
            // normalizes a header name to Title-Case with hyphens. Sending
            // the literal `REMOTE_USER` therefore never matches the lookup -
            // the accepted wire form is `Remote-User`.
            identity_header: "Remote-User".to_string(),
            shared_secret,
            shared_secret_header: "X-Pgadmin-Webserver-Secret".to_string(),
            cookie_key,
            session_ttl_secs: 8 * 60 * 60,
            ca_pem: var("CONSOLE_AUTH_CA_PEM").map(PathBuf::from),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_domain_is_an_error_not_a_default() {
        // A front that silently picked a domain would point at a fleet that
        // may not exist - the same class of bug as a hardcoded console URL.
        std::env::remove_var("SENTIN8_DOMAIN");
        // `Config` has no `Debug` by design (it holds secrets), so the
        // error is inspected without unwrapping a Debug value.
        let err = match Config::from_env() {
            Ok(_) => panic!("a missing domain must fail, not default"),
            Err(e) => e.to_string(),
        };
        assert!(err.contains("SENTIN8_DOMAIN"), "got: {err}");
    }
}
