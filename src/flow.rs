// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-License-Identifier: Apache-2.0

//! The OIDC round trip.
//!
//! All protocol work lives in [`sentin8::auth::fapi::Client`], the platform's
//! own relying-party library: it pushes the authorization request (PAR),
//! applies PKCE and DPoP, and validates the authorization response. This
//! module only sequences those calls and keeps the per-flow state (the PKCE
//! verifier and the state nonce) between `/login` and `/callback`
//! (DESIGN §2).

use crate::config::Config;
use anyhow::{anyhow, Context, Result};

/// The state carried between `/login` and `/callback`.
#[derive(Debug, Clone)]
pub struct PendingFlow {
    /// The PKCE verifier for this attempt.
    pub pkce_verifier: String,
    /// The state nonce the callback must echo.
    pub state: String,
}

/// Build the client once per process - the discovery and JWKS caches live
/// inside it, so a per-request client would refetch on every sign-in.
pub fn build_client(cfg: &Config) -> Result<sentin8::auth::fapi::Client> {
    let dpop_key = std::fs::read_to_string(&cfg.dpop_key_path)
        .context("missing DPoP key - regenerate the console material")?;
    let opts = sentin8::auth::fapi::Client::builder()
        .issuer_url(cfg.issuer_url.clone())
        .client_id(cfg.client_id.clone())
        .redirect_uri(cfg.redirect_uri.clone())
        .scopes(cfg.scopes.clone())
        // ES256 P-256: what `generate_dpop_key_pem` produces, and what
        // Sentin8:Auth's verifier accepts (it handles (EC,ES256) and
        // (RSA,RS256) even though discovery advertises only RS256).
        .dpop_key(dpop_key, "ES256");
    let mut b = opts;
    if let Some(ca) = &cfg.ca_pem {
        b = b.ca_pem(ca.clone());
    }
    let opts = b
        .build()
        .map_err(|e| anyhow!("fapi client options: {e}"))?;
    sentin8::auth::fapi::Client::new(opts).map_err(|e| anyhow!("fapi client: {e}"))
}

/// Start a sign-in attempt and return the authorize URL to redirect to.
///
/// The returned [`PendingFlow`] must be carried to `/callback`; it is
/// stored in a short-lived signed cookie by the caller.
pub async fn begin(client: &sentin8::auth::fapi::Client, cfg: &Config) -> Result<(String, PendingFlow)> {
    let pkce_verifier = sentin8::auth::fapi::Client::generate_pkce_verifier();
    let state = random_state();
    // request the platform-admin scope so Auth issues a token that
    // carries it for a platform administrator.
    let scopes = if cfg.scopes.split_whitespace().any(|s| s == "sys:admin") {
        cfg.scopes.clone()
    } else {
        format!("{} sys:admin", cfg.scopes.trim())
    };
    let url = client
        .authorize_url(&pkce_verifier, &scopes, &state)
        .await
        .map_err(|e| anyhow!("authorize_url: {e:?}"))?;
    Ok((
        url,
        PendingFlow {
            pkce_verifier,
            state,
        },
    ))
}

/// Complete a sign-in attempt: exchange the code, then read the identity.
///
/// The identity is the `email` claim from the userinfo endpoint - the front
/// never reads a claim straight out of an unverified token.
pub async fn complete(
    client: &sentin8::auth::fapi::Client,
    cfg: &Config,
    flow: &PendingFlow,
    code: &str,
    returned_state: &str,
) -> Result<String> {
    // The state echo is the CSRF check: a callback that does not carry the
    // nonce this process issued is not the flow we started.
    if flow.state != returned_state {
        return Err(anyhow!("state mismatch - the callback is not from this flow"));
    }

    let tokens = client
        .exchange_code(code, &flow.pkce_verifier, Some(&cfg.issuer_url))
        .await
        .map_err(|e| anyhow!("token exchange: {e}"))?;

    // the console admits platform operators only - the issued token
    // must carry the platform-admin scope.
    crate::identity::assert_platform_admin(tokens.scope.as_deref())
        .map_err(|e| anyhow!("{e}"))?;

    let info: sentin8::auth::fapi::UserInfoResponse = client
        .user_info(&tokens.access_token)
        .await
        .map_err(|e| anyhow!("userinfo: {e}"))?;

    // Reuse the SDK's userinfo model rather than re-parsing a re-serialized
    // copy: the claim set is the issuer's contract, not a local shape.
    let parsed = crate::identity::UserInfo {
        email: info.email,
        email_verified: info.email_verified,
    };
    crate::identity::assert_email(&parsed).map_err(|e| anyhow!("{e}"))
}

/// A 256-bit URL-safe random state nonce.
fn random_state() -> String {
    use base64::Engine;
    let bytes: [u8; 32] = rand::random();
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn state_is_unique_per_flow() {
        let a = random_state();
        let b = random_state();
        assert_ne!(a, b);
        assert!(a.len() >= 40, "want >=256 bits of entropy, got {}", a.len());
    }

    #[tokio::test]
    async fn a_state_mismatch_denies_the_callback() {
        // No client is needed: the state check must fire before any network
        // call, so a forged callback can never reach the token endpoint.
        let flow = PendingFlow {
            pkce_verifier: "v".into(),
            state: "expected".into(),
        };
        let cfg = fake_cfg();
        let client = build_client(&cfg).unwrap();
        let err = complete(&client, &cfg, &flow, "code", "forged")
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("state mismatch"), "got: {err}");
    }

    fn fake_cfg() -> Config {
        // reqwest panics with "No provider set" without a rustls provider;
        // the process installs one at startup, and the test installs the
        // same one. `install_platform_provider` is idempotent.
        sentin8::tls::crypto::install_platform_provider();
        let dir = std::env::temp_dir().join("console-auth-test");
        std::fs::create_dir_all(&dir).unwrap();
        let dpop = dir.join("dpop.pem");
        if !dpop.exists() {
            std::fs::write(&dpop, sentin8::auth::fapi::generate_dpop_key_pem().unwrap())
                .unwrap();
        }
        Config {
            listen_addr: "127.0.0.1:0".into(),
            issuer_url: "https://issuer.invalid".into(),
            client_id: "test".into(),
            redirect_uri: "http://127.0.0.1:0/callback".into(),
            scopes: "openid".into(),
            dpop_key_path: dpop,
            upstream_url: "http://127.0.0.1:0".into(),
            identity_header: "REMOTE_USER".into(),
            shared_secret: "s".into(),
            shared_secret_header: "X-Pgadmin-Webserver-Secret".into(),
            cookie_key: vec![1, 2, 3],
            session_ttl_secs: 60,
            ca_pem: None,
        }
    }
}
