// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-License-Identifier: Apache-2.0

//! Session cookie: a stateless, HMAC-signed identity assertion.
//!
//! The front owns no database, so the session has to be verifiable from the
//! request alone. The cookie carries the operator's email and an expiry,
//! signed with a per-tree key and compared in constant time (DESIGN §3).

use base64::Engine;
use hmac::{Hmac, Mac};
use sha2::Sha256;

type HmacSha256 = Hmac<Sha256>;

/// The authenticated identity carried between requests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Session {
    /// The operator's platform email (the OIDC `email` claim).
    pub email: String,
    /// Unix seconds after which the session is invalid.
    pub expires_at: i64,
    /// The pgAdmin session id (`pga4_session`) opened by the webserver
    /// handshake. Sealed here so the browser never holds it (DESIGN §3).
    pub pgadmin_session: Option<String>,
}

/// Encode and sign a session into a cookie value.
pub fn encode(key: &[u8], session: &Session) -> String {
    let payload = format!(
        "{}|{}|{}",
        session.email,
        session.expires_at,
        session.pgadmin_session.as_deref().unwrap_or_default()
    );
    let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(payload.as_bytes());
    let sig = sign(key, &b64);
    format!("{b64}.{sig}")
}

/// Verify a cookie value and return the session it carries.
///
/// Returns `None` for a malformed value, a bad signature, or an expired
/// session - every case the caller treats identically as "not signed in".
pub fn decode(key: &[u8], value: &str, now: i64) -> Option<Session> {
    let (b64, sig) = value.split_once('.')?;
    // Constant-time comparison: a timing oracle on the signature would let a
    // client forge an identity one byte at a time.
    let expected = sign(key, b64);
    if !constant_time_eq(expected.as_bytes(), sig.as_bytes()) {
        return None;
    }
    let raw = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(b64)
        .ok()?;
    let text = String::from_utf8(raw).ok()?;
    let (rest, pgadmin_session) = text.rsplit_once('|')?;
    let (email, exp) = rest.rsplit_once('|')?;
    let expires_at: i64 = exp.parse().ok()?;
    if now >= expires_at {
        return None;
    }
    Some(Session {
        email: email.to_string(),
        expires_at,
        pgadmin_session: if pgadmin_session.is_empty() {
            None
        } else {
            Some(pgadmin_session.to_string())
        },
    })
}

/// Encode and sign the per-flow pending state (the PKCE verifier and the
/// state nonce) into a short-lived cookie value.
///
/// It is signed with the same key as the session: an unsigned verifier
/// would let a client choose its own PKCE challenge, which defeats PKCE.
pub fn encode_pending(key: &[u8], pkce_verifier: &str, state: &str) -> String {
    let payload = format!("{pkce_verifier}|{state}");
    let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(payload.as_bytes());
    let sig = sign(key, &b64);
    format!("{b64}.{sig}")
}

/// Verify a pending cookie and return `(pkce_verifier, state)`.
pub fn decode_pending(key: &[u8], value: &str) -> Option<(String, String)> {
    let (b64, sig) = value.split_once('.')?;
    if !constant_time_eq(sign(key, b64).as_bytes(), sig.as_bytes()) {
        return None;
    }
    let raw = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(b64)
        .ok()?;
    let text = String::from_utf8(raw).ok()?;
    let (verifier, state) = text.split_once('|')?;
    Some((verifier.to_string(), state.to_string()))
}

fn sign(key: &[u8], payload: &str) -> String {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(payload.as_bytes());
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes())
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &[u8] = b"test-key";

    fn s(exp: i64) -> Session {
        Session {
            email: "op@example.com".into(),
            expires_at: exp,
            pgadmin_session: Some("pga4-id".into()),
        }
    }

    #[test]
    fn round_trips() {
        let c = encode(KEY, &s(2000));
        assert_eq!(decode(KEY, &c, 1000), Some(s(2000)));
    }

    #[test]
    fn rejects_a_tampered_identity() {
        let c = encode(KEY, &s(2000));
        let (b64, sig) = c.split_once('.').unwrap();
        let forged = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(b"admin@example.com|2000|pga4-id");
        assert!(decode(KEY, &format!("{forged}.{sig}"), 1000).is_none());
        let _ = b64;
    }

    #[test]
    fn rejects_a_foreign_key() {
        let c = encode(KEY, &s(2000));
        assert!(decode(b"other-key", &c, 1000).is_none());
    }

    #[test]
    fn rejects_an_expired_session() {
        let c = encode(KEY, &s(2000));
        assert!(decode(KEY, &c, 2000).is_none());
        assert!(decode(KEY, &c, 2001).is_none());
    }

    #[test]
    fn rejects_garbage() {
        assert!(decode(KEY, "not-a-cookie", 0).is_none());
        assert!(decode(KEY, "", 0).is_none());
    }

    #[test]
    fn a_missing_pgadmin_session_round_trips_as_none() {
        let mut sess = s(2000);
        sess.pgadmin_session = None;
        assert_eq!(decode(KEY, &encode(KEY, &sess), 1000), Some(sess));
    }
}
