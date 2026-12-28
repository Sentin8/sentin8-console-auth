// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-License-Identifier: Apache-2.0

//! Identity extraction.
//!
//! The front asserts the operator's platform email, and only that. It never
//! invents an identity, never elevates one, and never reads a claim it did
//! not get from Sentin8:Auth (DESIGN §8 invariant 1).

use serde::Deserialize;

/// The subset of the userinfo response the front consumes.
#[derive(Debug, Deserialize)]
pub struct UserInfo {
    /// The operator's email - the identity asserted to the console.
    pub email: Option<String>,
    /// Whether the issuer marked that email as verified.
    #[serde(default)]
    pub email_verified: Option<bool>,
}

/// Extract the identity from a userinfo response.
///
/// the operator's email must be present AND marked verified by the
/// issuer; an unverified claim is a denial, never a fallback.
pub fn assert_email(info: &UserInfo) -> Result<String, &'static str> {
    match info.email.as_deref().map(str::trim) {
        Some(e) if !e.is_empty() => {
            if info.email_verified != Some(true) {
                return Err("the userinfo email claim is not verified");
            }
            Ok(e.to_string())
        }
        _ => Err("the userinfo response carries no email claim"),
    }
}

/// the console admits platform operators only. The access token's
/// `scope` claim must carry the platform-admin scope (`sys:admin`), the same
/// permission `has_scope("sys:admin")` every platform admin surface checks.
pub fn assert_platform_admin(scopes: Option<&str>) -> Result<(), &'static str> {
    let has_admin = scopes
        .unwrap_or("")
        .split_whitespace()
        .any(|s| s == "sys:admin");
    if !has_admin {
        return Err("the signed-in identity is not a platform administrator (missing sys:admin scope)");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn asserts_the_email() {
        let u = UserInfo {
            email: Some("op@example.com".into()),
            email_verified: Some(true),
        };
        assert_eq!(assert_email(&u).unwrap(), "op@example.com");
    }

    #[test]
    fn denies_a_missing_email() {
        let u = UserInfo {
            email: None,
            email_verified: None,
        };
        assert!(assert_email(&u).is_err());
    }

    #[test]
    fn denies_a_blank_email() {
        let u = UserInfo {
            email: Some("   ".into()),
            email_verified: Some(true),
        };
        assert!(assert_email(&u).is_err());
    }

    #[test]
    fn denies_an_unverified_email() {
        for verified in [None, Some(false)] {
            let u = UserInfo {
                email: Some("op@example.com".into()),
                email_verified: verified,
            };
            assert!(assert_email(&u).is_err(), "{verified:?} must be denied");
        }
    }

    #[test]
    fn admits_a_platform_admin_and_denies_others() {
        assert!(assert_platform_admin(Some("openid sys:admin email")).is_ok());
        assert!(assert_platform_admin(Some("openid sys:stat:read")).is_err());
        assert!(assert_platform_admin(Some("sys:administer")).is_err());
        assert!(assert_platform_admin(None).is_err());
    }
}
