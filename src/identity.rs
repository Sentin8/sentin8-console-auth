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
/// An operator without an email cannot be asserted: the console's identity
/// is its user name, so a missing claim is a denial, never a fallback to
/// `sub` or a synthetic value.
pub fn assert_email(info: &UserInfo) -> Result<String, &'static str> {
    match info.email.as_deref().map(str::trim) {
        Some(e) if !e.is_empty() => Ok(e.to_string()),
        _ => Err("the userinfo response carries no email claim"),
    }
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
            email_verified: None,
        };
        assert!(assert_email(&u).is_err());
    }
}
