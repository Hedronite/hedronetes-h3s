//! High-entropy bootstrap secrets. Only fixed-size digests are compared.
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

pub fn random_secret() -> Result<String, getrandom::Error> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes)?;
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}
pub fn digest(secret: &str) -> [u8; 32] {
    Sha256::digest(secret.as_bytes()).into()
}
pub fn matches(expected: &[u8; 32], supplied: &str) -> bool {
    bool::from(expected.ct_eq(&digest(supplied)))
}
pub fn valid_token(token: &str) -> bool {
    (32..=256).contains(&token.len()) && token.bytes().all(|b| b.is_ascii_graphic())
}
pub fn valid_password(password: &str) -> bool {
    password.len() == 64 && password.bytes().all(|b| b.is_ascii_hexdigit())
}

/// CLI/environment token wrapper. Debug and Display never reveal its value.
#[derive(Clone)]
pub struct Token(String);
impl Token {
    pub fn expose(&self) -> &str {
        &self.0
    }
}
impl std::str::FromStr for Token {
    type Err = std::convert::Infallible;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Ok(Self(s.into()))
    }
}
impl std::fmt::Debug for Token {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("[redacted token]")
    }
}
impl std::fmt::Display for Token {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("[redacted token]")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// # Panics
    /// Panics when generated secrets, digests, validators, or redacted tokens drift.
    #[test]
    fn random_secret_digest_and_matches_behave_as_expected() {
        let secret = random_secret().expect("entropy source works");
        assert!(valid_password(&secret), "generated secret is 64 hex chars");
        assert!(valid_token(&secret), "generated secret is a valid token");
        let expected = digest(&secret);
        assert!(matches(&expected, &secret), "matching secret succeeds");
        assert!(!matches(&expected, "wrong"), "mismatched secret fails");
    }

    /// # Panics
    /// Panics when token/password validators or redaction formatting drift.
    #[test]
    fn validators_and_token_redaction_enforce_boundaries() {
        assert!(!valid_token(&"a".repeat(31)), "too short token rejected");
        assert!(!valid_token(&"a".repeat(257)), "too long token rejected");
        assert!(
            !valid_token(&format!("{} ", "a".repeat(32))),
            "space in token rejected"
        );
        assert!(valid_token(&"a".repeat(32)), "32-byte graphic token valid");
        assert!(
            valid_token(&"a".repeat(256)),
            "256-byte graphic token valid"
        );
        assert!(!valid_password(&"a".repeat(63)), "short password rejected");
        assert!(
            !valid_password(&format!("{}z", "a".repeat(63))),
            "non-hex password rejected"
        );
        let parsed: Token = "super-secret-value".parse().expect("infallible parse");
        assert_eq!(parsed.expose(), "super-secret-value", "expose returns raw");
        assert_eq!(format!("{parsed:?}"), "[redacted token]", "debug redacted");
        assert_eq!(format!("{parsed}"), "[redacted token]", "display redacted");
    }
}
