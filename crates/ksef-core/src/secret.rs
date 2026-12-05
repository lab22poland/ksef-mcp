//! A string that holds a secret (KSeF token, access or refresh JWT). See design §2.3.
//!
//! The value is zeroised on drop, never printed, never serialised, and can only be read inside
//! [`SecretString::expose`].

use std::fmt;

use zeroize::Zeroizing;

/// A secret string. `Debug` prints a fixed placeholder; there is no `Display` or `Serialize`.
#[derive(Clone, PartialEq, Eq)]
pub struct SecretString(Zeroizing<String>);

impl SecretString {
    /// Wraps a secret value.
    #[must_use]
    pub fn new(value: String) -> Self {
        Self(Zeroizing::new(value))
    }

    /// Runs `f` with the secret value. Keep the closure short and never log or return the value.
    pub fn expose<R>(&self, f: impl FnOnce(&str) -> R) -> R {
        f(self.0.as_str())
    }

    /// Length of the secret in bytes (safe to report).
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether the secret is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl<'de> serde::Deserialize<'de> for SecretString {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        String::deserialize(d).map(Self::new)
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretString([redacted])")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_never_shows_the_value() {
        let s = SecretString::new("canary-secret-value".to_owned());
        let shown = format!("{s:?} {:?}", Some(&s));
        assert!(!shown.contains("canary"), "{shown}");
        assert_eq!(s.len(), 19);
        assert!(s.expose(|v| v == "canary-secret-value"));
    }
}
