//! Reading secrets (the KSeF token, or the password of a certificate key) from their configured
//! source (ADR-0007, ADR-0017), and best-effort hints from the non-secret parts of the token
//! (ADR-0008).
//!
//! Error messages never contain the secret or the source's output.

use std::io::Read;
use std::process::{Command, Stdio};

use zeroize::Zeroizing;

use crate::config::{Credentials, Profile, TokenSource};
use crate::secret::SecretString;

/// macOS `getpass(3)` keeps at most this many characters (`_PASSWORD_LEN`) and drops the rest
/// silently, so a token typed into a `security … -w` prompt can be stored cut short.
pub const GETPASS_LIMIT: usize = 128;

/// Maximum accepted secret length in bytes.
pub const MAX_TOKEN_LEN: usize = 1024;

/// Errors while reading a secret. They never include the secret value.
#[derive(Debug, thiserror::Error)]
pub enum TokenError {
    /// The Keychain item does not exist.
    #[error(
        "no Keychain item for service {service:?}, account {account:?}; add it with: security add-generic-password -s {service} -a {account} -w"
    )]
    KeychainNotFound {
        /// Service name.
        service: String,
        /// Account name.
        account: String,
    },
    /// Another Keychain error (for example access denied in the prompt).
    #[error("Keychain error for service {service:?}, account {account:?}: {message}")]
    Keychain {
        /// Service name.
        service: String,
        /// Account name.
        account: String,
        /// Error text from the credential store.
        message: String,
    },
    /// Keychain sources exist only on macOS.
    #[error("Keychain sources are supported on macOS only")]
    KeychainUnsupported,
    /// The command could not be started.
    #[error("cannot run the secret command {program:?}: {source}")]
    CommandSpawn {
        /// Program name.
        program: String,
        /// Underlying error.
        source: std::io::Error,
    },
    /// The command exited with a failure status.
    #[error("the secret command {program:?} failed with {status} (its output is not shown)")]
    CommandFailed {
        /// Program name.
        program: String,
        /// Exit status.
        status: std::process::ExitStatus,
    },
    /// The secret is empty, too long, not UTF-8 or contains control characters.
    #[error("the secret from {0} is not valid: {1}")]
    Invalid(&'static str, &'static str),
    /// The profile authenticates with a certificate, so it has no token.
    #[error("profile {0:?} authenticates with a certificate (xades), not a KSeF token")]
    NotATokenProfile(String),
}

/// Reads the KSeF token of a token profile.
///
/// # Errors
/// Any [`TokenError`]; [`TokenError::NotATokenProfile`] for a certificate profile.
pub fn read_token(profile: &Profile) -> Result<SecretString, TokenError> {
    match &profile.credentials {
        Credentials::Token(source) => read_secret(source, &profile.name),
        Credentials::Xades(_) => Err(TokenError::NotATokenProfile(profile.name.clone())),
    }
}

/// Reads a secret from `source`. A Keychain source without an account uses `default_account`.
///
/// # Errors
/// Any [`TokenError`].
pub fn read_secret(
    source: &TokenSource,
    default_account: &str,
) -> Result<SecretString, TokenError> {
    match source {
        TokenSource::Keychain { service, account } => {
            let service = service
                .as_deref()
                .unwrap_or(crate::config::DEFAULT_KEYCHAIN_SERVICE);
            let account = account.as_deref().unwrap_or(default_account);
            read_keychain(service, account)
        }
        TokenSource::Command(argv) => read_command(argv),
    }
}

/// Reads a generic password through `keyring-core` with the macOS Keychain store (ADR-0017).
/// Other platforms get their store here later (Secret Service on Linux) without API changes.
#[cfg(target_os = "macos")]
fn read_keychain(service: &str, account: &str) -> Result<SecretString, TokenError> {
    let keychain_error = |message: String| TokenError::Keychain {
        service: service.to_owned(),
        account: account.to_owned(),
        message,
    };
    let store: std::sync::Arc<keyring_core::CredentialStore> =
        apple_native_keyring_store::keychain::Store::new()
            .map_err(|e| keychain_error(e.to_string()))?;
    let entry = keyring_core::Entry::new_in_store(&store, service, account)
        .map_err(|e| keychain_error(e.to_string()))?;
    match entry.get_secret() {
        Ok(bytes) => finish("the Keychain", Zeroizing::new(bytes)),
        Err(keyring_core::Error::NoEntry) => Err(TokenError::KeychainNotFound {
            service: service.to_owned(),
            account: account.to_owned(),
        }),
        // Variants that carry secret bytes are reported without them.
        Err(keyring_core::Error::BadEncoding(b) | keyring_core::Error::BadDataFormat(b, _)) => {
            drop(Zeroizing::new(b));
            Err(keychain_error(
                "the stored item has an unexpected format".into(),
            ))
        }
        Err(e) => Err(keychain_error(e.to_string())),
    }
}

#[cfg(not(target_os = "macos"))]
fn read_keychain(_service: &str, _account: &str) -> Result<SecretString, TokenError> {
    Err(TokenError::KeychainUnsupported)
}

fn read_command(argv: &[String]) -> Result<SecretString, TokenError> {
    let program = argv.first().cloned().unwrap_or_default();
    let mut child = Command::new(&program)
        .args(&argv[1..])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .map_err(|source| TokenError::CommandSpawn {
            program: program.clone(),
            source,
        })?;
    let mut out = Zeroizing::new(Vec::with_capacity(MAX_TOKEN_LEN + 2));
    let mut too_long = false;
    if let Some(stdout) = child.stdout.take() {
        // Read one byte more than allowed (plus a newline) to detect oversized output, then drain.
        let limit = u64::try_from(MAX_TOKEN_LEN + 2).unwrap_or(u64::MAX);
        let mut limited = stdout.take(limit);
        let read = limited.read_to_end(&mut out);
        let mut rest = limited.into_inner();
        let mut sink = Zeroizing::new([0_u8; 512]);
        while let Ok(n) = rest.read(&mut sink[..]) {
            if n == 0 {
                break;
            }
            too_long = true;
        }
        if read.is_err() {
            return Err(TokenError::Invalid(
                "the secret command",
                "cannot read its output",
            ));
        }
    }
    let status = child.wait().map_err(|source| TokenError::CommandSpawn {
        program: program.clone(),
        source,
    })?;
    if !status.success() {
        return Err(TokenError::CommandFailed { program, status });
    }
    if too_long {
        return Err(TokenError::Invalid(
            "the secret command",
            "output is too long",
        ));
    }
    finish("the secret command", out)
}

/// Trims surrounding whitespace in place and validates the secret.
fn finish(origin: &'static str, mut bytes: Zeroizing<Vec<u8>>) -> Result<SecretString, TokenError> {
    while bytes.last().is_some_and(u8::is_ascii_whitespace) {
        bytes.pop();
    }
    let lead = bytes.iter().take_while(|b| b.is_ascii_whitespace()).count();
    bytes.drain(..lead);
    if bytes.is_empty() {
        return Err(TokenError::Invalid(origin, "it is empty"));
    }
    if bytes.len() > MAX_TOKEN_LEN {
        return Err(TokenError::Invalid(origin, "it is too long"));
    }
    if bytes.iter().any(u8::is_ascii_control) {
        return Err(TokenError::Invalid(
            origin,
            "it contains control characters",
        ));
    }
    let owned = std::mem::take(&mut *bytes);
    match String::from_utf8(owned) {
        Ok(s) => Ok(SecretString::new(s)),
        Err(e) => {
            // Wipe the bytes we got back before reporting.
            drop(Zeroizing::new(e.into_bytes()));
            Err(TokenError::Invalid(origin, "it is not valid UTF-8"))
        }
    }
}

/// What to tell the user when [`TokenHints::looks_truncated`] is set and authentication failed.
pub const TRUNCATION_HINT: &str = "the stored token looks cut short (macOS `security add-generic-password -w` prompts keep only 128 characters). Store it again without the prompt: printf 'add-generic-password -U -s <service> -a <account> -w \"%s\"\\n' \"$(pbpaste)\" | security -i; pbcopy < /dev/null";

/// Non-secret information read from the token format, if it matches the informal MF format
/// `{ref}|nip-{NIP}|[exp-YYYYMMDD|]{secret}` (ksef-api#885). Missing fields mean "unknown".
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TokenHints {
    /// NIP the token was generated for.
    pub nip: Option<String>,
    /// Expiry date (tokens generated from 2027).
    pub expires_on: Option<jiff::civil::Date>,
    /// The token looks cut short: exactly 128 characters (the macOS `getpass` limit used by
    /// `security add-generic-password -w` prompts), or a secret part that isn't 64 hex digits.
    pub looks_truncated: bool,
}

/// Extracts [`TokenHints`] without copying the secret part.
#[must_use]
pub fn hints(token: &SecretString) -> TokenHints {
    token.expose(|t| {
        let at_getpass_limit = t.len() == GETPASS_LIMIT;
        let parts: Vec<&str> = t.split('|').collect();
        if !(parts.len() == 3 || parts.len() == 4) {
            return TokenHints {
                looks_truncated: at_getpass_limit,
                ..TokenHints::default()
            };
        }
        let secret_ok = parts
            .last()
            .is_some_and(|p| p.len() == 64 && p.bytes().all(|b| b.is_ascii_hexdigit()));
        let nip = parts[1]
            .strip_prefix("nip-")
            .filter(|n| n.len() == 10 && n.bytes().all(|b| b.is_ascii_digit()))
            .map(str::to_owned);
        let expires_on = if parts.len() == 4 {
            parts[2]
                .strip_prefix("exp-")
                .filter(|d| d.len() == 8 && d.bytes().all(|b| b.is_ascii_digit()))
                .and_then(|d| {
                    let y = d[0..4].parse().ok()?;
                    let m = d[4..6].parse().ok()?;
                    let day = d[6..8].parse().ok()?;
                    jiff::civil::Date::new(y, m, day).ok()
                })
        } else {
            None
        };
        TokenHints {
            nip,
            expires_on,
            looks_truncated: at_getpass_limit || !secret_ok,
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn secret(s: &str) -> SecretString {
        SecretString::new(s.to_owned())
    }

    #[test]
    fn hints_for_current_and_2027_formats() {
        let h = hints(&secret(
            "20261106-EC-22ACCDF000-5CDA6D5392-B0|nip-1111111111|abcdef",
        ));
        assert_eq!(h.nip.as_deref(), Some("1111111111"));
        assert_eq!(h.expires_on, None);
        let h = hints(&secret(
            "20261106-EC-22ACCDF000-5CDA6D5392-B0|nip-1111111111|exp-20270312|abcdef",
        ));
        assert_eq!(h.expires_on, Some(jiff::civil::date(2027, 3, 12)));
        assert_eq!(hints(&secret("opaque-token")), TokenHints::default());
        assert_eq!(hints(&secret("a|nip-12|b")).nip, None);
    }

    #[test]
    fn detects_truncated_tokens() {
        let full = format!(
            "20261205-EC-22ACCDF000-5CDA6D5392-B0|nip-1111111111|exp-20270312|{}",
            "a".repeat(64)
        );
        assert_eq!(full.len(), 129);
        assert!(!hints(&secret(&full)).looks_truncated);
        assert!(hints(&secret(&full[..128])).looks_truncated);
        let legacy = format!(
            "20261205-EC-22ACCDF000-5CDA6D5392-B0|nip-1111111111|{}",
            "b".repeat(64)
        );
        assert!(!hints(&secret(&legacy)).looks_truncated);
        assert!(hints(&secret(&"x".repeat(128))).looks_truncated);
        assert!(!hints(&secret("opaque")).looks_truncated);
    }

    #[test]
    fn finish_trims_and_validates() {
        let ok = finish("t", Zeroizing::new(b"  abc|def\n".to_vec())).expect("valid");
        assert!(ok.expose(|t| t == "abc|def"));
        assert!(finish("t", Zeroizing::new(b"\n".to_vec())).is_err());
        assert!(finish("t", Zeroizing::new(b"ab\x07c".to_vec())).is_err());
        assert!(finish("t", Zeroizing::new(vec![0xff, 0xfe])).is_err());
        assert!(finish("t", Zeroizing::new(vec![b'a'; MAX_TOKEN_LEN + 1])).is_err());
    }

    #[test]
    fn command_source() {
        let ok = read_command(&["/bin/echo".into(), "canary-token".into()]).expect("echo works");
        assert!(ok.expose(|t| t == "canary-token"));
        let err = read_command(&["/usr/bin/false".into()]).expect_err("false fails");
        assert!(matches!(err, TokenError::CommandFailed { .. }));
        let err = read_command(&["/nonexistent/prog".into()]).expect_err("missing program");
        assert!(matches!(err, TokenError::CommandSpawn { .. }));
        let long = "x".repeat(MAX_TOKEN_LEN * 3);
        let err = read_command(&["/bin/echo".into(), long]).expect_err("too long");
        assert!(matches!(err, TokenError::Invalid(_, _)));
    }
}
