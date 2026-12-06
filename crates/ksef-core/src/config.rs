//! Configuration file: `$XDG_CONFIG_HOME/ksef-mcp/config.toml`, default `~/.config/ksef-mcp/config.toml`.
//! See design §2.2, ADR-0007 and ADR-0017.

use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::Environment;
use crate::xades::SubjectIdentifier;

/// Default Keychain service name for KSeF tokens and certificate key passwords.
pub const DEFAULT_KEYCHAIN_SERVICE: &str = "ksef";

/// Errors while locating, reading or validating the configuration.
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    /// Neither `XDG_CONFIG_HOME` nor `HOME` is usable.
    #[error("cannot locate the configuration directory: set HOME or XDG_CONFIG_HOME")]
    NoConfigDir,
    /// The file does not exist.
    #[error("configuration file not found: {0}")]
    NotFound(PathBuf),
    /// Reading the file failed.
    #[error("cannot read {path}: {source}")]
    Io {
        /// File path.
        path: PathBuf,
        /// Underlying error.
        source: std::io::Error,
    },
    /// Other users could modify the file.
    #[error(
        "{0} is writable by group or others; run `chmod 600` on it (a writable config could redirect the token source)"
    )]
    InsecurePermissions(PathBuf),
    /// TOML syntax or schema error.
    #[error("invalid configuration in {path}: {message}")]
    Parse {
        /// File path.
        path: PathBuf,
        /// Parser message.
        message: String,
    },
    /// A semantic validation error.
    #[error("invalid configuration: {0}")]
    Invalid(String),
    /// No profile selected and no `default_profile`.
    #[error("no profile selected: pass --profile or set default_profile in the configuration")]
    NoProfileSelected,
    /// The requested profile does not exist.
    #[error("profile {0:?} is not defined in the configuration")]
    UnknownProfile(String),
}

/// A Polish tax identification number (10 digits with a valid checksum).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Nip(String);

impl Nip {
    /// The 10 digits.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Nip {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for Nip {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        const WEIGHTS: [u32; 9] = [6, 5, 7, 2, 3, 4, 5, 6, 7];
        let digits: Vec<u32> = s.chars().filter_map(|c| c.to_digit(10)).collect();
        if s.len() != 10 || digits.len() != 10 {
            return Err(format!("NIP must be exactly 10 digits, got {s:?}"));
        }
        let sum: u32 = WEIGHTS.iter().zip(&digits).map(|(w, d)| w * d).sum();
        if sum % 11 != digits[9] {
            return Err(format!("NIP {s} has an invalid checksum"));
        }
        Ok(Self(s.to_owned()))
    }
}

impl<'de> Deserialize<'de> for Nip {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        s.parse().map_err(serde::de::Error::custom)
    }
}

/// The role (KSeF subject type) the profile's taxpayer has on an invoice.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    /// Seller, `Subject1` (Podmiot 1).
    Seller,
    /// Buyer, `Subject2` (Podmiot 2).
    Buyer,
    /// Third party, `Subject3` (Podmiot 3).
    Third,
    /// Authorised subject, `SubjectAuthorized`.
    Authorised,
}

impl Role {
    /// All roles; also the default set synced for a profile (ADR-0003).
    pub const ALL: [Self; 4] = [Self::Seller, Self::Buyer, Self::Third, Self::Authorised];

    /// Value of `subjectType` in the KSeF API.
    #[must_use]
    pub const fn api_subject_type(self) -> &'static str {
        match self {
            Self::Seller => "Subject1",
            Self::Buyer => "Subject2",
            Self::Third => "Subject3",
            Self::Authorised => "SubjectAuthorized",
        }
    }
}

/// Where a secret comes from: the KSeF token (ADR-0007) or the password of a certificate key
/// (ADR-0017). There is no env-var or plain-file source.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum TokenSource {
    /// macOS Keychain generic password. Defaults: service `ksef`, account = profile name.
    Keychain {
        /// Keychain service name.
        #[serde(default)]
        service: Option<String>,
        /// Keychain account name.
        #[serde(default)]
        account: Option<String>,
    },
    /// A command (argv, no shell) that prints the secret on stdout.
    Command(Vec<String>),
}

impl Default for TokenSource {
    fn default() -> Self {
        Self::Keychain {
            service: None,
            account: None,
        }
    }
}

/// One profile as written in the file.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawProfile {
    nip: Nip,
    environment: Environment,
    #[serde(default)]
    roles: Option<Vec<Role>>,
    #[serde(default)]
    sync_start: Option<String>,
    #[serde(default)]
    token_source: Option<TokenSource>,
    #[serde(default)]
    xades: Option<RawXades>,
    #[serde(default)]
    bind_ip: bool,
}

/// `[profiles.<name>.xades]` as written in the file.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawXades {
    certificate: PathBuf,
    private_key: PathBuf,
    #[serde(default)]
    key_password_source: Option<TokenSource>,
    #[serde(default)]
    subject_identifier: SubjectIdentifier,
}

/// Authentication with a KSeF certificate and an XAdES signature (ADR-0017).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XadesConfig {
    /// PEM certificate (`.crt` from Aplikacja Podatnika), absolute path.
    pub certificate: PathBuf,
    /// Password-protected PKCS#8 key (`.key` from Aplikacja Podatnika), absolute path.
    pub private_key: PathBuf,
    /// Source of the key password. Keychain default: service `ksef`, account `<profile>-key`.
    pub key_password_source: TokenSource,
    /// How KSeF identifies the certificate subject.
    pub subject_identifier: SubjectIdentifier,
}

/// How a profile authenticates.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Credentials {
    /// KSeF token (ADR-0008), the default.
    Token(TokenSource),
    /// KSeF certificate with an XAdES signature (ADR-0017).
    Xades(XadesConfig),
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawConfig {
    #[serde(default)]
    default_profile: Option<String>,
    #[serde(default)]
    profiles: BTreeMap<String, RawProfile>,
}

/// A validated profile.
#[derive(Debug, Clone)]
pub struct Profile {
    /// Profile name (safe for file names).
    pub name: String,
    /// Context identifier (NIP).
    pub nip: Nip,
    /// KSeF environment.
    pub environment: Environment,
    /// Roles to sync, sorted and unique.
    pub roles: Vec<Role>,
    /// First `PermanentStorage` date for the initial backfill.
    pub sync_start: jiff::civil::Date,
    /// How the profile authenticates, with Keychain defaults filled in.
    pub credentials: Credentials,
    /// Bind the access token to the current public IPv4 (ADR-0008).
    pub bind_ip: bool,
}

/// A validated configuration.
#[derive(Debug, Clone)]
pub struct Config {
    /// Path the configuration was read from.
    pub path: PathBuf,
    /// Profile used when none is given.
    pub default_profile: Option<String>,
    /// Profiles by name.
    pub profiles: BTreeMap<String, Profile>,
}

/// Default first sync date: KSeF 2.0 became mandatory on 2026-02-01.
pub const DEFAULT_SYNC_START: jiff::civil::Date = jiff::civil::date(2026, 2, 1);

impl Config {
    /// Default configuration path, honouring `XDG_CONFIG_HOME`.
    ///
    /// # Errors
    /// [`ConfigError::NoConfigDir`] if neither variable gives an absolute path.
    pub fn default_path() -> Result<PathBuf, ConfigError> {
        let base = std::env::var_os("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
            .or_else(|| {
                std::env::var_os("HOME")
                    .map(PathBuf::from)
                    .filter(|p| p.is_absolute())
                    .map(|h| h.join(".config"))
            })
            .ok_or(ConfigError::NoConfigDir)?;
        Ok(base.join("ksef-mcp").join("config.toml"))
    }

    /// Loads and validates the configuration from `path`.
    ///
    /// # Errors
    /// Any [`ConfigError`].
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        let meta = match std::fs::metadata(path) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Err(ConfigError::NotFound(path.to_owned()));
            }
            Err(source) => {
                return Err(ConfigError::Io {
                    path: path.to_owned(),
                    source,
                });
            }
        };
        check_permissions(path, &meta)?;
        let text = std::fs::read_to_string(path).map_err(|source| ConfigError::Io {
            path: path.to_owned(),
            source,
        })?;
        Self::parse(&text, path)
    }

    /// Parses and validates configuration text. `path` is used in messages only.
    ///
    /// # Errors
    /// [`ConfigError::Parse`] or [`ConfigError::Invalid`].
    pub fn parse(text: &str, path: &Path) -> Result<Self, ConfigError> {
        let raw: RawConfig = toml::from_str(text).map_err(|e| ConfigError::Parse {
            path: path.to_owned(),
            message: e.message().to_owned(),
        })?;
        let mut profiles = BTreeMap::new();
        for (name, p) in raw.profiles {
            validate_profile_name(&name)?;
            profiles.insert(name.clone(), finish_profile(name, p)?);
        }
        if let Some(d) = &raw.default_profile
            && !profiles.contains_key(d)
        {
            return Err(ConfigError::Invalid(format!(
                "default_profile {d:?} is not defined under [profiles]"
            )));
        }
        Ok(Self {
            path: path.to_owned(),
            default_profile: raw.default_profile,
            profiles,
        })
    }

    /// Selects a profile by name, or the default profile.
    ///
    /// # Errors
    /// [`ConfigError::NoProfileSelected`] or [`ConfigError::UnknownProfile`].
    pub fn profile(&self, name: Option<&str>) -> Result<&Profile, ConfigError> {
        let name = name
            .or(self.default_profile.as_deref())
            .ok_or(ConfigError::NoProfileSelected)?;
        self.profiles
            .get(name)
            .ok_or_else(|| ConfigError::UnknownProfile(name.to_owned()))
    }
}

fn check_permissions(path: &Path, meta: &std::fs::Metadata) -> Result<(), ConfigError> {
    use std::os::unix::fs::PermissionsExt;
    if meta.permissions().mode() & 0o022 != 0 {
        return Err(ConfigError::InsecurePermissions(path.to_owned()));
    }
    Ok(())
}

fn validate_profile_name(name: &str) -> Result<(), ConfigError> {
    let ok = !name.is_empty()
        && name.len() <= 64
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_');
    if ok {
        Ok(())
    } else {
        Err(ConfigError::Invalid(format!(
            "profile name {name:?} must be 1-64 characters of A-Z, a-z, 0-9, '-' or '_'"
        )))
    }
}

fn finish_profile(name: String, p: RawProfile) -> Result<Profile, ConfigError> {
    let mut roles = p.roles.unwrap_or_else(|| Role::ALL.to_vec());
    roles.sort();
    roles.dedup();
    if roles.is_empty() {
        return Err(ConfigError::Invalid(format!(
            "profile {name:?}: roles must not be empty"
        )));
    }
    let sync_start = match p.sync_start {
        None => DEFAULT_SYNC_START,
        Some(s) => s.parse().map_err(|e| {
            ConfigError::Invalid(format!(
                "profile {name:?}: sync_start {s:?} is not a YYYY-MM-DD date: {e}"
            ))
        })?,
    };
    let credentials = match (p.token_source, p.xades) {
        (Some(_), Some(_)) => {
            return Err(ConfigError::Invalid(format!(
                "profile {name:?}: use either token_source or [xades], not both"
            )));
        }
        (source, None) => Credentials::Token(finish_source(
            &name,
            "token_source",
            source.unwrap_or_default(),
            &name,
        )?),
        (None, Some(x)) => Credentials::Xades(XadesConfig {
            certificate: absolute_path(&name, "xades.certificate", &x.certificate)?,
            private_key: absolute_path(&name, "xades.private_key", &x.private_key)?,
            key_password_source: finish_source(
                &name,
                "xades.key_password_source",
                x.key_password_source.unwrap_or_default(),
                &format!("{name}-key"),
            )?,
            subject_identifier: x.subject_identifier,
        }),
    };
    Ok(Profile {
        name,
        nip: p.nip,
        environment: p.environment,
        roles,
        sync_start,
        credentials,
        bind_ip: p.bind_ip,
    })
}

/// Fills in Keychain defaults and checks a command source has a program.
fn finish_source(
    name: &str,
    field: &str,
    source: TokenSource,
    default_account: &str,
) -> Result<TokenSource, ConfigError> {
    match source {
        TokenSource::Keychain { service, account } => Ok(TokenSource::Keychain {
            service: Some(service.unwrap_or_else(|| DEFAULT_KEYCHAIN_SERVICE.to_owned())),
            account: Some(account.unwrap_or_else(|| default_account.to_owned())),
        }),
        TokenSource::Command(argv) => {
            if argv.first().is_none_or(|p| p.is_empty()) {
                return Err(ConfigError::Invalid(format!(
                    "profile {name:?}: {field}.command needs at least a program"
                )));
            }
            Ok(TokenSource::Command(argv))
        }
    }
}

/// Expands a leading `~/` with `HOME` and requires an absolute path.
fn absolute_path(name: &str, field: &str, path: &Path) -> Result<PathBuf, ConfigError> {
    let expanded = match path.strip_prefix("~") {
        Ok(rest) => match std::env::var_os("HOME").map(PathBuf::from) {
            Some(home) if home.is_absolute() => home.join(rest),
            _ => {
                return Err(ConfigError::Invalid(format!(
                    "profile {name:?}: {field} starts with ~ but HOME is not set"
                )));
            }
        },
        Err(_) => path.to_owned(),
    };
    if expanded.is_absolute() {
        Ok(expanded)
    } else {
        Err(ConfigError::Invalid(format!(
            "profile {name:?}: {field} must be an absolute path (or start with ~/)"
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(text: &str) -> Result<Config, ConfigError> {
        Config::parse(text, Path::new("test.toml"))
    }

    #[test]
    fn nip_checksum() {
        assert!("6772381519".parse::<Nip>().is_ok());
        assert!("6772381518".parse::<Nip>().is_err());
        assert!("677238151".parse::<Nip>().is_err());
        assert!("67723815１9".parse::<Nip>().is_err());
    }

    #[test]
    fn minimal_profile_gets_defaults() {
        let c = parse(
            r#"
            default_profile = "lab22"
            [profiles.lab22]
            nip = "6772381519"
            environment = "prod"
            "#,
        )
        .expect("valid config");
        let p = c.profile(None).expect("default profile");
        assert_eq!(p.environment, Environment::Prod);
        assert_eq!(p.roles, Role::ALL.to_vec());
        assert_eq!(p.sync_start, DEFAULT_SYNC_START);
        assert!(!p.bind_ip);
        assert_eq!(
            p.credentials,
            Credentials::Token(TokenSource::Keychain {
                service: Some("ksef".into()),
                account: Some("lab22".into())
            })
        );
    }

    #[test]
    fn command_source_and_roles() {
        let c = parse(
            r#"
            [profiles.acme]
            nip = "6772381519"
            environment = "test"
            roles = ["buyer", "seller", "buyer"]
            sync_start = "2026-03-01"
            bind_ip = true
            token_source = { command = ["pass", "show", "ksef/acme"] }
            "#,
        )
        .expect("valid config");
        let p = c.profile(Some("acme")).expect("profile");
        assert_eq!(p.roles, vec![Role::Seller, Role::Buyer]);
        assert_eq!(p.sync_start, jiff::civil::date(2026, 3, 1));
        assert!(p.bind_ip);
        assert!(
            matches!(&p.credentials, Credentials::Token(TokenSource::Command(a)) if a.len() == 3)
        );
    }

    #[test]
    fn xades_profile() {
        let c = parse(
            r#"
            [profiles.cert]
            nip = "6772381519"
            environment = "test"
            [profiles.cert.xades]
            certificate = "/Users/me/ksef/cert.crt"
            private_key = "~/ksef/cert.key"
            "#,
        )
        .expect("valid config");
        let p = c.profile(Some("cert")).expect("profile");
        let Credentials::Xades(x) = &p.credentials else {
            panic!("xades profile: {:?}", p.credentials);
        };
        assert_eq!(x.certificate, Path::new("/Users/me/ksef/cert.crt"));
        assert!(x.private_key.is_absolute() && x.private_key.ends_with("ksef/cert.key"));
        assert_eq!(x.subject_identifier, SubjectIdentifier::CertificateSubject);
        assert_eq!(
            x.key_password_source,
            TokenSource::Keychain {
                service: Some("ksef".into()),
                account: Some("cert-key".into())
            }
        );

        let c = parse(
            r#"
            [profiles.cert]
            nip = "6772381519"
            environment = "test"
            xades = { certificate = "/a.crt", private_key = "/a.key", subject_identifier = "certificate_fingerprint", key_password_source = { command = ["pass", "show", "ksef/key"] } }
            "#,
        )
        .expect("valid config");
        let Credentials::Xades(x) = &c.profile(Some("cert")).expect("profile").credentials else {
            panic!("xades profile");
        };
        assert_eq!(
            x.subject_identifier,
            SubjectIdentifier::CertificateFingerprint
        );
        assert!(matches!(&x.key_password_source, TokenSource::Command(a) if a.len() == 3));
    }

    #[test]
    fn rejects_bad_xades_profiles() {
        let base = "[profiles.x]\nnip = \"6772381519\"\nenvironment = \"prod\"\n";
        let xades = "xades = { certificate = \"/a.crt\", private_key = \"/a.key\" }\n";
        assert!(parse(&format!("{base}{xades}")).is_ok());
        assert!(
            parse(&format!(
                "{base}{xades}token_source = {{ command = [\"x\"] }}\n"
            ))
            .is_err(),
            "token_source and xades together"
        );
        assert!(parse(&format!("{base}{}", xades.replace("/a.crt", "a.crt"))).is_err());
        assert!(parse(&format!("{base}xades = {{ certificate = \"/a.crt\" }}\n")).is_err());
        assert!(
            parse(&format!(
                "{base}{}",
                xades.replace(" }", ", key_password_source = { command = [] } }")
            ))
            .is_err()
        );
        assert!(
            parse(&format!(
                "{base}{}",
                xades.replace(" }", ", subject_identifier = \"nip\" }")
            ))
            .is_err()
        );
    }

    #[test]
    fn rejects_unknown_fields_and_bad_values() {
        let base = "[profiles.x]\nnip = \"6772381519\"\nenvironment = \"prod\"\n";
        assert!(parse(&format!("{base}token = \"abc\"\n")).is_err());
        assert!(parse(&format!("{base}token_source = {{ env = \"KSEF\" }}\n")).is_err());
        assert!(parse(&format!("{base}token_source = {{ command = [] }}\n")).is_err());
        assert!(parse(&format!("{base}roles = []\n")).is_err());
        assert!(parse(&format!("{base}sync_start = \"2026-13-01\"\n")).is_err());
        assert!(parse(&base.replace("prod", "production")).is_err());
        assert!(parse(&base.replace("[profiles.x]", "[profiles.\"a b\"]")).is_err());
        assert!(parse(&format!("default_profile = \"y\"\n{base}")).is_err());
    }

    #[test]
    fn selecting_profiles() {
        let c = parse("[profiles.x]\nnip = \"6772381519\"\nenvironment = \"prod\"\n")
            .expect("valid config");
        assert!(matches!(
            c.profile(None),
            Err(ConfigError::NoProfileSelected)
        ));
        assert!(matches!(
            c.profile(Some("nope")),
            Err(ConfigError::UnknownProfile(_))
        ));
    }
}
