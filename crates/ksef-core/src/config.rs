//! Configuration file: `$XDG_CONFIG_HOME/ksef-mcp/config.toml`, default `~/.config/ksef-mcp/config.toml`.
//! See design §2.2 and ADR-0007.

use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::Environment;

/// Default Keychain service name for KSeF tokens.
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

/// Where the KSeF token comes from (ADR-0007). There is no env-var or plain-file source.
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
    /// A command (argv, no shell) that prints the token on stdout.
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
    token_source: TokenSource,
    #[serde(default)]
    bind_ip: bool,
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
    /// Token source, with Keychain defaults filled in.
    pub token_source: TokenSource,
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
    let token_source = match p.token_source {
        TokenSource::Keychain { service, account } => TokenSource::Keychain {
            service: Some(service.unwrap_or_else(|| DEFAULT_KEYCHAIN_SERVICE.to_owned())),
            account: Some(account.unwrap_or_else(|| name.clone())),
        },
        TokenSource::Command(argv) => {
            if argv.first().is_none_or(|p| p.is_empty()) {
                return Err(ConfigError::Invalid(format!(
                    "profile {name:?}: token_source.command needs at least a program"
                )));
            }
            TokenSource::Command(argv)
        }
    };
    Ok(Profile {
        name,
        nip: p.nip,
        environment: p.environment,
        roles,
        sync_start,
        token_source,
        bind_ip: p.bind_ip,
    })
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
            p.token_source,
            TokenSource::Keychain {
                service: Some("ksef".into()),
                account: Some("lab22".into())
            }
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
        assert!(matches!(&p.token_source, TokenSource::Command(a) if a.len() == 3));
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
