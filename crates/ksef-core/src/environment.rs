//! KSeF environments and their fixed API base URLs.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

/// A KSeF environment. Base URLs are fixed and can't be overridden (see `docs/security.md`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Environment {
    /// Integration test environment (release candidates, self-signed test identities).
    Test,
    /// Pre-production environment (production configuration, fictitious invoices).
    Demo,
    /// Production environment.
    Prod,
}

impl Environment {
    /// All environments, in a stable order.
    pub const ALL: [Self; 3] = [Self::Test, Self::Demo, Self::Prod];

    /// Base URL of the API, including the `/v2` prefix, without a trailing slash.
    #[must_use]
    pub const fn base_url(self) -> &'static str {
        match self {
            Self::Test => "https://api-test.ksef.mf.gov.pl/v2",
            Self::Demo => "https://api-demo.ksef.mf.gov.pl/v2",
            Self::Prod => "https://api.ksef.mf.gov.pl/v2",
        }
    }

    /// Lower-case name as used in the configuration file.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Test => "test",
            Self::Demo => "demo",
            Self::Prod => "prod",
        }
    }
}

impl fmt::Display for Environment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Error returned when parsing an unknown environment name.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("unknown KSeF environment {0:?}; expected one of: test, demo, prod")]
pub struct UnknownEnvironment(String);

impl FromStr for Environment {
    type Err = UnknownEnvironment;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .into_iter()
            .find(|e| e.as_str() == s)
            .ok_or_else(|| UnknownEnvironment(s.to_owned()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_known_names_only() {
        for env in Environment::ALL {
            assert_eq!(env.as_str().parse::<Environment>(), Ok(env));
        }
        assert!("PROD".parse::<Environment>().is_err());
        assert!("production".parse::<Environment>().is_err());
    }

    #[test]
    fn base_urls_are_https_on_the_mf_domain() {
        for env in Environment::ALL {
            let url = env.base_url();
            assert!(url.starts_with("https://"), "{url}");
            assert!(url.ends_with(".ksef.mf.gov.pl/v2"), "{url}");
        }
    }
}
