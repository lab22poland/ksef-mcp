//! Read-only client library for the Polish National e-Invoice System (KSeF 2.0 API).
//!
//! Design: `docs/design.md`. Decisions: `docs/adr/`.
//! This crate must never call an endpoint that is not listed in [`Endpoint`] (ADR-0004).

pub mod auth;
pub mod config;
pub mod crypto;
pub mod decimal;
pub mod endpoint;
pub mod environment;
pub mod export;
pub mod fa;
pub mod http;
pub mod ksef_number;
pub mod limits;
pub mod metadata;
pub mod month;
pub mod paths;
pub mod ratelimit;
pub mod secret;
pub mod store;
pub mod sync;
pub mod text;
pub mod token;
pub mod xades;

#[cfg(test)]
mod test_server;

pub use config::{Config, Credentials, Nip, Profile, Role, TokenSource, XadesConfig};
pub use endpoint::{Endpoint, Method};
pub use environment::Environment;
pub use ratelimit::RateLimiter;
pub use secret::SecretString;
