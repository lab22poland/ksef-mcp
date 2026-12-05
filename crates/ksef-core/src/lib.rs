//! Read-only client library for the Polish National e-Invoice System (KSeF 2.0 API).
//!
//! Design: `docs/design.md`. Decisions: `docs/adr/`.
//! This crate must never call an endpoint that is not listed in [`Endpoint`] (ADR-0004).

pub mod endpoint;
pub mod environment;

pub use endpoint::{Endpoint, Method};
pub use environment::Environment;
