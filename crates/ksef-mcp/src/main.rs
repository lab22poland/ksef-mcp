//! `ksef-mcp` – read-only stdio MCP server for KSeF 2.0. See `docs/design.md` §4 and ADR-0011.
//!
//! stdout carries JSON-RPC only. Everything else (logs, errors) goes to stderr.
#![deny(clippy::print_stdout)]

mod search;
mod server;
mod view;

use anyhow::Context as _;
use clap::Parser;
use ksef_core::Config;
use rmcp::{ServiceExt, transport::stdio};

use crate::server::{Dirs, KsefServer};

#[derive(Debug, Parser)]
#[command(
    name = "ksef-mcp",
    version,
    about = "Read-only stdio MCP server for KSeF 2.0"
)]
struct Cli {
    /// Profile the agent may use. Repeat to allow several. Tools can't select other profiles.
    #[arg(long = "profile", required = true)]
    profiles: Vec<String>,
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    tracing_subscriber::fmt()
        .with_max_level(tracing::Level::INFO)
        .with_writer(std::io::stderr)
        .with_ansi(false)
        .init();

    let path = Config::default_path()?;
    let config = Config::load(&path)?;
    let mut profiles = Vec::new();
    for name in &cli.profiles {
        let p = config
            .profile(Some(name))
            .with_context(|| format!("--profile {name}"))?;
        if !profiles
            .iter()
            .any(|q: &ksef_core::Profile| q.name == p.name)
        {
            profiles.push(p.clone());
        }
    }
    tracing::info!(
        profiles = %profiles.iter().map(|p| p.name.as_str()).collect::<Vec<_>>().join(","),
        "ksef-mcp serving on stdio"
    );

    let service = KsefServer::new(profiles, Dirs::Default)
        .serve(stdio())
        .await?;
    service.waiting().await?;
    Ok(())
}
