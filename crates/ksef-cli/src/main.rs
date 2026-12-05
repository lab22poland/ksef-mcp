//! `ksef` – read-only command-line client for KSeF 2.0. See `docs/design.md` §3.

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Args, Parser, Subcommand, ValueEnum};

mod commands;

#[derive(Debug, Parser)]
#[command(
    name = "ksef",
    version,
    about = "Read-only client for the Polish National e-Invoice System (KSeF 2.0)"
)]
struct Cli {
    /// Configuration profile to use (default: `default_profile` from the config file).
    #[arg(long, global = true)]
    profile: Option<String>,

    /// Print machine-readable JSON instead of human-readable output.
    #[arg(long, global = true)]
    json: bool,

    /// Increase log verbosity (logs go to stderr). Repeat for more detail.
    #[arg(short, long, global = true, action = clap::ArgAction::Count)]
    verbose: u8,

    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Authentication commands.
    #[command(subcommand)]
    Auth(AuthCommand),
    /// Download new invoices from KSeF into the local store.
    Sync(SyncArgs),
    /// Work with invoices in the local store.
    #[command(subcommand)]
    Invoices(InvoicesCommand),
    /// Show local store statistics, checkpoints and rate budget (no network).
    Status,
    /// Configuration commands.
    #[command(subcommand)]
    Config(ConfigCommand),
}

#[derive(Debug, Subcommand)]
enum AuthCommand {
    /// Authenticate and report environment, NIP and token expiry hints. Reads no invoices.
    Check,
}

#[derive(Debug, Args)]
struct SyncArgs {
    /// Sync only these roles (default: the roles configured in the profile).
    #[arg(long = "role", value_enum)]
    roles: Vec<Role>,
    /// After syncing, copy invoices issued in this month (YYYY-MM) to `--out`.
    #[arg(long, requires = "out")]
    month: Option<String>,
    /// Output folder for `--month`.
    #[arg(long, requires = "month")]
    out: Option<PathBuf>,
    /// Also fetch invoices newer than the High Water Mark (uses the single-download budget).
    #[arg(long)]
    fresh: bool,
    /// Ignore the 15-minute minimum interval between syncs.
    #[arg(long)]
    force: bool,
}

#[derive(Debug, Subcommand)]
enum InvoicesCommand {
    /// List invoices from the local store.
    List(ListArgs),
    /// Show one invoice from the local store.
    Get(GetArgs),
}

#[derive(Debug, Args)]
struct ListArgs {
    /// First issue date (YYYY-MM-DD), inclusive.
    #[arg(long)]
    from: String,
    /// Last issue date (YYYY-MM-DD), inclusive.
    #[arg(long)]
    to: String,
    /// Only invoices where the profile has this role.
    #[arg(long, value_enum)]
    role: Option<Role>,
    /// Only invoices from this seller NIP.
    #[arg(long)]
    seller_nip: Option<String>,
}

#[derive(Debug, Args)]
struct GetArgs {
    /// KSeF number of the invoice.
    ksef_number: String,
    /// Write the invoice XML to this file.
    #[arg(short, long)]
    output: Option<PathBuf>,
    /// Download the invoice from KSeF if it is not in the local store (64/h budget).
    #[arg(long)]
    fetch: bool,
}

#[derive(Debug, Subcommand)]
enum ConfigCommand {
    /// Validate the configuration file and the token source of the profile.
    Check,
}

/// Subject types (roles) on an invoice.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum Role {
    /// Seller (Podmiot 1, `Subject1`).
    Seller,
    /// Buyer (Podmiot 2, `Subject2`).
    Buyer,
    /// Third party (Podmiot 3, `Subject3`).
    Third,
    /// Authorised subject (`SubjectAuthorized`).
    Authorised,
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    init_logging(cli.verbose);
    match run(&cli).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("ksef: {e:#}");
            exit_code(&e)
        }
    }
}

/// Exit codes from design §3: 1 error, 2 usage (clap), 3 auth failure, 4 rate budget exhausted.
fn exit_code(e: &anyhow::Error) -> ExitCode {
    use ksef_core::auth::AuthError;
    use ksef_core::http::ApiError;
    for cause in e.chain() {
        if let Some(AuthError::Api(e)) = cause.downcast_ref()
            && e.is_rate_limit()
        {
            return ExitCode::from(4);
        }
        if cause
            .downcast_ref::<ApiError>()
            .is_some_and(ApiError::is_rate_limit)
        {
            return ExitCode::from(4);
        }
        if matches!(
            cause.downcast_ref(),
            Some(ksef_core::ratelimit::LimiterError::Exhausted { .. })
        ) {
            return ExitCode::from(4);
        }
        if cause.downcast_ref::<AuthError>().is_some() {
            return ExitCode::from(3);
        }
    }
    ExitCode::FAILURE
}

async fn run(cli: &Cli) -> anyhow::Result<()> {
    match &cli.command {
        Command::Config(ConfigCommand::Check) => commands::config_check(cli),
        Command::Auth(AuthCommand::Check) => commands::auth_check(cli).await,
        other => {
            let name = match other {
                Command::Sync(_) => "sync",
                Command::Invoices(InvoicesCommand::List(_)) => "invoices list",
                Command::Invoices(InvoicesCommand::Get(_)) => "invoices get",
                _ => "status",
            };
            anyhow::bail!("`{name}` is not implemented yet")
        }
    }
}

fn init_logging(verbose: u8) {
    let level = match verbose {
        0 => tracing::Level::WARN,
        1 => tracing::Level::INFO,
        2 => tracing::Level::DEBUG,
        _ => tracing::Level::TRACE,
    };
    tracing_subscriber::fmt()
        .with_max_level(level)
        .with_writer(std::io::stderr)
        .init();
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn cli_definition_is_consistent() {
        Cli::command().debug_assert();
    }
}
