//! `ksef` – read-only command-line client for KSeF 2.0. See `docs/design.md` §3.

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Args, Parser, Subcommand, ValueEnum};
use ksef_core::month::Month;

mod commands;
mod local;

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
    month: Option<Month>,
    /// Output folder for `--month` (created with mode 0700 if missing).
    #[arg(long, requires = "month")]
    out: Option<PathBuf>,
    /// Ignore the 15-minute minimum interval between syncs.
    #[arg(long)]
    force: bool,
}

#[derive(Debug, Subcommand)]
enum InvoicesCommand {
    /// List invoices from the local store (no network).
    List(ListArgs),
    /// Show one invoice from the local store (no network).
    Get(GetArgs),
}

#[derive(Debug, Args)]
struct ListArgs {
    /// First issue date (YYYY-MM-DD), inclusive.
    #[arg(long)]
    from: Option<jiff::civil::Date>,
    /// Last issue date (YYYY-MM-DD), inclusive.
    #[arg(long)]
    to: Option<jiff::civil::Date>,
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
    /// Also copy the invoice XML to this file.
    #[arg(short, long)]
    output: Option<PathBuf>,
    /// Include line items (at most 100).
    #[arg(long)]
    lines: bool,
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

impl From<Role> for ksef_core::Role {
    fn from(r: Role) -> Self {
        match r {
            Role::Seller => Self::Seller,
            Role::Buyer => Self::Buyer,
            Role::Third => Self::Third,
            Role::Authorised => Self::Authorised,
        }
    }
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
    use ksef_core::sync::SyncError;
    for cause in e.chain() {
        // `SyncError` forwards `source()` through transparent variants, so classify it here.
        if let Some(s) = cause.downcast_ref::<SyncError>() {
            return if s.is_rate_limit() {
                ExitCode::from(4)
            } else if s.is_auth_failure() {
                ExitCode::from(3)
            } else {
                ExitCode::FAILURE
            };
        }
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
        Command::Sync(args) => local::sync(cli, args).await,
        Command::Invoices(InvoicesCommand::List(args)) => local::list(cli, args),
        Command::Invoices(InvoicesCommand::Get(args)) => local::get(cli, args),
        Command::Status => local::status(cli).await,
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
