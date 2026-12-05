//! `ksef sync`, `ksef invoices list|get` and `ksef status` (design §3).
//!
//! Only `sync` talks to KSeF. The other commands read the local store (ADR-0002). Seller-controlled
//! text is cleaned of control and bidi characters before it is printed to a terminal; `--json`
//! output carries the original strings, JSON-escaped.

use std::cell::Cell;
use std::collections::BTreeSet;
use std::path::PathBuf;

use anyhow::Context as _;
use ksef_core::auth::{self, AuthOptions};
use ksef_core::export::PartDownloader;
use ksef_core::fa;
use ksef_core::http::ApiClient;
use ksef_core::metadata::Summary;
use ksef_core::month::{self, Month, MonthReport};
use ksef_core::ratelimit::Budget;
use ksef_core::store::{IngestReport, JsonStore, Store, StoredInvoice, SyncState};
use ksef_core::sync::{self, RoleOutcome, RoleSummary, StartGap, SyncPlan};
use ksef_core::text::clean;
use ksef_core::{Profile, RateLimiter, Role, ksef_number, paths, token};
use serde::Serialize;

use crate::commands::{TRUNCATION_HINT, load_config};
use crate::{Cli, GetArgs, ListArgs, SyncArgs};

/// Cap for names in tables and in `invoices get`.
const NAME_CHARS: usize = 256;
/// Cap for names in list tables.
const TABLE_NAME_CHARS: usize = 32;

fn safe(s: Option<&str>, max: usize) -> String {
    s.map(|s| {
        let c = clean(s, max);
        if c.truncated {
            format!("{}…", c.text)
        } else {
            c.text
        }
    })
    .unwrap_or_default()
}

fn role_name(r: Role) -> &'static str {
    match r {
        Role::Seller => "seller",
        Role::Buyer => "buyer",
        Role::Third => "third",
        Role::Authorised => "authorised",
    }
}

fn roles_text(roles: &BTreeSet<Role>) -> String {
    roles
        .iter()
        .map(|r| role_name(*r))
        .collect::<Vec<_>>()
        .join(",")
}

fn ts(t: Option<jiff::Timestamp>) -> String {
    t.map_or_else(|| "–".to_owned(), |t| t.to_string())
}

fn open_store(profile: &Profile) -> anyhow::Result<(JsonStore, SyncState)> {
    let store = JsonStore::for_profile(profile)?;
    let state = store.sync_state()?;
    Ok((store, state))
}

fn print_start_gaps(gaps: &[StartGap], profile: &Profile, store: &JsonStore) {
    for g in gaps {
        eprintln!(
            "ksef: warning: role {} was first synced from {}; invoices stored in KSeF between {} and then are not in the local store (checkpoints win over an earlier sync_start). To download them, move {} away and sync again.",
            role_name(g.role),
            g.synced_from,
            profile.sync_start,
            store.dir().display()
        );
    }
}

// ---------------------------------------------------------------------------------------------
// ksef sync

#[derive(Serialize)]
struct RoleEntry {
    role: Role,
    #[serde(flatten)]
    summary: RoleSummary,
}

#[derive(Serialize)]
struct SyncOutput<'a> {
    profile: &'a str,
    environment: &'a str,
    nip: &'a str,
    authenticated: bool,
    roles: Vec<RoleEntry>,
    stored: IngestReport,
    start_gaps: Vec<StartGap>,
    month: Option<MonthReport>,
    month_warnings: Vec<String>,
}

fn print_role(role: Role, outcome: &RoleOutcome) {
    let name = role_name(role);
    match outcome {
        RoleOutcome::Skipped { last_run } => println!(
            "  {name:<11} skipped: last synced at {last_run}, less than 15 minutes ago (use --force to override)"
        ),
        RoleOutcome::Synced {
            exports,
            stored,
            checkpoint,
            hwm,
        } => println!(
            "  {name:<11} synced: {exports} export(s), {} new, {} replaced, {} unchanged; checkpoint {checkpoint}, HWM {}",
            stored.new,
            stored.replaced_xml,
            stored.unchanged,
            ts(*hwm)
        ),
        RoleOutcome::Stopped {
            exports,
            stored,
            checkpoint,
            error,
        } => println!(
            "  {name:<11} STOPPED after {exports} export(s) ({} new, {} replaced); checkpoint {}: {error}",
            stored.new,
            stored.replaced_xml,
            ts(*checkpoint)
        ),
        RoleOutcome::NotStarted => println!("  {name:<11} not started (an earlier role stopped)"),
    }
}

/// Warnings about how complete a copied month is.
fn month_warnings(
    m: Month,
    state: &SyncState,
    plan: &SyncPlan,
    stopped: bool,
    today: jiff::civil::Date,
) -> Vec<String> {
    let mut w = Vec::new();
    if stopped {
        w.push(format!(
            "the sync stopped before it finished, so {m} may be incomplete; run the same command again later to add the rest"
        ));
    }
    let covered_from = plan
        .roles
        .iter()
        .map(|r| {
            state
                .roles
                .get(r)
                .and_then(|s| s.sync_start)
                .unwrap_or(plan.sync_start)
        })
        .max()
        .unwrap_or(plan.sync_start);
    if m.first_day() < covered_from {
        w.push(format!(
            "the local store holds invoices stored in KSeF from {covered_from} on; invoices of {m} stored earlier are missing (set sync_start earlier for a new store)"
        ));
    }
    if m.last_day() >= today {
        w.push(format!(
            "{m} is not over yet; later invoices will appear in a later run"
        ));
    }
    w
}

/// `ksef sync [--role R]... [--force] [--month YYYY-MM --out DIR]`.
pub(crate) async fn sync(cli: &Cli, args: &SyncArgs) -> anyhow::Result<()> {
    let config = load_config()?;
    let profile = config.profile(cli.profile.as_deref())?;

    let mut plan = SyncPlan::for_profile(profile, args.force);
    if !args.roles.is_empty() {
        let mut roles: Vec<Role> = Vec::new();
        for r in args.roles.iter().map(|&r| Role::from(r)) {
            if !profile.roles.contains(&r) {
                anyhow::bail!(
                    "role {} is not configured for profile {:?} (roles = [{}])",
                    role_name(r),
                    profile.name,
                    profile
                        .roles
                        .iter()
                        .map(|r| role_name(*r))
                        .collect::<Vec<_>>()
                        .join(", ")
                );
            }
            if !roles.contains(&r) {
                roles.push(r);
            }
        }
        plan.roles = roles;
    }

    let store = JsonStore::for_profile(profile)?;
    let limiter = RateLimiter::for_profile(&profile.name)?;
    let api = ApiClient::new(profile.environment, limiter)?;
    let parts = PartDownloader::new(profile.environment)?;

    let truncated_token = Cell::new(false);
    let result = sync::run(&api, &parts, &store, &plan, || async {
        let token = token::read_token(profile)?;
        truncated_token.set(token::hints(&token).looks_truncated);
        let session = auth::authenticate(
            &api,
            &profile.nip,
            &token,
            AuthOptions {
                bind_ip: profile.bind_ip,
                ..AuthOptions::default()
            },
        )
        .await?;
        drop(token);
        Ok(session)
    })
    .await;
    let report = match result {
        Ok(r) => r,
        Err(e) => {
            let mut context = format!(
                "sync of profile {:?} ({}, NIP {}) failed",
                profile.name, profile.environment, profile.nip
            );
            if e.is_auth_failure() && truncated_token.get() {
                context.push_str(&format!(". Likely cause: {TRUNCATION_HINT}"));
            }
            if args.month.is_some() {
                context.push_str("; nothing was copied");
            }
            return Err(anyhow::Error::new(e).context(context));
        }
    };

    let state = store.sync_state()?;
    let gaps = sync::start_gaps(&state, &plan.roles, profile.sync_start);
    let stopped = report.error().is_some();

    let (month_report, warnings) = match (args.month, &args.out) {
        (Some(m), Some(out)) => {
            let invoices = store.invoices()?;
            let roles: Vec<Role> = plan.roles.clone();
            let r = month::copy_month(&invoices, store.dir(), m, &roles, out)
                .with_context(|| format!("cannot copy {m} to {}", out.display()))?;
            // Month boundaries are in Europe/Warsaw (design §3).
            let today = jiff::Timestamp::now()
                .in_tz("Europe/Warsaw")
                .map_or_else(|_| jiff::ZonedDateTime::now().date(), |z| z.date());
            (Some(r), month_warnings(m, &state, &plan, stopped, today))
        }
        _ => (None, Vec::new()),
    };

    if cli.json {
        let out = SyncOutput {
            profile: &profile.name,
            environment: profile.environment.as_str(),
            nip: profile.nip.as_str(),
            authenticated: report.authenticated,
            roles: report
                .roles
                .iter()
                .map(|(role, o)| RoleEntry {
                    role: *role,
                    summary: RoleSummary::from(o),
                })
                .collect(),
            stored: report.stored(),
            start_gaps: gaps.clone(),
            month: month_report.clone(),
            month_warnings: warnings.clone(),
        };
        println!("{}", serde_json::to_string_pretty(&out)?);
    } else {
        println!(
            "Sync of profile {} ({}, NIP {}):",
            profile.name, profile.environment, profile.nip
        );
        for (role, o) in &report.roles {
            print_role(*role, o);
        }
        let total = report.stored();
        println!(
            "Stored: {} new, {} replaced, {} unchanged. Store: {}",
            total.new,
            total.replaced_xml,
            total.unchanged,
            store.dir().display()
        );
        if let Some(r) = &month_report {
            println!(
                "Copied {} invoice(s) issued in {} to {}: {} new, {} replaced, {} unchanged{}",
                r.invoices,
                r.month,
                r.out_dir.display(),
                r.new,
                r.replaced,
                r.unchanged,
                if r.metadata_written {
                    format!(", {} written", month::METADATA_FILE)
                } else {
                    String::new()
                }
            );
            for n in &r.replaced_files {
                println!("  replaced {n}.xml (its content differed from the store)");
            }
        }
    }
    if !cli.json {
        print_start_gaps(&gaps, profile, &store);
        for w in &warnings {
            eprintln!("ksef: warning: {w}");
        }
    }

    // Exit with the error that stopped the sync, after everything was reported.
    if let Some(error) = report.roles.into_iter().find_map(|(_, o)| match o {
        RoleOutcome::Stopped { error, .. } => Some(error),
        _ => None,
    }) {
        return Err(
            anyhow::Error::new(error).context("the sync stopped; everything stored so far is kept")
        );
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// ksef invoices list

#[derive(Serialize)]
struct ListedInvoice {
    #[serde(flatten)]
    summary: Summary,
    roles: BTreeSet<Role>,
    xml_path: PathBuf,
}

fn no_sync_yet(profile: &Profile) {
    eprintln!(
        "ksef: profile {:?} has not been synced yet; run `ksef --profile {} sync` first (KSeF is never queried on demand)",
        profile.name, profile.name
    );
}

/// `ksef invoices list [--from D] [--to D] [--role R] [--seller-nip N]`.
pub(crate) fn list(cli: &Cli, args: &ListArgs) -> anyhow::Result<()> {
    let config = load_config()?;
    let profile = config.profile(cli.profile.as_deref())?;
    let (store, state) = open_store(profile)?;
    let invoices = store.invoices()?;
    if state.roles.is_empty() && invoices.is_empty() {
        no_sync_yet(profile);
        if cli.json {
            println!("[]");
        }
        return Ok(());
    }
    if let (Some(from), Some(to)) = (args.from, args.to)
        && from > to
    {
        anyhow::bail!("--from {from} is after --to {to}");
    }
    let role = args.role.map(Role::from);
    let mut rows = Vec::new();
    for inv in invoices {
        if args.from.is_some_and(|d| inv.issue_date < d)
            || args.to.is_some_and(|d| inv.issue_date > d)
            || role.is_some_and(|r| !inv.roles.contains(&r))
        {
            continue;
        }
        let summary = inv.summary()?;
        if let Some(nip) = &args.seller_nip
            && summary.seller_nip.as_deref() != Some(nip.trim())
        {
            continue;
        }
        rows.push(ListedInvoice {
            summary,
            roles: inv.roles,
            xml_path: inv.xml_path,
        });
    }
    rows.sort_by(|a, b| {
        (a.summary.issue_date, &a.summary.ksef_number)
            .cmp(&(b.summary.issue_date, &b.summary.ksef_number))
    });

    if cli.json {
        println!("{}", serde_json::to_string_pretty(&rows)?);
        return Ok(());
    }
    if rows.is_empty() {
        println!("No invoices match.");
        return Ok(());
    }
    println!(
        "{:<10}  {:<36}  {:<24}  {:<10}  {:<32}  {:>14}  {:<3}  {:<6}  ROLES",
        "ISSUED", "KSEF NUMBER", "NUMBER", "SELLER NIP", "SELLER", "GROSS", "CUR", "TYPE"
    );
    for r in &rows {
        let s = &r.summary;
        println!(
            "{:<10}  {:<36}  {:<24}  {:<10}  {:<32}  {:>14}  {:<3}  {:<6}  {}",
            s.issue_date,
            s.ksef_number,
            safe(s.invoice_number.as_deref(), 24),
            safe(s.seller_nip.as_deref(), 10),
            safe(s.seller_name.as_deref(), TABLE_NAME_CHARS - 1),
            safe(s.gross_amount.as_deref(), 14),
            safe(s.currency.as_deref(), 3),
            safe(s.invoice_type.as_deref(), 6),
            roles_text(&r.roles)
        );
    }
    println!("{} invoice(s).", rows.len());
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// ksef invoices get

#[derive(Serialize)]
struct GetOutput {
    #[serde(flatten)]
    summary: Summary,
    roles: BTreeSet<Role>,
    xml_path: PathBuf,
    details: Option<fa::Invoice>,
    details_error: Option<String>,
    written_to: Option<PathBuf>,
}

fn party_id_text(id: Option<&fa::PartyId>) -> String {
    match id {
        Some(fa::PartyId::Nip { value }) => format!("NIP {}", safe(Some(value), 64)),
        Some(fa::PartyId::InternalId { value }) => format!("internal ID {}", safe(Some(value), 64)),
        Some(fa::PartyId::VatUe {
            country_code,
            value,
        }) => format!(
            "EU VAT {}{}",
            safe(Some(country_code), 4),
            safe(Some(value), 64)
        ),
        Some(fa::PartyId::Other {
            country_code,
            value,
        }) => format!(
            "ID {} {}",
            safe(country_code.as_deref(), 4),
            safe(Some(value), 64)
        ),
        Some(fa::PartyId::None) => "no identifier".to_owned(),
        None => "–".to_owned(),
    }
}

fn print_party(label: &str, p: Option<&fa::Party>) {
    if let Some(p) = p {
        println!(
            "{label:<15} {} – {}{}",
            party_id_text(p.id.as_ref()),
            safe(p.name.as_deref(), NAME_CHARS),
            p.country
                .as_deref()
                .map(|c| format!(" ({})", safe(Some(c), 4)))
                .unwrap_or_default()
        );
    }
}

fn print_details(d: &fa::Invoice) {
    println!("Schema:         {}", d.schema.system_code());
    println!("Kind:           {}", safe(d.kind.as_deref(), 16));
    print_party("Seller:", d.seller.as_ref());
    print_party("Buyer:", d.buyer.as_ref());
    for t in &d.third_parties {
        print_party(
            &format!("Third ({}):", safe(t.role.as_deref(), 4)),
            Some(&t.party),
        );
    }
    for a in &d.amounts {
        println!(
            "{:<15} {}",
            format!("{}:", a.field),
            safe(Some(&a.value), 32)
        );
    }
    println!(
        "Gross (P_15):   {} {}",
        safe(d.gross_total.as_deref(), 32),
        safe(d.currency.as_deref(), 3)
    );
    if let Some(p) = &d.payment {
        println!(
            "Payment:        {}{}{}",
            if p.paid { "paid" } else { "not marked paid" },
            p.paid_on
                .as_deref()
                .map(|d| format!(" on {}", safe(Some(d), 10)))
                .unwrap_or_default(),
            if p.due_dates.is_empty() {
                String::new()
            } else {
                format!(
                    ", due {}",
                    p.due_dates
                        .iter()
                        .map(|d| safe(Some(d), 10))
                        .collect::<Vec<_>>()
                        .join(", ")
                )
            }
        );
        for a in &p.bank_accounts {
            println!("Bank account:   {}", safe(Some(a), 64));
        }
    }
    if let Some(c) = &d.correction {
        println!("Correction:     {}", safe(c.reason.as_deref(), NAME_CHARS));
        for k in &c.corrected {
            println!(
                "  corrects {} of {}{}",
                safe(k.number.as_deref(), 64),
                safe(k.issue_date.as_deref(), 10),
                k.ksef_number
                    .as_deref()
                    .map(|n| format!(" (KSeF {})", safe(Some(n), 40)))
                    .unwrap_or_default()
            );
        }
    }
    println!("Lines:          {}", d.line_count);
    if let Some(lines) = &d.lines {
        for l in lines {
            println!(
                "  {:>3}. {} | {} {} × {} = {} net{} | VAT {}",
                safe(l.number.as_deref(), 6),
                safe(l.name.as_deref(), NAME_CHARS),
                safe(l.quantity.as_deref(), 16),
                safe(l.unit.as_deref(), 16),
                safe(l.unit_net_price.as_deref(), 20),
                safe(l.net_value.as_deref(), 20),
                l.gross_value
                    .as_deref()
                    .map(|g| format!(" / {} gross", safe(Some(g), 20)))
                    .unwrap_or_default(),
                safe(l.vat_rate.as_deref(), 8)
            );
        }
        if d.lines_truncated {
            println!("  … only the first {} lines are shown", fa::MAX_LINES);
        }
    }
}

/// `ksef invoices get <ksefNumber> [-o FILE] [--lines]`.
pub(crate) fn get(cli: &Cli, args: &GetArgs) -> anyhow::Result<()> {
    let number = args.ksef_number.trim();
    if !ksef_number::is_valid(number) {
        anyhow::bail!("{:?} is not a valid KSeF number", args.ksef_number);
    }
    let config = load_config()?;
    let profile = config.profile(cli.profile.as_deref())?;
    let (store, state) = open_store(profile)?;
    let Some(inv): Option<StoredInvoice> = store
        .invoices()?
        .into_iter()
        .find(|i| i.ksef_number == number)
    else {
        if state.roles.is_empty() {
            no_sync_yet(profile);
        }
        anyhow::bail!(
            "invoice {number} is not in the local store of profile {:?}; run `ksef --profile {} sync` (KSeF is never queried on demand)",
            profile.name,
            profile.name
        );
    };
    let summary = inv.summary()?;
    let (details, details_error) = match inv.details(args.lines) {
        Ok(d) => (Some(d), None),
        Err(e) => (None, Some(e.to_string())),
    };
    let written_to = match &args.output {
        Some(path) => {
            let xml = std::fs::read(&inv.xml_path)
                .with_context(|| format!("cannot read {}", inv.xml_path.display()))?;
            if path.is_dir() {
                anyhow::bail!("{} is a directory; give a file name", path.display());
            }
            paths::write_atomic(path, &xml)
                .with_context(|| format!("cannot write {}", path.display()))?;
            Some(path.clone())
        }
        None => None,
    };

    if cli.json {
        let out = GetOutput {
            summary,
            roles: inv.roles,
            xml_path: inv.xml_path,
            details,
            details_error,
            written_to,
        };
        println!("{}", serde_json::to_string_pretty(&out)?);
        return Ok(());
    }
    println!("KSeF number:    {}", summary.ksef_number);
    println!(
        "Number:         {}",
        safe(summary.invoice_number.as_deref(), NAME_CHARS)
    );
    println!("Issued:         {}", summary.issue_date);
    println!(
        "Type (KSeF):    {} ({})",
        safe(summary.invoice_type.as_deref(), 16),
        safe(summary.form.as_deref(), 16)
    );
    println!("Roles:          {}", roles_text(&inv.roles));
    println!("Stored in KSeF: {}", ts(summary.permanent_storage_date));
    println!("XML:            {}", inv.xml_path.display());
    match (&details, &details_error) {
        (Some(d), _) => print_details(d),
        (None, Some(e)) => {
            println!(
                "Seller:         NIP {} – {}",
                safe(summary.seller_nip.as_deref(), 10),
                safe(summary.seller_name.as_deref(), NAME_CHARS)
            );
            println!(
                "Gross:          {} {}",
                safe(summary.gross_amount.as_deref(), 32),
                safe(summary.currency.as_deref(), 3)
            );
            eprintln!("ksef: warning: invoice details unavailable: {e}");
        }
        (None, None) => {}
    }
    if let Some(p) = &written_to {
        println!("Wrote the XML to {}", p.display());
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// ksef status

#[derive(Serialize)]
struct RoleStatus {
    role: Role,
    configured: bool,
    invoices: usize,
    synced_from: Option<jiff::civil::Date>,
    checkpoint: Option<jiff::Timestamp>,
    last_run: Option<jiff::Timestamp>,
    last_hwm: Option<jiff::Timestamp>,
    next_sync_allowed: Option<jiff::Timestamp>,
}

#[derive(Serialize)]
struct StatusOutput<'a> {
    profile: &'a str,
    environment: &'a str,
    nip: &'a str,
    sync_start: jiff::civil::Date,
    store_dir: PathBuf,
    invoices: usize,
    first_issue_date: Option<jiff::civil::Date>,
    last_issue_date: Option<jiff::civil::Date>,
    roles: Vec<RoleStatus>,
    start_gaps: Vec<StartGap>,
    rate_budget: Vec<Budget>,
    rate_state_file: PathBuf,
}

/// `ksef status`: store statistics, checkpoints and rate budget, without any network call.
pub(crate) async fn status(cli: &Cli) -> anyhow::Result<()> {
    let config = load_config()?;
    let profile = config.profile(cli.profile.as_deref())?;
    let (store, state) = open_store(profile)?;
    let invoices = store.invoices()?;
    let limiter = RateLimiter::for_profile(&profile.name)?;
    let rate_budget = limiter.budget().await?;
    let now = jiff::Timestamp::now();

    let roles: Vec<RoleStatus> = Role::ALL
        .iter()
        .filter(|r| profile.roles.contains(r) || state.roles.contains_key(r))
        .map(|&role| {
            let s = state.roles.get(&role).cloned().unwrap_or_default();
            let next = s
                .last_run
                .map(|t| t + sync::MIN_INTERVAL)
                .filter(|&t| t > now);
            RoleStatus {
                role,
                configured: profile.roles.contains(&role),
                invoices: invoices.iter().filter(|i| i.roles.contains(&role)).count(),
                synced_from: s.sync_start,
                checkpoint: s.checkpoint,
                last_run: s.last_run,
                last_hwm: s.last_hwm,
                next_sync_allowed: next,
            }
        })
        .collect();
    let out = StatusOutput {
        profile: &profile.name,
        environment: profile.environment.as_str(),
        nip: profile.nip.as_str(),
        sync_start: profile.sync_start,
        store_dir: store.dir().to_owned(),
        invoices: invoices.len(),
        first_issue_date: invoices.iter().map(|i| i.issue_date).min(),
        last_issue_date: invoices.iter().map(|i| i.issue_date).max(),
        roles,
        start_gaps: sync::start_gaps(&state, &profile.roles, profile.sync_start),
        rate_budget,
        rate_state_file: limiter.state_path().to_owned(),
    };

    if cli.json {
        println!("{}", serde_json::to_string_pretty(&out)?);
        return Ok(());
    }
    println!(
        "Profile:     {} ({}, NIP {})",
        out.profile, out.environment, out.nip
    );
    println!("Store:       {}", out.store_dir.display());
    match (out.first_issue_date, out.last_issue_date) {
        (Some(a), Some(b)) => println!("Invoices:    {} (issued {a} to {b})", out.invoices),
        _ => println!("Invoices:    0"),
    }
    println!("Sync start:  {}", out.sync_start);
    if state.roles.is_empty() {
        println!("Not synced yet; run `ksef --profile {} sync`.", out.profile);
    }
    println!(
        "{:<11} {:>8}  {:<10}  {:<32}  {:<32}  LAST HWM",
        "ROLE", "INVOICES", "FROM", "CHECKPOINT", "LAST SYNC"
    );
    for r in &out.roles {
        println!(
            "{:<11} {:>8}  {:<10}  {:<32}  {:<32}  {}{}{}",
            role_name(r.role),
            r.invoices,
            r.synced_from
                .map_or_else(|| "–".to_owned(), |d| d.to_string()),
            ts(r.checkpoint),
            ts(r.last_run),
            ts(r.last_hwm),
            if r.configured {
                ""
            } else {
                "  (not configured)"
            },
            r.next_sync_allowed
                .map(|t| format!("  next sync from {t}"))
                .unwrap_or_default()
        );
    }
    println!("Rate budget used in the last hour (all processes of this profile):");
    for b in &out.rate_budget {
        let limit = b
            .per_hour
            .map_or_else(|| "no limit".to_owned(), |h| h.to_string());
        let next = b
            .next_slot
            .map(|t| format!(", next slot at {t}"))
            .unwrap_or_default();
        println!("  {:<20} {} of {limit}{next}", b.group, b.used_last_hour);
    }
    print_start_gaps(&out.start_gaps, profile, &store);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn state_with(role: Role, from: jiff::civil::Date) -> SyncState {
        let mut roles = std::collections::BTreeMap::new();
        roles.insert(
            role,
            ksef_core::store::RoleState {
                sync_start: Some(from),
                ..Default::default()
            },
        );
        SyncState {
            version: 1,
            nip: "6772381519".into(),
            environment: ksef_core::Environment::Test,
            roles,
        }
    }

    fn plan(roles: &[Role], start: jiff::civil::Date) -> SyncPlan {
        SyncPlan {
            roles: roles.to_vec(),
            sync_start: start,
            force: false,
        }
    }

    #[test]
    fn month_warnings_cover_stops_gaps_and_open_months() {
        let m: Month = "2026-11".parse().expect("month");
        let feb = jiff::civil::date(2026, 2, 1);
        let dec = jiff::civil::date(2026, 12, 5);
        let st = state_with(Role::Buyer, feb);
        assert!(month_warnings(m, &st, &plan(&[Role::Buyer], feb), false, dec).is_empty());
        assert_eq!(
            month_warnings(m, &st, &plan(&[Role::Buyer], feb), true, dec).len(),
            1
        );
        // The buyer role was first synced from 2026-11-15: early November is not covered.
        let st = state_with(Role::Buyer, jiff::civil::date(2026, 11, 15));
        let w = month_warnings(m, &st, &plan(&[Role::Buyer], feb), false, dec);
        assert!(w[0].contains("2026-11-15"), "{w:?}");
        // The month is still running.
        let w = month_warnings(
            m,
            &state_with(Role::Buyer, feb),
            &plan(&[Role::Buyer], feb),
            false,
            jiff::civil::date(2026, 11, 20),
        );
        assert!(w[0].contains("not over"), "{w:?}");
    }

    #[test]
    fn safe_text_strips_escapes_and_marks_truncation() {
        assert_eq!(safe(Some("A\u{1b}[2J\u{202e}B"), 10), "A[2JB");
        assert_eq!(safe(Some("abcdef"), 3), "abc…");
        assert_eq!(safe(None, 3), "");
    }
}
