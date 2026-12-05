//! Implementations of the CLI commands.

use anyhow::Context as _;
use ksef_core::auth::{self, AuthOptions, Credential};
use ksef_core::http::ApiClient;
use ksef_core::limits::{self, LimitValues};
use ksef_core::ratelimit::Budget;
use ksef_core::{Config, Credentials, RateLimiter, TokenSource, token};
use serde::Serialize;

use crate::Cli;

pub(crate) use ksef_core::token::TRUNCATION_HINT;

pub(crate) fn load_config() -> anyhow::Result<Config> {
    let path = Config::default_path()?;
    Ok(Config::load(&path)?)
}

fn source_kind(source: &TokenSource) -> String {
    match source {
        TokenSource::Keychain { service, account } => format!(
            "keychain (service {}, account {})",
            service.as_deref().unwrap_or("?"),
            account.as_deref().unwrap_or("?")
        ),
        TokenSource::Command(argv) => format!(
            "command ({})",
            argv.first().map(String::as_str).unwrap_or("?")
        ),
    }
}

#[derive(Serialize)]
struct XadesSummary {
    certificate: String,
    private_key: String,
    key_password_source: String,
    subject_identifier: &'static str,
}

/// Whole days from today until `t` (negative once it has passed).
fn days_until(t: jiff::Timestamp) -> i64 {
    jiff::Timestamp::now().duration_until(t).as_secs() / 86_400
}

fn days_text(n: i64) -> String {
    if n == 1 {
        "1 day".to_owned()
    } else {
        format!("{n} days")
    }
}

/// Warns when the key file can be read by group or others (it is encrypted, but still).
fn key_file_mode_warning(path: &std::path::Path) -> Option<String> {
    use std::os::unix::fs::PermissionsExt as _;
    let mode = std::fs::metadata(path).ok()?.permissions().mode();
    (mode & 0o077 != 0).then(|| {
        format!(
            "{} is readable by others; run `chmod 600` on it",
            path.display()
        )
    })
}

#[derive(Serialize)]
struct ProfileSummary<'a> {
    name: &'a str,
    environment: &'a str,
    nip: &'a str,
    roles: Vec<&'static str>,
    sync_start: String,
    auth: &'static str,
    token_source: Option<String>,
    xades: Option<XadesSummary>,
    bind_ip: bool,
}

#[derive(Serialize)]
struct CertificateReport {
    subject: String,
    issuer: String,
    key: String,
    fingerprint_sha256: String,
    not_before: String,
    not_after: String,
    days_left: Option<i64>,
}

#[derive(Serialize)]
struct ConfigReport<'a> {
    path: String,
    default_profile: Option<&'a str>,
    profiles: Vec<ProfileSummary<'a>>,
    checked_profile: Option<&'a str>,
    token_length: Option<usize>,
    token_nip_matches: Option<bool>,
    token_looks_truncated: Option<bool>,
    certificate: Option<CertificateReport>,
    warnings: Vec<String>,
}

/// `ksef config check`: validates the file and, for the selected profile, reads the token once.
pub(crate) fn config_check(cli: &Cli) -> anyhow::Result<()> {
    let config = load_config()?;
    let profiles: Vec<ProfileSummary<'_>> = config
        .profiles
        .values()
        .map(|p| ProfileSummary {
            name: &p.name,
            environment: p.environment.as_str(),
            nip: p.nip.as_str(),
            roles: p.roles.iter().map(|r| r.api_subject_type()).collect(),
            sync_start: p.sync_start.to_string(),
            auth: match &p.credentials {
                Credentials::Token(_) => "token",
                Credentials::Xades(_) => "xades",
            },
            token_source: match &p.credentials {
                Credentials::Token(source) => Some(source_kind(source)),
                Credentials::Xades(_) => None,
            },
            xades: match &p.credentials {
                Credentials::Token(_) => None,
                Credentials::Xades(x) => Some(XadesSummary {
                    certificate: x.certificate.display().to_string(),
                    private_key: x.private_key.display().to_string(),
                    key_password_source: source_kind(&x.key_password_source),
                    subject_identifier: x.subject_identifier.as_xml(),
                }),
            },
            bind_ip: p.bind_ip,
        })
        .collect();

    let selected = cli.profile.as_deref().or(config.default_profile.as_deref());
    let mut token_length = None;
    let mut token_nip_matches = None;
    let mut token_looks_truncated = None;
    let mut certificate = None;
    let mut warnings = Vec::new();
    if let Some(name) = selected {
        let profile = config.profile(Some(name))?;
        let credential = Credential::load(profile)
            .with_context(|| format!("profile {name:?}: cannot load the credentials"))?;
        match &credential {
            Credential::Token(token) => {
                let hints = token::hints(token);
                token_length = Some(token.len());
                token_nip_matches = hints.nip.map(|n| n == profile.nip.as_str());
                token_looks_truncated = Some(hints.looks_truncated);
            }
            Credential::Xades { credential: c, .. } => {
                let days_left = Some(days_until(c.not_after()));
                if days_left.is_some_and(|d| d < 0) {
                    warnings.push("the certificate has expired".to_owned());
                } else if c.not_before() > jiff::Timestamp::now() {
                    warnings.push(format!(
                        "the certificate is valid only from {}",
                        c.not_before()
                    ));
                }
                if let Credentials::Xades(x) = &profile.credentials
                    && let Some(w) = key_file_mode_warning(&x.private_key)
                {
                    warnings.push(w);
                }
                certificate = Some(CertificateReport {
                    subject: c.subject().to_owned(),
                    issuer: c.issuer().to_owned(),
                    key: c.key_algorithm(),
                    fingerprint_sha256: c.fingerprint(),
                    not_before: c.not_before().to_string(),
                    not_after: c.not_after().to_string(),
                    days_left,
                });
            }
        }
    }

    let report = ConfigReport {
        path: config.path.display().to_string(),
        default_profile: config.default_profile.as_deref(),
        profiles,
        checked_profile: selected,
        token_length,
        token_nip_matches,
        token_looks_truncated,
        certificate,
        warnings,
    };
    if cli.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!("Configuration: {} (OK)", report.path);
        for p in &report.profiles {
            let default = if Some(p.name) == report.default_profile {
                " (default)"
            } else {
                ""
            };
            let auth = match (&p.token_source, &p.xades) {
                (_, Some(x)) => format!(
                    "certificate {} (key password from {})",
                    x.certificate, x.key_password_source
                ),
                (Some(t), None) => format!("token from {t}"),
                (None, None) => String::new(),
            };
            println!(
                "  {}{default}: {} NIP {}, roles {}, sync from {}, {auth}{}",
                p.name,
                p.environment,
                p.nip,
                p.roles.join(","),
                p.sync_start,
                if p.bind_ip { ", IP-bound" } else { "" }
            );
        }
        if let (Some(name), Some(c)) = (report.checked_profile, &report.certificate) {
            println!("Certificate for {name}: OK (key decrypted, matches the certificate)");
            println!("  Subject:     {}", c.subject);
            println!("  Issuer:      {}", c.issuer);
            println!("  Key:         {}", c.key);
            println!("  SHA-256:     {}", c.fingerprint_sha256);
            println!("  Valid:       {} to {}", c.not_before, c.not_after);
        }
        for w in &report.warnings {
            println!("WARNING: {w}");
        }
        if let (Some(name), Some(len)) = (report.checked_profile, report.token_length) {
            println!("Token for {name}: OK ({len} characters, value not shown)");
            match report.token_nip_matches {
                Some(true) => println!("Token NIP matches the profile."),
                Some(false) => println!("WARNING: the token was generated for a different NIP."),
                None => {}
            }
            if report.token_looks_truncated == Some(true) {
                println!("WARNING: {TRUNCATION_HINT}");
            }
        }
    }
    if report.token_nip_matches == Some(false) {
        anyhow::bail!("the token does not belong to the profile's NIP");
    }
    Ok(())
}

#[derive(Serialize)]
struct AuthReport<'a> {
    profile: &'a str,
    environment: &'a str,
    base_url: &'a str,
    nip: &'a str,
    authenticated: bool,
    method: Option<String>,
    reference_number: String,
    client_ip: String,
    ip_bound: bool,
    access_valid_until: String,
    refresh_valid_until: String,
    token_expires_on: Option<String>,
    token_days_left: Option<i32>,
    certificate_not_after: Option<String>,
    certificate_days_left: Option<i64>,
    rate_limits: std::collections::BTreeMap<String, LimitValues>,
    rate_budget: Vec<Budget>,
    rate_state_file: String,
}

/// `ksef auth check`: authenticates and reports, without reading any invoice.
pub(crate) async fn auth_check(cli: &Cli) -> anyhow::Result<()> {
    let config = load_config()?;
    let profile = config.profile(cli.profile.as_deref())?;
    let credential = Credential::load(profile)
        .with_context(|| format!("profile {:?}: cannot load the credentials", profile.name))?;
    let hints = credential.token_hints().unwrap_or_default();
    let today = jiff::ZonedDateTime::now().date();
    let days_left = hints
        .expires_on
        .and_then(|d| today.until(d).ok())
        .map(|span| span.get_days());
    let certificate_not_after = match &credential {
        Credential::Xades { credential: c, .. } => Some(c.not_after()),
        Credential::Token(_) => None,
    };
    let certificate_days_left = certificate_not_after.map(days_until);

    let limiter = RateLimiter::for_profile(&profile.name)?;
    let api = ApiClient::new(profile.environment, limiter)?;
    let session = auth::authenticate_with(
        &api,
        &profile.nip,
        &credential,
        AuthOptions {
            bind_ip: profile.bind_ip,
            ..AuthOptions::default()
        },
    )
    .await
    .with_context(|| {
        let mut msg = format!(
            "authentication failed for profile {:?} ({}, NIP {})",
            profile.name, profile.environment, profile.nip
        );
        if hints.looks_truncated {
            msg.push_str(&format!(". Likely cause: {TRUNCATION_HINT}"));
        }
        msg
    })?;
    drop(credential);
    // An authenticated call: proves the access token (and IP binding, if on) works.
    let all_limits = limits::fetch(&api, &session)
        .await
        .context("authenticated, but the first API call with the access token failed")?;
    let rate_limits = all_limits
        .into_iter()
        .filter(|(k, _)| limits::READ_GROUPS.contains(&k.as_str()))
        .collect();
    let rate_budget = api.limiter().budget().await?;

    let report = AuthReport {
        profile: &profile.name,
        environment: profile.environment.as_str(),
        base_url: api.base_url(),
        nip: profile.nip.as_str(),
        authenticated: true,
        method: session.method.clone(),
        reference_number: session.reference_number.clone(),
        client_ip: session.client_ip.clone(),
        ip_bound: session.ip_bound,
        access_valid_until: session.access_valid_until.to_string(),
        refresh_valid_until: session.refresh_valid_until.to_string(),
        token_expires_on: hints.expires_on.map(|d| d.to_string()),
        token_days_left: days_left,
        certificate_not_after: certificate_not_after.map(|t| t.to_string()),
        certificate_days_left,
        rate_limits,
        rate_budget,
        rate_state_file: api.limiter().state_path().display().to_string(),
    };
    if cli.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!("Profile:        {}", report.profile);
        println!(
            "Environment:    {} ({})",
            report.environment, report.base_url
        );
        println!("NIP:            {}", report.nip);
        println!(
            "Authenticated:  yes{} – reference {}",
            report
                .method
                .as_ref()
                .map(|m| format!(" ({m})"))
                .unwrap_or_default(),
            report.reference_number
        );
        println!(
            "Client IP:      {} (access token IP-bound: {})",
            report.client_ip,
            if report.ip_bound { "yes" } else { "no" }
        );
        println!("Access token:   valid until {}", report.access_valid_until);
        println!("Refresh token:  valid until {}", report.refresh_valid_until);
        match (
            &report.certificate_not_after,
            &report.token_expires_on,
            report.token_days_left,
        ) {
            (Some(t), _, _) => println!(
                "Certificate:    valid until {t} ({} left)",
                days_text(report.certificate_days_left.unwrap_or_default())
            ),
            (None, Some(d), Some(n)) => {
                println!("KSeF token:     expires on {d} ({n} days left)");
            }
            _ => println!("KSeF token:     no expiry date encoded (generated before 2027)"),
        }
        println!("Read limits (per second / minute / hour):");
        for (group, l) in &report.rate_limits {
            println!(
                "  {group:<20} {} / {} / {}",
                l.per_second, l.per_minute, l.per_hour
            );
        }
        println!("Budget used in the last hour (all processes of this profile):");
        for b in &report.rate_budget {
            let limit = b
                .per_hour
                .map_or_else(|| "no limit".to_owned(), |h| h.to_string());
            let next = b
                .next_slot
                .map(|t| format!(", next slot at {t}"))
                .unwrap_or_default();
            println!("  {:<20} {} of {limit}{next}", b.group, b.used_last_hour);
        }
    }
    if let Some(n) = days_left
        && n <= 30
    {
        eprintln!(
            "ksef: warning: the KSeF token expires in {n} days; generate a new one in Aplikacja Podatnika"
        );
    }
    if let Some(n) = certificate_days_left
        && n <= 30
    {
        eprintln!(
            "ksef: warning: the KSeF certificate expires in {}; request a new one in Aplikacja Podatnika",
            days_text(n)
        );
    }
    Ok(())
}
