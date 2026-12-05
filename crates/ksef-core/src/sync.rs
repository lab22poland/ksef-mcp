//! Incremental sync engine (design §2.7, ADR-0003).
//!
//! Per role: export by `PermanentStorage` date from the saved checkpoint, restricted to the HWM,
//! store the package, then advance the checkpoint:
//! - truncated package → `lastPermanentStorageDate` (the next package overlaps; the store dedups);
//! - complete package of a bounded backfill window → `min(to, permanentStorageHwmDate)`;
//!   only an HWM before `to` means the role has caught up (KSeF caps the HWM at `to`, ADR-0015);
//! - complete package of the open final window → `permanentStorageHwmDate`; done.
//!
//! The API accepts at most 100 days per `dateRange` (UTC), so a backfill from `sync_start` runs in
//! windows of [`WINDOW`]. The checkpoint is saved only after the package is stored. A role synced
//! less than [`MIN_INTERVAL`] ago is skipped unless forced (MF recommendation). A used-up rate
//! budget stops the sync cleanly with all checkpoints kept, so a rerun resumes.

use std::future::Future;

use serde::Serialize;

use crate::auth::{AuthError, Session};
use crate::export::{self, ExportError, ExportOutcome, ExportWindow, PartDownloader};
use crate::http::ApiClient;
use crate::store::{IngestReport, RoleState, Store, StoreError, SyncState};
use crate::{Profile, Role, limits};

/// Length of a backfill window. The API allows 100 days; one day of headroom.
pub const WINDOW: jiff::SignedDuration = jiff::SignedDuration::from_hours(99 * 24);
/// Minimum time between two syncs of one role (MF: 15 minutes per subject type).
pub const MIN_INTERVAL: jiff::SignedDuration = jiff::SignedDuration::from_mins(15);
/// Time zone of `sync_start` dates.
const SYNC_START_TZ: &str = "Europe/Warsaw";

/// Errors that stop a sync.
#[derive(Debug, thiserror::Error)]
pub enum SyncError {
    /// Reading or writing the local store failed.
    #[error(transparent)]
    Store(Box<StoreError>),
    /// The token, or the certificate and its key, could not be loaded.
    #[error(transparent)]
    Credential(#[from] crate::auth::CredentialError),
    /// Authentication failed.
    #[error(transparent)]
    Auth(#[from] AuthError),
    /// An export failed.
    #[error(transparent)]
    Export(Box<ExportError>),
    /// KSeF returned dates that would not move the checkpoint forward.
    #[error("{0}")]
    Checkpoint(String),
    /// `sync_start` cannot be placed in the Europe/Warsaw time zone.
    #[error("cannot convert sync_start {date} to a timestamp: {message}")]
    SyncStart {
        /// The configured date.
        date: jiff::civil::Date,
        /// Why.
        message: String,
    },
}

impl From<StoreError> for SyncError {
    fn from(e: StoreError) -> Self {
        Self::Store(Box::new(e))
    }
}

impl From<ExportError> for SyncError {
    fn from(e: ExportError) -> Self {
        Self::Export(Box::new(e))
    }
}

impl SyncError {
    /// Whether the error means the request budget is used up (a 429, or the local limiter refused).
    #[must_use]
    pub fn is_rate_limit(&self) -> bool {
        match self {
            Self::Export(e) => match &**e {
                ExportError::Api(a) | ExportError::Auth(AuthError::Api(a)) => a.is_rate_limit(),
                _ => false,
            },
            Self::Auth(AuthError::Api(a)) => a.is_rate_limit(),
            _ => false,
        }
    }

    /// Whether authentication (or refreshing the access token) failed, other than by the rate
    /// budget (CLI exit code 3).
    #[must_use]
    pub fn is_auth_failure(&self) -> bool {
        let auth = matches!(self, Self::Auth(_))
            || matches!(self, Self::Export(e) if matches!(&**e, ExportError::Auth(_)));
        auth && !self.is_rate_limit()
    }
}

/// What to sync.
#[derive(Debug, Clone)]
pub struct SyncPlan {
    /// Roles to sync, in this order.
    pub roles: Vec<Role>,
    /// First `PermanentStorage` date for a role without a checkpoint (00:00 Europe/Warsaw).
    pub sync_start: jiff::civil::Date,
    /// Ignore the 15-minute minimum interval (CLI `--force` only; ADR-0003).
    pub force: bool,
}

impl SyncPlan {
    /// All roles of `profile`, from its `sync_start`.
    #[must_use]
    pub fn for_profile(profile: &Profile, force: bool) -> Self {
        Self {
            roles: profile.roles.clone(),
            sync_start: profile.sync_start,
            force,
        }
    }
}

/// Result for one role.
#[derive(Debug)]
pub enum RoleOutcome {
    /// Synced less than 15 minutes ago; nothing was requested.
    Skipped {
        /// When the last sync of this role finished.
        last_run: jiff::Timestamp,
    },
    /// Caught up to the HWM.
    Synced {
        /// Export requests that returned a package or "nothing new".
        exports: u32,
        /// What was stored.
        stored: IngestReport,
        /// Saved checkpoint.
        checkpoint: jiff::Timestamp,
        /// Last HWM reported, if any.
        hwm: Option<jiff::Timestamp>,
    },
    /// Stopped part-way; everything stored so far is kept and the checkpoint points after it.
    Stopped {
        /// Exports completed before the error.
        exports: u32,
        /// What was stored before the error.
        stored: IngestReport,
        /// Saved checkpoint, if any.
        checkpoint: Option<jiff::Timestamp>,
        /// Why it stopped.
        error: SyncError,
    },
    /// Not attempted because an earlier role stopped the sync.
    NotStarted,
}

/// Result of [`run`].
#[derive(Debug)]
pub struct SyncReport {
    /// Outcome per role, in plan order.
    pub roles: Vec<(Role, RoleOutcome)>,
    /// Whether the sync authenticated (it doesn't if every role is skipped).
    pub authenticated: bool,
}

impl SyncReport {
    /// The error that stopped the sync, if any.
    #[must_use]
    pub fn error(&self) -> Option<&SyncError> {
        self.roles.iter().find_map(|(_, o)| match o {
            RoleOutcome::Stopped { error, .. } => Some(error),
            _ => None,
        })
    }

    /// Everything stored in this run.
    #[must_use]
    pub fn stored(&self) -> IngestReport {
        let mut total = IngestReport::default();
        for (_, o) in &self.roles {
            if let RoleOutcome::Synced { stored, .. } | RoleOutcome::Stopped { stored, .. } = o {
                total += *stored;
            }
        }
        total
    }
}

/// A short machine-readable summary of one role outcome (for `--json` and MCP).
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "snake_case", tag = "status")]
pub enum RoleSummary {
    /// See [`RoleOutcome::Skipped`].
    Skipped {
        /// When the last sync finished.
        last_run: jiff::Timestamp,
    },
    /// See [`RoleOutcome::Synced`].
    Synced {
        /// Exports used.
        exports: u32,
        /// What was stored.
        stored: IngestReport,
        /// Saved checkpoint.
        checkpoint: jiff::Timestamp,
        /// Last HWM.
        hwm: Option<jiff::Timestamp>,
    },
    /// See [`RoleOutcome::Stopped`].
    Stopped {
        /// Exports used.
        exports: u32,
        /// What was stored.
        stored: IngestReport,
        /// Saved checkpoint.
        checkpoint: Option<jiff::Timestamp>,
        /// Error text.
        error: String,
        /// Whether the rate budget stopped it.
        rate_limited: bool,
    },
    /// See [`RoleOutcome::NotStarted`].
    NotStarted,
}

impl From<&RoleOutcome> for RoleSummary {
    fn from(o: &RoleOutcome) -> Self {
        match o {
            RoleOutcome::Skipped { last_run } => Self::Skipped {
                last_run: *last_run,
            },
            RoleOutcome::Synced {
                exports,
                stored,
                checkpoint,
                hwm,
            } => Self::Synced {
                exports: *exports,
                stored: *stored,
                checkpoint: *checkpoint,
                hwm: *hwm,
            },
            RoleOutcome::Stopped {
                exports,
                stored,
                checkpoint,
                error,
            } => Self::Stopped {
                exports: *exports,
                stored: *stored,
                checkpoint: *checkpoint,
                error: error.to_string(),
                rate_limited: error.is_rate_limit(),
            },
            RoleOutcome::NotStarted => Self::NotStarted,
        }
    }
}

/// A role whose store starts later than the profile's `sync_start` now does.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct StartGap {
    /// The role.
    pub role: Role,
    /// `sync_start` when the role was first synced; earlier invoices are not in the store.
    pub synced_from: jiff::civil::Date,
}

/// Roles of `roles` that were first synced from a date later than `sync_start`.
///
/// Checkpoints win over a `sync_start` moved earlier, so the range `[sync_start, synced_from)`
/// is never downloaded. Moving the store directory away (or deleting it) makes the next sync
/// start again from `sync_start`.
#[must_use]
pub fn start_gaps(
    state: &SyncState,
    roles: &[Role],
    sync_start: jiff::civil::Date,
) -> Vec<StartGap> {
    roles
        .iter()
        .filter_map(|&role| {
            let synced_from = state.roles.get(&role)?.sync_start?;
            (synced_from > sync_start).then_some(StartGap { role, synced_from })
        })
        .collect()
}

/// 00:00 Europe/Warsaw on `date`, as a timestamp.
///
/// # Errors
/// [`SyncError::SyncStart`] if the time zone database lacks Europe/Warsaw.
pub fn start_of_day(date: jiff::civil::Date) -> Result<jiff::Timestamp, SyncError> {
    date.in_tz(SYNC_START_TZ)
        .map(|z| z.timestamp())
        .map_err(|e| SyncError::SyncStart {
            date,
            message: e.to_string(),
        })
}

/// End of the window that starts at `from`: `from + WINDOW` while that is before `now`, else
/// `None` (the open final window, capped at the HWM by KSeF).
#[must_use]
pub fn window_end(from: jiff::Timestamp, now: jiff::Timestamp) -> Option<jiff::Timestamp> {
    let end = from.checked_add(WINDOW).ok()?;
    (end < now).then_some(end)
}

/// Where the next window starts after a stored package, and whether the role has caught up.
fn next_checkpoint(
    window: &ExportWindow,
    info: &export::PackageInfo,
) -> Result<(jiff::Timestamp, bool), SyncError> {
    let from = window.from;
    let (next, done) = if info.is_truncated {
        let last = info.last_permanent_storage_date.ok_or_else(|| {
            SyncError::Checkpoint(
                "KSeF truncated the package without lastPermanentStorageDate".into(),
            )
        })?;
        if last <= from {
            return Err(SyncError::Checkpoint(format!(
                "KSeF truncated the package at {last}, which does not move past the window start {from}; \
                 more than 10,000 invoices share one PermanentStorage date"
            )));
        }
        (last, false)
    } else {
        match (window.to, info.permanent_storage_hwm_date) {
            // KSeF caps the HWM of a bounded window at `to` (seen live on TEST, 2026-12-05), so
            // only an HWM before `to` shows that the role has caught up (ADR-0015).
            (Some(to), Some(hwm)) if hwm >= to => (to, false),
            (Some(_), Some(hwm)) | (None, Some(hwm)) => (hwm, true),
            (Some(to), None) => (to, false),
            (None, None) => {
                return Err(SyncError::Checkpoint(
                    "KSeF reported no permanentStorageHwmDate for the final window".into(),
                ));
            }
        }
    };
    if next < from {
        return Err(SyncError::Checkpoint(format!(
            "KSeF dates would move the checkpoint back from {from} to {next}"
        )));
    }
    Ok((next, done))
}

/// Runs an incremental sync.
///
/// `authenticate` is called at most once, and only if some role is due (so a sync where every
/// role is skipped costs no request). After authenticating, the rate limits are cross-checked if
/// due. The sync lock of the store is held throughout.
///
/// # Errors
/// Errors before any role starts: the store is locked or unreadable, `sync_start` is unusable, or
/// authentication fails. Errors during a role are reported in [`SyncReport`] as
/// [`RoleOutcome::Stopped`]; the remaining roles are then [`RoleOutcome::NotStarted`].
pub async fn run<S, F, Fut>(
    api: &ApiClient,
    parts: &PartDownloader,
    store: &S,
    plan: &SyncPlan,
    authenticate: F,
) -> Result<SyncReport, SyncError>
where
    S: Store,
    F: FnOnce() -> Fut,
    Fut: Future<Output = Result<Session, SyncError>>,
{
    let _lock = store.lock_for_sync()?;
    let mut state = store.sync_state()?;
    let start = start_of_day(plan.sync_start)?;
    let now = jiff::Timestamp::now();

    let mut outcomes: Vec<(Role, Option<RoleOutcome>)> = Vec::new();
    for &role in &plan.roles {
        let skip = state
            .roles
            .get(&role)
            .and_then(|r| r.last_run)
            .filter(|&last| !plan.force && last.duration_until(now) < MIN_INTERVAL);
        outcomes.push((role, skip.map(|last_run| RoleOutcome::Skipped { last_run })));
    }
    if outcomes.iter().all(|(_, o)| o.is_some()) {
        return Ok(SyncReport {
            roles: outcomes
                .into_iter()
                .map(|(r, o)| (r, o.unwrap_or(RoleOutcome::NotStarted)))
                .collect(),
            authenticated: false,
        });
    }

    let mut session = authenticate().await?;
    if let Err(e) = limits::cross_check_if_due(api, &session).await {
        tracing::warn!(
            "cannot cross-check the rate limits with KSeF, using the built-in ones: {e}"
        );
    }

    let mut stopped = false;
    for (role, outcome) in &mut outcomes {
        if outcome.is_some() {
            continue;
        }
        if stopped {
            *outcome = Some(RoleOutcome::NotStarted);
            continue;
        }
        let o = sync_role(
            api,
            parts,
            store,
            &mut state,
            &mut session,
            *role,
            (plan.sync_start, start),
        )
        .await;
        stopped = matches!(o, RoleOutcome::Stopped { .. });
        *outcome = Some(o);
    }
    Ok(SyncReport {
        roles: outcomes
            .into_iter()
            .map(|(r, o)| (r, o.unwrap_or(RoleOutcome::NotStarted)))
            .collect(),
        authenticated: true,
    })
}

/// Syncs one role until it catches up or something stops it.
async fn sync_role<S: Store>(
    api: &ApiClient,
    parts: &PartDownloader,
    store: &S,
    state: &mut SyncState,
    session: &mut Session,
    role: Role,
    (start_date, start): (jiff::civil::Date, jiff::Timestamp),
) -> RoleOutcome {
    let mut exports = 0;
    let mut stored = IngestReport::default();
    let mut hwm = None;
    let saved = |state: &SyncState| state.roles.get(&role).and_then(|r| r.checkpoint);
    let result: Result<jiff::Timestamp, SyncError> = async {
        let mut from = saved(state).unwrap_or(start);
        loop {
            let window = ExportWindow {
                role,
                from,
                to: window_end(from, jiff::Timestamp::now()),
            };
            tracing::info!(role = role.api_subject_type(), from = %window.from, to = ?window.to, "exporting");
            let outcome = export::run(api, session, parts, &window).await?;
            exports += 1;
            let (info, package, reference_number) = match outcome {
                ExportOutcome::NothingNew { reference_number } => {
                    tracing::info!(reference = %reference_number, "nothing new after {from}");
                    return Ok(from);
                }
                ExportOutcome::Downloaded {
                    reference_number,
                    info,
                    package,
                } => (info, package, reference_number),
            };
            let (next, done) = next_checkpoint(&window, &info)?;
            stored += store.ingest(role, &package)?;
            hwm = info.permanent_storage_hwm_date.or(hwm);
            let entry = state.roles.entry(role).or_default();
            if entry.checkpoint.is_none() {
                entry.sync_start = Some(start_date);
            }
            entry.checkpoint = Some(next);
            entry.last_hwm = info.permanent_storage_hwm_date.or(entry.last_hwm);
            entry.last_export = Some(reference_number);
            store.save_sync_state(state)?;
            if done {
                return Ok(next);
            }
            from = next;
        }
    }
    .await;

    match result {
        Ok(checkpoint) => {
            let entry: &mut RoleState = state.roles.entry(role).or_default();
            if entry.checkpoint.is_none() {
                entry.sync_start = Some(start_date);
            }
            entry.checkpoint = Some(checkpoint);
            entry.last_run = Some(jiff::Timestamp::now());
            if let Err(e) = store.save_sync_state(state) {
                return RoleOutcome::Stopped {
                    exports,
                    stored,
                    checkpoint: Some(checkpoint),
                    error: e.into(),
                };
            }
            RoleOutcome::Synced {
                exports,
                stored,
                checkpoint,
                hwm,
            }
        }
        Err(error) => RoleOutcome::Stopped {
            exports,
            stored,
            checkpoint: saved(state),
            error,
        },
    }
}

#[cfg(test)]
mod tests;
