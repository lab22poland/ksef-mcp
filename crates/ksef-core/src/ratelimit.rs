//! Persistent client-side rate limiter shared by all processes of a profile (ADR-0010, ADR-0013).
//!
//! KSeF limits requests per context + IP in sliding windows of one second, one minute and one hour
//! (`limity/limity-api.md`). The CLI and the MCP server are separate processes, so request times are
//! kept in `$XDG_STATE_HOME/ksef-mcp/<profile>.ratelimit.json`, guarded by an advisory lock on
//! `<profile>.ratelimit.lock`.
//!
//! Before each request the limiter checks every window of the endpoint's group. If a window is full
//! it waits when the next slot is at most [`MAX_WAIT`] away and fails fast otherwise. A 429 stores
//! `Retry-After` as a block for the group, which every process honours. The built-in limits are
//! lowered (never raised) by the values `GET /rate-limits` reports, checked at most once a day.

use std::collections::BTreeMap;
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::Endpoint;
use crate::limits::{LimitValues, RateLimits};
use crate::paths;

/// Longest wait for a free slot (or after a 429) before giving up with [`LimiterError::Exhausted`].
pub const MAX_WAIT: Duration = Duration::from_secs(60);

/// Block applied after a 429 without a usable `Retry-After` header.
pub const DEFAULT_429_BLOCK_SECS: u64 = 60;

/// Extra time added to each window, so that our send time (taken before the request) and KSeF's
/// arrival time can differ a little without the request landing inside the server's window.
const MARGIN_MS: i64 = 1_000;
const SECOND_MS: i64 = 1_000;
const MINUTE_MS: i64 = 60_000;
const HOUR_MS: i64 = 3_600_000;
/// How often the built-in limits are cross-checked with `GET /rate-limits`.
const SERVER_CHECK_INTERVAL_MS: i64 = 24 * HOUR_MS;
const STATE_VERSION: u32 = 1;

/// Limits of one group per window. `None` means the window has no limit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// Requests per second.
    pub per_second: Option<u32>,
    /// Requests per minute.
    pub per_minute: Option<u32>,
    /// Requests per hour.
    pub per_hour: Option<u32>,
}

impl Limits {
    const fn new(s: u32, m: u32, h: u32) -> Self {
        Self {
            per_second: Some(s),
            per_minute: Some(m),
            per_hour: Some(h),
        }
    }

    const fn per_second_only(s: u32) -> Self {
        Self {
            per_second: Some(s),
            per_minute: None,
            per_hour: None,
        }
    }

    fn windows(self) -> [(i64, Option<u32>); 3] {
        [
            (SECOND_MS, self.per_second),
            (MINUTE_MS, self.per_minute),
            (HOUR_MS, self.per_hour),
        ]
    }

    /// The lower of each window. A negative server value means "no limit" and is ignored.
    fn lowered_by(self, server: &LimitValues) -> Self {
        fn low(ours: Option<u32>, theirs: i32) -> Option<u32> {
            match (ours, u32::try_from(theirs).ok()) {
                (Some(a), Some(b)) => Some(a.min(b)),
                (a, b) => a.or(b),
            }
        }
        Self {
            per_second: low(self.per_second, server.per_second),
            per_minute: low(self.per_minute, server.per_minute),
            per_hour: low(self.per_hour, server.per_hour),
        }
    }
}

/// A rate limit group: one counter shared by the endpoints in it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Group {
    /// Name used in the state file.
    pub name: &'static str,
    /// Group name in `GET /rate-limits`, if the server reports this group.
    pub server_name: Option<&'static str>,
    /// Built-in limits (prod values from `limity-api.md` and the OpenAPI `x-rate-limits`).
    pub built_in: Limits,
}

impl Group {
    /// The group of `endpoint`. Endpoints outside the invoice groups have their own counter each,
    /// as `limity-api.md` says for the default group.
    #[must_use]
    pub const fn of(endpoint: Endpoint) -> Self {
        const fn g(
            name: &'static str,
            server_name: Option<&'static str>,
            built_in: Limits,
        ) -> Group {
            Group {
                name,
                server_name,
                built_in,
            }
        }
        match endpoint {
            Endpoint::InvoiceMetadataQuery => g(
                "invoiceMetadata",
                Some("invoiceMetadata"),
                Limits::new(8, 16, 20),
            ),
            Endpoint::InvoiceExportStart => g(
                "invoiceExport",
                Some("invoiceExport"),
                Limits::new(8, 16, 20),
            ),
            Endpoint::InvoiceExportStatus => g(
                "invoiceExportStatus",
                Some("invoiceExportStatus"),
                Limits::new(10, 60, 600),
            ),
            Endpoint::InvoiceDownload => g(
                "invoiceDownload",
                Some("invoiceDownload"),
                Limits::new(8, 16, 64),
            ),
            Endpoint::RateLimits => g("rateLimits", None, Limits::new(10, 30, 120)),
            Endpoint::AuthChallenge => g("authChallenge", None, Limits::per_second_only(60)),
            Endpoint::AuthKsefToken => g("authKsefToken", None, Limits::per_second_only(60)),
            Endpoint::AuthXadesSignature => {
                g("authXadesSignature", None, Limits::per_second_only(60))
            }
            Endpoint::AuthStatusRev2 => g("authStatus", None, Limits::per_second_only(60)),
            Endpoint::AuthRedeem => g("authRedeem", None, Limits::per_second_only(60)),
            Endpoint::AuthRefresh => g("authRefresh", None, Limits::per_second_only(60)),
            Endpoint::PublicKeyCertificates => {
                g("publicKeyCertificates", None, Limits::per_second_only(60))
            }
        }
    }
}

/// Errors from the rate limiter.
#[derive(Debug, thiserror::Error)]
pub enum LimiterError {
    /// The state directory or file could not be used.
    #[error("rate limit state {path}: {source}")]
    Io {
        /// File or directory path.
        path: PathBuf,
        /// Underlying error.
        source: std::io::Error,
    },
    /// The state file is not valid JSON of the expected shape.
    #[error(
        "rate limit state {path} is unreadable ({message}); move it aside and wait an hour before syncing, so no KSeF limit is exceeded"
    )]
    Corrupt {
        /// File path.
        path: PathBuf,
        /// Parser message.
        message: String,
    },
    /// The next free slot is more than [`MAX_WAIT`] away.
    #[error("the KSeF request budget for {group} is used up; next slot at {}", local_time(*.next_slot))]
    Exhausted {
        /// Group name.
        group: &'static str,
        /// When a request can be sent again.
        next_slot: jiff::Timestamp,
    },
}

fn local_time(t: jiff::Timestamp) -> String {
    t.to_zoned_datetime(jiff::tz::TimeZone::system())
        .strftime("%Y-%m-%d %H:%M:%S %Z")
        .to_string()
}

fn ms_to_timestamp(ms: i64) -> jiff::Timestamp {
    jiff::Timestamp::from_millisecond(ms).unwrap_or(jiff::Timestamp::MAX)
}

fn now_ms() -> i64 {
    jiff::Timestamp::now().as_millisecond()
}

/// Requests of one group in the last hour.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct GroupState {
    /// Send times (Unix ms), ascending.
    #[serde(default)]
    sent_ms: Vec<i64>,
    /// No request before this time (Unix ms), set after a 429.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    blocked_until_ms: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ServerLimits {
    fetched_at_ms: i64,
    limits: RateLimits,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct State {
    version: u32,
    #[serde(default)]
    groups: BTreeMap<String, GroupState>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    server: Option<ServerLimits>,
}

impl Default for State {
    fn default() -> Self {
        Self {
            version: STATE_VERSION,
            groups: BTreeMap::new(),
            server: None,
        }
    }
}

impl State {
    fn effective(&self, group: &Group) -> Limits {
        let server = group
            .server_name
            .and_then(|n| self.server.as_ref()?.limits.get(n));
        match server {
            Some(s) => group.built_in.lowered_by(s),
            None => group.built_in,
        }
    }

    /// Drops entries no window can see any more, and expired blocks.
    fn prune(&mut self, now: i64) {
        for g in self.groups.values_mut() {
            g.sent_ms.retain(|&t| t + HOUR_MS + MARGIN_MS > now);
            if g.blocked_until_ms.is_some_and(|b| b <= now) {
                g.blocked_until_ms = None;
            }
        }
        self.groups
            .retain(|_, g| !g.sent_ms.is_empty() || g.blocked_until_ms.is_some());
    }

    /// When the group can send next, or `None` if it can send now.
    fn next_slot(&self, group: &Group, now: i64) -> Option<i64> {
        let limits = self.effective(group);
        let empty = GroupState::default();
        let g = self.groups.get(group.name).unwrap_or(&empty);
        let mut next = g.blocked_until_ms.filter(|&b| b > now);
        for (window, max) in limits.windows() {
            let Some(max) = max else { continue };
            let in_window: Vec<i64> = g
                .sent_ms
                .iter()
                .copied()
                .filter(|&t| t + window + MARGIN_MS > now)
                .collect();
            let max = max as usize;
            if in_window.len() >= max {
                // A slot frees up when enough of the oldest entries leave the window.
                let release = match in_window.len().checked_sub(max) {
                    Some(i) if max > 0 => in_window[i] + window + MARGIN_MS,
                    _ => now + window + MARGIN_MS,
                };
                next = Some(next.map_or(release, |n| n.max(release)));
            }
        }
        next
    }

    /// Records a request at `now` if every window has room, else returns the next slot.
    fn try_acquire(&mut self, group: &Group, now: i64) -> Result<(), i64> {
        self.prune(now);
        if let Some(next) = self.next_slot(group, now) {
            return Err(next);
        }
        let g = self.groups.entry(group.name.to_owned()).or_default();
        g.sent_ms.push(now);
        g.sent_ms.sort_unstable();
        Ok(())
    }

    fn block(&mut self, group: &Group, until: i64) {
        let g = self.groups.entry(group.name.to_owned()).or_default();
        g.blocked_until_ms = Some(g.blocked_until_ms.map_or(until, |b| b.max(until)));
    }
}

/// Use of one group's budget, for status reports.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Budget {
    /// Group name.
    pub group: &'static str,
    /// Requests recorded in the last hour (by any process of this profile).
    pub used_last_hour: usize,
    /// Effective hourly limit, if the group has one.
    pub per_hour: Option<u32>,
    /// When the group can send next, if it cannot send now.
    pub next_slot: Option<jiff::Timestamp>,
}

/// The rate limiter of one profile. Cheap to clone; clones share the same file.
#[derive(Debug, Clone)]
pub struct RateLimiter {
    inner: Arc<Inner>,
}

#[derive(Debug)]
struct Inner {
    state_path: PathBuf,
    lock_path: PathBuf,
    max_wait: Duration,
}

impl RateLimiter {
    /// The limiter of `profile` in the state directory.
    ///
    /// # Errors
    /// [`LimiterError::Io`] if the state directory cannot be located or created.
    pub fn for_profile(profile: &str) -> Result<Self, LimiterError> {
        let dir = paths::state_dir().map_err(|source| LimiterError::Io {
            path: PathBuf::from("$XDG_STATE_HOME/ksef-mcp"),
            source,
        })?;
        Self::in_dir(&dir, profile)
    }

    /// The limiter of `profile` with its files in `dir` (created `0700` if missing).
    ///
    /// # Errors
    /// [`LimiterError::Io`] if `dir` cannot be created or `profile` is not a safe file name.
    pub fn in_dir(dir: &Path, profile: &str) -> Result<Self, LimiterError> {
        let safe = !profile.is_empty()
            && profile.len() <= 64
            && profile
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
        if !safe {
            return Err(LimiterError::Io {
                path: dir.to_owned(),
                source: std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "profile name is not a safe file name",
                ),
            });
        }
        paths::create_private_dir(dir).map_err(|source| LimiterError::Io {
            path: dir.to_owned(),
            source,
        })?;
        Ok(Self {
            inner: Arc::new(Inner {
                state_path: dir.join(format!("{profile}.ratelimit.json")),
                lock_path: dir.join(format!("{profile}.ratelimit.lock")),
                max_wait: MAX_WAIT,
            }),
        })
    }

    /// Same files, different maximum wait. Test-only.
    #[cfg(test)]
    pub(crate) fn with_max_wait(&self, max_wait: Duration) -> Self {
        Self {
            inner: Arc::new(Inner {
                state_path: self.inner.state_path.clone(),
                lock_path: self.inner.lock_path.clone(),
                max_wait,
            }),
        }
    }

    /// Path of the state file.
    #[must_use]
    pub fn state_path(&self) -> &Path {
        &self.inner.state_path
    }

    /// Longest wait this limiter accepts.
    #[must_use]
    pub fn max_wait(&self) -> Duration {
        self.inner.max_wait
    }

    /// Runs `f` on the state under the exclusive file lock and saves the state if `f` changed it.
    async fn with_state<T: Send + 'static>(
        &self,
        f: impl FnOnce(&mut State, i64) -> T + Send + 'static,
    ) -> Result<T, LimiterError> {
        let inner = Arc::clone(&self.inner);
        tokio::task::spawn_blocking(move || inner.locked(f))
            .await
            .map_err(|e| LimiterError::Io {
                path: self.inner.state_path.clone(),
                source: std::io::Error::other(e.to_string()),
            })?
    }

    /// Reserves a slot for one request to `endpoint`, waiting up to the maximum wait.
    ///
    /// The request is counted even if it then fails, because KSeF may have counted it too.
    ///
    /// # Errors
    /// [`LimiterError::Exhausted`] if no slot is free within the maximum wait, or a state error.
    pub async fn acquire(&self, endpoint: Endpoint) -> Result<(), LimiterError> {
        let group = Group::of(endpoint);
        let deadline = now_ms().saturating_add(duration_ms(self.inner.max_wait));
        loop {
            match self
                .with_state(move |s, now| s.try_acquire(&group, now))
                .await?
            {
                Ok(()) => return Ok(()),
                Err(next) if next <= deadline => {
                    let wait = Duration::from_millis(u64::try_from(next - now_ms()).unwrap_or(0));
                    tracing::info!(
                        group = group.name,
                        wait_ms = wait.as_millis(),
                        "waiting for a free KSeF rate limit slot"
                    );
                    tokio::time::sleep(wait).await;
                }
                Err(next) => {
                    return Err(LimiterError::Exhausted {
                        group: group.name,
                        next_slot: ms_to_timestamp(next),
                    });
                }
            }
        }
    }

    /// Records a 429 for `endpoint`: no process sends to its group for `secs` seconds.
    ///
    /// # Errors
    /// A state error.
    pub async fn block(&self, endpoint: Endpoint, secs: u64) -> Result<(), LimiterError> {
        let group = Group::of(endpoint);
        let ms = i64::try_from(secs.saturating_mul(1000)).unwrap_or(i64::MAX);
        self.with_state(move |s, now| s.block(&group, now.saturating_add(ms)))
            .await
    }

    /// Whether the built-in limits are due for a cross-check with `GET /rate-limits`.
    ///
    /// # Errors
    /// A state error.
    pub async fn server_check_due(&self) -> Result<bool, LimiterError> {
        self.with_state(|s, now| {
            s.server.as_ref().is_none_or(|v| {
                now - v.fetched_at_ms >= SERVER_CHECK_INTERVAL_MS || v.fetched_at_ms > now
            })
        })
        .await
    }

    /// Stores the limits reported by `GET /rate-limits`. From now on each window uses the lower of
    /// the built-in and the reported value. Lowered groups are logged as warnings.
    ///
    /// # Errors
    /// A state error.
    pub async fn record_server_limits(&self, limits: RateLimits) -> Result<(), LimiterError> {
        for endpoint in Endpoint::ALL {
            let group = Group::of(endpoint);
            if let Some(reported) = group.server_name.and_then(|n| limits.get(n)) {
                let effective = group.built_in.lowered_by(reported);
                if effective != group.built_in {
                    tracing::warn!(
                        group = group.name,
                        ?reported,
                        "KSeF reports a lower rate limit than the built-in one; using the lower value"
                    );
                }
            }
        }
        self.with_state(move |s, now| {
            s.server = Some(ServerLimits {
                fetched_at_ms: now,
                limits,
            });
        })
        .await
    }

    /// Budget use of the invoice groups, for status reports. Does not reserve anything.
    ///
    /// # Errors
    /// A state error.
    pub async fn budget(&self) -> Result<Vec<Budget>, LimiterError> {
        self.with_state(|s, now| {
            s.prune(now);
            [
                Endpoint::InvoiceMetadataQuery,
                Endpoint::InvoiceExportStart,
                Endpoint::InvoiceExportStatus,
                Endpoint::InvoiceDownload,
            ]
            .into_iter()
            .map(|e| {
                let group = Group::of(e);
                Budget {
                    group: group.name,
                    used_last_hour: s.groups.get(group.name).map_or(0, |g| {
                        g.sent_ms.iter().filter(|&&t| t + HOUR_MS > now).count()
                    }),
                    per_hour: s.effective(&group).per_hour,
                    next_slot: s.next_slot(&group, now).map(ms_to_timestamp),
                }
            })
            .collect()
        })
        .await
    }
}

fn duration_ms(d: Duration) -> i64 {
    i64::try_from(d.as_millis()).unwrap_or(i64::MAX)
}

impl Inner {
    fn locked<T>(&self, f: impl FnOnce(&mut State, i64) -> T) -> Result<T, LimiterError> {
        let io = |path: &Path| {
            let path = path.to_owned();
            move |source| LimiterError::Io { path, source }
        };
        let lock = paths::open_private(&self.lock_path).map_err(io(&self.lock_path))?;
        lock.lock().map_err(io(&self.lock_path))?;

        let mut raw = Vec::new();
        match std::fs::File::open(&self.state_path) {
            Ok(mut file) => {
                file.read_to_end(&mut raw).map_err(io(&self.state_path))?;
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(io(&self.state_path)(e)),
        }
        let corrupt = |message: String| LimiterError::Corrupt {
            path: self.state_path.clone(),
            message,
        };
        let mut state: State = if raw.is_empty() {
            State::default()
        } else {
            serde_json::from_slice(&raw).map_err(|e| corrupt(e.to_string()))?
        };
        if state.version != STATE_VERSION {
            return Err(corrupt(format!("unknown version {}", state.version)));
        }
        let before = state.clone();
        let out = f(&mut state, now_ms());
        if state != before {
            let bytes = serde_json::to_vec(&state).map_err(|e| corrupt(e.to_string()))?;
            paths::write_atomic(&self.state_path, &bytes).map_err(io(&self.state_path))?;
        }
        // The lock is released when `lock` is dropped.
        drop(lock);
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::paths::TempDir;
    use serde_json::Value;

    const T0: i64 = 1_765_000_000_000;
    const EXPORT: Group = Group::of(Endpoint::InvoiceExportStart);

    #[test]
    fn built_in_limits_match_the_openapi_snapshot() {
        let spec: Value = serde_json::from_str(include_str!(
            "../../../docs/upstream/openapi-prod-2026-12-05.json"
        ))
        .expect("snapshot");
        for endpoint in Endpoint::ALL {
            let op = &spec["paths"][endpoint.path_template()][endpoint.method().as_openapi_key()];
            let x = &op["x-rate-limits"];
            let get = |k: &str| x[k].as_u64().map(|v| u32::try_from(v).expect("u32"));
            let expected = Limits {
                per_second: get("perSecond"),
                per_minute: get("perMinute"),
                per_hour: get("perHour"),
            };
            assert_eq!(Group::of(endpoint).built_in, expected, "{endpoint:?}");
        }
    }

    #[test]
    fn hourly_window_slides() {
        let mut s = State::default();
        // 20 exports spread so that no per-second or per-minute window fills up.
        for i in 0..20 {
            s.try_acquire(&EXPORT, T0 + i * 10 * SECOND_MS)
                .expect("within budget");
        }
        let now = T0 + 300 * SECOND_MS;
        let next = s
            .try_acquire(&EXPORT, now)
            .expect_err("21st export in an hour");
        assert_eq!(next, T0 + HOUR_MS + MARGIN_MS);
        // Just before the slot it is still refused, at the slot it is granted.
        assert!(s.try_acquire(&EXPORT, next - 1).is_err());
        s.try_acquire(&EXPORT, next).expect("slot freed");
        // The second-oldest entry frees the next slot.
        assert_eq!(
            s.try_acquire(&EXPORT, next).expect_err("full again"),
            T0 + 10 * SECOND_MS + HOUR_MS + MARGIN_MS
        );
    }

    #[test]
    fn per_minute_and_per_second_windows() {
        let mut s = State::default();
        for i in 0..8 {
            s.try_acquire(&EXPORT, T0 + i).expect("burst of 8");
        }
        assert_eq!(
            s.try_acquire(&EXPORT, T0 + 10)
                .expect_err("9th in a second"),
            T0 + SECOND_MS + MARGIN_MS
        );
        for i in 0..8 {
            s.try_acquire(&EXPORT, T0 + 3 * SECOND_MS + i)
                .expect("second burst");
        }
        assert_eq!(
            s.try_acquire(&EXPORT, T0 + 5 * SECOND_MS)
                .expect_err("17th in a minute"),
            T0 + MINUTE_MS + MARGIN_MS
        );
    }

    #[test]
    fn groups_are_independent_and_blocks_hold() {
        let mut s = State::default();
        let download = Group::of(Endpoint::InvoiceDownload);
        s.block(&EXPORT, T0 + 30 * SECOND_MS);
        assert_eq!(s.try_acquire(&EXPORT, T0), Err(T0 + 30 * SECOND_MS));
        s.try_acquire(&download, T0)
            .expect("other group unaffected");
        // A shorter block never shortens a longer one.
        s.block(&EXPORT, T0 + SECOND_MS);
        assert_eq!(s.try_acquire(&EXPORT, T0), Err(T0 + 30 * SECOND_MS));
        s.try_acquire(&EXPORT, T0 + 30 * SECOND_MS)
            .expect("block expired");
    }

    #[test]
    fn server_values_only_lower_the_limits() {
        let mut s = State {
            server: Some(ServerLimits {
                fetched_at_ms: T0,
                limits: BTreeMap::from([(
                    "invoiceExport".to_owned(),
                    LimitValues {
                        per_second: -1,
                        per_minute: 100,
                        per_hour: 2,
                    },
                )]),
            }),
            ..State::default()
        };
        assert_eq!(s.effective(&EXPORT), Limits::new(8, 16, 2));
        s.try_acquire(&EXPORT, T0).expect("1");
        s.try_acquire(&EXPORT, T0 + 5 * SECOND_MS).expect("2");
        assert!(s.try_acquire(&EXPORT, T0 + 10 * SECOND_MS).is_err());

        // A zero limit blocks for a full window instead of panicking.
        s.server.as_mut().expect("server").limits.insert(
            "invoiceDownload".into(),
            LimitValues {
                per_second: 0,
                per_minute: 0,
                per_hour: 0,
            },
        );
        let download = Group::of(Endpoint::InvoiceDownload);
        assert_eq!(s.try_acquire(&download, T0), Err(T0 + HOUR_MS + MARGIN_MS));
    }

    #[test]
    fn old_entries_are_pruned() {
        let mut s = State::default();
        s.try_acquire(&EXPORT, T0).expect("one");
        s.block(&Group::of(Endpoint::InvoiceDownload), T0 + SECOND_MS);
        s.prune(T0 + HOUR_MS + MARGIN_MS);
        assert!(s.groups.is_empty(), "{s:?}");
    }

    #[tokio::test]
    async fn state_is_shared_through_the_file() {
        let t = TempDir::new("ratelimit-shared");
        let a = RateLimiter::in_dir(t.path(), "p").expect("a");
        let b = RateLimiter::in_dir(t.path(), "p")
            .expect("b")
            .with_max_wait(Duration::ZERO);
        // Two "processes" share one budget: 16 per minute for exports, 8 per second.
        for _ in 0..8 {
            a.acquire(Endpoint::InvoiceExportStart).await.expect("a");
        }
        let err = b
            .acquire(Endpoint::InvoiceExportStart)
            .await
            .expect_err("budget shared with a");
        assert!(
            matches!(
                err,
                LimiterError::Exhausted {
                    group: "invoiceExport",
                    ..
                }
            ),
            "{err:?}"
        );
        assert!(err.to_string().contains("next slot at"), "{err}");

        b.block(Endpoint::InvoiceDownload, 3600)
            .await
            .expect("block");
        let budget = a.budget().await.expect("budget");
        let export = budget
            .iter()
            .find(|x| x.group == "invoiceExport")
            .expect("export");
        assert_eq!(export.used_last_hour, 8);
        assert_eq!(export.per_hour, Some(20));
        let download = budget
            .iter()
            .find(|x| x.group == "invoiceDownload")
            .expect("dl");
        assert!(download.next_slot.is_some());

        let mode = {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::metadata(a.state_path())
                .expect("meta")
                .permissions()
                .mode()
        };
        assert_eq!(mode & 0o777, 0o600);
    }

    #[tokio::test]
    async fn waits_when_the_slot_is_near() {
        let t = TempDir::new("ratelimit-wait");
        let l = RateLimiter::in_dir(t.path(), "p").expect("limiter");
        l.block(Endpoint::InvoiceExportStatus, 1)
            .await
            .expect("block");
        let started = std::time::Instant::now();
        l.acquire(Endpoint::InvoiceExportStatus)
            .await
            .expect("waits about one second");
        assert!(started.elapsed() >= Duration::from_millis(900));
    }

    #[tokio::test]
    async fn concurrent_processes_never_overbook() {
        let t = TempDir::new("ratelimit-concurrent");
        let mut tasks = Vec::new();
        for _ in 0..4 {
            let l = RateLimiter::in_dir(t.path(), "p")
                .expect("limiter")
                .with_max_wait(Duration::ZERO);
            tasks.push(tokio::spawn(async move {
                let mut ok = 0;
                for _ in 0..10 {
                    if l.acquire(Endpoint::InvoiceDownload).await.is_ok() {
                        ok += 1;
                    }
                }
                ok
            }));
        }
        let mut granted = 0;
        for task in tasks {
            granted += task.await.expect("task");
        }
        // invoiceDownload allows 8 per second; all 40 attempts happen well within one second.
        assert_eq!(granted, 8);
    }

    #[tokio::test]
    async fn server_check_is_daily_and_corrupt_state_is_an_error() {
        let t = TempDir::new("ratelimit-server");
        let l = RateLimiter::in_dir(t.path(), "p").expect("limiter");
        assert!(l.server_check_due().await.expect("due"));
        l.record_server_limits(RateLimits::new())
            .await
            .expect("record");
        assert!(!l.server_check_due().await.expect("not due"));

        std::fs::write(l.state_path(), b"{not json").expect("corrupt");
        let err = l
            .acquire(Endpoint::RateLimits)
            .await
            .expect_err("corrupt state");
        assert!(matches!(err, LimiterError::Corrupt { .. }), "{err:?}");
    }

    #[test]
    fn unsafe_profile_names_are_refused() {
        let t = TempDir::new("ratelimit-names");
        for bad in ["", "../x", "a/b", "a b"] {
            assert!(RateLimiter::in_dir(t.path(), bad).is_err(), "{bad:?}");
        }
    }
}
