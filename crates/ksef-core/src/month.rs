//! Copies one month of stored invoices to a flat folder (`ksef sync --month`, design §3).
//!
//! The folder gets `<ksefNumber>.xml` for every stored invoice issued in the month (by
//! `issueDate`, a plain date, so no time zone maths) plus `_metadata.json` in the shape of a KSeF
//! export package: `{"invoices":[<InvoiceMetadata>…]}`, each object byte for byte as stored.
//! A file whose content is already identical is left alone; a different one is replaced
//! atomically and reported. Other files in the folder are never touched.

use std::fmt;
use std::io;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use serde::Serialize;

use crate::store::{StoredInvoice, SyncState};
use crate::sync::SyncPlan;
use crate::{Role, paths};

/// Name of the metadata file in the output folder (as in a KSeF export package).
pub const METADATA_FILE: &str = "_metadata.json";

/// A calendar month, written `YYYY-MM`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Month {
    first: jiff::civil::Date,
}

impl Month {
    /// The first day of the month.
    #[must_use]
    pub fn first_day(self) -> jiff::civil::Date {
        self.first
    }

    /// The last day of the month.
    #[must_use]
    pub fn last_day(self) -> jiff::civil::Date {
        self.first.last_of_month()
    }

    /// Whether `date` falls in this month.
    #[must_use]
    pub fn contains(self, date: jiff::civil::Date) -> bool {
        date.year() == self.first.year() && date.month() == self.first.month()
    }
}

impl fmt::Display for Month {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:04}-{:02}", self.first.year(), self.first.month())
    }
}

impl FromStr for Month {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let bad = || format!("{s:?} is not a month in the form YYYY-MM");
        let (y, m) = s.split_once('-').ok_or_else(bad)?;
        if y.len() != 4 || m.len() != 2 || !(y.bytes().chain(m.bytes())).all(|b| b.is_ascii_digit())
        {
            return Err(bad());
        }
        let year: i16 = y.parse().map_err(|_| bad())?;
        let month: i8 = m.parse().map_err(|_| bad())?;
        let first = jiff::civil::Date::new(year, month, 1).map_err(|_| bad())?;
        Ok(Self { first })
    }
}

/// Errors while copying a month.
#[derive(Debug, thiserror::Error)]
pub enum MonthError {
    /// A file or directory could not be read or written.
    #[error("{path}: {source}")]
    Io {
        /// File or directory concerned.
        path: PathBuf,
        /// Underlying error.
        source: io::Error,
    },
    /// The output folder is inside the local store.
    #[error("the output folder {0} is inside the local store; choose a folder outside it")]
    InsideStore(PathBuf),
    /// The stored metadata cannot be written out.
    #[error("cannot build {METADATA_FILE}: {0}")]
    Metadata(String),
}

/// What [`copy_month`] did.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct MonthReport {
    /// The month.
    pub month: String,
    /// Output folder (absolute).
    pub out_dir: PathBuf,
    /// Invoices issued in the month (for the selected roles).
    pub invoices: usize,
    /// XML files written that did not exist before.
    pub new: usize,
    /// XML files whose content differed and were replaced.
    pub replaced: usize,
    /// XML files already identical.
    pub unchanged: usize,
    /// KSeF numbers of the replaced files.
    pub replaced_files: Vec<String>,
    /// Whether `_metadata.json` was written (new or changed).
    pub metadata_written: bool,
}

fn io_err(path: &Path) -> impl FnOnce(io::Error) -> MonthError + '_ {
    move |source| MonthError::Io {
        path: path.to_owned(),
        source,
    }
}

/// Writes `bytes` to `path` unless the file already has exactly that content.
/// Returns `None` if unchanged, `Some(true)` if replaced, `Some(false)` if new.
fn write_if_changed(path: &Path, bytes: &[u8]) -> Result<Option<bool>, MonthError> {
    let existed = match std::fs::read(path) {
        Ok(existing) if existing == bytes => return Ok(None),
        Ok(_) => true,
        Err(e) if e.kind() == io::ErrorKind::NotFound => false,
        Err(e) => return Err(io_err(path)(e)),
    };
    paths::write_atomic(path, bytes).map_err(io_err(path))?;
    Ok(Some(existed))
}

/// Copies the invoices issued in `month` where the profile has one of `roles` to `out_dir`.
///
/// `invoices` is the content of the store in `store_dir`. `out_dir` is created (`0700`) if
/// missing, and must not be inside `store_dir`.
///
/// # Errors
/// [`MonthError`] on I/O errors (including a stored XML file that is missing) or if `out_dir`
/// is inside the store. Files written before the error stay.
pub fn copy_month(
    invoices: &[StoredInvoice],
    store_dir: &Path,
    month: Month,
    roles: &[Role],
    out_dir: &Path,
) -> Result<MonthReport, MonthError> {
    paths::create_private_dir(out_dir).map_err(io_err(out_dir))?;
    let out = out_dir.canonicalize().map_err(io_err(out_dir))?;
    if let Ok(store) = store_dir.canonicalize()
        && out.starts_with(&store)
    {
        return Err(MonthError::InsideStore(out));
    }

    let selected: Vec<&StoredInvoice> = invoices
        .iter()
        .filter(|i| month.contains(i.issue_date) && roles.iter().any(|r| i.roles.contains(r)))
        .collect();
    let mut report = MonthReport {
        month: month.to_string(),
        out_dir: out.clone(),
        invoices: selected.len(),
        ..MonthReport::default()
    };

    let mut metadata = String::from("{\"invoices\":[");
    for (i, inv) in selected.iter().enumerate() {
        let xml = std::fs::read(&inv.xml_path).map_err(io_err(&inv.xml_path))?;
        let dest = out.join(format!("{}.xml", inv.ksef_number));
        match write_if_changed(&dest, &xml)? {
            None => report.unchanged += 1,
            Some(false) => report.new += 1,
            Some(true) => {
                report.replaced += 1;
                report.replaced_files.push(inv.ksef_number.clone());
            }
        }
        metadata.push_str(if i == 0 { "\n" } else { ",\n" });
        metadata.push_str(inv.metadata.get());
    }
    metadata.push_str("\n]}\n");
    // The stored objects are valid JSON already; check the assembled file all the same.
    serde_json::from_str::<serde::de::IgnoredAny>(&metadata)
        .map_err(|e| MonthError::Metadata(e.to_string()))?;
    report.metadata_written =
        write_if_changed(&out.join(METADATA_FILE), metadata.as_bytes())?.is_some();
    Ok(report)
}

/// Today's date in Europe/Warsaw, where month boundaries are drawn (design §3). Falls back to
/// the system time zone if the time zone database lacks Europe/Warsaw.
#[must_use]
pub fn today() -> jiff::civil::Date {
    jiff::Timestamp::now()
        .in_tz("Europe/Warsaw")
        .map_or_else(|_| jiff::ZonedDateTime::now().date(), |z| z.date())
}

/// Warnings about how complete a copied month is: the sync stopped part-way (`stopped`), the
/// month starts before the date the store covers for the roles of `plan`, or the month is not
/// over on `today`.
#[must_use]
pub fn completeness_warnings(
    m: Month,
    state: &SyncState,
    plan: &SyncPlan,
    stopped: bool,
    today: jiff::civil::Date,
) -> Vec<String> {
    let mut w = Vec::new();
    if stopped {
        w.push(format!(
            "the sync stopped before it finished, so {m} may be incomplete; run the same sync again later to add the rest"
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

#[cfg(test)]
mod tests;
