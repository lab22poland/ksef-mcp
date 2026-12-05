//! Local invoice store (design §2.8, ADR-0002, ADR-0009).
//!
//! ```text
//! $XDG_DATA_HOME/ksef-mcp/<profile>/
//! ├── xml/<YYYY>/<MM>/<ksefNumber>.xml   # bucketed by issueDate from the metadata
//! ├── metadata.json                      # {"version":1,"invoices":[{"roles":[…],"metadata":{…}}]}
//! ├── sync-state.json                    # identity (NIP, environment) and per-role checkpoints
//! └── sync.lock                          # held by the one process that is syncing
//! ```
//!
//! Each `metadata` object is the `InvoiceMetadata` from the export's `_metadata.json`, kept byte
//! for byte (`serde_json::value::RawValue`), so amounts keep their original number text. Only the
//! key fields (`ksefNumber`, `issueDate`, `permanentStorageDate`) are parsed. Directories are
//! `0700`, files `0600`, and every file is replaced atomically. The order of writes is: invoice
//! XML, then `metadata.json`, then (by the sync engine) `sync-state.json`, so a crash at any point
//! leads to a re-download, never to a skipped invoice.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;

use crate::export::Package;
use crate::{Environment, Profile, Role, ksef_number, paths};

/// Version of `metadata.json` and `sync-state.json`.
const FORMAT_VERSION: u32 = 1;
const METADATA_FILE: &str = "metadata.json";
const STATE_FILE: &str = "sync-state.json";
const LOCK_FILE: &str = "sync.lock";
const XML_DIR: &str = "xml";

/// Errors of the local store.
#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    /// A file or directory could not be read or written.
    #[error("local store: {path}: {source}")]
    Io {
        /// File or directory concerned.
        path: PathBuf,
        /// Underlying error.
        source: io::Error,
    },
    /// The data directory could not be located.
    #[error("local store: {0}")]
    Location(io::Error),
    /// A store file does not parse or has an unknown version.
    #[error("local store: {path} is not valid: {message}")]
    Corrupt {
        /// File concerned.
        path: PathBuf,
        /// What is wrong.
        message: String,
    },
    /// The store belongs to another NIP or environment.
    #[error(
        "local store {dir} holds data for NIP {stored_nip} on {stored_env}, but the profile is NIP {nip} on {env}; use another profile name or move the directory away"
    )]
    Identity {
        /// Store directory.
        dir: PathBuf,
        /// NIP recorded in the store.
        stored_nip: String,
        /// Environment recorded in the store.
        stored_env: Environment,
        /// NIP of the profile.
        nip: String,
        /// Environment of the profile.
        env: Environment,
    },
    /// Another process is syncing this profile.
    #[error("another ksef process is syncing this profile ({path} is locked); try again later")]
    Busy {
        /// Lock file.
        path: PathBuf,
    },
    /// The package metadata is unusable.
    #[error("export package metadata: {0}")]
    Package(String),
    /// A stored invoice cannot be read as FA(2)/FA(3).
    #[error("invoice {ksef_number}: {source}")]
    Invoice {
        /// KSeF number.
        ksef_number: String,
        /// Why.
        source: crate::fa::FaError,
    },
}

/// Sync progress of one role.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoleState {
    /// `sync_start` of the profile when this role was first synced. A later, earlier
    /// `sync_start` is not backfilled (see [`crate::sync::start_gaps`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sync_start: Option<jiff::civil::Date>,
    /// Start of the next export window (`PermanentStorage` date). `None` before the first sync.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checkpoint: Option<jiff::Timestamp>,
    /// When the last complete sync of this role finished (for the 15-minute rule).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_run: Option<jiff::Timestamp>,
    /// Last `permanentStorageHwmDate` reported by KSeF.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_hwm: Option<jiff::Timestamp>,
    /// Reference number of the last export that was stored.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_export: Option<String>,
}

/// Contents of `sync-state.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SyncState {
    /// File format version.
    pub version: u32,
    /// NIP the store belongs to.
    pub nip: String,
    /// Environment the store belongs to.
    pub environment: Environment,
    /// Progress per role.
    #[serde(default)]
    pub roles: BTreeMap<Role, RoleState>,
}

/// What [`Store::ingest`] did with one package.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct IngestReport {
    /// Invoices in the package.
    pub invoices: usize,
    /// Invoices not in the store before.
    pub new: usize,
    /// Invoices already stored whose XML differed and was replaced.
    pub replaced_xml: usize,
    /// Invoices already stored with identical XML (overlapping windows, re-downloads).
    pub unchanged: usize,
}

impl std::ops::AddAssign for IngestReport {
    fn add_assign(&mut self, o: Self) {
        self.invoices += o.invoices;
        self.new += o.new;
        self.replaced_xml += o.replaced_xml;
        self.unchanged += o.unchanged;
    }
}

/// One invoice in the store.
#[derive(Debug, Clone)]
pub struct StoredInvoice {
    /// KSeF number.
    pub ksef_number: String,
    /// Issue date (`issueDate`, `P_1`).
    pub issue_date: jiff::civil::Date,
    /// `PermanentStorage` date, if KSeF reported it.
    pub permanent_storage_date: Option<jiff::Timestamp>,
    /// Roles under which the invoice was exported.
    pub roles: BTreeSet<Role>,
    /// The original `InvoiceMetadata` JSON object, byte for byte.
    pub metadata: Box<RawValue>,
    /// Absolute path of the stored XML.
    pub xml_path: PathBuf,
}

impl StoredInvoice {
    /// Key fields of the stored metadata.
    ///
    /// # Errors
    /// [`StoreError::Corrupt`] if the stored metadata lacks a field the summary needs.
    pub fn summary(&self) -> Result<crate::metadata::Summary, StoreError> {
        crate::metadata::summarise(&self.metadata).map_err(|e| StoreError::Corrupt {
            path: self.xml_path.clone(),
            message: format!("metadata of {}: {e}", self.ksef_number),
        })
    }

    /// Reads the stored XML and parses its key fields (design §2.9). The schema is checked
    /// against `formCode.systemCode` from the metadata.
    ///
    /// # Errors
    /// [`StoreError::Io`] if the file is missing or unreadable, [`StoreError::Invoice`] if it is
    /// too large, not FA(2)/FA(3), malformed, or does not match the metadata.
    pub fn details(&self, include_lines: bool) -> Result<crate::fa::Invoice, StoreError> {
        let invoice_err = |source| StoreError::Invoice {
            ksef_number: self.ksef_number.clone(),
            source,
        };
        let form = self.summary()?.form;
        if let Some(form) = &form
            && !crate::fa::is_supported_form(form)
        {
            return Err(invoice_err(crate::fa::FaError::UnsupportedForm(
                form.clone(),
            )));
        }
        let path = &self.xml_path;
        let len = std::fs::metadata(path).map_err(JsonStore::io(path))?.len();
        if len > crate::fa::MAX_XML as u64 {
            return Err(invoice_err(crate::fa::FaError::TooLarge(
                usize::try_from(len).unwrap_or(usize::MAX),
            )));
        }
        let xml = std::fs::read(path).map_err(JsonStore::io(path))?;
        let invoice = crate::fa::parse(&xml, include_lines).map_err(invoice_err)?;
        if let Some(form) = &form {
            crate::fa::check_form(&invoice, form).map_err(invoice_err)?;
        }
        Ok(invoice)
    }
}

/// Held while a sync writes to the store; released on drop.
#[derive(Debug)]
pub struct SyncLock {
    _file: File,
}

/// Storage used by the sync engine (ADR-0009: behind a trait, so SQLite can replace JSON later).
pub trait Store {
    /// Takes the exclusive sync lock without waiting.
    ///
    /// # Errors
    /// [`StoreError::Busy`] if another process holds it, or an I/O error.
    fn lock_for_sync(&self) -> Result<SyncLock, StoreError>;

    /// Reads the sync state (empty for a new store).
    ///
    /// # Errors
    /// I/O, parse or identity errors.
    fn sync_state(&self) -> Result<SyncState, StoreError>;

    /// Saves the sync state atomically.
    ///
    /// # Errors
    /// I/O errors.
    fn save_sync_state(&self, state: &SyncState) -> Result<(), StoreError>;

    /// Writes the invoices of `package` and merges its metadata, adding `role`. Deduplicates by
    /// KSeF number.
    ///
    /// # Errors
    /// I/O errors or unusable package metadata. Files written before the error stay; they are
    /// rewritten identically on the next attempt.
    fn ingest(&self, role: Role, package: &Package) -> Result<IngestReport, StoreError>;

    /// All stored invoices, sorted by KSeF number.
    ///
    /// # Errors
    /// I/O or parse errors.
    fn invoices(&self) -> Result<Vec<StoredInvoice>, StoreError>;
}

/// The JSON-file store of one profile.
#[derive(Debug, Clone)]
pub struct JsonStore {
    dir: PathBuf,
    nip: String,
    environment: Environment,
}

/// Key fields parsed from an `InvoiceMetadata` object; everything else stays raw.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct KeyFields {
    ksef_number: String,
    issue_date: jiff::civil::Date,
    #[serde(default)]
    permanent_storage_date: Option<jiff::Timestamp>,
}

#[derive(Deserialize)]
struct PackageMetadata {
    invoices: Vec<Box<RawValue>>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredEntry {
    roles: BTreeSet<Role>,
    metadata: Box<RawValue>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MetadataFile {
    version: u32,
    invoices: Vec<StoredEntry>,
}

impl JsonStore {
    /// The store of `profile` under the data directory (`$XDG_DATA_HOME/ksef-mcp/<profile>/`).
    ///
    /// # Errors
    /// [`StoreError::Location`] if the data directory cannot be located.
    pub fn for_profile(profile: &Profile) -> Result<Self, StoreError> {
        let base = paths::data_dir().map_err(StoreError::Location)?;
        Ok(Self::in_dir(&base.join(&profile.name), profile))
    }

    /// The store of `profile` in `dir`. Nothing is created until something is written.
    #[must_use]
    pub fn in_dir(dir: &Path, profile: &Profile) -> Self {
        Self {
            dir: dir.to_owned(),
            nip: profile.nip.as_str().to_owned(),
            environment: profile.environment,
        }
    }

    /// Store directory.
    #[must_use]
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Path of the XML of an invoice issued on `issue_date`.
    #[must_use]
    pub fn xml_path(&self, ksef_number: &str, issue_date: jiff::civil::Date) -> PathBuf {
        self.dir
            .join(XML_DIR)
            .join(format!("{:04}", issue_date.year()))
            .join(format!("{:02}", issue_date.month()))
            .join(format!("{ksef_number}.xml"))
    }

    fn io(path: &Path) -> impl FnOnce(io::Error) -> StoreError + '_ {
        move |source| StoreError::Io {
            path: path.to_owned(),
            source,
        }
    }

    fn ensure_dir(&self, dir: &Path) -> Result<(), StoreError> {
        paths::create_private_dir(dir).map_err(Self::io(dir))
    }

    fn read_optional(path: &Path) -> Result<Option<Vec<u8>>, StoreError> {
        match std::fs::read(path) {
            Ok(b) => Ok(Some(b)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(Self::io(path)(e)),
        }
    }

    fn write(&self, path: &Path, bytes: &[u8]) -> Result<(), StoreError> {
        paths::write_atomic(path, bytes).map_err(Self::io(path))
    }

    /// Reads `metadata.json` into a map by KSeF number.
    fn load_entries(&self) -> Result<BTreeMap<String, (KeyFields, StoredEntry)>, StoreError> {
        let path = self.dir.join(METADATA_FILE);
        let Some(bytes) = Self::read_optional(&path)? else {
            return Ok(BTreeMap::new());
        };
        let corrupt = |message: String| StoreError::Corrupt {
            path: path.clone(),
            message,
        };
        let file: MetadataFile =
            serde_json::from_slice(&bytes).map_err(|e| corrupt(e.to_string()))?;
        if file.version != FORMAT_VERSION {
            return Err(corrupt(format!("unknown version {}", file.version)));
        }
        let mut out = BTreeMap::new();
        for entry in file.invoices {
            let key: KeyFields = serde_json::from_str(entry.metadata.get())
                .map_err(|e| corrupt(format!("invoice metadata: {e}")))?;
            if !ksef_number::is_valid(&key.ksef_number) {
                return Err(corrupt(format!(
                    "invalid KSeF number {:?}",
                    key.ksef_number
                )));
            }
            out.insert(key.ksef_number.clone(), (key, entry));
        }
        Ok(out)
    }

    /// Writes `metadata.json`, one invoice per line, sorted by KSeF number.
    fn save_entries(
        &self,
        entries: &BTreeMap<String, (KeyFields, StoredEntry)>,
    ) -> Result<(), StoreError> {
        let path = self.dir.join(METADATA_FILE);
        let mut out = format!("{{\"version\":{FORMAT_VERSION},\"invoices\":[");
        for (i, (_, entry)) in entries.values().enumerate() {
            out.push_str(if i == 0 { "\n" } else { ",\n" });
            let line = serde_json::to_string(entry).map_err(|e| StoreError::Corrupt {
                path: path.clone(),
                message: format!("cannot serialise an entry: {e}"),
            })?;
            out.push_str(&line);
        }
        out.push_str("\n]}\n");
        self.ensure_dir(&self.dir)?;
        self.write(&path, out.as_bytes())
    }
}

impl Store for JsonStore {
    fn lock_for_sync(&self) -> Result<SyncLock, StoreError> {
        self.ensure_dir(&self.dir)?;
        let path = self.dir.join(LOCK_FILE);
        let file = paths::open_private(&path).map_err(Self::io(&path))?;
        match file.try_lock() {
            Ok(()) => Ok(SyncLock { _file: file }),
            Err(std::fs::TryLockError::WouldBlock) => Err(StoreError::Busy { path }),
            Err(std::fs::TryLockError::Error(e)) => Err(Self::io(&path)(e)),
        }
    }

    fn sync_state(&self) -> Result<SyncState, StoreError> {
        let path = self.dir.join(STATE_FILE);
        let Some(bytes) = Self::read_optional(&path)? else {
            return Ok(SyncState {
                version: FORMAT_VERSION,
                nip: self.nip.clone(),
                environment: self.environment,
                roles: BTreeMap::new(),
            });
        };
        let state: SyncState = serde_json::from_slice(&bytes).map_err(|e| StoreError::Corrupt {
            path: path.clone(),
            message: e.to_string(),
        })?;
        if state.version != FORMAT_VERSION {
            return Err(StoreError::Corrupt {
                path,
                message: format!("unknown version {}", state.version),
            });
        }
        if state.nip != self.nip || state.environment != self.environment {
            return Err(StoreError::Identity {
                dir: self.dir.clone(),
                stored_nip: state.nip,
                stored_env: state.environment,
                nip: self.nip.clone(),
                env: self.environment,
            });
        }
        Ok(state)
    }

    fn save_sync_state(&self, state: &SyncState) -> Result<(), StoreError> {
        let path = self.dir.join(STATE_FILE);
        let mut bytes = serde_json::to_vec_pretty(state).map_err(|e| StoreError::Corrupt {
            path: path.clone(),
            message: format!("cannot serialise: {e}"),
        })?;
        bytes.push(b'\n');
        self.ensure_dir(&self.dir)?;
        self.write(&path, &bytes)
    }

    fn ingest(&self, role: Role, package: &Package) -> Result<IngestReport, StoreError> {
        let meta: PackageMetadata = serde_json::from_slice(&package.metadata_json)
            .map_err(|e| StoreError::Package(format!("does not parse: {e}")))?;
        let mut parsed = Vec::with_capacity(meta.invoices.len());
        for raw in meta.invoices {
            let key: KeyFields = serde_json::from_str(raw.get())
                .map_err(|e| StoreError::Package(format!("invoice metadata: {e}")))?;
            if !ksef_number::is_valid(&key.ksef_number) {
                return Err(StoreError::Package(format!(
                    "invalid KSeF number {:?}",
                    key.ksef_number
                )));
            }
            if !package.invoices.contains_key(&key.ksef_number) {
                return Err(StoreError::Package(format!(
                    "no XML for {}",
                    key.ksef_number
                )));
            }
            parsed.push((key, raw));
        }

        let mut entries = self.load_entries()?;
        let mut report = IngestReport {
            invoices: parsed.len(),
            ..IngestReport::default()
        };

        // 1. Invoice XML.
        for (key, _) in &parsed {
            let xml = &package.invoices[&key.ksef_number];
            let path = self.xml_path(&key.ksef_number, key.issue_date);
            let known = entries.contains_key(&key.ksef_number);
            match Self::read_optional(&path)? {
                Some(existing) if existing == *xml => {
                    if known {
                        report.unchanged += 1;
                    } else {
                        report.new += 1;
                    }
                    continue;
                }
                Some(_) if known => {
                    tracing::warn!(ksef_number = %key.ksef_number, "stored XML differs from the new download; replacing it");
                    report.replaced_xml += 1;
                }
                _ => report.new += 1,
            }
            if let Some(parent) = path.parent() {
                self.ensure_dir(parent)?;
            }
            self.write(&path, xml)?;
        }

        // 2. Metadata, merged by KSeF number; the newest metadata wins, roles accumulate.
        for (key, raw) in parsed {
            let mut roles = entries
                .remove(&key.ksef_number)
                .map(|(_, e)| e.roles)
                .unwrap_or_default();
            roles.insert(role);
            entries.insert(
                key.ksef_number.clone(),
                (
                    key,
                    StoredEntry {
                        roles,
                        metadata: raw,
                    },
                ),
            );
        }
        if report.invoices > 0 || !self.dir.join(METADATA_FILE).exists() {
            self.save_entries(&entries)?;
        }
        Ok(report)
    }

    fn invoices(&self) -> Result<Vec<StoredInvoice>, StoreError> {
        Ok(self
            .load_entries()?
            .into_iter()
            .map(|(n, (key, entry))| StoredInvoice {
                xml_path: self.xml_path(&n, key.issue_date),
                ksef_number: n,
                issue_date: key.issue_date,
                permanent_storage_date: key.permanent_storage_date,
                roles: entry.roles,
                metadata: entry.metadata,
            })
            .collect())
    }
}

#[cfg(test)]
pub(crate) mod tests;
