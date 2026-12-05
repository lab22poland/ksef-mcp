//! Per-user directories (design §2.2), resolved with `std::env` only.
//!
//! Data: `$XDG_DATA_HOME/ksef-mcp/` (default `~/.local/share/ksef-mcp/`), the local invoice store.
//! State: `$XDG_STATE_HOME/ksef-mcp/` (default `~/.local/state/ksef-mcp/`).
//! Directories are created `0700` and files `0600`.

use std::fs::{DirBuilder, File, OpenOptions};
use std::io::{self, Write as _};
use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};

const APP_DIR: &str = "ksef-mcp";

/// Resolves `$<var>` or `$HOME/<fallback>`, accepting absolute paths only (XDG Base Directory spec).
fn xdg_dir(var: &str, fallback: &str) -> Option<PathBuf> {
    std::env::var_os(var)
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .or_else(|| {
            std::env::var_os("HOME")
                .map(PathBuf::from)
                .filter(|p| p.is_absolute())
                .map(|h| h.join(fallback))
        })
        .map(|p| p.join(APP_DIR))
}

/// State directory: rate limiter files.
///
/// # Errors
/// [`io::ErrorKind::NotFound`] if neither `XDG_STATE_HOME` nor `HOME` is an absolute path.
pub fn state_dir() -> io::Result<PathBuf> {
    xdg_dir("XDG_STATE_HOME", ".local/state").ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::NotFound,
            "cannot locate the state directory: set HOME or XDG_STATE_HOME",
        )
    })
}

/// Data directory: the local invoice store, one subdirectory per profile (ADR-0009).
///
/// # Errors
/// [`io::ErrorKind::NotFound`] if neither `XDG_DATA_HOME` nor `HOME` is an absolute path.
pub fn data_dir() -> io::Result<PathBuf> {
    xdg_dir("XDG_DATA_HOME", ".local/share").ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::NotFound,
            "cannot locate the data directory: set HOME or XDG_DATA_HOME",
        )
    })
}

/// Creates `dir` and its missing parents with mode `0700`.
///
/// # Errors
/// Any I/O error.
pub fn create_private_dir(dir: &Path) -> io::Result<()> {
    DirBuilder::new().recursive(true).mode(0o700).create(dir)
}

/// Opens (creating if needed) a `0600` file for reading and writing, without truncating it.
///
/// # Errors
/// Any I/O error.
pub fn open_private(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(path)
}

/// Replaces `path` atomically: writes a `0600` temporary file next to it, syncs it, then renames.
///
/// # Errors
/// Any I/O error. The temporary file is removed on failure.
pub fn write_atomic(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let file_name = path
        .file_name()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "path has no file name"))?;
    let mut tmp_name = file_name.to_owned();
    tmp_name.push(format!(".tmp.{}", std::process::id()));
    let tmp = path.with_file_name(tmp_name);
    let result = (|| {
        let mut f = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        std::fs::rename(&tmp, path)
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
}

/// A fresh, empty `0700` directory under the system temp dir, removed on drop. Test-only.
#[cfg(test)]
#[derive(Debug)]
pub(crate) struct TempDir(PathBuf);

#[cfg(test)]
impl TempDir {
    pub fn new(label: &str) -> Self {
        use std::sync::atomic::{AtomicUsize, Ordering};
        static N: AtomicUsize = AtomicUsize::new(0);
        let p = std::env::temp_dir().join(format!(
            "ksef-mcp-test-{label}-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::SeqCst)
        ));
        let _ = std::fs::remove_dir_all(&p);
        create_private_dir(&p).expect("temp dir");
        Self(p)
    }

    pub fn path(&self) -> &Path {
        &self.0
    }
}

#[cfg(test)]
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt as _;

    #[test]
    fn private_dirs_and_atomic_files() {
        let t = TempDir::new("paths");
        let dir = t.path().join("a/b");
        create_private_dir(&dir).expect("dir");
        let mode = std::fs::metadata(&dir).expect("meta").permissions().mode();
        assert_eq!(mode & 0o777, 0o700);

        let file = dir.join("x.json");
        write_atomic(&file, b"one").expect("write");
        write_atomic(&file, b"two").expect("overwrite");
        assert_eq!(std::fs::read(&file).expect("read"), b"two");
        let mode = std::fs::metadata(&file).expect("meta").permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        let leftovers: Vec<_> = std::fs::read_dir(&dir)
            .expect("ls")
            .filter_map(Result::ok)
            .filter(|e| e.file_name().to_string_lossy().contains(".tmp."))
            .collect();
        assert!(leftovers.is_empty());
    }
}
