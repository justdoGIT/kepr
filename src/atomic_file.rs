// atomic_file.rs — the one durable "replace this file" helper for every
// daemon-owned file (credentials, .meta sidecars, the rollback counters,
// master-key envelopes, FIDO2 registrations, share state).
//
//   1. a temp file next to the target with an unpredictable name,
//      created O_EXCL at `mode` (never wider, not even briefly);
//   2. write + fsync the data;
//   3. rename over the target (atomic on one filesystem);
//   4. fsync the directory so the rename itself survives a crash.
//
// Without (2) a crash after the rename can leave a zero-length file on
// ext4 (no auto_da_alloc), xfs or btrfs; without (4) the old name can
// come back. Any failure removes the temp file.

use std::fs;
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::Path;

fn tmp_name(path: &Path) -> Result<std::path::PathBuf, String> {
    let mut rnd = [0u8; 8];
    getrandom::fill(&mut rnd).map_err(|e| format!("CSPRNG failure: {e}"))?;
    let name = path
        .file_name()
        .ok_or("invalid path (no file name)")?
        .to_string_lossy();
    Ok(path.with_file_name(format!(".{name}.tmp.{}", hex::encode(rnd))))
}

/// fsync a directory (makes a rename or unlink inside it durable).
pub fn sync_dir(dir: &Path) -> Result<(), String> {
    fs::File::open(dir)
        .and_then(|d| d.sync_all())
        .map_err(|e| format!("{}: fsync: {e}", dir.display()))
}

/// Create private state directories and persist each new directory entry.
pub fn create_state_dir(path: &Path) -> Result<(), String> {
    if path.is_dir() {
        return Ok(());
    }
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    create_state_dir(parent)?;
    match fs::DirBuilder::new().mode(0o700).create(path) {
        Ok(()) => sync_dir(parent),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists && path.is_dir() => {
            sync_dir(parent)
        }
        Err(e) => Err(format!("{}: create directory: {e}", path.display())),
    }
}

/// A failed directory sync can leave the replacement visible. Callers
/// maintaining a rollback floor must distinguish it from an unpublished file.
#[derive(Debug)]
pub enum WriteError {
    BeforeRename(String),
    AfterRename(String),
}

impl From<String> for WriteError {
    fn from(error: String) -> Self {
        Self::BeforeRename(error)
    }
}

impl From<WriteError> for String {
    fn from(error: WriteError) -> Self {
        match error {
            WriteError::BeforeRename(e) | WriteError::AfterRename(e) => e,
        }
    }
}

/// Durably replace `path` with `bytes`, created at `mode`.
pub fn write(path: &Path, bytes: &[u8], mode: u32) -> Result<(), String> {
    write_tracked(path, bytes, mode).map_err(String::from)
}

pub fn write_tracked(path: &Path, bytes: &[u8], mode: u32) -> Result<(), WriteError> {
    let dir = path
        .parent()
        .ok_or_else(|| "invalid path (no parent)".to_string())?;
    let tmp = tmp_name(path)?;
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(&tmp)
        .map_err(|e| format!("{}: {e}", tmp.display()))?;
    let result = (|| {
        f.write_all(bytes)
            .and_then(|_| f.sync_all())
            .map_err(|e| format!("{}: {e}", tmp.display()))?;
        drop(f);
        fs::rename(&tmp, path).map_err(|e| format!("{}: {e}", path.display()))
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result?;
    #[cfg(test)]
    if tests::take_sync_failure(path) {
        return Err(WriteError::AfterRename("directory sync failed".into()));
    }
    sync_dir(dir).map_err(WriteError::AfterRename)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    thread_local! {
        static FAIL_SYNC: std::cell::RefCell<Option<std::path::PathBuf>> = const { std::cell::RefCell::new(None) };
    }

    pub(crate) fn fail_directory_sync(path: &Path) {
        FAIL_SYNC.set(Some(path.to_owned()));
    }

    pub(super) fn take_sync_failure(path: &Path) -> bool {
        FAIL_SYNC.with_borrow_mut(|p| p.take_if(|v| v == path).is_some())
    }

    #[test]
    fn post_rename_failure_leaves_the_replacement_visible() {
        let d = tempfile::tempdir().unwrap();
        let target = d.path().join("state");
        write(&target, b"old", 0o600).unwrap();
        fail_directory_sync(&target);
        assert!(matches!(
            write_tracked(&target, b"new", 0o600),
            Err(WriteError::AfterRename(_))
        ));
        assert_eq!(fs::read(target).unwrap(), b"new");
    }

    #[test]
    fn replaces_with_mode_and_leaves_no_temp_files() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("cred");
        write(&p, b"one", 0o600).unwrap();
        write(&p, b"two", 0o600).unwrap();
        assert_eq!(fs::read(&p).unwrap(), b"two");
        assert_eq!(
            fs::metadata(&p).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(fs::read_dir(d.path()).unwrap().count(), 1);
    }

    #[test]
    fn a_failed_write_cleans_up() {
        let d = tempfile::tempdir().unwrap();
        // Renaming a file over a non-empty directory fails.
        let target = d.path().join("dir");
        fs::create_dir(&target).unwrap();
        fs::write(target.join("x"), b"x").unwrap();
        assert!(matches!(
            write_tracked(&target, b"data", 0o600),
            Err(WriteError::BeforeRename(_))
        ));
        assert_eq!(fs::read_dir(d.path()).unwrap().count(), 1);
    }
}
