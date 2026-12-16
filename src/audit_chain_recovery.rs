//! Recover an interrupted append while retaining its bytes for inspection.

use std::fs::{File, OpenOptions};
use std::io::{self, ErrorKind};
use std::os::unix::fs::{FileExt, OpenOptionsExt};
use std::path::Path;

use crate::{atomic_file, audit_checkpoint, audit_verify};

pub(crate) fn open_file(path: &Path) -> Result<File, String> {
    let mut options = OpenOptions::new();
    options
        .read(true)
        .append(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    let file = match options.open(path) {
        Err(e) if e.kind() == ErrorKind::NotFound => {
            if audit_checkpoint::path_for(path)
                .try_exists()
                .map_err(|e| format!("audit checkpoint stat: {e}"))?
            {
                return Err("audit log is missing but its checkpoint exists".into());
            }
            options.create_new(true).mode(0o640).open(path)
        }
        result => result,
    }
    .map_err(|e| format!("open audit chain: {e}"))?;
    if !file
        .metadata()
        .map_err(|e| format!("audit chain stat: {e}"))?
        .is_file()
    {
        return Err("audit chain must be a regular file".into());
    }
    Ok(file)
}

/// Persist the exact bytes before truncating either audit ledger. A
/// deterministic evidence name makes a retry after interruption safe.
pub(crate) fn preserve_tail(path: &Path, end: u64, tail: &[u8]) -> Result<(), String> {
    let mut name = path.file_name().ok_or("missing log file name")?.to_owned();
    let digest = crate::daemon_eco::cipher::sha256(&[tail]);
    name.push(format!(".torn-{end}-{}", hex::encode(digest)));
    let evidence = path.with_file_name(name);
    atomic_file::write(&evidence, tail, 0o600)
        .map_err(|e| format!("preserve interrupted log record: {e}"))?;
    eprintln!(
        "[kepr-daemon] preserved {} interrupted log bytes at {}",
        tail.len(),
        evidence.display()
    );
    Ok(())
}

/// Undo an append that reported a write or sync error. Leave its bytes
/// in place if writing the evidence file also fails.
pub(crate) fn rollback(path: &Path, file: &File, end: u64, max: usize) -> Result<(), String> {
    let len = file.metadata().map_err(|e| e.to_string())?.len();
    let bytes = len
        .checked_sub(end)
        .filter(|n| *n <= max as u64)
        .ok_or("log changed during append")?;
    if bytes > 0 {
        let mut tail = vec![0; bytes as usize];
        file.read_exact_at(&mut tail, end)
            .map_err(|e| e.to_string())?;
        preserve_tail(path, end, &tail)?;
        file.set_len(end).map_err(|e| e.to_string())?;
    }
    file.sync_all().map_err(|e| e.to_string())
}

pub(crate) fn snapshot(path: &Path) -> io::Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    if !file.metadata()?.is_file() {
        return Err(io::Error::other("audit chain must be a regular file"));
    }
    Ok(file)
}

pub(crate) fn recover(
    path: &Path,
    file: &File,
    len: u64,
) -> Result<audit_verify::VerifyReport, String> {
    let start = audit_checkpoint::usable(path);
    let (report, tail) = audit_verify::scan(file, len, start.as_ref(), true, |_| {})?;
    if let Some(tail) = tail {
        preserve_tail(path, report.end_offset, &tail)?;
        file.set_len(report.end_offset)
            .map_err(|e| format!("repair audit chain: {e}"))?;
    }
    file.sync_all()
        .map_err(|e| format!("sync audit chain: {e}"))?;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    atomic_file::sync_dir(parent)?;
    audit_checkpoint::save(path, &report, start.as_ref());
    Ok(report)
}

#[cfg(test)]
mod tests {
    use crate::audit_chain::AuditChain;

    #[test]
    fn strict_open_succeeds_on_valid_chain() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.log");
        {
            let chain = AuditChain::open(path.clone()).unwrap();
            chain.append("set", None, 1000, "alice", "ok").unwrap();
        }
        assert!(AuditChain::open(path).is_ok());
    }

    #[test]
    fn strict_open_fails_on_corrupted_chain() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.log");
        {
            let chain = AuditChain::open(path.clone()).unwrap();
            chain.append("set", None, 1000, "alice", "ok").unwrap();
        }

        // Corrupt the second entry
        use std::fs::OpenOptions;
        use std::io::Write;
        let mut file = OpenOptions::new().append(true).open(&path).unwrap();
        file.write_all(b"{\"seq\":2,\"timestamp_unix\":1,\"op\":\"delete\",\"name\":null,\"uid\":1000,\"username\":\"alice\",\"result\":\"ok\",\"prev_hash\":\"invalid\",\"hash\":\"invalid\"}\n").unwrap();
        drop(file);

        assert!(AuditChain::open(path).is_err());
    }
}
