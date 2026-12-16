//! Replay the journal up to its last complete record. Preserve an incomplete
//! final record before shortening the file, including in legacy segments.
use super::{journal_error, Attempts, MAX_LINE};
use crate::audit_chain_recovery::preserve_tail;
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Read};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

pub(super) fn open_file(path: &Path, create: bool) -> Result<File, String> {
    let file = OpenOptions::new()
        .read(true)
        .append(true)
        .create(create)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(journal_error)?;
    if !file.metadata().map_err(journal_error)?.is_file() {
        return Err("invalid decision journal file".into());
    }
    Ok(file)
}

pub(super) fn recover(path: &Path, file: &File, attempts: &mut Attempts) -> Result<u64, String> {
    let mut reader = BufReader::new(file);
    let mut line = Vec::new();
    let mut end = 0;
    loop {
        line.clear();
        let n = (&mut reader)
            .take((MAX_LINE + 2) as u64)
            .read_until(b'\n', &mut line)
            .map_err(journal_error)?;
        if n == 0 {
            break;
        }
        if n > MAX_LINE + 1 {
            return Err("decision record too large".into());
        }
        if let Some(record) = line.strip_suffix(b"\n") {
            let envelope = serde_json::from_slice(record)
                .map_err(|e| format!("decision journal parse: {e}"))?;
            attempts.remember(envelope);
            end += n as u64;
        } else {
            preserve_tail(path, end, &line)?;
            file.set_len(end).map_err(journal_error)?;
            break;
        }
    }
    file.sync_all().map_err(journal_error)?;
    Ok(end)
}
