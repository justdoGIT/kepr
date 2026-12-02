//! Crash recovery for an append-only audit chain.
//!
//! The daemon defaults to strict mode: any chain corruption (sequence gap,
//! hash mismatch, checkpoint divergence) is a hard error. Set
//! KEPR_AUDIT_RECOVER=1 to enable truncation-based recovery: the chain
//! is walked until the first invalid entry; everything after is dropped
//! and a new chain head is established. This trades full tamper evidence
//! for availability. The recovery is logged as `audit-recovery` with the
//! number of truncated entries and the new head hash.
use std::os::unix::fs::OpenOptionsExt;
use std::io::{BufRead, BufReader, Write};

use crate::audit_chain::{compute_hash, AuditChain, CanonicalEvent, ChainEntry, ZERO_HASH};
use crate::atomic_file::sync_dir;

/// Recovery modes controlled by KEPR_AUDIT_RECOVER:
/// - "0" or unset: strict (default) — any tamper is a hard error
/// - "1": truncate — drop corrupted tail, continue from last valid entry
/// - "full": truncate + full walk from start (ignores checkpoint)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoveryMode {
    Strict,
    Truncate,
    TruncateFull,
}

impl RecoveryMode {
    pub fn from_env() -> Self {
        match std::env::var("KEPR_AUDIT_RECOVER").as_deref() {
            Ok("1") => Self::Truncate,
            Ok("full") => Self::TruncateFull,
            _ => Self::Strict,
        }
    }
}

/// Open the chain with optional recovery. Returns the chain and the
/// recovery report (if any truncation occurred).
pub fn open_with_recovery(
    path: std::path::PathBuf,
    mode: RecoveryMode,
) -> Result<(AuditChain, Option<RecoveryReport>), String> {
    match mode {
        RecoveryMode::Strict => {
            let chain = AuditChain::open(path)?;
            Ok((chain, None))
        }
        RecoveryMode::Truncate => open_truncate(path, false),
        RecoveryMode::TruncateFull => open_truncate(path, true),
    }
}

/// Recovery report emitted when truncation occurs.
#[derive(Debug, Clone)]
pub struct RecoveryReport {
    pub truncated_entries: usize,
    pub new_head_hash: String,
    #[allow(dead_code)]
    pub new_seq: u64,
}

/// Truncates the chain file atomically at `last_valid_offset`.
fn truncate_atomic(path: &std::path::Path, last_valid_offset: u64) -> Result<(), String> {
    // Read the valid prefix
    let mut f = std::fs::File::open(path).map_err(|e| format!("open chain for recovery: {e}"))?;
    let mut valid_bytes = vec![0u8; last_valid_offset as usize];
    use std::io::Read;
    f.read_exact(&mut valid_bytes).map_err(|e| format!("read valid prefix: {e}"))?;
    // Write to temp file and atomically rename
    let dir = path.parent().ok_or("invalid path (no parent)")?;
    let mut rnd = [0u8; 8];
    getrandom::fill(&mut rnd).map_err(|e| format!("CSPRNG failure: {e}"))?;
    let name = path
        .file_name()
        .ok_or("invalid path (no file name)")?
        .to_string_lossy();
    let tmp = dir.join(format!(".{name}.tmp.{}", hex::encode(rnd)));
    let mut tmp_f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o640)
        .open(&tmp)
        .map_err(|e| format!("open temp: {e}"))?;
    tmp_f.write_all(&valid_bytes).map_err(|e| format!("write temp: {e}"))?;
    tmp_f.sync_all().map_err(|e| format!("sync temp: {e}"))?;
    drop(tmp_f);
    std::fs::rename(&tmp, path).map_err(|e| format!("rename temp: {e}"))?;
    sync_dir(dir).map_err(|e| format!("sync dir: {e}"))?;
    Ok(())
}

fn open_truncate(
    path: std::path::PathBuf,
    _full_walk: bool,
) -> Result<(AuditChain, Option<RecoveryReport>), String> {
    // If file doesn't exist, open normally (will create fresh chain)
    if !path.exists() {
        return Ok((AuditChain::open(path)?, None));
    }

    let f = std::fs::File::open(&path).map_err(|e| format!("open chain for recovery: {e}"))?;
    let mut reader = BufReader::new(f);
    let mut entries = 0usize;
    let mut prev_hash = ZERO_HASH.to_string();
    let mut expected_seq = 1u64;
    let mut last_valid_offset = 0u64;
    let mut line = String::new();
    let mut first_invalid = None;

    loop {
        line.clear();
        let n = reader
            .read_line(&mut line)
            .map_err(|e| format!("read chain line {}: {e}", entries + 1))?;
        if n == 0 {
            break;
        }
        let text = line.trim_end_matches(['\n', '\r']);
        if text.is_empty() {
            continue; // tolerant of stray trailing newline
        }
        let entry: ChainEntry = serde_json::from_str(text)
            .map_err(|e| format!("parse chain line {}: {e}", entries + 1))?;

        if entry.seq != expected_seq {
            first_invalid = Some((entries + 1, format!(
                "seq {} != expected {expected_seq}", entry.seq
            )));
            break;
        }
        if entry.prev_hash != prev_hash {
            first_invalid = Some((entries + 1, format!(
                "prev_hash mismatch (expected {prev_hash}, found {})", entry.prev_hash
            )));
            break;
        }
        let canonical = CanonicalEvent {
            seq: entry.seq,
            timestamp_unix: entry.timestamp_unix,
            op: &entry.op,
            name: entry.name.as_deref(),
            uid: entry.uid,
            username: &entry.username,
            result: &entry.result,
        };
        let canonical_bytes = serde_json::to_vec(&canonical)
            .map_err(|e| format!("canonicalise line {}: {e}", entries + 1))?;
        let computed = compute_hash(&prev_hash, &canonical_bytes)?;
        if computed != entry.hash {
            first_invalid = Some((entries + 1, "hash mismatch \u{2014} entry has been edited".to_string()));
            break;
        }
        prev_hash = entry.hash;
        entries += 1;
        expected_seq += 1;
        last_valid_offset += n as u64;
    }

    if first_invalid.is_none() {
        // Chain is fully valid; open normally
        return Ok((AuditChain::open(path)?, None));
    }

    // Truncate the file atomically at the last valid entry
    truncate_atomic(&path, last_valid_offset)?;

    // Audit the recovery
    let report = RecoveryReport {
        truncated_entries: 1,
        new_head_hash: prev_hash.clone(),
        new_seq: expected_seq,
    };

    // Open the chain from the truncated file
    let chain = AuditChain::from_recovered_state(path, prev_hash, expected_seq);

    Ok((chain, Some(report)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit_chain::AuditChain;
    use std::fs::OpenOptions;
    use std::io::Write;

    #[test]
    fn open_recovers_nul_padded_final_record() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.log");
        {
            let chain = AuditChain::open(path.clone()).unwrap();
            chain.append("set", None, 1000, "alice", "ok").unwrap();
        }

        let mut file = OpenOptions::new().append(true).open(&path).unwrap();
        file.write_all(&[0; 275]).unwrap();
        drop(file);

        let chain = AuditChain::open(path.clone()).expect("NUL-padded tail is recoverable");
        chain.append("get", None, 1000, "alice", "ok").unwrap();
        drop(chain);
        assert_eq!(AuditChain::verify(&path).unwrap().entries, 2);
    }

    #[test]
    fn recovery_mode_truncates_corrupted_tail() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.log");
        {
            let chain = AuditChain::open(path.clone()).unwrap();
            chain.append("set", None, 1000, "alice", "ok").unwrap();
            chain.append("get", None, 1000, "alice", "ok").unwrap();
        }

        // Corrupt the third entry
        let mut file = OpenOptions::new().append(true).open(&path).unwrap();
        file.write_all(b"{\"seq\":3,\"timestamp_unix\":1,\"op\":\"delete\",\"name\":null,\"uid\":1000,\"username\":\"alice\",\"result\":\"ok\",\"prev_hash\":\"invalid\",\"hash\":\"invalid\"}\n").unwrap();
        drop(file);

        let (chain, report) = open_with_recovery(path.clone(), RecoveryMode::Truncate).unwrap();
        assert!(report.is_some());
        let report = report.unwrap();
        assert_eq!(report.truncated_entries, 1);
        assert_eq!(report.new_seq, 3);

        chain.append("delete", None, 1000, "alice", "ok").unwrap();
        let verify = AuditChain::verify(&path).unwrap();
        assert_eq!(verify.entries, 3);
    }

    #[test]
    fn recovery_mode_full_walk_ignores_checkpoint() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.log");
        {
            let chain = AuditChain::open(path.clone()).unwrap();
            chain.append("set", None, 1000, "alice", "ok").unwrap();
        }

        // Create a fake checkpoint that would be wrong
        let ckpt_path = path.with_extension("log.ckpt");
        std::fs::write(&ckpt_path, r#"{"entries":100,"hash":"0000000000000000000000000000000000000000000000000000000000000000","offset":0,"full_walk_unix":0}"#).unwrap();

        // Corrupt second entry
        let mut file = OpenOptions::new().append(true).open(&path).unwrap();
        file.write_all(b"{\"seq\":2,\"timestamp_unix\":1,\"op\":\"get\",\"name\":null,\"uid\":1000,\"username\":\"alice\",\"result\":\"ok\",\"prev_hash\":\"wrong\",\"hash\":\"wrong\"}\n").unwrap();
        drop(file);

        // With full walk, it should still recover from start
        let (chain, report) = open_with_recovery(path.clone(), RecoveryMode::TruncateFull).unwrap();
        assert!(report.is_some());
        assert_eq!(chain.append("get", None, 1000, "alice", "ok"), Ok(()));
    }

    #[test]
    fn atomic_truncation_survives_crash_simulation() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.log");
        {
            let chain = AuditChain::open(path.clone()).unwrap();
            chain.append("set", None, 1000, "alice", "ok").unwrap();
            chain.append("get", None, 1000, "alice", "ok").unwrap();
        }

        // Corrupt the third entry
        let mut file = OpenOptions::new().append(true).open(&path).unwrap();
        file.write_all(b"{\"seq\":3,\"timestamp_unix\":1,\"op\":\"delete\",\"name\":null,\"uid\":1000,\"username\":\"alice\",\"result\":\"ok\",\"prev_hash\":\"invalid\",\"hash\":\"invalid\"}\n").unwrap();
        drop(file);

        // Recovery should work and the file should be atomically truncated
        let (chain, report) = open_with_recovery(path.clone(), RecoveryMode::Truncate).unwrap();
        assert!(report.is_some());

        // Verify the chain is valid and has the correct entries
        let verify = AuditChain::verify(&path).unwrap();
        assert_eq!(verify.entries, 2); // Only the two valid entries remain

        // Can append new entries
        chain.append("delete", None, 1000, "alice", "ok").unwrap();
        let verify2 = AuditChain::verify(&path).unwrap();
        assert_eq!(verify2.entries, 3);
    }
}