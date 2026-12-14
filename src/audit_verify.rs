// audit_verify.rs — walking the audit chain (split out of audit_chain.rs).
//
// `verify` checks the whole file; `verify_from` starts at a trusted
// checkpoint (audit_checkpoint.rs) so a start-up only reads what was
// appended since the last one.

use std::fs::File;
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom};
use std::path::Path;

use crate::audit_chain::{AuditChain, ChainEntry, ZERO_HASH};
use crate::audit_checkpoint::Checkpoint;

/// Summary of a verification pass. `entries` is the count of
/// chain entries successfully validated; `last_hash` is the head
/// (matches the chain's authoritative head if the file is intact).
#[derive(Debug, PartialEq, Eq)]
pub struct VerifyReport {
    pub entries: usize,
    pub last_hash: String,
    /// Bytes of the file the verified entries end at.
    pub end_offset: u64,
}

impl AuditChain {
    /// Walk the chain at `path`, verifying each H_n =
    /// SHA-256(H_{n-1} || canonical_event_bytes_n). Returns the
    /// number of validated entries plus the final head; any
    /// tamper (edit, delete, reorder, insert) fails the hash
    /// recomputation OR the prev_hash continuity and surfaces
    /// here with a line number.
    ///
    /// Public so a future `kepr audit verify` CLI command and ops
    /// scripts can call it directly. Cheap to read-only invoke
    /// even on a multi-megabyte chain — a single sequential pass
    /// with one SHA-256 per entry.
    pub fn verify(path: &Path) -> Result<VerifyReport, String> {
        Self::verify_from(path, None)
    }

    /// [`verify`](Self::verify) from a trusted checkpoint: the entries
    /// before `start.offset` are not re-read.
    pub fn verify_from(path: &Path, start: Option<&Checkpoint>) -> Result<VerifyReport, String> {
        visit_from(path, start, |_| {})
    }
}

pub(crate) fn visit(path: &Path, visitor: impl FnMut(ChainEntry)) -> Result<VerifyReport, String> {
    visit_from(path, None, visitor)
}

fn visit_from(
    path: &Path,
    start: Option<&Checkpoint>,
    visitor: impl FnMut(ChainEntry),
) -> Result<VerifyReport, String> {
    let (file, end) =
        crate::audit::snapshot(path).map_err(|e| format!("open chain for verify: {e}"))?;
    scan(&file, end, start, false, visitor).map(|(report, _)| report)
}

// Audit event fields come from a bounded request frame. Leave room for
// JSON re-escaping while bounding memory for a damaged record on disk.
pub(crate) const MAX_LINE: usize = 8 * kepr_core::protocol::MAX_MSG_BYTES;

/// Walk complete records through `end`. At startup only, return an
/// unterminated tail so the caller can preserve it before repairing the log.
pub(crate) fn scan(
    mut file: &File,
    end: u64,
    start: Option<&Checkpoint>,
    recover_tail: bool,
    mut visitor: impl FnMut(ChainEntry),
) -> Result<(VerifyReport, Option<Vec<u8>>), String> {
    let (mut entries, mut prev_hash, mut offset) = (0usize, ZERO_HASH.to_string(), 0u64);
    if let Some(c) = start {
        if c.offset > end {
            return Err("audit checkpoint is beyond the end of the chain".into());
        }
        (entries, prev_hash, offset) = (c.entries as usize, c.hash.clone(), c.offset);
    }
    file.seek(SeekFrom::Start(offset))
        .map_err(|e| format!("seek chain: {e}"))?;
    let mut reader = BufReader::new(file.take(end - offset));
    let mut expected_seq = entries as u64 + 1;
    let mut idx = entries;
    let mut line = Vec::new();
    let tail = loop {
        line.clear();
        let n = (&mut reader)
            .take((MAX_LINE + 1) as u64)
            .read_until(b'\n', &mut line)
            .map_err(|e| format!("read chain line {}: {e}", idx + 1))?;
        if n > MAX_LINE {
            return Err(format!("chain line {}: record too large", idx + 1));
        }
        if n == 0 {
            if offset != end {
                return Err("audit chain shortened during verification".into());
            }
            break None;
        }
        idx += 1;
        if line.last() != Some(&b'\n') {
            if recover_tail && offset + n as u64 == end {
                break Some(line);
            }
            return Err(format!("chain line {idx}: incomplete record"));
        }
        offset += n as u64;
        if line == b"\n" || line == b"\r\n" {
            continue;
        }
        let entry: ChainEntry =
            serde_json::from_slice(&line).map_err(|e| format!("parse chain line {idx}: {e}"))?;
        if entry.seq != expected_seq {
            return Err(format!(
                "chain line {idx}: seq {} != expected {expected_seq} (reordered or dropped entry)",
                entry.seq
            ));
        }
        if entry.prev_hash != prev_hash {
            return Err(format!(
                "chain line {idx}: prev_hash mismatch (expected {prev_hash}, found {})",
                entry.prev_hash
            ));
        }
        let computed = entry
            .computed_hash()
            .map_err(|e| format!("chain line {idx}: {e}"))?;
        if computed != entry.hash {
            return Err(format!(
                "chain line {idx}: hash mismatch — entry has been edited"
            ));
        }
        prev_hash = computed;
        visitor(entry);
        entries += 1;
        expected_seq += 1;
    };
    Ok((
        VerifyReport {
            entries,
            last_hash: prev_hash,
            end_offset: offset,
        },
        tail,
    ))
}
