// audit_chain.rs — append-only hash-chained audit log.
//
// Each JSONL record hashes its predecessor's digest and its canonical
// event bytes. The singleton daemon and the chain mutex serialize writes.

use std::fs::{self, File};
use std::io::{self, Write};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

/// 32-byte zero hash, hex-encoded, used as `prev_hash` for the
/// first entry in any chain. Distinct from any real SHA-256 output
/// (the probability of SHA-256 collision against this is negligible),
/// so verifiers can distinguish "genesis" from "tampered prev_hash".
pub(crate) const ZERO_HASH: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

/// On-disk record. One per line, JSON-encoded. The `hash` and
/// `prev_hash` fields are derivable from the rest, but storing them
/// explicitly makes the file self-describing — a verifier can flag
/// "computed hash != stored hash" as a tamper signal without
/// re-deriving from outside state.
#[derive(Serialize, Deserialize, Debug, PartialEq, Eq, Clone)]
pub struct ChainEntry {
    pub seq: u64,
    pub timestamp_unix: u64,
    pub op: String,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub name: Option<String>,
    pub uid: u32,
    pub username: String,
    pub result: String,
    pub prev_hash: String,
    pub hash: String,
}

/// Subset of `ChainEntry` that participates in the hash. Excludes
/// `prev_hash` and `hash` themselves (those are the chain
/// metadata). serde-json's struct serialisation preserves field
/// order across Rust versions, so the byte-stream is stable.
#[derive(Serialize)]
pub(crate) struct CanonicalEvent<'a> {
    pub(crate) seq: u64,
    pub(crate) timestamp_unix: u64,
    pub(crate) op: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) name: Option<&'a str>,
    pub(crate) uid: u32,
    pub(crate) username: &'a str,
    pub(crate) result: &'a str,
}

/// The daemon holds one live chain per state directory.
#[derive(Debug)]
pub struct AuditChain {
    path: PathBuf,
    file: File,
    device: u64,
    inode: u64,
    state: Mutex<ChainState>,
}

#[derive(Debug)]
struct ChainState {
    last_hash: String,
    next_seq: u64,
    end_offset: u64,
    append_failed: bool,
}

impl AuditChain {
    /// Recover the chain head from the latest usable startup checkpoint.
    /// A full walk can be forced with `KEPR_AUDIT_FULL_VERIFY=1`.
    pub fn open(path: PathBuf) -> Result<Self, String> {
        let file = crate::audit_chain_recovery::open_file(&path)?;
        let metadata = file
            .metadata()
            .map_err(|e| format!("audit chain stat: {e}"))?;
        let report = crate::audit_chain_recovery::recover(&path, &file, metadata.len())?;
        Ok(Self {
            path,
            file,
            device: metadata.dev(),
            inode: metadata.ino(),
            state: Mutex::new(ChainState {
                last_hash: report.last_hash,
                next_seq: report.entries as u64 + 1,
                end_offset: report.end_offset,
                append_failed: false,
            }),
        })
    }

    /// Readers can scan the committed prefix without holding the writer lock.
    pub fn snapshot_len(&self, path: &Path, file: &File) -> io::Result<Option<u64>> {
        if self.path != path {
            return Ok(None);
        }
        let state = self
            .state
            .lock()
            .map_err(|_| io::Error::other("audit chain mutex poisoned"))?;
        if state.append_failed || self.changed(&file.metadata()?, state.end_offset) {
            return Err(io::Error::other("audit chain changed or requires recovery"));
        }
        Ok(Some(state.end_offset))
    }

    fn changed(&self, metadata: &fs::Metadata, end_offset: u64) -> bool {
        metadata.dev() != self.device
            || metadata.ino() != self.inode
            || metadata.len() != end_offset
    }

    /// Append a new event to the chain. Computes the new hash
    /// over (prev_hash || canonical_event_bytes), writes the line,
    /// updates the in-memory head. Lock is held across the file
    /// write so a concurrent `append` from another worker thread
    /// can't interleave hashes.
    pub fn append(
        &self,
        op: &str,
        name: Option<&str>,
        uid: u32,
        username: &str,
        result: &str,
    ) -> Result<(), String> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| "audit chain mutex poisoned")?;
        if state.append_failed {
            return Err("audit chain requires recovery".into());
        }
        let metadata = fs::metadata(&self.path).map_err(|e| format!("audit chain stat: {e}"))?;
        if self.changed(&metadata, state.end_offset) {
            state.append_failed = true;
            return Err("audit chain changed outside the daemon".into());
        }
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let canonical = CanonicalEvent {
            seq: state.next_seq,
            timestamp_unix: now,
            op,
            name,
            uid,
            username,
            result,
        };
        let canonical_bytes =
            serde_json::to_vec(&canonical).map_err(|e| format!("canonicalise event: {e}"))?;
        let new_hash = compute_hash(&state.last_hash, &canonical_bytes)?;

        let entry = ChainEntry {
            seq: state.next_seq,
            timestamp_unix: now,
            op: op.to_string(),
            name: name.map(|s| s.to_string()),
            uid,
            username: username.to_string(),
            result: result.to_string(),
            prev_hash: state.last_hash.clone(),
            hash: new_hash.clone(),
        };
        let mut line =
            serde_json::to_string(&entry).map_err(|e| format!("serialize entry: {e}"))?;
        line.push('\n');
        if line.len() > crate::audit_verify::MAX_LINE {
            return Err("audit record too large".into());
        }

        let mut file = &self.file;
        if let Err(error) = file
            .write_all(line.as_bytes())
            .and_then(|_| file.sync_all())
        {
            if let Err(rollback) = crate::audit_chain_recovery::rollback(
                &self.path,
                file,
                state.end_offset,
                line.len(),
            ) {
                state.append_failed = true;
                return Err(format!(
                    "write audit chain: {error}; rollback failed: {rollback}"
                ));
            }
            return Err(format!("write audit chain: {error}"));
        }
        state.last_hash = new_hash;
        state.next_seq += 1;
        state.end_offset += line.len() as u64;
        Ok(())
    }
}

impl ChainEntry {
    pub(crate) fn computed_hash(&self) -> Result<String, String> {
        let canonical = CanonicalEvent {
            seq: self.seq,
            timestamp_unix: self.timestamp_unix,
            op: &self.op,
            name: self.name.as_deref(),
            uid: self.uid,
            username: &self.username,
            result: &self.result,
        };
        let bytes =
            serde_json::to_vec(&canonical).map_err(|e| format!("canonicalise event: {e}"))?;
        compute_hash(&self.prev_hash, &bytes)
    }
}

pub(crate) fn compute_hash(prev_hash_hex: &str, canonical_bytes: &[u8]) -> Result<String, String> {
    let prev_bytes = hex_decode(prev_hash_hex)?;
    // SHA-256 through the crypto seam (aws-lc-rs under the `fips` feature).
    let digest = crate::daemon_eco::cipher::sha256(&[&prev_bytes, canonical_bytes]);
    Ok(hex_encode(&digest))
}

fn hex_encode(bytes: &[u8]) -> String {
    hex::encode(bytes)
}

fn hex_decode(s: &str) -> Result<Vec<u8>, String> {
    hex::decode(s).map_err(|e| format!("bad hex: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::OpenOptions;
    use std::os::unix::fs::PermissionsExt;

    fn fresh_chain() -> (AuditChain, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.log");
        let chain = AuditChain::open(path).unwrap();
        (chain, dir)
    }

    #[test]
    fn a_torn_tail_is_preserved_before_repairing_the_checkpointed_chain() {
        let (chain, dir) = fresh_chain();
        chain.append("set", Some("A"), 1, "u", "ok").unwrap();
        let path = dir.path().join("audit.log");
        let chain = AuditChain::open(path.clone()).unwrap();
        assert!(crate::audit_checkpoint::usable(&path).is_some());
        chain.append("set", Some("B"), 1, "u", "ok").unwrap();
        let committed = fs::read(&path).unwrap();
        let torn = b"{\"seq\":3,\"name\":\"\xc3";
        OpenOptions::new()
            .append(true)
            .open(&path)
            .unwrap()
            .write_all(torn)
            .unwrap();
        assert!(AuditChain::verify(&path)
            .unwrap_err()
            .contains("incomplete"));
        let reopened = AuditChain::open(path.clone()).unwrap();
        assert_eq!(fs::read(&path).unwrap(), committed);
        let evidence = fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().path())
            .find(|p| {
                p.file_name()
                    .unwrap()
                    .to_string_lossy()
                    .starts_with("audit.log.torn-")
            })
            .unwrap();
        assert_eq!(fs::read(&evidence).unwrap(), torn);
        assert_eq!(fs::metadata(evidence).unwrap().mode() & 0o077, 0);
        reopened.append("get", Some("A"), 1, "u", "ok").unwrap();
        assert_eq!(AuditChain::verify(&path).unwrap().entries, 3);
    }

    #[test]
    fn live_rollback_preserves_the_partial_append_and_committed_prefix() {
        let (chain, dir) = fresh_chain();
        chain.append("set", Some("A"), 1, "u", "ok").unwrap();
        let path = dir.path().join("audit.log");
        let committed = fs::read(&path).unwrap();
        let end = committed.len() as u64;
        let partial = b"{\"seq\":2,";
        (&chain.file).write_all(partial).unwrap();
        crate::audit_chain_recovery::rollback(&path, &chain.file, end, 128).unwrap();
        assert_eq!(fs::read(&path).unwrap(), committed);
        let digest = crate::daemon_eco::cipher::sha256(&[partial]);
        let evidence = dir
            .path()
            .join(format!("audit.log.torn-{end}-{}", hex::encode(digest)));
        assert_eq!(fs::read(evidence).unwrap(), partial);
        chain.append("get", Some("A"), 1, "u", "ok").unwrap();
        assert_eq!(AuditChain::verify(&path).unwrap().entries, 2);
    }

    #[test]
    fn committed_snapshot_excludes_later_appends() {
        let (chain, _dir) = fresh_chain();
        chain.append("set", None, 1, "u", "ok").unwrap();
        let file = File::open(&chain.path).unwrap();
        let end = chain.snapshot_len(&chain.path, &file).unwrap().unwrap();
        chain.append("get", None, 1, "u", "ok").unwrap();
        let (report, tail) = crate::audit_verify::scan(&file, end, None, false, |_| {}).unwrap();
        assert_eq!(report.entries, 1);
        assert!(tail.is_none());
    }

    #[test]
    fn a_complete_corrupt_record_prevents_tail_repair() {
        let (chain, dir) = fresh_chain();
        chain.append("set", Some("A"), 1, "u", "ok").unwrap();
        let path = dir.path().join("audit.log");
        let mut original = fs::read(&path).unwrap();
        original.extend_from_slice(b"invalid\n{\"seq\":3");
        fs::write(&path, &original).unwrap();
        assert!(AuditChain::open(path.clone())
            .unwrap_err()
            .contains("parse chain"));
        assert_eq!(fs::read(path).unwrap(), original);
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    #[test]
    fn append_refuses_a_replacement_even_at_the_same_length() {
        let (chain, dir) = fresh_chain();
        chain.append("set", None, 1, "u", "ok").unwrap();
        let path = dir.path().join("audit.log");
        let old = dir.path().join("old.log");
        fs::rename(&path, &old).unwrap();
        let before = fs::read(&old).unwrap();
        fs::write(&path, &before).unwrap();
        assert!(chain
            .append("get", None, 1, "u", "ok")
            .unwrap_err()
            .contains("changed"));
        assert_eq!(fs::read(path).unwrap(), before);
        assert_eq!(fs::read(old).unwrap(), before);
    }

    #[test]
    fn open_on_missing_file_starts_at_genesis() {
        let (chain, _d) = fresh_chain();
        let st = chain.state.lock().unwrap();
        assert_eq!(st.last_hash, ZERO_HASH);
        assert_eq!(st.next_seq, 1);
    }

    #[test]
    fn append_writes_entry_with_zero_prev_hash() {
        let (chain, dir) = fresh_chain();
        chain
            .append("set", Some("FOO"), 1000, "alice", "ok")
            .unwrap();
        let body = fs::read_to_string(dir.path().join("audit.log")).unwrap();
        let entry: ChainEntry = serde_json::from_str(body.trim()).unwrap();
        assert_eq!(entry.seq, 1);
        assert_eq!(entry.prev_hash, ZERO_HASH);
        assert_eq!(entry.op, "set");
        assert_eq!(entry.uid, 1000);
        assert_eq!(entry.hash.len(), 64);
        assert_ne!(entry.hash, ZERO_HASH, "hash must not be all-zero");
    }

    #[test]
    fn second_append_chains_to_first() {
        let (chain, dir) = fresh_chain();
        chain
            .append("set", Some("FOO"), 1000, "alice", "ok")
            .unwrap();
        chain
            .append("get", Some("FOO"), 1000, "alice", "ok")
            .unwrap();
        let body = fs::read_to_string(dir.path().join("audit.log")).unwrap();
        let lines: Vec<&str> = body.lines().collect();
        assert_eq!(lines.len(), 2);
        let e1: ChainEntry = serde_json::from_str(lines[0]).unwrap();
        let e2: ChainEntry = serde_json::from_str(lines[1]).unwrap();
        assert_eq!(e1.seq, 1);
        assert_eq!(e2.seq, 2);
        assert_eq!(e2.prev_hash, e1.hash, "second entry must chain to first");
    }

    #[test]
    fn verify_succeeds_on_a_clean_chain() {
        let (chain, dir) = fresh_chain();
        for op in ["set", "get", "list", "delete"] {
            chain.append(op, Some("X"), 1000, "alice", "ok").unwrap();
        }
        let report = AuditChain::verify(&dir.path().join("audit.log")).unwrap();
        assert_eq!(report.entries, 4);
        assert_ne!(report.last_hash, ZERO_HASH);
    }

    #[test]
    fn verify_detects_edited_entry() {
        let (chain, dir) = fresh_chain();
        chain
            .append("set", Some("FOO"), 1000, "alice", "ok")
            .unwrap();
        chain
            .append("get", Some("FOO"), 1000, "alice", "ok")
            .unwrap();
        let path = dir.path().join("audit.log");
        // Tamper: round-trip the second line via ChainEntry and
        // flip `result` ok → fail. Going through serde keeps the
        // JSON well-formed; the chain's hash check is the thing we
        // want to fail, not the JSON parser.
        let body = fs::read_to_string(&path).unwrap();
        let lines: Vec<&str> = body.lines().collect();
        let mut second: ChainEntry = serde_json::from_str(lines[1]).unwrap();
        second.result = "fail".to_string();
        let edited = format!(
            "{}\n{}\n",
            lines[0],
            serde_json::to_string(&second).unwrap()
        );
        fs::write(&path, edited).unwrap();
        let err = AuditChain::verify(&path).expect_err("tampered hash must fail");
        assert!(
            err.contains("hash mismatch") || err.contains("entry has been edited"),
            "got: {err}"
        );
    }

    #[test]
    fn verify_detects_deleted_entry() {
        let (chain, dir) = fresh_chain();
        chain.append("set", None, 1000, "alice", "ok").unwrap();
        chain.append("get", None, 1000, "alice", "ok").unwrap();
        chain.append("delete", None, 1000, "alice", "ok").unwrap();
        let path = dir.path().join("audit.log");
        let body = fs::read_to_string(&path).unwrap();
        let lines: Vec<&str> = body.lines().collect();
        // Drop the middle line.
        let truncated = format!("{}\n{}\n", lines[0], lines[2]);
        fs::write(&path, truncated).unwrap();
        let err = AuditChain::verify(&path).expect_err("deletion must fail verify");
        assert!(
            err.contains("seq") || err.contains("prev_hash"),
            "deletion surfaces via seq or prev_hash: {err}"
        );
    }

    #[test]
    fn verify_detects_reordered_entries() {
        let (chain, dir) = fresh_chain();
        chain.append("set", None, 1000, "alice", "ok").unwrap();
        chain.append("get", None, 1000, "alice", "ok").unwrap();
        let path = dir.path().join("audit.log");
        let body = fs::read_to_string(&path).unwrap();
        let lines: Vec<&str> = body.lines().collect();
        let swapped = format!("{}\n{}\n", lines[1], lines[0]);
        fs::write(&path, swapped).unwrap();
        let err = AuditChain::verify(&path).expect_err("reorder must fail");
        assert!(
            err.contains("seq") || err.contains("prev_hash"),
            "got: {err}"
        );
    }

    #[test]
    fn verify_detects_fabricated_entry() {
        // Insert a brand-new line with self-consistent contents but
        // invalid hash chain. Even though seq + prev_hash look
        // plausible, the recomputed H_n won't match.
        let (chain, dir) = fresh_chain();
        chain.append("set", None, 1000, "alice", "ok").unwrap();
        let path = dir.path().join("audit.log");
        let body = fs::read_to_string(&path).unwrap();
        // Fake a second entry with seq=2, prev_hash=correct, but
        // a hash chosen by the attacker (here, ZERO_HASH).
        let first: ChainEntry = serde_json::from_str(body.trim()).unwrap();
        let fake = ChainEntry {
            seq: 2,
            timestamp_unix: 0,
            op: "ATTACK".into(),
            name: None,
            uid: 0,
            username: "root".into(),
            result: "ok".into(),
            prev_hash: first.hash.clone(),
            hash: ZERO_HASH.to_string(), // wrong on purpose
        };
        let appended = format!("{body}{}\n", serde_json::to_string(&fake).unwrap());
        fs::write(&path, appended).unwrap();
        let err = AuditChain::verify(&path).expect_err("fabricated hash fails");
        assert!(err.contains("hash mismatch"), "got: {err}");
    }

    #[test]
    fn open_recovers_state_from_existing_chain() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.log");
        // First run: append two entries and drop the chain.
        {
            let chain = AuditChain::open(path.clone()).unwrap();
            chain.append("set", None, 1000, "alice", "ok").unwrap();
            chain.append("get", None, 1000, "alice", "ok").unwrap();
        }
        // Second run: open the same file, append a third entry,
        // verify the whole chain.
        {
            let chain = AuditChain::open(path.clone()).unwrap();
            let st = chain.state.lock().unwrap();
            assert_eq!(st.next_seq, 3, "next_seq recovered from disk");
            drop(st);
            chain.append("delete", None, 1000, "alice", "ok").unwrap();
        }
        let report = AuditChain::verify(&path).unwrap();
        assert_eq!(report.entries, 3);
    }

    #[test]
    fn open_refuses_corrupted_chain() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.log");
        fs::write(&path, "this is not valid json\n").unwrap();
        let err = AuditChain::open(path).expect_err("bad chain refused");
        assert!(
            err.contains("parse chain") || err.contains("hash"),
            "got: {err}"
        );
    }

    #[test]
    fn audit_file_uses_0640_mode() {
        // The production code opens with .mode(0o640). The test
        // process may have a restrictive umask that would strip
        // group bits (e.g. 0o077 → file lands at 0o600).
        // Temporarily clear umask so the test sees the intended
        // mode rather than the umask-masked mode.
        // SAFETY: the umask call only swaps the process's file-creation mask.
        let saved = unsafe { libc::umask(0) };
        let (chain, dir) = fresh_chain();
        chain.append("set", None, 1000, "alice", "ok").unwrap();
        // SAFETY: the umask call only swaps the process's file-creation mask.
        unsafe { libc::umask(saved) };
        let mode = fs::metadata(dir.path().join("audit.log"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o640, "audit chain must be 0o640, got {mode:o}");
    }

    #[test]
    fn hex_encode_decode_round_trip() {
        for bytes in [
            [0u8; 32].to_vec(),
            [0xffu8; 32].to_vec(),
            (0u8..32).collect(),
        ] {
            let s = hex_encode(&bytes);
            assert_eq!(s.len(), 64);
            assert_eq!(hex_decode(&s).unwrap(), bytes);
        }
    }

    #[test]
    fn hex_decode_rejects_odd_length() {
        assert!(hex_decode("abc").is_err());
    }

    #[test]
    fn hex_decode_rejects_non_hex_chars() {
        assert!(hex_decode("zz").is_err());
    }
}
