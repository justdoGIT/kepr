//! Safe, explicit, zero-truncation audit chain opening.
//!
//! The daemon defaults to strict mode: any chain corruption (sequence gap,
//! hash mismatch, checkpoint divergence) is a hard error. The previous
//! truncation-based recovery (KEPR_AUDIT_RECOVER=1|full) is removed: it
//! could replace the entire log with an empty file when the first record
//! was invalid, while reporting only one truncated entry.
//!
//! To recover a corrupted chain, run `kepr audit-verify` to confirm the
//! tamper location, then use `kepr audit-anchor` or `kepr audit verify --anchor`
//! to create a trusted start point; the operator may then truncate the
//! file manually if appropriate and restart the daemon.

use std::path::PathBuf;

use crate::audit_chain::AuditChain;

/// Open the audit chain in strict mode only.
/// Any corruption (sequence gap, hash mismatch, checkpoint divergence)
/// is a hard error; the daemon will refuse to start rather than
/// silently truncate the log.
pub fn open_strict(path: PathBuf) -> Result<AuditChain, String> {
    AuditChain::open(path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit_chain::AuditChain;

    #[test]
    fn strict_open_succeeds_on_valid_chain() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.log");
        {
            let chain = AuditChain::open(path.clone()).unwrap();
            chain.append("set", None, 1000, "alice", "ok").unwrap();
        }
        assert!(open_strict(path).is_ok());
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

        assert!(open_strict(path).is_err());
    }
}