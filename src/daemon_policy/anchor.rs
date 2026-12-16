// daemon_policy/anchor.rs — `AuditAnchorCheck` (T13.22): the audit log
// against chain heads published somewhere its writer cannot rewrite.
//
// The log is hash-chained, so editing or dropping an entry shows up in
// `AuditChain::verify`. Replacing the whole file with a fresh, valid chain
// does not; an old anchor does: the new chain either is shorter than the
// anchor's `seq` or holds another hash there.

use std::collections::HashMap;
use std::path::Path;

use kepr_core::protocol::Response;
use kepr_core::protocol_policy::{AnchorPoint, PolicyResponse};

use crate::audit::{self, AuditEvent, AuditResult};
use crate::audit_verify;

/// Most anchors in one request (the frame limit allows about 700).
const MAX_ANCHORS: usize = 500;

/// Walk one committed snapshot and retain only the requested hashes.
fn check(path: &Path, anchors: &[AnchorPoint]) -> Result<usize, String> {
    let mut hashes: HashMap<_, _> = anchors.iter().map(|a| (a.seq, None)).collect();
    let report = audit_verify::visit(path, |entry| {
        if let Some(hash) = hashes.get_mut(&entry.seq) {
            *hash = Some(entry.hash);
        }
    })?;
    for a in anchors {
        let at = hashes[&a.seq].as_ref().ok_or_else(|| {
            format!(
                "the log has {} entries but an anchor was published at {}: the log was truncated or replaced",
                report.entries, a.seq
            )
        })?;
        if !kepr_core::http_lite::ct_eq(at.as_bytes(), a.hash.as_bytes()) {
            return Err(format!(
                "entry {} differs from its published anchor: the log was rewritten",
                a.seq
            ));
        }
    }
    Ok(report.entries)
}

pub fn handle_check(uid: u32, username: &str, anchors: &[AnchorPoint]) -> Response {
    let result = if anchors.is_empty() || anchors.len() > MAX_ANCHORS {
        Err(format!("send between 1 and {MAX_ANCHORS} anchors"))
    } else {
        check(&crate::audit_chain_path(), anchors).map(|entries| {
            format!(
                "chain intact ({entries} entries); {} anchor(s) match",
                anchors.len()
            )
        })
    };
    audit::log(&AuditEvent {
        op: "audit_anchor_check",
        name: None,
        uid,
        username,
        result: match &result {
            Ok(_) => AuditResult::Ok,
            Err(e) => AuditResult::Fail(e.clone()),
        },
    });
    match result {
        Ok(message) => Response::Policy(PolicyResponse::PolicyDone { message }),
        Err(e) => Response::fail(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn log(n: u64) -> (tempfile::TempDir, std::path::PathBuf, Vec<AnchorPoint>) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.log");
        let chain = crate::audit_chain::AuditChain::open(path.clone()).unwrap();
        let mut anchors = Vec::new();
        for _ in 0..n {
            chain.append("get", Some("A"), 1, "u", "ok").unwrap();
        }
        audit_verify::visit(&path, |e| {
            anchors.push(AnchorPoint {
                seq: e.seq,
                hash: e.hash,
            })
        })
        .unwrap();
        (dir, path, anchors)
    }

    fn anchor(seq: u64, hash: &str) -> AnchorPoint {
        AnchorPoint {
            seq,
            hash: hash.into(),
        }
    }

    #[test]
    fn an_intact_log_matches_its_anchors() {
        let (_dir, path, anchors) = log(3);
        assert_eq!(check(&path, &anchors[1..]), Ok(3));
    }

    #[test]
    fn a_truncated_log_fails() {
        let (_dir, path, _) = log(2);
        let e = check(&path, &[anchor(3, "c")]).unwrap_err();
        assert!(e.contains("truncated or replaced"), "{e}");
    }

    #[test]
    fn a_rewritten_log_fails() {
        let (_dir, path, _) = log(3);
        let e = check(&path, &[anchor(2, "b")]).unwrap_err();
        assert!(e.contains("rewritten"), "{e}");
    }

    #[test]
    fn seq_zero_is_not_an_anchor() {
        let (_dir, path, _) = log(1);
        assert!(check(&path, &[anchor(0, "a")]).is_err());
    }
}
