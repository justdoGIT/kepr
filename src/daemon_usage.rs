// daemon_usage.rs — `kepr usage`: per-credential usage report from the
// hash-chained audit log (agent vault P9.6 / A15 "unused / stale key
// report").
//
// For each of the caller's current credentials: how often it was used
// (get, gate resolve, SSH sign) and refused in the window, and when it
// was last used at all. Never-used keys stand out so they can be
// revoked. The report counts only verified entries for the caller's UID.

use std::collections::HashMap;
use std::path::Path;

use kepr_core::protocol::{KeyUsage, Response};

use crate::audit::{self, AuditEvent, AuditResult};
use crate::audit_chain::ChainEntry;
use crate::{audit_verify, daemon_cache, expiry};

/// Audit ops that count as "the value was used".
const USE_OPS: &[&str] = &["get", "resolve", "ssh-sign"];

#[derive(Default)]
struct Tally {
    uses: u64,
    refused: u64,
    last_used: Option<u64>,
}

#[derive(Default)]
struct Usage {
    by_name: HashMap<String, Tally>,
    gate_sessions: u64,
}

impl Usage {
    /// `since` bounds the counts. `last_used` is all-time.
    fn observe(&mut self, e: ChainEntry, uid: u32, since: u64) {
        if e.uid != uid {
            return;
        }
        let ok = e.result == "ok";
        if e.op == "start-gate" && ok && e.timestamp_unix >= since {
            self.gate_sessions += 1;
        }
        let Some(name) = e.name.filter(|_| USE_OPS.contains(&e.op.as_str())) else {
            return;
        };
        let t = self.by_name.entry(name).or_default();
        if ok {
            t.last_used = t.last_used.max(Some(e.timestamp_unix));
        }
        if e.timestamp_unix >= since {
            if ok {
                t.uses += 1;
            } else {
                t.refused += 1;
            }
        }
    }
}

pub fn handle_usage(uid: u32, username: &str, chain_path: &Path, days: Option<u32>) -> Response {
    let now = expiry::now_unix();
    let since = days.map_or(0, |d| now.saturating_sub(u64::from(d) * 86_400));
    let mut usage = Usage::default();
    let chain_intact =
        audit_verify::visit(chain_path, |entry| usage.observe(entry, uid, since)).is_ok();
    let keys = daemon_cache::list_for_uid(uid)
        .into_iter()
        .map(|(name, _)| {
            let t = usage.by_name.remove(&name).unwrap_or_default();
            KeyUsage {
                name,
                uses: t.uses,
                refused: t.refused,
                last_used: t.last_used.map(expiry::format_expires_at),
            }
        })
        .collect();
    audit::log(&AuditEvent {
        op: "usage",
        name: None,
        uid,
        username,
        result: AuditResult::Ok,
    });
    Response::UsageOk {
        since: (since > 0).then(|| expiry::format_expires_at(since)),
        chain_intact,
        gate_sessions: usage.gate_sessions,
        keys,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn e(uid: u32, ts: u64, op: &str, name: Option<&str>, result: &str) -> ChainEntry {
        ChainEntry {
            seq: 0,
            timestamp_unix: ts,
            op: op.into(),
            name: name.map(str::to_string),
            uid,
            username: "u".into(),
            result: result.into(),
            prev_hash: String::new(),
            hash: String::new(),
        }
    }

    #[test]
    fn tallies_only_the_callers_uses_in_the_window() {
        let log = [
            e(1, 10, "resolve", Some("A"), "ok"),
            e(1, 200, "get", Some("A"), "ok"),
            e(1, 300, "resolve", Some("A"), "fail: sealed"),
            e(1, 400, "set", Some("A"), "ok"),
            e(2, 500, "get", Some("A"), "ok"),
            e(1, 150, "start-gate", None, "ok"),
            e(1, 50, "start-gate", None, "ok"),
        ];
        let mut usage = Usage::default();
        for entry in log {
            usage.observe(entry, 1, 100);
        }
        let a = &usage.by_name["A"];
        assert_eq!((a.uses, a.refused, a.last_used), (1, 1, Some(200)));
        assert_eq!(usage.gate_sessions, 1);
    }
}
