//! Durable pre-execution decisions and post-execution results.
//!
//! A gate must persist a decision before a consequential operation runs. The
//! records are metadata only; arguments and response bodies are represented by
//! digests. The daemon owns this file and fsyncs every append. On startup,
//! intents without a result are reconciled as `unknown` rather than silently
//! disappearing.

use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{LazyLock, Mutex};

use kepr_core::gate_journal::{DecisionRecord, ResultOutcome, ResultRecord};
use kepr_core::gate_protocol::GateResponse;

mod recovery;
use self::recovery::{open_file, recover};
use crate::audit_chain_recovery::rollback;

const MAX_LINE: usize = 16 << 10;
static LEDGER: LazyLock<Mutex<Ledger>> = LazyLock::new(|| Mutex::new(Ledger::default()));

#[derive(Debug, serde::Serialize, serde::Deserialize)]
#[serde(tag = "kind", content = "record", rename_all = "snake_case")]
enum RecordKind {
    Decision(DecisionRecord),
    Result(ResultRecord),
}

#[derive(Debug, serde::Serialize, serde::Deserialize)]
struct Envelope {
    session: String,
    #[serde(flatten)]
    kind: RecordKind,
}

fn dir(root: &Path, uid: u32) -> PathBuf {
    root.join("agent-decisions").join(uid.to_string())
}

fn private_dir(path: &Path) -> Result<(), String> {
    match fs::DirBuilder::new().mode(0o700).create(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
            let meta = fs::symlink_metadata(path).map_err(journal_error)?;
            if !meta.is_dir() {
                return Err("invalid decision journal directory".into());
            }
            if meta.permissions().mode() & 0o777 != 0o700 {
                fs::set_permissions(path, fs::Permissions::from_mode(0o700))
                    .map_err(journal_error)?;
            }
            Ok(())
        }
        Err(error) => Err(journal_error(error)),
    }
}

fn journal_error(error: io::Error) -> String {
    format!("decision journal: {error}")
}

fn legacy_segments(dir: &Path) -> Result<Vec<(u32, PathBuf)>, String> {
    let mut segments = Vec::new();
    for entry in fs::read_dir(dir).map_err(journal_error)? {
        let entry = entry.map_err(journal_error)?;
        let name = entry.file_name();
        if let Some(generation) = name
            .to_str()
            .and_then(|name| name.strip_prefix("records."))
            .and_then(|name| name.strip_suffix(".jsonl"))
            .and_then(|generation| generation.parse::<u32>().ok())
        {
            segments.push((generation, entry.path()));
        }
    }
    // The previous rotation kept generation 1 immediately before the active file.
    segments.sort_unstable_by_key(|(generation, _)| std::cmp::Reverse(*generation));
    Ok(segments)
}

#[derive(Default)]
struct Ledger {
    users: HashMap<u32, UserLedger>,
}

impl Ledger {
    fn user(&mut self, root: &Path, uid: u32) -> Result<&mut UserLedger, String> {
        use std::collections::hash_map::Entry;
        match self.users.entry(uid) {
            Entry::Occupied(entry) => Ok(entry.into_mut()),
            Entry::Vacant(entry) => Ok(entry.insert(UserLedger::open(root, uid)?)),
        }
    }
}

type Outcome = (ResultOutcome, String);
type SessionAttempts = HashMap<String, Option<Outcome>>;

#[derive(Default)]
struct Attempts {
    sessions: HashMap<String, SessionAttempts>,
}

impl Attempts {
    fn find(&self, session: &str, intent: &str) -> Option<&Option<Outcome>> {
        self.sessions.get(session)?.get(intent)
    }

    fn remember(&mut self, envelope: Envelope) {
        match envelope.kind {
            RecordKind::Decision(record) => {
                // Legacy gates reused IDs for identical requests. Keep the
                // original records on disk and index their shared key once.
                self.sessions
                    .entry(envelope.session)
                    .or_default()
                    .entry(record.intent_id)
                    .or_insert(None);
            }
            RecordKind::Result(record) => {
                if let Some(attempt) = self
                    .sessions
                    .get_mut(&envelope.session)
                    .and_then(|session| session.get_mut(&record.intent_id))
                {
                    attempt.get_or_insert((record.outcome, record.digest));
                }
            }
        }
    }
}

struct UserLedger {
    path: PathBuf,
    file: File,
    end: u64,
    rollback_bytes: Option<usize>,
    attempts: Attempts,
}

impl UserLedger {
    fn open(root: &Path, uid: u32) -> Result<Self, String> {
        let dir = dir(root, uid);
        let parent = root.join("agent-decisions");
        private_dir(&parent)?;
        private_dir(&dir)?;
        let mut attempts = Attempts::default();
        for (_, path) in legacy_segments(&dir)? {
            recover(&path, &open_file(&path, false)?, &mut attempts)?;
        }
        // Keep historical segments and grow the active file. Segment deletion
        // could discard the only decision for a request still in progress.
        let path = dir.join("records.jsonl");
        let file = open_file(&path, true)?;
        let end = recover(&path, &file, &mut attempts)?;
        for directory in [dir.as_path(), parent.as_path(), root] {
            crate::atomic_file::sync_dir(directory)?;
        }
        Ok(Self {
            path,
            file,
            end,
            rollback_bytes: None,
            attempts,
        })
    }

    fn decide(&mut self, session: &str, mut record: DecisionRecord) -> Result<(), String> {
        record.session = session.to_string();
        let record = record.sanitized();
        if record.intent_id.is_empty() || self.attempts.find(session, &record.intent_id).is_some() {
            return Err("missing or previously used intent id".into());
        }
        self.append(Envelope {
            session: session.to_string(),
            kind: RecordKind::Decision(record),
        })
    }

    fn result(&mut self, session: &str, record: ResultRecord) -> Result<(), String> {
        let record = record.sanitized();
        match self.attempts.find(session, &record.intent_id) {
            Some(Some((outcome, digest)))
                if *outcome == record.outcome && *digest == record.digest =>
            {
                return Ok(());
            }
            Some(None) => (),
            _ => return Err("no pending decision for result".into()),
        }
        self.append(Envelope {
            session: session.to_string(),
            kind: RecordKind::Result(record),
        })
    }

    fn append(&mut self, envelope: Envelope) -> Result<(), String> {
        let mut line =
            serde_json::to_vec(&envelope).map_err(|e| format!("decision encode: {e}"))?;
        if line.len() > MAX_LINE {
            return Err("decision record too large".into());
        }
        line.push(b'\n');
        let named = fs::symlink_metadata(&self.path).map_err(journal_error)?;
        let opened = self.file.metadata().map_err(journal_error)?;
        if (named.dev(), named.ino()) != (opened.dev(), opened.ino()) {
            return Err("decision journal replaced".into());
        }
        if let Some(bytes) = self.rollback_bytes {
            rollback(&self.path, &self.file, self.end, bytes)?;
            self.rollback_bytes = None;
        } else if opened.len() != self.end {
            return Err("decision journal length changed".into());
        }
        if let Err(error) = self
            .file
            .write_all(&line)
            .and_then(|_| self.file.sync_all())
        {
            if let Err(recovery) = rollback(&self.path, &self.file, self.end, line.len()) {
                self.rollback_bytes = Some(line.len());
                return Err(format!("{}; recovery: {recovery}", journal_error(error)));
            }
            return Err(journal_error(error));
        }
        self.end += line.len() as u64;
        self.attempts.remember(envelope);
        Ok(())
    }

    fn reconcile(&mut self) -> Result<(), String> {
        let mut pending = Vec::new();
        for (session, attempts) in &self.attempts.sessions {
            for (intent, outcome) in attempts {
                if outcome.is_none() {
                    pending.push((session.clone(), intent.clone()));
                }
            }
        }
        for (session, intent_id) in pending {
            self.result(
                &session,
                ResultRecord {
                    intent_id,
                    outcome: ResultOutcome::Unknown,
                    digest: "reconciled-after-restart".into(),
                },
            )?;
        }
        Ok(())
    }
}

fn response<T>(id: u64, result: Result<(), String>, ok: T) -> GateResponse
where
    T: FnOnce(u64) -> GateResponse,
{
    match result {
        Ok(()) => ok(id),
        Err(error) => {
            eprintln!("[kepr-daemon] cannot record agent decision or result: {error}");
            GateResponse::Err {
                id,
                error: "decision journal unavailable".into(),
            }
        }
    }
}

pub fn handle_decision(uid: u32, session: &str, id: u64, record: DecisionRecord) -> GateResponse {
    let result = with_user(uid, |ledger| ledger.decide(session, record));
    response(id, result, |id| GateResponse::DecisionRecorded { id })
}

pub fn handle_result(uid: u32, session: &str, id: u64, record: ResultRecord) -> GateResponse {
    let result = with_user(uid, |ledger| ledger.result(session, record));
    response(id, result, |id| GateResponse::ResultRecorded { id })
}

fn with_user(
    uid: u32,
    f: impl FnOnce(&mut UserLedger) -> Result<(), String>,
) -> Result<(), String> {
    let mut ledger = LEDGER.lock().map_err(|_| "decision journal poisoned")?;
    f(ledger.user(&crate::state_dir(), uid)?)
}

/// Mark intents left by a terminated daemon or gate as explicitly unknown.
pub fn reconcile(root: &Path) -> Result<(), String> {
    let mut ledger = LEDGER.lock().map_err(|_| "decision journal poisoned")?;
    load(root, &mut ledger)
}

fn load(root: &Path, ledger: &mut Ledger) -> Result<(), String> {
    let parent = root.join("agent-decisions");
    match fs::symlink_metadata(&parent) {
        Ok(meta) if meta.is_dir() => (),
        Ok(_) => return Err("invalid decision journal directory".into()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(journal_error(error)),
    }
    for entry in fs::read_dir(&parent).map_err(journal_error)? {
        let entry = entry.map_err(journal_error)?;
        let uid = entry
            .file_name()
            .to_string_lossy()
            .parse::<u32>()
            .map_err(|_| "invalid decision journal owner".to_string())?;
        ledger.user(root, uid)?.reconcile()?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::OpenOptions;

    const UID: u32 = 1000;

    fn records(dir: &Path) -> Vec<Envelope> {
        fs::read_to_string(dir.join("records.jsonl"))
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }

    fn decision(intent_id: &str) -> DecisionRecord {
        DecisionRecord {
            session: "claimed-by-gate".into(),
            intent_id: intent_id.into(),
            actor_ref: "actor-ref".into(),
            tenant: "tenant".into(),
            policy_version: "v1".into(),
            sensitivity: "private".into(),
            destination: "api.example.test".into(),
            action: "write".into(),
            decision: "allow".into(),
            approval_ref: None,
            expiry: None,
        }
    }

    fn result(intent_id: &str, outcome: ResultOutcome) -> ResultRecord {
        ResultRecord {
            intent_id: intent_id.into(),
            outcome,
            digest: "synthetic-digest".into(),
        }
    }

    #[test]
    fn recovery_pairs_session_and_intent_across_legacy_segments() {
        let root = tempfile::tempdir().unwrap();
        let dir = dir(root.path(), UID);
        let active = dir.join("records.jsonl");
        let legacy = dir.join("records.1.jsonl");
        let mut ledger = Ledger::default();
        ledger
            .user(root.path(), UID)
            .unwrap()
            .decide("a", decision("same"))
            .unwrap();
        drop(ledger);
        fs::rename(&active, &legacy).unwrap();
        open_file(&legacy, false)
            .unwrap()
            .write_all(b"partial legacy")
            .unwrap();
        let mut ledger = Ledger::default();
        let user = ledger.user(root.path(), UID).unwrap();
        user.decide("b", decision("same")).unwrap();
        user.result("b", result("same", ResultOutcome::Ok)).unwrap();
        drop(ledger);

        load(root.path(), &mut Ledger::default()).unwrap();
        load(root.path(), &mut Ledger::default()).unwrap();
        let records = records(&dir);
        assert_eq!(records.len(), 3);
        assert_eq!(records[2].session, "a");
        assert!(matches!(
            records[2].kind,
            RecordKind::Result(ResultRecord {
                outcome: ResultOutcome::Unknown,
                ..
            })
        ));
        assert!(legacy.is_file());
        assert_tail(&dir, "records.1.jsonl", b"partial legacy");
    }

    fn assert_tail(dir: &Path, log: &str, expected: &[u8]) {
        let prefix = format!("{log}.torn-");
        let mut evidence = fs::read_dir(dir)
            .unwrap()
            .map(Result::unwrap)
            .filter(|e| e.file_name().to_string_lossy().starts_with(&prefix));
        let file = evidence.next().unwrap();
        assert_eq!(file.metadata().unwrap().permissions().mode() & 0o777, 0o600);
        assert_eq!(fs::read(file.path()).unwrap(), expected);
        assert!(evidence.next().is_none());
    }

    #[test]
    fn incomplete_final_line_is_preserved_before_reconciliation() {
        let root = tempfile::tempdir().unwrap();
        let dir = dir(root.path(), UID);
        let mut ledger = Ledger::default();
        ledger
            .user(root.path(), UID)
            .unwrap()
            .decide("a", decision("one"))
            .unwrap();
        drop(ledger);
        OpenOptions::new()
            .append(true)
            .open(dir.join("records.jsonl"))
            .unwrap()
            .write_all(b"{\"session\":\"a\",\"kind\":\"res")
            .unwrap();

        load(root.path(), &mut Ledger::default()).unwrap();
        load(root.path(), &mut Ledger::default()).unwrap();
        assert_tail(&dir, "records.jsonl", b"{\"session\":\"a\",\"kind\":\"res");
        let records = records(&dir);
        assert_eq!(records.len(), 2);
        assert!(matches!(records[0].kind, RecordKind::Decision(_)));
        assert!(matches!(
            records[1].kind,
            RecordKind::Result(ResultRecord {
                outcome: ResultOutcome::Unknown,
                ..
            })
        ));
    }

    #[test]
    fn duplicate_decisions_and_orphans_are_rejected_and_results_are_idempotent() {
        let root = tempfile::tempdir().unwrap();
        let dir = dir(root.path(), UID);
        let mut ledger = Ledger::default();
        let user = ledger.user(root.path(), UID).unwrap();
        user.decide("a", decision("one")).unwrap();
        assert!(user.decide("a", decision("one")).is_err());
        assert!(user.result("b", result("one", ResultOutcome::Ok)).is_err());
        user.result("a", result("one", ResultOutcome::Ok)).unwrap();
        drop(ledger);

        let mut ledger = Ledger::default();
        load(root.path(), &mut ledger).unwrap();
        let user = ledger.user(root.path(), UID).unwrap();
        assert!(user.decide("a", decision("one")).is_err());
        user.result("a", result("one", ResultOutcome::Ok)).unwrap();
        assert!(user.result("a", result("one", ResultOutcome::Err)).is_err());
        assert_eq!(records(&dir).len(), 2);
    }

    #[test]
    fn pending_rollback_removes_unacknowledged_bytes_before_result_retry() {
        let root = tempfile::tempdir().unwrap();
        let dir = dir(root.path(), UID);
        let mut ledger = Ledger::default();
        let user = ledger.user(root.path(), UID).unwrap();
        user.decide("a", decision("one")).unwrap();
        open_file(&user.path, false)
            .unwrap()
            .write_all(b"interrupted append")
            .unwrap();
        user.rollback_bytes = Some(b"interrupted append".len());
        user.result("a", result("one", ResultOutcome::Ok)).unwrap();
        assert_tail(&dir, "records.jsonl", b"interrupted append");
        drop(ledger);

        load(root.path(), &mut Ledger::default()).unwrap();
        let records = records(&dir);
        assert_eq!(records.len(), 2);
        assert!(matches!(
            records[1].kind,
            RecordKind::Result(ResultRecord {
                outcome: ResultOutcome::Ok,
                ..
            })
        ));
    }

    #[test]
    fn newline_terminated_corruption_fails_recovery_without_erasing_evidence() {
        let root = tempfile::tempdir().unwrap();
        let mut ledger = Ledger::default();
        ledger
            .user(root.path(), UID)
            .unwrap()
            .decide("a", decision("one"))
            .unwrap();
        drop(ledger);
        let path = dir(root.path(), UID).join("records.jsonl");
        OpenOptions::new()
            .append(true)
            .open(&path)
            .unwrap()
            .write_all(b"invalid JSON\n")
            .unwrap();
        assert!(load(root.path(), &mut Ledger::default()).is_err());
        assert!(fs::read(path).unwrap().ends_with(b"invalid JSON\n"));
    }
}
