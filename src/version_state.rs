// version_state.rs — per-credential monotonic counter for rollback
// protection (Finding 2 in the public CEO/PhD-security review).
//
// Without this, restoring an old `/etc/credstore.encrypted/` snapshot
// reinstates revoked or rotated secrets silently — `set NAME` only
// "really" revokes the previous value if the older ciphertext can no
// longer be successfully decrypted under the daemon's current rules.
//
// Strategy:
//
//   1. Every `set` increments a counter for that cred name and bakes
//      the counter into the AEAD plaintext (so the GCM tag binds it).
//   2. The daemon persists the highest counter ever observed per cred
//      in /var/lib/kepr/cred-versions.json (root:root 0600, inside
//      /var/lib/kepr at 0700 — same StateDirectory as the master key).
//   3. On `get`, the file's embedded counter is compared to the
//      persisted state. A counter < state means the file was rolled
//      back; decrypt is refused.
//
// Threat model: an attacker with read+write to /etc/credstore.encrypted/
// (e.g., backup-restore, compromised filesystem snapshot, kepr-group
// member with elevated FS access) cannot replay an old ciphertext
// without also rolling back /var/lib/kepr/cred-versions.json. /var/lib/kepr/
// is 0700 root-only, so the rollback requires root — at which point
// the attacker is also the daemon and can forge anything anyway.
//
// The JSON `counters` map is durably replaced under the same lock as
// the credential writes. The vault image uses a separate entry per image.

use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;
use std::sync::{Mutex, MutexGuard};

use crate::atomic_file::WriteError;

/// On-disk state mapping `kepr-<uid>-<name>` to the highest counter
/// the daemon has ever stamped into a ciphertext for that cred. The
/// counter is u64 — at one increment per nanosecond the daemon would
/// run out after ~584 years.
#[derive(Debug, Default, serde::Serialize, serde::Deserialize)]
struct StateFile {
    counters: HashMap<String, u64>,
    // Retry an unconfirmed image epoch even when re-opening that same epoch.
    #[serde(skip)]
    dirty: bool,
}

impl StateFile {
    fn set_counter(&mut self, name: &str, value: Option<u64>) {
        let Some(value) = value else {
            self.counters.remove(name);
            return;
        };
        if let Some(counter) = self.counters.get_mut(name) {
            *counter = value;
        } else {
            self.counters.insert(name.to_owned(), value);
        }
    }
}

/// Daemon-wide rollback-protection state. One instance lives for the
/// daemon's lifetime; it owns a Mutex so any worker thread can call
/// `with_next` / `verify` without external synchronisation.
#[derive(Debug)]
pub struct VersionState {
    path: PathBuf,
    state: Mutex<StateFile>,
}

impl VersionState {
    /// Load the state file from `path`. Missing file is treated as
    /// "fresh install, no counters yet" rather than an error — the
    /// daemon's first run on a host is the legitimate empty case.
    /// A malformed file IS an error; the daemon refuses to start
    /// rather than silently regress to no rollback protection.
    pub fn load(path: PathBuf) -> Result<Self, String> {
        let state = match fs::read(&path) {
            Ok(bytes) => serde_json::from_slice(&bytes).map_err(|e| format!("parse state: {e}"))?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => StateFile::default(),
            Err(e) => return Err(format!("read state: {e}")),
        };
        Ok(Self {
            path,
            state: Mutex::new(state),
        })
    }

    // An interrupted writer may have published only part of a reservation.
    // Only a fresh load may trust the counters again.
    fn lock(&self) -> Result<MutexGuard<'_, StateFile>, &'static str> {
        self.state.lock().map_err(|_| "version state poisoned")
    }

    /// Reserve the counter durably *before* publishing ciphertext. Hold the
    /// mutex through both operations so another snapshot cannot race them.
    /// Only a known pre-rename failure permits undoing the reservation. A
    /// crash in between can leave the old file unreadable until a retry.
    pub fn with_next<F>(&self, cred_name: &str, f: F) -> Result<u64, String>
    where
        F: FnOnce(u64) -> Result<(), WriteError>,
    {
        let mut state = self.lock()?;
        let prev = state.counters.get(cred_name).copied();
        let next = prev
            .unwrap_or(0)
            .checked_add(1)
            .ok_or("counter exhausted")?;
        state.set_counter(cred_name, Some(next));
        if let Err(e) = self.persist(&mut state) {
            // A renamed reservation can already be observed on disk. Never
            // lower it with a subsequent write to a different credential.
            if matches!(e, WriteError::BeforeRename(_)) {
                state.set_counter(cred_name, prev);
            }
            return Err(e.into());
        }
        match f(next) {
            Ok(()) => Ok(next),
            Err(WriteError::AfterRename(e)) => Err(e),
            Err(WriteError::BeforeRename(e)) => {
                state.set_counter(cred_name, prev);
                if let Err(revert) = self.persist(&mut state) {
                    // Keep the stricter floor in memory and in future snapshots.
                    state.set_counter(cred_name, Some(next));
                    return Err(format!(
                        "{e} (state revert failed: {})",
                        String::from(revert)
                    ));
                }
                Err(e)
            }
        }
    }

    /// Verify a ciphertext-embedded counter is acceptable: it must be
    /// at least as high as the recorded high-water mark. A strictly
    /// lower value means the file is older than what the daemon has
    /// already stamped, i.e. a rollback. Equal is fine — the file
    /// matches what we last wrote.
    ///
    /// `kepr_v1` files have no counter; the caller passes 0 there and
    /// any unknown cred-name accepts (high-water = 0). This means a
    /// v1 file written before this change still decrypts cleanly,
    /// but the moment it is overwritten via `set` it becomes a v2
    /// file with counter=1 and rollback protection takes effect.
    pub fn verify(&self, cred_name: &str, file_counter: u64) -> Result<(), String> {
        let state = self.lock()?;
        let recorded = state.counters.get(cred_name).copied().unwrap_or(0);
        if file_counter < recorded {
            Err(format!(
                "rollback detected: file counter {file_counter} < recorded {recorded}"
            ))
        } else {
            Ok(())
        }
    }

    /// Tombstone the counter for `cred_name`: advance it past the
    /// highest counter ever issued, so any pre-delete ciphertext
    /// snapshot replay fails the rollback check. Called on `delete`.
    ///
    /// `verify` accepts file_counter ≥ recorded, so simply *removing*
    /// the entry would let a captured pre-delete file (counter == old
    /// high-water) replay against the implicit recorded=0 — exactly
    /// what Codex flagged on the prior shape. Advancing instead means
    /// any old ciphertext is now strictly below the recorded value
    /// and gets rejected.
    ///
    /// Holds the lock through persist for the same reason `with_next`
    /// does — out-of-order persistence between a tombstone and a
    /// concurrent `with_next` would corrupt the state file.
    pub fn tombstone(&self, cred_name: &str) -> Result<(), String> {
        self.with_next(cred_name, |_| Ok(())).map(drop)
    }

    /// Raise `name`'s high-water mark to `value` if that is higher (never
    /// lowers it). The vault image records its epoch here (daemon_vault),
    /// so an older copy of the image is refused like an older cred file.
    pub fn raise(&self, name: &str, value: u64) -> Result<(), String> {
        let mut state = self.lock()?;
        if value > state.counters.get(name).copied().unwrap_or(0) {
            // The image has already committed. Never forget its epoch even
            // when the state file is temporarily unavailable.
            state.set_counter(name, Some(value));
        } else if !state.dirty {
            return Ok(());
        }
        self.persist(&mut state).map_err(String::from)
    }

    fn persist(&self, state: &mut StateFile) -> Result<(), WriteError> {
        state.dirty = true;
        let bytes = serde_json::to_vec(&*state).map_err(|e| format!("serialise state: {e}"))?;
        let parent = self
            .path
            .parent()
            .ok_or_else(|| "invalid state path (no parent)".to_owned())?;
        crate::atomic_file::create_state_dir(parent)?;
        crate::atomic_file::write_tracked(&self.path, &bytes, 0o600)?;
        state.dirty = false;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn fresh_state() -> (VersionState, TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cred-versions.json");
        let state = VersionState::load(path).unwrap();
        (state, dir)
    }

    /// Test helper: succeed-immediately closure. Used wherever a test
    /// just wants to advance the counter without simulating any real
    /// file IO.
    fn ok_io<T>(_: T) -> Result<(), WriteError> {
        Ok(())
    }

    #[test]
    fn interrupted_publication_refuses_access_until_reload() {
        let (s, _dir) = fresh_state();
        s.with_next("FOO", ok_io).unwrap();
        let interrupted = std::panic::catch_unwind(|| {
            let _ = s.with_next("FOO", |_| panic!("interrupted after reservation"));
        });
        assert!(interrupted.is_err());
        assert!(s.verify("FOO", 2).is_err());
        assert!(s.with_next("FOO", |_| panic!("must not publish")).is_err());
        assert!(s.tombstone("FOO").is_err());
        assert!(s.raise("IMAGE", 7).is_err());

        let reopened = VersionState::load(s.path.clone()).unwrap();
        assert!(reopened.verify("FOO", 1).is_err());
        reopened.verify("FOO", 2).unwrap();
        assert_eq!(reopened.with_next("FOO", ok_io).unwrap(), 3);
    }

    #[test]
    fn next_starts_at_one_for_unknown_cred() {
        let (s, _d) = fresh_state();
        assert_eq!(s.with_next("FOO", ok_io).unwrap(), 1);
    }

    #[test]
    fn next_increments_per_call() {
        let (s, _d) = fresh_state();
        assert_eq!(s.with_next("FOO", ok_io).unwrap(), 1);
        assert_eq!(s.with_next("FOO", ok_io).unwrap(), 2);
        assert_eq!(s.with_next("FOO", ok_io).unwrap(), 3);
    }

    #[test]
    fn next_is_independent_per_cred() {
        let (s, _d) = fresh_state();
        assert_eq!(s.with_next("FOO", ok_io).unwrap(), 1);
        assert_eq!(s.with_next("BAR", ok_io).unwrap(), 1);
        assert_eq!(s.with_next("FOO", ok_io).unwrap(), 2);
    }

    #[test]
    fn with_next_does_not_advance_on_io_failure() {
        // Codex P1 #1: a failing write_atomic must NOT leave the
        // state map advanced. Verify by injecting a closure that
        // always errors and checking the next successful call still
        // gets counter=1.
        let (s, _d) = fresh_state();
        let err = s
            .with_next("FOO", |_| {
                Err(WriteError::BeforeRename("simulated ENOSPC".into()))
            })
            .expect_err("io failure propagates");
        assert!(err.contains("ENOSPC"));
        let restarted = VersionState::load(s.path.clone()).unwrap();
        assert_eq!(restarted.with_next("FOO", ok_io).unwrap(), 1);
    }

    #[test]
    fn failed_sync_of_a_published_reservation_stops_the_write_and_keeps_the_floor() {
        let (s, _d) = fresh_state();
        s.with_next("FOO", ok_io).unwrap();
        crate::atomic_file::tests::fail_directory_sync(&s.path);
        assert!(s
            .with_next("FOO", |_| panic!("reservation not durable"))
            .is_err());
        assert!(s.verify("FOO", 1).is_err());
        s.with_next("OTHER", ok_io).unwrap();
        let restarted = VersionState::load(s.path.clone()).unwrap();
        assert!(restarted.verify("FOO", 1).is_err());
        assert_eq!(restarted.with_next("FOO", ok_io).unwrap(), 3);
    }

    #[test]
    fn epoch_sync_failure_is_retried_even_for_the_same_epoch() {
        let (s, _d) = fresh_state();
        crate::atomic_file::tests::fail_directory_sync(&s.path);
        assert!(s.raise("IMAGE", 7).is_err());
        assert!(s.verify("IMAGE", 6).is_err());
        crate::atomic_file::tests::fail_directory_sync(&s.path);
        assert!(s.raise("IMAGE", 7).is_err());
        s.raise("IMAGE", 7).unwrap();
        let restarted = VersionState::load(s.path.clone()).unwrap();
        assert!(restarted.verify("IMAGE", 6).is_err());
    }

    #[test]
    fn failed_revert_cannot_lower_the_floor_on_a_later_write() {
        let (s, d) = fresh_state();
        let saved = d.path().join("reserved");
        s.with_next("FOO", ok_io).unwrap();
        let result = s.with_next("FOO", |_| {
            fs::rename(&s.path, &saved).unwrap();
            fs::create_dir(&s.path).unwrap();
            Err(WriteError::BeforeRename("write failed".into()))
        });
        assert!(result.unwrap_err().contains("revert"));
        assert!(s.verify("FOO", 1).is_err());
        fs::remove_dir(&s.path).unwrap();
        fs::rename(saved, &s.path).unwrap();
        s.with_next("OTHER", ok_io).unwrap();
        let restarted = VersionState::load(s.path.clone()).unwrap();
        assert!(restarted.verify("FOO", 1).is_err());
    }

    #[test]
    fn exhausted_counters_never_wrap() {
        let (s, _d) = fresh_state();
        s.raise("FOO", u64::MAX).unwrap();
        assert!(s.with_next("FOO", |_| panic!("must not publish")).is_err());
        assert!(s.tombstone("FOO").is_err());
        assert!(s.verify("FOO", u64::MAX - 1).is_err());
    }

    #[test]
    fn verify_accepts_equal_counter() {
        let (s, _d) = fresh_state();
        let n = s.with_next("FOO", ok_io).unwrap();
        s.verify("FOO", n).expect("equal counter must verify");
    }

    #[test]
    fn verify_accepts_higher_counter() {
        // Higher than recorded should pass — this happens on the
        // first decrypt after a `set` that hasn't been observed
        // (impossible in a single-daemon model, but a defensive
        // ordering for correctness). Pin it.
        let (s, _d) = fresh_state();
        let _ = s.with_next("FOO", ok_io).unwrap(); // recorded = 1
        s.verify("FOO", 2).expect("higher counter must verify");
    }

    #[test]
    fn verify_rejects_lower_counter() {
        let (s, _d) = fresh_state();
        let _ = s.with_next("FOO", ok_io).unwrap();
        let _ = s.with_next("FOO", ok_io).unwrap(); // recorded = 2
        let err = s.verify("FOO", 1).expect_err("lower counter must reject");
        assert!(err.contains("rollback detected"), "got: {err}");
    }

    #[test]
    fn verify_unknown_cred_accepts_zero() {
        // A cred we have never seen has implicit recorded=0; any
        // counter ≥ 0 must pass. This is the v1-file readback path.
        let (s, _d) = fresh_state();
        s.verify("UNKNOWN", 0).expect("v1-file path must accept 0");
        s.verify("UNKNOWN", 42)
            .expect("any non-negative counter accepted");
    }

    #[test]
    fn tombstone_advances_past_highest_issued() {
        // After `set` (counter=1) and `set` (counter=2), tombstone
        // must bump the recorded value to 3 so the file at counter=2
        // (the latest pre-delete ciphertext) gets rejected on
        // replay. Equality is not enough — verify uses ≥.
        let (s, _d) = fresh_state();
        let _ = s.with_next("FOO", ok_io).unwrap(); // recorded = 1
        let _ = s.with_next("FOO", ok_io).unwrap(); // recorded = 2
        s.tombstone("FOO").unwrap();
        // The latest issued counter (2) must now be rejected.
        let err = s
            .verify("FOO", 2)
            .expect_err("counter=2 must reject post-tombstone");
        assert!(err.contains("rollback detected"), "got: {err}");
        // counter=3 still verifies (a fresh `set` after the delete
        // would issue 3 and decrypt cleanly).
        s.verify("FOO", 3).expect("counter=3 must verify");
        // And the next with_next() advances from 3, not from 1.
        assert_eq!(s.with_next("FOO", ok_io).unwrap(), 4);
    }

    #[test]
    fn tombstone_on_unknown_cred_records_one() {
        // Tombstoning a cred we've never seen sets the floor at 1.
        // This handles the (admittedly weird) case where a delete
        // races against a fresh-install scenario.
        let (s, _d) = fresh_state();
        s.tombstone("UNKNOWN").unwrap();
        let err = s.verify("UNKNOWN", 0).expect_err("counter=0 < 1");
        assert!(err.contains("rollback detected"), "got: {err}");
        s.verify("UNKNOWN", 1).expect("counter=1 verifies");
    }

    #[test]
    fn state_persists_across_load() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cred-versions.json");

        let s1 = VersionState::load(path.clone()).unwrap();
        let _ = s1.with_next("FOO", ok_io).unwrap();
        let _ = s1.with_next("FOO", ok_io).unwrap();
        let _ = s1.with_next("BAR", ok_io).unwrap();
        drop(s1);

        let s2 = VersionState::load(path).unwrap();
        // Recorded values should round-trip.
        let err = s2.verify("FOO", 1).expect_err("rollback after reload");
        assert!(err.contains("rollback detected"), "got: {err}");
        s2.verify("FOO", 2).expect("reload preserved FOO=2");
        s2.verify("BAR", 1).expect("reload preserved BAR=1");
    }

    #[test]
    fn state_file_is_0600_after_persist() {
        use std::os::unix::fs::PermissionsExt;
        let (s, _d) = fresh_state();
        let _ = s.with_next("FOO", ok_io).unwrap(); // forces persist
        let mode = fs::metadata(&s.path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "state file must be 0o600, got {mode:o}");
    }

    #[test]
    fn missing_state_file_loads_as_empty() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nonexistent.json");
        let s = VersionState::load(path).expect("missing path is OK");
        // Empty state means any counter passes against an unknown cred.
        s.verify("ANY", 0).unwrap();
    }

    #[test]
    fn with_next_reverts_in_memory_on_persist_failure() {
        let (s, d) = fresh_state();
        s.with_next("FOO", ok_io).unwrap();
        let saved = d.path().join("saved");
        fs::rename(&s.path, &saved).unwrap();
        fs::create_dir(&s.path).unwrap();
        let err = s.with_next("FOO", |_| panic!("reservation failed"));
        assert!(err.is_err(), "persist failure must propagate");
        assert!(VersionState::load(s.path.clone()).is_err());
        fs::remove_dir(&s.path).unwrap();
        fs::rename(saved, &s.path).unwrap();

        // The critical post-condition: in-memory state is reverted
        // to its previous value (recorded = 1), not stuck at 2.
        // Verify both directly and via the verify() boundary.
        let err2 = s
            .verify("FOO", 0)
            .expect_err("0 < recorded=1 still rejects");
        assert!(err2.contains("rollback detected"), "got: {err2}");
        s.verify("FOO", 1).expect("recorded reverted to 1");
    }

    #[test]
    fn malformed_state_file_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("garbage.json");
        fs::write(&path, b"not valid json").unwrap();
        let err = VersionState::load(path).expect_err("must reject garbage");
        assert!(err.contains("parse state"), "got: {err}");
    }

    #[test]
    fn raise_only_moves_up_and_persists() {
        let (s, dir) = fresh_state();
        s.raise("kepr-vault-x", 5).unwrap();
        s.raise("kepr-vault-x", 3).unwrap();
        assert!(s.verify("kepr-vault-x", 4).is_err());
        assert!(s.verify("kepr-vault-x", 5).is_ok());
        let again = VersionState::load(dir.path().join("cred-versions.json")).unwrap();
        assert!(again.verify("kepr-vault-x", 4).is_err());
    }
}
