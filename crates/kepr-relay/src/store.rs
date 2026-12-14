// store.rs — the relay's blobs, in memory only. A blob is deleted on its
// first fetch or at its expiry, whichever comes first. A fetched id
// leaves a tombstone until the blob's expiry, so a status check can tell
// "opened" (410) from "never here or expired" (404). Clock is injected.

use std::collections::HashMap;

pub struct Limits {
    pub max_blob: usize,
    pub max_blobs: usize,
    /// Maximum number of "already opened" markers. Each live blob reserves
    /// one marker until expiry so fetching can always record that it opened.
    pub max_opened: usize,
    pub max_bytes: usize,
    pub max_ttl: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_blob: 1 << 20,
            max_blobs: 10_000,
            max_opened: 100_000,
            max_bytes: 256 << 20,
            max_ttl: 7 * 86_400,
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Put {
    Stored,
    Exists,
    TooBig,
    BadTtl,
    Full,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Status {
    Present,
    Opened,
    Unknown,
}

struct Blob {
    data: Vec<u8>,
    expires: u64,
}

#[derive(Default)]
pub struct Store {
    blobs: HashMap<String, Blob>,
    /// Fetched ids, until their blob would have expired.
    opened: HashMap<String, u64>,
    bytes: usize,
    /// When the last full sweep ran: a sweep walks every entry, so it runs
    /// at most once a second. Reads still check an entry's own expiry.
    swept: u64,
}

/// 16 to 64 characters of `[A-Za-z0-9_-]`.
pub fn valid_id(id: &str) -> bool {
    (16..=64).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

impl Store {
    pub fn sweep(&mut self, now: u64) {
        if now == self.swept && now != 0 {
            return;
        }
        self.swept = now;
        let mut freed = 0;
        self.blobs.retain(|_, b| {
            let keep = b.expires > now;
            if !keep {
                freed += b.data.len();
            }
            keep
        });
        self.bytes -= freed;
        self.opened.retain(|_, exp| *exp > now);
    }

    pub fn put(&mut self, id: &str, data: Vec<u8>, ttl: u64, now: u64, l: &Limits) -> Put {
        self.sweep(now);
        if data.len() > l.max_blob {
            return Put::TooBig;
        }
        if ttl == 0 || ttl > l.max_ttl {
            return Put::BadTtl;
        }
        let Some(expires) = now.checked_add(ttl) else {
            return Put::BadTtl;
        };
        if self.blobs.contains_key(id) || self.opened.contains_key(id) {
            return Put::Exists;
        }
        let Some(bytes) = self.bytes.checked_add(data.len()) else {
            return Put::Full;
        };
        if self.blobs.len() >= l.max_blobs
            || self.blobs.len().saturating_add(self.opened.len()) >= l.max_opened
            || bytes > l.max_bytes
        {
            return Put::Full;
        }
        self.bytes = bytes;
        self.blobs.insert(id.to_string(), Blob { data, expires });
        Put::Stored
    }

    /// Fetch-and-delete.
    pub fn take(&mut self, id: &str, now: u64) -> Option<Vec<u8>> {
        self.sweep(now);
        let (id, b) = self.blobs.remove_entry(id)?;
        self.bytes -= b.data.len();
        if b.expires <= now {
            return None;
        }
        self.opened.insert(id, b.expires);
        Some(b.data)
    }

    pub fn status(&mut self, id: &str, now: u64) -> Status {
        self.sweep(now);
        if self.blobs.get(id).is_some_and(|b| b.expires > now) {
            Status::Present
        } else if self.opened.get(id).is_some_and(|exp| *exp > now) {
            Status::Opened
        } else {
            Status::Unknown
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: &str = "0123456789abcdef0123456789abcdef";

    #[test]
    fn a_blob_is_fetched_once() {
        let (mut s, l) = (Store::default(), Limits::default());
        assert_eq!(s.put(ID, b"blob".to_vec(), 60, 100, &l), Put::Stored);
        assert_eq!(s.put(ID, b"other".to_vec(), 60, 100, &l), Put::Exists);
        assert_eq!(s.status(ID, 101), Status::Present);
        assert_eq!(s.take(ID, 101).as_deref(), Some(&b"blob"[..]));
        assert_eq!(s.take(ID, 102), None);
        assert_eq!(s.status(ID, 102), Status::Opened);
        // An opened id can't be reused before it would have expired.
        assert_eq!(s.put(ID, b"x".to_vec(), 60, 103, &l), Put::Exists);
        assert_eq!(s.bytes, 0);
    }

    #[test]
    fn an_expired_blob_is_gone() {
        let (mut s, l) = (Store::default(), Limits::default());
        s.put(ID, b"blob".to_vec(), 60, 100, &l);
        assert_eq!(s.take(ID, 160), None);
        assert_eq!(s.status(ID, 160), Status::Unknown);
        assert_eq!(s.bytes, 0);
    }

    #[test]
    fn limits() {
        let l = Limits {
            max_blob: 4,
            max_blobs: 1,
            max_opened: 100,
            max_bytes: 10,
            max_ttl: 60,
        };
        let mut s = Store::default();
        assert_eq!(s.put(ID, vec![0; 5], 60, 1, &l), Put::TooBig);
        assert_eq!(s.put(ID, vec![0; 4], 61, 1, &l), Put::BadTtl);
        assert_eq!(s.put(ID, vec![0; 4], 0, 1, &l), Put::BadTtl);
        assert_eq!(s.put(ID, vec![0; 4], 60, 1, &l), Put::Stored);
        let other = "fedcba9876543210fedcba9876543210";
        assert_eq!(s.put(other, vec![0; 4], 60, 1, &l), Put::Full);
        assert!(valid_id(ID) && !valid_id("short") && !valid_id(&"a/".repeat(10)));
    }

    #[test]
    fn opened_markers_are_capped_and_a_full_relay_says_so() {
        let l = Limits {
            max_opened: 3,
            ..Limits::default()
        };
        let mut s = Store::default();
        for i in 0..3 {
            let id = format!("{i:0>16}");
            assert_eq!(s.put(&id, vec![1], 3600, 10 + i, &l), Put::Stored);
            assert!(s.take(&id, 10 + i).is_some());
        }
        let id = format!("{:0>16}", 9);
        assert_eq!(s.put(&id, vec![1], 3600, 20, &l), Put::Full);
        // They age out with the blob they replaced, then there is room.
        assert_eq!(s.put(&id, vec![1], 3600, 10 + 3601, &l), Put::Stored);
    }

    #[test]
    fn live_blobs_reserve_tombstones_until_their_expiry() {
        let limits = Limits {
            max_opened: 2,
            ..Limits::default()
        };
        let mut store = Store::default();
        let other = "fedcba9876543210";
        let third = "0987654321abcdef";
        assert_eq!(store.put(ID, vec![1], 10, 1, &limits), Put::Stored);
        assert_eq!(store.put(other, vec![2], 20, 1, &limits), Put::Stored);
        assert_eq!(store.put(third, vec![3], 20, 1, &limits), Put::Full);
        assert_eq!(store.take(ID, 2), Some(vec![1]));
        assert_eq!(store.take(other, 2), Some(vec![2]));
        assert_eq!(store.take(other, 2), None);
        assert_eq!(store.put(third, vec![3], 20, 2, &limits), Put::Full);
        assert_eq!(store.put(third, vec![3], 20, 11, &limits), Put::Stored);
        assert_eq!(store.status(other, 11), Status::Opened);
    }

    #[test]
    fn expiry_must_fit_the_clock() {
        let limits = Limits {
            max_ttl: u64::MAX,
            ..Limits::default()
        };
        let mut store = Store::default();
        assert_eq!(store.put(ID, vec![1], u64::MAX, 1, &limits), Put::BadTtl);
        assert_eq!(store.status(ID, 1), Status::Unknown);
        assert_eq!(
            store.put(ID, vec![1], 1, u64::MAX - 1, &limits),
            Put::Stored
        );
        assert_eq!(store.status(ID, u64::MAX), Status::Unknown);
    }

    #[test]
    fn expiry_is_exact_even_when_the_sweep_is_throttled() {
        let (mut s, l) = (Store::default(), Limits::default());
        s.put(ID, b"b".to_vec(), 60, 100, &l);
        assert_eq!(s.status(ID, 150), Status::Present); // sweeps at 150
                                                        // Same second as the last sweep, but past the blob's expiry:
        s.swept = 161;
        assert_eq!(s.status(ID, 161), Status::Unknown);
        assert_eq!(s.take(ID, 161), None);
    }
}
