// limit.rs — per-IP request limit: at most `per_minute` requests in each
// 60-second window. Each new window clears the table. At capacity, an
// untracked address waits for the next window.

use std::collections::HashMap;
use std::net::IpAddr;

const MAX_TRACKED: usize = 65_536;

pub struct RateLimit {
    per_minute: u32,
    seen: HashMap<IpAddr, u32>,
    window: u64,
}

impl RateLimit {
    pub fn new(per_minute: u32) -> Self {
        Self {
            per_minute,
            seen: HashMap::new(),
            window: 0,
        }
    }

    /// Count one request from `ip` at `now`; false when over the limit.
    pub fn allow(&mut self, ip: IpAddr, now: u64) -> bool {
        let window = now / 60;
        if window > self.window {
            self.seen.clear();
            self.window = window;
        }
        if self.seen.len() >= MAX_TRACKED && !self.seen.contains_key(&ip) {
            return false;
        }
        let count = self.seen.entry(ip).or_default();
        if *count >= self.per_minute {
            return false;
        }
        *count += 1;
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_maximum_rate_counter_cannot_wrap() {
        let mut limiter = RateLimit::new(u32::MAX);
        let ip = "192.0.2.1".parse().unwrap();
        assert!(limiter.allow(ip, 60));
        limiter.seen.insert(ip, u32::MAX - 1);
        assert!(limiter.allow(ip, 60));
        assert!(!limiter.allow(ip, 61));
        assert!(limiter.allow(ip, 120));
    }

    #[test]
    fn a_full_table_preserves_current_limits_and_recovers_next_minute() {
        let mut limiter = RateLimit::new(1);
        for i in 0..MAX_TRACKED as u32 {
            assert!(limiter.allow(IpAddr::from(i.to_be_bytes()), 60));
        }
        let known = IpAddr::from([0, 0, 0, 0]);
        let other = IpAddr::from([192, 0, 2, 1]);
        assert!(!limiter.allow(other, 61));
        assert!(!limiter.allow(known, 59));
        assert!(limiter.allow(other, 120));
        assert!(limiter.allow(known, 120));
    }

    #[test]
    fn each_address_gets_its_own_window() {
        let mut r = RateLimit::new(2);
        let a: IpAddr = "10.0.0.1".parse().unwrap();
        let b: IpAddr = "10.0.0.2".parse().unwrap();
        assert!(r.allow(a, 60) && r.allow(a, 61));
        assert!(!r.allow(a, 62));
        assert!(r.allow(b, 62));
        assert!(r.allow(a, 120), "a new minute resets the count");
    }
}
