//! In-memory throttling for login attempts.

use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Throttling thresholds.
#[derive(Debug, Clone, Copy)]
pub struct ThrottleConfig {
    /// Failures per account before locking.
    pub account_threshold: u32,
    /// Failures per IP before locking.
    pub ip_threshold: u32,
    /// Sliding window for failures.
    pub window: Duration,
    /// First lock duration; doubles with each extra failure.
    pub base_lock: Duration,
    /// Maximum lock duration.
    pub max_lock: Duration,
}

impl Default for ThrottleConfig {
    fn default() -> Self {
        Self {
            account_threshold: 5,
            ip_threshold: 20,
            window: Duration::from_secs(15 * 60),
            base_lock: Duration::from_secs(30),
            max_lock: Duration::from_secs(15 * 60),
        }
    }
}

#[derive(Debug, Default)]
struct Entry {
    failures: VecDeque<Instant>,
    locked_until: Option<Instant>,
}

/// Sliding-window limiter keyed by account and IP.
#[derive(Debug)]
pub struct Throttle {
    config: ThrottleConfig,
    entries: Mutex<HashMap<String, Entry>>,
}

impl Throttle {
    /// Builds a limiter.
    #[must_use]
    pub fn new(config: ThrottleConfig) -> Self {
        Self {
            config,
            entries: Mutex::new(HashMap::new()),
        }
    }

    fn key(kind: &str, value: &str) -> String {
        format!("{kind}:{value}")
    }

    /// Rejects the attempt while a lock is active.
    pub fn check(&self, account: &str, ip: &str, now: Instant) -> Result<(), Duration> {
        let entries = self.entries.lock().expect("throttle lock");
        for key in [Self::key("a", account), Self::key("i", ip)] {
            if let Some(until) = entries.get(&key).and_then(|entry| entry.locked_until)
                && until > now
            {
                return Err(until - now);
            }
        }
        Ok(())
    }

    /// Records a failed attempt and possibly locks a key.
    pub fn record_failure(&self, account: &str, ip: &str, now: Instant) {
        let mut entries = self.entries.lock().expect("throttle lock");
        self.bump(
            &mut entries,
            &Self::key("a", account),
            self.config.account_threshold,
            now,
        );
        self.bump(
            &mut entries,
            &Self::key("i", ip),
            self.config.ip_threshold,
            now,
        );
    }

    /// Clears account failures after a successful login.
    pub fn record_success(&self, account: &str) {
        self.entries
            .lock()
            .expect("throttle lock")
            .remove(&Self::key("a", account));
    }

    fn bump(&self, entries: &mut HashMap<String, Entry>, key: &str, threshold: u32, now: Instant) {
        let entry = entries.entry(key.to_owned()).or_default();
        while entry
            .failures
            .front()
            .is_some_and(|at| now.saturating_duration_since(*at) > self.config.window)
        {
            entry.failures.pop_front();
        }
        entry.failures.push_back(now);

        let count = u32::try_from(entry.failures.len()).unwrap_or(u32::MAX);
        if count >= threshold {
            let extra = count - threshold;
            let factor = 1_u32.checked_shl(extra.min(8)).unwrap_or(256);
            let lock = (self.config.base_lock * factor).min(self.config.max_lock);
            entry.locked_until = Some(now + lock);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use super::{Throttle, ThrottleConfig};

    fn config() -> ThrottleConfig {
        ThrottleConfig {
            account_threshold: 2,
            ip_threshold: 100,
            window: Duration::from_secs(60),
            base_lock: Duration::from_millis(100),
            max_lock: Duration::from_millis(400),
        }
    }

    #[test]
    fn locks_after_threshold_and_expires() {
        let throttle = Throttle::new(config());
        let now = Instant::now();
        throttle.record_failure("a@b.test", "1.1.1.1", now);
        assert!(throttle.check("a@b.test", "1.1.1.1", now).is_ok());
        throttle.record_failure("a@b.test", "1.1.1.1", now);
        assert!(throttle.check("a@b.test", "1.1.1.1", now).is_err());

        let later = now + Duration::from_millis(150);
        assert!(throttle.check("a@b.test", "1.1.1.1", later).is_ok());
    }

    #[test]
    fn success_clears_account_failures() {
        let throttle = Throttle::new(config());
        let now = Instant::now();
        throttle.record_failure("a@b.test", "1.1.1.1", now);
        throttle.record_success("a@b.test");
        throttle.record_failure("a@b.test", "1.1.1.1", now);
        assert!(throttle.check("a@b.test", "1.1.1.1", now).is_ok());
    }
}
