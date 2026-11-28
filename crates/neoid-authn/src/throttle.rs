//! In-memory throttling for authentication attempts.
//!
//! Each failure inside the sliding window adds an exponential backoff; once the
//! account reaches the threshold the lock lasts [`ThrottleConfig::lock`]. The
//! same accounting applies to the source address, which prevents one account
//! from being locked by an attacker while still slowing distributed guessing.

use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Throttling thresholds.
#[derive(Debug, Clone, Copy)]
pub struct ThrottleConfig {
    /// Failures per account before the long lock.
    pub account_threshold: u32,
    /// Failures per IP before the long lock.
    pub ip_threshold: u32,
    /// Sliding window for failures.
    pub window: Duration,
    /// First exponential backoff.
    pub base_backoff: Duration,
    /// Maximum exponential backoff.
    pub max_backoff: Duration,
    /// Lock applied after reaching a threshold.
    pub lock: Duration,
}

impl Default for ThrottleConfig {
    fn default() -> Self {
        Self {
            account_threshold: 10,
            ip_threshold: 20,
            window: Duration::from_secs(15 * 60),
            base_backoff: Duration::from_secs(1),
            max_backoff: Duration::from_secs(30),
            lock: Duration::from_secs(15 * 60),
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

    /// Configuration in use.
    #[must_use]
    pub fn config(&self) -> ThrottleConfig {
        self.config
    }

    fn key(kind: &str, value: &str) -> String {
        format!("{kind}:{value}")
    }

    /// Rejects the attempt while a lock or backoff is active.
    pub fn check(&self, account: &str, ip: &str, now: Instant) -> Result<(), Duration> {
        let entries = self.entries.lock().expect("throttle lock");
        let mut remaining: Option<Duration> = None;
        for key in [Self::key("a", account), Self::key("i", ip)] {
            if let Some(until) = entries.get(&key).and_then(|entry| entry.locked_until)
                && until > now
            {
                let left = until - now;
                remaining = Some(remaining.map_or(left, |current| current.max(left)));
            }
        }
        remaining.map_or(Ok(()), Err)
    }

    /// Records a failed attempt and applies backoff or the long lock.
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
            if entry.failures.is_empty() {
                entry.locked_until = None;
            }
        }
        entry.failures.push_back(now);

        let count = u32::try_from(entry.failures.len()).unwrap_or(u32::MAX);
        let delay = if count >= threshold {
            self.config.lock
        } else {
            let extra = count.saturating_sub(1).min(16);
            (self.config.base_backoff * 2_u32.pow(extra)).min(self.config.max_backoff)
        };
        let until = now + delay;
        entry.locked_until = Some(
            entry
                .locked_until
                .map_or(until, |current| current.max(until)),
        );
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use super::{Throttle, ThrottleConfig};

    fn config() -> ThrottleConfig {
        ThrottleConfig {
            account_threshold: 3,
            ip_threshold: 10,
            window: Duration::from_secs(60),
            base_backoff: Duration::from_millis(100),
            max_backoff: Duration::from_millis(400),
            lock: Duration::from_millis(500),
        }
    }

    #[test]
    fn defaults_match_the_security_controls() {
        let config = ThrottleConfig::default();
        assert_eq!(config.account_threshold, 10);
        assert_eq!(config.window, Duration::from_secs(15 * 60));
        assert_eq!(config.base_backoff, Duration::from_secs(1));
        assert_eq!(config.max_backoff, Duration::from_secs(30));
        assert_eq!(config.lock, Duration::from_secs(15 * 60));
    }

    #[test]
    fn backoff_grows_then_locks_and_expires() {
        let throttle = Throttle::new(config());
        let start = Instant::now();

        throttle.record_failure("a@b.test", "1.1.1.1", start);
        assert_eq!(
            throttle.check("a@b.test", "1.1.1.1", start).unwrap_err(),
            Duration::from_millis(100)
        );

        let second = start + Duration::from_millis(150);
        throttle.record_failure("a@b.test", "1.1.1.1", second);
        assert_eq!(
            throttle.check("a@b.test", "1.1.1.1", second).unwrap_err(),
            Duration::from_millis(200)
        );

        let third = start + Duration::from_millis(400);
        throttle.record_failure("a@b.test", "1.1.1.1", third);
        assert_eq!(
            throttle.check("a@b.test", "1.1.1.1", third).unwrap_err(),
            Duration::from_millis(500)
        );
        assert!(
            throttle
                .check("a@b.test", "1.1.1.1", third + Duration::from_millis(501))
                .is_ok()
        );
    }

    #[test]
    fn success_clears_account_failures() {
        let throttle = Throttle::new(config());
        let now = Instant::now();
        throttle.record_failure("a@b.test", "1.1.1.1", now);
        throttle.record_success("a@b.test");
        // The address keeps its own history, so use a clean one.
        assert!(throttle.check("a@b.test", "2.2.2.2", now).is_ok());
    }
}
