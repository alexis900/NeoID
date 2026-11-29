//! Authentication throttling.
//!
//! Production uses the PostgreSQL-backed [`DbThrottle`], so counters are
//! shared by every instance and survive restarts. The in-memory [`Throttle`]
//! remains for unit tests and simple embedding.
//!
//! Each failure inside the sliding window adds an exponential backoff; once the
//! account reaches the threshold the lock lasts [`ThrottleConfig::lock`]. The
//! same accounting applies to the source address, which prevents one account
//! from being locked by an attacker while still slowing distributed guessing.

use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use sha2::{Digest as _, Sha256};
use sqlx::{PgConnection, PgPool};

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

/// PostgreSQL-backed sliding-window limiter.
///
/// Keys are SHA-256 hashes of the account and IP, so the table never stores
/// raw identifiers. The counter is shared by every process using the database
/// and survives restarts.
#[derive(Clone, Debug)]
pub struct DbThrottle {
    pool: PgPool,
    config: ThrottleConfig,
    scope: String,
}

impl DbThrottle {
    /// Builds a persistent limiter.
    ///
    /// `scope` namespaces the counters (`login`, `reset`, `mfa-login`,
    /// `mfa-step-up`) so one flow does not lock another.
    #[must_use]
    pub fn new(pool: PgPool, config: ThrottleConfig, scope: impl Into<String>) -> Self {
        Self {
            pool,
            config,
            scope: scope.into(),
        }
    }

    /// Configuration in use.
    #[must_use]
    pub fn config(&self) -> ThrottleConfig {
        self.config
    }

    fn key(&self, kind: &str, value: &str) -> String {
        let mut hasher = Sha256::new();
        hasher.update(self.scope.as_bytes());
        hasher.update(b":");
        hasher.update(kind.as_bytes());
        hasher.update(b":");
        hasher.update(value.as_bytes());
        format!("{:x}", hasher.finalize())
    }

    /// Rejects the attempt while a lock or backoff is active.
    pub async fn check(&self, account: &str, ip: &str) -> sqlx::Result<Option<Duration>> {
        let mut transaction = self.pool.begin().await?;
        let remaining = self.check_in(&mut transaction, account, ip).await?;
        transaction.commit().await?;
        Ok(remaining)
    }

    /// Serializes attempts for an account inside the caller's transaction.
    pub async fn lock_account_in(
        &self,
        connection: &mut PgConnection,
        account: &str,
    ) -> sqlx::Result<()> {
        sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
            .bind(self.key("lock-a", account))
            .execute(&mut *connection)
            .await?;
        Ok(())
    }

    /// Serializes attempts from an address inside the caller's transaction.
    pub async fn lock_ip_in(&self, connection: &mut PgConnection, ip: &str) -> sqlx::Result<()> {
        if ip != "unknown" {
            sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
                .bind(self.key("lock-i", ip))
                .execute(&mut *connection)
                .await?;
        }
        Ok(())
    }

    /// Rejects the attempt using a caller-owned connection.
    pub async fn check_in(
        &self,
        connection: &mut PgConnection,
        account: &str,
        ip: &str,
    ) -> sqlx::Result<Option<Duration>> {
        let mut keys = vec![self.key("a", account)];
        if ip != "unknown" {
            keys.push(self.key("i", ip));
        }
        let remaining: Option<f64> = sqlx::query_scalar(
            "SELECT MAX(EXTRACT(EPOCH FROM (locked_until - now()))::double precision)
               FROM throttle_entries
              WHERE key = ANY($1)
                AND locked_until > now()",
        )
        .bind(&keys)
        .fetch_one(&mut *connection)
        .await?;
        Ok(remaining
            .filter(|seconds| *seconds > 0.0)
            .map(Duration::from_secs_f64))
    }

    /// Records a failed attempt and applies backoff or the long lock.
    pub async fn record_failure(&self, account: &str, ip: &str) -> sqlx::Result<()> {
        let mut transaction = self.pool.begin().await?;
        self.record_failure_in(&mut transaction, account, ip)
            .await?;
        transaction.commit().await?;
        Ok(())
    }

    /// Records a failed attempt using a caller-owned connection.
    pub async fn record_failure_in(
        &self,
        connection: &mut PgConnection,
        account: &str,
        ip: &str,
    ) -> sqlx::Result<()> {
        let mut entries = vec![("a", account, self.config.account_threshold)];
        // `unknown` is the internal sentinel used when no address is available;
        // there is no IP counter to update in that case.
        if ip != "unknown" {
            entries.push(("i", ip, self.config.ip_threshold));
        }
        for (kind, value, threshold) in entries {
            let key = self.key(kind, value);
            let failures: i32 = sqlx::query_scalar(
                "INSERT INTO throttle_entries
                    (key, window_start, failures, locked_until, updated_at)
                 VALUES ($1, now(), 1, NULL, now())
                 ON CONFLICT (key) DO UPDATE SET
                    window_start = CASE
                        WHEN throttle_entries.window_start
                             < now() - make_interval(secs => $2)
                        THEN now()
                        ELSE throttle_entries.window_start
                    END,
                    failures = CASE
                        WHEN throttle_entries.window_start
                             < now() - make_interval(secs => $2)
                        THEN 1
                        ELSE throttle_entries.failures + 1
                    END,
                    updated_at = now()
                 RETURNING failures",
            )
            .bind(&key)
            .bind(self.config.window.as_secs_f64())
            .fetch_one(&mut *connection)
            .await?;
            let failures = u32::try_from(failures).unwrap_or(u32::MAX);
            let delay = if failures >= threshold {
                self.config.lock
            } else {
                let extra = failures.saturating_sub(1).min(16);
                (self.config.base_backoff * 2_u32.pow(extra)).min(self.config.max_backoff)
            };
            sqlx::query(
                "UPDATE throttle_entries
                    SET locked_until = GREATEST(
                            COALESCE(locked_until, now()),
                            now() + make_interval(secs => $2)
                        ),
                        updated_at = now()
                  WHERE key = $1",
            )
            .bind(&key)
            .bind(delay.as_secs_f64())
            .execute(&mut *connection)
            .await?;
        }
        Ok(())
    }

    /// Clears account failures after a successful login.
    pub async fn record_success(&self, account: &str) -> sqlx::Result<()> {
        let mut transaction = self.pool.begin().await?;
        self.record_success_in(&mut transaction, account).await?;
        transaction.commit().await?;
        Ok(())
    }

    /// Clears account failures using a caller-owned connection.
    pub async fn record_success_in(
        &self,
        connection: &mut PgConnection,
        account: &str,
    ) -> sqlx::Result<()> {
        sqlx::query("DELETE FROM throttle_entries WHERE key = $1")
            .bind(self.key("a", account))
            .execute(&mut *connection)
            .await?;
        Ok(())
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
