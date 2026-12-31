//! Protocol-agnostic, sans-IO per-origin connection pool and lease manager (`#![no_std]` + `alloc`).
//!
//! Manages idle connection reuse (LIFO or FIFO), per-origin active and idle concurrency caps,
//! global idle capacity bounds, monotonic-timestamp idle TTL eviction, and graceful draining
//! with zero external runtime dependencies.
//!
//! ```
//! use marbhttp_header_secure::altsvc::OriginKey;
//! use marbhttp_header_secure::pool::{AcquireOutcome, ConnectionPool, PoolConfig, ReuseOrder};
//!
//! let mut pool: ConnectionPool<u32> = ConnectionPool::new(
//!     PoolConfig::new()
//!         .with_max_idle_per_origin(2)
//!         .with_max_active_per_origin(4)
//!         .with_idle_timeout_secs(60)
//!         .with_reuse_order(ReuseOrder::Lifo),
//! );
//! let origin = OriginKey::new(b"https", b"example.com", 443);
//!
//! assert_eq!(pool.acquire(&origin, 10), Ok(AcquireOutcome::NeedNew));
//! assert_eq!(pool.release(&origin, 7, 15), None);
//! assert_eq!(pool.acquire(&origin, 20), Ok(AcquireOutcome::Reused(7)));
//! ```

use alloc::{
    collections::{BTreeMap, VecDeque},
    vec::Vec,
};

use crate::{altsvc::OriginKey, doc_err_enum};

/// Selection order when popping an idle connection for reuse from [`ConnectionPool`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum ReuseOrder {
    /// Last-in, first-out (most recently used connection first; preserves warm TCP/TLS state).
    #[default]
    Lifo,
    /// First-in, first-out (round-robin reuse across idle connections).
    Fifo,
}

doc_err_enum! {
    /// Error returned by [`ConnectionPool::acquire`].
    #[non_exhaustive]
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub enum PoolError {
        OriginLimitReached => "Per-origin active connection limit was reached.", "per-origin active connection limit reached";
        Draining => "Connection pool is draining and no longer accepts new acquisitions.", "connection pool is draining";
    }
}

/// Configuration for [`ConnectionPool`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PoolConfig {
    /// Maximum idle connections retained per origin (default `8`).
    pub max_idle_per_origin: usize,
    /// Maximum concurrent active (leased) connections per origin (default `32`).
    pub max_active_per_origin: usize,
    /// Global cap on idle connections across all origins (default `256`).
    pub max_total_idle: usize,
    /// Idle TTL in monotonic seconds; idle connections older than this are evicted (default `90`).
    pub idle_timeout_secs: u64,
    /// Idle connection reuse order (`Lifo` or `Fifo`; default `Lifo`).
    pub reuse_order: ReuseOrder,
}

impl Default for PoolConfig {
    #[inline(always)]
    fn default() -> Self {
        Self::new()
    }
}

impl PoolConfig {
    /// Constructs a [`PoolConfig`] with balanced defaults.
    #[inline(always)]
    pub const fn new() -> Self {
        Self { max_idle_per_origin: 8, max_active_per_origin: 32, max_total_idle: 256, idle_timeout_secs: 90, reuse_order: ReuseOrder::Lifo }
    }

    /// Sets the maximum idle connections retained per origin.
    #[inline(always)]
    pub const fn with_max_idle_per_origin(mut self, max: usize) -> Self {
        self.max_idle_per_origin = max;
        self
    }

    /// Sets the maximum concurrent active (leased) connections per origin.
    #[inline(always)]
    pub const fn with_max_active_per_origin(mut self, max: usize) -> Self {
        self.max_active_per_origin = max;
        self
    }

    /// Sets the global cap on idle connections across all origins.
    #[inline(always)]
    pub const fn with_max_total_idle(mut self, max: usize) -> Self {
        self.max_total_idle = max;
        self
    }

    /// Sets the idle connection TTL in monotonic seconds.
    #[inline(always)]
    pub const fn with_idle_timeout_secs(mut self, secs: u64) -> Self {
        self.idle_timeout_secs = secs;
        self
    }

    /// Sets the idle reuse order ([`ReuseOrder::Lifo`] or [`ReuseOrder::Fifo`]).
    #[inline(always)]
    pub const fn with_reuse_order(mut self, order: ReuseOrder) -> Self {
        self.reuse_order = order;
        self
    }
}

/// Outcome of [`ConnectionPool::acquire`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AcquireOutcome<T> {
    /// An existing healthy idle connection was leased from the pool.
    Reused(T),
    /// No idle connection was available; an active slot has been reserved for the caller to dial a new connection.
    NeedNew,
}

/// Point-in-time snapshot of [`ConnectionPool`] occupancy and drain state.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PoolStats {
    /// Number of origins currently tracked in the pool.
    pub origins: usize,
    /// Total idle connections across all origins.
    pub total_idle: usize,
    /// Total active (leased) connections across all origins.
    pub total_active: usize,
    /// Whether graceful draining has started.
    pub draining: bool,
}

#[derive(Debug)]
struct IdleEntry<T> {
    conn: T,
    idle_since: u64,
    seq: u64,
}

#[derive(Debug)]
struct OriginBucket<T> {
    idle: VecDeque<IdleEntry<T>>,
    active: usize,
}

impl<T> OriginBucket<T> {
    #[inline]
    const fn new() -> Self {
        Self { idle: VecDeque::new(), active: 0 }
    }

    #[inline]
    fn is_empty(&self) -> bool {
        self.active == 0 && self.idle.is_empty()
    }
}

/// Protocol-agnostic, sans-IO per-origin connection pool and lease manager.
#[derive(Debug)]
pub struct ConnectionPool<T> {
    config: PoolConfig,
    buckets: BTreeMap<OriginKey, OriginBucket<T>>,
    total_idle: usize,
    total_active: usize,
    draining: bool,
    next_seq: u64,
}

impl<T> Default for ConnectionPool<T> {
    #[inline]
    fn default() -> Self {
        Self::new(PoolConfig::new())
    }
}

impl<T> ConnectionPool<T> {
    /// Creates a new [`ConnectionPool`] with the given [`PoolConfig`].
    #[inline]
    pub fn new(config: PoolConfig) -> Self {
        Self { config, buckets: BTreeMap::new(), total_idle: 0, total_active: 0, draining: false, next_seq: 0 }
    }

    /// Returns the pool's active [`PoolConfig`].
    #[inline(always)]
    pub const fn config(&self) -> PoolConfig {
        self.config
    }

    /// Returns current [`PoolStats`] across all origins.
    #[inline]
    pub fn stats(&self) -> PoolStats {
        PoolStats { origins: self.buckets.len(), total_idle: self.total_idle, total_active: self.total_active, draining: self.draining }
    }

    /// Returns `(idle_count, active_count)` for `origin`.
    #[inline]
    pub fn origin_counts(&self, origin: &OriginKey) -> (usize, usize) {
        self.buckets.get(origin).map_or((0, 0), |b| (b.idle.len(), b.active))
    }

    /// Returns `true` once [`Self::start_drain`] has been called and all active and idle connections have completed.
    #[inline(always)]
    pub const fn is_drained(&self) -> bool {
        self.draining && self.total_active == 0 && self.total_idle == 0
    }

    #[inline]
    fn evict_expired_in_bucket(bucket: &mut OriginBucket<T>, timeout: u64, now_secs: u64, total_idle: &mut usize) {
        let mut evicted = 0usize;
        while let Some(front) = bucket.idle.front() {
            if timeout == 0 || now_secs.saturating_sub(front.idle_since) >= timeout {
                bucket.idle.pop_front();
                evicted += 1;
            } else {
                break;
            }
        }
        *total_idle = total_idle.saturating_sub(evicted);
    }

    fn evict_globally_oldest_idle(&mut self) -> Option<T> {
        let victim_key = self.buckets.iter().filter_map(|(k, b)| b.idle.front().map(|e| (e.idle_since, e.seq, k))).min_by_key(|&(ts, seq, _)| (ts, seq)).map(|(_, _, k)| k.clone())?;
        let mut removed = None;
        let mut empty = false;
        if let Some(bucket) = self.buckets.get_mut(&victim_key) {
            if let Some(entry) = bucket.idle.pop_front() {
                self.total_idle = self.total_idle.saturating_sub(1);
                removed = Some(entry.conn);
            }
            empty = bucket.is_empty();
        }
        if empty {
            self.buckets.remove(&victim_key);
        }
        removed
    }

    /// Acquires a connection lease for `origin` at monotonic timestamp `now_secs`.
    ///
    /// Evicts any expired idle connections for `origin` first. On `Ok(AcquireOutcome::Reused(conn))`
    /// or `Ok(AcquireOutcome::NeedNew)`, an active lease slot has been reserved and the caller MUST
    /// eventually call [`Self::release`] or [`Self::discard`].
    pub fn acquire(&mut self, origin: &OriginKey, now_secs: u64) -> Result<AcquireOutcome<T>, PoolError> {
        if self.draining {
            return Err(PoolError::Draining);
        }
        if let Some(bucket) = self.buckets.get_mut(origin) {
            Self::evict_expired_in_bucket(bucket, self.config.idle_timeout_secs, now_secs, &mut self.total_idle);
            if bucket.active >= self.config.max_active_per_origin {
                return Err(PoolError::OriginLimitReached);
            }
            let popped = match self.config.reuse_order {
                ReuseOrder::Lifo => bucket.idle.pop_back(),
                ReuseOrder::Fifo => bucket.idle.pop_front(),
            };
            bucket.active += 1;
            self.total_active += 1;
            return if let Some(entry) = popped {
                self.total_idle = self.total_idle.saturating_sub(1);
                Ok(AcquireOutcome::Reused(entry.conn))
            } else {
                Ok(AcquireOutcome::NeedNew)
            };
        }
        if self.config.max_active_per_origin == 0 {
            return Err(PoolError::OriginLimitReached);
        }
        let mut bucket = OriginBucket::new();
        bucket.active = 1;
        self.buckets.insert(origin.clone(), bucket);
        self.total_active += 1;
        Ok(AcquireOutcome::NeedNew)
    }

    /// Releases a previously leased healthy connection `conn` back into the pool for `origin` at `now_secs`.
    ///
    /// Returns `None` if `conn` was retained in the idle pool without evicting another connection,
    /// or `Some(rejected_or_evicted)` containing a connection the caller should close (either `conn`
    /// itself when draining or idle caching is disabled, or the oldest evicted idle connection when
    /// a capacity bound is reached).
    pub fn release(&mut self, origin: &OriginKey, conn: T, now_secs: u64) -> Option<T> {
        let can_pool = !(self.draining || self.config.max_idle_per_origin == 0 || self.config.max_total_idle == 0 || self.config.idle_timeout_secs == 0);
        let mut evicted = None;
        if let Some(bucket) = self.buckets.get_mut(origin) {
            if bucket.active > 0 {
                bucket.active -= 1;
                self.total_active = self.total_active.saturating_sub(1);
            }
            if !can_pool {
                if bucket.is_empty() {
                    self.buckets.remove(origin);
                }
                return Some(conn);
            }
            Self::evict_expired_in_bucket(bucket, self.config.idle_timeout_secs, now_secs, &mut self.total_idle);
            if bucket.idle.len() >= self.config.max_idle_per_origin
                && let Some(old) = bucket.idle.pop_front()
            {
                self.total_idle = self.total_idle.saturating_sub(1);
                evicted = Some(old.conn);
            }
            if self.total_idle < self.config.max_total_idle {
                let seq = self.next_seq;
                self.next_seq = self.next_seq.wrapping_add(1);
                bucket.idle.push_back(IdleEntry { conn, idle_since: now_secs, seq });
                self.total_idle += 1;
                return evicted;
            }
        } else if !can_pool {
            return Some(conn);
        }
        if self.total_idle >= self.config.max_total_idle
            && let Some(global_old) = self.evict_globally_oldest_idle()
            && evicted.is_none()
        {
            evicted = Some(global_old);
        }
        let seq = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1);
        let entry = IdleEntry { conn, idle_since: now_secs, seq };
        if let Some(bucket) = self.buckets.get_mut(origin) {
            bucket.idle.push_back(entry);
        } else {
            let mut bucket = OriginBucket::new();
            bucket.idle.push_back(entry);
            self.buckets.insert(origin.clone(), bucket);
        }
        self.total_idle += 1;
        evicted
    }

    /// Discards an active lease for `origin` without returning a connection to the idle pool
    /// (e.g. when a dial failed or the connection closed with an error).
    pub fn discard(&mut self, origin: &OriginKey) {
        let mut remove_empty = false;
        if let Some(bucket) = self.buckets.get_mut(origin) {
            if bucket.active > 0 {
                bucket.active -= 1;
                self.total_active = self.total_active.saturating_sub(1);
            }
            remove_empty = bucket.is_empty();
        }
        if remove_empty {
            self.buckets.remove(origin);
        }
    }

    /// Evicts all expired idle connections across all origins at `now_secs`, returning them for shutdown.
    pub fn evict_expired(&mut self, now_secs: u64) -> Vec<T> {
        let mut out = Vec::new();
        let timeout = self.config.idle_timeout_secs;
        let total_idle = &mut self.total_idle;
        self.buckets.retain(|_, bucket| {
            while let Some(front) = bucket.idle.front() {
                if timeout == 0 || now_secs.saturating_sub(front.idle_since) >= timeout {
                    if let Some(entry) = bucket.idle.pop_front() {
                        *total_idle = total_idle.saturating_sub(1);
                        out.push(entry.conn);
                    }
                } else {
                    break;
                }
            }
            !bucket.is_empty()
        });
        out
    }

    /// Removes and returns all idle connections for `origin` (leaving active leases intact).
    pub fn clear_origin(&mut self, origin: &OriginKey) -> Vec<T> {
        let mut out = Vec::new();
        let mut remove_empty = false;
        if let Some(bucket) = self.buckets.get_mut(origin) {
            while let Some(entry) = bucket.idle.pop_front() {
                self.total_idle = self.total_idle.saturating_sub(1);
                out.push(entry.conn);
            }
            remove_empty = bucket.is_empty();
        }
        if remove_empty {
            self.buckets.remove(origin);
        }
        out
    }

    /// Initiates graceful drain: rejects future [`Self::acquire`] calls, drains and returns all
    /// currently idle connections, and causes subsequent [`Self::release`] calls to return their
    /// connection for closure instead of re-pooling.
    pub fn start_drain(&mut self) -> Vec<T> {
        self.draining = true;
        let mut out = Vec::with_capacity(self.total_idle);
        let total_idle = &mut self.total_idle;
        self.buckets.retain(|_, bucket| {
            while let Some(entry) = bucket.idle.pop_front() {
                *total_idle = total_idle.saturating_sub(1);
                out.push(entry.conn);
            }
            !bucket.is_empty()
        });
        out
    }
}
