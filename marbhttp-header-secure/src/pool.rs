//! Protocol-agnostic, sans-IO connection pool and lease manager (`#![no_std]` + `alloc`).
//!
//! Manages:
//! - Exclusive HTTP/1.1 idle connection reuse (LIFO or FIFO) with per-context and global capacity
//!   bounds, monotonic-timestamp idle TTL eviction, and O(log M) / O(1)-amortized global eviction.
//! - Multiplexed HTTP/2 and HTTP/3 connections with concurrent stream-slot checkout/release,
//!   dynamic `SETTINGS_MAX_CONCURRENT_STREAMS` updates, and GOAWAY draining where new requests stop
//!   routing while in-flight streams finish cleanly.
//! - Full security/proxy context isolation via [`PoolKey`] (`scheme`, `host`, `port`, TLS SNI,
//!   ALPN protocol, proxy identity, and caller-supplied TLS/mTLS context fingerprint).
//! - Integrated [`AltSvcCache`] alternative selection / exponential backoff failure reporting and
//!   RFC 8336 / RFC 9412 `ORIGIN`-frame connection coalescing.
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

use crate::{
    altsvc::{AltSvcCache, OriginKey},
    doc_err_enum,
    origin::{OriginPayloadError, OriginPayloadIter},
    uri::parse_authority_bytes,
};
use alloc::{
    boxed::Box,
    collections::{BTreeMap, BTreeSet, VecDeque},
    vec::Vec,
};

#[inline]
fn to_ascii_lower_box(bytes: &[u8]) -> Box<[u8]> {
    bytes.iter().map(u8::to_ascii_lowercase).collect()
}

/// Full security and proxy isolation key for [`ConnectionPool`] buckets.
///
/// Prevents cross-context connection reuse across distinct `(scheme, host, port)`,
/// TLS SNI overrides, negotiated ALPN protocols, upstream proxies, or caller-defined
/// TLS/mTLS/certificate-verification contexts.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PoolKey {
    origin: OriginKey,
    sni: Option<Box<[u8]>>,
    alpn: Option<Box<[u8]>>,
    proxy: Option<Box<[u8]>>,
    tls_context_id: u64,
}

impl PoolKey {
    /// Constructs a [`PoolKey`] from an existing canonical [`OriginKey`] with default context fields.
    #[inline]
    pub const fn from_origin(origin: OriginKey) -> Self {
        Self { origin, sni: None, alpn: None, proxy: None, tls_context_id: 0 }
    }

    /// Constructs a [`PoolKey`] from `(scheme, host, port)`, ASCII-lowercasing `scheme` and `host`.
    #[inline]
    pub fn new(scheme: &[u8], host: &[u8], port: u16) -> Self {
        Self::from_origin(OriginKey::new(scheme, host, port))
    }

    /// Sets an explicit TLS SNI hostname (ASCII-lowercased), isolating connections by SNI.
    #[inline]
    pub fn with_sni(mut self, sni: &[u8]) -> Self {
        self.sni = Some(to_ascii_lower_box(sni));
        self
    }

    /// Sets the ALPN protocol identifier (e.g. `b"http/1.1"`, `b"h2"`, `b"h3"`).
    #[inline]
    pub fn with_alpn(mut self, alpn: &[u8]) -> Self {
        self.alpn = Some(Box::from(alpn));
        self
    }

    /// Sets the proxy identity/authority (e.g. `b"http://proxy.internal:8080"`).
    #[inline]
    pub fn with_proxy(mut self, proxy: &[u8]) -> Self {
        self.proxy = Some(Box::from(proxy));
        self
    }

    /// Sets an opaque caller-supplied TLS/mTLS/verification context fingerprint.
    #[inline]
    pub const fn with_tls_context_id(mut self, id: u64) -> Self {
        self.tls_context_id = id;
        self
    }

    /// Returns the underlying canonical [`OriginKey`].
    #[inline]
    pub const fn origin(&self) -> &OriginKey {
        &self.origin
    }

    /// Returns the explicit TLS SNI override, if configured.
    #[inline]
    pub fn sni(&self) -> Option<&[u8]> {
        self.sni.as_deref()
    }

    /// Returns the effective TLS SNI hostname (`self.sni()` if set, otherwise `self.origin().host()`).
    #[inline]
    pub fn effective_sni(&self) -> &[u8] {
        self.sni.as_deref().unwrap_or_else(|| self.origin.host())
    }

    /// Returns the ALPN protocol identifier, if configured.
    #[inline]
    pub fn alpn(&self) -> Option<&[u8]> {
        self.alpn.as_deref()
    }

    /// Returns the proxy identity, if configured.
    #[inline]
    pub fn proxy(&self) -> Option<&[u8]> {
        self.proxy.as_deref()
    }

    /// Returns the opaque TLS/mTLS context fingerprint.
    #[inline]
    pub const fn tls_context_id(&self) -> u64 {
        self.tls_context_id
    }
}

impl From<OriginKey> for PoolKey {
    #[inline]
    fn from(origin: OriginKey) -> Self {
        Self::from_origin(origin)
    }
}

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
    /// Error returned by [`ConnectionPool::acquire`] and multiplexed acquisition methods.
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
    /// Maximum idle connections retained per origin/context (default `8`).
    pub max_idle_per_origin: usize,
    /// Maximum concurrent active (leased) connections per origin/context (default `32`).
    pub max_active_per_origin: usize,
    /// Global cap on idle connections across all origins/contexts (default `256`).
    pub max_total_idle: usize,
    /// Idle TTL in monotonic seconds; idle connections older than this are evicted (default `90`).
    pub idle_timeout_secs: u64,
    /// Idle connection reuse order (`Lifo` or `Fifo`; default `Lifo`).
    pub reuse_order: ReuseOrder,
}
crate::impl_default!(PoolConfig => Self::new());
impl PoolConfig {
    /// Constructs a [`PoolConfig`] with balanced defaults.
    #[inline(always)]
    pub const fn new() -> Self {
        Self { max_idle_per_origin: 8, max_active_per_origin: 32, max_total_idle: 256, idle_timeout_secs: 90, reuse_order: ReuseOrder::Lifo }
    }
    crate::const_setters! {
        /// Sets the maximum idle connections retained per origin.
        with_max_idle_per_origin(max: usize) => max_idle_per_origin = max,
        /// Sets the maximum concurrent active (leased) connections per origin.
        with_max_active_per_origin(max: usize) => max_active_per_origin = max,
        /// Sets the global cap on idle connections across all origins.
        with_max_total_idle(max: usize) => max_total_idle = max,
        /// Sets the idle connection TTL in monotonic seconds.
        with_idle_timeout_secs(secs: u64) => idle_timeout_secs = secs,
        /// Sets the idle reuse order ([`ReuseOrder::Lifo`] or [`ReuseOrder::Fifo`]).
        with_reuse_order(order: ReuseOrder) => reuse_order = order,
    }
}

/// Outcome of exclusive [`ConnectionPool::acquire`] / [`ConnectionPool::acquire_key`].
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
    /// Number of distinct context buckets currently tracked in the pool.
    pub origins: usize,
    /// Total idle exclusive connections across all buckets.
    pub total_idle: usize,
    /// Total active (leased) exclusive connections across all buckets.
    pub total_active: usize,
    /// Whether graceful draining has started.
    pub draining: bool,
}

/// Opaque handle identifying a tracked multiplexed HTTP/2 or HTTP/3 connection in [`ConnectionPool`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MuxConnId(u64);

impl MuxConnId {
    /// Returns the raw numeric identifier of this multiplexed connection handle.
    #[inline(always)]
    pub const fn as_u64(self) -> u64 {
        self.0
    }
}

/// Lifecycle state of a multiplexed HTTP/2 or HTTP/3 connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum MuxConnState {
    /// Healthy and accepting new concurrent stream checkouts.
    Active,
    /// Draining (e.g. peer sent `GOAWAY` or pool drain started): no new streams are routed here,
    /// while existing active streams finish cleanly before closure.
    Draining,
}

/// Outcome of [`ConnectionPool::acquire_mux_stream`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MuxAcquireOutcome {
    /// A stream slot was checked out on an existing multiplexed connection.
    Reused {
        /// Handle of the selected multiplexed connection.
        id: MuxConnId,
        /// Number of active streams on this connection after checkout.
        active_streams: usize,
        /// Negotiated maximum concurrent streams on this connection.
        max_streams: usize,
    },
    /// No non-draining multiplexed connection had available stream capacity; a pending dial slot
    /// has been reserved for the caller to establish a new multiplexed connection.
    NeedNew,
}

/// Outcome of [`ConnectionPool::release_mux_stream`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MuxReleaseOutcome<T> {
    /// The stream slot was released; the connection remains tracked in the pool.
    StillActive {
        /// Remaining active streams on this connection after release.
        active_streams: usize,
    },
    /// The connection was draining (`GOAWAY` or pool drain) and its final active stream just
    /// completed; the connection has been removed and returned for clean closure.
    Drained(T),
    /// The supplied [`MuxConnId`] was not found in the pool.
    Unknown,
}

/// Point-in-time snapshot of multiplexed H2/H3 occupancy in [`ConnectionPool`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MuxPoolStats {
    /// Total live multiplexed connections (both active and GOAWAY-draining).
    pub mux_connections: usize,
    /// Multiplexed connections currently in [`MuxConnState::Draining`].
    pub draining_mux_connections: usize,
    /// Total in-flight streams across all multiplexed connections.
    pub total_active_streams: usize,
    /// Total pending multiplexed connection dials reserved via [`MuxAcquireOutcome::NeedNew`].
    pub pending_mux_dials: usize,
    /// Number of coalesced origin mappings registered across live multiplexed connections.
    pub coalesced_origins: usize,
}

/// Routing and acquisition decision produced by [`ConnectionPool::select_and_acquire_mux`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AltSvcPoolDecision {
    /// Reused a stream slot on an existing multiplexed connection for the requested `base_key`.
    OriginReused {
        /// Handle of the selected multiplexed connection.
        id: MuxConnId,
        /// Active stream count after checkout.
        active_streams: usize,
        /// Maximum concurrent streams on this connection.
        max_streams: usize,
    },
    /// Coalesced onto an existing multiplexed connection that advertised `base_key.origin()` via
    /// RFC 8336 / RFC 9412 `ORIGIN` within the same security/proxy context.
    Coalesced {
        /// Handle of the coalesced multiplexed connection.
        id: MuxConnId,
        /// The owning [`PoolKey`] of the coalesced connection.
        via_key: PoolKey,
        /// Active stream count after checkout.
        active_streams: usize,
        /// Maximum concurrent streams on this connection.
        max_streams: usize,
    },
    /// Reused a stream slot on an existing multiplexed connection matching a healthy `Alt-Svc` entry.
    AltSvcReused {
        /// Handle of the selected alternative-service multiplexed connection.
        id: MuxConnId,
        /// Derived [`PoolKey`] for the selected alternative service.
        target_key: PoolKey,
        /// Active stream count after checkout.
        active_streams: usize,
        /// Maximum concurrent streams on this connection.
        max_streams: usize,
    },
    /// Reserved a pending dial slot for a healthy `Alt-Svc` alternative; caller should dial
    /// `target_key` and call [`ConnectionPool::register_mux_conn`] (or [`ConnectionPool::report_alt_svc_failure`] on error).
    AltSvcNeedNew {
        /// Derived [`PoolKey`] for the alternative service to dial (preserves origin SNI, proxy, and TLS context ID).
        target_key: PoolKey,
    },
    /// Reserved a pending dial slot for the original `base_key`.
    OriginNeedNew {
        /// Target [`PoolKey`] to dial.
        target_key: PoolKey,
    },
}

#[derive(Debug)]
struct IdleEntry<T> {
    conn: T,
    idle_since: u64,
    seq: u64,
}

#[derive(Debug)]
struct MuxEntry<T> {
    key: PoolKey,
    conn: T,
    active_streams: usize,
    max_streams: usize,
    state: MuxConnState,
    idle_since: u64,
    coalesced_origins: Vec<OriginKey>,
}

#[derive(Debug)]
struct OriginBucket<T> {
    idle: VecDeque<IdleEntry<T>>,
    active: usize,
    pending_mux_dials: usize,
    mux_ids: Vec<MuxConnId>,
}

impl<T> OriginBucket<T> {
    #[inline]
    const fn new() -> Self {
        Self { idle: VecDeque::new(), active: 0, pending_mux_dials: 0, mux_ids: Vec::new() }
    }
    #[inline]
    fn is_empty(&self) -> bool {
        self.active == 0 && self.pending_mux_dials == 0 && self.idle.is_empty() && self.mux_ids.is_empty()
    }
    #[inline]
    fn total_active_slots(&self) -> usize {
        self.active.saturating_add(self.pending_mux_dials).saturating_add(self.mux_ids.len())
    }
}

/// Parses an RFC 8336 / RFC 9412 ASCII origin serialization (`scheme://host[:port]`) into an [`OriginKey`].
fn parse_ascii_origin(raw: &[u8]) -> Option<OriginKey> {
    let sep = raw.windows(3).position(|w| w == b"://")?;
    let scheme = &raw[..sep];
    if scheme.is_empty() || !scheme.iter().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.')) {
        return None;
    }
    let rest = &raw[sep + 3..];
    if rest.is_empty() || rest.iter().any(|&b| matches!(b, b'/' | b'?' | b'#' | b'@')) {
        return None;
    }
    let auth = parse_authority_bytes(rest).ok()?;
    let host = auth.host.get(rest)?;
    if host.is_empty() {
        return None;
    }
    let port = match auth.port {
        Some(p) => p,
        None => {
            if scheme.eq_ignore_ascii_case(b"https") {
                443
            } else if scheme.eq_ignore_ascii_case(b"http") {
                80
            } else {
                return None;
            }
        }
    };
    Some(OriginKey::new(scheme, host, port))
}

/// Protocol-agnostic, sans-IO connection pool and lease manager supporting both exclusive HTTP/1.1
/// and multiplexed HTTP/2 / HTTP/3 connections, full security/proxy context isolation,
/// O(log M) / O(1)-amortized idle eviction, and [`AltSvcCache`] + `ORIGIN` coalescing integration.
#[derive(Debug)]
pub struct ConnectionPool<T> {
    config: PoolConfig,
    buckets: BTreeMap<PoolKey, OriginBucket<T>>,
    idle_index: BTreeMap<(u64, u64), PoolKey>,
    mux_conns: BTreeMap<MuxConnId, MuxEntry<T>>,
    coalesce_index: BTreeMap<OriginKey, BTreeSet<MuxConnId>>,
    total_idle: usize,
    total_active: usize,
    total_active_streams: usize,
    total_pending_mux_dials: usize,
    draining_mux_count: usize,
    draining: bool,
    next_seq: u64,
    next_mux_id: u64,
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
        Self {
            config,
            buckets: BTreeMap::new(),
            idle_index: BTreeMap::new(),
            mux_conns: BTreeMap::new(),
            coalesce_index: BTreeMap::new(),
            total_idle: 0,
            total_active: 0,
            total_active_streams: 0,
            total_pending_mux_dials: 0,
            draining_mux_count: 0,
            draining: false,
            next_seq: 0,
            next_mux_id: 1,
        }
    }

    /// Returns the pool's active [`PoolConfig`].
    #[inline(always)]
    pub const fn config(&self) -> PoolConfig {
        self.config
    }

    /// Returns current exclusive [`PoolStats`] across all context buckets.
    #[inline]
    pub fn stats(&self) -> PoolStats {
        PoolStats { origins: self.buckets.len(), total_idle: self.total_idle, total_active: self.total_active, draining: self.draining }
    }

    /// Returns current multiplexed H2/H3 [`MuxPoolStats`] across all context buckets.
    #[inline]
    pub fn mux_stats(&self) -> MuxPoolStats {
        MuxPoolStats {
            mux_connections: self.mux_conns.len(),
            draining_mux_connections: self.draining_mux_count,
            total_active_streams: self.total_active_streams,
            pending_mux_dials: self.total_pending_mux_dials,
            coalesced_origins: self.coalesce_index.len(),
        }
    }

    /// Returns `(idle_count, active_count)` for `origin` using the default [`PoolKey::from_origin`] context.
    #[inline]
    pub fn origin_counts(&self, origin: &OriginKey) -> (usize, usize) {
        self.key_counts(&PoolKey::from_origin(origin.clone()))
    }

    /// Returns `(idle_count, active_count)` for the full security/proxy context `key`.
    #[inline]
    pub fn key_counts(&self, key: &PoolKey) -> (usize, usize) {
        self.buckets.get(key).map_or((0, 0), |b| (b.idle.len(), b.active))
    }

    /// Returns `true` once [`Self::start_drain`] has been called and all exclusive and multiplexed
    /// connections have completed.
    #[inline(always)]
    pub fn is_drained(&self) -> bool {
        self.draining && self.total_active == 0 && self.total_idle == 0 && self.mux_conns.is_empty() && self.total_pending_mux_dials == 0
    }

    #[inline]
    fn evict_expired_in_bucket(bucket: &mut OriginBucket<T>, idle_index: &mut BTreeMap<(u64, u64), PoolKey>, timeout: u64, now_secs: u64, total_idle: &mut usize) {
        let mut evicted = 0usize;
        while let Some(front) = bucket.idle.front() {
            if timeout == 0 || now_secs.saturating_sub(front.idle_since) >= timeout {
                if let Some(entry) = bucket.idle.pop_front() {
                    idle_index.remove(&(entry.idle_since, entry.seq));
                    evicted += 1;
                }
            } else {
                break;
            }
        }
        *total_idle = total_idle.saturating_sub(evicted);
    }

    /// Evicts the globally oldest idle exclusive connection in O(log M) / O(1) amortized time
    /// using the eager `idle_index` rather than linearly scanning all buckets.
    fn evict_globally_oldest_idle(&mut self) -> Option<T> {
        let ((idle_since, seq), victim_key) = self.idle_index.pop_first()?;
        let mut removed = None;
        let mut empty = false;
        if let Some(bucket) = self.buckets.get_mut(&victim_key) {
            if bucket.idle.front().is_some_and(|e| e.seq == seq && e.idle_since == idle_since) {
                if let Some(entry) = bucket.idle.pop_front() {
                    self.total_idle = self.total_idle.saturating_sub(1);
                    removed = Some(entry.conn);
                }
            } else if let Some(pos) = bucket.idle.iter().position(|e| e.seq == seq)
                && let Some(entry) = bucket.idle.remove(pos)
            {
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

    /// Acquires an exclusive connection lease for `origin` (default context) at `now_secs`.
    ///
    /// Evicts any expired idle connections for `origin` first. On `Ok(AcquireOutcome::Reused(conn))`
    /// or `Ok(AcquireOutcome::NeedNew)`, an active lease slot has been reserved and the caller MUST
    /// eventually call [`Self::release`] or [`Self::discard`].
    #[inline]
    pub fn acquire(&mut self, origin: &OriginKey, now_secs: u64) -> Result<AcquireOutcome<T>, PoolError> {
        let key = PoolKey::from_origin(origin.clone());
        self.acquire_key(&key, now_secs)
    }

    /// Acquires an exclusive connection lease isolated by the full security/proxy context `key` at `now_secs`.
    pub fn acquire_key(&mut self, key: &PoolKey, now_secs: u64) -> Result<AcquireOutcome<T>, PoolError> {
        if self.draining {
            return Err(PoolError::Draining);
        }
        if let Some(bucket) = self.buckets.get_mut(key) {
            Self::evict_expired_in_bucket(bucket, &mut self.idle_index, self.config.idle_timeout_secs, now_secs, &mut self.total_idle);
            if bucket.total_active_slots() >= self.config.max_active_per_origin {
                return Err(PoolError::OriginLimitReached);
            }
            let popped = match self.config.reuse_order {
                ReuseOrder::Lifo => bucket.idle.pop_back(),
                ReuseOrder::Fifo => bucket.idle.pop_front(),
            };
            bucket.active += 1;
            self.total_active += 1;
            return if let Some(entry) = popped {
                self.idle_index.remove(&(entry.idle_since, entry.seq));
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
        self.buckets.insert(key.clone(), bucket);
        self.total_active += 1;
        Ok(AcquireOutcome::NeedNew)
    }

    /// Releases a previously leased healthy exclusive connection back into the pool for `origin` at `now_secs`.
    #[inline]
    pub fn release(&mut self, origin: &OriginKey, conn: T, now_secs: u64) -> Option<T> {
        let key = PoolKey::from_origin(origin.clone());
        self.release_key(&key, conn, now_secs)
    }

    /// Releases a previously leased healthy exclusive connection back into the pool for `key` at `now_secs`.
    ///
    /// Returns `None` if `conn` was retained without evicting another connection, or `Some(rejected_or_evicted)`
    /// containing a connection the caller should close.
    pub fn release_key(&mut self, key: &PoolKey, conn: T, now_secs: u64) -> Option<T> {
        let can_pool = !(self.draining || self.config.max_idle_per_origin == 0 || self.config.max_total_idle == 0 || self.config.idle_timeout_secs == 0);
        let mut evicted = None;
        if let Some(bucket) = self.buckets.get_mut(key) {
            if bucket.active > 0 {
                bucket.active -= 1;
                self.total_active = self.total_active.saturating_sub(1);
            }
            if !can_pool {
                if bucket.is_empty() {
                    self.buckets.remove(key);
                }
                return Some(conn);
            }
            Self::evict_expired_in_bucket(bucket, &mut self.idle_index, self.config.idle_timeout_secs, now_secs, &mut self.total_idle);
            if bucket.idle.len() >= self.config.max_idle_per_origin
                && let Some(old) = bucket.idle.pop_front()
            {
                self.idle_index.remove(&(old.idle_since, old.seq));
                self.total_idle = self.total_idle.saturating_sub(1);
                evicted = Some(old.conn);
            }
            if self.total_idle < self.config.max_total_idle {
                let seq = self.next_seq;
                self.next_seq = self.next_seq.wrapping_add(1);
                bucket.idle.push_back(IdleEntry { conn, idle_since: now_secs, seq });
                self.idle_index.insert((now_secs, seq), key.clone());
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
        if let Some(bucket) = self.buckets.get_mut(key) {
            bucket.idle.push_back(entry);
        } else {
            let mut bucket = OriginBucket::new();
            bucket.idle.push_back(entry);
            self.buckets.insert(key.clone(), bucket);
        }
        self.idle_index.insert((now_secs, seq), key.clone());
        self.total_idle += 1;
        evicted
    }

    /// Discards an active exclusive lease for `origin` without returning a connection to the idle pool.
    #[inline]
    pub fn discard(&mut self, origin: &OriginKey) {
        let key = PoolKey::from_origin(origin.clone());
        self.discard_key(&key);
    }

    /// Discards an active exclusive lease for `key` without returning a connection to the idle pool.
    pub fn discard_key(&mut self, key: &PoolKey) {
        let mut remove_empty = false;
        if let Some(bucket) = self.buckets.get_mut(key) {
            if bucket.active > 0 {
                bucket.active -= 1;
                self.total_active = self.total_active.saturating_sub(1);
            }
            remove_empty = bucket.is_empty();
        }
        if remove_empty {
            self.buckets.remove(key);
        }
    }

    /// Evicts up to `max_evictions` expired idle exclusive connections at `now_secs` in O(k log M) time,
    /// without scanning non-expired buckets.
    pub fn evict_expired_bounded(&mut self, now_secs: u64, max_evictions: usize) -> Vec<T> {
        let mut out = Vec::new();
        let timeout = self.config.idle_timeout_secs;
        while out.len() < max_evictions {
            let Some((&(idle_since, _), _)) = self.idle_index.first_key_value() else {
                break;
            };
            if timeout != 0 && now_secs.saturating_sub(idle_since) < timeout {
                break;
            }
            if let Some(conn) = self.evict_globally_oldest_idle() {
                out.push(conn);
            }
        }
        out
    }

    /// Evicts all expired idle exclusive and idle multiplexed connections across all buckets at `now_secs`,
    /// returning them for shutdown.
    pub fn evict_expired(&mut self, now_secs: u64) -> Vec<T> {
        let mut out = self.evict_expired_bounded(now_secs, usize::MAX);
        let timeout = self.config.idle_timeout_secs;
        let expired_mux: Vec<MuxConnId> = self.mux_conns.iter().filter_map(|(&id, entry)| (entry.active_streams == 0 && (timeout == 0 || now_secs.saturating_sub(entry.idle_since) >= timeout)).then_some(id)).collect();
        for id in expired_mux {
            if let Some(conn) = self.remove_mux_conn(id) {
                out.push(conn);
            }
        }
        out
    }

    /// Removes and returns all idle exclusive connections for `origin` (leaving active leases intact).
    #[inline]
    pub fn clear_origin(&mut self, origin: &OriginKey) -> Vec<T> {
        let key = PoolKey::from_origin(origin.clone());
        self.clear_key(&key)
    }

    /// Removes and returns all idle exclusive connections for `key` (leaving active leases intact).
    pub fn clear_key(&mut self, key: &PoolKey) -> Vec<T> {
        let mut out = Vec::new();
        let mut remove_empty = false;
        if let Some(bucket) = self.buckets.get_mut(key) {
            while let Some(entry) = bucket.idle.pop_front() {
                self.idle_index.remove(&(entry.idle_since, entry.seq));
                self.total_idle = self.total_idle.saturating_sub(1);
                out.push(entry.conn);
            }
            remove_empty = bucket.is_empty();
        }
        if remove_empty {
            self.buckets.remove(key);
        }
        out
    }

    // ------------------------------------------------------------------------
    // Multiplexed HTTP/2 & HTTP/3 connection management
    // ------------------------------------------------------------------------

    fn select_mux_in_bucket(&self, key: &PoolKey) -> Option<MuxConnId> {
        let bucket = self.buckets.get(key)?;
        let mut best: Option<(MuxConnId, usize)> = None;
        for &id in &bucket.mux_ids {
            if let Some(entry) = self.mux_conns.get(&id)
                && entry.state == MuxConnState::Active
                && entry.active_streams < entry.max_streams
            {
                let pick = match best {
                    None => true,
                    Some((_, best_load)) => entry.active_streams < best_load,
                };
                if pick {
                    best = Some((id, entry.active_streams));
                }
            }
        }
        best.map(|(id, _)| id)
    }

    /// Finds an existing non-draining multiplexed connection with available stream capacity that
    /// advertised `key.origin()` via RFC 8336 / RFC 9412 `ORIGIN`, strictly enforcing matching
    /// `tls_context_id`, `proxy`, and (when specified) `alpn`.
    pub fn find_coalesced_mux(&self, key: &PoolKey) -> Option<MuxConnId> {
        let candidates = self.coalesce_index.get(key.origin())?;
        let mut best: Option<(MuxConnId, usize)> = None;
        for &id in candidates {
            let Some(entry) = self.mux_conns.get(&id) else {
                continue;
            };
            if entry.state != MuxConnState::Active || entry.active_streams >= entry.max_streams {
                continue;
            }
            if entry.key.tls_context_id != key.tls_context_id || entry.key.proxy != key.proxy {
                continue;
            }
            if let Some(req_alpn) = key.alpn()
                && entry.key.alpn() != Some(req_alpn)
            {
                continue;
            }
            let pick = match best {
                None => true,
                Some((_, best_load)) => entry.active_streams < best_load,
            };
            if pick {
                best = Some((id, entry.active_streams));
            }
        }
        best.map(|(id, _)| id)
    }

    fn checkout_mux_stream_by_id(&mut self, id: MuxConnId, now_secs: u64) -> Option<(usize, usize)> {
        let entry = self.mux_conns.get_mut(&id)?;
        if entry.state != MuxConnState::Active || entry.active_streams >= entry.max_streams {
            return None;
        }
        entry.active_streams += 1;
        entry.idle_since = now_secs;
        self.total_active_streams += 1;
        Some((entry.active_streams, entry.max_streams))
    }

    fn reserve_mux_dial(&mut self, key: &PoolKey) -> Result<(), PoolError> {
        if self.config.max_active_per_origin == 0 {
            return Err(PoolError::OriginLimitReached);
        }
        if let Some(bucket) = self.buckets.get_mut(key) {
            if bucket.total_active_slots() >= self.config.max_active_per_origin {
                return Err(PoolError::OriginLimitReached);
            }
            bucket.pending_mux_dials += 1;
        } else {
            let mut bucket = OriginBucket::new();
            bucket.pending_mux_dials = 1;
            self.buckets.insert(key.clone(), bucket);
        }
        self.total_pending_mux_dials += 1;
        Ok(())
    }

    /// Acquires a concurrent stream slot on an existing non-draining multiplexed connection for `key`,
    /// or reserves a pending dial slot ([`MuxAcquireOutcome::NeedNew`]) if no connection has free capacity.
    pub fn acquire_mux_stream(&mut self, key: &PoolKey, now_secs: u64) -> Result<MuxAcquireOutcome, PoolError> {
        if self.draining {
            return Err(PoolError::Draining);
        }
        if let Some(id) = self.select_mux_in_bucket(key)
            && let Some((active_streams, max_streams)) = self.checkout_mux_stream_by_id(id, now_secs)
        {
            return Ok(MuxAcquireOutcome::Reused { id, active_streams, max_streams });
        }
        self.reserve_mux_dial(key)?;
        Ok(MuxAcquireOutcome::NeedNew)
    }

    /// Registers a newly established multiplexed H2/H3 connection `conn` under `key` with negotiated
    /// `max_streams` and `initial_streams` in-flight streams (typically `1` after [`MuxAcquireOutcome::NeedNew`]).
    ///
    /// Automatically converts one pending dial slot for `key` if present. Returns `Err(conn)` if the
    /// pool is already draining so the caller can close `conn`.
    pub fn register_mux_conn(&mut self, key: &PoolKey, conn: T, max_streams: usize, initial_streams: usize, now_secs: u64) -> Result<MuxConnId, T> {
        if self.draining {
            self.discard_mux_dial(key);
            return Err(conn);
        }
        let id = MuxConnId(self.next_mux_id);
        self.next_mux_id = self.next_mux_id.wrapping_add(1).max(1);
        let entry = MuxEntry { key: key.clone(), conn, active_streams: initial_streams, max_streams, state: MuxConnState::Active, idle_since: now_secs, coalesced_origins: Vec::new() };
        self.mux_conns.insert(id, entry);
        self.total_active_streams = self.total_active_streams.saturating_add(initial_streams);

        if let Some(bucket) = self.buckets.get_mut(key) {
            if bucket.pending_mux_dials > 0 {
                bucket.pending_mux_dials -= 1;
                self.total_pending_mux_dials = self.total_pending_mux_dials.saturating_sub(1);
            }
            bucket.mux_ids.push(id);
        } else {
            let mut bucket = OriginBucket::new();
            bucket.mux_ids.push(id);
            self.buckets.insert(key.clone(), bucket);
        }
        Ok(id)
    }

    /// Discards a reserved pending multiplexed dial slot for `key` when establishing a new H2/H3 connection fails.
    pub fn discard_mux_dial(&mut self, key: &PoolKey) {
        let mut remove_empty = false;
        if let Some(bucket) = self.buckets.get_mut(key) {
            if bucket.pending_mux_dials > 0 {
                bucket.pending_mux_dials -= 1;
                self.total_pending_mux_dials = self.total_pending_mux_dials.saturating_sub(1);
            }
            remove_empty = bucket.is_empty();
        }
        if remove_empty {
            self.buckets.remove(key);
        }
    }

    /// Returns a shared reference to the multiplexed connection handle `id`, if present.
    #[inline]
    pub fn mux_conn(&self, id: MuxConnId) -> Option<&T> {
        self.mux_conns.get(&id).map(|e| &e.conn)
    }

    /// Returns a mutable reference to the multiplexed connection handle `id`, if present.
    #[inline]
    pub fn mux_conn_mut(&mut self, id: MuxConnId) -> Option<&mut T> {
        self.mux_conns.get_mut(&id).map(|e| &mut e.conn)
    }

    /// Returns the lifecycle [`MuxConnState`] of `id`, if present.
    #[inline]
    pub fn mux_state(&self, id: MuxConnId) -> Option<MuxConnState> {
        self.mux_conns.get(&id).map(|e| e.state)
    }

    /// Returns `(active_streams, max_streams)` for multiplexed connection `id`, if present.
    #[inline]
    pub fn mux_stream_counts(&self, id: MuxConnId) -> Option<(usize, usize)> {
        self.mux_conns.get(&id).map(|e| (e.active_streams, e.max_streams))
    }

    /// Updates the peer's advertised `SETTINGS_MAX_CONCURRENT_STREAMS` for multiplexed connection `id`.
    #[inline]
    pub fn update_mux_max_streams(&mut self, id: MuxConnId, max_streams: usize) -> bool {
        if let Some(entry) = self.mux_conns.get_mut(&id) {
            entry.max_streams = max_streams;
            true
        } else {
            false
        }
    }

    /// Releases one finished stream slot on multiplexed connection `id` at `now_secs`.
    ///
    /// If `id` is in [`MuxConnState::Draining`] (due to `GOAWAY` or pool drain) and its final
    /// active stream just finished, the connection is removed and returned as [`MuxReleaseOutcome::Drained`].
    pub fn release_mux_stream(&mut self, id: MuxConnId, now_secs: u64) -> MuxReleaseOutcome<T> {
        let should_drain_remove = {
            let Some(entry) = self.mux_conns.get_mut(&id) else {
                return MuxReleaseOutcome::Unknown;
            };
            if entry.active_streams > 0 {
                entry.active_streams -= 1;
                self.total_active_streams = self.total_active_streams.saturating_sub(1);
            }
            if entry.active_streams == 0 {
                entry.idle_since = now_secs;
            }
            entry.state == MuxConnState::Draining && entry.active_streams == 0
        };
        if should_drain_remove && let Some(conn) = self.remove_mux_conn(id) {
            return MuxReleaseOutcome::Drained(conn);
        }
        let active_streams = self.mux_conns.get(&id).map_or(0, |e| e.active_streams);
        MuxReleaseOutcome::StillActive { active_streams }
    }

    /// Transitions multiplexed connection `id` into [`MuxConnState::Draining`] (e.g. upon receiving
    /// HTTP/2 or HTTP/3 `GOAWAY`), stopping new stream checkouts while letting in-flight streams finish.
    ///
    /// If no streams are currently active on `id`, immediately removes and returns `Some(conn)` for closure.
    /// Otherwise returns `None`, and the connection will be returned from [`Self::release_mux_stream`]
    /// as [`MuxReleaseOutcome::Drained`] once its final active stream completes.
    pub fn mark_mux_goaway(&mut self, id: MuxConnId) -> Option<T> {
        let remove_now = {
            let entry = self.mux_conns.get_mut(&id)?;
            if entry.state != MuxConnState::Draining {
                entry.state = MuxConnState::Draining;
                self.draining_mux_count += 1;
            }
            entry.active_streams == 0
        };
        if remove_now {
            self.remove_mux_conn(id)
        } else {
            None
        }
    }

    /// Force-removes a multiplexed connection `id` (e.g. on transport error or reset), cleaning up
    /// its bucket membership and any registered `ORIGIN`-coalescing entries.
    pub fn remove_mux_conn(&mut self, id: MuxConnId) -> Option<T> {
        let entry = self.mux_conns.remove(&id)?;
        self.total_active_streams = self.total_active_streams.saturating_sub(entry.active_streams);
        if entry.state == MuxConnState::Draining {
            self.draining_mux_count = self.draining_mux_count.saturating_sub(1);
        }
        for origin in &entry.coalesced_origins {
            let mut remove_origin = false;
            if let Some(set) = self.coalesce_index.get_mut(origin) {
                set.remove(&id);
                remove_origin = set.is_empty();
            }
            if remove_origin {
                self.coalesce_index.remove(origin);
            }
        }
        let mut remove_bucket = false;
        if let Some(bucket) = self.buckets.get_mut(&entry.key) {
            bucket.mux_ids.retain(|&mid| mid != id);
            remove_bucket = bucket.is_empty();
        }
        if remove_bucket {
            self.buckets.remove(&entry.key);
        }
        Some(entry.conn)
    }

    // ------------------------------------------------------------------------
    // ORIGIN coalescing & AltSvcCache integration
    // ------------------------------------------------------------------------

    /// Registers additional authoritative origins that multiplexed connection `id` may serve
    /// (e.g. from TLS SAN + DNS or an RFC 8336 / RFC 9412 `ORIGIN` frame).
    ///
    /// Returns `false` if `id` is not found in the pool.
    pub fn register_coalesced_origins(&mut self, id: MuxConnId, origins: &[OriginKey]) -> bool {
        let Some(entry) = self.mux_conns.get_mut(&id) else {
            return false;
        };
        for origin in origins {
            if !entry.coalesced_origins.contains(origin) {
                entry.coalesced_origins.push(origin.clone());
                self.coalesce_index.entry(origin.clone()).or_default().insert(id);
            }
        }
        true
    }

    /// Parses an RFC 8336 (HTTP/2) or RFC 9412 (HTTP/3) `ORIGIN` frame payload and registers all
    /// valid origins for connection coalescing on multiplexed connection `id`.
    ///
    /// Per RFC 8336 §2.3, individual unparseable or unknown-scheme origin entries are ignored.
    /// Returns the number of newly registered origins, or [`OriginPayloadError::Truncated`] if the
    /// length-prefixed frame payload is truncated.
    pub fn register_coalesced_origin_frame(&mut self, id: MuxConnId, origin_frame_payload: &[u8]) -> Result<usize, OriginPayloadError> {
        let mut parsed = Vec::new();
        for item in OriginPayloadIter::new(origin_frame_payload) {
            let raw = item?;
            if let Some(origin) = parse_ascii_origin(raw) {
                parsed.push(origin);
            }
        }
        let Some(entry) = self.mux_conns.get_mut(&id) else {
            return Ok(0);
        };
        let mut added = 0usize;
        for origin in parsed {
            if !entry.coalesced_origins.contains(&origin) {
                entry.coalesced_origins.push(origin.clone());
                self.coalesce_index.entry(origin).or_default().insert(id);
                added += 1;
            }
        }
        Ok(added)
    }

    /// Selects and acquires a multiplexed stream slot for `base_key` using integrated
    /// `ORIGIN` coalescing and [`AltSvcCache`] lookup:
    ///
    /// 1. Reuses an existing healthy multiplexed connection directly matching `base_key`.
    /// 2. Reuses a security-context-compatible `ORIGIN`-coalesced multiplexed connection.
    /// 3. Consults `alt_svc.best_alternative(base_key.origin(), preferred_protocols, now_secs)`
    ///    and derives an alternative [`PoolKey`] preserving `base_key`'s TLS SNI (origin host),
    ///    proxy identity, and `tls_context_id` per RFC 7838 §2.1.
    /// 4. Falls back to reserving a new dial slot for `base_key`.
    pub fn select_and_acquire_mux(&mut self, base_key: &PoolKey, alt_svc: &AltSvcCache, preferred_protocols: &[&[u8]], now_secs: u64) -> Result<AltSvcPoolDecision, PoolError> {
        if self.draining {
            return Err(PoolError::Draining);
        }
        if let Some(id) = self.select_mux_in_bucket(base_key)
            && let Some((active_streams, max_streams)) = self.checkout_mux_stream_by_id(id, now_secs)
        {
            return Ok(AltSvcPoolDecision::OriginReused { id, active_streams, max_streams });
        }
        if let Some(id) = self.find_coalesced_mux(base_key)
            && let Some((active_streams, max_streams)) = self.checkout_mux_stream_by_id(id, now_secs)
        {
            let via_key = self.mux_conns.get(&id).map_or_else(|| base_key.clone(), |e| e.key.clone());
            return Ok(AltSvcPoolDecision::Coalesced { id, via_key, active_streams, max_streams });
        }
        if let Some(alt) = alt_svc.best_alternative(base_key.origin(), preferred_protocols, now_secs) {
            let eff_host = alt.effective_host(base_key.origin().host());
            let mut alt_key = PoolKey::new(base_key.origin().scheme(), eff_host, alt.port).with_sni(base_key.effective_sni()).with_alpn(&alt.protocol_id).with_tls_context_id(base_key.tls_context_id());
            if let Some(proxy) = base_key.proxy() {
                alt_key = alt_key.with_proxy(proxy);
            }
            match self.acquire_mux_stream(&alt_key, now_secs) {
                Ok(MuxAcquireOutcome::Reused { id, active_streams, max_streams }) => {
                    return Ok(AltSvcPoolDecision::AltSvcReused { id, target_key: alt_key, active_streams, max_streams });
                }
                Ok(MuxAcquireOutcome::NeedNew) => {
                    return Ok(AltSvcPoolDecision::AltSvcNeedNew { target_key: alt_key });
                }
                Err(PoolError::OriginLimitReached) => {}
                Err(e) => return Err(e),
            }
        }
        self.reserve_mux_dial(base_key)?;
        Ok(AltSvcPoolDecision::OriginNeedNew { target_key: base_key.clone() })
    }

    /// Reports a failed dial or handshake to an `Alt-Svc` target selected by [`Self::select_and_acquire_mux`]:
    /// releases the pending dial slot on `failed_key` and records exponential backoff in `alt_svc`
    /// (including H3 origin backoff when `failed_key.alpn()` is `"h3"` / `"h3-*"`).
    ///
    /// Returns the monotonic timestamp until which the failed alternative is cooled down.
    pub fn report_alt_svc_failure(&mut self, origin: &OriginKey, failed_key: &PoolKey, alt_svc: &mut AltSvcCache, now_secs: u64) -> u64 {
        self.discard_mux_dial(failed_key);
        let proto = failed_key.alpn().unwrap_or(b"");
        let alt_host = if failed_key.origin().host() == origin.host() { None } else { Some(failed_key.origin().host()) };
        let until = alt_svc.mark_broken(origin, proto, alt_host, failed_key.origin().port(), now_secs);
        if proto == b"h3" || proto.starts_with(b"h3-") {
            let h3_until = alt_svc.mark_h3_broken(origin, now_secs);
            return until.max(h3_until);
        }
        until
    }

    /// Initiates graceful drain: rejects future acquisitions, drains and returns all currently idle
    /// exclusive and idle multiplexed connections, and transitions any active multiplexed connections
    /// into [`MuxConnState::Draining`] so they are returned once their active streams finish.
    pub fn start_drain(&mut self) -> Vec<T> {
        self.draining = true;
        let mut out = Vec::with_capacity(self.total_idle);
        self.idle_index.clear();
        let total_idle = &mut self.total_idle;
        self.buckets.retain(|_, bucket| {
            while let Some(entry) = bucket.idle.pop_front() {
                *total_idle = total_idle.saturating_sub(1);
                out.push(entry.conn);
            }
            !bucket.is_empty()
        });
        let mux_ids: Vec<MuxConnId> = self.mux_conns.keys().copied().collect();
        for id in mux_ids {
            if let Some(conn) = self.mark_mux_goaway(id) {
                out.push(conn);
            }
        }
        out
    }
}
