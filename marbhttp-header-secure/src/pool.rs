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
    altsvc::{hash_origin_ref, AltSvcCache, CachedAltSvc, OriginKey, OriginKeyRef},
    arena::{IntMap, IntrusiveLink, IntrusiveList, KeyValTable, INTMAP_EMPTY},
    doc_err_enum, hash_bytes_wy,
    origin::{OriginPayloadError, OriginPayloadIter},
    to_ascii_lower_box,
    uri::parse_origin_tuple,
};
use alloc::{boxed::Box, vec::Vec};
use core::task::Waker;

#[inline]
fn eq_opt_ascii_lower(a: Option<&[u8]>, b: Option<&[u8]>) -> bool {
    match (a, b) {
        (None, None) => true,
        (Some(x), Some(y)) => crate::eq_ascii_ci_fast(x, y),
        _ => false,
    }
}

#[inline]
fn hash_pool_key_ref(key: PoolKeyRef<'_>, seed: u64) -> u64 {
    let mut h = hash_origin_ref(key.origin, seed);
    if let Some(sni) = key.sni {
        h = hash_bytes_wy::<true>(sni, h ^ 0x9e37_79b9_7f4a_7c15);
    }
    if let Some(alpn) = key.alpn {
        h = hash_bytes_wy::<false>(alpn, h ^ 0xbf58_476d_1ce4_e5b9);
    }
    if let Some(proxy) = key.proxy {
        h = hash_bytes_wy::<false>(proxy, h ^ 0x94d0_49bb_1331_11eb);
    }
    h = crate::_swar::splitmix64(h ^ key.tls_context_id.wrapping_mul(0x517c_c1b7_2722_0a95));
    if h == INTMAP_EMPTY {
        0
    } else {
        h
    }
}

#[inline]
fn pool_key_ref_eq(a: PoolKeyRef<'_>, b: PoolKeyRef<'_>) -> bool {
    a.tls_context_id == b.tls_context_id && a.origin == b.origin && a.alpn == b.alpn && a.proxy == b.proxy && eq_opt_ascii_lower(a.sni, b.sni)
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

    /// Returns a zero-allocation borrowed [`PoolKeyRef`] view of this key.
    #[inline]
    pub fn as_ref_key(&self) -> PoolKeyRef<'_> {
        PoolKeyRef { origin: self.origin.as_ref_key(), sni: self.sni.as_deref(), alpn: self.alpn.as_deref(), proxy: self.proxy.as_deref(), tls_context_id: self.tls_context_id }
    }
}

impl From<OriginKey> for PoolKey {
    #[inline]
    fn from(origin: OriginKey) -> Self {
        Self::from_origin(origin)
    }
}

/// Zero-allocation borrowed lookup key for [`ConnectionPool`] buckets.
///
/// Matches [`PoolKey`]'s ordering and equality without heap allocations on hot-path lookups.
#[derive(Clone, Copy, Debug)]
pub struct PoolKeyRef<'a> {
    origin: OriginKeyRef<'a>,
    sni: Option<&'a [u8]>,
    alpn: Option<&'a [u8]>,
    proxy: Option<&'a [u8]>,
    tls_context_id: u64,
}

impl<'a> PoolKeyRef<'a> {
    /// Constructs a borrowed [`PoolKeyRef`] from an existing [`OriginKey`] with default context fields.
    #[inline(always)]
    pub fn from_origin(origin: &'a OriginKey) -> Self {
        Self::from_origin_ref(origin.as_ref_key())
    }

    /// Constructs a borrowed [`PoolKeyRef`] from an [`OriginKeyRef`] with default context fields.
    #[inline(always)]
    pub const fn from_origin_ref(origin: OriginKeyRef<'a>) -> Self {
        Self { origin, sni: None, alpn: None, proxy: None, tls_context_id: 0 }
    }

    /// Constructs a borrowed [`PoolKeyRef`] from `(scheme, host, port)` without allocating.
    #[inline(always)]
    pub const fn new(scheme: &'a [u8], host: &'a [u8], port: u16) -> Self {
        Self::from_origin_ref(OriginKeyRef::new(scheme, host, port))
    }

    /// Sets an explicit TLS SNI hostname override.
    #[inline(always)]
    pub const fn with_sni(mut self, sni: &'a [u8]) -> Self {
        self.sni = Some(sni);
        self
    }

    /// Sets the ALPN protocol identifier.
    #[inline(always)]
    pub const fn with_alpn(mut self, alpn: &'a [u8]) -> Self {
        self.alpn = Some(alpn);
        self
    }

    /// Sets the proxy identity/authority.
    #[inline(always)]
    pub const fn with_proxy(mut self, proxy: &'a [u8]) -> Self {
        self.proxy = Some(proxy);
        self
    }

    /// Sets the opaque TLS/mTLS context fingerprint.
    #[inline(always)]
    pub const fn with_tls_context_id(mut self, id: u64) -> Self {
        self.tls_context_id = id;
        self
    }

    /// Returns the underlying borrowed [`OriginKeyRef`].
    #[inline(always)]
    pub const fn origin(&self) -> OriginKeyRef<'a> {
        self.origin
    }

    /// Converts this borrowed key into an owned canonical [`PoolKey`].
    #[inline]
    pub fn to_owned_key(&self) -> PoolKey {
        let mut key = PoolKey::from_origin(self.origin.to_owned_key()).with_tls_context_id(self.tls_context_id);
        if let Some(sni) = self.sni {
            key = key.with_sni(sni);
        }
        if let Some(alpn) = self.alpn {
            key = key.with_alpn(alpn);
        }
        if let Some(proxy) = self.proxy {
            key = key.with_proxy(proxy);
        }
        key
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
    /// Global cap on idle exclusive connections across all origins/contexts (default `256`).
    pub max_total_idle: usize,
    /// Global cap on tracked multiplexed H2/H3 connections across all origins/contexts (default `256`).
    pub max_total_mux: usize,
    /// Maximum number of RFC 8336 / RFC 9412 coalesced origins retained per multiplexed connection (default `64`).
    pub max_coalesced_origins_per_conn: usize,
    /// Global cap on total coalesced origin mappings across all multiplexed connections (default `1024`).
    pub max_total_coalesced_origins: usize,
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
        Self {
            max_idle_per_origin: 8,
            max_active_per_origin: 32,
            max_total_idle: 256,
            max_total_mux: 256,
            max_coalesced_origins_per_conn: 64,
            max_total_coalesced_origins: 1024,
            idle_timeout_secs: 90,
            reuse_order: ReuseOrder::Lifo,
        }
    }
    crate::const_setters! {
        /// Sets the maximum idle connections retained per origin.
        with_max_idle_per_origin(max: usize) => max_idle_per_origin = max,
        /// Sets the maximum concurrent active (leased) connections per origin.
        with_max_active_per_origin(max: usize) => max_active_per_origin = max,
        /// Sets the global cap on idle exclusive connections across all origins.
        with_max_total_idle(max: usize) => max_total_idle = max,
        /// Sets the global cap on tracked multiplexed H2/H3 connections across all origins.
        with_max_total_mux(max: usize) => max_total_mux = max,
        /// Sets the maximum number of coalesced origins retained per multiplexed connection.
        with_max_coalesced_origins_per_conn(max: usize) => max_coalesced_origins_per_conn = max,
        /// Sets the global cap on total coalesced origin mappings across all multiplexed connections.
        with_max_total_coalesced_origins(max: usize) => max_total_coalesced_origins = max,
        /// Sets the idle connection TTL in monotonic seconds.
        with_idle_timeout_secs(secs: u64) => idle_timeout_secs = secs,
        /// Sets the idle reuse order ([`ReuseOrder::Lifo`] or [`ReuseOrder::Fifo`]).
        with_reuse_order(order: ReuseOrder) => reuse_order = order,
    }
}

/// Outcome of [`ConnectionPool::begin_dial`] for in-flight dial coalescing / deduplication.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DialOutcome {
    /// No dial was in flight for this key; caller owns the active dial and MUST eventually call
    /// [`ConnectionPool::finish_dial`] or [`ConnectionPool::cancel_dial`].
    StartDial,
    /// Another dial is already in flight for this key; caller should coalesce onto it rather than
    /// opening a duplicate transport connection.
    JoinInFlight {
        /// Total number of coalesced waiters currently queued behind the active dial.
        waiters: usize,
    },
}

/// Outcome of [`ConnectionPool::finish_dial`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DialFinishOutcome<T> {
    /// Handle of the newly registered multiplexed connection.
    pub id: MuxConnId,
    /// Number of coalesced waiters that were waiting on this dial and can now acquire streams.
    pub waiters_notified: usize,
    /// If the global `max_total_mux` cap was reached, the oldest idle multiplexed connection
    /// evicted in O(1) to make room, returned for clean closure.
    pub evicted_idle: Option<T>,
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

const IDLE_NONE: u32 = u32::MAX;

#[derive(Debug)]
struct IdleNode<T> {
    conn: T,
    idle_since: u64,
    bucket_slot: u32,
    b_prev: u32,
    b_next: u32,
    g_prev: u32,
    g_next: u32,
}

#[derive(Clone, Copy, Debug)]
struct MuxHeapEntry {
    id: MuxConnId,
    unavailable: bool,
    active_streams: usize,
}

impl MuxHeapEntry {
    #[inline(always)]
    const fn key(self) -> (bool, usize, u64) {
        (self.unavailable, self.active_streams, self.id.0)
    }
}

#[derive(Debug, Default)]
struct OriginSet {
    index: KeyValTable<u32>,
    items: Vec<OriginKey>,
}

impl OriginSet {
    #[inline(always)]
    const fn new() -> Self {
        Self { index: KeyValTable::new(), items: Vec::new() }
    }
    #[inline(always)]
    fn len(&self) -> usize {
        self.items.len()
    }
    #[inline]
    fn contains_ref(&self, origin: OriginKeyRef<'_>) -> bool {
        if self.items.is_empty() {
            return false;
        }
        let h = hash_origin_ref(origin, self.index.seed());
        let items = &self.items;
        self.index.find_by(h, |&slot| items[slot as usize].as_ref_key() == origin).is_some()
    }
    #[inline]
    fn insert(&mut self, origin: OriginKey) -> bool {
        let oref = origin.as_ref_key();
        let h = hash_origin_ref(oref, self.index.ensure_seed());
        let items = &self.items;
        let (bucket, existed) = self.index.probe_or_grow_fill(h, u32::MAX, |&slot| items[slot as usize].as_ref_key() == oref);
        if existed {
            return false;
        }
        let idx = self.items.len() as u32;
        self.items.push(origin);
        (self.index.keys[bucket], self.index.vals[bucket], self.index.len) = (h, idx, self.index.len + 1);
        true
    }
}

#[derive(Debug)]
struct MuxEntry<T> {
    key: PoolKey,
    bucket_slot: u32,
    bucket_heap_pos: usize,
    conn: T,
    active_streams: usize,
    max_streams: usize,
    state: MuxConnState,
    idle_since: u64,
    idle_link: IntrusiveLink<u64>,
    in_idle_list: bool,
    origin_set_initialized: bool,
    coalesced_origins: OriginSet,
}

impl<T> MuxEntry<T> {
    /// Returns `true` if this multiplexed connection is authoritative for `origin` per RFC 8336 §2.3-2.4.
    ///
    /// Before any `ORIGIN` frame is received (`origin_set_initialized == false`), the connection is
    /// authoritative for its own origin plus any explicitly registered coalesced origins.
    /// Once an `ORIGIN` frame has been received (`origin_set_initialized == true`), the connection
    /// is ONLY authoritative for origins explicitly present in `coalesced_origins` (even an empty
    /// `ORIGIN` frame suppresses the connection's own default origin).
    #[inline]
    fn is_authoritative_for(&self, origin: &OriginKey) -> bool {
        let oref = origin.as_ref_key();
        if self.origin_set_initialized {
            self.coalesced_origins.contains_ref(oref)
        } else {
            self.key.origin() == origin || self.coalesced_origins.contains_ref(oref)
        }
    }
    #[inline(always)]
    fn heap_entry(&self, id: MuxConnId, bucket_origin: &OriginKey) -> MuxHeapEntry {
        let unavailable = self.state != MuxConnState::Active || self.active_streams >= self.max_streams || !self.is_authoritative_for(bucket_origin);
        MuxHeapEntry { id, unavailable, active_streams: self.active_streams }
    }
}

#[inline(always)]
fn mux_idle_link<T>(mux_conns: &mut IntMap<MuxEntry<T>>, id: u64) -> Option<&mut IntrusiveLink<u64>> {
    mux_conns.get_mut(id).map(|e| &mut e.idle_link)
}

#[derive(Debug)]
struct CoalesceBucket {
    origin: OriginKey,
    ids: Vec<MuxConnId>,
    pos: IntMap<u32>,
}

#[derive(Debug)]
struct OriginBucket<T> {
    key: PoolKey,
    idle_head: u32,
    idle_tail: u32,
    idle_len: usize,
    active: usize,
    pending_mux_dials: usize,
    dial_in_flight: bool,
    in_flight_dial_waiters: usize,
    dial_wakers: Vec<Waker>,
    mux_heap: Vec<MuxHeapEntry>,
    _marker: core::marker::PhantomData<T>,
}

impl<T> OriginBucket<T> {
    #[inline]
    fn new(key: PoolKey) -> Self {
        Self {
            key,
            idle_head: IDLE_NONE,
            idle_tail: IDLE_NONE,
            idle_len: 0,
            active: 0,
            pending_mux_dials: 0,
            dial_in_flight: false,
            in_flight_dial_waiters: 0,
            dial_wakers: Vec::new(),
            mux_heap: Vec::new(),
            _marker: core::marker::PhantomData,
        }
    }
    #[inline]
    fn push_dial_waker(&mut self, waker: &Waker) {
        if !self.dial_wakers.iter().any(|w| w.will_wake(waker)) {
            self.dial_wakers.push(waker.clone());
        }
    }
    #[inline]
    fn is_empty(&self) -> bool {
        self.active == 0 && self.pending_mux_dials == 0 && !self.dial_in_flight && self.in_flight_dial_waiters == 0 && self.dial_wakers.is_empty() && self.idle_len == 0 && self.mux_heap.is_empty()
    }
    #[inline]
    fn total_active_slots(&self) -> usize {
        self.active.saturating_add(self.pending_mux_dials).saturating_add(self.mux_heap.len())
    }
}

#[inline]
fn proto_preference_rank(preferred: &[&[u8]], alpn: Option<&[u8]>) -> Option<usize> {
    let proto = alpn?;
    preferred.iter().position(|&p| p == proto)
}

/// Parses an RFC 8336 / RFC 9412 ASCII `https` origin serialization (`https://host[:port]`) into a borrowed [`OriginKeyRef`].
///
/// Non-`https` schemes are rejected per RFC 8336 §2.1 without allocating.
#[inline]
fn parse_ascii_origin_ref(raw: &[u8]) -> Option<OriginKeyRef<'_>> {
    let (scheme, auth, rest) = parse_origin_tuple(raw)?;
    if !scheme.eq_ignore_ascii_case(b"https") {
        return None;
    }
    let host = auth.host_slice(rest);
    Some(OriginKeyRef::new(scheme, host, auth.port().unwrap_or(443)))
}

/// Protocol-agnostic, sans-IO connection pool and lease manager supporting both exclusive HTTP/1.1
/// and multiplexed HTTP/2 / HTTP/3 connections, zero-allocation hot-path lookups, in-flight dial
/// coalescing, full security/proxy context isolation, O(1) idle multiplexed eviction, and
/// [`AltSvcCache`] + RFC 8336 `ORIGIN` coalescing/suppression integration.
#[derive(Debug)]
pub struct ConnectionPool<T> {
    config: PoolConfig,
    bucket_index: KeyValTable<u32>,
    buckets: Vec<Option<OriginBucket<T>>>,
    free_buckets: Vec<u32>,
    idle_nodes: Vec<Option<IdleNode<T>>>,
    free_idle: Vec<u32>,
    global_idle_head: u32,
    global_idle_tail: u32,
    mux_conns: IntMap<MuxEntry<T>>,
    mux_idle: IntrusiveList<u64>,
    coalesce_index: KeyValTable<u32>,
    coalesce_buckets: Vec<Option<CoalesceBucket>>,
    free_coalesce: Vec<u32>,
    total_coalesced_entries: usize,
    total_idle: usize,
    total_active: usize,
    total_active_streams: usize,
    total_pending_mux_dials: usize,
    total_dial_waiters: usize,
    draining_mux_count: usize,
    draining: bool,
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
            bucket_index: KeyValTable::new(),
            buckets: Vec::new(),
            free_buckets: Vec::new(),
            idle_nodes: Vec::new(),
            free_idle: Vec::new(),
            global_idle_head: IDLE_NONE,
            global_idle_tail: IDLE_NONE,
            mux_conns: IntMap::new(),
            mux_idle: IntrusiveList::EMPTY,
            coalesce_index: KeyValTable::new(),
            coalesce_buckets: Vec::new(),
            free_coalesce: Vec::new(),
            total_coalesced_entries: 0,
            total_idle: 0,
            total_active: 0,
            total_active_streams: 0,
            total_pending_mux_dials: 0,
            total_dial_waiters: 0,
            draining_mux_count: 0,
            draining: false,
            next_mux_id: 1,
        }
    }

    #[inline]
    fn find_bucket_slot(&self, key: PoolKeyRef<'_>) -> Option<(usize, u32)> {
        if self.bucket_index.len() == 0 {
            return None;
        }
        let h = hash_pool_key_ref(key, self.bucket_index.seed());
        let buckets = &self.buckets;
        let idx = self.bucket_index.find_by(h, |&slot| buckets.get(slot as usize).and_then(Option::as_ref).is_some_and(|b| pool_key_ref_eq(b.key.as_ref_key(), key)))?;
        Some((idx, self.bucket_index.vals[idx]))
    }

    #[inline]
    fn get_bucket(&self, key: PoolKeyRef<'_>) -> Option<&OriginBucket<T>> {
        let (_, slot) = self.find_bucket_slot(key)?;
        self.buckets.get(slot as usize)?.as_ref()
    }

    #[inline]
    fn remove_bucket_slot(&mut self, slot: u32) {
        let Some(bucket) = self.buckets.get_mut(slot as usize).and_then(Option::take) else {
            return;
        };
        let h = hash_pool_key_ref(bucket.key.as_ref_key(), self.bucket_index.seed());
        if let Some(idx) = self.bucket_index.find_by(h, |&s| s == slot) {
            self.bucket_index.delete_at_copy(idx);
        }
        self.free_buckets.push(slot);
    }

    #[inline]
    fn prune_slot_if_empty(&mut self, slot: u32) {
        if self.buckets.get(slot as usize).and_then(Option::as_ref).is_some_and(OriginBucket::is_empty) {
            self.remove_bucket_slot(slot);
        }
    }

    #[inline]
    fn insert_new_bucket(&mut self, owned: PoolKey) -> u32 {
        let seed = self.bucket_index.ensure_seed();
        let h = hash_pool_key_ref(owned.as_ref_key(), seed);
        let bucket = OriginBucket::new(owned);
        let slot = if let Some(free) = self.free_buckets.pop() {
            if let Some(cell) = self.buckets.get_mut(free as usize) {
                *cell = Some(bucket);
            }
            free
        } else {
            let idx = self.buckets.len() as u32;
            self.buckets.push(Some(bucket));
            idx
        };
        let _ = self.bucket_index.insert_new_fill(h, slot, u32::MAX);
        slot
    }

    /// Returns the pool's active [`PoolConfig`].
    #[inline(always)]
    pub const fn config(&self) -> PoolConfig {
        self.config
    }

    /// Returns current exclusive [`PoolStats`] across all context buckets.
    #[inline]
    pub fn stats(&self) -> PoolStats {
        PoolStats { origins: self.bucket_index.len(), total_idle: self.total_idle, total_active: self.total_active, draining: self.draining }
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

    /// Returns `(idle_count, active_count)` for `origin` using the default context with zero heap allocations.
    #[inline]
    pub fn origin_counts(&self, origin: &OriginKey) -> (usize, usize) {
        self.key_counts_ref(PoolKeyRef::from_origin(origin))
    }

    /// Returns `(idle_count, active_count)` for the full security/proxy context `key`.
    #[inline]
    pub fn key_counts(&self, key: &PoolKey) -> (usize, usize) {
        self.key_counts_ref(key.as_ref_key())
    }

    /// Zero-allocation variant of [`Self::key_counts`] accepting a borrowed [`PoolKeyRef`].
    #[inline]
    pub fn key_counts_ref(&self, key: PoolKeyRef<'_>) -> (usize, usize) {
        self.get_bucket(key).map_or((0, 0), |b| (b.idle_len, b.active))
    }

    /// Returns `true` once [`Self::start_drain`] has been called and all exclusive and multiplexed
    /// connections have completed.
    #[inline(always)]
    pub fn is_drained(&self) -> bool {
        self.draining && self.total_active == 0 && self.total_idle == 0 && self.mux_conns.is_empty() && self.total_pending_mux_dials == 0
    }

    #[inline]
    fn unlink_and_take_idle(&mut self, idx: u32) -> Option<(T, u32)> {
        let node = self.idle_nodes.get_mut(idx as usize)?.take()?;
        let (b_prev, b_next, g_prev, g_next, bucket_slot) = (node.b_prev, node.b_next, node.g_prev, node.g_next, node.bucket_slot);
        if g_prev != IDLE_NONE {
            if let Some(prev) = self.idle_nodes.get_mut(g_prev as usize).and_then(Option::as_mut) {
                prev.g_next = g_next;
            }
        } else {
            self.global_idle_head = g_next;
        }
        if g_next != IDLE_NONE {
            if let Some(next) = self.idle_nodes.get_mut(g_next as usize).and_then(Option::as_mut) {
                next.g_prev = g_prev;
            }
        } else {
            self.global_idle_tail = g_prev;
        }
        if b_prev != IDLE_NONE {
            if let Some(prev) = self.idle_nodes.get_mut(b_prev as usize).and_then(Option::as_mut) {
                prev.b_next = b_next;
            }
        } else if let Some(bucket) = self.buckets.get_mut(bucket_slot as usize).and_then(Option::as_mut) {
            bucket.idle_head = b_next;
        }
        if b_next != IDLE_NONE {
            if let Some(next) = self.idle_nodes.get_mut(b_next as usize).and_then(Option::as_mut) {
                next.b_prev = b_prev;
            }
        } else if let Some(bucket) = self.buckets.get_mut(bucket_slot as usize).and_then(Option::as_mut) {
            bucket.idle_tail = b_prev;
        }
        if let Some(bucket) = self.buckets.get_mut(bucket_slot as usize).and_then(Option::as_mut) {
            bucket.idle_len = bucket.idle_len.saturating_sub(1);
        }
        self.total_idle = self.total_idle.saturating_sub(1);
        self.free_idle.push(idx);
        Some((node.conn, bucket_slot))
    }

    #[inline]
    fn push_idle_node(&mut self, slot: u32, conn: T, idle_since: u64) {
        let idx = if let Some(free) = self.free_idle.pop() {
            free
        } else {
            let i = self.idle_nodes.len() as u32;
            self.idle_nodes.push(None);
            i
        };
        // Fast path: monotonic timestamp appends in O(1) to bucket tail and global tail.
        let b_tail = self.buckets.get(slot as usize).and_then(Option::as_ref).map_or(IDLE_NONE, |b| b.idle_tail);
        let b_prev = if b_tail == IDLE_NONE || self.idle_nodes.get(b_tail as usize).and_then(Option::as_ref).is_some_and(|n| n.idle_since <= idle_since) {
            b_tail
        } else {
            let mut cur = b_tail;
            while cur != IDLE_NONE && self.idle_nodes.get(cur as usize).and_then(Option::as_ref).is_some_and(|n| n.idle_since > idle_since) {
                cur = self.idle_nodes[cur as usize].as_ref().map_or(IDLE_NONE, |n| n.b_prev);
            }
            cur
        };
        let b_next = if b_prev != IDLE_NONE {
            self.idle_nodes.get(b_prev as usize).and_then(Option::as_ref).map_or(IDLE_NONE, |n| n.b_next)
        } else {
            self.buckets.get(slot as usize).and_then(Option::as_ref).map_or(IDLE_NONE, |b| b.idle_head)
        };
        let g_tail = self.global_idle_tail;
        let g_prev = if g_tail == IDLE_NONE || self.idle_nodes.get(g_tail as usize).and_then(Option::as_ref).is_some_and(|n| n.idle_since <= idle_since) {
            g_tail
        } else {
            let mut cur = g_tail;
            while cur != IDLE_NONE && self.idle_nodes.get(cur as usize).and_then(Option::as_ref).is_some_and(|n| n.idle_since > idle_since) {
                cur = self.idle_nodes[cur as usize].as_ref().map_or(IDLE_NONE, |n| n.g_prev);
            }
            cur
        };
        let g_next = if g_prev != IDLE_NONE { self.idle_nodes.get(g_prev as usize).and_then(Option::as_ref).map_or(IDLE_NONE, |n| n.g_next) } else { self.global_idle_head };
        if let Some(cell) = self.idle_nodes.get_mut(idx as usize) {
            *cell = Some(IdleNode { conn, idle_since, bucket_slot: slot, b_prev, b_next, g_prev, g_next });
        }
        if b_prev != IDLE_NONE {
            if let Some(prev) = self.idle_nodes.get_mut(b_prev as usize).and_then(Option::as_mut) {
                prev.b_next = idx;
            }
        } else if let Some(bucket) = self.buckets.get_mut(slot as usize).and_then(Option::as_mut) {
            bucket.idle_head = idx;
        }
        if b_next != IDLE_NONE {
            if let Some(next) = self.idle_nodes.get_mut(b_next as usize).and_then(Option::as_mut) {
                next.b_prev = idx;
            }
        } else if let Some(bucket) = self.buckets.get_mut(slot as usize).and_then(Option::as_mut) {
            bucket.idle_tail = idx;
        }
        if let Some(bucket) = self.buckets.get_mut(slot as usize).and_then(Option::as_mut) {
            bucket.idle_len += 1;
        }
        if g_prev != IDLE_NONE {
            if let Some(prev) = self.idle_nodes.get_mut(g_prev as usize).and_then(Option::as_mut) {
                prev.g_next = idx;
            }
        } else {
            self.global_idle_head = idx;
        }
        if g_next != IDLE_NONE {
            if let Some(next) = self.idle_nodes.get_mut(g_next as usize).and_then(Option::as_mut) {
                next.g_prev = idx;
            }
        } else {
            self.global_idle_tail = idx;
        }
        self.total_idle += 1;
    }

    #[inline]
    fn evict_expired_in_slot(&mut self, slot: u32, now_secs: u64) {
        let timeout = self.config.idle_timeout_secs;
        loop {
            let head = self.buckets.get(slot as usize).and_then(Option::as_ref).map_or(IDLE_NONE, |b| b.idle_head);
            if head == IDLE_NONE {
                break;
            }
            let expired = self.idle_nodes.get(head as usize).and_then(Option::as_ref).is_some_and(|n| timeout == 0 || now_secs.saturating_sub(n.idle_since) >= timeout);
            if !expired {
                break;
            }
            let _ = self.unlink_and_take_idle(head);
        }
    }

    /// Evicts the globally oldest idle exclusive connection in O(1) time via the intrusive idle list.
    fn evict_globally_oldest_idle(&mut self) -> Option<T> {
        let head = self.global_idle_head;
        if head == IDLE_NONE {
            return None;
        }
        let (conn, victim_slot) = self.unlink_and_take_idle(head)?;
        self.prune_slot_if_empty(victim_slot);
        Some(conn)
    }

    /// Acquires an exclusive connection lease for `origin` (default context) at `now_secs`
    /// with zero heap allocations on existing buckets.
    ///
    /// Evicts any expired idle connections for `origin` first. On `Ok(AcquireOutcome::Reused(conn))`
    /// or `Ok(AcquireOutcome::NeedNew)`, an active lease slot has been reserved and the caller MUST
    /// eventually call [`Self::release`] or [`Self::discard`].
    #[inline]
    pub fn acquire(&mut self, origin: &OriginKey, now_secs: u64) -> Result<AcquireOutcome<T>, PoolError> {
        self.acquire_key_ref(PoolKeyRef::from_origin(origin), now_secs)
    }

    /// Acquires an exclusive connection lease isolated by the full security/proxy context `key` at `now_secs`.
    #[inline]
    pub fn acquire_key(&mut self, key: &PoolKey, now_secs: u64) -> Result<AcquireOutcome<T>, PoolError> {
        self.acquire_key_ref(key.as_ref_key(), now_secs)
    }

    /// Zero-allocation-lookup variant of [`Self::acquire_key`] accepting a borrowed [`PoolKeyRef`].
    #[inline]
    pub fn acquire_key_ref(&mut self, key: PoolKeyRef<'_>, now_secs: u64) -> Result<AcquireOutcome<T>, PoolError> {
        self.acquire_key_ref_if(key, now_secs, |_| true)
    }

    /// Acquires an exclusive connection lease for `origin` at `now_secs`, testing candidate idle
    /// connections with `is_alive` before reuse and discarding any stale/closed sockets.
    #[inline]
    pub fn acquire_if(&mut self, origin: &OriginKey, now_secs: u64, is_alive: impl FnMut(&mut T) -> bool) -> Result<AcquireOutcome<T>, PoolError> {
        self.acquire_key_ref_if(PoolKeyRef::from_origin(origin), now_secs, is_alive)
    }

    /// Acquires an exclusive connection lease for `key` at `now_secs`, testing candidate idle
    /// connections with `is_alive` before reuse and discarding any stale/closed sockets.
    #[inline]
    pub fn acquire_key_if(&mut self, key: &PoolKey, now_secs: u64, is_alive: impl FnMut(&mut T) -> bool) -> Result<AcquireOutcome<T>, PoolError> {
        self.acquire_key_ref_if(key.as_ref_key(), now_secs, is_alive)
    }

    /// Zero-allocation-lookup variant of [`Self::acquire_key_if`] accepting a borrowed [`PoolKeyRef`].
    ///
    /// Pops idle connections in [`PoolConfig::reuse_order`] (LIFO/FIFO) and invokes `is_alive(&mut conn)`
    /// on each candidate; unhealthy connections are dropped immediately until a healthy idle connection
    /// is found or no idle connections remain (in which case an active slot is reserved and
    /// [`AcquireOutcome::NeedNew`] is returned).
    pub fn acquire_key_ref_if(&mut self, key: PoolKeyRef<'_>, now_secs: u64, mut is_alive: impl FnMut(&mut T) -> bool) -> Result<AcquireOutcome<T>, PoolError> {
        if self.draining {
            return Err(PoolError::Draining);
        }
        if let Some((_, slot)) = self.find_bucket_slot(key) {
            self.evict_expired_in_slot(slot, now_secs);
            let Some(bucket) = self.buckets.get(slot as usize).and_then(Option::as_ref) else {
                return Err(PoolError::OriginLimitReached);
            };
            if bucket.total_active_slots() >= self.config.max_active_per_origin {
                return Err(PoolError::OriginLimitReached);
            }
            loop {
                let pop_idx = self.buckets.get(slot as usize).and_then(Option::as_ref).map_or(IDLE_NONE, |b| match self.config.reuse_order {
                    ReuseOrder::Lifo => b.idle_tail,
                    ReuseOrder::Fifo => b.idle_head,
                });
                if pop_idx == IDLE_NONE {
                    break;
                }
                let Some((mut conn, _)) = self.unlink_and_take_idle(pop_idx) else {
                    break;
                };
                if is_alive(&mut conn) {
                    if let Some(bucket) = self.buckets.get_mut(slot as usize).and_then(Option::as_mut) {
                        bucket.active += 1;
                    }
                    self.total_active += 1;
                    return Ok(AcquireOutcome::Reused(conn));
                }
            }
            if let Some(bucket) = self.buckets.get_mut(slot as usize).and_then(Option::as_mut) {
                bucket.active += 1;
            }
            self.total_active += 1;
            return Ok(AcquireOutcome::NeedNew);
        }
        if self.config.max_active_per_origin == 0 {
            return Err(PoolError::OriginLimitReached);
        }
        let slot = self.insert_new_bucket(key.to_owned_key());
        if let Some(bucket) = self.buckets.get_mut(slot as usize).and_then(Option::as_mut) {
            bucket.active = 1;
        }
        self.total_active += 1;
        Ok(AcquireOutcome::NeedNew)
    }

    /// Releases a previously leased healthy exclusive connection back into the pool for `origin` at `now_secs`
    /// with zero key heap allocations on existing buckets.
    #[inline]
    pub fn release(&mut self, origin: &OriginKey, conn: T, now_secs: u64) -> Option<T> {
        self.release_key_ref(PoolKeyRef::from_origin(origin), conn, now_secs)
    }

    /// Releases a previously leased healthy exclusive connection back into the pool for `key` at `now_secs`.
    ///
    /// Returns `None` if `conn` was retained without evicting another connection, or `Some(rejected_or_evicted)`
    /// containing a connection the caller should close.
    #[inline]
    pub fn release_key(&mut self, key: &PoolKey, conn: T, now_secs: u64) -> Option<T> {
        self.release_key_ref(key.as_ref_key(), conn, now_secs)
    }

    /// Zero-allocation-lookup variant of [`Self::release_key`] accepting a borrowed [`PoolKeyRef`].
    pub fn release_key_ref(&mut self, key: PoolKeyRef<'_>, conn: T, now_secs: u64) -> Option<T> {
        let can_pool = !(self.draining || self.config.max_idle_per_origin == 0 || self.config.max_total_idle == 0 || self.config.idle_timeout_secs == 0);
        let mut evicted = None;
        let mut found_slot = self.find_bucket_slot(key).map(|(_, s)| s);
        if let Some(slot) = found_slot {
            if let Some(bucket) = self.buckets.get_mut(slot as usize).and_then(Option::as_mut)
                && bucket.active > 0
            {
                bucket.active -= 1;
                self.total_active = self.total_active.saturating_sub(1);
            }
            if !can_pool {
                self.prune_slot_if_empty(slot);
                return Some(conn);
            }
            self.evict_expired_in_slot(slot, now_secs);
            let per_origin_victim = self.buckets.get(slot as usize).and_then(Option::as_ref).filter(|b| b.idle_len >= self.config.max_idle_per_origin).map_or(IDLE_NONE, |b| b.idle_head);
            if per_origin_victim != IDLE_NONE
                && let Some((old_conn, _)) = self.unlink_and_take_idle(per_origin_victim)
            {
                evicted = Some(old_conn);
            }
        } else if !can_pool {
            return Some(conn);
        }
        if self.total_idle >= self.config.max_total_idle {
            if let Some(global_old) = self.evict_globally_oldest_idle()
                && evicted.is_none()
            {
                evicted = Some(global_old);
            }
            if let Some(s) = found_slot
                && !self.buckets.get(s as usize).and_then(Option::as_ref).is_some_and(|b| pool_key_ref_eq(b.key.as_ref_key(), key))
            {
                found_slot = None;
            }
        }
        let slot = match found_slot {
            Some(s) => s,
            None => self.insert_new_bucket(key.to_owned_key()),
        };
        self.push_idle_node(slot, conn, now_secs);
        evicted
    }

    /// Discards an active exclusive lease for `origin` without returning a connection to the idle pool
    /// (zero heap allocations).
    #[inline]
    pub fn discard(&mut self, origin: &OriginKey) {
        self.discard_key_ref(PoolKeyRef::from_origin(origin));
    }

    /// Discards an active exclusive lease for `key` without returning a connection to the idle pool.
    #[inline]
    pub fn discard_key(&mut self, key: &PoolKey) {
        self.discard_key_ref(key.as_ref_key());
    }

    /// Zero-allocation variant of [`Self::discard_key`] accepting a borrowed [`PoolKeyRef`].
    pub fn discard_key_ref(&mut self, key: PoolKeyRef<'_>) {
        let Some((_, slot)) = self.find_bucket_slot(key) else {
            return;
        };
        if let Some(bucket) = self.buckets.get_mut(slot as usize).and_then(Option::as_mut)
            && bucket.active > 0
        {
            bucket.active -= 1;
            self.total_active = self.total_active.saturating_sub(1);
        }
        self.prune_slot_if_empty(slot);
    }

    /// Evicts up to `max_evictions` expired idle exclusive connections at `now_secs` in O(k) time,
    /// without scanning non-expired buckets.
    pub fn evict_expired_bounded(&mut self, now_secs: u64, max_evictions: usize) -> Vec<T> {
        let mut out = Vec::new();
        let timeout = self.config.idle_timeout_secs;
        while out.len() < max_evictions {
            let head = self.global_idle_head;
            if head == IDLE_NONE {
                break;
            }
            let Some(idle_since) = self.idle_nodes.get(head as usize).and_then(Option::as_ref).map(|n| n.idle_since) else {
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

    /// Evicts up to `max_evictions` expired idle multiplexed connections at `now_secs` in O(k) list
    /// steps by walking the intrusive idle-mux list from oldest to newest.
    pub fn evict_expired_mux_bounded(&mut self, now_secs: u64, max_evictions: usize) -> Vec<T> {
        let mut out = Vec::new();
        let timeout = self.config.idle_timeout_secs;
        while out.len() < max_evictions {
            let Some(head_raw) = self.mux_idle.head() else {
                break;
            };
            let expired = self.mux_conns.get(head_raw).is_some_and(|e| e.active_streams == 0 && (timeout == 0 || now_secs.saturating_sub(e.idle_since) >= timeout));
            if !expired {
                break;
            }
            if let Some(conn) = self.remove_mux_conn(MuxConnId(head_raw)) {
                out.push(conn);
            } else {
                break;
            }
        }
        out
    }

    /// Evicts all expired idle exclusive and idle multiplexed connections across all buckets at `now_secs`,
    /// returning them for shutdown.
    pub fn evict_expired(&mut self, now_secs: u64) -> Vec<T> {
        let mut out = self.evict_expired_bounded(now_secs, usize::MAX);
        out.extend(self.evict_expired_mux_bounded(now_secs, usize::MAX));
        out
    }

    /// Removes and returns all idle exclusive connections for `origin` (leaving active leases intact)
    /// with zero key heap allocations.
    #[inline]
    pub fn clear_origin(&mut self, origin: &OriginKey) -> Vec<T> {
        self.clear_key_ref(PoolKeyRef::from_origin(origin))
    }

    /// Removes and returns all idle exclusive connections for `key` (leaving active leases intact).
    #[inline]
    pub fn clear_key(&mut self, key: &PoolKey) -> Vec<T> {
        self.clear_key_ref(key.as_ref_key())
    }

    /// Zero-allocation-lookup variant of [`Self::clear_key`] accepting a borrowed [`PoolKeyRef`].
    pub fn clear_key_ref(&mut self, key: PoolKeyRef<'_>) -> Vec<T> {
        let mut out = Vec::new();
        let Some((_, slot)) = self.find_bucket_slot(key) else {
            return out;
        };
        loop {
            let head = self.buckets.get(slot as usize).and_then(Option::as_ref).map_or(IDLE_NONE, |b| b.idle_head);
            if head == IDLE_NONE {
                break;
            }
            if let Some((conn, _)) = self.unlink_and_take_idle(head) {
                out.push(conn);
            } else {
                break;
            }
        }
        self.prune_slot_if_empty(slot);
        out
    }

    // ------------------------------------------------------------------------
    // Multiplexed HTTP/2 & HTTP/3 connection management & dial coalescing
    // ------------------------------------------------------------------------

    fn link_mux_idle_tail(&mut self, id: MuxConnId) {
        let Some(entry) = self.mux_conns.get_mut(id.0) else {
            return;
        };
        if entry.in_idle_list {
            return;
        }
        entry.in_idle_list = true;
        self.mux_idle.push_back(id.0, &mut self.mux_conns, mux_idle_link);
    }

    fn unlink_mux_idle(&mut self, id: MuxConnId) {
        let Some(entry) = self.mux_conns.get_mut(id.0) else {
            return;
        };
        if !entry.in_idle_list {
            return;
        }
        entry.in_idle_list = false;
        self.mux_idle.unlink(id.0, &mut self.mux_conns, mux_idle_link);
    }

    /// Evicts the globally oldest idle multiplexed connection in O(1) list time, returning it for closure.
    pub fn evict_oldest_idle_mux(&mut self) -> Option<T> {
        let victim_id = MuxConnId(self.mux_idle.head()?);
        self.remove_mux_conn(victim_id)
    }

    /// Begins an in-flight multiplexed dial for `key` with deduplication/coalescing.
    ///
    /// - If no dial is currently in flight for `key`, reserves a pending dial slot and returns
    ///   [`DialOutcome::StartDial`]; the caller MUST later call [`Self::finish_dial`] or [`Self::cancel_dial`].
    /// - If a dial is already in flight for `key`, increments the waiter count and returns
    ///   [`DialOutcome::JoinInFlight`] so the caller coalesces onto the in-flight handshake instead
    ///   of opening a duplicate connection.
    #[inline]
    pub fn begin_dial(&mut self, key: &PoolKey) -> Result<DialOutcome, PoolError> {
        self.begin_dial_ref(key.as_ref_key())
    }

    /// Zero-allocation-lookup variant of [`Self::begin_dial`] accepting a borrowed [`PoolKeyRef`].
    #[inline]
    pub fn begin_dial_ref(&mut self, key: PoolKeyRef<'_>) -> Result<DialOutcome, PoolError> {
        self.begin_dial_ref_inner(key, None)
    }

    /// Async singleflight variant of [`Self::begin_dial`] that registers `waker` when coalescing
    /// onto an already in-flight dial ([`DialOutcome::JoinInFlight`]).
    ///
    /// Registered wakers are deduplicated via [`Waker::will_wake`] and woken automatically when
    /// the owning dial completes via [`Self::finish_dial`] or fails via [`Self::cancel_dial`].
    #[inline]
    pub fn begin_dial_with_waker(&mut self, key: &PoolKey, waker: &Waker) -> Result<DialOutcome, PoolError> {
        self.begin_dial_ref_inner(key.as_ref_key(), Some(waker))
    }

    /// Zero-allocation-lookup variant of [`Self::begin_dial_with_waker`] accepting a borrowed [`PoolKeyRef`].
    #[inline]
    pub fn begin_dial_ref_with_waker(&mut self, key: PoolKeyRef<'_>, waker: &Waker) -> Result<DialOutcome, PoolError> {
        self.begin_dial_ref_inner(key, Some(waker))
    }

    /// Registers an additional async [`Waker`] to be notified when an in-flight dial for `key`
    /// finishes or is cancelled. Returns `true` if a dial is currently in flight, or `false` if not.
    #[inline]
    pub fn register_dial_waker(&mut self, key: &PoolKey, waker: &Waker) -> bool {
        self.register_dial_waker_ref(key.as_ref_key(), waker)
    }

    /// Zero-allocation-lookup variant of [`Self::register_dial_waker`] accepting a borrowed [`PoolKeyRef`].
    pub fn register_dial_waker_ref(&mut self, key: PoolKeyRef<'_>, waker: &Waker) -> bool {
        if let Some((_, slot)) = self.find_bucket_slot(key)
            && let Some(bucket) = self.buckets.get_mut(slot as usize).and_then(Option::as_mut)
            && bucket.dial_in_flight
        {
            bucket.push_dial_waker(waker);
            return true;
        }
        false
    }

    /// Returns the number of deduplicated async [`Waker`]s currently queued behind an in-flight dial for `key`.
    #[inline]
    pub fn dial_waker_count(&self, key: &PoolKey) -> usize {
        self.get_bucket(key.as_ref_key()).map_or(0, |b| b.dial_wakers.len())
    }

    fn begin_dial_ref_inner(&mut self, key: PoolKeyRef<'_>, waker: Option<&Waker>) -> Result<DialOutcome, PoolError> {
        if self.draining {
            return Err(PoolError::Draining);
        }
        if let Some((_, slot)) = self.find_bucket_slot(key)
            && let Some(bucket) = self.buckets.get_mut(slot as usize).and_then(Option::as_mut)
        {
            if bucket.dial_in_flight {
                bucket.in_flight_dial_waiters = bucket.in_flight_dial_waiters.saturating_add(1);
                self.total_dial_waiters = self.total_dial_waiters.saturating_add(1);
                if let Some(w) = waker {
                    bucket.push_dial_waker(w);
                }
                return Ok(DialOutcome::JoinInFlight { waiters: bucket.in_flight_dial_waiters });
            }
            if self.config.max_active_per_origin == 0 || self.config.max_total_mux == 0 || bucket.total_active_slots() >= self.config.max_active_per_origin {
                return Err(PoolError::OriginLimitReached);
            }
            bucket.dial_in_flight = true;
            bucket.pending_mux_dials += 1;
            self.total_pending_mux_dials += 1;
            return Ok(DialOutcome::StartDial);
        }
        if self.config.max_active_per_origin == 0 || self.config.max_total_mux == 0 {
            return Err(PoolError::OriginLimitReached);
        }
        let slot = self.insert_new_bucket(key.to_owned_key());
        if let Some(bucket) = self.buckets.get_mut(slot as usize).and_then(Option::as_mut) {
            bucket.dial_in_flight = true;
            bucket.pending_mux_dials = 1;
        }
        self.total_pending_mux_dials += 1;
        Ok(DialOutcome::StartDial)
    }

    /// Completes an in-flight dial started via [`Self::begin_dial`], registering `conn` as a tracked
    /// multiplexed connection, waking all registered singleflight [`Waker`]s, and returning the
    /// number of coalesced waiters plus any O(1)-evicted idle multiplexed connection when the global
    /// `max_total_mux` cap is reached.
    ///
    /// Returns `Err(conn)` if the pool is draining or at its global `max_total_mux` cap with no
    /// idle multiplexed connection available to evict.
    pub fn finish_dial(&mut self, key: &PoolKey, conn: T, max_streams: usize, initial_streams: usize, now_secs: u64) -> Result<DialFinishOutcome<T>, T> {
        let (waiters, wakers) = self.take_in_flight_dial_state(key);
        let res = match self.register_mux_conn_evicting(key, conn, max_streams, initial_streams, now_secs) {
            Ok((id, evicted_idle)) => Ok(DialFinishOutcome { id, waiters_notified: waiters, evicted_idle }),
            Err(conn) => Err(conn),
        };
        for w in wakers {
            w.wake();
        }
        res
    }

    /// Cancels an in-flight dial started via [`Self::begin_dial`] (e.g. on TCP/TLS/QUIC failure),
    /// releasing its pending dial slot, waking all registered singleflight [`Waker`]s, and returning
    /// the number of coalesced waiters to wake/fail.
    pub fn cancel_dial(&mut self, key: &PoolKey) -> usize {
        let (waiters, wakers) = self.take_in_flight_dial_state(key);
        self.discard_mux_dial(key);
        for w in wakers {
            w.wake();
        }
        waiters
    }

    /// Returns `true` if a deduplicated dial started by [`Self::begin_dial`] is currently in flight for `key`.
    #[inline]
    pub fn is_dial_in_flight(&self, key: &PoolKey) -> bool {
        self.get_bucket(key.as_ref_key()).is_some_and(|b| b.dial_in_flight)
    }

    /// Returns the number of coalesced waiters currently queued behind an in-flight dial for `key`.
    #[inline]
    pub fn dial_waiters(&self, key: &PoolKey) -> usize {
        self.get_bucket(key.as_ref_key()).map_or(0, |b| b.in_flight_dial_waiters)
    }

    fn take_in_flight_dial_state(&mut self, key: &PoolKey) -> (usize, Vec<Waker>) {
        if let Some((_, slot)) = self.find_bucket_slot(key.as_ref_key())
            && let Some(bucket) = self.buckets.get_mut(slot as usize).and_then(Option::as_mut)
        {
            bucket.dial_in_flight = false;
            let waiters = bucket.in_flight_dial_waiters;
            bucket.in_flight_dial_waiters = 0;
            let wakers = core::mem::take(&mut bucket.dial_wakers);
            self.total_dial_waiters = self.total_dial_waiters.saturating_sub(waiters);
            (waiters, wakers)
        } else {
            (0, Vec::new())
        }
    }

    #[inline]
    fn find_coalesce_slot(&self, origin: OriginKeyRef<'_>) -> Option<(usize, u32)> {
        if self.coalesce_index.len() == 0 {
            return None;
        }
        let h = hash_origin_ref(origin, self.coalesce_index.seed());
        let buckets = &self.coalesce_buckets;
        let bucket = self.coalesce_index.find_by(h, |&slot| buckets.get(slot as usize).and_then(Option::as_ref).is_some_and(|b| b.origin.as_ref_key() == origin))?;
        Some((bucket, self.coalesce_index.vals[bucket]))
    }

    fn insert_coalesce_id(&mut self, origin: OriginKey, id: MuxConnId) {
        if let Some((_, slot)) = self.find_coalesce_slot(origin.as_ref_key()) {
            if let Some(cb) = self.coalesce_buckets.get_mut(slot as usize).and_then(Option::as_mut)
                && !cb.pos.contains_key(id.0)
            {
                let idx = cb.ids.len() as u32;
                cb.ids.push(id);
                cb.pos.insert(id.0, idx);
            }
            return;
        }
        let oref = origin.as_ref_key();
        let seed = self.coalesce_index.ensure_seed();
        let h = hash_origin_ref(oref, seed);
        let mut pos = IntMap::with_seed(seed);
        pos.insert(id.0, 0);
        let cb = CoalesceBucket { origin, ids: alloc::vec![id], pos };
        let slot = if let Some(free) = self.free_coalesce.pop() {
            if let Some(cell) = self.coalesce_buckets.get_mut(free as usize) {
                *cell = Some(cb);
            }
            free
        } else {
            let idx = self.coalesce_buckets.len() as u32;
            self.coalesce_buckets.push(Some(cb));
            idx
        };
        let _ = self.coalesce_index.insert_new_fill(h, slot, u32::MAX);
    }

    fn remove_coalesce_id(&mut self, origin: &OriginKey, id: MuxConnId) {
        let Some((bucket_idx, slot)) = self.find_coalesce_slot(origin.as_ref_key()) else {
            return;
        };
        let mut empty = false;
        if let Some(cb) = self.coalesce_buckets.get_mut(slot as usize).and_then(Option::as_mut) {
            if let Some(pos) = cb.pos.remove(id.0) {
                let idx = pos as usize;
                if idx < cb.ids.len() {
                    cb.ids.swap_remove(idx);
                    if idx < cb.ids.len() {
                        cb.pos.insert(cb.ids[idx].0, pos);
                    }
                }
            }
            empty = cb.ids.is_empty();
        }
        if empty {
            self.coalesce_index.delete_at_copy(bucket_idx);
            if let Some(cell) = self.coalesce_buckets.get_mut(slot as usize) {
                *cell = None;
            }
            self.free_coalesce.push(slot);
        }
    }

    fn heap_sift_up(heap: &mut [MuxHeapEntry], mux_conns: &mut IntMap<MuxEntry<T>>, mut pos: usize) -> usize {
        let item = heap[pos];
        let item_key = item.key();
        let start = pos;
        while pos > 0 {
            let parent = (pos - 1) >> 1;
            let parent_entry = heap[parent];
            if item_key < parent_entry.key() {
                heap[pos] = parent_entry;
                if let Some(e) = mux_conns.get_mut(parent_entry.id.0) {
                    e.bucket_heap_pos = pos;
                }
                pos = parent;
            } else {
                break;
            }
        }
        if pos != start {
            heap[pos] = item;
            if let Some(e) = mux_conns.get_mut(item.id.0) {
                e.bucket_heap_pos = pos;
            }
        }
        pos
    }

    fn heap_sift_down(heap: &mut [MuxHeapEntry], mux_conns: &mut IntMap<MuxEntry<T>>, mut pos: usize) {
        let len = heap.len();
        let item = heap[pos];
        let item_key = item.key();
        let start = pos;
        loop {
            let left = (pos << 1) + 1;
            if left >= len {
                break;
            }
            let right = left + 1;
            let mut best = left;
            if right < len && heap[right].key() < heap[left].key() {
                best = right;
            }
            let best_entry = heap[best];
            if best_entry.key() < item_key {
                heap[pos] = best_entry;
                if let Some(e) = mux_conns.get_mut(best_entry.id.0) {
                    e.bucket_heap_pos = pos;
                }
                pos = best;
            } else {
                break;
            }
        }
        if pos != start {
            heap[pos] = item;
            if let Some(e) = mux_conns.get_mut(item.id.0) {
                e.bucket_heap_pos = pos;
            }
        }
    }

    #[inline]
    fn reheap_mux_at(&mut self, id: MuxConnId, bucket_slot: u32, pos: usize) {
        let Some(bucket) = self.buckets.get_mut(bucket_slot as usize).and_then(Option::as_mut) else {
            return;
        };
        if pos >= bucket.mux_heap.len() || bucket.mux_heap[pos].id != id {
            return;
        }
        let updated = self.mux_conns.get(id.0).map_or(MuxHeapEntry { id, unavailable: true, active_streams: usize::MAX }, |e| e.heap_entry(id, bucket.key.origin()));
        bucket.mux_heap[pos] = updated;
        if bucket.mux_heap.len() <= 1 {
            return;
        }
        let new_pos = Self::heap_sift_up(&mut bucket.mux_heap, &mut self.mux_conns, pos);
        Self::heap_sift_down(&mut bucket.mux_heap, &mut self.mux_conns, new_pos);
    }

    fn reheap_mux(&mut self, id: MuxConnId) {
        let Some((bucket_slot, pos)) = self.mux_conns.get(id.0).map(|e| (e.bucket_slot, e.bucket_heap_pos)) else {
            return;
        };
        self.reheap_mux_at(id, bucket_slot, pos);
    }

    fn pick_least_loaded_mux(&self, ids: &[MuxConnId], origin: &OriginKey, mut filter: impl FnMut(&MuxEntry<T>) -> bool) -> Option<MuxConnId> {
        let mut best: Option<(MuxConnId, usize)> = None;
        for &id in ids {
            if let Some(entry) = self.mux_conns.get(id.0)
                && entry.state == MuxConnState::Active
                && entry.active_streams < entry.max_streams
                && entry.is_authoritative_for(origin)
                && filter(entry)
                && best.is_none_or(|(bid, load)| entry.active_streams < load || (entry.active_streams == load && id.0 < bid.0))
            {
                best = Some((id, entry.active_streams));
            }
        }
        best.map(|(id, _)| id)
    }

    #[inline]
    fn select_mux_in_slot(&self, slot: u32, _origin: &OriginKey) -> Option<MuxConnId> {
        let bucket = self.buckets.get(slot as usize)?.as_ref()?;
        let top = *bucket.mux_heap.first()?;
        (!top.unavailable).then_some(top.id)
    }

    #[inline]
    fn select_mux_in_bucket(&self, key: &PoolKey) -> Option<MuxConnId> {
        let (_, slot) = self.find_bucket_slot(key.as_ref_key())?;
        self.select_mux_in_slot(slot, key.origin())
    }

    /// Finds an existing non-draining HTTPS multiplexed connection with available stream capacity that
    /// advertised `key.origin()` via RFC 8336 / RFC 9412 `ORIGIN`, strictly enforcing `https`-only
    /// same-scheme coalescing, matching `tls_context_id`, `proxy`, (when specified) `alpn`, and
    /// RFC 8336 origin-set authority.
    pub fn find_coalesced_mux(&self, key: &PoolKey) -> Option<MuxConnId> {
        if key.origin().scheme() != b"https" {
            return None;
        }
        let (_, slot) = self.find_coalesce_slot(key.origin().as_ref_key())?;
        let candidates = &self.coalesce_buckets.get(slot as usize)?.as_ref()?.ids;
        self.pick_least_loaded_mux(candidates, key.origin(), |entry| {
            entry.key.origin().scheme() == key.origin().scheme() && entry.key.tls_context_id == key.tls_context_id && entry.key.proxy == key.proxy && key.alpn().is_none_or(|req_alpn| entry.key.alpn() == Some(req_alpn))
        })
    }

    fn checkout_mux_stream_by_id(&mut self, id: MuxConnId, now_secs: u64) -> Option<(usize, usize)> {
        let (was_idle, active_streams, max_streams, bucket_slot, heap_pos) = {
            let entry = self.mux_conns.get_mut(id.0)?;
            if entry.state != MuxConnState::Active || entry.active_streams >= entry.max_streams {
                return None;
            }
            let idle = entry.in_idle_list;
            entry.active_streams += 1;
            entry.idle_since = now_secs;
            self.total_active_streams += 1;
            (idle, entry.active_streams, entry.max_streams, entry.bucket_slot, entry.bucket_heap_pos)
        };
        if was_idle {
            self.unlink_mux_idle(id);
        }
        self.reheap_mux_at(id, bucket_slot, heap_pos);
        Some((active_streams, max_streams))
    }

    fn reserve_mux_dial_slot(&mut self, key: &PoolKey, found_slot: Option<u32>) -> Result<(), PoolError> {
        if self.config.max_active_per_origin == 0 || self.config.max_total_mux == 0 {
            return Err(PoolError::OriginLimitReached);
        }
        if let Some(slot) = found_slot
            && let Some(bucket) = self.buckets.get_mut(slot as usize).and_then(Option::as_mut)
        {
            if bucket.total_active_slots() >= self.config.max_active_per_origin {
                return Err(PoolError::OriginLimitReached);
            }
            bucket.pending_mux_dials += 1;
        } else {
            let slot = self.insert_new_bucket(key.clone());
            if let Some(bucket) = self.buckets.get_mut(slot as usize).and_then(Option::as_mut) {
                bucket.pending_mux_dials = 1;
            }
        }
        self.total_pending_mux_dials += 1;
        Ok(())
    }

    fn reserve_mux_dial(&mut self, key: &PoolKey) -> Result<(), PoolError> {
        let slot = self.find_bucket_slot(key.as_ref_key()).map(|(_, s)| s);
        self.reserve_mux_dial_slot(key, slot)
    }

    /// Acquires a concurrent stream slot on an existing non-draining multiplexed connection for `key`,
    /// or reserves a pending dial slot ([`MuxAcquireOutcome::NeedNew`]) if no connection has free capacity.
    #[inline]
    pub fn acquire_mux_stream(&mut self, key: &PoolKey, now_secs: u64) -> Result<MuxAcquireOutcome, PoolError> {
        self.acquire_mux_stream_if(key, now_secs, |_| true)
    }

    /// Acquires a concurrent stream slot on an existing non-draining multiplexed connection for `key`,
    /// checking liveness via `is_alive(&mut conn)` before checkout and evicting any dead connection.
    pub fn acquire_mux_stream_if(&mut self, key: &PoolKey, now_secs: u64, mut is_alive: impl FnMut(&mut T) -> bool) -> Result<MuxAcquireOutcome, PoolError> {
        if self.draining {
            return Err(PoolError::Draining);
        }
        let mut slot = self.find_bucket_slot(key.as_ref_key()).map(|(_, s)| s);
        while let Some(s) = slot {
            let Some(id) = self.select_mux_in_slot(s, key.origin()) else {
                break;
            };
            let alive = self.mux_conns.get_mut(id.0).is_some_and(|e| is_alive(&mut e.conn));
            if !alive {
                let _ = self.remove_mux_conn(id);
                slot = self.find_bucket_slot(key.as_ref_key()).map(|(_, s)| s);
                continue;
            }
            if let Some((active_streams, max_streams)) = self.checkout_mux_stream_by_id(id, now_secs) {
                return Ok(MuxAcquireOutcome::Reused { id, active_streams, max_streams });
            }
            break;
        }
        self.reserve_mux_dial_slot(key, slot)?;
        Ok(MuxAcquireOutcome::NeedNew)
    }

    /// Registers a newly established multiplexed H2/H3 connection `conn` under `key` with negotiated
    /// `max_streams` and `initial_streams` in-flight streams (typically `1` after [`MuxAcquireOutcome::NeedNew`]).
    ///
    /// Automatically enforces [`PoolConfig::max_active_per_origin`] (when no prior pending dial slot
    /// was reserved) and [`PoolConfig::max_total_mux`] via O(1) idle multiplexed eviction, converting
    /// one pending dial slot for `key` if present. Returns `Err(conn)` if the pool is draining,
    /// `key` is at its per-origin active limit without a prior reservation, or the pool is at its
    /// global multiplexed capacity with no idle multiplexed connection to evict.
    #[inline]
    pub fn register_mux_conn(&mut self, key: &PoolKey, conn: T, max_streams: usize, initial_streams: usize, now_secs: u64) -> Result<MuxConnId, T> {
        self.register_mux_conn_evicting(key, conn, max_streams, initial_streams, now_secs).map(|(id, _)| id)
    }

    /// Registers a newly established multiplexed H2/H3 connection `conn` under `key`, returning both
    /// its [`MuxConnId`] and any oldest idle multiplexed connection evicted in O(1) to satisfy
    /// [`PoolConfig::max_total_mux`].
    ///
    /// Enforces [`PoolConfig::max_active_per_origin`] when no prior pending dial reservation exists
    /// for `key`, returning `Err(conn)` without evicting other origins' idle connections.
    pub fn register_mux_conn_evicting(&mut self, key: &PoolKey, conn: T, max_streams: usize, initial_streams: usize, now_secs: u64) -> Result<(MuxConnId, Option<T>), T> {
        if self.draining || self.config.max_total_mux == 0 {
            self.discard_mux_dial(key);
            return Err(conn);
        }
        let mut found_slot = self.find_bucket_slot(key.as_ref_key()).map(|(_, s)| s);
        let (has_pending_dial, at_origin_limit) = match found_slot.and_then(|s| self.buckets.get(s as usize)?.as_ref()) {
            Some(b) => (b.pending_mux_dials > 0, self.config.max_active_per_origin == 0 || b.total_active_slots() >= self.config.max_active_per_origin),
            None => (false, self.config.max_active_per_origin == 0),
        };
        if !has_pending_dial && at_origin_limit {
            return Err(conn);
        }
        let mut evicted_idle = None;
        if self.mux_conns.len() >= self.config.max_total_mux {
            evicted_idle = self.evict_oldest_idle_mux();
            if self.mux_conns.len() >= self.config.max_total_mux {
                self.discard_mux_dial(key);
                return Err(conn);
            }
            if let Some(s) = found_slot
                && !self.buckets.get(s as usize).and_then(Option::as_ref).is_some_and(|b| pool_key_ref_eq(b.key.as_ref_key(), key.as_ref_key()))
            {
                found_slot = None;
            }
        }
        let id = MuxConnId(self.next_mux_id);
        self.next_mux_id = self.next_mux_id.wrapping_add(1).max(1);
        let init_heap_entry = MuxHeapEntry { id, unavailable: initial_streams >= max_streams, active_streams: initial_streams };
        let (bucket_slot, heap_pos) = if let Some(slot) = found_slot {
            let mut pos = 0usize;
            if let Some(bucket) = self.buckets.get_mut(slot as usize).and_then(Option::as_mut) {
                if bucket.pending_mux_dials > 0 {
                    bucket.pending_mux_dials -= 1;
                    self.total_pending_mux_dials = self.total_pending_mux_dials.saturating_sub(1);
                }
                pos = bucket.mux_heap.len();
                bucket.mux_heap.push(init_heap_entry);
            }
            (slot, pos)
        } else {
            let slot = self.insert_new_bucket(key.clone());
            if let Some(bucket) = self.buckets.get_mut(slot as usize).and_then(Option::as_mut) {
                bucket.mux_heap.push(init_heap_entry);
            }
            (slot, 0)
        };
        let entry = MuxEntry {
            key: key.clone(),
            bucket_slot,
            bucket_heap_pos: heap_pos,
            conn,
            active_streams: initial_streams,
            max_streams,
            state: MuxConnState::Active,
            idle_since: now_secs,
            idle_link: IntrusiveLink::EMPTY,
            in_idle_list: false,
            origin_set_initialized: false,
            coalesced_origins: OriginSet::new(),
        };
        self.mux_conns.insert(id.0, entry);
        if heap_pos > 0 {
            self.reheap_mux_at(id, bucket_slot, heap_pos);
        }
        self.total_active_streams = self.total_active_streams.saturating_add(initial_streams);
        if initial_streams == 0 {
            self.link_mux_idle_tail(id);
        }
        Ok((id, evicted_idle))
    }

    /// Discards a reserved pending multiplexed dial slot for `key` when establishing a new H2/H3 connection fails.
    pub fn discard_mux_dial(&mut self, key: &PoolKey) {
        let Some((_, slot)) = self.find_bucket_slot(key.as_ref_key()) else {
            return;
        };
        if let Some(bucket) = self.buckets.get_mut(slot as usize).and_then(Option::as_mut)
            && bucket.pending_mux_dials > 0
        {
            bucket.pending_mux_dials -= 1;
            self.total_pending_mux_dials = self.total_pending_mux_dials.saturating_sub(1);
        }
        self.prune_slot_if_empty(slot);
    }

    /// Returns a shared reference to the multiplexed connection handle `id`, if present.
    #[inline]
    pub fn mux_conn(&self, id: MuxConnId) -> Option<&T> {
        self.mux_conns.get(id.0).map(|e| &e.conn)
    }

    /// Returns a mutable reference to the multiplexed connection handle `id`, if present.
    #[inline]
    pub fn mux_conn_mut(&mut self, id: MuxConnId) -> Option<&mut T> {
        self.mux_conns.get_mut(id.0).map(|e| &mut e.conn)
    }

    /// Returns the lifecycle [`MuxConnState`] of `id`, if present.
    #[inline]
    pub fn mux_state(&self, id: MuxConnId) -> Option<MuxConnState> {
        self.mux_conns.get(id.0).map(|e| e.state)
    }

    /// Returns `(active_streams, max_streams)` for multiplexed connection `id`, if present.
    #[inline]
    pub fn mux_stream_counts(&self, id: MuxConnId) -> Option<(usize, usize)> {
        self.mux_conns.get(id.0).map(|e| (e.active_streams, e.max_streams))
    }

    /// Returns `Some(true)` if an RFC 8336 / RFC 9412 `ORIGIN` frame has initialized the Origin Set
    /// on multiplexed connection `id`, `Some(false)` if not, or `None` if `id` is unknown.
    #[inline]
    pub fn is_mux_origin_set_initialized(&self, id: MuxConnId) -> Option<bool> {
        self.mux_conns.get(id.0).map(|e| e.origin_set_initialized)
    }

    /// Returns `true` if multiplexed connection `id` is currently authoritative for `origin`
    /// under RFC 8336 §2.3-2.4 origin-set rules.
    #[inline]
    pub fn is_mux_authoritative_for(&self, id: MuxConnId, origin: &OriginKey) -> bool {
        self.mux_conns.get(id.0).is_some_and(|e| e.is_authoritative_for(origin))
    }

    /// Updates the peer's advertised `SETTINGS_MAX_CONCURRENT_STREAMS` for multiplexed connection `id`.
    #[inline]
    pub fn update_mux_max_streams(&mut self, id: MuxConnId, max_streams: usize) -> bool {
        if let Some(entry) = self.mux_conns.get_mut(id.0) {
            entry.max_streams = max_streams;
            self.reheap_mux(id);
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
        let (should_drain_remove, became_idle, active_streams, bucket_slot, heap_pos) = {
            let Some(entry) = self.mux_conns.get_mut(id.0) else {
                return MuxReleaseOutcome::Unknown;
            };
            if entry.active_streams > 0 {
                entry.active_streams -= 1;
                self.total_active_streams = self.total_active_streams.saturating_sub(1);
            }
            let now_idle = entry.active_streams == 0;
            if now_idle {
                entry.idle_since = now_secs;
            }
            (entry.state == MuxConnState::Draining && now_idle, now_idle && entry.state == MuxConnState::Active, entry.active_streams, entry.bucket_slot, entry.bucket_heap_pos)
        };
        if should_drain_remove && let Some(conn) = self.remove_mux_conn(id) {
            return MuxReleaseOutcome::Drained(conn);
        }
        if became_idle {
            self.link_mux_idle_tail(id);
        }
        self.reheap_mux_at(id, bucket_slot, heap_pos);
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
            let entry = self.mux_conns.get_mut(id.0)?;
            if entry.state != MuxConnState::Draining {
                entry.state = MuxConnState::Draining;
                self.draining_mux_count += 1;
            }
            entry.active_streams == 0
        };
        if remove_now {
            self.remove_mux_conn(id)
        } else {
            self.reheap_mux(id);
            None
        }
    }

    /// Force-removes a multiplexed connection `id` (e.g. on transport error or reset), cleaning up
    /// its idle-list linkage, bucket membership, and any registered `ORIGIN`-coalescing entries.
    pub fn remove_mux_conn(&mut self, id: MuxConnId) -> Option<T> {
        self.unlink_mux_idle(id);
        let entry = self.mux_conns.remove(id.0)?;
        self.total_active_streams = self.total_active_streams.saturating_sub(entry.active_streams);
        if entry.state == MuxConnState::Draining {
            self.draining_mux_count = self.draining_mux_count.saturating_sub(1);
        }
        self.total_coalesced_entries = self.total_coalesced_entries.saturating_sub(entry.coalesced_origins.len());
        for origin in &entry.coalesced_origins.items {
            self.remove_coalesce_id(origin, id);
        }
        if let Some(bucket) = self.buckets.get_mut(entry.bucket_slot as usize).and_then(Option::as_mut) {
            let pos = entry.bucket_heap_pos;
            if pos < bucket.mux_heap.len() && bucket.mux_heap[pos].id == id {
                bucket.mux_heap.swap_remove(pos);
                if pos < bucket.mux_heap.len() {
                    let moved_id = bucket.mux_heap[pos].id;
                    if let Some(me) = self.mux_conns.get_mut(moved_id.0) {
                        me.bucket_heap_pos = pos;
                    }
                    let new_pos = Self::heap_sift_up(&mut bucket.mux_heap, &mut self.mux_conns, pos);
                    Self::heap_sift_down(&mut bucket.mux_heap, &mut self.mux_conns, new_pos);
                }
            }
        }
        self.prune_slot_if_empty(entry.bucket_slot);
        Some(entry.conn)
    }

    // ------------------------------------------------------------------------
    // ORIGIN coalescing & AltSvcCache integration
    // ------------------------------------------------------------------------

    /// Registers additional authoritative `https` origins that an HTTPS multiplexed connection `id`
    /// may serve (e.g. from TLS SAN + DNS or an RFC 8336 / RFC 9412 `ORIGIN` frame).
    ///
    /// Non-`https` origins are ignored, non-`https` connections cannot participate in coalescing,
    /// and insertions stop once [`PoolConfig::max_coalesced_origins_per_conn`] or
    /// [`PoolConfig::max_total_coalesced_origins`] is reached.
    /// Returns `false` if `id` is not found in the pool or is not an `https` connection.
    pub fn register_coalesced_origins(&mut self, id: MuxConnId, origins: &[OriginKey]) -> bool {
        let Some(entry) = self.mux_conns.get_mut(id.0) else {
            return false;
        };
        if entry.key.origin().scheme() != b"https" {
            return false;
        }
        let max_per_conn = self.config.max_coalesced_origins_per_conn;
        let max_total = self.config.max_total_coalesced_origins;
        let mut to_index = Vec::new();
        for origin in origins {
            if entry.coalesced_origins.len() >= max_per_conn || self.total_coalesced_entries >= max_total {
                break;
            }
            if origin.scheme() == b"https" && entry.coalesced_origins.insert(origin.clone()) {
                to_index.push(origin.clone());
                self.total_coalesced_entries += 1;
            }
        }
        for origin in to_index {
            self.insert_coalesce_id(origin, id);
        }
        self.reheap_mux(id);
        true
    }

    /// Parses an RFC 8336 (HTTP/2) or RFC 9412 (HTTP/3) `ORIGIN` frame payload and updates the
    /// Origin Set for HTTPS multiplexed connection `id`.
    ///
    /// Per RFC 8336 §2.1, §2.3-2.4:
    /// - Unknown connection IDs and non-`https` (cleartext) connections are ignored immediately
    ///   without parsing or allocating, and cleartext connections never participate in coalescing.
    /// - Receiving an `ORIGIN` frame on an `https` connection (even with an empty payload)
    ///   initializes the connection's Origin Set, suppressing implicit authority for the
    ///   connection's default origin unless explicitly listed in an `ORIGIN` frame.
    /// - Individual unparseable or non-`https` origin entries are ignored.
    /// - Newly registered origins are strictly capped by [`PoolConfig::max_coalesced_origins_per_conn`]
    ///   and [`PoolConfig::max_total_coalesced_origins`] without intermediate heap allocations.
    ///
    /// Returns the number of newly registered `https` origins, or [`OriginPayloadError::Truncated`]
    /// if the length-prefixed frame payload on a tracked `https` connection is truncated.
    pub fn register_coalesced_origin_frame(&mut self, id: MuxConnId, origin_frame_payload: &[u8]) -> Result<usize, OriginPayloadError> {
        let Some(entry) = self.mux_conns.get(id.0) else {
            return Ok(0);
        };
        if entry.key.origin().scheme() != b"https" {
            return Ok(0);
        }
        // Validate frame length-prefix boundaries without allocating so truncated frames never partially mutate state.
        for item in OriginPayloadIter::new(origin_frame_payload) {
            let _ = item?;
        }
        let Some(entry) = self.mux_conns.get_mut(id.0) else {
            return Ok(0);
        };
        entry.origin_set_initialized = true;
        let max_per_conn = self.config.max_coalesced_origins_per_conn;
        let max_total = self.config.max_total_coalesced_origins;
        let mut remaining = max_per_conn.saturating_sub(entry.coalesced_origins.len()).min(max_total.saturating_sub(self.total_coalesced_entries));
        if remaining == 0 {
            self.reheap_mux(id);
            return Ok(0);
        }
        let mut added = 0usize;
        let mut to_index = Vec::new();
        for item in OriginPayloadIter::new(origin_frame_payload) {
            let Ok(raw) = item else {
                break;
            };
            let Some(origin_ref) = parse_ascii_origin_ref(raw) else {
                continue;
            };
            if entry.coalesced_origins.contains_ref(origin_ref) {
                continue;
            }
            let owned = origin_ref.to_owned_key();
            if entry.coalesced_origins.insert(owned.clone()) {
                to_index.push(owned);
                self.total_coalesced_entries += 1;
                added += 1;
                remaining -= 1;
                if remaining == 0 {
                    break;
                }
            }
        }
        for origin in to_index {
            self.insert_coalesce_id(origin, id);
        }
        self.reheap_mux(id);
        Ok(added)
    }

    fn try_acquire_alt_svc(&mut self, base_key: &PoolKey, alt: &CachedAltSvc, now_secs: u64) -> Result<Option<AltSvcPoolDecision>, PoolError> {
        let eff_host = alt.effective_host(base_key.origin().host());
        let mut alt_key = PoolKey::new(base_key.origin().scheme(), eff_host, alt.port).with_sni(base_key.effective_sni()).with_alpn(&alt.protocol_id).with_tls_context_id(base_key.tls_context_id());
        if let Some(proxy) = base_key.proxy() {
            alt_key = alt_key.with_proxy(proxy);
        }
        match self.acquire_mux_stream(&alt_key, now_secs) {
            Ok(MuxAcquireOutcome::Reused { id, active_streams, max_streams }) => Ok(Some(AltSvcPoolDecision::AltSvcReused { id, target_key: alt_key, active_streams, max_streams })),
            Ok(MuxAcquireOutcome::NeedNew) => Ok(Some(AltSvcPoolDecision::AltSvcNeedNew { target_key: alt_key })),
            Err(PoolError::OriginLimitReached) => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Selects and acquires a multiplexed stream slot for `base_key` using integrated
    /// `ORIGIN` coalescing/suppression and [`AltSvcCache`] lookup:
    ///
    /// 1. If `preferred_protocols` is non-empty and `alt_svc` has a healthy alternative with a
    ///    strictly higher protocol preference than `base_key`'s existing connection (e.g., upgrading
    ///    from an active HTTP/2 connection to HTTP/3), selects or dials the `Alt-Svc` alternative
    ///    first (falling back to reusing the active connection if the alternative is at capacity).
    /// 2. Reuses an existing healthy, RFC 8336-authoritative multiplexed connection directly matching `base_key`.
    /// 3. Reuses a security-context-compatible `ORIGIN`-coalesced multiplexed connection.
    /// 4. Consults `alt_svc.best_alternative(base_key.origin(), preferred_protocols, now_secs)`
    ///    and derives an alternative [`PoolKey`] preserving `base_key`'s TLS SNI (origin host),
    ///    proxy identity, and `tls_context_id` per RFC 7838 §2.1.
    /// 5. Falls back to reserving a new dial slot for `base_key`.
    pub fn select_and_acquire_mux(&mut self, base_key: &PoolKey, alt_svc: &AltSvcCache, preferred_protocols: &[&[u8]], now_secs: u64) -> Result<AltSvcPoolDecision, PoolError> {
        if self.draining {
            return Err(PoolError::Draining);
        }
        let existing_id = self.select_mux_in_bucket(base_key);
        let best_alt = alt_svc.best_alternative(base_key.origin(), preferred_protocols, now_secs);
        let mut alt_attempted = false;

        if !preferred_protocols.is_empty()
            && let Some(alt) = best_alt
        {
            let alt_rank = proto_preference_rank(preferred_protocols, Some(&alt.protocol_id));
            let cur_alpn = existing_id.and_then(|id| self.mux_conns.get(id.0).and_then(|e| e.key.alpn())).or_else(|| base_key.alpn());
            let cur_rank = proto_preference_rank(preferred_protocols, cur_alpn);
            let should_upgrade = match (alt_rank, cur_rank) {
                (Some(a), Some(c)) => a < c,
                (Some(_), None) => existing_id.is_some(),
                _ => false,
            };
            if should_upgrade {
                alt_attempted = true;
                if let Some(dec) = self.try_acquire_alt_svc(base_key, alt, now_secs)? {
                    return Ok(dec);
                }
            }
        }

        if let Some(id) = existing_id
            && let Some((active_streams, max_streams)) = self.checkout_mux_stream_by_id(id, now_secs)
        {
            return Ok(AltSvcPoolDecision::OriginReused { id, active_streams, max_streams });
        }
        if let Some(id) = self.find_coalesced_mux(base_key)
            && let Some((active_streams, max_streams)) = self.checkout_mux_stream_by_id(id, now_secs)
        {
            let via_key = self.mux_conns.get(id.0).map_or_else(|| base_key.clone(), |e| e.key.clone());
            return Ok(AltSvcPoolDecision::Coalesced { id, via_key, active_streams, max_streams });
        }
        if !alt_attempted
            && let Some(alt) = best_alt
            && let Some(dec) = self.try_acquire_alt_svc(base_key, alt, now_secs)?
        {
            return Ok(dec);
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
        while self.global_idle_head != IDLE_NONE {
            let head = self.global_idle_head;
            if let Some((conn, slot)) = self.unlink_and_take_idle(head) {
                out.push(conn);
                self.prune_slot_if_empty(slot);
            } else {
                break;
            }
        }
        let mux_ids: Vec<MuxConnId> = self.mux_conns.iter().map(|(id, _)| MuxConnId(id)).collect();
        for id in mux_ids {
            if let Some(conn) = self.mark_mux_goaway(id) {
                out.push(conn);
            }
        }
        out
    }
}
