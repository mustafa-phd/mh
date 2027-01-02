//! Protocol-agnostic, sans-IO connection pool and lease manager (`#![no_std]` + `alloc`).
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

use crate::altsvc::{hash_origin_ref, AltSvcCache, AltSvcCacheConfig, AltSvcError, CachedAltSvc, OriginKey, OriginKeyRef};
use crate::arena::{IndexedSlab, IntMap, IntrusiveKey, IntrusiveLink, IntrusiveList, KeyValTable, INTMAP_EMPTY};
use crate::origin::{OriginPayloadError, OriginPayloadIter};
use crate::uri::parse_origin_tuple;
use crate::{doc_err_enum, hash_bytes_wy, to_ascii_lower_box};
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
fn pool_key_ref_eq(a: PoolKeyRef<'_>, b: PoolKeyRef<'_>) -> bool {
    a.tls_context_id == b.tls_context_id && a.origin == b.origin && a.alpn == b.alpn && a.proxy == b.proxy && eq_opt_ascii_lower(a.sni, b.sni)
}
#[inline(always)]
fn mux_heap_entry<T>(buckets: &IndexedSlab<OriginBucket<T>>, id: MuxConnId, entry: &MuxEntry<T>) -> MuxHeapEntry {
    buckets.get(entry.bucket_slot).map_or(MuxHeapEntry { id, unavailable: true, active_streams: usize::MAX }, |b| entry.heap_entry(id, b.key.origin()))
}
#[inline(always)]
fn idle_bucket_link<T>(nodes: &mut IndexedSlab<IdleNode<T>>, idx: u32) -> Option<&mut IntrusiveLink<u32>> {
    nodes.get_mut(idx).map(|n| &mut n.bucket_link)
}
#[inline(always)]
fn idle_global_link<T>(nodes: &mut IndexedSlab<IdleNode<T>>, idx: u32) -> Option<&mut IntrusiveLink<u32>> {
    nodes.get_mut(idx).map(|n| &mut n.global_link)
}
#[inline(always)]
fn mux_idle_link<T>(mux_conns: &mut IntMap<MuxEntry<T>>, id: u64) -> Option<&mut IntrusiveLink<u64>> {
    mux_conns.get_mut(id).map(|e| &mut e.idle_link)
}
#[inline]
fn proto_preference_rank(preferred: &[&[u8]], alpn: Option<&[u8]>) -> Option<usize> {
    let proto = alpn?;
    preferred.iter().position(|&p| p == proto)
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
/// Full security and proxy isolation key for [`ConnectionPool`] buckets.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PoolKey {
    origin: OriginKey,
    sni: Option<Box<[u8]>>,
    alpn: Option<Box<[u8]>>,
    proxy: Option<Box<[u8]>>,
    tls_context_id: u64,
}
impl PoolKey {
    crate::pub_getters! {
    #[inline] const fn from_origin(origin: OriginKey) -> Self => Self { origin, sni: None, alpn: None, proxy: None, tls_context_id: 0 }, "Constructs a [`PoolKey`] from an existing canonical [`OriginKey`] with default context fields.";
    #[inline] fn new(scheme: &[u8], host: &[u8], port: u16) -> Self => Self::from_origin(OriginKey::new(scheme, host, port)), "Constructs a [`PoolKey`] from `(scheme, host, port)`, ASCII-lowercasing `scheme` and `host`.";
    #[inline] const origin(&self) -> &OriginKey => &self.origin, "Returns the underlying canonical [`OriginKey`].";
    #[inline] sni(&self) -> Option<&[u8]> => self.sni.as_deref(), "Returns the explicit TLS SNI override, if configured.";
    #[inline] effective_sni(&self) -> &[u8] => self.sni.as_deref().unwrap_or_else(|| self.origin.host()), "Returns the effective TLS SNI hostname (`self.sni()` if set, otherwise `self.origin().host()`).";
    #[inline] alpn(&self) -> Option<&[u8]> => self.alpn.as_deref(), "Returns the ALPN protocol identifier, if configured.";
    #[inline] proxy(&self) -> Option<&[u8]> => self.proxy.as_deref(), "Returns the proxy identity, if configured.";
    #[inline] const tls_context_id(&self) -> u64 => self.tls_context_id, "Returns the opaque TLS/mTLS context fingerprint.";
    }
    #[doc = "Sets an explicit TLS SNI hostname (ASCII-lowercased), isolating connections by SNI."]
    #[inline]
    pub fn with_sni(mut self, sni: &[u8]) -> Self {
        self.sni = Some(to_ascii_lower_box(sni));
        self
    }
    #[doc = "Sets the ALPN protocol identifier (e.g. `b\"http/1.1\"`, `b\"h2\"`, `b\"h3\"`)."]
    #[inline]
    pub fn with_alpn(mut self, alpn: &[u8]) -> Self {
        self.alpn = Some(Box::from(alpn));
        self
    }
    #[doc = "Sets the proxy identity/authority (e.g. `b\"http://proxy.internal:8080\"`)."]
    #[inline]
    pub fn with_proxy(mut self, proxy: &[u8]) -> Self {
        self.proxy = Some(Box::from(proxy));
        self
    }
    #[doc = "Returns a zero-allocation borrowed [`PoolKeyRef`] view of this key."]
    #[inline]
    pub fn as_ref_key(&self) -> PoolKeyRef<'_> {
        PoolKeyRef { origin: self.origin.as_ref_key(), sni: self.sni.as_deref(), alpn: self.alpn.as_deref(), proxy: self.proxy.as_deref(), tls_context_id: self.tls_context_id }
    }
    crate::const_setters! {
        #[doc = "Sets an opaque caller-supplied TLS/mTLS/verification context fingerprint."] with_tls_context_id(id: u64) => tls_context_id = id,
    }
}
crate::impl_from!(OriginKey => PoolKey: |origin| Self::from_origin(origin));
/// Zero-allocation borrowed lookup key for [`ConnectionPool`] buckets.
#[derive(Clone, Copy, Debug)]
pub struct PoolKeyRef<'a> {
    origin: OriginKeyRef<'a>,
    sni: Option<&'a [u8]>,
    alpn: Option<&'a [u8]>,
    proxy: Option<&'a [u8]>,
    tls_context_id: u64,
}
impl<'a> PoolKeyRef<'a> {
    crate::pub_getters! {
    #[inline(always)] fn from_origin(origin: &'a OriginKey) -> Self =>
                Self::from_origin_ref(origin.as_ref_key()), "Constructs a borrowed [`PoolKeyRef`] from an existing [`OriginKey`] with default context fields.";
    #[inline(always)] const fn from_origin_ref(origin: OriginKeyRef<'a>) -> Self =>
                Self { origin, sni: None, alpn: None, proxy: None, tls_context_id: 0 }, "Constructs a borrowed [`PoolKeyRef`] from an [`OriginKeyRef`] with default context fields.";
    #[inline(always)] const fn new(scheme: &'a [u8], host: &'a [u8], port: u16) -> Self =>
                Self::from_origin_ref(OriginKeyRef::new(scheme, host, port)), "Constructs a borrowed [`PoolKeyRef`] from `(scheme, host, port)` without allocating.";
    #[inline(always)] const origin(&self) -> OriginKeyRef<'a> => self.origin, "Returns the underlying borrowed [`OriginKeyRef`].";
    }
    #[doc = "Converts this borrowed key into an owned canonical [`PoolKey`]."]
    #[inline]
    pub fn to_owned_key(&self) -> PoolKey {
        PoolKey { origin: self.origin.to_owned_key(), sni: self.sni.map(to_ascii_lower_box), alpn: self.alpn.map(Box::from), proxy: self.proxy.map(Box::from), tls_context_id: self.tls_context_id }
    }
    crate::const_setters! {
        /// Sets an explicit TLS SNI hostname override.
        with_sni(sni: &'a [u8]) => sni = Some(sni),
        /// Sets the ALPN protocol identifier.
        with_alpn(alpn: &'a [u8]) => alpn = Some(alpn),
        /// Sets the proxy identity/authority.
        with_proxy(proxy: &'a [u8]) => proxy = Some(proxy),
        /// Sets the opaque TLS/mTLS context fingerprint.
        with_tls_context_id(id: u64) => tls_context_id = id,
    }
}
crate::doc_enum! {
    /// Selection order when popping an idle connection for reuse from [`ConnectionPool`].
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
    pub enum ReuseOrder {
        "Last-in, first-out (most recently used connection first; preserves warm TCP/TLS state)." => #[default] Lifo;
        "First-in, first-out (round-robin reuse across idle connections)." => Fifo;
    }
}
doc_err_enum! {
    /// Error returned by [`ConnectionPool::acquire`] and multiplexed acquisition methods.
    #[non_exhaustive]
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub enum PoolError {
        OriginLimitReached => "Per-origin active connection limit was reached.", "per-origin active connection limit reached";
        Draining => "Connection pool is draining and no longer accepts new acquisitions.", "connection pool is draining";
        EndpointUnhealthy => "Upstream endpoint is temporarily in passive health failure backoff.", "upstream endpoint unhealthy";
    }
}
crate::doc_struct! {
    /// Configuration for [`ConnectionPool`].
    #[non_exhaustive]
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub struct PoolConfig {
        max_idle_per_origin: usize => "Maximum idle connections retained per origin/context (default `8`).";
        max_active_per_origin: usize => "Maximum concurrent active (leased) connections per origin/context (default `32`).";
        max_total_idle: usize => "Global cap on idle exclusive connections across all origins/contexts (default `256`).";
        max_total_mux: usize => "Global cap on tracked multiplexed H2/H3 connections across all origins/contexts (default `256`).";
        max_coalesced_origins_per_conn: usize => "Maximum number of RFC 8336 / RFC 9412 coalesced origins retained per multiplexed connection (default `64`).";
        max_total_coalesced_origins: usize => "Global cap on total coalesced origin mappings across all multiplexed connections (default `1024`).";
        idle_timeout_secs: u64 => "Idle TTL in monotonic seconds; idle connections older than this are evicted (default `90`).";
        max_lifetime_secs: u64 => "Maximum total connection lifetime in monotonic seconds (`0` = unlimited; default `0`).";
        health_failure_threshold: u32 => "Consecutive endpoint failures before entering passive health backoff (`0` = disabled; default `0`).";
        health_base_backoff_secs: u64 => "Initial passive health backoff duration in monotonic seconds when `health_failure_threshold > 0` (default `5`).";
        health_max_backoff_secs: u64 => "Maximum exponential passive health backoff cap in monotonic seconds (`0` = uncapped; default `60`).";
        reuse_order: ReuseOrder => "Idle connection reuse order (`Lifo` or `Fifo`; default `Lifo`).";
    }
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
            max_lifetime_secs: 0,
            health_failure_threshold: 0,
            health_base_backoff_secs: 5,
            health_max_backoff_secs: 60,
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
        /// Sets the maximum total connection lifetime in monotonic seconds (`0` disables the cap).
        with_max_lifetime_secs(secs: u64) => max_lifetime_secs = secs,
        /// Sets consecutive endpoint failures before passive health backoff activates (`0` disables passive health tracking).
        with_health_failure_threshold(threshold: u32) => health_failure_threshold = threshold,
        /// Sets initial passive health backoff duration in monotonic seconds.
        with_health_base_backoff_secs(secs: u64) => health_base_backoff_secs = secs,
        /// Sets maximum exponential passive health backoff cap in monotonic seconds (`0` = no extra cap).
        with_health_max_backoff_secs(secs: u64) => health_max_backoff_secs = secs,
        /// Sets the idle reuse order ([`ReuseOrder::Lifo`] or [`ReuseOrder::Fifo`]).
        with_reuse_order(order: ReuseOrder) => reuse_order = order,
    }
}
crate::doc_enum! {
    /// Outcome of [`ConnectionPool::begin_dial`] for in-flight dial coalescing / deduplication.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub enum DialOutcome {
        "No dial was in flight for this key; caller owns the active dial and MUST eventually call [`ConnectionPool::finish_dial`] or [`ConnectionPool::cancel_dial`]." => StartDial;
        "Another dial is already in flight for this key; caller should coalesce onto it rather than opening a duplicate transport connection." =>
            JoinInFlight { "Total number of coalesced waiters currently queued behind the active dial." => waiters: usize };
    }
}
crate::doc_struct! {
    /// Outcome of [`ConnectionPool::finish_dial`].
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct DialFinishOutcome[T] {
        "Handle of the newly registered multiplexed connection." => pub id: MuxConnId,
        "Number of coalesced waiters that were waiting on this dial and can now acquire streams." => pub waiters_notified: usize,
        "If the global `max_total_mux` cap was reached, the oldest idle multiplexed connection evicted in O(1) to make room, returned for clean closure." => pub evicted_idle: Option<T>,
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
crate::doc_struct! {
    /// Point-in-time snapshot of [`ConnectionPool`] occupancy and drain state.
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub struct PoolStats {
        origins: usize => "Number of distinct context buckets currently tracked in the pool.";
        total_idle: usize => "Total idle exclusive connections across all buckets.";
        total_active: usize => "Total active (leased) exclusive connections across all buckets.";
        draining: bool => "Whether graceful draining has started.";
    }
}
/// Opaque handle identifying a tracked multiplexed HTTP/2 or HTTP/3 connection in [`ConnectionPool`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MuxConnId(u64);
impl MuxConnId {
    crate::pub_getters! {
        #[inline(always)] const as_u64(self) -> u64 => self.0, "Returns the raw numeric identifier of this multiplexed connection handle.";
    }
}
crate::doc_enum! {
    /// Lifecycle state of a multiplexed HTTP/2 or HTTP/3 connection.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub enum MuxConnState {
        Active => "Healthy and accepting new concurrent stream checkouts.";
        Draining => "Draining (e.g. peer sent `GOAWAY` or pool drain started): no new streams are routed here, while existing active streams finish cleanly before closure.";
    }
}
crate::doc_enum! {
    /// Outcome of [`ConnectionPool::acquire_mux_stream`].
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum MuxAcquireOutcome {
        "A stream slot was checked out on an existing multiplexed connection." => Reused {
            "Handle of the selected multiplexed connection." => id: MuxConnId,
            "Number of active streams on this connection after checkout." => active_streams: usize,
            "Negotiated maximum concurrent streams on this connection." => max_streams: usize,
        };
        "No non-draining multiplexed connection had available stream capacity; a pending dial slot has been reserved for the caller to establish a new multiplexed connection." => NeedNew;
    }
}
/// Outcome of [`ConnectionPool::release_mux_stream`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MuxReleaseOutcome<T> {
    /// The stream slot was released; the connection remains tracked in the pool.
    StillActive {
        /// Remaining active streams on this connection after release.
        active_streams: usize,
    },
    /// The connection was draining (`GOAWAY` or pool drain) and its final active stream just completed; the connection has been removed and returned for clean closure.
    Drained(T),
    /// The supplied [`MuxConnId`] was not found in the pool.
    Unknown,
}
crate::doc_struct! {
    /// Point-in-time snapshot of multiplexed H2/H3 occupancy in [`ConnectionPool`].
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub struct MuxPoolStats {
        mux_connections: usize => "Total live multiplexed connections (both active and GOAWAY-draining).";
        draining_mux_connections: usize => "Multiplexed connections currently in [`MuxConnState::Draining`].";
        total_active_streams: usize => "Total in-flight streams across all multiplexed connections.";
        pending_mux_dials: usize => "Total pending multiplexed connection dials reserved via [`MuxAcquireOutcome::NeedNew`].";
        coalesced_origins: usize => "Number of coalesced origin mappings registered across live multiplexed connections.";
    }
}
crate::doc_enum! {
    /// Routing and acquisition decision produced by [`ConnectionPool::select_and_acquire_mux`].
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub enum AltSvcPoolDecision {
        "Reused a stream slot on an existing multiplexed connection for the requested `base_key`." => OriginReused {
            "Handle of the selected multiplexed connection." => id: MuxConnId,
            "Active stream count after checkout." => active_streams: usize,
            "Maximum concurrent streams on this connection." => max_streams: usize,
        };
        "Coalesced onto an existing multiplexed connection that advertised `base_key.origin()` via RFC 8336 / RFC 9412 `ORIGIN` within the same security/proxy context." => Coalesced {
            "Handle of the coalesced multiplexed connection." => id: MuxConnId,
            "The owning [`PoolKey`] of the coalesced connection." => via_key: PoolKey,
            "Active stream count after checkout." => active_streams: usize,
            "Maximum concurrent streams on this connection." => max_streams: usize,
        };
        "Reused a stream slot on an existing multiplexed connection matching a healthy `Alt-Svc` entry." => AltSvcReused {
            "Handle of the selected alternative-service multiplexed connection." => id: MuxConnId,
            "Derived [`PoolKey`] for the selected alternative service." => target_key: PoolKey,
            "Active stream count after checkout." => active_streams: usize,
            "Maximum concurrent streams on this connection." => max_streams: usize,
        };
        "Reserved a pending dial slot for a healthy `Alt-Svc` alternative; caller should dial `target_key` and call [`ConnectionPool::register_mux_conn`] (or [`ConnectionPool::report_alt_svc_failure`] on error)."
            => AltSvcNeedNew {
            "Derived [`PoolKey`] for the alternative service to dial (preserves origin SNI, proxy, and TLS context ID)." => target_key: PoolKey,
        };
        "Reserved a pending dial slot for the original `base_key`." => OriginNeedNew {
            "Target [`PoolKey`] to dial." => target_key: PoolKey,
        };
    }
}
const LIFE_POS_NONE: usize = usize::MAX;
#[inline]
fn life_heap_sift_up<K: Copy + Ord>(heap: &mut [(u64, K)], mut pos: usize, mut set_pos: impl FnMut(K, usize)) {
    while pos > 0 {
        let parent = (pos - 1) >> 1;
        if heap[pos] < heap[parent] {
            heap.swap(pos, parent);
            set_pos(heap[pos].1, pos);
            pos = parent;
        } else {
            break;
        }
    }
    set_pos(heap[pos].1, pos);
}
#[inline]
fn life_heap_sift_down<K: Copy + Ord>(heap: &mut [(u64, K)], mut pos: usize, mut set_pos: impl FnMut(K, usize)) {
    let len = heap.len();
    loop {
        let left = (pos << 1) + 1;
        if left >= len {
            break;
        }
        let right = left + 1;
        let smallest = if right < len && heap[right] < heap[left] { right } else { left };
        if heap[smallest] < heap[pos] {
            heap.swap(pos, smallest);
            set_pos(heap[pos].1, pos);
            pos = smallest;
        } else {
            break;
        }
    }
    set_pos(heap[pos].1, pos);
}
#[inline]
fn life_heap_push<K: Copy + Ord>(heap: &mut Vec<(u64, K)>, item: (u64, K), set_pos: impl FnMut(K, usize)) {
    let pos = heap.len();
    heap.push(item);
    life_heap_sift_up(heap, pos, set_pos);
}
#[inline]
fn life_heap_remove<K: Copy + Ord>(heap: &mut Vec<(u64, K)>, pos: usize, mut set_pos: impl FnMut(K, usize)) {
    if pos >= heap.len() {
        return;
    }
    let last = heap.len() - 1;
    let removed = heap[pos].1;
    set_pos(removed, LIFE_POS_NONE);
    if pos == last {
        heap.pop();
        return;
    }
    let moved = heap.pop();
    if let Some(m) = moved {
        heap[pos] = m;
        if pos > 0 && heap[pos] < heap[(pos - 1) >> 1] {
            life_heap_sift_up(heap, pos, set_pos);
        } else {
            life_heap_sift_down(heap, pos, set_pos);
        }
    }
}
#[derive(Debug)]
struct IdleNode<T> {
    conn: T,
    created_at: u64,
    idle_since: u64,
    bucket_slot: u32,
    bucket_link: IntrusiveLink<u32>,
    global_link: IntrusiveLink<u32>,
    lifetime_pos: usize,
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
    fn insert_ref(&mut self, oref: OriginKeyRef<'_>) -> Option<&OriginKey> {
        self.insert_with(oref, || oref.to_owned_key()).then(|| self.items.last()).flatten()
    }
    #[inline]
    fn contains_ref(&self, origin: OriginKeyRef<'_>) -> bool {
        crate::ret_if!(self.items.is_empty(), false);
        let (h, items) = (hash_origin_ref(origin, self.index.seed()), &self.items);
        self.index.find_by(h, |&slot| items[slot as usize].as_ref_key() == origin).is_some()
    }
    #[inline]
    fn insert_with(&mut self, oref: OriginKeyRef<'_>, make: impl FnOnce() -> OriginKey) -> bool {
        let (h, items) = (hash_origin_ref(oref, self.index.ensure_seed()), &self.items);
        let (bucket, existed) = self.index.probe_or_grow_fill(h, u32::MAX, |&slot| items[slot as usize].as_ref_key() == oref);
        crate::ret_if!(existed, false);
        let idx = self.items.len() as u32;
        self.items.push(make());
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
    created_at: u64,
    idle_since: u64,
    idle_link: IntrusiveLink<u64>,
    in_idle_list: bool,
    lifetime_pos: usize,
    origin_set_initialized: bool,
    coalesced_origins: OriginSet,
}
impl<T> MuxEntry<T> {
    /// Returns `true` if this multiplexed connection is authoritative for `origin` per RFC 8336 §2.3-2.4.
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
#[derive(Debug)]
struct CoalesceBucket {
    origin: OriginKey,
    ids: Vec<MuxConnId>,
    pos: IntMap<u32>,
}
#[derive(Debug)]
struct OriginBucket<T> {
    key: PoolKey,
    idle: IntrusiveList<u32>,
    idle_len: usize,
    active: usize,
    pending_mux_dials: usize,
    dial_in_flight: bool,
    in_flight_dial_waiters: usize,
    dial_wakers: Vec<Waker>,
    mux_heap: Vec<MuxHeapEntry>,
    consecutive_failures: u32,
    unhealthy_until_secs: u64,
    _marker: core::marker::PhantomData<T>,
}
impl<T> OriginBucket<T> {
    #[inline]
    fn new(key: PoolKey) -> Self {
        Self {
            key,
            idle: IntrusiveList::EMPTY,
            idle_len: 0,
            active: 0,
            pending_mux_dials: 0,
            dial_in_flight: false,
            in_flight_dial_waiters: 0,
            dial_wakers: Vec::new(),
            mux_heap: Vec::new(),
            consecutive_failures: 0,
            unhealthy_until_secs: 0,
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
    fn total_active_slots(&self) -> usize {
        self.active.saturating_add(self.pending_mux_dials).saturating_add(self.mux_heap.len())
    }
    #[inline]
    fn is_empty(&self) -> bool {
        self.active == 0
            && self.pending_mux_dials == 0
            && !self.dial_in_flight
            && self.in_flight_dial_waiters == 0
            && self.dial_wakers.is_empty()
            && self.idle_len == 0
            && self.mux_heap.is_empty()
            && self.consecutive_failures == 0
            && self.unhealthy_until_secs == 0
    }
}
/// Parses an RFC 8336 / RFC 9412 ASCII `https` origin serialization (`https://host[:port]`) into a borrowed [`OriginKeyRef`], rejecting zero-port origins (`port == 0`).
#[inline]
fn parse_ascii_origin_ref(raw: &[u8]) -> Option<OriginKeyRef<'_>> {
    let (scheme, auth, rest) = parse_origin_tuple(raw)?;
    crate::ret_if!(!scheme.eq_ignore_ascii_case(b"https"), None);
    let port = auth.port().unwrap_or(443);
    crate::ret_if!(port == 0, None);
    let host = auth.host_slice(rest);
    Some(OriginKeyRef::new(scheme, host, port))
}
/// Protocol-agnostic, sans-IO connection pool and lease manager supporting both exclusive HTTP/1.1 and multiplexed HTTP/2 / HTTP/3 connections, zero-allocation hot-path lookups, in-flight dial
#[derive(Debug)]
pub struct ConnectionPool<T> {
    config: PoolConfig,
    bucket_index: KeyValTable<u32>,
    buckets: IndexedSlab<OriginBucket<T>>,
    idle_nodes: IndexedSlab<IdleNode<T>>,
    global_idle: IntrusiveList<u32>,
    idle_lifetime_heap: Vec<(u64, u32)>,
    mux_conns: IntMap<MuxEntry<T>>,
    mux_idle: IntrusiveList<u64>,
    mux_lifetime_heap: Vec<(u64, u64)>,
    coalesce_index: KeyValTable<u32>,
    coalesce_buckets: IndexedSlab<CoalesceBucket>,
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
            buckets: IndexedSlab::new(),
            idle_nodes: IndexedSlab::new(),
            global_idle: IntrusiveList::EMPTY,
            idle_lifetime_heap: Vec::new(),
            mux_conns: IntMap::new(),
            mux_idle: IntrusiveList::EMPTY,
            mux_lifetime_heap: Vec::new(),
            coalesce_index: KeyValTable::new(),
            coalesce_buckets: IndexedSlab::new(),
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
        crate::ret_if!(self.bucket_index.len() == 0, None);
        let (h, buckets) = (hash_pool_key_ref(key, self.bucket_index.seed()), &self.buckets);
        let idx = self.bucket_index.find_by(h, |&slot| buckets.get(slot).is_some_and(|b| pool_key_ref_eq(b.key.as_ref_key(), key)))?;
        Some((idx, self.bucket_index.vals[idx]))
    }
    #[inline]
    fn get_bucket(&self, key: PoolKeyRef<'_>) -> Option<&OriginBucket<T>> {
        let (_, slot) = self.find_bucket_slot(key)?;
        self.buckets.get(slot)
    }
    #[inline]
    fn prune_slot_if_empty(&mut self, slot: u32) {
        if self.buckets.get(slot).is_some_and(OriginBucket::is_empty) {
            self.remove_bucket_slot(slot);
        }
    }
    fn checkout_mux_stream_by_id(&mut self, id: MuxConnId, now_secs: u64) -> Option<(usize, usize)> {
        self.try_checkout_mux_entry(id, now_secs, |_| true).ok()
    }
    #[inline]
    fn prune_slot_at_if_empty(&mut self, idx: usize, slot: u32) {
        if self.buckets.get(slot).is_some_and(OriginBucket::is_empty) {
            let _ = self.buckets.take(slot);
            self.bucket_index.delete_at_copy(idx);
        }
    }
    #[inline]
    fn find_sorted_prev(&self, tail: Option<u32>, idle_since: u64, prev_of: impl Fn(&IdleNode<T>) -> u32) -> Option<u32> {
        let mut cur = tail?;
        while self.idle_nodes.get(cur).is_some_and(|n| n.idle_since > idle_since) {
            cur = u32::from_link(prev_of(self.idle_nodes.get(cur)?))?;
        }
        Some(cur)
    }
    #[inline]
    fn select_mux_in_slot(&self, slot: u32, _origin: &OriginKey) -> Option<MuxConnId> {
        let bucket = self.buckets.get(slot)?;
        let top = *bucket.mux_heap.first()?;
        (!top.unavailable).then_some(top.id)
    }
    fn link_mux_idle_tail(&mut self, id: MuxConnId) {
        let Some(entry) = self.mux_conns.get_mut(id.0) else {
            return;
        };
        crate::ret_if!(entry.in_idle_list);
        entry.in_idle_list = true;
        let created_at = entry.created_at;
        self.mux_idle.push_back(id.0, &mut self.mux_conns, mux_idle_link);
        if self.config.max_lifetime_secs != 0 {
            let mux_conns = &mut self.mux_conns;
            life_heap_push(&mut self.mux_lifetime_heap, (created_at, id.0), |k, p| {
                if let Some(e) = mux_conns.get_mut(k) {
                    e.lifetime_pos = p;
                }
            });
        }
    }
    fn unlink_mux_idle(&mut self, id: MuxConnId) {
        let Some(entry) = self.mux_conns.get_mut(id.0) else {
            return;
        };
        crate::ret_if!(!entry.in_idle_list);
        entry.in_idle_list = false;
        let lpos = entry.lifetime_pos;
        entry.lifetime_pos = LIFE_POS_NONE;
        self.mux_idle.unlink(id.0, &mut self.mux_conns, mux_idle_link);
        if lpos != LIFE_POS_NONE {
            let mux_conns = &mut self.mux_conns;
            life_heap_remove(&mut self.mux_lifetime_heap, lpos, |k, p| {
                if let Some(e) = mux_conns.get_mut(k) {
                    e.lifetime_pos = p;
                }
            });
        }
    }
    #[inline]
    fn remove_bucket_slot(&mut self, slot: u32) {
        let Some(bucket) = self.buckets.take(slot) else {
            return;
        };
        let h = hash_pool_key_ref(bucket.key.as_ref_key(), self.bucket_index.seed());
        if let Some(idx) = self.bucket_index.find_by(h, |&s| s == slot) {
            self.bucket_index.delete_at_copy(idx);
        }
    }
    #[inline]
    fn insert_new_bucket(&mut self, owned: PoolKey) -> u32 {
        let seed = self.bucket_index.ensure_seed();
        let h = hash_pool_key_ref(owned.as_ref_key(), seed);
        let slot = self.buckets.alloc(OriginBucket::new(owned));
        let _ = self.bucket_index.insert_new_fill(h, slot, u32::MAX);
        slot
    }
    crate::pub_getters! {
        #[inline(always)] const config(&self) -> PoolConfig => self.config, "Returns the pool's active [`PoolConfig`].";
        #[inline] key_counts(&self, key: &PoolKey) -> (usize, usize) => self.key_counts_ref(key.as_ref_key()), "Returns `(idle_count, active_count)` for the full security/proxy context `key`.";
        #[inline] acquire(&mut self, origin: &OriginKey, now_secs: u64) -> Result<AcquireOutcome<T>, PoolError> => self.acquire_key_ref(PoolKeyRef::from_origin(origin), now_secs), "Acquires an exclusive connection lease for `origin` at `now_secs` with zero key allocations.";
        #[inline] acquire_key(&mut self, key: &PoolKey, now_secs: u64) -> Result<AcquireOutcome<T>, PoolError> => self.acquire_key_ref(key.as_ref_key(), now_secs), "Acquires an exclusive connection lease isolated by `key` at `now_secs`.";
        #[inline] acquire_key_ref(&mut self, key: PoolKeyRef<'_>, now_secs: u64) -> Result<AcquireOutcome<T>, PoolError> => self.acquire_key_ref_if(key, now_secs, |_| true), "Zero-allocation-lookup variant of [`Self::acquire_key`] accepting a borrowed [`PoolKeyRef`].";
        #[inline] release(&mut self, origin: &OriginKey, conn: T, now_secs: u64) -> Option<T> => self.release_key_ref(PoolKeyRef::from_origin(origin), conn, now_secs), "Releases a leased healthy exclusive connection back into the pool for `origin` at `now_secs`.";
        #[inline] release_with_created_at(&mut self, origin: &OriginKey, conn: T, created_at: u64, now_secs: u64) -> Option<T> => self.release_key_ref_with_created_at(PoolKeyRef::from_origin(origin), conn, created_at, now_secs), "Releases a leased healthy exclusive connection for `origin` with explicit creation timestamp `created_at` at `now_secs`.";
        #[inline] release_key(&mut self, key: &PoolKey, conn: T, now_secs: u64) -> Option<T> => self.release_key_ref(key.as_ref_key(), conn, now_secs), "Releases a leased healthy exclusive connection for `key` at `now_secs`, returning any rejected/evicted one.";
        #[inline] release_key_with_created_at(&mut self, key: &PoolKey, conn: T, created_at: u64, now_secs: u64) -> Option<T> => self.release_key_ref_with_created_at(key.as_ref_key(), conn, created_at, now_secs), "Releases a leased healthy exclusive connection for `key` with explicit creation timestamp `created_at` at `now_secs`, returning any rejected/evicted one.";
        #[inline] discard(&mut self, origin: &OriginKey) => self.discard_key_ref(PoolKeyRef::from_origin(origin)), "Discards an active exclusive lease for `origin` without returning a connection to the idle pool.";
        #[inline] discard_key(&mut self, key: &PoolKey) => self.discard_key_ref(key.as_ref_key()), "Discards an active exclusive lease for `key` without returning a connection to the idle pool.";
        #[inline] clear_origin(&mut self, origin: &OriginKey) -> Vec<T> => self.clear_key_ref(PoolKeyRef::from_origin(origin)), "Removes and returns all idle exclusive connections for `origin` (leaving active leases intact).";
        #[inline] clear_key(&mut self, key: &PoolKey) -> Vec<T> => self.clear_key_ref(key.as_ref_key()), "Removes and returns all idle exclusive connections for `key` (leaving active leases intact).";
        #[inline] mux_conn(&self, id: MuxConnId) -> Option<&T> => self.mux_conns.get(id.0).map(|e| &e.conn), "Returns a shared reference to the multiplexed connection handle `id`, if present.";
        #[inline] mux_conn_mut(&mut self, id: MuxConnId) -> Option<&mut T> => self.mux_conns.get_mut(id.0).map(|e| &mut e.conn), "Returns a mutable reference to the multiplexed connection handle `id`, if present.";
        #[inline] mux_state(&self, id: MuxConnId) -> Option<MuxConnState> => self.mux_conns.get(id.0).map(|e| e.state), "Returns the lifecycle [`MuxConnState`] of `id`, if present.";
        #[inline] is_mux_authoritative_for(&self, id: MuxConnId, origin: &OriginKey) -> bool => self.mux_conns.get(id.0).is_some_and(|e| e.is_authoritative_for(origin)), "Returns `true` if multiplexed connection `id` is authoritative for `origin` (RFC 8336 §2.3-2.4).";
        #[inline] stats(&self) -> PoolStats => PoolStats { origins: self.bucket_index.len(), total_idle: self.total_idle, total_active: self.total_active, draining: self.draining }, "Returns current exclusive [`PoolStats`] across all context buckets.";
        #[inline] origin_counts(&self, origin: &OriginKey) -> (usize, usize) => self.key_counts_ref(PoolKeyRef::from_origin(origin)), "Returns `(idle_count, active_count)` for `origin` using the default context with zero heap allocations.";
        #[inline] key_counts_ref(&self, key: PoolKeyRef<'_>) -> (usize, usize) => self.get_bucket(key).map_or((0, 0), |b| (b.idle_len, b.active)), "Zero-allocation variant of [`Self::key_counts`] accepting a borrowed [`PoolKeyRef`].";
        #[inline] begin_dial_ref(&mut self, key: PoolKeyRef<'_>) -> Result<DialOutcome, PoolError> => self.begin_dial_ref_inner(key, None), "Zero-allocation-lookup variant of [`Self::begin_dial`] accepting a borrowed [`PoolKeyRef`].";
        #[inline] begin_dial_ref_with_waker(&mut self, key: PoolKeyRef<'_>, waker: &Waker) -> Result<DialOutcome, PoolError> => self.begin_dial_ref_inner(key, Some(waker)), "Zero-allocation-lookup variant of [`Self::begin_dial_with_waker`] accepting a borrowed [`PoolKeyRef`].";
        #[inline] register_dial_waker(&mut self, key: &PoolKey, waker: &Waker) -> bool => self.register_dial_waker_ref(key.as_ref_key(), waker), "Registers an additional async [`Waker`] to be notified when an in-flight dial for `key` finishes or is cancelled. Returns `true` if a dial is currently in flight, or `false` if not.";
        #[inline] dial_waker_count(&self, key: &PoolKey) -> usize => self.get_bucket(key.as_ref_key()).map_or(0, |b| b.dial_wakers.len()), "Returns the number of deduplicated async [`Waker`]s currently queued behind an in-flight dial for `key`.";
        #[inline] is_dial_in_flight(&self, key: &PoolKey) -> bool => self.get_bucket(key.as_ref_key()).is_some_and(|b| b.dial_in_flight), "Returns `true` if a deduplicated dial started by [`Self::begin_dial`] is currently in flight for `key`.";
        #[inline] dial_waiters(&self, key: &PoolKey) -> usize => self.get_bucket(key.as_ref_key()).map_or(0, |b| b.in_flight_dial_waiters), "Returns the number of coalesced waiters currently queued behind an in-flight dial for `key`.";
        #[inline] acquire_mux_stream(&mut self, key: &PoolKey, now_secs: u64) -> Result<MuxAcquireOutcome, PoolError> => self.acquire_mux_stream_if(key, now_secs, |_| true), "Acquires a concurrent stream slot on an existing non-draining multiplexed connection for `key`, or reserves a pending dial slot ([`MuxAcquireOutcome::NeedNew`]) if no connection has free capacity.";
        #[inline] mux_stream_counts(&self, id: MuxConnId) -> Option<(usize, usize)> => self.mux_conns.get(id.0).map(|e| (e.active_streams, e.max_streams)), "Returns `(active_streams, max_streams)` for multiplexed connection `id`, if present.";
        #[inline] is_mux_origin_set_initialized(&self, id: MuxConnId) -> Option<bool> => self.mux_conns.get(id.0).map(|e| e.origin_set_initialized), "Returns `Some(true)` if an RFC 8336 / RFC 9412 `ORIGIN` frame has initialized the Origin Set on multiplexed connection `id`, `Some(false)` if not, or `None` if `id` is unknown.";
        #[inline] mux_stats(&self) -> MuxPoolStats => MuxPoolStats {
            mux_connections: self.mux_conns.len(), draining_mux_connections: self.draining_mux_count, total_active_streams: self.total_active_streams,
            pending_mux_dials: self.total_pending_mux_dials, coalesced_origins: self.coalesce_index.len(),
        }, "Returns current multiplexed H2/H3 [`MuxPoolStats`] across all context buckets.";
        #[inline(always)] is_drained(&self) -> bool =>
            self.draining && self.total_active == 0 && self.total_idle == 0 && self.mux_conns.is_empty() && self.total_pending_mux_dials == 0,
            "Returns `true` once [`Self::start_drain`] has been called and all exclusive and multiplexed connections have completed.";
        #[inline] evict_oldest_idle_mux(&mut self) -> Option<T> => self.remove_mux_conn(MuxConnId(self.mux_idle.head()?)), "Evicts the globally oldest idle multiplexed connection in O(1) list time, returning it for closure.";
        #[inline] begin_dial(&mut self, key: &PoolKey) -> Result<DialOutcome, PoolError> => self.begin_dial_ref(key.as_ref_key()), "Begins an in-flight multiplexed dial for `key` with deduplication/coalescing.";
        #[inline] begin_dial_with_waker(&mut self, key: &PoolKey, waker: &Waker) -> Result<DialOutcome, PoolError> => self.begin_dial_ref_inner(key.as_ref_key(), Some(waker)), "Async singleflight variant of [`Self::begin_dial`] that registers `waker` when coalescing onto an already in-flight dial ([`DialOutcome::JoinInFlight`]).";
        #[inline] register_mux_conn(&mut self, key: &PoolKey, conn: T, max_streams: usize, initial_streams: usize, now_secs: u64) -> Result<MuxConnId, T> => self.register_mux_conn_evicting(key, conn, max_streams, initial_streams, now_secs).map(|(id, _)| id), "Registers a newly established multiplexed H2/H3 connection `conn` under `key` with negotiated `max_streams` and `initial_streams` in-flight streams.";
    }
    #[doc = "Evicts up to `max_evictions` expired idle multiplexed connections at `now_secs` in O(k) list steps by walking the intrusive idle-mux list from oldest to newest."]
    pub fn evict_expired_mux_bounded(&mut self, now_secs: u64, max_evictions: usize) -> Vec<T> {
        let mut out = Vec::new();
        self.evict_expired_mux_into(now_secs, max_evictions, &mut out);
        out
    }
    #[doc = "Evicts all expired idle exclusive and idle multiplexed connections across all buckets at `now_secs`, returning them for shutdown."]
    pub fn evict_expired(&mut self, now_secs: u64) -> Vec<T> {
        let mut out = self.evict_expired_bounded(now_secs, usize::MAX);
        self.evict_expired_mux_into(now_secs, usize::MAX, &mut out);
        out
    }
    #[inline(always)]
    fn is_lifetime_expired(&self, created_at: u64, now_secs: u64) -> bool {
        let max_life = self.config.max_lifetime_secs;
        max_life != 0 && now_secs.saturating_sub(created_at) >= max_life
    }
    #[inline]
    fn unlink_and_take_idle_with_created(&mut self, idx: u32) -> Option<(T, u64, u32)> {
        let node = self.idle_nodes.take(idx)?;
        if node.lifetime_pos != LIFE_POS_NONE {
            let idle_nodes = &mut self.idle_nodes;
            life_heap_remove(&mut self.idle_lifetime_heap, node.lifetime_pos, |k, p| {
                if let Some(n) = idle_nodes.get_mut(k) {
                    n.lifetime_pos = p;
                }
            });
        }
        self.global_idle.unlink_links(node.global_link, &mut self.idle_nodes, idle_global_link);
        if let Some(bucket) = self.buckets.get_mut(node.bucket_slot) {
            bucket.idle.unlink_links(node.bucket_link, &mut self.idle_nodes, idle_bucket_link);
            bucket.idle_len = bucket.idle_len.saturating_sub(1);
        }
        self.total_idle = self.total_idle.saturating_sub(1);
        Some((node.conn, node.created_at, node.bucket_slot))
    }
    #[inline]
    fn unlink_and_take_idle(&mut self, idx: u32) -> Option<(T, u32)> {
        self.unlink_and_take_idle_with_created(idx).map(|(c, _, s)| (c, s))
    }
    #[inline]
    fn push_idle_node(&mut self, slot: u32, conn: T, created_at: u64, idle_since: u64) {
        let b_tail = self.buckets.get(slot).and_then(|b| b.idle.tail());
        let b_prev = self.find_sorted_prev(b_tail, idle_since, |n| n.bucket_link.prev);
        let g_prev = self.find_sorted_prev(self.global_idle.tail(), idle_since, |n| n.global_link.prev);
        let idx = self.idle_nodes.alloc(IdleNode { conn, created_at, idle_since, bucket_slot: slot, bucket_link: IntrusiveLink::EMPTY, global_link: IntrusiveLink::EMPTY, lifetime_pos: LIFE_POS_NONE });
        if let Some(bucket) = self.buckets.get_mut(slot) {
            bucket.idle.insert_after(b_prev, idx, &mut self.idle_nodes, idle_bucket_link);
            bucket.idle_len += 1;
        }
        self.global_idle.insert_after(g_prev, idx, &mut self.idle_nodes, idle_global_link);
        if self.config.max_lifetime_secs != 0 {
            let idle_nodes = &mut self.idle_nodes;
            life_heap_push(&mut self.idle_lifetime_heap, (created_at, idx), |k, p| {
                if let Some(n) = idle_nodes.get_mut(k) {
                    n.lifetime_pos = p;
                }
            });
        }
        self.total_idle += 1;
    }
    #[inline]
    fn evict_expired_in_slot(&mut self, slot: u32, now_secs: u64) {
        let timeout = self.config.idle_timeout_secs;
        while let Some(head) = self.buckets.get(slot).and_then(|b| b.idle.head()) {
            let expired = self.idle_nodes.get(head).is_some_and(|n| timeout == 0 || now_secs.saturating_sub(n.idle_since) >= timeout || self.is_lifetime_expired(n.created_at, now_secs));
            crate::brk_if!(!expired);
            let _ = self.unlink_and_take_idle(head);
        }
    }
    /// Evicts the globally oldest idle exclusive connection in O(1) time via the intrusive idle list.
    fn evict_globally_oldest_idle(&mut self) -> Option<T> {
        let head = self.global_idle.head()?;
        let (conn, victim_slot) = self.unlink_and_take_idle(head)?;
        self.prune_slot_if_empty(victim_slot);
        Some(conn)
    }
    /// Acquires an exclusive connection lease for `origin` at `now_secs`, testing candidate idle connections with `is_alive` before reuse and discarding any stale/closed sockets.
    #[inline]
    pub fn acquire_if(&mut self, origin: &OriginKey, now_secs: u64, is_alive: impl FnMut(&mut T) -> bool) -> Result<AcquireOutcome<T>, PoolError> {
        self.acquire_key_ref_if(PoolKeyRef::from_origin(origin), now_secs, is_alive)
    }
    /// Acquires an exclusive connection lease for `key` at `now_secs`, testing candidate idle connections with `is_alive` before reuse and discarding any stale/closed sockets.
    #[inline]
    pub fn acquire_key_if(&mut self, key: &PoolKey, now_secs: u64, is_alive: impl FnMut(&mut T) -> bool) -> Result<AcquireOutcome<T>, PoolError> {
        self.acquire_key_ref_if(key.as_ref_key(), now_secs, is_alive)
    }
    /// Zero-allocation-lookup variant of [`Self::acquire_key_if`] accepting a borrowed [`PoolKeyRef`].
    pub fn acquire_key_ref_if(&mut self, key: PoolKeyRef<'_>, now_secs: u64, mut is_alive: impl FnMut(&mut T) -> bool) -> Result<AcquireOutcome<T>, PoolError> {
        crate::bail_if!(self.draining, PoolError::Draining);
        let (slot, reused) = if let Some((_, slot)) = self.find_bucket_slot(key) {
            if let Some(bucket) = self.buckets.get_mut(slot)
                && bucket.unhealthy_until_secs != 0
            {
                crate::bail_if!(now_secs < bucket.unhealthy_until_secs, PoolError::EndpointUnhealthy);
                bucket.unhealthy_until_secs = 0;
            }
            self.evict_expired_in_slot(slot, now_secs);
            let bucket = self.buckets.get(slot).ok_or(PoolError::OriginLimitReached)?;
            crate::bail_if!(bucket.total_active_slots() >= self.config.max_active_per_origin, PoolError::OriginLimitReached);
            let mut found = None;
            while let Some(pop_idx) = self.buckets.get(slot).and_then(|b| match self.config.reuse_order {
                ReuseOrder::Lifo => b.idle.tail(),
                ReuseOrder::Fifo => b.idle.head(),
            }) {
                let Some((mut conn, created_at, _)) = self.unlink_and_take_idle_with_created(pop_idx) else {
                    break;
                };
                if !self.is_lifetime_expired(created_at, now_secs) && is_alive(&mut conn) {
                    found = Some(conn);
                    break;
                }
            }
            (slot, found)
        } else {
            crate::bail_if!(self.config.max_active_per_origin == 0, PoolError::OriginLimitReached);
            (self.insert_new_bucket(key.to_owned_key()), None)
        };
        if let Some(bucket) = self.buckets.get_mut(slot) {
            bucket.active += 1;
        }
        self.total_active += 1;
        Ok(reused.map_or(AcquireOutcome::NeedNew, AcquireOutcome::Reused))
    }
    /// Zero-allocation-lookup variant of [`Self::release_key`] accepting a borrowed [`PoolKeyRef`].
    #[inline]
    pub fn release_key_ref(&mut self, key: PoolKeyRef<'_>, conn: T, now_secs: u64) -> Option<T> {
        self.release_key_ref_with_created_at(key, conn, now_secs, now_secs)
    }
    /// Zero-allocation-lookup variant of [`Self::release_key_with_created_at`] accepting a borrowed [`PoolKeyRef`].
    pub fn release_key_ref_with_created_at(&mut self, key: PoolKeyRef<'_>, conn: T, created_at: u64, now_secs: u64) -> Option<T> {
        let can_pool = !(self.draining || self.config.max_idle_per_origin == 0 || self.config.max_total_idle == 0 || self.config.idle_timeout_secs == 0 || self.is_lifetime_expired(created_at, now_secs));
        let (mut evicted, mut found_slot) = (None, self.find_bucket_slot(key).map(|(_, s)| s));
        if let Some(slot) = found_slot {
            if let Some(bucket) = self.buckets.get_mut(slot)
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
            if let Some(per_origin_victim) = self.buckets.get(slot).filter(|b| b.idle_len >= self.config.max_idle_per_origin).and_then(|b| b.idle.head())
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
                && !self.buckets.get(s).is_some_and(|b| pool_key_ref_eq(b.key.as_ref_key(), key))
            {
                found_slot = None;
            }
        }
        let slot = found_slot.unwrap_or_else(|| self.insert_new_bucket(key.to_owned_key()));
        self.push_idle_node(slot, conn, created_at, now_secs);
        evicted
    }
    /// Zero-allocation variant of [`Self::discard_key`] accepting a borrowed [`PoolKeyRef`].
    pub fn discard_key_ref(&mut self, key: PoolKeyRef<'_>) {
        let Some((idx, slot)) = self.find_bucket_slot(key) else {
            return;
        };
        if let Some(bucket) = self.buckets.get_mut(slot)
            && bucket.active > 0
        {
            bucket.active -= 1;
            self.total_active = self.total_active.saturating_sub(1);
        }
        self.prune_slot_at_if_empty(idx, slot);
    }
    /// Evicts up to `max_evictions` expired idle exclusive connections at `now_secs` in O(k) time, without scanning non-expired buckets.
    pub fn evict_expired_bounded(&mut self, now_secs: u64, max_evictions: usize) -> Vec<T> {
        let (mut out, timeout) = (Vec::new(), self.config.idle_timeout_secs);
        while out.len() < max_evictions {
            let Some(head) = self.global_idle.head() else {
                break;
            };
            let Some((idle_since, created_at)) = self.idle_nodes.get(head).map(|n| (n.idle_since, n.created_at)) else {
                break;
            };
            crate::brk_if!(timeout != 0 && now_secs.saturating_sub(idle_since) < timeout && !self.is_lifetime_expired(created_at, now_secs));
            if let Some(conn) = self.evict_globally_oldest_idle() {
                out.push(conn);
            }
        }
        if self.config.max_lifetime_secs != 0 {
            while out.len() < max_evictions
                && let Some(&(created_at, idx)) = self.idle_lifetime_heap.first()
                && self.is_lifetime_expired(created_at, now_secs)
            {
                if let Some((conn, victim_slot)) = self.unlink_and_take_idle(idx) {
                    self.prune_slot_if_empty(victim_slot);
                    out.push(conn);
                } else {
                    break;
                }
            }
        }
        out
    }
    #[inline(always)]
    fn is_mux_idle_expired(&self, entry: &MuxEntry<T>, now_secs: u64) -> bool {
        let timeout = self.config.idle_timeout_secs;
        entry.active_streams == 0 && (timeout == 0 || now_secs.saturating_sub(entry.idle_since) >= timeout || self.is_lifetime_expired(entry.created_at, now_secs))
    }
    fn evict_expired_mux_in_slot(&mut self, key: PoolKeyRef<'_>, now_secs: u64) -> Option<u32> {
        let slot = self.find_bucket_slot(key).map(|(_, s)| s)?;
        loop {
            let bucket = self.buckets.get(slot)?;
            let Some(top) = bucket.mux_heap.first().copied() else {
                return Some(slot);
            };
            let Some(entry) = self.mux_conns.get(top.id.0) else {
                let _ = self.remove_mux_conn(top.id);
                continue;
            };
            if top.unavailable {
                return Some(slot);
            }
            if self.is_mux_idle_expired(entry, now_secs) {
                let _ = self.remove_mux_conn(top.id);
            } else if self.is_lifetime_expired(entry.created_at, now_secs) {
                let _ = self.mark_mux_goaway(top.id);
            } else {
                return Some(slot);
            }
        }
    }
    fn evict_expired_mux_into(&mut self, now_secs: u64, max_evictions: usize, out: &mut Vec<T>) {
        let mut evicted = 0usize;
        while evicted < max_evictions {
            let Some(head_raw) = self.mux_idle.head() else {
                break;
            };
            let expired = self.mux_conns.get(head_raw).is_some_and(|e| self.is_mux_idle_expired(e, now_secs));
            crate::brk_if!(!expired);
            if let Some(conn) = self.remove_mux_conn(MuxConnId(head_raw)) {
                out.push(conn);
                evicted += 1;
            } else {
                break;
            }
        }
        if self.config.max_lifetime_secs != 0 {
            while evicted < max_evictions
                && let Some(&(created_at, id_raw)) = self.mux_lifetime_heap.first()
                && self.is_lifetime_expired(created_at, now_secs)
            {
                if let Some(conn) = self.remove_mux_conn(MuxConnId(id_raw)) {
                    out.push(conn);
                    evicted += 1;
                } else {
                    break;
                }
            }
        }
    }
    /// Records an upstream connection/request failure for `key` at `now_secs`, applying exponential passive health backoff once `health_failure_threshold` is reached.
    /// Returns `Some(unhealthy_until_secs)` while the endpoint is backed off, or `None` if below threshold or disabled.
    #[inline]
    pub fn record_endpoint_failure(&mut self, key: &PoolKey, now_secs: u64) -> Option<u64> {
        self.record_endpoint_failure_ref(key.as_ref_key(), now_secs)
    }
    /// Zero-allocation-lookup variant of [`Self::record_endpoint_failure`] accepting a borrowed [`PoolKeyRef`].
    pub fn record_endpoint_failure_ref(&mut self, key: PoolKeyRef<'_>, now_secs: u64) -> Option<u64> {
        let threshold = self.config.health_failure_threshold;
        crate::ret_if!(threshold == 0, None);
        let slot = match self.find_bucket_slot(key) {
            Some((_, s)) => s,
            None => self.insert_new_bucket(key.to_owned_key()),
        };
        let bucket = self.buckets.get_mut(slot)?;
        bucket.consecutive_failures = bucket.consecutive_failures.saturating_add(1);
        if bucket.consecutive_failures >= threshold {
            let exp = (bucket.consecutive_failures - threshold).min(60);
            let base = self.config.health_base_backoff_secs.max(1);
            let raw_backoff = base.saturating_mul(1u64 << exp);
            let backoff = if self.config.health_max_backoff_secs > 0 { raw_backoff.min(self.config.health_max_backoff_secs) } else { raw_backoff };
            let until = now_secs.saturating_add(backoff);
            bucket.unhealthy_until_secs = bucket.unhealthy_until_secs.max(until);
            Some(bucket.unhealthy_until_secs)
        } else {
            None
        }
    }
    /// Records a successful upstream interaction for `key`, resetting passive failure counters and clearing any active backoff.
    #[inline]
    pub fn record_endpoint_success(&mut self, key: &PoolKey) {
        self.record_endpoint_success_ref(key.as_ref_key());
    }
    /// Zero-allocation-lookup variant of [`Self::record_endpoint_success`] accepting a borrowed [`PoolKeyRef`].
    pub fn record_endpoint_success_ref(&mut self, key: PoolKeyRef<'_>) {
        let Some((idx, slot)) = self.find_bucket_slot(key) else {
            return;
        };
        if let Some(bucket) = self.buckets.get_mut(slot) {
            bucket.consecutive_failures = 0;
            bucket.unhealthy_until_secs = 0;
        }
        self.prune_slot_at_if_empty(idx, slot);
    }
    /// Returns `true` if `key` is currently healthy (not in passive health backoff) at `now_secs`.
    #[inline]
    pub fn is_endpoint_healthy(&self, key: &PoolKey, now_secs: u64) -> bool {
        self.is_endpoint_healthy_ref(key.as_ref_key(), now_secs)
    }
    /// Zero-allocation-lookup variant of [`Self::is_endpoint_healthy`] accepting a borrowed [`PoolKeyRef`].
    #[inline]
    pub fn is_endpoint_healthy_ref(&self, key: PoolKeyRef<'_>, now_secs: u64) -> bool {
        self.endpoint_backoff_until_ref(key, now_secs).is_none()
    }
    /// Returns `Some(unhealthy_until_secs)` if `key` is currently in passive health backoff at `now_secs`, else `None`.
    #[inline]
    pub fn endpoint_backoff_until(&self, key: &PoolKey, now_secs: u64) -> Option<u64> {
        self.endpoint_backoff_until_ref(key.as_ref_key(), now_secs)
    }
    /// Zero-allocation-lookup variant of [`Self::endpoint_backoff_until`] accepting a borrowed [`PoolKeyRef`].
    #[inline]
    pub fn endpoint_backoff_until_ref(&self, key: PoolKeyRef<'_>, now_secs: u64) -> Option<u64> {
        let until = self.get_bucket(key)?.unhealthy_until_secs;
        (until != 0 && now_secs < until).then_some(until)
    }
    /// Returns the consecutive passive failure count recorded for `key`.
    #[inline]
    pub fn endpoint_failure_count(&self, key: &PoolKey) -> u32 {
        self.endpoint_failure_count_ref(key.as_ref_key())
    }
    /// Zero-allocation-lookup variant of [`Self::endpoint_failure_count`] accepting a borrowed [`PoolKeyRef`].
    #[inline]
    pub fn endpoint_failure_count_ref(&self, key: PoolKeyRef<'_>) -> u32 {
        self.get_bucket(key).map_or(0, |b| b.consecutive_failures)
    }
    /// Zero-allocation-lookup variant of [`Self::clear_key`] accepting a borrowed [`PoolKeyRef`].
    pub fn clear_key_ref(&mut self, key: PoolKeyRef<'_>) -> Vec<T> {
        let mut out = Vec::new();
        let Some((idx, slot)) = self.find_bucket_slot(key) else {
            return out;
        };
        while let Some(head) = self.buckets.get(slot).and_then(|b| b.idle.head()) {
            if let Some((conn, _)) = self.unlink_and_take_idle(head) {
                out.push(conn);
            } else {
                break;
            }
        }
        self.prune_slot_at_if_empty(idx, slot);
        out
    }
    // Multiplexed HTTP/2 & HTTP/3 connection management & dial coalescing
    /// Zero-allocation-lookup variant of [`Self::register_dial_waker`] accepting a borrowed [`PoolKeyRef`].
    pub fn register_dial_waker_ref(&mut self, key: PoolKeyRef<'_>, waker: &Waker) -> bool {
        if let Some((_, slot)) = self.find_bucket_slot(key)
            && let Some(bucket) = self.buckets.get_mut(slot)
            && bucket.dial_in_flight
        {
            bucket.push_dial_waker(waker);
            return true;
        }
        false
    }
    fn begin_dial_ref_inner(&mut self, key: PoolKeyRef<'_>, waker: Option<&Waker>) -> Result<DialOutcome, PoolError> {
        crate::bail_if!(self.draining, PoolError::Draining);
        if let Some((_, slot)) = self.find_bucket_slot(key)
            && let Some(bucket) = self.buckets.get_mut(slot)
        {
            if bucket.dial_in_flight {
                (bucket.in_flight_dial_waiters, self.total_dial_waiters) = (bucket.in_flight_dial_waiters.saturating_add(1), self.total_dial_waiters.saturating_add(1));
                if let Some(w) = waker {
                    bucket.push_dial_waker(w);
                }
                return Ok(DialOutcome::JoinInFlight { waiters: bucket.in_flight_dial_waiters });
            }
            crate::bail_if!(self.config.max_active_per_origin == 0 || self.config.max_total_mux == 0 || bucket.total_active_slots() >= self.config.max_active_per_origin, PoolError::OriginLimitReached);
            bucket.dial_in_flight = true;
            bucket.pending_mux_dials += 1;
            self.total_pending_mux_dials += 1;
            return Ok(DialOutcome::StartDial);
        }
        crate::bail_if!(self.config.max_active_per_origin == 0 || self.config.max_total_mux == 0, PoolError::OriginLimitReached);
        let slot = self.insert_new_bucket(key.to_owned_key());
        if let Some(bucket) = self.buckets.get_mut(slot) {
            (bucket.dial_in_flight, bucket.pending_mux_dials) = (true, 1);
        }
        self.total_pending_mux_dials += 1;
        Ok(DialOutcome::StartDial)
    }
    fn take_dial_state_in_slot(&mut self, slot: u32, dec_pending: bool) -> (usize, Vec<Waker>) {
        let Some(bucket) = self.buckets.get_mut(slot) else {
            return (0, Vec::new());
        };
        bucket.dial_in_flight = false;
        let (waiters, wakers) = (core::mem::take(&mut bucket.in_flight_dial_waiters), core::mem::take(&mut bucket.dial_wakers));
        self.total_dial_waiters = self.total_dial_waiters.saturating_sub(waiters);
        if dec_pending && bucket.pending_mux_dials > 0 {
            bucket.pending_mux_dials -= 1;
            self.total_pending_mux_dials = self.total_pending_mux_dials.saturating_sub(1);
        }
        (waiters, wakers)
    }
    /// Completes an in-flight dial started via [`Self::begin_dial`], returning the registration result and collected singleflight [`Waker`]s without waking them.
    pub fn finish_dial_taking_wakers(&mut self, key: &PoolKey, conn: T, max_streams: usize, initial_streams: usize, now_secs: u64) -> (Result<DialFinishOutcome<T>, T>, Vec<Waker>) {
        let (waiters, wakers) = self.find_bucket_slot(key.as_ref_key()).map_or((0, Vec::new()), |(_, s)| self.take_dial_state_in_slot(s, false));
        let res = self.register_mux_conn_evicting(key, conn, max_streams, initial_streams, now_secs).map(|(id, evicted_idle)| DialFinishOutcome { id, waiters_notified: waiters, evicted_idle });
        (res, wakers)
    }
    /// Completes an in-flight dial started via [`Self::begin_dial`], registering `conn` as a tracked multiplexed connection, waking all registered singleflight [`Waker`]s, and returning the
    pub fn finish_dial(&mut self, key: &PoolKey, conn: T, max_streams: usize, initial_streams: usize, now_secs: u64) -> Result<DialFinishOutcome<T>, T> {
        let (res, wakers) = self.finish_dial_taking_wakers(key, conn, max_streams, initial_streams, now_secs);
        wakers.into_iter().for_each(Waker::wake);
        res
    }
    /// Cancels an in-flight dial started via [`Self::begin_dial`], releasing its pending dial slot and returning `(waiters, wakers)` without waking them.
    pub fn cancel_dial_taking_wakers(&mut self, key: &PoolKey) -> (usize, Vec<Waker>) {
        if let Some((idx, slot)) = self.find_bucket_slot(key.as_ref_key()) {
            let res = self.take_dial_state_in_slot(slot, true);
            self.prune_slot_at_if_empty(idx, slot);
            res
        } else {
            (0, Vec::new())
        }
    }
    /// Cancels an in-flight dial started via [`Self::begin_dial`] (e.g. on TCP/TLS/QUIC failure), releasing its pending dial slot, waking all registered singleflight [`Waker`]s, and returning
    pub fn cancel_dial(&mut self, key: &PoolKey) -> usize {
        let (waiters, wakers) = self.cancel_dial_taking_wakers(key);
        wakers.into_iter().for_each(Waker::wake);
        waiters
    }
    #[inline]
    fn find_coalesce_slot(&self, origin: OriginKeyRef<'_>) -> Option<(usize, u32)> {
        crate::ret_if!(self.coalesce_index.len() == 0, None);
        let (h, buckets) = (hash_origin_ref(origin, self.coalesce_index.seed()), &self.coalesce_buckets);
        let bucket = self.coalesce_index.find_by(h, |&slot| buckets.get(slot).is_some_and(|b| b.origin.as_ref_key() == origin))?;
        Some((bucket, self.coalesce_index.vals[bucket]))
    }
    fn insert_coalesce_id_parts(coalesce_index: &mut KeyValTable<u32>, coalesce_buckets: &mut IndexedSlab<CoalesceBucket>, oref: OriginKeyRef<'_>, make_origin: impl FnOnce() -> OriginKey, id: MuxConnId) {
        let seed = coalesce_index.ensure_seed();
        let h = hash_origin_ref(oref, seed);
        let (bucket, existed) = coalesce_index.probe_or_grow_fill(h, u32::MAX, |&slot| coalesce_buckets.get(slot).is_some_and(|b| b.origin.as_ref_key() == oref));
        if existed {
            let slot = coalesce_index.vals[bucket];
            if let Some(cb) = coalesce_buckets.get_mut(slot) {
                let (mut inserted, next_idx) = (false, cb.ids.len() as u32);
                cb.pos.get_or_insert_with(id.0, || {
                    inserted = true;
                    next_idx
                });
                if inserted {
                    cb.ids.push(id);
                }
            }
            return;
        }
        let mut pos = IntMap::with_seed(seed);
        pos.insert(id.0, 0);
        let slot = coalesce_buckets.alloc(CoalesceBucket { origin: make_origin(), ids: alloc::vec![id], pos });
        (coalesce_index.keys[bucket], coalesce_index.vals[bucket], coalesce_index.len) = (h, slot, coalesce_index.len + 1);
    }
    fn remove_coalesce_id(&mut self, origin: &OriginKey, id: MuxConnId) {
        let Some((bucket_idx, slot)) = self.find_coalesce_slot(origin.as_ref_key()) else {
            return;
        };
        let mut empty = false;
        if let Some(cb) = self.coalesce_buckets.get_mut(slot) {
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
            let _ = self.coalesce_buckets.take(slot);
        }
    }
    #[inline(always)]
    fn place_heap_entry(heap: &mut [MuxHeapEntry], mux_conns: &mut IntMap<MuxEntry<T>>, pos: usize, entry: MuxHeapEntry) {
        heap[pos] = entry;
        if let Some(e) = mux_conns.get_mut(entry.id.0) {
            e.bucket_heap_pos = pos;
        }
    }
    fn heap_sift_up(heap: &mut [MuxHeapEntry], mux_conns: &mut IntMap<MuxEntry<T>>, mut pos: usize) -> usize {
        let (item, start) = (heap[pos], pos);
        while pos > 0 {
            let parent = (pos - 1) >> 1;
            crate::brk_if!(item.key() >= heap[parent].key());
            Self::place_heap_entry(heap, mux_conns, pos, heap[parent]);
            pos = parent;
        }
        if pos != start {
            Self::place_heap_entry(heap, mux_conns, pos, item);
        }
        pos
    }
    fn heap_sift_down(heap: &mut [MuxHeapEntry], mux_conns: &mut IntMap<MuxEntry<T>>, mut pos: usize) {
        let (len, item, start) = (heap.len(), heap[pos], pos);
        loop {
            let left = (pos << 1) + 1;
            crate::brk_if!(left >= len);
            let right = left + 1;
            let best = if right < len && heap[right].key() < heap[left].key() { right } else { left };
            crate::brk_if!(heap[best].key() >= item.key());
            Self::place_heap_entry(heap, mux_conns, pos, heap[best]);
            pos = best;
        }
        if pos != start {
            Self::place_heap_entry(heap, mux_conns, pos, item);
        }
    }
    #[inline]
    fn reheap_mux_with(&mut self, id: MuxConnId, bucket_slot: u32, pos: usize, updated: MuxHeapEntry) {
        let Some(bucket) = self.buckets.get_mut(bucket_slot) else {
            return;
        };
        crate::ret_if!(pos >= bucket.mux_heap.len() || bucket.mux_heap[pos].id != id);
        bucket.mux_heap[pos] = updated;
        crate::ret_if!(bucket.mux_heap.len() <= 1);
        let new_pos = Self::heap_sift_up(&mut bucket.mux_heap, &mut self.mux_conns, pos);
        Self::heap_sift_down(&mut bucket.mux_heap, &mut self.mux_conns, new_pos);
    }
    #[inline]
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
    /// Finds an existing non-draining HTTPS multiplexed connection with available stream capacity that advertised `key.origin()` via RFC 8336 / RFC 9412 `ORIGIN`, strictly enforcing `https`-only
    pub fn find_coalesced_mux(&self, key: &PoolKey) -> Option<MuxConnId> {
        crate::ret_if!(key.origin().scheme() != b"https", None);
        let (_, slot) = self.find_coalesce_slot(key.origin().as_ref_key())?;
        let candidates = &self.coalesce_buckets.get(slot)?.ids;
        self.pick_least_loaded_mux(candidates, key.origin(), |entry| {
            entry.key.origin().scheme() == key.origin().scheme()
                && entry.key.tls_context_id == key.tls_context_id
                && entry.key.proxy == key.proxy
                && key.alpn().is_none_or(|req_alpn| entry.key.alpn() == Some(req_alpn))
                && coalesced_sni_compatible(key, &entry.key)
        })
    }
    fn try_checkout_mux_entry(&mut self, id: MuxConnId, now_secs: u64, mut is_alive: impl FnMut(&mut T) -> bool) -> Result<(usize, usize), bool> {
        let (timeout, max_life) = (self.config.idle_timeout_secs, self.config.max_lifetime_secs);
        let (was_idle, active_streams, max_streams, bucket_slot, heap_pos, updated) = {
            let Some(entry) = self.mux_conns.get_mut(id.0) else {
                return Err(false);
            };
            let life_expired = max_life != 0 && now_secs.saturating_sub(entry.created_at) >= max_life;
            let expired = entry.active_streams == 0 && (timeout == 0 || now_secs.saturating_sub(entry.idle_since) >= timeout || life_expired);
            crate::bail_if!(expired || !is_alive(&mut entry.conn), false);
            crate::bail_if!(life_expired || entry.state != MuxConnState::Active || entry.active_streams >= entry.max_streams, true);
            let idle = entry.in_idle_list;
            entry.active_streams += 1;
            entry.idle_since = now_secs;
            self.total_active_streams += 1;
            let updated = mux_heap_entry(&self.buckets, id, entry);
            (idle, entry.active_streams, entry.max_streams, entry.bucket_slot, entry.bucket_heap_pos, updated)
        };
        if was_idle {
            self.unlink_mux_idle(id);
        }
        self.reheap_mux_with(id, bucket_slot, heap_pos, updated);
        Ok((active_streams, max_streams))
    }
    fn reserve_mux_dial_slot(&mut self, key: &PoolKey, found_slot: Option<u32>) -> Result<(), PoolError> {
        crate::bail_if!(self.config.max_active_per_origin == 0 || self.config.max_total_mux == 0, PoolError::OriginLimitReached);
        if let Some(slot) = found_slot
            && let Some(bucket) = self.buckets.get_mut(slot)
        {
            crate::bail_if!(bucket.total_active_slots() >= self.config.max_active_per_origin, PoolError::OriginLimitReached);
            bucket.pending_mux_dials += 1;
        } else {
            let slot = self.insert_new_bucket(key.clone());
            if let Some(bucket) = self.buckets.get_mut(slot) {
                bucket.pending_mux_dials = 1;
            }
        }
        self.total_pending_mux_dials += 1;
        Ok(())
    }
    /// Acquires a concurrent stream slot on an existing non-draining multiplexed connection for `key`, checking liveness via `is_alive(&mut conn)` before checkout and evicting any dead connection.
    pub fn acquire_mux_stream_if(&mut self, key: &PoolKey, now_secs: u64, mut is_alive: impl FnMut(&mut T) -> bool) -> Result<MuxAcquireOutcome, PoolError> {
        let mut evicted = Vec::new();
        self.acquire_mux_stream_with_liveness(key, now_secs, |c| if is_alive(c) { MuxLiveness::Alive } else { MuxLiveness::Dead }, &mut evicted)
    }
    /// Acquires a concurrent stream slot on an existing non-draining multiplexed connection for `key`, classifying candidate connections via `liveness(&mut conn)` into [`MuxLiveness::Alive`],
    /// [`MuxLiveness::Draining`] (keeping active streams alive via [`Self::mark_mux_goaway`]), or [`MuxLiveness::Dead`] (evicting immediately), pushing any evicted connections into `evicted`.
    pub fn acquire_mux_stream_with_liveness(&mut self, key: &PoolKey, now_secs: u64, liveness: impl FnMut(&mut T) -> MuxLiveness, evicted: &mut Vec<T>) -> Result<MuxAcquireOutcome, PoolError> {
        self.acquire_mux_stream_with_liveness_inner(key, now_secs, liveness, evicted, true)
    }
    fn acquire_mux_stream_with_liveness_inner(&mut self, key: &PoolKey, now_secs: u64, mut liveness: impl FnMut(&mut T) -> MuxLiveness, evicted: &mut Vec<T>, reserve_dial: bool) -> Result<MuxAcquireOutcome, PoolError> {
        crate::bail_if!(self.draining, PoolError::Draining);
        let (timeout, max_life) = (self.config.idle_timeout_secs, self.config.max_lifetime_secs);
        let mut slot = self.find_bucket_slot(key.as_ref_key()).map(|(_, s)| s);
        while let Some(s) = slot {
            let Some(id) = self.select_mux_in_slot(s, key.origin()) else {
                break;
            };
            let step = match self.mux_conns.get_mut(id.0) {
                None => Err(MuxLiveness::Dead),
                Some(entry) => {
                    let life_expired = max_life != 0 && now_secs.saturating_sub(entry.created_at) >= max_life;
                    let expired = entry.active_streams == 0 && (timeout == 0 || now_secs.saturating_sub(entry.idle_since) >= timeout || life_expired);
                    if expired {
                        Err(MuxLiveness::Dead)
                    } else if life_expired {
                        Err(MuxLiveness::Draining)
                    } else {
                        match liveness(&mut entry.conn) {
                            MuxLiveness::Dead => Err(MuxLiveness::Dead),
                            MuxLiveness::Draining => Err(MuxLiveness::Draining),
                            MuxLiveness::Alive => {
                                if entry.state != MuxConnState::Active || entry.active_streams >= entry.max_streams {
                                    Err(MuxLiveness::Alive)
                                } else {
                                    let was_idle = entry.in_idle_list;
                                    entry.active_streams += 1;
                                    entry.idle_since = now_secs;
                                    self.total_active_streams += 1;
                                    let updated = mux_heap_entry(&self.buckets, id, entry);
                                    Ok((was_idle, entry.active_streams, entry.max_streams, entry.bucket_slot, entry.bucket_heap_pos, updated))
                                }
                            }
                        }
                    }
                }
            };
            match step {
                Ok((was_idle, active_streams, max_streams, bucket_slot, heap_pos, updated)) => {
                    if was_idle {
                        self.unlink_mux_idle(id);
                    }
                    self.reheap_mux_with(id, bucket_slot, heap_pos, updated);
                    return Ok(MuxAcquireOutcome::Reused { id, active_streams, max_streams });
                }
                Err(MuxLiveness::Dead) => {
                    if let Some(c) = self.remove_mux_conn(id) {
                        evicted.push(c);
                    }
                    if self.buckets.get(s).is_none() {
                        slot = None;
                    }
                }
                Err(MuxLiveness::Draining) => {
                    if let Some(c) = self.mark_mux_goaway(id) {
                        evicted.push(c);
                    }
                    if self.buckets.get(s).is_none() {
                        slot = None;
                    }
                }
                Err(MuxLiveness::Alive) => break,
            }
        }
        if reserve_dial {
            self.reserve_mux_dial_slot(key, slot)?;
        } else {
            self.check_mux_dial_capacity(slot)?;
        }
        Ok(MuxAcquireOutcome::NeedNew)
    }
    #[inline]
    fn check_mux_dial_capacity(&self, found_slot: Option<u32>) -> Result<(), PoolError> {
        crate::bail_if!(self.config.max_active_per_origin == 0 || self.config.max_total_mux == 0, PoolError::OriginLimitReached);
        if let Some(slot) = found_slot
            && let Some(bucket) = self.buckets.get(slot)
        {
            crate::bail_if!(bucket.total_active_slots() >= self.config.max_active_per_origin, PoolError::OriginLimitReached);
        }
        Ok(())
    }
    /// Registers a newly established multiplexed H2/H3 connection `conn` under `key`, returning both its [`MuxConnId`] and any oldest idle multiplexed connection evicted in O(1) to satisfy
    pub fn register_mux_conn_evicting(&mut self, key: &PoolKey, conn: T, max_streams: usize, initial_streams: usize, now_secs: u64) -> Result<(MuxConnId, Option<T>), T> {
        if self.draining || self.config.max_total_mux == 0 {
            self.discard_mux_dial(key);
            return Err(conn);
        }
        let mut found_slot = self.find_bucket_slot(key.as_ref_key()).map(|(_, s)| s);
        let (has_pending_dial, at_origin_limit) = found_slot
            .and_then(|s| self.buckets.get(s))
            .map_or((false, self.config.max_active_per_origin == 0), |b| (b.pending_mux_dials > 0, self.config.max_active_per_origin == 0 || b.total_active_slots() >= self.config.max_active_per_origin));
        crate::bail_if!(!has_pending_dial && at_origin_limit, conn);
        let mut evicted_idle = None;
        if self.mux_conns.len() >= self.config.max_total_mux {
            evicted_idle = self.evict_oldest_idle_mux();
            if self.mux_conns.len() >= self.config.max_total_mux {
                self.discard_mux_dial(key);
                return Err(conn);
            }
            if let Some(s) = found_slot
                && !self.buckets.get(s).is_some_and(|b| pool_key_ref_eq(b.key.as_ref_key(), key.as_ref_key()))
            {
                found_slot = None;
            }
        }
        let id = MuxConnId(self.next_mux_id);
        self.next_mux_id = self.next_mux_id.wrapping_add(1).max(1);
        let init_heap_entry = MuxHeapEntry { id, unavailable: initial_streams >= max_streams, active_streams: initial_streams };
        let (bucket_slot, heap_pos) = if let Some(slot) = found_slot {
            let mut pos = 0usize;
            if let Some(bucket) = self.buckets.get_mut(slot) {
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
            if let Some(bucket) = self.buckets.get_mut(slot) {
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
            created_at: now_secs,
            idle_since: now_secs,
            idle_link: IntrusiveLink::EMPTY,
            in_idle_list: false,
            lifetime_pos: LIFE_POS_NONE,
            origin_set_initialized: false,
            coalesced_origins: OriginSet::new(),
        };
        self.mux_conns.insert(id.0, entry);
        if heap_pos > 0 {
            self.reheap_mux_with(id, bucket_slot, heap_pos, init_heap_entry);
        }
        self.total_active_streams = self.total_active_streams.saturating_add(initial_streams);
        if initial_streams == 0 {
            self.link_mux_idle_tail(id);
        }
        Ok((id, evicted_idle))
    }
    /// Discards a reserved pending multiplexed dial slot for `key` when establishing a new H2/H3 connection fails.
    pub fn discard_mux_dial(&mut self, key: &PoolKey) {
        let Some((idx, slot)) = self.find_bucket_slot(key.as_ref_key()) else {
            return;
        };
        if let Some(bucket) = self.buckets.get_mut(slot)
            && bucket.pending_mux_dials > 0
        {
            bucket.pending_mux_dials -= 1;
            self.total_pending_mux_dials = self.total_pending_mux_dials.saturating_sub(1);
        }
        self.prune_slot_at_if_empty(idx, slot);
    }
    /// Updates the peer's advertised `SETTINGS_MAX_CONCURRENT_STREAMS` for multiplexed connection `id`.
    #[inline]
    pub fn update_mux_max_streams(&mut self, id: MuxConnId, max_streams: usize) -> bool {
        let Some((bucket_slot, pos, updated)) = self.mux_conns.get_mut(id.0).map(|entry| {
            entry.max_streams = max_streams;
            (entry.bucket_slot, entry.bucket_heap_pos, mux_heap_entry(&self.buckets, id, entry))
        }) else {
            return false;
        };
        self.reheap_mux_with(id, bucket_slot, pos, updated);
        true
    }
    /// Releases one finished stream slot on multiplexed connection `id` at `now_secs`.
    pub fn release_mux_stream(&mut self, id: MuxConnId, now_secs: u64) -> MuxReleaseOutcome<T> {
        let (should_drain_remove, became_idle, active_streams, bucket_slot, heap_pos, updated) = {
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
            let life_expired = self.config.max_lifetime_secs != 0 && now_secs.saturating_sub(entry.created_at) >= self.config.max_lifetime_secs;
            let updated = mux_heap_entry(&self.buckets, id, entry);
            ((entry.state == MuxConnState::Draining || life_expired) && now_idle, now_idle && entry.state == MuxConnState::Active && !life_expired, entry.active_streams, entry.bucket_slot, entry.bucket_heap_pos, updated)
        };
        if should_drain_remove && let Some(conn) = self.remove_mux_conn(id) {
            return MuxReleaseOutcome::Drained(conn);
        }
        if became_idle {
            self.link_mux_idle_tail(id);
        }
        self.reheap_mux_with(id, bucket_slot, heap_pos, updated);
        MuxReleaseOutcome::StillActive { active_streams }
    }
    /// Transitions multiplexed connection `id` into [`MuxConnState::Draining`] (e.g. upon receiving HTTP/2 or HTTP/3 `GOAWAY`), stopping new stream checkouts while letting in-flight streams finish.
    pub fn mark_mux_goaway(&mut self, id: MuxConnId) -> Option<T> {
        let (remove_now, bucket_slot, pos, updated) = {
            let entry = self.mux_conns.get_mut(id.0)?;
            if entry.state != MuxConnState::Draining {
                entry.state = MuxConnState::Draining;
                self.draining_mux_count += 1;
            }
            let updated = MuxHeapEntry { id, unavailable: true, active_streams: entry.active_streams };
            (entry.active_streams == 0, entry.bucket_slot, entry.bucket_heap_pos, updated)
        };
        if remove_now {
            self.remove_mux_conn(id)
        } else {
            self.reheap_mux_with(id, bucket_slot, pos, updated);
            None
        }
    }
    /// Force-removes a multiplexed connection `id` (e.g. on transport error or reset), cleaning up its idle-list linkage, bucket membership, and any registered `ORIGIN`-coalescing entries.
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
        if let Some(bucket) = self.buckets.get_mut(entry.bucket_slot) {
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
    // ORIGIN coalescing & AltSvcCache integration
    /// Registers additional authoritative `https` origins that an HTTPS multiplexed connection `id` may serve (e.g. from TLS SAN + DNS or an RFC 8336 / RFC 9412 `ORIGIN` frame).
    pub fn register_coalesced_origins(&mut self, id: MuxConnId, origins: &[OriginKey]) -> bool {
        let Some(entry) = self.mux_conns.get_mut(id.0) else {
            return false;
        };
        crate::ret_if!(entry.key.origin().scheme() != b"https", false);
        let (max_per_conn, max_total) = (self.config.max_coalesced_origins_per_conn, self.config.max_total_coalesced_origins);
        for origin in origins {
            crate::brk_if!(entry.coalesced_origins.len() >= max_per_conn || self.total_coalesced_entries >= max_total);
            if origin.scheme() == b"https" && entry.coalesced_origins.insert_with(origin.as_ref_key(), || origin.clone()) {
                Self::insert_coalesce_id_parts(&mut self.coalesce_index, &mut self.coalesce_buckets, origin.as_ref_key(), || origin.clone(), id);
                self.total_coalesced_entries += 1;
            }
        }
        let (bucket_slot, pos, updated) = (entry.bucket_slot, entry.bucket_heap_pos, mux_heap_entry(&self.buckets, id, entry));
        self.reheap_mux_with(id, bucket_slot, pos, updated);
        true
    }
    /// Parses an RFC 8336 (HTTP/2) or RFC 9412 (HTTP/3) `ORIGIN` frame payload and updates the Origin Set for HTTPS multiplexed connection `id`.
    pub fn register_coalesced_origin_frame(&mut self, id: MuxConnId, origin_frame_payload: &[u8]) -> Result<usize, OriginPayloadError> {
        self.register_coalesced_origin_frame_filtered(id, origin_frame_payload, |_, _| true)
    }
    fn register_coalesced_origin_frame_filtered(&mut self, id: MuxConnId, origin_frame_payload: &[u8], mut tls_san_matches: impl FnMut(&[u8], u16) -> bool) -> Result<usize, OriginPayloadError> {
        let Some(entry) = self.mux_conns.get_mut(id.0) else {
            return Ok(0);
        };
        crate::ret_if!(entry.key.origin().scheme() != b"https", Ok(0));
        let (max_per_conn, max_total) = (self.config.max_coalesced_origins_per_conn, self.config.max_total_coalesced_origins);
        let cap = max_per_conn.saturating_sub(entry.coalesced_origins.len()).min(max_total.saturating_sub(self.total_coalesced_entries));
        // Parse the entire ORIGIN frame payload in a single pass, staging borrowed OriginKeyRef entries
        // on the stack (spilling to Vec only if > 64) so truncated frames never partially mutate state.
        let mut stack_refs: [Option<OriginKeyRef<'_>>; 64] = [None; 64];
        let mut stack_len = 0usize;
        let mut heap_refs: Vec<OriginKeyRef<'_>> = Vec::new();
        for item in OriginPayloadIter::new(origin_frame_payload) {
            let raw = item?;
            if cap > 0
                && let Some(origin_ref) = parse_ascii_origin_ref(raw)
                && origin_ref.port() != 0
            {
                if stack_len < stack_refs.len() {
                    stack_refs[stack_len] = Some(origin_ref);
                    stack_len += 1;
                } else {
                    heap_refs.push(origin_ref);
                }
            }
        }
        entry.origin_set_initialized = true;
        let (mut remaining, mut added) = (cap, 0usize);
        for origin_ref in stack_refs[..stack_len].iter().flatten().copied().chain(heap_refs) {
            crate::brk_if!(remaining == 0);
            if !tls_san_matches(origin_ref.host(), origin_ref.port()) {
                continue;
            }
            if let Some(inserted) = entry.coalesced_origins.insert_ref(origin_ref) {
                Self::insert_coalesce_id_parts(&mut self.coalesce_index, &mut self.coalesce_buckets, inserted.as_ref_key(), || inserted.clone(), id);
                self.total_coalesced_entries += 1;
                added += 1;
                remaining -= 1;
            }
        }
        let (bucket_slot, pos, updated) = (entry.bucket_slot, entry.bucket_heap_pos, mux_heap_entry(&self.buckets, id, entry));
        self.reheap_mux_with(id, bucket_slot, pos, updated);
        Ok(added)
    }
    fn try_acquire_alt_svc(&mut self, base_key: &PoolKey, alt: &CachedAltSvc, now_secs: u64, reserve_dial: bool) -> Result<Option<AltSvcPoolDecision>, PoolError> {
        let eff_host = alt.effective_host(base_key.origin().host());
        let mut alt_key = PoolKey::new(base_key.origin().scheme(), eff_host, alt.port).with_sni(base_key.effective_sni()).with_alpn(&alt.protocol_id).with_tls_context_id(base_key.tls_context_id());
        if let Some(proxy) = base_key.proxy() {
            alt_key = alt_key.with_proxy(proxy);
        }
        let mut evicted = Vec::new();
        match self.acquire_mux_stream_with_liveness_inner(&alt_key, now_secs, |_| MuxLiveness::Alive, &mut evicted, reserve_dial) {
            Ok(MuxAcquireOutcome::Reused { id, active_streams, max_streams }) => Ok(Some(AltSvcPoolDecision::AltSvcReused { id, target_key: alt_key, active_streams, max_streams })),
            Ok(MuxAcquireOutcome::NeedNew) => Ok(Some(AltSvcPoolDecision::AltSvcNeedNew { target_key: alt_key })),
            Err(PoolError::OriginLimitReached) => Ok(None),
            Err(e) => Err(e),
        }
    }
    /// Selects and acquires a multiplexed stream slot for `base_key` using integrated `ORIGIN` coalescing/suppression and [`AltSvcCache`] lookup:
    pub fn select_and_acquire_mux(&mut self, base_key: &PoolKey, alt_svc: &AltSvcCache, preferred_protocols: &[&[u8]], now_secs: u64) -> Result<AltSvcPoolDecision, PoolError> {
        self.select_and_acquire_mux_inner(base_key, alt_svc, preferred_protocols, now_secs, true)
    }
    fn select_and_acquire_mux_inner(&mut self, base_key: &PoolKey, alt_svc: &AltSvcCache, preferred_protocols: &[&[u8]], now_secs: u64, reserve_dial: bool) -> Result<AltSvcPoolDecision, PoolError> {
        crate::bail_if!(self.draining, PoolError::Draining);
        let base_slot = self.evict_expired_mux_in_slot(base_key.as_ref_key(), now_secs);
        let existing_id = base_slot.and_then(|s| self.select_mux_in_slot(s, base_key.origin()));
        let (best_alt, mut alt_attempted) = (alt_svc.best_alternative(base_key.origin(), preferred_protocols, now_secs), false);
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
                if let Some(dec) = self.try_acquire_alt_svc(base_key, alt, now_secs, reserve_dial)? {
                    return Ok(dec);
                }
            }
        }
        if let Some(id) = existing_id
            && self.mux_conns.get(id.0).is_some_and(|e| coalesced_sni_compatible(base_key, &e.key))
            && let Some((active_streams, max_streams)) = self.checkout_mux_stream_by_id(id, now_secs)
        {
            return Ok(AltSvcPoolDecision::OriginReused { id, active_streams, max_streams });
        }
        while let Some(id) = self.find_coalesced_mux(base_key) {
            match self.try_checkout_mux_entry(id, now_secs, |_| true) {
                Ok((active_streams, max_streams)) => {
                    let via_key = self.mux_conns.get(id.0).map_or_else(|| base_key.clone(), |e| e.key.clone());
                    return Ok(AltSvcPoolDecision::Coalesced { id, via_key, active_streams, max_streams });
                }
                Err(false) => {
                    let _ = self.remove_mux_conn(id);
                }
                Err(true) => {
                    if self.mux_conns.get(id.0).is_some_and(|e| self.is_lifetime_expired(e.created_at, now_secs)) {
                        let _ = self.mark_mux_goaway(id);
                    } else {
                        break;
                    }
                }
            }
        }
        if !alt_attempted
            && let Some(alt) = best_alt
            && let Some(dec) = self.try_acquire_alt_svc(base_key, alt, now_secs, reserve_dial)?
        {
            return Ok(dec);
        }
        if reserve_dial {
            self.reserve_mux_dial_slot(base_key, base_slot)?;
        } else {
            self.check_mux_dial_capacity(base_slot)?;
        }
        Ok(AltSvcPoolDecision::OriginNeedNew { target_key: base_key.clone() })
    }
    /// Reports a failed dial or handshake to an `Alt-Svc` target selected by [`Self::select_and_acquire_mux`]: releases the pending dial slot on `failed_key` and records exponential backoff in `alt_svc`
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
    /// Initiates graceful drain, returning both immediately drained connections and any queued singleflight dial [`Waker`]s so callers can wake and drop outside locks.
    pub fn start_drain_taking_wakers(&mut self) -> (Vec<T>, Vec<Waker>) {
        self.draining = true;
        let mut out = Vec::with_capacity(self.total_idle);
        while let Some(head) = self.global_idle.head() {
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
        let mut wakers = Vec::new();
        let slots: Vec<u32> = self.bucket_index.vals.iter().copied().filter(|&s| s != u32::MAX).collect();
        for slot in slots {
            if let Some(bucket) = self.buckets.get_mut(slot)
                && !bucket.dial_wakers.is_empty()
            {
                wakers.append(&mut bucket.dial_wakers);
            }
        }
        (out, wakers)
    }
    /// Initiates graceful drain: rejects future acquisitions, drains and returns all currently idle exclusive and idle multiplexed connections, and transitions any active multiplexed connections
    pub fn start_drain(&mut self) -> Vec<T> {
        let (out, wakers) = self.start_drain_taking_wakers();
        wakers.into_iter().for_each(Waker::wake);
        out
    }
}

/// Liveness classification for an existing multiplexed connection during stream checkout.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MuxLiveness {
    /// Connection is healthy and may accept new streams.
    Alive,
    /// Connection has received `GOAWAY` or is draining: keep in-flight streams alive, disallow new streams.
    Draining,
    /// Connection is closed/dead and should be evicted immediately.
    Dead,
}

/// Result of a single non-blocking acquisition step on [`MuxClientPoolCore`].
#[derive(Debug)]
pub enum MuxPollStep<C> {
    /// Reused an existing live multiplexed connection.
    Reused(MuxConnId, C),
    /// Caller won the singleflight slot and must establish a new connection.
    StartDial,
    /// Another dial is already in flight and the caller's waker has been registered.
    Pending,
}

/// Parses an `https://host[:port]` ASCII origin string into `(host, port)` for TLS SAN verification.
#[inline]
pub fn parse_https_origin_host_port(raw: &[u8]) -> Option<(&[u8], u16)> {
    let oref = parse_ascii_origin_ref(raw)?;
    Some((oref.host(), oref.port()))
}
/// Returns `true` if a coalesced connection keyed by `cand` is SNI-compatible with a request for `req`.
#[inline]
pub fn coalesced_sni_compatible(req: &PoolKey, cand: &PoolKey) -> bool {
    req.sni().is_none_or(|s| cand.effective_sni().eq_ignore_ascii_case(s)) && cand.sni().is_none_or(|s| s.eq_ignore_ascii_case(cand.origin().host()) || req.effective_sni().eq_ignore_ascii_case(s))
}

/// Shared `#![no_std]` multiplexed async client pool state unifying HTTP/2 and HTTP/3 pools
/// (singleflight `Waker` coalescing, `GOAWAY`-safe liveness, `Alt-Svc` upgrades, `ORIGIN` SAN filtering, and lock-free wake/drop handoff).
#[derive(Debug)]
pub struct MuxClientPoolCore<C> {
    pool: ConnectionPool<C>,
    alt_svc: AltSvcCache,
    idle_timeout_secs: u64,
}
impl<C> MuxClientPoolCore<C> {
    /// Creates a new [`MuxClientPoolCore`] with the given pool and `Alt-Svc` cache configurations.
    #[inline]
    pub fn new(pool_config: PoolConfig, alt_svc_config: AltSvcCacheConfig) -> Self {
        let idle_timeout_secs = pool_config.idle_timeout_secs;
        Self { pool: ConnectionPool::new(pool_config), alt_svc: AltSvcCache::new(alt_svc_config), idle_timeout_secs }
    }
    /// Returns the configured idle timeout in seconds.
    #[inline]
    pub const fn idle_timeout_secs(&self) -> u64 {
        self.idle_timeout_secs
    }
    /// Returns the configured maximum connection lifetime in seconds (`0` = unlimited).
    #[inline]
    pub const fn max_lifetime_secs(&self) -> u64 {
        self.pool.config.max_lifetime_secs
    }
    /// Ingests an RFC 7838 `Alt-Svc` header value for `origin` at `now_secs`.
    #[inline]
    pub fn record_alt_svc(&mut self, origin: &OriginKey, raw_header: &[u8], now_secs: u64) -> Result<(), AltSvcError> {
        self.alt_svc.ingest_header(origin, raw_header, now_secs)
    }
    /// Records a dial/handshake failure for an `Alt-Svc` alternative at `now_secs`.
    #[inline]
    pub fn report_alt_svc_failure(&mut self, origin: &OriginKey, failed_key: &PoolKey, now_secs: u64) -> u64 {
        self.pool.report_alt_svc_failure(origin, failed_key, &mut self.alt_svc, now_secs)
    }
    /// Filters an RFC 8336 / RFC 9412 `ORIGIN` frame payload by `tls_san_matches(host, port)` and registers verified `https` origins on `id` in a single pass without staging allocations.
    #[inline]
    pub fn register_coalesced_origin_frame(&mut self, id: MuxConnId, origin_frame_payload: &[u8], tls_san_matches: impl FnMut(&[u8], u16) -> bool) -> Result<usize, OriginPayloadError> {
        self.pool.register_coalesced_origin_frame_filtered(id, origin_frame_payload, tls_san_matches)
    }
    /// Finds a non-draining HTTPS multiplexed connection coalesced for `key`, strictly enforcing SNI compatibility.
    #[inline]
    pub fn find_coalesced_mux(&self, key: &PoolKey) -> Option<MuxConnId> {
        self.pool.find_coalesced_mux(key)
    }
    /// Selects or acquires a multiplexed connection for `base_key` without reserving a dial slot on `NeedNew` so callers can subsequently invoke `acquire_or_dial` without leaking slots.
    #[inline]
    pub fn select_target(&mut self, base_key: &PoolKey, preferred_protocols: &[&[u8]], now_secs: u64) -> Result<AltSvcPoolDecision, PoolError> {
        self.pool.select_and_acquire_mux_inner(base_key, &self.alt_svc, preferred_protocols, now_secs, false)
    }
    /// Releases one active stream slot on `id`, returning any drained connection for lock-free drop.
    #[inline]
    pub fn release_stream(&mut self, id: MuxConnId, now_secs: u64) -> Option<C> {
        match self.pool.release_mux_stream(id, now_secs) {
            MuxReleaseOutcome::Drained(c) => Some(c),
            _ => None,
        }
    }
    /// Marks connection `id` as draining upon receiving `GOAWAY`, returning it if no streams remain active.
    #[inline]
    pub fn mark_goaway(&mut self, id: MuxConnId) -> Option<C> {
        self.pool.mark_mux_goaway(id)
    }
    /// Removes multiplexed connection `id` from the pool and returns it if present.
    #[inline]
    pub fn remove_mux_conn(&mut self, id: MuxConnId) -> Option<C> {
        self.pool.remove_mux_conn(id)
    }
    /// Updates the advertised maximum concurrent streams limit for pooled connection `id`.
    #[inline]
    pub fn update_mux_max_streams(&mut self, id: MuxConnId, max_streams: usize) -> bool {
        self.pool.update_mux_max_streams(id, max_streams)
    }
    /// Transitions the pool into graceful draining mode, returning drained idle connections and dial wakers for lock-free drop/wake.
    #[inline]
    pub fn start_drain_taking_wakers(&mut self) -> (Vec<C>, Vec<Waker>) {
        self.pool.start_drain_taking_wakers()
    }
    /// Returns `true` when the pool is draining and has no remaining active, idle, or in-flight connections.
    #[inline]
    pub fn is_drained(&self) -> bool {
        self.pool.is_drained()
    }
    /// Evicts expired idle connections at `now_secs` and returns them for lock-free closure.
    #[inline]
    pub fn evict_expired(&mut self, now_secs: u64) -> Vec<C> {
        self.pool.evict_expired(now_secs)
    }
    /// Returns a snapshot of multiplexed connection pool statistics.
    #[inline]
    pub fn mux_stats(&self) -> MuxPoolStats {
        self.pool.mux_stats()
    }
    /// Cancels an in-flight dial for `key`, returning collected singleflight wakers to wake outside the mutex.
    #[inline]
    pub fn cancel_dial_taking_wakers(&mut self, key: &PoolKey) -> Vec<Waker> {
        self.pool.cancel_dial_taking_wakers(key).1
    }
}
impl<C: Clone> MuxClientPoolCore<C> {
    /// Performs one non-blocking acquisition or singleflight-registration step for `key`, pushing any evicted dead/idle-draining connections into `evicted` for lock-free drop.
    pub fn poll_acquire_step(&mut self, key: &PoolKey, now_secs: u64, waker: &Waker, joined: &mut bool, mut liveness: impl FnMut(&mut C) -> MuxLiveness, evicted: &mut Vec<C>) -> Result<MuxPollStep<C>, PoolError> {
        match self.pool.acquire_mux_stream_with_liveness_inner(key, now_secs, &mut liveness, evicted, false) {
            Ok(MuxAcquireOutcome::Reused { id, .. }) => {
                if let Some(conn) = self.pool.mux_conn(id).cloned() {
                    return Ok(MuxPollStep::Reused(id, conn));
                }
                if let MuxReleaseOutcome::Drained(c) = self.pool.release_mux_stream(id, now_secs) {
                    evicted.push(c);
                }
            }
            Ok(MuxAcquireOutcome::NeedNew) | Err(PoolError::OriginLimitReached) => {}
            Err(e) => return Err(e),
        }
        if *joined && self.pool.register_dial_waker_ref(key.as_ref_key(), waker) {
            return Ok(MuxPollStep::Pending);
        }
        *joined = false;
        match self.pool.begin_dial_with_waker(key, waker) {
            Ok(DialOutcome::StartDial) => Ok(MuxPollStep::StartDial),
            Ok(DialOutcome::JoinInFlight { .. }) => {
                *joined = true;
                Ok(MuxPollStep::Pending)
            }
            Err(e) => Err(e),
        }
    }
    /// Completes an in-flight dial, returning `(Result<(MuxConnId, C), PoolError>, wakers_to_wake, evicted_or_returned_conn)` for lock-free wake and drop.
    pub fn finish_dial_taking_wakers(&mut self, key: &PoolKey, conn: C, max_streams: usize, now_secs: u64) -> MuxFinishDialOutcome<C> {
        let conn_clone = conn.clone();
        let (res, wakers) = self.pool.finish_dial_taking_wakers(key, conn, max_streams.max(1), 1, now_secs);
        match res {
            Ok(out) => (Ok((out.id, conn_clone)), wakers, out.evicted_idle),
            Err(returned) => {
                let err = if self.pool.draining { PoolError::Draining } else { PoolError::OriginLimitReached };
                (Err(err), wakers, Some(returned))
            }
        }
    }
}
/// Return tuple of [`MuxClientPoolCore::finish_dial_taking_wakers`]: `(result, wakers_to_wake, evicted_or_returned_conn)`.
pub type MuxFinishDialOutcome<C> = (Result<(MuxConnId, C), PoolError>, Vec<Waker>, Option<C>);
