//! Async HTTP/2 client connection pool ([`TokioH2ClientPool`]) with singleflight dialing, `Alt-Svc`, and `ORIGIN` coalescing.

use super::stream::{TokioH2ControlEvent, TokioH2ControlEvents, TokioH2Handle};
use alloc::vec::Vec;
use core::{fmt, future::Future, task::Poll};
use marbhttp_header_secure::{
    altsvc::{AltSvcCacheConfig, AltSvcError, OriginKey},
    binary_http::OriginPayloadError,
    pool::{parse_https_origin_host_port, AltSvcPoolDecision, MuxClientPoolCore, MuxConnId, MuxLiveness, MuxPollStep, MuxPoolStats, PoolConfig, PoolError, PoolKey},
};
use std::sync::{Mutex, MutexGuard};

/// Error returned by [`TokioH2ClientPool`] operations.
#[non_exhaustive]
#[derive(Debug)]
pub enum TokioH2PoolError<E> {
    /// Pool admission, capacity, or draining error from [`marbhttp_header_secure::pool::ConnectionPool`].
    Pool(PoolError),
    /// Transport/handshake dial error returned by the caller's dial closure.
    Dial(E),
}

impl<E: fmt::Display> fmt::Display for TokioH2PoolError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Pool(e) => write!(f, "H2 pool error: {e}"),
            Self::Dial(e) => write!(f, "H2 dial error: {e}"),
        }
    }
}

impl<E: core::error::Error + 'static> core::error::Error for TokioH2PoolError<E> {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Pool(e) => Some(e),
            Self::Dial(e) => Some(e),
        }
    }
}

struct TokioH2PoolInner<C> {
    core: MuxClientPoolCore<C>,
    epoch: std::time::Instant,
}

impl<C> TokioH2PoolInner<C> {
    #[inline]
    fn now_secs(&self) -> u64 {
        self.epoch.elapsed().as_secs()
    }
}

struct H2DialGuard<'a, C> {
    inner: &'a Mutex<TokioH2PoolInner<C>>,
    key: &'a PoolKey,
    armed: bool,
}

fn wake_all(wakers: Vec<core::task::Waker>) {
    wakers.into_iter().for_each(core::task::Waker::wake);
}

impl<C> Drop for H2DialGuard<'_, C> {
    fn drop(&mut self) {
        if self.armed {
            wake_all(self.inner.lock().unwrap_or_else(|e| e.into_inner()).core.cancel_dial_taking_wakers(self.key));
        }
    }
}

/// Async HTTP/2 client connection pool integrating [`marbhttp_header_secure::pool::ConnectionPool`]
/// (singleflight [`core::task::Waker`] dial coalescing, multiplexed stream accounting, and liveness checks)
/// with [`marbhttp_header_secure::altsvc::AltSvcCache`] RFC 7838 discovery and failure backoff.
pub struct TokioH2ClientPool<C> {
    inner: Mutex<TokioH2PoolInner<C>>,
}

impl<C> TokioH2ClientPool<C> {
    #[inline]
    fn lock_inner(&self) -> MutexGuard<'_, TokioH2PoolInner<C>> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }
    fn with_now<R>(&self, f: impl FnOnce(&mut MuxClientPoolCore<C>, u64) -> R) -> R {
        let mut g = self.lock_inner();
        let now = g.now_secs();
        f(&mut g.core, now)
    }
    /// Creates a new [`TokioH2ClientPool`] with the given pool and `Alt-Svc` cache configurations.
    #[inline]
    pub fn new(pool_config: PoolConfig, alt_svc_config: AltSvcCacheConfig) -> Self {
        Self { inner: Mutex::new(TokioH2PoolInner { core: MuxClientPoolCore::new(pool_config, alt_svc_config), epoch: std::time::Instant::now() }) }
    }
    /// Returns the configured idle timeout in seconds for pooled connections.
    #[inline]
    pub fn idle_timeout_secs(&self) -> u64 {
        self.lock_inner().core.idle_timeout_secs()
    }
    /// Ingests an RFC 7838 `Alt-Svc` header value or HTTP/2 `ALTSVC` frame payload for `origin`.
    pub fn record_alt_svc(&self, origin: &OriginKey, raw_header: &[u8]) -> Result<(), AltSvcError> {
        self.with_now(|c, now| c.record_alt_svc(origin, raw_header, now))
    }
    /// Records a dial/handshake failure for an `Alt-Svc` alternative, applying exponential backoff and returning the cooldown timestamp.
    pub fn report_alt_svc_failure(&self, origin: &OriginKey, failed_key: &PoolKey) -> u64 {
        self.with_now(|c, now| c.report_alt_svc_failure(origin, failed_key, now))
    }
    /// Parses an RFC 8336 `ORIGIN` frame payload and registers only those `https` origins with a non-zero
    /// port verified by `tls_san_matches(host, port)` against the peer's TLS certificate SANs.
    ///
    /// Unverified, non-`https`, or zero-port origins are excluded so an `ORIGIN` frame can never break TLS origin isolation.
    pub fn register_coalesced_origin_frame<F>(&self, id: MuxConnId, origin_frame_payload: &[u8], mut tls_san_matches: F) -> Result<usize, OriginPayloadError>
    where
        F: FnMut(&[u8], u16) -> bool,
    {
        self.lock_inner().core.register_coalesced_origin_frame(id, origin_frame_payload, |host, port| port != 0 && tls_san_matches(host, port))
    }
    /// Finds a non-draining HTTPS multiplexed connection coalesced for `key` via RFC 8336 `ORIGIN`,
    /// enforcing SNI/origin compatibility so coalescing never crosses mismatched TLS SNI contexts.
    pub fn find_coalesced_mux(&self, key: &PoolKey) -> Option<MuxConnId> {
        self.lock_inner().core.find_coalesced_mux(key)
    }
    /// Selects or acquires a multiplexed connection for `base_key`, consulting `Alt-Svc` upgrades and `ORIGIN` coalescing.
    pub fn select_target(&self, base_key: &PoolKey, preferred_protocols: &[&[u8]]) -> Result<AltSvcPoolDecision, PoolError> {
        self.with_now(|c, now| c.select_target(base_key, preferred_protocols, now))
    }
    /// Releases one active stream slot on multiplexed connection `id`, dropping any drained connection outside the pool lock.
    pub fn release_stream(&self, id: MuxConnId) {
        drop(self.with_now(|c, now| c.release_stream(id, now)));
    }
    /// Marks connection `id` as draining upon receiving `GOAWAY`, returning it if no streams remain active.
    pub fn mark_goaway(&self, id: MuxConnId) -> Option<C> {
        self.lock_inner().core.mark_goaway(id)
    }
    /// Removes multiplexed connection `id` from the pool and returns it if present.
    pub fn remove_mux_conn(&self, id: MuxConnId) -> Option<C> {
        self.lock_inner().core.remove_mux_conn(id)
    }
    /// Updates the advertised maximum concurrent streams limit for pooled multiplexed connection `id`.
    pub fn update_mux_max_streams(&self, id: MuxConnId, max_streams: usize) -> bool {
        self.lock_inner().core.update_mux_max_streams(id, max_streams)
    }
    /// Applies a live [`TokioH2ControlEvent`] for pooled connection `id` (associated with `origin`),
    /// dynamically updating `MAX_CONCURRENT_STREAMS` concurrency limits, verifying and registering RFC 8336
    /// `ORIGIN` coalescing entries via `tls_san_matches`, recording RFC 7838 `ALTSVC` discoveries, and
    /// marking `GOAWAY`-draining connections.
    pub fn apply_control_event<F>(&self, id: MuxConnId, origin: &OriginKey, event: &TokioH2ControlEvent, tls_san_matches: F)
    where
        F: FnMut(&[u8], u16) -> bool,
    {
        match event {
            TokioH2ControlEvent::Settings(s) => {
                if let Some(mcs) = s.max_concurrent_streams {
                    let _ = self.update_mux_max_streams(id, mcs as usize);
                }
            }
            TokioH2ControlEvent::Origin { payload } => {
                let _ = self.register_coalesced_origin_frame(id, payload, tls_san_matches);
            }
            TokioH2ControlEvent::AltSvc { stream_id, origin: ev_origin, field_value } => {
                if *stream_id != 0 {
                    let _ = self.record_alt_svc(origin, field_value);
                } else if let Some(parsed) = parse_altsvc_origin_key(ev_origin) {
                    let _ = self.record_alt_svc(&parsed, field_value);
                }
            }
            TokioH2ControlEvent::GoAway { .. } => {
                drop(self.mark_goaway(id));
            }
        }
    }
    /// Synchronizes live peer `SETTINGS`, `ORIGIN`, `ALTSVC`, and `GOAWAY` events from a split
    /// [`TokioH2Handle`] into this pool until the connection closes, immediately applying any
    /// already-received peer `SETTINGS` snapshot to avoid startup races.
    pub async fn sync_control_events<F>(&self, id: MuxConnId, origin: OriginKey, handle: &TokioH2Handle, events: &mut TokioH2ControlEvents, mut tls_san_matches: F)
    where
        F: FnMut(&[u8], u16) -> bool,
    {
        if let Some(mcs) = handle.remote_max_concurrent_streams() {
            let _ = self.update_mux_max_streams(id, mcs as usize);
        }
        while let Some(ev) = events.recv().await {
            self.apply_control_event(id, &origin, &ev, &mut tls_san_matches);
        }
    }
    /// Transitions the pool into graceful draining mode and returns all immediately idle connections.
    pub fn start_drain(&self) -> Vec<C> {
        let (drained, wakers) = self.lock_inner().core.start_drain_taking_wakers();
        wake_all(wakers);
        drained
    }
    /// Returns `true` when the pool is draining and has no remaining active, idle, or in-flight connections.
    pub fn is_drained(&self) -> bool {
        self.lock_inner().core.is_drained()
    }
    /// Evicts expired idle connections and returns them for clean closure outside the pool lock.
    pub fn evict_expired(&self) -> Vec<C> {
        self.with_now(|c, now| c.evict_expired(now))
    }
    /// Returns a snapshot of multiplexed connection pool statistics.
    pub fn mux_stats(&self) -> MuxPoolStats {
        self.lock_inner().core.mux_stats()
    }
}

impl<C: Clone> TokioH2ClientPool<C> {
    /// Constructs a security-isolated [`PoolKey`] carrying explicit origin, optional TLS SNI override, and TLS context ID.
    #[inline]
    pub fn pool_key(origin: OriginKey, sni: Option<&[u8]>, tls_context_id: u64) -> PoolKey {
        let key = PoolKey::from_origin(origin).with_tls_context_id(tls_context_id);
        match sni {
            Some(s) => key.with_sni(s),
            None => key,
        }
    }
    /// Acquires a stream slot on an alive pooled H2 connection for `key`, classifying connection health with
    /// [`MuxLiveness`] (`Alive`, `Draining`, or `Dead`) so `GOAWAY`-draining connections are preserved for
    /// in-flight streams while new requests dial a fresh connection.
    pub async fn acquire_or_dial_with_liveness<E, F, Fut>(&self, key: &PoolKey, max_streams: usize, mut liveness: impl FnMut(&mut C) -> MuxLiveness, dial: F) -> Result<(MuxConnId, C), TokioH2PoolError<E>>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<C, E>>,
    {
        let mut joined = false;
        let reused = core::future::poll_fn(|cx| {
            let mut evicted = Vec::new();
            let poll = {
                let mut g = self.lock_inner();
                let now = g.now_secs();
                match g.core.poll_acquire_step(key, now, cx.waker(), &mut joined, &mut liveness, &mut evicted) {
                    Ok(MuxPollStep::Reused(id, conn)) => Poll::Ready(Ok(Some((id, conn)))),
                    Ok(MuxPollStep::StartDial) => Poll::Ready(Ok(None)),
                    Ok(MuxPollStep::Pending) => Poll::Pending,
                    Err(e) => Poll::Ready(Err(e)),
                }
            };
            drop(evicted);
            poll
        })
        .await
        .map_err(TokioH2PoolError::Pool)?;
        if let Some(pair) = reused {
            return Ok(pair);
        }
        let mut guard = H2DialGuard { inner: &self.inner, key, armed: true };
        let conn = dial().await.map_err(TokioH2PoolError::Dial)?;
        guard.armed = false;
        let (res, wakers, evicted) = self.with_now(|c, now| c.finish_dial_taking_wakers(key, conn, max_streams, now));
        wake_all(wakers);
        drop(evicted);
        res.map_err(TokioH2PoolError::Pool)
    }
    /// Acquires a stream slot on an alive pooled H2 connection for `key`, or coalesces concurrent callers
    /// behind a singleflight async dial using [`marbhttp_header_secure::pool::ConnectionPool::begin_dial_with_waker`].
    pub async fn acquire_or_dial<E, F, Fut>(&self, key: &PoolKey, max_streams: usize, mut is_alive: impl FnMut(&mut C) -> bool, dial: F) -> Result<(MuxConnId, C), TokioH2PoolError<E>>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<C, E>>,
    {
        self.acquire_or_dial_with_liveness(key, max_streams, |c| if is_alive(c) { MuxLiveness::Alive } else { MuxLiveness::Dead }, dial).await
    }
}

impl TokioH2ClientPool<TokioH2Handle> {
    /// Acquires a stream slot on an alive [`TokioH2Handle`] for `key`, using [`TokioH2Handle::liveness`]
    /// so `GOAWAY`-draining handles are transitioned to [`MuxLiveness::Draining`] instead of evicted as dead,
    /// and syncing live peer `SETTINGS_MAX_CONCURRENT_STREAMS` when already advertised.
    pub async fn acquire_or_dial_h2<E, F, Fut>(&self, key: &PoolKey, max_streams: usize, dial: F) -> Result<(MuxConnId, TokioH2Handle), TokioH2PoolError<E>>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<TokioH2Handle, E>>,
    {
        let (id, handle) = self.acquire_or_dial_with_liveness(key, max_streams, |h| h.liveness(), dial).await?;
        if let Some(mcs) = handle.remote_max_concurrent_streams() {
            let _ = self.update_mux_max_streams(id, mcs as usize);
        }
        Ok((id, handle))
    }
}

fn parse_altsvc_origin_key(raw: &[u8]) -> Option<OriginKey> {
    if let Some((host, port)) = parse_https_origin_host_port(raw) {
        return (port != 0).then(|| OriginKey::new(b"https", host, port));
    }
    let rest = raw.strip_prefix(b"http://")?;
    if rest.is_empty() || rest.contains(&b'/') || rest.contains(&b'?') || rest.contains(&b'#') || rest.contains(&b'@') {
        return None;
    }
    let (host, port) = if let Some(after_open) = rest.strip_prefix(b"[") {
        let close = after_open.iter().position(|&b| b == b']')?;
        let host = &rest[..close + 2];
        let tail = &after_open[close + 1..];
        let port = if tail.is_empty() { 80u16 } else { core::str::from_utf8(tail.strip_prefix(b":")?).ok()?.parse::<u16>().ok()? };
        (host, port)
    } else if let Some(colon) = rest.iter().rposition(|&b| b == b':') {
        let (host, port_b) = (&rest[..colon], &rest[colon + 1..]);
        let port = core::str::from_utf8(port_b).ok()?.parse::<u16>().ok()?;
        (host, port)
    } else {
        (rest, 80u16)
    };
    (!host.is_empty() && port != 0).then(|| OriginKey::new(b"http", host, port))
}
