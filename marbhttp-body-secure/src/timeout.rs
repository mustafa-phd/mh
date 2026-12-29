//! Slow-body / trickle-read timeout guards defending against Slowloris and R-U-Dead-Yet? (RUDY) attacks.
//!
//! Works in `#![no_std]` via the injectable [`BodyClock`] trait, with `StdMonotonicClock` provided under the `std` feature.
//!
//! ```rust
//! use core::time::Duration;
//! use marbhttp_body_secure::timeout::{BodyTimeoutConfig, BodyTimeoutError, BodyTimeoutGuard};
//!
//! let cfg = BodyTimeoutConfig::new()
//!     .with_idle_timeout(Some(Duration::from_secs(5)))
//!     .with_total_deadline(Some(Duration::from_secs(30)))
//!     .with_min_bytes_per_sec(100)
//!     .with_throughput_grace(Duration::from_secs(2));
//! let mut guard = BodyTimeoutGuard::new(cfg);
//! assert_eq!(guard.record_progress(512, Duration::from_secs(0)), Ok(()));
//! assert_eq!(guard.record_progress(512, Duration::from_secs(4)), Ok(()));
//! assert_eq!(guard.check(Duration::from_secs(10)), Err(BodyTimeoutError::IdleTimeout));
//! ```

use core::fmt;
use core::time::Duration;

use marbhttp_body::{Body, BodyFrame, SizeHint};

use crate::SecureBodyConfig;

/// Monotonic clock source for [`BodyTimeoutGuard`] and [`TimeoutBody`].
///
/// Implementations must return non-decreasing [`Duration`] values measured from a fixed epoch.
pub trait BodyClock {
    /// Returns the monotonic elapsed duration since the clock's epoch.
    fn now(&self) -> Duration;
}

impl<C: BodyClock + ?Sized> BodyClock for &C {
    #[inline(always)]
    fn now(&self) -> Duration {
        (**self).now()
    }
}

/// Monotonic [`BodyClock`] backed by [`std::time::Instant`].
#[cfg(feature = "std")]
#[derive(Clone, Copy, Debug)]
pub struct StdMonotonicClock {
    origin: std::time::Instant,
}

#[cfg(feature = "std")]
impl StdMonotonicClock {
    /// Creates a new monotonic clock anchored at `Instant::now()`.
    #[inline]
    pub fn new() -> Self {
        Self { origin: std::time::Instant::now() }
    }
}

#[cfg(feature = "std")]
impl Default for StdMonotonicClock {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(feature = "std")]
impl BodyClock for StdMonotonicClock {
    #[inline]
    fn now(&self) -> Duration {
        self.origin.elapsed()
    }
}

marbhttp_body::define_body_error!(
    #[doc = "Errors returned by [`BodyTimeoutGuard`] and [`TimeoutBody`] when a slow-body or trickle-read policy is violated."]
    BodyTimeoutError {
        IdleTimeout => "body read exceeded idle timeout without progress",
        TotalDeadlineExceeded => "body read exceeded total deadline",
        ThroughputTooLow => "body read throughput fell below minimum bytes per second",
    }
);

marbhttp_body::define_config_builders!(
    #[doc = "Slow-body and trickle-read protection policy enforcing idle timeouts, total deadlines, and minimum throughput."]
    BodyTimeoutConfig {
        idle_timeout: Option<Duration> = Some(Duration::from_secs(15)) => with_idle_timeout : "Maximum time allowed between consecutive progress events with non-zero bytes (default: 15 seconds).",
        total_deadline: Option<Duration> = Some(Duration::from_secs(60)) => with_total_deadline : "Maximum total wall-clock time allowed for receiving the entire body (default: 60 seconds).",
        min_bytes_per_sec: u64 = 1024 => with_min_bytes_per_sec : "Minimum average throughput in bytes per second enforced after `throughput_grace` (`0` disables; default: 1024 B/s).",
        throughput_grace: Duration = Duration::from_secs(5) => with_throughput_grace : "Initial grace period before `min_bytes_per_sec` is enforced (default: 5 seconds).",
    }
);

impl BodyTimeoutConfig {
    /// Creates a configuration with all timeout and throughput checks disabled.
    #[inline(always)]
    pub const fn disabled() -> Self {
        Self { idle_timeout: None, total_deadline: None, min_bytes_per_sec: 0, throughput_grace: Duration::ZERO }
    }

    #[inline(always)]
    const fn is_disabled(&self) -> bool {
        self.idle_timeout.is_none() && self.total_deadline.is_none() && self.min_bytes_per_sec == 0
    }
}

const MAX_FAST_SECS: u64 = 18_446_744_072;
const SLOW_NS: u64 = u64::MAX - 1;
const UNINIT_NS: u64 = u64::MAX;

#[inline(always)]
const fn duration_to_fast_ns(d: Duration) -> Option<u64> {
    if d.as_secs() <= MAX_FAST_SECS {
        Some(d.as_secs() * 1_000_000_000 + d.subsec_nanos() as u64)
    } else {
        None
    }
}

#[inline(always)]
const fn opt_duration_to_limit_ns(d: Option<Duration>) -> u64 {
    match d {
        Some(v) => match duration_to_fast_ns(v) {
            Some(ns) => ns,
            None => u64::MAX,
        },
        None => u64::MAX,
    }
}

/// Stateful, zero-allocation guard enforcing [`BodyTimeoutConfig`] against slow-body and trickle-read attacks.
///
/// Once a timeout or throughput violation triggers, the error is latched so subsequent calls immediately return
/// the same [`BodyTimeoutError`] until [`Self::reset`] is called.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BodyTimeoutGuard {
    config: BodyTimeoutConfig,
    started_ns: u64,
    last_progress_ns: u64,
    idle_timeout_ns: u64,
    total_deadline_ns: u64,
    idle_deadline_ns: u64,
    min_deadline_ns: u64,
    grace_end_ns: u64,
    started_at: Option<Duration>,
    last_progress_at: Option<Duration>,
    bytes_received: u64,
    latched: Option<BodyTimeoutError>,
}

impl BodyTimeoutGuard {
    /// Creates a new timeout guard enforcing `config`.
    #[inline(always)]
    pub const fn new(config: BodyTimeoutConfig) -> Self {
        Self {
            config,
            started_ns: UNINIT_NS,
            last_progress_ns: UNINIT_NS,
            idle_timeout_ns: opt_duration_to_limit_ns(config.idle_timeout),
            total_deadline_ns: u64::MAX,
            idle_deadline_ns: u64::MAX,
            min_deadline_ns: u64::MAX,
            grace_end_ns: u64::MAX,
            started_at: None,
            last_progress_at: None,
            bytes_received: 0,
            latched: None,
        }
    }

    /// Returns a copy of the guard's [`BodyTimeoutConfig`].
    #[inline(always)]
    pub const fn config(&self) -> BodyTimeoutConfig {
        self.config
    }

    /// Returns cumulative body bytes recorded so far.
    #[inline(always)]
    pub const fn bytes_received(&self) -> u64 {
        self.bytes_received
    }

    /// Returns the latched [`BodyTimeoutError`] if this guard has previously rejected the stream.
    #[inline(always)]
    pub const fn latched_error(&self) -> Option<BodyTimeoutError> {
        self.latched
    }

    /// Resets timestamps, byte counters, and any latched error while preserving configuration.
    #[inline(always)]
    pub fn reset(&mut self) {
        *self = Self::new(self.config);
    }

    #[cold]
    #[inline(never)]
    fn fail(&mut self, err: BodyTimeoutError) -> Result<(), BodyTimeoutError> {
        self.latched = Some(err);
        Err(err)
    }

    #[cold]
    #[inline(never)]
    fn fail_deadline_fast(&mut self, now_ns: u64) -> Result<(), BodyTimeoutError> {
        if now_ns > self.total_deadline_ns {
            self.fail(BodyTimeoutError::TotalDeadlineExceeded)
        } else {
            self.fail(BodyTimeoutError::IdleTimeout)
        }
    }

    #[inline]
    fn init_fast(&mut self, now_ns: u64) {
        self.started_ns = now_ns;
        self.last_progress_ns = now_ns;
        let total_lim = opt_duration_to_limit_ns(self.config.total_deadline);
        self.total_deadline_ns = now_ns.saturating_add(total_lim);
        self.idle_deadline_ns = now_ns.saturating_add(self.idle_timeout_ns);
        self.min_deadline_ns = self.total_deadline_ns.min(self.idle_deadline_ns);
        self.grace_end_ns = if self.config.min_bytes_per_sec == 0 {
            u64::MAX
        } else {
            match duration_to_fast_ns(self.config.throughput_grace) {
                Some(g) => now_ns.saturating_add(g),
                None => u64::MAX,
            }
        };
    }

    #[cold]
    #[inline(never)]
    fn transition_to_slow(&mut self) {
        if self.started_ns < SLOW_NS {
            self.started_at = Some(Duration::from_nanos(self.started_ns));
            self.last_progress_at = Some(Duration::from_nanos(self.last_progress_ns));
            self.started_ns = SLOW_NS;
        } else if self.started_ns == UNINIT_NS {
            self.started_ns = SLOW_NS;
        }
    }

    #[cold]
    #[inline(never)]
    fn check_throughput_u128(&mut self, total_elapsed: Duration) -> Result<(), BodyTimeoutError> {
        let received_ns = u128::from(self.bytes_received).saturating_mul(1_000_000_000);
        let required_ns = u128::from(self.config.min_bytes_per_sec).saturating_mul(total_elapsed.as_nanos());
        if received_ns < required_ns {
            return self.fail(BodyTimeoutError::ThroughputTooLow);
        }
        Ok(())
    }

    #[cold]
    #[inline(never)]
    fn check_deadlines_slow(&mut self, now: Duration) -> Result<Duration, BodyTimeoutError> {
        self.transition_to_slow();
        let started = *self.started_at.get_or_insert(now);
        let last = *self.last_progress_at.get_or_insert(now);
        let total_elapsed = now.saturating_sub(started);
        if let Some(limit) = self.config.total_deadline
            && total_elapsed > limit
        {
            self.fail(BodyTimeoutError::TotalDeadlineExceeded)?;
        }
        let idle_elapsed = now.saturating_sub(last);
        if let Some(limit) = self.config.idle_timeout
            && idle_elapsed > limit
        {
            self.fail(BodyTimeoutError::IdleTimeout)?;
        }
        Ok(total_elapsed)
    }

    #[cold]
    #[inline(never)]
    fn record_progress_slow(&mut self, bytes: usize, now: Duration) -> Result<(), BodyTimeoutError> {
        let total_elapsed = self.check_deadlines_slow(now)?;
        if bytes > 0 {
            self.bytes_received = self.bytes_received.saturating_add(bytes as u64);
            self.last_progress_at = Some(now);
        }
        let min_bps = self.config.min_bytes_per_sec;
        if min_bps > 0 && total_elapsed > self.config.throughput_grace {
            return self.check_throughput_u128(total_elapsed);
        }
        Ok(())
    }

    #[inline(always)]
    fn check_deadlines(&mut self, now: Duration) -> Result<(), BodyTimeoutError> {
        if let Some(now_ns) = duration_to_fast_ns(now) {
            if self.started_ns < SLOW_NS {
                if now_ns > self.min_deadline_ns {
                    return self.fail_deadline_fast(now_ns);
                }
                return Ok(());
            }
            if self.started_ns == UNINIT_NS {
                self.init_fast(now_ns);
                return Ok(());
            }
        }
        self.check_deadlines_slow(now).map(|_| ())
    }

    #[inline(always)]
    fn record_progress_unchecked(&mut self, bytes: usize, now: Duration) -> Result<(), BodyTimeoutError> {
        if let Some(now_ns) = duration_to_fast_ns(now) {
            if self.started_ns < SLOW_NS {
                if now_ns > self.min_deadline_ns {
                    return self.fail_deadline_fast(now_ns);
                }
                if bytes > 0 {
                    self.bytes_received = self.bytes_received.saturating_add(bytes as u64);
                    self.last_progress_ns = now_ns;
                    if self.idle_timeout_ns != u64::MAX {
                        let idle_dl = now_ns.saturating_add(self.idle_timeout_ns);
                        self.idle_deadline_ns = idle_dl;
                        self.min_deadline_ns = self.total_deadline_ns.min(idle_dl);
                    }
                }
                if now_ns > self.grace_end_ns {
                    let elapsed_ns = now_ns.saturating_sub(self.started_ns);
                    if u128::from(self.bytes_received) * 1_000_000_000 < u128::from(self.config.min_bytes_per_sec) * u128::from(elapsed_ns) {
                        return self.fail(BodyTimeoutError::ThroughputTooLow);
                    }
                }
                return Ok(());
            }
            if self.started_ns == UNINIT_NS {
                self.init_fast(now_ns);
                if bytes > 0 {
                    self.bytes_received = self.bytes_received.saturating_add(bytes as u64);
                }
                return Ok(());
            }
        }
        self.record_progress_slow(bytes, now)
    }

    #[inline(always)]
    fn run_guarded<T, E, C: BodyClock>(&mut self, clock: &C, op: impl FnOnce() -> Result<T, E>, bytes_of: impl FnOnce(&T) -> usize, map_timeout: impl Fn(BodyTimeoutError) -> E) -> Result<T, E> {
        if let Some(err) = self.latched {
            return Err(map_timeout(err));
        }
        if self.config.is_disabled() {
            let val = op()?;
            self.bytes_received = self.bytes_received.saturating_add(bytes_of(&val) as u64);
            return Ok(val);
        }
        let pre_now = clock.now();
        // Steady-state hot path: a single monotonic clock sample before `op()` rejects already-expired
        // streams without invoking `op()`, and updates progress/throughput on non-empty reads without a
        // redundant second clock query. Because `last_progress_ns` is anchored to `pre_now`, any stall
        // inside `op()` remains fully accounted for on the next read or EOF/error check.
        if self.started_ns < SLOW_NS
            && let Some(now_ns) = duration_to_fast_ns(pre_now)
        {
            if now_ns > self.min_deadline_ns {
                self.fail_deadline_fast(now_ns).map_err(&map_timeout)?;
            }
            return match op() {
                Ok(val) => {
                    let bytes = bytes_of(&val);
                    if bytes > 0 {
                        self.bytes_received = self.bytes_received.saturating_add(bytes as u64);
                        self.last_progress_ns = now_ns;
                        if self.idle_timeout_ns != u64::MAX {
                            let idle_dl = now_ns.saturating_add(self.idle_timeout_ns);
                            self.idle_deadline_ns = idle_dl;
                            self.min_deadline_ns = self.total_deadline_ns.min(idle_dl);
                        }
                        if now_ns > self.grace_end_ns {
                            let elapsed_ns = now_ns.saturating_sub(self.started_ns);
                            if u128::from(self.bytes_received) * 1_000_000_000 < u128::from(self.config.min_bytes_per_sec) * u128::from(elapsed_ns) {
                                self.fail(BodyTimeoutError::ThroughputTooLow).map_err(&map_timeout)?;
                            }
                        }
                        Ok(val)
                    } else {
                        self.record_progress_unchecked(0, clock.now()).map_err(&map_timeout)?;
                        Ok(val)
                    }
                }
                Err(e) => {
                    self.record_progress_unchecked(0, clock.now()).map_err(&map_timeout)?;
                    Err(e)
                }
            };
        }
        self.check_deadlines(pre_now).map_err(&map_timeout)?;
        match op() {
            Ok(val) => {
                let bytes = bytes_of(&val);
                self.record_progress_unchecked(bytes, clock.now()).map_err(&map_timeout)?;
                Ok(val)
            }
            Err(e) => {
                self.record_progress_unchecked(0, clock.now()).map_err(&map_timeout)?;
                Err(e)
            }
        }
    }

    /// Checks total deadline, idle timeout, and minimum throughput at monotonic timestamp `now` without recording new bytes.
    #[inline(always)]
    pub fn check(&mut self, now: Duration) -> Result<(), BodyTimeoutError> {
        self.record_progress(0, now)
    }

    /// Records `bytes` received at monotonic timestamp `now`, validating total deadline, idle timeout, and minimum throughput.
    ///
    /// Deadlines and idle timeout are checked before resetting the idle timer so late chunks arriving after an idle
    /// expiration are still rejected. Passing `bytes == 0` does not reset the idle timer.
    #[inline(always)]
    pub fn record_progress(&mut self, bytes: usize, now: Duration) -> Result<(), BodyTimeoutError> {
        if let Some(err) = self.latched {
            return Err(err);
        }
        if self.config.is_disabled() {
            self.bytes_received = self.bytes_received.saturating_add(bytes as u64);
            return Ok(());
        }
        self.record_progress_unchecked(bytes, now)
    }
}

/// Error returned by [`TimeoutBody`], distinguishing inner body errors from slow-body timeout violations.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TimeoutBodyError<E> {
    /// Error propagated from the wrapped [`Body`].
    Body(E),
    /// Slow-body or trickle-read policy violation from [`BodyTimeoutGuard`].
    Timeout(BodyTimeoutError),
}

impl<E: fmt::Display> fmt::Display for TimeoutBodyError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Body(e) => fmt::Display::fmt(e, f),
            Self::Timeout(e) => fmt::Display::fmt(e, f),
        }
    }
}

impl<E: core::error::Error + 'static> core::error::Error for TimeoutBodyError<E> {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Body(e) => Some(e),
            Self::Timeout(e) => Some(e),
        }
    }
}

impl<E> From<BodyTimeoutError> for TimeoutBodyError<E> {
    #[inline(always)]
    fn from(err: BodyTimeoutError) -> Self {
        Self::Timeout(err)
    }
}

/// Streaming [`Body`] adapter enforcing [`BodyTimeoutConfig`] using an injectable [`BodyClock`].
#[derive(Clone, Debug)]
pub struct TimeoutBody<B, C> {
    inner: B,
    guard: BodyTimeoutGuard,
    clock: C,
}

impl<B, C> TimeoutBody<B, C> {
    /// Wraps `inner` with a [`BodyTimeoutGuard`] driven by `clock`.
    #[inline(always)]
    pub const fn new(inner: B, config: BodyTimeoutConfig, clock: C) -> Self {
        Self { inner, guard: BodyTimeoutGuard::new(config), clock }
    }

    /// Returns a shared reference to the wrapped body.
    #[inline(always)]
    pub const fn inner(&self) -> &B {
        &self.inner
    }

    /// Returns a mutable reference to the wrapped body.
    #[inline(always)]
    pub const fn inner_mut(&mut self) -> &mut B {
        &mut self.inner
    }

    /// Returns a shared reference to the [`BodyTimeoutGuard`].
    #[inline(always)]
    pub const fn guard(&self) -> &BodyTimeoutGuard {
        &self.guard
    }

    /// Returns a shared reference to the [`BodyClock`].
    #[inline(always)]
    pub const fn clock(&self) -> &C {
        &self.clock
    }

    /// Consumes this adapter and returns the wrapped body.
    #[inline]
    pub fn into_inner(self) -> B {
        self.inner
    }
}

#[cfg(feature = "std")]
impl<B> TimeoutBody<B, StdMonotonicClock> {
    /// Wraps `inner` with a [`BodyTimeoutGuard`] driven by [`StdMonotonicClock`].
    #[inline]
    pub fn with_std_clock(inner: B, config: BodyTimeoutConfig) -> Self {
        Self::new(inner, config, StdMonotonicClock::new())
    }
}

impl<B, C> Body for TimeoutBody<B, C>
where
    B: Body,
    B::Data: AsRef<[u8]>,
    C: BodyClock,
{
    type Data = B::Data;
    type Trailers = B::Trailers;
    type Error = TimeoutBodyError<B::Error>;

    #[inline]
    fn next_frame(&mut self) -> Result<Option<BodyFrame<Self::Data, Self::Trailers>>, Self::Error> {
        self.guard.run_guarded(
            &self.clock,
            || self.inner.next_frame().map_err(TimeoutBodyError::Body),
            |frame| match frame {
                Some(BodyFrame::Data(data)) => data.as_ref().len(),
                _ => 0,
            },
            TimeoutBodyError::Timeout,
        )
    }

    #[inline(always)]
    fn is_end_stream(&self) -> bool {
        self.guard.latched_error().is_some() || self.inner.is_end_stream()
    }

    #[inline(always)]
    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

/// Streaming [`std::io::Read`] adapter enforcing [`BodyTimeoutConfig`] directly on `Read::read`
/// without per-chunk allocation or [`Body`] round-tripping.
///
/// Timeout and throughput violations are mapped to [`std::io::ErrorKind::TimedOut`] carrying the
/// underlying [`BodyTimeoutError`] payload for structured inspection via [`std::io::Error::get_ref`].
#[cfg(feature = "std")]
#[derive(Clone, Debug)]
pub struct TimeoutReader<R, C = StdMonotonicClock> {
    inner: R,
    guard: BodyTimeoutGuard,
    clock: C,
}

#[cfg(feature = "std")]
impl<R> TimeoutReader<R, StdMonotonicClock> {
    /// Wraps `inner` with a [`BodyTimeoutGuard`] driven by [`StdMonotonicClock`].
    #[inline]
    pub fn new(inner: R, config: BodyTimeoutConfig) -> Self {
        Self::with_clock(inner, config, StdMonotonicClock::new())
    }
}

#[cfg(feature = "std")]
impl<R, C> TimeoutReader<R, C> {
    /// Wraps `inner` with a [`BodyTimeoutGuard`] driven by an injectable `clock`.
    #[inline(always)]
    pub const fn with_clock(inner: R, config: BodyTimeoutConfig, clock: C) -> Self {
        Self { inner, guard: BodyTimeoutGuard::new(config), clock }
    }

    /// Returns a shared reference to the wrapped reader.
    #[inline(always)]
    pub const fn get_ref(&self) -> &R {
        &self.inner
    }

    /// Returns a mutable reference to the wrapped reader.
    #[inline(always)]
    pub const fn get_mut(&mut self) -> &mut R {
        &mut self.inner
    }

    /// Returns a shared reference to the [`BodyTimeoutGuard`].
    #[inline(always)]
    pub const fn guard(&self) -> &BodyTimeoutGuard {
        &self.guard
    }

    /// Returns a shared reference to the [`BodyClock`].
    #[inline(always)]
    pub const fn clock(&self) -> &C {
        &self.clock
    }

    /// Consumes this adapter and returns the wrapped reader.
    #[inline]
    pub fn into_inner(self) -> R {
        self.inner
    }
}

#[cfg(feature = "std")]
#[cold]
#[inline(never)]
fn timeout_to_io(err: BodyTimeoutError) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::TimedOut, err)
}

#[cfg(feature = "std")]
impl<R: std::io::Read, C: BodyClock> std::io::Read for TimeoutReader<R, C> {
    #[inline]
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.guard.run_guarded(&self.clock, || self.inner.read(buf), |&n| n, timeout_to_io)
    }
}

/// Combined [`SecureBodyConfig`] and [`BodyTimeoutConfig`] pairing structural body limits with slow-body timeout enforcement.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SecureTimeoutConfig {
    /// Structural HTTP body decoding limits.
    pub body: SecureBodyConfig,
    /// Slow-body / trickle-read timeout limits.
    pub timeout: BodyTimeoutConfig,
}

impl SecureTimeoutConfig {
    /// Pairs `body` limits with `timeout` limits.
    #[inline(always)]
    pub const fn new(body: SecureBodyConfig, timeout: BodyTimeoutConfig) -> Self {
        Self { body, timeout }
    }

    /// Creates a new [`BodyTimeoutGuard`] configured with `self.timeout`.
    #[inline(always)]
    pub const fn guard(&self) -> BodyTimeoutGuard {
        BodyTimeoutGuard::new(self.timeout)
    }

    /// Wraps `body` in a [`TimeoutBody`] using `self.timeout` and an injectable `clock`.
    #[inline(always)]
    pub const fn wrap_body<B, C>(&self, body: B, clock: C) -> TimeoutBody<B, C> {
        TimeoutBody::new(body, self.timeout, clock)
    }

    /// Wraps `body` in a [`TimeoutBody`] using `self.timeout` and [`StdMonotonicClock`].
    #[cfg(feature = "std")]
    #[inline]
    pub fn wrap_body_std<B>(&self, body: B) -> TimeoutBody<B, StdMonotonicClock> {
        TimeoutBody::with_std_clock(body, self.timeout)
    }

    /// Wraps `reader` in a [`TimeoutReader`] using `self.timeout` and [`StdMonotonicClock`].
    #[cfg(feature = "std")]
    #[inline]
    pub fn wrap_reader<R>(&self, reader: R) -> TimeoutReader<R, StdMonotonicClock> {
        TimeoutReader::new(reader, self.timeout)
    }

    /// Wraps `reader` in a [`TimeoutReader`] using `self.timeout` and an injectable `clock`.
    #[cfg(feature = "std")]
    #[inline(always)]
    pub const fn wrap_reader_with_clock<R, C>(&self, reader: R, clock: C) -> TimeoutReader<R, C> {
        TimeoutReader::with_clock(reader, self.timeout, clock)
    }
}

impl Default for SecureTimeoutConfig {
    #[inline(always)]
    fn default() -> Self {
        Self::new(SecureBodyConfig::new(), BodyTimeoutConfig::new())
    }
}

impl SecureBodyConfig {
    /// Pairs this [`SecureBodyConfig`] with a slow-body / trickle-read [`BodyTimeoutConfig`].
    #[inline(always)]
    pub const fn with_timeout(self, timeout: BodyTimeoutConfig) -> SecureTimeoutConfig {
        SecureTimeoutConfig::new(self, timeout)
    }
}
