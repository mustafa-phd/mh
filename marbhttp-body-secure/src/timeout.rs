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

use marbhttp_body::{Body, BodyFrame, Framing, SizeHint};

#[cfg(feature = "std")]
use crate::SecureBodyReader;
use crate::{SecureBodyConfig, SecureBodyDecoder, SecureBodyError};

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

const UNINIT_SUBSEC: u32 = u32::MAX;

#[inline(always)]
const fn sub_ts(now_s: u64, now_ns: u32, start_s: u64, start_ns: u32) -> (u64, u32) {
    if now_s < start_s || (now_s == start_s && now_ns <= start_ns) {
        (0, 0)
    } else if now_ns >= start_ns {
        (now_s - start_s, now_ns - start_ns)
    } else {
        (now_s - start_s - 1, now_ns + 1_000_000_000 - start_ns)
    }
}

#[inline(always)]
const fn exceeds_duration(elapsed_s: u64, elapsed_ns: u32, limit: Duration) -> bool {
    let ls = limit.as_secs();
    elapsed_s > ls || (elapsed_s == ls && elapsed_ns > limit.subsec_nanos())
}

/// Stateful, zero-allocation guard enforcing [`BodyTimeoutConfig`] against slow-body and trickle-read attacks.
///
/// Once a timeout or throughput violation triggers, the error is latched so subsequent calls immediately return
/// the same [`BodyTimeoutError`] until [`Self::reset`] is called.
///
/// ```rust
/// use core::time::Duration;
/// use marbhttp_body_secure::timeout::{BodyTimeoutConfig, BodyTimeoutError, BodyTimeoutGuard};
///
/// let mut guard = BodyTimeoutGuard::new(BodyTimeoutConfig::new().with_idle_timeout(Some(Duration::from_secs(3))));
/// assert_eq!(guard.record_progress(128, Duration::from_secs(0)), Ok(()));
/// assert_eq!(guard.check(Duration::from_secs(4)), Err(BodyTimeoutError::IdleTimeout));
/// assert_eq!(guard.latched_error(), Some(BodyTimeoutError::IdleTimeout));
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BodyTimeoutGuard {
    config: BodyTimeoutConfig,
    started_secs: u64,
    last_progress_secs: u64,
    bytes_received: u64,
    started_subsec_ns: u32,
    last_progress_subsec_ns: u32,
    latched: Option<BodyTimeoutError>,
}

const _: () = assert!(core::mem::size_of::<BodyTimeoutGuard>() <= 96);

impl BodyTimeoutGuard {
    /// Creates a new timeout guard enforcing `config`.
    #[inline(always)]
    pub const fn new(config: BodyTimeoutConfig) -> Self {
        Self { config, started_secs: 0, last_progress_secs: 0, bytes_received: 0, started_subsec_ns: UNINIT_SUBSEC, last_progress_subsec_ns: UNINIT_SUBSEC, latched: None }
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
    fn check_throughput_u128(&mut self, elapsed_s: u64, elapsed_ns: u32) -> Result<(), BodyTimeoutError> {
        let received_ns = u128::from(self.bytes_received).saturating_mul(1_000_000_000);
        let elapsed_total_ns = u128::from(elapsed_s) * 1_000_000_000 + u128::from(elapsed_ns);
        let required_ns = u128::from(self.config.min_bytes_per_sec).saturating_mul(elapsed_total_ns);
        if received_ns < required_ns {
            return self.fail(BodyTimeoutError::ThroughputTooLow);
        }
        Ok(())
    }

    #[inline(always)]
    fn init_at(&mut self, now_s: u64, now_ns: u32) {
        self.started_secs = now_s;
        self.started_subsec_ns = now_ns;
        self.last_progress_secs = now_s;
        self.last_progress_subsec_ns = now_ns;
    }

    #[inline]
    fn check_deadlines(&mut self, now_s: u64, now_ns: u32) -> Result<(u64, u32), BodyTimeoutError> {
        if self.started_subsec_ns == UNINIT_SUBSEC {
            self.init_at(now_s, now_ns);
            return Ok((0, 0));
        }
        let total_elapsed = sub_ts(now_s, now_ns, self.started_secs, self.started_subsec_ns);
        if let Some(limit) = self.config.total_deadline
            && exceeds_duration(total_elapsed.0, total_elapsed.1, limit)
        {
            self.fail(BodyTimeoutError::TotalDeadlineExceeded)?;
        }
        if let Some(limit) = self.config.idle_timeout {
            let idle_elapsed = sub_ts(now_s, now_ns, self.last_progress_secs, self.last_progress_subsec_ns);
            if exceeds_duration(idle_elapsed.0, idle_elapsed.1, limit) {
                self.fail(BodyTimeoutError::IdleTimeout)?;
            }
        }
        Ok(total_elapsed)
    }

    #[inline(always)]
    fn record_progress_unchecked(&mut self, bytes: usize, now: Duration) -> Result<(), BodyTimeoutError> {
        let (now_s, now_ns) = (now.as_secs(), now.subsec_nanos());
        let total_elapsed = self.check_deadlines(now_s, now_ns)?;
        if bytes > 0 {
            self.bytes_received = self.bytes_received.saturating_add(bytes as u64);
            self.last_progress_secs = now_s;
            self.last_progress_subsec_ns = now_ns;
        }
        if self.config.min_bytes_per_sec > 0 && exceeds_duration(total_elapsed.0, total_elapsed.1, self.config.throughput_grace) {
            let ceil_s = total_elapsed.0.checked_add(u64::from(total_elapsed.1 > 0));
            if let Some(upper) = ceil_s.and_then(|s| s.checked_mul(self.config.min_bytes_per_sec))
                && self.bytes_received >= upper
            {
                return Ok(());
            }
            return self.check_throughput_u128(total_elapsed.0, total_elapsed.1);
        }
        Ok(())
    }

    #[inline]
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
        self.check_deadlines(pre_now.as_secs(), pre_now.subsec_nanos()).map_err(&map_timeout)?;
        let res = op();
        let bytes = res.as_ref().map_or(0, bytes_of);
        self.record_progress_unchecked(bytes, clock.now()).map_err(&map_timeout)?;
        res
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

impl<E> marbhttp_body::codec::CodecBodyErrorMap for TimeoutBodyError<E> {
    type Error = marbhttp_body::codec::CodecBodyError<Self>;

    #[inline(always)]
    fn from_inner(err: Self) -> Self::Error {
        marbhttp_body::codec::CodecBodyError::Inner(err)
    }

    #[inline(always)]
    fn from_codec(err: marbhttp_body::codec::CodecError) -> Self::Error {
        marbhttp_body::codec::CodecBodyError::Codec(err)
    }
}

/// Streaming [`Body`] adapter enforcing [`BodyTimeoutConfig`] using an injectable [`BodyClock`].
///
/// ```rust
/// use core::cell::Cell;
/// use core::time::Duration;
/// use marbhttp_body_secure::{Body, BodyFrame, Full};
/// use marbhttp_body_secure::timeout::{BodyClock, BodyTimeoutConfig, TimeoutBody};
///
/// struct StepClock(Cell<u64>);
/// impl BodyClock for StepClock {
///     fn now(&self) -> Duration {
///         let s = self.0.get();
///         self.0.set(s + 1);
///         Duration::from_secs(s)
///     }
/// }
///
/// let mut body = TimeoutBody::new(Full::new(b"hello".as_slice()), BodyTimeoutConfig::new(), StepClock(Cell::new(0)));
/// assert_eq!(body.next_frame().unwrap(), Some(BodyFrame::Data(b"hello".as_slice())));
/// assert_eq!(body.next_frame().unwrap(), None);
/// ```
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
        self.guard.latched_error().is_none() && self.inner.is_end_stream()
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

    #[inline]
    fn read_vectored(&mut self, bufs: &mut [std::io::IoSliceMut<'_>]) -> std::io::Result<usize> {
        self.guard.run_guarded(&self.clock, || self.inner.read_vectored(bufs), |&n| n, timeout_to_io)
    }
}

/// Combined [`SecureBodyConfig`] and [`BodyTimeoutConfig`] pairing structural body limits with slow-body timeout enforcement.
#[non_exhaustive]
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

    /// Creates a [`SecureBodyDecoder`] for `framing` enforcing `self.body`.
    #[inline]
    pub fn body_decoder(&self, framing: Framing) -> Result<SecureBodyDecoder, SecureBodyError> {
        SecureBodyDecoder::new(framing, self.body)
    }

    /// Wraps `reader` in a [`SecureBodyReader`] backed by [`TimeoutReader`] enforcing both `self.body` and `self.timeout` with [`StdMonotonicClock`].
    #[cfg(feature = "std")]
    #[inline]
    pub fn body_reader<R>(&self, reader: R, framing: Framing) -> Result<SecureBodyReader<TimeoutReader<R, StdMonotonicClock>>, SecureBodyError> {
        Ok(SecureBodyReader::new(self.wrap_reader(reader), self.body_decoder(framing)?))
    }

    /// Wraps `reader` in a [`SecureBodyReader`] backed by [`TimeoutReader`] enforcing both `self.body` and `self.timeout` with an injectable `clock`.
    #[cfg(feature = "std")]
    #[inline]
    pub fn body_reader_with_clock<R, C>(&self, reader: R, framing: Framing, clock: C) -> Result<SecureBodyReader<TimeoutReader<R, C>>, SecureBodyError> {
        Ok(SecureBodyReader::new(self.wrap_reader_with_clock(reader, clock), self.body_decoder(framing)?))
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
