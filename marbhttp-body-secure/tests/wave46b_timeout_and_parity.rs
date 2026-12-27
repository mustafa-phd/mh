#[cfg(feature = "alloc")]
extern crate alloc;

use core::cell::Cell;
use core::time::Duration;

use marbhttp_body_secure::sse::SecureSseEncoder;
use marbhttp_body_secure::timeout::{BodyClock, BodyTimeoutConfig, BodyTimeoutError, BodyTimeoutGuard, SecureTimeoutConfig, TimeoutBodyError};
use marbhttp_body_secure::{encode_chunk_end_with_trailers_config, Body, BodyFrame, EncodeError, IterBody, SecureBodyConfig, SliceSink};

struct MockClock(Cell<Duration>);

impl MockClock {
    fn new(secs: u64) -> Self {
        Self(Cell::new(Duration::from_secs(secs)))
    }

    fn advance(&self, delta: Duration) {
        self.0.set(self.0.get() + delta);
    }
}

impl BodyClock for MockClock {
    fn now(&self) -> Duration {
        self.0.get()
    }
}

#[test]
fn body_timeout_guard_enforces_idle_total_and_throughput_and_latches() {
    let cfg = BodyTimeoutConfig::new().with_idle_timeout(Some(Duration::from_secs(5))).with_total_deadline(Some(Duration::from_secs(20))).with_min_bytes_per_sec(100).with_throughput_grace(Duration::from_secs(2));

    // Idle timeout latches and resets cleanly.
    let mut g = BodyTimeoutGuard::new(cfg);
    assert_eq!(g.record_progress(600, Duration::from_secs(0)), Ok(()));
    assert_eq!(g.record_progress(0, Duration::from_secs(5)), Ok(()));
    assert_eq!(g.record_progress(100, Duration::from_secs(6)), Err(BodyTimeoutError::IdleTimeout));
    assert_eq!(g.latched_error(), Some(BodyTimeoutError::IdleTimeout));
    assert_eq!(g.check(Duration::from_secs(6)), Err(BodyTimeoutError::IdleTimeout));
    g.reset();
    assert_eq!(g.latched_error(), None);
    assert_eq!(g.bytes_received(), 0);

    // Total deadline triggers even with steady progress.
    assert_eq!(g.record_progress(1000, Duration::from_secs(0)), Ok(()));
    assert_eq!(g.record_progress(1000, Duration::from_secs(4)), Ok(()));
    assert_eq!(g.record_progress(1000, Duration::from_secs(8)), Ok(()));
    assert_eq!(g.record_progress(1000, Duration::from_secs(12)), Ok(()));
    assert_eq!(g.record_progress(1000, Duration::from_secs(16)), Ok(()));
    assert_eq!(g.record_progress(1000, Duration::from_secs(20)), Ok(()));
    assert_eq!(g.record_progress(1000, Duration::from_secs(21)), Err(BodyTimeoutError::TotalDeadlineExceeded));

    // Throughput guard respects grace period, then rejects trickle reads.
    let mut tg = BodyTimeoutGuard::new(cfg);
    assert_eq!(tg.record_progress(10, Duration::from_secs(0)), Ok(()));
    assert_eq!(tg.record_progress(10, Duration::from_secs(2)), Ok(())); // still within 2s grace
    assert_eq!(tg.record_progress(10, Duration::from_secs(3)), Err(BodyTimeoutError::ThroughputTooLow));
    // 30B < 300B
}

#[test]
fn timeout_body_wraps_body_with_injectable_clock_in_no_std() {
    let clock = MockClock::new(100);
    let cfg = SecureBodyConfig::new().with_timeout(BodyTimeoutConfig::new().with_idle_timeout(Some(Duration::from_secs(3))).with_total_deadline(Some(Duration::from_secs(10))).with_min_bytes_per_sec(0));
    assert_eq!(cfg, SecureTimeoutConfig::new(SecureBodyConfig::new(), cfg.timeout));

    let inner = IterBody::new([Ok::<BodyFrame<&[u8], ()>, &'static str>(BodyFrame::Data(b"hello")), Ok(BodyFrame::Data(b"world"))].into_iter());
    let mut body = cfg.wrap_body(inner, &clock);

    let f1 = body.next_frame().unwrap().unwrap();
    assert!(matches!(f1, BodyFrame::Data(b"hello")));
    clock.advance(Duration::from_secs(4));
    assert_eq!(body.next_frame(), Err(TimeoutBodyError::Timeout(BodyTimeoutError::IdleTimeout)));
    assert!(body.is_end_stream());
}

#[test]
fn large_outbound_trailer_allowlist_cold_path_and_secure_sse_retry() {
    let cfg = SecureBodyConfig::new();
    let allow: [&[u8]; 17] = [b"X-T0", b"X-T1", b"X-T2", b"X-T3", b"X-T4", b"X-T5", b"X-T6", b"X-T7", b"X-T8", b"X-T9", b"X-T10", b"X-T11", b"X-T12", b"X-T13", b"X-T14", b"X-T15", b"X-T16"];
    let mut out = [0u8; 128];
    let mut sink = SliceSink::new(&mut out);
    // >16 custom allowlist entries fail closed even when trailers are empty.
    assert_eq!(encode_chunk_end_with_trailers_config([], &cfg, Some(&allow), &mut sink), Err(EncodeError::ForbiddenTrailer));

    // SecureSseEncoder::retry works with retry_with_len fast path.
    let mut sse = SecureSseEncoder::default();
    let mut sbuf = [0u8; 64];
    let mut ssink = SliceSink::new(&mut sbuf);
    let n = sse.retry(12345, &mut ssink).unwrap();
    assert_eq!(n, 13);
    assert_eq!(ssink.as_slice(), b"retry: 12345\n");
}

#[cfg(feature = "alloc")]
#[test]
fn secure_multipart_body_builder_reexport_works() {
    use marbhttp_body_secure::multipart::MultipartBodyBuilder;

    let mut body = MultipartBodyBuilder::<core::convert::Infallible>::new(b"sec-b").unwrap().field(b"token", b"xyz".to_vec()).unwrap().build().unwrap();
    let exact = body.size_hint().exact().unwrap();
    let mut total = 0u64;
    while let Some(BodyFrame::Data(d)) = body.next_frame().unwrap() {
        total += d.len() as u64;
    }
    assert_eq!(total, exact);
}

#[cfg(feature = "std")]
#[test]
fn std_monotonic_clock_timeout_body_passes_fast_body() {
    use marbhttp_body_secure::Full;

    let cfg = SecureBodyConfig::new().with_timeout(BodyTimeoutConfig::new());
    let mut body = cfg.wrap_body_std(Full::new(b"fast-body".as_slice()));
    let frame = body.next_frame().unwrap().unwrap();
    assert!(matches!(frame, BodyFrame::Data(b"fast-body")));
    assert_eq!(body.next_frame().unwrap(), None);
    assert_eq!(body.guard().bytes_received(), 9);
}

#[test]
fn timeout_body_clock_reads_disabled_single_per_frame_and_latched() {
    use core::cell::Cell;
    use core::time::Duration;
    use marbhttp_body_secure::{BodyClock, BodyTimeoutError, BodyTimeoutGuard, TimeoutBody};

    struct CountingClock {
        now: Cell<Duration>,
        reads: Cell<usize>,
    }
    impl BodyClock for &CountingClock {
        fn now(&self) -> Duration {
            self.reads.set(self.reads.get() + 1);
            self.now.get()
        }
    }

    struct SliceFrames<'a> {
        frames: &'a [&'a [u8]],
        idx: usize,
    }
    impl<'a> Body for SliceFrames<'a> {
        type Data = &'a [u8];
        type Trailers = ();
        type Error = core::convert::Infallible;
        fn next_frame(&mut self) -> Result<Option<BodyFrame<Self::Data, Self::Trailers>>, Self::Error> {
            if self.idx < self.frames.len() {
                let f = self.frames[self.idx];
                self.idx += 1;
                Ok(Some(BodyFrame::Data(f)))
            } else {
                Ok(None)
            }
        }
    }

    // 1. Disabled config: 0 clock reads!
    let clk = CountingClock { now: Cell::new(Duration::from_secs(1)), reads: Cell::new(0) };
    let disabled = BodyTimeoutConfig::new().with_idle_timeout(None).with_total_deadline(None).with_min_bytes_per_sec(0);
    let mut tb_disabled = TimeoutBody::new(SliceFrames { frames: &[b"abc", b"def"], idx: 0 }, disabled, &clk);
    assert!(matches!(tb_disabled.next_frame().unwrap(), Some(BodyFrame::Data(b"abc"))));
    assert!(matches!(tb_disabled.next_frame().unwrap(), Some(BodyFrame::Data(b"def"))));
    assert_eq!(tb_disabled.next_frame().unwrap(), None);
    assert_eq!(clk.reads.get(), 0);
    assert_eq!(tb_disabled.guard().bytes_received(), 6);

    // 2. Active config: 1 clock read per frame (not 2) + 0 reads after latch!
    let clk2 = CountingClock { now: Cell::new(Duration::from_secs(0)), reads: Cell::new(0) };
    let active = BodyTimeoutConfig::new().with_idle_timeout(Some(Duration::from_secs(5))).with_total_deadline(Some(Duration::from_secs(20))).with_min_bytes_per_sec(0);
    let mut tb = TimeoutBody::new(SliceFrames { frames: &[b"abc", b"def"], idx: 0 }, active, &clk2);
    assert!(matches!(tb.next_frame().unwrap(), Some(BodyFrame::Data(b"abc"))));
    assert_eq!(clk2.reads.get(), 1);
    clk2.now.set(Duration::from_secs(10));
    assert!(matches!(tb.next_frame(), Err(marbhttp_body_secure::TimeoutBodyError::Timeout(BodyTimeoutError::IdleTimeout))));
    let reads_at_latch = clk2.reads.get();
    assert_eq!(reads_at_latch, 2);
    // Subsequent call after latch must not read the clock again
    assert!(matches!(tb.next_frame(), Err(marbhttp_body_secure::TimeoutBodyError::Timeout(BodyTimeoutError::IdleTimeout))));
    assert_eq!(clk2.reads.get(), reads_at_latch);

    // 3. Direct guard disabled check
    let mut g = BodyTimeoutGuard::new(disabled);
    assert!(g.check(Duration::from_secs(100)).is_ok());
    assert!(g.record_progress(10, Duration::from_secs(200)).is_ok());
    assert_eq!(g.bytes_received(), 10);
}
