//! Integration tests for marbhttp-body-secure streaming writers, NDJSON/JSON-seq,
//! decompression-bomb guards, timeout guards, and compiled trailer allowlist fast paths.

#[cfg(feature = "alloc")]
extern crate alloc;

#[cfg(feature = "alloc")]
#[path = "../../marbhttp-body/tests/common/body_drain.rs"]
mod body_drain;
#[path = "common/clock.rs"]
mod clock;
#[cfg(feature = "std")]
#[path = "../../marbhttp-body/tests/common/codec_driver.rs"]
mod codec_driver;
#[cfg(feature = "std")]
#[path = "../../marbhttp-body/tests/common/gzip_fixtures.rs"]
mod gzip_fixtures;
#[cfg(feature = "std")]
#[path = "../../marbhttp-body/tests/common/io_err.rs"]
mod io_err;
use clock::CountingClock;
use core::time::Duration;

fn timeout_cfg(idle_s: Option<u64>, total_s: Option<u64>, min_bps: u64) -> BodyTimeoutConfig {
    BodyTimeoutConfig::new().with_idle_timeout(idle_s.map(Duration::from_secs)).with_total_deadline(total_s.map(Duration::from_secs)).with_min_bytes_per_sec(min_bps)
}

use marbhttp_body_secure::sse::SecureSseEncoder;
use marbhttp_body_secure::timeout::{BodyTimeoutConfig, BodyTimeoutError, BodyTimeoutGuard, SecureTimeoutConfig, TimeoutBody, TimeoutBodyError};
use marbhttp_body_secure::{
    encode_chunk_end_with_compiled_allowlist, encode_chunk_end_with_trailers_config, Body, BodyEncoder, BodyFrame, EncodeError, Framing, IterBody, SecureBodyConfig, SecureChunkedEncoder, SecureNdjsonConfig, SliceSink,
    TrailerAllowlist,
};

#[test]
fn compiled_allowlist_small_slice_fast_path_and_secure_sse_retry() {
    let cfg = SecureBodyConfig::new();
    let allow_names: [&[u8]; 2] = [b"X-Sig", b"ETag"];
    let compiled = TrailerAllowlist::try_from_slice(&allow_names).unwrap();

    let (mut buf1, mut buf2) = ([0u8; 128], [0u8; 128]);
    let n1 = encode_chunk_end_with_compiled_allowlist([(b"X-Sig".as_slice(), b"abc".as_slice())], &cfg, &compiled, &mut SliceSink::new(&mut buf1)).unwrap();
    let n2 = encode_chunk_end_with_trailers_config([(b"X-Sig".as_slice(), b"abc".as_slice())], &cfg, Some(&allow_names), &mut SliceSink::new(&mut buf2)).unwrap();
    assert_eq!((n1, &buf1[..n1]), (n2, &buf2[..n2]));

    assert_eq!(encode_chunk_end_with_compiled_allowlist([(b"X-Other".as_slice(), b"1".as_slice())], &cfg, &compiled, &mut SliceSink::new(&mut buf1)), Err(EncodeError::ForbiddenTrailer));
    assert_eq!(encode_chunk_end_with_trailers_config([(b"X-Other".as_slice(), b"1".as_slice())], &cfg, Some(&allow_names), &mut SliceSink::new(&mut buf2)), Err(EncodeError::ForbiddenTrailer));

    // >16 custom entries fail closed even when trailers are empty.
    let too_many: [&[u8]; 17] = [b"X-00", b"X-01", b"X-02", b"X-03", b"X-04", b"X-05", b"X-06", b"X-07", b"X-08", b"X-09", b"X-10", b"X-11", b"X-12", b"X-13", b"X-14", b"X-15", b"X-16"];
    assert_eq!(encode_chunk_end_with_trailers_config([(b"X-00".as_slice(), b"1".as_slice())], &cfg, Some(&too_many), &mut SliceSink::new(&mut buf1)), Err(EncodeError::ForbiddenTrailer));
    assert_eq!(encode_chunk_end_with_trailers_config([], &cfg, Some(&too_many), &mut SliceSink::new(&mut buf1)), Err(EncodeError::ForbiddenTrailer));

    let (mut sce, mut s) = (SecureChunkedEncoder::new(), SliceSink::new(&mut buf1));
    sce.write_chunk(b"hi", &mut s).unwrap();
    sce.finish_with_compiled_allowlist([(b"ETag".as_slice(), b"\"1\"".as_slice())], &compiled, &mut s).unwrap();
    assert_eq!(s.as_slice(), b"2\r\nhi\r\n0\r\nETag: \"1\"\r\n\r\n");

    let (mut sbe, mut s2) = (BodyEncoder::new(Framing::Chunked), SliceSink::new(&mut buf2));
    sbe.write(b"ok", &mut s2).unwrap();
    sbe.finish_with_compiled_allowlist([(b"X-Sig".as_slice(), b"v".as_slice())], &compiled, &mut s2).unwrap();
    assert_eq!(s2.as_slice(), b"2\r\nok\r\n0\r\nX-Sig: v\r\n\r\n");

    let (mut sse, mut sbuf) = (SecureSseEncoder::default(), [0u8; 64]);
    let mut ssink = SliceSink::new(&mut sbuf);
    assert_eq!((sse.retry(12345, &mut ssink).unwrap(), ssink.as_slice()), (13, b"retry: 12345\n".as_slice()));
}

#[test]
fn secure_ndjson_config_defaults_and_utf8_enforcement() {
    let cfg = SecureNdjsonConfig::new();
    assert!(cfg.inner.require_utf8 && cfg.inner.max_record_bytes == 64 * 1024);
    assert_eq!(cfg.decoder().step(b"\xFF\xFE\n"), Err(marbhttp_body_secure::ndjson::NdjsonError::InvalidUtf8));
    assert_eq!(SecureNdjsonConfig::json_seq().decoder().step(b"\x1E{\"ok\":true}\n"), Ok(marbhttp_body_secure::ndjson::NdjsonStep::Record { data: b"{\"ok\":true}", consumed: 13 }));
}

#[test]
fn body_timeout_guard_and_timeout_body_no_std_and_clock_reads() {
    let cfg = timeout_cfg(Some(5), Some(20), 100).with_throughput_grace(Duration::from_secs(2));
    let mut g = BodyTimeoutGuard::new(cfg);
    assert_eq!((g.record_progress(600, Duration::from_secs(0)), g.record_progress(0, Duration::from_secs(5))), (Ok(()), Ok(())));
    assert_eq!(
        (g.record_progress(100, Duration::from_secs(6)), g.latched_error(), g.check(Duration::from_secs(6))),
        (Err(BodyTimeoutError::IdleTimeout), Some(BodyTimeoutError::IdleTimeout), Err(BodyTimeoutError::IdleTimeout))
    );
    g.reset();
    assert_eq!((g.latched_error(), g.bytes_received()), (None, 0));
    for t in [0, 4, 8, 12, 16, 20] {
        assert_eq!(g.record_progress(1000, Duration::from_secs(t)), Ok(()));
    }
    assert_eq!(g.record_progress(1000, Duration::from_secs(21)), Err(BodyTimeoutError::TotalDeadlineExceeded));

    let mut tg = BodyTimeoutGuard::new(cfg);
    assert_eq!((tg.record_progress(10, Duration::from_secs(0)), tg.record_progress(10, Duration::from_secs(2)), tg.record_progress(10, Duration::from_secs(3))), (Ok(()), Ok(()), Err(BodyTimeoutError::ThroughputTooLow)));

    let clock = CountingClock::new(100);
    let tcfg = SecureBodyConfig::new().with_timeout(timeout_cfg(Some(3), Some(10), 0));
    assert_eq!(tcfg, SecureTimeoutConfig::new(SecureBodyConfig::new(), tcfg.timeout));
    let inner = IterBody::new([Ok::<BodyFrame<&[u8], ()>, &'static str>(BodyFrame::Data(b"hello")), Ok(BodyFrame::Data(b"world"))].into_iter());
    let mut body = tcfg.wrap_body(inner, &clock);
    assert!(matches!(body.next_frame().unwrap(), Some(BodyFrame::Data(b"hello"))));
    clock.advance(Duration::from_secs(4));
    assert_eq!((body.next_frame(), body.is_end_stream()), (Err(TimeoutBodyError::Timeout(BodyTimeoutError::IdleTimeout)), false));

    let mk_frames = || IterBody::new([Ok::<BodyFrame<&[u8], ()>, core::convert::Infallible>(BodyFrame::Data(b"abc")), Ok(BodyFrame::Data(b"def"))].into_iter());
    let disabled = timeout_cfg(None, None, 0);
    let clk = CountingClock::new(1);
    let mut tb_disabled = TimeoutBody::new(mk_frames(), disabled, &clk);
    assert!(matches!(tb_disabled.next_frame().unwrap(), Some(BodyFrame::Data(b"abc"))));
    assert!(matches!(tb_disabled.next_frame().unwrap(), Some(BodyFrame::Data(b"def"))));
    assert_eq!((tb_disabled.next_frame().unwrap(), clk.reads.get(), tb_disabled.guard().bytes_received()), (None, 0, 6));

    let clk2 = CountingClock::new(0);
    let mut tb = TimeoutBody::new(mk_frames(), timeout_cfg(Some(5), Some(20), 0), &clk2);
    assert!(matches!(tb.next_frame().unwrap(), Some(BodyFrame::Data(b"abc"))) && clk2.reads.get() == 2);
    clk2.now.set(Duration::from_secs(10));
    assert_eq!((tb.next_frame(), clk2.reads.get()), (Err(TimeoutBodyError::Timeout(BodyTimeoutError::IdleTimeout)), 3));
    assert_eq!((tb.next_frame(), clk2.reads.get()), (Err(TimeoutBodyError::Timeout(BodyTimeoutError::IdleTimeout)), 3));

    // Blocking inner.next_frame() that exceeds idle timeout, total deadline, or throughput while blocked must be caught immediately and latched.
    type FrameOutcome<E> = Result<Option<BodyFrame<&'static [u8], ()>>, E>;
    struct BlockingBody<'a, E>(&'a CountingClock, Duration, Option<FrameOutcome<E>>);
    impl<E> Body for BlockingBody<'_, E> {
        type Data = &'static [u8];
        type Trailers = ();
        type Error = E;
        fn next_frame(&mut self) -> Result<Option<BodyFrame<Self::Data, Self::Trailers>>, Self::Error> {
            self.0.advance(self.1);
            self.2.take().unwrap_or(Ok(None))
        }
    }
    let tp_cfg = timeout_cfg(None, None, 1024).with_throughput_grace(Duration::from_secs(1));
    for (cfg, delay, outcome, expected) in [
        (timeout_cfg(Some(5), Some(10), 0), 6, Ok(Some(BodyFrame::Data(b"late".as_slice()))), BodyTimeoutError::IdleTimeout),
        (timeout_cfg(None, Some(10), 0), 11, Ok(None), BodyTimeoutError::TotalDeadlineExceeded),
        (tp_cfg, 3, Err("transient"), BodyTimeoutError::ThroughputTooLow),
    ] {
        let clk = CountingClock::new(0);
        let mut tb = TimeoutBody::new(BlockingBody(&clk, Duration::from_secs(delay), Some(outcome)), cfg, &clk);
        assert_eq!(tb.next_frame(), Err(TimeoutBodyError::Timeout(expected)));
        assert_eq!((tb.is_end_stream(), tb.next_frame()), (false, Err(TimeoutBodyError::Timeout(expected))));
    }

    let mut gd = BodyTimeoutGuard::new(disabled);
    assert!(gd.check(Duration::from_secs(100)).is_ok() && gd.record_progress(10, Duration::from_secs(200)).is_ok() && gd.bytes_received() == 10);

    // Every read checks deadlines pre-op (so an expired idle/total deadline rejects immediately
    // without polling `inner`) and records progress post-op (catching stalls inside `op()`).
    let hot_clk = CountingClock::new(0);
    let hot_cfg = timeout_cfg(Some(5), Some(20), 5).with_throughput_grace(Duration::from_secs(2));
    let frames =
        IterBody::new([Ok::<BodyFrame<&[u8], ()>, core::convert::Infallible>(BodyFrame::Data(b"chunk-1")), Ok(BodyFrame::Data(b"chunk-2")), Ok(BodyFrame::Data(b"chunk-3")), Ok(BodyFrame::Data(b"chunk-4"))].into_iter());
    let mut hot_tb = TimeoutBody::new(frames, hot_cfg, &hot_clk);
    assert!(matches!(hot_tb.next_frame().unwrap(), Some(BodyFrame::Data(b"chunk-1"))) && hot_clk.reads.get() == 2);
    for (chunk, exp_reads) in [(b"chunk-2".as_slice(), 4), (b"chunk-3", 6), (b"chunk-4", 8)] {
        hot_clk.advance(Duration::from_secs(1));
        assert_eq!((hot_tb.next_frame().unwrap(), hot_clk.reads.get()), (Some(BodyFrame::Data(chunk)), exp_reads));
    }
    assert_eq!((hot_tb.next_frame().unwrap(), hot_clk.reads.get()), (None, 10));

    // Regression: after a successful first read, expiring idle_timeout or total_deadline before the
    // second read MUST reject pre-op without invoking inner.next_frame().
    struct PollCountingBody {
        polls: usize,
    }
    impl Body for PollCountingBody {
        type Data = &'static [u8];
        type Trailers = ();
        type Error = core::convert::Infallible;
        fn next_frame(&mut self) -> Result<Option<BodyFrame<Self::Data, Self::Trailers>>, Self::Error> {
            self.polls += 1;
            Ok(Some(BodyFrame::Data(b"chunk")))
        }
    }
    for (cfg, jump, expected) in [(timeout_cfg(Some(3), Some(20), 0), 4, BodyTimeoutError::IdleTimeout), (timeout_cfg(Some(20), Some(5), 0), 6, BodyTimeoutError::TotalDeadlineExceeded)] {
        let clk = CountingClock::new(0);
        let mut tb = TimeoutBody::new(PollCountingBody { polls: 0 }, cfg, &clk);
        assert_eq!(tb.next_frame().unwrap(), Some(BodyFrame::Data(b"chunk".as_slice())));
        assert_eq!(tb.inner().polls, 1);
        clk.advance(Duration::from_secs(jump));
        assert_eq!(tb.next_frame(), Err(TimeoutBodyError::Timeout(expected)));
        assert_eq!(tb.inner().polls, 1, "expired deadline must reject pre-op without polling inner body");
        assert_eq!(tb.next_frame(), Err(TimeoutBodyError::Timeout(expected)));
        assert_eq!(tb.inner().polls, 1);
    }

    // Final-chunk and mid-stream stall regressions: a stall during step 2 must be rejected immediately and latched.
    struct StallOnStep2Body<'a>(&'a CountingClock, u8, Duration, &'static [&'static [u8]]);
    impl Body for StallOnStep2Body<'_> {
        type Data = &'static [u8];
        type Trailers = ();
        type Error = core::convert::Infallible;
        fn next_frame(&mut self) -> Result<Option<BodyFrame<Self::Data, Self::Trailers>>, Self::Error> {
            let idx = usize::from(self.1);
            self.1 += 1;
            if idx == 1 {
                self.0.advance(self.2);
            }
            Ok(self.3.get(idx).copied().map(BodyFrame::Data))
        }
    }
    const SLOW_CHUNKS: &[&[u8]] = &[b"first", b"final-slow-chunk"];
    const OK_CHUNKS: &[&[u8]] = &[b"ok", b"ok", b"ok"];
    for (cfg, delay, chunks, expected) in [
        (timeout_cfg(Some(5), Some(20), 0), 6, SLOW_CHUNKS, BodyTimeoutError::IdleTimeout),
        (timeout_cfg(None, Some(10), 0), 11, SLOW_CHUNKS, BodyTimeoutError::TotalDeadlineExceeded),
        (tp_cfg, 3, SLOW_CHUNKS, BodyTimeoutError::ThroughputTooLow),
        (timeout_cfg(Some(5), Some(30), 0), 6, OK_CHUNKS, BodyTimeoutError::IdleTimeout),
    ] {
        let clk = CountingClock::new(0);
        let mut tb = TimeoutBody::new(StallOnStep2Body(&clk, 0, Duration::from_secs(delay), chunks), cfg, &clk);
        assert!(matches!(tb.next_frame().unwrap(), Some(BodyFrame::Data(d)) if d == chunks[0]));
        assert_eq!(tb.next_frame(), Err(TimeoutBodyError::Timeout(expected)));
        let latched_reads = clk.reads.get();
        assert_eq!((tb.next_frame(), clk.reads.get()), (Err(TimeoutBodyError::Timeout(expected)), latched_reads));
    }
    assert!(core::mem::size_of::<BodyTimeoutGuard>() <= 96);

    // Exact nanosecond boundary semantics for idle timeout, total deadline, and throughput grace/rate.
    let exact_cfg = timeout_cfg(Some(5), Some(10), 100).with_throughput_grace(Duration::from_secs(2));
    let mut eg = BodyTimeoutGuard::new(exact_cfg);
    assert_eq!(
        (eg.record_progress(200, Duration::from_secs(0)), eg.record_progress(300, Duration::from_secs(5)), eg.record_progress(500, Duration::from_secs(10)), eg.record_progress(500, Duration::new(10, 1))),
        (Ok(()), Ok(()), Ok(()), Err(BodyTimeoutError::TotalDeadlineExceeded))
    );
    let mut ig = BodyTimeoutGuard::new(exact_cfg);
    assert_eq!((ig.record_progress(600, Duration::from_secs(0)), ig.record_progress(600, Duration::new(5, 1))), (Ok(()), Err(BodyTimeoutError::IdleTimeout)));
}

#[test]
fn body_timeout_guard_throughput_u64_fast_path_boundaries_and_overflow() {
    let cfg = timeout_cfg(None, None, 100).with_throughput_grace(Duration::from_secs(2));

    // elapsed_ns == 0: exact whole-second threshold passes via fast path; 1 byte short fails via fallback.
    let mut exact_ok = BodyTimeoutGuard::new(cfg);
    assert_eq!(exact_ok.record_progress(300, Duration::ZERO), Ok(()));
    assert_eq!(exact_ok.check(Duration::new(3, 0)), Ok(()));
    let mut exact_fail = BodyTimeoutGuard::new(cfg);
    assert_eq!(exact_fail.record_progress(299, Duration::ZERO), Ok(()));
    assert_eq!(exact_fail.check(Duration::new(3, 0)), Err(BodyTimeoutError::ThroughputTooLow));

    // 1ns over exact threshold: 300 bytes at 3s+1ns falls back to u128 and rejects.
    assert_eq!(exact_ok.check(Duration::new(3, 1)), Err(BodyTimeoutError::ThroughputTooLow));

    // 1ns over grace period: exact grace (2s+0ns) is exempt; 2s+1ns requires >200 bytes.
    let mut grace_fail = BodyTimeoutGuard::new(cfg);
    assert_eq!(grace_fail.record_progress(200, Duration::ZERO), Ok(()));
    assert_eq!(grace_fail.check(Duration::new(2, 0)), Ok(()));
    assert_eq!(grace_fail.check(Duration::new(2, 1)), Err(BodyTimeoutError::ThroughputTooLow));
    let mut grace_borderline_ok = BodyTimeoutGuard::new(cfg);
    assert_eq!(grace_borderline_ok.record_progress(201, Duration::ZERO), Ok(()));
    assert_eq!(grace_borderline_ok.check(Duration::new(2, 1)), Ok(()));

    // Half-second borderline pass/fail at 2.5s (required = 250 B, ceil_s * min_bps = 300 B).
    let mut half_ok = BodyTimeoutGuard::new(cfg);
    assert_eq!(half_ok.record_progress(250, Duration::ZERO), Ok(()));
    assert_eq!(half_ok.check(Duration::new(2, 500_000_000)), Ok(()));
    let mut half_fail = BodyTimeoutGuard::new(cfg);
    assert_eq!(half_fail.record_progress(249, Duration::ZERO), Ok(()));
    assert_eq!(half_fail.check(Duration::new(2, 500_000_000)), Err(BodyTimeoutError::ThroughputTooLow));

    // Fast-path pass on fractional and multi-step healthy stream (bytes_received >= ceil_s * min_bps).
    let mut fast = BodyTimeoutGuard::new(cfg);
    assert_eq!(fast.record_progress(300, Duration::ZERO), Ok(()));
    assert_eq!(fast.check(Duration::new(2, 500_000_000)), Ok(()));
    assert_eq!(fast.record_progress(100, Duration::new(3, 999_999_999)), Ok(()));
    assert_eq!(fast.record_progress(200, Duration::new(5, 250_000_000)), Ok(()));

    // u64 overflow fallback: ceil_s * min_bytes_per_sec overflows u64, falling back to exact u128.
    let ovf_mul_cfg = timeout_cfg(None, None, 1u64 << 63).with_throughput_grace(Duration::ZERO);
    let mut ovf_mul_fail = BodyTimeoutGuard::new(ovf_mul_cfg);
    assert_eq!(ovf_mul_fail.record_progress(1024, Duration::ZERO), Ok(()));
    assert_eq!(ovf_mul_fail.check(Duration::new(2, 0)), Err(BodyTimeoutError::ThroughputTooLow));
    // At 1.5s, ceil_s = 2 overflows 2 * (1 << 63), while exact requirement 1.5 * (1 << 63) fits in u64.
    let exact_1_5s = (1u64 << 63) + (1u64 << 62);
    if let Ok(pass_bytes) = usize::try_from(exact_1_5s) {
        let mut ovf_pass = BodyTimeoutGuard::new(ovf_mul_cfg);
        assert_eq!(ovf_pass.record_progress(pass_bytes, Duration::ZERO), Ok(()));
        assert_eq!(ovf_pass.check(Duration::new(1, 500_000_000)), Ok(()));

        let mut ovf_short = BodyTimeoutGuard::new(ovf_mul_cfg);
        assert_eq!(ovf_short.record_progress(pass_bytes - 1, Duration::ZERO), Ok(()));
        assert_eq!(ovf_short.check(Duration::new(1, 500_000_000)), Err(BodyTimeoutError::ThroughputTooLow));
    }

    // u64 overflow fallback: ceil_s = u64::MAX.checked_add(1) overflows u64, falling back to exact u128.
    let ovf_ceil_cfg = timeout_cfg(None, None, 1).with_throughput_grace(Duration::ZERO);
    let mut ovf_ceil = BodyTimeoutGuard::new(ovf_ceil_cfg);
    assert_eq!(ovf_ceil.record_progress(1024, Duration::ZERO), Ok(()));
    assert_eq!(ovf_ceil.check(Duration::new(u64::MAX, 1)), Err(BodyTimeoutError::ThroughputTooLow));
}

#[cfg(feature = "alloc")]
#[test]
fn secure_multipart_body_builder_reexport_works() {
    let body = marbhttp_body_secure::multipart::MultipartBodyBuilder::<core::convert::Infallible>::new(b"sec-b").unwrap().field(b"token", b"xyz".to_vec()).unwrap().build().unwrap();
    let exact = body.size_hint().exact().unwrap();
    assert_eq!(body_drain::drain_body_data(body).unwrap().len() as u64, exact);
}

#[cfg(feature = "std")]
mod std_secure_tests {
    use std::io::{Cursor, ErrorKind, Read};

    use marbhttp_body_secure::form::{FormError, FormWriteError, SecureFormConfig, SecureFormEncoder};
    use marbhttp_body_secure::multipart::{MultipartError, SecureMultipartConfig, SecureMultipartEncoder};
    use marbhttp_body_secure::ndjson::{NdjsonError, NdjsonWriteError};
    use marbhttp_body_secure::sse::{SecureSseConfig, SecureSseEncoder, SseError, SseWriteError};
    use marbhttp_body_secure::timeout::BodyTimeoutConfig;
    use marbhttp_body_secure::{Body, BodyFrame, Full, SecureBodyConfig, SecureDecompressionConfig, SecureNdjsonConfig};

    use super::gzip_fixtures::{BOMB, G1};

    #[test]
    fn secure_writers_ndjson_decompression_caps_and_std_timeout_body() {
        let mut fw = SecureFormEncoder::new(SecureFormConfig::new()).into_writer(Vec::new());
        fw.field(b"k", b"v").unwrap();
        assert!(matches!(fw.field(b"bad\0k", b"v"), Err(FormWriteError::Form(FormError::NullByte))) && fw.into_inner() == b"k=v");

        let mut sw = SecureSseEncoder::new(SecureSseConfig::new().with_max_line_bytes(16)).into_writer(Vec::new());
        sw.event(b"msg").unwrap();
        sw.data(b"hi").unwrap();
        sw.end_event().unwrap();
        assert!(matches!(sw.data(&[b'x'; 32]), Err(SseWriteError::Sse(SseError::LineTooLong))) && sw.into_inner() == b"event: msg\ndata: hi\n\n");

        let seq_cfg = SecureNdjsonConfig::json_seq();
        let mut w = seq_cfg.writer(Vec::new());
        w.write_record(b"{\"a\":1}").unwrap();
        let mut r = seq_cfg.reader(Cursor::new(w.into_inner()));
        assert_eq!((r.next_record().unwrap(), r.next_record().unwrap()), (Some(b"{\"a\":1}".to_vec()), None));

        let dcfg = SecureDecompressionConfig::new();
        assert_eq!(read_ok(dcfg.gzip_reader(Cursor::new(G1))), b"Hello, marbhttp streaming codec! ".repeat(20));
        super::io_err::assert_io_err(&dcfg.gzip_reader(Cursor::new(BOMB)).read_to_end(&mut Vec::new()).unwrap_err(), ErrorKind::InvalidData, &marbhttp_body_secure::codec::CodecError::ExpansionRatioExceeded);

        let ncfg = SecureNdjsonConfig::new().with_max_record_bytes(8).with_max_records(2).with_max_stream_bytes(14).with_require_utf8(true).with_allow_trailing_without_lf(false).with_skip_empty_lines(true);
        let mut nw = ncfg.writer(Vec::new());
        assert!(matches!(nw.write_record(b"123456789"), Err(NdjsonWriteError::Ndjson(NdjsonError::RecordTooLarge))));
        assert!(matches!(nw.write_record(b"\xFF\xFE"), Err(NdjsonWriteError::Ndjson(NdjsonError::InvalidUtf8))));
        assert_eq!((nw.write_record(b"{\"a\":1}").unwrap(), nw.records_written(), nw.wire_written()), (8, 1, 8));
        assert!(matches!(nw.write_record(b"{\"b\":2}"), Err(NdjsonWriteError::Ndjson(NdjsonError::StreamTooLarge))));
        assert_eq!(nw.write_record(b"{}").unwrap(), 3);
        assert!(matches!(nw.write_record(b"{}"), Err(NdjsonWriteError::Ndjson(NdjsonError::TooManyRecords))));

        let dcfg2 = SecureDecompressionConfig::new().with_max_output_bytes(128).with_max_expansion_ratio(20).with_ratio_grace_bytes(64);
        assert_eq!((dcfg2.inner.max_output_bytes, dcfg2.inner.max_expansion_ratio, dcfg2.inner.ratio_grace_bytes), (128, 20, 64));
        check_codec_err(dcfg2.gzip_reader(Cursor::new(G1)), marbhttp_body_secure::codec::CodecError::DecompressedTooLarge);

        let short_cfg = SecureMultipartConfig::new().with_max_boundary_len(32);
        assert_eq!(
            (SecureMultipartEncoder::try_from_random_bytes([0x42; 30], short_cfg), SecureMultipartEncoder::try_with_random_boundary(short_cfg)),
            (Err(MultipartError::InvalidBoundary), Err(MultipartError::InvalidBoundary))
        );
        assert!(SecureMultipartEncoder::try_from_random_bytes([0x42; 30], SecureMultipartConfig::new()).is_ok() && SecureMultipartEncoder::try_with_random_boundary(SecureMultipartConfig::new()).is_ok());

        let mut tbody = SecureBodyConfig::new().with_timeout(BodyTimeoutConfig::new()).wrap_body_std(Full::new(b"fast-body".as_slice()));
        assert!(matches!(tbody.next_frame().unwrap(), Some(BodyFrame::Data(b"fast-body"))));
        assert_eq!((tbody.next_frame().unwrap(), tbody.guard().bytes_received()), (None, 9));

        // Decompression bomb via SecureDecompressionConfig::gzip_reader stays strictly latched on repeated reads
        let mut bomb_reader = dcfg.gzip_reader(Cursor::new(BOMB));
        let mut tmp = [0u8; 64];
        super::io_err::assert_io_err(&bomb_reader.read_to_end(&mut Vec::new()).unwrap_err(), ErrorKind::InvalidData, &marbhttp_body_secure::codec::CodecError::ExpansionRatioExceeded);
        for _ in 0..3 {
            super::io_err::assert_io_err(&bomb_reader.read(&mut tmp).unwrap_err(), ErrorKind::InvalidData, &marbhttp_body_secure::codec::CodecError::ExpansionRatioExceeded);
        }

        // TimeoutBody checks clock BEFORE polling inner body so stalled WouldBlock sockets always time out
        use core::time::Duration;
        use marbhttp_body_secure::timeout::{BodyTimeoutError, TimeoutBody, TimeoutBodyError};
        struct StalledWouldBlockBody(usize);
        impl Body for StalledWouldBlockBody {
            type Data = &'static [u8];
            type Trailers = ();
            type Error = std::io::Error;
            fn next_frame(&mut self) -> Result<Option<BodyFrame<Self::Data, Self::Trailers>>, Self::Error> {
                self.0 += 1;
                Err(std::io::Error::new(ErrorKind::WouldBlock, "stalled"))
            }
        }
        let base_t = BodyTimeoutConfig::new().with_idle_timeout(Some(Duration::from_secs(10))).with_total_deadline(Some(Duration::from_secs(10))).with_min_bytes_per_sec(0);
        for (cfg, advance_ms, expected, check_polls) in [
            (base_t.with_idle_timeout(Some(Duration::from_millis(100))), 150, BodyTimeoutError::IdleTimeout, true),
            (base_t.with_total_deadline(Some(Duration::from_millis(200))), 250, BodyTimeoutError::TotalDeadlineExceeded, true),
            (base_t.with_min_bytes_per_sec(1024).with_throughput_grace(Duration::from_millis(100)), 500, BodyTimeoutError::ThroughputTooLow, false),
        ] {
            let clk = super::CountingClock::new(0);
            let mut tb = TimeoutBody::new(StalledWouldBlockBody(0), cfg, &clk);
            assert!(matches!(tb.next_frame(), Err(TimeoutBodyError::Body(ref e)) if e.kind() == ErrorKind::WouldBlock));
            clk.advance(Duration::from_millis(advance_ms));
            assert!(matches!(tb.next_frame(), Err(TimeoutBodyError::Timeout(e)) if e == expected));
            if check_polls {
                assert_eq!(tb.inner().0, 1);
                assert!(matches!(tb.next_frame(), Err(TimeoutBodyError::Timeout(e)) if e == expected));
            }
        }
    }

    fn read_ok(mut r: impl Read) -> Vec<u8> {
        let mut out = Vec::new();
        r.read_to_end(&mut out).unwrap();
        out
    }

    fn check_codec_err(mut r: impl Read, exp: marbhttp_body_secure::codec::CodecError) {
        super::io_err::assert_io_err(&r.read_to_end(&mut Vec::new()).unwrap_err(), ErrorKind::InvalidData, &exp);
    }

    #[test]
    fn secure_decompression_zstd_and_brotli_window_bounds_reader_body_and_bombs() {
        use marbhttp_body_secure::codec::{BrotliEncoder, CodecError, CompressionLevel, GzipEncoder, StreamCodec, DEFAULT_MAX_BROTLI_WINDOW_BYTES, DEFAULT_MAX_ZSTD_WINDOW_BYTES};

        fn zstd_raw_frame(payload: &[u8], wd: u8) -> Vec<u8> {
            [0xFD2F_B528u32.to_le_bytes().as_slice(), &[0x00, wd], &(1u32 | ((payload.len() as u32) << 3)).to_le_bytes()[..3], payload].concat()
        }
        fn zstd_rle_bomb(mut rem: usize) -> Vec<u8> {
            let mut out = [0xFD2F_B528u32.to_le_bytes().as_slice(), &[0x00, 0x38]].concat();
            while rem > 0 {
                let take = rem.min(128 * 1024);
                rem -= take;
                out.extend_from_slice(&(u32::from(rem == 0) | 2 | ((take as u32) << 3)).to_le_bytes()[..3]);
                out.push(b'A');
            }
            out
        }

        let cfg = SecureDecompressionConfig::new();
        assert_eq!((cfg.max_zstd_window_bytes, cfg.max_brotli_window_bytes), (DEFAULT_MAX_ZSTD_WINDOW_BYTES, DEFAULT_MAX_BROTLI_WINDOW_BYTES));

        let plain = b"SecureDecompressionConfig streaming payload! ".repeat(20);
        let (zstd_1k, zstd_4k) = (zstd_raw_frame(&plain, 0x00), zstd_raw_frame(&plain, 2 << 3));
        let br_wire = super::codec_driver::codec_all(BrotliEncoder::with_level(CompressionLevel::Default), &plain).unwrap();
        assert!(br_wire.len() < plain.len());

        assert_eq!(read_ok(cfg.zstd_reader(Cursor::new(&zstd_1k))), plain);
        assert_eq!(read_ok(cfg.br_reader(Cursor::new(&br_wire))), plain);
        for (tok, tok_upper, stacked_hdr, wire) in [(b"zstd".as_slice(), b"ZSTD".as_slice(), b"zstd, gzip".as_slice(), zstd_1k.as_slice()), (b"br", b"BR", b"br, gzip", br_wire.as_slice())] {
            assert_eq!(read_ok(cfg.reader_for_encoding(Cursor::new(wire), tok).unwrap()), plain);
            assert_eq!(super::body_drain::drain_body_data(cfg.body_for_encoding(Full::new(wire), tok_upper).unwrap()).unwrap(), plain);
            let stacked = super::codec_driver::codec_all(GzipEncoder::new(), wire).unwrap();
            assert_eq!(read_ok(cfg.reader_for_encoding(Cursor::new(&stacked), stacked_hdr).unwrap()), plain);
        }

        let tight_z = cfg.with_max_zstd_window_bytes(2048);
        let tight_b = cfg.with_max_brotli_window_bytes(32 * 1024);
        assert_eq!((tight_z.max_zstd_window_bytes, tight_b.max_brotli_window_bytes), (2048, 32 * 1024));
        check_codec_err(tight_z.zstd_reader(Cursor::new(&zstd_4k)), CodecError::DecompressedTooLarge);
        check_codec_err(tight_b.br_reader(Cursor::new(&br_wire)), CodecError::DecompressedTooLarge);
        for (tcfg, tok, wire) in [(tight_z, b"zstd".as_slice(), zstd_4k.as_slice()), (tight_b, b"br", br_wire.as_slice())] {
            check_codec_err(tcfg.reader_for_encoding(Cursor::new(wire), tok).unwrap(), CodecError::DecompressedTooLarge);
            assert_eq!(tcfg.decoder_for_encoding(tok).unwrap().process(wire, &mut [0u8; 64], true), Err(CodecError::DecompressedTooLarge));
            assert_eq!(super::body_drain::drain_body_data(tcfg.body_for_encoding(Full::new(wire), tok).unwrap()), Err(CodecError::DecompressedTooLarge));
        }

        let z_bomb = zstd_rle_bomb(512 * 1024);
        let mut z_bomb_r = cfg.zstd_reader(Cursor::new(&z_bomb));
        super::io_err::assert_io_err(&z_bomb_r.read_to_end(&mut Vec::new()).unwrap_err(), ErrorKind::InvalidData, &CodecError::ExpansionRatioExceeded);
        for _ in 0..3 {
            super::io_err::assert_io_err(&z_bomb_r.read(&mut [0u8; 32]).unwrap_err(), ErrorKind::InvalidData, &CodecError::ExpansionRatioExceeded);
        }
        check_codec_err(cfg.reader_for_encoding(Cursor::new(&z_bomb), b"zstd").unwrap(), CodecError::ExpansionRatioExceeded);

        let b_bomb = super::codec_driver::codec_all(BrotliEncoder::with_level(CompressionLevel::Default), &vec![0u8; 512 * 1024]).unwrap();
        assert!(b_bomb.len() < 4096);
        let ratio_cfg = cfg.with_max_output_bytes(2 * 1024 * 1024).with_max_expansion_ratio(20).with_ratio_grace_bytes(4096);
        check_codec_err(ratio_cfg.br_reader(Cursor::new(&b_bomb)), CodecError::ExpansionRatioExceeded);
        check_codec_err(ratio_cfg.reader_for_encoding(Cursor::new(&b_bomb), b"br").unwrap(), CodecError::ExpansionRatioExceeded);
        let cap_cfg = cfg.with_max_output_bytes(16 * 1024).with_max_expansion_ratio(0);
        check_codec_err(cap_cfg.br_reader(Cursor::new(&b_bomb)), CodecError::DecompressedTooLarge);
        assert_eq!(super::body_drain::drain_body_data(cap_cfg.body_for_encoding(Full::new(b_bomb.as_slice()), b"br").unwrap()), Err(CodecError::DecompressedTooLarge));
    }

    #[test]
    fn secure_timeout_config_enforces_body_and_timeout_limits() {
        use marbhttp_body_secure::{BodyClock, BodyTimeoutConfig, BodyTimeoutError, Framing, SecureBodyConfig, SecureBodyError, SecureTimeoutConfig};
        use std::cell::Cell;
        use std::io::Read;
        use std::rc::Rc;
        use std::time::Duration;

        #[derive(Clone)]
        struct StepClock(Rc<Cell<u64>>);
        impl BodyClock for StepClock {
            fn now(&self) -> Duration {
                Duration::from_millis(self.0.get())
            }
        }

        let cfg = SecureTimeoutConfig::new(SecureBodyConfig::new().with_max_body(8), BodyTimeoutConfig::new().with_idle_timeout(Some(Duration::from_millis(50))).with_total_deadline(Some(Duration::from_millis(100))));

        // 1. body_decoder enforces self.body max_body.
        let err = cfg.body_decoder(Framing::ContentLength(16));
        assert_eq!(err.unwrap_err(), SecureBodyError::BodyTooLarge);
        assert!(cfg.body_decoder(Framing::ContentLength(8)).is_ok());

        // 2. body_reader_with_clock enforces self.body max_body.
        let clock = StepClock(Rc::new(Cell::new(0)));
        let mut r = cfg.body_reader_with_clock(Cursor::new(b"0123456789abcdef"), Framing::CloseDelimited, clock).unwrap();
        let mut buf = Vec::new();
        let err = r.read_to_end(&mut buf).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidData);
        assert_eq!(err.get_ref().and_then(|e| e.downcast_ref::<SecureBodyError>()), Some(&SecureBodyError::BodyTooLarge));

        // 3. body_reader_with_clock enforces self.timeout idle timeout via the clock.
        struct OneByteReader<'a>(&'a [u8]);
        impl Read for OneByteReader<'_> {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                if self.0.is_empty() || buf.is_empty() {
                    return Ok(0);
                }
                buf[0] = self.0[0];
                self.0 = &self.0[1..];
                Ok(1)
            }
        }
        let now = Rc::new(Cell::new(0u64));
        let mut r = cfg.body_reader_with_clock(OneByteReader(b"abcd"), Framing::ContentLength(4), StepClock(now.clone())).unwrap();
        let mut one = [0u8; 1];
        assert_eq!(r.read(&mut one).unwrap(), 1);
        now.set(60);
        let err = r.read(&mut one).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::TimedOut);
        assert_eq!(err.get_ref().and_then(|e| e.downcast_ref::<BodyTimeoutError>()), Some(&BodyTimeoutError::IdleTimeout));
    }
}
