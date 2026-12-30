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
#[path = "../../marbhttp-body/tests/common/gzip_fixtures.rs"]
mod gzip_fixtures;
#[cfg(feature = "std")]
#[path = "../../marbhttp-body/tests/common/io_err.rs"]
mod io_err;
use clock::CountingClock;
use core::time::Duration;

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
    let cfg = BodyTimeoutConfig::new().with_idle_timeout(Some(Duration::from_secs(5))).with_total_deadline(Some(Duration::from_secs(20))).with_min_bytes_per_sec(100).with_throughput_grace(Duration::from_secs(2));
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
    let tcfg = SecureBodyConfig::new().with_timeout(BodyTimeoutConfig::new().with_idle_timeout(Some(Duration::from_secs(3))).with_total_deadline(Some(Duration::from_secs(10))).with_min_bytes_per_sec(0));
    assert_eq!(tcfg, SecureTimeoutConfig::new(SecureBodyConfig::new(), tcfg.timeout));
    let inner = IterBody::new([Ok::<BodyFrame<&[u8], ()>, &'static str>(BodyFrame::Data(b"hello")), Ok(BodyFrame::Data(b"world"))].into_iter());
    let mut body = tcfg.wrap_body(inner, &clock);
    assert!(matches!(body.next_frame().unwrap(), Some(BodyFrame::Data(b"hello"))));
    clock.advance(Duration::from_secs(4));
    assert_eq!((body.next_frame(), body.is_end_stream()), (Err(TimeoutBodyError::Timeout(BodyTimeoutError::IdleTimeout)), true));

    let mk_frames = || IterBody::new([Ok::<BodyFrame<&[u8], ()>, core::convert::Infallible>(BodyFrame::Data(b"abc")), Ok(BodyFrame::Data(b"def"))].into_iter());
    let disabled = BodyTimeoutConfig::new().with_idle_timeout(None).with_total_deadline(None).with_min_bytes_per_sec(0);
    let clk = CountingClock::new(1);
    let mut tb_disabled = TimeoutBody::new(mk_frames(), disabled, &clk);
    assert!(matches!(tb_disabled.next_frame().unwrap(), Some(BodyFrame::Data(b"abc"))));
    assert!(matches!(tb_disabled.next_frame().unwrap(), Some(BodyFrame::Data(b"def"))));
    assert_eq!((tb_disabled.next_frame().unwrap(), clk.reads.get(), tb_disabled.guard().bytes_received()), (None, 0, 6));

    let clk2 = CountingClock::new(0);
    let active = BodyTimeoutConfig::new().with_idle_timeout(Some(Duration::from_secs(5))).with_total_deadline(Some(Duration::from_secs(20))).with_min_bytes_per_sec(0);
    let mut tb = TimeoutBody::new(mk_frames(), active, &clk2);
    assert!(matches!(tb.next_frame().unwrap(), Some(BodyFrame::Data(b"abc"))) && clk2.reads.get() == 2);
    clk2.now.set(Duration::from_secs(10));
    assert_eq!(tb.next_frame(), Err(TimeoutBodyError::Timeout(BodyTimeoutError::IdleTimeout)));
    assert_eq!(clk2.reads.get(), 3);
    assert_eq!((tb.next_frame(), clk2.reads.get()), (Err(TimeoutBodyError::Timeout(BodyTimeoutError::IdleTimeout)), 3));

    // Blocking inner.next_frame() that exceeds idle timeout, total deadline, or throughput while blocked must be caught immediately and latched.
    type FrameOutcome<E> = Result<Option<BodyFrame<&'static [u8], ()>>, E>;
    struct BlockingBody<'a, E> {
        clk: &'a CountingClock,
        delay: Duration,
        outcome: Option<FrameOutcome<E>>,
    }
    impl<E> Body for BlockingBody<'_, E> {
        type Data = &'static [u8];
        type Trailers = ();
        type Error = E;
        fn next_frame(&mut self) -> Result<Option<BodyFrame<Self::Data, Self::Trailers>>, Self::Error> {
            self.clk.advance(self.delay);
            self.outcome.take().unwrap_or(Ok(None))
        }
    }
    let base_blk = BodyTimeoutConfig::new().with_idle_timeout(Some(Duration::from_secs(5))).with_total_deadline(Some(Duration::from_secs(10))).with_min_bytes_per_sec(0);
    let tp_cfg = BodyTimeoutConfig::new().with_idle_timeout(None).with_total_deadline(None).with_min_bytes_per_sec(1024).with_throughput_grace(Duration::from_secs(1));
    for (cfg, delay, outcome, expected) in [
        (base_blk, 6, Ok(Some(BodyFrame::Data(b"late".as_slice()))), BodyTimeoutError::IdleTimeout),
        (base_blk.with_idle_timeout(None), 11, Ok(None), BodyTimeoutError::TotalDeadlineExceeded),
        (tp_cfg, 3, Err("transient"), BodyTimeoutError::ThroughputTooLow),
    ] {
        let clk = CountingClock::new(0);
        let mut tb = TimeoutBody::new(BlockingBody { clk: &clk, delay: Duration::from_secs(delay), outcome: Some(outcome) }, cfg, &clk);
        assert_eq!(tb.next_frame(), Err(TimeoutBodyError::Timeout(expected)));
        assert_eq!((tb.is_end_stream(), tb.next_frame()), (true, Err(TimeoutBodyError::Timeout(expected))));
    }

    let mut gd = BodyTimeoutGuard::new(disabled);
    assert!(gd.check(Duration::from_secs(100)).is_ok() && gd.record_progress(10, Duration::from_secs(200)).is_ok() && gd.bytes_received() == 10);

    // Steady-state reads after non-empty progress query the clock once post-op (catching both
    // pre-op idle gaps and stalls inside `op()`, including on the final chunk), while the initial
    // call and calls after errors/0-byte reads also check pre-op deadlines.
    let hot_clk = CountingClock::new(0);
    let hot_cfg = BodyTimeoutConfig::new().with_idle_timeout(Some(Duration::from_secs(5))).with_total_deadline(Some(Duration::from_secs(20))).with_min_bytes_per_sec(5).with_throughput_grace(Duration::from_secs(2));
    let frames =
        IterBody::new([Ok::<BodyFrame<&[u8], ()>, core::convert::Infallible>(BodyFrame::Data(b"chunk-1")), Ok(BodyFrame::Data(b"chunk-2")), Ok(BodyFrame::Data(b"chunk-3")), Ok(BodyFrame::Data(b"chunk-4"))].into_iter());
    let mut hot_tb = TimeoutBody::new(frames, hot_cfg, &hot_clk);
    assert!(matches!(hot_tb.next_frame().unwrap(), Some(BodyFrame::Data(b"chunk-1"))));
    assert_eq!(hot_clk.reads.get(), 2, "first read anchors start + checks post-read");
    hot_clk.advance(Duration::from_secs(1));
    assert!(matches!(hot_tb.next_frame().unwrap(), Some(BodyFrame::Data(b"chunk-2"))));
    assert_eq!(hot_clk.reads.get(), 3, "steady-state read #2 queries clock once post-op");
    hot_clk.advance(Duration::from_secs(1));
    assert!(matches!(hot_tb.next_frame().unwrap(), Some(BodyFrame::Data(b"chunk-3"))));
    assert_eq!(hot_clk.reads.get(), 4, "steady-state read #3 queries clock once post-op");
    hot_clk.advance(Duration::from_secs(1));
    assert!(matches!(hot_tb.next_frame().unwrap(), Some(BodyFrame::Data(b"chunk-4"))));
    assert_eq!(hot_clk.reads.get(), 5, "steady-state read #4 queries clock once post-op");
    assert_eq!(hot_tb.next_frame().unwrap(), None);
    assert_eq!(hot_clk.reads.get(), 6, "EOF read after steady-state progress queries clock once post-op");

    // Final-chunk stall regression: after an initial fast chunk, a stall during the final non-empty chunk
    // must be rejected immediately on that chunk (not deferred to a subsequent read that may never happen).
    struct TwoChunkStallBody<'a> {
        clk: &'a CountingClock,
        step: u8,
        second_delay: Duration,
    }
    impl Body for TwoChunkStallBody<'_> {
        type Data = &'static [u8];
        type Trailers = ();
        type Error = core::convert::Infallible;
        fn next_frame(&mut self) -> Result<Option<BodyFrame<Self::Data, Self::Trailers>>, Self::Error> {
            match self.step {
                0 => {
                    self.step = 1;
                    Ok(Some(BodyFrame::Data(b"first")))
                }
                1 => {
                    self.step = 2;
                    self.clk.advance(self.second_delay);
                    Ok(Some(BodyFrame::Data(b"final-slow-chunk")))
                }
                _ => Ok(None),
            }
        }
    }
    for (cfg, delay, expected) in [
        (BodyTimeoutConfig::new().with_idle_timeout(Some(Duration::from_secs(5))).with_total_deadline(Some(Duration::from_secs(20))).with_min_bytes_per_sec(0), 6, BodyTimeoutError::IdleTimeout),
        (BodyTimeoutConfig::new().with_idle_timeout(None).with_total_deadline(Some(Duration::from_secs(10))).with_min_bytes_per_sec(0), 11, BodyTimeoutError::TotalDeadlineExceeded),
        (BodyTimeoutConfig::new().with_idle_timeout(None).with_total_deadline(None).with_min_bytes_per_sec(1024).with_throughput_grace(Duration::from_secs(1)), 3, BodyTimeoutError::ThroughputTooLow),
    ] {
        let clk = CountingClock::new(0);
        let mut tb = TimeoutBody::new(TwoChunkStallBody { clk: &clk, step: 0, second_delay: Duration::from_secs(delay) }, cfg, &clk);
        assert!(matches!(tb.next_frame().unwrap(), Some(BodyFrame::Data(b"first"))));
        assert_eq!(tb.next_frame(), Err(TimeoutBodyError::Timeout(expected)));
        let latched_reads = clk.reads.get();
        assert_eq!(tb.next_frame(), Err(TimeoutBodyError::Timeout(expected)));
        assert_eq!(clk.reads.get(), latched_reads, "latched guard must not query clock");
    }
    assert!(core::mem::size_of::<BodyTimeoutGuard>() <= 96);

    // Exact nanosecond boundary semantics for idle timeout, total deadline, and throughput grace/rate.
    let exact_cfg = BodyTimeoutConfig::new().with_idle_timeout(Some(Duration::from_secs(5))).with_total_deadline(Some(Duration::from_secs(10))).with_min_bytes_per_sec(100).with_throughput_grace(Duration::from_secs(2));
    let mut eg = BodyTimeoutGuard::new(exact_cfg);
    assert_eq!(eg.record_progress(200, Duration::from_secs(0)), Ok(()));
    // Exactly at grace boundary (2s) and exact idle boundary (5s) still pass when rate >= 100 B/s.
    assert_eq!(eg.record_progress(300, Duration::from_secs(5)), Ok(()));
    // Exactly at idle + total boundary (10s) with 1000 bytes (100 B/s) passes.
    assert_eq!(eg.record_progress(500, Duration::from_secs(10)), Ok(()));
    // 1 ns past total deadline fails immediately with TotalDeadlineExceeded.
    assert_eq!(eg.record_progress(500, Duration::new(10, 1)), Err(BodyTimeoutError::TotalDeadlineExceeded));

    let mut ig = BodyTimeoutGuard::new(exact_cfg);
    assert_eq!(ig.record_progress(600, Duration::from_secs(0)), Ok(()));
    // 1 ns past idle timeout fails immediately with IdleTimeout.
    assert_eq!(ig.record_progress(600, Duration::new(5, 1)), Err(BodyTimeoutError::IdleTimeout));

    // Mid-stream stall inside op() on call #2 is still accounted for on call #3 because last_progress_ns anchors to pre_now.
    struct MidStallBody<'a> {
        clk: &'a CountingClock,
        step: usize,
    }
    impl Body for MidStallBody<'_> {
        type Data = &'static [u8];
        type Trailers = ();
        type Error = core::convert::Infallible;
        fn next_frame(&mut self) -> Result<Option<BodyFrame<Self::Data, Self::Trailers>>, Self::Error> {
            self.step += 1;
            if self.step == 2 {
                self.clk.advance(Duration::from_secs(6));
            }
            Ok(if self.step <= 3 { Some(BodyFrame::Data(b"ok")) } else { None })
        }
    }
    let stall_clk = CountingClock::new(0);
    let stall_cfg = BodyTimeoutConfig::new().with_idle_timeout(Some(Duration::from_secs(5))).with_total_deadline(Some(Duration::from_secs(30))).with_min_bytes_per_sec(0);
    let mut stall_tb = TimeoutBody::new(MidStallBody { clk: &stall_clk, step: 0 }, stall_cfg, &stall_clk);
    assert!(matches!(stall_tb.next_frame().unwrap(), Some(BodyFrame::Data(b"ok"))));
    assert_eq!(stall_tb.next_frame(), Err(TimeoutBodyError::Timeout(BodyTimeoutError::IdleTimeout)));
    assert_eq!(stall_tb.next_frame(), Err(TimeoutBodyError::Timeout(BodyTimeoutError::IdleTimeout)));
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
        let mut out = Vec::new();
        dcfg.gzip_reader(Cursor::new(G1)).read_to_end(&mut out).unwrap();
        assert_eq!(out, b"Hello, marbhttp streaming codec! ".repeat(20));
        assert_eq!(dcfg.gzip_reader(Cursor::new(BOMB)).read_to_end(&mut Vec::new()).unwrap_err().kind(), ErrorKind::InvalidData);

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
        let err = dcfg2.gzip_reader(Cursor::new(G1)).read_to_end(&mut Vec::new()).unwrap_err();
        super::io_err::assert_io_err(&err, ErrorKind::InvalidData, &marbhttp_body_secure::codec::CodecError::DecompressedTooLarge);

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
        assert_eq!(bomb_reader.read_to_end(&mut Vec::new()).unwrap_err().kind(), ErrorKind::InvalidData);
        for _ in 0..3 {
            assert_eq!(bomb_reader.read(&mut tmp).unwrap_err().kind(), ErrorKind::InvalidData);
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

    #[test]
    fn secure_decompression_zstd_window_bounds_reader_body_and_bombs() {
        use marbhttp_body_secure::codec::{CodecError, GzipEncoder, StreamCodec, DEFAULT_MAX_ZSTD_WINDOW_BYTES};

        fn zstd_raw_frame(payload: &[u8], wd: u8) -> Vec<u8> {
            let mut out = 0xFD2F_B528u32.to_le_bytes().to_vec();
            out.push(0x00); // single_segment=0, no checksum, no fcs
            out.push(wd);
            let hdr = 1u32 | ((payload.len() as u32) << 3);
            out.extend_from_slice(&hdr.to_le_bytes()[..3]);
            out.extend_from_slice(payload);
            out
        }

        fn zstd_rle_bomb(count: usize) -> Vec<u8> {
            let mut out = 0xFD2F_B528u32.to_le_bytes().to_vec();
            out.push(0x00);
            out.push(0x38); // 128 KiB window
            let mut rem = count;
            while rem > 0 {
                let take = rem.min(128 * 1024);
                rem -= take;
                let hdr = u32::from(rem == 0) | (1u32 << 1) | ((take as u32) << 3);
                out.extend_from_slice(&hdr.to_le_bytes()[..3]);
                out.push(b'A');
            }
            out
        }

        let cfg = SecureDecompressionConfig::new();
        assert_eq!(cfg.max_zstd_window_bytes, DEFAULT_MAX_ZSTD_WINDOW_BYTES);
        fn read_ok(mut r: impl Read) -> Vec<u8> {
            let mut out = Vec::new();
            r.read_to_end(&mut out).unwrap();
            out
        }
        fn check_err(mut r: impl Read, exp: CodecError) {
            super::io_err::assert_io_err(&r.read_to_end(&mut Vec::new()).unwrap_err(), ErrorKind::InvalidData, &exp);
        }

        let plain = b"SecureDecompressionConfig zstd streaming payload! ".repeat(12);
        let (zstd_1k, zstd_4k) = (zstd_raw_frame(&plain, 0x00), zstd_raw_frame(&plain, 2 << 3));

        assert_eq!(read_ok(cfg.zstd_reader(Cursor::new(&zstd_1k))), plain);
        assert_eq!(read_ok(cfg.reader_for_encoding(Cursor::new(&zstd_1k), b"zstd").unwrap()), plain);
        assert_eq!(super::body_drain::drain_body_data(cfg.body_for_encoding(Full::new(zstd_1k.as_slice()), b"ZSTD").unwrap()).unwrap(), plain);

        // Stacked "zstd, gzip" via reader_for_encoding
        let mut stacked_wire = vec![0u8; zstd_1k.len() + 128];
        let p = GzipEncoder::new().process(&zstd_1k, &mut stacked_wire, true).unwrap();
        assert!(p.finished);
        stacked_wire.truncate(p.produced);
        assert_eq!(read_ok(cfg.reader_for_encoding(Cursor::new(&stacked_wire), b"zstd, gzip").unwrap()), plain);

        // Window bound enforcement propagated to zstd_reader, decoder_for_encoding, body_for_encoding, and reader_for_encoding!
        let tight_win = SecureDecompressionConfig::new().with_max_zstd_window_bytes(2048);
        assert_eq!(tight_win.max_zstd_window_bytes, 2048);
        check_err(tight_win.zstd_reader(Cursor::new(&zstd_4k)), CodecError::DecompressedTooLarge);
        check_err(tight_win.reader_for_encoding(Cursor::new(&zstd_4k), b"zstd").unwrap(), CodecError::DecompressedTooLarge);
        assert_eq!(tight_win.decoder_for_encoding(b"zstd").unwrap().process(&zstd_4k, &mut [0u8; 64], true), Err(CodecError::DecompressedTooLarge));
        assert_eq!(super::body_drain::drain_body_data(tight_win.body_for_encoding(Full::new(zstd_4k.as_slice()), b"zstd").unwrap()), Err(CodecError::DecompressedTooLarge));

        // Decompression bomb via zstd_reader and decoder_for_encoding("zstd") latches error
        let bomb = zstd_rle_bomb(512 * 1024);
        let mut bomb_reader = cfg.zstd_reader(Cursor::new(&bomb));
        super::io_err::assert_io_err(&bomb_reader.read_to_end(&mut Vec::new()).unwrap_err(), ErrorKind::InvalidData, &CodecError::ExpansionRatioExceeded);
        for _ in 0..3 {
            assert_eq!(bomb_reader.read(&mut [0u8; 32]).unwrap_err().kind(), ErrorKind::InvalidData);
        }
        check_err(cfg.reader_for_encoding(Cursor::new(&bomb), b"zstd").unwrap(), CodecError::ExpansionRatioExceeded);
    }

    #[test]
    fn secure_decompression_brotli_window_bounds_reader_body_and_bombs() {
        use marbhttp_body_secure::codec::{BrotliEncoder, CodecError, CompressionLevel, GzipEncoder, StreamCodec, DEFAULT_MAX_BROTLI_WINDOW_BYTES};

        fn read_ok(mut r: impl Read) -> Vec<u8> {
            let mut out = Vec::new();
            r.read_to_end(&mut out).unwrap();
            out
        }
        fn check_err(mut r: impl Read, exp: CodecError) {
            super::io_err::assert_io_err(&r.read_to_end(&mut Vec::new()).unwrap_err(), ErrorKind::InvalidData, &exp);
        }
        fn encode_all(mut enc: impl StreamCodec, data: &[u8]) -> Vec<u8> {
            let mut out = Vec::new();
            let mut tmp = [0u8; 4096];
            let mut pos = 0usize;
            loop {
                let p = enc.process(&data[pos..], &mut tmp, true).unwrap();
                pos += p.consumed;
                out.extend_from_slice(&tmp[..p.produced]);
                if p.finished {
                    return out;
                }
            }
        }

        let cfg = SecureDecompressionConfig::new();
        assert_eq!(cfg.max_brotli_window_bytes, DEFAULT_MAX_BROTLI_WINDOW_BYTES);

        let plain = b"SecureDecompressionConfig brotli streaming payload! ".repeat(24);
        let br_wire = encode_all(BrotliEncoder::with_level(CompressionLevel::Default), &plain);
        assert!(br_wire.len() < plain.len());

        assert_eq!(read_ok(cfg.br_reader(Cursor::new(&br_wire))), plain);
        assert_eq!(read_ok(cfg.reader_for_encoding(Cursor::new(&br_wire), b"br").unwrap()), plain);
        assert_eq!(super::body_drain::drain_body_data(cfg.body_for_encoding(Full::new(br_wire.as_slice()), b"BR").unwrap()).unwrap(), plain);

        // Stacked "br, gzip" via reader_for_encoding
        let stacked_wire = encode_all(GzipEncoder::new(), &br_wire);
        assert_eq!(read_ok(cfg.reader_for_encoding(Cursor::new(&stacked_wire), b"br, gzip").unwrap()), plain);

        // Window bound enforcement propagated to br_reader, decoder_for_encoding, body_for_encoding, and reader_for_encoding!
        // BrotliEncoder emits WBITS=16 (64 KiB window); capping at 32 KiB must reject before allocating.
        let tight_win = SecureDecompressionConfig::new().with_max_brotli_window_bytes(32 * 1024);
        assert_eq!(tight_win.max_brotli_window_bytes, 32 * 1024);
        check_err(tight_win.br_reader(Cursor::new(&br_wire)), CodecError::DecompressedTooLarge);
        check_err(tight_win.reader_for_encoding(Cursor::new(&br_wire), b"br").unwrap(), CodecError::DecompressedTooLarge);
        assert_eq!(tight_win.decoder_for_encoding(b"br").unwrap().process(&br_wire, &mut [0u8; 64], true), Err(CodecError::DecompressedTooLarge));
        assert_eq!(super::body_drain::drain_body_data(tight_win.body_for_encoding(Full::new(br_wire.as_slice()), b"br").unwrap()), Err(CodecError::DecompressedTooLarge));

        // Decompression bomb via br_reader and reader_for_encoding("br")
        let bomb_wire = encode_all(BrotliEncoder::with_level(CompressionLevel::Default), &vec![0u8; 512 * 1024]);
        assert!(bomb_wire.len() < 4096);
        let ratio_cfg = SecureDecompressionConfig::new().with_max_output_bytes(2 * 1024 * 1024).with_max_expansion_ratio(20).with_ratio_grace_bytes(4096);
        check_err(ratio_cfg.br_reader(Cursor::new(&bomb_wire)), CodecError::ExpansionRatioExceeded);
        check_err(ratio_cfg.reader_for_encoding(Cursor::new(&bomb_wire), b"br").unwrap(), CodecError::ExpansionRatioExceeded);
        let cap_cfg = SecureDecompressionConfig::new().with_max_output_bytes(16 * 1024).with_max_expansion_ratio(0);
        check_err(cap_cfg.br_reader(Cursor::new(&bomb_wire)), CodecError::DecompressedTooLarge);
        assert_eq!(super::body_drain::drain_body_data(cap_cfg.body_for_encoding(Full::new(bomb_wire.as_slice()), b"br").unwrap()), Err(CodecError::DecompressedTooLarge));
    }
}
