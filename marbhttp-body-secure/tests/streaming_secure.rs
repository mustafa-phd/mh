//! Integration tests for marbhttp-body-secure streaming writers, NDJSON/JSON-seq,
//! decompression-bomb guards, timeout guards, and compiled trailer allowlist fast paths.

#[cfg(feature = "alloc")]
extern crate alloc;

use core::cell::Cell;
use core::time::Duration;

use marbhttp_body_secure::sse::SecureSseEncoder;
use marbhttp_body_secure::timeout::{BodyClock, BodyTimeoutConfig, BodyTimeoutError, BodyTimeoutGuard, SecureTimeoutConfig, TimeoutBody, TimeoutBodyError};
use marbhttp_body_secure::{
    encode_chunk_end_with_compiled_allowlist, encode_chunk_end_with_trailers_config, Body, BodyEncoder, BodyFrame, EncodeError, Framing, IterBody, SecureBodyConfig, SecureChunkedEncoder, SecureNdjsonConfig, SliceSink,
    TrailerAllowlist,
};

struct CountingClock {
    now: Cell<Duration>,
    reads: Cell<usize>,
}

impl CountingClock {
    fn new(secs: u64) -> Self {
        Self { now: Cell::new(Duration::from_secs(secs)), reads: Cell::new(0) }
    }

    fn advance(&self, delta: Duration) {
        self.now.set(self.now.get() + delta);
    }
}

impl BodyClock for &CountingClock {
    fn now(&self) -> Duration {
        self.reads.set(self.reads.get() + 1);
        self.now.get()
    }
}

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
    assert!(matches!(tb.next_frame().unwrap(), Some(BodyFrame::Data(b"abc"))) && clk2.reads.get() == 1);
    clk2.now.set(Duration::from_secs(10));
    assert_eq!(tb.next_frame(), Err(TimeoutBodyError::Timeout(BodyTimeoutError::IdleTimeout)));
    assert_eq!(clk2.reads.get(), 2);
    assert_eq!((tb.next_frame(), clk2.reads.get()), (Err(TimeoutBodyError::Timeout(BodyTimeoutError::IdleTimeout)), 2));

    let mut gd = BodyTimeoutGuard::new(disabled);
    assert!(gd.check(Duration::from_secs(100)).is_ok() && gd.record_progress(10, Duration::from_secs(200)).is_ok() && gd.bytes_received() == 10);
}

#[cfg(feature = "alloc")]
#[test]
fn secure_multipart_body_builder_reexport_works() {
    let mut body = marbhttp_body_secure::multipart::MultipartBodyBuilder::<core::convert::Infallible>::new(b"sec-b").unwrap().field(b"token", b"xyz".to_vec()).unwrap().build().unwrap();
    let (exact, mut total) = (body.size_hint().exact().unwrap(), 0u64);
    while let Some(BodyFrame::Data(d)) = body.next_frame().unwrap() {
        total += d.len() as u64;
    }
    assert_eq!(total, exact);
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

    const G1: &[u8] = &[
        31, 139, 8, 0, 118, 200, 47, 107, 2, 255, 243, 72, 205, 201, 201, 215, 81, 200, 77, 44, 74, 202, 40, 41, 41, 80, 40, 46, 41, 74, 77, 204, 205, 204, 75, 87, 72, 206, 79, 73, 77, 86, 84, 240, 24, 85, 48, 170, 128,
        190, 10, 0, 134, 165, 12, 232, 148, 2, 0, 0,
    ];
    const BOMB: &[u8] = &[
        31, 139, 8, 0, 118, 200, 47, 107, 2, 255, 237, 193, 1, 1, 0, 0, 0, 128, 144, 254, 175, 238, 8, 10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 106, 235, 142, 151, 215, 0, 0, 1, 0,
    ];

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
        assert_eq!((err.kind(), err.get_ref().and_then(|e| e.downcast_ref::<marbhttp_body_secure::codec::CodecError>())), (ErrorKind::InvalidData, Some(&marbhttp_body_secure::codec::CodecError::DecompressedTooLarge)));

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
        struct StalledWouldBlockBody {
            polls: usize,
        }
        impl Body for StalledWouldBlockBody {
            type Data = &'static [u8];
            type Trailers = ();
            type Error = std::io::Error;
            fn next_frame(&mut self) -> Result<Option<BodyFrame<Self::Data, Self::Trailers>>, Self::Error> {
                self.polls += 1;
                Err(std::io::Error::new(ErrorKind::WouldBlock, "stalled"))
            }
        }
        // Idle timeout fires before polling inner body once clock advances past max_idle
        let clk_idle = super::CountingClock::new(0);
        let cfg_idle = BodyTimeoutConfig::new().with_idle_timeout(Some(Duration::from_millis(100))).with_total_deadline(Some(Duration::from_secs(10))).with_min_bytes_per_sec(0);
        let mut tb_idle = TimeoutBody::new(StalledWouldBlockBody { polls: 0 }, cfg_idle, &clk_idle);
        assert!(matches!(tb_idle.next_frame(), Err(TimeoutBodyError::Body(ref e)) if e.kind() == ErrorKind::WouldBlock));
        assert_eq!(tb_idle.inner().polls, 1);
        clk_idle.advance(Duration::from_millis(150));
        assert!(matches!(tb_idle.next_frame(), Err(TimeoutBodyError::Timeout(BodyTimeoutError::IdleTimeout))));
        assert_eq!(tb_idle.inner().polls, 1); // inner body was NOT polled after deadline elapsed
        assert!(matches!(tb_idle.next_frame(), Err(TimeoutBodyError::Timeout(BodyTimeoutError::IdleTimeout))));

        // Total deadline fires before polling inner body once clock advances past max_total
        let clk_tot = super::CountingClock::new(0);
        let cfg_tot = BodyTimeoutConfig::new().with_idle_timeout(Some(Duration::from_secs(10))).with_total_deadline(Some(Duration::from_millis(200))).with_min_bytes_per_sec(0);
        let mut tb_tot = TimeoutBody::new(StalledWouldBlockBody { polls: 0 }, cfg_tot, &clk_tot);
        assert!(matches!(tb_tot.next_frame(), Err(TimeoutBodyError::Body(ref e)) if e.kind() == ErrorKind::WouldBlock));
        assert_eq!(tb_tot.inner().polls, 1);
        clk_tot.advance(Duration::from_millis(250));
        assert!(matches!(tb_tot.next_frame(), Err(TimeoutBodyError::Timeout(BodyTimeoutError::TotalDeadlineExceeded))));
        assert_eq!(tb_tot.inner().polls, 1);

        // Throughput-too-low fires even when inner body keeps returning WouldBlock
        let clk_tput = super::CountingClock::new(0);
        let cfg_tput =
            BodyTimeoutConfig::new().with_idle_timeout(Some(Duration::from_secs(10))).with_total_deadline(Some(Duration::from_secs(10))).with_min_bytes_per_sec(1024).with_throughput_grace(Duration::from_millis(100));
        let mut tb_tput = TimeoutBody::new(StalledWouldBlockBody { polls: 0 }, cfg_tput, &clk_tput);
        assert!(matches!(tb_tput.next_frame(), Err(TimeoutBodyError::Body(ref e)) if e.kind() == ErrorKind::WouldBlock));
        clk_tput.advance(Duration::from_millis(500));
        assert!(matches!(tb_tput.next_frame(), Err(TimeoutBodyError::Timeout(BodyTimeoutError::ThroughputTooLow))));
    }
}
