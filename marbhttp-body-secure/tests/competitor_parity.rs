//! Integration tests for Body Competitor Parity features in `marbhttp-body-secure`:
//! 1. Policy-enforcing `SecureMultipartBodyBuilder` / `MultipartBodyBuilder` + `Send` assertions
//! 2. `SecureDecompressionConfig::max_encoding_depth`, `body_for_encoding`, `reader_for_encoding`, and stacked bomb guards
//! 3. Direct `std::io::Read` slow-body `TimeoutReader`

#[cfg(feature = "alloc")]
extern crate alloc;

#[cfg(feature = "alloc")]
#[path = "../../marbhttp-body/tests/common/body_drain.rs"]
mod body_drain;
#[cfg(feature = "alloc")]
#[path = "../../marbhttp-body/tests/common/codec_driver.rs"]
mod codec_driver;
#[cfg(feature = "std")]
#[path = "../../marbhttp-body/tests/common/io_err.rs"]
mod io_err;

#[cfg(feature = "std")]
#[path = "common/clock.rs"]
mod clock;
#[cfg(feature = "alloc")]
use marbhttp_body_secure::codec::{CodecError, GzipEncoder, ZlibEncoder};
#[cfg(feature = "alloc")]
use marbhttp_body_secure::multipart::{MultipartBody, MultipartBodyBuilder, MultipartError, SecureMultipartBodyBuilder, SecureMultipartConfig};
#[cfg(feature = "alloc")]
use marbhttp_body_secure::{Body, Full, SecureDecompressionConfig};
#[cfg(feature = "std")]
use {
    clock::CountingClock as TestClock,
    core::time::Duration,
    io_err::assert_io_err,
    marbhttp_body_secure::timeout::{BodyTimeoutConfig, BodyTimeoutError, TimeoutReader},
    marbhttp_body_secure::SecureBodyConfig,
    std::io::{self, Cursor, ErrorKind, Read},
};

#[cfg(feature = "alloc")]
fn assert_send<T: Send>() {}

#[cfg(feature = "alloc")]
fn compress_deflate_gzip(data: &[u8]) -> alloc::vec::Vec<u8> {
    codec_driver::codec_all(GzipEncoder::new(), &codec_driver::codec_all(ZlibEncoder::new(), data).unwrap()).unwrap()
}

#[cfg(feature = "alloc")]
#[test]
fn secure_multipart_body_builder_send_and_policy_enforcement() {
    assert_send::<SecureMultipartBodyBuilder>();
    assert_send::<MultipartBodyBuilder>();
    assert_send::<MultipartBody>();

    let body = MultipartBodyBuilder::<core::convert::Infallible>::new(b"sec-bnd")
        .unwrap()
        .field_with_headers(b"a", b"1", [(b"X-Digest".as_slice(), b"sha256".as_slice())])
        .unwrap()
        .file_with_headers(b"f", b"a.txt", Some(b"text/plain"), [(b"Content-ID".as_slice(), b"<1>".as_slice())], b"hi")
        .unwrap()
        .part_with_headers([(b"X-Custom".as_slice(), b"ok".as_slice())], b"raw")
        .unwrap()
        .build()
        .unwrap();
    let wire = body_drain::drain_body_data(body.boxed()).unwrap();
    assert!(wire.windows(16).any(|w| w == b"X-Digest: sha256"));

    let mk_b = |bnd: &[u8], cfg: SecureMultipartConfig| SecureMultipartBodyBuilder::<core::convert::Infallible>::with_config(bnd, cfg).unwrap();
    for (k, v, err) in
        [(b"X-Test".as_slice(), b"ok\r\nEvil: 1".as_slice(), MultipartError::ForbiddenHeader), (b"X-Bad\r\nName", b"1", MultipartError::MalformedHeader), (b"X_Custom", b"1", MultipartError::ForbiddenHeader)]
    {
        assert_eq!(MultipartBodyBuilder::<core::convert::Infallible>::new(b"b").unwrap().field_with_headers(b"k", b"v", [(k, v)]).unwrap_err(), err);
    }

    let relaxed = SecureMultipartConfig::new().with_strict_no_underscores(false);
    assert!(mk_b(b"b", relaxed).field_with_headers(b"k", b"v", [(b"X_Custom".as_slice(), b"1".as_slice())]).is_ok());
    assert_eq!(mk_b(b"b", relaxed).field_with_headers(b"k", b"v", [(b"Content_Length".as_slice(), b"5".as_slice())]).unwrap_err(), MultipartError::ForbiddenHeader);
    assert_eq!(MultipartBodyBuilder::<core::convert::Infallible>::new(b"b").unwrap().field(b"bad\"name", b"v").unwrap_err(), MultipartError::InvalidField);
    assert_eq!(MultipartBodyBuilder::<core::convert::Infallible>::new(b"b").unwrap().file(b"f", b"evil\r\n.txt", None, b"v").unwrap_err(), MultipartError::InvalidField);

    let tight = SecureMultipartConfig::new()
        .with_max_boundary_len(4)
        .with_max_parts(1)
        .with_max_part_headers(2)
        .with_max_header_name(19)
        .with_max_part_header_line(40)
        .with_max_header_bytes_per_part(66)
        .with_max_total_header_bytes(66);
    assert_eq!(SecureMultipartBodyBuilder::<core::convert::Infallible>::with_config(b"12345", tight).unwrap_err(), MultipartError::InvalidBoundary);
    assert_eq!(SecureMultipartBodyBuilder::<core::convert::Infallible>::from_random_bytes_with_config([1u8; 30], tight).unwrap_err(), MultipartError::InvalidBoundary);
    assert_eq!(mk_b(b"1234", tight).field(b"a", b"1").unwrap().field(b"b", b"2").unwrap_err(), MultipartError::TooManyParts);
    for (hdrs, err) in [
        ([(b"X-A".as_slice(), b"1".as_slice()), (b"X-B", b"2")].as_slice(), MultipartError::TooManyHeaders),
        (&[(b"X-Long-Extra-Header1", b"1")], MultipartError::ForbiddenHeader),
        (&[(b"X-A", b"012345678901234567890123456789012345")], MultipartError::HeaderLineTooLong),
    ] {
        assert_eq!(mk_b(b"1234", tight).field_with_headers(b"a", b"1", hdrs.iter().copied()).unwrap_err(), err);
    }
    let tight_bytes = SecureMultipartConfig::new().with_max_header_bytes_per_part(66).with_max_total_header_bytes(110);
    assert_eq!(mk_b(b"1234", tight_bytes).field_with_headers(b"a", b"1", [(b"X-A".as_slice(), b"12345678".as_slice()), (b"X-B", b"12345678")]).unwrap_err(), MultipartError::HeaderBytesTooLarge);
    assert_eq!(
        mk_b(b"1234", tight_bytes)
            .field_with_headers(b"a", b"1", [(b"X-A".as_slice(), b"123456789012".as_slice())])
            .unwrap()
            .stream_part_with_headers(b"b", None, None, [(b"X-B".as_slice(), b"123456789012".as_slice())], Full::new(b"x"))
            .unwrap_err(),
        MultipartError::HeaderBytesTooLarge
    );
}

#[cfg(feature = "alloc")]
#[test]
fn secure_multipart_body_builder_synthesized_header_budgets() {
    let mk_form = |cfg: SecureMultipartConfig| SecureMultipartBodyBuilder::<core::convert::Infallible>::with_config(b"bnd", cfg).unwrap();
    let mk_br = |cfg: SecureMultipartConfig| SecureMultipartBodyBuilder::<core::convert::Infallible>::byteranges_with_config(b"bnd", cfg).unwrap();

    // 1. field(b"a", b"1"): Content-Disposition: form-data; name="a"\r\n => name=19, line=40, wire=42, count=1.
    let field_exact = SecureMultipartConfig::new().with_max_part_headers(1).with_max_header_name(19).with_max_part_header_line(40).with_max_header_bytes_per_part(42).with_max_total_header_bytes(42);
    assert!(mk_form(field_exact).field(b"a", b"1").is_ok());
    assert_eq!(mk_form(field_exact.with_max_part_headers(0)).field(b"a", b"1").unwrap_err(), MultipartError::TooManyHeaders);
    assert_eq!(mk_form(field_exact.with_max_header_name(18)).field(b"a", b"1").unwrap_err(), MultipartError::ForbiddenHeader);
    assert_eq!(mk_form(field_exact.with_max_part_header_line(39)).field(b"a", b"1").unwrap_err(), MultipartError::HeaderLineTooLong);
    assert_eq!(mk_form(field_exact.with_max_header_bytes_per_part(41)).field(b"a", b"1").unwrap_err(), MultipartError::HeaderBytesTooLarge);
    assert_eq!(mk_form(field_exact.with_max_total_header_bytes(41)).field(b"a", b"1").unwrap_err(), MultipartError::HeaderBytesTooLarge);
    assert_eq!(mk_form(field_exact.with_max_total_header_bytes(83)).field(b"a", b"1").unwrap().field(b"b", b"2").unwrap_err(), MultipartError::HeaderBytesTooLarge);
    assert!(mk_form(field_exact.with_max_total_header_bytes(84)).field(b"a", b"1").unwrap().field(b"b", b"2").is_ok());

    // 2. file(b"f", b"a.txt", Some(b"text/plain"), b"x"): CD line=58/wire=60 + CT line=24/wire=26 => count=2, wire=86.
    let file_exact = SecureMultipartConfig::new().with_max_part_headers(2).with_max_header_name(19).with_max_part_header_line(58).with_max_header_bytes_per_part(86).with_max_total_header_bytes(86);
    assert!(mk_form(file_exact).file(b"f", b"a.txt", Some(b"text/plain"), b"x").is_ok());
    assert_eq!(mk_form(file_exact.with_max_part_headers(1)).file(b"f", b"a.txt", Some(b"text/plain"), b"x").unwrap_err(), MultipartError::TooManyHeaders);
    assert_eq!(mk_form(file_exact.with_max_header_name(18)).file(b"f", b"a.txt", Some(b"text/plain"), b"x").unwrap_err(), MultipartError::ForbiddenHeader);
    assert_eq!(mk_form(file_exact.with_max_part_header_line(57)).file(b"f", b"a.txt", Some(b"text/plain"), b"x").unwrap_err(), MultipartError::HeaderLineTooLong);
    assert_eq!(mk_form(file_exact.with_max_header_bytes_per_part(85)).file(b"f", b"a.txt", Some(b"text/plain"), b"x").unwrap_err(), MultipartError::HeaderBytesTooLarge);
    assert_eq!(mk_form(file_exact.with_max_total_header_bytes(85)).file(b"f", b"a.txt", Some(b"text/plain"), b"x").unwrap_err(), MultipartError::HeaderBytesTooLarge);

    // 3. file_utf8(b"f", "r\u{00e9}.txt", Some(b"text/plain"), b"x"):
    //    `r\u{00e9}.txt` = 7 UTF-8 bytes (5 attr_char + 2 non-attr => 11 pct-encoded bytes).
    //    CD val = 18+1+32+7+11 = 69, CD line = 19+2+69 = 90, CD wire = 92; CT wire = 26 => part wire = 118.
    let utf8_exact = SecureMultipartConfig::new().with_max_part_headers(2).with_max_header_name(19).with_max_part_header_line(90).with_max_header_bytes_per_part(118).with_max_total_header_bytes(118);
    assert!(mk_form(utf8_exact).file_utf8(b"f", "r\u{00e9}.txt", Some(b"text/plain"), b"x").is_ok());
    assert_eq!(mk_form(utf8_exact.with_max_part_headers(1)).file_utf8(b"f", "r\u{00e9}.txt", Some(b"text/plain"), b"x").unwrap_err(), MultipartError::TooManyHeaders);
    assert_eq!(mk_form(utf8_exact.with_max_header_name(18)).file_utf8(b"f", "r\u{00e9}.txt", Some(b"text/plain"), b"x").unwrap_err(), MultipartError::ForbiddenHeader);
    assert_eq!(mk_form(utf8_exact.with_max_part_header_line(89)).file_utf8(b"f", "r\u{00e9}.txt", Some(b"text/plain"), b"x").unwrap_err(), MultipartError::HeaderLineTooLong);
    assert_eq!(mk_form(utf8_exact.with_max_header_bytes_per_part(117)).file_utf8(b"f", "r\u{00e9}.txt", Some(b"text/plain"), b"x").unwrap_err(), MultipartError::HeaderBytesTooLarge);
    assert_eq!(mk_form(utf8_exact.with_max_total_header_bytes(117)).file_utf8(b"f", "r\u{00e9}.txt", Some(b"text/plain"), b"x").unwrap_err(), MultipartError::HeaderBytesTooLarge);

    // 4. stream_part & stream_part_utf8 enforce identical synthesized header budgets.
    assert!(mk_form(file_exact).stream_part(b"f", Some(b"a.txt"), Some(b"text/plain"), Full::new(b"x")).is_ok());
    assert_eq!(mk_form(file_exact.with_max_part_headers(1)).stream_part(b"f", Some(b"a.txt"), Some(b"text/plain"), Full::new(b"x")).unwrap_err(), MultipartError::TooManyHeaders);
    assert_eq!(mk_form(file_exact.with_max_header_name(18)).stream_part(b"f", Some(b"a.txt"), Some(b"text/plain"), Full::new(b"x")).unwrap_err(), MultipartError::ForbiddenHeader);
    assert_eq!(mk_form(file_exact.with_max_part_header_line(57)).stream_part(b"f", Some(b"a.txt"), Some(b"text/plain"), Full::new(b"x")).unwrap_err(), MultipartError::HeaderLineTooLong);
    assert_eq!(mk_form(file_exact.with_max_header_bytes_per_part(85)).stream_part(b"f", Some(b"a.txt"), Some(b"text/plain"), Full::new(b"x")).unwrap_err(), MultipartError::HeaderBytesTooLarge);
    assert_eq!(mk_form(file_exact.with_max_total_header_bytes(85)).stream_part(b"f", Some(b"a.txt"), Some(b"text/plain"), Full::new(b"x")).unwrap_err(), MultipartError::HeaderBytesTooLarge);

    assert!(mk_form(utf8_exact).stream_part_utf8(b"f", Some("r\u{00e9}.txt"), Some(b"text/plain"), Full::new(b"x")).is_ok());
    assert_eq!(mk_form(utf8_exact.with_max_part_headers(1)).stream_part_utf8(b"f", Some("r\u{00e9}.txt"), Some(b"text/plain"), Full::new(b"x")).unwrap_err(), MultipartError::TooManyHeaders);
    assert_eq!(mk_form(utf8_exact.with_max_header_name(18)).stream_part_utf8(b"f", Some("r\u{00e9}.txt"), Some(b"text/plain"), Full::new(b"x")).unwrap_err(), MultipartError::ForbiddenHeader);
    assert_eq!(mk_form(utf8_exact.with_max_part_header_line(89)).stream_part_utf8(b"f", Some("r\u{00e9}.txt"), Some(b"text/plain"), Full::new(b"x")).unwrap_err(), MultipartError::HeaderLineTooLong);
    assert_eq!(mk_form(utf8_exact.with_max_header_bytes_per_part(117)).stream_part_utf8(b"f", Some("r\u{00e9}.txt"), Some(b"text/plain"), Full::new(b"x")).unwrap_err(), MultipartError::HeaderBytesTooLarge);
    assert_eq!(mk_form(utf8_exact.with_max_total_header_bytes(117)).stream_part_utf8(b"f", Some("r\u{00e9}.txt"), Some(b"text/plain"), Full::new(b"x")).unwrap_err(), MultipartError::HeaderBytesTooLarge);

    // 5. byterange_bytes & byterange_stream:
    //    Content-Type: text/plain\r\n (name=12, line=24, wire=26) + Content-Range: bytes 0-3/10\r\n (name=13, line=27, wire=29) => count=2, wire=55.
    let br_exact = SecureMultipartConfig::new().with_max_part_headers(2).with_max_header_name(13).with_max_part_header_line(27).with_max_header_bytes_per_part(55).with_max_total_header_bytes(55);
    assert!(mk_br(br_exact).byterange_bytes(b"text/plain", 0, 3, 10, b"abcd").is_ok());
    assert_eq!(mk_br(br_exact.with_max_part_headers(1)).byterange_bytes(b"text/plain", 0, 3, 10, b"abcd").unwrap_err(), MultipartError::TooManyHeaders);
    assert_eq!(mk_br(br_exact.with_max_header_name(12)).byterange_bytes(b"text/plain", 0, 3, 10, b"abcd").unwrap_err(), MultipartError::ForbiddenHeader);
    assert_eq!(mk_br(br_exact.with_max_part_header_line(26)).byterange_bytes(b"text/plain", 0, 3, 10, b"abcd").unwrap_err(), MultipartError::HeaderLineTooLong);
    assert_eq!(mk_br(br_exact.with_max_header_bytes_per_part(54)).byterange_bytes(b"text/plain", 0, 3, 10, b"abcd").unwrap_err(), MultipartError::HeaderBytesTooLarge);
    assert_eq!(mk_br(br_exact.with_max_total_header_bytes(54)).byterange_bytes(b"text/plain", 0, 3, 10, b"abcd").unwrap_err(), MultipartError::HeaderBytesTooLarge);
    assert_eq!(
        mk_br(br_exact.with_max_total_header_bytes(109)).byterange_bytes(b"text/plain", 0, 3, 10, b"abcd").unwrap().byterange_bytes(b"text/plain", 4, 7, 10, b"efgh").unwrap_err(),
        MultipartError::HeaderBytesTooLarge
    );
    assert!(mk_br(br_exact.with_max_total_header_bytes(110)).byterange_bytes(b"text/plain", 0, 3, 10, b"abcd").unwrap().byterange_bytes(b"text/plain", 4, 7, 10, b"efgh").is_ok());

    assert!(mk_br(br_exact).byterange_stream(b"text/plain", 0, 3, 10, Full::new(b"abcd")).is_ok());
    assert_eq!(mk_br(br_exact.with_max_part_headers(1)).byterange_stream(b"text/plain", 0, 3, 10, Full::new(b"abcd")).unwrap_err(), MultipartError::TooManyHeaders);
    assert_eq!(mk_br(br_exact.with_max_header_name(12)).byterange_stream(b"text/plain", 0, 3, 10, Full::new(b"abcd")).unwrap_err(), MultipartError::ForbiddenHeader);
    assert_eq!(mk_br(br_exact.with_max_part_header_line(26)).byterange_stream(b"text/plain", 0, 3, 10, Full::new(b"abcd")).unwrap_err(), MultipartError::HeaderLineTooLong);
    assert_eq!(mk_br(br_exact.with_max_header_bytes_per_part(54)).byterange_stream(b"text/plain", 0, 3, 10, Full::new(b"abcd")).unwrap_err(), MultipartError::HeaderBytesTooLarge);
    assert_eq!(mk_br(br_exact.with_max_total_header_bytes(54)).byterange_stream(b"text/plain", 0, 3, 10, Full::new(b"abcd")).unwrap_err(), MultipartError::HeaderBytesTooLarge);

    // 6. Error precedence: InvalidField / InvalidRange beat header budget limits on invalid inputs.
    let zero_hdrs = SecureMultipartConfig::new().with_max_part_headers(0).with_max_header_name(1).with_max_part_header_line(1).with_max_header_bytes_per_part(1).with_max_total_header_bytes(1);
    assert_eq!(mk_form(zero_hdrs).field(b"bad\"name", b"1").unwrap_err(), MultipartError::InvalidField);
    assert_eq!(mk_form(zero_hdrs).file(b"f", b"bad\r\n.txt", None, b"1").unwrap_err(), MultipartError::InvalidField);
    assert_eq!(mk_form(zero_hdrs).file_utf8(b"f", "bad\x07.txt", None, b"1").unwrap_err(), MultipartError::InvalidField);
    assert_eq!(mk_form(zero_hdrs).file(b"f", b"ok.txt", Some(b""), b"1").unwrap_err(), MultipartError::InvalidField);
    assert_eq!(mk_br(zero_hdrs).field(b"a", b"1").unwrap_err(), MultipartError::InvalidField);
    assert_eq!(mk_br(zero_hdrs).byterange_bytes(b"text/plain", 5, 2, 10, b"abcd").unwrap_err(), MultipartError::InvalidRange);
    assert_eq!(mk_br(zero_hdrs).byterange_bytes(b"text/plain", 0, 3, 10, b"ab").unwrap_err(), MultipartError::InvalidRange);
    assert_eq!(mk_br(zero_hdrs).byterange_stream(b"text/plain", 0, 3, 10, Full::new(b"ab")).unwrap_err(), MultipartError::InvalidRange);
    assert_eq!(mk_form(zero_hdrs).byterange_bytes(b"text/plain", 0, 3, 10, b"abcd").unwrap_err(), MultipartError::InvalidRange);
    assert_eq!(mk_br(zero_hdrs).byterange_bytes(b"bad\r\nct", 0, 3, 10, b"abcd").unwrap_err(), MultipartError::InvalidField);
}

#[cfg(feature = "alloc")]
#[test]
fn secure_decompression_stacked_encoding_and_bomb_rejection() {
    let cfg = SecureDecompressionConfig::new();
    assert_eq!(cfg.max_encoding_depth, 4);

    let plain = b"Secure stacked Content-Encoding payload ".repeat(32);
    let stacked = compress_deflate_gzip(&plain);
    assert_eq!(body_drain::drain_body_data(cfg.body_for_encoding(Full::new(stacked.clone()), b"deflate, gzip").unwrap()).unwrap(), plain);
    assert_eq!(cfg.with_max_encoding_depth(1).body_for_encoding(Full::new(stacked), b"deflate, gzip").unwrap_err(), CodecError::EncodingDepthExceeded);
    assert_eq!(cfg.body_for_encoding(Full::new(alloc::vec::Vec::<u8>::new()), b"br").unwrap_err(), CodecError::UnsupportedEncoding);

    let bomb_stacked = compress_deflate_gzip(&alloc::vec![0u8; 256 * 1024]);
    assert!(bomb_stacked.len() < 1024);
    let ratio_cfg = SecureDecompressionConfig::new().with_max_output_bytes(1024 * 1024).with_max_expansion_ratio(20).with_ratio_grace_bytes(4096);
    assert_eq!(body_drain::drain_body_data(ratio_cfg.body_for_encoding(Full::new(bomb_stacked.clone()), b"deflate, gzip").unwrap()), Err(CodecError::ExpansionRatioExceeded));
    let cap_cfg = SecureDecompressionConfig::new().with_max_output_bytes(16 * 1024).with_max_expansion_ratio(0);
    assert_eq!(body_drain::drain_body_data(cap_cfg.body_for_encoding(Full::new(bomb_stacked), b"deflate, gzip").unwrap()), Err(CodecError::DecompressedTooLarge));
}

#[cfg(feature = "std")]
#[test]
fn timeout_reader_idle_total_throughput_wouldblock_and_disabled() {
    struct WouldBlockReader(usize);
    impl Read for WouldBlockReader {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            self.0 += 1;
            Err(io::Error::new(ErrorKind::WouldBlock, "would block"))
        }
    }
    struct AdvancingReader<'a>(&'a TestClock, Duration, &'static [u8], bool);
    impl Read for AdvancingReader<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.0.advance(self.1);
            if core::mem::replace(&mut self.3, true) {
                return Ok(0);
            }
            let n = buf.len().min(self.2.len());
            buf[..n].copy_from_slice(&self.2[..n]);
            Ok(n)
        }
    }

    let (clock, mut buf) = (TestClock::new(0), [0u8; 5]);
    let cfg = BodyTimeoutConfig::new().with_idle_timeout(Some(Duration::from_secs(5))).with_total_deadline(Some(Duration::from_secs(30))).with_min_bytes_per_sec(0);
    let mut r = TimeoutReader::with_clock(Cursor::new(b"hello world".as_slice()), cfg, &clock);
    assert_eq!((r.read(&mut buf).unwrap(), &buf), (5, b"hello"));
    clock.advance(Duration::from_secs(6));
    assert_io_err(&r.read(&mut buf).unwrap_err(), ErrorKind::TimedOut, &BodyTimeoutError::IdleTimeout);
    assert_io_err(&r.read(&mut buf).unwrap_err(), ErrorKind::TimedOut, &BodyTimeoutError::IdleTimeout);

    let clock2 = TestClock::new(0);
    let cfg2 = BodyTimeoutConfig::new().with_idle_timeout(Some(Duration::from_secs(5))).with_total_deadline(Some(Duration::from_secs(10))).with_min_bytes_per_sec(0);
    let mut r2 = SecureBodyConfig::new().with_timeout(cfg2).wrap_reader_with_clock(Cursor::new(b"abcdefghijkl".as_slice()), &clock2);
    let mut b1 = [0u8; 2];
    assert_eq!(r2.read(&mut b1).unwrap(), 2);
    for _ in 0..2 {
        clock2.advance(Duration::from_secs(4));
        assert_eq!(r2.read(&mut b1).unwrap(), 2);
    }
    clock2.advance(Duration::from_secs(3));
    assert_io_err(&r2.read(&mut b1).unwrap_err(), ErrorKind::TimedOut, &BodyTimeoutError::TotalDeadlineExceeded);

    let clock3 = TestClock::new(0);
    let cfg3 = BodyTimeoutConfig::new().with_idle_timeout(None).with_total_deadline(None).with_min_bytes_per_sec(100).with_throughput_grace(Duration::from_secs(2));
    let mut r3 = TimeoutReader::with_clock(Cursor::new(b"12345678901234567890".as_slice()), cfg3, &clock3);
    assert_eq!(r3.read(&mut buf).unwrap(), 5);
    clock3.advance(Duration::from_secs(3));
    assert_io_err(&r3.read(&mut buf).unwrap_err(), ErrorKind::TimedOut, &BodyTimeoutError::ThroughputTooLow);

    let clock4 = TestClock::new(0);
    let cfg4 = BodyTimeoutConfig::new().with_idle_timeout(Some(Duration::from_secs(5))).with_total_deadline(None).with_min_bytes_per_sec(0);
    let mut r4 = TimeoutReader::with_clock(WouldBlockReader(0), cfg4, &clock4);
    assert_eq!((r4.read(&mut buf).unwrap_err().kind(), r4.get_ref().0), (ErrorKind::WouldBlock, 1));
    clock4.advance(Duration::from_secs(6));
    assert_io_err(&r4.read(&mut buf).unwrap_err(), ErrorKind::TimedOut, &BodyTimeoutError::IdleTimeout);
    assert_eq!(r4.get_ref().0, 1, "inner.read() must not be invoked once deadline has expired");

    let clock5 = TestClock::new(0);
    let mut r5 = TimeoutReader::with_clock(AdvancingReader(&clock5, Duration::from_secs(6), b"late", false), cfg4, &clock5);
    assert_io_err(&r5.read(&mut buf).unwrap_err(), ErrorKind::TimedOut, &BodyTimeoutError::IdleTimeout);

    let clock6 = TestClock::new(0);
    let mut r6 = TimeoutReader::with_clock(Cursor::new(b"fast".as_slice()), BodyTimeoutConfig::disabled(), &clock6);
    let mut out6 = Vec::new();
    r6.read_to_end(&mut out6).unwrap();
    assert_eq!((out6.as_slice(), clock6.reads.get(), r6.guard().bytes_received()), (b"fast".as_slice(), 0, 4));
}

#[cfg(feature = "std")]
#[test]
fn secure_decompression_reader_for_encoding_and_stacked_bomb() {
    let plain = b"Secure reader stacked encoding payload! ".repeat(40);
    let mut out = Vec::new();
    SecureDecompressionConfig::new().reader_for_encoding(Cursor::new(compress_deflate_gzip(&plain)), b"deflate, gzip").unwrap().read_to_end(&mut out).unwrap();
    assert_eq!(out, plain);

    let bomb = compress_deflate_gzip(&vec![0u8; 256 * 1024]);
    let strict = SecureDecompressionConfig::new().with_max_output_bytes(1024 * 1024).with_max_expansion_ratio(20).with_ratio_grace_bytes(4096);
    let err = strict.reader_for_encoding(Cursor::new(bomb), b"deflate, gzip").unwrap().read_to_end(&mut Vec::new()).unwrap_err();
    assert_io_err(&err, ErrorKind::InvalidData, &CodecError::ExpansionRatioExceeded);
}
