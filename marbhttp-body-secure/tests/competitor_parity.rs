//! Integration tests for Body Competitor Parity features in `marbhttp-body-secure`:
//! 1. Policy-enforcing `SecureMultipartBodyBuilder` / `MultipartBodyBuilder` + `Send` assertions
//! 2. `SecureDecompressionConfig::max_encoding_depth`, `body_for_encoding`, `reader_for_encoding`, and stacked bomb guards
//! 3. Direct `std::io::Read` slow-body `TimeoutReader`

#[cfg(feature = "alloc")]
extern crate alloc;

#[cfg(feature = "alloc")]
mod alloc_tests {
    use alloc::vec;
    use alloc::vec::Vec;

    use marbhttp_body_secure::codec::{CodecError, GzipEncoder, StreamCodec, ZlibEncoder};
    use marbhttp_body_secure::multipart::{MultipartBody, MultipartBodyBuilder, MultipartError, SecureMultipartBodyBuilder, SecureMultipartConfig};
    use marbhttp_body_secure::{Body, BodyFrame, Full, SecureDecompressionConfig};

    fn assert_send<T: Send>() {}

    fn encode_all<E: StreamCodec>(mut enc: E, input: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut tmp = [0u8; 256];
        let mut pos = 0usize;
        loop {
            let p = enc.process(&input[pos..], &mut tmp, true).unwrap();
            pos += p.consumed;
            out.extend_from_slice(&tmp[..p.produced]);
            if p.finished {
                return out;
            }
        }
    }

    #[test]
    fn secure_multipart_body_builder_send_and_policy_enforcement() {
        assert_send::<SecureMultipartBodyBuilder>();
        assert_send::<MultipartBodyBuilder>();
        assert_send::<MultipartBody>();

        // Valid custom headers pass and build a Send boxed body.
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
        let mut boxed = body.boxed();
        let mut wire = Vec::new();
        while let Some(frame) = boxed.next_frame().unwrap() {
            if let BodyFrame::Data(d) = frame {
                wire.extend_from_slice(&d);
            }
        }
        assert!(wire.windows(16).any(|w| w == b"X-Digest: sha256"));

        // CRLF injection in header value rejected.
        assert_eq!(
            MultipartBodyBuilder::<core::convert::Infallible>::new(b"b").unwrap().field_with_headers(b"k", b"v", [(b"X-Test".as_slice(), b"ok\r\nEvil: 1".as_slice())]).unwrap_err(),
            MultipartError::ForbiddenHeader
        );

        // CRLF / invalid token in header name rejected.
        assert_eq!(MultipartBodyBuilder::<core::convert::Infallible>::new(b"b").unwrap().field_with_headers(b"k", b"v", [(b"X-Bad\r\nName".as_slice(), b"1".as_slice())]).unwrap_err(), MultipartError::MalformedHeader);

        // Underscore in header name rejected by default strict_no_underscores = true.
        assert_eq!(MultipartBodyBuilder::<core::convert::Infallible>::new(b"b").unwrap().field_with_headers(b"k", b"v", [(b"X_Custom".as_slice(), b"1".as_slice())]).unwrap_err(), MultipartError::ForbiddenHeader);

        // Obfuscated framing header rejected even when strict_no_underscores = false.
        let relaxed = SecureMultipartConfig::new().with_strict_no_underscores(false);
        assert!(SecureMultipartBodyBuilder::<core::convert::Infallible>::with_config(b"b", relaxed).unwrap().field_with_headers(b"k", b"v", [(b"X_Custom".as_slice(), b"1".as_slice())]).is_ok());
        assert_eq!(
            SecureMultipartBodyBuilder::<core::convert::Infallible>::with_config(b"b", relaxed).unwrap().field_with_headers(b"k", b"v", [(b"Content_Length".as_slice(), b"5".as_slice())]).unwrap_err(),
            MultipartError::ForbiddenHeader
        );

        // Quote/CRLF injection in part name and filename rejected.
        assert_eq!(MultipartBodyBuilder::<core::convert::Infallible>::new(b"b").unwrap().field(b"bad\"name", b"v").unwrap_err(), MultipartError::InvalidField);
        assert_eq!(MultipartBodyBuilder::<core::convert::Infallible>::new(b"b").unwrap().file(b"f", b"evil\r\n.txt", None, b"v").unwrap_err(), MultipartError::InvalidField);

        // Boundary length, max_parts, max_part_headers, max_header_name, max_part_header_line, and max_total_header_bytes enforced.
        let tight = SecureMultipartConfig::new()
            .with_max_boundary_len(4)
            .with_max_parts(1)
            .with_max_part_headers(2)
            .with_max_header_name(6)
            .with_max_part_header_line(20)
            .with_max_header_bytes_per_part(24)
            .with_max_total_header_bytes(24);
        assert_eq!(SecureMultipartBodyBuilder::<core::convert::Infallible>::with_config(b"12345", tight).unwrap_err(), MultipartError::InvalidBoundary);
        assert_eq!(SecureMultipartBodyBuilder::<core::convert::Infallible>::from_random_bytes_with_config([1u8; 30], tight).unwrap_err(), MultipartError::InvalidBoundary);
        assert_eq!(SecureMultipartBodyBuilder::<core::convert::Infallible>::with_config(b"1234", tight).unwrap().field(b"a", b"1").unwrap().field(b"b", b"2").unwrap_err(), MultipartError::TooManyParts);
        assert_eq!(
            SecureMultipartBodyBuilder::<core::convert::Infallible>::with_config(b"1234", tight)
                .unwrap()
                .field_with_headers(b"a", b"1", [(b"X-A".as_slice(), b"1".as_slice()), (b"X-B".as_slice(), b"2".as_slice())])
                .unwrap_err(),
            MultipartError::TooManyHeaders
        );
        assert_eq!(
            SecureMultipartBodyBuilder::<core::convert::Infallible>::with_config(b"1234", tight).unwrap().field_with_headers(b"a", b"1", [(b"X-LongName".as_slice(), b"1".as_slice())]).unwrap_err(),
            MultipartError::ForbiddenHeader
        );
        // Single-pass header byte budget enforcement across multiple parts and stream_part_with_headers.
        assert_eq!(
            SecureMultipartBodyBuilder::<core::convert::Infallible>::with_config(b"1234", tight).unwrap().field_with_headers(b"a", b"1", [(b"X-A".as_slice(), b"01234567890123456789".as_slice())]).unwrap_err(),
            MultipartError::HeaderLineTooLong
        );
        let tight_bytes = SecureMultipartConfig::new().with_max_header_bytes_per_part(24).with_max_total_header_bytes(32);
        assert_eq!(
            SecureMultipartBodyBuilder::<core::convert::Infallible>::with_config(b"1234", tight_bytes)
                .unwrap()
                .field_with_headers(b"a", b"1", [(b"X-A".as_slice(), b"12345678".as_slice()), (b"X-B".as_slice(), b"12345678".as_slice())])
                .unwrap_err(),
            MultipartError::HeaderBytesTooLarge
        );
        assert_eq!(
            SecureMultipartBodyBuilder::<core::convert::Infallible>::with_config(b"1234", tight_bytes)
                .unwrap()
                .field_with_headers(b"a", b"1", [(b"X-A".as_slice(), b"123456789012".as_slice())])
                .unwrap()
                .stream_part_with_headers(b"b", None, None, [(b"X-B".as_slice(), b"123456789012".as_slice())], Full::new(b"x"))
                .unwrap_err(),
            MultipartError::HeaderBytesTooLarge
        );
    }

    fn drain_body_err<B: Body<Error = CodecError>>(mut body: B) -> Option<CodecError> {
        loop {
            match body.next_frame() {
                Ok(Some(_)) => {}
                Ok(None) => return None,
                Err(e) => return Some(e),
            }
        }
    }

    #[test]
    fn secure_decompression_stacked_encoding_and_bomb_rejection() {
        let cfg = SecureDecompressionConfig::new();
        assert_eq!(cfg.max_encoding_depth, 4);

        let plain = b"Secure stacked Content-Encoding payload ".repeat(32);
        let stacked = encode_all(GzipEncoder::new(), &encode_all(ZlibEncoder::new(), &plain));

        let mut body = cfg.body_for_encoding(Full::new(stacked.clone()), b"deflate, gzip").unwrap();
        let mut out = Vec::new();
        while let Some(frame) = body.next_frame().unwrap() {
            if let BodyFrame::Data(d) = frame {
                out.extend_from_slice(&d);
            }
        }
        assert_eq!(out, plain);

        // Depth limit & unknown encoding rejected.
        assert_eq!(cfg.with_max_encoding_depth(1).body_for_encoding(Full::new(stacked), b"deflate, gzip").unwrap_err(), CodecError::EncodingDepthExceeded);
        assert_eq!(cfg.body_for_encoding(Full::new(Vec::<u8>::new()), b"br").unwrap_err(), CodecError::UnsupportedEncoding);

        // Stacked decompression bomb: 256 KiB of zeros compressed twice (deflate then gzip).
        let zeros = vec![0u8; 256 * 1024];
        let bomb_stacked = encode_all(GzipEncoder::new(), &encode_all(ZlibEncoder::new(), &zeros));
        assert!(bomb_stacked.len() < 1024);

        // Ratio bomb rejection across stacked layers.
        let ratio_cfg = SecureDecompressionConfig::new().with_max_output_bytes(1024 * 1024).with_max_expansion_ratio(20).with_ratio_grace_bytes(4096);
        let bomb_body = ratio_cfg.body_for_encoding(Full::new(bomb_stacked.clone()), b"deflate, gzip").unwrap();
        assert_eq!(drain_body_err(bomb_body), Some(CodecError::ExpansionRatioExceeded));

        // Max output ceiling rejection across stacked layers.
        let cap_cfg = SecureDecompressionConfig::new().with_max_output_bytes(16 * 1024).with_max_expansion_ratio(0);
        let cap_body = cap_cfg.body_for_encoding(Full::new(bomb_stacked), b"deflate, gzip").unwrap();
        assert_eq!(drain_body_err(cap_body), Some(CodecError::DecompressedTooLarge));
    }
}

#[cfg(feature = "std")]
#[path = "common/clock.rs"]
mod clock;

#[cfg(feature = "std")]
mod std_tests {
    use core::time::Duration;
    use std::io::{self, Cursor, ErrorKind, Read, Write};

    use marbhttp_body_secure::codec::{CodecError, CodecWriter, GzipEncoder, ZlibEncoder};
    use marbhttp_body_secure::timeout::{BodyTimeoutConfig, BodyTimeoutError, TimeoutReader};
    use marbhttp_body_secure::{SecureBodyConfig, SecureDecompressionConfig};

    use super::clock::CountingClock as TestClock;

    struct WouldBlockReader {
        calls: usize,
    }

    impl Read for WouldBlockReader {
        fn read(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
            self.calls += 1;
            Err(io::Error::new(ErrorKind::WouldBlock, "would block"))
        }
    }

    struct AdvancingReader<'a> {
        clock: &'a TestClock,
        delay: Duration,
        payload: &'static [u8],
        sent: bool,
    }

    impl Read for AdvancingReader<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.clock.advance(self.delay);
            if self.sent {
                return Ok(0);
            }
            self.sent = true;
            let n = buf.len().min(self.payload.len());
            buf[..n].copy_from_slice(&self.payload[..n]);
            Ok(n)
        }
    }

    fn timeout_err_kind(err: &io::Error) -> Option<BodyTimeoutError> {
        err.get_ref().and_then(|e| e.downcast_ref::<BodyTimeoutError>()).copied()
    }

    #[test]
    fn timeout_reader_idle_total_throughput_wouldblock_and_disabled() {
        // 1. Idle timeout + latching + ErrorKind::TimedOut mapping
        let clock = TestClock::new(0);
        let cfg = BodyTimeoutConfig::new().with_idle_timeout(Some(Duration::from_secs(5))).with_total_deadline(Some(Duration::from_secs(30))).with_min_bytes_per_sec(0);
        let mut r = TimeoutReader::with_clock(Cursor::new(b"hello world".as_slice()), cfg, &clock);
        let mut buf = [0u8; 5];
        assert_eq!(r.read(&mut buf).unwrap(), 5);
        assert_eq!(&buf, b"hello");
        clock.advance(Duration::from_secs(6));
        let err = r.read(&mut buf).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::TimedOut);
        assert_eq!(timeout_err_kind(&err), Some(BodyTimeoutError::IdleTimeout));
        // Latched on subsequent read
        let err2 = r.read(&mut buf).unwrap_err();
        assert_eq!(err2.kind(), ErrorKind::TimedOut);
        assert_eq!(timeout_err_kind(&err2), Some(BodyTimeoutError::IdleTimeout));

        // 2. Total deadline
        let clock2 = TestClock::new(0);
        let cfg2 = BodyTimeoutConfig::new().with_idle_timeout(Some(Duration::from_secs(5))).with_total_deadline(Some(Duration::from_secs(10))).with_min_bytes_per_sec(0);
        let mut r2 = SecureBodyConfig::new().with_timeout(cfg2).wrap_reader_with_clock(Cursor::new(b"abcdefghijkl".as_slice()), &clock2);
        let mut b1 = [0u8; 2];
        assert_eq!(r2.read(&mut b1).unwrap(), 2);
        clock2.advance(Duration::from_secs(4));
        assert_eq!(r2.read(&mut b1).unwrap(), 2);
        clock2.advance(Duration::from_secs(4));
        assert_eq!(r2.read(&mut b1).unwrap(), 2);
        clock2.advance(Duration::from_secs(3)); // total = 11 > 10, idle = 3 <= 5
        let err = r2.read(&mut b1).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::TimedOut);
        assert_eq!(timeout_err_kind(&err), Some(BodyTimeoutError::TotalDeadlineExceeded));

        // 3. Minimum throughput enforcement
        let clock3 = TestClock::new(0);
        let cfg3 = BodyTimeoutConfig::new().with_idle_timeout(None).with_total_deadline(None).with_min_bytes_per_sec(100).with_throughput_grace(Duration::from_secs(2));
        let mut r3 = TimeoutReader::with_clock(Cursor::new(b"12345678901234567890".as_slice()), cfg3, &clock3);
        let mut b2 = [0u8; 5];
        assert_eq!(r3.read(&mut b2).unwrap(), 5);
        clock3.advance(Duration::from_secs(3)); // 10 bytes in 3s < 300 bytes required
        let err = r3.read(&mut b2).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::TimedOut);
        assert_eq!(timeout_err_kind(&err), Some(BodyTimeoutError::ThroughputTooLow));

        // 4. WouldBlock deadline-before-read ordering: deadline checked BEFORE calling inner.read()
        let clock4 = TestClock::new(0);
        let cfg4 = BodyTimeoutConfig::new().with_idle_timeout(Some(Duration::from_secs(5))).with_total_deadline(None).with_min_bytes_per_sec(0);
        let mut r4 = TimeoutReader::with_clock(WouldBlockReader { calls: 0 }, cfg4, &clock4);
        let err_wb = r4.read(&mut buf).unwrap_err();
        assert_eq!(err_wb.kind(), ErrorKind::WouldBlock);
        assert_eq!(r4.get_ref().calls, 1);
        clock4.advance(Duration::from_secs(6));
        let err_to = r4.read(&mut buf).unwrap_err();
        assert_eq!(err_to.kind(), ErrorKind::TimedOut);
        assert_eq!(timeout_err_kind(&err_to), Some(BodyTimeoutError::IdleTimeout));
        assert_eq!(r4.get_ref().calls, 1, "inner.read() must not be invoked once deadline has expired");

        // 5. Blocking read that stalls past idle timeout during inner.read()
        let clock5 = TestClock::new(0);
        let mut r5 = TimeoutReader::with_clock(AdvancingReader { clock: &clock5, delay: Duration::from_secs(6), payload: b"late", sent: false }, cfg4, &clock5);
        let err_late = r5.read(&mut buf).unwrap_err();
        assert_eq!(err_late.kind(), ErrorKind::TimedOut);
        assert_eq!(timeout_err_kind(&err_late), Some(BodyTimeoutError::IdleTimeout));

        // 6. Disabled config performs zero clock reads
        let clock6 = TestClock::new(0);
        let mut r6 = TimeoutReader::with_clock(Cursor::new(b"fast".as_slice()), BodyTimeoutConfig::disabled(), &clock6);
        let mut out6 = Vec::new();
        r6.read_to_end(&mut out6).unwrap();
        assert_eq!((out6.as_slice(), clock6.reads.get(), r6.guard().bytes_received()), (b"fast".as_slice(), 0, 4));
    }

    fn compress_deflate_gzip(data: &[u8]) -> Vec<u8> {
        let mut zw = CodecWriter::<_, _, 8192>::new(Vec::new(), ZlibEncoder::new());
        zw.write_all(data).unwrap();
        let zl = zw.finish().unwrap();
        let mut gw = CodecWriter::<_, _, 8192>::new(Vec::new(), GzipEncoder::new());
        gw.write_all(&zl).unwrap();
        gw.finish().unwrap()
    }

    #[test]
    fn secure_decompression_reader_for_encoding_and_stacked_bomb() {
        let plain = b"Secure reader stacked encoding payload! ".repeat(40);
        let stacked = compress_deflate_gzip(&plain);

        let cfg = SecureDecompressionConfig::new();
        let mut r = cfg.reader_for_encoding(Cursor::new(stacked), b"deflate, gzip").unwrap();
        let mut out = Vec::new();
        r.read_to_end(&mut out).unwrap();
        assert_eq!(out, plain);

        // Bomb over std::io::Read
        let bomb = compress_deflate_gzip(&vec![0u8; 256 * 1024]);

        let strict = SecureDecompressionConfig::new().with_max_output_bytes(1024 * 1024).with_max_expansion_ratio(20).with_ratio_grace_bytes(4096);
        let mut br = strict.reader_for_encoding(Cursor::new(bomb), b"deflate, gzip").unwrap();
        let mut sink = Vec::new();
        let err = br.read_to_end(&mut sink).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidData);
        assert_eq!(err.get_ref().and_then(|e| e.downcast_ref::<CodecError>()), Some(&CodecError::ExpansionRatioExceeded));
    }
}
