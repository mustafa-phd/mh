use marbhttp_body::multipart::{MultipartError, MultipartStep};
use marbhttp_body::sse::{SseError, SseStep};
use marbhttp_body_secure::multipart::{SecureMultipartConfig, SecureMultipartDecoder, SecureMultipartEncoder};
use marbhttp_body_secure::sse::{SecureSseConfig, SecureSseDecoder};
use marbhttp_body_secure::{validate_trailers, Framing, SecureBodyConfig, SecureBodyDecoder, SecureBodyError, SecureChunkedDecoder, SecureTrailerIter, SliceSink, Step};
use marbhttp_header_secure::compact_items;

compact_items! {
    #[test] fn secure_chunked_long_hex_varied_and_overhead_limits() {
        let big = vec![b'z'; 0x10003];
        let mut wire = Vec::new();
        wire.extend_from_slice(b"10003;e=1\r\n");
        wire.extend_from_slice(&big);
        wire.extend_from_slice(b"\r\n0000000000000004\r\ntest\r\n0\r\n\r\n");
        let cfg = SecureBodyConfig::new().with_max_body(1 << 20);
        let mut eager = Vec::new();
        let consumed = cfg.with_optional_trailer_allowlist(None).decode_chunked_with(&wire, |d| eager.extend_from_slice(d)).unwrap();
        assert_eq!((consumed, eager.len()), (wire.len(), big.len() + 4));

        for step_sz in [7, 1024, wire.len()] {
            let (mut dec, mut bdec, mut pos, mut end, mut out) = (
                SecureChunkedDecoder::new(cfg),
                SecureBodyDecoder::new(Framing::Chunked, cfg).unwrap(),
                0usize,
                step_sz.min(wire.len()),
                Vec::new(),
            );
            while !dec.is_done() {
                match dec.step(&wire[pos..end]).unwrap() {
                    Step::Data { data, consumed } => { out.extend_from_slice(data); pos += consumed; }
                    Step::End { consumed, .. } => { assert_eq!(dec.wire_read(), (pos + consumed) as u64); break; }
                    Step::Incomplete { consumed } => { pos += consumed; end = (end + step_sz).min(wire.len()); }
                }
                assert_eq!(dec.wire_read(), pos as u64);
                if pos == end { end = (end + step_sz).min(wire.len()); }
            }
            assert!(dec.is_done() && out == eager);

            let (mut bpos, mut bend, mut bout) = (0usize, step_sz.min(wire.len()), Vec::new());
            while !bdec.is_done() {
                match bdec.step(&wire[bpos..bend]).unwrap() {
                    Step::Data { data, consumed } => { bout.extend_from_slice(data); bpos += consumed; }
                    Step::End { consumed, .. } => { assert_eq!(bdec.wire_read(), (bpos + consumed) as u64); break; }
                    Step::Incomplete { consumed } => { bpos += consumed; bend = (bend + step_sz).min(wire.len()); }
                }
                assert_eq!(bdec.wire_read(), bpos as u64);
                if bpos == bend { bend = (bend + step_sz).min(wire.len()); }
            }
            assert!(bdec.is_done() && bout == eager);
        }

        let ovh_cfg = SecureBodyConfig::new().with_max_extension(2048).with_max_total_ext_bytes(200_000).with_max_body(1 << 20);
        let ext = format!("1;a={}\r\nx\r\n", "b".repeat(1000));
        let mut ovh_wire = Vec::new();
        for _ in 0..120 { ovh_wire.extend_from_slice(ext.as_bytes()); }
        ovh_wire.extend_from_slice(b"0\r\n\r\n");
        let mut dec = SecureChunkedDecoder::new(ovh_cfg);
        let mut pos = 0;
        let mut err = None;
        while pos < ovh_wire.len() {
            match dec.step(&ovh_wire[pos..]) {
                Ok(Step::Data { consumed, .. }) => pos += consumed,
                Ok(Step::End { .. } | Step::Incomplete { .. }) => break,
                Err(e) => { err = Some(e); break; }
            }
        }
        assert_eq!(err, Some(SecureBodyError::OverheadTooLarge));
    }

    #[test] fn secure_sse_limits_on_split_and_buffered_paths() {
        let mut dec = SecureSseDecoder::new(SecureSseConfig::new().with_max_line_bytes(16));
        assert_eq!(dec.step(&[b'a'; 10]), Ok(SseStep::Incomplete { consumed: 0 }));
        assert_eq!(dec.step(&[b'a'; 17]), Err(SseError::LineTooLong));

        let mut dec2 = SecureSseDecoder::new(SecureSseConfig::new().with_max_stream_bytes(20));
        assert_eq!(dec2.step(b"data: 123456\n"), Ok(SseStep::Data { data: b"123456", consumed: 13 }));
        assert_eq!(dec2.step(b"data: 789012"), Err(SseError::StreamTooLarge));

        let mut dec3 = SecureSseDecoder::new(SecureSseConfig::new().with_max_comment_bytes(8));
        assert_eq!(dec3.step(b":123456789"), Err(SseError::CommentTooLarge));

        let mut dec4 = SecureSseDecoder::new(SecureSseConfig::new().with_max_event_bytes(20));
        assert_eq!(dec4.step(b"data: 12345678\n"), Ok(SseStep::Data { data: b"12345678", consumed: 15 }));
        assert_eq!(dec4.step(b"data: 90123"), Err(SseError::EventTooLarge));
    }

    #[test] fn secure_short_trailers_and_multipart_controls() {
        let cfg = SecureBodyConfig::new();
        let short_trls = b"a: 1\r\nx-b: 2\r\nx-16-byte-hdr: val\r\n";
        assert_eq!(validate_trailers(short_trls, &cfg), Ok(()));
        let count = SecureTrailerIter::new(short_trls, cfg).collect::<Result<Vec<_>, _>>().unwrap().len();
        assert_eq!(count, 3);
        assert_eq!(validate_trailers(b"a: 1\x7f\r\n", &cfg), Err(SecureBodyError::TrailerMalformedValue));

        let bnd = b"----SecBoundary12345";
        let body = b"{\"k\":\"v\"}\r\n".repeat(4000);
        let wire = [b"--".as_slice(), bnd, b"\r\nContent-Disposition: form-data; name=\"d\"\r\n\r\n", &body, b"\r\n--", bnd, b"--\r\n"].concat();
        let mut mdec = SecureMultipartDecoder::new(bnd, SecureMultipartConfig::new()).unwrap();
        let (mut pos, mut got) = (0usize, Vec::new());
        while pos < wire.len() {
            match mdec.step(&wire[pos..]).unwrap() {
                MultipartStep::Body { data, consumed } => { got.extend_from_slice(data); pos += consumed; }
                MultipartStep::PartStart { consumed } | MultipartStep::Header { consumed, .. } | MultipartStep::HeadersEnd { consumed } | MultipartStep::PartEnd { consumed } | MultipartStep::Done { consumed } | MultipartStep::Incomplete { consumed } => pos += consumed,
            }
            if mdec.is_done() { break; }
        }
        assert!(mdec.is_done() && got == body);

        for bad in ["a\0b.txt", "a\tb.txt", "a\rb.txt", "a\nb.txt", "a\x7fb.txt"] {
            let mut enc = SecureMultipartEncoder::new(b"bnd", SecureMultipartConfig::new()).unwrap();
            let mut buf = [0u8; 256];
            let mut sink = SliceSink::new(&mut buf);
            assert_eq!(enc.start_form_part_utf8(b"f", Some(bad), None, [], &mut sink), Err(MultipartError::InvalidField));
        }
    }
}
