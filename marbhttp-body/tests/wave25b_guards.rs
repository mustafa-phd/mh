use marbhttp_body::form::{FormConfig, FormDecoder, FormEncoder, FormStep};
use marbhttp_body::multipart::{MultipartConfig, MultipartDecoder, MultipartEncoder, MultipartError, MultipartStep};
use marbhttp_body::sse::{SseConfig, SseDecoder, SseError, SseStep};
use marbhttp_body::{decode_chunked_with, BodyConfig, BodyDecoder, BodyError, ChunkedDecoder, Framing, SliceSink, Step, TrailerIter};
use marbhttp_header_secure::compact_items;

compact_items! {
    #[test] fn chunked_long_hex_varied_sizes_and_split_reads() {
        let big = vec![b'x'; 0x10005];
        let mut wire = Vec::new();
        wire.extend_from_slice(b"10005;ext=1\r\n");
        wire.extend_from_slice(&big);
        wire.extend_from_slice(b"\r\n0000000000000005\r\nhello\r\n");
        let varied: &[usize] = &[1, 3, 7, 13, 29, 64, 17, 513, 9, 4097, 2];
        let mut expected = big.clone();
        expected.extend_from_slice(b"hello");
        for (i, &sz) in varied.iter().enumerate() {
            let chunk: Vec<u8> = (0..sz).map(|j| b'a' + ((i + j) % 26) as u8).collect();
            let ext = if i % 3 == 0 { ";k=v" } else { "" };
            wire.extend_from_slice(format!("{sz:x}{ext}\r\n").as_bytes());
            wire.extend_from_slice(&chunk);
            wire.extend_from_slice(b"\r\n");
            expected.extend_from_slice(&chunk);
        }
        wire.extend_from_slice(b"0\r\n\r\n");

        let cfg = BodyConfig::new().with_max_body(1 << 20);
        let mut eager = Vec::new();
        let consumed = decode_chunked_with(&wire, &cfg, |d| eager.extend_from_slice(d)).unwrap();
        assert_eq!((consumed, eager.as_slice()), (wire.len(), expected.as_slice()));

        for step_sz in [1, 7, 64, 1024, 4096, wire.len()] {
            let (mut dec, mut bdec, mut pos, mut end, mut out, mut bout) = (
                ChunkedDecoder::new(cfg),
                BodyDecoder::new(Framing::Chunked, cfg).unwrap(),
                0usize,
                step_sz.min(wire.len()),
                Vec::new(),
                Vec::new(),
            );
            while !dec.is_done() {
                match dec.step(&wire[pos..end]).unwrap() {
                    Step::Data { data, consumed } => { out.extend_from_slice(data); pos += consumed; }
                    Step::End { consumed, .. } => { pos += consumed; assert_eq!(dec.wire_read(), pos as u64); break; }
                    Step::Incomplete { consumed } => { pos += consumed; end = (end + step_sz).min(wire.len()); }
                }
                assert_eq!(dec.wire_read(), pos as u64);
                if pos == end { end = (end + step_sz).min(wire.len()); }
            }
            assert!(dec.is_done() && dec.finish_eof().is_ok());
            assert_eq!(out, expected, "ChunkedDecoder mismatch at step_sz={step_sz}");

            let (mut bpos, mut bend) = (0usize, step_sz.min(wire.len()));
            while !bdec.is_done() {
                match bdec.step(&wire[bpos..bend]).unwrap() {
                    Step::Data { data, consumed } => { bout.extend_from_slice(data); bpos += consumed; }
                    Step::End { consumed, .. } => { bpos += consumed; assert_eq!(bdec.wire_read(), bpos as u64); break; }
                    Step::Incomplete { consumed } => { bpos += consumed; bend = (bend + step_sz).min(wire.len()); }
                }
                assert_eq!(bdec.wire_read(), bpos as u64);
                if bpos == bend { bend = (bend + step_sz).min(wire.len()); }
            }
            assert!(bdec.is_done() && bdec.finish_eof().is_ok());
            assert_eq!(bout, expected, "BodyDecoder mismatch at step_sz={step_sz}");
        }

        assert_eq!(decode_chunked_with(b"10000000000000000\r\n", &cfg, |_| {}), Err(BodyError::ChunkSizeOverflow));
        assert_eq!(decode_chunked_with(b"ffffffffffffffff\r\n", &cfg, |_| {}), Err(BodyError::BodyTooLarge));
    }

    #[test] fn chunked_pull_enforces_overhead_limit_on_extensions() {
        let cfg = BodyConfig::new().with_max_extension(2048).with_max_total_ext_bytes(200_000).with_max_body(1 << 20);
        let mut wire = Vec::new();
        let ext = format!("1;a={}\r\nx\r\n", "b".repeat(1000));
        for _ in 0..120 { wire.extend_from_slice(ext.as_bytes()); }
        wire.extend_from_slice(b"0\r\n\r\n");

        let mut dec = ChunkedDecoder::new(cfg);
        let mut pos = 0usize;
        let mut err = None;
        while pos < wire.len() {
            match dec.step(&wire[pos..]) {
                Ok(Step::Data { consumed, .. }) => pos += consumed,
                Ok(Step::End { .. } | Step::Incomplete { .. }) => break,
                Err(e) => { err = Some(e); break; }
            }
        }
        assert_eq!(err, Some(BodyError::OverheadTooLarge));

        let mut bdec = BodyDecoder::new(Framing::Chunked, cfg).unwrap();
        let mut bpos = 0usize;
        let mut berr = None;
        while bpos < wire.len() {
            match bdec.step(&wire[bpos..]) {
                Ok(Step::Data { consumed, .. }) => bpos += consumed,
                Ok(Step::End { .. } | Step::Incomplete { .. }) => break,
                Err(e) => { berr = Some(e); break; }
            }
        }
        assert_eq!(berr, Some(BodyError::OverheadTooLarge));
        assert!(bdec.is_errored());
    }

    #[test] fn sse_enforces_all_limits_on_split_and_buffered_paths() {
        let mut dec = SseDecoder::new(SseConfig::new().with_max_line_bytes(16));
        assert_eq!(dec.step(&[b'a'; 32]), Err(SseError::LineTooLong));

        let mut dec2 = SseDecoder::new(SseConfig::new().with_max_line_bytes(16));
        assert_eq!(dec2.step(&[b'a'; 10]), Ok(SseStep::Incomplete { consumed: 0 }));
        assert_eq!(dec2.step(&[b'a'; 17]), Err(SseError::LineTooLong));

        let mut dec3 = SseDecoder::new(SseConfig::new().with_max_stream_bytes(20));
        assert_eq!(dec3.step(b"data: 123456\n"), Ok(SseStep::Data { data: b"123456", consumed: 13 }));
        assert_eq!(dec3.step(b"data: 789012"), Err(SseError::StreamTooLarge));

        let mut dec4 = SseDecoder::new(SseConfig::new().with_max_comment_bytes(8));
        assert_eq!(dec4.step(b":123456789"), Err(SseError::CommentTooLarge));

        let mut dec5 = SseDecoder::new(SseConfig::new().with_max_event_bytes(20));
        assert_eq!(dec5.step(b"data: 12345678\n"), Ok(SseStep::Data { data: b"12345678", consumed: 15 }));
        assert_eq!(dec5.step(b"data: 90123"), Err(SseError::EventTooLarge));
    }

    #[test] fn multipart_large_crlf_json_and_adversarial_near_matches() {
        let bnd = b"----WebKitFormBoundary7MA4YWxkTrZu0gW";
        let mut json_body = Vec::with_capacity(65_536);
        for i in 0..2000 { json_body.extend_from_slice(format!("{{\"id\":{i},\"ok\":true}}\r\n").as_bytes()); }
        let mut adv_body = Vec::with_capacity(32_768);
        for _ in 0..800 { adv_body.extend_from_slice(b"\r\n------WebKitFormBoundary7MA4YWxkTrZu0gX"); }
        let wire = [
            b"--".as_slice(), bnd, b"\r\nContent-Disposition: form-data; name=\"j\"\r\n\r\n", &json_body,
            b"\r\n--", bnd, b"\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n", &adv_body,
            b"\r\n--", bnd, b"--\r\n",
        ].concat();
        for step_sz in [64, 4096, wire.len()] {
            let mut dec = MultipartDecoder::new(bnd, MultipartConfig::new().with_max_part_body(1 << 20).with_max_total_body(1 << 21)).unwrap();
            let (mut pos, mut end, mut parts, mut cur_body) = (0usize, step_sz.min(wire.len()), Vec::new(), Vec::new());
            while !dec.is_done() {
                match dec.step(&wire[pos..end]).unwrap() {
                    MultipartStep::PartStart { consumed } => { cur_body.clear(); pos += consumed; }
                    MultipartStep::Header { consumed, .. } | MultipartStep::HeadersEnd { consumed } => pos += consumed,
                    MultipartStep::Body { data, consumed } => { cur_body.extend_from_slice(data); pos += consumed; }
                    MultipartStep::PartEnd { consumed } => { parts.push(core::mem::take(&mut cur_body)); pos += consumed; }
                    MultipartStep::Done { consumed } => { assert_eq!(pos + consumed, wire.len()); break; }
                    MultipartStep::Incomplete { consumed } => { pos += consumed; end = (end + step_sz).min(wire.len()); }
                }
                if pos == end { end = (end + step_sz).min(wire.len()); }
            }
            assert!(dec.is_done());
            assert_eq!(parts.len(), 2);
            assert_eq!(parts[0], json_body);
            assert_eq!(parts[1], adv_body);
        }
    }

    #[test] fn short_trailer_lines_under_32_bytes_and_ctl_validation() {
        let short_trls = b"a: 1\r\nx-b: 2\r\nx-16-byte-hdr: val\r\nx-32-byte-trailer-header-name: ok-value\r\n";
        let cfg = BodyConfig::new();
        let items: Vec<_> = TrailerIter::new(short_trls, cfg).map(|r| { let t = r.unwrap(); (t.name, t.value) }).collect();
        assert_eq!(items, vec![
            (b"a".as_slice(), b"1".as_slice()),
            (b"x-b".as_slice(), b"2".as_slice()),
            (b"x-16-byte-hdr".as_slice(), b"val".as_slice()),
            (b"x-32-byte-trailer-header-name".as_slice(), b"ok-value".as_slice()),
        ]);
        let mut chunked = b"4\r\ndata\r\n0\r\n".to_vec();
        chunked.extend_from_slice(short_trls);
        chunked.extend_from_slice(b"\r\n");
        let mut trls = Vec::new();
        let mut dec = ChunkedDecoder::new(cfg);
        let mut pos = 0;
        loop {
            match dec.step_with_trailers(&chunked[pos..], |t| trls.push((t.name.to_vec(), t.value.to_vec()))).unwrap() {
                Step::Data { consumed, .. } | Step::Incomplete { consumed } => pos += consumed,
                Step::End { consumed, .. } => { pos += consumed; break; }
            }
        }
        assert_eq!((pos, trls.len()), (chunked.len(), 4));
        assert!(TrailerIter::new(b": 1\r\n", cfg).any(|r| r == Err(BodyError::MalformedTrailer)));
        assert!(TrailerIter::new(b"no-colon\r\n", cfg).any(|r| r == Err(BodyError::MalformedTrailer)));
    }

    #[test] fn form_encoder_and_multipart_encoder_utf8_and_ctl_guards() {
        let mut enc = FormEncoder::new();
        let mut buf = [0u8; 512];
        let mut sink = SliceSink::new(&mut buf);
        let expected_pairs: &[(&[u8], &[u8])] = &[
            (b"k", b"v"),
            (b"short_key", b"a b+c&d=e"),
            (b"medium_key_16_bb", b"0123456789abcdef value!"),
            (b"long_key_over_32_bytes_pure_safe_chars", b"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa b"),
        ];
        for &(k, v) in expected_pairs { enc.field(k, v, &mut sink).unwrap(); }
        let encoded = sink.as_slice();
        let mut dec = FormDecoder::new(FormConfig::new());
        let (mut pos, mut pairs, mut ck, mut cv) = (0usize, Vec::new(), Vec::new(), Vec::new());
        while pos < encoded.len() {
            match dec.step(&encoded[pos..]).unwrap() {
                FormStep::Name { data, consumed } => { ck.extend_from_slice(data); pos += consumed; }
                FormStep::Value { data, consumed } => { cv.extend_from_slice(data); pos += consumed; }
                FormStep::FieldEnd { consumed } => { pairs.push((core::mem::take(&mut ck), core::mem::take(&mut cv))); pos += consumed; }
                FormStep::Incomplete { consumed } | FormStep::End { consumed } => { assert_eq!(pos + consumed, encoded.len()); break; }
            }
        }
        loop {
            match dec.finish().unwrap() {
                FormStep::FieldEnd { .. } => pairs.push((core::mem::take(&mut ck), core::mem::take(&mut cv))),
                FormStep::End { .. } => break,
                _ => {}
            }
        }
        assert_eq!(pairs.len(), expected_pairs.len());
        for (got, &(ek, ev)) in pairs.iter().zip(expected_pairs) { assert_eq!((got.0.as_slice(), got.1.as_slice()), (ek, ev)); }

        let mut menc = MultipartEncoder::new(b"bnd").unwrap();
        let mut mbuf = [0u8; 512];
        let mut msink = SliceSink::new(&mut mbuf);
        menc.start_form_part_utf8(b"file1", Some("caf\u{e9}.txt"), Some(b"text/plain"), [], &mut msink).unwrap();
        let out = core::str::from_utf8(msink.as_slice()).unwrap();
        assert!(out.contains("name=\"file1\""));
        assert!(out.contains("filename=\"caf__.txt\"; filename*=UTF-8''caf%C3%A9.txt"));

        for bad in ["bad\0name.txt", "bad\tname.txt", "bad\rname.txt", "bad\nname.txt", "bad\x7fname.txt"] {
            let mut e = MultipartEncoder::new(b"bnd").unwrap();
            let mut b = [0u8; 256];
            let mut s = SliceSink::new(&mut b);
            assert_eq!(e.start_form_part_utf8(b"f", Some(bad), None, [], &mut s), Err(MultipartError::InvalidField));
            let mut e2 = MultipartEncoder::new(b"bnd").unwrap();
            let mut b2 = [0u8; 256];
            let mut s2 = SliceSink::new(&mut b2);
            assert_eq!(e2.start_form_part(b"f", Some(bad.as_bytes()), None, [], &mut s2), Err(MultipartError::InvalidField));
        }
    }
}
