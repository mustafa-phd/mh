//! Bounded Kani formal verification harnesses for `marbhttp` codecs and parsers.
//! Kept strictly inside `bench/` so all `marbhttp-*/src/` library crates remain 100% free of test/verification code.

use crate::items;

items! {
    use marbhttp_body::{parse_chunk_size_line, BodyConfig, BodyError};
    use marbhttp_body_secure::{SecureBodyConfig, SecureClDecoder, Step};
    use marbhttp_h2::{FrameHeader, FrameType, H2Error, MAX_MAX_FRAME_SIZE};
    use marbhttp_h3::{decode_prefixed_int, decode_varint, decode_varint_minimal, encode_varint, varint_len, H3FrameHeader, H3FrameType, UniStreamType, MAX_VARINT};
    use marbhttp_header::{range::{resolve_byte_ranges, ByteRangeSpec, ResolvedByteRange}, span::{Header as SpanHeader, RequestN, Span as HeaderSpan}};
    use marbhttp_header_secure::{parse_content_length, prefixed_int::{self, PrefixedIntError}, ByteSink, SinkOverflow, Span};
    const H2_STREAM_ID_MASK: u32 = 0x7fff_ffff;
    const HEADER_MAX_TOTAL: usize = 1_048_576;
    struct ArraySink<const N: usize> { buf: [u8; N], len: usize }
    impl<const N: usize> ArraySink<N> { const fn new() -> Self { Self { buf: [0u8; N], len: 0 } } fn as_slice(&self) -> &[u8] { &self.buf[..self.len] } }
    impl<const N: usize> ByteSink for ArraySink<N> {
        fn try_push(&mut self, b: u8) -> Result<(), SinkOverflow> { if self.len >= N { return Err(SinkOverflow); } self.buf[self.len] = b; self.len += 1; Ok(()) }
        fn try_extend_from_slice(&mut self, bs: &[u8]) -> Result<(), SinkOverflow> { if bs.len() > N - self.len { return Err(SinkOverflow); } let mut i = 0; while i < bs.len() { self.buf[self.len + i] = bs[i]; i += 1; } self.len += bs.len(); Ok(()) }
        fn len(&self) -> usize { self.len }
        fn truncate(&mut self, len: usize) { if len < self.len { self.len = len; } }
    }
    fn any_buf<const N: usize>() -> ([u8; N], usize) { let (buf, len): ([u8; N], usize) = (kani::any(), kani::any()); kani::assume(len <= N); (buf, len) }

    #[kani::proof] #[kani::unwind(10)] fn kani_content_length_bounds_and_no_panic() {
        let (buf, len) = any_buf::<8>(); let s = &buf[..len];
        match parse_content_length(s) { Some(_) => { assert!(len > 0); let mut i = 0; while i < len { assert!(s[i].is_ascii_digit()); i += 1; } } None => if len == 0 { assert!(s.is_empty()); } }
    }
    #[kani::proof] #[kani::unwind(22)] fn kani_content_length_u64_overflow_boundary() {
        let mut b = [0u8; 20]; b[..19].copy_from_slice(b"1844674407370955161"); b[19] = kani::any();
        assert_eq!(parse_content_length(&b), (b'0'..=b'5').contains(&b[19]).then(|| 18_446_744_073_709_551_610 + u64::from(b[19] - b'0')));
    }
    #[kani::proof] fn kani_byte_range_resolve_bounds_arbitrary_u64() {
        let (kind, a, b, rl, mut res): (u8, u64, u64, u64, [ResolvedByteRange; 1]) = (kani::any(), kani::any(), kani::any(), kani::any(), [ResolvedByteRange { start: 0, end: 0 }; 1]);
        let spec = match kind % 3 { 0 => { kani::assume(a <= b); ByteRangeSpec::FromTo(a, b) } 1 => ByteRangeSpec::From(a), _ => ByteRangeSpec::Suffix(a) };
        if let Ok(rc) = resolve_byte_ranges(&[spec], rl, &mut res) { assert!(rc <= 1 && (rc == 0 || (rl > 0 && res[0].start <= res[0].end && res[0].end < rl))); }
    }
    #[kani::proof] #[kani::unwind(2)] fn kani_prefixed_int_invalid_prefix_rejected() {
        let (buf, pb, mut sink): ([u8; 2], u8, ArraySink<4>) = (kani::any(), kani::any(), ArraySink::new()); kani::assume(pb == 0 || pb > 8);
        assert_eq!((prefixed_int::decode(&buf, pb), prefixed_int::encoded_len(kani::any(), pb), prefixed_int::encode_into(kani::any(), pb, 0, &mut sink)), (Err(PrefixedIntError::Overflow), 0, Err(SinkOverflow)));
    }
    #[kani::proof] #[kani::unwind(6)] fn kani_prefixed_int_decode_bounds_and_roundtrip() {
        let ((buf, len), pb): (([u8; 4], usize), u8) = (any_buf(), kani::any()); kani::assume((1..=8).contains(&pb));
        if let Ok((val, c)) = prefixed_int::decode(&buf[..len], pb) {
            assert!(c >= 1 && c <= len); let mut sink = ArraySink::<6>::new(); prefixed_int::encode_into(val, pb, buf[0], &mut sink).expect("decoded value always re-encodes");
            let (enc, mask) = (sink.as_slice(), ((1u16 << pb) - 1) as u8);
            assert!(enc.len() >= 1 && enc.len() <= c && (enc[0] & !mask) == (buf[0] & !mask) && prefixed_int::decode(enc, pb).expect("encoded prefixed int decodes") == (val, enc.len()));
        }
    }
    #[kani::proof] #[kani::unwind(12)] fn kani_prefixed_int_encode_roundtrip_u64() {
        let (val, fp, mut sink): (u64, u8, ArraySink<11>) = (kani::any(), kani::any(), ArraySink::new());
        prefixed_int::encode_into(val, 5, fp, &mut sink).expect("any u64 fits in 11 bytes");
        let enc = sink.as_slice(); assert!(enc.len() >= 1 && enc.len() <= 11 && decode_prefixed_int(enc, 5).expect("QPACK prefixed int decodes") == (val, enc.len()));
    }
    #[kani::proof] fn kani_h2_frame_header_roundtrip() {
        let (raw, sl, mut out): ([u8; 9], usize, [u8; 9]) = (kani::any(), kani::any(), [0u8; 9]); kani::assume(sl < 9);
        assert_eq!(FrameHeader::decode(&raw[..sl]), Err(H2Error::Incomplete));
        let hdr = FrameHeader::decode(&raw).expect("9 bytes always decode");
        assert!(hdr.length <= MAX_MAX_FRAME_SIZE && hdr.stream_id <= H2_STREAM_ID_MASK && (hdr.stream_id & 0x8000_0000) == 0);
        hdr.encode(&mut out).expect("valid header encodes"); assert_eq!(FrameHeader::decode(&out).expect("re-encoded header decodes"), hdr);
    }
    #[kani::proof] fn kani_h2_frame_header_encode_bounds() {
        let (length, stream_id, ty, flags, mut out): (u32, u32, u8, u8, [u8; 9]) = (kani::any(), kani::any(), kani::any(), kani::any(), [0u8; 9]);
        let hdr = FrameHeader { length, frame_type: FrameType::from_u8(ty), flags, stream_id }; let res = hdr.encode(&mut out);
        if length > MAX_MAX_FRAME_SIZE { assert_eq!(res, Err(H2Error::FrameSizeError)); } else if stream_id > H2_STREAM_ID_MASK { assert_eq!(res, Err(H2Error::InvalidStreamId)); } else { assert!(res.is_ok() && FrameHeader::decode(&out).expect("valid encoded header decodes") == hdr); }
    }
    #[kani::proof] fn kani_span_get_slice_bounds() {
        let ((buf, len), span) = (any_buf::<16>(), Span { off: kani::any(), len: kani::any() }); let end = (span.off as usize).checked_add(span.len as usize);
        match span.get(&buf[..len]) { Some(sub) => assert!(end.is_some_and(|e| e <= len) && sub.len() == span.len as usize), None => assert!(end.is_none_or(|e| e > len)) }
    }
    #[kani::proof] #[kani::unwind(12)] fn kani_h2_frame_header_encode_into_sink_bounds() {
        let raw: [u8; 9] = kani::any();
        let (hdr, mut small, mut exact) = (FrameHeader::decode(&raw).expect("9 bytes always decode"), ArraySink::<8>::new(), ArraySink::<9>::new());
        assert!(hdr.encode_into(&mut small).is_err()); hdr.encode_into(&mut exact).expect("9-byte sink fits FrameHeader");
        assert_eq!((exact.as_slice().len(), FrameHeader::decode(exact.as_slice())), (9, Ok(hdr)));
    }
    #[kani::proof] fn kani_quic_varint_decode_bounds_and_roundtrip() {
        let (buf, len) = any_buf::<8>();
        if let Ok((val, c)) = decode_varint(&buf[..len]) {
            assert!(matches!(c, 1 | 2 | 4 | 8) && c <= len && val <= MAX_VARINT);
            let mut enc = [0u8; 8]; let w = encode_varint(val, &mut enc).expect("valid varint encodes");
            assert!(Some(w) == varint_len(val) && w <= c && decode_varint(&enc[..w]).expect("encoded varint decodes") == (val, w) && decode_varint_minimal(&enc[..w]) == Ok((val, w)));
            if w < c { assert!(decode_varint_minimal(&buf[..len]).is_err()); }
        }
    }
    #[kani::proof] #[kani::unwind(18)] fn kani_h3_frame_header_decode_and_roundtrip() {
        let (buf, len) = any_buf::<4>();
        if let Ok((hdr, c)) = H3FrameHeader::decode(&buf[..len]) {
            assert!(c >= 2 && c <= len && hdr.length <= MAX_VARINT && !H3FrameType::is_reserved_h2(hdr.frame_type.as_u64()));
            let mut sink = ArraySink::<16>::new(); let w = hdr.encode(&mut sink).expect("valid H3 frame header encodes");
            assert!(w == sink.as_slice().len() && w >= 2 && w <= c && H3FrameHeader::decode(sink.as_slice()).expect("encoded H3 frame header decodes") == (hdr, w));
        }
    }
    #[kani::proof] #[kani::unwind(10)] fn kani_h3_uni_stream_type_decode_and_roundtrip() {
        let (buf, len) = any_buf::<8>();
        if let Ok((st, c)) = UniStreamType::decode(&buf[..len]) {
            assert!(matches!(c, 1 | 2 | 4 | 8) && c <= len); let mut sink = ArraySink::<8>::new(); let w = st.encode(&mut sink).expect("valid UniStreamType encodes");
            assert!(w == sink.as_slice().len() && w <= c && UniStreamType::decode(sink.as_slice()).expect("encoded UniStreamType decodes") == (st, w));
        }
    }
    #[kani::proof] #[kani::unwind(20)] fn kani_chunk_size_hex_overflow_boundary() {
        let mut buf = [0u8; 19]; buf[..16].fill(b'f'); buf[16] = kani::any(); buf[17] = b'\r'; buf[18] = b'\n';
        let res = parse_chunk_size_line(&buf, 0, &BodyConfig::new().with_max_extension(0));
        if buf[16].is_ascii_hexdigit() { assert_eq!(res, Err(BodyError::ChunkSizeOverflow)); }
    }
    #[kani::proof] fn kani_secure_cl_decoder_bounds_and_no_panic() {
        let ((buf, len), cl): (([u8; 8], usize), u64) = (any_buf(), kani::any());
        if let Ok(mut dec) = SecureClDecoder::new(cl, SecureBodyConfig::default()) && let Ok(step) = dec.step(&buf[..len]) {
            match step { Step::Data { data, consumed } => assert!(consumed <= len && data.len() == consumed && (consumed as u64) <= cl), Step::End { trailers, consumed } => assert!(trailers.is_empty() && consumed <= len && (consumed as u64) <= cl), Step::Incomplete { consumed } => assert_eq!(consumed, 0) }
        }
    }
    #[kani::proof] fn kani_header_span_max_total_no_overflow() {
        let (off, len): (u32, u32) = (kani::any(), kani::any()); let (span, range) = (HeaderSpan { off, len }, HeaderSpan { off, len }.as_range());
        assert!(range.start == off as usize && range.end == (off as usize).saturating_add(len as usize) && range.start <= range.end && span.is_empty() == (len == 0));
        if (off as usize) <= HEADER_MAX_TOTAL && (len as usize) <= HEADER_MAX_TOTAL - (off as usize) { assert!((off as usize).checked_add(len as usize) == Some(range.end) && range.end <= HEADER_MAX_TOTAL && range.end <= u32::MAX as usize && off.checked_add(len).map(|e| e as usize) == Some(range.end)); }
    }
    #[kani::proof] fn kani_header_span_as_slice_non_panicking() {
        let ((buf, bl), off, len): (([u8; 16], usize), u32, u32) = (any_buf(), kani::any(), kani::any()); kani::assume((off as usize) <= bl && (len as usize) <= bl - (off as usize));
        let (span, view) = (HeaderSpan { off, len }, &buf[..bl]); let (sl, got) = (span.as_slice(view), span.get(view).expect("in-bounds span must return Some"));
        assert!(sl.len() == len as usize && sl.is_empty() == span.is_empty() && sl.as_ptr() == got.as_ptr() && sl.len() == got.len());
    }
    #[kani::proof] fn kani_header_request_slice_checked_bounds() {
        let ((buf, bl), mut req, idx): (([u8; 16], usize), RequestN<2>, usize) = (any_buf(), RequestN::<2>::default(), kani::any()); req.count = kani::any();
        for h in &mut req.headers { *h = SpanHeader { name: HeaderSpan { off: kani::any(), len: kani::any() }, value: HeaderSpan { off: kani::any(), len: kani::any() } }; }
        let view = &buf[..bl];
        match req.header_slice_checked(view, idx) {
            Some((n, v)) => { assert!(idx < req.count && idx < 2); let (en, ev) = (req.headers[idx].name.as_slice(view), req.headers[idx].value.as_slice(view)); assert_eq!((n.as_ptr(), n.len(), v.as_ptr(), v.len()), (en.as_ptr(), en.len(), ev.as_ptr(), ev.len())); }
            None => if req.count <= 2 && idx < req.count { let h = req.headers[idx]; assert!(h.name.get(view).is_none() || h.value.get(view).is_none()); },
        }
    }
    #[kani::proof] #[kani::unwind(12)] fn kani_cors_forwarded_auth_bounds() {
        let (buf, len) = any_buf::<8>(); let s = &buf[..len];
        if let Ok(ma) = marbhttp_header_secure::cors::parse_max_age(s) { let mut sink = ArraySink::<24>::new(); assert!(marbhttp_header_secure::cors::encode_max_age(ma, &mut sink).is_ok()); }
        if let Ok(c) = marbhttp_header_secure::cors::parse_allow_credentials(s) { assert!(c); }
        let _ = (marbhttp_header_secure::forwarded::ForwardedElement::parse(s), marbhttp_header_secure::auth::parse_authorization(s));
    }
    #[kani::proof] #[kani::unwind(12)] fn kani_priority_sfv_and_uri_norm_bounds() {
        let (buf, len) = any_buf::<8>(); let s = &buf[..len];
        if let Some(p) = marbhttp_header_secure::ExtensiblePriority::parse(s) { assert!(p.urgency <= 7); let mut sink = ArraySink::<16>::new(); assert!(p.encode(&mut sink).is_ok()); }
        let _ = marbhttp_header_secure::sfv::parse_item(s); let (mut b1, mut b2) = ([0u8; 8], [0u8; 8]);
        let (n1, n2) = (marbhttp_header::uri::normalize_path(s, &mut b1), marbhttp_header_secure::uri::normalize_path_slice(s, &mut b2));
        if s.starts_with(b"/") { assert_eq!(n1.as_ref().ok().map(|p| p.as_bytes()), n2.ok()); } else { assert!(n1.is_err()); }
    }
    #[kani::proof] #[kani::unwind(10)] fn kani_binary_http_multipart_and_capsule_bounds() {
        let (buf, len) = any_buf::<6>(); let s = &buf[..len];
        if let Ok(mut bt) = marbhttp_header_secure::binary_http::BodyTracker::new(Some(kani::any()), kani::any()) { let _ = (bt.push(kani::any()), bt.finish()); }
        let _ = (marbhttp_header_secure::binary_http::is_valid_strict_header_name(s), marbhttp_header_secure::binary_http::is_valid_strict_header_value(s), marbhttp_body::multipart::parse_content_disposition(s));
        if let Ok((cap, c)) = marbhttp_h3::decode_capsule(s, 64) {
            assert!(c >= 2 && c <= len); let mut sink = ArraySink::<16>::new(); let w = marbhttp_h3::encode_capsule(&cap, &mut sink).expect("decoded capsule encodes");
            assert!(w <= c && marbhttp_h3::decode_capsule(sink.as_slice(), 64) == Ok((cap, w)));
        }
    }
    #[kani::proof] #[kani::unwind(10)] fn kani_sse_and_form_bounds() {
        let ((buf, len), mut fbuf) = (any_buf::<6>(), [0u8; 6]); let s = &buf[..len];
        let (mut sse, mut fd) = (marbhttp_body::sse::SseDecoder::new(marbhttp_body::sse::SseConfig::default()), marbhttp_body::form::FormDecoder::new(marbhttp_body::form::FormConfig::default()));
        if let Ok(st) = sse.step(s) { let c = match st { marbhttp_body::sse::SseStep::Data { consumed, .. } | marbhttp_body::sse::SseStep::EventType { consumed, .. } | marbhttp_body::sse::SseStep::Id { consumed, .. } | marbhttp_body::sse::SseStep::Retry { consumed, .. } | marbhttp_body::sse::SseStep::Comment { consumed, .. } | marbhttp_body::sse::SseStep::Dispatch { consumed } | marbhttp_body::sse::SseStep::Incomplete { consumed } => consumed }; assert!(c <= len && sse.total_bytes() <= len as u64); }
        if let Ok(dec) = marbhttp_body::form::form_decode_slice(s, &mut fbuf, true) { assert!(dec.len() <= len); }
        if let Ok(st) = fd.step(s) { let c = match st { marbhttp_body::form::FormStep::Name { consumed, .. } | marbhttp_body::form::FormStep::Value { consumed, .. } | marbhttp_body::form::FormStep::FieldEnd { consumed } | marbhttp_body::form::FormStep::End { consumed } | marbhttp_body::form::FormStep::Incomplete { consumed } => consumed }; assert!(c <= len && fd.total_bytes() <= len as u64); }
    }
}
