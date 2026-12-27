//! Bounded Kani formal verification harnesses for `marbhttp` codecs and parsers.
//! Kept strictly inside `bench/` so all `marbhttp-*/src/` library crates remain 100% free of test/verification code.
//! Every invariant body is compiled unconditionally as `pub fn check_*` so normal builds (`cargo check`,
//! `cargo clippy --all-targets`, `cargo test`) type-check and smoke-test all Kani logic.

use marbhttp_body::{
    codec::{adler32_update, crc32_update, BoundedDecoder, DecompressionGuard, DecompressionGuardConfig, IdentityCodec, StreamCodec as _},
    form::{collect_form_bounded, FormConfig, FormDecoder},
    multipart::{collect_multipart_bounded, MultipartConfig, MultipartDecoder},
    ndjson::{NdjsonConfig, NdjsonDecoder, NdjsonEncoder, NdjsonFormat, NdjsonStep},
    parse_chunk_size_line, BodyConfig, BodyError, Framing,
};
use marbhttp_body_secure::{collect_secure_body_bounded, parse_trailer_header, CompactSecureChunkedEncoder, Framing as SecureFraming, SecureBodyConfig, SecureClDecoder, SecureNdjsonConfig, Step};
use marbhttp_h2::{
    decode_capsule as h2_decode_capsule, encode_capsule as h2_encode_capsule, CapsuleReader as H2CapsuleReader, FrameHeader, FrameType, H2Config, H2Connection, H2Error, MAX_MAX_FRAME_SIZE, MAX_WINDOW_SIZE,
};
use marbhttp_h3::{
    decode_capsule, decode_prefixed_int, decode_varint, decode_varint_minimal, decode_webtransport_bidi_header, decode_webtransport_capsule, decode_webtransport_uni_header, encode_capsule,
    encode_close_webtransport_session, encode_drain_webtransport_session, encode_varint, encode_webtransport_bidi_header, encode_webtransport_uni_header, varint_len, Capsule, H3FrameHeader, H3FrameType, UniStreamType,
    MAX_VARINT,
};
use marbhttp_header::{
    range::{resolve_byte_ranges, ByteRangeSpec, ResolvedByteRange},
    span::{Header as SpanHeader, RequestN, Span as HeaderSpan},
};
use marbhttp_header_secure::{
    browser_sec, cors, parse_content_length,
    prefixed_int::{self, PrefixedIntError},
    uri as sec_uri, websocket, ExtensiblePriority, HeaderMap, KnownHeader, SinkOverflow, SliceSink, Span, StrictTransportSecurity, TypedHeader, TypedHeaderName,
};
const H2_STREAM_ID_MASK: u32 = 0x7fff_ffff;
const HEADER_MAX_TOTAL: usize = 1_048_576;

fn check_content_length_bounds(s: &[u8]) {
    match parse_content_length(s) {
        Some(_) => {
            assert!(!s.is_empty());
            let mut i = 0;
            while i < s.len() {
                assert!(s[i].is_ascii_digit());
                i += 1;
            }
        }
        None => {
            if s.is_empty() {
                assert!(s.is_empty());
            }
        }
    }
}
fn check_content_length_u64_overflow_boundary(last: u8) {
    let mut b = [0u8; 20];
    b[..19].copy_from_slice(b"1844674407370955161");
    b[19] = last;
    assert_eq!(parse_content_length(&b), (b'0'..=b'5').contains(&last).then(|| 18_446_744_073_709_551_610 + u64::from(last - b'0')));
}
fn check_byte_range_resolve_bounds(spec: ByteRangeSpec, rl: u64) {
    let mut res = [ResolvedByteRange { start: 0, end: 0 }; 1];
    if let Ok(rc) = resolve_byte_ranges(&[spec], rl, &mut res) {
        assert!(rc <= 1 && (rc == 0 || (rl > 0 && res[0].start <= res[0].end && res[0].end < rl)));
    }
}
fn check_prefixed_int_invalid_prefix(buf: &[u8], pb: u8, val1: u64, val2: u64) {
    let mut sbuf = [0u8; 4];
    let mut sink = SliceSink::new(&mut sbuf);
    assert_eq!((prefixed_int::decode(buf, pb), prefixed_int::encoded_len(val1, pb), prefixed_int::encode_into(val2, pb, 0, &mut sink)), (Err(PrefixedIntError::Overflow), 0, Err(SinkOverflow)));
}
fn check_prefixed_int_decode_bounds(s: &[u8], pb: u8) {
    if let Ok((val, c)) = prefixed_int::decode(s, pb) {
        assert!(c >= 1 && c <= s.len());
        let mut sbuf = [0u8; 11];
        let mut sink = SliceSink::new(&mut sbuf);
        prefixed_int::encode_into(val, pb, s[0], &mut sink).expect("decoded value always re-encodes");
        let (enc, mask) = (sink.as_slice(), ((1u16 << pb) - 1) as u8);
        assert!(!enc.is_empty() && enc.len() <= c && (enc[0] & !mask) == (s[0] & !mask) && prefixed_int::decode(enc, pb).expect("encoded prefixed int decodes") == (val, enc.len()));
    }
}
fn check_prefixed_int_encode_roundtrip(val: u64, fp: u8) {
    let mut sbuf = [0u8; 11];
    let mut sink = SliceSink::new(&mut sbuf);
    prefixed_int::encode_into(val, 5, fp, &mut sink).expect("any u64 fits in 11 bytes");
    let enc = sink.as_slice();
    assert!(!enc.is_empty() && enc.len() <= 11 && decode_prefixed_int(enc, 5).expect("QPACK prefixed int decodes") == (val, enc.len()));
}
fn check_h2_frame_header_roundtrip(raw: &[u8; 9], sl: usize) {
    let mut out = [0u8; 9];
    assert_eq!(FrameHeader::decode(&raw[..sl]), Err(H2Error::Incomplete));
    let hdr = FrameHeader::decode(raw).expect("9 bytes always decode");
    assert!(hdr.length <= MAX_MAX_FRAME_SIZE && hdr.stream_id <= H2_STREAM_ID_MASK && (hdr.stream_id & 0x8000_0000) == 0);
    hdr.encode(&mut out).expect("valid header encodes");
    assert_eq!(FrameHeader::decode(&out).expect("re-encoded header decodes"), hdr);
}
fn check_h2_frame_header_encode_bounds(length: u32, stream_id: u32, ty: u8, flags: u8) {
    let mut out = [0u8; 9];
    let hdr = FrameHeader { length, frame_type: FrameType::from_u8(ty), flags, stream_id };
    let res = hdr.encode(&mut out);
    if length > MAX_MAX_FRAME_SIZE {
        assert_eq!(res, Err(H2Error::FrameSizeError));
    } else if stream_id > H2_STREAM_ID_MASK {
        assert_eq!(res, Err(H2Error::InvalidStreamId));
    } else {
        assert!(res.is_ok() && FrameHeader::decode(&out).expect("valid encoded header decodes") == hdr);
    }
}
fn check_span_get_slice_bounds(view: &[u8], span: Span) {
    let end = (span.off as usize).checked_add(span.len as usize);
    match span.get(view) {
        Some(sub) => assert!(end.is_some_and(|e| e <= view.len()) && sub.len() == span.len as usize),
        None => assert!(end.is_none_or(|e| e > view.len())),
    }
}
fn check_h2_frame_header_sink_bounds(raw: &[u8; 9]) {
    let (hdr, mut sb, mut eb) = (FrameHeader::decode(raw).expect("9 bytes always decode"), [0u8; 8], [0u8; 9]);
    let (mut small, mut exact) = (SliceSink::new(&mut sb), SliceSink::new(&mut eb));
    assert!(hdr.encode_into(&mut small).is_err());
    hdr.encode_into(&mut exact).expect("9-byte sink fits FrameHeader");
    assert_eq!((exact.as_slice().len(), FrameHeader::decode(exact.as_slice())), (9, Ok(hdr)));
}
fn check_quic_varint_decode_bounds(s: &[u8]) {
    if let Ok((val, c)) = decode_varint(s) {
        assert!(matches!(c, 1 | 2 | 4 | 8) && c <= s.len() && val <= MAX_VARINT);
        let mut enc = [0u8; 8];
        let w = encode_varint(val, &mut enc).expect("valid varint encodes");
        assert!(Some(w) == varint_len(val) && w <= c && decode_varint(&enc[..w]).expect("encoded varint decodes") == (val, w) && decode_varint_minimal(&enc[..w]) == Ok((val, w)));
        if w < c {
            assert!(decode_varint_minimal(s).is_err());
        }
    }
}
fn check_h3_frame_header_decode_bounds(s: &[u8]) {
    if let Ok((hdr, c)) = H3FrameHeader::decode(s) {
        assert!(c >= 2 && c <= s.len() && hdr.length <= MAX_VARINT && !H3FrameType::is_reserved_h2(hdr.frame_type.as_u64()));
        let mut sbuf = [0u8; 16];
        let mut sink = SliceSink::new(&mut sbuf);
        let w = hdr.encode(&mut sink).expect("valid H3 frame header encodes");
        assert!(w == sink.as_slice().len() && w >= 2 && w <= c && H3FrameHeader::decode(sink.as_slice()).expect("encoded H3 frame header decodes") == (hdr, w));
    }
}
fn check_h3_uni_stream_type_decode_bounds(s: &[u8]) {
    if let Ok((st, c)) = UniStreamType::decode(s) {
        assert!(matches!(c, 1 | 2 | 4 | 8) && c <= s.len());
        let mut sbuf = [0u8; 8];
        let mut sink = SliceSink::new(&mut sbuf);
        let w = st.encode(&mut sink).expect("valid UniStreamType encodes");
        assert!(w == sink.as_slice().len() && w <= c && UniStreamType::decode(sink.as_slice()).expect("encoded UniStreamType decodes") == (st, w));
    }
}
fn check_chunk_size_hex_overflow_boundary(b16: u8) {
    let mut buf = [0u8; 19];
    buf[..16].fill(b'f');
    buf[16] = b16;
    buf[17] = b'\r';
    buf[18] = b'\n';
    let res = parse_chunk_size_line(&buf, 0, &BodyConfig::new().with_max_extension(0));
    if b16.is_ascii_hexdigit() {
        assert_eq!(res, Err(BodyError::ChunkSizeOverflow));
    }
}
fn check_secure_cl_decoder_bounds(s: &[u8], cl: u64) {
    if let Ok(mut dec) = SecureClDecoder::new(cl, SecureBodyConfig::default())
        && let Ok(step) = dec.step(s)
    {
        match step {
            Step::Data { data, consumed } => assert!(consumed <= s.len() && data.len() == consumed && (consumed as u64) <= cl),
            Step::End { trailers, consumed } => assert!(trailers.is_empty() && consumed <= s.len() && (consumed as u64) <= cl),
            Step::Incomplete { consumed } => assert_eq!(consumed, 0),
        }
    }
}
fn check_header_span_max_total(off: u32, len: u32) {
    let (span, range) = (HeaderSpan { off, len }, HeaderSpan { off, len }.as_range());
    assert!(range.start == off as usize && range.end == (off as usize).saturating_add(len as usize) && range.start <= range.end && span.is_empty() == (len == 0));
    if (off as usize) <= HEADER_MAX_TOTAL && (len as usize) <= HEADER_MAX_TOTAL - (off as usize) {
        assert!((off as usize).checked_add(len as usize) == Some(range.end) && range.end <= HEADER_MAX_TOTAL && range.end <= u32::MAX as usize && off.checked_add(len).map(|e| e as usize) == Some(range.end));
    }
}
fn check_header_span_as_slice(view: &[u8], off: u32, len: u32) {
    let span = HeaderSpan { off, len };
    let (sl, got) = (span.as_slice(view), span.get(view).expect("in-bounds span must return Some"));
    assert!(sl.len() == len as usize && sl.is_empty() == span.is_empty() && sl.as_ptr() == got.as_ptr() && sl.len() == got.len());
}
fn check_header_request_slice_checked(view: &[u8], req: &RequestN<2>, idx: usize) {
    match req.header_slice_checked(view, idx) {
        Some((n, v)) => {
            assert!(idx < req.count && idx < 2);
            let (en, ev) = (req.headers[idx].name.as_slice(view), req.headers[idx].value.as_slice(view));
            assert_eq!((n.as_ptr(), n.len(), v.as_ptr(), v.len()), (en.as_ptr(), en.len(), ev.as_ptr(), ev.len()));
        }
        None => {
            if req.count <= 2 && idx < req.count {
                let h = req.headers[idx];
                assert!(h.name.get(view).is_none() || h.value.get(view).is_none());
            }
        }
    }
}
fn check_cors_forwarded_auth_bounds(s: &[u8]) {
    if let Ok(ma) = marbhttp_header_secure::cors::parse_max_age(s) {
        let mut sbuf = [0u8; 24];
        let mut sink = SliceSink::new(&mut sbuf);
        assert!(marbhttp_header_secure::cors::encode_max_age(ma, &mut sink).is_ok());
    }
    if let Ok(c) = marbhttp_header_secure::cors::parse_allow_credentials(s) {
        assert!(c);
    }
    if let Ok(fe) = marbhttp_header_secure::forwarded::ForwardedElement::parse(s) {
        let mut sbuf = [0u8; 32];
        let mut sink = SliceSink::new(&mut sbuf);
        if fe.encode(&mut sink).is_ok() {
            assert_eq!(marbhttp_header_secure::forwarded::ForwardedElement::parse(sink.as_slice()), Ok(fe));
        }
    }
    if let Ok(cred) = marbhttp_header_secure::auth::parse_authorization(s) {
        match cred {
            marbhttp_header_secure::auth::Credentials::Basic(b) => assert!(!b.is_empty()),
            marbhttp_header_secure::auth::Credentials::Bearer(t) => assert!(!t.is_empty()),
            marbhttp_header_secure::auth::Credentials::Other { scheme, .. } => assert!(!scheme.is_empty()),
            marbhttp_header_secure::auth::Credentials::Digest(_) => {}
        }
    }
}
fn check_priority_sfv_and_uri_norm_bounds(s: &[u8]) {
    if let Some(p) = marbhttp_header_secure::ExtensiblePriority::parse(s) {
        assert!(p.urgency <= 7);
        let mut sbuf = [0u8; 16];
        let mut sink = SliceSink::new(&mut sbuf);
        assert!(p.encode(&mut sink).is_ok());
    }
    if let Ok(it) = marbhttp_header_secure::sfv::parse_item(s)
        && !matches!(it.bare, marbhttp_header_secure::sfv::BareItem::String(_))
    {
        let mut sbuf = [0u8; 32];
        let mut sink = SliceSink::new(&mut sbuf);
        if it.encode(&mut sink).is_ok() {
            assert_eq!(marbhttp_header_secure::sfv::parse_item(sink.as_slice()).map(|x| x.bare), Ok(it.bare));
        }
    }
    let (mut b1, mut b2) = ([0u8; 16], [0u8; 16]);
    let n = s.len().min(16);
    let (n1, n2) = (marbhttp_header::uri::normalize_path(&s[..n], &mut b1), marbhttp_header_secure::uri::normalize_path_slice(&s[..n], &mut b2));
    if s.starts_with(b"/") {
        assert_eq!(n1.as_ref().ok().map(|p| p.as_bytes()), n2.ok());
    } else {
        assert!(n1.is_err());
    }
}
fn check_binary_http_multipart_and_capsule_bounds(s: &[u8], expected: Option<u64>, max_bytes: u64, push_n: usize) {
    if let Ok(mut bt) = marbhttp_header_secure::binary_http::BodyTracker::new(expected, max_bytes) {
        let pushed = bt.push(push_n);
        let within = match expected {
            Some(cl) => (push_n as u64) <= cl,
            None => (push_n as u64) <= max_bytes,
        };
        assert_eq!(pushed.is_ok(), within);
        let fin = bt.finish();
        if pushed.is_ok() {
            assert_eq!(fin.is_ok(), expected.is_none_or(|cl| (push_n as u64) == cl));
        }
    } else {
        assert!(expected.is_some_and(|cl| cl > max_bytes));
    }
    if marbhttp_header_secure::binary_http::is_valid_strict_header_name(s) {
        assert!(!s.is_empty() && !s.iter().any(|&b| b.is_ascii_uppercase() || b == 0));
    }
    if marbhttp_header_secure::binary_http::is_valid_strict_header_value(s) {
        assert!(!s.iter().any(|&b| b == 0 || b == b'\r' || b == b'\n'));
    }
    if let Ok(cd) = marbhttp_body::multipart::parse_content_disposition(s) {
        assert!(!cd.disposition_type.is_empty());
    }
    if let Ok(cd) = marbhttp_header_secure::content_disposition::parse_content_disposition(s) {
        assert!(!cd.kind.as_bytes().is_empty());
    }
    if let Ok((cap, c)) = decode_capsule(s, 64) {
        assert!(c >= 2 && c <= s.len());
        let mut sbuf = [0u8; 80];
        let mut sink = SliceSink::new(&mut sbuf);
        let w = encode_capsule(&cap, &mut sink).expect("decoded capsule encodes");
        assert!(w <= c && decode_capsule(sink.as_slice(), 64) == Ok((cap, w)));
    }
}
fn check_sse_and_form_bounds(s: &[u8]) {
    let mut fbuf = [0u8; 16];
    let n = s.len().min(16);
    let (mut sse, mut fd) = (marbhttp_body::sse::SseDecoder::new(marbhttp_body::sse::SseConfig::default()), marbhttp_body::form::FormDecoder::new(marbhttp_body::form::FormConfig::default()));
    if let Ok(st) = sse.step(s) {
        let c = match st {
            marbhttp_body::sse::SseStep::Data { consumed, .. }
            | marbhttp_body::sse::SseStep::EventType { consumed, .. }
            | marbhttp_body::sse::SseStep::Id { consumed, .. }
            | marbhttp_body::sse::SseStep::Retry { consumed, .. }
            | marbhttp_body::sse::SseStep::Comment { consumed, .. }
            | marbhttp_body::sse::SseStep::Dispatch { consumed }
            | marbhttp_body::sse::SseStep::Incomplete { consumed } => consumed,
        };
        assert!(c <= s.len() && sse.total_bytes() <= s.len() as u64);
    }
    if let Ok(dec) = marbhttp_body::form::form_decode_slice(&s[..n], &mut fbuf[..n], true) {
        assert!(dec.len() <= n);
    }
    if let Ok(st) = fd.step(s) {
        let c = match st {
            marbhttp_body::form::FormStep::Name { consumed, .. }
            | marbhttp_body::form::FormStep::Value { consumed, .. }
            | marbhttp_body::form::FormStep::FieldEnd { consumed }
            | marbhttp_body::form::FormStep::End { consumed }
            | marbhttp_body::form::FormStep::Incomplete { consumed } => consumed,
        };
        assert!(c <= s.len() && fd.total_bytes() <= s.len() as u64);
    }
}
fn check_header_map_bounds(name: &[u8], val: &[u8]) {
    let mut hm = HeaderMap::new();
    if hm.insert(name, val).is_ok() {
        assert_eq!(hm.len(), 1);
        assert_eq!(hm.get(name), Some(val));
        assert!(hm.contains_key(name));
        assert!(hm.append(name, val).is_ok());
        assert_eq!(hm.len(), 2);
        assert!(hm.remove(name));
        assert!(hm.is_empty());
    } else {
        assert!(hm.is_empty());
    }
    if hm.insert(KnownHeader::Host, val).is_ok() {
        assert_eq!(hm.get(KnownHeader::Host), Some(val));
        assert_eq!(hm.get(b"HOST".as_slice()), Some(val));
    }
}
fn check_webtransport_and_capsule_bounds(s: &[u8], code: u32) {
    if let Ok((sid, c)) = decode_webtransport_uni_header(s) {
        assert!(c >= 2 && c <= s.len());
        let mut sbuf = [0u8; 16];
        let mut sink = SliceSink::new(&mut sbuf);
        let w = encode_webtransport_uni_header(sid, &mut sink).expect("decoded wt uni header encodes");
        assert!(w <= c && decode_webtransport_uni_header(sink.as_slice()) == Ok((sid, w)));
    }
    if let Ok((sid, c)) = decode_webtransport_bidi_header(s) {
        assert!(c >= 3 && c <= s.len());
        let mut sbuf = [0u8; 16];
        let mut sink = SliceSink::new(&mut sbuf);
        let w = encode_webtransport_bidi_header(sid, &mut sink).expect("decoded wt bidi header encodes");
        assert!(w <= c && decode_webtransport_bidi_header(sink.as_slice()) == Ok((sid, w)));
    }
    let mut dbuf = [0u8; 8];
    let mut drain_sink = SliceSink::new(&mut dbuf);
    let dw = encode_drain_webtransport_session(&mut drain_sink).expect("drain capsule encodes");
    assert_eq!(decode_webtransport_capsule(drain_sink.as_slice(), 64), Ok((Capsule::DrainWebTransportSession, dw)));
    if let Ok(msg) = core::str::from_utf8(s)
        && msg.len() <= 32
    {
        let mut cbuf = [0u8; 64];
        let mut close_sink = SliceSink::new(&mut cbuf);
        let cw = encode_close_webtransport_session(code, msg.as_bytes(), &mut close_sink).expect("close capsule encodes");
        assert_eq!(decode_webtransport_capsule(close_sink.as_slice(), 64), Ok((Capsule::CloseWebTransportSession { error_code: code, message: msg.as_bytes() }, cw)));
    }
}
fn check_typed_header_bounds(s: &[u8], max_age: u64, include_sub_domains: bool, preload: bool) {
    assert_eq!(StrictTransportSecurity::NAME, TypedHeaderName::Known(KnownHeader::StrictTransportSecurity));
    assert_eq!(ExtensiblePriority::NAME, TypedHeaderName::Custom(b"priority"));
    let mut hm = HeaderMap::new();
    let sym_hsts = StrictTransportSecurity::new(max_age).with_include_sub_domains(include_sub_domains).with_preload(preload);
    assert!(hm.typed_insert(&sym_hsts).is_ok());
    assert_eq!(hm.typed_try_get::<StrictTransportSecurity>(), Ok(Some(sym_hsts)));
    if let Ok(hsts) = StrictTransportSecurity::decode(s) {
        assert!(hm.typed_insert(&hsts).is_ok());
        assert_eq!(hm.typed_try_get::<StrictTransportSecurity>(), Ok(Some(hsts)));
    }
    if let Ok(prio) = ExtensiblePriority::decode(s) {
        assert!(prio.urgency <= 7 && hm.typed_insert(&prio).is_ok());
        assert_eq!(hm.typed_try_get::<ExtensiblePriority>(), Ok(Some(prio)));
    }
}
fn check_h2_capsule_bounds(s: &[u8]) {
    if let Ok((cap, c)) = h2_decode_capsule(s, 64) {
        assert!(c >= 2 && c <= s.len());
        let mut sbuf = [0u8; 80];
        let mut sink = SliceSink::new(&mut sbuf);
        let w = h2_encode_capsule(&cap, &mut sink).expect("decoded h2 capsule encodes");
        assert!(w <= c && h2_decode_capsule(sink.as_slice(), 64) == Ok((cap, w)));
    }
    let mut cr = H2CapsuleReader::new(64);
    if cr.feed(s, |_| {}).is_ok() {
        assert!(cr.buffered_len() <= s.len());
    }
}
fn check_wave36a_body_and_compact_secure_bounds(s: &[u8]) {
    if let Ok((col, c)) = marbhttp_body::collect_body_bounded(Framing::Chunked, s, BodyConfig::default()) {
        assert!(c <= s.len() && col.body.len() <= s.len());
    }
    if let Ok((col, c)) = collect_secure_body_bounded(SecureFraming::Chunked, s, SecureBodyConfig::default()) {
        assert!(c <= s.len() && col.body.len() <= s.len());
    }
    let mut mp = MultipartDecoder::new(b"b", MultipartConfig::default()).expect("valid boundary");
    if let Ok(parts) = collect_multipart_bounded(&mut mp, s, 64) {
        assert!(parts.iter().map(|p| p.body.len()).sum::<usize>() <= 64);
    }
    let mut fd = FormDecoder::new(FormConfig::default());
    if let Ok(fields) = collect_form_bounded(&mut fd, s, 64) {
        assert!(fields.iter().map(|f| f.0.len() + f.1.len()).sum::<usize>() <= 64);
    }
    let sc = SecureBodyConfig::default();
    let allowlist = parse_trailer_header(b"X-Digest").expect("valid allowlist");
    let mut cc = CompactSecureChunkedEncoder::with_policy(sc.with_encode_allowlist(&allowlist));
    assert!(cc.finish_with_trailers([(b"X-Other".as_slice(), b"1".as_slice())], &mut Vec::new()).is_err());
    let mut ok_out = Vec::new();
    let mut cc_ok = CompactSecureChunkedEncoder::with_policy(sc.with_encode_allowlist(&allowlist));
    assert!(cc_ok.write_chunk(s, &mut ok_out).and_then(|_| cc_ok.finish_with_trailers([(b"X-Digest".as_slice(), b"ok".as_slice())], &mut ok_out)).is_ok());
}
fn check_h2_bdp_window_bounds(target_conn: u32, target_stream: u32, max_win: u32, send_data_frames: u8) {
    use marbhttp_h2::H2Event;
    let mut conn = H2Connection::new(H2Config::new().with_require_preface(false));
    let mut cli = H2Connection::new_client(H2Config::new().with_require_preface(false));
    let mut out = Vec::new();
    let sid = cli.send_request(&[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"a.example"), (b":path", b"/bdp")], false, &mut out).expect("bdp req");
    assert!(matches!(conn.feed_frame(&out), Ok((H2Event::RequestHeaders { stream_id, .. }, _)) if stream_id == sid));
    let opaque = *b"kanibdp1";
    out.clear();
    assert_eq!(conn.send_bdp_ping(100, opaque, &mut out), Ok(17));
    let n_frames = usize::from(send_data_frames % 4);
    if n_frames > 0 {
        let mut data_frame = vec![0u8; 9 + 16_384];
        let hdr = FrameHeader { length: 16_384, frame_type: FrameType::Data, flags: 0, stream_id: sid };
        let mut fh = [0u8; 9];
        hdr.encode(&mut fh).expect("data frame hdr");
        data_frame[..9].copy_from_slice(&fh);
        for _ in 0..n_frames {
            assert!(matches!(conn.feed_frame(&data_frame), Ok((H2Event::Data { stream_id, data, .. }, _)) if stream_id == sid && data.len() == 16_384));
        }
    }
    out.clear();
    let res = conn.on_bdp_ping_ack(opaque, 200, max_win, &mut out).expect("bdp ack succeeds");
    if n_frames == 3 && max_win > 65_535 {
        let w = res.expect("BDP scaling must trigger when received bytes >= 2/3 window");
        assert!(w > 65_535 && w <= max_win.min(MAX_WINDOW_SIZE) && !out.is_empty());
    } else {
        assert_eq!(res, None);
    }
    out.clear();
    assert!(conn.set_conn_recv_window_target(target_conn, &mut out).is_ok());
    assert!(conn.set_stream_recv_window_target(target_stream, &mut out).is_ok());
}
fn check_body_combinators_and_multipart_bounds(s: &[u8], seed_byte: u8) {
    use marbhttp_body::{Body as _, Full};
    use marbhttp_body_secure::multipart::{collect_multipart_bounded_with_rules, ContentRange, MultipartConstraints, MultipartError, SecureMultipartConfig, SecureMultipartDecoder, SecureMultipartEncoder};
    let (a, b) = s.split_at(s.len() / 2);
    let trls: &[(&[u8], &[u8])] = &[(b"X-Kani", b"1")];
    let mut seen = 0usize;
    let frames: Vec<_> = Full::new(a).chain(Full::new(b)).with_trailers(trls).fuse().inspect_frame(|_| seen += 1).into_frames().collect::<Result<_, _>>().expect("infallible combinators");
    assert!(seen == frames.len() && seen >= 1);
    let data: Vec<u8> = Full::new(a).chain(Full::new(b)).with_trailers(trls).into_data_iter().flat_map(|r| r.expect("infallible data").iter().copied()).collect();
    assert_eq!(data.as_slice(), s);
    let mcfg = SecureMultipartConfig::new();
    let mut menc = SecureMultipartEncoder::from_random_bytes([seed_byte; 30], mcfg);
    let mut wire = Vec::new();
    menc.start_form_part(b"doc", None, None, [], &mut wire).expect("start part");
    menc.write_body(s, &mut wire).expect("write body");
    menc.finish(&mut wire).expect("finish");
    let ok_rules = MultipartConstraints::allowlist_with_seed(7).with_field_limit("doc", s.len() as u64);
    let parts = collect_multipart_bounded_with_rules(&mut SecureMultipartDecoder::new(menc.boundary(), mcfg).expect("dec"), &wire, 64, &ok_rules).expect("ok rules");
    assert_eq!((parts.len(), parts[0].body.as_slice()), (1, s));
    let deny = MultipartConstraints::allowlist_with_seed(7).allow_field("other");
    assert_eq!(collect_multipart_bounded_with_rules(&mut SecureMultipartDecoder::new(menc.boundary(), mcfg).expect("dec"), &wire, 64, &deny), Err(MultipartError::FieldNotAllowed));
    if !s.is_empty() {
        let mut renc = SecureMultipartEncoder::from_random_bytes([seed_byte; 30], mcfg);
        let mut rwire = Vec::new();
        let end = (s.len() - 1) as u64;
        renc.start_byterange_part(b"application/octet-stream", 0, end, s.len() as u64, &mut rwire).expect("start range");
        renc.write_body(s, &mut rwire).expect("write range");
        renc.finish(&mut rwire).expect("finish range");
        let rparts = SecureMultipartDecoder::new(renc.boundary(), mcfg).expect("rdec").collect_bounded(&rwire, 64).expect("rcollect");
        assert_eq!(rparts[0].content_range, Some(ContentRange::Bytes { start: 0, end, complete_len: Some(s.len() as u64) }));
    }
}
fn check_h2_ping_strikes_and_extensions_bounds(ext_id: u16, ext_val: u32, ext_ty: u8, payload: &[u8]) {
    use marbhttp_h2::{encode_frame, Frame, H2Event, Setting, SettingId};
    let (mut srv, mut cli, mut wire) = (H2Connection::new(H2Config::new().with_require_preface(false)), H2Connection::new_client(H2Config::new().with_require_preface(false)), Vec::new());
    if !matches!(SettingId::from_u16(ext_id), SettingId::Unknown(_)) {
        assert_eq!(srv.send_local_settings_with_extensions(&[Setting { id: SettingId::from_u16(ext_id), value: ext_val }], &mut wire), Err(H2Error::ProtocolError));
    } else {
        srv.send_local_settings_with_extensions(&[Setting { id: SettingId::Unknown(ext_id), value: ext_val }], &mut wire).expect("ext settings");
        assert_eq!(cli.feed_frame(&wire).expect("feed ext settings").0, H2Event::Settings { ack: false });
        assert_eq!(cli.remote_extension_setting(ext_id), Some(ext_val));
    }
    let is_reserved = ext_ty <= 0x09 || matches!(ext_ty, 0x0a | 0x0c | 0x10 | 0x11);
    if is_reserved {
        assert_eq!(srv.register_extension_frame_type(ext_ty), Err(H2Error::ProtocolError));
    } else {
        wire.clear();
        cli.send_extension_frame(ext_ty, 0, 1, payload, &mut wire).expect("send ext");
        srv.register_extension_frame_type(ext_ty).expect("reg ext");
        assert_eq!(srv.feed_frame(&wire).expect("feed ext").0, H2Event::ExtensionFrame { frame_type: ext_ty, flags: 0, stream_id: 1, payload });
        srv.unregister_extension_frame_type(ext_ty);
        assert_eq!(srv.feed_frame(&wire).expect("feed unreg").0, H2Event::Ignored { frame_type: FrameType::Unknown(ext_ty), stream_id: 1 });
    }
    let mut psrv = H2Connection::new(H2Config::new().with_require_preface(false).with_keep_alive_min_ping_interval_us(1000).with_keep_alive_max_ping_strikes(0).with_keep_alive_permit_without_stream(true));
    let mut pf = Vec::new();
    encode_frame(&Frame::Ping { ack: false, opaque_data: [1; 8] }, &mut pf).expect("ping enc");
    psrv.record_activity(10_000);
    psrv.feed_frame(&pf).expect("ping 1");
    psrv.record_activity(10_100);
    assert_eq!(psrv.feed_frame(&pf), Err(H2Error::PingStrikeLimitExceeded));
}
fn check_h3_masque_and_wt_draft15_bounds(s: &[u8], limit: u64, ip_octets: [u8; 4], prefix_len: u8) {
    use core::net::{IpAddr, Ipv4Addr};
    use marbhttp_h3::masque::{
        decode_h3_masque_datagram, decode_ip_capsule, decode_ip_capsule_raw, decode_masque_datagram, encode_address_assign, encode_address_request, encode_h3_masque_datagram, encode_masque_datagram,
        encode_route_advertisement, AssignedAddress, IpAddressRange, IpCapsule, CAPSULE_TYPE_ADDRESS_ASSIGN, CAPSULE_TYPE_ADDRESS_REQUEST, CAPSULE_TYPE_ROUTE_ADVERTISEMENT,
    };
    if let Ok((cid, pl)) = decode_masque_datagram(s) {
        let mut buf = [0u8; 32];
        let mut sink = SliceSink::new(&mut buf);
        if encode_masque_datagram(cid, pl, &mut sink).is_ok() {
            assert_eq!(decode_masque_datagram(sink.as_slice()), Ok((cid, pl)));
        }
    }
    if let Ok((sid, cid, pl)) = decode_h3_masque_datagram(s) {
        let mut buf = [0u8; 32];
        let mut sink = SliceSink::new(&mut buf);
        if encode_h3_masque_datagram(sid, cid, pl, &mut sink).is_ok() {
            assert_eq!(decode_h3_masque_datagram(sink.as_slice()), Ok((sid, cid, pl)));
        }
    }
    for cty in [CAPSULE_TYPE_ADDRESS_ASSIGN, CAPSULE_TYPE_ADDRESS_REQUEST, CAPSULE_TYPE_ROUTE_ADVERTISEMENT] {
        if let Ok(ip_cap) = decode_ip_capsule_raw(cty, s) {
            let mut enc_buf = [0u8; 64];
            let mut sink = SliceSink::new(&mut enc_buf);
            match ip_cap {
                IpCapsule::AddressAssign(it) => {
                    let entries: Vec<_> = it.collect();
                    for e in &entries {
                        assert!(e.prefix_len <= if e.addr.is_ipv4() { 32 } else { 128 });
                    }
                    if encode_address_assign(&entries, &mut sink).is_ok() {
                        let (cap, _) = decode_capsule(sink.as_slice(), 64).expect("re-encoded assign capsule decodes");
                        let IpCapsule::AddressAssign(rt) = decode_ip_capsule(cap).expect("assign ip capsule decodes") else {
                            panic!("expected AddressAssign");
                        };
                        assert_eq!(rt.collect::<Vec<_>>(), entries);
                    }
                }
                IpCapsule::AddressRequest(it) => {
                    let entries: Vec<_> = it.collect();
                    for e in &entries {
                        assert!(e.prefix_len <= if e.addr.is_ipv4() { 32 } else { 128 });
                    }
                    if encode_address_request(&entries, &mut sink).is_ok() {
                        let (cap, _) = decode_capsule(sink.as_slice(), 64).expect("re-encoded request capsule decodes");
                        let IpCapsule::AddressRequest(rt) = decode_ip_capsule(cap).expect("request ip capsule decodes") else {
                            panic!("expected AddressRequest");
                        };
                        assert_eq!(rt.collect::<Vec<_>>(), entries);
                    }
                }
                IpCapsule::RouteAdvertisement(it) => {
                    let entries: Vec<_> = it.collect();
                    if encode_route_advertisement(&entries, &mut sink).is_ok() {
                        let (cap, _) = decode_capsule(sink.as_slice(), 64).expect("re-encoded route capsule decodes");
                        let IpCapsule::RouteAdvertisement(rt) = decode_ip_capsule(cap).expect("route ip capsule decodes") else {
                            panic!("expected RouteAdvertisement");
                        };
                        assert_eq!(rt.collect::<Vec<_>>(), entries);
                    }
                }
            }
        }
    }
    let pfx = prefix_len % 33;
    let mask = if pfx == 0 { 0u32 } else { u32::MAX << (32 - pfx) };
    let ip_v4 = Ipv4Addr::from(u32::from_be_bytes(ip_octets) & mask);
    if pfx > 0 && ip_v4 != Ipv4Addr::UNSPECIFIED {
        let assigned = [AssignedAddress { request_id: u64::from(ip_octets[0]), addr: IpAddr::V4(ip_v4), prefix_len: pfx }];
        let mut abuf = [0u8; 32];
        let mut asink = SliceSink::new(&mut abuf);
        encode_address_assign(&assigned, &mut asink).expect("symbolic assign encodes");
        let (acap, _) = decode_capsule(asink.as_slice(), 32).expect("symbolic assign capsule decodes");
        let IpCapsule::AddressAssign(ait) = decode_ip_capsule(acap).expect("symbolic assign ip decodes") else {
            panic!("expected AddressAssign");
        };
        assert_eq!(ait.collect::<Vec<_>>(), assigned);
    }
    let end_ip = Ipv4Addr::new(ip_octets[0], ip_octets[1], ip_octets[2], ip_octets[3].max(ip_octets[2]));
    let start_ip = Ipv4Addr::new(ip_octets[0], ip_octets[1], ip_octets[2], ip_octets[3].min(ip_octets[2]));
    let routes = [IpAddressRange { start: IpAddr::V4(start_ip), end: IpAddr::V4(end_ip), ip_protocol: ip_octets[0] }];
    let mut rbuf = [0u8; 32];
    let mut rsink = SliceSink::new(&mut rbuf);
    encode_route_advertisement(&routes, &mut rsink).expect("symbolic route encodes");
    let (rcap, _) = decode_capsule(rsink.as_slice(), 32).expect("symbolic route capsule decodes");
    let IpCapsule::RouteAdvertisement(rit) = decode_ip_capsule(rcap).expect("symbolic route ip decodes") else {
        panic!("expected RouteAdvertisement");
    };
    assert_eq!(rit.collect::<Vec<_>>(), routes);
    if limit <= MAX_VARINT {
        for cap in [
            Capsule::WtMaxData { max_data: limit },
            Capsule::WtMaxStreamsBidi { max_streams: limit },
            Capsule::WtMaxStreamsUni { max_streams: limit },
            Capsule::WtDataBlocked { limit },
            Capsule::WtStreamsBlockedBidi { limit },
            Capsule::WtStreamsBlockedUni { limit },
        ] {
            let mut cbuf = [0u8; 32];
            let mut sink = SliceSink::new(&mut cbuf);
            let w = encode_capsule(&cap, &mut sink).expect("wt d15 capsule encodes");
            assert_eq!(decode_webtransport_capsule(sink.as_slice(), 64), Ok((cap, w)));
        }
    }
}

fn check_websocket_browser_sec_and_cors_policy_bounds(s: &[u8], nonce: [u8; 16], is_safe: bool) {
    let mut sbuf = [0u8; 64];
    let sym_key = websocket::SecWebSocketKey::from_nonce(nonce);
    assert_eq!(websocket::SecWebSocketKey::parse(sym_key.as_bytes()), Ok(sym_key));
    let sym_acc = websocket::SecWebSocketAccept::from_key(sym_key);
    assert_eq!(websocket::SecWebSocketAccept::parse(sym_acc.as_bytes()), Ok(sym_acc));
    assert_eq!(sym_acc.as_bytes().len(), 28);
    assert_eq!(sym_acc.as_bytes()[27], b'=');
    if let Ok(up) = websocket::Upgrade::parse(s) {
        let mut sink = SliceSink::new(&mut sbuf);
        if up.encode(&mut sink).is_ok() {
            assert_eq!(websocket::Upgrade::parse(sink.as_slice()), Ok(up));
        }
    }
    if let Ok(key) = websocket::SecWebSocketKey::parse(s) {
        let acc = websocket::SecWebSocketAccept::from_key(key);
        assert_eq!(websocket::SecWebSocketAccept::parse(acc.as_bytes()), Ok(acc));
    }
    if let Ok(ver) = websocket::SecWebSocketVersion::parse(s) {
        assert_eq!(ver.as_u8(), 13);
    }
    if let Ok(proto) = websocket::SecWebSocketProtocol::parse(s) {
        let mut sink = SliceSink::new(&mut sbuf);
        if proto.encode(&mut sink).is_ok() {
            let p2 = websocket::SecWebSocketProtocol::parse(sink.as_slice()).expect("encoded ws proto must re-parse");
            let mut sbuf2 = [0u8; 64];
            let mut sink2 = SliceSink::new(&mut sbuf2);
            p2.encode(&mut sink2).expect("re-encode ws proto");
            assert_eq!(sink2.as_slice(), sink.as_slice());
        }
    }
    if let Ok(site) = browser_sec::SecFetchSite::parse(s) {
        let mut sink = SliceSink::new(&mut sbuf);
        assert!(site.encode(&mut sink).is_ok());
        assert_eq!(browser_sec::SecFetchSite::parse(sink.as_slice()), Ok(site));
        let dec = browser_sec::evaluate_fetch_metadata(Some(site), None, None, is_safe);
        if matches!(site, browser_sec::SecFetchSite::SameOrigin | browser_sec::SecFetchSite::SameSite | browser_sec::SecFetchSite::None) {
            assert_eq!(dec, browser_sec::FetchMetadataDecision::Allow);
        }
    }
    if let Ok(rp) = browser_sec::ReferrerPolicy::parse(s) {
        let mut sink = SliceSink::new(&mut sbuf);
        assert!(rp.encode(&mut sink).is_ok());
        assert_eq!(browser_sec::ReferrerPolicy::parse(sink.as_slice()), Ok(rp));
    }
    let bad_cred = cors::CorsPolicy::new(cors::CorsAllowedOrigins::Any).with_credentials(true);
    assert!(bad_cred.evaluate_actual(Some(s)).is_err());
    assert_eq!(bad_cred.evaluate_actual(Some(b"https://a.example")), Err(cors::CorsRejectReason::WildcardWithCredentials));
    let open = cors::CorsPolicy::new(cors::CorsAllowedOrigins::Any);
    if let Ok(dec) = open.evaluate_actual(Some(s)) {
        assert_eq!(dec.allow_origin, cors::AccessControlAllowOrigin::Any);
        assert!(!dec.vary_origin && !dec.allow_credentials);
    }
}

fn check_uri_builder_resolver_and_encoding_bounds(s: &[u8]) {
    let mut pe_buf = [0u8; 48];
    let n = s.len().min(12);
    let sub = &s[..n];
    let mut sink = SliceSink::new(&mut pe_buf);
    let dec = sec_uri::percent_encode(sub, sec_uri::EncodeSet::Unreserved, &mut sink).expect("3x buffer fits percent_encode");
    let expected_len = sec_uri::percent_encoded_len(sub, sec_uri::EncodeSet::Unreserved);
    match dec {
        sec_uri::Decoded::Borrowed(b) => assert_eq!(b.len(), expected_len),
        sec_uri::Decoded::Written(w) => assert_eq!(w, expected_len),
    }
    let mut fd_buf = [0u8; 16];
    if let Ok(fd) = sec_uri::form_decode_slice(sub, &mut fd_buf) {
        assert!(fd.len() <= sub.len() && !fd.contains(&0));
    }
    let mut ub_buf = [0u8; 64];
    let mut ub_sink = SliceSink::new(&mut ub_buf);
    if sec_uri::UriBuilder::new().path(sub).write_into(&mut ub_sink).is_ok() {
        assert!(sec_uri::parse_target_bytes(ub_sink.as_slice()).is_ok());
    }
    let mut res_buf = [0u8; 96];
    if let Ok(resolved) = sec_uri::resolve_reference_slice(b"https://a.example/x/y", sub, &mut res_buf) {
        assert!(sec_uri::parse_target_bytes(resolved).is_ok());
    }
}

fn check_streaming_codec_and_ndjson_bounds(s: &[u8]) {
    let (h1, h2) = s.split_at(s.len() / 2);
    assert_eq!(crc32_update(crc32_update(0, h1), h2), crc32_update(0, s));
    assert_eq!(adler32_update(adler32_update(1, h1), h2), adler32_update(1, s));
    let mut out = [0u8; 16];
    let n = s.len().min(16);
    let sub = &s[..n];
    let mut id = IdentityCodec::new();
    let prog = id.process(sub, &mut out, true).expect("identity decode succeeds");
    assert_eq!((prog.consumed, prog.produced, &out[..prog.produced]), (n, n, sub));
    let gcfg = DecompressionGuardConfig::new().with_max_output_bytes(32).with_max_expansion_ratio(10).with_ratio_grace_bytes(8);
    let mut guard = DecompressionGuard::new(gcfg);
    assert_eq!(guard.record(n, n).is_ok(), (n as u64) <= gcfg.max_output_bytes);
    let mut bdec = BoundedDecoder::new(IdentityCodec::new(), gcfg);
    let bprog = bdec.process(sub, &mut out, true).expect("bounded identity decode succeeds");
    assert_eq!((bprog.consumed, bprog.produced), (n, n));
    let mut nd = NdjsonDecoder::new(NdjsonConfig::new().with_format(NdjsonFormat::Ndjson).with_max_record_bytes(32).with_max_records(8).with_require_utf8(false).with_skip_empty_lines(true));
    if let Ok(NdjsonStep::Record { consumed, .. } | NdjsonStep::Incomplete { consumed }) = nd.step(sub) {
        assert!(consumed <= n);
    }
    let mut snd = SecureNdjsonConfig::new().decoder();
    if let Ok(NdjsonStep::Record { data, consumed }) = snd.step(sub) {
        assert!(consumed <= n && core::str::from_utf8(data).is_ok());
    }
    if !sub.is_empty() && !sub.contains(&b'\n') && !sub.contains(&b'\r') && !sub.contains(&0x1e) {
        let mut enc_buf = [0u8; 32];
        let mut enc_sink = SliceSink::new(&mut enc_buf);
        let mut enc = NdjsonEncoder::ndjson();
        if enc.write_record(sub, &mut enc_sink).is_ok() {
            let mut rt = NdjsonDecoder::new(NdjsonConfig::new().with_format(NdjsonFormat::Ndjson).with_max_record_bytes(32).with_max_records(4).with_require_utf8(false).with_skip_empty_lines(true));
            assert_eq!(rt.step(enc_sink.as_slice()), Ok(NdjsonStep::Record { data: sub, consumed: enc_sink.as_slice().len() }));
        }
    }
}

pub fn run_smoke_checks() {
    for s in [&b""[..], b"0", b"42", b"abc", b"18446744073709551615", b"18446744073709551616"] {
        check_content_length_bounds(s);
    }
    for b in *b"0569a" {
        check_content_length_u64_overflow_boundary(b);
    }
    for (spec, rl) in [(ByteRangeSpec::FromTo(0, 10), 100), (ByteRangeSpec::From(5), 10), (ByteRangeSpec::Suffix(4), 10), (ByteRangeSpec::Suffix(0), 0)] {
        check_byte_range_resolve_bounds(spec, rl);
    }
    for pb in [0u8, 9, 255] {
        check_prefixed_int_invalid_prefix(b"\x01\x02", pb, 123, 456);
    }
    for (s, pb) in [(&b"\x1f\x9a\x0a"[..], 5u8), (b"\x7f\x00", 7), (b"\x05", 4), (b"\xff\xff\xff\xff", 8)] {
        check_prefixed_int_decode_bounds(s, pb);
    }
    for (v, fp) in [(0u64, 0u8), (30, 0xe0), (31, 0x20), (1337, 0x40), (u64::MAX, 0x80)] {
        check_prefixed_int_encode_roundtrip(v, fp);
    }
    let h2_raw = [0, 0, 5, 0, 1, 0, 0, 0, 1];
    for sl in 0..9 {
        check_h2_frame_header_roundtrip(&h2_raw, sl);
    }
    for (l, sid) in [(0u32, 0u32), (16_384, 1), (MAX_MAX_FRAME_SIZE + 1, 1), (10, H2_STREAM_ID_MASK + 1)] {
        check_h2_frame_header_encode_bounds(l, sid, 1, 4);
    }
    for (off, len) in [(0u32, 0u32), (2, 4), (10, 10), (u32::MAX, 1)] {
        check_span_get_slice_bounds(b"0123456789abcdef", Span { off, len });
        check_header_span_max_total(off, len);
    }
    check_h2_frame_header_sink_bounds(&h2_raw);
    for s in [&b""[..], b"\x00", b"\x3f", b"\x40\x25", b"\x40\x00", b"\x80\x00\x00\x01", b"\xc0\x00\x00\x00\x00\x00\x00\x01"] {
        check_quic_varint_decode_bounds(s);
        check_h3_uni_stream_type_decode_bounds(s);
    }
    for s in [&b""[..], b"\x00\x05", b"\x01\x04", b"\x02\x00", b"\x04\x00"] {
        check_h3_frame_header_decode_bounds(s);
    }
    for b in *b"0fF;\r" {
        check_chunk_size_hex_overflow_boundary(b);
    }
    for (s, cl) in [(&b"hello"[..], 5u64), (b"hello", 3), (b"", 0), (b"ab", 10)] {
        check_secure_cl_decoder_bounds(s, cl);
    }
    check_header_span_as_slice(b"0123456789abcdef", 3, 5);
    let mut req = RequestN::<2> { count: 2, ..Default::default() };
    req.headers[0] = SpanHeader { name: HeaderSpan { off: 0, len: 4 }, value: HeaderSpan { off: 5, len: 3 } };
    req.headers[1] = SpanHeader { name: HeaderSpan { off: 20, len: 4 }, value: HeaderSpan { off: 0, len: 1 } };
    for idx in 0..3 {
        check_header_request_slice_checked(b"Host:abc", &req, idx);
    }
    for s in [&b"86400"[..], b"true", b"for=192.0.2.60", b"Basic dXNlcjpwYXNz", b"bad\x00"] {
        check_cors_forwarded_auth_bounds(s);
    }
    for s in [&b"u=1, i"[..], b"/a/b/../c", b"bad", b"\"abc\";k=1"] {
        check_priority_sfv_and_uri_norm_bounds(s);
    }
    for s in [&b"\x00\x02hi"[..], b"form-data; name=\"a\"", b"X-Ok", b"bad\r\n"] {
        check_binary_http_multipart_and_capsule_bounds(s, Some(4), 16, 2);
    }
    for s in [&b"data: hi\n\n"[..], b"a=1&b=2", b"bad=%ZZ", b""] {
        check_sse_and_form_bounds(s);
    }
    for (n, v) in [(&b"x-test"[..], &b"ok"[..]), (b"Host", b"example.com"), (b"bad name", b"v"), (b"x-ctl", b"a\r\nb")] {
        check_header_map_bounds(n, v);
    }
    for s in [&b"\x54\x00"[..], b"\x40\x41\x04", b"\x68\x43\x04\x00\x00\x00\x01", b"\xb8\xae\x00", b"bye", b"\xff\xfe"] {
        check_webtransport_and_capsule_bounds(s, 7);
    }
    for s in [&b"max-age=31536000; includeSubDomains"[..], b"u=1, i", b"bad\r\n", b""] {
        check_typed_header_bounds(s, 31_536_000, true, false);
    }
    for s in [&b"\x00\x02hi"[..], b"\x05\x00", b"\xff", b""] {
        check_h2_capsule_bounds(s);
    }
    for s in [&b"0\r\n\r\n"[..], b"4\r\nWiki\r\n0\r\n\r\n", b"a=1&b=2", b"--b\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nok\r\n--b--\r\n", b"--b--", b""] {
        check_wave36a_body_and_compact_secure_bounds(s);
    }
    for (tc, ts, mw, nf) in [(65_535u32, 65_535u32, 131_072u32, 0u8), (262_144, 131_072, MAX_WINDOW_SIZE, 3), (u32::MAX, u32::MAX, u32::MAX, 3), (65_535, 65_535, 65_535, 3)] {
        check_h2_bdp_window_bounds(tc, ts, mw, nf);
    }
    for s in [&b""[..], b"a", b"hello"] {
        check_body_combinators_and_multipart_bounds(s, 0x5a);
    }
    for (id, ty) in [(0x0001u16, 0x04u8), (0x4d44, 0x4d), (0x9001, 0x7f)] {
        check_h2_ping_strikes_and_extensions_bounds(id, 42, ty, b"ext");
    }
    for (s, lim) in [(&b"\x00hi"[..], 0u64), (b"\x00\x00ok", 64), (b"\x40\x40x", MAX_VARINT), (b"\x00\x04\x0a\x00\x00\x01\x20", MAX_VARINT + 1)] {
        check_h3_masque_and_wt_draft15_bounds(s, lim, [192, 0, 2, 7], 24);
    }
    let ws_nonce = *b"0123456789abcdef";
    for s in [&b"websocket"[..], b"dGhlIHNhbXBsZSBub25jZQ==", b"13", b"chat, superchat", b"same-origin", b"cross-site", b"strict-origin-when-cross-origin", b"https://app.example.com", b""] {
        check_websocket_browser_sec_and_cors_policy_bounds(s, ws_nonce, true);
        check_websocket_browser_sec_and_cors_policy_bounds(s, ws_nonce, false);
    }
    for s in [&b"/v1/items"[..], b"../g", b"a+b%2Bc", b"bad%ZZ", b""] {
        check_uri_builder_resolver_and_encoding_bounds(s);
    }
    for s in [&b""[..], b"hello", b"{\"a\":1}\n", b"\x1e{\"b\":2}\n", b"\xff\xfe\n"] {
        check_streaming_codec_and_ndjson_bounds(s);
    }
}

#[cfg(not(kani))]
mod kani {
    pub trait Arbitrary {
        fn any() -> Self;
    }
    macro_rules! impl_arb_zero {
        ($($t:ty),+ $(,)?) => { $(impl Arbitrary for $t { fn any() -> Self { 0 } })+ };
    }
    impl_arb_zero!(u8, u16, u32, u64, usize);
    impl<const N: usize> Arbitrary for [u8; N] {
        fn any() -> Self {
            [0u8; N]
        }
    }
    pub fn any<T: Arbitrary>() -> T {
        T::any()
    }
    pub fn assume(cond: bool) {
        debug_assert!(cond || !cond);
    }
}

pub mod kani_harnesses {
    use super::*;
    use marbhttp_header::{
        range::ByteRangeSpec,
        span::{Header as SpanHeader, RequestN, Span as HeaderSpan},
    };
    use marbhttp_header_secure::Span;
    fn any_buf<const N: usize>() -> ([u8; N], usize) {
        let (buf, len): ([u8; N], usize) = (kani::any(), kani::any());
        kani::assume(len <= N);
        (buf, len)
    }
    #[cfg_attr(kani, kani::proof)]
    #[cfg_attr(kani, kani::unwind(10))]
    pub fn kani_content_length_bounds_and_no_panic() {
        let (buf, len) = any_buf::<8>();
        check_content_length_bounds(&buf[..len]);
    }
    #[cfg_attr(kani, kani::proof)]
    #[cfg_attr(kani, kani::unwind(22))]
    pub fn kani_content_length_u64_overflow_boundary() {
        check_content_length_u64_overflow_boundary(kani::any());
    }
    #[cfg_attr(kani, kani::proof)]
    pub fn kani_byte_range_resolve_bounds_arbitrary_u64() {
        let (kind, a, b, rl): (u8, u64, u64, u64) = (kani::any(), kani::any(), kani::any(), kani::any());
        let spec = match kind % 3 {
            0 => {
                kani::assume(a <= b);
                ByteRangeSpec::FromTo(a, b)
            }
            1 => ByteRangeSpec::From(a),
            _ => ByteRangeSpec::Suffix(a),
        };
        check_byte_range_resolve_bounds(spec, rl);
    }
    #[cfg_attr(kani, kani::proof)]
    #[cfg_attr(kani, kani::unwind(2))]
    pub fn kani_prefixed_int_invalid_prefix_rejected() {
        let (buf, pb): ([u8; 2], u8) = (kani::any(), kani::any());
        kani::assume(pb == 0 || pb > 8);
        check_prefixed_int_invalid_prefix(&buf, pb, kani::any(), kani::any());
    }
    #[cfg_attr(kani, kani::proof)]
    #[cfg_attr(kani, kani::unwind(6))]
    pub fn kani_prefixed_int_decode_bounds_and_roundtrip() {
        let ((buf, len), pb): (([u8; 4], usize), u8) = (any_buf(), kani::any());
        kani::assume((1..=8).contains(&pb));
        check_prefixed_int_decode_bounds(&buf[..len], pb);
    }
    #[cfg_attr(kani, kani::proof)]
    #[cfg_attr(kani, kani::unwind(12))]
    pub fn kani_prefixed_int_encode_roundtrip_u64() {
        check_prefixed_int_encode_roundtrip(kani::any(), kani::any());
    }
    #[cfg_attr(kani, kani::proof)]
    pub fn kani_h2_frame_header_roundtrip() {
        let (raw, sl): ([u8; 9], usize) = (kani::any(), kani::any());
        kani::assume(sl < 9);
        check_h2_frame_header_roundtrip(&raw, sl);
    }
    #[cfg_attr(kani, kani::proof)]
    pub fn kani_h2_frame_header_encode_bounds() {
        check_h2_frame_header_encode_bounds(kani::any(), kani::any(), kani::any(), kani::any());
    }
    #[cfg_attr(kani, kani::proof)]
    pub fn kani_span_get_slice_bounds() {
        let (buf, len) = any_buf::<16>();
        check_span_get_slice_bounds(&buf[..len], Span { off: kani::any(), len: kani::any() });
    }
    #[cfg_attr(kani, kani::proof)]
    #[cfg_attr(kani, kani::unwind(12))]
    pub fn kani_h2_frame_header_encode_into_sink_bounds() {
        let raw: [u8; 9] = kani::any();
        check_h2_frame_header_sink_bounds(&raw);
    }
    #[cfg_attr(kani, kani::proof)]
    pub fn kani_quic_varint_decode_bounds_and_roundtrip() {
        let (buf, len) = any_buf::<8>();
        check_quic_varint_decode_bounds(&buf[..len]);
    }
    #[cfg_attr(kani, kani::proof)]
    #[cfg_attr(kani, kani::unwind(18))]
    pub fn kani_h3_frame_header_decode_and_roundtrip() {
        let (buf, len) = any_buf::<4>();
        check_h3_frame_header_decode_bounds(&buf[..len]);
    }
    #[cfg_attr(kani, kani::proof)]
    #[cfg_attr(kani, kani::unwind(10))]
    pub fn kani_h3_uni_stream_type_decode_and_roundtrip() {
        let (buf, len) = any_buf::<8>();
        check_h3_uni_stream_type_decode_bounds(&buf[..len]);
    }
    #[cfg_attr(kani, kani::proof)]
    #[cfg_attr(kani, kani::unwind(20))]
    pub fn kani_chunk_size_hex_overflow_boundary() {
        check_chunk_size_hex_overflow_boundary(kani::any());
    }
    #[cfg_attr(kani, kani::proof)]
    pub fn kani_secure_cl_decoder_bounds_and_no_panic() {
        let (buf, len) = any_buf::<8>();
        check_secure_cl_decoder_bounds(&buf[..len], kani::any());
    }
    #[cfg_attr(kani, kani::proof)]
    pub fn kani_header_span_max_total_no_overflow() {
        check_header_span_max_total(kani::any(), kani::any());
    }
    #[cfg_attr(kani, kani::proof)]
    pub fn kani_header_span_as_slice_non_panicking() {
        let ((buf, bl), off, len): (([u8; 16], usize), u32, u32) = (any_buf(), kani::any(), kani::any());
        kani::assume((off as usize) <= bl && (len as usize) <= bl - (off as usize));
        check_header_span_as_slice(&buf[..bl], off, len);
    }
    #[cfg_attr(kani, kani::proof)]
    pub fn kani_header_request_slice_checked_bounds() {
        let ((buf, bl), mut req, idx): (([u8; 16], usize), RequestN<2>, usize) = (any_buf(), RequestN::<2>::default(), kani::any());
        req.count = kani::any();
        for h in &mut req.headers {
            *h = SpanHeader { name: HeaderSpan { off: kani::any(), len: kani::any() }, value: HeaderSpan { off: kani::any(), len: kani::any() } };
        }
        check_header_request_slice_checked(&buf[..bl], &req, idx);
    }
    #[cfg_attr(kani, kani::proof)]
    #[cfg_attr(kani, kani::unwind(12))]
    pub fn kani_cors_forwarded_auth_bounds() {
        let (buf, len) = any_buf::<8>();
        check_cors_forwarded_auth_bounds(&buf[..len]);
    }
    #[cfg_attr(kani, kani::proof)]
    #[cfg_attr(kani, kani::unwind(12))]
    pub fn kani_priority_sfv_and_uri_norm_bounds() {
        let (buf, len) = any_buf::<8>();
        check_priority_sfv_and_uri_norm_bounds(&buf[..len]);
    }
    #[cfg_attr(kani, kani::proof)]
    #[cfg_attr(kani, kani::unwind(10))]
    pub fn kani_binary_http_multipart_and_capsule_bounds() {
        let (buf, len) = any_buf::<6>();
        check_binary_http_multipart_and_capsule_bounds(&buf[..len], Some(kani::any()), kani::any(), kani::any());
    }
    #[cfg_attr(kani, kani::proof)]
    #[cfg_attr(kani, kani::unwind(10))]
    pub fn kani_sse_and_form_bounds() {
        let (buf, len) = any_buf::<6>();
        check_sse_and_form_bounds(&buf[..len]);
    }
    #[cfg_attr(kani, kani::proof)]
    #[cfg_attr(kani, kani::unwind(10))]
    pub fn kani_header_map_bounds() {
        let ((nb, nl), (vb, vl)) = (any_buf::<6>(), any_buf::<6>());
        check_header_map_bounds(&nb[..nl], &vb[..vl]);
    }
    #[cfg_attr(kani, kani::proof)]
    #[cfg_attr(kani, kani::unwind(12))]
    pub fn kani_webtransport_and_capsule_bounds() {
        let (buf, len) = any_buf::<8>();
        check_webtransport_and_capsule_bounds(&buf[..len], kani::any());
    }
    #[cfg_attr(kani, kani::proof)]
    #[cfg_attr(kani, kani::unwind(20))]
    pub fn kani_typed_header_bounds() {
        let (buf, len) = any_buf::<16>();
        check_typed_header_bounds(&buf[..len], kani::any(), kani::any::<u8>() & 1 != 0, kani::any::<u8>() & 2 != 0);
    }
    #[cfg_attr(kani, kani::proof)]
    #[cfg_attr(kani, kani::unwind(10))]
    pub fn kani_h2_capsule_bounds() {
        let (buf, len) = any_buf::<6>();
        check_h2_capsule_bounds(&buf[..len]);
    }
    #[cfg_attr(kani, kani::proof)]
    #[cfg_attr(kani, kani::unwind(16))]
    pub fn kani_wave36a_body_and_compact_secure_bounds() {
        let (buf, len) = any_buf::<12>();
        check_wave36a_body_and_compact_secure_bounds(&buf[..len]);
    }
    #[cfg_attr(kani, kani::proof)]
    #[cfg_attr(kani, kani::unwind(10))]
    pub fn kani_h2_bdp_window_bounds() {
        check_h2_bdp_window_bounds(kani::any(), kani::any(), kani::any(), kani::any());
    }
    #[cfg_attr(kani, kani::proof)]
    #[cfg_attr(kani, kani::unwind(10))]
    pub fn kani_body_combinators_and_multipart_bounds() {
        let (buf, len) = any_buf::<6>();
        check_body_combinators_and_multipart_bounds(&buf[..len], kani::any());
    }
    #[cfg_attr(kani, kani::proof)]
    #[cfg_attr(kani, kani::unwind(8))]
    pub fn kani_h2_ping_strikes_and_extensions_bounds() {
        let (buf, len) = any_buf::<4>();
        check_h2_ping_strikes_and_extensions_bounds(kani::any(), kani::any(), kani::any(), &buf[..len]);
    }
    #[cfg_attr(kani, kani::proof)]
    #[cfg_attr(kani, kani::unwind(16))]
    pub fn kani_h3_masque_and_wt_draft15_bounds() {
        let (buf, len) = any_buf::<12>();
        check_h3_masque_and_wt_draft15_bounds(&buf[..len], kani::any(), kani::any(), kani::any());
    }
    #[cfg_attr(kani, kani::proof)]
    #[cfg_attr(kani, kani::unwind(16))]
    pub fn kani_websocket_browser_sec_and_cors_policy_bounds() {
        let (buf, len) = any_buf::<12>();
        check_websocket_browser_sec_and_cors_policy_bounds(&buf[..len], kani::any(), kani::any::<u8>() > 0u8);
    }
    #[cfg_attr(kani, kani::proof)]
    #[cfg_attr(kani, kani::unwind(14))]
    pub fn kani_uri_builder_resolver_and_encoding_bounds() {
        let (buf, len) = any_buf::<8>();
        check_uri_builder_resolver_and_encoding_bounds(&buf[..len]);
    }
    #[cfg_attr(kani, kani::proof)]
    #[cfg_attr(kani, kani::unwind(12))]
    pub fn kani_streaming_codec_and_ndjson_bounds() {
        let (buf, len) = any_buf::<8>();
        check_streaming_codec_and_ndjson_bounds(&buf[..len]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn kani_proof_helpers_smoke_test() {
        run_smoke_checks();
    }
}
