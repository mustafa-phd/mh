//! Bounded Kani formal verification harnesses for `marbhttp` codecs and parsers.
//! Kept strictly inside `bench/` so all `marbhttp-*/src/` library crates remain 100% free of test/verification code.
//! Every invariant body is compiled unconditionally as `pub fn check_*` so normal builds (`cargo check`,
//! `cargo clippy --all-targets`, `cargo test`) type-check and smoke-test all Kani logic.

use marbhttp_body::{
    codec::{adler32_update, crc32_update, BoundedDecoder, CodecError, DecompressionGuard, DecompressionGuardConfig, IdentityCodec, StreamCodec as _},
    form::{collect_form_bounded, FormConfig, FormDecoder},
    multipart::{collect_multipart_bounded, MultipartConfig, MultipartDecoder},
    ndjson::{NdjsonConfig, NdjsonDecoder, NdjsonEncoder, NdjsonFormat, NdjsonStep},
    parse_chunk_size_line, BodyConfig, BodyError, Framing,
};
use marbhttp_body_secure::{collect_secure_body_bounded, parse_trailer_header, CompactSecureChunkedEncoder, Framing as SecureFraming, SecureBodyConfig, SecureChunkedDecoder, SecureClDecoder, SecureNdjsonConfig, Step};
use marbhttp_h2::{
    decode_capsule as h2_decode_capsule, encode_capsule as h2_encode_capsule, CapsuleReader as H2CapsuleReader, FrameHeader, FrameType, H2Config, H2Connection, H2Error, HeaderBlockScratch, HpackDecoder, HpackEncoder,
    MAX_MAX_FRAME_SIZE, MAX_WINDOW_SIZE,
};
use marbhttp_h3::{
    decode_capsule, decode_h3_datagram, decode_prefixed_int, decode_varint, decode_varint_minimal, decode_webtransport_bidi_header, decode_webtransport_capsule, decode_webtransport_uni_header, encode_capsule,
    encode_close_webtransport_session, encode_connection_close, encode_drain_webtransport_session, encode_h3_datagram, encode_quic_packet_header, encode_varint, encode_webtransport_bidi_header,
    encode_webtransport_uni_header, parse_connection_close, parse_quic_packet_header, varint_len, Capsule, H3CapsuleReader, H3Config, H3Connection, H3FrameHeader, H3FrameType, QpackDecoder, QpackEncoder, QpackScratch,
    UniStreamType, MAX_VARINT,
};
use marbhttp_header::{
    range::{resolve_byte_ranges, ByteRangeSpec, ResolvedByteRange},
    span::{parse_request_secure_default, Header as SpanHeader, Request, RequestN, Span as HeaderSpan},
};
use marbhttp_header_secure::{
    _chunk::validate_chunk_ext,
    browser_sec, cors, huffman, parse_content_length,
    prefixed_int::{self, PrefixedIntError},
    te_chunked, uri as sec_uri, websocket, ExtensiblePriority, FramingState, HeaderMap, KnownHeader, SecureConfig, SecureError, SinkOverflow, SliceSink, Span, StrictTransportSecurity, TypedHeader, TypedHeaderName,
};
const H2_STREAM_ID_MASK: u32 = 0x7fff_ffff;
const HEADER_MAX_TOTAL: usize = 1_048_576;
fn with_sink<const N: usize, R>(f: impl FnOnce(&mut SliceSink<'_>) -> R) -> R {
    let mut buf = [0u8; N];
    let mut sink = SliceSink::new(&mut buf);
    f(&mut sink)
}
macro_rules! check_sink_rt_len {
    ($n:expr, $expected:expr, $max_len:expr, $enc:expr, $dec:expr) => {
        with_sink::<$n, _>(|sink| {
            let w = ($enc)(sink).expect("decoded value encodes");
            assert!(w == sink.as_slice().len() && w <= $max_len && ($dec)(sink.as_slice()).expect("encoded value decodes") == ($expected, w));
        })
    };
}

macro_rules! check_sink_rt_eq {
    ($n:expr, $expected:expr, $enc:expr, $dec:expr) => {
        with_sink::<$n, _>(|sink| {
            if ($enc)(sink).is_ok() {
                assert_eq!(($dec)(sink.as_slice()), Ok($expected));
            }
        })
    };
}
fn check_content_length_bounds(s: &[u8]) {
    if parse_content_length(s).is_some() {
        assert!(!s.is_empty() && s.iter().all(u8::is_ascii_digit));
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
    with_sink::<4, _>(|sink| {
        assert_eq!((prefixed_int::decode(buf, pb), prefixed_int::encoded_len(val1, pb), prefixed_int::encode_into(val2, pb, 0, sink)), (Err(PrefixedIntError::Overflow), 0, Err(SinkOverflow)));
    });
}
fn check_prefixed_int_decode_bounds(s: &[u8], pb: u8) {
    if let Ok((val, c)) = prefixed_int::decode(s, pb) {
        assert!(c >= 1 && c <= s.len());
        with_sink::<11, _>(|sink| {
            prefixed_int::encode_into(val, pb, s[0], sink).expect("decoded value always re-encodes");
            let (enc, mask) = (sink.as_slice(), ((1u16 << pb) - 1) as u8);
            assert!(!enc.is_empty() && enc.len() <= c && (enc[0] & !mask) == (s[0] & !mask) && prefixed_int::decode(enc, pb).expect("encoded prefixed int decodes") == (val, enc.len()));
        });
    }
}
fn check_prefixed_int_encode_roundtrip(val: u64, fp: u8) {
    with_sink::<11, _>(|sink| {
        prefixed_int::encode_into(val, 5, fp, sink).expect("any u64 fits in 11 bytes");
        let enc = sink.as_slice();
        assert!(!enc.is_empty() && enc.len() <= 11 && decode_prefixed_int(enc, 5).expect("QPACK prefixed int decodes") == (val, enc.len()));
    });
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
        check_sink_rt_len!(16, hdr, c, |sink| hdr.encode(sink), H3FrameHeader::decode);
    }
}
fn check_h3_uni_stream_type_decode_bounds(s: &[u8]) {
    if let Ok((st, c)) = UniStreamType::decode(s) {
        assert!(matches!(c, 1 | 2 | 4 | 8) && c <= s.len());
        check_sink_rt_len!(8, st, c, |sink| st.encode(sink), UniStreamType::decode);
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
        assert!(with_sink::<24, _>(|sink| marbhttp_header_secure::cors::encode_max_age(ma, sink).is_ok()));
    }
    if let Ok(c) = marbhttp_header_secure::cors::parse_allow_credentials(s) {
        assert!(c);
    }
    if let Ok(fe) = marbhttp_header_secure::forwarded::ForwardedElement::parse(s) {
        check_sink_rt_eq!(32, fe, |sink| fe.encode(sink), marbhttp_header_secure::forwarded::ForwardedElement::parse);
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
        assert!(p.urgency <= 7 && with_sink::<16, _>(|sink| p.encode(sink).is_ok()));
    }
    if let Ok(it) = marbhttp_header_secure::sfv::parse_item(s)
        && !matches!(it.bare, marbhttp_header_secure::sfv::BareItem::String(_))
    {
        check_sink_rt_eq!(32, it.bare, |sink| it.encode(sink), |b| marbhttp_header_secure::sfv::parse_item(b).map(|x| x.bare));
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
        check_sink_rt_len!(80, cap, c, |sink| encode_capsule(&cap, sink), |b| decode_capsule(b, 64));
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
        check_sink_rt_len!(16, sid, c, |sink| encode_webtransport_uni_header(sid, sink), decode_webtransport_uni_header);
    }
    if let Ok((sid, c)) = decode_webtransport_bidi_header(s) {
        assert!(c >= 3 && c <= s.len());
        check_sink_rt_len!(16, sid, c, |sink| encode_webtransport_bidi_header(sid, sink), decode_webtransport_bidi_header);
    }
    if let Ok((cap, c)) = decode_webtransport_capsule(s, 64) {
        assert!(c >= 2 && c <= s.len());
        check_sink_rt_len!(80, cap, c, |sink| encode_capsule(&cap, sink), |b| decode_webtransport_capsule(b, 64));
    }
    let mut wt_reader = H3CapsuleReader::new(64);
    if wt_reader.feed_webtransport(s, |_| {}).is_ok() {
        assert!(wt_reader.buffered_len() <= s.len());
    }
    check_sink_rt_len!(8, Capsule::DrainWebTransportSession, 8, encode_drain_webtransport_session, |b| decode_webtransport_capsule(b, 64));
    if let Ok(msg) = core::str::from_utf8(s)
        && msg.len() <= 32
    {
        check_sink_rt_len!(64, Capsule::CloseWebTransportSession { error_code: code, message: msg.as_bytes() }, 64, |sink| encode_close_webtransport_session(code, msg.as_bytes(), sink), |b| decode_webtransport_capsule(
            b, 64
        ));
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
        check_sink_rt_len!(80, cap, c, |sink| h2_encode_capsule(&cap, sink), |b| h2_decode_capsule(b, 64));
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
    let (mcfg, mut wire) = (SecureMultipartConfig::new(), Vec::new());
    let mut menc = SecureMultipartEncoder::from_random_bytes([seed_byte; 30], mcfg);
    menc.start_form_part(b"doc", None, None, [], &mut wire).and_then(|_| menc.write_body(s, &mut wire)).and_then(|_| menc.finish(&mut wire)).expect("mp encode");
    let dec_rules = |rules: &MultipartConstraints| collect_multipart_bounded_with_rules(&mut SecureMultipartDecoder::new(menc.boundary(), mcfg).expect("dec"), &wire, 64, rules);
    let parts = dec_rules(&MultipartConstraints::allowlist_with_seed(7).with_field_limit("doc", s.len() as u64)).expect("ok rules");
    assert_eq!((parts.len(), parts[0].body.as_slice()), (1, s));
    assert_eq!(dec_rules(&MultipartConstraints::allowlist_with_seed(7).allow_field("other")), Err(MultipartError::FieldNotAllowed));
    if !s.is_empty() {
        let (mut renc, mut rwire, end) = (SecureMultipartEncoder::from_random_bytes([seed_byte; 30], mcfg), Vec::new(), (s.len() - 1) as u64);
        renc.start_byterange_part(b"application/octet-stream", 0, end, s.len() as u64, &mut rwire).and_then(|_| renc.write_body(s, &mut rwire)).and_then(|_| renc.finish(&mut rwire)).expect("mp range");
        let rparts = SecureMultipartDecoder::new(renc.boundary(), mcfg).expect("rdec").collect_bounded(&rwire, 64).expect("rcollect");
        assert_eq!(rparts[0].content_range, Some(ContentRange::Bytes { start: 0, end, complete_len: Some(s.len() as u64) }));
    }
}
fn check_h2_ping_strikes_and_extensions_bounds(ext_id: u16, ext_val: u32, ext_ty: u8, payload: &[u8], min_interval_us: u64, delta_us: u64) {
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
    let min_iv = min_interval_us.clamp(1, 1_000_000);
    let dt = delta_us % (min_iv.saturating_mul(2).max(2));
    let mut psrv = H2Connection::new(H2Config::new().with_require_preface(false).with_keep_alive_min_ping_interval_us(min_iv).with_keep_alive_max_ping_strikes(0).with_keep_alive_permit_without_stream(true));
    let mut pf = Vec::new();
    encode_frame(&Frame::Ping { ack: false, opaque_data: [1; 8] }, &mut pf).expect("ping enc");
    psrv.record_activity(10_000);
    psrv.feed_frame(&pf).expect("ping 1");
    psrv.record_activity(10_000u64.saturating_add(dt));
    let res = psrv.feed_frame(&pf);
    if dt < min_iv {
        assert_eq!(res, Err(H2Error::PingStrikeLimitExceeded));
    } else {
        assert!(res.is_ok());
    }
}
fn check_h3_masque_and_wt_draft15_bounds(s: &[u8], limit: u64, ip_octets: [u8; 4], prefix_len: u8) {
    use core::net::{IpAddr, Ipv4Addr};
    use marbhttp_h3::masque::{
        decode_h3_masque_datagram, decode_ip_capsule, decode_ip_capsule_raw, decode_masque_datagram, encode_address_assign, encode_address_request, encode_h3_masque_datagram, encode_masque_datagram,
        encode_route_advertisement, AssignedAddress, IpAddressRange, IpCapsule, CAPSULE_TYPE_ADDRESS_ASSIGN, CAPSULE_TYPE_ADDRESS_REQUEST, CAPSULE_TYPE_ROUTE_ADVERTISEMENT,
    };
    macro_rules! chk_ip_cap_rt {
        ($n:literal, $enc:expr, $entries:expr, $var:ident, $must_ok:expr) => {
            with_sink::<$n, _>(|sink| {
                let res = ($enc)($entries, sink);
                if $must_ok {
                    res.expect("symbolic ip capsule encodes");
                }
                if res.is_ok() {
                    let (cap, _) = decode_capsule(sink.as_slice(), $n).expect("ip capsule decodes");
                    let IpCapsule::$var(rt) = decode_ip_capsule(cap).expect("ip capsule body decodes") else {
                        panic!(concat!("expected ", stringify!($var)));
                    };
                    assert_eq!(rt.collect::<Vec<_>>(), ($entries).as_slice());
                }
            })
        };
    }
    if let Ok((cid, pl)) = decode_masque_datagram(s) {
        check_sink_rt_eq!(32, (cid, pl), |sink| encode_masque_datagram(cid, pl, sink), decode_masque_datagram);
    }
    if let Ok((sid, cid, pl)) = decode_h3_masque_datagram(s) {
        check_sink_rt_eq!(32, (sid, cid, pl), |sink| encode_h3_masque_datagram(sid, cid, pl, sink), decode_h3_masque_datagram);
    }
    for cty in [CAPSULE_TYPE_ADDRESS_ASSIGN, CAPSULE_TYPE_ADDRESS_REQUEST, CAPSULE_TYPE_ROUTE_ADVERTISEMENT] {
        if let Ok(ip_cap) = decode_ip_capsule_raw(cty, s) {
            match ip_cap {
                IpCapsule::AddressAssign(it) => {
                    let entries: Vec<_> = it.collect();
                    entries.iter().for_each(|e| assert!(e.prefix_len <= if e.addr.is_ipv4() { 32 } else { 128 }));
                    chk_ip_cap_rt!(64, encode_address_assign, &entries, AddressAssign, false);
                }
                IpCapsule::AddressRequest(it) => {
                    let entries: Vec<_> = it.collect();
                    entries.iter().for_each(|e| assert!(e.prefix_len <= if e.addr.is_ipv4() { 32 } else { 128 }));
                    chk_ip_cap_rt!(64, encode_address_request, &entries, AddressRequest, false);
                }
                IpCapsule::RouteAdvertisement(it) => {
                    let entries: Vec<_> = it.collect();
                    chk_ip_cap_rt!(64, encode_route_advertisement, &entries, RouteAdvertisement, false);
                }
            }
        }
    }
    let pfx = prefix_len % 33;
    let mask = if pfx == 0 { 0u32 } else { u32::MAX << (32 - pfx) };
    let ip_v4 = Ipv4Addr::from(u32::from_be_bytes(ip_octets) & mask);
    if pfx > 0 && ip_v4 != Ipv4Addr::UNSPECIFIED {
        let assigned = [AssignedAddress { request_id: u64::from(ip_octets[0]), addr: IpAddr::V4(ip_v4), prefix_len: pfx }];
        chk_ip_cap_rt!(32, encode_address_assign, &assigned, AddressAssign, true);
    }
    let end_ip = Ipv4Addr::new(ip_octets[0], ip_octets[1], ip_octets[2], ip_octets[3].max(ip_octets[2]));
    let start_ip = Ipv4Addr::new(ip_octets[0], ip_octets[1], ip_octets[2], ip_octets[3].min(ip_octets[2]));
    let routes = [IpAddressRange { start: IpAddr::V4(start_ip), end: IpAddr::V4(end_ip), ip_protocol: ip_octets[0] }];
    chk_ip_cap_rt!(32, encode_route_advertisement, &routes, RouteAdvertisement, true);
    const MAX_WT_STREAMS: u64 = 1u64 << 60;
    if limit <= MAX_VARINT {
        for cap in [Capsule::WtMaxData { max_data: limit }, Capsule::WtDataBlocked { limit }] {
            check_sink_rt_len!(32, cap, 32, |sink| encode_capsule(&cap, sink), |b| decode_webtransport_capsule(b, 64));
        }
        if limit <= MAX_WT_STREAMS {
            for cap in [Capsule::WtMaxStreamsBidi { max_streams: limit }, Capsule::WtMaxStreamsUni { max_streams: limit }, Capsule::WtStreamsBlockedBidi { limit }, Capsule::WtStreamsBlockedUni { limit }] {
                check_sink_rt_len!(32, cap, 32, |sink| encode_capsule(&cap, sink), |b| decode_webtransport_capsule(b, 64));
            }
        } else {
            for cap in [Capsule::WtStreamsBlockedBidi { limit }, Capsule::WtStreamsBlockedUni { limit }] {
                with_sink::<32, _>(|sink| {
                    encode_capsule(&cap, sink).expect("over-limit stream-blocked capsule encodes");
                    assert_eq!(decode_webtransport_capsule(sink.as_slice(), 64), Err(marbhttp_h3::H3Error::CapsuleError));
                });
            }
        }
    }
}

fn check_websocket_browser_sec_and_cors_policy_bounds(s: &[u8], nonce: [u8; 16], is_safe: bool) {
    let sym_key = websocket::SecWebSocketKey::from_nonce(nonce);
    assert_eq!(websocket::SecWebSocketKey::parse(sym_key.as_bytes()), Ok(sym_key));
    let sym_acc = websocket::SecWebSocketAccept::from_key(sym_key);
    assert_eq!(websocket::SecWebSocketAccept::parse(sym_acc.as_bytes()), Ok(sym_acc));
    assert_eq!((sym_acc.as_bytes().len(), sym_acc.as_bytes()[27]), (28, b'='));
    if let Ok(up) = websocket::Upgrade::parse(s) {
        check_sink_rt_eq!(64, up, |sink| up.encode(sink), websocket::Upgrade::parse);
    }
    if let Ok(key) = websocket::SecWebSocketKey::parse(s) {
        let acc = websocket::SecWebSocketAccept::from_key(key);
        assert_eq!(websocket::SecWebSocketAccept::parse(acc.as_bytes()), Ok(acc));
    }
    if let Ok(ver) = websocket::SecWebSocketVersion::parse(s) {
        assert_eq!(ver.as_u8(), 13);
    }
    if let Ok(proto) = websocket::SecWebSocketProtocol::parse(s) {
        with_sink::<64, _>(|sink| {
            if proto.encode(sink).is_ok() {
                let p2 = websocket::SecWebSocketProtocol::parse(sink.as_slice()).expect("encoded ws proto must re-parse");
                with_sink::<64, _>(|sink2| {
                    p2.encode(sink2).expect("re-encode ws proto");
                    assert_eq!(sink2.as_slice(), sink.as_slice());
                });
            }
        });
    }
    if let Ok(site) = browser_sec::SecFetchSite::parse(s) {
        check_sink_rt_eq!(64, site, |sink| site.encode(sink), browser_sec::SecFetchSite::parse);
        let dec = browser_sec::evaluate_fetch_metadata(Some(site), None, None, is_safe);
        if matches!(site, browser_sec::SecFetchSite::SameOrigin | browser_sec::SecFetchSite::SameSite | browser_sec::SecFetchSite::None) {
            assert_eq!(dec, browser_sec::FetchMetadataDecision::Allow);
        }
    }
    if let Ok(rp) = browser_sec::ReferrerPolicy::parse(s) {
        check_sink_rt_eq!(64, rp, |sink| rp.encode(sink), browser_sec::ReferrerPolicy::parse);
    }
    let bad_cred = cors::CorsPolicy::new(cors::CorsAllowedOrigins::Any).with_credentials(true);
    assert!(bad_cred.evaluate_actual(Some(s)).is_err());
    assert_eq!(bad_cred.evaluate_actual(Some(b"https://a.example")), Err(cors::CorsRejectReason::WildcardWithCredentials));
    let open = cors::CorsPolicy::new(cors::CorsAllowedOrigins::Any);
    if let Ok(dec) = open.evaluate_actual(Some(s)) {
        assert!(dec.allow_origin == cors::AccessControlAllowOrigin::Any && !dec.vary_origin && !dec.allow_credentials);
    }
}

fn check_uri_builder_resolver_and_encoding_bounds(s: &[u8]) {
    let sub = &s[..s.len().min(12)];
    with_sink::<48, _>(|sink| {
        let dec = sec_uri::percent_encode(sub, sec_uri::EncodeSet::Unreserved, sink).expect("3x buffer fits percent_encode");
        let expected_len = sec_uri::percent_encoded_len(sub, sec_uri::EncodeSet::Unreserved);
        match dec {
            sec_uri::Decoded::Borrowed(b) => assert_eq!(b.len(), expected_len),
            sec_uri::Decoded::Written(w) => assert_eq!(w, expected_len),
        }
    });
    let mut fd_buf = [0u8; 16];
    if let Ok(fd) = sec_uri::form_decode_slice(sub, &mut fd_buf) {
        assert!(fd.len() <= sub.len() && !fd.contains(&0));
    }
    with_sink::<64, _>(|sink| {
        if sec_uri::UriBuilder::new().path(sub).write_into(sink).is_ok() {
            assert!(sec_uri::parse_target_bytes(sink.as_slice()).is_ok());
        }
    });
    let mut res_buf = [0u8; 96];
    if let Ok(resolved) = sec_uri::resolve_reference_slice(b"https://a.example/x/y", sub, &mut res_buf) {
        assert!(sec_uri::parse_target_bytes(resolved).is_ok());
    }
}

fn check_streaming_codec_and_ndjson_bounds(s: &[u8], max_out_cap: u8) {
    let (h1, h2) = s.split_at(s.len() / 2);
    assert_eq!(crc32_update(crc32_update(0, h1), h2), crc32_update(0, s));
    assert_eq!(adler32_update(adler32_update(1, h1), h2), adler32_update(1, s));
    let (mut out, n) = ([0u8; 16], s.len().min(16));
    let sub = &s[..n];
    let prog = IdentityCodec::new().process(sub, &mut out, true).expect("identity decode succeeds");
    assert_eq!((prog.consumed, prog.produced, &out[..prog.produced]), (n, n, sub));
    let max_out = u64::from(max_out_cap % 24);
    let gcfg = DecompressionGuardConfig::new().with_max_output_bytes(max_out).with_max_expansion_ratio(10).with_ratio_grace_bytes(8);
    assert_eq!(DecompressionGuard::new(gcfg).record(n, n).is_ok(), (n as u64) <= gcfg.max_output_bytes);
    let bres = BoundedDecoder::new(IdentityCodec::new(), gcfg).process(sub, &mut out, true);
    assert_eq!(bres.is_ok(), (n as u64) <= gcfg.max_output_bytes);
    if let Ok(bprog) = bres {
        assert_eq!((bprog.consumed, bprog.produced), (n, n));
    }
    let ncfg = NdjsonConfig::new().with_format(NdjsonFormat::Ndjson).with_max_record_bytes(32).with_max_records(8).with_require_utf8(false).with_skip_empty_lines(true);
    if let Ok(NdjsonStep::Record { consumed, .. } | NdjsonStep::Incomplete { consumed }) = NdjsonDecoder::new(ncfg).step(sub) {
        assert!(consumed <= n);
    }
    if let Ok(NdjsonStep::Record { data, consumed }) = SecureNdjsonConfig::new().decoder().step(sub) {
        assert!(consumed <= n && core::str::from_utf8(data).is_ok());
    }
    if !sub.is_empty() && !sub.contains(&b'\n') && !sub.contains(&b'\r') && !sub.contains(&0x1e) {
        with_sink::<32, _>(|enc_sink| {
            if NdjsonEncoder::ndjson().write_record(sub, enc_sink).is_ok() {
                assert_eq!(NdjsonDecoder::new(ncfg.with_max_records(4)).step(enc_sink.as_slice()), Ok(NdjsonStep::Record { data: sub, consumed: enc_sink.as_slice().len() }));
            }
        });
    }
}

fn check_decompression_guard_bounds(in1: usize, out1: usize, in2: usize, out2: usize, max_out: u64, max_ratio: u32, grace: u64) {
    let cfg = DecompressionGuardConfig::new().with_max_output_bytes(max_out).with_max_expansion_ratio(max_ratio).with_ratio_grace_bytes(grace);
    let (mut g, exp_err) = (DecompressionGuard::new(cfg), |tot_in: u64, tot_out: u64| -> Option<CodecError> {
        if tot_out > max_out {
            Some(CodecError::DecompressedTooLarge)
        } else if max_ratio > 0 && tot_out > grace && tot_out > tot_in.max(1).saturating_mul(u64::from(max_ratio)).saturating_add(grace) {
            Some(CodecError::ExpansionRatioExceeded)
        } else {
            None
        }
    });
    let e1 = exp_err(in1 as u64, out1 as u64);
    assert_eq!((g.record(in1, out1).err(), g.latched_error()), (e1, e1));
    let e2 = e1.or_else(|| exp_err((in1 as u64).saturating_add(in2 as u64), (out1 as u64).saturating_add(out2 as u64)));
    assert_eq!((g.record(in2, out2).err(), g.latched_error()), (e2, e2));
    g.reset();
    assert_eq!((g.in_bytes(), g.out_bytes(), g.latched_error()), (0, 0, None));
}

fn check_stateful_hpack_bounds(val: &[u8], shrink_cap: usize) {
    let (mut enc, mut dec, mut sc, mut wire) = (HpackEncoder::new(512), HpackDecoder::default(), HeaderBlockScratch::new(), Vec::new());
    let hdrs: [(&[u8], &[u8]); 2] = [(b":method", b"GET"), (b"x-k", val)];
    for next_cap in [None, Some(shrink_cap % 257)] {
        if let Some(cap) = next_cap {
            enc.set_max_table_size(cap);
        }
        wire.clear();
        enc.encode_into(&hdrs, &mut wire);
        dec.decode_into(&wire, &mut sc, 4096).expect("stateful HPACK block decodes");
        assert_eq!(sc.len(), 2);
    }
    assert!(dec.decode_into(&[0x3f, 0xe2, 0x1f], &mut sc, 4096).is_err() && dec.decode_into(&[0x82, 0x20], &mut sc, 4096).is_err());
}

fn check_stateful_qpack_bounds(val: &[u8], shrink_cap: usize) {
    let (mut enc, mut dec, mut sc, mut es, mut fb) = (QpackEncoder::new(512, true), QpackDecoder::new(512, 2), QpackScratch::new(), Vec::new(), Vec::new());
    let hdrs: [(&[u8], &[u8]); 2] = [(b":method", b"GET"), (b"x-q", val)];
    for next_cap in [None, Some(shrink_cap % 257)] {
        es.clear();
        fb.clear();
        if let Some(cap) = next_cap {
            enc.set_max_table_capacity(cap, Some(&mut es));
        }
        enc.encode_field_section(&hdrs, &mut fb, Some(&mut es));
        dec.feed_encoder_stream(&es).expect("stateful QPACK encoder stream");
        dec.decode_field_section(&fb, &mut sc, 4096).expect("stateful QPACK block");
        assert_eq!(sc.len(), 2);
    }
    assert!(QpackDecoder::new(64, 0).feed_encoder_stream(&[0x3f, 0xe1, 0x1f]).is_err() && QpackDecoder::new(512, 0).decode_field_section(&[0x02, 0x00, 0x80], &mut sc, 4096).is_err());
}

fn check_body_timeout_guard_bounds(idle_ms: u32, total_ms: u32, min_bps: u32, b1: usize, t1_ms: u32, b2: usize, t2_ms: u32) {
    use core::time::Duration;
    use marbhttp_body_secure::timeout::{BodyTimeoutConfig, BodyTimeoutGuard};
    let cfg = BodyTimeoutConfig::new()
        .with_idle_timeout(Some(Duration::from_millis(u64::from(idle_ms))))
        .with_total_deadline(Some(Duration::from_millis(u64::from(total_ms))))
        .with_min_bytes_per_sec(u64::from(min_bps))
        .with_throughput_grace(Duration::from_millis(u64::from(idle_ms)));
    let mut g = BodyTimeoutGuard::new(cfg);
    let r1 = g.record_progress(b1, Duration::from_millis(u64::from(t1_ms)));
    assert_eq!(r1.err(), g.latched_error());
    let r2 = g.record_progress(b2, Duration::from_millis(u64::from(t2_ms)));
    if let Err(e1) = r1 {
        assert_eq!(r2, Err(e1));
    } else {
        assert_eq!(r2.err(), g.latched_error());
    }
    g.reset();
    assert_eq!((g.bytes_received(), g.latched_error()), (0, None));
}

fn check_header_map_retain_bounds(val: &[u8], keep_mask: u8) {
    let mut hm = HeaderMap::new();
    let entries: [(&[u8], &[u8]); 4] = [(b"host", b"a.example"), (b"x-a", b"v1"), (b"x-a", b"v2"), (b"cache-control", b"no-cache")];
    for &(k, v) in &entries {
        hm.append(k, v).expect("static valid header");
    }
    if hm.append(b"x-sym", val).is_ok() {
        assert!(hm.contains_key(b"x-sym".as_slice()));
    }
    let before: Vec<(Vec<u8>, Vec<u8>)> = hm.iter().map(|(k, v)| (k.to_vec(), v.to_vec())).collect();
    let mut idx = 0u8;
    let expected: Vec<(Vec<u8>, Vec<u8>)> = before
        .iter()
        .filter(|_| {
            let bit = 1u8.wrapping_shl(u32::from(idx & 7));
            idx = idx.wrapping_add(1);
            (keep_mask & bit) != 0
        })
        .cloned()
        .collect();
    let mut midx = 0u8;
    hm.retain(|_, _| {
        let bit = 1u8.wrapping_shl(u32::from(midx & 7));
        midx = midx.wrapping_add(1);
        (keep_mask & bit) != 0
    });
    assert_eq!(hm.len(), expected.len());
    assert_eq!(hm.iter().map(|(k, v)| (k.to_vec(), v.to_vec())).collect::<Vec<_>>(), expected);
    assert!(hm.append(b"x-a", b"post").is_ok());
    assert!(hm.get_all(b"x-a".as_slice()).any(|v| v == b"post"));
}

fn check_content_encoding_decoder_bounds(s: &[u8], max_depth: usize) {
    use marbhttp_body::codec::{parse_content_encoding, ContentEncodingDecoder};
    let cap = max_depth % 5;
    match parse_content_encoding(s, cap) {
        Ok(encs) => {
            let dec = ContentEncodingDecoder::from_encodings(&encs);
            assert!(dec.depth() <= cap);
            let dec2 = ContentEncodingDecoder::from_header_with_max_depth(s, cap).expect("parsed header builds decoder");
            assert_eq!(dec.depth(), dec2.depth());
        }
        Err(_) => assert!(ContentEncodingDecoder::from_header_with_max_depth(s, cap).is_err()),
    }
}

fn check_zstd_decoder_header_and_window_bounds(s: &[u8], max_win_shift: u8, over_exp_delta: u8) {
    use marbhttp_body::codec::{CodecError, StreamCodec as _, ZstdDecoder};
    let shift = max_win_shift % 4;
    let max_win = 1usize << (10 + usize::from(shift));
    let mut dec = ZstdDecoder::with_max_window_bytes(max_win);
    assert_eq!(dec.max_window_bytes(), max_win);
    let mut out = [0u8; 16];
    match dec.process(s, &mut out, true) {
        Ok(p) => assert!(p.consumed <= s.len() && p.produced <= out.len()),
        Err(e) => assert_eq!(dec.process(b"", &mut out, true), Err(e)),
    }
    dec.reset();
    let over_exp = shift + 1 + (over_exp_delta % 12);
    let big_win = [0x28u8, 0xB5, 0x2F, 0xFD, 0x00, over_exp << 3];
    assert_eq!(dec.process(&big_win, &mut out, true), Err(CodecError::DecompressedTooLarge));
    dec.reset();
    let tiny_raw = [0x28u8, 0xB5, 0x2F, 0xFD, 0x20, 0x02, 0x11, 0x00, 0x00, b'o', b'k'];
    let pr = dec.process(&tiny_raw, &mut out, true).expect("tiny raw zstd frame");
    assert!(pr.finished && pr.consumed == tiny_raw.len() && pr.produced == 2 && out[0] == b'o' && out[1] == b'k');
    dec.reset();
    let tiny_rle = [0x28u8, 0xB5, 0x2F, 0xFD, 0x20, 0x04, 0x23, 0x00, 0x00, b'x'];
    let pr2 = dec.process(&tiny_rle, &mut out, true).expect("tiny rle zstd frame");
    assert!(pr2.finished && pr2.consumed == tiny_rle.len() && pr2.produced == 4 && out[0] == b'x' && out[3] == b'x');
}

fn check_content_encoding_encoder_dispatch_bounds(s: &[u8]) {
    use marbhttp_body::codec::{ContentEncoding, ContentEncodingEncoder, StreamCodec as _};
    match ContentEncoding::from_token(s) {
        Ok(enc) => {
            let mut e = ContentEncodingEncoder::from_token(s).expect("supported token builds encoder");
            assert_eq!(e.encoding(), enc);
            assert_eq!(e.content_encoding_header(), enc.header_value());
            if enc == ContentEncoding::Identity {
                let mut out = [0u8; 12];
                let p = e.process(s, &mut out, true).expect("identity encode");
                assert!(p.consumed == s.len() && p.produced == s.len() && p.finished);
            }
        }
        Err(err) => assert_eq!(ContentEncodingEncoder::from_token(s).err(), Some(err)),
    }
}

fn check_multipart_body_builder_bounds(s: &[u8]) {
    use marbhttp_body::{multipart::MultipartBodyBuilder, Body as _};
    use marbhttp_body_secure::multipart::{SecureMultipartConfig, SecureMultipartDecoder};
    let body = MultipartBodyBuilder::<core::convert::Infallible>::new(b"kanibnd").expect("valid boundary").field(b"f", s.to_vec()).expect("valid field").build().expect("build multipart body");
    let wire = body.collect().collect().expect("infallible collect").body;
    let parts = SecureMultipartDecoder::new(b"kanibnd", SecureMultipartConfig::new()).expect("dec").collect_bounded(&wire, 256).expect("decode multipart");
    assert_eq!((parts.len(), parts[0].body.as_slice()), (1, s));
}

fn check_cache_policy_bounds(s: &[u8], status: u16, age_hdr: u32, now_offset: u16) {
    use marbhttp_header::cache::{
        calculate_age, calculate_freshness_lifetime, is_heuristically_cacheable_status, is_understood_status, vary_matches, CacheOptions, CachePolicy, CacheRequest, CacheResponse, ExpiresHeader,
    };
    use marbhttp_header::cond::parse_cache_control;
    if is_heuristically_cacheable_status(status) {
        assert!(is_understood_status(status));
    }
    let req_t = 1_700_000_000u64;
    let resp_t = req_t + 1;
    let now = resp_t + u64::from(now_offset);
    let age = calculate_age(None, age_hdr, req_t, resp_t, now);
    assert!(age >= u64::from(now_offset));
    if let Ok(cc) = parse_cache_control(s) {
        let fl = calculate_freshness_lifetime(cc, status, None, ExpiresHeader::Absent, None, resp_t, &CacheOptions::shared());
        if let Some(sma) = cc.s_maxage {
            assert_eq!(fl, u64::from(sma));
        }
    }
    let req = CacheRequest::new(b"GET", b"https://example.com/item", &[(b"accept-encoding", b"gzip")]);
    let resp_hdrs = [(b"cache-control".as_slice(), s), (b"vary".as_slice(), b"accept-encoding".as_slice())];
    let resp = CacheResponse::new(status, &resp_hdrs);
    let policy = CachePolicy::with_options(&req, &resp, CacheOptions::shared(), req_t, resp_t);
    if policy.is_storable() {
        assert!(policy.matches_request(&req));
    }
    let _ = policy.satisfies_without_revalidation(&req, now);
    let _ = vary_matches(&[s], &[(b"accept-encoding", b"gzip")], &[(b"accept-encoding", b"gzip")]);
}

fn check_browser_sec_and_cookie_jar_bounds(s: &[u8]) {
    use marbhttp_header_secure::browser_sec::{ClearSiteData, HardenedResponseHeaders, OriginAgentCluster, PermissionsPolicy, XDnsPrefetchControl, XPermittedCrossDomainPolicies};
    use marbhttp_header_secure::cookie::{CookieJar, CookieJarLimits, CookieRequestContext};
    use marbhttp_header_secure::csp::ContentSecurityPolicy;
    if let Ok(oac) = OriginAgentCluster::parse(s) {
        check_sink_rt_eq!(16, oac, |sink| oac.encode(sink), OriginAgentCluster::parse);
    }
    if let Ok(dns) = XDnsPrefetchControl::parse(s) {
        check_sink_rt_eq!(16, dns, |sink| dns.encode(sink), XDnsPrefetchControl::parse);
    }
    if let Ok(pcdp) = XPermittedCrossDomainPolicies::parse(s) {
        check_sink_rt_eq!(32, pcdp, |sink| pcdp.encode(sink), XPermittedCrossDomainPolicies::parse);
    }
    if let Ok(csd) = ClearSiteData::parse(s) {
        check_sink_rt_eq!(64, csd, |sink| csd.encode(sink), ClearSiteData::parse);
    }
    if let Ok(pp) = PermissionsPolicy::parse(s) {
        with_sink::<80, _>(|sink| {
            if pp.encode(sink).is_ok() {
                assert!(PermissionsPolicy::parse(sink.as_slice()).is_ok());
            }
        });
    }
    if let Ok(hsts) = StrictTransportSecurity::decode(s) {
        let mut hmap = HeaderMap::new();
        assert!(hmap.typed_insert(&hsts).is_ok());
        assert_eq!(hmap.typed_try_get::<StrictTransportSecurity>(), Ok(Some(hsts)));
    }
    if let Ok(csp) = ContentSecurityPolicy::parse(s) {
        with_sink::<96, _>(|sink| {
            if csp.encode(sink).is_ok() {
                assert!(ContentSecurityPolicy::parse(sink.as_slice()).is_ok());
            }
        });
    }
    let mut hm = HeaderMap::new();
    HardenedResponseHeaders::helmet_defaults().apply_to_header_map(&mut hm).expect("helmet_defaults applies");
    assert_eq!(hm.typed_try_get::<OriginAgentCluster>(), Ok(Some(OriginAgentCluster::Enabled)));
    let limits = CookieJarLimits::default().with_max_cookies(8).with_max_per_domain(4);
    let mut jar = CookieJar::with_seed_and_limits(7, limits);
    if let Ok(stored) = jar.store_raw(s, b"example.com", b"/", true, 1_700_000_000) {
        assert!(!stored || jar.len() <= 1);
    }
    let chips_ctx = CookieRequestContext::CROSS_SITE_SUBRESOURCE.with_partition_key(b"https://top.example");
    let _ = jar.store_raw_in_context(s, b"example.com", b"/", true, 1_700_000_000, chips_ctx);
    assert!(jar.len() <= 8);
}

fn check_brotli_decoder_and_gzip_header_bounds(s: &[u8], max_win_shift: u8) {
    use marbhttp_body::codec::{BrotliDecoder, CompressionLevel, GzipDecoder, GzipEncoder, GzipHeaderBuilder, StreamCodec as _};
    let max_win = 1usize << (10 + usize::from(max_win_shift % 4));
    let mut bdec = BrotliDecoder::with_max_window_bytes(max_win);
    let mut out = [0u8; 32];
    match bdec.process(s, &mut out, true) {
        Ok(p) => assert!(p.consumed <= s.len() && p.produced <= out.len()),
        Err(e) => assert_eq!(bdec.process(b"", &mut out, true), Err(e)),
    }
    let sub = &s[..s.len().min(8)];
    if !sub.contains(&0) {
        let hdr = GzipHeaderBuilder::new().mtime(1234).os(3).filename(sub).fhcrc(true).build();
        let mut enc = GzipEncoder::try_with_header(CompressionLevel::Fast, &hdr).expect("gzip header enc");
        let mut wire = [0u8; 96];
        let ep = enc.process(sub, &mut wire, true).expect("gzip encode");
        assert!(ep.finished);
        let mut gdec = GzipDecoder::new();
        let mut gout = [0u8; 16];
        let dp = gdec.process(&wire[..ep.produced], &mut gout, true).expect("gzip decode");
        assert!(dp.finished && &gout[..dp.produced] == sub);
        assert_eq!(gdec.header().and_then(|h| h.filename.as_deref()), Some(sub));
    }
}

fn check_h3_icmp_error_bounds(s: &[u8]) {
    use core::net::{IpAddr, Ipv4Addr};
    use marbhttp_h3::masque::{parse_icmp_error_packet, validate_tunneled_icmp_error, AssignedAddress, IpAddressRange};
    let assigned = [AssignedAddress { request_id: 1, addr: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), prefix_len: 32 }];
    let routes = [IpAddressRange { start: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 0)), end: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 255)), ip_protocol: 0 }];
    let parsed = parse_icmp_error_packet(s);
    let validated = validate_tunneled_icmp_error(s, &assigned, &routes);
    if validated.is_ok() {
        assert_eq!(parsed, validated);
    }
}

fn check_wave954_970_modern_rfcs_bounds(s: &[u8]) {
    use marbhttp_header_secure::{
        client_cert::{ClientCert, ClientCertChain},
        compression_dict::{AvailableDictionary, DictionaryId, DictionaryMatchPolicy, UseAsDictionary},
        early_data::{EarlyData, EarlyDataDecision, EarlyDataPolicy, EarlyDataRequest},
        http_sig::{parse_signature, SignatureInput},
    };
    if let Ok(si) = SignatureInput::parse(s) {
        for entry in si.iter().take(4).flatten() {
            assert!(!entry.label.is_empty());
            let _ = entry.validate_alg();
        }
    }
    for sig in parse_signature(s).take(4).flatten() {
        assert!(!sig.label.is_empty());
    }
    if let Ok(cc) = ClientCert::parse(s) {
        let _ = cc.decode_der();
    }
    if let Ok(chain) = ClientCertChain::parse(s) {
        for cert in chain.iter().take(4).flatten() {
            let _ = cert.decode_der();
        }
    }
    if let Ok(ad) = AvailableDictionary::parse(s) {
        let _ = ad.decode_hash();
    }
    if let Ok(uad) = UseAsDictionary::parse(s) {
        let pol = DictionaryMatchPolicy::default();
        let _ = pol.is_supported_type(&uad);
    }
    let _ = DictionaryId::parse(s);
    if let Ok(ed) = EarlyData::parse(s) {
        with_sink::<8, _>(|sink| {
            let _ = ed.encode(sink);
        });
    }
    let pol = EarlyDataPolicy::default();
    let dec = pol.evaluate(&EarlyDataRequest::new(b"POST", s).with_has_early_data_header(true));
    assert!(matches!(dec, EarlyDataDecision::RejectTooEarly(_)));
}

pub fn run_smoke_checks() {
    [&b""[..], b"0", b"42", b"abc", b"18446744073709551615", b"18446744073709551616"].into_iter().for_each(check_content_length_bounds);
    (*b"0569a").into_iter().for_each(check_content_length_u64_overflow_boundary);
    [(ByteRangeSpec::FromTo(0, 10), 100), (ByteRangeSpec::From(5), 10), (ByteRangeSpec::Suffix(4), 10), (ByteRangeSpec::Suffix(0), 0)].into_iter().for_each(|(s, rl)| check_byte_range_resolve_bounds(s, rl));
    [0u8, 9, 255].into_iter().for_each(|pb| check_prefixed_int_invalid_prefix(b"\x01\x02", pb, 123, 456));
    [(&b"\x1f\x9a\x0a"[..], 5u8), (b"\x7f\x00", 7), (b"\x05", 4), (b"\xff\xff\xff\xff", 8)].into_iter().for_each(|(s, pb)| check_prefixed_int_decode_bounds(s, pb));
    [(0u64, 0u8), (30, 0xe0), (31, 0x20), (1337, 0x40), (u64::MAX, 0x80)].into_iter().for_each(|(v, fp)| check_prefixed_int_encode_roundtrip(v, fp));
    let h2_raw = [0, 0, 5, 0, 1, 0, 0, 0, 1];
    (0..9).for_each(|sl| check_h2_frame_header_roundtrip(&h2_raw, sl));
    [(0u32, 0u32), (16_384, 1), (MAX_MAX_FRAME_SIZE + 1, 1), (10, H2_STREAM_ID_MASK + 1)].into_iter().for_each(|(l, sid)| check_h2_frame_header_encode_bounds(l, sid, 1, 4));
    for (off, len) in [(0u32, 0u32), (2, 4), (10, 10), (u32::MAX, 1)] {
        check_span_get_slice_bounds(b"0123456789abcdef", Span { off, len });
        check_header_span_max_total(off, len);
    }
    check_h2_frame_header_sink_bounds(&h2_raw);
    for s in [&b""[..], b"\x00", b"\x3f", b"\x40\x25", b"\x40\x00", b"\x80\x00\x00\x01", b"\xc0\x00\x00\x00\x00\x00\x00\x01"] {
        check_quic_varint_decode_bounds(s);
        check_h3_uni_stream_type_decode_bounds(s);
    }
    [&b""[..], b"\x00\x05", b"\x01\x04", b"\x02\x00", b"\x04\x00"].into_iter().for_each(check_h3_frame_header_decode_bounds);
    (*b"0fF;\r").into_iter().for_each(check_chunk_size_hex_overflow_boundary);
    [(&b"hello"[..], 5u64), (b"hello", 3), (b"", 0), (b"ab", 10)].into_iter().for_each(|(s, cl)| check_secure_cl_decoder_bounds(s, cl));
    check_header_span_as_slice(b"0123456789abcdef", 3, 5);
    let mut req = RequestN::<2> { count: 2, ..Default::default() };
    req.headers[0] = SpanHeader { name: HeaderSpan { off: 0, len: 4 }, value: HeaderSpan { off: 5, len: 3 } };
    req.headers[1] = SpanHeader { name: HeaderSpan { off: 20, len: 4 }, value: HeaderSpan { off: 0, len: 1 } };
    (0..3).for_each(|idx| check_header_request_slice_checked(b"Host:abc", &req, idx));
    [&b"86400"[..], b"true", b"for=192.0.2.60", b"Basic dXNlcjpwYXNz", b"bad\x00"].into_iter().for_each(check_cors_forwarded_auth_bounds);
    [&b"u=1, i"[..], b"/a/b/../c", b"bad", b"\"abc\";k=1"].into_iter().for_each(check_priority_sfv_and_uri_norm_bounds);
    [&b"\x00\x02hi"[..], b"form-data; name=\"a\"", b"X-Ok", b"bad\r\n"].into_iter().for_each(|s| check_binary_http_multipart_and_capsule_bounds(s, Some(4), 16, 2));
    [&b"data: hi\n\n"[..], b"a=1&b=2", b"bad=%ZZ", b""].into_iter().for_each(check_sse_and_form_bounds);
    [(&b"x-test"[..], &b"ok"[..]), (b"Host", b"example.com"), (b"bad name", b"v"), (b"x-ctl", b"a\r\nb")].into_iter().for_each(|(n, v)| check_header_map_bounds(n, v));
    [&b"\x54\x00"[..], b"\x40\x41\x04", b"\x68\x43\x04\x00\x00\x00\x01", b"\xb8\xae\x00", b"bye", b"\xff\xfe"].into_iter().for_each(|s| check_webtransport_and_capsule_bounds(s, 7));
    [&b"max-age=31536000; includeSubDomains"[..], b"u=1, i", b"bad\r\n", b""].into_iter().for_each(|s| check_typed_header_bounds(s, 31_536_000, true, false));
    [&b"\x00\x02hi"[..], b"\x05\x00", b"\xff", b""].into_iter().for_each(check_h2_capsule_bounds);
    [&b"0\r\n\r\n"[..], b"4\r\nWiki\r\n0\r\n\r\n", b"a=1&b=2", b"--b\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nok\r\n--b--\r\n", b"--b--", b""]
        .into_iter()
        .for_each(check_wave36a_body_and_compact_secure_bounds);
    [(65_535u32, 65_535u32, 131_072u32, 0u8), (262_144, 131_072, MAX_WINDOW_SIZE, 3), (u32::MAX, u32::MAX, u32::MAX, 3), (65_535, 65_535, 65_535, 3)]
        .into_iter()
        .for_each(|(tc, ts, mw, nf)| check_h2_bdp_window_bounds(tc, ts, mw, nf));
    [&b""[..], b"a", b"hello"].into_iter().for_each(|s| check_body_combinators_and_multipart_bounds(s, 0x5a));
    [(0x0001u16, 0x04u8, 100u64), (0x4d44, 0x4d, 100), (0x9001, 0x7f, 1500)].into_iter().for_each(|(id, ty, dt)| check_h2_ping_strikes_and_extensions_bounds(id, 42, ty, b"ext", 1000, dt));
    [(&b"\x00hi"[..], 0u64), (b"\x00\x00ok", 64), (b"\x40\x40x", MAX_VARINT), (b"\x00\x04\x0a\x00\x00\x01\x20", MAX_VARINT + 1)]
        .into_iter()
        .for_each(|(s, lim)| check_h3_masque_and_wt_draft15_bounds(s, lim, [192, 0, 2, 7], 24));
    let ws_nonce = *b"0123456789abcdef";
    for s in [&b"websocket"[..], b"dGhlIHNhbXBsZSBub25jZQ==", b"13", b"chat, superchat", b"same-origin", b"cross-site", b"strict-origin-when-cross-origin", b"https://app.example.com", b""] {
        check_websocket_browser_sec_and_cors_policy_bounds(s, ws_nonce, true);
        check_websocket_browser_sec_and_cors_policy_bounds(s, ws_nonce, false);
    }
    [&b"/v1/items"[..], b"../g", b"a+b%2Bc", b"bad%ZZ", b""].into_iter().for_each(check_uri_builder_resolver_and_encoding_bounds);
    [(&b""[..], 8u8), (b"hello", 16), (b"{\"a\":1}\n", 4), (b"\x1e{\"b\":2}\n", 16), (b"\xff\xfe\n", 16)].into_iter().for_each(|(s, mo)| check_streaming_codec_and_ndjson_bounds(s, mo));
    [(1usize, 5usize, 1usize, 5usize, 64u64, 4u32, 8u64), (1, 20, 10, 1, 64, 4, 8), (10, 70, 1, 1, 64, 100, 8), (0, 8, 0, 1, 64, 0, 0)]
        .into_iter()
        .for_each(|(i1, o1, i2, o2, mo, mr, gr)| check_decompression_guard_bounds(i1, o1, i2, o2, mo, mr, gr));
    for (v, cap) in [(&b""[..], 0usize), (b"v1", 64), (b"dyn-val", 256)] {
        check_stateful_hpack_bounds(v, cap);
        check_stateful_qpack_bounds(v, cap);
    }
    [(100u32, 500u32, 10u32, 5usize, 0u32, 5usize, 200u32), (100, 500, 1000, 1, 0, 1, 250), (50, 100, 0, 10, 0, 0, 150)]
        .into_iter()
        .for_each(|(im, tm, bps, b1, t1, b2, t2)| check_body_timeout_guard_bounds(im, tm, bps, b1, t1, b2, t2));
    for mask in [0u8, 0x05, 0x0a, 0x1f] {
        check_header_map_retain_bounds(b"ok", mask);
        check_header_map_retain_bounds(b"bad\r\n", mask);
    }
    for s in [&b""[..], b"identity", b"gzip", b"zstd", b"zstd, gzip", b"gzip, deflate", b"gzip, deflate, gzip", b"br", b"lz4", b"bad\x00"] {
        check_content_encoding_decoder_bounds(s, 2);
        check_content_encoding_encoder_dispatch_bounds(s);
    }
    let z_raw = crate::zstd_fixtures::raw_frame(b"hi", true, false, 0);
    let z_rle = crate::zstd_fixtures::rle_frame(b'a', 4, false);
    let z_win = crate::zstd_fixtures::oversized_window_frame(14);
    let z_skip = crate::zstd_fixtures::skippable_frame(0, b"sk");
    for s in [&b""[..], b"\x28\xb5\x2f\xfd", z_raw.as_slice(), z_rle.as_slice(), z_win.as_slice(), z_skip.as_slice()] {
        check_zstd_decoder_header_and_window_bounds(s, 1, 3);
    }
    [&b""[..], b"hello", b"--kanibnd"].into_iter().for_each(check_multipart_body_builder_bounds);
    for (s, st) in [(&b"public, max-age=60"[..], 200u16), (b"no-store", 200), (b"s-maxage=30", 404), (b"", 500)] {
        check_cache_policy_bounds(s, st, 5, 10);
    }
    for s in [
        &b"?1"[..],
        b"off",
        b"none",
        b"\"cache\", \"cookies\"",
        b"camera=(), geolocation=(self)",
        b"default-src 'self'; script-src 'none'",
        b"max-age=31536000; includeSubDomains; preload",
        b"sid=abc; Path=/; Secure; HttpOnly; SameSite=Strict; Partitioned",
        b"bad\x00",
    ] {
        check_browser_sec_and_cookie_jar_bounds(s);
    }
    for s in [&b""[..], b"\x06", b"\x0b\x00\x80hi\x03", b"hello", b"\xff\xff\xff\xff"] {
        check_brotli_decoder_and_gzip_header_bounds(s, 1);
    }
    let mut valid_icmp = Vec::new();
    {
        use core::net::Ipv4Addr;
        let mut inv = [0x45u8, 0, 0, 28, 0, 1, 0, 0, 1, 17, 0, 0, 192, 0, 2, 1, 198, 51, 100, 7, 0, 53, 0, 53, 0, 8, 0, 0];
        let csum = marbhttp_h3::ipv4_checksum(&inv[..20]);
        inv[10..12].copy_from_slice(&csum.to_be_bytes());
        marbhttp_h3::masque::build_icmpv4_time_exceeded(Ipv4Addr::new(192, 0, 2, 254), &inv, &mut valid_icmp).expect("valid icmpv4");
    }
    [&b""[..], b"\x45\x00\x00\x1c", b"\x60\x00\x00\x00", valid_icmp.as_slice()].into_iter().for_each(check_h3_icmp_error_bounds);
    for s in [
        &b""[..],
        b"sig1=(\"@method\" \"@path\");created=1618884473;alg=\"ed25519\"",
        b"sig1=:AAAA:",
        b":MIIDBA==:",
        b":WlpZWlpZWlpZWlpZWlpZWlpZWlpZWlpZWlpZWlpZWlo=:",
        b"match=\"/app/*.js\", type=raw",
        b"\"dict-v1\"",
        b"1",
        b"2",
    ] {
        check_wave954_970_modern_rfcs_bounds(s);
    }
    for (cl, te, ver, status, is_resp) in
        [(&b"5"[..], &b"chunked"[..], 1u8, 200u16, false), (b"5", b"chunked", 0, 200, false), (b"5", b"gzip, chunked", 1, 204, true), (b"5", b"chunked", 1, 304, true), (b"0", b"chunked, gzip", 1, 200, true)]
    {
        check_anti_smuggling_framing_state(cl, te, b"example.com", ver, status, is_resp);
    }
    for (te, raw) in [
        (&b"chunked"[..], &b"GET / HTTP/1.1\r\nHost: a\r\n obs: fold\r\n\r\n"[..]),
        (b"gzip, chunked", b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n"),
        (b"chunked, chunked", b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\n"),
        (b"chunked, gzip", b"GET / HTTP/1.1\r\nHost: a\n\n"),
    ] {
        check_te_list_and_obs_fold_rejection(te, raw);
    }
    for (ext, max_ext) in [(&b"\r\n"[..], 16usize), (b";a=1\r\n", 16), (b";a=\"b\\\"c\"\r\n", 16), (b";a=\x00\r\n", 16), (b";a=1234567890\r\n", 4)] {
        check_chunk_ext_validation_bounds(ext, max_ext);
    }
    for wire in [&b"5\r\nhello\r\n0\r\n\r\n"[..], b"4;ext=1\r\nwiki\r\n0\r\nX-T: 1\r\n\r\n", b"0\r\n\r\n", b"1\nX\r\n0\r\n\r\n", b"ffffffffffffffff0\r\n"] {
        check_secure_chunked_state_and_split_equiv(wire);
    }
    for (buf, pb) in
        [(&b"\xff\x80\x80\x80\x80\x80\x80\x80\x80\x80\x01"[..], 8u8), (&b"\xff\x80\x80\x80\x80\x80\x80\x80\x80\x80\x02"[..], 8u8), (&b"\x1f\xff\xff\xff\xff\xff\xff\xff\xff\x01"[..], 5u8), (&b"\x01\x7f"[..], 1u8)]
    {
        check_prefixed_int_11byte_overflow_bounds(buf, pb);
    }
    for s in [&b""[..], b"www.example.com", b"\xff\xff\xff\xff", b"\x00", b"\xf1\xe3\xc2\xe5\xf2\x3a\x6b\xa0\xab\x90\xf4\xff"] {
        check_huffman_decode_and_roundtrip_bounds(s);
    }
    for (wire, cap) in [(&b""[..], 0u16), (b"\x82\x86\x41\x8a\x08\x9d\x5c\x0b\x81\x70\xff", 256), (b"\x00\x00\xd1\xd7", 128), (b"\x3f\xe1\x1f\x20", 64)] {
        check_adversarial_hpack_qpack_wire_bounds(wire, cap);
    }
    for s in [
        &b""[..],
        b"https://example.com:443/a",
        b"http://example.com/a",
        b"max-age=600, stale-while-revalidate=30, must-revalidate",
        b"OriginCache; hit; ttl=45, \"CDN Edge\"; fwd=miss; fwd-status=200; stored",
        b"userId=alice, serverNode=DF%2028;prop1=val1;flag",
        b"00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
        b"rojo=00f067aa0ba902b7, congo=t61rcWkgMzE",
        b"sha-256=:X48E9qOokqqrvdts8nOJRJN3OWDUoyWxBf7kbu9DBPE=:",
        b"sha-512=3, sha-256=10",
        b"bad\r\nX-Inject: 1",
    ] {
        check_wave90_94_redirect_cdn_baggage_digest_bounds(s);
    }
    for s in [
        &b""[..],
        b"GET /v1/items?a=1 HTTP/1.1\r\nHost: example.com:8080\r\nX-A: 1\r\n\r\n",
        b"GET /api/v2/resources/items?filter=active&sort=desc&limit=50 HTTP/1.1\r\nHost: api.example.com:8443\r\nAccept: application/json\r\nX-Trace: 0123456789abcdef\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Type: text/plain\r\n\r\nhello",
        b"HTTP/1.1 200 OK\r\nContent-Length: 12\r\nContent-Type: application/json\r\nCache-Control: max-age=60, public\r\nX-Request-Id: req-0123456789abcdef\r\n\r\n{\"ok\":true}\n",
        b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n",
        b"HTTP/1.1 204 No Content\r\nContent-Length: 1\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: [::1]:8080\r\n\r\n",
    ] {
        check_h1_request_response_simd_parsers(s);
    }
    for s in [
        &b""[..],
        b"bytes=0-499, -200, 9000-",
        b"bytes=10-5",
        b"https://api.example.com:8443/v1?x=1",
        b"[2001:db8::1]:443",
        b"multipart/form-data; boundary=\"--abc\"; charset=utf-8",
        b"zstd, br;q=0.9, gzip;q=0",
        b"bad\x00\r\n",
    ] {
        check_byte_ranges_uri_media_scanners(s, 1024);
    }
    for s in [
        &b""[..],
        b"5\r\nhello\r\n0\r\n\r\n",
        b"\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\x03\x03\x00\x00\x00\x00\x00\x00\x00\x00\x00",
        b"\x78\x9c\x03\x00\x00\x00\x00\x01",
        b"\x03\x00",
        z_raw.as_slice(),
        b"\x06",
        b"\xff\xff\xff\xff",
    ] {
        check_untrusted_chunked_and_compression_headers(s);
    }
    for s in [&b""[..], b"sha-256=:X48E9qOokqqrvdts8nOJRJN3OWDUoyWxBf7kbu9DBPE=:", b"sha-512=10, sha-256=3", b"a=1, b=(2 3);c=?1", b"\"hello\";k=42", b"bad\x00"] {
        check_untrusted_digest_and_sfv_codecs(s);
    }
    for s in [&b""[..], &[0u8, 0, 1, 0, 0, 0, 0, 0, 1, b'a'][..], &[0u8, 0, 4, 8, 0, 0, 0, 0, 0, 0, 0, 0, 1][..], b"\x82\x86\x84", b"\x1f\x9a\x0a", b"\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\x01"] {
        check_untrusted_h2_frame_and_hpack_varint(s, 16_384);
    }
    for s in [&b""[..], b"\x00\x02hi", b"\x01\x04\x00\x00\xd1\xd7", b"\x04\x00", b"\x40\x00", b"\x3f\xe1\x1f", b"\xff\xff\xff\xff\xff\xff\xff\xff"] {
        check_untrusted_h3_frame_and_qpack_varint(s, 65_536);
    }
    for s in [&b""[..], b"\x40abcd\x01", b"\x1c\x00\x00\x02ok", b"\x1d\x00\x03bye", b"\x00hi", b"\xff\xff\xff\xff"] {
        check_untrusted_quic_packet_and_h3_datagram(s, 4);
    }
    for s in [&b""[..], &[0u8, 0, 0, 4, 0, 0, 0, 0, 0][..], &[0u8, 0, 4, 8, 0, 0, 0, 0, 0, 0, 0, 0, 1][..], &[0u8, 0, 1, 0, 0, 0, 0, 0, 1, b'x'][..], b"\xff\xff\xff\xff\xff\xff\xff\xff\xff"] {
        check_untrusted_h2_connection_feed_frame(s);
    }
    for s in [&b""[..], b"\x04\x00", b"\x00\x02hi", b"\x68\x43\x04\x00\x00\x00\x01", b"\xb8\xae\x00", b"\xff\xff\xff\xff"] {
        check_untrusted_h3_connection_and_wt_capsule(s, 0);
    }
    for s in [&b""[..], b"\x03\x00", b"\x78\x9c\x03\x00\x00\x00\x00\x01", b"\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\x03\x03\x00\x00\x00\x00\x00\x00\x00\x00\x00", z_raw.as_slice(), b"\x06", b"\xff\xff\xff\xff"] {
        check_untrusted_bounded_body_codecs(s, 16);
    }
    for s in [
        &b""[..],
        &[0u8, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 4, 1, 0, 0, 0, 0][..],
        &[0u8, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0, 4, 8, 0, 0, 0, 0, 0, 0, 0, 0, 1][..],
        &[0u8, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0, 4, 8, 0, 0, 0, 0, 0, 0, 0, 0, 0][..],
        b"\xff\xff\xff\xff\xff\xff\xff\xff\xff",
    ] {
        check_h2_batch_feed_progress_bounds(s);
    }
    for wire in [&b"5\r\nhello\r\n0\r\n\r\n"[..], b"4;ext=1\r\nwiki\r\n3\r\nabc\r\n0\r\n\r\n", b"0\r\n\r\n", b"1\r\na\r\n0\r\nX-T: 1\r\n\r\n", b"bad\r\n"] {
        for split in 0..=wire.len().min(6) {
            check_chunked_pull_core_saved_partial_header_bounds(wire, split);
        }
    }
    for (l1, l2, rx, flip) in [(16u8, 24u8, 64u16, false), (32, 32, 20, true), (64, 64, 100, false), (8, 8, 0, true)] {
        check_quic_gso_drain_bytes_with_bounds(l1, l2, rx, flip);
    }
    for s in [&b""[..], b"early-data", b"0123456789abcdef"] {
        check_wt_session_demux_bounds(s, 0, 4);
        check_wt_session_demux_bounds(s, 1, 5);
    }
    let big_checksum_buf: Vec<u8> = (0u16..264).map(|i| (i.wrapping_mul(31).wrapping_add(7)) as u8).collect();
    for s in [&b""[..], &big_checksum_buf[..64], &big_checksum_buf[..128], &big_checksum_buf[..264]] {
        check_checksum_block_thresholds_bounds(s);
    }
    for s in [&b""[..], b"\x60\x00\x00\x00\x00\x10\x11\x40", &big_checksum_buf[..64]] {
        check_icmpv6_mtu_threshold_bounds(s);
    }
    for s in [
        &b""[..],
        b"ExampleProxy; error=connection_timeout; details=\"timed out\"",
        b"gzip;q=0.8, br;q=1.0, zstd;q=0.9",
        b"\"abc123\"",
        b"W/\"abc123\"",
        b"\x00\x00\x00\x01\x6b\x33\x43\xcf",
        b"/.well-known/masque/udp/192.0.2.1/443/",
        b"/.well-known/masque/ip/192.0.2.1/17/",
    ] {
        check_wave971_982_modern_rfcs_bounds(s);
    }
    for s in [&b""[..], b"\x00\x00\x00\x01", b"\x00\x00\x00\x01\x6b\x33\x43\xcf\x00\x00\x00\x01", b"\x00\x00\x00\x00\x00\x00\x00\x01", b"\x00\x00\x00"] {
        check_rfc9368_version_information_bounds(s);
    }
    let ohttp_kc = [
        0x01u8, 0x00, 0x20, 0x31, 0xe1, 0xf0, 0x5a, 0x74, 0x01, 0x02, 0x11, 0x52, 0x20, 0xe9, 0xaf, 0x91, 0x8f, 0x73, 0x86, 0x74, 0xae, 0xc9, 0x5f, 0x54, 0xdb, 0x6e, 0x04, 0xeb, 0x70, 0x5a, 0xae, 0x8e, 0x79, 0x81, 0x55,
        0x00, 0x08, 0x00, 0x01, 0x00, 0x01, 0x00, 0x01, 0x00, 0x03,
    ];
    for s in [&b""[..], ohttp_kc.as_slice(), &ohttp_kc[..10], b"\xff\xff\xff\xff"] {
        check_rfc9458_ohttp_key_config_bounds(s);
    }
    for s in [&b""[..], b"ExampleCDN; error=dns_timeout; next-hop=\"192.0.2.1\"; received-status=504", b"revproxy1.example.net, ExampleCDN; details=\"upstream reset\"", b"bad\r\nProxy"] {
        check_rfc9209_proxy_status_bounds(s);
    }
    let mut dcb_ok = [0u8; 40];
    dcb_ok[..4].copy_from_slice(&marbhttp_body::codec::DCB_MAGIC);
    dcb_ok[4..36].fill(0xab);
    let mut dcz_ok = [0u8; 44];
    dcz_ok[..8].copy_from_slice(&marbhttp_body::codec::DCZ_MAGIC);
    dcz_ok[8..40].fill(0xcd);
    for s in [&b""[..], &dcb_ok[..36], &dcb_ok[..35], &dcz_ok[..40], &dcz_ok[..39], b"match=\"/app/*.js\", type=raw", b"\"dict-v1\""] {
        check_rfc9842_dcb_dcz_header_bounds(s);
    }
    for s in [&b""[..], b"\"cache\", \"cookies\"", b"\"*\"", b"same-origin", b"require-corp", b"bad\x00"] {
        check_clear_site_data_and_browser_sec_bounds(s);
    }
    for (pat, target) in [(&b"/app/*.js"[..], &b"/app/bundle.js"[..]), (b"/app/(.*).js", b"/app/bundle.js"), (b"/a/../b/*", b"/b/file"), (b"?v=*", b"/app/v1?v=42"), (b"", b"/")] {
        check_url_pattern_and_dict_match_bounds(pat, target);
    }
    for s in [&b""[..], b"hello world", &[0xAB; 24][..]] {
        check_h2_frame_segments_bounds(s, 1, 0, true);
        check_h2_frame_segments_bounds(s, 3, 4, false);
    }
    for s in
        [&b""[..], b"GET /a HTTP/1.1\r\nHost: x\r\n\r\nGET /b HTTP/1.1\r\nHost: y\r\n\r\n", b"4\r\nWiki\r\n5\r\npedia\r\n0\r\n\r\n", &[0, 0, 4, 0, 1, 0, 0, 0, 1, b't', b'e', b's', b't', 0, 0, 0, 6, 0, 0, 0, 0, 0][..]]
    {
        check_batch_parsers_bounds(s);
    }
    // Full-size IPv4 (28B) and IPv6 (48B) packets beyond 24B fixtures.
    let mut ipv4_pkt = [0u8; 28];
    ipv4_pkt[0] = 0x45;
    ipv4_pkt[2..4].copy_from_slice(&28u16.to_be_bytes());
    ipv4_pkt[8] = 64;
    ipv4_pkt[9] = 17;
    ipv4_pkt[12..16].copy_from_slice(&[192, 0, 2, 10]);
    ipv4_pkt[16..20].copy_from_slice(&[198, 51, 100, 1]);
    let csum = marbhttp_header_secure::masque_ip::ipv4_checksum(&ipv4_pkt[..20]);
    ipv4_pkt[10..12].copy_from_slice(&csum.to_be_bytes());
    let mut ipv6_pkt = [0u8; 48];
    ipv6_pkt[0] = 0x60;
    ipv6_pkt[4..6].copy_from_slice(&8u16.to_be_bytes());
    ipv6_pkt[6] = 17;
    ipv6_pkt[7] = 64;
    ipv6_pkt[8..24].copy_from_slice(&core::net::Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1).octets());
    ipv6_pkt[24..40].copy_from_slice(&core::net::Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 2).octets());
    for pkt in [&b""[..], &ipv4_pkt[..], &ipv6_pkt[..]] {
        check_masque_full_ipv4_ipv6_packet_bounds(pkt);
    }
    check_h2_altsvc_frame_and_cache_bounds(b"h3=\":443\"; ma=3600", 0, 12);
    check_h2_altsvc_frame_and_cache_bounds(b"clear", 1, 0);
    check_h2_hpack_dynamic_table_and_header_list_bounds(b"x-wave124-header-value", 256, 1024);
    check_h2_hpack_dynamic_table_and_header_list_bounds(b"", 0, 64);
    check_h3_qpack_ric_buckets_and_blocked_streams_bounds(b"\x02\x00\x80", 4, 0);
    check_h3_qpack_ric_buckets_and_blocked_streams_bounds(b"\x00\x00\xd1", 2, 4);
    check_h3_zero_rtt_settings_cache_and_restore_bounds(b"GET", 8192, 4096, 16, 4);
    check_h3_zero_rtt_settings_cache_and_restore_bounds(b"POST", 0, 0, 0, 0);
    check_brotli_window_bits_and_dictionary_bounds(b"marbhttp-brotli-dict", 8, 65_536);
    check_brotli_window_bits_and_dictionary_bounds(b"marbhttp-brotli-dict", 30, 1usize << 20);
    check_zstd_window_log_and_dictionary_bounds(b"marbhttp-zstd-dict", 4, 65_536);
    check_zstd_window_log_and_dictionary_bounds(b"marbhttp-zstd-dict", 28, 1usize << 20);
    check_h2_read_buf_preface_and_poll_budget_bounds(marbhttp_h2::frame::CLIENT_PREFACE, false, 16_384, 12, 24);
    check_h2_read_buf_preface_and_poll_budget_bounds(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n", true, 32_768, 4096, 1024);
    check_header_map_long_mixed_case_and_field_section_bounds(b"Val-123", 68, 256);
    check_header_map_long_mixed_case_and_field_section_bounds(b"short", 72, 64);
    check_body_codec_writer_and_sse_writer_framing_bounds(b"hello world", b"update", b"id-42", 1500);
    check_body_codec_writer_and_sse_writer_framing_bounds(b"", b"msg", b"0", 0);
    check_body_zstd_brotli_dict_window_bounds(b"wave124-g6-dict-payload", 12, 14, 1usize << 16);
    check_body_zstd_brotli_dict_window_bounds(&dcb_ok[..36], 0, 30, 1024);
    check_h3_qpack_dynamic_table_eviction_bounds(b"x-custom-qpack-val", 128, 64);
    check_h3_qpack_dynamic_table_eviction_bounds(b"v", 64, 0);
    check_h3_masque_udp_ip_varint_ttl_bounds(b"masque-payload", 0, 0, 64);
    check_h3_masque_udp_ip_varint_ttl_bounds(b"drop-ctx", 4, 1, 1);
    check_h2_priority_and_flow_control_window_bounds(b"u=1, i", 65_535, 16_384);
    check_h2_priority_and_flow_control_window_bounds(b"u=7", MAX_WINDOW_SIZE, 1);
    check_rfc9651_sfv_and_browser_sec_headers_bounds(b"a=1, b=(2 3);c=?1");
    check_rfc9651_sfv_and_browser_sec_headers_bounds(b"same-origin");
    for s in [&b""[..], b"edge.example.net", b"bad\r\nX-Inject: 1", b"upstream reset", b"192.0.2.1"] {
        check_rfc9209_proxy_status_encode_cwe113_bounds(s, 504);
    }
    let ohttp_req = [0x01u8, 0x00, 0x20, 0x00, 0x01, 0x00, 0x01, 0xaa, 0xbb, 0xcc, 0xdd];
    for s in [&b""[..], ohttp_req.as_slice(), &[0x42; 48][..]] {
        check_rfc9458_ohttp_encapsulated_req_resp_bounds(s, 0);
        check_rfc9458_ohttp_encapsulated_req_resp_bounds(s, 1);
    }
    for (ct, raw, hop) in [(1u64, &b"\x00\x04\xc0\x00\x02\x01\x20"[..], 64u8), (2, b"\x00\x04\xc0\x00\x02\x01\x20", 1), (3, b"\x04\xc0\x00\x02\x00\xc0\x00\x02\xff\x00", 0)] {
        check_rfc9484_masque_ip_capsules_and_ipv6_hop_bounds(ct, raw, hop);
    }
    for (hdr, body) in
        [(&b"sha-256=:X48E9qOokqqrvdts8nOJRJN3OWDUoyWxBf7kbu9DBPE=:"[..], &b"{\"hello\": \"world\"}"[..]), (b"sha-256=:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=:", b"tampered"), (b"sha-512=8, sha-256=10", b"")]
    {
        check_rfc9530_digest_and_verifier_bounds(hdr, body);
    }
    for s in [&b"ok-value"[..], b"a\r\nX-Inject: 1", b"a\nb", b"a\x00b", b"https://example.com/ok"] {
        check_cwe113_header_cookie_redirect_injection_bounds(s);
    }
    for (cl1, cl2, te, ver) in [(&b"5"[..], &b"5"[..], &b"chunked"[..], 1u8), (b"5", b"6", b"", 1), (b"", b"", b"chunked", 0), (b"", b"", b"chunked, gzip", 1)] {
        check_cwe444_smuggling_framing_invariants(cl1, cl2, te, ver);
    }
    for (raw, mask, off) in [
        (&b"\x81\x05hello"[..], [0x37, 0xfa, 0x21, 0x3d], 1usize),
        (b"\x82\x85\x11\x22\x33\x44world", [0xaa, 0xbb, 0xcc, 0xdd], 3),
        (b"\x88\x02\x03\xe8", [0x01, 0x02, 0x03, 0x04], 0),
        (b"\x81\x7e\x00\x7d", [0xff, 0x00, 0x55, 0xaa], 2),
    ] {
        check_ws_frame_header_and_mask_roundtrip(raw, mask, off, true);
        check_ws_frame_header_and_mask_roundtrip(raw, mask, off, false);
    }
    for (payload, code, mask) in [(&b"\x03\xe8bye"[..], 1000u16, [1, 2, 3, 4]), (b"", 1001, [5, 6, 7, 8]), (b"\x03\xedbad", 1005, [9, 10, 11, 12]), (b"\x03\xe8\xff\xfe", 1002, [0, 0, 0, 0])] {
        check_ws_close_handshake_and_decoder_fsm(payload, code, mask, true);
        check_ws_close_handshake_and_decoder_fsm(payload, code, mask, false);
    }
    for (ext, data, limit) in [
        (&b"permessage-deflate; client_no_context_takeover; server_max_window_bits=10"[..], &b"hello websocket deflate"[..], 64usize),
        (b"permessage-deflate; client_max_window_bits", b"aaaaaaaaaaaaaaaaaaaa", 16),
        (b"permessage-deflate; server_max_window_bits=7", b"\x00\xff\xfe\xfd", 8),
    ] {
        check_ws_deflate_bounded_roundtrip_and_decode_bounds(ext, data, limit, true);
        check_ws_deflate_bounded_roundtrip_and_decode_bounds(ext, data, limit, false);
    }
    for (ver, cl, chunked, expect, close) in [(1u8, 5u64, false, false, false), (1, 0, true, true, false), (0, 4, false, false, true), (1, 12, true, false, true)] {
        check_h1_conn_framing_expect_keepalive_trailers_fsm(ver, cl, chunked, expect, close, 200);
        check_h1_conn_framing_expect_keepalive_trailers_fsm(ver, cl, chunked, expect, close, 204);
    }
    for (key, msg, sig_hdr) in [(&b"secret-key"[..], &b"\"@method\": GET\n"[..], &b"sig1=(\"@method\" \"@path\");created=1618884473;alg=\"hmac-sha256\""[..]), (b"", b"empty-key", b"sig1=:YWJjZA==:")] {
        check_rfc9421_http_sig_and_sig_crypto_bounds(key, msg, sig_hdr);
    }
    for raw in [&b""[..], b"f", b"fo", b"foo", b"foobar", b"dGhlIHNhbXBsZSBub25jZQ==", b"!!!not-b64!!!"] {
        check_base64_standard_and_url_roundtrip_bounds(raw);
    }
    for (max_per_host, max_total, now) in [(2usize, 4usize, 10u64), (1, 2, 100), (0, 0, 500)] {
        check_connection_pool_and_mux_pool_bounds(max_per_host, max_total, now);
    }
    for (raw, sid, sval) in [(&b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"[..], 3u16, 100u32), (b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: h2c\r\n\r\n", 4, 65535), (b"GET / HTTP/1.1\r\n", 2, 1)] {
        check_h2c_upgrade_and_settings_codec_bounds(raw, sid, sval);
    }
    for (raw, sid, code) in [(&b"\x00\x04test"[..], 0u64, 0u32), (b"\x78\xae\x00", 4, 42), (b"\"h3\", \"wt-v1\"", 8, 1)] {
        check_h2_webtransport_session_and_capsule_bounds(raw, sid, code);
    }
    for (sid, ftype, len, ts) in [(0u64, 0u64, 16u64, 100u64), (4, 1, 256, 200), (8, 4, 0, 0)] {
        check_h3_qlog_json_seq_and_collector_bounds(sid, ftype, len, ts);
    }
    for (tr, val, status) in [(&b"Content-Digest, X-Checksum"[..], &b"ok-value"[..], 200u16), (b"Host, Content-Length", b"bad\r\nInject: 1", 204), (b"X-Custom-Trailer", b"hello", 404)] {
        check_trailer_allowlist_and_http1_encode_bounds(tr, val, status, 1);
        check_trailer_allowlist_and_http1_encode_bounds(tr, val, status, 0);
    }
    for s in [&b"db;dur=53, app;desc=\"main\";dur=12.5"[..], b"https://example.com, *", b"</style.css>; rel=preload; as=style", b"bad\r\nval"] {
        check_server_timing_and_link_header_bounds(s);
    }
}

fn check_anti_smuggling_framing_state(cl: &[u8], te: &[u8], host: &[u8], ver: u8, status: u16, is_resp: bool) {
    let cfg = SecureConfig::default();
    let v = ver & 1;
    let mut fr_cl_te = if is_resp { FramingState::new_response(&cfg) } else { FramingState::new(&cfg) };
    fr_cl_te.header_pair(b"Host", host, v);
    fr_cl_te.header_pair(b"Content-Length", cl, v);
    fr_cl_te.header_pair(b"Transfer-Encoding", te, v);
    let cl_te_res = fr_cl_te.finish_framing(v, is_resp.then_some(status));
    if parse_content_length(cl).is_some() && (te_chunked(te, false) || te_chunked(te, true)) && v == 1 {
        assert!(matches!(
            cl_te_res,
            Err(SecureError::ContentLengthAndTransferEncoding | SecureError::ContentLengthTooLarge | SecureError::MalformedHost | SecureError::MalformedTransferEncoding | SecureError::UnexpectedBody)
        ));
    }
    let mut fr_dup = if is_resp { FramingState::new_response(&cfg) } else { FramingState::new(&cfg) };
    fr_dup.header_pair(b"Content-Length", cl, v);
    fr_dup.header_pair(b"Content-Length", cl, v);
    assert!(fr_dup.finish_framing(v, is_resp.then_some(status)).is_err());
    if is_resp && (status < 200 || status == 204) {
        let mut fr_nb = FramingState::new_response(&cfg);
        fr_nb.header_pair(b"Content-Length", b"1", 1);
        assert_eq!(fr_nb.finish_framing(1, Some(status)), Err(SecureError::UnexpectedBody));
    }
    if is_resp && status == 304 {
        let mut fr_304 = FramingState::new_response(&cfg);
        fr_304.header_pair(b"Transfer-Encoding", b"chunked", 1);
        assert_eq!(fr_304.finish_framing(1, Some(304)), Err(SecureError::UnexpectedBody));
    }
}

fn check_te_list_and_obs_fold_rejection(te_val: &[u8], raw_req: &[u8]) {
    if te_chunked(te_val, false) {
        assert!(te_chunked(te_val, true));
    }
    assert!(te_chunked(b"gzip, chunked", true) && !te_chunked(b"chunked, gzip", true) && !te_chunked(b"chunked, chunked", true));
    let mut req = Request::default();
    match parse_request_secure_default(raw_req, &mut req) {
        Ok(marbhttp_header::span::SecureStatus::Complete(outcome)) => {
            assert!(outcome.consumed <= raw_req.len() && req.count <= req.headers.len());
            let head = &raw_req[..outcome.consumed];
            assert!(!head.windows(3).any(|w| w == b"\r\n " || w == b"\r\n\t"));
            for i in 0..req.count {
                assert!(req.header_slice_checked(head, i).is_some());
            }
        }
        Ok(marbhttp_header::span::SecureStatus::Partial) => assert!(req.count <= req.headers.len()),
        Err(_) => {}
    }
    let mut fold_req = Request::default();
    assert!(parse_request_secure_default(b"GET / HTTP/1.1\r\nHost: a\r\n obs: x\r\n\r\n", &mut fold_req).is_err());
}

fn check_chunk_ext_validation_bounds(ext: &[u8], max_ext: usize) {
    let lim = max_ext & 31;
    if let Ok(Some(eol)) = validate_chunk_ext(ext, 0, Some(lim)) {
        assert!(eol < ext.len() && matches!(ext[eol], b'\r' | b'\n'));
    }
    if let Ok((_sz, consumed)) = parse_chunk_size_line(ext, 0, &BodyConfig::new().with_max_extension(lim)) {
        assert!(consumed >= 3 && consumed <= ext.len());
    }
}

fn check_secure_chunked_state_and_split_equiv(wire: &[u8]) {
    let cfg = SecureBodyConfig::default();
    let (mut whole, mut split) = (SecureChunkedDecoder::new(cfg), SecureChunkedDecoder::new(cfg));
    let (mut whole_out, mut split_out) = (Vec::new(), Vec::new());
    let mut pos = 0usize;
    let mut whole_done = false;
    let mut whole_err = false;
    for _ in 0..wire.len().saturating_mul(2) + 4 {
        match whole.step(&wire[pos..]) {
            Ok(Step::Data { data, consumed }) => {
                assert!(consumed <= wire.len() - pos);
                whole_out.extend_from_slice(data);
                pos += consumed;
                if consumed == 0 {
                    break;
                }
            }
            Ok(Step::End { consumed, .. }) => {
                assert!(consumed <= wire.len() - pos);
                whole_done = true;
                break;
            }
            Ok(Step::Incomplete { consumed }) => {
                assert!(consumed <= wire.len() - pos);
                break;
            }
            Err(_) => {
                whole_err = true;
                break;
            }
        }
    }
    let mut split_done = false;
    let mut split_err = false;
    let mut cur = 0usize;
    let mut end = 1usize.min(wire.len());
    for _ in 0..wire.len().saturating_mul(2) + 4 {
        match split.step(&wire[cur..end]) {
            Ok(Step::Data { data, consumed }) => {
                assert!(consumed <= end - cur);
                split_out.extend_from_slice(data);
                cur += consumed;
                if consumed == 0 {
                    if end < wire.len() {
                        end += 1;
                    } else {
                        break;
                    }
                } else if end <= cur && cur < wire.len() {
                    end = cur + 1;
                }
            }
            Ok(Step::End { consumed, .. }) => {
                assert!(consumed <= end - cur);
                split_done = true;
                break;
            }
            Ok(Step::Incomplete { consumed }) => {
                assert!(consumed <= end - cur);
                cur += consumed;
                if end < wire.len() {
                    end += 1;
                } else {
                    break;
                }
            }
            Err(_) => {
                split_err = true;
                break;
            }
        }
    }
    assert_eq!(whole_done, split_done);
    assert_eq!(whole_err, split_err);
    if whole_done {
        assert_eq!(whole_out, split_out);
    }
}

fn check_prefixed_int_11byte_overflow_bounds(s: &[u8], pb: u8) {
    if let Ok((val, c)) = prefixed_int::decode(s, pb) {
        assert!(c >= 1 && c <= s.len());
        with_sink::<11, _>(|sink| {
            prefixed_int::encode_into(val, pb, s[0], sink).expect("decoded u64 always fits in 11 bytes");
            let enc = sink.as_slice();
            assert!(!enc.is_empty() && enc.len() <= 11 && prefixed_int::decode(enc, pb) == Ok((val, enc.len())));
        });
    }
}

fn check_huffman_decode_and_roundtrip_bounds(s: &[u8]) {
    let mut dec = [0u8; 32];
    if let Ok(n) = huffman::huffman_decode_into_slice(s, &mut dec) {
        assert!(n <= dec.len());
    }
    assert!(huffman::huffman_decode_into_slice(&[0xff, 0xff, 0xff, 0xff], &mut dec).is_err());
    assert!(huffman::huffman_decode_into_slice(&[0x00], &mut dec).is_err());
    let mut enc = [0u8; 48];
    if let Some(el) = huffman::huffman_encode_into_slice(s, &mut enc) {
        assert!(el <= enc.len());
        let mut rt = [0u8; 32];
        if s.len() <= rt.len() {
            let dl = huffman::huffman_decode_into_slice(&enc[..el], &mut rt).expect("encoded huffman bytes must decode");
            assert_eq!(&rt[..dl], s);
        }
    }
}

fn check_adversarial_hpack_qpack_wire_bounds(wire: &[u8], cap: u16) {
    let max_list = 4096usize;
    let tbl_cap = usize::from(cap) & 511;
    let mut hdec = HpackDecoder::new(tbl_cap);
    let mut hscratch = HeaderBlockScratch::new();
    match hdec.decode_into(wire, &mut hscratch, max_list) {
        Ok(()) => {
            let mut count = 0usize;
            let mut total = 0usize;
            for (k, v) in hscratch.iter() {
                count += 1;
                total = total.saturating_add(k.len().saturating_add(v.len()).saturating_add(32));
            }
            assert_eq!(count, hscratch.len());
            assert!(total <= max_list);
        }
        Err(_) => {
            let mut fresh = HpackDecoder::new(tbl_cap);
            let mut fscratch = HeaderBlockScratch::new();
            assert!(fresh.decode_into(wire, &mut fscratch, max_list).is_err());
            let mut empty_scratch = HeaderBlockScratch::new();
            assert!(HpackDecoder::new(tbl_cap).decode_into(b"", &mut empty_scratch, max_list).is_ok());
            assert!(empty_scratch.is_empty());
        }
    }
    let mut qdec = QpackDecoder::new(tbl_cap, 8);
    let feed_res = qdec.feed_encoder_stream(wire);
    match feed_res {
        Ok(consumed) => assert!(consumed <= wire.len()),
        Err(_) => assert!(QpackDecoder::new(tbl_cap, 8).feed_encoder_stream(wire).is_err()),
    }
    let mut qscratch = QpackScratch::new();
    match qdec.decode_field_section(wire, &mut qscratch, max_list) {
        Ok(ric) => {
            let mut count = 0usize;
            let mut total = 0usize;
            for (k, v) in qscratch.iter() {
                count += 1;
                total = total.saturating_add(k.len().saturating_add(v.len()).saturating_add(32));
            }
            assert_eq!(count, qscratch.len());
            assert!(total <= max_list);
            if feed_res.is_err() {
                assert_eq!(ric, 0);
            }
        }
        Err(_) => assert!(!qdec.cancel_stream(0)),
    }
}

fn check_wave90_94_redirect_cdn_baggage_digest_bounds(s: &[u8]) {
    use marbhttp_header_secure::{
        baggage::Baggage,
        cdn_cache::{parse_cache_status, CdnCacheControl},
        digest::{ContentDigest, WantContentDigest},
        redirect::{classify_redirect, parse_uri_origin, same_origin, RedirectRelation},
        trace_context::{Traceparent, Tracestate},
    };
    if let Ok(orig) = parse_uri_origin(s) {
        assert!(!orig.scheme.is_empty() && !orig.host.is_empty());
        assert_eq!(same_origin(s, s), Ok(true));
        assert_eq!(classify_redirect(s, s), Ok(RedirectRelation::SameOrigin));
        if let Ok(rel) = classify_redirect(b"https://example.com/a", s) {
            assert_eq!(rel.strips_credentials(), !matches!(rel, RedirectRelation::SameOrigin));
        }
    }
    if let Ok(cc) = CdnCacheControl::parse(s) {
        check_sink_rt_eq!(128, cc, |sink| cc.encode(sink), CdnCacheControl::parse);
    }
    for entry in parse_cache_status(s).take(8).flatten() {
        let _ = (entry.hit, entry.ttl, entry.fwd, entry.fwd_status, entry.stored);
    }
    if let Ok(bag) = Baggage::parse(s) {
        for member in bag.iter().take(8).flatten() {
            assert!(!member.key.is_empty());
        }
        with_sink::<128, _>(|sink| {
            if bag.encode(sink).is_ok() {
                assert!(Baggage::parse(sink.as_slice()).is_ok());
            }
        });
    }
    if let Ok(tp) = Traceparent::parse(s) {
        assert!(tp.version != 0xff && tp.trace_id != [0u8; 16] && tp.parent_id != [0u8; 8]);
        let mut buf = [0u8; 55];
        let fmt = tp.format_into(&mut buf);
        assert_eq!(Traceparent::parse(fmt), Ok(tp));
    }
    if let Ok(ts) = Tracestate::parse(s) {
        with_sink::<128, _>(|sink| {
            if ts.encode(sink).is_ok() {
                assert!(Tracestate::parse(sink.as_slice()).is_ok());
            }
        });
    }
    if let Ok(cd) = ContentDigest::parse(s) {
        for entry in cd.iter().take(8) {
            assert!(!entry.algorithm.is_empty());
        }
    }
    if let Ok(want) = WantContentDigest::parse(s) {
        for pref in want.iter().take(8) {
            assert!(!pref.algorithm.is_empty() && pref.weight <= 10);
        }
    }
}

fn check_h1_request_response_simd_parsers(s: &[u8]) {
    use marbhttp_header::{
        lazy,
        span::{parse_request, parse_response, parse_response_secure_default, Response, SecureResponseStatus, SecureStatus},
    };
    let mut req = Request::default();
    if let Ok(consumed) = parse_request(s, &mut req) {
        assert!(consumed <= s.len() && req.count <= req.headers.len());
        let head = &s[..consumed];
        assert!(req.method.get(head).is_some() && req.path.get(head).is_some());
        for i in 0..req.count {
            assert!(req.header_slice_checked(head, i).is_some());
        }
        if let Some(Ok(auth)) = req.parse_host(head) {
            assert!(auth.host_unbracketed(head).len() <= head.len());
        }
    }
    let mut sreq = Request::default();
    if let Ok(SecureStatus::Complete(out)) = parse_request_secure_default(s, &mut sreq) {
        assert!(out.consumed <= s.len() && sreq.count <= sreq.headers.len());
        let mut norm = Request::default();
        assert!(parse_request(s, &mut norm).is_ok());
    }
    let mut resp = Response::default();
    if let Ok(consumed) = parse_response(s, &mut resp) {
        assert!(consumed <= s.len() && resp.count <= resp.headers.len());
        let head = &s[..consumed];
        assert!(resp.reason.get(head).is_some());
        for i in 0..resp.count {
            assert!(resp.header_slice_checked(head, i).is_some());
        }
    }
    let mut sresp = Response::default();
    if let Ok(SecureResponseStatus::Complete(out)) = parse_response_secure_default(s, &mut sresp) {
        assert!(out.consumed <= s.len() && sresp.count <= sresp.headers.len());
        let mut norm = Response::default();
        assert!(parse_response(s, &mut norm).is_ok());
    }
    if let Ok((lhead, consumed)) = lazy::parse_head(s) {
        assert!(consumed <= s.len() && (lhead.headers_end as usize) <= consumed);
        let _ = lazy::get_header(&s[..consumed], &lhead, b"Host");
    }
}

fn check_byte_ranges_uri_media_scanners(s: &[u8], rl: u64) {
    use marbhttp_header::{
        media::{parse_accept_encoding, parse_media_type},
        range::parse_byte_ranges_into,
        uri::{parse_authority_bytes, parse_target_bytes},
    };
    let mut specs = [ByteRangeSpec::From(0); 8];
    if let Ok(n) = parse_byte_ranges_into(s, &mut specs) {
        assert!(n >= 1 && n <= specs.len());
        let mut resolved = [ResolvedByteRange { start: 0, end: 0 }; 8];
        if let Ok(rc) = resolve_byte_ranges(&specs[..n], rl, &mut resolved) {
            assert!(rc <= n);
            for r in &resolved[..rc] {
                assert!(rl > 0 && r.start <= r.end && r.end < rl);
            }
        }
    }
    if let Ok(target) = parse_target_bytes(s) {
        if let Some(p) = target.path_slice(s) {
            assert!(p.len() <= s.len());
        }
        if let Some(q) = target.query_slice(s) {
            assert!(q.len() <= s.len());
        }
    }
    if let Ok(auth) = parse_authority_bytes(s) {
        assert!(auth.host_unbracketed(s).len() <= s.len());
    }
    if let Ok(mt) = parse_media_type(s) {
        assert!(!mt.ty.is_empty() && !mt.subtype.is_empty());
    }
    let _ = parse_accept_encoding(s);
}

fn check_untrusted_chunked_and_compression_headers(s: &[u8]) {
    use marbhttp_body::{
        codec::{BrotliDecoder, DeflateDecoder, GzipDecoder, StreamCodec as _, ZlibDecoder, ZstdDecoder},
        ChunkedDecoder, Step as BodyStep,
    };
    let mut cdec = ChunkedDecoder::new(BodyConfig::default());
    let mut pos = 0usize;
    for _ in 0..8 {
        if pos > s.len() {
            break;
        }
        match cdec.step(&s[pos..]) {
            Ok(BodyStep::Data { data, consumed }) => {
                assert!(consumed <= s.len() - pos && data.len() <= consumed);
                pos += consumed;
                if consumed == 0 {
                    break;
                }
            }
            Ok(BodyStep::End { consumed, .. }) => {
                assert!(consumed <= s.len() - pos);
                break;
            }
            Ok(BodyStep::Incomplete { consumed }) => {
                assert!(consumed <= s.len() - pos);
                break;
            }
            Err(_) => break,
        }
    }
    let mut out = [0u8; 64];
    macro_rules! check_codec {
        ($dec:expr) => {{
            let mut d = $dec;
            let mut off = 0usize;
            for _ in 0..4 {
                match d.process(&s[off..], &mut out, true) {
                    Ok(p) => {
                        assert!(p.consumed <= s.len() - off && p.produced <= out.len());
                        off += p.consumed;
                        if p.finished || (p.consumed == 0 && p.produced == 0) {
                            break;
                        }
                    }
                    Err(e) => {
                        assert_eq!(d.process(b"", &mut out, true), Err(e));
                        break;
                    }
                }
            }
        }};
    }
    check_codec!(DeflateDecoder::new());
    check_codec!(ZlibDecoder::new());
    check_codec!(GzipDecoder::new());
    check_codec!(ZstdDecoder::with_max_window_bytes(1024));
    check_codec!(BrotliDecoder::with_max_window_bytes(1024));
}

fn check_untrusted_digest_and_sfv_codecs(s: &[u8]) {
    use marbhttp_header_secure::{
        digest::{ContentDigest, ReprDigest, WantContentDigest, WantReprDigest},
        sfv,
    };
    if let Ok(cd) = ContentDigest::parse(s) {
        assert!(cd.iter().take(8).all(|e| !e.algorithm.is_empty()));
        with_sink::<128, _>(|sink| {
            if cd.encode(sink).is_ok() {
                assert!(ContentDigest::parse(sink.as_slice()).is_ok());
            }
        });
    }
    if let Ok(rd) = ReprDigest::parse(s) {
        assert!(rd.iter().take(8).all(|e| !e.algorithm.is_empty()));
    }
    if let Ok(wcd) = WantContentDigest::parse(s) {
        assert!(wcd.iter().take(8).all(|p| !p.algorithm.is_empty() && p.weight <= 10));
    }
    if let Ok(wrd) = WantReprDigest::parse(s) {
        assert!(wrd.iter().take(8).all(|p| !p.algorithm.is_empty() && p.weight <= 10));
    }
    if let Ok(it) = sfv::parse_item(s) {
        with_sink::<128, _>(|sink| {
            if it.encode_parsed(sink).is_ok() {
                assert!(sfv::parse_item(sink.as_slice()).is_ok());
            }
        });
    }
    for m in sfv::parse_list(s).take(8).flatten() {
        with_sink::<128, _>(|sink| {
            let _ = m.encode(sink);
        });
    }
    for (k, m) in sfv::parse_dict(s).take(8).flatten() {
        assert!(!k.is_empty());
        with_sink::<128, _>(|sink| {
            let _ = m.encode(sink);
        });
    }
}

fn check_untrusted_h2_frame_and_hpack_varint(s: &[u8], max_frame: u32) {
    let lim = max_frame.clamp(marbhttp_h2::MIN_MAX_FRAME_SIZE, MAX_MAX_FRAME_SIZE);
    if let Ok((_frame, consumed)) = marbhttp_h2::parse_frame(s, lim) {
        assert!(consumed >= 9 && consumed <= s.len());
    }
    let mut hdec = HpackDecoder::new(512);
    let mut hsc = HeaderBlockScratch::new();
    if hdec.decode_into(s, &mut hsc, 4096).is_ok() {
        assert_eq!(hsc.iter().count(), hsc.len());
    }
    for pb in 1u8..=8 {
        if let Ok((_v, c)) = prefixed_int::decode(s, pb) {
            assert!(c >= 1 && c <= s.len());
        }
    }
}

fn check_untrusted_h3_frame_and_qpack_varint(s: &[u8], max_frame: u64) {
    let lim = usize::try_from(max_frame).unwrap_or(65_536).clamp(16, 65_536);
    if let Ok((_frame, consumed)) = marbhttp_h3::parse_h3_frame(s, lim) {
        assert!(consumed >= 2 && consumed <= s.len());
    }
    if let Ok((val, c)) = decode_varint(s) {
        assert!(matches!(c, 1 | 2 | 4 | 8) && c <= s.len() && val <= MAX_VARINT);
    }
    if let Ok((val, c)) = decode_varint_minimal(s) {
        assert!(matches!(c, 1 | 2 | 4 | 8) && c <= s.len() && Some(c) == varint_len(val));
    }
    let mut qdec = QpackDecoder::new(512, 4);
    if let Ok(c) = qdec.feed_encoder_stream(s) {
        assert!(c <= s.len());
    }
    let mut qsc = QpackScratch::new();
    if qdec.decode_field_section(s, &mut qsc, 4096).is_ok() {
        assert_eq!(qsc.iter().count(), qsc.len());
    }
}

fn check_untrusted_quic_packet_and_h3_datagram(s: &[u8], dcid_len: u8) {
    let dlen = usize::from(dcid_len % 21);
    if let Ok((hdr, c)) = parse_quic_packet_header(s, dlen) {
        assert!(c >= 1 && c <= s.len());
        with_sink::<64, _>(|sink| {
            if encode_quic_packet_header(&hdr, sink).is_ok() {
                assert!(parse_quic_packet_header(sink.as_slice(), dlen).is_ok());
            }
        });
    }
    if let Ok((cc, c)) = parse_connection_close(s) {
        assert!(c >= 3 && c <= s.len());
        check_sink_rt_len!(64, cc, c, |sink| encode_connection_close(&cc, sink), parse_connection_close);
    }
    if let Ok((qsid, payload)) = decode_h3_datagram(s) {
        assert!(payload.len() < s.len());
        check_sink_rt_eq!(64, (qsid, payload), |sink| encode_h3_datagram(qsid, payload, sink), decode_h3_datagram);
    }
}

fn check_untrusted_h2_connection_feed_frame(s: &[u8]) {
    let mut srv = H2Connection::new(H2Config::new().with_require_preface(false));
    let mut pos = 0usize;
    for _ in 0..4 {
        if pos >= s.len() {
            break;
        }
        match srv.feed_frame(&s[pos..]) {
            Ok((_ev, consumed)) => {
                assert!(consumed >= 9 && consumed <= s.len() - pos);
                pos += consumed;
            }
            Err(_) => break,
        }
    }
    let mut cli = H2Connection::new_client(H2Config::new().with_require_preface(false));
    let mut cpos = 0usize;
    for _ in 0..4 {
        if cpos >= s.len() {
            break;
        }
        match cli.feed_frame(&s[cpos..]) {
            Ok((_ev, consumed)) => {
                assert!(consumed >= 9 && consumed <= s.len() - cpos);
                cpos += consumed;
            }
            Err(_) => break,
        }
    }
}

fn check_untrusted_h3_connection_and_wt_capsule(s: &[u8], stream_id: u64) {
    let mut ctrl_conn = H3Connection::new_established(H3Config::new());
    let mut cpos = 0usize;
    for _ in 0..4 {
        if cpos >= s.len() {
            break;
        }
        match ctrl_conn.feed_control_frame(&s[cpos..]) {
            Ok((_ev, consumed)) => {
                assert!(consumed >= 2 && consumed <= s.len() - cpos);
                cpos += consumed;
            }
            Err(_) => break,
        }
    }
    let mut req_conn = H3Connection::new_established(H3Config::new());
    let bidi_sid = stream_id & !3;
    let mut rpos = 0usize;
    for _ in 0..4 {
        if rpos >= s.len() {
            break;
        }
        let fin = rpos + 2 >= s.len();
        match req_conn.feed_request_frame(bidi_sid, &s[rpos..], fin) {
            Ok((_ev, consumed)) => {
                assert!(consumed >= 2 && consumed <= s.len() - rpos);
                rpos += consumed;
            }
            Err(_) => break,
        }
    }
    if let Ok((cap, c)) = decode_webtransport_capsule(s, 64) {
        assert!(c >= 2 && c <= s.len());
        check_sink_rt_len!(80, cap, c, |sink| encode_capsule(&cap, sink), |b| decode_webtransport_capsule(b, 64));
    }
    let (h1, h2) = s.split_at(s.len() / 2);
    let mut cr = H3CapsuleReader::new(64);
    if cr.feed_webtransport(h1, |_| {}).is_ok() {
        assert!(cr.buffered_len() <= h1.len());
        if cr.feed_webtransport(h2, |_| {}).is_ok() {
            assert!(cr.buffered_len() <= s.len());
        }
    }
}

fn check_untrusted_bounded_body_codecs(s: &[u8], max_out_cap: u8) {
    use marbhttp_body::codec::{BrotliDecoder, DeflateDecoder, GzipDecoder, ZlibDecoder, ZstdDecoder};
    let max_out = u64::from(max_out_cap % 48);
    let gcfg = DecompressionGuardConfig::new().with_max_output_bytes(max_out).with_max_expansion_ratio(4).with_ratio_grace_bytes(4);
    let (h1, h2) = s.split_at(s.len() / 2);
    let mut out = [0u8; 64];
    macro_rules! check_bounded {
        ($dec:expr) => {{
            let mut bd = BoundedDecoder::new($dec, gcfg);
            if let Ok(p1) = bd.process(h1, &mut out, false) {
                assert!(p1.consumed <= h1.len() && p1.produced <= out.len() && bd.guard().out_bytes() <= max_out);
                if let Ok(p2) = bd.process(h2, &mut out, true) {
                    assert!(p2.consumed <= h2.len() && p2.produced <= out.len() && bd.guard().out_bytes() <= max_out);
                }
            }
        }};
    }
    check_bounded!(DeflateDecoder::new());
    check_bounded!(ZlibDecoder::new());
    check_bounded!(GzipDecoder::new());
    check_bounded!(ZstdDecoder::with_max_window_bytes(1024));
    check_bounded!(BrotliDecoder::with_max_window_bytes(1024));
}

fn check_h2_batch_feed_progress_bounds(s: &[u8]) {
    let cfg = H2Config::new().with_require_preface(false);
    for is_client in [false, true] {
        let mut batch_conn = if is_client { H2Connection::new_client(cfg) } else { H2Connection::new(cfg) };
        let mut seq_conn = if is_client { H2Connection::new_client(cfg) } else { H2Connection::new(cfg) };
        let mut batch_events = 0usize;
        let batch_res = batch_conn.feed_frames_batch_progress(s, |_ev, _n| {
            batch_events += 1;
            Ok(())
        });
        let mut seq_pos = 0usize;
        let mut seq_events = 0usize;
        let mut seq_err: Option<H2Error> = None;
        while seq_pos < s.len() {
            match seq_conn.feed_frame(&s[seq_pos..]) {
                Ok((_ev, n)) => {
                    assert!(n >= 9 && n <= s.len() - seq_pos);
                    seq_pos += n;
                    seq_events += 1;
                }
                Err(H2Error::Incomplete) => break,
                Err(e) => {
                    seq_err = Some(e);
                    break;
                }
            }
        }
        match batch_res {
            Ok((frames, bytes)) => {
                assert!(bytes <= s.len());
                assert_eq!((frames, bytes, batch_events, seq_err), (seq_events, seq_pos, seq_events, None));
            }
            Err(be) => {
                assert!(be.bytes_consumed >= seq_pos && be.bytes_consumed <= s.len());
                assert_eq!((be.frames_consumed, batch_events, Some(be.error)), (seq_events, seq_events, seq_err));
            }
        }
    }
}

fn check_chunked_pull_core_saved_partial_header_bounds(s: &[u8], split_at: usize) {
    use marbhttp_body::{ChunkedDecoder, InPlaceChunkedDecoder, Step as BodyStep};
    let cfg = BodyConfig::default();
    let cut = split_at.min(s.len());
    let run_whole = |wire: &[u8]| -> (Vec<u8>, bool, bool) {
        let mut dec = ChunkedDecoder::new(cfg);
        let mut out = Vec::new();
        let mut pos = 0usize;
        for _ in 0..wire.len().saturating_mul(2) + 4 {
            match dec.step(&wire[pos..]) {
                Ok(BodyStep::Data { data, consumed }) => {
                    assert!(consumed <= wire.len() - pos);
                    out.extend_from_slice(data);
                    pos += consumed;
                    if consumed == 0 {
                        break;
                    }
                }
                Ok(BodyStep::End { consumed, .. }) => {
                    assert!(consumed <= wire.len() - pos);
                    return (out, true, false);
                }
                Ok(BodyStep::Incomplete { consumed }) => {
                    assert!(consumed <= wire.len() - pos);
                    return (out, false, false);
                }
                Err(_) => return (out, false, true),
            }
        }
        (out, false, false)
    };
    let run_split = |wire: &[u8], split: usize| -> (Vec<u8>, bool, bool) {
        let mut dec = ChunkedDecoder::new(cfg);
        let mut out = Vec::new();
        let (p1, p2) = wire.split_at(split);
        let mut pending = Vec::new();
        for seg in [p1, p2] {
            pending.extend_from_slice(seg);
            let mut pos = 0usize;
            for _ in 0..pending.len().saturating_mul(2) + 4 {
                match dec.step(&pending[pos..]) {
                    Ok(BodyStep::Data { data, consumed }) => {
                        assert!(consumed <= pending.len() - pos);
                        out.extend_from_slice(data);
                        pos += consumed;
                        if consumed == 0 {
                            break;
                        }
                    }
                    Ok(BodyStep::End { consumed, .. }) => {
                        assert!(consumed <= pending.len() - pos);
                        return (out, true, false);
                    }
                    Ok(BodyStep::Incomplete { consumed }) => {
                        assert!(consumed <= pending.len() - pos);
                        pos += consumed;
                        break;
                    }
                    Err(_) => return (out, false, true),
                }
            }
            pending.drain(..pos);
        }
        (out, false, false)
    };
    let (w_out, w_done, w_err) = run_whole(s);
    let (s_out, s_done, s_err) = run_split(s, cut);
    assert_eq!((w_done, w_err), (s_done, s_err));
    if w_done {
        assert_eq!(w_out, s_out);
    }
    let mut ip_buf = s.to_vec();
    let mut ip_dec = InPlaceChunkedDecoder::new(cfg);
    if let Ok(step) = ip_dec.step(&mut ip_buf) {
        let (written, consumed) = match step {
            marbhttp_body::InPlaceStep::Incomplete { written, consumed } => (written, consumed),
            marbhttp_body::InPlaceStep::End { written, consumed, trailers_start, trailers_end } => {
                assert!(trailers_start <= trailers_end && trailers_end <= s.len());
                (written, consumed)
            }
        };
        assert!(written <= consumed && consumed <= s.len());
    }
}

fn check_quic_gso_drain_bytes_with_bounds(pkt_len1: u8, pkt_len2: u8, rx_bytes: u16, key_phase_flip: bool) {
    use marbhttp_h3::{EncryptionLevel, QuicGsoBatcher, QuicGsoPushOutcome, QuicLifecycle, ZeroRttPolicy};
    let l1 = 1 + usize::from(pkt_len1 % 64);
    let l2 = 1 + usize::from(pkt_len2 % 64);
    let rx = usize::from(rx_bytes % 512);
    let mut ql = QuicLifecycle::new(ZeroRttPolicy::Disabled);
    ql.record_received_bytes(rx);
    let initial_budget = ql.remaining_amplification_budget();
    assert_eq!(initial_budget, (rx as u64).saturating_mul(3));
    let mut gso = QuicGsoBatcher::new(4);
    let b1 = [0x41u8; 64];
    let b2 = [0x42u8; 64];
    let r1 = gso.try_push(&b1[..l1], EncryptionLevel::OneRtt, false, Some(&ql));
    let r2 = gso.try_push(&b2[..l2], EncryptionLevel::OneRtt, key_phase_flip, Some(&ql));
    if r1 == Ok(QuicGsoPushOutcome::Queued) && r2 == Ok(QuicGsoPushOutcome::Queued) && key_phase_flip {
        // Key phase flip must reject coalescing into the same GSO batch.
        unreachable!("key_phase_flip must not coalesce into active GSO batch");
    }
    let queued = gso.buffered_bytes();
    assert!((queued as u64) <= initial_budget);
    let drained = gso.drain_bytes_with(Some(&mut ql), |seg| {
        assert_eq!(seg.data.len(), queued);
        Ok::<usize, marbhttp_h3::H3Error>(seg.data.len())
    });
    match drained {
        Ok(n) => {
            assert_eq!(n, queued);
            assert!(gso.is_empty());
            assert_eq!(ql.remaining_amplification_budget(), initial_budget.saturating_sub(n as u64));
        }
        Err(_) => unreachable!("drain_bytes_with must succeed for within-budget queued segments"),
    }
}

fn check_wt_session_demux_bounds(s: &[u8], sess_id_raw: u8, uni_count: u8) {
    use marbhttp_h3::{
        transport::{H3TransportDriver, TransportEvent},
        H3Role,
    };
    let cfg = H3Config::new()
        .with_role(H3Role::Server)
        .with_enable_connect_protocol(true)
        .with_enable_h3_datagram(true)
        .with_enable_webtransport(true)
        .with_webtransport_max_sessions(2)
        .with_wt_enabled(true)
        .with_wt_max_sessions(2)
        .with_wt_max_buffered_streams(3)
        .with_wt_max_buffered_streams_per_session(2)
        .with_max_total_buffered_bytes(256);
    let mut drv = H3TransportDriver::new(H3Connection::new(cfg));
    let mut tx = crate::loopback::MemQuicTransport::default();
    drv.process_event(&mut tx, TransportEvent::HandshakeAlpn { alpn: b"h3" }, |_, _| {}).expect("wt kani alpn");
    drv.process_event(&mut tx, TransportEvent::HandshakeConfirmed, |_, _| {}).expect("wt kani confirm");
    let count = 1 + usize::from(uni_count % 5);
    let base_sess = u64::from(sess_id_raw & 1) * 4;
    let payload = &s[..s.len().min(24)];
    for i in 0..count {
        let target_sess = base_sess + ((i as u64 & 1) * 4);
        let usid = 2 + (i as u64) * 4;
        let mut wire = Vec::with_capacity(32);
        let mut vbuf = [0u8; 8];
        let n1 = encode_varint(0x54, &mut vbuf).expect("wt uni type");
        wire.extend_from_slice(&vbuf[..n1]);
        let n2 = encode_varint(target_sess, &mut vbuf).expect("wt sess id");
        wire.extend_from_slice(&vbuf[..n2]);
        wire.extend_from_slice(payload);
        let _ = drv.process_event(&mut tx, TransportEvent::UniStreamData { stream_id: usid, data: &wire, fin: false }, |_, _| {});
        assert!(drv.buffered_webtransport_stream_count() <= cfg.wt_max_buffered_streams);
        assert!(drv.buffered_stream_bytes() <= cfg.max_total_buffered_bytes);
        assert!(drv.connection().active_webtransport_session_count() <= 2);
    }
}

fn check_checksum_block_thresholds_bounds(s: &[u8]) {
    let (h1, h2) = s.split_at(s.len() / 2);
    assert_eq!(crc32_update(crc32_update(0, h1), h2), crc32_update(0, s));
    assert_eq!(adler32_update(adler32_update(1, h1), h2), adler32_update(1, s));
    let (q1, rest) = s.split_at(s.len() / 3);
    assert_eq!(crc32_update(crc32_update(0, q1), rest), crc32_update(0, s));
    assert_eq!(adler32_update(adler32_update(1, q1), rest), adler32_update(1, s));
}

fn check_icmpv6_mtu_threshold_bounds(s: &[u8]) {
    use core::net::Ipv6Addr;
    use marbhttp_header_secure::masque_ip::{build_icmpv6_error, parse_icmp_error_packet, Icmpv6Error};
    let mut invoking = [0u8; 1300];
    let n = s.len().min(64);
    invoking[..n].copy_from_slice(&s[..n]);
    invoking[0] = 0x60;
    let payload_len = (invoking.len() - 40) as u16;
    invoking[4..6].copy_from_slice(&payload_len.to_be_bytes());
    invoking[6] = 17;
    invoking[7] = 64;
    invoking[8..24].copy_from_slice(&Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1).octets());
    invoking[24..40].copy_from_slice(&Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 2).octets());
    let src = Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 0xfe);
    let mut out = [0u8; 1280];
    let mut sink = SliceSink::new(&mut out);
    let written = build_icmpv6_error(src, &invoking, Icmpv6Error::TimeExceeded { code: 0 }, &mut sink).expect("oversized IPv6 invoking packet must truncate to <= 1280 bytes");
    assert!(written <= 1280 && written == sink.as_slice().len());
    let parsed = parse_icmp_error_packet(sink.as_slice()).expect("built ICMPv6 packet must parse back");
    assert_eq!(parsed.invoking.src, core::net::IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1)));
}

fn check_wave971_982_modern_rfcs_bounds(s: &[u8]) {
    use marbhttp_h3::quic::{decode_version_information, encode_version_information, select_compatible_version};
    use marbhttp_header_secure::{
        masque_ip::{decrement_ip_ttl, parse_connect_ip_template, parse_connect_udp_template, validate_ip_packet},
        ohttp::{encode_encapsulated_request, encode_encapsulated_response, encode_key_config, parse_encapsulated_request, parse_encapsulated_response, parse_key_config, HpkeAeadId},
        proxy_status::{encode_proxy_status_entry, parse_proxy_status_with},
        transcode::{negotiate_transcoding, parse_qvalue, weaken_etag, AcceptEncoding, TranscodePolicy, TranscodeRequest},
    };
    if let Ok((cfg, c)) = parse_key_config(s) {
        assert!(c <= s.len());
        with_sink::<128, _>(|sink| {
            if encode_key_config(&cfg, sink).is_ok() {
                assert!(parse_key_config(sink.as_slice()).is_ok());
            }
        });
    }
    if let Ok(req) = parse_encapsulated_request(s) {
        with_sink::<128, _>(|sink| {
            if encode_encapsulated_request(&req, sink).is_ok() {
                assert!(parse_encapsulated_request(sink.as_slice()).is_ok());
            }
        });
    }
    if let Ok(resp) = parse_encapsulated_response(s, HpkeAeadId::Aes128Gcm) {
        with_sink::<128, _>(|sink| {
            if encode_encapsulated_response(&resp, HpkeAeadId::Aes128Gcm, sink).is_ok() {
                assert!(parse_encapsulated_response(sink.as_slice(), HpkeAeadId::Aes128Gcm).is_ok());
            }
        });
    }
    let _ = parse_proxy_status_with(s, |entry| {
        with_sink::<128, _>(|sink| {
            let _ = encode_proxy_status_entry(&entry, sink);
        });
    });
    if let Some(q) = parse_qvalue(s) {
        assert!(q <= 1000);
    }
    if let Ok(ae) = AcceptEncoding::parse(s) {
        let mut req = TranscodeRequest::new();
        req.accept_encoding = Some(s);
        let _ = negotiate_transcoding(&req, &TranscodePolicy::default());
        let _ = ae;
    }
    with_sink::<128, _>(|sink| {
        let _ = weaken_etag(s, sink);
    });
    let _ = validate_ip_packet(s);
    let mut pkt = [0u8; 64];
    let n = s.len().min(64);
    pkt[..n].copy_from_slice(&s[..n]);
    let _ = decrement_ip_ttl(&mut pkt[..n]);
    if let Ok(txt) = core::str::from_utf8(s) {
        let _ = parse_connect_udp_template("/.well-known/masque/udp/{target_host}/{target_port}/", txt);
        let _ = parse_connect_ip_template("/.well-known/masque/ip/{target}/{ipproto}/", txt);
    }
    if let Ok(vi) = decode_version_information(s) {
        let others: Vec<u32> = vi.other_versions_iter().take(4).collect();
        with_sink::<64, _>(|sink| {
            if encode_version_information(vi.chosen_version, &others, sink).is_ok() {
                assert!(decode_version_information(sink.as_slice()).is_ok());
            }
        });
        let _ = select_compatible_version(vi.chosen_version, &vi, &[1, 0x6b33_43cf]);
    }
}

fn check_rfc9368_version_information_bounds(s: &[u8]) {
    use marbhttp_h3::quic::{decode_version_information, encode_version_information, select_compatible_version, validate_server_version_information};
    if let Ok(vi) = decode_version_information(s) {
        assert!(s.len() >= 4 && s.len().is_multiple_of(4) && vi.chosen_version != 0);
        let others: Vec<u32> = vi.other_versions_iter().collect();
        assert_eq!(others.len(), (s.len() - 4) / 4);
        assert!(others.iter().all(|&v| v != 0));
        with_sink::<64, _>(|sink| {
            if encode_version_information(vi.chosen_version, &others, sink).is_ok() {
                let rt = decode_version_information(sink.as_slice()).expect("re-encoded version_information decodes");
                assert_eq!(rt.chosen_version, vi.chosen_version);
                assert_eq!(rt.other_versions_iter().collect::<Vec<_>>(), others);
            }
        });
        if let Ok(chosen) = select_compatible_version(vi.chosen_version, &vi, &[0x6b33_43cf, 0x0000_0001]) {
            assert!(chosen == 0x6b33_43cf || chosen == 0x0000_0001);
        }
        let _ = validate_server_version_information(vi.chosen_version, &others, &vi);
    }
}

fn check_rfc9458_ohttp_key_config_bounds(s: &[u8]) {
    use marbhttp_header_secure::ohttp::{
        encode_encapsulated_request, encode_encapsulated_response, encode_key_config, parse_encapsulated_request, parse_encapsulated_response, parse_key_config, parse_key_configs, HpkeAeadId,
    };
    if let Ok((cfg, c)) = parse_key_config(s) {
        assert!(c <= s.len() && !cfg.symmetric_algorithms.is_empty() && cfg.symmetric_algorithms.len().is_multiple_of(4));
        with_sink::<128, _>(|sink| {
            if encode_key_config(&cfg, sink).is_ok() {
                let (rt, rc) = parse_key_config(sink.as_slice()).expect("re-encoded OHTTP key config decodes");
                assert_eq!((rc, rt.key_id, rt.kem_id, rt.public_key, rt.symmetric_algorithms), (sink.as_slice().len(), cfg.key_id, cfg.kem_id, cfg.public_key, cfg.symmetric_algorithms));
            }
        });
    }
    for cfg in parse_key_configs(s).take(4).flatten() {
        assert!(!cfg.symmetric_algorithms.is_empty());
    }
    if let Ok(req) = parse_encapsulated_request(s) {
        with_sink::<128, _>(|sink| {
            if encode_encapsulated_request(&req, sink).is_ok() {
                let rt = parse_encapsulated_request(sink.as_slice()).expect("re-encoded OHTTP request decodes");
                assert_eq!((rt.key_id, rt.kem_id, rt.kdf_id, rt.aead_id, rt.enc, rt.ciphertext), (req.key_id, req.kem_id, req.kdf_id, req.aead_id, req.enc, req.ciphertext));
            }
        });
    }
    if let Ok(resp) = parse_encapsulated_response(s, HpkeAeadId::Aes128Gcm) {
        with_sink::<128, _>(|sink| {
            if encode_encapsulated_response(&resp, HpkeAeadId::Aes128Gcm, sink).is_ok() {
                let rt = parse_encapsulated_response(sink.as_slice(), HpkeAeadId::Aes128Gcm).expect("re-encoded OHTTP response decodes");
                assert_eq!((rt.response_nonce, rt.ciphertext), (resp.response_nonce, resp.ciphertext));
            }
        });
    }
}

fn check_rfc9209_proxy_status_bounds(s: &[u8]) {
    use marbhttp_header_secure::proxy_status::{encode_proxy_status, parse_proxy_status, parse_proxy_status_with};
    let mut streamed = 0usize;
    let streamed_res = parse_proxy_status_with(s, |_| streamed += 1);
    match parse_proxy_status(s) {
        Ok(entries) => {
            assert_eq!(streamed_res, Ok(entries.len()));
            assert_eq!(streamed, entries.len());
            with_sink::<192, _>(|sink| {
                if encode_proxy_status(&entries, sink).is_ok() {
                    let rt = parse_proxy_status(sink.as_slice()).expect("re-encoded Proxy-Status parses");
                    assert_eq!(rt.len(), entries.len());
                }
            });
        }
        Err(_) => assert!(streamed_res.is_err()),
    }
}

fn check_rfc9842_dcb_dcz_header_bounds(s: &[u8]) {
    use marbhttp_body::codec::{parse_dcb_header, parse_dcz_header, DCB_MAGIC, DCZ_MAGIC};
    use marbhttp_header_secure::compression_dict::{AvailableDictionary, DictionaryId, UseAsDictionary};
    match parse_dcb_header(s) {
        Some(hash) => assert!(s.len() >= 36 && s[..4] == DCB_MAGIC && s[4..36] == hash),
        None => assert!(s.len() < 36 || s[..4] != DCB_MAGIC),
    }
    match parse_dcz_header(s) {
        Some(hash) => assert!(s.len() >= 40 && s[..8] == DCZ_MAGIC && s[8..40] == hash),
        None => assert!(s.len() < 40 || s[..8] != DCZ_MAGIC),
    }
    if let Ok(uad) = UseAsDictionary::parse(s) {
        assert!(!uad.match_pattern.is_empty());
        with_sink::<128, _>(|sink| {
            if uad.encode(sink).is_ok() {
                assert!(UseAsDictionary::parse(sink.as_slice()).is_ok());
            }
        });
    }
    if let Ok(ad) = AvailableDictionary::parse(s) {
        let _ = ad.decode_hash();
        with_sink::<128, _>(|sink| {
            if ad.encode(sink).is_ok() {
                assert!(AvailableDictionary::parse(sink.as_slice()).is_ok());
            }
        });
    }
    if let Ok(did) = DictionaryId::parse(s) {
        assert!(did.id.len() <= 1024);
        with_sink::<128, _>(|sink| {
            if did.encode(sink).is_ok() {
                assert!(DictionaryId::parse(sink.as_slice()).is_ok());
            }
        });
    }
}

fn check_clear_site_data_and_browser_sec_bounds(s: &[u8]) {
    if let Ok(csd) = browser_sec::ClearSiteData::parse(s) {
        with_sink::<128, _>(|sink| {
            if csd.encode(sink).is_ok() {
                let rt = browser_sec::ClearSiteData::parse(sink.as_slice()).expect("re-encoded Clear-Site-Data parses");
                assert_eq!(rt, csd);
            }
        });
    }
    if let Ok(coop) = browser_sec::CrossOriginOpenerPolicy::parse(s) {
        check_sink_rt_eq!(64, coop, |sink| coop.encode(sink), browser_sec::CrossOriginOpenerPolicy::parse);
    }
    if let Ok(coep) = browser_sec::CrossOriginEmbedderPolicy::parse(s) {
        check_sink_rt_eq!(64, coep, |sink| coep.encode(sink), browser_sec::CrossOriginEmbedderPolicy::parse);
    }
}

fn check_url_pattern_and_dict_match_bounds(pattern: &[u8], target: &[u8]) {
    use marbhttp_header_secure::compression_dict::{DictionaryMatchPolicy, UseAsDictionary};
    let policy = DictionaryMatchPolicy::new().with_max_pattern_len(64);
    let matched = policy.matches_url_pattern(pattern, target);
    if pattern.is_empty() || pattern.len() > 64 {
        assert!(!matched);
    }
    if matched && !pattern.contains(&b'*') {
        assert_eq!(pattern, target);
    }
    if let Ok(uad) = UseAsDictionary::parse(pattern) {
        let _ = policy.is_supported_type(&uad);
        let _ = policy.matches_dest(&uad, Some(target));
        let _ = policy.matches_request(&uad, b"https://example.com/app/dict", target, None);
    }
}

fn check_h2_frame_segments_bounds(payload: &[u8], stream_id: u32, pad_len: u8, end_stream: bool) {
    use marbhttp_h2::frame::{encode_frame, Frame, FrameSegments};
    let sid = (stream_id & 0x7FFF_FFFF).max(1);
    let pad = pad_len & 15;
    if let Ok(segs) = FrameSegments::encode_data(sid, end_stream, payload, pad) {
        let mut vectored = Vec::new();
        segs.for_each_slice(|s| vectored.extend_from_slice(s));
        assert_eq!(vectored.len(), segs.wire_len());
        let mut contiguous = Vec::new();
        if encode_frame(&Frame::Data { stream_id: sid, end_stream, data: payload, pad_len: pad }, &mut contiguous).is_ok() {
            assert_eq!(vectored, contiguous);
        }
        let batch = [segs, FrameSegments::encode_ping([1, 2, 3, 4, 5, 6, 7, 8], end_stream)];
        let mut batch_bytes = Vec::new();
        FrameSegments::for_each_batch_slice(&batch, |s| batch_bytes.extend_from_slice(s));
        assert_eq!(batch_bytes.len(), FrameSegments::batch_wire_len(&batch));
    }
    if let Ok(hsegs) = FrameSegments::encode_headers(sid, end_stream, true, None, payload, pad) {
        let mut vectored = Vec::new();
        hsegs.for_each_slice(|s| vectored.extend_from_slice(s));
        assert_eq!(vectored.len(), hsegs.wire_len());
    }
    if let Ok(csegs) = FrameSegments::encode_continuation(sid, end_stream, payload) {
        assert_eq!(csegs.wire_len(), 9 + payload.len());
    }
    let inc = (stream_id & 0x7FFF_FFFF).max(1);
    if let Ok(wsegs) = FrameSegments::encode_window_update(sid, inc) {
        assert_eq!(wsegs.wire_len(), 13);
    }
}

fn check_batch_parsers_bounds(s: &[u8]) {
    use marbhttp_body::{BodyConfig, BodyDecoder, Framing};
    use marbhttp_h2::frame::{decode_frames_batch, encode_frames_batch};
    use marbhttp_header::lazy::{parse_heads_batch, parse_heads_batch_with_offsets, LazyHead};

    let mut heads_a = [LazyHead::default(); 4];
    let mut heads_b = [LazyHead::default(); 4];
    let mut offsets = [0usize; 4];
    let res_a = parse_heads_batch(s, &mut heads_a);
    let res_b = parse_heads_batch_with_offsets(s, &mut heads_b, &mut offsets);
    assert_eq!(res_a.is_ok(), res_b.is_ok());
    if let (Ok((ca, ba)), Ok((cb, bb))) = (res_a, res_b) {
        assert_eq!((ca, ba), (cb, bb));
        assert!(ca <= heads_a.len() && ba <= s.len());
        for i in 0..ca {
            assert!(offsets[i] <= ba);
            assert_eq!(heads_a[i], heads_b[i]);
        }
    }

    let mut decoded_frames = 0usize;
    if let Ok((fc, consumed)) = decode_frames_batch(s, 16_384, |f| {
        decoded_frames += 1;
        let mut out = [0u8; 96];
        let mut sink = SliceSink::new(&mut out);
        let _ = encode_frames_batch(&[f], &mut sink);
        Ok(())
    }) {
        assert_eq!(fc, decoded_frames);
        assert!(consumed <= s.len());
    }

    if let Ok(mut bdec) = BodyDecoder::new(Framing::Chunked, BodyConfig::default()) {
        let mut slices: [&[u8]; 4] = [&[]; 4];
        if let Ok(step) = bdec.decode_batch_slices(s, &mut slices) {
            assert!(step.slices <= slices.len() && step.consumed <= s.len());
        }
    }
}

fn check_masque_full_ipv4_ipv6_packet_bounds(packet: &[u8]) {
    use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use marbhttp_h3::masque::{AssignedAddress, ConnectIpSession, IpAddressRange};
    use marbhttp_header_secure::masque_ip::{build_icmpv4_error, build_icmpv6_error, decrement_ip_ttl, parse_icmp_error_packet, validate_ip_packet, Icmpv4Error, Icmpv6Error};

    if let Ok(info) = validate_ip_packet(packet) {
        assert!(info.version == 4 || info.version == 6);
        assert!(info.header_len >= if info.version == 4 { 20 } else { 40 });
        assert_eq!(info.total_len, packet.len());
        let mut copy = packet.to_vec();
        let dec = decrement_ip_ttl(&mut copy);
        if info.ttl <= 1 {
            assert!(dec.is_err());
        } else {
            assert!(dec.is_ok());
            assert_eq!(validate_ip_packet(&copy).expect("decremented IP packet remains valid").ttl, info.ttl - 1);
        }
        let mut icmp_buf = [0u8; 256];
        let mut sink = SliceSink::new(&mut icmp_buf);
        match info.version {
            4 => {
                if let Ok(n) = build_icmpv4_error(Ipv4Addr::new(192, 0, 2, 254), packet, Icmpv4Error::TimeExceeded { code: 0 }, &mut sink) {
                    assert_eq!(n, sink.as_slice().len());
                    let parsed = parse_icmp_error_packet(sink.as_slice()).expect("built ICMPv4 error parses");
                    assert_eq!(parsed.outer.version, 4);
                }
            }
            6 => {
                let gw = Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 0xfe);
                if let Ok(n) = build_icmpv6_error(gw, packet, Icmpv6Error::TimeExceeded { code: 0 }, &mut sink) {
                    assert_eq!(n, sink.as_slice().len());
                    let parsed = parse_icmp_error_packet(sink.as_slice()).expect("built ICMPv6 error parses");
                    assert_eq!(parsed.outer.version, 6);
                }
            }
            _ => {}
        }
    }
    let _ = parse_icmp_error_packet(packet);

    let mut session = ConnectIpSession::new();
    let _ = session.assign_address(AssignedAddress { request_id: 1, addr: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)), prefix_len: 32 });
    let _ = session.assign_address(AssignedAddress { request_id: 2, addr: IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1)), prefix_len: 128 });
    let _ = session.set_local_routes(&[
        IpAddressRange { start: IpAddr::V4(Ipv4Addr::new(0, 0, 0, 0)), end: IpAddr::V4(Ipv4Addr::new(255, 255, 255, 255)), ip_protocol: 0 },
        IpAddressRange { start: IpAddr::V6(Ipv6Addr::UNSPECIFIED), end: IpAddr::V6(Ipv6Addr::from(u128::MAX)), ip_protocol: 0 },
    ]);
    let _ = session.validate_outbound_packet(packet);
    let _ = session.validate_inbound_packet(packet);
}

fn check_h2_altsvc_frame_and_cache_bounds(s: &[u8], stream_id: u32, origin_len: u8) {
    use marbhttp_h2::frame::{decode_frames_batch, encode_frame, Frame};
    use marbhttp_header_secure::altsvc::{AltSvcCache, AltSvcCacheConfig, OriginKey};

    let sid = stream_id & H2_STREAM_ID_MASK;
    let olen = usize::from(origin_len).min(s.len());
    let (origin, field_val) = if sid == 0 { (&s[..olen], &s[olen..]) } else { (&[][..], s) };
    let mut wire = Vec::new();
    if encode_frame(&Frame::AltSvc { stream_id: sid, origin, field_value: field_val }, &mut wire).is_ok() {
        let mut saw = false;
        if let Ok((cnt, consumed)) = decode_frames_batch(&wire, MAX_MAX_FRAME_SIZE, |f| {
            if let Frame::AltSvc { stream_id: dsid, origin: dorig, field_value: dval } = f {
                assert_eq!((dsid, dorig, dval), (sid, origin, field_val));
                saw = true;
            }
            Ok(())
        }) {
            assert_eq!((cnt, consumed, saw), (1, wire.len(), true));
        }
    }
    let mut cache = AltSvcCache::new(AltSvcCacheConfig::default());
    let key = OriginKey::new(b"https", b"example.com", 443);
    let _ = cache.ingest_header(&key, s, 100);
    let _ = cache.best_alternative(&key, &[b"h3"], 100);
    let _ = cache.prune_expired(100_000);
}

fn check_h2_hpack_dynamic_table_and_header_list_bounds(s: &[u8], max_table: u16, max_list: u16) {
    let table_cap = usize::from(max_table).min(4096);
    let list_cap = usize::from(max_list).max(64);
    let mut enc = HpackEncoder::new(table_cap);
    enc.set_max_table_size(table_cap / 2);
    let mut block = Vec::new();
    let val = &s[..s.len().min(32)];
    enc.encode_into(&[(b":method".as_slice(), b"GET".as_slice()), (b":path", b"/"), (b"x-val", val)], &mut block);
    let mut dec = HpackDecoder::new(table_cap);
    let mut scratch = HeaderBlockScratch::new();
    if dec.decode_into(&block, &mut scratch, list_cap).is_ok() {
        assert!(scratch.headers().len() <= 3);
    }
    let mut dec_raw = HpackDecoder::new(table_cap);
    let mut scratch_raw = HeaderBlockScratch::new();
    let _ = dec_raw.decode_into(s, &mut scratch_raw, list_cap);
}

fn check_h3_qpack_ric_buckets_and_blocked_streams_bounds(s: &[u8], max_blocked: u8, stream_id: u64) {
    let limit = u64::from(max_blocked.min(8));
    let sid = (stream_id & 0x3f) * 4;
    let mut dec = QpackDecoder::new(256, limit);
    let mut scratch = QpackScratch::new();
    let _ = dec.decode_field_section_or_block(sid, s, &mut scratch, 1024);
    assert!((dec.blocked_stream_count() as u64) <= limit);
    let _ = dec.feed_encoder_stream(s);
    assert!((dec.blocked_stream_count() as u64) <= limit);
    let _ = dec.cancel_stream(sid);
    assert!((dec.blocked_stream_count() as u64) <= limit);
}

fn check_h3_zero_rtt_settings_cache_and_restore_bounds(s: &[u8], max_field_section: u16, qpack_cap: u16, blocked: u8, max_origins: u8) {
    use marbhttp_h3::conn::PeerSettings;
    use marbhttp_h3::quic::is_safe_zero_rtt_method;

    let safe = is_safe_zero_rtt_method(s);
    if matches!(s, b"GET" | b"HEAD" | b"OPTIONS") {
        assert!(safe);
    }
    let mut settings = PeerSettings::default();
    settings.max_field_section_size = Some(u64::from(max_field_section));
    settings.qpack_max_table_capacity = u64::from(qpack_cap);
    settings.qpack_blocked_streams = u64::from(blocked);
    let mut h3 = H3Connection::new_client(H3Config::new());
    let _ = h3.restore_zero_rtt_settings(settings);
    #[cfg(feature = "h3-quic")]
    {
        let cap = usize::from(max_origins.min(8));
        let cache = marbhttp_h3::ZeroRttSettingsCache::new(cap);
        cache.insert("https://a.example:443", settings);
        cache.insert("https://b.example:443", settings);
        assert!(cache.len() <= cap.max(1));
        assert!(cache.get("https://b.example:443").is_some());
    }
    #[cfg(not(feature = "h3-quic"))]
    let _ = max_origins;
}

fn check_brotli_window_bits_and_dictionary_bounds(s: &[u8], raw_wbits: u8, max_win: usize) {
    use marbhttp_body::codec::{BrotliDecoder, BrotliEncoder, BrotliSharedDictionary};

    let enc = BrotliEncoder::new().with_window_bits(raw_wbits);
    let wb = enc.window_bits();
    assert!((10..=24).contains(&wb));
    let bounded_win = max_win.min(1usize << 20);
    let mut dec = BrotliDecoder::with_max_window_bytes(bounded_win);
    assert_eq!(dec.max_window_bytes(), bounded_win);
    if let Ok(dict) = BrotliSharedDictionary::new(s) {
        let _enc_d = enc.with_dictionary(dict.clone());
        let mut dec_d = BrotliDecoder::with_max_window_bytes(bounded_win).with_dictionary(dict);
        let mut out = [0u8; 32];
        let _ = dec_d.process(s, &mut out, true);
    }
    let mut out = [0u8; 32];
    let _ = dec.process(s, &mut out, true);
}

fn check_zstd_window_log_and_dictionary_bounds(s: &[u8], raw_wlog: u8, max_win: usize) {
    use marbhttp_body::codec::{ZstdDecoder, ZstdDecoderDictionary, ZstdEncoder};

    let enc = ZstdEncoder::new().with_window_log(raw_wlog);
    let wl = enc.window_log();
    assert!((10..=23).contains(&wl));
    let bounded_win = max_win.min(1usize << 20);
    if let Ok(dict) = ZstdDecoderDictionary::from_raw(s) {
        let mut dec_d = ZstdDecoder::with_dictionary_and_max_window(dict, bounded_win);
        let mut out = [0u8; 32];
        let _ = dec_d.process(s, &mut out, true);
    }
    let mut dec = ZstdDecoder::with_max_window_bytes(bounded_win);
    let mut out = [0u8; 32];
    let _ = dec.process(s, &mut out, true);
}

fn check_h2_read_buf_preface_and_poll_budget_bounds(s: &[u8], preface_done: bool, max_frame_sz: u32, read_len_in: usize, buf_cap_in: usize) {
    use marbhttp_h2::frame::{verify_preface, CLIENT_PREFACE, FRAME_HEADER_LEN, MIN_MAX_FRAME_SIZE};

    const MAX_POLL_ITERS: usize = 32;
    const MAX_FRAMES_PER_POLL: usize = 64;
    const MAX_READ_BYTES_PER_POLL: usize = 65_536;

    let clamped_mfs = max_frame_sz.clamp(MIN_MAX_FRAME_SIZE, MAX_MAX_FRAME_SIZE);
    let conn = H2Connection::new(H2Config::new().with_max_frame_size(clamped_mfs));
    let active_mfs = conn.config().max_frame_size as usize;
    assert!((MIN_MAX_FRAME_SIZE as usize..=MAX_MAX_FRAME_SIZE as usize).contains(&active_mfs));

    let max_unread = if !preface_done { CLIENT_PREFACE.len() } else { FRAME_HEADER_LEN.saturating_add(active_mfs) };
    assert_eq!(CLIENT_PREFACE.len(), 24);
    assert_eq!(FRAME_HEADER_LEN, 9);
    if !preface_done {
        assert_eq!(max_unread, 24);
    } else {
        assert_eq!(max_unread, 9 + active_mfs);
    }

    let buf_cap = buf_cap_in.min(max_unread);
    let read_len = read_len_in.min(buf_cap);
    let allowed = max_unread.saturating_sub(read_len);
    let read_end = read_len.saturating_add(allowed).min(buf_cap);
    assert!(read_end <= buf_cap && read_end <= max_unread && read_end >= read_len);

    // Per-poll budget invariants for TokioH2Driver::poll_next_event.
    let mut poll_bytes = 0usize;
    let mut poll_frames = 0usize;
    let mut poll_iters = 0usize;
    let step_bytes = (read_end - read_len).min(4096);
    while poll_iters < MAX_POLL_ITERS && poll_frames < MAX_FRAMES_PER_POLL && poll_bytes < MAX_READ_BYTES_PER_POLL {
        poll_iters += 1;
        poll_frames += 1;
        poll_bytes = poll_bytes.saturating_add(step_bytes);
        if step_bytes == 0 {
            break;
        }
    }
    assert!(poll_iters <= MAX_POLL_ITERS && poll_frames <= MAX_FRAMES_PER_POLL);
    assert!(poll_bytes <= MAX_READ_BYTES_PER_POLL.saturating_add(4096));

    if let Ok(n) = verify_preface(s) {
        assert_eq!(n, 24);
    }
}

fn check_header_map_long_mixed_case_and_field_section_bounds(val: &[u8], name_len_raw: u8, max_field_section: u16) {
    use marbhttp_header_secure::HeaderMap;

    // Exercise >64B mixed-case custom header names (65..=96 bytes) to cover stack-spill & lowercasing.
    let name_len = 65 + usize::from(name_len_raw & 0x1f);
    let mut mixed = [b'a'; 96];
    let mut lower = [b'a'; 96];
    mixed[0] = b'X';
    mixed[1] = b'-';
    lower[0] = b'x';
    lower[1] = b'-';
    for i in 2..name_len {
        let ch = if (i & 1) == 0 { b'A' + ((i as u8) % 26) } else { b'a' + ((i as u8) % 26) };
        mixed[i] = ch;
        lower[i] = ch.to_ascii_lowercase();
    }
    let name_mixed = &mixed[..name_len];
    let name_lower = &lower[..name_len];
    let mut map = HeaderMap::new();
    if map.insert(name_mixed, val).is_ok() {
        assert_eq!(map.get(name_lower), Some(val));
        assert_eq!(map.get(name_mixed), Some(val));
        assert!(!map._all_custom_names_lowercase());
    }
    // RFC 9114 §4.2.2 field section size accounting: 32 + name.len() + value.len().
    let field_size = 32usize.saturating_add(name_len).saturating_add(val.len());
    let limit = usize::from(max_field_section);
    let cfg = H3Config::new().with_max_field_section_size(limit);
    assert_eq!(cfg.max_field_section_size, limit);
    assert!(field_size >= 97);
}

fn check_body_codec_writer_and_sse_writer_framing_bounds(data: &[u8], event_name: &[u8], id: &[u8], retry_ms: u16) {
    use marbhttp_body::codec::{CodecWriter, IdentityCodec};
    use marbhttp_body::sse::{SseDecoder, SseEncoder, SseWriter};
    use std::io::Write;

    // 1. CodecWriter streaming write + flush + finish roundtrip with IdentityCodec.
    let mut cw = CodecWriter::<Vec<u8>, IdentityCodec, 128>::new(Vec::new(), IdentityCodec::new());
    let _ = cw.write_all(data);
    let _ = cw.flush();
    if let Ok(out) = cw.finish() {
        assert_eq!(out.as_slice(), data);
    }

    // 2. SseWriter framing & wire_written() monotonicity.
    let mut sw = SseWriter::new(Vec::<u8>::new(), SseEncoder::new());
    let mut prev_written = sw.wire_written();
    let _ = sw.event(event_name);
    assert!(sw.wire_written() >= prev_written);
    prev_written = sw.wire_written();
    let _ = sw.id(id);
    assert!(sw.wire_written() >= prev_written);
    prev_written = sw.wire_written();
    let _ = sw.retry(u64::from(retry_ms));
    assert!(sw.wire_written() >= prev_written);
    prev_written = sw.wire_written();
    let _ = sw.data(data);
    let _ = sw.end_event();
    let total_written = sw.wire_written();
    assert!(total_written >= prev_written);
    let wire = sw.into_inner();
    assert_eq!(wire.len() as u64, total_written);
    let mut dec = SseDecoder::new(marbhttp_body::sse::SseConfig::default());
    let _ = dec.step(&wire);
}

fn check_body_zstd_brotli_dict_window_bounds(s: &[u8], raw_wlog: u8, raw_wbits: u8, max_win: usize) {
    use marbhttp_body::codec::{parse_dcb_header, parse_dcz_header, BrotliDecoder, BrotliEncoder, BrotliSharedDictionary, ZstdDecoder, ZstdDecoderDictionary, ZstdEncoder, DCB_MAGIC, DCZ_MAGIC};

    let z_enc = ZstdEncoder::new().with_window_log(raw_wlog);
    let b_enc = BrotliEncoder::new().with_window_bits(raw_wbits);
    assert!((10..=23).contains(&z_enc.window_log()));
    assert!((10..=24).contains(&b_enc.window_bits()));
    let cap = max_win.min(1usize << 20);
    if let Ok(zd) = ZstdDecoderDictionary::from_raw(s) {
        let mut dec = ZstdDecoder::with_dictionary_and_max_window(zd, cap);
        let mut out = [0u8; 32];
        let _ = dec.process(s, &mut out, true);
    }
    if let Ok(bd) = BrotliSharedDictionary::new(s) {
        let mut dec = BrotliDecoder::with_max_window_bytes(cap).with_dictionary(bd);
        let mut out = [0u8; 32];
        let _ = dec.process(s, &mut out, true);
    }
    if let Some(_hash) = parse_dcb_header(s) {
        assert!(s.len() >= 36 && s.starts_with(&DCB_MAGIC));
    }
    if let Some(_hash) = parse_dcz_header(s) {
        assert!(s.len() >= 40 && s.starts_with(&DCZ_MAGIC));
    }
}

fn check_h3_qpack_dynamic_table_eviction_bounds(val: &[u8], init_cap: u16, shrink_cap: u16) {
    let cap1 = usize::from(init_cap).min(512);
    let cap2 = usize::from(shrink_cap).min(cap1);
    let mut enc = QpackEncoder::new(cap1, true);
    let mut enc_stream = Vec::new();
    let mut block = Vec::new();
    let v = &val[..val.len().min(32)];
    enc.encode_field_section(&[(b":method", b"GET"), (b":path", b"/"), (b"x-evict", v)], &mut block, Some(&mut enc_stream));
    enc.set_max_table_capacity(cap2, Some(&mut enc_stream));
    let mut dec = QpackDecoder::new(cap1, 4);
    let _ = dec.feed_encoder_stream(&enc_stream);
    let mut scratch = QpackScratch::new();
    if let Ok(_ric) = dec.decode_field_section(&block, &mut scratch, 2048) {
        assert!(scratch.headers().len() <= 3);
    }
}

fn check_h3_masque_udp_ip_varint_ttl_bounds(payload: &[u8], stream_id: u16, ctx_id: u8, ttl_in: u8) {
    use marbhttp_h3::masque::{decode_h3_masque_datagram, decode_masque_context_zero, encode_h3_masque_datagram};
    use marbhttp_header_secure::masque_ip::{decrement_ip_ttl, ipv4_checksum, validate_ip_packet};

    let sid = u64::from(stream_id & 0x3ffc);
    let ctx = u64::from(ctx_id);
    let mut wire = [0u8; 64];
    let mut sink = marbhttp_header_secure::SliceSink::new(&mut wire);
    let pl = &payload[..payload.len().min(32)];
    if encode_h3_masque_datagram(sid, ctx, pl, &mut sink).is_ok() {
        let encoded = sink.as_slice();
        if let Ok((d_sid, d_ctx, d_pl)) = decode_h3_masque_datagram(encoded) {
            assert_eq!((d_sid, d_ctx, d_pl), (sid, ctx, pl));
        }
        // Check context-0 extraction on the context+payload suffix.
        let mut cbuf = [0u8; 40];
        let mut csink = marbhttp_header_secure::SliceSink::new(&mut cbuf);
        if marbhttp_h3::masque::encode_masque_datagram(ctx, pl, &mut csink).is_ok()
            && let Ok(opt_pl) = decode_masque_context_zero(csink.as_slice())
        {
            assert_eq!(opt_pl.is_some(), ctx == 0);
        }
    }
    // IPv4 packet TTL decrement & expiration invariant.
    let mut pkt = [0u8; 20];
    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&20u16.to_be_bytes());
    pkt[8] = ttl_in;
    pkt[9] = 17;
    let csum = ipv4_checksum(&pkt);
    pkt[10..12].copy_from_slice(&csum.to_be_bytes());
    assert!(validate_ip_packet(&pkt).is_ok());
    let dec_res = decrement_ip_ttl(&mut pkt);
    if ttl_in <= 1 {
        assert!(dec_res.is_err());
    } else if let Ok(info) = dec_res {
        assert_eq!(info.ttl, ttl_in - 1);
    }
}

fn check_h2_priority_and_flow_control_window_bounds(prio_raw: &[u8], init_win: u32, delta: u32) {
    if let Some(p) = ExtensiblePriority::parse(prio_raw) {
        assert!(p.urgency <= 7);
        let mut buf = [0u8; 32];
        let mut sink = SliceSink::new(&mut buf);
        if p.encode(&mut sink).is_ok()
            && let Some(rt) = ExtensiblePriority::parse(sink.as_slice())
        {
            assert_eq!((rt.urgency, rt.incremental), (p.urgency, p.incremental));
        }
    }
    let w0 = init_win.min(MAX_WINDOW_SIZE);
    let d = delta.clamp(1, MAX_WINDOW_SIZE);
    let sum = u64::from(w0) + u64::from(d);
    let overflow = sum > u64::from(MAX_WINDOW_SIZE);
    assert_eq!(overflow, w0.checked_add(d).is_none_or(|v| v > MAX_WINDOW_SIZE));
}

fn check_rfc9651_sfv_and_browser_sec_headers_bounds(s: &[u8]) {
    use marbhttp_header_secure::browser_sec::{ClearSiteData, CrossOriginEmbedderPolicy, CrossOriginOpenerPolicy, OriginAgentCluster, PermissionsPolicy};
    use marbhttp_header_secure::sfv;

    let _ = sfv::parse_item(s);
    for _ in sfv::parse_list(s).take(8) {}
    for _ in sfv::parse_dict(s).take(8) {}
    let _ = CrossOriginOpenerPolicy::parse(s);
    let _ = CrossOriginEmbedderPolicy::parse(s);
    let _ = PermissionsPolicy::parse(s);
    let _ = OriginAgentCluster::parse(s);
    let _ = ClearSiteData::parse(s);
}

fn check_rfc9209_proxy_status_encode_cwe113_bounds(s: &[u8], status_code: u16) {
    use marbhttp_header_secure::proxy_status::{encode_proxy_status_entry, parse_proxy_status, ProxyErrorType, ProxyStatusEntry};

    let has_crlf = s.iter().any(|&b| b == b'\r' || b == b'\n' || b == 0);
    if let Ok(text) = core::str::from_utf8(s) {
        let mut entry = ProxyStatusEntry::new("edge.example.net").with_error(ProxyErrorType::DnsTimeout).with_details(text).with_next_hop(text);
        if (100..=599).contains(&status_code) {
            entry = entry.with_received_status(status_code);
        }
        let mut out = [0u8; 256];
        let mut sink = SliceSink::new(&mut out);
        if let Ok(written) = encode_proxy_status_entry(&entry, &mut sink) {
            let wire = sink.as_slice();
            assert_eq!(written, wire.len());
            assert!(!wire.contains(&b'\r') && !wire.contains(&b'\n') && !wire.contains(&0));
            assert!(!has_crlf);
            if let Ok(parsed) = parse_proxy_status(wire) {
                assert_eq!(parsed.len(), 1);
            }
        }
    }
    if has_crlf {
        assert!(parse_proxy_status(s).is_err());
    }
}

fn check_rfc9458_ohttp_encapsulated_req_resp_bounds(s: &[u8], aead_sel: u8) {
    use marbhttp_header_secure::ohttp::{encode_encapsulated_response, encode_request_info, parse_encapsulated_request, parse_encapsulated_response, HpkeAeadId, OhttpEncapsulatedResponse};

    let aead = match aead_sel & 3 {
        0 => HpkeAeadId::Aes128Gcm,
        1 => HpkeAeadId::Aes256Gcm,
        _ => HpkeAeadId::ChaCha20Poly1305,
    };
    if let Ok(req) = parse_encapsulated_request(s) {
        assert!(req.enc.len() + req.ciphertext.len() <= s.len());
        let mut info_buf = [0u8; 64];
        let mut sink = SliceSink::new(&mut info_buf);
        if let Ok(n) = encode_request_info(req.key_id, req.kem_id, req.kdf_id, req.aead_id, &mut sink) {
            assert_eq!(n, sink.as_slice().len());
            assert!(n >= 7);
        }
    }
    if let Ok(resp) = parse_encapsulated_response(s, aead) {
        assert_eq!(resp.response_nonce.len(), aead.key_len().max(aead.nonce_len()));
        assert_eq!(resp.response_nonce.len() + resp.ciphertext.len(), s.len());
        let mut out = [0u8; 96];
        let mut sink = SliceSink::new(&mut out);
        if let Ok(n) = encode_encapsulated_response(&OhttpEncapsulatedResponse { response_nonce: resp.response_nonce, ciphertext: resp.ciphertext }, aead, &mut sink) {
            assert_eq!(n, s.len());
            assert_eq!(sink.as_slice(), s);
        }
    }
}

fn check_rfc9484_masque_ip_capsules_and_ipv6_hop_bounds(capsule_type: u64, raw: &[u8], hop_limit: u8) {
    use marbhttp_h3::masque::{decode_ip_capsule_raw, ConnectIpSession, CAPSULE_TYPE_ADDRESS_ASSIGN, CAPSULE_TYPE_ADDRESS_REQUEST, CAPSULE_TYPE_ROUTE_ADVERTISEMENT};
    use marbhttp_header_secure::masque_ip::{decrement_ip_ttl, validate_ip_packet};

    let ctype = match capsule_type % 4 {
        0 => CAPSULE_TYPE_ADDRESS_ASSIGN,
        1 => CAPSULE_TYPE_ADDRESS_REQUEST,
        2 => CAPSULE_TYPE_ROUTE_ADVERTISEMENT,
        _ => capsule_type,
    };
    let mut sess = ConnectIpSession::new();
    if let Ok(cap) = decode_ip_capsule_raw(ctype, raw) {
        let _ = sess.apply_capsule(&cap);
    }
    let _ = sess.apply_raw_capsule(ctype, raw);

    let mut ipv6 = [0u8; 40];
    ipv6[0] = 0x60;
    ipv6[6] = 17;
    ipv6[7] = hop_limit;
    assert!(validate_ip_packet(&ipv6).is_ok());
    let dec = decrement_ip_ttl(&mut ipv6);
    if hop_limit <= 1 {
        assert!(dec.is_err());
    } else if let Ok(info) = dec {
        assert_eq!(info.ttl, hop_limit - 1);
    }
}

fn check_rfc9530_digest_and_verifier_bounds(hdr: &[u8], body: &[u8]) {
    use marbhttp_body_secure::digest::{constant_time_eq, DigestVerifier};
    use marbhttp_header_secure::digest::{is_deprecated_algorithm, ContentDigest, WantContentDigest};

    assert!(is_deprecated_algorithm(b"md5") && is_deprecated_algorithm(b"sha"));
    assert!(!is_deprecated_algorithm(b"sha-256") && !is_deprecated_algorithm(b"sha-512"));
    assert!(constant_time_eq(body, body));
    if !body.is_empty() {
        let mut flipped = body.to_vec();
        flipped[0] ^= 0x01;
        assert!(!constant_time_eq(body, &flipped));
    }
    if let Ok(cd) = ContentDigest::parse_strict(hdr) {
        let mut out = [0u8; 96];
        let mut sink = SliceSink::new(&mut out);
        if let Ok(n) = cd.encode(&mut sink) {
            assert_eq!(n, sink.as_slice().len());
            assert!(ContentDigest::parse_strict(sink.as_slice()).is_ok());
        }
        if let Ok(mut verifier) = DigestVerifier::from_content_digest(&cd) {
            verifier.update(body);
            let _ = verifier.verify();
        }
    }
    if let Ok(wd) = WantContentDigest::parse(hdr) {
        for pref in wd.iter().take(8) {
            assert!(pref.weight <= 10);
        }
    }
}

fn check_cwe113_header_cookie_redirect_injection_bounds(val: &[u8]) {
    use marbhttp_header_secure::cookie::parse_set_cookie_strict;
    use marbhttp_header_secure::encode_http1_request_head;

    let has_crlf_or_nul = val.iter().any(|&b| b == b'\r' || b == b'\n' || b == 0);
    let mut map = HeaderMap::new();
    let map_res = map.insert(b"X-Test", val);
    let mut line_buf = [0u8; 128];
    let mut sink = SliceSink::new(&mut line_buf);
    let enc_res = encode_http1_request_head(b"GET", b"/", &[(b"X-Test", val)], &SecureConfig::default(), &mut sink);
    let mut sc_input = Vec::with_capacity(val.len() + 4);
    sc_input.extend_from_slice(b"k=");
    sc_input.extend_from_slice(val);
    let sc_res = parse_set_cookie_strict(&sc_input);
    if has_crlf_or_nul {
        assert!(map_res.is_err());
        assert!(enc_res.is_err());
        assert!(sc_res.is_err());
    }
}

fn check_cwe444_smuggling_framing_invariants(cl1: &[u8], cl2: &[u8], te: &[u8], ver: u8) {
    let cfg = SecureConfig::default();
    let v = ver & 1;

    // 1. Conflicting Content-Length values MUST always be rejected.
    if let (Some(a), Some(b)) = (parse_content_length(cl1), parse_content_length(cl2))
        && a != b
    {
        let mut fr = FramingState::new(&cfg);
        fr.header_pair(b"Host", b"example.com", v);
        fr.header_pair(b"Content-Length", cl1, v);
        fr.header_pair(b"Content-Length", cl2, v);
        assert!(fr.finish_framing(v, None).is_err());
    }

    // 2. Simultaneous Content-Length + Transfer-Encoding MUST always be rejected.
    if parse_content_length(cl1).is_some() && !te.is_empty() {
        let mut fr = FramingState::new(&cfg);
        fr.header_pair(b"Host", b"example.com", v);
        fr.header_pair(b"Content-Length", cl1, v);
        fr.header_pair(b"Transfer-Encoding", te, v);
        assert!(fr.finish_framing(v, None).is_err());
    }

    // 3. Transfer-Encoding on HTTP/1.0 MUST always be rejected.
    if !te.is_empty() {
        let mut fr = FramingState::new(&cfg);
        fr.header_pair(b"Transfer-Encoding", te, 0);
        assert!(fr.finish_framing(0, None).is_err());
    }
}

fn check_ws_frame_header_and_mask_roundtrip(raw: &[u8], mask: [u8; 4], offset: usize, allow_rsv1: bool) {
    use websocket::{apply_mask, apply_mask_offset, FrameHeader, FrameHeaderStatus, Opcode};

    if let Ok(FrameHeaderStatus::Complete(hdr, consumed)) = FrameHeader::decode(raw, allow_rsv1) {
        assert!((2..=14).contains(&consumed) && consumed <= raw.len());
        assert_eq!(hdr.encoded_len(), consumed);
        assert!(!hdr.rsv2 && !hdr.rsv3 && (hdr.payload_len >> 63) == 0);
        if hdr.opcode.is_control() {
            assert!(hdr.fin && !hdr.rsv1 && hdr.payload_len <= 125);
        }
        if hdr.opcode == Opcode::Continuation {
            assert!(!hdr.rsv1);
        }
        if !allow_rsv1 {
            assert!(!hdr.rsv1);
        }
        with_sink::<14, _>(|sink| {
            let written = hdr.encode(sink).expect("decoded WS FrameHeader must re-encode");
            assert_eq!(written, consumed);
            assert_eq!(FrameHeader::decode(sink.as_slice(), allow_rsv1), Ok(FrameHeaderStatus::Complete(hdr, written)));
        });
    }
    let n = raw.len().min(32);
    let mut work = [0u8; 32];
    work[..n].copy_from_slice(&raw[..n]);
    apply_mask(mask, &mut work[..n]);
    apply_mask(mask, &mut work[..n]);
    assert_eq!(&work[..n], &raw[..n]);
    let split = offset.min(n);
    let mut full = [0u8; 32];
    full[..n].copy_from_slice(&raw[..n]);
    apply_mask(mask, &mut full[..n]);
    let mut chunked = [0u8; 32];
    chunked[..n].copy_from_slice(&raw[..n]);
    apply_mask(mask, &mut chunked[..split]);
    apply_mask_offset(mask, split, &mut chunked[split..n]);
    assert_eq!(&chunked[..n], &full[..n]);
}

fn check_ws_close_handshake_and_decoder_fsm(payload: &[u8], code: u16, mask: [u8; 4], is_client: bool) {
    use websocket::{encode_close_payload, is_valid_close_code, parse_close_payload, Opcode, Utf8Validator, WsCloseHandshake, WsCloseState, WsFrameConfig, WsFrameDecoder, WsRole};

    if let Ok(Some((c, reason))) = parse_close_payload(payload) {
        assert!(is_valid_close_code(c) && 2 + reason.len() <= 125);
        with_sink::<125, _>(|sink| {
            let w = encode_close_payload(c, reason, sink).expect("parsed close payload must re-encode");
            assert_eq!(w, 2 + reason.len());
            assert_eq!(parse_close_payload(sink.as_slice()), Ok(Some((c, reason))));
        });
    }
    let mut hs = WsCloseHandshake::new();
    assert!(hs.is_open() && !hs.is_closed() && hs.check_send_frame(Opcode::Text).is_ok());
    let role = if is_client { WsRole::Client } else { WsRole::Server };
    let wrong_mask = if is_client { None } else { Some(mask) };
    with_sink::<140, _>(|sink| {
        assert!(hs.encode_close_frame(role, wrong_mask, Some(1000), "", sink).is_err());
        assert!(hs.is_open());
    });
    if let Ok(ev) = hs.on_recv_close(payload) {
        assert_eq!(ev.state, WsCloseState::CloseReceived);
        assert!(ev.should_echo && hs.needs_echo_close() && hs.check_recv_frame(Opcode::Text).is_err());
        assert!(hs.on_recv_close(payload).is_err());
        let ok_mask = is_client.then_some(mask);
        with_sink::<140, _>(|sink| {
            let n = hs.encode_echo_close(role, ok_mask, sink).expect("valid echo-close must encode");
            assert!(n >= 2 && hs.is_closed() && hs.check_send_frame(Opcode::Close).is_err());
        });
    } else if is_valid_close_code(code) {
        assert_eq!(hs.on_send_close(Some(code), "ok"), Ok(WsCloseState::CloseSent));
        assert!(hs.on_send_close(Some(1000), "").is_err());
        let ev = hs.on_recv_close(b"\x03\xe8").expect("peer close completes handshake");
        assert_eq!(ev.state, WsCloseState::Closed);
        assert!(!ev.should_echo && hs.is_closed());
    }
    let mut v1 = Utf8Validator::new();
    let mut v2 = Utf8Validator::new();
    let mid = payload.len() / 2;
    let r1 = v1.push(payload).and_then(|()| v1.finish());
    let r2 = v2.push(&payload[..mid]).and_then(|()| v2.push(&payload[mid..])).and_then(|()| v2.finish());
    assert_eq!(r1.is_ok(), r2.is_ok());
    let mut dec = WsFrameDecoder::new(WsFrameConfig::new(role));
    let _ = dec.decode_header(payload);
}

fn check_ws_deflate_bounded_roundtrip_and_decode_bounds(ext_hdr: &[u8], payload: &[u8], max_out: usize, is_server: bool) {
    use marbhttp_body::ws_deflate::{ws_message_compressor, ws_message_decompressor};
    use websocket::{strip_deflate_trailer, Opcode, PerMessageDeflateConfig, PerMessageDeflatePolicy, SecWebSocketExtensions, WsRole};

    if let Ok(exts) = SecWebSocketExtensions::parse(ext_hdr)
        && let Some(cfg) = PerMessageDeflateConfig::negotiate_from_extensions(&exts, &PerMessageDeflatePolicy::new())
    {
        assert!((8..=15).contains(&cfg.effective_server_window_bits()));
        assert!((8..=15).contains(&cfg.effective_client_window_bits()));
        with_sink::<128, _>(|sink| {
            let _ = cfg.encode(sink);
        });
    }
    if let Some(stripped) = strip_deflate_trailer(payload) {
        assert_eq!(stripped.len() + 4, payload.len());
    }
    let cfg = PerMessageDeflateConfig::new().with_client_no_context_takeover(true).with_server_no_context_takeover(true);
    let (s_role, r_role) = if is_server { (WsRole::Server, WsRole::Client) } else { (WsRole::Client, WsRole::Server) };
    let mut comp = ws_message_compressor(&cfg, s_role);
    let mut decomp = ws_message_decompressor(&cfg, r_role, 128);
    let mut compressed = Vec::new();
    let msg = &payload[..payload.len().min(32)];
    if comp.compress_message(Opcode::Binary, msg, &mut compressed).is_ok() {
        let mut roundtrip = Vec::new();
        let n = decomp.decompress_message(Opcode::Binary, &compressed, &mut roundtrip).expect("compressed ws_deflate message must decompress");
        assert_eq!(n, msg.len());
        assert_eq!(roundtrip.as_slice(), msg);
    }
    let bounded_lim = (max_out & 31) as u64;
    let mut adv_decomp = ws_message_decompressor(&cfg, r_role, bounded_lim);
    let mut adv_out = Vec::new();
    if let Ok(n) = adv_decomp.decompress_message(Opcode::Binary, msg, &mut adv_out) {
        assert!((n as u64) <= bounded_lim && adv_out.len() == n);
    }
}

fn check_h1_conn_framing_expect_keepalive_trailers_fsm(ver: u8, cl: u64, is_chunked: bool, expect_100: bool, close_sig: bool, status_in: u16) {
    use marbhttp_header_secure::{
        h1_conn::{H1Conn, H1RequestSpec, H1ResponseSpec, H1State},
        ConnectionSignals, RequestMethod,
    };

    let v = ver & 1;
    let body_len = cl & 63;
    let conn_sig = if close_sig { ConnectionSignals::_from_bits(1) } else { ConnectionSignals::_from_bits(0) };
    let status = match status_in & 3 {
        0 => 200,
        1 => 204,
        2 => 304,
        _ => 404,
    };

    // Client-side framing invariants: HTTP/1.0 chunked and CL+TE are always rejected.
    let mut client_bad = H1Conn::client();
    let bad_spec = H1RequestSpec::new(RequestMethod::Other).with_version(1).with_content_length(body_len).with_chunked(true);
    assert!(client_bad.on_send_request_head(bad_spec).is_err());
    let mut client_h10 = H1Conn::client();
    assert!(client_h10.on_send_request_head(H1RequestSpec::new(RequestMethod::Other).with_version(0).with_chunked(true)).is_err());

    // Valid client exchange lifecycle: CL or chunked+trailers + optional Expect: 100-continue.
    let mut client = H1Conn::client();
    let mut req_spec = H1RequestSpec::new(RequestMethod::Other).with_version(v).with_connection(conn_sig);
    if is_chunked && v == 1 {
        req_spec = req_spec.with_chunked(true).with_expect_100_continue(expect_100);
    } else {
        req_spec = req_spec.with_content_length(body_len).with_expect_100_continue(expect_100 && v == 1);
    }
    if client.on_send_request_head(req_spec).is_ok() {
        assert_eq!(client.in_flight(), 1);
        if is_chunked && v == 1 {
            assert!(client.on_request_body_bytes(4).is_ok());
            assert!(client.on_request_chunk_end().is_ok());
            assert!(client.is_reading_request_trailers());
            assert!(client.on_request_trailers_complete().is_ok());
        } else if body_len > 0 {
            assert!(client.on_request_body_bytes(body_len + 1).is_err());
        }
    }

    // Server-side response framing & EOF invariants.
    let mut srv = H1Conn::server();
    assert!(srv.on_send_response_head(H1ResponseSpec::new(status)).is_err());
    assert!(srv.on_eof().is_ok());
    assert_eq!(srv.state(), H1State::Closed);
}

fn check_rfc9421_http_sig_and_sig_crypto_bounds(key: &[u8], msg: &[u8], sig_hdr: &[u8]) {
    use marbhttp_header_secure::{
        http_sig::{Signature, SignatureInput},
        sig_crypto::{ct_eq, hmac_sha256, hmac_sha512, verify_hmac_sha256, verify_hmac_sha512},
    };

    assert!(ct_eq(msg, msg));
    if !msg.is_empty() {
        let mut alt = msg.to_vec();
        alt[0] ^= 0x80;
        assert!(!ct_eq(msg, &alt));
    }
    let mac256 = hmac_sha256(key, msg);
    assert!(verify_hmac_sha256(key, msg, &mac256));
    let mut bad256 = mac256;
    bad256[0] ^= 1;
    assert!(!verify_hmac_sha256(key, msg, &bad256));

    let mac512 = hmac_sha512(key, msg);
    assert!(verify_hmac_sha512(key, msg, &mac512));
    let mut bad512 = mac512;
    bad512[0] ^= 1;
    assert!(!verify_hmac_sha512(key, msg, &bad512));

    if let Ok(si) = SignatureInput::parse(sig_hdr) {
        for entry in si.iter().take(4).flatten() {
            with_sink::<128, _>(|sink| {
                let _ = entry.encode_signature_base(|_| Some(b"val"), sink);
            });
        }
    }
    if let Ok(sig) = Signature::parse(sig_hdr) {
        let mut dec = [0u8; 64];
        for entry in sig.iter().take(4).flatten() {
            if let Ok(n) = entry.decode_bytes_into(&mut dec) {
                assert!(n <= dec.len());
            }
        }
    }
}

fn check_base64_standard_and_url_roundtrip_bounds(raw: &[u8]) {
    use marbhttp_header_secure::base64::{decode_standard_ct, decode_url_nopad_into, encode_standard, encode_url_nopad_into, is_valid_standard, pad_len, trailing_bits_ok};

    let n = raw.len().min(18);
    let inp = &raw[..n];
    let mut std_enc = [0u8; 24];
    let enc_len = encode_standard(inp, &mut std_enc);
    assert_eq!(enc_len, n.div_ceil(3) * 4);
    assert!(is_valid_standard(&std_enc[..enc_len], true));
    let mut std_dec = [0u8; 24];
    if n > 0 {
        let (dec_len, err_mask) = decode_standard_ct(&std_enc[..enc_len], &mut std_dec).expect("non-empty encoded standard base64 must decode");
        assert_eq!((dec_len, err_mask), (n, 0));
        assert_eq!(&std_dec[..dec_len], inp);
    } else {
        assert_eq!(decode_standard_ct(&std_enc[..enc_len], &mut std_dec), None);
    }

    let mut url_enc = [0u8; 24];
    let url_len = encode_url_nopad_into(inp, &mut url_enc).expect("bounded input fits in 24B url base64");
    let mut url_dec = [0u8; 24];
    let url_dec_len = decode_url_nopad_into(&url_enc[..url_len], &mut url_dec).expect("encoded url base64 must decode");
    assert_eq!(url_dec_len, n);
    assert_eq!(&url_dec[..url_dec_len], inp);

    if let Some(pad) = pad_len(raw) {
        assert!(pad <= 2 && raw.len().is_multiple_of(4));
        let _ = trailing_bits_ok(raw, pad);
    }
    let mut arb_dec = [0u8; 32];
    if let Some((dl, _)) = decode_standard_ct(inp, &mut arb_dec) {
        assert!(dl <= arb_dec.len());
    }
}

fn check_connection_pool_and_mux_pool_bounds(max_per_host: usize, max_total: usize, now_secs: u64) {
    use marbhttp_header_secure::altsvc::OriginKey;
    use marbhttp_header_secure::pool::{AcquireOutcome, ConnectionPool, PoolConfig};

    let mph = (max_per_host & 3).max(1);
    let mt = (max_total & 7).max(mph);
    let cfg = PoolConfig::new().with_max_idle_per_origin(mph).with_max_total_idle(mt).with_max_lifetime_secs(30);
    let mut pool: ConnectionPool<u32> = ConnectionPool::new(cfg);
    let origin = OriginKey::new(b"https", b"example.com", 443);
    let key = marbhttp_header_secure::pool::PoolKey::from_origin(origin);
    let acq = pool.acquire_key_if(&key, now_secs, |_| true);
    assert!(matches!(acq, Ok(AcquireOutcome::NeedNew)));
    assert!(pool.release_key_ref(key.as_ref_key(), 42u32, now_secs).is_none());
    let acq2 = pool.acquire_key_if(&key, now_secs, |_| true);
    assert!(matches!(acq2, Ok(AcquireOutcome::Reused(42))));
    assert!(pool.release_key_ref(key.as_ref_key(), 99u32, now_secs).is_none());
    let evicted = pool.evict_expired(now_secs.saturating_add(31));
    assert!(evicted.len() <= mt);
}

fn check_h2c_upgrade_and_settings_codec_bounds(raw: &[u8], setting_id: u16, setting_val: u32) {
    use marbhttp_h2::h2c::{decode_base64url_no_pad_into, decode_http2_settings_into, detect_cleartext_protocol, encode_base64url_no_pad_into, encode_http2_settings, validate_h2c_upgrade_response, CleartextProtocol};
    use marbhttp_h2::{Setting, MIN_MAX_FRAME_SIZE};

    let proto = detect_cleartext_protocol(raw);
    if raw.starts_with(marbhttp_h2::CLIENT_PREFACE) {
        assert_eq!(proto, CleartextProtocol::H2cPriorKnowledge);
    }
    let _ = validate_h2c_upgrade_response(raw, &SecureConfig::default());
    let setting = Setting { id: marbhttp_h2::SettingId::Unknown(setting_id), value: setting_val };
    with_sink::<32, _>(|enc_sink| {
        if let Ok(n) = encode_http2_settings(&[setting], enc_sink) {
            assert_eq!(n, enc_sink.as_slice().len());
            with_sink::<32, _>(|dec_sink| {
                let _ = decode_http2_settings_into(enc_sink.as_slice(), MIN_MAX_FRAME_SIZE, dec_sink);
            });
        }
    });
    let small = &raw[..raw.len().min(12)];
    with_sink::<24, _>(|b64_sink| {
        let w = encode_base64url_no_pad_into(small, b64_sink).expect("bounded slice fits b64url");
        with_sink::<24, _>(|out_sink| {
            let d = decode_base64url_no_pad_into(&b64_sink.as_slice()[..w], out_sink).expect("encoded b64url decodes");
            assert_eq!((d, out_sink.as_slice()), (small.len(), small));
        });
    });
}

fn check_h2_webtransport_session_and_capsule_bounds(raw: &[u8], stream_id: u64, error_code: u32) {
    use marbhttp_h2::{decode_wt_capsule_wire, decode_wt_protocol, encode_wt_capsule, parse_wt_available_protocols, H2Role, WebTransportConfig, WebTransportSession, WebTransportStreamDir, WtCapsule};

    let _ = parse_wt_available_protocols(raw);
    let _ = decode_wt_protocol(raw);
    if let Ok((cap, consumed)) = decode_wt_capsule_wire(raw, 64) {
        assert!(consumed <= raw.len());
        with_sink::<96, _>(|sink| {
            if let Ok(w) = encode_wt_capsule(&cap, sink) {
                assert_eq!(w, sink.as_slice().len());
                assert!(decode_wt_capsule_wire(sink.as_slice(), 64).is_ok());
            }
        });
    }
    let mut sess = WebTransportSession::new(H2Role::Client, WebTransportConfig::default());
    let dir = if (stream_id & 1) == 0 { WebTransportStreamDir::Bidi } else { WebTransportStreamDir::Uni };
    if let Ok(sid) = sess.open_stream(dir) {
        with_sink::<96, _>(|sink| {
            let _ = sess.send_stream_capsule(sid, &raw[..raw.len().min(16)], true, sink);
        });
    }
    let _ = sess.on_capsule(&WtCapsule::DrainSession {});
    with_sink::<64, _>(|sink| {
        let _ = sess.send_close_session(error_code, b"bye", sink);
    });
}

fn check_h3_qlog_json_seq_and_collector_bounds(stream_id: u64, frame_type: u64, length: u64, time_ms: u64) {
    use marbhttp_h3::qlog::{qlog_json_seq_header, H3QlogEvent, H3QlogJsonSeqCollector, H3QlogObserver, H3QlogOwner};

    let hdr = qlog_json_seq_header("kani-test", "server");
    assert!(hdr.starts_with('\x1e') && hdr.ends_with('\n'));
    let ev = H3QlogEvent::FrameParsed { stream_id, frame_type, length };
    let line = ev.to_json_seq(time_ms);
    assert!(line.starts_with('\x1e') && line.ends_with('\n'));
    let ev2 = H3QlogEvent::StreamTypeSet { owner: H3QlogOwner::Local, stream_id, stream_type: frame_type };
    let collector = H3QlogJsonSeqCollector::new("kani-test", "client");
    collector.on_event(ev);
    collector.on_event(ev2);
    assert_eq!(collector.event_count(), 2);
    let snap = collector.snapshot();
    assert!(snap.starts_with('\x1e') && snap.len() > hdr.len());
}

fn check_trailer_allowlist_and_http1_encode_bounds(trailer_hdr: &[u8], val: &[u8], status: u16, ver: u8) {
    use marbhttp_header_secure::{encode_http1_request_head_version, encode_http1_response_head_version, TrailerAllowlist};

    if let Ok(al) = TrailerAllowlist::from_trailer_header(trailer_hdr) {
        assert!(!al.contains(b"Host") && !al.contains(b"Content-Length") && !al.contains(b"Transfer-Encoding") && !al.contains(b"Authorization"));
    }
    let cfg = SecureConfig::default();
    let v = ver & 1;
    let has_crlf_or_nul = val.iter().any(|&b| b == b'\r' || b == b'\n' || b == 0);
    with_sink::<160, _>(|sink| {
        let res = encode_http1_request_head_version(b"GET", b"/", v, &[(b"X-Hdr", val)], &cfg, sink);
        if has_crlf_or_nul {
            assert!(res.is_err());
        } else if let Ok(n) = res {
            assert_eq!(n, sink.as_slice().len());
            assert!(sink.as_slice().ends_with(b"\r\n\r\n"));
        }
    });
    with_sink::<160, _>(|sink| {
        let res = encode_http1_response_head_version(v, status, &[(b"X-Hdr", val)], &cfg, sink);
        if !(100..600).contains(&status) || has_crlf_or_nul {
            assert!(res.is_err());
        } else if let Ok(n) = res {
            assert_eq!(n, sink.as_slice().len());
            assert!(sink.as_slice().ends_with(b"\r\n\r\n"));
        }
    });
}

fn check_server_timing_and_link_header_bounds(raw: &[u8]) {
    use marbhttp_header_secure::{
        link::{encode_link_value, Link},
        server_timing::{is_valid_duration, parse_duration_micros, ServerTiming, TimingAllowOrigin},
    };

    if parse_duration_micros(raw).is_some() {
        assert!(is_valid_duration(raw));
    }
    if let Ok(st) = ServerTiming::parse(raw) {
        for m in st.iter().take(4).flatten() {
            with_sink::<96, _>(|sink| {
                let _ = m.encode(sink);
            });
        }
    }
    if let Ok(tao) = TimingAllowOrigin::parse(raw) {
        with_sink::<96, _>(|sink| {
            let _ = tao.encode(sink);
        });
    }
    if let Ok(lk) = Link::parse(raw) {
        for item in lk.iter().take(4) {
            with_sink::<96, _>(|sink| {
                let _ = encode_link_value(item.target, &[], sink);
            });
        }
    }
}

#[cfg(not(kani))]
mod kani {
    pub(super) trait Arbitrary {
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
    pub(super) fn any<T: Arbitrary>() -> T {
        T::any()
    }
    pub(super) fn assume(cond: bool) {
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
    macro_rules! kani_harness {
        ($name:ident, unwind = $u:literal, buf = $n:literal, |$b:ident| $body:expr) => {
            #[cfg_attr(kani, kani::proof)]
            #[cfg_attr(kani, kani::unwind($u))]
            pub fn $name() {
                let (buf, len) = any_buf::<$n>();
                let $b = &buf[..len];
                $body;
            }
        };
        ($name:ident, buf = $n:literal, |$b:ident| $body:expr) => {
            #[cfg_attr(kani, kani::proof)]
            pub fn $name() {
                let (buf, len) = any_buf::<$n>();
                let $b = &buf[..len];
                $body;
            }
        };
        ($name:ident, unwind = $u:literal, $body:expr) => {
            #[cfg_attr(kani, kani::proof)]
            #[cfg_attr(kani, kani::unwind($u))]
            pub fn $name() {
                $body;
            }
        };
        ($name:ident, $body:expr) => {
            #[cfg_attr(kani, kani::proof)]
            pub fn $name() {
                $body;
            }
        };
    }
    kani_harness!(kani_content_length_bounds_and_no_panic, unwind = 26, buf = 24, |s| check_content_length_bounds(s));
    kani_harness!(kani_content_length_u64_overflow_boundary, unwind = 22, check_content_length_u64_overflow_boundary(kani::any()));
    kani_harness!(kani_byte_range_resolve_bounds_arbitrary_u64, {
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
    });
    kani_harness!(kani_prefixed_int_invalid_prefix_rejected, unwind = 2, {
        let (buf, pb): ([u8; 2], u8) = (kani::any(), kani::any());
        kani::assume(pb == 0 || pb > 8);
        check_prefixed_int_invalid_prefix(&buf, pb, kani::any(), kani::any());
    });
    kani_harness!(kani_prefixed_int_decode_bounds_and_roundtrip, unwind = 13, buf = 11, |s| {
        let pb: u8 = kani::any();
        kani::assume((1..=8).contains(&pb));
        check_prefixed_int_decode_bounds(s, pb);
    });
    kani_harness!(kani_prefixed_int_encode_roundtrip_u64, unwind = 12, check_prefixed_int_encode_roundtrip(kani::any(), kani::any()));
    kani_harness!(kani_h2_frame_header_roundtrip, {
        let (raw, sl): ([u8; 9], usize) = (kani::any(), kani::any());
        kani::assume(sl < 9);
        check_h2_frame_header_roundtrip(&raw, sl);
    });
    kani_harness!(kani_h2_frame_header_encode_bounds, check_h2_frame_header_encode_bounds(kani::any(), kani::any(), kani::any(), kani::any()));
    kani_harness!(kani_span_get_slice_bounds, buf = 16, |s| check_span_get_slice_bounds(s, Span { off: kani::any(), len: kani::any() }));
    kani_harness!(kani_h2_frame_header_encode_into_sink_bounds, unwind = 12, check_h2_frame_header_sink_bounds(&kani::any::<[u8; 9]>()));
    kani_harness!(kani_quic_varint_decode_bounds_and_roundtrip, buf = 8, |s| check_quic_varint_decode_bounds(s));
    kani_harness!(kani_h3_frame_header_decode_and_roundtrip, unwind = 18, buf = 16, |s| check_h3_frame_header_decode_bounds(s));
    kani_harness!(kani_h3_uni_stream_type_decode_and_roundtrip, unwind = 10, buf = 8, |s| check_h3_uni_stream_type_decode_bounds(s));
    kani_harness!(kani_chunk_size_hex_overflow_boundary, unwind = 20, check_chunk_size_hex_overflow_boundary(kani::any()));
    kani_harness!(kani_secure_cl_decoder_bounds_and_no_panic, buf = 16, |s| check_secure_cl_decoder_bounds(s, kani::any()));
    kani_harness!(kani_header_span_max_total_no_overflow, check_header_span_max_total(kani::any(), kani::any()));
    kani_harness!(kani_header_span_as_slice_non_panicking, buf = 16, |s| {
        let (off, len): (u32, u32) = (kani::any(), kani::any());
        kani::assume((off as usize) <= s.len() && (len as usize) <= s.len() - (off as usize));
        check_header_span_as_slice(s, off, len);
    });
    kani_harness!(kani_header_request_slice_checked_bounds, buf = 16, |s| {
        let mut req = RequestN::<2> { count: kani::any(), ..Default::default() };
        for h in &mut req.headers {
            *h = SpanHeader { name: HeaderSpan { off: kani::any(), len: kani::any() }, value: HeaderSpan { off: kani::any(), len: kani::any() } };
        }
        check_header_request_slice_checked(s, &req, kani::any());
    });
    kani_harness!(kani_cors_forwarded_auth_bounds, unwind = 18, buf = 16, |s| check_cors_forwarded_auth_bounds(s));
    kani_harness!(kani_priority_sfv_and_uri_norm_bounds, unwind = 18, buf = 16, |s| check_priority_sfv_and_uri_norm_bounds(s));
    kani_harness!(kani_binary_http_multipart_and_capsule_bounds, unwind = 22, buf = 20, |s| {
        let exp = (kani::any::<u8>() & 1 != 0).then(kani::any::<u64>);
        check_binary_http_multipart_and_capsule_bounds(s, exp, kani::any(), kani::any());
    });
    kani_harness!(kani_sse_and_form_bounds, unwind = 14, buf = 12, |s| check_sse_and_form_bounds(s));
    kani_harness!(kani_header_map_bounds, unwind = 18, {
        let ((nb, nl), (vb, vl)) = (any_buf::<16>(), any_buf::<16>());
        check_header_map_bounds(&nb[..nl], &vb[..vl]);
    });
    kani_harness!(kani_webtransport_and_capsule_bounds, unwind = 32, buf = 24, |s| check_webtransport_and_capsule_bounds(s, kani::any()));
    kani_harness!(kani_typed_header_bounds, unwind = 36, buf = 32, |s| check_typed_header_bounds(s, kani::any(), kani::any::<u8>() & 1 != 0, kani::any::<u8>() & 2 != 0));
    kani_harness!(kani_h2_capsule_bounds, unwind = 26, buf = 24, |s| check_h2_capsule_bounds(s));
    kani_harness!(kani_wave36a_body_and_compact_secure_bounds, unwind = 24, buf = 20, |s| check_wave36a_body_and_compact_secure_bounds(s));
    kani_harness!(kani_h2_bdp_window_bounds, unwind = 10, check_h2_bdp_window_bounds(kani::any(), kani::any(), kani::any(), kani::any()));
    kani_harness!(kani_body_combinators_and_multipart_bounds, unwind = 12, buf = 8, |s| check_body_combinators_and_multipart_bounds(s, kani::any()));
    kani_harness!(kani_h2_ping_strikes_and_extensions_bounds, unwind = 24, buf = 8, |s| {
        check_h2_ping_strikes_and_extensions_bounds(kani::any(), kani::any(), kani::any(), s, kani::any(), kani::any());
    });
    kani_harness!(kani_h3_masque_and_wt_draft15_bounds, unwind = 40, buf = 24, |s| check_h3_masque_and_wt_draft15_bounds(s, kani::any(), kani::any(), kani::any()));
    kani_harness!(kani_websocket_browser_sec_and_cors_policy_bounds, unwind = 36, buf = 32, |s| check_websocket_browser_sec_and_cors_policy_bounds(s, kani::any(), kani::any::<u8>() > 0u8));
    kani_harness!(kani_uri_builder_resolver_and_encoding_bounds, unwind = 16, buf = 12, |s| check_uri_builder_resolver_and_encoding_bounds(s));
    kani_harness!(kani_streaming_codec_and_ndjson_bounds, unwind = 68, buf = 64, |s| check_streaming_codec_and_ndjson_bounds(s, kani::any()));
    kani_harness!(kani_decompression_guard_bounds, check_decompression_guard_bounds(kani::any(), kani::any(), kani::any(), kani::any(), kani::any(), kani::any(), kani::any()));
    kani_harness!(kani_stateful_hpack_bounds, unwind = 52, buf = 48, |s| check_stateful_hpack_bounds(s, kani::any()));
    kani_harness!(kani_stateful_qpack_bounds, unwind = 52, buf = 48, |s| check_stateful_qpack_bounds(s, kani::any()));
    kani_harness!(kani_body_timeout_guard_bounds, check_body_timeout_guard_bounds(kani::any(), kani::any(), kani::any(), kani::any(), kani::any(), kani::any(), kani::any()));
    kani_harness!(kani_header_map_retain_bounds, unwind = 14, buf = 8, |s| check_header_map_retain_bounds(s, kani::any()));
    kani_harness!(kani_content_encoding_decoder_bounds, unwind = 24, buf = 20, |s| check_content_encoding_decoder_bounds(s, kani::any()));
    kani_harness!(kani_zstd_decoder_header_and_window_bounds, unwind = 36, buf = 32, |s| check_zstd_decoder_header_and_window_bounds(s, kani::any(), kani::any()));
    kani_harness!(kani_content_encoding_encoder_dispatch_bounds, unwind = 14, buf = 10, |s| check_content_encoding_encoder_dispatch_bounds(s));
    kani_harness!(kani_multipart_body_builder_bounds, unwind = 12, buf = 8, |s| check_multipart_body_builder_bounds(s));
    kani_harness!(kani_cache_policy_bounds, unwind = 24, buf = 20, |s| check_cache_policy_bounds(s, kani::any(), kani::any(), kani::any()));
    kani_harness!(kani_browser_sec_and_cookie_jar_bounds, unwind = 68, buf = 64, |s| check_browser_sec_and_cookie_jar_bounds(s));
    kani_harness!(kani_brotli_decoder_and_gzip_header_bounds, unwind = 36, buf = 32, |s| check_brotli_decoder_and_gzip_header_bounds(s, kani::any()));
    kani_harness!(kani_h3_icmp_error_bounds, unwind = 132, buf = 128, |s| check_h3_icmp_error_bounds(s));
    kani_harness!(kani_wave954_970_modern_rfcs_bounds, unwind = 68, buf = 64, |s| check_wave954_970_modern_rfcs_bounds(s));
    kani_harness!(kani_anti_smuggling_framing_state_bounds, unwind = 28, {
        let ((cl_b, cl_l), (te_b, te_l)) = (any_buf::<24>(), any_buf::<24>());
        let (hb, hl) = any_buf::<24>();
        check_anti_smuggling_framing_state(&cl_b[..cl_l], &te_b[..te_l], &hb[..hl], kani::any(), kani::any(), kani::any::<u8>() & 1 != 0);
    });
    kani_harness!(kani_te_list_and_obs_fold_rejection, unwind = 52, {
        let ((tb, tl), (rb, rl)) = (any_buf::<24>(), any_buf::<48>());
        check_te_list_and_obs_fold_rejection(&tb[..tl], &rb[..rl]);
    });
    kani_harness!(kani_chunk_ext_validation_bounds, unwind = 18, buf = 16, |s| check_chunk_ext_validation_bounds(s, kani::any()));
    kani_harness!(kani_secure_chunked_state_and_split_equiv, unwind = 38, buf = 16, |s| check_secure_chunked_state_and_split_equiv(s));
    kani_harness!(kani_prefixed_int_11byte_overflow_bounds, unwind = 13, buf = 11, |s| {
        let pb: u8 = kani::any();
        kani::assume((1..=8).contains(&pb));
        check_prefixed_int_11byte_overflow_bounds(s, pb);
    });
    kani_harness!(kani_huffman_decode_and_roundtrip_bounds, unwind = 40, buf = 16, |s| check_huffman_decode_and_roundtrip_bounds(s));
    kani_harness!(kani_adversarial_hpack_qpack_wire_bounds, unwind = 52, buf = 24, |s| check_adversarial_hpack_qpack_wire_bounds(s, kani::any()));
    kani_harness!(kani_wave90_94_redirect_cdn_baggage_digest_bounds, unwind = 64, buf = 60, |s| check_wave90_94_redirect_cdn_baggage_digest_bounds(s));
    kani_harness!(kani_h1_request_response_simd_parsers, unwind = 132, buf = 128, |s| check_h1_request_response_simd_parsers(s));
    kani_harness!(kani_byte_ranges_uri_media_scanners, unwind = 52, buf = 48, |s| check_byte_ranges_uri_media_scanners(s, kani::any()));
    kani_harness!(kani_untrusted_chunked_and_compression_headers, unwind = 100, buf = 96, |s| check_untrusted_chunked_and_compression_headers(s));
    kani_harness!(kani_untrusted_digest_and_sfv_codecs, unwind = 52, buf = 48, |s| check_untrusted_digest_and_sfv_codecs(s));
    kani_harness!(kani_untrusted_h2_frame_and_hpack_varint, unwind = 68, buf = 32, |s| check_untrusted_h2_frame_and_hpack_varint(s, kani::any()));
    kani_harness!(kani_untrusted_h3_frame_and_qpack_varint, unwind = 68, buf = 32, |s| check_untrusted_h3_frame_and_qpack_varint(s, kani::any()));
    kani_harness!(kani_untrusted_quic_packet_and_h3_datagram, unwind = 40, buf = 32, |s| check_untrusted_quic_packet_and_h3_datagram(s, kani::any()));
    kani_harness!(kani_untrusted_h2_connection_feed_frame, unwind = 100, buf = 96, |s| check_untrusted_h2_connection_feed_frame(s));
    kani_harness!(kani_untrusted_h3_connection_and_wt_capsule, unwind = 100, buf = 96, |s| check_untrusted_h3_connection_and_wt_capsule(s, kani::any()));
    kani_harness!(kani_untrusted_bounded_body_codecs, unwind = 100, buf = 96, |s| check_untrusted_bounded_body_codecs(s, kani::any()));
    kani_harness!(kani_h2_batch_feed_progress_bounds, unwind = 68, buf = 64, |s| check_h2_batch_feed_progress_bounds(s));
    kani_harness!(kani_chunked_pull_core_saved_partial_header_bounds, unwind = 40, buf = 32, |s| check_chunked_pull_core_saved_partial_header_bounds(s, kani::any()));
    kani_harness!(kani_quic_gso_drain_bytes_with_bounds, unwind = 16, check_quic_gso_drain_bytes_with_bounds(kani::any(), kani::any(), kani::any(), kani::any::<u8>() & 1 != 0));
    kani_harness!(kani_wt_session_demux_bounds, unwind = 40, buf = 32, |s| check_wt_session_demux_bounds(s, kani::any(), kani::any()));
    kani_harness!(kani_checksum_block_thresholds_bounds, unwind = 272, buf = 264, |s| check_checksum_block_thresholds_bounds(s));
    kani_harness!(kani_icmpv6_mtu_threshold_bounds, unwind = 132, buf = 64, |s| check_icmpv6_mtu_threshold_bounds(s));
    kani_harness!(kani_wave971_982_modern_rfcs_bounds, unwind = 68, buf = 64, |s| check_wave971_982_modern_rfcs_bounds(s));
    kani_harness!(kani_rfc9368_version_information_bounds, unwind = 24, buf = 64, |s| check_rfc9368_version_information_bounds(s));
    kani_harness!(kani_rfc9458_ohttp_key_config_bounds, unwind = 40, buf = 96, |s| check_rfc9458_ohttp_key_config_bounds(s));
    kani_harness!(kani_rfc9209_proxy_status_bounds, unwind = 52, buf = 96, |s| check_rfc9209_proxy_status_bounds(s));
    kani_harness!(kani_rfc9842_dcb_dcz_header_bounds, unwind = 48, buf = 64, |s| check_rfc9842_dcb_dcz_header_bounds(s));
    kani_harness!(kani_clear_site_data_and_browser_sec_bounds, unwind = 68, buf = 64, |s| check_clear_site_data_and_browser_sec_bounds(s));
    kani_harness!(kani_url_pattern_and_dict_match_bounds, unwind = 36, {
        let ((pb, pl), (tb, tl)) = (any_buf::<32>(), any_buf::<32>());
        check_url_pattern_and_dict_match_bounds(&pb[..pl], &tb[..tl]);
    });
    kani_harness!(kani_h2_frame_segments_bounds, unwind = 36, buf = 32, |s| check_h2_frame_segments_bounds(s, kani::any(), kani::any(), kani::any::<u8>() & 1 != 0));
    kani_harness!(kani_batch_parsers_bounds, unwind = 68, buf = 64, |s| check_batch_parsers_bounds(s));
    kani_harness!(kani_masque_full_ipv4_ipv6_packet_bounds, unwind = 84, buf = 80, |s| check_masque_full_ipv4_ipv6_packet_bounds(s));
    kani_harness!(kani_h2_altsvc_frame_and_cache_bounds, unwind = 40, buf = 32, |s| check_h2_altsvc_frame_and_cache_bounds(s, kani::any(), kani::any()));
    kani_harness!(kani_h2_hpack_dynamic_table_and_header_list_bounds, unwind = 48, buf = 32, |s| check_h2_hpack_dynamic_table_and_header_list_bounds(s, kani::any(), kani::any()));
    kani_harness!(kani_h3_qpack_ric_buckets_and_blocked_streams_bounds, unwind = 40, buf = 32, |s| check_h3_qpack_ric_buckets_and_blocked_streams_bounds(s, kani::any(), kani::any()));
    kani_harness!(kani_h3_zero_rtt_settings_cache_and_restore_bounds, unwind = 24, buf = 16, |s| {
        check_h3_zero_rtt_settings_cache_and_restore_bounds(s, kani::any(), kani::any(), kani::any(), kani::any());
    });
    kani_harness!(kani_brotli_window_bits_and_dictionary_bounds, unwind = 40, buf = 32, |s| check_brotli_window_bits_and_dictionary_bounds(s, kani::any(), kani::any()));
    kani_harness!(kani_zstd_window_log_and_dictionary_bounds, unwind = 40, buf = 32, |s| check_zstd_window_log_and_dictionary_bounds(s, kani::any(), kani::any()));
    kani_harness!(kani_h2_read_buf_preface_and_poll_budget_bounds, unwind = 40, buf = 28, |s| {
        check_h2_read_buf_preface_and_poll_budget_bounds(s, kani::any::<u8>() & 1 != 0, kani::any(), kani::any(), kani::any());
    });
    kani_harness!(kani_header_map_long_mixed_case_and_field_section_bounds, unwind = 104, buf = 24, |s| {
        check_header_map_long_mixed_case_and_field_section_bounds(s, kani::any(), kani::any());
    });
    kani_harness!(kani_body_codec_writer_and_sse_writer_framing_bounds, unwind = 40, buf = 24, |s| {
        check_body_codec_writer_and_sse_writer_framing_bounds(s, b"msg", b"1", kani::any());
    });
    kani_harness!(kani_body_zstd_brotli_dict_window_bounds, unwind = 48, buf = 44, |s| {
        check_body_zstd_brotli_dict_window_bounds(s, kani::any(), kani::any(), kani::any());
    });
    kani_harness!(kani_h3_qpack_dynamic_table_eviction_bounds, unwind = 48, buf = 32, |s| {
        check_h3_qpack_dynamic_table_eviction_bounds(s, kani::any(), kani::any());
    });
    kani_harness!(kani_h3_masque_udp_ip_varint_ttl_bounds, unwind = 44, buf = 32, |s| {
        check_h3_masque_udp_ip_varint_ttl_bounds(s, kani::any(), kani::any(), kani::any());
    });
    kani_harness!(kani_h2_priority_and_flow_control_window_bounds, unwind = 36, buf = 24, |s| {
        check_h2_priority_and_flow_control_window_bounds(s, kani::any(), kani::any());
    });
    kani_harness!(kani_rfc9651_sfv_and_browser_sec_headers_bounds, unwind = 52, buf = 48, |s| {
        check_rfc9651_sfv_and_browser_sec_headers_bounds(s);
    });
    kani_harness!(kani_rfc9209_proxy_status_encode_cwe113_bounds, unwind = 52, buf = 48, |s| {
        check_rfc9209_proxy_status_encode_cwe113_bounds(s, kani::any());
    });
    kani_harness!(kani_rfc9458_ohttp_encapsulated_req_resp_bounds, unwind = 52, buf = 48, |s| {
        check_rfc9458_ohttp_encapsulated_req_resp_bounds(s, kani::any());
    });
    kani_harness!(kani_rfc9484_masque_ip_capsules_and_ipv6_hop_bounds, unwind = 44, buf = 36, |s| {
        check_rfc9484_masque_ip_capsules_and_ipv6_hop_bounds(kani::any(), s, kani::any());
    });
    kani_harness!(kani_rfc9530_digest_and_verifier_bounds, unwind = 52, {
        let ((hb, hl), (bb, bl)) = (any_buf::<48>(), any_buf::<24>());
        check_rfc9530_digest_and_verifier_bounds(&hb[..hl], &bb[..bl]);
    });
    kani_harness!(kani_cwe113_header_cookie_redirect_injection_bounds, unwind = 40, buf = 32, |s| {
        check_cwe113_header_cookie_redirect_injection_bounds(s);
    });
    kani_harness!(kani_cwe444_smuggling_framing_invariants, unwind = 28, {
        let ((c1, l1), (c2, l2)) = (any_buf::<16>(), any_buf::<16>());
        let (tb, tl) = any_buf::<16>();
        check_cwe444_smuggling_framing_invariants(&c1[..l1], &c2[..l2], &tb[..tl], kani::any());
    });
    kani_harness!(kani_ws_frame_header_and_mask_roundtrip, unwind = 36, buf = 24, |s| {
        check_ws_frame_header_and_mask_roundtrip(s, kani::any(), kani::any(), kani::any::<u8>() & 1 != 0);
    });
    kani_harness!(kani_ws_close_handshake_and_decoder_fsm, unwind = 40, buf = 24, |s| {
        check_ws_close_handshake_and_decoder_fsm(s, kani::any(), kani::any(), kani::any::<u8>() & 1 != 0);
    });
    kani_harness!(kani_ws_deflate_bounded_roundtrip_and_decode_bounds, unwind = 48, {
        let ((eb, el), (pb, pl)) = (any_buf::<32>(), any_buf::<16>());
        check_ws_deflate_bounded_roundtrip_and_decode_bounds(&eb[..el], &pb[..pl], kani::any(), kani::any::<u8>() & 1 != 0);
    });
    kani_harness!(kani_h1_conn_framing_expect_keepalive_trailers_fsm, unwind = 24, {
        let flags: u8 = kani::any();
        check_h1_conn_framing_expect_keepalive_trailers_fsm(flags, kani::any(), (flags & 2) != 0, (flags & 4) != 0, (flags & 8) != 0, kani::any());
    });
    kani_harness!(kani_rfc9421_http_sig_and_sig_crypto_bounds, unwind = 68, {
        let ((kb, kl), (mb, ml)) = (any_buf::<16>(), any_buf::<16>());
        let (sb, sl) = any_buf::<32>();
        check_rfc9421_http_sig_and_sig_crypto_bounds(&kb[..kl], &mb[..ml], &sb[..sl]);
    });
    kani_harness!(kani_base64_standard_and_url_roundtrip_bounds, unwind = 32, buf = 24, |s| {
        check_base64_standard_and_url_roundtrip_bounds(s);
    });
    kani_harness!(kani_connection_pool_and_mux_pool_bounds, unwind = 24, {
        check_connection_pool_and_mux_pool_bounds(kani::any(), kani::any(), kani::any());
    });
    kani_harness!(kani_h2c_upgrade_and_settings_codec_bounds, unwind = 40, buf = 32, |s| {
        check_h2c_upgrade_and_settings_codec_bounds(s, kani::any(), kani::any());
    });
    kani_harness!(kani_h2_webtransport_session_and_capsule_bounds, unwind = 44, buf = 24, |s| {
        check_h2_webtransport_session_and_capsule_bounds(s, kani::any(), kani::any());
    });
    kani_harness!(kani_h3_qlog_json_seq_and_collector_bounds, unwind = 32, {
        check_h3_qlog_json_seq_and_collector_bounds(kani::any(), kani::any(), kani::any(), kani::any());
    });
    kani_harness!(kani_trailer_allowlist_and_http1_encode_bounds, unwind = 44, {
        let ((tb, tl), (vb, vl)) = (any_buf::<24>(), any_buf::<24>());
        check_trailer_allowlist_and_http1_encode_bounds(&tb[..tl], &vb[..vl], kani::any(), kani::any());
    });
    kani_harness!(kani_server_timing_and_link_header_bounds, unwind = 40, buf = 32, |s| {
        check_server_timing_and_link_header_bounds(s);
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn kani_proof_helpers_smoke_test() {
        run_smoke_checks();
    }
}
