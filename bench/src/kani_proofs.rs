//! Bounded Kani formal verification harnesses for `marbhttp` codecs and parsers.
//!
//! Kept strictly inside `bench/` so all `marbhttp-*/src/` library crates remain
//! 100% free of test/verification code.

use marbhttp_body::{parse_chunk_size_line, BodyConfig, BodyError};
use marbhttp_body_secure::{SecureBodyConfig, SecureClDecoder, Step};
use marbhttp_h2::{FrameHeader, FrameType, H2Error, MAX_MAX_FRAME_SIZE};
use marbhttp_h3::{decode_prefixed_int, decode_varint, decode_varint_minimal, encode_varint, varint_len, H3FrameHeader, H3FrameType, UniStreamType, MAX_VARINT};
use marbhttp_header::range::{resolve_byte_ranges, ByteRangeSpec, ResolvedByteRange};
use marbhttp_header::span::{Header as SpanHeader, RequestN, Span as HeaderSpan};
use marbhttp_header_secure::prefixed_int::{self, PrefixedIntError};
use marbhttp_header_secure::{parse_content_length, ByteSink, SinkOverflow, Span};

const H2_STREAM_ID_MASK: u32 = 0x7fff_ffff;
const HEADER_MAX_TOTAL: usize = 1_048_576;

struct ArraySink<const N: usize> {
    buf: [u8; N],
    len: usize,
}

impl<const N: usize> ArraySink<N> {
    const fn new() -> Self {
        Self { buf: [0u8; N], len: 0 }
    }

    fn as_slice(&self) -> &[u8] {
        &self.buf[..self.len]
    }
}

impl<const N: usize> ByteSink for ArraySink<N> {
    fn try_push(&mut self, byte: u8) -> Result<(), SinkOverflow> {
        if self.len >= N {
            return Err(SinkOverflow);
        }
        self.buf[self.len] = byte;
        self.len += 1;
        Ok(())
    }

    fn try_extend_from_slice(&mut self, bytes: &[u8]) -> Result<(), SinkOverflow> {
        if bytes.len() > N - self.len {
            return Err(SinkOverflow);
        }
        let mut i = 0;
        while i < bytes.len() {
            self.buf[self.len + i] = bytes[i];
            i += 1;
        }
        self.len += bytes.len();
        Ok(())
    }

    fn len(&self) -> usize {
        self.len
    }

    fn truncate(&mut self, len: usize) {
        if len < self.len {
            self.len = len;
        }
    }
}

#[kani::proof]
#[kani::unwind(10)]
fn kani_content_length_bounds_and_no_panic() {
    let buf: [u8; 8] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= buf.len());
    let slice = &buf[..len];

    match parse_content_length(slice) {
        Some(_val) => {
            assert!(len > 0);
            let mut i = 0;
            while i < len {
                assert!(slice[i].is_ascii_digit());
                i += 1;
            }
        }
        None => {
            if len == 0 {
                assert!(slice.is_empty());
            }
        }
    }
}

#[kani::proof]
#[kani::unwind(22)]
fn kani_content_length_u64_overflow_boundary() {
    let mut buf = [0u8; 20];
    buf[..19].copy_from_slice(b"1844674407370955161");
    buf[19] = kani::any();

    let res = parse_content_length(&buf);
    if (b'0'..=b'5').contains(&buf[19]) {
        assert_eq!(res, Some(18_446_744_073_709_551_610 + u64::from(buf[19] - b'0')));
    } else {
        assert_eq!(res, None);
    }
}

#[kani::proof]
fn kani_byte_range_resolve_bounds_arbitrary_u64() {
    let kind: u8 = kani::any();
    let a: u64 = kani::any();
    let b: u64 = kani::any();
    let spec = match kind % 3 {
        0 => {
            kani::assume(a <= b);
            ByteRangeSpec::FromTo(a, b)
        }
        1 => ByteRangeSpec::From(a),
        _ => ByteRangeSpec::Suffix(a),
    };
    let resource_len: u64 = kani::any();
    let mut resolved = [ResolvedByteRange { start: 0, end: 0 }; 1];

    if let Ok(rc) = resolve_byte_ranges(&[spec], resource_len, &mut resolved) {
        assert!(rc <= 1);
        if rc == 1 {
            assert!(resource_len > 0);
            assert!(resolved[0].start <= resolved[0].end);
            assert!(resolved[0].end < resource_len);
        }
    }
}

#[kani::proof]
#[kani::unwind(2)]
fn kani_prefixed_int_invalid_prefix_rejected() {
    let buf: [u8; 2] = kani::any();
    let prefix_bits: u8 = kani::any();
    kani::assume(prefix_bits == 0 || prefix_bits > 8);

    assert_eq!(prefixed_int::decode(&buf, prefix_bits), Err(PrefixedIntError::Overflow));
    assert_eq!(prefixed_int::encoded_len(kani::any(), prefix_bits), 0);
    let mut sink = ArraySink::<4>::new();
    assert_eq!(prefixed_int::encode_into(kani::any(), prefix_bits, 0, &mut sink), Err(SinkOverflow));
}

#[kani::proof]
#[kani::unwind(6)]
fn kani_prefixed_int_decode_bounds_and_roundtrip() {
    let buf: [u8; 4] = kani::any();
    let len: usize = kani::any();
    let prefix_bits: u8 = kani::any();
    kani::assume(len <= buf.len());
    kani::assume((1..=8).contains(&prefix_bits));

    if let Ok((val, consumed)) = prefixed_int::decode(&buf[..len], prefix_bits) {
        assert!(consumed >= 1 && consumed <= len);
        let mut sink = ArraySink::<6>::new();
        prefixed_int::encode_into(val, prefix_bits, buf[0], &mut sink).expect("decoded value always re-encodes");
        let encoded = sink.as_slice();
        assert!(encoded.len() >= 1 && encoded.len() <= consumed);

        let mask = ((1u16 << prefix_bits) - 1) as u8;
        assert_eq!(encoded[0] & !mask, buf[0] & !mask);

        let (rt_val, rt_consumed) = prefixed_int::decode(encoded, prefix_bits).expect("encoded prefixed int decodes");
        assert_eq!(rt_val, val);
        assert_eq!(rt_consumed, encoded.len());
    }
}

#[kani::proof]
#[kani::unwind(12)]
fn kani_prefixed_int_encode_roundtrip_u64() {
    let val: u64 = kani::any();
    let first_prefix: u8 = kani::any();
    let prefix_bits: u8 = 5;

    let mut sink = ArraySink::<11>::new();
    prefixed_int::encode_into(val, prefix_bits, first_prefix, &mut sink).expect("any u64 fits in 11 bytes");
    let encoded = sink.as_slice();
    assert!(encoded.len() >= 1 && encoded.len() <= 11);

    let (dec_val, dec_consumed) = decode_prefixed_int(encoded, prefix_bits).expect("QPACK prefixed int decodes");
    assert_eq!(dec_val, val);
    assert_eq!(dec_consumed, encoded.len());
}

#[kani::proof]
fn kani_h2_frame_header_roundtrip() {
    let raw: [u8; 9] = kani::any();
    let short_len: usize = kani::any();
    kani::assume(short_len < 9);
    assert_eq!(FrameHeader::decode(&raw[..short_len]), Err(H2Error::Incomplete));

    let hdr = FrameHeader::decode(&raw).expect("9 bytes always decode");
    assert!(hdr.length <= MAX_MAX_FRAME_SIZE);
    assert!(hdr.stream_id <= H2_STREAM_ID_MASK);
    assert_eq!(hdr.stream_id & 0x8000_0000, 0);

    let mut out = [0u8; 9];
    hdr.encode(&mut out).expect("valid header encodes");
    let decoded = FrameHeader::decode(&out).expect("re-encoded header decodes");
    assert_eq!(decoded, hdr);
}

#[kani::proof]
fn kani_h2_frame_header_encode_bounds() {
    let length: u32 = kani::any();
    let stream_id: u32 = kani::any();
    let ty: u8 = kani::any();
    let flags: u8 = kani::any();

    let hdr = FrameHeader { length, frame_type: FrameType::from_u8(ty), flags, stream_id };
    let mut out = [0u8; 9];
    let res = hdr.encode(&mut out);

    if length > MAX_MAX_FRAME_SIZE {
        assert_eq!(res, Err(H2Error::FrameSizeError));
    } else if stream_id > H2_STREAM_ID_MASK {
        assert_eq!(res, Err(H2Error::InvalidStreamId));
    } else {
        assert!(res.is_ok());
        let decoded = FrameHeader::decode(&out).expect("valid encoded header decodes");
        assert_eq!(decoded, hdr);
    }
}

#[kani::proof]
fn kani_span_get_slice_bounds() {
    let buf: [u8; 16] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= buf.len());
    let span = Span { off: kani::any(), len: kani::any() };

    let end = (span.off as usize).checked_add(span.len as usize);
    match span.get(&buf[..len]) {
        Some(sub) => {
            assert!(end.is_some_and(|e| e <= len));
            assert_eq!(sub.len(), span.len as usize);
        }
        None => {
            assert!(end.is_none_or(|e| e > len));
        }
    }
}

#[kani::proof]
#[kani::unwind(12)]
fn kani_h2_frame_header_encode_into_sink_bounds() {
    let raw: [u8; 9] = kani::any();
    let hdr = FrameHeader::decode(&raw).expect("9 bytes always decode");

    let mut small = ArraySink::<8>::new();
    assert!(hdr.encode_into(&mut small).is_err());

    let mut exact = ArraySink::<9>::new();
    hdr.encode_into(&mut exact).expect("9-byte sink fits FrameHeader");
    assert_eq!(exact.as_slice().len(), 9);
    assert_eq!(FrameHeader::decode(exact.as_slice()), Ok(hdr));
}

#[kani::proof]
fn kani_quic_varint_decode_bounds_and_roundtrip() {
    let buf: [u8; 8] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= buf.len());

    if let Ok((val, consumed)) = decode_varint(&buf[..len]) {
        assert!(consumed == 1 || consumed == 2 || consumed == 4 || consumed == 8);
        assert!(consumed <= len);
        assert!(val <= MAX_VARINT);

        let mut encoded = [0u8; 8];
        let written = encode_varint(val, &mut encoded).expect("valid varint encodes");
        assert_eq!(Some(written), varint_len(val));
        assert!(written <= consumed);
        let (roundtrip_val, roundtrip_consumed) = decode_varint(&encoded[..written]).expect("encoded varint decodes");
        assert_eq!(roundtrip_val, val);
        assert_eq!(roundtrip_consumed, written);
        assert_eq!(decode_varint_minimal(&encoded[..written]), Ok((val, written)));
        if written < consumed {
            assert!(decode_varint_minimal(&buf[..len]).is_err());
        }
    }
}

#[kani::proof]
#[kani::unwind(18)]
fn kani_h3_frame_header_decode_and_roundtrip() {
    let buf: [u8; 4] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= buf.len());

    if let Ok((hdr, consumed)) = H3FrameHeader::decode(&buf[..len]) {
        assert!(consumed >= 2 && consumed <= len);
        assert!(hdr.length <= MAX_VARINT);
        assert!(!H3FrameType::is_reserved_h2(hdr.frame_type.as_u64()));

        let mut sink = ArraySink::<16>::new();
        let written = hdr.encode(&mut sink).expect("valid H3 frame header encodes");
        assert_eq!(written, sink.as_slice().len());
        assert!(written >= 2 && written <= consumed);

        let (rt_hdr, rt_consumed) = H3FrameHeader::decode(sink.as_slice()).expect("encoded H3 frame header decodes");
        assert_eq!(rt_hdr, hdr);
        assert_eq!(rt_consumed, written);
    }
}

#[kani::proof]
#[kani::unwind(10)]
fn kani_h3_uni_stream_type_decode_and_roundtrip() {
    let buf: [u8; 8] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= buf.len());

    if let Ok((st, consumed)) = UniStreamType::decode(&buf[..len]) {
        assert!(consumed == 1 || consumed == 2 || consumed == 4 || consumed == 8);
        assert!(consumed <= len);

        let mut sink = ArraySink::<8>::new();
        let written = st.encode(&mut sink).expect("valid UniStreamType encodes");
        assert_eq!(written, sink.as_slice().len());
        assert!(written <= consumed);
        let (rt, rt_consumed) = UniStreamType::decode(sink.as_slice()).expect("encoded UniStreamType decodes");
        assert_eq!(rt, st);
        assert_eq!(rt_consumed, written);
    }
}

#[kani::proof]
#[kani::unwind(20)]
fn kani_chunk_size_hex_overflow_boundary() {
    let mut buf = [0u8; 19];
    buf[..16].fill(b'f');
    buf[16] = kani::any();
    buf[17] = b'\r';
    buf[18] = b'\n';

    let cfg = BodyConfig::new().with_max_extension(0);
    let res = parse_chunk_size_line(&buf, 0, &cfg);
    if buf[16].is_ascii_hexdigit() {
        assert_eq!(res, Err(BodyError::ChunkSizeOverflow));
    }
}

#[kani::proof]
fn kani_secure_cl_decoder_bounds_and_no_panic() {
    let buf: [u8; 8] = kani::any();
    let len: usize = kani::any();
    let content_length: u64 = kani::any();
    kani::assume(len <= buf.len());

    let cfg = SecureBodyConfig::default();
    if let Ok(mut dec) = SecureClDecoder::new(content_length, cfg) {
        if let Ok(step) = dec.step(&buf[..len]) {
            match step {
                Step::Data { data, consumed } => {
                    assert!(consumed <= len);
                    assert_eq!(data.len(), consumed);
                    assert!((consumed as u64) <= content_length);
                }
                Step::End { trailers, consumed } => {
                    assert!(trailers.is_empty());
                    assert!(consumed <= len);
                    assert!((consumed as u64) <= content_length);
                }
                Step::Incomplete { consumed } => {
                    assert_eq!(consumed, 0);
                }
            }
        }
    }
}

#[kani::proof]
fn kani_header_span_max_total_no_overflow() {
    let off: u32 = kani::any();
    let len: u32 = kani::any();
    let span = HeaderSpan { off, len };

    // Arbitrary u32 offsets/lengths must never panic or wrap in as_range().
    let range = span.as_range();
    assert_eq!(range.start, off as usize);
    assert_eq!(range.end, (off as usize).saturating_add(len as usize));
    assert!(range.start <= range.end);
    assert_eq!(span.is_empty(), len == 0);

    // Within marbhttp-header's MAX_TOTAL = 1_048_576 cap, end never overflows u32 or usize.
    if (off as usize) <= HEADER_MAX_TOTAL && (len as usize) <= HEADER_MAX_TOTAL - (off as usize) {
        let checked_end = (off as usize).checked_add(len as usize);
        assert_eq!(checked_end, Some(range.end));
        assert!(range.end <= HEADER_MAX_TOTAL);
        assert!(range.end <= u32::MAX as usize);
        let u32_end = off.checked_add(len);
        assert_eq!(u32_end.map(|e| e as usize), Some(range.end));
    }
}

#[kani::proof]
fn kani_header_span_as_slice_non_panicking() {
    let buf: [u8; 16] = kani::any();
    let buf_len: usize = kani::any();
    kani::assume(buf_len <= buf.len());
    let off: u32 = kani::any();
    let len: u32 = kani::any();
    kani::assume((off as usize) <= buf_len);
    kani::assume((len as usize) <= buf_len - (off as usize));

    let span = HeaderSpan { off, len };
    let view = &buf[..buf_len];
    let sliced = span.as_slice(view);
    let got = span.get(view).expect("in-bounds span must return Some");
    assert_eq!(sliced.len(), len as usize);
    assert_eq!(sliced.is_empty(), span.is_empty());
    assert_eq!(sliced.as_ptr(), got.as_ptr());
    assert_eq!(sliced.len(), got.len());
}

#[kani::proof]
fn kani_header_request_slice_checked_bounds() {
    let buf: [u8; 16] = kani::any();
    let buf_len: usize = kani::any();
    kani::assume(buf_len <= buf.len());
    let mut req = RequestN::<2>::default();
    req.count = kani::any();
    req.headers[0] = SpanHeader { name: HeaderSpan { off: kani::any(), len: kani::any() }, value: HeaderSpan { off: kani::any(), len: kani::any() } };
    req.headers[1] = SpanHeader { name: HeaderSpan { off: kani::any(), len: kani::any() }, value: HeaderSpan { off: kani::any(), len: kani::any() } };
    let idx: usize = kani::any();

    let view = &buf[..buf_len];
    match req.header_slice_checked(view, idx) {
        Some((name, val)) => {
            assert!(idx < req.count && idx < 2);
            let h = req.headers[idx];
            let exp_n = h.name.as_slice(view);
            let exp_v = h.value.as_slice(view);
            assert_eq!((name.as_ptr(), name.len()), (exp_n.as_ptr(), exp_n.len()));
            assert_eq!((val.as_ptr(), val.len()), (exp_v.as_ptr(), exp_v.len()));
        }
        None => {
            if req.count <= 2 && idx < req.count {
                let h = req.headers[idx];
                assert!(h.name.get(view).is_none() || h.value.get(view).is_none());
            }
        }
    }
}
