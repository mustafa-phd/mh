use std::hint::black_box;
use std::io::Cursor;

use bytes::{Buf, Bytes};

mod webtransport {
    use crate::proto::{coding::{Decode, Encode, UnexpectedEnd}, varint::VarInt};
    use bytes::{Buf, BufMut};

    #[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
    pub struct SessionId(pub u64);
    impl SessionId { pub fn into_inner(self) -> u64 { self.0 } }
    impl Decode for SessionId { fn decode<B: Buf>(buf: &mut B) -> Result<Self, UnexpectedEnd> { Ok(Self(VarInt::decode(buf)?.into_inner())) } }
    impl Encode for SessionId { fn encode<B: BufMut>(&self, buf: &mut B) { VarInt::from_u64(self.0).unwrap().encode(buf); } }
}

mod proto {
    pub mod coding;
    pub mod frame;
    pub mod push;
    pub mod stream;
    pub mod varint;
}
mod qpack;
mod timing;

fn decode_qpack_stateless(buf: &[u8], expected_count: usize) -> usize {
    let Ok(decoded) = qpack::decode_stateless(&mut Cursor::new(buf), 65_536) else { return 0 };
    if decoded.fields.len() != expected_count { 0 } else { decoded.fields.iter().map(|f| f.name.len() + f.value.len()).sum() }
}

fn encode_qpack_stateless(headers: &[qpack::HeaderField], out: &mut Vec<u8>) -> usize {
    out.clear();
    if qpack::encode_stateless(out, headers).is_err() { 0 } else { out.len() }
}

fn decode_h3_frame_header_once(buf: &[u8]) -> usize {
    use proto::coding::Decode;
    let mut cur = Cursor::new(buf);
    let (Ok(ty), Ok(len)) = (proto::varint::VarInt::decode(&mut cur), proto::varint::VarInt::decode(&mut cur)) else { return 0 };
    (ty.into_inner() as usize) + (len.into_inner() as usize) + (cur.position() as usize)
}

fn decode_quic_varint_once(buf: &[u8], expected_count: usize) -> usize {
    use proto::coding::Decode;
    let (mut cur, mut acc, mut count) = (Cursor::new(buf), 0usize, 0usize);
    while (cur.position() as usize) < buf.len() {
        let start = cur.position() as usize;
        let Ok(v) = proto::varint::VarInt::decode(&mut cur) else { return 0 };
        acc = acc.wrapping_add(v.into_inner() as usize).wrapping_add((cur.position() as usize) - start);
        count += 1;
    }
    if expected_count != 0 && count != expected_count { 0 } else { acc }
}

fn decode_h3_frames_once(buf: &Bytes, expected_frames: usize) -> usize {
    let (mut cur, mut acc, mut frames) = (buf.clone(), 0usize, 0usize);
    while cur.has_remaining() {
        match proto::frame::Frame::<proto::frame::PayloadLen>::decode(&mut cur) {
            Ok(proto::frame::Frame::Data(pl)) => {
                let len = pl.0 as usize;
                if cur.remaining() < len { return 0; }
                cur.advance(len); acc += len;
            }
            Ok(proto::frame::Frame::Headers(h)) => acc += h.len(),
            Ok(_) => acc += 1,
            Err(proto::frame::FrameError::UnknownFrame { ty, len }) => {
                let len = len as usize;
                if cur.remaining() < len { return 0; }
                cur.advance(len); acc += (ty as usize) + len;
            }
            Err(_) => return 0,
        }
        frames += 1;
    }
    if frames != expected_frames { 0 } else { acc }
}

fn main() {
    let payloads = timing::init_ext_bench("hyperium-h3-bench");
    for p in &payloads {
        if matches!(p.kind.as_str(), "h3" | "h3-encode") && p.init.is_some() {
            timing::print_tsv_skipped("h3", &p.name, "hyperium-h3", p.wire_bytes, "stateless_only");
            continue;
        }
        match (p.kind.as_str(), p.name.as_str()) {
            ("h3", _) => timing::run_ext_row("h3", &p.name, "hyperium-h3", p.wire_bytes, || decode_qpack_stateless(black_box(&p.raw), p.expected_count)),
            ("h3-encode", _) => {
                let headers: Vec<_> = timing::parse_kv_headers(&p.raw).into_iter().map(|(k, v)| qpack::HeaderField::new(k, v)).collect();
                let mut out = Vec::with_capacity(4096);
                timing::run_ext_row("h3", &p.name, "hyperium-h3", p.wire_bytes, || encode_qpack_stateless(black_box(&headers), &mut out));
            }
            ("h3-frame", "marb-h3-frame-data-large") => {
                let bytes = Bytes::copy_from_slice(&p.raw);
                timing::run_ext_row("h3", &p.name, "hyperium-h3", p.wire_bytes, || decode_h3_frames_once(black_box(&bytes), p.expected_count));
            }
            ("h3-frame", "h3_frame_header_decode") => timing::run_ext_row("h3", &p.name, "hyperium-h3", p.wire_bytes, || decode_h3_frame_header_once(black_box(&p.raw))),
            ("quic", "quic_varint_decode") => timing::run_ext_row("h3", &p.name, "hyperium-h3", p.wire_bytes, || decode_quic_varint_once(black_box(&p.raw), p.expected_count)),
            _ => {}
        }
    }
}
