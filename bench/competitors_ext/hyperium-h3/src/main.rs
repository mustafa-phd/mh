use bytes::{Buf, Bytes};
use std::{hint::black_box, io::Cursor};
mod webtransport {
    use crate::proto::{coding::{Decode, Encode, UnexpectedEnd}, varint::VarInt};
    use bytes::{Buf, BufMut};
    #[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)] pub struct SessionId(pub u64);
    impl SessionId { pub fn into_inner(self) -> u64 { self.0 } }
    impl Decode for SessionId { fn decode<B: Buf>(buf: &mut B) -> Result<Self, UnexpectedEnd> { Ok(Self(VarInt::decode(buf)?.into_inner())) } }
    impl Encode for SessionId { fn encode<B: BufMut>(&self, buf: &mut B) { VarInt::from_u64(self.0).unwrap().encode(buf); } }
}
mod proto { pub mod coding; pub mod frame; pub mod push; pub mod stream; pub mod varint; }
mod h3_harness;
mod qpack;
mod timing;

fn decode_qpack_stateless(buf: &[u8], exp: usize) -> usize { qpack::decode_stateless(&mut Cursor::new(buf), 65_536).ok().filter(|d| d.fields.len() == exp).map_or(0, |d| d.fields.iter().map(|f| f.name.len() + f.value.len()).sum()) }
fn encode_qpack_stateless(headers: &[qpack::HeaderField], out: &mut Vec<u8>) -> usize { out.clear(); if qpack::encode_stateless(out, headers).is_err() { 0 } else { out.len() } }
fn decode_h3_frame_header_once(buf: &[u8]) -> usize {
    use proto::{coding::Decode, varint::VarInt}; let mut cur = Cursor::new(buf);
    let (Ok(ty), Ok(len)) = (VarInt::decode(&mut cur), VarInt::decode(&mut cur)) else { return 0 };
    (ty.into_inner() as usize) + (len.into_inner() as usize) + (cur.position() as usize)
}
fn decode_quic_varint_once(buf: &[u8], exp: usize) -> usize {
    use proto::{coding::Decode, varint::VarInt}; let (mut cur, mut acc, mut n) = (Cursor::new(buf), 0usize, 0usize);
    while (cur.position() as usize) < buf.len() { let st = cur.position() as usize; let Ok(v) = VarInt::decode(&mut cur) else { return 0 }; acc = acc.wrapping_add(v.into_inner() as usize).wrapping_add((cur.position() as usize) - st); n += 1; }
    if exp != 0 && n != exp { 0 } else { acc }
}
fn decode_h3_frames_once(buf: &Bytes, exp: usize) -> usize {
    let (mut cur, mut acc, mut frames) = (buf.clone(), 0usize, 0usize);
    while cur.has_remaining() {
        match proto::frame::Frame::<proto::frame::PayloadLen>::decode(&mut cur) {
            Ok(proto::frame::Frame::Data(pl)) => { let l = pl.0 as usize; if cur.remaining() < l { return 0; } cur.advance(l); acc += l; }
            Ok(proto::frame::Frame::Headers(h)) => acc += h.len(), Ok(_) => acc += 1,
            Err(proto::frame::FrameError::UnknownFrame { ty, len }) => { let l = len as usize; if cur.remaining() < l { return 0; } cur.advance(l); acc += (ty as usize) + l; }
            Err(_) => return 0,
        }
        frames += 1;
    }
    if frames != exp { 0 } else { acc }
}
fn main() {
    for p in &timing::init_ext_bench("hyperium-h3-bench") {
        if h3_harness::skip_dynamic_h3(p, "hyperium-h3", "stateless_only") {
            continue;
        }
        match (p.kind.as_str(), p.name.as_str()) {
            ("h3", _) => timing::run_ext_row("h3", &p.name, "hyperium-h3", p.wire_bytes, || {
                decode_qpack_stateless(black_box(&p.raw), p.expected_count)
            }),
            ("h3-varied", _) => {
                h3_harness::run_h3_varied_decode(p, "hyperium-h3", "stateless_only", decode_qpack_stateless)
            }
            ("h3-validate", _) => {
                timing::print_tsv_skipped("h3", &p.name, "hyperium-h3", p.wire_bytes, "no_standalone_h3_validator")
            }
            ("h3-conn", _) => {
                timing::print_tsv_skipped("h3", &p.name, "hyperium-h3", p.wire_bytes, "no_standalone_h3_conn")
            }
            ("h3-conn-varied", _) => h3_harness::skip_h3_conn_varied(p, "hyperium-h3"),
            ("h3-encode", _) => {
                let (hs, mut out): (Vec<_>, _) = (
                    timing::parse_kv_headers(&p.raw)
                        .into_iter()
                        .map(|(k, v)| qpack::HeaderField::new(k, v))
                        .collect(),
                    Vec::with_capacity(4096),
                );
                timing::run_ext_row("h3", &p.name, "hyperium-h3", p.wire_bytes, || {
                    encode_qpack_stateless(black_box(&hs), &mut out)
                });
            }
            ("h3-encode-varied", _) => {
                let mut out = Vec::with_capacity(4096);
                h3_harness::run_h3_varied_encode(
                    p,
                    "hyperium-h3",
                    "stateless_only",
                    |k, v| qpack::HeaderField::new(k, v),
                    |hs| encode_qpack_stateless(hs, &mut out),
                );
            }
            ("h3-frame", "marb-h3-frame-data-large") => {
                let b = Bytes::copy_from_slice(&p.raw);
                timing::run_ext_row("h3", &p.name, "hyperium-h3", p.wire_bytes, || {
                    decode_h3_frames_once(black_box(&b), p.expected_count)
                });
            }
            ("h3-frame", "h3_frame_header_decode") => {
                timing::run_ext_row("h3", &p.name, "hyperium-h3", p.wire_bytes, || {
                    decode_h3_frame_header_once(black_box(&p.raw))
                })
            }
            ("quic", "quic_varint_decode") => {
                timing::run_ext_row("h3", &p.name, "hyperium-h3", p.wire_bytes, || {
                    decode_quic_varint_once(black_box(&p.raw), p.expected_count)
                })
            }
            _ => {}
        }
    }
}
