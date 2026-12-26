use bytes::Bytes;
use std::{hint::black_box, io::Cursor};
mod coding;
mod packet_hdr;
mod timing;
mod varint;
pub use varint::VarInt;

fn decode_varint_once(buf: &[u8], expected_count: usize) -> usize {
    use coding::Codec;
    let (mut cur, mut acc, mut count) = (Cursor::new(buf), 0usize, 0usize);
    while (cur.position() as usize) < buf.len() {
        let start = cur.position() as usize; let Ok(v) = VarInt::decode(&mut cur) else { return 0 };
        acc = acc.wrapping_add(v.into_inner() as usize).wrapping_add((cur.position() as usize) - start); count += 1;
    }
    if expected_count != 0 && count != expected_count { 0 } else { acc }
}
fn parse_varints(buf: &[u8]) -> Vec<VarInt> {
    use coding::Codec;
    let (mut cur, mut out) = (Cursor::new(buf), Vec::new());
    while (cur.position() as usize) < buf.len() {
        let Ok(v) = VarInt::decode(&mut cur) else { break };
        out.push(v);
    }
    out
}
fn encode_varint_once(vals: &[VarInt], out: &mut Vec<u8>) -> usize {
    use coding::Codec;
    let mut acc = 0usize;
    for &v in vals {
        out.clear(); v.encode(out);
        acc = acc.wrapping_add(out[0] as usize).wrapping_add(out.len());
    }
    acc
}
fn decode_quic_header_once(buf: &[u8], dcid_len: usize) -> usize {
    let (parser, mut cur) = (packet_hdr::FixedLengthConnectionIdParser::new(dcid_len), Cursor::new(buf));
    match packet_hdr::Header::decode(&mut cur, &parser, &[1u32], false) {
        Ok(packet_hdr::Header::Initial(h)) => (h.version as usize).wrapping_add(h.dst_cid.len()).wrapping_add(h.src_cid.len()).wrapping_add(h.len as usize).wrapping_add(1),
        Ok(packet_hdr::Header::Short { spin, dst_cid }) => dst_cid.len() + usize::from(spin) + 1,
        Ok(_) => 1, Err(_) => 0,
    }
}
fn encode_quic_header_once(hdr: &packet_hdr::EncodeHeader, out: &mut Vec<u8>) -> usize {
    out.clear();
    let pe = hdr.encode(out);
    pe.header_len + usize::from(out[0])
}
fn main() {
    for p in &timing::init_ext_bench("quinn-bench") {
        match (p.kind.as_str(), p.name.as_str()) {
            ("quic", "quic_varint_decode") => {
                timing::run_ext_row("h3", &p.name, "quinn", p.wire_bytes, || decode_varint_once(black_box(&p.raw), p.expected_count));
                let vals = parse_varints(&p.raw);
                let mut out = Vec::with_capacity(16);
                timing::run_ext_row("h3", "quic_varint_encode", "quinn", p.wire_bytes, || encode_varint_once(black_box(&vals), &mut out));
            }
            ("quic", "quic_initial_header_decode") => {
                timing::run_ext_row("h3", &p.name, "quinn", p.wire_bytes, || decode_quic_header_once(black_box(&p.raw), 8));
                let (parser, mut cur) = (packet_hdr::FixedLengthConnectionIdParser::new(8), Cursor::new(p.raw.as_slice()));
                if let Ok(packet_hdr::Header::Initial(h)) = packet_hdr::Header::decode(&mut cur, &parser, &[1u32], false) {
                    let hdr = packet_hdr::EncodeHeader::Initial(packet_hdr::InitialHeader {
                        dst_cid: h.dst_cid, src_cid: h.src_cid, token: Bytes::copy_from_slice(&p.raw[h.token_pos]),
                        number: packet_hdr::PacketNumber::U16(1), version: h.version,
                    });
                    let mut out = Vec::with_capacity(64);
                    let hdr_len = hdr.encode(&mut out).header_len;
                    timing::run_ext_row("h3", "quic_initial_header_encode", "quinn", hdr_len, || encode_quic_header_once(black_box(&hdr), &mut out));
                }
            }
            ("quic", "quic_short_header_decode") => {
                timing::run_ext_row("h3", &p.name, "quinn", p.wire_bytes, || decode_quic_header_once(black_box(&p.raw), 8));
                let (parser, mut cur) = (packet_hdr::FixedLengthConnectionIdParser::new(8), Cursor::new(p.raw.as_slice()));
                if let Ok(packet_hdr::Header::Short { spin, dst_cid }) = packet_hdr::Header::decode(&mut cur, &parser, &[1u32], false) {
                    let hdr = packet_hdr::EncodeHeader::Short { spin, key_phase: false, dst_cid, number: packet_hdr::PacketNumber::U16(1) };
                    let mut out = Vec::with_capacity(32);
                    let hdr_len = hdr.encode(&mut out).header_len;
                    timing::run_ext_row("h3", "quic_short_header_encode", "quinn", hdr_len, || encode_quic_header_once(black_box(&hdr), &mut out));
                }
            }
            _ => {}
        }
    }
}
