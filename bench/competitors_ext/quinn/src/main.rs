use std::hint::black_box;
use std::io::Cursor;

mod coding;
mod packet_hdr;
mod timing;
mod varint;

pub use varint::VarInt;

fn decode_varint_once(buf: &[u8], expected_count: usize) -> usize {
    use coding::Codec;
    let (mut cur, mut acc, mut count) = (Cursor::new(buf), 0usize, 0usize);
    while (cur.position() as usize) < buf.len() {
        let start = cur.position() as usize;
        let Ok(v) = VarInt::decode(&mut cur) else { return 0 };
        acc = acc.wrapping_add(v.into_inner() as usize).wrapping_add((cur.position() as usize) - start);
        count += 1;
    }
    if expected_count != 0 && count != expected_count { 0 } else { acc }
}

fn decode_quic_header_once(buf: &[u8], dcid_len: usize) -> usize {
    let parser = packet_hdr::FixedLengthConnectionIdParser::new(dcid_len);
    let mut cur = Cursor::new(buf);
    match packet_hdr::Header::decode(&mut cur, &parser, &[1u32], false) {
        Ok(packet_hdr::Header::Initial(h)) => (h.version as usize).wrapping_add(h.dst_cid.len()).wrapping_add(h.src_cid.len()).wrapping_add(h.len as usize).wrapping_add(1),
        Ok(packet_hdr::Header::Short { spin, dst_cid }) => dst_cid.len() + usize::from(spin) + 1,
        Ok(_) => 1,
        Err(_) => 0,
    }
}

fn main() {
    let payloads = timing::init_ext_bench("quinn-bench");
    for p in &payloads {
        match (p.kind.as_str(), p.name.as_str()) {
            ("quic", "quic_varint_decode") => timing::run_ext_row("h3", &p.name, "quinn", p.wire_bytes, || decode_varint_once(black_box(&p.raw), p.expected_count)),
            ("quic", "quic_initial_header_decode") => timing::run_ext_row("h3", &p.name, "quinn", p.wire_bytes, || decode_quic_header_once(black_box(&p.raw), 8)),
            ("quic", "quic_short_header_decode") => timing::run_ext_row("h3", &p.name, "quinn", p.wire_bytes, || decode_quic_header_once(black_box(&p.raw), 8)),
            _ => {}
        }
    }
}
