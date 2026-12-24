use std::hint::black_box;
use std::io::Cursor;

mod coding;
mod packet_hdr;
mod timing;
mod varint;

pub use varint::VarInt;

fn decode_varint_once(buf: &[u8]) -> usize {
    use coding::Codec;
    let mut cur = Cursor::new(buf);
    VarInt::decode(&mut cur).map(|v| (v.into_inner() as usize) + (cur.position() as usize)).unwrap_or(0)
}

fn decode_quic_header_once(buf: &[u8], dcid_len: usize) -> usize {
    let mut cur = Cursor::new(buf);
    match packet_hdr::decode_header(&mut cur, dcid_len) {
        Ok(val) => val,
        Err(_) => 0,
    }
}

fn main() {
    let payloads = timing::init_ext_bench("quinn-bench");
    for p in &payloads {
        match (p.kind.as_str(), p.name.as_str()) {
            ("quic", "quic_varint_decode") => timing::run_ext_row("h3", &p.name, "quinn", p.wire_bytes, || {
                decode_varint_once(black_box(&p.raw))
            }),
            ("quic", "quic_initial_header_decode") => timing::run_ext_row("h3", &p.name, "quinn", p.wire_bytes, || {
                decode_quic_header_once(black_box(&p.raw), 0)
            }),
            ("quic", "quic_short_header_decode") => timing::run_ext_row("h3", &p.name, "quinn", p.wire_bytes, || {
                decode_quic_header_once(black_box(&p.raw), 8)
            }),
            _ => {}
        }
    }
}
