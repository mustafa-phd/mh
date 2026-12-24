use std::hint::black_box;

use s2n_codec::{DecoderBuffer, DecoderBufferMut, DecoderValue};
use s2n_quic_core::connection::id::ConnectionInfo;
use s2n_quic_core::inet::SocketAddress;
use s2n_quic_core::packet::ProtectedPacket;
use s2n_quic_core::varint::VarInt;

mod timing;

fn decode_varint_once(buf: &[u8], expected_count: usize) -> usize {
    let (mut dec, mut acc, mut count) = (DecoderBuffer::new(buf), 0usize, 0usize);
    while !dec.is_empty() {
        let before = dec.len();
        let Ok((val, rem)) = VarInt::decode(dec) else { return 0 };
        let used = before - rem.len();
        acc = acc.wrapping_add(val.as_u64() as usize).wrapping_add(used);
        dec = rem;
        count += 1;
    }
    if expected_count != 0 && count != expected_count { 0 } else { acc }
}

fn decode_packet_once(buf: &mut [u8], conn_info: &ConnectionInfo, cid_len: usize) -> usize {
    let Ok((pkt, _rem)) = ProtectedPacket::decode(DecoderBufferMut::new(buf), conn_info, &cid_len) else { return 0 };
    pkt.destination_connection_id().len()
        + pkt.source_connection_id().map_or(0, <[u8]>::len)
        + pkt.version().unwrap_or(0) as usize
        + 1
}

fn main() {
    let payloads = timing::init_ext_bench("s2n-quic-bench");
    let remote = SocketAddress::default();
    let conn_info = ConnectionInfo::new(&remote);
    for p in &payloads {
        match (p.kind.as_str(), p.name.as_str()) {
            ("quic", "quic_varint_decode") => timing::run_ext_row("h3", &p.name, "s2n-quic", p.wire_bytes, || decode_varint_once(black_box(&p.raw), p.expected_count)),
            ("quic", "quic_initial_header_decode") => {
                let mut scratch = p.raw.clone();
                timing::run_ext_row("h3", &p.name, "s2n-quic", p.wire_bytes, || decode_packet_once(black_box(&mut scratch), &conn_info, 8));
            }
            ("quic", "quic_short_header_decode") => {
                let mut scratch = p.raw.clone();
                timing::run_ext_row("h3", &p.name, "s2n-quic", p.wire_bytes, || decode_packet_once(black_box(&mut scratch), &conn_info, 8));
            }
            _ => {}
        }
    }
}
