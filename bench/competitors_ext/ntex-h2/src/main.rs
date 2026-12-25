use ntex_bytes::{Bytes, BytesMut};
use ntex_http::HeaderName;
mod frame;
#[macro_use]
mod h2_harness;
mod hpack;
mod timing;

define_h2_harness! {
    parser: "ntex-h2", bytes: Bytes, bytes_mut: BytesMut, header_name: HeaderName, head_parse: frame::Head::parse, decode_mode: bytes,
    new_header: |k, v| hpack::Header::new(&Bytes::copy_from_slice(k), Bytes::copy_from_slice(v)),
    load_frame: |head, payload_slice, payload_bytes, len| match head.kind() {
        frame::Kind::Data => frame::Data::load(head, payload_bytes).ok().map(|d| d.payload().len()),
        frame::Kind::Headers => { let mut hb = payload_bytes; frame::Headers::load(head, &mut hb).ok().map(|_| hb.len()) }
        frame::Kind::Settings => frame::Settings::load(head, payload_slice).ok().map(|s| len + usize::from(s.max_concurrent_streams().is_some())),
        frame::Kind::WindowUpdate => frame::WindowUpdate::load(head, payload_slice).ok().map(|w| w.size_increment() as usize),
        _ => Some(len),
    },
    validate_hpack: |dec, raw, _scratch| {
        let mut hdrs = frame::Headers::load(frame::Head::parse(&[0, 0, 0, 1, 0x04, 0, 0, 0, 1]), &mut Bytes::new()).ok()?;
        hdrs.load_hpack(&mut Bytes::copy_from_slice(raw), dec, 64, 65_536).ok()?;
        Some(hdrs.into_parts())
    },
}
