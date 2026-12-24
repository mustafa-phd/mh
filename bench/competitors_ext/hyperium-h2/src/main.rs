use bytes::{Bytes, BytesMut};

mod ext;
mod frame;
#[macro_use]
mod h2_harness;
mod hpack;
mod timing;

define_h2_harness! {
    parser: "hyperium-h2",
    bytes: Bytes,
    bytes_mut: BytesMut,
    header_name: http::header::HeaderName,
    head_parse: frame::Head::parse,
    decode_mode: cursor_cf,
    new_header: |k, v| hpack::Header::new(Bytes::copy_from_slice(k), Bytes::copy_from_slice(v)),
    load_frame: |head, payload_slice, payload_bytes, len| match head.kind() {
        frame::Kind::Data => frame::Data::load(head, payload_bytes).ok().map(|d| d.payload().len()),
        frame::Kind::Headers => frame::Headers::load(head, BytesMut::from(payload_slice), 16_384).ok().map(|(_, rem)| rem.len()),
        frame::Kind::Settings => frame::Settings::load(head, payload_slice).ok().map(|s| len + usize::from(s.max_concurrent_streams().is_some())),
        frame::Kind::WindowUpdate => frame::WindowUpdate::load(head, payload_slice).ok().map(|w| w.size_increment() as usize),
        _ => Some(len),
    },
}
