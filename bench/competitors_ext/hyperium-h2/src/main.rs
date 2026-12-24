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
        frame::Kind::Headers => frame::Headers::load(head, BytesMut::from(payload_slice), 16).ok().map(|(_, rem)| rem.len()),
        frame::Kind::Settings => frame::Settings::load(head, payload_slice).ok().map(|s| len + usize::from(s.max_concurrent_streams().is_some())),
        frame::Kind::WindowUpdate => frame::WindowUpdate::load(head, payload_slice).ok().map(|w| w.size_increment() as usize),
        _ => Some(len),
    },
    validate_hpack: |dec, raw, scratch, expected_count| {
        let head = frame::Head::parse(&[0, 0, 0, 1, 0x04, 0, 0, 0, 1]);
        let Ok((mut hdrs, _)) = frame::Headers::load(head, BytesMut::new(), 16) else { return 0 };
        scratch.clear();
        scratch.extend_from_slice(raw);
        if hdrs.load_hpack(scratch, 65_536, dec, true).is_err() { return 0; }
        let (pseudo, fields) = hdrs.into_parts();
        if pseudo.method.is_none() || pseudo.scheme.is_none() || pseudo.path.is_none() { return 0; }
        let cnt = fields.len() + usize::from(pseudo.method.is_some()) + usize::from(pseudo.scheme.is_some()) + usize::from(pseudo.authority.is_some()) + usize::from(pseudo.path.is_some()) + usize::from(pseudo.status.is_some()) + usize::from(pseudo.protocol.is_some());
        if expected_count != 0 && cnt != expected_count { 0 } else { cnt + fields.len() }
    },
}
