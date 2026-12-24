use ntex_bytes::{Bytes, BytesMut};
use ntex_http::HeaderName;

mod frame;
#[macro_use]
mod h2_harness;
mod hpack;
mod timing;

define_h2_harness! {
    parser: "ntex-h2",
    bytes: Bytes,
    bytes_mut: BytesMut,
    header_name: HeaderName,
    head_parse: frame::Head::parse,
    decode_mode: bytes,
    new_header: |k, v| {
        let name = Bytes::copy_from_slice(k);
        hpack::Header::new(&name, Bytes::copy_from_slice(v))
    },
    load_frame: |head, payload_slice, payload_bytes, len| match head.kind() {
        frame::Kind::Data => frame::Data::load(head, payload_bytes).ok().map(|d| d.payload().len()),
        frame::Kind::Headers => {
            let mut hdr_bytes = payload_bytes;
            frame::Headers::load(head, &mut hdr_bytes).ok().map(|_| hdr_bytes.len())
        }
        frame::Kind::Settings => frame::Settings::load(head, payload_slice).ok().map(|s| len + usize::from(s.max_concurrent_streams().is_some())),
        frame::Kind::WindowUpdate => frame::WindowUpdate::load(head, payload_slice).ok().map(|w| w.size_increment() as usize),
        _ => Some(len),
    },
    validate_hpack: |dec, raw, _scratch, expected_count| {
        let head = frame::Head::parse(&[0, 0, 0, 1, 0x04, 0, 0, 0, 1]);
        let mut empty = Bytes::new();
        let Ok(mut hdrs) = frame::Headers::load(head, &mut empty) else { return 0 };
        let mut cur = Bytes::copy_from_slice(raw);
        if hdrs.load_hpack(&mut cur, dec, 64, 65_536).is_err() { return 0; }
        let (pseudo, fields) = hdrs.into_parts();
        if pseudo.method.is_none() || pseudo.scheme.is_none() || pseudo.path.is_none() { return 0; }
        let cnt = fields.len() + usize::from(pseudo.method.is_some()) + usize::from(pseudo.scheme.is_some()) + usize::from(pseudo.authority.is_some()) + usize::from(pseudo.path.is_some()) + usize::from(pseudo.status.is_some()) + usize::from(pseudo.protocol.is_some());
        if expected_count != 0 && cnt != expected_count { 0 } else { cnt + fields.len() }
    },
}
