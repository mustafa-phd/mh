pub use bytes;
pub use http;

use bytes::{Bytes, BytesMut};
use http::header::HeaderName;

mod proto {
    pub mod error;
    pub mod frame;
    pub mod hpack;
}
#[macro_use]
mod h2_harness;
mod timing;

use proto::{frame, hpack};

fn parse_h2_head(b: &[u8]) -> frame::head::Head {
    frame::head::Head::parse(&b[3..9])
}

define_h2_harness! {
    parser: "xitca-web",
    bytes: Bytes,
    bytes_mut: BytesMut,
    header_name: HeaderName,
    head_parse: parse_h2_head,
    decode_mode: cursor,
    new_header: |k, v| hpack::Header::new(Bytes::copy_from_slice(k), Bytes::copy_from_slice(v)),
    load_frame: |head, payload_slice, payload_bytes, len| match head.kind() {
        frame::head::Kind::Data => frame::data::Data::load(head, payload_bytes).ok().map(|d| d.payload().len()),
        frame::head::Kind::Headers => frame::headers::Headers::<frame::headers::Pseudo>::load(head, BytesMut::from(payload_slice)).ok().map(|(_, rem)| rem.len()),
        frame::head::Kind::Settings => frame::settings::Settings::load(head, payload_slice).ok().map(|s| len + usize::from(s.max_concurrent_streams().is_some())),
        frame::head::Kind::WindowUpdate => frame::window_update::WindowUpdate::load(head, payload_slice).ok().map(|w| w.size_increment() as usize),
        _ => Some(len),
    },
    validate_hpack: |dec, raw, scratch, expected_count| {
        let head = parse_h2_head(&[0, 0, 0, 1, 0x04, 0, 0, 0, 1]);
        let Ok((mut hdrs, _)) = frame::headers::Headers::<frame::headers::Pseudo>::load(head, BytesMut::new()) else { return 0 };
        scratch.clear();
        scratch.extend_from_slice(raw);
        if hdrs.load_hpack(scratch, 65_536, dec).is_err() { return 0; }
        let (pseudo, fields) = hdrs.into_parts();
        if pseudo.method.is_none() || pseudo.scheme.is_none() || pseudo.path.is_none() { return 0; }
        let cnt = fields.len() + usize::from(pseudo.method.is_some()) + usize::from(pseudo.scheme.is_some()) + usize::from(pseudo.authority.is_some()) + usize::from(pseudo.path.is_some()) + usize::from(pseudo.status.is_some()) + usize::from(pseudo.protocol.is_some());
        if expected_count != 0 && cnt != expected_count { 0 } else { cnt + fields.len() }
    },
}
