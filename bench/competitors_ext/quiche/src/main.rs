use std::hint::black_box;
macro_rules! trace { ($($t:tt)*) => {}; }
mod h3 {
    #[derive(Clone, Debug, PartialEq, Eq)] pub enum Error { BufferTooShort, FrameError, FrameUnexpected, SettingsError, TransportError, ExcessiveLoad }
    pub type Result<T> = std::result::Result<T, Error>;
    impl From<octets::BufferTooShortError> for Error { fn from(_: octets::BufferTooShortError) -> Self { Error::BufferTooShort } }
    #[derive(Clone, Debug, PartialEq, Eq)] pub struct Header(Vec<u8>, Vec<u8>);
    pub trait NameValue { fn name(&self) -> &[u8]; fn value(&self) -> &[u8]; }
    impl Header { pub fn new(name: &[u8], value: &[u8]) -> Self { Self(name.to_vec(), value.to_vec()) } }
    impl NameValue for Header { fn name(&self) -> &[u8] { &self.0 } fn value(&self) -> &[u8] { &self.1 } }
    pub mod frame; pub mod qpack;
}
mod quic_hdr; mod timing;
use h3::NameValue;

fn decode_qpack_once(dec: &mut h3::qpack::Decoder, buf: &[u8], exp: usize) -> usize { dec.decode(buf, 65_536).ok().filter(|h| h.len() == exp).map_or(0, |h| h.iter().map(|x| x.name().len() + x.value().len()).sum()) }
fn decode_h3_frame_header_once(buf: &[u8]) -> usize { let mut b = octets::Octets::with_slice(buf); let (Ok(ty), Ok(len)) = (b.get_varint(), b.get_varint()) else { return 0 }; (ty as usize) + (len as usize) + b.off() }
fn decode_quic_varint_once(buf: &[u8], exp: usize) -> usize {
    let (mut b, mut acc, mut n) = (octets::Octets::with_slice(buf), 0usize, 0usize);
    while b.cap() > 0 { let st = b.off(); let Ok(v) = b.get_varint() else { return 0 }; acc = acc.wrapping_add(v as usize).wrapping_add(b.off() - st); n += 1; }
    if exp != 0 && n != exp { 0 } else { acc }
}
fn decode_quic_header_once(buf: &mut [u8], dcid_len: usize) -> usize { quic_hdr::Header::from_slice(buf, dcid_len).map_or(0, |h| (h.version as usize).wrapping_add(h.dcid.len()).wrapping_add(h.scid.len()).wrapping_add(1)) }
fn decode_h3_frames_once(buf: &[u8], exp: usize) -> usize {
    let (mut b, mut acc, mut frames) = (octets::Octets::with_slice(buf), 0usize, 0usize);
    while b.cap() > 0 {
        let (Ok(ty), Ok(len)) = (b.get_varint(), b.get_varint()) else { return 0 };
        let Ok(payload) = b.get_bytes(len as usize) else { return 0 };
        acc += match ty {
            h3::frame::DATA_FRAME_TYPE_ID => payload.len(),
            h3::frame::HEADERS_FRAME_TYPE_ID | h3::frame::SETTINGS_FRAME_TYPE_ID | h3::frame::GOAWAY_FRAME_TYPE_ID | h3::frame::CANCEL_PUSH_FRAME_TYPE_ID | h3::frame::MAX_PUSH_FRAME_TYPE_ID | h3::frame::PUSH_PROMISE_FRAME_TYPE_ID =>
                match h3::frame::Frame::from_bytes(ty, len, payload.as_ref()) { Ok(h3::frame::Frame::Data { payload }) => payload.len(), Ok(h3::frame::Frame::Headers { header_block }) => header_block.len(), Ok(_) => len as usize, Err(_) => return 0 },
            _ => (ty as usize) + payload.len(),
        };
        frames += 1;
    }
    if frames != exp { 0 } else { acc }
}
fn main() {
    for p in &timing::init_ext_bench("quiche-bench") {
        if matches!(p.kind.as_str(), "h3" | "h3-encode") && p.init.is_some() { timing::print_tsv_skipped("h3", &p.name, "quiche", p.wire_bytes, "no_dynamic_table"); continue; }
        match (p.kind.as_str(), p.name.as_str()) {
            ("h3", _) => { let mut dec = h3::qpack::Decoder::new(); timing::run_ext_row("h3", &p.name, "quiche", p.wire_bytes, || decode_qpack_once(&mut dec, black_box(&p.raw), p.expected_count)); }
            ("h3-varied", _) => {
                let items = timing::unpack_varied_payloads(&p.raw); let wb = items.first().map_or(p.wire_bytes, |b| b.len());
                if p.init.is_some() { timing::print_tsv_skipped("h3", &p.name, "quiche", wb, "no_dynamic_table"); }
                else { let mut dec = h3::qpack::Decoder::new(); timing::run_ext_varied_row("h3", &p.name, "quiche", items.len(), wb, |i| decode_qpack_once(&mut dec, black_box(items[i]), p.expected_count)); }
            }
            ("h3-validate", _) => timing::print_tsv_skipped("h3", &p.name, "quiche", p.wire_bytes, "no_standalone_h3_validator"),
            ("h3-conn", _) => timing::print_tsv_skipped("h3", &p.name, "quiche", p.wire_bytes, "no_standalone_h3_conn"),
            ("h3-conn-varied", _) => { let items = timing::unpack_varied_payloads(&p.raw); timing::print_tsv_skipped("h3", &p.name, "quiche", items.first().map_or(p.wire_bytes, |b| b.len()), "no_standalone_h3_conn"); }
            ("h3-encode", _) => { let (hs, mut enc, mut out): (Vec<_>, _, _) = (timing::parse_kv_headers(&p.raw).into_iter().map(|(k, v)| h3::Header::new(k, v)).collect(), h3::qpack::Encoder::new(), vec![0u8; 4096]); timing::run_ext_row("h3", &p.name, "quiche", p.wire_bytes, || enc.encode(black_box(&hs), &mut out).unwrap_or(0)); }
            ("h3-encode-varied", _) => {
                let items = timing::unpack_varied_payloads(&p.raw); let wb = items.first().map_or(p.wire_bytes, |b| b.len());
                if p.init.is_some() { timing::print_tsv_skipped("h3", &p.name, "quiche", wb, "no_dynamic_table"); }
                else { let (batches, mut enc, mut out): (Vec<Vec<_>>, _, _) = (items.iter().map(|b| timing::parse_kv_headers(b).into_iter().map(|(k, v)| h3::Header::new(k, v)).collect()).collect(), h3::qpack::Encoder::new(), vec![0u8; 4096]); timing::run_ext_varied_row("h3", &p.name, "quiche", batches.len(), wb, |i| enc.encode(black_box(batches[i].as_slice()), &mut out).unwrap_or(0)); }
            }
            ("h3-frame", "marb-h3-frame-data-large") => timing::run_ext_row("h3", &p.name, "quiche", p.wire_bytes, || decode_h3_frames_once(black_box(&p.raw), p.expected_count)),
            ("h3-frame", "h3_frame_header_decode") => timing::run_ext_row("h3", &p.name, "quiche", p.wire_bytes, || decode_h3_frame_header_once(black_box(&p.raw))),
            ("quic", "quic_varint_decode") => timing::run_ext_row("h3", &p.name, "quiche", p.wire_bytes, || decode_quic_varint_once(black_box(&p.raw), p.expected_count)),
            ("quic", "quic_initial_header_decode") => { let mut s = p.raw.clone(); timing::run_ext_row("h3", &p.name, "quiche", p.wire_bytes, || decode_quic_header_once(black_box(&mut s), 0)); }
            ("quic", "quic_short_header_decode") => { let mut s = p.raw.clone(); timing::run_ext_row("h3", &p.name, "quiche", p.wire_bytes, || decode_quic_header_once(black_box(&mut s), 8)); }
            _ => {}
        }
    }
}
