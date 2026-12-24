use std::hint::black_box;

macro_rules! trace {
    ($($t:tt)*) => {};
}

mod h3 {
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub enum Error {
        BufferTooShort,
        FrameError,
        FrameUnexpected,
        SettingsError,
        TransportError,
        ExcessiveLoad,
    }

    pub type Result<T> = std::result::Result<T, Error>;

    impl From<octets::BufferTooShortError> for Error {
        fn from(_: octets::BufferTooShortError) -> Self {
            Error::BufferTooShort
        }
    }

    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct Header(Vec<u8>, Vec<u8>);

    pub trait NameValue {
        fn name(&self) -> &[u8];
        fn value(&self) -> &[u8];
    }

    impl Header {
        pub fn new(name: &[u8], value: &[u8]) -> Self {
            Self(name.to_vec(), value.to_vec())
        }
    }

    impl NameValue for Header {
        fn name(&self) -> &[u8] {
            &self.0
        }

        fn value(&self) -> &[u8] {
            &self.1
        }
    }

    pub mod frame;
    pub mod qpack;
}

mod quic_hdr;
mod timing;

use h3::NameValue;

fn decode_qpack_once(dec: &mut h3::qpack::Decoder, buf: &[u8], expected_count: usize) -> usize {
    let Ok(hdrs) = dec.decode(buf, 65_536) else {
        return 0;
    };
    if hdrs.len() != expected_count {
        return 0;
    }
    hdrs.iter().map(|h| h.name().len() + h.value().len()).sum()
}

fn encode_qpack_once(enc: &mut h3::qpack::Encoder, headers: &[h3::Header], out: &mut [u8]) -> usize {
    enc.encode(headers, out).unwrap_or(0)
}

fn decode_h3_frame_header_once(buf: &[u8]) -> usize {
    let mut b = octets::Octets::with_slice(buf);
    let Ok(ty) = b.get_varint() else {
        return 0;
    };
    let Ok(len) = b.get_varint() else {
        return 0;
    };
    (ty as usize) + (len as usize) + b.off()
}

fn decode_quic_varint_once(buf: &[u8]) -> usize {
    let mut b = octets::Octets::with_slice(buf);
    b.get_varint().map(|v| (v as usize) + b.off()).unwrap_or(0)
}

fn decode_quic_header_once(buf: &mut [u8], dcid_len: usize) -> usize {
    match quic_hdr::Header::from_slice(buf, dcid_len) {
        Ok(h) => (h.version as usize).wrapping_add(h.dcid.len()).wrapping_add(h.scid.len()).wrapping_add(1),
        Err(_) => 0,
    }
}

fn decode_h3_frames_once(buf: &[u8], expected_frames: usize) -> usize {
    let (mut b, mut acc, mut frames) = (octets::Octets::with_slice(buf), 0usize, 0usize);
    while b.cap() > 0 {
        let Ok(ty) = b.get_varint() else {
            return 0;
        };
        let Ok(len) = b.get_varint() else {
            return 0;
        };
        let Ok(payload) = b.get_bytes(len as usize) else {
            return 0;
        };
        match ty {
            h3::frame::DATA_FRAME_TYPE_ID
            | h3::frame::HEADERS_FRAME_TYPE_ID
            | h3::frame::SETTINGS_FRAME_TYPE_ID
            | h3::frame::GOAWAY_FRAME_TYPE_ID
            | h3::frame::CANCEL_PUSH_FRAME_TYPE_ID
            | h3::frame::MAX_PUSH_FRAME_TYPE_ID
            | h3::frame::PUSH_PROMISE_FRAME_TYPE_ID => {
                let Ok(frame) = h3::frame::Frame::from_bytes(ty, len, payload.as_ref()) else {
                    return 0;
                };
                acc += match frame {
                    h3::frame::Frame::Data { payload } => payload.len(),
                    h3::frame::Frame::Headers { header_block } => header_block.len(),
                    _ => len as usize,
                };
            }
            _ => acc += (ty as usize) + payload.len(),
        }
        frames += 1;
    }
    if frames != expected_frames {
        0
    } else {
        acc
    }
}

fn main() {
    let payloads = timing::init_ext_bench("quiche-bench");
    for p in &payloads {
        if p.kind == "h3" {
            if p.init.is_some() {
                timing::print_tsv_skipped("h3", &p.name, "quiche", p.wire_bytes, "no_dynamic_table");
                continue;
            }
            let mut dec = h3::qpack::Decoder::new();
            timing::run_ext_row("h3", &p.name, "quiche", p.wire_bytes, || decode_qpack_once(&mut dec, black_box(&p.raw), p.expected_count));
        } else if p.kind == "h3-encode" {
            if p.init.is_some() {
                timing::print_tsv_skipped("h3", &p.name, "quiche", p.wire_bytes, "no_dynamic_table");
                continue;
            }
            let headers: Vec<h3::Header> = timing::parse_kv_headers(&p.raw)
                .into_iter()
                .map(|(k, v)| h3::Header::new(k, v))
                .collect();
            let mut enc = h3::qpack::Encoder::new();
            let mut out = vec![0u8; 4096];
            timing::run_ext_row("h3", &p.name, "quiche", p.wire_bytes, || encode_qpack_once(&mut enc, black_box(&headers), &mut out));
        } else if p.kind == "h3-frame" && p.name == "marb-h3-frame-data-large" {
            timing::run_ext_row("h3", &p.name, "quiche", p.wire_bytes, || decode_h3_frames_once(black_box(&p.raw), p.expected_count));
        } else if p.kind == "h3-frame" && p.name == "h3_frame_header_decode" {
            timing::run_ext_row("h3", &p.name, "quiche", p.wire_bytes, || decode_h3_frame_header_once(black_box(&p.raw)));
        } else if p.kind == "quic" && p.name == "quic_varint_decode" {
            timing::run_ext_row("h3", &p.name, "quiche", p.wire_bytes, || decode_quic_varint_once(black_box(&p.raw)));
        } else if p.kind == "quic" && p.name == "quic_initial_header_decode" {
            let mut scratch = p.raw.clone();
            timing::run_ext_row("h3", &p.name, "quiche", p.wire_bytes, || decode_quic_header_once(black_box(&mut scratch), 0));
        } else if p.kind == "quic" && p.name == "quic_short_header_decode" {
            let mut scratch = p.raw.clone();
            timing::run_ext_row("h3", &p.name, "quiche", p.wire_bytes, || decode_quic_header_once(black_box(&mut scratch), 8));
        }
    }
}
