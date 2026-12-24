use std::hint::black_box;
use std::io::Cursor;
use std::ops::ControlFlow;

use bytes::{Bytes, BytesMut};

mod ext;
mod frame {
    pub const HEADER_LEN: usize = 9;
    pub enum Error {
        Hpack(crate::hpack::DecoderError),
    }
    pub mod head;
    pub mod stream_id;
    pub use head::{Head, Kind};
    pub use stream_id::StreamId;
}
mod hpack;
mod timing;

fn parse_h2_headers(raw: &[u8]) -> Vec<hpack::Header<Option<http::header::HeaderName>>> {
    timing::parse_kv_headers(raw)
        .into_iter()
        .map(|(k, v)| {
            let hdr = hpack::Header::new(Bytes::copy_from_slice(k), Bytes::copy_from_slice(v)).unwrap_or_else(|e| {
                eprintln!("HEADER PARSE FAIL [hyperium-h2]: {e:?}");
                std::process::exit(1);
            });
            match hdr {
                hpack::Header::Field { name, value } => hpack::Header::Field { name: Some(name), value },
                hpack::Header::Authority(v) => hpack::Header::Authority(v),
                hpack::Header::Method(m) => hpack::Header::Method(m),
                hpack::Header::Scheme(v) => hpack::Header::Scheme(v),
                hpack::Header::Path(v) => hpack::Header::Path(v),
                hpack::Header::Protocol(p) => hpack::Header::Protocol(p),
                hpack::Header::Status(s) => hpack::Header::Status(s),
            }
        })
        .collect()
}

fn encode_hpack_once(
    enc: &mut hpack::Encoder,
    headers: &[hpack::Header<Option<http::header::HeaderName>>],
    dst: &mut BytesMut,
) -> usize {
    dst.clear();
    enc.encode(headers.iter().cloned(), dst);
    dst.len()
}

fn decode_h2_frame_header_once(buf: &[u8]) -> usize {
    if buf.len() < 9 {
        return 0;
    }
    let len = ((buf[0] as usize) << 16) | ((buf[1] as usize) << 8) | (buf[2] as usize);
    let head = frame::Head::parse(&buf[..9]);
    len + (u32::from(head.stream_id()) as usize) + (head.flag() as usize) + 1
}

fn decode_hpack_once(dec: &mut hpack::Decoder, raw: &[u8], scratch: &mut BytesMut, expected_count: usize) -> usize {
    scratch.clear();
    scratch.extend_from_slice(raw);
    let mut cur = Cursor::new(scratch);
    let (mut acc, mut count) = (0usize, 0usize);
    if dec
        .decode(&mut cur, |hdr| {
            count += 1;
            acc += match hdr {
                hpack::Header::Field { name, value } => name.as_str().len() + value.len(),
                hpack::Header::Authority(v) => 10 + v.len(),
                hpack::Header::Method(m) => 7 + m.as_str().len(),
                hpack::Header::Scheme(v) => 7 + v.len(),
                hpack::Header::Path(v) => 5 + v.len(),
                hpack::Header::Protocol(p) => 9 + p.as_str().len(),
                hpack::Header::Status(_) => 10,
            };
            ControlFlow::Continue(())
        })
        .is_err()
    {
        return 0;
    }
    if expected_count != 0 && count != expected_count {
        return 0;
    }
    acc
}

fn decode_h2_frames_once(buf: &[u8], expected_frames: usize) -> usize {
    let (mut pos, mut acc, mut frames) = (0usize, 0usize, 0usize);
    while pos + 9 <= buf.len() {
        let len = ((buf[pos] as usize) << 16) | ((buf[pos + 1] as usize) << 8) | (buf[pos + 2] as usize);
        let head = frame::Head::parse(&buf[pos..pos + 9]);
        pos += 9;
        if pos + len > buf.len() || len > 16_384 {
            return 0;
        }
        let payload = &buf[pos..pos + len];
        pos += len;
        let (sid, flag) = (u32::from(head.stream_id()), head.flag());
        let padded = (flag & 0x08) != 0;
        let body = if padded && matches!(head.kind(), frame::Kind::Data | frame::Kind::Headers) {
            let Some(&pad) = payload.first() else { return 0 };
            let pad = pad as usize;
            if 1 + pad > payload.len() {
                return 0;
            }
            &payload[1..payload.len() - pad]
        } else {
            payload
        };
        acc += match head.kind() {
            frame::Kind::Data => {
                if sid == 0 {
                    return 0;
                }
                body.len()
            }
            frame::Kind::Headers => {
                if sid == 0 {
                    return 0;
                }
                let hdr_body = if (flag & 0x20) != 0 {
                    if body.len() < 5 {
                        return 0;
                    }
                    &body[5..]
                } else {
                    body
                };
                hdr_body.len()
            }
            frame::Kind::Settings => {
                if sid != 0 || ((flag & 0x01) != 0 && !payload.is_empty()) || !payload.len().is_multiple_of(6) {
                    return 0;
                }
                let mut sum = payload.len();
                for chunk in payload.chunks_exact(6) {
                    let id = u16::from_be_bytes([chunk[0], chunk[1]]);
                    let val = u32::from_be_bytes([chunk[2], chunk[3], chunk[4], chunk[5]]);
                    sum = sum.wrapping_add((id as usize) ^ (val as usize));
                }
                sum
            }
            frame::Kind::WindowUpdate => {
                if payload.len() != 4 {
                    return 0;
                }
                let inc = u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]) & 0x7fff_ffff;
                if inc == 0 {
                    return 0;
                }
                inc as usize
            }
            _ => payload.len(),
        };
        frames += 1;
    }
    if pos != buf.len() || frames != expected_frames {
        0
    } else {
        acc
    }
}

fn main() {
    let payloads = timing::init_ext_bench("hyperium-h2-bench");
    for p in &payloads {
        if p.kind == "h2" {
            let mut dec = hpack::Decoder::new(4096);
            let mut scratch = BytesMut::with_capacity(p.wire_bytes + 64);
            if let Some(init) = &p.init {
                if decode_hpack_once(&mut dec, init, &mut scratch, 0) == 0 {
                    eprintln!("WARM FAIL [hyperium-h2] on {}", p.name);
                    std::process::exit(1);
                }
            }
            timing::run_ext_row("h2", &p.name, "hyperium-h2", p.wire_bytes, || decode_hpack_once(&mut dec, black_box(&p.raw), &mut scratch, p.expected_count));
        } else if p.kind == "h2-encode" {
            let headers = parse_h2_headers(&p.raw);
            let mut enc = if p.init.is_some() {
                hpack::Encoder::new(4096, 4096)
            } else {
                hpack::Encoder::new(0, 0)
            };
            let mut dst = BytesMut::with_capacity(1024);
            if p.init.is_some() {
                if encode_hpack_once(&mut enc, &headers, &mut dst) == 0 {
                    eprintln!("WARM ENCODE FAIL [hyperium-h2] on {}", p.name);
                    std::process::exit(1);
                }
            }
            timing::run_ext_row("h2", &p.name, "hyperium-h2", p.wire_bytes, || encode_hpack_once(&mut enc, black_box(&headers), &mut dst));
        } else if p.kind == "h2-frame" && p.name == "h2-frame-decode" {
            timing::run_ext_row("h2", &p.name, "hyperium-h2", p.wire_bytes, || decode_h2_frames_once(black_box(&p.raw), p.expected_count));
        } else if p.kind == "h2-frame" && p.name == "frame_header_decode" {
            timing::run_ext_row("h2", &p.name, "hyperium-h2", p.wire_bytes, || decode_h2_frame_header_once(black_box(&p.raw)));
        }
    }
}
