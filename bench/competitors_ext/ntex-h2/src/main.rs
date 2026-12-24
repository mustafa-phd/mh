use std::hint::black_box;

use ntex_bytes::{Bytes, BytesMut};
use ntex_http::HeaderName;

mod frame;
mod hpack;
mod timing;

fn parse_h2_headers(raw: &[u8]) -> Vec<hpack::Header<Option<HeaderName>>> {
    timing::parse_kv_headers(raw)
        .into_iter()
        .map(|(k, v)| {
            let name = Bytes::copy_from_slice(k);
            let value = Bytes::copy_from_slice(v);
            let hdr = hpack::Header::new(&name, value).unwrap_or_else(|e| {
                eprintln!("HEADER PARSE FAIL [ntex-h2]: {e:?}");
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
    headers: &[hpack::Header<Option<HeaderName>>],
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

fn decode_hpack_once(dec: &mut hpack::Decoder, raw: &Bytes, expected_count: usize) -> usize {
    let mut cur = raw.clone();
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

fn decode_h2_frames_once(buf: &Bytes, expected_frames: usize) -> usize {
    let (mut pos, mut acc, mut frames) = (0usize, 0usize, 0usize);
    while pos + 9 <= buf.len() {
        let len = ((buf[pos] as usize) << 16) | ((buf[pos + 1] as usize) << 8) | (buf[pos + 2] as usize);
        let head = frame::Head::parse(&buf[pos..pos + 9]);
        pos += 9;
        if pos + len > buf.len() || len > 16_384 {
            return 0;
        }
        let payload_slice = &buf[pos..pos + len];
        let payload_bytes = buf.slice(pos..pos + len);
        pos += len;
        acc += match head.kind() {
            frame::Kind::Data => {
                let Ok(data) = frame::Data::load(head, payload_bytes) else { return 0 };
                data.payload().len()
            }
            frame::Kind::Headers => {
                let mut hdr_bytes = payload_bytes;
                let Ok(_hdrs) = frame::Headers::load(head, &mut hdr_bytes) else { return 0 };
                hdr_bytes.len()
            }
            frame::Kind::Settings => {
                let Ok(settings) = frame::Settings::load(head, payload_slice) else { return 0 };
                len + usize::from(settings.max_concurrent_streams().is_some())
            }
            frame::Kind::WindowUpdate => {
                let Ok(wu) = frame::WindowUpdate::load(head, payload_slice) else { return 0 };
                wu.size_increment() as usize
            }
            _ => len,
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
    let payloads = timing::init_ext_bench("ntex-h2-bench");
    for p in &payloads {
        if p.kind == "h2" || (p.kind == "h2-validate" && p.name == "hpack_validate") {
            let mut dec = hpack::Decoder::new(4096);
            if let Some(init) = &p.init {
                let init_bytes = Bytes::copy_from_slice(init);
                if decode_hpack_once(&mut dec, &init_bytes, 0) == 0 {
                    eprintln!("WARM FAIL [ntex-h2] on {}", p.name);
                    std::process::exit(1);
                }
            }
            let raw_bytes = Bytes::copy_from_slice(&p.raw);
            timing::run_ext_row("h2", &p.name, "ntex-h2", p.wire_bytes, || {
                decode_hpack_once(&mut dec, black_box(&raw_bytes), p.expected_count)
            });
        } else if p.kind == "h2-encode" {
            let headers = parse_h2_headers(&p.raw);
            let mut enc = if p.init.is_some() {
                hpack::Encoder::new(4096, 4096)
            } else {
                hpack::Encoder::new(0, 0)
            };
            let mut dst = BytesMut::with_capacity(1024);
            if p.init.is_some() && encode_hpack_once(&mut enc, &headers, &mut dst) == 0 {
                eprintln!("WARM ENCODE FAIL [ntex-h2] on {}", p.name);
                std::process::exit(1);
            }
            timing::run_ext_row("h2", &p.name, "ntex-h2", p.wire_bytes, || {
                encode_hpack_once(&mut enc, black_box(&headers), &mut dst)
            });
        } else if p.kind == "h2-frame" && p.name == "h2-frame-decode" {
            let wire = Bytes::copy_from_slice(&p.raw);
            timing::run_ext_row("h2", &p.name, "ntex-h2", p.wire_bytes, || {
                decode_h2_frames_once(black_box(&wire), p.expected_count)
            });
        } else if p.kind == "h2-frame" && p.name == "frame_header_decode" {
            timing::run_ext_row("h2", &p.name, "ntex-h2", p.wire_bytes, || {
                decode_h2_frame_header_once(black_box(&p.raw))
            });
        }
    }
}
