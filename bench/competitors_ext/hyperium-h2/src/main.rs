use std::hint::black_box;
use std::io::Cursor;
use std::ops::ControlFlow;
use std::path::Path;
use std::time::Duration;

use bytes::BytesMut;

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

struct Payload {
    kind: String,
    name: String,
    wire_bytes: usize,
    raw: Vec<u8>,
    init: Option<Vec<u8>>,
}

fn load_manifest(dir: &Path) -> Vec<Payload> {
    std::fs::read_to_string(dir.join("manifest.tsv"))
        .expect("read manifest.tsv")
        .lines()
        .skip(1)
        .filter(|l| !l.is_empty())
        .map(|l| {
            let c: Vec<&str> = l.split('\t').collect();
            assert!(c.len() >= 5, "malformed manifest line: {l}");
            let path = dir.join(c[2]);
            let wire_bytes: usize = c[3].parse().expect("invalid wire_bytes");
            let raw = std::fs::read(&path).expect("read payload");
            assert_eq!(raw.len(), wire_bytes, "payload {} size mismatch", c[1]);
            let init = std::fs::read(format!("{}.init", path.display())).ok();
            Payload { kind: c[0].into(), name: c[1].into(), wire_bytes, raw, init }
        })
        .collect()
}

fn decode_hpack_once(dec: &mut hpack::Decoder, raw: &[u8], scratch: &mut BytesMut) -> usize {
    scratch.clear();
    scratch.extend_from_slice(raw);
    let mut cur = Cursor::new(scratch);
    let mut acc = 0usize;
    if dec
        .decode(&mut cur, |hdr| {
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
    acc
}

fn decode_h2_frames_once(buf: &[u8]) -> usize {
    let mut pos = 0usize;
    let mut acc = 0usize;
    while pos + 9 <= buf.len() {
        let len = ((buf[pos] as usize) << 16) | ((buf[pos + 1] as usize) << 8) | (buf[pos + 2] as usize);
        let head = frame::Head::parse(&buf[pos..pos + 9]);
        pos += 9;
        if pos + len > buf.len() {
            return 0;
        }
        let payload = &buf[pos..pos + len];
        pos += len;
        acc += (head.kind() as usize) + (head.flag() as usize) + (u32::from(head.stream_id()) as usize) + payload.len();
    }
    if pos != buf.len() {
        0
    } else {
        acc
    }
}

fn print_row(kind: &str, name: &str, wire_bytes: usize, ns: f64) {
    let m_req_s = 1e3 / ns;
    let gib_s = (wire_bytes as f64) / (ns * 1e-9) / 1_073_741_824.0;
    println!("{kind}\t{name}\thyperium-h2\t{wire_bytes}\t{ns:.3}\t{m_req_s:.4}\t{gib_s:.4}\tok");
}

fn main() {
    let Some(dir) = std::env::args().nth(1) else {
        eprintln!("Usage: hyperium-h2-bench <payload_dir>");
        std::process::exit(2);
    };
    let payloads = load_manifest(Path::new(&dir));
    let (wu, rd) = (Duration::from_millis(30), Duration::from_millis(60));
    println!("kind\tpayload\tparser\twire_bytes\tns_per_iter\tm_req_s\tgib_s\tstatus");

    for p in &payloads {
        if p.kind == "h2" {
            let mut dec = hpack::Decoder::new(4096);
            let mut scratch = BytesMut::with_capacity(p.wire_bytes + 64);
            if let Some(init) = &p.init {
                if decode_hpack_once(&mut dec, init, &mut scratch) == 0 {
                    eprintln!("WARM FAIL [hyperium-h2] on {}", p.name);
                    std::process::exit(1);
                }
            }
            if decode_hpack_once(&mut dec, &p.raw, &mut scratch) == 0 {
                eprintln!("PARITY FAIL [hyperium-h2] on {}", p.name);
                std::process::exit(1);
            }
            let ns = timing::bench_ns_per_iter(wu, rd, 5, 64, || decode_hpack_once(&mut dec, black_box(&p.raw), &mut scratch));
            print_row("h2", &p.name, p.wire_bytes, ns);
        } else if p.kind == "h2-frame" && p.name == "h2-frame-decode" {
            if decode_h2_frames_once(&p.raw) == 0 {
                eprintln!("PARITY FAIL [hyperium-h2] on {}", p.name);
                std::process::exit(1);
            }
            let ns = timing::bench_ns_per_iter(wu, rd, 5, 64, || decode_h2_frames_once(black_box(&p.raw)));
            print_row("h2", &p.name, p.wire_bytes, ns);
        }
    }
}
