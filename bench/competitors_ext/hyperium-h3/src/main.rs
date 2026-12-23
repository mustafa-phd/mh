use std::hint::black_box;
use std::io::Cursor;
use std::path::Path;
use std::time::Duration;

use bytes::{Buf, BufMut, Bytes};

mod webtransport {
    use crate::proto::coding::{Decode, Encode, UnexpectedEnd};
    use crate::proto::varint::VarInt;
    use bytes::{Buf, BufMut};

    #[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
    pub struct SessionId(pub u64);

    impl SessionId {
        pub fn into_inner(self) -> u64 {
            self.0
        }
    }

    impl Decode for SessionId {
        fn decode<B: Buf>(buf: &mut B) -> Result<Self, UnexpectedEnd> {
            Ok(Self(VarInt::decode(buf)?.into_inner()))
        }
    }

    impl Encode for SessionId {
        fn encode<B: BufMut>(&self, buf: &mut B) {
            VarInt::from_u64(self.0).unwrap().encode(buf);
        }
    }
}

mod proto {
    pub mod coding;
    pub mod frame;
    pub mod push;
    pub mod stream;
    pub mod varint;
}

mod qpack;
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

fn decode_qpack_stateless(buf: &[u8]) -> usize {
    let mut cur = Cursor::new(buf);
    let Ok(decoded) = qpack::decode_stateless(&mut cur, 65_536) else {
        return 0;
    };
    decoded.fields.iter().map(|f| f.name.len() + f.value.len()).sum()
}

fn decode_h3_frames_once(buf: &Bytes) -> usize {
    let mut cur = buf.clone();
    let mut acc = 0usize;
    while cur.has_remaining() {
        match proto::frame::Frame::<proto::frame::PayloadLen>::decode(&mut cur) {
            Ok(proto::frame::Frame::Data(pl)) => {
                let len = pl.0 as usize;
                if cur.remaining() < len {
                    return 0;
                }
                cur.advance(len);
                acc += len;
            }
            Ok(proto::frame::Frame::Headers(h)) => acc += h.len(),
            Ok(_) => acc += 1,
            Err(proto::frame::FrameError::UnknownFrame { ty, len }) => {
                let len = len as usize;
                if cur.remaining() < len {
                    return 0;
                }
                cur.advance(len);
                acc += (ty as usize) + len;
            }
            Err(_) => return 0,
        }
    }
    acc
}

fn print_row(kind: &str, name: &str, wire_bytes: usize, ns: f64) {
    let m_req_s = 1e3 / ns;
    let gib_s = (wire_bytes as f64) / (ns * 1e-9) / 1_073_741_824.0;
    println!("{kind}\t{name}\thyperium-h3\t{wire_bytes}\t{ns:.3}\t{m_req_s:.4}\t{gib_s:.4}\tok");
}

fn main() {
    let Some(dir) = std::env::args().nth(1) else {
        eprintln!("Usage: hyperium-h3-bench <payload_dir>");
        std::process::exit(2);
    };
    let payloads = load_manifest(Path::new(&dir));
    let (wu, rd) = (Duration::from_millis(30), Duration::from_millis(60));
    println!("kind\tpayload\tparser\twire_bytes\tns_per_iter\tm_req_s\tgib_s\tstatus");

    for p in &payloads {
        if p.kind == "h3" {
            if p.init.is_some() {
                println!("h3\t{}\thyperium-h3\t{}\t0.000\t0.0000\t0.0000\tskipped:stateless_only", p.name, p.wire_bytes);
                continue;
            }
            if decode_qpack_stateless(&p.raw) == 0 {
                eprintln!("PARITY FAIL [hyperium-h3] on {}", p.name);
                std::process::exit(1);
            }
            let ns = timing::bench_ns_per_iter(wu, rd, 5, 64, || decode_qpack_stateless(black_box(&p.raw)));
            print_row("h3", &p.name, p.wire_bytes, ns);
        } else if p.kind == "h3-frame" && p.name == "marb-h3-frame-data-large" {
            let bytes = Bytes::copy_from_slice(&p.raw);
            if decode_h3_frames_once(&bytes) == 0 {
                eprintln!("PARITY FAIL [hyperium-h3] on {}", p.name);
                std::process::exit(1);
            }
            let ns = timing::bench_ns_per_iter(wu, rd, 5, 64, || decode_h3_frames_once(black_box(&bytes)));
            print_row("h3", &p.name, p.wire_bytes, ns);
        }
    }
}
