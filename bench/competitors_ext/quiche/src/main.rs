use std::hint::black_box;
use std::path::Path;
use std::time::Duration;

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

mod timing;

use h3::NameValue;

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

fn decode_qpack_once(dec: &mut h3::qpack::Decoder, buf: &[u8]) -> usize {
    let Ok(hdrs) = dec.decode(buf, 65_536) else {
        return 0;
    };
    hdrs.iter().map(|h| h.name().len() + h.value().len()).sum()
}

fn decode_h3_frames_once(buf: &[u8]) -> usize {
    let mut b = octets::Octets::with_slice(buf);
    let mut acc = 0usize;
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
    }
    acc
}

fn print_row(kind: &str, name: &str, wire_bytes: usize, ns: f64) {
    let m_req_s = 1e3 / ns;
    let gib_s = (wire_bytes as f64) / (ns * 1e-9) / 1_073_741_824.0;
    println!("{kind}\t{name}\tquiche\t{wire_bytes}\t{ns:.3}\t{m_req_s:.4}\t{gib_s:.4}\tok");
}

fn main() {
    let Some(dir) = std::env::args().nth(1) else {
        eprintln!("Usage: quiche-bench <payload_dir>");
        std::process::exit(2);
    };
    let payloads = load_manifest(Path::new(&dir));
    let (wu, rd) = (Duration::from_millis(30), Duration::from_millis(60));
    println!("kind\tpayload\tparser\twire_bytes\tns_per_iter\tm_req_s\tgib_s\tstatus");

    for p in &payloads {
        if p.kind == "h3" {
            if p.init.is_some() {
                println!("h3\t{}\tquiche\t{}\t0.000\t0.0000\t0.0000\tskipped:no_dynamic_table", p.name, p.wire_bytes);
                continue;
            }
            let mut dec = h3::qpack::Decoder::new();
            if decode_qpack_once(&mut dec, &p.raw) == 0 {
                eprintln!("PARITY FAIL [quiche] on {}", p.name);
                std::process::exit(1);
            }
            let ns = timing::bench_ns_per_iter(wu, rd, 5, 64, || decode_qpack_once(&mut dec, black_box(&p.raw)));
            print_row("h3", &p.name, p.wire_bytes, ns);
        } else if p.kind == "h3-frame" && p.name == "marb-h3-frame-data-large" {
            if decode_h3_frames_once(&p.raw) == 0 {
                eprintln!("PARITY FAIL [quiche] on {}", p.name);
                std::process::exit(1);
            }
            let ns = timing::bench_ns_per_iter(wu, rd, 5, 64, || decode_h3_frames_once(black_box(&p.raw)));
            print_row("h3", &p.name, p.wire_bytes, ns);
        }
    }
}
