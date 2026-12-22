#[cfg(all(target_arch = "x86_64", target_feature = "sse4.2"))]
use std::hint::black_box;
use std::path::Path;
#[cfg(all(target_arch = "x86_64", target_feature = "sse4.2"))]
use std::time::Duration;

#[cfg(all(target_arch = "x86_64", target_feature = "sse4.2"))]
mod faf_parser;
#[cfg(all(target_arch = "x86_64", target_feature = "sse4.2"))]
mod timing;

#[cfg(all(target_arch = "x86_64", target_feature = "sse4.2"))]
const WARMUP: Duration = Duration::from_millis(30);
#[cfg(all(target_arch = "x86_64", target_feature = "sse4.2"))]
const ROUND_DUR: Duration = Duration::from_millis(60);
#[cfg(all(target_arch = "x86_64", target_feature = "sse4.2"))]
const ROUNDS: usize = 5;
#[cfg(all(target_arch = "x86_64", target_feature = "sse4.2"))]
const BATCH_SIZE: usize = 64;
#[cfg(all(target_arch = "x86_64", target_feature = "sse4.2"))]
const POST_PAD: usize = 64;

struct Payload {
    kind: String,
    name: String,
    #[cfg(all(target_arch = "x86_64", target_feature = "sse4.2"))]
    buf: Vec<u8>,
    wire_bytes: usize,
}

fn load_manifest(payload_dir: &Path) -> Vec<Payload> {
    let manifest_path = payload_dir.join("manifest.tsv");
    let text = std::fs::read_to_string(&manifest_path)
        .unwrap_or_else(|e| panic!("failed to read {}: {}", manifest_path.display(), e));
    let mut out = Vec::new();
    for line in text.lines().skip(1) {
        if line.is_empty() {
            continue;
        }
        let cols: Vec<&str> = line.split('\t').collect();
        if cols.len() < 5 {
            panic!("malformed manifest line: {}", line);
        }
        let kind = cols[0].to_string();
        let name = cols[1].to_string();
        let filename = cols[2];
        let wire_bytes: usize = cols[3].parse().expect("invalid wire_bytes");
        let raw = std::fs::read(payload_dir.join(filename))
            .unwrap_or_else(|e| panic!("failed to read {}: {}", filename, e));
        assert_eq!(raw.len(), wire_bytes, "payload {} size mismatch", name);
        #[cfg(all(target_arch = "x86_64", target_feature = "sse4.2"))]
        let buf = {
            let mut buf = Vec::with_capacity(wire_bytes + POST_PAD);
            buf.extend_from_slice(&raw);
            buf.resize(wire_bytes + POST_PAD, 0);
            buf
        };
        out.push(Payload {
            kind,
            name,
            #[cfg(all(target_arch = "x86_64", target_feature = "sse4.2"))]
            buf,
            wire_bytes,
        });
    }
    out
}

#[cfg(all(target_arch = "x86_64", target_feature = "sse4.2"))]
#[inline]
fn parse_once(buf: &[u8], len: usize) -> (isize, usize, usize) {
    let mut method: *const i8 = std::ptr::null();
    let mut method_len: usize = 0;
    let mut path: *const i8 = std::ptr::null();
    let mut path_len: usize = 0;
    let consumed = unsafe {
        faf_parser::parse_request_path_pipelined_simd(
            buf.as_ptr() as *const i8,
            len,
            &mut method,
            &mut method_len,
            &mut path,
            &mut path_len,
        )
    };
    (consumed, method_len, path_len)
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        eprintln!("Usage: faf-bench <payload_dir>");
        std::process::exit(2);
    }
    let payloads = load_manifest(Path::new(&args[0]));

    println!("kind\tpayload\tparser\twire_bytes\tns_per_iter\tm_req_s\tgib_s\tstatus");

    #[cfg(not(all(target_arch = "x86_64", target_feature = "sse4.2")))]
    {
        for p in &payloads {
            if p.kind == "head" {
                println!(
                    "head\t{}\tfaf\t{}\t0.000\t0.0000\t0.0000\tskipped:requires_x86_64_sse42",
                    p.name, p.wire_bytes
                );
            }
        }
    }

    #[cfg(all(target_arch = "x86_64", target_feature = "sse4.2"))]
    {
        // Verify parity across all head payloads before timing.
        for p in payloads.iter().filter(|p| p.kind == "head") {
            let (consumed, method_len, path_len) = parse_once(&p.buf, p.wire_bytes);
            if consumed != p.wire_bytes as isize || method_len != 3 || path_len == 0 {
                eprintln!(
                    "PARITY FAIL [faf] on {}: consumed={} (expected {}), method_len={}, path_len={}",
                    p.name, consumed, p.wire_bytes, method_len, path_len
                );
                std::process::exit(1);
            }
        }

        for p in payloads.iter().filter(|p| p.kind == "head") {
            let ns = timing::bench_ns_per_iter(WARMUP, ROUND_DUR, ROUNDS, BATCH_SIZE, || {
                parse_once(black_box(&p.buf), p.wire_bytes).0 as usize
            });
            let m_req_s = 1e3 / ns;
            let gib_s = (p.wire_bytes as f64) / (ns * 1e-9) / (1024.0 * 1024.0 * 1024.0);
            println!(
                "head\t{}\tfaf\t{}\t{:.3}\t{:.4}\t{:.4}\tok",
                p.name, p.wire_bytes, ns, m_req_s, gib_s
            );
        }
    }
}
