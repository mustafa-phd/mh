use std::path::Path;

struct Payload {
    kind: String,
    name: String,
    wire_bytes: usize,
    raw: Vec<u8>,
}

fn load_manifest(payload_dir: &Path) -> Vec<Payload> {
    let manifest_path = payload_dir.join("manifest.tsv");
    let text = std::fs::read_to_string(&manifest_path)
        .unwrap_or_else(|e| panic!("failed to read {}: {}", manifest_path.display(), e));
    text.lines()
        .skip(1)
        .filter(|l| !l.is_empty())
        .map(|line| {
            let cols: Vec<&str> = line.split('\t').collect();
            assert!(cols.len() >= 5, "malformed manifest line: {line}");
            let wire_bytes: usize = cols[3].parse().expect("invalid wire_bytes");
            let raw = std::fs::read(payload_dir.join(cols[2]))
                .unwrap_or_else(|e| panic!("failed to read {}: {e}", cols[2]));
            assert_eq!(raw.len(), wire_bytes, "payload {} size mismatch", cols[1]);
            Payload { kind: cols[0].to_string(), name: cols[1].to_string(), wire_bytes, raw }
        })
        .collect()
}

#[cfg(all(target_arch = "x86_64", target_feature = "sse4.2"))]
#[path = "."]
mod runner {
    use super::Payload;
    use std::hint::black_box;
    use std::time::Duration;

    mod faf_parser;
    mod timing;

    const WARMUP: Duration = Duration::from_millis(30);
    const ROUND_DUR: Duration = Duration::from_millis(60);
    const ROUNDS: usize = 5;
    const BATCH_SIZE: usize = 64;
    const POST_PAD: usize = 64;

    #[inline]
    fn parse_once(buf: &[u8], len: usize) -> (isize, usize, usize) {
        let (mut method, mut method_len, mut path, mut path_len) =
            (std::ptr::null(), 0, std::ptr::null(), 0);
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

    pub fn run(payloads: &[Payload]) {
        let padded: Vec<(&Payload, Vec<u8>)> = payloads
            .iter()
            .filter(|p| p.kind == "head")
            .map(|p| {
                let mut buf = Vec::with_capacity(p.wire_bytes + POST_PAD);
                buf.extend_from_slice(&p.raw);
                buf.resize(p.wire_bytes + POST_PAD, 0);
                (p, buf)
            })
            .collect();
        for (p, buf) in &padded {
            let (consumed, method_len, path_len) = parse_once(buf, p.wire_bytes);
            if consumed != p.wire_bytes as isize || method_len != 3 || path_len == 0 {
                eprintln!("PARITY FAIL [faf] on {}: consumed={} (expected {}), method_len={}, path_len={}", p.name, consumed, p.wire_bytes, method_len, path_len);
                std::process::exit(1);
            }
        }
        for (p, buf) in &padded {
            let ns = timing::bench_ns_per_iter(WARMUP, ROUND_DUR, ROUNDS, BATCH_SIZE, || {
                parse_once(black_box(buf), p.wire_bytes).0 as usize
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

#[cfg(not(all(target_arch = "x86_64", target_feature = "sse4.2")))]
mod runner {
    use super::Payload;

    pub fn run(payloads: &[Payload]) {
        for p in payloads.iter().filter(|p| p.kind == "head") {
            let _ = &p.raw;
            println!(
                "head\t{}\tfaf\t{}\t0.000\t0.0000\t0.0000\tskipped:requires_x86_64_sse42",
                p.name, p.wire_bytes
            );
        }
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        eprintln!("Usage: faf-bench <payload_dir>");
        std::process::exit(2);
    }
    let payloads = load_manifest(Path::new(&args[0]));
    println!("kind\tpayload\tparser\twire_bytes\tns_per_iter\tm_req_s\tgib_s\tstatus");
    runner::run(&payloads);
}
