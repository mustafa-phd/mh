use std::path::Path;

macro_rules! items { ($($i:item)*) => {$($i)*}; }

items! {
    struct Payload { kind: String, name: String, wire_bytes: usize, raw: Vec<u8> }
    fn load_manifest(dir: &Path) -> Vec<Payload> {
        std::fs::read_to_string(dir.join("manifest.tsv")).expect("read manifest.tsv").lines().skip(1).filter(|l| !l.is_empty()).map(|l| {
            let c: Vec<&str> = l.split('\t').collect();
            assert!(c.len() >= 5, "malformed manifest line: {l}");
            let (wire_bytes, raw) = (c[3].parse().expect("invalid wire_bytes"), std::fs::read(dir.join(c[2])).expect("read payload"));
            assert_eq!(raw.len(), wire_bytes, "payload {} size mismatch", c[1]);
            Payload { kind: c[0].into(), name: c[1].into(), wire_bytes, raw }
        }).collect()
    }
    fn main() {
        let Some(dir) = std::env::args().nth(1) else { eprintln!("Usage: faf-bench <payload_dir>"); std::process::exit(2); };
        println!("kind\tpayload\tparser\twire_bytes\tns_per_iter\tm_req_s\tgib_s\tstatus");
        runner::run(&load_manifest(Path::new(&dir)));
    }
}

#[cfg(all(target_arch = "x86_64", target_feature = "sse4.2"))]
#[path = "."]
mod runner {
    use super::Payload;
    use std::hint::black_box;
    use std::time::Duration;
    mod faf_parser;
    mod timing;
    items! {
        #[inline] fn parse_once(buf: &[u8], len: usize) -> (isize, usize, usize) {
            let (mut m, mut ml, mut p, mut pl) = (std::ptr::null(), 0, std::ptr::null(), 0);
            (unsafe { faf_parser::parse_request_path_pipelined_simd(buf.as_ptr() as *const i8, len, &mut m, &mut ml, &mut p, &mut pl) }, ml, pl)
        }
        pub fn run(payloads: &[Payload]) {
            let padded: Vec<_> = payloads.iter().filter(|p| p.kind == "head").map(|p| { let mut b = p.raw.clone(); b.resize(p.wire_bytes + 64, 0); (p, b) }).collect();
            for (p, b) in &padded {
                let (c, ml, pl) = parse_once(b, p.wire_bytes);
                if c != p.wire_bytes as isize || ml != 3 || pl == 0 { eprintln!("PARITY FAIL [faf] on {}: consumed={c} (expected {}), method_len={ml}, path_len={pl}", p.name, p.wire_bytes); std::process::exit(1); }
            }
            let (wu, rd) = (Duration::from_millis(30), Duration::from_millis(60));
            for (p, b) in &padded {
                let ns = timing::bench_ns_per_iter(wu, rd, 5, 64, || parse_once(black_box(b), p.wire_bytes).0 as usize);
                println!("head\t{}\tfaf\t{}\t{ns:.3}\t{:.4}\t{:.4}\tok", p.name, p.wire_bytes, 1e3 / ns, (p.wire_bytes as f64) / (ns * 1e-9) / 1_073_741_824.0);
            }
        }
    }
}

#[cfg(not(all(target_arch = "x86_64", target_feature = "sse4.2")))]
mod runner {
    use super::Payload;
    pub fn run(payloads: &[Payload]) {
        payloads.iter().filter(|p| p.kind == "head").for_each(|p| _ = (&p.raw, println!("head\t{}\tfaf\t{}\t0.000\t0.0000\t0.0000\tskipped:requires_x86_64_sse42", p.name, p.wire_bytes)));
    }
}
