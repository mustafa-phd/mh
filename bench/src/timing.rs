use std::{
    hint::black_box,
    path::Path,
    time::{Duration, Instant},
};

pub const EXT_WARMUP: Duration = Duration::from_millis(30);
pub const EXT_ROUND: Duration = Duration::from_millis(60);
pub const EXT_ROUNDS: usize = 5;
pub const EXT_BATCH: usize = 64;
pub const TSV_HEADER: &str = "kind\tpayload\tparser\twire_bytes\tns_per_iter\tm_req_s\tgib_s\tstatus";
pub struct ExtPayload {
    pub kind: String,
    pub name: String,
    pub wire_bytes: usize,
    pub expected_count: usize,
    pub raw: Vec<u8>,
    pub init: Option<Vec<u8>>,
}
pub fn lower_quartile(times: &mut [f64]) -> f64 {
    times.sort_by(|a, b| a.partial_cmp(b).unwrap());
    times[times.len() / 4]
}
fn bench_ns_checked<F: FnMut() -> usize>(warmup: Duration, round_dur: Duration, rounds: usize, batch_size: usize, parity: Option<(&str, &str, usize)>, mut f: F) -> f64 {
    assert!(batch_size >= 1 && rounds >= 1, "batch_size and rounds must both be at least 1");
    if !warmup.is_zero() {
        let t = Instant::now();
        while t.elapsed() < warmup {
            black_box(f());
        }
    }
    let eff_batch = if round_dur.is_zero() {
        batch_size
    } else {
        let (target, mut acc, t0) = ((round_dur / 128).max(Duration::from_micros(50)), 0usize, Instant::now());
        (0..batch_size).for_each(|_| acc = acc.wrapping_add(black_box(f())));
        black_box(acc);
        let dt = t0.elapsed();
        if dt < target {
            batch_size.saturating_mul((target.as_nanos() / dt.as_nanos().max(1)).clamp(1, 1024) as usize)
        } else {
            batch_size
        }
    };
    let mut samples: Vec<f64> = (0..rounds)
        .map(|_| {
            let (mut iters, mut acc, start) = (0u64, 0usize, Instant::now());
            let elapsed = loop {
                (0..eff_batch).for_each(|_| acc = acc.wrapping_add(black_box(f())));
                iters += eff_batch as u64;
                let e = start.elapsed();
                if e >= round_dur {
                    break e;
                }
            };
            black_box(acc);
            if let Some((parser, name, expected)) = parity {
                let want = expected.wrapping_mul(iters as usize);
                if acc != want {
                    eprintln!("PARITY FAIL [{parser}] during timing on {name} (got {acc}, expected {want})");
                    std::process::exit(1);
                }
            }
            elapsed.as_secs_f64() / iters as f64 * 1e9
        })
        .collect();
    lower_quartile(&mut samples)
}
pub fn bench_ns_per_iter<F: FnMut() -> usize>(warmup: Duration, round_dur: Duration, rounds: usize, batch_size: usize, f: F) -> f64 {
    bench_ns_checked(warmup, round_dur, rounds, batch_size, None, f)
}
pub fn bench_fixed_iters<F: FnMut() -> usize>(iters: u64, mut f: F) -> f64 {
    assert!(iters >= 1, "iters must be at least 1");
    let warm = iters.min(64);
    for _ in 0..warm {
        black_box(f());
    }
    let (mut acc, start) = (0usize, Instant::now());
    for _ in 0..iters {
        acc = acc.wrapping_add(black_box(f()));
    }
    let elapsed = start.elapsed();
    black_box(acc);
    elapsed.as_secs_f64() / iters as f64 * 1e9
}
pub fn load_manifest(dir: &Path) -> Vec<ExtPayload> {
    std::fs::read_to_string(dir.join("manifest.tsv"))
        .expect("read manifest.tsv")
        .lines()
        .skip(1)
        .filter(|l| !l.is_empty())
        .map(|l| {
            let c: Vec<&str> = l.split('\t').collect();
            assert!(c.len() >= 5, "malformed manifest line: {l}");
            let (path, wire_bytes, expected_count) = (dir.join(c[2]), c[3].parse().expect("invalid wire_bytes"), c[4].parse().expect("invalid expected_count"));
            let raw = std::fs::read(&path).expect("read payload");
            assert_eq!(raw.len(), wire_bytes, "payload {} size mismatch", c[1]);
            ExtPayload { kind: c[0].into(), name: c[1].into(), wire_bytes, expected_count, raw, init: std::fs::read(format!("{}.init", path.display())).ok() }
        })
        .collect()
}
pub fn init_ext_bench(bin: &str) -> Vec<ExtPayload> {
    let Some(dir) = std::env::args().nth(1) else {
        eprintln!("Usage: {bin} <payload_dir>");
        std::process::exit(2);
    };
    println!("{TSV_HEADER}");
    load_manifest(Path::new(&dir))
}
pub fn print_tsv_row(kind: &str, name: &str, parser: &str, wire_bytes: usize, ns: f64) {
    println!("{kind}\t{name}\t{parser}\t{wire_bytes}\t{ns:.3}\t{:.4}\t{:.4}\tok", 1e3 / ns, (wire_bytes as f64) / (ns * 1e-9) / 1_073_741_824.0);
}
pub fn print_tsv_skipped(kind: &str, name: &str, parser: &str, wire_bytes: usize, reason: &str) {
    println!("{kind}\t{name}\t{parser}\t{wire_bytes}\t0.000\t0.0000\t0.0000\tskipped:{reason}");
}
pub fn parse_kv_headers(raw: &[u8]) -> Vec<(&[u8], &[u8])> {
    raw.split(|&b| b == b'\n')
        .filter(|l| !l.is_empty())
        .map(|l| {
            let t = l.iter().position(|&b| b == b'\t').expect("malformed kv header line");
            (&l[..t], &l[t + 1..])
        })
        .collect()
}
pub fn run_ext_row(kind: &str, name: &str, parser: &str, wire_bytes: usize, mut f: impl FnMut() -> usize) {
    let expected = f();
    if expected == 0 {
        eprintln!("PARITY FAIL [{parser}] on {name}");
        std::process::exit(1);
    }
    print_tsv_row(kind, name, parser, wire_bytes, bench_ns_checked(EXT_WARMUP, EXT_ROUND, EXT_ROUNDS, EXT_BATCH, Some((parser, name, expected)), f));
}
pub fn unpack_varied_payloads(raw: &[u8]) -> Vec<&[u8]> {
    assert!(raw.len() >= 4, "varied blob too short");
    let (count, mut pos) = (u32::from_le_bytes(raw[..4].try_into().unwrap()) as usize, 4usize);
    assert!(count > 0, "varied blob empty");
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        assert!(pos + 4 <= raw.len(), "varied blob truncated len");
        let n = u32::from_le_bytes(raw[pos..pos + 4].try_into().unwrap()) as usize;
        pos += 4;
        assert!(pos + n <= raw.len(), "varied blob truncated item");
        out.push(&raw[pos..pos + n]);
        pos += n;
    }
    assert_eq!(pos, raw.len(), "varied blob trailing bytes");
    out
}
pub fn run_ext_varied_row(kind: &str, name: &str, parser: &str, item_count: usize, wire_bytes: usize, mut f: impl FnMut(usize) -> usize) {
    assert!(item_count > 0 && item_count.is_power_of_two(), "varied item_count must be power of two");
    for i in 0..item_count {
        if f(i) == 0 {
            eprintln!("PARITY FAIL [{parser}] on {name} item {i}");
            std::process::exit(1);
        }
    }
    let (mask, mut idx) = (item_count - 1, 0usize);
    print_tsv_row(
        kind,
        name,
        parser,
        wire_bytes,
        bench_ns_checked(EXT_WARMUP, EXT_ROUND, EXT_ROUNDS, EXT_BATCH, None, || {
            let i = idx & mask;
            idx = idx.wrapping_add(1);
            f(i)
        }),
    );
}
pub fn accum_varints<E>(expected_count: usize, mut next: impl FnMut() -> Option<Result<(u64, usize), E>>) -> usize {
    let (mut acc, mut count) = (0usize, 0usize);
    while let Some(res) = next() {
        let Ok((val, consumed)) = res else { return 0 };
        acc = acc.wrapping_add(val as usize).wrapping_add(consumed);
        count += 1;
    }
    if expected_count != 0 && count != expected_count {
        0
    } else {
        acc
    }
}
