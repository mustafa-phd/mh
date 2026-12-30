use bench::{
    die_arg,
    diff_oracle::{all_oracle_seeds, log_capped, mutate_bytes, parse_fuzz_cli, verify_static_protocol_invariants, Rng, MODE_H3, ORACLE_MODES, ORACLE_MODE_COUNT},
    kani_proofs, DiffReport,
};
use std::process::ExitCode;

const TOKS: &[&[u8]] = &[
    b"\r\n",
    b"\n",
    b"\x00",
    b": ",
    b";",
    b"&",
    b"=",
    b"%",
    b"\x01\x00",
    b"\x03\x01\x00",
    b"\x05\x06\x00\x00\x00\xd1\xd7\xc1",
    b"\x0d\x01\x02",
    b"\x41\x00",
    b"\x54\x00",
    b"\x40\x41\x00",
    b"\x68\x43\x04\x00\x00\x00\x00",
    b"\xb8\xae\x00",
    b"0\r\n\r\n",
    b"data: ",
    b"--bnd\r\n",
    b"\x28\xb5\x2f\xfd",
    b"\x0b\x00\x80hi\x03",
    b"\x1f\x8b\x08\x1e",
    b"; Partitioned",
    b"/24",
    b"; error=connection_timeout",
    b"sha-256=:",
    b"; hit; ttl=45",
    b"userId=alice;p=1",
    b"00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
    b"http://a.example/",
];

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct FuzzAllReport {
    totals: [usize; ORACLE_MODE_COUNT],
    fails: [usize; ORACLE_MODE_COUNT],
}

impl DiffReport for FuzzAllReport {
    fn has_failures(&self) -> bool {
        self.fails.iter().any(|&c| c > 0)
    }
}

fn run_fuzz_all(iters: usize, seed: u64) -> FuzzAllReport {
    let seeds = all_oracle_seeds();
    kani_proofs::run_smoke_checks();
    let (mut rng, mut r, mut shown, mut buf) = (Rng(seed.max(1)), FuzzAllReport::default(), [0usize; ORACLE_MODE_COUNT], Vec::with_capacity(256));
    if let Err(e) = verify_static_protocol_invariants() {
        log_capped(&mut r.fails[MODE_H3], &mut shown[MODE_H3], 5, || format!("STATIC-PROTO {e}"));
    }
    for (mode, spec) in ORACLE_MODES.iter().enumerate() {
        for &s in seeds[mode] {
            r.totals[mode] += 1;
            if let Err(e) = (spec.verify)(s) {
                log_capped(&mut r.fails[mode], &mut shown[mode], 5, || format!("FUZZ-{}-SEED {e} buf={s:?}", spec.name));
            }
        }
    }
    for it in 0..iters {
        let mode = it % ORACLE_MODE_COUNT;
        let spec = ORACLE_MODES[mode];
        buf.clear();
        if rng.below(5) == 0 {
            let len = rng.below(64);
            buf.extend((0..len).map(|_| rng.next_u64() as u8));
        } else {
            buf.extend_from_slice(rng.pick(seeds[mode]));
            mutate_bytes(&mut rng, &mut buf, TOKS, 256);
        }
        r.totals[mode] += 1;
        if let Err(e) = (spec.verify)(&buf) {
            log_capped(&mut r.fails[mode], &mut shown[mode], 5, || format!("FUZZ-{} {e} buf={buf:?}", spec.name));
        }
    }
    r
}

fn parse_args<I: IntoIterator<Item = S>, S: AsRef<str>>(args: I) -> Result<(usize, u64, bool), String> {
    parse_fuzz_cli(args, 500, 0x517C_C1B7_2722_0A95)
}

fn main() -> ExitCode {
    let (iters, seed, help) = parse_args(std::env::args().skip(1)).unwrap_or_else(die_arg);
    if help {
        println!("Usage: fuzz_all [--iters <N>] [--seed <u64>]\n\nOptions:\n  --iters <N>    Total fuzzing iterations across all modes (default: 500).\n  --seed <u64>   Deterministic PRNG seed.\n  -h, --help     Print this help message and exit.");
        return ExitCode::SUCCESS;
    }
    let r = run_fuzz_all(iters, seed);
    println!("fuzz_all totals={:?} fails={:?}", r.totals, r.fails);
    r.exit_code()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fuzz_all_smoke_and_cli() {
        let r = run_fuzz_all(if cfg!(debug_assertions) { 60 } else { 200 }, 42);
        assert!(!r.has_failures() && r.exit_code() == ExitCode::SUCCESS, "failures: {r:?}");
        assert!(r.totals.iter().all(|&n| n > 0));
        assert_eq!(parse_args(["--iters", "100", "--seed=7"]).unwrap(), (100, 7, false));
        assert!(parse_args(["--help"]).unwrap().2);
        assert!(parse_args(["--iters=0"]).is_err() && parse_args(["--bad"]).is_err());
    }
}
