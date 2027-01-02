use bench::{
    die_arg,
    diff_oracle::{all_oracle_seeds, log_capped, mutate_bytes, parse_fuzz_cli, verify_static_protocol_invariants, Rng, MODE_H3, MUT_TOKS_ALL, ORACLE_MODES, ORACLE_MODE_COUNT},
    kani_proofs,
    stateful_fuzz::{run_stateful_mode, STATEFUL_MODE_COUNT, STATEFUL_MODE_NAMES},
    DiffReport,
};
use std::process::ExitCode;

const TOTAL_MODE_COUNT: usize = ORACLE_MODE_COUNT + STATEFUL_MODE_COUNT;
const MODE_STATEFUL_H2: usize = ORACLE_MODE_COUNT;
const MODE_STATEFUL_H3: usize = ORACLE_MODE_COUNT + 1;
const MODE_STATEFUL_QUIC: usize = ORACLE_MODE_COUNT + 2;
const MODE_STATEFUL_WT: usize = ORACLE_MODE_COUNT + 3;
const MODE_STATEFUL_WS: usize = ORACLE_MODE_COUNT + 4;
const MODE_STATEFUL_H1: usize = ORACLE_MODE_COUNT + 5;

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct FuzzAllReport {
    totals: [usize; TOTAL_MODE_COUNT],
    fails: [usize; TOTAL_MODE_COUNT],
}

impl DiffReport for FuzzAllReport {
    fn has_failures(&self) -> bool {
        self.fails.iter().any(|&c| c > 0)
    }
}

fn run_fuzz_all(iters: usize, seed: u64) -> FuzzAllReport {
    let seeds = all_oracle_seeds();
    kani_proofs::run_smoke_checks();
    let (mut rng, mut r, mut shown, mut buf) = (Rng(seed.max(1)), FuzzAllReport::default(), [0usize; TOTAL_MODE_COUNT], Vec::with_capacity(256));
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
    // Deterministic baseline run for every structure-aware stateful protocol mode
    for (sm, name) in STATEFUL_MODE_NAMES.iter().enumerate() {
        let mode = ORACLE_MODE_COUNT + sm;
        r.totals[mode] += 1;
        let mut seed_rng = Rng(seed.wrapping_add((sm as u64 + 1).wrapping_mul(0x9E37_79B9_7F4A_7C15)).max(1));
        if let Err(e) = run_stateful_mode(sm, &mut seed_rng, 24) {
            log_capped(&mut r.fails[mode], &mut shown[mode], 5, || format!("FUZZ-{name}-SEED {e}"));
        }
    }
    for it in 0..iters {
        let mode = it % TOTAL_MODE_COUNT;
        if mode < ORACLE_MODE_COUNT {
            let spec = ORACLE_MODES[mode];
            buf.clear();
            if rng.below(5) == 0 {
                let len = rng.below(64);
                buf.extend((0..len).map(|_| rng.next_u64() as u8));
            } else {
                buf.extend_from_slice(rng.pick(seeds[mode]));
                mutate_bytes(&mut rng, &mut buf, MUT_TOKS_ALL, 256);
            }
            r.totals[mode] += 1;
            if let Err(e) = (spec.verify)(&buf) {
                log_capped(&mut r.fails[mode], &mut shown[mode], 5, || format!("FUZZ-{} {e} buf={buf:?}", spec.name));
            }
        } else {
            let sm = mode - ORACLE_MODE_COUNT;
            let steps = 16 + rng.below(24);
            r.totals[mode] += 1;
            if let Err(e) = run_stateful_mode(sm, &mut rng, steps) {
                log_capped(&mut r.fails[mode], &mut shown[mode], 5, || format!("FUZZ-{} iter={it} {e}", STATEFUL_MODE_NAMES[sm]));
            }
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
        println!(concat!(
            "Usage: fuzz_all [--iters <N>] [--seed <u64>]\n\nOptions:\n",
            "  --iters <N>    Total fuzzing iterations across all modes (default: 500).\n",
            "  --seed <u64>   Deterministic PRNG seed.\n",
            "  -h, --help     Print this help message and exit."
        ));
        return ExitCode::SUCCESS;
    }
    let r = run_fuzz_all(iters, seed);
    println!(
        "fuzz_all totals={:?} fails={:?} stateful={{h2:{},h3:{},quic:{},wt:{},ws:{},h1:{}}}",
        r.totals, r.fails, r.totals[MODE_STATEFUL_H2], r.totals[MODE_STATEFUL_H3], r.totals[MODE_STATEFUL_QUIC], r.totals[MODE_STATEFUL_WT], r.totals[MODE_STATEFUL_WS], r.totals[MODE_STATEFUL_H1]
    );
    r.exit_code()
}

#[cfg(test)]
mod tests {
    use super::*;
    use bench::stateful_fuzz::{fuzz_h1_bytes, fuzz_h2_bytes, fuzz_h3_bytes, fuzz_quic_bytes, fuzz_ws_bytes, fuzz_wt_bytes};

    #[test]
    fn fuzz_all_smoke_and_cli() {
        let r = run_fuzz_all(if cfg!(debug_assertions) { 60 } else { 200 }, 42);
        assert!(!r.has_failures() && r.exit_code() == ExitCode::SUCCESS, "failures: {r:?}");
        assert!(r.totals.iter().all(|&n| n > 0));
        assert_eq!(parse_args(["--iters", "100", "--seed=7"]).unwrap(), (100, 7, false));
        assert!(parse_args(["--help"]).unwrap().2);
        assert!(parse_args(["--iters=0"]).is_err() && parse_args(["--bad"]).is_err());
    }

    #[test]
    fn stateful_protocol_fuzz_modes_pass_deterministically() {
        for (idx, name) in STATEFUL_MODE_NAMES.iter().enumerate() {
            let mut rng = Rng(0xDEAD_BEEF_0000_0001u64.wrapping_add(idx as u64));
            run_stateful_mode(idx, &mut rng, 48).unwrap_or_else(|e| panic!("{name} failed: {e}"));
        }
    }

    #[test]
    fn stateful_libfuzzer_entrypoints_pass_on_empty_and_seeded_bytes() {
        let sample: Vec<u8> = (0..192u8).map(|i| i.wrapping_mul(37).wrapping_add(11)).collect();
        let reset_heavy: Vec<u8> = (0..=255u8).map(|i| i.wrapping_mul(73).wrapping_add(5)).collect();
        for input in [&[][..], &sample[..], &reset_heavy[..]] {
            fuzz_h2_bytes(input).unwrap_or_else(|e| panic!("fuzz_h2_bytes failed: {e}"));
            fuzz_h3_bytes(input).unwrap_or_else(|e| panic!("fuzz_h3_bytes failed: {e}"));
            fuzz_quic_bytes(input).unwrap_or_else(|e| panic!("fuzz_quic_bytes failed: {e}"));
            fuzz_wt_bytes(input).unwrap_or_else(|e| panic!("fuzz_wt_bytes failed: {e}"));
            fuzz_ws_bytes(input).unwrap_or_else(|e| panic!("fuzz_ws_bytes failed: {e}"));
            fuzz_h1_bytes(input).unwrap_or_else(|e| panic!("fuzz_h1_bytes failed: {e}"));
        }
    }
}
