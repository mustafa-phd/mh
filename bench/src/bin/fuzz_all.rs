use bench::items;

items! {
    use std::process::ExitCode;
    use bench::{die_arg, diff_oracle::{log_capped, mutate_bytes, parse_fuzz_cli, unpack_seeds, verify_body_framing_parity, verify_chunked_parity, verify_cond_invariants, verify_h2_invariants, verify_h3_invariants, verify_header_map_invariants, verify_http_message_oracle, verify_range_parity, verify_uri_invariants, verify_validate_headers_secure, RequestOracle, ResponseOracle, Rng, SEED_CHUNKED, SEED_COND, SEED_HTTP1_REQ, SEED_HTTP1_RESP, SEED_RANGE, SEED_URI}, kani_proofs, DiffReport};
    const MODES: usize = 10;
    const TOKS: &[&[u8]] = &[b"\r\n", b"\n", b"\x00", b": ", b";", b"&", b"=", b"%", b"\x54\x00", b"\x40\x41\x00", b"\x68\x43\x04\x00\x00\x00\x00", b"\xb8\xae\x00", b"0\r\n\r\n", b"data: ", b"--bnd\r\n"];
    #[derive(Debug, Default, Clone, Copy, PartialEq, Eq)] struct FuzzAllReport { totals: [usize; MODES], fails: [usize; MODES] }
    impl DiffReport for FuzzAllReport { fn has_failures(&self) -> bool { self.fails.iter().any(|&c| c > 0) } }

    fn run_fuzz_all(iters: usize, seed: u64) -> FuzzAllReport {
        let (req_s, resp_s, chk_s, rng_s, uri_s, cond_s) = (unpack_seeds(SEED_HTTP1_REQ), unpack_seeds(SEED_HTTP1_RESP), unpack_seeds(SEED_CHUNKED), unpack_seeds(SEED_RANGE), unpack_seeds(SEED_URI), unpack_seeds(SEED_COND));
        let hmap_s: &[&[u8]] = &[b"GET / HTTP/1.1\r\nHost: example.com\r\nX-A: 1\r\nX-A: 2\r\n\r\n", b"Host: a\r\nX-Custom: val\r\n", b"bad\x00: val\nX-Ok: 1"];
        let body_s: &[&[u8]] = &[b"", b"hello\r\nworld", b"event: msg\ndata: hi\nid: 1\nretry: 500\n\n", b"a=1&b=hello+world%21&c=%20", b"--bnd\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nhi\r\n--bnd--\r\n"];
        let h2_s: &[&[u8]] = &[b"\x00\x00\x05\x00\x01\x00\x00\x00\x01hello", b"\x00\x00\x06\x01\x04\x00\x00\x00\x01\x82\x87\x84\x85\x88\x90", b"\x3f\xe1\x1f\x40\x07x-trace\x05dyn-1\xbe", b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"];
        let h3_s: &[&[u8]] = &[b"\x00\x05hello", b"\x00\x00\xd1\xd7\xc1", b"\x04\x02\x06\x40\x40", b"\x54\x00", b"\x40\x41\x00", b"\x68\x43\x04\x00\x00\x00\x00", b"\xb8\xae\x00", b"\x00\x02hi"];
        let seeds: [&[&[u8]]; MODES] = [&req_s, &resp_s, hmap_s, &chk_s, body_s, &rng_s, &uri_s, &cond_s, h2_s, h3_s];
        const NAMES: [&str; MODES] = ["req", "resp", "header_map", "chunked", "body_io", "range", "uri", "cond", "h2", "h3_wt"];
        type OracleFn = fn(&[u8]) -> Result<(), String>;
        let fns: [OracleFn; MODES] = [
            |b| { verify_http_message_oracle::<RequestOracle>(b)?; verify_validate_headers_secure(b) },
            verify_http_message_oracle::<ResponseOracle>,
            verify_header_map_invariants,
            verify_chunked_parity,
            verify_body_framing_parity,
            verify_range_parity,
            verify_uri_invariants,
            verify_cond_invariants,
            verify_h2_invariants,
            verify_h3_invariants,
        ];
        kani_proofs::run_smoke_checks();
        let (mut rng, mut r, mut shown, mut buf) = (Rng(seed.max(1)), FuzzAllReport::default(), [0usize; MODES], Vec::with_capacity(256));
        for mode in 0..MODES {
            for &s in seeds[mode] {
                r.totals[mode] += 1;
                if let Err(e) = fns[mode](s) { log_capped(&mut r.fails[mode], &mut shown[mode], 5, || format!("FUZZ-{}-SEED {e} buf={s:?}", NAMES[mode])); }
            }
        }
        for it in 0..iters {
            let mode = it % MODES;
            buf.clear();
            if rng.below(5) == 0 {
                let len = rng.below(64);
                buf.extend((0..len).map(|_| rng.next_u64() as u8));
            } else {
                buf.extend_from_slice(rng.pick(seeds[mode]));
                mutate_bytes(&mut rng, &mut buf, TOKS, 256);
            }
            r.totals[mode] += 1;
            if let Err(e) = fns[mode](&buf) { log_capped(&mut r.fails[mode], &mut shown[mode], 5, || format!("FUZZ-{} {e} buf={buf:?}", NAMES[mode])); }
        }
        r
    }
    fn parse_args<I: IntoIterator<Item = S>, S: AsRef<str>>(args: I) -> Result<(usize, u64, bool), String> { parse_fuzz_cli(args, 500, 0x517C_C1B7_2722_0A95) }
    fn main() -> ExitCode {
        let (iters, seed, help) = parse_args(std::env::args().skip(1)).unwrap_or_else(die_arg);
        if help { println!("Usage: fuzz_all [--iters <N>] [--seed <u64>]\n\nOptions:\n  --iters <N>    Total fuzzing iterations across all modes (default: 500).\n  --seed <u64>   Deterministic PRNG seed.\n  -h, --help     Print this help message and exit."); return ExitCode::SUCCESS; }
        let r = run_fuzz_all(iters, seed);
        println!("fuzz_all totals={:?} fails={:?}", r.totals, r.fails);
        r.exit_code()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    items! {
        #[test] fn fuzz_all_smoke_and_cli() {
            let r = run_fuzz_all(if cfg!(debug_assertions) { 60 } else { 200 }, 42);
            assert!(!r.has_failures() && r.exit_code() == ExitCode::SUCCESS, "failures: {r:?}");
            assert!(r.totals.iter().all(|&n| n > 0));
            assert_eq!(parse_args(["--iters", "100", "--seed=7"]).unwrap(), (100, 7, false));
            assert!(parse_args(["--help"]).unwrap().2);
            assert!(parse_args(["--iters=0"]).is_err() && parse_args(["--bad"]).is_err());
        }
    }
}
