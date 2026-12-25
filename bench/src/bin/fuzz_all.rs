use bench::items;

items! {
    use std::process::ExitCode;
    use bench::{die_arg, diff_oracle::{log_capped, verify_body_framing_parity, verify_body_io_parity, verify_chunked_parity, verify_cond_invariants, verify_h2_invariants, verify_h3_invariants, verify_h3_transport_and_wt_invariants, verify_header_map_invariants, verify_ntex_two_way, verify_range_parity, verify_uri_invariants, HttpMessageOracle, ParseVerdict, RequestOracle, ResponseOracle}, kani_proofs, parse_flags, take_flag_val, DiffReport};
    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 { self.0 ^= self.0 << 13; self.0 ^= self.0 >> 7; self.0 ^= self.0 << 17; self.0 }
        fn below(&mut self, n: usize) -> usize { (self.next() % n as u64) as usize }
        fn pick<'a, T>(&mut self, s: &'a [T]) -> &'a T { &s[self.below(s.len())] }
    }
    const MODES: usize = 10;
    #[derive(Debug, Default, Clone, Copy, PartialEq, Eq)] struct FuzzAllReport { totals: [usize; MODES], fails: [usize; MODES] }
    impl DiffReport for FuzzAllReport { fn has_failures(&self) -> bool { self.fails.iter().any(|&c| c > 0) } }

    fn mutate(rng: &mut Rng, buf: &mut Vec<u8>) {
        const TOKS: &[&[u8]] = &[b"\r\n", b"\n", b"\x00", b": ", b";", b"&", b"=", b"%", b"\x54\x00", b"\x40\x41\x00", b"\x68\x43\x04\x00\x00\x00\x00", b"\xb8\xae\x00", b"0\r\n\r\n", b"data: ", b"--bnd\r\n"];
        for _ in 0..1 + rng.below(3) {
            match rng.below(6) {
                0 if !buf.is_empty() => _ = buf.remove(rng.below(buf.len())),
                1 if !buf.is_empty() => { let i = rng.below(buf.len()); buf[i] = rng.next() as u8; }
                2 => { let (t, i) = (rng.pick(TOKS), rng.below(buf.len() + 1)); buf.splice(i..i, t.iter().copied()); }
                3 if !buf.is_empty() => buf.truncate(rng.below(buf.len())),
                4 if !buf.is_empty() => { let i = rng.below(buf.len()); buf[i] ^= 1u8 << (rng.next() & 7); }
                _ => { let i = rng.below(buf.len() + 1); buf.insert(i, rng.next() as u8); }
            }
        }
        if buf.len() > 256 { buf.truncate(256); }
    }
    fn check_http_msg<M: HttpMessageOracle>(buf: &[u8]) -> Result<(), String> {
        let (st, hp, sp, nx) = (M::parse_strict(buf), M::parse_httparse(buf), M::parse_span(buf), M::parse_ntex(buf));
        if st != hp { return Err(format!("{}-STRICT-DIFF strict={st:?} hp={hp:?}", M::TAG)); }
        match (&sp, &hp) { (Ok(s), ParseVerdict::Complete(h)) => M::span_matches_httparse(s, h)?, (Err(_), ParseVerdict::Partial | ParseVerdict::Error(_)) => {} _ => return Err(format!("{}-SPAN-DIFF span={sp:?} hp={hp:?}", M::TAG)) }
        verify_ntex_two_way::<M>(buf, &st, &nx)?;
        if let Ok(s) = &sp {
            if s.consumed > buf.len() || M::parse_span(&buf[..s.consumed]).as_ref() != Ok(s) { return Err(format!("{}-PREFIX-OOB", M::TAG)); }
            M::verify_lazy(buf, s)?;
        } else if M::lazy_consumed(buf).is_some_and(|n| n > buf.len()) { return Err(format!("{}-LAZY-OOB", M::TAG)); }
        if !M::secure_monotonic_ok(buf, &sp) { return Err(format!("{}-SEC-MONOTONIC", M::TAG)); }
        M::verify_framing_parity(buf)?;
        M::verify_resume(buf, buf.len())
    }
    fn run_fuzz_all(iters: usize, seed: u64) -> FuzzAllReport {
        const SEEDS: [&[&[u8]]; MODES] = [
            &[b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n", b"POST /x HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\n\r\nhello", b"POST /x HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n"],
            &[b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n", b"HTTP/1.1 204 No Content\r\n\r\n", b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: h2c\r\nConnection: Upgrade\r\n\r\n"],
            &[b"GET / HTTP/1.1\r\nHost: example.com\r\nX-A: 1\r\nX-A: 2\r\n\r\n", b"Host: a\r\nX-Custom: val\r\n", b"bad\x00: val\nX-Ok: 1"],
            &[b"0\r\n\r\n", b"4;ext=1\r\nWiki\r\n5\r\npedia\r\n0\r\nX-Sig: ok\r\n\r\n", b"3\r\nabc\r\n0\r\nContent-Length: 3\r\n\r\n"],
            &[b"", b"hello\r\nworld", b"event: msg\ndata: hi\nid: 1\nretry: 500\n\n", b"a=1&b=hello+world%21&c=%20", b"--bnd\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nhi\r\n--bnd--\r\n"],
            &[b"bytes=0-499, 500-999, -200", b"bytes 0-499/1234", b"bytes */100", b"\"etag-1\""],
            &[b"/v1/items?a=1&b=2", b"https://api.example.com:8443/a/../b", b"[::1]:8080", b"*", b"http://evil.com\\@good.com/"],
            &[b"Wed, 21 Oct 2015 07:28:00 GMT", b"public, max-age=3600, immutable", b"Basic dXNlcjpwYXNz", b"u=1, i", b"for=192.0.2.60;proto=https"],
            &[b"\x00\x00\x05\x00\x01\x00\x00\x00\x01hello", b"\x00\x00\x06\x01\x04\x00\x00\x00\x01\x82\x87\x84\x85\x88\x90", b"\x3f\xe1\x1f\x40\x07x-trace\x05dyn-1\xbe", b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"],
            &[b"\x00\x05hello", b"\x00\x00\xd1\xd7\xc1", b"\x04\x02\x06\x40\x40", b"\x54\x00", b"\x40\x41\x00", b"\x68\x43\x04\x00\x00\x00\x00", b"\xb8\xae\x00", b"\x00\x02hi"],
        ];
        const NAMES: [&str; MODES] = ["req", "resp", "header_map", "chunked", "body_io", "range", "uri", "cond", "h2", "h3_wt"];
        type OracleFn = fn(&[u8]) -> Result<(), String>;
        let fns: [OracleFn; MODES] = [
            check_http_msg::<RequestOracle>,
            check_http_msg::<ResponseOracle>,
            verify_header_map_invariants,
            verify_chunked_parity,
            |b| { verify_body_framing_parity(b)?; verify_body_io_parity(b) },
            verify_range_parity,
            verify_uri_invariants,
            verify_cond_invariants,
            verify_h2_invariants,
            |b| { verify_h3_invariants(b)?; verify_h3_transport_and_wt_invariants(b) },
        ];
        kani_proofs::run_smoke_checks();
        let (mut rng, mut r, mut shown, mut buf) = (Rng(seed.max(1)), FuzzAllReport::default(), [0usize; MODES], Vec::with_capacity(256));
        for mode in 0..MODES {
            for &s in SEEDS[mode] {
                r.totals[mode] += 1;
                if let Err(e) = fns[mode](s) { log_capped(&mut r.fails[mode], &mut shown[mode], 5, || format!("FUZZ-{}-SEED {e} buf={s:?}", NAMES[mode])); }
            }
        }
        for it in 0..iters {
            let mode = it % MODES;
            buf.clear();
            if rng.below(5) == 0 {
                let len = rng.below(64);
                buf.extend((0..len).map(|_| rng.next() as u8));
            } else {
                buf.extend_from_slice(rng.pick(SEEDS[mode]));
                mutate(&mut rng, &mut buf);
            }
            r.totals[mode] += 1;
            if let Err(e) = fns[mode](&buf) { log_capped(&mut r.fails[mode], &mut shown[mode], 5, || format!("FUZZ-{} {e} buf={buf:?}", NAMES[mode])); }
        }
        r
    }
    fn parse_args<I: IntoIterator<Item = S>, S: AsRef<str>>(args: I) -> Result<(usize, u64, bool), String> {
        let (mut iters, mut seed, mut help) = (500usize, 0x517C_C1B7_2722_0A95u64, false);
        parse_flags(args, |args, i, fl, inl| match (fl, inl) {
            ("-h" | "--help", None) => { help = true; Ok(()) }
            ("--iters", inl) => { let val = take_flag_val(args, i, "--iters", inl)?; iters = val.parse::<usize>().ok().filter(|&n| n > 0).ok_or_else(|| format!("--iters expects a positive integer, got '{val}'"))?; Ok(()) }
            ("--seed", inl) => { let val = take_flag_val(args, i, "--seed", inl)?; seed = val.parse::<u64>().map_err(|_| format!("--seed expects a u64, got '{val}'"))?; Ok(()) }
            _ => Err(format!("unknown argument '{}'", args[*i])),
        })?;
        Ok((iters, seed, help))
    }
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
