use marbhttp_body::{decode_chunked_with, BodyConfig, BodyDecoder, ChunkedDecoder, ClDecoder, CloseDelimitedDecoder, Step};
use marbhttp_body_secure::{decode_secure_chunked_with, SecureBodyConfig, SecureBodyDecoder, SecureChunkedDecoder, SecureClDecoder, SecureCloseDelimitedDecoder};
use std::{
    collections::{HashMap, HashSet},
    fmt::Write as _,
    hint::black_box,
    io::Write as _,
    path::{Path, PathBuf},
    process::ExitCode,
    time::Duration,
};

pub mod bytesink_mono;
pub mod httpbin_mh;
pub mod kani_proofs;
pub mod parser_competitors;
pub mod timing;

/// Shared minimal RFC 8878 Zstandard frame builders for verification and benchmark harnesses.
pub mod zstd_fixtures {
    const ZSTD_MAGIC: [u8; 4] = 0xFD2F_B528u32.to_le_bytes();

    /// Computes the low 32 bits of XXH64 (seed = 0) used by RFC 8878 content checksums.
    fn xxh64_u32(data: &[u8]) -> u32 {
        const P1: u64 = 0x9E37_79B1_85EB_CA87;
        const P2: u64 = 0xC2B2_AE3D_27D4_EB4F;
        const P3: u64 = 0x1656_67B1_9E37_79F9;
        const P4: u64 = 0x85EB_CA77_C2B2_AE63;
        const P5: u64 = 0x27D4_EB2F_1656_67C5;
        let round = |acc: u64, x: u64| acc.wrapping_add(x.wrapping_mul(P2)).rotate_left(31).wrapping_mul(P1);
        let merge = |acc: u64, v: u64| (acc ^ round(0, v)).wrapping_mul(P1).wrapping_add(P4);

        let mut h = if data.len() >= 32 {
            let (mut v1, mut v2, mut v3, mut v4) = (P1.wrapping_add(P2), P2, 0u64, 0u64.wrapping_sub(P1));
            let (stripes, _) = data.as_chunks::<32>();
            for s in stripes {
                v1 = round(v1, u64::from_le_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]]));
                v2 = round(v2, u64::from_le_bytes([s[8], s[9], s[10], s[11], s[12], s[13], s[14], s[15]]));
                v3 = round(v3, u64::from_le_bytes([s[16], s[17], s[18], s[19], s[20], s[21], s[22], s[23]]));
                v4 = round(v4, u64::from_le_bytes([s[24], s[25], s[26], s[27], s[28], s[29], s[30], s[31]]));
            }
            let mut acc = v1.rotate_left(1).wrapping_add(v2.rotate_left(7)).wrapping_add(v3.rotate_left(12)).wrapping_add(v4.rotate_left(18));
            acc = merge(acc, v1);
            acc = merge(acc, v2);
            acc = merge(acc, v3);
            merge(acc, v4)
        } else {
            P5
        };
        h = h.wrapping_add(data.len() as u64);
        let mut rem = &data[(data.len() / 32) * 32..];
        while let Some((chunk, rest)) = rem.split_first_chunk::<8>() {
            h ^= round(0, u64::from_le_bytes(*chunk));
            h = h.rotate_left(27).wrapping_mul(P1).wrapping_add(P4);
            rem = rest;
        }
        if let Some((chunk, rest)) = rem.split_first_chunk::<4>() {
            h ^= u64::from(u32::from_le_bytes(*chunk)).wrapping_mul(P1);
            h = h.rotate_left(23).wrapping_mul(P2).wrapping_add(P3);
            rem = rest;
        }
        for &b in rem {
            h ^= u64::from(b).wrapping_mul(P5);
            h = h.rotate_left(11).wrapping_mul(P1);
        }
        h ^= h >> 33;
        h = h.wrapping_mul(P2);
        h ^= h >> 29;
        h = h.wrapping_mul(P3);
        h ^= h >> 32;
        h as u32
    }

    fn push_block_header(dst: &mut Vec<u8>, last: bool, block_type: u8, size: usize) {
        let v = u32::from(last) | (u32::from(block_type) << 1) | ((size as u32) << 3);
        dst.extend_from_slice(&v.to_le_bytes()[..3]);
    }

    /// Builds an RFC 8878 raw-block zstd frame for `payload`.
    pub fn raw_frame(payload: &[u8], single_segment: bool, checksum: bool, window_descriptor: u8) -> Vec<u8> {
        let mut out = Vec::with_capacity(payload.len() + 24);
        out.extend_from_slice(&ZSTD_MAGIC);
        let mut fhd = if checksum { 0x04 } else { 0 };
        if single_segment {
            fhd |= 0x20;
            if payload.len() <= 255 {
                out.push(fhd);
                out.push(payload.len() as u8);
            } else if payload.len() <= 65535 + 256 {
                fhd |= 1 << 6;
                out.push(fhd);
                out.extend_from_slice(&((payload.len() - 256) as u16).to_le_bytes());
            } else {
                fhd |= 2 << 6;
                out.push(fhd);
                out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
            }
        } else {
            out.push(fhd);
            out.push(window_descriptor);
        }
        if payload.is_empty() {
            push_block_header(&mut out, true, 0, 0);
        } else {
            let mut rem = payload;
            while !rem.is_empty() {
                let take = rem.len().min(128 * 1024);
                let (chunk, rest) = rem.split_at(take);
                push_block_header(&mut out, rest.is_empty(), 0, chunk.len());
                out.extend_from_slice(chunk);
                rem = rest;
            }
        }
        if checksum {
            out.extend_from_slice(&xxh64_u32(payload).to_le_bytes());
        }
        out
    }

    /// Builds an RFC 8878 RLE-block zstd frame expanding to `count` copies of `byte`.
    pub fn rle_frame(byte: u8, count: usize, checksum: bool) -> Vec<u8> {
        let mut out = Vec::with_capacity(32);
        out.extend_from_slice(&ZSTD_MAGIC);
        let fhd = (if checksum { 0x04 } else { 0 }) | (2 << 6);
        out.push(fhd);
        out.push(0x38); // window = 128 KiB (exponent 7 -> 2^17)
        out.extend_from_slice(&(count as u32).to_le_bytes());
        if count == 0 {
            push_block_header(&mut out, true, 1, 0);
            out.push(byte);
        } else {
            let mut rem = count;
            while rem > 0 {
                let take = rem.min(128 * 1024);
                rem -= take;
                push_block_header(&mut out, rem == 0, 1, take);
                out.push(byte);
            }
        }
        if checksum {
            let full = vec![byte; count];
            out.extend_from_slice(&xxh64_u32(&full).to_le_bytes());
        }
        out
    }

    /// Builds an RFC 8878 zstd frame header advertising a window size of `1 << (10 + exponent)` bytes.
    pub fn oversized_window_frame(exponent: u8) -> Vec<u8> {
        let mut out = Vec::with_capacity(9);
        out.extend_from_slice(&ZSTD_MAGIC);
        out.push(0x00); // single_segment = 0, no checksum, no dict
        out.push((exponent & 0x1F) << 3);
        push_block_header(&mut out, true, 0, 0);
        out
    }

    /// Builds an RFC 8878 skippable frame with low magic nibble `magic_low & 0x0F`.
    pub fn skippable_frame(magic_low: u8, payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(8 + payload.len());
        let magic = 0x184D_2A50u32 | u32::from(magic_low & 0x0F);
        out.extend_from_slice(&magic.to_le_bytes());
        out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        out.extend_from_slice(payload);
        out
    }
}
pub fn run_codec_all<C: marbhttp_body::codec::StreamCodec>(codec: &mut C, input: &[u8], out: &mut [u8]) -> usize {
    codec.reset();
    let (mut in_pos, mut out_pos) = (0usize, 0usize);
    loop {
        let p = codec.process(&input[in_pos..], &mut out[out_pos..], true).unwrap();
        in_pos += p.consumed;
        out_pos += p.produced;
        if p.finished {
            assert_eq!(in_pos, input.len());
            return out_pos;
        }
        assert!(p.consumed > 0 || p.produced > 0, "codec stalled");
    }
}

pub fn encode_codec_vec<C: marbhttp_body::codec::StreamCodec>(mut codec: C, input: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; input.len().saturating_mul(2).max(256)];
    let n = run_codec_all(&mut codec, input, &mut out);
    out.truncate(n);
    out
}

pub fn rejects_decompression_bomb<C: marbhttp_body::codec::StreamCodec>(codec: &mut C, wire: &[u8], max_steps: usize) -> bool {
    use marbhttp_body::codec::CodecError;
    let (mut out, mut pos) = ([0u8; 256], 0usize);
    for _ in 0..max_steps {
        match codec.process(&wire[pos..], &mut out, true) {
            Ok(step) => {
                pos += step.consumed;
                if step.finished {
                    return false;
                }
            }
            Err(CodecError::ExpansionRatioExceeded | CodecError::DecompressedTooLarge) => return true,
            Err(_) => return false,
        }
    }
    false
}

pub(crate) use marbhttp_header_secure::is_tchar_byte as is_tchar;
use timing::bench_ns_per_iter;
#[cfg(test)]
use timing::lower_quartile;

#[macro_export]
macro_rules! items { ($($i:item)*) => {$($i)*}; }
macro_rules! ensure { ($c:expr, $($a:tt)+) => { if !($c) { return Err(format!($($a)+)); } }; }
macro_rules! eager_len { ($($n:ident, $c:ty, $f:ident);*) => {$(#[inline] pub fn $n(w: &[u8], cfg: &$c) -> usize { let mut n = 0; $f(black_box(w), cfg, |s| n += s.len()).unwrap(); n })*}; }
macro_rules! pub_structs { ($($v:vis $n:ident: $($f:ident: $t:ty),+);* $(;)?) => {$(#[derive(Debug, Clone, PartialEq)] $v struct $n { $($v $f: $t),+ })*}; }
macro_rules! impl_sd {
    ($($ty:ty => $a:expr $(, $e:tt)?);* $(;)?) => {$(impl StepDecoder for $ty { const ADVANCE_ON_DATA_BOUNDARY: bool = $a; #[inline] fn step_slice<'a>(&mut self, b: &'a [u8]) -> Step<'a> { self.step(b).unwrap() } $(impl_sd!(@e $e);)? })*};
    (@e eof) => { #[inline] fn finish_eof_ok(&mut self) { self.finish_eof().unwrap(); } #[inline] fn is_done_ok(&self) -> bool { self.is_done() } };
}

pub const SCHEMA_VERSION: u32 = 1;
const DEFAULT_MAX_REGRESSION_PCT: f64 = 5.0;
const DEFAULT_MIN_DELTA_NS: f64 = 1.5;
const CONFIRM_RERUNS: usize = 2;
pub const REQ_B430: &[u8] = b"GET /cookies HTTP/1.1\r\nHost: 127.0.0.1:8090\r\nConnection: keep-alive\r\nCache-Control: max-age=0\r\nAccept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8\r\nUser-Agent: Mozilla/5.0 (Windows NT 6.1; WOW64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/24.0.1312.56 Safari/537.17\r\nAccept-Encoding: gzip,deflate,sdch\r\nAccept-Language: en-US,en;q=0.8\r\nAccept-Charset: ISO-8859-1,utf-8;q=0.7,*;q=0.3\r\nCookie: name=wookie\r\n\r\n";
pub trait DiffReport {
    fn has_failures(&self) -> bool;
    fn exit_code(&self) -> ExitCode {
        [ExitCode::SUCCESS, ExitCode::FAILURE][usize::from(self.has_failures())]
    }
}
pub trait StepDecoder {
    const ADVANCE_ON_DATA_BOUNDARY: bool;
    fn step_slice<'a>(&mut self, buf: &'a [u8]) -> Step<'a>;
    #[inline]
    fn finish_eof_ok(&mut self) {}
    #[inline]
    fn is_done_ok(&self) -> bool {
        true
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum BenchRole {
    #[default]
    Gated,
    Reference,
}
impl BenchRole {
    const fn as_str(self) -> &'static str {
        ["reference", "gated"][self.is_gated() as usize]
    }
    const fn is_gated(self) -> bool {
        matches!(self, Self::Gated)
    }
}
impl BenchReport {
    pub fn new(binary: impl Into<String>) -> Self {
        Self { binary: binary.into(), schema_version: SCHEMA_VERSION, results: Vec::new() }
    }
    pub fn push_with_role(&mut self, k: impl Into<String>, pb: usize, ns: f64, role: BenchRole) {
        self.results.push(BenchEntry { key: k.into(), payload_bytes: pb, ns_per_iter: ns, role });
    }
}
impl Default for BaselineCli {
    fn default() -> Self {
        Self { json: false, save_baseline: None, compare_baseline: None, max_regression_pct: DEFAULT_MAX_REGRESSION_PCT, min_delta_ns: DEFAULT_MIN_DELTA_NS, gate_all: false, iters: None, help: false }
    }
}
static FIXED_ITERS_OVERRIDE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
#[derive(Debug, Clone, Copy)]
pub struct TimingSpec {
    pub warmup: Duration,
    pub round: Duration,
    pub rounds: usize,
    pub batch: usize,
    pub fixed_iters: Option<u64>,
}
impl TimingSpec {
    pub const EXT: Self = Self { warmup: timing::EXT_WARMUP, round: timing::EXT_ROUND, rounds: timing::EXT_ROUNDS, batch: timing::EXT_BATCH, fixed_iters: None };
    pub const fn new(warmup: Duration, round: Duration, rounds: usize, batch: usize) -> Self {
        Self { warmup, round, rounds, batch, fixed_iters: None }
    }
    pub const fn with_fixed_iters(mut self, iters: Option<u64>) -> Self {
        self.fixed_iters = iters;
        self
    }
}
fn delta_stats(base: f64, curr: f64) -> (f64, f64) {
    let d = curr - base;
    (
        d,
        if base > 0.0 {
            d / base * 100.0
        } else if d > 0.0 {
            f64::INFINITY
        } else {
            0.0
        },
    )
}
fn is_regression_over_threshold(base_ns: f64, curr_ns: f64, max_pct: f64, min_ns: f64) -> bool {
    let (d_ns, d_pct) = delta_stats(base_ns, curr_ns);
    d_pct > max_pct && d_ns > min_ns
}
#[derive(Debug, Clone)]
pub struct BaselineGate {
    baselines: HashMap<String, f64>,
    max_regression_pct: f64,
    min_delta_ns: f64,
    gate_all: bool,
}
impl BaselineGate {
    pub fn from_cli(cli: &BaselineCli, pre: Option<&BenchReport>) -> Option<Self> {
        Some(Self { baselines: pre?.results.iter().map(|e| (e.key.clone(), e.ns_per_iter)).collect(), max_regression_pct: cli.max_regression_pct, min_delta_ns: cli.min_delta_ns, gate_all: cli.gate_all })
    }
    fn is_regressed(&self, key: &str, role: BenchRole, ns: f64) -> bool {
        (self.gate_all || role.is_gated()) && self.baselines.get(key).is_some_and(|&b| is_regression_over_threshold(b, ns, self.max_regression_pct, self.min_delta_ns))
    }
}
pub fn bench_gated_ns_per_iter<F: FnMut() -> usize>(gate: Option<&BaselineGate>, key: &str, role: BenchRole, spec: TimingSpec, mut f: F) -> f64 {
    let eff_iters = spec.fixed_iters.or_else(|| {
        let g = FIXED_ITERS_OVERRIDE.load(std::sync::atomic::Ordering::Relaxed);
        (g > 0).then_some(g)
    });
    if let Some(iters) = eff_iters {
        return timing::bench_fixed_iters(iters, f);
    }
    let mut best = bench_ns_per_iter(spec.warmup, spec.round, spec.rounds, spec.batch, &mut f);
    if let Some(g) = gate
        && g.is_regressed(key, role, best)
    {
        for _ in 0..CONFIRM_RERUNS {
            best = best.min(bench_ns_per_iter(spec.warmup, spec.round, spec.rounds, spec.batch, &mut f));
            if !g.is_regressed(key, role, best) {
                break;
            }
        }
    }
    best
}
pub struct TableRunner {
    pub print_table: bool,
    label_w: usize,
    spec: TimingSpec,
    gate: Option<BaselineGate>,
    pub report: BenchReport,
}
impl TableRunner {
    pub fn new(bin: &str, print_table: bool, label_w: usize, wu: Duration, rd: Duration, rounds: usize, batch: usize) -> Self {
        Self { print_table, label_w, spec: TimingSpec::new(wu, rd, rounds, batch), gate: None, report: BenchReport::new(bin) }
    }
    fn with_gate(mut self, gate: Option<BaselineGate>) -> Self {
        self.gate = gate;
        self
    }
    pub fn banner(&self, title: &str, width: usize) {
        if self.print_table {
            println!("{title}\n{}", "-".repeat(width));
        }
    }
    pub fn run(&mut self, key: &str, label: &str, bytes: usize, mult: usize, f: impl FnMut() -> usize) {
        let mut sp = self.spec;
        sp.batch = (sp.batch * mult).max(1);
        let ns = bench_gated_ns_per_iter(self.gate.as_ref(), key, BenchRole::Gated, sp, f);
        if self.print_table {
            let (g, o, w) = (gib_per_sec(bytes, ns), if ns > 0.0 { 1000.0 / ns } else { 0.0 }, self.label_w);
            println!("{label:<w$} {bytes:>6} B | {ns:>8.1} ns/op | {o:>7.2} Mops/s | {g:>6.2} GiB/s");
        }
        self.report.push_with_role(key, bytes, ns, BenchRole::Gated);
    }
}
pub fn gib_per_sec(bytes: usize, ns: f64) -> f64 {
    if ns > 0.0 {
        bytes as f64 / (ns * 1.073_741_824)
    } else {
        0.0
    }
}
pub fn die_arg<T>(e: impl std::fmt::Display) -> T {
    eprintln!("error: {e}");
    std::process::exit(2);
}
#[inline]
pub fn parse_marb_normal(b: &[u8], o: &mut marbhttp_header::span::Request) -> usize {
    marbhttp_header::span::parse_request(b, o).map_or(0, |n| n + o.count)
}
#[inline]
pub fn parse_marb_secure(b: &[u8], o: &mut marbhttp_header::span::Request) -> usize {
    if let Ok(marbhttp_header::span::SecureStatus::Complete(s)) = marbhttp_header::span::parse_request_secure_default(b, o) {
        s.consumed + s.header_count
    } else {
        0
    }
}
#[inline]
pub fn parse_marb_lazy(b: &[u8]) -> usize {
    marbhttp_header::lazy::parse_head(b).map_or(0, |(h, n)| n + h.headers_end as usize)
}
#[inline]
pub fn parse_marb_lazy_host(b: &[u8]) -> usize {
    marbhttp_header::lazy::parse_head(b).map_or(0, |(h, n)| n + marbhttp_header::lazy::get_header(b, &h, b"Host").map_or(0, |s| s.len as usize))
}
#[inline]
pub fn parse_marb_range(v: &[u8]) -> usize {
    let mut sp = [marbhttp_header::range::ByteRangeSpec::From(0); 8];
    marbhttp_header::range::parse_byte_ranges_into(v, &mut sp).map_or(0, |n| {
        let _ = black_box(&sp[..n]);
        n
    })
}
#[inline]
pub fn parse_httparse(b: &[u8]) -> usize {
    let mut hs = [httparse::EMPTY_HEADER; 64];
    let mut r = httparse::Request::new(&mut hs);
    if let Ok(httparse::Status::Complete(n)) = r.parse(b) {
        n + r.headers.len()
    } else {
        0
    }
}
#[inline]
pub fn run_step_full<D: StepDecoder>(mut d: D, b: &[u8]) -> (usize, usize, &[u8]) {
    run_step_full_mut::<false, D>(&mut d, b)
}
#[inline]
pub fn run_step_full_mut<'a, const E: bool, D: StepDecoder>(d: &mut D, b: &'a [u8]) -> (usize, usize, &'a [u8]) {
    let (mut p, mut n) = (0, 0);
    loop {
        match d.step_slice(&b[p..]) {
            Step::Data { data, consumed } => (p, n) = (p + consumed, n + black_box(data).len()),
            Step::End { trailers, consumed } => return (d.finish_eof_ok(), (n, p + consumed, black_box(trailers))).1,
            Step::Incomplete { consumed } if E && p + consumed == b.len() => return (d.finish_eof_ok(), (n, p + consumed, &[][..])).1,
            Step::Incomplete { .. } => panic!("unexpected Incomplete on full buffer"),
        }
    }
}
pub fn build_chunked_payload(nchunks: usize, size: usize) -> (Vec<u8>, usize) {
    let mut v = Vec::new();
    for c in 0..nchunks {
        let _ = write!(v, "{size:x}{}\r\n", if c == 0 { ";ext=1" } else { "" });
        v.extend((0..size).map(|i| b'a' + ((i + c) % 26) as u8).chain(*b"\r\n"));
    }
    v.extend_from_slice(b"0\r\n\r\n");
    (v, nchunks * size)
}
pub fn build_chunked_payload_with_trailers(n: usize, sz: usize, tr: &[u8]) -> (Vec<u8>, usize) {
    let (mut v, body) = build_chunked_payload(n, sz);
    v.truncate(v.len() - 2);
    v.extend(tr.iter().chain(b"\r\n"));
    (v, body)
}
pub fn build_http_request_payloads(med: &'static str, pico: bool) -> Vec<(&'static str, Vec<u8>)> {
    let (mut hdr40, mut big, rep) = (
        b"GET /api/v1/users HTTP/1.1\r\nHost: api.example.com\r\n".to_vec(),
        b"GET /search?q=hello+world&lang=en&sort=date HTTP/1.1\r\nHost: www.example.com\r\n".to_vec(),
        "abcdefghijklmnopqrstuvwxyz0123456789".repeat(12),
    );
    (0..38).for_each(|i| _ = write!(hdr40, "X-Header-{i:02}: value-{i:02}-padding-padding-padding-padding\r\n"));
    hdr40.extend_from_slice(b"Cookie: session=abcdefghijklmnopqrstuvwxyz0123456789\r\n\r\n");
    (0..8).for_each(|i| _ = write!(big, "Cookie: c{i}={rep}\r\n"));
    big.extend_from_slice(b"User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Safari/537.36\r\nAccept: text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,*/*;q=0.8\r\nAccept-Language: en-US,en;q=0.9,ar;q=0.8\r\n\r\n");
    let mut out = vec![("tiny", b"GET /inde HTTP/1.1\r\nHost: example.com\r\n\r\n".to_vec()), ("small", b"GET / HTTP/1.0\r\nHost: example.com\r\nCookie: session=60; user_id=1\r\n\r\n".to_vec()), (med, b"GET /wp-content/uploads/2010/03/hello-kitty-darth-vader-pink.jpg HTTP/1.1\r\nHost: www.example.com\r\nUser-Agent: Mozilla/5.0\r\nAccept: text/html\r\n\r\n".to_vec()), ("b430", REQ_B430.to_vec()), ("browser", b"GET /wp-content/uploads/2010/03/hello-kitty-darth-vader-pink.jpg HTTP/1.1\r\nHost: www.example.com\r\nUser-Agent: Mozilla/5.0 (Macintosh; U; Intel Mac OS X 10.6; ja-JP-mac; rv:1.9.2.3) Gecko/20100401 Firefox/3.6.3\r\nAccept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8\r\nAccept-Language: ja,en-us;q=0.7,en;q=0.3\r\nAccept-Encoding: gzip,deflate\r\nAccept-Charset: Shift_JIS,utf-8;q=0.7,*;q=0.7\r\nKeep-Alive: 115\r\nConnection: keep-alive\r\nCookie: a=1; b=2\r\nX-Extra-Header: some-padding-value-to-reach-browser-size-0123456789\r\n\r\n".to_vec())];
    if pico {
        out.push(("pico", b"GET /wp-content/uploads/2010/03/hello-kitty-darth-vader-pink.jpg HTTP/1.1\r\nHost: www.kittyhell.com\r\nUser-Agent: Mozilla/5.0 (Macintosh; U; Intel Mac OS X 10.6; ja-JP-mac; rv:1.9.2.3) Gecko/20100401 Firefox/3.6.3 Pathtraq/0.9\r\nAccept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8\r\nAccept-Language: ja,en-us;q=0.7,en;q=0.3\r\nAccept-Encoding: gzip,deflate\r\nAccept-Charset: Shift_JIS,utf-8;q=0.7,*;q=0.7\r\nKeep-Alive: 115\r\nConnection: keep-alive\r\nCookie: wp_ozh_wsa_visits=2; wp_ozh_wsa_visit_lasttime=xxxxxxxxxx; __utma=xxxxxxxxx.xxxxxxxxxx.xxxxxxxxxx.xxxxxxxxxx.xxxxxxxxxx.x; __utmz=xxxxxxxxx.xxxxxxxxxx.x.x.utmccn=(referral)|utmcsr=reader.livedoor.com|utmcct=/reader/|utmcmd=referral\r\n\r\n".to_vec()));
    }
    out.extend([("hdr40", hdr40), ("big", big)]);
    out
}
pub fn split_flag(a: &str) -> (&str, Option<&str>) {
    a.split_once('=').map_or((a, None), |(f, v)| (f, Some(v)))
}
pub fn take_flag_val<'a>(args: &'a [String], i: &mut usize, fl: &str, inl: Option<&'a str>) -> Result<&'a str, String> {
    let v = inl.map(Ok).unwrap_or_else(|| {
        *i += 1;
        args.get(*i).map(String::as_str).ok_or_else(|| format!("{fl} requires a value"))
    })?;
    ensure!(!v.is_empty(), "{fl} cannot be empty");
    Ok(v)
}
pub fn parse_flags<I: IntoIterator<Item = S>, S: AsRef<str>>(args: I, mut on_flag: impl FnMut(&[String], &mut usize, &str, Option<&str>) -> Result<(), String>) -> Result<(), String> {
    let (args, mut i): (Vec<String>, usize) = (args.into_iter().map(|s| s.as_ref().to_string()).collect(), 0);
    while i < args.len() {
        let (fl, inl) = split_flag(&args[i]);
        on_flag(&args, &mut i, fl, inl)?;
        i += 1;
    }
    Ok(())
}
impl BaselineCli {
    pub fn has_baseline_flags(&self) -> bool {
        self.json || self.save_baseline.is_some() || self.compare_baseline.is_some() || self.gate_all
    }
    fn try_consume_flag(&mut self, args: &[String], idx: &mut usize) -> Result<bool, String> {
        let (fl, inl) = split_flag(&args[*idx]);
        let num = |v: &str| v.parse::<f64>().ok().filter(|&x| x.is_finite() && x >= 0.0).ok_or_else(|| format!("{fl} expects a finite non-negative number, got '{v}'"));
        match fl {
            "--json" if inl.is_none() => self.json = true,
            "--gate-all" if inl.is_none() => self.gate_all = true,
            "--help" | "-h" if inl.is_none() => self.help = true,
            "--save-baseline" => self.save_baseline = Some(PathBuf::from(take_flag_val(args, idx, fl, inl)?)),
            "--compare-baseline" => self.compare_baseline = Some(PathBuf::from(take_flag_val(args, idx, fl, inl)?)),
            "--max-regression-pct" => self.max_regression_pct = num(take_flag_val(args, idx, fl, inl)?)?,
            "--min-delta-ns" => self.min_delta_ns = num(take_flag_val(args, idx, fl, inl)?)?,
            "--iters" => {
                let raw = take_flag_val(args, idx, fl, inl)?;
                let n = raw.parse::<u64>().ok().filter(|&x| x >= 1).ok_or_else(|| format!("{fl} expects a positive integer >= 1, got '{raw}'"))?;
                self.iters = Some(n);
            }
            _ => return Ok(false),
        }
        Ok(true)
    }
}
pub fn baseline_usage_options() -> &'static str {
    "  --json                        Emit deterministic JSON results to stdout instead of tables.\n  --save-baseline <path>        Write deterministic JSON baseline snapshot to <path>.\n  --compare-baseline <path>     Compare current run against baseline JSON at <path>.\n  --max-regression-pct <f64>    Max allowed % slowdown before failing (default: 5.0).\n  --min-delta-ns <f64>          Min absolute ns slowdown floor before failing (default: 1.5).\n  --gate-all                    Also gate reference rows (competitors/synthetic) against thresholds.\n  --iters <N>                   Run exact N iterations per workload instead of timed rounds.\n  -h, --help                    Print this help message and exit."
}
fn parse_baseline_args<I: IntoIterator<Item = S>, S: AsRef<str>>(args: I) -> Result<BaselineCli, String> {
    let mut cli = BaselineCli::default();
    parse_flags(args, |a, i, _, _| {
        ensure!(cli.try_consume_flag(a, i)?, "unknown argument '{}'", a[*i]);
        Ok(())
    })?;
    Ok(cli)
}
pub fn init_baseline_cli(binary: &str) -> Option<(BaselineCli, Option<BenchReport>)> {
    let cli = parse_baseline_args(std::env::args().skip(1)).unwrap_or_else(die_arg);
    if cli.help {
        return (println!("Usage: {binary} [OPTIONS]\n\nOptions:\n{}", baseline_usage_options()), None).1;
    }
    FIXED_ITERS_OVERRIDE.store(cli.iters.unwrap_or(0), std::sync::atomic::Ordering::Relaxed);
    Some((cli.clone(), preload_baseline(&cli, binary).unwrap_or_else(die_arg)))
}
pub fn parse_help_only<I: IntoIterator<Item = S>, S: AsRef<str>>(args: I) -> Result<bool, String> {
    let mut h = false;
    for a in args {
        match a.as_ref() {
            "-h" | "--help" => h = true,
            o => return Err(format!("unknown argument '{o}'")),
        }
    }
    Ok(h)
}
pub fn run_help_only_bin<R: DiffReport>(bin: &str, run: impl FnOnce() -> R) -> ExitCode {
    if parse_help_only(std::env::args().skip(1)).unwrap_or_else(die_arg) {
        println!("Usage: {bin} [OPTIONS]\n\nOptions:\n  -h, --help    Print this help message and exit.");
        return ExitCode::SUCCESS;
    }
    run().exit_code()
}
#[derive(Debug, Clone, Default)]
pub struct ProtoCli {
    pub tsv: bool,
    pub export_payloads: Option<PathBuf>,
    pub base: BaselineCli,
}
pub fn parse_proto_args<I: IntoIterator<Item = S>, S: AsRef<str>>(args: I) -> Result<ProtoCli, String> {
    let mut cli = ProtoCli::default();
    parse_flags(args, |a, i, fl, inl| match fl {
        "--tsv" if inl.is_none() => {
            cli.tsv = true;
            Ok(())
        }
        "--export-payloads" => {
            cli.export_payloads = Some(PathBuf::from(take_flag_val(a, i, fl, inl)?));
            Ok(())
        }
        _ => {
            ensure!(cli.base.try_consume_flag(a, i)?, "unknown argument '{}'", a[*i]);
            Ok(())
        }
    })?;
    ensure!(!(cli.tsv && cli.base.json), "--tsv and --json are mutually exclusive");
    Ok(cli)
}
fn init_proto_cli(binary: &str) -> Option<(ProtoCli, Option<BenchReport>)> {
    let cli = parse_proto_args(std::env::args().skip(1)).unwrap_or_else(die_arg);
    if cli.base.help {
        return (println!("Usage: {binary} [OPTIONS]\n\nOptions:\n  --tsv                         Emit tab-separated rows (workload\\tns_per_op\\tgibs) to stdout.\n  --export-payloads <dir>       Export binary wire payloads + manifest.tsv to <dir>.\n{}", baseline_usage_options()), None).1;
    }
    FIXED_ITERS_OVERRIDE.store(cli.base.iters.unwrap_or(0), std::sync::atomic::Ordering::Relaxed);
    Some((cli.clone(), preload_baseline(&cli.base, binary).unwrap_or_else(die_arg)))
}
pub fn run_proto_bin<P>(binary: &str, label_w: usize, build: impl FnOnce() -> P, verify: impl FnOnce(&P), export: impl FnOnce(&Path, &P) -> Result<(), String>, run: impl FnOnce(&mut TableRunner, &P)) {
    let Some((cli, pre)) = init_proto_cli(binary) else { return };
    let (p, mut r) =
        (build(), TableRunner::new(binary, !cli.tsv && !cli.base.json, label_w, timing::EXT_WARMUP, timing::EXT_ROUND, timing::EXT_ROUNDS, timing::EXT_BATCH).with_gate(BaselineGate::from_cli(&cli.base, pre.as_ref())));
    verify(&p);
    if let Some(dir) = &cli.export_payloads {
        export(dir, &p).unwrap_or_else(die_arg);
        if !cli.tsv && !cli.base.has_baseline_flags() {
            return;
        }
    }
    run(&mut r, &p);
    let c = finish_benchmark_inner(&cli.base, &r.report, pre.as_ref(), cli.tsv.then(|| format_tsv_simple(&r.report)).as_deref());
    if c != 0 {
        std::process::exit(c);
    }
}
pub const VARIED_N: usize = 64;
pub const STRESS_RESET_ITERS: usize = 64;
pub const fn proto_req_headers(user_agent: &'static [u8]) -> [(&'static [u8], &'static [u8]); 9] {
    [
        (b":method", b"POST"),
        (b":scheme", b"https"),
        (b":authority", b"api.example.com"),
        (b":path", b"/v1/users/profile?include=roles&lang=en"),
        (b"content-type", b"application/json"),
        (b"content-length", b"64"),
        (b"user-agent", user_agent),
        (b"accept", b"application/json"),
        (b"x-request-id", b"req-0192837465abcdef"),
    ]
}
pub fn build_varied_request_ids() -> Vec<String> {
    (0..VARIED_N).map(|i| format!("req-{:016x}", 0x0192_8374_65ab_cdefu64.wrapping_add((i as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15)))).collect()
}
pub fn next_varied_idx(vidx: &mut usize) -> usize {
    let i = *vidx & (VARIED_N - 1);
    *vidx = vidx.wrapping_add(1);
    i
}
pub const SHARED_REJECT_H1_REQUESTS: &[(&str, &[u8])] = &[
    ("cl_and_te", b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n"),
    ("te_and_cl", b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n"),
    ("dup_cl_conflict", b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\n"),
    ("cl_plus_sign", b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: +5\r\n\r\n"),
    ("cl_minus_sign", b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: -5\r\n\r\n"),
    ("dup_te_chunked", b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked, chunked\r\n\r\n"),
    ("obs_fold_cl", b"POST / HTTP/1.1\r\nHost: example.com\r\n Content-Length: 5\r\n\r\n"),
    ("nul_in_name", b"GET / HTTP/1.1\r\nHo\x00st: example.com\r\n\r\n"),
    ("nul_in_val", b"GET / HTTP/1.1\r\nHost: example.com\r\nX-A: a\x00b\r\n\r\n"),
    ("space_before_colon", b"GET / HTTP/1.1\r\nHost: example.com\r\nX-A : 1\r\n\r\n"),
    ("tab_before_colon", b"GET / HTTP/1.1\r\nHost: example.com\r\nX-A\t: 1\r\n\r\n"),
    ("bare_lf_headers", b"GET / HTTP/1.1\r\nHost: example.com\n\n"),
    ("dup_host", b"GET / HTTP/1.1\r\nHost: a.com\r\nHost: b.com\r\n\r\n"),
];
pub const SHARED_REJECT_CHUNKED: &[(&str, &[u8])] = &[
    ("chunk_forbidden_trailer_cl", b"0\r\nContent-Length: 5\r\n\r\n"),
    ("chunk_forbidden_trailer_te", b"0\r\nTransfer-Encoding: chunked\r\n\r\n"),
    ("chunk_forbidden_trailer_host", b"0\r\nHost: evil.com\r\n\r\n"),
    ("chunk_bare_lf", b"5\nhello\n0\n\n"),
    ("chunk_plus_size", b"+5\r\nhello\r\n0\r\n\r\n"),
    ("chunk_u64_max", b"ffffffffffffffff\r\n\r\n"),
    ("chunk_overflow_17hex", b"10000000000000000\r\n\r\n"),
];
pub fn encode_kv_headers(headers: &[(&[u8], &[u8])]) -> Vec<u8> {
    let mut out = Vec::with_capacity(headers.iter().map(|(k, v)| k.len() + v.len() + 2).sum());
    for &(k, v) in headers {
        out.extend_from_slice(k);
        out.push(b'\t');
        out.extend_from_slice(v);
        out.push(b'\n');
    }
    out
}
pub type ManifestPayload<'a> = (&'a str, &'a str, &'a str, &'a [u8], Option<&'a [u8]>, usize);
pub fn pack_varied_payloads<T: AsRef<[u8]>>(items: &[T]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + items.iter().map(|x| 4 + x.as_ref().len()).sum::<usize>());
    out.extend_from_slice(&(items.len() as u32).to_le_bytes());
    for item in items {
        let b = item.as_ref();
        out.extend_from_slice(&(b.len() as u32).to_le_bytes());
        out.extend_from_slice(b);
    }
    out
}
pub fn export_manifest_payloads(dir: &Path, entries: &[ManifestPayload<'_>]) -> Result<(), String> {
    std::fs::create_dir_all(dir).map_err(|e| format!("mkdir '{}': {e}", dir.display()))?;
    let mut man = String::from("kind\tname\tfilename\twire_bytes\texpected_count\n");
    for &(kind, name, file, wire, init, expected) in entries {
        std::fs::write(dir.join(file), wire).map_err(|e| format!("write '{file}': {e}"))?;
        if let Some(ib) = init {
            std::fs::write(dir.join(format!("{file}.init")), ib).map_err(|e| format!("write '{file}.init': {e}"))?;
        }
        let _ = writeln!(man, "{kind}\t{name}\t{file}\t{}\t{expected}", wire.len());
    }
    std::fs::write(dir.join("manifest.tsv"), man).map_err(|e| format!("write manifest: {e}"))
}
pub fn assert_bench_report_contract(report: &BenchReport, binary: &str, keys: &[&str]) {
    assert_eq!((report.binary.as_str(), report.schema_version, report.results.iter().map(|e| e.key.as_str()).collect::<Vec<_>>()), (binary, SCHEMA_VERSION, keys.to_vec()));
    report.results.iter().for_each(|e| assert!(e.ns_per_iter.is_finite() && e.ns_per_iter > 0.0 && e.payload_bytes > 0 && e.role == BenchRole::Gated, "bad entry {}", e.key));
    let parsed = parse_json(&format_json(report).expect("valid JSON")).expect("round-trip JSON");
    assert!(parsed.binary == binary && parsed.results.len() == report.results.len() && compare_reports_with_gate_all(&parsed, report, 5.0, 1.5, false).expect("compare ok").passed());
    let mut reg = report.clone();
    reg.results[0].ns_per_iter = parsed.results[0].ns_per_iter * 2.0 + 10.0;
    let cf = compare_reports_with_gate_all(&parsed, &reg, 5.0, 1.5, false).expect("compare fail");
    assert!(!cf.passed() && cf.regressed_rows().len() == 1 && cf.regressed_rows()[0].key == keys[0]);
}
fn save_report(path: &Path, report: &BenchReport) -> Result<(), String> {
    let json = format_json(report)?;
    path.parent().filter(|p| !p.as_os_str().is_empty()).map_or(Ok(()), |p| std::fs::create_dir_all(p).map_err(|e| format!("mkdir: {e}")))?;
    std::fs::write(path, json).map_err(|e| format!("write: {e}"))
}
fn load_report(path: &Path) -> Result<BenchReport, String> {
    parse_json(&std::fs::read_to_string(path).map_err(|e| format!("read: {e}"))?).map_err(|e| format!("malformed '{}': {e}", path.display()))
}
pub fn preload_baseline(cli: &BaselineCli, bin: &str) -> Result<Option<BenchReport>, String> {
    let Some(p) = &cli.compare_baseline else { return Ok(None) };
    let r = load_report(p)?;
    ensure!(r.binary == bin, "binary mismatch: expected '{bin}', got '{}'", r.binary);
    Ok(Some(r))
}
pub fn format_tsv_simple(rep: &BenchReport) -> String {
    let mut o = String::from("workload\tns_per_op\tgibs\n");
    rep.results.iter().for_each(|e| _ = writeln!(o, "{}\t{:.3}\t{:.4}", e.key, e.ns_per_iter, gib_per_sec(e.payload_bytes, e.ns_per_iter)));
    o
}
pub fn finish_or_exit(cli: &BaselineCli, rep: &BenchReport, pre: Option<&BenchReport>) {
    let c = finish_benchmark_inner(cli, rep, pre, None);
    if c != 0 {
        std::process::exit(c);
    }
}
fn finish_benchmark_inner(cli: &BaselineCli, rep: &BenchReport, pre: Option<&BenchReport>, tsv: Option<&str>) -> i32 {
    (|| -> Result<i32, String> {
        if let Some(t) = tsv {
            print!("{t}");
        } else if cli.json {
            print!("{}", format_json(rep)?);
        }
        if let Some(p) = &cli.save_baseline {
            save_report(p, rep)?;
            eprintln!("Saved {} baseline ({} workloads) to {}", rep.binary, rep.results.len(), p.display());
        }
        if let Some(p) = &cli.compare_baseline {
            let owned = if pre.is_none() { Some(load_report(p)?) } else { None };
            let cmp = compare_reports_with_gate_all(pre.or(owned.as_ref()).unwrap(), rep, cli.max_regression_pct, cli.min_delta_ns, cli.gate_all)?;
            let s = cmp.format_summary();
            if tsv.is_some() || cli.json {
                eprint!("{s}");
            } else {
                print!("{s}");
            }
            return Ok(i32::from(!cmp.passed()));
        }
        Ok(0)
    })()
    .unwrap_or_else(|e| (eprintln!("error: {e}"), 2).1)
}
pub(crate) fn dbg<T, E: std::fmt::Debug>(r: Result<T, E>) -> Result<T, String> {
    r.map_err(|e| format!("{e:?}"))
}
fn set1<T>(slot: &mut Option<T>, v: T) -> Result<(), String> {
    ensure!(slot.is_none(), "dup");
    *slot = Some(v);
    Ok(())
}
pub fn format_json(r: &BenchReport) -> Result<String, String> {
    ensure!(!r.binary.is_empty(), "empty binary");
    let (mut seen, mut o) = (HashSet::with_capacity(r.results.len()), String::with_capacity(128 + r.results.len() * 96));
    o.push_str("{\n  \"binary\": ");
    push_jstr(&mut o, &r.binary);
    let _ = write!(o, ",\n  \"schema_version\": {},\n  \"results\": [", r.schema_version);
    for (i, e) in r.results.iter().enumerate() {
        ensure!(!e.key.is_empty() && seen.insert(e.key.as_str()), "bad/dup key '{}'", e.key);
        ensure!(e.ns_per_iter.is_finite() && e.ns_per_iter >= 0.0, "bad ns '{}'", e.key);
        o.push_str(if i == 0 { "\n    {\n      \"key\": " } else { ",\n    {\n      \"key\": " });
        push_jstr(&mut o, &e.key);
        let _ = write!(o, ",\n      \"payload_bytes\": {},\n      \"ns_per_iter\": {:.3},\n      \"role\": \"{}\"\n    }}", e.payload_bytes, e.ns_per_iter, e.role.as_str());
    }
    o.push_str(if r.results.is_empty() { "]\n}\n" } else { "\n  ]\n}\n" });
    Ok(o)
}
fn push_jstr(o: &mut String, s: &str) {
    o.push('"');
    for c in s.chars() {
        if let Some(k) = (c as u32 <= 0x7f).then(|| b"\"\\\x08\x0c\n\r\t".iter().position(|&x| x == c as u8)).flatten() {
            o.extend(['\\', b"\"\\bfnrt"[k] as char]);
        } else if (c as u32) < 0x20 {
            let _ = write!(o, "\\u{:04x}", c as u32);
        } else {
            o.push(c);
        }
    }
    o.push('"');
}
#[derive(Debug)]
pub enum JVal {
    Null,
    Bool(bool),
    Num(String),
    Str(String),
    Arr(Vec<JVal>),
    Obj(Vec<(String, JVal)>),
}
impl JVal {
    pub fn as_bool(&self) -> Option<bool> {
        match *self {
            Self::Bool(b) => Some(b),
            _ => None,
        }
    }
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::Str(s) => Some(s),
            _ => None,
        }
    }
    fn as_num(&self) -> Option<&str> {
        match self {
            Self::Num(s) => Some(s),
            _ => None,
        }
    }
    pub fn as_i64(&self) -> Option<i64> {
        self.as_num()?.parse().ok()
    }
    pub fn as_arr(&self) -> Option<&[JVal]> {
        match self {
            Self::Arr(a) => Some(a),
            _ => None,
        }
    }
    pub fn as_obj(&self) -> Option<&[(String, JVal)]> {
        match self {
            Self::Obj(o) => Some(o),
            _ => None,
        }
    }
    pub fn get(&self, key: &str) -> Option<&JVal> {
        self.as_obj()?.iter().find(|(k, _)| k == key).map(|(_, v)| v)
    }
}
struct Json<'a>(&'a str);
impl<'a> Json<'a> {
    fn ws(&mut self) {
        self.0 = self.0.trim_start_matches([' ', '\t', '\r', '\n']);
    }
    fn eat(&mut self, c: char) -> Result<(), String> {
        self.ws();
        self.0 = self.0.strip_prefix(c).ok_or_else(|| format!("expected '{c}'"))?;
        Ok(())
    }
    fn hex4(&mut self) -> Result<u16, String> {
        let h = self.0.get(..4).ok_or("u")?;
        self.0 = &self.0[4..];
        u16::from_str_radix(h, 16).map_err(|_| "hex".into())
    }
    fn str(&mut self) -> Result<String, String> {
        self.eat('"')?;
        let mut out = String::new();
        while !self.0.is_empty() {
            let n = self.0.bytes().position(|c| c < 0x20 || c == b'"' || c == b'\\').ok_or("eof")?;
            out.push_str(&self.0[..n]);
            self.0 = &self.0[n..];
            match self.0.as_bytes()[0] {
                b'"' => return (self.0 = &self.0[1..], Ok(out)).1,
                b'\\' => {
                    let e = *self.0.as_bytes().get(1).ok_or("esc")?;
                    self.0 = &self.0[2..];
                    if let Some(k) = b"\"\\/bfnrt".iter().position(|&x| x == e) {
                        out.push(b"\"\\/\x08\x0c\n\r\t"[k] as char);
                    } else if e == b'u' {
                        let u1 = self.hex4()?;
                        let ch = if (0xD800..=0xDBFF).contains(&u1) && self.0.starts_with("\\u") {
                            self.0 = &self.0[2..];
                            let u2 = self.hex4()?;
                            (0xDC00..=0xDFFF).contains(&u2).then(|| char::from_u32(0x10000 + (((u1 as u32 - 0xD800) << 10) | (u2 as u32 - 0xDC00)))).flatten()
                        } else {
                            char::from_u32(u1 as u32)
                        };
                        out.push(ch.unwrap_or('\u{FFFD}'));
                    } else {
                        return Err("esc".into());
                    }
                }
                _ => return Err("ctrl".into()),
            }
        }
        Err("eof".into())
    }
    fn val(&mut self) -> Result<JVal, String> {
        self.ws();
        match self.0.as_bytes().first().copied().ok_or("eof")? {
            b'"' => self.str().map(JVal::Str),
            b'{' | b'[' => {
                let (is_obj, cl, mut obj, mut arr) = (self.0.as_bytes()[0] == b'{', if self.0.as_bytes()[0] == b'{' { '}' } else { ']' }, Vec::new(), Vec::new());
                self.0 = &self.0[1..];
                self.ws();
                if let Some(r) = self.0.strip_prefix(cl) {
                    return (self.0 = r, Ok(if is_obj { JVal::Obj(obj) } else { JVal::Arr(arr) })).1;
                }
                loop {
                    if is_obj {
                        let k = self.str()?;
                        self.eat(':')?;
                        obj.push((k, self.val()?));
                    } else {
                        arr.push(self.val()?);
                    }
                    self.ws();
                    if let Some(r) = self.0.strip_prefix(',') {
                        self.0 = r;
                    } else if let Some(r) = self.0.strip_prefix(cl) {
                        return (self.0 = r, Ok(if is_obj { JVal::Obj(obj) } else { JVal::Arr(arr) })).1;
                    } else {
                        return Err(format!("expected '{cl}'"));
                    }
                }
            }
            b't' if self.0.starts_with("true") => (self.0 = &self.0[4..], Ok(JVal::Bool(true))).1,
            b'f' if self.0.starts_with("false") => (self.0 = &self.0[5..], Ok(JVal::Bool(false))).1,
            b'n' if self.0.starts_with("null") => (self.0 = &self.0[4..], Ok(JVal::Null)).1,
            b'-' | b'0'..=b'9' => {
                let n = self.0.bytes().take_while(|b| b.is_ascii_digit() || b"-+.eE".contains(b)).count();
                let s = &self.0[..n];
                ensure!(!s.is_empty() && !s.starts_with(['+', '.']) && !s.ends_with(['.', 'e', 'E', '+', '-']), "num");
                (self.0 = &self.0[n..], Ok(JVal::Num(s.to_string()))).1
            }
            c => Err(format!("unexpected 0x{c:02x}")),
        }
    }
}
pub fn parse_json_value(input: &str) -> Result<JVal, String> {
    let mut p = Json(input);
    let v = p.val()?;
    p.ws();
    ensure!(p.0.is_empty(), "trailing");
    Ok(v)
}
fn parse_json(input: &str) -> Result<BenchReport, String> {
    let (root, mut bin, mut ver, mut res) = (parse_json_value(input)?, None, None, None);
    for (f, v) in root.as_obj().ok_or("obj")? {
        match f.as_str() {
            "binary" => set1(&mut bin, v.as_str().filter(|s| !s.is_empty()).ok_or("bin")?.to_string())?,
            "schema_version" => set1(&mut ver, v.as_num().and_then(|s| s.parse::<u32>().ok()).filter(|&n| n == SCHEMA_VERSION).ok_or("ver")?)?,
            "results" => {
                let (mut es, mut seen) = (Vec::new(), HashSet::new());
                for item in v.as_arr().ok_or("arr")? {
                    let (mut k, mut pb, mut ns, mut rl) = (None, None, None, None);
                    for (kf, kv) in item.as_obj().ok_or("item")? {
                        match kf.as_str() {
                            "key" => set1(&mut k, kv.as_str().filter(|s| !s.is_empty()).ok_or("key")?.to_string())?,
                            "payload_bytes" => set1(&mut pb, kv.as_num().and_then(|s| s.parse().ok()).ok_or("pb")?)?,
                            "ns_per_iter" => set1(&mut ns, kv.as_num().and_then(|s| s.parse::<f64>().ok()).filter(|&x| x.is_finite() && x >= 0.0).ok_or("ns")?)?,
                            "role" => set1(
                                &mut rl,
                                match kv.as_str().ok_or("role")? {
                                    "gated" => BenchRole::Gated,
                                    "reference" => BenchRole::Reference,
                                    o => return Err(format!("role '{o}'")),
                                },
                            )?,
                            o => return Err(format!("unknown '{o}'")),
                        }
                    }
                    let (key, payload_bytes, ns_per_iter) = (k.ok_or("k")?, pb.ok_or("pb")?, ns.ok_or("ns")?);
                    ensure!(seen.insert(key.clone()), "dup '{key}'");
                    es.push(BenchEntry { key, payload_bytes, ns_per_iter, role: rl.unwrap_or(BenchRole::Gated) });
                }
                set1(&mut res, es)?;
            }
            o => return Err(format!("unknown '{o}'")),
        }
    }
    Ok(BenchReport { binary: bin.ok_or("bin")?, schema_version: ver.ok_or("ver")?, results: res.ok_or("res")? })
}
impl ComparisonReport {
    fn gated_count(&self) -> usize {
        self.rows.iter().filter(|r| self.gate_all || r.role.is_gated()).count()
    }
    fn regressed_rows(&self) -> Vec<&ComparisonRow> {
        self.rows.iter().filter(|r| r.regressed).collect()
    }
    fn passed(&self) -> bool {
        self.gated_count() > 0 && self.rows.iter().all(|r| !r.regressed)
    }
    fn format_summary(&self) -> String {
        let (mut o, m) = (String::new(), if self.gate_all { ", gate_all=true" } else { "" });
        let _ = write!(
            o,
            "\n### Baseline Comparison ({}; max_regression_pct={:.2}%, min_delta_ns={:.2}ns{m})\n| {:<42} | {:>10} | {:>10} | {:>10} | {:>9} | {:<10} |\n|{:-<44}|{:-<12}|{:-<12}|{:-<12}|{:-<11}|{:-<12}|\n",
            self.binary, self.max_regression_pct, self.min_delta_ns, "Workload", "Base (ns)", "Curr (ns)", "Delta (ns)", "Delta %", "Status", "", "", "", "", "", ""
        );
        for r in &self.rows {
            let (st, pct) = (
                if r.regressed {
                    "REGRESSION"
                } else if !self.gate_all && !r.role.is_gated() {
                    "REF"
                } else {
                    "OK"
                },
                if r.delta_pct.is_finite() { format!("{:+.2}%", r.delta_pct) } else { "+inf%".into() },
            );
            let _ = writeln!(o, "| {:<42} | {:>10.3} | {:>10.3} | {:>+10.3} | {pct:>9} | {st:<10} |", r.key, r.baseline_ns, r.current_ns, r.delta_ns);
        }
        [(&self.missing_in_baseline, "not in baseline"), (&self.missing_in_current, "not in current")]
            .iter()
            .filter(|(l, _)| !l.is_empty())
            .for_each(|(l, d)| _ = writeln!(o, "Note: {} workload(s) {d}: {}", l.len(), l.join(", ")));
        let (g, reg, n) = (self.gated_count(), self.regressed_rows(), self.rows.len());
        let rc = n.saturating_sub(g);
        if n == 0 || g == 0 {
            let _ = writeln!(o, "Baseline check FAILED ({g} gated, {rc} ref, {n} compared).");
        } else if reg.is_empty() {
            let _ = writeln!(o, "Baseline check PASSED ({n} compared, {g} gated, {rc} ref, 0 regressions).");
        } else {
            let _ = writeln!(o, "Baseline check FAILED ({} regression(s) out of {g} gated; {n} compared):", reg.len());
            reg.iter().for_each(|r| _ = writeln!(o, "  - {}: {:.3}ns -> {:.3}ns ({:+.3}ns, {:+.2}%)", r.key, r.baseline_ns, r.current_ns, r.delta_ns, r.delta_pct));
        }
        o
    }
}
fn compare_reports_with_gate_all(base: &BenchReport, curr: &BenchReport, max_pct: f64, min_ns: f64, gate_all: bool) -> Result<ComparisonReport, String> {
    ensure!(base.binary == curr.binary, "binary mismatch: '{}' vs '{}'", curr.binary, base.binary);
    let (mut bmap, mut rows, mut miss_b): (HashMap<&str, &BenchEntry>, _, _) = (base.results.iter().map(|e| (e.key.as_str(), e)).collect(), Vec::with_capacity(curr.results.len()), Vec::new());
    for c in &curr.results {
        let Some(b) = bmap.remove(c.key.as_str()) else {
            miss_b.push(c.key.clone());
            continue;
        };
        ensure!(b.payload_bytes == c.payload_bytes, "pb '{}': {} vs {}", c.key, b.payload_bytes, c.payload_bytes);
        let (d_ns, d_pct) = delta_stats(b.ns_per_iter, c.ns_per_iter);
        rows.push(ComparisonRow {
            key: c.key.clone(),
            payload_bytes: c.payload_bytes,
            baseline_ns: b.ns_per_iter,
            current_ns: c.ns_per_iter,
            delta_ns: d_ns,
            delta_pct: d_pct,
            role: c.role,
            regressed: (gate_all || c.role.is_gated()) && d_pct > max_pct && d_ns > min_ns,
        });
    }
    ensure!(!rows.is_empty(), "zero overlapping workloads for '{}'", curr.binary);
    ensure!(gate_all || rows.iter().any(|r| r.role.is_gated()), "zero overlapping gated workloads for '{}'", curr.binary);
    let missing_in_current = if bmap.is_empty() { Vec::new() } else { base.results.iter().filter(|b| bmap.contains_key(b.key.as_str())).map(|b| b.key.clone()).collect() };
    Ok(ComparisonReport { binary: curr.binary.clone(), max_regression_pct: max_pct, min_delta_ns: min_ns, gate_all, rows, missing_in_baseline: miss_b, missing_in_current })
}
eager_len!(eager_chunked_len, BodyConfig, decode_chunked_with; eager_secure_chunked_len, SecureBodyConfig, decode_secure_chunked_with);
impl_sd!(ChunkedDecoder => false; SecureChunkedDecoder => false; ClDecoder => true; SecureClDecoder => true; BodyDecoder => true, eof; SecureBodyDecoder => true, eof; CloseDelimitedDecoder => true, eof; SecureCloseDelimitedDecoder => true, eof);
pub_structs! {
    pub BenchEntry: key: String, payload_bytes: usize, ns_per_iter: f64, role: BenchRole;
    pub BenchReport: binary: String, schema_version: u32, results: Vec<BenchEntry>;
    pub BaselineCli: json: bool, save_baseline: Option<PathBuf>, compare_baseline: Option<PathBuf>, max_regression_pct: f64, min_delta_ns: f64, gate_all: bool, iters: Option<u64>, help: bool;
    ComparisonRow: key: String, payload_bytes: usize, baseline_ns: f64, current_ns: f64, delta_ns: f64, delta_pct: f64, role: BenchRole, regressed: bool;
    ComparisonReport: binary: String, max_regression_pct: f64, min_delta_ns: f64, gate_all: bool, rows: Vec<ComparisonRow>, missing_in_baseline: Vec<String>, missing_in_current: Vec<String>;
}

pub mod loopback {
    use crate::dbg;
    use marbhttp_body_secure::{SecureBodyConfig, SecureBodyDecoder, Step};
    use marbhttp_h2::{ErrorCode, ErrorScope, FrameHeader, H2Config, H2Connection, H2Event, CLIENT_PREFACE, MIN_MAX_FRAME_SIZE};
    use marbhttp_header::span::{parse_request_secure_default, Request, SecureStatus};
    use std::{
        collections::HashMap,
        io::{Read, Write},
        net::{Shutdown, SocketAddr, TcpListener, TcpStream},
        thread::{self, JoinHandle},
        time::Duration,
    };
    fn tcp_connect(addr: SocketAddr) -> Result<TcpStream, String> {
        let c = TcpStream::connect(addr).map_err(|e| format!("connect: {e}"))?;
        c.set_read_timeout(Some(Duration::from_secs(2))).map_err(|e| e.to_string())?;
        Ok(c)
    }
    fn spawn_loopback(conns: usize, serve: impl Fn(TcpStream) + Send + 'static) -> Result<(SocketAddr, JoinHandle<()>), String> {
        let l = TcpListener::bind("127.0.0.1:0").map_err(|e| format!("bind: {e}"))?;
        let a = l.local_addr().map_err(|e| e.to_string())?;
        Ok((
            a,
            thread::spawn(move || {
                for _ in 0..conns {
                    let Ok((st, _)) = l.accept() else { break };
                    serve(st);
                }
            }),
        ))
    }
    pub fn spawn_h1_loopback(conns: usize) -> Result<(SocketAddr, JoinHandle<()>), String> {
        spawn_loopback(conns, serve_h1_conn)
    }
    pub fn spawn_h2_loopback(conns: usize, get_body: &'static [u8], err_msg: &'static [u8]) -> Result<(SocketAddr, JoinHandle<()>), String> {
        spawn_loopback(conns, move |st| serve_h2_conn(st, get_body, err_msg))
    }
    pub fn handle_h1_bytes(buf: &[u8]) -> Result<usize, &'static str> {
        let out = match parse_request_secure_default(buf, &mut Request::default()) {
            Ok(SecureStatus::Complete(o)) => o,
            Ok(SecureStatus::Partial) => return Err("incomplete"),
            Err(_) => return Err("rejected"),
        };
        let (mut dec, mut pos, mut len) = (SecureBodyDecoder::from_secure_outcome(&out, SecureBodyConfig::default()).map_err(|_| "bad_body_cfg")?, out.consumed, 0usize);
        loop {
            match dec.step(&buf[pos..]).map_err(|_| "bad_body")? {
                Step::Data { data, consumed } => (len, pos) = (len + data.len(), pos + consumed),
                Step::End { .. } => return Ok(len),
                Step::Incomplete { .. } => return Err("incomplete_body"),
            }
        }
    }
    pub fn serve_h1_conn(mut st: TcpStream) {
        let (_, mut buf) = (st.set_read_timeout(Some(Duration::from_secs(2))), Vec::new());
        if st.read_to_end(&mut buf).is_err() || buf.is_empty() {
            return;
        }
        let resp = match handle_h1_bytes(&buf) {
            Ok(n) => {
                let b = format!("OK:{n}");
                format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}", b.len()).into_bytes()
            }
            Err(_) => b"HTTP/1.1 400 Bad Request\r\nContent-Length: 3\r\nConnection: close\r\n\r\nBAD".to_vec(),
        };
        let _ = st.write_all(&resp);
    }
    pub fn h1_exchange(addr: SocketAddr, req: &[u8]) -> Result<Vec<u8>, String> {
        let (mut c, mut resp) = (tcp_connect(addr)?, Vec::new());
        c.write_all(req).and_then(|_| c.shutdown(Shutdown::Write)).and_then(|_| c.read_to_end(&mut resp)).map_err(|e| e.to_string())?;
        Ok(resp)
    }
    fn read_h2_frame_capped(st: &mut TcpStream, out: &mut Vec<u8>, max_frame_size: u32) -> Result<(), String> {
        out.clear();
        let mut hb = [0u8; 9];
        st.read_exact(&mut hb).map_err(|e| e.to_string())?;
        let plen = dbg(FrameHeader::decode(&hb))?.length;
        if plen > max_frame_size {
            return Err("frame_size_error".into());
        }
        out.extend_from_slice(&hb);
        if plen > 0 {
            out.resize(9 + plen as usize, 0);
            st.read_exact(&mut out[9..]).map_err(|e| e.to_string())?;
        }
        Ok(())
    }
    pub fn read_h2_frame(st: &mut TcpStream, out: &mut Vec<u8>) -> Result<(), String> {
        read_h2_frame_capped(st, out, MIN_MAX_FRAME_SIZE)
    }
    pub fn h2_connect_client(addr: SocketAddr) -> Result<(TcpStream, H2Connection, Vec<u8>, Vec<u8>), String> {
        let (mut c, mut cli, mut w, rb) = (tcp_connect(addr)?, H2Connection::new_client(H2Config::new()), Vec::new(), Vec::new());
        dbg(cli.write_client_preface(&mut w).and_then(|_| cli.send_local_settings(&mut w)))?;
        c.write_all(&w).map_err(|e| e.to_string())?;
        Ok((c, cli, w, rb))
    }
    pub fn h2_connect_and_handshake(addr: SocketAddr) -> Result<(TcpStream, H2Connection, Vec<u8>, Vec<u8>), String> {
        let (mut c, mut cli, w, mut rb) = h2_connect_client(addr)?;
        for _ in 0..2 {
            read_h2_frame(&mut c, &mut rb)?;
            dbg(cli.feed_frame(&rb))?;
        }
        Ok((c, cli, w, rb))
    }
    fn graceful_close(st: &mut TcpStream) {
        let _ = (st.flush(), st.shutdown(Shutdown::Write), st.set_read_timeout(Some(Duration::from_millis(50))));
        let mut sink = [0u8; 256];
        while st.read(&mut sink).is_ok_and(|n| n > 0) {}
    }
    pub fn serve_h2_conn(mut st: TcpStream, get_body: &[u8], err_msg: &[u8]) {
        let (_, mut pref, cfg) = (st.set_read_timeout(Some(Duration::from_secs(2))), [0u8; CLIENT_PREFACE.len()], H2Config::new());
        let (mut conn, mut out, mut fbuf, mut bodies, mut pending_tx) = (H2Connection::new(cfg), Vec::new(), Vec::new(), HashMap::<u32, Vec<u8>>::new(), HashMap::<u32, (Vec<u8>, usize)>::new());
        let send_goaway = |conn: &mut H2Connection, st: &mut TcpStream, code: ErrorCode, out: &mut Vec<u8>| {
            let _ = (conn.send_goaway(conn.last_remote_stream_id(), code, err_msg, out), st.write_all(out));
            graceful_close(st);
        };
        if st.read_exact(&mut pref).is_err() || conn.feed_preface(&pref).is_err() {
            send_goaway(&mut conn, &mut st, ErrorCode::ProtocolError, &mut out);
            return;
        }
        if conn.send_local_settings(&mut out).is_err() || st.write_all(&out).is_err() {
            return;
        }
        let send_ok = |conn: &mut H2Connection, ptx: &mut HashMap<u32, (Vec<u8>, usize)>, sid: u32, body: &[u8], out: &mut Vec<u8>| {
            if conn.send_response(sid, &[(b":status", b"200")], false, out).is_ok()
                && let Ok((n, _)) = conn.send_data_partial(sid, body, true, out)
                && n < body.len()
            {
                ptx.insert(sid, (body.to_vec(), n));
            }
        };
        let flush_tx = |conn: &mut H2Connection, ptx: &mut HashMap<u32, (Vec<u8>, usize)>, out: &mut Vec<u8>| {
            let mut sids: Vec<u32> = ptx.keys().copied().collect();
            sids.sort_unstable();
            for sid in sids {
                if ptx.get_mut(&sid).is_some_and(|(b, off)| match conn.send_data_partial(sid, &b[*off..], true, out) {
                    Ok((n, _)) => {
                        *off += n;
                        *off >= b.len()
                    }
                    Err(_) => true,
                }) {
                    ptx.remove(&sid);
                }
            }
        };
        loop {
            out.clear();
            match read_h2_frame_capped(&mut st, &mut fbuf, cfg.max_frame_size) {
                Ok(()) => {}
                Err(e) if e == "frame_size_error" => {
                    send_goaway(&mut conn, &mut st, ErrorCode::FrameSizeError, &mut out);
                    break;
                }
                Err(_) => break,
            }
            match conn.feed_frame(&fbuf) {
                Ok((H2Event::Settings { ack: false }, _)) => {
                    let _ = conn.send_settings_ack(&mut out);
                    flush_tx(&mut conn, &mut pending_tx, &mut out);
                }
                Ok((H2Event::WindowUpdate { .. }, _)) => flush_tx(&mut conn, &mut pending_tx, &mut out),
                Ok((H2Event::Ping { ack: false, opaque_data }, _)) => _ = conn.send_ping(opaque_data, true, &mut out),
                Ok((H2Event::RequestHeaders { stream_id, end_stream, .. }, _)) => {
                    if end_stream {
                        send_ok(&mut conn, &mut pending_tx, stream_id, get_body, &mut out);
                    } else {
                        bodies.insert(stream_id, Vec::new());
                    }
                }
                Ok((H2Event::Data { stream_id, data, end_stream }, _)) => {
                    let _ = bodies.get_mut(&stream_id).map(|b| b.extend_from_slice(data));
                    if end_stream {
                        let p = bodies.remove(&stream_id).unwrap_or_default();
                        send_ok(&mut conn, &mut pending_tx, stream_id, &p, &mut out);
                    }
                }
                Ok((H2Event::Trailers { stream_id, .. }, _)) => {
                    let p = bodies.remove(&stream_id).unwrap_or_default();
                    send_ok(&mut conn, &mut pending_tx, stream_id, &p, &mut out);
                }
                Ok((H2Event::RstStream { stream_id, .. }, _)) => {
                    bodies.remove(&stream_id);
                    pending_tx.remove(&stream_id);
                }
                Ok((H2Event::GoAway { .. }, _)) => {
                    graceful_close(&mut st);
                    break;
                }
                Ok(_) => {}
                Err(err) if err.scope() == ErrorScope::Stream => {
                    if let Some(se) = conn.take_last_stream_error() {
                        bodies.remove(&se.stream_id);
                        pending_tx.remove(&se.stream_id);
                        let _ = conn.send_rst_stream(se.stream_id, se.error_code, &mut out);
                    } else {
                        send_goaway(&mut conn, &mut st, err.error_code(), &mut out);
                        break;
                    }
                }
                Err(err) => {
                    send_goaway(&mut conn, &mut st, err.error_code(), &mut out);
                    break;
                }
            }
            if !out.is_empty() && st.write_all(&out).is_err() {
                break;
            }
        }
    }
    pub fn h2c_client_roundtrip(addr: SocketAddr, ping: [u8; 8], get_path: &[u8], get_exp: &[u8], post_body: &[u8]) -> Result<(bool, bool, bool, bool), String> {
        let (mut c, mut cli, mut w, mut rb) = h2_connect_client(addr)?;
        read_h2_frame(&mut c, &mut rb)?;
        let got_srv = matches!(cli.feed_frame(&rb), Ok((H2Event::Settings { ack: false }, _)));
        w.clear();
        dbg(cli.send_settings_ack(&mut w).and_then(|_| cli.send_ping(ping, false, &mut w)))?;
        let s1 = dbg(cli.send_request(&[(b":method", b"GET"), (b":scheme", b"http"), (b":authority", b"localhost"), (b":path", get_path)], true, &mut w))?;
        let s3 = dbg(cli.send_request(&[(b":method", b"POST"), (b":scheme", b"http"), (b":authority", b"localhost"), (b":path", b"/echo")], false, &mut w))?;
        dbg(cli.send_data(s3, post_body, true, &mut w))?;
        c.write_all(&w).map_err(|e| e.to_string())?;
        let (mut ack_s, mut ack_p, mut got_g, mut got_p) = (false, false, false, false);
        while !(ack_s && ack_p && got_g && got_p) {
            read_h2_frame(&mut c, &mut rb)?;
            match dbg(cli.feed_frame(&rb))?.0 {
                H2Event::Settings { ack: true } => ack_s = true,
                H2Event::Ping { ack: true, opaque_data } if opaque_data == ping => ack_p = true,
                H2Event::Response { stream_id, head, .. } if (stream_id == s1 || stream_id == s3) && head.status == 200 => {}
                H2Event::Data { stream_id, data, end_stream: true } if stream_id == s1 && data == get_exp => got_g = true,
                H2Event::Data { stream_id, data, end_stream: true } if stream_id == s3 && data == post_body => got_p = true,
                other => return Err(format!("unexpected h2 event: {other:?}")),
            }
        }
        w.clear();
        dbg(cli.send_goaway(0, ErrorCode::NoError, &[], &mut w))?;
        c.write_all(&w).map_err(|e| e.to_string())?;
        Ok((got_srv && ack_s, ack_p, got_g, got_p))
    }
    type H1LoopbackCase = (&'static str, &'static [u8], &'static [u8], &'static [u8]);
    pub const H1_LOOPBACK_CASES: &[H1LoopbackCase] = &[
        ("h1_loopback_valid_get", b"GET /health HTTP/1.1\r\nHost: localhost\r\n\r\n", b"HTTP/1.1 200 OK\r\n", b"OK:0"),
        ("h1_loopback_chunked_post_trailers", b"POST /upload HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\nX-Check: 1\r\n\r\n", b"HTTP/1.1 200 OK\r\n", b"OK:5"),
        ("h1_loopback_reject_cl_te_smuggle", b"POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n", b"HTTP/1.1 400 Bad Request\r\n", b"BAD"),
        ("h1_loopback_reject_obs_fold", b"GET / HTTP/1.1\r\nHost: localhost\r\nX-Fold: 1\r\n 2\r\n\r\n", b"HTTP/1.1 400 Bad Request\r\n", b"BAD"),
    ];
    pub fn verify_h1_loopback_suite() -> Result<(), String> {
        let (addr, srv) = spawn_h1_loopback(H1_LOOPBACK_CASES.len())?;
        for &(_, req, pre, suf) in H1_LOOPBACK_CASES {
            let resp = h1_exchange(addr, req)?;
            if !resp.starts_with(pre) || !resp.ends_with(suf) {
                return Err(format!("expected {:?}..{:?}, got {:?}", String::from_utf8_lossy(pre), String::from_utf8_lossy(suf), String::from_utf8_lossy(&resp)));
            }
        }
        srv.join().map_err(|_| "tcp server thread panicked".to_string())
    }
    pub fn verify_h2c_loopback_roundtrip(ping: [u8; 8], get_path: &[u8], get_body: &'static [u8], err_msg: &'static [u8], post_body: &[u8]) -> Result<(), String> {
        let (addr, srv) = spawn_h2_loopback(1, get_body, err_msg)?;
        let res = h2c_client_roundtrip(addr, ping, get_path, get_body, post_body)?;
        ensure!(res == (true, true, true, true), "h2c loopback mismatch: {res:?}");
        srv.join().map_err(|_| "h2 tcp server thread panicked".to_string())
    }
}

pub mod diff_oracle {
    use crate::dbg;
    use marbhttp_body::{decode_chunked_in_place, decode_chunked_with_trailers, parse_chunk_size_line, BodyConfig, BodyDecoder, BodyError, ChunkedDecoder, Framing, InPlaceChunkedDecoder, InPlaceStep, Step};
    use marbhttp_body_secure::{
        decode_secure_chunked_in_place, decode_secure_chunked_with_trailers, SecureBodyConfig, SecureBodyDecoder, SecureBodyError, SecureChunkedDecoder, SecureFraming, SecureInPlaceChunkedDecoder,
    };
    use marbhttp_header::{
        lazy,
        span::{
            self, Error as SpanError, Header as SpanHeader, ParseCursor, Request as SpanReq, Response as SpanResp, SecureConfig, SecureError, SecureOutcome, SecureResponseOutcome, SecureResponseStatus, SecureStatus,
        },
    };
    const ORACLE_MAX_HEADERS: usize = 48;
    pub(crate) type HeaderPairs = Vec<(Vec<u8>, Vec<u8>)>;
    pub const ORACLE_MODE_COUNT: usize = 10;
    pub const MODE_REQ: usize = 0;
    pub const MODE_RESP: usize = 1;
    pub const MODE_HMAP: usize = 2;
    pub const MODE_CHUNKED: usize = 3;
    pub const MODE_BODY: usize = 4;
    pub const MODE_RANGE: usize = 5;
    pub const MODE_URI: usize = 6;
    pub const MODE_COND: usize = 7;
    pub const MODE_H2: usize = 8;
    pub const MODE_H3: usize = 9;
    #[derive(Clone, Copy)]
    pub struct OracleMode {
        pub name: &'static str,
        pub verify: fn(&[u8]) -> Result<(), String>,
    }
    pub const ORACLE_MODES: [OracleMode; ORACLE_MODE_COUNT] = [
        OracleMode { name: "req", verify: verify_request_oracle_and_validate_headers },
        OracleMode { name: "resp", verify: verify_http_message_oracle::<ResponseOracle> },
        OracleMode { name: "header_map", verify: verify_header_map_invariants },
        OracleMode { name: "chunked", verify: verify_chunked_parity },
        OracleMode { name: "body_io", verify: verify_body_framing_parity },
        OracleMode { name: "range", verify: verify_range_parity },
        OracleMode { name: "uri", verify: verify_uri_invariants },
        OracleMode { name: "cond", verify: verify_cond_invariants },
        OracleMode { name: "h2", verify: verify_h2_invariants },
        OracleMode { name: "h3_wt", verify: verify_h3_invariants },
    ];
    fn oracle_mode_seeds(sc: &SeedCorpus) -> [&[&[u8]]; ORACLE_MODE_COUNT] {
        [&sc.http1_req, &sc.http1_resp, SEED_HMAP, &sc.chunked, SEED_BODY, &sc.range, &sc.uri, &sc.cond, SEED_H2, SEED_H3]
    }
    pub fn all_oracle_seeds() -> [&'static [&'static [u8]]; ORACLE_MODE_COUNT] {
        oracle_mode_seeds(seed_corpus())
    }
    pub struct Rng(pub u64);
    impl Rng {
        pub const fn new(seed: u64) -> Self {
            Self(seed)
        }
        pub fn next_u64(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }
        pub fn next_usize(&mut self, bound: usize) -> usize {
            (self.next_u64() as usize) % bound
        }
        pub fn below(&mut self, n: usize) -> usize {
            (self.next_u64() % n as u64) as usize
        }
        pub fn pick<'a, T>(&mut self, s: &'a [T]) -> &'a T {
            &s[self.below(s.len())]
        }
    }
    pub const MUT_TOKS_HTTP: &[&[u8]] = &[b"\r\n", b"\r", b"\n", b"\x00", b":", b" ", b"\t", b";"];
    pub const MUT_TOKS_CHUNKED: &[&[u8]] = &[b"\r\n", b"\r", b"\n", b";ext=1", b"0\r\n\r\n", b" ", b"\t", b"X-Tr: v\r\n"];
    pub const MUT_TOKS_RANGE: &[&[u8]] = &[b"bytes=", b",", b"-", b"0", b"99999", b" ", b"\t", b"18446744073709551615"];
    pub const MUT_TOKS_BINARY: &[&[u8]] = &[b"\x00", b"\x20", b"\x3f\xe1\x1f", b"\x40\x40", b"\x80", b"\x82", b"\xc0\x00", b"\xff\xff"];
    pub const MUT_TOKS_COND: &[&[u8]] = &[
        b" GMT",
        b"W/",
        b"\"",
        b", ",
        b"max-age=60",
        b"for=",
        b"Basic ",
        b"Bearer ",
        b"u=1, i",
        b"https://",
        b"; Partitioned",
        b"/24",
        b"; error=dns_timeout",
        b"sha-256=:",
        b"; hit; ttl=45",
        b"userId=alice;p=1",
        b"00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
    ];
    pub const MUT_TOKS_URI: &[&[u8]] = &[b"/", b"\\", b"@", b":", b"?", b"%", b"[::1]", b".."];
    pub const MUT_CODES: &[&[u8]] = &[b"100", b"200", b"204", b"304", b"400", b"404", b"503"];
    pub const MUT_METHODS: &[&[u8]] = &[b"GET", b"POST", b"FOO", b"DELETE", b"HEAD", b"XYZ"];
    pub const MUT_TOKS_ALL: &[&[u8]] = &[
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
    pub fn apply_byte_mutation(rng: &mut Rng, buf: &mut Vec<u8>, toks: &[&[u8]], op: usize) {
        match op {
            0 if !buf.is_empty() => _ = buf.remove(rng.below(buf.len())),
            1 if !buf.is_empty() => {
                let i = rng.below(buf.len());
                buf[i] = rng.next_u64() as u8;
            }
            2 => {
                let (t, i) = (rng.pick(toks), rng.below(buf.len() + 1));
                buf.splice(i..i, t.iter().copied());
            }
            3 => {
                let i = rng.below(buf.len() + 1);
                buf.insert(i, rng.next_u64() as u8);
            }
            4 if !buf.is_empty() => buf.truncate(rng.below(buf.len())),
            5 if !buf.is_empty() => {
                let i = rng.below(buf.len());
                buf[i] ^= 1u8 << (rng.next_u64() & 7);
            }
            _ => {}
        }
    }
    pub fn mutate_bytes(rng: &mut Rng, buf: &mut Vec<u8>, toks: &[&[u8]], max_len: usize) {
        for _ in 0..1 + rng.below(3) {
            let op = rng.below(6);
            apply_byte_mutation(rng, buf, toks, op);
        }
        if buf.len() > max_len {
            buf.truncate(max_len);
        }
    }
    fn parse_fuzz_flags<I: IntoIterator<Item = S>, S: AsRef<str>>(args: I, allow_seed: bool) -> Result<(Option<usize>, Option<u64>, bool), String> {
        let (mut iters, mut seed, mut help) = (None, None, false);
        crate::parse_flags(args, |a, i, fl, inl| match (fl, inl) {
            ("-h" | "--help", None) => {
                help = true;
                Ok(())
            }
            ("--iters", inl) => {
                let v = crate::take_flag_val(a, i, "--iters", inl)?;
                iters = Some(v.parse::<usize>().ok().filter(|&n| n > 0).ok_or_else(|| format!("--iters expects a positive integer, got '{v}'"))?);
                Ok(())
            }
            ("--seed", inl) if allow_seed => {
                let v = crate::take_flag_val(a, i, "--seed", inl)?;
                seed = Some(v.parse::<u64>().map_err(|_| format!("--seed expects a u64, got '{v}'"))?);
                Ok(())
            }
            _ => Err(format!("unknown argument '{}'", a[*i])),
        })?;
        Ok((iters, seed, help))
    }
    pub fn parse_iters_cli<I: IntoIterator<Item = S>, S: AsRef<str>>(args: I) -> Result<(Option<usize>, bool), String> {
        let (iters, _, help) = parse_fuzz_flags(args, false)?;
        Ok((iters, help))
    }
    pub fn parse_fuzz_cli<I: IntoIterator<Item = S>, S: AsRef<str>>(args: I, default_iters: usize, default_seed: u64) -> Result<(usize, u64, bool), String> {
        let (iters, seed, help) = parse_fuzz_flags(args, true)?;
        Ok((iters.unwrap_or(default_iters), seed.unwrap_or(default_seed), help))
    }
    const SEED_HTTP1_REQ: &str = "GET /inde HTTP/1.1\r\nHost: example.com\r\n\r\n|GET / HTTP/1.0\r\nHost: example.com\r\nCookie: session=60; user_id=1\r\n\r\n|GET /cookies HTTP/1.1\r\nHost: 127.0.0.1:8090\r\nConnection: keep-alive\r\nCache-Control: max-age=0\r\nAccept: text/html\r\nCookie: name=wookie\r\n\r\n|POST /x HTTP/1.1\r\nHost: a.com\r\nContent-Length: 5\r\n\r\nhello|POST /x HTTP/1.1\r\nHost: a.com\r\nContent-Length: 7\r\nTransfer-Encoding: chunked\r\n\r\n|POST /x HTTP/1.1\r\nHost: a.com\r\nTransfer-Encoding: chunked\r\nContent-Length: 7\r\n\r\n|POST /x HTTP/1.1\r\nHost: a.com\r\nContent-Length: 5\r\nContent-Length: 5\r\n\r\n|POST /x HTTP/1.1\r\nHost: a.com\r\nTransfer-Encoding: gzip, chunked\r\n\r\n|GET / HTTP/1.1\r\nHost: a.com\r\nHost: b.com\r\n\r\n|GET / HTTP/1.1\r\nHost: a.com\r\nX_Bad: v\r\n\r\n|GET / HTTP/1.1\r\nHost: a.com\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABkAAQCAAAAAAIAAAAA\r\n\r\n";
    const SEED_HTTP1_RESP: &str = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n|HTTP/1.1 204 No Content\r\nDate: Tue, 22 Dec 2026 16:00:00 GMT\r\n\r\n|HTTP/1.0 404 Not Found\r\nServer: mh\r\nConnection: close\r\n\r\n|HTTP/1.1 200 \r\nTransfer-Encoding: chunked\r\nX-Trace: 123\r\n\r\n|HTTP/1.1 100 Continue\r\n\r\n|HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: h2c\r\n\r\n|HTTP/1.1 304 Not Modified\r\nETag: \"v1\"\r\nContent-Length: 10\r\n\r\n";
    const SEED_CHUNKED: &str = "0\r\n\r\n|5\r\nhello\r\n0\r\n\r\n|4;ext=1\r\nWiki\r\n5\r\npedia\r\n0\r\n\r\n|a\r\n0123456789\r\n0\r\nX-Checksum: abc123\r\nX-Sig: def456\r\n\r\n|3\r\nabc\r\n0\r\nContent-Length: 3\r\n\r\n|2\r\nhi\r\n0\r\nX_Under: val\r\n\r\n";
    const SEED_RANGE: &str = "bytes=0-499|bytes=500-999, 1000-1499|bytes=-500|bytes=9500-|bytes=0-0, -1|BYTES=10-20, 30-|bytes=99999-100000|bytes=10-5|items=0-5|bytes 0-499/1234|bytes */1234|\"etag-v1\"|bytes=0-0|bytes=-0|bytes=18446744073709551615-|bytes=18446744073709551616-0|bytes=,|items=0-1|bytes=0-1, 2-3, -4|bytes=0-9, 5-15, 10-20";
    const SEED_COND: &str = "Wed, 21 Oct 2015 07:28:00 GMT|Sunday, 06-Nov-94 08:49:37 GMT|Sun Nov  6 08:49:37 1994|Thu, 29 Feb 2024 23:59:60 GMT|Thu, 29 Feb 2023 00:00:00 GMT|\"v1\"|W/\"v1\"|\"a\", W/\"b\", \"c\"|*|public, max-age=3600, stale-while-revalidate=60|no-cache, no-store, max-stale=10, must-revalidate, immutable|private=\"Set-Cookie\", s-maxage=120, min-fresh=5|max-age=\"bad\"|a=1; b=\"2\"|sid=abc; Path=/; HttpOnly; Secure; SameSite=Lax|zstd, br;q=0.9, gzip;q=0|multipart/form-data; boundary=\"--b;1\"; charset=utf-8|https://api.example.com:8443|true|86400|GET, POST, OPTIONS|Authorization, X-Custom|for=192.0.2.60;proto=https|203.0.113.195, 70.41.3.18|1.1 vegur, 2.0 edge|Basic dXNlcjpwYXNz|Bearer tok.123-abc|Digest username=\"Mufasa\", realm=\"test\"|u=1, i|\"abc\";k=1|Basic bad\r\nX: 1|attachment; filename=\"a.txt\"|max-age=31536000; includeSubDomains; preload|Bearer realm=\"api\", error=\"invalid_token\"|en-US, en;q=0.9, fr;q=0.5|gzip, br|120|websocket, h2c|dGhlIHNhbXBsZSBub25jZQ==|s3pPLMBiTxaQ9kYGzzhZRbK+xOo=|13|chat, superchat|permessage-deflate; client_max_window_bits=15|same-origin|cross-site|navigate|document|?1|require-corp|nosniff|DENY|strict-origin-when-cross-origin|</next>; rel=\"next\"; title=\"p2\"|X-Request-Id, X-RateLimit-Remaining|session=abc; theme=dark|off|on|none|master-only|\"cache\", \"cookies\"|\"*\"|camera=(), geolocation=(self \"https://a.example\")|__Host-sid=1; Path=/; Secure|__Host-p=1; Path=/; Secure; SameSite=None; Partitioned|10.0.0.0/8|2001:db8::/32|edge-proxy; error=connection_timeout; next-hop=\"192.0.2.1:443\"|https://example.com:443/a|max-age=600, stale-while-revalidate=30, must-revalidate|OriginCache; hit; ttl=45, \"CDN Edge\"; fwd=miss; fwd-status=200; stored|userId=alice, serverNode=DF%2028;prop1=val1;flag|00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01|rojo=00f067aa0ba902b7, congo=t61rcWkgMzE|sha-256=:X48E9qOokqqrvdts8nOJRJN3OWDUoyWxBf7kbu9DBPE=:|sha-512=3, sha-256=10";
    const SEED_URI: &str = "/v1/items?a=1&b=2&empty=&flag|/a/b/../c/./d|/%2e%2e/etc/passwd|https://api.example.com:8443/path?k=v|http://[::1]:8080/x|http://evil.com\\@good.com/|example.com:443|[2001:db8::1]:443|127.0.0.1:80|*|../g|//cdn.example.com/a/b|?q=a+b%2Bc#frag";
    const SEED_H2: &[&[u8]] = &[
        b"",
        b"\x00\x00\x00\x04\x01\x00\x00\x00\x00",
        b"\x00\x00\x06\x04\x00\x00\x00\x00\x00\x00\x03\x00\x00\x00\x80",
        b"\x00\x00\x08\x06\x00\x00\x00\x00\x0012345678",
        b"\x00\x00\x04\x08\x00\x00\x00\x00\x00\x00\x01\x00\x00",
        b"\x00\x00\x08\x07\x00\x00\x00\x00\x00\x00\x00\x00\x01\x00\x00\x00\x00",
        b"\xff\xff\xff\x00\x00\x00\x00\x00\x01",
        b"\x00\x00\x07\x10\x00\x00\x00\x00\x00\x00\x00\x00\x01u=1",
        b"\x00\x00\x05\x00\x01\x00\x00\x00\x01hello",
        b"\x00\x00\x06\x01\x04\x00\x00\x00\x01\x82\x87\x84\x85\x88\x90",
        b"\x00\x00\x03\x01\x04\x00\x00\x00\x01\x82\x87\x84\x00\x00\x05\x00\x01\x00\x00\x00\x01hello",
        b"\x00\x00\x00\x04\x00\x00\x00\x00\x00\x00\x00\x08\x06\x00\x00\x00\x00\x0012345678",
        b"\x00\x00\x02\x00\x08\x00\x00\x00\x01\x02\x00",
        b"\x00\x00\x01\x01\x00\x00\x00\x00\x01\x82",
        b"\x00\x00\x01\x09\x04\x00\x00\x00\x01\x87",
        b"\x82\x87\x84\x00\x1a\x01b",
        b"\x82\x87\x84\x41\x07api.com",
        b"\x82\x87\x84\x00\x11transfer-encoding\x07chunked",
        b"\x88\x5f\x10application/json",
        b"\x3f\xe1\x1f\x40\x07x-trace\x05dyn-1\xbe",
        b"\x80",
        b"\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\x01",
        b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n",
        b"\x00\x00\x07\x05\x04\x00\x00\x00\x01\x00\x00\x00\x02\x82\x87\x84",
    ];
    const SEED_H3: &[&[u8]] = &[
        b"",
        b"\xff\xff\xff\xff\xff\xff\xff\xff",
        b"\x00\x00",
        b"\x00\x05hello",
        b"\x01\x04\x00\x00\xd1\xd7",
        b"\x01\x05\x00\x00\xd1\xd7\xc1\x00\x05hello",
        b"\x02\x00",
        b"\x04\x00\x07\x01\x04",
        b"\x40\x00",
        b"\x80\x00\x00\x3f",
        b"\x04\x02\x06\x40\x40",
        b"\x07\x01\x04",
        b"\x21\x04test",
        b"\x80\x0f\x07\x00\x04\x00u=0",
        b"\x00hello-dgram",
        b"\x00\x05hello\x21\x03ext",
        b"\x00\x00\xd1\xd7\xc1",
        b"\x00\x00\xd1\xd7\xc1\x5f\x07example",
        b"\x00\x00\xd9\x5f\x04json",
        b"\x3f\xe1\x1f\xc0\x07api.com\x47x-qpack\x05dyn-1",
        b"\x02\x00\x80\x81",
        b"\x40\x40\x01\x02\x03\x04\x05\x06\x07\x08\x00\x01",
        b"\xc1\x00\x00\x00\x01\x08\x01\x02\x03\x04\x05\x06\x07\x08\x04\xaa\xbb\xcc\xdd\x00\x40\x40",
        b"\x54\x00",
        b"\x40\x41\x00",
        b"\x68\x43\x04\x00\x00\x00\x00",
        b"\xb8\xae\x00",
        b"\x00\x02hi",
        b"\x40\x4d\x03ext",
    ];
    const SEED_BODY: &[&[u8]] = &[
        b"",
        b"a",
        b"hello\r\nworld",
        b"\x00\x01\r\n\xff",
        b"0123456789abcdef0123456789abcdef0123456789abcdef",
        b"--bnd\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nhi\r\n--bnd--\r\n",
        b"--bnd\r\nBad Header: 1\r\n\r\nbody\r\n--bnd--\r\n",
        b"form-data; name=\"f\"; filename=\"x.bin\"",
        b"\xef\xbb\xbfevent: msg\ndata: hi\nid: 1\nretry: 500\n\n",
        b":hb\r\nevent: update\r\ndata: line1\r\ndata: line2\r\n\r\n",
        b"id: bad\x00nul\n\n",
        b"a=1&b=hello+world%21&c=%20",
        b"k=%00&bad=%ZZ&u=%ff",
        b"{\"a\":1}\n{\"b\":2}\n",
        b"\x1e{\"ok\":true}\n\x1e[1,2]\n",
        b"\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\xff\x03\x00\x00\x00\x00\x00\x00\x00\x00\x00",
        b"\x78\x9c\x03\x00\x00\x00\x00\x01",
        b"\x28\xb5\x2f\xfd\x20\x02\x11\x00\x00hi",
        b"\x06",
        b"\x0b\x00\x80hi\x03",
    ];
    const SEED_HMAP: &[&[u8]] =
        &[b"", b"GET / HTTP/1.1\r\nHost: example.com\r\nX-A: 1\r\nX-A: 2\r\n\r\n", b"Host: a.com\r\nContent-Type: text/plain\r\nX-Custom: ok\r\n", b"bad\x00: val\nX-Ok: 1", b"X-Ctl: a\x7fb\nX-Good: ok"];
    fn unpack_seeds(packed: &'static str) -> Vec<&'static [u8]> {
        packed.as_bytes().split(|&b| b == b'|').collect()
    }
    struct SeedCorpus {
        http1_req: Vec<&'static [u8]>,
        http1_resp: Vec<&'static [u8]>,
        chunked: Vec<&'static [u8]>,
        range: Vec<&'static [u8]>,
        cond: Vec<&'static [u8]>,
        uri: Vec<&'static [u8]>,
    }
    fn seed_corpus() -> &'static SeedCorpus {
        static CORPUS: std::sync::OnceLock<SeedCorpus> = std::sync::OnceLock::new();
        CORPUS.get_or_init(|| SeedCorpus {
            http1_req: unpack_seeds(SEED_HTTP1_REQ),
            http1_resp: unpack_seeds(SEED_HTTP1_RESP),
            chunked: unpack_seeds(SEED_CHUNKED),
            range: unpack_seeds(SEED_RANGE),
            cond: unpack_seeds(SEED_COND),
            uri: unpack_seeds(SEED_URI),
        })
    }
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct MsgSnapshot {
        pub consumed: usize,
        pub version: u8,
        pub code: u16,
        pub a: Vec<u8>,
        pub b: Vec<u8>,
        pub headers: HeaderPairs,
    }
    impl MsgSnapshot {
        fn new(consumed: usize, version: u8, code: u16, a: &[u8], b: &[u8], headers: HeaderPairs) -> Self {
            Self { consumed, version, code, a: a.to_vec(), b: b.to_vec(), headers }
        }
    }
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum ParseVerdict<T> {
        Complete(T),
        Partial,
        Error(String),
    }
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum HttpOracleFailure {
        Strict,
        Span,
        Ntex,
        PrefixOob,
        Lazy,
        SecureMonotonic,
        Framing,
        Resume,
    }
    #[derive(Debug, Clone, PartialEq, Eq)]
    struct ChunkedOutcome {
        body: Vec<u8>,
        trailers: Vec<u8>,
        consumed: usize,
    }
    #[derive(Debug, Clone, PartialEq, Eq)]
    enum ReferenceChunkedVerdict {
        Complete(ChunkedOutcome),
        Incomplete,
        Invalid,
    }
    pub struct RequestOracle;
    pub struct ResponseOracle;
    pub fn trim_ows(s: &[u8]) -> &[u8] {
        let a = s.iter().position(|&b| b != b' ' && b != b'\t').unwrap_or(s.len());
        &s[a..s.iter().rposition(|&b| b != b' ' && b != b'\t').map_or(a, |i| i + 1)]
    }
    pub fn log_capped(cnt: &mut usize, shown: &mut usize, lim: usize, msg: impl FnOnce() -> String) {
        *cnt += 1;
        if *shown < lim {
            *shown += 1;
            println!("{}", msg());
        }
    }
    pub fn record_capped(cnt: &mut usize, lim: usize, msg: impl FnOnce() -> String) {
        *cnt += 1;
        if *cnt <= lim {
            println!("{}", msg());
        }
    }
    fn ceq<T: PartialEq + std::fmt::Debug + ?Sized>(ctx: &str, a: &T, b: &T) -> Result<(), String> {
        (a == b).then_some(()).ok_or_else(|| format!("{ctx} mismatch: {a:?} vs {b:?}"))
    }
    fn cbytes(ctx: &str, a: &[u8], b: &[u8]) -> Result<(), String> {
        (a == b).then_some(()).ok_or_else(|| format!("{ctx}: {:?} vs {:?}", String::from_utf8_lossy(a), String::from_utf8_lossy(b)))
    }
    fn dbg_ctx<T, E: std::fmt::Debug>(ctx: &str, r: Result<T, E>) -> Result<T, String> {
        r.map_err(|e| format!("{ctx}: {e:?}"))
    }
    fn ntex_hdrs(buf: &[u8], st: Result<ntex_httparse::Status<usize>, ntex_httparse::Error>) -> Result<(usize, HeaderPairs), ParseVerdict<MsgSnapshot>> {
        use ntex_httparse::{HeaderParsed, Status};
        let (mut p, mut hs) = (
            match st {
                Ok(Status::Complete(n)) => n,
                Ok(Status::Partial) => return Err(ParseVerdict::Partial),
                Err(e) => return Err(ParseVerdict::Error(format!("{e:?}"))),
            },
            Vec::new(),
        );
        loop {
            let mut h = ntex_httparse::Header::default();
            match h.parse(&buf[p..]) {
                Ok(Status::Complete(HeaderParsed::Header(_))) if hs.len() >= ORACLE_MAX_HEADERS => return Err(ParseVerdict::Error("TooManyHeaders".into())),
                Ok(Status::Complete(HeaderParsed::Header(n))) => {
                    hs.push((buf[p + h.name.start..p + h.name.end].to_vec(), buf[p + h.value.start..p + h.value.end].to_vec()));
                    p += n;
                }
                Ok(Status::Complete(HeaderParsed::Eof(n))) => return Ok((p + n, hs)),
                Ok(Status::Partial) => return Err(ParseVerdict::Partial),
                Err(e) => return Err(ParseVerdict::Error(format!("{e:?}"))),
            }
        }
    }
    fn drive_res<T>(len: usize, seed: usize, mut res: T, mut step: impl FnMut(usize) -> T, pend: impl Fn(&T) -> bool) -> T {
        if len == 0 {
            return step(0);
        }
        let (start, st) = if len <= 96 {
            (1, 1)
        } else {
            let st = (len / 12).max(1);
            (1 + (seed % st), st)
        };
        for k in (start..len).step_by(st).chain(std::iter::once(len)) {
            res = step(k);
            if !pend(&res) {
                break;
            }
        }
        res
    }
    fn verify_hdrs_resume(hb: &[u8], exp: &[(&[u8], &[u8])], seed: usize) -> Result<(), String> {
        let (mut oh, mut rh, mut cur) = ([SpanHeader::default(); ORACLE_MAX_HEADERS], [SpanHeader::default(); ORACLE_MAX_HEADERS], ParseCursor::default());
        let (one, res) =
            (span::parse_headers(hb, &mut oh), drive_res(hb.len(), seed.wrapping_add(3), Err(SpanError::Incomplete), |k| span::parse_headers_resume(&hb[..k], &mut rh, &mut cur), |r| *r == Err(SpanError::Incomplete)));
        ceq("headers resume", &one, &res)?;
        if let Ok((_, c1)) = one {
            ceq("headers count", &c1, &exp.len())?;
            exp.iter()
                .enumerate()
                .try_for_each(|(i, &(en, ev))| ceq("hdr span", &oh[i], &rh[i]).and_then(|_| cbytes("hdr name", oh[i].name.as_slice(hb), en)).and_then(|_| cbytes("hdr value", oh[i].value.as_slice(hb), ev)))?;
        }
        Ok(())
    }
    pub trait HttpMessageOracle {
        const TAG: &'static str;
        const IS_RESPONSE: bool;
        type SpanMsg: Default;
        type SecOutcome;
        type SecRes: PartialEq + std::fmt::Debug;
        fn parse_strict(buf: &[u8]) -> ParseVerdict<MsgSnapshot>;
        fn parse_httparse(buf: &[u8]) -> ParseVerdict<MsgSnapshot>;
        fn parse_span_raw(buf: &[u8]) -> Result<(MsgSnapshot, Self::SpanMsg), SpanError>;
        fn parse_ntex(buf: &[u8]) -> ParseVerdict<MsgSnapshot>;
        fn parse_secure_raw(buf: &[u8]) -> (Self::SpanMsg, Self::SecRes);
        fn secure_info(msg: &Self::SpanMsg, res: &Self::SecRes) -> Option<(usize, usize, usize, u16)>;
        fn verify_resume(buf: &[u8], seed: usize, sp: &Result<(MsgSnapshot, Self::SpanMsg), SpanError>, sec: &(Self::SpanMsg, Self::SecRes)) -> Result<(), String>;
        fn secure_monotonic_check(sec: &(Self::SpanMsg, Self::SecRes), sr: &Result<(MsgSnapshot, Self::SpanMsg), SpanError>) -> bool {
            Self::secure_info(&sec.0, &sec.1).is_none_or(|(c, hc, _, code)| matches!(sr, Ok((s, _)) if s.consumed == c && s.headers.len() == hc && (!Self::IS_RESPONSE || s.code == code)))
        }
        fn matches_ntex(m: &MsgSnapshot, n: &MsgSnapshot) -> Result<(), String> {
            ceq("ntex core", &(m.consumed, m.version, m.code), &(n.consumed, n.version, n.code))?;
            if Self::IS_RESPONSE {
                if m.b.iter().all(|&b| b < 0x80) {
                    cbytes("ntex reason", m.b.iter().position(|&b| b != b' ').map_or(&[][..], |i| &m.b[i..]), &n.b)?;
                }
            } else {
                cbytes("ntex method", &m.a, &n.a)?;
                cbytes("ntex path", &m.b, &n.b)?;
            }
            ceq("ntex hdr count", &m.headers.len(), &n.headers.len())?;
            m.headers.iter().zip(&n.headers).try_for_each(|((mn, mv), (nn, nv))| cbytes("ntex hdr name", mn, nn).and_then(|_| cbytes("ntex hdr val", trim_ows(mv), trim_ows(nv))))
        }
        fn span_matches_httparse(s: &MsgSnapshot, h: &MsgSnapshot) -> Result<(), String> {
            if !Self::IS_RESPONSE {
                return ceq("span vs hp", s, h);
            }
            ceq("hp resp core", &(s.consumed, s.version, s.code), &(h.consumed, h.version, h.code))?;
            if s.b.iter().all(|&b| b < 0x80) {
                cbytes("hp resp reason", &s.b, &h.b)?;
            } else {
                ensure!(h.b.is_empty(), "hp obs-text reason: {:?} vs {:?}", s.b, h.b);
            }
            ceq("hp resp headers", &s.headers, &h.headers)
        }
        fn verify_lazy_with(_buf: &[u8], _snap: &MsgSnapshot, _msg: &Self::SpanMsg) -> Result<(), String> {
            Ok(())
        }
        fn lazy_consumed(_buf: &[u8]) -> Option<usize> {
            None
        }
        fn verify_framing_parity_parsed(buf: &[u8], msg: &Self::SpanMsg, sec: &(Self::SpanMsg, Self::SecRes)) -> Result<(), String>;
    }
    macro_rules! hp_call {
        ($k:ident, $ty:ident, $b:expr, |$m:ident| $e:expr) => {{
            let mut h = [$k::EMPTY_HEADER; ORACLE_MAX_HEADERS];
            let mut $m = $k::$ty::new(&mut h);
            match $m.parse($b) {
                Ok($k::Status::Complete(c)) => {
                    let (code, a, bb) = $e;
                    ParseVerdict::Complete(MsgSnapshot::new(c, $m.version.unwrap_or(0), code, a, bb, $m.headers.iter().map(|x| (x.name.as_bytes().to_vec(), x.value.to_vec())).collect()))
                }
                Ok($k::Status::Partial) => ParseVerdict::Partial,
                Err(e) => ParseVerdict::Error(format!("{e:?}")),
            }
        }};
    }
    macro_rules! impl_oracle {
            ($name:ident, $tag:literal, $is_resp:literal, $ty:ident, $st:ty, $off:literal, $sp:path, $sr:path, $secr:path, $secd:path, $sst:ident, $so:ident, $fp:ident,
             |$m:ident| $hp_e:expr, |$b1:ident, $o1:ident, $c1:ident| $sp_e:expr, |$b2:ident, $r2:ident, $c2:ident, $h2:ident| $nx_e:expr, |$s3:ident| $code_e:expr; $($extra:tt)*) => {
                impl HttpMessageOracle for $name {
                    const TAG: &'static str = $tag; const IS_RESPONSE: bool = $is_resp;
                    type SpanMsg = $st; type SecOutcome = $so; type SecRes = Result<$sst, SecureError>;
                    fn parse_strict(b: &[u8]) -> ParseVerdict<MsgSnapshot> { hp_call!(marbhttp_header, $ty, b, |$m| $hp_e) }
                    fn parse_httparse(b: &[u8]) -> ParseVerdict<MsgSnapshot> { hp_call!(httparse, $ty, b, |$m| $hp_e) }
                    fn parse_span_raw($b1: &[u8]) -> Result<(MsgSnapshot, $st), SpanError> { let mut $o1 = <$st>::default(); let $c1 = $sp($b1, &mut $o1)?; let snap = $sp_e; Ok((snap, $o1)) }
                    fn parse_ntex($b2: &[u8]) -> ParseVerdict<MsgSnapshot> { let mut $r2 = ntex_httparse::$ty::default(); match ntex_hdrs($b2, $r2.parse($b2)) { Ok(($c2, $h2)) => ParseVerdict::Complete($nx_e), Err(v) => v } }
                    fn parse_secure_raw(b: &[u8]) -> ($st, Result<$sst, SecureError>) { let mut o = <$st>::default(); let r = $secd(b, &mut o); (o, r) }
                    fn secure_info(o: &$st, res: &Result<$sst, SecureError>) -> Option<(usize, usize, usize, u16)> { if let Ok($sst::Complete($s3)) = res { Some(($s3.consumed, $s3.header_count, o.count, $code_e)) } else { None } }
                    fn verify_framing_parity_parsed(buf: &[u8], msg: &$st, sec: &($st, Result<$sst, SecureError>)) -> Result<(), String> { $fp(buf, msg, sec) }
                    fn verify_resume(buf: &[u8], seed: usize, sp: &Result<(MsgSnapshot, $st), SpanError>, sec: &($st, Result<$sst, SecureError>)) -> Result<(), String> {
                        let (snap, mut o2, mut c) = (|$b1: &[u8], $o1: &$st, $c1: usize| $sp_e, <$st>::default(), ParseCursor::default());
                        let res = drive_res(buf.len(), seed, Err(SpanError::Incomplete), |k| $sr(&buf[..k], &mut o2, &mut c), |r| *r == Err(SpanError::Incomplete));
                        match (sp, res) { (Ok((s1, _)), Ok(n2)) => ceq("resume snap", s1, &snap(buf, &o2, n2))?, (Err(e1), Err(e2)) if *e1 == e2 => {} (a, b) => return Err(format!("resume: {:?} vs {b:?}", a.as_ref().map(|(s, _)| s))) }
                        let (cfg, mut s2, mut sc) = (SecureConfig::default(), <$st>::default(), ParseCursor::default());
                        let res_s = drive_res(buf.len(), seed.wrapping_add($off), Ok($sst::Partial), |k| $secr(&buf[..k], &mut s2, &mut sc, &cfg), |r| matches!(r, Ok($sst::Partial)));
                        ceq("secure resume", &sec.1, &res_s)?;
                        if let Ok($sst::Complete($so { consumed, .. })) = sec.1 { ceq("sec resume spans", &snap(buf, &sec.0, consumed), &snap(buf, &s2, consumed))?; }
                        if let Ok((s1, o1)) = sp && let Some(nl) = buf[..s1.consumed].iter().position(|&b| b == b'\n') { verify_hdrs_resume(&buf[nl + 1..], &o1.headers_iter(buf).collect::<Vec<_>>(), seed)?; } Ok(())
                    }
                    $($extra)*
                }
            };
        }
    impl_oracle! {
        RequestOracle, "REQ", false, Request, SpanReq, 7, span::parse_request, span::parse_request_resume, span::parse_request_secure_resume, span::parse_request_secure_default, SecureStatus, SecureOutcome, verify_request_framing_parity_parsed,
        |m| (0, m.method.unwrap_or("").as_bytes(), m.path.unwrap_or("").as_bytes()),
        |b, o, c| MsgSnapshot::new(c, o.version, 0, o.method_slice(b), o.path_slice(b), o.headers_iter(b).map(|(k, v)| (k.to_vec(), v.to_vec())).collect()),
        |b, r, c, h| MsgSnapshot::new(c, r.version, 0, &b[r.method.start..r.method.end], &b[r.path.start..r.path.end], h), |_s| 0;
        fn verify_lazy_with(b: &[u8], s: &MsgSnapshot, sreq: &SpanReq) -> Result<(), String> {
            use marbhttp_header::{classify_known_header, HeaderIndex, KnownHeader};
            let (h, ln) = dbg_ctx("lazy", lazy::parse_head(b))?;
            ceq("lazy core", &(ln, h.version), &(s.consumed, s.version))?; cbytes("lazy method", h.method.as_slice(b), &s.a)?; cbytes("lazy path", h.path.as_slice(b), &s.b)?;
            ceq("lazy method_enum", &h.method_enum(b), &sreq.method_enum(b))?;
            ceq("lazy parse_target", &h.parse_target(b), &sreq.parse_target(b))?;
            ceq("lazy parse_target_browser", &h.parse_target_with_browser(b, true), &sreq.parse_target_with_browser(b, true))?;
            let (mut ihdrs, mut ihdrs2) = ([SpanHeader::default(); ORACLE_MAX_HEADERS], [SpanHeader::default(); ORACLE_MAX_HEADERS]);
            let (sidx, lidx) = (HeaderIndex::from_headers(b, sreq.headers_slice()), h.header_index(b));
            ceq("lazy header_index", &lidx, &lazy::build_header_index(b, &h))?;
            let (ih_idx, ih_sl) = dbg_ctx("lazy index_headers", h.index_headers(b, &mut ihdrs))?;
            ceq("lazy index_headers", &(ih_idx, ih_sl), &(sidx, sreq.headers_slice()))?;
            ceq("lazy fn index_headers", &dbg_ctx("lazy fn index_headers", lazy::index_headers(b, &h, &mut ihdrs2))?, &(sidx, sreq.headers_slice()))?;
            ensure!(!lazy::has_folded_line(b, &h), "valid parsed head must not report obs-fold");
            for kh in KnownHeader::ALL {
                ceq("lazy idx", &(lidx.contains(kh), lidx.has_multiple(kh)), &(sidx.contains(kh), sidx.has_multiple(kh)))?;
                if sidx.contains(kh) {
                    let exp: Vec<&[u8]> = sreq.get_all(b, kh.as_bytes()).collect();
                    ceq("lazy get_indexed", &h.get_indexed(b, &ih_idx, ih_sl, kh), &exp.first().copied())?;
                    ceq("lazy get_indexed_span", &h.get_indexed_span(b, &ih_idx, ih_sl, kh).map(|sp| sp.as_slice(b)), &exp.first().copied())?;
                    ceq("lazy get_all_indexed", &h.get_all_indexed(b, &ih_idx, ih_sl, kh).collect::<Vec<_>>(), &exp)?;
                    ceq("idx get_all", &sidx.get_all(kh, b, sreq.headers_slice()).collect::<Vec<_>>(), &exp)?;
                    let lazy_all: Vec<&[u8]> = lazy::get_all(b, &h, kh.as_bytes()).map(|sp| sp.as_slice(b)).collect();
                    let lazy_fold: Vec<&[u8]> = lazy::get_all(b, &h, kh.as_bytes()).fold(Vec::new(), |mut acc, sp| { acc.push(sp.as_slice(b)); acc });
                    ceq("lazy get_all", &(&lazy_all, &lazy_fold), &(&exp, &exp))?;
                }
            }
            for (nm, _) in &s.headers {
                let (exp, fl): (_, Vec<u8>) = (s.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(nm)).map(|(_, v)| &v[..]), nm.iter().map(|&x| if x.is_ascii_alphabetic() { x ^ 0x20 } else { x }).collect());
                for q in [&nm[..], &fl[..]] { ceq("lazy get", &lazy::get_header(b, &h, q).map(|x| x.as_slice(b)), &exp)?; ceq("lazy chk", &dbg_ctx("chk", lazy::get_header_checked(b, &h, q))?.map(|x| x.as_slice(b)), &exp)?; }
                if let Some(kh) = classify_known_header(nm) { ceq("known idx get", &sidx.get(kh, b, sreq.headers_slice()), &exp)?; }
            }
            let abs = b"X-Marb-Diff-Oracle-Absent-Header";
            ensure!(s.headers.iter().any(|(k, _)| k.eq_ignore_ascii_case(abs)) || (lazy::get_header(b, &h, abs).is_none() && matches!(lazy::get_header_checked(b, &h, abs), Ok(None)) && lazy::get_all(b, &h, abs).next().is_none()), "lazy absent"); Ok(())
        }
        fn lazy_consumed(b: &[u8]) -> Option<usize> { lazy::parse_head(b).ok().map(|(_, n)| n) }
    }
    impl_oracle! {
        ResponseOracle, "RESP", true, Response, SpanResp, 11, span::parse_response, span::parse_response_resume, span::parse_response_secure_resume, span::parse_response_secure_default, SecureResponseStatus, SecureResponseOutcome, verify_response_framing_parity_parsed,
        |m| (m.code.unwrap_or(0), &b""[..], m.reason.unwrap_or("").as_bytes()),
        |b, o, c| MsgSnapshot::new(c, o.version, o.code, &[], o.reason_slice(b), o.headers_iter(b).map(|(k, v)| (k.to_vec(), v.to_vec())).collect()),
        |b, r, c, h| MsgSnapshot::new(c, r.version, r.code, &[], &b[r.reason.start..r.reason.end], h), |s| s.code;
    }
    macro_rules! step_c {
        ($d:expr, $b:expr, $c:expr, $e:ident) => {
            run_step_c($d, $b, $c, $e::Incomplete, $e::OverheadTooLarge, |d, s| d.step(s), |d| d.finish_eof())
        };
    }
    macro_rules! eager_ip {
        ($b:expr, $cfg:expr, $ef:ident, $ipf:ident) => {{
            let (mut body, mut ib) = (Vec::new(), $b.to_vec());
            (
                $ef($b, &$cfg, |s| body.extend_from_slice(s)).map(|d| ChunkedOutcome { body, trailers: d.trailers.to_vec(), consumed: d.consumed }),
                $ipf(&mut ib, &$cfg).map(|d| ChunkedOutcome { body: d.body(&ib).to_vec(), trailers: d.trailers(&ib).to_vec(), consumed: d.consumed }),
            )
        }};
    }
    fn ntex_known_diff<M: HttpMessageOracle>(buf: &[u8], marb_ok: bool) -> bool {
        let (le, he) = (buf.iter().position(|&b| b == b'\n').unwrap_or(buf.len()), buf.windows(4).position(|w| w == b"\r\n\r\n").map_or(buf.len(), |i| i + 4));
        let head = &buf[..he];
        let (bare_lf, obs) = (head.iter().enumerate().any(|(i, &b)| b == b'\n' && (i == 0 || head[i - 1] != b'\r')), head.iter().any(|&b| b >= 0x80));
        if marb_ok {
            bare_lf || obs || (M::IS_RESPONSE && le >= 12 && matches!(buf.get(12), Some(b'\r' | b'\n'))) || head.windows(2).any(|w| w == b"\r\r")
        } else {
            bare_lf
                || obs
                || head[..le].contains(&b'\t')
                || head[..le].windows(2).any(|w| w == b"  ")
                || head.windows(2).any(|w| w == b"\n " || w == b"\n\t")
                || head.iter().any(|&b| b == 0 || b == 0x7f || (b < 0x20 && !matches!(b, b'\r' | b'\n' | b'\t')))
        }
    }
    fn verify_ntex_two_way<M: HttpMessageOracle>(buf: &[u8], a: &ParseVerdict<MsgSnapshot>, nx: &ParseVerdict<MsgSnapshot>) -> Result<(), String> {
        match (a, nx) {
            (ParseVerdict::Complete(ms), ParseVerdict::Complete(ns)) => M::matches_ntex(ms, ns),
            (ParseVerdict::Complete(_), _) => {
                ensure!(ntex_known_diff::<M>(buf, true), "two-way ntex reject mismatch: marb=Complete ntex={nx:?}");
                Ok(())
            }
            (_, ParseVerdict::Complete(_)) => {
                ensure!(ntex_known_diff::<M>(buf, false), "two-way ntex accept mismatch: marb={a:?} ntex=Complete");
                Ok(())
            }
            _ => Ok(()),
        }
    }
    pub fn run_http_message_oracle_raw<M: HttpMessageOracle>(buf: &[u8], resume_seed: Option<usize>, stop_on_first: bool, mut on_fail: impl FnMut(HttpOracleFailure, String)) -> (bool, Option<M::SpanMsg>, bool) {
        let ((st, hp, sp_raw, nx), sec, mut ok) = ((M::parse_strict(buf), M::parse_httparse(buf), M::parse_span_raw(buf), M::parse_ntex(buf)), M::parse_secure_raw(buf), true);
        let sec_ok = M::secure_info(&sec.0, &sec.1).is_some();
        macro_rules! fail { ($k:ident, $($a:tt)+) => {{ ok = false; on_fail(HttpOracleFailure::$k, format!("{}-{}", M::TAG, format!($($a)+))); if stop_on_first { return (false, None, sec_ok); } }}; }
        if st != hp {
            fail!(Strict, "STRICT-DIFF strict={st:?} hp={hp:?}");
        }
        match (&sp_raw, &hp) {
            (Ok((s, _)), ParseVerdict::Complete(h)) => {
                if let Err(e) = M::span_matches_httparse(s, h) {
                    fail!(Span, "SPAN-DIFF {e}");
                }
            }
            (Err(_), ParseVerdict::Partial | ParseVerdict::Error(_)) => {}
            _ => fail!(Span, "SPAN-VERDICT-DIFF span={:?} hp={hp:?}", sp_raw.as_ref().map(|(s, _)| s)),
        }
        if let Err(e) = verify_ntex_two_way::<M>(buf, &st, &nx) {
            fail!(Ntex, "NTEX-DIFF {e}");
        }
        if let Ok((s, msg)) = &sp_raw {
            if s.consumed > buf.len() || (s.consumed < buf.len() && M::parse_span_raw(&buf[..s.consumed]).map(|(x, _)| x).as_ref() != Ok(s)) {
                fail!(PrefixOob, "PREFIX-OOB");
            }
            if let Err(e) = M::verify_lazy_with(buf, s, msg) {
                fail!(Lazy, "LAZY-DIFF {e}");
            }
        } else if M::lazy_consumed(buf).is_some_and(|n| n > buf.len()) {
            fail!(PrefixOob, "LAZY-OOB");
        }
        if !M::secure_monotonic_check(&sec, &sp_raw) {
            fail!(SecureMonotonic, "SEC-MONOTONIC");
        }
        if let Ok((_, msg)) = &sp_raw
            && let Err(e) = M::verify_framing_parity_parsed(buf, msg, &sec)
        {
            fail!(Framing, "FRAMING-DIFF {e}");
        }
        if let Some(seed) = resume_seed
            && let Err(e) = M::verify_resume(buf, seed, &sp_raw, &sec)
        {
            fail!(Resume, "RESUME-DIFF {e}");
        }
        (ok, sp_raw.ok().map(|(_, m)| m), sec_ok)
    }
    pub fn run_http_message_oracle<M: HttpMessageOracle>(buf: &[u8], resume_seed: Option<usize>, stop_on_first: bool, on_fail: impl FnMut(HttpOracleFailure, String)) -> bool {
        run_http_message_oracle_raw::<M>(buf, resume_seed, stop_on_first, on_fail).0
    }
    pub fn check_monotonic_secure<M: HttpMessageOracle>(raw: &[u8]) -> (bool, bool) {
        let sec = M::parse_secure_raw(raw);
        let accepted = M::secure_info(&sec.0, &sec.1).is_some();
        let mono_ok = !accepted || M::secure_monotonic_check(&sec, &M::parse_span_raw(raw));
        (accepted, mono_ok)
    }
    pub(super) fn verify_http_message_oracle<M: HttpMessageOracle>(buf: &[u8]) -> Result<(), String> {
        let mut err = None;
        run_http_message_oracle_raw::<M>(buf, Some(buf.len()), true, |_, msg| err = Some(msg));
        err.map_or(Ok(()), Err)
    }
    pub(super) fn verify_request_oracle_and_validate_headers(buf: &[u8]) -> Result<(), String> {
        let mut err = None;
        let (_, req, _) = run_http_message_oracle_raw::<RequestOracle>(buf, Some(buf.len()), true, |_, msg| err = Some(msg));
        if let Some(e) = err {
            return Err(e);
        }
        verify_validate_headers_secure_with(buf, req.as_ref())
    }
    fn verify_validate_headers_secure_with(data: &[u8], parsed_req: Option<&SpanReq>) -> Result<(), String> {
        use marbhttp_header_secure::{validate_method, validate_preparsed_request_headers, validate_preparsed_response_headers, validate_request_headers_strict, validate_response_headers, Header, Span};
        let cfg = SecureConfig::default();
        if let Some(req) = parsed_req {
            let (mres, h) = (validate_method(data, req.method, &cfg), req.headers_slice());
            let r = validate_request_headers_strict(data, h, &cfg, Some(req.path), req.version, Some(req.method));
            ceq("req validate parity", &r, &validate_preparsed_request_headers(data, h, &cfg, Some(req.path), req.version, Some(req.method)))?;
            ensure!(mres.is_ok() || r.is_err(), "validate_method rejected but strict accepted");
            if let Ok(m) = r {
                ensure!(
                    m.host.is_none_or(|sp| (sp.off + sp.len) as usize <= data.len())
                        && m.upgrade.is_none_or(|sp| (sp.off + sp.len) as usize <= data.len())
                        && m.content_length.is_none_or(|cl| cl <= cfg.max_content_length),
                    "req meta bounds"
                );
            }
        } else {
            let mut resp = SpanResp::default();
            if span::parse_response(data, &mut resp).is_ok() {
                let h = resp.headers_slice();
                let r = validate_response_headers(data, h, &cfg, resp.version, Some(resp.code));
                ceq("resp validate parity", &r, &validate_preparsed_response_headers(data, h, &cfg, resp.version, Some(resp.code)))?;
                if let Ok(m) = r {
                    ensure!(m.content_length.is_none_or(|cl| cl <= cfg.max_content_length), "resp meta bounds");
                }
            }
        }
        if let Some((&f, rest)) = data.split_first() {
            let mut fcfg = SecureConfig::default()
                .with_strict_no_underscores(f & 1 == 0)
                .with_allow_te_list(f & 2 != 0)
                .with_strict_crlf(f & 4 == 0)
                .with_allow_any_method(f & 8 != 0)
                .with_allow_spaces_after_header_name_in_responses(f & 16 != 0)
                .with_allow_relaxed_header_values(f & 32 != 0);
            if f & 64 != 0 {
                fcfg = fcfg.with_max_headers(8).with_max_value(64);
            }
            let (mut s1, mut s2, mut cur) = (SpanReq::default(), SpanReq::default(), ParseCursor::default());
            let (one, res) = (
                span::parse_request_secure(rest, &mut s1, &fcfg),
                drive_res(rest.len(), f as usize, Ok(SecureStatus::Partial), |k| span::parse_request_secure_resume(&rest[..k], &mut s2, &mut cur, &fcfg), |r| matches!(r, Ok(SecureStatus::Partial))),
            );
            ceq("flagged sec req resume", &one, &res)?;
            if matches!(one, Ok(SecureStatus::Complete(_))) {
                ceq("flagged sec req headers", &(s1.count, s1.headers_slice()), &(s2.count, s2.headers_slice()))?;
            }
        }
        if data.len() >= 4 {
            let mut raw = [Header { name: Span { off: 0, len: 0 }, value: Span { off: 0, len: 0 } }; 16];
            let mut raw_n = 0usize;
            for c in data.as_chunks::<4>().0.iter().take(16) {
                let (no, vo) = ((c[0] as usize) % data.len(), (c[2] as usize) % data.len());
                raw[raw_n] = Header { name: Span { off: no as u32, len: ((c[1] as usize) % (data.len() - no + 1)) as u32 }, value: Span { off: vo as u32, len: ((c[3] as usize) % (data.len() - vo + 1)) as u32 } };
                raw_n += 1;
            }
            let raw = &raw[..raw_n];
            if let Ok(m) = validate_request_headers_strict(data, raw, &cfg, None, data[0] & 1, None) {
                ensure!(
                    m.host.is_none_or(|sp| (sp.off + sp.len) as usize <= data.len())
                        && m.upgrade.is_none_or(|sp| (sp.off + sp.len) as usize <= data.len())
                        && m.content_length.is_none_or(|cl| cl <= cfg.max_content_length),
                    "raw req meta bounds"
                );
            }
            if let Ok(m) = validate_response_headers(data, raw, &cfg, data[0] & 1, Some(100 + ((data[1] as u16) % 500))) {
                ensure!(m.content_length.is_none_or(|cl| cl <= cfg.max_content_length), "raw resp meta bounds");
            }
        }
        Ok(())
    }
    fn ref_chunk_ext(buf: &[u8], mut i: usize, max_ext: usize) -> Result<usize, ReferenceChunkedVerdict> {
        use ReferenceChunkedVerdict::{Incomplete, Invalid};
        let n = buf.len();
        if i >= n {
            return Err(Incomplete);
        } else if matches!(buf[i], b'\r' | b'\n') {
            return Ok(i);
        }
        if matches!(buf[i], b' ' | b'\t') {
            let end = n.min(i.saturating_add(max_ext));
            while i < end && matches!(buf[i], b' ' | b'\t') {
                i += 1;
            }
            if i >= n {
                return Err(Incomplete);
            }
        }
        if buf[i] != b';' {
            return Err(Invalid);
        }
        let (lim, mut pos) = (n.min((i + 1).saturating_add(max_ext)), i);
        let next_b = |p: usize| {
            if p < lim {
                Ok(buf[p])
            } else if p >= n {
                Err(Incomplete)
            } else {
                Err(Invalid)
            }
        };
        let scan = |p: &mut usize, pred: fn(u8) -> bool| -> Result<bool, ReferenceChunkedVerdict> {
            let st = *p;
            while *p < lim && pred(buf[*p]) {
                *p += 1;
            }
            if *p >= lim && *p < n && pred(buf[*p]) {
                return Err(Invalid);
            }
            Ok(*p > st)
        };
        let (bws, tok) = (
            |p: &mut usize| scan(p, |c| matches!(c, b' ' | b'\t')),
            |p: &mut usize| -> Result<(), ReferenceChunkedVerdict> {
                if scan(p, super::is_tchar)? {
                    Ok(())
                } else {
                    next_b(*p)?;
                    Err(Invalid)
                }
            },
        );
        loop {
            pos += 1;
            bws(&mut pos)?;
            tok(&mut pos)?;
            let mut had = bws(&mut pos)?;
            if (if pos < n && matches!(buf[pos], b'\r' | b'\n') { buf[pos] } else { next_b(pos)? }) == b'=' {
                pos += 1;
                bws(&mut pos)?;
                if next_b(pos)? == b'"' {
                    pos += 1;
                    loop {
                        let q = next_b(pos)?;
                        pos += 1;
                        if q == b'"' {
                            break;
                        }
                        let c = if q == b'\\' {
                            let e = next_b(pos)?;
                            pos += 1;
                            e
                        } else {
                            q
                        };
                        if !(c == b'\t' || (0x20..0x7f).contains(&c) || c >= 0x80) {
                            return Err(Invalid);
                        }
                    }
                } else {
                    tok(&mut pos)?;
                }
                had = bws(&mut pos)?;
            }
            match *buf.get(pos).ok_or(Incomplete)? {
                b';' if pos < lim => continue,
                b'\r' | b'\n' if !had => return Ok(pos),
                _ => return Err(Invalid),
            }
        }
    }
    fn reference_decode_chunked(buf: &[u8], cfg: &BodyConfig) -> ReferenceChunkedVerdict {
        use ReferenceChunkedVerdict::{Complete, Incomplete, Invalid};
        macro_rules! chk {
            ($c:expr, $e:expr) => {
                if !($c) {
                    return Err($e);
                }
            };
        }
        let eol = |p: usize| match (buf.get(p), buf.get(p + 1)) {
            (None, _) | (Some(b'\r'), None) => Err(Incomplete),
            (Some(b'\r'), Some(b'\n')) => Ok(p + 2),
            (Some(b'\n'), _) if !cfg.strict_crlf => Ok(p + 1),
            _ => Err(Invalid),
        };
        let find_eol = |s: usize, max: usize| match buf[s..].iter().position(|&b| b == b'\r' || b == b'\n') {
            Some(r) if r <= max => Ok(s + r),
            Some(_) => Err(Invalid),
            None => Err(if buf.len() - s > max { Invalid } else { Incomplete }),
        };
        (|| -> Result<ChunkedOutcome, ReferenceChunkedVerdict> {
            let (mut pos, mut body, mut tot) = (0usize, Vec::new(), 0u64);
            loop {
                chk!(pos < buf.len(), Incomplete);
                let (mut sz, mut dig) = (0u64, 0usize);
                while let Some(v) = buf.get(pos).and_then(|&b| (b as char).to_digit(16)) {
                    (dig, pos) = (dig + 1, pos + 1);
                    chk!(dig <= 16, Invalid);
                    sz = sz.checked_mul(16).and_then(|s| s.checked_add(u64::from(v))).ok_or(Invalid)?;
                }
                chk!(dig > 0, Invalid);
                pos = eol(ref_chunk_ext(buf, pos, cfg.max_extension)?)?;
                if sz == 0 {
                    let (ts, mut tc) = (pos, 0);
                    loop {
                        match buf.get(pos) {
                            None => return Err(Incomplete),
                            Some(b'\r' | b'\n') => return Ok(ChunkedOutcome { body, trailers: buf[ts..pos].to_vec(), consumed: eol(pos)? }),
                            Some(_) => {}
                        }
                        let le = find_eol(pos, cfg.max_trailer_line)?;
                        tc += 1;
                        chk!(tc <= cfg.max_trailers && matches!(buf[pos..le].iter().position(|&b| b == b':'), Some(c) if c > 0), Invalid);
                        pos = eol(le)?;
                    }
                }
                tot = tot.checked_add(sz).filter(|&t| t <= cfg.max_body).ok_or(Invalid)?;
                let n = usize::try_from(sz).map_err(|_| Invalid)?;
                chk!(buf.len() - pos >= n, Incomplete);
                body.extend_from_slice(&buf[pos..pos + n]);
                pos = eol(pos + n)?;
            }
        })()
        .map_or_else(|v| v, Complete)
    }
    fn run_step_c<D, E>(
        mut d: D, buf: &[u8], cap: usize, inc: E, ovh: E, mut step: impl for<'a> FnMut(&mut D, &'a [u8]) -> Result<Step<'a>, E>, mut eof: impl FnMut(&mut D) -> Result<(), E>,
    ) -> Result<ChunkedOutcome, E> {
        let (mut pos, mut av, mut body) = (0, cap.min(buf.len()), Vec::new());
        for _ in 0..buf.len().saturating_mul(4) + 64 {
            match step(&mut d, &buf[pos..av])? {
                Step::Data { data, consumed } => {
                    body.extend_from_slice(data);
                    pos += consumed;
                }
                Step::End { trailers, consumed } => {
                    let t = trailers.to_vec();
                    eof(&mut d)?;
                    return Ok(ChunkedOutcome { body, trailers: t, consumed: pos + consumed });
                }
                Step::Incomplete { consumed } => {
                    pos += consumed;
                    if av < buf.len() {
                        av = (av + cap).min(buf.len());
                    } else if consumed == 0 || pos >= buf.len() {
                        return Err(inc);
                    }
                }
            }
        }
        Err(ovh)
    }
    fn run_ip<D, E>(mut d: D, buf: &[u8], win: usize, inc: E, mut step: impl FnMut(&mut D, &mut [u8]) -> Result<InPlaceStep, E>, mut eof: impl FnMut(&mut D) -> Result<(), E>) -> Result<ChunkedOutcome, E> {
        let (mut body, mut wire, mut inp, mut tc) = (Vec::new(), Vec::new(), 0, 0);
        loop {
            let tk = (buf.len() - inp).min(win);
            wire.extend_from_slice(&buf[inp..inp + tk]);
            inp += tk;
            match step(&mut d, &mut wire)? {
                InPlaceStep::Incomplete { written, consumed } => {
                    body.extend_from_slice(&wire[..written]);
                    wire.drain(..consumed);
                    tc += consumed;
                    if inp >= buf.len() && tk == 0 {
                        return Err(inc);
                    }
                }
                InPlaceStep::End { written, consumed, trailers_start: ts, trailers_end: te } => {
                    body.extend_from_slice(&wire[..written]);
                    let trailers = wire[ts..te].to_vec();
                    eof(&mut d)?;
                    return Ok(ChunkedOutcome { body, trailers, consumed: tc + consumed });
                }
            }
        }
    }
    pub(super) fn verify_chunked_parity(buf: &[u8]) -> Result<(), String> {
        verify_chunked_parity_verdict(buf).map(|_| ())
    }
    pub fn verify_chunked_parity_verdict(buf: &[u8]) -> Result<bool, String> {
        let (cfg, scfg, full) = (BodyConfig::default(), SecureBodyConfig::default(), buf.len().max(1));
        let ext_cs = [
            (
                "hp",
                match httparse::parse_chunk_size(buf) {
                    Ok(httparse::Status::Complete(x)) => Some(x),
                    _ => None,
                },
            ),
            (
                "nx",
                match ntex_httparse::parse_chunk_size(buf) {
                    Ok(ntex_httparse::Status::Complete(x)) => Some(x),
                    _ => None,
                },
            ),
        ];
        let cs_rej = |c: usize| {
            let l = &buf[..c.min(buf.len())];
            !l.ends_with(b"\r\n")
                || l.contains(&b';')
                || (l.len() >= 3 && matches!(l[l.len() - 3], b' ' | b'\t'))
                || l.iter().take_while(|b| b.is_ascii_hexdigit()).count() > 16
                || l.first().is_some_and(|b| !b.is_ascii_hexdigit())
        };
        match parse_chunk_size_line(buf, 0, &cfg) {
            Ok((ms, mc)) => {
                ensure!(mc > 0 && mc <= buf.len(), "bad cs: {mc}");
                for (tag, res) in ext_cs {
                    if let Some((c, s)) = res {
                        ceq(&format!("cs {tag}"), &(ms, mc), &(s, c))?;
                    }
                }
            }
            Err(err) => {
                for (tag, res) in ext_cs {
                    if let Some((c, s)) = res {
                        ensure!(cs_rej(c), "two-way cs {tag} accepted ({s}, {c}) but marb rejected {err:?}");
                    }
                }
            }
        }
        let ((eager, ip), u, ips) = (
            eager_ip!(buf, cfg, decode_chunked_with_trailers, decode_chunked_in_place),
            BodyDecoder::new(Framing::Chunked, cfg).and_then(|d| step_c!(d, buf, full, BodyError)),
            run_ip(InPlaceChunkedDecoder::new(cfg), buf, 5, BodyError::Incomplete, |d, w| d.step(w), |d| d.finish_eof()),
        );
        [("pull", step_c!(ChunkedDecoder::new(cfg), buf, full, BodyError)), ("trickle", step_c!(ChunkedDecoder::new(cfg), buf, 7, BodyError)), ("unified", u), ("in_place", ip), ("ip_stream", ips)]
            .iter()
            .try_for_each(|(l, o)| ceq(l, &eager, o))?;
        let rv = reference_decode_chunked(buf, &cfg);
        match (&eager, &rv) {
            (Ok(m), ReferenceChunkedVerdict::Complete(r)) => {
                ceq("chunked vs ref", m, r)?;
                for t in marbhttp_body::TrailerIter::new(&m.trailers, cfg) {
                    ensure!(!dbg_ctx("TrailerIter", t)?.name.is_empty(), "TrailerIter empty name");
                }
            }
            (Err(BodyError::Incomplete), ReferenceChunkedVerdict::Incomplete) => {}
            (Err(e), ReferenceChunkedVerdict::Invalid) if *e != BodyError::Incomplete => {}
            (Ok(_), _) => return Err(format!("marb accepted ref-rejected: {eager:?} vs {rv:?}")),
            (Err(_), ReferenceChunkedVerdict::Complete(_)) => return Err(format!("marb rejected ref-valid: {eager:?} vs {rv:?}")),
            _ => return Err(format!("chunked error-variant mismatch: {eager:?} vs {rv:?}")),
        }
        let ((se, sip), sips, su) = (
            eager_ip!(buf, scfg, decode_secure_chunked_with_trailers, decode_secure_chunked_in_place),
            run_ip(SecureInPlaceChunkedDecoder::new(scfg), buf, 5, SecureBodyError::Incomplete, |d, w| d.step(w), |d| d.finish_eof()),
            SecureBodyDecoder::new(SecureFraming::Chunked, scfg).and_then(|d| step_c!(d, buf, full, SecureBodyError)),
        );
        [
            ("sec_pull", step_c!(SecureChunkedDecoder::new(scfg), buf, full, SecureBodyError)),
            ("sec_trickle", step_c!(SecureChunkedDecoder::new(scfg), buf, 7, SecureBodyError)),
            ("sec_uni", su),
            ("sec_ip", sip),
            ("sec_ip_s", sips),
        ]
        .iter()
        .try_for_each(|(l, o)| ceq(l, &se, o))?;
        let sec_ok = se.is_ok();
        if let Ok(ok) = se {
            ensure!(matches!(&eager, Ok(n) if *n == ok), "sec > norm");
            if !ok.trailers.is_empty() {
                let tight = ok.trailers.len().saturating_sub(1);
                ensure!(
                    decode_chunked_with_trailers(buf, &cfg.with_max_total_trailer_bytes(tight), |_| {}).is_err() && decode_secure_chunked_with_trailers(buf, &scfg.with_max_total_trailer_bytes(tight), |_| {}).is_err(),
                    "total trailer budget"
                );
                let tnames: Vec<&[u8]> = marbhttp_body::TrailerIter::new(&ok.trailers, scfg).map(|t| dbg_ctx("sec TrailerIter", t).map(|x| x.name)).collect::<Result<_, _>>()?;
                let allow = marbhttp_body_secure::TrailerAllowlist::from_slice(&tnames);
                if !allow.is_overflowed() {
                    dbg_ctx("allowlist validate", marbhttp_body_secure::validate_trailers_with_allowlist(&ok.trailers, &scfg, &allow))?;
                    let mut ab = Vec::new();
                    let ad = dbg_ctx("allowlist decode", scfg.with_trailer_allowlist(&allow).decode_chunked_with_trailers(buf, |s| ab.extend_from_slice(s)))?;
                    ceq("allowlist decode parity", &(ab.as_slice(), ad.consumed, ad.trailers), &(ok.body.as_slice(), ok.consumed, ok.trailers.as_slice()))?;
                }
                let empty_al = marbhttp_body_secure::TrailerAllowlist::empty();
                ensure!(
                    marbhttp_body_secure::validate_trailers_with_allowlist(&ok.trailers, &scfg, &empty_al).is_err() && scfg.with_trailer_allowlist(&empty_al).decode_chunked_with_trailers(buf, |_| {}).is_err(),
                    "empty TrailerAllowlist accepted non-empty trailers"
                );
            }
        }
        if let Ok(al) = marbhttp_body_secure::parse_trailer_header(buf) {
            ensure!(!al.is_overflowed(), "parse_trailer_header returned overflowed allowlist");
            ensure!(!al.contains(b"content-length") && !al.contains(b"transfer-encoding") && !al.contains(b"host"), "TrailerAllowlist accepted forbidden trailer");
            for tok in buf.split(|&b| b == b',').map(trim_ows).filter(|t| !t.is_empty()) {
                ensure!(al.contains(tok), "TrailerAllowlist missing parsed token");
            }
        }
        Ok(sec_ok)
    }
    pub(super) fn verify_range_parity(input: &[u8]) -> Result<(), String> {
        use marbhttp_header::range::{
            parse_byte_ranges_into, parse_content_range, parse_if_range, parse_range_header, resolve_byte_ranges, resolve_byte_ranges_coalesced, ByteRangeSpec, ContentRange, IfRange, RangeError, ResolvedByteRange,
        };
        let (mut specs, iter_res) = ([ByteRangeSpec::From(0); 32], parse_range_header(input).and_then(|it| it.collect::<Result<Vec<_>, _>>()));
        let (slice_res, canon) = (parse_byte_ranges_into(input, &mut specs), |s: &str, c: usize| {
            s.trim() == s && !s.contains('\t') && !s.contains(" ,") && !s.contains(" -") && !s.contains("- ") && c <= 100 && s.split(|c: char| !c.is_ascii_digit()).all(|d| d.len() <= 30)
        });
        match (&slice_res, &iter_res) {
            (Ok(n), Ok(v)) => {
                ceq("range iter vs slice", &specs[..*n], &v[..])?;
                let (mut res10k, mut rn10k) = ([ResolvedByteRange { start: 0, end: 0 }; 32], 0usize);
                for &elen in &[0u64, 1, 100, 10_000] {
                    let (mut res, mut coal) = ([ResolvedByteRange { start: 0, end: 0 }; 32], [ResolvedByteRange { start: 0, end: 0 }; 32]);
                    let rn = dbg_ctx("resolve", resolve_byte_ranges(&specs[..*n], elen, &mut res))?;
                    ensure!((elen > 0 || rn == 0) && res[..rn].iter().all(|&r| elen > 0 && r.start <= r.end && r.end < elen && r.len() == r.end - r.start + 1 && !r.is_empty()), "bad resolved range for {elen}");
                    let (cn, mut exp_coal) = (dbg_ctx("coalesce", resolve_byte_ranges_coalesced(&specs[..*n], elen, 32, &mut coal))?, res);
                    let exp_cn = marbhttp_header::range::coalesce_byte_ranges(&mut exp_coal[..rn]);
                    ensure!(cn <= rn && coal[..cn].windows(2).all(|w| w[0].end + 1 < w[1].start), "bad coalesced");
                    ceq("coalesced parity", &coal[..cn], &exp_coal[..exp_cn])?;
                    if elen == 10_000 {
                        (res10k, rn10k) = (res, rn);
                    }
                }
                if let Ok(s) = std::str::from_utf8(input) {
                    let ours: Vec<(u64, u64)> = res10k[..rn10k].iter().map(|r| (r.start, r.end)).collect();
                    match http_range_header::parse_range_header(s) {
                        Ok(hr) => match hr.validate(10_000) {
                            Ok(vr) => ceq("range vs hrh", &ours, &vr.iter().map(|r| (*r.start(), *r.end())).collect::<Vec<_>>())?,
                            Err(e) => ensure!(rn10k == 0 || rn10k < *n || ours.iter().enumerate().any(|(i, a)| ours[i + 1..].iter().any(|b| a.0 <= b.1 && b.0 <= a.1)), "range validate mismatch: {ours:?} vs {e:?}"),
                        },
                        Err(e) => ensure!(!canon(s, *n), "range parse mismatch: {v:?} vs {e:?}"),
                    }
                }
            }
            (Err(RangeError::TooManyRanges), Ok(v)) => ensure!(v.len() > specs.len(), "spurious TooManyRanges"),
            (Err(e), Err(_)) => {
                if let Ok(s) = std::str::from_utf8(input)
                    && let Ok(vr) = http_range_header::parse_range_header(s).and_then(|hr| hr.validate(10_000))
                {
                    ensure!(*e == RangeError::Overflow || (*e == RangeError::InvalidSyntax && s.get(6..).is_some_and(|r| r.split(',').any(|p| p.trim().is_empty()))), "range reject mismatch: {e:?} vs {vr:?}");
                }
            }
            (a, b) => return Err(format!("range slice vs iter mismatch: {a:?} vs {b:?}")),
        }
        if let Ok(cr) = parse_content_range(input) {
            if let ContentRange::Bytes { start, end, complete_len } = cr {
                ensure!(start <= end && complete_len.is_none_or(|l| end < l), "bad ContentRange: {cr:?}");
            }
            let mut fbuf = [0u8; 96];
            let s = cr.format_into(&mut fbuf).ok_or("ContentRange format_into")?;
            ceq("cr display", s, &cr.to_string())?;
            ceq("cr rt", &parse_content_range(s.as_bytes()), &Ok(cr))?;
        }
        if let Ok(ir) = parse_if_range(input) {
            match ir {
                IfRange::EntityTag(b) => ensure!(!dbg(marbhttp_header::cond::parse_etag(b))?.weak, "weak IfRange"),
                IfRange::HttpDate(b) => _ = dbg(marbhttp_header::cond::parse_http_date(b))?,
            }
        }
        Ok(())
    }
    pub(super) fn verify_uri_invariants(input: &[u8]) -> Result<(), String> {
        verify_uri_invariants_verdict(input).map(|_| ())
    }
    pub fn verify_uri_invariants_verdict(input: &[u8]) -> Result<bool, String> {
        use marbhttp_header::uri::{parse_authority_bytes, parse_path_and_query, parse_target_bytes, parse_target_with_browser, TargetForm};
        use marbhttp_header_secure::{uri as sec_uri, Span};
        let mut strict_ok = false;
        if let Ok(len) = u32::try_from(input.len()) {
            let (sp, strict) = (Span { off: 0, len }, parse_target_bytes(input));
            strict_ok = strict.is_ok();
            let (browser, pq) = (parse_target_with_browser(input, sp, true), parse_path_and_query(input, sp));
            ceq("uri target fast vs sec", &strict, &sec_uri::parse_target_bytes(input))?;
            ceq("uri browser fast vs sec", &browser, &sec_uri::parse_target_with_browser(input, sp, true))?;
            ceq("uri pq fast vs sec", &pq, &sec_uri::parse_path_and_query(input, sp))?;
            if let Ok(t) = strict {
                ceq("uri browser monotonic", &browser, &Ok(t))?;
                let ok = match t.form() {
                    TargetForm::Origin => t.scheme_slice(input).is_none() && t.authority().is_none() && t.path_slice(input).is_some_and(|p| p.starts_with(b"/")),
                    TargetForm::Absolute => t.scheme_slice(input).is_some_and(|s| !s.is_empty()) && t.authority().is_some(),
                    TargetForm::Authority => t.authority().is_some() && t.path_slice(input).is_none(),
                    TargetForm::Asterisk => input == b"*" && t.authority().is_none() && t.path_slice(input).is_none(),
                };
                ensure!(ok && t.authority().is_none_or(|a| !a.host_unbracketed(input).is_empty()), "bad target form/host");
                if let Some(q) = t.query_slice(input) {
                    ensure!(t.query_pairs(input).all(|(k, v)| k.len() + v.len() <= q.len()), "bad query pair len");
                }
            } else if let Ok(bt) = browser {
                ensure!(bt.query_slice(input).is_none_or(|q| bt.query_pairs(input).all(|(k, v)| k.len() + v.len() <= q.len())), "bad browser query pair len");
            }
            if let Ok(pq) = pq {
                ensure!(!input.is_empty() && pq.query_slice(input).map_or_else(|| pq.path_slice(input) == input, |q| pq.path_slice(input).len() + 1 + q.len() == input.len()), "bad pq");
                ensure!(pq.query_slice(input).is_none_or(|q| pq.query_pairs(input).all(|(k, v)| k.len() + v.len() <= q.len())), "bad pq query pair len");
            }
        }
        let auth = parse_authority_bytes(input);
        ceq("uri auth fast vs sec", &auth, &sec_uri::parse_authority_bytes(input))?;
        if let Ok(a) = auth {
            ensure!(!a.host_slice(input).is_empty() && !a.host_unbracketed(input).is_empty(), "empty auth host");
        }
        let (mut s1, mut s2) = ([0u8; 256], [0u8; 256]);
        let (mut v1, mut v2);
        let (b1, b2): (&mut [u8], &mut [u8]) = if input.len() <= 256 {
            (&mut s1[..input.len()], &mut s2[..input.len()])
        } else {
            v1 = vec![0u8; input.len()];
            v2 = vec![0u8; input.len()];
            (&mut v1, &mut v2)
        };
        {
            let (nf, ns, nc) = (marbhttp_header::uri::normalize_path(input, b1), sec_uri::normalize_path_slice(input, b2), sec_uri::normalize_path_cow(input));
            check_res_parity("normalize_path sec vs cow", ns.as_ref(), nc.as_ref(), |s, c| cbytes("norm sec vs cow", s, c.as_ref()))?;
            let check_id = if input.starts_with(b"/") {
                check_res_parity("normalize_path parity", nf.as_ref(), ns.as_ref(), |f, s| cbytes("norm fast vs sec", f.as_bytes(), s))?;
                true
            } else {
                ensure!(nf.is_err(), "normalize_path accepted non-leading-slash path");
                false
            };
            if check_id && let Ok(s) = ns {
                ensure!(matches!(marbhttp_header::uri::normalize_path(s, b1), Ok(marbhttp_header::uri::NormalizedPath::Borrowed(b)) if b == s), "normalize_path not idempotent");
            }
        }
        check_res_parity("percent_decode parity", marbhttp_header::uri::percent_decode(input, b1), sec_uri::percent_decode_slice(input, b2), |f, s| {
            cbytes("pct_dec fast vs sec", f.as_bytes(), s)?;
            ensure!(!s.contains(&0), "pct_dec emitted NUL");
            Ok(())
        })?;
        let mut pe_vec = Vec::new();
        for set in [sec_uri::EncodeSet::Unreserved, sec_uri::EncodeSet::PathSegment, sec_uri::EncodeSet::Path, sec_uri::EncodeSet::Query, sec_uri::EncodeSet::Userinfo] {
            pe_vec.clear();
            let pe_dec = dbg_ctx("percent_encode", sec_uri::percent_encode(input, set, &mut pe_vec))?;
            let pe_cow = sec_uri::percent_encode_cow(input, set);
            ceq("percent_encoded_len", &sec_uri::percent_encoded_len(input, set), &pe_cow.len())?;
            match pe_dec {
                sec_uri::Decoded::Borrowed(b) => {
                    cbytes("percent_encode borrowed vs cow", b, pe_cow.as_ref())?;
                    ensure!(pe_vec.is_empty(), "percent_encode borrowed wrote to sink");
                }
                sec_uri::Decoded::Written(n) => {
                    ceq("percent_encode written len", &n, &pe_vec.len())?;
                    cbytes("percent_encode written vs cow", &pe_vec, pe_cow.as_ref())?;
                }
            }
        }
        check_res_parity("form_decode slice vs cow", sec_uri::form_decode_slice(input, b1), sec_uri::form_decode_cow(input), |s, c| {
            cbytes("form_decode slice vs cow", s, c.as_ref())?;
            ensure!(!s.contains(&0), "form_decode emitted NUL");
            Ok(())
        })?;
        if let Ok(built) = sec_uri::UriBuilder::new().path(input).build_vec() {
            ensure!(sec_uri::parse_target_bytes(&built).is_ok(), "UriBuilder path output failed parse_target_bytes");
        }
        if let Ok(built) = sec_uri::UriBuilder::new().scheme(b"https").host(input).path(b"/").build_vec() {
            ensure!(sec_uri::parse_target_bytes(&built).is_ok(), "UriBuilder host output failed parse_target_bytes");
        }
        let base = b"https://api.example.com:8443/a/b/c?x=1";
        let res_need = base.len() + input.len() + 64;
        let mut res_stack = [0u8; 384];
        let mut res_heap;
        let res_buf: &mut [u8] = if res_need <= res_stack.len() {
            &mut res_stack[..res_need]
        } else {
            res_heap = vec![0u8; res_need];
            &mut res_heap
        };
        check_res_parity("resolve_reference slice vs vec", sec_uri::resolve_reference_slice(base, input, res_buf), sec_uri::resolve_reference_vec(base, input), |s, v| {
            cbytes("resolve_reference slice vs vec", s, &v)?;
            let mut sink_out = Vec::new();
            let rn = dbg_ctx("resolve_reference", sec_uri::resolve_reference(base, input, &mut sink_out))?;
            ceq("resolve_reference len", &rn, &sink_out.len())?;
            cbytes("resolve_reference vs vec", &sink_out, &v)?;
            ensure!(!v.is_empty() && v.len() <= base.len() + input.len() + 4, "resolve_reference output bounds");
            if v.starts_with(b"https://") && !v.contains(&b'#') {
                ensure!(sec_uri::parse_target_bytes(&v).is_ok(), "resolve_reference https output failed parse_target_bytes");
            }
            Ok(())
        })?;
        Ok(strict_ok)
    }
    fn run_close<D, E: std::fmt::Debug>(
        mut d: D, buf: &[u8], split: usize, mut step: impl for<'a> FnMut(&mut D, &'a [u8]) -> Result<Step<'a>, E>, finish: impl FnOnce(&mut D) -> Result<(), E>,
    ) -> Result<Vec<u8>, String> {
        let (mut p, mut out) = (0, Vec::with_capacity(buf.len()));
        while p < buf.len() {
            if let Step::Data { data, consumed } = dbg(step(&mut d, &buf[p..(p + split).min(buf.len())]))? {
                out.extend_from_slice(data);
                p += consumed;
            } else {
                break;
            }
        }
        dbg(finish(&mut d))?;
        Ok(out)
    }
    fn check_slice_sink<E: std::fmt::Debug>(ctx: &str, expected: &[u8], f: impl Fn(&mut marbhttp_header_secure::SliceSink<'_>) -> Result<usize, E>) -> Result<(), String> {
        let mut stack = [0u8; 256];
        let mut heap;
        let buf: &mut [u8] = if expected.len() <= stack.len() {
            &mut stack[..expected.len()]
        } else {
            heap = vec![0u8; expected.len()];
            &mut heap
        };
        let mut sink = marbhttp_header_secure::SliceSink::new(buf);
        ceq(&format!("{ctx} sink len"), &dbg_ctx(&format!("{ctx} sink"), f(&mut sink))?, &expected.len())?;
        cbytes(&format!("{ctx} sink"), sink.as_slice(), expected)?;
        if !expected.is_empty() {
            let short = &mut buf[..expected.len() - 1];
            ensure!(f(&mut marbhttp_header_secure::SliceSink::new(short)).is_err(), "{ctx} sink no overflow");
        }
        Ok(())
    }
    fn check_res_parity<A: std::fmt::Debug, B: std::fmt::Debug, E1: std::fmt::Debug, E2: std::fmt::Debug>(
        ctx: &str, a: Result<A, E1>, b: Result<B, E2>, on_ok: impl FnOnce(A, B) -> Result<(), String>,
    ) -> Result<(), String> {
        match (a, b) {
            (Ok(x), Ok(y)) => on_ok(x, y),
            (Err(_), Err(_)) => Ok(()),
            (a, b) => Err(format!("{ctx}: {a:?} vs {b:?}")),
        }
    }
    fn check_sink_enc<E: std::fmt::Debug>(ctx: &str, enc_v: impl FnOnce(&mut Vec<u8>) -> Result<usize, E>, enc_s: impl Fn(&mut marbhttp_header_secure::SliceSink<'_>) -> Result<usize, E>) -> Result<Vec<u8>, String> {
        let mut w = Vec::new();
        dbg_ctx(ctx, enc_v(&mut w))?;
        check_slice_sink(ctx, &w, enc_s)?;
        Ok(w)
    }
    fn check_sink_rt<E: std::fmt::Debug>(
        ctx: &str, enc_v: impl FnOnce(&mut Vec<u8>) -> Result<usize, E>, enc_s: impl Fn(&mut marbhttp_header_secure::SliceSink<'_>) -> Result<usize, E>, check: impl FnOnce(&[u8]) -> Result<(), String>,
    ) -> Result<(), String> {
        let w = check_sink_enc(ctx, enc_v, enc_s)?;
        check(&w)
    }
    fn check_idempotent<E: std::fmt::Debug>(lbl: &str, enc1: impl FnOnce(&mut Vec<u8>) -> Result<usize, E>, re_enc: impl FnOnce(&[u8], &mut Vec<u8>) -> Result<(), String>) -> Result<(), String> {
        let (mut v, mut v2) = (Vec::new(), Vec::new());
        dbg_ctx(&format!("{lbl} enc"), enc1(&mut v))?;
        re_enc(&v, &mut v2)?;
        cbytes(&format!("{lbl} idempotent"), &v2, &v)
    }
    fn check_h1_head_enc<E: std::fmt::Debug>(
        lbl: &str, enc_v: impl FnOnce(&mut Vec<u8>) -> Result<usize, E>, enc_s: impl Fn(&mut marbhttp_header_secure::SliceSink<'_>) -> Result<usize, E>, ok: impl FnOnce(&[u8]) -> bool,
    ) -> Result<(), String> {
        let mut w = Vec::new();
        if let Ok(rn) = enc_v(&mut w) {
            ceq(&format!("{lbl} len"), &rn, &w.len())?;
            check_slice_sink(lbl, &w, enc_s)?;
            ensure!(ok(&w), "{lbl} rt failed");
        }
        Ok(())
    }
    pub(super) fn verify_cond_invariants(input: &[u8]) -> Result<(), String> {
        use marbhttp_header::{
            cond::{
                evaluate_preconditions, if_match, if_modified_since, if_none_match, if_range, if_unmodified_since, parse_age, parse_cache_control, parse_etag, parse_etag_list, parse_http_date, parse_retry_after,
                parse_vary, CacheControl, PreconditionResult, Preconditions, Vary,
            },
            media::{parse_accept, parse_accept_encoding, parse_accept_language, parse_content_encoding, parse_media_type, parse_qvalue, ContentEncoding},
            Method,
        };
        use marbhttp_header_secure::{
            content_disposition::{parse_content_disposition, ContentDisposition},
            cookie::{parse_cookies, parse_set_cookie},
        };
        let (d, e, c, ae, mt, sck) = (parse_http_date(input), parse_etag(input), parse_cache_control(input), parse_accept_encoding(input), parse_media_type(input), parse_set_cookie(input));
        if let Ok(age) = parse_age(input) {
            ceq("age rt", &parse_age(age.to_string().as_bytes()), &Ok(age))?;
        }
        if let Ok(rv) = parse_retry_after(input) {
            let mut rbuf = [0u8; 32];
            let rs = rv.format_into(&mut rbuf).ok_or("retry_after format_into")?;
            ceq("retry_after display", rs, &rv.to_string())?;
            ceq("retry_after rt", &parse_retry_after(rs.as_bytes()), &Ok(rv))?;
        }
        if let Some(q) = parse_qvalue(input) {
            ensure!(q <= 1000, "parse_qvalue > 1000");
        }
        if let Ok(lang) = parse_accept_language(input) {
            for lr in lang.iter().take(32) {
                ensure!(!lr.tag.is_empty() && lr.q <= 1000, "LanguageRange invariant");
            }
            let offered: &[&[u8]] = &[b"en-US", b"en", b"fr", b"ar"];
            if let Some(chosen) = lang.negotiate(offered) {
                ensure!(offered.contains(&chosen) && lang.quality(chosen) > 0, "AcceptLanguage negotiate invariant");
            }
        }
        fn chk_fmt_list<T: std::fmt::Display>(lbl: &str, input: &[u8], val: &T, fmt: impl FnOnce(&T, &mut [u8]) -> Option<usize>, check: impl FnOnce(&[u8]) -> Result<(), String>) -> Result<(), String> {
            let mut buf = vec![0u8; input.len().saturating_mul(2) + 8];
            let n = fmt(val, &mut buf).ok_or_else(|| format!("{lbl} format_into"))?;
            cbytes(&format!("{lbl} display"), &buf[..n], val.to_string().as_bytes())?;
            check(&buf[..n])
        }
        if let Ok(enc) = parse_content_encoding(input) {
            chk_fmt_list("ce", input, &enc, ContentEncoding::format_into, |b| {
                let rt = dbg_ctx("ce rt", ContentEncoding::parse(b))?;
                ensure!(enc.iter().all(|t| !t.is_empty() && enc.contains(t) && rt.contains(t)), "ce token missing");
                Ok(())
            })?;
        }
        if let Ok(dt) = d {
            let (mut s28, mut s29) = ([0u8; 28], [0u8; 29]);
            ensure!(dt.format_into(&mut s28).is_none(), "short date buf");
            let fs = dt.format_into(&mut s29).ok_or("date fmt")?;
            ceq("date display", fs, &dt.to_string())?;
            let rt = dbg_ctx("date rt", parse_http_date(fs.as_bytes()))?;
            ceq("date rt", &(rt, rt.to_unix_secs()), &(dt, dt.to_unix_secs()))?;
            ceq("date precond self", &(if_modified_since(input, dt), if_unmodified_since(input, dt), if_range(input, None, Some(dt))), &(Ok(false), Ok(true), Ok(true)))?;
            let pre = Preconditions { if_modified_since: Some(input), if_unmodified_since: Some(input), if_range: Some(input), has_range: true, ..Preconditions::default() };
            ceq(
                "eval precond date",
                &(evaluate_preconditions(Method::Get, &pre, None, Some(dt)), evaluate_preconditions(Method::Put, &pre, None, Some(dt))),
                &(Ok(PreconditionResult::NotModified), Ok(PreconditionResult::Proceed)),
            )?;
        }
        if let Ok(et) = e {
            ensure!(et.weak_eq(&et) && et.strong_eq(&et) == !et.weak, "etag eq");
            ceq("etag list", &parse_etag_list(input).collect::<Result<Vec<_>, _>>(), &Ok(vec![et]))?;
            ceq("if_match", &(if_match(input, Some(&et)), if_none_match(input, Some(&et)), if_match(b"*", Some(&et)), if_none_match(b"*", Some(&et))), &(Ok(!et.weak), Ok(false), Ok(true), Ok(false)))?;
            let pre = Preconditions { if_match: Some(input), if_none_match: Some(input), if_range: Some(input), has_range: true, ..Preconditions::default() };
            let exp_get = if et.weak { PreconditionResult::PreconditionFailed } else { PreconditionResult::NotModified };
            ceq(
                "eval precond etag",
                &(evaluate_preconditions(Method::Get, &pre, Some(&et), None), evaluate_preconditions(Method::Head, &pre, Some(&et), None), evaluate_preconditions(Method::Put, &pre, Some(&et), None)),
                &(Ok(exp_get), Ok(exp_get), Ok(PreconditionResult::PreconditionFailed)),
            )?;
        } else {
            for et in parse_etag_list(input).take(16).flatten() {
                ensure!(et.weak_eq(&et) && et.strong_eq(&et) == !et.weak, "etag list eq");
            }
        }
        ensure!(!matches!(if_match(input, None), Ok(true)) && !matches!(if_none_match(input, None), Ok(false)), "if_* None");
        if let Ok(vary) = parse_vary(input) {
            chk_fmt_list("vary", input, &vary, Vary::format_into, |b| {
                let rt = dbg_ctx("vary rt", Vary::parse(b))?;
                ceq("vary is_any", &vary.is_any(), &rt.is_any())?;
                ensure!(vary.iter().all(|f| !f.is_empty() && vary.contains(f) && rt.contains(f)), "vary field missing");
                ensure!(!vary.is_any() || (vary.contains(b"X-Anything") && vary.iter().next().is_none()), "vary any invariant");
                Ok(())
            })?;
        }
        if let Ok(a) = parse_accept(input) {
            for mr in a.iter().take(32) {
                ensure!(!mr.ty.is_empty() && !mr.subtype.is_empty() && mr.q <= 1000 && mr.params().all(|(k, v)| !k.is_empty() && v.len() <= input.len()), "MediaRange invariant");
                ensure!((mr.specificity() >> 8) <= 2, "MediaRange specificity");
            }
            let offered: &[&[u8]] = &[b"application/json", b"text/html", b"text/plain"];
            if let Some(chosen) = a.negotiate(offered) {
                ensure!(offered.contains(&chosen) && a.quality(chosen) > 0, "Accept negotiate invariant");
            }
        }
        if let Ok(cc) = c {
            let (mut m1, mut m2) = (cc, CacheControl::default());
            m1.merge(cc);
            m2.merge(cc);
            ceq("cc merge", &(m1, m2), &(cc, cc))?;
        }
        {
            use marbhttp_header::cache::{vary_matches, CacheOptions, CachePolicy, CacheRequest, CacheResponse};
            let req = CacheRequest::new(b"GET", b"https://example.com/resource", &[(b"accept-encoding", b"gzip")]);
            let resp_hdrs = [(b"cache-control".as_slice(), input), (b"vary".as_slice(), b"accept-encoding".as_slice()), (b"etag".as_slice(), b"\"v1\"".as_slice())];
            let resp = CacheResponse::new(200, &resp_hdrs);
            let pol = CachePolicy::with_options(&req, &resp, CacheOptions::shared(), 1_700_000_000, 1_700_000_001);
            if pol.is_storable() {
                ensure!(pol.matches_request(&req), "CachePolicy storable must match originating request");
            }
            let _ = pol.satisfies_without_revalidation(&req, 1_700_000_010);
            let _ = pol.revalidation_headers();
            let _ = vary_matches(&[input], &[(b"accept-encoding", b"gzip")], &[(b"accept-encoding", b"gzip")]);
        }
        if let Ok(a) = ae {
            let mut m = a;
            m.merge(a);
            ceq("ae merge", &m, &a)?;
        }
        if let Ok(m) = mt {
            ensure!(
                !m.ty.is_empty() && !m.subtype.is_empty() && m.is_type(m.ty, m.subtype) && m.charset().is_none_or(|cs| cs.len() <= input.len()) && m.boundary().is_none_or(|bd| bd.len() <= input.len()),
                "mt invariant"
            );
        }
        if let Ok(sc) = sck {
            ensure!(!sc.name.is_empty(), "set-cookie empty name");
        }
        for pair in parse_cookies(input).take(16).flatten() {
            ensure!(!pair.0.is_empty(), "cookie empty name");
        }
        if let Ok(cd) = parse_content_disposition(input) {
            ensure!(!cd.kind.as_bytes().is_empty(), "cd empty kind");
            let mut ubuf = Vec::new();
            let unesc = dbg_ctx("cd unescape_filename", cd.unescape_filename(&mut ubuf))?;
            ensure!(unesc.is_some() == cd.filename.is_some() && unesc.unwrap_or(0) == ubuf.len(), "cd unescape len");
            let mut enc = Vec::new();
            if let Ok(en) = cd.encode(&mut enc) {
                ceq("cd enc len", &en, &enc.len())?;
                check_slice_sink("cd enc", &enc, |s| cd.encode(s))?;
                let rt = dbg_ctx("cd rt", ContentDisposition::parse(&enc))?;
                ceq("cd rt kind/name/ext", &(rt.kind, rt.name, rt.filename_ext), &(cd.kind, cd.name, cd.filename_ext))?;
            }
        }
        verify_ext_headers_invariants(input)
    }
    fn verify_ext_headers_invariants(input: &[u8]) -> Result<(), String> {
        use marbhttp_header_secure::{auth, browser_sec, cors, forwarded, parse_hsts, sfv, websocket, ExtensiblePriority};
        if let Ok(h) = parse_hsts(input) {
            let w = check_sink_enc("hsts", |w| h.encode(w), |s| h.encode(s))?;
            let mut fbuf = [0u8; 64];
            let fn_ = h.format_into(&mut fbuf).ok_or("hsts format_into")?;
            cbytes("hsts fmt vs enc", &fbuf[..fn_], &w)?;
            cbytes("hsts display", h.to_string().as_bytes(), &w)?;
            ceq("hsts rt", &parse_hsts(&w), &Ok(h))?;
        }
        if let Ok(o) = cors::parse_origin(input) {
            check_sink_rt("origin", |w| o.encode(w), |s| o.encode(s), |w| ceq("origin rt", &cors::parse_origin(w), &Ok(o)))?;
        }
        if let Ok(ao) = cors::parse_allow_origin(input) {
            check_sink_rt("acao", |w| ao.encode(w), |s| ao.encode(s), |w| ceq("acao rt", &cors::parse_allow_origin(w), &Ok(ao)))?;
        }
        if let Ok(c) = cors::parse_allow_credentials(input) {
            ensure!(c, "acac must be true");
            let mut w = Vec::new();
            dbg(cors::encode_allow_credentials(c, &mut w))?;
            cbytes("acac", &w, b"true")?;
        }
        if let Ok(ma) = cors::parse_max_age(input) {
            check_sink_rt("max_age", |w| cors::encode_max_age(ma, w), |s| cors::encode_max_age(ma, s), |w| ceq("max_age rt", &cors::parse_max_age(w), &Ok(ma)))?;
        }
        if let Ok(m) = cors::parse_request_method(input) {
            let mut w = Vec::new();
            dbg(m.encode(&mut w))?;
            ceq("cors method rt", &cors::parse_request_method(&w), &Ok(m))?;
        }
        fn chk_cors_list<E: std::fmt::Debug>(
            lbl: &str, all_ok: bool, enc_v: impl FnOnce(&mut Vec<u8>) -> Result<usize, E>, enc_s: impl Fn(&mut marbhttp_header_secure::SliceSink<'_>) -> Result<usize, E>,
            check_rt: impl FnOnce(&[u8]) -> Result<(), String>,
        ) -> Result<Vec<u8>, String> {
            ensure!(all_ok, "{lbl} contains/allows");
            let w = check_sink_enc(lbl, enc_v, enc_s)?;
            check_rt(&w)?;
            Ok(w)
        }
        if let Ok(ms) = cors::parse_allow_methods(input) {
            let mlist: Vec<_> = ms.iter().collect();
            let w =
                chk_cors_list("cors methods", mlist.iter().all(|&m| ms.allows(m)), |v| ms.encode(v), |s| ms.encode(s), |b| ceq("cors methods rt", &mlist, &dbg(cors::parse_allow_methods(b))?.iter().collect::<Vec<_>>()))?;
            if !mlist.is_empty() {
                cbytes("cors encode_allow_methods vs enc", &check_sink_enc("cors encode_allow_methods", |v| cors::encode_allow_methods(&mlist, v), |s| cors::encode_allow_methods(&mlist, s))?, &w)?;
            }
        }
        if let Ok(rh) = cors::parse_request_headers(input) {
            let hlist: Vec<_> = rh.iter().collect();
            let w = chk_cors_list("cors rh", hlist.iter().all(|&h| rh.contains(h)), |v| rh.encode(v), |s| rh.encode(s), |b| ceq("cors rh rt", &hlist, &dbg(cors::parse_request_headers(b))?.iter().collect::<Vec<_>>()))?;
            if !hlist.is_empty() {
                cbytes("cors encode_header_names vs enc", &check_sink_enc("cors encode_header_names", |v| cors::encode_header_names(&hlist, v), |s| cors::encode_header_names(&hlist, s))?, &w)?;
            }
        }
        if let Ok(ah) = cors::parse_allow_headers(input) {
            let hlist: Vec<_> = ah.iter().collect();
            chk_cors_list("cors ah", hlist.iter().all(|&h| ah.allows(h)), |v| ah.encode(v), |s| ah.encode(s), |b| ceq("cors ah rt", &hlist, &dbg(cors::parse_allow_headers(b))?.iter().collect::<Vec<_>>()))?;
        }
        if let Ok(els) = forwarded::parse_forwarded(input).collect::<Result<Vec<_>, _>>() {
            for el in &els {
                check_sink_rt("fwd", |w| el.encode(w), |s| el.encode(s), |w| ceq("fwd rt", &forwarded::ForwardedElement::parse(w), &Ok(*el)))?;
            }
            if els.len() == 1 {
                ceq("fwd single", &forwarded::ForwardedElement::parse(input), &Ok(els[0]))?;
            }
        }
        check_res_parity("xff parity", forwarded::parse_x_forwarded_for(input).collect::<Result<Vec<_>, _>>(), forwarded::resolve_x_forwarded_for_client(input, 0), |ips, last| {
            ceq("xff last", &ips.last().copied(), &last)
        })?;
        if let Ok(p) = forwarded::parse_x_forwarded_proto(input) {
            let mut w = Vec::new();
            dbg(forwarded::encode_x_forwarded_proto(p, &mut w))?;
            cbytes("xfp", &w, p)?;
        }
        if let Ok(h) = forwarded::parse_x_forwarded_host(input) {
            ensure!(!h.host_slice(input).is_empty(), "xfh host");
        }
        if let Ok(hops) = forwarded::parse_via(input).collect::<Result<Vec<_>, _>>() {
            for hop in &hops {
                check_sink_rt("via", |w| hop.encode(w), |s| hop.encode(s), |w| ceq("via rt", &forwarded::ViaHop::parse(w), &Ok(*hop)))?;
            }
        }
        if let Ok(cred) = auth::parse_authorization(input) {
            ensure!(format!("{cred:?}").contains("<redacted>"), "auth Debug must redact");
            match cred {
                auth::Credentials::Basic(b64) => {
                    let mut dec = vec![0u8; b64.len() + 4];
                    if let Ok(bc) = auth::decode_basic_into(b64, &mut dec) {
                        let enc = check_sink_enc("basic", |w| auth::encode_basic(bc.user_id, bc.password, w), |s| auth::encode_basic(bc.user_id, bc.password, s))?;
                        let Ok(auth::Credentials::Basic(rt_b64)) = auth::parse_authorization(&enc) else {
                            return Err("basic rt parse".into());
                        };
                        let mut dec2 = vec![0u8; rt_b64.len() + 4];
                        let bc2 = dbg(auth::decode_basic_into(rt_b64, &mut dec2))?;
                        ceq("basic rt", &(bc.user_id, bc.password), &(bc2.user_id, bc2.password))?;
                    }
                }
                auth::Credentials::Bearer(tok) => {
                    check_sink_rt("bearer", |w| auth::encode_bearer(tok, w), |s| auth::encode_bearer(tok, s), |w| ceq("bearer rt", &auth::parse_authorization(w), &Ok(auth::Credentials::Bearer(tok))))?
                }
                auth::Credentials::Digest(it) | auth::Credentials::Other { payload: auth::AuthPayload::Params(it), .. } => {
                    for p in it {
                        dbg_ctx("auth param", p)?;
                    }
                }
                auth::Credentials::Other { .. } => {}
            }
        }
        for ch in auth::parse_challenges(input).take(16).flatten() {
            let w = check_sink_enc("ch enc", |w| ch.encode(w), |s| ch.encode(s))?;
            ensure!(auth::parse_challenges(&w).next().is_some_and(|r| r.is_ok()), "ch enc rt parse failed");
            match ch.payload {
                auth::AuthPayload::Token68(tok) => {
                    cbytes("ch tok68 vs enc", &check_sink_enc("ch tok68", |w| auth::encode_challenge_token68(ch.scheme, tok, w), |s| auth::encode_challenge_token68(ch.scheme, tok, s))?, &w)?;
                }
                auth::AuthPayload::Params(it) => {
                    let (mut params, mut unesc) = (Vec::new(), Vec::new());
                    for p in it.take(16) {
                        let p = dbg_ctx("ch param", p)?;
                        let mut uv = Vec::new();
                        if p.unescape_value(&mut uv).is_ok() {
                            unesc.push((p.name, uv));
                        }
                        params.push(p);
                    }
                    if !params.is_empty() {
                        let w2 = check_sink_enc("ch params", |w| auth::encode_challenge_params(ch.scheme, &params, w), |s| auth::encode_challenge_params(ch.scheme, &params, s))?;
                        if params.len() < 16 {
                            cbytes("ch params vs enc", &w2, &w)?;
                        }
                    }
                    if !unesc.is_empty() {
                        let pairs: Vec<(&[u8], &[u8])> = unesc.iter().map(|(k, v)| (*k, v.as_slice())).collect();
                        let w3 = check_sink_enc("ch encode", |w| auth::encode_challenge(ch.scheme, &pairs, w), |s| auth::encode_challenge(ch.scheme, &pairs, s))?;
                        ensure!(auth::parse_challenges(&w3).next().is_some_and(|r| r.is_ok()), "encode_challenge rt parse failed");
                    }
                }
                auth::AuthPayload::Empty => {}
            }
        }
        let (ep, h2p, h3p) = (ExtensiblePriority::parse(input), marbhttp_h2::StreamPriority::try_parse(input), marbhttp_h3::H3Priority::parse(input));
        ceq("prio h2/h3 parity", &(ep.map(|p| (p.urgency, p.incremental)), h2p.map(|p| (p.urgency, p.incremental))), &(h3p.map(|p| (p.urgency, p.incremental)), h3p.map(|p| (p.urgency, p.incremental))))?;
        if let Some(p) = ep {
            check_sink_rt("prio", |w| p.encode(w), |s| p.encode(s), |w| ceq("prio rt", &ExtensiblePriority::parse(w), &Some(p)))?;
        }
        if let Ok(it) = sfv::parse_item(input) {
            let mut u = Vec::new();
            let norm = match it.bare {
                sfv::BareItem::String(raw) => {
                    dbg_ctx("sfv unesc", sfv::unescape_string(raw, &mut u))?;
                    sfv::Item { bare: sfv::BareItem::String(&u), params: it.params }
                }
                _ => it,
            };
            let chk_sfv_bare = |lbl: &str, w: &[u8]| ceq(lbl, &sfv::parse_item(w).map(|x| x.bare), &Ok(it.bare));
            check_sink_rt("sfv item", |w| norm.encode(w), |s| norm.encode(s), |w| chk_sfv_bare("sfv item rt", w))?;
            check_sink_rt("sfv encode_parsed", |w| it.encode_parsed(w), |s| it.encode_parsed(s), |w| chk_sfv_bare("sfv encode_parsed rt", w))?;
            check_sink_rt("sfv encode_item", |w| sfv::encode_item(norm.bare, &[], w), |s| sfv::encode_item(norm.bare, &[], s), |w| chk_sfv_bare("sfv encode_item rt", w))?;
        }
        for m in sfv::parse_list(input).take(16).flatten() {
            if let sfv::ListMember::InnerList(il) = m {
                let mut w = Vec::new();
                dbg_ctx("sfv inner list enc", il.encode(&mut w))?;
                ensure!(!w.is_empty(), "sfv inner list");
            }
        }
        for (k, _) in sfv::parse_dict(input).take(16).flatten() {
            ensure!(!k.is_empty(), "sfv dict empty key");
        }
        macro_rules! chk_parse_rt {
            ($lbl:literal, $ty:ty) => {{
                let parsed = <$ty>::parse(input).ok();
                if let Some(v) = parsed {
                    check_sink_rt($lbl, |w| v.encode(w), |s| v.encode(s), |w| ceq(concat!($lbl, " rt"), &<$ty>::parse(w), &Ok(v)))?;
                }
                parsed
            }};
        }
        macro_rules! chk_idempotent_rt {
            ($lbl:literal, $parse:path) => {
                if let Ok(v) = $parse(input) {
                    check_idempotent($lbl, |out| v.encode(out), |out, out2| dbg_ctx(concat!($lbl, " enc2"), dbg_ctx(concat!($lbl, " rt"), $parse(out))?.encode(out2)).map(|_| ()))?;
                }
            };
        }
        if let Ok(up) = websocket::Upgrade::parse(input) {
            check_idempotent(
                "ws upgrade",
                |v| up.encode(v),
                |v, v2| {
                    let up2 = dbg_ctx("ws upgrade rt", websocket::Upgrade::parse(v))?;
                    dbg_ctx("ws upgrade enc2", up2.encode(v2))?;
                    ceq("ws upgrade has_ws", &up2.contains_websocket(), &up.contains_websocket())
                },
            )?;
        }
        if let Some(key) = chk_parse_rt!("ws key", websocket::SecWebSocketKey) {
            let acc = websocket::SecWebSocketAccept::from_key(key);
            check_sink_rt("ws accept from_key", |w| acc.encode(w), |s| acc.encode(s), |w| ceq("ws accept from_key rt", &websocket::SecWebSocketAccept::parse(w), &Ok(acc)))?;
        }
        chk_parse_rt!("ws accept", websocket::SecWebSocketAccept);
        if let Some(ver) = chk_parse_rt!("ws version", websocket::SecWebSocketVersion) {
            ceq("ws version v13", &ver.as_u8(), &13)?;
        }
        if let Ok(proto) = websocket::SecWebSocketProtocol::parse(input) {
            check_idempotent(
                "ws proto",
                |v| proto.encode(v),
                |v, v2| {
                    let proto2 = dbg_ctx("ws proto rt", websocket::SecWebSocketProtocol::parse(v))?;
                    dbg_ctx("ws proto enc2", proto2.encode(v2))?;
                    ensure!(proto.iter().take(16).all(|p| proto.contains(p) && proto2.contains(p)), "ws proto contains");
                    Ok(())
                },
            )?;
        }
        chk_idempotent_rt!("ws ext", websocket::SecWebSocketExtensions::parse);
        let sf_site = chk_parse_rt!("sec-fetch-site", browser_sec::SecFetchSite);
        let sf_mode = chk_parse_rt!("sec-fetch-mode", browser_sec::SecFetchMode);
        let sf_dest = chk_parse_rt!("sec-fetch-dest", browser_sec::SecFetchDest);
        chk_parse_rt!("sec-fetch-user", browser_sec::SecFetchUser);
        chk_parse_rt!("coop", browser_sec::CrossOriginOpenerPolicy);
        chk_parse_rt!("coep", browser_sec::CrossOriginEmbedderPolicy);
        chk_parse_rt!("corp", browser_sec::CrossOriginResourcePolicy);
        chk_parse_rt!("xcto", browser_sec::XContentTypeOptions);
        chk_parse_rt!("xfo", browser_sec::XFrameOptions);
        chk_parse_rt!("referrer-policy", browser_sec::ReferrerPolicy);
        chk_parse_rt!("origin-agent-cluster", browser_sec::OriginAgentCluster);
        chk_parse_rt!("x-dns-prefetch-control", browser_sec::XDnsPrefetchControl);
        chk_parse_rt!("x-permitted-cross-domain-policies", browser_sec::XPermittedCrossDomainPolicies);
        chk_parse_rt!("clear-site-data", browser_sec::ClearSiteData);
        chk_idempotent_rt!("permissions-policy", browser_sec::PermissionsPolicy::parse);
        {
            use marbhttp_header_secure::cookie::{CookieJar, CookieJarLimits, CookieRequestContext};
            let mut jar = CookieJar::with_seed_and_limits(0x5eed, CookieJarLimits::default().with_max_cookies(16).with_max_per_domain(8));
            let _ = jar.store_raw(input, b"api.example.com", b"/v1/items", true, 1_700_000_000);
            let chips_ctx = CookieRequestContext::CROSS_SITE_SUBRESOURCE.with_partition_key(b"https://top.example");
            let _ = jar.store_raw_in_context(input, b"example.com", b"/", true, 1_700_000_000, chips_ctx);
            ensure!(jar.len() <= 16, "CookieJar exceeded max_total_cookies");
            let mut hdr_out = Vec::new();
            let n = dbg_ctx("CookieJar write_cookie_header", jar.write_cookie_header(b"api.example.com", b"/v1/items", true, 1_700_000_000, &mut hdr_out))?;
            ceq("CookieJar write len", &n, &hdr_out.len())?;
            let _ = jar.purge_expired(1_700_000_100);
        }
        let dec = browser_sec::evaluate_fetch_metadata(sf_site, sf_mode, sf_dest, input.first().is_some_and(|&b| b & 1 != 0));
        if matches!(sf_site, None | Some(browser_sec::SecFetchSite::SameOrigin | browser_sec::SecFetchSite::SameSite | browser_sec::SecFetchSite::None)) {
            ceq("fetch_metadata safe allow", &dec, &browser_sec::FetchMetadataDecision::Allow)?;
        }
        chk_idempotent_rt!("link", marbhttp_header_secure::link::Link::parse);
        chk_idempotent_rt!("cookie header", marbhttp_header_secure::cookie::Cookie::parse);
        chk_idempotent_rt!("cors expose", cors::parse_expose_headers);
        if let Ok(cc) = marbhttp_header_secure::cdn_cache::CdnCacheControl::parse(input)
            && cc != marbhttp_header_secure::cdn_cache::CdnCacheControl::new()
        {
            check_sink_rt("cdn-cache-control", |w| cc.encode(w), |s| cc.encode(s), |w| ceq("cdn-cache-control rt", &marbhttp_header_secure::cdn_cache::CdnCacheControl::parse(w), &Ok(cc)))?;
        }
        for entry in marbhttp_header_secure::cdn_cache::parse_cache_status(input).take(16).flatten() {
            let _ = (entry.hit, entry.ttl, entry.fwd, entry.fwd_status, entry.stored);
        }
        chk_idempotent_rt!("baggage", marbhttp_header_secure::baggage::Baggage::parse);
        chk_parse_rt!("traceparent", marbhttp_header_secure::trace_context::Traceparent);
        chk_idempotent_rt!("tracestate", marbhttp_header_secure::trace_context::Tracestate::parse);
        if let Ok(cd) = marbhttp_header_secure::digest::ContentDigest::parse(input) {
            ensure!(cd.iter().take(16).all(|e| !e.algorithm.is_empty()), "ContentDigest empty algorithm");
        }
        if let Ok(want) = marbhttp_header_secure::digest::WantContentDigest::parse(input) {
            ensure!(want.iter().take(16).all(|p| !p.algorithm.is_empty() && p.weight <= 10), "WantContentDigest invariant");
        }
        if let Ok(orig) = marbhttp_header_secure::redirect::parse_uri_origin(input) {
            ensure!(!orig.scheme.is_empty() && !orig.host.is_empty() && marbhttp_header_secure::redirect::same_origin(input, input) == Ok(true), "redirect origin invariant");
        }
        {
            static CORS_POLICY: std::sync::OnceLock<cors::CorsPolicy<'static>> = std::sync::OnceLock::new();
            let policy = CORS_POLICY.get_or_init(|| {
                let mut methods = cors::CorsMethodMask::EMPTY;
                methods.insert(cors::CorsMethod::Get);
                methods.insert(cors::CorsMethod::Post);
                cors::CorsPolicy::new(cors::CorsAllowedOrigins::List(&[b"https://api.example.com:8443", b"https://app.example.com"]))
                    .with_methods(methods)
                    .with_headers(&[b"content-type", b"authorization"])
                    .with_expose_headers(&[b"x-request-id"])
                    .with_credentials(true)
                    .with_max_age(600)
            });
            if let Ok(dec) = policy.evaluate_actual(Some(input)) {
                ensure!(dec.allow_credentials && dec.vary_origin && matches!(dec.allow_origin, cors::AccessControlAllowOrigin::Origin(_)), "cors actual decision invariant");
                let mut hmap = marbhttp_header_secure::HeaderMap::new();
                dbg_ctx("cors apply actual", dec.apply_to_headers(&mut hmap))?;
                ensure!(hmap.get(b"access-control-allow-origin").is_some() && hmap.get(b"access-control-expose-headers") == Some(b"x-request-id"), "cors apply actual headers");
            }
            if let Ok(dec) = policy.evaluate_preflight(Some(b"https://app.example.com"), Some(input), Some(b"content-type")) {
                ensure!(dec.max_age == Some(600) && dec.allow_credentials && dec.vary_origin, "cors preflight decision invariant");
                let mut hmap = marbhttp_header_secure::HeaderMap::new();
                dbg_ctx("cors apply preflight", dec.apply_to_headers(&mut hmap))?;
                ensure!(hmap.get(b"access-control-max-age") == Some(b"600"), "cors apply preflight headers");
            }
            if let Ok(cidr) = marbhttp_header_secure::IpCidr::parse(input) {
                match cidr {
                    marbhttp_header_secure::IpCidr::V4(v4) => ensure!(v4.prefix_len() <= 32 && v4.contains(v4.network()), "Ipv4Cidr invariant"),
                    marbhttp_header_secure::IpCidr::V6(v6) => ensure!(v6.prefix_len() <= 128 && v6.contains(v6.network()), "Ipv6Cidr invariant"),
                }
            }
            static PNA_POLICY: std::sync::OnceLock<cors::CorsPolicy<'static>> = std::sync::OnceLock::new();
            let pna_pol = PNA_POLICY.get_or_init(|| cors::CorsPolicy::new(cors::CorsAllowedOrigins::Exact(b"https://app.example.com")).with_allow_private_network(true));
            if let Ok(pna_dec) = pna_pol.evaluate_preflight_with_pna(Some(b"https://app.example.com"), Some(b"GET"), None, Some(input)) {
                ensure!(pna_dec.vary_origin, "cors pna preflight vary_origin");
                let mut ph = marbhttp_header_secure::HeaderMap::new();
                let _ = ph.append(marbhttp_header_secure::KnownHeader::Vary, b"Accept-Encoding, origin");
                dbg_ctx("cors pna apply", pna_dec.apply_to_headers(&mut ph))?;
                ensure!(ph.get_all(marbhttp_header_secure::KnownHeader::Vary).count() == 1, "cors pna vary canonical merge");
            }
        }
        Ok(())
    }
    fn verify_request_framing_parity_parsed(buf: &[u8], sreq: &SpanReq, sec: &(SpanReq, Result<SecureStatus, SecureError>)) -> Result<(), String> {
        let (f, sc) = (marbhttp_body::framing_from_request_span_headers(buf, sreq.headers_slice(), sreq.version), SecureBodyConfig::default());
        ceq(
            "req framing",
            &(&f, &f),
            &(&marbhttp_body::framing_from_span_headers(buf, sreq.headers_slice(), sreq.version, Framing::NoBody), &marbhttp_body::framing_from_request_headers(sreq.headers_iter(buf), sreq.version)),
        )?;
        if let (sr, Ok(SecureStatus::Complete(o))) = sec {
            let fo = marbhttp_body_secure::framing_from_secure_outcome(o);
            ceq("req sec framing", &fo, &marbhttp_body_secure::framing_from_secure_request_headers(sr.headers_iter(buf), sr.version, &sc))?;
            if let Ok(sf) = fo {
                ceq("req sec vs norm", &f, &Ok(sf))?;
            }
        }
        Ok(())
    }
    fn verify_response_framing_parity_parsed(buf: &[u8], sresp: &SpanResp, sec: &(SpanResp, Result<SecureResponseStatus, SecureError>)) -> Result<(), String> {
        use marbhttp_body::{framing_from_response_headers, framing_from_response_span_headers, RequestMethod};
        let sc = SecureBodyConfig::default();
        for m in [RequestMethod::Other, RequestMethod::Head, RequestMethod::Connect] {
            let f = framing_from_response_span_headers(buf, sresp.headers_slice(), sresp.version, sresp.code, m);
            ceq("resp framing pair", &f, &framing_from_response_headers(sresp.headers_iter(buf), sresp.version, sresp.code, m))?;
            if let (sr, Ok(SecureResponseStatus::Complete(o))) = sec {
                let fo = marbhttp_body_secure::framing_from_secure_response_outcome(o, m);
                ceq("resp sec framing", &fo, &marbhttp_body_secure::framing_from_secure_response_headers(sr.headers_iter(buf), sr.version, sr.code, m, &sc))?;
                if let Ok(sf) = fo {
                    ceq("resp sec vs norm", &f, &Ok(sf))?;
                }
            }
        }
        Ok(())
    }
    fn x_digest_allowlist() -> Result<&'static marbhttp_body_secure::TrailerAllowlist<'static>, String> {
        static X_DIGEST_ALLOWLIST: std::sync::OnceLock<Result<marbhttp_body_secure::TrailerAllowlist<'static>, String>> = std::sync::OnceLock::new();
        X_DIGEST_ALLOWLIST.get_or_init(|| dbg_ctx("parse_trailer_header", marbhttp_body_secure::parse_trailer_header(b"X-Digest"))).as_ref().map_err(Clone::clone)
    }
    fn feed_chunks<E>(buf: &[u8], cap: usize, ovh: E, mut on_chunk: impl FnMut(&[u8]) -> Result<(usize, bool, bool), E>) -> Result<(), E> {
        let (mut pos, mut av) = (0usize, cap.min(buf.len()));
        for _ in 0..buf.len().saturating_mul(4) + 64 {
            let (c, done, inc) = on_chunk(&buf[pos..av])?;
            pos += c;
            if done {
                return Ok(());
            } else if inc {
                if av < buf.len() {
                    av = (av + cap).min(buf.len());
                } else if c == 0 || pos >= buf.len() {
                    return Ok(());
                }
            }
        }
        Err(ovh)
    }
    fn drive_sse_with(buf: &[u8], cap: usize, mut step: impl FnMut(&[u8]) -> Result<marbhttp_body::sse::SseStep<'_>, marbhttp_body::sse::SseError>) -> Result<Vec<(u8, Vec<u8>)>, marbhttp_body::sse::SseError> {
        use marbhttp_body::sse::{SseError, SseStep as Ss};
        let mut evs = Vec::new();
        feed_chunks(buf, cap, SseError::InvalidField, |sl| {
            let (tag, bytes, consumed) = match step(sl)? {
                Ss::Data { data, consumed } => (0, data.to_vec(), consumed),
                Ss::EventType { event, consumed } => (1, event.to_vec(), consumed),
                Ss::Id { id, consumed } => (2, id.to_vec(), consumed),
                Ss::Retry { millis, consumed } => (3, millis.to_be_bytes().to_vec(), consumed),
                Ss::Comment { comment, consumed } => (4, comment.to_vec(), consumed),
                Ss::Dispatch { consumed } => (5, Vec::new(), consumed),
                Ss::Incomplete { consumed } => return Ok((consumed, false, true)),
            };
            evs.push((tag, bytes));
            Ok((consumed, false, false))
        })?;
        Ok(evs)
    }
    pub fn drive_sse(buf: &[u8], cap: usize, secure: bool) -> Result<Vec<(u8, Vec<u8>)>, marbhttp_body::sse::SseError> {
        if secure {
            let mut d = marbhttp_body_secure::sse::SecureSseDecoder::new(marbhttp_body_secure::sse::SecureSseConfig::default());
            let evs = drive_sse_with(buf, cap, |sl| d.step(sl))?;
            d.finish_eof()?;
            Ok(evs)
        } else {
            let mut d = marbhttp_body::sse::SseDecoder::new(marbhttp_body::sse::SseConfig::default());
            let evs = drive_sse_with(buf, cap, |sl| d.step(sl))?;
            d.finish_eof()?;
            Ok(evs)
        }
    }
    fn chk_codec_rt<E: marbhttp_body::codec::StreamCodec, D: marbhttp_body::codec::StreamCodec>(lbl: &str, sample: &[u8], enc: E, dec: D) -> Result<Vec<u8>, String> {
        use marbhttp_body::{
            body::{Body as _, Full},
            codec::CodecBody,
        };
        let wire = dbg_ctx(&format!("CodecBody {lbl} enc"), CodecBody::<_, _, 512>::new(Full::new(sample), enc).collect().collect())?.body;
        let out = dbg_ctx(&format!("CodecBody {lbl} dec"), CodecBody::<_, _, 512>::new(Full::new(wire.as_slice()), dec).collect().collect())?.body;
        cbytes(&format!("CodecBody {lbl} rt"), &out, sample)?;
        Ok(wire)
    }
    pub(super) fn verify_body_framing_parity(buf: &[u8]) -> Result<(), String> {
        use marbhttp_body::{decode_cl, BodyEncoder, ChunkedEncoder, ClDecoder, ClEncoder, CloseDelimitedDecoder};
        use marbhttp_body_secure::{decode_secure_cl, SecureBodyEncoder, SecureChunkedEncoder, SecureClDecoder, SecureCloseDelimitedDecoder};
        use marbhttp_header_secure::{encode_http1_request_head, encode_http1_response_head};
        let (fc, sc, n, split) = (BodyConfig::default(), SecureBodyConfig::default(), buf.len() as u64, (buf.len() / 3).max(1));
        cbytes("cl slice", dbg(decode_cl(buf, n, &fc))?, buf)?;
        cbytes("sec cl slice", dbg(decode_secure_cl(buf, n, &sc))?, buf)?;
        let o1 = dbg(run_step_c(dbg(ClDecoder::new(n, fc))?, buf, split, BodyError::Incomplete, BodyError::OverheadTooLarge, |d, s| d.step(s), |_| Ok(())))?;
        let o2 = dbg(run_step_c(dbg(SecureClDecoder::new(n, sc))?, buf, split, SecureBodyError::Incomplete, SecureBodyError::OverheadTooLarge, |d, s| d.step(s), |d| d.finish_eof()))?;
        let (a, b) =
            (dbg(step_c!(dbg(BodyDecoder::new(Framing::ContentLength(n), fc))?, buf, split, BodyError))?, dbg(step_c!(dbg(SecureBodyDecoder::new(SecureFraming::ContentLength(n), sc))?, buf, split, SecureBodyError))?);
        ceq(
            "cl/body split",
            &(o1.body.as_slice(), o1.consumed, o2.body.as_slice(), o2.consumed, a.body.as_slice(), a.consumed, b.body.as_slice(), b.consumed),
            &(buf, buf.len(), buf, buf.len(), buf, buf.len(), buf, buf.len()),
        )?;
        cbytes("close delim", &run_close(CloseDelimitedDecoder::new(fc), buf, split, |d, s| d.step(s), |d| d.finish_eof())?, buf)?;
        cbytes("sec close delim", &run_close(SecureCloseDelimitedDecoder::new(sc), buf, split, |d, s| d.step(s), |d| d.finish_eof())?, buf)?;
        if let Ok(cd) = marbhttp_body::multipart::parse_content_disposition(buf) {
            ensure!(!cd.disposition_type.is_empty(), "empty content-disposition");
        }
        fn chk_split_sec<T: PartialEq + std::fmt::Debug, E: PartialEq + std::fmt::Debug>(tag: &str, full: usize, split: usize, mut run: impl FnMut(usize, bool) -> Result<T, E>) -> Result<Result<T, E>, String> {
            let (fn_, sn, fs, ss) = (run(full, false), run(split, false), run(full, true), run(split, true));
            ceq(&format!("{tag} full vs split"), &(&fn_, &fs), &(&sn, &ss))?;
            if let Ok(sp) = ss {
                ceq(&format!("{tag} sec <= norm"), &sn, &Ok(sp))?;
            }
            Ok(sn)
        }
        let full = buf.len().max(1);
        if let Ok(ref evs) = chk_split_sec("sse", full, split, |c, s| drive_sse(buf, c, s))? {
            ensure!(evs.iter().all(|(k, _)| *k <= 5), "sse bad kind");
        }
        let fbuf = &buf[..buf.len().min(32)];
        let retry_ms = u64::from(buf.first().copied().unwrap_or(0)) * 10 + 500;
        use marbhttp_body::sse::{SseEncoder, SseError};
        use marbhttp_body_secure::sse::SecureSseEncoder;
        #[derive(Default)]
        struct BodySseScratch {
            wa: Vec<u8>,
            wb: Vec<u8>,
            sw: Vec<u8>,
            ssw: Vec<u8>,
            ew: Vec<u8>,
            sew: Vec<u8>,
        }
        thread_local! {
            static BODY_SSE_SCRATCH: std::cell::RefCell<BodySseScratch> = std::cell::RefCell::new(BodySseScratch::default());
        }
        BODY_SSE_SCRATCH.with(|cell| -> Result<(), String> {
            let mut bsc = cell.borrow_mut();
            macro_rules! chk_sse_pair {
                ($lbl:literal, $a:expr, $b:expr) => {{
                    bsc.wa.clear();
                    bsc.wb.clear();
                    let (mut ea, mut eb) = (SseEncoder::new(), SecureSseEncoder::default());
                    let (ra, rb) = (($a)(&mut ea, &mut bsc.wa), ($b)(&mut eb, &mut bsc.wb));
                    ceq(concat!("sse ", $lbl, " parity"), &ra, &rb)?;
                    if ra.is_ok() {
                        cbytes(concat!("sse ", $lbl, " wire"), &bsc.wa, &bsc.wb)?;
                    }
                }};
            }
            chk_sse_pair!("data", |e: &mut SseEncoder, w| e.data(fbuf, w), |e: &mut SecureSseEncoder, w| e.data(fbuf, w));
            chk_sse_pair!("id", |e: &mut SseEncoder, w| e.id(fbuf, w), |e: &mut SecureSseEncoder, w| e.id(fbuf, w));
            chk_sse_pair!("event", |e: &mut SseEncoder, w| e.event(fbuf, w), |e: &mut SecureSseEncoder, w| e.event(fbuf, w));
            chk_sse_pair!("retry", |e: &mut SseEncoder, w| e.retry(retry_ms, w), |e: &mut SecureSseEncoder, w| e.retry(retry_ms, w));
            chk_sse_pair!("comment", |e: &mut SseEncoder, w| e.comment(fbuf, w), |e: &mut SecureSseEncoder, w| e.comment(fbuf, w));
            bsc.sw.clear();
            bsc.ssw.clear();
            let (mut se, mut sse) = (SseEncoder::new(), SecureSseEncoder::default());
            macro_rules! enc_sse_seq {
                ($e:expr, $w:expr) => {
                    (|| -> Result<usize, SseError> { Ok($e.comment(b"hb", $w)? + $e.event(b"msg", $w)? + $e.id(b"1", $w)? + $e.retry(retry_ms, $w)? + $e.data(buf, $w)? + $e.end_event($w)?) })()
                };
            }
            dbg_ctx("sse enc", enc_sse_seq!(se, &mut bsc.sw))?;
            check_slice_sink("sse enc", &bsc.sw, |s| {
                let mut e = SseEncoder::new();
                enc_sse_seq!(e, s)
            })?;
            match enc_sse_seq!(sse, &mut bsc.ssw) {
                Ok(_) => {
                    cbytes("sse enc vs sec", &bsc.sw, &bsc.ssw)?;
                    ensure!(dbg_ctx("sec sse rt", drive_sse(&bsc.ssw, split, true))?.last().is_some_and(|(k, _)| *k == 5), "sec sse rt missing dispatch");
                }
                Err(e) => ensure!(matches!(e, SseError::LineTooLong | SseError::TooManyFields | SseError::EventTooLarge | SseError::StreamTooLarge), "unexpected sec sse enc err: {e:?}"),
            }
            {
                let ev = marbhttp_body::sse::SseEvent { event: Some(b"msg"), data: fbuf, id: Some(b"1"), retry: Some(retry_ms), comment: Some(b"hb") };
                bsc.ew.clear();
                bsc.sew.clear();
                let (mut e1, mut e2) = (SseEncoder::new(), SecureSseEncoder::default());
                let (r1, r2) = (e1.encode_event(&ev, &mut bsc.ew), e2.encode_event(&ev, &mut bsc.sew));
                if r2.is_ok() {
                    ceq("sse encode_event parity", &r1, &r2)?;
                    cbytes("sse encode_event wire", &bsc.ew, &bsc.sew)?;
                }
            }
            ensure!(dbg_ctx("sse rt", drive_sse(&bsc.sw, split, false))?.last().is_some_and(|(k, _)| *k == 5), "sse rt missing dispatch");
            fn drive_sse_events(buf: &[u8], cap: usize, secure: bool, use_into: bool) -> Result<Vec<marbhttp_body::sse::OwnedSseEvent>, marbhttp_body::sse::SseError> {
                use marbhttp_body::sse::{OwnedSseEvent, SseConfig, SseError, SseEventDecoder, SseEventStep};
                let (mut evs, mut scratch) = (Vec::new(), OwnedSseEvent::default());
                let (mut d, mut sd) =
                    ((!secure).then(|| SseEventDecoder::new(SseConfig::default())), secure.then(|| marbhttp_body_secure::sse::SecureSseEventDecoder::new(marbhttp_body_secure::sse::SecureSseConfig::default())));
                feed_chunks(buf, cap, SseError::InvalidField, |sl| {
                    if use_into {
                        let (disp, c) = if let Some(sd) = &mut sd { sd.step_into(sl, &mut scratch)? } else { d.as_mut().unwrap().step_into(sl, &mut scratch)? };
                        if disp {
                            evs.push(scratch.clone());
                        }
                        Ok((c, false, !disp))
                    } else {
                        match if let Some(sd) = &mut sd { sd.step(sl)? } else { d.as_mut().unwrap().step(sl)? } {
                            SseEventStep::Event { event, consumed } => (evs.push(event), Ok((consumed, false, false))).1,
                            SseEventStep::Incomplete { consumed } => Ok((consumed, false, true)),
                        }
                    }
                })?;
                if let Some(sd) = &mut sd {
                    sd.finish_eof()?
                } else {
                    d.as_mut().unwrap().finish_eof()?
                }
                Ok(evs)
            }
            let sse_ev_norm = chk_split_sec("sse_event", full, split, |c, s| drive_sse_events(buf, c, s, false))?;
            ceq("sse_event step vs step_into", &sse_ev_norm, &drive_sse_events(buf, split, false, true))?;
            let sse_ev_rt = dbg_ctx("sse_event rt", drive_sse_events(&bsc.sw, split, false, false))?;
            ensure!(sse_ev_rt.len() == 1 && sse_ev_rt[0].event == b"msg" && sse_ev_rt[0].last_event_id == b"1" && sse_ev_rt[0].retry == Some(retry_ms), "sse_event rt mismatch");
            Ok(())
        })?;
        fn drive_form(buf: &[u8], cap: usize, secure: bool) -> Result<HeaderPairs, marbhttp_body::form::FormError> {
            use marbhttp_body::form::{FormError, FormStep as Fs};
            macro_rules! run_form {
                ($dec:expr) => {{
                    let (mut d, mut out, mut k, mut v, mut done_end) = ($dec, Vec::new(), Vec::new(), Vec::new(), false);
                    feed_chunks(buf, cap, FormError::InvalidPercentEncoding, |sl| match d.step(sl)? {
                        Fs::Name { data, consumed } => (k.extend_from_slice(data), Ok((consumed, false, false))).1,
                        Fs::Value { data, consumed } => (v.extend_from_slice(data), Ok((consumed, false, false))).1,
                        Fs::FieldEnd { consumed } => (out.push((std::mem::take(&mut k), std::mem::take(&mut v))), Ok((consumed, false, false))).1,
                        Fs::End { consumed } => (done_end = true, Ok((consumed, true, false))).1,
                        Fs::Incomplete { consumed } => Ok((consumed, false, true)),
                    })?;
                    while !done_end {
                        match d.finish()? {
                            Fs::Name { data, .. } => k.extend_from_slice(data),
                            Fs::Value { data, .. } => v.extend_from_slice(data),
                            Fs::FieldEnd { .. } => out.push((std::mem::take(&mut k), std::mem::take(&mut v))),
                            Fs::End { .. } => break,
                            Fs::Incomplete { .. } => return Err(FormError::InvalidPercentEncoding),
                        }
                    }
                    Ok(out)
                }};
            }
            if secure {
                run_form!(marbhttp_body_secure::form::SecureFormDecoder::new(marbhttp_body_secure::form::SecureFormConfig::default()))
            } else {
                run_form!(marbhttp_body::form::FormDecoder::new(marbhttp_body::form::FormConfig::default()))
            }
        }
        let form_norm = chk_split_sec("form", full, split, |c, s| drive_form(buf, c, s))?;
        if let Ok(ref fs) = form_norm {
            let mut it_fs = Vec::new();
            for (rk, rv) in marbhttp_body::form::FormIter::new(buf) {
                let (mut dk, mut dv, mut sb) = (Vec::new(), Vec::new(), vec![0u8; rk.len().max(rv.len())]);
                dbg_ctx("form iter k", marbhttp_body::form::form_decode_into(rk, &mut dk, true))?;
                dbg_ctx("form iter v", marbhttp_body::form::form_decode_into(rv, &mut dv, true))?;
                cbytes("form_decode_slice k", dbg_ctx("form slice k", marbhttp_body::form::form_decode_slice(rk, &mut sb[..rk.len()], true))?, &dk)?;
                cbytes("form_decode_slice v", dbg_ctx("form slice v", marbhttp_body::form::form_decode_slice(rv, &mut sb[..rv.len()], true))?, &dv)?;
                it_fs.push((dk, dv));
            }
            ceq("form iter vs dec", fs, &it_fs)?;
        }
        let ((mut fw, mut sfw), (mut fe, mut sfe)) = ((Vec::new(), Vec::new()), (marbhttp_body::form::FormEncoder::new(), marbhttp_body_secure::form::SecureFormEncoder::default()));
        let fn_w = dbg_ctx("form enc", fe.field(b"k", buf, &mut fw))?;
        ceq("form encoded_len", &(fn_w, marbhttp_body::form::FormEncoder::encoded_len(b"k") + 1 + marbhttp_body::form::FormEncoder::encoded_len(buf)), &(fw.len(), fw.len()))?;
        let fn_w2 = dbg_ctx("form enc2", fe.field(b"k2", b"v2", &mut fw))?;
        ceq("form enc2 len", &(fn_w + fn_w2), &fw.len())?;
        check_slice_sink("form enc", &fw, |s| {
            let mut e = marbhttp_body::form::FormEncoder::new();
            Ok::<_, marbhttp_body::form::FormError>(e.field(b"k", buf, s)? + e.field(b"k2", b"v2", s)?)
        })?;
        let exp_form = vec![(b"k".to_vec(), buf.to_vec()), (b"k2".to_vec(), b"v2".to_vec())];
        ceq("form rt", &dbg_ctx("form rt", drive_form(&fw, split, false))?, &exp_form)?;
        if sfe.field(b"k", buf, &mut sfw).and_then(|_| sfe.field(b"k2", b"v2", &mut sfw)).is_ok() {
            cbytes("form enc vs sec", &fw, &sfw)?;
            ceq("sform rt", &dbg_ctx("sform rt", drive_form(&sfw, split, true))?, &exp_form)?;
        }
        fn drive_mp(buf: &[u8], cap: usize, secure: bool) -> Result<Vec<(HeaderPairs, Vec<u8>)>, marbhttp_body::multipart::MultipartError> {
            use marbhttp_body::multipart::{MultipartConfig, MultipartDecoder, MultipartError, MultipartStep as Ms};
            let (mut parts, mut cur_h, mut cur_b) = (Vec::new(), Vec::new(), Vec::new());
            let mut run_step = |step: Ms<'_>| match step {
                Ms::PartStart { consumed } => {
                    cur_h.clear();
                    cur_b.clear();
                    Ok((consumed, false, false))
                }
                Ms::Header { name, value, consumed } => (cur_h.push((name.to_vec(), value.to_vec())), Ok((consumed, false, false))).1,
                Ms::HeadersEnd { consumed } => Ok((consumed, false, false)),
                Ms::Body { data, consumed } => (cur_b.extend_from_slice(data), Ok((consumed, false, false))).1,
                Ms::PartEnd { consumed } => (parts.push((std::mem::take(&mut cur_h), std::mem::take(&mut cur_b))), Ok((consumed, false, false))).1,
                Ms::Done { consumed } => Ok((consumed, true, false)),
                Ms::Incomplete { consumed } => Ok((consumed, false, true)),
            };
            if secure {
                let mut sd = marbhttp_body_secure::multipart::SecureMultipartDecoder::new(b"bnd", marbhttp_body_secure::multipart::SecureMultipartConfig::default())?;
                feed_chunks(buf, cap, MultipartError::PrematureEof, |sl| run_step(sd.step(sl)?))?;
                sd.finish_eof()?;
            } else {
                let mut md = MultipartDecoder::new(b"bnd", MultipartConfig::default())?;
                feed_chunks(buf, cap, MultipartError::PrematureEof, |sl| run_step(md.step(sl)?))?;
                md.finish_eof()?;
            }
            Ok(parts)
        }
        let mp_norm = chk_split_sec("mp", full, split, |c, s| drive_mp(buf, c, s))?;
        if let Ok(ref parts) = mp_norm {
            ensure!(parts.iter().all(|(_, b)| b.len() <= buf.len()), "mp body oob");
        }
        fn drive_mp_reader<D: marbhttp_body::multipart::MultipartStreamDecoder>(buf: &[u8], dec: D) -> Result<Vec<(HeaderPairs, Vec<u8>)>, String> {
            let mut r = marbhttp_body::multipart::MultipartReader::<_, D, 64>::new(std::io::Cursor::new(buf), dec);
            let mut parts = Vec::new();
            while let Some(mut f) = r.next_field().map_err(|e| format!("{e:?}"))? {
                let hdrs = f.headers().to_vec();
                let body = f.bytes_bounded(buf.len().saturating_add(64)).map_err(|e| format!("{e:?}"))?;
                parts.push((hdrs, body));
            }
            ensure!(r.is_done(), "MultipartReader not done after None");
            Ok(parts)
        }
        let mp_r_norm = drive_mp_reader(buf, marbhttp_body::multipart::MultipartDecoder::new(b"bnd", marbhttp_body::multipart::MultipartConfig::default()).unwrap());
        let mp_r_sec = drive_mp_reader(buf, marbhttp_body_secure::multipart::SecureMultipartDecoder::new(b"bnd", marbhttp_body_secure::multipart::SecureMultipartConfig::default()).unwrap());
        match (&mp_norm, &mp_r_norm) {
            (Ok(a), Ok(b)) => ceq("MultipartReader norm parity", a, b)?,
            (Ok(_), Err(e)) if e.contains("InvalidContentDisposition") => {}
            (Err(_), Err(_)) => {}
            (a, b) => return Err(format!("MultipartReader norm parity: {a:?} vs {b:?}")),
        }
        if let Ok(ref sp) = mp_r_sec {
            ceq("SecureMultipartReader <= norm", &mp_r_norm, &Ok(sp.clone()))?;
        }
        let mp_pair = || {
            (
                marbhttp_body::multipart::MultipartEncoder::new(b"bnd").unwrap(),
                marbhttp_body_secure::multipart::SecureMultipartEncoder::new(b"bnd", marbhttp_body_secure::multipart::SecureMultipartConfig::default()).unwrap(),
            )
        };
        let ((mut mpw, mut smpw), (mut me, mut sme)) = ((Vec::new(), Vec::new()), mp_pair());
        dbg_ctx("mp enc", me.start_form_part(b"f", Some(b"a.bin"), Some(b"application/octet-stream"), [], &mut mpw).and_then(|_| me.write_body(buf, &mut mpw)).and_then(|_| me.finish(&mut mpw)))?;
        dbg_ctx("smp enc", sme.start_form_part(b"f", Some(b"a.bin"), Some(b"application/octet-stream"), [], &mut smpw).and_then(|_| sme.write_body(buf, &mut smpw)).and_then(|_| sme.finish(&mut smpw)))?;
        cbytes("mp enc vs sec", &mpw, &smpw)?;
        {
            use std::io::Write as _;
            let mut mw = dbg_ctx("MultipartWriter new", marbhttp_body::multipart::MultipartWriter::new(Vec::new(), b"bnd"))?;
            dbg_ctx("MultipartWriter write", dbg_ctx("MultipartWriter start", mw.start_form_part(b"f", Some(b"a.bin"), Some(b"application/octet-stream"), []))?.write_all(buf))?;
            cbytes("MultipartWriter vs encoder", &dbg_ctx("MultipartWriter finish", mw.finish())?, &mpw)?;
            let mut smw = marbhttp_body_secure::multipart::SecureMultipartWriter::from_encoder(Vec::new(), mp_pair().1);
            dbg_ctx("SecureMultipartWriter write", dbg_ctx("SecureMultipartWriter start", smw.start_form_part(b"f", Some(b"a.bin"), Some(b"application/octet-stream"), []))?.write_all(buf))?;
            cbytes("SecureMultipartWriter vs encoder", &dbg_ctx("SecureMultipartWriter finish", smw.finish())?, &smpw)?;
        }
        {
            type MpRes = Result<usize, marbhttp_body::multipart::MultipartError>;
            let chk_mp_start = |lbl: &str,
                                f: &dyn Fn(&mut marbhttp_body::multipart::MultipartEncoder, &mut Vec<u8>) -> MpRes,
                                g: &dyn Fn(&mut marbhttp_body_secure::multipart::SecureMultipartEncoder, &mut Vec<u8>) -> MpRes|
             -> Result<(), String> {
                let ((mut w1, mut w2), (mut m1, mut m2)) = ((Vec::new(), Vec::new()), mp_pair());
                let (r1, r2) = (f(&mut m1, &mut w1), g(&mut m2, &mut w2));
                if r2.is_ok() {
                    ceq(&format!("{lbl} parity"), &r1, &r2)?;
                    cbytes(&format!("{lbl} wire"), &w1, &w2)?;
                }
                Ok(())
            };
            chk_mp_start("mp escaped", &|m, w| m.start_form_part_escaped(b"f", Some(fbuf), None, [], w), &|m, w| m.start_form_part_escaped(b"f", Some(fbuf), None, [], w))?;
            if let Ok(utf8_fn) = std::str::from_utf8(fbuf) {
                chk_mp_start("mp utf8", &|m, w| m.start_form_part_utf8(b"f", Some(utf8_fn), None, [], w), &|m, w| m.start_form_part_utf8(b"f", Some(utf8_fn), None, [], w))?;
            }
        }
        if !buf.windows(5).any(|w| w == b"--bnd") {
            let dec_mp = dbg_ctx("mp rt", drive_mp(&mpw, split, true))?;
            ensure!(dec_mp.len() == 1 && dec_mp[0].1 == buf, "mp rt body mismatch");
            let mut mr_rt = dbg_ctx("mp reader rt", marbhttp_body::multipart::MultipartReader::<_, _, 64>::from_boundary(std::io::Cursor::new(&mpw), b"bnd", marbhttp_body::multipart::MultipartConfig::default()))?;
            let collected = dbg_ctx("mp reader collect_all", mr_rt.collect_all(buf.len().saturating_add(64)))?;
            ensure!(collected.len() == 1 && collected[0].body == buf && mr_rt.is_done(), "MultipartReader collect_all rt mismatch");
            let mut mp_dec_bnd = dbg_ctx("mp dec bnd", marbhttp_body::multipart::MultipartDecoder::new(b"bnd", marbhttp_body::multipart::MultipartConfig::default()))?;
            let bnd_parts = dbg_ctx("collect_multipart_bounded", marbhttp_body::multipart::collect_multipart_bounded(&mut mp_dec_bnd, &mpw, buf.len().saturating_add(64)))?;
            ensure!(bnd_parts.len() == 1 && bnd_parts[0].body == buf, "collect_multipart_bounded rt mismatch");
        }
        let (p0, p1) = buf.split_at(buf.len() / 2);
        macro_rules! chk_cenc {
            ($lbl:literal, $enc:expr, $dec:ident, $cfg:expr) => {{
                let (mut w, mut e, mut db) = (Vec::new(), $enc, Vec::new());
                dbg_ctx($lbl, e.write_chunk(p0, &mut w).and_then(|_| e.write_chunk(p1, &mut w)).and_then(|_| e.finish(&mut w)))?;
                check_slice_sink($lbl, &w, |s| {
                    let mut e = $enc;
                    Ok::<_, marbhttp_body::EncodeError>(e.write_chunk(p0, s)? + e.write_chunk(p1, s)? + e.finish(s)?)
                })?;
                let dc = dbg_ctx(concat!($lbl, " rt"), $dec(&w, &$cfg, |s| db.extend_from_slice(s)))?;
                ceq(concat!($lbl, " rt"), &(db.as_slice(), dc.consumed), &(buf, w.len()))?;
            }};
        }
        chk_cenc!("chunked enc", ChunkedEncoder::new(), decode_chunked_with_trailers, fc);
        chk_cenc!("sec chunked enc", SecureChunkedEncoder::new(), decode_secure_chunked_with_trailers, sc);
        let trls = [(b"x-digest".as_slice(), b"ok".as_slice()), (b"x-fuzz", &buf[..buf.len().min(32)])];
        let mut trl_ref = Vec::new();
        let trl_ref_res = marbhttp_body::encode_chunk_end_with_trailers(trls, &mut trl_ref);
        let (mut rte_step, mut rte_vec, mut step_out, mut vec_out) = (marbhttp_body::ResumableTrailerEncoder::new(&trls), marbhttp_body::ResumableTrailerEncoder::new(&trls), Vec::new(), Vec::new());
        let step_res = (|| {
            let mut tmp = [0u8; 5];
            while !rte_step.is_finished() {
                let n = rte_step.write_to(&mut tmp)?;
                step_out.extend_from_slice(&tmp[..n]);
            }
            Ok::<(), marbhttp_body::EncodeError>(())
        })();
        let vec_res = (|| {
            while let Some(fr) = rte_vec.next_vectored()? {
                fr.slices().iter().for_each(|sl| vec_out.extend_from_slice(sl));
            }
            Ok::<(), marbhttp_body::EncodeError>(())
        })();
        ceq("ResumableTrailerEncoder ok parity", &(trl_ref_res.is_ok(), step_res.is_ok(), vec_res.is_ok()), &(trl_ref_res.is_ok(), trl_ref_res.is_ok(), trl_ref_res.is_ok()))?;
        if trl_ref_res.is_ok() {
            ceq(
                "ResumableTrailerEncoder wire",
                &(step_out.as_slice(), vec_out.as_slice(), rte_step.wire_written(), rte_vec.wire_written()),
                &(trl_ref.as_slice(), trl_ref.as_slice(), trl_ref.len() as u64, trl_ref.len() as u64),
            )?;
            let mut be_rt = BodyEncoder::new(Framing::Chunked);
            let mut rt_w = Vec::new();
            dbg_ctx("be_rt write", be_rt.write(p0, &mut rt_w))?;
            let mut rte_b = dbg_ctx("be_rt resumable_trailers", be_rt.resumable_trailers(&trls))?;
            while !rte_b.is_finished() {
                dbg_ctx("rte_b step", rte_b.step(&mut rt_w))?;
            }
            let mut dec_b = Vec::new();
            let dc = dbg_ctx("rte_b dec", decode_chunked_with_trailers(&rt_w, &fc, |s| dec_b.extend_from_slice(s)))?;
            ceq("rte_b rt", &(dec_b.as_slice(), dc.consumed), &(p0, rt_w.len()))?;
        }
        {
            let mut strl_ref = Vec::new();
            let strl_res = marbhttp_body_secure::encode_chunk_end_with_trailers_config(trls, &sc, Some(&[b"x-digest", b"x-fuzz"]), &mut strl_ref);
            let mut sce = dbg_ctx("sce allowlist", SecureChunkedEncoder::new().try_with_trailer_allowlist(&[b"x-digest", b"x-fuzz"]))?;
            let mut sce_w = Vec::new();
            let sce_res = sce.finish_with_allowed_trailers(trls, &[b"x-digest", b"x-fuzz"], &mut sce_w);
            ceq("SecureChunkedEncoder allowlist ok parity", &strl_res.is_ok(), &sce_res.is_ok())?;
            if strl_res.is_ok() {
                cbytes("SecureChunkedEncoder allowlist wire", &sce_w, &strl_ref)?;
            }
        }
        let ((mut clw, mut cle), (mut bw, mut be, mut sbw, mut sbe)) = ((Vec::new(), ClEncoder::new(n)), (Vec::new(), BodyEncoder::new(Framing::Chunked), Vec::new(), SecureBodyEncoder::new(SecureFraming::Chunked)));
        dbg_ctx("cle", cle.write(buf, &mut clw).and_then(|_| cle.finish()))?;
        check_slice_sink("cl enc", &clw, |s| {
            let mut e = ClEncoder::new(n);
            let w = e.write(buf, s)?;
            e.finish()?;
            Ok::<_, marbhttp_body::EncodeError>(w)
        })?;
        cbytes("cl enc rt", &clw, buf)?;
        dbg_ctx("be", be.write(buf, &mut bw).and_then(|_| be.finish(&mut bw)).and_then(|_| sbe.write(buf, &mut sbw)).and_then(|_| sbe.finish(&mut sbw)))?;
        cbytes("body enc vs sec", &bw, &sbw)?;
        {
            let (col_fast, cons_fast) = dbg_ctx("collect_body_bounded", marbhttp_body::collect_body_bounded(Framing::Chunked, &bw, fc))?;
            let (col_sec, cons_sec) = dbg_ctx("collect_secure_body_bounded", marbhttp_body_secure::collect_secure_body_bounded(SecureFraming::Chunked, &sbw, sc))?;
            ceq("collect_body_bounded parity", &(col_fast.body.as_slice(), cons_fast, col_sec.body.as_slice(), cons_sec), &(buf, bw.len(), buf, sbw.len()))?;
        }
        {
            use marbhttp_body_secure::{CompactSecureBodyEncoder, CompactSecureBodyWriter, CompactSecureChunkedEncoder};
            use std::io::Write as _;
            let allowlist = x_digest_allowlist()?;
            let policy = sc.with_encode_allowlist(allowlist);
            let ok_trls = [(b"X-Digest".as_slice(), b"ok".as_slice())];
            let (mut ref_wire, mut cc_wire, mut cb_wire) = (Vec::new(), Vec::new(), Vec::new());
            let mut ref_enc = SecureBodyEncoder::new(SecureFraming::Chunked);
            dbg_ctx("CompactSecure ref_enc", ref_enc.write(buf, &mut ref_wire).and_then(|_| ref_enc.finish_with_trailers(ok_trls, &mut ref_wire)))?;
            let mut cc_enc = CompactSecureChunkedEncoder::with_policy(policy);
            dbg_ctx("CompactSecureChunkedEncoder", cc_enc.write_chunk(buf, &mut cc_wire).and_then(|_| cc_enc.finish_with_trailers(ok_trls, &mut cc_wire)))?;
            let mut cb_enc = CompactSecureBodyEncoder::with_policy(SecureFraming::Chunked, policy);
            dbg_ctx("CompactSecureBodyEncoder", cb_enc.write(buf, &mut cb_wire).and_then(|_| cb_enc.finish_with_trailers(ok_trls, &mut cb_wire)))?;
            let mut cb_writer = CompactSecureBodyWriter::new(Vec::new(), CompactSecureBodyEncoder::with_policy(SecureFraming::Chunked, policy));
            dbg_ctx("CompactSecureBodyWriter write", cb_writer.write_all(buf))?;
            let writer_wire = dbg_ctx("CompactSecureBodyWriter finish", cb_writer.finish_with_trailers(ok_trls))?;
            ensure!(ref_wire == cc_wire && ref_wire == cb_wire && ref_wire == writer_wire, "CompactSecure encoders diverged from SecureBodyEncoder");
            let mut decoded = Vec::new();
            let res = dbg_ctx("CompactSecure decode", decode_secure_chunked_with_trailers(&cc_wire, &sc, |c| decoded.extend_from_slice(c)))?;
            ensure!(decoded == buf && res.trailers == b"X-Digest: ok\r\n", "CompactSecure roundtrip payload/trailer mismatch");
            let mid = buf.len() / 2;
            let fuzz_trls = [(&buf[..mid], &buf[mid..])];
            let (mut w_plain, mut w_compact) = (Vec::new(), Vec::new());
            let mut plain_chk = SecureChunkedEncoder::with_config(sc);
            let mut compact_chk = CompactSecureChunkedEncoder::with_policy(sc.with_optional_encode_allowlist(None));
            let (r_plain, r_compact) = (plain_chk.finish_with_trailers(fuzz_trls, &mut w_plain), compact_chk.finish_with_trailers(fuzz_trls, &mut w_compact));
            ensure!(r_plain.is_ok() == r_compact.is_ok() && (r_plain.is_err() || w_plain == w_compact), "CompactSecureChunkedEncoder trailer verdict diverged from SecureChunkedEncoder");
        }
        let (sec_cfg, rh, sh) = (SecureConfig::default(), [(b"host" as &[u8], b"example.com" as &[u8]), (b"x-val", buf)], [(b"content-length" as &[u8], b"0" as &[u8]), (b"x-val", buf)]);
        check_h1_head_enc(
            "h1 req enc",
            |w| encode_http1_request_head(b"GET", b"/v", &rh, &sec_cfg, w),
            |s| encode_http1_request_head(b"GET", b"/v", &rh, &sec_cfg, s),
            |w| matches!(span::parse_request_secure_default(w, &mut SpanReq::default()), Ok(SecureStatus::Complete(o)) if o.consumed == w.len()),
        )?;
        check_h1_head_enc(
            "h1 resp enc",
            |w| encode_http1_response_head(200, &sh, &sec_cfg, w),
            |s| encode_http1_response_head(200, &sh, &sec_cfg, s),
            |w| matches!(span::parse_response_secure_default(w, &mut SpanResp::default()), Ok(SecureResponseStatus::Complete(o)) if o.consumed == w.len()),
        )?;
        {
            use marbhttp_body::body::{Body as _, Full};
            use marbhttp_body::codec::{
                parse_content_encoding, BrotliDecoder, BrotliEncoder, CodecBody, CompressionLevel, ContentEncodingDecoder, ContentEncodingEncoder, DeflateDecoder, DeflateEncoder, GzipDecoder, GzipEncoder,
                GzipHeaderBuilder, StreamCodec, ZlibDecoder, ZlibEncoder, ZstdDecoder, ZstdEncoder,
            };
            use marbhttp_body::multipart::MultipartBodyBuilder;
            use marbhttp_body_secure::multipart::{SecureMultipartBodyBuilder, SecureMultipartConfig, SecureMultipartDecoder};
            use marbhttp_body_secure::timeout::{BodyTimeoutConfig, BodyTimeoutError, BodyTimeoutGuard, TimeoutBody};
            use std::time::Duration;
            let sample = &buf[..buf.len().min(64)];
            let cee_gz = dbg_ctx("ContentEncodingEncoder gzip", ContentEncodingEncoder::from_token(b"gzip"))?;
            ceq("cee gzip header", &cee_gz.content_encoding_header(), &Some("gzip"))?;
            let ce_gz = dbg_ctx("ce gz hdr", ContentEncodingDecoder::from_header_with_max_depth(b"gzip", 4))?;
            let gz_wire = chk_codec_rt("ce-gzip", sample, cee_gz, ce_gz)?;
            if !sample.contains(&0) {
                let gz_hdr = GzipHeaderBuilder::new().mtime(1_700_000_000).os(3).extra(b"XY\x02\x00ok").filename(sample).comment(sample).fhcrc(true).build();
                let gz_enc = dbg_ctx("gzip meta enc", GzipEncoder::try_with_header(CompressionLevel::Fast, &gz_hdr))?;
                let gz_meta_wire = dbg_ctx("gzip meta body", CodecBody::<_, _, 512>::new(Full::new(sample), gz_enc).collect().collect())?.body;
                let mut gdec = GzipDecoder::new();
                let mut gdec_out = vec![0u8; sample.len().max(1) + 16];
                let mut gpos = 0usize;
                let mut ggot = Vec::new();
                loop {
                    let st = dbg_ctx("gzip meta dec", gdec.process(&gz_meta_wire[gpos..], &mut gdec_out, true))?;
                    gpos += st.consumed;
                    ggot.extend_from_slice(&gdec_out[..st.produced]);
                    if st.finished {
                        break;
                    }
                }
                cbytes("gzip meta payload", &ggot, sample)?;
                let parsed_hdr = gdec.header().ok_or("gzip meta header missing")?;
                ceq("gzip meta fields", &(parsed_hdr.mtime, parsed_hdr.os, parsed_hdr.fhcrc, parsed_hdr.filename.as_deref()), &(1_700_000_000, 3, true, Some(sample)))?;
            }
            let cee_def = dbg_ctx("ContentEncodingEncoder deflate", ContentEncodingEncoder::from_token(b"deflate"))?;
            ceq("cee deflate header", &cee_def.content_encoding_header(), &Some("deflate"))?;
            chk_codec_rt("ce-enc-deflate", sample, cee_def, ZlibDecoder::new())?;
            chk_codec_rt("deflate", sample, DeflateEncoder::new(), DeflateDecoder::new())?;
            chk_codec_rt("zstd-enc", sample, ZstdEncoder::new().with_checksum(true), ZstdDecoder::new())?;
            chk_codec_rt("brotli-enc", sample, BrotliEncoder::new(), BrotliDecoder::new())?;
            let zstd_wire = crate::zstd_fixtures::raw_frame(sample, true, true, 0);
            let zstd_out = dbg_ctx("CodecBody zstd dec", CodecBody::<_, _, 512>::new(Full::new(zstd_wire.as_slice()), ZstdDecoder::new()).collect().collect())?.body;
            cbytes("CodecBody zstd rt", &zstd_out, sample)?;
            let zstd_then_gz = dbg_ctx("ce zstd+gz enc", CodecBody::<_, _, 512>::new(Full::new(zstd_wire.as_slice()), GzipEncoder::new()).collect().collect())?.body;
            let ce_zstd_gz = dbg_ctx("ce zstd+gz hdr", ContentEncodingDecoder::from_header_with_max_depth(b"zstd, gzip", 4))?;
            ceq("ContentEncodingDecoder zstd+gz depth", &ce_zstd_gz.depth(), &2)?;
            let ce_zstd_gz_out = dbg_ctx("ce zstd+gz dec", CodecBody::<_, _, 512>::new(Full::new(zstd_then_gz.as_slice()), ce_zstd_gz).collect().collect())?.body;
            cbytes("ContentEncodingDecoder zstd+gzip", &ce_zstd_gz_out, sample)?;
            let cee_id = dbg_ctx("ContentEncodingEncoder identity", ContentEncodingEncoder::from_token(b"identity"))?;
            ensure!(cee_id.content_encoding_header().is_none(), "identity encoder must have no Content-Encoding header");
            let cee_id_out = dbg_ctx("cee identity enc", CodecBody::<_, _, 512>::new(Full::new(sample), cee_id).collect().collect())?.body;
            cbytes("ContentEncodingEncoder identity rt", &cee_id_out, sample)?;
            let cee_zstd = dbg_ctx("ContentEncodingEncoder zstd", ContentEncodingEncoder::from_token(b"zstd"))?;
            ceq("cee zstd header", &cee_zstd.content_encoding_header(), &Some("zstd"))?;
            chk_codec_rt("ce-enc-zstd", sample, cee_zstd, ZstdDecoder::new())?;
            let cee_br = dbg_ctx("ContentEncodingEncoder br", ContentEncodingEncoder::from_token(b"br"))?;
            ceq("cee br header", &cee_br.content_encoding_header(), &Some("br"))?;
            chk_codec_rt("ce-enc-br", sample, cee_br, BrotliDecoder::new())?;
            {
                use marbhttp_body::digest::{BodyDigestHasher, DigestAlgorithms, Sha256};
                use marbhttp_body_secure::digest::DigestVerifier;
                use marbhttp_header_secure::digest::ContentDigest;
                let mut h = BodyDigestHasher::new(DigestAlgorithms::sha256());
                h.update(sample);
                let computed = h.finalize();
                ceq("sha256 one-shot vs streaming", &computed.sha256(), &Some(&Sha256::digest(sample)))?;
                let sfv = dbg_ctx("digest sfv", computed.to_sfv_vec())?;
                let parsed = dbg_ctx("ContentDigest parse", ContentDigest::parse(&sfv))?;
                let mut ver = dbg_ctx("DigestVerifier", DigestVerifier::from_content_digest(&parsed))?;
                ver.update(sample);
                dbg_ctx("DigestVerifier verify", ver.verify())?;
            }
            let def_then_gz = dbg_ctx("ce stacked enc", CodecBody::<_, _, 512>::new(Full::new(gz_wire.as_slice()), ZlibEncoder::new()).collect().collect())?.body;
            let ce_stack = dbg_ctx("ce stack hdr", ContentEncodingDecoder::from_header_with_max_depth(b"gzip, deflate", 4))?;
            ceq("ContentEncodingDecoder depth", &ce_stack.depth(), &2)?;
            let ce_stack_out = dbg_ctx("ce stack dec", CodecBody::<_, _, 512>::new(Full::new(def_then_gz.as_slice()), ce_stack).collect().collect())?.body;
            cbytes("ContentEncodingDecoder stacked", &ce_stack_out, sample)?;
            if let Ok(parsed_ce) = parse_content_encoding(sample, 4) {
                let d_parsed = ContentEncodingDecoder::from_encodings(&parsed_ce);
                ensure!(d_parsed.depth() <= 4, "ContentEncodingDecoder parsed depth > max_depth");
            }
            let _ = ContentEncodingDecoder::from_header_with_max_depth(sample, 2);
            let mb = dbg_ctx(
                "MultipartBodyBuilder build",
                dbg_ctx(
                    "MultipartBodyBuilder file",
                    dbg_ctx("MultipartBodyBuilder new", MultipartBodyBuilder::<std::convert::Infallible>::new(b"bnd"))?.file(b"f", b"a.bin", Some(b"application/octet-stream"), buf.to_vec()),
                )?
                .build(),
            )?;
            let mb_wire = dbg_ctx("MultipartBody collect", mb.collect().collect())?.body;
            cbytes("MultipartBodyBuilder vs encoder", &mb_wire, &mpw)?;
            let smb = dbg_ctx(
                "SecureMultipartBodyBuilder build",
                dbg_ctx(
                    "SecureMultipartBodyBuilder field",
                    dbg_ctx("SecureMultipartBodyBuilder new", SecureMultipartBodyBuilder::<std::convert::Infallible>::new(b"sbnd"))?.field_with_headers(b"k", sample.to_vec(), [(b"x-meta".as_slice(), b"1".as_slice())]),
                )?
                .build(),
            )?;
            let smb_wire = dbg_ctx("SecureMultipartBody collect", smb.collect().collect())?.body;
            let smb_parts = dbg_ctx("SecureMultipartBody decode", dbg_ctx("SecureMultipartDecoder new", SecureMultipartDecoder::new(b"sbnd", SecureMultipartConfig::new()))?.collect_bounded(&smb_wire, 4096))?;
            ensure!(smb_parts.len() == 1 && smb_parts[0].body.as_slice() == sample, "SecureMultipartBodyBuilder roundtrip mismatch");
            let tb = TimeoutBody::with_std_clock(Full::new(sample), BodyTimeoutConfig::disabled());
            let tb_out = dbg_ctx("TimeoutBody collect", tb.collect().collect())?.body;
            cbytes("TimeoutBody passthrough", &tb_out, sample)?;
            let idle_ms = u64::from(buf.first().copied().unwrap_or(5)).max(1) * 10;
            let total_ms = idle_ms * 3;
            let mut tg = BodyTimeoutGuard::new(
                BodyTimeoutConfig::new()
                    .with_idle_timeout(Some(Duration::from_millis(idle_ms)))
                    .with_total_deadline(Some(Duration::from_millis(total_ms)))
                    .with_min_bytes_per_sec(100)
                    .with_throughput_grace(Duration::from_millis(idle_ms)),
            );
            dbg_ctx("tg init", tg.record_progress(sample.len().max(1), Duration::from_millis(0)))?;
            ceq("tg idle breach", &tg.check(Duration::from_millis(idle_ms + 1)), &Err(BodyTimeoutError::IdleTimeout))?;
            ceq("tg latched", &tg.latched_error(), &Some(BodyTimeoutError::IdleTimeout))?;
            tg.reset();
            ensure!(tg.latched_error().is_none() && tg.bytes_received() == 0, "BodyTimeoutGuard reset failed");
        }
        verify_body_io_parity(buf)
    }
    fn verify_body_io_parity(buf: &[u8]) -> Result<(), String> {
        use marbhttp_body::{BodyEncoder, BodyReader, BodyWriter};
        use marbhttp_body_secure::{SecureBodyEncoder, SecureBodyReader, SecureBodyWriter};
        use std::io::{BufRead as _, Cursor, Read as _, Write as _};
        let (fc, sc, (p0, p1), trls, pipe) = (BodyConfig::default(), SecureBodyConfig::default(), buf.split_at(buf.len() / 2), [(b"x-digest".as_slice(), b"ok".as_slice())], b"PIPE");
        let mut bw = BodyWriter::new(Vec::new(), BodyEncoder::new(Framing::Chunked));
        let mut sbw: SecureBodyWriter<_> = SecureBodyEncoder::new(SecureFraming::Chunked).into_writer(Vec::new());
        dbg_ctx("bw write", bw.write_all(p0).and_then(|()| bw.write_all(p1)).and_then(|()| bw.flush()))?;
        dbg_ctx("sbw write", sbw.write_all(p0).and_then(|()| sbw.write_all(p1)).and_then(|()| sbw.flush()))?;
        let (mut w_chk, sw_chk) = (dbg_ctx("bw finish", bw.finish_with_trailers(trls))?, dbg_ctx("sbw finish", sbw.finish_with_trailers(trls))?);
        cbytes("BodyWriter vs SecureBodyWriter chunked", &w_chk, &sw_chk)?;
        w_chk.extend_from_slice(pipe);
        fn mk_br(b: &[u8], f: Framing, fc: BodyConfig) -> Result<BodyReader<Cursor<&[u8]>, BodyConfig, 64>, String> {
            Ok(BodyReader::<_, _, 64>::new(Cursor::new(b), dbg(BodyDecoder::new(f, fc))?))
        }
        fn mk_sbr(b: &[u8], f: SecureFraming, sc: SecureBodyConfig) -> Result<SecureBodyReader<Cursor<&[u8]>, 64>, String> {
            Ok(SecureBodyReader::<_, 64>::new(Cursor::new(b), dbg(SecureBodyDecoder::new(f, sc))?))
        }
        let exp_trls = vec![(b"x-digest".to_vec(), b"ok".to_vec())];
        let (pf_len, mut r_out, mut sr_out) = (w_chk.len().min(7), Vec::new(), Vec::new());
        let mut br = BodyReader::<_, _, 64>::with_prefill(Cursor::new(&w_chk[pf_len..]), dbg(BodyDecoder::new(Framing::Chunked, fc))?, &w_chk[..pf_len]);
        dbg_ctx("BodyReader read", br.read_to_end(&mut r_out))?;
        let (cur_r, _, mut tail_r, got_trls_r) = br.into_parts();
        tail_r.extend_from_slice(&w_chk[pf_len + cur_r.position() as usize..]);
        ceq("BodyReader chunked rt", &(r_out.as_slice(), &got_trls_r, tail_r.as_slice()), &(buf, &exp_trls, pipe.as_slice()))?;
        let mut sbr = mk_sbr(&w_chk, SecureFraming::Chunked, sc)?;
        let mut tmp;
        while {
            let chunk = dbg_ctx("SecureBodyReader fill_buf", sbr.fill_buf())?;
            sr_out.extend_from_slice(chunk);
            tmp = chunk.len();
            tmp > 0
        } {
            sbr.consume(tmp);
        }
        ceq("SecureBodyReader chunked rt", &(sr_out.as_slice(), sbr.trailers()), &(buf, exp_trls.as_slice()))?;
        let mut dr = mk_sbr(&w_chk, SecureFraming::Chunked, sc)?;
        ensure!(dbg_ctx("SecureBodyReader drain", dr.drain(w_chk.len().saturating_add(16)))?, "SecureBodyReader drain returned false");
        let (cur_d, _, mut tail_d, _) = dr.into_parts();
        tail_d.extend_from_slice(&w_chk[cur_d.position() as usize..]);
        cbytes("SecureBodyReader drain tail", &tail_d, pipe)?;
        let n = buf.len() as u64;
        let (mut cl_w, mut scl_w) = (BodyWriter::new(Vec::new(), BodyEncoder::new(Framing::ContentLength(n))), SecureBodyEncoder::new(SecureFraming::ContentLength(n)).into_writer(Vec::new()));
        dbg_ctx("cl bw", cl_w.write_all(buf).and_then(|()| scl_w.write_all(buf)))?;
        let (cl_wire, scl_wire) = (dbg_ctx("cl bw fin", cl_w.finish())?, dbg_ctx("cl sbw fin", scl_w.finish())?);
        ceq("BodyWriter CL", &(cl_wire.as_slice(), scl_wire.as_slice()), &(buf, buf))?;
        fn read_all(lbl: &str, mut r: impl std::io::Read) -> Result<Vec<u8>, String> {
            let mut out = Vec::new();
            dbg_ctx(lbl, r.read_to_end(&mut out))?;
            Ok(out)
        }
        let (cl_r, scl_r, cd_r, scd_r) = (
            read_all("BodyReader CL", mk_br(&cl_wire, Framing::ContentLength(n), fc)?)?,
            read_all("SecureBodyReader CL", mk_sbr(&scl_wire, SecureFraming::ContentLength(n), sc)?)?,
            read_all("BodyReader Close", mk_br(buf, Framing::CloseDelimited, fc)?)?,
            read_all("SecureBodyReader Close", mk_sbr(buf, SecureFraming::CloseDelimited, sc)?)?,
        );
        ceq("BodyReader CL+Close", &(cl_r.as_slice(), scl_r.as_slice(), cd_r.as_slice(), scd_r.as_slice()), &(buf, buf, buf, buf))?;
        let (mut raw_out, mut sraw_out) = (Vec::new(), Vec::new());
        let (mut raw_br, mut raw_sbr) = (mk_br(buf, Framing::Chunked, fc)?, mk_sbr(buf, SecureFraming::Chunked, sc)?);
        let (r_res, sr_res) = (raw_br.read_to_end(&mut raw_out), raw_sbr.read_to_end(&mut sraw_out));
        let mut eb = Vec::new();
        let eager = decode_chunked_with_trailers(buf, &fc, |s| eb.extend_from_slice(s));
        check_res_parity("BodyReader raw parity", eager, r_res, |d, _| {
            cbytes("BodyReader raw body", &raw_out, &eb)?;
            let exp_t: HeaderPairs = marbhttp_body::TrailerIter::new(d.trailers, fc).map(|t| dbg_ctx("TrailerIter", t).map(|x| (x.name.to_vec(), x.value.to_vec()))).collect::<Result<_, _>>()?;
            ceq("BodyReader raw trailers", raw_br.trailers(), &exp_t)?;
            let (c, _, mut rest, _) = raw_br.into_parts();
            rest.extend_from_slice(&buf[c.position() as usize..]);
            cbytes("BodyReader raw remaining", &rest, &buf[d.consumed..])
        })?;
        if sr_res.is_ok() {
            let mut seb = Vec::new();
            let sd = dbg_ctx("SecureBodyReader monotonic", decode_secure_chunked_with_trailers(buf, &sc, |s| seb.extend_from_slice(s)))?;
            cbytes("SecureBodyReader raw body", &sraw_out, &seb)?;
            ensure!(sd.consumed <= buf.len(), "SecureBodyReader oob");
        }
        {
            use marbhttp_body::{Body as _, BodyFrame, Full, LimitedError};
            let full_b = Full::new(buf);
            ceq("Full size_hint", &full_b.size_hint().exact(), &Some(buf.len() as u64))?;
            let mapped = dbg_ctx(
                "Full map+limited+collect",
                full_b
                    .map_frame(|fr| match fr {
                        BodyFrame::Data(d) => BodyFrame::Data(d.to_vec()),
                        BodyFrame::Trailers(()) => BodyFrame::Trailers(()),
                    })
                    .limited(buf.len() as u64)
                    .collect()
                    .collect(),
            )?;
            cbytes("Full map+limited+collect body", &mapped.body, buf)?;
            if !buf.is_empty() {
                ensure!(matches!(Full::new(buf).limited((buf.len() - 1) as u64).collect().collect(), Err(LimitedError::LimitExceeded(_))), "Limited did not reject overflow");
            }
            let br_col = dbg_ctx("BodyReader Body::collect", mk_br(&w_chk, Framing::Chunked, fc)?.limited(buf.len() as u64).collect().collect())?;
            ceq("BodyReader Body::collect rt", &(br_col.body.as_slice(), &br_col.trailers), &(buf, &exp_trls))?;
            let bnd_col = dbg_ctx("BodyReader collect_bounded", mk_br(&w_chk, Framing::Chunked, fc)?.collect_bounded(buf.len() as u64))?;
            ceq("BodyReader collect_bounded rt", &(bnd_col.body.as_slice(), &bnd_col.trailers), &(buf, &exp_trls))?;
            let boxed = marbhttp_body::BoxBody::new(Full::new(Vec::from(buf)));
            let boxed_col = dbg_ctx("BoxBody collect", boxed.collect().collect())?;
            cbytes("BoxBody collect rt", &boxed_col.body, buf)?;
            let (mut seen_frames, mut seen_errs) = (0usize, 0usize);
            let (p1, p2) = buf.split_at(buf.len() / 2);
            let trl_slice: &[(&[u8], &[u8])] = &[(b"X-Comb", b"ok")];
            let frames_vec: Vec<_> = Full::new(p1).chain(Full::new(p2)).with_trailers(trl_slice).fuse().inspect_frame(|_| seen_frames += 1).into_frames().map(|fr| dbg_ctx("BodyFrames", fr)).collect::<Result<_, _>>()?;
            ensure!(seen_frames == frames_vec.len() && seen_frames >= 1, "InspectFrame/BodyFrames count");
            let data_acc: Vec<u8> = Full::new(p1).chain(Full::new(p2)).with_trailers(trl_slice).into_data_iter().try_fold(Vec::new(), |mut acc, d| {
                acc.extend_from_slice(dbg_ctx("BodyDataIter", d)?);
                Ok::<_, String>(acc)
            })?;
            cbytes("Chain+WithTrailers+BodyDataIter", &data_acc, buf)?;
            if !buf.is_empty() {
                let mut err_b = Full::new(buf).limited((buf.len() - 1) as u64).inspect_err(|_| seen_errs += 1);
                ensure!(err_b.next_frame().is_err() && seen_errs == 1, "InspectErr count");
            }
            let rb = marbhttp_body::ReadBody::<_, 16>::with_exact_len(Cursor::new(buf), buf.len() as u64);
            ceq("ReadBody size_hint", &rb.size_hint().exact(), &Some(buf.len() as u64))?;
            let rb_col = dbg_ctx("ReadBody collect", rb.with_trailers(trl_slice).collect().collect())?;
            ceq("ReadBody+WithTrailers rt", &(rb_col.body.as_slice(), rb_col.trailers.as_slice()), &(buf, [(b"X-Comb".to_vec(), b"ok".to_vec())].as_slice()))?;
            let (tx, ch): (marbhttp_body::Sender, marbhttp_body::Channel) = marbhttp_body::Channel::new(4);
            dbg_ctx("Channel send_data", tx.try_send_data(p1.to_vec()).and_then(|()| tx.try_send_data(p2.to_vec())))?;
            dbg_ctx("Channel send_trailers", tx.send_trailers(vec![(b"X-Ch".to_vec(), b"1".to_vec())]))?;
            drop(tx);
            let ch_col = dbg_ctx("Channel collect", ch.collect().collect())?;
            ceq("Channel rt", &(ch_col.body.as_slice(), ch_col.trailers.as_slice()), &(buf, [(b"X-Ch".to_vec(), b"1".to_vec())].as_slice()))?;
        }
        {
            use marbhttp_body_secure::multipart::{collect_multipart_bounded_with_rules, ContentRange, MultipartConstraints, MultipartError, SecureMultipartConfig, SecureMultipartDecoder, SecureMultipartEncoder};
            let (mcfg, mut seed30) = (SecureMultipartConfig::new(), [0x5au8; 30]);
            seed30.iter_mut().zip(buf).for_each(|(s, &b)| *s ^= b);
            let mut menc = SecureMultipartEncoder::from_random_bytes(seed30, mcfg);
            let (part_body, mut mwire) = (&buf[..buf.len().min(64)], Vec::new());
            dbg_ctx("mp enc", menc.start_form_part(b"doc", Some(b"f.bin"), Some(b"application/octet-stream"), [], &mut mwire).and_then(|_| menc.write_body(part_body, &mut mwire)).and_then(|_| menc.finish(&mut mwire)))?;
            let dec_rules = |rules: &MultipartConstraints| -> Result<_, MultipartError> { collect_multipart_bounded_with_rules(&mut SecureMultipartDecoder::new(menc.boundary(), mcfg)?, &mwire, 256, rules) };
            let mparts = dbg_ctx("mp rules ok", dec_rules(&MultipartConstraints::allowlist_with_seed(99).with_field_limit("doc", part_body.len() as u64)))?;
            ceq("mp rules rt", &(mparts.len(), mparts[0].name_str(), mparts[0].body.as_slice()), &(1, Some("doc"), part_body))?;
            ensure!(dec_rules(&MultipartConstraints::allowlist_with_seed(99).allow_field("other")) == Err(MultipartError::FieldNotAllowed), "MultipartConstraints allowlist failed");
            if !part_body.is_empty() {
                ensure!(dec_rules(&MultipartConstraints::allowlist_with_seed(99).with_field_limit("doc", (part_body.len() - 1) as u64)) == Err(MultipartError::PartBodyTooLarge), "MultipartConstraints limit failed");
                let (end_off, tot_len, mut renc, mut rwire) = ((part_body.len() - 1) as u64, (part_body.len() + 4) as u64, SecureMultipartEncoder::from_random_bytes(seed30, mcfg), Vec::new());
                dbg_ctx("mp cr enc", renc.start_byterange_part(b"application/octet-stream", 0, end_off, tot_len, &mut rwire).and_then(|_| renc.write_body(part_body, &mut rwire)).and_then(|_| renc.finish(&mut rwire)))?;
                let rparts = dbg_ctx("mp cr dec", dbg_ctx("mp cr new", SecureMultipartDecoder::new(renc.boundary(), mcfg))?.collect_bounded(&rwire, 256))?;
                ceq("mp ContentRange capture", &rparts[0].content_range, &Some(ContentRange::Bytes { start: 0, end: end_off, complete_len: Some(tot_len) }))?;
            }
        }
        {
            use marbhttp_body::{
                form::{collect_form_bounded, FormConfig, FormDecoder, FormReader},
                sse::{SseConfig, SseEventDecoder, SseReader},
            };
            use marbhttp_body_secure::{
                form::{SecureFormConfig, SecureFormDecoder, SecureFormReader},
                sse::{SecureSseConfig, SecureSseEventDecoder, SecureSseReader},
            };
            let mut sr = SseReader::<_, _, 64>::new(Cursor::new(buf), SseEventDecoder::new(SseConfig::default()));
            let mut ssr = SecureSseReader::<_, 64>::new(Cursor::new(buf), SecureSseEventDecoder::new(SecureSseConfig::default()));
            type SseTuple = (Vec<u8>, Vec<u8>, Vec<u8>, Option<u64>);
            fn drain_sse_reader<E>(mut next: impl FnMut() -> Result<Option<marbhttp_body::sse::OwnedSseEvent>, E>) -> Result<Vec<SseTuple>, E> {
                let mut out = Vec::new();
                while let Some(ev) = next()? {
                    out.push((ev.event, ev.data, ev.last_event_id, ev.retry));
                }
                Ok(out)
            }
            let (r_sse_fast, r_sse_sec) = (drain_sse_reader(|| sr.next_event()), drain_sse_reader(|| ssr.next_event()));
            if let Ok(ev_sec) = r_sse_sec {
                let ev_fast = dbg_ctx("SecureSseReader accepted what SseReader rejected", r_sse_fast)?;
                ceq("SseReader vs SecureSseReader", &ev_fast, &ev_sec)?;
            }
            let cap = buf.len().saturating_add(64);
            fn chk_form_parity<E1, E2>(lbl: &str, a: Result<HeaderPairs, E1>, b: Result<HeaderPairs, E2>) -> Result<(), String> {
                ceq(&format!("{lbl} ok"), &a.is_ok(), &b.is_ok())?;
                if let (Ok(a), Ok(b)) = (&a, &b) {
                    ceq(lbl, a, b)?;
                }
                Ok(())
            }
            chk_form_parity(
                "FormReader vs collect_form_bounded",
                FormReader::<_, _, 64>::new(Cursor::new(buf), FormDecoder::new(FormConfig::default())).collect_all(cap),
                collect_form_bounded(&mut FormDecoder::new(FormConfig::default()), buf, cap),
            )?;
            chk_form_parity(
                "SecureFormReader vs collect_form_bounded",
                SecureFormReader::<_, 64>::new(Cursor::new(buf), SecureFormDecoder::new(SecureFormConfig::default())).collect_all(cap),
                collect_form_bounded(&mut SecureFormDecoder::new(SecureFormConfig::default()), buf, cap),
            )?;
        }
        {
            use marbhttp_body::codec::{
                adler32_update, crc32_update, BoundedDecoder, CodecBody, CodecReader, DecompressionGuard, DecompressionGuardConfig, DeflateDecoder, GzipDecoder, IdentityCodec, StreamCodec as _, ZlibDecoder,
            };
            use marbhttp_body::ndjson::{NdjsonConfig, NdjsonDecoder, NdjsonEncoder, NdjsonFormat, NdjsonReader, NdjsonStep, NdjsonWriter};
            use marbhttp_body::{Body as _, Full};
            use marbhttp_body_secure::{SecureDecompressionConfig, SecureNdjsonConfig};
            let (h1, h2) = buf.split_at(buf.len() / 2);
            ceq("crc32 split parity", &crc32_update(crc32_update(0, h1), h2), &crc32_update(0, buf))?;
            ceq("adler32 split parity", &adler32_update(adler32_update(1, h1), h2), &adler32_update(1, buf))?;
            let mut id_out = vec![0u8; buf.len().max(1)];
            let mut id = IdentityCodec::new();
            let id_p = dbg_ctx("IdentityCodec decode", id.process(buf, &mut id_out, true))?;
            ceq("IdentityCodec parity", &(id_p.consumed, id_p.produced, &id_out[..id_p.produced]), &(buf.len(), buf.len(), buf))?;
            let gcfg = DecompressionGuardConfig::new().with_max_output_bytes(2048).with_max_expansion_ratio(100).with_ratio_grace_bytes(128);
            let mut guard = DecompressionGuard::new(gcfg);
            if guard.record(buf.len(), buf.len()).is_ok() {
                ceq("DecompressionGuard counters", &(guard.in_bytes(), guard.out_bytes()), &(buf.len() as u64, buf.len() as u64))?;
            }
            let mut id_r = CodecReader::<_, _, 32>::new(
                Cursor::new(buf),
                BoundedDecoder::new(IdentityCodec::new(), DecompressionGuardConfig::new().with_max_output_bytes(buf.len().saturating_add(64) as u64).with_max_expansion_ratio(100).with_ratio_grace_bytes(64)),
            );
            let mut id_r_out = Vec::new();
            dbg_ctx("CodecReader Identity", id_r.read_to_end(&mut id_r_out))?;
            cbytes("CodecReader Identity rt", &id_r_out, buf)?;
            let id_cb = CodecBody::<_, _, 64>::new(Full::new(buf), IdentityCodec::new());
            let id_cb_col = dbg_ctx("CodecBody Identity", id_cb.collect().collect())?;
            cbytes("CodecBody Identity rt", &id_cb_col.body, buf)?;
            let sd_cfg = SecureDecompressionConfig::new();
            for kind in 0u8..8 {
                let mut out = Vec::new();
                let _ = match kind {
                    0 => CodecReader::<_, _, 32>::new(Cursor::new(buf), BoundedDecoder::new(DeflateDecoder::new(), gcfg)).read_to_end(&mut out),
                    1 => CodecReader::<_, _, 32>::new(Cursor::new(buf), BoundedDecoder::new(ZlibDecoder::new(), gcfg)).read_to_end(&mut out),
                    2 => CodecReader::<_, _, 32>::new(Cursor::new(buf), BoundedDecoder::new(GzipDecoder::new(), gcfg)).read_to_end(&mut out),
                    3 => CodecReader::<_, _, 32>::new(Cursor::new(buf), BoundedDecoder::new(marbhttp_body::codec::ZstdDecoder::with_max_window_bytes(64 * 1024), gcfg)).read_to_end(&mut out),
                    4 => CodecReader::<_, _, 32>::new(Cursor::new(buf), BoundedDecoder::new(marbhttp_body::codec::BrotliDecoder::with_max_window_bytes(64 * 1024), gcfg)).read_to_end(&mut out),
                    5 => sd_cfg.gzip_reader(Cursor::new(buf)).read_to_end(&mut out),
                    6 => sd_cfg.with_max_zstd_window_bytes(64 * 1024).zstd_reader(Cursor::new(buf)).read_to_end(&mut out),
                    _ => sd_cfg.with_max_brotli_window_bytes(64 * 1024).br_reader(Cursor::new(buf)).read_to_end(&mut out),
                };
                ensure!(out.len() <= (sd_cfg.inner.max_output_bytes as usize).max(2048), "decompression exceeded guard cap");
            }
            for fmt in [NdjsonFormat::Ndjson, NdjsonFormat::JsonSeq] {
                let ncfg = NdjsonConfig::new().with_format(fmt).with_max_record_bytes(4096).with_max_records(64).with_require_utf8(false).with_skip_empty_lines(true);
                let (mut dec, mut pos) = (NdjsonDecoder::new(ncfg), 0usize);
                while pos < buf.len() {
                    match dec.step(&buf[pos..]) {
                        Ok(NdjsonStep::Record { consumed, .. }) if consumed > 0 && pos + consumed <= buf.len() => pos += consumed,
                        Ok(NdjsonStep::Incomplete { consumed }) if consumed > 0 && pos + consumed <= buf.len() => pos += consumed,
                        Ok(NdjsonStep::Incomplete { consumed: 0 }) | Err(_) => break,
                        Ok(_) => return Err("ndjson consumed oob".into()),
                    }
                }
                let mut nw = NdjsonWriter::new(Vec::new(), NdjsonEncoder::new(fmt));
                if !buf.contains(&b'\n') && !buf.contains(&b'\r') && !buf.contains(&0x1e) && !buf.is_empty() && buf.len() <= 256 {
                    dbg_ctx("NdjsonWriter write_record", nw.write_record(buf))?;
                    let wire = nw.into_inner();
                    let mut nr = NdjsonReader::<_, 64>::new(Cursor::new(&wire), NdjsonDecoder::new(ncfg.with_max_records(16)));
                    let expected = if fmt == NdjsonFormat::Ndjson { buf.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(buf) } else { buf };
                    ceq("NdjsonReader rt", &dbg_ctx("NdjsonReader next", nr.next_record())?, &Some(expected.to_vec()))?;
                }
            }
            let mut snd_dec = SecureNdjsonConfig::new().decoder();
            if let Ok(NdjsonStep::Record { data, consumed }) = snd_dec.step(buf) {
                ensure!(consumed <= buf.len() && std::str::from_utf8(data).is_ok(), "SecureNdjsonConfig must enforce UTF-8");
            }
        }
        Ok(())
    }
    pub(super) fn verify_header_map_invariants(buf: &[u8]) -> Result<(), String> {
        use marbhttp_header::{classify_known_header, KnownHeader};
        use marbhttp_header_secure::{Entry, HeaderMap};
        let (mut sreq, mut sec_req) = (SpanReq::default(), SpanReq::default());
        if span::parse_request(buf, &mut sreq).is_ok() {
            let res = HeaderMap::from_headers(buf, sreq.headers_slice());
            if res.is_err() && matches!(span::parse_request_secure_default(buf, &mut sec_req), Ok(SecureStatus::Complete(_))) {
                return Err(format!("HeaderMap::from_headers rejected secure-valid request: {res:?}"));
            }
            if let Ok(mut map) = res {
                let pairs: Vec<(&[u8], &[u8])> = sreq.headers_iter(buf).collect();
                ceq("HeaderMap len", &(map.len(), map.is_empty()), &(pairs.len(), pairs.is_empty()))?;
                ceq("HeaderMap iter", &map.iter().collect::<Vec<_>>(), &pairs)?;
                ceq("HeaderMap values", &map.values().collect::<Vec<_>>(), &pairs.iter().map(|&(_, v)| v).collect::<Vec<_>>())?;
                let mut distinct = Vec::new();
                for &(k, _) in &pairs {
                    if !distinct.iter().any(|d: &&[u8]| d.eq_ignore_ascii_case(k)) {
                        distinct.push(k);
                    }
                }
                ceq("HeaderMap keys", &map.keys().collect::<Vec<_>>(), &distinct)?;
                for &(nm, _) in &pairs {
                    let exp_all: Vec<&[u8]> = pairs.iter().filter(|(k, _)| k.eq_ignore_ascii_case(nm)).map(|&(_, v)| v).collect();
                    let flip: Vec<u8> = nm.iter().map(|&b| if b.is_ascii_alphabetic() { b ^ 0x20 } else { b }).collect();
                    for q in [nm, flip.as_slice()] {
                        ensure!(map.contains_key(q), "HeaderMap missing key");
                        ceq("HeaderMap get", &map.get(q), &exp_all.first().copied())?;
                        ceq("HeaderMap get_all", &map.get_all(q).collect::<Vec<_>>(), &exp_all)?;
                    }
                    if let Some(kh) = classify_known_header(nm) {
                        ceq("HeaderMap known get", &map.get(kh), &exp_all.first().copied())?;
                        ceq("HeaderMap known get_all", &map.get_all(kh).collect::<Vec<_>>(), &exp_all)?;
                    }
                }
                match map.entry(KnownHeader::Host) {
                    Entry::Occupied(mut oe) => {
                        let mut exp_all: Vec<Vec<u8>> = oe.get_all().map(|v| v.to_vec()).collect();
                        exp_all.push(b"extra".to_vec());
                        dbg_ctx("oe append", oe.append(b"extra"))?;
                        ceq("oe get_all", &oe.get_all().map(|v| v.to_vec()).collect::<Vec<_>>(), &exp_all)?;
                        dbg_ctx("oe insert", oe.insert(b"replaced"))?;
                        cbytes("oe replaced", oe.get(), b"replaced")?;
                        ensure!(oe.remove(), "oe remove");
                    }
                    Entry::Vacant(ve) => {
                        dbg_ctx("ve insert", ve.insert(b"added"))?;
                        cbytes("ve added", map.get(KnownHeader::Host).ok_or("missing added host")?, b"added")?;
                        ensure!(map.remove(KnownHeader::Host), "remove added host");
                    }
                }
                ensure!(!map.contains_key(KnownHeader::Host), "Host still present after remove");
                cbytes("entry or_insert", dbg_ctx("or_insert", map.entry(b"X-Oracle-Test".as_slice()).or_insert(b"v1"))?, b"v1")?;
                cbytes("entry or_insert_with", dbg_ctx("or_insert_with", map.entry(b"x-oracle-test".as_slice()).or_insert_with(|| b"v2"))?, b"v1")?;
                {
                    let mut rmap = map.clone();
                    let _ = rmap.append(b"x-oracle-test", b"v2");
                    let _ = rmap.append(KnownHeader::CacheControl, b"no-cache");
                    let _ = rmap.append(KnownHeader::CacheControl, b"no-store");
                    let seed_parity = buf.first().copied().unwrap_or(0) & 1;
                    let ref_before: HeaderPairs = rmap.iter().map(|(k, v)| (k.to_vec(), v.to_vec())).collect();
                    let mut keep_idx = 0usize;
                    let ref_after: HeaderPairs = ref_before
                        .iter()
                        .filter(|(k, v)| {
                            let i = keep_idx;
                            keep_idx += 1;
                            ((i & 1) as u8 == seed_parity) || (k.len() + v.len()).is_multiple_of(3)
                        })
                        .cloned()
                        .collect();
                    let mut map_idx = 0usize;
                    rmap.retain(|k, v| {
                        let i = map_idx;
                        map_idx += 1;
                        ((i & 1) as u8 == seed_parity) || (k.len() + v.len()).is_multiple_of(3)
                    });
                    ceq("HeaderMap::retain len", &(rmap.len(), rmap.is_empty()), &(ref_after.len(), ref_after.is_empty()))?;
                    ceq("HeaderMap::retain iter", &rmap.iter().map(|(k, v)| (k.to_vec(), v.to_vec())).collect::<HeaderPairs>(), &ref_after)?;
                    for (k, _) in &ref_before {
                        let exp_vals: Vec<&[u8]> = ref_after.iter().filter(|(rk, _)| rk.eq_ignore_ascii_case(k)).map(|(_, rv)| rv.as_slice()).collect();
                        ceq("HeaderMap::retain contains_key", &rmap.contains_key(k.as_slice()), &!exp_vals.is_empty())?;
                        ceq("HeaderMap::retain get", &rmap.get(k.as_slice()), &exp_vals.first().copied())?;
                        ceq("HeaderMap::retain get_all", &rmap.get_all(k.as_slice()).collect::<Vec<_>>(), &exp_vals)?;
                    }
                    dbg_ctx("HeaderMap post-retain append", rmap.append(b"x-oracle-test", b"post-retain"))?;
                    ensure!(rmap.get_all(b"x-oracle-test".as_slice()).any(|v| v == b"post-retain"), "HeaderMap post-retain append missing");
                    rmap.retain(|_, _| false);
                    ensure!(rmap.is_empty() && rmap.iter().next().is_none(), "HeaderMap retain(false) not empty");
                }
                {
                    use marbhttp_header_secure::{sanitize_hop_by_hop, RequestHead, ResponseHead};
                    let (mut s_false, mut s_method) = (map.clone(), map.clone());
                    sanitize_hop_by_hop(&mut s_false, false);
                    s_method.sanitize_hop_by_hop(false);
                    sanitize_hop_by_hop(&mut map, true);
                    ceq("sanitize_hop_by_hop fn vs method", &s_false.iter().collect::<Vec<_>>(), &s_method.iter().collect::<Vec<_>>())?;
                    for h in [&s_false, &map] {
                        ensure!(
                            !h.contains_key(KnownHeader::Connection)
                                && !h.contains_key(b"keep-alive".as_slice())
                                && !h.contains_key(b"proxy-connection".as_slice())
                                && !h.contains_key(KnownHeader::ProxyAuthenticate)
                                && !h.contains_key(KnownHeader::ProxyAuthorization)
                                && !h.contains_key(KnownHeader::Trailer)
                                && !h.contains_key(KnownHeader::TransferEncoding)
                                && !h.contains_key(KnownHeader::Upgrade),
                            "hop-by-hop header survived sanitize"
                        );
                    }
                    ensure!(!s_false.contains_key(KnownHeader::Te), "TE survived sanitize_hop_by_hop(false)");
                    if map.contains_key(KnownHeader::Te) {
                        ceq("TE normalized to trailers", &map.get_all(KnownHeader::Te).collect::<Vec<_>>(), &vec![b"trailers".as_slice()])?;
                    }
                    let scfg = SecureConfig::default();
                    if let Ok(mut rh) = RequestHead::new(sreq.method_slice(buf), sreq.path_slice(buf)) {
                        cbytes("RequestHead method", rh.method(), sreq.method_slice(buf))?;
                        cbytes("RequestHead target", rh.target(), sreq.path_slice(buf))?;
                        rh = rh.with_headers(s_method);
                        rh.sanitize_hop_by_hop(false);
                        check_h1_head_enc(
                            "RequestHead enc",
                            |w| rh.encode_http1(&scfg, w),
                            |s| rh.encode_http1(&scfg, s),
                            |hw| matches!(span::parse_request_secure_default(hw, &mut SpanReq::default()), Ok(SecureStatus::Complete(o)) if o.consumed == hw.len()),
                        )?;
                    }
                    let st_code = 200 + (u16::from(buf.first().copied().unwrap_or(0)) % 5);
                    let mut resp_h = dbg_ctx("ResponseHead new", ResponseHead::new(st_code))?.with_headers(s_false);
                    resp_h.sanitize_hop_by_hop(false);
                    ceq("ResponseHead status", &resp_h.status(), &st_code)?;
                    check_h1_head_enc(
                        "ResponseHead enc",
                        |w| resp_h.encode_http1(&scfg, w),
                        |s| resp_h.encode_http1(&scfg, s),
                        |rw| matches!(span::parse_response_secure_default(rw, &mut SpanResp::default()), Ok(SecureResponseStatus::Complete(o)) if o.consumed == rw.len() && o.code == st_code),
                    )?;
                }
                map.clear();
                ensure!(map.is_empty() && map.iter().next().is_none(), "HeaderMap clear failed");
            }
        }
        let mut raw = HeaderMap::new();
        for (i, line) in buf.split(|&b| b == b'\n').take(24).enumerate() {
            let line = line.strip_suffix(b"\r").unwrap_or(line);
            let (k, v) = match line.iter().position(|&b| b == b':') {
                Some(p) => (&line[..p], &line[p + 1..]),
                None => (line, &b"val"[..]),
            };
            let prev_len = raw.len();
            match raw.insert(k, v) {
                Ok(replaced) => {
                    ensure!(raw.contains_key(k) && raw.get(k) == Some(v), "HeaderMap raw insert mismatch");
                    if !replaced {
                        ensure!(raw.len() == prev_len + 1, "HeaderMap raw len mismatch");
                    }
                }
                Err(_) => ceq("HeaderMap raw insert atomic", &raw.len(), &prev_len)?,
            }
            let ck = [b'X', b'-', b'G', b'r', b'o', b'w', b'-', b'0' + (i / 10) as u8, b'0' + (i % 10) as u8];
            dbg_ctx("HeaderMap grow", raw.append(&ck[..], b"v"))?;
            cbytes("HeaderMap grow get", raw.get(&ck[..]).ok_or("missing grow key")?, b"v")?;
        }
        {
            use marbhttp_header_secure::{
                content_disposition::ContentDisposition,
                cookie::SetCookie,
                cors::{AccessControlAllowOrigin, CorsMethods, Origin},
                ExtensiblePriority, StrictTransportSecurity, TypedHeader,
            };
            let mut tmap = HeaderMap::new();
            let prio = ExtensiblePriority { urgency: buf.first().map_or(3, |&b| b & 7), incremental: buf.first().is_some_and(|&b| b & 8 != 0) };
            dbg_ctx("typed_insert prio", tmap.typed_insert(&prio))?;
            ceq("typed_get prio", &tmap.typed_try_get::<ExtensiblePriority>(), &Ok(Some(prio)))?;
            macro_rules! chk_typed_fuzz {
                (eq $ty:ty, $tag:literal) => {
                    if let Ok(parsed) = <$ty>::decode(buf) {
                        dbg_ctx($tag, tmap.typed_insert(&parsed))?;
                        ceq(concat!($tag, " rt"), &tmap.typed_try_get::<$ty>(), &Ok(Some(parsed)))?;
                    }
                };
                (some $ty:ty, $tag:literal) => {
                    if let Ok(parsed) = <$ty>::decode(buf) {
                        dbg_ctx($tag, tmap.typed_insert(&parsed))?;
                        ensure!(tmap.typed_try_get::<$ty>().is_ok_and(|o| o.is_some()), concat!($tag, " rt"));
                    }
                };
            }
            chk_typed_fuzz!(eq StrictTransportSecurity, "typed hsts fuzz");
            chk_typed_fuzz!(eq ExtensiblePriority, "typed prio fuzz");
            chk_typed_fuzz!(some ContentDisposition<'_>, "typed cd fuzz");
            if let Ok(parsed) = SetCookie::decode(buf) {
                dbg_ctx("typed sc fuzz", tmap.typed_append(&parsed))?;
                ensure!(tmap.typed_get_all::<SetCookie<'_>>().any(|r| r.is_ok()), "typed sc fuzz rt");
            }
            chk_typed_fuzz!(some Origin<'_>, "typed origin fuzz");
            chk_typed_fuzz!(some AccessControlAllowOrigin<'_>, "typed acao fuzz");
            chk_typed_fuzz!(some CorsMethods<'_>, "typed methods fuzz");
        }
        Ok(())
    }
    fn hpack_pairs(s: &marbhttp_h2::HeaderBlockScratch) -> HeaderPairs {
        s.iter().map(|(k, v)| (k.to_vec(), v.to_vec())).collect()
    }
    fn qpack_pairs(s: &marbhttp_h3::QpackScratch) -> HeaderPairs {
        let b = s.buffer();
        s.headers().iter().map(|h| (h.name.as_slice(b).to_vec(), h.value.as_slice(b).to_vec())).collect()
    }
    macro_rules! check_enc_rt {
        ($ctx:literal, $exp:expr, $enc_v:expr, $enc_s:expr, $dec:expr) => {{
            let mut enc = Vec::new();
            if ($enc_v)(&mut enc).is_ok() {
                check_slice_sink($ctx, &enc, $enc_s)?;
                let (got, n) = dbg_ctx(concat!($ctx, " rt"), ($dec)(&enc))?;
                ceq(concat!($ctx, " rt"), &(got, n), &($exp, enc.len()))?;
            }
        }};
    }
    fn check_head_mutually_exclusive(tag: &str, req: Option<(&[u8], Option<u64>)>, resp: Option<(u16, Option<u64>)>, trl_ok: bool, max_cl: u64) -> Result<(), String> {
        ensure!(
            req.is_none_or(|(m, cl)| !m.is_empty() && cl.is_none_or(|v| v <= max_cl) && !trl_ok)
                && resp.is_none_or(|(s, cl)| (100..=599).contains(&s) && cl.is_none_or(|v| v <= max_cl) && !trl_ok)
                && !(trl_ok && (req.is_some() || resp.is_some())),
            "bad {tag} head"
        );
        Ok(())
    }
    fn drive_stateful<E>(tag: &str, buf: &[u8], mut step: impl FnMut(&[u8]) -> Result<usize, E>) -> Result<(), String> {
        let mut pos = 0;
        for _ in 0..8 {
            if pos >= buf.len() {
                break;
            }
            match step(&buf[pos..]) {
                Ok(n) => {
                    ensure!(n > 0 && pos + n <= buf.len(), "{tag} bad consumed {n} at {pos}/{}", buf.len());
                    pos += n;
                }
                Err(_) => break,
            }
        }
        Ok(())
    }
    macro_rules! check_capsule_reader_split {
        ($lbl:literal, $reader:ty, $buf:expr) => {{
            let (mut cr_f, mut cr_s, mut caps_f, mut caps_s) = (<$reader>::new(65_536), <$reader>::new(65_536), Vec::new(), Vec::new());
            let rf = cr_f.feed($buf, |c| caps_f.push((c.capsule_type(), c.payload().to_vec()))).and_then(|_| cr_f.finish());
            let rs = $buf.chunks(3).try_for_each(|ch| cr_s.feed(ch, |c| caps_s.push((c.capsule_type(), c.payload().to_vec()))).map(|_| ())).and_then(|()| cr_s.finish());
            ceq($lbl, &(rf, &caps_f), &(rs, &caps_s))?;
        }};
    }
    const H2_EMPTY_SETTINGS: &[u8] = &[0, 0, 0, 4, 0, 0, 0, 0, 0];
    fn h2_establish_pair(srv_cfg: marbhttp_h2::H2Config, cli_cfg: marbhttp_h2::H2Config, send_srv_settings: bool) -> Result<(marbhttp_h2::H2Connection, marbhttp_h2::H2Connection), String> {
        use marbhttp_h2::{H2Connection, CLIENT_PREFACE};
        let (mut srv, mut cli) = (H2Connection::new(srv_cfg), H2Connection::new_client(cli_cfg));
        dbg_ctx("h2 pair preface", srv.feed_preface(CLIENT_PREFACE))?;
        if send_srv_settings {
            let mut sset = Vec::new();
            dbg_ctx("h2 pair srv set", srv.send_local_settings(&mut sset))?;
            dbg_ctx("h2 pair cli feed set", cli.feed_frame(&sset))?;
        } else {
            dbg_ctx("h2 pair cli feed empty set", cli.feed_frame(H2_EMPTY_SETTINGS))?;
        }
        dbg_ctx("h2 pair srv feed empty set", srv.feed_frame(H2_EMPTY_SETTINGS))?;
        Ok((srv, cli))
    }
    fn h2_established_pair() -> Result<&'static (marbhttp_h2::H2Connection, marbhttp_h2::H2Connection), String> {
        use marbhttp_h2::{H2Config, H2Connection};
        static PAIR: std::sync::OnceLock<Result<(H2Connection, H2Connection), String>> = std::sync::OnceLock::new();
        PAIR.get_or_init(|| h2_establish_pair(H2Config::new().with_enable_connect_protocol(true), H2Config::new(), false)).as_ref().map_err(Clone::clone)
    }
    fn h2_wt_capsule_pair() -> Result<&'static (marbhttp_h2::H2Connection, marbhttp_h2::H2Connection, u32), String> {
        use marbhttp_h2::{H2Config, H2Connection};
        static PAIR: std::sync::OnceLock<Result<(H2Connection, H2Connection, u32), String>> = std::sync::OnceLock::new();
        PAIR.get_or_init(|| {
            let (mut cap_srv, mut cap_cli) = h2_establish_pair(H2Config::new().with_enable_connect_protocol(true), H2Config::new().with_enable_connect_protocol(true), true)?;
            let mut cw = Vec::new();
            let csid =
                dbg_ctx("h2 cap connect", cap_cli.send_request(&[(b":method", b"CONNECT"), (b":protocol", b"webtransport"), (b":scheme", b"https"), (b":authority", b"example.com"), (b":path", b"/wt")], false, &mut cw))?;
            dbg_ctx("h2 cap srv feed req", cap_srv.feed_frame(&cw))?;
            Ok((cap_srv, cap_cli, csid))
        })
        .as_ref()
        .map_err(Clone::clone)
    }
    trait ErrorScopeValid: Copy {
        fn is_valid(self) -> bool;
    }
    impl ErrorScopeValid for marbhttp_h2::ErrorScope {
        fn is_valid(self) -> bool {
            matches!(self, Self::Connection | Self::Stream | Self::Local)
        }
    }
    impl ErrorScopeValid for marbhttp_h3::H3ErrorScope {
        fn is_valid(self) -> bool {
            matches!(self, Self::Connection | Self::Stream | Self::Local)
        }
    }
    fn chk_scope(ctx: &str, s: impl ErrorScopeValid) -> Result<(), String> {
        ensure!(s.is_valid(), "bad {ctx} scope");
        Ok(())
    }
    fn get_pseudo_hdrs<'a>(authority: &'a [u8], path: &'a [u8]) -> [(&'static [u8], &'a [u8]); 4] {
        [(b":method", b"GET"), (b":scheme", b"https"), (b":authority", authority), (b":path", path)]
    }
    struct H2OracleScratch {
        b64_out: Vec<u8>,
        set_out: Vec<u8>,
        he: Vec<u8>,
        hd: Vec<u8>,
        h1: Vec<u8>,
        eb: Vec<u8>,
        ext_w: Vec<u8>,
        cw: Vec<u8>,
        bdp_out: Vec<u8>,
        tw: Vec<u8>,
        sc: marbhttp_h2::HeaderBlockScratch,
        sc2: marbhttp_h2::HeaderBlockScratch,
        dec: marbhttp_h2::HpackDecoder,
        wdec: marbhttp_h2::HpackDecoder,
        dec2: marbhttp_h2::HpackDecoder,
        dec_static: marbhttp_h2::HpackDecoder,
        conn_srv: marbhttp_h2::H2Connection,
        conn_cli: marbhttp_h2::H2Connection,
        ext_srv: marbhttp_h2::H2Connection,
        ext_cli: marbhttp_h2::H2Connection,
        cap_srv: marbhttp_h2::H2Connection,
        cap_cli: marbhttp_h2::H2Connection,
        tmap: marbhttp_header_secure::HeaderMap,
    }
    impl H2OracleScratch {
        fn new() -> Self {
            use marbhttp_h2::{H2Config, H2Connection, HeaderBlockScratch, HpackDecoder};
            Self {
                b64_out: Vec::new(),
                set_out: Vec::new(),
                he: Vec::new(),
                hd: Vec::new(),
                h1: Vec::new(),
                eb: Vec::new(),
                ext_w: Vec::new(),
                cw: Vec::new(),
                bdp_out: Vec::new(),
                tw: Vec::new(),
                sc: HeaderBlockScratch::new(),
                sc2: HeaderBlockScratch::new(),
                dec: HpackDecoder::default(),
                wdec: HpackDecoder::default(),
                dec2: HpackDecoder::default(),
                dec_static: HpackDecoder::default(),
                conn_srv: H2Connection::new(H2Config::new().with_enable_connect_protocol(true)),
                conn_cli: H2Connection::new_client(H2Config::new()),
                ext_srv: H2Connection::new(H2Config::new()),
                ext_cli: H2Connection::new_client(H2Config::new()),
                cap_srv: H2Connection::new(H2Config::new()),
                cap_cli: H2Connection::new_client(H2Config::new()),
                tmap: marbhttp_header_secure::HeaderMap::new(),
            }
        }
    }
    pub(super) fn verify_h2_invariants(buf: &[u8]) -> Result<(), String> {
        use marbhttp_h2::{
            decode_base64url_no_pad, decode_http2_settings, detect_cleartext_protocol, encode_frame, huffman_decode, huffman_encode, parse_frame, validate_h2_request, validate_h2_response, validate_h2_trailers,
            CleartextProtocol, FrameHeader, H2Config, H2Connection, H2Event, HeaderBlockScratch, HpackDecoder, HpackEncoder, CLIENT_PREFACE, MIN_MAX_FRAME_SIZE,
        };
        use marbhttp_header_secure::binary_http as bh;
        static HPACK_FRESH_DEC: std::sync::OnceLock<HpackDecoder> = std::sync::OnceLock::new();
        static HPACK_WARM_DEC: std::sync::OnceLock<HpackDecoder> = std::sync::OnceLock::new();
        static H2_FRESH_CONNS: std::sync::OnceLock<(H2Connection, H2Connection)> = std::sync::OnceLock::new();
        thread_local! {
            static H2_SCRATCH: std::cell::RefCell<H2OracleScratch> = std::cell::RefCell::new(H2OracleScratch::new());
        }
        let fresh_dec = HPACK_FRESH_DEC.get_or_init(HpackDecoder::default);
        let warm_dec = HPACK_WARM_DEC.get_or_init(|| {
            let mut v = Vec::new();
            HpackEncoder::default().encode_into(&[(b":authority", b"api.example.com"), (b"x-trace", b"dyn-1")], &mut v);
            let mut d = HpackDecoder::default();
            let mut warm_sc = HeaderBlockScratch::new();
            d.decode_into(&v, &mut warm_sc, 65_536).expect("HPACK warm decode");
            d
        });
        let (fresh_srv, fresh_cli) = H2_FRESH_CONNS.get_or_init(|| (H2Connection::new(H2Config::new().with_enable_connect_protocol(true)), H2Connection::new_client(H2Config::new())));
        let (est_srv, est_cli) = h2_established_pair()?;
        let (wt_cap_srv, wt_cap_cli, csid) = h2_wt_capsule_pair()?;
        H2_SCRATCH.with(|cell| {
            let s = &mut *cell.borrow_mut();
            s.b64_out.clear();
            match decode_base64url_no_pad(buf, &mut s.b64_out) {
                Ok(n) => ceq("h2 b64url len", &(n, s.b64_out.len()), &((buf.len() / 4) * 3 + (buf.len() & 3).saturating_sub(1), n))?,
                Err(_) => ensure!(s.b64_out.is_empty(), "decode_base64url_no_pad failed to roll back"),
            }
            s.set_out.clear();
            match decode_http2_settings(buf, MIN_MAX_FRAME_SIZE, &mut s.set_out) {
                Ok(()) => {
                    ensure!(s.set_out.len().is_multiple_of(6) && s.set_out.len() <= MIN_MAX_FRAME_SIZE as usize, "h2 settings len");
                    cbytes("h2 settings vs b64", &s.set_out, &s.b64_out)?;
                }
                Err(_) => ensure!(s.set_out.is_empty(), "decode_http2_settings failed to clear"),
            }
            match detect_cleartext_protocol(buf) {
                CleartextProtocol::H2cPriorKnowledge => ensure!(buf.starts_with(CLIENT_PREFACE), "h2 prior knowledge mismatch"),
                CleartextProtocol::Http1 | CleartextProtocol::Incomplete | CleartextProtocol::Invalid => {}
            }
            if bh::is_valid_strict_header_name(buf) {
                ensure!(!buf.is_empty() && !buf.iter().any(|&b| b.is_ascii_uppercase() || b == 0), "bad strict hdr name");
            }
            if bh::is_valid_strict_header_value(buf) {
                ensure!(!buf.iter().any(|&b| b == 0 || b == b'\r' || b == b'\n'), "bad strict hdr value");
            }
            if bh::is_valid_strict_pchar(buf) {
                ensure!(!buf.iter().any(|&b| b <= 0x20 || b >= 0x7f), "bad strict pchar");
            }
            if bh::is_forbidden_header_name(buf) {
                ensure!(!buf.is_empty(), "empty forbidden hdr");
            }
            if let Ok((_, _, n)) = H2Connection::from_h2c_upgrade(H2Config::new(), buf) {
                ensure!(n <= buf.len(), "h2c bad n {n}");
            }
            if let Ok(h) = FrameHeader::decode(buf) {
                let mut out = [0u8; 9];
                dbg(h.encode(&mut out))?;
                ensure!(out[..5] == buf[..5] && (out[5] & 0x7f) == (buf[5] & 0x7f) && out[6..] == buf[6..9], "h2 hdr rt");
            }
            s.he.clear();
            s.hd.clear();
            let (pf, sec_cfg) = (parse_frame(buf, MIN_MAX_FRAME_SIZE), SecureConfig::new());
            huffman_encode(buf, &mut s.he);
            dbg_ctx("h2 huf", huffman_decode(&s.he, &mut s.hd, buf.len().saturating_add(16)))?;
            cbytes("h2 huf", &s.hd, buf)?;
            s.hd.clear();
            if let Err(e) = huffman_decode(buf, &mut s.hd, 65_536) {
                chk_scope("huf err", e.scope())?;
            }
            if let Ok((ref f, c)) = pf {
                ensure!(c >= 9 && c <= buf.len(), "h2 frame c={c}");
                check_enc_rt!("h2 frame", *f, |v| encode_frame(f, v), |sl| encode_frame(f, sl), |b| parse_frame(b, MIN_MAX_FRAME_SIZE));
            }
            if let Ok(o) = bh::verify_http1_request_head(buf, &sec_cfg) {
                ensure!(
                    o.consumed <= buf.len() && matches!(span::parse_request_secure_default(buf, &mut SpanReq::default()), Ok(SecureStatus::Complete(st)) if st.consumed == o.consumed && st.header_count == o.header_count),
                    "binary_http h1 parity"
                );
            }
            let mut bt = dbg(bh::BodyTracker::new(Some(buf.len() as u64), buf.len() as u64 + 16))?;
            dbg_ctx("bt", bt.push(buf.len()).and_then(|()| bt.finish()))?;
            s.dec.clone_from(fresh_dec);
            if s.dec.decode_into(buf, &mut s.sc, 65_536).is_ok() {
                let (vr, vs, vt) = (validate_h2_request(&s.sc, &sec_cfg), validate_h2_response(&s.sc, &sec_cfg), validate_h2_trailers(&s.sc, &sec_cfg));
                check_head_mutually_exclusive("h2", vr.as_ref().ok().map(|h| (h.method(&s.sc), h.content_length)), vs.as_ref().ok().map(|h| (h.status, h.content_length)), vt.is_ok(), sec_cfg.max_content_length)?;
                let run_outbound = |mode: bh::OutboundMode| -> Result<bh::OutboundSummary, bh::BinaryHttpError> {
                    let mut v = bh::OutboundHeaderValidator::new(mode);
                    for (k, val) in s.sc.iter() {
                        v.push(k, val, &sec_cfg)?;
                    }
                    v.finish(&sec_cfg)
                };
                let (or, os, ot) = (run_outbound(bh::OutboundMode::Request), run_outbound(bh::OutboundMode::Response), run_outbound(bh::OutboundMode::Trailers));
                ensure!(usize::from(or.is_ok()) + usize::from(os.is_ok()) + usize::from(ot.is_ok()) <= 1, "OutboundHeaderValidator not mutually exclusive");
                if let Ok(sum) = or {
                    ensure!(sum.header_count == s.sc.len() && sum.content_length.is_none_or(|cl| cl <= sec_cfg.max_content_length), "outbound req summary");
                    if let Ok(ref rh) = vr {
                        ceq("outbound req cl", &sum.content_length, &rh.content_length)?;
                    }
                }
                if let Ok(sum) = os {
                    ensure!(sum.header_count == s.sc.len() && sum.status.is_some_and(|st| (100..=599).contains(&st)) && sum.content_length.is_none_or(|cl| cl <= sec_cfg.max_content_length), "outbound resp summary");
                    if let Ok(ref rh) = vs {
                        ceq("outbound resp parity", &(sum.status, sum.content_length), &(Some(rh.status), rh.content_length))?;
                    }
                }
                if let Ok(sum) = ot {
                    ensure!(sum.header_count == s.sc.len(), "outbound trailer summary");
                }
                if let Ok(req_h) = vr {
                    s.h1.clear();
                    if req_h.write_http1(&s.sc, &mut s.h1).is_ok() {
                        let o = dbg_ctx("h2 write_http1 verify", bh::verify_http1_request_head(&s.h1, &sec_cfg))?;
                        ensure!(o.consumed == s.h1.len(), "h2 write_http1 consumed mismatch");
                        ensure!(
                            matches!(span::parse_request_secure_default(&s.h1, &mut SpanReq::default()), Ok(SecureStatus::Complete(st)) if st.consumed == o.consumed && st.header_count == o.header_count),
                            "h2 write_http1 secure parity"
                        );
                    }
                }
                let pairs = hpack_pairs(&s.sc);
                let refs: Vec<(&[u8], &[u8])> = pairs.iter().map(|(k, v)| (k.as_slice(), v.as_slice())).collect();
                let mut enc = HpackEncoder::default();
                s.eb.clear();
                s.dec_static.clone_from(fresh_dec);
                s.dec2.clone_from(fresh_dec);
                HpackEncoder::new(0).encode_into(&refs, &mut s.eb);
                dbg(s.dec_static.decode_into(&s.eb, &mut s.sc2, 65_536))?;
                ceq("hpack static rt", &pairs, &hpack_pairs(&s.sc2))?;
                for step in 0..3 {
                    if step == 2 {
                        enc.set_max_table_size(128);
                    }
                    s.eb.clear();
                    enc.encode_into(&refs, &mut s.eb);
                    dbg(s.dec2.decode_into(&s.eb, &mut s.sc2, 65_536))?;
                    ceq("hpack rt", &pairs, &hpack_pairs(&s.sc2))?;
                }
            }
            s.wdec.clone_from(warm_dec);
            if let Err(e) = s.wdec.decode_into(buf, &mut s.sc, 65_536) {
                chk_scope("wdec err", e.scope())?;
            }
            s.conn_srv.clone_from(fresh_srv);
            s.conn_cli.clone_from(fresh_cli);
            for conn in [&mut s.conn_srv, &mut s.conn_cli] {
                match conn.feed_frame(buf) {
                    Ok((_, n)) => {
                        ensure!(n <= buf.len(), "h2 conn n={n}");
                        if let Ok((_, c)) = pf {
                            ceq("h2 conn c", &n, &c)?;
                        }
                    }
                    Err(e) => chk_scope("conn err", e.scope())?,
                }
            }
            s.ext_srv.clone_from(est_srv);
            s.ext_cli.clone_from(est_cli);
            s.ext_w.clear();
            let altsvc_val = &buf[..buf.len().min(32)];
            dbg_ctx("send_altsvc", s.ext_srv.send_altsvc(0, b"https://example.com", altsvc_val, &mut s.ext_w))?;
            ensure!(
                matches!(dbg_ctx("feed_altsvc", s.ext_cli.feed_frame(&s.ext_w))?, (H2Event::AltSvc { stream_id: 0, origin: b"https://example.com", field_value }, n) if field_value == altsvc_val && n == s.ext_w.len()),
                "ALTSVC rt mismatch"
            );
            s.ext_w.clear();
            let s1 = dbg_ctx("bdp req1", s.ext_cli.send_request(&get_pseudo_hdrs(b"a.com", b"/1"), false, &mut s.ext_w))?;
            dbg_ctx("srv feed bdp req1", s.ext_srv.feed_frame(&s.ext_w))?;
            {
                use marbhttp_h2::{decode_capsule as h2_decode_capsule, encode_capsule as h2_encode_capsule, Capsule as H2Capsule, CapsuleReader as H2CapsuleReader, MAX_WINDOW_SIZE};
                if let Ok((cap, n)) = h2_decode_capsule(buf, 65_536) {
                    ensure!(n <= buf.len(), "h2 capsule n={n}");
                    check_enc_rt!("h2 capsule", cap, |v| h2_encode_capsule(&cap, v), |sl| h2_encode_capsule(&cap, sl), |b| h2_decode_capsule(b, 65_536));
                }
                check_capsule_reader_split!("h2 CapsuleReader full vs split", H2CapsuleReader, buf);
                s.cap_srv.clone_from(wt_cap_srv);
                s.cap_cli.clone_from(wt_cap_cli);
                s.cw.clear();
                let cap_pl = &buf[..buf.len().min(64)];
                dbg_ctx("h2 send_capsule", s.cap_cli.send_capsule(*csid, &H2Capsule::Datagram { payload: cap_pl }, false, &mut s.cw))?;
                let mut got_h2_cap = None;
                let mut cpos = 0usize;
                while cpos < s.cw.len() {
                    let (ev, n) = dbg_ctx("h2 srv feed cap data", s.cap_srv.feed_frame(&s.cw[cpos..]))?;
                    cpos += n;
                    if let H2Event::Data { stream_id, data, end_stream } = ev {
                        let d = data.to_vec();
                        dbg_ctx(
                            "h2 feed_capsule_data",
                            s.cap_srv.feed_capsule_data(stream_id, &d, end_stream, |cev, _| {
                                if let H2Event::Capsule { capsule: H2Capsule::Datagram { payload }, .. } = cev {
                                    got_h2_cap = Some(payload.to_vec());
                                }
                            }),
                        )?;
                    }
                }
                cbytes("h2 capsule e2e rt", got_h2_cap.as_deref().ok_or("missing H2Event::Capsule")?, cap_pl)?;
                ceq("h2 capsule_buffered_bytes", &s.cap_srv.capsule_buffered_bytes(), &0)?;
                if let Err(e) = s.cap_srv.feed_capsule_data(*csid, buf, false, |_, _| {}) {
                    chk_scope("h2 cap err", e.scope())?;
                }
                s.bdp_out.clear();
                let target_conn = 65_535u32.saturating_add(u32::from(buf.first().copied().unwrap_or(1)) * 4096).min(MAX_WINDOW_SIZE);
                let target_stream = 65_535u32.saturating_add(u32::from(buf.get(1).copied().unwrap_or(1)) * 2048).min(MAX_WINDOW_SIZE);
                dbg_ctx("h2 set_conn_recv_window_target", s.ext_srv.set_conn_recv_window_target(target_conn, &mut s.bdp_out))?;
                dbg_ctx("h2 set_stream_recv_window_target", s.ext_srv.set_stream_recv_window_target(target_stream, &mut s.bdp_out))?;
                dbg_ctx("h2 set_stream_recv_window_size", s.ext_srv.set_stream_recv_window_size(s1, target_stream, &mut s.bdp_out))?;
                ceq("h2 stream_recv_window_target", &s.ext_srv.stream_recv_window_target(s1), &Some(target_stream))?;
                {
                    s.tmap.clear();
                    let trl_val = &buf[..buf.len().min(32)];
                    if s.tmap.insert(b"x-fuzz-trl", trl_val).is_ok() {
                        s.tw.clear();
                        let _ = s.ext_srv.send_response(s1, &[(b":status", b"200")], false, &mut s.tw);
                        let mut tpos = 0usize;
                        while tpos < s.tw.len() {
                            tpos += dbg_ctx("h2 trl resp feed", s.ext_cli.feed_frame(&s.tw[tpos..]))?.1;
                        }
                        s.tw.clear();
                        match s.ext_srv.send_trailers_map(s1, &s.tmap, &mut s.tw) {
                            Ok(_) => ceq("h2 trl feed", &dbg_ctx("h2 trl feed", s.ext_cli.feed_frame(&s.tw))?.0, &H2Event::Trailers { stream_id: s1 })?,
                            Err(marbhttp_h2::H2Error::InvalidHeaderValue) => {
                                ensure!(trl_val.first().is_some_and(|&b| b == b' ' || b == b'\t') || trl_val.last().is_some_and(|&b| b == b' ' || b == b'\t'), "h2 send_trailers_map rejected non-OWS HeaderMap value")
                            }
                            Err(e) => return Err(format!("h2 send_trailers_map unexpected error: {e:?}")),
                        }
                    }
                }
            }
            for conn in [&mut s.ext_srv, &mut s.ext_cli] {
                drive_stateful("h2 stateful", buf, |sl| conn.feed_frame(sl).map(|(_, n)| n).map_err(|e| assert!(e.scope().is_valid())))?;
            }
            Ok(())
        })
    }
    fn chk_h3_err<T>(ctx: &str, res: Result<T, marbhttp_h3::H3Error>) -> Result<(), String> {
        match res {
            Ok(_) => Ok(()),
            Err(e) => chk_scope(ctx, e.scope()),
        }
    }
    struct H3OracleScratch {
        se: Vec<u8>,
        eb: Vec<u8>,
        es: Vec<u8>,
        db: Vec<u8>,
        w: Vec<u8>,
        ps_w: Vec<u8>,
        got_uni: Vec<u8>,
        got_bidi: Vec<u8>,
        got_cap: Vec<u8>,
        got_pd: Vec<u8>,
        got_dg: Vec<u8>,
        sc: marbhttp_h3::QpackScratch,
        sc2: marbhttp_h3::QpackScratch,
        sc_blk: marbhttp_h3::QpackScratch,
        enc_dec: marbhttp_h3::QpackDecoder,
        dec: marbhttp_h3::QpackDecoder,
        dec2: marbhttp_h3::QpackDecoder,
        ddyn: marbhttp_h3::QpackDecoder,
        bdec_rt: marbhttp_h3::QpackDecoder,
        wdec: marbhttp_h3::QpackDecoder,
        bdec: marbhttp_h3::QpackDecoder,
        hc: marbhttp_h3::H3Connection,
        hs: marbhttp_h3::H3Connection,
        hl: marbhttp_h3::H3Connection,
        cli: marbhttp_h3::transport::H3TransportDriver,
        srv: marbhttp_h3::transport::H3TransportDriver,
        p_cli: marbhttp_h3::transport::H3TransportDriver,
        p_srv: marbhttp_h3::transport::H3TransportDriver,
        fdrv: marbhttp_h3::transport::H3TransportDriver,
        fpush: marbhttp_h3::H3Connection,
        fcap: marbhttp_h3::H3Connection,
        cli_tx: MemQuic,
        srv_tx: MemQuic,
        p_cli_tx: MemQuic,
        p_srv_tx: MemQuic,
        ftx: MemQuic,
    }
    impl H3OracleScratch {
        fn new() -> Self {
            use marbhttp_h3::{transport::H3TransportDriver, H3Config, H3Connection, H3Role, QpackDecoder, QpackScratch};
            let srv_cfg = wt_h3_cfg(H3Role::Server);
            let cli_cfg = wt_h3_cfg(H3Role::Client);
            Self {
                se: Vec::new(),
                eb: Vec::new(),
                es: Vec::new(),
                db: Vec::new(),
                w: Vec::new(),
                ps_w: Vec::new(),
                got_uni: Vec::new(),
                got_bidi: Vec::new(),
                got_cap: Vec::new(),
                got_pd: Vec::new(),
                got_dg: Vec::new(),
                sc: QpackScratch::new(),
                sc2: QpackScratch::new(),
                sc_blk: QpackScratch::new(),
                enc_dec: QpackDecoder::new(4096, 0),
                dec: QpackDecoder::new(4096, 0),
                dec2: QpackDecoder::new(4096, 0),
                ddyn: QpackDecoder::new(4096, 0),
                bdec_rt: QpackDecoder::new(4096, 4),
                wdec: QpackDecoder::new(4096, 0),
                bdec: QpackDecoder::new(4096, 4),
                hc: H3Connection::new(H3Config::new()),
                hs: H3Connection::new_established(H3Config::new().with_enable_connect_protocol(true)),
                hl: H3Connection::new_client_established(H3Config::new()),
                cli: H3TransportDriver::new(H3Connection::new(cli_cfg)),
                srv: H3TransportDriver::new(H3Connection::new(srv_cfg)),
                p_cli: H3TransportDriver::new(H3Connection::new(cli_cfg)),
                p_srv: H3TransportDriver::new(H3Connection::new(srv_cfg)),
                fdrv: H3TransportDriver::new(H3Connection::new_established(srv_cfg)),
                fpush: H3Connection::new_client_established(cli_cfg),
                fcap: H3Connection::new_established(srv_cfg),
                cli_tx: MemQuic::default(),
                srv_tx: MemQuic::default(),
                p_cli_tx: MemQuic::default(),
                p_srv_tx: MemQuic::default(),
                ftx: MemQuic::default(),
            }
        }
    }
    pub(super) fn verify_h3_invariants(buf: &[u8]) -> Result<(), String> {
        use marbhttp_h3::{
            decode_capsule, decode_h3_datagram, decode_varint, decode_varint_minimal, detect_stateless_reset, encode_capsule, encode_connection_close, encode_h3_datagram, encode_h3_frame, encode_h3_settings,
            encode_quic_packet_header, encode_varint, parse_connection_close, parse_h3_frame, parse_quic_packet_header, validate_h3_request, validate_h3_response, validate_h3_trailers, H3Config, H3Connection, H3Frame,
            H3SettingsIter, QpackDecodeStatus, QpackDecoder, QpackEncoder, QuicLifecycle, QuicPacketHeader, UniStreamType, ZeroRttPolicy,
        };
        static QPACK_FRESH: std::sync::OnceLock<(QpackDecoder, QpackDecoder)> = std::sync::OnceLock::new();
        static QPACK_WARM: std::sync::OnceLock<(Vec<u8>, Vec<u8>, QpackDecoder)> = std::sync::OnceLock::new();
        static H3_FRESH: std::sync::OnceLock<(H3Connection, H3Connection, H3Connection)> = std::sync::OnceLock::new();
        thread_local! {
            static H3_SCRATCH: std::cell::RefCell<H3OracleScratch> = std::cell::RefCell::new(H3OracleScratch::new());
        }
        let (qfresh0, qfresh4) = QPACK_FRESH.get_or_init(|| (QpackDecoder::new(4096, 0), QpackDecoder::new(4096, 4)));
        let (ws, wb, warm_dec) = QPACK_WARM.get_or_init(|| {
            let (mut s, mut b) = (Vec::new(), Vec::new());
            QpackEncoder::new(4096, true).encode_field_section(&[(b":authority", b"api.example.com"), (b"x-qpack", b"dyn-1")], &mut b, Some(&mut s));
            let mut wd = QpackDecoder::new(4096, 0);
            wd.feed_encoder_stream(&s).expect("QPACK warm encoder stream");
            (s, b, wd)
        });
        let (hc_tpl, hs_tpl, hl_tpl) =
            H3_FRESH.get_or_init(|| (H3Connection::new(H3Config::new()), H3Connection::new_established(H3Config::new().with_enable_connect_protocol(true)), H3Connection::new_client_established(H3Config::new())));
        H3_SCRATCH.with(|cell| {
            let s = &mut *cell.borrow_mut();
            if let Ok((v, n)) = decode_varint(buf) {
                let mut tmp = [0u8; 8];
                let m = dbg(encode_varint(v, &mut tmp))?;
                ensure!(matches!(n, 1 | 2 | 4 | 8) && n <= buf.len() && v < (1u64 << 62) && m <= n, "varint bounds");
                ceq("varint rt", &dbg(decode_varint(&tmp[..m]))?, &(v, m))?;
                ceq("varint min", &decode_varint_minimal(buf).is_ok(), &(m == n))?;
            }
            if let Ok((ust, n)) = UniStreamType::decode(buf) {
                ensure!(n <= buf.len(), "uni n={n}");
                check_enc_rt!("h3 uni", ust, |v| ust.encode(v), |sl| ust.encode(sl), UniStreamType::decode);
            }
            if let Ok((sid, pl)) = decode_h3_datagram(buf)
                && let Ok(d) = check_sink_enc("h3 dgram", |v| encode_h3_datagram(sid, pl, v), |sl| encode_h3_datagram(sid, pl, sl))
            {
                ceq("h3 dgram rt", &dbg(decode_h3_datagram(&d))?, &(sid, pl))?;
            }
            if let Ok((cap, n)) = decode_capsule(buf, 65_536) {
                ensure!(n <= buf.len(), "cap n={n}");
                check_enc_rt!("h3 capsule", cap, |v| encode_capsule(&cap, v), |sl| encode_capsule(&cap, sl), |b| decode_capsule(b, 65_536));
            }
            check_capsule_reader_split!("capsule reader full vs split", marbhttp_h3::CapsuleReader, buf);
            if let Ok((qh, n)) = parse_quic_packet_header(buf, 8) {
                ensure!(n <= buf.len(), "quic n={n}");
                check_enc_rt!("quic hdr", qh, |v| encode_quic_packet_header(&qh, v), |sl| encode_quic_packet_header(&qh, sl), |b| parse_quic_packet_header(b, 8));
                match qh {
                    QuicPacketHeader::VersionNegotiation { versions, .. } => ensure!(qh.encryption_level().is_none() && qh.version_list().is_some_and(|vl| vl.len() == versions.len() / 4), "quic VN invariant"),
                    QuicPacketHeader::Retry { .. } => ensure!(qh.encryption_level().is_none() && qh.version_list().is_none(), "quic Retry invariant"),
                    _ => ensure!(qh.encryption_level().is_some() && qh.version_list().is_none(), "quic pkt encryption_level invariant"),
                }
                let (mut ql_fresh, mut ql_est) = (QuicLifecycle::new(ZeroRttPolicy::RejectNonIdempotent), QuicLifecycle::established(ZeroRttPolicy::RejectNonIdempotent));
                chk_h3_err("ql_fresh init", ql_fresh.on_client_initial(buf.len(), &qh))?;
                chk_h3_err("ql_fresh 0rtt", ql_fresh.on_zero_rtt_packet(&qh))?;
                chk_h3_err("ql_est short", ql_est.on_short_header(&qh))?;
            }
            if let Ok((cc, n)) = parse_connection_close(buf) {
                ensure!(n <= buf.len(), "quic cc n={n}");
                check_enc_rt!("quic cc", cc, |v| encode_connection_close(&cc, v), |sl| encode_connection_close(&cc, sl), parse_connection_close);
            }
            if buf.len() >= 21 {
                let mut tok = [0u8; 16];
                tok.copy_from_slice(&buf[buf.len() - 16..]);
                ceq("stateless reset", &detect_stateless_reset(buf, &tok), &((buf[0] & 0xc0) == 0x40))?;
            }
            let pf = parse_h3_frame(buf, 65_536);
            if let Ok((ref f, c)) = pf {
                ensure!(c > 0 && c <= buf.len(), "h3 frame c={c}");
                if let H3Frame::Settings { payload } = *f
                    && let Ok(st) = H3SettingsIter::new(payload).collect::<Result<Vec<_>, _>>()
                {
                    s.se.clear();
                    dbg(encode_h3_settings(&st, &mut s.se))?;
                    let (H3Frame::Settings { payload: rp }, _) = dbg(parse_h3_frame(&s.se, 65_536))? else {
                        return Err("not Settings".into());
                    };
                    ceq("h3 settings rt", &dbg(H3SettingsIter::new(rp).collect::<Result<Vec<_>, _>>())?, &st)?;
                }
                check_enc_rt!("h3 frame", *f, |v| encode_h3_frame(f, v), |sl| encode_h3_frame(f, sl), |b| parse_h3_frame(b, 65_536));
            }
            s.enc_dec.clone_from(qfresh0);
            chk_h3_err("qpack enc err", s.enc_dec.feed_encoder_stream(buf))?;
            s.dec.clone_from(qfresh0);
            let sec_cfg = SecureConfig::new();
            if s.dec.decode_field_section(buf, &mut s.sc, 65_536).is_ok() {
                let (vr, vs, vt) = (validate_h3_request(&s.sc, &sec_cfg), validate_h3_response(&s.sc, &sec_cfg), validate_h3_trailers(&s.sc, &sec_cfg));
                check_head_mutually_exclusive("h3", vr.as_ref().ok().map(|h| (h.method(&s.sc), h.content_length)), vs.as_ref().ok().map(|h| (h.status, h.content_length)), vt.is_ok(), sec_cfg.max_content_length)?;
                let pairs = qpack_pairs(&s.sc);
                let refs: Vec<(&[u8], &[u8])> = pairs.iter().map(|(k, v)| (k.as_slice(), v.as_slice())).collect();
                s.eb.clear();
                s.es.clear();
                s.db.clear();
                s.dec2.clone_from(qfresh0);
                s.ddyn.clone_from(qfresh0);
                s.bdec_rt.clone_from(qfresh4);
                QpackEncoder::new(0, true).encode_field_section(&refs, &mut s.eb, None);
                dbg(s.dec2.decode_field_section(&s.eb, &mut s.sc2, 65_536))?;
                ceq("qpack rt", &pairs, &qpack_pairs(&s.sc2))?;
                let mut qenc_dyn = QpackEncoder::new(4096, true);
                qenc_dyn.encode_field_section(&refs, &mut s.db, Some(&mut s.es));
                match dbg(s.bdec_rt.decode_field_section_or_block(8, &s.db, &mut s.sc_blk, 65_536))? {
                    QpackDecodeStatus::Decoded(_) => ceq("qpack blk immediate", &pairs, &qpack_pairs(&s.sc_blk))?,
                    QpackDecodeStatus::Blocked { .. } => {
                        dbg(s.bdec_rt.feed_encoder_stream(&s.es))?;
                        let Some(Ok((8, _))) = s.bdec_rt.pop_unblocked(&mut s.sc_blk) else {
                            return Err("qpack dyn unblock failed".into());
                        };
                        ceq("qpack dyn unblock rt", &pairs, &qpack_pairs(&s.sc_blk))?;
                    }
                }
                for (lbl, cap) in [("qpack dyn rt", None), ("qpack dyn shrink rt", Some(128))] {
                    if let Some(c) = cap {
                        s.es.clear();
                        s.db.clear();
                        qenc_dyn.set_max_table_capacity(c, Some(&mut s.es));
                        qenc_dyn.encode_field_section(&refs, &mut s.db, Some(&mut s.es));
                    }
                    dbg(s.ddyn.feed_encoder_stream(&s.es).and_then(|_| s.ddyn.decode_field_section(&s.db, &mut s.sc2, 65_536)))?;
                    ceq(lbl, &pairs, &qpack_pairs(&s.sc2))?;
                }
            }
            s.wdec.clone_from(warm_dec);
            s.bdec.clone_from(qfresh4);
            let mut unblocked_6 = false;
            let (blocked_buf, blocked_wb) = (
                matches!(s.bdec.decode_field_section_or_block(4, buf, &mut s.sc, 65_536), Ok(QpackDecodeStatus::Blocked { .. })),
                matches!(s.bdec.decode_field_section_or_block(6, wb, &mut s.sc, 65_536), Ok(QpackDecodeStatus::Blocked { .. })),
            );
            dbg(s.bdec.feed_encoder_stream(ws))?;
            let mut popped = 0usize;
            while let Some(res) = s.bdec.pop_unblocked(&mut s.sc) {
                popped += 1;
                match res {
                    Ok((6, _)) => unblocked_6 = true,
                    Ok(_) => {}
                    Err(e) => chk_scope("qpack pop err", e.scope())?,
                }
            }
            ensure!(!blocked_wb || unblocked_6, "qpack blocked stream 6 failed to unblock");
            if popped < usize::from(blocked_buf) + usize::from(blocked_wb) {
                ensure!(blocked_buf && s.bdec.cancel_stream(4) && !s.bdec.cancel_stream(4), "qpack cancel_stream(4) failed for remaining blocked stream");
            }
            chk_h3_err("wdec h3 err", s.wdec.decode_field_section(buf, &mut s.sc, 65_536))?;
            s.hc.clone_from(hc_tpl);
            s.hs.clone_from(hs_tpl);
            s.hl.clone_from(hl_tpl);
            drive_stateful("h3 ctrl", buf, |sl| s.hc.feed_control_frame(sl).map(|(_, n)| n).map_err(|e| assert!(e.scope().is_valid())))?;
            fn drive_h3(tag: &str, buf: &[u8], pf_c: Option<usize>, mut f: impl FnMut(&[u8]) -> Result<usize, marbhttp_h3::H3Error>) -> Result<(), String> {
                let mut first = true;
                drive_stateful(tag, buf, |sl| {
                    let is_first = std::mem::replace(&mut first, false);
                    f(sl)
                        .inspect(|&n| {
                            if is_first && let Some(c) = pf_c {
                                assert_eq!(n, c, "{tag} c mismatch");
                            }
                        })
                        .map_err(|e| assert!(e.scope().is_valid()))
                })
            }
            let pf_c = pf.as_ref().ok().map(|&(_, c)| c);
            drive_h3("h3 srv", buf, pf_c, |sl| s.hs.feed_request_frame(0, sl, false).map(|(_, n)| n))?;
            drive_h3("h3 cli", buf, pf_c, |sl| s.hl.feed_response_frame(0, sl, false).map(|(_, n)| n))?;
            verify_h3_transport_and_wt_invariants(buf, s)
        })
    }
    #[derive(Clone, Copy)]
    enum QuicDir {
        Uni(bool),
        Bidi,
    }
    #[derive(Default)]
    struct MemQuic {
        uni: Vec<(u64, Vec<u8>)>,
        bidi: Vec<(u64, Vec<u8>, bool)>,
        dgrams: Vec<Vec<u8>>,
    }
    impl MemQuic {
        fn clear(&mut self) {
            self.uni.clear();
            self.bidi.clear();
            self.dgrams.clear();
        }
        fn deliver(&mut self, dir: QuicDir, ctx: &str, dst: &mut marbhttp_h3::transport::H3TransportDriver, dst_tx: &mut Self, mut on_ev: impl FnMut(marbhttp_h3::H3Event<'_>)) -> Result<(), String> {
            match dir {
                QuicDir::Uni(fin_last) => {
                    let chunks = std::mem::take(&mut self.uni);
                    let last = chunks.len().saturating_sub(1);
                    for (idx, (sid, data)) in chunks.into_iter().enumerate() {
                        dbg_ctx(ctx, dst.process_event(dst_tx, marbhttp_h3::transport::TransportEvent::UniStreamData { stream_id: sid, data: &data, fin: fin_last && idx == last }, |ev, _| on_ev(ev)))?;
                    }
                }
                QuicDir::Bidi => {
                    for (sid, data, fin) in std::mem::take(&mut self.bidi) {
                        dbg_ctx(ctx, dst.process_event(dst_tx, marbhttp_h3::transport::TransportEvent::BidiStreamData { stream_id: sid, data: &data, fin }, |ev, _| on_ev(ev)))?;
                    }
                }
            }
            Ok(())
        }
        fn deliver_dgrams(&mut self, ctx: &str, dst: &mut marbhttp_h3::transport::H3TransportDriver, dst_tx: &mut Self, mut on_ev: impl FnMut(marbhttp_h3::H3Event<'_>)) -> Result<(), String> {
            for dg in std::mem::take(&mut self.dgrams) {
                dbg_ctx(ctx, dst.process_event(dst_tx, marbhttp_h3::transport::TransportEvent::Datagram { data: &dg }, |ev, _| on_ev(ev)))?;
            }
            Ok(())
        }
        fn expect(&mut self, dir: QuicDir, ctx: &str, msg: &str, dst: &mut marbhttp_h3::transport::H3TransportDriver, dst_tx: &mut Self, mut pred: impl FnMut(marbhttp_h3::H3Event<'_>) -> bool) -> Result<(), String> {
            let mut got = false;
            self.deliver(dir, ctx, dst, dst_tx, |ev| got |= pred(ev))?;
            ensure!(got, "{msg}");
            Ok(())
        }
        fn collect_into(
            &mut self, dir: QuicDir, ctx: &str, dst: &mut marbhttp_h3::transport::H3TransportDriver, dst_tx: &mut Self, out: &mut Vec<u8>, mut pick: impl FnMut(marbhttp_h3::H3Event<'_>) -> Option<&[u8]>,
        ) -> Result<(), String> {
            out.clear();
            self.deliver(dir, ctx, dst, dst_tx, |ev| {
                if let Some(d) = pick(ev) {
                    out.extend_from_slice(d);
                }
            })
        }
    }
    impl marbhttp_h3::transport::QuicTransport for MemQuic {
        type Error = ();
        fn send_uni_stream(&mut self, sid: u64, data: &[u8]) -> Result<usize, ()> {
            self.uni.push((sid, data.to_vec()));
            Ok(data.len())
        }
        fn send_bidi_stream(&mut self, sid: u64, data: &[u8], fin: bool) -> Result<usize, ()> {
            self.bidi.push((sid, data.to_vec(), fin));
            Ok(data.len())
        }
        fn close_connection(&mut self, _: marbhttp_h3::H3ErrorCode, _: &[u8]) -> Result<(), ()> {
            Ok(())
        }
        fn send_datagram(&mut self, data: &[u8]) -> Result<usize, ()> {
            self.dgrams.push(data.to_vec());
            Ok(data.len())
        }
        fn max_datagram_size(&self) -> Option<usize> {
            Some(1200)
        }
    }
    fn wt_h3_cfg(role: marbhttp_h3::H3Role) -> marbhttp_h3::H3Config {
        marbhttp_h3::H3Config::new().with_role(role).with_enable_connect_protocol(true).with_enable_h3_datagram(true).with_enable_webtransport(true)
    }
    fn h3_establish_wt_pair(
        cli_conn: marbhttp_h3::H3Connection, srv_conn: marbhttp_h3::H3Connection, protocol: &[u8], authority: &[u8], path: &[u8], do_alpn: bool,
    ) -> Result<(marbhttp_h3::transport::H3TransportDriver, marbhttp_h3::transport::H3TransportDriver), String> {
        use marbhttp_h3::transport::{H3TransportDriver, TransportEvent};
        let (mut cli_tx, mut srv_tx) = (MemQuic::default(), MemQuic::default());
        let (mut cli, mut srv) = (H3TransportDriver::new(cli_conn), H3TransportDriver::new(srv_conn));
        if do_alpn {
            for (d, tx) in [(&mut cli, &mut cli_tx), (&mut srv, &mut srv_tx)] {
                dbg_ctx("h3 alpn", d.process_event(tx, TransportEvent::HandshakeAlpn { alpn: b"h3" }, |_, _| {}))?;
                dbg_ctx("h3 confirm", d.process_event(tx, TransportEvent::HandshakeConfirmed, |_, _| {}))?;
            }
        }
        dbg_ctx("h3 cli ctrl", cli.open_local_control_stream(&mut cli_tx, 2))?;
        dbg_ctx("h3 srv ctrl", srv.open_local_control_stream(&mut srv_tx, 3))?;
        cli_tx.deliver(QuicDir::Uni(false), "srv feed ctrl", &mut srv, &mut srv_tx, |_| {})?;
        srv_tx.deliver(QuicDir::Uni(false), "cli feed ctrl", &mut cli, &mut cli_tx, |_| {})?;
        let wt_req: &[(&[u8], &[u8])] = &[(b":method", b"CONNECT"), (b":protocol", protocol), (b":scheme", b"https"), (b":authority", authority), (b":path", path)];
        dbg_ctx("wt send req", cli.send_request(&mut cli_tx, 0, wt_req, None, false))?;
        cli_tx.deliver(QuicDir::Bidi, "srv feed req", &mut srv, &mut srv_tx, |_| {})?;
        dbg_ctx("wt send resp", srv.send_response(&mut srv_tx, 0, &[(b":status", b"200")], None, false))?;
        srv_tx.deliver(QuicDir::Bidi, "cli feed resp", &mut cli, &mut cli_tx, |_| {})?;
        Ok((cli, srv))
    }
    fn h3_wt_established_pair() -> Result<&'static (marbhttp_h3::transport::H3TransportDriver, marbhttp_h3::transport::H3TransportDriver), String> {
        use marbhttp_h3::{transport::H3TransportDriver, H3Connection, H3Role};
        static PAIR: std::sync::OnceLock<Result<(H3TransportDriver, H3TransportDriver), String>> = std::sync::OnceLock::new();
        PAIR.get_or_init(|| h3_establish_wt_pair(H3Connection::new(wt_h3_cfg(H3Role::Client)), H3Connection::new(wt_h3_cfg(H3Role::Server)), b"webtransport", b"example.com", b"/wt", true)).as_ref().map_err(Clone::clone)
    }
    fn h3_push_established_pair() -> Result<&'static (marbhttp_h3::transport::H3TransportDriver, marbhttp_h3::transport::H3TransportDriver), String> {
        use marbhttp_h3::transport::H3TransportDriver;
        static PAIR: std::sync::OnceLock<Result<(H3TransportDriver, H3TransportDriver), String>> = std::sync::OnceLock::new();
        PAIR.get_or_init(|| {
            let (mut p_cli, mut p_srv) = h3_wt_established_pair()?.clone();
            let (mut p_cli_tx, mut p_srv_tx) = (MemQuic::default(), MemQuic::default());
            dbg_ctx("h3 send_max_push_id", p_cli.send_max_push_id(&mut p_cli_tx, 2))?;
            p_cli_tx.expect(QuicDir::Uni(false), "srv feed max_push_id", "missing MaxPushId", &mut p_srv, &mut p_srv_tx, |ev| matches!(ev, marbhttp_h3::H3Event::MaxPushId { push_id: 2 }))?;
            let push_req = get_pseudo_hdrs(b"example.com", b"/pushed");
            dbg_ctx("h3 push base req", p_cli.send_request(&mut p_cli_tx, 4, &get_pseudo_hdrs(b"example.com", b"/"), None, true))?;
            p_cli_tx.deliver(QuicDir::Bidi, "srv feed base req", &mut p_srv, &mut p_srv_tx, |_| {})?;
            dbg_ctx("h3 send_push_promise", p_srv.send_push_promise(&mut p_srv_tx, 4, 0, &push_req))?;
            p_srv_tx.expect(QuicDir::Bidi, "cli feed push_promise", "missing PushPromise", &mut p_cli, &mut p_cli_tx, |ev| matches!(ev, marbhttp_h3::H3Event::PushPromise { stream_id: 4, push_id: 0, .. }))?;
            dbg_ctx("h3 open_push_stream", p_srv.open_push_stream(&mut p_srv_tx, 7, 0))?;
            dbg_ctx("h3 send_push_response", p_srv.send_push_response(&mut p_srv_tx, 7, &[(b":status", b"200")], None, false))?;
            p_srv_tx.expect(QuicDir::Uni(false), "cli feed push hdr", "missing PushHeaders", &mut p_cli, &mut p_cli_tx, |ev| matches!(ev, marbhttp_h3::H3Event::PushHeaders { stream_id: 7, push_id: 0, .. }))?;
            Ok((p_cli, p_srv))
        })
        .as_ref()
        .map_err(Clone::clone)
    }
    fn verify_h3_transport_and_wt_invariants(buf: &[u8], s: &mut H3OracleScratch) -> Result<(), String> {
        use marbhttp_h3::{
            decode_capsule, decode_webtransport_bidi_header, decode_webtransport_capsule, decode_webtransport_uni_header, encode_close_webtransport_session, encode_webtransport_bidi_header,
            encode_webtransport_uni_header,
            transport::{H3TransportDriver, TransportEvent},
            Capsule, H3Connection, H3Event, H3Role,
        };
        static WT_FRESH_TEMPLATES: std::sync::OnceLock<(H3TransportDriver, H3Connection, H3Connection)> = std::sync::OnceLock::new();
        let srv_cfg = wt_h3_cfg(H3Role::Server);
        let (fdrv_tpl, fpush_tpl, fcap_tpl) = WT_FRESH_TEMPLATES.get_or_init(|| {
            let mut fcap = H3Connection::new_established(srv_cfg);
            fcap.register_webtransport_session(0).expect("WT session 0 template");
            (H3TransportDriver::new(H3Connection::new_established(srv_cfg)), H3Connection::new_client_established(wt_h3_cfg(H3Role::Client)), fcap)
        });
        if let Ok((sid, n)) = decode_webtransport_uni_header(buf) {
            ensure!(n <= buf.len(), "wt uni n={n}");
            check_enc_rt!("wt uni hdr", sid, |v| encode_webtransport_uni_header(sid, v), |sl| encode_webtransport_uni_header(sid, sl), decode_webtransport_uni_header);
        }
        if let Ok((sid, n)) = decode_webtransport_bidi_header(buf) {
            ensure!(n <= buf.len(), "wt bidi n={n}");
            check_enc_rt!("wt bidi hdr", sid, |v| encode_webtransport_bidi_header(sid, v), |sl| encode_webtransport_bidi_header(sid, sl), decode_webtransport_bidi_header);
        }
        if let Ok(msg_str) = std::str::from_utf8(buf)
            && msg_str.len() <= 1024
        {
            let code = buf.first().map_or(0u32, |&b| u32::from(b));
            let cc = check_sink_enc("wt close", |w| encode_close_webtransport_session(code, msg_str.as_bytes(), w), |sl| encode_close_webtransport_session(code, msg_str.as_bytes(), sl))?;
            ceq("wt close rt", &dbg_ctx("wt close dec", decode_webtransport_capsule(&cc, 65_536))?, &(Capsule::CloseWebTransportSession { error_code: code, message: msg_str.as_bytes() }, cc.len()))?;
        }
        let (wt_cli_tpl, wt_srv_tpl) = h3_wt_established_pair()?;
        s.cli.clone_from(wt_cli_tpl);
        s.srv.clone_from(wt_srv_tpl);
        s.cli_tx.clear();
        s.srv_tx.clear();
        let payload = &buf[..buf.len().min(64)];
        dbg_ctx("wt open uni", s.cli.open_webtransport_uni_stream(&mut s.cli_tx, 6, 0))?;
        dbg_ctx("wt send uni", s.cli.send_webtransport_uni_data(&mut s.cli_tx, 6, payload, true))?;
        s.cli_tx.collect_into(QuicDir::Uni(true), "srv feed wt uni", &mut s.srv, &mut s.srv_tx, &mut s.got_uni, |ev| match ev {
            H3Event::WebTransportUniData { data, .. } => Some(data),
            _ => None,
        })?;
        cbytes("wt uni rt", &s.got_uni, payload)?;
        dbg_ctx("wt open bidi", s.cli.open_webtransport_bidi_stream(&mut s.cli_tx, 4, 0))?;
        dbg_ctx("wt send bidi", s.cli.send_webtransport_bidi_data(&mut s.cli_tx, 4, payload, true))?;
        s.cli_tx.collect_into(QuicDir::Bidi, "srv feed wt bidi", &mut s.srv, &mut s.srv_tx, &mut s.got_bidi, |ev| match ev {
            H3Event::WebTransportBidiData { data, .. } => Some(data),
            _ => None,
        })?;
        cbytes("wt bidi rt", &s.got_bidi, payload)?;
        dbg_ctx("wt send capsule", s.cli.send_capsule(&mut s.cli_tx, 0, &Capsule::Datagram { payload }, false))?;
        s.cli_tx.collect_into(QuicDir::Bidi, "srv feed capsule", &mut s.srv, &mut s.srv_tx, &mut s.got_cap, |ev| match ev {
            H3Event::Data { data, .. } => Some(data),
            _ => None,
        })?;
        ceq("wt capsule data rt", &dbg_ctx("wt cap dec", decode_capsule(&s.got_cap, 65_536))?, &(Capsule::Datagram { payload }, s.got_cap.len()))?;
        dbg_ctx("wt send dgram", s.cli.send_datagram(&mut s.cli_tx, 0, payload))?;
        s.got_dg.clear();
        let mut saw_dg = false;
        s.cli_tx.deliver_dgrams("srv feed dgram", &mut s.srv, &mut s.srv_tx, |ev| {
            if let H3Event::Datagram { stream_id: 0, payload: p } = ev {
                s.got_dg.clear();
                s.got_dg.extend_from_slice(p);
                saw_dg = true;
            }
        })?;
        ensure!(saw_dg, "missing H3Event::Datagram");
        cbytes("wt dgram rt", &s.got_dg, payload)?;
        dbg_ctx("wt send drain", s.cli.send_capsule(&mut s.cli_tx, 0, &Capsule::DrainWebTransportSession, false))?;
        s.cli_tx.expect(QuicDir::Bidi, "srv feed drain", "missing WebTransportSessionDrain", &mut s.srv, &mut s.srv_tx, |ev| matches!(ev, H3Event::WebTransportSessionDrain { session_id: 0 }))?;
        let wt_code = u32::from(buf.first().copied().unwrap_or(7));
        dbg_ctx("wt send close", s.cli.send_capsule(&mut s.cli_tx, 0, &Capsule::CloseWebTransportSession { error_code: wt_code, message: b"done" }, true))?;
        s.cli_tx.expect(
            QuicDir::Bidi,
            "srv feed close",
            "missing WebTransportSessionClose",
            &mut s.srv,
            &mut s.srv_tx,
            |ev| matches!(ev, H3Event::WebTransportSessionClose { session_id: 0, error_code, message: b"done" } if error_code == wt_code),
        )?;
        {
            let (p_cli_tpl, p_srv_tpl) = h3_push_established_pair()?;
            s.p_cli.clone_from(p_cli_tpl);
            s.p_srv.clone_from(p_srv_tpl);
            s.p_cli_tx.clear();
            s.p_srv_tx.clear();
            s.got_pd.clear();
            let mut got_pt = false;
            dbg_ctx("h3 send_push_data", s.p_srv.send_push_data(&mut s.p_srv_tx, 7, payload, false))?;
            dbg_ctx("h3 send_push_trailers", s.p_srv.send_push_trailers(&mut s.p_srv_tx, 7, &[(b"x-push-digest", b"ok")]))?;
            s.p_srv_tx.deliver(QuicDir::Uni(true), "cli feed push uni", &mut s.p_cli, &mut s.p_cli_tx, |ev| match ev {
                H3Event::PushData { stream_id: 7, push_id: 0, data, .. } => s.got_pd.extend_from_slice(data),
                H3Event::PushTrailers { stream_id: 7, push_id: 0 } => got_pt = true,
                _ => {}
            })?;
            ensure!(got_pt, "missing PushTrailers");
            cbytes("h3 push data rt", &s.got_pd, payload)?;
        }
        dbg_ctx("h3 flush", s.cli.flush_pending(&mut s.cli_tx))?;
        ensure!(!s.cli.has_pending_writes(), "MemQuic should leave no pending writes");
        s.fdrv.clone_from(fdrv_tpl);
        s.ftx.clear();
        for (tag, ev) in [
            ("fdrv bidi", TransportEvent::BidiStreamData { stream_id: 8, data: buf, fin: true }),
            ("fdrv uni", TransportEvent::UniStreamData { stream_id: 10, data: buf, fin: false }),
            ("fdrv dgram", TransportEvent::Datagram { data: buf }),
        ] {
            chk_h3_err(tag, s.fdrv.process_event(&mut s.ftx, ev, |_, _| {}))?;
        }
        s.fpush.clone_from(fpush_tpl);
        chk_h3_err("fpush bind", s.fpush.bind_push_stream(7, buf))?;
        chk_h3_err("fpush feed", s.fpush.feed_push_frame(7, buf, true))?;
        chk_h3_err("fpush finish", s.fpush.finish_push_stream(7))?;
        s.fcap.clone_from(fcap_tpl);
        chk_h3_err("fcap feed", s.fcap.feed_capsule_data(0, buf, true, |_, _| {}))?;
        {
            use marbhttp_h3::masque::{
                decode_h3_masque_datagram, decode_ip_capsule_raw, decode_masque_context_zero, decode_masque_datagram, encode_address_assign, encode_address_request, encode_h3_masque_datagram, encode_masque_datagram,
                encode_route_advertisement, IpCapsule, CAPSULE_TYPE_ADDRESS_ASSIGN, CAPSULE_TYPE_ADDRESS_REQUEST, CAPSULE_TYPE_ROUTE_ADVERTISEMENT, MASQUE_CONTEXT_ID_ZERO,
            };
            if let Ok((cid, pl)) = decode_masque_datagram(buf) {
                let mw = check_sink_enc("masque dg", |w| encode_masque_datagram(cid, pl, w), |sl| encode_masque_datagram(cid, pl, sl))?;
                ceq("masque dg rt", &dbg_ctx("masque dg dec", decode_masque_datagram(&mw))?, &(cid, pl))?;
                ceq("masque ctx0", &dbg_ctx("masque ctx0", decode_masque_context_zero(&mw))?, &((cid == MASQUE_CONTEXT_ID_ZERO).then_some(pl)))?;
            }
            if let Ok((sid, cid, pl)) = decode_h3_masque_datagram(buf) {
                check_sink_rt(
                    "h3 masque dg",
                    |w| encode_h3_masque_datagram(sid, cid, pl, w),
                    |sl| encode_h3_masque_datagram(sid, cid, pl, sl),
                    |w| ceq("h3 masque dg rt", &dbg_ctx("h3 masque dg dec", decode_h3_masque_datagram(w))?, &(sid, cid, pl)),
                )?;
            }
            for cty in [CAPSULE_TYPE_ADDRESS_ASSIGN, CAPSULE_TYPE_ADDRESS_REQUEST, CAPSULE_TYPE_ROUTE_ADVERTISEMENT] {
                if let Ok(ip_cap) = decode_ip_capsule_raw(cty, buf) {
                    s.w.clear();
                    match ip_cap {
                        IpCapsule::AddressAssign(it) => dbg_ctx("ip assign rt", encode_address_assign(&it.collect::<Vec<_>>(), &mut s.w))?,
                        IpCapsule::AddressRequest(it) => dbg_ctx("ip req rt", encode_address_request(&it.collect::<Vec<_>>(), &mut s.w))?,
                        IpCapsule::RouteAdvertisement(it) => dbg_ctx("ip route rt", encode_route_advertisement(&it.collect::<Vec<_>>(), &mut s.w))?,
                    };
                }
            }
            let icmp_assigned = [marbhttp_h3::masque::AssignedAddress { request_id: 1, addr: std::net::IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 1)), prefix_len: 32 }];
            let icmp_routes =
                [marbhttp_h3::masque::IpAddressRange { start: std::net::IpAddr::V4(std::net::Ipv4Addr::new(198, 51, 100, 0)), end: std::net::IpAddr::V4(std::net::Ipv4Addr::new(198, 51, 100, 255)), ip_protocol: 0 }];
            let parsed_icmp = marbhttp_h3::masque::parse_icmp_error_packet(buf);
            let valid_icmp = marbhttp_h3::masque::validate_tunneled_icmp_error(buf, &icmp_assigned, &icmp_routes);
            if valid_icmp.is_ok() {
                ceq("icmp validate matches parse", &parsed_icmp, &valid_icmp)?;
            }
            if let Ok(entries) = marbhttp_h3::masque::parse_proxy_status(buf) {
                s.ps_w.clear();
                dbg_ctx("proxy_status re-encode", marbhttp_h3::masque::encode_proxy_status(&entries, &mut s.ps_w))?;
                let entries2 = dbg_ctx("proxy_status re-parse", marbhttp_h3::masque::parse_proxy_status(&s.ps_w))?;
                ceq("proxy_status rt count", &entries.len(), &entries2.len())?;
            }
            let _ = marbhttp_h3::check_same_origin(buf, b"https", b"wt.example");
        }
        ensure!(s.fdrv.buffered_stream_bytes() <= srv_cfg.max_total_buffered_bytes, "H3TransportDriver buffered_stream_bytes exceeded cap");
        Ok(())
    }
    pub fn verify_static_protocol_invariants() -> Result<(), String> {
        use marbhttp_body::{Body as _, Empty};
        use marbhttp_h2::{encode_frame, parse_frame, Frame, H2Config, H2Connection, H2Error, H2Event, OriginIter, CLIENT_PREFACE, MIN_MAX_FRAME_SIZE};
        use marbhttp_h3::{decode_webtransport_capsule, encode_drain_webtransport_session, Capsule, EncryptionLevel, H3Error, QuicLifecycle, QuicPacketHeader, ZeroRttPolicy, MIN_INITIAL_DATAGRAM_LEN, QUIC_VERSION_1};
        use marbhttp_header::media::{format_content_encoding_into, parse_content_encoding, ContentCoding};
        let mut fbuf = [0u8; 32];
        let fn_ = format_content_encoding_into(&[ContentCoding::Gzip, ContentCoding::Br], &mut fbuf).ok_or("format_content_encoding_into")?;
        let parsed_c = dbg_ctx("ce fixed", parse_content_encoding(&fbuf[..fn_]))?;
        ensure!(parsed_c.contains_coding(ContentCoding::Gzip) && parsed_c.contains_coding(ContentCoding::Br), "ce contains_coding");
        ceq(
            "mp byteranges_wire_len",
            &marbhttp_body::multipart::byteranges_wire_len(b"bnd", b"text/plain", 100, &[(0, 9), (20, 29)]),
            &marbhttp_body_secure::multipart::byteranges_wire_len(b"bnd", b"text/plain", 100, &[(0, 9), (20, 29)]),
        )?;
        let empty = Empty::<&[u8]>::new();
        ensure!(empty.is_end_stream() && empty.size_hint().exact() == Some(0), "Empty Body invariant");
        let ec = dbg_ctx("Empty collect", empty.collect().collect())?;
        ensure!(ec.body.is_empty() && ec.trailers.is_empty(), "Empty collect not empty");
        let (mut es, mut ext_w, mut t_out) = (Vec::new(), Vec::new(), Vec::new());
        dbg(encode_frame(&Frame::Settings { ack: false, payload: &[] }, &mut es))?;
        let (mut ext_srv, mut ext_cli) = h2_establish_pair(H2Config::new(), H2Config::new(), false)?;
        let origin_list = [b"https://example.com".as_slice(), b"https://cdn.example.com".as_slice()];
        dbg_ctx("send_origin", ext_srv.send_origin(&origin_list, &mut ext_w))?;
        if let (H2Event::Origin { payload }, n) = dbg_ctx("feed_origin", ext_cli.feed_frame(&ext_w))? {
            ceq("ORIGIN rt", &(n, dbg_ctx("OriginIter", OriginIter::new(payload).collect::<Result<Vec<_>, _>>())?), &(ext_w.len(), origin_list.to_vec()))?;
        } else {
            return Err("expected H2Event::Origin".into());
        }
        let mut t_set = H2Connection::new(H2Config::new().with_settings_ack_timeout_us(1_000));
        dbg_ctx("timer send_settings", t_set.send_local_settings(&mut t_out))?;
        t_out.clear();
        ceq("poll_timers arm", &dbg_ctx("poll_timers 0", t_set.poll_timers(0, &mut t_out))?, &0)?;
        ceq("poll_timers before", &dbg_ctx("poll_timers 999", t_set.poll_timers(999, &mut t_out))?, &0)?;
        ceq("poll_timers settings timeout", &t_set.poll_timers(1_000, &mut t_out), &Err(H2Error::SettingsTimeout))?;
        let mut t_ka = H2Connection::new(H2Config::new().with_keep_alive_interval_us(500).with_keep_alive_timeout_us(200).with_keep_alive_while_idle(true));
        dbg_ctx("ka preface", t_ka.feed_preface(CLIENT_PREFACE))?;
        dbg_ctx("ka settings", t_ka.feed_frame(&es))?;
        t_out.clear();
        ceq("ka poll 0", &dbg_ctx("ka poll 0", t_ka.poll_timers(0, &mut t_out))?, &0)?;
        let pn = dbg_ctx("ka poll 500", t_ka.poll_timers(500, &mut t_out))?;
        ensure!(pn == 17 && t_out.len() == 17 && matches!(parse_frame(&t_out, MIN_MAX_FRAME_SIZE), Ok((Frame::Ping { ack: false, .. }, 17))), "ka poll_timers did not emit PING");
        ceq("ka timeout", &t_ka.poll_timers(700, &mut t_out), &Err(H2Error::KeepAliveTimeout))?;
        let (dcid, scid) = ([1u8; 8], [2u8; 8]);
        let init_hdr = QuicPacketHeader::Initial { version: QUIC_VERSION_1, dcid: &dcid, scid: &scid, token: &[], payload_len: 120, pn_len: 1 };
        let z_hdr = QuicPacketHeader::ZeroRtt { version: QUIC_VERSION_1, dcid: &dcid, scid: &scid, payload_len: 32, pn_len: 1 };
        let hs_hdr = QuicPacketHeader::Handshake { version: QUIC_VERSION_1, dcid: &dcid, scid: &scid, payload_len: 32, pn_len: 1 };
        let sh_hdr = QuicPacketHeader::ShortOneRtt { spin_bit: false, key_phase: true, pn_len: 1, dcid: &dcid };
        for policy in [ZeroRttPolicy::RejectNonIdempotent, ZeroRttPolicy::AllowAll, ZeroRttPolicy::Disabled] {
            let mut ql = QuicLifecycle::new(policy);
            ensure!(ql.level() == EncryptionLevel::Initial && ql.zero_rtt_policy() == policy && ql.remaining_amplification_budget() == 0 && !ql.can_send_bytes(1), "QuicLifecycle init");
            dbg_ctx("ql init", ql.on_client_initial(MIN_INITIAL_DATAGRAM_LEN, &init_hdr))?;
            ceq("ql amp budget", &ql.remaining_amplification_budget(), &(MIN_INITIAL_DATAGRAM_LEN as u64 * 3))?;
            dbg_ctx("ql send 3x", ql.record_sent_bytes(MIN_INITIAL_DATAGRAM_LEN * 3))?;
            ceq("ql amp cap", &ql.record_sent_bytes(1), &Err(H3Error::AntiAmplificationLimit))?;
            match policy {
                ZeroRttPolicy::Disabled => ceq("ql 0rtt disabled", &ql.on_zero_rtt_packet(&z_hdr), &Err(H3Error::ZeroRttReplayRejected))?,
                ZeroRttPolicy::RejectNonIdempotent => {
                    dbg_ctx("ql 0rtt safe", ql.on_zero_rtt_packet(&z_hdr))?;
                    ensure!(ql.check_method_allowed(b"GET").is_ok() && ql.check_method_allowed(b"POST") == Err(H3Error::ZeroRttReplayRejected), "ql 0rtt RejectNonIdempotent");
                }
                ZeroRttPolicy::AllowAll => {
                    dbg_ctx("ql 0rtt allow", ql.on_zero_rtt_packet(&z_hdr))?;
                    ensure!(ql.check_method_allowed(b"POST").is_ok(), "ql 0rtt AllowAll");
                }
            }
            dbg_ctx("ql alpn", ql.on_handshake_alpn(b"h3"))?;
            dbg_ctx("ql hs", ql.on_client_handshake(&hs_hdr))?;
            dbg_ctx("ql confirm", ql.confirm_handshake())?;
            ensure!(ql.level() == EncryptionLevel::OneRtt && ql.handshake_confirmed() && ql.address_validated() && ql.remaining_amplification_budget() == u64::MAX && ql.check_method_allowed(b"POST").is_ok(), "ql 1rtt");
            ensure!(dbg_ctx("ql short", ql.on_short_header(&sh_hdr))? && ql.key_updates() == 1, "ql key phase flip");
            dbg_ctx("ql path chal", ql.on_path_challenge())?;
            dbg_ctx("ql path resp", ql.on_path_response_migrated())?;
            ceq("ql migrations", &ql.migrations_completed(), &1)?;
            ql.on_stateless_reset();
            ensure!(ql.is_closed(), "ql stateless reset close");
        }
        let dc = check_sink_enc("wt drain", encode_drain_webtransport_session, |s| encode_drain_webtransport_session(s))?;
        ceq("wt drain rt", &dbg_ctx("wt drain dec", decode_webtransport_capsule(&dc, 65_536))?, &(Capsule::DrainWebTransportSession, dc.len()))?;
        cbytes("H2_EMPTY_SETTINGS", &es, H2_EMPTY_SETTINGS)?;
        {
            use marbhttp_body_secure::{CompactSecureChunkedEncoder, SecureChunkedEncoder};
            let mut sce_forb = SecureChunkedEncoder::new();
            ensure!(sce_forb.finish_with_trailers([(b"content-length".as_slice(), b"5".as_slice())], &mut Vec::new()).is_err(), "SecureChunkedEncoder accepted forbidden trailer");
            let mut sce_rej = dbg_ctx("sce rej allowlist", SecureChunkedEncoder::new().try_with_trailer_allowlist(&[b"x-digest"]))?;
            ensure!(sce_rej.finish_with_trailers([(b"x-other".as_slice(), b"1".as_slice())], &mut Vec::new()).is_err(), "SecureChunkedEncoder accepted non-allowlisted trailer");
            let allowlist = x_digest_allowlist()?;
            let mut cc_rej = CompactSecureChunkedEncoder::with_policy(SecureBodyConfig::default().with_encode_allowlist(allowlist));
            ensure!(cc_rej.finish_with_trailers([(b"X-Other".as_slice(), b"1".as_slice())], &mut Vec::new()).is_err(), "CompactSecureChunkedEncoder accepted non-allowlisted trailer");
        }
        {
            use marbhttp_header::KnownHeader;
            use marbhttp_header_secure::{ExtensiblePriority, HeaderMap, RequestHead, ResponseHead, StrictTransportSecurity, TypedHeader, TypedHeaderName};
            ensure!(
                StrictTransportSecurity::NAME == TypedHeaderName::Known(KnownHeader::StrictTransportSecurity)
                    && StrictTransportSecurity::NAME.as_known() == Some(KnownHeader::StrictTransportSecurity)
                    && StrictTransportSecurity::NAME.as_bytes() == b"strict-transport-security",
                "TypedHeaderName::Known mismatch"
            );
            ensure!(
                ExtensiblePriority::NAME == TypedHeaderName::Custom(b"priority") && ExtensiblePriority::NAME.as_known().is_none() && ExtensiblePriority::NAME.as_bytes() == b"priority",
                "TypedHeaderName::Custom mismatch"
            );
            let mut tmap = HeaderMap::new();
            let hsts = StrictTransportSecurity::new(31_536_000).with_include_sub_domains(true);
            dbg_ctx("typed_insert hsts", tmap.typed_insert(&hsts))?;
            ceq("typed_get hsts", &tmap.typed_try_get::<StrictTransportSecurity>(), &Ok(Some(hsts)))?;
            let prio = ExtensiblePriority { urgency: 1, incremental: true };
            let req_h = dbg_ctx("RequestHead typed_header", dbg_ctx("RequestHead new", RequestHead::new(b"GET", b"/"))?.typed_header(&prio))?;
            ceq("RequestHead typed_get", &req_h.headers().typed_try_get::<ExtensiblePriority>(), &Ok(Some(prio)))?;
            let resp_h = dbg_ctx("ResponseHead typed_header", dbg_ctx("ResponseHead new", ResponseHead::new(200))?.typed_header(&hsts))?;
            ceq("ResponseHead typed_get", &resp_h.headers().typed_try_get::<StrictTransportSecurity>(), &Ok(Some(hsts)))?;
            let snap: HeaderPairs = tmap.iter().map(|(k, v)| (k.to_vec(), v.to_vec())).collect();
            let bad_hdr = [SpanHeader { name: marbhttp_header::span::Span { off: 0, len: 3 }, value: marbhttp_header::span::Span { off: 4, len: 3 } }];
            ensure!(tmap.extend_from_headers(b"x-a\x00v\x00x", &bad_hdr).is_err(), "HeaderMap accepted NUL value");
            ceq("HeaderMap extend atomic", &tmap.iter().map(|(k, v)| (k.to_vec(), v.to_vec())).collect::<HeaderPairs>(), &snap)?;
        }
        {
            use marbhttp_h2::MAX_WINDOW_SIZE;
            let (mut bdp_srv, _) = h2_established_pair()?.clone();
            let _ = h2_wt_capsule_pair()?;
            let (ping_opaque, mut bdp_out) = (*b"bdpprobe", Vec::new());
            dbg_ctx("h2 send_bdp_ping", bdp_srv.send_bdp_ping(1_000, ping_opaque, &mut bdp_out))?;
            ensure!(matches!(parse_frame(&bdp_out, MIN_MAX_FRAME_SIZE), Ok((Frame::Ping { ack: false, opaque_data }, 17)) if opaque_data == ping_opaque), "send_bdp_ping frame mismatch");
            bdp_out.clear();
            let new_win = dbg_ctx("h2 on_bdp_ping_ack", bdp_srv.on_bdp_ping_ack(ping_opaque, 2_500, MAX_WINDOW_SIZE, &mut bdp_out))?;
            if let Some(w) = new_win {
                ensure!(w <= MAX_WINDOW_SIZE, "BDP window exceeded MAX_WINDOW_SIZE");
            }
        }
        {
            let (mut p_cli, mut p_srv) = h3_push_established_pair()?.clone();
            let (mut p_cli_tx, mut p_srv_tx) = (MemQuic::default(), MemQuic::default());
            dbg_ctx("h3 send_cancel_push", p_cli.send_cancel_push(&mut p_cli_tx, 1))?;
            p_cli_tx.expect(QuicDir::Uni(false), "srv feed cancel_push", "missing CancelPush", &mut p_srv, &mut p_srv_tx, |ev| matches!(ev, marbhttp_h3::H3Event::CancelPush { push_id: 1 }))?;
            p_srv.close_webtransport_session(&mut p_srv_tx, 0);
        }
        {
            use marbhttp_h2::{ErrorCode, ErrorScope, Setting, SettingId};
            let (mut esrv, mut ewire) = (H2Connection::new(H2Config::new().with_require_preface(false)), Vec::new());
            ensure!(
                esrv.send_local_settings_with_extensions(&[Setting { id: SettingId::MaxFrameSize, value: MIN_MAX_FRAME_SIZE }], &mut ewire) == Err(H2Error::ProtocolError) && ewire.is_empty(),
                "known SettingId must be rejected"
            );
            let mut psrv = H2Connection::new(H2Config::new().with_require_preface(false).with_keep_alive_min_ping_interval_us(300_000_000).with_keep_alive_max_ping_strikes(1).with_keep_alive_permit_without_stream(true));
            let (mut pf, mut pout) = (Vec::new(), Vec::new());
            dbg_ctx("enc ping", encode_frame(&Frame::Ping { ack: false, opaque_data: [1; 8] }, &mut pf))?;
            psrv.record_activity(1_000_000_000);
            dbg_ctx("ping 1", psrv.feed_frame_into(&pf, &mut pout))?;
            psrv.record_activity(1_001_000_000);
            dbg_ctx("ping 2 (strike 1)", psrv.feed_frame_into(&pf, &mut pout))?;
            pout.clear();
            psrv.record_activity(1_002_000_000);
            let fe = psrv.feed_frame_into(&pf, &mut pout).err().ok_or("expected PingStrikeLimitExceeded")?;
            ceq("ping strike err", &(fe.error, fe.error.error_code(), fe.error.scope()), &(H2Error::PingStrikeLimitExceeded, ErrorCode::EnhanceYourCalm, ErrorScope::Connection))?;
            ceq("ping strike goaway", &dbg_ctx("parse goaway", parse_frame(&pout, MIN_MAX_FRAME_SIZE))?.0, &Frame::GoAway { last_stream_id: 0, error_code: ErrorCode::EnhanceYourCalm, debug_data: b"too_many_pings" })?;
        }
        {
            use marbhttp_h3::masque::{
                decode_ip_capsule, encode_address_assign, encode_address_request, encode_route_advertisement, expand_connect_udp_template, AssignedAddress, IpAddressRange, IpCapsule, RequestedAddress,
            };
            use marbhttp_h3::{decode_capsule, encode_capsule, H3Config, H3Connection, H3Event};
            use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
            let udp_path = dbg_ctx("udp tpl", expand_connect_udp_template("/.well-known/masque/udp/{target_host}/{target_port}/", "2001:db8::1", 443))?;
            ceq("udp tpl val", &udp_path.as_str(), &"/.well-known/masque/udp/2001%3Adb8%3A%3A1/443/")?;
            let assigned = [AssignedAddress { request_id: 1, addr: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), prefix_len: 32 }];
            let requested = [RequestedAddress { request_id: 1, addr: IpAddr::V6(Ipv6Addr::UNSPECIFIED), prefix_len: 0 }];
            let routes = [IpAddressRange { start: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 0)), end: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 255)), ip_protocol: 0 }];
            macro_rules! chk_ip_cap {
                ($tag:literal, $enc:expr, $items:expr, $var:ident) => {{
                    let mut w = Vec::new();
                    dbg_ctx($tag, ($enc)($items, &mut w))?;
                    let (cap, _) = dbg_ctx($tag, decode_capsule(&w, 4096))?;
                    let IpCapsule::$var(it) = dbg_ctx($tag, decode_ip_capsule(cap))? else {
                        return Err(concat!("expected ", stringify!($var)).into());
                    };
                    ceq($tag, &it.collect::<Vec<_>>(), &$items.to_vec())?;
                }};
            }
            chk_ip_cap!("masque assign rt", encode_address_assign, &assigned, AddressAssign);
            chk_ip_cap!("masque req rt", encode_address_request, &requested, AddressRequest);
            chk_ip_cap!("masque route rt", encode_route_advertisement, &routes, RouteAdvertisement);
            let fc_caps = [
                Capsule::WtMaxData { max_data: 65 },
                Capsule::WtMaxStreamsBidi { max_streams: 4 },
                Capsule::WtMaxStreamsUni { max_streams: 2 },
                Capsule::WtDataBlocked { limit: 16 },
                Capsule::WtStreamsBlockedBidi { limit: 1 },
                Capsule::WtStreamsBlockedUni { limit: 1 },
            ];
            for fc in &fc_caps {
                check_enc_rt!("wt d15 fc", *fc, |v| encode_capsule(fc, v), |s| encode_capsule(fc, s), |b| decode_webtransport_capsule(b, 1024));
            }
            let d15_cfg = H3Config::new()
                .with_enable_connect_protocol(true)
                .with_enable_h3_datagram(true)
                .with_wt_enabled(true)
                .with_wt_max_sessions(4)
                .with_wt_initial_max_data(16)
                .with_wt_initial_max_streams_uni(1)
                .with_wt_initial_max_streams_bidi(1);
            let (mut dcli, mut dsrv) = h3_establish_wt_pair(H3Connection::new_client_established(d15_cfg), H3Connection::new_established(d15_cfg), b"webtransport-h3", b"wt15.example", b"/s", false)?;
            let (mut dctx, mut dstx, mut got_d15_fc) = (MemQuic::default(), MemQuic::default(), 0usize);
            dbg_ctx("d15 open uni 1", dcli.open_webtransport_uni_stream(&mut dctx, 6, 0))?;
            ensure!(dcli.open_webtransport_uni_stream(&mut dctx, 10, 0) == Err(H3Error::MaxConcurrentStreamsExceeded), "d15 uni stream credit");
            dbg_ctx("d15 send uni data", dcli.send_webtransport_uni_data(&mut dctx, 6, b"0123456789ab", false))?;
            ensure!(dcli.send_webtransport_uni_data(&mut dctx, 6, b"overflow", false) == Err(H3Error::BodyTooLarge), "d15 data credit");
            dbg_ctx("d15 grant uni", dsrv.send_capsule(&mut dstx, 0, &Capsule::WtMaxStreamsUni { max_streams: 2 }, false))?;
            dbg_ctx("d15 grant data", dsrv.send_capsule(&mut dstx, 0, &Capsule::WtMaxData { max_data: 64 }, false))?;
            dstx.deliver(QuicDir::Bidi, "d15 cli fc", &mut dcli, &mut dctx, |ev| got_d15_fc += usize::from(matches!(ev, H3Event::WebTransportMaxStreamsUni { .. } | H3Event::WebTransportMaxData { .. })))?;
            ceq("d15 fc events", &got_d15_fc, &2)?;
            dbg_ctx("d15 open uni 2", dcli.open_webtransport_uni_stream(&mut dctx, 10, 0))?;
            dbg_ctx("d15 send uni data 2", dcli.send_webtransport_uni_data(&mut dctx, 6, b"overflow", true))?;
        }
        {
            // Wave 46 static invariants: H2 Server Push, BodyTimeoutGuard, SetCookie removal, core TypedHeaders.
            let mk_push_pair = |enable_push: bool| -> Result<(H2Connection, H2Connection, u32), String> {
                let cfg = H2Config::new().with_require_preface(false).with_enable_push(enable_push);
                let (mut cli, mut srv, mut c2s, mut s2c) = (H2Connection::new_client(cfg), H2Connection::new(cfg), Vec::new(), Vec::new());
                dbg_ctx("h2 push cli settings", cli.send_local_settings(&mut c2s))?;
                dbg_ctx("h2 push srv settings", srv.send_local_settings(&mut s2c))?;
                dbg_ctx("h2 push srv feed settings", srv.feed_frame(&c2s))?;
                dbg_ctx("h2 push cli feed settings", cli.feed_frame(&s2c))?;
                c2s.clear();
                let sid = dbg_ctx("h2 push req", cli.send_request(&get_pseudo_hdrs(b"example.com", b"/"), true, &mut c2s))?;
                dbg_ctx("h2 push srv feed req", srv.feed_frame(&c2s))?;
                Ok((srv, cli, sid))
            };
            let (mut psrv, mut pcli, req_sid) = mk_push_pair(true)?;
            ensure!(psrv.peer_enable_push() && pcli.local_enable_push(), "h2 push settings negotiated");
            let mut w_s2c = Vec::new();
            let promised = dbg_ctx("h2 send_push_promise", psrv.send_push_promise(req_sid, &get_pseudo_hdrs(b"example.com", b"/app.js"), &mut w_s2c))?;
            ensure!(
                matches!(dbg_ctx("h2 cli feed push_promise", pcli.feed_frame(&w_s2c))?.0, H2Event::PushPromise { stream_id, promised_stream_id, .. } if stream_id == req_sid && promised_stream_id == promised),
                "h2 push promise event"
            );
            ensure!(pcli.is_pushed_stream(promised) && psrv.is_pushed_stream(promised), "h2 is_pushed_stream");
            let (mut def_srv, _, dsid) = mk_push_pair(false)?;
            ensure!(def_srv.send_push_promise(dsid, &get_pseudo_hdrs(b"example.com", b"/x"), &mut Vec::new()) == Err(H2Error::ProtocolError), "h2 push default disabled");

            use marbhttp_body_secure::timeout::{BodyTimeoutConfig, BodyTimeoutError, BodyTimeoutGuard};
            use std::time::Duration;
            let cfg = BodyTimeoutConfig::new().with_idle_timeout(Some(Duration::from_secs(5))).with_total_deadline(Some(Duration::from_secs(10))).with_min_bytes_per_sec(0);
            let mut guard = BodyTimeoutGuard::new(cfg);
            dbg_ctx("timeout guard ok", guard.record_progress(128, Duration::from_secs(1)))?;
            ceq("timeout guard idle err", &guard.check(Duration::from_secs(7)), &Err(BodyTimeoutError::IdleTimeout))?;
            guard.reset();
            for secs in [0, 4, 8] {
                dbg_ctx("timeout guard prog", guard.record_progress(16, Duration::from_secs(secs)))?;
            }
            ceq("timeout guard total err", &guard.check(Duration::from_secs(11)), &Err(BodyTimeoutError::TotalDeadlineExceeded))?;

            use marbhttp_header_secure::{
                auth::Credentials,
                cookie::{Cookie, SetCookie},
                link::Link,
                HeaderMap,
            };
            let mut wmap = HeaderMap::new();
            let creds = Credentials::Bearer(b"tok.123");
            dbg_ctx("typed Credentials", wmap.typed_insert(&creds))?;
            ceq("typed Credentials get", &wmap.typed_try_get::<Credentials<'_>>(), &Ok(Some(creds)))?;
            let ck = dbg_ctx("Cookie parse", Cookie::parse(b"session=abc; theme=dark"))?;
            dbg_ctx("typed Cookie", wmap.typed_insert(&ck))?;
            ensure!(wmap.typed_try_get::<Cookie<'_>>().ok().flatten().and_then(|c| c.get(b"session")) == Some(b"abc"), "typed Cookie get");
            let lnk = dbg_ctx("Link parse", Link::parse(b"</next>; rel=\"next\""))?;
            dbg_ctx("typed Link", wmap.typed_insert(&lnk))?;
            ensure!(wmap.typed_try_get::<Link<'_>>().ok().flatten().and_then(|l| l.find_rel(b"next")).is_some(), "typed Link get");
            let rem = SetCookie::removal(b"sid").with_path(b"/");
            let mut rem_w = Vec::new();
            dbg_ctx("SetCookie removal enc", rem.encode(&mut rem_w))?;
            let rem_p = dbg_ctx("SetCookie removal parse", SetCookie::parse(&rem_w))?;
            ensure!(rem_p.max_age == Some(0) && rem_p.value.is_empty(), "SetCookie removal semantics");
            let mut ub = marbhttp_header_secure::binary_http::BodyTracker::UNBOUNDED;
            dbg_ctx("BodyTracker::UNBOUNDED push", ub.push(1024))?;
            dbg_ctx("BodyTracker::UNBOUNDED finish", ub.finish())?;
            {
                use marbhttp_h2::{HeaderBlockScratch, HpackDecoder, HpackEncoder};
                let (mut henc, mut hdec, mut hsc, mut hwire) = (HpackEncoder::new(4096), HpackDecoder::default(), HeaderBlockScratch::new(), Vec::new());
                let wide_hdrs: [(&[u8], &[u8]); 20] = [
                    (b":method", b"GET"),
                    (b":scheme", b"https"),
                    (b":authority", b"wide.example"),
                    (b":path", b"/w62"),
                    (b"x-h01", b"v01"),
                    (b"x-h02", b"v02"),
                    (b"x-h03", b"v03"),
                    (b"x-h04", b"v04"),
                    (b"x-h05", b"v05"),
                    (b"x-h06", b"v06"),
                    (b"x-h07", b"v07"),
                    (b"x-h08", b"v08"),
                    (b"x-h09", b"v09"),
                    (b"x-h10", b"v10"),
                    (b"x-h11", b"v11"),
                    (b"x-h12", b"v12"),
                    (b"x-h13", b"v13"),
                    (b"x-h14", b"v14"),
                    (b"x-h15", b"v15"),
                    (b"x-h16", b"v16"),
                ];
                for _ in 0..2 {
                    hwire.clear();
                    henc.encode_into(&wide_hdrs, &mut hwire);
                    dbg_ctx("h2 >16-hdr HPACK dec", hdec.decode_into(&hwire, &mut hsc, 65_536))?;
                    ceq("h2 >16-hdr HPACK count", &hsc.len(), &20)?;
                }
            }
            {
                use marbhttp_h3::{QpackDecoder, QpackEncoder, QpackScratch};
                let (mut qenc, mut qdec, mut qsc, mut qes, mut qfb) = (QpackEncoder::new(4096, true), QpackDecoder::new(4096, 4), QpackScratch::new(), Vec::new(), Vec::new());
                for path in [&b"/tpl/a"[..], &b"/tpl/b"[..], &b"/tpl/a"[..]] {
                    qes.clear();
                    qfb.clear();
                    let hdrs: [(&[u8], &[u8]); 4] = [(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"h3.example"), (b":path", path)];
                    qenc.encode_field_section(&hdrs, &mut qfb, Some(&mut qes));
                    dbg_ctx("h3 qpack tpl es", qdec.feed_encoder_stream(&qes))?;
                    dbg_ctx("h3 qpack tpl dec", qdec.decode_field_section(&qfb, &mut qsc, 65_536))?;
                    ceq("h3 qpack tpl headers", &qsc.iter().collect::<Vec<_>>(), &hdrs.to_vec())?;
                }
            }
            let bad_cred = marbhttp_header_secure::cors::CorsPolicy::new(marbhttp_header_secure::cors::CorsAllowedOrigins::Any).with_credentials(true);
            ceq("cors wildcard+creds valid origin", &bad_cred.evaluate_actual(Some(b"https://a.example")), &Err(marbhttp_header_secure::cors::CorsRejectReason::WildcardWithCredentials))?;
            let mut rguard = marbhttp_body::codec::DecompressionGuard::new(marbhttp_body::codec::DecompressionGuardConfig::new().with_max_output_bytes(64).with_max_expansion_ratio(2).with_ratio_grace_bytes(8));
            let ratio_err = marbhttp_body::codec::CodecError::ExpansionRatioExceeded;
            ensure!(rguard.record(1, 11) == Err(ratio_err) && rguard.latched_error() == Some(ratio_err) && rguard.record(100, 1) == Err(ratio_err), "DecompressionGuard ratio/latch");
            rguard.reset();
            ensure!(
                rguard.latched_error().is_none() && rguard.in_bytes() == 0 && rguard.out_bytes() == 0 && rguard.record(65, 65) == Err(marbhttp_body::codec::CodecError::DecompressedTooLarge),
                "DecompressionGuard reset/ceiling"
            );
            {
                use marbhttp_body::{
                    body::Full,
                    codec::{BrotliDecoder, CodecBody, CodecError, ContentEncoding, ContentEncodingDecoder, ContentEncodingEncoder, DecompressionGuardConfig, GzipEncoder, ZlibEncoder, ZstdDecoder},
                };
                ceq("ContentEncodingDecoder max_depth bypassed", &ContentEncodingDecoder::from_header_with_max_depth(b"gzip, deflate", 1).err(), &Some(CodecError::EncodingDepthExceeded))?;
                dbg_ctx("ContentEncodingDecoder guarded", ContentEncodingDecoder::from_header_guarded(b"gzip", 2, DecompressionGuardConfig::new().with_max_output_bytes(256)))?;
                let cee_zstd_empty = dbg_ctx("ContentEncodingEncoder zstd empty", ContentEncodingEncoder::from_token(b"zstd"))?;
                chk_codec_rt("ce-enc-zstd-empty", b"", cee_zstd_empty, ZstdDecoder::new())?;
                let cee_br_empty = dbg_ctx("ContentEncodingEncoder br empty", ContentEncodingEncoder::from_token(b"br"))?;
                chk_codec_rt("ce-enc-br-empty", b"", cee_br_empty, BrotliDecoder::new())?;
                for unsup in [b"lz4".as_slice(), b"x-unknown".as_slice()] {
                    ceq("ContentEncodingEncoder unsupported rejected", &ContentEncodingEncoder::from_token(unsup).err(), &Some(CodecError::UnsupportedEncoding))?;
                    ceq("ContentEncodingDecoder unsupported rejected", &ContentEncodingDecoder::from_header_with_max_depth(unsup, 4).err(), &Some(CodecError::UnsupportedEncoding))?;
                }
                let gz_s = dbg_ctx("ce from_encodings gz", CodecBody::<_, _, 512>::new(Full::new(b"hello".as_slice()), GzipEncoder::new()).collect().collect())?.body;
                let def_gz_s = dbg_ctx("ce from_encodings def", CodecBody::<_, _, 512>::new(Full::new(gz_s.as_slice()), ZlibEncoder::new()).collect().collect())?.body;
                let ce_from_enc = ContentEncodingDecoder::from_encodings(&[ContentEncoding::Deflate, ContentEncoding::Identity, ContentEncoding::Gzip]);
                let ce_from_enc_out = dbg_ctx("ce from_encodings dec", CodecBody::<_, _, 512>::new(Full::new(def_gz_s.as_slice()), ce_from_enc).collect().collect())?.body;
                cbytes("ContentEncodingDecoder from_encodings", &ce_from_enc_out, b"hello")?;
            }
            {
                use marbhttp_h2::{FrameType, PriorityScheduler, Setting, SettingId, StreamPriority};
                let (mut ssrv, mut scli) = h2_established_pair()?.clone();
                let mut sw = Vec::new();
                let s1 = dbg_ctx("sched req1", scli.send_request(&get_pseudo_hdrs(b"a.com", b"/1"), false, &mut sw))?;
                let s3 = dbg_ctx("sched req3", scli.send_request(&get_pseudo_hdrs(b"a.com", b"/3"), false, &mut sw))?;
                let (p1, p3) = (StreamPriority { urgency: 3, incremental: false }, StreamPriority { urgency: 1, incremental: true });
                for (sid, pr) in [(s1, p1), (s3, p3)] {
                    let mut pv = Vec::new();
                    dbg_ctx("prio enc", pr.encode(&mut pv))?;
                    dbg_ctx("send_prio", scli.send_priority_update(sid, &pv, &mut sw))?;
                }
                let mut ppos = 0usize;
                while ppos < sw.len() {
                    ppos += dbg_ctx("srv feed sched", ssrv.feed_frame(&sw[ppos..]))?.1;
                }
                let mut sched = PriorityScheduler::new();
                let push_both = |sched: &mut PriorityScheduler| {
                    sched.push(s1, p1);
                    sched.push(s3, p3);
                };
                push_both(&mut sched);
                ceq("PriorityScheduler urgency order", &sched.next_stream(&ssrv, true), &Some(s3))?;
                push_both(&mut sched);
                sched.on_stream_blocked(s1);
                ensure!(sched.next_stream(&ssrv, false).is_some(), "PriorityScheduler sync_unblocked returned None");
                push_both(&mut sched);
                sched.on_stream_blocked(s1);
                ceq("PriorityScheduler blocked", &sched.next_stream(&ssrv, false), &Some(s3))?;
                sched.on_window_update(s1);
                sched.reprioritize(s1, p1);
                ceq("PriorityScheduler unblocked", &sched.next_stream(&ssrv, false), &Some(s1))?;
                sched.remove(s1);
                sched.remove(s3);
                ensure!(sched.is_empty(), "PriorityScheduler should be empty");
                let (mut esrv, mut ecli, mut ewire) = (H2Connection::new(H2Config::new().with_require_preface(false)), H2Connection::new_client(H2Config::new().with_require_preface(false)), Vec::new());
                dbg_ctx("send_local_settings_with_extensions", esrv.send_local_settings_with_extensions(&[Setting { id: SettingId::Unknown(0x4d44), value: 7 }], &mut ewire))?;
                ceq("feed ext settings", &dbg_ctx("feed ext settings", ecli.feed_frame(&ewire))?.0, &H2Event::Settings { ack: false })?;
                ceq("remote_extension_setting", &ecli.remote_extension_setting(0x4d44), &Some(7))?;
                ewire.clear();
                dbg_ctx("send_extension_frame", ecli.send_extension_frame(0x4d, 0x04, 1, b"ext", &mut ewire))?;
                ceq("unregistered ext ignored", &dbg_ctx("feed unreg ext", esrv.feed_frame(&ewire))?.0, &H2Event::Ignored { frame_type: FrameType::Unknown(0x4d), stream_id: 1 })?;
                dbg_ctx("register_extension_frame_type", esrv.register_extension_frame_type(0x4d))?;
                ceq("registered ext dispatch", &dbg_ctx("feed reg ext", esrv.feed_frame(&ewire))?.0, &H2Event::ExtensionFrame { frame_type: 0x4d, flags: 0x04, stream_id: 1, payload: b"ext" })?;
                esrv.unregister_extension_frame_type(0x4d);
                ceq("unregistered ext revert", &dbg_ctx("feed unreg ext 2", esrv.feed_frame(&ewire))?.0, &H2Event::Ignored { frame_type: FrameType::Unknown(0x4d), stream_id: 1 })?;
            }
            {
                use marbhttp_h3::{H3Config, H3Connection, H3Event, H3Priority, H3PriorityScheduler};
                let (mut ec, mut ewire) = (H3Connection::new_established(H3Config::new()), Vec::new());
                dbg_ctx("h3 encode_extension_frame", ec.encode_extension_frame(0x4d, b"ext", &mut ewire))?;
                ensure!(!ec.is_extension_frame_type_registered(0x4d), "h3 ext unregistered default");
                ensure!(matches!(dbg_ctx("h3 feed unreg ext", ec.feed_request_frame(4, &ewire, false))?.0, H3Event::Ignored { frame_type: 0x4d, .. }), "h3 unreg ext ignored");
                dbg_ctx("h3 register_extension_frame_type", ec.register_extension_frame_type(0x4d))?;
                ensure!(ec.is_extension_frame_type_registered(0x4d), "h3 ext registered");
                ensure!(matches!(dbg_ctx("h3 feed reg ext", ec.feed_request_frame(4, &ewire, false))?.0, H3Event::ExtensionFrame { stream_id: 4, frame_type: 0x4d, payload: b"ext" }), "h3 reg ext dispatch");
                ec.unregister_extension_frame_type(0x4d);
                ensure!(!ec.is_extension_frame_type_registered(0x4d), "h3 ext unregistered");
                let mut sched = H3PriorityScheduler::new();
                sched.push(0, H3Priority { urgency: 3, incremental: false });
                sched.push(4, H3Priority { urgency: 1, incremental: true });
                sched.reprioritize(0, H3Priority { urgency: 0, incremental: false });
                ceq("h3 prio peek", &sched.peek_next().map(|(id, _)| id), &Some(0))?;
                ceq("h3 prio next 0", &sched.next_stream().map(|(id, _)| id), &Some(0))?;
                ensure!(sched.remove(0), "h3 prio remove 0");
                ceq("h3 prio next 4", &sched.next_stream().map(|(id, _)| id), &Some(4))?;
                ensure!(sched.remove(4) && sched.is_empty(), "h3 prio remove 4");
                ceq("h3 prio empty", &sched.next_stream(), &None)?;
            }
            for (name, ok, desc) in static_conformance_checks() {
                ensure!(ok, "{name}: {desc}");
            }
        }
        Ok(())
    }
    pub fn codec_collect<C: marbhttp_body::codec::StreamCodec>(src: &[u8], codec: C) -> Result<Vec<u8>, marbhttp_body::codec::CodecError> {
        use marbhttp_body::{
            body::{Body as _, Full},
            codec::CodecBody,
        };
        CodecBody::<_, _, 512>::new(Full::new(src), codec).collect().collect().map(|c| c.body)
    }
    /// Shared Wave 62 + Wave 90-94 static conformance and protocol invariant checks,
    /// reused by both `verify_static_protocol_invariants()` and `rfc_conformance`.
    pub fn static_conformance_checks() -> Vec<(&'static str, bool, &'static str)> {
        use marbhttp_body::{
            body::{Body as _, Full},
            codec::{
                AllowedEncodings, BrotliDecoder, CodecError, CompressionLevel, ContentEncodingDecoder, ContentEncodingEncoder, GzipDecoder, GzipEncoder, GzipHeaderBuilder, StreamCodec as _, ZlibDecoder, ZlibEncoder,
                ZstdDecoder, ZstdDecoderDictionary, ZstdEncoder, ZstdEncoderDictionary,
            },
            digest::{negotiate_want_content_digest, BodyDigestHasher, DigestAlgorithm, DigestAlgorithms, DigestBody, Sha256, Sha512},
            multipart::MultipartBodyBuilder,
        };
        use marbhttp_body_secure::{
            digest::{constant_time_eq, DigestVerifier, DigestVerifyError, VerifyDigestBody},
            multipart::{SecureMultipartConfig, SecureMultipartDecoder},
            timeout::{BodyTimeoutConfig, BodyTimeoutError, BodyTimeoutGuard},
            SecureDecompressionConfig,
        };
        use marbhttp_h2::{encode_frame, ErrorCode as H2ErrorCode, Frame, H2Config, H2Connection, H2Error};
        use marbhttp_h3::{
            check_same_origin,
            masque::{
                build_icmpv4_time_exceeded, encode_masque_error_response, encode_proxy_status, parse_icmp_error_packet, parse_proxy_status, validate_tunneled_icmp_error, AssignedAddress, IpAddressRange, ProxyErrorType,
                ProxyStatusEntry,
            },
            GoAwayStreamDisposition, H3Config, H3Connection, H3Error, H3ErrorCode, H3Event, H3Frame, H3QlogEvent, H3QlogObserver,
        };
        use marbhttp_header::cache::{CacheOptions, CachePolicy, CacheRequest, CacheResponse};
        use marbhttp_header_secure::{
            baggage::{find_baggage, Baggage},
            browser_sec::{ClearSiteData, HardenedResponseHeaders, OriginAgentCluster, PermissionsPolicy, XDnsPrefetchControl, XPermittedCrossDomainPolicies},
            cdn_cache::{parse_cache_status, CacheIdentifier, CacheStatusForward, CdnCacheControl},
            cookie::{CookieJar, CookieRequestContext},
            cors::{CorsAllowedOrigins, CorsMethod, CorsMethodMask, CorsPolicy, CorsRejectReason},
            digest::{ContentDigest, WantContentDigest},
            forwarded::{resolve_x_forwarded_for_client_cidrs, Ipv4Cidr, Ipv6Cidr},
            redirect::{classify_redirect, sanitize_redirect_headers, RedirectRelation},
            trace_context::{Traceparent, Tracestate},
            HeaderMap, IpCidr, KnownHeader, SliceSink,
        };
        use std::net::{IpAddr, Ipv4Addr};
        use std::sync::{Arc, Mutex};
        use std::time::Duration;

        let payload = b"rfc9110-wave62-conformance-payload";
        let gz = codec_collect(payload, GzipEncoder::new());
        let stacked = gz.as_ref().ok().and_then(|g| codec_collect(g, ZlibEncoder::new()).ok());
        let ce_rt_ok = stacked.as_ref().is_some_and(|w| ContentEncodingDecoder::from_header_with_max_depth(b"GZIP, deflate", 4).ok().and_then(|d| codec_collect(w, d).ok()).is_some_and(|b| b == payload));
        let ce_depth_ok = ContentEncodingDecoder::from_header_with_max_depth(b"gzip, deflate", 1).is_err() && ContentEncodingDecoder::from_header_with_max_depth(b"identity", 0).is_ok();
        let zstd_raw = crate::zstd_fixtures::raw_frame(payload, true, true, 0);
        let zstd_raw_ok = codec_collect(&zstd_raw, ZstdDecoder::new()).is_ok_and(|b| b == payload);
        let zstd_rle = crate::zstd_fixtures::rle_frame(b'Z', 128, true);
        let zstd_rle_ok = codec_collect(&zstd_rle, ZstdDecoder::new()).is_ok_and(|b| b == vec![b'Z'; 128]);
        let mut zstd_skip = crate::zstd_fixtures::skippable_frame(3, b"rfc8878-skip");
        zstd_skip.extend_from_slice(&crate::zstd_fixtures::raw_frame(payload, true, false, 0));
        let zstd_skip_ok = codec_collect(&zstd_skip, ZstdDecoder::new()).is_ok_and(|b| b == payload);
        let mut zstd_bad_ck = zstd_raw.clone();
        if let Some(last) = zstd_bad_ck.last_mut() {
            *last ^= 0x01;
        }
        let zstd_ck_err_ok = matches!(codec_collect(&zstd_bad_ck, ZstdDecoder::new()), Err(CodecError::ChecksumMismatch));
        let zstd_stacked_ok =
            codec_collect(&zstd_raw, GzipEncoder::new()).ok().and_then(|g| ContentEncodingDecoder::from_header_with_max_depth(b"zstd, gzip", 4).ok().and_then(|d| codec_collect(&g, d).ok())).is_some_and(|b| b == payload);
        let cee_rt =
            |tok: &[u8], dec: fn(&[u8]) -> Result<Vec<u8>, CodecError>| ContentEncodingEncoder::from_token(tok).ok().and_then(|e| codec_collect(payload, e).ok()).and_then(|w| dec(&w).ok()).is_some_and(|b| b == payload);
        let cee_id_ok = ContentEncodingEncoder::from_token(b"identity").ok().and_then(|e| codec_collect(payload, e).ok()).is_some_and(|b| b == payload);
        let cee_gz_ok = cee_rt(b"gzip", |w| codec_collect(w, GzipDecoder::new()));
        let cee_def_ok = cee_rt(b"deflate", |w| codec_collect(w, ZlibDecoder::new()));
        let cee_zstd_ok = cee_rt(b"zstd", |w| codec_collect(w, ZstdDecoder::new()));
        let cee_br_ok = cee_rt(b"br", |w| codec_collect(w, BrotliDecoder::new()));
        let cee_unsup_rej_ok = [b"lz4".as_slice(), b"x-unknown".as_slice()].into_iter().all(|tok| ContentEncodingEncoder::from_token(tok).err() == Some(CodecError::UnsupportedEncoding));
        let mp_ok = MultipartBodyBuilder::<std::convert::Infallible>::new(b"rfc7578bnd")
            .and_then(|b| b.field(b"f1", b"v1".to_vec()))
            .and_then(|b| b.file(b"up", b"a.txt", Some(b"text/plain"), payload.to_vec()))
            .and_then(|b| b.build())
            .ok()
            .and_then(|b| b.collect().collect().ok())
            .is_some_and(|c| {
                SecureMultipartDecoder::new(b"rfc7578bnd", SecureMultipartConfig::new()).and_then(|mut d| d.collect_bounded(&c.body, 4096)).is_ok_and(|ps| ps.len() == 2 && ps[0].body == b"v1" && ps[1].body == payload)
            });
        let mut tg = BodyTimeoutGuard::new(
            BodyTimeoutConfig::new().with_idle_timeout(Some(Duration::from_secs(2))).with_total_deadline(Some(Duration::from_secs(5))).with_min_bytes_per_sec(10).with_throughput_grace(Duration::from_secs(1)),
        );
        let tg_ok = tg.record_progress(20, Duration::from_secs(0)).is_ok() && tg.check(Duration::from_secs(3)) == Err(BodyTimeoutError::IdleTimeout) && {
            tg.reset();
            tg.record_progress(1, Duration::from_secs(0)).is_ok() && tg.record_progress(1, Duration::from_secs(2)) == Err(BodyTimeoutError::ThroughputTooLow)
        };
        let mut hm = HeaderMap::new();
        let _ = hm.append(KnownHeader::CacheControl, b"no-cache");
        let _ = hm.append(KnownHeader::Host, b"a.example");
        let _ = hm.append(KnownHeader::CacheControl, b"max-age=60");
        hm.retain(|_, v| v != b"no-cache");
        let hm_ok = hm.len() == 2 && hm.get_all(KnownHeader::CacheControl).collect::<Vec<_>>() == [b"max-age=60".as_slice()] && hm.get(KnownHeader::Host) == Some(b"a.example".as_slice());
        let cache_ok = {
            let req = CacheRequest::new(b"GET", b"https://example.com/a", &[(b"accept-encoding", b"gzip")]);
            let resp = CacheResponse::new(200, &[(b"cache-control", b"public, max-age=60, s-maxage=120"), (b"vary", b"accept-encoding")]);
            let pol = CachePolicy::with_options(&req, &resp, CacheOptions::shared(), 1_700_000_000, 1_700_000_000);
            let ns = CachePolicy::with_options(&req, &CacheResponse::new(200, &[(b"cache-control", b"no-store")]), CacheOptions::shared(), 1_700_000_000, 1_700_000_000);
            pol.is_storable() && pol.satisfies_without_revalidation(&req, 1_700_000_090) && !pol.satisfies_without_revalidation(&req, 1_700_000_121) && !ns.is_storable()
        };
        let helmet_cookie_ok = {
            let mut hmap = HeaderMap::new();
            let applied = HardenedResponseHeaders::helmet_defaults().apply_to_header_map(&mut hmap).is_ok()
                && hmap.typed_try_get::<OriginAgentCluster>() == Ok(Some(OriginAgentCluster::Enabled))
                && hmap.typed_try_get::<XDnsPrefetchControl>() == Ok(Some(XDnsPrefetchControl::Off))
                && hmap.typed_try_get::<XPermittedCrossDomainPolicies>() == Ok(Some(XPermittedCrossDomainPolicies::None))
                && ClearSiteData::parse(b"\"cache\", \"cookies\"").is_ok()
                && PermissionsPolicy::parse(b"camera=(), geolocation=(self)").is_ok();
            let mut jar = CookieJar::with_seed(0x42);
            let mut hdr = Vec::new();
            applied
                && jar.store_raw(b"a=1; Path=/", b"example.com", b"/x", true, 1_700_000_000) == Ok(true)
                && jar.store_raw(b"b=2; Path=/x", b"example.com", b"/x", true, 1_700_000_000) == Ok(true)
                && jar.write_cookie_header(b"example.com", b"/x", true, 1_700_000_001, &mut hdr).is_ok()
                && hdr == b"b=2; a=1"
        };
        let gzip_meta_ok = {
            let hdr = GzipHeaderBuilder::new().mtime(1_700_000_000).filename(b"rfc.txt").comment(b"ok").extra(b"ex").build();
            GzipEncoder::try_with_header(CompressionLevel::Default, &hdr).ok().is_some_and(|mut enc| {
                let (mut z, mut d) = (vec![0u8; 256], vec![0u8; 256]);
                let Ok(er) = enc.process(payload, &mut z, true) else {
                    return false;
                };
                let mut dec = GzipDecoder::new();
                dec.process(&z[..er.produced], &mut d, true).is_ok_and(|dr| &d[..dr.produced] == payload)
                    && dec.header().is_some_and(|h| h.mtime == 1_700_000_000 && h.filename.as_deref() == Some(b"rfc.txt".as_slice()) && h.comment.as_deref() == Some(b"ok".as_slice()))
            })
        };
        let h2_limits_trailers_ok = {
            let cfg_lim = H2Config::new().with_require_preface(false).with_max_settings_entries(2).with_max_local_reset_streams(2);
            let (mut srv, mut cli, mut wire) = (H2Connection::new(cfg_lim), H2Connection::new_client(cfg_lim), Vec::new());
            let mut trl = HeaderMap::new();
            let _ = trl.append(b"x-digest".as_slice(), b"ok");
            let req_hdrs: [(&[u8], &[u8]); 4] = [(b":method", b"POST"), (b":scheme", b"https"), (b":path", b"/"), (b":authority", b"a")];
            let trl_ok = cli.send_request(&req_hdrs, false, &mut wire).is_ok_and(|sid| {
                wire.clear();
                cli.send_trailers_map(sid, &trl, &mut wire).is_ok()
            });
            let mut big_settings = Vec::new();
            let set_pl = [0u8, 3, 0, 0, 0, 10, 0, 4, 0, 1, 0, 0, 0, 5, 0, 0, 64, 0];
            let _ = encode_frame(&Frame::Settings { ack: false, payload: &set_pl }, &mut big_settings);
            let settings_rej = srv.feed_frame(&big_settings).err() == Some(H2Error::ControlFrameLimitExceeded);
            let mut rst_ok = true;
            for path in [&b"/r1"[..], b"/r2", b"/r3"] {
                wire.clear();
                if let Ok(sid) = cli.send_request(&get_pseudo_hdrs(b"a.com", path), false, &mut wire) {
                    rst_ok &= srv.feed_frame(&wire).is_ok();
                    wire.clear();
                    rst_ok &= srv.send_rst_stream(sid, H2ErrorCode::Cancel, &mut wire).is_ok();
                } else {
                    rst_ok = false;
                }
            }
            trl_ok && settings_rej && rst_ok && srv.local_reset_stream_count() == 2
        };
        let h3_ext_icmp_ok = {
            struct CountObs(Mutex<usize>);
            impl H3QlogObserver for CountObs {
                fn on_event(&self, _ev: H3QlogEvent) {
                    *self.0.lock().unwrap() += 1;
                }
            }
            let mut inv = vec![0x45, 0, 0, 28, 0, 1, 0, 0, 1, 17, 0, 0, 192, 0, 2, 1, 198, 51, 100, 7, 0, 53, 0, 53, 0, 8, 0, 0];
            let csum = marbhttp_h3::ipv4_checksum(&inv[..20]);
            inv[10..12].copy_from_slice(&csum.to_be_bytes());
            let mut pkt = Vec::new();
            let icmp_ok = build_icmpv4_time_exceeded(Ipv4Addr::new(192, 0, 2, 254), &inv, &mut pkt).is_ok()
                && parse_icmp_error_packet(&pkt).is_ok_and(|info| {
                    let assigned = [AssignedAddress { request_id: 1, addr: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), prefix_len: 32 }];
                    let routes = [IpAddressRange { start: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 0)), end: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 255)), ip_protocol: 17 }];
                    validate_tunneled_icmp_error(&pkt, &assigned, &routes) == Ok(info)
                });
            let q = Arc::new(CountObs(Mutex::new(0)));
            let mut c = H3Connection::new_established(H3Config::new());
            c.set_qlog_observer(Some(q.clone()));
            let mut uni_w = Vec::new();
            let ext_ok = c.register_extension_uni_stream_type(0x52).is_ok()
                && c.encode_extension_uni_stream_header(0x52, &mut uni_w).is_ok()
                && c.open_uni_stream(10, &uni_w).is_ok()
                && matches!(c.feed_extension_uni_stream(10, b"hi", true), Ok(H3Event::ExtensionUniStreamData { stream_id: 10, stream_type: 0x52, data: b"hi", fin: true }))
                && c.stats().extension_uni_streams_opened >= 1
                && *q.0.lock().unwrap() > 0;
            icmp_ok && ext_ok
        };
        let wave90_body_hdr_ok = {
            let mut hasher = BodyDigestHasher::new(DigestAlgorithms::both());
            hasher.update(payload);
            let comp = hasher.finalize();
            let h_ok = comp.sha256() == Some(&Sha256::digest(payload)) && comp.sha512() == Some(&Sha512::digest(payload)) && constant_time_eq(&Sha256::digest(payload), &Sha256::digest(payload));
            let w_want = WantContentDigest::parse(b"sha-512=2, sha-256=8").ok().and_then(|w| negotiate_want_content_digest(&w)) == Some(DigestAlgorithm::Sha256);
            let dcol = DigestBody::sha256_content_digest(Full::new(payload)).collect().collect().ok();
            let d_ok = dcol.as_ref().is_some_and(|c| {
                c.trailers.iter().find(|(k, _)| k.eq_ignore_ascii_case(b"content-digest")).and_then(|(_, v)| ContentDigest::parse(v).ok()).is_some_and(|cd| {
                    VerifyDigestBody::from_content_digest(Full::new(payload), &cd).ok().and_then(|vb| vb.collect().collect().ok()).is_some_and(|vc| vc.body == payload)
                        && DigestVerifier::from_content_digest(&cd).ok().is_some_and(|mut dv| {
                            dv.update(b"tampered");
                            dv.verify() == Err(DigestVerifyError::DigestMismatch)
                        })
                })
            });
            let only_gz = SecureDecompressionConfig::new().with_allowed_encodings(AllowedEncodings::none().with_gzip(true)).with_max_gzip_header_bytes(64);
            let allow_ok = only_gz.decoder_for_encoding(b"zstd").is_err() && gz.as_ref().ok().and_then(|g| only_gz.decoder_for_encoding(b"gzip").ok().and_then(|d| codec_collect(g, d).ok())).is_some_and(|b| b == payload);
            let dict_bytes = b"rfc8878-wave90-dict-content-shared-across-frames-0123456789";
            let zdict_ok = ZstdEncoderDictionary::from_raw(dict_bytes)
                .ok()
                .zip(ZstdDecoderDictionary::from_raw(dict_bytes).ok())
                .is_some_and(|(ed, dd)| codec_collect(dict_bytes, ZstdEncoder::new().with_dictionary(ed)).ok().and_then(|w| codec_collect(&w, ZstdDecoder::with_dictionary(dd)).ok()).is_some_and(|b| b == dict_bytes));
            let mut jar = CookieJar::with_seed(90);
            let ctx_a = CookieRequestContext::CROSS_SITE_SUBRESOURCE.with_partition_key(b"https://site-a.example");
            let ctx_b = CookieRequestContext::CROSS_SITE_SUBRESOURCE.with_partition_key(b"https://site-b.example");
            let (mut hdr_same, mut hdr_a, mut hdr_b) = (Vec::new(), Vec::new(), Vec::new());
            let chips_ok = jar.store_raw_in_context(b"st=1; Path=/; Secure; SameSite=Strict", b"api.example", b"/", true, 1_700_000_000, CookieRequestContext::SAME_SITE) == Ok(true)
                && jar.store_raw_in_context(b"__Host-c=1; Path=/; Secure; SameSite=None; Partitioned", b"api.example", b"/", true, 1_700_000_000, ctx_a) == Ok(true)
                && jar.write_cookie_header_in_context(b"api.example", b"/", true, 1_700_000_001, CookieRequestContext::SAME_SITE, &mut hdr_same).is_ok()
                && jar.write_cookie_header_in_context(b"api.example", b"/", true, 1_700_000_001, ctx_a, &mut hdr_a).is_ok()
                && jar.write_cookie_header_in_context(b"api.example", b"/", true, 1_700_000_001, ctx_b, &mut hdr_b).is_ok()
                && hdr_same == b"st=1"
                && hdr_a == b"__Host-c=1"
                && hdr_b.is_empty();
            let mut mm = CorsMethodMask::EMPTY;
            mm.insert(CorsMethod::Get);
            let pna_pol = CorsPolicy::new(CorsAllowedOrigins::Exact(b"https://app.example")).with_methods(mm);
            let pna_ok = pna_pol.evaluate_preflight_with_pna(Some(b"https://app.example"), Some(b"GET"), None, Some(b"true")) == Err(CorsRejectReason::PrivateNetworkNotAllowed)
                && pna_pol.with_allow_private_network(true).evaluate_preflight_with_pna(Some(b"https://app.example"), Some(b"GET"), None, Some(b"true")).is_ok_and(|d| {
                    let mut vh = HeaderMap::new();
                    vh.append(KnownHeader::Vary, b"Accept-Encoding, origin").is_ok()
                        && d.allow_private_network
                        && d.apply_to_headers(&mut vh).is_ok()
                        && vh.get(b"access-control-allow-private-network") == Some(b"true".as_slice())
                        && vh.get_all(KnownHeader::Vary).count() == 1
                });
            let cidr_ok = Ipv4Cidr::parse(b"10.0.0.0/8")
                .ok()
                .zip(Ipv6Cidr::parse(b"2001:db8::/32").ok())
                .is_some_and(|(v4, v6)| resolve_x_forwarded_for_client_cidrs([b"198.51.100.5, 10.1.2.3".as_slice()], &[IpCidr::V4(v4), IpCidr::V6(v6)]) == Ok(Some(b"198.51.100.5".as_slice())));
            h_ok && w_want && d_ok && allow_ok && zdict_ok && chips_ok && pna_ok && cidr_ok
        };
        let wave91_proxy_goaway_ok = {
            let ps_entry = ProxyStatusEntry::with_token("edge-proxy").with_error(ProxyErrorType::ConnectionTimeout).with_next_hop("192.0.2.1:443");
            let (mut ps_wire, mut ps_err_buf) = (Vec::new(), Vec::new());
            let ps_ok = encode_proxy_status(core::slice::from_ref(&ps_entry), &mut ps_wire).is_ok()
                && parse_proxy_status(&ps_wire).is_ok_and(|v| v.len() == 1 && v[0].error == Some(ProxyErrorType::ConnectionTimeout) && v[0].recommended_status_code() == 504)
                && encode_masque_error_response(&ps_entry, &mut ps_err_buf).is_ok_and(|(st, _)| st == b"504");
            let wt_origin_ok = check_same_origin(b"https://wt.example:443", b"https", b"wt.example") && !check_same_origin(b"https://evil.example", b"https", b"wt.example");
            let mut h3g = H3Connection::new_client_established(H3Config::new());
            let (mut sw, mut gw) = (Vec::new(), Vec::new());
            let h3_goaway_ok = marbhttp_h3::encode_h3_frame(&H3Frame::Settings { payload: &[] }, &mut sw).is_ok()
                && marbhttp_h3::encode_h3_frame(&H3Frame::GoAway { id: 8 }, &mut gw).is_ok()
                && h3g.feed_control_frame(&sw).is_ok()
                && !h3g.is_peer_draining()
                && h3g.stream_goaway_disposition(8) == GoAwayStreamDisposition::Active
                && h3g.feed_control_frame(&gw).is_ok()
                && h3g.is_peer_draining()
                && h3g.stream_goaway_disposition(4) == GoAwayStreamDisposition::MayHaveBeenProcessed
                && h3g.stream_goaway_disposition(8) == GoAwayStreamDisposition::GuaranteedUnprocessed
                && h3g.is_stream_unprocessed_by_peer(12)
                && H3Error::RequestRejected.is_retryable_request_error()
                && H3ErrorCode::VersionFallback.requires_version_fallback();
            let h2_goaway_ok = h2_establish_pair(H2Config::new(), H2Config::new(), false).ok().is_some_and(|(mut h2_srv, mut h2_cli)| {
                let (mut h2w, mut gwire) = (Vec::new(), Vec::new());
                let (Ok(s1), Ok(s3)) = (h2_cli.send_request(&get_pseudo_hdrs(b"a.example", b"/1"), true, &mut h2w), h2_cli.send_request(&get_pseudo_hdrs(b"a.example", b"/3"), true, &mut h2w)) else {
                    return false;
                };
                h2_srv.send_goaway(s1, H2ErrorCode::NoError, b"drain", &mut gwire).is_ok()
                    && h2_cli.feed_frame(&gwire).is_ok()
                    && h2_cli.take_goaway_aborted_streams() == vec![s3]
                    && h2_srv.local_goaway_last_stream_id() == Some(s1)
                    && h2_cli.remote_goaway_last_stream_id() == Some(s1)
            });
            ps_ok && wt_origin_ok && h3_goaway_ok && h2_goaway_ok
        };
        let wave92_94_ok = {
            // Wave 92: redirect sanitization
            let mut rmap = HeaderMap::new();
            let _ = rmap.insert(KnownHeader::Authorization, b"Bearer secret");
            let _ = rmap.insert(KnownHeader::Cookie, b"sid=1");
            let _ = rmap.insert(KnownHeader::Referer, b"https://a.example/priv");
            let _ = rmap.insert(KnownHeader::Accept, b"application/json");
            let redir_ok = classify_redirect(b"https://a.example:443/x", b"https://A.EXAMPLE/y") == Ok(RedirectRelation::SameOrigin)
                && classify_redirect(b"https://a.example/x", b"http://a.example/y") == Ok(RedirectRelation::SchemeDowngrade)
                && sanitize_redirect_headers(&mut rmap, b"https://a.example/x", b"http://a.example/y") == Ok(RedirectRelation::SchemeDowngrade)
                && rmap.get(KnownHeader::Authorization).is_none()
                && rmap.get(KnownHeader::Cookie).is_none()
                && rmap.get(KnownHeader::Referer).is_none()
                && rmap.get(KnownHeader::Accept) == Some(b"application/json".as_slice());
            // Wave 93: CDN-Cache-Control + Cache-Status
            let mut cbuf = [0u8; 96];
            let cdn_ok = CdnCacheControl::parse(b"max-age=600, stale-while-revalidate=30, must-revalidate").ok().is_some_and(|cc| {
                let mut sink = SliceSink::new(&mut cbuf);
                cc.max_age == Some(600) && cc.stale_while_revalidate == Some(30) && cc.must_revalidate && cc.encode(&mut sink).is_ok() && CdnCacheControl::parse(sink.as_slice()) == Ok(cc)
            }) && {
                let mut it = parse_cache_status(b"OriginCache; hit; ttl=45, \"CDN Edge\"; fwd=miss; fwd-status=200; stored");
                matches!(it.next(), Some(Ok(e0)) if e0.cache == CacheIdentifier::Token(b"OriginCache") && e0.hit && e0.ttl == Some(45))
                    && matches!(it.next(), Some(Ok(e1)) if e1.cache == CacheIdentifier::String(b"CDN Edge") && e1.fwd == Some(CacheStatusForward::Miss) && e1.fwd_status == Some(200) && e1.stored == Some(true))
            };
            // Wave 94: W3C Baggage + Trace Context
            let mut bbuf = [0u8; 64];
            let bag_ok = find_baggage(b"userId=alice, serverNode=DF%2028;prop1=val1", b"serverNode").ok().flatten().is_some_and(|m| m.value == b"DF%2028" && m.get_property(b"prop1") == Some(Some(b"val1".as_slice())))
                && Baggage::parse(b"k1=v1;p=1, k2=v2").ok().is_some_and(|b| {
                    let mut sink = SliceSink::new(&mut bbuf);
                    b.encode(&mut sink).is_ok() && sink.as_slice() == b"k1=v1;p=1, k2=v2"
                });
            let mut tbuf = [0u8; 55];
            let tc_ok = Traceparent::parse(b"00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
                .ok()
                .is_some_and(|tp| tp.is_sampled() && tp.format_into(&mut tbuf) == b"00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
                && Tracestate::parse(b"rojo=00f067aa0ba902b7, congo=t61rcWkgMzE").ok().is_some_and(|ts| ts.get(b"rojo") == Some(b"00f067aa0ba902b7".as_slice()));
            redir_ok && cdn_ok && bag_ok && tc_ok
        };
        let security_negatives_ok = {
            use marbhttp_body::codec::{BoundedDecoder, DecompressionGuard, DecompressionGuardConfig};
            use std::io::{Cursor, Read as _};
            let mut g = DecompressionGuard::new(DecompressionGuardConfig::new().with_max_output_bytes(128).with_max_expansion_ratio(4).with_ratio_grace_bytes(16));
            let guard_ok = g.record(1, 21) == Err(CodecError::ExpansionRatioExceeded) && g.latched_error() == Some(CodecError::ExpansionRatioExceeded) && {
                g.reset();
                g.record(200, 129) == Err(CodecError::DecompressedTooLarge) && g.latched_error() == Some(CodecError::DecompressedTooLarge)
            };
            let bomb_guard = DecompressionGuardConfig::new().with_max_output_bytes(512).with_max_expansion_ratio(5).with_ratio_grace_bytes(32);
            let (bomb_plain, mut gz_wire) = (vec![b'A'; 4096], vec![0u8; 512]);
            let gz_bomb_ok = GzipEncoder::new().process(&bomb_plain, &mut gz_wire, true).ok().is_some_and(|p| {
                gz_wire.truncate(p.produced);
                let mut bdec = BoundedDecoder::new(GzipDecoder::new(), bomb_guard);
                let mut ce_bomb = ContentEncodingDecoder::from_header_guarded(b"gzip", 2, bomb_guard).expect("guarded ce");
                crate::rejects_decompression_bomb(&mut bdec, &gz_wire, 32) && crate::rejects_decompression_bomb(&mut ce_bomb, &gz_wire, 32)
            });
            let zstd_bomb = crate::zstd_fixtures::rle_frame(b'A', 8192, false);
            let zstd_big_win = crate::zstd_fixtures::oversized_window_frame(14);
            let mut z_bounded = BoundedDecoder::new(ZstdDecoder::new(), bomb_guard);
            let mut z_ce_bomb = ContentEncodingDecoder::from_header_guarded_with_max_zstd_window(b"zstd", 2, bomb_guard, 128 * 1024).expect("guarded zstd ce");
            let mut out = [0u8; 256];
            let mut z_sec_out = Vec::new();
            let zstd_bomb_ok = crate::rejects_decompression_bomb(&mut z_bounded, &zstd_bomb, 64)
                && crate::rejects_decompression_bomb(&mut z_ce_bomb, &zstd_bomb, 64)
                && SecureDecompressionConfig::new().with_limits(bomb_guard).zstd_reader(Cursor::new(&zstd_bomb)).read_to_end(&mut z_sec_out).is_err()
                && BoundedDecoder::new(ZstdDecoder::with_max_window_bytes(4096), bomb_guard).process(&zstd_big_win, &mut out, true) == Err(CodecError::DecompressedTooLarge)
                && ContentEncodingDecoder::from_header_guarded_with_max_zstd_window(b"zstd", 2, bomb_guard, 4096).expect("guarded zstd win ce").process(&zstd_big_win, &mut out, true)
                    == Err(CodecError::DecompressedTooLarge)
                && {
                    z_sec_out.clear();
                    SecureDecompressionConfig::new().with_max_zstd_window_bytes(4096).zstd_reader(Cursor::new(&zstd_big_win)).read_to_end(&mut z_sec_out).is_err()
                };
            let zstd_wrong_dict_ok =
                ZstdEncoderDictionary::from_raw(b"dict-A-shared-content-0123456789abcdef").ok().zip(ZstdDecoderDictionary::from_raw(b"dict-B-different-content-fedcba9876543210").ok()).is_some_and(|(ed, wd)| {
                    let src = b"dict-A-shared-content-0123456789abcdef-payload";
                    let mut zw = [0u8; 128];
                    ZstdEncoder::new().with_checksum(true).with_dictionary(ed).process(src, &mut zw, true).ok().is_some_and(|ep| {
                        let mut zout = [0u8; 128];
                        !ZstdDecoder::with_dictionary(wd).process(&zw[..ep.produced], &mut zout, true).is_ok_and(|dp| &zout[..dp.produced] == src)
                    })
                });
            let crlf_reject_ok = parse_proxy_status(b"edge; error=bad\r\nX-Inject: 1").is_err()
                && CdnCacheControl::parse(b"max-age=60\r\nX-Inject: 1").is_err()
                && Baggage::parse(b"k=v\r\nX-Inject: 1").is_err()
                && Traceparent::parse(b"00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01\r\n").is_err()
                && Tracestate::parse(b"rojo=1\r\nX-Inject: 1").is_err();
            let retain_auth_ok = {
                let mut hm_sec = HeaderMap::new();
                let _ = hm_sec.append(KnownHeader::Authorization, b"Bearer secret1");
                let _ = hm_sec.append(KnownHeader::Host, b"safe.example");
                let _ = hm_sec.append(KnownHeader::Authorization, b"Bearer secret2");
                let _ = hm_sec.append(b"x-keep", b"v1");
                let _ = hm_sec.append(b"x-strip", b"s1");
                let _ = hm_sec.append(b"x-keep", b"v2");
                hm_sec.retain(|k, _| !k.eq_ignore_ascii_case(b"authorization") && !k.eq_ignore_ascii_case(b"x-strip"));
                !hm_sec.contains_key(KnownHeader::Authorization)
                    && hm_sec.get(KnownHeader::Authorization).is_none()
                    && !hm_sec.contains_key(b"x-strip".as_slice())
                    && hm_sec.len() == 3
                    && hm_sec.get_all(b"x-keep".as_slice()).collect::<Vec<_>>() == vec![b"v1".as_slice(), b"v2".as_slice()]
            };
            guard_ok && gz_bomb_ok && zstd_bomb_ok && zstd_wrong_dict_ok && crlf_reject_ok && retain_auth_ok
        };
        vec![
            ("content_encoding_decoder_stacked_rt", ce_rt_ok, "ContentEncodingDecoder stacked RT"),
            ("content_encoding_decoder_depth", ce_depth_ok, "ContentEncodingDecoder depth"),
            ("zstd_rfc8878_raw_checksum", zstd_raw_ok, "ZstdDecoder raw+checksum"),
            ("zstd_rfc8878_rle_checksum", zstd_rle_ok, "ZstdDecoder RLE+checksum"),
            ("zstd_rfc8878_skippable", zstd_skip_ok, "ZstdDecoder skippable+raw"),
            ("zstd_rfc8878_bad_checksum", zstd_ck_err_ok, "ZstdDecoder bad checksum"),
            ("zstd_stacked_content_encoding", zstd_stacked_ok, "ContentEncodingDecoder zstd+gzip"),
            ("content_encoding_encoder_rt", cee_id_ok && cee_gz_ok && cee_def_ok && cee_zstd_ok && cee_br_ok, "ContentEncodingEncoder RT"),
            ("content_encoding_encoder_unsupported_reject", cee_unsup_rej_ok, "ContentEncodingEncoder unsupported reject"),
            ("multipart_body_builder_rt", mp_ok, "MultipartBodyBuilder RT"),
            ("body_timeout_guard_enforcement", tg_ok, "BodyTimeoutGuard"),
            ("header_map_retain_chain_rebuild", hm_ok, "HeaderMap::retain"),
            ("rfc9111_cache_policy", cache_ok, "CachePolicy RFC 9111"),
            ("helmet_and_cookie_jar", helmet_cookie_ok, "Helmet + CookieJar"),
            ("rfc1952_gzip_header_metadata", gzip_meta_ok, "GzipHeaderBuilder metadata"),
            ("h2_limits_and_trailers_map", h2_limits_trailers_ok, "H2 limits + send_trailers_map"),
            ("h3_icmp_ext_uni_qlog_stats", h3_ext_icmp_ok, "H3 ICMP + ext uni + qlog/stats"),
            ("wave90_rfc9530_allowlist_zstd_dict_chips_pna_cidr", wave90_body_hdr_ok, "Wave 90-91 body + header-secure conformance"),
            ("wave91_proxy_status_wt_origin_goaway", wave91_proxy_goaway_ok, "Wave 91 Proxy-Status + WT origin + H2/H3 GOAWAY"),
            ("wave92_94_redirect_cdn_cache_baggage_trace_context", wave92_94_ok, "Wave 92-94 redirect + CDN-Cache-Control + Baggage + Trace Context"),
            ("security_negative_bombs_crlf_retain", security_negatives_ok, "Decompression bombs + zstd window/dict + CRLF rejection + HeaderMap::retain"),
        ]
    }
}

#[cfg(test)]
mod tests {
    use crate::{diff_oracle::*, *};
    fn assert_oracle<M: HttpMessageOracle>(b: &[u8]) {
        let (st, hp, sp_res, sec, ParseVerdict::Complete(ns)) = (M::parse_strict(b), M::parse_httparse(b), M::parse_span_raw(b), M::parse_secure_raw(b), M::parse_ntex(b)) else {
            panic!("expected ntex Complete");
        };
        let (sp, msg) = sp_res.as_ref().expect("span");
        assert_eq!((&st, &st), (&hp, &ParseVerdict::Complete(sp.clone())));
        M::matches_ntex(sp, &ns).and_then(|_| M::verify_lazy_with(b, sp, msg)).and_then(|_| M::verify_resume(b, 0, &sp_res, &sec)).unwrap();
    }
    fn snap(consumed: usize, version: u8, code: u16, a: &[u8], b: &[u8], headers: HeaderPairs) -> MsgSnapshot {
        MsgSnapshot { consumed, version, code, a: a.to_vec(), b: b.to_vec(), headers }
    }
    fn mk(bin: &str, es: &[(&str, usize, f64, BenchRole)]) -> BenchReport {
        let mut r = BenchReport::new(bin);
        es.iter().for_each(|&(k, b, ns, role)| r.push_with_role(k, b, ns, role));
        r
    }
    fn cmp(b: &BenchReport, c: &BenchReport, all: bool) -> Result<ComparisonReport, String> {
        compare_reports_with_gate_all(b, c, 5.0, 1.5, all)
    }
    fn ccli(gate_all: bool) -> BaselineCli {
        BaselineCli { compare_baseline: Some(PathBuf::from("u.json")), gate_all, ..Default::default() }
    }
    fn inc(c: &mut usize) -> usize {
        *c += 1;
        *c
    }
    #[test]
    fn http_oracles_agree_on_standard_messages() {
        assert_oracle::<RequestOracle>(REQ_B430);
        assert_oracle::<ResponseOracle>(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 42\r\nX-Trace: abc\r\n\r\n");
    }
    #[test]
    fn chunked_oracle_agrees_with_all_decoders() {
        [
            &b"0\r\n\r\n"[..],
            b"5\r\nhe;lo\r\n6;ext=\"a;b\\\"c\"\r\n world\r\n0\r\n\r\n",
            b"4\r\nWiki\r\n5\r\npedia\r\nE\r\n in\r\n\r\nchunks.\r\n0\r\nX-Checksum: a;b=1\r\n\r\n",
            b"4;bad ext\r\nWiki\r\n0\r\n\r\n",
            b"4;a=\"unterminated\r\nWiki\r\n0\r\n\r\n",
            b"5\r\nhel",
            b"ZZ\r\n",
            b"0\r\nContent-Length: 5\r\n\r\n",
        ]
        .iter()
        .for_each(|c| verify_chunked_parity(c).unwrap());
        [&b"/v1/items?a=1&b=2"[..], b"https://api.example.com:8443/x?q=1", b"[::1]:443", b"*", b"bad host"].iter().for_each(|u| verify_uri_invariants(u).unwrap());
    }
    #[test]
    fn ntex_matchers_detect_field_mismatches() {
        let (rq, rp) = (snap(27, 1, 0, b"GET", b"/", vec![(b"Host".into(), b"example.com".into())]), snap(30, 1, 200, &[], b"OK", vec![(b"Server".into(), b"mh".into())]));
        assert!(RequestOracle::matches_ntex(&rq, &rq).is_ok() && ResponseOracle::matches_ntex(&rp, &rp).is_ok());
        [MsgSnapshot { consumed: 26, ..rq.clone() }, MsgSnapshot { a: b"POST".into(), ..rq.clone() }, MsgSnapshot { headers: vec![(b"Host".into(), b"evil.com".into())], ..rq.clone() }]
            .iter()
            .for_each(|b| assert!(RequestOracle::matches_ntex(&rq, b).is_err()));
        [MsgSnapshot { code: 404, ..rp.clone() }, MsgSnapshot { b: b"Not Found".into(), ..rp.clone() }].iter().for_each(|b| assert!(ResponseOracle::matches_ntex(&rp, b).is_err()));
    }
    #[test]
    fn payload_lengths_match_spec() {
        assert_eq!(
            build_http_request_payloads("med", true).iter().map(|(n, b)| (*n, b.len())).collect::<Vec<_>>(),
            [("tiny", 41), ("small", 68), ("med", 144), ("b430", 430), ("browser", 534), ("pico", 703), ("hdr40", 2197), ("big", 3886)]
        );
    }
    #[test]
    fn json_round_trip_roles_and_validation() {
        let (g, rf) = (BenchRole::Gated, BenchRole::Reference);
        let rep = mk("competitors", &[("request/tiny/marb-normal", 41, 12.345, g), ("chunked/quote\"slash\\tab\t", 512, 0.0, rf), ("range/marb-lazy+range", 142, 987.654, g)]);
        let (json, leg) = (
            format_json(&rep).unwrap(),
            parse_json(r#"{"binary":"allbench","schema_version":1,"results":[{"key":"tiny/marb-norm","payload_bytes":41,"ns_per_iter":10.5},{"key":"tiny/httparse","payload_bytes":41,"ns_per_iter":18.25}]}"#).unwrap(),
        );
        let p = parse_json(&json).unwrap();
        assert!(json.contains("\"role\": \"gated\"") && json.contains("\"role\": \"reference\"") && p == rep && format_json(&p).unwrap() == json && leg.results.len() == 2 && leg.results.iter().all(|e| e.role == g));
        [
            "",
            "{}",
            r#"{"binary":"a","schema_version":2,"results":[]}"#,
            r#"{"binary":"","schema_version":1,"results":[]}"#,
            r#"{"binary":"a","schema_version":1,"results":[{"key":"k","payload_bytes":10,"ns_per_iter":-1.0}]}"#,
            r#"{"binary":"a","schema_version":1,"results":[{"key":"k","payload_bytes":10,"ns_per_iter":1.0},{"key":"k","payload_bytes":10,"ns_per_iter":2.0}]}"#,
            r#"{"binary":"a","schema_version":1,"results":[{"key":"k","payload_bytes":10,"ns_per_iter":1.0,"role":"other"}]}"#,
            r#"{"binary":"a","schema_version":1,"results":[]} trailing"#,
        ]
        .iter()
        .for_each(|bad| assert!(parse_json(bad).is_err(), "{bad}"));
    }
    #[test]
    fn comparison_thresholds_missing_keys_and_roles() {
        let (g, rf) = (BenchRole::Gated, BenchRole::Reference);
        let r = cmp(
            &mk("allbench", &[("exact", 100, 100.0, g), ("reg", 100, 100.0, g), ("noise", 41, 10.0, g), ("imp", 100, 100.0, g)]),
            &mk("allbench", &[("exact", 100, 105.0, g), ("reg", 100, 105.1, g), ("noise", 41, 11.4, g), ("imp", 100, 90.0, g)]),
            false,
        )
        .unwrap();
        let s = r.format_summary();
        assert!(
            !r.passed()
                && r.regressed_rows().len() == 1
                && r.regressed_rows()[0].key == "reg"
                && r.missing_in_baseline.is_empty()
                && r.missing_in_current.is_empty()
                && s.contains("reg")
                && s.contains("REGRESSION")
                && s.contains("FAILED")
        );
        let r2 = cmp(&mk("bodybench", &[("shared", 512, 200.0, g), ("rem", 512, 50.0, g)]), &mk("bodybench", &[("shared", 512, 202.0, g), ("new", 1024, 300.0, g)]), false).unwrap();
        assert!(r2.passed() && r2.rows.len() == 1 && r2.missing_in_baseline == ["new"] && r2.missing_in_current == ["rem"]);
        let (rb, rc, rg) = (mk("allbench", &[("m", 41, 10.0, g), ("h", 41, 20.0, rf)]), mk("allbench", &[("m", 41, 10.2, g), ("h", 41, 30.0, rf)]), mk("allbench", &[("m", 41, 20.0, g), ("h", 41, 20.0, rf)]));
        let (rd, ra) = (cmp(&rb, &rc, false).unwrap(), cmp(&rb, &rc, true).unwrap());
        assert!(
            rd.passed()
                && rd.gated_count() == 1
                && rd.format_summary().contains("REF")
                && rd.format_summary().contains("Baseline check PASSED")
                && !ra.passed()
                && ra.gated_count() == 2
                && ra.regressed_rows()[0].key == "h"
                && ra.format_summary().contains("Baseline check FAILED")
        );
        assert_eq!((finish_benchmark_inner(&ccli(false), &rc, Some(&rb), None), finish_benchmark_inner(&ccli(true), &rc, Some(&rb), None), finish_benchmark_inner(&ccli(false), &rg, Some(&rb), None)), (0, 1, 1));
    }
    #[test]
    fn comparison_rejects_invalid_and_empty_overlaps() {
        let (g, rf) = (BenchRole::Gated, BenchRole::Reference);
        assert!(cmp(&BenchReport::new("competitors"), &BenchReport::new("bodybench"), false).is_err());
        let (empty, curr, disj, ro) = (BenchReport::new("allbench"), mk("allbench", &[("a", 41, 10.0, g)]), mk("allbench", &[("b", 41, 10.0, g)]), mk("allbench", &[("h", 41, 20.0, rf)]));
        [(&empty, &empty), (&empty, &curr), (&disj, &curr)].iter().for_each(|(b, c)| assert!(cmp(b, c, false).unwrap_err().contains("zero overlapping workloads")));
        assert!(
            finish_benchmark_inner(&ccli(false), &curr, Some(&empty), None) == 2
                && finish_benchmark_inner(&ccli(false), &curr, Some(&disj), None) == 2
                && cmp(&ro, &ro, false).unwrap_err().contains("zero overlapping gated workloads")
                && cmp(&ro, &ro, true).unwrap().passed()
        );
        [vec![], vec![ComparisonRow { key: "h".into(), payload_bytes: 41, baseline_ns: 20.0, current_ns: 20.0, delta_ns: 0.0, delta_pct: 0.0, role: rf, regressed: false }]].into_iter().for_each(|rows| {
            let d = ComparisonReport { binary: "allbench".into(), max_regression_pct: 5.0, min_delta_ns: 1.5, gate_all: false, rows, missing_in_baseline: vec![], missing_in_current: vec![] };
            let s = d.format_summary();
            assert!(!d.passed() && !s.contains("PASSED") && s.contains("FAILED"));
        });
        let (p1, p2) = (mk("competitors", &[("k", 41, 10.0, g)]), mk("competitors", &[("k", 42, 10.0, g)]));
        let err = cmp(&p1, &p2, false).unwrap_err();
        assert!(err.contains("k") && err.contains("41") && err.contains("42") && finish_benchmark_inner(&ccli(false), &p2, Some(&p1), None) == 2);
    }
    #[test]
    fn cli_arg_parsing_handles_valid_and_invalid_flags() {
        let cli = parse_baseline_args(["--json", "--save-baseline", "/tmp/a.json", "--compare-baseline=/tmp/b.json", "--max-regression-pct", "3.5", "--min-delta-ns=2.0", "--gate-all"]).unwrap();
        assert!(
            cli.json
                && cli.gate_all
                && cli.save_baseline == Some(PathBuf::from("/tmp/a.json"))
                && cli.compare_baseline == Some(PathBuf::from("/tmp/b.json"))
                && (cli.max_regression_pct - 3.5).abs() < 1e-12
                && (cli.min_delta_ns - 2.0).abs() < 1e-12
        );
        [&["--unknown"][..], &["--save-baseline"], &["--max-regression-pct", "-1.0"], &["--min-delta-ns", "NaN"], &["--min-delta-ns", "inf"]]
            .iter()
            .for_each(|bad| assert!(parse_baseline_args(bad.iter().copied()).is_err()));
    }
    #[test]
    fn bench_ns_per_iter_warmup_and_batching() {
        let (mut c1, mut c2, mut ex, mut ba, ms2) = (0, 0, 0, 0, Duration::from_millis(2));
        let (ns1, _, ns0, nsb) = (
            bench_ns_per_iter(ms2, ms2, 3, 16, || inc(&mut c1)),
            bench_ns_per_iter(ms2, Duration::ZERO, 2, 8, || inc(&mut c2)),
            bench_ns_per_iter(Duration::ZERO, Duration::ZERO, 3, 16, || inc(&mut ex)),
            bench_ns_per_iter(Duration::ZERO, ms2, 3, 16, || inc(&mut ba)),
        );
        assert!(
            ns1.is_finite()
                && ns1 > 0.0
                && c1 >= 48
                && c2 > 16
                && ns0.is_finite()
                && ns0 >= 0.0
                && ex == 48
                && nsb > 0.0
                && ba >= 48
                && nsb.is_finite()
                && ba.is_multiple_of(16)
                && lower_quartile(&mut [140.0, 100.0, 102.0, 150.0, 180.0]) == 102.0
        );
    }
    #[test]
    fn baseline_gate_reruns_only_flagged_workloads() {
        let (base, spec, mut cf, mut cs, mut cr) =
            (mk("h2bench", &[("fast", 16, 1e9, BenchRole::Gated), ("slow", 16, 0.0001, BenchRole::Gated), ("ref", 16, 0.0001, BenchRole::Reference)]), TimingSpec::new(Duration::ZERO, Duration::ZERO, 1, 1), 0, 0, 0);
        let gate = BaselineGate::from_cli(&ccli(false), Some(&base)).unwrap();
        let _ = (
            bench_gated_ns_per_iter(Some(&gate), "fast", BenchRole::Gated, spec, || inc(&mut cf)),
            bench_gated_ns_per_iter(Some(&gate), "slow", BenchRole::Gated, spec, || {
                std::thread::sleep(Duration::from_micros(50));
                inc(&mut cs)
            }),
            bench_gated_ns_per_iter(Some(&gate), "ref", BenchRole::Reference, spec, || {
                std::thread::sleep(Duration::from_micros(50));
                inc(&mut cr)
            }),
        );
        assert_eq!((cf, cs, cr), (1, 1 + CONFIRM_RERUNS, 1));
    }
    #[test]
    #[should_panic(expected = "batch_size and rounds must both be at least 1")]
    fn bench_ns_per_iter_panics_on_zero_batch_size() {
        let _ = bench_ns_per_iter(Duration::ZERO, Duration::from_millis(1), 1, 0, || 1);
    }
    #[test]
    #[should_panic(expected = "batch_size and rounds must both be at least 1")]
    fn bench_ns_per_iter_panics_on_zero_rounds() {
        let _ = bench_ns_per_iter(Duration::ZERO, Duration::from_millis(1), 0, 1, || 1);
    }
    #[test]
    fn proto_cli_parses_tsv_export_and_rejects_conflicts() {
        let (cli, cli2) = (parse_proto_args(["--tsv", "--export-payloads", "/tmp/p", "--compare-baseline", "/tmp/b.json"]).unwrap(), parse_proto_args(["--export-payloads=/tmp/q", "--json"]).unwrap());
        assert!(
            cli.tsv
                && !cli.base.json
                && cli.export_payloads == Some(PathBuf::from("/tmp/p"))
                && cli.base.compare_baseline == Some(PathBuf::from("/tmp/b.json"))
                && cli2.base.json
                && cli2.export_payloads == Some(PathBuf::from("/tmp/q"))
        );
        [&["--tsv", "--json"][..], &["--export-payloads"], &["--export-payloads="], &["--unknown"]].iter().for_each(|bad| assert!(parse_proto_args(bad.iter().copied()).is_err()));
    }
    #[test]
    fn range_h2_h3_oracles_pass_on_valid_and_malformed_inputs() {
        verify_static_protocol_invariants().unwrap();
        [&b"bytes=0-499, 500-999, -200, 9000-"[..], b"bytes=0-0", b"bytes=-0", b"bytes=10-5", b"bytes=0-9, 5-15, 10-20", b"bytes=20000-20005", b"items=0-1", b""].iter().for_each(|b| verify_range_parity(b).unwrap());
        [
            &b"\x00\x00\x05\x00\x01\x00\x00\x00\x01hello"[..],
            b"\x82\x87\x84\x85\x88\x90",
            b"\x88\x5f\x10application/json",
            b"\x3f\xe1\x1f\x40\x07x-trace\x05dyn-1\xbe",
            b"\x00\x00\x00\x04\x01\x00\x00\x00\x00",
            b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n",
            b"",
        ]
        .iter()
        .for_each(|b| verify_h2_invariants(b).unwrap());
        [
            &b"\x00\x05hello"[..],
            b"\x00\x00\xd1\xd7\xc1",
            b"\x00\x00\xd9\x5f\x04json",
            b"\x3f\xe1\x1f\xc0\x07api.com\x47x-qpack\x05dyn-1",
            b"\x02\x00\x80\x81",
            b"\x04\x02\x06\x40\x40",
            b"\x40\x40",
            b"\xff\xff\xff\xff\xff\xff\xff\xff",
            b"",
        ]
        .iter()
        .for_each(|b| verify_h3_invariants(b).unwrap());
        [&b""[..], b"x", b"0123456789abcdef\r\nbody", b"event: msg\ndata: hi\nid: 1\nretry: 500\n\n", b"a=1&b=hello+world%21&c=%20"].iter().for_each(|b| verify_body_framing_parity(b).unwrap());
        [REQ_B430, b"GET / HTTP/1.1\r\nHost: example.com\r\nX-A: 1\r\nX-A: 2\r\n\r\n", b"bad\x00: val\nX-Ok: 1", b""].iter().for_each(|b| verify_header_map_invariants(b).unwrap());
    }
    #[test]
    fn timing_load_manifest_reads_payloads_and_init() {
        let dir = std::env::temp_dir().join(format!("marb_timing_manifest_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        export_manifest_payloads(&dir, &[("h2", "sample", "sample.bin", b"hello", Some(b"init"), 3)]).unwrap();
        let ps = timing::load_manifest(&dir);
        assert_eq!((ps.len(), ps[0].kind.as_str(), ps[0].name.as_str(), ps[0].wire_bytes, ps[0].expected_count, ps[0].raw.as_slice(), ps[0].init.as_deref()), (1, "h2", "sample", 5, 3, &b"hello"[..], Some(&b"init"[..])));
        let _ = std::fs::remove_dir_all(&dir);
    }
    #[test]
    fn baseline_cli_iters_flag_and_fixed_iters_timing() {
        let cli = parse_baseline_args(["--json", "--iters", "250"]).unwrap();
        assert_eq!((cli.json, cli.iters), (true, Some(250)));
        let cli_eq = parse_baseline_args(["--iters=42"]).unwrap();
        assert_eq!(cli_eq.iters, Some(42));
        assert!(parse_baseline_args(["--iters", "0"]).is_err());
        assert!(parse_baseline_args(["--iters=abc"]).is_err());
        let mut calls = 0u64;
        let spec = TimingSpec::EXT.with_fixed_iters(Some(100));
        let ns = bench_gated_ns_per_iter(None, "fixed_test", BenchRole::Gated, spec, || {
            calls += 1;
            1
        });
        assert!(ns.is_finite() && ns >= 0.0);
        // 64 warmup + 100 measured iterations
        assert_eq!(calls, 164);
    }
}
