use marbhttp_body::codec::{BrotliDecoder, BrotliEncoder, DeflateDecoder, DeflateEncoder, GzipDecoder, GzipEncoder, StreamCodec, ZlibDecoder, ZlibEncoder, ZstdDecoder, ZstdEncoder};
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::hint::black_box;
use std::io::Write as _;
use std::process::ExitCode;
use std::time::Instant;

#[cfg(feature = "mimalloc")]
#[global_allocator]
static GLOBAL_ALLOC: mimalloc::MiMalloc = mimalloc::MiMalloc;

const ALLOCATOR_NAME: &str = if cfg!(feature = "mimalloc") { "mimalloc" } else { "system" };
const CONFIRM_RERUNS: usize = 2;
const JSON_MAX_DEPTH: usize = 64;

type BaselineKey = (String, String, String, String, usize);
type BaselineMap = BTreeMap<BaselineKey, f64>;

struct GateConfig<'a> {
    baselines: &'a BaselineMap,
    max_regression_pct: f64,
    min_delta_ns: f64,
}

impl GateConfig<'_> {
    fn is_regressed(&self, codec: &str, engine: &str, mode: &str, direction: &str, size_bytes: usize, ns_per_iter: f64) -> bool {
        if !engine.starts_with("marbhttp") {
            return false;
        }
        let key = (codec.to_string(), engine.to_string(), mode.to_string(), direction.to_string(), size_bytes);
        let Some(&base_ns) = self.baselines.get(&key) else {
            return false;
        };
        let delta_ns = ns_per_iter - base_ns;
        let delta_pct = (delta_ns / base_ns.max(1.0)) * 100.0;
        delta_pct > self.max_regression_pct && delta_ns > self.min_delta_ns
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum OutputFmt {
    Table,
    Tsv,
    Json,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum WorkloadMode {
    Oneshot,
    Streaming,
    All,
}

impl WorkloadMode {
    fn as_str(self) -> &'static str {
        match self {
            Self::Oneshot => "oneshot",
            Self::Streaming => "streaming",
            Self::All => "all",
        }
    }
}

struct Row {
    codec: &'static str,
    engine: &'static str,
    mode: &'static str,
    direction: &'static str,
    size_bytes: usize,
    compressed_bytes: usize,
    ns_per_iter: f64,
    mib_per_s: f64,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CorpusKind {
    Json,
    Web,
    Mixed,
}

impl CorpusKind {
    fn as_str(self) -> &'static str {
        match self {
            Self::Json => "json",
            Self::Web => "web",
            Self::Mixed => "mixed",
        }
    }
}

fn next_prng(state: &mut u64) -> u64 {
    *state ^= *state >> 12;
    *state ^= *state << 25;
    *state ^= *state >> 27;
    state.wrapping_mul(0x2545_f491_4f6c_dd1d)
}

fn make_payload(target_len: usize, corpus: CorpusKind) -> Vec<u8> {
    const REGIONS: &[&str] = &["us-east-1", "us-west-2", "eu-central-1", "ap-northeast-1", "sa-east-1", "eu-west-1"];
    const METHODS: &[&str] = &["GET", "POST", "PUT", "PATCH", "DELETE"];
    const ROUTES: &[&str] = &["/api/v2/items", "/api/v2/orders", "/api/v2/sessions", "/api/v2/telemetry", "/v1/edge/routes", "/graphql"];
    const STATUSES: &[u16] = &[200, 201, 204, 206, 304];
    const WEB_CSS: &str = ":root{--fg:#0f172a;--bg:#f8fafc;--accent:#2563eb;--muted:#64748b;--radius:10px}*{box-sizing:border-box}body{margin:0;color:var(--fg);background:var(--bg);font:15px/1.55 ui-sans-serif,system-ui,-apple-system,sans-serif}.topbar{display:flex;align-items:center;justify-content:space-between;padding:12px 20px;border-bottom:1px solid #e2e8f0}.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(280px,1fr));gap:16px;padding:24px}@media(prefers-color-scheme:dark){:root{--fg:#e2e8f0;--bg:#0b1120}}\n";
    const WEB_JS: &str = "export async function fetchMetrics(endpoint,opts={}){const ctrl=new AbortController();const timer=setTimeout(()=>ctrl.abort(),opts.timeoutMs??4000);try{const res=await fetch(endpoint,{headers:{\"accept\":\"application/json\",\"x-client-rev\":\"2026.12\"},signal:ctrl.signal});if(!res.ok)throw new Error(`HTTP ${res.status}`);const body=await res.json();return Object.freeze({ts:Date.now(),items:body.items??[],etag:res.headers.get(\"etag\")});}finally{clearTimeout(timer);}}\n";

    let mut out = Vec::with_capacity(target_len + 512);
    let mut state = 0x9e37_79b9_7f4a_7c15u64 ^ (target_len as u64);
    let mut idx = 0usize;

    if matches!(corpus, CorpusKind::Web | CorpusKind::Mixed) {
        out.extend_from_slice(
            b"<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>marbhttp Edge Gateway Telemetry</title><link rel=\"preload\" as=\"style\" href=\"/assets/app.css\"></head><body><header class=\"topbar\"><nav aria-label=\"Primary\"><a href=\"/overview\">Overview</a><a href=\"/routes\">Routes</a><a href=\"/telemetry\">Telemetry</a></nav></header><main class=\"grid\">\n",
        );
    }

    while out.len() < target_len {
        let r = next_prng(&mut state);
        let region = REGIONS[(r as usize) % REGIONS.len()];
        let method = METHODS[((r >> 8) as usize) % METHODS.len()];
        let route = ROUTES[((r >> 16) as usize) % ROUTES.len()];
        let status = STATUSES[((r >> 24) as usize) % STATUSES.len()];
        let latency_tenths = 15 + ((r >> 32) % 4800);
        let price_cents = 199 + ((r >> 40) % 99_000);
        let trace_hi = next_prng(&mut state);
        let trace_lo = next_prng(&mut state);

        match corpus {
            CorpusKind::Json => {
                let _ = write!(
                    out,
                    "{{\"seq\":{idx},\"trace_id\":\"{trace_hi:016x}{trace_lo:016x}\",\"region\":\"{region}\",\"method\":\"{method}\",\"path\":\"{route}?cursor={idx}\",\"status\":{status},\"latency_ms\":{}.{},\"headers\":{{\"content-type\":\"application/json\",\"cache-control\":\"public, max-age=300\",\"etag\":\"\\\"w-{idx:04x}-{:08x}\\\"\"}},\"order\":{{\"sku\":\"MH-{:04}\",\"qty\":{},\"price_cents\":{price_cents},\"tags\":[\"http\",\"simd\",\"zero-copy\",\"{region}\"]}}}}\n",
                    latency_tenths / 10,
                    latency_tenths % 10,
                    (r as u32),
                    (idx % 9999) + 1,
                    (idx % 7) + 1
                );
            }
            CorpusKind::Web => match idx % 4 {
                0 => {
                    let _ = write!(
                        out,
                        "<article class=\"card\" data-seq=\"{idx}\" data-region=\"{region}\"><h2>{method} {route}</h2><p>Trace <code>{trace_hi:016x}</code> completed with HTTP <strong>{status}</strong> in {}.{} ms across edge pop {region}.</p><ul><li>Cache-Control: public, max-age=300</li><li>ETag: W/\"{idx:04x}-{:06x}\"</li></ul></article>\n",
                        latency_tenths / 10,
                        latency_tenths % 10,
                        (trace_lo as u32) & 0xff_ffff
                    );
                }
                1 => {
                    out.extend_from_slice(b"<style>");
                    out.extend_from_slice(WEB_CSS.as_bytes());
                    out.extend_from_slice(b"</style>\n");
                }
                2 => {
                    out.extend_from_slice(b"<script type=\"module\">");
                    out.extend_from_slice(WEB_JS.as_bytes());
                    let _ = write!(out, "window.__REV_{idx}=\"{trace_hi:012x}\";</script>\n");
                }
                _ => {
                    let _ = write!(
                        out,
                        "<script type=\"application/json\" id=\"state-{idx}\">{{\"region\":\"{region}\",\"status\":{status},\"p99_us\":{latency_tenths},\"items\":[{{\"id\":{idx},\"price\":{price_cents}}}]}}</script>\n"
                    );
                }
            },
            CorpusKind::Mixed => match idx % 3 {
                0 => {
                    let _ = write!(
                        out,
                        "HTTP/1.1 {status} OK\r\nContent-Type: application/json; charset=utf-8\r\nCache-Control: public, max-age=300, stale-while-revalidate=60\r\nVary: Accept-Encoding, Origin\r\nX-Request-Id: req-{trace_hi:012x}\r\nX-Edge-Region: {region}\r\n\r\n{{\"seq\":{idx},\"route\":\"{route}\",\"latency_ms\":{}.{},\"price_cents\":{price_cents}}}\r\n",
                        latency_tenths / 10,
                        latency_tenths % 10
                    );
                }
                1 => {
                    let _ =
                        write!(out, "<section data-pop=\"{region}\" data-id=\"{idx}\"><h3>{route}</h3><p>Streaming RFC 9110 framing with bounded decompression guards and SIMD parsing ({trace_lo:016x}).</p></section>\n");
                }
                _ => {
                    out.extend_from_slice(WEB_JS.as_bytes());
                    out.extend_from_slice(WEB_CSS.as_bytes());
                }
            },
        }
        idx += 1;
    }
    out.truncate(target_len);
    out
}

fn run_marb_codec<C: StreamCodec>(codec: &mut C, input: &[u8], out: &mut [u8], chunk_size: Option<usize>) -> usize {
    codec.reset();
    let step_len = chunk_size.unwrap_or(input.len()).max(1);
    let (mut in_pos, mut out_pos) = (0usize, 0usize);
    loop {
        let end = (in_pos + step_len).min(input.len());
        let is_last = end == input.len();
        let step = codec.process(&input[in_pos..end], &mut out[out_pos..], is_last).expect("marbhttp-body codec error");
        in_pos += step.consumed;
        out_pos += step.produced;
        if step.finished {
            assert_eq!(in_pos, input.len());
            return out_pos;
        }
        assert!(step.consumed > 0 || step.produced > 0, "codec stalled");
    }
}

fn push_codec_pair(rows: &mut Vec<Row>, codec: &'static str, engine: &'static str, mode: &'static str, size_bytes: usize, compressed_bytes: usize, enc: (f64, f64), dec: (f64, f64)) {
    rows.push(Row { codec, engine, mode, direction: "encode", size_bytes, compressed_bytes, ns_per_iter: enc.0, mib_per_s: enc.1 });
    rows.push(Row { codec, engine, mode, direction: "decode", size_bytes, compressed_bytes, ns_per_iter: dec.0, mib_per_s: dec.1 });
}

fn measure_op(iters: usize, raw_bytes: usize, mut op: impl FnMut() -> usize) -> (usize, f64, f64) {
    let warm = (iters / 8).clamp(1, 16);
    let mut last_len = 0usize;
    for _ in 0..warm {
        last_len = black_box(op());
    }
    let t0 = Instant::now();
    for _ in 0..iters {
        last_len = black_box(op());
    }
    let elapsed_ns = t0.elapsed().as_nanos() as f64;
    let ns_per_iter = (elapsed_ns / (iters as f64)).max(1.0);
    let mib_per_s = ((raw_bytes as f64) / (1024.0 * 1024.0)) / (ns_per_iter / 1_000_000_000.0);
    (last_len, ns_per_iter, mib_per_s)
}

fn measure_op_gated(iters: usize, raw_bytes: usize, gate: Option<&GateConfig<'_>>, key: (&str, &str, &str, &str), mut op: impl FnMut() -> usize) -> (usize, f64, f64) {
    let mut best = measure_op(iters, raw_bytes, &mut op);
    if let Some(g) = gate
        && g.is_regressed(key.0, key.1, key.2, key.3, raw_bytes, best.1)
    {
        for _ in 0..CONFIRM_RERUNS {
            let rerun = measure_op(iters, raw_bytes, &mut op);
            if rerun.1 < best.1 {
                best = rerun;
            }
            if !g.is_regressed(key.0, key.1, key.2, key.3, raw_bytes, best.1) {
                break;
            }
        }
    }
    best
}

fn bench_marb_pair<E: StreamCodec, D: StreamCodec>(
    codec_name: &'static str, payload: &[u8], iters: usize, mode: WorkloadMode, chunk_size: usize, gate: Option<&GateConfig<'_>>, mut enc: E, mut dec: D, rows: &mut Vec<Row>,
) {
    let mut comp_buf = vec![0u8; payload.len().saturating_mul(2).max(1024)];
    let mut decomp_buf = vec![0u8; payload.len().saturating_add(1024)];

    let modes: &[(&'static str, Option<usize>)] = match mode {
        WorkloadMode::Oneshot => &[("oneshot", None)],
        WorkloadMode::Streaming => &[("streaming", Some(chunk_size))],
        WorkloadMode::All => &[("oneshot", None), ("streaming", Some(chunk_size))],
    };
    for &(mode_name, chunk) in modes {
        let (comp_len, enc_ns, enc_mib) = measure_op_gated(iters, payload.len(), gate, (codec_name, "marbhttp-body", mode_name, "encode"), || run_marb_codec(&mut enc, black_box(payload), &mut comp_buf, chunk));
        let wire = comp_buf[..comp_len].to_vec();
        let check_len = run_marb_codec(&mut dec, &wire, &mut decomp_buf, chunk);
        assert_eq!(&decomp_buf[..check_len], payload, "marbhttp-body {codec_name} {mode_name} roundtrip mismatch");
        let (_, dec_ns, dec_mib) = measure_op_gated(iters, payload.len(), gate, (codec_name, "marbhttp-body", mode_name, "decode"), || run_marb_codec(&mut dec, black_box(&wire), &mut decomp_buf, chunk));
        push_codec_pair(rows, codec_name, "marbhttp-body", mode_name, payload.len(), comp_len, (enc_ns, enc_mib), (dec_ns, dec_mib));
    }
}

#[cfg(any(feature = "flate2-rust", feature = "flate2-zlib-ng"))]
fn run_flate2_compress(comp: &mut flate2::Compress, input: &[u8], out: &mut [u8], chunk_size: Option<usize>) -> usize {
    comp.reset();
    let step = chunk_size.unwrap_or(input.len()).max(1);
    let mut in_pos = 0usize;
    let mut out_pos = 0usize;
    loop {
        let end = (in_pos + step).min(input.len());
        let flush = if end == input.len() { flate2::FlushCompress::Finish } else { flate2::FlushCompress::None };
        let before_in = comp.total_in() as usize;
        let before_out = comp.total_out() as usize;
        let status = comp.compress(&input[in_pos..end], &mut out[out_pos..], flush).expect("flate2 compress");
        in_pos += (comp.total_in() as usize) - before_in;
        out_pos += (comp.total_out() as usize) - before_out;
        match status {
            flate2::Status::StreamEnd => {
                assert_eq!(in_pos, input.len());
                return out_pos;
            }
            flate2::Status::Ok | flate2::Status::BufError => {
                assert!(out_pos < out.len(), "flate2 compress output buffer too small");
            }
        }
    }
}

#[cfg(any(feature = "flate2-rust", feature = "flate2-zlib-ng"))]
fn run_flate2_decompress(decomp: &mut flate2::Decompress, zlib_header: bool, input: &[u8], out: &mut [u8], chunk_size: Option<usize>) -> usize {
    decomp.reset(zlib_header);
    let step = chunk_size.unwrap_or(input.len()).max(1);
    let mut in_pos = 0usize;
    let mut out_pos = 0usize;
    loop {
        let end = (in_pos + step).min(input.len());
        let flush = if end == input.len() { flate2::FlushDecompress::Finish } else { flate2::FlushDecompress::None };
        let before_in = decomp.total_in() as usize;
        let before_out = decomp.total_out() as usize;
        let status = decomp.decompress(&input[in_pos..end], &mut out[out_pos..], flush).expect("flate2 decompress");
        in_pos += (decomp.total_in() as usize) - before_in;
        out_pos += (decomp.total_out() as usize) - before_out;
        match status {
            flate2::Status::StreamEnd => return out_pos,
            flate2::Status::Ok | flate2::Status::BufError => {
                assert!(out_pos < out.len(), "flate2 decompress output buffer too small");
            }
        }
    }
}

#[cfg(any(feature = "flate2-rust", feature = "flate2-zlib-ng"))]
fn bench_flate2_mode(payload: &[u8], iters: usize, mode_name: &'static str, chunk: Option<usize>, rows: &mut Vec<Row>) {
    use flate2::{Compress, Compression, Crc, Decompress};

    const GZIP_HEADER: [u8; 10] = [0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff];

    let engine = if cfg!(feature = "flate2-zlib-ng") { "flate2-zlib-ng" } else { "flate2-rust" };
    let mut comp_buf = vec![0u8; payload.len().saturating_mul(2).max(1024)];
    let mut decomp_buf = vec![0u8; payload.len().saturating_add(1024)];

    let mut raw_comp = Compress::new(Compression::default(), false);
    let mut raw_decomp = Decompress::new(false);
    for (codec_name, zlib_header) in [("deflate", false), ("zlib", true)] {
        let mut comp = Compress::new(Compression::default(), zlib_header);
        let mut decomp = Decompress::new(zlib_header);
        let (clen, ens, emib) = measure_op(iters, payload.len(), || run_flate2_compress(&mut comp, black_box(payload), &mut comp_buf, chunk));
        let wire = comp_buf[..clen].to_vec();
        let (dlen, dns, dmib) = measure_op(iters, payload.len(), || run_flate2_decompress(&mut decomp, zlib_header, black_box(&wire), &mut decomp_buf, chunk));
        assert_eq!(&decomp_buf[..dlen], payload);
        push_codec_pair(rows, codec_name, engine, mode_name, payload.len(), clen, (ens, emib), (dns, dmib));
    }

    let mut crc = Crc::new();
    let (clen, ens, emib) = measure_op(iters, payload.len(), || {
        let input = black_box(payload);
        comp_buf[..GZIP_HEADER.len()].copy_from_slice(&GZIP_HEADER);
        let def_len = run_flate2_compress(&mut raw_comp, input, &mut comp_buf[GZIP_HEADER.len()..], chunk);
        crc.reset();
        crc.update(input);
        let trailer_pos = GZIP_HEADER.len() + def_len;
        comp_buf[trailer_pos..trailer_pos + 4].copy_from_slice(&crc.sum().to_le_bytes());
        comp_buf[trailer_pos + 4..trailer_pos + 8].copy_from_slice(&(input.len() as u32).to_le_bytes());
        trailer_pos + 8
    });
    let wire = comp_buf[..clen].to_vec();
    let (dlen, dns, dmib) = measure_op(iters, payload.len(), || {
        let frame = black_box(wire.as_slice());
        let trailer_pos = frame.len() - 8;
        let out_len = run_flate2_decompress(&mut raw_decomp, false, &frame[10..trailer_pos], &mut decomp_buf, chunk);
        crc.reset();
        crc.update(&decomp_buf[..out_len]);
        let expected_crc = u32::from_le_bytes([frame[trailer_pos], frame[trailer_pos + 1], frame[trailer_pos + 2], frame[trailer_pos + 3]]);
        let expected_isize = u32::from_le_bytes([frame[trailer_pos + 4], frame[trailer_pos + 5], frame[trailer_pos + 6], frame[trailer_pos + 7]]);
        assert_eq!(crc.sum(), expected_crc, "gzip crc32 mismatch");
        assert_eq!(out_len as u32, expected_isize, "gzip isize mismatch");
        out_len
    });
    assert_eq!(&decomp_buf[..dlen], payload);
    push_codec_pair(rows, "gzip", engine, mode_name, payload.len(), clen, (ens, emib), (dns, dmib));
}

#[cfg(any(feature = "flate2-rust", feature = "flate2-zlib-ng"))]
fn bench_flate2_suite(payload: &[u8], iters: usize, mode: WorkloadMode, chunk_size: usize, rows: &mut Vec<Row>) {
    if matches!(mode, WorkloadMode::Oneshot | WorkloadMode::All) {
        bench_flate2_mode(payload, iters, "oneshot", None, rows);
    }
    if matches!(mode, WorkloadMode::Streaming | WorkloadMode::All) {
        bench_flate2_mode(payload, iters, "streaming", Some(chunk_size), rows);
    }
}

#[cfg(feature = "zstd-ext")]
fn bench_zstd_ext(payload: &[u8], iters: usize, mode: WorkloadMode, chunk_size: usize, rows: &mut Vec<Row>) {
    let mut compressor = zstd::bulk::Compressor::new(3).expect("zstd compressor");
    let mut decompressor = zstd::bulk::Decompressor::new().expect("zstd decompressor");
    let mut comp_buf = vec![0u8; payload.len().saturating_mul(2).max(1024)];
    let mut decomp_buf = vec![0u8; payload.len().saturating_add(1024)];

    if matches!(mode, WorkloadMode::Oneshot | WorkloadMode::All) {
        let (clen, ens, emib) = measure_op(iters, payload.len(), || compressor.compress_to_buffer(black_box(payload), &mut comp_buf).expect("zstd compress"));
        let wire = comp_buf[..clen].to_vec();
        let (dlen, dns, dmib) = measure_op(iters, payload.len(), || decompressor.decompress_to_buffer(black_box(&wire), &mut decomp_buf).expect("zstd decompress"));
        assert_eq!(&decomp_buf[..dlen], payload);
        push_codec_pair(rows, "zstd", "zstd-c", "oneshot", payload.len(), clen, (ens, emib), (dns, dmib));
    }

    if matches!(mode, WorkloadMode::Streaming | WorkloadMode::All) {
        use zstd::stream::raw::{Decoder as RawDecoder, Encoder as RawEncoder, InBuffer, Operation as _, OutBuffer};

        let mut raw_enc = RawEncoder::new(3).expect("zstd stream enc");
        let mut raw_dec = RawDecoder::new().expect("zstd stream dec");
        let step = chunk_size.max(1);
        let (clen, ens, emib) = measure_op(iters, payload.len(), || {
            raw_enc.reinit().expect("zstd stream enc reinit");
            let mut out = OutBuffer::around(comp_buf.as_mut_slice());
            for chunk in black_box(payload).chunks(step) {
                let mut input = InBuffer::around(chunk);
                while input.pos() < chunk.len() {
                    raw_enc.run(&mut input, &mut out).expect("zstd stream enc run");
                }
            }
            while raw_enc.finish(&mut out, true).expect("zstd stream enc finish") != 0 {}
            out.pos()
        });
        let wire = comp_buf[..clen].to_vec();
        let (dlen, dns, dmib) = measure_op(iters, payload.len(), || {
            raw_dec.reinit().expect("zstd stream dec reinit");
            let mut out = OutBuffer::around(decomp_buf.as_mut_slice());
            for chunk in black_box(wire.as_slice()).chunks(step) {
                let mut input = InBuffer::around(chunk);
                while input.pos() < chunk.len() {
                    raw_dec.run(&mut input, &mut out).expect("zstd stream dec run");
                }
            }
            out.pos()
        });
        assert_eq!(&decomp_buf[..dlen], payload);
        push_codec_pair(rows, "zstd", "zstd-c", "streaming", payload.len(), clen, (ens, emib), (dns, dmib));
    }
}

#[cfg(feature = "brotli-ext")]
fn measure_op_with_setup<S>(iters: usize, payload_len: usize, mut setup: impl FnMut() -> S, mut f: impl FnMut(S) -> usize) -> (usize, f64, f64) {
    let warmup = iters.clamp(2, 8);
    let mut last_len = 0usize;
    for _ in 0..warmup {
        let state = setup();
        last_len = black_box(f(state));
    }
    let mut total_ns = 0.0f64;
    for _ in 0..iters {
        let state = setup();
        let t0 = Instant::now();
        last_len = black_box(f(state));
        total_ns += t0.elapsed().as_nanos() as f64;
    }
    let ns_per_iter = total_ns / (iters.max(1) as f64);
    let mib_per_s = if ns_per_iter > 0.0 { (payload_len as f64) / (1024.0 * 1024.0) / (ns_per_iter * 1e-9) } else { 0.0 };
    (last_len, ns_per_iter, mib_per_s)
}

#[cfg(feature = "brotli-ext")]
fn bench_brotli_ext(payload: &[u8], iters: usize, mode: WorkloadMode, chunk_size: usize, rows: &mut Vec<Row>) {
    use std::io::Read as _;

    let params = brotli::enc::BrotliEncoderParams { quality: 4, lgwin: 22, size_hint: payload.len(), ..Default::default() };
    let mut comp_buf = Vec::with_capacity(payload.len().saturating_mul(2).max(1024));
    let mut decomp_buf = Vec::with_capacity(payload.len().saturating_add(1024));

    let run_mode = |mode_name: &'static str, step: usize, rows: &mut Vec<Row>, comp_buf: &mut Vec<u8>, decomp_buf: &mut Vec<u8>| {
        // Construct brotli encoder/decoder contexts outside the timed region so
        // per-iteration context allocation does not bias throughput numbers.
        let (clen, ens, emib) = measure_op_with_setup(
            iters,
            payload.len(),
            || {
                comp_buf.clear();
                brotli::CompressorWriter::with_params(std::mem::take(comp_buf), 4096, &params)
            },
            |mut writer| {
                for chunk in black_box(payload).chunks(step) {
                    writer.write_all(chunk).expect("brotli enc write");
                }
                *comp_buf = writer.into_inner();
                comp_buf.len()
            },
        );
        let wire = comp_buf.clone();
        let (dlen, dns, dmib) = measure_op_with_setup(
            iters,
            payload.len(),
            || {
                decomp_buf.clear();
                brotli::Decompressor::new(black_box(wire.as_slice()), 4096)
            },
            |mut reader| {
                reader.read_to_end(decomp_buf).expect("brotli dec read");
                decomp_buf.len()
            },
        );
        assert_eq!(&decomp_buf[..dlen], payload);
        push_codec_pair(rows, "brotli", "brotli-rs", mode_name, payload.len(), clen, (ens, emib), (dns, dmib));
    };

    if matches!(mode, WorkloadMode::Oneshot | WorkloadMode::All) {
        run_mode("oneshot", payload.len().max(1), rows, &mut comp_buf, &mut decomp_buf);
    }
    if matches!(mode, WorkloadMode::Streaming | WorkloadMode::All) {
        run_mode("streaming", chunk_size.max(1), rows, &mut comp_buf, &mut decomp_buf);
    }
}

fn format_json(iters: usize, corpus: CorpusKind, mode: WorkloadMode, chunk_size: usize, rows: &[Row]) -> String {
    let mut out = String::with_capacity(2048);
    let _ = write!(out, "{{\"schema_version\":1,\"allocator\":\"{ALLOCATOR_NAME}\",\"corpus\":\"{}\",\"mode\":\"{}\",\"chunk_size\":{chunk_size},\"iters\":{iters},\"results\":[", corpus.as_str(), mode.as_str());
    for (i, r) in rows.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        let ratio = (r.compressed_bytes as f64) / (r.size_bytes.max(1) as f64);
        let _ = write!(
            out,
            "{{\"codec\":\"{}\",\"engine\":\"{}\",\"mode\":\"{}\",\"direction\":\"{}\",\"size_bytes\":{},\"compressed_bytes\":{},\"ratio\":{:.4},\"ns_per_iter\":{:.1},\"mib_per_s\":{:.2}}}",
            r.codec, r.engine, r.mode, r.direction, r.size_bytes, r.compressed_bytes, ratio, r.ns_per_iter, r.mib_per_s
        );
    }
    out.push_str("]}");
    out
}

enum JsonVal {
    Null,
    Bool,
    Num(f64),
    Str(String),
    Arr(Vec<JsonVal>),
    Obj(Vec<(String, JsonVal)>),
}

struct JsonParser<'a>(&'a str);

impl<'a> JsonParser<'a> {
    fn ws(&mut self) {
        self.0 = self.0.trim_start_matches([' ', '\t', '\r', '\n']);
    }

    fn eat(&mut self, c: char) -> Result<(), String> {
        self.ws();
        self.0 = self.0.strip_prefix(c).ok_or_else(|| format!("baseline JSON expected '{c}'"))?;
        Ok(())
    }

    fn parse_hex4(&mut self) -> Result<u16, String> {
        let h = self.0.get(..4).ok_or("baseline JSON truncated \\u escape")?;
        if !h.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("baseline JSON invalid \\u hex escape".into());
        }
        self.0 = &self.0[4..];
        u16::from_str_radix(h, 16).map_err(|_| "baseline JSON invalid \\u hex".into())
    }

    fn parse_str(&mut self) -> Result<String, String> {
        self.eat('"')?;
        let mut out = String::new();
        while !self.0.is_empty() {
            let n = self.0.bytes().position(|b| b < 0x20 || b == b'"' || b == b'\\').ok_or("baseline JSON unterminated string")?;
            out.push_str(&self.0[..n]);
            self.0 = &self.0[n..];
            match self.0.as_bytes()[0] {
                b'"' => {
                    self.0 = &self.0[1..];
                    return Ok(out);
                }
                b'\\' => {
                    let esc = *self.0.as_bytes().get(1).ok_or("baseline JSON truncated escape")?;
                    self.0 = &self.0[2..];
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\x08'),
                        b'f' => out.push('\x0c'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let u1 = self.parse_hex4()?;
                            let ch = if (0xD800..=0xDBFF).contains(&u1) {
                                if !self.0.starts_with("\\u") {
                                    return Err("baseline JSON unpaired high surrogate".into());
                                }
                                self.0 = &self.0[2..];
                                let u2 = self.parse_hex4()?;
                                if !(0xDC00..=0xDFFF).contains(&u2) {
                                    return Err("baseline JSON invalid low surrogate".into());
                                }
                                char::from_u32(0x10000 + (((u1 as u32 - 0xD800) << 10) | (u2 as u32 - 0xDC00))).ok_or("baseline JSON invalid surrogate")?
                            } else if (0xDC00..=0xDFFF).contains(&u1) {
                                return Err("baseline JSON unpaired low surrogate".into());
                            } else {
                                char::from_u32(u1 as u32).ok_or("baseline JSON invalid unicode scalar")?
                            };
                            out.push(ch);
                        }
                        _ => return Err("baseline JSON invalid escape".into()),
                    }
                }
                _ => return Err("baseline JSON unescaped control character".into()),
            }
        }
        Err("baseline JSON unterminated string".into())
    }

    fn parse_num(&mut self) -> Result<f64, String> {
        let bytes = self.0.as_bytes();
        let mut i = 0usize;
        if bytes.get(i) == Some(&b'-') {
            i += 1;
        }
        match bytes.get(i) {
            Some(&b'0') => {
                i += 1;
                if bytes.get(i).is_some_and(u8::is_ascii_digit) {
                    return Err("baseline JSON invalid leading zero".into());
                }
            }
            Some(b'1'..=b'9') => {
                while bytes.get(i).is_some_and(u8::is_ascii_digit) {
                    i += 1;
                }
            }
            _ => return Err("baseline JSON invalid number".into()),
        }
        if bytes.get(i) == Some(&b'.') {
            i += 1;
            let frac_start = i;
            while bytes.get(i).is_some_and(u8::is_ascii_digit) {
                i += 1;
            }
            if i == frac_start {
                return Err("baseline JSON missing fractional digits".into());
            }
        }
        if matches!(bytes.get(i), Some(b'e' | b'E')) {
            i += 1;
            if matches!(bytes.get(i), Some(b'+' | b'-')) {
                i += 1;
            }
            let exp_start = i;
            while bytes.get(i).is_some_and(u8::is_ascii_digit) {
                i += 1;
            }
            if i == exp_start {
                return Err("baseline JSON missing exponent digits".into());
            }
        }
        let s = &self.0[..i];
        self.0 = &self.0[i..];
        let v = s.parse::<f64>().map_err(|_| format!("baseline JSON invalid number '{s}'"))?;
        if !v.is_finite() {
            return Err(format!("baseline JSON non-finite number '{s}'"));
        }
        Ok(v)
    }

    fn parse_val(&mut self, depth: usize) -> Result<JsonVal, String> {
        if depth >= JSON_MAX_DEPTH {
            return Err("baseline JSON nesting depth exceeded".into());
        }
        self.ws();
        match self.0.as_bytes().first().copied().ok_or("baseline JSON unexpected EOF")? {
            b'"' => self.parse_str().map(JsonVal::Str),
            b'{' => {
                self.0 = &self.0[1..];
                let mut pairs = Vec::new();
                self.ws();
                if let Some(rest) = self.0.strip_prefix('}') {
                    self.0 = rest;
                    return Ok(JsonVal::Obj(pairs));
                }
                loop {
                    let k = self.parse_str()?;
                    self.eat(':')?;
                    let v = self.parse_val(depth + 1)?;
                    pairs.push((k, v));
                    self.ws();
                    if let Some(rest) = self.0.strip_prefix(',') {
                        self.0 = rest;
                    } else if let Some(rest) = self.0.strip_prefix('}') {
                        self.0 = rest;
                        return Ok(JsonVal::Obj(pairs));
                    } else {
                        return Err("baseline JSON expected ',' or '}'".into());
                    }
                }
            }
            b'[' => {
                self.0 = &self.0[1..];
                let mut items = Vec::new();
                self.ws();
                if let Some(rest) = self.0.strip_prefix(']') {
                    self.0 = rest;
                    return Ok(JsonVal::Arr(items));
                }
                loop {
                    items.push(self.parse_val(depth + 1)?);
                    self.ws();
                    if let Some(rest) = self.0.strip_prefix(',') {
                        self.0 = rest;
                    } else if let Some(rest) = self.0.strip_prefix(']') {
                        self.0 = rest;
                        return Ok(JsonVal::Arr(items));
                    } else {
                        return Err("baseline JSON expected ',' or ']'".into());
                    }
                }
            }
            b't' if self.0.starts_with("true") => {
                self.0 = &self.0[4..];
                Ok(JsonVal::Bool)
            }
            b'f' if self.0.starts_with("false") => {
                self.0 = &self.0[5..];
                Ok(JsonVal::Bool)
            }
            b'n' if self.0.starts_with("null") => {
                self.0 = &self.0[4..];
                Ok(JsonVal::Null)
            }
            b'-' | b'0'..=b'9' => self.parse_num().map(JsonVal::Num),
            c => Err(format!("baseline JSON unexpected byte 0x{c:02x}")),
        }
    }
}

fn obj_get<'a>(pairs: &'a [(String, JsonVal)], key: &str) -> Option<&'a JsonVal> {
    pairs.iter().find(|(k, _)| k == key).map(|(_, v)| v)
}

fn val_as_str(v: &JsonVal) -> Option<&str> {
    match v {
        JsonVal::Str(s) => Some(s.as_str()),
        _ => None,
    }
}

fn val_as_num(v: &JsonVal) -> Option<f64> {
    match *v {
        JsonVal::Num(n) => Some(n),
        _ => None,
    }
}

fn parse_baseline_rows(raw: &str) -> Result<BaselineMap, String> {
    let mut parser = JsonParser(raw);
    let root = parser.parse_val(0)?;
    parser.ws();
    if !parser.0.is_empty() {
        return Err("baseline JSON trailing content".into());
    }
    let JsonVal::Obj(root_pairs) = root else {
        return Err("baseline JSON root must be an object".into());
    };
    let Some(JsonVal::Arr(items)) = obj_get(&root_pairs, "results") else {
        return Err("baseline JSON missing \"results\" array".into());
    };
    let mut map = BTreeMap::new();
    for item in items {
        let JsonVal::Obj(fields) = item else {
            return Err("baseline JSON row must be an object".into());
        };
        let codec = obj_get(fields, "codec").and_then(val_as_str).ok_or("baseline row missing codec")?.to_string();
        let engine = obj_get(fields, "engine").and_then(val_as_str).ok_or("baseline row missing engine")?.to_string();
        let mode = obj_get(fields, "mode").and_then(val_as_str).unwrap_or("oneshot").to_string();
        let direction = obj_get(fields, "direction").and_then(val_as_str).ok_or("baseline row missing direction")?.to_string();
        let size_f = obj_get(fields, "size_bytes").and_then(val_as_num).ok_or("baseline row missing size_bytes")?;
        if size_f < 0.0 {
            return Err("baseline row has negative size_bytes".into());
        }
        let size_bytes = size_f as usize;
        let ns_per_iter = obj_get(fields, "ns_per_iter").and_then(val_as_num).ok_or("baseline row missing ns_per_iter")?;
        if ns_per_iter < 0.0 {
            return Err("baseline row has negative ns_per_iter".into());
        }
        map.insert((codec, engine, mode, direction, size_bytes), ns_per_iter);
    }
    if map.is_empty() {
        return Err("baseline JSON contained zero rows".into());
    }
    Ok(map)
}

fn parse_c_brotli_rows(path: &str) -> Result<Vec<Row>, String> {
    let raw = std::fs::read_to_string(path).map_err(|e| format!("failed to read c-brotli output {path}: {e}"))?;
    let mut rows = Vec::new();
    for line in raw.lines() {
        let Some(rest) = line.strip_prefix("[c-brotli] brotli c-libbrotli ") else {
            continue;
        };
        let parts: Vec<&str> = rest.split_whitespace().collect();
        if parts.len() < 7 {
            continue;
        }
        let mode: &'static str = match parts[0] {
            "oneshot" => "oneshot",
            "streaming" => "streaming",
            _ => continue,
        };
        let direction: &'static str = match parts[1] {
            "encode" => "encode",
            "decode" => "decode",
            _ => continue,
        };
        let mut size_bytes = None;
        let mut compressed_bytes = None;
        let mut ns_per_iter = None;
        let mut mib_per_s = None;
        for tok in &parts[2..] {
            if let Some(v) = tok.strip_prefix("size=") {
                size_bytes = v.parse::<usize>().ok();
            } else if let Some(v) = tok.strip_prefix("comp=") {
                compressed_bytes = v.parse::<usize>().ok();
            } else if let Some(v) = tok.strip_prefix("ns/iter=") {
                ns_per_iter = v.parse::<f64>().ok();
            } else if let Some(v) = tok.strip_prefix("MiB/s=") {
                mib_per_s = v.parse::<f64>().ok();
            }
        }
        if let (Some(sz), Some(comp), Some(ns), Some(mib)) = (size_bytes, compressed_bytes, ns_per_iter, mib_per_s) {
            rows.push(Row { codec: "brotli", engine: "c-libbrotli", mode, direction, size_bytes: sz, compressed_bytes: comp, ns_per_iter: ns, mib_per_s: mib });
        }
    }
    Ok(rows)
}

fn compare_against_baseline(path: &str, base: &BaselineMap, rows: &[Row], max_regression_pct: f64, min_delta_ns: f64) -> Result<bool, String> {
    let mut matched_marb = 0usize;
    let mut regressed = false;
    for r in rows {
        let key = (r.codec.to_string(), r.engine.to_string(), r.mode.to_string(), r.direction.to_string(), r.size_bytes);
        if let Some(&base_ns) = base.get(&key) {
            let delta_ns = r.ns_per_iter - base_ns;
            let delta_pct = (delta_ns / base_ns.max(1.0)) * 100.0;
            let is_marb = r.engine.starts_with("marbhttp");
            if is_marb {
                matched_marb += 1;
            }
            if delta_pct > max_regression_pct && delta_ns > min_delta_ns {
                if is_marb {
                    regressed = true;
                    eprintln!(
                        "[REGRESSION] {}/{}/{}/{} size={}: {:.1}ns vs baseline {:.1}ns (+{:.2}%, +{:.1}ns; threshold +{:.1}% & +{:.1}ns)",
                        r.codec, r.engine, r.mode, r.direction, r.size_bytes, r.ns_per_iter, base_ns, delta_pct, delta_ns, max_regression_pct, min_delta_ns
                    );
                } else {
                    eprintln!(
                        "[COMPETITOR-DELTA] {}/{}/{}/{} size={}: {:.1}ns vs baseline {:.1}ns (+{:.2}%, +{:.1}ns; non-gating)",
                        r.codec, r.engine, r.mode, r.direction, r.size_bytes, r.ns_per_iter, base_ns, delta_pct, delta_ns
                    );
                }
            }
        }
    }
    if matched_marb == 0 {
        return Err(format!("baseline {path} had zero overlapping marbhttp rows with current run"));
    }
    Ok(regressed)
}

fn parse_sizes_csv(csv: &str) -> Result<Vec<usize>, String> {
    let mut out = Vec::new();
    for tok in csv.split(',') {
        let t = tok.trim();
        if t.is_empty() {
            continue;
        }
        let v = t.parse::<usize>().map_err(|_| format!("invalid size '{t}'"))?;
        if v == 0 {
            return Err("size must be > 0".into());
        }
        out.push(v);
    }
    if out.is_empty() {
        return Err("empty --sizes list".into());
    }
    Ok(out)
}

fn take_flag_value(args: &mut impl Iterator<Item = String>, flag: &str, inline: Option<&str>) -> Result<String, String> {
    let val = match inline {
        Some(v) => v.to_string(),
        None => args.next().ok_or_else(|| format!("missing value for {flag}"))?,
    };
    if val.is_empty() {
        return Err(format!("empty value for {flag}"));
    }
    Ok(val)
}

fn parse_nonneg_f64_val(raw: &str, flag: &str) -> Result<f64, String> {
    raw.parse::<f64>().ok().filter(|v| v.is_finite() && *v >= 0.0).ok_or_else(|| format!("invalid {flag} value '{raw}'"))
}

fn main() -> ExitCode {
    let mut iters = 100usize;
    let mut fmt = OutputFmt::Table;
    let mut corpus = CorpusKind::Json;
    let mut mode = WorkloadMode::Oneshot;
    let mut chunk_size = 1024usize;
    let mut sizes = vec![4096usize, 65_536usize];
    let mut self_test = false;
    let mut iters_set = false;
    let mut dump_corpus_dir: Option<String> = None;
    let mut save_baseline: Option<String> = None;
    let mut compare_baseline: Option<String> = None;
    let mut c_brotli_file: Option<String> = None;
    let mut max_regression_pct = 10.0f64;
    let mut min_delta_ns = 50.0f64;

    let mut args = std::env::args().skip(1);
    let parse_res: Result<bool, String> = (|| {
        while let Some(arg) = args.next() {
            let (flag, inline) = arg.split_once('=').map_or((arg.as_str(), None), |(f, v)| (f, Some(v)));
            match flag {
                "--json" if inline.is_none() => fmt = OutputFmt::Json,
                "--tsv" if inline.is_none() => fmt = OutputFmt::Tsv,
                "--self-test" if inline.is_none() => self_test = true,
                "--dump-corpus" => dump_corpus_dir = Some(take_flag_value(&mut args, flag, inline)?),
                "--corpus" => {
                    let v = take_flag_value(&mut args, flag, inline)?;
                    match v.as_str() {
                        "json" => corpus = CorpusKind::Json,
                        "web" => corpus = CorpusKind::Web,
                        "mixed" => corpus = CorpusKind::Mixed,
                        other => return Err(format!("invalid --corpus value: {other:?} (expected json|web|mixed)")),
                    }
                }
                "--mode" => {
                    let v = take_flag_value(&mut args, flag, inline)?;
                    match v.as_str() {
                        "oneshot" => mode = WorkloadMode::Oneshot,
                        "streaming" => mode = WorkloadMode::Streaming,
                        "all" => mode = WorkloadMode::All,
                        other => return Err(format!("invalid --mode value: {other:?} (expected oneshot|streaming|all)")),
                    }
                }
                "--chunk-size" => {
                    let v = take_flag_value(&mut args, flag, inline)?;
                    chunk_size = v.parse::<usize>().ok().filter(|&n| n > 0).ok_or_else(|| format!("invalid --chunk-size value '{v}'"))?;
                }
                "--sizes" => {
                    let v = take_flag_value(&mut args, flag, inline)?;
                    sizes = parse_sizes_csv(&v).map_err(|e| format!("invalid --sizes value: {e}"))?;
                }
                "--iters" => {
                    let v = take_flag_value(&mut args, flag, inline)?;
                    iters = v.parse::<usize>().ok().filter(|&n| n > 0).ok_or_else(|| format!("invalid --iters value '{v}' (must be >= 1)"))?;
                    iters_set = true;
                }
                "--save-baseline" => save_baseline = Some(take_flag_value(&mut args, flag, inline)?),
                "--compare-baseline" => compare_baseline = Some(take_flag_value(&mut args, flag, inline)?),
                "--c-brotli-file" => c_brotli_file = Some(take_flag_value(&mut args, flag, inline)?),
                "--max-regression-pct" => {
                    let v = take_flag_value(&mut args, flag, inline)?;
                    max_regression_pct = parse_nonneg_f64_val(&v, flag)?;
                }
                "--min-delta-ns" => {
                    let v = take_flag_value(&mut args, flag, inline)?;
                    min_delta_ns = parse_nonneg_f64_val(&v, flag)?;
                }
                "-h" | "--help" if inline.is_none() => {
                    println!(
                        "Usage: codecs-ext-bench [--iters N] [--corpus json|web|mixed] [--mode oneshot|streaming|all] [--chunk-size N] [--sizes 4096,65536] [--dump-corpus DIR] [--c-brotli-file FILE] [--save-baseline FILE] [--compare-baseline FILE] [--max-regression-pct F] [--min-delta-ns F] [--self-test] [--json | --tsv]"
                    );
                    return Ok(true);
                }
                _ => return Err(format!("unknown argument: {arg}")),
            }
        }
        Ok(false)
    })();
    match parse_res {
        Ok(true) => return ExitCode::SUCCESS,
        Ok(false) => {}
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(2);
        }
    }
    if let Some(dir) = dump_corpus_dir {
        let out_dir = std::path::Path::new(&dir);
        if let Err(e) = std::fs::create_dir_all(out_dir) {
            eprintln!("failed to create corpus dir {}: {e}", out_dir.display());
            return ExitCode::FAILURE;
        }
        for &size in &sizes {
            let payload = make_payload(size, corpus);
            let path = out_dir.join(format!("payload_{size}.bin"));
            if let Err(e) = std::fs::write(&path, &payload) {
                eprintln!("failed to write {}: {e}", path.display());
                return ExitCode::FAILURE;
            }
        }
        return ExitCode::SUCCESS;
    }
    if self_test && !iters_set {
        iters = 4;
    }

    let preloaded_baseline: Option<BaselineMap> = if let Some(path) = compare_baseline.as_deref() {
        let raw = match std::fs::read_to_string(path) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("baseline comparison error: failed to read baseline {path}: {e}");
                return ExitCode::from(2);
            }
        };
        match parse_baseline_rows(&raw) {
            Ok(map) => Some(map),
            Err(e) => {
                eprintln!("baseline comparison error: {e}");
                return ExitCode::from(2);
            }
        }
    } else {
        None
    };
    let gate_cfg = preloaded_baseline.as_ref().map(|baselines| GateConfig { baselines, max_regression_pct, min_delta_ns });

    let mut rows = Vec::new();
    for &size in &sizes {
        let payload = make_payload(size, corpus);
        bench_marb_pair("deflate", &payload, iters, mode, chunk_size, gate_cfg.as_ref(), DeflateEncoder::new(), DeflateDecoder::new(), &mut rows);
        bench_marb_pair("zlib", &payload, iters, mode, chunk_size, gate_cfg.as_ref(), ZlibEncoder::new(), ZlibDecoder::new(), &mut rows);
        bench_marb_pair("gzip", &payload, iters, mode, chunk_size, gate_cfg.as_ref(), GzipEncoder::new(), GzipDecoder::new(), &mut rows);
        bench_marb_pair("zstd", &payload, iters, mode, chunk_size, gate_cfg.as_ref(), ZstdEncoder::new(), ZstdDecoder::new(), &mut rows);
        bench_marb_pair("brotli", &payload, iters, mode, chunk_size, gate_cfg.as_ref(), BrotliEncoder::new(), BrotliDecoder::new(), &mut rows);

        #[cfg(any(feature = "flate2-rust", feature = "flate2-zlib-ng"))]
        bench_flate2_suite(&payload, iters, mode, chunk_size, &mut rows);
        #[cfg(feature = "zstd-ext")]
        bench_zstd_ext(&payload, iters, mode, chunk_size, &mut rows);
        #[cfg(feature = "brotli-ext")]
        bench_brotli_ext(&payload, iters, mode, chunk_size, &mut rows);
    }

    if let Some(cb_path) = c_brotli_file.as_deref() {
        match parse_c_brotli_rows(cb_path) {
            Ok(cb_rows) => rows.extend(cb_rows),
            Err(e) => {
                eprintln!("{e}");
                return ExitCode::from(2);
            }
        }
    }

    let json_doc = format_json(iters, corpus, mode, chunk_size, &rows);
    if let Some(path) = save_baseline.as_deref()
        && let Err(e) = std::fs::write(path, format!("{json_doc}\n"))
    {
        eprintln!("failed to write baseline {path}: {e}");
        return ExitCode::from(2);
    }

    match fmt {
        OutputFmt::Json => println!("{json_doc}"),
        OutputFmt::Tsv => {
            println!("allocator\tcodec\tengine\tmode\tdirection\tsize_bytes\tcompressed_bytes\tratio\tns_per_iter\tmib_per_s");
            for r in &rows {
                let ratio = (r.compressed_bytes as f64) / (r.size_bytes.max(1) as f64);
                println!("{ALLOCATOR_NAME}\t{}\t{}\t{}\t{}\t{}\t{}\t{:.4}\t{:.1}\t{:.2}", r.codec, r.engine, r.mode, r.direction, r.size_bytes, r.compressed_bytes, ratio, r.ns_per_iter, r.mib_per_s);
            }
        }
        OutputFmt::Table => {
            println!("allocator={ALLOCATOR_NAME} corpus={} mode={} iters={iters}", corpus.as_str(), mode.as_str());
            println!("{:<8} {:<15} {:<9} {:<7} {:>7} {:>9} {:>7} {:>11} {:>10}", "codec", "engine", "mode", "dir", "size", "comp", "ratio", "ns/iter", "MiB/s");
            for r in &rows {
                let ratio = (r.compressed_bytes as f64) / (r.size_bytes.max(1) as f64);
                println!("{:<8} {:<15} {:<9} {:<7} {:>7} {:>9} {:>7.3} {:>11.1} {:>10.2}", r.codec, r.engine, r.mode, r.direction, r.size_bytes, r.compressed_bytes, ratio, r.ns_per_iter, r.mib_per_s);
            }
        }
    }

    if let (Some(path), Some(base)) = (compare_baseline.as_deref(), preloaded_baseline.as_ref()) {
        match compare_against_baseline(path, base, &rows, max_regression_pct, min_delta_ns) {
            Ok(true) => return ExitCode::FAILURE,
            Ok(false) => {}
            Err(e) => {
                eprintln!("baseline comparison error: {e}");
                return ExitCode::from(2);
            }
        }
    }
    ExitCode::SUCCESS
}
