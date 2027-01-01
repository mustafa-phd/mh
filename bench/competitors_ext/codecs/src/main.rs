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

fn bench_marb_pair<E: StreamCodec, D: StreamCodec>(codec_name: &'static str, payload: &[u8], iters: usize, mode: WorkloadMode, chunk_size: usize, mut enc: E, mut dec: D, rows: &mut Vec<Row>) {
    let mut comp_buf = vec![0u8; payload.len().saturating_mul(2).max(1024)];
    let mut decomp_buf = vec![0u8; payload.len().saturating_add(1024)];

    let modes: &[(&'static str, Option<usize>)] = match mode {
        WorkloadMode::Oneshot => &[("oneshot", None)],
        WorkloadMode::Streaming => &[("streaming", Some(chunk_size))],
        WorkloadMode::All => &[("oneshot", None), ("streaming", Some(chunk_size))],
    };
    for &(mode_name, chunk) in modes {
        let (comp_len, enc_ns, enc_mib) = measure_op(iters, payload.len(), || run_marb_codec(&mut enc, black_box(payload), &mut comp_buf, chunk));
        let wire = comp_buf[..comp_len].to_vec();
        let check_len = run_marb_codec(&mut dec, &wire, &mut decomp_buf, chunk);
        assert_eq!(&decomp_buf[..check_len], payload, "marbhttp-body {codec_name} {mode_name} roundtrip mismatch");
        let (_, dec_ns, dec_mib) = measure_op(iters, payload.len(), || run_marb_codec(&mut dec, black_box(&wire), &mut decomp_buf, chunk));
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

fn extract_json_str<'a>(obj: &'a str, key: &str) -> Option<&'a str> {
    let pat = format!("\"{key}\":\"");
    let start = obj.find(&pat)? + pat.len();
    let end = obj[start..].find('"')? + start;
    Some(&obj[start..end])
}

fn extract_json_num(obj: &str, key: &str) -> Option<f64> {
    let pat = format!("\"{key}\":");
    let start = obj.find(&pat)? + pat.len();
    let rest = &obj[start..];
    let end = rest.find(|c: char| !matches!(c, '0'..='9' | '.' | '-' | '+' | 'e' | 'E')).unwrap_or(rest.len());
    rest[..end].parse::<f64>().ok()
}

fn parse_baseline_rows(raw: &str) -> Result<BTreeMap<(String, String, String, String, usize), f64>, String> {
    let Some(arr_start) = raw.find("\"results\":[") else {
        return Err("baseline JSON missing \"results\":[".into());
    };
    let rest = &raw[arr_start + "\"results\":[".len()..];
    let Some(arr_end) = rest.find(']') else {
        return Err("baseline JSON unterminated results array".into());
    };
    let body = &rest[..arr_end];
    let mut map = BTreeMap::new();
    let mut cursor = 0usize;
    while let Some(open) = body[cursor..].find('{') {
        let abs_open = cursor + open;
        let Some(close) = body[abs_open..].find('}') else {
            return Err("baseline JSON unterminated row object".into());
        };
        let obj = &body[abs_open + 1..abs_open + close];
        let codec = extract_json_str(obj, "codec").ok_or("baseline row missing codec")?.to_string();
        let engine = extract_json_str(obj, "engine").ok_or("baseline row missing engine")?.to_string();
        let mode = extract_json_str(obj, "mode").unwrap_or("oneshot").to_string();
        let direction = extract_json_str(obj, "direction").ok_or("baseline row missing direction")?.to_string();
        let size_bytes = extract_json_num(obj, "size_bytes").ok_or("baseline row missing size_bytes")? as usize;
        let ns_per_iter = extract_json_num(obj, "ns_per_iter").ok_or("baseline row missing ns_per_iter")?;
        map.insert((codec, engine, mode, direction, size_bytes), ns_per_iter);
        cursor = abs_open + close + 1;
    }
    if map.is_empty() {
        return Err("baseline JSON contained zero rows".into());
    }
    Ok(map)
}

fn compare_against_baseline(path: &str, rows: &[Row], max_regression_pct: f64, min_delta_ns: f64) -> Result<bool, String> {
    let raw = std::fs::read_to_string(path).map_err(|e| format!("failed to read baseline {path}: {e}"))?;
    let base = parse_baseline_rows(&raw)?;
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

fn next_arg(args: &mut impl Iterator<Item = String>, flag: &str) -> Result<String, String> {
    args.next().ok_or_else(|| format!("missing value for {flag}"))
}

fn parse_nonneg_f64(args: &mut impl Iterator<Item = String>, flag: &str) -> Result<f64, String> {
    args.next().and_then(|s| s.parse::<f64>().ok()).filter(|v| v.is_finite() && *v >= 0.0).ok_or_else(|| format!("invalid {flag} value"))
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
    let mut max_regression_pct = 10.0f64;
    let mut min_delta_ns = 50.0f64;

    let mut args = std::env::args().skip(1);
    let parse_res: Result<bool, String> = (|| {
        while let Some(arg) = args.next() {
            match arg.as_str() {
                "--json" => fmt = OutputFmt::Json,
                "--tsv" => fmt = OutputFmt::Tsv,
                "--self-test" => self_test = true,
                "--dump-corpus" => dump_corpus_dir = Some(next_arg(&mut args, "--dump-corpus")?),
                "--corpus" => match args.next().as_deref() {
                    Some("json") => corpus = CorpusKind::Json,
                    Some("web") => corpus = CorpusKind::Web,
                    Some("mixed") => corpus = CorpusKind::Mixed,
                    other => return Err(format!("invalid --corpus value: {other:?} (expected json|web|mixed)")),
                },
                "--mode" => match args.next().as_deref() {
                    Some("oneshot") => mode = WorkloadMode::Oneshot,
                    Some("streaming") => mode = WorkloadMode::Streaming,
                    Some("all") => mode = WorkloadMode::All,
                    other => return Err(format!("invalid --mode value: {other:?} (expected oneshot|streaming|all)")),
                },
                "--chunk-size" => {
                    chunk_size = args.next().and_then(|s| s.parse::<usize>().ok()).filter(|&v| v > 0).ok_or("invalid --chunk-size value")?;
                }
                "--sizes" => sizes = parse_sizes_csv(&next_arg(&mut args, "--sizes")?).map_err(|e| format!("invalid --sizes value: {e}"))?,
                "--iters" => {
                    iters = args.next().and_then(|s| s.parse::<usize>().ok()).ok_or("invalid --iters value")?.max(1);
                    iters_set = true;
                }
                "--save-baseline" => save_baseline = Some(next_arg(&mut args, "--save-baseline")?),
                "--compare-baseline" => compare_baseline = Some(next_arg(&mut args, "--compare-baseline")?),
                "--max-regression-pct" => max_regression_pct = parse_nonneg_f64(&mut args, "--max-regression-pct")?,
                "--min-delta-ns" => min_delta_ns = parse_nonneg_f64(&mut args, "--min-delta-ns")?,
                "-h" | "--help" => {
                    println!(
                        "Usage: codecs-ext-bench [--iters N] [--corpus json|web|mixed] [--mode oneshot|streaming|all] [--chunk-size N] [--sizes 4096,65536] [--dump-corpus DIR] [--save-baseline FILE] [--compare-baseline FILE] [--max-regression-pct F] [--min-delta-ns F] [--self-test] [--json | --tsv]"
                    );
                    return Ok(true);
                }
                other => return Err(format!("unknown argument: {other}")),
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

    let mut rows = Vec::new();
    for &size in &sizes {
        let payload = make_payload(size, corpus);
        bench_marb_pair("deflate", &payload, iters, mode, chunk_size, DeflateEncoder::new(), DeflateDecoder::new(), &mut rows);
        bench_marb_pair("zlib", &payload, iters, mode, chunk_size, ZlibEncoder::new(), ZlibDecoder::new(), &mut rows);
        bench_marb_pair("gzip", &payload, iters, mode, chunk_size, GzipEncoder::new(), GzipDecoder::new(), &mut rows);
        bench_marb_pair("zstd", &payload, iters, mode, chunk_size, ZstdEncoder::new(), ZstdDecoder::new(), &mut rows);
        bench_marb_pair("brotli", &payload, iters, mode, chunk_size, BrotliEncoder::new(), BrotliDecoder::new(), &mut rows);

        #[cfg(any(feature = "flate2-rust", feature = "flate2-zlib-ng"))]
        bench_flate2_suite(&payload, iters, mode, chunk_size, &mut rows);
        #[cfg(feature = "zstd-ext")]
        bench_zstd_ext(&payload, iters, mode, chunk_size, &mut rows);
        #[cfg(feature = "brotli-ext")]
        bench_brotli_ext(&payload, iters, mode, chunk_size, &mut rows);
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

    if let Some(path) = compare_baseline.as_deref() {
        match compare_against_baseline(path, &rows, max_regression_pct, min_delta_ns) {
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
