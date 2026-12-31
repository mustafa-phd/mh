use marbhttp_body::codec::{BrotliDecoder, BrotliEncoder, DeflateDecoder, DeflateEncoder, GzipDecoder, GzipEncoder, StreamCodec, ZlibDecoder, ZlibEncoder, ZstdDecoder, ZstdEncoder};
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

struct Row {
    codec: &'static str,
    engine: &'static str,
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

fn make_payload(target_len: usize, corpus: CorpusKind) -> Vec<u8> {
    const JSON_BLOCKS: &[&[u8]] = &[
        br#"{"id":1042,"method":"GET","path":"/api/v2/items","status":200,"headers":{"content-type":"application/json","cache-control":"public, max-age=3600","etag":"\"v1-9f8e7d6c\""},"items":[{"sku":"MH-001","qty":3,"price_cents":1999,"tags":["http","fast","zero-alloc"]},{"sku":"MH-002","qty":1,"price_cents":499,"tags":["zstd","brotli","gzip"]}]}"#,
        br#"{"event":"order.updated","trace_id":"4bf92f3577b34da6a3ce929d0e0e4736","region":"us-west-2","latency_ms":14.72,"currency":"USD","totals":{"subtotal":4890,"tax":412,"shipping":0,"grand":5302},"flags":{"express":true,"verified":true,"retryable":false}}"#,
        br#"{"metrics":{"p50_us":82.4,"p95_us":194.1,"p99_us":412.8,"rss_kib":18432,"active_streams":128},"nodes":["edge-iad-01","edge-fra-04","edge-nrt-02"],"window_sec":60}"#,
    ];
    const WEB_HTML: &[u8] = br#"<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>marbhttp Edge Gateway Dashboard</title><link rel="preload" as="style" href="/assets/app.css"></head><body><header class="topbar"><nav aria-label="Primary"><a href="/overview">Overview</a><a href="/routes">Routes</a><a href="/telemetry">Telemetry</a></nav></header><main class="grid"><article data-region="us-east-1"><h1>HTTP Content-Encoding Pipeline</h1><p>Streaming RFC 9110 framing with bounded decompression guards, zero-copy span parsing, and adaptive SIMD scanning across x86-64 and AArch64 targets.</p></article></main></body></html>"#;
    const WEB_CSS: &[u8] = br#":root{--fg:#0f172a;--bg:#f8fafc;--accent:#2563eb;--muted:#64748b;--radius:10px}*{box-sizing:border-box}body{margin:0;color:var(--fg);background:var(--bg);font:15px/1.55 ui-sans-serif,system-ui,-apple-system,sans-serif}.topbar{display:flex;align-items:center;justify-content:space-between;padding:12px 20px;border-bottom:1px solid #e2e8f0}.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(280px,1fr));gap:16px;padding:24px}@media(prefers-color-scheme:dark){:root{--fg:#e2e8f0;--bg:#0b1120}}"#;
    const WEB_JS: &[u8] = br#"export async function fetchMetrics(endpoint,opts={}){const ctrl=new AbortController();const timer=setTimeout(()=>ctrl.abort(),opts.timeoutMs??4000);try{const res=await fetch(endpoint,{headers:{"accept":"application/json","x-client-rev":"2026.12"},signal:ctrl.signal});if(!res.ok)throw new Error(`HTTP ${res.status}`);const body=await res.json();return Object.freeze({ts:Date.now(),items:body.items??[],etag:res.headers.get("etag")});}finally{clearTimeout(timer);}}"#;
    const HTTP_WIRE_BLOCK: &[u8] = br#"HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nCache-Control: public, max-age=300, stale-while-revalidate=60\r\nCDN-Cache-Control: max-age=1200\r\nVary: Accept-Encoding, Origin\r\nStrict-Transport-Security: max-age=63072000; includeSubDomains; preload\r\nX-Request-Id: req-7f9c2a1b4d8e\r\n\r\n"#;

    let blocks: &[&[u8]] = match corpus {
        CorpusKind::Json => JSON_BLOCKS,
        CorpusKind::Web => &[WEB_HTML, WEB_CSS, WEB_JS, JSON_BLOCKS[0]],
        CorpusKind::Mixed => &[HTTP_WIRE_BLOCK, WEB_HTML, WEB_CSS, WEB_JS, JSON_BLOCKS[0], JSON_BLOCKS[1], JSON_BLOCKS[2]],
    };
    let mut out = Vec::with_capacity(target_len);
    let mut idx = 0usize;
    let mut state = 0x9e37_79b9_7f4a_7c15u64;
    while out.len() < target_len {
        let block = blocks[idx % blocks.len()];
        let take = (target_len - out.len()).min(block.len());
        out.extend_from_slice(&block[..take]);
        if out.len() + 20 <= target_len {
            state ^= state >> 12;
            state ^= state << 25;
            state ^= state >> 27;
            let mixed = state.wrapping_mul(0x2545_f491_4f6c_dd1d);
            let _ = write!(out, "\n/*blk={idx:04x}:{mixed:08x}*/\n");
        }
        idx += 1;
    }
    out.truncate(target_len);
    out
}

fn run_marb_codec<C: StreamCodec>(codec: &mut C, input: &[u8], out: &mut [u8]) -> usize {
    codec.reset();
    let (mut in_pos, mut out_pos) = (0usize, 0usize);
    loop {
        let step = codec.process(&input[in_pos..], &mut out[out_pos..], true).expect("marbhttp-body codec error");
        in_pos += step.consumed;
        out_pos += step.produced;
        if step.finished {
            assert_eq!(in_pos, input.len());
            return out_pos;
        }
        assert!(step.consumed > 0 || step.produced > 0, "codec stalled");
    }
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

fn bench_marb_pair<E: StreamCodec, D: StreamCodec>(codec_name: &'static str, payload: &[u8], iters: usize, mut enc: E, mut dec: D, rows: &mut Vec<Row>) {
    let mut comp_buf = vec![0u8; payload.len().saturating_mul(2).max(1024)];
    let mut decomp_buf = vec![0u8; payload.len().saturating_add(1024)];

    let (comp_len, enc_ns, enc_mib) = measure_op(iters, payload.len(), || run_marb_codec(&mut enc, black_box(payload), &mut comp_buf));
    let wire = comp_buf[..comp_len].to_vec();
    let check_len = run_marb_codec(&mut dec, &wire, &mut decomp_buf);
    assert_eq!(&decomp_buf[..check_len], payload, "marbhttp-body {codec_name} roundtrip mismatch");

    let (_, dec_ns, dec_mib) = measure_op(iters, payload.len(), || run_marb_codec(&mut dec, black_box(&wire), &mut decomp_buf));

    rows.push(Row { codec: codec_name, engine: "marbhttp-body", direction: "encode", size_bytes: payload.len(), compressed_bytes: comp_len, ns_per_iter: enc_ns, mib_per_s: enc_mib });
    rows.push(Row { codec: codec_name, engine: "marbhttp-body", direction: "decode", size_bytes: payload.len(), compressed_bytes: comp_len, ns_per_iter: dec_ns, mib_per_s: dec_mib });
}

#[cfg(any(feature = "flate2-rust", feature = "flate2-zlib-ng"))]
fn bench_flate2_suite(payload: &[u8], iters: usize, rows: &mut Vec<Row>) {
    use flate2::read::{DeflateDecoder as FDefDec, GzDecoder as FGzDec, ZlibDecoder as FZlibDec};
    use flate2::write::{DeflateEncoder as FDefEnc, GzEncoder as FGzEnc, ZlibEncoder as FZlibEnc};
    use flate2::Compression;
    use std::io::{Read, Write};

    let engine = if cfg!(feature = "flate2-zlib-ng") { "flate2-zlib-ng" } else { "flate2-rust" };
    let mut comp = Vec::with_capacity(payload.len());
    let mut decomp = Vec::with_capacity(payload.len());

    // Deflate
    let (clen, ens, emib) = measure_op(iters, payload.len(), || {
        comp.clear();
        let mut e = FDefEnc::new(&mut comp, Compression::default());
        e.write_all(black_box(payload)).expect("flate2 deflate enc");
        e.finish().expect("flate2 deflate finish");
        comp.len()
    });
    let wire = comp.clone();
    let (_, dns, dmib) = measure_op(iters, payload.len(), || {
        decomp.clear();
        let mut d = FDefDec::new(black_box(wire.as_slice()));
        d.read_to_end(&mut decomp).expect("flate2 deflate dec")
    });
    assert_eq!(decomp.as_slice(), payload);
    rows.push(Row { codec: "deflate", engine, direction: "encode", size_bytes: payload.len(), compressed_bytes: clen, ns_per_iter: ens, mib_per_s: emib });
    rows.push(Row { codec: "deflate", engine, direction: "decode", size_bytes: payload.len(), compressed_bytes: clen, ns_per_iter: dns, mib_per_s: dmib });

    // Zlib
    let (clen, ens, emib) = measure_op(iters, payload.len(), || {
        comp.clear();
        let mut e = FZlibEnc::new(&mut comp, Compression::default());
        e.write_all(black_box(payload)).expect("flate2 zlib enc");
        e.finish().expect("flate2 zlib finish");
        comp.len()
    });
    let wire = comp.clone();
    let (_, dns, dmib) = measure_op(iters, payload.len(), || {
        decomp.clear();
        let mut d = FZlibDec::new(black_box(wire.as_slice()));
        d.read_to_end(&mut decomp).expect("flate2 zlib dec")
    });
    assert_eq!(decomp.as_slice(), payload);
    rows.push(Row { codec: "zlib", engine, direction: "encode", size_bytes: payload.len(), compressed_bytes: clen, ns_per_iter: ens, mib_per_s: emib });
    rows.push(Row { codec: "zlib", engine, direction: "decode", size_bytes: payload.len(), compressed_bytes: clen, ns_per_iter: dns, mib_per_s: dmib });

    // Gzip
    let (clen, ens, emib) = measure_op(iters, payload.len(), || {
        comp.clear();
        let mut e = FGzEnc::new(&mut comp, Compression::default());
        e.write_all(black_box(payload)).expect("flate2 gzip enc");
        e.finish().expect("flate2 gzip finish");
        comp.len()
    });
    let wire = comp.clone();
    let (_, dns, dmib) = measure_op(iters, payload.len(), || {
        decomp.clear();
        let mut d = FGzDec::new(black_box(wire.as_slice()));
        d.read_to_end(&mut decomp).expect("flate2 gzip dec")
    });
    assert_eq!(decomp.as_slice(), payload);
    rows.push(Row { codec: "gzip", engine, direction: "encode", size_bytes: payload.len(), compressed_bytes: clen, ns_per_iter: ens, mib_per_s: emib });
    rows.push(Row { codec: "gzip", engine, direction: "decode", size_bytes: payload.len(), compressed_bytes: clen, ns_per_iter: dns, mib_per_s: dmib });
}

#[cfg(feature = "zstd-ext")]
fn bench_zstd_ext(payload: &[u8], iters: usize, rows: &mut Vec<Row>) {
    let mut wire = Vec::new();
    let (clen, ens, emib) = measure_op(iters, payload.len(), || {
        wire = zstd::bulk::compress(black_box(payload), 3).expect("zstd compress");
        wire.len()
    });
    let mut out = Vec::new();
    let (_, dns, dmib) = measure_op(iters, payload.len(), || {
        out = zstd::bulk::decompress(black_box(&wire), payload.len() + 1024).expect("zstd decompress");
        out.len()
    });
    assert_eq!(out.as_slice(), payload);
    rows.push(Row { codec: "zstd", engine: "zstd-c", direction: "encode", size_bytes: payload.len(), compressed_bytes: clen, ns_per_iter: ens, mib_per_s: emib });
    rows.push(Row { codec: "zstd", engine: "zstd-c", direction: "decode", size_bytes: payload.len(), compressed_bytes: clen, ns_per_iter: dns, mib_per_s: dmib });
}

#[cfg(feature = "brotli-ext")]
fn bench_brotli_ext(payload: &[u8], iters: usize, rows: &mut Vec<Row>) {
    use std::io::{Read, Write};
    let mut comp = Vec::with_capacity(payload.len());
    let (clen, ens, emib) = measure_op(iters, payload.len(), || {
        comp.clear();
        let mut w = brotli::CompressorWriter::new(&mut comp, 4096, 4, 22);
        w.write_all(black_box(payload)).expect("brotli enc");
        drop(w);
        comp.len()
    });
    let wire = comp.clone();
    let mut decomp = Vec::with_capacity(payload.len());
    let (_, dns, dmib) = measure_op(iters, payload.len(), || {
        decomp.clear();
        let mut r = brotli::Decompressor::new(black_box(wire.as_slice()), 4096);
        r.read_to_end(&mut decomp).expect("brotli dec")
    });
    assert_eq!(decomp.as_slice(), payload);
    rows.push(Row { codec: "brotli", engine: "brotli-rs", direction: "encode", size_bytes: payload.len(), compressed_bytes: clen, ns_per_iter: ens, mib_per_s: emib });
    rows.push(Row { codec: "brotli", engine: "brotli-rs", direction: "decode", size_bytes: payload.len(), compressed_bytes: clen, ns_per_iter: dns, mib_per_s: dmib });
}

fn format_json(iters: usize, corpus: CorpusKind, rows: &[Row]) -> String {
    let mut out = String::with_capacity(2048);
    let _ = write!(out, "{{\"schema_version\":1,\"allocator\":\"{ALLOCATOR_NAME}\",\"corpus\":\"{}\",\"iters\":{iters},\"results\":[", corpus.as_str());
    for (i, r) in rows.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        let ratio = (r.compressed_bytes as f64) / (r.size_bytes.max(1) as f64);
        let _ = write!(
            out,
            "{{\"codec\":\"{}\",\"engine\":\"{}\",\"direction\":\"{}\",\"size_bytes\":{},\"compressed_bytes\":{},\"ratio\":{:.4},\"ns_per_iter\":{:.1},\"mib_per_s\":{:.2}}}",
            r.codec, r.engine, r.direction, r.size_bytes, r.compressed_bytes, ratio, r.ns_per_iter, r.mib_per_s
        );
    }
    out.push_str("]}");
    out
}

fn main() -> ExitCode {
    let mut iters = 100usize;
    let mut fmt = OutputFmt::Table;
    let mut corpus = CorpusKind::Json;
    let mut self_test = false;
    let mut iters_set = false;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--json" => fmt = OutputFmt::Json,
            "--tsv" => fmt = OutputFmt::Tsv,
            "--self-test" => self_test = true,
            "--corpus" => match args.next().as_deref() {
                Some("json") => corpus = CorpusKind::Json,
                Some("web") => corpus = CorpusKind::Web,
                Some("mixed") => corpus = CorpusKind::Mixed,
                other => {
                    eprintln!("invalid --corpus value: {other:?} (expected json|web|mixed)");
                    return ExitCode::FAILURE;
                }
            },
            "--iters" => {
                if let Some(v) = args.next().and_then(|s| s.parse::<usize>().ok()) {
                    iters = v.max(1);
                    iters_set = true;
                } else {
                    eprintln!("invalid --iters value");
                    return ExitCode::FAILURE;
                }
            }
            "-h" | "--help" => {
                println!("Usage: codecs-ext-bench [--iters N] [--corpus json|web|mixed] [--self-test] [--json | --tsv]");
                return ExitCode::SUCCESS;
            }
            other => {
                eprintln!("unknown argument: {other}");
                return ExitCode::FAILURE;
            }
        }
    }
    if self_test && !iters_set {
        iters = 4;
    }

    let mut rows = Vec::new();
    for &size in &[4096usize, 65_536usize] {
        let payload = make_payload(size, corpus);
        bench_marb_pair("deflate", &payload, iters, DeflateEncoder::new(), DeflateDecoder::new(), &mut rows);
        bench_marb_pair("zlib", &payload, iters, ZlibEncoder::new(), ZlibDecoder::new(), &mut rows);
        bench_marb_pair("gzip", &payload, iters, GzipEncoder::new(), GzipDecoder::new(), &mut rows);
        bench_marb_pair("zstd", &payload, iters, ZstdEncoder::new(), ZstdDecoder::new(), &mut rows);
        bench_marb_pair("brotli", &payload, iters, BrotliEncoder::new(), BrotliDecoder::new(), &mut rows);

        #[cfg(any(feature = "flate2-rust", feature = "flate2-zlib-ng"))]
        bench_flate2_suite(&payload, iters, &mut rows);
        #[cfg(feature = "zstd-ext")]
        bench_zstd_ext(&payload, iters, &mut rows);
        #[cfg(feature = "brotli-ext")]
        bench_brotli_ext(&payload, iters, &mut rows);
    }

    match fmt {
        OutputFmt::Json => println!("{}", format_json(iters, corpus, &rows)),
        OutputFmt::Tsv => {
            println!("allocator\tcodec\tengine\tdirection\tsize_bytes\tcompressed_bytes\tratio\tns_per_iter\tmib_per_s");
            for r in &rows {
                let ratio = (r.compressed_bytes as f64) / (r.size_bytes.max(1) as f64);
                println!("{ALLOCATOR_NAME}\t{}\t{}\t{}\t{}\t{}\t{:.4}\t{:.1}\t{:.2}", r.codec, r.engine, r.direction, r.size_bytes, r.compressed_bytes, ratio, r.ns_per_iter, r.mib_per_s);
            }
        }
        OutputFmt::Table => {
            println!("allocator={ALLOCATOR_NAME} corpus={} iters={iters}", corpus.as_str());
            println!("{:<8} {:<15} {:<7} {:>7} {:>9} {:>7} {:>11} {:>10}", "codec", "engine", "dir", "size", "comp", "ratio", "ns/iter", "MiB/s");
            for r in &rows {
                let ratio = (r.compressed_bytes as f64) / (r.size_bytes.max(1) as f64);
                println!("{:<8} {:<15} {:<7} {:>7} {:>9} {:>7.3} {:>11.1} {:>10.2}", r.codec, r.engine, r.direction, r.size_bytes, r.compressed_bytes, ratio, r.ns_per_iter, r.mib_per_s);
            }
        }
    }
    ExitCode::SUCCESS
}
