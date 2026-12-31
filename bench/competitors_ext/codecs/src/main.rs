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
fn run_flate2_compress(comp: &mut flate2::Compress, input: &[u8], out: &mut [u8]) -> usize {
    comp.reset();
    let mut in_pos = 0usize;
    let mut out_pos = 0usize;
    loop {
        let before_in = comp.total_in() as usize;
        let before_out = comp.total_out() as usize;
        let status = comp.compress(&input[in_pos..], &mut out[out_pos..], flate2::FlushCompress::Finish).expect("flate2 compress");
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
fn run_flate2_decompress(decomp: &mut flate2::Decompress, zlib_header: bool, input: &[u8], out: &mut [u8]) -> usize {
    decomp.reset(zlib_header);
    let mut in_pos = 0usize;
    let mut out_pos = 0usize;
    loop {
        let before_in = decomp.total_in() as usize;
        let before_out = decomp.total_out() as usize;
        let status = decomp.decompress(&input[in_pos..], &mut out[out_pos..], flate2::FlushDecompress::Finish).expect("flate2 decompress");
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
fn bench_flate2_suite(payload: &[u8], iters: usize, rows: &mut Vec<Row>) {
    use flate2::{Compress, Compression, Crc, Decompress};

    const GZIP_HEADER: [u8; 10] = [0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff];

    let engine = if cfg!(feature = "flate2-zlib-ng") { "flate2-zlib-ng" } else { "flate2-rust" };
    let mut comp_buf = vec![0u8; payload.len().saturating_mul(2).max(1024)];
    let mut decomp_buf = vec![0u8; payload.len().saturating_add(1024)];

    // Deflate (raw RFC 1951)
    let mut raw_comp = Compress::new(Compression::default(), false);
    let mut raw_decomp = Decompress::new(false);
    let (clen, ens, emib) = measure_op(iters, payload.len(), || run_flate2_compress(&mut raw_comp, black_box(payload), &mut comp_buf));
    let wire = comp_buf[..clen].to_vec();
    let (dlen, dns, dmib) = measure_op(iters, payload.len(), || run_flate2_decompress(&mut raw_decomp, false, black_box(&wire), &mut decomp_buf));
    assert_eq!(&decomp_buf[..dlen], payload);
    rows.push(Row { codec: "deflate", engine, direction: "encode", size_bytes: payload.len(), compressed_bytes: clen, ns_per_iter: ens, mib_per_s: emib });
    rows.push(Row { codec: "deflate", engine, direction: "decode", size_bytes: payload.len(), compressed_bytes: clen, ns_per_iter: dns, mib_per_s: dmib });

    // Zlib (RFC 1950)
    let mut zlib_comp = Compress::new(Compression::default(), true);
    let mut zlib_decomp = Decompress::new(true);
    let (clen, ens, emib) = measure_op(iters, payload.len(), || run_flate2_compress(&mut zlib_comp, black_box(payload), &mut comp_buf));
    let wire = comp_buf[..clen].to_vec();
    let (dlen, dns, dmib) = measure_op(iters, payload.len(), || run_flate2_decompress(&mut zlib_decomp, true, black_box(&wire), &mut decomp_buf));
    assert_eq!(&decomp_buf[..dlen], payload);
    rows.push(Row { codec: "zlib", engine, direction: "encode", size_bytes: payload.len(), compressed_bytes: clen, ns_per_iter: ens, mib_per_s: emib });
    rows.push(Row { codec: "zlib", engine, direction: "decode", size_bytes: payload.len(), compressed_bytes: clen, ns_per_iter: dns, mib_per_s: dmib });

    // Gzip (RFC 1952 header + raw deflate + CRC32/ISIZE trailer with resettable Crc)
    let mut crc = Crc::new();
    let (clen, ens, emib) = measure_op(iters, payload.len(), || {
        let input = black_box(payload);
        comp_buf[..GZIP_HEADER.len()].copy_from_slice(&GZIP_HEADER);
        let def_len = run_flate2_compress(&mut raw_comp, input, &mut comp_buf[GZIP_HEADER.len()..]);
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
        assert!(frame.len() >= 18 && frame[0] == 0x1f && frame[1] == 0x8b && frame[2] == 0x08 && frame[3] == 0x00, "invalid gzip header");
        let trailer_pos = frame.len() - 8;
        let out_len = run_flate2_decompress(&mut raw_decomp, false, &frame[10..trailer_pos], &mut decomp_buf);
        crc.reset();
        crc.update(&decomp_buf[..out_len]);
        let expected_crc = u32::from_le_bytes([frame[trailer_pos], frame[trailer_pos + 1], frame[trailer_pos + 2], frame[trailer_pos + 3]]);
        let expected_isize = u32::from_le_bytes([frame[trailer_pos + 4], frame[trailer_pos + 5], frame[trailer_pos + 6], frame[trailer_pos + 7]]);
        assert_eq!(crc.sum(), expected_crc, "gzip crc32 mismatch");
        assert_eq!(out_len as u32, expected_isize, "gzip isize mismatch");
        out_len
    });
    assert_eq!(&decomp_buf[..dlen], payload);
    rows.push(Row { codec: "gzip", engine, direction: "encode", size_bytes: payload.len(), compressed_bytes: clen, ns_per_iter: ens, mib_per_s: emib });
    rows.push(Row { codec: "gzip", engine, direction: "decode", size_bytes: payload.len(), compressed_bytes: clen, ns_per_iter: dns, mib_per_s: dmib });
}

#[cfg(feature = "zstd-ext")]
fn bench_zstd_ext(payload: &[u8], iters: usize, rows: &mut Vec<Row>) {
    let mut compressor = zstd::bulk::Compressor::new(3).expect("zstd compressor");
    let mut decompressor = zstd::bulk::Decompressor::new().expect("zstd decompressor");
    let mut comp_buf = vec![0u8; payload.len().saturating_mul(2).max(1024)];
    let mut decomp_buf = vec![0u8; payload.len().saturating_add(1024)];

    let (clen, ens, emib) = measure_op(iters, payload.len(), || compressor.compress_to_buffer(black_box(payload), &mut comp_buf).expect("zstd compress"));
    let wire = comp_buf[..clen].to_vec();
    let (dlen, dns, dmib) = measure_op(iters, payload.len(), || decompressor.decompress_to_buffer(black_box(&wire), &mut decomp_buf).expect("zstd decompress"));
    assert_eq!(&decomp_buf[..dlen], payload);
    rows.push(Row { codec: "zstd", engine: "zstd-c", direction: "encode", size_bytes: payload.len(), compressed_bytes: clen, ns_per_iter: ens, mib_per_s: emib });
    rows.push(Row { codec: "zstd", engine: "zstd-c", direction: "decode", size_bytes: payload.len(), compressed_bytes: clen, ns_per_iter: dns, mib_per_s: dmib });
}

#[cfg(feature = "brotli-ext")]
fn bench_brotli_ext(payload: &[u8], iters: usize, rows: &mut Vec<Row>) {
    use std::io::Cursor;

    let params = brotli::enc::BrotliEncoderParams { quality: 4, lgwin: 22, size_hint: payload.len(), ..Default::default() };

    let mut comp_buf = Vec::with_capacity(payload.len().saturating_mul(2).max(1024));
    let mut decomp_buf = Vec::with_capacity(payload.len().saturating_add(1024));

    let (clen, ens, emib) = measure_op(iters, payload.len(), || {
        comp_buf.clear();
        let mut reader = Cursor::new(black_box(payload));
        brotli::BrotliCompress(&mut reader, &mut comp_buf, &params).expect("brotli enc");
        comp_buf.len()
    });
    let wire = comp_buf.clone();
    let (dlen, dns, dmib) = measure_op(iters, payload.len(), || {
        decomp_buf.clear();
        let mut reader = Cursor::new(black_box(wire.as_slice()));
        brotli::BrotliDecompress(&mut reader, &mut decomp_buf).expect("brotli dec");
        decomp_buf.len()
    });
    assert_eq!(&decomp_buf[..dlen], payload);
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
    let mut dump_corpus_dir: Option<String> = None;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--json" => fmt = OutputFmt::Json,
            "--tsv" => fmt = OutputFmt::Tsv,
            "--self-test" => self_test = true,
            "--dump-corpus" => {
                if let Some(dir) = args.next() {
                    dump_corpus_dir = Some(dir);
                } else {
                    eprintln!("missing value for --dump-corpus");
                    return ExitCode::FAILURE;
                }
            }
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
                println!("Usage: codecs-ext-bench [--iters N] [--corpus json|web|mixed] [--dump-corpus DIR] [--self-test] [--json | --tsv]");
                return ExitCode::SUCCESS;
            }
            other => {
                eprintln!("unknown argument: {other}");
                return ExitCode::FAILURE;
            }
        }
    }
    if let Some(dir) = dump_corpus_dir {
        let out_dir = std::path::Path::new(&dir);
        if let Err(e) = std::fs::create_dir_all(out_dir) {
            eprintln!("failed to create corpus dir {}: {e}", out_dir.display());
            return ExitCode::FAILURE;
        }
        for &size in &[4096usize, 65_536usize] {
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
