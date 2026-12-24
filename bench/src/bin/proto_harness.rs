use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::process::ExitCode;
use std::thread;

use marbhttp_body_secure::{decode_secure_chunked_with, SecureBodyConfig};
use marbhttp_h2::{parse_frame, Frame, HeaderBlockScratch, HpackDecoder, HpackEncoder, MIN_MAX_FRAME_SIZE};
use marbhttp_h3::{decode_varint, encode_h3_frame, encode_varint, parse_h3_frame, H3Frame, QpackDecoder, QpackEncoder, QpackScratch};
use marbhttp_header::span::{parse_request_secure_default, Request, SecureStatus};
use marbhttp_header_secure::uri::parse_target_bytes;

fn usage() {
    println!(
        "Usage: proto_harness [OPTIONS]\n\n\
         Lightweight stdin, loopback TCP, qlog/qvis trace, and ABNF seed-corpus harness\n\
         for external coverage-guided, grammar-aware, stateful, and QUIC/H3 fuzzers.\n\n\
         Options:\n\
           --self-test                  Run deterministic in-memory + loopback TCP + qlog verification.\n\
           --stdin <mode>               Read raw bytes from stdin and parse (h1|h2|h3|uri|range|chunked).\n\
           --tcp-server <addr>          Run loopback HTTP/1.1 stateful TCP server on <addr> (e.g. 127.0.0.1:18080).\n\
           --emit-qlog <path>           Emit a qlog JSON-SEQ trace (compatible with qvis) for an H3/QUIC session.\n\
           --dump-grammar-seeds <dir>   Export RFC/ABNF seed files into <dir> for external fuzzers.\n\
           -h, --help                   Show this help message and exit."
    );
}

fn handle_h1_bytes(buf: &[u8]) -> Result<usize, &'static str> {
    let mut req = Request::default();
    match parse_request_secure_default(buf, &mut req) {
        Ok(SecureStatus::Complete(out)) => Ok(out.consumed),
        Ok(SecureStatus::Partial) => Err("incomplete"),
        Err(_) => Err("rejected"),
    }
}

fn handle_h2_bytes(buf: &[u8]) -> Result<usize, &'static str> {
    let (frame, consumed) = parse_frame(buf, MIN_MAX_FRAME_SIZE).map_err(|_| "bad_h2_frame")?;
    if let Frame::Headers { header_block, .. } = frame {
        let mut dec = HpackDecoder::default();
        let mut scratch = HeaderBlockScratch::new();
        dec.decode_into(header_block, &mut scratch, 65_536).map_err(|_| "bad_hpack")?;
        return Ok(scratch.len());
    }
    Ok(consumed)
}

fn handle_h3_bytes(buf: &[u8]) -> Result<usize, &'static str> {
    let (frame, consumed) = parse_h3_frame(buf, 65_536).map_err(|_| "bad_h3_frame")?;
    if let H3Frame::Headers { encoded_field_section } = frame {
        let mut dec = QpackDecoder::new(4096, 100);
        let mut scratch = QpackScratch::new();
        dec.decode_field_section(encoded_field_section, &mut scratch, 65_536).map_err(|_| "bad_qpack")?;
        return Ok(scratch.len());
    }
    Ok(consumed)
}

fn handle_stdin_mode(mode: &str, data: &[u8]) -> Result<usize, &'static str> {
    match mode {
        "h1" => handle_h1_bytes(data),
        "h2" => handle_h2_bytes(data),
        "h3" => handle_h3_bytes(data),
        "uri" => parse_target_bytes(data).map(|_| data.len()).map_err(|_| "bad_uri"),
        "range" => {
            let mut specs = [marbhttp_header::range::ByteRangeSpec::From(0); 16];
            marbhttp_header::range::parse_byte_ranges_into(data, &mut specs).map_err(|_| "bad_range")
        }
        "chunked" => {
            let cfg = SecureBodyConfig::default();
            let mut total = 0usize;
            decode_secure_chunked_with(data, &cfg, |chunk| total += chunk.len()).map_err(|_| "bad_chunked")?;
            Ok(total)
        }
        _ => Err("unknown_mode"),
    }
}

fn serve_one_tcp_connection(mut stream: TcpStream) {
    let mut buf = [0u8; 8192];
    let Ok(n) = stream.read(&mut buf) else { return };
    if n == 0 {
        return;
    }
    let slice = &buf[..n];
    let resp: &[u8] =
        if handle_h1_bytes(slice).is_ok() { b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK" } else { b"HTTP/1.1 400 Bad Request\r\nContent-Length: 3\r\nConnection: close\r\n\r\nBAD" };
    let _ = stream.write_all(resp);
}

fn run_tcp_server(addr: &str) -> Result<(), String> {
    let listener = TcpListener::bind(addr).map_err(|e| format!("bind {addr}: {e}"))?;
    eprintln!("[proto_harness] listening on {}", listener.local_addr().map_err(|e| e.to_string())?);
    for incoming in listener.incoming() {
        match incoming {
            Ok(stream) => serve_one_tcp_connection(stream),
            Err(e) => return Err(format!("accept error: {e}")),
        }
    }
    Ok(())
}

fn emit_qlog_trace(path: &Path) -> Result<usize, String> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|e| format!("create_dir_all: {e}"))?;
        }
    }
    let mut varint_buf = [0u8; 8];
    let vlen = encode_varint(15293, &mut varint_buf).map_err(|e| format!("encode_varint: {e:?}"))?;
    let (vdec, vcons) = decode_varint(&varint_buf[..vlen]).map_err(|e| format!("decode_varint: {e:?}"))?;
    assert_eq!((vdec, vcons), (15293, 2));

    let hdrs: [(&[u8], &[u8]); 4] = [(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/"), (b":authority", b"example.com")];
    let mut enc = QpackEncoder::new(0, false);
    let mut block = Vec::new();
    enc.encode_field_section(&hdrs, &mut block, None);
    let blen = block.len();

    let mut dec = QpackDecoder::new(0, 0);
    let mut scratch = QpackScratch::new();
    dec.decode_field_section(&block, &mut scratch, 65_536).map_err(|e| format!("qpack decode: {e:?}"))?;
    let decoded = scratch.len();
    assert_eq!(decoded, 4);

    let qlog_seq = format!(
        "\x1e{{\"qlog_format\":\"JSON-SEQ\",\"qlog_version\":\"0.4\",\"title\":\"marbhttp-h3 verification trace\",\"trace\":{{\"vantage_point\":{{\"type\":\"server\"}},\"common_fields\":{{\"protocol_type\":[\"QUIC\",\"HTTP3\"]}}}}}}\n\
         \x1e{{\"time\":0.0,\"name\":\"http:frame_parsed\",\"data\":{{\"stream_id\":0,\"frame\":{{\"frame_type\":\"headers\",\"headers_count\":{decoded},\"encoded_bytes\":{blen}}}}}}}\n\
         \x1e{{\"time\":0.1,\"name\":\"quic:varint_verified\",\"data\":{{\"value\":{vdec},\"wire_bytes\":{vcons}}}}}\n"
    );
    fs::write(path, qlog_seq.as_bytes()).map_err(|e| format!("write qlog: {e}"))?;
    Ok(qlog_seq.len())
}

fn dump_grammar_seeds(dir: &Path) -> Result<usize, String> {
    fs::create_dir_all(dir).map_err(|e| format!("create_dir_all: {e}"))?;
    let hdrs: [(&[u8], &[u8]); 4] = [(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/"), (b":authority", b"example.com")];

    let mut h2_enc = HpackEncoder::new(4096);
    let mut h2_blk = Vec::new();
    h2_enc.encode_into(&hdrs, &mut h2_blk);
    let mut h2_frame = vec![0u8, 0, h2_blk.len() as u8, 0x01, 0x04, 0, 0, 0, 1];
    h2_frame.extend_from_slice(&h2_blk);

    let mut h3_enc = QpackEncoder::new(0, false);
    let mut h3_blk = Vec::new();
    h3_enc.encode_field_section(&hdrs, &mut h3_blk, None);
    let mut h3_frame = Vec::new();
    encode_h3_frame(&H3Frame::Headers { encoded_field_section: &h3_blk }, &mut h3_frame).map_err(|e| format!("encode_h3_frame: {e:?}"))?;

    let seeds: [(&str, &[u8]); 8] = [
        ("h1_valid.bin", b"GET /v1/items?a=1 HTTP/1.1\r\nHost: example.com\r\nConnection: keep-alive\r\n\r\n"),
        ("h1_smug_cl_te.bin", b"POST / HTTP/1.1\r\nHost: example.com\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n"),
        ("h1_smug_h2c.bin", b"GET / HTTP/1.1\r\nHost: example.com\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABkAAQCAAAAAAIAAAAA\r\n\r\n"),
        ("chunked_valid.bin", b"4;ext=1\r\nWiki\r\n0\r\nX-Sig: ok\r\n\r\n"),
        ("uri_ipv6.bin", b"https://[2001:db8::1]:8443/v1/items?a=1&b=2"),
        ("range_multi.bin", b"bytes=0-499, 500-999, -200"),
        ("h2_headers_frame.bin", &h2_frame),
        ("h3_headers_frame.bin", &h3_frame),
    ];
    for (name, bytes) in seeds {
        fs::write(dir.join(name), bytes).map_err(|e| format!("write {name}: {e}"))?;
    }
    Ok(seeds.len())
}

fn run_self_test() -> Result<(), String> {
    assert!(handle_stdin_mode("h1", b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n").is_ok());
    assert!(handle_stdin_mode("h1", b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n").is_err());
    assert!(handle_stdin_mode("uri", b"https://api.example.com:8443/v1?x=1").is_ok());
    assert!(handle_stdin_mode("uri", b"http://evil.com\\@good.com/").is_err());
    assert_eq!(handle_stdin_mode("range", b"bytes=0-499, 500-999"), Ok(2));
    assert_eq!(handle_stdin_mode("chunked", b"4\r\nWiki\r\n0\r\n\r\n"), Ok(4));

    let listener = TcpListener::bind("127.0.0.1:0").map_err(|e| format!("bind loopback: {e}"))?;
    let addr = listener.local_addr().map_err(|e| e.to_string())?;
    let srv = thread::spawn(move || {
        for _ in 0..2 {
            if let Ok((stream, _)) = listener.accept() {
                serve_one_tcp_connection(stream);
            }
        }
    });

    let mut c1 = TcpStream::connect(addr).map_err(|e| format!("connect 1: {e}"))?;
    c1.write_all(b"GET /health HTTP/1.1\r\nHost: localhost\r\n\r\n").map_err(|e| e.to_string())?;
    let mut r1 = Vec::new();
    c1.read_to_end(&mut r1).map_err(|e| e.to_string())?;
    if !r1.starts_with(b"HTTP/1.1 200 OK\r\n") {
        return Err(format!("expected 200 OK, got {:?}", String::from_utf8_lossy(&r1)));
    }

    let mut c2 = TcpStream::connect(addr).map_err(|e| format!("connect 2: {e}"))?;
    c2.write_all(b"POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n").map_err(|e| e.to_string())?;
    let mut r2 = Vec::new();
    c2.read_to_end(&mut r2).map_err(|e| e.to_string())?;
    if !r2.starts_with(b"HTTP/1.1 400 Bad Request\r\n") {
        return Err(format!("expected 400 Bad Request on CL+TE smuggling, got {:?}", String::from_utf8_lossy(&r2)));
    }
    srv.join().map_err(|_| "tcp server thread panicked".to_string())?;

    let tmp = std::env::temp_dir().join(format!("marbhttp_proto_harness_{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    let seed_count = dump_grammar_seeds(&tmp.join("seeds"))?;
    let h2_seed = fs::read(tmp.join("seeds/h2_headers_frame.bin")).map_err(|e| e.to_string())?;
    let h3_seed = fs::read(tmp.join("seeds/h3_headers_frame.bin")).map_err(|e| e.to_string())?;
    assert_eq!(handle_stdin_mode("h2", &h2_seed), Ok(4));
    assert_eq!(handle_stdin_mode("h3", &h3_seed), Ok(4));
    let qlog_bytes = emit_qlog_trace(&tmp.join("trace.sqlog"))?;
    assert!(qlog_bytes > 100);
    let _ = fs::remove_dir_all(&tmp);

    println!("proto_harness: PASS (stdin=6 modes, loopback_tcp=2/2, grammar_seeds={seed_count}, qlog_bytes={qlog_bytes})");
    Ok(())
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() || args.iter().any(|a| a == "-h" || a == "--help") {
        usage();
        return ExitCode::SUCCESS;
    }
    match args[0].as_str() {
        "--self-test" => match run_self_test() {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("proto_harness: FAIL: {e}");
                ExitCode::FAILURE
            }
        },
        "--stdin" => {
            let Some(mode) = args.get(1) else {
                eprintln!("error: --stdin requires a mode (h1|h2|h3|uri|range|chunked)");
                return ExitCode::from(2);
            };
            let mut buf = Vec::new();
            if std::io::stdin().read_to_end(&mut buf).is_err() {
                return ExitCode::FAILURE;
            }
            let _ = handle_stdin_mode(mode, &buf);
            ExitCode::SUCCESS
        }
        "--tcp-server" => {
            let addr = args.get(1).map(String::as_str).unwrap_or("127.0.0.1:18080");
            match run_tcp_server(addr) {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => {
                    eprintln!("proto_harness: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        "--emit-qlog" => {
            let Some(path) = args.get(1) else {
                eprintln!("error: --emit-qlog requires an output path");
                return ExitCode::from(2);
            };
            match emit_qlog_trace(Path::new(path)) {
                Ok(n) => {
                    println!("proto_harness: wrote qlog JSON-SEQ ({n} bytes) to {path}");
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("proto_harness: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        "--dump-grammar-seeds" => {
            let Some(dir) = args.get(1) else {
                eprintln!("error: --dump-grammar-seeds requires an output directory");
                return ExitCode::from(2);
            };
            match dump_grammar_seeds(Path::new(dir)) {
                Ok(n) => {
                    println!("proto_harness: wrote {n} grammar seed files to {dir}");
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("proto_harness: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        other => {
            eprintln!("error: unknown argument '{other}'");
            ExitCode::from(2)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proto_harness_self_test_passes() {
        run_self_test().unwrap();
    }
}
