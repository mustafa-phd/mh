use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::Path;
use std::process::ExitCode;
use std::thread;

use bench::items;
use marbhttp_body_secure::{decode_secure_chunked_with, SecureBodyConfig};
use marbhttp_h2::{parse_frame, Frame, HeaderBlockScratch, HpackDecoder, HpackEncoder, MIN_MAX_FRAME_SIZE};
use marbhttp_h3::{decode_varint, encode_h3_frame, encode_varint, parse_h3_frame, H3Frame, QpackDecoder, QpackEncoder, QpackScratch};
use marbhttp_header::span::{parse_request_secure_default, Request, SecureStatus};
use marbhttp_header_secure::uri::parse_target_bytes;

items! {
    const SEED_HDRS: &[(&[u8], &[u8])] = &[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/"), (b":authority", b"example.com")];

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
        match parse_request_secure_default(buf, &mut req) { Ok(SecureStatus::Complete(out)) => Ok(out.consumed), Ok(SecureStatus::Partial) => Err("incomplete"), Err(_) => Err("rejected") }
    }
    fn handle_h2_bytes(buf: &[u8]) -> Result<usize, &'static str> {
        let (frame, consumed) = parse_frame(buf, MIN_MAX_FRAME_SIZE).map_err(|_| "bad_h2_frame")?;
        if let Frame::Headers { header_block, .. } = frame {
            let (mut dec, mut sc) = (HpackDecoder::default(), HeaderBlockScratch::new());
            dec.decode_into(header_block, &mut sc, 65_536).map_err(|_| "bad_hpack")?;
            return Ok(sc.len());
        }
        Ok(consumed)
    }
    fn handle_h3_bytes(buf: &[u8]) -> Result<usize, &'static str> {
        let (frame, consumed) = parse_h3_frame(buf, 65_536).map_err(|_| "bad_h3_frame")?;
        if let H3Frame::Headers { encoded_field_section } = frame {
            let (mut dec, mut sc) = (QpackDecoder::new(4096, 100), QpackScratch::new());
            dec.decode_field_section(encoded_field_section, &mut sc, 65_536).map_err(|_| "bad_qpack")?;
            return Ok(sc.len());
        }
        Ok(consumed)
    }
    fn handle_stdin_mode(mode: &str, data: &[u8]) -> Result<usize, &'static str> {
        match mode {
            "h1" => handle_h1_bytes(data),
            "h2" => handle_h2_bytes(data),
            "h3" => handle_h3_bytes(data),
            "uri" => parse_target_bytes(data).map(|_| data.len()).map_err(|_| "bad_uri"),
            "range" => { let mut specs = [marbhttp_header::range::ByteRangeSpec::From(0); 16]; marbhttp_header::range::parse_byte_ranges_into(data, &mut specs).map_err(|_| "bad_range") }
            "chunked" => { let mut n = 0; decode_secure_chunked_with(data, &SecureBodyConfig::default(), |c| n += c.len()).map_err(|_| "bad_chunked")?; Ok(n) }
            _ => Err("unknown_mode"),
        }
    }
    fn serve_one_tcp_connection(mut stream: TcpStream) {
        let mut buf = [0u8; 8192];
        let Ok(n) = stream.read(&mut buf) else { return };
        if n == 0 { return; }
        let resp: &[u8] = if handle_h1_bytes(&buf[..n]).is_ok() { b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK" } else { b"HTTP/1.1 400 Bad Request\r\nContent-Length: 3\r\nConnection: close\r\n\r\nBAD" };
        let _ = stream.write_all(resp);
    }
    fn run_tcp_server(addr: &str) -> Result<(), String> {
        let listener = TcpListener::bind(addr).map_err(|e| format!("bind {addr}: {e}"))?;
        eprintln!("[proto_harness] listening on {}", listener.local_addr().map_err(|e| e.to_string())?);
        for incoming in listener.incoming() { serve_one_tcp_connection(incoming.map_err(|e| format!("accept error: {e}"))?); }
        Ok(())
    }
    fn emit_qlog_trace(path: &Path) -> Result<usize, String> {
        if let Some(p) = path.parent().filter(|p| !p.as_os_str().is_empty()) { fs::create_dir_all(p).map_err(|e| format!("create_dir_all: {e}"))?; }
        let mut vbuf = [0u8; 8];
        let vlen = encode_varint(15293, &mut vbuf).map_err(|e| format!("encode_varint: {e:?}"))?;
        let (vdec, vcons) = decode_varint(&vbuf[..vlen]).map_err(|e| format!("decode_varint: {e:?}"))?;
        assert_eq!((vdec, vcons), (15293, 2));
        let (mut block, mut dec, mut sc) = (Vec::new(), QpackDecoder::new(0, 0), QpackScratch::new());
        QpackEncoder::new(0, false).encode_field_section(SEED_HDRS, &mut block, None);
        dec.decode_field_section(&block, &mut sc, 65_536).map_err(|e| format!("qpack decode: {e:?}"))?;
        let (decoded, blen) = (sc.len(), block.len());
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
        let (mut h2_blk, mut h3_blk, mut h3_frame) = (Vec::new(), Vec::new(), Vec::new());
        HpackEncoder::new(4096).encode_into(SEED_HDRS, &mut h2_blk);
        let mut h2_frame = vec![0u8, 0, h2_blk.len() as u8, 0x01, 0x04, 0, 0, 0, 1];
        h2_frame.extend_from_slice(&h2_blk);
        QpackEncoder::new(0, false).encode_field_section(SEED_HDRS, &mut h3_blk, None);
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
        for (name, bytes) in seeds { fs::write(dir.join(name), bytes).map_err(|e| format!("write {name}: {e}"))?; }
        Ok(seeds.len())
    }
    fn tcp_exchange(addr: SocketAddr, req: &[u8], expected_prefix: &[u8]) -> Result<(), String> {
        let mut c = TcpStream::connect(addr).map_err(|e| format!("connect: {e}"))?;
        c.write_all(req).map_err(|e| e.to_string())?;
        let mut resp = Vec::new();
        c.read_to_end(&mut resp).map_err(|e| e.to_string())?;
        if !resp.starts_with(expected_prefix) { return Err(format!("expected {:?}, got {:?}", String::from_utf8_lossy(expected_prefix), String::from_utf8_lossy(&resp))); }
        Ok(())
    }
    fn run_self_test() -> Result<(), String> {
        assert!(handle_stdin_mode("h1", b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n").is_ok());
        assert!(handle_stdin_mode("h1", b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n").is_err());
        assert!(handle_stdin_mode("uri", b"https://api.example.com:8443/v1?x=1").is_ok());
        assert!(handle_stdin_mode("uri", b"http://evil.com\\@good.com/").is_err());
        assert_eq!((handle_stdin_mode("range", b"bytes=0-499, 500-999"), handle_stdin_mode("chunked", b"4\r\nWiki\r\n0\r\n\r\n")), (Ok(2), Ok(4)));
        let listener = TcpListener::bind("127.0.0.1:0").map_err(|e| format!("bind loopback: {e}"))?;
        let addr = listener.local_addr().map_err(|e| e.to_string())?;
        let srv = thread::spawn(move || { for _ in 0..2 { if let Ok((s, _)) = listener.accept() { serve_one_tcp_connection(s); } } });
        tcp_exchange(addr, b"GET /health HTTP/1.1\r\nHost: localhost\r\n\r\n", b"HTTP/1.1 200 OK\r\n")?;
        tcp_exchange(addr, b"POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n", b"HTTP/1.1 400 Bad Request\r\n")?;
        srv.join().map_err(|_| "tcp server thread panicked".to_string())?;
        let tmp = std::env::temp_dir().join(format!("marbhttp_proto_harness_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let seed_count = dump_grammar_seeds(&tmp.join("seeds"))?;
        assert_eq!(handle_stdin_mode("h2", &fs::read(tmp.join("seeds/h2_headers_frame.bin")).map_err(|e| e.to_string())?), Ok(4));
        assert_eq!(handle_stdin_mode("h3", &fs::read(tmp.join("seeds/h3_headers_frame.bin")).map_err(|e| e.to_string())?), Ok(4));
        let qlog_bytes = emit_qlog_trace(&tmp.join("trace.sqlog"))?;
        assert!(qlog_bytes > 100);
        let _ = fs::remove_dir_all(&tmp);
        println!("proto_harness: PASS (stdin=6 modes, loopback_tcp=2/2, grammar_seeds={seed_count}, qlog_bytes={qlog_bytes})");
        Ok(())
    }
    fn run_res(res: Result<(), String>) -> ExitCode { match res { Ok(()) => ExitCode::SUCCESS, Err(e) => { eprintln!("proto_harness: {e}"); ExitCode::FAILURE } } }
    fn main() -> ExitCode {
        let args: Vec<String> = std::env::args().skip(1).collect();
        if args.is_empty() || args.iter().any(|a| a == "-h" || a == "--help") { usage(); return ExitCode::SUCCESS; }
        match args[0].as_str() {
            "--self-test" => run_res(run_self_test().map_err(|e| format!("FAIL: {e}"))),
            "--stdin" => {
                let Some(mode) = args.get(1) else { eprintln!("error: --stdin requires a mode (h1|h2|h3|uri|range|chunked)"); return ExitCode::from(2); };
                let mut buf = Vec::new();
                if std::io::stdin().read_to_end(&mut buf).is_err() { return ExitCode::FAILURE; }
                let _ = handle_stdin_mode(mode, &buf);
                ExitCode::SUCCESS
            }
            "--tcp-server" => run_res(run_tcp_server(args.get(1).map(String::as_str).unwrap_or("127.0.0.1:18080"))),
            "--emit-qlog" => {
                let Some(path) = args.get(1) else { eprintln!("error: --emit-qlog requires an output path"); return ExitCode::from(2); };
                run_res(emit_qlog_trace(Path::new(path)).map(|n| println!("proto_harness: wrote qlog JSON-SEQ ({n} bytes) to {path}")))
            }
            "--dump-grammar-seeds" => {
                let Some(dir) = args.get(1) else { eprintln!("error: --dump-grammar-seeds requires an output directory"); return ExitCode::from(2); };
                run_res(dump_grammar_seeds(Path::new(dir)).map(|n| println!("proto_harness: wrote {n} grammar seed files to {dir}")))
            }
            other => { eprintln!("error: unknown argument '{other}'"); ExitCode::from(2) }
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
