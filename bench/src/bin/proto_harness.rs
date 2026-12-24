use std::fs;
use std::io::Read;
use std::net::{SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::thread;

use bench::loopback::{h1_exchange, h2c_client_roundtrip, handle_h1_bytes, serve_h1_conn, serve_h2_conn};
use bench::{items, split_flag};
use marbhttp_body_secure::{decode_secure_chunked_with, SecureBodyConfig};
use marbhttp_h2::{parse_frame, Frame, HeaderBlockScratch, HpackDecoder, HpackEncoder, MIN_MAX_FRAME_SIZE};
use marbhttp_h3::{decode_varint, encode_h3_frame, encode_varint, parse_h3_frame, H3Frame, QpackDecoder, QpackEncoder, QpackScratch};
use marbhttp_header_secure::uri::parse_target_bytes;

items! {
    const SEED_HDRS: &[(&[u8], &[u8])] = &[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/"), (b":authority", b"example.com")];

    fn usage() {
        println!(concat!(
            "Usage: proto_harness [OPTIONS]\n\n",
            "Lightweight stdin, loopback TCP (HTTP/1.1 + h2c), qlog/qvis trace, and ABNF seed-corpus harness\n",
            "for external coverage-guided, grammar-aware, stateful, and QUIC/H3 fuzzers.\n\n",
            "Options:\n",
            "  --self-test                  Run deterministic in-memory + loopback TCP (H1 + h2c) + qlog verification.\n",
            "  --stdin <mode>               Read raw bytes from stdin and parse (h1|h2|h3|uri|range|chunked).\n",
            "  --tcp-server <addr>          Run loopback HTTP/1.1 stateful TCP server on <addr> (e.g. 127.0.0.1:18080).\n",
            "  --h2-tcp-server <addr>       Run loopback HTTP/2 (h2c) TCP server on <addr> (e.g. 127.0.0.1:18082).\n",
            "  --emit-qlog <path>           Emit a qlog JSON-SEQ trace (compatible with qvis) for an H3/QUIC session.\n",
            "  --dump-grammar-seeds <dir>   Export RFC/ABNF seed files into <dir> for external fuzzers.\n",
            "  -h, --help                   Show this help message and exit."
        ));
    }

    fn handle_stdin_mode(mode: &str, data: &[u8]) -> Result<usize, &'static str> {
        match mode {
            "h1" => handle_h1_bytes(data),
            "h2" => {
                let (frame, c) = parse_frame(data, MIN_MAX_FRAME_SIZE).map_err(|_| "bad_h2_frame")?;
                if let Frame::Headers { header_block, .. } = frame {
                    let (mut dec, mut sc) = (HpackDecoder::default(), HeaderBlockScratch::new());
                    dec.decode_into(header_block, &mut sc, 65_536).map_err(|_| "bad_hpack")?;
                    return Ok(sc.len());
                }
                Ok(c)
            }
            "h3" => {
                let (frame, c) = parse_h3_frame(data, 65_536).map_err(|_| "bad_h3_frame")?;
                if let H3Frame::Headers { encoded_field_section } = frame {
                    let (mut dec, mut sc) = (QpackDecoder::new(4096, 100), QpackScratch::new());
                    dec.decode_field_section(encoded_field_section, &mut sc, 65_536).map_err(|_| "bad_qpack")?;
                    return Ok(sc.len());
                }
                Ok(c)
            }
            "uri" => parse_target_bytes(data).map(|_| data.len()).map_err(|_| "bad_uri"),
            "range" => marbhttp_header::range::parse_byte_ranges_into(data, &mut [marbhttp_header::range::ByteRangeSpec::From(0); 16]).map_err(|_| "bad_range"),
            "chunked" => { let mut n = 0; decode_secure_chunked_with(data, &SecureBodyConfig::default(), |c| n += c.len()).map_err(|_| "bad_chunked")?; Ok(n) }
            _ => Err("unknown_mode"),
        }
    }
    fn run_server(addr: &str, tag: &str, handle: fn(std::net::TcpStream)) -> Result<(), String> {
        let l = TcpListener::bind(addr).map_err(|e| format!("bind {addr}: {e}"))?;
        eprintln!("[proto_harness] {tag} listening on {}", l.local_addr().map_err(|e| e.to_string())?);
        for inc in l.incoming() { handle(inc.map_err(|e| format!("accept error: {e}"))?); }
        Ok(())
    }
    fn emit_qlog_trace(path: &Path) -> Result<usize, String> {
        if let Some(p) = path.parent().filter(|p| !p.as_os_str().is_empty()) { fs::create_dir_all(p).map_err(|e| format!("create_dir_all: {e}"))?; }
        let mut vb = [0u8; 8];
        let vlen = encode_varint(15293, &mut vb).map_err(|e| format!("encode_varint: {e:?}"))?;
        let (vdec, vcons) = decode_varint(&vb[..vlen]).map_err(|e| format!("decode_varint: {e:?}"))?;
        assert_eq!((vdec, vcons), (15293, 2));
        let (mut blk, mut dec, mut sc) = (Vec::new(), QpackDecoder::new(0, 0), QpackScratch::new());
        QpackEncoder::new(0, false).encode_field_section(SEED_HDRS, &mut blk, None);
        dec.decode_field_section(&blk, &mut sc, 65_536).map_err(|e| format!("qpack decode: {e:?}"))?;
        assert_eq!(sc.len(), 4);
        let qlog = format!(
            "\x1e{{\"qlog_format\":\"JSON-SEQ\",\"qlog_version\":\"0.4\",\"title\":\"marbhttp-h3 verification trace\",\"trace\":{{\"vantage_point\":{{\"type\":\"server\"}},\"common_fields\":{{\"protocol_type\":[\"QUIC\",\"HTTP3\"]}}}}}}\n\
             \x1e{{\"time\":0.0,\"name\":\"http:frame_parsed\",\"data\":{{\"stream_id\":0,\"frame\":{{\"frame_type\":\"headers\",\"headers_count\":{},\"encoded_bytes\":{}}}}}}}\n\
             \x1e{{\"time\":0.1,\"name\":\"quic:varint_verified\",\"data\":{{\"value\":{vdec},\"wire_bytes\":{vcons}}}}}\n",
            sc.len(), blk.len()
        );
        fs::write(path, qlog.as_bytes()).map_err(|e| format!("write qlog: {e}"))?;
        Ok(qlog.len())
    }
    fn dump_grammar_seeds(dir: &Path) -> Result<usize, String> {
        fs::create_dir_all(dir).map_err(|e| format!("create_dir_all: {e}"))?;
        let (mut h2_blk, mut h3_blk, mut h3_f) = (Vec::new(), Vec::new(), Vec::new());
        HpackEncoder::new(4096).encode_into(SEED_HDRS, &mut h2_blk);
        let mut h2_f = vec![0u8, 0, h2_blk.len() as u8, 0x01, 0x04, 0, 0, 0, 1]; h2_f.extend_from_slice(&h2_blk);
        QpackEncoder::new(0, false).encode_field_section(SEED_HDRS, &mut h3_blk, None);
        encode_h3_frame(&H3Frame::Headers { encoded_field_section: &h3_blk }, &mut h3_f).map_err(|e| format!("encode_h3_frame: {e:?}"))?;
        let seeds: [(&str, &[u8]); 8] = [
            ("h1_valid.bin", b"GET /v1/items?a=1 HTTP/1.1\r\nHost: example.com\r\nConnection: keep-alive\r\n\r\n"),
            ("h1_smug_cl_te.bin", b"POST / HTTP/1.1\r\nHost: example.com\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n"),
            ("h1_smug_h2c.bin", b"GET / HTTP/1.1\r\nHost: example.com\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABkAAQCAAAAAAIAAAAA\r\n\r\n"),
            ("chunked_valid.bin", b"4;ext=1\r\nWiki\r\n0\r\nX-Sig: ok\r\n\r\n"),
            ("uri_ipv6.bin", b"https://[2001:db8::1]:8443/v1/items?a=1&b=2"), ("range_multi.bin", b"bytes=0-499, 500-999, -200"),
            ("h2_headers_frame.bin", &h2_f), ("h3_headers_frame.bin", &h3_f),
        ];
        for (n, b) in seeds { fs::write(dir.join(n), b).map_err(|e| format!("write {n}: {e}"))?; }
        Ok(seeds.len())
    }
    fn tcp_exchange(addr: SocketAddr, req: &[u8], pre: &[u8], suf: &[u8]) -> Result<(), String> {
        let resp = h1_exchange(addr, req)?;
        if !resp.starts_with(pre) || !resp.ends_with(suf) { return Err(format!("expected {:?}..{:?}, got {:?}", String::from_utf8_lossy(pre), String::from_utf8_lossy(suf), String::from_utf8_lossy(&resp))); }
        Ok(())
    }
    fn run_self_test() -> Result<(), String> {
        assert!(handle_stdin_mode("h1", b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n").is_ok() && handle_stdin_mode("h1", b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n").is_err());
        assert!(handle_stdin_mode("uri", b"https://api.example.com:8443/v1?x=1").is_ok() && handle_stdin_mode("uri", b"http://evil.com\\@good.com/").is_err());
        assert_eq!((handle_stdin_mode("range", b"bytes=0-499, 500-999"), handle_stdin_mode("chunked", b"4\r\nWiki\r\n0\r\n\r\n")), (Ok(2), Ok(4)));
        let l1 = TcpListener::bind("127.0.0.1:0").map_err(|e| format!("bind loopback: {e}"))?;
        let a1 = l1.local_addr().map_err(|e| e.to_string())?;
        let s1 = thread::spawn(move || { for _ in 0..4 { if let Ok((s, _)) = l1.accept() { serve_h1_conn(s); } } });
        for &(req, pre, suf) in &[
            (&b"GET /health HTTP/1.1\r\nHost: localhost\r\n\r\n"[..], &b"HTTP/1.1 200 OK\r\n"[..], &b"OK:0"[..]),
            (b"POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n", b"HTTP/1.1 400 Bad Request\r\n", b"BAD"),
            (b"POST /upload HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\nX-Check: 1\r\n\r\n", b"HTTP/1.1 200 OK\r\n", b"OK:5"),
            (b"GET / HTTP/1.1\r\nHost: localhost\r\nX-Fold: 1\r\n 2\r\n\r\n", b"HTTP/1.1 400 Bad Request\r\n", b"BAD"),
        ] { tcp_exchange(a1, req, pre, suf)?; }
        s1.join().map_err(|_| "tcp server thread panicked".to_string())?;
        let l2 = TcpListener::bind("127.0.0.1:0").map_err(|e| format!("bind h2: {e}"))?;
        let a2 = l2.local_addr().map_err(|e| e.to_string())?;
        let s2 = thread::spawn(move || { if let Ok((s, _)) = l2.accept() { serve_h2_conn(s, b"ok", b"proto"); } });
        assert_eq!(h2c_client_roundtrip(a2, *b"mh2probe", b"/health", b"ok", b"loopback-h2c-payload")?, (true, true, true, true));
        s2.join().map_err(|_| "h2 tcp server thread panicked".to_string())?;
        let tmp = std::env::temp_dir().join(format!("marbhttp_proto_harness_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let seeds = dump_grammar_seeds(&tmp.join("seeds"))?;
        assert_eq!(handle_stdin_mode("h2", &fs::read(tmp.join("seeds/h2_headers_frame.bin")).map_err(|e| e.to_string())?), Ok(4));
        assert_eq!(handle_stdin_mode("h3", &fs::read(tmp.join("seeds/h3_headers_frame.bin")).map_err(|e| e.to_string())?), Ok(4));
        let qlog_bytes = emit_qlog_trace(&tmp.join("trace.sqlog"))?;
        assert!(qlog_bytes > 100); let _ = fs::remove_dir_all(&tmp);
        println!("proto_harness: PASS (stdin=6 modes, loopback_h1=4/4, loopback_h2c=4/4, grammar_seeds={seeds}, qlog_bytes={qlog_bytes})");
        Ok(())
    }
    #[derive(Debug, Clone, PartialEq, Eq)]
    enum ProtoCmd { Help, SelfTest, Stdin(String), TcpServer(String), H2TcpServer(String), EmitQlog(PathBuf), DumpGrammarSeeds(PathBuf) }
    fn parse_cli_args<I: IntoIterator<Item = S>, S: AsRef<str>>(args: I) -> Result<ProtoCmd, String> {
        let args: Vec<String> = args.into_iter().map(|s| s.as_ref().to_string()).collect();
        if args.is_empty() { return Ok(ProtoCmd::Help); }
        let (fl, inl) = split_flag(&args[0]);
        let no_extra = |n: usize| args.get(n).map_or(Ok(()), |e| Err(format!("unexpected trailing argument '{e}'")));
        let req_val = |flag: &str, desc: &str| -> Result<String, String> {
            let (v, n) = match inl { Some(v) => (v, 1), None => (args.get(1).map(String::as_str).ok_or_else(|| format!("{flag} requires {desc}"))?, 2) };
            if v.is_empty() { return Err(format!("{flag} value cannot be empty")); }
            no_extra(n)?; Ok(v.to_string())
        };
        let opt_addr = |flag: &str, def: &str| -> Result<String, String> {
            match inl {
                Some("") => Err(format!("{flag} address cannot be empty")), Some(v) => { no_extra(1)?; Ok(v.to_string()) }
                None => match args.get(1).map(String::as_str) { None => Ok(def.to_string()), Some(v) if v.is_empty() || v.starts_with('-') => Err(format!("unexpected argument '{v}'")), Some(v) => { no_extra(2)?; Ok(v.to_string()) } }
            }
        };
        match fl {
            "-h" | "--help" if inl.is_none() => { no_extra(1)?; Ok(ProtoCmd::Help) }
            "--self-test" if inl.is_none() => { no_extra(1)?; Ok(ProtoCmd::SelfTest) }
            "--stdin" => { let m = req_val("--stdin", "a mode (h1|h2|h3|uri|range|chunked)")?; if !matches!(m.as_str(), "h1" | "h2" | "h3" | "uri" | "range" | "chunked") { return Err(format!("unknown --stdin mode '{m}'")); } Ok(ProtoCmd::Stdin(m)) }
            "--tcp-server" => Ok(ProtoCmd::TcpServer(opt_addr("--tcp-server", "127.0.0.1:18080")?)),
            "--h2-tcp-server" => Ok(ProtoCmd::H2TcpServer(opt_addr("--h2-tcp-server", "127.0.0.1:18082")?)),
            "--emit-qlog" => Ok(ProtoCmd::EmitQlog(PathBuf::from(req_val("--emit-qlog", "an output path")?))),
            "--dump-grammar-seeds" => Ok(ProtoCmd::DumpGrammarSeeds(PathBuf::from(req_val("--dump-grammar-seeds", "an output directory")?))),
            _ => Err(format!("unknown argument '{}'", args[0])),
        }
    }
    fn run_stdin_bytes(mode: &str, buf: &[u8]) -> ExitCode {
        match handle_stdin_mode(mode, buf) { Ok(_) => ExitCode::SUCCESS, Err("unknown_mode") => { eprintln!("error: unknown stdin mode '{mode}'"); ExitCode::from(2) } Err(r) => { eprintln!("proto_harness: stdin {mode} invalid: {r}"); ExitCode::FAILURE } }
    }
    fn run_res(res: Result<(), String>) -> ExitCode { match res { Ok(()) => ExitCode::SUCCESS, Err(e) => { eprintln!("proto_harness: {e}"); ExitCode::FAILURE } } }
    fn main() -> ExitCode {
        let cmd = match parse_cli_args(std::env::args().skip(1)) { Ok(c) => c, Err(e) => { eprintln!("error: {e}"); return ExitCode::from(2); } };
        match cmd {
            ProtoCmd::Help => { usage(); ExitCode::SUCCESS }
            ProtoCmd::SelfTest => run_res(run_self_test().map_err(|e| format!("FAIL: {e}"))),
            ProtoCmd::Stdin(m) => { let mut b = Vec::new(); if std::io::stdin().read_to_end(&mut b).is_err() { return ExitCode::FAILURE; } run_stdin_bytes(&m, &b) }
            ProtoCmd::TcpServer(a) => run_res(run_server(&a, "h1", serve_h1_conn)),
            ProtoCmd::H2TcpServer(a) => run_res(run_server(&a, "h2c", |s| serve_h2_conn(s, b"ok", b"proto"))),
            ProtoCmd::EmitQlog(p) => run_res(emit_qlog_trace(&p).map(|n| println!("proto_harness: wrote qlog JSON-SEQ ({n} bytes) to {}", p.display()))),
            ProtoCmd::DumpGrammarSeeds(d) => run_res(dump_grammar_seeds(&d).map(|n| println!("proto_harness: wrote {n} grammar seed files to {}", d.display()))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    items! {
        #[test] fn proto_harness_self_test_passes() { run_self_test().unwrap(); }
        #[test] fn proto_harness_cli_supports_inline_and_separate_flags() {
            let ok: &[(&[&str], ProtoCmd)] = &[
                (&[], ProtoCmd::Help), (&["-h"], ProtoCmd::Help), (&["--help"], ProtoCmd::Help), (&["--self-test"], ProtoCmd::SelfTest),
                (&["--stdin", "h1"], ProtoCmd::Stdin("h1".into())), (&["--stdin=h3"], ProtoCmd::Stdin("h3".into())),
                (&["--tcp-server"], ProtoCmd::TcpServer("127.0.0.1:18080".into())), (&["--tcp-server", "127.0.0.1:9000"], ProtoCmd::TcpServer("127.0.0.1:9000".into())),
                (&["--tcp-server=127.0.0.1:9001"], ProtoCmd::TcpServer("127.0.0.1:9001".into())), (&["--h2-tcp-server"], ProtoCmd::H2TcpServer("127.0.0.1:18082".into())),
                (&["--h2-tcp-server=127.0.0.1:9002"], ProtoCmd::H2TcpServer("127.0.0.1:9002".into())), (&["--emit-qlog=/tmp/a.sqlog"], ProtoCmd::EmitQlog("/tmp/a.sqlog".into())),
                (&["--dump-grammar-seeds", "/tmp/seeds"], ProtoCmd::DumpGrammarSeeds("/tmp/seeds".into())), (&["--dump-grammar-seeds=/tmp/seeds"], ProtoCmd::DumpGrammarSeeds("/tmp/seeds".into())),
            ];
            ok.iter().for_each(|(a, e)| assert_eq!(parse_cli_args(a.iter().copied()), Ok(e.clone())));
        }
        #[test] fn proto_harness_cli_rejects_unknown_and_trailing_flags() {
            let bads: &[&[&str]] = &[
                &["--unknown"], &["--self-test", "--extra"], &["--self-test=1"], &["--help", "--extra"], &["--stdin"], &["--stdin="], &["--stdin=bogus"],
                &["--stdin", "h1", "--extra"], &["--stdin=h1", "extra"], &["--emit-qlog"], &["--emit-qlog="], &["--emit-qlog", "a.sqlog", "extra"],
                &["--dump-grammar-seeds"], &["--dump-grammar-seeds="], &["--dump-grammar-seeds=/tmp/s", "--extra"], &["--tcp-server="], &["--tcp-server", "--extra"], &["--h2-tcp-server="], &["--h2-tcp-server", "--extra"],
            ];
            bads.iter().for_each(|&b| assert!(parse_cli_args(b.iter().copied()).is_err(), "{b:?}"));
        }
        #[test] fn proto_harness_stdin_mode_returns_nonzero_on_invalid_input() {
            for &(m, b, e) in &[("h1", &b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"[..], ExitCode::SUCCESS), ("h1", b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n", ExitCode::FAILURE), ("uri", b"http://evil.com\\@good.com/", ExitCode::FAILURE), ("range", b"items=0-1", ExitCode::FAILURE), ("chunked", b"ZZ\r\n", ExitCode::FAILURE), ("bogus", b"", ExitCode::from(2))] {
                assert_eq!(run_stdin_bytes(m, b), e);
            }
        }
    }
}
