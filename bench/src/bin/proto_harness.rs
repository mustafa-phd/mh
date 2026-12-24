use std::collections::HashMap;
use std::fs;
use std::io::{Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::thread;
use std::time::Duration;

use bench::items;
use marbhttp_body_secure::{decode_secure_chunked_with, SecureBodyConfig, SecureBodyDecoder, Step};
use marbhttp_h2::{parse_frame, ErrorCode, Frame, FrameHeader, H2Config, H2Connection, H2Event, HeaderBlockScratch, HpackDecoder, HpackEncoder, CLIENT_PREFACE, MIN_MAX_FRAME_SIZE};
use marbhttp_h3::{decode_varint, encode_h3_frame, encode_varint, parse_h3_frame, H3Frame, QpackDecoder, QpackEncoder, QpackScratch};
use marbhttp_header::span::{parse_request_secure_default, Request, SecureStatus};
use marbhttp_header_secure::uri::parse_target_bytes;

items! {
    const SEED_HDRS: &[(&[u8], &[u8])] = &[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/"), (b":authority", b"example.com")];

    fn usage() {
        println!(
            "Usage: proto_harness [OPTIONS]\n\n\
             Lightweight stdin, loopback TCP (HTTP/1.1 + h2c), qlog/qvis trace, and ABNF seed-corpus harness\n\
             for external coverage-guided, grammar-aware, stateful, and QUIC/H3 fuzzers.\n\n\
             Options:\n\
               --self-test                  Run deterministic in-memory + loopback TCP (H1 + h2c) + qlog verification.\n\
               --stdin <mode>               Read raw bytes from stdin and parse (h1|h2|h3|uri|range|chunked).\n\
               --tcp-server <addr>          Run loopback HTTP/1.1 stateful TCP server on <addr> (e.g. 127.0.0.1:18080).\n\
               --h2-tcp-server <addr>       Run loopback HTTP/2 (h2c) TCP server on <addr> (e.g. 127.0.0.1:18082).\n\
               --emit-qlog <path>           Emit a qlog JSON-SEQ trace (compatible with qvis) for an H3/QUIC session.\n\
               --dump-grammar-seeds <dir>   Export RFC/ABNF seed files into <dir> for external fuzzers.\n\
               -h, --help                   Show this help message and exit."
        );
    }

    fn handle_h1_bytes(buf: &[u8]) -> Result<usize, &'static str> {
        let mut req = Request::default();
        match parse_request_secure_default(buf, &mut req) {
            Ok(SecureStatus::Complete(out)) => {
                let mut dec = SecureBodyDecoder::from_secure_outcome(&out, SecureBodyConfig::default()).map_err(|_| "bad_body_cfg")?;
                let mut body_len = 0usize;
                let mut pos = out.consumed;
                loop {
                    match dec.step(&buf[pos..]).map_err(|_| "bad_body")? {
                        Step::Data { data, consumed } => {
                            body_len += data.len();
                            pos += consumed;
                        }
                        Step::End { .. } => return Ok(body_len),
                        Step::Incomplete { .. } => return Err("incomplete_body"),
                    }
                }
            }
            Ok(SecureStatus::Partial) => Err("incomplete"),
            Err(_) => Err("rejected"),
        }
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
        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
        let mut buf = Vec::new();
        if stream.read_to_end(&mut buf).is_err() || buf.is_empty() { return; }
        let resp = match handle_h1_bytes(&buf) {
            Ok(body_len) => {
                let body = format!("OK:{body_len}");
                format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).into_bytes()
            }
            Err(_) => b"HTTP/1.1 400 Bad Request\r\nContent-Length: 3\r\nConnection: close\r\n\r\nBAD".to_vec(),
        };
        let _ = stream.write_all(&resp);
    }
    fn run_tcp_server(addr: &str) -> Result<(), String> {
        let listener = TcpListener::bind(addr).map_err(|e| format!("bind {addr}: {e}"))?;
        eprintln!("[proto_harness] listening on {}", listener.local_addr().map_err(|e| e.to_string())?);
        for incoming in listener.incoming() { serve_one_tcp_connection(incoming.map_err(|e| format!("accept error: {e}"))?); }
        Ok(())
    }
    fn read_h2_frame(stream: &mut TcpStream, out: &mut Vec<u8>) -> Result<(), String> {
        out.clear();
        let mut hdr_bytes = [0u8; 9];
        stream.read_exact(&mut hdr_bytes).map_err(|e| format!("read h2 header: {e}"))?;
        let hdr = FrameHeader::decode(&hdr_bytes).map_err(|e| format!("decode h2 header: {e:?}"))?;
        out.extend_from_slice(&hdr_bytes);
        let payload_len = hdr.length as usize;
        if payload_len > 0 {
            out.resize(9 + payload_len, 0);
            stream.read_exact(&mut out[9..]).map_err(|e| format!("read h2 payload: {e}"))?;
        }
        Ok(())
    }
    fn serve_one_h2_tcp_connection(mut stream: TcpStream) {
        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
        let mut preface = [0u8; CLIENT_PREFACE.len()];
        if stream.read_exact(&mut preface).is_err() { return; }
        let mut conn = H2Connection::new(H2Config::new());
        if conn.feed_preface(&preface).is_err() { return; }
        let mut out = Vec::new();
        if conn.send_local_settings(&mut out).is_err() || stream.write_all(&out).is_err() { return; }
        let mut frame_buf = Vec::new();
        let mut bodies: HashMap<u32, Vec<u8>> = HashMap::new();
        while read_h2_frame(&mut stream, &mut frame_buf).is_ok() {
            out.clear();
            match conn.feed_frame(&frame_buf) {
                Ok((H2Event::Settings { ack: false }, _)) => { let _ = conn.send_settings_ack(&mut out); }
                Ok((H2Event::Ping { ack: false, opaque_data }, _)) => { let _ = conn.send_ping(opaque_data, true, &mut out); }
                Ok((H2Event::RequestHeaders { stream_id, end_stream, .. }, _)) => {
                    bodies.insert(stream_id, Vec::new());
                    if end_stream {
                        let _ = conn.send_response(stream_id, &[(b":status", b"200")], false, &mut out);
                        let _ = conn.send_data(stream_id, b"ok", true, &mut out);
                        bodies.remove(&stream_id);
                    }
                }
                Ok((H2Event::Data { stream_id, data, end_stream }, _)) => {
                    if let Some(b) = bodies.get_mut(&stream_id) { b.extend_from_slice(data); }
                    if end_stream {
                        let payload = bodies.remove(&stream_id).unwrap_or_default();
                        let _ = conn.send_response(stream_id, &[(b":status", b"200")], false, &mut out);
                        let _ = conn.send_data(stream_id, &payload, true, &mut out);
                    }
                }
                Ok((H2Event::GoAway { .. }, _)) => break,
                Ok(_) => {}
                Err(_) => {
                    let _ = conn.send_goaway(0, ErrorCode::ProtocolError, b"proto", &mut out);
                    let _ = stream.write_all(&out);
                    break;
                }
            }
            if !out.is_empty() && stream.write_all(&out).is_err() { break; }
        }
    }
    fn run_h2_tcp_server(addr: &str) -> Result<(), String> {
        let listener = TcpListener::bind(addr).map_err(|e| format!("bind {addr}: {e}"))?;
        eprintln!("[proto_harness] h2c listening on {}", listener.local_addr().map_err(|e| e.to_string())?);
        for incoming in listener.incoming() { serve_one_h2_tcp_connection(incoming.map_err(|e| format!("accept error: {e}"))?); }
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
    fn tcp_exchange(addr: SocketAddr, req: &[u8], expected_prefix: &[u8], expected_suffix: &[u8]) -> Result<(), String> {
        let mut c = TcpStream::connect(addr).map_err(|e| format!("connect: {e}"))?;
        c.write_all(req).map_err(|e| e.to_string())?;
        c.shutdown(Shutdown::Write).map_err(|e| e.to_string())?;
        let mut resp = Vec::new();
        c.read_to_end(&mut resp).map_err(|e| e.to_string())?;
        if !resp.starts_with(expected_prefix) || !resp.ends_with(expected_suffix) {
            return Err(format!("expected prefix {:?} suffix {:?}, got {:?}", String::from_utf8_lossy(expected_prefix), String::from_utf8_lossy(expected_suffix), String::from_utf8_lossy(&resp)));
        }
        Ok(())
    }
    fn run_h2_loopback_self_test() -> Result<usize, String> {
        let listener = TcpListener::bind("127.0.0.1:0").map_err(|e| format!("bind h2 loopback: {e}"))?;
        let addr = listener.local_addr().map_err(|e| e.to_string())?;
        let srv = thread::spawn(move || { if let Ok((s, _)) = listener.accept() { serve_one_h2_tcp_connection(s); } });
        let mut c = TcpStream::connect(addr).map_err(|e| format!("connect h2: {e}"))?;
        c.set_read_timeout(Some(Duration::from_secs(2))).map_err(|e| e.to_string())?;
        let (mut client, mut wire, mut rbuf) = (H2Connection::new_client(H2Config::new()), Vec::new(), Vec::new());
        client.write_client_preface(&mut wire).map_err(|e| format!("preface: {e:?}"))?;
        client.send_local_settings(&mut wire).map_err(|e| format!("settings: {e:?}"))?;
        c.write_all(&wire).map_err(|e| e.to_string())?;
        read_h2_frame(&mut c, &mut rbuf)?;
        if !matches!(client.feed_frame(&rbuf), Ok((H2Event::Settings { ack: false }, _))) { return Err("expected server SETTINGS".into()); }
        wire.clear();
        client.send_settings_ack(&mut wire).map_err(|e| format!("settings ack: {e:?}"))?;
        client.send_ping(*b"mh2probe", false, &mut wire).map_err(|e| format!("ping: {e:?}"))?;
        let s1 = client.send_request(&[(b":method", b"GET"), (b":scheme", b"http"), (b":authority", b"localhost"), (b":path", b"/health")], true, &mut wire).map_err(|e| format!("get: {e:?}"))?;
        let s3 = client.send_request(&[(b":method", b"POST"), (b":scheme", b"http"), (b":authority", b"localhost"), (b":path", b"/echo")], false, &mut wire).map_err(|e| format!("post: {e:?}"))?;
        client.send_data(s3, b"loopback-h2c-payload", true, &mut wire).map_err(|e| format!("data: {e:?}"))?;
        c.write_all(&wire).map_err(|e| e.to_string())?;
        let (mut got_settings_ack, mut got_ping_ack, mut got_s1_ok, mut got_s3_echo) = (false, false, false, false);
        while !(got_settings_ack && got_ping_ack && got_s1_ok && got_s3_echo) {
            read_h2_frame(&mut c, &mut rbuf)?;
            match client.feed_frame(&rbuf).map_err(|e| format!("client feed: {e:?}"))?.0 {
                H2Event::Settings { ack: true } => got_settings_ack = true,
                H2Event::Ping { ack: true, opaque_data } if opaque_data == *b"mh2probe" => got_ping_ack = true,
                H2Event::Response { stream_id, head, .. } if (stream_id == s1 || stream_id == s3) && head.status == 200 => {}
                H2Event::Data { stream_id, data, end_stream: true } if stream_id == s1 && data == b"ok" => got_s1_ok = true,
                H2Event::Data { stream_id, data, end_stream: true } if stream_id == s3 && data == b"loopback-h2c-payload" => got_s3_echo = true,
                other => return Err(format!("unexpected h2 event: {other:?}")),
            }
        }
        wire.clear();
        client.send_goaway(0, ErrorCode::NoError, &[], &mut wire).map_err(|e| format!("goaway: {e:?}"))?;
        c.write_all(&wire).map_err(|e| e.to_string())?;
        drop(c);
        srv.join().map_err(|_| "h2 tcp server thread panicked".to_string())?;
        Ok(4)
    }
    fn run_self_test() -> Result<(), String> {
        assert!(handle_stdin_mode("h1", b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n").is_ok());
        assert!(handle_stdin_mode("h1", b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n").is_err());
        assert!(handle_stdin_mode("uri", b"https://api.example.com:8443/v1?x=1").is_ok());
        assert!(handle_stdin_mode("uri", b"http://evil.com\\@good.com/").is_err());
        assert_eq!((handle_stdin_mode("range", b"bytes=0-499, 500-999"), handle_stdin_mode("chunked", b"4\r\nWiki\r\n0\r\n\r\n")), (Ok(2), Ok(4)));
        let listener = TcpListener::bind("127.0.0.1:0").map_err(|e| format!("bind loopback: {e}"))?;
        let addr = listener.local_addr().map_err(|e| e.to_string())?;
        let srv = thread::spawn(move || { for _ in 0..4 { if let Ok((s, _)) = listener.accept() { serve_one_tcp_connection(s); } } });
        tcp_exchange(addr, b"GET /health HTTP/1.1\r\nHost: localhost\r\n\r\n", b"HTTP/1.1 200 OK\r\n", b"OK:0")?;
        tcp_exchange(addr, b"POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n", b"HTTP/1.1 400 Bad Request\r\n", b"BAD")?;
        tcp_exchange(addr, b"POST /upload HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\nX-Check: 1\r\n\r\n", b"HTTP/1.1 200 OK\r\n", b"OK:5")?;
        tcp_exchange(addr, b"GET / HTTP/1.1\r\nHost: localhost\r\nX-Fold: 1\r\n 2\r\n\r\n", b"HTTP/1.1 400 Bad Request\r\n", b"BAD")?;
        srv.join().map_err(|_| "tcp server thread panicked".to_string())?;
        let h2_checks = run_h2_loopback_self_test()?;
        let tmp = std::env::temp_dir().join(format!("marbhttp_proto_harness_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let seed_count = dump_grammar_seeds(&tmp.join("seeds"))?;
        assert_eq!(handle_stdin_mode("h2", &fs::read(tmp.join("seeds/h2_headers_frame.bin")).map_err(|e| e.to_string())?), Ok(4));
        assert_eq!(handle_stdin_mode("h3", &fs::read(tmp.join("seeds/h3_headers_frame.bin")).map_err(|e| e.to_string())?), Ok(4));
        let qlog_bytes = emit_qlog_trace(&tmp.join("trace.sqlog"))?;
        assert!(qlog_bytes > 100);
        let _ = fs::remove_dir_all(&tmp);
        println!("proto_harness: PASS (stdin=6 modes, loopback_h1=4/4, loopback_h2c={h2_checks}/{h2_checks}, grammar_seeds={seed_count}, qlog_bytes={qlog_bytes})");
        Ok(())
    }
    #[derive(Debug, Clone, PartialEq, Eq)]
    enum ProtoCmd {
        Help,
        SelfTest,
        Stdin(String),
        TcpServer(String),
        H2TcpServer(String),
        EmitQlog(PathBuf),
        DumpGrammarSeeds(PathBuf),
    }
    fn parse_cli_args<I: IntoIterator<Item = S>, S: AsRef<str>>(args: I) -> Result<ProtoCmd, String> {
        let args: Vec<String> = args.into_iter().map(|s| s.as_ref().to_string()).collect();
        if args.is_empty() { return Ok(ProtoCmd::Help); }
        let (fl, inl) = args[0].split_once('=').map_or((args[0].as_str(), None), |(f, v)| (f, Some(v)));
        let no_extra = |consumed: usize| -> Result<(), String> {
            if let Some(extra) = args.get(consumed) { return Err(format!("unexpected trailing argument '{extra}'")); }
            Ok(())
        };
        let req_val = |flag: &str, desc: &str| -> Result<String, String> {
            let (v, consumed) = match inl {
                Some(v) => (v, 1),
                None => (args.get(1).map(String::as_str).ok_or_else(|| format!("{flag} requires {desc}"))?, 2),
            };
            if v.is_empty() { return Err(format!("{flag} value cannot be empty")); }
            no_extra(consumed)?;
            Ok(v.to_string())
        };
        let opt_addr = |flag: &str, default: &str| -> Result<String, String> {
            match inl {
                Some("") => Err(format!("{flag} address cannot be empty")),
                Some(v) => { no_extra(1)?; Ok(v.to_string()) }
                None => match args.get(1).map(String::as_str) {
                    None => Ok(default.to_string()),
                    Some(v) if v.is_empty() || v.starts_with('-') => Err(format!("unexpected argument '{v}'")),
                    Some(v) => { no_extra(2)?; Ok(v.to_string()) }
                },
            }
        };
        match fl {
            "-h" | "--help" if inl.is_none() => { no_extra(1)?; Ok(ProtoCmd::Help) }
            "--self-test" if inl.is_none() => { no_extra(1)?; Ok(ProtoCmd::SelfTest) }
            "--stdin" => {
                let mode = req_val("--stdin", "a mode (h1|h2|h3|uri|range|chunked)")?;
                if !matches!(mode.as_str(), "h1" | "h2" | "h3" | "uri" | "range" | "chunked") {
                    return Err(format!("unknown --stdin mode '{mode}' (expected h1|h2|h3|uri|range|chunked)"));
                }
                Ok(ProtoCmd::Stdin(mode))
            }
            "--tcp-server" => Ok(ProtoCmd::TcpServer(opt_addr("--tcp-server", "127.0.0.1:18080")?)),
            "--h2-tcp-server" => Ok(ProtoCmd::H2TcpServer(opt_addr("--h2-tcp-server", "127.0.0.1:18082")?)),
            "--emit-qlog" => Ok(ProtoCmd::EmitQlog(PathBuf::from(req_val("--emit-qlog", "an output path")?))),
            "--dump-grammar-seeds" => Ok(ProtoCmd::DumpGrammarSeeds(PathBuf::from(req_val("--dump-grammar-seeds", "an output directory")?))),
            _ => Err(format!("unknown argument '{}'", args[0])),
        }
    }
    fn run_stdin_bytes(mode: &str, buf: &[u8]) -> ExitCode {
        match handle_stdin_mode(mode, buf) {
            Ok(_) => ExitCode::SUCCESS,
            Err("unknown_mode") => { eprintln!("error: unknown stdin mode '{mode}'"); ExitCode::from(2) }
            Err(reason) => { eprintln!("proto_harness: stdin {mode} invalid: {reason}"); ExitCode::FAILURE }
        }
    }
    fn run_res(res: Result<(), String>) -> ExitCode { match res { Ok(()) => ExitCode::SUCCESS, Err(e) => { eprintln!("proto_harness: {e}"); ExitCode::FAILURE } } }
    fn main() -> ExitCode {
        let cmd = match parse_cli_args(std::env::args().skip(1)) {
            Ok(c) => c,
            Err(e) => { eprintln!("error: {e}"); return ExitCode::from(2); }
        };
        match cmd {
            ProtoCmd::Help => { usage(); ExitCode::SUCCESS }
            ProtoCmd::SelfTest => run_res(run_self_test().map_err(|e| format!("FAIL: {e}"))),
            ProtoCmd::Stdin(mode) => {
                let mut buf = Vec::new();
                if std::io::stdin().read_to_end(&mut buf).is_err() { return ExitCode::FAILURE; }
                run_stdin_bytes(&mode, &buf)
            }
            ProtoCmd::TcpServer(addr) => run_res(run_tcp_server(&addr)),
            ProtoCmd::H2TcpServer(addr) => run_res(run_h2_tcp_server(&addr)),
            ProtoCmd::EmitQlog(path) => run_res(emit_qlog_trace(&path).map(|n| println!("proto_harness: wrote qlog JSON-SEQ ({n} bytes) to {}", path.display()))),
            ProtoCmd::DumpGrammarSeeds(dir) => run_res(dump_grammar_seeds(&dir).map(|n| println!("proto_harness: wrote {n} grammar seed files to {}", dir.display()))),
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
    #[test]
    fn proto_harness_cli_supports_inline_and_separate_flags() {
        assert_eq!(parse_cli_args::<[&str; 0], _>([]), Ok(ProtoCmd::Help));
        assert_eq!(parse_cli_args(["-h"]), Ok(ProtoCmd::Help));
        assert_eq!(parse_cli_args(["--help"]), Ok(ProtoCmd::Help));
        assert_eq!(parse_cli_args(["--self-test"]), Ok(ProtoCmd::SelfTest));
        assert_eq!(parse_cli_args(["--stdin", "h1"]), Ok(ProtoCmd::Stdin("h1".into())));
        assert_eq!(parse_cli_args(["--stdin=h3"]), Ok(ProtoCmd::Stdin("h3".into())));
        assert_eq!(parse_cli_args(["--tcp-server"]), Ok(ProtoCmd::TcpServer("127.0.0.1:18080".into())));
        assert_eq!(parse_cli_args(["--tcp-server", "127.0.0.1:9000"]), Ok(ProtoCmd::TcpServer("127.0.0.1:9000".into())));
        assert_eq!(parse_cli_args(["--tcp-server=127.0.0.1:9001"]), Ok(ProtoCmd::TcpServer("127.0.0.1:9001".into())));
        assert_eq!(parse_cli_args(["--h2-tcp-server"]), Ok(ProtoCmd::H2TcpServer("127.0.0.1:18082".into())));
        assert_eq!(parse_cli_args(["--h2-tcp-server=127.0.0.1:9002"]), Ok(ProtoCmd::H2TcpServer("127.0.0.1:9002".into())));
        assert_eq!(parse_cli_args(["--emit-qlog=/tmp/a.sqlog"]), Ok(ProtoCmd::EmitQlog(PathBuf::from("/tmp/a.sqlog"))));
        assert_eq!(parse_cli_args(["--dump-grammar-seeds", "/tmp/seeds"]), Ok(ProtoCmd::DumpGrammarSeeds(PathBuf::from("/tmp/seeds"))));
        assert_eq!(parse_cli_args(["--dump-grammar-seeds=/tmp/seeds"]), Ok(ProtoCmd::DumpGrammarSeeds(PathBuf::from("/tmp/seeds"))));
    }
    #[test]
    fn proto_harness_cli_rejects_unknown_and_trailing_flags() {
        let bads: &[&[&str]] = &[
            &["--unknown"],
            &["--self-test", "--extra"],
            &["--self-test=1"],
            &["--help", "--extra"],
            &["--stdin"],
            &["--stdin="],
            &["--stdin=bogus"],
            &["--stdin", "h1", "--extra"],
            &["--stdin=h1", "extra"],
            &["--emit-qlog"],
            &["--emit-qlog="],
            &["--emit-qlog", "a.sqlog", "extra"],
            &["--dump-grammar-seeds"],
            &["--dump-grammar-seeds="],
            &["--dump-grammar-seeds=/tmp/s", "--extra"],
            &["--tcp-server="],
            &["--tcp-server", "--extra"],
            &["--h2-tcp-server="],
            &["--h2-tcp-server", "--extra"],
        ];
        for &bad in bads {
            assert!(parse_cli_args(bad.iter().copied()).is_err(), "{bad:?}");
        }
    }
    #[test]
    fn proto_harness_stdin_mode_returns_nonzero_on_invalid_input() {
        assert_eq!(run_stdin_bytes("h1", b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"), ExitCode::SUCCESS);
        assert_eq!(run_stdin_bytes("h1", b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n"), ExitCode::FAILURE);
        assert_eq!(run_stdin_bytes("uri", b"http://evil.com\\@good.com/"), ExitCode::FAILURE);
        assert_eq!(run_stdin_bytes("range", b"items=0-1"), ExitCode::FAILURE);
        assert_eq!(run_stdin_bytes("chunked", b"ZZ\r\n"), ExitCode::FAILURE);
        assert_eq!(run_stdin_bytes("bogus", b""), ExitCode::from(2));
    }
}
