use std::collections::HashMap;
use std::fs;
use std::io::{Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::path::Path;
use std::process::{Command, ExitCode};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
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
               --run-h2spec [bin]           Spawn a live loopback marbhttp-h2 (h2c) server and run official h2spec against it.\n\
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
    fn flush_pending_h2_responses(conn: &mut H2Connection, pending: &mut HashMap<u32, (Vec<u8>, usize)>, out: &mut Vec<u8>) {
        let sids: Vec<u32> = pending.keys().copied().collect();
        for sid in sids {
            let Some((payload, off)) = pending.get_mut(&sid) else { continue };
            let rem = &payload[*off..];
            if let Ok((written, _)) = conn.send_data_partial(sid, rem, true, out) {
                *off += written;
                if *off >= payload.len() {
                    pending.remove(&sid);
                }
            }
        }
    }
    fn send_h2_ok_response(conn: &mut H2Connection, stream_id: u32, payload: Vec<u8>, pending: &mut HashMap<u32, (Vec<u8>, usize)>, out: &mut Vec<u8>) {
        if conn.send_response(stream_id, &[(b":status", b"200")], false, out).is_err() {
            return;
        }
        match conn.send_data_partial(stream_id, &payload, true, out) {
            Ok((written, _)) if written < payload.len() => {
                pending.insert(stream_id, (payload, written));
            }
            Err(_) if !payload.is_empty() => {
                pending.insert(stream_id, (payload, 0));
            }
            _ => {}
        }
    }
    fn serve_one_h2_tcp_connection(mut stream: TcpStream) {
        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
        let mut conn = H2Connection::new(H2Config::new());
        let mut out = Vec::new();
        let mut preface = [0u8; CLIENT_PREFACE.len()];
        if stream.read_exact(&mut preface).is_err() { return; }
        if let Err(e) = conn.feed_preface(&preface) {
            let _ = conn.send_goaway(0, e.error_code(), b"preface", &mut out);
            let _ = stream.write_all(&out);
            let _ = stream.shutdown(Shutdown::Write);
            return;
        }
        if conn.send_local_settings(&mut out).is_err() || stream.write_all(&out).is_err() { return; }
        let mut frame_buf = Vec::new();
        let mut bodies: HashMap<u32, Vec<u8>> = HashMap::new();
        let mut pending: HashMap<u32, (Vec<u8>, usize)> = HashMap::new();
        while read_h2_frame(&mut stream, &mut frame_buf).is_ok() {
            out.clear();
            match conn.feed_frame(&frame_buf) {
                Ok((H2Event::Settings { ack: false }, _)) => {
                    let _ = conn.send_settings_ack(&mut out);
                    flush_pending_h2_responses(&mut conn, &mut pending, &mut out);
                }
                Ok((H2Event::WindowUpdate { .. }, _)) => {
                    flush_pending_h2_responses(&mut conn, &mut pending, &mut out);
                }
                Ok((H2Event::Ping { ack: false, opaque_data }, _)) => { let _ = conn.send_ping(opaque_data, true, &mut out); }
                Ok((H2Event::RequestHeaders { stream_id, end_stream, .. }, _)) => {
                    bodies.insert(stream_id, Vec::new());
                    if end_stream {
                        bodies.remove(&stream_id);
                        send_h2_ok_response(&mut conn, stream_id, b"ok".to_vec(), &mut pending, &mut out);
                    }
                }
                Ok((H2Event::Data { stream_id, data, end_stream }, _)) => {
                    if let Some(b) = bodies.get_mut(&stream_id) { b.extend_from_slice(data); }
                    if end_stream {
                        let payload = bodies.remove(&stream_id).unwrap_or_default();
                        let resp_body = if payload.is_empty() { b"ok".to_vec() } else { payload };
                        send_h2_ok_response(&mut conn, stream_id, resp_body, &mut pending, &mut out);
                    }
                }
                Ok((H2Event::Trailers { stream_id }, _)) => {
                    let payload = bodies.remove(&stream_id).unwrap_or_default();
                    let resp_body = if payload.is_empty() { b"ok".to_vec() } else { payload };
                    send_h2_ok_response(&mut conn, stream_id, resp_body, &mut pending, &mut out);
                }
                Ok((H2Event::RstStream { stream_id, .. }, _)) => {
                    bodies.remove(&stream_id);
                    pending.remove(&stream_id);
                }
                Ok((H2Event::GoAway { .. }, _)) => {}
                Ok(_) => {}
                Err(e) => {
                    if e.is_stream_error() {
                        if let Some(ctx) = conn.take_last_stream_error() {
                            bodies.remove(&ctx.stream_id);
                            pending.remove(&ctx.stream_id);
                            let _ = conn.send_rst_stream(ctx.stream_id, ctx.error_code, &mut out);
                        }
                    } else {
                        let _ = conn.send_goaway(0, e.error_code(), b"proto", &mut out);
                        let _ = stream.write_all(&out);
                        let _ = stream.shutdown(Shutdown::Write);
                        break;
                    }
                }
            }
            if !out.is_empty() && stream.write_all(&out).is_err() { break; }
        }
    }
    fn run_h2_tcp_server(addr: &str) -> Result<(), String> {
        let listener = TcpListener::bind(addr).map_err(|e| format!("bind {addr}: {e}"))?;
        eprintln!("[proto_harness] h2c listening on {}", listener.local_addr().map_err(|e| e.to_string())?);
        for incoming in listener.incoming() {
            let stream = incoming.map_err(|e| format!("accept error: {e}"))?;
            thread::spawn(move || serve_one_h2_tcp_connection(stream));
        }
        Ok(())
    }
    fn run_h2spec_against_loopback(h2spec_bin: &str) -> Result<(), String> {
        let listener = TcpListener::bind("127.0.0.1:0").map_err(|e| format!("bind h2spec loopback: {e}"))?;
        listener.set_nonblocking(true).map_err(|e| format!("set_nonblocking: {e}"))?;
        let addr = listener.local_addr().map_err(|e| e.to_string())?;
        let stop = Arc::new(AtomicBool::new(false));
        let stop_srv = Arc::clone(&stop);
        let srv = thread::spawn(move || {
            while !stop_srv.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        thread::spawn(move || serve_one_h2_tcp_connection(stream));
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(2));
                    }
                    Err(_) => break,
                }
            }
        });
        let output = Command::new(h2spec_bin)
            .args(["-h", "127.0.0.1", "-p", &addr.port().to_string(), "--timeout", "1"])
            .output()
            .map_err(|e| format!("failed to execute '{h2spec_bin}': {e}"))?;
        stop.store(true, Ordering::Relaxed);
        let _ = srv.join();
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        print!("{stdout}");
        if !stderr.is_empty() {
            eprint!("{stderr}");
        }
        let summary_line = stdout.lines().rev().find(|l| l.contains("tests,") && l.contains("passed")).unwrap_or("h2spec finished");
        println!("proto_harness: h2spec ({h2spec_bin}) -> {summary_line}");
        if output.status.success() {
            Ok(())
        } else {
            Err(format!("h2spec exited with {} ({summary_line})", output.status))
        }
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
            "--h2-tcp-server" => run_res(run_h2_tcp_server(args.get(1).map(String::as_str).unwrap_or("127.0.0.1:18082"))),
            "--run-h2spec" => {
                let default_bin = std::env::var("MH_CORPORA_DIR").map(|d| format!("{d}/bin/h2spec")).unwrap_or_else(|_| "/tmp/mh_official_corpora/bin/h2spec".to_string());
                let bin = args.get(1).map(String::as_str).unwrap_or(default_bin.as_str());
                run_res(run_h2spec_against_loopback(bin))
            }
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
