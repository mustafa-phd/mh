use bench::items;

items! {
    use std::{
        fs,
        io::Read,
        net::{TcpListener, UdpSocket},
        path::{Path, PathBuf},
        process::ExitCode,
        sync::{
            atomic::{AtomicBool, Ordering},
            Arc,
        },
        time::Duration,
    };
    use bench::{
        httpbin_mh,
        loopback::{h1_exchange, handle_h1_bytes, serve_h1_conn, serve_h2_conn, verify_h1_loopback_suite, verify_h2c_loopback_roundtrip, verify_h3_wt_udp_loopback, HttpbinLoopback},
        split_flag,
    };
    use marbhttp_body_secure::{decode_secure_chunked_with, SecureBodyConfig};
    use marbhttp_h2::{parse_frame, Frame, HeaderBlockScratch, HpackDecoder, HpackEncoder, MIN_MAX_FRAME_SIZE};
    use marbhttp_h3::{decode_varint, encode_h3_frame, encode_varint, parse_h3_frame, H3Frame, QpackDecoder, QpackEncoder, QpackScratch};
    use marbhttp_header_secure::uri::parse_target_bytes;
    const SEED_HDRS: &[(&[u8], &[u8])] = &[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/"), (b":authority", b"example.com")];
    const USAGE: &str = "Usage: proto_harness [OPTIONS]\n\nLightweight stdin, loopback TCP (HTTP/1.1 + h2c + httpbin_mh), live UDP/QUIC+TLS HTTP/3, qlog/qvis trace, and ABNF seed-corpus harness\nfor external coverage-guided, grammar-aware, stateful, and QUIC/H3 fuzzers.\n\nOptions:\n  --self-test                  Run deterministic in-memory + loopback TCP (H1 + h2c + httpbin_mh) + UDP/QUIC+TLS H3 + qlog verification.\n  --stdin <mode>               Read raw bytes from stdin and parse (h1|h2|h3|uri|range|chunked).\n  --tcp-server <addr>          Run loopback HTTP/1.1 stateful TCP server on <addr> (e.g. 127.0.0.1:18080).\n  --h2-tcp-server <addr>       Run loopback HTTP/2 (h2c) TCP server on <addr> (e.g. 127.0.0.1:18082).\n  --h3-udp-server <addr>       Run live UDP HTTP/3 frame/QPACK server on <addr> (e.g. 127.0.0.1:18083).\n  --h3-quic-server <addr>      Run real QUIC+TLS 1.3 HTTP/3 server (quinn) on <addr> (e.g. 127.0.0.1:18443; requires --features h3-quic).\n  --httpbin-server <addr>      Run live httpbin_mh HTTP/1.1 oracle server on <addr> (e.g. 127.0.0.1:18084).\n  --emit-qlog <path>           Emit a qlog JSON-SEQ trace (compatible with qvis) for an H3/QUIC session.\n  --dump-grammar-seeds <dir>   Export RFC/ABNF seed files into <dir> for external fuzzers.\n  -h, --help                   Show this help message and exit.";

    fn handle_stdin_mode(mode: &str, data: &[u8]) -> Result<usize, &'static str> {
        match mode {
            "h1" => handle_h1_bytes(data),
            "h2" => { let (f, c) = parse_frame(data, MIN_MAX_FRAME_SIZE).map_err(|_| "bad_h2_frame")?; if let Frame::Headers { header_block, .. } = f { let (mut d, mut s) = (HpackDecoder::default(), HeaderBlockScratch::new()); d.decode_into(header_block, &mut s, 65_536).map_err(|_| "bad_hpack")?; return Ok(s.len()); } Ok(c) }
            "h3" => { let (f, c) = parse_h3_frame(data, 65_536).map_err(|_| "bad_h3_frame")?; if let H3Frame::Headers { encoded_field_section } = f { let (mut d, mut s) = (QpackDecoder::new(4096, 100), QpackScratch::new()); d.decode_field_section(encoded_field_section, &mut s, 65_536).map_err(|_| "bad_qpack")?; return Ok(s.len()); } Ok(c) }
            "uri" => parse_target_bytes(data).map(|_| data.len()).map_err(|_| "bad_uri"),
            "range" => marbhttp_header::range::parse_byte_ranges_into(data, &mut [marbhttp_header::range::ByteRangeSpec::From(0); 16]).map_err(|_| "bad_range"),
            "chunked" => { let mut n = 0; decode_secure_chunked_with(data, &SecureBodyConfig::default(), |c| n += c.len()).map_err(|_| "bad_chunked")?; Ok(n) }
            _ => Err("unknown_mode"),
        }
    }
    const H2_GET_BODY: &[u8] = b"ok-marbhttp-h2";
    const H3_GET_BODY: &[u8] = b"ok-marbhttp-h3";
    fn serve_listener(l: TcpListener, tag: &str, handle: fn(std::net::TcpStream)) -> Result<(), String> { eprintln!("[proto_harness] {tag} listening on {}", l.local_addr().map_err(|e| e.to_string())?); for inc in l.incoming() { let stream = inc.map_err(|e| format!("accept error: {e}"))?; std::thread::spawn(move || handle(stream)); } Ok(()) }
    fn run_server(addr: &str, tag: &str, handle: fn(std::net::TcpStream)) -> Result<(), String> { serve_listener(TcpListener::bind(addr).map_err(|e| format!("bind {addr}: {e}"))?, tag, handle) }
    fn handle_h3_udp_datagram(pkt: &[u8], out: &mut Vec<u8>) {
        out.clear();
        let (mut pos, mut saw_headers, mut valid) = (0usize, false, !pkt.is_empty());
        let (mut dec, mut sc) = (QpackDecoder::new(4096, 100), QpackScratch::new());
        while pos < pkt.len() {
            match parse_h3_frame(&pkt[pos..], 65_536) {
                Ok((H3Frame::Headers { encoded_field_section }, consumed)) => {
                    sc.clear();
                    if dec.decode_field_section(encoded_field_section, &mut sc, 65_536).is_err() {
                        valid = false;
                        break;
                    }
                    let (mut has_method, mut has_path) = (false, false);
                    for (n, v) in sc.iter() {
                        if n == b":method" && !v.is_empty() { has_method = true; }
                        if n == b":path" && !v.is_empty() { has_path = true; }
                    }
                    if !has_method || !has_path {
                        valid = false;
                        break;
                    }
                    saw_headers = true;
                    pos += consumed;
                }
                Ok((_, consumed)) => {
                    pos += consumed;
                }
                Err(_) => {
                    valid = false;
                    break;
                }
            }
        }
        if valid && saw_headers {
            let mut hdr_blk = Vec::new();
            let resp_hdrs: [(&[u8], &[u8]); 3] = [(b":status", b"200"), (b"server", b"marbhttp-h3"), (b"content-type", b"text/plain")];
            QpackEncoder::new(0, false).encode_field_section(&resp_hdrs, &mut hdr_blk, None);
            let _ = encode_h3_frame(&H3Frame::Headers { encoded_field_section: &hdr_blk }, out);
            let _ = encode_h3_frame(&H3Frame::Data { payload: H3_GET_BODY }, out);
        } else {
            let _ = encode_h3_frame(&H3Frame::GoAway { id: 0 }, out);
        }
    }
    fn serve_h3_udp_socket(sock: UdpSocket, stop: Option<Arc<AtomicBool>>) -> Result<(), String> {
        if stop.is_some() {
            sock.set_read_timeout(Some(Duration::from_millis(20))).map_err(|e| e.to_string())?;
        }
        let (mut buf, mut resp) = ([0u8; 65_535], Vec::with_capacity(256));
        loop {
            if stop.as_ref().is_some_and(|s| s.load(Ordering::Relaxed)) {
                return Ok(());
            }
            match sock.recv_from(&mut buf) {
                Ok((n, peer)) => {
                    handle_h3_udp_datagram(&buf[..n], &mut resp);
                    let _ = sock.send_to(&resp, peer);
                }
                Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut | std::io::ErrorKind::Interrupted) => continue,
                Err(e) => return Err(format!("h3 udp recv_from: {e}")),
            }
        }
    }
    fn run_h3_udp_server(addr: &str) -> Result<(), String> {
        let sock = UdpSocket::bind(addr).map_err(|e| format!("bind udp {addr}: {e}"))?;
        eprintln!("[proto_harness] h3-udp listening on {}", sock.local_addr().map_err(|e| e.to_string())?);
        serve_h3_udp_socket(sock, None)
    }
    fn run_httpbin_server(addr: &str) -> Result<(), String> {
        let l = TcpListener::bind(addr).map_err(|e| format!("bind httpbin {addr}: {e}"))?;
        eprintln!("[proto_harness] httpbin_mh listening on {}", l.local_addr().map_err(|e| e.to_string())?);
        httpbin_mh::serve_listener(l, None).map_err(|e| format!("httpbin_mh server error: {e}"))
    }
    fn verify_h3_udp_loopback() -> Result<(), String> {
        let srv = UdpSocket::bind("127.0.0.1:0").map_err(|e| format!("h3 udp bind: {e}"))?;
        let addr = srv.local_addr().map_err(|e| e.to_string())?;
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let handle = std::thread::spawn(move || serve_h3_udp_socket(srv, Some(stop_bg)));
        let cli = UdpSocket::bind("127.0.0.1:0").map_err(|e| format!("h3 udp client bind: {e}"))?;
        cli.set_read_timeout(Some(Duration::from_secs(2))).map_err(|e| e.to_string())?;
        // 1. Valid H3 HEADERS + DATA datagram -> expect HEADERS(:status=200) + DATA(ok-marbhttp-h3)
        let (mut hdr_blk, mut req) = (Vec::new(), Vec::new());
        QpackEncoder::new(0, false).encode_field_section(SEED_HDRS, &mut hdr_blk, None);
        encode_h3_frame(&H3Frame::Headers { encoded_field_section: &hdr_blk }, &mut req).map_err(|e| format!("encode h3 req headers: {e:?}"))?;
        encode_h3_frame(&H3Frame::Data { payload: b"ping" }, &mut req).map_err(|e| format!("encode h3 req data: {e:?}"))?;
        cli.send_to(&req, addr).map_err(|e| format!("h3 udp send valid: {e}"))?;
        let mut rbuf = [0u8; 2048];
        let (rn, _) = cli.recv_from(&mut rbuf).map_err(|e| format!("h3 udp recv valid: {e}"))?;
        let (f1, c1) = parse_h3_frame(&rbuf[..rn], 65_536).map_err(|e| format!("parse h3 resp headers: {e:?}"))?;
        let H3Frame::Headers { encoded_field_section } = f1 else { return Err("expected H3 HEADERS response".into()); };
        let (mut qdec, mut qsc) = (QpackDecoder::new(4096, 100), QpackScratch::new());
        qdec.decode_field_section(encoded_field_section, &mut qsc, 65_536).map_err(|e| format!("decode h3 resp qpack: {e:?}"))?;
        if !qsc.iter().any(|(n, v)| n == b":status" && v == b"200") {
            return Err("expected :status 200 in H3 UDP response".into());
        }
        let (f2, _) = parse_h3_frame(&rbuf[c1..rn], 65_536).map_err(|e| format!("parse h3 resp data: {e:?}"))?;
        if !matches!(f2, H3Frame::Data { payload } if payload == H3_GET_BODY) {
            return Err("expected H3 DATA body in H3 UDP response".into());
        }
        // 2. Malformed H3 frame (truncated length) -> expect GOAWAY
        cli.send_to(&[0x01, 0x3f], addr).map_err(|e| format!("h3 udp send malformed: {e}"))?;
        let (mn, _) = cli.recv_from(&mut rbuf).map_err(|e| format!("h3 udp recv malformed: {e}"))?;
        let (mf, _) = parse_h3_frame(&rbuf[..mn], 65_536).map_err(|e| format!("parse h3 goaway: {e:?}"))?;
        if !matches!(mf, H3Frame::GoAway { id: 0 }) {
            return Err("expected H3 GOAWAY for malformed UDP datagram".into());
        }
        stop.store(true, Ordering::Relaxed);
        handle.join().map_err(|_| "h3 udp thread panicked".to_string())??;
        Ok(())
    }
    fn verify_httpbin_loopback() -> Result<(), String> {
        let srv = HttpbinLoopback::spawn()?;
        let addr = srv.addr;
        let r1 = h1_exchange(addr, b"GET /get?probe=1 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")?;
        let r1s = String::from_utf8_lossy(&r1);
        if !r1s.starts_with("HTTP/1.1 200 ") || !r1s.contains("\"probe\": \"1\"") {
            return Err(format!("httpbin /get mismatch: {r1s}"));
        }
        let r2 = h1_exchange(addr, b"GET /status/204 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")?;
        if !r2.starts_with(b"HTTP/1.1 204 ") {
            return Err("httpbin /status/204 did not return 204".into());
        }
        let r3 = h1_exchange(addr, b"GET /gzip HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")?;
        let sep = r3.windows(4).position(|w| w == b"\r\n\r\n").ok_or("httpbin /gzip missing header terminator")?;
        let r3h = String::from_utf8_lossy(&r3[..sep]).to_ascii_lowercase();
        let r3b = &r3[sep + 4..];
        if !r3h.starts_with("http/1.1 200 ") || !r3h.contains("content-encoding: gzip") || r3b.len() < 2 || r3b[0] != 0x1f || r3b[1] != 0x8b {
            return Err("httpbin /gzip did not return valid gzip response".into());
        }
        let r4 = h1_exchange(addr, b"POST /anything HTTP/1.1\r\nHost: localhost\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n0\r\n\r\n")?;
        if !r4.starts_with(b"HTTP/1.1 400 ") {
            return Err("httpbin did not reject CL+TE smuggling probe with 400".into());
        }
        srv.stop()
    }
    fn emit_qlog_trace(path: &Path) -> Result<usize, String> {
        if let Some(p) = path.parent().filter(|p| !p.as_os_str().is_empty()) { fs::create_dir_all(p).map_err(|e| format!("create_dir_all: {e}"))?; }
        let (mut vb, mut blk, mut dec, mut sc) = ([0u8; 8], Vec::new(), QpackDecoder::new(0, 0), QpackScratch::new());
        let vlen = encode_varint(15293, &mut vb).map_err(|e| format!("encode_varint: {e:?}"))?;
        let (vdec, vcons) = decode_varint(&vb[..vlen]).map_err(|e| format!("decode_varint: {e:?}"))?; assert_eq!((vdec, vcons), (15293, 2));
        QpackEncoder::new(0, false).encode_field_section(SEED_HDRS, &mut blk, None); dec.decode_field_section(&blk, &mut sc, 65_536).map_err(|e| format!("qpack decode: {e:?}"))?; assert_eq!(sc.len(), 4);
        let qlog = format!("\x1e{{\"qlog_format\":\"JSON-SEQ\",\"qlog_version\":\"0.4\",\"title\":\"marbhttp-h3 verification trace\",\"trace\":{{\"vantage_point\":{{\"type\":\"server\"}},\"common_fields\":{{\"protocol_type\":[\"QUIC\",\"HTTP3\"]}}}}}}\n\x1e{{\"time\":0.0,\"name\":\"http:frame_parsed\",\"data\":{{\"stream_id\":0,\"frame\":{{\"frame_type\":\"headers\",\"headers_count\":{},\"encoded_bytes\":{}}}}}}}\n\x1e{{\"time\":0.1,\"name\":\"quic:varint_verified\",\"data\":{{\"value\":{vdec},\"wire_bytes\":{vcons}}}}}\n", sc.len(), blk.len());
        fs::write(path, qlog.as_bytes()).map_err(|e| format!("write qlog: {e}"))?; Ok(qlog.len())
    }
    fn dump_grammar_seeds(dir: &Path) -> Result<usize, String> {
        fs::create_dir_all(dir).map_err(|e| format!("create_dir_all: {e}"))?;
        let (mut h2_blk, mut h3_blk, mut h3_f) = (Vec::new(), Vec::new(), Vec::new());
        HpackEncoder::new(4096).encode_into(SEED_HDRS, &mut h2_blk); let mut h2_f = vec![0u8, 0, h2_blk.len() as u8, 0x01, 0x04, 0, 0, 0, 1]; h2_f.extend_from_slice(&h2_blk);
        QpackEncoder::new(0, false).encode_field_section(SEED_HDRS, &mut h3_blk, None); encode_h3_frame(&H3Frame::Headers { encoded_field_section: &h3_blk }, &mut h3_f).map_err(|e| format!("encode_h3_frame: {e:?}"))?;
        let seeds: [(&str, &[u8]); 8] = [("h1_valid.bin", b"GET /v1/items?a=1 HTTP/1.1\r\nHost: example.com\r\nConnection: keep-alive\r\n\r\n"), ("h1_smug_cl_te.bin", b"POST / HTTP/1.1\r\nHost: example.com\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n"), ("h1_smug_h2c.bin", b"GET / HTTP/1.1\r\nHost: example.com\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABkAAQCAAAAAAIAAAAA\r\n\r\n"), ("chunked_valid.bin", b"4;ext=1\r\nWiki\r\n0\r\nX-Sig: ok\r\n\r\n"), ("uri_ipv6.bin", b"https://[2001:db8::1]:8443/v1/items?a=1&b=2"), ("range_multi.bin", b"bytes=0-499, 500-999, -200"), ("h2_headers_frame.bin", &h2_f), ("h3_headers_frame.bin", &h3_f)];
        for (n, b) in seeds { fs::write(dir.join(n), b).map_err(|e| format!("write {n}: {e}"))?; } Ok(seeds.len())
    }
    fn verify_h1_qpack_wire_diff() -> Result<(), String> {
        let h1_valid = b"GET /diff/oracle?x=1 HTTP/1.1\r\nHost: oracle.example\r\nAccept: application/json\r\n\r\n";
        let mut mh_req = marbhttp_header::span::Request::default();
        let mh_ok = matches!(marbhttp_header::span::parse_request_secure_default(h1_valid, &mut mh_req), Ok(marbhttp_header::span::SecureStatus::Complete(_)));
        let mut hp_hdrs = [httparse::EMPTY_HEADER; 32];
        let mut hp_req = httparse::Request::new(&mut hp_hdrs);
        let hp_ok = matches!(hp_req.parse(h1_valid), Ok(httparse::Status::Complete(_)));
        let mut ntex_req = ntex_httparse::Request::default();
        let ntex_ok = matches!(ntex_req.parse(h1_valid), Ok(ntex_httparse::Status::Complete(_)));
        if !(mh_ok && hp_ok && ntex_ok) {
            return Err("H1 wire diff oracle failed on valid request".into());
        }
        let mut qenc = QpackEncoder::new(4096, true);
        let (mut enc_stream, mut field_sec) = (Vec::new(), Vec::new());
        qenc.encode_field_section(
            &[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/diff"), (b":authority", b"oracle.example"), (b"x-wire-diff", b"marbhttp-qpack")],
            &mut field_sec,
            Some(&mut enc_stream),
        );
        let mut qdec = QpackDecoder::new(4096, 16);
        let mut qsc = QpackScratch::new();
        qdec.feed_encoder_stream(&enc_stream).map_err(|e| format!("qpack encoder stream: {e:?}"))?;
        qdec.decode_field_section(&field_sec, &mut qsc, 65_536).map_err(|e| format!("qpack decode: {e:?}"))?;
        if !qsc.iter().any(|(n, v)| n == b"x-wire-diff" && v == b"marbhttp-qpack") {
            return Err("QPACK dynamic wire diff mismatch".into());
        }
        Ok(())
    }
    fn run_self_test() -> Result<(), String> {
        assert!(handle_stdin_mode("h1", b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n").is_ok() && handle_stdin_mode("h1", b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n").is_err() && handle_stdin_mode("uri", b"https://api.example.com:8443/v1?x=1").is_ok() && handle_stdin_mode("uri", b"http://evil.com\\@good.com/").is_err());
        assert_eq!((handle_stdin_mode("range", b"bytes=0-499, 500-999"), handle_stdin_mode("chunked", b"4\r\nWiki\r\n0\r\n\r\n")), (Ok(2), Ok(4)));
        verify_h1_loopback_suite()?;
        verify_h2c_loopback_roundtrip(*b"mh2probe", b"/health", b"ok", b"proto", b"loopback-h2c-payload")?;
        verify_h3_udp_loopback()?;
        verify_h3_wt_udp_loopback()?;
        verify_httpbin_loopback()?;
        verify_h1_qpack_wire_diff()?;
        #[cfg(feature = "h3-quic")]
        h3_quic::verify_h3_quic_loopback()?;
        let tmp = std::env::temp_dir().join(format!("marbhttp_proto_harness_{}", std::process::id())); let _ = fs::remove_dir_all(&tmp);
        let seeds = dump_grammar_seeds(&tmp.join("seeds"))?;
        assert_eq!((handle_stdin_mode("h2", &fs::read(tmp.join("seeds/h2_headers_frame.bin")).map_err(|e| e.to_string())?), handle_stdin_mode("h3", &fs::read(tmp.join("seeds/h3_headers_frame.bin")).map_err(|e| e.to_string())?)), (Ok(4), Ok(4)));
        let qlog_bytes = emit_qlog_trace(&tmp.join("trace.sqlog"))?; assert!(qlog_bytes > 100); let _ = fs::remove_dir_all(&tmp);
        let h3_quic_tag = if cfg!(feature = "h3-quic") { ", loopback_h3_quic=2/2" } else { "" };
        println!("proto_harness: PASS (stdin=6 modes, loopback_h1=4/4, loopback_h2c=4/4, loopback_h3_udp=2/2, loopback_h3_wt_udp=10/10{h3_quic_tag}, loopback_httpbin=4/4, wire_diff=h1+qpack, grammar_seeds={seeds}, qlog_bytes={qlog_bytes})"); Ok(())
    }
    #[derive(Debug, Clone, PartialEq, Eq)] enum ProtoCmd { Help, SelfTest, Stdin(String), TcpServer(String), H2TcpServer(String), H3UdpServer(String), H3QuicServer(String), HttpbinServer(String), EmitQlog(PathBuf), DumpGrammarSeeds(PathBuf) }
    fn parse_cli_args<I: IntoIterator<Item = S>, S: AsRef<str>>(args: I) -> Result<ProtoCmd, String> {
        let args: Vec<String> = args.into_iter().map(|s| s.as_ref().to_string()).collect();
        if args.is_empty() { return Ok(ProtoCmd::Help); }
        let ((fl, inl), no_extra) = (split_flag(&args[0]), |n: usize| args.get(n).map_or(Ok(()), |e| Err(format!("unexpected trailing argument '{e}'"))));
        let req_val = |flag: &str, desc: &str| -> Result<String, String> {
            let (v, n) = match inl { Some(v) => (v, 1), None => (args.get(1).map(String::as_str).ok_or_else(|| format!("{flag} requires {desc}"))?, 2) };
            if v.is_empty() { return Err(format!("{flag} value cannot be empty")); } no_extra(n)?; Ok(v.to_string())
        };
        let opt_addr = |flag: &str, def: &str| -> Result<String, String> { match inl { Some("") => Err(format!("{flag} address cannot be empty")), Some(v) => { no_extra(1)?; Ok(v.to_string()) } None => match args.get(1).map(String::as_str) { None => Ok(def.to_string()), Some(v) if v.is_empty() || v.starts_with('-') => Err(format!("unexpected argument '{v}'")), Some(v) => { no_extra(2)?; Ok(v.to_string()) } } } };
        match fl {
            "-h" | "--help" if inl.is_none() => { no_extra(1)?; Ok(ProtoCmd::Help) }
            "--self-test" if inl.is_none() => { no_extra(1)?; Ok(ProtoCmd::SelfTest) }
            "--stdin" => { let m = req_val("--stdin", "a mode (h1|h2|h3|uri|range|chunked)")?; if !matches!(m.as_str(), "h1" | "h2" | "h3" | "uri" | "range" | "chunked") { return Err(format!("unknown --stdin mode '{m}'")); } Ok(ProtoCmd::Stdin(m)) }
            "--tcp-server" => Ok(ProtoCmd::TcpServer(opt_addr("--tcp-server", "127.0.0.1:18080")?)),
            "--h2-tcp-server" => Ok(ProtoCmd::H2TcpServer(opt_addr("--h2-tcp-server", "127.0.0.1:18082")?)),
            "--h3-udp-server" => Ok(ProtoCmd::H3UdpServer(opt_addr("--h3-udp-server", "127.0.0.1:18083")?)),
            "--h3-quic-server" => Ok(ProtoCmd::H3QuicServer(opt_addr("--h3-quic-server", "127.0.0.1:18443")?)),
            "--httpbin-server" => Ok(ProtoCmd::HttpbinServer(opt_addr("--httpbin-server", "127.0.0.1:18084")?)),
            "--emit-qlog" => Ok(ProtoCmd::EmitQlog(PathBuf::from(req_val("--emit-qlog", "an output path")?))),
            "--dump-grammar-seeds" => Ok(ProtoCmd::DumpGrammarSeeds(PathBuf::from(req_val("--dump-grammar-seeds", "an output directory")?))),
            _ => Err(format!("unknown argument '{}'", args[0])),
        }
    }
    fn run_stdin_bytes(mode: &str, buf: &[u8]) -> ExitCode { match handle_stdin_mode(mode, buf) { Ok(_) => ExitCode::SUCCESS, Err("unknown_mode") => { eprintln!("error: unknown stdin mode '{mode}'"); ExitCode::from(2) } Err(r) => { eprintln!("proto_harness: stdin {mode} invalid: {r}"); ExitCode::FAILURE } } }
    fn run_res(res: Result<(), String>) -> ExitCode { match res { Ok(()) => ExitCode::SUCCESS, Err(e) => { eprintln!("proto_harness: {e}"); ExitCode::FAILURE } } }
    fn main() -> ExitCode {
        let cmd = match parse_cli_args(std::env::args().skip(1)) { Ok(c) => c, Err(e) => { eprintln!("error: {e}"); return ExitCode::from(2); } };
        match cmd {
            ProtoCmd::Help => { println!("{USAGE}"); ExitCode::SUCCESS }
            ProtoCmd::SelfTest => run_res(run_self_test().map_err(|e| format!("FAIL: {e}"))),
            ProtoCmd::Stdin(m) => { let mut b = Vec::new(); if std::io::stdin().read_to_end(&mut b).is_err() { return ExitCode::FAILURE; } run_stdin_bytes(&m, &b) }
            ProtoCmd::TcpServer(a) => run_res(run_server(&a, "h1", serve_h1_conn)),
            ProtoCmd::H2TcpServer(a) => run_res(run_server(&a, "h2c", |s| serve_h2_conn(s, H2_GET_BODY, b"proto"))),
            ProtoCmd::H3UdpServer(a) => run_res(run_h3_udp_server(&a)),
            ProtoCmd::H3QuicServer(a) => run_res(h3_quic::run_h3_quic_server(&a)),
            ProtoCmd::HttpbinServer(a) => run_res(run_httpbin_server(&a)),
            ProtoCmd::EmitQlog(p) => run_res(emit_qlog_trace(&p).map(|n| println!("proto_harness: wrote qlog JSON-SEQ ({n} bytes) to {}", p.display()))),
            ProtoCmd::DumpGrammarSeeds(d) => run_res(dump_grammar_seeds(&d).map(|n| println!("proto_harness: wrote {n} grammar seed files to {}", d.display()))),
        }
    }
}

#[cfg(feature = "h3-quic")]
mod h3_quic {
    use super::H3_GET_BODY;
    use marbhttp_h3::{H3Config, QuinnH3BidiStream, QuinnH3Connection, QuinnH3StreamFrame};
    use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
    use quinn::rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
    use quinn::rustls::crypto::{CryptoProvider, GetRandomFailed, KeyProvider, SecureRandom, WebPkiSupportedAlgorithms};
    use quinn::rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
    use quinn::rustls::sign::SigningKey;
    use quinn::rustls::{DigitallySignedStruct, Error as RustlsError, SignatureScheme};
    use quinn::{ClientConfig, Endpoint, ServerConfig};
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher, Hasher};
    use std::net::SocketAddr;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::Arc;
    use std::time::Duration;

    const TEST_CERT_B64: &str = concat!(
        "MIIBgjCCASmgAwIBAgIUYaLh6RLDI4oRGSVIzhW9NM2V8PgwCgYIKoZIzj0EAwIw",
        "FjEUMBIGA1UEAwwLZXhhbXBsZS5jb20wIBcNMjYxMjI2MDMxOTQyWhgPMjEyNjEy",
        "MDIwMzE5NDJaMBYxFDASBgNVBAMMC2V4YW1wbGUuY29tMFkwEwYHKoZIzj0CAQYI",
        "KoZIzj0DAQcDQgAEszb9UyjAvp18Jn005tOBaLXREtJoJ1xV8uJ6YyrEUYhXpXLq",
        "x3yUYPSHBFTFMwOxDz9ICV/0rprET1/VYxQFtaNTMFEwHQYDVR0OBBYEFEbqGiHQ",
        "My7dLQXvmmDY8mKKjf9WMB8GA1UdIwQYMBaAFEbqGiHQMy7dLQXvmmDY8mKKjf9W",
        "MA8GA1UdEwEB/wQFMAMBAf8wCgYIKoZIzj0EAwIDRwAwRAIgQh4UYrRqL0nTW0dZ",
        "j4kLX3Hgomn1hHsxPJCC4DpFgBkCIDo+ruCeC6ylYJFE8ZoX2KayyL48yWroY/65",
        "jxx1eK6n"
    );

    const TEST_KEY_B64: &str =
        concat!("MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQg6r7HVPuKgxlzkTQH", "GBzoBrwFp3QT/y8ldnHhfKPLKMShRANCAASzNv1TKMC+nXwmfTTm04FotdES0mgn", "XFXy4npjKsRRiFelcurHfJRg9IcEVMUzA7EPP0gJX/SumsRPX9VjFAW1");

    fn decode_b64(input: &str) -> Result<Vec<u8>, String> {
        let mut out = Vec::with_capacity(input.len() * 3 / 4);
        let (mut buf, mut bits) = (0u32, 0u8);
        for b in input.bytes() {
            let val = match b {
                b'A'..=b'Z' => b - b'A',
                b'a'..=b'z' => b - b'a' + 26,
                b'0'..=b'9' => b - b'0' + 52,
                b'+' => 62,
                b'/' => 63,
                b'=' | b'\n' | b'\r' | b' ' => continue,
                other => return Err(format!("unexpected base64 byte {other}")),
            };
            buf = (buf << 6) | u32::from(val);
            bits += 6;
            if bits >= 8 {
                bits -= 8;
                out.push((buf >> bits) as u8);
            }
        }
        Ok(out)
    }

    #[derive(Debug)]
    struct HarnessRingProvider;

    impl SecureRandom for HarnessRingProvider {
        fn fill(&self, buf: &mut [u8]) -> Result<(), GetRandomFailed> {
            static COUNTER: AtomicU64 = AtomicU64::new(1);
            for chunk in buf.chunks_mut(8) {
                let mut h = RandomState::new().build_hasher();
                h.write_u64(COUNTER.fetch_add(1, Ordering::Relaxed));
                let bytes = h.finish().to_ne_bytes();
                chunk.copy_from_slice(&bytes[..chunk.len()]);
            }
            Ok(())
        }
    }

    impl KeyProvider for HarnessRingProvider {
        fn load_private_key(&self, key_der: PrivateKeyDer<'static>) -> Result<Arc<dyn SigningKey>, RustlsError> {
            quinn::rustls::crypto::ring::sign::any_supported_type(&key_der)
        }
    }

    fn crypto_provider() -> Arc<CryptoProvider> {
        Arc::new(CryptoProvider {
            cipher_suites: quinn::rustls::crypto::ring::DEFAULT_CIPHER_SUITES.to_vec(),
            kx_groups: quinn::rustls::crypto::ring::DEFAULT_KX_GROUPS.to_vec(),
            signature_verification_algorithms: WebPkiSupportedAlgorithms { all: &[], mapping: &[] },
            secure_random: &HarnessRingProvider,
            key_provider: &HarnessRingProvider,
        })
    }

    #[derive(Debug)]
    struct PinnedCertVerifier {
        expected: Vec<u8>,
    }

    impl ServerCertVerifier for PinnedCertVerifier {
        fn verify_server_cert(
            &self, end_entity: &CertificateDer<'_>, _intermediates: &[CertificateDer<'_>], _server_name: &ServerName<'_>, _ocsp_response: &[u8], _now: UnixTime,
        ) -> Result<ServerCertVerified, RustlsError> {
            if end_entity.as_ref() == self.expected.as_slice() {
                Ok(ServerCertVerified::assertion())
            } else {
                Err(RustlsError::InvalidCertificate(quinn::rustls::CertificateError::UnknownIssuer))
            }
        }

        fn verify_tls12_signature(&self, _message: &[u8], _cert: &CertificateDer<'_>, _dss: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, RustlsError> {
            Ok(HandshakeSignatureValid::assertion())
        }

        fn verify_tls13_signature(&self, _message: &[u8], _cert: &CertificateDer<'_>, _dss: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, RustlsError> {
            Ok(HandshakeSignatureValid::assertion())
        }

        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            vec![SignatureScheme::ECDSA_NISTP256_SHA256, SignatureScheme::ECDSA_NISTP384_SHA384, SignatureScheme::ED25519]
        }
    }

    fn build_server_config() -> Result<(ServerConfig, Vec<u8>), String> {
        let cert_der = decode_b64(TEST_CERT_B64)?;
        let key_der = decode_b64(TEST_KEY_B64)?;
        let mut tls_server = quinn::rustls::ServerConfig::builder_with_provider(crypto_provider())
            .with_protocol_versions(&[&quinn::rustls::version::TLS13])
            .map_err(|e| format!("tls13 server config: {e}"))?
            .with_no_client_auth()
            .with_single_cert(vec![CertificateDer::from(cert_der.clone())], PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_der)))
            .map_err(|e| format!("tls cert/key: {e}"))?;
        tls_server.alpn_protocols = vec![b"h3".to_vec()];
        let quic_srv = QuicServerConfig::try_from(tls_server).map_err(|e| format!("quic server config: {e}"))?;
        Ok((ServerConfig::with_crypto(Arc::new(quic_srv)), cert_der))
    }

    async fn handle_request_stream(mut stream: QuinnH3BidiStream) {
        let mut is_head = false;
        let mut saw_headers = false;
        let mut body = Vec::new();
        while let Ok(Some(frame)) = stream.recv_frame().await {
            match frame {
                QuinnH3StreamFrame::RequestHeaders(req) => {
                    saw_headers = true;
                    is_head = req.headers.iter().any(|(n, v)| n == b":method" && v == b"HEAD");
                }
                QuinnH3StreamFrame::Data { data, .. } => body.extend_from_slice(&data),
                _ => {}
            }
        }
        if !saw_headers {
            return;
        }
        let resp_body = if is_head {
            &[][..]
        } else if !body.is_empty() {
            &body[..]
        } else {
            H3_GET_BODY
        };
        let cl = resp_body.len().to_string();
        let resp_hdrs: [(&[u8], &[u8]); 4] = [(b":status", b"200"), (b"server", b"marbhttp-h3"), (b"content-type", b"text/plain"), (b"content-length", cl.as_bytes())];
        if resp_body.is_empty() {
            let _ = stream.send_response(&resp_hdrs, true).await;
        } else if stream.send_response(&resp_hdrs, false).await.is_ok() {
            let _ = stream.send_data(resp_body, true).await;
        }
    }

    async fn serve_h3_quic_conn(conn: quinn::Connection) {
        let Ok(h3) = QuinnH3Connection::new_server(conn, H3Config::new()) else {
            return;
        };
        if h3.open_control_streams().await.is_err() {
            return;
        }
        let uni_h3 = h3.clone();
        let uni_task = tokio::spawn(async move {
            let _ = uni_h3.drive_uni_streams().await;
        });
        while let Ok(stream) = h3.accept_request_stream().await {
            tokio::spawn(handle_request_stream(stream));
        }
        uni_task.abort();
    }

    pub fn run_h3_quic_server(addr: &str) -> Result<(), String> {
        let bind_addr: SocketAddr = addr.parse().map_err(|e| format!("invalid --h3-quic-server addr '{addr}': {e}"))?;
        let (server_cfg, _) = build_server_config()?;
        let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build().map_err(|e| format!("tokio runtime: {e}"))?;
        rt.block_on(async move {
            let endpoint = Endpoint::server(server_cfg, bind_addr).map_err(|e| format!("bind quic {bind_addr}: {e}"))?;
            let local = endpoint.local_addr().map_err(|e| e.to_string())?;
            eprintln!("[proto_harness] h3-quic (TLS 1.3 + ALPN h3) listening on {local}");
            while let Some(incoming) = endpoint.accept().await {
                tokio::spawn(async move {
                    if let Ok(conn) = incoming.await {
                        serve_h3_quic_conn(conn).await;
                    }
                });
            }
            Ok(())
        })
    }

    pub fn verify_h3_quic_loopback() -> Result<(), String> {
        let (server_cfg, cert_der) = build_server_config()?;
        let mut tls_client = quinn::rustls::ClientConfig::builder_with_provider(crypto_provider())
            .with_protocol_versions(&[&quinn::rustls::version::TLS13])
            .map_err(|e| format!("tls13 client config: {e}"))?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(PinnedCertVerifier { expected: cert_der }))
            .with_no_client_auth();
        tls_client.alpn_protocols = vec![b"h3".to_vec()];
        let client_cfg = ClientConfig::new(Arc::new(QuicClientConfig::try_from(tls_client).map_err(|e| format!("quic client config: {e}"))?));

        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().map_err(|e| format!("tokio runtime: {e}"))?;
        rt.block_on(async move {
            let bind_addr: SocketAddr = "127.0.0.1:0".parse().map_err(|e| format!("addr: {e}"))?;
            let server_ep = Endpoint::server(server_cfg, bind_addr).map_err(|e| format!("quic server bind: {e}"))?;
            let server_addr = server_ep.local_addr().map_err(|e| e.to_string())?;
            let server_task = tokio::spawn({
                let ep = server_ep.clone();
                async move {
                    if let Some(inc) = ep.accept().await
                        && let Ok(conn) = inc.await
                    {
                        serve_h3_quic_conn(conn).await;
                    }
                }
            });

            let mut client_ep = Endpoint::client(bind_addr).map_err(|e| format!("quic client bind: {e}"))?;
            client_ep.set_default_client_config(client_cfg);
            let raw_conn = tokio::time::timeout(Duration::from_secs(5), client_ep.connect(server_addr, "example.com").map_err(|e| format!("quic connect: {e}"))?)
                .await
                .map_err(|_| "quic connect timed out".to_string())?
                .map_err(|e| format!("quic handshake: {e}"))?;
            let client = QuinnH3Connection::new_client(raw_conn, H3Config::new()).map_err(|e| format!("h3 client: {e:?}"))?;
            client.open_control_streams().await.map_err(|e| format!("client control streams: {e:?}"))?;
            let cli_uni = {
                let c = client.clone();
                tokio::spawn(async move {
                    let _ = c.drive_uni_streams().await;
                })
            };

            // 1. Live QUIC+TLS HTTP/3 GET /
            let mut s1 = client.open_request_stream().await.map_err(|e| format!("open GET stream: {e:?}"))?;
            s1.send_request(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"example.com"), (b":path", b"/")], true).await.map_err(|e| format!("send GET: {e:?}"))?;
            let (mut got_200, mut body1) = (false, Vec::new());
            while let Some(frame) = tokio::time::timeout(Duration::from_secs(3), s1.recv_frame()).await.map_err(|_| "GET recv timeout".to_string())?.map_err(|e| format!("GET recv: {e:?}"))? {
                match frame {
                    QuinnH3StreamFrame::ResponseHeaders(resp) => got_200 = resp.status == 200,
                    QuinnH3StreamFrame::Data { data, .. } => body1.extend_from_slice(&data),
                    _ => {}
                }
            }
            if !got_200 || body1 != H3_GET_BODY {
                return Err(format!("H3 QUIC GET mismatch: status200={got_200} body={body1:?}"));
            }

            // 2. Live QUIC+TLS HTTP/3 POST /echo
            let mut s2 = client.open_request_stream().await.map_err(|e| format!("open POST stream: {e:?}"))?;
            s2.send_request(&[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"example.com"), (b":path", b"/echo")], false).await.map_err(|e| format!("send POST headers: {e:?}"))?;
            s2.send_data(b"quic-tls-echo", true).await.map_err(|e| format!("send POST body: {e:?}"))?;
            let (mut got_200_post, mut body2) = (false, Vec::new());
            while let Some(frame) = tokio::time::timeout(Duration::from_secs(3), s2.recv_frame()).await.map_err(|_| "POST recv timeout".to_string())?.map_err(|e| format!("POST recv: {e:?}"))? {
                match frame {
                    QuinnH3StreamFrame::ResponseHeaders(resp) => got_200_post = resp.status == 200,
                    QuinnH3StreamFrame::Data { data, .. } => body2.extend_from_slice(&data),
                    _ => {}
                }
            }
            if !got_200_post || body2 != b"quic-tls-echo" {
                return Err(format!("H3 QUIC POST mismatch: status200={got_200_post} body={body2:?}"));
            }

            client.close(marbhttp_h3::H3ErrorCode::NoError, b"done");
            cli_uni.abort();
            server_ep.close(0u32.into(), b"done");
            let _ = tokio::time::timeout(Duration::from_secs(2), server_task).await;
            Ok(())
        })
    }
}

#[cfg(not(feature = "h3-quic"))]
mod h3_quic {
    pub fn run_h3_quic_server(_addr: &str) -> Result<(), String> {
        Err("proto_harness was built without the 'h3-quic' feature; rebuild with: cargo run --release -p bench --features h3-quic --bin proto_harness -- --h3-quic-server <addr>".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    items! {
        #[test] fn proto_harness_self_test_passes() { run_self_test().unwrap(); }
        #[cfg(feature = "h3-quic")]
        #[test] fn proto_harness_h3_quic_loopback_passes() { h3_quic::verify_h3_quic_loopback().unwrap(); }
        #[test] fn proto_harness_cli_supports_inline_and_separate_flags() {
            for (a, e) in [(&[][..], ProtoCmd::Help), (&["-h"], ProtoCmd::Help), (&["--help"], ProtoCmd::Help), (&["--self-test"], ProtoCmd::SelfTest), (&["--stdin", "h1"], ProtoCmd::Stdin("h1".into())), (&["--stdin=h3"], ProtoCmd::Stdin("h3".into())), (&["--tcp-server"], ProtoCmd::TcpServer("127.0.0.1:18080".into())), (&["--tcp-server", "127.0.0.1:9000"], ProtoCmd::TcpServer("127.0.0.1:9000".into())), (&["--tcp-server=127.0.0.1:9001"], ProtoCmd::TcpServer("127.0.0.1:9001".into())), (&["--h2-tcp-server"], ProtoCmd::H2TcpServer("127.0.0.1:18082".into())), (&["--h2-tcp-server=127.0.0.1:9002"], ProtoCmd::H2TcpServer("127.0.0.1:9002".into())), (&["--h3-udp-server"], ProtoCmd::H3UdpServer("127.0.0.1:18083".into())), (&["--h3-udp-server=127.0.0.1:9003"], ProtoCmd::H3UdpServer("127.0.0.1:9003".into())), (&["--h3-quic-server"], ProtoCmd::H3QuicServer("127.0.0.1:18443".into())), (&["--h3-quic-server=127.0.0.1:9443"], ProtoCmd::H3QuicServer("127.0.0.1:9443".into())), (&["--httpbin-server"], ProtoCmd::HttpbinServer("127.0.0.1:18084".into())), (&["--httpbin-server=127.0.0.1:9004"], ProtoCmd::HttpbinServer("127.0.0.1:9004".into())), (&["--emit-qlog=/tmp/a.sqlog"], ProtoCmd::EmitQlog("/tmp/a.sqlog".into())), (&["--dump-grammar-seeds", "/tmp/seeds"], ProtoCmd::DumpGrammarSeeds("/tmp/seeds".into())), (&["--dump-grammar-seeds=/tmp/seeds"], ProtoCmd::DumpGrammarSeeds("/tmp/seeds".into()))] { assert_eq!(parse_cli_args(a.iter().copied()), Ok(e)); }
        }
        #[test] fn proto_harness_cli_rejects_unknown_and_trailing_flags() {
            for b in [&["--unknown"][..], &["--self-test", "--extra"], &["--self-test=1"], &["--help", "--extra"], &["--stdin"], &["--stdin="], &["--stdin=bogus"], &["--stdin", "h1", "--extra"], &["--stdin=h1", "extra"], &["--emit-qlog"], &["--emit-qlog="], &["--emit-qlog", "a.sqlog", "extra"], &["--dump-grammar-seeds"], &["--dump-grammar-seeds="], &["--dump-grammar-seeds=/tmp/s", "--extra"], &["--tcp-server="], &["--tcp-server", "--extra"], &["--h2-tcp-server="], &["--h2-tcp-server", "--extra"], &["--h3-udp-server="], &["--h3-udp-server", "--extra"], &["--h3-quic-server="], &["--h3-quic-server", "--extra"], &["--httpbin-server="], &["--httpbin-server", "--extra"]] { assert!(parse_cli_args(b.iter().copied()).is_err(), "{b:?}"); }
        }
        #[test] fn proto_harness_stdin_mode_returns_nonzero_on_invalid_input() {
            for &(m, b, e) in &[("h1", &b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"[..], ExitCode::SUCCESS), ("h1", b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n", ExitCode::FAILURE), ("uri", b"http://evil.com\\@good.com/", ExitCode::FAILURE), ("range", b"items=0-1", ExitCode::FAILURE), ("chunked", b"ZZ\r\n", ExitCode::FAILURE), ("bogus", b"", ExitCode::from(2))] { assert_eq!(run_stdin_bytes(m, b), e); }
        }
        #[test] fn proto_harness_h2_server_concurrent_and_negative_window() {
            use bench::loopback::{h2_connect_and_handshake, h2_connect_client, h2c_client_roundtrip, read_h2_frame};
            use marbhttp_h2::{H2Event, Setting, SettingId};
            use std::io::Write;
            let l = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = l.local_addr().unwrap();
            std::thread::spawn(move || { let _ = serve_listener(l, "h2c", |s| serve_h2_conn(s, H2_GET_BODY, b"proto")); });
            // Keep an idle H2 connection open so a single-threaded server would block for 2s.
            let idle = h2_connect_client(addr).unwrap();
            let t0 = std::time::Instant::now();
            assert_eq!(h2c_client_roundtrip(addr, *b"conc1234", b"/health", H2_GET_BODY, b"echo").unwrap(), (true, true, true, true));
            assert!(t0.elapsed() < std::time::Duration::from_millis(1500), "concurrent H2 connection blocked on idle peer");
            drop(idle);
            // Exercise h2spec 6.9.2.2 negative flow-control window with INITIAL_WINDOW_SIZE=3 -> 1.
            let (mut c, mut cli, mut w, mut rb) = h2_connect_and_handshake(addr).unwrap();
            w.clear();
            cli.send_settings(&[Setting { id: SettingId::InitialWindowSize, value: 3 }], &mut w).unwrap();
            let sid = cli.send_request(&[(b":method", b"GET"), (b":scheme", b"http"), (b":authority", b"localhost"), (b":path", b"/")], true, &mut w).unwrap();
            c.write_all(&w).unwrap();
            let mut body = Vec::new();
            fn read_data(c: &mut std::net::TcpStream, cli: &mut marbhttp_h2::H2Connection, rb: &mut Vec<u8>, body: &mut Vec<u8>, sid: u32, target_len: Option<usize>) {
                let mut saw_end = false;
                while target_len.map_or(!saw_end, |n| body.len() < n) {
                    read_h2_frame(c, rb).unwrap();
                    if let (H2Event::Data { stream_id, data, end_stream }, _) = cli.feed_frame(rb).unwrap() {
                        assert_eq!(stream_id, sid);
                        if target_len.is_some() {
                            assert!(!end_stream, "body must exceed initial window for h2spec 6.9.2.2");
                        }
                        body.extend_from_slice(data);
                        saw_end = end_stream;
                    }
                }
            }
            read_data(&mut c, &mut cli, &mut rb, &mut body, sid, Some(3));
            assert_eq!(body, &H2_GET_BODY[..3]);
            // Shrink INITIAL_WINDOW_SIZE to 1 (stream window becomes -2), then send WINDOW_UPDATE(2) -> 0 and WINDOW_UPDATE(1) -> 1.
            w.clear();
            cli.send_settings(&[Setting { id: SettingId::InitialWindowSize, value: 1 }], &mut w).unwrap();
            cli.send_window_update(sid, 2, &mut w).unwrap();
            cli.send_window_update(sid, 1, &mut w).unwrap();
            c.write_all(&w).unwrap();
            read_data(&mut c, &mut cli, &mut rb, &mut body, sid, Some(4));
            assert_eq!(body, &H2_GET_BODY[..4]);
            w.clear();
            cli.send_window_update(sid, 64, &mut w).unwrap();
            c.write_all(&w).unwrap();
            read_data(&mut c, &mut cli, &mut rb, &mut body, sid, None);
            assert_eq!(body, H2_GET_BODY);
        }
    }
}
