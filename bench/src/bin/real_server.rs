// Real-environment test server for marbhttp-header, not a bench loop.
// Binds 127.0.0.1:18080, reads real TCP bytes, handles Partial reads,
// keep-alive, pipelining, and invalid requests. For every complete
// request it parses three ways and requires agreement:
//  - strict: marbhttp_header::Request (httparse-compatible, security decision)
//  - fast:  marbhttp_header::span::parse_request (offsets)
//  - lazy:  marbhttp_header::lazy::parse_head + get_header for Host
// If they disagree on method/path/Host, it logs to stderr and returns 500.
// Invalid strict input returns 400 and closes the connection.
// This is a test server, not production: one thread per connection.
use std::io::{Read, Write};
use std::net::TcpListener;
fn main() {
    let listener = TcpListener::bind("127.0.0.1:18080").expect("bind 18080");
    eprintln!("real_server listening on 127.0.0.1:18080");
    for stream in listener.incoming() {
        match stream {
            Ok(mut s) => {
                s.set_nodelay(true).ok();
                std::thread::spawn(move || handle(&mut s));
            }
            Err(e) => eprintln!("accept error: {}", e),
        }
    }
}
fn handle(s: &mut std::net::TcpStream) {
    let mut buf: Vec<u8> = Vec::with_capacity(8192);
    let mut tmp = [0u8; 4096];
    loop {
        // Parse what we already have, before reading more.
        let mut headers = [marbhttp_header::EMPTY_HEADER; 128];
        let mut req = marbhttp_header::Request::new(&mut headers);
        match req.parse(&buf) {
            Ok(marbhttp_header::Status::Complete(n)) => {
                let method = req.method.unwrap_or("");
                let path = req.path.unwrap_or("");
                let version = req.version.unwrap_or(0);
                let count = req.headers.len();
                // Fast + lazy agreement check on the same bytes.
                let mut fre = marbhttp_header::span::Request::default();
                let span_ok = match marbhttp_header::span::parse_request(&buf, &mut fre) {
                    Ok(_) => fre.method_slice(&buf) == method.as_bytes() && fre.path_slice(&buf) == path.as_bytes() && fre.count == count,
                    Err(_) => false,
                };
                let lazy_ok = match marbhttp_header::lazy::parse_head(&buf) {
                    Ok((h, _)) => &buf[h.method.off as usize..(h.method.off + h.method.len) as usize] == method.as_bytes() && &buf[h.path.off as usize..(h.path.off + h.path.len) as usize] == path.as_bytes(),
                    Err(_) => false,
                };
                let host_lazy = match marbhttp_header::lazy::parse_head(&buf) {
                    Ok((h, _)) => marbhttp_header::lazy::get_header(&buf, &h, b"Host").map(|sp| std::str::from_utf8(&buf[sp.off as usize..(sp.off + sp.len) as usize]).unwrap_or("").to_string()),
                    Err(_) => None,
                };
                let host_strict = req.headers.iter().find(|h| h.name.eq_ignore_ascii_case("Host")).map(|h| String::from_utf8_lossy(h.value).to_string());
                if !span_ok || !lazy_ok || host_lazy != host_strict {
                    eprintln!("MISMATCH method={} path={} span_ok={} lazy_ok={} host_lazy={:?} host_strict={:?}", method, path, span_ok, lazy_ok, host_lazy, host_strict);
                    let _ = s.write_all(b"HTTP/1.1 500 Mismatch\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                    return;
                }
                let body = format!("ok method={} path={} version={} headers={} host={}\n", method, path, version, count, host_strict.unwrap_or_default());
                let resp = format!("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{}", body.len(), body);
                if s.write_all(resp.as_bytes()).is_err() { return; }
                buf.drain(..n);
                continue;
            }
            Ok(marbhttp_header::Status::Partial) => {
                if buf.len() > 65536 {
                    let _ = s.write_all(b"HTTP/1.1 431 Too Large\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                    return;
                }
                match s.read(&mut tmp) {
                    Ok(0) => return,
                    Ok(k) => buf.extend_from_slice(&tmp[..k]),
                    Err(_) => return,
                }
            }
            Err(_) => {
                let _ = s.write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                return;
            }
        }
    }
}
