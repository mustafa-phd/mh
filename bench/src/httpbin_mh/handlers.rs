//! All 58 routes / 46 endpoint families of `httpbin`, backed by `marbhttp` primitives.

use std::io::Write as _;
use std::net::TcpStream;
use std::thread;
use std::time::Duration;

use marbhttp_body::digest::{Sha256, Sha512};
use marbhttp_body::multipart::{extract_multipart_boundary, MultipartConfig, MultipartDecoder, MultipartStep};
use marbhttp_header::range::{parse_byte_ranges_into, resolve_byte_ranges, ByteRangeSpec};
use marbhttp_header_secure::auth::{decode_basic_into, parse_authorization, Credentials};
use marbhttp_header_secure::base64 as mh_base64;
use marbhttp_header_secure::cookie::parse_cookies;
use marbhttp_header_secure::range::ContentRange;
use marbhttp_header_secure::{canonical_reason, SecureOutcome};

use super::assets;
use super::json::{parse_json, write_json_str, write_json_val, write_kv_map, write_str_map};
use super::mt19937::{generate_hex32, generate_uuid_v4, next_entropy_u64, Mt19937};
use super::ConnState;

const MAX_RANDOM_BYTES: usize = 100 * 1024;
const MAX_STREAM_LINES: usize = 100;
const MAX_LINKS: usize = 200;
const MAX_DELAY_SECS: f64 = 10.0;
const MAX_DRIP_BYTES: usize = 10 * 1024 * 1024;

/// Zero-copy request context storing byte ranges into `ConnState::read_buf`
/// so handlers can mutably borrow `ConnState` without borrow conflicts or heap allocations.
struct ReqCtx<'a> {
    head_len: usize,
    method: (usize, usize),
    raw_target: (usize, usize),
    path_end: usize,
    query_start: Option<usize>,
    host: Option<(usize, usize)>,
    origin_hdr: Option<(usize, usize)>,
    peer_ip: &'a str,
    keep_alive: bool,
    is_head: bool,
}

impl ReqCtx<'_> {
    #[inline]
    fn method<'b>(&self, raw: &'b [u8]) -> &'b str {
        std::str::from_utf8(&raw[self.method.0..self.method.1]).unwrap_or("GET")
    }
    #[inline]
    fn raw_target<'b>(&self, raw: &'b [u8]) -> &'b str {
        std::str::from_utf8(&raw[self.raw_target.0..self.raw_target.1]).unwrap_or("/")
    }
    #[inline]
    fn path<'b>(&self, raw: &'b [u8]) -> &'b str {
        std::str::from_utf8(&raw[self.raw_target.0..self.path_end]).unwrap_or("/")
    }
    #[inline]
    fn query<'b>(&self, raw: &'b [u8]) -> &'b str {
        match self.query_start {
            Some(qs) => std::str::from_utf8(&raw[qs..self.raw_target.1]).unwrap_or(""),
            None => "",
        }
    }
    #[inline]
    fn host<'b>(&self, raw: &'b [u8]) -> &'b str {
        self.host.and_then(|(s, e)| std::str::from_utf8(&raw[s..e]).ok()).unwrap_or("localhost")
    }
    #[inline]
    fn origin_hdr<'b>(&self, raw: &'b [u8]) -> Option<&'b str> {
        self.origin_hdr.and_then(|(s, e)| std::str::from_utf8(&raw[s..e]).ok())
    }
}

/// Dispatches a parsed & validated HTTP/1.x request to the matching `httpbin` route.
/// Returns `true` if the connection should stay open (keep-alive).
pub fn dispatch(stream: &mut TcpStream, state: &mut ConnState, outcome: &SecureOutcome, peer_ip: &str, keep_alive: bool) -> bool {
    let head_len = outcome.consumed;
    let raw = &state.read_buf[..head_len];
    let m_r = outcome.method.as_range();
    let t_r = outcome.path.as_range();
    let (path_end, query_start) = match raw[t_r.clone()].iter().position(|&b| b == b'?') {
        Some(q) => (t_r.start + q, Some(t_r.start + q + 1)),
        None => (t_r.end, None),
    };
    let host = outcome.host.map(|s| (s.off as usize, (s.off + s.len) as usize));
    let origin_hdr = state.req.headers_slice().iter().find(|h| h.name.get(raw).is_some_and(|n| n.eq_ignore_ascii_case(b"Origin"))).map(|h| (h.value.off as usize, (h.value.off + h.value.len) as usize));
    let is_head = &raw[m_r.clone()] == b"HEAD";

    let ctx = ReqCtx { head_len, method: (m_r.start, m_r.end), raw_target: (t_r.start, t_r.end), path_end, query_start, host, origin_hdr, peer_ip, keep_alive, is_head };

    let is_options = ctx.method(&state.read_buf) == "OPTIONS";
    let path_is_anything = ctx.path(&state.read_buf).starts_with("/anything");
    let path_is_status = ctx.path(&state.read_buf).starts_with("/status/");

    // Handle CORS preflight OPTIONS globally (except /anything and /status which accept all methods)
    if is_options && !path_is_anything && !path_is_status {
        return handle_options(stream, state, &ctx);
    }

    // Fast-path hot routes first
    match ctx.path(&state.read_buf) {
        "/get" => return handle_get_only(stream, state, &ctx, handle_get),
        "/headers" => return handle_get_only(stream, state, &ctx, handle_headers),
        "/ip" => return handle_get_only(stream, state, &ctx, handle_ip),
        "/user-agent" => return handle_get_only(stream, state, &ctx, handle_user_agent),
        "/post" => return handle_method_body(stream, state, &ctx, "POST"),
        "/put" => return handle_method_body(stream, state, &ctx, "PUT"),
        "/patch" => return handle_method_body(stream, state, &ctx, "PATCH"),
        "/delete" => return handle_method_body(stream, state, &ctx, "DELETE"),
        "/anything" => return handle_anything(stream, state, &ctx),
        "/gzip" => return handle_get_only(stream, state, &ctx, |s, st, c| handle_compressed(s, st, c, Compression::Gzip)),
        "/deflate" => return handle_get_only(stream, state, &ctx, |s, st, c| handle_compressed(s, st, c, Compression::Deflate)),
        "/brotli" => return handle_get_only(stream, state, &ctx, |s, st, c| handle_compressed(s, st, c, Compression::Brotli)),
        "/zstd" => return handle_get_only(stream, state, &ctx, |s, st, c| handle_compressed(s, st, c, Compression::Zstd)),
        "/uuid" => return handle_get_only(stream, state, &ctx, handle_uuid),
        "/cookies" => return handle_get_only(stream, state, &ctx, handle_cookies),
        "/cookies/set" => return handle_get_only(stream, state, &ctx, handle_cookies_set_query),
        "/cookies/delete" => return handle_get_only(stream, state, &ctx, handle_cookies_delete),
        "/cache" => return handle_get_only(stream, state, &ctx, handle_cache),
        "/response-headers" => return handle_response_headers(stream, state, &ctx),
        "/bearer" => return handle_get_only(stream, state, &ctx, handle_bearer),
        "/redirect-to" => return handle_redirect_to(stream, state, &ctx),
        "/drip" => return handle_get_only(stream, state, &ctx, handle_drip),
        "/image" => return handle_get_only(stream, state, &ctx, handle_image_negotiate),
        "/image/png" => return handle_get_only(stream, state, &ctx, |s, st, c| send_simple(s, st, c, 200, "image/png", assets::IMAGE_PNG, &[])),
        "/image/jpeg" => return handle_get_only(stream, state, &ctx, |s, st, c| send_simple(s, st, c, 200, "image/jpeg", assets::IMAGE_JPEG, &[])),
        "/image/webp" => return handle_get_only(stream, state, &ctx, |s, st, c| send_simple(s, st, c, 200, "image/webp", assets::IMAGE_WEBP, &[])),
        "/image/svg" => return handle_get_only(stream, state, &ctx, |s, st, c| send_simple(s, st, c, 200, "image/svg+xml", assets::IMAGE_SVG, &[])),
        "/" => return handle_get_only(stream, state, &ctx, |s, st, c| send_simple(s, st, c, 200, "text/html; charset=utf-8", assets::INDEX_HTML, &[])),
        "/legacy" => return handle_get_only(stream, state, &ctx, |s, st, c| send_simple(s, st, c, 200, "text/html; charset=utf-8", assets::LEGACY_HTML, &[])),
        "/html" => return handle_get_only(stream, state, &ctx, |s, st, c| send_simple(s, st, c, 200, "text/html; charset=utf-8", assets::MOBY_HTML, &[])),
        "/xml" => return handle_get_only(stream, state, &ctx, |s, st, c| send_simple(s, st, c, 200, "application/xml", assets::SAMPLE_XML, &[])),
        "/json" => return handle_get_only(stream, state, &ctx, |s, st, c| send_simple(s, st, c, 200, "application/json", assets::SAMPLE_JSON, &[])),
        "/robots.txt" => return handle_get_only(stream, state, &ctx, |s, st, c| send_simple(s, st, c, 200, "text/plain", assets::ROBOTS_TXT, &[])),
        "/deny" => return handle_get_only(stream, state, &ctx, |s, st, c| send_simple(s, st, c, 200, "text/plain", assets::DENY_TXT, &[])),
        "/encoding/utf8" => return handle_get_only(stream, state, &ctx, |s, st, c| send_simple(s, st, c, 200, "text/html; charset=utf-8", assets::UTF8_HTML, &[])),
        "/forms/post" => return handle_get_only(stream, state, &ctx, |s, st, c| send_simple(s, st, c, 200, "text/html; charset=utf-8", assets::FORMS_POST_HTML, &[])),
        "/spec.json" => return handle_get_only(stream, state, &ctx, |s, st, c| send_simple(s, st, c, 200, "application/json", assets::SPEC_JSON, &[])),
        _ => {}
    }

    // Parameterized routes
    let path_owned = ctx.path(&state.read_buf).to_owned();
    let path = path_owned.as_str();
    if let Some(rest) = path.strip_prefix("/bytes/") {
        if let Ok(n) = rest.parse::<usize>() {
            return handle_get_only(stream, state, &ctx, |s, st, c| handle_bytes(s, st, c, n));
        }
    } else if let Some(rest) = path.strip_prefix("/stream-bytes/") {
        if let Ok(n) = rest.parse::<usize>() {
            return handle_get_only(stream, state, &ctx, |s, st, c| handle_stream_bytes(s, st, c, n));
        }
    } else if let Some(rest) = path.strip_prefix("/stream/") {
        if let Ok(n) = rest.parse::<usize>() {
            return handle_get_only(stream, state, &ctx, |s, st, c| handle_stream_json(s, st, c, n));
        }
    } else if let Some(rest) = path.strip_prefix("/status/") {
        return handle_status(stream, state, &ctx, rest);
    } else if path.starts_with("/anything/") {
        return handle_anything(stream, state, &ctx);
    } else if let Some(rest) = path.strip_prefix("/delay/") {
        if let Ok(d) = rest.parse::<f64>()
            && d.is_finite()
            && d >= 0.0
        {
            return handle_delay(stream, state, &ctx, d);
        }
    } else if let Some(rest) = path.strip_prefix("/base64/") {
        return handle_get_only(stream, state, &ctx, |s, st, c| handle_base64(s, st, c, rest));
    } else if let Some(rest) = path.strip_prefix("/range/") {
        if let Ok(n) = rest.parse::<usize>() {
            return handle_get_only(stream, state, &ctx, |s, st, c| handle_range(s, st, c, n));
        }
    } else if let Some(rest) = path.strip_prefix("/cache/") {
        if let Ok(v) = rest.parse::<u64>() {
            return handle_get_only(stream, state, &ctx, |s, st, c| handle_cache_value(s, st, c, v));
        }
    } else if let Some(etag) = path.strip_prefix("/etag/") {
        if !etag.contains('/') {
            return handle_get_only(stream, state, &ctx, |s, st, c| handle_etag(s, st, c, etag));
        }
    } else if let Some(rest) = path.strip_prefix("/redirect/") {
        if let Ok(n) = rest.parse::<usize>()
            && n > 0
        {
            return handle_get_only(stream, state, &ctx, |s, st, c| handle_redirect(s, st, c, n, RedirectKind::Default));
        }
    } else if let Some(rest) = path.strip_prefix("/relative-redirect/") {
        if let Ok(n) = rest.parse::<usize>()
            && n > 0
        {
            return handle_get_only(stream, state, &ctx, |s, st, c| handle_redirect(s, st, c, n, RedirectKind::Relative));
        }
    } else if let Some(rest) = path.strip_prefix("/absolute-redirect/") {
        if let Ok(n) = rest.parse::<usize>()
            && n > 0
        {
            return handle_get_only(stream, state, &ctx, |s, st, c| handle_redirect(s, st, c, n, RedirectKind::Absolute));
        }
    } else if let Some(rest) = path.strip_prefix("/basic-auth/") {
        if let Some((u, p)) = rest.split_once('/')
            && !p.contains('/')
        {
            return handle_get_only(stream, state, &ctx, |s, st, c| handle_basic_auth(s, st, c, u, p, false));
        }
    } else if let Some(rest) = path.strip_prefix("/hidden-basic-auth/") {
        if let Some((u, p)) = rest.split_once('/')
            && !p.contains('/')
        {
            return handle_get_only(stream, state, &ctx, |s, st, c| handle_basic_auth(s, st, c, u, p, true));
        }
    } else if let Some(rest) = path.strip_prefix("/digest-auth/") {
        return handle_get_only(stream, state, &ctx, |s, st, c| handle_digest_auth(s, st, c, rest));
    } else if let Some(rest) = path.strip_prefix("/cookies/set/") {
        if let Some((name, val)) = rest.split_once('/')
            && !val.contains('/')
        {
            return handle_get_only(stream, state, &ctx, |s, st, c| handle_cookies_set_path(s, st, c, name, val));
        }
    } else if let Some(rest) = path.strip_prefix("/links/") {
        return handle_get_only(stream, state, &ctx, |s, st, c| handle_links(s, st, c, rest));
    }

    send_not_found(stream, state, &ctx)
}

#[inline]
fn handle_get_only<F>(stream: &mut TcpStream, state: &mut ConnState, ctx: &ReqCtx<'_>, f: F) -> bool
where
    F: FnOnce(&mut TcpStream, &mut ConnState, &ReqCtx<'_>) -> bool,
{
    if ctx.method(&state.read_buf) == "GET" || ctx.is_head {
        f(stream, state, ctx)
    } else {
        send_method_not_allowed(stream, state, ctx, "GET, HEAD, OPTIONS")
    }
}

fn handle_options(stream: &mut TcpStream, state: &mut ConnState, ctx: &ReqCtx<'_>) -> bool {
    let raw = &state.read_buf;
    let req_hdrs = state.req.get_header(raw, b"Access-Control-Request-Headers").and_then(|b| std::str::from_utf8(b).ok()).map(str::to_owned);
    let mut extra: Vec<(&str, &str)> = vec![("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, PATCH, OPTIONS"), ("Access-Control-Max-Age", "3600")];
    if let Some(ref rh) = req_hdrs {
        extra.push(("Access-Control-Allow-Headers", rh.as_str()));
    }
    send_simple(stream, state, ctx, 200, "text/html; charset=utf-8", b"", &extra)
}

// ---------- Core Inspection & Method Handlers ----------

fn handle_get(stream: &mut TcpStream, state: &mut ConnState, ctx: &ReqCtx<'_>) -> bool {
    let origin = resolve_origin(state, ctx);
    let url = build_url(state, ctx);
    let args = parse_query_params(ctx.query(&state.read_buf));
    let hdrs = collect_sorted_headers(state);

    state.json_buf.clear();
    state.json_buf.extend_from_slice(b"{\n  \"args\": ");
    write_kv_map(&mut state.json_buf, &args, 1);
    state.json_buf.extend_from_slice(b",\n  \"headers\": ");
    write_str_map(&mut state.json_buf, &hdrs, 1);
    state.json_buf.extend_from_slice(b",\n  \"origin\": ");
    write_json_str(&mut state.json_buf, &origin);
    state.json_buf.extend_from_slice(b",\n  \"url\": ");
    write_json_str(&mut state.json_buf, &url);
    state.json_buf.extend_from_slice(b"\n}\n");

    send_json_buf(stream, state, ctx, 200, &[])
}

fn handle_headers(stream: &mut TcpStream, state: &mut ConnState, ctx: &ReqCtx<'_>) -> bool {
    let hdrs = collect_sorted_headers(state);
    state.json_buf.clear();
    state.json_buf.extend_from_slice(b"{\n  \"headers\": ");
    write_str_map(&mut state.json_buf, &hdrs, 1);
    state.json_buf.extend_from_slice(b"\n}\n");
    send_json_buf(stream, state, ctx, 200, &[])
}

fn handle_ip(stream: &mut TcpStream, state: &mut ConnState, ctx: &ReqCtx<'_>) -> bool {
    let origin = resolve_origin(state, ctx);
    state.json_buf.clear();
    state.json_buf.extend_from_slice(b"{\n  \"origin\": ");
    write_json_str(&mut state.json_buf, &origin);
    state.json_buf.extend_from_slice(b"\n}\n");
    send_json_buf(stream, state, ctx, 200, &[])
}

fn handle_user_agent(stream: &mut TcpStream, state: &mut ConnState, ctx: &ReqCtx<'_>) -> bool {
    let ua = state.req.get_header(&state.read_buf, b"User-Agent").and_then(|b| std::str::from_utf8(b).ok()).unwrap_or("").to_owned();
    state.json_buf.clear();
    state.json_buf.extend_from_slice(b"{\n  \"user-agent\": ");
    write_json_str(&mut state.json_buf, &ua);
    state.json_buf.extend_from_slice(b"\n}\n");
    send_json_buf(stream, state, ctx, 200, &[])
}

fn handle_method_body(stream: &mut TcpStream, state: &mut ConnState, ctx: &ReqCtx<'_>, allowed: &str) -> bool {
    if ctx.method(&state.read_buf) != allowed {
        let allow_hdr = format!("{allowed}, OPTIONS");
        return send_method_not_allowed(stream, state, ctx, &allow_hdr);
    }
    write_body_echo_json(state, ctx, false);
    send_json_buf(stream, state, ctx, 200, &[])
}

fn handle_anything(stream: &mut TcpStream, state: &mut ConnState, ctx: &ReqCtx<'_>) -> bool {
    write_body_echo_json(state, ctx, true);
    send_json_buf(stream, state, ctx, 200, &[])
}

fn write_body_echo_json(state: &mut ConnState, ctx: &ReqCtx<'_>, include_method: bool) {
    let origin = resolve_origin(state, ctx);
    let url = build_url(state, ctx);
    let args = parse_query_params(ctx.query(&state.read_buf));
    let hdrs = collect_sorted_headers(state);
    let ct = state.req.get_header(&state.read_buf, b"Content-Type").and_then(|b| std::str::from_utf8(b).ok()).unwrap_or("").to_owned();

    let mut form: Vec<(String, Vec<String>)> = Vec::new();
    let mut files: Vec<(String, Vec<String>)> = Vec::new();
    let mut data_str: Option<String> = None;
    let mut parse_as_json = false;

    let ct_lower = ct.to_ascii_lowercase();
    if ct_lower.starts_with("application/x-www-form-urlencoded") {
        if let Ok(s) = std::str::from_utf8(&state.body_buf) {
            form = parse_query_params(s);
        }
        data_str = Some(String::new());
    } else if ct_lower.starts_with("multipart/form-data") {
        if let Ok(boundary) = extract_multipart_boundary(ct.as_bytes(), 70) {
            parse_multipart_body(&state.body_buf, boundary, &mut form, &mut files);
        }
        data_str = Some(String::new());
    } else if !state.body_buf.is_empty() {
        match std::str::from_utf8(&state.body_buf) {
            Ok(_) => {
                parse_as_json = true;
            }
            Err(_) => {
                let mut uri = String::from("data:application/octet-stream;base64,");
                encode_base64_into(&state.body_buf, &mut uri);
                data_str = Some(uri);
            }
        }
    } else {
        data_str = Some(String::new());
    }

    state.json_buf.clear();
    state.json_buf.extend_from_slice(b"{\n  \"args\": ");
    write_kv_map(&mut state.json_buf, &args, 1);
    state.json_buf.extend_from_slice(b",\n  \"data\": ");
    if let Some(ref d) = data_str {
        write_json_str(&mut state.json_buf, d);
    } else if let Ok(s) = std::str::from_utf8(&state.body_buf) {
        write_json_str(&mut state.json_buf, s);
    } else {
        state.json_buf.extend_from_slice(b"\"\"");
    }
    state.json_buf.extend_from_slice(b",\n  \"files\": ");
    write_kv_map(&mut state.json_buf, &files, 1);
    state.json_buf.extend_from_slice(b",\n  \"form\": ");
    write_kv_map(&mut state.json_buf, &form, 1);
    state.json_buf.extend_from_slice(b",\n  \"headers\": ");
    write_str_map(&mut state.json_buf, &hdrs, 1);
    state.json_buf.extend_from_slice(b",\n  \"json\": ");
    if parse_as_json {
        if let Ok(s) = std::str::from_utf8(&state.body_buf) {
            if let Some(mut val) = parse_json(s) {
                write_json_val(&mut state.json_buf, &mut val, 1);
            } else {
                state.json_buf.extend_from_slice(b"null");
            }
        } else {
            state.json_buf.extend_from_slice(b"null");
        }
    } else {
        state.json_buf.extend_from_slice(b"null");
    }
    if include_method {
        state.json_buf.extend_from_slice(b",\n  \"method\": ");
        write_json_str(&mut state.json_buf, ctx.method(&state.read_buf));
    }
    state.json_buf.extend_from_slice(b",\n  \"origin\": ");
    write_json_str(&mut state.json_buf, &origin);
    state.json_buf.extend_from_slice(b",\n  \"url\": ");
    write_json_str(&mut state.json_buf, &url);
    state.json_buf.extend_from_slice(b"\n}\n");
}

// ---------- Compression Handlers (Real marbhttp_body Codecs) ----------

#[derive(Clone, Copy)]
enum Compression {
    Gzip,
    Deflate,
    Brotli,
    Zstd,
}

fn handle_compressed(stream: &mut TcpStream, state: &mut ConnState, ctx: &ReqCtx<'_>, kind: Compression) -> bool {
    let origin = resolve_origin(state, ctx);
    let hdrs = collect_sorted_headers(state);

    let (flag_key, encoding_hdr) = match kind {
        Compression::Gzip => ("gzipped", "gzip"),
        Compression::Deflate => ("deflated", "deflate"),
        Compression::Brotli => ("brotli", "br"),
        Compression::Zstd => ("zstd", "zstd"),
    };

    state.json_buf.clear();
    state.json_buf.extend_from_slice(b"{\n  \"");
    state.json_buf.extend_from_slice(flag_key.as_bytes());
    state.json_buf.extend_from_slice(b"\": true,\n  \"headers\": ");
    write_str_map(&mut state.json_buf, &hdrs, 1);
    state.json_buf.extend_from_slice(b",\n  \"method\": ");
    write_json_str(&mut state.json_buf, ctx.method(&state.read_buf));
    state.json_buf.extend_from_slice(b",\n  \"origin\": ");
    write_json_str(&mut state.json_buf, &origin);
    state.json_buf.extend_from_slice(b"\n}\n");

    let ok = match kind {
        Compression::Gzip => ConnState::compress_with(&mut state.gzip_enc, &state.json_buf, &mut state.comp_buf),
        Compression::Deflate => ConnState::compress_with(&mut state.zlib_enc, &state.json_buf, &mut state.comp_buf),
        Compression::Brotli => ConnState::compress_with(&mut state.brotli_enc, &state.json_buf, &mut state.comp_buf),
        Compression::Zstd => ConnState::compress_with(&mut state.zstd_enc, &state.json_buf, &mut state.comp_buf),
    };
    if !ok {
        return send_simple(stream, state, ctx, 500, "text/plain", b"compression error", &[]);
    }

    let body_len = state.comp_buf.len();
    write_response_head(state, ctx, 200, "application/json", Some(body_len), &[("Content-Encoding", encoding_hdr)]);
    if !ctx.is_head {
        state.resp_buf.extend_from_slice(&state.comp_buf);
    }
    flush_resp(stream, state, ctx.keep_alive)
}

// ---------- Dynamic Data Handlers ----------

fn handle_uuid(stream: &mut TcpStream, state: &mut ConnState, ctx: &ReqCtx<'_>) -> bool {
    let mut uuid = [0u8; 36];
    generate_uuid_v4(&mut uuid);
    state.json_buf.clear();
    state.json_buf.extend_from_slice(b"{\n  \"uuid\": \"");
    state.json_buf.extend_from_slice(&uuid);
    state.json_buf.extend_from_slice(b"\"\n}\n");
    send_json_buf(stream, state, ctx, 200, &[])
}

fn handle_bytes(stream: &mut TcpStream, state: &mut ConnState, ctx: &ReqCtx<'_>, n: usize) -> bool {
    let len = n.min(MAX_RANDOM_BYTES);
    let mut rng = match query_param_first(ctx.query(&state.read_buf), "seed") {
        Some(seed_str) => match Mt19937::from_decimal_seed(&seed_str) {
            Some(r) => r,
            None => Mt19937::from_entropy(),
        },
        None => Mt19937::from_entropy(),
    };

    // Zero-copy: write HTTP head into resp_buf, resize by len, fill MT19937 bytes in-place!
    write_response_head(state, ctx, 200, "application/octet-stream", Some(len), &[]);
    if !ctx.is_head && len > 0 {
        let start = state.resp_buf.len();
        state.resp_buf.resize(start + len, 0);
        rng.fill_py_bytes(&mut state.resp_buf[start..]);
    }
    flush_resp(stream, state, ctx.keep_alive)
}

fn handle_stream_bytes(stream: &mut TcpStream, state: &mut ConnState, ctx: &ReqCtx<'_>, n: usize) -> bool {
    let total = n.min(MAX_RANDOM_BYTES);
    let q = ctx.query(&state.read_buf);
    let chunk_size = query_param_first(q, "chunk_size").and_then(|s| s.parse::<usize>().ok()).filter(|&c| c > 0).unwrap_or(10 * 1024);
    let mut rng = match query_param_first(q, "seed") {
        Some(seed_str) => Mt19937::from_decimal_seed(&seed_str).unwrap_or_else(Mt19937::from_entropy),
        None => Mt19937::from_entropy(),
    };

    write_response_head(state, ctx, 200, "application/octet-stream", None, &[("Transfer-Encoding", "chunked")]);
    if !ctx.is_head {
        let mut remaining = total;
        while remaining > 0 {
            let take = remaining.min(chunk_size);
            let _ = write!(state.resp_buf, "{take:x}\r\n");
            let start = state.resp_buf.len();
            state.resp_buf.resize(start + take, 0);
            rng.fill_py_bytes(&mut state.resp_buf[start..]);
            state.resp_buf.extend_from_slice(b"\r\n");
            remaining -= take;
        }
        state.resp_buf.extend_from_slice(b"0\r\n\r\n");
    }
    flush_resp(stream, state, ctx.keep_alive)
}

fn handle_stream_json(stream: &mut TcpStream, state: &mut ConnState, ctx: &ReqCtx<'_>, n: usize) -> bool {
    let count = n.min(MAX_STREAM_LINES);
    let origin = resolve_origin(state, ctx);
    let url = build_url(state, ctx);
    let args = parse_query_params(ctx.query(&state.read_buf));
    let hdrs = collect_sorted_headers(state);

    state.json_buf.clear();
    for i in 0..count {
        state.json_buf.extend_from_slice(b"{\"url\": ");
        write_json_str(&mut state.json_buf, &url);
        state.json_buf.extend_from_slice(b", \"args\": ");
        write_compact_kv(&mut state.json_buf, &args);
        state.json_buf.extend_from_slice(b", \"headers\": ");
        write_compact_str_map(&mut state.json_buf, &hdrs);
        state.json_buf.extend_from_slice(b", \"origin\": ");
        write_json_str(&mut state.json_buf, &origin);
        let _ = writeln!(state.json_buf, ", \"id\": {i}}}");
    }
    send_json_buf(stream, state, ctx, 200, &[])
}

fn handle_drip(stream: &mut TcpStream, state: &mut ConnState, ctx: &ReqCtx<'_>) -> bool {
    let q = ctx.query(&state.read_buf);
    let duration = query_param_first(q, "duration").and_then(|s| s.parse::<f64>().ok()).filter(|v| v.is_finite() && *v >= 0.0).unwrap_or(2.0).min(MAX_DELAY_SECS);
    let numbytes = query_param_first(q, "numbytes").and_then(|s| s.parse::<usize>().ok()).unwrap_or(10).min(MAX_DRIP_BYTES);
    let code = query_param_first(q, "code").and_then(|s| s.parse::<u16>().ok()).filter(|&c| (100..=599).contains(&c)).unwrap_or(200);
    let delay = query_param_first(q, "delay").and_then(|s| s.parse::<f64>().ok()).filter(|v| v.is_finite() && *v >= 0.0).unwrap_or(0.0).min(MAX_DELAY_SECS);

    if delay > 0.0 {
        thread::sleep(Duration::from_secs_f64(delay));
    }

    write_response_head(state, ctx, code, "application/octet-stream", Some(numbytes), &[]);
    if stream.write_all(&state.resp_buf).is_err() {
        return false;
    }
    if ctx.is_head || numbytes == 0 {
        return ctx.keep_alive;
    }
    if duration <= 0.0 {
        state.json_buf.clear();
        state.json_buf.resize(numbytes, b'*');
        return stream.write_all(&state.json_buf).is_ok() && ctx.keep_alive;
    }
    let pause = Duration::from_secs_f64(duration / (numbytes as f64));
    for i in 0..numbytes {
        if stream.write_all(b"*").is_err() {
            return false;
        }
        if i + 1 < numbytes && !pause.is_zero() {
            thread::sleep(pause);
        }
    }
    ctx.keep_alive
}

fn handle_delay(stream: &mut TcpStream, state: &mut ConnState, ctx: &ReqCtx<'_>, delay: f64) -> bool {
    let clamped = delay.min(MAX_DELAY_SECS);
    if clamped > 0.0 {
        thread::sleep(Duration::from_secs_f64(clamped));
    }
    write_body_echo_json(state, ctx, false);
    send_json_buf(stream, state, ctx, 200, &[])
}

fn handle_base64(stream: &mut TcpStream, state: &mut ConnState, ctx: &ReqCtx<'_>, encoded: &str) -> bool {
    let unescaped = percent_decode(encoded, false);
    match decode_base64_urlsafe(unescaped.as_bytes()) {
        Some(decoded) => send_simple(stream, state, ctx, 200, "text/html; charset=utf-8", &decoded, &[]),
        None => send_simple(stream, state, ctx, 200, "text/html; charset=utf-8", b"Incorrect Base64 data try: SFRUUEJJTiBpcyBhd2Vzb21l", &[]),
    }
}

fn handle_range(stream: &mut TcpStream, state: &mut ConnState, ctx: &ReqCtx<'_>, numbytes: usize) -> bool {
    if numbytes == 0 || numbytes > MAX_RANDOM_BYTES {
        let msg = format!("number of bytes must be in the range (0, {MAX_RANDOM_BYTES}]");
        return send_simple(stream, state, ctx, 404, "text/plain", msg.as_bytes(), &[("ETag", &format!("range{numbytes}")), ("Accept-Ranges", "bytes")]);
    }
    let etag = format!("range{numbytes}");
    let range_hdr = state.req.get_header(&state.read_buf, b"Range").map(<[u8]>::to_vec);

    let (status, start, end, content_range) = if let Some(ref rh) = range_hdr {
        let mut specs = [ByteRangeSpec::From(0); 8];
        let mut resolved = [marbhttp_header_secure::range::ResolvedByteRange { start: 0, end: 0 }; 8];
        match parse_byte_ranges_into(rh, &mut specs).and_then(|n| resolve_byte_ranges(&specs[..n], numbytes as u64, &mut resolved)) {
            Ok(cnt) if cnt > 0 => {
                let r = resolved[0];
                let mut cr_buf = [0u8; 72];
                let cr = ContentRange::bytes(r, Some(numbytes as u64)).format_into(&mut cr_buf).unwrap_or("").to_owned();
                (206u16, r.start as usize, r.end as usize, Some(cr))
            }
            _ => {
                let mut cr_buf = [0u8; 72];
                let cr = ContentRange::unsatisfied(numbytes as u64).format_into(&mut cr_buf).unwrap_or("").to_owned();
                return send_simple(stream, state, ctx, 416, "application/octet-stream", b"", &[("ETag", &etag), ("Accept-Ranges", "bytes"), ("Content-Range", &cr)]);
            }
        }
    } else {
        (200u16, 0usize, numbytes - 1, None)
    };

    let len = end - start + 1;
    let mut extra: Vec<(&str, &str)> = vec![("ETag", &etag), ("Accept-Ranges", "bytes")];
    if let Some(ref cr) = content_range {
        extra.push(("Content-Range", cr.as_str()));
    }
    write_response_head(state, ctx, status, "application/octet-stream", Some(len), &extra);
    if !ctx.is_head {
        let base = state.resp_buf.len();
        state.resp_buf.resize(base + len, 0);
        for (i, slot) in state.resp_buf[base..].iter_mut().enumerate() {
            *slot = b'a' + (((start + i) % 26) as u8);
        }
    }
    flush_resp(stream, state, ctx.keep_alive)
}

fn handle_links(stream: &mut TcpStream, state: &mut ConnState, ctx: &ReqCtx<'_>, rest: &str) -> bool {
    let (n_str, off_opt) = match rest.split_once('/') {
        Some((a, b)) if !b.contains('/') => (a, Some(b)),
        None => (rest, None),
        _ => return send_not_found(stream, state, ctx),
    };
    let Ok(n) = n_str.parse::<usize>() else {
        return send_not_found(stream, state, ctx);
    };
    let n = n.min(MAX_LINKS);
    let Some(off_str) = off_opt else {
        let loc = format!("/links/{n}/0");
        return send_redirect(stream, state, ctx, 302, &loc);
    };
    let Ok(offset) = off_str.parse::<usize>() else {
        return send_not_found(stream, state, ctx);
    };

    state.json_buf.clear();
    state.json_buf.extend_from_slice(b"<html><head><title>Links</title></head><body>");
    for i in 0..n {
        if i == offset {
            let _ = write!(state.json_buf, "{i} ");
        } else {
            let _ = write!(state.json_buf, "<a href='/links/{n}/{i}'>{i}</a> ");
        }
    }
    state.json_buf.extend_from_slice(b"</body></html>");
    let body_len = state.json_buf.len();
    write_response_head(state, ctx, 200, "text/html; charset=utf-8", Some(body_len), &[]);
    if !ctx.is_head {
        state.resp_buf.extend_from_slice(&state.json_buf);
    }
    flush_resp(stream, state, ctx.keep_alive)
}

// ---------- Status Codes ----------

fn handle_status(stream: &mut TcpStream, state: &mut ConnState, ctx: &ReqCtx<'_>, codes: &str) -> bool {
    let chosen = match pick_status_code(codes) {
        Some(c) => c,
        None => return send_simple(stream, state, ctx, 400, "text/plain", b"Invalid status code", &[]),
    };

    match chosen {
        301 | 302 | 303 | 305 | 307 => send_simple(stream, state, ctx, chosen, "text/html; charset=utf-8", b"", &[("Location", "/redirect/1")]),
        304 | 204 | 100..=199 => send_no_body(stream, state, ctx, chosen, &[]),
        401 => send_simple(stream, state, ctx, 401, "text/html; charset=utf-8", b"", &[("WWW-Authenticate", "Basic realm=\"Fake Realm\"")]),
        402 => send_simple(stream, state, ctx, 402, "text/html; charset=utf-8", b"Fuck you, pay me!", &[("X-More-Info", "http://vimeo.com/22053820")]),
        406 => send_simple(stream, state, ctx, 406, "application/json", assets::NOT_ACCEPTABLE_JSON, &[]),
        407 => send_simple(stream, state, ctx, 407, "text/html; charset=utf-8", b"", &[("Proxy-Authenticate", "Basic realm=\"Fake Realm\"")]),
        418 => send_simple(stream, state, ctx, 418, "text/html; charset=utf-8", assets::TEAPOT_TXT, &[("X-More-Info", "http://tools.ietf.org/html/rfc2324")]),
        _ => send_simple(stream, state, ctx, chosen, "text/html; charset=utf-8", b"", &[]),
    }
}

fn pick_status_code(codes: &str) -> Option<u16> {
    if !codes.contains(',') {
        let code_part = codes.split(':').next()?;
        let code: u16 = code_part.parse().ok()?;
        return (100..=599).contains(&code).then_some(code);
    }
    let mut choices: Vec<(u16, f64)> = Vec::new();
    let mut total_weight = 0.0f64;
    for part in codes.split(',') {
        let (c_str, w) = match part.split_once(':') {
            Some((c, w_str)) => (c, w_str.parse::<f64>().ok().filter(|v| v.is_finite() && *v >= 0.0)?),
            None => (part, 1.0),
        };
        let code: u16 = c_str.parse().ok()?;
        if !(100..=599).contains(&code) {
            return None;
        }
        total_weight += w;
        choices.push((code, w));
    }
    if choices.is_empty() || total_weight <= 0.0 {
        return None;
    }
    let r = ((next_entropy_u64() as f64) / (u64::MAX as f64)) * total_weight;
    let mut acc = 0.0;
    for &(code, w) in &choices {
        acc += w;
        if r <= acc {
            return Some(code);
        }
    }
    Some(choices.last()?.0)
}

// ---------- Response Inspection (Cache, ETag, Response Headers) ----------

fn handle_cache(stream: &mut TcpStream, state: &mut ConnState, ctx: &ReqCtx<'_>) -> bool {
    let has_ims = state.req.get_header(&state.read_buf, b"If-Modified-Since").is_some();
    let has_inm = state.req.get_header(&state.read_buf, b"If-None-Match").is_some();
    if has_ims || has_inm {
        return send_no_body(stream, state, ctx, 304, &[]);
    }
    let date = *state.date_header();
    let date_str = std::str::from_utf8(&date).unwrap_or("Thu, 01 Jan 1970 00:00:00 GMT");
    let mut etag_hex = [0u8; 32];
    generate_hex32(&mut etag_hex);
    let etag_str = std::str::from_utf8(&etag_hex).unwrap_or("00000000000000000000000000000000");

    let origin = resolve_origin(state, ctx);
    let url = build_url(state, ctx);
    let args = parse_query_params(ctx.query(&state.read_buf));
    let hdrs = collect_sorted_headers(state);

    state.json_buf.clear();
    state.json_buf.extend_from_slice(b"{\n  \"args\": ");
    write_kv_map(&mut state.json_buf, &args, 1);
    state.json_buf.extend_from_slice(b",\n  \"headers\": ");
    write_str_map(&mut state.json_buf, &hdrs, 1);
    state.json_buf.extend_from_slice(b",\n  \"origin\": ");
    write_json_str(&mut state.json_buf, &origin);
    state.json_buf.extend_from_slice(b",\n  \"url\": ");
    write_json_str(&mut state.json_buf, &url);
    state.json_buf.extend_from_slice(b"\n}\n");

    send_json_buf(stream, state, ctx, 200, &[("Last-Modified", date_str), ("ETag", etag_str)])
}

fn handle_cache_value(stream: &mut TcpStream, state: &mut ConnState, ctx: &ReqCtx<'_>, value: u64) -> bool {
    let cc = format!("public, max-age={value}");
    let origin = resolve_origin(state, ctx);
    let url = build_url(state, ctx);
    let args = parse_query_params(ctx.query(&state.read_buf));
    let hdrs = collect_sorted_headers(state);

    state.json_buf.clear();
    state.json_buf.extend_from_slice(b"{\n  \"args\": ");
    write_kv_map(&mut state.json_buf, &args, 1);
    state.json_buf.extend_from_slice(b",\n  \"headers\": ");
    write_str_map(&mut state.json_buf, &hdrs, 1);
    state.json_buf.extend_from_slice(b",\n  \"origin\": ");
    write_json_str(&mut state.json_buf, &origin);
    state.json_buf.extend_from_slice(b",\n  \"url\": ");
    write_json_str(&mut state.json_buf, &url);
    state.json_buf.extend_from_slice(b"\n}\n");

    send_json_buf(stream, state, ctx, 200, &[("Cache-Control", cc.as_str())])
}

fn handle_etag(stream: &mut TcpStream, state: &mut ConnState, ctx: &ReqCtx<'_>, etag: &str) -> bool {
    let quoted_etag = format!("\"{etag}\"");
    let inm = state.req.get_header(&state.read_buf, b"If-None-Match").and_then(|b| std::str::from_utf8(b).ok()).map(str::to_owned);
    let im = state.req.get_header(&state.read_buf, b"If-Match").and_then(|b| std::str::from_utf8(b).ok()).map(str::to_owned);

    if let Some(ref val) = inm
        && etag_list_matches(val, etag)
    {
        return send_no_body(stream, state, ctx, 304, &[("ETag", quoted_etag.as_str())]);
    }
    if let Some(ref val) = im
        && !etag_list_matches(val, etag)
    {
        return send_simple(stream, state, ctx, 412, "text/html; charset=utf-8", b"", &[]);
    }

    let origin = resolve_origin(state, ctx);
    let url = build_url(state, ctx);
    let args = parse_query_params(ctx.query(&state.read_buf));
    let hdrs = collect_sorted_headers(state);

    state.json_buf.clear();
    state.json_buf.extend_from_slice(b"{\n  \"args\": ");
    write_kv_map(&mut state.json_buf, &args, 1);
    state.json_buf.extend_from_slice(b",\n  \"headers\": ");
    write_str_map(&mut state.json_buf, &hdrs, 1);
    state.json_buf.extend_from_slice(b",\n  \"origin\": ");
    write_json_str(&mut state.json_buf, &origin);
    state.json_buf.extend_from_slice(b",\n  \"url\": ");
    write_json_str(&mut state.json_buf, &url);
    state.json_buf.extend_from_slice(b"\n}\n");

    send_json_buf(stream, state, ctx, 200, &[("ETag", quoted_etag.as_str())])
}

fn etag_list_matches(header: &str, etag: &str) -> bool {
    for part in header.split(',') {
        let t = part.trim();
        if t == "*" {
            return true;
        }
        let stripped = t.strip_prefix("W/").unwrap_or(t).trim_matches('"');
        if stripped == etag {
            return true;
        }
    }
    false
}

fn handle_response_headers(stream: &mut TcpStream, state: &mut ConnState, ctx: &ReqCtx<'_>) -> bool {
    let m = ctx.method(&state.read_buf);
    if m != "GET" && m != "POST" && !ctx.is_head {
        return send_method_not_allowed(stream, state, ctx, "GET, HEAD, POST, OPTIONS");
    }
    let params = parse_query_params(ctx.query(&state.read_buf));
    let mut custom_ct: Option<String> = None;
    let mut extra_headers: Vec<(String, String)> = Vec::new();
    for (k, vals) in &params {
        if k.eq_ignore_ascii_case("Content-Type") {
            if let Some(last) = vals.last() {
                custom_ct = Some(last.clone());
            }
        } else if !k.eq_ignore_ascii_case("Content-Length") {
            for v in vals {
                extra_headers.push((k.clone(), v.clone()));
            }
        }
    }
    let ct = custom_ct.as_deref().unwrap_or("application/json");

    // Python httpbin iterates twice so Content-Length inside the JSON reflects the final body length.
    let mut content_len_guess = 60usize;
    for _ in 0..3 {
        let mut map = params.clone();
        upsert_kv(&mut map, "Content-Type", ct);
        upsert_kv(&mut map, "Content-Length", &content_len_guess.to_string());
        map.sort_by(|a, b| a.0.cmp(&b.0));
        state.json_buf.clear();
        write_kv_map(&mut state.json_buf, &map, 0);
        state.json_buf.push(b'\n');
        if state.json_buf.len() == content_len_guess {
            break;
        }
        content_len_guess = state.json_buf.len();
    }

    let extra_refs: Vec<(&str, &str)> = extra_headers.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
    let body_len = state.json_buf.len();
    write_response_head(state, ctx, 200, ct, Some(body_len), &extra_refs);
    if !ctx.is_head {
        state.resp_buf.extend_from_slice(&state.json_buf);
    }
    flush_resp(stream, state, ctx.keep_alive)
}

fn upsert_kv(map: &mut Vec<(String, Vec<String>)>, key: &str, val: &str) {
    if let Some((_, vals)) = map.iter_mut().find(|(k, _)| k.eq_ignore_ascii_case(key)) {
        vals.clear();
        vals.push(val.to_owned());
    } else {
        map.push((key.to_owned(), vec![val.to_owned()]));
    }
}

// ---------- Auth Handlers (Basic, Hidden Basic, Bearer, Digest via marbhttp_header_secure::auth) ----------

fn handle_basic_auth(stream: &mut TcpStream, state: &mut ConnState, ctx: &ReqCtx<'_>, user: &str, passwd: &str, hidden: bool) -> bool {
    let authed = state.req.get_header(&state.read_buf, b"Authorization").is_some_and(|auth_val| {
        if let Ok(Credentials::Basic(b64)) = parse_authorization(auth_val) {
            let mut dec = [0u8; 512];
            if let Ok(pair) = decode_basic_into(b64, &mut dec) {
                return pair.user_id == user.as_bytes() && pair.password == passwd.as_bytes();
            }
        }
        false
    });

    if authed {
        state.json_buf.clear();
        state.json_buf.extend_from_slice(b"{\n  \"authenticated\": true,\n  \"user\": ");
        write_json_str(&mut state.json_buf, user);
        state.json_buf.extend_from_slice(b"\n}\n");
        send_json_buf(stream, state, ctx, 200, &[])
    } else if hidden {
        send_not_found(stream, state, ctx)
    } else {
        send_simple(stream, state, ctx, 401, "text/html; charset=utf-8", b"", &[("WWW-Authenticate", "Basic realm=\"Fake Realm\"")])
    }
}

fn handle_bearer(stream: &mut TcpStream, state: &mut ConnState, ctx: &ReqCtx<'_>) -> bool {
    let token = state.req.get_header(&state.read_buf, b"Authorization").and_then(|auth_val| match parse_authorization(auth_val) {
        Ok(Credentials::Bearer(tok)) => std::str::from_utf8(tok).ok().map(str::to_owned),
        _ => None,
    });

    match token {
        Some(tok) => {
            state.json_buf.clear();
            state.json_buf.extend_from_slice(b"{\n  \"authenticated\": true,\n  \"token\": ");
            write_json_str(&mut state.json_buf, &tok);
            state.json_buf.extend_from_slice(b"\n}\n");
            send_json_buf(stream, state, ctx, 200, &[])
        }
        None => send_simple(stream, state, ctx, 401, "text/html; charset=utf-8", b"", &[("WWW-Authenticate", "bearer")]),
    }
}

fn handle_digest_auth(stream: &mut TcpStream, state: &mut ConnState, ctx: &ReqCtx<'_>, rest: &str) -> bool {
    let segs: Vec<&str> = rest.split('/').collect();
    if !(3..=5).contains(&segs.len()) {
        return send_not_found(stream, state, ctx);
    }
    let (qop, user, passwd) = (segs[0], segs[1], segs[2]);
    let algorithm = if segs.len() >= 4 { segs[3] } else { "MD5" };
    let stale_after = if segs.len() == 5 { segs[4] } else { "never" };

    let alg_upper = algorithm.to_ascii_uppercase();
    if !matches!(alg_upper.as_str(), "MD5" | "SHA-256" | "SHA-512") {
        return send_simple(stream, state, ctx, 400, "text/plain", b"Invalid algorithm", &[]);
    }

    let auth_hdr = state.req.get_header(&state.read_buf, b"Authorization").map(<[u8]>::to_vec);
    if let Some(ref ah) = auth_hdr
        && let Ok(Credentials::Digest(params)) = parse_authorization(ah)
    {
        let mut username = "";
        let mut realm = "";
        let mut nonce = "";
        let mut uri = "";
        let mut response = "";
        let mut nc = "";
        let mut cnonce = "";
        let mut req_qop = "";
        for p in params.flatten() {
            let v = std::str::from_utf8(p.value).unwrap_or("");
            if p.name.eq_ignore_ascii_case(b"username") {
                username = v;
            } else if p.name.eq_ignore_ascii_case(b"realm") {
                realm = v;
            } else if p.name.eq_ignore_ascii_case(b"nonce") {
                nonce = v;
            } else if p.name.eq_ignore_ascii_case(b"uri") {
                uri = v;
            } else if p.name.eq_ignore_ascii_case(b"response") {
                response = v;
            } else if p.name.eq_ignore_ascii_case(b"nc") {
                nc = v;
            } else if p.name.eq_ignore_ascii_case(b"cnonce") {
                cnonce = v;
            } else if p.name.eq_ignore_ascii_case(b"qop") {
                req_qop = v;
            }
        }
        if username == user {
            let ha1 = digest_hash(&alg_upper, &format!("{user}:{realm}:{passwd}"));
            let ha2 = digest_hash(&alg_upper, &format!("{}:{uri}", ctx.method(&state.read_buf)));
            let expected = if !req_qop.is_empty() { digest_hash(&alg_upper, &format!("{ha1}:{nonce}:{nc}:{cnonce}:{req_qop}:{ha2}")) } else { digest_hash(&alg_upper, &format!("{ha1}:{nonce}:{ha2}")) };
            if expected.eq_ignore_ascii_case(response) {
                state.json_buf.clear();
                state.json_buf.extend_from_slice(b"{\n  \"authenticated\": true,\n  \"user\": ");
                write_json_str(&mut state.json_buf, user);
                state.json_buf.extend_from_slice(b"\n}\n");
                return send_json_buf(stream, state, ctx, 200, &[]);
            }
        }
    }

    let mut nonce_hex = [0u8; 32];
    let mut opaque_hex = [0u8; 32];
    generate_hex32(&mut nonce_hex);
    generate_hex32(&mut opaque_hex);
    let nonce_str = std::str::from_utf8(&nonce_hex).unwrap_or("00000000000000000000000000000000");
    let opaque_str = std::str::from_utf8(&opaque_hex).unwrap_or("00000000000000000000000000000000");
    let qop_val = if qop == "auth" || qop == "auth-int" { qop } else { "auth, auth-int" };
    let www = format!("Digest realm=\"me@kennethreitz.com\", nonce=\"{nonce_str}\", qop=\"{qop_val}\", opaque=\"{opaque_str}\", algorithm={alg_upper}, stale=FALSE");
    let stale_cookie = format!("stale_after={stale_after}; Path=/");
    send_simple(stream, state, ctx, 401, "text/html; charset=utf-8", b"", &[("WWW-Authenticate", www.as_str()), ("Set-Cookie", stale_cookie.as_str()), ("Set-Cookie", "fake=fake_value; Path=/")])
}

fn digest_hash(alg: &str, data: &str) -> String {
    match alg {
        "SHA-256" => {
            let mut h = Sha256::new();
            h.update(data.as_bytes());
            hex_encode(&h.finalize())
        }
        "SHA-512" => {
            let mut h = Sha512::new();
            h.update(data.as_bytes());
            hex_encode(&h.finalize())
        }
        _ => hex_encode(&md5_digest(data.as_bytes())),
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0xf) as usize] as char);
    }
    s
}

/// Pure-Rust RFC 1321 MD5 used solely for `/digest-auth` with `algorithm=MD5`.
fn md5_digest(input: &[u8]) -> [u8; 16] {
    const S: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10, 15, 21, 6, 10, 15, 21, 6,
        10, 15, 21, 6, 10, 15, 21,
    ];
    const K: [u32; 64] = [
        0xd76a_a478,
        0xe8c7_b756,
        0x2420_70db,
        0xc1bd_ceee,
        0xf57c_0faf,
        0x4787_c62a,
        0xa830_4613,
        0xfd46_9501,
        0x6980_98d8,
        0x8b44_f7af,
        0xffff_5bb1,
        0x895c_d7be,
        0x6b90_1122,
        0xfd98_7193,
        0xa679_438e,
        0x49b4_0821,
        0xf61e_2562,
        0xc040_b340,
        0x265e_5a51,
        0xe9b6_c7aa,
        0xd62f_105d,
        0x0244_1453,
        0xd8a1_e681,
        0xe7d3_fbc8,
        0x21e1_cde6,
        0xc337_07d6,
        0xf4d5_0d87,
        0x455a_14ed,
        0xa9e3_e905,
        0xfcef_a3f8,
        0x676f_02d9,
        0x8d2a_4c8a,
        0xfffa_3942,
        0x8771_f681,
        0x6d9d_6122,
        0xfde5_380c,
        0xa4be_ea44,
        0x4bde_cfa9,
        0xf6bb_4b60,
        0xbebf_bc70,
        0x289b_7ec6,
        0xeaa1_27fa,
        0xd4ef_3085,
        0x0488_1d05,
        0xd9d4_d039,
        0xe6db_99e5,
        0x1fa2_7cf8,
        0xc4ac_5665,
        0xf429_2244,
        0x432a_ff97,
        0xab94_23a7,
        0xfc93_a039,
        0x655b_59c3,
        0x8f0c_cc92,
        0xffef_f47d,
        0x8584_5dd1,
        0x6fa8_7e4f,
        0xfe2c_e6e0,
        0xa301_4314,
        0x4e08_11a1,
        0xf753_7e82,
        0xbd3a_f235,
        0x2ad7_d2bb,
        0xeb86_d391,
    ];
    let mut msg = input.to_vec();
    let bit_len = (input.len() as u64).wrapping_mul(8);
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_le_bytes());

    let (mut a0, mut b0, mut c0, mut d0) = (0x6745_2301u32, 0xefcd_ab89u32, 0x98ba_dcfe_u32, 0x1032_5476u32);
    for chunk in msg.as_chunks::<64>().0 {
        let mut m = [0u32; 16];
        for (i, w) in m.iter_mut().enumerate() {
            *w = u32::from_le_bytes([chunk[i * 4], chunk[i * 4 + 1], chunk[i * 4 + 2], chunk[i * 4 + 3]]);
        }
        let (mut a, mut b, mut c, mut d) = (a0, b0, c0, d0);
        for i in 0..64 {
            let (f, g) = match i {
                0..=15 => ((b & c) | ((!b) & d), i),
                16..=31 => ((d & b) | ((!d) & c), (5 * i + 1) % 16),
                32..=47 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | (!d)), (7 * i) % 16),
            };
            let f = f.wrapping_add(a).wrapping_add(K[i]).wrapping_add(m[g]);
            a = d;
            d = c;
            c = b;
            b = b.wrapping_add(f.rotate_left(S[i]));
        }
        a0 = a0.wrapping_add(a);
        b0 = b0.wrapping_add(b);
        c0 = c0.wrapping_add(c);
        d0 = d0.wrapping_add(d);
    }
    let mut out = [0u8; 16];
    out[0..4].copy_from_slice(&a0.to_le_bytes());
    out[4..8].copy_from_slice(&b0.to_le_bytes());
    out[8..12].copy_from_slice(&c0.to_le_bytes());
    out[12..16].copy_from_slice(&d0.to_le_bytes());
    out
}

// ---------- Cookies Handlers (marbhttp_header_secure::cookie) ----------

fn handle_cookies(stream: &mut TcpStream, state: &mut ConnState, ctx: &ReqCtx<'_>) -> bool {
    let mut cookies: Vec<(String, String)> = Vec::new();
    for val in state.req.get_all(&state.read_buf, b"Cookie") {
        let mut parsed_any = false;
        for (k, v) in parse_cookies(val).flatten() {
            parsed_any = true;
            let ks = String::from_utf8_lossy(k).into_owned();
            let vs = String::from_utf8_lossy(v).trim_matches('"').to_owned();
            if let Some(existing) = cookies.iter_mut().find(|(ek, _)| *ek == ks) {
                existing.1 = vs;
            } else {
                cookies.push((ks, vs));
            }
        }
        if !parsed_any && let Ok(s) = std::str::from_utf8(val) {
            for part in s.split(';') {
                if let Some((k, v)) = part.trim().split_once('=') {
                    let ks = k.trim().to_owned();
                    let vs = v.trim().trim_matches('"').to_owned();
                    if let Some(existing) = cookies.iter_mut().find(|(ek, _)| *ek == ks) {
                        existing.1 = vs;
                    } else {
                        cookies.push((ks, vs));
                    }
                }
            }
        }
    }
    cookies.sort_by(|a, b| a.0.cmp(&b.0));

    state.json_buf.clear();
    state.json_buf.extend_from_slice(b"{\n  \"cookies\": ");
    write_str_map(&mut state.json_buf, &cookies, 1);
    state.json_buf.extend_from_slice(b"\n}\n");
    send_json_buf(stream, state, ctx, 200, &[])
}

fn handle_cookies_set_query(stream: &mut TcpStream, state: &mut ConnState, ctx: &ReqCtx<'_>) -> bool {
    let params = parse_query_params(ctx.query(&state.read_buf));
    let mut headers: Vec<String> = Vec::with_capacity(params.len());
    for (k, vals) in &params {
        if let Some(v) = vals.last() {
            headers.push(format!("{k}={v}; Path=/"));
        }
    }
    let mut extra: Vec<(&str, &str)> = Vec::with_capacity(headers.len() + 1);
    for h in &headers {
        extra.push(("Set-Cookie", h.as_str()));
    }
    extra.push(("Location", "/cookies"));
    send_simple(stream, state, ctx, 302, "text/html; charset=utf-8", b"", &extra)
}

fn handle_cookies_set_path(stream: &mut TcpStream, state: &mut ConnState, ctx: &ReqCtx<'_>, name: &str, val: &str) -> bool {
    let k = percent_decode(name, false);
    let v = percent_decode(val, false);
    let sc = format!("{k}={v}; Path=/");
    send_simple(stream, state, ctx, 302, "text/html; charset=utf-8", b"", &[("Set-Cookie", sc.as_str()), ("Location", "/cookies")])
}

fn handle_cookies_delete(stream: &mut TcpStream, state: &mut ConnState, ctx: &ReqCtx<'_>) -> bool {
    let params = parse_query_params(ctx.query(&state.read_buf));
    let mut headers: Vec<String> = Vec::with_capacity(params.len());
    for (k, _) in &params {
        headers.push(format!("{k}=; Expires=Thu, 01-Jan-1970 00:00:00 GMT; Max-Age=0; Path=/"));
    }
    let mut extra: Vec<(&str, &str)> = Vec::with_capacity(headers.len() + 1);
    for h in &headers {
        extra.push(("Set-Cookie", h.as_str()));
    }
    extra.push(("Location", "/cookies"));
    send_simple(stream, state, ctx, 302, "text/html; charset=utf-8", b"", &extra)
}

// ---------- Redirect Handlers ----------

#[derive(Clone, Copy)]
enum RedirectKind {
    Default,
    Relative,
    Absolute,
}

fn handle_redirect(stream: &mut TcpStream, state: &mut ConnState, ctx: &ReqCtx<'_>, n: usize, kind: RedirectKind) -> bool {
    let use_absolute = match kind {
        RedirectKind::Absolute => true,
        RedirectKind::Relative => false,
        RedirectKind::Default => query_param_first(ctx.query(&state.read_buf), "absolute").is_some_and(|v| v.eq_ignore_ascii_case("true")),
    };
    let host = ctx.host(&state.read_buf);
    let loc = if n <= 1 {
        if use_absolute {
            format!("{}://{host}/get", resolve_scheme(state))
        } else {
            "/get".to_owned()
        }
    } else if use_absolute {
        format!("{}://{host}/absolute-redirect/{}", resolve_scheme(state), n - 1)
    } else {
        format!("/relative-redirect/{}", n - 1)
    };
    send_redirect(stream, state, ctx, 302, &loc)
}

fn handle_redirect_to(stream: &mut TcpStream, state: &mut ConnState, ctx: &ReqCtx<'_>) -> bool {
    let q = ctx.query(&state.read_buf);
    let url = query_param_first(q, "url").or_else(|| if !state.body_buf.is_empty() { std::str::from_utf8(&state.body_buf).ok().and_then(|s| query_param_first(s, "url")) } else { None });
    let Some(target) = url else {
        return send_simple(stream, state, ctx, 400, "text/plain", b"Missing required parameter 'url'", &[]);
    };
    let status = query_param_first(q, "status_code")
        .or_else(|| std::str::from_utf8(&state.body_buf).ok().and_then(|s| query_param_first(s, "status_code")))
        .and_then(|s| s.parse::<u16>().ok())
        .filter(|&c| (300..=399).contains(&c))
        .unwrap_or(302);
    send_redirect(stream, state, ctx, status, &target)
}

// ---------- Image Content Negotiation ----------

fn handle_image_negotiate(stream: &mut TcpStream, state: &mut ConnState, ctx: &ReqCtx<'_>) -> bool {
    let accept = state.req.get_header(&state.read_buf, b"Accept").and_then(|b| std::str::from_utf8(b).ok()).unwrap_or("*/*").to_ascii_lowercase();
    if accept.contains("image/webp") {
        send_simple(stream, state, ctx, 200, "image/webp", assets::IMAGE_WEBP, &[])
    } else if accept.contains("image/svg+xml") {
        send_simple(stream, state, ctx, 200, "image/svg+xml", assets::IMAGE_SVG, &[])
    } else if accept.contains("image/jpeg") {
        send_simple(stream, state, ctx, 200, "image/jpeg", assets::IMAGE_JPEG, &[])
    } else if accept.contains("image/png") || accept.contains("image/*") || accept.contains("*/*") {
        send_simple(stream, state, ctx, 200, "image/png", assets::IMAGE_PNG, &[])
    } else {
        send_simple(stream, state, ctx, 406, "application/json", assets::NOT_ACCEPTABLE_JSON, &[])
    }
}

// ---------- Response Writing Helpers ----------

fn send_json_buf(stream: &mut TcpStream, state: &mut ConnState, ctx: &ReqCtx<'_>, status: u16, extra: &[(&str, &str)]) -> bool {
    let body_len = state.json_buf.len();
    write_response_head(state, ctx, status, "application/json", Some(body_len), extra);
    if !ctx.is_head {
        state.resp_buf.extend_from_slice(&state.json_buf);
    }
    flush_resp(stream, state, ctx.keep_alive)
}

fn send_simple(stream: &mut TcpStream, state: &mut ConnState, ctx: &ReqCtx<'_>, status: u16, content_type: &str, body: &[u8], extra: &[(&str, &str)]) -> bool {
    write_response_head(state, ctx, status, content_type, Some(body.len()), extra);
    if !ctx.is_head {
        state.resp_buf.extend_from_slice(body);
    }
    flush_resp(stream, state, ctx.keep_alive)
}

fn send_no_body(stream: &mut TcpStream, state: &mut ConnState, ctx: &ReqCtx<'_>, status: u16, extra: &[(&str, &str)]) -> bool {
    write_response_head(state, ctx, status, "", None, extra);
    flush_resp(stream, state, ctx.keep_alive)
}

fn send_redirect(stream: &mut TcpStream, state: &mut ConnState, ctx: &ReqCtx<'_>, status: u16, location: &str) -> bool {
    let body = format!(
        "<!DOCTYPE HTML PUBLIC \"-//W3C//DTD HTML 3.2 Final//EN\">\n<title>Redirecting...</title>\n<h1>Redirecting...</h1>\n<p>You should be redirected automatically to target URL: <a href=\"{location}\">{location}</a>.  If not click the link."
    );
    send_simple(stream, state, ctx, status, "text/html; charset=utf-8", body.as_bytes(), &[("Location", location)])
}

fn send_not_found(stream: &mut TcpStream, state: &mut ConnState, ctx: &ReqCtx<'_>) -> bool {
    send_simple(
        stream,
        state,
        ctx,
        404,
        "text/html; charset=utf-8",
        b"<!DOCTYPE HTML PUBLIC \"-//W3C//DTD HTML 3.2 Final//EN\">\n<title>404 Not Found</title>\n<h1>Not Found</h1>\n<p>The requested URL was not found on the server.</p>\n",
        &[],
    )
}

fn send_method_not_allowed(stream: &mut TcpStream, state: &mut ConnState, ctx: &ReqCtx<'_>, allow: &str) -> bool {
    send_simple(
        stream,
        state,
        ctx,
        405,
        "text/html; charset=utf-8",
        b"<!DOCTYPE HTML PUBLIC \"-//W3C//DTD HTML 3.2 Final//EN\">\n<title>405 Method Not Allowed</title>\n<h1>Method Not Allowed</h1>\n<p>The method is not allowed for the requested URL.</p>\n",
        &[("Allow", allow)],
    )
}

fn write_response_head(state: &mut ConnState, ctx: &ReqCtx<'_>, status: u16, content_type: &str, content_length: Option<usize>, extra: &[(&str, &str)]) {
    let date = *state.date_header();
    let origin_bytes: &[u8] = ctx.origin_hdr(&state.read_buf).map_or(b"*", str::as_bytes);
    let out = &mut state.resp_buf;
    out.clear();
    let reason = status_reason(status);
    let _ = write!(out, "HTTP/1.1 {status} {reason}\r\nServer: mh-httpbin\r\nDate: ");
    out.extend_from_slice(&date);
    out.extend_from_slice(b"\r\n");
    if !content_type.is_empty() {
        out.extend_from_slice(b"Content-Type: ");
        out.extend_from_slice(content_type.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    if let Some(cl) = content_length {
        let _ = write!(out, "Content-Length: {cl}\r\n");
    }
    out.extend_from_slice(if ctx.keep_alive { b"Connection: keep-alive\r\n" } else { b"Connection: close\r\n" });
    out.extend_from_slice(b"Access-Control-Allow-Origin: ");
    out.extend_from_slice(origin_bytes);
    out.extend_from_slice(b"\r\nAccess-Control-Allow-Credentials: true\r\n");
    for &(k, v) in extra {
        out.extend_from_slice(k.as_bytes());
        out.extend_from_slice(b": ");
        out.extend_from_slice(v.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"\r\n");
}

#[inline]
fn flush_resp(stream: &mut TcpStream, state: &ConnState, keep_alive: bool) -> bool {
    stream.write_all(&state.resp_buf).is_ok() && keep_alive
}

fn status_reason(code: u16) -> &'static str {
    if code == 418 {
        "I'M A TEAPOT"
    } else {
        canonical_reason(code)
    }
}

// ---------- Header, URL, Query, Multipart & Base64 Utilities ----------

fn resolve_scheme(state: &ConnState) -> &'static str {
    if let Some(proto) = state.req.get_header(&state.read_buf, b"X-Forwarded-Proto")
        && proto.eq_ignore_ascii_case(b"https")
    {
        return "https";
    }
    "http"
}

fn resolve_origin(state: &ConnState, ctx: &ReqCtx<'_>) -> String {
    if let Some(xff) = state.req.get_header(&state.read_buf, b"X-Forwarded-For")
        && let Ok(s) = std::str::from_utf8(xff)
    {
        return s.to_owned();
    }
    ctx.peer_ip.to_owned()
}

fn build_url(state: &ConnState, ctx: &ReqCtx<'_>) -> String {
    let scheme = resolve_scheme(state);
    let host = ctx.host(&state.read_buf[..ctx.head_len]);
    let raw_target = ctx.raw_target(&state.read_buf[..ctx.head_len]);
    let mut url = String::with_capacity(scheme.len() + 3 + host.len() + raw_target.len());
    url.push_str(scheme);
    url.push_str("://");
    url.push_str(host);
    url.push_str(raw_target);
    url
}

/// Collects request headers with Werkzeug/Flask title-casing, joining duplicates with `", "`, sorted by key.
fn collect_sorted_headers(state: &ConnState) -> Vec<(String, String)> {
    let raw = &state.read_buf;
    let mut map: Vec<(String, String)> = Vec::with_capacity(state.req.count);
    for (name_b, val_b) in state.req.headers_iter(raw) {
        let name = title_case_header(name_b);
        let val = String::from_utf8_lossy(val_b);
        if let Some((_, existing)) = map.iter_mut().find(|(k, _)| *k == name) {
            existing.push_str(", ");
            existing.push_str(&val);
        } else {
            map.push((name, val.into_owned()));
        }
    }
    map.sort_by(|a, b| a.0.cmp(&b.0));
    map
}

fn title_case_header(name: &[u8]) -> String {
    let mut out = String::with_capacity(name.len());
    let mut cap_next = true;
    for &b in name {
        let ch = if cap_next { b.to_ascii_uppercase() } else { b.to_ascii_lowercase() } as char;
        out.push(ch);
        cap_next = b == b'-';
    }
    out
}

fn parse_query_params(query: &str) -> Vec<(String, Vec<String>)> {
    if query.is_empty() {
        return Vec::new();
    }
    let mut map: Vec<(String, Vec<String>)> = Vec::new();
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k_raw, v_raw) = match pair.split_once('=') {
            Some((k, v)) => (k, v),
            None => (pair, ""),
        };
        let k = percent_decode(k_raw, true);
        let v = percent_decode(v_raw, true);
        if let Some((_, vals)) = map.iter_mut().find(|(ek, _)| *ek == k) {
            vals.push(v);
        } else {
            map.push((k, vec![v]));
        }
    }
    map.sort_by(|a, b| a.0.cmp(&b.0));
    map
}

fn query_param_first(query: &str, name: &str) -> Option<String> {
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k_raw, v_raw) = match pair.split_once('=') {
            Some((k, v)) => (k, v),
            None => (pair, ""),
        };
        let k = percent_decode(k_raw, true);
        if k == name {
            return Some(percent_decode(v_raw, true));
        }
    }
    None
}

fn percent_decode(input: &str, plus_as_space: bool) -> String {
    let bytes = input.as_bytes();
    if !bytes.contains(&b'%') && (!plus_as_space || !bytes.contains(&b'+')) {
        return input.to_owned();
    }
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'+' if plus_as_space => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                if let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2])) {
                    out.push((hi << 4) | lo);
                    i += 3;
                } else {
                    out.push(b'%');
                    i += 1;
                }
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[inline]
fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn parse_multipart_body(body: &[u8], boundary: &[u8], form: &mut Vec<(String, Vec<String>)>, files: &mut Vec<(String, Vec<String>)>) {
    let Ok(mut dec) = MultipartDecoder::new(boundary, MultipartConfig::new()) else {
        return;
    };
    let mut pos = 0usize;
    let mut cur_name = String::new();
    let mut cur_is_file = false;
    let mut cur_ct = String::from("application/octet-stream");
    let mut cur_data: Vec<u8> = Vec::new();
    let mut in_part = false;

    let flush_part = |name: &str, is_file: bool, ct: &str, data: &[u8], form: &mut Vec<(String, Vec<String>)>, files: &mut Vec<(String, Vec<String>)>| {
        if name.is_empty() {
            return;
        }
        let val = match std::str::from_utf8(data) {
            Ok(s) => s.to_owned(),
            Err(_) => {
                let mut uri = format!("data:{ct};base64,");
                encode_base64_into(data, &mut uri);
                uri
            }
        };
        let target = if is_file { files } else { form };
        if let Some((_, vals)) = target.iter_mut().find(|(k, _)| k == name) {
            vals.push(val);
        } else {
            target.push((name.to_owned(), vec![val]));
        }
    };

    while pos < body.len() {
        match dec.step(&body[pos..]) {
            Ok(MultipartStep::PartStart { consumed }) => {
                pos += consumed;
                in_part = true;
            }
            Ok(MultipartStep::Header { name, value, consumed }) => {
                pos += consumed;
                in_part = true;
                if name.eq_ignore_ascii_case(b"Content-Disposition") {
                    if let Ok(cd_str) = std::str::from_utf8(value) {
                        for param in cd_str.split(';') {
                            let p = param.trim();
                            if let Some(v) = p.strip_prefix("name=") {
                                cur_name = v.trim_matches('"').to_owned();
                            } else if p.starts_with("filename=") {
                                cur_is_file = true;
                            }
                        }
                    }
                } else if name.eq_ignore_ascii_case(b"Content-Type")
                    && let Ok(s) = std::str::from_utf8(value)
                {
                    cur_ct = s.trim().to_owned();
                }
            }
            Ok(MultipartStep::HeadersEnd { consumed }) => {
                pos += consumed;
                in_part = true;
            }
            Ok(MultipartStep::Body { data, consumed }) => {
                cur_data.extend_from_slice(data);
                pos += consumed;
            }
            Ok(MultipartStep::PartEnd { consumed }) => {
                pos += consumed;
                if in_part {
                    flush_part(&cur_name, cur_is_file, &cur_ct, &cur_data, form, files);
                }
                cur_name.clear();
                cur_is_file = false;
                cur_ct = String::from("application/octet-stream");
                cur_data.clear();
                in_part = false;
            }
            Ok(MultipartStep::Done { .. }) | Ok(MultipartStep::Incomplete { .. }) | Err(_) => break,
        }
    }
    form.sort_by(|a, b| a.0.cmp(&b.0));
    files.sort_by(|a, b| a.0.cmp(&b.0));
}

/// Encodes `src` into standard Base64 using `marbhttp_header_secure::base64`.
fn encode_base64_into(src: &[u8], out: &mut String) {
    if src.is_empty() {
        return;
    }
    let enc_len = src.len().div_ceil(3) * 4;
    let mut buf = vec![0u8; enc_len];
    let (rem, written) = mh_base64::encode_slice(src, &mut buf);
    if !rem.is_empty() {
        let mut tail = [0u8; 4];
        match rem.len() {
            1 => {
                tail[0] = mh_base64::ct_enc(rem[0] >> 2);
                tail[1] = mh_base64::ct_enc((rem[0] & 0x03) << 4);
                tail[2] = b'=';
                tail[3] = b'=';
            }
            2 => {
                tail[0] = mh_base64::ct_enc(rem[0] >> 2);
                tail[1] = mh_base64::ct_enc(((rem[0] & 0x03) << 4) | (rem[1] >> 4));
                tail[2] = mh_base64::ct_enc((rem[1] & 0x0f) << 2);
                tail[3] = b'=';
            }
            _ => {}
        }
        buf[written..written + 4].copy_from_slice(&tail);
    }
    if let Ok(s) = std::str::from_utf8(&buf) {
        out.push_str(s);
    }
}

/// Decodes standard or URL-safe Base64 (with optional missing padding) using `marbhttp_header_secure::base64::ct_val`.
fn decode_base64_urlsafe(input: &[u8]) -> Option<Vec<u8>> {
    if input.is_empty() {
        return Some(Vec::new());
    }
    // Normalize URL-safe '-' -> '+', '_' -> '/' and add padding if missing
    let mut norm = Vec::with_capacity(input.len() + 3);
    for &b in input {
        match b {
            b'-' => norm.push(b'+'),
            b'_' => norm.push(b'/'),
            b' ' | b'\r' | b'\n' | b'\t' => {}
            _ => norm.push(b),
        }
    }
    while norm.len() % 4 != 0 {
        norm.push(b'=');
    }
    let pad = mh_base64::pad_len(&norm)?;
    let mut out = Vec::with_capacity((norm.len() / 4) * 3);
    let n_quads = norm.len() / 4;
    for q in 0..n_quads {
        let off = q * 4;
        let is_last = q + 1 == n_quads;
        let (v0, e0) = mh_base64::ct_val(norm[off]);
        let (v1, e1) = mh_base64::ct_val(norm[off + 1]);
        if (e0 | e1) != 0 {
            return None;
        }
        if is_last && pad == 2 {
            out.push((v0 << 2) | (v1 >> 4));
        } else if is_last && pad == 1 {
            let (v2, e2) = mh_base64::ct_val(norm[off + 2]);
            if e2 != 0 {
                return None;
            }
            out.push((v0 << 2) | (v1 >> 4));
            out.push((v1 << 4) | (v2 >> 2));
        } else {
            let (v2, e2) = mh_base64::ct_val(norm[off + 2]);
            let (v3, e3) = mh_base64::ct_val(norm[off + 3]);
            if (e2 | e3) != 0 {
                return None;
            }
            let mut triple = [0u8; 3];
            mh_base64::decode_quad([v0, v1, v2, v3], &mut triple);
            out.extend_from_slice(&triple);
        }
    }
    Some(out)
}

fn write_compact_kv(out: &mut Vec<u8>, pairs: &[(String, Vec<String>)]) {
    out.push(b'{');
    for (idx, (k, vals)) in pairs.iter().enumerate() {
        if idx > 0 {
            out.extend_from_slice(b", ");
        }
        write_json_str(out, k);
        out.extend_from_slice(b": ");
        if vals.len() == 1 {
            write_json_str(out, &vals[0]);
        } else {
            out.push(b'[');
            for (vi, v) in vals.iter().enumerate() {
                if vi > 0 {
                    out.extend_from_slice(b", ");
                }
                write_json_str(out, v);
            }
            out.push(b']');
        }
    }
    out.push(b'}');
}

fn write_compact_str_map(out: &mut Vec<u8>, pairs: &[(String, String)]) {
    out.push(b'{');
    for (idx, (k, v)) in pairs.iter().enumerate() {
        if idx > 0 {
            out.extend_from_slice(b", ");
        }
        write_json_str(out, k);
        out.extend_from_slice(b": ");
        write_json_str(out, v);
    }
    out.push(b'}');
}
