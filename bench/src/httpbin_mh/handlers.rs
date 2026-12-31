//! All 58 routes / 46 endpoint families of `httpbin`, backed by `marbhttp` primitives,
//! with full `httpbin-py` / `rattle-benchmark` differential parity.

use std::io::{ErrorKind, IoSlice, Write as _};
use std::net::TcpStream;
use std::thread;
use std::time::Duration;

use marbhttp_body::digest::{Sha256, Sha512};
use marbhttp_body::multipart::{extract_multipart_boundary, MultipartConfig, MultipartDecoder, MultipartStep};
use marbhttp_header_secure::auth::{decode_basic_into, parse_authorization, Credentials};
use marbhttp_header_secure::base64 as mh_base64;
use marbhttp_header_secure::cookie::parse_cookies;
use marbhttp_header_secure::{canonical_reason, SecureOutcome};

use super::assets;
use super::json::{write_json_str, write_kv_map, write_pretty_json, write_str_map};
use super::mt19937::{generate_hex32, generate_uuid_v4, next_entropy_u64, Mt19937};
use super::parity::{
    accepts_any_type, caller_may_not_set, content_type_refusal, cookie_attribute_name, cookie_domain_error, encode_location_uri, escape_html, format_py_g, format_set_cookie, is_env_cookie, is_env_header,
    is_inert_media_type, is_true_param, parse_cookie_attributes, parse_integer, parse_seconds, prefers_json, redirect_allowed, request_cookie_host, servable_status, set_cookie_error, status_phrase,
    unsafe_redirect_target, uri_to_iri_part, whole_milliseconds, CookieAttrs, STATUS_REFUSAL,
};
use super::{return_large_buf, take_large_buf, ConnState, MAX_IDLE_BUF_CAP};

const MAX_RANDOM_BYTES: usize = 100 * 1024;
const MAX_STREAM_LINES: usize = 100;
const MAX_LINKS: usize = 200;
const MAX_DELAY_SECS: f64 = 10.0;
const MAX_DRIP_BYTES: usize = 10 * 1024 * 1024;

const ALLOW_GET: &str = "GET, HEAD, OPTIONS";
const ALLOW_AUTH: &str = "DELETE, GET, HEAD, OPTIONS, PATCH, POST, PUT, TRACE";
const ALLOW_BODY_ECHO: &str = "DELETE, GET, HEAD, OPTIONS, PATCH, POST, PUT, QUERY, TRACE";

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
    is_chunked: bool,
    http_version: u8,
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
    #[inline]
    fn is_http10(&self) -> bool {
        self.http_version == 0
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

    let ctx = ReqCtx {
        head_len,
        method: (m_r.start, m_r.end),
        raw_target: (t_r.start, t_r.end),
        path_end,
        query_start,
        host,
        origin_hdr,
        peer_ip,
        keep_alive,
        is_head,
        is_chunked: outcome.is_chunked,
        http_version: outcome.version,
    };

    // /dump/request answers EVERY HTTP method (including OPTIONS, MKCOL, etc.)
    if ctx.path(&state.read_buf) == "/dump/request" {
        return handle_dump_request(stream, state, &ctx);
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
        "/anything" => return handle_body_echo_route(stream, state, &ctx, handle_anything),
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
        "/bearer" => return handle_auth_route(stream, state, &ctx, handle_bearer),
        "/redirect-to" => return handle_auth_route(stream, state, &ctx, handle_redirect_to),
        "/drip" => return handle_get_only(stream, state, &ctx, handle_drip),
        "/image" => return handle_get_only(stream, state, &ctx, handle_image_negotiate),
        "/image/png" => return handle_get_only(stream, state, &ctx, |s, st, c| send_fixed_content(s, st, c, "image/png", assets::IMAGE_PNG)),
        "/image/jpeg" => return handle_get_only(stream, state, &ctx, |s, st, c| send_fixed_content(s, st, c, "image/jpeg", assets::IMAGE_JPEG)),
        "/image/webp" => return handle_get_only(stream, state, &ctx, |s, st, c| send_fixed_content(s, st, c, "image/webp", assets::IMAGE_WEBP)),
        "/image/svg" => return handle_get_only(stream, state, &ctx, |s, st, c| send_fixed_content(s, st, c, "image/svg+xml", assets::IMAGE_SVG)),
        "/" => return handle_get_only(stream, state, &ctx, |s, st, c| send_simple(s, st, c, 200, "text/html; charset=utf-8", assets::INDEX_HTML, &[])),
        "/legacy" => return handle_get_only(stream, state, &ctx, |s, st, c| send_simple(s, st, c, 200, "text/html; charset=utf-8", assets::LEGACY_HTML, &[])),
        "/html" => return handle_get_only(stream, state, &ctx, |s, st, c| send_fixed_content(s, st, c, "text/html; charset=utf-8", assets::MOBY_HTML)),
        "/xml" => return handle_get_only(stream, state, &ctx, |s, st, c| send_fixed_content(s, st, c, "application/xml", assets::SAMPLE_XML)),
        "/json" => return handle_get_only(stream, state, &ctx, |s, st, c| send_fixed_content(s, st, c, "application/json", assets::SAMPLE_JSON)),
        "/robots.txt" => return handle_get_only(stream, state, &ctx, |s, st, c| send_fixed_content(s, st, c, "text/plain", assets::ROBOTS_TXT)),
        "/deny" => return handle_get_only(stream, state, &ctx, |s, st, c| send_fixed_content(s, st, c, "text/plain", assets::DENY_TXT)),
        "/encoding/utf8" => return handle_get_only(stream, state, &ctx, |s, st, c| send_fixed_content(s, st, c, "text/html; charset=utf-8", assets::UTF8_HTML)),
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
        // /status/<codes> or /status/<codes>/<rest>
        let codes = rest.split('/').next().unwrap_or("");
        if !codes.is_empty() {
            return handle_auth_route(stream, state, &ctx, |s, st, c| handle_status(s, st, c, codes));
        }
    } else if path.starts_with("/anything/") {
        return handle_body_echo_route(stream, state, &ctx, handle_anything);
    } else if let Some(rest) = path.strip_prefix("/delay/") {
        if !rest.is_empty() && !rest.contains('/') {
            return handle_body_echo_route(stream, state, &ctx, |s, st, c| handle_delay(s, st, c, rest));
        }
    } else if let Some(rest) = path.strip_prefix("/base64/") {
        if !rest.is_empty() && !rest.contains('/') {
            return handle_get_only(stream, state, &ctx, |s, st, c| handle_base64(s, st, c, rest));
        }
    } else if let Some(rest) = path.strip_prefix("/range/") {
        if let Ok(n) = rest.parse::<usize>() {
            return handle_get_only(stream, state, &ctx, |s, st, c| handle_range(s, st, c, n));
        }
    } else if let Some(rest) = path.strip_prefix("/cache/") {
        if let Ok(v) = rest.parse::<u64>() {
            return handle_get_only(stream, state, &ctx, |s, st, c| handle_cache_value(s, st, c, v));
        }
    } else if let Some(etag) = path.strip_prefix("/etag/") {
        if !etag.is_empty() && !etag.contains('/') {
            return handle_get_only(stream, state, &ctx, |s, st, c| handle_etag(s, st, c, etag));
        }
    } else if let Some(rest) = path.strip_prefix("/redirect/") {
        if let Ok(n) = rest.parse::<usize>() {
            return handle_get_only(stream, state, &ctx, |s, st, c| handle_redirect(s, st, c, n, RedirectKind::Default));
        }
    } else if let Some(rest) = path.strip_prefix("/relative-redirect/") {
        if let Ok(n) = rest.parse::<usize>() {
            return handle_get_only(stream, state, &ctx, |s, st, c| handle_redirect(s, st, c, n, RedirectKind::Relative));
        }
    } else if let Some(rest) = path.strip_prefix("/absolute-redirect/") {
        if let Ok(n) = rest.parse::<usize>() {
            return handle_get_only(stream, state, &ctx, |s, st, c| handle_redirect(s, st, c, n, RedirectKind::Absolute));
        }
    } else if let Some(rest) = path.strip_prefix("/basic-auth/") {
        if let Some((u, p)) = rest.split_once('/')
            && !p.contains('/')
        {
            return handle_auth_route(stream, state, &ctx, |s, st, c| handle_basic_auth(s, st, c, u, p, false));
        }
    } else if let Some(rest) = path.strip_prefix("/hidden-basic-auth/") {
        if let Some((u, p)) = rest.split_once('/')
            && !p.contains('/')
        {
            return handle_auth_route(stream, state, &ctx, |s, st, c| handle_basic_auth(s, st, c, u, p, true));
        }
    } else if let Some(rest) = path.strip_prefix("/digest-auth/") {
        let seg_count = rest.split('/').count();
        if (3..=5).contains(&seg_count) {
            return handle_auth_route(stream, state, &ctx, |s, st, c| handle_digest_auth(s, st, c, rest));
        }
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
    match ctx.method(&state.read_buf) {
        "GET" | "HEAD" => f(stream, state, ctx),
        "OPTIONS" => handle_options_for_route(stream, state, ctx, ALLOW_GET),
        _ => send_method_not_allowed(stream, state, ctx, ALLOW_GET),
    }
}

#[inline]
fn handle_auth_route<F>(stream: &mut TcpStream, state: &mut ConnState, ctx: &ReqCtx<'_>, f: F) -> bool
where
    F: FnOnce(&mut TcpStream, &mut ConnState, &ReqCtx<'_>) -> bool,
{
    match ctx.method(&state.read_buf) {
        "GET" | "HEAD" | "POST" | "PUT" | "DELETE" | "PATCH" | "TRACE" => f(stream, state, ctx),
        "OPTIONS" => handle_options_for_route(stream, state, ctx, ALLOW_AUTH),
        _ => send_method_not_allowed(stream, state, ctx, ALLOW_AUTH),
    }
}

#[inline]
fn handle_body_echo_route<F>(stream: &mut TcpStream, state: &mut ConnState, ctx: &ReqCtx<'_>, f: F) -> bool
where
    F: FnOnce(&mut TcpStream, &mut ConnState, &ReqCtx<'_>) -> bool,
{
    match ctx.method(&state.read_buf) {
        "GET" | "HEAD" | "POST" | "PUT" | "DELETE" | "PATCH" | "TRACE" | "QUERY" => f(stream, state, ctx),
        "OPTIONS" => handle_options_for_route(stream, state, ctx, ALLOW_BODY_ECHO),
        _ => send_method_not_allowed(stream, state, ctx, ALLOW_BODY_ECHO),
    }
}

fn handle_options_for_route(stream: &mut TcpStream, state: &mut ConnState, ctx: &ReqCtx<'_>, allow: &str) -> bool {
    send_simple(stream, state, ctx, 200, "text/html; charset=utf-8", b"", &[("Allow", allow)])
}

fn send_fixed_content(stream: &mut TcpStream, state: &mut ConnState, ctx: &ReqCtx<'_>, content_type: &str, body: &[u8]) -> bool {
    let status = match query_param_first(ctx.query(&state.read_buf), "status") {
        Some(val) => match servable_status(&val) {
            Some(s) => s,
            None => return send_simple(stream, state, ctx, 400, "text/plain; charset=utf-8", STATUS_REFUSAL.as_bytes(), &[]),
        },
        None => 200,
    };
    send_simple(stream, state, ctx, status, content_type, body, &[])
}

// ---------- /dump/request ----------

fn handle_dump_request(stream: &mut TcpStream, state: &mut ConnState, ctx: &ReqCtx<'_>) -> bool {
    let raw = &state.read_buf[..ctx.head_len];
    let method = ctx.method(raw).to_owned();
    let uri = ctx.raw_target(raw).to_owned();
    let explicit_host = ctx.host.and_then(|(s, e)| std::str::from_utf8(&raw[s..e]).ok()).map(str::to_owned);

    let mut hdrs: Vec<(String, String)> = Vec::with_capacity(state.req.count);
    for (name_b, val_b) in state.req.headers_iter(raw) {
        let name = title_case_header(name_b);
        if matches!(name.as_str(), "Host" | "Transfer-Encoding" | "Trailer") {
            continue;
        }
        let val = String::from_utf8_lossy(val_b);
        if let Some((_, existing)) = hdrs.iter_mut().find(|(k, _)| *k == name) {
            existing.push(',');
            existing.push_str(&val);
        } else {
            hdrs.push((name, val.into_owned()));
        }
    }
    hdrs.sort_by(|a, b| a.0.cmp(&b.0));

    state.json_buf.clear();
    let ver_str = if ctx.is_http10() { "HTTP/1.0" } else { "HTTP/1.1" };
    let _ = write!(state.json_buf, "{method} {uri} {ver_str}\r\n");
    if let Some(ref host) = explicit_host {
        let _ = write!(state.json_buf, "Host: {host}\r\n");
    }
    if ctx.is_chunked {
        state.json_buf.extend_from_slice(b"Transfer-Encoding: chunked\r\n");
    }
    for (k, v) in &hdrs {
        state.json_buf.extend_from_slice(k.as_bytes());
        state.json_buf.extend_from_slice(b": ");
        state.json_buf.extend_from_slice(v.as_bytes());
        state.json_buf.extend_from_slice(b"\r\n");
    }
    state.json_buf.extend_from_slice(b"\r\n");
    if ctx.is_chunked {
        if !state.body_buf.is_empty() {
            let _ = write!(state.json_buf, "{:x}\r\n", state.body_buf.len());
            state.json_buf.extend_from_slice(&state.body_buf);
            state.json_buf.extend_from_slice(b"\r\n");
        }
        state.json_buf.extend_from_slice(b"0\r\n\r\n");
    } else {
        state.json_buf.extend_from_slice(&state.body_buf);
    }

    let body_len = state.json_buf.len();
    write_response_head(state, ctx, 200, "text/plain; charset=utf-8", Some(body_len), &[]);
    flush_head_and_body(stream, &state.resp_buf, if ctx.is_head { &[] } else { &state.json_buf }, ctx.keep_alive)
}

// ---------- Core Inspection & Method Handlers ----------

fn handle_get(stream: &mut TcpStream, state: &mut ConnState, ctx: &ReqCtx<'_>) -> bool {
    let origin = resolve_origin(state, ctx);
    let url = build_url(state, ctx);
    let args = parse_query_params(ctx.query(&state.read_buf));
    let hdrs = collect_sorted_headers(state, ctx);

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
    let hdrs = collect_sorted_headers(state, ctx);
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
    let ua = state.req.get_header(&state.read_buf, b"User-Agent").map(decode_latin1);
    state.json_buf.clear();
    state.json_buf.extend_from_slice(b"{\n  \"user-agent\": ");
    match ua {
        Some(ref s) => write_json_str(&mut state.json_buf, s),
        None => state.json_buf.extend_from_slice(b"null"),
    }
    state.json_buf.extend_from_slice(b"\n}\n");
    send_json_buf(stream, state, ctx, 200, &[])
}

fn handle_method_body(stream: &mut TcpStream, state: &mut ConnState, ctx: &ReqCtx<'_>, allowed: &str) -> bool {
    let m = ctx.method(&state.read_buf);
    if m == "OPTIONS" {
        let allow_hdr = format!("{allowed}, OPTIONS");
        return handle_options_for_route(stream, state, ctx, &allow_hdr);
    }
    if m != allowed {
        let allow_hdr = format!("{allowed}, OPTIONS");
        return send_method_not_allowed(stream, state, ctx, &allow_hdr);
    }
    write_body_echo_json(state, ctx, true, false);
    send_json_buf(stream, state, ctx, 200, &[])
}

fn handle_anything(stream: &mut TcpStream, state: &mut ConnState, ctx: &ReqCtx<'_>) -> bool {
    write_body_echo_json(state, ctx, true, true);
    send_json_buf(stream, state, ctx, 200, &[])
}

fn write_body_echo_json(state: &mut ConnState, ctx: &ReqCtx<'_>, include_json: bool, include_method: bool) {
    let origin = resolve_origin(state, ctx);
    let url = build_url(state, ctx);
    let args = parse_query_params(ctx.query(&state.read_buf));
    let hdrs = collect_sorted_headers(state, ctx);
    let ct_bytes = state.req.get_header(&state.read_buf, b"Content-Type").unwrap_or(b"");

    let mut form: Vec<(String, Vec<String>)> = Vec::new();
    let mut files: Vec<(String, Vec<String>)> = Vec::new();
    let mut data_str: Option<String> = None;
    let mut parse_as_json = false;
    let mut body_utf8: Option<&str> = None;

    if starts_with_ignore_ascii_case(ct_bytes, b"application/x-www-form-urlencoded") {
        if let Ok(s) = std::str::from_utf8(&state.body_buf) {
            form = parse_query_params(s);
        }
        data_str = Some(String::new());
    } else if starts_with_ignore_ascii_case(ct_bytes, b"multipart/form-data") {
        if let Ok(boundary) = extract_multipart_boundary(ct_bytes, 70) {
            parse_multipart_body(&state.body_buf, boundary, &mut form, &mut files);
        }
        data_str = Some(String::new());
    } else if !state.body_buf.is_empty() {
        match std::str::from_utf8(&state.body_buf) {
            Ok(s) => {
                body_utf8 = Some(s);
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

    // Pre-size `json_buf` once for large bodies (borrowing a warm buffer from the shared pool)
    // to eliminate intermediate reallocations during escaping and pretty-printing.
    let est_cap = if body_utf8.is_some() && include_json { state.body_buf.len().saturating_mul(4).saturating_add(1024) } else { state.body_buf.len().saturating_add(1024) };
    if est_cap > state.json_buf.capacity() {
        if est_cap > MAX_IDLE_BUF_CAP {
            let old = std::mem::replace(&mut state.json_buf, take_large_buf(est_cap));
            return_large_buf(old);
        } else {
            state.json_buf.reserve(est_cap);
        }
    }

    state.json_buf.clear();
    state.json_buf.extend_from_slice(b"{\n  \"args\": ");
    write_kv_map(&mut state.json_buf, &args, 1);
    state.json_buf.extend_from_slice(b",\n  \"data\": ");
    if let Some(ref d) = data_str {
        write_json_str(&mut state.json_buf, d);
    } else if let Some(s) = body_utf8 {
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
    if include_json {
        state.json_buf.extend_from_slice(b",\n  \"json\": ");
        if parse_as_json {
            if let Some(s) = body_utf8 {
                if !write_pretty_json(&mut state.json_buf, s, 1) {
                    state.json_buf.extend_from_slice(b"null");
                }
            } else {
                state.json_buf.extend_from_slice(b"null");
            }
        } else {
            state.json_buf.extend_from_slice(b"null");
        }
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

#[inline]
fn starts_with_ignore_ascii_case(haystack: &[u8], prefix: &[u8]) -> bool {
    haystack.len() >= prefix.len() && haystack[..prefix.len()].eq_ignore_ascii_case(prefix)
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
    let hdrs = collect_sorted_headers(state, ctx);

    let (flag_key, encoding_hdr, flag_after_origin) = match kind {
        Compression::Gzip => ("gzipped", "gzip", false),
        Compression::Deflate => ("deflated", "deflate", false),
        Compression::Brotli => ("brotli", "br", false),
        Compression::Zstd => ("zstd", "zstd", true),
    };

    state.json_buf.clear();
    if flag_after_origin {
        state.json_buf.extend_from_slice(b"{\n  \"headers\": ");
        write_str_map(&mut state.json_buf, &hdrs, 1);
        state.json_buf.extend_from_slice(b",\n  \"method\": ");
        write_json_str(&mut state.json_buf, ctx.method(&state.read_buf));
        state.json_buf.extend_from_slice(b",\n  \"origin\": ");
        write_json_str(&mut state.json_buf, &origin);
        state.json_buf.extend_from_slice(b",\n  \"");
        state.json_buf.extend_from_slice(flag_key.as_bytes());
        state.json_buf.extend_from_slice(b"\": true\n}\n");
    } else {
        state.json_buf.extend_from_slice(b"{\n  \"");
        state.json_buf.extend_from_slice(flag_key.as_bytes());
        state.json_buf.extend_from_slice(b"\": true,\n  \"headers\": ");
        write_str_map(&mut state.json_buf, &hdrs, 1);
        state.json_buf.extend_from_slice(b",\n  \"method\": ");
        write_json_str(&mut state.json_buf, ctx.method(&state.read_buf));
        state.json_buf.extend_from_slice(b",\n  \"origin\": ");
        write_json_str(&mut state.json_buf, &origin);
        state.json_buf.extend_from_slice(b"\n}\n");
    }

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
    let mut rng = match query_param_first_ci(ctx.query(&state.read_buf), "seed") {
        Some(seed_str) => Mt19937::from_decimal_seed(&seed_str).unwrap_or_else(Mt19937::from_entropy),
        None => Mt19937::from_entropy(),
    };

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
    let chunk_size = query_param_first_ci(q, "chunk_size").and_then(|s| s.parse::<usize>().ok()).filter(|&c| c > 0).unwrap_or(10 * 1024);
    let mut rng = match query_param_first_ci(q, "seed") {
        Some(seed_str) => Mt19937::from_decimal_seed(&seed_str).unwrap_or_else(Mt19937::from_entropy),
        None => Mt19937::from_entropy(),
    };

    if ctx.is_http10() {
        // RFC 9112 §6.1: never emit Transfer-Encoding: chunked to HTTP/1.0 clients.
        write_response_head(state, ctx, 200, "application/octet-stream", Some(total), &[]);
        if !ctx.is_head && total > 0 {
            let start = state.resp_buf.len();
            state.resp_buf.resize(start + total, 0);
            rng.fill_py_bytes(&mut state.resp_buf[start..]);
        }
        return flush_resp(stream, state, ctx.keep_alive);
    }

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
    let hdrs = collect_headers(state, ctx, false);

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
    let raw_duration = match query_param_first_ci(q, "duration") {
        Some(s) => match s.parse::<f64>() {
            Ok(v) if v.is_finite() && v >= 0.0 => v,
            _ => return send_internal_error(stream, state, ctx),
        },
        None => 2.0,
    };
    let numbytes_i64 = match query_param_first_ci(q, "numbytes") {
        Some(s) => match s.parse::<i64>() {
            Ok(v) => v,
            Err(_) => return send_internal_error(stream, state, ctx),
        },
        None => 10,
    };
    if numbytes_i64 <= 0 {
        return send_simple(stream, state, ctx, 400, "text/html; charset=utf-8", b"number of bytes must be positive", &[]);
    }
    let numbytes = (numbytes_i64 as usize).min(MAX_DRIP_BYTES);
    let code = match query_param_first_ci(q, "code") {
        Some(s) => match s.parse::<u16>() {
            Ok(c) if (100..=599).contains(&c) => c,
            _ => return send_internal_error(stream, state, ctx),
        },
        None => 200,
    };
    let raw_delay = match query_param_first_ci(q, "delay") {
        Some(s) => match s.parse::<f64>() {
            Ok(v) if v.is_finite() && v >= 0.0 => v,
            _ => return send_internal_error(stream, state, ctx),
        },
        None => 0.0,
    };
    // RFC 9112 §6.1: never emit Transfer-Encoding: chunked to HTTP/1.0 clients.
    let chunked = !ctx.is_http10() && query_param_first_ci(q, "chunked").is_some_and(|v| is_true_param(&v));

    let delay = whole_milliseconds(raw_delay);
    let duration = whole_milliseconds(raw_duration);
    let pause = if numbytes > 1 {
        let dur_ns = (duration * 1e9).round() as u64;
        let step_ns = dur_ns.div_ceil((numbytes - 1) as u64);
        (step_ns as f64) / 1e9
    } else {
        duration
    };

    if delay > 0.0 {
        thread::sleep(Duration::from_secs_f64(delay));
    }

    let st = format!(
        "total_duration;dur={:.2};desc=\"total request duration\", initial_delay;dur={:.2};desc=\"initial delay\", write_duration;dur={:.2};desc=\"duration of writes after initial delay\", pause_per_write;dur={:.2};desc=\"computed pause between writes\"",
        (delay + duration) * 1000.0,
        delay * 1000.0,
        duration * 1000.0,
        pause * 1000.0,
    );

    if chunked {
        write_response_head(state, ctx, code, "application/octet-stream", None, &[("Server-Timing", st.as_str()), ("Transfer-Encoding", "chunked")]);
    } else {
        write_response_head(state, ctx, code, "application/octet-stream", Some(numbytes), &[("Server-Timing", st.as_str())]);
    }
    if stream.write_all(&state.resp_buf).is_err() {
        return false;
    }
    if ctx.is_head {
        return ctx.keep_alive;
    }
    if pause == 0.0 {
        if chunked {
            let mut hdr = Vec::new();
            let _ = write!(hdr, "{numbytes:x}\r\n");
            if stream.write_all(&hdr).is_err() {
                return false;
            }
            state.json_buf.clear();
            state.json_buf.resize(numbytes, b'*');
            if stream.write_all(&state.json_buf).is_err() || stream.write_all(b"\r\n0\r\n\r\n").is_err() {
                return false;
            }
        } else {
            state.json_buf.clear();
            state.json_buf.resize(numbytes, b'*');
            if stream.write_all(&state.json_buf).is_err() {
                return false;
            }
        }
        return ctx.keep_alive;
    }
    let pause_dur = Duration::from_secs_f64(pause);
    for i in 0..numbytes {
        let ok = if chunked { stream.write_all(b"1\r\n*\r\n").is_ok() } else { stream.write_all(b"*").is_ok() };
        if !ok {
            return false;
        }
        if i + 1 < numbytes && !pause_dur.is_zero() {
            thread::sleep(pause_dur);
        }
    }
    if chunked && stream.write_all(b"0\r\n\r\n").is_err() {
        return false;
    }
    ctx.keep_alive
}

fn handle_delay(stream: &mut TcpStream, state: &mut ConnState, ctx: &ReqCtx<'_>, raw_delay: &str) -> bool {
    let decoded = percent_decode(raw_delay, false);
    let parsed = match parse_seconds(&decoded) {
        Ok(v) => v,
        Err(e) => return send_error_json(stream, state, ctx, 400, &format!("invalid duration: {e}")),
    };
    if parsed < 0.0 {
        let detail = format!("invalid duration: duration {}s shorter than 0s", format_py_g(parsed));
        return send_error_json(stream, state, ctx, 400, &detail);
    }
    let delay = whole_milliseconds(parsed.min(MAX_DELAY_SECS));
    if delay > 0.0 {
        thread::sleep(Duration::from_secs_f64(delay));
    }
    write_body_echo_json(state, ctx, false, false);
    let st = format!("initial_delay;dur={:.2};desc=\"initial delay\"", delay * 1000.0);
    send_json_buf(stream, state, ctx, 200, &[("Server-Timing", st.as_str())])
}

fn handle_base64(stream: &mut TcpStream, state: &mut ConnState, ctx: &ReqCtx<'_>, encoded: &str) -> bool {
    let unescaped = percent_decode(encoded, false);
    match decode_base64_urlsafe(unescaped.as_bytes()).and_then(|b| String::from_utf8(b).ok()) {
        Some(decoded) => send_simple(stream, state, ctx, 200, "text/plain; charset=utf-8", decoded.as_bytes(), &[]),
        None => send_simple(stream, state, ctx, 200, "text/plain; charset=utf-8", b"Incorrect Base64 data try: SFRUUEJJTiBpcyBhd2Vzb21l", &[]),
    }
}

fn handle_range(stream: &mut TcpStream, state: &mut ConnState, ctx: &ReqCtx<'_>, numbytes: usize) -> bool {
    let etag = format!("range{numbytes}");
    if numbytes == 0 || numbytes > MAX_RANDOM_BYTES {
        let msg = format!("number of bytes must be in the range (0, {MAX_RANDOM_BYTES}]");
        return send_simple(stream, state, ctx, 404, "text/html; charset=utf-8", msg.as_bytes(), &[("ETag", etag.as_str()), ("Accept-Ranges", "bytes")]);
    }

    let range_hdr = state.req.get_header(&state.read_buf, b"Range").and_then(|b| std::str::from_utf8(b).ok()).unwrap_or("");
    let (first, last) = parse_httpbin_range(range_hdr, numbytes as i64);

    if first > last || first < 0 || first >= numbytes as i64 || last < 0 || last >= numbytes as i64 {
        let cr = format!("bytes */{numbytes}");
        return send_simple(stream, state, ctx, 416, "text/html; charset=utf-8", b"", &[("ETag", etag.as_str()), ("Accept-Ranges", "bytes"), ("Content-Range", cr.as_str())]);
    }

    let start = first as usize;
    let end = last as usize;
    let len = end - start + 1;
    let status = if start == 0 && end == numbytes - 1 { 200u16 } else { 206u16 };
    let cr = format!("bytes {start}-{end}/{numbytes}");
    write_response_head(state, ctx, status, "application/octet-stream", Some(len), &[("ETag", etag.as_str()), ("Accept-Ranges", "bytes"), ("Content-Range", cr.as_str())]);
    if !ctx.is_head {
        let base = state.resp_buf.len();
        state.resp_buf.resize(base + len, 0);
        for (i, slot) in state.resp_buf[base..].iter_mut().enumerate() {
            *slot = b'a' + (((start + i) % 26) as u8);
        }
    }
    flush_resp(stream, state, ctx.keep_alive)
}

fn parse_httpbin_range(range_header: &str, upper_bound: i64) -> (i64, i64) {
    let trimmed = range_header.trim();
    let (mut left, mut right): (Option<i64>, Option<i64>) = (None, None);
    if trimmed.starts_with("bytes")
        && let Some((_, rest)) = trimmed.split_once('=')
        && !rest.contains('=')
    {
        let mut parts = rest.split('-');
        if let Some(p0) = parts.next() {
            left = p0.trim().parse::<i64>().ok();
        }
        if let Some(p1) = parts.next() {
            right = p1.trim().parse::<i64>().ok();
        }
    }
    match (left, right) {
        (None, None) => (0, upper_bound - 1),
        (None, Some(r)) => ((upper_bound - r).max(0), upper_bound - 1),
        (Some(l), None) => (l, upper_bound - 1),
        (Some(l), Some(r)) => (l, r),
    }
}

fn handle_links(stream: &mut TcpStream, state: &mut ConnState, ctx: &ReqCtx<'_>, rest: &str) -> bool {
    let (n_str, off_opt) = match rest.split_once('/') {
        Some((a, b)) if !b.contains('/') => (a, Some(b)),
        None => (rest, None),
        _ => return send_not_found(stream, state, ctx),
    };
    let Ok(n_raw) = n_str.parse::<usize>() else {
        return send_not_found(stream, state, ctx);
    };
    let Some(off_str) = off_opt else {
        let loc = format!("/links/{n_raw}/0");
        return send_redirect_html(stream, state, ctx, 302, &loc, &[]);
    };
    let Ok(offset) = off_str.parse::<usize>() else {
        return send_not_found(stream, state, ctx);
    };
    let n = n_raw.clamp(1, MAX_LINKS);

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
        None => return send_simple(stream, state, ctx, 400, "text/html; charset=utf-8", b"Invalid status code", &[]),
    };

    let want_body = query_param_first(ctx.query(&state.read_buf), "body").is_some_and(|v| is_true_param(&v));
    let can_have_opt_body = want_body && chosen >= 200 && !matches!(chosen, 204 | 205 | 304 | 402 | 406 | 418);

    if can_have_opt_body {
        let mut extra: Vec<(&str, &str)> = Vec::with_capacity(2);
        match chosen {
            301 | 302 | 303 | 305 | 307 => extra.push(("Location", "/redirect/1")),
            401 => extra.push(("WWW-Authenticate", "Basic realm=\"Fake Realm\"")),
            407 => extra.push(("Proxy-Authenticate", "Basic realm=\"Fake Realm\"")),
            _ => {}
        }
        extra.push(("Vary", "Accept"));

        let accept_vals: Vec<String> = state.req.get_all(&state.read_buf, b"Accept").filter_map(|b| std::str::from_utf8(b).ok().map(str::to_owned)).collect();
        let accept_refs: Vec<&str> = accept_vals.iter().map(String::as_str).collect();
        let desc = status_phrase(chosen);

        if prefers_json(&accept_refs) {
            state.json_buf.clear();
            let _ = write!(state.json_buf, "{{\n  \"code\": {chosen},\n  \"description\": ");
            write_json_str(&mut state.json_buf, desc);
            state.json_buf.extend_from_slice(b"\n}\n");
            return send_json_buf(stream, state, ctx, chosen, &extra);
        } else {
            let text = format!("{chosen} {desc}\n");
            return send_simple(stream, state, ctx, chosen, "text/plain", text.as_bytes(), &extra);
        }
    }

    match chosen {
        301 | 302 | 303 | 305 | 307 => send_simple(stream, state, ctx, chosen, "text/html; charset=utf-8", b"", &[("Location", "/redirect/1")]),
        304 => send_no_body(stream, state, ctx, 304, &[]),
        204 | 100..=199 => {
            write_response_head(state, ctx, chosen, "text/html; charset=utf-8", None, &[]);
            flush_resp(stream, state, ctx.keep_alive)
        }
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
        let code: u16 = codes.parse().ok()?;
        return (code <= 999).then_some(code);
    }
    let mut choices: Vec<(u16, f64)> = Vec::new();
    let mut total_weight = 0.0f64;
    for part in codes.split(',') {
        let (c_str, w) = match part.split_once(':') {
            Some((c, w_str)) => (c, w_str.parse::<f64>().ok().filter(|v| v.is_finite() && *v >= 0.0)?),
            None => (part, 1.0),
        };
        let code: u16 = c_str.parse().ok()?;
        if code > 999 {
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
    let etag_quoted = format!("\"{}\"", std::str::from_utf8(&etag_hex).unwrap_or("00000000000000000000000000000000"));

    let origin = resolve_origin(state, ctx);
    let url = build_url(state, ctx);
    let args = parse_query_params(ctx.query(&state.read_buf));
    let hdrs = collect_sorted_headers(state, ctx);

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

    send_json_buf(stream, state, ctx, 200, &[("Last-Modified", date_str), ("ETag", etag_quoted.as_str())])
}

fn handle_cache_value(stream: &mut TcpStream, state: &mut ConnState, ctx: &ReqCtx<'_>, value: u64) -> bool {
    let cc = format!("public, max-age={value}");
    let origin = resolve_origin(state, ctx);
    let url = build_url(state, ctx);
    let args = parse_query_params(ctx.query(&state.read_buf));
    let hdrs = collect_sorted_headers(state, ctx);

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

fn handle_etag(stream: &mut TcpStream, state: &mut ConnState, ctx: &ReqCtx<'_>, raw_etag: &str) -> bool {
    let etag = percent_decode(raw_etag, false);
    let inm = state.req.get_header(&state.read_buf, b"If-None-Match").and_then(|b| std::str::from_utf8(b).ok()).map(str::to_owned);
    let im = state.req.get_header(&state.read_buf, b"If-Match").and_then(|b| std::str::from_utf8(b).ok()).map(str::to_owned);

    if let Some(ref val) = inm {
        if etag_list_matches(val, &etag) {
            return send_no_body(stream, state, ctx, 304, &[("ETag", etag.as_str())]);
        }
    } else if let Some(ref val) = im
        && !etag_list_matches(val, &etag)
    {
        return send_simple(stream, state, ctx, 412, "text/html; charset=utf-8", b"", &[]);
    }

    let origin = resolve_origin(state, ctx);
    let url = build_url(state, ctx);
    let args = parse_query_params(ctx.query(&state.read_buf));
    let hdrs = collect_sorted_headers(state, ctx);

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

    send_json_buf(stream, state, ctx, 200, &[("ETag", etag.as_str())])
}

fn etag_list_matches(header: &str, etag: &str) -> bool {
    for part in header.split(',') {
        let t = part.trim();
        let stripped = t.strip_prefix("W/").unwrap_or(t).trim_matches('"');
        if stripped == "*" || stripped == etag {
            return true;
        }
    }
    false
}

fn handle_response_headers(stream: &mut TcpStream, state: &mut ConnState, ctx: &ReqCtx<'_>) -> bool {
    let m = ctx.method(&state.read_buf);
    if m == "OPTIONS" {
        return handle_options_for_route(stream, state, ctx, "GET, HEAD, OPTIONS, POST");
    }
    if m != "GET" && m != "POST" && !ctx.is_head {
        return send_method_not_allowed(stream, state, ctx, "GET, HEAD, OPTIONS, POST");
    }

    let raw_pairs = parse_query_pairs(ctx.query(&state.read_buf));

    // 1. Validate ?status=N
    let status_vals: Vec<&str> = raw_pairs.iter().filter(|(k, _)| k == "status").map(|(_, v)| v.as_str()).collect();
    let custom_status: Option<u16> = if !status_vals.is_empty() {
        if status_vals.len() != 1 || status_vals[0].is_empty() || !status_vals[0].bytes().all(|b| b.is_ascii_digit()) {
            return send_simple(stream, state, ctx, 400, "text/plain; charset=utf-8", b"status must be one number from 200 to 599\n", &[]);
        }
        let Some(st) = servable_status(status_vals[0]) else {
            return send_simple(stream, state, ctx, 400, "text/plain; charset=utf-8", b"this status is not allowed\n", &[]);
        };
        if raw_pairs.iter().any(|(k, _)| k.eq_ignore_ascii_case("location") || k.eq_ignore_ascii_case("refresh")) {
            return send_simple(stream, state, ctx, 400, "text/plain; charset=utf-8", b"a header that redirects is not allowed with a status\n", &[]);
        }
        Some(st)
    } else {
        None
    };

    let pairs: Vec<(String, String)> = raw_pairs.into_iter().filter(|(k, _)| !(custom_status.is_some() && k == "status")).collect();

    // 2. Validate Content-Type
    let ct_vals: Vec<String> = pairs.iter().filter(|(k, _)| k.eq_ignore_ascii_case("content-type")).map(|(_, v)| v.clone()).collect();
    if let Some(refusal) = content_type_refusal(&ct_vals) {
        let body = format!("{refusal}\n");
        return send_simple(stream, state, ctx, 400, "text/plain; charset=utf-8", body.as_bytes(), &[]);
    }

    // 3. Validate Set-Cookie
    let cookie_host = request_cookie_host(ctx.host(&state.read_buf));
    for (k, v) in &pairs {
        if k.eq_ignore_ascii_case("set-cookie")
            && let Some(err) = set_cookie_error(v, &cookie_host)
        {
            return send_error_json(stream, state, ctx, 400, &err);
        }
    }

    // 4. Filter reserved headers and normalize Content-Type spelling
    let mut custom_ct: Option<String> = None;
    let mut extra_headers: Vec<(String, String)> = Vec::new();
    for (k, v) in &pairs {
        if caller_may_not_set(k) {
            continue;
        }
        if k.eq_ignore_ascii_case("content-type") {
            custom_ct = Some(v.clone());
        } else {
            extra_headers.push((k.clone(), v.clone()));
        }
    }

    let ct = custom_ct.as_deref().unwrap_or("application/json");
    let escape = !is_inert_media_type(ct);

    // 5. Fixed-point JSON echo matching core.py lines 1021-1040
    let mut content_len_guess = 60usize;
    for _ in 0..4 {
        let mut map: Vec<(String, Vec<String>)> = Vec::new();
        for (k, v) in &extra_headers {
            let ek = if escape { escape_html(k) } else { k.clone() };
            let ev = if escape { escape_html(v) } else { v.clone() };
            if let Some((_, vals)) = map.iter_mut().find(|(mk, _)| mk == &ek) {
                vals.push(ev);
            } else {
                map.push((ek, vec![ev]));
            }
        }
        let ct_val = if escape { escape_html(ct) } else { ct.to_owned() };
        upsert_kv_exact(&mut map, "Content-Type", &ct_val);
        upsert_kv_exact(&mut map, "Content-Length", &content_len_guess.to_string());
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
    write_response_head(state, ctx, custom_status.unwrap_or(200), ct, Some(body_len), &extra_refs);
    if !ctx.is_head {
        state.resp_buf.extend_from_slice(&state.json_buf);
    }
    flush_resp(stream, state, ctx.keep_alive)
}

fn upsert_kv_exact(map: &mut Vec<(String, Vec<String>)>, key: &str, val: &str) {
    if let Some((_, vals)) = map.iter_mut().find(|(k, _)| k == key) {
        vals.clear();
        vals.push(val.to_owned());
    } else {
        map.push((key.to_owned(), vec![val.to_owned()]));
    }
}

// ---------- Auth Handlers (Basic, Hidden Basic, Bearer, Digest via marbhttp_header_secure::auth) ----------

fn handle_basic_auth(stream: &mut TcpStream, state: &mut ConnState, ctx: &ReqCtx<'_>, raw_user: &str, raw_passwd: &str, hidden: bool) -> bool {
    let user = percent_decode(raw_user, false);
    let passwd = percent_decode(raw_passwd, false);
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
        write_json_str(&mut state.json_buf, &user);
        state.json_buf.extend_from_slice(b"\n}\n");
        send_json_buf(stream, state, ctx, 200, &[])
    } else if hidden {
        send_simple(stream, state, ctx, 404, "text/html; charset=utf-8", b"", &[])
    } else {
        send_simple(stream, state, ctx, 401, "text/html; charset=utf-8", b"", &[("WWW-Authenticate", "Basic realm=\"Fake Realm\"")])
    }
}

fn handle_bearer(stream: &mut TcpStream, state: &mut ConnState, ctx: &ReqCtx<'_>) -> bool {
    let token = state.req.get_header(&state.read_buf, b"Authorization").and_then(|auth_val| {
        let s = decode_latin1(auth_val);
        s.strip_prefix("Bearer ").map(str::to_owned)
    });

    match token {
        Some(tok) => {
            state.json_buf.clear();
            state.json_buf.extend_from_slice(b"{\n  \"authenticated\": true,\n  \"token\": ");
            write_json_str(&mut state.json_buf, &tok);
            state.json_buf.extend_from_slice(b"\n}\n");
            send_json_buf(stream, state, ctx, 200, &[])
        }
        None => send_simple(stream, state, ctx, 401, "text/html; charset=utf-8", b"", &[("WWW-Authenticate", "Bearer")]),
    }
}

fn handle_digest_auth(stream: &mut TcpStream, state: &mut ConnState, ctx: &ReqCtx<'_>, rest: &str) -> bool {
    let segs: Vec<&str> = rest.split('/').collect();
    if !(3..=5).contains(&segs.len()) {
        return send_not_found(stream, state, ctx);
    }
    let qop_raw = segs[0];
    let user = percent_decode(segs[1], false);
    let passwd = percent_decode(segs[2], false);
    let alg_raw = if segs.len() >= 4 { segs[3] } else { "MD5" };
    let stale_after = if segs.len() == 5 { segs[4] } else { "never" };

    let algorithm = match alg_raw {
        "MD5" | "SHA-256" | "SHA-512" => alg_raw,
        _ => "MD5",
    };
    let qop_mode: Option<&str> = if qop_raw == "none" {
        Some("")
    } else if qop_raw == "auth" || qop_raw == "auth-int" {
        Some(qop_raw)
    } else {
        None
    };

    let require_cookie = query_param_first(ctx.query(&state.read_buf), "require-cookie").is_some_and(|v| matches!(v.to_ascii_lowercase().as_str(), "1" | "t" | "true"));
    let secure = is_secure_request(state);
    let has_cookie_hdr = state.req.get_header(&state.read_buf, b"Cookie").is_some();
    let req_cookies = parse_request_cookies(state);

    let auth_hdr = state.req.get_header(&state.read_buf, b"Authorization").map(<[u8]>::to_vec);
    let parsed_creds = auth_hdr.as_deref().and_then(parse_digest_credentials);

    if parsed_creds.is_none() || (require_cookie && !has_cookie_hdr) {
        return send_digest_challenge(stream, state, ctx, &DigestChallengeOpts { qop_mode, algorithm, stale: false, stale_after, last_nonce: None, secure });
    }
    if require_cookie && req_cookies.iter().find(|(k, _)| k == "fake").map(|(_, v)| v.as_str()) != Some("fake_value") {
        let fake_c = format_digest_cookie("fake", "fake_value", secure);
        state.json_buf.clear();
        state.json_buf.extend_from_slice(b"{\n  \"errors\": [\n    \"missing cookie set on challenge\"\n  ]\n}\n");
        return send_json_buf(stream, state, ctx, 403, &[("Set-Cookie", fake_c.as_str())]);
    }

    let Some(creds) = parsed_creds else {
        return send_digest_challenge(stream, state, ctx, &DigestChallengeOpts { qop_mode, algorithm, stale: false, stale_after, last_nonce: None, secure });
    };

    let stale_after_cookie = req_cookies.iter().find(|(k, _)| k == "stale_after").map(|(_, v)| v.as_str());
    let last_nonce_cookie = req_cookies.iter().find(|(k, _)| k == "last_nonce").map(|(_, v)| v.as_str());

    if last_nonce_cookie == Some(creds.nonce.as_str()) || stale_after_cookie == Some("0") {
        return send_digest_challenge(stream, state, ctx, &DigestChallengeOpts { qop_mode, algorithm, stale: true, stale_after, last_nonce: Some(creds.nonce.as_str()), secure });
    }

    // Verify digest response
    let check_alg = creds.algorithm.as_deref().unwrap_or("MD5");
    let raw = &state.read_buf[..ctx.head_len];
    let req_uri = {
        let path_dec = percent_decode(ctx.path(raw), false);
        let q = ctx.query(raw);
        if q.is_empty() {
            path_dec
        } else {
            format!("{path_dec}?{q}")
        }
    };
    let ok = if creds.username == user {
        let ha1 = digest_hash(check_alg, &format!("{}:{}:{}", creds.username, creds.realm, passwd));
        let ha2 = match creds.qop.as_deref() {
            None | Some("auth") => Some(digest_hash(check_alg, &format!("{}:{req_uri}", ctx.method(raw)))),
            Some("auth-int") => {
                let body_h = digest_hash_bytes(check_alg, &state.body_buf);
                Some(digest_hash(check_alg, &format!("{}:{req_uri}:{body_h}", ctx.method(raw))))
            }
            _ => None,
        };
        if let Some(ha2_val) = ha2 {
            let expected = match creds.qop.as_deref() {
                None => digest_hash(check_alg, &format!("{ha1}:{}:{ha2_val}", creds.nonce)),
                Some(q) => digest_hash(check_alg, &format!("{ha1}:{}:{}:{}:{q}:{ha2_val}", creds.nonce, creds.nc, creds.cnonce)),
            };
            expected.eq_ignore_ascii_case(&creds.response)
        } else {
            false
        }
    } else {
        false
    };

    if !ok {
        return send_digest_challenge(stream, state, ctx, &DigestChallengeOpts { qop_mode, algorithm, stale: false, stale_after, last_nonce: Some(creds.nonce.as_str()), secure });
    }

    let fake_c = format_digest_cookie("fake", "fake_value", secure);
    let next_stale_c = stale_after_cookie.map(|v| {
        let next = match v.parse::<i64>() {
            Ok(n) => (n - 1).to_string(),
            Err(_) => "never".to_owned(),
        };
        format_digest_cookie("stale_after", &next, secure)
    });

    state.json_buf.clear();
    state.json_buf.extend_from_slice(b"{\n  \"authenticated\": true,\n  \"user\": ");
    write_json_str(&mut state.json_buf, &user);
    state.json_buf.extend_from_slice(b"\n}\n");
    if let Some(ref sc) = next_stale_c {
        send_json_buf(stream, state, ctx, 200, &[("Set-Cookie", fake_c.as_str()), ("Set-Cookie", sc.as_str())])
    } else {
        send_json_buf(stream, state, ctx, 200, &[("Set-Cookie", fake_c.as_str())])
    }
}

struct DigestCreds {
    username: String,
    realm: String,
    nonce: String,
    response: String,
    qop: Option<String>,
    nc: String,
    cnonce: String,
    algorithm: Option<String>,
}

fn parse_digest_credentials(auth_val: &[u8]) -> Option<DigestCreds> {
    let Ok(Credentials::Digest(params)) = parse_authorization(auth_val) else {
        return None;
    };
    let (mut username, mut realm, mut nonce, mut uri, mut response) = (None, None, None, None, None);
    let (mut qop, mut nc, mut cnonce, mut algorithm) = (None, None, None, None);
    for p in params.flatten() {
        let v = std::str::from_utf8(p.value).ok()?.to_owned();
        if p.name.eq_ignore_ascii_case(b"username") {
            username = Some(v);
        } else if p.name.eq_ignore_ascii_case(b"realm") {
            realm = Some(v);
        } else if p.name.eq_ignore_ascii_case(b"nonce") {
            nonce = Some(v);
        } else if p.name.eq_ignore_ascii_case(b"uri") {
            uri = Some(v);
        } else if p.name.eq_ignore_ascii_case(b"response") {
            response = Some(v);
        } else if p.name.eq_ignore_ascii_case(b"qop") {
            qop = Some(v);
        } else if p.name.eq_ignore_ascii_case(b"nc") {
            nc = Some(v);
        } else if p.name.eq_ignore_ascii_case(b"cnonce") {
            cnonce = Some(v);
        } else if p.name.eq_ignore_ascii_case(b"algorithm") {
            algorithm = Some(v);
        }
    }
    let _ = uri?;
    if qop.is_some() && (nc.as_deref().unwrap_or("").is_empty() || cnonce.as_deref().unwrap_or("").is_empty()) {
        return None;
    }
    Some(DigestCreds { username: username?, realm: realm?, nonce: nonce?, response: response?, qop, nc: nc.unwrap_or_default(), cnonce: cnonce.unwrap_or_default(), algorithm })
}

fn format_digest_cookie(k: &str, v: &str, secure: bool) -> String {
    if secure {
        format!("{k}={v}; Secure; Path=/")
    } else {
        format!("{k}={v}; Path=/")
    }
}

struct DigestChallengeOpts<'a> {
    qop_mode: Option<&'a str>,
    algorithm: &'a str,
    stale: bool,
    stale_after: &'a str,
    last_nonce: Option<&'a str>,
    secure: bool,
}

fn send_digest_challenge(stream: &mut TcpStream, state: &mut ConnState, ctx: &ReqCtx<'_>, opts: &DigestChallengeOpts<'_>) -> bool {
    let mut nonce_seed = [0u8; 16];
    let mut opaque_seed = [0u8; 16];
    nonce_seed[..8].copy_from_slice(&next_entropy_u64().to_le_bytes());
    nonce_seed[8..].copy_from_slice(&next_entropy_u64().to_le_bytes());
    opaque_seed[..8].copy_from_slice(&next_entropy_u64().to_le_bytes());
    opaque_seed[8..].copy_from_slice(&next_entropy_u64().to_le_bytes());
    let nonce_str = digest_hash_bytes(opts.algorithm, &nonce_seed);
    let opaque_str = digest_hash_bytes(opts.algorithm, &opaque_seed);
    let stale_str = if opts.stale { "TRUE" } else { "FALSE" };
    let algorithm = opts.algorithm;
    let www = match opts.qop_mode {
        Some("") => format!("Digest realm=\"me@kennethreitz.com\", nonce=\"{nonce_str}\", opaque=\"{opaque_str}\", algorithm={algorithm}, stale={stale_str}"),
        Some(q) => format!("Digest realm=\"me@kennethreitz.com\", nonce=\"{nonce_str}\", qop=\"{q}\", opaque=\"{opaque_str}\", algorithm={algorithm}, stale={stale_str}"),
        None => format!("Digest realm=\"me@kennethreitz.com\", nonce=\"{nonce_str}\", qop=\"auth, auth-int\", opaque=\"{opaque_str}\", algorithm={algorithm}, stale={stale_str}"),
    };
    let stale_c = format_digest_cookie("stale_after", opts.stale_after, opts.secure);
    let fake_c = format_digest_cookie("fake", "fake_value", opts.secure);
    if let Some(ln) = opts.last_nonce {
        let ln_c = format_digest_cookie("last_nonce", ln, opts.secure);
        send_simple(stream, state, ctx, 401, "text/html; charset=utf-8", b"", &[("WWW-Authenticate", www.as_str()), ("Set-Cookie", stale_c.as_str()), ("Set-Cookie", ln_c.as_str()), ("Set-Cookie", fake_c.as_str())])
    } else {
        send_simple(stream, state, ctx, 401, "text/html; charset=utf-8", b"", &[("WWW-Authenticate", www.as_str()), ("Set-Cookie", stale_c.as_str()), ("Set-Cookie", fake_c.as_str())])
    }
}

fn digest_hash(alg: &str, data: &str) -> String {
    digest_hash_bytes(alg, data.as_bytes())
}

fn digest_hash_bytes(alg: &str, data: &[u8]) -> String {
    match alg {
        "SHA-256" => {
            let mut h = Sha256::new();
            h.update(data);
            hex_encode(&h.finalize())
        }
        "SHA-512" => {
            let mut h = Sha512::new();
            h.update(data);
            hex_encode(&h.finalize())
        }
        _ => hex_encode(&md5_digest(data)),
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

fn parse_request_cookies(state: &ConnState) -> Vec<(String, String)> {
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
    cookies
}

fn handle_cookies(stream: &mut TcpStream, state: &mut ConnState, ctx: &ReqCtx<'_>) -> bool {
    let show_env = has_query_key(ctx.query(&state.read_buf), "show_env");
    let mut cookies = parse_request_cookies(state);
    if !show_env {
        cookies.retain(|(k, _)| !is_env_cookie(k));
    }
    cookies.sort_by(|a, b| a.0.cmp(&b.0));

    state.json_buf.clear();
    state.json_buf.extend_from_slice(b"{\n  \"cookies\": ");
    write_str_map(&mut state.json_buf, &cookies, 1);
    state.json_buf.extend_from_slice(b"\n}\n");
    send_json_buf(stream, state, ctx, 200, &[])
}

fn handle_cookies_set_query(stream: &mut TcpStream, state: &mut ConnState, ctx: &ReqCtx<'_>) -> bool {
    let pairs = parse_query_pairs(ctx.query(&state.read_buf));
    let host = request_cookie_host(ctx.host(&state.read_buf));
    if let Some(err) = cookie_domain_error(&pairs, &host) {
        return send_error_json(stream, state, ctx, 400, &err);
    }
    let attrs = parse_cookie_attributes(&pairs, is_secure_request(state));
    // First value per key (matching Flask `dict(request.args.items())`)
    let mut seen: Vec<(String, String)> = Vec::new();
    for (k, v) in &pairs {
        if cookie_attribute_name(k).is_some() {
            continue;
        }
        if !seen.iter().any(|(ek, _)| ek == k) {
            seen.push((k.clone(), v.clone()));
        }
    }
    let headers: Vec<String> = seen.iter().map(|(k, v)| format_set_cookie(k, v, &attrs, false)).collect();
    let extra: Vec<(&str, &str)> = headers.iter().map(|h| ("Set-Cookie", h.as_str())).collect();
    send_redirect_html(stream, state, ctx, 302, "/cookies", &extra)
}

fn handle_cookies_set_path(stream: &mut TcpStream, state: &mut ConnState, ctx: &ReqCtx<'_>, name: &str, val: &str) -> bool {
    let k = percent_decode(name, false);
    let v = percent_decode(val, false);
    let attrs = CookieAttrs { domain: None, path: Some("/".to_owned()), secure: is_secure_request(state), httponly: false, samesite: None };
    let sc = format_set_cookie(&k, &v, &attrs, false);
    send_redirect_html(stream, state, ctx, 302, "/cookies", &[("Set-Cookie", sc.as_str())])
}

fn handle_cookies_delete(stream: &mut TcpStream, state: &mut ConnState, ctx: &ReqCtx<'_>) -> bool {
    let pairs = parse_query_pairs(ctx.query(&state.read_buf));
    let host = request_cookie_host(ctx.host(&state.read_buf));
    if let Some(err) = cookie_domain_error(&pairs, &host) {
        return send_error_json(stream, state, ctx, 400, &err);
    }
    let attrs = parse_cookie_attributes(&pairs, is_secure_request(state));
    let mut seen: Vec<String> = Vec::new();
    for (k, _) in &pairs {
        if cookie_attribute_name(k).is_some() {
            continue;
        }
        if !seen.iter().any(|ek| ek == k) {
            seen.push(k.clone());
        }
    }
    let headers: Vec<String> = seen.iter().map(|k| format_set_cookie(k, "", &attrs, true)).collect();
    let extra: Vec<(&str, &str)> = headers.iter().map(|h| ("Set-Cookie", h.as_str())).collect();
    send_redirect_html(stream, state, ctx, 302, "/cookies", &extra)
}

// ---------- Redirect Handlers ----------

#[derive(Clone, Copy)]
enum RedirectKind {
    Default,
    Relative,
    Absolute,
}

fn handle_redirect(stream: &mut TcpStream, state: &mut ConnState, ctx: &ReqCtx<'_>, n: usize, kind: RedirectKind) -> bool {
    if n == 0 {
        return send_internal_error(stream, state, ctx);
    }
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
    match kind {
        RedirectKind::Relative => send_simple(stream, state, ctx, 302, "text/html; charset=utf-8", b"", &[("Location", loc.as_str())]),
        RedirectKind::Default | RedirectKind::Absolute => send_redirect_html(stream, state, ctx, 302, &loc, &[]),
    }
}

fn redirect_to_arg(state: &ConnState, ctx: &ReqCtx<'_>, name: &str) -> String {
    let q_pairs = parse_query_pairs(ctx.query(&state.read_buf));
    for (k, v) in &q_pairs {
        if k.eq_ignore_ascii_case(name) {
            return v.clone();
        }
    }
    let m = ctx.method(&state.read_buf);
    if m == "GET" || m == "HEAD" {
        return String::new();
    }
    let ct = state.req.get_header(&state.read_buf, b"Content-Type").and_then(|b| std::str::from_utf8(b).ok()).unwrap_or("");
    let mime = ct.split(';').next().unwrap_or("").trim().to_ascii_lowercase();
    if mime == "application/x-www-form-urlencoded" || mime == "application/x-url-encoded" {
        if let Ok(body_str) = std::str::from_utf8(&state.body_buf) {
            for (k, v) in parse_query_pairs(body_str) {
                if k.eq_ignore_ascii_case(name) {
                    return v;
                }
            }
        }
    } else if mime == "multipart/form-data"
        && let Ok(boundary) = extract_multipart_boundary(ct.as_bytes(), 70)
    {
        let mut form = Vec::new();
        let mut files = Vec::new();
        parse_multipart_body(&state.body_buf, boundary, &mut form, &mut files);
        for (k, vals) in form {
            if k.eq_ignore_ascii_case(name)
                && let Some(first) = vals.into_iter().next()
            {
                return first;
            }
        }
    }
    String::new()
}

fn handle_redirect_to(stream: &mut TcpStream, state: &mut ConnState, ctx: &ReqCtx<'_>) -> bool {
    let target = redirect_to_arg(state, ctx, "url");
    if target.is_empty() {
        return send_error_json(stream, state, ctx, 400, "missing required query parameter: url");
    }
    if let Some(reason) = unsafe_redirect_target(&target) {
        let msg = format!("Forbidden redirect target: {reason}\n");
        return send_simple(stream, state, ctx, 403, "text/plain; charset=utf-8", msg.as_bytes(), &[]);
    }
    if !redirect_allowed(&target) {
        return send_simple(stream, state, ctx, 403, "text/plain; charset=utf-8", b"", &[]);
    }
    let mut status = 302u16;
    let status_arg = redirect_to_arg(state, ctx, "status_code");
    if !status_arg.is_empty() {
        match parse_integer(&status_arg) {
            Ok(code) => {
                if (300..400).contains(&code) {
                    status = code as u16;
                }
            }
            Err(err) => return send_error_json(stream, state, ctx, 400, &format!("invalid status code: {err}")),
        }
    }
    let encoded_loc = encode_location_uri(&target);
    send_simple(stream, state, ctx, status, "text/html; charset=utf-8", b"", &[("Location", encoded_loc.as_str())])
}

// ---------- Image Content Negotiation ----------

fn handle_image_negotiate(stream: &mut TcpStream, state: &mut ConnState, ctx: &ReqCtx<'_>) -> bool {
    let status = match query_param_first(ctx.query(&state.read_buf), "status") {
        Some(val) => match servable_status(&val) {
            Some(s) => s,
            None => return send_simple(stream, state, ctx, 400, "text/plain; charset=utf-8", STATUS_REFUSAL.as_bytes(), &[]),
        },
        None => 200,
    };
    let accept_opt = state.req.get_header(&state.read_buf, b"Accept").and_then(|b| std::str::from_utf8(b).ok()).map(str::to_ascii_lowercase);
    let Some(accept) = accept_opt else {
        return send_simple(stream, state, ctx, status, "image/png", assets::IMAGE_PNG, &[]);
    };
    if accept.contains("image/webp") {
        send_simple(stream, state, ctx, status, "image/webp", assets::IMAGE_WEBP, &[])
    } else if accept.contains("image/svg+xml") {
        send_simple(stream, state, ctx, status, "image/svg+xml", assets::IMAGE_SVG, &[])
    } else if accept.contains("image/jpeg") {
        send_simple(stream, state, ctx, status, "image/jpeg", assets::IMAGE_JPEG, &[])
    } else if accept.contains("image/png") || accept.contains("image/*") || accepts_any_type(&accept) {
        send_simple(stream, state, ctx, status, "image/png", assets::IMAGE_PNG, &[])
    } else {
        send_simple(stream, state, ctx, 406, "application/json", assets::NOT_ACCEPTABLE_JSON, &[])
    }
}

// ---------- Response Writing Helpers ----------

fn send_error_json(stream: &mut TcpStream, state: &mut ConnState, ctx: &ReqCtx<'_>, status: u16, detail: &str) -> bool {
    state.json_buf.clear();
    let _ = write!(state.json_buf, "{{\n  \"status_code\": {status},\n  \"error\": ");
    write_json_str(&mut state.json_buf, status_phrase(status));
    state.json_buf.extend_from_slice(b",\n  \"detail\": ");
    write_json_str(&mut state.json_buf, detail);
    state.json_buf.extend_from_slice(b"\n}\n");
    send_json_buf(stream, state, ctx, status, &[])
}

fn send_json_buf(stream: &mut TcpStream, state: &mut ConnState, ctx: &ReqCtx<'_>, status: u16, extra: &[(&str, &str)]) -> bool {
    let body_len = state.json_buf.len();
    write_response_head(state, ctx, status, "application/json", Some(body_len), extra);
    flush_head_and_body(stream, &state.resp_buf, if ctx.is_head { &[] } else { &state.json_buf }, ctx.keep_alive)
}

fn send_simple(stream: &mut TcpStream, state: &mut ConnState, ctx: &ReqCtx<'_>, status: u16, content_type: &str, body: &[u8], extra: &[(&str, &str)]) -> bool {
    write_response_head(state, ctx, status, content_type, Some(body.len()), extra);
    flush_head_and_body(stream, &state.resp_buf, if ctx.is_head { &[] } else { body }, ctx.keep_alive)
}

fn send_no_body(stream: &mut TcpStream, state: &mut ConnState, ctx: &ReqCtx<'_>, status: u16, extra: &[(&str, &str)]) -> bool {
    write_response_head(state, ctx, status, "", None, extra);
    flush_resp(stream, state, ctx.keep_alive)
}

fn send_redirect_html(stream: &mut TcpStream, state: &mut ConnState, ctx: &ReqCtx<'_>, status: u16, location: &str, extra: &[(&str, &str)]) -> bool {
    let escaped = escape_html(location);
    let body = format!(
        "<!doctype html>\n<html lang=en>\n<title>Redirecting...</title>\n<h1>Redirecting...</h1>\n<p>You should be redirected automatically to the target URL: <a href=\"{escaped}\">{escaped}</a>. If not, click the link.\n"
    );
    let mut all_extra: Vec<(&str, &str)> = Vec::with_capacity(extra.len() + 1);
    all_extra.push(("Location", location));
    all_extra.extend_from_slice(extra);
    send_simple(stream, state, ctx, status, "text/html; charset=utf-8", body.as_bytes(), &all_extra)
}

fn send_not_found(stream: &mut TcpStream, state: &mut ConnState, ctx: &ReqCtx<'_>) -> bool {
    send_simple(stream, state, ctx, 404, "text/html; charset=utf-8", assets::NOT_FOUND_HTML, &[])
}

fn send_method_not_allowed(stream: &mut TcpStream, state: &mut ConnState, ctx: &ReqCtx<'_>, allow: &str) -> bool {
    send_simple(stream, state, ctx, 405, "text/html; charset=utf-8", assets::METHOD_NOT_ALLOWED_HTML, &[("Allow", allow)])
}

fn send_internal_error(stream: &mut TcpStream, state: &mut ConnState, ctx: &ReqCtx<'_>) -> bool {
    send_simple(stream, state, ctx, 500, "text/html; charset=utf-8", assets::INTERNAL_SERVER_ERROR_HTML, &[])
}

fn write_response_head(state: &mut ConnState, ctx: &ReqCtx<'_>, status: u16, content_type: &str, content_length: Option<usize>, extra: &[(&str, &str)]) {
    let date = *state.date_header();
    let raw = &state.read_buf[..ctx.head_len];
    let origin_bytes: &[u8] = ctx.origin_hdr(raw).map_or(b"*", str::as_bytes);
    let is_options = ctx.method(raw) == "OPTIONS";
    let acrh = if is_options { state.req.get_header(raw, b"Access-Control-Request-Headers").map(<[u8]>::to_vec) } else { None };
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
    out.extend_from_slice(b"\r\nAccess-Control-Allow-Credentials: true\r\nAccess-Control-Expose-Headers: WWW-Authenticate\r\nX-Content-Type-Options: nosniff\r\n");
    if is_options {
        out.extend_from_slice(b"Access-Control-Allow-Methods: GET, POST, PUT, DELETE, PATCH, OPTIONS\r\nAccess-Control-Max-Age: 3600\r\n");
        if let Some(ref rh) = acrh {
            out.extend_from_slice(b"Access-Control-Allow-Headers: ");
            out.extend_from_slice(rh);
            out.extend_from_slice(b"\r\n");
        }
    }
    for &(k, v) in extra {
        out.extend_from_slice(k.as_bytes());
        out.extend_from_slice(b": ");
        for ch in v.chars() {
            if (ch as u32) <= 0xff {
                out.push(ch as u8);
            } else {
                let mut buf = [0u8; 4];
                out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
            }
        }
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"\r\n");
}

#[inline]
fn flush_resp(stream: &mut TcpStream, state: &ConnState, keep_alive: bool) -> bool {
    stream.write_all(&state.resp_buf).is_ok() && keep_alive
}

#[inline]
fn flush_head_and_body(stream: &mut TcpStream, head: &[u8], body: &[u8], keep_alive: bool) -> bool {
    if body.is_empty() {
        return stream.write_all(head).is_ok() && keep_alive;
    }
    write_all_vectored(stream, head, body).is_ok() && keep_alive
}

fn write_all_vectored(stream: &mut TcpStream, mut a: &[u8], mut b: &[u8]) -> std::io::Result<()> {
    while !a.is_empty() && !b.is_empty() {
        let slices = [IoSlice::new(a), IoSlice::new(b)];
        match stream.write_vectored(&slices) {
            Ok(0) => return Err(std::io::Error::new(ErrorKind::WriteZero, "write_vectored returned 0")),
            Ok(n) => {
                if n >= a.len() {
                    let rem = n - a.len();
                    a = &[];
                    b = &b[rem..];
                } else {
                    a = &a[n..];
                }
            }
            Err(ref e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    if !a.is_empty() {
        stream.write_all(a)?;
    }
    if !b.is_empty() {
        stream.write_all(b)?;
    }
    Ok(())
}

fn status_reason(code: u16) -> &'static str {
    if code == 418 {
        "I'M A TEAPOT"
    } else {
        canonical_reason(code)
    }
}

// ---------- Header, URL, Query, Multipart & Base64 Utilities ----------

fn resolve_scheme(state: &ConnState) -> String {
    if let Some(proto) = state.req.get_header(&state.read_buf, b"X-Forwarded-Proto").and_then(|b| std::str::from_utf8(b).ok()).filter(|s| !s.is_empty()) {
        return proto.to_owned();
    }
    if let Some(proto) = state.req.get_header(&state.read_buf, b"X-Forwarded-Protocol").and_then(|b| std::str::from_utf8(b).ok()).filter(|s| !s.is_empty()) {
        return proto.to_owned();
    }
    if state.req.get_header(&state.read_buf, b"X-Forwarded-Ssl").is_some_and(|v| v == b"on") {
        return "https".to_owned();
    }
    "http".to_owned()
}

fn is_secure_request(state: &ConnState) -> bool {
    resolve_scheme(state) == "https"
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
    let raw = &state.read_buf[..ctx.head_len];
    let host = ctx.host(raw);
    let path_iri = uri_to_iri_part(ctx.path(raw), false);
    let query = ctx.query(raw);
    let mut url = String::with_capacity(scheme.len() + 3 + host.len() + path_iri.len() + query.len() + 1);
    url.push_str(&scheme);
    url.push_str("://");
    url.push_str(host);
    url.push_str(&path_iri);
    if !query.is_empty() {
        url.push('?');
        url.push_str(&uri_to_iri_part(query, true));
    }
    url
}

fn decode_latin1(bytes: &[u8]) -> String {
    bytes.iter().map(|&b| b as char).collect()
}

/// Collects request headers with Werkzeug/Flask title-casing, joining duplicates with `","`,
/// filtering `ENV_HEADERS` unless `show_env` is present in the query string, sorted by key.
fn collect_sorted_headers(state: &ConnState, ctx: &ReqCtx<'_>) -> Vec<(String, String)> {
    collect_headers(state, ctx, true)
}

fn collect_headers(state: &ConnState, ctx: &ReqCtx<'_>, sort: bool) -> Vec<(String, String)> {
    let raw = &state.read_buf[..ctx.head_len];
    let show_env = has_query_key(ctx.query(raw), "show_env");
    let mut map: Vec<(String, String)> = Vec::with_capacity(state.req.count);
    for (name_b, val_b) in state.req.headers_iter(raw) {
        let name = title_case_header(name_b);
        if !show_env && is_env_header(&name.to_ascii_lowercase()) {
            continue;
        }
        let val = decode_latin1(val_b);
        if let Some((_, existing)) = map.iter_mut().find(|(k, _)| *k == name) {
            existing.push(',');
            existing.push_str(&val);
        } else {
            map.push((name, val));
        }
    }
    if sort {
        map.sort_by(|a, b| a.0.cmp(&b.0));
    }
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

fn parse_query_pairs(query: &str) -> Vec<(String, String)> {
    if query.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::new();
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k_raw, v_raw) = match pair.split_once('=') {
            Some((k, v)) => (k, v),
            None => (pair, ""),
        };
        out.push((percent_decode(k_raw, true), percent_decode(v_raw, true)));
    }
    out
}

fn parse_query_params(query: &str) -> Vec<(String, Vec<String>)> {
    if query.is_empty() {
        return Vec::new();
    }
    let mut map: Vec<(String, Vec<String>)> = Vec::new();
    for (k, v) in parse_query_pairs(query) {
        if let Some((_, vals)) = map.iter_mut().find(|(ek, _)| *ek == k) {
            vals.push(v);
        } else {
            map.push((k, vec![v]));
        }
    }
    map.sort_by(|a, b| a.0.cmp(&b.0));
    map
}

fn has_query_key(query: &str, name: &str) -> bool {
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let k_raw = pair.split('=').next().unwrap_or("");
        if percent_decode(k_raw, true) == name {
            return true;
        }
    }
    false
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
        if percent_decode(k_raw, true) == name {
            return Some(percent_decode(v_raw, true));
        }
    }
    None
}

fn query_param_first_ci(query: &str, name: &str) -> Option<String> {
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k_raw, v_raw) = match pair.split_once('=') {
            Some((k, v)) => (k, v),
            None => (pair, ""),
        };
        if percent_decode(k_raw, true).eq_ignore_ascii_case(name) {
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

/// Decodes URL-safe Base64 matching Python's `base64.urlsafe_b64decode`:
/// ignores non-base64 characters and requires exact 4-byte block padding.
fn decode_base64_urlsafe(input: &[u8]) -> Option<Vec<u8>> {
    let mut norm = Vec::with_capacity(input.len());
    for &b in input {
        match b {
            b'-' => norm.push(b'+'),
            b'_' => norm.push(b'/'),
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'+' | b'/' | b'=' => norm.push(b),
            _ => {}
        }
    }
    if norm.is_empty() {
        return Some(Vec::new());
    }
    if !norm.len().is_multiple_of(4) {
        return None;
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
