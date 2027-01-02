//! All 58 routes / 46 endpoint families of `httpbin`, backed by `marbhttp` primitives,
//! with full `httpbin-py` / `rattle-benchmark` differential parity.

use std::borrow::Cow;
use std::cell::RefCell;
use std::io::Write as _;
use std::time::{Duration, Instant};

use marbhttp_body::digest::{Sha256, Sha512};
use marbhttp_body::multipart::{extract_multipart_boundary, MultipartConfig, MultipartDecoder, MultipartStep};
use marbhttp_header::span::RequestN;
use marbhttp_header_secure::auth::{decode_basic_into, parse_authorization, Credentials};
use marbhttp_header_secure::base64 as mh_base64;
use marbhttp_header_secure::cookie::parse_cookies;
use marbhttp_header_secure::{canonical_reason, SecureOutcome};

use super::assets;
use super::json::{write_entry_sep, write_json_latin1_bytes, write_json_latin1_inner, write_json_str, write_json_str_inner, write_kv_map, write_nl_indent, write_pretty_json, write_str_map};
use super::mt19937::{append_fast_random_bytes, append_seeded_py_bytes, append_seeded_py_bytes_slice, generate_hex32, generate_uuid_v4, next_entropy_u64};
use super::parity::{
    accepts_any_type, caller_may_not_set, contains_cookie_attr_forbidden, contains_header_ctl, content_type_refusal, cookie_attribute_name, cookie_domain_error, cookie_input_error, encode_location_uri, escape_html,
    format_py_g, format_set_cookie, is_env_cookie, is_env_header_bytes, is_inert_media_type, is_true_param, is_valid_cookie_name, is_valid_header_name, is_valid_uri_scheme, parse_cookie_attributes, parse_integer,
    parse_seconds, prefers_json, quote_cookie_value, redirect_allowed, request_cookie_host, servable_status, set_cookie_error, status_phrase, unsafe_redirect_target, uri_to_iri_part_cow, whole_milliseconds, CookieAttrs,
    STATUS_REFUSAL,
};
use super::{cached_http_date, compress_brotli, compress_gzip, compress_zlib, compress_zstd, return_large_buf, take_large_buf, ConnState, RespBody, MAX_IDLE_BUF_CAP};

const HEADER_NONE_IDX: u8 = u8::MAX;
const HEADER_TABLE_MASK: usize = 127;

#[derive(Clone, Copy)]
struct HeaderEntry {
    name_start: u32,
    name_end: u32,
    first_val: u8,
    last_val: u8,
}

#[derive(Clone, Copy)]
struct ValNode {
    start: u32,
    end: u32,
    next: u8,
}

struct HeaderEchoScratch {
    names: Vec<u8>,
    entries: Vec<HeaderEntry>,
    val_nodes: Vec<ValNode>,
    table: [u8; 128],
    used_slots: Vec<u8>,
    order: Vec<u8>,
}

impl HeaderEchoScratch {
    const fn new() -> Self {
        Self { names: Vec::new(), entries: Vec::new(), val_nodes: Vec::new(), table: [HEADER_NONE_IDX; 128], used_slots: Vec::new(), order: Vec::new() }
    }

    #[inline]
    fn reset(&mut self) {
        self.names.clear();
        self.entries.clear();
        self.val_nodes.clear();
        self.order.clear();
        for &slot in &self.used_slots {
            self.table[slot as usize] = HEADER_NONE_IDX;
        }
        self.used_slots.clear();
    }
}

thread_local! {
    static HEADER_ECHO_SCRATCH: RefCell<HeaderEchoScratch> = const { RefCell::new(HeaderEchoScratch::new()) };
}

/// Non-blocking action returned by [`dispatch`] for the event loop to execute.
#[derive(Debug, Clone)]
pub enum DispatchAction {
    /// Complete response is buffered in `ConnState::resp_buf` and ready to write immediately.
    Respond { keep_alive: bool },
    /// Complete response is buffered in `ConnState::resp_buf`; wait until `ready_at` before writing.
    DelayedRespond { ready_at: Instant, keep_alive: bool },
    /// Response head is buffered in `ConnState::resp_buf`; drip `*` bytes according to `DripPlan`.
    Drip(DripPlan),
}

/// Non-blocking timer schedule for `/drip` responses.
#[derive(Debug, Clone, Copy)]
pub struct DripPlan {
    pub initial_delay: Duration,
    pub pause: Duration,
    pub remaining: usize,
    pub chunked: bool,
    pub keep_alive: bool,
}

const MAX_RANDOM_BYTES: usize = 100 * 1024;
const MAX_STREAM_LINES: usize = 100;
const MAX_LINKS: usize = 200;
const MAX_DELAY_SECS: f64 = 10.0;
const MAX_DRIP_DURATION_SECS: f64 = 10.0;
const MAX_DRIP_DELAY_SECS: f64 = 10.0;
const MAX_DRIP_BYTES: usize = 64 * 1024;

const ALLOW_GET: &str = "GET, HEAD, OPTIONS";
const ALLOW_AUTH: &str = "DELETE, GET, HEAD, OPTIONS, PATCH, POST, PUT, TRACE";
const ALLOW_BODY_ECHO: &str = "DELETE, GET, HEAD, OPTIONS, PATCH, POST, PUT, QUERY, TRACE";

/// Fixed-capacity stack string for zero-allocation formatting of bounded HTTP headers and paths.
struct StackStr<const N: usize> {
    buf: [u8; N],
    len: usize,
}

impl<const N: usize> StackStr<N> {
    #[inline]
    const fn new() -> Self {
        Self { buf: [0u8; N], len: 0 }
    }

    #[inline]
    fn as_str(&self) -> &str {
        std::str::from_utf8(&self.buf[..self.len]).unwrap_or("")
    }

    #[inline]
    fn as_bytes(&self) -> &[u8] {
        &self.buf[..self.len]
    }
}

impl<const N: usize> std::fmt::Write for StackStr<N> {
    #[inline]
    fn write_str(&mut self, s: &str) -> std::fmt::Result {
        let bytes = s.as_bytes();
        if self.len + bytes.len() > N {
            return Err(std::fmt::Error);
        }
        self.buf[self.len..self.len + bytes.len()].copy_from_slice(bytes);
        self.len += bytes.len();
        Ok(())
    }
}

#[inline]
fn slice_utf8(raw: &[u8], r: (usize, usize)) -> &str {
    std::str::from_utf8(&raw[r.0..r.1]).unwrap_or("")
}

#[derive(Clone, Copy)]
enum ParamRoute {
    Delay((usize, usize)),
    Base64((usize, usize)),
    Etag((usize, usize)),
    BasicAuth((usize, usize), (usize, usize), bool),
    DigestAuth((usize, usize)),
    CookiesSet((usize, usize), (usize, usize)),
    Links((usize, usize)),
}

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
    content_type: Option<(usize, usize)>,
    user_agent: Option<(usize, usize)>,
    xff: Option<(usize, usize)>,
    xf_proto: Option<(usize, usize)>,
    xf_protocol: Option<(usize, usize)>,
    xf_ssl_on: bool,
    peer_ip: &'a str,
    keep_alive: bool,
    is_head: bool,
    is_chunked: bool,
    http_version: u8,
}

impl<'a> ReqCtx<'a> {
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
    fn content_type_bytes<'b>(&self, raw: &'b [u8]) -> &'b [u8] {
        self.content_type.map_or(&[], |(s, e)| &raw[s..e])
    }
    #[inline]
    fn user_agent_bytes<'b>(&self, raw: &'b [u8]) -> Option<&'b [u8]> {
        self.user_agent.map(|(s, e)| &raw[s..e])
    }
    #[inline]
    fn resolved_origin<'b>(&self, raw: &'b [u8]) -> &'b str
    where
        'a: 'b,
    {
        self.xff.and_then(|(s, e)| std::str::from_utf8(&raw[s..e]).ok()).unwrap_or(self.peer_ip)
    }
    #[inline]
    fn resolved_scheme<'b>(&self, raw: &'b [u8]) -> &'b str {
        if let Some(proto) = self.xf_proto.and_then(|(s, e)| std::str::from_utf8(&raw[s..e]).ok()).filter(|s| is_valid_uri_scheme(s)) {
            return proto;
        }
        if let Some(proto) = self.xf_protocol.and_then(|(s, e)| std::str::from_utf8(&raw[s..e]).ok()).filter(|s| is_valid_uri_scheme(s)) {
            return proto;
        }
        if self.xf_ssl_on {
            return "https";
        }
        "http"
    }
    #[inline]
    fn is_http10(&self) -> bool {
        self.http_version == 0
    }
}

/// Dispatches a parsed & validated HTTP/1.x request to the matching `httpbin` route.
/// Returns `true` if the connection should stay open (keep-alive).
pub fn dispatch(state: &mut ConnState, outcome: &SecureOutcome, peer_ip: &str, keep_alive: bool) -> DispatchAction {
    let head_len = outcome.consumed;
    let raw = &state.read_buf[..head_len];
    let m_r = outcome.method.as_range();
    let t_r = outcome.path.as_range();
    let (path_end, query_start) = match raw[t_r.clone()].iter().position(|&b| b == b'?') {
        Some(q) => (t_r.start + q, Some(t_r.start + q + 1)),
        None => (t_r.end, None),
    };
    let host = outcome.host.map(|s| (s.off as usize, (s.off + s.len) as usize));
    let mut origin_hdr = None;
    let mut content_type = None;
    let mut user_agent = None;
    let mut xff = None;
    let mut xf_proto = None;
    let mut xf_protocol = None;
    let mut xf_ssl_on = false;
    for h in state.req.headers_slice() {
        let Some(name) = h.name.get(raw) else { continue };
        let val_r = (h.value.off as usize, (h.value.off + h.value.len) as usize);
        match name.len() {
            6 if origin_hdr.is_none() && name.eq_ignore_ascii_case(b"Origin") => origin_hdr = Some(val_r),
            10 if user_agent.is_none() && name.eq_ignore_ascii_case(b"User-Agent") => user_agent = Some(val_r),
            12 if content_type.is_none() && name.eq_ignore_ascii_case(b"Content-Type") => content_type = Some(val_r),
            15 if name.eq_ignore_ascii_case(b"X-Forwarded-For") && xff.is_none() => xff = Some(val_r),
            15 if !xf_ssl_on && name.eq_ignore_ascii_case(b"X-Forwarded-Ssl") => xf_ssl_on = &raw[val_r.0..val_r.1] == b"on",
            17 if xf_proto.is_none() && name.eq_ignore_ascii_case(b"X-Forwarded-Proto") => xf_proto = Some(val_r),
            20 if xf_protocol.is_none() && name.eq_ignore_ascii_case(b"X-Forwarded-Protocol") => xf_protocol = Some(val_r),
            _ => {}
        }
    }
    let is_head = &raw[m_r.clone()] == b"HEAD";

    let ctx = ReqCtx {
        head_len,
        method: (m_r.start, m_r.end),
        raw_target: (t_r.start, t_r.end),
        path_end,
        query_start,
        host,
        origin_hdr,
        content_type,
        user_agent,
        xff,
        xf_proto,
        xf_protocol,
        xf_ssl_on,
        peer_ip,
        keep_alive,
        is_head,
        is_chunked: outcome.is_chunked,
        http_version: outcome.version,
    };

    // /dump/request answers EVERY HTTP method (including OPTIONS, MKCOL, etc.)
    if ctx.path(&state.read_buf) == "/dump/request" {
        return handle_dump_request(state, &ctx);
    }

    // Fast-path hot routes first
    match ctx.path(&state.read_buf) {
        "/get" => return handle_get_only(state, &ctx, handle_get),
        "/headers" => return handle_get_only(state, &ctx, handle_headers),
        "/ip" => return handle_get_only(state, &ctx, handle_ip),
        "/user-agent" => return handle_get_only(state, &ctx, handle_user_agent),
        "/post" => return handle_method_body(state, &ctx, "POST"),
        "/put" => return handle_method_body(state, &ctx, "PUT"),
        "/patch" => return handle_method_body(state, &ctx, "PATCH"),
        "/delete" => return handle_method_body(state, &ctx, "DELETE"),
        "/anything" => return handle_body_echo_route(state, &ctx, handle_anything),
        "/gzip" => return handle_get_only(state, &ctx, |st, c| handle_compressed(st, c, Compression::Gzip)),
        "/deflate" => return handle_get_only(state, &ctx, |st, c| handle_compressed(st, c, Compression::Deflate)),
        "/brotli" => return handle_get_only(state, &ctx, |st, c| handle_compressed(st, c, Compression::Brotli)),
        "/zstd" => return handle_get_only(state, &ctx, |st, c| handle_compressed(st, c, Compression::Zstd)),
        "/uuid" => return handle_get_only(state, &ctx, handle_uuid),
        "/cookies" => return handle_get_only(state, &ctx, handle_cookies),
        "/cookies/set" => return handle_get_only(state, &ctx, handle_cookies_set_query),
        "/cookies/delete" => return handle_get_only(state, &ctx, handle_cookies_delete),
        "/cache" => return handle_get_only(state, &ctx, handle_cache),
        "/response-headers" => return handle_response_headers(state, &ctx),
        "/bearer" => return handle_auth_route(state, &ctx, handle_bearer),
        "/redirect-to" => return handle_auth_route(state, &ctx, handle_redirect_to),
        "/drip" => return handle_get_only(state, &ctx, handle_drip),
        "/image" => return handle_get_only(state, &ctx, handle_image_negotiate),
        "/image/png" => return handle_get_only(state, &ctx, |st, c| send_fixed_content(st, c, "image/png", assets::IMAGE_PNG)),
        "/image/jpeg" => return handle_get_only(state, &ctx, |st, c| send_fixed_content(st, c, "image/jpeg", assets::IMAGE_JPEG)),
        "/image/webp" => return handle_get_only(state, &ctx, |st, c| send_fixed_content(st, c, "image/webp", assets::IMAGE_WEBP)),
        "/image/svg" => return handle_get_only(state, &ctx, |st, c| send_fixed_content(st, c, "image/svg+xml", assets::IMAGE_SVG)),
        "/" => return handle_get_only(state, &ctx, |st, c| send_static(st, c, 200, "text/html; charset=utf-8", assets::INDEX_HTML, &[])),
        "/legacy" => return handle_get_only(state, &ctx, |st, c| send_static(st, c, 200, "text/html; charset=utf-8", assets::LEGACY_HTML, &[])),
        "/html" => return handle_get_only(state, &ctx, |st, c| send_fixed_content(st, c, "text/html; charset=utf-8", assets::MOBY_HTML)),
        "/xml" => return handle_get_only(state, &ctx, |st, c| send_fixed_content(st, c, "application/xml", assets::SAMPLE_XML)),
        "/json" => return handle_get_only(state, &ctx, |st, c| send_fixed_content(st, c, "application/json", assets::SAMPLE_JSON)),
        "/robots.txt" => return handle_get_only(state, &ctx, |st, c| send_fixed_content(st, c, "text/plain", assets::ROBOTS_TXT)),
        "/deny" => return handle_get_only(state, &ctx, |st, c| send_fixed_content(st, c, "text/plain", assets::DENY_TXT)),
        "/encoding/utf8" => return handle_get_only(state, &ctx, |st, c| send_fixed_content(st, c, "text/html; charset=utf-8", assets::UTF8_HTML)),
        "/forms/post" => return handle_get_only(state, &ctx, |st, c| send_static(st, c, 200, "text/html; charset=utf-8", assets::FORMS_POST_HTML, &[])),
        "/spec.json" => return handle_get_only(state, &ctx, |st, c| send_static(st, c, 200, "application/json", assets::SPEC_JSON, &[])),
        _ => {}
    }

    // Hot parameterized routes with zero path String allocation
    {
        let path = ctx.path(&state.read_buf);
        if let Some(rest) = path.strip_prefix("/bytes/") {
            if let Ok(n) = rest.parse::<usize>() {
                return handle_get_only(state, &ctx, |st, c| handle_bytes(st, c, n));
            }
        } else if let Some(rest) = path.strip_prefix("/status/") {
            let codes = rest.split('/').next().unwrap_or("");
            if !codes.is_empty() {
                let chosen = pick_status_code(codes);
                return handle_auth_route(state, &ctx, |st, c| handle_status(st, c, chosen));
            }
        } else if path.starts_with("/anything/") {
            return handle_body_echo_route(state, &ctx, handle_anything);
        } else if let Some(rest) = path.strip_prefix("/stream-bytes/") {
            if let Ok(n) = rest.parse::<usize>() {
                return handle_get_only(state, &ctx, |st, c| handle_stream_bytes(st, c, n));
            }
        } else if let Some(rest) = path.strip_prefix("/stream/") {
            if let Ok(n) = rest.parse::<usize>() {
                return handle_get_only(state, &ctx, |st, c| handle_stream_json(st, c, n));
            }
        } else if let Some(rest) = path.strip_prefix("/range/") {
            if let Ok(n) = rest.parse::<usize>() {
                return handle_get_only(state, &ctx, |st, c| handle_range(st, c, n));
            }
        } else if let Some(rest) = path.strip_prefix("/cache/") {
            if let Ok(v) = rest.parse::<u64>() {
                return handle_get_only(state, &ctx, |st, c| handle_cache_value(st, c, v));
            }
        } else if let Some(rest) = path.strip_prefix("/redirect/") {
            if let Ok(n) = rest.parse::<usize>() {
                return handle_get_only(state, &ctx, |st, c| handle_redirect(st, c, n, RedirectKind::Default));
            }
        } else if let Some(rest) = path.strip_prefix("/relative-redirect/") {
            if let Ok(n) = rest.parse::<usize>() {
                return handle_get_only(state, &ctx, |st, c| handle_redirect(st, c, n, RedirectKind::Relative));
            }
        } else if let Some(rest) = path.strip_prefix("/absolute-redirect/")
            && let Ok(n) = rest.parse::<usize>()
        {
            return handle_get_only(state, &ctx, |st, c| handle_redirect(st, c, n, RedirectKind::Absolute));
        }
    }

    // Remaining parameterized routes — match on byte ranges into `state.read_buf` with zero heap allocation
    let path_start = ctx.raw_target.0;
    let path_end = ctx.path_end;
    let route = {
        let path = ctx.path(&state.read_buf);
        if let Some(rest) = path.strip_prefix("/delay/") {
            if !rest.is_empty() && !rest.contains('/') {
                Some(ParamRoute::Delay((path_start + "/delay/".len(), path_end)))
            } else {
                None
            }
        } else if let Some(rest) = path.strip_prefix("/base64/") {
            if !rest.is_empty() && !rest.contains('/') {
                Some(ParamRoute::Base64((path_start + "/base64/".len(), path_end)))
            } else {
                None
            }
        } else if let Some(etag) = path.strip_prefix("/etag/") {
            if !etag.is_empty() && !etag.contains('/') {
                Some(ParamRoute::Etag((path_start + "/etag/".len(), path_end)))
            } else {
                None
            }
        } else if let Some(rest) = path.strip_prefix("/basic-auth/") {
            if let Some((u, p)) = rest.split_once('/')
                && !p.contains('/')
            {
                let u_start = path_start + "/basic-auth/".len();
                let u_end = u_start + u.len();
                Some(ParamRoute::BasicAuth((u_start, u_end), (u_end + 1, path_end), false))
            } else {
                None
            }
        } else if let Some(rest) = path.strip_prefix("/hidden-basic-auth/") {
            if let Some((u, p)) = rest.split_once('/')
                && !p.contains('/')
            {
                let u_start = path_start + "/hidden-basic-auth/".len();
                let u_end = u_start + u.len();
                Some(ParamRoute::BasicAuth((u_start, u_end), (u_end + 1, path_end), true))
            } else {
                None
            }
        } else if let Some(rest) = path.strip_prefix("/digest-auth/") {
            let seg_count = rest.split('/').count();
            if (3..=5).contains(&seg_count) {
                Some(ParamRoute::DigestAuth((path_start + "/digest-auth/".len(), path_end)))
            } else {
                None
            }
        } else if let Some(rest) = path.strip_prefix("/cookies/set/") {
            if let Some((name, val)) = rest.split_once('/')
                && !val.contains('/')
            {
                let n_start = path_start + "/cookies/set/".len();
                let n_end = n_start + name.len();
                Some(ParamRoute::CookiesSet((n_start, n_end), (n_end + 1, path_end)))
            } else {
                None
            }
        } else if path.starts_with("/links/") {
            Some(ParamRoute::Links((path_start + "/links/".len(), path_end)))
        } else {
            None
        }
    };

    if let Some(r) = route {
        return match r {
            ParamRoute::Delay(rest) => handle_body_echo_route(state, &ctx, |st, c| handle_delay(st, c, rest)),
            ParamRoute::Base64(rest) => handle_get_only(state, &ctx, |st, c| handle_base64(st, c, rest)),
            ParamRoute::Etag(etag) => handle_get_only(state, &ctx, |st, c| handle_etag(st, c, etag)),
            ParamRoute::BasicAuth(u, p, hidden) => handle_auth_route(state, &ctx, |st, c| handle_basic_auth(st, c, u, p, hidden)),
            ParamRoute::DigestAuth(rest) => handle_auth_route(state, &ctx, |st, c| handle_digest_auth(st, c, rest)),
            ParamRoute::CookiesSet(name, val) => handle_get_only(state, &ctx, |st, c| handle_cookies_set_path(st, c, name, val)),
            ParamRoute::Links(rest) => handle_get_only(state, &ctx, |st, c| handle_links(st, c, rest)),
        };
    }

    send_not_found(state, &ctx)
}

#[inline]
fn handle_get_only<F>(state: &mut ConnState, ctx: &ReqCtx<'_>, f: F) -> DispatchAction
where
    F: FnOnce(&mut ConnState, &ReqCtx<'_>) -> DispatchAction,
{
    match ctx.method(&state.read_buf) {
        "GET" | "HEAD" => f(state, ctx),
        "OPTIONS" => handle_options_for_route(state, ctx, ALLOW_GET),
        _ => send_method_not_allowed(state, ctx, ALLOW_GET),
    }
}

#[inline]
fn handle_auth_route<F>(state: &mut ConnState, ctx: &ReqCtx<'_>, f: F) -> DispatchAction
where
    F: FnOnce(&mut ConnState, &ReqCtx<'_>) -> DispatchAction,
{
    match ctx.method(&state.read_buf) {
        "GET" | "HEAD" | "POST" | "PUT" | "DELETE" | "PATCH" | "TRACE" => f(state, ctx),
        "OPTIONS" => handle_options_for_route(state, ctx, ALLOW_AUTH),
        _ => send_method_not_allowed(state, ctx, ALLOW_AUTH),
    }
}

#[inline]
fn handle_body_echo_route<F>(state: &mut ConnState, ctx: &ReqCtx<'_>, f: F) -> DispatchAction
where
    F: FnOnce(&mut ConnState, &ReqCtx<'_>) -> DispatchAction,
{
    match ctx.method(&state.read_buf) {
        "GET" | "HEAD" | "POST" | "PUT" | "DELETE" | "PATCH" | "TRACE" | "QUERY" => f(state, ctx),
        "OPTIONS" => handle_options_for_route(state, ctx, ALLOW_BODY_ECHO),
        _ => send_method_not_allowed(state, ctx, ALLOW_BODY_ECHO),
    }
}

fn handle_options_for_route(state: &mut ConnState, ctx: &ReqCtx<'_>, allow: &str) -> DispatchAction {
    send_simple(state, ctx, 200, "text/html; charset=utf-8", b"", &[("Allow", allow)])
}

fn send_fixed_content(state: &mut ConnState, ctx: &ReqCtx<'_>, content_type: &str, body: &'static [u8]) -> DispatchAction {
    let status = match query_param_first(ctx.query(&state.read_buf), "status") {
        Some(val) => match servable_status(&val) {
            Some(s) => s,
            None => return send_static(state, ctx, 400, "text/plain; charset=utf-8", STATUS_REFUSAL.as_bytes(), &[]),
        },
        None => 200,
    };
    send_static(state, ctx, status, content_type, body, &[])
}

// ---------- /dump/request ----------

fn handle_dump_request(state: &mut ConnState, ctx: &ReqCtx<'_>) -> DispatchAction {
    let raw = &state.read_buf[..ctx.head_len];
    let method = ctx.method(raw);
    let uri = ctx.raw_target(raw);
    let explicit_host = ctx.host.and_then(|(s, e)| std::str::from_utf8(&raw[s..e]).ok());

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
    state.json_buf.extend_from_slice(method.as_bytes());
    state.json_buf.push(b' ');
    state.json_buf.extend_from_slice(uri.as_bytes());
    state.json_buf.push(b' ');
    state.json_buf.extend_from_slice(ver_str.as_bytes());
    state.json_buf.extend_from_slice(b"\r\n");
    if let Some(host) = explicit_host {
        state.json_buf.extend_from_slice(b"Host: ");
        state.json_buf.extend_from_slice(host.as_bytes());
        state.json_buf.extend_from_slice(b"\r\n");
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
    let req_body = match state.inline_body {
        Some((start, end)) => &state.read_buf[start..end],
        None => &state.body_buf,
    };
    if ctx.is_chunked {
        if !req_body.is_empty() {
            let _ = write!(state.json_buf, "{:x}\r\n", req_body.len());
            state.json_buf.extend_from_slice(req_body);
            state.json_buf.extend_from_slice(b"\r\n");
        }
        state.json_buf.extend_from_slice(b"0\r\n\r\n");
    } else {
        state.json_buf.extend_from_slice(req_body);
    }

    let body_len = state.json_buf.len();
    write_response_head(state, ctx, 200, "text/plain; charset=utf-8", Some(body_len), &[]);
    if !ctx.is_head && body_len > 0 {
        state.resp_body = RespBody::JsonBuf;
    }
    DispatchAction::Respond { keep_alive: ctx.keep_alive }
}

// ---------- Core Inspection & Method Handlers ----------

fn write_get_json(state: &mut ConnState, ctx: &ReqCtx<'_>) {
    let raw = &state.read_buf[..ctx.head_len];
    let origin = ctx.resolved_origin(raw);
    let query = ctx.query(raw);

    state.json_buf.clear();
    state.json_buf.extend_from_slice(b"{\n  \"args\": ");
    write_query_args_json(&mut state.json_buf, query, Some(1));
    state.json_buf.extend_from_slice(b",\n  \"headers\": ");
    write_collected_headers_json(&mut state.json_buf, &state.req, raw, query, true, Some(1));
    state.json_buf.extend_from_slice(b",\n  \"origin\": ");
    write_json_str(&mut state.json_buf, origin);
    state.json_buf.extend_from_slice(b",\n  \"url\": ");
    write_url_json(&mut state.json_buf, raw, ctx);
    state.json_buf.extend_from_slice(b"\n}\n");
}

fn handle_get(state: &mut ConnState, ctx: &ReqCtx<'_>) -> DispatchAction {
    write_get_json(state, ctx);
    send_json_buf(state, ctx, 200, &[])
}

fn handle_headers(state: &mut ConnState, ctx: &ReqCtx<'_>) -> DispatchAction {
    let raw = &state.read_buf[..ctx.head_len];
    let query = ctx.query(raw);
    state.json_buf.clear();
    state.json_buf.extend_from_slice(b"{\n  \"headers\": ");
    write_collected_headers_json(&mut state.json_buf, &state.req, raw, query, true, Some(1));
    state.json_buf.extend_from_slice(b"\n}\n");
    send_json_buf(state, ctx, 200, &[])
}

fn handle_ip(state: &mut ConnState, ctx: &ReqCtx<'_>) -> DispatchAction {
    let raw = &state.read_buf[..ctx.head_len];
    let origin = ctx.resolved_origin(raw);
    state.json_buf.clear();
    state.json_buf.extend_from_slice(b"{\n  \"origin\": ");
    write_json_str(&mut state.json_buf, origin);
    state.json_buf.extend_from_slice(b"\n}\n");
    send_json_buf(state, ctx, 200, &[])
}

fn handle_user_agent(state: &mut ConnState, ctx: &ReqCtx<'_>) -> DispatchAction {
    let raw = &state.read_buf[..ctx.head_len];
    let ua = ctx.user_agent_bytes(raw);
    state.json_buf.clear();
    state.json_buf.extend_from_slice(b"{\n  \"user-agent\": ");
    match ua {
        Some(bytes) => write_json_latin1_bytes(&mut state.json_buf, bytes),
        None => state.json_buf.extend_from_slice(b"null"),
    }
    state.json_buf.extend_from_slice(b"\n}\n");
    send_json_buf(state, ctx, 200, &[])
}

#[inline]
fn allow_with_options(allowed: &str) -> Cow<'static, str> {
    match allowed {
        "POST" => Cow::Borrowed("POST, OPTIONS"),
        "PUT" => Cow::Borrowed("PUT, OPTIONS"),
        "PATCH" => Cow::Borrowed("PATCH, OPTIONS"),
        "DELETE" => Cow::Borrowed("DELETE, OPTIONS"),
        "GET" => Cow::Borrowed("GET, OPTIONS"),
        _ => Cow::Owned(format!("{allowed}, OPTIONS")),
    }
}

fn handle_method_body(state: &mut ConnState, ctx: &ReqCtx<'_>, allowed: &str) -> DispatchAction {
    let m = ctx.method(&state.read_buf);
    if m == "OPTIONS" {
        let allow_hdr = allow_with_options(allowed);
        return handle_options_for_route(state, ctx, &allow_hdr);
    }
    if m != allowed {
        let allow_hdr = allow_with_options(allowed);
        return send_method_not_allowed(state, ctx, &allow_hdr);
    }
    write_body_echo_json(state, ctx, true, false);
    send_json_buf(state, ctx, 200, &[])
}

fn handle_anything(state: &mut ConnState, ctx: &ReqCtx<'_>) -> DispatchAction {
    write_body_echo_json(state, ctx, true, true);
    send_json_buf(state, ctx, 200, &[])
}

fn write_body_echo_json(state: &mut ConnState, ctx: &ReqCtx<'_>, include_json: bool, include_method: bool) {
    let raw_ct = ctx.content_type_bytes(&state.read_buf[..ctx.head_len]);
    let is_form_urlencoded = starts_with_ignore_ascii_case(raw_ct, b"application/x-www-form-urlencoded");
    let is_multipart = !is_form_urlencoded && starts_with_ignore_ascii_case(raw_ct, b"multipart/form-data");

    let body_bytes = match state.inline_body {
        Some((start, end)) => &state.read_buf[start..end],
        None => &state.body_buf,
    };
    let body_len = body_bytes.len();
    let body_utf8 = if !is_multipart && body_len > 0 { std::str::from_utf8(body_bytes).ok() } else { None };

    // Pre-size `json_buf` once for large bodies (borrowing a warm buffer from the per-worker pool)
    // to eliminate intermediate reallocations during escaping and pretty-printing.
    let est_cap = if !is_form_urlencoded && body_utf8.is_some() && include_json { body_len.saturating_mul(4).saturating_add(1024) } else { body_len.saturating_add(1024) };
    if est_cap > state.json_buf.capacity() {
        if est_cap > MAX_IDLE_BUF_CAP {
            let old = std::mem::replace(&mut state.json_buf, take_large_buf(est_cap));
            return_large_buf(old);
        } else {
            state.json_buf.reserve(est_cap);
        }
    }

    let raw = &state.read_buf[..ctx.head_len];
    let ct_bytes = ctx.content_type_bytes(raw);

    let mut form: Vec<(String, Vec<String>)> = Vec::new();
    let mut files: Vec<(String, Vec<String>)> = Vec::new();
    let mut write_binary_data_uri = false;
    let mut parse_as_json = false;

    if is_form_urlencoded {
        if let Some(s) = body_utf8 {
            form = parse_query_params(s);
        }
    } else if is_multipart {
        if let Ok(boundary) = extract_multipart_boundary(ct_bytes, 70) {
            parse_multipart_body(body_bytes, boundary, &mut form, &mut files);
        }
    } else if !body_bytes.is_empty() {
        if body_utf8.is_some() {
            parse_as_json = true;
        } else {
            write_binary_data_uri = true;
        }
    }

    let query = ctx.query(raw);
    let origin = ctx.resolved_origin(raw);
    let out = &mut state.json_buf;
    out.clear();
    out.extend_from_slice(b"{\n  \"args\": ");
    write_query_args_json(out, query, Some(1));
    out.extend_from_slice(b",\n  \"data\": ");
    if write_binary_data_uri {
        out.extend_from_slice(b"\"data:application/octet-stream;base64,");
        write_base64_bytes(body_bytes, out);
        out.push(b'"');
    } else if !is_form_urlencoded && let Some(s) = body_utf8 {
        write_json_str(out, s);
    } else {
        out.extend_from_slice(b"\"\"");
    }
    out.extend_from_slice(b",\n  \"files\": ");
    write_kv_map(out, &files, 1);
    out.extend_from_slice(b",\n  \"form\": ");
    write_kv_map(out, &form, 1);
    out.extend_from_slice(b",\n  \"headers\": ");
    write_collected_headers_json(out, &state.req, raw, query, true, Some(1));
    if include_json {
        out.extend_from_slice(b",\n  \"json\": ");
        if parse_as_json {
            if let Some(s) = body_utf8 {
                if !write_pretty_json(out, s, 1) {
                    out.extend_from_slice(b"null");
                }
            } else {
                out.extend_from_slice(b"null");
            }
        } else {
            out.extend_from_slice(b"null");
        }
    }
    if include_method {
        out.extend_from_slice(b",\n  \"method\": ");
        write_json_str(out, ctx.method(raw));
    }
    out.extend_from_slice(b",\n  \"origin\": ");
    write_json_str(out, origin);
    out.extend_from_slice(b",\n  \"url\": ");
    write_url_json(out, raw, ctx);
    out.extend_from_slice(b"\n}\n");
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

fn handle_compressed(state: &mut ConnState, ctx: &ReqCtx<'_>, kind: Compression) -> DispatchAction {
    let raw = &state.read_buf[..ctx.head_len];
    let origin = ctx.resolved_origin(raw);
    let query = ctx.query(raw);

    let (flag_key, encoding_hdr, flag_after_origin) = match kind {
        Compression::Gzip => ("gzipped", "gzip", false),
        Compression::Deflate => ("deflated", "deflate", false),
        Compression::Brotli => ("brotli", "br", false),
        Compression::Zstd => ("zstd", "zstd", true),
    };

    state.json_buf.clear();
    state.json_buf.extend_from_slice(b"{\n  ");
    if !flag_after_origin {
        let _ = write!(state.json_buf, "\"{flag_key}\": true,\n  ");
    }
    state.json_buf.extend_from_slice(b"\"headers\": ");
    write_collected_headers_json(&mut state.json_buf, &state.req, raw, query, true, Some(1));
    state.json_buf.extend_from_slice(b",\n  \"method\": ");
    write_json_str(&mut state.json_buf, ctx.method(raw));
    state.json_buf.extend_from_slice(b",\n  \"origin\": ");
    write_json_str(&mut state.json_buf, origin);
    if flag_after_origin {
        let _ = write!(state.json_buf, ",\n  \"{flag_key}\": true");
    }
    state.json_buf.extend_from_slice(b"\n}\n");

    let Some(body_len) = (match kind {
        Compression::Gzip => compress_gzip(&state.json_buf, &mut state.comp_buf),
        Compression::Deflate => compress_zlib(&state.json_buf, &mut state.comp_buf),
        Compression::Brotli => compress_brotli(&state.json_buf, &mut state.comp_buf),
        Compression::Zstd => compress_zstd(&state.json_buf, &mut state.comp_buf),
    }) else {
        return send_static(state, ctx, 500, "text/plain", b"compression error", &[]);
    };
    state.comp_len = body_len;

    write_response_head(state, ctx, 200, "application/json", Some(body_len), &[("Content-Encoding", encoding_hdr)]);
    if !ctx.is_head && body_len > 0 {
        state.resp_body = RespBody::CompBuf;
    }
    DispatchAction::Respond { keep_alive: ctx.keep_alive }
}

// ---------- Dynamic Data Handlers ----------

fn handle_uuid(state: &mut ConnState, ctx: &ReqCtx<'_>) -> DispatchAction {
    let mut uuid = [0u8; 36];
    generate_uuid_v4(&mut uuid);
    state.json_buf.clear();
    state.json_buf.extend_from_slice(b"{\n  \"uuid\": \"");
    state.json_buf.extend_from_slice(&uuid);
    state.json_buf.extend_from_slice(b"\"\n}\n");
    send_json_buf(state, ctx, 200, &[])
}

fn handle_bytes(state: &mut ConnState, ctx: &ReqCtx<'_>, n: usize) -> DispatchAction {
    let len = n.min(MAX_RANDOM_BYTES);

    write_response_head(state, ctx, 200, "application/octet-stream", Some(len), &[]);
    if !ctx.is_head && len > 0 {
        let needed = state.resp_buf.len() + len;
        if needed > state.resp_buf.capacity() && needed > MAX_IDLE_BUF_CAP {
            let mut large = take_large_buf(needed);
            large.extend_from_slice(&state.resp_buf);
            let old = std::mem::replace(&mut state.resp_buf, large);
            return_large_buf(old);
        }
        let seed = query_param_first_ci(ctx.query(&state.read_buf), "seed");
        let used_seed = seed.as_deref().is_some_and(|s| append_seeded_py_bytes(s, len, &mut state.resp_buf));
        if !used_seed {
            append_fast_random_bytes(&mut state.rng_state, &mut state.resp_buf, len);
        }
    }
    DispatchAction::Respond { keep_alive: ctx.keep_alive }
}

fn handle_stream_bytes(state: &mut ConnState, ctx: &ReqCtx<'_>, n: usize) -> DispatchAction {
    let total = n.min(MAX_RANDOM_BYTES);
    let chunk_size = query_param_first_ci(ctx.query(&state.read_buf), "chunk_size").and_then(|s| s.parse::<usize>().ok()).filter(|&c| c > 0).unwrap_or(10 * 1024);

    if ctx.is_http10() {
        // RFC 9112 §6.1: never emit Transfer-Encoding: chunked to HTTP/1.0 clients.
        write_response_head(state, ctx, 200, "application/octet-stream", Some(total), &[]);
        if !ctx.is_head && total > 0 {
            let seed = query_param_first_ci(ctx.query(&state.read_buf), "seed");
            let used_seed = seed.as_deref().is_some_and(|s| append_seeded_py_bytes(s, total, &mut state.resp_buf));
            if !used_seed {
                append_fast_random_bytes(&mut state.rng_state, &mut state.resp_buf, total);
            }
        }
        return DispatchAction::Respond { keep_alive: ctx.keep_alive };
    }

    write_response_head(state, ctx, 200, "application/octet-stream", None, &[("Transfer-Encoding", "chunked")]);
    if !ctx.is_head {
        let seed = query_param_first_ci(ctx.query(&state.read_buf), "seed");
        let mut remaining = total;
        let mut offset = 0usize;
        while remaining > 0 {
            let take = remaining.min(chunk_size);
            let _ = write!(state.resp_buf, "{take:x}\r\n");
            let used_seed = seed.as_deref().is_some_and(|s| append_seeded_py_bytes_slice(s, offset, take, &mut state.resp_buf));
            if !used_seed {
                append_fast_random_bytes(&mut state.rng_state, &mut state.resp_buf, take);
            }
            state.resp_buf.extend_from_slice(b"\r\n");
            offset += take;
            remaining -= take;
        }
        state.resp_buf.extend_from_slice(b"0\r\n\r\n");
    }
    DispatchAction::Respond { keep_alive: ctx.keep_alive }
}

fn handle_stream_json(state: &mut ConnState, ctx: &ReqCtx<'_>, n: usize) -> DispatchAction {
    let count = n.min(MAX_STREAM_LINES);
    let raw = &state.read_buf[..ctx.head_len];
    let origin = ctx.resolved_origin(raw);
    let query = ctx.query(raw);

    state.json_buf.clear();
    for i in 0..count {
        state.json_buf.extend_from_slice(b"{\"url\": ");
        write_url_json(&mut state.json_buf, raw, ctx);
        state.json_buf.extend_from_slice(b", \"args\": ");
        write_query_args_json(&mut state.json_buf, query, None);
        state.json_buf.extend_from_slice(b", \"headers\": ");
        write_collected_headers_json(&mut state.json_buf, &state.req, raw, query, false, None);
        state.json_buf.extend_from_slice(b", \"origin\": ");
        write_json_str(&mut state.json_buf, origin);
        let _ = writeln!(state.json_buf, ", \"id\": {i}}}");
    }
    send_json_buf(state, ctx, 200, &[])
}

fn handle_drip(state: &mut ConnState, ctx: &ReqCtx<'_>) -> DispatchAction {
    let q = ctx.query(&state.read_buf);
    let raw_duration = match query_param_first_ci(q, "duration") {
        Some(s) => match s.parse::<f64>() {
            Ok(v) if v.is_finite() && v >= 0.0 => v,
            _ => return send_internal_error(state, ctx),
        },
        None => 2.0,
    };
    let numbytes_i64 = match query_param_first_ci(q, "numbytes") {
        Some(s) => match s.parse::<i64>() {
            Ok(v) => v,
            Err(_) => return send_internal_error(state, ctx),
        },
        None => 10,
    };
    if numbytes_i64 <= 0 {
        return send_simple(state, ctx, 400, "text/html; charset=utf-8", b"number of bytes must be positive", &[]);
    }
    let numbytes = (numbytes_i64 as usize).min(MAX_DRIP_BYTES);
    let code = match query_param_first_ci(q, "code") {
        Some(s) => match s.parse::<u16>() {
            Ok(c) if (100..=599).contains(&c) => c,
            _ => return send_internal_error(state, ctx),
        },
        None => 200,
    };
    let raw_delay = match query_param_first_ci(q, "delay") {
        Some(s) => match s.parse::<f64>() {
            Ok(v) if v.is_finite() && v >= 0.0 => v,
            _ => return send_internal_error(state, ctx),
        },
        None => 0.0,
    };
    // RFC 9112 §6.1: never emit Transfer-Encoding: chunked to HTTP/1.0 clients.
    let chunked = !ctx.is_http10() && query_param_first_ci(q, "chunked").is_some_and(|v| is_true_param(&v));

    let delay = whole_milliseconds(raw_delay.min(MAX_DRIP_DELAY_SECS));
    let duration = whole_milliseconds(raw_duration.min(MAX_DRIP_DURATION_SECS));
    let pause = if numbytes > 1 {
        let dur_ns = (duration * 1e9).round() as u64;
        let step_ns = dur_ns.div_ceil((numbytes - 1) as u64);
        (step_ns as f64) / 1e9
    } else {
        duration
    };

    let st = format!(
        concat!(
            "total_duration;dur={:.2};desc=\"total request duration\", ",
            "initial_delay;dur={:.2};desc=\"initial delay\", ",
            "write_duration;dur={:.2};desc=\"duration of writes after initial delay\", ",
            "pause_per_write;dur={:.2};desc=\"computed pause between writes\""
        ),
        (delay + duration) * 1000.0,
        delay * 1000.0,
        duration * 1000.0,
        pause * 1000.0,
    );

    let initial_delay = if delay > 0.0 { Duration::from_secs_f64(delay) } else { Duration::ZERO };
    if status_forbids_body(code) {
        write_response_head(state, ctx, code, "application/octet-stream", None, &[("Server-Timing", st.as_str())]);
        return if initial_delay.is_zero() { DispatchAction::Respond { keep_alive: ctx.keep_alive } } else { DispatchAction::DelayedRespond { ready_at: Instant::now() + initial_delay, keep_alive: ctx.keep_alive } };
    }

    if chunked {
        write_response_head(state, ctx, code, "application/octet-stream", None, &[("Server-Timing", st.as_str()), ("Transfer-Encoding", "chunked")]);
    } else {
        write_response_head(state, ctx, code, "application/octet-stream", Some(numbytes), &[("Server-Timing", st.as_str())]);
    }

    if ctx.is_head {
        return if initial_delay.is_zero() { DispatchAction::Respond { keep_alive: ctx.keep_alive } } else { DispatchAction::DelayedRespond { ready_at: Instant::now() + initial_delay, keep_alive: ctx.keep_alive } };
    }

    if pause == 0.0 {
        if chunked {
            let _ = write!(state.resp_buf, "{numbytes:x}\r\n");
            let base = state.resp_buf.len();
            state.resp_buf.resize(base + numbytes, b'*');
            state.resp_buf.extend_from_slice(b"\r\n0\r\n\r\n");
        } else {
            let base = state.resp_buf.len();
            state.resp_buf.resize(base + numbytes, b'*');
        }
        return if initial_delay.is_zero() { DispatchAction::Respond { keep_alive: ctx.keep_alive } } else { DispatchAction::DelayedRespond { ready_at: Instant::now() + initial_delay, keep_alive: ctx.keep_alive } };
    }

    DispatchAction::Drip(DripPlan { initial_delay, pause: Duration::from_secs_f64(pause), remaining: numbytes, chunked, keep_alive: ctx.keep_alive })
}

fn handle_delay(state: &mut ConnState, ctx: &ReqCtx<'_>, raw_delay_range: (usize, usize)) -> DispatchAction {
    let parsed = {
        let raw_delay = slice_utf8(&state.read_buf, raw_delay_range);
        let decoded = percent_decode_cow(raw_delay, false);
        parse_seconds(&decoded)
    };
    let parsed = match parsed {
        Ok(v) => v,
        Err(e) => return send_error_json(state, ctx, 400, &format!("invalid duration: {e}")),
    };
    if parsed < 0.0 {
        let detail = format!("invalid duration: duration {}s shorter than 0s", format_py_g(parsed));
        return send_error_json(state, ctx, 400, &detail);
    }
    let delay = whole_milliseconds(parsed.min(MAX_DELAY_SECS));
    write_body_echo_json(state, ctx, false, false);
    let mut st = StackStr::<64>::new();
    let _ = std::fmt::write(&mut st, format_args!("initial_delay;dur={:.2};desc=\"initial delay\"", delay * 1000.0));
    let action = send_json_buf(state, ctx, 200, &[("Server-Timing", st.as_str())]);
    if delay > 0.0 {
        let keep_alive = matches!(action, DispatchAction::Respond { keep_alive: true });
        DispatchAction::DelayedRespond { ready_at: Instant::now() + Duration::from_secs_f64(delay), keep_alive }
    } else {
        action
    }
}

fn handle_base64(state: &mut ConnState, ctx: &ReqCtx<'_>, encoded_range: (usize, usize)) -> DispatchAction {
    let decoded = {
        let encoded = slice_utf8(&state.read_buf, encoded_range);
        let unescaped = percent_decode_cow(encoded, false);
        decode_base64_urlsafe(unescaped.as_bytes()).and_then(|b| String::from_utf8(b).ok())
    };
    match decoded {
        Some(decoded) => send_simple(state, ctx, 200, "text/plain; charset=utf-8", decoded.as_bytes(), &[]),
        None => send_simple(state, ctx, 200, "text/plain; charset=utf-8", b"Incorrect Base64 data try: SFRUUEJJTiBpcyBhd2Vzb21l", &[]),
    }
}

fn handle_range(state: &mut ConnState, ctx: &ReqCtx<'_>, numbytes: usize) -> DispatchAction {
    let mut etag = StackStr::<32>::new();
    let _ = std::fmt::write(&mut etag, format_args!("range{numbytes}"));
    if numbytes == 0 || numbytes > MAX_RANDOM_BYTES {
        let mut msg = StackStr::<64>::new();
        let _ = std::fmt::write(&mut msg, format_args!("number of bytes must be in the range (0, {MAX_RANDOM_BYTES}]"));
        return send_simple(state, ctx, 404, "text/html; charset=utf-8", msg.as_bytes(), &[("ETag", etag.as_str()), ("Accept-Ranges", "bytes")]);
    }

    let range_hdr = state.req.get_header(&state.read_buf, b"Range").and_then(|b| std::str::from_utf8(b).ok()).unwrap_or("");
    let (first, last) = parse_httpbin_range(range_hdr, numbytes as i64);

    if first > last || first < 0 || first >= numbytes as i64 || last < 0 || last >= numbytes as i64 {
        let mut cr = StackStr::<48>::new();
        let _ = std::fmt::write(&mut cr, format_args!("bytes */{numbytes}"));
        return send_simple(state, ctx, 416, "text/html; charset=utf-8", b"", &[("ETag", etag.as_str()), ("Accept-Ranges", "bytes"), ("Content-Range", cr.as_str())]);
    }

    let start = first as usize;
    let end = last as usize;
    let len = end - start + 1;
    let status = if start == 0 && end == numbytes - 1 { 200u16 } else { 206u16 };
    let mut cr = StackStr::<64>::new();
    let _ = std::fmt::write(&mut cr, format_args!("bytes {start}-{end}/{numbytes}"));
    write_response_head(state, ctx, status, "application/octet-stream", Some(len), &[("ETag", etag.as_str()), ("Accept-Ranges", "bytes"), ("Content-Range", cr.as_str())]);
    if !ctx.is_head {
        const ALPHABET: &[u8; 26] = b"abcdefghijklmnopqrstuvwxyz";
        state.resp_buf.reserve(len);
        let mut remaining = len;
        let mut offset = start % 26;
        while remaining > 0 {
            let chunk = (26 - offset).min(remaining);
            state.resp_buf.extend_from_slice(&ALPHABET[offset..offset + chunk]);
            remaining -= chunk;
            offset = 0;
        }
    }
    DispatchAction::Respond { keep_alive: ctx.keep_alive }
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

fn handle_links(state: &mut ConnState, ctx: &ReqCtx<'_>, rest_range: (usize, usize)) -> DispatchAction {
    let parsed = {
        let rest = slice_utf8(&state.read_buf, rest_range);
        match rest.split_once('/') {
            Some((a, b)) if !b.contains('/') => a.parse::<usize>().ok().map(|n| (n, Some(b.parse::<usize>().ok()))),
            None => rest.parse::<usize>().ok().map(|n| (n, None)),
            _ => None,
        }
    };
    let Some((n_raw, off_opt)) = parsed else {
        return send_not_found(state, ctx);
    };
    let Some(off_parsed) = off_opt else {
        let mut loc = StackStr::<48>::new();
        let _ = std::fmt::write(&mut loc, format_args!("/links/{n_raw}/0"));
        return send_redirect_html(state, ctx, 302, loc.as_str(), &[]);
    };
    let Some(offset) = off_parsed else {
        return send_not_found(state, ctx);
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
    if !ctx.is_head && body_len > 0 {
        state.resp_body = RespBody::JsonBuf;
    }
    DispatchAction::Respond { keep_alive: ctx.keep_alive }
}

// ---------- Status Codes ----------

fn handle_status(state: &mut ConnState, ctx: &ReqCtx<'_>, chosen: Option<u16>) -> DispatchAction {
    let Some(chosen) = chosen else {
        return send_static(state, ctx, 400, "text/html; charset=utf-8", b"Invalid status code", &[]);
    };

    let want_body = query_param_first(ctx.query(&state.read_buf), "body").is_some_and(|v| is_true_param(&v));
    let can_have_opt_body = want_body && chosen >= 200 && !matches!(chosen, 204 | 205 | 304 | 402 | 406 | 418);

    if can_have_opt_body {
        let mut extra_arr = [("", ""); 2];
        let mut extra_len = 0usize;
        match chosen {
            301 | 302 | 303 | 305 | 307 => {
                extra_arr[extra_len] = ("Location", "/redirect/1");
                extra_len += 1;
            }
            401 => {
                extra_arr[extra_len] = ("WWW-Authenticate", "Basic realm=\"Fake Realm\"");
                extra_len += 1;
            }
            407 => {
                extra_arr[extra_len] = ("Proxy-Authenticate", "Basic realm=\"Fake Realm\"");
                extra_len += 1;
            }
            _ => {}
        }
        extra_arr[extra_len] = ("Vary", "Accept");
        extra_len += 1;
        let extra = &extra_arr[..extra_len];

        let mut accept_refs = [""; 64];
        let mut accept_len = 0usize;
        for b in state.req.get_all(&state.read_buf[..ctx.head_len], b"Accept") {
            if accept_len < accept_refs.len()
                && let Ok(s) = std::str::from_utf8(b)
            {
                accept_refs[accept_len] = s;
                accept_len += 1;
            }
        }
        let desc = status_phrase(chosen);

        if prefers_json(&accept_refs[..accept_len]) {
            state.json_buf.clear();
            let _ = write!(state.json_buf, "{{\n  \"code\": {chosen},\n  \"description\": ");
            write_json_str(&mut state.json_buf, desc);
            state.json_buf.extend_from_slice(b"\n}\n");
            return send_json_buf(state, ctx, chosen, extra);
        } else {
            let mut text = StackStr::<64>::new();
            let _ = std::fmt::write(&mut text, format_args!("{chosen} {desc}\n"));
            return send_simple(state, ctx, chosen, "text/plain", text.as_bytes(), extra);
        }
    }

    match chosen {
        301 | 302 | 303 | 305 | 307 => send_static(state, ctx, chosen, "text/html; charset=utf-8", b"", &[("Location", "/redirect/1")]),
        304 => send_no_body(state, ctx, 304, &[]),
        204 | 100..=199 => {
            write_response_head(state, ctx, chosen, "text/html; charset=utf-8", None, &[]);
            DispatchAction::Respond { keep_alive: ctx.keep_alive }
        }
        401 => send_static(state, ctx, 401, "text/html; charset=utf-8", b"", &[("WWW-Authenticate", "Basic realm=\"Fake Realm\"")]),
        402 => send_static(state, ctx, 402, "text/html; charset=utf-8", b"Fuck you, pay me!", &[("X-More-Info", "http://vimeo.com/22053820")]),
        406 => send_static(state, ctx, 406, "application/json", assets::NOT_ACCEPTABLE_JSON, &[]),
        407 => send_static(state, ctx, 407, "text/html; charset=utf-8", b"", &[("Proxy-Authenticate", "Basic realm=\"Fake Realm\"")]),
        418 => send_static(state, ctx, 418, "text/html; charset=utf-8", assets::TEAPOT_TXT, &[("X-More-Info", "http://tools.ietf.org/html/rfc2324")]),
        _ => send_static(state, ctx, chosen, "text/html; charset=utf-8", b"", &[]),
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

fn handle_cache(state: &mut ConnState, ctx: &ReqCtx<'_>) -> DispatchAction {
    let has_ims = state.req.get_header(&state.read_buf, b"If-Modified-Since").is_some();
    let has_inm = state.req.get_header(&state.read_buf, b"If-None-Match").is_some();
    if has_ims || has_inm {
        return send_no_body(state, ctx, 304, &[]);
    }
    let date = cached_http_date();
    let date_str = std::str::from_utf8(&date).unwrap_or("Thu, 01 Jan 1970 00:00:00 GMT");
    let mut etag_buf = [0u8; 34];
    etag_buf[0] = b'"';
    let mut etag_hex = [0u8; 32];
    generate_hex32(&mut etag_hex);
    etag_buf[1..33].copy_from_slice(&etag_hex);
    etag_buf[33] = b'"';
    let etag_quoted = std::str::from_utf8(&etag_buf).unwrap_or("\"00000000000000000000000000000000\"");

    write_get_json(state, ctx);
    send_json_buf(state, ctx, 200, &[("Last-Modified", date_str), ("ETag", etag_quoted)])
}

fn handle_cache_value(state: &mut ConnState, ctx: &ReqCtx<'_>, value: u64) -> DispatchAction {
    let mut cc = StackStr::<48>::new();
    let _ = std::fmt::write(&mut cc, format_args!("public, max-age={value}"));
    write_get_json(state, ctx);
    send_json_buf(state, ctx, 200, &[("Cache-Control", cc.as_str())])
}

fn handle_etag(state: &mut ConnState, ctx: &ReqCtx<'_>, raw_etag_range: (usize, usize)) -> DispatchAction {
    let mut etag_stack = StackStr::<256>::new();
    let mut etag_heap: Option<String> = None;
    let (has_ctl, inm_matched, im_matched) = {
        let raw_etag = slice_utf8(&state.read_buf, raw_etag_range);
        let etag = percent_decode_cow(raw_etag, false);
        let ctl = contains_header_ctl(&etag);
        let inm = state.req.get_header(&state.read_buf, b"If-None-Match").and_then(|b| std::str::from_utf8(b).ok()).map(|v| etag_list_matches(v, &etag));
        let im = state.req.get_header(&state.read_buf, b"If-Match").and_then(|b| std::str::from_utf8(b).ok()).map(|v| etag_list_matches(v, &etag));
        if std::fmt::Write::write_str(&mut etag_stack, &etag).is_err() {
            etag_heap = Some(etag.into_owned());
        }
        (ctl, inm, im)
    };
    if has_ctl {
        return send_error_json(state, ctx, 400, "invalid etag: control characters are not allowed");
    }
    let etag_str = etag_heap.as_deref().unwrap_or(etag_stack.as_str());

    if let Some(matched) = inm_matched {
        if matched {
            return send_no_body(state, ctx, 304, &[("ETag", etag_str)]);
        }
    } else if im_matched == Some(false) {
        return send_static(state, ctx, 412, "text/html; charset=utf-8", b"", &[]);
    }

    write_get_json(state, ctx);
    send_json_buf(state, ctx, 200, &[("ETag", etag_str)])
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

fn handle_response_headers(state: &mut ConnState, ctx: &ReqCtx<'_>) -> DispatchAction {
    let m = ctx.method(&state.read_buf);
    if m == "OPTIONS" {
        return handle_options_for_route(state, ctx, "GET, HEAD, OPTIONS, POST");
    }
    if m != "GET" && m != "POST" && !ctx.is_head {
        return send_method_not_allowed(state, ctx, "GET, HEAD, OPTIONS, POST");
    }

    let raw_pairs = parse_query_pairs(ctx.query(&state.read_buf));

    // 1. Validate ?status=N
    let status_vals: Vec<&str> = raw_pairs.iter().filter(|(k, _)| k == "status").map(|(_, v)| v.as_str()).collect();
    let custom_status: Option<u16> = if !status_vals.is_empty() {
        if status_vals.len() != 1 || status_vals[0].is_empty() || !status_vals[0].bytes().all(|b| b.is_ascii_digit()) {
            return send_simple(state, ctx, 400, "text/plain; charset=utf-8", b"status must be one number from 200 to 599\n", &[]);
        }
        let Some(st) = servable_status(status_vals[0]) else {
            return send_simple(state, ctx, 400, "text/plain; charset=utf-8", b"this status is not allowed\n", &[]);
        };
        if raw_pairs.iter().any(|(k, _)| k.eq_ignore_ascii_case("location") || k.eq_ignore_ascii_case("refresh")) {
            return send_simple(state, ctx, 400, "text/plain; charset=utf-8", b"a header that redirects is not allowed with a status\n", &[]);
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
        return send_simple(state, ctx, 400, "text/plain; charset=utf-8", body.as_bytes(), &[]);
    }

    // 3. Validate Set-Cookie
    let cookie_host = request_cookie_host(ctx.host(&state.read_buf));
    for (k, v) in &pairs {
        if k.eq_ignore_ascii_case("set-cookie")
            && let Some(err) = set_cookie_error(v, &cookie_host)
        {
            return send_error_json(state, ctx, 400, &err);
        }
    }

    // 4. Filter reserved headers, validate RFC 9110 header names & values against CRLF/control injection, and normalize Content-Type spelling
    let mut custom_ct: Option<String> = None;
    let mut extra_headers: Vec<(String, String)> = Vec::new();
    for (k, v) in &pairs {
        if caller_may_not_set(k) {
            continue;
        }
        if !is_valid_header_name(k) {
            return send_simple(state, ctx, 400, "text/plain; charset=utf-8", b"invalid header name\n", &[]);
        }
        if contains_header_ctl(v) {
            return send_simple(state, ctx, 400, "text/plain; charset=utf-8", b"invalid header value\n", &[]);
        }
        if k.eq_ignore_ascii_case("content-type") {
            custom_ct = Some(v.clone());
        } else {
            extra_headers.push((k.clone(), v.clone()));
        }
    }

    let ct = custom_ct.as_deref().unwrap_or("application/json");
    let escape = !is_inert_media_type(ct);

    // 5. Fixed-point JSON echo matching core.py lines 1021-1040 (build & sort map once; update Content-Length in place)
    let mut map: Vec<(String, Vec<String>)> = Vec::with_capacity(extra_headers.len() + 2);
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
    let mut content_len_guess = 60usize;
    let mut cl_str = StackStr::<24>::new();
    let _ = std::fmt::write(&mut cl_str, format_args!("{content_len_guess}"));
    upsert_kv_exact(&mut map, "Content-Length", cl_str.as_str());
    map.sort_by(|a, b| a.0.cmp(&b.0));
    let cl_idx = map.iter().position(|(k, _)| k == "Content-Length");

    for _ in 0..4 {
        state.json_buf.clear();
        write_kv_map(&mut state.json_buf, &map, 0);
        state.json_buf.push(b'\n');
        if state.json_buf.len() == content_len_guess {
            break;
        }
        content_len_guess = state.json_buf.len();
        if let Some(idx) = cl_idx {
            map[idx].1[0].clear();
            let _ = std::fmt::write(&mut map[idx].1[0], format_args!("{content_len_guess}"));
        }
    }

    let extra_refs: Vec<(&str, &str)> = extra_headers.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
    let status = custom_status.unwrap_or(200);
    let body_len = state.json_buf.len();
    write_response_head(state, ctx, status, ct, Some(body_len), &extra_refs);
    if !ctx.is_head && !status_forbids_body(status) && body_len > 0 {
        state.resp_body = RespBody::JsonBuf;
    }
    DispatchAction::Respond { keep_alive: ctx.keep_alive }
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

fn handle_basic_auth(state: &mut ConnState, ctx: &ReqCtx<'_>, raw_user_range: (usize, usize), raw_passwd_range: (usize, usize), hidden: bool) -> DispatchAction {
    let authed = {
        let raw_user = slice_utf8(&state.read_buf, raw_user_range);
        let raw_passwd = slice_utf8(&state.read_buf, raw_passwd_range);
        let user = percent_decode_cow(raw_user, false);
        let passwd = percent_decode_cow(raw_passwd, false);
        let ok = state.req.get_header(&state.read_buf, b"Authorization").is_some_and(|auth_val| {
            if let Ok(Credentials::Basic(b64)) = parse_authorization(auth_val) {
                let mut dec = [0u8; 512];
                if let Ok(pair) = decode_basic_into(b64, &mut dec) {
                    return pair.user_id == user.as_bytes() && pair.password == passwd.as_bytes();
                }
            }
            false
        });
        if ok {
            state.json_buf.clear();
            state.json_buf.extend_from_slice(b"{\n  \"authenticated\": true,\n  \"user\": ");
            write_json_str(&mut state.json_buf, &user);
            state.json_buf.extend_from_slice(b"\n}\n");
        }
        ok
    };

    if authed {
        send_json_buf(state, ctx, 200, &[])
    } else if hidden {
        send_simple(state, ctx, 404, "text/html; charset=utf-8", b"", &[])
    } else {
        send_simple(state, ctx, 401, "text/html; charset=utf-8", b"", &[("WWW-Authenticate", "Basic realm=\"Fake Realm\"")])
    }
}

fn handle_bearer(state: &mut ConnState, ctx: &ReqCtx<'_>) -> DispatchAction {
    if let Some(tok_bytes) = state.req.get_header(&state.read_buf, b"Authorization").and_then(|v| v.strip_prefix(b"Bearer ")) {
        state.json_buf.clear();
        state.json_buf.extend_from_slice(b"{\n  \"authenticated\": true,\n  \"token\": ");
        write_json_latin1_bytes(&mut state.json_buf, tok_bytes);
        state.json_buf.extend_from_slice(b"\n}\n");
        send_json_buf(state, ctx, 200, &[])
    } else {
        send_simple(state, ctx, 401, "text/html; charset=utf-8", b"", &[("WWW-Authenticate", "Bearer")])
    }
}

fn handle_digest_auth(state: &mut ConnState, ctx: &ReqCtx<'_>, rest_range: (usize, usize)) -> DispatchAction {
    let mut stale_stack = StackStr::<32>::new();
    let mut stale_heap: Option<String> = None;
    let parsed_path = {
        let rest = slice_utf8(&state.read_buf, rest_range);
        let mut segs = [""; 5];
        let mut seg_len = 0usize;
        for s in rest.split('/') {
            if seg_len >= 5 {
                seg_len = 6;
                break;
            }
            segs[seg_len] = s;
            seg_len += 1;
        }
        if !(3..=5).contains(&seg_len) {
            None
        } else {
            let qop_mode: Option<&'static str> = match segs[0] {
                "none" => Some(""),
                "auth" => Some("auth"),
                "auth-int" => Some("auth-int"),
                _ => None,
            };
            let user = percent_decode(segs[1], false);
            let passwd = percent_decode(segs[2], false);
            let algorithm: &'static str = if seg_len >= 4 {
                match segs[3] {
                    "SHA-256" => "SHA-256",
                    "SHA-512" => "SHA-512",
                    _ => "MD5",
                }
            } else {
                "MD5"
            };
            let stale_raw = if seg_len == 5 { segs[4] } else { "never" };
            if std::fmt::Write::write_str(&mut stale_stack, stale_raw).is_err() {
                stale_heap = Some(stale_raw.to_owned());
            }
            Some((qop_mode, user, passwd, algorithm))
        }
    };
    let Some((qop_mode, user, passwd, algorithm)) = parsed_path else {
        return send_not_found(state, ctx);
    };
    let stale_after = stale_heap.as_deref().unwrap_or(stale_stack.as_str());
    if contains_cookie_attr_forbidden(stale_after) {
        return send_error_json(state, ctx, 400, "invalid digest stale_after");
    }

    let require_cookie = query_param_first(ctx.query(&state.read_buf), "require-cookie").is_some_and(|v| matches!(v.to_ascii_lowercase().as_str(), "1" | "t" | "true"));
    let secure = is_secure_request(state);
    let has_cookie_hdr = state.req.get_header(&state.read_buf, b"Cookie").is_some();
    let req_cookies = parse_request_cookies(state);

    let auth_hdr = state.req.get_header(&state.read_buf, b"Authorization").map(<[u8]>::to_vec);
    let parsed_creds = auth_hdr.as_deref().and_then(parse_digest_credentials);
    if parsed_creds.as_ref().is_some_and(|c| contains_cookie_attr_forbidden(&c.nonce)) {
        return send_error_json(state, ctx, 400, "invalid digest nonce");
    }

    if parsed_creds.is_none() || (require_cookie && !has_cookie_hdr) {
        return send_digest_challenge(state, ctx, &DigestChallengeOpts { qop_mode, algorithm, stale: false, stale_after, last_nonce: None, secure });
    }
    if require_cookie && req_cookies.iter().find(|(k, _)| k == "fake").map(|(_, v)| v.as_str()) != Some("fake_value") {
        let fake_c = format_digest_cookie("fake", "fake_value", secure);
        state.json_buf.clear();
        state.json_buf.extend_from_slice(b"{\n  \"errors\": [\n    \"missing cookie set on challenge\"\n  ]\n}\n");
        return send_json_buf(state, ctx, 403, &[("Set-Cookie", fake_c.as_str())]);
    }

    let Some(creds) = parsed_creds else {
        return send_digest_challenge(state, ctx, &DigestChallengeOpts { qop_mode, algorithm, stale: false, stale_after, last_nonce: None, secure });
    };

    let stale_after_cookie = req_cookies.iter().find(|(k, _)| k == "stale_after").map(|(_, v)| v.as_str());
    let last_nonce_cookie = req_cookies.iter().find(|(k, _)| k == "last_nonce").map(|(_, v)| v.as_str());

    if last_nonce_cookie == Some(creds.nonce.as_str()) || stale_after_cookie == Some("0") {
        return send_digest_challenge(state, ctx, &DigestChallengeOpts { qop_mode, algorithm, stale: true, stale_after, last_nonce: Some(creds.nonce.as_str()), secure });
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
                let body_h = digest_hash_bytes(check_alg, state.request_body());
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
        return send_digest_challenge(state, ctx, &DigestChallengeOpts { qop_mode, algorithm, stale: false, stale_after, last_nonce: Some(creds.nonce.as_str()), secure });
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
        send_json_buf(state, ctx, 200, &[("Set-Cookie", fake_c.as_str()), ("Set-Cookie", sc.as_str())])
    } else {
        send_json_buf(state, ctx, 200, &[("Set-Cookie", fake_c.as_str())])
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
    let safe_v = quote_cookie_value(v);
    if secure {
        format!("{k}={safe_v}; Secure; Path=/")
    } else {
        format!("{k}={safe_v}; Path=/")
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

fn send_digest_challenge(state: &mut ConnState, ctx: &ReqCtx<'_>, opts: &DigestChallengeOpts<'_>) -> DispatchAction {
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
        send_simple(state, ctx, 401, "text/html; charset=utf-8", b"", &[("WWW-Authenticate", www.as_str()), ("Set-Cookie", stale_c.as_str()), ("Set-Cookie", ln_c.as_str()), ("Set-Cookie", fake_c.as_str())])
    } else {
        send_simple(state, ctx, 401, "text/html; charset=utf-8", b"", &[("WWW-Authenticate", www.as_str()), ("Set-Cookie", stale_c.as_str()), ("Set-Cookie", fake_c.as_str())])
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
            crate::encode_hex_lower(&h.finalize())
        }
        "SHA-512" => {
            let mut h = Sha512::new();
            h.update(data);
            crate::encode_hex_lower(&h.finalize())
        }
        _ => crate::encode_hex_lower(&md5_digest(data)),
    }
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
    let mut upsert = |ks: String, vs: String| {
        if let Some(existing) = cookies.iter_mut().find(|(ek, _)| *ek == ks) {
            existing.1 = vs;
        } else {
            cookies.push((ks, vs));
        }
    };
    for val in state.req.get_all(&state.read_buf, b"Cookie") {
        let mut parsed_any = false;
        for (k, v) in parse_cookies(val).flatten() {
            parsed_any = true;
            upsert(String::from_utf8_lossy(k).into_owned(), String::from_utf8_lossy(v).trim_matches('"').to_owned());
        }
        if !parsed_any && let Ok(s) = std::str::from_utf8(val) {
            for part in s.split(';') {
                if let Some((k, v)) = part.trim().split_once('=') {
                    upsert(k.trim().to_owned(), v.trim().trim_matches('"').to_owned());
                }
            }
        }
    }
    cookies
}

fn handle_cookies(state: &mut ConnState, ctx: &ReqCtx<'_>) -> DispatchAction {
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
    send_json_buf(state, ctx, 200, &[])
}

fn handle_cookies_mutate(state: &mut ConnState, ctx: &ReqCtx<'_>, delete: bool) -> DispatchAction {
    let pairs = parse_query_pairs(ctx.query(&state.read_buf));
    if let Some(err) = cookie_input_error(&pairs) {
        return send_error_json(state, ctx, 400, &err);
    }
    let host = request_cookie_host(ctx.host(&state.read_buf));
    if let Some(err) = cookie_domain_error(&pairs, &host) {
        return send_error_json(state, ctx, 400, &err);
    }
    let attrs = parse_cookie_attributes(&pairs, is_secure_request(state));
    // First value per key (matching Flask `dict(request.args.items())`)
    let mut seen: Vec<(&str, &str)> = Vec::new();
    for (k, v) in &pairs {
        if cookie_attribute_name(k).is_none() && !seen.iter().any(|(ek, _)| *ek == k.as_str()) {
            seen.push((k.as_str(), if delete { "" } else { v.as_str() }));
        }
    }
    let headers: Vec<String> = seen.iter().map(|(k, v)| format_set_cookie(k, v, &attrs, delete)).collect();
    let extra: Vec<(&str, &str)> = headers.iter().map(|h| ("Set-Cookie", h.as_str())).collect();
    send_redirect_html(state, ctx, 302, "/cookies", &extra)
}

fn handle_cookies_set_query(state: &mut ConnState, ctx: &ReqCtx<'_>) -> DispatchAction {
    handle_cookies_mutate(state, ctx, false)
}

fn handle_cookies_set_path(state: &mut ConnState, ctx: &ReqCtx<'_>, name_range: (usize, usize), val_range: (usize, usize)) -> DispatchAction {
    let secure = is_secure_request(state);
    let formatted = {
        let name = slice_utf8(&state.read_buf, name_range);
        let val = slice_utf8(&state.read_buf, val_range);
        let k = percent_decode_cow(name, false);
        if !is_valid_cookie_name(&k) {
            Err(format!("invalid cookie name \"{k}\""))
        } else {
            let v = percent_decode_cow(val, false);
            let attrs = CookieAttrs { domain: None, path: Some("/".to_owned()), secure, httponly: false, samesite: None };
            Ok(format_set_cookie(&k, &v, &attrs, false))
        }
    };
    match formatted {
        Ok(sc) => send_redirect_html(state, ctx, 302, "/cookies", &[("Set-Cookie", sc.as_str())]),
        Err(err) => send_error_json(state, ctx, 400, &err),
    }
}

fn handle_cookies_delete(state: &mut ConnState, ctx: &ReqCtx<'_>) -> DispatchAction {
    handle_cookies_mutate(state, ctx, true)
}

// ---------- Redirect Handlers ----------

#[derive(Clone, Copy)]
enum RedirectKind {
    Default,
    Relative,
    Absolute,
}

fn handle_redirect(state: &mut ConnState, ctx: &ReqCtx<'_>, n: usize, kind: RedirectKind) -> DispatchAction {
    if n == 0 {
        return send_internal_error(state, ctx);
    }
    let use_absolute = match kind {
        RedirectKind::Absolute => true,
        RedirectKind::Relative => false,
        RedirectKind::Default => query_param_first(ctx.query(&state.read_buf), "absolute").is_some_and(|v| v.eq_ignore_ascii_case("true")),
    };
    if !use_absolute {
        let mut loc_buf = StackStr::<48>::new();
        let loc = if n <= 1 {
            "/get"
        } else {
            let _ = std::fmt::write(&mut loc_buf, format_args!("/relative-redirect/{}", n - 1));
            loc_buf.as_str()
        };
        return match kind {
            RedirectKind::Relative => send_simple(state, ctx, 302, "text/html; charset=utf-8", b"", &[("Location", loc)]),
            RedirectKind::Default | RedirectKind::Absolute => send_redirect_html(state, ctx, 302, loc, &[]),
        };
    }
    let host = ctx.host(&state.read_buf);
    let scheme = ctx.resolved_scheme(&state.read_buf[..ctx.head_len]);
    let loc = if n <= 1 { format!("{scheme}://{host}/get") } else { format!("{scheme}://{host}/absolute-redirect/{}", n - 1) };
    send_redirect_html(state, ctx, 302, &loc, &[])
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
        if let Ok(body_str) = std::str::from_utf8(state.request_body()) {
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
        parse_multipart_body(state.request_body(), boundary, &mut form, &mut files);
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

fn handle_redirect_to(state: &mut ConnState, ctx: &ReqCtx<'_>) -> DispatchAction {
    let target = redirect_to_arg(state, ctx, "url");
    if target.is_empty() {
        return send_error_json(state, ctx, 400, "missing required query parameter: url");
    }
    if let Some(reason) = unsafe_redirect_target(&target) {
        let msg = format!("Forbidden redirect target: {reason}\n");
        return send_simple(state, ctx, 403, "text/plain; charset=utf-8", msg.as_bytes(), &[]);
    }
    if !redirect_allowed(&target) {
        return send_simple(state, ctx, 403, "text/plain; charset=utf-8", b"", &[]);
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
            Err(err) => return send_error_json(state, ctx, 400, &format!("invalid status code: {err}")),
        }
    }
    let encoded_loc = encode_location_uri(&target);
    send_simple(state, ctx, status, "text/html; charset=utf-8", b"", &[("Location", encoded_loc.as_str())])
}

// ---------- Image Content Negotiation ----------

fn handle_image_negotiate(state: &mut ConnState, ctx: &ReqCtx<'_>) -> DispatchAction {
    let status = match query_param_first(ctx.query(&state.read_buf), "status") {
        Some(val) => match servable_status(&val) {
            Some(s) => s,
            None => return send_simple(state, ctx, 400, "text/plain; charset=utf-8", STATUS_REFUSAL.as_bytes(), &[]),
        },
        None => 200,
    };
    let accept_opt = state.req.get_header(&state.read_buf, b"Accept").and_then(|b| std::str::from_utf8(b).ok()).map(str::to_ascii_lowercase);
    let Some(accept) = accept_opt else {
        return send_static(state, ctx, status, "image/png", assets::IMAGE_PNG, &[]);
    };
    if accept.contains("image/webp") {
        send_static(state, ctx, status, "image/webp", assets::IMAGE_WEBP, &[])
    } else if accept.contains("image/svg+xml") {
        send_static(state, ctx, status, "image/svg+xml", assets::IMAGE_SVG, &[])
    } else if accept.contains("image/jpeg") {
        send_static(state, ctx, status, "image/jpeg", assets::IMAGE_JPEG, &[])
    } else if accept.contains("image/png") || accept.contains("image/*") || accepts_any_type(&accept) {
        send_static(state, ctx, status, "image/png", assets::IMAGE_PNG, &[])
    } else {
        send_static(state, ctx, 406, "application/json", assets::NOT_ACCEPTABLE_JSON, &[])
    }
}

// ---------- Response Writing Helpers ----------

/// Returns `true` for HTTP status codes that MUST NOT carry a message body (RFC 9110 §15).
#[inline]
fn status_forbids_body(status: u16) -> bool {
    (100..=199).contains(&status) || status == 204 || status == 304
}

fn send_error_json(state: &mut ConnState, ctx: &ReqCtx<'_>, status: u16, detail: &str) -> DispatchAction {
    state.json_buf.clear();
    let _ = write!(state.json_buf, "{{\n  \"status_code\": {status},\n  \"error\": ");
    write_json_str(&mut state.json_buf, status_phrase(status));
    state.json_buf.extend_from_slice(b",\n  \"detail\": ");
    write_json_str(&mut state.json_buf, detail);
    state.json_buf.extend_from_slice(b"\n}\n");
    send_json_buf(state, ctx, status, &[])
}

fn send_json_buf(state: &mut ConnState, ctx: &ReqCtx<'_>, status: u16, extra: &[(&str, &str)]) -> DispatchAction {
    let body_len = state.json_buf.len();
    write_response_head(state, ctx, status, "application/json", Some(body_len), extra);
    if !ctx.is_head && !status_forbids_body(status) && body_len > 0 {
        state.resp_body = RespBody::JsonBuf;
    }
    DispatchAction::Respond { keep_alive: ctx.keep_alive }
}

fn send_static(state: &mut ConnState, ctx: &ReqCtx<'_>, status: u16, content_type: &str, body: &'static [u8], extra: &[(&str, &str)]) -> DispatchAction {
    write_response_head(state, ctx, status, content_type, Some(body.len()), extra);
    if !ctx.is_head && !status_forbids_body(status) && !body.is_empty() {
        state.resp_body = RespBody::Static(body);
    }
    DispatchAction::Respond { keep_alive: ctx.keep_alive }
}

fn send_simple(state: &mut ConnState, ctx: &ReqCtx<'_>, status: u16, content_type: &str, body: &[u8], extra: &[(&str, &str)]) -> DispatchAction {
    write_response_head(state, ctx, status, content_type, Some(body.len()), extra);
    if !ctx.is_head && !status_forbids_body(status) {
        append_resp_body(&mut state.resp_buf, body);
    }
    DispatchAction::Respond { keep_alive: ctx.keep_alive }
}

fn send_no_body(state: &mut ConnState, ctx: &ReqCtx<'_>, status: u16, extra: &[(&str, &str)]) -> DispatchAction {
    write_response_head(state, ctx, status, "", None, extra);
    DispatchAction::Respond { keep_alive: ctx.keep_alive }
}

fn send_redirect_html(state: &mut ConnState, ctx: &ReqCtx<'_>, status: u16, location: &str, extra: &[(&str, &str)]) -> DispatchAction {
    let escaped = escape_html(location);
    let body = format!(
        concat!(
            "<!doctype html>\n<html lang=en>\n<title>Redirecting...</title>\n",
            "<h1>Redirecting...</h1>\n",
            "<p>You should be redirected automatically to the target URL: <a href=\"{escaped}\">{escaped}</a>. If not, click the link.\n"
        ),
        escaped = escaped
    );
    let mut all_extra: Vec<(&str, &str)> = Vec::with_capacity(extra.len() + 1);
    all_extra.push(("Location", location));
    all_extra.extend_from_slice(extra);
    send_simple(state, ctx, status, "text/html; charset=utf-8", body.as_bytes(), &all_extra)
}

fn send_not_found(state: &mut ConnState, ctx: &ReqCtx<'_>) -> DispatchAction {
    send_static(state, ctx, 404, "text/html; charset=utf-8", assets::NOT_FOUND_HTML, &[])
}

fn send_method_not_allowed(state: &mut ConnState, ctx: &ReqCtx<'_>, allow: &str) -> DispatchAction {
    send_static(state, ctx, 405, "text/html; charset=utf-8", assets::METHOD_NOT_ALLOWED_HTML, &[("Allow", allow)])
}

fn send_internal_error(state: &mut ConnState, ctx: &ReqCtx<'_>) -> DispatchAction {
    send_static(state, ctx, 500, "text/html; charset=utf-8", assets::INTERNAL_SERVER_ERROR_HTML, &[])
}

#[inline]
fn push_usize_dec(out: &mut Vec<u8>, mut v: usize) {
    let mut buf = [0u8; 20];
    let mut i = buf.len();
    loop {
        i -= 1;
        buf[i] = b'0' + (v % 10) as u8;
        v /= 10;
        if v == 0 {
            break;
        }
    }
    out.extend_from_slice(&buf[i..]);
}

fn write_response_head(state: &mut ConnState, ctx: &ReqCtx<'_>, status: u16, content_type: &str, content_length: Option<usize>, extra: &[(&str, &str)]) {
    let date = cached_http_date();
    let raw = &state.read_buf[..ctx.head_len];
    let origin_bytes: &[u8] = ctx.origin_hdr(raw).map_or(b"*", str::as_bytes);
    let is_options = ctx.method(raw) == "OPTIONS";
    let acrh_range = if is_options {
        state.req.headers_slice().iter().find(|h| h.name.get(raw).is_some_and(|n| n.eq_ignore_ascii_case(b"Access-Control-Request-Headers"))).map(|h| (h.value.off as usize, (h.value.off + h.value.len) as usize))
    } else {
        None
    };
    let suppress_cl = (100..=199).contains(&status) || status == 204;
    let suppress_te = status_forbids_body(status);
    state.resp_body = RespBody::Inline;
    let out = &mut state.resp_buf;
    out.clear();
    let reason = status_reason(status);
    out.extend_from_slice(b"HTTP/1.1 ");
    push_usize_dec(out, usize::from(status));
    out.push(b' ');
    out.extend_from_slice(reason.as_bytes());
    out.extend_from_slice(b"\r\nServer: mh-httpbin\r\nDate: ");
    out.extend_from_slice(&date);
    out.extend_from_slice(b"\r\n");
    if !content_type.is_empty() {
        out.extend_from_slice(b"Content-Type: ");
        out.extend_from_slice(content_type.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    if !suppress_cl && let Some(cl) = content_length {
        out.extend_from_slice(b"Content-Length: ");
        push_usize_dec(out, cl);
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(if ctx.keep_alive { b"Connection: keep-alive\r\n" } else { b"Connection: close\r\n" });
    out.extend_from_slice(b"Access-Control-Allow-Origin: ");
    out.extend_from_slice(origin_bytes);
    out.extend_from_slice(b"\r\nAccess-Control-Allow-Credentials: true\r\nAccess-Control-Expose-Headers: WWW-Authenticate\r\nX-Content-Type-Options: nosniff\r\n");
    if is_options {
        out.extend_from_slice(b"Access-Control-Allow-Methods: GET, POST, PUT, DELETE, PATCH, OPTIONS\r\nAccess-Control-Max-Age: 3600\r\n");
        if let Some((s, e)) = acrh_range {
            out.extend_from_slice(b"Access-Control-Allow-Headers: ");
            out.extend_from_slice(&raw[s..e]);
            out.extend_from_slice(b"\r\n");
        }
    }
    for &(k, v) in extra {
        if suppress_te && k.eq_ignore_ascii_case("Transfer-Encoding") {
            continue;
        }
        for &b in k.as_bytes() {
            if !matches!(b, b'\r' | b'\n' | 0) {
                out.push(b);
            }
        }
        out.extend_from_slice(b": ");
        for ch in v.chars() {
            if matches!(ch, '\r' | '\n' | '\0') {
                continue;
            }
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
fn append_resp_body(resp_buf: &mut Vec<u8>, body: &[u8]) {
    if body.is_empty() {
        return;
    }
    let needed = resp_buf.len().saturating_add(body.len());
    if needed > resp_buf.capacity() && needed > MAX_IDLE_BUF_CAP {
        let mut large = take_large_buf(needed);
        large.extend_from_slice(resp_buf);
        large.extend_from_slice(body);
        let old = std::mem::replace(resp_buf, large);
        return_large_buf(old);
    } else {
        resp_buf.extend_from_slice(body);
    }
}

fn status_reason(code: u16) -> &'static str {
    if code == 418 {
        "I'M A TEAPOT"
    } else {
        canonical_reason(code)
    }
}

// ---------- Header, URL, Query, Multipart & Base64 Utilities ----------

#[inline]
fn resolve_scheme<'a>(req: &RequestN<64>, raw: &'a [u8]) -> &'a str {
    if let Some(proto) = req.get_header(raw, b"X-Forwarded-Proto").and_then(|b| std::str::from_utf8(b).ok()).filter(|s| is_valid_uri_scheme(s)) {
        return proto;
    }
    if let Some(proto) = req.get_header(raw, b"X-Forwarded-Protocol").and_then(|b| std::str::from_utf8(b).ok()).filter(|s| is_valid_uri_scheme(s)) {
        return proto;
    }
    if req.get_header(raw, b"X-Forwarded-Ssl").is_some_and(|v| v == b"on") {
        return "https";
    }
    "http"
}

#[inline]
fn is_secure_request(state: &ConnState) -> bool {
    resolve_scheme(&state.req, &state.read_buf) == "https"
}

/// Streams the full request URL as a JSON string directly into `out` with zero heap allocation
/// on the common ASCII / non-percent-encoded path.
#[inline]
fn write_url_json(out: &mut Vec<u8>, raw: &[u8], ctx: &ReqCtx<'_>) {
    let scheme = ctx.resolved_scheme(raw);
    let host = ctx.host(raw);
    let path_iri = uri_to_iri_part_cow(ctx.path(raw), false);
    let query = ctx.query(raw);
    out.push(b'"');
    write_json_str_inner(out, scheme);
    out.extend_from_slice(b"://");
    write_json_str_inner(out, host);
    write_json_str_inner(out, &path_iri);
    if !query.is_empty() {
        out.push(b'?');
        let query_iri = uri_to_iri_part_cow(query, true);
        write_json_str_inner(out, &query_iri);
    }
    out.push(b'"');
}

/// Collects request headers with Werkzeug/Flask title-casing, O(H) open-addressed deduplication
/// (joining duplicates with `","`), filtering `ENV_HEADERS` unless `show_env` is present, and
/// streaming directly to `out` with zero per-header heap allocations.
fn write_collected_headers_json(out: &mut Vec<u8>, req: &RequestN<64>, raw: &[u8], query: &str, sort: bool, depth: Option<usize>) {
    let show_env = has_query_key(query, "show_env");

    HEADER_ECHO_SCRATCH.with(|cell| {
        let mut sc = cell.borrow_mut();
        sc.reset();
        let HeaderEchoScratch { names, entries, val_nodes, table, used_slots, order } = &mut *sc;
        for h in req.headers_slice() {
            if entries.len() >= 64 || val_nodes.len() >= 64 {
                break;
            }
            let Some(name_b) = h.name.get(raw) else {
                continue;
            };
            if !show_env && is_env_header_bytes(name_b) {
                continue;
            }
            let name_start = names.len();
            let mut hash = 0xcbf2_9ce4_8422_2325u64;
            let mut cap_next = true;
            for &b in name_b {
                let c = if cap_next { b.to_ascii_uppercase() } else { b.to_ascii_lowercase() };
                names.push(c);
                hash ^= u64::from(c);
                hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
                cap_next = b == b'-';
            }
            let name_end = names.len();

            let val_start = h.value.off;
            let val_end = h.value.off + h.value.len;
            let node_idx = val_nodes.len() as u8;
            val_nodes.push(ValNode { start: val_start, end: val_end, next: HEADER_NONE_IDX });

            let mut slot = (hash as usize) & HEADER_TABLE_MASK;
            loop {
                let cur = table[slot];
                if cur == HEADER_NONE_IDX {
                    let entry_idx = entries.len() as u8;
                    entries.push(HeaderEntry { name_start: name_start as u32, name_end: name_end as u32, first_val: node_idx, last_val: node_idx });
                    table[slot] = entry_idx;
                    used_slots.push(slot as u8);
                    break;
                }
                let e = &mut entries[cur as usize];
                if names[e.name_start as usize..e.name_end as usize] == names[name_start..name_end] {
                    names.truncate(name_start);
                    val_nodes[e.last_val as usize].next = node_idx;
                    e.last_val = node_idx;
                    break;
                }
                slot = (slot + 1) & HEADER_TABLE_MASK;
            }
        }

        if entries.is_empty() {
            out.extend_from_slice(b"{}");
            return;
        }

        for i in 0..entries.len() {
            order.push(i as u8);
        }
        if sort {
            order.sort_by(|&a, &b| {
                let ea = entries[a as usize];
                let eb = entries[b as usize];
                names[ea.name_start as usize..ea.name_end as usize].cmp(&names[eb.name_start as usize..eb.name_end as usize])
            });
        }

        let inner = depth.map(|d| d + 1);
        out.push(b'{');
        for (idx, &entry_idx) in order.iter().enumerate() {
            write_entry_sep(out, idx, inner);
            let e = entries[entry_idx as usize];
            write_json_latin1_bytes(out, &names[e.name_start as usize..e.name_end as usize]);
            out.extend_from_slice(b": \"");
            let mut node_idx = e.first_val;
            let mut first = true;
            while node_idx != HEADER_NONE_IDX {
                if !first {
                    out.push(b',');
                }
                first = false;
                let vn = val_nodes[node_idx as usize];
                write_json_latin1_inner(out, &raw[vn.start as usize..vn.end as usize]);
                node_idx = vn.next;
            }
            out.push(b'"');
        }
        if let Some(d) = depth {
            write_nl_indent(out, d);
        }
        out.push(b'}');
    });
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

const INLINE_QUERY_PAIRS: usize = 16;

/// Stable zero-allocation insertion sort by key for small query-parameter slices.
#[inline]
fn stable_sort_query_pairs(pairs: &mut [(Cow<'_, str>, Cow<'_, str>)]) {
    for i in 1..pairs.len() {
        let mut j = i;
        while j > 0 && pairs[j - 1].0 > pairs[j].0 {
            pairs.swap(j - 1, j);
            j -= 1;
        }
    }
}

/// Writes a sorted slice of `(key, val)` query pairs as Python-compatible JSON.
fn write_sorted_query_pairs_json(out: &mut Vec<u8>, pairs: &[(Cow<'_, str>, Cow<'_, str>)], depth: Option<usize>) {
    if pairs.is_empty() {
        out.extend_from_slice(b"{}");
        return;
    }
    let inner = depth.map(|d| d + 1);
    let arr_inner = depth.map(|d| d + 2);
    out.push(b'{');
    let mut i = 0usize;
    let mut key_idx = 0usize;
    while i < pairs.len() {
        let mut end = i + 1;
        while end < pairs.len() && pairs[end].0 == pairs[i].0 {
            end += 1;
        }
        write_entry_sep(out, key_idx, inner);
        write_json_str(out, &pairs[i].0);
        out.extend_from_slice(b": ");
        if end - i == 1 {
            write_json_str(out, &pairs[i].1);
        } else {
            out.push(b'[');
            for (vi, (_, v)) in pairs[i..end].iter().enumerate() {
                write_entry_sep(out, vi, arr_inner);
                write_json_str(out, v);
            }
            if let Some(d) = inner {
                write_nl_indent(out, d);
            }
            out.push(b']');
        }
        key_idx += 1;
        i = end;
    }
    if let Some(d) = depth {
        write_nl_indent(out, d);
    }
    out.push(b'}');
}

/// Formats query parameters directly into `out` as sorted Python-compatible JSON
/// (`single -> "val"`, `multiple -> ["v1", "v2"]`, `empty -> {}`) with zero heap allocation
/// for empty, single-parameter, or up to 16 unencoded query parameters.
fn write_query_args_json(out: &mut Vec<u8>, query: &str, depth: Option<usize>) {
    if query.is_empty() {
        out.extend_from_slice(b"{}");
        return;
    }
    if !query.contains('&') {
        let (k_raw, v_raw) = query.split_once('=').unwrap_or((query, ""));
        let k = percent_decode_cow(k_raw, true);
        let v = percent_decode_cow(v_raw, true);
        let inner = depth.map(|d| d + 1);
        out.push(b'{');
        write_entry_sep(out, 0, inner);
        write_json_str(out, &k);
        out.extend_from_slice(b": ");
        write_json_str(out, &v);
        if let Some(d) = depth {
            write_nl_indent(out, d);
        }
        out.push(b'}');
        return;
    }
    let mut stack: [(Cow<'_, str>, Cow<'_, str>); INLINE_QUERY_PAIRS] = [const { (Cow::Borrowed(""), Cow::Borrowed("")) }; INLINE_QUERY_PAIRS];
    let mut len = 0usize;
    let mut spilled: Option<Vec<(Cow<'_, str>, Cow<'_, str>)>> = None;
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k_raw, v_raw) = pair.split_once('=').unwrap_or((pair, ""));
        let decoded = (percent_decode_cow(k_raw, true), percent_decode_cow(v_raw, true));
        if let Some(ref mut vec) = spilled {
            vec.push(decoded);
        } else if len < INLINE_QUERY_PAIRS {
            stack[len] = decoded;
            len += 1;
        } else {
            let mut vec = Vec::with_capacity(INLINE_QUERY_PAIRS * 2);
            for slot in &mut stack {
                vec.push(std::mem::replace(slot, (Cow::Borrowed(""), Cow::Borrowed(""))));
            }
            vec.push(decoded);
            spilled = Some(vec);
        }
    }
    if let Some(mut pairs) = spilled {
        // `slice::sort_by` is stable, preserving duplicate value order per key.
        pairs.sort_by(|a, b| a.0.cmp(&b.0));
        write_sorted_query_pairs_json(out, &pairs, depth);
    } else {
        let pairs = &mut stack[..len];
        stable_sort_query_pairs(pairs);
        write_sorted_query_pairs_json(out, pairs, depth);
    }
}

#[inline]
fn iter_raw_query_pairs(query: &str) -> impl Iterator<Item = (&str, &str)> {
    query.split('&').filter(|p| !p.is_empty()).map(|p| p.split_once('=').unwrap_or((p, "")))
}

fn parse_query_pairs(query: &str) -> Vec<(String, String)> {
    iter_raw_query_pairs(query).map(|(k, v)| (percent_decode(k, true), percent_decode(v, true))).collect()
}

fn parse_query_params(query: &str) -> Vec<(String, Vec<String>)> {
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

#[inline]
fn has_query_key(query: &str, name: &str) -> bool {
    iter_raw_query_pairs(query).any(|(k, _)| percent_decode_cow(k, true) == name)
}

#[inline]
fn query_param_first<'a>(query: &'a str, name: &str) -> Option<Cow<'a, str>> {
    iter_raw_query_pairs(query).find(|(k, _)| percent_decode_cow(k, true) == name).map(|(_, v)| percent_decode_cow(v, true))
}

#[inline]
fn query_param_first_ci<'a>(query: &'a str, name: &str) -> Option<Cow<'a, str>> {
    iter_raw_query_pairs(query).find(|(k, _)| percent_decode_cow(k, true).eq_ignore_ascii_case(name)).map(|(_, v)| percent_decode_cow(v, true))
}

#[inline]
fn percent_decode_cow(input: &str, plus_as_space: bool) -> Cow<'_, str> {
    let bytes = input.as_bytes();
    if !bytes.contains(&b'%') && (!plus_as_space || !bytes.contains(&b'+')) {
        return Cow::Borrowed(input);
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
                if let (Some(hi), Some(lo)) = (crate::hex_nibble(bytes[i + 1]), crate::hex_nibble(bytes[i + 2])) {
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
    Cow::Owned(String::from_utf8_lossy(&out).into_owned())
}

fn percent_decode(input: &str, plus_as_space: bool) -> String {
    percent_decode_cow(input, plus_as_space).into_owned()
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

/// Encodes `src` directly into `out` as standard Base64 using `marbhttp_header_secure::base64`
/// with zero intermediate heap allocation or extra copy.
fn write_base64_bytes(src: &[u8], out: &mut Vec<u8>) {
    if src.is_empty() {
        return;
    }
    let enc_len = src.len().div_ceil(3) * 4;
    out.reserve(enc_len);
    let mut stack = [0u8; 4096];
    for chunk in src.chunks(3072) {
        let n = mh_base64::encode_standard(chunk, &mut stack);
        out.extend_from_slice(&stack[..n]);
    }
}

fn encode_base64_into(src: &[u8], out: &mut String) {
    if src.is_empty() {
        return;
    }
    // SAFETY: `mh_base64::encode_standard` writes strictly ASCII Base64 bytes (`A-Za-z0-9+/=`),
    // preserving `String`'s UTF-8 invariant.
    write_base64_bytes(src, unsafe { out.as_mut_vec() });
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
    let pad = mh_base64::pad_len(&norm)?;
    let len = norm.len();
    if pad > 0 {
        let idx = len - pad - 1;
        let (v, e) = mh_base64::ct_val(norm[idx]);
        if e != 0 {
            return None;
        }
        let mask = if pad == 2 { !0x0F } else { !0x03 };
        norm[idx] = mh_base64::ct_enc(v & mask);
    }
    let mut out = vec![0u8; (len / 4) * 3];
    let (n, bad) = mh_base64::decode_standard_ct(&norm, &mut out)?;
    if bad != 0 {
        return None;
    }
    out.truncate(n);
    Some(out)
}
