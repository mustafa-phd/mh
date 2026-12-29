#![forbid(unsafe_code)]
//! Zero-dependency, `#![no_std]`-compatible, `#![forbid(unsafe_code)]` RFC 9111 HTTP Cache Policy
//! decision engine.
//!
//! Built directly on [`crate::cond`] (`CacheControl`, `EntityTag`, `HttpDate`, `Vary`, `parse_age`)
//! and [`crate::classify_known_header`] with single-pass header scanning and bounded O(1) limits.
//!
//! Core policy evaluation ([`CacheOptions`], [`CacheRequest`], [`CacheResponse`],
//! [`CachePolicyMeta`], [`RevalidationHeaders`], [`calculate_age`],
//! [`calculate_freshness_lifetime`], [`vary_matches`]) works in pure `#![no_std]` without `alloc`.
//! With the `alloc` (or default `std`) feature enabled, `CachePolicy` and `RevalidationResult`
//! provide the complete owned decision engine with `Vary` target matching and `304 Not Modified`
//! header merging.
//!
//! ```
//! use marbhttp_header::cache::{
//!     CacheOptions, CachePolicyMeta, CacheRequest, CacheResponse, vary_matches,
//! };
//!
//! let req = CacheRequest::new(
//!     b"GET",
//!     b"/assets/app.js",
//!     &[(b"Accept-Encoding", b"gzip, br")],
//! );
//! let resp = CacheResponse::new(
//!     200,
//!     &[
//!         (b"Date", b"Wed, 21 Oct 2015 07:28:00 GMT"),
//!         (b"Cache-Control", b"public, max-age=3600"),
//!         (b"Vary", b"Accept-Encoding"),
//!     ],
//! );
//! let t0 = 1_445_412_480;
//! let meta = CachePolicyMeta::evaluate(&req, &resp, CacheOptions::shared(), t0, t0);
//! assert!(meta.is_storable());
//! assert_eq!(meta.freshness_lifetime(), 3600);
//! assert_eq!(meta.time_to_live(t0 + 600), 3000);
//! assert!(!meta.stale(t0 + 600));
//! assert!(vary_matches(
//!     &[b"Accept-Encoding"],
//!     req.headers,
//!     &[(b"accept-encoding", b"  gzip,   br ")],
//! ));
//! ```

#[cfg(feature = "alloc")]
use alloc::vec::Vec;

use crate::cond::{parse_age, parse_cache_control, parse_etag, parse_http_date, parse_vary, CacheControl, HttpDate, Vary};
use crate::{classify_known_header, KnownHeader, StatusCode, TokenListIter};
use marbhttp_header_secure::trim_ows;

/// Maximum number of distinct `Vary` header field-names tracked per response.
///
/// Responses declaring more than this many distinct `Vary` fields fail closed (treated as
/// non-matching) to prevent quadratic matching or unbounded memory use.
pub const MAX_VARY_FIELDS: usize = 16;

/// Default maximum total bytes stored inside an owned cache policy buffer (16 KiB).
pub const DEFAULT_MAX_STORED_BYTES: usize = 16 * 1024;

/// Default RFC 9111 §4.2.2 heuristic freshness percentage (`10%` of `Date - Last-Modified`).
pub const DEFAULT_HEURISTIC_PERCENT: u8 = 10;

/// Default cap for heuristic freshness lifetime in seconds (24 hours).
pub const DEFAULT_HEURISTIC_MAX_AGE: u64 = 86_400;

/// Configuration options for RFC 9111 cache policy evaluation.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct CacheOptions {
    /// Whether this cache is a shared cache (`true`, e.g. CDN/proxy) or private cache (`false`, e.g. browser).
    pub shared: bool,
    /// Percentage (`0..=100`) of `(Date - Last-Modified)` used for RFC 9111 §4.2.2 heuristic freshness.
    pub heuristic_percent: u8,
    /// Upper bound in seconds for heuristic freshness lifetime.
    pub heuristic_max_age: u64,
    /// Maximum total bytes stored in an owned cache policy buffer before failing closed.
    pub max_stored_bytes: usize,
}

impl Default for CacheOptions {
    #[inline]
    fn default() -> Self {
        Self::shared()
    }
}

impl CacheOptions {
    /// Creates default options for a shared HTTP cache (RFC 9111 §3).
    #[inline]
    pub const fn new() -> Self {
        Self::shared()
    }

    /// Creates options for a shared HTTP cache (`shared = true`).
    #[inline]
    pub const fn shared() -> Self {
        Self { shared: true, heuristic_percent: DEFAULT_HEURISTIC_PERCENT, heuristic_max_age: DEFAULT_HEURISTIC_MAX_AGE, max_stored_bytes: DEFAULT_MAX_STORED_BYTES }
    }

    /// Creates options for a private HTTP cache (`shared = false`).
    #[inline]
    pub const fn private() -> Self {
        Self { shared: false, heuristic_percent: DEFAULT_HEURISTIC_PERCENT, heuristic_max_age: DEFAULT_HEURISTIC_MAX_AGE, max_stored_bytes: DEFAULT_MAX_STORED_BYTES }
    }

    /// Sets whether the cache is shared (`true`) or private (`false`).
    #[inline]
    pub const fn with_shared(mut self, shared: bool) -> Self {
        self.shared = shared;
        self
    }

    /// Sets the RFC 9111 §4.2.2 heuristic freshness percentage (`0..=100`, clamped at `100`).
    #[inline]
    pub const fn with_heuristic_percent(mut self, percent: u8) -> Self {
        self.heuristic_percent = if percent > 100 { 100 } else { percent };
        self
    }

    /// Sets the maximum heuristic freshness lifetime in seconds.
    #[inline]
    pub const fn with_heuristic_max_age(mut self, max_age: u64) -> Self {
        self.heuristic_max_age = max_age;
        self
    }

    /// Sets the maximum total bytes retained in an owned cache policy buffer.
    #[inline]
    pub const fn with_max_stored_bytes(mut self, max_bytes: usize) -> Self {
        self.max_stored_bytes = max_bytes;
        self
    }
}

/// Borrowed HTTP request view supplied to cache policy evaluation and matching.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct CacheRequest<'a> {
    /// Case-sensitive HTTP request method token (e.g. `b"GET"`, `b"HEAD"`).
    pub method: &'a [u8],
    /// Effective request target / URI bytes (e.g. `b"/items?page=1"`).
    pub uri: &'a [u8],
    /// Slice of `(header_name, header_value)` pairs.
    pub headers: &'a [(&'a [u8], &'a [u8])],
}

impl<'a> CacheRequest<'a> {
    /// Creates a new borrowed [`CacheRequest`].
    #[inline]
    pub const fn new(method: &'a [u8], uri: &'a [u8], headers: &'a [(&'a [u8], &'a [u8])]) -> Self {
        Self { method, uri, headers }
    }
}

/// Borrowed HTTP response view supplied to cache policy evaluation and revalidation.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct CacheResponse<'a> {
    /// Three-digit HTTP response status code (e.g. `200`, `304`, `404`).
    pub status: u16,
    /// Slice of `(header_name, header_value)` pairs.
    pub headers: &'a [(&'a [u8], &'a [u8])],
}

impl<'a> CacheResponse<'a> {
    /// Creates a new borrowed [`CacheResponse`].
    #[inline]
    pub const fn new(status: u16, headers: &'a [(&'a [u8], &'a [u8])]) -> Self {
        Self { status, headers }
    }
}

/// Zero-allocation conditional request headers generated for RFC 9111 §4.3 revalidation.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct RevalidationHeaders<'a> {
    if_none_match: Option<&'a [u8]>,
    if_modified_since: Option<[u8; 29]>,
}

impl<'a> RevalidationHeaders<'a> {
    /// Returns the `If-None-Match` header value derived from the stored `ETag`, if any.
    #[inline]
    pub const fn if_none_match(&self) -> Option<&'a [u8]> {
        self.if_none_match
    }

    /// Returns the `If-Modified-Since` IMF-fixdate value derived from stored `Last-Modified`
    /// (or fallback `Date`), if any.
    #[inline]
    pub fn if_modified_since(&self) -> Option<&[u8]> {
        self.if_modified_since.as_ref().map(|b| b.as_slice())
    }

    /// Returns the `If-Modified-Since` header value as an ASCII `&str`, if any.
    #[inline]
    pub fn if_modified_since_str(&self) -> Option<&str> {
        self.if_modified_since.as_ref().and_then(|b| core::str::from_utf8(b).ok())
    }

    /// Returns `true` if neither `If-None-Match` nor `If-Modified-Since` could be produced.
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.if_none_match.is_none() && self.if_modified_since.is_none()
    }
}

/// Returns `true` if `status` is heuristically cacheable per RFC 9110 §15.1 / RFC 9111 §3
/// (`200`, `203`, `204`, `206`, `300`, `301`, `308`, `404`, `405`, `410`, `414`, `501`).
#[inline]
pub const fn is_heuristically_cacheable_status(status: u16) -> bool {
    matches!(status, 200 | 203 | 204 | 206 | 300 | 301 | 308 | 404 | 405 | 410 | 414 | 501)
}

/// Returns `true` if `status` is an understood cacheable-eligible HTTP status code
/// (standard RFC 9110 status codes in `200..=599`, excluding `304 Not Modified`).
#[inline]
pub const fn is_understood_status(status: u16) -> bool {
    if status < 200 || status > 599 || status == 304 {
        return false;
    }
    match StatusCode::from_u16(status) {
        Some(sc) => sc.canonical_reason().is_some(),
        None => false,
    }
}

/// Returns `true` if `method` is cacheable by default per RFC 9111 §3 (`GET` or `HEAD`).
#[inline]
pub const fn is_cacheable_method(method: &[u8]) -> bool {
    matches!(method, b"GET" | b"HEAD")
}

/// Calculates RFC 9111 §4.2.3 current age in seconds using explicit Unix epoch second timestamps.
///
/// Combines apparent age (`response_time - date`), response delay (`response_time - request_time`),
/// corrected age value (`age_header + response_delay`), and resident time (`now - response_time`),
/// saturating on overflow and clamping negative clock skew to `0`.
#[inline]
pub const fn calculate_age(date: Option<HttpDate>, age_header: u32, request_time: u64, response_time: u64, now: u64) -> u64 {
    let apparent_age = match date {
        Some(d) => {
            let ds = d.to_unix_secs();
            if ds <= 0 {
                response_time
            } else {
                response_time.saturating_sub(ds as u64)
            }
        }
        None => 0,
    };
    let response_delay = response_time.saturating_sub(request_time);
    let corrected_age_value = (age_header as u64).saturating_add(response_delay);
    let corrected_initial_age = if apparent_age > corrected_age_value { apparent_age } else { corrected_age_value };
    let resident_time = now.saturating_sub(response_time);
    corrected_initial_age.saturating_add(resident_time)
}

/// Parsed state of a response `Expires` header for RFC 9111 §4.2.1 / §5.3 freshness calculation.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub enum ExpiresHeader {
    /// No `Expires` header was present in the response.
    #[default]
    Absent,
    /// A valid HTTP-date `Expires` header was present.
    Valid(HttpDate),
    /// An `Expires` header was present with an invalid date (e.g. `0` or `-1`), which RFC 9111 §5.3
    /// requires treating as already expired.
    Invalid,
}

/// Calculates RFC 9111 §4.2.1 / §4.2.2 freshness lifetime in seconds.
///
/// Precedence:
/// 1. `s-maxage` (when `options.shared` is `true`)
/// 2. `max-age`
/// 3. `Expires - Date` ([`ExpiresHeader::Invalid`] yields `0` per RFC 9111 §5.3)
/// 4. Heuristic lifetime (`options.heuristic_percent`% of `Date - Last-Modified`, capped at
///    `options.heuristic_max_age`) for heuristically cacheable status codes.
#[inline]
pub const fn calculate_freshness_lifetime(response_cc: CacheControl, status: u16, date: Option<HttpDate>, expires: ExpiresHeader, last_modified: Option<HttpDate>, response_time: u64, options: &CacheOptions) -> u64 {
    if options.shared
        && let Some(s_maxage) = response_cc.s_maxage
    {
        return s_maxage as u64;
    }
    if let Some(max_age) = response_cc.max_age {
        return max_age as u64;
    }
    let origin_secs: i64 = match date {
        Some(d) => d.to_unix_secs(),
        None => {
            if response_time > i64::MAX as u64 {
                i64::MAX
            } else {
                response_time as i64
            }
        }
    };
    match expires {
        ExpiresHeader::Invalid => return 0,
        ExpiresHeader::Valid(exp) => {
            let diff = exp.to_unix_secs().saturating_sub(origin_secs);
            return if diff > 0 { diff as u64 } else { 0 };
        }
        ExpiresHeader::Absent => {}
    }
    if options.heuristic_percent > 0
        && is_heuristically_cacheable_status(status)
        && let Some(lm) = last_modified
    {
        let diff = origin_secs.saturating_sub(lm.to_unix_secs());
        if diff > 0 {
            let pct = if options.heuristic_percent > 100 { 100 } else { options.heuristic_percent } as u128;
            let heuristic = ((diff as u128) * pct) / 100;
            return if heuristic > options.heuristic_max_age as u128 { options.heuristic_max_age } else { heuristic as u64 };
        }
    }
    0
}

#[inline]
const fn is_ows(b: u8) -> bool {
    b == b' ' || b == b'\t'
}

/// Zero-allocation byte iterator over the OWS-normalized, comma-combined value of all request
/// headers matching `field_name` (ASCII case-insensitive).
struct NormalizedHeaderByteIter<'a> {
    field_name: &'a [u8],
    headers: &'a [(&'a [u8], &'a [u8])],
    hdr_idx: usize,
    cur: &'a [u8],
    pos: usize,
    sep_stage: u8,
    saw_any: bool,
}

impl<'a> NormalizedHeaderByteIter<'a> {
    #[inline]
    fn new(field_name: &'a [u8], headers: &'a [(&'a [u8], &'a [u8])]) -> (Self, bool) {
        let mut it = Self { field_name, headers, hdr_idx: 0, cur: b"", pos: 0, sep_stage: 0, saw_any: false };
        let present = it.advance_header();
        (it, present)
    }

    #[inline]
    fn advance_header(&mut self) -> bool {
        while self.hdr_idx < self.headers.len() {
            let (name, val) = self.headers[self.hdr_idx];
            self.hdr_idx += 1;
            if crate::simd::eq_ci(name, self.field_name) {
                self.cur = trim_ows(val);
                self.pos = 0;
                if self.saw_any {
                    self.sep_stage = 2; // emit ',' then ' '
                } else {
                    self.saw_any = true;
                }
                return true;
            }
        }
        false
    }
}

impl Iterator for NormalizedHeaderByteIter<'_> {
    type Item = u8;

    #[inline]
    fn next(&mut self) -> Option<u8> {
        loop {
            if self.sep_stage == 2 {
                self.sep_stage = 1;
                return Some(b',');
            }
            if self.sep_stage == 1 {
                self.sep_stage = 0;
                return Some(b' ');
            }
            if self.pos < self.cur.len() {
                let b = self.cur[self.pos];
                self.pos += 1;
                if is_ows(b) {
                    while self.pos < self.cur.len() && is_ows(self.cur[self.pos]) {
                        self.pos += 1;
                    }
                    return Some(b' ');
                }
                return Some(b);
            }
            if !self.advance_header() {
                return None;
            }
        }
    }
}

/// Evaluates RFC 9111 §4.1 `Vary` header matching between stored and incoming request headers
/// without allocation.
///
/// - Rejects `Vary: *` (or malformed `Vary` values) by returning `false`.
/// - Deduplicates selecting field names ASCII case-insensitively and bounds them to
///   [`MAX_VARY_FIELDS`] (failing closed if exceeded).
/// - Normalizes leading/trailing/internal OWS and combines repeated header lines with `", "`.
pub fn vary_matches(vary_headers: &[&[u8]], stored_req_headers: &[(&[u8], &[u8])], incoming_req_headers: &[(&[u8], &[u8])]) -> bool {
    let mut seen: [&[u8]; MAX_VARY_FIELDS] = [b""; MAX_VARY_FIELDS];
    let mut seen_len = 0usize;

    for &raw_vary in vary_headers {
        let Ok(parsed) = parse_vary(raw_vary) else {
            return false;
        };
        if parsed.is_any() {
            return false;
        }
        for field in parsed.iter() {
            if seen[..seen_len].iter().any(|&s| crate::simd::eq_ci(s, field)) {
                continue;
            }
            if seen_len >= MAX_VARY_FIELDS {
                return false;
            }
            seen[seen_len] = field;
            seen_len += 1;

            let (mut a, a_present) = NormalizedHeaderByteIter::new(field, stored_req_headers);
            let (mut b, b_present) = NormalizedHeaderByteIter::new(field, incoming_req_headers);
            if a_present != b_present {
                return false;
            }
            if a_present && !a.by_ref().eq(b.by_ref()) {
                return false;
            }
        }
    }
    true
}

#[derive(Copy, Clone, Default)]
struct ScannedRequest<'a> {
    cc: CacheControl,
    saw_cc: bool,
    pragma_no_cache: bool,
    has_authorization: bool,
    host: Option<&'a [u8]>,
}

#[inline]
fn scan_request_headers<'a>(headers: &'a [(&'a [u8], &'a [u8])]) -> ScannedRequest<'a> {
    let mut out = ScannedRequest::default();
    for &(name, val) in headers {
        let Some(kh) = classify_known_header(name) else {
            continue;
        };
        match kh {
            KnownHeader::CacheControl => {
                out.saw_cc = true;
                if let Ok(parsed) = parse_cache_control(val) {
                    out.cc.merge(parsed);
                }
            }
            KnownHeader::Pragma => {
                if TokenListIter::new(val).any(|tok| crate::simd::eq_ci(tok, b"no-cache")) {
                    out.pragma_no_cache = true;
                }
            }
            KnownHeader::Authorization => {
                out.has_authorization = true;
            }
            KnownHeader::Host if out.host.is_none() => {
                let h = trim_ows(val);
                if !h.is_empty() {
                    out.host = Some(h);
                }
            }
            _ => {}
        }
    }
    if !out.saw_cc && out.pragma_no_cache {
        out.cc = out.cc.with_no_cache(true);
    }
    out
}

#[derive(Copy, Clone, Default)]
struct ScannedResponse<'a> {
    cc: CacheControl,
    saw_cc: bool,
    invalid_cc: bool,
    date: Option<HttpDate>,
    expires: Option<HttpDate>,
    saw_expires: bool,
    expires_invalid: bool,
    age: u32,
    last_modified: Option<HttpDate>,
    etag: Option<&'a [u8]>,
    saw_vary: bool,
    vary_any: bool,
    vary_fields: [&'a [u8]; MAX_VARY_FIELDS],
    vary_count: usize,
}

#[inline]
fn scan_response_headers<'a>(headers: &'a [(&'a [u8], &'a [u8])]) -> ScannedResponse<'a> {
    let mut out = ScannedResponse::default();
    for &(name, val) in headers {
        let Some(kh) = classify_known_header(name) else {
            continue;
        };
        match kh {
            KnownHeader::CacheControl => {
                out.saw_cc = true;
                match parse_cache_control(val) {
                    Ok(parsed) => out.cc.merge(parsed),
                    Err(_) => out.invalid_cc = true,
                }
            }
            KnownHeader::Date => {
                if out.date.is_none()
                    && let Ok(d) = parse_http_date(val)
                {
                    out.date = Some(d);
                }
            }
            KnownHeader::Expires => {
                out.saw_expires = true;
                match parse_http_date(val) {
                    Ok(d) => {
                        out.expires = Some(d);
                        out.expires_invalid = false;
                    }
                    Err(_) => {
                        out.expires = None;
                        out.expires_invalid = true;
                    }
                }
            }
            KnownHeader::Age => {
                if let Ok(a) = parse_age(val)
                    && a > out.age
                {
                    out.age = a;
                }
            }
            KnownHeader::LastModified => {
                if let Ok(lm) = parse_http_date(val) {
                    out.last_modified = Some(lm);
                }
            }
            KnownHeader::ETag => {
                let trimmed = trim_ows(val);
                if parse_etag(trimmed).is_ok() {
                    out.etag = Some(trimmed);
                }
            }
            KnownHeader::Vary => {
                out.saw_vary = true;
                if out.vary_any {
                    continue;
                }
                match parse_vary(val) {
                    Ok(Vary::Any) | Err(_) => {
                        out.vary_any = true;
                        out.vary_count = 0;
                    }
                    Ok(Vary::Fields(_)) => {
                        for field in TokenListIter::new(val) {
                            if out.vary_fields[..out.vary_count].iter().any(|&f| crate::simd::eq_ci(f, field)) {
                                continue;
                            }
                            if out.vary_count >= MAX_VARY_FIELDS {
                                out.vary_any = true;
                                out.vary_count = 0;
                                break;
                            }
                            out.vary_fields[out.vary_count] = field;
                            out.vary_count += 1;
                        }
                    }
                }
            }
            _ => {}
        }
    }
    out
}

#[inline]
const fn evaluate_storable(method: &[u8], status: u16, req_cc: CacheControl, req_has_auth: bool, resp_cc: CacheControl, saw_expires: bool, options: &CacheOptions) -> bool {
    if !is_cacheable_method(method) {
        return false;
    }
    if !is_understood_status(status) {
        return false;
    }
    if req_cc.no_store() || resp_cc.no_store() {
        return false;
    }
    if options.shared {
        if resp_cc.private() {
            return false;
        }
        if req_has_auth && !(resp_cc.public() || resp_cc.must_revalidate() || resp_cc.s_maxage.is_some()) {
            return false;
        }
    }
    let has_explicit_cacheability = resp_cc.public() || (!options.shared && resp_cc.private()) || resp_cc.max_age.is_some() || (options.shared && resp_cc.s_maxage.is_some()) || saw_expires;
    has_explicit_cacheability || is_heuristically_cacheable_status(status)
}

/// Compact, `Copy`, allocation-free RFC 9111 cache policy metadata.
///
/// Captures storability, age, freshness lifetime, staleness, and `Cache-Control` directive
/// decisions without requiring `alloc` or `std`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct CachePolicyMeta {
    options: CacheOptions,
    status: u16,
    storable: bool,
    vary_any: bool,
    request_time: u64,
    response_time: u64,
    date: Option<HttpDate>,
    last_modified: Option<HttpDate>,
    expires: Option<HttpDate>,
    saw_expires: bool,
    expires_invalid: bool,
    age_value: u32,
    response_cc: CacheControl,
    req_had_authorization: bool,
}

impl CachePolicyMeta {
    /// Evaluates RFC 9111 cache policy metadata from a request/response pair in a single pass
    /// without allocating.
    #[inline]
    pub fn evaluate(req: &CacheRequest<'_>, resp: &CacheResponse<'_>, options: CacheOptions, request_time: u64, response_time: u64) -> Self {
        let sreq = scan_request_headers(req.headers);
        let sresp = scan_response_headers(resp.headers);
        Self::from_scanned(req.method, resp.status, &sreq, &sresp, options, request_time, response_time)
    }

    #[inline]
    fn from_scanned(method: &[u8], status: u16, sreq: &ScannedRequest<'_>, sresp: &ScannedResponse<'_>, options: CacheOptions, request_time: u64, response_time: u64) -> Self {
        let storable = !sresp.invalid_cc && evaluate_storable(method, status, sreq.cc, sreq.has_authorization, sresp.cc, sresp.saw_expires, &options);
        Self {
            options,
            status,
            storable,
            vary_any: sresp.vary_any,
            request_time,
            response_time,
            date: sresp.date,
            last_modified: sresp.last_modified,
            expires: sresp.expires,
            saw_expires: sresp.saw_expires,
            expires_invalid: sresp.expires_invalid,
            age_value: sresp.age,
            response_cc: sresp.cc,
            req_had_authorization: sreq.has_authorization,
        }
    }

    /// Returns `true` if the response is storable according to RFC 9111 §3.
    #[inline]
    pub const fn is_storable(&self) -> bool {
        self.storable
    }

    /// Returns the [`CacheOptions`] used to evaluate this policy.
    #[inline]
    pub const fn options(&self) -> CacheOptions {
        self.options
    }

    /// Returns the stored HTTP response status code.
    #[inline]
    pub const fn status(&self) -> u16 {
        self.status
    }

    /// Returns the parsed response [`CacheControl`] directives.
    #[inline]
    pub const fn response_cache_control(&self) -> CacheControl {
        self.response_cc
    }

    /// Returns the parsed response `Date` header, if present.
    #[inline]
    pub const fn date(&self) -> Option<HttpDate> {
        self.date
    }

    /// Returns the parsed response `Last-Modified` header, if present.
    #[inline]
    pub const fn last_modified(&self) -> Option<HttpDate> {
        self.last_modified
    }

    /// Returns the parsed response `Expires` header, if present and valid.
    #[inline]
    pub const fn expires(&self) -> Option<HttpDate> {
        self.expires
    }

    /// Returns `true` if the response declared `Vary: *` (or exceeded [`MAX_VARY_FIELDS`]).
    #[inline]
    pub const fn vary_any(&self) -> bool {
        self.vary_any
    }

    /// Returns the RFC 9111 §4.2.3 current age in seconds at timestamp `now` (Unix epoch seconds).
    #[inline]
    pub const fn age(&self, now: u64) -> u64 {
        calculate_age(self.date, self.age_value, self.request_time, self.response_time, now)
    }

    /// Returns the RFC 9111 §4.2.1 / §4.2.2 freshness lifetime in seconds.
    #[inline]
    pub const fn freshness_lifetime(&self) -> u64 {
        let expires = if self.expires_invalid {
            ExpiresHeader::Invalid
        } else if let Some(d) = self.expires {
            ExpiresHeader::Valid(d)
        } else {
            ExpiresHeader::Absent
        };
        calculate_freshness_lifetime(self.response_cc, self.status, self.date, expires, self.last_modified, self.response_time, &self.options)
    }

    /// Returns remaining fresh time-to-live in seconds at `now` (`0` if stale, non-storable,
    /// or `no-cache`).
    #[inline]
    pub const fn time_to_live(&self, now: u64) -> u64 {
        if !self.storable || self.response_cc.no_cache() {
            return 0;
        }
        self.freshness_lifetime().saturating_sub(self.age(now))
    }

    /// Returns `true` if the stored response is stale (or requires revalidation) at `now`.
    #[inline]
    pub const fn stale(&self, now: u64) -> bool {
        !self.storable || self.response_cc.no_cache() || self.age(now) >= self.freshness_lifetime()
    }

    /// Returns `true` if the response carries the RFC 8246 `immutable` directive.
    #[inline]
    pub const fn is_immutable(&self) -> bool {
        self.response_cc.immutable()
    }

    #[inline]
    const fn forbids_stale(&self) -> bool {
        self.response_cc.must_revalidate() || (self.options.shared && (self.response_cc.proxy_revalidate() || self.response_cc.s_maxage.is_some()))
    }

    /// Returns `true` if a stale response may be served while asynchronously revalidating
    /// per RFC 5861 `stale-while-revalidate`.
    #[inline]
    pub const fn stale_while_revalidate(&self, now: u64) -> bool {
        if !self.storable || self.response_cc.no_cache() || self.forbids_stale() {
            return false;
        }
        let Some(swr) = self.response_cc.stale_while_revalidate else {
            return false;
        };
        let age = self.age(now);
        let lifetime = self.freshness_lifetime();
        age >= lifetime && age < lifetime.saturating_add(swr as u64)
    }

    /// Returns `true` if a stale response may be served on origin error per RFC 5861
    /// `stale-if-error` (checking the response directive).
    #[inline]
    pub const fn stale_if_error(&self, now: u64) -> bool {
        self.stale_if_error_opt(None, now)
    }

    /// Returns `true` if a stale response may be served on origin error per RFC 5861
    /// `stale-if-error` (honoring either response or request `stale-if-error`).
    #[inline]
    pub const fn stale_if_error_with_request(&self, req_cc: CacheControl, now: u64) -> bool {
        self.stale_if_error_opt(req_cc.stale_if_error, now)
    }

    #[inline]
    const fn stale_if_error_opt(&self, req_sie: Option<u32>, now: u64) -> bool {
        if !self.storable || self.response_cc.no_cache() {
            return false;
        }
        let window = match (self.response_cc.stale_if_error, req_sie) {
            (Some(a), Some(b)) => {
                if a >= b {
                    a
                } else {
                    b
                }
            }
            (Some(a), None) => a,
            (None, Some(b)) => b,
            (None, None) => return false,
        };
        let age = self.age(now);
        let lifetime = self.freshness_lifetime();
        age >= lifetime && age < lifetime.saturating_add(window as u64)
    }

    /// Evaluates whether this stored response's freshness satisfies an incoming request's
    /// `Cache-Control` directives at `now` without revalidation (RFC 9111 §4 & §5.2.1).
    ///
    /// Note: callers using [`CachePolicyMeta`] directly are responsible for target and `Vary`
    /// matching (e.g. via [`vary_matches`]).
    #[inline]
    pub const fn satisfies_freshness(&self, req_cc: CacheControl, now: u64) -> bool {
        if !self.storable || self.response_cc.no_cache() || req_cc.no_cache() {
            return false;
        }
        let age = self.age(now);
        let lifetime = self.freshness_lifetime();

        if let Some(req_max) = req_cc.max_age
            && (req_max == 0 || age > req_max as u64)
        {
            return false;
        }
        if let Some(min_fresh) = req_cc.min_fresh
            && (age >= lifetime || lifetime.saturating_sub(age) < min_fresh as u64)
        {
            return false;
        }
        if age < lifetime {
            return true;
        }
        if self.forbids_stale() {
            return false;
        }
        if req_cc.has_max_stale() {
            return match req_cc.max_stale {
                Some(ms) => age.saturating_sub(lifetime) <= ms as u64,
                None => true,
            };
        }
        false
    }
}

#[cfg(feature = "alloc")]
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
struct ByteRange {
    off: u32,
    len: u32,
}

#[cfg(feature = "alloc")]
impl ByteRange {
    #[inline]
    fn get(self, buf: &[u8]) -> &[u8] {
        let start = self.off as usize;
        let end = start.saturating_add(self.len as usize);
        match buf.get(start..end) {
            Some(s) => s,
            None => b"",
        }
    }
}

#[cfg(feature = "alloc")]
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
struct VaryEntry {
    name: ByteRange,
    value: ByteRange,
    present: bool,
}

#[cfg(feature = "alloc")]
#[inline]
fn push_range(buf: &mut Vec<u8>, bytes: &[u8], cap: usize) -> Option<ByteRange> {
    let off = buf.len();
    let new_len = off.checked_add(bytes.len())?;
    if new_len > cap || off > u32::MAX as usize || bytes.len() > u32::MAX as usize {
        return None;
    }
    buf.extend_from_slice(bytes);
    Some(ByteRange { off: off as u32, len: bytes.len() as u32 })
}

#[cfg(feature = "alloc")]
#[inline]
fn push_normalized_vary_value(buf: &mut Vec<u8>, field_name: &[u8], headers: &[(&[u8], &[u8])], cap: usize) -> Option<(ByteRange, bool)> {
    let (iter, present) = NormalizedHeaderByteIter::new(field_name, headers);
    if !present {
        return Some((ByteRange::default(), false));
    }
    let off = buf.len();
    for b in iter {
        if buf.len() >= cap {
            return None;
        }
        buf.push(b);
    }
    let len = buf.len().saturating_sub(off);
    if off > u32::MAX as usize || len > u32::MAX as usize {
        return None;
    }
    Some((ByteRange { off: off as u32, len: len as u32 }, true))
}

/// Owned RFC 9111 HTTP Cache Policy decision engine (requires `alloc` or `std`).
///
/// Stores compact, bounded request/response caching metadata in a single arena buffer and
/// supports storability evaluation, age/freshness/staleness calculation, RFC 9111 §4.1 `Vary`
/// matching, conditional revalidation header generation, and RFC 9111 §4.3.4 `304 Not Modified`
/// response merging.
///
/// ```
/// use marbhttp_header::cache::{CachePolicy, CacheRequest, CacheResponse};
///
/// let req = CacheRequest::new(b"GET", b"/v1/feed", &[(b"Accept-Encoding", b"br")]);
/// let resp = CacheResponse::new(
///     200,
///     &[
///         (b"Date", b"Wed, 21 Oct 2015 07:28:00 GMT"),
///         (b"Cache-Control", b"public, max-age=120"),
///         (b"ETag", b"\"v1\""),
///         (b"Vary", b"Accept-Encoding"),
///     ],
/// );
/// let t0 = 1_445_412_480;
/// let policy = CachePolicy::new(&req, &resp, t0);
/// assert!(policy.is_storable());
/// assert!(policy.satisfies_without_revalidation(&req, t0 + 60));
/// assert!(!policy.satisfies_without_revalidation(&req, t0 + 120));
/// assert_eq!(policy.revalidation_headers().if_none_match(), Some(b"\"v1\"".as_slice()));
/// ```
#[cfg(feature = "alloc")]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CachePolicy {
    meta: CachePolicyMeta,
    buf: Vec<u8>,
    method: ByteRange,
    uri: ByteRange,
    host: Option<ByteRange>,
    etag: Option<ByteRange>,
    vary: Vec<VaryEntry>,
}

/// Result of merging a revalidation response (e.g. `304 Not Modified` or `200 OK`) into a
/// stored [`CachePolicy`].
#[cfg(feature = "alloc")]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RevalidationResult {
    /// Updated [`CachePolicy`] reflecting the revalidation response.
    pub policy: CachePolicy,
    /// `false` if a `304 Not Modified` matched and refreshed the stored entry; `true` if the
    /// origin returned a replacement response (e.g. `200 OK`) or mismatched validators.
    pub modified: bool,
}

#[cfg(feature = "alloc")]
impl CachePolicy {
    /// Evaluates a new shared-cache [`CachePolicy`] at timestamp `now` (Unix epoch seconds).
    #[inline]
    pub fn new(req: &CacheRequest<'_>, resp: &CacheResponse<'_>, now: u64) -> Self {
        Self::with_options(req, resp, CacheOptions::shared(), now, now)
    }

    /// Evaluates a new [`CachePolicy`] with explicit [`CacheOptions`] and `request_time` /
    /// `response_time` Unix epoch second timestamps (RFC 9111 §4.2.3).
    pub fn with_options(req: &CacheRequest<'_>, resp: &CacheResponse<'_>, options: CacheOptions, request_time: u64, response_time: u64) -> Self {
        let sreq = scan_request_headers(req.headers);
        let sresp = scan_response_headers(resp.headers);
        let mut meta = CachePolicyMeta::from_scanned(req.method, resp.status, &sreq, &sresp, options, request_time, response_time);

        let cap = options.max_stored_bytes;
        let mut buf = Vec::new();
        let mut vary = Vec::new();

        let Some(method) = push_range(&mut buf, req.method, cap) else {
            return Self::non_storable(meta);
        };
        let Some(uri) = push_range(&mut buf, req.uri, cap) else {
            return Self::non_storable(meta);
        };
        let host = match sreq.host {
            Some(h) => match push_range(&mut buf, h, cap) {
                Some(r) => Some(r),
                None => return Self::non_storable(meta),
            },
            None => None,
        };
        let etag = match sresp.etag {
            Some(e) => match push_range(&mut buf, e, cap) {
                Some(r) => Some(r),
                None => return Self::non_storable(meta),
            },
            None => None,
        };

        if !meta.vary_any && sresp.vary_count > 0 {
            vary.reserve_exact(sresp.vary_count);
            for &field in &sresp.vary_fields[..sresp.vary_count] {
                let Some(name_range) = push_range(&mut buf, field, cap) else {
                    meta.storable = false;
                    return Self::non_storable(meta);
                };
                let Some((val_range, present)) = push_normalized_vary_value(&mut buf, field, req.headers, cap) else {
                    meta.storable = false;
                    return Self::non_storable(meta);
                };
                vary.push(VaryEntry { name: name_range, value: val_range, present });
            }
        }

        Self { meta, buf, method, uri, host, etag, vary }
    }

    #[inline]
    fn non_storable(mut meta: CachePolicyMeta) -> Self {
        meta.storable = false;
        Self { meta, buf: Vec::new(), method: ByteRange::default(), uri: ByteRange::default(), host: None, etag: None, vary: Vec::new() }
    }

    /// Returns the underlying allocation-free [`CachePolicyMeta`].
    #[inline]
    pub const fn meta(&self) -> &CachePolicyMeta {
        &self.meta
    }

    /// Returns `true` if the response is storable according to RFC 9111 §3.
    #[inline]
    pub const fn is_storable(&self) -> bool {
        self.meta.is_storable()
    }

    /// Returns the [`CacheOptions`] configured on this policy.
    #[inline]
    pub const fn options(&self) -> CacheOptions {
        self.meta.options()
    }

    /// Returns the stored HTTP response status code.
    #[inline]
    pub const fn status(&self) -> u16 {
        self.meta.status()
    }

    /// Returns the parsed response [`CacheControl`] directives.
    #[inline]
    pub const fn response_cache_control(&self) -> CacheControl {
        self.meta.response_cache_control()
    }

    /// Returns the parsed response `Date` header, if present.
    #[inline]
    pub const fn date(&self) -> Option<HttpDate> {
        self.meta.date()
    }

    /// Returns the parsed response `Last-Modified` header, if present.
    #[inline]
    pub const fn last_modified(&self) -> Option<HttpDate> {
        self.meta.last_modified()
    }

    /// Returns the parsed response `Expires` header, if present and valid.
    #[inline]
    pub const fn expires(&self) -> Option<HttpDate> {
        self.meta.expires()
    }

    /// Returns the stored raw `ETag` bytes (e.g. `b"\"abc\""` or `b"W/\"abc\""`), if present.
    #[inline]
    pub fn etag(&self) -> Option<&[u8]> {
        self.etag.map(|r| r.get(&self.buf))
    }

    /// Returns `true` if the response declared `Vary: *` (or exceeded [`MAX_VARY_FIELDS`]).
    #[inline]
    pub const fn vary_any(&self) -> bool {
        self.meta.vary_any()
    }

    /// Returns the RFC 9111 §4.2.3 current age in seconds at timestamp `now`.
    #[inline]
    pub const fn age(&self, now: u64) -> u64 {
        self.meta.age(now)
    }

    /// Returns the RFC 9111 §4.2.1 / §4.2.2 freshness lifetime in seconds.
    #[inline]
    pub const fn freshness_lifetime(&self) -> u64 {
        self.meta.freshness_lifetime()
    }

    /// Returns remaining fresh time-to-live in seconds at `now`.
    #[inline]
    pub const fn time_to_live(&self, now: u64) -> u64 {
        self.meta.time_to_live(now)
    }

    /// Returns `true` if the stored response is stale (or requires revalidation) at `now`.
    #[inline]
    pub const fn stale(&self, now: u64) -> bool {
        self.meta.stale(now)
    }

    /// Returns `true` if the response carries the RFC 8246 `immutable` directive.
    #[inline]
    pub const fn is_immutable(&self) -> bool {
        self.meta.is_immutable()
    }

    /// Returns `true` if a stale response may be served while revalidating (RFC 5861).
    #[inline]
    pub const fn stale_while_revalidate(&self, now: u64) -> bool {
        self.meta.stale_while_revalidate(now)
    }

    /// Returns `true` if a stale response may be served on origin error (RFC 5861).
    #[inline]
    pub const fn stale_if_error(&self, now: u64) -> bool {
        self.meta.stale_if_error(now)
    }

    /// Returns `true` if this policy matches `req`'s method, URI, `Host`, and RFC 9111 §4.1
    /// `Vary` selecting headers.
    ///
    /// - A stored `GET` response matches both `GET` and `HEAD` requests (RFC 9111 §4.3.5).
    /// - `Vary: *` always returns `false`.
    /// - Selecting header names are compared ASCII case-insensitively and values are OWS-normalized
    ///   and comma-combined across repeated lines without allocation.
    pub fn matches_request(&self, req: &CacheRequest<'_>) -> bool {
        if !self.meta.storable || self.meta.vary_any {
            return false;
        }
        let stored_method = self.method.get(&self.buf);
        let method_ok = stored_method == req.method || (stored_method == b"GET" && req.method == b"HEAD");
        if !method_ok {
            return false;
        }
        if self.uri.get(&self.buf) != req.uri {
            return false;
        }
        let sreq = scan_request_headers(req.headers);
        match (self.host, sreq.host) {
            (Some(sh), Some(ih)) => {
                if !crate::simd::eq_ci(sh.get(&self.buf), ih) {
                    return false;
                }
            }
            (Some(_), None) | (None, Some(_)) => return false,
            (None, None) => {}
        }
        self.matches_vary(req.headers)
    }

    #[inline]
    fn matches_vary(&self, incoming_headers: &[(&[u8], &[u8])]) -> bool {
        for entry in &self.vary {
            let field_name = entry.name.get(&self.buf);
            let (mut iter, present) = NormalizedHeaderByteIter::new(field_name, incoming_headers);
            if present != entry.present {
                return false;
            }
            if present {
                let expected = entry.value.get(&self.buf);
                if !iter.by_ref().eq(expected.iter().copied()) {
                    return false;
                }
            }
        }
        true
    }

    /// Returns `true` if the stored response can satisfy `req` at `now` without revalidation
    /// (RFC 9111 §4).
    pub fn satisfies_without_revalidation(&self, req: &CacheRequest<'_>, now: u64) -> bool {
        if !self.matches_request(req) {
            return false;
        }
        let sreq = scan_request_headers(req.headers);
        self.meta.satisfies_freshness(sreq.cc, now)
    }

    /// Returns `true` if the stored response matches `req` and may be served stale on origin
    /// error per RFC 5861 `stale-if-error` (honoring both response and request directives).
    pub fn satisfies_on_error(&self, req: &CacheRequest<'_>, now: u64) -> bool {
        if !self.matches_request(req) {
            return false;
        }
        let sreq = scan_request_headers(req.headers);
        self.meta.stale_if_error_with_request(sreq.cc, now)
    }

    /// Returns `true` if the stored response carries at least one validator (`ETag`,
    /// `Last-Modified`, or fallback `Date`) for conditional revalidation.
    #[inline]
    pub const fn can_revalidate(&self) -> bool {
        self.etag.is_some() || self.meta.last_modified.is_some() || self.meta.date.is_some()
    }

    /// Generates conditional request headers (`If-None-Match` from stored `ETag`,
    /// `If-Modified-Since` from stored `Last-Modified` or fallback `Date`) for RFC 9111 §4.3
    /// revalidation.
    #[inline]
    pub fn revalidation_headers(&self) -> RevalidationHeaders<'_> {
        let if_none_match = self.etag();
        let if_modified_since = self.meta.last_modified.or(self.meta.date).and_then(HttpDate::to_imf_fixdate);
        RevalidationHeaders { if_none_match, if_modified_since }
    }

    /// Merges a revalidation response at timestamp `now` (`request_time = response_time = now`)
    /// into an updated [`CachePolicy`] per RFC 9111 §4.3.4.
    #[inline]
    pub fn revalidated_policy(&self, req: &CacheRequest<'_>, resp: &CacheResponse<'_>, now: u64) -> RevalidationResult {
        self.revalidated_policy_at(req, resp, now, now)
    }

    /// Merges a revalidation response with explicit `request_time` and `response_time` timestamps
    /// into an updated [`CachePolicy`] per RFC 9111 §4.3.4.
    ///
    /// - On `304 Not Modified` with matching validators, refreshes timestamps, resets `Age` (or
    ///   adopts the `304`'s `Age`), updates any `Cache-Control`, `Expires`, `Date`, `ETag`,
    ///   `Last-Modified`, and `Vary` headers provided in the `304`, and returns `modified = false`.
    /// - On `200 OK` (or any non-`304` status, or a `304` whose `ETag` does not weak-match the
    ///   stored `ETag`), builds a fresh policy and returns `modified = true`.
    pub fn revalidated_policy_at(&self, req: &CacheRequest<'_>, resp: &CacheResponse<'_>, request_time: u64, response_time: u64) -> RevalidationResult {
        if resp.status != 304 {
            return RevalidationResult { policy: Self::with_options(req, resp, self.meta.options, request_time, response_time), modified: true };
        }

        let sreq = scan_request_headers(req.headers);
        let sresp = scan_response_headers(resp.headers);

        if let (Some(old_raw), Some(new_raw)) = (self.etag(), sresp.etag)
            && let (Ok(old_et), Ok(new_et)) = (parse_etag(old_raw), parse_etag(new_raw))
            && !old_et.weak_eq(&new_et)
        {
            return RevalidationResult { policy: Self::non_storable(self.meta), modified: true };
        }

        let merged_cc = if sresp.saw_cc { sresp.cc } else { self.meta.response_cc };
        let (merged_expires, merged_saw_expires, merged_expires_invalid) =
            if sresp.saw_expires { (sresp.expires, true, sresp.expires_invalid) } else { (self.meta.expires, self.meta.saw_expires, self.meta.expires_invalid) };
        let merged_last_modified = sresp.last_modified.or(self.meta.last_modified);
        let merged_vary_any = if sresp.saw_vary { sresp.vary_any } else { self.meta.vary_any };
        let req_has_auth = self.meta.req_had_authorization || sreq.has_authorization;
        let stored_method = self.method.get(&self.buf);

        let storable = !sresp.invalid_cc && evaluate_storable(stored_method, self.meta.status, sreq.cc, req_has_auth, merged_cc, merged_saw_expires, &self.meta.options);

        let mut merged_meta = CachePolicyMeta {
            options: self.meta.options,
            status: self.meta.status,
            storable,
            vary_any: merged_vary_any,
            request_time,
            response_time,
            date: sresp.date,
            last_modified: merged_last_modified,
            expires: merged_expires,
            saw_expires: merged_saw_expires,
            expires_invalid: merged_expires_invalid,
            age_value: sresp.age,
            response_cc: merged_cc,
            req_had_authorization: req_has_auth,
        };

        let cap = self.meta.options.max_stored_bytes;
        let mut buf = Vec::new();
        let mut vary = Vec::new();

        let Some(method) = push_range(&mut buf, stored_method, cap) else {
            return RevalidationResult { policy: Self::non_storable(merged_meta), modified: false };
        };
        let Some(uri) = push_range(&mut buf, self.uri.get(&self.buf), cap) else {
            return RevalidationResult { policy: Self::non_storable(merged_meta), modified: false };
        };
        let host = match self.host {
            Some(hr) => match push_range(&mut buf, hr.get(&self.buf), cap) {
                Some(r) => Some(r),
                None => return RevalidationResult { policy: Self::non_storable(merged_meta), modified: false },
            },
            None => None,
        };
        let merged_etag_bytes = sresp.etag.or_else(|| self.etag());
        let etag = match merged_etag_bytes {
            Some(eb) => match push_range(&mut buf, eb, cap) {
                Some(r) => Some(r),
                None => return RevalidationResult { policy: Self::non_storable(merged_meta), modified: false },
            },
            None => None,
        };

        if !merged_meta.vary_any {
            if sresp.saw_vary {
                vary.reserve_exact(sresp.vary_count);
                for &field in &sresp.vary_fields[..sresp.vary_count] {
                    let Some(name_range) = push_range(&mut buf, field, cap) else {
                        merged_meta.storable = false;
                        return RevalidationResult { policy: Self::non_storable(merged_meta), modified: false };
                    };
                    let Some((val_range, present)) = push_normalized_vary_value(&mut buf, field, req.headers, cap) else {
                        merged_meta.storable = false;
                        return RevalidationResult { policy: Self::non_storable(merged_meta), modified: false };
                    };
                    vary.push(VaryEntry { name: name_range, value: val_range, present });
                }
            } else if !self.vary.is_empty() {
                vary.reserve_exact(self.vary.len());
                for old in &self.vary {
                    let Some(name_range) = push_range(&mut buf, old.name.get(&self.buf), cap) else {
                        merged_meta.storable = false;
                        return RevalidationResult { policy: Self::non_storable(merged_meta), modified: false };
                    };
                    let val_range = if old.present {
                        match push_range(&mut buf, old.value.get(&self.buf), cap) {
                            Some(r) => r,
                            None => {
                                merged_meta.storable = false;
                                return RevalidationResult { policy: Self::non_storable(merged_meta), modified: false };
                            }
                        }
                    } else {
                        ByteRange::default()
                    };
                    vary.push(VaryEntry { name: name_range, value: val_range, present: old.present });
                }
            }
        }

        RevalidationResult { policy: Self { meta: merged_meta, buf, method, uri, host, etag, vary }, modified: false }
    }
}
