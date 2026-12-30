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

use crate::cond::{parse_age, parse_cache_control, parse_etag, parse_http_date, CacheControl, HttpDate};
use crate::{classify_known_header, KnownHeader, TokenListIter};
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
///
/// ```
/// use marbhttp_header::cache::CacheOptions;
///
/// let opts = CacheOptions::private()
///     .with_heuristic_percent(15)
///     .with_heuristic_max_age(3600)
///     .with_max_stored_bytes(8 * 1024);
/// assert!(!opts.shared);
/// assert_eq!((opts.heuristic_percent, opts.heuristic_max_age, opts.max_stored_bytes), (15, 3600, 8192));
/// ```
#[non_exhaustive]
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
    // Compact O(1) bitsets for canonical RFC 9110 status codes in 200..=599 (excluding 304).
    const MASK_2XX: u64 = 0x1FF | (1u64 << 26); // 200..=208, 226
    const MASK_3XX: u64 = (1u64 << 0) | (1u64 << 1) | (1u64 << 2) | (1u64 << 3) | (1u64 << 5) | (1u64 << 7) | (1u64 << 8); // 300..=303, 305, 307, 308
    const MASK_4XX: u64 = ((1u64 << 19) - 1) | (1u64 << 21) | (1u64 << 22) | (1u64 << 23) | (1u64 << 24) | (1u64 << 25) | (1u64 << 26) | (1u64 << 28) | (1u64 << 29) | (1u64 << 31) | (1u64 << 51); // 400..=418, 421..=426, 428, 429, 431, 451
    const MASK_5XX: u64 = 0x1FF | (1u64 << 10) | (1u64 << 11); // 500..=508, 510, 511

    if status >= 200 && status <= 226 {
        (MASK_2XX & (1u64 << (status - 200))) != 0
    } else if status >= 300 && status <= 308 {
        (MASK_3XX & (1u64 << (status - 300))) != 0
    } else if status >= 400 && status <= 451 {
        (MASK_4XX & (1u64 << (status - 400))) != 0
    } else if status >= 500 && status <= 511 {
        (MASK_5XX & (1u64 << (status - 500))) != 0
    } else {
        false
    }
}

/// Returns `true` if `method` is cacheable by default per RFC 9111 §3 (`GET` or `HEAD`).
#[inline]
pub const fn is_cacheable_method(method: &[u8]) -> bool {
    matches!(method, b"GET" | b"HEAD")
}

#[inline]
const fn compute_initial_age(date: Option<HttpDate>, age_header: u32, request_time: u64, response_time: u64) -> u64 {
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
    if apparent_age > corrected_age_value {
        apparent_age
    } else {
        corrected_age_value
    }
}

/// Calculates RFC 9111 §4.2.3 current age in seconds using explicit Unix epoch second timestamps.
///
/// Combines apparent age (`response_time - date`), response delay (`response_time - request_time`),
/// corrected age value (`age_header + response_delay`), and resident time (`now - response_time`),
/// saturating on overflow and clamping negative clock skew to `0`.
#[inline]
pub const fn calculate_age(date: Option<HttpDate>, age_header: u32, request_time: u64, response_time: u64, now: u64) -> u64 {
    let corrected_initial_age = compute_initial_age(date, age_header, request_time, response_time);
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

/// Fast single-value comparison against an already-normalized `expected` slice.
#[cfg(feature = "alloc")]
#[inline]
fn eq_normalized_single(val: &[u8], expected: &[u8]) -> bool {
    let trimmed = trim_ows(val);
    if trimmed == expected {
        return true;
    }
    let mut i = 0usize;
    let mut j = 0usize;
    while i < trimmed.len() {
        if j >= expected.len() {
            return false;
        }
        let b = trimmed[i];
        i += 1;
        if is_ows(b) {
            while i < trimmed.len() && is_ows(trimmed[i]) {
                i += 1;
            }
            if expected[j] != b' ' {
                return false;
            }
            j += 1;
        } else {
            if expected[j] != b {
                return false;
            }
            j += 1;
        }
    }
    j == expected.len()
}

/// Fast single-value comparison of two raw header values under OWS normalization.
#[inline]
fn eq_normalized_pair(a: &[u8], b: &[u8]) -> bool {
    let ta = trim_ows(a);
    let tb = trim_ows(b);
    if ta == tb {
        return true;
    }
    let mut i = 0usize;
    let mut j = 0usize;
    while i < ta.len() && j < tb.len() {
        let ba = ta[i];
        let bb = tb[j];
        if is_ows(ba) {
            if !is_ows(bb) {
                return false;
            }
            while i < ta.len() && is_ows(ta[i]) {
                i += 1;
            }
            while j < tb.len() && is_ows(tb[j]) {
                j += 1;
            }
        } else {
            if ba != bb {
                return false;
            }
            i += 1;
            j += 1;
        }
    }
    i == ta.len() && j == tb.len()
}

/// Single-pass parser, validator, and deduplicator for a `Vary` header value.
///
/// Returns `false` if `val` is invalid, contains `*`, is empty, or exceeds `fields.len()`.
#[inline]
fn parse_vary_header<'a>(val: &'a [u8], fields: &mut [&'a [u8]], count: &mut usize) -> bool {
    let b = trim_ows(val);
    let mut i = 0usize;
    let mut saw_any = false;
    while i < b.len() {
        i = crate::skip_ows_sep(b, i, b',');
        if i >= b.len() {
            break;
        }
        let s = i;
        i = crate::simd::scan_token_end(b, i);
        if i == s {
            return false;
        }
        saw_any = true;
        let field = &b[s..i];
        if field == b"*" {
            return false;
        }
        i = crate::skip_ows(b, i);
        if i < b.len() {
            if b[i] != b',' {
                return false;
            }
            i += 1;
        }
        if !fields[..*count].iter().any(|&f| crate::simd::eq_ci(f, field)) {
            if *count >= fields.len() {
                return false;
            }
            fields[*count] = field;
            *count += 1;
        }
    }
    saw_any
}

/// Fast single-token check for the common `Vary: Accept-Encoding` / `Vary: *` case.
///
/// Returns:
/// - `Some(None)` if `val` is empty or `*` (i.e. `vary_any = true`)
/// - `Some(Some(field))` if `val` is a single valid non-`*` field token
/// - `None` if `val` has multiple tokens, commas, or invalid syntax requiring full parsing
#[inline]
fn try_single_vary_token(val: &[u8]) -> Option<Option<&[u8]>> {
    let b = trim_ows(val);
    if b.is_empty() {
        return Some(None);
    }
    if crate::simd::scan_token_end(b, 0) == b.len() {
        if b == b"*" {
            Some(None)
        } else {
            Some(Some(b))
        }
    } else {
        None
    }
}

/// Indexes `headers` in a single pass against `fields[..field_count]`, recording the first
/// matching header index (`u32::MAX` if absent) and a bitmask of fields with multiple matches.
#[inline]
fn index_vary_headers(fields: &[&[u8]], headers: &[(&[u8], &[u8])], first_idx: &mut [u32; MAX_VARY_FIELDS]) -> u16 {
    let mut multi_mask = 0u16;
    for (hdr_i, &(name, _)) in headers.iter().enumerate() {
        for (k, &field) in fields.iter().enumerate() {
            if crate::simd::eq_ci(name, field) {
                if first_idx[k] == u32::MAX {
                    if hdr_i < u32::MAX as usize {
                        first_idx[k] = hdr_i as u32;
                    } else {
                        first_idx[k] = 0;
                        multi_mask |= 1u16 << k;
                    }
                } else {
                    multi_mask |= 1u16 << k;
                }
                break;
            }
        }
    }
    multi_mask
}

/// Evaluates RFC 9111 §4.1 `Vary` header matching between stored and incoming request headers
/// without allocation.
///
/// - Rejects `Vary: *` (or malformed `Vary` values) by returning `false`.
/// - Deduplicates selecting field names ASCII case-insensitively and bounds them to
///   [`MAX_VARY_FIELDS`] (failing closed if exceeded).
/// - Normalizes leading/trailing/internal OWS and combines repeated header lines with `", "`.
pub fn vary_matches(vary_headers: &[&[u8]], stored_req_headers: &[(&[u8], &[u8])], incoming_req_headers: &[(&[u8], &[u8])]) -> bool {
    if vary_headers.is_empty() {
        return true;
    }

    let mut seen: [&[u8]; MAX_VARY_FIELDS] = [b""; MAX_VARY_FIELDS];
    let mut seen_len = 0usize;

    for &raw_vary in vary_headers {
        if !parse_vary_header(raw_vary, &mut seen, &mut seen_len) {
            return false;
        }
    }

    if seen_len == 0 {
        return true;
    }

    let fields = &seen[..seen_len];
    let mut stored_first = [u32::MAX; MAX_VARY_FIELDS];
    let stored_multi = index_vary_headers(fields, stored_req_headers, &mut stored_first);
    let mut inc_first = [u32::MAX; MAX_VARY_FIELDS];
    let inc_multi = index_vary_headers(fields, incoming_req_headers, &mut inc_first);

    for (k, &field) in fields.iter().enumerate() {
        let a_present = stored_first[k] != u32::MAX;
        let b_present = inc_first[k] != u32::MAX;
        if a_present != b_present {
            return false;
        }
        if !a_present {
            continue;
        }
        let bit = 1u16 << k;
        if (stored_multi & bit) == 0 && (inc_multi & bit) == 0 {
            if !eq_normalized_pair(stored_req_headers[stored_first[k] as usize].1, incoming_req_headers[inc_first[k] as usize].1) {
                return false;
            }
        } else {
            let (mut a, _) = NormalizedHeaderByteIter::new(field, &stored_req_headers[stored_first[k] as usize..]);
            let (mut b, _) = NormalizedHeaderByteIter::new(field, &incoming_req_headers[inc_first[k] as usize..]);
            if !a.by_ref().eq(b.by_ref()) {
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
                if let Ok(parsed) = parse_cache_control(val) {
                    out.saw_cc = true;
                    out.cc.merge(parsed);
                }
            }
            KnownHeader::Pragma if !out.saw_cc && !out.pragma_no_cache && TokenListIter::new(val).any(|tok| crate::simd::eq_ci(tok, b"no-cache")) => {
                out.pragma_no_cache = true;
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

const SRESP_SAW_CC: u8 = 1 << 0;
const SRESP_INVALID_CC: u8 = 1 << 1;
const SRESP_SAW_EXPIRES: u8 = 1 << 2;
const SRESP_EXPIRES_INVALID: u8 = 1 << 3;
const SRESP_SAW_VARY: u8 = 1 << 4;
const SRESP_MULTI_VARY: u8 = 1 << 5;

#[derive(Copy, Clone, Default)]
struct ScannedResponse<'a> {
    cc: CacheControl,
    date: Option<HttpDate>,
    expires: Option<HttpDate>,
    last_modified: Option<HttpDate>,
    etag: Option<&'a [u8]>,
    first_vary: Option<&'a [u8]>,
    age: u32,
    flags: u8,
}

impl<'a> ScannedResponse<'a> {
    #[cfg(feature = "alloc")]
    #[inline]
    const fn saw_cc(&self) -> bool {
        (self.flags & SRESP_SAW_CC) != 0
    }

    #[inline]
    const fn invalid_cc(&self) -> bool {
        (self.flags & SRESP_INVALID_CC) != 0
    }

    #[inline]
    const fn saw_expires(&self) -> bool {
        (self.flags & SRESP_SAW_EXPIRES) != 0
    }

    #[inline]
    const fn expires_invalid(&self) -> bool {
        (self.flags & SRESP_EXPIRES_INVALID) != 0
    }

    #[inline]
    const fn saw_vary(&self) -> bool {
        (self.flags & SRESP_SAW_VARY) != 0
    }

    #[inline]
    const fn multi_vary(&self) -> bool {
        (self.flags & SRESP_MULTI_VARY) != 0
    }

    #[inline]
    const fn expires_header(&self) -> ExpiresHeader {
        if self.expires_invalid() {
            ExpiresHeader::Invalid
        } else if let Some(d) = self.expires {
            ExpiresHeader::Valid(d)
        } else {
            ExpiresHeader::Absent
        }
    }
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
                out.flags |= SRESP_SAW_CC;
                match parse_cache_control(val) {
                    Ok(parsed) => out.cc.merge(parsed),
                    Err(_) => out.flags |= SRESP_INVALID_CC,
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
                out.flags |= SRESP_SAW_EXPIRES;
                if !out.expires_invalid() {
                    match parse_http_date(val) {
                        Ok(d) => {
                            out.expires = Some(d);
                        }
                        Err(_) => {
                            out.expires = None;
                            out.flags |= SRESP_EXPIRES_INVALID;
                        }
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
                if out.saw_vary() {
                    out.flags |= SRESP_MULTI_VARY;
                } else {
                    out.flags |= SRESP_SAW_VARY;
                    out.first_vary = Some(val);
                }
            }
            _ => {}
        }
    }
    out
}

/// Outlined cold/slow-path helper that evaluates `vary_any` when a response has multi-token or
/// multi-header `Vary` without bloating the stack frame of `scan_response_headers` / `evaluate`.
#[inline(never)]
fn eval_vary_any_multi(first_vary: Option<&[u8]>, multi_vary: bool, resp_headers: &[(&[u8], &[u8])]) -> bool {
    let mut fields: [&[u8]; MAX_VARY_FIELDS] = [b""; MAX_VARY_FIELDS];
    let mut count = 0usize;
    if !multi_vary {
        let Some(val) = first_vary else {
            return false;
        };
        return !parse_vary_header(val, &mut fields, &mut count);
    }
    for &(name, val) in resp_headers {
        if classify_known_header(name) == Some(KnownHeader::Vary) && !parse_vary_header(val, &mut fields, &mut count) {
            return true;
        }
    }
    false
}

#[inline]
fn eval_vary_any(sresp: &ScannedResponse<'_>, resp_headers: &[(&[u8], &[u8])]) -> bool {
    if !sresp.saw_vary() {
        return false;
    }
    if !sresp.multi_vary()
        && let Some(val) = sresp.first_vary
        && let Some(single) = try_single_vary_token(val)
    {
        return single.is_none();
    }
    eval_vary_any_multi(sresp.first_vary, sresp.multi_vary(), resp_headers)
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

const META_STORABLE: u8 = 1 << 0;
const META_VARY_ANY: u8 = 1 << 1;
const META_SAW_EXPIRES: u8 = 1 << 2;
const META_EXPIRES_INVALID: u8 = 1 << 3;
const META_REQ_HAD_AUTH: u8 = 1 << 4;

/// Compact, `Copy`, allocation-free RFC 9111 cache policy metadata.
///
/// Captures storability, precomputed initial age and freshness lifetime, staleness, and
/// `Cache-Control` directive decisions without requiring `alloc` or `std`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct CachePolicyMeta {
    options: CacheOptions,
    response_time: u64,
    initial_age: u64,
    freshness_lifetime: u64,
    date: Option<HttpDate>,
    last_modified: Option<HttpDate>,
    expires: Option<HttpDate>,
    response_cc: CacheControl,
    status: u16,
    flags: u8,
}

const _: () = assert!(core::mem::size_of::<CachePolicyMeta>() <= 160);

impl CachePolicyMeta {
    /// Evaluates RFC 9111 cache policy metadata from a request/response pair in a single pass
    /// without allocating.
    #[inline]
    pub fn evaluate(req: &CacheRequest<'_>, resp: &CacheResponse<'_>, options: CacheOptions, request_time: u64, response_time: u64) -> Self {
        let sreq = scan_request_headers(req.headers);
        let sresp = scan_response_headers(resp.headers);
        let storable = !sresp.invalid_cc() && evaluate_storable(req.method, resp.status, sreq.cc, sreq.has_authorization, sresp.cc, sresp.saw_expires(), &options);
        let vary_any = eval_vary_any(&sresp, resp.headers);
        Self::from_scanned(resp.status, &sreq, &sresp, storable, vary_any, options, (request_time, response_time))
    }

    #[inline]
    const fn build_flags(storable: bool, vary_any: bool, saw_expires: bool, expires_invalid: bool, req_had_authorization: bool) -> u8 {
        let mut f = 0u8;
        if storable {
            f |= META_STORABLE;
        }
        if vary_any {
            f |= META_VARY_ANY;
        }
        if saw_expires {
            f |= META_SAW_EXPIRES;
        }
        if expires_invalid {
            f |= META_EXPIRES_INVALID;
        }
        if req_had_authorization {
            f |= META_REQ_HAD_AUTH;
        }
        f
    }

    #[inline]
    fn from_scanned(status: u16, sreq: &ScannedRequest<'_>, sresp: &ScannedResponse<'_>, storable: bool, vary_any: bool, options: CacheOptions, (request_time, response_time): (u64, u64)) -> Self {
        let initial_age = compute_initial_age(sresp.date, sresp.age, request_time, response_time);
        let freshness_lifetime = calculate_freshness_lifetime(sresp.cc, status, sresp.date, sresp.expires_header(), sresp.last_modified, response_time, &options);
        let flags = Self::build_flags(storable, vary_any, sresp.saw_expires(), sresp.expires_invalid(), sreq.has_authorization);
        Self { options, response_time, initial_age, freshness_lifetime, date: sresp.date, last_modified: sresp.last_modified, expires: sresp.expires, response_cc: sresp.cc, status, flags }
    }

    #[cfg(feature = "alloc")]
    #[inline]
    const fn set_storable(&mut self, storable: bool) {
        if storable {
            self.flags |= META_STORABLE;
        } else {
            self.flags &= !META_STORABLE;
        }
    }

    #[cfg(feature = "alloc")]
    #[inline]
    const fn saw_expires(&self) -> bool {
        (self.flags & META_SAW_EXPIRES) != 0
    }

    #[cfg(feature = "alloc")]
    #[inline]
    const fn expires_invalid(&self) -> bool {
        (self.flags & META_EXPIRES_INVALID) != 0
    }

    #[cfg(feature = "alloc")]
    #[inline]
    const fn req_had_authorization(&self) -> bool {
        (self.flags & META_REQ_HAD_AUTH) != 0
    }

    /// Returns `true` if the response is storable according to RFC 9111 §3.
    #[inline]
    pub const fn is_storable(&self) -> bool {
        (self.flags & META_STORABLE) != 0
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
        (self.flags & META_VARY_ANY) != 0
    }

    /// Returns the RFC 9111 §4.2.3 current age in seconds at timestamp `now` (Unix epoch seconds).
    #[inline]
    pub const fn age(&self, now: u64) -> u64 {
        self.initial_age.saturating_add(now.saturating_sub(self.response_time))
    }

    /// Returns the RFC 9111 §4.2.1 / §4.2.2 freshness lifetime in seconds.
    #[inline]
    pub const fn freshness_lifetime(&self) -> u64 {
        self.freshness_lifetime
    }

    /// Returns remaining fresh time-to-live in seconds at `now` (`0` if stale, non-storable,
    /// or `no-cache`).
    #[inline]
    pub const fn time_to_live(&self, now: u64) -> u64 {
        if !self.is_storable() || self.response_cc.no_cache() {
            return 0;
        }
        self.freshness_lifetime.saturating_sub(self.age(now))
    }

    /// Returns `true` if the stored response is stale (or requires revalidation) at `now`.
    #[inline]
    pub const fn stale(&self, now: u64) -> bool {
        !self.is_storable() || self.response_cc.no_cache() || self.age(now) >= self.freshness_lifetime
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
        if !self.is_storable() || self.response_cc.no_cache() || self.forbids_stale() {
            return false;
        }
        let Some(swr) = self.response_cc.stale_while_revalidate else {
            return false;
        };
        let age = self.age(now);
        age >= self.freshness_lifetime && age < self.freshness_lifetime.saturating_add(swr as u64)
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
        if !self.is_storable() || self.response_cc.no_cache() {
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
        age >= self.freshness_lifetime && age < self.freshness_lifetime.saturating_add(window as u64)
    }

    /// Evaluates whether this stored response's freshness satisfies an incoming request's
    /// `Cache-Control` directives at `now` without revalidation (RFC 9111 §4 & §5.2.1).
    ///
    /// Note: callers using [`CachePolicyMeta`] directly are responsible for target and `Vary`
    /// matching (e.g. via [`vary_matches`]).
    #[inline]
    pub const fn satisfies_freshness(&self, req_cc: CacheControl, now: u64) -> bool {
        if !self.is_storable() || self.response_cc.no_cache() || req_cc.no_cache() {
            return false;
        }
        let age = self.age(now);
        let lifetime = self.freshness_lifetime;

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
const RANGE_NONE: ByteRange = ByteRange { off: 0, len: u32::MAX };

#[cfg(feature = "alloc")]
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
struct ByteRange {
    off: u32,
    len: u32,
}

#[cfg(feature = "alloc")]
impl ByteRange {
    #[inline]
    const fn is_some(self) -> bool {
        self.len != u32::MAX
    }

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
}

#[cfg(feature = "alloc")]
impl VaryEntry {
    #[inline]
    const fn is_present(self) -> bool {
        self.value.is_some()
    }
}

#[cfg(feature = "alloc")]
#[inline]
fn push_exact(buf: &mut Vec<u8>, bytes: &[u8]) -> ByteRange {
    let off = buf.len() as u32;
    buf.extend_from_slice(bytes);
    ByteRange { off, len: bytes.len() as u32 }
}

#[cfg(feature = "alloc")]
#[inline]
fn normalized_single_info(val: &[u8]) -> (&[u8], usize, bool) {
    let trimmed = trim_ows(val);
    let mut len = 0usize;
    let mut i = 0usize;
    let mut already_norm = true;
    while i < trimmed.len() {
        let b = trimmed[i];
        i += 1;
        if is_ows(b) {
            if b == b'\t' {
                already_norm = false;
            }
            let start = i;
            while i < trimmed.len() && is_ows(trimmed[i]) {
                i += 1;
            }
            if i > start {
                already_norm = false;
            }
            len += 1;
        } else {
            len += 1;
        }
    }
    (trimmed, len, already_norm)
}

#[cfg(feature = "alloc")]
#[inline]
fn push_normalized_single(buf: &mut Vec<u8>, trimmed: &[u8], already_norm: bool) -> ByteRange {
    let off = buf.len();
    if already_norm {
        buf.extend_from_slice(trimmed);
    } else {
        let mut i = 0usize;
        while i < trimmed.len() {
            let b = trimmed[i];
            i += 1;
            if is_ows(b) {
                while i < trimmed.len() && is_ows(trimmed[i]) {
                    i += 1;
                }
                buf.push(b' ');
            } else {
                buf.push(b);
            }
        }
    }
    ByteRange { off: off as u32, len: (buf.len() - off) as u32 }
}

#[cfg(feature = "alloc")]
#[inline]
fn validated_etag_weak_eq(a: &[u8], b: &[u8]) -> bool {
    let a_quoted = match a.strip_prefix(b"W/") {
        Some(s) => s,
        None => a,
    };
    let b_quoted = match b.strip_prefix(b"W/") {
        Some(s) => s,
        None => b,
    };
    a_quoted == b_quoted
}

#[cfg(feature = "alloc")]
enum VarySource<'a> {
    None,
    FromHeaders { fields: &'a [&'a [u8]], req_headers: &'a [(&'a [u8], &'a [u8])] },
    CopyExisting { entries: &'a [VaryEntry], old_buf: &'a [u8] },
}

#[cfg(feature = "alloc")]
fn pack_policy_arena(meta: CachePolicyMeta, method_bytes: &[u8], uri_bytes: &[u8], host_bytes: Option<&[u8]>, etag_bytes: Option<&[u8]>, vary_src: VarySource<'_>) -> Option<CachePolicy> {
    let cap = meta.options.max_stored_bytes;
    let max_total = if cap < u32::MAX as usize { cap } else { (u32::MAX - 1) as usize };

    let mut total = method_bytes.len().checked_add(uri_bytes.len())?;
    if let Some(h) = host_bytes {
        total = total.checked_add(h.len())?;
    }
    if let Some(e) = etag_bytes {
        total = total.checked_add(e.len())?;
    }
    if total > max_total {
        return None;
    }

    match vary_src {
        VarySource::None => {
            let mut buf = Vec::with_capacity(total);
            let method = push_exact(&mut buf, method_bytes);
            let uri = push_exact(&mut buf, uri_bytes);
            let host = match host_bytes {
                Some(h) => push_exact(&mut buf, h),
                None => RANGE_NONE,
            };
            let etag = match etag_bytes {
                Some(e) => push_exact(&mut buf, e),
                None => RANGE_NONE,
            };
            Some(CachePolicy { meta, buf, method, uri, host, etag, vary: Vec::new() })
        }
        VarySource::FromHeaders { fields, req_headers } => {
            let mut first_idx = [u32::MAX; MAX_VARY_FIELDS];
            let multi_mask = index_vary_headers(fields, req_headers, &mut first_idx);
            let mut norm_flags = 0u16;

            for (k, &field) in fields.iter().enumerate() {
                total = total.checked_add(field.len())?;
                if first_idx[k] != u32::MAX {
                    let bit = 1u16 << k;
                    let val_len = if (multi_mask & bit) == 0 {
                        let (_, len, already_norm) = normalized_single_info(req_headers[first_idx[k] as usize].1);
                        if already_norm {
                            norm_flags |= bit;
                        }
                        len
                    } else {
                        let (iter, _) = NormalizedHeaderByteIter::new(field, &req_headers[first_idx[k] as usize..]);
                        iter.count()
                    };
                    total = total.checked_add(val_len)?;
                }
                if total > max_total {
                    return None;
                }
            }

            let mut buf = Vec::with_capacity(total);
            let method = push_exact(&mut buf, method_bytes);
            let uri = push_exact(&mut buf, uri_bytes);
            let host = match host_bytes {
                Some(h) => push_exact(&mut buf, h),
                None => RANGE_NONE,
            };
            let etag = match etag_bytes {
                Some(e) => push_exact(&mut buf, e),
                None => RANGE_NONE,
            };
            let mut vary = Vec::with_capacity(fields.len());
            for (k, &field) in fields.iter().enumerate() {
                let name = push_exact(&mut buf, field);
                let value = if first_idx[k] == u32::MAX {
                    RANGE_NONE
                } else {
                    let bit = 1u16 << k;
                    if (multi_mask & bit) == 0 {
                        let trimmed = trim_ows(req_headers[first_idx[k] as usize].1);
                        push_normalized_single(&mut buf, trimmed, (norm_flags & bit) != 0)
                    } else {
                        let off = buf.len();
                        let (iter, _) = NormalizedHeaderByteIter::new(field, &req_headers[first_idx[k] as usize..]);
                        buf.extend(iter);
                        ByteRange { off: off as u32, len: (buf.len() - off) as u32 }
                    }
                };
                vary.push(VaryEntry { name, value });
            }
            Some(CachePolicy { meta, buf, method, uri, host, etag, vary })
        }
        VarySource::CopyExisting { entries, old_buf } => {
            for entry in entries {
                total = total.checked_add(entry.name.len as usize)?;
                if entry.is_present() {
                    total = total.checked_add(entry.value.len as usize)?;
                }
                if total > max_total {
                    return None;
                }
            }
            let mut buf = Vec::with_capacity(total);
            let method = push_exact(&mut buf, method_bytes);
            let uri = push_exact(&mut buf, uri_bytes);
            let host = match host_bytes {
                Some(h) => push_exact(&mut buf, h),
                None => RANGE_NONE,
            };
            let etag = match etag_bytes {
                Some(e) => push_exact(&mut buf, e),
                None => RANGE_NONE,
            };
            let mut vary = Vec::with_capacity(entries.len());
            for entry in entries {
                let name = push_exact(&mut buf, entry.name.get(old_buf));
                let value = if entry.is_present() { push_exact(&mut buf, entry.value.get(old_buf)) } else { RANGE_NONE };
                vary.push(VaryEntry { name, value });
            }
            Some(CachePolicy { meta, buf, method, uri, host, etag, vary })
        }
    }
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
    vary: Vec<VaryEntry>,
    method: ByteRange,
    uri: ByteRange,
    host: ByteRange,
    etag: ByteRange,
}

#[cfg(feature = "alloc")]
const _: () = assert!(core::mem::size_of::<CachePolicy>() <= 256);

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
        let storable = !sresp.invalid_cc() && evaluate_storable(req.method, resp.status, sreq.cc, sreq.has_authorization, sresp.cc, sresp.saw_expires(), &options);

        if !storable {
            let vary_any = eval_vary_any(&sresp, resp.headers);
            let meta = CachePolicyMeta::from_scanned(resp.status, &sreq, &sresp, false, vary_any, options, (request_time, response_time));
            return Self::non_storable(meta);
        }

        if !sresp.saw_vary() {
            let meta = CachePolicyMeta::from_scanned(resp.status, &sreq, &sresp, true, false, options, (request_time, response_time));
            return match pack_policy_arena(meta, req.method, req.uri, sreq.host, sresp.etag, VarySource::None) {
                Some(p) => p,
                None => Self::non_storable(meta),
            };
        }

        if !sresp.multi_vary()
            && let Some(val) = sresp.first_vary
            && let Some(single) = try_single_vary_token(val)
        {
            let vary_any = single.is_none();
            let meta = CachePolicyMeta::from_scanned(resp.status, &sreq, &sresp, true, vary_any, options, (request_time, response_time));
            let single_arr = [match single {
                Some(f) => f,
                None => b"",
            }];
            let vary_src = if vary_any { VarySource::None } else { VarySource::FromHeaders { fields: &single_arr, req_headers: req.headers } };
            return match pack_policy_arena(meta, req.method, req.uri, sreq.host, sresp.etag, vary_src) {
                Some(p) => p,
                None => Self::non_storable(meta),
            };
        }

        Self::build_with_multi_vary(req, resp, &sreq, &sresp, options, (request_time, response_time))
    }

    #[inline(never)]
    fn build_with_multi_vary(req: &CacheRequest<'_>, resp: &CacheResponse<'_>, sreq: &ScannedRequest<'_>, sresp: &ScannedResponse<'_>, options: CacheOptions, times: (u64, u64)) -> Self {
        let mut fields: [&[u8]; MAX_VARY_FIELDS] = [b""; MAX_VARY_FIELDS];
        let mut count = 0usize;
        let vary_any = if !sresp.multi_vary() {
            match sresp.first_vary {
                Some(val) => !parse_vary_header(val, &mut fields, &mut count),
                None => false,
            }
        } else {
            let mut any = false;
            for &(name, val) in resp.headers {
                if classify_known_header(name) == Some(KnownHeader::Vary) && !parse_vary_header(val, &mut fields, &mut count) {
                    any = true;
                    break;
                }
            }
            any
        };
        let meta = CachePolicyMeta::from_scanned(resp.status, sreq, sresp, true, vary_any, options, times);
        let vary_src = if vary_any || count == 0 { VarySource::None } else { VarySource::FromHeaders { fields: &fields[..count], req_headers: req.headers } };
        match pack_policy_arena(meta, req.method, req.uri, sreq.host, sresp.etag, vary_src) {
            Some(p) => p,
            None => Self::non_storable(meta),
        }
    }

    #[inline]
    fn non_storable(mut meta: CachePolicyMeta) -> Self {
        meta.set_storable(false);
        Self { meta, buf: Vec::new(), vary: Vec::new(), method: ByteRange::default(), uri: ByteRange::default(), host: RANGE_NONE, etag: RANGE_NONE }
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
        if self.etag.is_some() {
            Some(self.etag.get(&self.buf))
        } else {
            None
        }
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

    /// Single-pass request target, `Host`, `Vary`, and optional `Cache-Control`/`Pragma` scanner.
    ///
    /// Returns `Some(req_cc)` if `req` matches this policy, or `None` if it does not match.
    #[inline]
    fn match_request_inner(&self, req: &CacheRequest<'_>, parse_cc: bool) -> Option<CacheControl> {
        if !self.meta.is_storable() || self.meta.vary_any() {
            return None;
        }
        let stored_method = self.method.get(&self.buf);
        let method_ok = stored_method == req.method || (stored_method == b"GET" && req.method == b"HEAD");
        if !method_ok || self.uri.get(&self.buf) != req.uri {
            return None;
        }

        let mut req_cc = CacheControl::default();
        let mut saw_cc = false;
        let mut pragma_no_cache = false;
        let mut inc_host: Option<&[u8]> = None;

        if self.vary.is_empty() {
            for &(name, val) in req.headers {
                let Some(kh) = classify_known_header(name) else {
                    continue;
                };
                match kh {
                    KnownHeader::Host if inc_host.is_none() => {
                        let h = trim_ows(val);
                        if !h.is_empty() {
                            inc_host = Some(h);
                        }
                    }
                    KnownHeader::CacheControl if parse_cc => {
                        if let Ok(parsed) = parse_cache_control(val) {
                            saw_cc = true;
                            req_cc.merge(parsed);
                        }
                    }
                    KnownHeader::Pragma if parse_cc && !saw_cc && !pragma_no_cache && TokenListIter::new(val).any(|tok| crate::simd::eq_ci(tok, b"no-cache")) => {
                        pragma_no_cache = true;
                    }
                    _ => {}
                }
            }
            if !self.host_matches(inc_host) {
                return None;
            }
        } else {
            let mut first_idx = [u32::MAX; MAX_VARY_FIELDS];
            let mut multi_mask = 0u16;
            for (hdr_i, &(name, val)) in req.headers.iter().enumerate() {
                if let Some(kh) = classify_known_header(name) {
                    match kh {
                        KnownHeader::Host if inc_host.is_none() => {
                            let h = trim_ows(val);
                            if !h.is_empty() {
                                inc_host = Some(h);
                            }
                        }
                        KnownHeader::CacheControl if parse_cc => {
                            if let Ok(parsed) = parse_cache_control(val) {
                                saw_cc = true;
                                req_cc.merge(parsed);
                            }
                        }
                        KnownHeader::Pragma if parse_cc && !saw_cc && !pragma_no_cache && TokenListIter::new(val).any(|tok| crate::simd::eq_ci(tok, b"no-cache")) => {
                            pragma_no_cache = true;
                        }
                        _ => {}
                    }
                }
                for (k, entry) in self.vary.iter().enumerate() {
                    if crate::simd::eq_ci(name, entry.name.get(&self.buf)) {
                        if first_idx[k] == u32::MAX {
                            if hdr_i < u32::MAX as usize {
                                first_idx[k] = hdr_i as u32;
                            } else {
                                first_idx[k] = 0;
                                multi_mask |= 1u16 << k;
                            }
                        } else {
                            multi_mask |= 1u16 << k;
                        }
                        break;
                    }
                }
            }
            if !self.host_matches(inc_host) {
                return None;
            }
            for (k, entry) in self.vary.iter().enumerate() {
                let present = first_idx[k] != u32::MAX;
                if present != entry.is_present() {
                    return None;
                }
                if !present {
                    continue;
                }
                let expected = entry.value.get(&self.buf);
                let bit = 1u16 << k;
                if (multi_mask & bit) == 0 {
                    if !eq_normalized_single(req.headers[first_idx[k] as usize].1, expected) {
                        return None;
                    }
                } else {
                    let field_name = entry.name.get(&self.buf);
                    let (mut iter, _) = NormalizedHeaderByteIter::new(field_name, &req.headers[first_idx[k] as usize..]);
                    if !iter.by_ref().eq(expected.iter().copied()) {
                        return None;
                    }
                }
            }
        }

        if parse_cc && !saw_cc && pragma_no_cache {
            req_cc = req_cc.with_no_cache(true);
        }
        Some(req_cc)
    }

    #[inline]
    fn host_matches(&self, inc_host: Option<&[u8]>) -> bool {
        match (self.host.is_some(), inc_host) {
            (true, Some(ih)) => crate::simd::eq_ci(self.host.get(&self.buf), ih),
            (false, None) => true,
            _ => false,
        }
    }

    /// Returns `true` if this policy matches `req`'s method, URI, `Host`, and RFC 9111 §4.1
    /// `Vary` selecting headers.
    ///
    /// - A stored `GET` response matches both `GET` and `HEAD` requests (RFC 9111 §4.3.5).
    /// - `Vary: *` always returns `false`.
    /// - Selecting header names are compared ASCII case-insensitively and values are OWS-normalized
    ///   and comma-combined across repeated lines without allocation.
    pub fn matches_request(&self, req: &CacheRequest<'_>) -> bool {
        self.match_request_inner(req, false).is_some()
    }

    /// Returns `true` if the stored response can satisfy `req` at `now` without revalidation
    /// (RFC 9111 §4).
    pub fn satisfies_without_revalidation(&self, req: &CacheRequest<'_>, now: u64) -> bool {
        if self.meta.response_cc.no_cache() {
            return false;
        }
        let Some(req_cc) = self.match_request_inner(req, true) else {
            return false;
        };
        self.meta.satisfies_freshness(req_cc, now)
    }

    /// Returns `true` if the stored response matches `req` and may be served stale on origin
    /// error per RFC 5861 `stale-if-error` (honoring both response and request directives).
    pub fn satisfies_on_error(&self, req: &CacheRequest<'_>, now: u64) -> bool {
        if self.meta.response_cc.no_cache() {
            return false;
        }
        let Some(req_cc) = self.match_request_inner(req, true) else {
            return false;
        };
        self.meta.stale_if_error_with_request(req_cc, now)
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
    ///   adopts the `304`'s `Age`), preserves the stored `Date` when the `304` omits `Date`
    ///   (RFC 9111 §3.2), updates any `Cache-Control`, `Expires`, `Date`, `ETag`, `Last-Modified`,
    ///   and `Vary` headers provided in the `304`, and returns `modified = false`.
    /// - On a non-storable cached policy, `304 Not Modified` never resurrects the entry.
    /// - On `200 OK` (or any non-`304` status, or a `304` whose `ETag` does not weak-match the
    ///   stored `ETag`), builds a fresh policy and returns `modified = true`.
    ///
    /// ```
    /// use marbhttp_header::cache::{CachePolicy, CacheRequest, CacheResponse};
    ///
    /// let req = CacheRequest::new(b"GET", b"/doc", &[]);
    /// let t0 = 1_445_412_480;
    /// let resp = CacheResponse::new(
    ///     200,
    ///     &[
    ///         (b"Date", b"Wed, 21 Oct 2015 07:28:00 GMT"),
    ///         (b"ETag", b"\"v1\""),
    ///         (b"Cache-Control", b"public, max-age=60"),
    ///     ],
    /// );
    /// let policy = CachePolicy::new(&req, &resp, t0);
    /// let resp_304 = CacheResponse::new(304, &[(b"Cache-Control", b"public, max-age=300")]);
    /// let reval = policy.revalidated_policy_at(&req, &resp_304, t0 + 118, t0 + 120);
    /// assert!(!reval.modified);
    /// assert!(reval.policy.is_storable());
    /// assert_eq!(reval.policy.date(), policy.date());
    /// assert_eq!(reval.policy.freshness_lifetime(), 300);
    /// ```
    pub fn revalidated_policy_at(&self, req: &CacheRequest<'_>, resp: &CacheResponse<'_>, request_time: u64, response_time: u64) -> RevalidationResult {
        if resp.status != 304 {
            return RevalidationResult { policy: Self::with_options(req, resp, self.meta.options, request_time, response_time), modified: true };
        }
        if !self.meta.is_storable() {
            return RevalidationResult { policy: Self::non_storable(self.meta), modified: false };
        }

        let sreq = scan_request_headers(req.headers);
        let sresp = scan_response_headers(resp.headers);

        let old_etag = self.etag();
        if let (Some(old_raw), Some(new_raw)) = (old_etag, sresp.etag)
            && !validated_etag_weak_eq(old_raw, new_raw)
        {
            return RevalidationResult { policy: Self::non_storable(self.meta), modified: true };
        }

        let merged_cc = if sresp.saw_cc() { sresp.cc } else { self.meta.response_cc };
        let (merged_expires, merged_saw_expires, merged_expires_invalid) =
            if sresp.saw_expires() { (sresp.expires, true, sresp.expires_invalid()) } else { (self.meta.expires, self.meta.saw_expires(), self.meta.expires_invalid()) };
        let merged_date = sresp.date.or(self.meta.date);
        let merged_last_modified = sresp.last_modified.or(self.meta.last_modified);
        let req_has_auth = self.meta.req_had_authorization() || sreq.has_authorization;
        let stored_method = self.method.get(&self.buf);

        let storable = !sresp.invalid_cc() && evaluate_storable(stored_method, self.meta.status, sreq.cc, req_has_auth, merged_cc, merged_saw_expires, &self.meta.options);

        let expires_hdr = if merged_expires_invalid {
            ExpiresHeader::Invalid
        } else if let Some(d) = merged_expires {
            ExpiresHeader::Valid(d)
        } else {
            ExpiresHeader::Absent
        };
        let initial_age = compute_initial_age(sresp.date, sresp.age, request_time, response_time);
        let freshness_lifetime = calculate_freshness_lifetime(merged_cc, self.meta.status, merged_date, expires_hdr, merged_last_modified, response_time, &self.meta.options);

        if !storable {
            let merged_vary_any = if sresp.saw_vary() { eval_vary_any(&sresp, resp.headers) } else { self.meta.vary_any() };
            let flags = CachePolicyMeta::build_flags(false, merged_vary_any, merged_saw_expires, merged_expires_invalid, req_has_auth);
            let merged_meta = CachePolicyMeta {
                options: self.meta.options,
                response_time,
                initial_age,
                freshness_lifetime,
                date: merged_date,
                last_modified: merged_last_modified,
                expires: merged_expires,
                response_cc: merged_cc,
                status: self.meta.status,
                flags,
            };
            return RevalidationResult { policy: Self::non_storable(merged_meta), modified: false };
        }

        let etag_unchanged = match (old_etag, sresp.etag) {
            (_, None) => true,
            (Some(old), Some(new)) => old == new,
            (None, Some(_)) => false,
        };

        // Fast path: unchanged ETag and no new Vary header — reuse existing packed arena directly.
        if !sresp.saw_vary() && etag_unchanged {
            let flags = CachePolicyMeta::build_flags(true, self.meta.vary_any(), merged_saw_expires, merged_expires_invalid, req_has_auth);
            let merged_meta = CachePolicyMeta {
                options: self.meta.options,
                response_time,
                initial_age,
                freshness_lifetime,
                date: merged_date,
                last_modified: merged_last_modified,
                expires: merged_expires,
                response_cc: merged_cc,
                status: self.meta.status,
                flags,
            };
            return RevalidationResult { policy: Self { meta: merged_meta, buf: self.buf.clone(), vary: self.vary.clone(), method: self.method, uri: self.uri, host: self.host, etag: self.etag }, modified: false };
        }

        let stored_uri = self.uri.get(&self.buf);
        let stored_host = if self.host.is_some() { Some(self.host.get(&self.buf)) } else { None };
        let merged_etag = sresp.etag.or(old_etag);

        if !sresp.saw_vary() {
            let merged_vary_any = self.meta.vary_any();
            let flags = CachePolicyMeta::build_flags(true, merged_vary_any, merged_saw_expires, merged_expires_invalid, req_has_auth);
            let merged_meta = CachePolicyMeta {
                options: self.meta.options,
                response_time,
                initial_age,
                freshness_lifetime,
                date: merged_date,
                last_modified: merged_last_modified,
                expires: merged_expires,
                response_cc: merged_cc,
                status: self.meta.status,
                flags,
            };
            let vary_src = if merged_vary_any || self.vary.is_empty() { VarySource::None } else { VarySource::CopyExisting { entries: &self.vary, old_buf: &self.buf } };
            let policy = match pack_policy_arena(merged_meta, stored_method, stored_uri, stored_host, merged_etag, vary_src) {
                Some(p) => p,
                None => Self::non_storable(merged_meta),
            };
            return RevalidationResult { policy, modified: false };
        }

        if !sresp.multi_vary()
            && let Some(val) = sresp.first_vary
            && let Some(single) = try_single_vary_token(val)
        {
            let vary_any = single.is_none();
            let flags = CachePolicyMeta::build_flags(true, vary_any, merged_saw_expires, merged_expires_invalid, req_has_auth);
            let merged_meta = CachePolicyMeta {
                options: self.meta.options,
                response_time,
                initial_age,
                freshness_lifetime,
                date: merged_date,
                last_modified: merged_last_modified,
                expires: merged_expires,
                response_cc: merged_cc,
                status: self.meta.status,
                flags,
            };
            let single_arr = [match single {
                Some(f) => f,
                None => b"",
            }];
            let vary_src = if vary_any { VarySource::None } else { VarySource::FromHeaders { fields: &single_arr, req_headers: req.headers } };
            let policy = match pack_policy_arena(merged_meta, stored_method, stored_uri, stored_host, merged_etag, vary_src) {
                Some(p) => p,
                None => Self::non_storable(merged_meta),
            };
            return RevalidationResult { policy, modified: false };
        }

        let policy = self.revalidate_with_multi_vary(
            req,
            resp,
            &sresp,
            CachePolicyMeta {
                options: self.meta.options,
                response_time,
                initial_age,
                freshness_lifetime,
                date: merged_date,
                last_modified: merged_last_modified,
                expires: merged_expires,
                response_cc: merged_cc,
                status: self.meta.status,
                flags: CachePolicyMeta::build_flags(true, false, merged_saw_expires, merged_expires_invalid, req_has_auth),
            },
            merged_etag,
        );
        RevalidationResult { policy, modified: false }
    }

    #[inline(never)]
    fn revalidate_with_multi_vary(&self, req: &CacheRequest<'_>, resp: &CacheResponse<'_>, sresp: &ScannedResponse<'_>, mut merged_meta: CachePolicyMeta, merged_etag: Option<&[u8]>) -> Self {
        let mut fields: [&[u8]; MAX_VARY_FIELDS] = [b""; MAX_VARY_FIELDS];
        let mut count = 0usize;
        let vary_any = if !sresp.multi_vary() {
            match sresp.first_vary {
                Some(val) => !parse_vary_header(val, &mut fields, &mut count),
                None => false,
            }
        } else {
            let mut any = false;
            for &(name, val) in resp.headers {
                if classify_known_header(name) == Some(KnownHeader::Vary) && !parse_vary_header(val, &mut fields, &mut count) {
                    any = true;
                    break;
                }
            }
            any
        };
        if vary_any {
            merged_meta.flags |= META_VARY_ANY;
        }
        let stored_method = self.method.get(&self.buf);
        let stored_uri = self.uri.get(&self.buf);
        let stored_host = if self.host.is_some() { Some(self.host.get(&self.buf)) } else { None };
        let vary_src = if vary_any || count == 0 { VarySource::None } else { VarySource::FromHeaders { fields: &fields[..count], req_headers: req.headers } };
        match pack_policy_arena(merged_meta, stored_method, stored_uri, stored_host, merged_etag, vary_src) {
            Some(p) => p,
            None => Self::non_storable(merged_meta),
        }
    }
}
