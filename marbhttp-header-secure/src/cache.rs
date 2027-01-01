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
//! use marbhttp_header_secure::cache::{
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
use crate::trim_ows;
use crate::{classify_known_header, KnownHeader, TokenListIter};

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
/// use marbhttp_header_secure::cache::CacheOptions;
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
        Self::shared().with_shared(false)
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
    const MASK_2XX: u64 = 0x1FF | (1u64 << 26); // 200..=208, 226
    const MASK_3XX: u64 = 0b1_1010_1111; // 300..=303, 305, 307, 308
    const MASK_4XX: u64 = ((1u64 << 19) - 1) | (0x3F << 21) | (1u64 << 28) | (1u64 << 29) | (1u64 << 31) | (1u64 << 51);
    const MASK_5XX: u64 = 0x1FF | (1u64 << 10) | (1u64 << 11); // 500..=508, 510, 511
    match status {
        200..=226 => (MASK_2XX & (1u64 << (status - 200))) != 0,
        300..=308 => (MASK_3XX & (1u64 << (status - 300))) != 0,
        400..=451 => (MASK_4XX & (1u64 << (status - 400))) != 0,
        500..=511 => (MASK_5XX & (1u64 << (status - 500))) != 0,
        _ => false,
    }
}

/// Returns `true` if `method` is cacheable by default per RFC 9111 §3 and `draft-ietf-httpbis-safe-method-w-body` (`GET`, `HEAD`, or `QUERY`).
#[inline]
pub const fn is_cacheable_method(method: &[u8]) -> bool {
    matches!(method, b"GET" | b"HEAD" | b"QUERY")
}

#[inline]
const fn expires_from_parts(expires: Option<HttpDate>, invalid: bool) -> ExpiresHeader {
    if invalid {
        ExpiresHeader::Invalid
    } else if let Some(d) = expires {
        ExpiresHeader::Valid(d)
    } else {
        ExpiresHeader::Absent
    }
}

#[inline]
const fn compute_initial_age(date: Option<HttpDate>, age_header: u32, request_time: u64, response_time: u64) -> u64 {
    let apparent_age = match date {
        Some(d) if d.to_unix_secs() > 0 => response_time.saturating_sub(d.to_unix_secs() as u64),
        Some(_) => response_time,
        None => 0,
    };
    let corrected_age = (age_header as u64).saturating_add(response_time.saturating_sub(request_time));
    if apparent_age > corrected_age {
        apparent_age
    } else {
        corrected_age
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

/// Slice-chunk cursor over the OWS-normalized, comma-combined value of all request headers
/// matching `field_name` (ASCII case-insensitive). Yields whole non-OWS runs and `b" "`/`b", "`
/// slices instead of individual bytes.
struct NormalizedChunkIter<'a> {
    field_name: &'a [u8],
    headers: &'a [(&'a [u8], &'a [u8])],
    hdr_idx: usize,
    cur: &'a [u8],
    pos: usize,
    pending_sep: bool,
    saw_any: bool,
}

impl<'a> NormalizedChunkIter<'a> {
    #[inline]
    fn new(field_name: &'a [u8], headers: &'a [(&'a [u8], &'a [u8])]) -> Self {
        let mut it = Self { field_name, headers, hdr_idx: 0, cur: b"", pos: 0, pending_sep: false, saw_any: false };
        it.advance_header();
        it
    }

    #[inline]
    fn advance_header(&mut self) -> bool {
        while self.hdr_idx < self.headers.len() {
            let (name, val) = self.headers[self.hdr_idx];
            self.hdr_idx += 1;
            if crate::_swar::eq_ascii_ci(name, self.field_name) {
                self.cur = trim_ows(val);
                self.pos = 0;
                if self.saw_any {
                    self.pending_sep = true;
                } else {
                    self.saw_any = true;
                }
                return true;
            }
        }
        false
    }

    #[inline]
    fn next_chunk(&mut self) -> Option<&'a [u8]> {
        loop {
            if self.pending_sep {
                self.pending_sep = false;
                return Some(b", ");
            }
            if self.pos < self.cur.len() {
                let b = self.cur[self.pos];
                if is_ows(b) {
                    self.pos += 1;
                    while self.pos < self.cur.len() && is_ows(self.cur[self.pos]) {
                        self.pos += 1;
                    }
                    return Some(b" ");
                }
                let start = self.pos;
                self.pos += 1;
                while self.pos < self.cur.len() && !is_ows(self.cur[self.pos]) {
                    self.pos += 1;
                }
                return Some(&self.cur[start..self.pos]);
            }
            if !self.advance_header() {
                return None;
            }
        }
    }
}

/// Slice-based comparison of two multi-line selecting header streams under OWS normalization.
#[inline]
fn eq_normalized_multi_pair(field_name: &[u8], a_headers: &[(&[u8], &[u8])], b_headers: &[(&[u8], &[u8])]) -> bool {
    let mut a_it = NormalizedChunkIter::new(field_name, a_headers);
    let mut b_it = NormalizedChunkIter::new(field_name, b_headers);
    let (mut a_rem, mut b_rem) = (b"".as_slice(), b"".as_slice());
    loop {
        if a_rem.is_empty() {
            match a_it.next_chunk() {
                Some(c) => a_rem = c,
                None => return b_rem.is_empty() && b_it.next_chunk().is_none(),
            }
        }
        if b_rem.is_empty() {
            match b_it.next_chunk() {
                Some(c) => b_rem = c,
                None => return false,
            }
        }
        let n = a_rem.len().min(b_rem.len());
        if a_rem[..n] != b_rem[..n] {
            return false;
        }
        a_rem = &a_rem[n..];
        b_rem = &b_rem[n..];
    }
}

/// Slice-based comparison of a multi-line selecting header against an already-normalized slice.
#[cfg(feature = "alloc")]
#[inline]
fn eq_normalized_multi(field_name: &[u8], headers: &[(&[u8], &[u8])], expected: &[u8]) -> bool {
    let mut iter = NormalizedChunkIter::new(field_name, headers);
    let mut pos = 0usize;
    while let Some(chunk) = iter.next_chunk() {
        if expected.get(pos..pos + chunk.len()) != Some(chunk) {
            return false;
        }
        pos += chunk.len();
    }
    pos == expected.len()
}

#[inline]
fn next_norm_byte(s: &[u8], i: &mut usize) -> Option<u8> {
    let b = *s.get(*i)?;
    *i += 1;
    if is_ows(b) {
        while *i < s.len() && is_ows(s[*i]) {
            *i += 1;
        }
        Some(b' ')
    } else {
        Some(b)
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
    let (mut i, mut j) = (0usize, 0usize);
    while let Some(b) = next_norm_byte(trimmed, &mut i) {
        if expected.get(j) != Some(&b) {
            return false;
        }
        j += 1;
    }
    j == expected.len()
}

/// Fast single-value comparison of two raw header values under OWS normalization.
#[inline]
fn eq_normalized_pair(a: &[u8], b: &[u8]) -> bool {
    let (ta, tb) = (trim_ows(a), trim_ows(b));
    if ta == tb {
        return true;
    }
    let (mut i, mut j) = (0usize, 0usize);
    loop {
        match (next_norm_byte(ta, &mut i), next_norm_byte(tb, &mut j)) {
            (None, None) => return true,
            (Some(ba), Some(bb)) if ba == bb => {}
            _ => return false,
        }
    }
}

/// Single-pass parser, validator, and deduplicator for a `Vary` header value.
///
/// Returns `false` if `val` is invalid, contains `*`, is empty, or exceeds `fields.len()`.
#[inline]
fn parse_vary_header_masked<'a>(val: &'a [u8], fields: &mut [&'a [u8]], count: &mut usize, len_mask: &mut u64, first_mask: &mut u32) -> bool {
    let b = trim_ows(val);
    let mut i = 0usize;
    let mut saw_any = false;
    while i < b.len() {
        i = crate::_swar::skip_ows_sep(b, i, b',');
        if i >= b.len() {
            break;
        }
        let s = i;
        i = crate::_swar::scan_token_end(b, i);
        if i == s {
            return false;
        }
        saw_any = true;
        let field = &b[s..i];
        if field == b"*" {
            return false;
        }
        i = crate::_swar::skip_ows(b, i);
        if i < b.len() {
            if b[i] != b',' {
                return false;
            }
            i += 1;
        }
        let lb = 1u64 << field.len().min(63);
        let fb = 1u32 << (field[0] & 31);
        let maybe_dup = (*len_mask & lb) != 0 && (*first_mask & fb) != 0;
        if !maybe_dup || !fields[..*count].iter().any(|&f| crate::_swar::eq_ascii_ci(f, field)) {
            if *count >= fields.len() {
                return false;
            }
            fields[*count] = field;
            *count += 1;
            *len_mask |= lb;
            *first_mask |= fb;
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
    if crate::_swar::scan_token_end(b, 0) == b.len() {
        if b == b"*" {
            Some(None)
        } else {
            Some(Some(b))
        }
    } else {
        None
    }
}

#[inline]
fn record_vary_hit(first_idx: &mut [u32; MAX_VARY_FIELDS], multi_mask: &mut u16, k: usize, hdr_i: usize) {
    if first_idx[k] == u32::MAX {
        if hdr_i < u32::MAX as usize {
            first_idx[k] = hdr_i as u32;
        } else {
            first_idx[k] = 0;
            *multi_mask |= 1u16 << k;
        }
    } else {
        *multi_mask |= 1u16 << k;
    }
}

const VARY_SLOT_MAP_LEN: usize = 32;
const VARY_SLOT_MAP_MASK: usize = VARY_SLOT_MAP_LEN - 1;

#[inline(always)]
fn vary_name_hash(name: &[u8]) -> usize {
    let len = name.len();
    let b0 = (name[0] | 0x20) as u32;
    let bl = (name[len - 1] | 0x20) as u32;
    let bm = (name[len >> 1] | 0x20) as u32;
    let b2 = (name[len.saturating_sub(2)] | 0x20) as u32;
    let h = (len as u32).wrapping_mul(0x9e37_79b1) ^ (b0 | (bl << 8) | (bm << 16) | (b2 << 24));
    ((h ^ (h >> 16)).wrapping_mul(0x045d_9f3b) >> 27) as usize
}

#[inline]
fn build_vary_slot_map(fields: &[&[u8]]) -> [u8; VARY_SLOT_MAP_LEN] {
    let mut slots = [0u8; VARY_SLOT_MAP_LEN];
    for (k, &field) in fields.iter().enumerate() {
        if field.is_empty() {
            continue;
        }
        let mut idx = vary_name_hash(field) & VARY_SLOT_MAP_MASK;
        while slots[idx] != 0 {
            idx = (idx + 1) & VARY_SLOT_MAP_MASK;
        }
        slots[idx] = (k + 1) as u8;
    }
    slots
}

#[inline(always)]
fn lookup_vary_slot<'a>(slots: &[u8; VARY_SLOT_MAP_LEN], name: &[u8], mut field_at: impl FnMut(usize) -> &'a [u8]) -> Option<usize> {
    let mut idx = vary_name_hash(name) & VARY_SLOT_MAP_MASK;
    loop {
        let entry = slots[idx];
        if entry == 0 {
            return None;
        }
        let k = (entry - 1) as usize;
        if crate::_swar::eq_ascii_ci(name, field_at(k)) {
            return Some(k);
        }
        idx = (idx + 1) & VARY_SLOT_MAP_MASK;
    }
}

/// Looks up `name` in the `Vary` field set using O(1) length/first-byte filters and an optional slot map.
#[inline(always)]
fn match_vary_field_slot<'a>(name: &[u8], vary_count: usize, len_mask: u64, first_mask: u32, slot_map: Option<&[u8; VARY_SLOT_MAP_LEN]>, mut field_at: impl FnMut(usize) -> &'a [u8]) -> Option<usize> {
    if name.is_empty() || (len_mask & (1u64 << name.len().min(63))) == 0 || (first_mask & (1u32 << (name[0] & 31))) == 0 {
        return None;
    }
    if let Some(slots) = slot_map {
        lookup_vary_slot(slots, name, field_at)
    } else {
        (0..vary_count).find(|&k| crate::_swar::eq_ascii_ci(name, field_at(k)))
    }
}

/// Indexes `headers` in a single pass against `fields`, recording the first matching header index
/// (`u32::MAX` if absent), optional per-field match bitmasks, and a bitmask of fields with multiple matches.
#[inline(always)]
fn index_vary_headers(
    fields: &[&[u8]], len_mask: u64, first_mask: u32, slot_map: Option<&[u8; VARY_SLOT_MAP_LEN]>, headers: &[(&[u8], &[u8])], first_idx: &mut [u32; MAX_VARY_FIELDS], mut match_masks: Option<&mut [u64; MAX_VARY_FIELDS]>,
) -> u16 {
    let mut multi_mask = 0u16;
    for (hdr_i, &(name, _)) in headers.iter().enumerate() {
        if let Some(k) = match_vary_field_slot(name, fields.len(), len_mask, first_mask, slot_map, |i| fields[i]) {
            record_vary_hit(first_idx, &mut multi_mask, k, hdr_i);
            if let Some(masks) = match_masks.as_deref_mut()
                && hdr_i < 64
            {
                masks[k] |= 1u64 << hdr_i;
            }
        }
    }
    multi_mask
}

#[inline]
fn find_single_vary_header(field: &[u8], headers: &[(&[u8], &[u8])]) -> (usize, bool) {
    let mut first = usize::MAX;
    let mut multi = false;
    for (i, &(name, _)) in headers.iter().enumerate() {
        if crate::_swar::eq_ascii_ci(name, field) {
            if first == usize::MAX {
                first = i;
            } else {
                multi = true;
                break;
            }
        }
    }
    (first, multi)
}

#[inline]
fn vary_pair_eq(field: &[u8], a_headers: &[(&[u8], &[u8])], (a_first, a_multi): (usize, bool), b_headers: &[(&[u8], &[u8])], (b_first, b_multi): (usize, bool)) -> bool {
    if (a_first == usize::MAX) != (b_first == usize::MAX) {
        return false;
    }
    if a_first == usize::MAX {
        return true;
    }
    if !a_multi && !b_multi {
        eq_normalized_pair(a_headers[a_first].1, b_headers[b_first].1)
    } else {
        eq_normalized_multi_pair(field, &a_headers[a_first..], &b_headers[b_first..])
    }
}

#[inline]
fn vary_match_single(field: &[u8], stored_req_headers: &[(&[u8], &[u8])], incoming_req_headers: &[(&[u8], &[u8])]) -> bool {
    vary_pair_eq(field, stored_req_headers, find_single_vary_header(field, stored_req_headers), incoming_req_headers, find_single_vary_header(field, incoming_req_headers))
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
    if vary_headers.len() == 1
        && let Some(opt_field) = try_single_vary_token(vary_headers[0])
    {
        return opt_field.is_some_and(|field| vary_match_single(field, stored_req_headers, incoming_req_headers));
    }

    let mut seen: [&[u8]; MAX_VARY_FIELDS] = [b""; MAX_VARY_FIELDS];
    let mut seen_len = 0usize;
    let (mut len_mask, mut first_mask) = (0u64, 0u32);

    for &raw_vary in vary_headers {
        if !parse_vary_header_masked(raw_vary, &mut seen, &mut seen_len, &mut len_mask, &mut first_mask) {
            return false;
        }
    }

    if seen_len == 0 {
        return true;
    }
    if seen_len == 1 {
        return vary_match_single(seen[0], stored_req_headers, incoming_req_headers);
    }

    let fields = &seen[..seen_len];
    let slot_map = (seen_len > 4).then(|| build_vary_slot_map(fields));
    let mut stored_first = [u32::MAX; MAX_VARY_FIELDS];
    let stored_multi = index_vary_headers(fields, len_mask, first_mask, slot_map.as_ref(), stored_req_headers, &mut stored_first, None);
    let mut inc_first = [u32::MAX; MAX_VARY_FIELDS];
    let inc_multi = index_vary_headers(fields, len_mask, first_mask, slot_map.as_ref(), incoming_req_headers, &mut inc_first, None);

    for (k, &field) in fields.iter().enumerate() {
        let bit = 1u16 << k;
        let to_idx = |v: u32| if v == u32::MAX { usize::MAX } else { v as usize };
        if !vary_pair_eq(field, stored_req_headers, (to_idx(stored_first[k]), (stored_multi & bit) != 0), incoming_req_headers, (to_idx(inc_first[k]), (inc_multi & bit) != 0)) {
            return false;
        }
    }
    true
}

const CCC_HAS_MAX_AGE: u32 = 1 << 16;
const CCC_HAS_S_MAXAGE: u32 = 1 << 17;
const CCC_HAS_MAX_STALE: u32 = 1 << 18;
const CCC_HAS_MIN_FRESH: u32 = 1 << 19;
const CCC_HAS_SWR: u32 = 1 << 20;
const CCC_HAS_SIE: u32 = 1 << 21;

#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
struct CompactCacheControl {
    flags: u32,
    max_age: u32,
    s_maxage: u32,
    max_stale: u32,
    min_fresh: u32,
    stale_while_revalidate: u32,
    stale_if_error: u32,
}

const _: () = assert!(core::mem::size_of::<CompactCacheControl>() == 28);

impl CompactCacheControl {
    #[inline(always)]
    const fn pack_opt(v: Option<u32>, bit: u32) -> (u32, u32) {
        match v {
            Some(x) => (bit, x),
            None => (0, 0),
        }
    }

    #[inline(always)]
    const fn from_cc(cc: CacheControl) -> Self {
        let (f1, max_age) = Self::pack_opt(cc.max_age, CCC_HAS_MAX_AGE);
        let (f2, s_maxage) = Self::pack_opt(cc.s_maxage, CCC_HAS_S_MAXAGE);
        let (f3, max_stale) = Self::pack_opt(cc.max_stale, CCC_HAS_MAX_STALE);
        let (f4, min_fresh) = Self::pack_opt(cc.min_fresh, CCC_HAS_MIN_FRESH);
        let (f5, stale_while_revalidate) = Self::pack_opt(cc.stale_while_revalidate, CCC_HAS_SWR);
        let (f6, stale_if_error) = Self::pack_opt(cc.stale_if_error, CCC_HAS_SIE);
        Self { flags: (cc.raw_flags() as u32) | f1 | f2 | f3 | f4 | f5 | f6, max_age, s_maxage, max_stale, min_fresh, stale_while_revalidate, stale_if_error }
    }

    #[inline(always)]
    const fn opt(self, bit: u32, val: u32) -> Option<u32> {
        if (self.flags & bit) != 0 {
            Some(val)
        } else {
            None
        }
    }

    #[inline(always)]
    const fn to_cc(self) -> CacheControl {
        CacheControl::from_raw(
            self.flags as u16,
            self.opt(CCC_HAS_MAX_AGE, self.max_age),
            self.opt(CCC_HAS_S_MAXAGE, self.s_maxage),
            self.opt(CCC_HAS_MAX_STALE, self.max_stale),
            self.opt(CCC_HAS_MIN_FRESH, self.min_fresh),
            self.opt(CCC_HAS_SWR, self.stale_while_revalidate),
            self.opt(CCC_HAS_SIE, self.stale_if_error),
        )
    }

    #[inline(always)]
    fn merge_cc(&mut self, other: CacheControl) {
        let mut cc = self.to_cc();
        cc.merge(other);
        *self = Self::from_cc(cc);
    }

    #[inline(always)]
    const fn no_cache(self) -> bool {
        self.to_cc().no_cache()
    }

    #[inline(always)]
    const fn immutable(self) -> bool {
        self.to_cc().immutable()
    }

    #[inline(always)]
    const fn must_revalidate(self) -> bool {
        self.to_cc().must_revalidate()
    }

    #[inline(always)]
    const fn proxy_revalidate(self) -> bool {
        self.to_cc().proxy_revalidate()
    }

    #[inline(always)]
    const fn has_s_maxage(self) -> bool {
        (self.flags & CCC_HAS_S_MAXAGE) != 0
    }

    #[inline(always)]
    const fn stale_while_revalidate(self) -> Option<u32> {
        self.opt(CCC_HAS_SWR, self.stale_while_revalidate)
    }

    #[inline(always)]
    const fn stale_if_error(self) -> Option<u32> {
        self.opt(CCC_HAS_SIE, self.stale_if_error)
    }
}

#[derive(Copy, Clone, Default)]
struct ScannedRequest<'a> {
    cc: CompactCacheControl,
    saw_cc: bool,
    invalid_cc: bool,
    pragma_no_cache: bool,
    has_authorization: bool,
    host: Option<&'a [u8]>,
}

impl<'a> ScannedRequest<'a> {
    #[inline]
    fn feed(&mut self, name: &[u8], val: &'a [u8], parse_cc: bool) {
        match name.len() {
            4 if self.host.is_none() && (name[0] | 0x20) == b'h' && crate::_swar::eq_ascii_ci(name, b"host") => {
                let h = trim_ows(val);
                if !h.is_empty() {
                    self.host = Some(h);
                }
            }
            6 if parse_cc && !self.saw_cc && !self.pragma_no_cache && (name[0] | 0x20) == b'p' && crate::_swar::eq_ascii_ci(name, b"pragma") => {
                if TokenListIter::new(val).any(|tok| crate::_swar::eq_ascii_ci(tok, b"no-cache")) {
                    self.pragma_no_cache = true;
                }
            }
            13 => match name[0] | 0x20 {
                b'c' if parse_cc && crate::_swar::eq_ascii_ci(name, b"cache-control") => {
                    self.saw_cc = true;
                    match parse_cache_control(val) {
                        Ok(parsed) => self.cc.merge_cc(parsed),
                        Err(_) => self.invalid_cc = true,
                    }
                }
                b'a' if !self.has_authorization && crate::_swar::eq_ascii_ci(name, b"authorization") => {
                    self.has_authorization = true;
                }
                _ => {}
            },
            _ => {}
        }
    }

    /// Feeds a request header and returns `false` if cache-control validation rejects the request.
    #[cfg(feature = "alloc")]
    #[inline(always)]
    fn feed_checked(&mut self, name: &[u8], val: &'a [u8], parse_cc: bool, reject_no_cache: bool) -> bool {
        self.feed(name, val, parse_cc);
        !(self.invalid_cc || (reject_no_cache && self.cc.no_cache()))
    }

    #[inline]
    fn finalize_cc(&mut self) {
        if !self.saw_cc && self.pragma_no_cache {
            self.cc = CompactCacheControl::from_cc(self.cc.to_cc().with_no_cache(true));
        }
    }
}

#[inline]
fn scan_request_headers<'a>(headers: &'a [(&'a [u8], &'a [u8])]) -> ScannedRequest<'a> {
    let mut out = ScannedRequest::default();
    for &(name, val) in headers {
        out.feed(name, val, true);
    }
    out.finalize_cc();
    out
}

const SRESP_SAW_CC: u8 = 1 << 0;
const SRESP_INVALID_CC: u8 = 1 << 1;
const SRESP_SAW_EXPIRES: u8 = 1 << 2;
const SRESP_EXPIRES_INVALID: u8 = 1 << 3;
const SRESP_SAW_VARY: u8 = 1 << 4;
const SRESP_MULTI_VARY: u8 = 1 << 5;
const SRESP_SAW_CDN_CC: u8 = 1 << 6;
const SRESP_INVALID_CDN_CC: u8 = 1 << 7;

#[inline]
fn cdn_cc_to_cache_control(cdn: crate::cdn_cache::CdnCacheControl) -> CacheControl {
    let clamp = |v: i64| v.clamp(0, u32::MAX as i64) as u32;
    let mut cc = CacheControl::default()
        .with_no_cache(cdn.no_cache)
        .with_no_store(cdn.no_store)
        .with_private(cdn.private)
        .with_public(cdn.public)
        .with_must_revalidate(cdn.must_revalidate)
        .with_proxy_revalidate(cdn.proxy_revalidate);
    cc.max_age = cdn.max_age.map(clamp);
    cc.s_maxage = cdn.s_maxage.map(clamp);
    cc.stale_while_revalidate = cdn.stale_while_revalidate.map(clamp);
    cc.stale_if_error = cdn.stale_if_error.map(clamp);
    cc
}

#[cfg(feature = "alloc")]
const NVS_FLAG_KEY_ORDER: u8 = 1 << 0;
#[cfg(feature = "alloc")]
const NVS_MODE_ALL: u8 = 1 << 1;
#[cfg(feature = "alloc")]
const NVS_MODE_LIST: u8 = 2 << 1;
#[cfg(feature = "alloc")]
const NVS_MODE_MASK: u8 = 3 << 1;
#[cfg(feature = "alloc")]
const NVS_FLAG_EXCEPT: u8 = 1 << 3;
#[cfg(feature = "alloc")]
const NVS_FLAG_PRESENT: u8 = 1 << 7;

#[derive(Copy, Clone, Default)]
struct ScannedResponse<'a> {
    cc: CompactCacheControl,
    cdn_cc: CompactCacheControl,
    date: Option<HttpDate>,
    expires: Option<HttpDate>,
    last_modified: Option<HttpDate>,
    etag: Option<&'a [u8]>,
    first_vary: Option<&'a [u8]>,
    no_vary_search: Option<&'a [u8]>,
    #[cfg(feature = "alloc")]
    nvs_list: &'a [u8],
    vary_mask: u64,
    vary_overflow_from_plus1: u32,
    age: u32,
    flags: u8,
    #[cfg(feature = "alloc")]
    nvs_flags: u8,
}

impl<'a> ScannedResponse<'a> {
    #[inline]
    const fn has(&self, bit: u8) -> bool {
        (self.flags & bit) != 0
    }
    #[inline]
    const fn expires_header(&self) -> ExpiresHeader {
        expires_from_parts(self.expires, self.has(SRESP_EXPIRES_INVALID))
    }
    #[inline]
    const fn effective_cc(&self, shared: bool) -> (CompactCacheControl, bool, bool) {
        if shared && self.has(SRESP_SAW_CDN_CC) && !self.has(SRESP_INVALID_CDN_CC) {
            (self.cdn_cc, false, true)
        } else {
            (self.cc, self.has(SRESP_INVALID_CC), self.has(SRESP_SAW_CC))
        }
    }
}

#[inline]
fn scan_response_headers<'a>(headers: &'a [(&'a [u8], &'a [u8])]) -> ScannedResponse<'a> {
    let mut out = ScannedResponse::default();
    for (hdr_i, &(name, val)) in headers.iter().enumerate() {
        let Some(kh) = classify_known_header(name) else {
            if name.len() == 17 && (name[0] | 0x20) == b'c' && crate::_swar::eq_ascii_ci(name, b"cdn-cache-control") {
                out.flags |= SRESP_SAW_CDN_CC;
                match crate::cdn_cache::CdnCacheControl::parse(val) {
                    Ok(parsed) => out.cdn_cc.merge_cc(cdn_cc_to_cache_control(parsed)),
                    Err(_) => out.flags |= SRESP_INVALID_CDN_CC,
                }
            } else if name.len() == 14 && (name[0] | 0x20) == b'n' && crate::_swar::eq_ascii_ci(name, b"no-vary-search") {
                let trimmed = trim_ows(val);
                if let Ok(_nvs) = crate::cdn_cache::NoVarySearch::parse(trimmed) {
                    out.no_vary_search = Some(trimmed);
                    #[cfg(feature = "alloc")]
                    {
                        let mut nflags = NVS_FLAG_PRESENT | u8::from(_nvs.key_order);
                        let list_raw = match _nvs.params {
                            crate::cdn_cache::NoVarySearchParams::None => b"".as_slice(),
                            crate::cdn_cache::NoVarySearchParams::All => {
                                nflags |= NVS_MODE_ALL;
                                if let Some(il) = _nvs.except {
                                    nflags |= NVS_FLAG_EXCEPT;
                                    il.raw_inner()
                                } else {
                                    b""
                                }
                            }
                            crate::cdn_cache::NoVarySearchParams::List(il) => {
                                nflags |= NVS_MODE_LIST;
                                il.raw_inner()
                            }
                        };
                        (out.nvs_flags, out.nvs_list) = (nflags, list_raw);
                    }
                }
            }
            continue;
        };
        match kh {
            KnownHeader::CacheControl => {
                out.flags |= SRESP_SAW_CC;
                match parse_cache_control(val) {
                    Ok(parsed) => out.cc.merge_cc(parsed),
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
                if !out.has(SRESP_EXPIRES_INVALID) {
                    match parse_http_date(val) {
                        Ok(d) => out.expires = Some(d),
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
                if out.has(SRESP_SAW_VARY) {
                    out.flags |= SRESP_MULTI_VARY;
                } else {
                    out.flags |= SRESP_SAW_VARY;
                    out.first_vary = Some(val);
                }
                if hdr_i < 64 {
                    out.vary_mask |= 1u64 << hdr_i;
                } else if out.vary_overflow_from_plus1 == 0 {
                    out.vary_overflow_from_plus1 = (hdr_i as u32).saturating_add(1);
                }
            }
            _ => {}
        }
    }
    out
}

/// Collects deduplicated `Vary` field names into `fields`, returning `(count, vary_any, len_mask, first_mask)`.
#[inline]
fn collect_vary_fields<'a>(sresp: &ScannedResponse<'a>, resp_headers: &'a [(&'a [u8], &'a [u8])], fields: &mut [&'a [u8]; MAX_VARY_FIELDS]) -> (usize, bool, u64, u32) {
    let (mut count, mut len_mask, mut first_mask) = (0usize, 0u64, 0u32);
    if !sresp.has(SRESP_MULTI_VARY) {
        let any = sresp.first_vary.is_some_and(|val| !parse_vary_header_masked(val, fields, &mut count, &mut len_mask, &mut first_mask));
        return (count, any, len_mask, first_mask);
    }
    let mut mask = sresp.vary_mask;
    while mask != 0 {
        let idx = mask.trailing_zeros() as usize;
        mask &= mask - 1;
        if !parse_vary_header_masked(resp_headers[idx].1, fields, &mut count, &mut len_mask, &mut first_mask) {
            return (count, true, len_mask, first_mask);
        }
    }
    if sresp.vary_overflow_from_plus1 != 0 {
        let start = (sresp.vary_overflow_from_plus1 - 1) as usize;
        for &(name, val) in &resp_headers[start..] {
            if classify_known_header(name) == Some(KnownHeader::Vary) && !parse_vary_header_masked(val, fields, &mut count, &mut len_mask, &mut first_mask) {
                return (count, true, len_mask, first_mask);
            }
        }
    }
    (count, false, len_mask, first_mask)
}

#[inline(never)]
fn eval_vary_any_multi(sresp: &ScannedResponse<'_>, resp_headers: &[(&[u8], &[u8])]) -> bool {
    let mut fields: [&[u8]; MAX_VARY_FIELDS] = [b""; MAX_VARY_FIELDS];
    collect_vary_fields(sresp, resp_headers, &mut fields).1
}

#[inline]
fn eval_vary_any(sresp: &ScannedResponse<'_>, resp_headers: &[(&[u8], &[u8])]) -> bool {
    if !sresp.has(SRESP_SAW_VARY) {
        return false;
    }
    if !sresp.has(SRESP_MULTI_VARY)
        && let Some(val) = sresp.first_vary
        && let Some(single) = try_single_vary_token(val)
    {
        return single.is_none();
    }
    eval_vary_any_multi(sresp, resp_headers)
}

#[inline]
const fn evaluate_storable(method: &[u8], status: u16, req_cc: CacheControl, req_has_auth: bool, resp_cc: CacheControl, saw_expires: bool, options: &CacheOptions) -> bool {
    if !is_cacheable_method(method) || !is_understood_status(status) || req_cc.no_store() || resp_cc.no_store() {
        return false;
    }
    if options.shared && (resp_cc.private() || (req_has_auth && !(resp_cc.public() || resp_cc.must_revalidate() || resp_cc.s_maxage.is_some()))) {
        return false;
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
    response_cc: CompactCacheControl,
    status: u16,
    flags: u8,
}

const _: () = assert!(core::mem::size_of::<CachePolicyMeta>() <= 136);

impl CachePolicyMeta {
    /// Evaluates RFC 9111 cache policy metadata from a request/response pair in a single pass
    /// without allocating.
    #[inline]
    pub fn evaluate(req: &CacheRequest<'_>, resp: &CacheResponse<'_>, options: CacheOptions, request_time: u64, response_time: u64) -> Self {
        let (sreq, sresp) = (scan_request_headers(req.headers), scan_response_headers(resp.headers));
        let (eff_cc, invalid_cc, _) = sresp.effective_cc(options.shared);
        let storable = !sreq.invalid_cc && !invalid_cc && evaluate_storable(req.method, resp.status, sreq.cc.to_cc(), sreq.has_authorization, eff_cc.to_cc(), sresp.has(SRESP_SAW_EXPIRES), &options);
        Self::from_scanned(resp.status, &sreq, &sresp, storable, eval_vary_any(&sresp, resp.headers), options, (request_time, response_time))
    }

    #[inline]
    const fn build_flags(storable: bool, vary_any: bool, saw_expires: bool, expires_invalid: bool, req_had_authorization: bool) -> u8 {
        (if storable { META_STORABLE } else { 0 })
            | (if vary_any { META_VARY_ANY } else { 0 })
            | (if saw_expires { META_SAW_EXPIRES } else { 0 })
            | (if expires_invalid { META_EXPIRES_INVALID } else { 0 })
            | (if req_had_authorization { META_REQ_HAD_AUTH } else { 0 })
    }

    #[inline]
    fn from_scanned(status: u16, sreq: &ScannedRequest<'_>, sresp: &ScannedResponse<'_>, storable: bool, vary_any: bool, options: CacheOptions, (request_time, response_time): (u64, u64)) -> Self {
        let (eff_cc, _, _) = sresp.effective_cc(options.shared);
        let initial_age = compute_initial_age(sresp.date, sresp.age, request_time, response_time);
        let freshness_lifetime = calculate_freshness_lifetime(eff_cc.to_cc(), status, sresp.date, sresp.expires_header(), sresp.last_modified, response_time, &options);
        let flags = Self::build_flags(storable, vary_any, sresp.has(SRESP_SAW_EXPIRES), sresp.has(SRESP_EXPIRES_INVALID), sreq.has_authorization);
        Self { options, response_time, initial_age, freshness_lifetime, date: sresp.date, last_modified: sresp.last_modified, expires: sresp.expires, response_cc: eff_cc, status, flags }
    }

    #[inline]
    const fn has_flag(&self, bit: u8) -> bool {
        (self.flags & bit) != 0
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

    /// Returns `true` if the response is storable according to RFC 9111 §3.
    #[inline]
    pub const fn is_storable(&self) -> bool {
        self.has_flag(META_STORABLE)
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
        self.response_cc.to_cc()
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
        self.has_flag(META_VARY_ANY)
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
        self.response_cc.must_revalidate() || (self.options.shared && (self.response_cc.proxy_revalidate() || self.response_cc.has_s_maxage()))
    }

    #[inline]
    const fn in_stale_window(&self, window: u32, now: u64) -> bool {
        let age = self.age(now);
        age >= self.freshness_lifetime && age < self.freshness_lifetime.saturating_add(window as u64)
    }

    /// Returns `true` if a stale response may be served while asynchronously revalidating
    /// per RFC 5861 `stale-while-revalidate`.
    #[inline]
    pub const fn stale_while_revalidate(&self, now: u64) -> bool {
        if !self.is_storable() || self.response_cc.no_cache() || self.forbids_stale() {
            return false;
        }
        match self.response_cc.stale_while_revalidate() {
            Some(swr) => self.in_stale_window(swr, now),
            None => false,
        }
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
        let window = match (self.response_cc.stale_if_error(), req_sie) {
            (Some(a), Some(b)) if a >= b => a,
            (Some(_), Some(b)) | (None, Some(b)) => b,
            (Some(a), None) => a,
            (None, None) => return false,
        };
        self.in_stale_window(window, now)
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
        buf.get(start..start.saturating_add(self.len as usize)).unwrap_or(b"")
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
const VARY_ENTRY_BYTES: usize = 16;

#[cfg(feature = "alloc")]
#[inline(always)]
fn write_vary_entry(buf: &mut [u8], k: usize, entry: VaryEntry) {
    let off = k * VARY_ENTRY_BYTES;
    buf[off..off + 4].copy_from_slice(&entry.name.off.to_ne_bytes());
    buf[off + 4..off + 8].copy_from_slice(&entry.name.len.to_ne_bytes());
    buf[off + 8..off + 12].copy_from_slice(&entry.value.off.to_ne_bytes());
    buf[off + 12..off + 16].copy_from_slice(&entry.value.len.to_ne_bytes());
}

#[cfg(feature = "alloc")]
#[inline(always)]
fn read_vary_entry(buf: &[u8], k: usize) -> VaryEntry {
    let off = k * VARY_ENTRY_BYTES;
    let u = |i: usize| u32::from_ne_bytes([buf[i], buf[i + 1], buf[i + 2], buf[i + 3]]);
    VaryEntry { name: ByteRange { off: u(off), len: u(off + 4) }, value: ByteRange { off: u(off + 8), len: u(off + 12) } }
}

#[cfg(feature = "alloc")]
#[inline(always)]
fn method_matches(stored: &[u8], inc: &[u8]) -> bool {
    if stored.len() == inc.len() {
        return match stored.len() {
            3 => stored[0] == inc[0] && stored[1] == inc[1] && stored[2] == inc[2],
            4 => u32::from_ne_bytes([stored[0], stored[1], stored[2], stored[3]]) == u32::from_ne_bytes([inc[0], inc[1], inc[2], inc[3]]),
            _ => stored == inc,
        };
    }
    stored.len() == 3 && inc.len() == 4 && stored[0] == b'G' && stored[1] == b'E' && stored[2] == b'T' && u32::from_ne_bytes([inc[0], inc[1], inc[2], inc[3]]) == u32::from_ne_bytes(*b"HEAD")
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
fn push_normalized_single_bounded(buf: &mut Vec<u8>, trimmed: &[u8], max_buf_len: usize) -> Option<ByteRange> {
    let off = buf.len();
    let len = trimmed.len();
    let (mut run_start, mut i) = (0usize, 0usize);
    while i < len {
        let b = trimmed[i];
        if b == b'\t' || (b == b' ' && i + 1 < len && is_ows(trimmed[i + 1])) {
            let chunk = &trimmed[run_start..i];
            if buf.len().checked_add(chunk.len())?.checked_add(1)? > max_buf_len {
                return None;
            }
            if !chunk.is_empty() {
                buf.extend_from_slice(chunk);
            }
            buf.push(b' ');
            i += 1;
            while i < len && is_ows(trimmed[i]) {
                i += 1;
            }
            run_start = i;
        } else {
            i += 1;
        }
    }
    if run_start < len {
        let tail = &trimmed[run_start..];
        if buf.len().checked_add(tail.len())? > max_buf_len {
            return None;
        }
        buf.extend_from_slice(tail);
    }
    Some(ByteRange { off: off as u32, len: (buf.len() - off) as u32 })
}

#[cfg(feature = "alloc")]
#[inline]
fn push_normalized_multi_iter<'a>(buf: &mut Vec<u8>, vals: impl Iterator<Item = &'a [u8]>, max_buf_len: usize) -> Option<ByteRange> {
    let off = buf.len();
    let mut first = true;
    for val in vals {
        if !first {
            if buf.len().checked_add(2)? > max_buf_len {
                return None;
            }
            buf.extend_from_slice(b", ");
        }
        first = false;
        push_normalized_single_bounded(buf, trim_ows(val), max_buf_len)?;
    }
    Some(ByteRange { off: off as u32, len: (buf.len() - off) as u32 })
}

#[cfg(feature = "alloc")]
#[inline]
fn push_normalized_multi_masked(buf: &mut Vec<u8>, mut mask: u64, headers: &[(&[u8], &[u8])], max_buf_len: usize) -> Option<ByteRange> {
    push_normalized_multi_iter(
        buf,
        core::iter::from_fn(|| {
            if mask == 0 {
                return None;
            }
            let idx = mask.trailing_zeros() as usize;
            mask &= mask - 1;
            Some(headers[idx].1)
        }),
        max_buf_len,
    )
}

#[cfg(feature = "alloc")]
#[inline]
fn push_normalized_multi_bounded(buf: &mut Vec<u8>, field_name: &[u8], headers: &[(&[u8], &[u8])], max_buf_len: usize) -> Option<ByteRange> {
    push_normalized_multi_iter(buf, headers.iter().filter(|&&(name, _)| crate::_swar::eq_ascii_ci(name, field_name)).map(|&(_, val)| val), max_buf_len)
}

#[cfg(feature = "alloc")]
#[inline]
fn validated_etag_weak_eq(a: &[u8], b: &[u8]) -> bool {
    a.strip_prefix(b"W/").unwrap_or(a) == b.strip_prefix(b"W/").unwrap_or(b)
}

#[cfg(feature = "alloc")]
enum VarySource<'a> {
    None,
    FromHeaders { fields: &'a [&'a [u8]], req_headers: &'a [(&'a [u8], &'a [u8])], len_mask: u64, first_mask: u32 },
    CopyExisting { count: usize, old_buf: &'a [u8], len_mask: u64, first_mask: u32 },
}

#[cfg(feature = "alloc")]
fn pack_policy_arena(meta: CachePolicyMeta, method_bytes: &[u8], uri_bytes: &[u8], host_bytes: Option<&[u8]>, etag_bytes: Option<&[u8]>, nvs: Option<(&[u8], u8, &[u8])>, vary_src: VarySource<'_>) -> Option<CachePolicy> {
    let cap = meta.options.max_stored_bytes;
    let (vary_count, vary_len_mask, vary_first_mask) = match vary_src {
        VarySource::None => (0, 0, 0),
        VarySource::FromHeaders { fields, len_mask, first_mask, .. } => (fields.len(), len_mask, first_mask),
        VarySource::CopyExisting { count, len_mask, first_mask, .. } => (count, len_mask, first_mask),
    };
    let has_slot_map = vary_count > 4;
    let vary_meta_bytes = vary_count * VARY_ENTRY_BYTES + if has_slot_map { VARY_SLOT_MAP_LEN } else { 0 };
    let max_u32_str = (u32::MAX - 1) as usize - vary_meta_bytes;
    let max_total = cap.min(max_u32_str);
    let max_buf_len = vary_meta_bytes + max_total;

    let (nvs_bytes, nvs_flags, nvs_list_raw) = match nvs {
        Some((raw, flags, list_raw)) => (Some(raw), flags, list_raw),
        None => (None, 0u8, b"".as_slice()),
    };
    let base_total = method_bytes.len().checked_add(uri_bytes.len())?.checked_add(host_bytes.map_or(0, <[u8]>::len))?.checked_add(etag_bytes.map_or(0, <[u8]>::len))?.checked_add(nvs_bytes.map_or(0, <[u8]>::len))?;
    if base_total > max_total {
        return None;
    }

    let mut first_idx = [u32::MAX; MAX_VARY_FIELDS];
    let mut match_masks = [0u64; MAX_VARY_FIELDS];
    let mut trimmed_vals: [&[u8]; MAX_VARY_FIELDS] = [b""; MAX_VARY_FIELDS];
    let mut multi_mask = 0u16;
    let mut slot_map_buf = [0u8; VARY_SLOT_MAP_LEN];
    let cap_hint = match vary_src {
        VarySource::None => base_total,
        VarySource::FromHeaders { fields, req_headers, .. } => {
            let sm = if has_slot_map {
                slot_map_buf = build_vary_slot_map(fields);
                Some(&slot_map_buf)
            } else {
                None
            };
            multi_mask = index_vary_headers(fields, vary_len_mask, vary_first_mask, sm, req_headers, &mut first_idx, (req_headers.len() <= 64).then_some(&mut match_masks));
            let mut est = base_total;
            for (k, &field) in fields.iter().enumerate() {
                est = est.saturating_add(field.len());
                if first_idx[k] != u32::MAX && (multi_mask & (1u16 << k)) == 0 {
                    let trimmed = trim_ows(req_headers[first_idx[k] as usize].1);
                    trimmed_vals[k] = trimmed;
                    est = est.saturating_add(trimmed.len());
                }
            }
            est.min(max_total)
        }
        VarySource::CopyExisting { count, old_buf, .. } => {
            let mut total = base_total;
            for k in 0..count {
                let entry = read_vary_entry(old_buf, k);
                total = total.checked_add(entry.name.len as usize)?;
                if entry.is_present() {
                    total = total.checked_add(entry.value.len as usize)?;
                }
                if total > max_total {
                    return None;
                }
            }
            if has_slot_map {
                let sm_off = count * VARY_ENTRY_BYTES;
                slot_map_buf.copy_from_slice(&old_buf[sm_off..sm_off + VARY_SLOT_MAP_LEN]);
            }
            total
        }
    };

    let nvs_has_list = (nvs_flags & NVS_FLAG_PRESENT) != 0 && ((nvs_flags & NVS_MODE_MASK) == NVS_MODE_LIST || (nvs_flags & NVS_FLAG_EXCEPT) != 0);
    let mut buf = Vec::with_capacity(vary_meta_bytes.saturating_add(cap_hint).saturating_add(if nvs_has_list { nvs_list_raw.len() } else { 0 }));
    if vary_meta_bytes > 0 {
        buf.resize(vary_meta_bytes, 0);
        if has_slot_map {
            let sm_off = vary_count * VARY_ENTRY_BYTES;
            buf[sm_off..sm_off + VARY_SLOT_MAP_LEN].copy_from_slice(&slot_map_buf);
        }
    }
    let method = push_exact(&mut buf, method_bytes);
    let uri = push_exact(&mut buf, uri_bytes);
    let host = host_bytes.map_or(RANGE_NONE, |h| push_exact(&mut buf, h));
    let etag = etag_bytes.map_or(RANGE_NONE, |e| push_exact(&mut buf, e));
    let no_vary_search = nvs_bytes.map_or(RANGE_NONE, |n| push_exact(&mut buf, n));
    let nvs_list = if nvs_has_list { push_exact(&mut buf, nvs_list_raw) } else { RANGE_NONE };

    match vary_src {
        VarySource::None => {}
        VarySource::FromHeaders { fields, req_headers, .. } => {
            for (k, &field) in fields.iter().enumerate() {
                if buf.len().checked_add(field.len())? > max_buf_len {
                    return None;
                }
                let name = push_exact(&mut buf, field);
                let value = if first_idx[k] == u32::MAX {
                    RANGE_NONE
                } else if (multi_mask & (1u16 << k)) == 0 {
                    push_normalized_single_bounded(&mut buf, trimmed_vals[k], max_buf_len)?
                } else if req_headers.len() <= 64 {
                    push_normalized_multi_masked(&mut buf, match_masks[k], req_headers, max_buf_len)?
                } else {
                    push_normalized_multi_bounded(&mut buf, field, &req_headers[first_idx[k] as usize..], max_buf_len)?
                };
                write_vary_entry(&mut buf, k, VaryEntry { name, value });
            }
        }
        VarySource::CopyExisting { count, old_buf, .. } => {
            for k in 0..count {
                let entry = read_vary_entry(old_buf, k);
                let name = push_exact(&mut buf, entry.name.get(old_buf));
                let value = if entry.is_present() { push_exact(&mut buf, entry.value.get(old_buf)) } else { RANGE_NONE };
                write_vary_entry(&mut buf, k, VaryEntry { name, value });
            }
        }
    }
    Some(CachePolicy { meta, buf, vary_len_mask, vary_first_mask, method, uri, host, etag, no_vary_search, nvs_list, vary_count: vary_count as u8, nvs_flags })
}

/// Owned RFC 9111 HTTP Cache Policy decision engine (requires `alloc` or `std`).
///
/// Stores compact, bounded request/response caching metadata in a single arena buffer and
/// supports storability evaluation, age/freshness/staleness calculation, RFC 9111 §4.1 `Vary`
/// matching, conditional revalidation header generation, and RFC 9111 §4.3.4 `304 Not Modified`
/// response merging.
///
/// ```
/// use marbhttp_header_secure::cache::{CachePolicy, CacheRequest, CacheResponse};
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
    vary_len_mask: u64,
    vary_first_mask: u32,
    method: ByteRange,
    uri: ByteRange,
    host: ByteRange,
    etag: ByteRange,
    no_vary_search: ByteRange,
    nvs_list: ByteRange,
    vary_count: u8,
    nvs_flags: u8,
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
type PolicyTarget<'a> = (&'a [u8], &'a [u8], Option<&'a [u8]>, Option<&'a [u8]>, Option<(&'a [u8], u8, &'a [u8])>);

#[cfg(feature = "alloc")]
macro_rules! forward_meta {
    ($($doc:literal => $fn:ident($($arg:ident: $aty:ty),*) -> $ret:ty;)*) => {
        $(
            #[doc = $doc]
            #[inline]
            pub const fn $fn(&self $(, $arg: $aty)*) -> $ret {
                self.meta.$fn($($arg),*)
            }
        )*
    };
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
        let (sreq, sresp) = (scan_request_headers(req.headers), scan_response_headers(resp.headers));
        let (eff_cc, invalid_cc, _) = sresp.effective_cc(options.shared);
        let storable = !sreq.invalid_cc && !invalid_cc && evaluate_storable(req.method, resp.status, sreq.cc.to_cc(), sreq.has_authorization, eff_cc.to_cc(), sresp.has(SRESP_SAW_EXPIRES), &options);
        if !storable {
            let meta = CachePolicyMeta::from_scanned(resp.status, &sreq, &sresp, false, eval_vary_any(&sresp, resp.headers), options, (request_time, response_time));
            return Self::non_storable(meta);
        }
        let meta = CachePolicyMeta::from_scanned(resp.status, &sreq, &sresp, true, false, options, (request_time, response_time));
        let nvs = sresp.no_vary_search.map(|raw| (raw, sresp.nvs_flags, sresp.nvs_list));
        Self::pack_with_response_vary(meta, (req.method, req.uri, sreq.host, sresp.etag, nvs), &sresp, req.headers, resp.headers)
    }

    #[inline]
    fn pack_or_non_storable(meta: CachePolicyMeta, target: PolicyTarget<'_>, vary_src: VarySource<'_>) -> Self {
        let (method, uri, host, etag, nvs) = target;
        pack_policy_arena(meta, method, uri, host, etag, nvs, vary_src).unwrap_or_else(|| Self::non_storable(meta))
    }

    fn pack_with_response_vary(mut meta: CachePolicyMeta, target: PolicyTarget<'_>, sresp: &ScannedResponse<'_>, req_headers: &[(&[u8], &[u8])], resp_headers: &[(&[u8], &[u8])]) -> Self {
        if !sresp.has(SRESP_SAW_VARY) {
            return Self::pack_or_non_storable(meta, target, VarySource::None);
        }
        if !sresp.has(SRESP_MULTI_VARY)
            && let Some(val) = sresp.first_vary
            && let Some(single) = try_single_vary_token(val)
        {
            if let Some(f) = single {
                let single_arr = [f];
                let (len_mask, first_mask) = (1u64 << f.len().min(63), 1u32 << (f[0] & 31));
                return Self::pack_or_non_storable(meta, target, VarySource::FromHeaders { fields: &single_arr, req_headers, len_mask, first_mask });
            }
            meta.flags |= META_VARY_ANY;
            return Self::pack_or_non_storable(meta, target, VarySource::None);
        }
        Self::pack_with_multi_vary(meta, target, sresp, req_headers, resp_headers)
    }

    #[inline(never)]
    fn pack_with_multi_vary(mut meta: CachePolicyMeta, target: PolicyTarget<'_>, sresp: &ScannedResponse<'_>, req_headers: &[(&[u8], &[u8])], resp_headers: &[(&[u8], &[u8])]) -> Self {
        let mut fields: [&[u8]; MAX_VARY_FIELDS] = [b""; MAX_VARY_FIELDS];
        let (count, vary_any, len_mask, first_mask) = collect_vary_fields(sresp, resp_headers, &mut fields);
        if vary_any {
            meta.flags |= META_VARY_ANY;
        }
        let vary_src = if vary_any || count == 0 { VarySource::None } else { VarySource::FromHeaders { fields: &fields[..count], req_headers, len_mask, first_mask } };
        Self::pack_or_non_storable(meta, target, vary_src)
    }

    #[inline]
    fn non_storable(mut meta: CachePolicyMeta) -> Self {
        meta.set_storable(false);
        Self {
            meta,
            buf: Vec::new(),
            vary_len_mask: 0,
            vary_first_mask: 0,
            method: ByteRange::default(),
            uri: ByteRange::default(),
            host: RANGE_NONE,
            etag: RANGE_NONE,
            no_vary_search: RANGE_NONE,
            nvs_list: RANGE_NONE,
            vary_count: 0,
            nvs_flags: 0,
        }
    }

    /// Returns the underlying allocation-free [`CachePolicyMeta`].
    #[inline]
    pub const fn meta(&self) -> &CachePolicyMeta {
        &self.meta
    }

    /// Returns the stored raw `ETag` bytes (e.g. `b"\"abc\""` or `b"W/\"abc\""`), if present.
    #[inline]
    pub fn etag(&self) -> Option<&[u8]> {
        self.etag.is_some().then(|| self.etag.get(&self.buf))
    }

    /// Returns the stored validated `No-Vary-Search` header bytes, if present.
    #[inline]
    pub fn no_vary_search(&self) -> Option<&[u8]> {
        self.no_vary_search.is_some().then(|| self.no_vary_search.get(&self.buf))
    }

    forward_meta! {
        "Returns `true` if the response is storable according to RFC 9111 §3." => is_storable() -> bool;
        "Returns the [`CacheOptions`] configured on this policy." => options() -> CacheOptions;
        "Returns the stored HTTP response status code." => status() -> u16;
        "Returns the parsed response [`CacheControl`] directives." => response_cache_control() -> CacheControl;
        "Returns the parsed response `Date` header, if present." => date() -> Option<HttpDate>;
        "Returns the parsed response `Last-Modified` header, if present." => last_modified() -> Option<HttpDate>;
        "Returns the parsed response `Expires` header, if present and valid." => expires() -> Option<HttpDate>;
        "Returns `true` if the response declared `Vary: *` (or exceeded [`MAX_VARY_FIELDS`])." => vary_any() -> bool;
        "Returns the RFC 9111 §4.2.3 current age in seconds at timestamp `now`." => age(now: u64) -> u64;
        "Returns the RFC 9111 §4.2.1 / §4.2.2 freshness lifetime in seconds." => freshness_lifetime() -> u64;
        "Returns remaining fresh time-to-live in seconds at `now`." => time_to_live(now: u64) -> u64;
        "Returns `true` if the stored response is stale (or requires revalidation) at `now`." => stale(now: u64) -> bool;
        "Returns `true` if the response carries the RFC 8246 `immutable` directive." => is_immutable() -> bool;
        "Returns `true` if a stale response may be served while revalidating (RFC 5861)." => stale_while_revalidate(now: u64) -> bool;
        "Returns `true` if a stale response may be served on origin error (RFC 5861)." => stale_if_error(now: u64) -> bool;
    }

    #[inline]
    fn parsed_no_vary_search(&self) -> Option<crate::cdn_cache::NoVarySearch<'_>> {
        if (self.nvs_flags & NVS_FLAG_PRESENT) == 0 {
            return None;
        }
        let key_order = (self.nvs_flags & NVS_FLAG_KEY_ORDER) != 0;
        let mode = self.nvs_flags & NVS_MODE_MASK;
        let (params, except) = match mode {
            NVS_MODE_ALL => (crate::cdn_cache::NoVarySearchParams::All, ((self.nvs_flags & NVS_FLAG_EXCEPT) != 0).then(|| crate::sfv::InnerList::from_validated_inner(self.nvs_list.get(&self.buf)))),
            NVS_MODE_LIST => (crate::cdn_cache::NoVarySearchParams::List(crate::sfv::InnerList::from_validated_inner(self.nvs_list.get(&self.buf))), None),
            _ => (crate::cdn_cache::NoVarySearchParams::None, None),
        };
        Some(crate::cdn_cache::NoVarySearch { key_order, params, except })
    }

    #[inline]
    fn match_request_inner(&self, req: &CacheRequest<'_>, parse_cc: bool, reject_no_cache: bool) -> Option<CacheControl> {
        if !self.meta.is_storable() || self.meta.vary_any() {
            return None;
        }
        let stored_method = self.method.get(&self.buf);
        if !method_matches(stored_method, req.method) {
            return None;
        }
        let stored_uri = self.uri.get(&self.buf);
        if stored_uri != req.uri {
            let nvs_match = self.parsed_no_vary_search().is_some_and(|nvs| nvs.urls_equivalent(stored_uri, req.uri));
            if !nvs_match {
                return None;
            }
        }

        let mut sreq = ScannedRequest::default();
        let vary_count = self.vary_count as usize;
        if vary_count <= 1 {
            let single_entry = (vary_count == 1).then(|| read_vary_entry(&self.buf, 0));
            let single_name = single_entry.map_or(b"".as_slice(), |e| e.name.get(&self.buf));
            let (mut first_i, mut multi) = (usize::MAX, false);
            for (hdr_i, &(name, val)) in req.headers.iter().enumerate() {
                if !sreq.feed_checked(name, val, parse_cc, reject_no_cache) {
                    return None;
                }
                if single_entry.is_some() && crate::_swar::eq_ascii_ci(name, single_name) {
                    if first_i == usize::MAX {
                        first_i = hdr_i;
                    } else {
                        multi = true;
                    }
                }
            }
            if !self.host_matches(sreq.host) || single_entry.is_some_and(|e| !self.vary_entry_matches(e, single_name, req.headers, first_i, multi)) {
                return None;
            }
        } else {
            let mut first_idx = [u32::MAX; MAX_VARY_FIELDS];
            let mut multi_mask = 0u16;
            let slot_map: Option<&[u8; VARY_SLOT_MAP_LEN]> = (vary_count > 4)
                .then(|| {
                    let sm_off = vary_count * VARY_ENTRY_BYTES;
                    self.buf.get(sm_off..sm_off + VARY_SLOT_MAP_LEN).and_then(|s| s.try_into().ok())
                })
                .flatten();
            for (hdr_i, &(name, val)) in req.headers.iter().enumerate() {
                if !sreq.feed_checked(name, val, parse_cc, reject_no_cache) {
                    return None;
                }
                if let Some(k) = match_vary_field_slot(name, vary_count, self.vary_len_mask, self.vary_first_mask, slot_map, |i| read_vary_entry(&self.buf, i).name.get(&self.buf)) {
                    record_vary_hit(&mut first_idx, &mut multi_mask, k, hdr_i);
                }
            }
            if !self.host_matches(sreq.host) {
                return None;
            }
            for (k, &fi_raw) in first_idx.iter().enumerate().take(vary_count) {
                let entry = read_vary_entry(&self.buf, k);
                let fi = if fi_raw == u32::MAX { usize::MAX } else { fi_raw as usize };
                if !self.vary_entry_matches(entry, entry.name.get(&self.buf), req.headers, fi, (multi_mask & (1u16 << k)) != 0) {
                    return None;
                }
            }
        }
        if parse_cc {
            sreq.finalize_cc();
        }
        Some(sreq.cc.to_cc())
    }

    #[inline(always)]
    fn vary_entry_matches(&self, entry: VaryEntry, vname: &[u8], headers: &[(&[u8], &[u8])], first_i: usize, multi: bool) -> bool {
        let present = first_i != usize::MAX;
        if present != entry.is_present() {
            return false;
        }
        if !present {
            return true;
        }
        let expected = entry.value.get(&self.buf);
        if !multi {
            eq_normalized_single(headers[first_i].1, expected)
        } else {
            eq_normalized_multi(vname, &headers[first_i..], expected)
        }
    }

    #[inline]
    fn host_matches(&self, inc_host: Option<&[u8]>) -> bool {
        match (self.host.is_some(), inc_host) {
            (true, Some(ih)) => crate::_swar::eq_ascii_ci(self.host.get(&self.buf), ih),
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
        self.match_request_inner(req, false, false).is_some()
    }

    /// Returns `true` if the stored response can satisfy `req` at `now` without revalidation
    /// (RFC 9111 §4).
    pub fn satisfies_without_revalidation(&self, req: &CacheRequest<'_>, now: u64) -> bool {
        if !self.meta.is_storable() || self.meta.vary_any() || self.meta.response_cc.no_cache() {
            return false;
        }
        if self.meta.forbids_stale() && self.meta.age(now) >= self.meta.freshness_lifetime {
            return false;
        }
        self.match_request_inner(req, true, true).is_some_and(|cc| self.meta.satisfies_freshness(cc, now))
    }

    /// Returns `true` if the stored response matches `req` and may be served stale on origin
    /// error per RFC 5861 `stale-if-error` (honoring both response and request directives).
    pub fn satisfies_on_error(&self, req: &CacheRequest<'_>, now: u64) -> bool {
        !self.meta.response_cc.no_cache() && self.match_request_inner(req, true, false).is_some_and(|cc| self.meta.stale_if_error_with_request(cc, now))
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
    /// use marbhttp_header_secure::cache::{CachePolicy, CacheRequest, CacheResponse};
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

        let (sreq, sresp) = (scan_request_headers(req.headers), scan_response_headers(resp.headers));
        let old_etag = self.etag();
        if let (Some(old_raw), Some(new_raw)) = (old_etag, sresp.etag)
            && !validated_etag_weak_eq(old_raw, new_raw)
        {
            return RevalidationResult { policy: Self::non_storable(self.meta), modified: true };
        }

        let (eff_cc, invalid_cc, saw_cc) = sresp.effective_cc(self.meta.options.shared);
        let merged_cc = if saw_cc { eff_cc } else { self.meta.response_cc };
        let (merged_expires, merged_saw_expires, merged_expires_invalid) =
            if sresp.has(SRESP_SAW_EXPIRES) { (sresp.expires, true, sresp.has(SRESP_EXPIRES_INVALID)) } else { (self.meta.expires, self.meta.has_flag(META_SAW_EXPIRES), self.meta.has_flag(META_EXPIRES_INVALID)) };
        let (merged_date, merged_last_modified) = (sresp.date.or(self.meta.date), sresp.last_modified.or(self.meta.last_modified));
        let req_has_auth = self.meta.has_flag(META_REQ_HAD_AUTH) || sreq.has_authorization;
        let stored_method = self.method.get(&self.buf);
        let storable = !sreq.invalid_cc && !invalid_cc && evaluate_storable(stored_method, self.meta.status, sreq.cc.to_cc(), req_has_auth, merged_cc.to_cc(), merged_saw_expires, &self.meta.options);
        let initial_age = compute_initial_age(sresp.date, sresp.age, request_time, response_time);
        let freshness_lifetime =
            calculate_freshness_lifetime(merged_cc.to_cc(), self.meta.status, merged_date, expires_from_parts(merged_expires, merged_expires_invalid), merged_last_modified, response_time, &self.meta.options);
        let make_meta = |st, va| CachePolicyMeta {
            options: self.meta.options,
            response_time,
            initial_age,
            freshness_lifetime,
            date: merged_date,
            last_modified: merged_last_modified,
            expires: merged_expires,
            response_cc: merged_cc,
            status: self.meta.status,
            flags: CachePolicyMeta::build_flags(st, va, merged_saw_expires, merged_expires_invalid, req_has_auth),
        };

        if !storable {
            let va = if sresp.has(SRESP_SAW_VARY) { eval_vary_any(&sresp, resp.headers) } else { self.meta.vary_any() };
            return RevalidationResult { policy: Self::non_storable(make_meta(false, va)), modified: false };
        }
        let old_nvs = self.no_vary_search();
        let etag_unchanged = sresp.etag.is_none_or(|new| old_etag == Some(new));
        let nvs_unchanged = sresp.no_vary_search.is_none_or(|new| old_nvs == Some(new));
        if !sresp.has(SRESP_SAW_VARY) && etag_unchanged && nvs_unchanged {
            let mut policy = self.clone();
            policy.meta = make_meta(true, self.meta.vary_any());
            return RevalidationResult { policy, modified: false };
        }
        let merged_nvs = sresp.no_vary_search.map(|raw| (raw, sresp.nvs_flags, sresp.nvs_list)).or_else(|| old_nvs.map(|raw| (raw, self.nvs_flags, self.nvs_list.get(&self.buf))));
        let (stored_uri, stored_host, merged_etag) = (self.uri.get(&self.buf), self.host.is_some().then(|| self.host.get(&self.buf)), sresp.etag.or(old_etag));
        let target = (stored_method, stored_uri, stored_host, merged_etag, merged_nvs);
        let policy = if !sresp.has(SRESP_SAW_VARY) {
            let va = self.meta.vary_any();
            let vary_src = if va || self.vary_count == 0 {
                VarySource::None
            } else {
                VarySource::CopyExisting { count: self.vary_count as usize, old_buf: &self.buf, len_mask: self.vary_len_mask, first_mask: self.vary_first_mask }
            };
            Self::pack_or_non_storable(make_meta(true, va), target, vary_src)
        } else {
            Self::pack_with_response_vary(make_meta(true, false), target, &sresp, req.headers, resp.headers)
        };
        RevalidationResult { policy, modified: false }
    }
}
