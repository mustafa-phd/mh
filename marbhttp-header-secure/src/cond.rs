//! Zero-allocation `no_std` RFC 9110 / RFC 9111 conditional and caching header parsers and evaluators:
//!
//! ```
//! use marbhttp_header_secure::cond::{if_none_match, parse_cache_control, parse_etag, parse_http_date};
//! let dt = parse_http_date(b"Wed, 21 Oct 2015 07:28:00 GMT").unwrap();
//! assert_eq!((dt.year, dt.month, dt.day, dt.to_unix_secs()), (2015, 10, 21, 1445412480));
//! let etag = parse_etag(b"W/\"v1\"").unwrap();
//! assert_eq!(if_none_match(b"\"v1\", \"v2\"", Some(&etag)), Ok(false));
//! let cc = parse_cache_control(b"public, max-age=3600, stale-while-revalidate=60").unwrap();
//! assert_eq!((cc.public(), cc.max_age, cc.stale_while_revalidate), (true, Some(3600), Some(60)));
//! ```

use core::fmt;

use crate::_swar::{eq_ascii_4, eq_ascii_8, eq_ascii_ci, find_etag_stop, scan_quoted_end, scan_token_end, skip_ows, skip_ows_sep};
use crate::{doc_err_enum, ensure, trim_ows};
doc_err_enum! {
    #[doc = "Errors returned when parsing HTTP-date, ETag, Cache-Control, Vary, Age, or Retry-After header values."]
    #[non_exhaustive]
    #[derive(Copy, Clone, PartialEq, Eq, Hash, Debug)]
    pub enum CondError {
        InvalidDate => "invalid HTTP-date";
        InvalidETag => "invalid entity-tag";
        InvalidCacheControl => "invalid Cache-Control directive";
        InvalidVary => "invalid Vary header";
        InvalidAge => "invalid Age header";
        InvalidRetryAfter => "invalid Retry-After header";
    }
}
pub use crate::cookie::HttpDate;
crate::doc_enum! {
    #[doc = "Parsed RFC 9110 §10.2.3 `Retry-After` header value (`delay-seconds` or `HTTP-date`)."]
    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    pub enum RetryAfter {
        DelaySeconds(u64) => "Relative delay in non-negative integer seconds (`delay-seconds`).";
        Date(HttpDate) => "Absolute retry timestamp (`HTTP-date`).";
    }
}
impl RetryAfter {
    crate::pub_getters! {
    #[inline] fn parse(input: &[u8]) -> Result<Self, CondError> => parse_retry_after(input), "Parses an RFC 9110 §10.2.3 `Retry-After` header value (`delay-seconds` or `HTTP-date`).";
    }
    #[doc = "Encodes this `Retry-After` value into `out` without allocation."]
    #[inline]
    pub fn encode<S: crate::ByteSink + ?Sized>(self, out: &mut S) -> Result<usize, crate::SinkOverflow> {
        match self {
            Self::DelaySeconds(s) => crate::range::write_u64_dec_sink(s, out),
            Self::Date(d) => d.encode(out),
        }
    }
    #[doc = "Formats this `Retry-After` value into `buf` without allocation, returning `None` if `buf` is too small or an inner [`HttpDate`] is invalid."]
    #[inline]
    pub fn format_into(self, buf: &mut [u8]) -> Option<&str> {
        let mut sink = crate::SliceSink::new(buf);
        self.encode(&mut sink).ok()?;
        core::str::from_utf8(sink.into_written()).ok()
    }
}
crate::impl_typed_headers! {
    RetryAfter => (crate::TypedHeaderName::Known(crate::KnownHeader::RetryAfter), CondError, crate::SinkOverflow, Self::parse, |s: &Self, o| Self::encode(*s, o));
}
impl fmt::Display for RetryAfter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::DelaySeconds(s) => fmt::Display::fmt(&s, f),
            Self::Date(d) => d.fmt(f),
        }
    }
}
#[doc = "Parses an RFC 9110 §10.2.3 `Retry-After` header value (`delay-seconds` or `HTTP-date`)."]
#[inline]
pub fn parse_retry_after(input: &[u8]) -> Result<RetryAfter, CondError> {
    let b = trim_ows(input);
    ensure!(!b.is_empty(), CondError::InvalidRetryAfter);
    crate::ret_if!(b[0].is_ascii_digit(), crate::parse_content_length(b).map(RetryAfter::DelaySeconds).ok_or(CondError::InvalidRetryAfter));
    parse_http_date(b).map(RetryAfter::Date).map_err(|_| CondError::InvalidRetryAfter)
}
crate::pub_getters! {
#[inline] fn parse_http_date(input: &[u8]) -> Result<HttpDate, CondError> => HttpDate::_parse_rfc9110(input).map_err(|_| CondError::InvalidDate), "Parses an RFC 9110 §5.6.7 HTTP-date (`IMF-fixdate`, `rfc850-date`, or `asctime-date`).";
#[inline] fn parse_etag_list(input: &[u8]) -> EntityTagListIter<'_> => EntityTagListIter { rest: input, done: false }, "Parses a comma-separated list of entity-tags (excluding `*`) into a zero-allocation iterator.";
#[inline] fn if_match(header: &[u8], current: Option<&EntityTag<'_>>) -> Result<bool, CondError> => eval_etag_precond(header, current, true), "Evaluates RFC 9110 §13.1.1 `If-Match` precondition against `current` (`Ok(true)` = proceed, `Ok(false)` = `412`).";
#[inline] fn if_none_match(header: &[u8], current: Option<&EntityTag<'_>>) -> Result<bool, CondError> => eval_etag_precond(header, current, false), "Evaluates RFC 9110 §13.1.2 `If-None-Match` precondition against `current` (`Ok(true)` = proceed, `Ok(false)` = `304`/`412`).";
#[inline] fn if_modified_since(header: &[u8], last_modified: HttpDate) -> Result<bool, CondError> => Ok(last_modified > parse_http_date(header)?), "Evaluates RFC 9110 §13.1.3 `If-Modified-Since` against `last_modified` (`Ok(true)` = modified / proceed, `Ok(false)` = `304`).";
#[inline] fn if_unmodified_since(header: &[u8], last_modified: HttpDate) -> Result<bool, CondError> => Ok(last_modified <= parse_http_date(header)?), "Evaluates RFC 9110 §13.1.4 `If-Unmodified-Since` against `last_modified` (`Ok(true)` = unmodified / proceed, `Ok(false)` = `412`).";
#[inline] fn parse_age(input: &[u8]) -> Result<u32, CondError> => parse_delta_seconds(trim_ows(input)).ok_or(CondError::InvalidAge), "Parses an RFC 9111 §5.1 `Age` delta-seconds header value, clamping overflow to `u32::MAX`.";
#[inline] fn format_age_into(age: u32, dst: &mut [u8]) -> Option<usize> => crate::range::write_u64_dec(age as u64, dst), "Formats an RFC 9111 §5.1 `Age` delta-seconds value into `dst` without allocation.";
}
crate::pub_getters! {
    #[inline] fn encode_age[S: crate::ByteSink + ?Sized](age: u32, out: &mut S) -> Result<usize, crate::SinkOverflow> => crate::range::write_u64_dec_sink(age as u64, out), "Encodes an RFC 9111 §5.1 `Age` delta-seconds value into `out` without allocation.";
}
#[doc = "Parses a single RFC 9110 §8.8.3 `ETag` header value."]
#[inline]
pub fn parse_etag(input: &[u8]) -> Result<EntityTag<'_>, CondError> {
    let b = trim_ows(input);
    let (et, end) = parse_etag_from(b, 0)?;
    ensure!(end == b.len(), CondError::InvalidETag);
    Ok(et)
}
crate::doc_struct! {
    #[doc = "Parsed RFC 9110 §8.8.3 HTTP `ETag` (`\"opaque-tag\"` or `W/\"opaque-tag\"`)."]
    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    pub struct EntityTag<'a> {
        weak: bool => "`true` if prefixed with `W/` (weak validator).";
        tag: &'a [u8] => "Unquoted opaque-tag bytes (guaranteed valid `etagc` bytes).";
    }
}
impl<'a> EntityTag<'a> {
    crate::pub_getters! {
        #[inline] fn parse(input: &'a [u8]) -> Result<Self, CondError> => parse_etag(input), "Parses a single `ETag` value (trimmed of OWS).";
        #[inline(always)] strong_eq(&self, other: &Self) -> bool => !self.weak && !other.weak && self.tag == other.tag, "RFC 9110 §8.8.3.2 strong comparison: both tags must be strong and byte-equal.";
        #[inline(always)] weak_eq(&self, other: &Self) -> bool => self.tag == other.tag, "RFC 9110 §8.8.3.2 weak comparison: opaque-tags are byte-equal regardless of weakness.";
        #[inline] format_into(&self, dst: &mut [u8]) -> Option<usize> => self.encode(&mut crate::SliceSink::new(dst)).ok(), "Encodes this `ETag` (`\"tag\"` or `W/\"tag\"`) into `dst` without allocation, returning `None` if `dst` is too small or `self.tag` contains invalid `etagc` bytes.";
    }
    crate::impl_encode_dyn! {
        "Encodes this `ETag` into `out` without allocation." => (&self, out) -> Result<usize, crate::SinkOverflow> {
            crate::bail_if!(find_etag_stop(self.tag, 0).is_some(), crate::SinkOverflow);
            let pfx: &[u8] = if self.weak { b"W/\"" } else { b"\"" };
            let total = self.tag.len().checked_add(pfx.len() + 1).ok_or(crate::SinkOverflow)?;
            crate::sink::write_slices::<128>(out, &[pfx, self.tag, b"\""]).map(|()| total)
        }
    }
}
crate::impl_typed_headers! {
    EntityTag<'a> => (crate::TypedHeaderName::Known(crate::KnownHeader::ETag), CondError, crate::SinkOverflow, Self::parse, Self::encode);
}
impl fmt::Display for EntityTag<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        crate::bail_if!(find_etag_stop(self.tag, 0).is_some(), fmt::Error);
        let tag_str = core::str::from_utf8(self.tag).map_err(|_| fmt::Error)?;
        f.write_str(if self.weak { "W/\"" } else { "\"" })?;
        f.write_str(tag_str)?;
        f.write_str("\"")
    }
}
#[inline(always)]
fn parse_etag_from(b: &[u8], i: usize) -> Result<(EntityTag<'_>, usize), CondError> {
    let (weak, start) = if i + 3 <= b.len() && b[i] == b'W' && b[i + 1] == b'/' { (true, i + 2) } else { (false, i) };
    ensure!(b.get(start) == Some(&b'"'), CondError::InvalidETag);
    let pos = find_etag_stop(b, start + 1).ok_or(CondError::InvalidETag)?;
    ensure!(b[pos] == b'"', CondError::InvalidETag);
    Ok((EntityTag { weak, tag: &b[start + 1..pos] }, pos + 1))
}
#[doc = "Zero-allocation iterator over entity-tags in a comma-separated `If-Match` / `If-None-Match` header value."]
#[derive(Clone, Debug)]
pub struct EntityTagListIter<'a> {
    rest: &'a [u8],
    done: bool,
}
impl<'a> Iterator for EntityTagListIter<'a> {
    type Item = Result<EntityTag<'a>, CondError>;
    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        crate::ret_if!(self.done, None);
        let (b, len, i) = (self.rest, self.rest.len(), skip_ows_sep(self.rest, 0, b','));
        if i == len {
            self.done = true;
            return None;
        }
        match parse_etag_from(b, i) {
            Ok((et, ni)) => {
                let i = skip_ows(b, ni);
                if i == len {
                    (self.done, self.rest) = (true, b"");
                } else if b[i] == b',' {
                    self.rest = &b[i + 1..];
                } else {
                    self.done = true;
                    return Some(Err(CondError::InvalidETag));
                }
                Some(Ok(et))
            }
            Err(e) => {
                self.done = true;
                Some(Err(e))
            }
        }
    }
}
impl core::iter::FusedIterator for EntityTagListIter<'_> {}
#[inline(never)]
fn eval_etag_precond(header: &[u8], current: Option<&EntityTag<'_>>, strong: bool) -> Result<bool, CondError> {
    let b = trim_ows(header);
    ensure!(!b.is_empty(), CondError::InvalidETag);
    crate::ret_if!(b == b"*", Ok(if strong { current.is_some() } else { current.is_none() }));
    let (mut saw_any, mut matched) = (false, false);
    for res in parse_etag_list(b) {
        let et = res?;
        saw_any = true;
        if !matched
            && let Some(cur) = current
            && (!strong || (!cur.weak && !et.weak))
            && cur.tag == et.tag
        {
            matched = true;
        }
    }
    ensure!(saw_any, CondError::InvalidETag);
    Ok(if strong { matched } else { !matched })
}
#[doc = "Evaluates RFC 9110 §13.1.5 `If-Range` against strong `etag` or exact `last_modified` (`Ok(true)` = process `Range`, `Ok(false)` = send full representation)."]
#[inline]
pub fn if_range(header: &[u8], etag: Option<&EntityTag<'_>>, last_modified: Option<HttpDate>) -> Result<bool, CondError> {
    let b = trim_ows(header);
    ensure!(!b.is_empty(), CondError::InvalidDate);
    if b[0] == b'"' || b.starts_with(b"W/") {
        let et = parse_etag(b)?;
        return Ok(etag.is_some_and(|cur| cur.strong_eq(&et)));
    }
    Ok(last_modified == Some(parse_http_date(b)?))
}
crate::doc_enum! {
    #[doc = "Outcome of RFC 9110 §13.2.2 conditional request precondition evaluation."]
    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    pub enum PreconditionResult {
        Proceed => "All preconditions passed; perform the requested action (or ignore `Range` if `If-Range` did not match).";
        ProcessRange => "All preconditions passed and `If-Range` matched (or was absent) for a `GET` range request (`206 Partial Content`).";
        NotModified => "Precondition failed for `GET`/`HEAD`; respond `304 Not Modified`.";
        PreconditionFailed => "Precondition failed; respond `412 Precondition Failed`.";
    }
}
crate::doc_struct! {
    #[doc = "Request precondition header values supplied to [`evaluate_preconditions`]."]
    #[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
    pub struct Preconditions<'a> {
        if_match: Option<&'a [u8]> => "Raw `If-Match` header value, if present.";
        if_unmodified_since: Option<&'a [u8]> => "Raw `If-Unmodified-Since` header value, if present.";
        if_none_match: Option<&'a [u8]> => "Raw `If-None-Match` header value, if present.";
        if_modified_since: Option<&'a [u8]> => "Raw `If-Modified-Since` header value, if present.";
        if_range: Option<&'a [u8]> => "Raw `If-Range` header value, if present.";
        has_range: bool => "`true` if the request includes a `Range` header field.";
    }
}
#[doc = "Evaluates RFC 9110 §13.2.2 conditional request preconditions in exact 5-step precedence order."]
#[inline]
pub fn evaluate_preconditions(method: impl AsRef<[u8]>, headers: &Preconditions<'_>, etag: Option<&EntityTag<'_>>, last_modified: Option<HttpDate>) -> Result<PreconditionResult, CondError> {
    if let Some(im) = headers.if_match {
        crate::ret_if!(!if_match(im, etag)?, Ok(PreconditionResult::PreconditionFailed));
    } else if let (Some(ius), Some(lm)) = (headers.if_unmodified_since, last_modified)
        && let Ok(false) = if_unmodified_since(ius, lm)
    {
        return Ok(PreconditionResult::PreconditionFailed);
    }
    let m = method.as_ref();
    let is_get = m == b"GET";
    let is_get_head = is_get || m == b"HEAD";
    if let Some(inm) = headers.if_none_match {
        crate::ret_if!(!if_none_match(inm, etag)?, Ok(if is_get_head { PreconditionResult::NotModified } else { PreconditionResult::PreconditionFailed }));
    } else if is_get_head
        && let (Some(ims), Some(lm)) = (headers.if_modified_since, last_modified)
        && let Ok(false) = if_modified_since(ims, lm)
    {
        return Ok(PreconditionResult::NotModified);
    }
    crate::ret_if!(is_get && headers.has_range && headers.if_range.is_none_or(|ir| matches!(if_range(ir, etag, last_modified), Ok(true))), Ok(PreconditionResult::ProcessRange));
    Ok(PreconditionResult::Proceed)
}
crate::doc_enum! {
    #[doc = "Parsed zero-allocation RFC 9110 §12.5.5 `Vary` header value."]
    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    pub enum Vary<'a> {
        "Wildcard `*`: response varies on unenumerated factors." => Any;
        "Validated comma-separated list of HTTP header field-names." => Fields(&'a [u8]);
    }
}
crate::def_token_list_iter!("Zero-allocation iterator over header field-names in a [`Vary`] header value.", VaryIter);
impl<'a> Vary<'a> {
    crate::pub_getters! {
        #[inline] fn parse(input: &'a [u8]) -> Result<Self, CondError> => parse_vary(input), "Parses an RFC 9110 §12.5.5 `Vary` header value.";
        #[inline(always)] const is_any(&self) -> bool => matches!(*self, Self::Any), "Returns `true` if `Vary` contains `*`.";
        #[inline] fn contains(&self, header_name: &[u8]) -> bool => self.is_any() || self.iter().any(|f| eq_ascii_ci(f, header_name)), "Returns `true` if `self` is [`Vary::Any`] or lists `header_name` (ASCII case-insensitive).";
        #[inline] format_into(&self, dst: &mut [u8]) -> Option<usize> => self.encode(&mut crate::SliceSink::new(dst)).ok(), "Formats this `Vary` header value into `dst` without allocation, returning `None` if `dst` is too small.";
        #[inline(always)] const fn iter(&self) -> VaryIter<'a> =>
            VaryIter(crate::TokenListIter::new(match *self { Self::Any => b"", Self::Fields(b) => b })), "Returns a zero-allocation iterator over listed field-names (empty for [`Vary::Any`]).";
    }
    #[doc = "Encodes this `Vary` header value into `out` without allocation."]
    #[inline]
    pub fn encode<S: crate::ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, crate::SinkOverflow> {
        match *self {
            Self::Any => {
                out.try_push(b'*')?;
                Ok(1)
            }
            Self::Fields(b) => crate::encode_raw_token_list(b, out),
        }
    }
}
crate::impl_typed_headers! {
    Vary<'a> => (crate::TypedHeaderName::Known(crate::KnownHeader::Vary), CondError, crate::SinkOverflow, Self::parse, Self::encode);
}
impl fmt::Display for Vary<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::Any => f.write_str("*"),
            Self::Fields(b) => crate::display_raw_token_list(b, f),
        }
    }
}
#[doc = "Parses an RFC 9110 §12.5.5 `Vary` header value (`*` or comma-separated header field-names)."]
#[inline]
pub fn parse_vary(input: &[u8]) -> Result<Vary<'_>, CondError> {
    let (b, count, any) = crate::validate_token_list(input, CondError::InvalidVary)?;
    ensure!(count > 0, CondError::InvalidVary);
    Ok(if any { Vary::Any } else { Vary::Fields(b) })
}
#[doc = "Compact, zero-allocation parsed RFC 9111 §5.2 `Cache-Control` directives."]
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct CacheControl {
    flags: u16,
    #[doc = "`max-age=<delta-seconds>` directive."]
    pub max_age: Option<u32>,
    #[doc = "`s-maxage=<delta-seconds>` directive."]
    pub s_maxage: Option<u32>,
    #[doc = "Optional `<delta-seconds>` argument to `max-stale` (use [`Self::has_max_stale`] to detect bare `max-stale`)."]
    pub max_stale: Option<u32>,
    #[doc = "`min-fresh=<delta-seconds>` directive."]
    pub min_fresh: Option<u32>,
    #[doc = "`stale-while-revalidate=<delta-seconds>` directive (RFC 5861)."]
    pub stale_while_revalidate: Option<u32>,
    #[doc = "`stale-if-error=<delta-seconds>` directive (RFC 5861)."]
    pub stale_if_error: Option<u32>,
}
#[repr(C, align(64))]
struct CcFlagTable {
    bytes: [u8; 110],
    offs: [u8; 11],
}
static CC_FLAGS: CcFlagTable = CcFlagTable { bytes: *b"publicprivateno-cacheno-storeno-transformonly-if-cachedmust-revalidateproxy-revalidateimmutablemust-understand", offs: [0, 6, 13, 21, 29, 41, 55, 70, 86, 95, 110] };
#[inline(always)]
fn cc_flag_name(idx: usize) -> &'static [u8] {
    &CC_FLAGS.bytes[CC_FLAGS.offs[idx] as usize..CC_FLAGS.offs[idx + 1] as usize]
}
#[cold]
#[inline(never)]
fn parse_delta_seconds_long(b: &[u8]) -> Option<u32> {
    b.iter().try_fold(0u32, |v, &c| {
        let d = c.wrapping_sub(b'0');
        (d <= 9).then_some(v.saturating_mul(10).saturating_add(d as u32))
    })
}
#[cold]
#[inline(never)]
fn parse_cc_quoted(input: &[u8], i: usize) -> Result<(&[u8], usize), CondError> {
    let end = scan_quoted_end(input, i).ok_or(CondError::InvalidCacheControl)?;
    Ok((&input[i..end], end + 1))
}
const CC_PUBLIC: u16 = 1 << 0;
const CC_PRIVATE: u16 = 1 << 1;
const CC_NO_CACHE: u16 = 1 << 2;
const CC_NO_STORE: u16 = 1 << 3;
const CC_NO_TRANSFORM: u16 = 1 << 4;
const CC_ONLY_IF_CACHED: u16 = 1 << 5;
const CC_MUST_REVALIDATE: u16 = 1 << 6;
const CC_PROXY_REVALIDATE: u16 = 1 << 7;
const CC_IMMUTABLE: u16 = 1 << 8;
const CC_MUST_UNDERSTAND: u16 = 1 << 9;
const CC_MAX_STALE: u16 = 1 << 10;
impl CacheControl {
    #[inline(always)]
    pub(crate) const fn raw_flags(self) -> u16 {
        self.flags
    }
    #[inline(always)]
    pub(crate) const fn from_raw(flags: u16, max_age: Option<u32>, s_maxage: Option<u32>, max_stale: Option<u32>, min_fresh: Option<u32>, stale_while_revalidate: Option<u32>, stale_if_error: Option<u32>) -> Self {
        Self { flags, max_age, s_maxage, max_stale, min_fresh, stale_while_revalidate, stale_if_error }
    }
    crate::pub_getters! {
        #[inline] fn parse(input: &[u8]) -> Result<Self, CondError> => parse_cache_control(input), "Parses an RFC 9111 §5.2 `Cache-Control` header value.";
        #[inline] format_into(&self, dst: &mut [u8]) -> Option<usize> => self.encode(&mut crate::SliceSink::new(dst)).ok(), "Formats these `Cache-Control` directives into `dst` without allocation, returning `None` if `dst` is too small.";
        #[inline] fn remaining_ttl(&self, is_shared: bool, date: Option<HttpDate>, expires: Option<HttpDate>, current_age: u32) -> Option<u64> =>
            self.freshness_lifetime(is_shared, date, expires).map(|lt| lt.saturating_sub(current_age as u64)), "Calculates remaining fresh TTL in seconds (`freshness_lifetime.saturating_sub(current_age)`).";
    }
    /// Merges directives from another `Cache-Control` header (flags OR'd, later delta-seconds override if present).
    #[inline]
    pub fn merge(&mut self, other: Self) {
        self.flags |= other.flags;
        (self.max_age, self.s_maxage, self.min_fresh, self.stale_while_revalidate, self.stale_if_error) = (
            other.max_age.or(self.max_age),
            other.s_maxage.or(self.s_maxage),
            other.min_fresh.or(self.min_fresh),
            other.stale_while_revalidate.or(self.stale_while_revalidate),
            other.stale_if_error.or(self.stale_if_error),
        );
        self.max_stale = if other.has_max_stale() { other.max_stale } else { other.max_stale.or(self.max_stale) };
    }
    crate::impl_encode_dyn! {
        "Encodes these `Cache-Control` directives into `out` without allocation." => (&self, out) -> Result<usize, crate::SinkOverflow> {
            crate::sink::stage_atomic::<256, crate::SinkOverflow>(out, 64, |o| {
                let mut wrote = false;
                #[inline(always)]
                fn push_sep<S: crate::ByteSink + ?Sized>(o: &mut S, wrote: &mut bool, src: &[u8]) -> Result<(), crate::SinkOverflow> {
                    if *wrote {
                        o.try_extend_from_slice(b", ")?;
                    }
                    *wrote = true;
                    o.try_extend_from_slice(src)
                }
                let mut rem = self.flags & 0x03FF;
                while rem != 0 {
                    let idx = rem.trailing_zeros() as usize;
                rem &= rem - 1;
                push_sep(o, &mut wrote, cc_flag_name(idx))?;
            }
            if self.max_stale.is_none() && self.has_max_stale() {
                push_sep(o, &mut wrote, b"max-stale")?;
            }
            for (val, pfx) in [
                (self.max_stale, b"max-stale=".as_slice()),
                (self.max_age, b"max-age="),
                (self.s_maxage, b"s-maxage="),
                (self.min_fresh, b"min-fresh="),
                (self.stale_while_revalidate, b"stale-while-revalidate="),
                (self.stale_if_error, b"stale-if-error="),
            ] {
                if let Some(v) = val {
                    push_sep(o, &mut wrote, pfx)?;
                    crate::range::write_u64_dec_sink(v as u64, o)?;
                }
            }
            Ok(())
        })
        }
    }
    /// Calculates RFC 9111 §4.2.1 freshness lifetime in seconds (`s-maxage` for shared caches > `max-age` > `Expires - Date`).
    #[inline]
    pub fn freshness_lifetime(&self, is_shared: bool, date: Option<HttpDate>, expires: Option<HttpDate>) -> Option<u64> {
        if is_shared && let Some(s) = self.s_maxage {
            Some(s as u64)
        } else if let Some(m) = self.max_age {
            Some(m as u64)
        } else if let (Some(d), Some(e)) = (date, expires) {
            Some(e.to_unix_secs().saturating_sub(d.to_unix_secs()).max(0) as u64)
        } else {
            None
        }
    }
}
impl CacheControl {
    #[inline(always)]
    const fn with_flag(mut self, bit: u16, value: bool) -> Self {
        if value {
            self.flags |= bit;
        } else {
            self.flags &= !bit;
        }
        self
    }
    crate::pub_getters! {
        #[inline(always)] const public(self) -> bool => (self.flags & CC_PUBLIC) != 0, "Returns `true` if `public` was present.";
        #[inline(always)] const with_public(self, value: bool) -> Self => self.with_flag(CC_PUBLIC, value), "Consuming builder setter for the corresponding `Cache-Control` flag directive.";
        #[inline(always)] const private(self) -> bool => (self.flags & CC_PRIVATE) != 0, "Returns `true` if `private` was present.";
        #[inline(always)] const with_private(self, value: bool) -> Self => self.with_flag(CC_PRIVATE, value), "Consuming builder setter for the corresponding `Cache-Control` flag directive.";
        #[inline(always)] const no_cache(self) -> bool => (self.flags & CC_NO_CACHE) != 0, "Returns `true` if `no-cache` was present.";
        #[inline(always)] const with_no_cache(self, value: bool) -> Self => self.with_flag(CC_NO_CACHE, value), "Consuming builder setter for the corresponding `Cache-Control` flag directive.";
        #[inline(always)] const no_store(self) -> bool => (self.flags & CC_NO_STORE) != 0, "Returns `true` if `no-store` was present.";
        #[inline(always)] const with_no_store(self, value: bool) -> Self => self.with_flag(CC_NO_STORE, value), "Consuming builder setter for the corresponding `Cache-Control` flag directive.";
        #[inline(always)] const no_transform(self) -> bool => (self.flags & CC_NO_TRANSFORM) != 0, "Returns `true` if `no-transform` was present.";
        #[inline(always)] const with_no_transform(self, value: bool) -> Self => self.with_flag(CC_NO_TRANSFORM, value), "Consuming builder setter for the corresponding `Cache-Control` flag directive.";
        #[inline(always)] const only_if_cached(self) -> bool => (self.flags & CC_ONLY_IF_CACHED) != 0, "Returns `true` if `only-if-cached` was present.";
        #[inline(always)] const with_only_if_cached(self, value: bool) -> Self => self.with_flag(CC_ONLY_IF_CACHED, value), "Consuming builder setter for the corresponding `Cache-Control` flag directive.";
        #[inline(always)] const must_revalidate(self) -> bool => (self.flags & CC_MUST_REVALIDATE) != 0, "Returns `true` if `must-revalidate` was present.";
        #[inline(always)] const with_must_revalidate(self, value: bool) -> Self => self.with_flag(CC_MUST_REVALIDATE, value), "Consuming builder setter for the corresponding `Cache-Control` flag directive.";
        #[inline(always)] const proxy_revalidate(self) -> bool => (self.flags & CC_PROXY_REVALIDATE) != 0, "Returns `true` if `proxy-revalidate` was present.";
        #[inline(always)] const with_proxy_revalidate(self, value: bool) -> Self => self.with_flag(CC_PROXY_REVALIDATE, value), "Consuming builder setter for the corresponding `Cache-Control` flag directive.";
        #[inline(always)] const immutable(self) -> bool => (self.flags & CC_IMMUTABLE) != 0, "Returns `true` if `immutable` was present.";
        #[inline(always)] const with_immutable(self, value: bool) -> Self => self.with_flag(CC_IMMUTABLE, value), "Consuming builder setter for the corresponding `Cache-Control` flag directive.";
        #[inline(always)] const must_understand(self) -> bool => (self.flags & CC_MUST_UNDERSTAND) != 0, "Returns `true` if `must-understand` was present.";
        #[inline(always)] const with_must_understand(self, value: bool) -> Self => self.with_flag(CC_MUST_UNDERSTAND, value), "Consuming builder setter for the corresponding `Cache-Control` flag directive.";
        #[inline(always)] const has_max_stale(self) -> bool => (self.flags & CC_MAX_STALE) != 0, "Returns `true` if `max-stale` (with or without a delta-seconds value) was present.";
        #[inline(always)] const with_has_max_stale(self, value: bool) -> Self => self.with_flag(CC_MAX_STALE, value), "Consuming builder setter for the corresponding `Cache-Control` flag directive.";
    }
}
crate::impl_typed_headers! {
    CacheControl => (crate::TypedHeaderName::Known(crate::KnownHeader::CacheControl), CondError, crate::SinkOverflow, Self::parse, Self::encode);
}
impl<'a> crate::CombinableTypedHeader<'a> for CacheControl {
    #[inline]
    fn combine_value(&mut self, value: &'a [u8]) -> Result<(), Self::DecodeError> {
        self.merge(Self::parse(value)?);
        Ok(())
    }
}
impl fmt::Display for CacheControl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut buf = [0u8; 320];
        let n = self.format_into(&mut buf).ok_or(fmt::Error)?;
        f.write_str(core::str::from_utf8(&buf[..n]).map_err(|_| fmt::Error)?)
    }
}
#[inline]
fn parse_delta_seconds(b: &[u8]) -> Option<u32> {
    if b.is_empty() {
        None
    } else if b.len() <= 9 {
        let mut v = 0u32;
        for &c in b {
            let d = c.wrapping_sub(b'0');
            crate::ret_if!(d > 9, None);
            v = v * 10 + d as u32;
        }
        Some(v)
    } else {
        parse_delta_seconds_long(b)
    }
}
#[inline]
fn scan_cc_val(input: &[u8], mut i: usize) -> Result<(Option<u32>, bool, usize), CondError> {
    let len = input.len();
    ensure!(i < len, CondError::InvalidCacheControl);
    if input[i] == b'"' {
        let (q, ni) = parse_cc_quoted(input, i + 1)?;
        return Ok((parse_delta_seconds(q), true, ni));
    }
    let (vs, mut v, lim) = (i, 0u32, len.min(i + 9));
    while i < lim {
        let d = input[i].wrapping_sub(b'0');
        crate::brk_if!(d > 9);
        v = v * 10 + d as u32;
        i += 1;
    }
    if i == len || matches!(input[i], b',' | b' ' | b'\t') {
        ensure!(i > vs, CondError::InvalidCacheControl);
        return Ok((Some(v), true, i));
    }
    let end = scan_token_end(input, i);
    ensure!(end > vs, CondError::InvalidCacheControl);
    Ok((if i == lim && i > vs { parse_delta_seconds_long(&input[vs..end]) } else { None }, true, end))
}
#[doc = "Parses an RFC 9111 §5.2 `Cache-Control` header value in O(N) time and O(1) stack space."]
pub fn parse_cache_control(input: &[u8]) -> Result<CacheControl, CondError> {
    let (mut cc, mut i, len) = (CacheControl::default(), 0usize, input.len());
    while i < len {
        i = skip_ows_sep(input, i, b',');
        crate::brk_if!(i >= len);
        let ns = i;
        i = scan_token_end(input, i);
        ensure!(i > ns, CondError::InvalidCacheControl);
        let name = &input[ns..i];
        let (num_val, has_val) = if i < len && input[i] == b'=' {
            let (nv, hv, ni) = scan_cc_val(input, i + 1)?;
            i = ni;
            (nv, hv)
        } else {
            (None, false)
        };
        i = skip_ows(input, i);
        if i < len {
            ensure!(input[i] == b',', CondError::InvalidCacheControl);
            i += 1;
        }
        match name.len() {
            6 if eq_ascii_4(name, 0, b"publ") && eq_ascii_4(name, 2, b"blic") => cc.flags |= CC_PUBLIC,
            7 if eq_ascii_4(name, 0, b"priv") && eq_ascii_4(name, 3, b"vate") => cc.flags |= CC_PRIVATE,
            7 if eq_ascii_4(name, 0, b"max-") && eq_ascii_4(name, 3, b"-age") => cc.max_age = num_val.or(cc.max_age),
            8 if eq_ascii_8(name, 0, b"no-cache") => cc.flags |= CC_NO_CACHE,
            8 if eq_ascii_8(name, 0, b"no-store") => cc.flags |= CC_NO_STORE,
            8 if eq_ascii_8(name, 0, b"s-maxage") => cc.s_maxage = num_val.or(cc.s_maxage),
            9 if eq_ascii_8(name, 0, b"immutabl") && (name[8] | 0x20) == b'e' => cc.flags |= CC_IMMUTABLE,
            9 if eq_ascii_8(name, 0, b"min-fres") && (name[8] | 0x20) == b'h' => cc.min_fresh = num_val.or(cc.min_fresh),
            9 if eq_ascii_8(name, 0, b"max-stal") && (name[8] | 0x20) == b'e' => {
                cc.flags |= CC_MAX_STALE;
                cc.max_stale = if has_val { num_val.or(cc.max_stale) } else { None };
            }
            12 if eq_ascii_8(name, 0, b"no-trans") && eq_ascii_4(name, 8, b"form") => cc.flags |= CC_NO_TRANSFORM,
            14 if eq_ascii_8(name, 0, b"only-if-") && eq_ascii_8(name, 6, b"f-cached") => cc.flags |= CC_ONLY_IF_CACHED,
            14 if eq_ascii_8(name, 0, b"stale-if") && eq_ascii_8(name, 6, b"if-error") => cc.stale_if_error = num_val.or(cc.stale_if_error),
            15 if eq_ascii_8(name, 0, b"must-rev") && eq_ascii_8(name, 7, b"validate") => cc.flags |= CC_MUST_REVALIDATE,
            15 if eq_ascii_8(name, 0, b"must-und") && eq_ascii_8(name, 7, b"derstand") => cc.flags |= CC_MUST_UNDERSTAND,
            16 if eq_ascii_8(name, 0, b"proxy-re") && eq_ascii_8(name, 8, b"validate") => cc.flags |= CC_PROXY_REVALIDATE,
            22 if eq_ascii_8(name, 0, b"stale-wh") && eq_ascii_8(name, 8, b"ile-reva") && eq_ascii_8(name, 14, b"validate") => {
                cc.stale_while_revalidate = num_val.or(cc.stale_while_revalidate);
            }
            _ => {}
        }
    }
    Ok(cc)
}
