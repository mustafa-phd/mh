//! Zero-allocation `no_std` RFC 9110 / RFC 9111 conditional and caching header parsers and evaluators:
//! **HTTP-date** (`IMF-fixdate` / `obs-date`), **ETag** (`EntityTag`, `If-Match`, `If-None-Match`),
//! and **Cache-Control** directives.
//!
//! ```
//! use marbhttp_header::cond::{if_none_match, parse_cache_control, parse_etag, parse_http_date};
//! let dt = parse_http_date(b"Wed, 21 Oct 2015 07:28:00 GMT").unwrap();
//! assert_eq!((dt.year, dt.month, dt.day, dt.to_unix_secs()), (2015, 10, 21, 1445412480));
//! let etag = parse_etag(b"W/\"v1\"").unwrap();
//! assert_eq!(if_none_match(b"\"v1\", \"v2\"", Some(&etag)), Ok(false));
//! let cc = parse_cache_control(b"public, max-age=3600, stale-while-revalidate=60").unwrap();
//! assert_eq!((cc.public(), cc.max_age, cc.stale_while_revalidate), (true, Some(3600), Some(60)));
//! ```

use crate::{def_err_enum, def_items, ensure};
use core::fmt;
use marbhttp_header_secure::{trim_ows, TOKEN_MAP};

def_items! {
    def_err_enum!(
        /// Errors returned when parsing HTTP-date, ETag, or Cache-Control header values.
        pub enum CondError {
            InvalidDate => "invalid HTTP-date",
            InvalidETag => "invalid entity-tag",
            InvalidCacheControl => "invalid Cache-Control directive",
        }
    );

    /// Parsed RFC 9110 §5.6.7 HTTP-date in GMT/UTC.
    #[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
    pub struct HttpDate {
        /// Four-digit Gregorian year (`0000`..=`9999`).
        pub year: u16,
        /// Month of year (`1`..=`12`).
        pub month: u8,
        /// Day of month (`1`..=`31`).
        pub day: u8,
        /// Hour of day (`0`..=`23`).
        pub hour: u8,
        /// Minute of hour (`0`..=`59`).
        pub minute: u8,
        /// Second of minute (`0`..=`60`, allowing leap second `60` per RFC 9110).
        pub second: u8,
    }

    const DAYS_3: [&[u8; 3]; 7] = [b"Sun", b"Mon", b"Tue", b"Wed", b"Thu", b"Fri", b"Sat"];
    const MONTHS_3: [&[u8; 3]; 12] = [b"Jan", b"Feb", b"Mar", b"Apr", b"May", b"Jun", b"Jul", b"Aug", b"Sep", b"Oct", b"Nov", b"Dec"];
    const DAYS_LONG: [&[u8]; 7] = [b"Sunday", b"Monday", b"Tuesday", b"Wednesday", b"Thursday", b"Friday", b"Saturday"];

    #[inline(always)] fn dec2(b: &[u8]) -> Option<u8> {
        let (d0, d1) = (b[0].wrapping_sub(b'0'), b[1].wrapping_sub(b'0'));
        if d0 > 9 || d1 > 9 { None } else { Some(d0 * 10 + d1) }
    }
    #[inline(always)] fn dec4(b: &[u8]) -> Option<u16> {
        Some(dec2(&b[..2])? as u16 * 100 + dec2(&b[2..4])? as u16)
    }
    #[inline(always)] fn parse_month(b: &[u8]) -> Option<u8> {
        let w = [b[0], b[1], b[2]];
        MONTHS_3.iter().position(|&m| *m == w).map(|i| i as u8 + 1)
    }
    #[inline(always)] fn is_leap(y: u16) -> bool { (y.is_multiple_of(4) && !y.is_multiple_of(100)) || y.is_multiple_of(400) }
    #[inline(always)] fn days_in_month(y: u16, m: u8) -> u8 {
        match m { 1 | 3 | 5 | 7 | 8 | 10 | 12 => 31, 4 | 6 | 9 | 11 => 30, 2 => 28 + u8::from(is_leap(y)), _ => 0 }
    }
    #[inline(always)] fn parse_hms(b: &[u8]) -> Option<(u8, u8, u8)> {
        if b[2] != b':' || b[5] != b':' { return None; }
        let (h, m, s) = (dec2(&b[0..2])?, dec2(&b[3..5])?, dec2(&b[6..8])?);
        (h <= 23 && m <= 59 && s <= 60).then_some((h, m, s))
    }
    #[inline(always)] fn build_date(year: u16, month: u8, day: u8, (hour, minute, second): (u8, u8, u8)) -> Result<HttpDate, CondError> {
        ensure!(day >= 1 && day <= days_in_month(year, month), CondError::InvalidDate);
        Ok(HttpDate { year, month, day, hour, minute, second })
    }
    #[inline(always)] fn days_from_civil(y: i64, m: u8, d: u8) -> i64 {
        let y = y - i64::from(m <= 2);
        let era = y.div_euclid(400);
        let yoe = y.rem_euclid(400);
        let mp = (m as i64 + if m > 2 { -3 } else { 9 }) as u32;
        let doy = (153 * mp as i64 + 2) / 5 + d as i64 - 1;
        let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
        era * 146_097 + doe - 719_468
    }

    impl HttpDate {
        /// Parses an RFC 9110 §5.6.7 HTTP-date (`IMF-fixdate`, `rfc850-date`, or `asctime-date`).
        #[inline] pub fn parse(input: &[u8]) -> Result<Self, CondError> { parse_http_date(input) }
        /// Converts this UTC date/time to signed Unix timestamp seconds since `1970-01-01T00:00:00Z` in O(1).
        #[inline] pub fn to_unix_secs(self) -> i64 {
            days_from_civil(self.year as i64, self.month, self.day) * 86_400
                + self.hour as i64 * 3_600
                + self.minute as i64 * 60
                + self.second as i64
        }
        /// Formats this date as a canonical 29-byte RFC 9110 `IMF-fixdate` into `buf`, returning `None` if `buf.len() < 29`.
        #[inline] pub fn format_into(self, buf: &mut [u8]) -> Option<&str> {
            if buf.len() < 29 || !(1..=12).contains(&self.month) { return None; }
            let wd = (days_from_civil(self.year as i64, self.month, self.day) + 4).rem_euclid(7) as usize;
            let (d, m) = (DAYS_3[wd], MONTHS_3[(self.month - 1) as usize]);
            let p2 = |v: u8| [b'0' + (v / 10) % 10, b'0' + v % 10];
            let (dd, hh, mm, ss) = (p2(self.day), p2(self.hour), p2(self.minute), p2(self.second));
            let (y0, y1) = (p2((self.year / 100) as u8), p2((self.year % 100) as u8));
            let out: [u8; 29] = [
                d[0], d[1], d[2], b',', b' ', dd[0], dd[1], b' ', m[0], m[1], m[2], b' ',
                y0[0], y0[1], y1[0], y1[1], b' ', hh[0], hh[1], b':', mm[0], mm[1], b':', ss[0], ss[1], b' ', b'G', b'M', b'T',
            ];
            buf[..29].copy_from_slice(&out);
            // SAFETY: `out` contains only ASCII bytes.
            Some(unsafe { core::str::from_utf8_unchecked(&buf[..29]) })
        }
    }

    impl fmt::Display for HttpDate {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            let mut buf = [0u8; 29];
            f.write_str(self.format_into(&mut buf).ok_or(fmt::Error)?)
        }
    }

    /// Parses an RFC 9110 §5.6.7 HTTP-date (`IMF-fixdate`, `rfc850-date`, or `asctime-date`).
    #[inline] pub fn parse_http_date(input: &[u8]) -> Result<HttpDate, CondError> {
        let b = trim_ows(input);
        // Fast path: IMF-fixdate ("Sun, 06 Nov 1994 08:49:37 GMT", 29 bytes)
        if b.len() == 29 && b[3] == b',' && b[4] == b' ' && b[7] == b' ' && b[11] == b' ' && b[16] == b' ' && &b[25..29] == b" GMT" {
            ensure!(DAYS_3.iter().any(|&d| *d == [b[0], b[1], b[2]]), CondError::InvalidDate);
            let day = dec2(&b[5..7]).ok_or(CondError::InvalidDate)?;
            let month = parse_month(&b[8..11]).ok_or(CondError::InvalidDate)?;
            let year = dec4(&b[12..16]).ok_or(CondError::InvalidDate)?;
            let hms = parse_hms(&b[17..25]).ok_or(CondError::InvalidDate)?;
            return build_date(year, month, day, hms);
        }
        parse_http_date_obs(b)
    }

    #[cold] #[inline(never)] fn parse_http_date_obs(b: &[u8]) -> Result<HttpDate, CondError> {
        // ANSI C asctime: "Sun Nov  6 08:49:37 1994" (24 bytes)
        if b.len() == 24 && b[3] == b' ' && b[7] == b' ' && b[10] == b' ' && b[19] == b' ' {
            ensure!(DAYS_3.iter().any(|&d| *d == [b[0], b[1], b[2]]), CondError::InvalidDate);
            let month = parse_month(&b[4..7]).ok_or(CondError::InvalidDate)?;
            let day = if b[8] == b' ' {
                let d1 = b[9].wrapping_sub(b'0');
                ensure!(d1 <= 9, CondError::InvalidDate);
                d1
            } else {
                dec2(&b[8..10]).ok_or(CondError::InvalidDate)?
            };
            let hms = parse_hms(&b[11..19]).ok_or(CondError::InvalidDate)?;
            let year = dec4(&b[20..24]).ok_or(CondError::InvalidDate)?;
            return build_date(year, month, day, hms);
        }
        // Obsolete RFC 850: "Sunday, 06-Nov-94 08:49:37 GMT"
        let comma = b.iter().position(|&c| c == b',').ok_or(CondError::InvalidDate)?;
        ensure!(DAYS_LONG.contains(&&b[..comma]), CondError::InvalidDate);
        let r = b.get(comma + 1..).ok_or(CondError::InvalidDate)?;
        ensure!(r.len() == 23 && r[0] == b' ' && r[3] == b'-' && r[7] == b'-' && r[10] == b' ' && &r[19..23] == b" GMT", CondError::InvalidDate);
        let day = dec2(&r[1..3]).ok_or(CondError::InvalidDate)?;
        let month = parse_month(&r[4..7]).ok_or(CondError::InvalidDate)?;
        let y2 = dec2(&r[8..10]).ok_or(CondError::InvalidDate)? as u16;
        let year = if y2 >= 70 { 1900 + y2 } else { 2000 + y2 };
        let hms = parse_hms(&r[11..19]).ok_or(CondError::InvalidDate)?;
        build_date(year, month, day, hms)
    }

    #[inline(always)] pub(crate) fn is_etagc(c: u8) -> bool { c == 0x21 || (0x23..=0x7e).contains(&c) || c >= 0x80 }

    /// Parsed RFC 9110 §8.8.3 HTTP `ETag` (`"opaque-tag"` or `W/"opaque-tag"`).
    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    pub struct EntityTag<'a> {
        /// `true` if prefixed with `W/` (weak validator).
        pub weak: bool,
        /// Unquoted opaque-tag bytes (guaranteed valid `etagc` bytes).
        pub tag: &'a [u8],
    }

    impl<'a> EntityTag<'a> {
        /// Parses a single `ETag` value (trimmed of OWS).
        #[inline] pub fn parse(input: &'a [u8]) -> Result<Self, CondError> { parse_etag(input) }
        /// RFC 9110 §8.8.3.2 strong comparison: both tags must be strong and byte-equal.
        #[inline(always)] pub fn strong_eq(&self, other: &Self) -> bool { !self.weak && !other.weak && self.tag == other.tag }
        /// RFC 9110 §8.8.3.2 weak comparison: opaque-tags are byte-equal regardless of weakness.
        #[inline(always)] pub fn weak_eq(&self, other: &Self) -> bool { self.tag == other.tag }
    }

    #[inline(always)] fn parse_etag_at(b: &[u8]) -> Result<(EntityTag<'_>, usize), CondError> {
        let (weak, start) = if b.len() >= 3 && b[0] == b'W' && b[1] == b'/' { (true, 2usize) } else { (false, 0usize) };
        ensure!(b.get(start) == Some(&b'"'), CondError::InvalidETag);
        let mut i = start + 1;
        while i < b.len() {
            let c = b[i];
            if c == b'"' { return Ok((EntityTag { weak, tag: &b[start + 1..i] }, i + 1)); }
            ensure!(is_etagc(c), CondError::InvalidETag);
            i += 1;
        }
        Err(CondError::InvalidETag)
    }

    /// Parses a single RFC 9110 §8.8.3 `ETag` header value.
    #[inline] pub fn parse_etag(input: &[u8]) -> Result<EntityTag<'_>, CondError> {
        let b = trim_ows(input);
        let (et, end) = parse_etag_at(b)?;
        ensure!(end == b.len(), CondError::InvalidETag);
        Ok(et)
    }

    /// Zero-allocation iterator over entity-tags in a comma-separated `If-Match` / `If-None-Match` header value.
    #[derive(Clone, Debug)]
    pub struct EntityTagListIter<'a> {
        rest: &'a [u8],
        done: bool,
    }

    impl<'a> Iterator for EntityTagListIter<'a> {
        type Item = Result<EntityTag<'a>, CondError>;
        #[inline] fn next(&mut self) -> Option<Self::Item> {
            if self.done { return None; }
            let mut b = self.rest;
            loop {
                b = trim_ows(b);
                if b.is_empty() { self.done = true; return None; }
                if b[0] == b',' { b = &b[1..]; continue; }
                break;
            }
            match parse_etag_at(b) {
                Ok((et, end)) => {
                    let tail = trim_ows(&b[end..]);
                    if tail.is_empty() { self.done = true; self.rest = b""; }
                    else if tail[0] == b',' { self.rest = &tail[1..]; }
                    else { self.done = true; return Some(Err(CondError::InvalidETag)); }
                    Some(Ok(et))
                }
                Err(e) => { self.done = true; Some(Err(e)) }
            }
        }
    }
    impl core::iter::FusedIterator for EntityTagListIter<'_> {}

    /// Parses a comma-separated list of entity-tags (excluding `*`) into a zero-allocation iterator.
    #[inline] pub fn parse_etag_list(input: &[u8]) -> EntityTagListIter<'_> {
        EntityTagListIter { rest: input, done: false }
    }

    /// Evaluates RFC 9110 §13.1.1 `If-Match` precondition against `current`.
    /// Returns `Ok(true)` if the precondition passes (proceed), `Ok(false)` if it fails (respond `412`).
    #[inline] pub fn if_match(header: &[u8], current: Option<&EntityTag<'_>>) -> Result<bool, CondError> {
        let b = trim_ows(header);
        ensure!(!b.is_empty(), CondError::InvalidETag);
        if b == b"*" { return Ok(current.is_some()); }
        let (mut saw_any, mut matched) = (false, false);
        for item in parse_etag_list(b) {
            let et = item?;
            saw_any = true;
            if let Some(cur) = current { if cur.strong_eq(&et) { matched = true; } }
        }
        ensure!(saw_any, CondError::InvalidETag);
        Ok(matched)
    }

    /// Evaluates RFC 9110 §13.1.2 `If-None-Match` precondition against `current`.
    /// Returns `Ok(true)` if the precondition passes (no match, proceed), `Ok(false)` if matched (respond `304`/`412`).
    #[inline] pub fn if_none_match(header: &[u8], current: Option<&EntityTag<'_>>) -> Result<bool, CondError> {
        let b = trim_ows(header);
        ensure!(!b.is_empty(), CondError::InvalidETag);
        if b == b"*" { return Ok(current.is_none()); }
        let (mut saw_any, mut matched) = (false, false);
        for item in parse_etag_list(b) {
            let et = item?;
            saw_any = true;
            if let Some(cur) = current { if cur.weak_eq(&et) { matched = true; } }
        }
        ensure!(saw_any, CondError::InvalidETag);
        Ok(!matched)
    }

    const CC_NO_CACHE: u16 = 1 << 0;
    const CC_NO_STORE: u16 = 1 << 1;
    const CC_NO_TRANSFORM: u16 = 1 << 2;
    const CC_ONLY_IF_CACHED: u16 = 1 << 3;
    const CC_PUBLIC: u16 = 1 << 4;
    const CC_PRIVATE: u16 = 1 << 5;
    const CC_MUST_REVALIDATE: u16 = 1 << 6;
    const CC_PROXY_REVALIDATE: u16 = 1 << 7;
    const CC_IMMUTABLE: u16 = 1 << 8;
    const CC_MUST_UNDERSTAND: u16 = 1 << 9;
    const CC_MAX_STALE: u16 = 1 << 10;

    /// Compact, zero-allocation parsed RFC 9111 §5.2 `Cache-Control` directives.
    #[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
    pub struct CacheControl {
        flags: u16,
        /// `max-age=<delta-seconds>` directive.
        pub max_age: Option<u32>,
        /// `s-maxage=<delta-seconds>` directive.
        pub s_maxage: Option<u32>,
        /// Optional `<delta-seconds>` argument to `max-stale` (use [`Self::has_max_stale`] to detect bare `max-stale`).
        pub max_stale: Option<u32>,
        /// `min-fresh=<delta-seconds>` directive.
        pub min_fresh: Option<u32>,
        /// `stale-while-revalidate=<delta-seconds>` directive (RFC 5861).
        pub stale_while_revalidate: Option<u32>,
        /// `stale-if-error=<delta-seconds>` directive (RFC 5861).
        pub stale_if_error: Option<u32>,
    }

    macro_rules! cc_flag_fns {
        ($($doc:literal, $fn:ident => $bit:ident),* $(,)?) => {
            impl CacheControl {
                /// Parses an RFC 9111 §5.2 `Cache-Control` header value.
                #[inline] pub fn parse(input: &[u8]) -> Result<Self, CondError> { parse_cache_control(input) }
                $(#[doc = $doc] #[inline(always)] pub const fn $fn(self) -> bool { (self.flags & $bit) != 0 })*
                /// Merges directives from another `Cache-Control` header (flags OR'd, later delta-seconds override if present).
                #[inline] pub fn merge(&mut self, other: Self) {
                    self.flags |= other.flags;
                    if other.max_age.is_some() { self.max_age = other.max_age; }
                    if other.s_maxage.is_some() { self.s_maxage = other.s_maxage; }
                    if other.max_stale.is_some() { self.max_stale = other.max_stale; }
                    if other.min_fresh.is_some() { self.min_fresh = other.min_fresh; }
                    if other.stale_while_revalidate.is_some() { self.stale_while_revalidate = other.stale_while_revalidate; }
                    if other.stale_if_error.is_some() { self.stale_if_error = other.stale_if_error; }
                }
            }
        };
    }

    cc_flag_fns!(
        "Returns `true` if `no-cache` was present.", no_cache => CC_NO_CACHE,
        "Returns `true` if `no-store` was present.", no_store => CC_NO_STORE,
        "Returns `true` if `no-transform` was present.", no_transform => CC_NO_TRANSFORM,
        "Returns `true` if `only-if-cached` was present.", only_if_cached => CC_ONLY_IF_CACHED,
        "Returns `true` if `public` was present.", public => CC_PUBLIC,
        "Returns `true` if `private` was present.", private => CC_PRIVATE,
        "Returns `true` if `must-revalidate` was present.", must_revalidate => CC_MUST_REVALIDATE,
        "Returns `true` if `proxy-revalidate` was present.", proxy_revalidate => CC_PROXY_REVALIDATE,
        "Returns `true` if `immutable` was present.", immutable => CC_IMMUTABLE,
        "Returns `true` if `must-understand` was present.", must_understand => CC_MUST_UNDERSTAND,
        "Returns `true` if `max-stale` (with or without a delta-seconds value) was present.", has_max_stale => CC_MAX_STALE,
    );

    #[inline(always)] fn parse_delta_seconds(b: &[u8]) -> Option<u32> {
        if b.is_empty() { return None; }
        let mut v = 0u32;
        for &c in b {
            let d = c.wrapping_sub(b'0');
            if d > 9 { return None; }
            v = v.saturating_mul(10).saturating_add(d as u32);
        }
        Some(v)
    }

    /// Parses an RFC 9111 §5.2 `Cache-Control` header value in O(N) time and O(1) stack space.
    pub fn parse_cache_control(input: &[u8]) -> Result<CacheControl, CondError> {
        let (mut cc, mut i, len) = (CacheControl::default(), 0usize, input.len());
        while i < len {
            while i < len && matches!(input[i], b' ' | b'\t' | b',') { i += 1; }
            if i >= len { break; }
            let ns = i;
            while i < len && TOKEN_MAP[input[i] as usize] { i += 1; }
            ensure!(i > ns, CondError::InvalidCacheControl);
            let name = &input[ns..i];
            let mut val: Option<&[u8]> = None;
            if i < len && input[i] == b'=' {
                i += 1;
                ensure!(i < len, CondError::InvalidCacheControl);
                if input[i] == b'"' {
                    i += 1;
                    let vs = i;
                    let mut closed = false;
                    while i < len {
                        let c = input[i];
                        if c == b'"' { closed = true; break; }
                        if c == b'\\' {
                            i += 1;
                            ensure!(i < len, CondError::InvalidCacheControl);
                            let e = input[i];
                            ensure!(e == b'\t' || (0x20..0x7f).contains(&e) || e >= 0x80, CondError::InvalidCacheControl);
                        } else {
                            ensure!(c == b'\t' || (0x20..0x7f).contains(&c) || c >= 0x80, CondError::InvalidCacheControl);
                        }
                        i += 1;
                    }
                    ensure!(closed, CondError::InvalidCacheControl);
                    val = Some(&input[vs..i]);
                    i += 1;
                } else {
                    let vs = i;
                    while i < len && TOKEN_MAP[input[i] as usize] { i += 1; }
                    ensure!(i > vs, CondError::InvalidCacheControl);
                    val = Some(&input[vs..i]);
                }
            }
            while i < len && matches!(input[i], b' ' | b'\t') { i += 1; }
            if i < len { ensure!(input[i] == b',', CondError::InvalidCacheControl); i += 1; }
            match name.len() {
                6 if name.eq_ignore_ascii_case(b"public") => cc.flags |= CC_PUBLIC,
                7 if name.eq_ignore_ascii_case(b"private") => cc.flags |= CC_PRIVATE,
                7 if name.eq_ignore_ascii_case(b"max-age") => { if let Some(v) = val.and_then(parse_delta_seconds) { cc.max_age = Some(v); } }
                8 if name.eq_ignore_ascii_case(b"no-cache") => cc.flags |= CC_NO_CACHE,
                8 if name.eq_ignore_ascii_case(b"no-store") => cc.flags |= CC_NO_STORE,
                8 if name.eq_ignore_ascii_case(b"s-maxage") => { if let Some(v) = val.and_then(parse_delta_seconds) { cc.s_maxage = Some(v); } }
                9 if name.eq_ignore_ascii_case(b"immutable") => cc.flags |= CC_IMMUTABLE,
                9 if name.eq_ignore_ascii_case(b"min-fresh") => { if let Some(v) = val.and_then(parse_delta_seconds) { cc.min_fresh = Some(v); } }
                9 if name.eq_ignore_ascii_case(b"max-stale") => { cc.flags |= CC_MAX_STALE; if let Some(v) = val.and_then(parse_delta_seconds) { cc.max_stale = Some(v); } }
                12 if name.eq_ignore_ascii_case(b"no-transform") => cc.flags |= CC_NO_TRANSFORM,
                14 if name.eq_ignore_ascii_case(b"only-if-cached") => cc.flags |= CC_ONLY_IF_CACHED,
                14 if name.eq_ignore_ascii_case(b"stale-if-error") => { if let Some(v) = val.and_then(parse_delta_seconds) { cc.stale_if_error = Some(v); } }
                15 if name.eq_ignore_ascii_case(b"must-revalidate") => cc.flags |= CC_MUST_REVALIDATE,
                15 if name.eq_ignore_ascii_case(b"must-understand") => cc.flags |= CC_MUST_UNDERSTAND,
                16 if name.eq_ignore_ascii_case(b"proxy-revalidate") => cc.flags |= CC_PROXY_REVALIDATE,
                22 if name.eq_ignore_ascii_case(b"stale-while-revalidate") => { if let Some(v) = val.and_then(parse_delta_seconds) { cc.stale_while_revalidate = Some(v); } }
                _ => {}
            }
        }
        Ok(cc)
    }
}
