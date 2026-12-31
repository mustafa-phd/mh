//! Zero-copy, `no_std`-compatible RFC 7838 `Alt-Svc` header parser and [`ByteSink`] encoder.
//!
//! ```
//! use marbhttp_header_secure::altsvc::{encode_entries, AltSvc, AltSvcEntry};
//! use marbhttp_header_secure::SliceSink;
//!
//! let parsed = AltSvc::parse(b"h3=\":443\"; ma=2592000; persist=1").unwrap();
//! let first = parsed.iter().next().unwrap();
//! assert_eq!((first.protocol_id, first.host, first.port, first.max_age, first.persist), (b"h3".as_slice(), None, 443, Some(2_592_000), true));
//!
//! let mut buf = [0u8; 64];
//! let mut sink = SliceSink::new(&mut buf);
//! encode_entries(&[AltSvcEntry::new(b"h3", None, 443).with_max_age(3600)], &mut sink).unwrap();
//! assert_eq!(sink.as_slice(), b"h3=\":443\"; ma=3600");
//! ```

use crate::{
    _swar, doc_err_enum, ensure, eq_ascii_ci_fast, is_ctl_byte, is_tchar, parse_u64_decimal, scan_quoted_checked, scan_tchar_end, sink::write_atomic, skip_ows, trim_ows, uri::parse_authority_bytes, write_u64_sink,
    ByteSink, KnownHeader, SinkOverflow, TypedHeader, TypedHeaderName,
};

doc_err_enum! {
    /// Error returned when parsing or encoding an RFC 7838 `Alt-Svc` header value.
    #[non_exhaustive]
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub enum AltSvcError {
        Empty => "`Alt-Svc` header value was empty.", "empty Alt-Svc header value";
        InvalidProtocol => "`Alt-Svc` protocol-id was empty or contained invalid token bytes.", "invalid Alt-Svc protocol-id";
        InvalidAuthority => "`Alt-Svc` alt-authority violated quoted `[host]:port` syntax.", "invalid Alt-Svc alt-authority";
        InvalidParameter => "`Alt-Svc` parameter violated RFC 7838 syntax or value constraints.", "invalid Alt-Svc parameter";
        InvalidSyntax => "`Alt-Svc` header violated RFC 7838 syntax.", "invalid Alt-Svc syntax";
        Overflow => "Destination [`ByteSink`] overflowed.", "Alt-Svc sink overflow";
    }
}

crate::impl_from_sink_overflow!(AltSvcError => Overflow);

#[inline]
fn parse_alt_authority(raw: &[u8]) -> Result<(Option<&[u8]>, u16), AltSvcError> {
    ensure!(!raw.is_empty(), AltSvcError::InvalidAuthority);
    if let Some(port_bytes) = raw.strip_prefix(b":") {
        ensure!(!port_bytes.is_empty(), AltSvcError::InvalidAuthority);
        let p = parse_u64_decimal(port_bytes, AltSvcError::InvalidAuthority, AltSvcError::InvalidAuthority)?;
        let port = u16::try_from(p).map_err(|_| AltSvcError::InvalidAuthority)?;
        return Ok((None, port));
    }
    let auth = parse_authority_bytes(raw).map_err(|_| AltSvcError::InvalidAuthority)?;
    let port = auth.port.ok_or(AltSvcError::InvalidAuthority)?;
    let host = auth.host.get(raw).ok_or(AltSvcError::InvalidAuthority)?;
    ensure!(!host.is_empty(), AltSvcError::InvalidAuthority);
    Ok((Some(host), port))
}

#[inline]
fn scan_alt_entry(s: &[u8], start: usize) -> Result<(AltSvcEntry<'_>, usize), AltSvcError> {
    let mut i = skip_ows(s, start);
    let proto_start = i;
    i = scan_tchar_end(s, i);
    ensure!(i > proto_start, AltSvcError::InvalidProtocol);
    let protocol_id = &s[proto_start..i];
    ensure!(s.get(i) == Some(&b'='), AltSvcError::InvalidSyntax);
    i += 1;
    ensure!(s.get(i) == Some(&b'"'), AltSvcError::InvalidAuthority);
    let (authority, next_i, escaped) = scan_quoted_checked(s, i + 1, is_ctl_byte, AltSvcError::InvalidAuthority, AltSvcError::InvalidAuthority)?;
    ensure!(!escaped, AltSvcError::InvalidAuthority);
    let (host, port) = parse_alt_authority(authority)?;
    i = skip_ows(s, next_i);

    let mut max_age = None;
    let mut persist = false;
    while i < s.len() && s[i] == b';' {
        i = skip_ows(s, i + 1);
        let pname_start = i;
        i = scan_tchar_end(s, i);
        ensure!(i > pname_start, AltSvcError::InvalidParameter);
        let pname = &s[pname_start..i];
        ensure!(s.get(i) == Some(&b'='), AltSvcError::InvalidParameter);
        i += 1;
        let pval = if s.get(i) == Some(&b'"') {
            let (q, ni, _) = scan_quoted_checked(s, i + 1, is_ctl_byte, AltSvcError::InvalidParameter, AltSvcError::InvalidParameter)?;
            i = ni;
            q
        } else {
            let vstart = i;
            i = scan_tchar_end(s, i);
            ensure!(i > vstart, AltSvcError::InvalidParameter);
            &s[vstart..i]
        };
        if eq_ascii_ci_fast(pname, b"ma") {
            let secs = parse_u64_decimal(pval, AltSvcError::InvalidParameter, AltSvcError::InvalidParameter)?;
            max_age = Some(secs);
        } else if eq_ascii_ci_fast(pname, b"persist") && pval == b"1" {
            persist = true;
        }
        i = skip_ows(s, i);
    }

    Ok((AltSvcEntry { protocol_id, authority, host, port, max_age, persist }, i))
}

#[inline(always)]
fn parse_u64_trusted(s: &[u8]) -> u64 {
    let mut acc = 0u64;
    for &b in s {
        acc = acc.wrapping_mul(10).wrapping_add((b - b'0') as u64);
    }
    acc
}

/// Fast scanner for [`AltSvcIter`] over input already validated by [`AltSvc::parse`].
#[inline]
fn scan_alt_entry_trusted(s: &[u8]) -> Option<(AltSvcEntry<'_>, usize)> {
    let mut i = skip_ows(s, 0);
    let eq = _swar::find_byte_from_swar(s, i, b'=')?;
    let protocol_id = &s[i..eq];
    let auth_start = eq + 2;
    let auth_end = _swar::find_byte_from_swar(s, auth_start, b'"')?;
    let authority = &s[auth_start..auth_end];
    let colon = authority.iter().rposition(|&b| b == b':')?;
    let host = (colon > 0).then_some(&authority[..colon]);
    let port = parse_u64_trusted(&authority[colon + 1..]) as u16;
    i = skip_ows(s, auth_end + 1);

    let mut max_age = None;
    let mut persist = false;
    while i < s.len() && s[i] == b';' {
        i = skip_ows(s, i + 1);
        let peq = _swar::find_byte_from_swar(s, i, b'=')?;
        let pname = &s[i..peq];
        i = peq + 1;
        let pval = if s.get(i) == Some(&b'"') {
            let end = _swar::scan_quoted_end(s, i + 1)?;
            let q = &s[i + 1..end];
            i = end + 1;
            q
        } else {
            let vstart = i;
            i = crate::scan_param_token_end_trusted(s, i);
            &s[vstart..i]
        };
        if pname.len() == 2 && eq_ascii_ci_fast(pname, b"ma") {
            max_age = Some(parse_u64_trusted(pval));
        } else if pname.len() == 7 && eq_ascii_ci_fast(pname, b"persist") && pval == b"1" {
            persist = true;
        }
        i = skip_ows(s, i);
    }

    Some((AltSvcEntry { protocol_id, authority, host, port, max_age, persist }, i))
}

/// Single parsed or constructed RFC 7838 alternative service entry (`protocol-id="alt-authority"; ...`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct AltSvcEntry<'a> {
    /// ALPN protocol identifier token (e.g. `b"h3"`, `b"h3-29"`, `b"h2"`).
    pub protocol_id: &'a [u8],
    /// Raw unquoted `[host]:port` authority bytes when parsed (empty when constructed via [`Self::new`]).
    pub authority: &'a [u8],
    /// Optional alternative host (`None` means same host as the origin).
    pub host: Option<&'a [u8]>,
    /// Alternative service port number.
    pub port: u16,
    /// Optional freshness lifetime (`ma` parameter in seconds).
    pub max_age: Option<u64>,
    /// Whether `persist=1` was specified.
    pub persist: bool,
}

impl<'a> AltSvcEntry<'a> {
    /// Constructs a new [`AltSvcEntry`] for `protocol_id`, optional `host`, and `port`.
    #[inline(always)]
    pub const fn new(protocol_id: &'a [u8], host: Option<&'a [u8]>, port: u16) -> Self {
        Self { protocol_id, authority: b"", host, port, max_age: None, persist: false }
    }

    /// Sets the `ma` freshness lifetime parameter in seconds.
    #[inline(always)]
    pub const fn with_max_age(mut self, seconds: u64) -> Self {
        self.max_age = Some(seconds);
        self
    }

    /// Sets whether `persist=1` should be emitted.
    #[inline(always)]
    pub const fn with_persist(mut self, persist: bool) -> Self {
        self.persist = persist;
        self
    }

    #[inline]
    fn estimated_len(&self) -> usize {
        self.protocol_id.len() + self.host.map_or(0, <[u8]>::len) + 10 + usize::from(self.max_age.is_some()) * 16 + usize::from(self.persist) * 11
    }

    fn write_into(&self, s: &mut dyn ByteSink) -> Result<(), AltSvcError> {
        ensure!(is_tchar(self.protocol_id), AltSvcError::InvalidProtocol);
        if let Some(h) = self.host {
            let bare = !h.is_empty() && if h[0] == b'[' { h[h.len() - 1] == b']' } else { !h.contains(&b':') };
            ensure!(bare && crate::host_valid(h), AltSvcError::InvalidAuthority);
        }
        s.try_extend_from_slice(self.protocol_id)?;
        s.try_extend_from_slice(b"=\"")?;
        if let Some(h) = self.host {
            s.try_extend_from_slice(h)?;
        }
        let mut port_buf = [0u8; 8];
        let mut p_start = crate::fmt_u64_back(u64::from(self.port), &mut port_buf[..7]);
        p_start -= 1;
        port_buf[p_start] = b':';
        port_buf[7] = b'"';
        s.try_extend_from_slice(&port_buf[p_start..])?;
        if let Some(ma) = self.max_age {
            s.try_extend_from_slice(b"; ma=")?;
            write_u64_sink(ma, s)?;
        }
        if self.persist {
            s.try_extend_from_slice(b"; persist=1")?;
        }
        Ok(())
    }

    #[inline(never)]
    fn encode_dyn(&self, out: &mut dyn ByteSink) -> Result<usize, AltSvcError> {
        if out.is_unbounded() {
            out.reserve(self.estimated_len());
        }
        write_atomic(out, |s| {
            let mut st = crate::sink::StageSink::<256>::new(s);
            self.write_into(&mut st)?;
            st.finish()?;
            Ok(())
        })
    }

    /// Transactionally encodes this single `Alt-Svc` entry into `out`.
    #[inline]
    pub fn encode<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, AltSvcError> {
        self.encode_dyn(&mut crate::sink::DynSinkRef(out))
    }
}

/// Zero-copy fused iterator over validated [`AltSvcEntry`] items in an [`AltSvc`] header.
#[derive(Clone, Debug)]
pub struct AltSvcIter<'a> {
    rest: &'a [u8],
}

impl<'a> Iterator for AltSvcIter<'a> {
    type Item = AltSvcEntry<'a>;

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        if self.rest.is_empty() {
            return None;
        }
        let Some((entry, end)) = scan_alt_entry_trusted(self.rest) else {
            self.rest = b"";
            return None;
        };
        if end < self.rest.len() && self.rest[end] == b',' {
            self.rest = &self.rest[end + 1..];
        } else {
            self.rest = b"";
        }
        Some(entry)
    }
}

impl core::iter::FusedIterator for AltSvcIter<'_> {}

/// Zero-copy validated RFC 7838 `Alt-Svc` header value (`clear` or a list of alternative services).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct AltSvc<'a> {
    raw: &'a [u8],
    clear: bool,
}

impl<'a> AltSvc<'a> {
    /// Constructs an `Alt-Svc: clear` header value.
    #[inline(always)]
    pub const fn clear() -> Self {
        Self { raw: b"clear", clear: true }
    }

    /// Parses and validates an RFC 7838 `Alt-Svc` header value in a single pass.
    pub fn parse(input: &'a [u8]) -> Result<Self, AltSvcError> {
        let s = trim_ows(input);
        ensure!(!s.is_empty(), AltSvcError::Empty);
        if s == b"clear" {
            return Ok(Self { raw: s, clear: true });
        }
        let mut i = 0usize;
        let mut count = 0usize;
        loop {
            let (_, next_i) = scan_alt_entry(s, i)?;
            count += 1;
            if next_i >= s.len() {
                break;
            }
            ensure!(s[next_i] == b',', AltSvcError::InvalidSyntax);
            i = skip_ows(s, next_i + 1);
            ensure!(i < s.len(), AltSvcError::InvalidSyntax);
        }
        ensure!(count > 0, AltSvcError::Empty);
        Ok(Self { raw: s, clear: false })
    }

    /// Returns `true` if this header is the RFC 7838 `clear` directive.
    #[inline(always)]
    pub const fn is_clear(&self) -> bool {
        self.clear
    }

    /// Returns the validated raw wire bytes of this `Alt-Svc` header value.
    #[inline(always)]
    pub const fn as_bytes(&self) -> &'a [u8] {
        self.raw
    }

    /// Returns a zero-copy fused iterator over [`AltSvcEntry`] items (empty when [`Self::is_clear`] is `true`).
    #[inline(always)]
    pub const fn iter(&self) -> AltSvcIter<'a> {
        AltSvcIter { rest: if self.clear { b"" } else { self.raw } }
    }

    /// Transactionally encodes the validated `Alt-Svc` wire bytes into `out`.
    #[inline]
    pub fn encode<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, SinkOverflow> {
        write_atomic(out, |s| s.try_extend_from_slice(self.raw))
    }
}

impl<'a> TypedHeader<'a> for AltSvc<'a> {
    type DecodeError = AltSvcError;
    type EncodeError = SinkOverflow;
    const NAME: TypedHeaderName = TypedHeaderName::Known(KnownHeader::AltSvc);

    #[inline]
    fn decode(value: &'a [u8]) -> Result<Self, Self::DecodeError> {
        Self::parse(value)
    }

    #[inline]
    fn encode<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, Self::EncodeError> {
        Self::encode(self, out)
    }
}

#[inline(never)]
fn encode_entries_dyn(entries: &[AltSvcEntry<'_>], out: &mut dyn ByteSink) -> Result<usize, AltSvcError> {
    ensure!(!entries.is_empty(), AltSvcError::Empty);
    if out.is_unbounded() {
        let est: usize = entries.iter().map(|e| e.estimated_len() + 2).sum();
        out.reserve(est);
    }
    write_atomic(out, |s| {
        let mut st = crate::sink::StageSink::<256>::new(s);
        for (idx, entry) in entries.iter().enumerate() {
            if idx > 0 {
                st.try_extend_from_slice(b", ")?;
            }
            entry.write_into(&mut st)?;
        }
        st.finish()?;
        Ok(())
    })
}

/// Transactionally encodes a non-empty slice of [`AltSvcEntry`] items into `out`.
#[inline]
pub fn encode_entries<S: ByteSink + ?Sized>(entries: &[AltSvcEntry<'_>], out: &mut S) -> Result<usize, AltSvcError> {
    encode_entries_dyn(entries, &mut crate::sink::DynSinkRef(out))
}

#[cfg(feature = "alloc")]
mod cache {
    use alloc::{boxed::Box, collections::BTreeMap, vec::Vec};
    use core::borrow::Borrow;
    use core::cmp::Ordering;

    use super::{AltSvc, AltSvcError};

    #[inline]
    fn cmp_ascii_lower(a: &[u8], b: &[u8]) -> Ordering {
        for (&x, &y) in a.iter().zip(b.iter()) {
            let ord = x.to_ascii_lowercase().cmp(&y.to_ascii_lowercase());
            if ord != Ordering::Equal {
                return ord;
            }
        }
        a.len().cmp(&b.len())
    }

    #[inline]
    fn to_ascii_lower_box(bytes: &[u8]) -> Box<[u8]> {
        let mut out = Vec::with_capacity(bytes.len());
        for &b in bytes {
            out.push(b.to_ascii_lowercase());
        }
        out.into_boxed_slice()
    }

    /// Canonicalized HTTP origin key `(scheme, host, port)` with ASCII-lowercased `scheme` and `host`.
    #[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub struct OriginKey {
        scheme: Box<[u8]>,
        host: Box<[u8]>,
        port: u16,
    }

    impl OriginKey {
        /// Constructs a canonical [`OriginKey`] by ASCII-lowercasing `scheme` and `host`.
        #[inline]
        pub fn new(scheme: &[u8], host: &[u8], port: u16) -> Self {
            Self { scheme: to_ascii_lower_box(scheme), host: to_ascii_lower_box(host), port }
        }

        /// Returns the canonical lowercase scheme bytes (e.g. `b"https"`).
        #[inline(always)]
        pub fn scheme(&self) -> &[u8] {
            &self.scheme
        }

        /// Returns the canonical lowercase host bytes (e.g. `b"example.com"`).
        #[inline(always)]
        pub fn host(&self) -> &[u8] {
            &self.host
        }

        /// Returns the origin port number (e.g. `443`).
        #[inline(always)]
        pub const fn port(&self) -> u16 {
            self.port
        }
    }

    /// Configuration for [`AltSvcCache`].
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub struct AltSvcCacheConfig {
        /// Maximum number of distinct origins cached concurrently (default `256`).
        pub max_origins: usize,
        /// Maximum number of alternative service entries retained per origin (default `8`).
        pub max_alternatives_per_origin: usize,
        /// Default freshness lifetime in seconds when `ma` is omitted (RFC 7838 §3.1: `86_400`).
        pub default_max_age_secs: u64,
        /// Upper bound on any entry's `ma` freshness lifetime in seconds (default `2_592_000` / 30 days).
        pub max_max_age_secs: u64,
        /// Initial cooldown duration in seconds when an alternative or H3 host is marked broken (default `60`).
        pub initial_broken_backoff_secs: u64,
        /// Maximum exponential backoff cooldown duration in seconds (default `3_600`).
        pub max_broken_backoff_secs: u64,
    }

    impl Default for AltSvcCacheConfig {
        #[inline(always)]
        fn default() -> Self {
            Self::new()
        }
    }

    impl AltSvcCacheConfig {
        /// Constructs an [`AltSvcCacheConfig`] with RFC 7838 defaults.
        #[inline(always)]
        pub const fn new() -> Self {
            Self { max_origins: 256, max_alternatives_per_origin: 8, default_max_age_secs: 86_400, max_max_age_secs: 2_592_000, initial_broken_backoff_secs: 60, max_broken_backoff_secs: 3_600 }
        }

        /// Sets the maximum number of cached origins.
        #[inline(always)]
        pub const fn with_max_origins(mut self, max: usize) -> Self {
            self.max_origins = max;
            self
        }

        /// Sets the maximum number of cached alternatives per origin.
        #[inline(always)]
        pub const fn with_max_alternatives_per_origin(mut self, max: usize) -> Self {
            self.max_alternatives_per_origin = max;
            self
        }

        /// Sets the default `ma` lifetime in seconds when omitted by the server.
        #[inline(always)]
        pub const fn with_default_max_age_secs(mut self, secs: u64) -> Self {
            self.default_max_age_secs = secs;
            self
        }

        /// Sets the maximum permitted `ma` lifetime cap in seconds.
        #[inline(always)]
        pub const fn with_max_max_age_secs(mut self, secs: u64) -> Self {
            self.max_max_age_secs = secs;
            self
        }

        /// Sets the initial broken-alternative exponential backoff duration in seconds.
        #[inline(always)]
        pub const fn with_initial_broken_backoff_secs(mut self, secs: u64) -> Self {
            self.initial_broken_backoff_secs = secs;
            self
        }

        /// Sets the maximum broken-alternative exponential backoff cap in seconds.
        #[inline(always)]
        pub const fn with_max_broken_backoff_secs(mut self, secs: u64) -> Self {
            self.max_broken_backoff_secs = secs;
            self
        }
    }

    /// Owned cached RFC 7838 alternative service entry with monotonic expiration timestamp.
    #[derive(Clone, Debug, PartialEq, Eq, Hash)]
    pub struct CachedAltSvc {
        /// ALPN protocol identifier (e.g. `b"h3"`, `b"h2"`).
        pub protocol_id: Box<[u8]>,
        /// Optional alternative host (`None` means same host as the origin).
        pub host: Option<Box<[u8]>>,
        /// Alternative service port number.
        pub port: u16,
        /// Monotonic expiration timestamp in seconds (`now_secs >= expires_at` means expired).
        pub expires_at: u64,
        /// Whether `persist=1` was advertised (survives network changes).
        pub persist: bool,
    }

    impl CachedAltSvc {
        /// Returns the effective target host (`self.host` if set, otherwise `origin_host`).
        #[inline(always)]
        pub fn effective_host<'a>(&'a self, origin_host: &'a [u8]) -> &'a [u8] {
            self.host.as_deref().unwrap_or(origin_host)
        }

        /// Returns `true` if this entry has expired at monotonic timestamp `now_secs`.
        #[inline(always)]
        pub const fn is_expired(&self, now_secs: u64) -> bool {
            now_secs >= self.expires_at
        }

        /// Returns `true` if `protocol_id` identifies an HTTP/3 ALPN (`"h3"` or `"h3-..."`).
        #[inline]
        pub fn is_h3(&self) -> bool {
            self.protocol_id.as_ref() == b"h3" || self.protocol_id.starts_with(b"h3-")
        }
    }

    #[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
    struct BrokenKey {
        origin: OriginKey,
        protocol_id: Box<[u8]>,
        host: Box<[u8]>,
        port: u16,
    }

    trait BrokenKeyLike {
        fn parts(&self) -> (&OriginKey, &[u8], &[u8], u16);
    }

    impl BrokenKeyLike for BrokenKey {
        #[inline(always)]
        fn parts(&self) -> (&OriginKey, &[u8], &[u8], u16) {
            (&self.origin, &self.protocol_id, &self.host, self.port)
        }
    }

    struct BrokenKeyRef<'a> {
        origin: &'a OriginKey,
        protocol_id: &'a [u8],
        host: &'a [u8],
        port: u16,
    }

    impl BrokenKeyLike for BrokenKeyRef<'_> {
        #[inline(always)]
        fn parts(&self) -> (&OriginKey, &[u8], &[u8], u16) {
            (self.origin, self.protocol_id, self.host, self.port)
        }
    }

    impl<'a> Borrow<dyn BrokenKeyLike + 'a> for BrokenKey {
        #[inline(always)]
        fn borrow(&self) -> &(dyn BrokenKeyLike + 'a) {
            self
        }
    }

    impl PartialEq for dyn BrokenKeyLike + '_ {
        #[inline]
        fn eq(&self, other: &Self) -> bool {
            let (o1, p1, h1, pt1) = self.parts();
            let (o2, p2, h2, pt2) = other.parts();
            o1 == o2 && p1 == p2 && pt1 == pt2 && crate::eq_ascii_ci_fast(h1, h2)
        }
    }

    impl Eq for dyn BrokenKeyLike + '_ {}

    impl PartialOrd for dyn BrokenKeyLike + '_ {
        #[inline]
        fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
            Some(self.cmp(other))
        }
    }

    impl Ord for dyn BrokenKeyLike + '_ {
        #[inline]
        fn cmp(&self, other: &Self) -> Ordering {
            let (o1, p1, h1, pt1) = self.parts();
            let (o2, p2, h2, pt2) = other.parts();
            o1.cmp(o2).then_with(|| p1.cmp(p2)).then_with(|| cmp_ascii_lower(h1, h2)).then_with(|| pt1.cmp(&pt2))
        }
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    struct BrokenState {
        failures: u32,
        broken_until: u64,
    }

    #[derive(Clone, Debug)]
    struct OriginEntry {
        alternatives: Vec<CachedAltSvc>,
        updated_seq: u64,
    }

    /// Sans-IO RFC 7838 `Alt-Svc` cache with monotonic TTLs, `clear`/`persist` handling,
    /// and broken-alternative / broken-H3 exponential backoff cooldown tracking.
    #[derive(Clone, Debug)]
    pub struct AltSvcCache {
        config: AltSvcCacheConfig,
        origins: BTreeMap<OriginKey, OriginEntry>,
        broken_alts: BTreeMap<BrokenKey, BrokenState>,
        broken_h3_origins: BTreeMap<OriginKey, BrokenState>,
        next_seq: u64,
    }

    impl Default for AltSvcCache {
        #[inline]
        fn default() -> Self {
            Self::new(AltSvcCacheConfig::new())
        }
    }

    impl AltSvcCache {
        /// Creates a new [`AltSvcCache`] with the given [`AltSvcCacheConfig`].
        #[inline]
        pub fn new(config: AltSvcCacheConfig) -> Self {
            Self { config, origins: BTreeMap::new(), broken_alts: BTreeMap::new(), broken_h3_origins: BTreeMap::new(), next_seq: 0 }
        }

        /// Returns the active [`AltSvcCacheConfig`].
        #[inline(always)]
        pub const fn config(&self) -> AltSvcCacheConfig {
            self.config
        }

        /// Returns the number of origins currently holding cached alternatives.
        #[inline]
        pub fn origin_count(&self) -> usize {
            self.origins.len()
        }

        #[inline]
        fn compute_backoff(&self, failures: u32) -> u64 {
            let shift = failures.saturating_sub(1).min(30);
            let factor = 1u64 << shift;
            self.config.initial_broken_backoff_secs.saturating_mul(factor).min(self.config.max_broken_backoff_secs)
        }

        #[inline]
        fn is_alt_broken_at(&self, origin: &OriginKey, alt: &CachedAltSvc, now_secs: u64) -> bool {
            if alt.is_h3() && self.is_h3_broken(origin, now_secs) {
                return true;
            }
            if self.broken_alts.is_empty() {
                return false;
            }
            let key = BrokenKeyRef { origin, protocol_id: &alt.protocol_id, host: alt.effective_host(origin.host()), port: alt.port };
            self.broken_alts.get(&key as &dyn BrokenKeyLike).is_some_and(|st| now_secs < st.broken_until)
        }

        fn evict_one_origin(&mut self, now_secs: u64) {
            let _ = self.prune_expired(now_secs);
            if self.origins.len() < self.config.max_origins {
                return;
            }
            if let Some(oldest_key) = self.origins.iter().min_by_key(|(_, e)| e.updated_seq).map(|(k, _)| k.clone()) {
                self.origins.remove(&oldest_key);
            }
        }

        /// Parses a raw `Alt-Svc` header value and ingests it for `origin` at monotonic timestamp `now_secs`.
        pub fn ingest_header(&mut self, origin: &OriginKey, raw_header: &[u8], now_secs: u64) -> Result<(), AltSvcError> {
            let parsed = AltSvc::parse(raw_header)?;
            self.ingest(origin, parsed, now_secs);
            Ok(())
        }

        /// Ingests a pre-parsed [`AltSvc`] header for `origin` at monotonic timestamp `now_secs`.
        ///
        /// Handles `Alt-Svc: clear` by removing all cached alternatives for `origin`.
        /// Otherwise replaces the origin's alternatives per RFC 7838 §3.1.
        pub fn ingest(&mut self, origin: &OriginKey, alt_svc: AltSvc<'_>, now_secs: u64) {
            if alt_svc.is_clear() {
                self.origins.remove(origin);
                return;
            }
            if self.config.max_origins == 0 || self.config.max_alternatives_per_origin == 0 {
                self.origins.remove(origin);
                return;
            }
            let mut entries = Vec::new();
            for item in alt_svc.iter() {
                if entries.len() >= self.config.max_alternatives_per_origin {
                    break;
                }
                let ma = item.max_age.unwrap_or(self.config.default_max_age_secs).min(self.config.max_max_age_secs);
                if ma == 0 {
                    continue;
                }
                entries.push(CachedAltSvc { protocol_id: Box::from(item.protocol_id), host: item.host.map(to_ascii_lower_box), port: item.port, expires_at: now_secs.saturating_add(ma), persist: item.persist });
            }
            if entries.is_empty() {
                self.origins.remove(origin);
                return;
            }
            if !self.origins.contains_key(origin) && self.origins.len() >= self.config.max_origins {
                self.evict_one_origin(now_secs);
            }
            let seq = self.next_seq;
            self.next_seq = self.next_seq.wrapping_add(1);
            self.origins.insert(origin.clone(), OriginEntry { alternatives: entries, updated_seq: seq });
        }

        /// Returns all non-expired, non-broken cached alternatives for `origin` at `now_secs`.
        pub fn lookup(&self, origin: &OriginKey, now_secs: u64) -> Vec<&CachedAltSvc> {
            let Some(entry) = self.origins.get(origin) else {
                return Vec::new();
            };
            entry.alternatives.iter().filter(|alt| !alt.is_expired(now_secs) && !self.is_alt_broken_at(origin, alt, now_secs)).collect()
        }

        /// Selects the best non-expired, non-broken alternative for `origin` at `now_secs`.
        ///
        /// If `preferred_protocols` is non-empty, returns the first matching alternative in
        /// `preferred_protocols` preference order; otherwise returns the first healthy alternative.
        pub fn best_alternative(&self, origin: &OriginKey, preferred_protocols: &[&[u8]], now_secs: u64) -> Option<&CachedAltSvc> {
            let entry = self.origins.get(origin)?;
            if preferred_protocols.is_empty() {
                return entry.alternatives.iter().find(|alt| !alt.is_expired(now_secs) && !self.is_alt_broken_at(origin, alt, now_secs));
            }
            for &proto in preferred_protocols {
                if let Some(found) = entry.alternatives.iter().find(|alt| alt.protocol_id.as_ref() == proto && !alt.is_expired(now_secs) && !self.is_alt_broken_at(origin, alt, now_secs)) {
                    return Some(found);
                }
            }
            None
        }

        /// Marks a specific alternative `(protocol_id, host, port)` for `origin` as broken at `now_secs`,
        /// applying exponential backoff cooldown. Returns the monotonic timestamp until which it is cooled down.
        pub fn mark_broken(&mut self, origin: &OriginKey, protocol_id: &[u8], host: Option<&[u8]>, port: u16, now_secs: u64) -> u64 {
            let eff_host = host.unwrap_or(origin.host());
            let key_ref = BrokenKeyRef { origin, protocol_id, host: eff_host, port };
            if let Some(st) = self.broken_alts.get_mut(&key_ref as &dyn BrokenKeyLike) {
                let failures = st.failures.saturating_add(1);
                let shift = failures.saturating_sub(1).min(30);
                let until = now_secs.saturating_add(self.config.initial_broken_backoff_secs.saturating_mul(1u64 << shift).min(self.config.max_broken_backoff_secs));
                st.failures = failures;
                st.broken_until = until;
                return until;
            }
            let until = now_secs.saturating_add(self.compute_backoff(1));
            let key = BrokenKey { origin: origin.clone(), protocol_id: Box::from(protocol_id), host: to_ascii_lower_box(eff_host), port };
            self.broken_alts.insert(key, BrokenState { failures: 1, broken_until: until });
            until
        }

        /// Marks a specific alternative for `origin` as healthy, clearing any broken backoff state.
        pub fn mark_healthy(&mut self, origin: &OriginKey, protocol_id: &[u8], host: Option<&[u8]>, port: u16) {
            if self.broken_alts.is_empty() {
                return;
            }
            let key = BrokenKeyRef { origin, protocol_id, host: host.unwrap_or(origin.host()), port };
            self.broken_alts.remove(&key as &dyn BrokenKeyLike);
        }

        /// Returns `true` if the specific alternative `(protocol_id, host, port)` is currently in broken cooldown.
        pub fn is_broken(&self, origin: &OriginKey, protocol_id: &[u8], host: Option<&[u8]>, port: u16, now_secs: u64) -> bool {
            if self.broken_alts.is_empty() {
                return false;
            }
            let key = BrokenKeyRef { origin, protocol_id, host: host.unwrap_or(origin.host()), port };
            self.broken_alts.get(&key as &dyn BrokenKeyLike).is_some_and(|st| now_secs < st.broken_until)
        }

        /// Marks HTTP/3 as broken for `origin` at `now_secs` with exponential backoff cooldown,
        /// causing all `h3` / `h3-*` alternatives for `origin` to be skipped until cooldown expires.
        pub fn mark_h3_broken(&mut self, origin: &OriginKey, now_secs: u64) -> u64 {
            let failures = self.broken_h3_origins.get(origin).map_or(1, |st| st.failures.saturating_add(1));
            let until = now_secs.saturating_add(self.compute_backoff(failures));
            self.broken_h3_origins.insert(origin.clone(), BrokenState { failures, broken_until: until });
            until
        }

        /// Clears broken-H3 backoff state for `origin` (e.g. after a successful H3 handshake).
        pub fn mark_h3_healthy(&mut self, origin: &OriginKey) {
            self.broken_h3_origins.remove(origin);
        }

        /// Returns `true` if HTTP/3 is currently in broken cooldown for `origin` at `now_secs`.
        pub fn is_h3_broken(&self, origin: &OriginKey, now_secs: u64) -> bool {
            self.broken_h3_origins.get(origin).is_some_and(|st| now_secs < st.broken_until)
        }

        /// Handles a client network change per RFC 7838 §3.1: removes all cached alternatives where
        /// `persist == false`, retaining only `persist=1` entries, and clears transient broken cooldowns.
        pub fn on_network_change(&mut self) {
            self.origins.retain(|_, entry| {
                entry.alternatives.retain(|alt| alt.persist);
                !entry.alternatives.is_empty()
            });
            self.broken_alts.clear();
            self.broken_h3_origins.clear();
        }

        /// Prunes all expired cached alternatives and expired broken-cooldown entries at `now_secs`.
        ///
        /// Returns the number of expired alternative entries removed.
        pub fn prune_expired(&mut self, now_secs: u64) -> usize {
            let mut removed = 0usize;
            self.origins.retain(|_, entry| {
                let before = entry.alternatives.len();
                entry.alternatives.retain(|alt| !alt.is_expired(now_secs));
                removed += before - entry.alternatives.len();
                !entry.alternatives.is_empty()
            });
            self.broken_alts.retain(|_, st| now_secs < st.broken_until);
            self.broken_h3_origins.retain(|_, st| now_secs < st.broken_until);
            removed
        }

        /// Clears all cached alternatives and broken state for `origin`.
        pub fn clear_origin(&mut self, origin: &OriginKey) {
            self.origins.remove(origin);
            self.broken_h3_origins.remove(origin);
            self.broken_alts.retain(|k, _| &k.origin != origin);
        }

        /// Clears all cached alternatives and broken state across all origins.
        pub fn clear(&mut self) {
            self.origins.clear();
            self.broken_alts.clear();
            self.broken_h3_origins.clear();
        }
    }
}

#[cfg(feature = "alloc")]
pub use cache::{AltSvcCache, AltSvcCacheConfig, CachedAltSvc, OriginKey};
