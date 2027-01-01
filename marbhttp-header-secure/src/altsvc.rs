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
    _swar, doc_err_enum, ensure, eq_ascii_ci_fast, is_ctl_byte, is_tchar, parse_u64_decimal, scan_quoted_checked, scan_tchar_end, sink::write_atomic_slice, skip_ows, trim_ows, uri::parse_authority_bytes, write_u64_sink,
    ByteSink, KnownHeader, SinkOverflow, TypedHeaderName,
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
#[inline(always)]
fn parse_u64_trusted(s: &[u8]) -> u64 {
    let mut acc = 0u64;
    for &b in s {
        acc = acc.wrapping_mul(10).wrapping_add((b - b'0') as u64);
    }
    acc
}
#[inline]
fn scan_alt_entry_inner<const VALIDATE: bool>(s: &[u8], start: usize) -> Result<(AltSvcEntry<'_>, usize), AltSvcError> {
    let mut i = skip_ows(s, start);
    let (protocol_id, authority, host, port) = if VALIDATE {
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
        (protocol_id, authority, host, port)
    } else {
        let eq = _swar::find_byte_from_swar(s, i, b'=').ok_or(AltSvcError::InvalidSyntax)?;
        let protocol_id = &s[i..eq];
        let auth_start = eq + 2;
        let auth_end = _swar::find_byte_from_swar(s, auth_start, b'"').ok_or(AltSvcError::InvalidAuthority)?;
        let authority = &s[auth_start..auth_end];
        let colon = authority.iter().rposition(|&b| b == b':').ok_or(AltSvcError::InvalidAuthority)?;
        let host = (colon > 0).then_some(&authority[..colon]);
        let port = parse_u64_trusted(&authority[colon + 1..]) as u16;
        i = skip_ows(s, auth_end + 1);
        (protocol_id, authority, host, port)
    };
    let (mut max_age, mut persist) = (None, false);
    while i < s.len() && s[i] == b';' {
        i = skip_ows(s, i + 1);
        let (pname, pval) = if VALIDATE {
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
            (pname, pval)
        } else {
            let peq = _swar::find_byte_from_swar(s, i, b'=').ok_or(AltSvcError::InvalidParameter)?;
            let pname = &s[i..peq];
            i = peq + 1;
            let pval = if s.get(i) == Some(&b'"') {
                let end = _swar::scan_quoted_end(s, i + 1).ok_or(AltSvcError::InvalidParameter)?;
                let q = &s[i + 1..end];
                i = end + 1;
                q
            } else {
                let vstart = i;
                i = crate::scan_param_token_end_trusted(s, i);
                &s[vstart..i]
            };
            (pname, pval)
        };
        if pname.len() == 2 && eq_ascii_ci_fast(pname, b"ma") {
            let secs = if VALIDATE { parse_u64_decimal(pval, AltSvcError::InvalidParameter, AltSvcError::InvalidParameter)? } else { parse_u64_trusted(pval) };
            max_age = Some(secs);
        } else if pname.len() == 7 && eq_ascii_ci_fast(pname, b"persist") && pval == b"1" {
            persist = true;
        }
        i = skip_ows(s, i);
    }
    Ok((AltSvcEntry { protocol_id, authority, host, port, max_age, persist }, i))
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
    crate::const_setters! {
        /// Sets the `ma` freshness lifetime parameter in seconds.
        with_max_age(seconds: u64) => max_age = Some(seconds),
        /// Sets whether `persist=1` should be emitted.
        with_persist(persist: bool) => persist = persist,
    }
    #[inline]
    fn estimated_len(&self) -> usize {
        self.protocol_id.len() + self.host.map_or(0, <[u8]>::len) + 10 + usize::from(self.max_age.is_some()) * 16 + usize::from(self.persist) * 11
    }
    #[inline]
    fn write_into<S: ByteSink + ?Sized>(&self, s: &mut S) -> Result<(), AltSvcError> {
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
        crate::sink::stage_atomic::<256, AltSvcError>(out, self.estimated_len(), |st| self.write_into(st))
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
        let Ok((entry, end)) = scan_alt_entry_inner::<false>(self.rest, 0) else {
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
            let (_, next_i) = scan_alt_entry_inner::<true>(s, i)?;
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
        write_atomic_slice(out, self.raw)
    }
}
crate::typed::impl_typed_headers! {
    AltSvc<'a> => (TypedHeaderName::Known(KnownHeader::AltSvc), AltSvcError, SinkOverflow, Self::parse, Self::encode);
}
#[inline(never)]
fn encode_entries_dyn(entries: &[AltSvcEntry<'_>], out: &mut dyn ByteSink) -> Result<usize, AltSvcError> {
    ensure!(!entries.is_empty(), AltSvcError::Empty);
    let est: usize = entries.iter().map(|e| e.estimated_len() + 2).sum();
    crate::sink::stage_atomic::<256, AltSvcError>(out, est, |st| {
        for (i, entry) in entries.iter().enumerate() {
            if i > 0 {
                st.try_extend_from_slice(b", ")?;
            }
            entry.write_into(st)?;
        }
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
    use super::{AltSvc, AltSvcError};
    use crate::{
        arena::{IntrusiveKey, IntrusiveLink, IntrusiveList, KeyValTable, INTMAP_EMPTY},
        cmp_ascii_lower, hash_bytes_wy, to_ascii_lower_box,
    };
    use alloc::{boxed::Box, vec::Vec};
    use core::borrow::Borrow;
    use core::cmp::Ordering;
    use core::hash::{Hash, Hasher};

    #[inline]
    pub(crate) fn hash_origin_ref(origin: OriginKeyRef<'_>, seed: u64) -> u64 {
        let hs = hash_bytes_wy::<true>(origin.scheme, seed);
        let hh = hash_bytes_wy::<true>(origin.host, hs ^ 0x9e37_79b9_7f4a_7c15);
        let h = crate::_swar::splitmix64(hh ^ (u64::from(origin.port).wrapping_mul(0x517c_c1b7_2722_0a95)));
        if h == INTMAP_EMPTY {
            0
        } else {
            h
        }
    }

    macro_rules! impl_dyn_key_ord {
        ($tr:ident, $eq:expr, $cmp:expr) => {
            impl PartialEq for dyn $tr + '_ {
                #[inline]
                fn eq(&self, other: &Self) -> bool {
                    $eq(self, other)
                }
            }
            impl Eq for dyn $tr + '_ {}
            impl PartialOrd for dyn $tr + '_ {
                #[inline]
                fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
                    Some(self.cmp(other))
                }
            }
            impl Ord for dyn $tr + '_ {
                #[inline]
                fn cmp(&self, other: &Self) -> Ordering {
                    $cmp(self, other)
                }
            }
        };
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
        /// Returns a zero-allocation borrowed [`OriginKeyRef`] view of this origin.
        #[inline(always)]
        pub fn as_ref_key(&self) -> OriginKeyRef<'_> {
            OriginKeyRef { scheme: &self.scheme, host: &self.host, port: self.port }
        }
    }
    /// Zero-allocation borrowed lookup key for HTTP origins `(scheme, host, port)`.
    ///
    /// Comparisons are ASCII case-insensitive for `scheme` and `host`, matching [`OriginKey`]'s
    /// canonical ordering without heap allocation.
    #[derive(Clone, Copy, Debug)]
    pub struct OriginKeyRef<'a> {
        scheme: &'a [u8],
        host: &'a [u8],
        port: u16,
    }
    impl<'a> OriginKeyRef<'a> {
        /// Constructs a borrowed [`OriginKeyRef`] from `(scheme, host, port)` without allocating.
        #[inline(always)]
        pub const fn new(scheme: &'a [u8], host: &'a [u8], port: u16) -> Self {
            Self { scheme, host, port }
        }
        /// Returns the scheme bytes.
        #[inline(always)]
        pub const fn scheme(&self) -> &'a [u8] {
            self.scheme
        }
        /// Returns the host bytes.
        #[inline(always)]
        pub const fn host(&self) -> &'a [u8] {
            self.host
        }
        /// Returns the port number.
        #[inline(always)]
        pub const fn port(&self) -> u16 {
            self.port
        }
        /// Converts this borrowed key into an owned canonical [`OriginKey`].
        #[inline]
        pub fn to_owned_key(&self) -> OriginKey {
            OriginKey::new(self.scheme, self.host, self.port)
        }
    }
    impl PartialEq for OriginKeyRef<'_> {
        #[inline]
        fn eq(&self, other: &Self) -> bool {
            self.port == other.port && crate::eq_ascii_ci_fast(self.scheme, other.scheme) && crate::eq_ascii_ci_fast(self.host, other.host)
        }
    }
    impl Eq for OriginKeyRef<'_> {}
    impl PartialOrd for OriginKeyRef<'_> {
        #[inline]
        fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
            Some(self.cmp(other))
        }
    }
    impl Ord for OriginKeyRef<'_> {
        #[inline]
        fn cmp(&self, other: &Self) -> Ordering {
            cmp_ascii_lower(self.scheme, other.scheme).then_with(|| cmp_ascii_lower(self.host, other.host)).then_with(|| self.port.cmp(&other.port))
        }
    }
    impl Hash for OriginKeyRef<'_> {
        #[inline]
        fn hash<H: Hasher>(&self, state: &mut H) {
            for &b in self.scheme {
                b.to_ascii_lowercase().hash(state);
            }
            0xffu8.hash(state);
            for &b in self.host {
                b.to_ascii_lowercase().hash(state);
            }
            self.port.hash(state);
        }
    }
    pub(crate) trait OriginKeyLike {
        fn origin_parts(&self) -> (&[u8], &[u8], u16);
    }
    impl OriginKeyLike for OriginKey {
        #[inline(always)]
        fn origin_parts(&self) -> (&[u8], &[u8], u16) {
            (&self.scheme, &self.host, self.port)
        }
    }
    impl OriginKeyLike for OriginKeyRef<'_> {
        #[inline(always)]
        fn origin_parts(&self) -> (&[u8], &[u8], u16) {
            (self.scheme, self.host, self.port)
        }
    }
    impl<'a> Borrow<dyn OriginKeyLike + 'a> for OriginKey {
        #[inline(always)]
        fn borrow(&self) -> &(dyn OriginKeyLike + 'a) {
            self
        }
    }
    impl_dyn_key_ord!(
        OriginKeyLike,
        |a: &dyn OriginKeyLike, b: &dyn OriginKeyLike| {
            let (s1, h1, p1) = a.origin_parts();
            let (s2, h2, p2) = b.origin_parts();
            p1 == p2 && crate::eq_ascii_ci_fast(s1, s2) && crate::eq_ascii_ci_fast(h1, h2)
        },
        |a: &dyn OriginKeyLike, b: &dyn OriginKeyLike| {
            let (s1, h1, p1) = a.origin_parts();
            let (s2, h2, p2) = b.origin_parts();
            cmp_ascii_lower(s1, s2).then_with(|| cmp_ascii_lower(h1, h2)).then_with(|| p1.cmp(&p2))
        }
    );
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
    crate::impl_default!(AltSvcCacheConfig => Self::new());
    impl AltSvcCacheConfig {
        /// Constructs an [`AltSvcCacheConfig`] with RFC 7838 defaults.
        #[inline(always)]
        pub const fn new() -> Self {
            Self { max_origins: 256, max_alternatives_per_origin: 8, default_max_age_secs: 86_400, max_max_age_secs: 2_592_000, initial_broken_backoff_secs: 60, max_broken_backoff_secs: 3_600 }
        }
        crate::const_setters! {
            /// Sets the maximum number of cached origins.
            with_max_origins(max: usize) => max_origins = max,
            /// Sets the maximum number of cached alternatives per origin.
            with_max_alternatives_per_origin(max: usize) => max_alternatives_per_origin = max,
            /// Sets the default `ma` lifetime in seconds when omitted by the server.
            with_default_max_age_secs(secs: u64) => default_max_age_secs = secs,
            /// Sets the maximum permitted `ma` lifetime cap in seconds.
            with_max_max_age_secs(secs: u64) => max_max_age_secs = secs,
            /// Sets the initial broken-alternative exponential backoff duration in seconds.
            with_initial_broken_backoff_secs(secs: u64) => initial_broken_backoff_secs = secs,
            /// Sets the maximum broken-alternative exponential backoff cap in seconds.
            with_max_broken_backoff_secs(secs: u64) => max_broken_backoff_secs = secs,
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
    #[derive(Clone, Debug, PartialEq, Eq)]
    struct BrokenKey {
        origin: OriginKey,
        protocol_id: Box<[u8]>,
        host: Box<[u8]>,
        port: u16,
    }
    #[derive(Clone, Copy)]
    struct BrokenKeyRef<'a> {
        origin: OriginKeyRef<'a>,
        protocol_id: &'a [u8],
        host: &'a [u8],
        port: u16,
    }
    impl BrokenKey {
        #[inline(always)]
        fn as_ref_key(&self) -> BrokenKeyRef<'_> {
            BrokenKeyRef { origin: self.origin.as_ref_key(), protocol_id: &self.protocol_id, host: &self.host, port: self.port }
        }
        #[inline(always)]
        fn eq_ref(&self, other: BrokenKeyRef<'_>) -> bool {
            self.port == other.port && self.origin.as_ref_key() == other.origin && self.protocol_id.as_ref() == other.protocol_id && crate::eq_ascii_ci_fast(&self.host, other.host)
        }
    }
    #[inline]
    fn hash_broken_ref(k: BrokenKeyRef<'_>, seed: u64) -> u64 {
        let h0 = hash_origin_ref(k.origin, seed);
        let h1 = hash_bytes_wy::<false>(k.protocol_id, h0 ^ 0x9e37_79b9_7f4a_7c15);
        let h2 = hash_bytes_wy::<true>(k.host, h1 ^ 0x517c_c1b7_2722_0a95);
        let h = crate::_swar::splitmix64(h2 ^ (u64::from(k.port).wrapping_mul(0x94d0_49bb_1331_11eb)));
        if h == INTMAP_EMPTY {
            0
        } else {
            h
        }
    }
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    struct BrokenState {
        failures: u32,
        broken_until: u64,
    }
    #[derive(Clone, Debug)]
    struct BrokenNode<K> {
        key: K,
        state: BrokenState,
        link: IntrusiveLink<u32>,
    }
    #[inline(always)]
    fn broken_link<K>(nodes: &mut [Option<BrokenNode<K>>], slot: u32) -> Option<&mut IntrusiveLink<u32>> {
        nodes.get_mut(slot as usize)?.as_mut().map(|n| &mut n.link)
    }
    #[derive(Clone, Debug)]
    struct BoundedBrokenMap<K> {
        index: KeyValTable<u32>,
        nodes: Vec<Option<BrokenNode<K>>>,
        free_slots: Vec<u32>,
        lru: IntrusiveList<u32>,
    }
    impl<K> BoundedBrokenMap<K> {
        #[inline]
        fn new() -> Self {
            Self { index: KeyValTable::new(), nodes: Vec::new(), free_slots: Vec::new(), lru: IntrusiveList::EMPTY }
        }
        #[inline]
        fn is_empty(&self) -> bool {
            self.index.len() == 0
        }
        #[inline]
        fn find_bucket(&self, h: u64, mut eq: impl FnMut(&K) -> bool) -> Option<(usize, u32)> {
            if self.index.len() == 0 {
                return None;
            }
            let nodes = &self.nodes;
            let bucket = self.index.find_by(h, |&slot| nodes.get(slot as usize).and_then(Option::as_ref).is_some_and(|n| eq(&n.key)))?;
            Some((bucket, self.index.vals[bucket]))
        }
        #[inline]
        fn is_active(&self, hash_fn: impl FnOnce(u64) -> u64, eq: impl FnMut(&K) -> bool, now_secs: u64) -> bool {
            if self.index.len() == 0 {
                return false;
            }
            let h = hash_fn(self.index.seed());
            self.find_bucket(h, eq).and_then(|(_, slot)| self.nodes.get(slot as usize)?.as_ref()).is_some_and(|n| now_secs < n.state.broken_until)
        }
        fn remove_slot(&mut self, slot: u32, hash_key: impl FnOnce(&K, u64) -> u64) {
            self.lru.unlink(slot, self.nodes.as_mut_slice(), broken_link);
            if let Some(node) = self.nodes.get_mut(slot as usize).and_then(Option::take) {
                let h = hash_key(&node.key, self.index.seed());
                if let Some(bucket) = self.index.find_by(h, |&s| s == slot) {
                    self.index.delete_at_copy(bucket);
                }
                self.free_slots.push(slot);
            }
        }
        fn remove(&mut self, hash_fn: impl FnOnce(u64) -> u64, eq: impl FnMut(&K) -> bool) {
            if self.index.len() == 0 {
                return;
            }
            let h = hash_fn(self.index.seed());
            if let Some((bucket, slot)) = self.find_bucket(h, eq) {
                self.index.delete_at_copy(bucket);
                self.lru.unlink(slot, self.nodes.as_mut_slice(), broken_link);
                if let Some(cell) = self.nodes.get_mut(slot as usize) {
                    *cell = None;
                }
                self.free_slots.push(slot);
            }
        }
        fn bump(
            &mut self, hash_ref: impl Fn(u64) -> u64, hash_key: impl Fn(&K, u64) -> u64, mut eq: impl FnMut(&K) -> bool, make_key: impl FnOnce() -> K, (cfg, max_entries, now_secs): (AltSvcCacheConfig, usize, u64),
        ) -> u64 {
            if self.index.len() > 0 {
                let h = hash_ref(self.index.seed());
                if let Some((_, slot)) = self.find_bucket(h, &mut eq)
                    && let Some(node) = self.nodes.get_mut(slot as usize).and_then(Option::as_mut)
                {
                    node.state.failures = node.state.failures.saturating_add(1);
                    node.state.broken_until = now_secs.saturating_add(AltSvcCache::backoff_secs(cfg, node.state.failures));
                    let until = node.state.broken_until;
                    self.lru.unlink(slot, self.nodes.as_mut_slice(), broken_link);
                    self.lru.push_back(slot, self.nodes.as_mut_slice(), broken_link);
                    return until;
                }
            }
            let until = now_secs.saturating_add(AltSvcCache::backoff_secs(cfg, 1));
            if max_entries == 0 {
                return until;
            }
            if self.index.len() >= max_entries
                && let Some(victim) = self.lru.head()
            {
                self.remove_slot(victim, &hash_key);
            }
            let node = BrokenNode { key: make_key(), state: BrokenState { failures: 1, broken_until: until }, link: IntrusiveLink::EMPTY };
            let slot = if let Some(free) = self.free_slots.pop() {
                if let Some(cell) = self.nodes.get_mut(free as usize) {
                    *cell = Some(node);
                }
                free
            } else {
                let idx = self.nodes.len() as u32;
                self.nodes.push(Some(node));
                idx
            };
            self.lru.push_back(slot, self.nodes.as_mut_slice(), broken_link);
            let seed = self.index.ensure_seed();
            let h = hash_ref(seed);
            let _ = self.index.insert_new_fill(h, slot, u32::MAX);
            until
        }
        fn retain_by(&mut self, hash_key: impl Fn(&K, u64) -> u64, mut keep: impl FnMut(&K, BrokenState) -> bool) {
            let mut cur = self.lru.head();
            while let Some(slot) = cur {
                let (next, drop_it) = match self.nodes.get(slot as usize).and_then(Option::as_ref) {
                    Some(node) => (u32::from_link(node.link.next), !keep(&node.key, node.state)),
                    None => (None, false),
                };
                if drop_it {
                    self.remove_slot(slot, &hash_key);
                }
                cur = next;
            }
        }
        fn clear(&mut self) {
            self.index.clear_fill(u32::MAX);
            self.nodes.clear();
            self.free_slots.clear();
            self.lru = IntrusiveList::EMPTY;
        }
    }
    #[derive(Clone, Debug)]
    struct OriginNode {
        key: OriginKey,
        alternatives: Vec<CachedAltSvc>,
        link: IntrusiveLink<u32>,
    }
    #[inline(always)]
    fn node_link(nodes: &mut [Option<OriginNode>], slot: u32) -> Option<&mut IntrusiveLink<u32>> {
        nodes.get_mut(slot as usize)?.as_mut().map(|n| &mut n.link)
    }
    /// Sans-IO RFC 7838 `Alt-Svc` cache with monotonic TTLs, `clear`/`persist` handling,
    /// O(1) intrusive FIFO/LRU origin eviction, and O(1) bounded broken-alternative / broken-H3
    /// exponential backoff cooldown tracking.
    #[derive(Clone, Debug)]
    pub struct AltSvcCache {
        config: AltSvcCacheConfig,
        origins: KeyValTable<u32>,
        nodes: Vec<Option<OriginNode>>,
        free_slots: Vec<u32>,
        lru: IntrusiveList<u32>,
        broken_alts: BoundedBrokenMap<BrokenKey>,
        broken_h3_origins: BoundedBrokenMap<OriginKey>,
    }
    crate::impl_default!(AltSvcCache => Self::new(AltSvcCacheConfig::new()));
    impl AltSvcCache {
        /// Creates a new [`AltSvcCache`] with the given [`AltSvcCacheConfig`].
        #[inline]
        pub fn new(config: AltSvcCacheConfig) -> Self {
            Self { config, origins: KeyValTable::new(), nodes: Vec::new(), free_slots: Vec::new(), lru: IntrusiveList::EMPTY, broken_alts: BoundedBrokenMap::new(), broken_h3_origins: BoundedBrokenMap::new() }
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
        fn find_origin_bucket(&self, origin: OriginKeyRef<'_>) -> Option<(usize, u32)> {
            if self.origins.len() == 0 {
                return None;
            }
            let h = hash_origin_ref(origin, self.origins.seed());
            let nodes = &self.nodes;
            let bucket = self.origins.find_by(h, |&slot| nodes.get(slot as usize).and_then(Option::as_ref).is_some_and(|n| n.key.as_ref_key() == origin))?;
            Some((bucket, self.origins.vals[bucket]))
        }
        #[inline]
        fn backoff_secs(cfg: AltSvcCacheConfig, failures: u32) -> u64 {
            let shift = failures.saturating_sub(1).min(30);
            cfg.initial_broken_backoff_secs.saturating_mul(1u64 << shift).min(cfg.max_broken_backoff_secs)
        }
        #[inline]
        fn is_broken_key_ref(&self, origin: OriginKeyRef<'_>, protocol_id: &[u8], host: &[u8], port: u16, now_secs: u64) -> bool {
            if self.broken_alts.is_empty() {
                return false;
            }
            let key = BrokenKeyRef { origin, protocol_id, host, port };
            self.broken_alts.is_active(|seed| hash_broken_ref(key, seed), |k| k.eq_ref(key), now_secs)
        }
        #[inline]
        fn is_h3_broken_ref(&self, origin: OriginKeyRef<'_>, now_secs: u64) -> bool {
            if self.broken_h3_origins.is_empty() {
                return false;
            }
            self.broken_h3_origins.is_active(|seed| hash_origin_ref(origin, seed), |k| k.as_ref_key() == origin, now_secs)
        }
        #[inline]
        fn is_alt_broken_at_ref(&self, origin: OriginKeyRef<'_>, alt: &CachedAltSvc, now_secs: u64) -> bool {
            (alt.is_h3() && self.is_h3_broken_ref(origin, now_secs)) || self.is_broken_key_ref(origin, &alt.protocol_id, alt.effective_host(origin.host()), alt.port, now_secs)
        }
        fn remove_slot(&mut self, slot: u32) -> Option<OriginKey> {
            self.lru.unlink(slot, self.nodes.as_mut_slice(), node_link);
            let node = self.nodes.get_mut(slot as usize)?.take()?;
            self.free_slots.push(slot);
            Some(node.key)
        }
        fn remove_origin_key_from_index(&mut self, origin: OriginKeyRef<'_>, slot: u32) {
            if self.origins.len() == 0 {
                return;
            }
            let h = hash_origin_ref(origin, self.origins.seed());
            if let Some(bucket) = self.origins.find_by(h, |&s| s == slot) {
                self.origins.delete_at_copy(bucket);
            }
        }
        fn remove_origin_slot(&mut self, origin: &OriginKey) {
            if let Some((bucket, slot)) = self.find_origin_bucket(origin.as_ref_key()) {
                self.origins.delete_at_copy(bucket);
                let _ = self.remove_slot(slot);
            }
        }
        /// Evicts the least-recently-updated origin in O(1) list time with zero key clones.
        fn evict_one_origin(&mut self) {
            let Some(oldest_slot) = self.lru.head() else {
                return;
            };
            if let Some(key) = self.remove_slot(oldest_slot) {
                self.remove_origin_key_from_index(key.as_ref_key(), oldest_slot);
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
            if alt_svc.is_clear() || self.config.max_origins == 0 || self.config.max_alternatives_per_origin == 0 {
                self.remove_origin_slot(origin);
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
                self.remove_origin_slot(origin);
                return;
            }
            if let Some((_, slot)) = self.find_origin_bucket(origin.as_ref_key()) {
                if let Some(Some(node)) = self.nodes.get_mut(slot as usize) {
                    node.alternatives = entries;
                }
                self.lru.unlink(slot, self.nodes.as_mut_slice(), node_link);
                self.lru.push_back(slot, self.nodes.as_mut_slice(), node_link);
                return;
            }
            if self.origins.len() >= self.config.max_origins {
                self.evict_one_origin();
            }
            let node = OriginNode { key: origin.clone(), alternatives: entries, link: IntrusiveLink::EMPTY };
            let slot = if let Some(free) = self.free_slots.pop() {
                if let Some(cell) = self.nodes.get_mut(free as usize) {
                    *cell = Some(node);
                }
                free
            } else {
                let idx = self.nodes.len() as u32;
                self.nodes.push(Some(node));
                idx
            };
            self.lru.push_back(slot, self.nodes.as_mut_slice(), node_link);
            let seed = self.origins.ensure_seed();
            let h = hash_origin_ref(origin.as_ref_key(), seed);
            let _ = self.origins.insert_new_fill(h, slot, u32::MAX);
        }
        /// Returns all non-expired, non-broken cached alternatives for `origin` at `now_secs`.
        pub fn lookup(&self, origin: &OriginKey, now_secs: u64) -> Vec<&CachedAltSvc> {
            self.lookup_ref(origin.as_ref_key(), now_secs)
        }
        /// Zero-allocation-key variant of [`Self::lookup`] accepting a borrowed [`OriginKeyRef`].
        pub fn lookup_ref(&self, origin: OriginKeyRef<'_>, now_secs: u64) -> Vec<&CachedAltSvc> {
            let Some((_, slot)) = self.find_origin_bucket(origin) else {
                return Vec::new();
            };
            let Some(node) = self.nodes.get(slot as usize).and_then(Option::as_ref) else {
                return Vec::new();
            };
            node.alternatives.iter().filter(|alt| !alt.is_expired(now_secs) && !self.is_alt_broken_at_ref(origin, alt, now_secs)).collect()
        }
        /// Selects the best non-expired, non-broken alternative for `origin` at `now_secs`.
        ///
        /// If `preferred_protocols` is non-empty, returns the first matching alternative in
        /// `preferred_protocols` preference order; otherwise returns the first healthy alternative.
        pub fn best_alternative(&self, origin: &OriginKey, preferred_protocols: &[&[u8]], now_secs: u64) -> Option<&CachedAltSvc> {
            self.best_alternative_ref(origin.as_ref_key(), preferred_protocols, now_secs)
        }
        /// Zero-allocation-key variant of [`Self::best_alternative`] accepting a borrowed [`OriginKeyRef`].
        pub fn best_alternative_ref(&self, origin: OriginKeyRef<'_>, preferred_protocols: &[&[u8]], now_secs: u64) -> Option<&CachedAltSvc> {
            let (_, slot) = self.find_origin_bucket(origin)?;
            let node = self.nodes.get(slot as usize)?.as_ref()?;
            if preferred_protocols.is_empty() {
                return node.alternatives.iter().find(|alt| !alt.is_expired(now_secs) && !self.is_alt_broken_at_ref(origin, alt, now_secs));
            }
            for &proto in preferred_protocols {
                if let Some(found) = node.alternatives.iter().find(|alt| alt.protocol_id.as_ref() == proto && !alt.is_expired(now_secs) && !self.is_alt_broken_at_ref(origin, alt, now_secs)) {
                    return Some(found);
                }
            }
            None
        }
        /// Marks a specific alternative `(protocol_id, host, port)` for `origin` as broken at `now_secs`,
        /// applying exponential backoff cooldown. Returns the monotonic timestamp until which it is cooled down.
        pub fn mark_broken(&mut self, origin: &OriginKey, protocol_id: &[u8], host: Option<&[u8]>, port: u16, now_secs: u64) -> u64 {
            let eff_host = host.unwrap_or(origin.host());
            let key_ref = BrokenKeyRef { origin: origin.as_ref_key(), protocol_id, host: eff_host, port };
            let cap = self.config.max_origins.saturating_mul(self.config.max_alternatives_per_origin.max(1));
            self.broken_alts.bump(
                |seed| hash_broken_ref(key_ref, seed),
                |k, seed| hash_broken_ref(k.as_ref_key(), seed),
                |k| k.eq_ref(key_ref),
                || BrokenKey { origin: origin.clone(), protocol_id: Box::from(protocol_id), host: to_ascii_lower_box(eff_host), port },
                (self.config, cap, now_secs),
            )
        }
        /// Marks a specific alternative for `origin` as healthy, clearing any broken backoff state.
        pub fn mark_healthy(&mut self, origin: &OriginKey, protocol_id: &[u8], host: Option<&[u8]>, port: u16) {
            if !self.broken_alts.is_empty() {
                let key = BrokenKeyRef { origin: origin.as_ref_key(), protocol_id, host: host.unwrap_or(origin.host()), port };
                self.broken_alts.remove(|seed| hash_broken_ref(key, seed), |k| k.eq_ref(key));
            }
        }
        /// Returns `true` if the specific alternative `(protocol_id, host, port)` is currently in broken cooldown.
        pub fn is_broken(&self, origin: &OriginKey, protocol_id: &[u8], host: Option<&[u8]>, port: u16, now_secs: u64) -> bool {
            self.is_broken_key_ref(origin.as_ref_key(), protocol_id, host.unwrap_or(origin.host()), port, now_secs)
        }
        /// Marks HTTP/3 as broken for `origin` at `now_secs` with exponential backoff cooldown,
        /// causing all `h3` / `h3-*` alternatives for `origin` to be skipped until cooldown expires.
        pub fn mark_h3_broken(&mut self, origin: &OriginKey, now_secs: u64) -> u64 {
            let oref = origin.as_ref_key();
            self.broken_h3_origins.bump(
                |seed| hash_origin_ref(oref, seed),
                |k, seed| hash_origin_ref(k.as_ref_key(), seed),
                |k| k.as_ref_key() == oref,
                || origin.clone(),
                (self.config, self.config.max_origins, now_secs),
            )
        }
        /// Clears broken-H3 backoff state for `origin` (e.g. after a successful H3 handshake).
        pub fn mark_h3_healthy(&mut self, origin: &OriginKey) {
            let oref = origin.as_ref_key();
            self.broken_h3_origins.remove(|seed| hash_origin_ref(oref, seed), |k| k.as_ref_key() == oref);
        }
        /// Returns `true` if HTTP/3 is currently in broken cooldown for `origin` at `now_secs`.
        pub fn is_h3_broken(&self, origin: &OriginKey, now_secs: u64) -> bool {
            self.is_h3_broken_ref(origin.as_ref_key(), now_secs)
        }
        /// Handles a client network change per RFC 7838 §3.1: removes all cached alternatives where
        /// `persist == false`, retaining only `persist=1` entries, and clears transient broken cooldowns.
        pub fn on_network_change(&mut self) {
            let mut cur = self.lru.head();
            while let Some(slot) = cur {
                let (next, empty) = match self.nodes.get_mut(slot as usize).and_then(Option::as_mut) {
                    Some(node) => {
                        node.alternatives.retain(|alt| alt.persist);
                        (u32::from_link(node.link.next), node.alternatives.is_empty())
                    }
                    None => (None, false),
                };
                if empty && let Some(key) = self.remove_slot(slot) {
                    self.remove_origin_key_from_index(key.as_ref_key(), slot);
                }
                cur = next;
            }
            self.broken_alts.clear();
            self.broken_h3_origins.clear();
        }
        /// Prunes all expired cached alternatives and expired broken-cooldown entries at `now_secs`.
        ///
        /// Returns the number of expired alternative entries removed.
        pub fn prune_expired(&mut self, now_secs: u64) -> usize {
            let mut removed = 0usize;
            let mut cur = self.lru.head();
            while let Some(slot) = cur {
                let (next, empty) = match self.nodes.get_mut(slot as usize).and_then(Option::as_mut) {
                    Some(node) => {
                        let before = node.alternatives.len();
                        node.alternatives.retain(|alt| !alt.is_expired(now_secs));
                        removed += before - node.alternatives.len();
                        (u32::from_link(node.link.next), node.alternatives.is_empty())
                    }
                    None => (None, false),
                };
                if empty && let Some(key) = self.remove_slot(slot) {
                    self.remove_origin_key_from_index(key.as_ref_key(), slot);
                }
                cur = next;
            }
            self.broken_alts.retain_by(|k, seed| hash_broken_ref(k.as_ref_key(), seed), |_, st| now_secs < st.broken_until);
            self.broken_h3_origins.retain_by(|k, seed| hash_origin_ref(k.as_ref_key(), seed), |_, st| now_secs < st.broken_until);
            removed
        }
        /// Clears all cached alternatives and broken state for `origin`.
        pub fn clear_origin(&mut self, origin: &OriginKey) {
            self.remove_origin_slot(origin);
            self.mark_h3_healthy(origin);
            self.broken_alts.retain_by(|k, seed| hash_broken_ref(k.as_ref_key(), seed), |k, _| &k.origin != origin);
        }
        /// Clears all cached alternatives and broken state across all origins.
        pub fn clear(&mut self) {
            self.origins.clear_fill(u32::MAX);
            self.nodes.clear();
            self.free_slots.clear();
            self.lru = IntrusiveList::EMPTY;
            self.broken_alts.clear();
            self.broken_h3_origins.clear();
        }
    }
}
#[cfg(feature = "alloc")]
pub(crate) use cache::{hash_origin_ref, OriginKeyLike};
#[cfg(feature = "alloc")]
pub use cache::{AltSvcCache, AltSvcCacheConfig, CachedAltSvc, OriginKey, OriginKeyRef};
