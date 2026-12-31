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
            i += 1;
            let vstart = i;
            while i < s.len() {
                if s[i] == b'\\' {
                    i += 2;
                    continue;
                }
                if s[i] == b'"' {
                    break;
                }
                i += 1;
            }
            let q = &s[vstart..i];
            i = (i + 1).min(s.len());
            q
        } else {
            let vstart = i;
            while i < s.len() && !matches!(s[i], b';' | b',' | b' ' | b'\t') {
                i += 1;
            }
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
        write_atomic(out, |s| self.write_into(s))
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
        for (idx, entry) in entries.iter().enumerate() {
            if idx > 0 {
                s.try_extend_from_slice(b", ")?;
            }
            entry.write_into(s)?;
        }
        Ok(())
    })
}

/// Transactionally encodes a non-empty slice of [`AltSvcEntry`] items into `out`.
#[inline]
pub fn encode_entries<S: ByteSink + ?Sized>(entries: &[AltSvcEntry<'_>], out: &mut S) -> Result<usize, AltSvcError> {
    encode_entries_dyn(entries, &mut crate::sink::DynSinkRef(out))
}
