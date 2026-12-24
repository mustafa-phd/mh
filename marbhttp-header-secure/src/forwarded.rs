//! Zero-copy, allocation-free RFC 7239 `Forwarded`, `X-Forwarded-*`, and RFC 9110 `Via` parsers and [`ByteSink`] formatters.
//!
//! ```
//! use marbhttp_header_secure::forwarded::{parse_forwarded, parse_x_forwarded_for, resolve_x_forwarded_for_client, NodeId};
//! let el = parse_forwarded(b"for=\"[2001:db8::1]:4711\";proto=https;host=example.com").next().unwrap().unwrap();
//! assert_eq!((el.for_node.unwrap().id, el.proto, el.host), (NodeId::Ipv6(b"2001:db8::1"), Some(b"https".as_slice()), Some(b"example.com".as_slice())));
//! assert_eq!(resolve_x_forwarded_for_client(b"203.0.113.195, 70.41.3.18, 150.172.238.178", 1).unwrap(), Some(b"70.41.3.18".as_slice()));
//! assert_eq!(parse_x_forwarded_for(b"192.0.2.1, ::1").count(), 2);
//! ```

use crate::{
    bail_if, compact_items, doc_enum, ensure, is_all_vchar_sp, is_ctl_byte,
    sink::write_atomic,
    trim_ows,
    uri::{self, Authority, HostKind},
    ByteSink, SinkOverflow, TE_TOKEN_CHARS,
};

/// Maximum number of unknown extension parameters recorded per RFC 7239 `Forwarded` element.
pub const MAX_FORWARDED_EXTENSIONS: usize = 8;

doc_enum! {
    /// Error returned when parsing or formatting `Forwarded`, `X-Forwarded-*`, or `Via` headers.
    #[non_exhaustive]
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum ForwardedError {
        Empty => "Forwarding header value was empty.";
        InvalidSyntax => "Forwarding header violated RFC 7239 / RFC 9110 syntax or contained control bytes.";
        InvalidNode => "RFC 7239 `for`/`by` node identifier or port was invalid.";
        InvalidHost => "`host` / `X-Forwarded-Host` authority was invalid.";
        InvalidProto => "`proto` / `X-Forwarded-Proto` scheme was invalid.";
        InvalidVia => "RFC 9110 `Via` hop entry was malformed.";
        TooManyExtensions => "`Forwarded` element exceeded `MAX_FORWARDED_EXTENSIONS`.";
        Overflow => "Destination [`ByteSink`] overflowed.";
    }
}

/// Validated RFC 7239 §6 `nodename` identifier.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NodeId<'a> {
    /// Canonical dotted-quad IPv4 address (e.g. `192.0.2.60`).
    Ipv4(&'a [u8]),
    /// Unbracketed validated IPv6 address (e.g. `2001:db8::1`).
    Ipv6(&'a [u8]),
    /// Literal `unknown` identifier.
    Unknown,
    /// Obfuscated `_node` identifier per RFC 7239 §6.3.
    Obfuscated(&'a [u8]),
}

/// Validated RFC 7239 §6.2 `node-port`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NodePort<'a> {
    /// Numeric TCP port (`0..=65535`).
    Numeric(u16),
    /// Obfuscated `_port` identifier.
    Obfuscated(&'a [u8]),
}

/// Validated RFC 7239 `for` / `by` node (`nodename[:port]`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Node<'a> {
    /// Node identifier.
    pub id: NodeId<'a>,
    /// Optional node port.
    pub port: Option<NodePort<'a>>,
}

/// Zero-copy parsed RFC 7239 `forwarded-element`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ForwardedElement<'a> {
    /// `by` parameter (proxy interface).
    pub by: Option<Node<'a>>,
    /// `for` parameter (client / upstream node).
    pub for_node: Option<Node<'a>>,
    /// `host` parameter (validated RFC 3986 authority).
    pub host: Option<&'a [u8]>,
    /// `proto` parameter (validated RFC 3986 scheme).
    pub proto: Option<&'a [u8]>,
    extensions: [(&'a [u8], &'a [u8]); MAX_FORWARDED_EXTENSIONS],
    extension_count: usize,
}

/// Zero-copy streaming iterator over comma-separated RFC 7239 `Forwarded` elements.
#[derive(Clone, Debug)]
pub struct ForwardedIter<'a> {
    rest: &'a [u8],
    started: bool,
    done: bool,
}

/// Zero-copy streaming iterator over comma-separated `X-Forwarded-For` IP hops.
#[derive(Clone, Debug)]
pub struct XForwardedForIter<'a> {
    rest: &'a [u8],
    started: bool,
    done: bool,
}

/// Zero-copy parsed RFC 9110 §7.6.3 `Via` hop entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ViaHop<'a> {
    /// Optional `protocol-name` before `/` (defaults to HTTP when `None`).
    pub protocol_name: Option<&'a [u8]>,
    /// Required `protocol-version` token (e.g. `1.1`, `2`).
    pub protocol_version: &'a [u8],
    /// Required `received-by` authority (`host[:port]`) or pseudonym token.
    pub received_by: &'a [u8],
    /// Optional outer `comment` slice (including enclosing `(...)`).
    pub comment: Option<&'a [u8]>,
}

/// Zero-copy streaming iterator over comma-separated RFC 9110 `Via` hops.
#[derive(Clone, Debug)]
pub struct ViaIter<'a> {
    rest: &'a [u8],
    started: bool,
    done: bool,
}

compact_items! {
    impl core::fmt::Display for ForwardedError {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            f.write_str(match *self {
                Self::Empty => "empty forwarding header",
                Self::InvalidSyntax => "invalid forwarding header syntax",
                Self::InvalidNode => "invalid Forwarded node",
                Self::InvalidHost => "invalid forwarded host",
                Self::InvalidProto => "invalid forwarded proto",
                Self::InvalidVia => "invalid Via header",
                Self::TooManyExtensions => "too many Forwarded extension parameters",
                Self::Overflow => "forwarding sink overflow",
            })
        }
    }
    impl core::error::Error for ForwardedError {}
    impl From<SinkOverflow> for ForwardedError { #[inline(always)] fn from(_: SinkOverflow) -> Self { Self::Overflow } }

    #[inline(always)] fn is_tchar(s: &[u8]) -> bool { !s.is_empty() && s.iter().all(|&b| TE_TOKEN_CHARS[b as usize]) }
    #[inline(always)] fn is_obf(s: &[u8]) -> bool { s.len() >= 2 && s[0] == b'_' && s[1..].iter().all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-')) }

    #[inline(always)]
    fn write_u16_sink<S: ByteSink + ?Sized>(mut v: u16, out: &mut S) -> Result<(), SinkOverflow> {
        let (mut buf, mut i) = ([0u8; 5], 5usize);
        loop { i -= 1; buf[i] = b'0' + (v % 10) as u8; v /= 10; if v == 0 { break; } }
        out.try_extend_from_slice(&buf[i..])
    }

    #[inline(always)]
    fn parse_port_u16(s: &[u8]) -> Option<u16> {
        if s.is_empty() || s.len() > 5 { return None; }
        let mut p = 0u32;
        for &b in s {
            let d = b.wrapping_sub(b'0');
            if d > 9 { return None; }
            p = p * 10 + d as u32;
        }
        (p <= 65_535).then_some(p as u16)
    }

    #[inline]
    fn is_bare_ipv6(s: &[u8]) -> bool {
        if s.len() < 2 || s.len() > 45 || s.contains(&b'[') || s.contains(&b']') { return false; }
        let mut buf = [0u8; 48];
        buf[0] = b'[';
        buf[1..1 + s.len()].copy_from_slice(s);
        buf[1 + s.len()] = b']';
        uri::parse_authority_bytes(&buf[..s.len() + 2]).is_ok_and(|a| a.kind() == HostKind::Ipv6 && a.port().is_none())
    }

    #[inline]
    fn is_valid_host_no_empty_port(s: &[u8]) -> bool {
        !s.is_empty() && s.last() != Some(&b':') && uri::parse_authority_bytes(s).is_ok()
    }

    fn parse_node_port(p: &[u8]) -> Result<NodePort<'_>, ForwardedError> {
        if let Some(n) = parse_port_u16(p) { Ok(NodePort::Numeric(n)) }
        else if is_obf(p) { Ok(NodePort::Obfuscated(p)) }
        else { Err(ForwardedError::InvalidNode) }
    }

    /// Parses a validated RFC 7239 node value (unquoted inner bytes).
    fn parse_node(s: &[u8]) -> Result<Node<'_>, ForwardedError> {
        ensure!(!s.is_empty(), ForwardedError::InvalidNode);
        if s[0] == b'[' {
            let close = s.iter().position(|&b| b == b']').ok_or(ForwardedError::InvalidNode)?;
            let a = uri::parse_authority_bytes(&s[..close + 1]).map_err(|_| ForwardedError::InvalidNode)?;
            ensure!(a.kind() == HostKind::Ipv6 && a.port().is_none(), ForwardedError::InvalidNode);
            let id = NodeId::Ipv6(&s[1..close]);
            let rest = &s[close + 1..];
            if rest.is_empty() { return Ok(Node { id, port: None }); }
            ensure!(rest[0] == b':', ForwardedError::InvalidNode);
            return Ok(Node { id, port: Some(parse_node_port(&rest[1..])?) });
        }
        let (head, port) = match s.iter().position(|&b| b == b':') {
            Some(c) => (&s[..c], Some(parse_node_port(&s[c + 1..])?)),
            None => (s, None),
        };
        let id = if head == b"unknown" { NodeId::Unknown }
            else if is_obf(head) { NodeId::Obfuscated(head) }
            else if uri::_fast_canonical_ipv4(head) { NodeId::Ipv4(head) }
            else { return Err(ForwardedError::InvalidNode); };
        Ok(Node { id, port })
    }

    /// Scans a quoted-string starting at `s[i] == b'"'`, returning `(inner_slice, next_index, had_escape)`.
    fn scan_quoted(s: &[u8], i: usize) -> Result<(&[u8], usize, bool), ForwardedError> {
        let (mut p, mut escaped) = (i + 1, false);
        while p < s.len() {
            let b = s[p];
            if b == b'\\' {
                p += 1;
                let &c = s.get(p).ok_or(ForwardedError::InvalidSyntax)?;
                ensure!(c == b'\t' || (0x20..0x7f).contains(&c) || c >= 0x80, ForwardedError::InvalidSyntax);
                escaped = true;
                p += 1;
            } else if b == b'"' {
                return Ok((&s[i + 1..p], p + 1, escaped));
            } else {
                ensure!(b == b'\t' || (0x20..0x7f).contains(&b) || b >= 0x80, ForwardedError::InvalidSyntax);
                p += 1;
            }
        }
        Err(ForwardedError::InvalidSyntax)
    }

    /// Splits the next element at an unquoted `,`.
    fn split_unquoted_comma(s: &[u8]) -> Result<(&[u8], Option<&[u8]>), ForwardedError> {
        let (mut i, mut in_q) = (0usize, false);
        while i < s.len() {
            let b = s[i];
            bail_if!(is_ctl_byte(b), ForwardedError::InvalidSyntax);
            if in_q {
                if b == b'\\' {
                    i += 1;
                    let &c = s.get(i).ok_or(ForwardedError::InvalidSyntax)?;
                    bail_if!(is_ctl_byte(c), ForwardedError::InvalidSyntax);
                } else if b == b'"' {
                    in_q = false;
                }
            } else if b == b'"' {
                in_q = true;
            } else if b == b',' {
                return Ok((&s[..i], Some(&s[i + 1..])));
            }
            i += 1;
        }
        ensure!(!in_q, ForwardedError::InvalidSyntax);
        Ok((s, None))
    }

    impl<'a> ForwardedElement<'a> {
        /// Creates an empty [`ForwardedElement`] for builder-style construction before encoding.
        #[inline]
        pub const fn empty() -> Self {
            Self { by: None, for_node: None, host: None, proto: None, extensions: [(b"", b""); MAX_FORWARDED_EXTENSIONS], extension_count: 0 }
        }

        /// Returns the slice of parsed extension `(key, value)` pairs.
        #[inline] pub fn extensions(&self) -> &[(&'a [u8], &'a [u8])] { &self.extensions[..self.extension_count] }

        /// Parses a single RFC 7239 `forwarded-element` (semicolon-separated parameters).
        pub fn parse(raw: &'a [u8]) -> Result<Self, ForwardedError> {
            let s = trim_ows(raw);
            ensure!(!s.is_empty(), ForwardedError::Empty);
            let mut el = Self::empty();
            let mut i = 0usize;
            loop {
                while i < s.len() && matches!(s[i], b' ' | b'\t') { i += 1; }
                let ks = i;
                while i < s.len() && TE_TOKEN_CHARS[s[i] as usize] { i += 1; }
                ensure!(i > ks && i < s.len() && s[i] == b'=', ForwardedError::InvalidSyntax);
                let key = &s[ks..i];
                i += 1;
                ensure!(i < s.len(), ForwardedError::InvalidSyntax);
                let (val, quoted, had_esc) = if s[i] == b'"' {
                    let (inner, next, esc) = scan_quoted(s, i)?;
                    i = next;
                    (inner, true, esc)
                } else {
                    let vs = i;
                    while i < s.len() && TE_TOKEN_CHARS[s[i] as usize] { i += 1; }
                    ensure!(i > vs, ForwardedError::InvalidSyntax);
                    (&s[vs..i], false, false)
                };
                match (key.len(), key[0] | 0x20) {
                    (2, b'b') if key.eq_ignore_ascii_case(b"by") => {
                        bail_if!(el.by.is_some() || had_esc, ForwardedError::InvalidSyntax);
                        el.by = Some(parse_node(val)?);
                    }
                    (3, b'f') if key.eq_ignore_ascii_case(b"for") => {
                        bail_if!(el.for_node.is_some() || had_esc, ForwardedError::InvalidSyntax);
                        el.for_node = Some(parse_node(val)?);
                    }
                    (4, b'h') if key.eq_ignore_ascii_case(b"host") => {
                        bail_if!(el.host.is_some() || had_esc, ForwardedError::InvalidSyntax);
                        ensure!(is_valid_host_no_empty_port(val), ForwardedError::InvalidHost);
                        el.host = Some(val);
                    }
                    (5, b'p') if key.eq_ignore_ascii_case(b"proto") => {
                        bail_if!(el.proto.is_some() || had_esc, ForwardedError::InvalidSyntax);
                        ensure!(uri::scheme_valid(val), ForwardedError::InvalidProto);
                        el.proto = Some(val);
                    }
                    _ => {
                        ensure!(el.extension_count < MAX_FORWARDED_EXTENSIONS, ForwardedError::TooManyExtensions);
                        let _ = quoted;
                        el.extensions[el.extension_count] = (key, val);
                        el.extension_count += 1;
                    }
                }
                while i < s.len() && matches!(s[i], b' ' | b'\t') { i += 1; }
                if i == s.len() { break; }
                ensure!(s[i] == b';', ForwardedError::InvalidSyntax);
                i += 1;
                ensure!(i < s.len(), ForwardedError::InvalidSyntax);
            }
            Ok(el)
        }

        /// Transactionally formats this [`ForwardedElement`] into `out`, automatically quoting IPv6/port/host values.
        pub fn encode<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, ForwardedError> {
            write_atomic(out, |s| {
                let mut wrote = false;
                let mut sep = |s: &mut S| -> Result<(), ForwardedError> {
                    if wrote { s.try_push(b';')?; }
                    wrote = true;
                    Ok(())
                };
                if let Some(node) = self.by { sep(s)?; s.try_extend_from_slice(b"by=")?; encode_node(node, s)?; }
                if let Some(node) = self.for_node { sep(s)?; s.try_extend_from_slice(b"for=")?; encode_node(node, s)?; }
                if let Some(host) = self.host {
                    ensure!(is_valid_host_no_empty_port(host), ForwardedError::InvalidHost);
                    sep(s)?;
                    s.try_extend_from_slice(b"host=")?;
                    encode_param_val(host, s)?;
                }
                if let Some(proto) = self.proto {
                    ensure!(uri::scheme_valid(proto), ForwardedError::InvalidProto);
                    sep(s)?;
                    s.try_extend_from_slice(b"proto=")?;
                    s.try_extend_from_slice(proto)?;
                }
                for &(k, v) in self.extensions() {
                    ensure!(is_tchar(k) && !v.iter().any(|&b| is_ctl_byte(b)), ForwardedError::InvalidSyntax);
                    sep(s)?;
                    s.try_extend_from_slice(k)?;
                    s.try_push(b'=')?;
                    encode_param_val(v, s)?;
                }
                ensure!(wrote, ForwardedError::Empty);
                Ok(())
            })
        }
    }

    fn encode_param_val<S: ByteSink + ?Sized>(val: &[u8], out: &mut S) -> Result<(), ForwardedError> {
        if is_tchar(val) {
            out.try_extend_from_slice(val)?;
            return Ok(());
        }
        out.try_push(b'"')?;
        for &b in val {
            bail_if!(is_ctl_byte(b), ForwardedError::InvalidSyntax);
            if b == b'"' || b == b'\\' { out.try_push(b'\\')?; }
            out.try_push(b)?;
        }
        out.try_push(b'"')?;
        Ok(())
    }

    fn encode_node<S: ByteSink + ?Sized>(node: Node<'_>, out: &mut S) -> Result<(), ForwardedError> {
        let needs_quote = matches!(node.id, NodeId::Ipv6(_)) || node.port.is_some();
        if needs_quote { out.try_push(b'"')?; }
        match node.id {
            NodeId::Ipv4(ip) => { ensure!(uri::_fast_canonical_ipv4(ip), ForwardedError::InvalidNode); out.try_extend_from_slice(ip)?; }
            NodeId::Ipv6(ip) => { ensure!(is_bare_ipv6(ip), ForwardedError::InvalidNode); out.try_push(b'[')?; out.try_extend_from_slice(ip)?; out.try_push(b']')?; }
            NodeId::Unknown => { out.try_extend_from_slice(b"unknown")?; }
            NodeId::Obfuscated(id) => { ensure!(is_obf(id), ForwardedError::InvalidNode); out.try_extend_from_slice(id)?; }
        }
        if let Some(p) = node.port {
            out.try_push(b':')?;
            match p {
                NodePort::Numeric(n) => write_u16_sink(n, out)?,
                NodePort::Obfuscated(o) => { ensure!(is_obf(o), ForwardedError::InvalidNode); out.try_extend_from_slice(o)?; }
            }
        }
        if needs_quote { out.try_push(b'"')?; }
        Ok(())
    }

    impl<'a> Iterator for ForwardedIter<'a> {
        type Item = Result<ForwardedElement<'a>, ForwardedError>;
        #[inline]
        fn next(&mut self) -> Option<Self::Item> {
            if self.done { return None; }
            if !self.started {
                self.started = true;
                self.rest = trim_ows(self.rest);
                if self.rest.is_empty() { self.done = true; return Some(Err(ForwardedError::Empty)); }
            }
            match split_unquoted_comma(self.rest) {
                Ok((seg, next)) => {
                    match next { Some(r) => self.rest = r, None => self.done = true }
                    match ForwardedElement::parse(seg) {
                        Ok(el) => Some(Ok(el)),
                        Err(e) => { self.done = true; Some(Err(e)) }
                    }
                }
                Err(e) => { self.done = true; Some(Err(e)) }
            }
        }
    }
    impl core::iter::FusedIterator for ForwardedIter<'_> {}

    /// Parses an RFC 7239 `Forwarded` header value into a zero-copy streaming [`ForwardedIter`].
    #[inline] pub const fn parse_forwarded(input: &[u8]) -> ForwardedIter<'_> { ForwardedIter { rest: input, started: false, done: false } }

    /// Transactionally formats or appends a [`ForwardedElement`] hop onto an optional existing `Forwarded` value.
    #[inline]
    pub fn append_forwarded<S: ByteSink + ?Sized>(existing: Option<&[u8]>, hop: &ForwardedElement<'_>, out: &mut S) -> Result<usize, ForwardedError> {
        write_atomic(out, |s| {
            if let Some(ex) = existing.map(trim_ows).filter(|e| !e.is_empty()) {
                ensure!(is_all_vchar_sp(ex), ForwardedError::InvalidSyntax);
                s.try_extend_from_slice(ex)?;
                s.try_extend_from_slice(b", ")?;
            }
            hop.encode(s)?;
            Ok(())
        })
    }

    #[inline]
    fn is_valid_xff_ip(s: &[u8]) -> bool {
        if uri::_fast_canonical_ipv4(s) || is_bare_ipv6(s) { return true; }
        s.first() == Some(&b'[') && s.last() == Some(&b']') && uri::parse_authority_bytes(s).is_ok_and(|a| a.kind() == HostKind::Ipv6 && a.port().is_none())
    }

    impl<'a> Iterator for XForwardedForIter<'a> {
        type Item = Result<&'a [u8], ForwardedError>;
        #[inline]
        fn next(&mut self) -> Option<Self::Item> {
            if self.done { return None; }
            if !self.started {
                self.started = true;
                self.rest = trim_ows(self.rest);
                if self.rest.is_empty() { self.done = true; return Some(Err(ForwardedError::Empty)); }
            }
            let (seg, next) = match self.rest.iter().position(|&b| b == b',') {
                Some(i) => (&self.rest[..i], Some(&self.rest[i + 1..])),
                None => (self.rest, None),
            };
            match next { Some(r) => self.rest = r, None => self.done = true }
            let ip = trim_ows(seg);
            if is_valid_xff_ip(ip) { Some(Ok(ip)) } else { self.done = true; Some(Err(ForwardedError::InvalidNode)) }
        }
    }
    impl core::iter::FusedIterator for XForwardedForIter<'_> {}

    /// Parses an `X-Forwarded-For` header value into a zero-copy iterator of validated IP hops.
    #[inline] pub const fn parse_x_forwarded_for(input: &[u8]) -> XForwardedForIter<'_> { XForwardedForIter { rest: input, started: false, done: false } }

    /// Validates all hops in `X-Forwarded-For` and resolves the client IP right-to-left skipping `trusted_proxies` rightmost hops.
    ///
    /// Returns `Ok(None)` if `trusted_proxies` is greater than or equal to the total number of hops.
    #[inline]
    pub fn resolve_x_forwarded_for_client(input: &[u8], trusted_proxies: usize) -> Result<Option<&[u8]>, ForwardedError> {
        let mut count = 0usize;
        for hop in parse_x_forwarded_for(input) {
            hop?;
            count += 1;
        }
        if trusted_proxies >= count { return Ok(None); }
        let target = count - 1 - trusted_proxies;
        parse_x_forwarded_for(input).nth(target).transpose()
    }

    /// Transactionally formats or appends a validated IP hop onto an optional existing `X-Forwarded-For` value.
    #[inline]
    pub fn append_x_forwarded_for<S: ByteSink + ?Sized>(existing: Option<&[u8]>, ip: &[u8], out: &mut S) -> Result<usize, ForwardedError> {
        let ip = trim_ows(ip);
        ensure!(is_valid_xff_ip(ip), ForwardedError::InvalidNode);
        write_atomic(out, |s| {
            if let Some(ex) = existing.map(trim_ows).filter(|e| !e.is_empty()) {
                ensure!(is_all_vchar_sp(ex), ForwardedError::InvalidSyntax);
                s.try_extend_from_slice(ex)?;
                s.try_extend_from_slice(b", ")?;
            }
            s.try_extend_from_slice(ip)?;
            Ok(())
        })
    }

    /// Parses and validates an `X-Forwarded-Proto` scheme (RFC 3986 scheme syntax).
    #[inline]
    pub fn parse_x_forwarded_proto(input: &[u8]) -> Result<&[u8], ForwardedError> {
        let s = trim_ows(input);
        ensure!(!s.is_empty(), ForwardedError::Empty);
        ensure!(uri::scheme_valid(s), ForwardedError::InvalidProto);
        Ok(s)
    }

    /// Transactionally encodes an `X-Forwarded-Proto` scheme into `out`.
    #[inline]
    pub fn encode_x_forwarded_proto<S: ByteSink + ?Sized>(proto: &[u8], out: &mut S) -> Result<usize, ForwardedError> {
        let p = parse_x_forwarded_proto(proto)?;
        write_atomic(out, |s| Ok(s.try_extend_from_slice(p)?))
    }

    /// Parses and validates an `X-Forwarded-Host` RFC 3986 authority (rejecting empty ports).
    #[inline]
    pub fn parse_x_forwarded_host(input: &[u8]) -> Result<Authority, ForwardedError> {
        let s = trim_ows(input);
        ensure!(!s.is_empty(), ForwardedError::Empty);
        ensure!(s.last() != Some(&b':'), ForwardedError::InvalidHost);
        uri::parse_authority_bytes(s).map_err(|_| ForwardedError::InvalidHost)
    }

    /// Transactionally encodes a validated `X-Forwarded-Host` authority into `out`.
    #[inline]
    pub fn encode_x_forwarded_host<S: ByteSink + ?Sized>(host: &[u8], out: &mut S) -> Result<usize, ForwardedError> {
        let s = trim_ows(host);
        parse_x_forwarded_host(s)?;
        write_atomic(out, |out_s| Ok(out_s.try_extend_from_slice(s)?))
    }

    fn scan_comment(s: &[u8], start: usize) -> Result<usize, ForwardedError> {
        const MAX_DEPTH: usize = 8;
        ensure!(s.get(start) == Some(&b'('), ForwardedError::InvalidVia);
        let (mut i, mut depth) = (start + 1, 1usize);
        while i < s.len() && depth > 0 {
            let b = s[i];
            if b == b'\\' {
                i += 1;
                let &c = s.get(i).ok_or(ForwardedError::InvalidVia)?;
                bail_if!(is_ctl_byte(c), ForwardedError::InvalidVia);
                i += 1;
            } else if b == b'(' {
                depth += 1;
                ensure!(depth <= MAX_DEPTH, ForwardedError::InvalidVia);
                i += 1;
            } else if b == b')' {
                depth -= 1;
                i += 1;
            } else {
                bail_if!(is_ctl_byte(b), ForwardedError::InvalidVia);
                i += 1;
            }
        }
        ensure!(depth == 0, ForwardedError::InvalidVia);
        Ok(i)
    }

    fn split_via_comma(s: &[u8]) -> Result<(&[u8], Option<&[u8]>), ForwardedError> {
        let (mut i, mut depth) = (0usize, 0usize);
        while i < s.len() {
            let b = s[i];
            bail_if!(is_ctl_byte(b), ForwardedError::InvalidVia);
            if depth > 0 {
                if b == b'\\' {
                    i += 1;
                    let &c = s.get(i).ok_or(ForwardedError::InvalidVia)?;
                    bail_if!(is_ctl_byte(c), ForwardedError::InvalidVia);
                } else if b == b'(' {
                    depth += 1;
                    ensure!(depth <= 8, ForwardedError::InvalidVia);
                } else if b == b')' {
                    depth -= 1;
                }
            } else if b == b'(' {
                depth = 1;
            } else if b == b')' {
                return Err(ForwardedError::InvalidVia);
            } else if b == b',' {
                return Ok((&s[..i], Some(&s[i + 1..])));
            }
            i += 1;
        }
        ensure!(depth == 0, ForwardedError::InvalidVia);
        Ok((s, None))
    }

    impl<'a> ViaHop<'a> {
        /// Parses a single RFC 9110 §7.6.3 `Via` hop (`[proto/]version received-by [comment]`).
        pub fn parse(raw: &'a [u8]) -> Result<Self, ForwardedError> {
            let s = trim_ows(raw);
            ensure!(!s.is_empty(), ForwardedError::Empty);
            let mut i = 0usize;
            while i < s.len() && !matches!(s[i], b' ' | b'\t') { i += 1; }
            let proto_part = &s[..i];
            let (protocol_name, protocol_version) = match proto_part.iter().position(|&b| b == b'/') {
                Some(sl) => {
                    let (pn, pv) = (&proto_part[..sl], &proto_part[sl + 1..]);
                    ensure!(is_tchar(pn) && is_tchar(pv), ForwardedError::InvalidVia);
                    (Some(pn), pv)
                }
                None => {
                    ensure!(is_tchar(proto_part), ForwardedError::InvalidVia);
                    (None, proto_part)
                }
            };
            let ws_start = i;
            while i < s.len() && matches!(s[i], b' ' | b'\t') { i += 1; }
            ensure!(i > ws_start && i < s.len(), ForwardedError::InvalidVia);
            let rb_start = i;
            while i < s.len() && !matches!(s[i], b' ' | b'\t') { i += 1; }
            let received_by = &s[rb_start..i];
            ensure!(is_tchar(received_by) || is_valid_host_no_empty_port(received_by), ForwardedError::InvalidVia);
            while i < s.len() && matches!(s[i], b' ' | b'\t') { i += 1; }
            let comment = if i < s.len() {
                let end = scan_comment(s, i)?;
                ensure!(end == s.len(), ForwardedError::InvalidVia);
                Some(&s[i..end])
            } else {
                None
            };
            Ok(Self { protocol_name, protocol_version, received_by, comment })
        }

        /// Transactionally encodes this [`ViaHop`] into `out`.
        #[inline]
        pub fn encode<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, ForwardedError> {
            write_atomic(out, |s| {
                if let Some(pn) = self.protocol_name {
                    ensure!(is_tchar(pn), ForwardedError::InvalidVia);
                    s.try_extend_from_slice(pn)?;
                    s.try_push(b'/')?;
                }
                ensure!(is_tchar(self.protocol_version), ForwardedError::InvalidVia);
                s.try_extend_from_slice(self.protocol_version)?;
                s.try_push(b' ')?;
                ensure!(is_tchar(self.received_by) || is_valid_host_no_empty_port(self.received_by), ForwardedError::InvalidVia);
                s.try_extend_from_slice(self.received_by)?;
                if let Some(c) = self.comment {
                    let end = scan_comment(c, 0)?;
                    ensure!(end == c.len(), ForwardedError::InvalidVia);
                    s.try_push(b' ')?;
                    s.try_extend_from_slice(c)?;
                }
                Ok(())
            })
        }
    }

    impl<'a> Iterator for ViaIter<'a> {
        type Item = Result<ViaHop<'a>, ForwardedError>;
        #[inline]
        fn next(&mut self) -> Option<Self::Item> {
            if self.done { return None; }
            if !self.started {
                self.started = true;
                self.rest = trim_ows(self.rest);
                if self.rest.is_empty() { self.done = true; return Some(Err(ForwardedError::Empty)); }
            }
            match split_via_comma(self.rest) {
                Ok((seg, next)) => {
                    match next { Some(r) => self.rest = r, None => self.done = true }
                    match ViaHop::parse(seg) {
                        Ok(hop) => Some(Ok(hop)),
                        Err(e) => { self.done = true; Some(Err(e)) }
                    }
                }
                Err(e) => { self.done = true; Some(Err(e)) }
            }
        }
    }
    impl core::iter::FusedIterator for ViaIter<'_> {}

    /// Parses an RFC 9110 §7.6.3 `Via` header value into a zero-copy [`ViaIter`].
    #[inline] pub const fn parse_via(input: &[u8]) -> ViaIter<'_> { ViaIter { rest: input, started: false, done: false } }

    /// Transactionally formats or appends a [`ViaHop`] onto an optional existing `Via` value.
    #[inline]
    pub fn append_via<S: ByteSink + ?Sized>(existing: Option<&[u8]>, hop: &ViaHop<'_>, out: &mut S) -> Result<usize, ForwardedError> {
        write_atomic(out, |s| {
            if let Some(ex) = existing.map(trim_ows).filter(|e| !e.is_empty()) {
                ensure!(is_all_vchar_sp(ex), ForwardedError::InvalidVia);
                s.try_extend_from_slice(ex)?;
                s.try_extend_from_slice(b", ")?;
            }
            hop.encode(s)?;
            Ok(())
        })
    }
}
