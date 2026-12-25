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
    _swar, bail_if, compact_items, doc_enum, ensure, eq_ascii_4, impl_error_display, is_ctl_byte, is_tchar, read_le_u64,
    sink::write_atomic,
    skip_ows, split_byte_swar, swar_bad_vchar8, trim_ows,
    uri::{self, Authority},
    write_u64_sink, ByteSink, SinkOverflow, TE_TOKEN_CHARS,
};

/// Maximum number of unknown extension parameters recorded per RFC 7239 `Forwarded` element.
pub const MAX_FORWARDED_EXTENSIONS: usize = 8;

compact_items! {
    doc_enum! { /// Error returned when parsing or formatting `Forwarded`, `X-Forwarded-*`, or `Via` headers.
        #[non_exhaustive] #[derive(Clone, Copy, Debug, PartialEq, Eq)] pub enum ForwardedError {
            Empty => "Forwarding header value was empty."; InvalidSyntax => "Forwarding header violated RFC 7239 / RFC 9110 syntax or contained control bytes.";
            InvalidNode => "RFC 7239 `for`/`by` node identifier or port was invalid."; InvalidHost => "`host` / `X-Forwarded-Host` authority was invalid.";
            InvalidProto => "`proto` / `X-Forwarded-Proto` scheme was invalid."; InvalidVia => "RFC 9110 `Via` hop entry was malformed.";
            TooManyExtensions => "`Forwarded` element exceeded `MAX_FORWARDED_EXTENSIONS`."; Overflow => "Destination [`ByteSink`] overflowed.";
        } }
    /// Validated RFC 7239 §6 `nodename` identifier.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum NodeId<'a> {
        #[doc = "Canonical dotted-quad IPv4 address (e.g. `192.0.2.60`)."] Ipv4(&'a [u8]),
        #[doc = "Unbracketed validated IPv6 address (e.g. `2001:db8::1`)."] Ipv6(&'a [u8]),
        #[doc = "Literal `unknown` identifier."] Unknown,
        #[doc = "Obfuscated `_node` identifier per RFC 7239 §6.3."] Obfuscated(&'a [u8]),
    }
    /// Validated RFC 7239 §6.2 `node-port`.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum NodePort<'a> { #[doc = "Numeric TCP port (`0..=65535`)."] Numeric(u16), #[doc = "Obfuscated `_port` identifier."] Obfuscated(&'a [u8]) }
    /// Validated RFC 7239 `for` / `by` node (`nodename[:port]`).
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct Node<'a> { #[doc = "Node identifier."] pub id: NodeId<'a>, #[doc = "Optional node port."] pub port: Option<NodePort<'a>> }
    /// Zero-copy parsed RFC 7239 `forwarded-element`.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct ForwardedElement<'a> {
        #[doc = "`by` parameter (proxy interface)."] pub by: Option<Node<'a>>,
        #[doc = "`for` parameter (client / upstream node)."] pub for_node: Option<Node<'a>>,
        #[doc = "`host` parameter (validated RFC 3986 authority)."] pub host: Option<&'a [u8]>,
        #[doc = "`proto` parameter (validated RFC 3986 scheme)."] pub proto: Option<&'a [u8]>,
        extensions: [(&'a [u8], &'a [u8]); MAX_FORWARDED_EXTENSIONS], extension_count: usize, raw_ext_mask: u8,
    }
    /// Zero-copy streaming iterator over comma-separated RFC 7239 `Forwarded` elements.
    #[derive(Clone, Debug)] pub struct ForwardedIter<'a> { rest: &'a [u8], started: bool, done: bool }
    /// Zero-copy streaming iterator over comma-separated `X-Forwarded-For` IP hops.
    #[derive(Clone, Debug)] pub struct XForwardedForIter<'a> { rest: &'a [u8], started: bool, done: bool }
    /// Zero-copy parsed RFC 9110 §7.6.3 `Via` hop entry.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct ViaHop<'a> {
        #[doc = "Optional `protocol-name` before `/` (defaults to HTTP when `None`)."] pub protocol_name: Option<&'a [u8]>,
        #[doc = "Required `protocol-version` token (e.g. `1.1`, `2`)."] pub protocol_version: &'a [u8],
        #[doc = "Required `received-by` authority (`host[:port]`) or pseudonym token."] pub received_by: &'a [u8],
        #[doc = "Optional outer `comment` slice (including enclosing `(...)`)."] pub comment: Option<&'a [u8]>,
    }
    /// Zero-copy streaming iterator over comma-separated RFC 9110 `Via` hops.
    #[derive(Clone, Debug)] pub struct ViaIter<'a> { rest: &'a [u8], started: bool, done: bool }
    impl_error_display!(ForwardedError {
        Empty => "empty forwarding header", InvalidSyntax => "invalid forwarding header syntax", InvalidNode => "invalid Forwarded node",
        InvalidHost => "invalid forwarded host", InvalidProto => "invalid forwarded proto", InvalidVia => "invalid Via header",
        TooManyExtensions => "too many Forwarded extension parameters", Overflow => "forwarding sink overflow",
    });
    impl From<SinkOverflow> for ForwardedError { #[inline(always)] fn from(_: SinkOverflow) -> Self { Self::Overflow } }
    #[inline(always)] fn is_obf(s: &[u8]) -> bool { s.len() >= 2 && s[0] == b'_' && s[1..].iter().all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-')) }
    #[inline(always)] fn is_bad_ascii_qbyte(b: u8) -> bool { is_ctl_byte(b) || !b.is_ascii() }
    #[inline] fn is_valid_host_no_empty_port(s: &[u8]) -> bool { !s.is_empty() && s.last() != Some(&b':') && uri::parse_authority_bytes(s).is_ok() }
    fn parse_node_port(p: &[u8]) -> Result<NodePort<'_>, ForwardedError> {
        if let Some(n) = uri::parse_port_u16(p) { Ok(NodePort::Numeric(n)) } else if is_obf(p) { Ok(NodePort::Obfuscated(p)) } else { Err(ForwardedError::InvalidNode) }
    }
    fn parse_node(s: &[u8]) -> Result<Node<'_>, ForwardedError> {
        ensure!(!s.is_empty(), ForwardedError::InvalidNode);
        if s[0] == b'[' {
            let close = s.iter().position(|&b| b == b']').ok_or(ForwardedError::InvalidNode)?;
            let ip = &s[1..close]; ensure!(uri::is_bare_ipv6(ip), ForwardedError::InvalidNode);
            let rest = &s[close + 1..];
            if rest.is_empty() { return Ok(Node { id: NodeId::Ipv6(ip), port: None }); }
            ensure!(rest[0] == b':', ForwardedError::InvalidNode);
            return Ok(Node { id: NodeId::Ipv6(ip), port: Some(parse_node_port(&rest[1..])?) });
        }
        let (head, port) = match s.iter().position(|&b| b == b':') { Some(c) => (&s[..c], Some(parse_node_port(&s[c + 1..])?)), None => (s, None) };
        let id = if head == b"unknown" { NodeId::Unknown } else if is_obf(head) { NodeId::Obfuscated(head) } else if uri::_fast_canonical_ipv4(head) { NodeId::Ipv4(head) } else { return Err(ForwardedError::InvalidNode); };
        Ok(Node { id, port })
    }
    fn scan_quoted(s: &[u8], i: usize) -> Result<(&[u8], usize, bool), ForwardedError> {
        let (mut p, mut escaped) = (i + 1, false);
        while p < s.len() {
            let b = s[p];
            if b == b'\\' { p += 1; let &c = s.get(p).ok_or(ForwardedError::InvalidSyntax)?; bail_if!(is_bad_ascii_qbyte(c), ForwardedError::InvalidSyntax); (escaped, p) = (true, p + 1); }
            else if b == b'"' { return Ok((&s[i + 1..p], p + 1, escaped)); }
            else { bail_if!(is_bad_ascii_qbyte(b), ForwardedError::InvalidSyntax); p += 1; }
        }
        Err(ForwardedError::InvalidSyntax)
    }
    fn parse_forwarded_step<'a>(s: &'a [u8], allow_comma: bool) -> Result<(ForwardedElement<'a>, Option<&'a [u8]>), ForwardedError> {
        let mut i = skip_ows(s, 0);
        if i == s.len() || (allow_comma && s[i] == b',') { return Err(ForwardedError::Empty); }
        let mut el = ForwardedElement::empty();
        loop {
            i = skip_ows(s, i);
            let ks = i;
            while i < s.len() && TE_TOKEN_CHARS[s[i] as usize] { i += 1; }
            ensure!(i > ks && i < s.len() && s[i] == b'=', ForwardedError::InvalidSyntax);
            let key = &s[ks..i]; i += 1; ensure!(i < s.len(), ForwardedError::InvalidSyntax);
            let (val, had_esc) = if s[i] == b'"' { let (inner, next, esc) = scan_quoted(s, i)?; i = next; (inner, esc) }
            else { let vs = i; while i < s.len() && TE_TOKEN_CHARS[s[i] as usize] { i += 1; } ensure!(i > vs, ForwardedError::InvalidSyntax); (&s[vs..i], false) };
            match (key.len(), key[0] | 0x20) {
                (2, b'b') if (key[1] | 0x20) == b'y' => { bail_if!(el.by.is_some() || had_esc, ForwardedError::InvalidSyntax); el.by = Some(parse_node(val)?); }
                (3, b'f') if (key[1] | 0x20) == b'o' && (key[2] | 0x20) == b'r' => { bail_if!(el.for_node.is_some() || had_esc, ForwardedError::InvalidSyntax); el.for_node = Some(parse_node(val)?); }
                (4, b'h') if eq_ascii_4(key, 0, b"host") => { bail_if!(el.host.is_some() || had_esc, ForwardedError::InvalidSyntax); ensure!(is_valid_host_no_empty_port(val), ForwardedError::InvalidHost); el.host = Some(val); }
                (5, b'p') if eq_ascii_4(key, 0, b"prot") && (key[4] | 0x20) == b'o' => { bail_if!(el.proto.is_some() || had_esc, ForwardedError::InvalidSyntax); ensure!(uri::scheme_valid(val), ForwardedError::InvalidProto); el.proto = Some(val); }
                _ => { ensure!(el.extension_count < MAX_FORWARDED_EXTENSIONS, ForwardedError::TooManyExtensions); if had_esc { el.raw_ext_mask |= 1u8 << el.extension_count; } el.extensions[el.extension_count] = (key, val); el.extension_count += 1; }
            }
            i = skip_ows(s, i);
            if i == s.len() { return Ok((el, None)); }
            if allow_comma && s[i] == b',' { return Ok((el, Some(&s[i + 1..]))); }
            ensure!(s[i] == b';', ForwardedError::InvalidSyntax); i += 1; ensure!(i < s.len(), ForwardedError::InvalidSyntax);
        }
    }
    impl<'a> ForwardedElement<'a> {
        /// Creates an empty [`ForwardedElement`] for builder-style construction before encoding.
        #[inline] pub const fn empty() -> Self { Self { by: None, for_node: None, host: None, proto: None, extensions: [(b"", b""); MAX_FORWARDED_EXTENSIONS], extension_count: 0, raw_ext_mask: 0 } }
        /// Returns the slice of parsed extension `(key, value)` pairs.
        #[inline] pub fn extensions(&self) -> &[(&'a [u8], &'a [u8])] { &self.extensions[..self.extension_count] }
        /// Appends an unescaped extension `(key, value)` pair for builder-style construction.
        #[inline] pub fn push_extension(&mut self, key: &'a [u8], value: &'a [u8]) -> Result<(), ForwardedError> {
            ensure!(self.extension_count < MAX_FORWARDED_EXTENSIONS, ForwardedError::TooManyExtensions);
            ensure!(is_tchar(key) && !value.iter().any(|&b| is_bad_ascii_qbyte(b)), ForwardedError::InvalidSyntax);
            self.extensions[self.extension_count] = (key, value);
            self.extension_count += 1;
            Ok(())
        }
        /// Parses a single RFC 7239 `forwarded-element` (semicolon-separated parameters).
        #[inline] pub fn parse(raw: &'a [u8]) -> Result<Self, ForwardedError> { parse_forwarded_step(raw, false).map(|(el, _)| el) }
        /// Transactionally formats this [`ForwardedElement`] into `out`, automatically quoting IPv6/port/host values without double-escaping parsed extensions.
        pub fn encode<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, ForwardedError> {
            write_atomic(out, |s| {
                let mut wrote = false;
                let mut sep = |s: &mut S| -> Result<(), ForwardedError> { if wrote { s.try_push(b';')?; } wrote = true; Ok(()) };
                if let Some(node) = self.by { sep(s)?; s.try_extend_from_slice(b"by=")?; encode_node(node, s)?; }
                if let Some(node) = self.for_node { sep(s)?; s.try_extend_from_slice(b"for=")?; encode_node(node, s)?; }
                if let Some(host) = self.host { ensure!(is_valid_host_no_empty_port(host), ForwardedError::InvalidHost); sep(s)?; s.try_extend_from_slice(b"host=")?; encode_param_val(host, s)?; }
                if let Some(proto) = self.proto { ensure!(uri::scheme_valid(proto), ForwardedError::InvalidProto); sep(s)?; s.try_extend_from_slice(b"proto=")?; s.try_extend_from_slice(proto)?; }
                for (idx, &(k, v)) in self.extensions().iter().enumerate() {
                    ensure!(is_tchar(k) && !v.iter().any(|&b| is_bad_ascii_qbyte(b)), ForwardedError::InvalidSyntax);
                    sep(s)?; s.try_extend_from_slice(k)?; s.try_push(b'=')?;
                    if (self.raw_ext_mask & (1u8 << idx)) != 0 { encode_raw_quoted(v, s)?; } else { encode_param_val(v, s)?; }
                }
                ensure!(wrote, ForwardedError::Empty); Ok(())
            })
        }
    }
    fn encode_raw_quoted<S: ByteSink + ?Sized>(val: &[u8], out: &mut S) -> Result<(), ForwardedError> {
        let mut i = 0usize;
        while i < val.len() {
            let b = val[i];
            bail_if!(is_bad_ascii_qbyte(b), ForwardedError::InvalidSyntax);
            if b == b'\\' { i += 1; bail_if!(is_bad_ascii_qbyte(*val.get(i).ok_or(ForwardedError::InvalidSyntax)?), ForwardedError::InvalidSyntax); }
            else { bail_if!(b == b'"', ForwardedError::InvalidSyntax); }
            i += 1;
        }
        out.try_push(b'"')?; out.try_extend_from_slice(val)?; Ok(out.try_push(b'"')?)
    }
    /// Unescapes a parsed RFC 7239 quoted-string extension value (`quoted-pair`) into `out` without heap allocation.
    pub fn unescape_quoted<S: ByteSink + ?Sized>(raw: &[u8], out: &mut S) -> Result<usize, ForwardedError> {
        write_atomic(out, |s| {
            let mut i = 0usize;
            while i < raw.len() {
                let b = raw[i];
                bail_if!(is_bad_ascii_qbyte(b), ForwardedError::InvalidSyntax);
                if b == b'\\' { i += 1; let &c = raw.get(i).ok_or(ForwardedError::InvalidSyntax)?; bail_if!(is_bad_ascii_qbyte(c), ForwardedError::InvalidSyntax); s.try_push(c)?; }
                else { bail_if!(b == b'"', ForwardedError::InvalidSyntax); s.try_push(b)?; }
                i += 1;
            }
            Ok(())
        })
    }
    fn encode_param_val<S: ByteSink + ?Sized>(val: &[u8], out: &mut S) -> Result<(), ForwardedError> {
        if is_tchar(val) { return Ok(out.try_extend_from_slice(val)?); }
        out.try_push(b'"')?;
        let mut i = 0usize;
        while i < val.len() {
            let start = i;
            while i + 8 <= val.len() {
                let w = read_le_u64(val, i); let m = swar_bad_vchar8(w) | _swar::word_has_mask(w, b'"') | _swar::word_has_mask(w, b'\\');
                if m != 0 { i += (m.trailing_zeros() >> 3) as usize; break; } i += 8;
            }
            while i < val.len() { let b = val[i]; if !(0x20..=0x7e).contains(&b) || b == b'"' || b == b'\\' { break; } i += 1; }
            if i > start { out.try_extend_from_slice(&val[start..i])?; }
            if i == val.len() { break; }
            let b = val[i]; bail_if!(is_bad_ascii_qbyte(b), ForwardedError::InvalidSyntax);
            if b == b'"' || b == b'\\' { out.try_extend_from_slice(&[b'\\', b])?; } else { out.try_push(b)?; }
            i += 1;
        }
        Ok(out.try_push(b'"')?)
    }
    fn encode_node<S: ByteSink + ?Sized>(node: Node<'_>, out: &mut S) -> Result<(), ForwardedError> {
        let needs_quote = matches!(node.id, NodeId::Ipv6(_)) || node.port.is_some();
        if needs_quote { out.try_push(b'"')?; }
        match node.id {
            NodeId::Ipv4(ip) => { ensure!(uri::_fast_canonical_ipv4(ip), ForwardedError::InvalidNode); out.try_extend_from_slice(ip)?; }
            NodeId::Ipv6(ip) => { ensure!(uri::is_bare_ipv6(ip), ForwardedError::InvalidNode); out.try_push(b'[')?; out.try_extend_from_slice(ip)?; out.try_push(b']')?; }
            NodeId::Unknown => { out.try_extend_from_slice(b"unknown")?; }
            NodeId::Obfuscated(id) => { ensure!(is_obf(id), ForwardedError::InvalidNode); out.try_extend_from_slice(id)?; }
        }
        if let Some(p) = node.port {
            out.try_push(b':')?;
            match p { NodePort::Numeric(n) => write_u64_sink(n as u64, out)?, NodePort::Obfuscated(o) => { ensure!(is_obf(o), ForwardedError::InvalidNode); out.try_extend_from_slice(o)?; } }
        }
        if needs_quote { out.try_push(b'"')?; }
        Ok(())
    }
    #[inline(always)] fn iter_step<'a, T>(rest: &mut &'a [u8], started: &mut bool, done: &mut bool, f: impl FnOnce(&'a [u8]) -> Result<(T, Option<&'a [u8]>), ForwardedError>) -> Option<Result<T, ForwardedError>> {
        if *done { return None; }
        if !*started { *started = true; *rest = trim_ows(rest); if rest.is_empty() { *done = true; return Some(Err(ForwardedError::Empty)); } }
        match f(rest) { Ok((v, nx)) => { match nx { Some(r) => *rest = r, None => *done = true } Some(Ok(v)) } Err(e) => { *done = true; Some(Err(e)) } }
    }
    impl<'a> Iterator for ForwardedIter<'a> {
        type Item = Result<ForwardedElement<'a>, ForwardedError>;
        #[inline] fn next(&mut self) -> Option<Self::Item> { iter_step(&mut self.rest, &mut self.started, &mut self.done, |r| parse_forwarded_step(r, true)) }
    }
    impl core::iter::FusedIterator for ForwardedIter<'_> {}
    /// Parses an RFC 7239 `Forwarded` header value into a zero-copy streaming [`ForwardedIter`].
    #[inline] pub const fn parse_forwarded(input: &[u8]) -> ForwardedIter<'_> { ForwardedIter { rest: input, started: false, done: false } }
    /// Transactionally formats or appends a [`ForwardedElement`] hop onto an optional existing `Forwarded` value.
    #[inline] pub fn append_forwarded<S: ByteSink + ?Sized>(existing: Option<&[u8]>, hop: &ForwardedElement<'_>, out: &mut S) -> Result<usize, ForwardedError> {
        write_atomic(out, |s| {
            if let Some(ex) = existing.map(trim_ows).filter(|e| !e.is_empty()) { for el in parse_forwarded(ex) { el?; } s.try_extend_from_slice(ex)?; s.try_extend_from_slice(b", ")?; }
            hop.encode(s)?; Ok(())
        })
    }
    #[inline(always)] fn rsplit_byte_swar(s: &[u8], delim: u8) -> (&[u8], Option<&[u8]>) {
        let mut i = s.len();
        while i >= 8 {
            i -= 8;
            let z = read_le_u64(s, i) ^ (delim as u64 * 0x0101_0101_0101_0101);
            let m = !((z & 0x7F7F_7F7F_7F7F_7F7F).wrapping_add(0x7F7F_7F7F_7F7F_7F7F) | z | 0x7F7F_7F7F_7F7F_7F7F);
            if m != 0 { let p = i + 7 - (m.leading_zeros() >> 3) as usize; return (&s[p + 1..], Some(&s[..p])); }
        }
        while i > 0 { i -= 1; if s[i] == delim { return (&s[i + 1..], Some(&s[..i])); } }
        (s, None)
    }
    #[inline] fn is_valid_xff_ip(s: &[u8]) -> bool {
        if s.len() < 2 { return false; }
        if s[0] == b'[' { return s.len() >= 4 && s[s.len() - 1] == b']' && uri::is_bare_ipv6(&s[1..s.len() - 1]); }
        if s[..s.len().min(5)].contains(&b':') { uri::is_bare_ipv6(s) } else { uri::_fast_canonical_ipv4(s) }
    }
    impl<'a> Iterator for XForwardedForIter<'a> {
        type Item = Result<&'a [u8], ForwardedError>;
        #[inline] fn next(&mut self) -> Option<Self::Item> {
            iter_step(&mut self.rest, &mut self.started, &mut self.done, |r| {
                let (seg, nx) = split_byte_swar(r, b',');
                let ip = trim_ows(seg); ensure!(is_valid_xff_ip(ip), ForwardedError::InvalidNode); Ok((ip, nx))
            })
        }
    }
    impl core::iter::FusedIterator for XForwardedForIter<'_> {}
    /// Parses an `X-Forwarded-For` header value into a zero-copy iterator of validated IP hops.
    #[inline] pub const fn parse_x_forwarded_for(input: &[u8]) -> XForwardedForIter<'_> { XForwardedForIter { rest: input, started: false, done: false } }
    /// Validates all hops in `X-Forwarded-For` and resolves the client IP right-to-left skipping `trusted_proxies` rightmost hops.
    #[inline] pub fn resolve_x_forwarded_for_client(input: &[u8], trusted_proxies: usize) -> Result<Option<&[u8]>, ForwardedError> {
        let mut rem = trim_ows(input); ensure!(!rem.is_empty(), ForwardedError::Empty);
        let (mut idx, mut resolved) = (0usize, None);
        loop {
            let (seg, next_rem) = rsplit_byte_swar(rem, b',');
            let ip = trim_ows(seg); ensure!(is_valid_xff_ip(ip), ForwardedError::InvalidNode);
            if idx == trusted_proxies { resolved = Some(ip); }
            idx += 1;
            match next_rem { Some(r) => rem = r, None => return Ok(resolved) }
        }
    }
    /// Transactionally formats or appends a validated IP hop onto an optional existing `X-Forwarded-For` value.
    #[inline] pub fn append_x_forwarded_for<S: ByteSink + ?Sized>(existing: Option<&[u8]>, ip: &[u8], out: &mut S) -> Result<usize, ForwardedError> {
        let ip = trim_ows(ip); ensure!(is_valid_xff_ip(ip), ForwardedError::InvalidNode);
        write_atomic(out, |s| {
            if let Some(ex) = existing.map(trim_ows).filter(|e| !e.is_empty()) { for prev in parse_x_forwarded_for(ex) { prev?; } s.try_extend_from_slice(ex)?; s.try_extend_from_slice(b", ")?; }
            Ok(s.try_extend_from_slice(ip)?)
        })
    }
    /// Parses and validates an `X-Forwarded-Proto` scheme (RFC 3986 scheme syntax).
    #[inline] pub fn parse_x_forwarded_proto(input: &[u8]) -> Result<&[u8], ForwardedError> { let s = trim_ows(input); ensure!(!s.is_empty(), ForwardedError::Empty); ensure!(uri::scheme_valid(s), ForwardedError::InvalidProto); Ok(s) }
    /// Transactionally encodes an `X-Forwarded-Proto` scheme into `out`.
    #[inline] pub fn encode_x_forwarded_proto<S: ByteSink + ?Sized>(proto: &[u8], out: &mut S) -> Result<usize, ForwardedError> { let p = parse_x_forwarded_proto(proto)?; write_atomic(out, |s| Ok(s.try_extend_from_slice(p)?)) }
    /// Parses and validates an `X-Forwarded-Host` RFC 3986 authority (rejecting empty ports).
    #[inline] pub fn parse_x_forwarded_host(input: &[u8]) -> Result<Authority, ForwardedError> {
        let s = trim_ows(input); ensure!(!s.is_empty(), ForwardedError::Empty); ensure!(s.last() != Some(&b':'), ForwardedError::InvalidHost);
        uri::parse_authority_bytes(s).map_err(|_| ForwardedError::InvalidHost)
    }
    /// Transactionally encodes a validated `X-Forwarded-Host` authority into `out`.
    #[inline] pub fn encode_x_forwarded_host<S: ByteSink + ?Sized>(host: &[u8], out: &mut S) -> Result<usize, ForwardedError> { let s = trim_ows(host); parse_x_forwarded_host(s)?; write_atomic(out, |o| Ok(o.try_extend_from_slice(s)?)) }
    fn scan_comment(s: &[u8], start: usize) -> Result<usize, ForwardedError> {
        ensure!(s.get(start) == Some(&b'('), ForwardedError::InvalidVia);
        let (mut i, mut depth) = (start + 1, 1usize);
        while i < s.len() && depth > 0 {
            let b = s[i];
            if b == b'\\' { i += 1; bail_if!(is_bad_ascii_qbyte(*s.get(i).ok_or(ForwardedError::InvalidVia)?), ForwardedError::InvalidVia); }
            else if b == b'(' { depth += 1; ensure!(depth <= 8, ForwardedError::InvalidVia); }
            else if b == b')' { depth -= 1; }
            else { bail_if!(is_bad_ascii_qbyte(b), ForwardedError::InvalidVia); }
            i += 1;
        }
        ensure!(depth == 0, ForwardedError::InvalidVia); Ok(i)
    }
    fn parse_via_step<'a>(s: &'a [u8], allow_comma: bool) -> Result<(ViaHop<'a>, Option<&'a [u8]>), ForwardedError> {
        let mut i = skip_ows(s, 0);
        if i == s.len() || (allow_comma && s[i] == b',') { return Err(ForwardedError::Empty); }
        let p_start = i;
        while i < s.len() && TE_TOKEN_CHARS[s[i] as usize] { i += 1; }
        ensure!(i > p_start, ForwardedError::InvalidVia);
        let (protocol_name, protocol_version) = if i < s.len() && s[i] == b'/' {
            let pn = &s[p_start..i]; i += 1; let pv_start = i;
            while i < s.len() && TE_TOKEN_CHARS[s[i] as usize] { i += 1; }
            ensure!(i > pv_start, ForwardedError::InvalidVia); (Some(pn), &s[pv_start..i])
        } else { (None, &s[p_start..i]) };
        let ws_start = i; i = skip_ows(s, i); ensure!(i > ws_start && i < s.len(), ForwardedError::InvalidVia);
        let (rb_start, mut all_tchar) = (i, true);
        while i < s.len() {
            let b = s[i];
            if matches!(b, b' ' | b'\t') || (allow_comma && b == b',') { break; }
            all_tchar &= TE_TOKEN_CHARS[b as usize];
            i += 1;
        }
        let received_by = &s[rb_start..i];
        ensure!(!received_by.is_empty() && (all_tchar || is_valid_host_no_empty_port(received_by)), ForwardedError::InvalidVia);
        i = skip_ows(s, i);
        let comment = if i < s.len() && !(allow_comma && s[i] == b',') { let end = scan_comment(s, i)?; let c = Some(&s[i..end]); i = skip_ows(s, end); c } else { None };
        if i == s.len() { return Ok((ViaHop { protocol_name, protocol_version, received_by, comment }, None)); }
        if allow_comma && s[i] == b',' { return Ok((ViaHop { protocol_name, protocol_version, received_by, comment }, Some(&s[i + 1..]))); }
        Err(ForwardedError::InvalidVia)
    }
    impl<'a> ViaHop<'a> {
        /// Parses a single RFC 9110 §7.6.3 `Via` hop (`[proto/]version received-by [comment]`).
        #[inline] pub fn parse(raw: &'a [u8]) -> Result<Self, ForwardedError> { parse_via_step(raw, false).map(|(hop, _)| hop) }
        /// Transactionally encodes this [`ViaHop`] into `out`.
        #[inline] pub fn encode<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, ForwardedError> {
            write_atomic(out, |s| {
                if let Some(pn) = self.protocol_name { ensure!(is_tchar(pn), ForwardedError::InvalidVia); s.try_extend_from_slice(pn)?; s.try_push(b'/')?; }
                ensure!(is_tchar(self.protocol_version), ForwardedError::InvalidVia);
                s.try_extend_from_slice(self.protocol_version)?; s.try_push(b' ')?;
                ensure!(is_tchar(self.received_by) || is_valid_host_no_empty_port(self.received_by), ForwardedError::InvalidVia);
                s.try_extend_from_slice(self.received_by)?;
                if let Some(c) = self.comment { ensure!(scan_comment(c, 0)? == c.len(), ForwardedError::InvalidVia); s.try_push(b' ')?; s.try_extend_from_slice(c)?; }
                Ok(())
            })
        }
    }
    impl<'a> Iterator for ViaIter<'a> {
        type Item = Result<ViaHop<'a>, ForwardedError>;
        #[inline] fn next(&mut self) -> Option<Self::Item> { iter_step(&mut self.rest, &mut self.started, &mut self.done, |r| parse_via_step(r, true)) }
    }
    impl core::iter::FusedIterator for ViaIter<'_> {}
    /// Parses an RFC 9110 §7.6.3 `Via` header value into a zero-copy [`ViaIter`].
    #[inline] pub const fn parse_via(input: &[u8]) -> ViaIter<'_> { ViaIter { rest: input, started: false, done: false } }
    /// Transactionally formats or appends a [`ViaHop`] onto an optional existing `Via` value.
    #[inline] pub fn append_via<S: ByteSink + ?Sized>(existing: Option<&[u8]>, hop: &ViaHop<'_>, out: &mut S) -> Result<usize, ForwardedError> {
        write_atomic(out, |s| {
            if let Some(ex) = existing.map(trim_ows).filter(|e| !e.is_empty()) { for prev in parse_via(ex) { prev?; } s.try_extend_from_slice(ex)?; s.try_extend_from_slice(b", ")?; }
            hop.encode(s)?; Ok(())
        })
    }
}
