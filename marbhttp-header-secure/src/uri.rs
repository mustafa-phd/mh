//! Zero-copy, allocation-free RFC 9112 §3.2 request-target and RFC 3986 authority parser.
//!
//! ```
//! use marbhttp_header_secure::uri::{parse_authority_bytes, parse_target_bytes, HostKind, TargetForm};
//! let t = parse_target_bytes(b"/items/42?sort=asc&limit=10").unwrap();
//! assert_eq!((t.form(), t.path_slice(b"/items/42?sort=asc&limit=10"), t.query_slice(b"/items/42?sort=asc&limit=10")), (TargetForm::Origin, Some(b"/items/42".as_slice()), Some(b"sort=asc&limit=10".as_slice())));
//! let a = parse_authority_bytes(b"[::1]:8443").unwrap();
//! assert_eq!((a.kind(), a.host_slice(b"[::1]:8443"), a.host_unbracketed(b"[::1]:8443"), a.port()), (HostKind::Ipv6, b"[::1]".as_slice(), b"::1".as_slice(), Some(8443)));
//! ```

use crate::headers::{_swar, scan_ge16_pos, span_bytes, swar_out4, swar_out8, SecureError, Span, HEX_LUT, PCHAR_LUT};
use crate::host::{byte_mask_16, classify_host_no_port, parse_host_parts, parse_ipv6_authority, parse_port_opt};
use crate::{compact_items, doc_enum, doc_struct, ensure};

compact_items! {
    macro_rules! le { ($t:ty, $s:expr, $o:expr) => { <$t>::from_le_bytes($s[$o..$o + core::mem::size_of::<$t>()].try_into().unwrap()) }; }
    macro_rules! c16 { ($s:expr, $o:expr) => { <&_ as TryInto<&[u8; 16]>>::try_into(&$s[$o..$o + 16]).unwrap() }; }
    macro_rules! m16 { ($i:ident => $e:expr) => {{ let mut r = [0u8; 16]; for $i in 0..16 { r[$i] = $e; } r }}; }
    #[inline(always)] pub(crate) const fn swar_bad_path_fast8(w: u64) -> u64 { (w | (swar_out8(w | _swar::LOWER, b'a', b'z') & swar_out8(w, b'-', b'9'))) & 0x8080_8080_8080_8080 }
    #[inline(always)] pub(crate) const fn swar_bad_path_fast4(w: u32) -> u32 { (w | (swar_out4(w | 0x2020_2020, b'a', b'z') & swar_out4(w, b'-', b'9'))) & 0x8080_8080 }
    #[inline(always)] pub(crate) fn bad_pchar(c: &[u8; 16]) -> [u8; 16] {
        m16!(i => {
            let b = c[i];
            (b | 0x20).wrapping_sub(b'a').saturating_sub(25)
                .min(b.wrapping_sub(0x26).saturating_sub(25) | 1u8.saturating_sub((b | 2) ^ b'>'))
                .min(b ^ b'_').min(b ^ b'@').min(b ^ b'~')
        })
    }
    #[inline(always)] fn hex2_ok(s: &[u8], i: usize) -> bool { s.get(i + 1..i + 3).is_some_and(|x| (HEX_LUT[x[0] as usize] | HEX_LUT[x[1] as usize]) != 0xFF) }

    #[inline(always)] fn pchar_step(pq: &[u8], i: usize, br: bool) -> usize {
        match PCHAR_LUT[pq[i] as usize] {
            1 => 1,
            2 if br => 1,
            3 if hex2_ok(pq, i) => 3,
            _ => 0,
        }
    }
    #[cold] #[inline(never)] fn pchar_scalar_scan<const FIND_Q: bool>(pq: &[u8], br: bool, mut q: Option<usize>, base: usize) -> Option<Option<usize>> {
        let mut i = 0;
        while i < pq.len() {
            let s = pchar_step(pq, i, br);
            if s == 0 { return None; }
            if FIND_Q && q.is_none() && pq[i] == b'?' { q = Some(base + i); }
            i += s;
        }
        Some(q)
    }
    #[cold] #[inline(never)] fn pchar_hybrid_scan<const FIND_Q: bool>(pq: &[u8], mut i: usize, br: bool, mut q: Option<usize>) -> Option<Option<usize>> {
        let len = pq.len();
        while len - i >= 16 {
            let c = c16!(pq, i);
            let bits = u128::from_le_bytes(bad_pchar(c));
            if bits == 0 {
                if FIND_Q && q.is_none() {
                    let qm = byte_mask_16(c, b'?');
                    if qm != 0 { q = Some(i + qm.trailing_zeros() as usize); }
                }
                i += 16;
                continue;
            }
            let adv = (bits.trailing_zeros() >> 3) as usize;
            if FIND_Q && q.is_none() && adv > 0 {
                let qm = byte_mask_16(c, b'?') & ((1u16 << adv) - 1);
                if qm != 0 { q = Some(i + qm.trailing_zeros() as usize); }
            }
            i += adv;
            let s = pchar_step(pq, i, br);
            if s == 0 { return None; }
            if FIND_Q && q.is_none() && pq[i] == b'?' { q = Some(i); }
            i += s;
        }
        if i >= len { Some(q) } else { pchar_scalar_scan::<FIND_Q>(&pq[i..], br, q, i) }
    }
    #[inline(never)] fn pchar_long_scan<const FIND_Q: bool>(pq: &[u8], br: bool) -> Option<Option<usize>> {
        if !FIND_Q {
            let pos = scan_ge16_pos(pq, bad_pchar);
            return if pos == pq.len() { Some(None) } else { pchar_hybrid_scan::<false>(pq, pos, br, None) };
        }
        let (len, mut i, mut q) = (pq.len(), 0usize, None);
        while i + 16 <= len {
            let c = c16!(pq, i);
            if u128::from_ne_bytes(bad_pchar(c)) != 0 { return pchar_hybrid_scan::<true>(pq, i, br, q); }
            if q.is_none() {
                let qm = byte_mask_16(c, b'?');
                if qm != 0 { q = Some(i + qm.trailing_zeros() as usize); }
            }
            i += 16;
        }
        if i < len {
            let tail = len - 16;
            let c = c16!(pq, tail);
            if u128::from_ne_bytes(bad_pchar(c)) != 0 { return pchar_hybrid_scan::<true>(pq, i, br, q); }
            if q.is_none() {
                let qm = byte_mask_16(c, b'?') >> (i - tail);
                if qm != 0 { q = Some(i + qm.trailing_zeros() as usize); }
            }
        }
        Some(q)
    }
    /// Fast SWAR check for query-free ASCII path bytes (`a-zA-Z`, `'-'..='9'`), guaranteeing no `'?'`.
    #[inline(always)] fn pchar_fast_no_query(buf: &[u8], off: usize, len: usize) -> bool {
        if len <= 8 {
            if buf.len() - off >= 8 {
                let mask = u64::MAX >> (64 - 8 * len);
                return (swar_bad_path_fast8(le!(u64, buf, off) & mask) & mask) == 0;
            }
            if len >= 4 {
                return (swar_bad_path_fast4(le!(u32, buf, off)) | swar_bad_path_fast4(le!(u32, buf, off + len - 4))) == 0;
            }
        } else if len <= 16 {
            return (swar_bad_path_fast8(le!(u64, buf, off)) | swar_bad_path_fast8(le!(u64, buf, off + len - 8))) == 0;
        }
        false
    }
    #[inline(always)] fn pchar_17_to_32_ok(buf: &[u8], off: usize, len: usize) -> bool {
        let (a, b) = (bad_pchar(c16!(buf, off)), bad_pchar(c16!(buf, off + len - 16)));
        (u128::from_ne_bytes(a) | u128::from_ne_bytes(b)) == 0
    }
    #[inline(always)] fn bad_path_fast_32(c: &[u8; 32]) -> [u8; 32] {
        let mut r = [0u8; 32];
        for i in 0..32 {
            let b = c[i];
            r[i] = (b | 0x20).wrapping_sub(b'a').saturating_sub(25).min(b.wrapping_sub(b'-').saturating_sub(12));
        }
        r
    }
    #[inline(always)] fn pchar_33_to_64_fast_ok(buf: &[u8], off: usize, len: usize) -> bool {
        let a = bad_path_fast_32(buf[off..off + 32].try_into().unwrap());
        let b = bad_path_fast_32(buf[off + len - 32..off + len].try_into().unwrap());
        let mut or = [0u8; 32];
        for i in 0..32 { or[i] = a[i] | b[i]; }
        (u128::from_ne_bytes(or[..16].try_into().unwrap()) | u128::from_ne_bytes(or[16..].try_into().unwrap())) == 0
    }
    #[inline(always)] fn pchar_in_buf(buf: &[u8], off: usize, len: usize, br: bool) -> bool {
        if len == 0 || pchar_fast_no_query(buf, off, len) { return true; }
        if (17..=32).contains(&len) && pchar_17_to_32_ok(buf, off, len) { return true; }
        if (33..=64).contains(&len) && pchar_33_to_64_fast_ok(buf, off, len) { return true; }
        let pq = &buf[off..off + len];
        if len < 16 { pchar_scalar_scan::<false>(pq, br, None, 0).is_some() } else { pchar_long_scan::<false>(pq, br).is_some() }
    }
    #[inline] pub(crate) fn pchar_valid(pq: &[u8], br: bool) -> bool {
        let l = pq.len();
        if l >= 16 { return pchar_long_scan::<false>(pq, br).is_some(); }
        if pchar_fast_no_query(pq, 0, l) { return true; }
        if l < 4 && pq.iter().all(|&b| PCHAR_LUT[b as usize] == 1) { return true; }
        pchar_scalar_scan::<false>(pq, br, None, 0).is_some()
    }
    #[inline(always)] pub(crate) fn scheme_valid(s: &[u8]) -> bool {
        s == b"https" || s == b"http" || (s.first().is_some_and(u8::is_ascii_alphabetic) && s.iter().all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.')))
    }
    #[inline(always)] fn find_port_colon(h: &[u8]) -> Option<usize> {
        if h.first() == Some(&b'[') {
            h.iter().position(|&b| b == b']').and_then(|c| (h.get(c + 1) == Some(&b':')).then_some(c + 1))
        } else {
            h.iter().position(|&b| b == b':')
        }
    }
    fn split_auth_port(h: &[u8]) -> (&[u8], Option<u16>) {
        match find_port_colon(h) {
            Some(c) if c > 0 => (&h[..c], parse_port_opt(&h[c + 1..]).flatten()),
            _ => (h, None),
        }
    }
    fn authority_matches(a: &[u8], b: &[u8], sch: &[u8]) -> bool {
        let def = if sch.eq_ignore_ascii_case(b"http") { Some(80) } else if sch.eq_ignore_ascii_case(b"https") { Some(443) } else { None };
        let ((ha, pa), (hb, pb)) = (split_auth_port(a), split_auth_port(b));
        ha.eq_ignore_ascii_case(hb) && pa.filter(|&p| Some(p) != def) == pb.filter(|&p| Some(p) != def)
    }
    #[inline(always)] fn make_pq(base_off: u32, len: usize, q: Option<usize>) -> PathAndQuery {
        match q {
            Some(q) => PathAndQuery { path: Span { off: base_off, len: q as u32 }, query: Some(Span { off: base_off + q as u32 + 1, len: (len - q - 1) as u32 }) },
            None => PathAndQuery { path: Span { off: base_off, len: len as u32 }, query: None },
        }
    }
    #[inline(always)] fn parse_pq_inner(buf: &[u8], off: usize, len: usize, base_off: u32, br: bool) -> Result<PathAndQuery, SecureError> {
        if len <= 16 && pchar_fast_no_query(buf, off, len) {
            return Ok(make_pq(base_off, len, None));
        }
        if (17..=32).contains(&len) {
            let (c0, c1) = (c16!(buf, off), c16!(buf, off + len - 16));
            if (u128::from_ne_bytes(bad_pchar(c0)) | u128::from_ne_bytes(bad_pchar(c1))) == 0 {
                let (q0, q1) = (byte_mask_16(c0, b'?'), byte_mask_16(c1, b'?'));
                let q = if q0 != 0 { Some(q0.trailing_zeros() as usize) } else if q1 != 0 { Some(len - 16 + q1.trailing_zeros() as usize) } else { None };
                return Ok(make_pq(base_off, len, q));
            }
        } else if (33..=64).contains(&len) && pchar_33_to_64_fast_ok(buf, off, len) {
            return Ok(make_pq(base_off, len, None));
        }
        let ps = &buf[off..off + len];
        let q = if len < 16 { pchar_scalar_scan::<true>(ps, br, None, 0) } else { pchar_long_scan::<true>(ps, br) }.ok_or(SecureError::MalformedRequestTarget)?;
        Ok(make_pq(base_off, len, q))
    }
    #[inline(always)] pub(crate) fn origin_target_valid(buf: &[u8], off: usize, len: usize, br: bool) -> bool {
        len == 1 || (buf[off + 1] != b'/' && pchar_in_buf(buf, off, len, br))
    }
    #[inline(always)] fn find_auth_end_swar(s: &[u8]) -> usize {
        let mut i = 0usize;
        while i + 8 <= s.len() {
            let w = le!(u64, s, i);
            let m = _swar::word_has_mask(w, b'/') | _swar::word_has_mask(w, b'?');
            if m != 0 { return i + (m.trailing_zeros() >> 3) as usize; }
            i += 8;
        }
        while i < s.len() {
            if s[i] == b'/' || s[i] == b'?' { return i; }
            i += 1;
        }
        s.len()
    }
    #[inline(always)] fn parse_abs_after_scheme(ps: &[u8], ss: usize, base_off: u32, br: bool) -> Result<(ParsedTarget, usize, usize), SecureError> {
        let bad = SecureError::MalformedRequestTarget;
        let a_start = ss + 3;
        let a_end = a_start + find_auth_end_swar(&ps[a_start..]);
        let (host_len, port, kind) = parse_host_parts(&ps[a_start..a_end]).ok_or(bad)?;
        let pq = if a_end == ps.len() { None } else { Some(parse_pq_inner(ps, a_end, ps.len() - a_end, base_off + a_end as u32, br)?) };
        Ok((
            ParsedTarget {
                form: TargetForm::Absolute,
                scheme: Some(Span { off: base_off, len: ss as u32 }),
                authority: Some(Authority { host: Span { off: base_off + a_start as u32, len: host_len as u32 }, port, kind }),
                path_and_query: pq,
            },
            a_start,
            a_end,
        ))
    }
    #[cold] #[inline(never)] fn parse_authority_split(ps: &[u8], col: usize, base_off: u32) -> Result<(ParsedTarget, usize, usize), SecureError> {
        let bad = SecureError::MalformedRequestTarget;
        let (hp, pp) = (&ps[..col], &ps[col + 1..]);
        let port = parse_port_opt(pp).flatten().ok_or(bad)?;
        let kind = classify_host_no_port(hp).ok_or(bad)?;
        Ok((
            ParsedTarget {
                form: TargetForm::Authority,
                scheme: None,
                authority: Some(Authority { host: Span { off: base_off, len: col as u32 }, port: Some(port), kind }),
                path_and_query: None,
            },
            0,
            ps.len(),
        ))
    }
    #[cold] #[inline(never)] fn parse_target_other(ps: &[u8], base_off: u32, br: bool) -> Result<(ParsedTarget, usize, usize), SecureError> {
        let bad = SecureError::MalformedRequestTarget;
        if ps == b"*" {
            return Ok((ParsedTarget { form: TargetForm::Asterisk, scheme: None, authority: None, path_and_query: None }, 0, 0));
        }
        if ps[0] == b'[' {
            let (host_len, port, kind) = parse_ipv6_authority(ps).ok_or(bad)?;
            ensure!(port.is_some(), bad);
            return Ok((ParsedTarget { form: TargetForm::Authority, scheme: None, authority: Some(Authority { host: Span { off: base_off, len: host_len as u32 }, port, kind }), path_and_query: None }, 0, ps.len()));
        }
        let col = ps.iter().position(|&b| b == b':').ok_or(bad)?;
        if ps.get(col..col + 3) != Some(b"://") {
            return parse_authority_split(ps, col, base_off);
        }
        ensure!(scheme_valid(&ps[..col]), bad);
        parse_abs_after_scheme(ps, col, base_off, br)
    }
    #[inline(always)] fn parse_target_non_origin(ps: &[u8], base_off: u32, br: bool) -> Result<(ParsedTarget, usize, usize), SecureError> {
        if ps.len() >= 8 && le!(u64, ps, 0) == u64::from_le_bytes(*b"https://") {
            return parse_abs_after_scheme(ps, 5, base_off, br);
        }
        if ps.len() >= 7 && le!(u32, ps, 0) == u32::from_le_bytes(*b"http") && &ps[4..7] == b"://" {
            return parse_abs_after_scheme(ps, 4, base_off, br);
        }
        parse_target_other(ps, base_off, br)
    }
    #[inline(always)] pub(crate) fn validate_target(buf: &[u8], m: &[u8], p: Span, hs: Option<Span>, max_t: usize, br: bool) -> Result<(), SecureError> {
        let ps = span_bytes(buf, p)?;
        ensure!(!ps.is_empty(), SecureError::MalformedRequestTarget);
        ensure!(ps.len() <= max_t, SecureError::TargetTooLarge);
        if ps[0] != b'/' { return validate_target_non_origin(buf, m, ps, hs, br); }
        ensure!(m != b"CONNECT" && origin_target_valid(buf, p.off as usize, ps.len(), br), SecureError::MalformedRequestTarget);
        Ok(())
    }
    #[cold] #[inline(never)] pub(crate) fn validate_target_non_origin(buf: &[u8], m: &[u8], ps: &[u8], hs: Option<Span>, br: bool) -> Result<(), SecureError> {
        let bad = SecureError::MalformedRequestTarget;
        let (parsed, a_start, a_end) = parse_target_non_origin(ps, 0, br)?;
        match parsed.form {
            TargetForm::Asterisk => ensure!(m == b"OPTIONS", bad),
            TargetForm::Absolute => {
                ensure!(m != b"CONNECT", bad);
                if let Some(h) = hs {
                    let sch = parsed.scheme.map_or(b"".as_slice(), |s| s.as_slice(ps));
                    ensure!(authority_matches(&ps[a_start..a_end], span_bytes(buf, h)?, sch), SecureError::HostAuthorityMismatch);
                }
            }
            TargetForm::Authority => {
                ensure!(m == b"CONNECT", bad);
                if let Some(h) = hs { ensure!(ps.eq_ignore_ascii_case(span_bytes(buf, h)?), SecureError::HostAuthorityMismatch); }
            }
            TargetForm::Origin => {}
        }
        Ok(())
    }

    doc_enum! {
        /// RFC 9112 §3.2 HTTP/1.1 request-target syntax form.
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub enum TargetForm {
            Origin => "Origin-form request-target (e.g. `/path?query`).";
            Absolute => "Absolute-form request-target (e.g. `http://example.com:8080/path?query`).";
            Authority => "Authority-form request-target for `CONNECT` (e.g. `example.com:443`).";
            Asterisk => "Asterisk-form request-target for `OPTIONS` (`*`).";
        }
    }
    doc_enum! {
        /// Classification of an RFC 3986 authority host component.
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub enum HostKind {
            Ipv6 => "Bracketed IPv6 literal (e.g. `[::1]`).";
            Ipv4 => "Canonical dotted-quad IPv4 address (e.g. `127.0.0.1`).";
            RegName => "Registered domain name or percent-encoded reg-name (e.g. `example.com`).";
        }
    }
    doc_struct! {
        /// Zero-copy parsed RFC 3986 authority (`host[:port]`).
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub struct Authority {
            host: Span => "Span of the host component (includes `[` and `]` for [`HostKind::Ipv6`]).";
            port: Option<u16> => "Optional parsed 16-bit TCP port (`None` when absent or empty `host:`).";
            kind: HostKind => "Syntax classification of `host`.";
        }
    }
    impl Authority {
        /// Returns the host byte slice from `buf` (includes brackets for IPv6 literals).
        #[inline] pub fn host_slice<'a>(&self, buf: &'a [u8]) -> &'a [u8] { self.host.as_slice(buf) }
        /// Returns the host byte slice with surrounding `[` and `]` stripped for [`HostKind::Ipv6`].
        #[inline] pub fn host_unbracketed<'a>(&self, buf: &'a [u8]) -> &'a [u8] { let s = self.host.as_slice(buf); if matches!(self.kind, HostKind::Ipv6) && s.len() >= 2 { &s[1..s.len() - 1] } else { s } }
        /// Returns the parsed 16-bit port number, if present.
        #[inline] pub const fn port(&self) -> Option<u16> { self.port }
        /// Returns the [`HostKind`] classification of this authority.
        #[inline] pub const fn kind(&self) -> HostKind { self.kind }
    }
    doc_struct! {
        /// Zero-copy split of a validated path and optional query string (excluding `?`).
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub struct PathAndQuery {
            path: Span => "Span of the path component before `?` (or the entire slice when no `?` is present).";
            query: Option<Span> => "Span of the query component after `?`, if `?` was present.";
        }
    }
    impl PathAndQuery {
        /// Returns the path byte slice from `buf`.
        #[inline] pub fn path_slice<'a>(&self, buf: &'a [u8]) -> &'a [u8] { self.path.as_slice(buf) }
        /// Returns the raw query byte slice (without leading `?`) from `buf`, if present.
        #[inline] pub fn query_slice<'a>(&self, buf: &'a [u8]) -> Option<&'a [u8]> { self.query.map(|q| q.as_slice(buf)) }
        /// Returns a zero-allocation iterator over `(key, value)` byte slice pairs in the query string.
        #[inline] pub fn query_pairs<'a>(&self, buf: &'a [u8]) -> QueryIter<'a> { QueryIter::new(self.query_slice(buf).unwrap_or(b"")) }
    }
    doc_struct! {
        /// Zero-copy parsed RFC 9112 §3.2 HTTP/1.1 request-target.
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub struct ParsedTarget {
            form: TargetForm => "Classified RFC 9112 request-target form.";
            scheme: Option<Span> => "Scheme span for [`TargetForm::Absolute`] (e.g. `http` or `https`).";
            authority: Option<Authority> => "Authority component for [`TargetForm::Absolute`] and [`TargetForm::Authority`].";
            path_and_query: Option<PathAndQuery> => "Path and optional query component for [`TargetForm::Origin`] and [`TargetForm::Absolute`].";
        }
    }
    impl ParsedTarget {
        /// Returns the classified [`TargetForm`].
        #[inline] pub const fn form(&self) -> TargetForm { self.form }
        /// Returns the scheme byte slice from `buf` for [`TargetForm::Absolute`].
        #[inline] pub fn scheme_slice<'a>(&self, buf: &'a [u8]) -> Option<&'a [u8]> { self.scheme.map(|s| s.as_slice(buf)) }
        /// Returns the parsed [`Authority`], if present.
        #[inline] pub const fn authority(&self) -> Option<Authority> { self.authority }
        /// Returns the host byte slice from `buf`, if an authority is present.
        #[inline] pub fn host_slice<'a>(&self, buf: &'a [u8]) -> Option<&'a [u8]> { self.authority.map(|a| a.host_slice(buf)) }
        /// Returns the parsed port number, if an authority with a port is present.
        #[inline] pub const fn port(&self) -> Option<u16> { match self.authority { Some(a) => a.port, None => None } }
        /// Returns the [`PathAndQuery`] view, if present.
        #[inline] pub const fn path_and_query(&self) -> Option<PathAndQuery> { self.path_and_query }
        /// Returns the path byte slice from `buf`, if a path component is present.
        #[inline] pub fn path_slice<'a>(&self, buf: &'a [u8]) -> Option<&'a [u8]> { self.path_and_query.map(|pq| pq.path_slice(buf)) }
        /// Returns the raw query byte slice (without leading `?`) from `buf`, if present.
        #[inline] pub fn query_slice<'a>(&self, buf: &'a [u8]) -> Option<&'a [u8]> { self.path_and_query.and_then(|pq| pq.query_slice(buf)) }
        /// Returns a zero-allocation iterator over `(key, value)` byte slice pairs in the query string.
        #[inline] pub fn query_pairs<'a>(&self, buf: &'a [u8]) -> QueryIter<'a> { QueryIter::new(self.query_slice(buf).unwrap_or(b"")) }
    }
    /// Zero-allocation iterator yielding raw `(key, value)` byte slice pairs from an `&`-delimited query string.
    ///
    /// Skips empty segments caused by leading, trailing, or consecutive `&` delimiters.
    /// Pairs without `=` yield `(pair, b"")`; pairs starting with `=` yield `(b"", value)`.
    #[derive(Clone, Debug)] pub struct QueryIter<'a> { rest: &'a [u8] }
    impl<'a> QueryIter<'a> {
        /// Creates a [`QueryIter`] over a raw query byte slice (without leading `?`).
        #[inline] pub const fn new(query: &'a [u8]) -> Self { Self { rest: query } }
    }
    impl<'a> Iterator for QueryIter<'a> {
        type Item = (&'a [u8], &'a [u8]);
        #[inline] fn next(&mut self) -> Option<Self::Item> {
            while !self.rest.is_empty() {
                let (seg, next) = match self.rest.iter().position(|&b| b == b'&') { Some(i) => (&self.rest[..i], &self.rest[i + 1..]), None => (self.rest, b"".as_slice()) };
                self.rest = next;
                if !seg.is_empty() { return Some(match seg.iter().position(|&b| b == b'=') { Some(eq) => (&seg[..eq], &seg[eq + 1..]), None => (seg, b"".as_slice()) }); }
            }
            None
        }
    }
    impl core::iter::FusedIterator for QueryIter<'_> {}
    /// Parses and validates an RFC 3986 §3.2.3 authority (`Host` header or URI authority) at `span` in `buf` (empty port `host:` yields `port: None`; `CONNECT` authority-form targets reject empty ports).
    #[inline] pub fn parse_authority(buf: &[u8], span: Span) -> Result<Authority, SecureError> {
        let (host_len, port, kind) = parse_host_parts(span_bytes(buf, span)?).ok_or(SecureError::MalformedHost)?;
        Ok(Authority { host: Span { off: span.off, len: host_len as u32 }, port, kind })
    }
    /// Convenience wrapper around [`parse_authority`] for a standalone byte slice (`off = 0`).
    #[inline] pub fn parse_authority_bytes(bytes: &[u8]) -> Result<Authority, SecureError> { parse_authority(bytes, Span { off: 0, len: u32::try_from(bytes.len()).map_err(|_| SecureError::MalformedHost)? }) }
    /// Parses and validates an RFC 9112 §3.2 request-target at `span` in `buf` with configurable browser-target leniency.
    #[inline] pub fn parse_target_with_browser(buf: &[u8], span: Span, allow_browser_target: bool) -> Result<ParsedTarget, SecureError> {
        let ps = span_bytes(buf, span)?;
        let len = ps.len();
        if len == 0 { return Err(SecureError::MalformedRequestTarget); }
        if ps[0] == b'/' {
            let pq = if len == 1 { PathAndQuery { path: span, query: None } }
                else if ps[1] == b'/' { return Err(SecureError::MalformedRequestTarget); }
                else { parse_pq_inner(buf, span.off as usize, len, span.off, allow_browser_target)? };
            return Ok(ParsedTarget { form: TargetForm::Origin, scheme: None, authority: None, path_and_query: Some(pq) });
        }
        parse_target_non_origin(ps, span.off, allow_browser_target).map(|(t, _, _)| t)
    }
    /// Parses and validates an RFC 9112 §3.2 request-target at `span` in `buf` using strict RFC 3986 character rules.
    #[inline] pub fn parse_target(buf: &[u8], span: Span) -> Result<ParsedTarget, SecureError> { parse_target_with_browser(buf, span, false) }
    /// Convenience wrapper around [`parse_target`] for a standalone byte slice (`off = 0`).
    #[inline] pub fn parse_target_bytes(bytes: &[u8]) -> Result<ParsedTarget, SecureError> { parse_target(bytes, Span { off: 0, len: u32::try_from(bytes.len()).map_err(|_| SecureError::MalformedRequestTarget)? }) }
    /// Validates and splits a path-and-query span in `buf` into [`PathAndQuery`].
    #[inline] pub fn parse_path_and_query(buf: &[u8], span: Span) -> Result<PathAndQuery, SecureError> {
        let ps = span_bytes(buf, span)?;
        if ps.is_empty() { return Err(SecureError::MalformedRequestTarget); }
        parse_pq_inner(buf, span.off as usize, ps.len(), span.off, false)
    }
}
