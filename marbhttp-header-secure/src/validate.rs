//! HTTP/1.x security validation, incremental framing state machine, and trusted/strict header scanners.

use crate::{
    _swar, bad_alnum_mask16, bad_val, chunk16, classify_name_kind, classify_name_trusted, classify_name_untrusted, compact_items, ensure, eq_ascii_4, eq_ascii_7, has_us_le16, host_valid, is_all_vchar_sp,
    is_connection_name_10, is_host_name_4, is_nonzero16, masked_nonzero16, name_has_no_us_fast, or16, parse_cl_le19, parse_content_length, read_le_u16, read_le_u32, read_le_u64, reject_if_forbidden_underscore,
    span_bytes, tchar_name_valid, te_list_line, trim_slice, trim_slice_slow, uri, us_mask16, value_control_free, ConnectionSignals, Header, ParseError, SecureConfig, SecureError, SecureMetadata, Span, LEN_MASK,
    SEC_FIRST_BYTE, SEC_FIRST_MASK_M1,
};

/// Incremental framing validator shared by post-parse validators and fused SIMD parsers.
#[doc(hidden)]
#[derive(Clone, Debug)]
pub struct FramingState {
    error: Option<SecureError>,
    pub(crate) flags: u32,
    max_name: u32,
    max_value: u32,
    max_target: u32,
    max_cl: u64,
    cl_value: u64,
    host_span: Span,
    upgrade_span: Span,
}

compact_items! {
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(crate) enum NameKind { Other, Host, Expect, Connection, Upgrade, ContentLength, Http2Settings, TransferEncoding }

    const FS_RESP: u32 = 1 << 0; const FS_NO_US: u32 = 1 << 1; const FS_TE_LIST: u32 = 1 << 2; const FS_BR: u32 = 1 << 3;
    const FS_CRLF: u32 = 1 << 4; const FS_CL: u32 = 1 << 5; const FS_TE: u32 = 1 << 6; pub(crate) const FS_HOST: u32 = 1 << 7;
    const FS_CHUNK: u32 = 1 << 8; const FS_H2: u32 = 1 << 9; const FS_H2C: u32 = 1 << 10; const FS_UPG: u32 = 1 << 11;
    const FS_HOST_U: u32 = 1 << 12; const FS_KA: u32 = 1 << 13; const FS_CLOSE: u32 = 1 << 14; const FS_CUPG: u32 = 1 << 15;
    const FS_EXPECT_100: u32 = 1 << 16; const FS_BAD_CRLF: u32 = 1 << 17;

    #[inline(always)]
    fn match_conn_fast(v: &[u8]) -> u32 {
        match v.len() {
            10 if (read_le_u64(v, 0) | 0x2020_2000_2020_2020) == _swar::pack8(b"keep-ali", 0) && (read_le_u16(v, 8) | 0x2020) == u16::from_le_bytes(*b"ve") => FS_KA,
            7 if eq_ascii_4(v, 0, b"upgr") && eq_ascii_4(v, 3, b"rade") => FS_CUPG,
            5 if (read_le_u32(v, 0) | 0x2020_2020) == u32::from_le_bytes(*b"clos") && (v[4] | 0x20) == b'e' => FS_CLOSE,
            _ => 0,
        }
    }

    impl FramingState {
        /// Creates a request framing validator from `cfg`.
        #[inline] pub fn new(cfg: &SecureConfig) -> Self { Self::init(false, cfg) }
        /// Creates a response framing validator from `cfg`.
        #[inline] pub fn new_response(cfg: &SecureConfig) -> Self { Self::init(true, cfg) }
        /// Returns the first framing error recorded so far, if any.
        #[inline] pub fn error(&self) -> Option<SecureError> { self.error }
        /// Returns `true` if all observed line endings were strict CRLF.
        #[inline] pub fn crlf_ok(&self) -> bool { (self.flags & FS_BAD_CRLF) == 0 }
        /// Records whether a line ending was strict CRLF.
        #[inline(always)] pub fn record_crlf(&mut self, crlf: bool) { self.flags |= u32::from(!crlf) * FS_BAD_CRLF; }

        #[inline(always)]
        fn init(resp: bool, c: &SecureConfig) -> Self {
            let f = |b, m| u32::from(b) * m;
            let flags = f(resp, FS_RESP) | f(c.strict_no_underscores, FS_NO_US) | f(c.allow_te_list, FS_TE_LIST) | f(c.allow_browser_target, FS_BR) | f(c.strict_crlf, FS_CRLF);
            Self { error: None, flags, max_name: c.max_name.min(u32::MAX as usize) as u32, max_value: c.max_value.min(u32::MAX as usize) as u32, max_target: c.max_target.min(u32::MAX as usize) as u32, max_cl: c.max_content_length, cl_value: 0, host_span: Span::default(), upgrade_span: Span::default() }
        }

        #[inline(always)]
        pub(crate) fn try_fast_slice(&mut self, vs: Span, vb: &[u8], ver: u8, kind: NameKind) -> bool {
            use NameKind::*;
            match kind {
                Other => true,
                Host if (self.flags & (FS_RESP | FS_HOST)) == 0 => { (self.flags, self.host_span) = (self.flags | FS_HOST | FS_HOST_U, vs); true }
                Host => (self.flags & FS_RESP) != 0,
                Expect => { if (self.flags & FS_RESP) == 0 && vb.eq_ignore_ascii_case(b"100-continue") { self.flags |= FS_EXPECT_100; } true }
                Connection => { let b = match_conn_fast(vb); self.flags |= b; b != 0 }
                ContentLength => (self.flags & FS_CL) == 0 && (1..=19).contains(&vb.len()) && parse_cl_le19(vb).is_some_and(|cl| cl <= self.max_cl && { (self.flags, self.cl_value) = (self.flags | FS_CL, cl); true }),
                TransferEncoding => ver == 1 && (self.flags & FS_TE) == 0 && eq_ascii_7(vb, b"chun", b"nked") && { self.flags |= FS_TE | FS_CHUNK; true },
                Upgrade => {
                    if (self.flags & FS_UPG) == 0 { (self.flags, self.upgrade_span) = (self.flags | FS_UPG, vs); }
                    if vb.len() == 3 && (vb[0] | 0x20) == b'h' && vb[1] == b'2' && (vb[2] | 0x20) == b'c' { self.flags |= FS_H2C; return true; }
                    !vb.contains(&b',')
                }
                Http2Settings => { self.flags |= FS_H2; true }
            }
        }

        #[inline(always)]
        fn try_fast_span(&mut self, buf: &[u8], val: Span, ver: u8, k: NameKind) -> bool {
            let vb = if matches!(k, NameKind::Connection | NameKind::ContentLength | NameKind::TransferEncoding | NameKind::Expect | NameKind::Upgrade) { val.get(buf) } else { Some(&[][..]) };
            vb.is_some_and(|s| self.try_fast_slice(val, s, ver, k))
        }

        #[inline(never)]
        fn header_sec_fast(&mut self, buf: &[u8], name: Span, val: Span, ver: u8) -> bool {
            let k = classify_name_kind(&buf[name.off as usize..name.off as usize + name.len as usize]);
            if k == NameKind::Other { return false; }
            if !self.try_fast_span(buf, val, ver, k) { self.header_slow(buf, name, val, ver); }
            true
        }

        /// Feeds one parsed header (value OWS-trimmed) and records the first framing error.
        #[inline(always)]
        pub fn header(&mut self, buf: &[u8], name: Span, value: Span, ver: u8, crlf: bool) {
            self.flags |= u32::from(!crlf) * FS_BAD_CRLF;
            if self.error.is_some() { return; }
            if name.len.wrapping_sub(1) >= self.max_name || value.len > self.max_value { self.header_slow(buf, name, value, ver); return; }
            let (no, nl) = (name.off as usize, name.len as usize);
            if (no as u64 + nl as u64) > buf.len() as u64 { self.error = self.fail::<()>(buf, SecureError::Parse(ParseError::Invalid)).err(); return; }
            if nl <= 17 && SEC_FIRST_BYTE[nl] != 0 && _swar::maybe_security_header_first(nl, buf[no]) && self.header_sec_fast(buf, name, value, ver) { return; }
            if !name_has_no_us_fast(buf, no, nl) { self.header_slow(buf, name, value, ver); }
        }

        #[inline(always)]
        fn header_no_us_sec_inline(&mut self, buf: &[u8], name: Span, val: Span, ver: u8) {
            let (no, nl) = (name.off as usize, name.len as usize);
            if (no as u64 + nl as u64) > buf.len() as u64 { self.error = self.fail::<()>(buf, SecureError::Parse(ParseError::Invalid)).err(); return; }
            let k = classify_name_kind(&buf[no..no + nl]);
            if k != NameKind::Other && !self.try_fast_span(buf, val, ver, k) { self.header_slow(buf, name, val, ver); }
        }
        #[inline(never)] fn header_no_us_sec(&mut self, buf: &[u8], name: Span, val: Span, ver: u8) { self.header_no_us_sec_inline(buf, name, val, ver); }

        #[inline(always)]
        pub(crate) fn header_no_us(&mut self, buf: &[u8], name: Span, value: Span, ver: u8) {
            if self.error.is_some() { return; }
            if name.len.wrapping_sub(1) >= self.max_name || value.len > self.max_value { self.header_slow(buf, name, value, ver); return; }
            let (no, nl) = (name.off as usize, name.len as usize);
            if nl <= 17 && (no as u64 + nl as u64) <= buf.len() as u64 && SEC_FIRST_BYTE[nl] != 0 && _swar::maybe_security_header_first(nl, buf[no]) { self.header_no_us_sec(buf, name, value, ver); }
            else if (no as u64 + nl as u64) > buf.len() as u64 { self.error = self.fail::<()>(buf, SecureError::Parse(ParseError::Invalid)).err(); }
        }

        /// Feeds one parsed header (value OWS-trimmed) whose name is already SWAR/SIMD-proven free of `'_'`.
        #[doc(hidden)] #[inline(always)]
        pub fn header_no_underscores(&mut self, buf: &[u8], name: Span, value: Span, ver: u8, crlf: bool) {
            self.flags |= u32::from(!crlf) * FS_BAD_CRLF;
            self.header_no_us(buf, name, value, ver);
        }

        #[inline(never)]
        fn headers_no_us_loop(&mut self, buf: &[u8], headers: &[Header], ver: u8) {
            let (mn, mv, blen) = (self.max_name, self.max_value, buf.len() as u64);
            for h in headers {
                let nl_u32 = h.name.len;
                if (nl_u32.wrapping_sub(1) >= mn) | (h.value.len > mv) { self.header_slow(buf, h.name, h.value, ver); if self.error.is_some() { return; } continue; }
                let nl = nl_u32 as usize;
                if nl == 4 {
                    let no = h.name.off as usize;
                    if (no as u64 + 4) > blen { self.error = self.fail::<()>(buf, SecureError::Parse(ParseError::Invalid)).err(); return; }
                    if is_host_name_4(buf, no) {
                        if (self.flags & (FS_RESP | FS_HOST)) == 0 { (self.flags, self.host_span) = (self.flags | FS_HOST | FS_HOST_U, h.value); }
                        else if (self.flags & FS_RESP) == 0 { self.header_slow(buf, h.name, h.value, ver); if self.error.is_some() { return; } }
                    }
                    continue;
                }
                if nl <= 17 && SEC_FIRST_BYTE[nl] != 0 {
                    let no = h.name.off as usize;
                    if (no as u64 + nl as u64) > blen { self.error = self.fail::<()>(buf, SecureError::Parse(ParseError::Invalid)).err(); return; }
                    if _swar::maybe_security_header_first(nl, buf[no]) { self.header_no_us_sec_inline(buf, h.name, h.value, ver); if self.error.is_some() { return; } }
                }
            }
        }

        /// Feeds a batch of headers whose names are already proven free of `'_'`.
        #[inline(never)]
        pub fn headers_no_underscores(&mut self, buf: &[u8], headers: &[Header], ver: u8) {
            if self.error.is_some() || headers.is_empty() { return; }
            if headers.len() == 1 {
                let h = &headers[0];
                if h.name.len == 4 && h.value.len <= self.max_value && self.max_name >= 4 {
                    let no = h.name.off as usize;
                    if (no as u64 + 4) <= buf.len() as u64 {
                        if !is_host_name_4(buf, no) { return; }
                        if (self.flags & (FS_RESP | FS_HOST)) == 0 { (self.flags, self.host_span) = (self.flags | FS_HOST | FS_HOST_U, h.value); return; }
                        if (self.flags & FS_RESP) != 0 { return; }
                    }
                }
            }
            self.headers_no_us_loop(buf, headers, ver);
        }

        /// Feeds one raw `(name, value)` byte slice pair for framing-only validation (OWS-trims `value`).
        #[inline]
        pub fn header_pair(&mut self, name: &[u8], value: &[u8], ver: u8) {
            if self.error.is_some() { return; }
            if name.len() > self.max_name as usize || value.len() > self.max_value as usize { self.error = Some(SecureError::TooLarge); return; }
            if name.is_empty() { self.error = Some(SecureError::MalformedHeaderName); return; }
            let us = name.contains(&b'_');
            let kind = if us || name.len() > 17 { NameKind::Other } else { classify_name_kind(name) };
            if kind == NameKind::Other && !us { return; }
            let vb = trim_slice(value, 0).0;
            if !us && kind != NameKind::Host && self.try_fast_slice(Span::default(), vb, ver, kind) { return; }
            if let Err(e) = self.apply_cold(name, vb, Span::default(), ver, (us, kind)) { self.error = Some(e); }
        }

        /// Finalizes framing-only rules (CL/TE conflicts, TE completion, version, status) returning `(content_length, is_chunked)`.
        #[inline]
        pub fn finish_framing(&self, ver: u8, status: Option<u16>) -> Result<(Option<u64>, bool), SecureError> {
            use SecureError::*;
            let (f, has) = (self.flags, |b| (self.flags & b) != 0);
            ensure!(ver <= 1, Parse(ParseError::Invalid));
            if let Some(e) = self.error { return Err(e); }
            let (cl, te) = (has(FS_CL), has(FS_TE));
            ensure!(!(cl && te), ContentLengthAndTransferEncoding);
            ensure!((f & (FS_TE | FS_CHUNK)) != FS_TE, MalformedTransferEncoding);
            if has(FS_RESP) { ensure!(!matches!(status, Some(s) if ((s < 200 || s == 204) && (cl || te)) || (s == 304 && te)), UnexpectedBody); }
            Ok((cl.then_some(self.cl_value), has(FS_CHUNK)))
        }

        /// Fast fused header framing scan for SIMD-validated underscore-free headers (works identically in `std` and `no_std`).
        #[doc(hidden)] #[inline(always)]
        pub fn _scan_fused_fast<const IS_RESP: bool>(pre: &[u8], init: &[Header], ver: u8, code: u16, g: &SecureConfig) -> Option<(u64, u64, u64, u8)> {
            let mask: u32 = if IS_RESP { (1 << 7) | (1 << 10) | (1 << 14) | (1 << 17) } else { (1 << 4) | (1 << 6) | (1 << 7) | (1 << 10) | (1 << 14) | (1 << 17) };
            let (max_n, max_v) = (g.max_name.min(u32::MAX as usize) as u32, g.max_value.min(u32::MAX as usize) as u32);
            let (mut or_lens, mut host_p, mut cl_val, mut rem, mut fl) = (0u64, 0u64, 0u64, 0u64, 0u8);
            for (idx, &hdr) in init.iter().enumerate() {
                let (nl, vl) = (hdr.name.len, hdr.value.len);
                or_lens |= (nl as u64) | ((vl as u64) << 32);
                if nl <= 17 && ((mask >> nl) & 1) != 0 {
                    let (ns, vs) = (hdr.name.as_slice(pre), hdr.value.as_slice(pre));
                    match nl {
                        4 if !IS_RESP => if is_host_name_4(ns, 0) { if (fl & 16) != 0 { return None; } fl |= 16; host_p = (hdr.value.off as u64) | ((hdr.value.len as u64) << 32); }
                        14 => if _swar::is_content_length_14(ns) {
                            if (fl & 4) != 0 || (IS_RESP && (code < 200 || code == 204)) || !(1..=19).contains(&vs.len()) { return None; }
                            let v = parse_cl_le19(vs)?; if v > g.max_content_length { return None; }
                            (fl, cl_val) = (fl | 4, v);
                        } else if (ns[0] | 0x20) == b'h' { if IS_RESP { return None; } rem |= 1u64 << idx; }
                        10 => if is_connection_name_10(ns, 0) {
                            let cb = (match_conn_fast(vs) >> 13) as u8;
                            if (cb & 3) != 0 { fl |= cb; } else if IS_RESP { return None; } else { rem |= 1u64 << idx; }
                        }
                        17 => if _swar::is_transfer_encoding_17(ns) {
                            if (fl & 8) != 0 || ver != 1 || (IS_RESP && (code < 200 || code == 204 || code == 304)) || !eq_ascii_7(vs, b"chun", b"nked") { return None; }
                            fl |= 8;
                        }
                        _ if IS_RESP => if nl == 7 && eq_ascii_7(ns, b"upgr", b"rade") { return None; }
                        _ => if _swar::maybe_security_header_first(nl as usize, ns[0]) { rem |= 1u64 << idx; }
                    }
                }
            }
            (((or_lens as u32) <= max_n) & (((or_lens >> 32) as u32) <= max_v) && (fl & 12) != 12).then_some((host_p, cl_val, rem, fl))
        }

        #[cold] #[inline(never)]
        fn fail<T>(&mut self, buf: &[u8], fallback: SecureError) -> Result<T, SecureError> {
            if (self.flags & FS_HOST_U) != 0 {
                self.flags &= !FS_HOST_U;
                let err = match span_bytes(buf, self.host_span) { Ok(hb) if host_valid(hb) => None, Ok(_) => Some(SecureError::MalformedHost), Err(e) => Some(e) };
                if let Some(e) = err { self.error = Some(e); return Err(e); }
            }
            Err(fallback)
        }

        #[cold] #[inline(never)]
        fn header_slow(&mut self, buf: &[u8], name: Span, val: Span, ver: u8) {
            if name.len > self.max_name || val.len > self.max_value { self.error = self.fail::<()>(buf, SecureError::TooLarge).err(); return; }
            if name.len == 0 { self.error = self.fail::<()>(buf, SecureError::MalformedHeaderName).err(); return; }
            let Some(nb) = name.get(buf) else { self.error = self.fail::<()>(buf, SecureError::Parse(ParseError::Invalid)).err(); return };
            let (us, k) = classify_name_trusted(buf, name.off as usize, name.len as usize);
            if k == NameKind::Other && !us { return; }
            let skip = matches!(k, NameKind::Other | NameKind::Http2Settings) || (k == NameKind::Host && (self.flags & FS_RESP) != 0);
            let vb = if skip { Ok(&[][..]) } else { span_bytes(buf, val) };
            if let Err(e) = vb.and_then(|v| self.apply_cold(nb, v, val, ver, (us, k))) { self.error = self.fail::<()>(buf, e).err(); }
        }

        #[cold] #[inline(never)]
        pub(crate) fn apply_cold(&mut self, nb: &[u8], vb: &[u8], vs: Span, ver: u8, (us, kind): (bool, NameKind)) -> Result<(), SecureError> {
            use {NameKind::*, SecureError::*};
            if us { reject_if_forbidden_underscore(nb, (self.flags & FS_NO_US) != 0)?; }
            match kind {
                Host if (self.flags & FS_RESP) == 0 => { ensure!((self.flags & FS_HOST) == 0, DuplicateHost); self.flags |= FS_HOST; ensure!(host_valid(vb), MalformedHost); self.host_span = vs; }
                Expect if (self.flags & FS_RESP) == 0 => { if vb.eq_ignore_ascii_case(b"100-continue") { self.flags |= FS_EXPECT_100; } }
                Connection => {
                    for p in vb.split(|&c| c == b',') {
                        let t = trim_slice_slow(p, 0).0;
                        ensure!(!(t.eq_ignore_ascii_case(b"host") || t.eq_ignore_ascii_case(b"content-length") || t.eq_ignore_ascii_case(b"transfer-encoding")), ConnectionListsFramingHeader);
                        self.flags |= match_conn_fast(t);
                    }
                }
                Upgrade => {
                    if (self.flags & FS_UPG) == 0 { (self.flags, self.upgrade_span) = (self.flags | FS_UPG, vs); }
                    if vb.split(|&b| b == b',').any(|p| trim_slice_slow(p, 0).0.eq_ignore_ascii_case(b"h2c")) { self.flags |= FS_H2C; }
                }
                Http2Settings => self.flags |= FS_H2,
                ContentLength => {
                    ensure!((self.flags & FS_CL) == 0, DuplicateContentLength);
                    self.flags |= FS_CL;
                    let cl = parse_content_length(vb).ok_or(MalformedContentLength)?;
                    ensure!(cl <= self.max_cl, ContentLengthTooLarge);
                    self.cl_value = cl;
                }
                TransferEncoding => {
                    if (self.flags & FS_TE_LIST) == 0 {
                        ensure!((self.flags & FS_TE) == 0, DuplicateTransferEncoding);
                        self.flags |= FS_TE;
                        ensure!(ver != 0 && vb.eq_ignore_ascii_case(b"chunked"), MalformedTransferEncoding);
                        self.flags |= FS_CHUNK;
                    } else {
                        self.flags |= FS_TE;
                        ensure!(ver != 0 && (self.flags & FS_CHUNK) == 0, MalformedTransferEncoding);
                        if te_list_line(vb).ok_or(MalformedTransferEncoding)? { self.flags |= FS_CHUNK; }
                    }
                }
                Host | Expect | Other => {}
            }
            Ok(())
        }

        /// Finalizes framing rules and returns `SecureMetadata`.
        #[inline(always)]
        pub fn finish(&self, buf: &[u8], method: Option<Span>, path: Option<Span>, ver: u8, status: Option<u16>) -> Result<SecureMetadata, SecureError> {
            use SecureError::*;
            let (f, has) = (self.flags, |b| (self.flags & b) != 0);
            ensure!(ver <= 1, Parse(ParseError::Invalid));
            ensure!((f & (FS_CRLF | FS_BAD_CRLF)) != (FS_CRLF | FS_BAD_CRLF), BareLineEnding);
            if let Some(e) = self.error { return Err(e); }
            if has(FS_HOST_U) { ensure!(host_valid(span_bytes(buf, self.host_span)?), MalformedHost); }
            let (cl, te, host, req) = (has(FS_CL), has(FS_TE), has(FS_HOST), !has(FS_RESP));
            if te { ensure!(!cl, ContentLengthAndTransferEncoding); ensure!(has(FS_CHUNK), MalformedTransferEncoding); }
            let host_opt = host.then_some(self.host_span);
            if req {
                ensure!(ver != 1 || host, MissingHost);
                let m = match method {
                    Some(ms) => { let m = span_bytes(buf, ms)?; ensure!(!((cl | te) && m == b"CONNECT"), UnexpectedBody); m }
                    None => b"",
                };
                if let Some(p) = path { uri::validate_target(buf, m, p, host_opt, self.max_target as usize, has(FS_BR))?; }
            } else {
                ensure!(!matches!(status, Some(s) if ((s < 200 || s == 204) && (cl || te)) || (s == 304 && te)), UnexpectedBody);
            }
            Ok(SecureMetadata {
                content_length: cl.then_some(self.cl_value), is_chunked: has(FS_CHUNK), host: host_opt, upgrade: has(FS_UPG).then_some(self.upgrade_span),
                h2c_upgrade: (f & (FS_H2 | FS_H2C)) == (FS_H2 | FS_H2C), connection: ConnectionSignals(((f >> 13) & 0x7) as u8), expect_100_continue: has(FS_EXPECT_100),
            })
        }
    }

    #[cold]
    fn check_eol_slow(buf: &[u8], mut j: usize, blank: bool) -> Result<(), SecureError> {
        while matches!(buf.get(j), Some(b' ' | b'\t')) { j += 1; }
        ensure!(buf.get(j..j + 2) == Some(b"\r\n"), SecureError::BareLineEnding);
        if blank { ensure!(buf.get(j + 2..j + 4) == Some(b"\r\n"), SecureError::BareLineEnding); }
        Ok(())
    }
    #[cold] #[inline(never)]
    fn check_eols_slow(buf: &[u8], hs: &[Header], trailing_last: Option<&Header>) -> Result<(), SecureError> {
        for h in hs { check_eol_slow(buf, h.value.off as usize + h.value.len as usize, false)?; }
        if let Some(last) = trailing_last { check_eol_slow(buf, last.value.off as usize + last.value.len as usize, true)?; }
        Ok(())
    }
    #[inline(always)]
    fn finish_trailing_crlf(buf: &[u8], hs: &[Header], checked_up_to: usize, mut crlf_bad: bool, fr: &mut FramingState) -> Result<(), SecureError> {
        if let Some(last) = hs.last() { let j = last.value.off as usize + last.value.len as usize; crlf_bad |= j + 4 > buf.len() || read_le_u32(buf, j) != u32::from_le_bytes(*b"\r\n\r\n"); }
        if crlf_bad && let Err(e) = check_eols_slow(buf, &hs[checked_up_to..], hs.last()) { return fr.fail(buf, e); }
        Ok(())
    }
    #[cold] #[inline(never)]
    fn check_head_crlf(buf: &[u8], hs: &[Header], method: Option<Span>, path: Option<Span>) -> Result<(), SecureError> {
        use SecureError::*;
        let lead = |p: &[u8]| !p.iter().enumerate().any(|(i, &b)| (b == b'\n' && p.get(i.wrapping_sub(1)) != Some(&b'\r')) || (b == b'\r' && p.get(i + 1) != Some(&b'\n')));
        if let Some(ms) = method { let mo = ms.off as usize; ensure!(mo <= buf.len(), Parse(ParseError::Invalid)); ensure!(mo == 0 || lead(&buf[..mo]), BareLineEnding); }
        if let Some(first) = hs.first() {
            let no = first.name.off as usize;
            ensure!(no <= buf.len(), Parse(ParseError::Invalid));
            let bare = no > 0 && buf.get(no.wrapping_sub(2)..no) != Some(b"\r\n") && matches!(buf[no - 1], b'\n' | b'\r');
            ensure!(!bare && (method.is_some() || !matches!(buf.first(), Some(b'\n' | b'\r')) || lead(&buf[..no])), BareLineEnding);
        } else {
            let st = match path.or(method) { Some(p) => (p.off as usize).checked_add(p.len as usize).filter(|&e| e <= buf.len()).ok_or(Parse(ParseError::Invalid))?, None => 0 };
            let d = buf[st..].iter().position(|&b| b == b'\r' || b == b'\n').ok_or(BareLineEnding)?;
            return check_eol_slow(buf, st + d, true);
        }
        Ok(())
    }

    #[cold] #[inline(never)] fn known_method_other(m: &[u8]) -> bool { matches!(m, b"PATCH" | b"TRACE" | b"DELETE" | b"OPTIONS" | b"CONNECT") }
    #[cold] #[inline(never)] fn validate_any_method(m: &[u8]) -> Result<(), SecureError> { ensure!(!m.is_empty() && tchar_name_valid(m), SecureError::MalformedMethod); Ok(()) }
    #[inline(always)]
    pub(crate) fn validate_method_slice(m: &[u8], config: &SecureConfig) -> Result<(), SecureError> {
        if config.allow_any_method { return validate_any_method(m); }
        let ok = match m.len() { 3 => m == b"GET" || m == b"PUT", 4 => { let w = read_le_u32(m, 0); w == u32::from_le_bytes(*b"POST") || w == u32::from_le_bytes(*b"HEAD") } _ => known_method_other(m) };
        ensure!(ok, SecureError::UnknownMethod);
        Ok(())
    }
    /// Validates a request method against the 9-method whitelist (or tchar token syntax if `allow_any_method`).
    #[inline(always)] pub fn validate_method(buf: &[u8], method: Span, config: &SecureConfig) -> Result<(), SecureError> { validate_method_slice(span_bytes(buf, method)?, config) }

    #[inline(always)]
    fn try_validate_fast<const TRUSTED: bool, const RESP: bool>(
        buf: &[u8], hs: &[Header], cfg: &SecureConfig, ver: u8, method: Option<Span>, path: Option<Span>, status: Option<u16>,
    ) -> Option<SecureMetadata> {
        let (blen, mn, mv, max_cl) = (buf.len(), cfg.max_name, cfg.max_value, cfg.max_content_length);
        if !cfg.strict_crlf || hs.is_empty() || hs.len() > cfg.max_headers || ver > 1 || (!TRUSTED && RESP && cfg.allow_relaxed_header_values) { return None; }
        if !RESP && let Some(ms) = method {
            let (mo, ml) = (ms.off as usize, ms.len as usize);
            if mo != 0 || ml > blen || cfg.allow_any_method { return None; }
            let ok = match ml { 3 => &buf[..3] == b"GET" || &buf[..3] == b"PUT", 4 => { let w = read_le_u32(buf, 0); w == u32::from_le_bytes(*b"POST") || w == u32::from_le_bytes(*b"HEAD") } _ => false };
            if !ok { return None; }
        }
        let no0 = hs[0].name.off as usize;
        if no0 < 2 || no0 > blen || read_le_u16(buf, no0 - 2) != u16::from_le_bytes(*b"\r\n") || ((RESP || method.is_none()) && matches!(buf[0], b'\n' | b'\r')) { return None; }
        let (lim16, lim2) = (blen.checked_sub(16)?, blen - 2);
        if mn < 16 || mv < lim2 { return None; }
        let (mut flags, mut host_span, mut upgrade_span, mut cl_value, mut crlf_diff, mut name_acc, mut last_ve) = (0u32, Span::default(), Span::default(), 0u64, 0u32, [0u8; 16], 0usize);
        for h in hs {
            let (no, nl, mut vo, mut vl) = (h.name.off as usize, h.name.len as usize, h.value.off as usize, h.value.len as usize);
            let (nm1, ve) = (nl.wrapping_sub(1), vo.wrapping_add(vl));
            if ve < vo || ve > lim2 || no > lim16 || nm1 >= 16 { return None; }
            crlf_diff |= (read_le_u16(buf, ve) ^ u16::from_le_bytes(*b"\r\n")) as u32;
            last_ve = ve;
            if !TRUSTED && vl > 0 {
                let sp = usize::from(buf[vo] == b' ');
                (vo, vl) = (vo + sp, vl - sp);
                if vl > 0 && (!is_all_vchar_sp(&buf[vo..ve]) || (buf[vo] == b' ') | (buf[ve - 1] == b' ')) { return None; }
            }
            let h_val = if TRUSTED { h.value } else { Span { off: vo as u32, len: vl as u32 } };
            let (c, idx) = (chunk16(buf, no), nm1 & 15);
            let mask = &LEN_MASK[idx + 1];
            name_acc = or16(name_acc, if TRUSTED { us_mask16(c, mask) } else { bad_alnum_mask16(c, mask) });
            if ((SEC_FIRST_MASK_M1[idx] >> (buf[no] & 31)) & 1) != 0 {
                if nl == 4 && is_host_name_4(buf, no) {
                    if RESP { continue; }
                    if (flags & FS_HOST) == 0 { (flags, host_span) = (flags | FS_HOST, h_val); continue; }
                    return None;
                }
                if nl == 10 && is_connection_name_10(buf, no) {
                    let b = match_conn_fast(&buf[vo..ve]);
                    if b != 0 { flags |= b; continue; }
                    if !RESP && vl == 23 && (buf[vo..ve].eq_ignore_ascii_case(b"upgrade, http2-settings") || buf[vo..ve].eq_ignore_ascii_case(b"http2-settings, upgrade")) { flags |= FS_CUPG; continue; }
                    return None;
                }
                if nl == 14 && _swar::is_content_length_14(&buf[no..no + 14]) {
                    if (flags & FS_CL) == 0 && (1..=19).contains(&vl) && let Some(cl) = parse_cl_le19(&buf[vo..ve]) && cl <= max_cl { (flags, cl_value) = (flags | FS_CL, cl); continue; }
                    return None;
                }
                if nl == 7 && eq_ascii_7(&buf[no..no + 7], b"upgr", b"rade") {
                    if !RESP && (flags & FS_UPG) == 0 && vl == 3 && (buf[vo] | 0x20) == b'h' && buf[vo + 1] == b'2' && (buf[vo + 2] | 0x20) == b'c' { (flags, upgrade_span) = (flags | FS_UPG | FS_H2C, h_val); continue; }
                    return None;
                }
                if nl == 14 && buf[no + 4] == b'2' && buf[no + 5] == b'-' && eq_ascii_4(buf, no, b"http") && crate::eq_ascii_8(buf, no + 6, b"settings") {
                    if !RESP { flags |= FS_H2; continue; }
                    return None;
                }
                if nl == 6 { return None; }
            }
        }
        let has_cl = (flags & FS_CL) != 0;
        if is_nonzero16(name_acc) || crlf_diff != 0 || last_ve + 4 > blen || read_le_u32(buf, last_ve) != u32::from_le_bytes(*b"\r\n\r\n") { return None; }
        if !RESP {
            let has_host = (flags & FS_HOST) != 0;
            if (ver == 1 && !has_host) || (has_host && !host_valid(&buf[host_span.off as usize..host_span.off as usize + host_span.len as usize])) { return None; }
            if let Some(p) = path {
                let (po, pl) = (p.off as usize, p.len as usize);
                if pl == 0 || po + pl > blen || pl > cfg.max_target || buf[po] != b'/' || !uri::origin_target_valid(buf, po, pl, cfg.allow_browser_target) { return None; }
            }
            Some(SecureMetadata { content_length: has_cl.then_some(cl_value), is_chunked: false, host: has_host.then_some(host_span), upgrade: ((flags & FS_UPG) != 0).then_some(upgrade_span), h2c_upgrade: (flags & (FS_H2 | FS_H2C)) == (FS_H2 | FS_H2C), connection: ConnectionSignals(((flags >> 13) & 0x7) as u8), expect_100_continue: false })
        } else {
            if matches!(status, Some(s) if (s < 200 || s == 204) && has_cl) { return None; }
            Some(SecureMetadata { content_length: has_cl.then_some(cl_value), is_chunked: false, host: None, upgrade: None, h2c_upgrade: false, connection: ConnectionSignals(((flags >> 13) & 0x7) as u8), expect_100_continue: false })
        }
    }

    #[cold] #[inline(never)] fn validate_preparsed_req_slow(buf: &[u8], hs: &[Header], cfg: &SecureConfig, path: Option<Span>, ver: u8, method: Option<Span>) -> Result<SecureMetadata, SecureError> { validate_headers_loop::<true, false>(buf, hs, cfg, ver, method, path, None) }
    #[inline(never)] fn validate_preparsed_req_entry(buf: &[u8], hs: &[Header], cfg: &SecureConfig, path: Option<Span>, ver: u8, method: Option<Span>) -> Result<SecureMetadata, SecureError> {
        if let Some(meta) = try_validate_fast::<true, false>(buf, hs, cfg, ver, method, path, None) { return Ok(meta); }
        validate_preparsed_req_slow(buf, hs, cfg, path, ver, method)
    }
    #[cold] #[inline(never)] fn validate_preparsed_resp_slow(buf: &[u8], hs: &[Header], cfg: &SecureConfig, ver: u8, status: Option<u16>) -> Result<SecureMetadata, SecureError> { validate_headers_loop::<true, true>(buf, hs, cfg, ver, None, None, status) }
    #[inline(never)] fn validate_preparsed_resp_entry(buf: &[u8], hs: &[Header], cfg: &SecureConfig, ver: u8, status: Option<u16>) -> Result<SecureMetadata, SecureError> {
        if let Some(meta) = try_validate_fast::<true, true>(buf, hs, cfg, ver, None, None, status) { return Ok(meta); }
        validate_preparsed_resp_slow(buf, hs, cfg, ver, status)
    }
    #[inline(never)] fn validate_strict_req_entry(buf: &[u8], hs: &[Header], cfg: &SecureConfig, path: Option<Span>, ver: u8, method: Option<Span>) -> Result<SecureMetadata, SecureError> {
        if let Some(meta) = try_validate_fast::<false, false>(buf, hs, cfg, ver, method, path, None) { return Ok(meta); }
        validate_headers_loop::<false, false>(buf, hs, cfg, ver, method, path, None)
    }
    #[inline(never)] fn validate_strict_resp_entry(buf: &[u8], hs: &[Header], cfg: &SecureConfig, ver: u8, status: Option<u16>) -> Result<SecureMetadata, SecureError> {
        if let Some(meta) = try_validate_fast::<false, true>(buf, hs, cfg, ver, None, None, status) { return Ok(meta); }
        validate_headers_loop::<false, true>(buf, hs, cfg, ver, None, None, status)
    }
    #[cold] #[inline(never)] fn fail_with_eol<T>(buf: &[u8], hs: &[Header], crlf_bad: bool, fr: &mut FramingState, err: SecureError) -> Result<T, SecureError> {
        if crlf_bad && let Err(ce) = check_eols_slow(buf, hs, None) { return fr.fail(buf, ce); }
        fr.fail(buf, err)
    }

    #[cold] #[inline(never)]
    fn scan_trusted_headers<const RESP: bool>(buf: &[u8], hs: &[Header], fr: &mut FramingState, ver: u8, crlf: bool) -> Result<(), SecureError> {
        let (blen, mn, mv, mut crlf_bad, mut crlf_checked) = (buf.len() as u64, fr.max_name as usize, fr.max_value as usize, false, 0usize);
        for (idx, h) in hs.iter().enumerate() {
            let (no, nl, vo, vl) = (h.name.off as usize, h.name.len as usize, h.value.off as usize, h.value.len as usize);
            let bad_bounds = ((no as u64 + nl as u64) > blen) | ((vo as u64 + vl as u64) > blen);
            if bad_bounds | (nl.wrapping_sub(1) >= mn) | (vl > mv) {
                let err = if bad_bounds { SecureError::Parse(ParseError::Invalid) } else if nl == 0 { SecureError::MalformedHeaderName } else { SecureError::TooLarge };
                return fail_with_eol(buf, &hs[crlf_checked..idx], crlf_bad, fr, err);
            }
            let ve = vo + vl;
            if crlf { crlf_bad |= ve + 2 > buf.len() || read_le_u16(buf, ve) != u16::from_le_bytes(*b"\r\n"); }
            let no_us = if nl <= 16 && no + 16 <= buf.len() { !has_us_le16(chunk16(buf, no), nl) } else { name_has_no_us_fast(buf, no, nl) };
            if no_us {
                if _swar::maybe_security_header_first(nl, buf[no]) {
                    if !RESP && nl == 4 && is_host_name_4(buf, no) && (fr.flags & FS_HOST) == 0 { (fr.flags, fr.host_span) = (fr.flags | FS_HOST | FS_HOST_U, h.value); continue; }
                    if nl == 10 && is_connection_name_10(buf, no) { let b = match_conn_fast(&buf[vo..ve]); if b != 0 { fr.flags |= b; continue; } }
                    if crlf_bad { if let Err(ce) = check_eols_slow(buf, &hs[crlf_checked..=idx], None) { return fr.fail(buf, ce); } (crlf_bad, crlf_checked) = (false, idx + 1); }
                    fr.header_no_us_sec(buf, h.name, h.value, ver);
                    if let Some(e) = fr.error { return Err(e); }
                }
                continue;
            }
            if crlf_bad { if let Err(ce) = check_eols_slow(buf, &hs[crlf_checked..=idx], None) { return fr.fail(buf, ce); } (crlf_bad, crlf_checked) = (false, idx + 1); }
            fr.header_slow(buf, h.name, h.value, ver);
            if let Some(e) = fr.error { return Err(e); }
        }
        if crlf { finish_trailing_crlf(buf, hs, crlf_checked, crlf_bad, fr)?; }
        Ok(())
    }

    #[inline(never)]
    fn validate_headers_loop<const T: bool, const RESP: bool>(buf: &[u8], hs: &[Header], cfg: &SecureConfig, ver: u8, method: Option<Span>, path: Option<Span>, status: Option<u16>) -> Result<SecureMetadata, SecureError> {
        if !RESP && let Some(ms) = method { validate_method(buf, ms, cfg)?; }
        ensure!(ver <= 1, SecureError::Parse(ParseError::Invalid));
        ensure!(hs.len() <= cfg.max_headers, SecureError::TooLarge);
        let mut fr = FramingState::init(RESP, cfg);
        let (blen, mn, mv, crlf) = (buf.len() as u64, cfg.max_name, cfg.max_value, cfg.strict_crlf);
        let (req_method, req_path) = if RESP { (None, None) } else { (method, path) };
        let head_crlf_fast_ok = req_method.is_none_or(|m| m.off == 0)
            && hs.first().is_some_and(|h| { let o = h.name.off as usize; o >= 2 && o <= buf.len() && read_le_u16(buf, o - 2) == u16::from_le_bytes(*b"\r\n") && (req_method.is_some() || !matches!(buf.first(), Some(b'\n' | b'\r'))) });
        if crlf && !head_crlf_fast_ok { check_head_crlf(buf, hs, req_method, req_path)?; }
        if T { scan_trusted_headers::<RESP>(buf, hs, &mut fr, ver, crlf)?; return fr.finish(buf, req_method, req_path, ver, if RESP { status } else { None }); }
        let mut crlf_bad = false;
        for (idx, h) in hs.iter().enumerate() {
            let (no, nl, vo, vl) = (h.name.off as usize, h.name.len as usize, h.value.off as usize, h.value.len as usize);
            let bad_bounds = ((no as u64 + nl as u64) > blen) | ((vo as u64 + vl as u64) > blen);
            if bad_bounds | (nl.wrapping_sub(1) >= mn) | (vl > mv) {
                let err = if bad_bounds { SecureError::Parse(ParseError::Invalid) } else if nl == 0 { SecureError::MalformedHeaderName } else { SecureError::TooLarge };
                return fail_with_eol(buf, &hs[..idx], crlf_bad, &mut fr, err);
            }
            let ve = vo + vl;
            if crlf { crlf_bad |= ve + 2 > buf.len() || read_le_u16(buf, ve) != u16::from_le_bytes(*b"\r\n"); }
            let (vb, s) = trim_slice(&buf[vo..ve], vo);
            let ok = if RESP && cfg.allow_relaxed_header_values { !vb.iter().any(|&b| matches!(b, 0 | b'\r' | b'\n')) }
            else if vb.len() <= 16 && s + 16 <= buf.len() { !masked_nonzero16(bad_val(chunk16(buf, s)), vb.len()) }
            else { value_control_free(vb) };
            if !ok { return fail_with_eol(buf, &hs[..idx + 1], crlf_bad, &mut fr, SecureError::MalformedHeaderValue); }
            let (us, nk) = match classify_name_untrusted(buf, no, nl) { Ok(p) => p, Err(e) => return fail_with_eol(buf, &hs[..idx + 1], crlf_bad, &mut fr, e) };
            if nk != NameKind::Other || us {
                let vs = Span { off: s as u32, len: vb.len() as u32 };
                if (us || !fr.try_fast_slice(vs, vb, ver, nk)) && let Err(e) = fr.apply_cold(&buf[no..no + nl], vb, vs, ver, (us, nk)) {
                    return fail_with_eol(buf, &hs[..idx + 1], crlf_bad, &mut fr, e);
                }
            }
        }
        if crlf { finish_trailing_crlf(buf, hs, 0, crlf_bad, &mut fr)?; }
        fr.finish(buf, req_method, req_path, ver, if RESP { status } else { None })
    }

    /// Fail-closed response header validator over already-parsed spans.
    #[inline] pub fn validate_response_headers(buf: &[u8], headers: &[Header], config: &SecureConfig, version: u8, status: Option<u16>) -> Result<SecureMetadata, SecureError> { validate_strict_resp_entry(buf, headers, config, version, status) }
    /// Response framing validator over spans already syntax-validated by `marbhttp-header`.
    #[inline] pub fn validate_preparsed_response_headers(buf: &[u8], headers: &[Header], config: &SecureConfig, version: u8, status: Option<u16>) -> Result<SecureMetadata, SecureError> { validate_preparsed_resp_entry(buf, headers, config, version, status) }
    /// Fail-closed request header validator over already-parsed spans.
    #[inline] pub fn validate_request_headers_strict(buf: &[u8], headers: &[Header], config: &SecureConfig, path: Option<Span>, version: u8, method: Option<Span>) -> Result<SecureMetadata, SecureError> { validate_strict_req_entry(buf, headers, config, path, version, method) }
    /// Request framing validator over spans already syntax-validated by `marbhttp-header`.
    #[inline] pub fn validate_preparsed_request_headers(buf: &[u8], headers: &[Header], config: &SecureConfig, path: Option<Span>, version: u8, method: Option<Span>) -> Result<SecureMetadata, SecureError> { validate_preparsed_req_entry(buf, headers, config, path, version, method) }

    /// Obfuscated-header matching bitmask for RFC 9110 §6.5.1 forbidden trailer names.
    #[doc(hidden)] pub const OBF_TRAILER: u8 = 1;
    /// Obfuscated-header matching bitmask for HTTP/1.x framing/hop-by-hop security headers.
    #[doc(hidden)] pub const OBF_FRAMING: u8 = 2;
    /// Obfuscated-header matching bitmask for headers forbidden inside `Connection`.
    #[doc(hidden)] pub const OBF_CONN: u8 = 4;
    const OBF_F: u8 = OBF_TRAILER | OBF_FRAMING;
    const OBF_C: u8 = OBF_TRAILER | OBF_FRAMING | OBF_CONN;

    macro_rules! define_forbidden_trailers {
        ($(($l:literal, $c:literal => $($lit:literal : $mask:ident)|+)),* $(,)?) => {
            const FORBIDDEN_TRAILERS: &[(&[u8], u8)] = &[$($(($lit, $mask),)+)*];
            #[cold] #[inline(never)] fn is_forbidden_trailer_match(name: &[u8]) -> bool {
                match (name.len(), name[0] | 0x20) { $(($l, $c) => $(name.eq_ignore_ascii_case($lit))||+,)* _ => false }
            }
        };
    }
    define_forbidden_trailers!(
        (2, b't' => b"te": OBF_F), (3, b'a' => b"age": OBF_TRAILER), (3, b'v' => b"via": OBF_TRAILER), (4, b'd' => b"date": OBF_TRAILER), (4, b'h' => b"host": OBF_C), (4, b'v' => b"vary": OBF_TRAILER),
        (5, b'r' => b"range": OBF_TRAILER), (6, b'c' => b"cookie": OBF_TRAILER), (6, b'e' => b"expect": OBF_TRAILER), (6, b'p' => b"pragma": OBF_TRAILER), (7, b'e' => b"expires": OBF_TRAILER),
        (7, b't' => b"trailer": OBF_TRAILER), (7, b'u' => b"upgrade": OBF_F), (7, b'w' => b"warning": OBF_TRAILER), (8, b'i' => b"if-match": OBF_TRAILER | b"if-range": OBF_TRAILER), (8, b'l' => b"location": OBF_TRAILER),
        (9, b'f' => b"forwarded": OBF_TRAILER), (10, b'c' => b"connection": OBF_F), (10, b'k' => b"keep-alive": OBF_F), (10, b's' => b"set-cookie": OBF_TRAILER), (11, b'r' => b"retry-after": OBF_TRAILER),
        (12, b'c' => b"content-type": OBF_TRAILER), (12, b'm' => b"max-forwards": OBF_TRAILER), (13, b'a' => b"authorization": OBF_TRAILER), (13, b'c' => b"cache-control": OBF_TRAILER | b"content-range": OBF_TRAILER),
        (13, b'i' => b"if-none-match": OBF_TRAILER), (14, b'c' => b"content-length": OBF_C), (14, b'h' => b"http2-settings": OBF_F), (16, b'c' => b"content-encoding": OBF_TRAILER | b"content-location": OBF_TRAILER),
        (16, b'p' => b"proxy-connection": OBF_F), (16, b'w' => b"www-authenticate": OBF_TRAILER), (17, b'i' => b"if-modified-since": OBF_TRAILER), (17, b't' => b"transfer-encoding": OBF_C),
        (18, b'p' => b"proxy-authenticate": OBF_TRAILER), (19, b'a' => b"authentication-info": OBF_TRAILER), (19, b'i' => b"if-unmodified-since": OBF_TRAILER), (19, b'p' => b"proxy-authorization": OBF_TRAILER),
        (25, b'p' => b"proxy-authentication-info": OBF_TRAILER),
    );
    const FORBIDDEN_LEN_MASKS: ([u32; 32], [u32; 32]) = {
        let (mut f, mut l, mut i) = ([0u32; 32], [0u32; 32], 0usize);
        while i < FORBIDDEN_TRAILERS.len() { let s = FORBIDDEN_TRAILERS[i].0; let bit = 1u32 << s.len(); (f[(s[0] & 0x1F) as usize], l[(s[s.len() - 1] & 0x1F) as usize], i) = (f[(s[0] & 0x1F) as usize] | bit, l[(s[s.len() - 1] & 0x1F) as usize] | bit, i + 1); }
        (f, l)
    };
    type ObfEntry = ([u8; 24], u8, u8);
    // Compile-time zero-collision 256-slot perfect hash table over all 41 hyphen-stripped forbidden names.
    const OBF_TABLE: ([ObfEntry; FORBIDDEN_TRAILERS.len()], [u8; 256]) = {
        let (mut entries, mut idx, mut i) = ([([0u8; 24], 0u8, 0u8); FORBIDDEN_TRAILERS.len()], [0xFFu8; 256], 0usize);
        while i < FORBIDDEN_TRAILERS.len() {
            let ((s, mask), mut bytes, mut len, mut h, mut j) = (FORBIDDEN_TRAILERS[i], [0u8; 24], 0usize, 0u8, 0usize);
            while j < s.len() { let b = s[j]; if b != b'-' { (bytes[len], len, h) = (b, len + 1, (h ^ b).wrapping_mul(131)); } j += 1; }
            assert!(idx[h as usize] == 0xFF, "obfuscated forbidden trailer hash collision"); (entries[i], idx[h as usize], i) = ((bytes, len as u8, mask), i as u8, i + 1);
        }
        (entries, idx)
    };

    /// Returns `true` if `name` (ASCII case-insensitively) is one of the 41 RFC 9110 §6.5.1 forbidden HTTP trailer field names, using an O(1) first/last/length bitmask prefilter.
    #[inline(always)] pub fn is_forbidden_trailer_name(name: &[u8]) -> bool {
        let len = name.len();
        len != 0 && len < 32 && (((FORBIDDEN_LEN_MASKS.0[(name[0] & 0x1F) as usize] & FORBIDDEN_LEN_MASKS.1[(name[len - 1] & 0x1F) as usize]) >> len) & 1) != 0 && is_forbidden_trailer_match(name)
    }

    /// O(1) perfect-hash lookup checking if an underscore-containing `name` matches any forbidden target in `kind` after stripping `_` and `-`.
    #[doc(hidden)] #[cold] #[inline(never)] pub fn matches_obfuscated_header(name: &[u8], kind: u8) -> bool {
        let (mut buf, mut len, mut h) = ([0u8; 24], 0usize, 0u8);
        for &b in name {
            if b == b'_' || b == b'-' { continue; } else if len >= buf.len() { return false; }
            let lo = b.to_ascii_lowercase(); (buf[len], len, h) = (lo, len + 1, (h ^ lo).wrapping_mul(131));
        }
        let idx = OBF_TABLE.1[h as usize] as usize; if len == 0 || idx >= OBF_TABLE.0.len() { return false; }
        let (ref bytes, slen, mask) = OBF_TABLE.0[idx]; (mask & kind) != 0 && slen as usize == len && bytes[..len] == buf[..len]
    }
}
