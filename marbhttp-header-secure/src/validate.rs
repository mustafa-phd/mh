//! HTTP/1.x security validation, incremental framing state machine, and trusted/strict header scanners.

use crate::{
    _swar, bad_alnum, bad_alnum_mask16, bad_relaxed, bad_val, bad_val_fast, byte_mask_16, chunk16, classify_name_kind, classify_name_trusted, classify_name_untrusted, ensure, eq_ascii_7, eq_ascii_ci_fast,
    has_underscore_fast, has_us_le16, host_valid, is_connection_name_10, is_host_name_4, is_nonzero16, is_standard_method, masked_nonzero16, maybe_security_header_first_rt, name_has_no_us_fast, or16, parse_cl_le19,
    parse_content_length, read_le_u16, read_le_u32, reject_if_forbidden_underscore, span_bytes, tchar_name_valid, te_list_line, trim_slice, trim_slice_slow, uri, us16, value_control_free, value_relaxed_free,
    zip_bytes16, ConnectionSignals, Header, ParseError, SecureConfig, SecureError, SecureMetadata, Span, LEN_MASK, SEC_FIRST_BYTE_STATIC,
};
/// Typed result of a fused SIMD framing header scan.
#[doc(hidden)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FusedScan {
    host_p: u64,
    cl_val: u64,
    rem: u64,
    flags: u8,
}
impl FusedScan {
    const FL_KEEP_ALIVE: u8 = 1 << 0;
    const FL_CLOSE: u8 = 1 << 1;
    const FL_CONN_MASK: u8 = Self::FL_KEEP_ALIVE | Self::FL_CLOSE;
    const FL_CL: u8 = 1 << 2;
    const FL_TE_CHUNKED: u8 = 1 << 3;
    const FL_CL_TE_MASK: u8 = Self::FL_CL | Self::FL_TE_CHUNKED;
    const FL_HOST: u8 = 1 << 4;
    const FL_NON_HOST_MASK: u8 = Self::FL_CONN_MASK | Self::FL_CL_TE_MASK;
    crate::pub_getters! {
        #[inline(always)] const fn empty() -> Self => Self { host_p: 0, cl_val: 0, rem: 0, flags: 0 }, "Returns an empty fused scan result with no flags or remainder mask set.";
        #[inline(always)] const has_cl(self) -> bool => (self.flags & Self::FL_CL) != 0, "Returns `true` if a `Content-Length` header was recorded.";
        #[inline(always)] const is_chunked(self) -> bool => (self.flags & Self::FL_TE_CHUNKED) != 0, "Returns `true` if `Transfer-Encoding: chunked` was recorded.";
        #[inline(always)] const has_host(self) -> bool => (self.flags & Self::FL_HOST) != 0, "Returns `true` if a `Host` header was recorded.";
        #[inline(always)] const connection_signals(self) -> ConnectionSignals => ConnectionSignals::_from_bits(self.flags & Self::FL_CONN_MASK), "Returns the recorded `Connection` keep-alive/close signals.";
        #[inline(always)] const rem_mask(self) -> u64 => self.rem, "Returns the bitmask of header indices that still require full `FramingState` validation.";
        #[inline(always)] const has_rem(self) -> bool => self.rem != 0, "Returns `true` if any headers remain for full `FramingState` validation.";
        #[inline(always)] const fn is_simple(self) -> bool =>
            self.rem == 0 && (self.flags & Self::FL_NON_HOST_MASK) == 0, "Returns `true` if no remainder headers and no non-`Host` framing/connection flags were recorded.";
    }
    /// Returns the parsed `Content-Length` value, if present.
    #[inline(always)]
    pub const fn content_length(self) -> Option<u64> {
        if self.has_cl() {
            Some(self.cl_val)
        } else {
            None
        }
    }
    /// Returns the recorded `Host` header value span, if present.
    #[inline(always)]
    pub const fn host_span(self) -> Option<Span> {
        if self.has_host() {
            Some(Span { off: self.host_p as u32, len: (self.host_p >> 32) as u32 })
        } else {
            None
        }
    }
}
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
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum NameKind {
    Other,
    Host,
    Expect,
    Connection,
    Upgrade,
    ContentLength,
    Http2Settings,
    TransferEncoding,
}
const FS_RESP: u32 = 1 << 0;
const FS_NO_US: u32 = 1 << 1;
const FS_TE_LIST: u32 = 1 << 2;
const FS_BR: u32 = 1 << 3;
const FS_CRLF: u32 = 1 << 4;
const FS_CL: u32 = 1 << 5;
const FS_TE: u32 = 1 << 6;
pub(crate) const FS_HOST: u32 = 1 << 7;
const FS_CHUNK: u32 = 1 << 8;
const FS_H2: u32 = 1 << 9;
const FS_H2C: u32 = 1 << 10;
const FS_UPG: u32 = 1 << 11;
const FS_HOST_U: u32 = 1 << 12;
const FS_KA: u32 = 1 << 13;
const FS_CLOSE: u32 = 1 << 14;
const FS_CUPG: u32 = 1 << 15;
const FS_EXPECT_100: u32 = 1 << 16;
const FS_BAD_CRLF: u32 = 1 << 17;
pub(crate) const SEC_LEN_MASK_REQ: u32 = 0x2_44d0;
pub(crate) const SEC_LEN_MASK_RESP: u32 = 0x2_4480;
#[inline(always)]
fn parse_cl_fast(vs: &[u8], max_cl: u64) -> Option<u64> {
    (vs.len().wrapping_sub(1) < 19).then(|| parse_cl_le19(vs).filter(|&v| v <= max_cl)).flatten()
}
#[inline(always)]
fn match_conn_known(v: &[u8]) -> u32 {
    match v.len() {
        10 => {
            if let Ok(b) = <&[u8; 10]>::try_from(v) {
                let (w8, w2) = (u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]), u16::from_le_bytes([b[8], b[9]]));
                crate::ret_if!((w8 | 0x2020_2000_2020_2020) == _swar::pack8(b"keep-ali", 0) && (w2 | 0x2020) == u16::from_le_bytes(*b"ve"), FS_KA);
            }
            0
        }
        7 => {
            if let Ok(b) = <&[u8; 7]>::try_from(v) {
                let (w0, w1) = (u32::from_le_bytes([b[0], b[1], b[2], b[3]]), u32::from_le_bytes([b[3], b[4], b[5], b[6]]));
                crate::ret_if!((w0 | 0x2020_2020) == u32::from_le_bytes(*b"upgr") && (w1 | 0x2020_2020) == u32::from_le_bytes(*b"rade"), FS_CUPG);
            }
            0
        }
        5 => {
            if let Ok(b) = <&[u8; 5]>::try_from(v) {
                let w0 = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
                crate::ret_if!((w0 | 0x2020_2020) == u32::from_le_bytes(*b"clos") && (b[4] | 0x20) == b'e', FS_CLOSE);
            }
            0
        }
        _ => 0,
    }
}
#[cold]
#[inline(never)]
fn match_conn_other(v: &[u8]) -> Option<u32> {
    match v.len() {
        0 => return None,
        4 if is_host_name_4(v, 0) => return None,
        14 if _swar::is_content_length_14(v) => return None,
        17 if _swar::is_transfer_encoding_17(v) => return None,
        _ => {}
    }
    tchar_name_valid(v).then_some(0)
}
#[inline(always)]
fn match_conn_fast(v: &[u8]) -> Option<u32> {
    let known = match_conn_known(v);
    crate::ret_if!(known != 0, Some(known));
    match_conn_other(v)
}
#[inline]
pub(crate) fn validate_expect_value(vb: &[u8]) -> Result<bool, SecureError> {
    crate::ret_if!(vb.eq_ignore_ascii_case(b"100-continue"), Ok(true));
    let mut saw_any = false;
    for tok in vb.split(|&b| b == b',').map(crate::trim_ows).filter(|t| !t.is_empty()) {
        saw_any = true;
        ensure!(tok.eq_ignore_ascii_case(b"100-continue"), SecureError::ExpectationFailed);
    }
    ensure!(saw_any, SecureError::ExpectationFailed);
    Ok(true)
}
impl FramingState {
    crate::pub_getters! {
    #[inline] fn new(cfg: &SecureConfig) -> Self => Self::init(false, cfg), "Creates a request framing validator from `cfg`.";
    #[inline] fn new_response(cfg: &SecureConfig) -> Self => Self::init(true, cfg), "Creates a response framing validator from `cfg`.";
    #[inline] error(&self) -> Option<SecureError> => self.error, "Returns the first framing error recorded so far, if any.";
    #[inline] crlf_ok(&self) -> bool => (self.flags & FS_BAD_CRLF) == 0, "Returns `true` if all observed line endings were strict CRLF.";
    }
    crate::pub_getters! {
        #[inline(always)] record_crlf(&mut self, crlf: bool) => self.flags |= u32::from(!crlf) * FS_BAD_CRLF, "Records whether a line ending was strict CRLF.";
    }
    #[inline(always)]
    fn init(resp: bool, c: &SecureConfig) -> Self {
        let f = |b, m| u32::from(b) * m;
        Self {
            error: None,
            flags: f(resp, FS_RESP) | f(c.strict_no_underscores, FS_NO_US) | f(c.allow_te_list, FS_TE_LIST) | f(c.allow_browser_target, FS_BR) | f(c.strict_crlf, FS_CRLF),
            max_name: c.max_name.min(u32::MAX as usize) as u32,
            max_value: c.max_value.min(u32::MAX as usize) as u32,
            max_target: c.max_target.min(u32::MAX as usize) as u32,
            max_cl: c.max_content_length,
            cl_value: 0,
            host_span: Span::default(),
            upgrade_span: Span::default(),
        }
    }
    #[inline]
    pub(crate) fn try_fast_slice(&mut self, vs: Span, vb: &[u8], ver: u8, kind: NameKind) -> bool {
        use NameKind::*;
        match kind {
            Other => true,
            Host if (self.flags & (FS_RESP | FS_HOST)) == 0 => {
                (self.flags, self.host_span) = (self.flags | FS_HOST | FS_HOST_U, vs);
                true
            }
            Host => (self.flags & FS_RESP) != 0,
            Expect => {
                crate::ret_if!((self.flags & FS_RESP) != 0, true);
                if vb.eq_ignore_ascii_case(b"100-continue") {
                    self.flags |= FS_EXPECT_100;
                    return true;
                }
                false
            }
            Connection => match match_conn_fast(vb) {
                Some(b) => {
                    self.flags |= b;
                    true
                }
                None => false,
            },
            ContentLength => {
                (self.flags & FS_CL) == 0
                    && (1..=19).contains(&vb.len())
                    && parse_cl_le19(vb).is_some_and(|cl| {
                        cl <= self.max_cl && {
                            (self.flags, self.cl_value) = (self.flags | FS_CL, cl);
                            true
                        }
                    })
            }
            TransferEncoding => {
                ver == 1 && (self.flags & FS_TE) == 0 && eq_ascii_7(vb, b"chun", b"nked") && {
                    self.flags |= FS_TE | FS_CHUNK;
                    true
                }
            }
            Upgrade => {
                if (self.flags & FS_UPG) == 0 {
                    (self.flags, self.upgrade_span) = (self.flags | FS_UPG, vs);
                }
                if vb.len() == 3 && (vb[0] | 0x20) == b'h' && vb[1] == b'2' && (vb[2] | 0x20) == b'c' {
                    self.flags |= FS_H2C;
                    return true;
                }
                !vb.contains(&b',')
            }
            Http2Settings => {
                self.flags |= FS_H2;
                true
            }
        }
    }
    #[inline(always)]
    fn try_fast_span(&mut self, buf: &[u8], val: Span, ver: u8, k: NameKind) -> bool {
        let vb = if matches!(k, NameKind::Connection | NameKind::ContentLength | NameKind::TransferEncoding | NameKind::Expect | NameKind::Upgrade) { val.get(buf) } else { Some(&[][..]) };
        vb.is_some_and(|s| self.try_fast_slice(val, s, ver, k))
    }
    #[inline(always)]
    fn set_err(&mut self, buf: &[u8], err: SecureError) {
        self.error = self.fail::<()>(buf, err).err();
    }
    #[inline(always)]
    fn header_sec_inline(&mut self, buf: &[u8], name: Span, val: Span, ver: u8) -> bool {
        let Some(nb) = name.get(buf) else {
            self.set_err(buf, SecureError::Parse(ParseError::Invalid));
            return true;
        };
        let k = classify_name_kind(nb);
        crate::ret_if!(k == NameKind::Other, false);
        if !self.try_fast_span(buf, val, ver, k) {
            let skip = matches!(k, NameKind::Http2Settings) || (k == NameKind::Host && (self.flags & FS_RESP) != 0);
            let vb = if skip { Ok(&[][..]) } else { span_bytes(buf, val) };
            if let Err(e) = vb.and_then(|v| self.apply_cold(nb, v, val, ver, (false, k))) {
                self.set_err(buf, e);
            }
        }
        true
    }
    #[inline(never)]
    fn header_sec_outlined(&mut self, buf: &[u8], name: Span, val: Span, ver: u8) -> bool {
        self.header_sec_inline(buf, name, val, ver)
    }
    #[inline(always)]
    fn header_inner<const CHECK_US: bool>(&mut self, buf: &[u8], name: Span, value: Span, ver: u8) {
        crate::ret_if!(self.error.is_some());
        if name.len.wrapping_sub(1) >= self.max_name || value.len > self.max_value {
            self.header_slow(buf, name, value, ver);
            return;
        }
        let (no, nl) = (name.off as usize, name.len as usize);
        if (no as u64 + nl as u64) > buf.len() as u64 {
            self.set_err(buf, SecureError::Parse(ParseError::Invalid));
            return;
        }
        crate::ret_if!(nl <= 17 && SEC_FIRST_BYTE_STATIC[nl] != 0 && maybe_security_header_first_rt(nl, buf[no]) && self.header_sec_outlined(buf, name, value, ver));
        if CHECK_US && !name_has_no_us_fast(buf, no, nl) {
            self.header_slow(buf, name, value, ver);
        }
    }
    /// Feeds one parsed header (value OWS-trimmed) and records the first framing error.
    #[inline(always)]
    pub fn header(&mut self, buf: &[u8], name: Span, value: Span, ver: u8, crlf: bool) {
        self.record_crlf(crlf);
        self.header_inner::<true>(buf, name, value, ver);
    }
    #[inline(always)]
    pub(crate) fn header_no_us(&mut self, buf: &[u8], name: Span, value: Span, ver: u8) {
        self.header_inner::<false>(buf, name, value, ver);
    }
    /// Feeds one parsed header (value OWS-trimmed) whose name is already SWAR/SIMD-proven free of `'_'`.
    #[doc(hidden)]
    #[inline(always)]
    pub fn header_no_underscores(&mut self, buf: &[u8], name: Span, value: Span, ver: u8, crlf: bool) {
        self.record_crlf(crlf);
        self.header_no_us(buf, name, value, ver);
    }
    #[inline(always)]
    fn try_host_4(&mut self, buf: &[u8], h: &Header, no: usize, ver: u8) -> bool {
        crate::ret_if!(!is_host_name_4(buf, no), true);
        if (self.flags & (FS_RESP | FS_HOST)) == 0 {
            (self.flags, self.host_span) = (self.flags | FS_HOST | FS_HOST_U, h.value);
            true
        } else if (self.flags & FS_RESP) != 0 {
            true
        } else {
            self.header_slow(buf, h.name, h.value, ver);
            self.error.is_none()
        }
    }
    #[inline(never)]
    fn headers_no_us_loop(&mut self, buf: &[u8], headers: &[Header], ver: u8) {
        let (mn, mv, blen) = (self.max_name, self.max_value, buf.len() as u64);
        for h in headers {
            let nl_u32 = h.name.len;
            if (nl_u32.wrapping_sub(1) >= mn) | (h.value.len > mv) {
                self.header_slow(buf, h.name, h.value, ver);
                crate::ret_if!(self.error.is_some());
                continue;
            }
            let (nl, no) = (nl_u32 as usize, h.name.off as usize);
            if nl == 4 {
                if (no as u64 + 4) > blen {
                    self.set_err(buf, SecureError::Parse(ParseError::Invalid));
                    return;
                } else if !self.try_host_4(buf, h, no, ver) {
                    return;
                }
            } else if nl <= 17 && SEC_FIRST_BYTE_STATIC[nl] != 0 {
                if (no as u64 + nl as u64) > blen {
                    self.set_err(buf, SecureError::Parse(ParseError::Invalid));
                    return;
                } else if maybe_security_header_first_rt(nl, buf[no]) {
                    self.header_sec_inline(buf, h.name, h.value, ver);
                    crate::ret_if!(self.error.is_some());
                }
            }
        }
    }
    /// Feeds a batch of headers whose names are already proven free of `'_'`.
    #[inline(never)]
    pub fn headers_no_underscores(&mut self, buf: &[u8], headers: &[Header], ver: u8) {
        crate::ret_if!(self.error.is_some() || headers.is_empty());
        if headers.len() == 1 {
            let h = &headers[0];
            let no = h.name.off as usize;
            if h.name.len == 4 && h.value.len <= self.max_value && self.max_name >= 4 && (no as u64 + 4) <= buf.len() as u64 {
                self.try_host_4(buf, h, no, ver);
                return;
            }
        }
        self.headers_no_us_loop(buf, headers, ver);
    }
    /// Feeds one raw `(name, value)` byte slice pair for framing-only validation (OWS-trims `value`).
    #[inline]
    pub fn header_pair(&mut self, name: &[u8], value: &[u8], ver: u8) {
        if self.error.is_some() {
            return;
        } else if name.len() > self.max_name as usize || value.len() > self.max_value as usize {
            self.error = Some(SecureError::TooLarge);
            return;
        }
        if name.is_empty() {
            self.error = Some(SecureError::MalformedHeaderName);
            return;
        }
        let us = has_underscore_fast(name);
        let kind = if us || !maybe_security_header_first_rt(name.len(), name[0]) { NameKind::Other } else { classify_name_kind(name) };
        crate::ret_if!(kind == NameKind::Other && !us);
        let vb = trim_slice(value, 0).0;
        crate::ret_if!(!us && kind != NameKind::Host && self.try_fast_slice(Span::default(), vb, ver, kind));
        if let Err(e) = self.apply_cold(name, vb, Span::default(), ver, (us, kind)) {
            self.error = Some(e);
        }
    }
    /// Finalizes framing-only rules (CL/TE conflicts, TE completion, version, status) returning `(content_length, is_chunked)`.
    #[inline(always)]
    pub fn finish_framing(&self, ver: u8, status: Option<u16>) -> Result<(Option<u64>, bool), SecureError> {
        use SecureError::*;
        let (f, has) = (self.flags, |b| (self.flags & b) != 0);
        ensure!(ver <= 1, Parse(ParseError::Invalid));
        if let Some(e) = self.error {
            return Err(e);
        }
        let (cl, te) = (has(FS_CL), has(FS_TE));
        ensure!(!(cl && te), ContentLengthAndTransferEncoding);
        ensure!((f & (FS_TE | FS_CHUNK)) != FS_TE, MalformedTransferEncoding);
        if has(FS_RESP) {
            ensure!(!matches!(status, Some(s) if ((s < 200 || s == 204) && (cl || te)) || (s == 304 && te)), UnexpectedBody);
        }
        Ok((cl.then_some(self.cl_value), has(FS_CHUNK)))
    }
    crate::pub_getters! {
        #[inline(always)] #[doc(hidden)] const fn _empty_fused() -> FusedScan => FusedScan::empty(), "Returns an empty fused scan result for messages with no security-relevant headers.";
    }
    #[doc = "Seeds already-scanned fused framing flags and Content-Length before feeding remaining security headers."]
    #[doc(hidden)]
    #[inline(always)]
    pub fn _seed_fused(&mut self, scan: FusedScan, host_span: Option<Span>) {
        if let Some(cl_val) = scan.content_length() {
            self.flags |= FS_CL;
            self.cl_value = cl_val;
        }
        if scan.is_chunked() {
            self.flags |= FS_TE | FS_CHUNK;
        }
        self.flags |= u32::from(scan.flags & FusedScan::FL_CONN_MASK) << 13;
        if let Some(hs) = host_span {
            self.flags |= FS_HOST;
            self.host_span = hs;
        }
    }
    #[cold]
    #[inline(never)]
    fn scan_fused_other<const IS_RESP: bool>(pre: &[u8], hdr: Header, idx: usize, mut rem: u64) -> Option<u64> {
        let (no, nl_u) = (hdr.name.off as usize, hdr.name.len as usize);
        let ns = pre.get(no..no + nl_u)?;
        if IS_RESP {
            if eq_ascii_7(ns, b"upgr", b"rade") {
                rem |= 1u64 << idx;
            }
        } else {
            rem |= 1u64 << idx;
        }
        Some(rem)
    }
    #[inline(always)]
    fn scan_fused_sec_hdr<const IS_RESP: bool>(pre: &[u8], hdr: Header, idx: usize, (no, nl, b0): (usize, usize, u8), (ver, code, max_cl, allow_te): (u8, u16, u64, bool), scan: &mut FusedScan) -> bool {
        match nl {
            4 if !IS_RESP => {
                let Some(b) = pre.get(no..no + 4).and_then(|s| <&[u8; 4]>::try_from(s).ok()) else {
                    return false;
                };
                if (u32::from_le_bytes(*b) | 0x2020_2020) == u32::from_le_bytes(*b"host") {
                    crate::ret_if!(scan.has_host(), false);
                    scan.flags |= FusedScan::FL_HOST;
                    scan.host_p = (hdr.value.off as u64) | ((hdr.value.len as u64) << 32);
                }
            }
            10 => {
                let Some(b) = pre.get(no..no + 10).and_then(|s| <&[u8; 10]>::try_from(s).ok()) else {
                    return false;
                };
                if (u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]) | _swar::LOWER) == u64::from_le_bytes(*b"connecti") && (u16::from_le_bytes([b[8], b[9]]) | 0x2020) == u16::from_le_bytes(*b"on") {
                    let Some(vs) = hdr.value.get(pre) else {
                        return false;
                    };
                    if let Some(bits) = match_conn_fast(vs)
                        && (bits & FS_CUPG) == 0
                    {
                        scan.flags |= (bits >> 13) as u8;
                    } else {
                        scan.rem |= 1u64 << idx;
                    }
                }
            }
            14 => {
                let Some(&b) = pre.get(no..).and_then(<[u8]>::first_chunk::<14>) else {
                    return false;
                };
                if b0 == b'c' {
                    let w0 = u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]);
                    let w1 = u64::from_le_bytes([b[6], b[7], b[8], b[9], b[10], b[11], b[12], b[13]]);
                    if (w0 | 0x0020_2020_2020_2020) == _swar::pack8(b"content-length", 0) && (w1 | 0x2020_2020_2020_0020) == _swar::pack8(b"content-length", 6) {
                        crate::ret_if!(scan.has_cl() || (IS_RESP && (code < 200 || code == 204)), false);
                        let Some(cl) = hdr.value.get(pre).and_then(|vs| parse_cl_fast(vs, max_cl)) else {
                            return false;
                        };
                        scan.cl_val = cl;
                        scan.flags |= FusedScan::FL_CL;
                    }
                } else if !IS_RESP {
                    let Some(rem) = Self::scan_fused_other::<IS_RESP>(pre, hdr, idx, scan.rem) else {
                        return false;
                    };
                    scan.rem = rem;
                }
            }
            17 => {
                let Some(&b) = pre.get(no..).and_then(<[u8]>::first_chunk::<17>) else {
                    return false;
                };
                let w0 = u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]);
                let w1 = u64::from_le_bytes([b[9], b[10], b[11], b[12], b[13], b[14], b[15], b[16]]);
                if b[8] == b'-' && (w0 | _swar::LOWER) == _swar::pack8(b"transfer-encoding", 0) && (w1 | _swar::LOWER) == _swar::pack8(b"transfer-encoding", 9) {
                    crate::ret_if!(scan.is_chunked() || ver != 1 || (IS_RESP && (code < 200 || code == 204 || code == 304)), false);
                    let Some(vs) = hdr.value.get(pre) else {
                        return false;
                    };
                    if eq_ascii_7(vs, b"chun", b"nked") {
                        crate::ret_if!(allow_te && scan.rem != 0, false);
                        scan.flags |= FusedScan::FL_TE_CHUNKED;
                    } else {
                        return false;
                    }
                }
            }
            6 if !IS_RESP => {
                let Some(rem) = Self::scan_fused_other::<IS_RESP>(pre, hdr, idx, scan.rem) else {
                    return false;
                };
                scan.rem = rem;
            }
            7 => {
                let Some(rem) = Self::scan_fused_other::<IS_RESP>(pre, hdr, idx, scan.rem) else {
                    return false;
                };
                scan.rem = rem;
            }
            _ => {}
        }
        true
    }
    #[doc = "Fast masked header framing scan using a precomputed `sec_mask` from the SIMD fused pass (works identically in `std` and `no_std`)."]
    #[doc(hidden)]
    #[inline(never)]
    pub fn _scan_fused_masked<const IS_RESP: bool>(pre: &[u8], init: &[Header], mut sec_mask: u64, ver: u8, code: u16, g: &SecureConfig) -> Option<FusedScan> {
        crate::ret_if!(init.len() > 64, None);
        let (max_cl, allow_te) = (g.max_content_length, g.allow_te_list);
        let (mut host_p, mut cl_val, mut rem, mut flags) = (0u64, 0u64, 0u64, 0u8);
        while sec_mask != 0 {
            let idx = sec_mask.trailing_zeros() as usize;
            sec_mask &= sec_mask - 1;
            let &hdr = init.get(idx)?;
            let (no, nl) = (hdr.name.off as usize, hdr.name.len as usize);
            if !IS_RESP && nl == 4 {
                let b = pre.get(no..no + 4).and_then(|s| <&[u8; 4]>::try_from(s).ok())?;
                if (u32::from_le_bytes(*b) | 0x2020_2020) == u32::from_le_bytes(*b"host") {
                    crate::ret_if!((flags & FusedScan::FL_HOST) != 0, None);
                    flags |= FusedScan::FL_HOST;
                    host_p = (hdr.value.off as u64) | ((hdr.value.len as u64) << 32);
                }
            } else if nl == 10 {
                let b = pre.get(no..no + 10).and_then(|s| <&[u8; 10]>::try_from(s).ok())?;
                if (u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]) | _swar::LOWER) == u64::from_le_bytes(*b"connecti") && (u16::from_le_bytes([b[8], b[9]]) | 0x2020) == u16::from_le_bytes(*b"on") {
                    let vs = hdr.value.get(pre)?;
                    if let Some(bits) = match_conn_fast(vs)
                        && (bits & FS_CUPG) == 0
                    {
                        flags |= (bits >> 13) as u8;
                    } else {
                        rem |= 1u64 << idx;
                    }
                }
            } else if nl == 14 {
                let &b = pre.get(no..).and_then(<[u8]>::first_chunk::<14>)?;
                let b0 = b[0] | 0x20;
                if b0 == b'c' {
                    let w0 = u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]);
                    let w1 = u64::from_le_bytes([b[6], b[7], b[8], b[9], b[10], b[11], b[12], b[13]]);
                    if (w0 | 0x0020_2020_2020_2020) == _swar::pack8(b"content-length", 0) && (w1 | 0x2020_2020_2020_0020) == _swar::pack8(b"content-length", 6) {
                        crate::ret_if!((flags & FusedScan::FL_CL) != 0 || (IS_RESP && (code < 200 || code == 204)), None);
                        cl_val = hdr.value.get(pre).and_then(|vs| parse_cl_fast(vs, max_cl))?;
                        flags |= FusedScan::FL_CL;
                    }
                } else if !IS_RESP && b0 == b'h' {
                    rem = Self::scan_fused_other::<IS_RESP>(pre, hdr, idx, rem)?;
                }
            } else if nl == 17 {
                let &b = pre.get(no..).and_then(<[u8]>::first_chunk::<17>)?;
                if (b[0] | 0x20) == b't' {
                    let w0 = u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]);
                    let w1 = u64::from_le_bytes([b[9], b[10], b[11], b[12], b[13], b[14], b[15], b[16]]);
                    if b[8] == b'-' && (w0 | _swar::LOWER) == _swar::pack8(b"transfer-encoding", 0) && (w1 | _swar::LOWER) == _swar::pack8(b"transfer-encoding", 9) {
                        crate::ret_if!((flags & FusedScan::FL_TE_CHUNKED) != 0 || ver != 1 || (IS_RESP && (code < 200 || code == 204 || code == 304)), None);
                        let vs = hdr.value.get(pre)?;
                        crate::ret_if!(!eq_ascii_7(vs, b"chun", b"nked") || (allow_te && rem != 0), None);
                        flags |= FusedScan::FL_TE_CHUNKED;
                    }
                }
            } else if nl == 7 || (!IS_RESP && nl == 6) {
                let b0 = *pre.get(no)? | 0x20;
                if b0 == SEC_FIRST_BYTE_STATIC[nl] {
                    rem = Self::scan_fused_other::<IS_RESP>(pre, hdr, idx, rem)?;
                }
            }
        }
        ((flags & FusedScan::FL_CL_TE_MASK) != FusedScan::FL_CL_TE_MASK).then_some(FusedScan { host_p, cl_val, rem, flags })
    }
    #[doc = "Fast fused header framing scan for SIMD-validated underscore-free headers (works identically in `std` and `no_std`)."]
    #[doc(hidden)]
    #[cold]
    #[inline(never)]
    pub fn _scan_fused_fast<const IS_RESP: bool>(pre: &[u8], init: &[Header], ver: u8, code: u16, g: &SecureConfig) -> Option<FusedScan> {
        crate::ret_if!(init.len() > 64, None);
        let (max_n, max_v) = (g.max_name, g.max_value);
        crate::ret_if!(max_n < 17, None);
        crate::ret_if!(pre.len() > max_v && init.iter().any(|h| (h.value.len as usize) > max_v), None);
        let len_bits = if IS_RESP { SEC_LEN_MASK_RESP } else { SEC_LEN_MASK_REQ };
        let (mut scan, cfg, check_max_n) = (FusedScan::empty(), (ver, code, g.max_content_length, g.allow_te_list), pre.len() > max_n);
        for (idx, &hdr) in init.iter().enumerate() {
            let nl = hdr.name.len as usize;
            if nl <= 17 {
                if ((len_bits >> nl) & 1) != 0 {
                    let no = hdr.name.off as usize;
                    let b0 = *pre.get(no)? | 0x20;
                    crate::ret_if!((b0 == SEC_FIRST_BYTE_STATIC[nl] || (!IS_RESP && nl == 14 && b0 == b'h')) && !Self::scan_fused_sec_hdr::<IS_RESP>(pre, hdr, idx, (no, nl, b0), cfg, &mut scan), None);
                }
            } else if check_max_n && nl > max_n {
                return None;
            }
        }
        ((scan.flags & FusedScan::FL_CL_TE_MASK) != FusedScan::FL_CL_TE_MASK).then_some(scan)
    }
    #[cold]
    #[inline(never)]
    fn fail<T>(&mut self, buf: &[u8], fallback: SecureError) -> Result<T, SecureError> {
        if (self.flags & FS_HOST_U) != 0 {
            self.flags &= !FS_HOST_U;
            let err = match span_bytes(buf, self.host_span) {
                Ok(hb) if host_valid(hb) => None,
                Ok(_) => Some(SecureError::MalformedHost),
                Err(e) => Some(e),
            };
            if let Some(e) = err {
                self.error = Some(e);
                return Err(e);
            }
        }
        Err(fallback)
    }
    #[cold]
    #[inline(never)]
    fn header_slow(&mut self, buf: &[u8], name: Span, val: Span, ver: u8) {
        if name.len > self.max_name || val.len > self.max_value {
            self.set_err(buf, SecureError::TooLarge);
            return;
        }
        if name.len == 0 {
            self.set_err(buf, SecureError::MalformedHeaderName);
            return;
        }
        let Some(nb) = name.get(buf) else {
            self.set_err(buf, SecureError::Parse(ParseError::Invalid));
            return;
        };
        let (us, k) = classify_name_trusted(buf, name.off as usize, name.len as usize);
        crate::ret_if!(k == NameKind::Other && !us);
        let skip = matches!(k, NameKind::Other | NameKind::Http2Settings) || (k == NameKind::Host && (self.flags & FS_RESP) != 0);
        let vb = if skip { Ok(&[][..]) } else { span_bytes(buf, val) };
        if let Err(e) = vb.and_then(|v| self.apply_cold(nb, v, val, ver, (us, k))) {
            self.set_err(buf, e);
        }
    }
    #[cold]
    #[inline(never)]
    pub(crate) fn apply_cold(&mut self, nb: &[u8], vb: &[u8], vs: Span, ver: u8, (us, kind): (bool, NameKind)) -> Result<(), SecureError> {
        use {NameKind::*, SecureError::*};
        if us {
            reject_if_forbidden_underscore(nb, (self.flags & FS_NO_US) != 0)?;
        }
        match kind {
            Host if (self.flags & FS_RESP) == 0 => {
                ensure!((self.flags & FS_HOST) == 0, DuplicateHost);
                self.flags |= FS_HOST;
                ensure!(host_valid(vb), MalformedHost);
                self.host_span = vs;
            }
            Expect if (self.flags & FS_RESP) == 0 => {
                if validate_expect_value(vb)? {
                    self.flags |= FS_EXPECT_100;
                }
            }
            Connection => {
                for p in vb.split(|&c| c == b',') {
                    let t = trim_slice_slow(p, 0).0;
                    ensure!(
                        !crate::classify_known_header(t).is_some_and(|kh| matches!(kh, crate::KnownHeader::Host | crate::KnownHeader::ContentLength | crate::KnownHeader::TransferEncoding)),
                        ConnectionListsFramingHeader
                    );
                    self.flags |= match_conn_known(t);
                }
            }
            Upgrade => {
                if (self.flags & FS_UPG) == 0 {
                    (self.flags, self.upgrade_span) = (self.flags | FS_UPG, vs);
                }
                self.flags |= u32::from(vb.split(|&b| b == b',').any(|p| trim_slice_slow(p, 0).0.eq_ignore_ascii_case(b"h2c"))) * FS_H2C;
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
                    if te_list_line(vb).ok_or(MalformedTransferEncoding)? {
                        self.flags |= FS_CHUNK;
                    }
                }
            }
            Host | Expect | Other => {}
        }
        Ok(())
    }
    /// Finalizes framing rules and returns `SecureMetadata`.
    #[inline]
    pub fn finish(&self, buf: &[u8], method: Option<Span>, path: Option<Span>, ver: u8, status: Option<u16>) -> Result<SecureMetadata, SecureError> {
        use SecureError::*;
        let (f, has) = (self.flags, |b| (self.flags & b) != 0);
        ensure!(ver <= 1, Parse(ParseError::Invalid));
        ensure!((f & (FS_CRLF | FS_BAD_CRLF)) != (FS_CRLF | FS_BAD_CRLF), BareLineEnding);
        if let Some(e) = self.error {
            return Err(e);
        }
        if has(FS_HOST_U) {
            ensure!(host_valid(span_bytes(buf, self.host_span)?), MalformedHost);
        }
        let (req, host) = (!has(FS_RESP), has(FS_HOST));
        let (content_length, is_chunked) = self.finish_framing(ver, (!req).then_some(status).flatten())?;
        let host_opt = host.then_some(self.host_span);
        if req {
            ensure!(ver != 1 || host, MissingHost);
            let m = match method {
                Some(ms) => {
                    let m = span_bytes(buf, ms)?;
                    ensure!(!((content_length.is_some() | is_chunked) && m == b"CONNECT"), UnexpectedBody);
                    m
                }
                None => b"",
            };
            if let Some(p) = path {
                uri::validate_target(buf, m, p, host_opt, self.max_target as usize, has(FS_BR))?;
            }
        }
        Ok(SecureMetadata {
            content_length,
            is_chunked,
            host: host_opt,
            upgrade: has(FS_UPG).then_some(self.upgrade_span),
            h2c_upgrade: (f & (FS_H2 | FS_H2C)) == (FS_H2 | FS_H2C),
            connection: ConnectionSignals(((f >> 13) & 0x7) as u8),
            expect_100_continue: ver >= 1 && has(FS_EXPECT_100),
        })
    }
}
#[cold]
fn check_eol_slow(buf: &[u8], mut j: usize, blank: bool) -> Result<(), SecureError> {
    while matches!(buf.get(j), Some(b' ' | b'\t')) {
        j += 1;
    }
    let tail = buf.get(j..).ok_or(SecureError::BareLineEnding)?;
    ensure!(tail.starts_with(if blank { b"\r\n\r\n" } else { b"\r\n" }), SecureError::BareLineEnding);
    Ok(())
}
#[cold]
#[inline(never)]
fn check_eols_slow(buf: &[u8], hs: &[Header], trailing_last: Option<&Header>) -> Result<(), SecureError> {
    for h in hs {
        check_eol_slow(buf, (h.value.off as usize).checked_add(h.value.len as usize).ok_or(SecureError::Parse(ParseError::Invalid))?, false)?;
    }
    if let Some(last) = trailing_last {
        check_eol_slow(buf, (last.value.off as usize).checked_add(last.value.len as usize).ok_or(SecureError::Parse(ParseError::Invalid))?, true)?;
    }
    Ok(())
}
#[inline(always)]
fn finish_trailing_crlf(buf: &[u8], hs: &[Header], checked_up_to: usize, mut crlf_bad: bool, fr: &mut FramingState) -> Result<(), SecureError> {
    if let Some(last) = hs.last() {
        let j = (last.value.off as usize).saturating_add(last.value.len as usize);
        crlf_bad |= buf.len().saturating_sub(j) < 4 || read_le_u32(buf, j) != u32::from_le_bytes(*b"\r\n\r\n");
    }
    if crlf_bad && let Err(e) = check_eols_slow(buf, &hs[checked_up_to..], hs.last()) {
        return fr.fail(buf, e);
    }
    Ok(())
}
#[cold]
#[inline(never)]
fn check_resp_status_sp(buf: &[u8], multi_sp: bool) -> Result<(), SecureError> {
    let mut i = 0usize;
    while i < buf.len() && matches!(buf[i], b'\r' | b'\n') {
        i += 1;
    }
    let rem = &buf[i..];
    crate::ret_if!(rem.len() < 12 || &rem[..7] != b"HTTP/1." || !matches!(rem[7], b'0' | b'1') || rem[8] != b' ', Ok(()));
    let mut p = 9usize;
    if multi_sp {
        while p < rem.len() && rem[p] == b' ' {
            p += 1;
        }
    }
    if p + 3 <= rem.len() && rem[p].is_ascii_digit() && rem[p + 1].is_ascii_digit() && rem[p + 2].is_ascii_digit() && matches!(rem.get(p + 3), Some(b'\r' | b'\n')) {
        return Err(SecureError::Parse(ParseError::Invalid));
    }
    Ok(())
}
#[cold]
#[inline(never)]
fn check_leading_empty_lines(prefix: &[u8], strict_crlf: bool, max_leading: usize) -> Result<(), SecureError> {
    let (mut i, mut lines) = (0usize, 0usize);
    while i < prefix.len() {
        match prefix[i] {
            b'\r' => {
                crate::bail_if!(prefix.get(i + 1) != Some(&b'\n'), SecureError::BareLineEnding);
                lines += 1;
                ensure!(lines <= max_leading, SecureError::TooManyLeadingEmptyLines);
                i += 2;
            }
            b'\n' => {
                crate::bail_if!(strict_crlf, SecureError::BareLineEnding);
                lines += 1;
                ensure!(lines <= max_leading, SecureError::TooManyLeadingEmptyLines);
                i += 1;
            }
            _ => break,
        }
    }
    Ok(())
}
#[cold]
#[inline(never)]
fn check_head_crlf(buf: &[u8], hs: &[Header], method: Option<Span>, path: Option<Span>, max_leading: usize) -> Result<(), SecureError> {
    use SecureError::*;
    let lead = |p: &[u8]| !p.iter().enumerate().any(|(i, &b)| (b == b'\n' && p.get(i.wrapping_sub(1)) != Some(&b'\r')) || (b == b'\r' && p.get(i + 1) != Some(&b'\n')));
    if let Some(ms) = method {
        let mo = ms.off as usize;
        ensure!(mo <= buf.len(), Parse(ParseError::Invalid));
        if mo > 0 {
            check_leading_empty_lines(&buf[..mo], true, max_leading)?;
            ensure!(lead(&buf[..mo]), BareLineEnding);
        }
    }
    if let Some(first) = hs.first() {
        let no = first.name.off as usize;
        ensure!(no <= buf.len(), Parse(ParseError::Invalid));
        if method.is_none() && matches!(buf.first(), Some(b'\n' | b'\r')) {
            check_leading_empty_lines(&buf[..no], true, max_leading)?;
        }
        let bare = no > 0 && buf.get(no.wrapping_sub(2)..no) != Some(b"\r\n") && matches!(buf[no - 1], b'\n' | b'\r');
        ensure!(!bare && (method.is_some() || !matches!(buf.first(), Some(b'\n' | b'\r')) || lead(&buf[..no])), BareLineEnding);
        Ok(())
    } else {
        let st = match path.or(method) {
            Some(p) => (p.off as usize).checked_add(p.len as usize).filter(|&e| e <= buf.len()).ok_or(Parse(ParseError::Invalid))?,
            None => 0,
        };
        check_eol_slow(buf, st + buf[st..].iter().position(|&b| b == b'\r' || b == b'\n').ok_or(BareLineEnding)?, true)
    }
}
#[cold]
#[inline(never)]
fn validate_any_method(m: &[u8]) -> Result<(), SecureError> {
    ensure!(!m.is_empty() && tchar_name_valid(m), SecureError::MalformedMethod);
    Ok(())
}
#[inline(always)]
pub(crate) fn validate_method_slice(m: &[u8], config: &SecureConfig) -> Result<(), SecureError> {
    crate::ret_if!(config.allow_any_method, validate_any_method(m));
    ensure!(is_standard_method(m), SecureError::UnknownMethod);
    Ok(())
}
crate::pub_getters! {
    #[inline(always)] fn validate_method(buf: &[u8], method: Span, config: &SecureConfig) -> Result<(), SecureError> =>
        validate_method_slice(span_bytes(buf, method)?, config), "Validates a request method against the 9-method whitelist (or tchar token syntax if `allow_any_method`).";
}
static SEC_FIRST_BITS: crate::Aligned64<[u32; 16]> = crate::Aligned64({
    let mut t = [0u32; 16];
    t[3] = 1 << (b'h' & 31);
    t[5] = 1 << (b'e' & 31);
    t[6] = 1 << (b'u' & 31);
    t[9] = 1 << (b'c' & 31);
    t[13] = (1 << (b'c' & 31)) | (1 << (b'h' & 31));
    t
});
#[cold]
#[inline(never)]
fn scan_fast_sec_other<const RESP: bool>(nl: usize, b0: u8) -> bool {
    let b0 = b0 | 0x20;
    !((nl == 6 && !RESP && b0 == b'e') || (nl == 7 && b0 == b'u'))
}
#[cold]
#[inline(never)]
fn scan_long_name_bad<const TRUSTED: bool>(n: &[u8]) -> u32 {
    let mut acc = [0u8; 16];
    let (chunks, _) = n.as_chunks::<16>();
    for c in chunks {
        acc = or16(acc, if TRUSTED { us16(c) } else { bad_alnum(c) });
    }
    let tail = chunk16(n, n.len() - 16);
    acc = or16(acc, if TRUSTED { us16(tail) } else { bad_alnum(tail) });
    u32::from(is_nonzero16(acc))
}
#[derive(Clone, Copy)]
struct FastResume {
    start_idx: usize,
    flags: u32,
    host_p: u64,
    cl_value: u64,
}
enum FastScan {
    Done(u32, u64, u64),
    Bail(FastResume),
}
#[inline]
fn scan_fast_headers_inner<const TRUSTED: bool, const RESP: bool>(buf: &[u8], hs: &[Header], no0: usize, max_name: usize, max_cl: u64, ver: u8) -> FastScan {
    let (blen, lim16, lim2) = (buf.len(), buf.len() - 16, (buf.len() - 2) as u64);
    let (mut flags, mut host_p, mut cl_value, mut prev_end) = (0u32, 0u64, 0u64, no0);
    let mut bail_idx = usize::MAX;
    for (idx, h) in hs.iter().enumerate() {
        let (no, nl) = (h.name.off as usize, h.name.len as usize);
        let ve_u64 = h.value.off as u64 + h.value.len as u64;
        if ve_u64 > lim2 {
            bail_idx = idx;
            break;
        }
        let ve = ve_u64 as usize;
        let mut line_bad = (read_le_u16(buf, ve) ^ u16::from_le_bytes(*b"\r\n")) as u32;
        let mut name_bad = [0u8; 16];
        if !TRUSTED {
            let (vo, vl) = (h.value.off as usize, h.value.len as usize);
            line_bad |= u32::from((no < prev_end) | ((vo as u64) < (no as u64 + nl as u64)));
            prev_end = ve + 2;
            if vl > 0 {
                if vl <= 16 && vo <= lim16 {
                    name_bad = zip_bytes16(bad_val_fast(chunk16(buf, vo)), LEN_MASK[vl], |x, y| x & y);
                } else if !crate::is_all_vchar_sp(&buf[vo..ve]) {
                    bail_idx = idx;
                    break;
                }
                line_bad |= u32::from((buf[vo] == b' ') | (buf[ve - 1] == b' '));
            }
        }
        if nl.wrapping_sub(1) < 16 {
            if no > lim16 {
                bail_idx = idx;
                break;
            }
            let c = chunk16(buf, no);
            if TRUSTED {
                line_bad |= (byte_mask_16(c, b'_') as u32) & ((1u32 << nl) - 1);
            } else {
                name_bad = or16(name_bad, bad_alnum_mask16(c, &LEN_MASK[nl]));
            }
            if line_bad != 0 || (!TRUSTED && is_nonzero16(name_bad)) {
                bail_idx = idx;
                break;
            }
            if (!RESP || nl >= 7) && ((SEC_FIRST_BITS[nl - 1] >> (c[0] & 31)) & 1) != 0 {
                let (vo, vl) = (h.value.off as usize, h.value.len as usize);
                if !RESP && nl == 4 {
                    if is_host_name_4(c, 0) {
                        if (flags & FS_HOST) != 0 {
                            bail_idx = idx;
                            break;
                        }
                        (flags, host_p) = (flags | FS_HOST, (vo as u64) | ((vl as u64) << 32));
                    }
                } else if nl == 10 {
                    if is_connection_name_10(c, 0) {
                        let Some(b) = match_conn_fast(&buf[vo..ve]) else {
                            bail_idx = idx;
                            break;
                        };
                        flags |= b;
                    }
                } else if nl == 14 {
                    if (c[0] | 0x20) == b'c' {
                        if _swar::is_content_length_14(&buf[no..no + 14]) {
                            let Some(cv) = ((flags & (FS_CL | FS_TE)) == 0).then(|| parse_cl_fast(&buf[vo..ve], max_cl)).flatten() else {
                                bail_idx = idx;
                                break;
                            };
                            (flags, cl_value) = (flags | FS_CL, cv);
                        }
                    } else if !RESP && (c[0] | 0x20) == b'h' {
                        bail_idx = idx;
                        break;
                    }
                } else if !scan_fast_sec_other::<RESP>(nl, c[0]) {
                    bail_idx = idx;
                    break;
                }
            }
        } else {
            if nl == 0 || nl > max_name || (no as u64 + nl as u64) > blen as u64 {
                bail_idx = idx;
                break;
            }
            if nl <= 32 {
                if nl == 17 && (buf[no] | 0x20) == b't' && _swar::is_transfer_encoding_17(&buf[no..no + 17]) {
                    let vo = h.value.off as usize;
                    if line_bad != 0 || (!TRUSTED && is_nonzero16(name_bad)) || (flags & (FS_TE | FS_CL)) != 0 || ver != 1 || !eq_ascii_7(&buf[vo..ve], b"chun", b"nked") {
                        bail_idx = idx;
                        break;
                    }
                    flags |= FS_TE | FS_CHUNK;
                    continue;
                }
                let (c0, c1) = (chunk16(buf, no), chunk16(buf, no + nl - 16));
                if TRUSTED {
                    line_bad |= u32::from(is_nonzero16(or16(us16(c0), us16(c1))));
                } else {
                    name_bad = or16(name_bad, or16(bad_alnum(c0), bad_alnum(c1)));
                }
            } else {
                line_bad |= scan_long_name_bad::<TRUSTED>(&buf[no..no + nl]);
            }
            if line_bad != 0 || (!TRUSTED && is_nonzero16(name_bad)) {
                bail_idx = idx;
                break;
            }
        }
    }
    crate::ret_if!(bail_idx != usize::MAX, FastScan::Bail(FastResume { start_idx: bail_idx, flags, host_p, cl_value }));
    FastScan::Done(flags, host_p, cl_value)
}
#[inline]
fn try_validate_fast<const TRUSTED: bool, const RESP: bool>(
    buf: &[u8], hs: &[Header], cfg: &SecureConfig, ver: u8, method: Option<Span>, path: Option<Span>, status: Option<u16>,
) -> Result<SecureMetadata, Option<FastResume>> {
    let blen = buf.len();
    crate::bail_if!(!cfg.strict_crlf || hs.is_empty() || hs.len() > cfg.max_headers || ver > 1 || blen < 16 || cfg.max_name < 16 || cfg.max_value < blen - 2, None);
    if !RESP {
        if let Some(ms) = method {
            let (mo, ml) = (ms.off as usize, ms.len as usize);
            crate::bail_if!(mo != 0 || cfg.allow_any_method || ml == 0 || ml > blen, None);
            let m = &buf[..ml];
            let ok = (ml == 3 && (read_le_u32(buf, 0) & 0x00ff_ffff) == u32::from_le_bytes(*b"GET\0"))
                || (ml == 4 && read_le_u32(buf, 0) == u32::from_le_bytes(*b"POST"))
                || (is_standard_method(m) && !(ml == 7 && m == b"CONNECT"));
            crate::bail_if!(!ok, None);
        }
        if let Some(p) = path {
            let (po, pl) = (p.off as usize, p.len as usize);
            if pl == 0 || (po as u64 + pl as u64) > blen as u64 || pl > cfg.max_target || buf[po] != b'/' || !(uri::origin_target_fast(buf, po, pl) || uri::origin_target_fallback(buf, po, pl, cfg.allow_browser_target)) {
                return Err(None);
            }
        }
    }
    let no0 = hs[0].name.off as usize;
    if no0 < 2 || no0 > blen || read_le_u16(buf, no0 - 2) != u16::from_le_bytes(*b"\r\n") || ((RESP || method.is_none()) && matches!(buf[0], b'\n' | b'\r')) || (RESP && !cfg.allow_missing_reason_sp && buf[12] != b' ') {
        return Err(None);
    }
    let (flags, host_p, cl_value) = match scan_fast_headers_inner::<TRUSTED, RESP>(buf, hs, no0, cfg.max_name, cfg.max_content_length, ver) {
        FastScan::Done(f, hp, cv) => (f, hp, cv),
        FastScan::Bail(r) => return Err(Some(r)),
    };
    let (last, has_cl, is_chunked) = (hs[hs.len() - 1].value, (flags & FS_CL) != 0, (flags & FS_CHUNK) != 0);
    let last_ve = last.off as usize + last.len as usize;
    crate::bail_if!(blen - last_ve < 4 || read_le_u32(buf, last_ve) != u32::from_le_bytes(*b"\r\n\r\n"), Some(FastResume { start_idx: hs.len(), flags, host_p, cl_value }));
    let host = if !RESP {
        let (has_host, hs_span) = ((flags & FS_HOST) != 0, Span { off: host_p as u32, len: (host_p >> 32) as u32 });
        if (ver == 1 && !has_host) || (has_host && !host_valid(&buf[hs_span.off as usize..hs_span.off as usize + hs_span.len as usize])) {
            return Err(Some(FastResume { start_idx: hs.len(), flags, host_p, cl_value }));
        }
        has_host.then_some(hs_span)
    } else {
        crate::bail_if!(matches!(status, Some(s) if ((s < 200 || s == 204) && (has_cl || is_chunked)) || (s == 304 && is_chunked)), Some(FastResume { start_idx: hs.len(), flags, host_p, cl_value }));
        None
    };
    Ok(SecureMetadata { content_length: has_cl.then_some(cl_value), is_chunked, host, upgrade: None, h2c_upgrade: false, connection: ConnectionSignals(((flags >> 13) & 0x7) as u8), expect_100_continue: false })
}
#[inline(never)]
fn validate_entry<const T: bool, const RESP: bool>(buf: &[u8], hs: &[Header], cfg: &SecureConfig, ver: u8, method: Option<Span>, path: Option<Span>, status: Option<u16>) -> Result<SecureMetadata, SecureError> {
    match try_validate_fast::<T, RESP>(buf, hs, cfg, ver, method, path, status) {
        Ok(meta) => Ok(meta),
        Err(resume) => validate_headers_loop::<T, RESP>(buf, hs, cfg, (ver, method, path, status), resume),
    }
}
#[cold]
#[inline(never)]
fn fail_with_eol<T>(buf: &[u8], hs: &[Header], crlf_bad: bool, fr: &mut FramingState, err: SecureError) -> Result<T, SecureError> {
    if crlf_bad && let Err(ce) = check_eols_slow(buf, hs, None) {
        return fr.fail(buf, ce);
    }
    fr.fail(buf, err)
}
#[inline(always)]
fn check_hdr_bounds(h: &Header, blen: u64, mn: usize, mv: usize) -> Result<(usize, usize, usize, usize), SecureError> {
    let (no, nl, vo, vl) = (h.name.off as usize, h.name.len as usize, h.value.off as usize, h.value.len as usize);
    let bad_bounds = ((no as u64 + nl as u64) > blen) | ((vo as u64 + vl as u64) > blen);
    if bad_bounds | (nl.wrapping_sub(1) >= mn) | (vl > mv) {
        return Err(if bad_bounds {
            SecureError::Parse(ParseError::Invalid)
        } else if nl == 0 {
            SecureError::MalformedHeaderName
        } else {
            SecureError::TooLarge
        });
    }
    Ok((no, nl, vo, vo + vl))
}
#[cold]
#[inline(never)]
fn scan_trusted_headers<const RESP: bool>(buf: &[u8], hs: &[Header], fr: &mut FramingState, ver: u8, crlf: bool, start_idx: usize) -> Result<(), SecureError> {
    let (blen, mn, mv, mut crlf_bad, mut crlf_checked) = (buf.len() as u64, fr.max_name as usize, fr.max_value as usize, false, start_idx);
    for (idx, h) in hs.iter().enumerate().skip(start_idx) {
        let (no, nl, vo, ve) = match check_hdr_bounds(h, blen, mn, mv) {
            Ok(v) => v,
            Err(e) => return fail_with_eol(buf, &hs[crlf_checked..idx], crlf_bad, fr, e),
        };
        if crlf {
            crlf_bad |= buf.len() - ve < 2 || read_le_u16(buf, ve) != u16::from_le_bytes(*b"\r\n");
        }
        let no_us = if nl <= 16 && buf.len() - no >= 16 { !has_us_le16(chunk16(buf, no), nl) } else { name_has_no_us_fast(buf, no, nl) };
        if no_us {
            crate::cont_if!(!_swar::maybe_security_header_first(nl, buf[no]));
            if !RESP && nl == 4 && is_host_name_4(buf, no) && (fr.flags & FS_HOST) == 0 {
                (fr.flags, fr.host_span) = (fr.flags | FS_HOST | FS_HOST_U, h.value);
                continue;
            }
            if nl == 10
                && is_connection_name_10(buf, no)
                && let Some(b) = match_conn_fast(&buf[vo..ve])
            {
                fr.flags |= b;
                continue;
            }
        }
        if crlf_bad {
            if let Err(ce) = check_eols_slow(buf, &hs[crlf_checked..=idx], None) {
                return fr.fail(buf, ce);
            }
            (crlf_bad, crlf_checked) = (false, idx + 1);
        }
        if no_us {
            fr.header_sec_outlined(buf, h.name, h.value, ver);
        } else {
            fr.header_slow(buf, h.name, h.value, ver);
        }
        if let Some(e) = fr.error {
            return Err(e);
        }
    }
    if crlf {
        finish_trailing_crlf(buf, hs, crlf_checked, crlf_bad, fr)?;
    }
    Ok(())
}
#[cold]
#[inline(never)]
fn validate_headers_loop<const T: bool, const RESP: bool>(
    buf: &[u8], hs: &[Header], cfg: &SecureConfig, (ver, method, path, status): (u8, Option<Span>, Option<Span>, Option<u16>), resume: Option<FastResume>,
) -> Result<SecureMetadata, SecureError> {
    let mut fr = FramingState::init(RESP, cfg);
    let (blen, mn, mv, crlf) = (buf.len() as u64, cfg.max_name, cfg.max_value, cfg.strict_crlf);
    let (req_method, req_path) = if RESP { (None, None) } else { (method, path) };
    let start_idx = if let Some(r) = resume {
        fr.flags |= r.flags;
        if (r.flags & FS_HOST) != 0 {
            fr.flags |= FS_HOST_U;
            fr.host_span = Span { off: r.host_p as u32, len: (r.host_p >> 32) as u32 };
        }
        if (r.flags & FS_CL) != 0 {
            fr.cl_value = r.cl_value;
        }
        r.start_idx
    } else {
        if !RESP && let Some(ms) = method {
            validate_method(buf, ms, cfg)?;
        }
        ensure!(ver <= 1, SecureError::Parse(ParseError::Invalid));
        ensure!(hs.len() <= cfg.max_headers, SecureError::TooLarge);
        let max_leading = cfg.effective_max_leading_empty_lines();
        if crlf {
            let head_crlf_fast_ok = req_method.is_none_or(|m| m.off == 0)
                && hs.first().is_some_and(|h| {
                    let o = h.name.off as usize;
                    o >= 2 && o <= buf.len() && read_le_u16(buf, o - 2) == u16::from_le_bytes(*b"\r\n") && (req_method.is_some() || !matches!(buf.first(), Some(b'\n' | b'\r')))
                });
            if !head_crlf_fast_ok {
                check_head_crlf(buf, hs, req_method, req_path, max_leading)?;
            }
        } else if let Some(ms) = req_method {
            let mo = ms.off as usize;
            if mo > 0 && mo <= buf.len() {
                check_leading_empty_lines(&buf[..mo], false, max_leading)?;
            }
        } else if matches!(buf.first(), Some(b'\n' | b'\r')) {
            let end = hs.first().map_or(buf.len(), |h| (h.name.off as usize).min(buf.len()));
            check_leading_empty_lines(&buf[..end], false, max_leading)?;
        }
        if RESP && !cfg.allow_missing_reason_sp {
            check_resp_status_sp(buf, cfg.allow_multiple_spaces_in_response_status_delimiters)?;
        }
        0usize
    };
    if T {
        scan_trusted_headers::<RESP>(buf, hs, &mut fr, ver, crlf, start_idx)?;
        return fr.finish(buf, req_method, req_path, ver, if RESP { status } else { None });
    }
    let mut crlf_bad = false;
    for (idx, h) in hs.iter().enumerate().skip(start_idx) {
        let (no, nl, vo, ve) = match check_hdr_bounds(h, blen, mn, mv) {
            Ok(v) => v,
            Err(e) => return fail_with_eol(buf, &hs[start_idx..idx], crlf_bad, &mut fr, e),
        };
        if crlf {
            crlf_bad |= buf.len() - ve < 2 || read_le_u16(buf, ve) != u16::from_le_bytes(*b"\r\n");
        }
        let (vb, s) = trim_slice(&buf[vo..ve], vo);
        let ok = if RESP && cfg.allow_relaxed_header_values {
            if vb.len() <= 16 && buf.len() - s >= 16 {
                !masked_nonzero16(bad_relaxed(chunk16(buf, s)), vb.len())
            } else {
                value_relaxed_free(vb)
            }
        } else if vb.len() <= 16 && buf.len() - s >= 16 {
            !masked_nonzero16(bad_val(chunk16(buf, s)), vb.len())
        } else {
            value_control_free(vb)
        };
        crate::ret_if!(!ok, fail_with_eol(buf, &hs[start_idx..idx + 1], crlf_bad, &mut fr, SecureError::MalformedHeaderValue));
        let (us, nk) = match classify_name_untrusted(buf, no, nl) {
            Ok(p) => p,
            Err(e) => return fail_with_eol(buf, &hs[start_idx..idx + 1], crlf_bad, &mut fr, e),
        };
        if nk != NameKind::Other || us {
            let vs = Span { off: s as u32, len: vb.len() as u32 };
            if (us || !fr.try_fast_slice(vs, vb, ver, nk))
                && let Err(e) = fr.apply_cold(&buf[no..no + nl], vb, vs, ver, (us, nk))
            {
                return fail_with_eol(buf, &hs[start_idx..idx + 1], crlf_bad, &mut fr, e);
            }
        }
    }
    if crlf {
        finish_trailing_crlf(buf, hs, start_idx, crlf_bad, &mut fr)?;
    }
    fr.finish(buf, req_method, req_path, ver, if RESP { status } else { None })
}
#[doc = "Fail-closed response header validator over already-parsed spans."]
#[inline]
pub fn validate_response_headers(buf: &[u8], headers: &[Header], config: &SecureConfig, version: u8, status: Option<u16>) -> Result<SecureMetadata, SecureError> {
    validate_entry::<false, true>(buf, headers, config, version, None, None, status)
}
#[doc = "Response framing validator over spans already syntax-validated by `marbhttp-header`."]
#[inline]
pub fn validate_preparsed_response_headers(buf: &[u8], headers: &[Header], config: &SecureConfig, version: u8, status: Option<u16>) -> Result<SecureMetadata, SecureError> {
    validate_entry::<true, true>(buf, headers, config, version, None, None, status)
}
/// Fail-closed request header validator over already-parsed spans.
///
/// ```
/// use marbhttp_header_secure::{validate_request_headers_strict, Header, SecureConfig, Span}; let raw = b"GET / HTTP/1.1\r\nHost: example.com\r\nContent-Length: 5\r\n\r\n";
/// let hs = [Header { name: Span { off: 16, len: 4 }, value: Span { off: 22, len: 11 } }, Header { name: Span { off: 35, len: 14 }, value: Span { off: 51, len: 1 } }];
/// let m = validate_request_headers_strict(raw, &hs, &SecureConfig::default(), Some(Span { off: 4, len: 1 }), 1, Some(Span { off: 0, len: 3 })).unwrap();
/// assert_eq!((m.content_length, m.host.unwrap().as_slice(raw)), (Some(5), b"example.com".as_slice()));
/// ```
#[inline]
pub fn validate_request_headers_strict(buf: &[u8], headers: &[Header], config: &SecureConfig, path: Option<Span>, version: u8, method: Option<Span>) -> Result<SecureMetadata, SecureError> {
    validate_entry::<false, false>(buf, headers, config, version, method, path, None)
}
#[doc = "Request framing validator over spans already syntax-validated by `marbhttp-header`."]
#[inline]
pub fn validate_preparsed_request_headers(buf: &[u8], headers: &[Header], config: &SecureConfig, path: Option<Span>, version: u8, method: Option<Span>) -> Result<SecureMetadata, SecureError> {
    validate_entry::<true, false>(buf, headers, config, version, method, path, None)
}
#[inline]
pub(crate) fn finish_short_secure_headers(buf: &[u8], hdrs: &[Header], host: Option<Span>, code: Option<u16>, g: &SecureConfig) -> Option<SecureMetadata> {
    let (mut cl, mut flags) = (None, 0u32);
    for h in hdrs {
        let nl = h.name.len as usize;
        match nl {
            10 => {
                let no = h.name.off as usize;
                if is_connection_name_10(buf, no) {
                    let b = match_conn_fast(h.value.as_slice(buf))?;
                    crate::ret_if!((b & FS_CUPG) != 0, None);
                    flags |= b;
                }
            }
            14 => {
                let no = h.name.off as usize;
                let name = &buf[no..no + 14];
                if _swar::is_content_length_14(name) {
                    crate::ret_if!(cl.is_some() || code.is_some_and(|c| c < 200 || c == 204), None);
                    cl = Some(parse_cl_fast(h.value.as_slice(buf), g.max_content_length)?);
                } else if (name[0] | 0x20) == b'h' {
                    return None;
                }
            }
            6 | 7 | 17 if _swar::maybe_security_header_first(nl, buf[h.name.off as usize]) => return None,
            _ => {}
        }
    }
    Some(SecureMetadata::_new(cl, false, host, None, false, ConnectionSignals(((flags >> 13) & 0x7) as u8)))
}
#[doc = "Obfuscated-header matching bitmask for RFC 9110 §6.5.1 forbidden trailer names."]
#[doc(hidden)]
pub const OBF_TRAILER: u8 = 1;
#[doc = "Obfuscated-header matching bitmask for HTTP/1.x framing/hop-by-hop security headers."]
#[doc(hidden)]
pub const OBF_FRAMING: u8 = 2;
#[doc = "Obfuscated-header matching bitmask for headers forbidden inside `Connection`."]
#[doc(hidden)]
pub const OBF_CONN: u8 = 4;
const OBF_F: u8 = OBF_TRAILER | OBF_FRAMING;
const OBF_C: u8 = OBF_TRAILER | OBF_FRAMING | OBF_CONN;
const FORBIDDEN_TRAILERS_DATA: [(&[u8], u8); 41] = [
    (b"te", OBF_F),
    (b"age", OBF_TRAILER),
    (b"via", OBF_TRAILER),
    (b"date", OBF_TRAILER),
    (b"host", OBF_C),
    (b"vary", OBF_TRAILER),
    (b"range", OBF_TRAILER),
    (b"cookie", OBF_TRAILER),
    (b"expect", OBF_TRAILER),
    (b"pragma", OBF_TRAILER),
    (b"expires", OBF_TRAILER),
    (b"trailer", OBF_TRAILER),
    (b"upgrade", OBF_F),
    (b"warning", OBF_TRAILER),
    (b"if-match", OBF_TRAILER),
    (b"if-range", OBF_TRAILER),
    (b"location", OBF_TRAILER),
    (b"forwarded", OBF_TRAILER),
    (b"connection", OBF_F),
    (b"keep-alive", OBF_F),
    (b"set-cookie", OBF_TRAILER),
    (b"retry-after", OBF_TRAILER),
    (b"content-type", OBF_TRAILER),
    (b"max-forwards", OBF_TRAILER),
    (b"authorization", OBF_TRAILER),
    (b"cache-control", OBF_TRAILER),
    (b"content-range", OBF_TRAILER),
    (b"if-none-match", OBF_TRAILER),
    (b"content-length", OBF_C),
    (b"http2-settings", OBF_F),
    (b"content-encoding", OBF_TRAILER),
    (b"content-location", OBF_TRAILER),
    (b"proxy-connection", OBF_F),
    (b"www-authenticate", OBF_TRAILER),
    (b"if-modified-since", OBF_TRAILER),
    (b"transfer-encoding", OBF_C),
    (b"proxy-authenticate", OBF_TRAILER),
    (b"authentication-info", OBF_TRAILER),
    (b"if-unmodified-since", OBF_TRAILER),
    (b"proxy-authorization", OBF_TRAILER),
    (b"proxy-authentication-info", OBF_TRAILER),
];
const FORBIDDEN_COUNT: usize = FORBIDDEN_TRAILERS_DATA.len();
const FORBIDDEN_BUF_LEN: usize = {
    let (mut len, mut i) = (0usize, 0usize);
    while i < FORBIDDEN_COUNT {
        len += FORBIDDEN_TRAILERS_DATA[i].0.len();
        i += 1;
    }
    len
};
#[repr(C, align(64))]
struct PackedForbiddenTrailers {
    buf: [u8; FORBIDDEN_BUF_LEN],
    offsets: [u16; FORBIDDEN_COUNT + 1],
    masks: [u8; FORBIDDEN_COUNT],
}
impl PackedForbiddenTrailers {
    #[inline(always)]
    fn entry(&self, idx: usize) -> (&[u8], u8) {
        (&self.buf[self.offsets[idx] as usize..self.offsets[idx + 1] as usize], self.masks[idx])
    }
}
static FORBIDDEN_TRAILERS: PackedForbiddenTrailers = {
    let (mut buf, mut offsets, mut masks, mut pos, mut i) = ([0u8; FORBIDDEN_BUF_LEN], [0u16; FORBIDDEN_COUNT + 1], [0u8; FORBIDDEN_COUNT], 0usize, 0usize);
    while i < FORBIDDEN_COUNT {
        let (s, m) = FORBIDDEN_TRAILERS_DATA[i];
        (offsets[i], masks[i]) = (pos as u16, m);
        let mut j = 0;
        while j < s.len() {
            buf[pos + j] = s[j];
            j += 1;
        }
        pos += s.len();
        i += 1;
    }
    offsets[FORBIDDEN_COUNT] = pos as u16;
    PackedForbiddenTrailers { buf, offsets, masks }
};
const FORBIDDEN_PREFILTER: (u32, u32, u32) = {
    let (mut lens, mut firsts, mut lasts, mut i) = (0u32, 0u32, 0u32, 0usize);
    while i < FORBIDDEN_COUNT {
        let s = FORBIDDEN_TRAILERS_DATA[i].0;
        (lens, firsts, lasts, i) = (lens | (1u32 << s.len()), firsts | (1u32 << (s[0] & 0x1F)), lasts | (1u32 << (s[s.len() - 1] & 0x1F)), i + 1);
    }
    (lens, firsts, lasts)
};
#[inline(always)]
const fn trailer_phf_key(s: &[u8]) -> u32 {
    (s.len() as u32) | (((s[0] | 0x20) as u32) << 6) | (((s[1] | 0x20) as u32) << 14) | (((s[s.len() - 1] | 0x20) as u32) << 22)
}
const TRAILER_PHF_PAIR: (u32, [u8; 128]) = {
    let mut mul = 0x9e37_79b1u32;
    loop {
        let (mut tbl, mut i, mut ok) = ([0xFFu8; 128], 0usize, true);
        while i < FORBIDDEN_COUNT {
            let slot = (trailer_phf_key(FORBIDDEN_TRAILERS_DATA[i].0).wrapping_mul(mul) >> 25) as usize;
            if tbl[slot] != 0xFF {
                ok = false;
                break;
            }
            tbl[slot] = i as u8;
            i += 1;
        }
        if ok {
            break (mul, tbl);
        }
        mul = mul.wrapping_add(2);
    }
};
const TRAILER_PHF_MUL: u32 = TRAILER_PHF_PAIR.0;
static TRAILER_PHF: crate::Aligned64<[u8; 128]> = crate::Aligned64(TRAILER_PHF_PAIR.1);
#[cold]
#[inline(never)]
fn is_forbidden_trailer_match(name: &[u8]) -> bool {
    let idx = TRAILER_PHF[(trailer_phf_key(name).wrapping_mul(TRAILER_PHF_MUL) >> 25) as usize] as usize;
    idx < FORBIDDEN_COUNT && eq_ascii_ci_fast(FORBIDDEN_TRAILERS.entry(idx).0, name)
}
const FORBIDDEN_TRAILER_KNOWN_MASK: u128 = {
    assert!(crate::KnownHeader::COUNT <= 128);
    let (mut mask, mut i) = (0u128, 0usize);
    while i < crate::KnownHeader::COUNT {
        let (name, mut j) = (crate::KnownHeader::ALL[i].as_bytes(), 0usize);
        while j < FORBIDDEN_COUNT {
            if crate::eq_ascii_lower_const(name, FORBIDDEN_TRAILERS_DATA[j].0) {
                mask |= 1u128 << i;
                break;
            }
            j += 1;
        }
        i += 1;
    }
    mask
};
crate::pub_getters! {
    #[inline(always)] const fn is_forbidden_trailer_known(header: crate::KnownHeader) -> bool =>
        ((FORBIDDEN_TRAILER_KNOWN_MASK >> (header as u8)) & 1) != 0, "Returns `true` if `header` is one of the RFC 9110 §6.5.1 forbidden HTTP trailer field names in O(1) via a compile-time bitmask.";
}
#[doc = "Returns `true` if `name` (ASCII case-insensitively) is one of the 41 RFC 9110 §6.5.1 forbidden HTTP trailer field names, using an O(1) first/last/length bitmask prefilter."]
#[inline(always)]
pub fn is_forbidden_trailer_name(name: &[u8]) -> bool {
    let len = name.len();
    (2..32).contains(&len)
        && ((FORBIDDEN_PREFILTER.0 >> len) & 1) != 0
        && ((FORBIDDEN_PREFILTER.1 >> (name[0] & 0x1F)) & 1) != 0
        && ((FORBIDDEN_PREFILTER.2 >> (name[len - 1] & 0x1F)) & 1) != 0
        && is_forbidden_trailer_match(name)
}
#[doc = "O(1) perfect-hash lookup checking if an underscore-containing `name` matches any forbidden target in `kind` after stripping `_` and `-`."]
#[doc(hidden)]
#[cold]
#[inline(never)]
pub fn matches_obfuscated_header(name: &[u8], kind: u8) -> bool {
    let (mut buf, mut len) = ([0u8; 24], 0usize);
    for &b in name {
        if b == b'_' || b == b'-' {
            continue;
        } else if len >= buf.len() {
            return false;
        }
        (buf[len], len) = (b.to_ascii_lowercase(), len + 1);
    }
    crate::ret_if!(len == 0, false);
    let stripped = &buf[..len];
    for idx in 0..FORBIDDEN_COUNT {
        let (target, mask) = FORBIDDEN_TRAILERS.entry(idx);
        crate::ret_if!((mask & kind) != 0 && target.iter().copied().filter(|&b| b != b'-').eq(stripped.iter().copied()), true);
    }
    false
}
/// Zero-copy, `no_std`, `#![forbid(unsafe_code)]` sans-IO HTTP/1.1 connection lifecycle state machine.
pub mod h1_conn {
    use crate::{
        bail_if,
        binary_http::RequestMethod,
        doc_enum, doc_err_enum, doc_struct, ensure,
        types::{is_connect_2xx, is_no_body_response},
        ConnectionSignals, FramingState, SecureError, SecureMetadata, SecureOutcome, SecureResponseOutcome, Span,
    };
    /// Maximum number of concurrent pipelined HTTP/1.1 exchanges tracked in O(1) inline storage.
    pub const MAX_PIPELINE_DEPTH: usize = 16;
    /// Default maximum number of interim `1xx` responses permitted per exchange (DoS guard).
    pub const DEFAULT_MAX_INTERIM_RESPONSES: u8 = 8;
    doc_err_enum! {
        /// Error returned by [`H1Conn`] when an HTTP/1.1 lifecycle invariant or smuggling guard is violated.
        #[non_exhaustive]
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        pub enum H1ConnError {
            InvalidRole => "Operation is not valid for the configured HTTP/1.1 endpoint role.", "invalid operation for HTTP/1.1 role";
            ConnectionClosed => "Connection is already closed or poisoned by a prior error.", "HTTP/1.1 connection closed";
            ConnectionClosing => "Connection is draining toward close and cannot accept new requests.", "HTTP/1.1 connection closing";
            ConnectionUpgraded => "Connection has been handed off via `101 Switching Protocols`.", "HTTP/1.1 connection upgraded";
            ConnectionTunneled => "Connection has been handed off to a `CONNECT` tunnel.", "HTTP/1.1 connection tunneled";
            BodyInProgress => "Previous message body is still in progress and must finish first.", "HTTP/1.1 message body still in progress";
            NoBodyExpected => "Body data or completion was signaled when no body is active.", "no HTTP/1.1 body active";
            IncompleteBody => "Message body ended before reaching its declared `Content-Length`.", "incomplete HTTP/1.1 message body";
            BodyOverflow => "More body bytes were supplied than declared by `Content-Length`.", "HTTP/1.1 body exceeds Content-Length";
            PipelineFull => "Pipelined exchange queue reached its configured maximum depth.", "HTTP/1.1 pipeline queue full";
            PipeliningDisabled => "Pipelined request arrived while pipelining is disabled.", "HTTP/1.1 pipelining disabled";
            UnexpectedResponse => "Received or sent a response with no pending request in flight.", "unexpected HTTP/1.1 response";
            InvalidStatusCode => "HTTP status code was outside the valid `100..=599` range or invalid for this call.", "invalid HTTP/1.1 status code";
            TooManyInterimResponses => "Exchange exceeded the configured maximum number of `1xx` interim responses.", "too many HTTP/1.1 1xx responses";
            UpgradeNotRequested => "`101 Switching Protocols` was sent for a request that did not negotiate an HTTP/1.1 upgrade.", "HTTP/1.1 101 without upgrade request";
            UpgradeWithPipeline => "`101 Switching Protocols` cannot occur while additional pipelined requests are queued.", "HTTP/1.1 101 with pipelined requests";
            UnexpectedEof => "Peer closed the transport while an exchange or framed body was still in flight.", "unexpected EOF on HTTP/1.1 connection";
            InvalidFraming => "Underlying HTTP/1.1 head or `Expect` header failed security validation.", "invalid HTTP/1.1 framing";
        }
    }
    doc_enum! {
        /// Endpoint role of an [`H1Conn`] state machine.
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        pub enum H1Role {
            Server => "HTTP/1.1 server: receives requests, emits interim/final responses.";
            Client => "HTTP/1.1 client: sends requests, receives interim/final responses.";
        }
    }
    doc_enum! {
        /// High-level lifecycle state of an [`H1Conn`].
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        pub enum H1State {
            Idle => "Idle and ready to start a new HTTP/1.1 exchange (reusable if keep-alive is active).";
            Active => "Active HTTP/1.1 exchange(s) in flight (reading/writing heads or bodies).";
            Closing => "Draining remaining in-flight exchange(s) before closing; no new requests permitted.";
            Upgraded => "Handed off to an upgraded protocol after `101 Switching Protocols` (e.g. WebSocket).";
            Tunnel => "Handed off to a raw byte tunnel after a `2xx` response to `CONNECT`.";
            Closed => "Permanently closed (either cleanly after final exchange or fail-closed on error).";
        }
    }
    doc_enum! {
        /// Framing mode for an active request or response body.
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        pub enum H1BodyFraming {
            "No message body (`0` bytes)." => NoBody;
            "Exact fixed-length body (`Content-Length: N`)." => ContentLength(u64);
            "Chunked transfer-coded body (`Transfer-Encoding: chunked`)." => Chunked;
            "Response body terminated by transport EOF (always forces close)." => CloseDelimited;
        }
    }
    doc_enum! {
        /// `Expect: 100-continue` handshake state for the front exchange.
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        pub enum ExpectState {
            None => "Exchange did not include `Expect: 100-continue`.";
            PendingContinue => "Request advertised `Expect: 100-continue`; awaiting `100 Continue` or an early final response.";
            ContinueSent => "`100 Continue` was sent/received; client may transmit the request body.";
            RejectedEarly => "Final response (`>= 200`) was issued before reading the expected request body (forces close).";
        }
    }
    doc_enum! {
        /// Active sans-IO deadline timer kind on [`H1Conn`].
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        pub enum H1TimerKind {
            "Waiting for an HTTP/1.1 request or response header block to complete." => Header;
            "Waiting for the next request on an idle keep-alive connection." => Idle;
            "Waiting for a `100 Continue` interim response or client body fallback." => Continue;
            "Waiting for HTTP/1.1 request or response body bytes to arrive (Slowloris protection)." => BodyRead;
            "Waiting for HTTP/1.1 request or response body bytes to be written/flushed." => BodyWrite;
        }
    }
    doc_enum! {
        /// Result of bounded keep-alive request body draining on [`H1Conn`].
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        pub enum H1DrainAction {
            "Unread request body draining is in progress within the configured `max_drain_bytes` budget." => Continue;
            "Request body has been completely drained within budget; connection remains eligible for keep-alive." => Complete;
            "Unread request body exceeded `max_drain_bytes` (or draining is disabled); connection has been marked closing." => LimitExceeded;
        }
    }
    doc_struct! {
        /// Next sans-IO timer deadline armed on [`H1Conn`] in caller-defined monotonic milliseconds.
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        pub struct H1Deadline {
            kind: H1TimerKind => "Which lifecycle timer will expire next.";
            deadline_ms: u64 => "Monotonic millisecond timestamp at which the timer expires.";
        }
    }
    doc_struct! {
        /// Configuration for [`H1Conn`].
        #[non_exhaustive]
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        pub struct H1ConnConfig {
            max_pipeline: u8 => "Maximum number of pipelined exchanges allowed in flight (`1..=MAX_PIPELINE_DEPTH`).";
            max_interim_responses: u8 => "Maximum number of interim `1xx` responses allowed per exchange (`0..=255`).";
            allow_pipelining: bool => "Whether HTTP/1.1 request pipelining (`in_flight > 1`) is permitted.";
            max_exchanges: u64 => "Maximum completed exchanges allowed per connection before closing (`0` = unlimited).";
            header_timeout_ms: u64 => "Sans-IO header read timeout in monotonic milliseconds (`0` = disabled).";
            idle_timeout_ms: u64 => "Sans-IO keep-alive idle timeout in monotonic milliseconds (`0` = disabled).";
            continue_timeout_ms: u64 => "Sans-IO `Expect: 100-continue` fallback timeout in monotonic milliseconds (`0` = disabled).";
            body_read_timeout_ms: u64 => "Sans-IO body read timeout in monotonic milliseconds for Slowloris protection (`0` = disabled).";
            body_write_timeout_ms: u64 => "Sans-IO body write/flush timeout in monotonic milliseconds (`0` = disabled).";
            max_drain_bytes: u64 => "Maximum unread request body bytes to drain for keep-alive reuse before closing (`0` = disabled, close immediately).";
        }
    }
    crate::impl_default!(H1ConnConfig => Self::new());
    impl H1ConnConfig {
        crate::pub_getters! {
            #[inline] const fn new() -> Self => Self {
                    max_pipeline: 1, max_interim_responses: DEFAULT_MAX_INTERIM_RESPONSES, allow_pipelining: false,
                    max_exchanges: 0, header_timeout_ms: 0, idle_timeout_ms: 0, continue_timeout_ms: 0,
                    body_read_timeout_ms: 0, body_write_timeout_ms: 0, max_drain_bytes: 0,
                }, "Creates a conservative default configuration (pipelining disabled, max 8 interim `1xx`).";
        }
        /// Sets the maximum pipeline depth (clamped to `1..=MAX_PIPELINE_DEPTH`) and enables pipelining when `depth > 1`.
        #[inline]
        pub const fn with_max_pipeline(mut self, depth: u8) -> Self {
            let clamped = if depth == 0 {
                1
            } else if (depth as usize) > MAX_PIPELINE_DEPTH {
                MAX_PIPELINE_DEPTH as u8
            } else {
                depth
            };
            (self.max_pipeline, self.allow_pipelining) = (clamped, clamped > 1);
            self
        }
        crate::const_setters! {
            /// Sets the maximum number of interim `1xx` responses allowed per exchange.
            with_max_interim_responses(max: u8) => max_interim_responses = max,
            /// Explicitly enables or disables pipelining.
            with_allow_pipelining(allow: bool) => allow_pipelining = allow,
            /// Sets the maximum number of HTTP/1.1 exchanges per connection (`0` = unlimited).
            with_max_exchanges(max: u64) => max_exchanges = max,
            /// Sets the sans-IO header timeout in monotonic milliseconds (`0` = disabled).
            with_header_timeout_ms(ms: u64) => header_timeout_ms = ms,
            /// Sets the sans-IO keep-alive idle timeout in monotonic milliseconds (`0` = disabled).
            with_idle_timeout_ms(ms: u64) => idle_timeout_ms = ms,
            /// Sets the sans-IO `Expect: 100-continue` fallback timeout in monotonic milliseconds (`0` = disabled).
            with_continue_timeout_ms(ms: u64) => continue_timeout_ms = ms,
            /// Sets the sans-IO body read timeout in monotonic milliseconds (`0` = disabled).
            with_body_read_timeout_ms(ms: u64) => body_read_timeout_ms = ms,
            /// Sets the sans-IO body write timeout in monotonic milliseconds (`0` = disabled).
            with_body_write_timeout_ms(ms: u64) => body_write_timeout_ms = ms,
            /// Sets the maximum unread request body bytes to drain for keep-alive reuse (`0` = disabled).
            with_max_drain_bytes(bytes: u64) => max_drain_bytes = bytes,
        }
    }
    doc_struct! {
        /// Action returned when an HTTP/1.1 request head is accepted by [`H1Conn`].
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub struct H1RequestAction {
            body_framing: H1BodyFraming => "Request body framing derived from validated headers.";
            expect_100_continue: bool => "Whether `Expect: 100-continue` is pending on this request.";
            protocol_upgrade: bool => "Whether the request negotiated a protocol upgrade (`Upgrade` + `Connection: upgrade`).";
            keep_alive: bool => "Whether keep-alive remains eligible after this request.";
        }
    }
    doc_enum! {
        /// Action returned when an HTTP/1.1 response head is processed by [`H1Conn`].
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub enum H1ResponseAction {
            "Interim `1xx` informational response (`100`, `102`, `103`, etc., excluding `101`)." => Informational {
                "Interim 3-digit status code (`100..=199`, `!= 101`)." => status: u16,
                "`true` when `status == 100` satisfied a pending `Expect: 100-continue` handshake." => expect_100_satisfied: bool
            };
            "`101 Switching Protocols` accepted; connection has transitioned to [`H1State::Upgraded`]." => Upgraded;
            "`2xx` response to `CONNECT` accepted; connection has transitioned to [`H1State::Tunnel`]." => TunnelEstablished;
            "Final response (`>= 200`) accepted with its body framing and post-response persistence decision." => Final {
                "Final 3-digit status code (`200..=599`)." => status: u16,
                "Body framing for this response." => body_framing: H1BodyFraming,
                "`true` if the connection may remain open after this response body finishes." => keep_alive: bool
            };
        }
    }
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum BodyTracker {
        Idle,
        ContentLength(u64),
        Chunked,
        ChunkedTrailers,
        CloseDelimited,
    }
    impl BodyTracker {
        #[inline(always)]
        const fn from_framing(f: H1BodyFraming) -> Self {
            match f {
                H1BodyFraming::NoBody | H1BodyFraming::ContentLength(0) => Self::Idle,
                H1BodyFraming::ContentLength(n) => Self::ContentLength(n),
                H1BodyFraming::Chunked => Self::Chunked,
                H1BodyFraming::CloseDelimited => Self::CloseDelimited,
            }
        }
        #[inline(always)]
        const fn is_active(self) -> bool {
            !matches!(self, Self::Idle)
        }
        #[inline(always)]
        const fn is_reading_trailers(self) -> bool {
            matches!(self, Self::ChunkedTrailers)
        }
        #[inline]
        fn advance(&mut self, n: u64) -> Result<bool, H1ConnError> {
            match self {
                Self::Idle => Err(H1ConnError::NoBodyExpected),
                Self::ContentLength(rem) => {
                    ensure!(n <= *rem, H1ConnError::BodyOverflow);
                    *rem -= n;
                    if *rem == 0 {
                        *self = Self::Idle;
                        return Ok(true);
                    }
                    Ok(false)
                }
                Self::Chunked | Self::CloseDelimited => Ok(false),
                Self::ChunkedTrailers => Err(H1ConnError::InvalidFraming),
            }
        }
        #[inline]
        fn end_chunks(&mut self) -> Result<(), H1ConnError> {
            match *self {
                Self::Chunked => {
                    *self = Self::ChunkedTrailers;
                    Ok(())
                }
                _ => Err(H1ConnError::InvalidFraming),
            }
        }
        #[inline]
        fn complete_trailers(&mut self) -> Result<(), H1ConnError> {
            match *self {
                Self::ChunkedTrailers => {
                    *self = Self::Idle;
                    Ok(())
                }
                _ => Err(H1ConnError::InvalidFraming),
            }
        }
        #[inline]
        fn complete(&mut self) -> Result<(), H1ConnError> {
            match *self {
                Self::Idle => Err(H1ConnError::NoBodyExpected),
                Self::ContentLength(0) | Self::Chunked | Self::ChunkedTrailers | Self::CloseDelimited => {
                    *self = Self::Idle;
                    Ok(())
                }
                Self::ContentLength(_) => Err(H1ConnError::IncompleteBody),
            }
        }
    }
    doc_struct! {
        /// Outbound HTTP/1.1 request head metadata for client [`H1Conn::on_send_request_head`].
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub struct H1RequestSpec {
            method: RequestMethod => "Originating HTTP request method.";
            version: u8 => "HTTP minor version (`0` for HTTP/1.0, `1` for HTTP/1.1).";
            content_length: Option<u64> => "Declared `Content-Length`, if any.";
            is_chunked: bool => "`true` when `Transfer-Encoding: chunked` is set.";
            connection: ConnectionSignals => "`Connection` header signals.";
            upgrade: bool => "`true` when an `Upgrade` header is sent alongside `Connection: upgrade`.";
            expect_100_continue: bool => "`true` when `Expect: 100-continue` is sent.";
        }
    }
    impl H1RequestSpec {
        crate::pub_getters! {
            #[inline] const fn new(method: RequestMethod) -> Self => Self {
                    method, version: 1, content_length: None, is_chunked: false,
                    connection: ConnectionSignals::_from_bits(0), upgrade: false, expect_100_continue: false,
                }, "Creates an HTTP/1.1 keep-alive request spec with no body, no upgrade, and no `Expect`.";
        }
        crate::const_setters! {
            /// Sets the HTTP minor version (`0` or `1`).
            with_version(version: u8) => version = version,
            /// Sets `Content-Length`.
            with_content_length(len: u64) => content_length = Some(len),
            /// Enables or disables `Transfer-Encoding: chunked`.
            with_chunked(is_chunked: bool) => is_chunked = is_chunked,
            /// Sets `Connection` header signals.
            with_connection(connection: ConnectionSignals) => connection = connection,
            /// Sets whether an `Upgrade` header is present.
            with_upgrade(upgrade: bool) => upgrade = upgrade,
            /// Sets whether `Expect: 100-continue` is present.
            with_expect_100_continue(expect: bool) => expect_100_continue = expect,
        }
    }
    doc_struct! {
        /// Outbound HTTP/1.1 response head metadata for server [`H1Conn::on_send_response_head`].
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub struct H1ResponseSpec {
            status: u16 => "3-digit HTTP status code (`100..=599`).";
            version: u8 => "HTTP minor version (`0` for HTTP/1.0, `1` for HTTP/1.1).";
            content_length: Option<u64> => "Declared `Content-Length`, if any.";
            is_chunked: bool => "`true` when `Transfer-Encoding: chunked` is set.";
            connection: ConnectionSignals => "`Connection` header signals.";
            has_upgrade_header: bool => "`true` when an `Upgrade` header is included in a `101 Switching Protocols` response.";
        }
    }
    impl H1ResponseSpec {
        crate::pub_getters! {
            #[inline] const fn new(status: u16) -> Self => Self { status, version: 1, content_length: None, is_chunked: false, connection: ConnectionSignals::_from_bits(0), has_upgrade_header: false }, "Creates an HTTP/1.1 response spec for `status` with no body and default keep-alive.";
        }
        crate::const_setters! {
            /// Sets the HTTP minor version (`0` or `1`).
            with_version(version: u8) => version = version,
            /// Sets `Content-Length`.
            with_content_length(len: u64) => content_length = Some(len),
            /// Enables or disables `Transfer-Encoding: chunked`.
            with_chunked(is_chunked: bool) => is_chunked = is_chunked,
            /// Sets `Connection` header signals.
            with_connection(connection: ConnectionSignals) => connection = connection,
            /// Sets whether an `Upgrade` header is present on a `101` response.
            with_upgrade_header(has_upgrade: bool) => has_upgrade_header = has_upgrade,
        }
    }
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    struct PendingExchange {
        method: RequestMethod,
        version: u8,
        keep_alive: bool,
        upgrade_requested: bool,
        expect_state: ExpectState,
        interim_count: u8,
    }
    impl PendingExchange {
        const EMPTY: Self = Self { method: RequestMethod::Other, version: 1, keep_alive: false, upgrade_requested: false, expect_state: ExpectState::None, interim_count: 0 };
    }
    crate::pub_getters! {
        #[inline] fn validate_expect_header(value: &[u8]) -> Result<bool, SecureError> => crate::validate::validate_expect_value(value), "Validates an HTTP `Expect` header value using the crate's canonical `validate_expect_value` rule, returning `Ok(true)` for `100-continue` or `Err(SecureError::ExpectationFailed)`.";
    }
    /// Sans-IO, zero-copy, `no_std` HTTP/1.1 connection lifecycle state machine with O(1) transitions.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct H1Conn {
        role: H1Role,
        config: H1ConnConfig,
        state: H1State,
        keep_alive: bool,
        must_close: bool,
        req_body: BodyTracker,
        resp_body: BodyTracker,
        queue: [PendingExchange; MAX_PIPELINE_DEPTH],
        q_head: u8,
        q_len: u8,
        exchanges_completed: u64,
        timer_kind: Option<H1TimerKind>,
        timer_deadline_ms: u64,
        draining_req_body: bool,
        drained_bytes: u64,
    }
    impl H1Conn {
        crate::pub_getters! {
            #[inline] const fn server() -> Self => Self::with_config(H1Role::Server, H1ConnConfig::new()), "Creates a new sans-IO HTTP/1.1 server connection with default configuration.";
            #[inline] const fn client() -> Self => Self::with_config(H1Role::Client, H1ConnConfig::new()), "Creates a new sans-IO HTTP/1.1 client connection with default configuration.";
            #[inline] const fn with_config(role: H1Role, config: H1ConnConfig) -> Self => Self {
                role, config, state: H1State::Idle, keep_alive: true, must_close: false, req_body: BodyTracker::Idle, resp_body: BodyTracker::Idle,
                queue: [PendingExchange::EMPTY; MAX_PIPELINE_DEPTH], q_head: 0, q_len: 0, exchanges_completed: 0,
                timer_kind: None, timer_deadline_ms: 0, draining_req_body: false, drained_bytes: 0,
            }, "Creates a new sans-IO HTTP/1.1 connection for `role` and `config`.";
            #[inline(always)] const role(&self) -> H1Role => self.role, "Returns the endpoint role (`Server` or `Client`).";
            #[inline(always)] const state(&self) -> H1State => self.state, "Returns the current lifecycle [`H1State`].";
            #[inline(always)] const config(&self) -> &H1ConnConfig => &self.config, "Returns the active [`H1ConnConfig`].";
            #[inline(always)] const in_flight(&self) -> usize => self.q_len as usize, "Returns the number of in-flight exchanges currently queued.";
            #[inline(always)] const exchanges_completed(&self) -> u64 => self.exchanges_completed, "Returns the total number of completed HTTP/1.1 exchanges on this connection.";
            #[inline(always)] const is_reading_request_body(&self) -> bool => self.req_body.is_active(), "Returns `true` if a request body is currently being read or written.";
            #[inline(always)] const is_reading_response_body(&self) -> bool => self.resp_body.is_active(), "Returns `true` if a response body is currently being read or written.";
            #[inline(always)] const is_reading_request_trailers(&self) -> bool => self.req_body.is_reading_trailers(), "Returns `true` if a chunked request body has finished its `0\\r\\n` terminator and is reading trailers.";
            #[inline(always)] const is_reading_response_trailers(&self) -> bool => self.resp_body.is_reading_trailers(), "Returns `true` if a chunked response body has finished its `0\\r\\n` terminator and is reading trailers.";
            #[inline(always)] const is_draining_request_body(&self) -> bool => self.draining_req_body, "Returns `true` if unread request body bytes are currently being drained for keep-alive reuse.";
            #[inline(always)] const drained_bytes(&self) -> u64 => self.drained_bytes, "Returns the number of unread request body bytes drained during the current bounded drain.";
            #[inline(always)] const must_close(&self) -> bool => self.must_close || !self.keep_alive, "Returns `true` if the connection must close once in-flight exchanges complete.";
            #[inline(always)] const can_reuse(&self) -> bool => matches!(self.state, H1State::Idle) && self.keep_alive && !self.must_close && self.q_len == 0,
                "Returns `true` if the connection is idle and eligible for keep-alive reuse.";
            #[inline] const expect_state(&self) -> ExpectState => if self.q_len == 0 { ExpectState::None } else { self.queue[self.q_head as usize].expect_state },
                "Returns the [`ExpectState`] of the front in-flight exchange, or [`ExpectState::None`] if idle.";
            #[inline] const active_request_expect_state(&self) -> ExpectState =>
                if self.q_len == 0 { ExpectState::None } else { self.queue[((self.q_head as usize) + (self.q_len as usize) - 1) % MAX_PIPELINE_DEPTH].expect_state },
                "Returns the [`ExpectState`] of the most recently accepted (active request body) exchange, or [`ExpectState::None`] if idle.";
            #[inline] const next_deadline(&self) -> Option<H1Deadline> => match self.timer_kind {
                Some(kind) => Some(H1Deadline { kind, deadline_ms: self.timer_deadline_ms }),
                None => None,
            }, "Returns the currently armed sans-IO [`H1Deadline`], if any.";
        }
        #[inline(always)]
        const fn active_req_idx(&self) -> Option<usize> {
            if self.q_len == 0 {
                None
            } else {
                Some(((self.q_head as usize) + (self.q_len as usize) - 1) % MAX_PIPELINE_DEPTH)
            }
        }
        #[inline]
        fn satisfy_active_expect_fallback(&mut self) {
            if let Some(idx) = self.active_req_idx()
                && self.queue[idx].expect_state == ExpectState::PendingContinue
            {
                self.queue[idx].expect_state = ExpectState::ContinueSent;
                if self.timer_kind == Some(H1TimerKind::Continue) {
                    self.clear_timers();
                }
            }
        }
        #[inline]
        fn arm_timer(&mut self, kind: H1TimerKind, now_ms: u64, timeout_ms: u64) -> Option<H1Deadline> {
            if timeout_ms == 0 {
                return None;
            }
            let deadline_ms = now_ms.saturating_add(timeout_ms);
            (self.timer_kind, self.timer_deadline_ms) = (Some(kind), deadline_ms);
            Some(H1Deadline { kind, deadline_ms })
        }
        /// Arms the sans-IO header read timeout at `now_ms` (if `header_timeout_ms > 0`).
        #[inline]
        pub fn arm_header_timer(&mut self, now_ms: u64) -> Option<H1Deadline> {
            self.arm_timer(H1TimerKind::Header, now_ms, self.config.header_timeout_ms)
        }
        /// Arms the sans-IO keep-alive idle timeout at `now_ms` (if `idle_timeout_ms > 0`).
        #[inline]
        pub fn arm_idle_timer(&mut self, now_ms: u64) -> Option<H1Deadline> {
            self.arm_timer(H1TimerKind::Idle, now_ms, self.config.idle_timeout_ms)
        }
        /// Arms the sans-IO `Expect: 100-continue` fallback timeout at `now_ms` (if `continue_timeout_ms > 0`).
        #[inline]
        pub fn arm_continue_timer(&mut self, now_ms: u64) -> Option<H1Deadline> {
            self.arm_timer(H1TimerKind::Continue, now_ms, self.config.continue_timeout_ms)
        }
        /// Arms the sans-IO body read timeout at `now_ms` (if `body_read_timeout_ms > 0`) for Slowloris protection.
        #[inline]
        pub fn arm_body_read_timer(&mut self, now_ms: u64) -> Option<H1Deadline> {
            self.arm_timer(H1TimerKind::BodyRead, now_ms, self.config.body_read_timeout_ms)
        }
        /// Arms the sans-IO body write/flush timeout at `now_ms` (if `body_write_timeout_ms > 0`).
        #[inline]
        pub fn arm_body_write_timer(&mut self, now_ms: u64) -> Option<H1Deadline> {
            self.arm_timer(H1TimerKind::BodyWrite, now_ms, self.config.body_write_timeout_ms)
        }
        /// Clears any armed sans-IO deadline timer on this connection.
        #[inline(always)]
        pub fn clear_timers(&mut self) {
            (self.timer_kind, self.timer_deadline_ms) = (None, 0);
        }
        /// Evaluates the armed sans-IO deadline at `now_ms`, firing and returning the expired [`H1TimerKind`] if due.
        ///
        /// - [`H1TimerKind::Continue`] transitions a pending `Expect: 100-continue` request out of [`ExpectState::PendingContinue`] (client fallback) without closing the connection.
        /// - [`H1TimerKind::Header`], [`H1TimerKind::Idle`], [`H1TimerKind::BodyRead`], and [`H1TimerKind::BodyWrite`] transition the connection to closing via [`Self::mark_closing`].
        #[inline]
        pub fn on_timeout(&mut self, now_ms: u64) -> Option<H1TimerKind> {
            let kind = self.timer_kind?;
            crate::ret_if!(now_ms < self.timer_deadline_ms, None);
            self.clear_timers();
            match kind {
                H1TimerKind::Continue => self.satisfy_active_expect_fallback(),
                H1TimerKind::Header | H1TimerKind::Idle | H1TimerKind::BodyRead | H1TimerKind::BodyWrite => self.mark_closing(),
            }
            Some(kind)
        }
        /// Begins bounded keep-alive draining of an unread request body against `config.max_drain_bytes`.
        ///
        /// Returns [`H1DrainAction::Complete`] if no request body is active, [`H1DrainAction::LimitExceeded`] (and marks the connection closing)
        /// if draining is disabled (`max_drain_bytes == 0`) or a known `Content-Length` remainder exceeds `max_drain_bytes`, or [`H1DrainAction::Continue`] otherwise.
        #[inline]
        pub fn begin_drain_request_body(&mut self) -> H1DrainAction {
            if !self.req_body.is_active() {
                (self.draining_req_body, self.drained_bytes) = (false, 0);
                return H1DrainAction::Complete;
            }
            let max_drain = self.config.max_drain_bytes;
            if max_drain == 0 || matches!(self.req_body, BodyTracker::ContentLength(rem) if rem > max_drain) {
                self.draining_req_body = false;
                self.mark_closing();
                return H1DrainAction::LimitExceeded;
            }
            (self.draining_req_body, self.drained_bytes) = (true, 0);
            H1DrainAction::Continue
        }
        /// Accounts for `n` discarded request body bytes during bounded keep-alive draining.
        ///
        /// If cumulative drained bytes exceed `config.max_drain_bytes`, cleanly marks the connection closing and returns `Ok(H1DrainAction::LimitExceeded)`.
        #[inline]
        pub fn on_drain_request_body_bytes(&mut self, n: u64) -> Result<H1DrainAction, H1ConnError> {
            let next_drained = self.drained_bytes.saturating_add(n);
            if self.config.max_drain_bytes == 0 || next_drained > self.config.max_drain_bytes {
                self.draining_req_body = false;
                self.mark_closing();
                return Ok(H1DrainAction::LimitExceeded);
            }
            let res = self.req_body.advance(n);
            let finished = self.poison_res(res)?;
            self.drained_bytes = next_drained;
            if n > 0 {
                self.satisfy_active_expect_fallback();
            }
            if finished {
                self.draining_req_body = false;
                Ok(H1DrainAction::Complete)
            } else {
                Ok(H1DrainAction::Continue)
            }
        }
        /// Completes bounded keep-alive draining of a chunked request body (after `0\r\n` and trailers), returning [`H1DrainAction::Complete`].
        #[inline]
        pub fn on_drain_request_body_complete(&mut self) -> Result<H1DrainAction, H1ConnError> {
            self.on_request_body_complete()?;
            self.draining_req_body = false;
            Ok(H1DrainAction::Complete)
        }
        /// Requests a graceful close after all currently in-flight exchanges finish.
        #[inline]
        pub fn mark_closing(&mut self) {
            (self.must_close, self.keep_alive) = (true, false);
            match self.state {
                H1State::Idle => self.state = H1State::Closed,
                H1State::Active => self.state = H1State::Closing,
                H1State::Closing | H1State::Upgraded | H1State::Tunnel | H1State::Closed => {}
            }
        }
        #[inline(always)]
        fn poison(&mut self, err: H1ConnError) -> H1ConnError {
            (self.state, self.keep_alive, self.must_close, self.draining_req_body) = (H1State::Closed, false, true, false);
            err
        }
        #[inline(always)]
        fn poison_res<T>(&mut self, res: Result<T, H1ConnError>) -> Result<T, H1ConnError> {
            res.map_err(|e| self.poison(e))
        }
        #[inline]
        fn check_accept_request(&self) -> Result<(), H1ConnError> {
            match self.state {
                H1State::Closed => return Err(H1ConnError::ConnectionClosed),
                H1State::Closing => return Err(H1ConnError::ConnectionClosing),
                H1State::Upgraded => return Err(H1ConnError::ConnectionUpgraded),
                H1State::Tunnel => return Err(H1ConnError::ConnectionTunneled),
                H1State::Idle | H1State::Active => {}
            }
            ensure!(!self.req_body.is_active(), H1ConnError::BodyInProgress);
            ensure!(!self.must_close, H1ConnError::ConnectionClosing);
            ensure!(self.config.max_exchanges == 0 || self.exchanges_completed.saturating_add(self.q_len as u64) < self.config.max_exchanges, H1ConnError::ConnectionClosing);
            if self.q_len > 0 {
                ensure!(self.config.allow_pipelining, H1ConnError::PipeliningDisabled);
                ensure!(self.q_len < self.config.max_pipeline, H1ConnError::PipelineFull);
            }
            Ok(())
        }
        #[inline]
        fn push_exchange(&mut self, ex: PendingExchange, req_framing: H1BodyFraming) {
            self.queue[((self.q_head as usize) + (self.q_len as usize)) % MAX_PIPELINE_DEPTH] = ex;
            (self.q_len, self.req_body, self.draining_req_body, self.drained_bytes) = (self.q_len + 1, BodyTracker::from_framing(req_framing), false, 0);
            let at_cap = self.config.max_exchanges > 0 && self.exchanges_completed.saturating_add(self.q_len as u64) >= self.config.max_exchanges;
            if !ex.keep_alive || ex.upgrade_requested || matches!(ex.method, RequestMethod::Connect) || at_cap {
                self.must_close = true;
                self.keep_alive &= ex.keep_alive && !at_cap;
            }
            self.state = if self.must_close { H1State::Closing } else { H1State::Active };
        }
        #[inline]
        fn pop_front(&mut self) {
            if self.q_len > 0 {
                (self.q_head, self.q_len, self.exchanges_completed) = (((self.q_head as usize + 1) % MAX_PIPELINE_DEPTH) as u8, self.q_len - 1, self.exchanges_completed.saturating_add(1));
            }
            if self.q_len == 0 && !self.resp_body.is_active() {
                self.state = if self.must_close || !self.keep_alive { H1State::Closed } else { H1State::Idle };
            }
        }
        #[inline]
        fn handoff(&mut self, state: H1State) -> Result<(), H1ConnError> {
            bail_if!(self.q_len > 1 || self.req_body.is_active(), self.poison(H1ConnError::UpgradeWithPipeline));
            (self.q_head, self.q_len, self.exchanges_completed) = (((self.q_head as usize + 1) % MAX_PIPELINE_DEPTH) as u8, 0, self.exchanges_completed.saturating_add(1));
            (self.keep_alive, self.must_close, self.state) = (false, true, state);
            Ok(())
        }
        /// Server: accepts a validated [`SecureOutcome`] request head and advances connection state.
        #[inline]
        pub fn on_request_head(&mut self, o: &SecureOutcome, method: RequestMethod) -> Result<H1RequestAction, H1ConnError> {
            ensure!(self.role == H1Role::Server, H1ConnError::InvalidRole);
            let spec = H1RequestSpec {
                method,
                version: o.version,
                content_length: o.content_length,
                is_chunked: o.is_chunked,
                connection: o.connection,
                upgrade: o.upgrade.is_some(),
                expect_100_continue: o.has_expect_100_continue(),
            };
            self.accept_request_spec(spec, o.should_keep_alive(), o.is_protocol_upgrade())
        }
        /// Server: finalizes a [`FramingState`] (reusing PR #1039's unified framing + `Expect` validator) and advances state.
        #[inline]
        pub fn on_request_from_framing(
            &mut self, framing: &FramingState, buf: &[u8], method_span: Option<Span>, path_span: Option<Span>, version: u8, method: RequestMethod,
        ) -> Result<(SecureMetadata, H1RequestAction), H1ConnError> {
            ensure!(self.role == H1Role::Server, H1ConnError::InvalidRole);
            let meta = framing.finish(buf, method_span, path_span, version, None).map_err(|_| self.poison(H1ConnError::InvalidFraming))?;
            let spec = H1RequestSpec {
                method,
                version,
                content_length: meta.content_length,
                is_chunked: meta.is_chunked,
                connection: meta.connection,
                upgrade: meta.upgrade.is_some(),
                expect_100_continue: meta.has_expect_100_continue(),
            };
            Ok((meta, self.accept_request_spec(spec, meta.should_keep_alive_request(version), meta.is_protocol_upgrade())?))
        }
        /// Client: records an outbound HTTP/1.1 request head into the pipeline queue.
        #[inline]
        pub fn on_send_request_head(&mut self, spec: H1RequestSpec) -> Result<H1RequestAction, H1ConnError> {
            ensure!(self.role == H1Role::Client, H1ConnError::InvalidRole);
            bail_if!(spec.version > 1 || (spec.version == 0 && spec.is_chunked) || (spec.content_length.is_some() && spec.is_chunked), self.poison(H1ConnError::InvalidFraming));
            self.accept_request_spec(spec, spec.connection.persists(spec.version), spec.upgrade && spec.connection.has_upgrade())
        }
        #[inline]
        fn accept_request_spec(&mut self, spec: H1RequestSpec, req_keep_alive: bool, protocol_upgrade: bool) -> Result<H1RequestAction, H1ConnError> {
            self.check_accept_request()?;
            let body_framing = match (spec.is_chunked, spec.content_length) {
                (true, _) => H1BodyFraming::Chunked,
                (false, Some(n)) if n > 0 => H1BodyFraming::ContentLength(n),
                _ => H1BodyFraming::NoBody,
            };
            let expect_100_continue = spec.version >= 1 && spec.expect_100_continue;
            let expect_state = if expect_100_continue { ExpectState::PendingContinue } else { ExpectState::None };
            let at_cap = self.config.max_exchanges > 0 && self.exchanges_completed.saturating_add(self.q_len as u64 + 1) >= self.config.max_exchanges;
            let keep_alive = self.keep_alive && req_keep_alive && !protocol_upgrade && !matches!(spec.method, RequestMethod::Connect) && !at_cap;
            self.push_exchange(PendingExchange { method: spec.method, version: spec.version, keep_alive, upgrade_requested: protocol_upgrade, expect_state, interim_count: 0 }, body_framing);
            Ok(H1RequestAction { body_framing, expect_100_continue, protocol_upgrade, keep_alive })
        }
        /// Advances the active request body by `n` bytes (for `Content-Length` or `Chunked` request bodies).
        #[inline]
        pub fn on_request_body_bytes(&mut self, n: u64) -> Result<(), H1ConnError> {
            let res = self.req_body.advance(n).map(|_| ());
            self.poison_res(res)?;
            if n > 0 {
                self.satisfy_active_expect_fallback();
            }
            Ok(())
        }
        /// Marks the `0\r\n` chunk terminator of a chunked request body and transitions into the trailer framing phase.
        #[inline]
        pub fn on_request_chunk_end(&mut self) -> Result<(), H1ConnError> {
            let res = self.req_body.end_chunks();
            self.poison_res(res)?;
            self.satisfy_active_expect_fallback();
            Ok(())
        }
        /// Marks the trailing headers of a chunked request body complete, finishing the request body.
        #[inline]
        pub fn on_request_trailers_complete(&mut self) -> Result<(), H1ConnError> {
            let res = self.req_body.complete_trailers();
            self.poison_res(res)?;
            self.satisfy_active_expect_fallback();
            Ok(())
        }
        /// Marks the active request body complete (required for `Chunked`; validates `remaining == 0` for `Content-Length`).
        #[inline]
        pub fn on_request_body_complete(&mut self) -> Result<(), H1ConnError> {
            let res = self.req_body.complete();
            self.poison_res(res)?;
            self.satisfy_active_expect_fallback();
            Ok(())
        }
        /// Server: records an outbound interim `1xx` response (`100`, `102`, `103`, etc., excluding `101`).
        #[inline]
        pub fn on_send_informational(&mut self, status: u16) -> Result<H1ResponseAction, H1ConnError> {
            ensure!(self.role == H1Role::Server, H1ConnError::InvalidRole);
            self.handle_informational(status)
        }
        /// Server: records an outbound final (`>= 200`) or `101 Switching Protocols` response head.
        #[inline]
        pub fn on_send_response_head(&mut self, spec: H1ResponseSpec) -> Result<H1ResponseAction, H1ConnError> {
            ensure!(self.role == H1Role::Server, H1ConnError::InvalidRole);
            let is_connect_2xx_front = self.q_len > 0 && is_connect_2xx(Some(spec.status), self.queue[self.q_head as usize].method);
            let forbids_framing = (100..200).contains(&spec.status) || spec.status == 204 || is_connect_2xx_front;
            bail_if!(
                spec.version > 1 || (spec.version == 0 && spec.is_chunked) || (spec.content_length.is_some() && spec.is_chunked) || (forbids_framing && (spec.content_length.is_some() || spec.is_chunked)),
                self.poison(H1ConnError::InvalidFraming)
            );
            self.handle_response_spec(spec, spec.status == 101 && spec.has_upgrade_header && spec.connection.has_upgrade())
        }
        /// Client: processes a validated [`SecureResponseOutcome`] from the server.
        #[inline]
        pub fn on_response_head(&mut self, o: &SecureResponseOutcome) -> Result<H1ResponseAction, H1ConnError> {
            ensure!(self.role == H1Role::Client, H1ConnError::InvalidRole);
            let spec = H1ResponseSpec { status: o.code, version: o.version, content_length: o.content_length, is_chunked: o.is_chunked, connection: o.connection, has_upgrade_header: o.upgrade.is_some() };
            self.handle_response_spec(spec, o.is_protocol_upgrade())
        }
        #[inline]
        fn handle_informational(&mut self, status: u16) -> Result<H1ResponseAction, H1ConnError> {
            ensure!((100..200).contains(&status) && status != 101, H1ConnError::InvalidStatusCode);
            ensure!(self.q_len > 0, H1ConnError::UnexpectedResponse);
            ensure!(!self.resp_body.is_active(), H1ConnError::BodyInProgress);
            let front = &mut self.queue[self.q_head as usize];
            bail_if!(front.interim_count >= self.config.max_interim_responses, self.poison(H1ConnError::TooManyInterimResponses));
            front.interim_count += 1;
            let expect_100_satisfied = status == 100 && front.expect_state == ExpectState::PendingContinue;
            if expect_100_satisfied {
                front.expect_state = ExpectState::ContinueSent;
                if self.timer_kind == Some(H1TimerKind::Continue) {
                    self.clear_timers();
                }
            }
            Ok(H1ResponseAction::Informational { status, expect_100_satisfied })
        }
        #[inline]
        fn handle_response_spec(&mut self, spec: H1ResponseSpec, is_upgrade_resp: bool) -> Result<H1ResponseAction, H1ConnError> {
            let status = spec.status;
            ensure!((100..600).contains(&status), H1ConnError::InvalidStatusCode);
            ensure!(self.q_len > 0, H1ConnError::UnexpectedResponse);
            ensure!(!self.resp_body.is_active(), H1ConnError::BodyInProgress);
            crate::ret_if!(status < 200 && status != 101, self.handle_informational(status));
            let front = self.queue[self.q_head as usize];
            if status == 101 {
                bail_if!(!is_upgrade_resp || !front.upgrade_requested || front.version < 1 || spec.version < 1, self.poison(H1ConnError::UpgradeNotRequested));
                self.handoff(H1State::Upgraded)?;
                return Ok(H1ResponseAction::Upgraded);
            }
            if is_connect_2xx(Some(status), front.method) {
                self.handoff(H1State::Tunnel)?;
                return Ok(H1ResponseAction::TunnelEstablished);
            }
            let body_framing = if is_no_body_response(Some(status), front.method) {
                H1BodyFraming::NoBody
            } else if spec.is_chunked {
                H1BodyFraming::Chunked
            } else if let Some(n) = spec.content_length {
                if n == 0 {
                    H1BodyFraming::NoBody
                } else {
                    H1BodyFraming::ContentLength(n)
                }
            } else {
                H1BodyFraming::CloseDelimited
            };
            // RFC 9110 §10.1.1 / RFC 9112 §9.6: early final response while request body is unread forces close to prevent smuggling.
            let early_unread_body = self.req_body.is_active() && self.q_len == 1;
            if front.expect_state == ExpectState::PendingContinue {
                self.queue[self.q_head as usize].expect_state = if early_unread_body { ExpectState::RejectedEarly } else { ExpectState::ContinueSent };
            }
            let resp_ka = spec.connection.persists(spec.version) && !matches!(body_framing, H1BodyFraming::CloseDelimited);
            let ka = self.keep_alive && front.keep_alive && resp_ka && !early_unread_body && !self.must_close;
            if !ka {
                (self.keep_alive, self.must_close) = (false, true);
            }
            self.resp_body = BodyTracker::from_framing(body_framing);
            if !self.resp_body.is_active() {
                self.pop_front();
            } else if self.must_close {
                self.state = H1State::Closing;
            }
            Ok(H1ResponseAction::Final { status, body_framing, keep_alive: ka })
        }
        /// Advances the active response body by `n` bytes, completing the exchange when `Content-Length` reaches `0`.
        #[inline]
        pub fn on_response_body_bytes(&mut self, n: u64) -> Result<bool, H1ConnError> {
            let res = self.resp_body.advance(n);
            let finished = self.poison_res(res)?;
            if finished {
                self.pop_front();
            }
            Ok(finished)
        }
        /// Marks the `0\r\n` chunk terminator of a chunked response body and transitions into the trailer framing phase.
        #[inline]
        pub fn on_response_chunk_end(&mut self) -> Result<(), H1ConnError> {
            let res = self.resp_body.end_chunks();
            self.poison_res(res)
        }
        /// Marks the trailing headers of a chunked response body complete, finishing the exchange.
        #[inline]
        pub fn on_response_trailers_complete(&mut self) -> Result<(), H1ConnError> {
            let res = self.resp_body.complete_trailers();
            self.poison_res(res)?;
            self.pop_front();
            Ok(())
        }
        /// Marks the active response body complete (required for `Chunked` / `CloseDelimited`; validates `remaining == 0` for `Content-Length`).
        #[inline]
        pub fn on_response_body_complete(&mut self) -> Result<(), H1ConnError> {
            let res = self.resp_body.complete();
            self.poison_res(res)?;
            self.pop_front();
            Ok(())
        }
        /// Signals transport EOF from the peer; succeeds cleanly when idle or terminating `CloseDelimited`, else fails closed.
        #[inline]
        pub fn on_eof(&mut self) -> Result<(), H1ConnError> {
            if matches!(self.resp_body, BodyTracker::CloseDelimited) && self.q_len == 1 {
                (self.resp_body, self.must_close, self.keep_alive) = (BodyTracker::Idle, true, false);
                self.pop_front();
                self.state = H1State::Closed;
                return Ok(());
            }
            bail_if!(self.req_body.is_active() || self.resp_body.is_active(), self.poison(H1ConnError::IncompleteBody));
            bail_if!(self.q_len > 0, self.poison(H1ConnError::UnexpectedEof));
            (self.keep_alive, self.must_close) = (false, true);
            if !matches!(self.state, H1State::Upgraded | H1State::Tunnel) {
                self.state = H1State::Closed;
            }
            Ok(())
        }
    }
}
