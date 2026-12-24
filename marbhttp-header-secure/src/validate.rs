//! Unified HTTP/1.x security validation pipeline and incremental [`FramingState`] machine.
//!
//! All strict HTTP/1.x request, response, preparsed, and outbound header validation paths route
//! through this single source of truth for framing invariants, underscore/obscured-header policy,
//! and strict CRLF / terminating blank-line verification.

use crate::headers::{
    _swar, any_nonzero_16, any_nonzero_masked_16, bad_val, classify_name_kind, classify_name_trusted, classify_name_untrusted, eq_ascii_lower_alpha2, eq_ascii_lower_alpha4, eq_ascii_lower_alpha7, eq_ascii_lower_alpha8,
    has_us_le16, host_valid_checked, load16, name_has_no_us_fast, parse_cl_le19, parse_content_length, read_le_u16, read_le_u32, read_le_u64, reject_if_forbidden_underscore, span_bytes, te_list_line, trim_slice,
    trim_slice_slow, validate_method, value_control_free, ConnectionSignals, Header, NameKind, ParseError, SecureConfig, SecureError, SecureMetadata, Span, LEN_MASK, SEC_FIRST_BYTE, SEC_FIRST_MASK_M1,
};
use crate::host::host_valid;
use crate::uri;

// ---------------------------------------------------------------------------
// FramingState Flag Bits
// ---------------------------------------------------------------------------

const FS_RESP: u32 = 1 << 0;
const FS_NO_US: u32 = 1 << 1;
const FS_TE_LIST: u32 = 1 << 2;
const FS_BR: u32 = 1 << 3;
const FS_CRLF: u32 = 1 << 4;
const FS_CL: u32 = 1 << 5;
const FS_TE: u32 = 1 << 6;
const FS_HOST: u32 = 1 << 7;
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

#[inline(always)]
fn match_conn_fast(v: &[u8]) -> u32 {
    match v.len() {
        10 if (read_le_u64(v, 0) | 0x2020_2000_2020_2020) == _swar::pack8(b"keep-ali", 0) && eq_ascii_lower_alpha2(v, 8, b"ve") => FS_KA,
        7 if eq_ascii_lower_alpha4(v, 0, b"upgr") && eq_ascii_lower_alpha4(v, 3, b"rade") => FS_CUPG,
        5 if eq_ascii_lower_alpha4(v, 0, b"clos") && (v[4] | 0x20) == b'e' => FS_CLOSE,
        _ => 0,
    }
}

// ---------------------------------------------------------------------------
// Incremental Framing State Machine (Single Source of Truth)
// ---------------------------------------------------------------------------

/// Incremental framing validator shared by post-parse validators, outbound encoders, and fused SIMD parsers.
#[doc(hidden)]
#[derive(Clone, Debug)]
pub struct FramingState {
    error: Option<SecureError>,
    flags: u32,
    max_name: u32,
    max_value: u32,
    max_target: u32,
    max_cl: u64,
    cl_value: u64,
    host_span: Span,
    upgrade_span: Span,
}

impl FramingState {
    /// Creates a request framing validator from `cfg`.
    #[inline]
    pub fn new(cfg: &SecureConfig) -> Self {
        Self::init(false, cfg)
    }

    /// Creates a response framing validator from `cfg`.
    #[inline]
    pub fn new_response(cfg: &SecureConfig) -> Self {
        Self::init(true, cfg)
    }

    /// Returns the first framing error recorded so far, if any.
    #[inline]
    pub fn error(&self) -> Option<SecureError> {
        self.error
    }

    /// Returns `true` if all observed line endings were strict CRLF.
    #[inline]
    pub fn crlf_ok(&self) -> bool {
        (self.flags & FS_BAD_CRLF) == 0
    }

    /// Records whether a line ending was strict CRLF.
    #[inline(always)]
    pub fn record_crlf(&mut self, crlf: bool) {
        self.flags |= u32::from(!crlf) * FS_BAD_CRLF;
    }

    #[inline(always)]
    fn init(resp: bool, c: &SecureConfig) -> Self {
        let bit = |b, m| u32::from(b) * m;
        let flags = bit(resp, FS_RESP) | bit(c.strict_no_underscores, FS_NO_US) | bit(c.allow_te_list, FS_TE_LIST) | bit(c.allow_browser_target, FS_BR) | bit(c.strict_crlf, FS_CRLF);
        Self {
            error: None,
            flags,
            max_name: c.max_name.min(u32::MAX as usize) as u32,
            max_value: c.max_value.min(u32::MAX as usize) as u32,
            max_target: c.max_target.min(u32::MAX as usize) as u32,
            max_cl: c.max_content_length,
            cl_value: 0,
            host_span: Span::default(),
            upgrade_span: Span::default(),
        }
    }

    #[inline(always)]
    fn try_fast_slice(&mut self, vs: Span, vb: &[u8], ver: u8, kind: NameKind) -> bool {
        match kind {
            NameKind::Other => true,
            NameKind::Host if (self.flags & (FS_RESP | FS_HOST)) == 0 => {
                self.flags |= FS_HOST | FS_HOST_U;
                self.host_span = vs;
                true
            }
            NameKind::Host => (self.flags & FS_RESP) != 0,
            NameKind::Expect => {
                if (self.flags & FS_RESP) == 0 && vb.eq_ignore_ascii_case(b"100-continue") {
                    self.flags |= FS_EXPECT_100;
                }
                true
            }
            NameKind::Connection => {
                let b = match_conn_fast(vb);
                self.flags |= b;
                b != 0
            }
            NameKind::ContentLength => {
                (self.flags & FS_CL) == 0
                    && (1..=19).contains(&vb.len())
                    && parse_cl_le19(vb).is_some_and(|cl| {
                        cl <= self.max_cl && {
                            self.flags |= FS_CL;
                            self.cl_value = cl;
                            true
                        }
                    })
            }
            NameKind::TransferEncoding => {
                ver == 1 && (self.flags & FS_TE) == 0 && eq_ascii_lower_alpha7(vb, b"chun", b"nked") && {
                    self.flags |= FS_TE | FS_CHUNK;
                    true
                }
            }
            NameKind::Upgrade => {
                if (self.flags & FS_UPG) == 0 {
                    self.flags |= FS_UPG;
                    self.upgrade_span = vs;
                }
                if vb.len() == 3 && (vb[0] | 0x20) == b'h' && vb[1] == b'2' && (vb[2] | 0x20) == b'c' {
                    self.flags |= FS_H2C;
                    return true;
                }
                !vb.contains(&b',')
            }
            NameKind::Http2Settings => {
                self.flags |= FS_H2;
                true
            }
        }
    }

    #[inline(always)]
    fn try_fast_span(&mut self, buf: &[u8], val: Span, ver: u8, kind: NameKind) -> bool {
        let vb = if matches!(kind, NameKind::Connection | NameKind::ContentLength | NameKind::TransferEncoding | NameKind::Expect | NameKind::Upgrade) { val.get(buf) } else { Some(&[][..]) };
        vb.is_some_and(|s| self.try_fast_slice(val, s, ver, kind))
    }

    #[inline(never)]
    fn header_sec_fast(&mut self, buf: &[u8], name: Span, val: Span, ver: u8) -> bool {
        let (no, nl) = (name.off as usize, name.len as usize);
        let k = classify_name_kind(&buf[no..no + nl]);
        if k == NameKind::Other {
            return false;
        }
        if !self.try_fast_span(buf, val, ver, k) {
            self.header_slow(buf, name, val, ver);
        }
        true
    }

    /// Feeds one parsed header (value OWS-trimmed) and records the first framing error.
    #[inline(always)]
    pub fn header(&mut self, buf: &[u8], name: Span, value: Span, ver: u8, crlf: bool) {
        self.flags |= u32::from(!crlf) * FS_BAD_CRLF;
        if self.error.is_some() {
            return;
        }
        if name.len.wrapping_sub(1) >= self.max_name || value.len > self.max_value {
            self.header_slow(buf, name, value, ver);
            return;
        }
        let (no, nl) = (name.off as usize, name.len as usize);
        if (no as u64 + nl as u64) > buf.len() as u64 {
            self.error = self.fail::<()>(buf, SecureError::Parse(ParseError::Invalid)).err();
            return;
        }
        if nl <= 17 && SEC_FIRST_BYTE[nl] != 0 && _swar::maybe_security_header_first(nl, buf[no]) && self.header_sec_fast(buf, name, value, ver) {
            return;
        }
        if !name_has_no_us_fast(buf, no, nl) {
            self.header_slow(buf, name, value, ver);
        }
    }

    #[inline(always)]
    fn header_no_us_sec_inline(&mut self, buf: &[u8], name: Span, val: Span, ver: u8) {
        let (no, nl) = (name.off as usize, name.len as usize);
        if (no as u64 + nl as u64) > buf.len() as u64 {
            self.error = self.fail::<()>(buf, SecureError::Parse(ParseError::Invalid)).err();
            return;
        }
        let k = classify_name_kind(&buf[no..no + nl]);
        if k != NameKind::Other && !self.try_fast_span(buf, val, ver, k) {
            self.header_slow(buf, name, val, ver);
        }
    }

    #[inline(never)]
    fn header_no_us_sec(&mut self, buf: &[u8], name: Span, val: Span, ver: u8) {
        self.header_no_us_sec_inline(buf, name, val, ver);
    }

    /// Feeds one parsed header whose name is already proven free of `'_'`.
    #[inline(always)]
    pub(crate) fn header_no_us(&mut self, buf: &[u8], name: Span, value: Span, ver: u8) {
        if self.error.is_some() {
            return;
        }
        if name.len.wrapping_sub(1) >= self.max_name || value.len > self.max_value {
            self.header_slow(buf, name, value, ver);
            return;
        }
        let (no, nl) = (name.off as usize, name.len as usize);
        if nl <= 17 && (no as u64 + nl as u64) <= buf.len() as u64 && SEC_FIRST_BYTE[nl] != 0 && _swar::maybe_security_header_first(nl, buf[no]) {
            self.header_no_us_sec(buf, name, value, ver);
        } else if (no as u64 + nl as u64) > buf.len() as u64 {
            self.error = self.fail::<()>(buf, SecureError::Parse(ParseError::Invalid)).err();
        }
    }

    /// Feeds one parsed header (value OWS-trimmed) whose name is already SWAR/SIMD-proven free of `'_'`.
    #[doc(hidden)]
    #[inline(always)]
    pub fn header_no_underscores(&mut self, buf: &[u8], name: Span, value: Span, ver: u8, crlf: bool) {
        self.flags |= u32::from(!crlf) * FS_BAD_CRLF;
        self.header_no_us(buf, name, value, ver);
    }

    #[inline(never)]
    fn headers_no_us_loop(&mut self, buf: &[u8], headers: &[Header], ver: u8) {
        let (mn, mv, blen) = (self.max_name, self.max_value, buf.len() as u64);
        for h in headers {
            let nl_u32 = h.name.len;
            if (nl_u32.wrapping_sub(1) >= mn) | (h.value.len > mv) {
                self.header_slow(buf, h.name, h.value, ver);
                if self.error.is_some() {
                    return;
                }
                continue;
            }
            let nl = nl_u32 as usize;
            if nl == 4 {
                let no = h.name.off as usize;
                if (no as u64 + 4) > blen {
                    self.error = self.fail::<()>(buf, SecureError::Parse(ParseError::Invalid)).err();
                    return;
                }
                if eq_ascii_lower_alpha4(buf, no, b"host") {
                    if (self.flags & (FS_RESP | FS_HOST)) == 0 {
                        self.flags |= FS_HOST | FS_HOST_U;
                        self.host_span = h.value;
                    } else if (self.flags & FS_RESP) == 0 {
                        self.header_slow(buf, h.name, h.value, ver);
                        if self.error.is_some() {
                            return;
                        }
                    }
                }
                continue;
            }
            if nl <= 17 && SEC_FIRST_BYTE[nl] != 0 {
                let no = h.name.off as usize;
                if (no as u64 + nl as u64) > blen {
                    self.error = self.fail::<()>(buf, SecureError::Parse(ParseError::Invalid)).err();
                    return;
                }
                if _swar::maybe_security_header_first(nl, buf[no]) {
                    self.header_no_us_sec_inline(buf, h.name, h.value, ver);
                    if self.error.is_some() {
                        return;
                    }
                }
            }
        }
    }

    /// Feeds a batch of headers whose names are already proven free of `'_'`.
    #[inline(never)]
    pub fn headers_no_underscores(&mut self, buf: &[u8], headers: &[Header], ver: u8) {
        if self.error.is_some() || headers.is_empty() {
            return;
        }
        if headers.len() == 1 {
            let h = &headers[0];
            if h.name.len == 4 && h.value.len <= self.max_value && self.max_name >= 4 {
                let no = h.name.off as usize;
                if (no as u64 + 4) <= buf.len() as u64 {
                    if !eq_ascii_lower_alpha4(buf, no, b"host") {
                        return;
                    }
                    if (self.flags & (FS_RESP | FS_HOST)) == 0 {
                        self.flags |= FS_HOST | FS_HOST_U;
                        self.host_span = h.value;
                        return;
                    }
                    if (self.flags & FS_RESP) != 0 {
                        return;
                    }
                }
            }
        }
        self.headers_no_us_loop(buf, headers, ver);
    }

    /// Feeds one raw `(name, value)` byte slice pair for framing-only validation (OWS-trims `value`).
    #[inline]
    pub fn header_pair(&mut self, name: &[u8], value: &[u8], ver: u8) {
        if self.error.is_some() {
            return;
        }
        if name.len() > self.max_name as usize || value.len() > self.max_value as usize {
            self.error = Some(SecureError::TooLarge);
            return;
        }
        if name.is_empty() {
            self.error = Some(SecureError::MalformedHeaderName);
            return;
        }
        let us = name.contains(&b'_');
        let kind = if us || name.len() > 17 { NameKind::Other } else { classify_name_kind(name) };
        if kind == NameKind::Other && !us {
            return;
        }
        let vb = trim_slice(value, 0).0;
        if !us && kind != NameKind::Host && self.try_fast_slice(Span::default(), vb, ver, kind) {
            return;
        }
        if let Err(e) = self.apply_cold(name, vb, Span::default(), ver, (us, kind)) {
            self.error = Some(e);
        }
    }

    /// Feeds one syntax-validated outbound `(name, value)` pair into this `FramingState`,
    /// returning `Some(trimmed_host)` when a request `Host` header is validated.
    #[inline(always)]
    pub(crate) fn feed_outbound_header<'a>(&mut self, name: &[u8], value: &'a [u8], has_underscore: bool, is_req: bool) -> Result<Option<&'a [u8]>, SecureError> {
        if !has_underscore && !_swar::maybe_security_header_first(name.len(), name[0]) {
            return Ok(None);
        }
        let kind = if has_underscore { NameKind::Other } else { classify_name_kind(name) };
        if !has_underscore && kind == NameKind::Other {
            return Ok(None);
        }
        let vb = trim_slice(value, 0).0;
        if !has_underscore && kind == NameKind::Host && is_req {
            if (self.flags & FS_HOST) != 0 {
                return Err(SecureError::DuplicateHost);
            }
            if !host_valid(vb) {
                return Err(SecureError::MalformedHost);
            }
            self.flags |= FS_HOST;
            return Ok(Some(vb));
        }
        if has_underscore || !self.try_fast_slice(Span::default(), vb, 1, kind) {
            self.apply_cold(name, vb, Span::default(), 1, (has_underscore, kind))?;
        }
        Ok(None)
    }

    /// Finalizes framing-only rules (CL/TE conflicts, TE completion, version, status) returning `(content_length, is_chunked)`.
    #[inline]
    pub fn finish_framing(&self, ver: u8, status: Option<u16>) -> Result<(Option<u64>, bool), SecureError> {
        if ver > 1 {
            return Err(SecureError::Parse(ParseError::Invalid));
        }
        if let Some(e) = self.error {
            return Err(e);
        }
        let cl = (self.flags & FS_CL) != 0;
        let te = (self.flags & FS_TE) != 0;
        if cl && te {
            return Err(SecureError::ContentLengthAndTransferEncoding);
        }
        if (self.flags & (FS_TE | FS_CHUNK)) == FS_TE {
            return Err(SecureError::MalformedTransferEncoding);
        }
        if (self.flags & FS_RESP) != 0 && matches!(status, Some(s) if ((s < 200 || s == 204) && (cl || te)) || (s == 304 && te)) {
            return Err(SecureError::UnexpectedBody);
        }
        Ok((cl.then_some(self.cl_value), (self.flags & FS_CHUNK) != 0))
    }

    #[cold]
    #[inline(never)]
    fn fail<T>(&mut self, buf: &[u8], fallback: SecureError) -> Result<T, SecureError> {
        if (self.flags & FS_HOST_U) != 0 {
            self.flags &= !FS_HOST_U;
            if let Err(e) = host_valid_checked(buf, self.host_span) {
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
            self.error = self.fail::<()>(buf, SecureError::TooLarge).err();
            return;
        }
        if name.len == 0 {
            self.error = self.fail::<()>(buf, SecureError::MalformedHeaderName).err();
            return;
        }
        let Some(nb) = name.get(buf) else {
            self.error = self.fail::<()>(buf, SecureError::Parse(ParseError::Invalid)).err();
            return;
        };
        let (no, nl) = (name.off as usize, name.len as usize);
        let (us, k) = classify_name_trusted(buf, no, nl);
        if k == NameKind::Other && !us {
            return;
        }
        let skip = matches!(k, NameKind::Other | NameKind::Http2Settings) || (k == NameKind::Host && (self.flags & FS_RESP) != 0);
        let vb = if skip { Ok(&[][..]) } else { span_bytes(buf, val) };
        if let Err(e) = vb.and_then(|v| self.apply_cold(nb, v, val, ver, (us, k))) {
            self.error = self.fail::<()>(buf, e).err();
        }
    }

    #[cold]
    #[inline(never)]
    fn apply_cold(&mut self, nb: &[u8], vb: &[u8], vs: Span, ver: u8, (us, kind): (bool, NameKind)) -> Result<(), SecureError> {
        if us {
            reject_if_forbidden_underscore(nb, (self.flags & FS_NO_US) != 0)?;
        }
        match kind {
            NameKind::Host if (self.flags & FS_RESP) == 0 => {
                if (self.flags & FS_HOST) != 0 {
                    return Err(SecureError::DuplicateHost);
                }
                self.flags |= FS_HOST;
                if !host_valid(vb) {
                    return Err(SecureError::MalformedHost);
                }
                self.host_span = vs;
            }
            NameKind::Expect if (self.flags & FS_RESP) == 0 => {
                if vb.eq_ignore_ascii_case(b"100-continue") {
                    self.flags |= FS_EXPECT_100;
                }
            }
            NameKind::Connection => {
                for p in vb.split(|&c| c == b',') {
                    let t = trim_slice_slow(p, 0).0;
                    if t.eq_ignore_ascii_case(b"host") || t.eq_ignore_ascii_case(b"content-length") || t.eq_ignore_ascii_case(b"transfer-encoding") {
                        return Err(SecureError::ConnectionListsFramingHeader);
                    }
                    self.flags |= match_conn_fast(t);
                }
            }
            NameKind::Upgrade => {
                if (self.flags & FS_UPG) == 0 {
                    self.flags |= FS_UPG;
                    self.upgrade_span = vs;
                }
                if vb.split(|&b| b == b',').any(|p| trim_slice_slow(p, 0).0.eq_ignore_ascii_case(b"h2c")) {
                    self.flags |= FS_H2C;
                }
            }
            NameKind::Http2Settings => self.flags |= FS_H2,
            NameKind::ContentLength => {
                if (self.flags & FS_CL) != 0 {
                    return Err(SecureError::DuplicateContentLength);
                }
                self.flags |= FS_CL;
                let cl = parse_content_length(vb).ok_or(SecureError::MalformedContentLength)?;
                if cl > self.max_cl {
                    return Err(SecureError::ContentLengthTooLarge);
                }
                self.cl_value = cl;
            }
            NameKind::TransferEncoding => {
                if (self.flags & FS_TE_LIST) == 0 {
                    if (self.flags & FS_TE) != 0 {
                        return Err(SecureError::DuplicateTransferEncoding);
                    }
                    self.flags |= FS_TE;
                    if ver == 0 || !vb.eq_ignore_ascii_case(b"chunked") {
                        return Err(SecureError::MalformedTransferEncoding);
                    }
                    self.flags |= FS_CHUNK;
                } else {
                    self.flags |= FS_TE;
                    if ver == 0 || (self.flags & FS_CHUNK) != 0 {
                        return Err(SecureError::MalformedTransferEncoding);
                    }
                    if te_list_line(vb).ok_or(SecureError::MalformedTransferEncoding)? {
                        self.flags |= FS_CHUNK;
                    }
                }
            }
            NameKind::Host | NameKind::Expect | NameKind::Other => {}
        }
        Ok(())
    }

    /// Finalizes framing rules and returns [`SecureMetadata`].
    #[inline(always)]
    pub fn finish(&self, buf: &[u8], method: Option<Span>, path: Option<Span>, ver: u8, status: Option<u16>) -> Result<SecureMetadata, SecureError> {
        let f = self.flags;
        let has = |bit| (f & bit) != 0;
        if ver > 1 {
            return Err(SecureError::Parse(ParseError::Invalid));
        }
        if (f & (FS_CRLF | FS_BAD_CRLF)) == (FS_CRLF | FS_BAD_CRLF) {
            return Err(SecureError::BareLineEnding);
        }
        if let Some(e) = self.error {
            return Err(e);
        }
        if has(FS_HOST_U) {
            host_valid_checked(buf, self.host_span)?;
        }
        let (cl, te, host, req) = (has(FS_CL), has(FS_TE), has(FS_HOST), !has(FS_RESP));
        if te {
            if cl {
                return Err(SecureError::ContentLengthAndTransferEncoding);
            }
            if !has(FS_CHUNK) {
                return Err(SecureError::MalformedTransferEncoding);
            }
        }
        let host_opt = host.then_some(self.host_span);
        if req {
            if ver == 1 && !host {
                return Err(SecureError::MissingHost);
            }
            let m = match method {
                Some(ms) => {
                    let m = span_bytes(buf, ms)?;
                    if (cl | te) && m == b"CONNECT" {
                        return Err(SecureError::UnexpectedBody);
                    }
                    m
                }
                None => b"",
            };
            if let Some(p) = path {
                uri::validate_target(buf, m, p, host_opt, self.max_target as usize, has(FS_BR))?;
            }
        } else if matches!(status, Some(s) if ((s < 200 || s == 204) && (cl || te)) || (s == 304 && te)) {
            return Err(SecureError::UnexpectedBody);
        }
        Ok(SecureMetadata {
            content_length: cl.then_some(self.cl_value),
            is_chunked: has(FS_CHUNK),
            host: host_opt,
            upgrade: has(FS_UPG).then_some(self.upgrade_span),
            h2c_upgrade: (f & (FS_H2 | FS_H2C)) == (FS_H2 | FS_H2C),
            connection: ConnectionSignals(((f >> 13) & 0x7) as u8),
            expect_100_continue: has(FS_EXPECT_100),
        })
    }
}

// ---------------------------------------------------------------------------
// Single-Source-of-Truth CRLF & Terminating Blank-Line Verifier
// ---------------------------------------------------------------------------

#[cold]
fn check_eol_slow(buf: &[u8], mut j: usize, require_blank_line: bool) -> Result<(), SecureError> {
    while matches!(buf.get(j), Some(b' ' | b'\t')) {
        j += 1;
    }
    if buf.get(j..j + 2) != Some(b"\r\n") {
        return Err(SecureError::BareLineEnding);
    }
    if require_blank_line && buf.get(j + 2..j + 4) != Some(b"\r\n") {
        return Err(SecureError::BareLineEnding);
    }
    Ok(())
}

#[cold]
#[inline(never)]
fn check_eols_slow(buf: &[u8], hs: &[Header], last_for_blank: Option<&Header>) -> Result<(), SecureError> {
    for h in hs {
        check_eol_slow(buf, h.value.off as usize + h.value.len as usize, false)?;
    }
    if let Some(last) = last_for_blank {
        check_eol_slow(buf, last.value.off as usize + last.value.len as usize, true)?;
    }
    Ok(())
}

#[cold]
#[inline(never)]
fn verify_head_crlf_slow(buf: &[u8], hs: &[Header], method: Option<Span>, path: Option<Span>) -> Result<(), SecureError> {
    let lead_ok = |p: &[u8]| !p.iter().enumerate().any(|(i, &b)| (b == b'\n' && p.get(i.wrapping_sub(1)) != Some(&b'\r')) || (b == b'\r' && p.get(i + 1) != Some(&b'\n')));
    if let Some(ms) = method {
        let mo = ms.off as usize;
        if mo > buf.len() {
            return Err(SecureError::Parse(ParseError::Invalid));
        }
        if mo != 0 && !lead_ok(&buf[..mo]) {
            return Err(SecureError::BareLineEnding);
        }
    }
    if let Some(first) = hs.first() {
        let no = first.name.off as usize;
        if no > buf.len() {
            return Err(SecureError::Parse(ParseError::Invalid));
        }
        let bare = no > 0 && buf.get(no.wrapping_sub(2)..no) != Some(b"\r\n") && matches!(buf[no - 1], b'\n' | b'\r');
        if bare || !(method.is_some() || !matches!(buf.first(), Some(b'\n' | b'\r')) || lead_ok(&buf[..no])) {
            return Err(SecureError::BareLineEnding);
        }
    } else {
        let st = match path.or(method) {
            Some(p) => (p.off as usize).checked_add(p.len as usize).filter(|&e| e <= buf.len()).ok_or(SecureError::Parse(ParseError::Invalid))?,
            None => 0,
        };
        let d = buf[st..].iter().position(|&b| b == b'\r' || b == b'\n').ok_or(SecureError::BareLineEnding)?;
        return check_eol_slow(buf, st + d, true);
    }
    Ok(())
}

/// Tracks deferred strict-CRLF checks across a header slice and structurally guarantees
/// that the terminating `\r\n\r\n` blank line is ALWAYS verified on `hs.last()`.
struct CrlfTracker {
    enabled: bool,
    pending_slow: bool,
    checked_up_to: usize,
}

impl CrlfTracker {
    #[inline(always)]
    fn new(enabled: bool) -> Self {
        Self { enabled, pending_slow: false, checked_up_to: 0 }
    }

    #[inline(always)]
    fn note_value_end(&mut self, buf: &[u8], ve: usize) {
        if self.enabled {
            self.pending_slow |= ve + 2 > buf.len() || read_le_u16(buf, ve) != u16::from_le_bytes(*b"\r\n");
        }
    }

    /// Flushes any pending slow EOL checks in `hs[self.checked_up_to..end_idx]` before reporting
    /// or processing an error, so `BareLineEnding` always takes precedence over later errors.
    #[inline(always)]
    fn flush_range(&mut self, buf: &[u8], hs: &[Header], end_idx: usize, fr: &mut FramingState) -> Result<(), SecureError> {
        if self.pending_slow {
            if let Err(ce) = check_eols_slow(buf, &hs[self.checked_up_to..end_idx], None) {
                return fr.fail(buf, ce);
            }
            self.pending_slow = false;
            self.checked_up_to = end_idx;
        }
        Ok(())
    }

    #[inline(always)]
    fn fail_with<T>(&mut self, buf: &[u8], hs: &[Header], end_idx: usize, fr: &mut FramingState, err: SecureError) -> Result<T, SecureError> {
        self.flush_range(buf, hs, end_idx, fr)?;
        fr.fail(buf, err)
    }

    /// Verifies all remaining unchecked header EOLs AND unconditionally verifies the terminating
    /// `\r\n\r\n` blank line after `hs.last()` (never skipped even if `checked_up_to == hs.len()`).
    #[inline(always)]
    fn finish(self, buf: &[u8], hs: &[Header], fr: &mut FramingState) -> Result<(), SecureError> {
        if !self.enabled {
            return Ok(());
        }
        let mut need_slow = self.pending_slow;
        if let Some(last) = hs.last() {
            let j = last.value.off as usize + last.value.len as usize;
            need_slow |= j + 4 > buf.len() || read_le_u32(buf, j) != u32::from_le_bytes(*b"\r\n\r\n");
        }
        if need_slow {
            if let Err(e) = check_eols_slow(buf, &hs[self.checked_up_to..], hs.last()) {
                return fr.fail(buf, e);
            }
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Unified Validation Pipeline & Speculative Fast Path
// ---------------------------------------------------------------------------

/// Speculative zero-branch fast path for clean HTTP/1.1 requests whose spans are already
/// syntax-validated (`validate_preparsed_request_headers`).
///
/// Every invariant checked here is a strict subset of [`validate_headers_pipeline`]; any edge
/// case (e.g. non-origin target, `Content-Length`, `Transfer-Encoding`, trailing OWS before
/// `\r\n`, >16-byte header names, underscores, duplicate `Host`) returns `None` and immediately
/// falls back to the unified pipeline.
#[inline(always)]
fn try_validate_trusted_req_fast(buf: &[u8], hs: &[Header], cfg: &SecureConfig, ver: u8, method: Option<Span>, path: Option<Span>) -> Option<SecureMetadata> {
    let (blen, mv) = (buf.len(), cfg.max_value);
    if !cfg.strict_crlf || cfg.max_name < 16 || hs.is_empty() || hs.len() > cfg.max_headers || ver > 1 {
        return None;
    }
    if let Some(ms) = method {
        let (mo, ml) = (ms.off as usize, ms.len as usize);
        if mo != 0 || ml > blen || cfg.allow_any_method {
            return None;
        }
        let ok = match ml {
            3 => &buf[..3] == b"GET" || &buf[..3] == b"PUT",
            4 => {
                let w = read_le_u32(buf, 0);
                w == u32::from_le_bytes(*b"POST") || w == u32::from_le_bytes(*b"HEAD")
            }
            _ => false,
        };
        if !ok {
            return None;
        }
    }
    let no0 = hs[0].name.off as usize;
    if no0 < 2 || no0 > blen || read_le_u16(buf, no0 - 2) != u16::from_le_bytes(*b"\r\n") || (method.is_none() && matches!(buf[0], b'\n' | b'\r')) {
        return None;
    }
    let lim16 = blen.checked_sub(16)?;
    let lim2 = blen - 2;
    let (mut flags, mut host_span, mut crlf_diff, mut us_acc, mut last_ve) = (0u32, Span::default(), 0u32, [0u8; 16], 0usize);
    for h in hs {
        let (no, nl, vo, vl) = (h.name.off as usize, h.name.len as usize, h.value.off as usize, h.value.len as usize);
        let (nm1, ve) = (nl.wrapping_sub(1), vo.wrapping_add(vl));
        if ((no > lim16) | (ve > lim2)) | ((nm1 >= 16) | (vl > mv)) {
            return None;
        }
        crlf_diff |= (read_le_u16(buf, ve) ^ u16::from_le_bytes(*b"\r\n")) as u32;
        last_ve = ve;
        let c = load16(buf, no);
        let idx = nm1 & 15;
        let mask = LEN_MASK[idx + 1];
        for i in 0..16 {
            let eq = if c[i] == b'_' { 0xffu8 } else { 0 };
            us_acc[i] |= eq & mask[i];
        }
        if ((SEC_FIRST_MASK_M1[idx] >> (c[0] & 31)) & 1) != 0 {
            if nl == 4 && eq_ascii_lower_alpha4(buf, no, b"host") && (flags & FS_HOST) == 0 {
                flags |= FS_HOST;
                host_span = h.value;
                continue;
            }
            if nl == 10 && eq_ascii_lower_alpha8(buf, no, b"connecti") && eq_ascii_lower_alpha2(buf, no + 8, b"on") {
                let b = match_conn_fast(&buf[vo..ve]);
                if b != 0 {
                    flags |= b;
                    continue;
                }
            }
            return None;
        }
    }
    if any_nonzero_16(us_acc) {
        return None;
    }
    if crlf_diff != 0 || last_ve + 4 > blen || read_le_u32(buf, last_ve) != u32::from_le_bytes(*b"\r\n\r\n") {
        return None;
    }
    let has_host = (flags & FS_HOST) != 0;
    if ver == 1 && !has_host {
        return None;
    }
    if has_host && !host_valid(&buf[host_span.off as usize..host_span.off as usize + host_span.len as usize]) {
        return None;
    }
    if let Some(p) = path {
        let (po, pl) = (p.off as usize, p.len as usize);
        if pl == 0 || po + pl > blen || pl > cfg.max_target || buf[po] != b'/' || !uri::origin_target_valid(buf, po, pl, cfg.allow_browser_target) {
            return None;
        }
    }
    Some(SecureMetadata {
        content_length: None,
        is_chunked: false,
        host: has_host.then_some(host_span),
        upgrade: None,
        h2c_upgrade: false,
        connection: ConnectionSignals(((flags >> 13) & 0x7) as u8),
        expect_100_continue: false,
    })
}

#[cold]
#[inline(never)]
fn scan_trusted_headers<const RESP: bool>(buf: &[u8], hs: &[Header], fr: &mut FramingState, crlf: &mut CrlfTracker, ver: u8) -> Result<(), SecureError> {
    let (blen, mn, mv) = (buf.len() as u64, fr.max_name as usize, fr.max_value as usize);
    for (idx, h) in hs.iter().enumerate() {
        let (no, nl, vo, vl) = (h.name.off as usize, h.name.len as usize, h.value.off as usize, h.value.len as usize);
        let bad_bounds = ((no as u64 + nl as u64) > blen) | ((vo as u64 + vl as u64) > blen);
        let bad_len = (nl.wrapping_sub(1) >= mn) | (vl > mv);
        if bad_bounds | bad_len {
            let err = if bad_bounds {
                SecureError::Parse(ParseError::Invalid)
            } else if nl == 0 {
                SecureError::MalformedHeaderName
            } else {
                SecureError::TooLarge
            };
            return crlf.fail_with(buf, hs, idx, fr, err);
        }
        let ve = vo + vl;
        crlf.note_value_end(buf, ve);
        let no_us = if nl <= 16 && no + 16 <= buf.len() { !has_us_le16(load16(buf, no), nl) } else { name_has_no_us_fast(buf, no, nl) };
        if no_us {
            if _swar::maybe_security_header_first(nl, buf[no]) {
                if !RESP && nl == 4 && eq_ascii_lower_alpha4(buf, no, b"host") && (fr.flags & FS_HOST) == 0 {
                    fr.flags |= FS_HOST | FS_HOST_U;
                    fr.host_span = h.value;
                    continue;
                }
                if nl == 10 && eq_ascii_lower_alpha8(buf, no, b"connecti") && eq_ascii_lower_alpha2(buf, no + 8, b"on") {
                    let b = match_conn_fast(&buf[vo..ve]);
                    if b != 0 {
                        fr.flags |= b;
                        continue;
                    }
                }
                crlf.flush_range(buf, hs, idx + 1, fr)?;
                fr.header_no_us_sec(buf, h.name, h.value, ver);
                if let Some(e) = fr.error {
                    return Err(e);
                }
            }
            continue;
        }
        crlf.flush_range(buf, hs, idx + 1, fr)?;
        fr.header_slow(buf, h.name, h.value, ver);
        if let Some(e) = fr.error {
            return Err(e);
        }
    }
    Ok(())
}

/// Single unified HTTP/1.x header validation pipeline for trusted/untrusted requests and responses.
#[inline(never)]
fn validate_headers_pipeline<const TRUSTED: bool, const RESP: bool>(
    buf: &[u8], hs: &[Header], cfg: &SecureConfig, ver: u8, method: Option<Span>, path: Option<Span>, status: Option<u16>,
) -> Result<SecureMetadata, SecureError> {
    if !RESP {
        if let Some(ms) = method {
            validate_method(buf, ms, cfg)?;
        }
    }
    if ver > 1 {
        return Err(SecureError::Parse(ParseError::Invalid));
    }
    if hs.len() > cfg.max_headers {
        return Err(SecureError::TooLarge);
    }
    let mut fr = FramingState::init(RESP, cfg);
    let (req_method, req_path) = if RESP { (None, None) } else { (method, path) };
    if cfg.strict_crlf {
        let fast_head_ok = req_method.is_none_or(|m| m.off == 0)
            && hs.first().is_some_and(|h| {
                let o = h.name.off as usize;
                o >= 2 && o <= buf.len() && read_le_u16(buf, o - 2) == u16::from_le_bytes(*b"\r\n") && (req_method.is_some() || !matches!(buf.first(), Some(b'\n' | b'\r')))
            });
        if !fast_head_ok {
            verify_head_crlf_slow(buf, hs, req_method, req_path)?;
        }
    }
    let mut crlf = CrlfTracker::new(cfg.strict_crlf);
    if TRUSTED {
        scan_trusted_headers::<RESP>(buf, hs, &mut fr, &mut crlf, ver)?;
    } else {
        let (blen, mn, mv) = (buf.len() as u64, cfg.max_name, cfg.max_value);
        for (idx, h) in hs.iter().enumerate() {
            let (no, nl, vo, vl) = (h.name.off as usize, h.name.len as usize, h.value.off as usize, h.value.len as usize);
            if (no as u64 + nl as u64) > blen || (vo as u64 + vl as u64) > blen {
                return crlf.fail_with(buf, hs, idx, &mut fr, SecureError::Parse(ParseError::Invalid));
            }
            if nl > mn || vl > mv {
                return crlf.fail_with(buf, hs, idx, &mut fr, SecureError::TooLarge);
            }
            if nl == 0 {
                return crlf.fail_with(buf, hs, idx, &mut fr, SecureError::MalformedHeaderName);
            }
            let ve = vo + vl;
            crlf.note_value_end(buf, ve);
            let (vb, s) = trim_slice(&buf[vo..ve], vo);
            let val_ok = if RESP && cfg.allow_relaxed_header_values {
                !vb.iter().any(|&b| matches!(b, 0 | b'\r' | b'\n'))
            } else if vb.len() <= 16 && s + 16 <= buf.len() {
                !any_nonzero_masked_16(bad_val(load16(buf, s)), vb.len())
            } else {
                value_control_free(vb)
            };
            if !val_ok {
                return crlf.fail_with(buf, hs, idx + 1, &mut fr, SecureError::MalformedHeaderValue);
            }
            let (us, nk) = match classify_name_untrusted(buf, no, nl) {
                Ok(p) => p,
                Err(e) => return crlf.fail_with(buf, hs, idx + 1, &mut fr, e),
            };
            let vs = Span { off: s as u32, len: vb.len() as u32 };
            if (nk != NameKind::Other || us) && (us || !fr.try_fast_slice(vs, vb, ver, nk)) {
                if let Err(e) = fr.apply_cold(&buf[no..no + nl], vb, vs, ver, (us, nk)) {
                    return crlf.fail_with(buf, hs, idx + 1, &mut fr, e);
                }
            }
        }
    }
    crlf.finish(buf, hs, &mut fr)?;
    fr.finish(buf, req_method, req_path, ver, if RESP { status } else { None })
}

#[cold]
#[inline(never)]
fn validate_preparsed_req_slow(buf: &[u8], hs: &[Header], cfg: &SecureConfig, path: Option<Span>, ver: u8, method: Option<Span>) -> Result<SecureMetadata, SecureError> {
    validate_headers_pipeline::<true, false>(buf, hs, cfg, ver, method, path, None)
}

#[inline(never)]
fn validate_preparsed_req_entry(buf: &[u8], hs: &[Header], cfg: &SecureConfig, path: Option<Span>, ver: u8, method: Option<Span>) -> Result<SecureMetadata, SecureError> {
    if let Some(meta) = try_validate_trusted_req_fast(buf, hs, cfg, ver, method, path) {
        return Ok(meta);
    }
    validate_preparsed_req_slow(buf, hs, cfg, path, ver, method)
}

// ---------------------------------------------------------------------------
// Public Validators
// ---------------------------------------------------------------------------

/// Fail-closed response header validator over already-parsed spans.
#[inline]
pub fn validate_response_headers(buf: &[u8], headers: &[Header], config: &SecureConfig, version: u8, status: Option<u16>) -> Result<SecureMetadata, SecureError> {
    validate_headers_pipeline::<false, true>(buf, headers, config, version, None, None, status)
}

/// Response framing validator over spans already syntax-validated by `marbhttp-header`.
#[inline]
pub fn validate_preparsed_response_headers(buf: &[u8], headers: &[Header], config: &SecureConfig, version: u8, status: Option<u16>) -> Result<SecureMetadata, SecureError> {
    validate_headers_pipeline::<true, true>(buf, headers, config, version, None, None, status)
}

/// Fail-closed request header validator over already-parsed spans.
#[inline]
pub fn validate_request_headers_strict(buf: &[u8], headers: &[Header], config: &SecureConfig, path: Option<Span>, version: u8, method: Option<Span>) -> Result<SecureMetadata, SecureError> {
    validate_headers_pipeline::<false, false>(buf, headers, config, version, method, path, None)
}

/// Request framing validator over spans already syntax-validated by `marbhttp-header`.
#[inline]
pub fn validate_preparsed_request_headers(buf: &[u8], headers: &[Header], config: &SecureConfig, path: Option<Span>, version: u8, method: Option<Span>) -> Result<SecureMetadata, SecureError> {
    validate_preparsed_req_entry(buf, headers, config, path, version, method)
}
