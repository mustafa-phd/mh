//! Cleartext HTTP/2 (`h2c`) protocol detection, `HTTP2-Settings` encoding/decoding, and fused single-pass HTTP/1.1 `Upgrade: h2c` parsing (RFC 7540 §3.2 / RFC 9113 §3.4).
//!
//! ```
//! use marbhttp_h2::frame::{Setting, SettingId, CLIENT_PREFACE};
//! use marbhttp_h2::h2c::{
//!     decode_http2_settings_into, detect_cleartext_protocol, encode_http2_settings, CleartextProtocol,
//! };
//!
//! assert_eq!(detect_cleartext_protocol(CLIENT_PREFACE), CleartextProtocol::H2cPriorKnowledge);
//! assert_eq!(detect_cleartext_protocol(b"GET / HTTP/1.1\r\n"), CleartextProtocol::Http1);
//!
//! let mut encoded = Vec::new();
//! encode_http2_settings(&[Setting { id: SettingId::MaxConcurrentStreams, value: 100 }], &mut encoded).unwrap();
//! let mut raw = Vec::new();
//! let n = decode_http2_settings_into(&encoded, 16_384, &mut raw).unwrap();
//! assert_eq!(n, 6);
//! ```

use crate::{
    conn::{collect_local_settings, H2Config, H2Connection, H2Role, RemoteSettingsState, MAX_LOCAL_SETTINGS_COUNT},
    error::H2Error,
    frame::{Setting, SettingId, StreamPriority, CLIENT_PREFACE, MAX_MAX_FRAME_SIZE},
    hpack::{HeaderBlockScratch, HPACK_ENTRY_OVERHEAD},
    validate::{map_err, H2RequestHead},
};
use alloc::vec::Vec;
use marbhttp_header_secure::{
    _swar, base64,
    binary_http::{
        as_dyn_sink, copy_lower_ascii_swar, copy_short_inline, find_h1_line_crlf, http1_target_to_path, is_valid_strict_pchar, next_intmap_seed, path_valid, scan_h1_header_value_swar, FIELD_BLOCK_INLINE_BUF,
        FIELD_BLOCK_INLINE_HDRS,
    },
    host_valid, is_tchar_byte, matches_obfuscated_header, trim_ows, validate_method, ByteSink, FramingState, Header as SpanHeader, ParseError, SecureConfig, SecureError, Span, OBF_FRAMING,
};
/// Standard HTTP/1.1 `101 Switching Protocols` response for accepted `h2c` upgrades (RFC 7540 §3.2).
pub const H2C_UPGRADE_RESPONSE: &[u8; 71] = b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: h2c\r\n\r\n";

doc_enum! {
    /// Result of inspecting the leading bytes of a cleartext TCP connection.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub enum CleartextProtocol {
        H2cPriorKnowledge => "Complete 24-byte HTTP/2 client connection preface (`h2c` prior knowledge).";
        Http1 => "Leading bytes represent an HTTP/1.x request.";
        Incomplete => "Input is too short to distinguish `h2c` prior knowledge from HTTP/1.x.";
        Invalid => "Input is neither a valid HTTP/2 preface nor a valid HTTP/1.x request start.";
    }
}
const MAX_DETECT_METHOD_LEN: usize = 32;
#[cold]
#[inline(never)]
fn detect_cleartext_slow(buf: &[u8]) -> CleartextProtocol {
    if buf.is_empty() || (buf.len() < 24 && buf[0] == b'P' && CLIENT_PREFACE.starts_with(buf)) {
        return CleartextProtocol::Incomplete;
    }
    if buf.len() < 24 && buf.starts_with(b"PRI ") {
        return CleartextProtocol::Invalid;
    }
    for (i, &b) in buf[..buf.len().min(MAX_DETECT_METHOD_LEN + 1)].iter().enumerate() {
        if b == b' ' {
            return if i == 0 { CleartextProtocol::Invalid } else { CleartextProtocol::Http1 };
        }
        if !is_tchar_byte(b) {
            return CleartextProtocol::Invalid;
        }
    }
    if buf.len() > MAX_DETECT_METHOD_LEN {
        CleartextProtocol::Invalid
    } else {
        CleartextProtocol::Http1
    }
}
#[doc = "Fast, zero-allocation cleartext protocol detector (RFC 9113 §3.4)."]
#[inline(always)]
pub fn detect_cleartext_protocol(buf: &[u8]) -> CleartextProtocol {
    if let Some(head) = buf.first_chunk::<24>() {
        let w = u32::from_ne_bytes([head[0], head[1], head[2], head[3]]);
        if w == u32::from_ne_bytes(*b"PRI ") {
            return if head == CLIENT_PREFACE { CleartextProtocol::H2cPriorKnowledge } else { CleartextProtocol::Invalid };
        }
        if w == u32::from_ne_bytes(*b"GET ") || w == u32::from_ne_bytes(*b"PUT ") {
            return CleartextProtocol::Http1;
        }
    }
    detect_cleartext_slow(buf)
}
#[doc = "Decodes unpadded base64url bytes (RFC 4648 §5) into any [`ByteSink`], returning the number of bytes written and rolling back `out` on error."]
#[inline(always)]
pub fn decode_base64url_no_pad_into<S: ByteSink + ?Sized>(input: &[u8], out: &mut S) -> Result<usize, H2Error> {
    base64::decode_url_nopad_into_sink(input, &mut as_dyn_sink(out), H2Error::InvalidH2cUpgrade)
}
#[doc = "Decodes unpadded base64url bytes (RFC 4648 §5) into any [`ByteSink`], returning the number of bytes written and rolling back `out` on error."]
#[inline(always)]
pub fn decode_base64url_no_pad<S: ByteSink + ?Sized>(input: &[u8], out: &mut S) -> Result<usize, H2Error> {
    decode_base64url_no_pad_into(input, out)
}
#[doc = "Encodes `input` as unpadded base64url bytes (RFC 4648 §5) into any [`ByteSink`], returning the number of bytes written and rolling back `out` on error."]
#[inline(always)]
pub fn encode_base64url_no_pad_into<S: ByteSink + ?Sized>(input: &[u8], out: &mut S) -> Result<usize, H2Error> {
    base64::encode_url_nopad_into_sink(input, &mut as_dyn_sink(out)).map_err(H2Error::from)
}
/// Encodes `input` as unpadded base64url bytes (RFC 4648 §5) into `out`, returning the number of bytes written (use [`encode_base64url_no_pad_into`] for fallible [`ByteSink`] encoding).
pub fn encode_base64url_no_pad(input: &[u8], out: &mut Vec<u8>) -> usize {
    encode_base64url_no_pad_into(input, out).unwrap_or(0)
}
#[doc = "Validates and encodes `settings` as an unpadded base64url `HTTP2-Settings` header value (RFC 7540 §3.2.1 / RFC 9113 §3.2.1) into any [`ByteSink`], returning bytes written and rolling back `out` on error."]
#[inline(always)]
pub fn encode_http2_settings<S: ByteSink + ?Sized>(settings: &[Setting], out: &mut S) -> Result<usize, H2Error> {
    encode_http2_settings_dyn(settings, &mut as_dyn_sink(out))
}
#[inline(never)]
fn encode_http2_settings_dyn(settings: &[Setting], out: &mut dyn ByteSink) -> Result<usize, H2Error> {
    ensure!(settings.len().checked_mul(6).is_some_and(|l| l <= MAX_MAX_FRAME_SIZE as usize), H2Error::FrameSizeError);
    for &s in settings {
        s.validate()?;
    }
    let (el, start) = (settings.len() * 8, out.len());
    out.reserve(el);
    let mut enc = [0u8; 8];
    for &s in settings {
        let _ = base64::encode_url_nopad_into(&s.to_bytes(), &mut enc);
        out.try_extend_from_slice(&enc).inspect_err(|_| out.truncate(start))?;
    }
    Ok(el)
}
#[inline(never)]
fn encode_config_http2_settings_dyn(config: &H2Config, out: &mut dyn ByteSink) -> Result<usize, H2Error> {
    let mut norm = config.with_role(H2Role::Client);
    H2Connection::normalize_config_in_place(&mut norm);
    let mut settings = [Setting { id: SettingId::HeaderTableSize, value: 0 }; MAX_LOCAL_SETTINGS_COUNT];
    let n = collect_local_settings(&norm, &mut settings);
    ensure!(n <= norm.max_settings_entries, H2Error::ControlFrameLimitExceeded);
    encode_http2_settings_dyn(&settings[..n], out)
}
#[doc = "Encodes a client [`H2Config`]'s local `SETTINGS` parameters as an unpadded base64url `HTTP2-Settings` header value (RFC 7540 §3.2.1) into any [`ByteSink`], returning bytes written."]
pub fn encode_config_http2_settings<S: ByteSink + ?Sized>(config: &H2Config, out: &mut S) -> Result<usize, H2Error> {
    encode_config_http2_settings_dyn(config, &mut as_dyn_sink(out))
}
#[doc = "Decodes and validates an `HTTP2-Settings` header value (RFC 7540 §3.2.1) into any [`ByteSink`], returning bytes written and rolling back `out` on error."]
#[inline(always)]
pub fn decode_http2_settings_into<S: ByteSink + ?Sized>(input: &[u8], max_frame_size: u32, out: &mut S) -> Result<usize, H2Error> {
    decode_http2_settings_into_dyn(input, max_frame_size, &mut as_dyn_sink(out))
}
#[inline(always)]
fn for_each_b64url_setting(input: &[u8], max_frame_size: u32, max_entries: Option<usize>, mut f: impl FnMut(Setting) -> Result<(), H2Error>) -> Result<usize, H2Error> {
    let dl = base64::url_nopad_decoded_len(input.len()).ok_or(H2Error::InvalidH2cUpgrade)?;
    if let Some(max_e) = max_entries {
        ensure!(dl <= max_e.saturating_mul(6), H2Error::ControlFrameLimitExceeded);
    }
    ensure!(dl <= max_frame_size as usize && dl.is_multiple_of(6), H2Error::FrameSizeError);
    for c in input.as_chunks::<8>().0 {
        let (id, value) = decode_b64url_setting8_raw(c)?;
        let s = Setting { id: SettingId::from_u16(id), value };
        s.validate()?;
        f(s)?;
    }
    Ok(dl)
}
#[inline(never)]
fn decode_http2_settings_into_dyn(input: &[u8], max_frame_size: u32, out: &mut dyn ByteSink) -> Result<usize, H2Error> {
    let start = out.len();
    for_each_b64url_setting(input, max_frame_size, None, |s| out.try_extend_from_slice(&s.to_bytes()).map_err(H2Error::from)).inspect_err(|_| out.truncate(start))
}
#[doc = "Decodes and validates an `HTTP2-Settings` header value (RFC 7540 §3.2.1) into any [`ByteSink`], clearing `out` first."]
pub fn decode_http2_settings<S: ByteSink + ?Sized>(input: &[u8], max_frame_size: u32, out: &mut S) -> Result<(), H2Error> {
    out.truncate(0);
    decode_http2_settings_into_dyn(input, max_frame_size, &mut as_dyn_sink(out)).map(|_| ())
}
#[inline(always)]
fn decode_b64url_setting8_raw(c: &[u8; 8]) -> Result<(u16, u32), H2Error> {
    let (a0, a1, a2, a3) = (base64::url_dec(c[0]), base64::url_dec(c[1]), base64::url_dec(c[2]), base64::url_dec(c[3]));
    let (b0, b1, b2, b3) = (base64::url_dec(c[4]), base64::url_dec(c[5]), base64::url_dec(c[6]), base64::url_dec(c[7]));
    ensure!(((a0 | a1 | a2 | a3 | b0 | b1 | b2 | b3) & 0xC0) == 0, H2Error::InvalidH2cUpgrade);
    let hi = ((a0 as u32) << 18) | ((a1 as u32) << 12) | ((a2 as u32) << 6) | (a3 as u32);
    let lo = ((b0 as u32) << 18) | ((b1 as u32) << 12) | ((b2 as u32) << 6) | (b3 as u32);
    Ok(((hi >> 8) as u16, ((hi & 0xFF) << 24) | lo))
}
#[inline]
pub(crate) fn decode_h2c_settings_state(input: &[u8], max_frame_size: u32, max_settings_entries: usize, eff_enc_hts: usize, mut on_ext: impl FnMut(u16, u32)) -> Result<RemoteSettingsState, H2Error> {
    let mut st = RemoteSettingsState::default_initial();
    for_each_b64url_setting(input, max_frame_size, Some(max_settings_entries), |s| match s.id {
        SettingId::Unknown(ext_id) => {
            on_ext(ext_id, s.value);
            Ok(())
        }
        _ => st.apply_setting(s, eff_enc_hts, false),
    })?;
    Ok(st)
}
#[inline(always)]
fn bloom_mask(h: u64) -> u64 {
    (1u64 << (h & 63)) | (1u64 << ((h >> 6) & 63))
}
struct CaseInsensitiveNameSet<'a> {
    bloom: u64,
    seed: u64,
    len: usize,
    slots: Vec<(&'a [u8], u64)>,
}
impl<'a> CaseInsensitiveNameSet<'a> {
    #[cold]
    #[inline(never)]
    fn new(hash_seed: u64) -> Self {
        Self { bloom: 0, seed: if hash_seed != 0 { hash_seed } else { next_intmap_seed() }, len: 0, slots: Vec::new() }
    }
    #[cold]
    #[inline(never)]
    fn grow(&mut self) {
        let new_cap = (self.slots.len() * 2).max(16);
        let mask = new_cap - 1;
        let mut next = alloc::vec![(&[][..], 0u64); new_cap];
        for &(tok, h) in &self.slots {
            if tok.is_empty() {
                continue;
            }
            let mut idx = (h as usize) & mask;
            while !next[idx].0.is_empty() {
                idx = (idx + 1) & mask;
            }
            next[idx] = (tok, h);
        }
        self.slots = next;
    }
    #[cold]
    #[inline(never)]
    pub(crate) fn insert(&mut self, token: &'a [u8]) {
        let h = _swar::hash_bytes_wy::<true>(token, self.seed);
        if self.slots.is_empty() || (self.len + 1) * 4 > self.slots.len() * 3 {
            self.grow();
        }
        let mask = self.slots.len() - 1;
        let mut idx = (h as usize) & mask;
        loop {
            let (slot_tok, slot_h) = self.slots[idx];
            if slot_tok.is_empty() {
                self.slots[idx] = (token, h);
                self.len += 1;
                self.bloom |= bloom_mask(h);
                return;
            }
            if slot_h == h && slot_tok.eq_ignore_ascii_case(token) {
                return;
            }
            idx = (idx + 1) & mask;
        }
    }
    #[cold]
    #[inline(never)]
    pub(crate) fn contains(&self, name: &[u8]) -> bool {
        let h = _swar::hash_bytes_wy::<true>(name, self.seed);
        let m = bloom_mask(h);
        if (self.bloom & m) != m || self.slots.is_empty() {
            return false;
        }
        let mask = self.slots.len() - 1;
        let mut idx = (h as usize) & mask;
        loop {
            let (slot_tok, slot_h) = self.slots[idx];
            if slot_tok.is_empty() {
                return false;
            }
            if slot_h == h && slot_tok.eq_ignore_ascii_case(name) {
                return true;
            }
            idx = (idx + 1) & mask;
        }
    }
}
#[cold]
#[inline(never)]
fn parse_upgrade_slow(value: &[u8], has_u: &mut bool) -> Result<(), H2Error> {
    for t in value.split(|&b| b == b',').map(trim_ows).filter(|t| !t.is_empty()) {
        let (name, ver) = _swar::find_byte_swar(t, b'/').map_or((t, None), |s| (&t[..s], Some(&t[s + 1..])));
        ensure!(_swar::validate_token_name(name).is_some() && ver.is_none_or(|v| _swar::validate_token_name(v).is_some()) && !name.eq_ignore_ascii_case(b"h2"), H2Error::InvalidH2cUpgrade);
        *has_u |= ver.is_none() && name == b"h2c";
    }
    Ok(())
}
#[inline(always)]
fn is_priority_8(n: &[u8]) -> bool {
    n.len() == 8 && _swar::eq_ascii_8(n, 0, b"priority")
}
#[inline(always)]
const fn eof_err(truncated: bool) -> H2Error {
    if truncated {
        H2Error::HeaderSecurity(SecureError::TooLarge)
    } else {
        H2Error::Incomplete
    }
}
#[cold]
#[inline(never)]
fn parse_connection_slow<'a>(value: &'a [u8], has_u: &mut bool, has_s: &mut bool, hash_seed: u64, mut extra: Option<&mut Option<alloc::boxed::Box<CaseInsensitiveNameSet<'a>>>>) -> Result<(), H2Error> {
    for t in value.split(|&b| b == b',').map(trim_ows).filter(|t| !t.is_empty()) {
        ensure!(_swar::validate_token_name(t).is_some(), H2Error::InvalidH2cUpgrade);
        ensure!(!t.eq_ignore_ascii_case(b"close"), H2Error::InvalidH2cUpgrade);
        if t.eq_ignore_ascii_case(b"upgrade") {
            *has_u = true;
        } else if t.eq_ignore_ascii_case(b"http2-settings") {
            *has_s = true;
        } else if matches!(classify_h2c_hdr(t), H2cHdr::Keep | H2cHdr::Te)
            && let Some(ex) = extra.as_deref_mut()
        {
            ex.get_or_insert_with(|| alloc::boxed::Box::new(CaseInsensitiveNameSet::new(hash_seed))).insert(t);
        }
    }
    Ok(())
}
#[cold]
#[inline(never)]
fn validate_h2c_path_slow(pre: &[u8], tail: &[u8], method: &[u8], cfg: &SecureConfig) -> Result<(), H2Error> {
    if pre.is_empty() {
        return path_valid(tail, method, cfg).map_err(map_err);
    }
    let total = pre.len() + tail.len();
    if total <= 256 {
        let mut stack = [0u8; 256];
        stack[..pre.len()].copy_from_slice(pre);
        stack[pre.len()..total].copy_from_slice(tail);
        return path_valid(&stack[..total], method, cfg).map_err(map_err);
    }
    let mut tmp = Vec::with_capacity(total);
    tmp.extend_from_slice(pre);
    tmp.extend_from_slice(tail);
    path_valid(&tmp, method, cfg).map_err(map_err)
}
#[cold]
#[inline(never)]
fn malformed_h2c_name_err(buf: &[u8], pos: usize, end: usize) -> H2Error {
    for (i, &b) in buf[pos..end].iter().enumerate() {
        if b == b'\r' || b == b'\n' {
            return if b == b'\r' && buf.get(pos + i + 1) == Some(&b'\n') { SecureError::MalformedHeaderName } else { SecureError::BareLineEnding }.into();
        }
    }
    SecureError::MalformedHeaderName.into()
}
#[cold]
#[inline(never)]
fn malformed_h2c_no_colon_err(buf: &[u8], pos: usize, truncated: bool) -> H2Error {
    match _swar::find_eol_swar(buf, pos) {
        Some(i) if buf[i] == b'\r' && buf.get(i + 1) == Some(&b'\n') => SecureError::MalformedHeaderName.into(),
        Some(_) => SecureError::BareLineEnding.into(),
        None => eof_err(truncated),
    }
}
#[inline(always)]
fn is_upgrade_at(b: &[u8], off: usize) -> bool {
    _swar::eq_ascii_4(b, off, b"upgr") && _swar::eq_ascii_4(b, off + 3, b"rade")
}
#[inline(always)]
fn is_http2_settings_at(b: &[u8], off: usize) -> bool {
    b[off + 4] == b'2' && b[off + 5] == b'-' && _swar::eq_ascii_4(b, off, b"http") && _swar::eq_ascii_8(b, off + 6, b"settings")
}
#[inline(always)]
fn is_conn_upgrade_settings(v: &[u8]) -> bool {
    v.len() == 23 && ((v[7] == b',' && v[8] == b' ' && is_upgrade_at(v, 0) && is_http2_settings_at(v, 9)) || (v[14] == b',' && v[15] == b' ' && is_http2_settings_at(v, 0) && is_upgrade_at(v, 16)))
}
#[derive(Clone, Copy)]
enum H2cHdr {
    Keep,
    Drop,
    Te,
    Host,
    Upgrade,
    Conn,
    Settings,
    ContentLength,
    TransferEncoding,
}
#[inline(always)]
fn classify_h2c_hdr(n: &[u8]) -> H2cHdr {
    match n.len() {
        2 if (u16::from_le_bytes([n[0], n[1]]) | 0x2020) == u16::from_le_bytes(*b"te") => H2cHdr::Te,
        4 if _swar::eq_ascii_4(n, 0, b"host") => H2cHdr::Host,
        7 if is_upgrade_at(n, 0) => H2cHdr::Upgrade,
        10 => match n[0] | 0x20 {
            b'c' if _swar::is_connection_10(n, 0) => H2cHdr::Conn,
            b'k' if _swar::is_keep_alive_10(n, 0) => H2cHdr::Drop,
            _ => H2cHdr::Keep,
        },
        14 => match n[0] | 0x20 {
            b'h' if is_http2_settings_at(n, 0) => H2cHdr::Settings,
            b'c' if _swar::is_content_length_14(n) => H2cHdr::ContentLength,
            _ => H2cHdr::Keep,
        },
        16 if n[5] == b'-' && _swar::eq_ascii_4(n, 0, b"prox") && (n[4] | 0x20) == b'y' && _swar::is_connection_10(n, 6) => H2cHdr::Drop,
        17 if _swar::is_transfer_encoding_17(n) => H2cHdr::TransferEncoding,
        _ => H2cHdr::Keep,
    }
}
#[cold]
#[inline(never)]
fn ensure_framing<'a>(f: &'a mut Option<alloc::boxed::Box<FramingState>>, cfg: &SecureConfig, raw: &[u8], host: Option<(Span, Span)>, ver: u8) -> &'a mut FramingState {
    f.get_or_insert_with(|| {
        let mut fr = alloc::boxed::Box::new(FramingState::new(cfg));
        if let Some((ns, vs)) = host {
            fr.header_no_underscores(raw, ns, vs, ver, true);
        }
        fr
    })
}
/// Internal test hook exposing `copy_lower_ascii_swar` for SWAR carry regression tests.
#[doc(hidden)]
pub fn _copy_lower_ascii(dst: &mut [u8], src: &[u8]) {
    copy_lower_ascii_swar(dst, src);
}
fn resolve_slow_path<'a>(raw_target: &'a [u8], method: &[u8], cfg: &SecureConfig) -> Result<(&'a [u8], &'a [u8]), H2Error> {
    let (pre, tail) = http1_target_to_path(raw_target);
    if pre.is_empty() && tail.len() == raw_target.len() {
        ensure!(!tail.is_empty(), H2Error::InvalidPseudoHeader);
        let ok = if tail == b"*" { method == b"OPTIONS" } else { tail[0] == b'/' && !(tail.len() > 1 && tail[1] == b'/') };
        ensure!(ok, H2Error::HeaderSecurity(SecureError::MalformedRequestTarget));
    } else {
        validate_h2c_path_slow(pre, tail, method, cfg)?;
    }
    Ok((pre, tail))
}
const PRE_TRUNCATED: u8 = 1;
const PRE_HTTP11: u8 = 2;
const PRE_FAST_ORIGIN: u8 = 4;

#[derive(Clone, Copy)]
pub(crate) struct H2cPreLine {
    buf_len: u32,
    line_end: u32,
    sp1: u32,
    sp2: u32,
    flags: u8,
}
impl H2cPreLine {
    #[inline(always)]
    const fn version(self) -> u8 {
        (self.flags >> 1) & 1
    }
}
pub(crate) struct H2cParsedMeta<'a> {
    pub(crate) head: H2RequestHead,
    pub(crate) priority: StreamPriority,
    pub(crate) settings_raw: &'a [u8],
    pub(crate) is_head: bool,
    pub(crate) consumed: usize,
}
#[inline(always)]
pub(crate) fn precheck_h2c_upgrade(config: &H2Config, raw: &[u8]) -> Result<H2cPreLine, H2Error> {
    ensure!(config.allow_h2c_upgrade, H2Error::H2cUpgradeDisabled);
    ensure!(config.role == H2Role::Server, H2Error::ProtocolError);
    ensure!(config.max_concurrent_streams > 0, H2Error::MaxConcurrentStreamsExceeded);
    let cfg = &config.header_security;
    let buf_len = raw.len().min(cfg.max_head).min(u32::MAX as usize);
    let (buf, truncated) = (&raw[..buf_len], raw.len() > cfg.max_head);
    let line_end = find_h1_line_crlf(buf)?.ok_or(eof_err(truncated))?;
    let line = &buf[..line_end];
    let (sp1, sp2, version) = if line.len() >= 14
        && &line[line.len() - 9..] == b" HTTP/1.1"
        && let Some(s1) = if line[3] == b' ' { Some(3) } else { _swar::find_byte_swar(line, b' ') }
        && s1 + 1 < line.len() - 9
    {
        (s1, line.len() - 9, 1u8)
    } else {
        let s1 = _swar::find_byte_swar(line, b' ').ok_or(SecureError::Parse(ParseError::Invalid))?;
        let s2 = _swar::find_byte_from_swar(line, s1 + 1, b' ').ok_or(SecureError::Parse(ParseError::Invalid))?;
        let v = match &line[s2 + 1..] {
            b"HTTP/1.0" => 0u8,
            b"HTTP/1.1" => 1u8,
            _ => return Err(SecureError::Parse(ParseError::Invalid).into()),
        };
        (s1, s2, v)
    };
    let (method, raw_target) = (&raw[..sp1], &raw[sp1 + 1..sp2]);
    ensure!(sp1 <= cfg.max_value, H2Error::HeaderSecurity(SecureError::TooLarge));
    if !matches!(method, b"GET" | b"POST" | b"HEAD" | b"PUT") {
        ensure!(method != b"PRI", H2Error::InvalidH2cUpgrade);
        validate_method(buf, Span { off: 0, len: sp1 as u32 }, cfg)?;
    }
    let fast_origin_target = !raw_target.is_empty()
        && raw_target[0] == b'/'
        && !(raw_target.len() > 1 && raw_target[1] == b'/')
        && raw_target.len() <= cfg.max_target
        && method != b"CONNECT"
        && (raw_target.len() == 1 || is_valid_strict_pchar(raw_target));
    // RFC 7540 §3.2: cleartext `h2c` upgrade MUST NOT synthesize or accept an `https` scheme.
    if !fast_origin_target && raw_target.len() >= 8 && raw_target[..8].eq_ignore_ascii_case(b"https://") {
        return Err(H2Error::InvalidH2cUpgrade);
    }
    let flags = (u8::from(truncated) * PRE_TRUNCATED) | (version * PRE_HTTP11) | (u8::from(fast_origin_target) * PRE_FAST_ORIGIN);
    Ok(H2cPreLine { buf_len: buf_len as u32, line_end: line_end as u32, sp1: sp1 as u32, sp2: sp2 as u32, flags })
}
#[inline(always)]
fn check_h2c_header_limits(hi: usize, pseudo_bytes: usize, kept_bytes: usize, max_headers: usize, max_header_list_size: usize) -> Result<(), H2Error> {
    ensure!(hi <= max_headers, H2Error::HeaderSecurity(SecureError::TooLarge));
    ensure!(pseudo_bytes.saturating_add(kept_bytes).saturating_add(hi * HPACK_ENTRY_OVERHEAD) <= max_header_list_size, H2Error::HeaderListTooLarge);
    Ok(())
}
#[inline(always)]
fn write_h2c_pseudo(buf: &mut [u8], bp: &mut usize, slot: &mut SpanHeader, name: &[u8], pre: &[u8], val: &[u8]) -> Span {
    let (nl, pl, vl) = (name.len(), pre.len(), val.len());
    let no = *bp;
    buf[no..no + nl].copy_from_slice(name);
    let vo = no + nl;
    if pl != 0 {
        buf[vo..vo + pl].copy_from_slice(pre);
    }
    copy_short_inline(&mut buf[vo + pl..vo + pl + vl], val);
    let sp = Span { off: vo as u32, len: (pl + vl) as u32 };
    *slot = SpanHeader { name: Span { off: no as u32, len: nl as u32 }, value: sp };
    *bp = vo + pl + vl;
    sp
}
#[inline(always)]
fn write_h2c_pseudos_into_slice(buf: &mut [u8], bp: &mut usize, headers: &mut [SpanHeader], (method, host, path_pre, path_tail): (&[u8], &[u8], &[u8], &[u8]), content_length: Option<u64>, hi: usize) -> H2RequestHead {
    let m_sp = write_h2c_pseudo(buf, bp, &mut headers[0], b":method", b"", method);
    let s_no = *bp;
    let s_sp = Span { off: (s_no + 7) as u32, len: 4 };
    buf[s_no..s_no + 11].copy_from_slice(b":schemehttp");
    headers[1] = SpanHeader { name: Span { off: s_no as u32, len: 7 }, value: s_sp };
    *bp = s_no + 11;
    let a_sp = write_h2c_pseudo(buf, bp, &mut headers[2], b":authority", b"", host);
    let p_sp = write_h2c_pseudo(buf, bp, &mut headers[3], b":path", path_pre, path_tail);
    H2RequestHead { method: m_sp, scheme: Some(s_sp), authority: Some(a_sp), path: Some(p_sp), protocol: None, host: None, content_length, regular_start: 4, header_count: hi }
}
#[cold]
#[inline(never)]
fn feed_h2c_framing_cold(framing: &mut Option<alloc::boxed::Box<FramingState>>, cfg: &SecureConfig, raw: &[u8], host_pair: Option<(Span, Span)>, version: u8, ns: Span, val_sp: Span) {
    ensure_framing(framing, cfg, raw, host_pair, version).header_no_underscores(raw, ns, val_sp, version, true);
}
#[cold]
#[inline(never)]
fn handle_h2c_underscore_hdr(
    framing: &mut Option<alloc::boxed::Box<FramingState>>, cfg: &SecureConfig, raw: &[u8], host_pair: Option<(Span, Span)>, version: u8, name: &[u8], (ns, val_sp): (Span, Span),
) -> Result<(), H2Error> {
    ensure!(!(cfg.strict_no_underscores || matches_obfuscated_header(name, OBF_FRAMING)), H2Error::HeaderSecurity(SecureError::UnderscoreInHeaderName));
    ensure_framing(framing, cfg, raw, host_pair, version).header(raw, ns, val_sp, version, true);
    Ok(())
}
#[cold]
#[inline(never)]
fn finish_h2c_framing_slow<'a>(
    framing: &mut Option<alloc::boxed::Box<FramingState>>, cfg: &SecureConfig, raw: &'a [u8], host_pair: Option<(Span, Span)>, pre: H2cPreLine,
) -> Result<(&'a [u8], Option<u64>, bool), H2Error> {
    let ver = pre.version();
    let meta = ensure_framing(framing, cfg, raw, host_pair, ver).finish(raw, Some(Span { off: 0, len: pre.sp1 }), Some(Span { off: pre.sp1 + 1, len: pre.sp2 - pre.sp1 - 1 }), ver, None)?;
    let h = meta.host.ok_or(H2Error::InvalidH2cUpgrade)?.as_slice(raw);
    ensure!(ver == 1 && !meta.is_chunked && meta.content_length.is_none_or(|cl| cl == 0) && &raw[..pre.sp1 as usize] != b"CONNECT", H2Error::InvalidH2cUpgrade);
    Ok((h, meta.content_length, false))
}
#[cold]
#[inline(never)]
fn compact_extra_hops(buf: &[u8], headers: &mut [SpanHeader], hi: usize, extra_hops: &CaseInsensitiveNameSet<'_>, prio: &mut crate::outbound::OutboundPriority) -> (usize, usize) {
    let (mut kept_bytes, mut w) = (0usize, 4usize);
    for r in 4..hi {
        let h = headers[r];
        let name = h.name.as_slice(buf);
        if extra_hops.contains(name) {
            continue;
        }
        if is_priority_8(name) {
            prio.merge_field(h.value.as_slice(buf));
        }
        kept_bytes = kept_bytes.saturating_add(h.name.len as usize + h.value.len as usize);
        headers[w] = h;
        w += 1;
    }
    (w, kept_bytes)
}
#[cold]
#[inline(never)]
fn append_h2c_header_heap(scratch: &mut HeaderBlockScratch, spilled: &mut bool, (bp, hi): (&mut usize, &mut usize), name: &[u8], value: &[u8], is_te_trailers: bool, (nl, vl, total): (usize, usize, usize)) {
    if !*spilled {
        scratch.promote_h2c_to_heap(*bp, *hi, total.max(256), 16);
        *spilled = true;
    }
    let (hbuf, hhdrs) = scratch.h2c_heap_parts_mut();
    let no = hbuf.len();
    if is_te_trailers {
        hbuf.extend_from_slice(b"tetrailers");
    } else {
        hbuf.reserve(total);
        hbuf.resize(no + nl, 0);
        marbhttp_header_secure::binary_http::copy_lower_ascii_swar(&mut hbuf[no..no + nl], name);
        hbuf.extend_from_slice(value);
    }
    hhdrs.push(SpanHeader { name: Span { off: no as u32, len: nl as u32 }, value: Span { off: (no + nl) as u32, len: vl as u32 } });
    (*bp, *hi) = (hbuf.len(), hhdrs.len());
}
#[cold]
#[inline(never)]
fn finish_h2c_pseudos_heap(scratch: &mut HeaderBlockScratch, spilled: bool, (mut bp, hi, pseudo_bytes): (usize, usize, usize), pseudos: (&[u8], &[u8], &[u8], &[u8]), content_length: Option<u64>) -> H2RequestHead {
    if !spilled {
        scratch.promote_h2c_to_heap(bp, hi, pseudo_bytes, 0);
    }
    let (hbuf, hhdrs) = scratch.h2c_heap_parts_mut();
    hbuf.reserve(pseudo_bytes);
    let end = bp + pseudo_bytes;
    hbuf.resize(end, 0);
    write_h2c_pseudos_into_slice(hbuf, &mut bp, hhdrs, pseudos, content_length, hi)
}
const H2C_TCHAR_MASK: u128 = {
    let (mut mask, mut i) = (0u128, 0u8);
    while i < 128 {
        if i.is_ascii_alphanumeric() || matches!(i, b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' | b'^' | b'_' | b'`' | b'|' | b'~') {
            mask |= 1u128 << i;
        }
        i += 1;
    }
    mask
};
#[inline(always)]
fn validate_and_lower_h2c_tail(dst: &mut [u8], src: &[u8]) -> Option<bool> {
    let mut has_us = false;
    for (d, &b) in dst.iter_mut().zip(src) {
        if b >= 128 || ((H2C_TCHAR_MASK >> b) & 1) == 0 {
            return None;
        }
        let lb = if b.is_ascii_uppercase() { b | 0x20 } else { b };
        has_us |= lb == b'_';
        *d = lb;
    }
    Some(has_us)
}
#[cold]
#[inline(never)]
fn validate_and_lower_h2c_name_slow(dst: &mut [u8], src: &[u8]) -> Option<bool> {
    validate_and_lower_h2c_tail(dst, src)
}
#[inline(always)]
fn validate_and_lower_h2c_name(dst: &mut [u8], src: &[u8]) -> Option<bool> {
    const H8: u64 = 0x8080_8080_8080_8080;
    const L7: u64 = 0x7f7f_7f7f_7f7f_7f7f;
    (!src.is_empty()).then_some(())?;
    let ((dst_chunks, dst_rem), (src_chunks, src_rem)) = (dst[..src.len()].as_chunks_mut::<8>(), src.as_chunks::<8>());
    for (dc, &sc) in dst_chunks.iter_mut().zip(src_chunks) {
        let w = u64::from_le_bytes(sc);
        let d = w ^ 0x2d2d_2d2d_2d2d_2d2d;
        let is_dash = !(((d & L7).wrapping_add(L7) | d) & H8) & H8;
        if (_swar::swar_bad_alnum8(w) & !is_dash) != 0 {
            return validate_and_lower_h2c_name_slow(dst, src);
        }
        let upper = w.wrapping_add(0x3f3f_3f3f_3f3f_3f3f) & !w.wrapping_add(0x2525_2525_2525_2525) & H8;
        *dc = (w | (upper >> 2)).to_le_bytes();
    }
    validate_and_lower_h2c_tail(dst_rem, src_rem)
}
#[inline(always)]
fn scan_h1_header_line_start(buf: &[u8], pos: usize, truncated: bool, count: &mut usize, max_headers: usize) -> Result<Option<usize>, H2Error> {
    if pos >= buf.len() {
        return Err(eof_err(truncated));
    }
    if buf[pos] == b'\r' {
        ensure!(pos + 1 < buf.len(), eof_err(truncated));
        ensure!(buf[pos + 1] == b'\n', H2Error::HeaderSecurity(SecureError::BareLineEnding));
        return Ok(None);
    }
    ensure!(buf[pos] != b'\n', H2Error::HeaderSecurity(SecureError::BareLineEnding));
    *count += 1;
    ensure!(*count <= max_headers, H2Error::HeaderSecurity(SecureError::TooLarge));
    _swar::find_colon_swar(buf, pos).map(Some).ok_or_else(|| malformed_h2c_no_colon_err(buf, pos, truncated))
}
#[inline(always)]
fn finish_h2c_scanned_line(buf: &[u8], pos: usize, cur: usize, truncated: bool, cfg: &SecureConfig) -> Result<(Span, Span, usize), H2Error> {
    let (vs, ve, eol, ctrl_free) = scan_h1_header_value_swar(buf, cur)?.ok_or(eof_err(truncated))?;
    let (ns, val_sp) = (Span { off: pos as u32, len: (cur - pos) as u32 }, Span { off: vs as u32, len: (ve - vs) as u32 });
    ensure!((ns.len as usize) <= cfg.max_name && (val_sp.len as usize) <= cfg.max_value, H2Error::HeaderSecurity(SecureError::TooLarge));
    ensure!(ctrl_free, H2Error::HeaderSecurity(SecureError::MalformedHeaderValue));
    Ok((ns, val_sp, eol + 2))
}
#[inline(never)]
pub(crate) fn parse_h2c_upgrade_into_scratch<'a>(raw: &'a [u8], config: &H2Config, hash_seed: u64, scratch: &mut HeaderBlockScratch, pre: H2cPreLine) -> Result<H2cParsedMeta<'a>, H2Error> {
    let cfg = &config.header_security;
    let (buf, truncated, version, method, raw_target) = (&raw[..pre.buf_len as usize], (pre.flags & PRE_TRUNCATED) != 0, pre.version(), &raw[..pre.sp1 as usize], &raw[pre.sp1 as usize + 1..pre.sp2 as usize]);
    let (mut framing, mut host_pair, mut count, mut kept_bytes, mut pos) = (None::<alloc::boxed::Box<FramingState>>, None::<(Span, Span)>, 0usize, 0usize, pre.line_end as usize + 2);
    let (mut has_conn_upgrade, mut has_conn_settings, mut has_upgrade_h2c, mut http2_settings, mut priority_acc, mut extra_hops) =
        (false, false, false, None::<&'a [u8]>, crate::outbound::OutboundPriority::EMPTY, None::<alloc::boxed::Box<CaseInsensitiveNameSet<'a>>>);
    let mut inline_parts = scratch.begin_h2c_inline();
    let mut spilled = inline_parts.is_none();
    let (mut bp, mut hi) = (0usize, 4usize);
    while let Some(cur) = scan_h1_header_line_start(buf, pos, truncated, &mut count, cfg.max_headers)? {
        let raw_name = &buf[pos..cur];
        let hdr_kind = classify_h2c_hdr(raw_name);
        let (has_us, name_in_inline) = if matches!(hdr_kind, H2cHdr::Keep) {
            if let Some(parts) = inline_parts.as_mut()
                && hi < FIELD_BLOCK_INLINE_HDRS
                && bp + raw_name.len() <= FIELD_BLOCK_INLINE_BUF
            {
                let us = validate_and_lower_h2c_name(&mut parts.buf[bp..], raw_name).ok_or_else(|| malformed_h2c_name_err(buf, pos, cur))?;
                (us, true)
            } else {
                let us = _swar::validate_token_name(raw_name).ok_or_else(|| malformed_h2c_name_err(buf, pos, cur))?;
                (us, false)
            }
        } else {
            (false, false)
        };
        let (ns, val_sp, next_pos) = finish_h2c_scanned_line(buf, pos, cur, truncated, cfg)?;
        let (name, value, mut keep, mut is_te_trailers) = (raw_name, &buf[val_sp.off as usize..val_sp.off as usize + val_sp.len as usize], true, false);
        if has_us {
            handle_h2c_underscore_hdr(&mut framing, cfg, raw, host_pair, version, name, (ns, val_sp))?;
        } else {
            let mut feed_framing = false;
            match hdr_kind {
                H2cHdr::Te => {
                    let is_tr = value.len() == 8 && _swar::eq_ascii_8(value, 0, b"trailers");
                    (keep, is_te_trailers) = (is_tr, is_tr);
                }
                H2cHdr::Host => {
                    keep = false;
                    if framing.is_none() && host_pair.is_none() {
                        host_pair = Some((ns, val_sp));
                    } else {
                        feed_framing = true;
                    }
                }
                H2cHdr::Upgrade => {
                    keep = false;
                    if value == b"h2c" {
                        has_upgrade_h2c = true;
                    } else {
                        parse_upgrade_slow(value, &mut has_upgrade_h2c)?;
                    }
                }
                H2cHdr::Conn => {
                    keep = false;
                    if is_conn_upgrade_settings(value) {
                        (has_conn_upgrade, has_conn_settings) = (true, true);
                    } else {
                        feed_framing = true;
                        parse_connection_slow(value, &mut has_conn_upgrade, &mut has_conn_settings, hash_seed, Some(&mut extra_hops))?;
                    }
                }
                H2cHdr::Drop => keep = false,
                H2cHdr::Settings => {
                    ensure!(http2_settings.is_none(), H2Error::InvalidH2cUpgrade);
                    keep = false;
                    http2_settings = Some(value);
                }
                H2cHdr::ContentLength => feed_framing = true,
                H2cHdr::TransferEncoding => (keep, feed_framing) = (false, true),
                H2cHdr::Keep if is_priority_8(name) => priority_acc.merge_field(value),
                H2cHdr::Keep => {}
            }
            if feed_framing {
                feed_h2c_framing_cold(&mut framing, cfg, raw, host_pair, version, ns, val_sp);
            }
        }
        if keep {
            let (nl, vl) = if is_te_trailers { (2, 8) } else { (name.len(), value.len()) };
            kept_bytes = kept_bytes.saturating_add(nl + vl);
            let total = nl.checked_add(vl).ok_or(H2Error::HeaderListTooLarge)?;
            let end = bp.checked_add(total).filter(|&e| e <= u32::MAX as usize).ok_or(H2Error::HeaderListTooLarge)?;
            if let Some(parts) = inline_parts.as_mut()
                && end <= FIELD_BLOCK_INLINE_BUF
                && hi < FIELD_BLOCK_INLINE_HDRS
            {
                if is_te_trailers {
                    parts.buf[bp..end].copy_from_slice(b"tetrailers");
                } else {
                    if !name_in_inline {
                        parts.buf[bp..bp + 14].copy_from_slice(b"content-length");
                    }
                    copy_short_inline(&mut parts.buf[bp + nl..end], value);
                }
                parts.headers[hi] = SpanHeader { name: Span { off: bp as u32, len: nl as u32 }, value: Span { off: (bp + nl) as u32, len: vl as u32 } };
                (bp, hi) = (end, hi + 1);
            } else {
                inline_parts = None;
                append_h2c_header_heap(scratch, &mut spilled, (&mut bp, &mut hi), name, value, is_te_trailers, (nl, vl, total));
            }
        }
        pos = next_pos;
    }
    pos += 2;
    let (host, content_length, fast_origin) = if framing.is_none()
        && version == 1
        && (pre.flags & PRE_FAST_ORIGIN) != 0
        && let Some((_, hs)) = host_pair
    {
        let h = hs.as_slice(raw);
        ensure!(host_valid(h), H2Error::HeaderSecurity(SecureError::MalformedHost));
        (h, None, true)
    } else {
        finish_h2c_framing_slow(&mut framing, cfg, raw, host_pair, pre)?
    };
    ensure!(has_conn_upgrade && has_conn_settings && has_upgrade_h2c, H2Error::InvalidH2cUpgrade);
    let settings_raw = http2_settings.ok_or(H2Error::InvalidH2cUpgrade)?;
    let (path_pre, path_tail) = if fast_origin { (b"".as_slice(), raw_target) } else { resolve_slow_path(raw_target, method, cfg)? };
    let pseudo_bytes = method.len() + 4 + host.len() + path_pre.len() + path_tail.len() + 29;
    let mut prio = if extra_hops.is_none() { priority_acc } else { crate::outbound::OutboundPriority::EMPTY };
    let end = bp.checked_add(pseudo_bytes).filter(|&e| e <= u32::MAX as usize).ok_or(H2Error::HeaderListTooLarge)?;
    if let Some(parts) = inline_parts {
        if let Some(eh) = extra_hops.as_ref() {
            (hi, kept_bytes) = compact_extra_hops(parts.buf, parts.headers, hi, eh, &mut prio);
        }
        check_h2c_header_limits(hi, pseudo_bytes, kept_bytes, cfg.max_headers, config.max_header_list_size)?;
        if end <= FIELD_BLOCK_INLINE_BUF {
            let head = write_h2c_pseudos_into_slice(parts.buf, &mut bp, parts.headers, (method, host, path_pre, path_tail), content_length, hi);
            (*parts.buf_len, *parts.hdr_len) = (bp, hi);
            return Ok(H2cParsedMeta { head, priority: prio.apply(StreamPriority::DEFAULT), settings_raw, is_head: method == b"HEAD", consumed: pos });
        }
    } else {
        if let Some(eh) = extra_hops.as_ref() {
            let (hbuf, hhdrs) = scratch.h2c_heap_parts_mut();
            (hi, kept_bytes) = compact_extra_hops(hbuf, hhdrs, hi, eh, &mut prio);
            hhdrs.truncate(hi);
        }
        check_h2c_header_limits(hi, pseudo_bytes, kept_bytes, cfg.max_headers, config.max_header_list_size)?;
    }
    let head = finish_h2c_pseudos_heap(scratch, spilled, (bp, hi, pseudo_bytes), (method, host, path_pre, path_tail), content_length);
    Ok(H2cParsedMeta { head, priority: prio.apply(StreamPriority::DEFAULT), settings_raw, is_head: method == b"HEAD", consumed: pos })
}
/// Validates a raw HTTP/1.1 `101 Switching Protocols` server response for a client-side `Upgrade: h2c` handshake (RFC 7540 §3.2 / RFC 9110 §15.2.2), returning the number of bytes consumed through `\r\n\r\n`.
#[inline(never)]
pub fn validate_h2c_upgrade_response(raw: &[u8], cfg: &SecureConfig) -> Result<usize, H2Error> {
    let buf_len = raw.len().min(cfg.max_head).min(u32::MAX as usize);
    let (buf, truncated) = (&raw[..buf_len], raw.len() > cfg.max_head);
    let line_end = find_h1_line_crlf(buf)?.ok_or(eof_err(truncated))?;
    let line = &buf[..line_end];
    ensure!(line.len() >= 12 && &line[..12] == b"HTTP/1.1 101" && (line.len() == 12 || line[12] == b' '), H2Error::InvalidH2cUpgrade);
    if line.len() > 13 {
        ensure!(marbhttp_header_secure::value_control_free(&line[13..]), H2Error::HeaderSecurity(SecureError::MalformedHeaderValue));
    }
    let (mut pos, mut count, mut has_conn_upgrade, mut has_upgrade_h2c) = (line_end + 2, 0usize, false, false);
    while let Some(cur) = scan_h1_header_line_start(buf, pos, truncated, &mut count, cfg.max_headers)? {
        let name = &buf[pos..cur];
        let hdr_kind = classify_h2c_hdr(name);
        let has_us = if matches!(hdr_kind, H2cHdr::Keep) { _swar::validate_token_name(name).ok_or_else(|| malformed_h2c_name_err(buf, pos, cur))? } else { false };
        let (ns, val_sp, next_pos) = finish_h2c_scanned_line(buf, pos, cur, truncated, cfg)?;
        if has_us && (cfg.strict_no_underscores || matches_obfuscated_header(ns.as_slice(buf), OBF_FRAMING)) {
            return Err(H2Error::HeaderSecurity(SecureError::UnderscoreInHeaderName));
        }
        let value = val_sp.as_slice(buf);
        match hdr_kind {
            H2cHdr::Upgrade => {
                ensure!(!has_upgrade_h2c && value == b"h2c", H2Error::InvalidH2cUpgrade);
                has_upgrade_h2c = true;
            }
            H2cHdr::Conn if value.eq_ignore_ascii_case(b"upgrade") => has_conn_upgrade = true,
            H2cHdr::Conn => parse_connection_slow(value, &mut has_conn_upgrade, &mut false, 0, None)?,
            H2cHdr::ContentLength | H2cHdr::TransferEncoding | H2cHdr::Settings => return Err(H2Error::InvalidH2cUpgrade),
            _ => {}
        }
        pos = next_pos;
    }
    ensure!(has_conn_upgrade && has_upgrade_h2c, H2Error::InvalidH2cUpgrade);
    Ok(pos + 2)
}
