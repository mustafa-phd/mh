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
    conn::{collect_local_settings, H2Config, H2Connection, H2Role, RemoteSettingsState, MAX_SETTINGS_PARAMS},
    error::H2Error,
    frame::{Setting, SettingId, StreamPriority, CLIENT_PREFACE, MAX_MAX_FRAME_SIZE},
    hpack::{HeaderBlockScratch, HPACK_ENTRY_OVERHEAD},
    validate::{map_err, H2RequestHead},
};
use alloc::vec::Vec;
use marbhttp_header_secure::{
    _swar,
    binary_http::{as_dyn_sink, copy_short_inline, http1_target_to_path, is_valid_strict_pchar, next_intmap_seed, path_valid, FIELD_BLOCK_INLINE_BUF, FIELD_BLOCK_INLINE_HDRS},
    host_valid, matches_obfuscated_header, trim_ows, validate_method, ByteSink, FramingState, Header as SpanHeader, ParseError, SecureConfig, SecureError, Span, OBF_FRAMING, TE_TOKEN_CHARS_STATIC,
};

/// Standard HTTP/1.1 `101 Switching Protocols` response for accepted `h2c` upgrades (RFC 7540 §3.2).
pub const H2C_UPGRADE_RESPONSE: &[u8; 71] = b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: h2c\r\n\r\n";

doc_enum! {
    /// Result of inspecting the leading bytes of a cleartext TCP connection.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub enum CleartextProtocol { H2cPriorKnowledge => "Complete 24-byte HTTP/2 client connection preface (`h2c` prior knowledge)."; Http1 => "Leading bytes represent an HTTP/1.x request."; Incomplete => "Input is too short to distinguish `h2c` prior knowledge from HTTP/1.x."; Invalid => "Input is neither a valid HTTP/2 preface nor a valid HTTP/1.x request start."; }
}

const MAX_H2C_SETTINGS_BYTES: usize = 64 * 6;
const MAX_DETECT_METHOD_LEN: usize = 32;
const B64URL_ENC: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
static B64URL_DEC: [u8; 128] = {
    let (mut t, mut i) = ([0xFFu8; 128], 0usize);
    while i < 26 {
        (t[b'A' as usize + i], t[b'a' as usize + i]) = (i as u8, (i + 26) as u8);
        if i < 10 {
            t[b'0' as usize + i] = (i + 52) as u8;
        }
        i += 1;
    }
    (t[b'-' as usize], t[b'_' as usize]) = (62, 63);
    t
};
#[inline(always)]
fn b64_dec(b: u8) -> u8 {
    B64URL_DEC[(b & 0x7F) as usize] | ((b as i8 >> 7) as u8)
}

#[cold]
#[inline(never)]
fn detect_cleartext_slow(buf: &[u8]) -> CleartextProtocol {
    if buf.is_empty() {
        return CleartextProtocol::Incomplete;
    } else if buf.len() < 24 && buf[0] == b'P' {
        if CLIENT_PREFACE.starts_with(buf) {
            return CleartextProtocol::Incomplete;
        } else if buf.starts_with(b"PRI ") {
            return CleartextProtocol::Invalid;
        }
    }
    let scan_len = buf.len().min(MAX_DETECT_METHOD_LEN + 1);
    for (i, &b) in buf[..scan_len].iter().enumerate() {
        if b == b' ' {
            return if i == 0 { CleartextProtocol::Invalid } else { CleartextProtocol::Http1 };
        } else if !TE_TOKEN_CHARS_STATIC[b as usize] {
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
        let mut w4 = [0u8; 4];
        w4.copy_from_slice(&head[..4]);
        let w = u32::from_ne_bytes(w4);
        if w == u32::from_ne_bytes(*b"GET ") || w == u32::from_ne_bytes(*b"PUT ") {
            return CleartextProtocol::Http1;
        }
        if head == CLIENT_PREFACE {
            return CleartextProtocol::H2cPriorKnowledge;
        }
        if w == u32::from_ne_bytes(*b"PRI ") {
            return CleartextProtocol::Invalid;
        }
    }
    detect_cleartext_slow(buf)
}

#[inline(always)]
fn decode_b64url_quad(&[c0, c1, c2, c3]: &[u8; 4]) -> Result<[u8; 3], H2Error> {
    let (a, b, c, d) = (b64_dec(c0), b64_dec(c1), b64_dec(c2), b64_dec(c3));
    ensure!((a | b | c | d) != 0xFF, H2Error::InvalidH2cUpgrade);
    Ok([(a << 2) | (b >> 4), (b << 4) | (c >> 2), (c << 6) | d])
}
#[inline(always)]
fn decode_b64url_tail(tail: &[u8]) -> Result<([u8; 2], usize), H2Error> {
    match tail {
        [c0, c1] => {
            let (a, b) = (b64_dec(*c0), b64_dec(*c1));
            ensure!((a | b) != 0xFF && (b & 0x0F) == 0, H2Error::InvalidH2cUpgrade);
            Ok(([(a << 2) | (b >> 4), 0], 1))
        }
        [c0, c1, c2] => {
            let (a, b, c) = (b64_dec(*c0), b64_dec(*c1), b64_dec(*c2));
            ensure!((a | b | c) != 0xFF && (c & 0x03) == 0, H2Error::InvalidH2cUpgrade);
            Ok(([(a << 2) | (b >> 4), (b << 4) | (c >> 2)], 2))
        }
        _ => Ok(([0, 0], 0)),
    }
}
#[inline]
fn decode_base64url_into_slice(input: &[u8], dst: &mut [u8]) -> Result<usize, H2Error> {
    let (mut w, (chunks, tail)) = (0usize, input.as_chunks::<4>());
    for ch in chunks {
        let b = decode_b64url_quad(ch)?;
        dst[w..w + 3].copy_from_slice(&b);
        w += 3;
    }
    let (tb, tn) = decode_b64url_tail(tail)?;
    dst[w..w + tn].copy_from_slice(&tb[..tn]);
    Ok(w + tn)
}
#[inline(always)]
fn b64url_decoded_len(n: usize) -> Result<usize, H2Error> {
    let r = n & 3;
    ensure!(r != 1, H2Error::InvalidH2cUpgrade);
    Ok((n / 4) * 3 + r.saturating_sub(1))
}
#[cold]
#[inline(never)]
fn decode_base64url_into_sink_chunks(input: &[u8], out: &mut dyn ByteSink) -> Result<(), H2Error> {
    let (chunks, tail) = input.as_chunks::<4>();
    for ch in chunks {
        out.try_extend_from_slice(&decode_b64url_quad(ch)?)?;
    }
    let (tb, tn) = decode_b64url_tail(tail)?;
    if tn != 0 {
        out.try_extend_from_slice(&tb[..tn])?;
    }
    Ok(())
}
#[doc = "Decodes unpadded base64url bytes (RFC 4648 §5) into any [`ByteSink`], returning the number of bytes written and rolling back `out` on error."]
#[inline(always)]
pub fn decode_base64url_no_pad_into<S: ByteSink + ?Sized>(input: &[u8], out: &mut S) -> Result<usize, H2Error> {
    decode_base64url_no_pad_into_dyn(input, &mut as_dyn_sink(out))
}
#[inline(never)]
fn decode_base64url_no_pad_into_dyn(input: &[u8], out: &mut dyn ByteSink) -> Result<usize, H2Error> {
    let (dl, start) = (b64url_decoded_len(input.len())?, out.len());
    if let Some(dst) = out.try_claim_slice(dl) {
        decode_base64url_into_slice(input, dst).inspect_err(|_| out.truncate(start))?;
        return Ok(dl);
    }
    decode_base64url_into_sink_chunks(input, out).inspect_err(|_| out.truncate(start))?;
    Ok(dl)
}
#[doc = "Decodes unpadded base64url bytes (RFC 4648 §5) into `out`, returning the number of bytes written."]
#[inline]
pub fn decode_base64url_no_pad(input: &[u8], out: &mut Vec<u8>) -> Result<usize, H2Error> {
    decode_base64url_no_pad_into(input, out)
}
#[inline(always)]
const fn encode_b64url_triple(b0: u8, b1: u8, b2: u8) -> [u8; 4] {
    let n = ((b0 as u32) << 16) | ((b1 as u32) << 8) | (b2 as u32);
    [B64URL_ENC[((n >> 18) & 63) as usize], B64URL_ENC[((n >> 12) & 63) as usize], B64URL_ENC[((n >> 6) & 63) as usize], B64URL_ENC[(n & 63) as usize]]
}
#[inline(always)]
const fn b64url_encoded_len(n: usize) -> usize {
    (n / 3) * 4
        + match n % 3 {
            0 => 0,
            1 => 2,
            _ => 3,
        }
}
#[inline]
fn encode_base64url_into_slice(input: &[u8], dst: &mut [u8]) {
    let (mut w, (chunks, tail)) = (0usize, input.as_chunks::<3>());
    for &[b0, b1, b2] in chunks {
        dst[w..w + 4].copy_from_slice(&encode_b64url_triple(b0, b1, b2));
        w += 4;
    }
    match *tail {
        [b0] => {
            dst[w] = B64URL_ENC[(b0 >> 2) as usize];
            dst[w + 1] = B64URL_ENC[((b0 & 3) << 4) as usize];
        }
        [b0, b1] => {
            let q = encode_b64url_triple(b0, b1, 0);
            dst[w..w + 3].copy_from_slice(&q[..3]);
        }
        _ => {}
    }
}
#[cold]
#[inline(never)]
fn encode_base64url_into_sink_chunks(input: &[u8], out: &mut dyn ByteSink) -> Result<(), H2Error> {
    let (chunks, tail) = input.as_chunks::<3>();
    for &[b0, b1, b2] in chunks {
        out.try_extend_from_slice(&encode_b64url_triple(b0, b1, b2))?;
    }
    match *tail {
        [b0] => out.try_extend_from_slice(&[B64URL_ENC[(b0 >> 2) as usize], B64URL_ENC[((b0 & 3) << 4) as usize]])?,
        [b0, b1] => out.try_extend_from_slice(&encode_b64url_triple(b0, b1, 0)[..3])?,
        _ => {}
    }
    Ok(())
}
#[doc = "Encodes `input` as unpadded base64url bytes (RFC 4648 §5) into any [`ByteSink`], returning the number of bytes written and rolling back `out` on error."]
#[inline(always)]
pub fn encode_base64url_no_pad_into<S: ByteSink + ?Sized>(input: &[u8], out: &mut S) -> Result<usize, H2Error> {
    encode_base64url_no_pad_into_dyn(input, &mut as_dyn_sink(out))
}
#[inline(never)]
fn encode_base64url_no_pad_into_dyn(input: &[u8], out: &mut dyn ByteSink) -> Result<usize, H2Error> {
    let (el, start) = (b64url_encoded_len(input.len()), out.len());
    if let Some(dst) = out.try_claim_slice(el) {
        encode_base64url_into_slice(input, dst);
        return Ok(el);
    }
    encode_base64url_into_sink_chunks(input, out).inspect_err(|_| out.truncate(start))?;
    Ok(el)
}
#[doc = "Encodes `input` as unpadded base64url bytes (RFC 4648 §5) into `out`, returning the number of bytes written."]
#[inline]
pub fn encode_base64url_no_pad(input: &[u8], out: &mut Vec<u8>) -> usize {
    let el = b64url_encoded_len(input.len());
    let start = out.len();
    out.resize(start + el, 0);
    encode_base64url_into_slice(input, &mut out[start..start + el]);
    el
}
#[inline(always)]
const fn encode_b64url_setting(s: Setting) -> [u8; 8] {
    let id = s.id.as_u16().to_be_bytes();
    let val = s.value.to_be_bytes();
    let q0 = encode_b64url_triple(id[0], id[1], val[0]);
    let q1 = encode_b64url_triple(val[1], val[2], val[3]);
    [q0[0], q0[1], q0[2], q0[3], q1[0], q1[1], q1[2], q1[3]]
}
#[doc = "Validates and encodes `settings` as an unpadded base64url `HTTP2-Settings` header value (RFC 7540 §3.2.1 / RFC 9113 §3.2.1) into any [`ByteSink`], returning bytes written and rolling back `out` on error."]
#[inline(always)]
pub fn encode_http2_settings<S: ByteSink + ?Sized>(settings: &[Setting], out: &mut S) -> Result<usize, H2Error> {
    encode_http2_settings_dyn(settings, &mut as_dyn_sink(out))
}
#[inline(never)]
fn encode_http2_settings_dyn(settings: &[Setting], out: &mut dyn ByteSink) -> Result<usize, H2Error> {
    ensure!(settings.len().checked_mul(6).is_some_and(|l| l <= MAX_MAX_FRAME_SIZE as usize), H2Error::FrameSizeError);
    let el = settings.len() * 8;
    let start = out.len();
    for &s in settings {
        s.validate()?;
    }
    if let Some(dst) = out.try_claim_slice(el) {
        for (i, &s) in settings.iter().enumerate() {
            dst[i * 8..i * 8 + 8].copy_from_slice(&encode_b64url_setting(s));
        }
        return Ok(el);
    }
    for &s in settings {
        if let Err(e) = out.try_extend_from_slice(&encode_b64url_setting(s)) {
            out.truncate(start);
            return Err(e.into());
        }
    }
    Ok(el)
}
#[doc = "Encodes a client [`H2Config`]'s local `SETTINGS` parameters as an unpadded base64url `HTTP2-Settings` header value (RFC 7540 §3.2.1) into any [`ByteSink`], returning bytes written."]
#[inline(always)]
pub fn encode_config_http2_settings<S: ByteSink + ?Sized>(config: &H2Config, out: &mut S) -> Result<usize, H2Error> {
    encode_config_http2_settings_dyn(config, &mut as_dyn_sink(out))
}
#[inline(never)]
fn encode_config_http2_settings_dyn(config: &H2Config, out: &mut dyn ByteSink) -> Result<usize, H2Error> {
    let (norm, _, _) = H2Connection::normalize_config(config.with_role(H2Role::Client));
    let mut settings = [Setting { id: SettingId::HeaderTableSize, value: 0 }; MAX_SETTINGS_PARAMS];
    let n = collect_local_settings(&norm, &mut settings);
    encode_http2_settings_dyn(&settings[..n], out)
}
#[inline(always)]
fn decode_b64url_setting8(&[c0, c1, c2, c3, c4, c5, c6, c7]: &[u8; 8]) -> Result<[u8; 6], H2Error> {
    let (a0, a1, a2, a3, a4, a5, a6, a7) = (b64_dec(c0), b64_dec(c1), b64_dec(c2), b64_dec(c3), b64_dec(c4), b64_dec(c5), b64_dec(c6), b64_dec(c7));
    ensure!((a0 | a1 | a2 | a3 | a4 | a5 | a6 | a7) != 0xFF, H2Error::InvalidH2cUpgrade);
    Ok([(a0 << 2) | (a1 >> 4), (a1 << 4) | (a2 >> 2), (a2 << 6) | a3, (a4 << 2) | (a5 >> 4), (a5 << 4) | (a6 >> 2), (a6 << 6) | a7])
}
#[inline]
fn for_each_http2_setting(input: &[u8], max_frame_size: u32, max_bytes: usize, mut on_setting: impl FnMut(Setting, [u8; 6]) -> Result<(), H2Error>) -> Result<(), H2Error> {
    let dl = b64url_decoded_len(input.len())?;
    ensure!(dl <= max_bytes, H2Error::ControlFrameLimitExceeded);
    ensure!(dl <= max_frame_size as usize && dl.is_multiple_of(6), H2Error::FrameSizeError);
    for chunk in input.as_chunks::<8>().0 {
        let b = decode_b64url_setting8(chunk)?;
        let s = Setting { id: SettingId::from_u16(u16::from_be_bytes([b[0], b[1]])), value: u32::from_be_bytes([b[2], b[3], b[4], b[5]]) };
        s.validate()?;
        on_setting(s, b)?;
    }
    Ok(())
}
#[doc = "Decodes and validates an `HTTP2-Settings` header value (RFC 7540 §3.2.1) into any [`ByteSink`], returning bytes written and rolling back `out` on error."]
#[inline(always)]
pub fn decode_http2_settings_into<S: ByteSink + ?Sized>(input: &[u8], max_frame_size: u32, out: &mut S) -> Result<usize, H2Error> {
    decode_http2_settings_into_dyn(input, max_frame_size, &mut as_dyn_sink(out))
}
#[inline(never)]
fn decode_http2_settings_into_dyn(input: &[u8], max_frame_size: u32, out: &mut dyn ByteSink) -> Result<usize, H2Error> {
    let start = out.len();
    for_each_http2_setting(input, max_frame_size, usize::MAX, |_, b| {
        out.try_extend_from_slice(&b)?;
        Ok(())
    })
    .inspect_err(|_| out.truncate(start))?;
    Ok(out.len() - start)
}
#[doc = "Decodes and validates an `HTTP2-Settings` header value (RFC 7540 §3.2.1)."]
#[inline]
pub fn decode_http2_settings(input: &[u8], max_frame_size: u32, out: &mut Vec<u8>) -> Result<(), H2Error> {
    out.clear();
    decode_http2_settings_into(input, max_frame_size, out).map(|_| ())
}
#[inline]
pub(crate) fn decode_h2c_settings_state(input: &[u8], max_frame_size: u32, eff_enc_hts: usize, mut on_ext: impl FnMut(u16, u32)) -> Result<RemoteSettingsState, H2Error> {
    let mut st = RemoteSettingsState::default_initial();
    for_each_http2_setting(input, max_frame_size, MAX_H2C_SETTINGS_BYTES, |s, _| {
        if let SettingId::Unknown(id) = s.id {
            on_ext(id, s.value);
            Ok(())
        } else {
            st.apply_setting(s, eff_enc_hts, false)
        }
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
    names: Vec<&'a [u8]>,
    slots: Vec<(u32, u32)>,
}
impl<'a> CaseInsensitiveNameSet<'a> {
    #[cold]
    #[inline(never)]
    fn new(hash_seed: u64) -> Self {
        Self { bloom: 0, seed: if hash_seed != 0 { hash_seed } else { next_intmap_seed() }, names: Vec::new(), slots: Vec::new() }
    }
    #[inline]
    fn insert_slot(&mut self, h: u64, idx: usize) {
        let mask = self.slots.len() - 1;
        let fp = ((h >> 32) as u32) | 1;
        let mut i = (h as usize) & mask;
        while self.slots[i].0 != 0 {
            i = (i + 1) & mask;
        }
        self.slots[i] = ((idx + 1) as u32, fp);
    }
    #[cold]
    #[inline(never)]
    fn rehash(&mut self) {
        let cap = (self.names.len().saturating_mul(2)).next_power_of_two().max(32);
        self.slots.clear();
        self.slots.resize(cap, (0, 0));
        for idx in 0..self.names.len() {
            let h = _swar::hash_bytes_wy::<true>(self.names[idx], self.seed);
            self.insert_slot(h, idx);
        }
    }
    #[cold]
    #[inline(never)]
    pub(crate) fn insert(&mut self, token: &'a [u8]) {
        let h = _swar::hash_bytes_wy::<true>(token, self.seed);
        let m = bloom_mask(h);
        if (self.bloom & m) == m && self.contains_hashed(token, h) {
            return;
        }
        self.bloom |= m;
        let idx = self.names.len();
        self.names.push(token);
        if !self.slots.is_empty() {
            if self.names.len() * 2 >= self.slots.len() {
                self.rehash();
            } else {
                self.insert_slot(h, idx);
            }
        } else if self.names.len() > 8 {
            self.rehash();
        }
    }
    #[inline]
    fn contains_hashed(&self, name: &[u8], h: u64) -> bool {
        if self.slots.is_empty() {
            return self.names.iter().any(|t| t.eq_ignore_ascii_case(name));
        }
        let mask = self.slots.len() - 1;
        let fp = ((h >> 32) as u32) | 1;
        let mut i = (h as usize) & mask;
        loop {
            let (tag, sfp) = self.slots[i];
            if tag == 0 {
                return false;
            }
            if sfp == fp && self.names[(tag - 1) as usize].eq_ignore_ascii_case(name) {
                return true;
            }
            i = (i + 1) & mask;
        }
    }
    #[cold]
    #[inline(never)]
    pub(crate) fn contains(&self, name: &[u8]) -> bool {
        let h = _swar::hash_bytes_wy::<true>(name, self.seed);
        let m = bloom_mask(h);
        (self.bloom & m) == m && self.contains_hashed(name, h)
    }
}
#[cold]
#[inline(never)]
fn parse_upgrade_slow(value: &[u8], has_u: &mut bool) -> Result<(), H2Error> {
    for t in value.split(|&b| b == b',').map(trim_ows) {
        ensure!(!t.eq_ignore_ascii_case(b"h2"), H2Error::InvalidH2cUpgrade);
        *has_u |= t.eq_ignore_ascii_case(b"h2c");
    }
    Ok(())
}
#[inline(always)]
fn is_te_2(n: &[u8]) -> bool {
    n.len() == 2 && (u16::from_le_bytes([n[0], n[1]]) | 0x2020) == u16::from_le_bytes(*b"te")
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
fn parse_connection_slow<'a>(value: &'a [u8], has_u: &mut bool, has_s: &mut bool, hash_seed: u64, extra: &mut Option<CaseInsensitiveNameSet<'a>>) {
    for t in value.split(|&b| b == b',').map(trim_ows).filter(|t| !t.is_empty()) {
        if t.eq_ignore_ascii_case(b"upgrade") {
            *has_u = true;
        } else if t.eq_ignore_ascii_case(b"http2-settings") {
            *has_s = true;
        } else if matches!(classify_h2c_hdr(t), H2cHdr::Keep) {
            extra.get_or_insert_with(|| CaseInsensitiveNameSet::new(hash_seed)).insert(t);
        }
    }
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
#[inline(always)]
fn find_line_crlf(buf: &[u8], truncated: bool) -> Result<usize, H2Error> {
    let Some(i) = _swar::find_eol_swar(buf, 0) else {
        return Err(eof_err(truncated));
    };
    if buf[i] == b'\n' {
        Err(SecureError::BareLineEnding.into())
    } else if i + 1 == buf.len() {
        Err(eof_err(truncated))
    } else if buf[i + 1] == b'\n' {
        Ok(i)
    } else {
        Err(SecureError::BareLineEnding.into())
    }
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
#[inline]
fn scan_h2c_value(buf: &[u8], colon: usize, truncated: bool) -> Result<(usize, usize, usize, bool), H2Error> {
    let mut vs = colon + 1;
    if vs < buf.len() && buf[vs] == b' ' {
        vs += 1;
        if vs < buf.len() && matches!(buf[vs], b' ' | b'\t') {
            vs = _swar::skip_ows(buf, vs + 1);
        }
    } else if vs < buf.len() && buf[vs] == b'\t' {
        vs = _swar::skip_ows(buf, vs + 1);
    }
    let slice = &buf[vs..];
    let mut i = 0usize;
    let mut ctrl_free = true;
    let eol_rel = loop {
        while i + 8 <= slice.len() {
            let mut ch = [0u8; 8];
            ch.copy_from_slice(&slice[i..i + 8]);
            let w = u64::from_le_bytes(ch);
            let lo = w.wrapping_sub(0x2020_2020_2020_2020) & !w;
            let x = w ^ 0x7F7F_7F7F_7F7F_7F7F;
            let del = x.wrapping_sub(0x0101_0101_0101_0101) & !x;
            let m = (lo | del) & 0x8080_8080_8080_8080;
            if m != 0 {
                i += (m.trailing_zeros() as usize) >> 3;
                break;
            }
            i += 8;
        }
        if i >= slice.len() {
            return Err(eof_err(truncated));
        }
        let b = slice[i];
        if b == b'\r' {
            if i + 1 == slice.len() {
                return Err(eof_err(truncated));
            } else if slice[i + 1] == b'\n' {
                break i;
            } else {
                return Err(SecureError::BareLineEnding.into());
            }
        } else if b == b'\n' {
            return Err(SecureError::BareLineEnding.into());
        } else if b == b'\t' || (b >= 0x20 && b != 0x7F) {
            i += 1;
        } else {
            ctrl_free = false;
            break find_line_crlf(&slice[i + 1..], truncated)? + i + 1;
        }
    };
    let eol = vs + eol_rel;
    let mut ve = eol;
    if ve > vs && matches!(buf[ve - 1], b' ' | b'\t') {
        ve -= 1;
        while ve > vs && matches!(buf[ve - 1], b' ' | b'\t') {
            ve -= 1;
        }
    }
    Ok((vs, ve, eol, ctrl_free))
}
#[inline(always)]
fn is_conn_upgrade_settings(v: &[u8]) -> bool {
    v.len() == 23
        && ((v[7] == b','
            && v[8] == b' '
            && v[13] == b'2'
            && v[14] == b'-'
            && _swar::eq_ascii_4(v, 0, b"upgr")
            && _swar::eq_ascii_4(v, 3, b"rade")
            && _swar::eq_ascii_4(v, 9, b"http")
            && _swar::eq_ascii_8(v, 15, b"settings"))
            || (v[4] == b'2'
                && v[5] == b'-'
                && v[14] == b','
                && v[15] == b' '
                && _swar::eq_ascii_4(v, 0, b"http")
                && _swar::eq_ascii_8(v, 6, b"settings")
                && _swar::eq_ascii_4(v, 16, b"upgr")
                && _swar::eq_ascii_4(v, 19, b"rade")))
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
        2 if is_te_2(n) => H2cHdr::Te,
        4 if _swar::eq_ascii_4(n, 0, b"host") => H2cHdr::Host,
        7 if _swar::eq_ascii_4(n, 0, b"upgr") && _swar::eq_ascii_4(n, 3, b"rade") => H2cHdr::Upgrade,
        10 if _swar::eq_ascii_8(n, 0, b"connecti") && (u16::from_le_bytes([n[8], n[9]]) | 0x2020) == u16::from_le_bytes(*b"on") => H2cHdr::Conn,
        10 if n[4] == b'-' && _swar::eq_ascii_4(n, 0, b"keep") && _swar::eq_ascii_4(n, 5, b"aliv") && (n[9] | 0x20) == b'e' => H2cHdr::Drop,
        14 if n[4] == b'2' && n[5] == b'-' && _swar::eq_ascii_4(n, 0, b"http") && _swar::eq_ascii_8(n, 6, b"settings") => H2cHdr::Settings,
        14 if _swar::is_content_length_14(n) => H2cHdr::ContentLength,
        16 if n[5] == b'-' && _swar::eq_ascii_4(n, 0, b"prox") && (n[4] | 0x20) == b'y' && _swar::eq_ascii_8(n, 6, b"connecti") && (u16::from_le_bytes([n[14], n[15]]) | 0x2020) == u16::from_le_bytes(*b"on") => {
            H2cHdr::Drop
        }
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
#[inline(always)]
fn copy_lower_ascii(dst: &mut [u8], src: &[u8]) {
    let ((chunks, rem), mut i) = (src.as_chunks::<8>(), 0usize);
    for ch in chunks {
        let w = u64::from_le_bytes(*ch);
        let u = (w.wrapping_add(0x3F3F_3F3F_3F3F_3F3F) & !w.wrapping_add(0x2525_2525_2525_2525) & !w) & 0x8080_8080_8080_8080;
        dst[i..i + 8].copy_from_slice(&(w | (u >> 2)).to_le_bytes());
        i += 8;
    }
    for &b in rem {
        dst[i] = b.to_ascii_lowercase();
        i += 1;
    }
}
#[inline]
fn resolve_slow_path<'a>(raw_target: &'a [u8], method: &[u8], cfg: &SecureConfig) -> Result<(&'a [u8], &'a [u8]), H2Error> {
    let (pre, tail) = http1_target_to_path(raw_target);
    if pre.is_empty() && tail.len() == raw_target.len() {
        ensure!(!tail.is_empty(), H2Error::InvalidPseudoHeader);
        if tail == b"*" {
            ensure!(method == b"OPTIONS", H2Error::HeaderSecurity(SecureError::MalformedRequestTarget));
        } else {
            ensure!(tail[0] == b'/' && !(tail.len() > 1 && tail[1] == b'/'), H2Error::HeaderSecurity(SecureError::MalformedRequestTarget));
        }
    } else {
        validate_h2c_path_slow(pre, tail, method, cfg)?;
    }
    Ok((pre, tail))
}

pub(crate) struct H2cPreLine<'a> {
    pub(crate) buf: &'a [u8],
    pub(crate) truncated: bool,
    pub(crate) line_end: usize,
    pub(crate) method_sp: Span,
    pub(crate) path_sp: Span,
    pub(crate) method: &'a [u8],
    pub(crate) raw_target: &'a [u8],
    pub(crate) version: u8,
    pub(crate) fast_origin_target: bool,
}
pub(crate) struct H2cParsedMeta<'a> {
    pub(crate) head: H2RequestHead,
    pub(crate) priority: StreamPriority,
    pub(crate) settings_raw: &'a [u8],
    pub(crate) is_head: bool,
    pub(crate) consumed: usize,
}
struct H2cHeapCtx<'a> {
    method: &'a [u8],
    host: &'a [u8],
    path_pre: &'a [u8],
    path_tail: &'a [u8],
    content_length: Option<u64>,
    extra_hops: Option<&'a CaseInsensitiveNameSet<'a>>,
    prio: Option<StreamPriority>,
    kept_bytes: usize,
    pseudo_bytes: usize,
    max_headers: usize,
    max_header_list_size: usize,
}

#[inline(never)]
pub(crate) fn precheck_h2c_upgrade<'a>(config: &H2Config, raw: &'a [u8]) -> Result<H2cPreLine<'a>, H2Error> {
    ensure!(config.allow_h2c_upgrade, H2Error::H2cUpgradeDisabled);
    ensure!(config.role == H2Role::Server, H2Error::ProtocolError);
    ensure!(config.max_concurrent_streams > 0, H2Error::MaxConcurrentStreamsExceeded);
    let cfg = &config.header_security;
    let (buf, truncated) = (&raw[..raw.len().min(cfg.max_head).min(u32::MAX as usize)], raw.len() > cfg.max_head);
    let line_end = find_line_crlf(buf, truncated)?;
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
    let (method_sp, path_sp) = (Span { off: 0, len: sp1 as u32 }, Span { off: (sp1 + 1) as u32, len: (sp2 - sp1 - 1) as u32 });
    let (method, raw_target) = (&raw[..sp1], &raw[sp1 + 1..sp2]);
    if !matches!(method, b"GET" | b"POST" | b"HEAD" | b"PUT") {
        validate_method(buf, method_sp, cfg)?;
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
    Ok(H2cPreLine { buf, truncated, line_end, method_sp, path_sp, method, raw_target, version, fast_origin_target })
}

#[inline]
fn push_h2c_heap_pair(buf: &mut Vec<u8>, headers: &mut Vec<SpanHeader>, name: &[u8], value: &[u8], lower_name: bool) -> Result<(), H2Error> {
    let (nl, vl) = (name.len(), value.len());
    let total = nl.checked_add(vl).ok_or(H2Error::HeaderListTooLarge)?;
    let no = buf.len();
    ensure!(no.checked_add(total).is_some_and(|e| e <= u32::MAX as usize), H2Error::HeaderListTooLarge);
    buf.reserve(total);
    buf.extend_from_slice(name);
    if lower_name {
        buf[no..no + nl].make_ascii_lowercase();
    }
    buf.extend_from_slice(value);
    headers.push(SpanHeader { name: Span { off: no as u32, len: nl as u32 }, value: Span { off: (no + nl) as u32, len: vl as u32 } });
    Ok(())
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

#[inline]
fn finalize_h2c_heap(scratch: &mut HeaderBlockScratch, ctx: H2cHeapCtx<'_>) -> Result<(H2RequestHead, StreamPriority), H2Error> {
    let (buf, headers) = scratch.h2c_heap_parts_mut();
    let (mut prio, mut kept_bytes, mut hi) = (ctx.prio, ctx.kept_bytes, headers.len());
    if let Some(eh) = ctx.extra_hops {
        (hi, kept_bytes) = compact_extra_hops(buf, headers, hi, eh, &mut prio);
        headers.truncate(hi);
    }
    check_h2c_header_limits(hi, ctx.pseudo_bytes, kept_bytes, ctx.max_headers, ctx.max_header_list_size)?;
    let mut bp = buf.len();
    let end = bp.checked_add(ctx.pseudo_bytes).filter(|&e| e <= u32::MAX as usize).ok_or(H2Error::HeaderListTooLarge)?;
    buf.resize(end, 0);
    let head = write_h2c_pseudos_into_slice(buf, &mut bp, headers, (ctx.method, ctx.host, ctx.path_pre, ctx.path_tail), ctx.content_length, hi);
    Ok((head, prio.unwrap_or(StreamPriority::DEFAULT)))
}

#[cold]
#[inline(never)]
fn finish_h2c_framing_slow<'a>(
    framing: &mut Option<alloc::boxed::Box<FramingState>>, cfg: &SecureConfig, raw: &'a [u8], host_pair: Option<(Span, Span)>, pre: &H2cPreLine<'a>,
) -> Result<(&'a [u8], Option<u64>, bool), H2Error> {
    let meta = ensure_framing(framing, cfg, raw, host_pair, pre.version).finish(raw, Some(pre.method_sp), Some(pre.path_sp), pre.version, None)?;
    let h = meta.host.ok_or(H2Error::InvalidH2cUpgrade)?.as_slice(raw);
    ensure!(pre.version == 1 && !meta.is_chunked && meta.content_length.is_none_or(|cl| cl == 0) && pre.method != b"CONNECT", H2Error::InvalidH2cUpgrade);
    Ok((h, meta.content_length, false))
}
#[cold]
#[inline(never)]
fn compact_extra_hops(buf: &[u8], headers: &mut [SpanHeader], hi: usize, extra_hops: &CaseInsensitiveNameSet<'_>, prio: &mut Option<StreamPriority>) -> (usize, usize) {
    let (mut kept_bytes, mut w) = (0usize, 4usize);
    for r in 4..hi {
        let h = headers[r];
        let name = h.name.as_slice(buf);
        if extra_hops.contains(name) {
            continue;
        }
        if prio.is_none() && is_priority_8(name) {
            *prio = Some(StreamPriority::parse_or_default(h.value.as_slice(buf)));
        }
        kept_bytes = kept_bytes.saturating_add(h.name.len as usize + h.value.len as usize);
        headers[w] = h;
        w += 1;
    }
    (w, kept_bytes)
}
#[inline(never)]
pub(crate) fn parse_h2c_upgrade_into_scratch<'a>(raw: &'a [u8], config: &H2Config, hash_seed: u64, scratch: &mut HeaderBlockScratch, pre: H2cPreLine<'a>) -> Result<H2cParsedMeta<'a>, H2Error> {
    let cfg = &config.header_security;
    let headers_start = pre.line_end + 2;
    let (mut framing, mut host_pair, mut count, mut kept_bytes, mut pos) = (None::<alloc::boxed::Box<FramingState>>, None::<(Span, Span)>, 0usize, 0usize, headers_start);
    let (mut has_conn_upgrade, mut has_conn_settings, mut has_upgrade_h2c, mut http2_settings, mut priority_val, mut extra_hops) =
        (false, false, false, None::<&'a [u8]>, None::<&'a [u8]>, None::<CaseInsensitiveNameSet<'a>>);
    let est_buf = (pre.buf.len() - headers_start).min(512);
    let (mut bp, mut hi, mut use_inline) = (0usize, 4usize, scratch.begin_h2c_write(est_buf, 12));
    loop {
        if pos >= pre.buf.len() {
            return Err(eof_err(pre.truncated));
        }
        if pre.buf[pos] == b'\r' {
            if pos + 1 >= pre.buf.len() {
                return Err(eof_err(pre.truncated));
            }
            ensure!(pre.buf[pos + 1] == b'\n', H2Error::HeaderSecurity(SecureError::BareLineEnding));
            pos += 2;
            break;
        }
        ensure!(pre.buf[pos] != b'\n', H2Error::HeaderSecurity(SecureError::BareLineEnding));
        count += 1;
        ensure!(count <= cfg.max_headers, H2Error::HeaderSecurity(SecureError::TooLarge));
        let Some(cur) = _swar::find_colon_swar(pre.buf, pos) else {
            return Err(malformed_h2c_no_colon_err(pre.buf, pos, pre.truncated));
        };
        let name = &raw[pos..cur];
        let hdr_kind = classify_h2c_hdr(name);
        let has_us = if matches!(hdr_kind, H2cHdr::Keep) {
            let Some(us) = _swar::validate_token_name(name) else {
                return Err(malformed_h2c_name_err(pre.buf, pos, cur));
            };
            us
        } else {
            false
        };
        let (vs, ve, eol, ctrl_free) = scan_h2c_value(pre.buf, cur, pre.truncated)?;
        let (ns, val_sp) = (Span { off: pos as u32, len: (cur - pos) as u32 }, Span { off: vs as u32, len: (ve - vs) as u32 });
        let (value, mut keep, mut is_te_trailers) = (&raw[vs..ve], true, false);
        ensure!((ns.len as usize) <= cfg.max_name && (val_sp.len as usize) <= cfg.max_value, H2Error::HeaderSecurity(SecureError::TooLarge));
        ensure!(ctrl_free, H2Error::HeaderSecurity(SecureError::MalformedHeaderValue));
        if has_us {
            ensure!(!(cfg.strict_no_underscores || matches_obfuscated_header(name, OBF_FRAMING)), H2Error::HeaderSecurity(SecureError::UnderscoreInHeaderName));
            ensure_framing(&mut framing, cfg, raw, host_pair, pre.version).header(raw, ns, val_sp, pre.version, true);
        } else {
            match hdr_kind {
                H2cHdr::Te => {
                    keep = value.eq_ignore_ascii_case(b"trailers");
                    is_te_trailers = keep;
                }
                H2cHdr::Host => {
                    keep = false;
                    if framing.is_none() && host_pair.is_none() {
                        host_pair = Some((ns, val_sp));
                    } else {
                        ensure_framing(&mut framing, cfg, raw, host_pair, pre.version).header_no_underscores(raw, ns, val_sp, pre.version, true);
                    }
                }
                H2cHdr::Upgrade => {
                    keep = false;
                    if value.eq_ignore_ascii_case(b"h2c") {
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
                        ensure_framing(&mut framing, cfg, raw, host_pair, pre.version).header_no_underscores(raw, ns, val_sp, pre.version, true);
                        parse_connection_slow(value, &mut has_conn_upgrade, &mut has_conn_settings, hash_seed, &mut extra_hops);
                    }
                }
                H2cHdr::Drop => {
                    keep = false;
                }
                H2cHdr::Settings => {
                    keep = false;
                    ensure!(http2_settings.is_none(), H2Error::InvalidH2cUpgrade);
                    http2_settings = Some(value);
                }
                H2cHdr::ContentLength => {
                    ensure_framing(&mut framing, cfg, raw, host_pair, pre.version).header_no_underscores(raw, ns, val_sp, pre.version, true);
                }
                H2cHdr::TransferEncoding => {
                    keep = false;
                    ensure_framing(&mut framing, cfg, raw, host_pair, pre.version).header_no_underscores(raw, ns, val_sp, pre.version, true);
                }
                H2cHdr::Keep => {
                    if priority_val.is_none() && is_priority_8(name) {
                        priority_val = Some(value);
                    }
                }
            }
        }
        if keep {
            let (nl, vl) = if is_te_trailers { (2, 8) } else { (name.len(), value.len()) };
            kept_bytes = kept_bytes.saturating_add(nl + vl);
            if use_inline
                && hi < FIELD_BLOCK_INLINE_HDRS
                && bp + nl + vl <= FIELD_BLOCK_INLINE_BUF
                && let Some(parts) = scratch.try_inline_parts_mut()
            {
                let no = bp;
                if is_te_trailers {
                    parts.buf[bp..bp + 10].copy_from_slice(b"tetrailers");
                    bp += 10;
                } else {
                    copy_lower_ascii(&mut parts.buf[bp..bp + nl], name);
                    bp += nl;
                    copy_short_inline(&mut parts.buf[bp..bp + vl], value);
                    bp += vl;
                }
                parts.headers[hi] = SpanHeader { name: Span { off: no as u32, len: nl as u32 }, value: Span { off: (no + nl) as u32, len: vl as u32 } };
                hi += 1;
            } else {
                if use_inline {
                    use_inline = false;
                    scratch.promote_inline_to_heap(bp, hi, nl + vl, 16);
                }
                let (hbuf, hhdrs) = scratch.h2c_heap_parts_mut();
                if is_te_trailers {
                    push_h2c_heap_pair(hbuf, hhdrs, b"te", b"trailers", false)?;
                } else {
                    push_h2c_heap_pair(hbuf, hhdrs, name, value, true)?;
                }
            }
        }
        pos = eol + 2;
    }
    let (host, content_length, fast_origin) = if framing.is_none()
        && pre.version == 1
        && pre.fast_origin_target
        && let Some((_, hs)) = host_pair
    {
        let h = hs.as_slice(raw);
        ensure!(host_valid(h), H2Error::HeaderSecurity(SecureError::MalformedHost));
        (h, None, true)
    } else {
        finish_h2c_framing_slow(&mut framing, cfg, raw, host_pair, &pre)?
    };
    ensure!(has_conn_upgrade && has_conn_settings && has_upgrade_h2c, H2Error::InvalidH2cUpgrade);
    let settings_raw = http2_settings.ok_or(H2Error::InvalidH2cUpgrade)?;
    let (path_pre, path_tail) = if fast_origin { (b"".as_slice(), pre.raw_target) } else { resolve_slow_path(pre.raw_target, pre.method, cfg)? };
    let pseudo_bytes = pre.method.len() + 4 + host.len() + path_pre.len() + path_tail.len() + 29;
    let mut prio = if extra_hops.is_none() { priority_val.map(StreamPriority::parse_or_default) } else { None };
    if use_inline {
        if bp + pseudo_bytes <= FIELD_BLOCK_INLINE_BUF
            && let Some(parts) = scratch.try_inline_parts_mut()
        {
            if let Some(eh) = extra_hops.as_ref() {
                (hi, kept_bytes) = compact_extra_hops(parts.buf, parts.headers, hi, eh, &mut prio);
            }
            check_h2c_header_limits(hi, pseudo_bytes, kept_bytes, cfg.max_headers, config.max_header_list_size)?;
            let head = write_h2c_pseudos_into_slice(parts.buf, &mut bp, parts.headers, (pre.method, host, path_pre, path_tail), content_length, hi);
            (*parts.buf_len, *parts.hdr_len) = (bp, hi);
            return Ok(H2cParsedMeta { head, priority: prio.unwrap_or(StreamPriority::DEFAULT), settings_raw, is_head: pre.method == b"HEAD", consumed: pos });
        }
        scratch.promote_inline_to_heap(bp, hi, pseudo_bytes, 0);
    }
    let (head, priority) = finalize_h2c_heap(
        scratch,
        H2cHeapCtx {
            method: pre.method,
            host,
            path_pre,
            path_tail,
            content_length,
            extra_hops: extra_hops.as_ref(),
            prio,
            kept_bytes,
            pseudo_bytes,
            max_headers: cfg.max_headers,
            max_header_list_size: config.max_header_list_size,
        },
    )?;
    Ok(H2cParsedMeta { head, priority, settings_raw, is_head: pre.method == b"HEAD", consumed: pos })
}
