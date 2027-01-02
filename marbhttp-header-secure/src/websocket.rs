//! Zero-copy, allocation-free RFC 6455 WebSocket upgrade header codecs (`no_std`, `#![forbid(unsafe_code)]`).
//!
//! ```
//! use marbhttp_header_secure::websocket::{SecWebSocketAccept, SecWebSocketKey, SecWebSocketProtocol, SecWebSocketVersion, Upgrade};
//! let upg = Upgrade::parse(b"h2c, websocket").unwrap();
//! assert!(upg.contains_websocket());
//! let key = SecWebSocketKey::parse(b"dGhlIHNhbXBsZSBub25jZQ==").unwrap();
//! let accept = SecWebSocketAccept::from(key);
//! assert_eq!(accept.as_bytes(), b"s3pPLMBiTxaQ9kYGzzhZRbK+xOo=");
//! assert_eq!(SecWebSocketVersion::parse(b"13"), Ok(SecWebSocketVersion::V13));
//! let proto = SecWebSocketProtocol::parse(b"chat, superchat").unwrap();
//! assert_eq!(proto.negotiate(&[b"superchat", b"chat"]), Some(b"chat".as_slice()));
//! ```

use core::fmt;

use crate::_swar::{scan_comma_outside_quotes, scan_quoted_end};
use crate::sink::write_atomic;
use crate::{base64, doc_err_enum, ensure, eq_ascii_ci_fast, is_ctl_byte, is_tchar, scan_quoted_checked, scan_tchar_end, skip_ows, skip_ows_comma, trim_ows, value_control_free, ByteSink, SinkOverflow};
const WS_GUID: &[u8; 36] = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
doc_err_enum! { /// Error returned when parsing or encoding RFC 6455 WebSocket upgrade headers.
#[non_exhaustive] #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)] pub enum WebSocketError {
    Empty => "WebSocket header value was empty.", "empty WebSocket header";
    InvalidProtocol => "`Upgrade` header contained an invalid protocol token or version.", "invalid Upgrade protocol";
    InvalidKey => "`Sec-WebSocket-Key` was not a valid 24-byte canonical Base64 16-byte nonce.", "invalid Sec-WebSocket-Key";
    InvalidAccept => "`Sec-WebSocket-Accept` was not a valid 28-byte canonical Base64 20-byte SHA-1 digest.", "invalid Sec-WebSocket-Accept";
    InvalidVersion => "`Sec-WebSocket-Version` was not the supported RFC 6455 version `13`.", "invalid Sec-WebSocket-Version";
    InvalidSubprotocol => "`Sec-WebSocket-Protocol` contained an invalid RFC 9110 token.", "invalid Sec-WebSocket-Protocol";
    InvalidExtension => "`Sec-WebSocket-Extensions` violated RFC 6455 §9.1 extension syntax.", "invalid Sec-WebSocket-Extensions";
    InvalidControlByte => "WebSocket header value contained a forbidden control byte.", "forbidden control byte in WebSocket header";
    BufferTooSmall => "Destination [`ByteSink`] lacked capacity.", "output buffer too small";
} }
crate::impl_from_sink_overflow!(WebSocketError => BufferTooSmall);
#[cold]
#[inline(never)]
fn classify_ws_err(s: &[u8], err: WebSocketError) -> WebSocketError {
    if !value_control_free(s) {
        WebSocketError::InvalidControlByte
    } else {
        err
    }
}
#[inline]
fn encode_ws_list<S: ByteSink + ?Sized>(out: &mut S, raw_len: usize, pad: usize, f: impl FnOnce(&mut S) -> Result<(), SinkOverflow>) -> Result<usize, SinkOverflow> {
    if out.is_unbounded() {
        out.reserve(raw_len.saturating_add(pad));
    }
    write_atomic(out, f)
}
#[inline(always)]
fn scan_extension_end_trusted(s: &[u8], start: usize) -> Option<(usize, usize)> {
    let ne = crate::scan_param_token_end_trusted(s, start);
    crate::ret_if!(ne == start, None);
    Some((ne, scan_comma_outside_quotes(s, ne)?))
}
#[inline(always)]
fn trim_ws_input(input: &[u8]) -> Result<&[u8], WebSocketError> {
    let s = trim_ows(input);
    ensure!(!s.is_empty(), WebSocketError::Empty);
    Ok(s)
}
#[inline]
fn sha1_add_state(state: &mut [u32; 5], vals: [u32; 5]) {
    for (s, v) in state.iter_mut().zip(vals) {
        *s = s.wrapping_add(v);
    }
}
#[inline]
fn validate_b64_fixed<const N: usize>(input: &[u8], expected_pad: usize, invalid_err: WebSocketError) -> Result<[u8; N], WebSocketError> {
    let s = trim_ws_input(input)?;
    crate::bail_if!(!base64::is_valid_standard_fixed(s, N, expected_pad), classify_ws_err(s, invalid_err));
    let mut out = [0u8; N];
    out.copy_from_slice(s);
    Ok(out)
}
#[inline]
fn parse_ws_list(input: &[u8], err: WebSocketError, mut item_end: impl FnMut(&[u8], usize) -> Result<(usize, bool), WebSocketError>) -> Result<(&[u8], bool), WebSocketError> {
    let s = trim_ws_input(input)?;
    let (mut i, mut count, mut canonical) = (0usize, 0usize, true);
    while i < s.len() {
        let start = skip_ows_comma(s, i);
        if start >= s.len() {
            canonical = false;
            break;
        }
        if count == 0 {
            if start != 0 {
                canonical = false;
            }
        } else if start != i + 1 || s[i] != b' ' {
            canonical = false;
        }
        let (end, item_canon) = item_end(s, start).map_err(|e| classify_ws_err(s, e))?;
        canonical &= item_canon;
        i = skip_ows(s, end);
        if i != end {
            canonical = false;
        }
        count += 1;
        if i < s.len() {
            crate::bail_if!(s[i] != b',', classify_ws_err(s, err));
            i += 1;
            if i >= s.len() {
                canonical = false;
            }
        }
    }
    ensure!(count > 0, WebSocketError::Empty);
    Ok((s, canonical))
}
struct FmtSink<'a, 'b>(&'a mut fmt::Formatter<'b>);
impl ByteSink for FmtSink<'_, '_> {
    #[inline]
    fn try_push(&mut self, b: u8) -> Result<(), SinkOverflow> {
        self.try_extend_from_slice(&[b])
    }
    #[inline]
    fn try_extend_from_slice(&mut self, b: &[u8]) -> Result<(), SinkOverflow> {
        self.0.write_str(core::str::from_utf8(b).unwrap_or("")).map_err(|_| SinkOverflow)
    }
    #[inline]
    fn len(&self) -> usize {
        0
    }
    #[inline]
    fn truncate(&mut self, _len: usize) {}
}
type WsWriter<'a> = dyn ByteSink + 'a;
#[inline(always)]
fn push_bytes(w: &mut WsWriter<'_>, b: &[u8]) -> Result<(), SinkOverflow> {
    w.try_extend_from_slice(b)
}
macro_rules! impl_ws_list {
    ($ty:ident, $pad:literal, $edoc:literal) => {
        impl $ty<'_> {
            #[doc = $edoc]
            #[inline]
            pub fn encode<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, SinkOverflow> {
                if self.canonical {
                    out.try_extend_from_slice(self.raw)?;
                    return Ok(self.raw.len());
                }
                encode_ws_list(out, self.raw.len(), $pad, |s| self.write_to(&mut crate::as_dyn_sink(s)))
            }
        }
        impl fmt::Display for $ty<'_> {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                crate::ret_if!(self.canonical, f.write_str(core::str::from_utf8(self.raw).unwrap_or("")));
                self.write_to(&mut FmtSink(f)).map_err(|_| fmt::Error)
            }
        }
    };
}
crate::doc_struct! {
    #[doc = "Single protocol entry (`protocol-name [\"/\" protocol-version]`) in an RFC 9110 §7.8 `Upgrade` header."]
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub struct UpgradeProtocol<'a> {
        name: &'a [u8] => "Validated `tchar` protocol name (e.g. `b\"websocket\"` or `b\"h2c\"`).";
        version: Option<&'a [u8]> => "Optional validated `tchar` protocol version (e.g. `Some(b\"2.0\")` in `HTTP/2.0`).";
    }
}
#[inline(always)]
fn ws_next_start<'a>(rest: &mut &'a [u8]) -> Option<(&'a [u8], usize)> {
    let (s, i) = (*rest, skip_ows_comma(rest, 0));
    if i >= s.len() {
        *rest = b"";
        return None;
    }
    Some((s, i))
}
#[doc = "Zero-copy iterator over validated [`UpgradeProtocol`] items in an [`Upgrade`] header."]
#[derive(Clone, Debug)]
pub struct UpgradeIter<'a> {
    rest: &'a [u8],
}
impl<'a> Iterator for UpgradeIter<'a> {
    type Item = UpgradeProtocol<'a>;
    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        let (s, i) = ws_next_start(&mut self.rest)?;
        let ne = scan_tchar_end(s, i);
        let name = &s[i..ne];
        if ne < s.len() && s[ne] == b'/' {
            let ve = scan_tchar_end(s, ne + 1);
            self.rest = &s[ve..];
            Some(UpgradeProtocol { name, version: Some(&s[ne + 1..ve]) })
        } else {
            self.rest = &s[ne..];
            Some(UpgradeProtocol { name, version: None })
        }
    }
}
impl core::iter::FusedIterator for UpgradeIter<'_> {}
#[doc = "Parsed zero-copy RFC 9110 §7.8 `Upgrade` header value."]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Upgrade<'a> {
    raw: &'a [u8],
    canonical: bool,
}
impl<'a> Upgrade<'a> {
    crate::pub_getters! {
        #[inline(always)] const fn websocket() -> Upgrade<'static> => Upgrade { raw: b"websocket", canonical: true }, "Returns a canonical `Upgrade: websocket` header value.";
        #[inline(always)] const as_bytes(&self) -> &'a [u8] => self.raw, "Returns the validated raw wire slice.";
        #[inline(always)] const iter(&self) -> UpgradeIter<'a> => UpgradeIter { rest: self.raw }, "Returns a zero-copy iterator over listed [`UpgradeProtocol`] entries.";
        "Returns `true` if `name` matches any listed protocol name (ASCII case-insensitive)." => contains(&self, name: &[u8]) -> bool = self.iter().any(|p| eq_ascii_ci_fast(p.name, name));
        "Returns `true` if the RFC 6455 `websocket` upgrade token (with no version suffix) is present." =>
            fn contains_websocket(&self) -> bool = self.iter().any(|p| p.version.is_none() && eq_ascii_ci_fast(p.name, b"websocket"));
    }
    #[doc = "Parses and validates an RFC 9110 §7.8 `Upgrade` protocol list."]
    pub fn parse(input: &'a [u8]) -> Result<Self, WebSocketError> {
        let (raw, canonical) = parse_ws_list(input, WebSocketError::InvalidProtocol, |s, i| {
            let mut e = scan_tchar_end(s, i);
            ensure!(e > i, WebSocketError::InvalidProtocol);
            if e < s.len() && s[e] == b'/' {
                let vs = e + 1;
                e = scan_tchar_end(s, vs);
                ensure!(e > vs, WebSocketError::InvalidProtocol);
            }
            Ok((e, true))
        })?;
        Ok(Self { raw, canonical })
    }
    #[inline]
    fn write_to(&self, w: &mut dyn ByteSink) -> Result<(), SinkOverflow> {
        for (idx, p) in self.iter().enumerate() {
            if idx > 0 {
                push_bytes(w, b", ")?;
            }
            push_bytes(w, p.name)?;
            if let Some(v) = p.version {
                w.try_push(b'/')?;
                push_bytes(w, v)?;
            }
        }
        Ok(())
    }
}
impl_ws_list!(Upgrade, 8, "Transactionally encodes this `Upgrade` header value into `out` in canonical `\", \"` form.");
macro_rules! def_ws_b64 {
    ($ty:ident, $n:literal, $pad:literal, $err:ident, $sdoc:literal, $pdoc:literal, $bdoc:literal, $stdoc:literal, $edoc:literal) => {
        #[doc = $sdoc]
        #[derive(Clone, Copy, PartialEq, Eq, Hash)]
        pub struct $ty([u8; $n]);
        impl $ty {
            #[doc = $pdoc]
            #[inline]
            pub fn parse(input: &[u8]) -> Result<Self, WebSocketError> {
                Ok(Self(validate_b64_fixed::<$n>(input, $pad, WebSocketError::$err)?))
            }
            #[doc = $bdoc]
            #[inline(always)]
            pub const fn as_bytes(&self) -> &[u8; $n] {
                &self.0
            }
            #[doc = $stdoc]
            #[inline(always)]
            pub const fn as_str(&self) -> &str {
                match core::str::from_utf8(&self.0) {
                    Ok(s) => s,
                    Err(_) => "",
                }
            }
            #[doc = $edoc]
            #[inline]
            pub fn encode<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, SinkOverflow> {
                out.try_extend_from_slice(&self.0)?;
                Ok($n)
            }
        }
        impl AsRef<[u8]> for $ty {
            #[inline(always)]
            fn as_ref(&self) -> &[u8] {
                &self.0
            }
        }
        impl AsRef<str> for $ty {
            #[inline(always)]
            fn as_ref(&self) -> &str {
                self.as_str()
            }
        }
        impl fmt::Display for $ty {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(self.as_str())
            }
        }
        impl fmt::Debug for $ty {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.debug_tuple(stringify!($ty)).field(&self.as_str()).finish()
            }
        }
    };
}
def_ws_b64!(
    SecWebSocketKey,
    24,
    2,
    InvalidKey,
    "Validated `Copy` RFC 6455 §4.1 `Sec-WebSocket-Key` (24-byte Base64 encoding of a 16-byte nonce).",
    "Validates and parses a 24-byte canonical Base64 `Sec-WebSocket-Key` header value.",
    "Returns the validated 24-byte Base64 key slice.",
    "Returns the validated 24-character ASCII Base64 key string.",
    "Encodes this key into `out`."
);
impl SecWebSocketKey {
    #[doc = "Base64-encodes a 16-byte random nonce into a [`SecWebSocketKey`]."]
    #[inline]
    pub fn from_nonce(nonce: [u8; 16]) -> Self {
        let mut out = [0u8; 24];
        base64::encode_standard(&nonce, &mut out);
        Self(out)
    }
}
static WS_GUID_WORDS: crate::Aligned64<[u32; 10]> = crate::Aligned64({
    let mut w = [0u32; 10];
    let mut i = 0usize;
    while i < 9 {
        w[i] = u32::from_be_bytes([WS_GUID[i * 4], WS_GUID[i * 4 + 1], WS_GUID[i * 4 + 2], WS_GUID[i * 4 + 3]]);
        i += 1;
    }
    w[9] = 0x8000_0000;
    w
});
static WS_ACCEPT_W1_K: crate::Aligned64<[u32; 80]> = crate::Aligned64({
    let mut w = [0u32; 80];
    w[15] = 0x0000_01E0;
    let mut i = 16usize;
    while i < 80 {
        w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        i += 1;
    }
    let mut j = 0usize;
    while j < 80 {
        let k = if j < 20 {
            0x5A82_7999u32
        } else if j < 40 {
            0x6ED9_EBA1
        } else if j < 60 {
            0x8F1B_BCDC
        } else {
            0xCA62_C1D6
        };
        w[j] = w[j].wrapping_add(k);
        j += 1;
    }
    w
});
macro_rules! sha1_sched {
    ($w:ident, $i:expr, $k:expr) => {{
        let t = ($w[($i + 13) & 15] ^ $w[($i + 8) & 15] ^ $w[($i + 2) & 15] ^ $w[$i & 15]).rotate_left(1);
        $w[$i & 15] = t;
        t.wrapping_add($k)
    }};
}
macro_rules! sha1_r0 {
    ($a:ident, $b:ident, $c:ident, $d:ident, $e:ident, $wk:expr) => {
        $e = $e.wrapping_add($a.rotate_left(5)).wrapping_add($d ^ ($b & ($c ^ $d))).wrapping_add($wk);
        $b = $b.rotate_left(30);
    };
}
macro_rules! sha1_r1 {
    ($a:ident, $b:ident, $c:ident, $d:ident, $e:ident, $wk:expr) => {
        $e = $e.wrapping_add($a.rotate_left(5)).wrapping_add($b ^ $c ^ $d).wrapping_add($wk);
        $b = $b.rotate_left(30);
    };
}
macro_rules! sha1_r2 {
    ($a:ident, $b:ident, $c:ident, $d:ident, $e:ident, $wk:expr) => {
        $e = $e.wrapping_add($a.rotate_left(5)).wrapping_add(($b & $c) | ($d & ($b | $c))).wrapping_add($wk);
        $b = $b.rotate_left(30);
    };
}
macro_rules! sha1_step5 {
    ($r:ident, $a:ident, $b:ident, $c:ident, $d:ident, $e:ident, $w0:expr, $w1:expr, $w2:expr, $w3:expr, $w4:expr) => {
        $r!($a, $b, $c, $d, $e, $w0);
        $r!($e, $a, $b, $c, $d, $w1);
        $r!($d, $e, $a, $b, $c, $w2);
        $r!($c, $d, $e, $a, $b, $w3);
        $r!($b, $c, $d, $e, $a, $w4);
    };
}
macro_rules! sha1_sched_round {
    ($r:ident, $a:ident, $b:ident, $c:ident, $d:ident, $e:ident, $w:ident, $start:expr, $end:expr, $k:expr) => {
        for i in ($start..$end).step_by(5) {
            sha1_step5!($r, $a, $b, $c, $d, $e, sha1_sched!($w, i, $k), sha1_sched!($w, i + 1, $k), sha1_sched!($w, i + 2, $k), sha1_sched!($w, i + 3, $k), sha1_sched!($w, i + 4, $k));
        }
    };
}
#[inline]
fn sha1_compress_block0(state: &mut [u32; 5], w: &mut [u32; 16]) {
    const K: [u32; 4] = [0x5A82_7999, 0x6ED9_EBA1, 0x8F1B_BCDC, 0xCA62_C1D6];
    let [mut a, mut b, mut c, mut d, mut e] = *state;
    for i in (0..15).step_by(5) {
        sha1_step5!(sha1_r0, a, b, c, d, e, w[i].wrapping_add(K[0]), w[i + 1].wrapping_add(K[0]), w[i + 2].wrapping_add(K[0]), w[i + 3].wrapping_add(K[0]), w[i + 4].wrapping_add(K[0]));
    }
    sha1_step5!(sha1_r0, a, b, c, d, e, w[15].wrapping_add(K[0]), sha1_sched!(w, 16, K[0]), sha1_sched!(w, 17, K[0]), sha1_sched!(w, 18, K[0]), sha1_sched!(w, 19, K[0]));
    sha1_sched_round!(sha1_r1, a, b, c, d, e, w, 20, 40, K[1]);
    sha1_sched_round!(sha1_r2, a, b, c, d, e, w, 40, 60, K[2]);
    sha1_sched_round!(sha1_r1, a, b, c, d, e, w, 60, 80, K[3]);
    sha1_add_state(state, [a, b, c, d, e]);
}
#[inline]
fn sha1_compress_precomputed(state: &mut [u32; 5], wk: &[u32; 80]) {
    let [mut a, mut b, mut c, mut d, mut e] = *state;
    macro_rules! pre_round {
        ($r:ident, $range:expr) => {
            for i in ($range).step_by(5) {
                sha1_step5!($r, a, b, c, d, e, wk[i], wk[i + 1], wk[i + 2], wk[i + 3], wk[i + 4]);
            }
        };
    }
    pre_round!(sha1_r0, 0..20);
    pre_round!(sha1_r1, 20..40);
    pre_round!(sha1_r2, 40..60);
    pre_round!(sha1_r1, 60..80);
    sha1_add_state(state, [a, b, c, d, e]);
}
#[inline]
fn sha1_ws_accept_digest(key: &[u8; 24]) -> [u8; 20] {
    let mut w0 = [0u32; 16];
    for i in 0..6 {
        w0[i] = u32::from_be_bytes([key[i * 4], key[i * 4 + 1], key[i * 4 + 2], key[i * 4 + 3]]);
    }
    w0[6..16].copy_from_slice(&WS_GUID_WORDS.0);
    let mut state = [0x6745_2301u32, 0xEFCD_AB89, 0x98BA_DCFE, 0x1032_5476, 0xC3D2_E1F0];
    sha1_compress_block0(&mut state, &mut w0);
    sha1_compress_precomputed(&mut state, &WS_ACCEPT_W1_K);
    let mut digest = [0u8; 20];
    for i in 0..5 {
        digest[i * 4..i * 4 + 4].copy_from_slice(&state[i].to_be_bytes());
    }
    digest
}
def_ws_b64!(
    SecWebSocketAccept,
    28,
    1,
    InvalidAccept,
    "Validated `Copy` RFC 6455 §4.2.2 `Sec-WebSocket-Accept` (28-byte Base64 SHA-1 handshake signature).",
    "Validates and parses a 28-byte canonical Base64 `Sec-WebSocket-Accept` header value.",
    "Returns the validated 28-byte Base64 accept slice.",
    "Returns the validated 28-character ASCII Base64 accept string.",
    "Encodes this accept value into `out`."
);
impl SecWebSocketAccept {
    #[doc = "Derives the RFC 6455 §1.2 `Sec-WebSocket-Accept` value from a validated [`SecWebSocketKey`]."]
    #[inline]
    pub fn from_key(key: SecWebSocketKey) -> Self {
        let (digest, mut out) = (sha1_ws_accept_digest(&key.0), [0u8; 28]);
        base64::encode_standard(&digest, &mut out);
        Self(out)
    }
}
crate::impl_from!(SecWebSocketKey => SecWebSocketAccept: |key| Self::from_key(key));
#[doc = "Validated RFC 6455 §4.1 `Sec-WebSocket-Version` header (strict version `13`)."]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SecWebSocketVersion(u8);
impl SecWebSocketVersion {
    #[doc = "RFC 6455 WebSocket protocol version `13`."]
    pub const V13: Self = Self(13);
    #[doc = "Parses and validates a `Sec-WebSocket-Version` header value (accepts only `13`)."]
    #[inline]
    pub fn parse(input: &[u8]) -> Result<Self, WebSocketError> {
        let s = trim_ws_input(input)?;
        crate::bail_if!(s != b"13", classify_ws_err(s, WebSocketError::InvalidVersion));
        Ok(Self::V13)
    }
    #[doc = "Encodes this version into `out`."]
    #[inline]
    pub fn encode<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, SinkOverflow> {
        out.try_extend_from_slice(self.as_bytes())?;
        Ok(2)
    }
    crate::pub_getters! {
    #[inline(always)] const as_u8(self) -> u8 => self.0, "Returns the numeric version (`13`).";
    #[inline(always)] const as_bytes(self) -> &'static [u8] => b"13", "Returns the wire bytes (`b\"13\"`).";
    }
}
impl fmt::Display for SecWebSocketVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("13")
    }
}
#[doc = "Zero-copy iterator over validated subprotocol tokens in [`SecWebSocketProtocol`]."]
#[derive(Clone, Debug)]
pub struct SecWebSocketProtocolIter<'a> {
    rest: &'a [u8],
}
impl<'a> Iterator for SecWebSocketProtocolIter<'a> {
    type Item = &'a [u8];
    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        let (s, i) = ws_next_start(&mut self.rest)?;
        let e = scan_tchar_end(s, i);
        self.rest = &s[e..];
        Some(&s[i..e])
    }
}
impl core::iter::FusedIterator for SecWebSocketProtocolIter<'_> {}
#[doc = "Parsed zero-copy RFC 6455 §11.3.4 `Sec-WebSocket-Protocol` subprotocol token list."]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SecWebSocketProtocol<'a> {
    raw: &'a [u8],
    canonical: bool,
}
impl<'a> SecWebSocketProtocol<'a> {
    #[doc = "Parses and validates a non-empty comma-separated `Sec-WebSocket-Protocol` token list."]
    pub fn parse(input: &'a [u8]) -> Result<Self, WebSocketError> {
        let (raw, canonical) = parse_ws_list(input, WebSocketError::InvalidSubprotocol, |s, i| {
            let e = scan_tchar_end(s, i);
            ensure!(e > i, WebSocketError::InvalidSubprotocol);
            Ok((e, true))
        })?;
        Ok(Self { raw, canonical })
    }
    #[doc = "Validates a single subprotocol token (e.g. for server `101 Switching Protocols` responses)."]
    #[inline]
    pub fn single(token: &'a [u8]) -> Result<Self, WebSocketError> {
        ensure!(!token.is_empty(), WebSocketError::Empty);
        crate::bail_if!(!is_tchar(token), classify_ws_err(token, WebSocketError::InvalidSubprotocol));
        Ok(Self { raw: token, canonical: true })
    }
    crate::pub_getters! {
        #[inline(always)] const as_bytes(&self) -> &'a [u8] => self.raw, "Returns the validated raw wire slice.";
        #[inline(always)] const iter(&self) -> SecWebSocketProtocolIter<'a> => SecWebSocketProtocolIter { rest: self.raw }, "Returns a zero-copy iterator over offered subprotocol tokens.";
        "Returns `true` if `protocol` is listed (case-sensitive per RFC 6455 §11.3.4)." => contains(&self, protocol: &[u8]) -> bool = self.iter().any(|p| p == protocol);
    }
    #[inline]
    fn negotiate_stack<const N: usize, T: crate::codec::SlotInt>(&self, supported: &[&[u8]], seed: u64) -> Option<&'a [u8]> {
        let mut tab = crate::codec::StackIndexTable::<T, N>::new();
        for (idx, &proto) in supported.iter().enumerate() {
            tab.insert_unique(crate::hash_bytes_wy::<false>(proto, seed) as usize, idx, |i| supported[i] == proto);
        }
        self.iter().find(|&p| tab.find(crate::hash_bytes_wy::<false>(p, seed) as usize, |i| supported[i] == p).is_some())
    }
    #[cold]
    #[inline(never)]
    fn negotiate_indexed(&self, supported: &[&[u8]]) -> Option<&'a [u8]> {
        let seed = crate::_swar::next_intmap_seed();
        crate::ret_if!(supported.len() <= 64, self.negotiate_stack::<128, u8>(supported, seed));
        crate::ret_if!(supported.len() <= 256, self.negotiate_stack::<512, u16>(supported, seed));
        #[cfg(feature = "alloc")]
        {
            let mut tab = crate::arena::IndexTable::with_capacity(supported.len(), seed);
            let actual_seed = tab.seed();
            for (idx, &proto) in supported.iter().enumerate() {
                let h = crate::hash_bytes_wy::<false>(proto, actual_seed);
                let _ = tab.insert(h, idx, |i| supported[i] == proto);
            }
            self.iter().find(|&p| tab.find(crate::hash_bytes_wy::<false>(p, actual_seed), |i| supported[i] == p).is_some())
        }
        #[cfg(not(feature = "alloc"))]
        {
            let mut bloom = 0u64;
            for &proto in supported {
                let h = crate::hash_bytes_wy::<false>(proto, seed);
                bloom |= (1u64 << (h & 63)) | (1u64 << ((h >> 6) & 63));
            }
            self.iter().find(|&p| {
                let h = crate::hash_bytes_wy::<false>(p, seed);
                let mask = (1u64 << (h & 63)) | (1u64 << ((h >> 6) & 63));
                (bloom & mask) == mask && supported.contains(&p)
            })
        }
    }
    #[doc = "Selects the first client-preferred subprotocol supported by `supported`, if any."]
    #[inline]
    pub fn negotiate(&self, supported: &[&[u8]]) -> Option<&'a [u8]> {
        crate::ret_if!(supported.is_empty(), None);
        crate::ret_if!(supported.len() <= 8, self.iter().find(|p| supported.contains(p)));
        self.negotiate_indexed(supported)
    }
    #[inline]
    fn write_to(&self, w: &mut dyn ByteSink) -> Result<(), SinkOverflow> {
        for (idx, tok) in self.iter().enumerate() {
            if idx > 0 {
                push_bytes(w, b", ")?;
            }
            push_bytes(w, tok)?;
        }
        Ok(())
    }
}
impl_ws_list!(SecWebSocketProtocol, 8, "Transactionally encodes this `Sec-WebSocket-Protocol` value into `out` in canonical `\", \"` form.");
crate::doc_struct! {
    #[doc = "Single parameter (`token [ \"=\" (token | quoted-string) ]`) of an RFC 6455 §9.1 WebSocket extension."]
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct WebSocketExtensionParam<'a> {
        name: &'a [u8] => "Validated parameter name token.";
        value: Option<&'a [u8]> => "Optional parameter value (outer quotes stripped when `quoted` is `true`).";
        quoted: bool => "Whether the wire value was a quoted-string.";
    }
}
#[doc = "Zero-copy iterator over validated parameters of a [`WebSocketExtension`]."]
#[derive(Clone, Debug)]
pub struct WebSocketExtensionParamIter<'a> {
    rest: &'a [u8],
}
impl<'a> Iterator for WebSocketExtensionParamIter<'a> {
    type Item = WebSocketExtensionParam<'a>;
    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        let (s, mut i) = (self.rest, skip_ows(self.rest, 0));
        if i >= s.len() || s[i] != b';' {
            self.rest = b"";
            return None;
        }
        i = skip_ows(s, i + 1);
        let ne = crate::scan_param_token_end_trusted(s, i);
        let name = &s[i..ne];
        i = skip_ows(s, ne);
        if i < s.len() && s[i] == b'=' {
            i = skip_ows(s, i + 1);
            if i < s.len() && s[i] == b'"' {
                return if let Some(end) = scan_quoted_end(s, i + 1) {
                    self.rest = &s[end + 1..];
                    Some(WebSocketExtensionParam { name, value: Some(&s[i + 1..end]), quoted: true })
                } else {
                    self.rest = b"";
                    None
                };
            }
            let ve = crate::scan_param_token_end_trusted(s, i);
            self.rest = &s[ve..];
            Some(WebSocketExtensionParam { name, value: Some(&s[i..ve]), quoted: false })
        } else {
            self.rest = &s[i..];
            Some(WebSocketExtensionParam { name, value: None, quoted: false })
        }
    }
}
impl core::iter::FusedIterator for WebSocketExtensionParamIter<'_> {}
#[doc = "Single parsed RFC 6455 §9.1 WebSocket extension offer (`name *( \";\" param )`)."]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WebSocketExtension<'a> {
    #[doc = "Validated extension token (e.g. `b\"permessage-deflate\"`)."]
    pub name: &'a [u8],
    params_raw: &'a [u8],
}
impl<'a> WebSocketExtension<'a> {
    crate::pub_getters! {
        #[inline(always)] const params(&self) -> WebSocketExtensionParamIter<'a> => WebSocketExtensionParamIter { rest: self.params_raw }, "Returns a zero-copy iterator over this extension's parameters.";
    }
}
#[inline]
fn scan_extension_end(s: &[u8], start: usize) -> Result<(usize, usize, bool), WebSocketError> {
    let ne = scan_tchar_end(s, start);
    ensure!(ne > start, WebSocketError::InvalidExtension);
    let (mut prev_end, mut i) = (ne, skip_ows(s, ne));
    let mut canonical = i == prev_end;
    while i < s.len() && s[i] == b';' {
        let semi = i;
        i = skip_ows(s, semi + 1);
        if i != semi + 2 || s.get(semi + 1) != Some(&b' ') {
            canonical = false;
        }
        let pne = scan_tchar_end(s, i);
        ensure!(pne > i, WebSocketError::InvalidExtension);
        (prev_end, i) = (pne, skip_ows(s, pne));
        if i != prev_end {
            canonical = false;
        }
        if i < s.len() && s[i] == b'=' {
            let eq = i;
            i = skip_ows(s, eq + 1);
            if i != eq + 1 {
                canonical = false;
            }
            ensure!(i < s.len(), WebSocketError::InvalidExtension);
            let ve = if s[i] == b'"' {
                scan_quoted_checked(s, i + 1, is_ctl_byte, WebSocketError::InvalidControlByte, WebSocketError::InvalidExtension)?.1
            } else {
                let ve = scan_tchar_end(s, i);
                ensure!(ve > i, WebSocketError::InvalidExtension);
                ve
            };
            (prev_end, i) = (ve, skip_ows(s, ve));
            if i != prev_end {
                canonical = false;
            }
        }
    }
    Ok((ne, i, canonical))
}
#[doc = "Zero-copy iterator over validated [`WebSocketExtension`] offers in [`SecWebSocketExtensions`]."]
#[derive(Clone, Debug)]
pub struct SecWebSocketExtensionsIter<'a> {
    rest: &'a [u8],
}
impl<'a> Iterator for SecWebSocketExtensionsIter<'a> {
    type Item = WebSocketExtension<'a>;
    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        let (s, i) = ws_next_start(&mut self.rest)?;
        let Some((ne, end)) = scan_extension_end_trusted(s, i) else {
            self.rest = b"";
            return None;
        };
        self.rest = &s[end..];
        Some(WebSocketExtension { name: &s[i..ne], params_raw: &s[ne..end] })
    }
}
impl core::iter::FusedIterator for SecWebSocketExtensionsIter<'_> {}
#[doc = "Parsed zero-copy RFC 6455 §9.1 `Sec-WebSocket-Extensions` offer list."]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SecWebSocketExtensions<'a> {
    raw: &'a [u8],
    canonical: bool,
}
impl<'a> SecWebSocketExtensions<'a> {
    #[doc = "Parses and validates an RFC 6455 §9.1 `Sec-WebSocket-Extensions` header value."]
    pub fn parse(input: &'a [u8]) -> Result<Self, WebSocketError> {
        let (raw, canonical) = parse_ws_list(input, WebSocketError::InvalidExtension, |s, i| {
            let (_, end, ext_canon) = scan_extension_end(s, i)?;
            Ok((end, ext_canon))
        })?;
        Ok(Self { raw, canonical })
    }
    crate::pub_getters! {
        #[inline(always)] const as_bytes(&self) -> &'a [u8] => self.raw, "Returns the validated raw wire slice.";
        #[inline(always)] const iter(&self) -> SecWebSocketExtensionsIter<'a> => SecWebSocketExtensionsIter { rest: self.raw }, "Returns a zero-copy iterator over validated [`WebSocketExtension`] offers.";
        "Returns `true` if an extension with exact token `name` is offered." => contains(&self, name: &[u8]) -> bool = self.iter().any(|e| e.name == name);
    }
    #[inline]
    fn write_to(&self, w: &mut dyn ByteSink) -> Result<(), SinkOverflow> {
        for (idx, ext) in self.iter().enumerate() {
            if idx > 0 {
                push_bytes(w, b", ")?;
            }
            push_bytes(w, ext.name)?;
            for p in ext.params() {
                push_bytes(w, b"; ")?;
                push_bytes(w, p.name)?;
                if let Some(v) = p.value {
                    w.try_push(b'=')?;
                    if p.quoted {
                        w.try_push(b'"')?;
                        push_bytes(w, v)?;
                        w.try_push(b'"')?;
                    } else {
                        push_bytes(w, v)?;
                    }
                }
            }
        }
        Ok(())
    }
}
impl_ws_list!(SecWebSocketExtensions, 16, "Transactionally encodes this `Sec-WebSocket-Extensions` value into `out`.");
/// Maximum payload length for RFC 6455 §5.5 control frames (`Close`, `Ping`, `Pong`).
pub const MAX_CONTROL_PAYLOAD: usize = 125;
/// Maximum RFC 6455 §5.2 wire frame header size in bytes (`2 + 8 + 4`).
pub const MAX_FRAME_HEADER_LEN: usize = 14;
/// Default per-frame payload limit for [`WsFrameConfig`] (16 MiB).
pub const DEFAULT_MAX_FRAME_PAYLOAD: u64 = 16 * 1024 * 1024;
/// Default per-message payload limit for [`WsFrameConfig`] (64 MiB).
pub const DEFAULT_MAX_MESSAGE_PAYLOAD: u64 = 64 * 1024 * 1024;
/// Default maximum number of zero-byte continuation frames permitted per fragmented message (DoS guard).
pub const DEFAULT_MAX_EMPTY_CONTINUATIONS: u32 = 64;
/// Default minimum payload size in bytes before [`WsMessageCompressor::compress_message_or_bypass`] compresses a message.
pub const DEFAULT_MIN_COMPRESS_SIZE: usize = 64;
/// Default maximum decompressed-to-compressed expansion ratio enforced by [`WsMessageDecompressor`] (`0` disables ratio enforcement).
pub const DEFAULT_MAX_COMPRESSION_RATIO: u64 = 100;
/// Default minimum decompressed byte floor before [`WsMessageDecompressor`] enforces compression-ratio limits (64 KiB).
pub const DEFAULT_COMPRESSION_RATIO_FLOOR: u64 = 64 * 1024;
doc_err_enum! {
    /// Error returned by RFC 6455 WebSocket wire framing, masking, or fragmentation validation.
    #[non_exhaustive]
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub enum WsFrameError {
        InvalidOpcode => "Frame used a reserved or unknown RFC 6455 opcode.", "invalid WebSocket opcode";
        InvalidRsvBits => "Frame set reserved RSV bits not permitted by negotiated extensions.", "invalid WebSocket RSV bits";
        FragmentedControlFrame => "Control frame had FIN=0 (RFC 6455 §5.5 forbids fragmented control frames).", "fragmented WebSocket control frame";
        ControlFrameTooLarge => "Control frame payload exceeded 125 bytes (RFC 6455 §5.5).", "WebSocket control frame exceeds 125 bytes";
        NonMinimalLength => "Extended payload length was not minimally encoded (RFC 6455 §5.2).", "non-minimal WebSocket payload length";
        PayloadLengthOverflow => "64-bit payload length had its most significant bit set (RFC 6455 §5.2).", "WebSocket payload length MSB set";
        PayloadTooLarge => "Frame or reassembled message payload exceeded configured limit.", "WebSocket payload exceeds configured limit";
        UnmaskedClientFrame => "Server received an unmasked frame from a client (RFC 6455 §5.1).", "unmasked client WebSocket frame";
        MaskedServerFrame => "Client received a masked frame from a server (RFC 6455 §5.1).", "masked server WebSocket frame";
        UnexpectedContinuation => "Received a Continuation frame without an active fragmented message.", "unexpected WebSocket continuation frame";
        ExpectedContinuation => "Received a new data frame while a fragmented message was still in progress.", "expected WebSocket continuation frame";
        TooManyEmptyContinuations => "Fragmented message exceeded the configured cap on zero-byte continuation frames.", "too many empty WebSocket continuation frames";
        InvalidUtf8 => "Text frame or Close reason payload contained invalid UTF-8.", "invalid UTF-8 in WebSocket payload";
        InvalidClosePayload => "Close frame payload had length 1 or an invalid RFC 6455 §7.4.1 status code.", "invalid WebSocket close payload";
        CompressionFailed => "RFC 7692 `permessage-deflate` compression failed or did not end with sync-flush trailer.", "WebSocket permessage-deflate compression failed";
        DecompressionFailed => "RFC 7692 `permessage-deflate` decompression failed.", "WebSocket permessage-deflate decompression failed";
        ConnectionClosed => "WebSocket connection is closing or closed (RFC 6455 §5.5.1 / §7.1).", "WebSocket connection is closing or closed";
        OutboundQueueFull => "Outbound WebSocket write queue exceeded configured hard byte limit.", "WebSocket outbound queue full";
        BufferTooSmall => "Destination [`ByteSink`] lacked capacity for encoded frame header.", "output buffer too small";
    }
}
crate::impl_from_sink_overflow!(WsFrameError => BufferTooSmall);
/// RFC 6455 §5.2 WebSocket frame opcode.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum Opcode {
    /// Continuation frame (`0x0`).
    Continuation = 0x0,
    /// UTF-8 text data frame (`0x1`).
    Text = 0x1,
    /// Binary data frame (`0x2`).
    Binary = 0x2,
    /// Connection Close control frame (`0x8`).
    Close = 0x8,
    /// Ping control frame (`0x9`).
    Ping = 0x9,
    /// Pong control frame (`0xA`).
    Pong = 0xA,
}
impl Opcode {
    /// Parses a 4-bit opcode nibble (`0..=15`), rejecting reserved opcodes.
    #[inline]
    pub const fn from_u8(byte: u8) -> Result<Self, WsFrameError> {
        match byte & 0x0F {
            0x0 => Ok(Self::Continuation),
            0x1 => Ok(Self::Text),
            0x2 => Ok(Self::Binary),
            0x8 => Ok(Self::Close),
            0x9 => Ok(Self::Ping),
            0xA => Ok(Self::Pong),
            _ => Err(WsFrameError::InvalidOpcode),
        }
    }
    crate::pub_getters! {
        #[inline(always)] const as_u8(self) -> u8 => self as u8, "Returns the 4-bit wire opcode value.";
        #[inline(always)] const is_control(self) -> bool => (self as u8 & 0x08) != 0, "Returns `true` if this opcode is a control frame (`Close`, `Ping`, or `Pong`).";
        #[inline(always)] const is_data(self) -> bool => (self as u8 & 0x08) == 0, "Returns `true` if this opcode is a data frame (`Continuation`, `Text`, or `Binary`).";
    }
}
crate::doc_enum! {
    /// Endpoint role governing RFC 6455 §5.1 frame masking enforcement.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub enum WsRole {
        Server => "Server endpoint: incoming frames from clients MUST be masked.";
        Client => "Client endpoint: incoming frames from servers MUST NOT be masked.";
    }
}
crate::doc_struct! {
    /// Configuration for [`WsFrameDecoder`].
    #[non_exhaustive]
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub struct WsFrameConfig {
        role: WsRole => "Local endpoint role (determines required MASK bit on incoming frames).";
        allow_rsv1: bool => "Whether RFC 7692 `permessage-deflate` (RSV1 on initial data frames) was negotiated.";
        permessage_deflate: Option<PerMessageDeflateConfig> => "Negotiated RFC 7692 `permessage-deflate` configuration (preserving client/server `window_bits` and context-takeover flags).";
        enforce_close_handshake: bool => "Whether [`WsFrameDecoder`] strictly enforces RFC 6455 §5.5.1 / §7.1 post-Close frame rejection.";
        max_frame_payload: u64 => "Maximum allowed payload size of a single frame in bytes.";
        max_message_payload: u64 => "Maximum allowed cumulative payload size of a fragmented message in bytes.";
        max_empty_continuations: u32 => "Maximum allowed zero-byte continuation frames per fragmented message (default `64`).";
    }
}
impl WsFrameConfig {
    crate::pub_getters! {
        "Creates a strict configuration for `role` with RFC 7692 RSV1 disabled and default limits." =>
            const fn new(role: WsRole) -> Self = Self {
                role, allow_rsv1: false, permessage_deflate: None, enforce_close_handshake: false, max_frame_payload: DEFAULT_MAX_FRAME_PAYLOAD,
                max_message_payload: DEFAULT_MAX_MESSAGE_PAYLOAD, max_empty_continuations: DEFAULT_MAX_EMPTY_CONTINUATIONS,
            };
        #[inline(always)] const permessage_deflate(&self) -> Option<PerMessageDeflateConfig> => self.permessage_deflate,
            "Returns the negotiated [`PerMessageDeflateConfig`], if configured via [`Self::with_permessage_deflate`].";
        #[inline(always)] const effective_server_window_bits(&self) -> u8 => match self.permessage_deflate {
            Some(cfg) => cfg.effective_server_window_bits(),
            None => MAX_WINDOW_BITS,
        }, "Returns the effective server LZ77 window bits (`8..=15`, defaulting to `15`).";
        #[inline(always)] const effective_client_window_bits(&self) -> u8 => match self.permessage_deflate {
            Some(cfg) => cfg.effective_client_window_bits(),
            None => MAX_WINDOW_BITS,
        }, "Returns the effective client LZ77 window bits (`8..=15`, defaulting to `15`).";
    }
    /// Enables RFC 7692 `permessage-deflate` RSV1 handling and preserves the negotiated [`PerMessageDeflateConfig`] (including client and server `window_bits`).
    #[inline(always)]
    pub const fn with_permessage_deflate(mut self, config: PerMessageDeflateConfig) -> Self {
        self.allow_rsv1 = true;
        self.permessage_deflate = Some(config);
        self
    }
    crate::const_setters! {
        /// Enables or disables RFC 7692 `permessage-deflate` RSV1 bit negotiation on initial data frames.
        with_allow_rsv1(allow: bool) => allow_rsv1 = allow,
        /// Enables or disables strict RFC 6455 §5.5.1 / §7.1 Close-handshake enforcement in [`WsFrameDecoder`].
        with_enforce_close_handshake(enforce: bool) => enforce_close_handshake = enforce,
        /// Sets the maximum single-frame payload size in bytes.
        with_max_frame_payload(limit: u64) => max_frame_payload = limit,
        /// Sets the maximum cumulative message payload size in bytes.
        with_max_message_payload(limit: u64) => max_message_payload = limit,
        /// Sets the maximum number of zero-byte continuation frames permitted per fragmented message.
        with_max_empty_continuations(limit: u32) => max_empty_continuations = limit,
    }
}
crate::doc_struct! {
    /// Decoded RFC 6455 §5.2 WebSocket wire frame header.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub struct FrameHeader {
        fin: bool => "Final fragment flag (`FIN`).";
        rsv1: bool => "Reserved bit 1 (`RSV1`; set on initial data frame when `permessage-deflate` is active).";
        rsv2: bool => "Reserved bit 2 (`RSV2`; must be `false`).";
        rsv3: bool => "Reserved bit 3 (`RSV3`; must be `false`).";
        opcode: Opcode => "Frame opcode.";
        mask: Option<[u8; 4]> => "Optional 4-byte masking key (`Some` iff wire `MASK` bit is `1`).";
        payload_len: u64 => "Decoded payload length in bytes (`<= 2^63 - 1`).";
    }
}
crate::doc_enum! {
    /// Incremental result of [`FrameHeader::decode`] or [`WsFrameDecoder::decode_header`].
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum FrameHeaderStatus {
        "Complete validated frame header and total header bytes consumed (`2..=14`)." => Complete(FrameHeader, usize);
        "More bytes are needed; value is the minimum additional bytes required beyond `input.len()`." => Partial(usize);
    }
}
impl FrameHeader {
    crate::pub_getters! {
        "Constructs a new unmasked, uncompressed final frame header with `RSV1..3 = false`." =>
            const fn new(fin: bool, opcode: Opcode, payload_len: u64) -> Self = Self { fin, rsv1: false, rsv2: false, rsv3: false, opcode, mask: None, payload_len };
        #[inline] const encoded_len(&self) -> usize =>
            2 + if self.payload_len <= 125 { 0 } else if self.payload_len <= u16::MAX as u64 { 2 } else { 8 } + if self.mask.is_some() { 4 } else { 0 },
            "Returns the exact encoded wire length of this header (`2..=14` bytes).";
    }
    crate::const_setters! {
        /// Sets the `RSV1` bit (for RFC 7692 `permessage-deflate` initial data frames).
        with_rsv1(rsv1: bool) => rsv1 = rsv1,
        /// Sets or clears the 4-byte masking key.
        with_mask(mask: Option<[u8; 4]>) => mask = mask,
    }
    #[inline]
    fn encode_to_buf(&self) -> Result<([u8; MAX_FRAME_HEADER_LEN], usize), WsFrameError> {
        ensure!(!self.rsv2 && !self.rsv3, WsFrameError::InvalidRsvBits);
        ensure!((self.payload_len >> 63) == 0, WsFrameError::PayloadLengthOverflow);
        if self.opcode.is_control() {
            ensure!(self.fin, WsFrameError::FragmentedControlFrame);
            ensure!(self.payload_len <= MAX_CONTROL_PAYLOAD as u64, WsFrameError::ControlFrameTooLarge);
            ensure!(!self.rsv1, WsFrameError::InvalidRsvBits);
        } else if self.opcode == Opcode::Continuation {
            ensure!(!self.rsv1, WsFrameError::InvalidRsvBits);
        }
        let mut buf = [0u8; MAX_FRAME_HEADER_LEN];
        buf[0] = (u8::from(self.fin) << 7) | (u8::from(self.rsv1) << 6) | self.opcode.as_u8();
        let mask_bit = u8::from(self.mask.is_some()) << 7;
        let mut pos = if self.payload_len <= 125 {
            buf[1] = mask_bit | (self.payload_len as u8);
            2
        } else if self.payload_len <= u16::MAX as u64 {
            buf[1] = mask_bit | 126;
            buf[2..4].copy_from_slice(&(self.payload_len as u16).to_be_bytes());
            4
        } else {
            buf[1] = mask_bit | 127;
            buf[2..10].copy_from_slice(&self.payload_len.to_be_bytes());
            10
        };
        if let Some(m) = self.mask {
            buf[pos..pos + 4].copy_from_slice(&m);
            pos += 4;
        }
        Ok((buf, pos))
    }
    /// Validates RFC 6455 header invariants and encodes this header minimally into `out`.
    #[inline]
    pub fn encode<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, WsFrameError> {
        let (buf, pos) = self.encode_to_buf()?;
        out.try_extend_from_slice(&buf[..pos])?;
        Ok(pos)
    }
    /// Incrementally decodes and validates an RFC 6455 frame header from `input` (`allow_rsv1` permits RFC 7692 `RSV1` on initial data frames).
    #[inline]
    pub fn decode(input: &[u8], allow_rsv1: bool) -> Result<FrameHeaderStatus, WsFrameError> {
        crate::ret_if!(input.len() < 2, Ok(FrameHeaderStatus::Partial(2 - input.len())));
        let (b0, b1) = (input[0], input[1]);
        let (fin, rsv1, rsv2, rsv3) = ((b0 & 0x80) != 0, (b0 & 0x40) != 0, (b0 & 0x20) != 0, (b0 & 0x10) != 0);
        let opcode = Opcode::from_u8(b0)?;
        ensure!(!rsv2 && !rsv3 && (!rsv1 || (allow_rsv1 && !opcode.is_control() && opcode != Opcode::Continuation)), WsFrameError::InvalidRsvBits);
        let (masked, len7) = ((b1 & 0x80) != 0, b1 & 0x7F);
        if opcode.is_control() {
            ensure!(fin, WsFrameError::FragmentedControlFrame);
            ensure!(len7 <= MAX_CONTROL_PAYLOAD as u8, WsFrameError::ControlFrameTooLarge);
        }
        let ext_len: usize = match len7 {
            126 => 2,
            127 => 8,
            _ => 0,
        };
        let hdr_len = 2 + ext_len + if masked { 4 } else { 0 };
        crate::ret_if!(input.len() < hdr_len, Ok(FrameHeaderStatus::Partial(hdr_len - input.len())));
        let payload_len = match len7 {
            126 => {
                let n = u16::from_be_bytes([input[2], input[3]]);
                ensure!(n >= 126, WsFrameError::NonMinimalLength);
                u64::from(n)
            }
            127 => {
                let n = u64::from_be_bytes([input[2], input[3], input[4], input[5], input[6], input[7], input[8], input[9]]);
                ensure!((n >> 63) == 0, WsFrameError::PayloadLengthOverflow);
                ensure!(n > u16::MAX as u64, WsFrameError::NonMinimalLength);
                n
            }
            _ => u64::from(len7),
        };
        let mask = masked.then(|| [input[2 + ext_len], input[3 + ext_len], input[4 + ext_len], input[5 + ext_len]]);
        Ok(FrameHeaderStatus::Complete(Self { fin, rsv1, rsv2, rsv3, opcode, mask, payload_len }, hdr_len))
    }
}
/// Applies RFC 6455 §5.3 XOR masking in place using an O(n/8) 64-bit SWAR loop (`#![forbid(unsafe_code)]`).
#[inline]
pub fn apply_mask(mask: [u8; 4], payload: &mut [u8]) {
    let mask64 = u64::from_ne_bytes([mask[0], mask[1], mask[2], mask[3], mask[0], mask[1], mask[2], mask[3]]);
    let (chunks, tail) = payload.as_chunks_mut::<8>();
    for chunk in chunks {
        *chunk = (u64::from_ne_bytes(*chunk) ^ mask64).to_ne_bytes();
    }
    for (i, byte) in tail.iter_mut().enumerate() {
        *byte ^= mask[i & 3];
    }
}
/// Applies RFC 6455 §5.3 XOR masking in place starting at byte `offset` within the frame payload.
#[inline]
pub fn apply_mask_offset(mask: [u8; 4], offset: usize, payload: &mut [u8]) {
    let rot = offset & 3;
    apply_mask([mask[rot], mask[(rot + 1) & 3], mask[(rot + 2) & 3], mask[(rot + 3) & 3]], payload);
}
crate::pub_getters! {
    "Returns `true` if `code` is a valid RFC 6455 §7.4.1 / IANA WebSocket close status code on the wire." =>
        const fn is_valid_close_code(code: u16) -> bool = matches!(code, 1000..=1003 | 1007..=1014 | 3000..=4999);
}
/// Parses and validates an RFC 6455 §5.5.1 `Close` frame payload (`0` bytes or `2..=125` bytes), returning `Ok(None)` or `Ok(Some((code, reason)))`.
#[inline]
pub fn parse_close_payload(payload: &[u8]) -> Result<Option<(u16, &str)>, WsFrameError> {
    crate::ret_if!(payload.is_empty(), Ok(None));
    ensure!(payload.len() <= MAX_CONTROL_PAYLOAD, WsFrameError::ControlFrameTooLarge);
    ensure!(payload.len() >= 2, WsFrameError::InvalidClosePayload);
    let code = u16::from_be_bytes([payload[0], payload[1]]);
    ensure!(is_valid_close_code(code), WsFrameError::InvalidClosePayload);
    Ok(Some((code, core::str::from_utf8(&payload[2..]).map_err(|_| WsFrameError::InvalidUtf8)?)))
}
/// Validates and transactionally encodes an RFC 6455 §5.5.1 `Close` frame payload (`2..=125` bytes) into `out`.
#[inline]
pub fn encode_close_payload<S: ByteSink + ?Sized>(code: u16, reason: &str, out: &mut S) -> Result<usize, WsFrameError> {
    ensure!(is_valid_close_code(code), WsFrameError::InvalidClosePayload);
    let total = 2usize.checked_add(reason.len()).ok_or(WsFrameError::ControlFrameTooLarge)?;
    ensure!(total <= MAX_CONTROL_PAYLOAD, WsFrameError::ControlFrameTooLarge);
    write_atomic(out, |s| {
        s.try_extend_from_slice(&code.to_be_bytes())?;
        s.try_extend_from_slice(reason.as_bytes())
    })?;
    Ok(total)
}
/// O(1)-state incremental RFC 3629 UTF-8 validator (`no_std`, `#![forbid(unsafe_code)]`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Utf8Validator {
    pending: [u8; 4],
    pending_len: u8,
}
impl Utf8Validator {
    crate::pub_getters! {
        #[inline(always)] "Creates a fresh incremental UTF-8 validator." => const fn new() -> Self = Self { pending: [0; 4], pending_len: 0 };
        #[inline(always)] const is_complete(&self) -> bool => self.pending_len == 0, "Returns `true` if no incomplete multi-byte UTF-8 sequence is buffered.";
        #[inline(always)] const finish(&self) -> Result<(), WsFrameError> => if self.pending_len == 0 { Ok(()) } else { Err(WsFrameError::InvalidUtf8) },
            "Finalizes UTF-8 validation at the end of a message, rejecting trailing truncated code points.";
    }
    /// Resets the validator state for reuse.
    #[inline(always)]
    pub const fn reset(&mut self) {
        self.pending_len = 0;
    }
    /// Validates the next chunk of bytes incrementally, rejecting invalid UTF-8 fail-fast.
    #[inline]
    pub fn push(&mut self, mut chunk: &[u8]) -> Result<(), WsFrameError> {
        crate::ret_if!(chunk.is_empty(), Ok(()));
        if self.pending_len > 0 {
            let pl = self.pending_len as usize;
            let need = match self.pending[0] {
                0xC2..=0xDF => 2usize,
                0xE0..=0xEF => 3,
                0xF0..=0xF4 => 4,
                _ => return Err(WsFrameError::InvalidUtf8),
            };
            let take = need.saturating_sub(pl).min(chunk.len());
            self.pending[pl..pl + take].copy_from_slice(&chunk[..take]);
            let new_len = pl + take;
            match core::str::from_utf8(&self.pending[..new_len]) {
                Ok(_) => {
                    (self.pending_len, chunk) = (0, &chunk[take..]);
                    crate::ret_if!(chunk.is_empty(), Ok(()));
                }
                Err(e) if e.error_len().is_some() => return Err(WsFrameError::InvalidUtf8),
                Err(_) => {
                    self.pending_len = new_len as u8;
                    return Ok(());
                }
            }
        }
        match core::str::from_utf8(chunk) {
            Ok(_) => Ok(()),
            Err(e) => {
                ensure!(e.error_len().is_none(), WsFrameError::InvalidUtf8);
                let rem = &chunk[e.valid_up_to()..];
                ensure!(rem.len() <= 3, WsFrameError::InvalidUtf8);
                self.pending[..rem.len()].copy_from_slice(rem);
                self.pending_len = rem.len() as u8;
                Ok(())
            }
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ActiveMessage {
    None,
    Text { compressed: bool },
    Binary { compressed: bool },
}
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct CloseState {
    code_bytes: [u8; 2],
    seen: u8,
    utf8: Utf8Validator,
}
impl CloseState {
    #[inline(always)]
    fn reset(&mut self) {
        self.seen = 0;
        self.utf8.reset();
    }
    #[inline]
    fn push(&mut self, mut chunk: &[u8]) -> Result<(), WsFrameError> {
        if self.seen < 2 && !chunk.is_empty() {
            let (s, take) = (self.seen as usize, ((2 - self.seen) as usize).min(chunk.len()));
            self.code_bytes[s..s + take].copy_from_slice(&chunk[..take]);
            (self.seen, chunk) = (self.seen + take as u8, &chunk[take..]);
            if self.seen == 2 {
                ensure!(is_valid_close_code(u16::from_be_bytes(self.code_bytes)), WsFrameError::InvalidClosePayload);
            }
        }
        self.utf8.push(chunk)
    }
    #[inline]
    fn finish(&mut self) -> Result<Option<u16>, WsFrameError> {
        ensure!(self.seen != 1, WsFrameError::InvalidClosePayload);
        self.utf8.finish()?;
        let code = (self.seen == 2).then(|| u16::from_be_bytes(self.code_bytes));
        self.reset();
        Ok(code)
    }
}
crate::doc_enum! {
    /// Connection-level RFC 6455 §5.5.1 / §7.1 WebSocket Close-handshake lifecycle state.
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
    pub enum WsCloseState {
        "Connection is open; neither endpoint has initiated a Close handshake." => #[default] Open;
        "Local endpoint sent a Close frame and is awaiting the peer's Echo-Close." => CloseSent;
        "Peer sent a Close frame; local endpoint must echo a Close frame to complete the handshake." => CloseReceived;
        "Both endpoints have exchanged Close frames; no further frames may be sent or accepted." => Closed;
    }
}
crate::doc_struct! {
    /// Validated outcome produced by [`WsCloseHandshake::on_recv_close`].
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub struct WsCloseEvent<'a> {
        code: Option<u16> => "Optional validated RFC 6455 §7.4.1 Close status code sent by the peer.";
        reason: &'a str => "Validated UTF-8 Close reason string (empty when omitted).";
        state: WsCloseState => "Resulting connection [`WsCloseState`] after processing the peer's Close frame.";
        should_echo: bool => "`true` when the local endpoint must reply with an Echo-Close frame (`state == WsCloseState::CloseReceived`).";
    }
}
/// Zero-allocation, `Copy` RFC 6455 §5.5.1 / §7.1 WebSocket Close-handshake state machine.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct WsCloseHandshake {
    state: WsCloseState,
    local_code: Option<u16>,
    peer_code: Option<u16>,
}
impl WsCloseHandshake {
    crate::pub_getters! {
        #[inline(always)] "Creates a new [`WsCloseHandshake`] in [`WsCloseState::Open`]." => const fn new() -> Self = Self { state: WsCloseState::Open, local_code: None, peer_code: None };
        #[inline(always)] const state(&self) -> WsCloseState => self.state, "Returns the current [`WsCloseState`].";
        #[inline(always)] const local_close_code(&self) -> Option<u16> => self.local_code, "Returns the Close status code sent by the local endpoint, if any.";
        #[inline(always)] const peer_close_code(&self) -> Option<u16> => self.peer_code, "Returns the Close status code received from the peer, if any.";
        #[inline(always)] const is_open(&self) -> bool => matches!(self.state, WsCloseState::Open), "Returns `true` if the connection is in [`WsCloseState::Open`].";
        #[inline(always)] const is_closed(&self) -> bool => matches!(self.state, WsCloseState::Closed), "Returns `true` if both endpoints have completed the Close handshake.";
        #[inline(always)] const has_sent_close(&self) -> bool => matches!(self.state, WsCloseState::CloseSent | WsCloseState::Closed), "Returns `true` if the local endpoint has already sent a Close frame.";
        #[inline(always)] const has_received_close(&self) -> bool => matches!(self.state, WsCloseState::CloseReceived | WsCloseState::Closed), "Returns `true` if a valid peer Close frame has been received.";
        #[inline(always)] const needs_echo_close(&self) -> bool => matches!(self.state, WsCloseState::CloseReceived), "Returns `true` when the local endpoint still owes an Echo-Close reply.";
    }
    /// Resets this Close-handshake state machine back to [`WsCloseState::Open`].
    #[inline(always)]
    pub const fn reset(&mut self) {
        (self.state, self.local_code, self.peer_code) = (WsCloseState::Open, None, None);
    }
    #[inline]
    fn validate_outbound_close(code: Option<u16>, reason: &str) -> Result<usize, WsFrameError> {
        match code {
            None => {
                ensure!(reason.is_empty(), WsFrameError::InvalidClosePayload);
                Ok(0)
            }
            Some(c) => {
                ensure!(is_valid_close_code(c), WsFrameError::InvalidClosePayload);
                let total = 2usize.checked_add(reason.len()).ok_or(WsFrameError::ControlFrameTooLarge)?;
                ensure!(total <= MAX_CONTROL_PAYLOAD, WsFrameError::ControlFrameTooLarge);
                Ok(total)
            }
        }
    }
    /// Validates and records an outbound Close frame (`Open -> CloseSent`, `CloseReceived -> Closed`).
    #[inline]
    pub fn on_send_close(&mut self, code: Option<u16>, reason: &str) -> Result<WsCloseState, WsFrameError> {
        ensure!(!self.has_sent_close(), WsFrameError::ConnectionClosed);
        let _ = Self::validate_outbound_close(code, reason)?;
        self.local_code = code;
        self.state = match self.state {
            WsCloseState::Open => WsCloseState::CloseSent,
            WsCloseState::CloseReceived => WsCloseState::Closed,
            WsCloseState::CloseSent | WsCloseState::Closed => return Err(WsFrameError::ConnectionClosed),
        };
        Ok(self.state)
    }
    #[inline]
    fn record_peer_close_code(&mut self, code: Option<u16>, strict: bool) -> Result<WsCloseState, WsFrameError> {
        if self.has_received_close() {
            return if strict { Err(WsFrameError::ConnectionClosed) } else { Ok(self.state) };
        }
        self.peer_code = code;
        self.state = match self.state {
            WsCloseState::Open => WsCloseState::CloseReceived,
            WsCloseState::CloseSent => WsCloseState::Closed,
            WsCloseState::CloseReceived | WsCloseState::Closed => self.state,
        };
        Ok(self.state)
    }
    /// Validates a received RFC 6455 Close frame payload and transitions the state machine (`Open -> CloseReceived`, `CloseSent -> Closed`).
    #[inline]
    pub fn on_recv_close<'a>(&mut self, payload: &'a [u8]) -> Result<WsCloseEvent<'a>, WsFrameError> {
        ensure!(!self.has_received_close(), WsFrameError::ConnectionClosed);
        let parsed = parse_close_payload(payload)?;
        let (code, reason) = match parsed {
            Some((c, r)) => (Some(c), r),
            None => (None, ""),
        };
        let state = self.record_peer_close_code(code, true)?;
        Ok(WsCloseEvent { code, reason, state, should_echo: matches!(state, WsCloseState::CloseReceived) })
    }
    /// Checks whether an incoming frame with `opcode` is permitted in the current Close-handshake state (rejects post-Close data frames and duplicate Close frames).
    #[inline]
    pub const fn check_recv_frame(&self, opcode: Opcode) -> Result<(), WsFrameError> {
        match self.state {
            WsCloseState::Open | WsCloseState::CloseSent => Ok(()),
            WsCloseState::CloseReceived => {
                if opcode.is_data() || matches!(opcode, Opcode::Close) {
                    Err(WsFrameError::ConnectionClosed)
                } else {
                    Ok(())
                }
            }
            WsCloseState::Closed => Err(WsFrameError::ConnectionClosed),
        }
    }
    /// Checks whether an outbound frame with `opcode` is permitted in the current Close-handshake state (RFC 6455 §5.5.1 forbids sending data frames after Close).
    #[inline]
    pub const fn check_send_frame(&self, opcode: Opcode) -> Result<(), WsFrameError> {
        match self.state {
            WsCloseState::Open => Ok(()),
            WsCloseState::CloseReceived => {
                if matches!(opcode, Opcode::Close) {
                    Ok(())
                } else {
                    Err(WsFrameError::ConnectionClosed)
                }
            }
            WsCloseState::CloseSent | WsCloseState::Closed => Err(WsFrameError::ConnectionClosed),
        }
    }
    /// Validates role masking, status code, and reason, atomically encodes a complete Close wire frame into `out`, and advances state (`Open -> CloseSent`, `CloseReceived -> Closed`).
    pub fn encode_close_frame<S: ByteSink + ?Sized>(&mut self, role: WsRole, mask: Option<[u8; 4]>, code: Option<u16>, reason: &str, out: &mut S) -> Result<usize, WsFrameError> {
        ensure!(!self.has_sent_close(), WsFrameError::ConnectionClosed);
        match role {
            WsRole::Client => ensure!(mask.is_some(), WsFrameError::UnmaskedClientFrame),
            WsRole::Server => ensure!(mask.is_none(), WsFrameError::MaskedServerFrame),
        }
        let payload_len = Self::validate_outbound_close(code, reason)?;
        let hdr = FrameHeader::new(true, Opcode::Close, payload_len as u64).with_mask(mask);
        let (hdr_buf, hdr_len) = hdr.encode_to_buf()?;
        let mut payload_buf = [0u8; MAX_CONTROL_PAYLOAD];
        if let Some(c) = code {
            payload_buf[..2].copy_from_slice(&c.to_be_bytes());
            payload_buf[2..payload_len].copy_from_slice(reason.as_bytes());
        }
        if let Some(m) = mask {
            apply_mask(m, &mut payload_buf[..payload_len]);
        }
        let written = write_atomic(out, |s| {
            s.try_extend_from_slice(&hdr_buf[..hdr_len])?;
            s.try_extend_from_slice(&payload_buf[..payload_len])
        })?;
        self.local_code = code;
        self.state = match self.state {
            WsCloseState::Open => WsCloseState::CloseSent,
            WsCloseState::CloseReceived => WsCloseState::Closed,
            WsCloseState::CloseSent | WsCloseState::Closed => WsCloseState::Closed,
        };
        Ok(written)
    }
    /// Encodes a clean RFC 6455 §5.5.1 Echo-Close frame (echoing `peer_close_code()` if present) and transitions `CloseReceived -> Closed`.
    #[inline]
    pub fn encode_echo_close<S: ByteSink + ?Sized>(&mut self, role: WsRole, mask: Option<[u8; 4]>, out: &mut S) -> Result<usize, WsFrameError> {
        ensure!(matches!(self.state, WsCloseState::CloseReceived), WsFrameError::ConnectionClosed);
        self.encode_close_frame(role, mask, self.peer_code, "", out)
    }
}
/// Zero-copy, O(1)-memory RFC 6455 streaming WebSocket frame & fragmentation decoder.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WsFrameDecoder {
    config: WsFrameConfig,
    active: ActiveMessage,
    message_bytes: u64,
    empty_continuations: u32,
    text_utf8: Utf8Validator,
    close_state: CloseState,
    close_handshake: WsCloseHandshake,
    close_frame_pending: bool,
}
impl WsFrameDecoder {
    crate::pub_getters! {
        "Creates a new [`WsFrameDecoder`] from `config`." =>
            const fn new(config: WsFrameConfig) -> Self = Self {
                config, active: ActiveMessage::None, message_bytes: 0, empty_continuations: 0, text_utf8: Utf8Validator::new(),
                close_state: CloseState { code_bytes: [0; 2], seen: 0, utf8: Utf8Validator::new() },
                close_handshake: WsCloseHandshake::new(),
                close_frame_pending: false,
            };
        #[inline(always)] const config(&self) -> &WsFrameConfig => &self.config, "Returns the active [`WsFrameConfig`].";
        #[inline(always)] const close_state(&self) -> WsCloseState => self.close_handshake.state(), "Returns the current RFC 6455 connection [`WsCloseState`].";
        #[inline(always)] const close_handshake(&self) -> &WsCloseHandshake => &self.close_handshake, "Returns a shared reference to the connection [`WsCloseHandshake`] state machine.";
        #[inline(always)] const is_fragmented(&self) -> bool => !matches!(self.active, ActiveMessage::None), "Returns `true` if a fragmented data message is currently in progress.";
        #[inline(always)] const is_message_compressed(&self) -> bool => matches!(self.active, ActiveMessage::Text { compressed: true } | ActiveMessage::Binary { compressed: true }),
            "Returns `true` if the active fragmented message has RFC 7692 `RSV1` (`permessage-deflate`) set.";
        #[inline(always)] const active_opcode(&self) -> Option<Opcode> => match self.active {
            ActiveMessage::None => None,
            ActiveMessage::Text { .. } => Some(Opcode::Text),
            ActiveMessage::Binary { .. } => Some(Opcode::Binary),
        }, "Returns the opcode of the active fragmented data message, if any.";
        #[inline(always)] const message_bytes(&self) -> u64 => self.message_bytes, "Returns the cumulative payload bytes accepted for the current data message.";
    }
    /// Records an outbound Close frame in the decoder's connection Close-handshake state machine (`Open -> CloseSent`, `CloseReceived -> Closed`).
    #[inline]
    pub fn mark_close_sent(&mut self, code: Option<u16>, reason: &str) -> Result<WsCloseState, WsFrameError> {
        self.close_handshake.on_send_close(code, reason)
    }
    /// Encodes a clean Echo-Close wire frame for this decoder's [`WsRole`] and transitions `CloseReceived -> Closed`.
    #[inline]
    pub fn encode_echo_close<S: ByteSink + ?Sized>(&mut self, mask: Option<[u8; 4]>, out: &mut S) -> Result<usize, WsFrameError> {
        self.close_handshake.encode_echo_close(self.config.role, mask, out)
    }
    #[inline(always)]
    fn clear_message(&mut self) {
        (self.active, self.message_bytes, self.empty_continuations) = (ActiveMessage::None, 0, 0);
        self.text_utf8.reset();
    }
    /// Resets fragmentation, UTF-8 validation, and Close-handshake state while preserving configuration.
    #[inline]
    pub fn reset(&mut self) {
        self.clear_message();
        self.close_state.reset();
        self.close_handshake.reset();
        self.close_frame_pending = false;
    }
    /// Incrementally decodes and validates the next wire frame header, updating fragmentation and Close-handshake state.
    #[inline]
    pub fn decode_header(&mut self, input: &[u8]) -> Result<FrameHeaderStatus, WsFrameError> {
        let (hdr, consumed) = match FrameHeader::decode(input, self.config.allow_rsv1)? {
            FrameHeaderStatus::Partial(need) => return Ok(FrameHeaderStatus::Partial(need)),
            FrameHeaderStatus::Complete(hdr, consumed) => (hdr, consumed),
        };
        if self.config.enforce_close_handshake {
            self.close_handshake.check_recv_frame(hdr.opcode)?;
        }
        match self.config.role {
            WsRole::Server => ensure!(hdr.mask.is_some(), WsFrameError::UnmaskedClientFrame),
            WsRole::Client => ensure!(hdr.mask.is_none(), WsFrameError::MaskedServerFrame),
        }
        ensure!(hdr.payload_len <= self.config.max_frame_payload, WsFrameError::PayloadTooLarge);
        if hdr.opcode.is_control() {
            if hdr.opcode == Opcode::Close {
                ensure!(hdr.payload_len != 1, WsFrameError::InvalidClosePayload);
                self.close_state.reset();
                if hdr.payload_len == 0 {
                    self.close_frame_pending = false;
                    let _ = self.close_handshake.record_peer_close_code(None, self.config.enforce_close_handshake)?;
                } else {
                    self.close_frame_pending = true;
                }
            }
            return Ok(FrameHeaderStatus::Complete(hdr, consumed));
        }
        match (self.active, hdr.opcode) {
            (ActiveMessage::None, Opcode::Continuation) => return Err(WsFrameError::UnexpectedContinuation),
            (ActiveMessage::Text { .. } | ActiveMessage::Binary { .. }, Opcode::Text | Opcode::Binary) => return Err(WsFrameError::ExpectedContinuation),
            (ActiveMessage::None, Opcode::Text | Opcode::Binary) => {
                ensure!(hdr.payload_len <= self.config.max_message_payload, WsFrameError::PayloadTooLarge);
                (self.message_bytes, self.empty_continuations) = (hdr.payload_len, 0);
                self.active = if hdr.opcode == Opcode::Text {
                    self.text_utf8.reset();
                    ActiveMessage::Text { compressed: hdr.rsv1 }
                } else {
                    ActiveMessage::Binary { compressed: hdr.rsv1 }
                };
            }
            (ActiveMessage::Text { .. } | ActiveMessage::Binary { .. }, Opcode::Continuation) => {
                if hdr.payload_len == 0 && !hdr.fin {
                    ensure!(self.empty_continuations < self.config.max_empty_continuations, WsFrameError::TooManyEmptyContinuations);
                    self.empty_continuations += 1;
                } else {
                    let next_total = self.message_bytes.checked_add(hdr.payload_len).ok_or(WsFrameError::PayloadTooLarge)?;
                    ensure!(next_total <= self.config.max_message_payload, WsFrameError::PayloadTooLarge);
                    self.message_bytes = next_total;
                }
            }
            (_, Opcode::Close | Opcode::Ping | Opcode::Pong) => {}
        }
        if hdr.fin && hdr.payload_len == 0 {
            let utf8_res = if matches!(self.active, ActiveMessage::Text { compressed: false }) { self.text_utf8.finish() } else { Ok(()) };
            self.clear_message();
            utf8_res?;
        }
        Ok(FrameHeaderStatus::Complete(hdr, consumed))
    }
    /// Incrementally validates an unmasked payload slice for `header` (`is_final_chunk = true` on the last slice of this frame).
    #[inline]
    pub fn validate_payload_chunk(&mut self, header: &FrameHeader, chunk: &[u8], is_final_chunk: bool) -> Result<(), WsFrameError> {
        if header.opcode == Opcode::Close {
            self.close_state.push(chunk)?;
            if is_final_chunk {
                let code = self.close_state.finish()?;
                if self.close_frame_pending {
                    self.close_frame_pending = false;
                    let _ = self.close_handshake.record_peer_close_code(code, self.config.enforce_close_handshake)?;
                }
            }
            return Ok(());
        }
        crate::ret_if!(header.opcode.is_control(), Ok(()));
        if matches!(self.active, ActiveMessage::Text { compressed: false }) {
            if let Err(e) = self.text_utf8.push(chunk) {
                self.clear_message();
                return Err(e);
            }
            if header.fin && is_final_chunk {
                let utf8_res = self.text_utf8.finish();
                self.clear_message();
                return utf8_res;
            }
        }
        if header.fin && is_final_chunk {
            self.clear_message();
        }
        Ok(())
    }
}
/// RFC 7692 §7 `permessage-deflate` WebSocket extension token.
pub const PERMESSAGE_DEFLATE: &[u8] = b"permessage-deflate";
/// RFC 7692 §7.2.1 / §7.2.2 four-byte RFC 1951 SYNC_FLUSH trailer stripped on send and appended on receive.
pub const DEFLATE_TRAILER: [u8; 4] = [0x00, 0x00, 0xFF, 0xFF];
/// Minimum LZ77 sliding-window exponent permitted by RFC 7692 §7.1.2 (`2^8 = 256` bytes).
pub const MIN_WINDOW_BITS: u8 = 8;
/// Maximum LZ77 sliding-window exponent permitted by RFC 7692 §7.1.2 (`2^15 = 32768` bytes).
pub const MAX_WINDOW_BITS: u8 = 15;
doc_err_enum! {
    /// Error returned when parsing, validating, negotiating, or encoding RFC 7692 `permessage-deflate` parameters.
    #[non_exhaustive]
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub enum PerMessageDeflateError {
        NotPerMessageDeflate => "Extension token was not `permessage-deflate`.", "extension is not permessage-deflate";
        UnknownParameter => "Extension contained an unrecognized RFC 7692 parameter.", "unknown permessage-deflate parameter";
        DuplicateParameter => "Extension repeated an RFC 7692 parameter.", "duplicate permessage-deflate parameter";
        UnexpectedParameterValue => "`server_no_context_takeover` or `client_no_context_takeover` carried a value.", "unexpected permessage-deflate parameter value";
        MissingParameterValue => "`server_max_window_bits` (or `client_max_window_bits` in a server response) omitted its required value.", "missing permessage-deflate parameter value";
        InvalidWindowBits => "Window bits parameter was not an unpadded decimal integer in `8..=15`.", "invalid permessage-deflate window bits";
        ServerResponseMismatch => "Server `permessage-deflate` response violated the client's offered constraints.", "permessage-deflate response violates client offer";
        BufferTooSmall => "Destination [`ByteSink`] lacked capacity.", "output buffer too small";
    }
}
crate::impl_from_sink_overflow!(PerMessageDeflateError => BufferTooSmall);
#[inline]
const fn is_valid_window_bits(bits: u8) -> bool {
    bits >= MIN_WINDOW_BITS && bits <= MAX_WINDOW_BITS
}
#[inline]
fn parse_window_bits(raw: &[u8]) -> Result<u8, PerMessageDeflateError> {
    match raw {
        b"8" => Ok(8),
        b"9" => Ok(9),
        b"10" => Ok(10),
        b"11" => Ok(11),
        b"12" => Ok(12),
        b"13" => Ok(13),
        b"14" => Ok(14),
        b"15" => Ok(15),
        _ => Err(PerMessageDeflateError::InvalidWindowBits),
    }
}
type WindowBitParams = (Option<&'static [u8]>, Option<&'static [u8]>);
const SERVER_WINDOW_BITS_PARAMS: [&[u8]; 8] = [
    b"; server_max_window_bits=8",
    b"; server_max_window_bits=9",
    b"; server_max_window_bits=10",
    b"; server_max_window_bits=11",
    b"; server_max_window_bits=12",
    b"; server_max_window_bits=13",
    b"; server_max_window_bits=14",
    b"; server_max_window_bits=15",
];
const CLIENT_WINDOW_BITS_PARAMS: [&[u8]; 8] = [
    b"; client_max_window_bits=8",
    b"; client_max_window_bits=9",
    b"; client_max_window_bits=10",
    b"; client_max_window_bits=11",
    b"; client_max_window_bits=12",
    b"; client_max_window_bits=13",
    b"; client_max_window_bits=14",
    b"; client_max_window_bits=15",
];
#[inline(always)]
fn window_bits_param(table: &'static [&'static [u8]; 8], bits: u8) -> Result<&'static [u8], PerMessageDeflateError> {
    let idx = bits.checked_sub(MIN_WINDOW_BITS).filter(|&i| (i as usize) < table.len()).ok_or(PerMessageDeflateError::InvalidWindowBits)?;
    Ok(table[idx as usize])
}
/// Client-offered RFC 7692 §7.1.2.2 `client_max_window_bits` state.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum ClientMaxWindowBits {
    /// Parameter absent from offer; server MUST NOT include `client_max_window_bits` in its response.
    #[default]
    Unspecified,
    /// Valueless `client_max_window_bits` offer; server may choose any `8..=15` window size.
    Negotiable,
    /// Explicit maximum client window bits (`8..=15`); server may choose `8..=bits`.
    Bits(u8),
}
crate::doc_struct! {
    /// Parsed or constructed RFC 7692 §7.1 client `permessage-deflate` extension offer.
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
    pub struct PerMessageDeflateOffer {
        server_no_context_takeover: bool => "Client requests that the server not reuse LZ77 sliding window across messages.";
        client_no_context_takeover: bool => "Client hints that it will not reuse LZ77 sliding window across messages.";
        server_max_window_bits: Option<u8> => "Optional maximum server LZ77 window bits (`8..=15`) requested by client.";
        client_max_window_bits: ClientMaxWindowBits => "Client `client_max_window_bits` capability/limit advertised to server.";
    }
}
impl PerMessageDeflateOffer {
    crate::pub_getters! {
        "Creates a default `permessage-deflate` client offer with no parameters." =>
            const fn new() -> Self = Self { server_no_context_takeover: false, client_no_context_takeover: false, server_max_window_bits: None, client_max_window_bits: ClientMaxWindowBits::Unspecified };
    }
    crate::const_setters! {
        /// Sets the `server_no_context_takeover` offer parameter.
        with_server_no_context_takeover(v: bool) => server_no_context_takeover = v,
        /// Sets the `client_no_context_takeover` offer parameter.
        with_client_no_context_takeover(v: bool) => client_no_context_takeover = v,
        /// Sets the `server_max_window_bits` offer parameter (`Some(8..=15)` or `None`).
        with_server_max_window_bits(v: Option<u8>) => server_max_window_bits = v,
        /// Sets the `client_max_window_bits` offer parameter.
        with_client_max_window_bits(v: ClientMaxWindowBits) => client_max_window_bits = v,
    }
    /// Parses and validates an RFC 7692 §7.1 client `permessage-deflate` offer from a parsed [`WebSocketExtension`].
    pub fn parse(ext: &WebSocketExtension<'_>) -> Result<Self, PerMessageDeflateError> {
        ensure!(ext.name == PERMESSAGE_DEFLATE, PerMessageDeflateError::NotPerMessageDeflate);
        let (mut offer, mut seen_mask) = (Self::new(), 0u8);
        for p in ext.params() {
            match (p.name.len(), p.name.first()) {
                (26, Some(b's')) if p.name == b"server_no_context_takeover" => {
                    ensure!((seen_mask & 1) == 0, PerMessageDeflateError::DuplicateParameter);
                    ensure!(p.value.is_none(), PerMessageDeflateError::UnexpectedParameterValue);
                    seen_mask |= 1;
                    offer.server_no_context_takeover = true;
                }
                (26, Some(b'c')) if p.name == b"client_no_context_takeover" => {
                    ensure!((seen_mask & 2) == 0, PerMessageDeflateError::DuplicateParameter);
                    ensure!(p.value.is_none(), PerMessageDeflateError::UnexpectedParameterValue);
                    seen_mask |= 2;
                    offer.client_no_context_takeover = true;
                }
                (22, Some(b's')) if p.name == b"server_max_window_bits" => {
                    ensure!((seen_mask & 4) == 0, PerMessageDeflateError::DuplicateParameter);
                    let val = p.value.ok_or(PerMessageDeflateError::MissingParameterValue)?;
                    seen_mask |= 4;
                    offer.server_max_window_bits = Some(parse_window_bits(val)?);
                }
                (22, Some(b'c')) if p.name == b"client_max_window_bits" => {
                    ensure!((seen_mask & 8) == 0, PerMessageDeflateError::DuplicateParameter);
                    seen_mask |= 8;
                    offer.client_max_window_bits = match p.value {
                        None => ClientMaxWindowBits::Negotiable,
                        Some(val) => ClientMaxWindowBits::Bits(parse_window_bits(val)?),
                    };
                }
                _ => return Err(PerMessageDeflateError::UnknownParameter),
            }
        }
        Ok(offer)
    }
    #[inline]
    fn validated_window_params(&self) -> Result<WindowBitParams, PerMessageDeflateError> {
        let swb = match self.server_max_window_bits {
            Some(bits) => Some(window_bits_param(&SERVER_WINDOW_BITS_PARAMS, bits)?),
            None => None,
        };
        let cwb = match self.client_max_window_bits {
            ClientMaxWindowBits::Unspecified => None,
            ClientMaxWindowBits::Negotiable => Some(b"; client_max_window_bits".as_slice()),
            ClientMaxWindowBits::Bits(bits) => Some(window_bits_param(&CLIENT_WINDOW_BITS_PARAMS, bits)?),
        };
        Ok((swb, cwb))
    }
    /// Validates window-bit bounds and transactionally encodes this client offer into `out`.
    pub fn encode<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, PerMessageDeflateError> {
        let (swb, cwb) = self.validated_window_params()?;
        Ok(write_atomic(out, |s| write_deflate_params(self.server_no_context_takeover, self.client_no_context_takeover, swb, cwb, &mut crate::as_dyn_sink(s)))?)
    }
}
#[inline]
fn write_deflate_params(server_no_ctx: bool, client_no_ctx: bool, swb: Option<&'static [u8]>, cwb: Option<&'static [u8]>, w: &mut dyn ByteSink) -> Result<(), SinkOverflow> {
    push_bytes(w, PERMESSAGE_DEFLATE)?;
    if server_no_ctx {
        push_bytes(w, b"; server_no_context_takeover")?;
    }
    if client_no_ctx {
        push_bytes(w, b"; client_no_context_takeover")?;
    }
    if let Some(param) = swb {
        push_bytes(w, param)?;
    }
    if let Some(param) = cwb {
        push_bytes(w, param)?;
    }
    Ok(())
}
impl fmt::Display for PerMessageDeflateOffer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let swb = self.server_max_window_bits.and_then(|bits| window_bits_param(&SERVER_WINDOW_BITS_PARAMS, bits).ok());
        let cwb = match self.client_max_window_bits {
            ClientMaxWindowBits::Unspecified => None,
            ClientMaxWindowBits::Negotiable => Some(b"; client_max_window_bits".as_slice()),
            ClientMaxWindowBits::Bits(bits) => window_bits_param(&CLIENT_WINDOW_BITS_PARAMS, bits).ok(),
        };
        write_deflate_params(self.server_no_context_takeover, self.client_no_context_takeover, swb, cwb, &mut FmtSink(f)).map_err(|_| fmt::Error)
    }
}
crate::doc_struct! {
    /// Server-side RFC 7692 `permessage-deflate` negotiation policy.
    #[non_exhaustive]
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub struct PerMessageDeflatePolicy {
        server_no_context_takeover: bool => "Force `server_no_context_takeover` in negotiated responses.";
        client_no_context_takeover: bool => "Request `client_no_context_takeover` in negotiated responses.";
        max_server_window_bits: u8 => "Maximum LZ77 window bits (`8..=15`) the server will allocate for compression.";
        max_client_window_bits: u8 => "Maximum LZ77 window bits (`8..=15`) the server will request from clients when negotiable.";
        min_window_bits: u8 => "Minimum LZ77 window bits (`8..=15`) accepted by the server (offers requiring smaller windows are declined).";
    }
}
impl Default for PerMessageDeflatePolicy {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}
impl PerMessageDeflatePolicy {
    crate::pub_getters! {
        "Creates a default server policy permitting context takeover and `8..=15` window bits." =>
            const fn new() -> Self = Self {
                server_no_context_takeover: false,
                client_no_context_takeover: false,
                max_server_window_bits: MAX_WINDOW_BITS,
                max_client_window_bits: MAX_WINDOW_BITS,
                min_window_bits: MIN_WINDOW_BITS,
            };
    }
    crate::const_setters! {
        /// Configures whether the server forces `server_no_context_takeover`.
        with_server_no_context_takeover(v: bool) => server_no_context_takeover = v,
        /// Configures whether the server requests `client_no_context_takeover`.
        with_client_no_context_takeover(v: bool) => client_no_context_takeover = v,
        /// Sets the maximum server window bits (`8..=15`).
        with_max_server_window_bits(v: u8) => max_server_window_bits = v,
        /// Sets the maximum client window bits (`8..=15`) requested when the client supports negotiation.
        with_max_client_window_bits(v: u8) => max_client_window_bits = v,
        /// Sets the minimum acceptable window bits (`8..=15`).
        with_min_window_bits(v: u8) => min_window_bits = v,
    }
}
crate::doc_struct! {
    /// Negotiated RFC 7692 §7.1 server response / active session `permessage-deflate` parameters.
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
    pub struct PerMessageDeflateConfig {
        server_no_context_takeover: bool => "True if the server will not reuse LZ77 context across messages.";
        client_no_context_takeover: bool => "True if the client must not reuse LZ77 context across messages.";
        server_max_window_bits: Option<u8> => "Explicit `server_max_window_bits` (`8..=15`) negotiated on the wire (`None` implies `15`).";
        client_max_window_bits: Option<u8> => "Explicit `client_max_window_bits` (`8..=15`) negotiated on the wire (`None` implies `15`).";
    }
}
impl PerMessageDeflateConfig {
    crate::pub_getters! {
        "Creates a default negotiated `permessage-deflate` config (context takeover allowed, 15-bit windows)." =>
            const fn new() -> Self = Self { server_no_context_takeover: false, client_no_context_takeover: false, server_max_window_bits: None, client_max_window_bits: None };
        #[inline(always)] const effective_server_window_bits(&self) -> u8 => match self.server_max_window_bits { Some(b) => b, None => MAX_WINDOW_BITS },
            "Returns the effective server LZ77 window bits (`8..=15`, defaulting to `15`).";
        #[inline(always)] const effective_client_window_bits(&self) -> u8 => match self.client_max_window_bits { Some(b) => b, None => MAX_WINDOW_BITS },
            "Returns the effective client LZ77 window bits (`8..=15`, defaulting to `15`).";
        "Returns the effective LZ77 window bits (`8..=15`) for outbound compression by `role`." =>
            const fn effective_sender_window_bits(&self, role: WsRole) -> u8 = match role {
                WsRole::Server => self.effective_server_window_bits(),
                WsRole::Client => self.effective_client_window_bits(),
            };
        "Returns the effective LZ77 window bits (`8..=15`) for inbound decompression by `role`." =>
            const fn effective_receiver_window_bits(&self, role: WsRole) -> u8 = match role {
                WsRole::Server => self.effective_client_window_bits(),
                WsRole::Client => self.effective_server_window_bits(),
            };
        "Returns `true` if the local endpoint with `role` must reset its compressor context after each message." =>
            const fn no_context_takeover_for_sender(&self, role: WsRole) -> bool = match role {
                WsRole::Server => self.server_no_context_takeover,
                WsRole::Client => self.client_no_context_takeover,
            };
        "Returns `true` if the local endpoint with `role` must reset its decompressor context after each message." =>
            const fn no_context_takeover_for_receiver(&self, role: WsRole) -> bool = match role {
                WsRole::Server => self.client_no_context_takeover,
                WsRole::Client => self.server_no_context_takeover,
            };
    }
    crate::const_setters! {
        /// Sets `server_no_context_takeover`.
        with_server_no_context_takeover(v: bool) => server_no_context_takeover = v,
        /// Sets `client_no_context_takeover`.
        with_client_no_context_takeover(v: bool) => client_no_context_takeover = v,
        /// Sets explicit `server_max_window_bits` (`Some(8..=15)` or `None`).
        with_server_max_window_bits(v: Option<u8>) => server_max_window_bits = v,
        /// Sets explicit `client_max_window_bits` (`Some(8..=15)` or `None`).
        with_client_max_window_bits(v: Option<u8>) => client_max_window_bits = v,
    }
    /// Parses and validates a server's RFC 7692 §7.1 `permessage-deflate` response from a [`WebSocketExtension`].
    pub fn parse_response(ext: &WebSocketExtension<'_>) -> Result<Self, PerMessageDeflateError> {
        let offer = PerMessageDeflateOffer::parse(ext)?;
        let client_max_window_bits = match offer.client_max_window_bits {
            ClientMaxWindowBits::Unspecified => None,
            ClientMaxWindowBits::Negotiable => return Err(PerMessageDeflateError::MissingParameterValue),
            ClientMaxWindowBits::Bits(bits) => Some(bits),
        };
        Ok(Self {
            server_no_context_takeover: offer.server_no_context_takeover,
            client_no_context_takeover: offer.client_no_context_takeover,
            server_max_window_bits: offer.server_max_window_bits,
            client_max_window_bits,
        })
    }
    /// Validates that this server response conforms to the client's `offer` per RFC 7692 §7.1.1 & §7.1.2.
    pub fn validate_response(&self, offer: &PerMessageDeflateOffer) -> Result<(), PerMessageDeflateError> {
        if let Some(bits) = self.server_max_window_bits {
            ensure!(is_valid_window_bits(bits), PerMessageDeflateError::InvalidWindowBits);
        }
        if let Some(bits) = self.client_max_window_bits {
            ensure!(is_valid_window_bits(bits), PerMessageDeflateError::InvalidWindowBits);
        }
        ensure!(!offer.server_no_context_takeover || self.server_no_context_takeover, PerMessageDeflateError::ServerResponseMismatch);
        if let Some(req_swb) = offer.server_max_window_bits {
            ensure!(is_valid_window_bits(req_swb), PerMessageDeflateError::InvalidWindowBits);
            let Some(ans_swb) = self.server_max_window_bits else {
                return Err(PerMessageDeflateError::ServerResponseMismatch);
            };
            ensure!(ans_swb <= req_swb, PerMessageDeflateError::ServerResponseMismatch);
        }
        match offer.client_max_window_bits {
            ClientMaxWindowBits::Unspecified => ensure!(self.client_max_window_bits.is_none(), PerMessageDeflateError::ServerResponseMismatch),
            ClientMaxWindowBits::Negotiable => {}
            ClientMaxWindowBits::Bits(req_cwb) => {
                ensure!(is_valid_window_bits(req_cwb), PerMessageDeflateError::InvalidWindowBits);
                if let Some(ans_cwb) = self.client_max_window_bits {
                    ensure!(ans_cwb <= req_cwb, PerMessageDeflateError::ServerResponseMismatch);
                }
            }
        }
        Ok(())
    }
    /// Negotiates a server `permessage-deflate` response for a single client `offer` under `policy`.
    pub fn negotiate(offer: &PerMessageDeflateOffer, policy: &PerMessageDeflatePolicy) -> Option<Self> {
        let min_wb = policy.min_window_bits.clamp(MIN_WINDOW_BITS, MAX_WINDOW_BITS);
        let max_swb = policy.max_server_window_bits.clamp(MIN_WINDOW_BITS, MAX_WINDOW_BITS);
        let max_cwb = policy.max_client_window_bits.clamp(MIN_WINDOW_BITS, MAX_WINDOW_BITS);
        crate::ret_if!(min_wb > max_swb || min_wb > max_cwb, None);
        let server_max_window_bits = match offer.server_max_window_bits {
            Some(req) => {
                crate::ret_if!(!is_valid_window_bits(req) || req < min_wb, None);
                Some(req.min(max_swb))
            }
            None => (max_swb < MAX_WINDOW_BITS).then_some(max_swb),
        };
        let client_max_window_bits = match offer.client_max_window_bits {
            ClientMaxWindowBits::Unspecified => None,
            ClientMaxWindowBits::Negotiable => (max_cwb < MAX_WINDOW_BITS).then_some(max_cwb),
            ClientMaxWindowBits::Bits(req) => {
                crate::ret_if!(!is_valid_window_bits(req) || req < min_wb, None);
                let chosen = req.min(max_cwb);
                (chosen < MAX_WINDOW_BITS || chosen < req).then_some(chosen)
            }
        };
        Some(Self {
            server_no_context_takeover: offer.server_no_context_takeover || policy.server_no_context_takeover,
            client_no_context_takeover: offer.client_no_context_takeover || policy.client_no_context_takeover,
            server_max_window_bits,
            client_max_window_bits,
        })
    }
    /// Selects and negotiates the first compatible `permessage-deflate` offer from `exts` per RFC 7692 §7.1.
    pub fn negotiate_from_extensions(exts: &SecWebSocketExtensions<'_>, policy: &PerMessageDeflatePolicy) -> Option<Self> {
        for ext in exts.iter() {
            if ext.name != PERMESSAGE_DEFLATE {
                continue;
            }
            if let Ok(offer) = PerMessageDeflateOffer::parse(&ext)
                && let Some(cfg) = Self::negotiate(&offer, policy)
            {
                return Some(cfg);
            }
        }
        None
    }
    #[inline]
    fn validated_window_params(&self) -> Result<WindowBitParams, PerMessageDeflateError> {
        let swb = match self.server_max_window_bits {
            Some(bits) => Some(window_bits_param(&SERVER_WINDOW_BITS_PARAMS, bits)?),
            None => None,
        };
        let cwb = match self.client_max_window_bits {
            Some(bits) => Some(window_bits_param(&CLIENT_WINDOW_BITS_PARAMS, bits)?),
            None => None,
        };
        Ok((swb, cwb))
    }
    /// Validates window-bit bounds and transactionally encodes this negotiated response into `out`.
    pub fn encode<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, PerMessageDeflateError> {
        let (swb, cwb) = self.validated_window_params()?;
        Ok(write_atomic(out, |s| write_deflate_params(self.server_no_context_takeover, self.client_no_context_takeover, swb, cwb, &mut crate::as_dyn_sink(s)))?)
    }
}
impl fmt::Display for PerMessageDeflateConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let swb = self.server_max_window_bits.and_then(|bits| window_bits_param(&SERVER_WINDOW_BITS_PARAMS, bits).ok());
        let cwb = self.client_max_window_bits.and_then(|bits| window_bits_param(&CLIENT_WINDOW_BITS_PARAMS, bits).ok());
        write_deflate_params(self.server_no_context_takeover, self.client_no_context_takeover, swb, cwb, &mut FmtSink(f)).map_err(|_| fmt::Error)
    }
}
/// Strips the RFC 7692 §7.2.1 trailing `0x00, 0x00, 0xFF, 0xFF` SYNC_FLUSH octets from `buf`, returning `None` if absent.
#[inline]
pub fn strip_deflate_trailer(buf: &[u8]) -> Option<&[u8]> {
    buf.strip_suffix(&DEFLATE_TRAILER)
}
/// Pluggable raw RFC 1951 DEFLATE compressor hook for RFC 7692 `permessage-deflate` framing (`no_std`, zero-alloc).
pub trait WsDeflateCompressor {
    /// Compresses `input` bytes into `out`.
    fn compress_chunk<S: ByteSink + ?Sized>(&mut self, input: &[u8], out: &mut S) -> Result<(), WsFrameError>;
    /// Emits an RFC 1951 SYNC_FLUSH boundary ending with [`DEFLATE_TRAILER`] (`[0x00, 0x00, 0xFF, 0xFF]`).
    fn finish_message<S: ByteSink + ?Sized>(&mut self, out: &mut S) -> Result<(), WsFrameError>;
    /// Resets the LZ77 sliding window between messages when `no_context_takeover` is active.
    fn reset(&mut self);
}
/// Pluggable raw RFC 1951 INFLATE decompressor hook for RFC 7692 `permessage-deflate` framing (`no_std`, zero-alloc).
pub trait WsDeflateDecompressor {
    /// Decompresses raw RFC 1951 `input` bytes into `out`.
    fn decompress_chunk<S: ByteSink + ?Sized>(&mut self, input: &[u8], out: &mut S) -> Result<(), WsFrameError>;
    /// Finalizes decompression of the current message after [`DEFLATE_TRAILER`] has been fed.
    fn finish_message<S: ByteSink + ?Sized>(&mut self, out: &mut S) -> Result<(), WsFrameError>;
    /// Resets the LZ77 sliding window between messages when `no_context_takeover` is active.
    fn reset(&mut self);
}
struct TailStripSink<'a, S: ByteSink + ?Sized> {
    inner: &'a mut S,
    tail: [u8; 4],
    tail_len: usize,
    written: usize,
}
impl<'a, S: ByteSink + ?Sized> TailStripSink<'a, S> {
    #[inline]
    fn new(inner: &'a mut S) -> Self {
        Self { inner, tail: [0; 4], tail_len: 0, written: 0 }
    }
    #[inline]
    fn finish_strip(self) -> Result<usize, WsFrameError> {
        ensure!(self.tail_len == 4 && self.tail == DEFLATE_TRAILER, WsFrameError::CompressionFailed);
        Ok(self.written)
    }
}
impl<S: ByteSink + ?Sized> ByteSink for TailStripSink<'_, S> {
    #[inline]
    fn try_push(&mut self, byte: u8) -> Result<(), SinkOverflow> {
        if self.tail_len < 4 {
            self.tail[self.tail_len] = byte;
            self.tail_len += 1;
            return Ok(());
        }
        self.inner.try_push(self.tail[0])?;
        self.written += 1;
        self.tail = [self.tail[1], self.tail[2], self.tail[3], byte];
        Ok(())
    }
    #[inline]
    fn try_extend_from_slice(&mut self, bytes: &[u8]) -> Result<(), SinkOverflow> {
        crate::ret_if!(bytes.is_empty(), Ok(()));
        if bytes.len() >= 4 {
            if self.tail_len > 0 {
                self.inner.try_extend_from_slice(&self.tail[..self.tail_len])?;
                self.written += self.tail_len;
            }
            let flush_len = bytes.len() - 4;
            if flush_len > 0 {
                self.inner.try_extend_from_slice(&bytes[..flush_len])?;
                self.written += flush_len;
            }
            self.tail.copy_from_slice(&bytes[flush_len..]);
            self.tail_len = 4;
            return Ok(());
        }
        for &b in bytes {
            self.try_push(b)?;
        }
        Ok(())
    }
    #[inline]
    fn len(&self) -> usize {
        self.inner.len() + self.tail_len
    }
    #[inline]
    fn truncate(&mut self, len: usize) {
        let base = self.inner.len();
        if len >= base {
            self.tail_len = (len - base).min(self.tail_len);
        } else {
            self.written = self.written.saturating_sub(base - len);
            self.inner.truncate(len);
            self.tail_len = 0;
        }
    }
}
crate::doc_struct! {
    /// Outcome of [`WsMessageCompressor::compress_message_or_bypass`], indicating payload byte length and wire `RSV1` flag.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub struct CompressedMessage {
        len: usize => "Number of wire payload bytes written to the destination [`ByteSink`].";
        compressed: bool => "`true` when the payload was compressed (`RSV1 = 1`), or `false` when bypassed uncompressed (`RSV1 = 0`).";
    }
}
/// Streaming and oneshot RFC 7692 §7.2.1 `permessage-deflate` message compressor wrapper.
#[derive(Clone, Debug)]
pub struct WsMessageCompressor<C> {
    compressor: C,
    no_context_takeover: bool,
    window_bits: u8,
    min_compress_size: usize,
    bypass_incompressible: bool,
    tail: [u8; 4],
    tail_len: u8,
    written: usize,
    active: bool,
}
impl<C: WsDeflateCompressor> WsMessageCompressor<C> {
    /// Creates a new message compressor with explicit `no_context_takeover` behavior and default compression thresholds.
    #[inline]
    pub const fn new(compressor: C, no_context_takeover: bool) -> Self {
        Self { compressor, no_context_takeover, window_bits: MAX_WINDOW_BITS, min_compress_size: DEFAULT_MIN_COMPRESS_SIZE, bypass_incompressible: true, tail: [0; 4], tail_len: 0, written: 0, active: false }
    }
    /// Creates a new message compressor configured from a negotiated [`PerMessageDeflateConfig`] and [`WsRole`] (preserving negotiated `window_bits`).
    #[inline]
    pub const fn for_role(compressor: C, config: &PerMessageDeflateConfig, role: WsRole) -> Self {
        Self::new(compressor, config.no_context_takeover_for_sender(role)).with_window_bits(config.effective_sender_window_bits(role))
    }
    /// Sets the negotiated LZ77 sliding-window bits (`8..=15`, clamped).
    #[inline(always)]
    pub const fn with_window_bits(mut self, bits: u8) -> Self {
        self.window_bits = if bits < MIN_WINDOW_BITS {
            MIN_WINDOW_BITS
        } else if bits > MAX_WINDOW_BITS {
            MAX_WINDOW_BITS
        } else {
            bits
        };
        self
    }
    crate::const_setters! {
        /// Sets the minimum payload size in bytes before [`Self::compress_message_or_bypass`] compresses a message (`0` disables size bypass).
        with_min_compress_size(size: usize) => min_compress_size = size,
        /// Configures whether [`Self::compress_message_or_bypass`] falls back to uncompressed (`RSV1 = 0`) when compressed output is not smaller than input.
        with_bypass_incompressible(bypass: bool) => bypass_incompressible = bypass,
    }
    crate::pub_getters! {
        #[inline(always)] const no_context_takeover(&self) -> bool => self.no_context_takeover, "Returns `true` if the compressor resets its LZ77 context after each message.";
        #[inline(always)] const window_bits(&self) -> u8 => self.window_bits, "Returns the configured LZ77 sliding-window bits (`8..=15`).";
        #[inline(always)] const min_compress_size(&self) -> usize => self.min_compress_size, "Returns the minimum payload size threshold for [`Self::compress_message_or_bypass`].";
        #[inline(always)] const bypass_incompressible(&self) -> bool => self.bypass_incompressible, "Returns `true` if [`Self::compress_message_or_bypass`] bypasses incompressible payloads.";
        #[inline(always)] const inner(&self) -> &C => &self.compressor, "Returns a shared reference to the underlying [`WsDeflateCompressor`].";
    }
    /// Returns a mutable reference to the underlying [`WsDeflateCompressor`].
    #[inline(always)]
    pub const fn inner_mut(&mut self) -> &mut C {
        &mut self.compressor
    }
    /// Resets in-flight message state and the underlying compressor.
    #[inline]
    pub fn reset(&mut self) {
        self.tail_len = 0;
        self.written = 0;
        self.active = false;
        self.compressor.reset();
    }
    /// Starts a new streaming compressed data message (`Opcode::Text` or `Opcode::Binary`).
    #[inline]
    pub fn start_message(&mut self, opcode: Opcode) -> Result<(), WsFrameError> {
        ensure!(matches!(opcode, Opcode::Text | Opcode::Binary), WsFrameError::InvalidOpcode);
        ensure!(!self.active, WsFrameError::ExpectedContinuation);
        self.tail_len = 0;
        self.written = 0;
        self.active = true;
        Ok(())
    }
    /// Compresses the next streaming chunk into `out`, buffering the trailing 4 bytes for RFC 7692 tail stripping.
    pub fn push_chunk<S: ByteSink + ?Sized>(&mut self, input: &[u8], out: &mut S) -> Result<(), WsFrameError> {
        ensure!(self.active, WsFrameError::UnexpectedContinuation);
        let mut sink = TailStripSink { inner: out, tail: self.tail, tail_len: self.tail_len as usize, written: self.written };
        let res = self.compressor.compress_chunk(input, &mut sink);
        self.tail = sink.tail;
        self.tail_len = sink.tail_len as u8;
        self.written = sink.written;
        if res.is_err() {
            self.active = false;
            self.tail_len = 0;
            self.written = 0;
            if self.no_context_takeover {
                self.compressor.reset();
            }
        }
        res
    }
    /// Finishes the active streaming message, strips [`DEFLATE_TRAILER`], resets context if required, and returns compressed bytes written.
    pub fn finish_message<S: ByteSink + ?Sized>(&mut self, out: &mut S) -> Result<usize, WsFrameError> {
        ensure!(self.active, WsFrameError::UnexpectedContinuation);
        self.active = false;
        let mut sink = TailStripSink { inner: out, tail: self.tail, tail_len: self.tail_len as usize, written: self.written };
        self.tail_len = 0;
        self.written = 0;
        let res = self.compressor.finish_message(&mut sink).and_then(|()| sink.finish_strip());
        if self.no_context_takeover {
            self.compressor.reset();
        }
        res
    }
    /// Compresses a complete data message in one shot, stripping [`DEFLATE_TRAILER`] and resetting context if configured.
    pub fn compress_message<S: ByteSink + ?Sized>(&mut self, opcode: Opcode, payload: &[u8], out: &mut S) -> Result<usize, WsFrameError> {
        ensure!(matches!(opcode, Opcode::Text | Opcode::Binary), WsFrameError::InvalidOpcode);
        ensure!(!self.active, WsFrameError::ExpectedContinuation);
        let mut sink = TailStripSink::new(out);
        let res = self.compressor.compress_chunk(payload, &mut sink).and_then(|()| self.compressor.finish_message(&mut sink)).and_then(|()| sink.finish_strip());
        if self.no_context_takeover {
            self.compressor.reset();
        }
        res
    }
    /// Compresses a complete data message in one shot or bypasses compression (`RSV1 = 0`) when `payload.len() < min_compress_size`
    /// or when `bypass_incompressible` is enabled and compressed output is not smaller than `payload`.
    pub fn compress_message_or_bypass<S: ByteSink + ?Sized>(&mut self, opcode: Opcode, payload: &[u8], out: &mut S) -> Result<CompressedMessage, WsFrameError> {
        ensure!(matches!(opcode, Opcode::Text | Opcode::Binary), WsFrameError::InvalidOpcode);
        ensure!(!self.active, WsFrameError::ExpectedContinuation);
        if payload.len() < self.min_compress_size {
            let len = write_atomic(out, |s| s.try_extend_from_slice(payload))?;
            return Ok(CompressedMessage { len, compressed: false });
        }
        let start = out.len();
        let mut sink = TailStripSink::new(out);
        let res = self.compressor.compress_chunk(payload, &mut sink).and_then(|()| self.compressor.finish_message(&mut sink)).and_then(|()| sink.finish_strip());
        if self.no_context_takeover {
            self.compressor.reset();
        }
        match res {
            Ok(written) if !self.bypass_incompressible || !self.no_context_takeover || written < payload.len() => Ok(CompressedMessage { len: written, compressed: true }),
            Ok(_) => {
                out.truncate(start);
                let len = write_atomic(out, |s| s.try_extend_from_slice(payload))?;
                Ok(CompressedMessage { len, compressed: false })
            }
            Err(WsFrameError::BufferTooSmall) if self.bypass_incompressible && self.no_context_takeover => {
                out.truncate(start);
                let len = write_atomic(out, |s| s.try_extend_from_slice(payload))?;
                Ok(CompressedMessage { len, compressed: false })
            }
            Err(e) => {
                out.truncate(start);
                Err(e)
            }
        }
    }
}
struct BoundedUtf8Sink<'a, S: ByteSink + ?Sized> {
    inner: &'a mut S,
    utf8: Option<&'a mut Utf8Validator>,
    remaining: u64,
    written: usize,
    err: Option<WsFrameError>,
}
impl<S: ByteSink + ?Sized> ByteSink for BoundedUtf8Sink<'_, S> {
    #[inline]
    fn try_push(&mut self, byte: u8) -> Result<(), SinkOverflow> {
        self.try_extend_from_slice(&[byte])
    }
    #[inline]
    fn try_extend_from_slice(&mut self, bytes: &[u8]) -> Result<(), SinkOverflow> {
        crate::ret_if!(bytes.is_empty(), Ok(()));
        if (bytes.len() as u64) > self.remaining {
            self.err = Some(WsFrameError::PayloadTooLarge);
            return Err(SinkOverflow);
        }
        if let Some(ref mut v) = self.utf8
            && let Err(e) = v.push(bytes)
        {
            self.err = Some(e);
            return Err(SinkOverflow);
        }
        self.inner.try_extend_from_slice(bytes)?;
        self.remaining -= bytes.len() as u64;
        self.written += bytes.len();
        Ok(())
    }
    #[inline]
    fn len(&self) -> usize {
        self.inner.len()
    }
    #[inline]
    fn truncate(&mut self, len: usize) {
        self.inner.truncate(len);
    }
}
/// Streaming and oneshot RFC 7692 §7.2.2 `permessage-deflate` message decompressor with bomb-limit and UTF-8 enforcement.
#[derive(Clone, Debug)]
pub struct WsMessageDecompressor<D> {
    decompressor: D,
    no_context_takeover: bool,
    window_bits: u8,
    max_message_payload: u64,
    max_compression_ratio: u64,
    compression_ratio_floor: u64,
    active_opcode: Option<Opcode>,
    compressed_bytes: u64,
    decompressed_bytes: u64,
    utf8: Utf8Validator,
}
impl<D: WsDeflateDecompressor> WsMessageDecompressor<D> {
    /// Creates a new message decompressor with explicit `no_context_takeover` and decompressed payload limit.
    #[inline]
    pub const fn new(decompressor: D, no_context_takeover: bool, max_message_payload: u64) -> Self {
        Self {
            decompressor,
            no_context_takeover,
            window_bits: MAX_WINDOW_BITS,
            max_message_payload,
            max_compression_ratio: DEFAULT_MAX_COMPRESSION_RATIO,
            compression_ratio_floor: DEFAULT_COMPRESSION_RATIO_FLOOR,
            active_opcode: None,
            compressed_bytes: 0,
            decompressed_bytes: 0,
            utf8: Utf8Validator::new(),
        }
    }
    /// Creates a new message decompressor configured from a negotiated [`PerMessageDeflateConfig`], [`WsRole`], and payload limit (preserving negotiated `window_bits`).
    #[inline]
    pub const fn for_role(decompressor: D, config: &PerMessageDeflateConfig, role: WsRole, max_message_payload: u64) -> Self {
        Self::new(decompressor, config.no_context_takeover_for_receiver(role), max_message_payload).with_window_bits(config.effective_receiver_window_bits(role))
    }
    /// Sets the negotiated LZ77 sliding-window bits (`8..=15`, clamped).
    #[inline(always)]
    pub const fn with_window_bits(mut self, bits: u8) -> Self {
        self.window_bits = if bits < MIN_WINDOW_BITS {
            MIN_WINDOW_BITS
        } else if bits > MAX_WINDOW_BITS {
            MAX_WINDOW_BITS
        } else {
            bits
        };
        self
    }
    crate::const_setters! {
        /// Sets the maximum decompressed-to-compressed expansion ratio (`0` disables ratio enforcement).
        with_max_compression_ratio(ratio: u64) => max_compression_ratio = ratio,
        /// Sets the minimum decompressed byte floor before expansion-ratio limits are enforced.
        with_compression_ratio_floor(floor: u64) => compression_ratio_floor = floor,
    }
    crate::pub_getters! {
        #[inline(always)] const no_context_takeover(&self) -> bool => self.no_context_takeover, "Returns `true` if the decompressor resets its LZ77 context after each message.";
        #[inline(always)] const window_bits(&self) -> u8 => self.window_bits, "Returns the configured LZ77 sliding-window bits (`8..=15`).";
        #[inline(always)] const max_message_payload(&self) -> u64 => self.max_message_payload, "Returns the configured maximum decompressed payload size in bytes.";
        #[inline(always)] const max_compression_ratio(&self) -> u64 => self.max_compression_ratio, "Returns the configured maximum decompressed-to-compressed expansion ratio (`0` if disabled).";
        #[inline(always)] const compression_ratio_floor(&self) -> u64 => self.compression_ratio_floor, "Returns the minimum decompressed byte floor before expansion-ratio limits are enforced.";
        #[inline(always)] const decompressed_bytes(&self) -> u64 => self.decompressed_bytes, "Returns the number of decompressed bytes emitted for the current message.";
        #[inline(always)] const inner(&self) -> &D => &self.decompressor, "Returns a shared reference to the underlying [`WsDeflateDecompressor`].";
    }
    /// Returns a mutable reference to the underlying [`WsDeflateDecompressor`].
    #[inline(always)]
    pub const fn inner_mut(&mut self) -> &mut D {
        &mut self.decompressor
    }
    #[inline(always)]
    const fn effective_output_cap(&self) -> u64 {
        if self.max_compression_ratio == 0 {
            self.max_message_payload
        } else {
            let by_ratio = self.compressed_bytes.saturating_mul(self.max_compression_ratio);
            let with_floor = if by_ratio > self.compression_ratio_floor { by_ratio } else { self.compression_ratio_floor };
            if with_floor < self.max_message_payload {
                with_floor
            } else {
                self.max_message_payload
            }
        }
    }
    #[inline]
    fn clear_active(&mut self) {
        self.active_opcode = None;
        self.compressed_bytes = 0;
        self.decompressed_bytes = 0;
        self.utf8.reset();
    }
    /// Resets in-flight message state and the underlying decompressor.
    #[inline]
    pub fn reset(&mut self) {
        self.clear_active();
        self.decompressor.reset();
    }
    /// Starts a new streaming compressed data message (`Opcode::Text` or `Opcode::Binary`).
    #[inline]
    pub fn start_message(&mut self, opcode: Opcode) -> Result<(), WsFrameError> {
        ensure!(matches!(opcode, Opcode::Text | Opcode::Binary), WsFrameError::InvalidOpcode);
        ensure!(self.active_opcode.is_none(), WsFrameError::ExpectedContinuation);
        self.active_opcode = Some(opcode);
        self.compressed_bytes = 0;
        self.decompressed_bytes = 0;
        self.utf8.reset();
        Ok(())
    }
    /// Decompresses the next compressed fragment chunk into `out`, enforcing `max_message_payload`, expansion-ratio guards, and UTF-8 for `Opcode::Text`.
    pub fn push_chunk<S: ByteSink + ?Sized>(&mut self, compressed: &[u8], out: &mut S) -> Result<usize, WsFrameError> {
        let opcode = self.active_opcode.ok_or(WsFrameError::UnexpectedContinuation)?;
        self.compressed_bytes = self.compressed_bytes.saturating_add(compressed.len() as u64);
        let remaining = self.effective_output_cap().saturating_sub(self.decompressed_bytes);
        let mut sink = BoundedUtf8Sink { inner: out, utf8: (opcode == Opcode::Text).then_some(&mut self.utf8), remaining, written: 0, err: None };
        let res = self.decompressor.decompress_chunk(compressed, &mut sink);
        let written = sink.written;
        let sink_err = sink.err;
        self.decompressed_bytes = self.decompressed_bytes.saturating_add(written as u64);
        if let Some(e) = sink_err {
            self.clear_active();
            if self.no_context_takeover {
                self.decompressor.reset();
            }
            return Err(e);
        }
        if let Err(e) = res {
            self.clear_active();
            if self.no_context_takeover {
                self.decompressor.reset();
            }
            return Err(e);
        }
        Ok(written)
    }
    /// Appends [`DEFLATE_TRAILER`], finalizes decompression and UTF-8 validation, resets context if required, and returns total bytes written.
    pub fn finish_message<S: ByteSink + ?Sized>(&mut self, out: &mut S) -> Result<usize, WsFrameError> {
        let opcode = self.active_opcode.ok_or(WsFrameError::UnexpectedContinuation)?;
        let remaining = self.effective_output_cap().saturating_sub(self.decompressed_bytes);
        let mut sink = BoundedUtf8Sink { inner: out, utf8: (opcode == Opcode::Text).then_some(&mut self.utf8), remaining, written: 0, err: None };
        let res = self.decompressor.decompress_chunk(&DEFLATE_TRAILER, &mut sink).and_then(|()| self.decompressor.finish_message(&mut sink));
        let written = sink.written;
        let sink_err = sink.err;
        let total = self.decompressed_bytes.saturating_add(written as u64);
        let utf8_res = if opcode == Opcode::Text { self.utf8.finish() } else { Ok(()) };
        self.clear_active();
        if self.no_context_takeover {
            self.decompressor.reset();
        }
        if let Some(e) = sink_err {
            return Err(e);
        }
        res?;
        utf8_res?;
        Ok(total as usize)
    }
    /// Decompresses a complete compressed data message in one shot (appending [`DEFLATE_TRAILER`], enforcing limits and UTF-8).
    pub fn decompress_message<S: ByteSink + ?Sized>(&mut self, opcode: Opcode, compressed: &[u8], out: &mut S) -> Result<usize, WsFrameError> {
        self.start_message(opcode)?;
        self.push_chunk(compressed, out)?;
        self.finish_message(out)
    }
}
/// Default outbound WebSocket high-water mark in bytes (`64 KiB`).
pub const DEFAULT_OUTBOUND_HIGH_WATER_MARK: usize = 64 * 1024;
crate::doc_enum! {
    /// Flow-control state returned by [`WsOutboundBackpressure`].
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub enum WsBackpressureState {
        "Outbound queue is below the active water mark and ready to accept more messages." => Ready;
        "Outbound queue has reached or exceeded `high_water_mark`; callers should pause reads/producers until flushed below `low_water_mark`." => Backpressured;
    }
}
crate::doc_struct! {
    /// Configuration for [`WsOutboundBackpressure`].
    #[non_exhaustive]
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub struct WsBackpressureConfig {
        high_water_mark: usize => "Queued byte threshold at which backpressure activates (default `64 KiB`).";
        low_water_mark: usize => "Queued byte threshold at or below which backpressure clears for hysteresis (default `32 KiB`).";
        max_queued_bytes: usize => "Hard cap on queued outbound bytes; enqueuing beyond this fails with [`WsFrameError::OutboundQueueFull`] (`0` = unlimited; default `256 KiB`).";
    }
}
crate::impl_default!(WsBackpressureConfig => Self::new());
impl WsBackpressureConfig {
    crate::pub_getters! {
        "Creates a balanced default outbound backpressure configuration (`64 KiB` high-water, `32 KiB` low-water, `256 KiB` hard cap)." =>
            const fn new() -> Self = Self {
                high_water_mark: DEFAULT_OUTBOUND_HIGH_WATER_MARK,
                low_water_mark: DEFAULT_OUTBOUND_HIGH_WATER_MARK / 2,
                max_queued_bytes: DEFAULT_OUTBOUND_HIGH_WATER_MARK * 4,
            };
    }
    /// Sets the high-water mark in bytes (clamping `low_water_mark` if it exceeds the new high-water mark).
    #[inline]
    pub const fn with_high_water_mark(mut self, bytes: usize) -> Self {
        self.high_water_mark = bytes;
        if self.low_water_mark > bytes {
            self.low_water_mark = bytes;
        }
        self
    }
    /// Sets the low-water mark in bytes (clamped to `<= high_water_mark`).
    #[inline]
    pub const fn with_low_water_mark(mut self, bytes: usize) -> Self {
        self.low_water_mark = if bytes > self.high_water_mark { self.high_water_mark } else { bytes };
        self
    }
    crate::const_setters! {
        /// Sets the hard maximum queued outbound bytes (`0` disables hard rejection).
        with_max_queued_bytes(bytes: usize) => max_queued_bytes = bytes,
    }
}
/// Sans-IO, `no_std`, zero-allocation outbound WebSocket backpressure & high-water mark tracker.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WsOutboundBackpressure {
    config: WsBackpressureConfig,
    queued_bytes: usize,
    backpressured: bool,
}
impl WsOutboundBackpressure {
    crate::pub_getters! {
        "Creates a new outbound backpressure tracker from `config`." =>
            const fn new(config: WsBackpressureConfig) -> Self = Self { config, queued_bytes: 0, backpressured: false };
        #[inline(always)] const config(&self) -> &WsBackpressureConfig => &self.config, "Returns the active [`WsBackpressureConfig`].";
        #[inline(always)] const queued_bytes(&self) -> usize => self.queued_bytes, "Returns the number of outbound bytes currently queued.";
        #[inline(always)] const is_backpressured(&self) -> bool => self.backpressured, "Returns `true` if the outbound queue is currently backpressured.";
        #[inline(always)] const state(&self) -> WsBackpressureState => if self.backpressured { WsBackpressureState::Backpressured } else { WsBackpressureState::Ready },
            "Returns the current [`WsBackpressureState`].";
        #[inline(always)] const available_bytes(&self) -> usize =>
            if self.config.max_queued_bytes == 0 { usize::MAX } else { self.config.max_queued_bytes.saturating_sub(self.queued_bytes) },
            "Returns remaining byte headroom before [`WsFrameError::OutboundQueueFull`] (`usize::MAX` if uncapped).";
    }
    /// Accounts for `bytes` enqueued for outbound transmission, returning the updated [`WsBackpressureState`] or [`WsFrameError::OutboundQueueFull`].
    #[inline]
    pub fn try_enqueue(&mut self, bytes: usize) -> Result<WsBackpressureState, WsFrameError> {
        let next = self.queued_bytes.checked_add(bytes).ok_or(WsFrameError::OutboundQueueFull)?;
        ensure!(self.config.max_queued_bytes == 0 || next <= self.config.max_queued_bytes, WsFrameError::OutboundQueueFull);
        self.queued_bytes = next;
        if self.config.high_water_mark > 0 && self.queued_bytes >= self.config.high_water_mark {
            self.backpressured = true;
        }
        Ok(self.state())
    }
    /// Accounts for `bytes` flushed to the transport, clearing backpressure once `queued_bytes <= low_water_mark`.
    #[inline]
    pub fn on_flushed(&mut self, bytes: usize) -> WsBackpressureState {
        self.queued_bytes = self.queued_bytes.saturating_sub(bytes);
        if self.backpressured && self.queued_bytes <= self.config.low_water_mark {
            self.backpressured = false;
        }
        self.state()
    }
    /// Resets queued byte accounting and clears backpressure while preserving configuration.
    #[inline(always)]
    pub fn reset(&mut self) {
        (self.queued_bytes, self.backpressured) = (0, false);
    }
}
crate::doc_enum! {
    /// Active sans-IO timer kind on [`WsKeepalive`].
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub enum WsKeepaliveTimerKind {
        "Waiting for connection idleness before sending an RFC 6455 Ping keepalive frame." => IdlePing;
        "Waiting for a matching RFC 6455 Pong reply to an outstanding keepalive Ping." => PongTimeout;
    }
}
crate::doc_struct! {
    /// Next sans-IO keepalive deadline armed on [`WsKeepalive`] in caller-defined monotonic milliseconds.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub struct WsKeepaliveDeadline {
        kind: WsKeepaliveTimerKind => "Which keepalive timer will fire next.";
        deadline_ms: u64 => "Monotonic millisecond timestamp at which the timer expires.";
    }
}
crate::doc_enum! {
    /// Action returned by [`WsKeepalive::poll`].
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub enum WsKeepaliveAction {
        "No keepalive action is due at the current timestamp." => None;
        "Connection has been idle; caller should send an RFC 6455 Ping frame with `payload`." => SendPing {
            "8-byte big-endian monotonic keepalive sequence payload to carry in the Ping frame." => payload: [u8; 8],
        };
        "Outstanding keepalive Ping did not receive a Pong within `pong_timeout_ms`; caller should close the connection." => TimedOut;
    }
}
crate::doc_struct! {
    /// Configuration for [`WsKeepalive`].
    #[non_exhaustive]
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub struct WsKeepaliveConfig {
        idle_ping_interval_ms: u64 => "Idle duration in monotonic milliseconds before emitting a keepalive Ping (`0` = disabled).";
        pong_timeout_ms: u64 => "Maximum wait in monotonic milliseconds for a Pong reply after sending a keepalive Ping (`0` = disabled).";
    }
}
crate::impl_default!(WsKeepaliveConfig => Self::new());
impl WsKeepaliveConfig {
    crate::pub_getters! {
        "Creates a disabled default keepalive configuration (`idle_ping_interval_ms = 0`, `pong_timeout_ms = 0`)." =>
            const fn new() -> Self = Self { idle_ping_interval_ms: 0, pong_timeout_ms: 0 };
    }
    crate::const_setters! {
        /// Sets the idle Ping interval in monotonic milliseconds (`0` = disabled).
        with_idle_ping_interval_ms(ms: u64) => idle_ping_interval_ms = ms,
        /// Sets the Pong reply timeout in monotonic milliseconds (`0` = disabled).
        with_pong_timeout_ms(ms: u64) => pong_timeout_ms = ms,
    }
}
/// Sans-IO, `no_std`, zero-allocation RFC 6455 idle Ping/Pong keepalive state machine.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WsKeepalive {
    config: WsKeepaliveConfig,
    last_activity_ms: u64,
    ping_sent_at_ms: Option<u64>,
    ping_seq: u64,
    timed_out: bool,
}
impl WsKeepalive {
    crate::pub_getters! {
        "Creates a new keepalive state machine initialized at monotonic timestamp `now_ms`." =>
            const fn new(config: WsKeepaliveConfig, now_ms: u64) -> Self = Self { config, last_activity_ms: now_ms, ping_sent_at_ms: None, ping_seq: 0, timed_out: false };
        #[inline(always)] const config(&self) -> &WsKeepaliveConfig => &self.config, "Returns the active [`WsKeepaliveConfig`].";
        #[inline(always)] const has_pending_ping(&self) -> bool => self.ping_sent_at_ms.is_some(), "Returns `true` if a keepalive Ping is awaiting a Pong reply.";
        #[inline(always)] const is_timed_out(&self) -> bool => self.timed_out, "Returns `true` if a keepalive Pong timeout has fired.";
    }
    /// Records inbound frame activity at `now_ms`, refreshing the idle keepalive timer.
    #[inline]
    pub fn on_recv_activity(&mut self, now_ms: u64) {
        self.last_activity_ms = self.last_activity_ms.max(now_ms);
    }
    /// Records an inbound Pong frame with `payload` at `now_ms`; returns `true` if it satisfied the outstanding keepalive Ping.
    #[inline]
    pub fn on_recv_pong(&mut self, payload: &[u8], now_ms: u64) -> bool {
        self.on_recv_activity(now_ms);
        if self.ping_sent_at_ms.is_some() && payload == self.ping_seq.to_be_bytes() {
            self.ping_sent_at_ms = None;
            return true;
        }
        false
    }
    /// Returns the next armed [`WsKeepaliveDeadline`], or `None` if keepalive timers are disabled or already timed out.
    #[inline]
    pub const fn next_deadline(&self) -> Option<WsKeepaliveDeadline> {
        if self.timed_out {
            return None;
        }
        if let Some(sent_ms) = self.ping_sent_at_ms {
            if self.config.pong_timeout_ms == 0 {
                None
            } else {
                Some(WsKeepaliveDeadline { kind: WsKeepaliveTimerKind::PongTimeout, deadline_ms: sent_ms.saturating_add(self.config.pong_timeout_ms) })
            }
        } else if self.config.idle_ping_interval_ms == 0 {
            None
        } else {
            Some(WsKeepaliveDeadline { kind: WsKeepaliveTimerKind::IdlePing, deadline_ms: self.last_activity_ms.saturating_add(self.config.idle_ping_interval_ms) })
        }
    }
    /// Advances keepalive timers to `now_ms` and returns the next [`WsKeepaliveAction`] to perform.
    #[inline]
    pub fn poll(&mut self, now_ms: u64) -> WsKeepaliveAction {
        crate::ret_if!(self.timed_out, WsKeepaliveAction::TimedOut);
        if let Some(sent_ms) = self.ping_sent_at_ms {
            if self.config.pong_timeout_ms > 0 && now_ms >= sent_ms.saturating_add(self.config.pong_timeout_ms) {
                self.timed_out = true;
                return WsKeepaliveAction::TimedOut;
            }
            return WsKeepaliveAction::None;
        }
        if self.config.idle_ping_interval_ms > 0 && now_ms >= self.last_activity_ms.saturating_add(self.config.idle_ping_interval_ms) {
            self.ping_seq = self.ping_seq.wrapping_add(1);
            self.ping_sent_at_ms = Some(now_ms);
            return WsKeepaliveAction::SendPing { payload: self.ping_seq.to_be_bytes() };
        }
        WsKeepaliveAction::None
    }
    /// Encodes a keepalive Ping wire frame for `role` (`mask` required for [`WsRole::Client`], forbidden for [`WsRole::Server`]) with 8-byte `payload` into `out`.
    #[inline]
    pub fn encode_keepalive_ping<S: ByteSink + ?Sized>(&self, role: WsRole, mask: Option<[u8; 4]>, payload: [u8; 8], out: &mut S) -> Result<usize, WsFrameError> {
        match role {
            WsRole::Client => ensure!(mask.is_some(), WsFrameError::UnmaskedClientFrame),
            WsRole::Server => ensure!(mask.is_none(), WsFrameError::MaskedServerFrame),
        }
        let hdr = FrameHeader::new(true, Opcode::Ping, payload.len() as u64).with_mask(mask);
        let (hdr_buf, hdr_len) = hdr.encode_to_buf()?;
        let mut wire = payload;
        if let Some(m) = mask {
            apply_mask(m, &mut wire);
        }
        Ok(write_atomic(out, |s| {
            s.try_extend_from_slice(&hdr_buf[..hdr_len])?;
            s.try_extend_from_slice(&wire)
        })?)
    }
    /// Resets keepalive timers to `now_ms` while preserving configuration.
    #[inline(always)]
    pub fn reset(&mut self, now_ms: u64) {
        (self.last_activity_ms, self.ping_sent_at_ms, self.timed_out) = (now_ms, None, false);
    }
}
