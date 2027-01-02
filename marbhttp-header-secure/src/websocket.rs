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

use crate::{
    _swar::{scan_comma_outside_quotes, scan_quoted_end},
    base64, doc_err_enum, ensure, eq_ascii_ci_fast, is_ctl_byte, is_tchar, scan_quoted_checked, scan_tchar_end,
    sink::write_atomic,
    skip_ows, skip_ows_comma, trim_ows, value_control_free, ByteSink, SinkOverflow,
};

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
        let (end, item_canon) = match item_end(s, start) {
            Ok(res) => res,
            Err(e) => return Err(classify_ws_err(s, e)),
        };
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
trait WsWriter {
    type Err;
    fn push_bytes(&mut self, b: &[u8]) -> Result<(), Self::Err>;
    fn push_byte(&mut self, b: u8) -> Result<(), Self::Err>;
}
impl<S: ByteSink + ?Sized> WsWriter for S {
    type Err = SinkOverflow;
    #[inline(always)]
    fn push_bytes(&mut self, b: &[u8]) -> Result<(), SinkOverflow> {
        self.try_extend_from_slice(b)
    }
    #[inline(always)]
    fn push_byte(&mut self, b: u8) -> Result<(), SinkOverflow> {
        self.try_push(b)
    }
}
struct FmtWsWriter<'a, 'b>(&'a mut fmt::Formatter<'b>);
impl WsWriter for FmtWsWriter<'_, '_> {
    type Err = fmt::Error;
    #[inline(always)]
    fn push_bytes(&mut self, b: &[u8]) -> fmt::Result {
        self.0.write_str(core::str::from_utf8(b).unwrap_or(""))
    }
    #[inline(always)]
    fn push_byte(&mut self, b: u8) -> fmt::Result {
        let buf = [b];
        self.push_bytes(&buf)
    }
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
                encode_ws_list(out, self.raw.len(), $pad, |s| self.write_to(s))
            }
        }
        impl fmt::Display for $ty<'_> {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                crate::ret_if!(self.canonical, f.write_str(core::str::from_utf8(self.raw).unwrap_or("")));
                self.write_to(&mut FmtWsWriter(f))
            }
        }
    };
}
#[doc = "Single protocol entry (`protocol-name [\"/\" protocol-version]`) in an RFC 9110 §7.8 `Upgrade` header."]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct UpgradeProtocol<'a> {
    #[doc = "Validated `tchar` protocol name (e.g. `b\"websocket\"` or `b\"h2c\"`)."]
    pub name: &'a [u8],
    #[doc = "Optional validated `tchar` protocol version (e.g. `Some(b\"2.0\")` in `HTTP/2.0`)."]
    pub version: Option<&'a [u8]>,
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
        let (s, i) = (self.rest, skip_ows_comma(self.rest, 0));
        if i >= s.len() {
            self.rest = b"";
            return None;
        }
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
    fn write_to<W: WsWriter + ?Sized>(&self, w: &mut W) -> Result<(), W::Err> {
        for (idx, p) in self.iter().enumerate() {
            if idx > 0 {
                w.push_bytes(b", ")?;
            }
            w.push_bytes(p.name)?;
            if let Some(v) = p.version {
                w.push_byte(b'/')?;
                w.push_bytes(v)?;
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
        let (s, i) = (self.rest, skip_ows_comma(self.rest, 0));
        if i >= s.len() {
            self.rest = b"";
            return None;
        }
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
    fn write_to<W: WsWriter + ?Sized>(&self, w: &mut W) -> Result<(), W::Err> {
        for (idx, tok) in self.iter().enumerate() {
            if idx > 0 {
                w.push_bytes(b", ")?;
            }
            w.push_bytes(tok)?;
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
    let mut prev_end = ne;
    let mut i = skip_ows(s, ne);
    let mut canonical = i == prev_end;
    while i < s.len() && s[i] == b';' {
        let semi = i;
        i = skip_ows(s, semi + 1);
        if i != semi + 2 || s.get(semi + 1) != Some(&b' ') {
            canonical = false;
        }
        let pne = scan_tchar_end(s, i);
        ensure!(pne > i, WebSocketError::InvalidExtension);
        prev_end = pne;
        i = skip_ows(s, pne);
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
            prev_end = ve;
            i = skip_ows(s, ve);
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
        let (s, i) = (self.rest, skip_ows_comma(self.rest, 0));
        if i >= s.len() {
            self.rest = b"";
            return None;
        }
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
    fn write_to<W: WsWriter + ?Sized>(&self, w: &mut W) -> Result<(), W::Err> {
        for (idx, ext) in self.iter().enumerate() {
            if idx > 0 {
                w.push_bytes(b", ")?;
            }
            w.push_bytes(ext.name)?;
            for p in ext.params() {
                w.push_bytes(b"; ")?;
                w.push_bytes(p.name)?;
                if let Some(v) = p.value {
                    w.push_byte(b'=')?;
                    if p.quoted {
                        w.push_byte(b'"')?;
                        w.push_bytes(v)?;
                        w.push_byte(b'"')?;
                    } else {
                        w.push_bytes(v)?;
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
        InvalidUtf8 => "Text frame or Close reason payload contained invalid UTF-8.", "invalid UTF-8 in WebSocket payload";
        InvalidClosePayload => "Close frame payload had length 1 or an invalid RFC 6455 §7.4.1 status code.", "invalid WebSocket close payload";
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

/// Endpoint role governing RFC 6455 §5.1 frame masking enforcement.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum WsRole {
    /// Server endpoint: incoming frames from clients MUST be masked.
    Server,
    /// Client endpoint: incoming frames from servers MUST NOT be masked.
    Client,
}

/// Configuration for [`WsFrameDecoder`].
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct WsFrameConfig {
    /// Local endpoint role (determines required MASK bit on incoming frames).
    pub role: WsRole,
    /// Whether RFC 7692 `permessage-deflate` (RSV1 on initial data frames) was negotiated.
    pub allow_rsv1: bool,
    /// Maximum allowed payload size of a single frame in bytes.
    pub max_frame_payload: u64,
    /// Maximum allowed cumulative payload size of a fragmented message in bytes.
    pub max_message_payload: u64,
}
impl WsFrameConfig {
    /// Creates a strict configuration for `role` with RFC 7692 RSV1 disabled and default limits.
    #[inline]
    pub const fn new(role: WsRole) -> Self {
        Self { role, allow_rsv1: false, max_frame_payload: DEFAULT_MAX_FRAME_PAYLOAD, max_message_payload: DEFAULT_MAX_MESSAGE_PAYLOAD }
    }
    crate::const_setters! {
        /// Enables or disables RFC 7692 `permessage-deflate` RSV1 bit negotiation on initial data frames.
        with_allow_rsv1(allow: bool) => allow_rsv1 = allow,
        /// Sets the maximum single-frame payload size in bytes.
        with_max_frame_payload(limit: u64) => max_frame_payload = limit,
        /// Sets the maximum cumulative message payload size in bytes.
        with_max_message_payload(limit: u64) => max_message_payload = limit,
    }
}

/// Decoded RFC 6455 §5.2 WebSocket wire frame header.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct FrameHeader {
    /// Final fragment flag (`FIN`).
    pub fin: bool,
    /// Reserved bit 1 (`RSV1`; set on initial data frame when `permessage-deflate` is active).
    pub rsv1: bool,
    /// Reserved bit 2 (`RSV2`; must be `false`).
    pub rsv2: bool,
    /// Reserved bit 3 (`RSV3`; must be `false`).
    pub rsv3: bool,
    /// Frame opcode.
    pub opcode: Opcode,
    /// Optional 4-byte masking key (`Some` iff wire `MASK` bit is `1`).
    pub mask: Option<[u8; 4]>,
    /// Decoded payload length in bytes (`<= 2^63 - 1`).
    pub payload_len: u64,
}

/// Incremental result of [`FrameHeader::decode`] or [`WsFrameDecoder::decode_header`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FrameHeaderStatus {
    /// Complete validated frame header and total header bytes consumed (`2..=14`).
    Complete(FrameHeader, usize),
    /// More bytes are needed; value is the minimum additional bytes required beyond `input.len()`.
    Partial(usize),
}

impl FrameHeader {
    /// Constructs a new unmasked, uncompressed final frame header with `RSV1..3 = false`.
    #[inline]
    pub const fn new(fin: bool, opcode: Opcode, payload_len: u64) -> Self {
        Self { fin, rsv1: false, rsv2: false, rsv3: false, opcode, mask: None, payload_len }
    }
    crate::const_setters! {
        /// Sets the `RSV1` bit (for RFC 7692 `permessage-deflate` initial data frames).
        with_rsv1(rsv1: bool) => rsv1 = rsv1,
        /// Sets or clears the 4-byte masking key.
        with_mask(mask: Option<[u8; 4]>) => mask = mask,
    }
    /// Returns the exact encoded wire length of this header (`2..=14` bytes).
    #[inline]
    pub const fn encoded_len(&self) -> usize {
        let ext = if self.payload_len <= 125 {
            0
        } else if self.payload_len <= u16::MAX as u64 {
            2
        } else {
            8
        };
        2 + ext + if self.mask.is_some() { 4 } else { 0 }
    }
    /// Validates RFC 6455 header invariants and encodes this header minimally into `out`.
    #[inline]
    pub fn encode<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, WsFrameError> {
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
        let mut pos = 2usize;
        if self.payload_len <= 125 {
            buf[1] = mask_bit | (self.payload_len as u8);
        } else if self.payload_len <= u16::MAX as u64 {
            buf[1] = mask_bit | 126;
            buf[2..4].copy_from_slice(&(self.payload_len as u16).to_be_bytes());
            pos = 4;
        } else {
            buf[1] = mask_bit | 127;
            buf[2..10].copy_from_slice(&self.payload_len.to_be_bytes());
            pos = 10;
        }
        if let Some(m) = self.mask {
            buf[pos..pos + 4].copy_from_slice(&m);
            pos += 4;
        }
        out.try_extend_from_slice(&buf[..pos])?;
        Ok(pos)
    }
    /// Incrementally decodes and validates an RFC 6455 frame header from `input`.
    ///
    /// When `allow_rsv1` is `true`, `RSV1` is permitted on initial `Text`/`Binary` frames
    /// (RFC 7692 `permessage-deflate`) and remains forbidden on control and continuation frames.
    #[inline]
    pub fn decode(input: &[u8], allow_rsv1: bool) -> Result<FrameHeaderStatus, WsFrameError> {
        if input.len() < 2 {
            return Ok(FrameHeaderStatus::Partial(2 - input.len()));
        }
        let (b0, b1) = (input[0], input[1]);
        let fin = (b0 & 0x80) != 0;
        let rsv1 = (b0 & 0x40) != 0;
        let rsv2 = (b0 & 0x20) != 0;
        let rsv3 = (b0 & 0x10) != 0;
        let opcode = Opcode::from_u8(b0)?;
        ensure!(!rsv2 && !rsv3, WsFrameError::InvalidRsvBits);
        if rsv1 {
            ensure!(allow_rsv1 && !opcode.is_control() && opcode != Opcode::Continuation, WsFrameError::InvalidRsvBits);
        }
        let masked = (b1 & 0x80) != 0;
        let len7 = b1 & 0x7F;
        if opcode.is_control() {
            ensure!(fin, WsFrameError::FragmentedControlFrame);
            ensure!(len7 <= MAX_CONTROL_PAYLOAD as u8, WsFrameError::ControlFrameTooLarge);
        }
        let ext_len: usize = match len7 {
            126 => 2,
            127 => 8,
            _ => 0,
        };
        let mask_len: usize = if masked { 4 } else { 0 };
        let hdr_len = 2 + ext_len + mask_len;
        if input.len() < hdr_len {
            return Ok(FrameHeaderStatus::Partial(hdr_len - input.len()));
        }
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
        let mask = masked.then(|| {
            let off = 2 + ext_len;
            [input[off], input[off + 1], input[off + 2], input[off + 3]]
        });
        Ok(FrameHeaderStatus::Complete(Self { fin, rsv1, rsv2, rsv3, opcode, mask, payload_len }, hdr_len))
    }
}

/// Applies RFC 6455 §5.3 XOR masking in place using an O(n/8) 64-bit SWAR loop (`#![forbid(unsafe_code)]`).
///
/// Handles arbitrary slice lengths and unaligned prefix/suffix bytes identically to byte-wise XOR.
#[inline]
pub fn apply_mask(mask: [u8; 4], payload: &mut [u8]) {
    let mask64 = u64::from_ne_bytes([mask[0], mask[1], mask[2], mask[3], mask[0], mask[1], mask[2], mask[3]]);
    let (chunks, tail) = payload.as_chunks_mut::<8>();
    for chunk in chunks {
        let word = u64::from_ne_bytes(*chunk) ^ mask64;
        *chunk = word.to_ne_bytes();
    }
    for (i, byte) in tail.iter_mut().enumerate() {
        *byte ^= mask[i & 3];
    }
}

/// Applies RFC 6455 §5.3 XOR masking in place starting at byte `offset` within the frame payload.
///
/// Useful for streaming/chunked payload unmasking without coalescing fragments.
#[inline]
pub fn apply_mask_offset(mask: [u8; 4], offset: usize, payload: &mut [u8]) {
    let rot = offset & 3;
    let rotated = [mask[rot], mask[(rot + 1) & 3], mask[(rot + 2) & 3], mask[(rot + 3) & 3]];
    apply_mask(rotated, payload);
}

/// Returns `true` if `code` is a valid RFC 6455 §7.4.1 / IANA WebSocket close status code on the wire.
#[inline]
pub const fn is_valid_close_code(code: u16) -> bool {
    matches!(code, 1000..=1003 | 1007..=1014 | 3000..=4999)
}

/// Parses and validates an RFC 6455 §5.5.1 `Close` frame payload (`0` bytes or `2..=125` bytes).
///
/// Returns `Ok(None)` for an empty close payload, or `Ok(Some((status_code, reason_utf8)))`.
#[inline]
pub fn parse_close_payload(payload: &[u8]) -> Result<Option<(u16, &str)>, WsFrameError> {
    if payload.is_empty() {
        return Ok(None);
    }
    ensure!(payload.len() <= MAX_CONTROL_PAYLOAD, WsFrameError::ControlFrameTooLarge);
    ensure!(payload.len() >= 2, WsFrameError::InvalidClosePayload);
    let code = u16::from_be_bytes([payload[0], payload[1]]);
    ensure!(is_valid_close_code(code), WsFrameError::InvalidClosePayload);
    let reason = core::str::from_utf8(&payload[2..]).map_err(|_| WsFrameError::InvalidUtf8)?;
    Ok(Some((code, reason)))
}

/// O(1)-state incremental RFC 3629 UTF-8 validator (`no_std`, `#![forbid(unsafe_code)]`).
///
/// Uses `core::str::from_utf8` on whole chunks with a 4-byte carry buffer for multi-byte sequences
/// split across frame or buffer boundaries.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Utf8Validator {
    pending: [u8; 4],
    pending_len: u8,
}
impl Utf8Validator {
    /// Creates a fresh incremental UTF-8 validator.
    #[inline(always)]
    pub const fn new() -> Self {
        Self { pending: [0; 4], pending_len: 0 }
    }
    /// Resets the validator state for reuse.
    #[inline(always)]
    pub const fn reset(&mut self) {
        self.pending_len = 0;
    }
    /// Returns `true` if no incomplete multi-byte UTF-8 sequence is buffered.
    #[inline(always)]
    pub const fn is_complete(&self) -> bool {
        self.pending_len == 0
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
                    self.pending_len = 0;
                    chunk = &chunk[take..];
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
                if e.error_len().is_some() {
                    return Err(WsFrameError::InvalidUtf8);
                }
                let rem = &chunk[e.valid_up_to()..];
                ensure!(rem.len() <= 3, WsFrameError::InvalidUtf8);
                self.pending[..rem.len()].copy_from_slice(rem);
                self.pending_len = rem.len() as u8;
                Ok(())
            }
        }
    }
    /// Finalizes UTF-8 validation at the end of a message, rejecting trailing truncated code points.
    #[inline(always)]
    pub const fn finish(&self) -> Result<(), WsFrameError> {
        if self.pending_len == 0 {
            Ok(())
        } else {
            Err(WsFrameError::InvalidUtf8)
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
            let need = (2 - self.seen) as usize;
            let take = need.min(chunk.len());
            let s = self.seen as usize;
            self.code_bytes[s..s + take].copy_from_slice(&chunk[..take]);
            self.seen += take as u8;
            chunk = &chunk[take..];
            if self.seen == 2 {
                let code = u16::from_be_bytes(self.code_bytes);
                ensure!(is_valid_close_code(code), WsFrameError::InvalidClosePayload);
            }
        }
        self.utf8.push(chunk)
    }
    #[inline]
    fn finish(&mut self) -> Result<(), WsFrameError> {
        ensure!(self.seen != 1, WsFrameError::InvalidClosePayload);
        self.utf8.finish()?;
        self.reset();
        Ok(())
    }
}

/// Zero-copy, O(1)-memory RFC 6455 streaming WebSocket frame & fragmentation decoder.
///
/// Tracks fragmented `Text`/`Binary` messages, permits interleaved control frames (`Ping`, `Pong`, `Close`),
/// enforces client/server masking rules and RFC 7692 `RSV1` negotiation, and validates UTF-8 incrementally
/// for uncompressed `Text` messages and `Close` reason phrases.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WsFrameDecoder {
    config: WsFrameConfig,
    active: ActiveMessage,
    message_bytes: u64,
    text_utf8: Utf8Validator,
    close_state: CloseState,
}
impl WsFrameDecoder {
    /// Creates a new [`WsFrameDecoder`] from `config`.
    #[inline]
    pub const fn new(config: WsFrameConfig) -> Self {
        Self { config, active: ActiveMessage::None, message_bytes: 0, text_utf8: Utf8Validator::new(), close_state: CloseState { code_bytes: [0; 2], seen: 0, utf8: Utf8Validator::new() } }
    }
    crate::pub_getters! {
        #[inline(always)] const config(&self) -> &WsFrameConfig => &self.config, "Returns the active [`WsFrameConfig`].";
        #[inline(always)] const is_fragmented(&self) -> bool => !matches!(self.active, ActiveMessage::None), "Returns `true` if a fragmented data message is currently in progress.";
        #[inline(always)] const is_message_compressed(&self) -> bool => matches!(self.active, ActiveMessage::Text { compressed: true } | ActiveMessage::Binary { compressed: true }),
            "Returns `true` if the active fragmented message has RFC 7692 `RSV1` (`permessage-deflate`) set.";
        #[inline(always)] const message_bytes(&self) -> u64 => self.message_bytes, "Returns the cumulative payload bytes accepted for the current data message.";
    }
    /// Resets fragmentation and UTF-8 validation state while preserving configuration.
    #[inline]
    pub fn reset(&mut self) {
        self.active = ActiveMessage::None;
        self.message_bytes = 0;
        self.text_utf8.reset();
        self.close_state.reset();
    }
    /// Incrementally decodes and validates the next wire frame header, updating fragmentation state.
    #[inline]
    pub fn decode_header(&mut self, input: &[u8]) -> Result<FrameHeaderStatus, WsFrameError> {
        let (hdr, consumed) = match FrameHeader::decode(input, self.config.allow_rsv1)? {
            FrameHeaderStatus::Complete(h, n) => (h, n),
            FrameHeaderStatus::Partial(need) => return Ok(FrameHeaderStatus::Partial(need)),
        };
        match self.config.role {
            WsRole::Server => ensure!(hdr.mask.is_some(), WsFrameError::UnmaskedClientFrame),
            WsRole::Client => ensure!(hdr.mask.is_none(), WsFrameError::MaskedServerFrame),
        }
        ensure!(hdr.payload_len <= self.config.max_frame_payload, WsFrameError::PayloadTooLarge);
        if hdr.opcode.is_control() {
            if hdr.opcode == Opcode::Close {
                self.close_state.reset();
            }
            return Ok(FrameHeaderStatus::Complete(hdr, consumed));
        }
        match (self.active, hdr.opcode) {
            (ActiveMessage::None, Opcode::Continuation) => return Err(WsFrameError::UnexpectedContinuation),
            (ActiveMessage::Text { .. } | ActiveMessage::Binary { .. }, Opcode::Text | Opcode::Binary) => return Err(WsFrameError::ExpectedContinuation),
            (ActiveMessage::None, Opcode::Text) => {
                ensure!(hdr.payload_len <= self.config.max_message_payload, WsFrameError::PayloadTooLarge);
                self.message_bytes = hdr.payload_len;
                self.text_utf8.reset();
                self.active = ActiveMessage::Text { compressed: hdr.rsv1 };
            }
            (ActiveMessage::None, Opcode::Binary) => {
                ensure!(hdr.payload_len <= self.config.max_message_payload, WsFrameError::PayloadTooLarge);
                self.message_bytes = hdr.payload_len;
                self.active = ActiveMessage::Binary { compressed: hdr.rsv1 };
            }
            (ActiveMessage::Text { .. } | ActiveMessage::Binary { .. }, Opcode::Continuation) => {
                let next_total = self.message_bytes.checked_add(hdr.payload_len).ok_or(WsFrameError::PayloadTooLarge)?;
                ensure!(next_total <= self.config.max_message_payload, WsFrameError::PayloadTooLarge);
                self.message_bytes = next_total;
            }
            (_, Opcode::Close | Opcode::Ping | Opcode::Pong) => {}
        }
        if hdr.fin && hdr.payload_len == 0 {
            if matches!(self.active, ActiveMessage::Text { compressed: false }) {
                self.text_utf8.finish()?;
            }
            self.active = ActiveMessage::None;
            self.message_bytes = 0;
            self.text_utf8.reset();
        }
        Ok(FrameHeaderStatus::Complete(hdr, consumed))
    }
    /// Incrementally validates an unmasked payload slice for `header`.
    ///
    /// Pass `is_final_chunk = true` on the last slice of this frame (or with `chunk = b""` for empty frames).
    /// Uncompressed `Text` messages are validated incrementally across fragments; `Close` frames are
    /// validated independently so interleaved `Close` frames do not disturb active `Text` state.
    #[inline]
    pub fn validate_payload_chunk(&mut self, header: &FrameHeader, chunk: &[u8], is_final_chunk: bool) -> Result<(), WsFrameError> {
        if header.opcode == Opcode::Close {
            self.close_state.push(chunk)?;
            if is_final_chunk {
                self.close_state.finish()?;
            }
            return Ok(());
        }
        if header.opcode.is_control() {
            return Ok(());
        }
        if matches!(self.active, ActiveMessage::Text { compressed: false }) {
            self.text_utf8.push(chunk)?;
            if header.fin && is_final_chunk {
                self.text_utf8.finish()?;
            }
        }
        if header.fin && is_final_chunk {
            self.active = ActiveMessage::None;
            self.message_bytes = 0;
            self.text_utf8.reset();
        }
        Ok(())
    }
}
