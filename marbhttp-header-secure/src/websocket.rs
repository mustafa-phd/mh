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
#[inline(always)]
fn trim_ws_input(input: &[u8]) -> Result<&[u8], WebSocketError> {
    let s = trim_ows(input);
    ensure!(!s.is_empty(), WebSocketError::Empty);
    Ok(s)
}
#[inline]
fn parse_ws_list(input: &[u8], err: WebSocketError, mut item_end: impl FnMut(&[u8], usize) -> Result<usize, WebSocketError>) -> Result<&[u8], WebSocketError> {
    let s = trim_ws_input(input)?;
    let (mut i, mut count) = (0usize, 0usize);
    while i < s.len() {
        i = skip_ows_comma(s, i);
        if i >= s.len() {
            break;
        }
        let end = match item_end(s, i) {
            Ok(e) => e,
            Err(e) => return Err(classify_ws_err(s, e)),
        };
        i = skip_ows(s, end);
        count += 1;
        if i < s.len() {
            if s[i] != b',' {
                return Err(classify_ws_err(s, err));
            }
            i += 1;
        }
    }
    ensure!(count > 0, WebSocketError::Empty);
    Ok(s)
}
#[inline]
fn validate_b64_fixed<const N: usize>(input: &[u8], expected_pad: usize, invalid_err: WebSocketError) -> Result<[u8; N], WebSocketError> {
    let s = trim_ws_input(input)?;
    if !base64::is_valid_standard_fixed(s, N, expected_pad) {
        return Err(classify_ws_err(s, invalid_err));
    }
    let mut out = [0u8; N];
    out.copy_from_slice(s);
    Ok(out)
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
}
impl<'a> Upgrade<'a> {
    #[doc = "Returns a canonical `Upgrade: websocket` header value."]
    #[inline(always)]
    pub const fn websocket() -> Upgrade<'static> {
        Upgrade { raw: b"websocket" }
    }
    #[doc = "Parses and validates an RFC 9110 §7.8 `Upgrade` protocol list."]
    pub fn parse(input: &'a [u8]) -> Result<Self, WebSocketError> {
        Ok(Self {
            raw: parse_ws_list(input, WebSocketError::InvalidProtocol, |s, i| {
                let mut e = scan_tchar_end(s, i);
                ensure!(e > i, WebSocketError::InvalidProtocol);
                if e < s.len() && s[e] == b'/' {
                    let vs = e + 1;
                    e = scan_tchar_end(s, vs);
                    ensure!(e > vs, WebSocketError::InvalidProtocol);
                }
                Ok(e)
            })?,
        })
    }
    #[doc = "Returns the validated raw wire slice."]
    #[inline(always)]
    pub const fn as_bytes(&self) -> &'a [u8] {
        self.raw
    }
    #[doc = "Returns a zero-copy iterator over listed [`UpgradeProtocol`] entries."]
    #[inline(always)]
    pub const fn iter(&self) -> UpgradeIter<'a> {
        UpgradeIter { rest: self.raw }
    }
    #[doc = "Returns `true` if `name` matches any listed protocol name (ASCII case-insensitive)."]
    #[inline]
    pub fn contains(&self, name: &[u8]) -> bool {
        self.iter().any(|p| eq_ascii_ci_fast(p.name, name))
    }
    #[doc = "Returns `true` if the RFC 6455 `websocket` upgrade token (with no version suffix) is present."]
    #[inline]
    pub fn contains_websocket(&self) -> bool {
        self.iter().any(|p| p.version.is_none() && eq_ascii_ci_fast(p.name, b"websocket"))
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
    #[doc = "Transactionally encodes this `Upgrade` header value into `out` in canonical `\", \"` form."]
    #[inline]
    pub fn encode<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, SinkOverflow> {
        if out.is_unbounded() {
            out.reserve(self.raw.len().saturating_add(8));
        }
        write_atomic(out, |s| self.write_to(s))
    }
}
impl fmt::Display for Upgrade<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.write_to(&mut FmtWsWriter(f))
    }
}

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
static WS_GUID_WORDS: [u32; 10] = {
    let mut w = [0u32; 10];
    let mut i = 0usize;
    while i < 9 {
        w[i] = u32::from_be_bytes([WS_GUID[i * 4], WS_GUID[i * 4 + 1], WS_GUID[i * 4 + 2], WS_GUID[i * 4 + 3]]);
        i += 1;
    }
    w[9] = 0x8000_0000;
    w
};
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
    ($w:ident, $i:expr) => {{
        let t = ($w[($i + 13) & 15] ^ $w[($i + 8) & 15] ^ $w[($i + 2) & 15] ^ $w[$i & 15]).rotate_left(1);
        $w[$i & 15] = t;
        t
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
#[inline]
fn sha1_compress_block0(state: &mut [u32; 5], w: &mut [u32; 16]) {
    const K0: u32 = 0x5A82_7999;
    const K1: u32 = 0x6ED9_EBA1;
    const K2: u32 = 0x8F1B_BCDC;
    const K3: u32 = 0xCA62_C1D6;
    let [mut a, mut b, mut c, mut d, mut e] = *state;
    let mut i = 0usize;
    while i < 15 {
        sha1_r0!(a, b, c, d, e, w[i].wrapping_add(K0));
        sha1_r0!(e, a, b, c, d, w[i + 1].wrapping_add(K0));
        sha1_r0!(d, e, a, b, c, w[i + 2].wrapping_add(K0));
        sha1_r0!(c, d, e, a, b, w[i + 3].wrapping_add(K0));
        sha1_r0!(b, c, d, e, a, w[i + 4].wrapping_add(K0));
        i += 5;
    }
    sha1_r0!(a, b, c, d, e, w[15].wrapping_add(K0));
    sha1_r0!(e, a, b, c, d, sha1_sched!(w, 16).wrapping_add(K0));
    sha1_r0!(d, e, a, b, c, sha1_sched!(w, 17).wrapping_add(K0));
    sha1_r0!(c, d, e, a, b, sha1_sched!(w, 18).wrapping_add(K0));
    sha1_r0!(b, c, d, e, a, sha1_sched!(w, 19).wrapping_add(K0));
    i = 20;
    while i < 40 {
        sha1_r1!(a, b, c, d, e, sha1_sched!(w, i).wrapping_add(K1));
        sha1_r1!(e, a, b, c, d, sha1_sched!(w, i + 1).wrapping_add(K1));
        sha1_r1!(d, e, a, b, c, sha1_sched!(w, i + 2).wrapping_add(K1));
        sha1_r1!(c, d, e, a, b, sha1_sched!(w, i + 3).wrapping_add(K1));
        sha1_r1!(b, c, d, e, a, sha1_sched!(w, i + 4).wrapping_add(K1));
        i += 5;
    }
    while i < 60 {
        sha1_r2!(a, b, c, d, e, sha1_sched!(w, i).wrapping_add(K2));
        sha1_r2!(e, a, b, c, d, sha1_sched!(w, i + 1).wrapping_add(K2));
        sha1_r2!(d, e, a, b, c, sha1_sched!(w, i + 2).wrapping_add(K2));
        sha1_r2!(c, d, e, a, b, sha1_sched!(w, i + 3).wrapping_add(K2));
        sha1_r2!(b, c, d, e, a, sha1_sched!(w, i + 4).wrapping_add(K2));
        i += 5;
    }
    while i < 80 {
        sha1_r1!(a, b, c, d, e, sha1_sched!(w, i).wrapping_add(K3));
        sha1_r1!(e, a, b, c, d, sha1_sched!(w, i + 1).wrapping_add(K3));
        sha1_r1!(d, e, a, b, c, sha1_sched!(w, i + 2).wrapping_add(K3));
        sha1_r1!(c, d, e, a, b, sha1_sched!(w, i + 3).wrapping_add(K3));
        sha1_r1!(b, c, d, e, a, sha1_sched!(w, i + 4).wrapping_add(K3));
        i += 5;
    }
    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
    state[4] = state[4].wrapping_add(e);
}
#[inline]
fn sha1_compress_precomputed(state: &mut [u32; 5], wk: &[u32; 80]) {
    let [mut a, mut b, mut c, mut d, mut e] = *state;
    let mut i = 0usize;
    while i < 20 {
        sha1_r0!(a, b, c, d, e, wk[i]);
        sha1_r0!(e, a, b, c, d, wk[i + 1]);
        sha1_r0!(d, e, a, b, c, wk[i + 2]);
        sha1_r0!(c, d, e, a, b, wk[i + 3]);
        sha1_r0!(b, c, d, e, a, wk[i + 4]);
        i += 5;
    }
    while i < 40 {
        sha1_r1!(a, b, c, d, e, wk[i]);
        sha1_r1!(e, a, b, c, d, wk[i + 1]);
        sha1_r1!(d, e, a, b, c, wk[i + 2]);
        sha1_r1!(c, d, e, a, b, wk[i + 3]);
        sha1_r1!(b, c, d, e, a, wk[i + 4]);
        i += 5;
    }
    while i < 60 {
        sha1_r2!(a, b, c, d, e, wk[i]);
        sha1_r2!(e, a, b, c, d, wk[i + 1]);
        sha1_r2!(d, e, a, b, c, wk[i + 2]);
        sha1_r2!(c, d, e, a, b, wk[i + 3]);
        sha1_r2!(b, c, d, e, a, wk[i + 4]);
        i += 5;
    }
    while i < 80 {
        sha1_r1!(a, b, c, d, e, wk[i]);
        sha1_r1!(e, a, b, c, d, wk[i + 1]);
        sha1_r1!(d, e, a, b, c, wk[i + 2]);
        sha1_r1!(c, d, e, a, b, wk[i + 3]);
        sha1_r1!(b, c, d, e, a, wk[i + 4]);
        i += 5;
    }
    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
    state[4] = state[4].wrapping_add(e);
}
#[inline]
fn sha1_ws_accept_digest(key: &[u8; 24]) -> [u8; 20] {
    let mut w0 = [0u32; 16];
    w0[0] = u32::from_be_bytes([key[0], key[1], key[2], key[3]]);
    w0[1] = u32::from_be_bytes([key[4], key[5], key[6], key[7]]);
    w0[2] = u32::from_be_bytes([key[8], key[9], key[10], key[11]]);
    w0[3] = u32::from_be_bytes([key[12], key[13], key[14], key[15]]);
    w0[4] = u32::from_be_bytes([key[16], key[17], key[18], key[19]]);
    w0[5] = u32::from_be_bytes([key[20], key[21], key[22], key[23]]);
    w0[6..16].copy_from_slice(&WS_GUID_WORDS);
    let mut state = [0x6745_2301u32, 0xEFCD_AB89, 0x98BA_DCFE, 0x1032_5476, 0xC3D2_E1F0];
    sha1_compress_block0(&mut state, &mut w0);
    sha1_compress_precomputed(&mut state, &WS_ACCEPT_W1_K);
    let mut digest = [0u8; 20];
    digest[0..4].copy_from_slice(&state[0].to_be_bytes());
    digest[4..8].copy_from_slice(&state[1].to_be_bytes());
    digest[8..12].copy_from_slice(&state[2].to_be_bytes());
    digest[12..16].copy_from_slice(&state[3].to_be_bytes());
    digest[16..20].copy_from_slice(&state[4].to_be_bytes());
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
impl From<SecWebSocketKey> for SecWebSocketAccept {
    #[inline]
    fn from(key: SecWebSocketKey) -> Self {
        Self::from_key(key)
    }
}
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
        if s != b"13" {
            return Err(classify_ws_err(s, WebSocketError::InvalidVersion));
        }
        Ok(Self::V13)
    }
    #[doc = "Returns the numeric version (`13`)."]
    #[inline(always)]
    pub const fn as_u8(self) -> u8 {
        self.0
    }
    #[doc = "Returns the wire bytes (`b\"13\"`)."]
    #[inline(always)]
    pub const fn as_bytes(self) -> &'static [u8] {
        b"13"
    }
    #[doc = "Encodes this version into `out`."]
    #[inline]
    pub fn encode<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, SinkOverflow> {
        out.try_extend_from_slice(self.as_bytes())?;
        Ok(2)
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
}
impl<'a> SecWebSocketProtocol<'a> {
    #[doc = "Parses and validates a non-empty comma-separated `Sec-WebSocket-Protocol` token list."]
    pub fn parse(input: &'a [u8]) -> Result<Self, WebSocketError> {
        Ok(Self {
            raw: parse_ws_list(input, WebSocketError::InvalidSubprotocol, |s, i| {
                let e = scan_tchar_end(s, i);
                ensure!(e > i, WebSocketError::InvalidSubprotocol);
                Ok(e)
            })?,
        })
    }
    #[doc = "Validates a single subprotocol token (e.g. for server `101 Switching Protocols` responses)."]
    #[inline]
    pub fn single(token: &'a [u8]) -> Result<Self, WebSocketError> {
        ensure!(!token.is_empty(), WebSocketError::Empty);
        if !is_tchar(token) {
            return Err(classify_ws_err(token, WebSocketError::InvalidSubprotocol));
        }
        Ok(Self { raw: token })
    }
    #[doc = "Returns the validated raw wire slice."]
    #[inline(always)]
    pub const fn as_bytes(&self) -> &'a [u8] {
        self.raw
    }
    #[doc = "Returns a zero-copy iterator over offered subprotocol tokens."]
    #[inline(always)]
    pub const fn iter(&self) -> SecWebSocketProtocolIter<'a> {
        SecWebSocketProtocolIter { rest: self.raw }
    }
    #[doc = "Returns `true` if `protocol` is listed (case-sensitive per RFC 6455 §11.3.4)."]
    #[inline]
    pub fn contains(&self, protocol: &[u8]) -> bool {
        self.iter().any(|p| p == protocol)
    }
    #[cold]
    #[inline(never)]
    fn negotiate_indexed(&self, supported: &[&[u8]]) -> Option<&'a [u8]> {
        let seed = crate::_swar::next_intmap_seed();
        if supported.len() <= 64 {
            let mut tab = [0u8; 128];
            for (idx, &proto) in supported.iter().enumerate() {
                let mut slot = (crate::hash_bytes_wy::<false>(proto, seed) as usize) & 127;
                loop {
                    let cur = tab[slot];
                    if cur == 0 {
                        tab[slot] = (idx + 1) as u8;
                        break;
                    } else if supported[(cur - 1) as usize] == proto {
                        break;
                    }
                    slot = (slot + 1) & 127;
                }
            }
            return self.iter().find(|&p| {
                let mut slot = (crate::hash_bytes_wy::<false>(p, seed) as usize) & 127;
                loop {
                    let cur = tab[slot];
                    if cur == 0 {
                        return false;
                    } else if supported[(cur - 1) as usize] == p {
                        return true;
                    }
                    slot = (slot + 1) & 127;
                }
            });
        }
        if supported.len() <= 256 {
            let mut tab = [0u16; 512];
            for (idx, &proto) in supported.iter().enumerate() {
                let mut slot = (crate::hash_bytes_wy::<false>(proto, seed) as usize) & 511;
                loop {
                    let cur = tab[slot];
                    if cur == 0 {
                        tab[slot] = (idx + 1) as u16;
                        break;
                    } else if supported[(cur - 1) as usize] == proto {
                        break;
                    }
                    slot = (slot + 1) & 511;
                }
            }
            return self.iter().find(|&p| {
                let mut slot = (crate::hash_bytes_wy::<false>(p, seed) as usize) & 511;
                loop {
                    let cur = tab[slot];
                    if cur == 0 {
                        return false;
                    } else if supported[(cur - 1) as usize] == p {
                        return true;
                    }
                    slot = (slot + 1) & 511;
                }
            });
        }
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
        if supported.is_empty() {
            return None;
        }
        if supported.len() <= 8 {
            return self.iter().find(|p| supported.contains(p));
        }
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
    #[doc = "Transactionally encodes this `Sec-WebSocket-Protocol` value into `out` in canonical `\", \"` form."]
    #[inline]
    pub fn encode<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, SinkOverflow> {
        if out.is_unbounded() {
            out.reserve(self.raw.len().saturating_add(8));
        }
        write_atomic(out, |s| self.write_to(s))
    }
}
impl fmt::Display for SecWebSocketProtocol<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.write_to(&mut FmtWsWriter(f))
    }
}
#[doc = "Single parameter (`token [ \"=\" (token | quoted-string) ]`) of an RFC 6455 §9.1 WebSocket extension."]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WebSocketExtensionParam<'a> {
    #[doc = "Validated parameter name token."]
    pub name: &'a [u8],
    #[doc = "Optional parameter value (outer quotes stripped when `quoted` is `true`)."]
    pub value: Option<&'a [u8]>,
    #[doc = "Whether the wire value was a quoted-string."]
    pub quoted: bool,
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
    #[doc = "Returns a zero-copy iterator over this extension's parameters."]
    #[inline(always)]
    pub const fn params(&self) -> WebSocketExtensionParamIter<'a> {
        WebSocketExtensionParamIter { rest: self.params_raw }
    }
}
#[inline]
fn scan_extension_end(s: &[u8], start: usize) -> Result<(usize, usize), WebSocketError> {
    let ne = scan_tchar_end(s, start);
    ensure!(ne > start, WebSocketError::InvalidExtension);
    let mut i = skip_ows(s, ne);
    while i < s.len() && s[i] == b';' {
        i = skip_ows(s, i + 1);
        let pne = scan_tchar_end(s, i);
        ensure!(pne > i, WebSocketError::InvalidExtension);
        i = skip_ows(s, pne);
        if i < s.len() && s[i] == b'=' {
            i = skip_ows(s, i + 1);
            ensure!(i < s.len(), WebSocketError::InvalidExtension);
            i = skip_ows(
                s,
                if s[i] == b'"' {
                    scan_quoted_checked(s, i + 1, is_ctl_byte, WebSocketError::InvalidControlByte, WebSocketError::InvalidExtension)?.1
                } else {
                    let ve = scan_tchar_end(s, i);
                    ensure!(ve > i, WebSocketError::InvalidExtension);
                    ve
                },
            );
        }
    }
    Ok((ne, i))
}
#[inline(always)]
fn scan_extension_end_trusted(s: &[u8], start: usize) -> Option<(usize, usize)> {
    let ne = crate::scan_param_token_end_trusted(s, start);
    if ne == start {
        return None;
    }
    Some((ne, scan_comma_outside_quotes(s, ne)?))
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
}
impl<'a> SecWebSocketExtensions<'a> {
    #[doc = "Parses and validates an RFC 6455 §9.1 `Sec-WebSocket-Extensions` header value."]
    pub fn parse(input: &'a [u8]) -> Result<Self, WebSocketError> {
        Ok(Self { raw: parse_ws_list(input, WebSocketError::InvalidExtension, |s, i| Ok(scan_extension_end(s, i)?.1))? })
    }
    #[doc = "Returns the validated raw wire slice."]
    #[inline(always)]
    pub const fn as_bytes(&self) -> &'a [u8] {
        self.raw
    }
    #[doc = "Returns a zero-copy iterator over validated [`WebSocketExtension`] offers."]
    #[inline(always)]
    pub const fn iter(&self) -> SecWebSocketExtensionsIter<'a> {
        SecWebSocketExtensionsIter { rest: self.raw }
    }
    #[doc = "Returns `true` if an extension with exact token `name` is offered."]
    #[inline]
    pub fn contains(&self, name: &[u8]) -> bool {
        self.iter().any(|e| e.name == name)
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
    #[doc = "Transactionally encodes this `Sec-WebSocket-Extensions` value into `out`."]
    #[inline]
    pub fn encode<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, SinkOverflow> {
        if out.is_unbounded() {
            out.reserve(self.raw.len().saturating_add(16));
        }
        write_atomic(out, |s| self.write_to(s))
    }
}
impl fmt::Display for SecWebSocketExtensions<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.write_to(&mut FmtWsWriter(f))
    }
}
