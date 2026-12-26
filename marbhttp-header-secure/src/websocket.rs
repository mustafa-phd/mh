//! Zero-copy, allocation-free RFC 6455 WebSocket upgrade header codecs (`no_std`, `#![forbid(unsafe_code)]`).
//!
//! ```
//! use marbhttp_header_secure::websocket::{
//!     SecWebSocketAccept, SecWebSocketKey, SecWebSocketProtocol, SecWebSocketVersion, Upgrade,
//! };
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
    auth::{b64_pad_len, b64_trailing_bits_ok, ct_b64_enc, ct_b64_val},
    bail_if, compact_items, doc_enum, ensure, eq_ascii_ci_fast, impl_error_display, is_ctl_byte, is_tchar, scan_quoted_checked, scan_tchar_end,
    sink::write_atomic,
    skip_ows, trim_ows, value_control_free, ByteSink, SinkOverflow,
};

compact_items! {
    const WS_GUID: &[u8; 36] = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

    doc_enum! { /// Error returned when parsing or encoding RFC 6455 WebSocket upgrade headers.
        #[non_exhaustive] #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)] pub enum WebSocketError {
            Empty => "WebSocket header value was empty.";
            InvalidProtocol => "`Upgrade` header contained an invalid protocol token or version.";
            InvalidKey => "`Sec-WebSocket-Key` was not a valid 24-byte canonical Base64 16-byte nonce.";
            InvalidAccept => "`Sec-WebSocket-Accept` was not a valid 28-byte canonical Base64 20-byte SHA-1 digest.";
            InvalidVersion => "`Sec-WebSocket-Version` was not the supported RFC 6455 version `13`.";
            InvalidSubprotocol => "`Sec-WebSocket-Protocol` contained an invalid RFC 9110 token.";
            InvalidExtension => "`Sec-WebSocket-Extensions` violated RFC 6455 §9.1 extension syntax.";
            InvalidControlByte => "WebSocket header value contained a forbidden control byte.";
            BufferTooSmall => "Destination [`ByteSink`] lacked capacity.";
        }
    }
    impl_error_display!(WebSocketError {
        Empty => "empty WebSocket header",
        InvalidProtocol => "invalid Upgrade protocol",
        InvalidKey => "invalid Sec-WebSocket-Key",
        InvalidAccept => "invalid Sec-WebSocket-Accept",
        InvalidVersion => "invalid Sec-WebSocket-Version",
        InvalidSubprotocol => "invalid Sec-WebSocket-Protocol",
        InvalidExtension => "invalid Sec-WebSocket-Extensions",
        InvalidControlByte => "forbidden control byte in WebSocket header",
        BufferTooSmall => "output buffer too small",
    });
    impl From<SinkOverflow> for WebSocketError {
        #[inline(always)] fn from(_: SinkOverflow) -> Self { Self::BufferTooSmall }
    }

    #[inline(always)] fn skip_ows_comma(s: &[u8], mut i: usize) -> usize {
        while i < s.len() && matches!(s[i], b' ' | b'\t' | b',') { i += 1; }
        i
    }

    /// Single protocol entry (`protocol-name ["/" protocol-version]`) in an RFC 9110 §7.8 `Upgrade` header.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub struct UpgradeProtocol<'a> {
        /// Validated `tchar` protocol name (e.g. `b"websocket"` or `b"h2c"`).
        pub name: &'a [u8],
        /// Optional validated `tchar` protocol version (e.g. `Some(b"2.0")` in `HTTP/2.0`).
        pub version: Option<&'a [u8]>,
    }

    /// Zero-copy iterator over validated [`UpgradeProtocol`] items in an [`Upgrade`] header.
    #[derive(Clone, Debug)]
    pub struct UpgradeIter<'a> { rest: &'a [u8] }
    impl<'a> Iterator for UpgradeIter<'a> {
        type Item = UpgradeProtocol<'a>;
        #[inline] fn next(&mut self) -> Option<Self::Item> {
            let (s, i) = (self.rest, skip_ows_comma(self.rest, 0));
            if i >= s.len() { self.rest = b""; return None; }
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

    /// Parsed zero-copy RFC 9110 §7.8 `Upgrade` header value.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct Upgrade<'a> { raw: &'a [u8] }
    impl<'a> Upgrade<'a> {
        /// Returns a canonical `Upgrade: websocket` header value.
        #[inline(always)] pub const fn websocket() -> Upgrade<'static> { Upgrade { raw: b"websocket" } }
        /// Parses and validates an RFC 9110 §7.8 `Upgrade` protocol list.
        pub fn parse(input: &'a [u8]) -> Result<Self, WebSocketError> {
            ensure!(value_control_free(input), WebSocketError::InvalidControlByte);
            let s = trim_ows(input);
            ensure!(!s.is_empty(), WebSocketError::Empty);
            let (mut i, mut count) = (0usize, 0usize);
            while i < s.len() {
                i = skip_ows_comma(s, i);
                if i >= s.len() { break; }
                let ne = scan_tchar_end(s, i);
                ensure!(ne > i, WebSocketError::InvalidProtocol);
                i = ne;
                if i < s.len() && s[i] == b'/' {
                    let vs = i + 1;
                    let ve = scan_tchar_end(s, vs);
                    ensure!(ve > vs, WebSocketError::InvalidProtocol);
                    i = ve;
                }
                count += 1;
                i = skip_ows(s, i);
                if i < s.len() {
                    ensure!(s[i] == b',', WebSocketError::InvalidProtocol);
                    i += 1;
                }
            }
            ensure!(count > 0, WebSocketError::Empty);
            Ok(Self { raw: s })
        }
        /// Returns the validated raw wire slice.
        #[inline(always)] pub const fn as_bytes(&self) -> &'a [u8] { self.raw }
        /// Returns a zero-copy iterator over listed [`UpgradeProtocol`] entries.
        #[inline(always)] pub const fn iter(&self) -> UpgradeIter<'a> { UpgradeIter { rest: self.raw } }
        /// Returns `true` if `name` matches any listed protocol name (ASCII case-insensitive).
        #[inline] pub fn contains(&self, name: &[u8]) -> bool {
            self.iter().any(|p| eq_ascii_ci_fast(p.name, name))
        }
        /// Returns `true` if the RFC 6455 `websocket` upgrade token (with no version suffix) is present.
        #[inline] pub fn contains_websocket(&self) -> bool {
            self.iter().any(|p| p.version.is_none() && eq_ascii_ci_fast(p.name, b"websocket"))
        }
        /// Transactionally encodes this `Upgrade` header value into `out` in canonical `", "` form.
        pub fn encode<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, SinkOverflow> {
            write_atomic(out, |s| {
                for (idx, p) in self.iter().enumerate() {
                    if idx > 0 { s.try_extend_from_slice(b", ")?; }
                    s.try_extend_from_slice(p.name)?;
                    if let Some(v) = p.version {
                        s.try_push(b'/')?;
                        s.try_extend_from_slice(v)?;
                    }
                }
                Ok(())
            })
        }
    }
    impl fmt::Display for Upgrade<'_> {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            for (idx, p) in self.iter().enumerate() {
                if idx > 0 { f.write_str(", ")?; }
                f.write_str(core::str::from_utf8(p.name).unwrap_or(""))?;
                if let Some(v) = p.version {
                    f.write_str("/")?;
                    f.write_str(core::str::from_utf8(v).unwrap_or(""))?;
                }
            }
            Ok(())
        }
    }

    #[inline(always)] fn validate_b64_fixed<const N: usize>(
        input: &[u8], expected_pad: usize, invalid_err: WebSocketError,
    ) -> Result<[u8; N], WebSocketError> {
        ensure!(value_control_free(input), WebSocketError::InvalidControlByte);
        let s = trim_ows(input);
        ensure!(!s.is_empty(), WebSocketError::Empty);
        ensure!(s.len() == N && b64_pad_len(s) == Some(expected_pad) && b64_trailing_bits_ok(s, expected_pad), invalid_err);
        let mut bad = 0u8;
        let data_len = N - expected_pad;
        let mut i = 0usize;
        while i < data_len {
            bad |= ct_b64_val(s[i]).1;
            i += 1;
        }
        bail_if!(bad != 0, invalid_err);
        let mut out = [0u8; N];
        out.copy_from_slice(s);
        Ok(out)
    }

    /// Validated `Copy` RFC 6455 §4.1 `Sec-WebSocket-Key` (24-byte Base64 encoding of a 16-byte nonce).
    #[derive(Clone, Copy, PartialEq, Eq, Hash)]
    pub struct SecWebSocketKey([u8; 24]);
    impl SecWebSocketKey {
        /// Validates and parses a 24-byte canonical Base64 `Sec-WebSocket-Key` header value.
        #[inline] pub fn parse(input: &[u8]) -> Result<Self, WebSocketError> {
            Ok(Self(validate_b64_fixed::<24>(input, 2, WebSocketError::InvalidKey)?))
        }
        /// Base64-encodes a 16-byte random nonce into a [`SecWebSocketKey`].
        #[inline] pub fn from_nonce(nonce: [u8; 16]) -> Self {
            let mut out = [0u8; 24];
            let mut g = 0usize;
            while g < 5 {
                let (b0, b1, b2) = (nonce[g * 3], nonce[g * 3 + 1], nonce[g * 3 + 2]);
                out[g * 4] = ct_b64_enc(b0 >> 2);
                out[g * 4 + 1] = ct_b64_enc(((b0 & 3) << 4) | (b1 >> 4));
                out[g * 4 + 2] = ct_b64_enc(((b1 & 0x0F) << 2) | (b2 >> 6));
                out[g * 4 + 3] = ct_b64_enc(b2 & 0x3F);
                g += 1;
            }
            let b15 = nonce[15];
            out[20] = ct_b64_enc(b15 >> 2);
            out[21] = ct_b64_enc((b15 & 3) << 4);
            out[22] = b'=';
            out[23] = b'=';
            Self(out)
        }
        /// Returns the validated 24-byte Base64 key slice.
        #[inline(always)] pub const fn as_bytes(&self) -> &[u8; 24] { &self.0 }
        /// Returns the validated 24-character ASCII Base64 key string.
        #[inline(always)] pub const fn as_str(&self) -> &str {
            match core::str::from_utf8(&self.0) { Ok(s) => s, Err(_) => "" }
        }
        /// Encodes this key into `out`.
        #[inline] pub fn encode<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, SinkOverflow> {
            out.try_extend_from_slice(&self.0)?;
            Ok(24)
        }
    }
    impl AsRef<[u8]> for SecWebSocketKey { #[inline(always)] fn as_ref(&self) -> &[u8] { &self.0 } }
    impl AsRef<str> for SecWebSocketKey { #[inline(always)] fn as_ref(&self) -> &str { self.as_str() } }
    impl fmt::Display for SecWebSocketKey { fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str(self.as_str()) } }
    impl fmt::Debug for SecWebSocketKey { fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.debug_tuple("SecWebSocketKey").field(&self.as_str()).finish() } }

    #[inline(always)] fn sha1_compress(state: &mut [u32; 5], block: &[u8; 64]) {
        let mut w = [0u32; 80];
        let mut i = 0usize;
        while i < 16 {
            w[i] = u32::from_be_bytes([block[i * 4], block[i * 4 + 1], block[i * 4 + 2], block[i * 4 + 3]]);
            i += 1;
        }
        while i < 80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
            i += 1;
        }
        let (mut a, mut b, mut c, mut d, mut e) = (state[0], state[1], state[2], state[3], state[4]);
        i = 0;
        while i < 80 {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDCu32),
                _ => (b ^ c ^ d, 0xCA62_C1D6u32),
            };
            let temp = a.rotate_left(5).wrapping_add(f).wrapping_add(e).wrapping_add(k).wrapping_add(w[i]);
            (e, d, c, b, a) = (d, c, b.rotate_left(30), a, temp);
            i += 1;
        }
        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
        state[4] = state[4].wrapping_add(e);
    }

    #[inline] fn sha1_ws_accept_digest(key: &[u8; 24]) -> [u8; 20] {
        let mut b0 = [0u8; 64];
        b0[..24].copy_from_slice(key);
        b0[24..60].copy_from_slice(WS_GUID);
        b0[60] = 0x80;
        let mut b1 = [0u8; 64];
        // Message length = 60 bytes = 480 bits (0x01E0).
        b1[62] = 0x01;
        b1[63] = 0xE0;
        let mut state = [0x6745_2301u32, 0xEFCD_AB89, 0x98BA_DCFE, 0x1032_5476, 0xC3D2_E1F0];
        sha1_compress(&mut state, &b0);
        sha1_compress(&mut state, &b1);
        let mut digest = [0u8; 20];
        let mut i = 0usize;
        while i < 5 {
            digest[i * 4..i * 4 + 4].copy_from_slice(&state[i].to_be_bytes());
            i += 1;
        }
        digest
    }

    /// Validated `Copy` RFC 6455 §4.2.2 `Sec-WebSocket-Accept` (28-byte Base64 SHA-1 handshake signature).
    #[derive(Clone, Copy, PartialEq, Eq, Hash)]
    pub struct SecWebSocketAccept([u8; 28]);
    impl SecWebSocketAccept {
        /// Validates and parses a 28-byte canonical Base64 `Sec-WebSocket-Accept` header value.
        #[inline] pub fn parse(input: &[u8]) -> Result<Self, WebSocketError> {
            Ok(Self(validate_b64_fixed::<28>(input, 1, WebSocketError::InvalidAccept)?))
        }
        /// Derives the RFC 6455 §1.2 `Sec-WebSocket-Accept` value from a validated [`SecWebSocketKey`].
        #[inline] pub fn from_key(key: SecWebSocketKey) -> Self {
            let digest = sha1_ws_accept_digest(&key.0);
            let mut out = [0u8; 28];
            let mut g = 0usize;
            while g < 6 {
                let (b0, b1, b2) = (digest[g * 3], digest[g * 3 + 1], digest[g * 3 + 2]);
                out[g * 4] = ct_b64_enc(b0 >> 2);
                out[g * 4 + 1] = ct_b64_enc(((b0 & 3) << 4) | (b1 >> 4));
                out[g * 4 + 2] = ct_b64_enc(((b1 & 0x0F) << 2) | (b2 >> 6));
                out[g * 4 + 3] = ct_b64_enc(b2 & 0x3F);
                g += 1;
            }
            let (b18, b19) = (digest[18], digest[19]);
            out[24] = ct_b64_enc(b18 >> 2);
            out[25] = ct_b64_enc(((b18 & 3) << 4) | (b19 >> 4));
            out[26] = ct_b64_enc((b19 & 0x0F) << 2);
            out[27] = b'=';
            Self(out)
        }
        /// Returns the validated 28-byte Base64 accept slice.
        #[inline(always)] pub const fn as_bytes(&self) -> &[u8; 28] { &self.0 }
        /// Returns the validated 28-character ASCII Base64 accept string.
        #[inline(always)] pub const fn as_str(&self) -> &str {
            match core::str::from_utf8(&self.0) { Ok(s) => s, Err(_) => "" }
        }
        /// Encodes this accept value into `out`.
        #[inline] pub fn encode<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, SinkOverflow> {
            out.try_extend_from_slice(&self.0)?;
            Ok(28)
        }
    }
    impl From<SecWebSocketKey> for SecWebSocketAccept {
        #[inline] fn from(key: SecWebSocketKey) -> Self { Self::from_key(key) }
    }
    impl AsRef<[u8]> for SecWebSocketAccept { #[inline(always)] fn as_ref(&self) -> &[u8] { &self.0 } }
    impl AsRef<str> for SecWebSocketAccept { #[inline(always)] fn as_ref(&self) -> &str { self.as_str() } }
    impl fmt::Display for SecWebSocketAccept { fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str(self.as_str()) } }
    impl fmt::Debug for SecWebSocketAccept { fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.debug_tuple("SecWebSocketAccept").field(&self.as_str()).finish() } }

    /// Validated RFC 6455 §4.1 `Sec-WebSocket-Version` header (strict version `13`).
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub struct SecWebSocketVersion(u8);
    impl SecWebSocketVersion {
        /// RFC 6455 WebSocket protocol version `13`.
        pub const V13: Self = Self(13);
        /// Parses and validates a `Sec-WebSocket-Version` header value (accepts only `13`).
        #[inline] pub fn parse(input: &[u8]) -> Result<Self, WebSocketError> {
            ensure!(value_control_free(input), WebSocketError::InvalidControlByte);
            let s = trim_ows(input);
            ensure!(!s.is_empty(), WebSocketError::Empty);
            ensure!(s == b"13", WebSocketError::InvalidVersion);
            Ok(Self::V13)
        }
        /// Returns the numeric version (`13`).
        #[inline(always)] pub const fn as_u8(self) -> u8 { self.0 }
        /// Returns the wire bytes (`b"13"`).
        #[inline(always)] pub const fn as_bytes(self) -> &'static [u8] { b"13" }
        /// Encodes this version into `out`.
        #[inline] pub fn encode<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, SinkOverflow> {
            out.try_extend_from_slice(self.as_bytes())?;
            Ok(2)
        }
    }
    impl fmt::Display for SecWebSocketVersion {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str("13") }
    }

    /// Zero-copy iterator over validated subprotocol tokens in [`SecWebSocketProtocol`].
    #[derive(Clone, Debug)]
    pub struct SecWebSocketProtocolIter<'a> { rest: &'a [u8] }
    impl<'a> Iterator for SecWebSocketProtocolIter<'a> {
        type Item = &'a [u8];
        #[inline] fn next(&mut self) -> Option<Self::Item> {
            let (s, i) = (self.rest, skip_ows_comma(self.rest, 0));
            if i >= s.len() { self.rest = b""; return None; }
            let e = scan_tchar_end(s, i);
            self.rest = &s[e..];
            Some(&s[i..e])
        }
    }
    impl core::iter::FusedIterator for SecWebSocketProtocolIter<'_> {}

    /// Parsed zero-copy RFC 6455 §11.3.4 `Sec-WebSocket-Protocol` subprotocol token list.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct SecWebSocketProtocol<'a> { raw: &'a [u8] }
    impl<'a> SecWebSocketProtocol<'a> {
        /// Parses and validates a non-empty comma-separated `Sec-WebSocket-Protocol` token list.
        pub fn parse(input: &'a [u8]) -> Result<Self, WebSocketError> {
            ensure!(value_control_free(input), WebSocketError::InvalidControlByte);
            let s = trim_ows(input);
            ensure!(!s.is_empty(), WebSocketError::Empty);
            let (mut i, mut count) = (0usize, 0usize);
            while i < s.len() {
                i = skip_ows_comma(s, i);
                if i >= s.len() { break; }
                let e = scan_tchar_end(s, i);
                ensure!(e > i, WebSocketError::InvalidSubprotocol);
                count += 1;
                i = skip_ows(s, e);
                if i < s.len() {
                    ensure!(s[i] == b',', WebSocketError::InvalidSubprotocol);
                    i += 1;
                }
            }
            ensure!(count > 0, WebSocketError::Empty);
            Ok(Self { raw: s })
        }
        /// Validates a single subprotocol token (e.g. for server `101 Switching Protocols` responses).
        #[inline] pub fn single(token: &'a [u8]) -> Result<Self, WebSocketError> {
            ensure!(value_control_free(token), WebSocketError::InvalidControlByte);
            ensure!(!token.is_empty(), WebSocketError::Empty);
            ensure!(is_tchar(token), WebSocketError::InvalidSubprotocol);
            Ok(Self { raw: token })
        }
        /// Returns the validated raw wire slice.
        #[inline(always)] pub const fn as_bytes(&self) -> &'a [u8] { self.raw }
        /// Returns a zero-copy iterator over offered subprotocol tokens.
        #[inline(always)] pub const fn iter(&self) -> SecWebSocketProtocolIter<'a> { SecWebSocketProtocolIter { rest: self.raw } }
        /// Returns `true` if `protocol` is listed (case-sensitive per RFC 6455 §11.3.4).
        #[inline] pub fn contains(&self, protocol: &[u8]) -> bool { self.iter().any(|p| p == protocol) }
        /// Selects the first client-preferred subprotocol supported by `supported`, if any.
        #[inline] pub fn negotiate(&self, supported: &[&[u8]]) -> Option<&'a [u8]> {
            self.iter().find(|p| supported.contains(p))
        }
        /// Transactionally encodes this `Sec-WebSocket-Protocol` value into `out` in canonical `", "` form.
        pub fn encode<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, SinkOverflow> {
            write_atomic(out, |s| {
                for (idx, tok) in self.iter().enumerate() {
                    if idx > 0 { s.try_extend_from_slice(b", ")?; }
                    s.try_extend_from_slice(tok)?;
                }
                Ok(())
            })
        }
    }
    impl fmt::Display for SecWebSocketProtocol<'_> {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            for (idx, tok) in self.iter().enumerate() {
                if idx > 0 { f.write_str(", ")?; }
                f.write_str(core::str::from_utf8(tok).unwrap_or(""))?;
            }
            Ok(())
        }
    }

    /// Single parameter (`token [ "=" (token | quoted-string) ]`) of an RFC 6455 §9.1 WebSocket extension.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct WebSocketExtensionParam<'a> {
        /// Validated parameter name token.
        pub name: &'a [u8],
        /// Optional parameter value (outer quotes stripped when `quoted` is `true`).
        pub value: Option<&'a [u8]>,
        /// Whether the wire value was a quoted-string.
        pub quoted: bool,
    }

    /// Zero-copy iterator over validated parameters of a [`WebSocketExtension`].
    #[derive(Clone, Debug)]
    pub struct WebSocketExtensionParamIter<'a> { rest: &'a [u8] }
    impl<'a> Iterator for WebSocketExtensionParamIter<'a> {
        type Item = WebSocketExtensionParam<'a>;
        fn next(&mut self) -> Option<Self::Item> {
            let s = self.rest;
            let mut i = skip_ows(s, 0);
            if i >= s.len() || s[i] != b';' { self.rest = b""; return None; }
            i = skip_ows(s, i + 1);
            let ne = scan_tchar_end(s, i);
            let name = &s[i..ne];
            i = skip_ows(s, ne);
            if i < s.len() && s[i] == b'=' {
                i = skip_ows(s, i + 1);
                if i < s.len() && s[i] == b'"' {
                    if let Ok((val, nx, _)) = scan_quoted_checked(s, i + 1, is_ctl_byte, (), ()) {
                        self.rest = &s[nx..];
                        return Some(WebSocketExtensionParam { name, value: Some(val), quoted: true });
                    }
                    self.rest = b"";
                    return None;
                }
                let ve = scan_tchar_end(s, i);
                self.rest = &s[ve..];
                Some(WebSocketExtensionParam { name, value: Some(&s[i..ve]), quoted: false })
            } else {
                self.rest = &s[i..];
                Some(WebSocketExtensionParam { name, value: None, quoted: false })
            }
        }
    }
    impl core::iter::FusedIterator for WebSocketExtensionParamIter<'_> {}

    /// Single parsed RFC 6455 §9.1 WebSocket extension offer (`name *( ";" param )`).
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct WebSocketExtension<'a> {
        /// Validated extension token (e.g. `b"permessage-deflate"`).
        pub name: &'a [u8],
        params_raw: &'a [u8],
    }
    impl<'a> WebSocketExtension<'a> {
        /// Returns a zero-copy iterator over this extension's parameters.
        #[inline(always)] pub const fn params(&self) -> WebSocketExtensionParamIter<'a> {
            WebSocketExtensionParamIter { rest: self.params_raw }
        }
    }

    #[inline] fn scan_extension_end(s: &[u8], start: usize) -> Result<(usize, usize), WebSocketError> {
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
                if s[i] == b'"' {
                    let (_, nx, _) = scan_quoted_checked(
                        s, i + 1, is_ctl_byte, WebSocketError::InvalidControlByte, WebSocketError::InvalidExtension,
                    )?;
                    i = skip_ows(s, nx);
                } else {
                    let ve = scan_tchar_end(s, i);
                    ensure!(ve > i, WebSocketError::InvalidExtension);
                    i = skip_ows(s, ve);
                }
            }
        }
        Ok((ne, i))
    }

    /// Zero-copy iterator over validated [`WebSocketExtension`] offers in [`SecWebSocketExtensions`].
    #[derive(Clone, Debug)]
    pub struct SecWebSocketExtensionsIter<'a> { rest: &'a [u8] }
    impl<'a> Iterator for SecWebSocketExtensionsIter<'a> {
        type Item = WebSocketExtension<'a>;
        fn next(&mut self) -> Option<Self::Item> {
            let s = self.rest;
            let i = skip_ows_comma(s, 0);
            if i >= s.len() { self.rest = b""; return None; }
            let Ok((ne, end)) = scan_extension_end(s, i) else { self.rest = b""; return None };
            self.rest = &s[end..];
            Some(WebSocketExtension { name: &s[i..ne], params_raw: &s[ne..end] })
        }
    }
    impl core::iter::FusedIterator for SecWebSocketExtensionsIter<'_> {}

    /// Parsed zero-copy RFC 6455 §9.1 `Sec-WebSocket-Extensions` offer list.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct SecWebSocketExtensions<'a> { raw: &'a [u8] }
    impl<'a> SecWebSocketExtensions<'a> {
        /// Parses and validates an RFC 6455 §9.1 `Sec-WebSocket-Extensions` header value.
        pub fn parse(input: &'a [u8]) -> Result<Self, WebSocketError> {
            ensure!(value_control_free(input), WebSocketError::InvalidControlByte);
            let s = trim_ows(input);
            ensure!(!s.is_empty(), WebSocketError::Empty);
            let (mut i, mut count) = (0usize, 0usize);
            while i < s.len() {
                i = skip_ows_comma(s, i);
                if i >= s.len() { break; }
                let (_, end) = scan_extension_end(s, i)?;
                count += 1;
                i = end;
                if i < s.len() {
                    ensure!(s[i] == b',', WebSocketError::InvalidExtension);
                    i += 1;
                }
            }
            ensure!(count > 0, WebSocketError::Empty);
            Ok(Self { raw: s })
        }
        /// Returns the validated raw wire slice.
        #[inline(always)] pub const fn as_bytes(&self) -> &'a [u8] { self.raw }
        /// Returns a zero-copy iterator over validated [`WebSocketExtension`] offers.
        #[inline(always)] pub const fn iter(&self) -> SecWebSocketExtensionsIter<'a> { SecWebSocketExtensionsIter { rest: self.raw } }
        /// Returns `true` if an extension with exact token `name` is offered.
        #[inline] pub fn contains(&self, name: &[u8]) -> bool { self.iter().any(|e| e.name == name) }
        /// Transactionally encodes this `Sec-WebSocket-Extensions` value into `out`.
        pub fn encode<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, SinkOverflow> {
            write_atomic(out, |s| {
                for (idx, ext) in self.iter().enumerate() {
                    if idx > 0 { s.try_extend_from_slice(b", ")?; }
                    s.try_extend_from_slice(ext.name)?;
                    for p in ext.params() {
                        s.try_extend_from_slice(b"; ")?;
                        s.try_extend_from_slice(p.name)?;
                        if let Some(v) = p.value {
                            s.try_push(b'=')?;
                            if p.quoted {
                                s.try_push(b'"')?;
                                s.try_extend_from_slice(v)?;
                                s.try_push(b'"')?;
                            } else {
                                s.try_extend_from_slice(v)?;
                            }
                        }
                    }
                }
                Ok(())
            })
        }
    }
    impl fmt::Display for SecWebSocketExtensions<'_> {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            for (idx, ext) in self.iter().enumerate() {
                if idx > 0 { f.write_str(", ")?; }
                f.write_str(core::str::from_utf8(ext.name).unwrap_or(""))?;
                for p in ext.params() {
                    f.write_str("; ")?;
                    f.write_str(core::str::from_utf8(p.name).unwrap_or(""))?;
                    if let Some(v) = p.value {
                        f.write_str("=")?;
                        if p.quoted {
                            f.write_str("\"")?;
                            f.write_str(core::str::from_utf8(v).unwrap_or(""))?;
                            f.write_str("\"")?;
                        } else {
                            f.write_str(core::str::from_utf8(v).unwrap_or(""))?;
                        }
                    }
                }
            }
            Ok(())
        }
    }
}
