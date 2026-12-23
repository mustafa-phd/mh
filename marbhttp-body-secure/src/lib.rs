//! marbhttp-body-secure: zero-copy, zero-dependency, `no_std`-capable secure HTTP/1.1 body decoder
//! coupled to `marbhttp-header-secure` outcomes. Shares chunk syntax with `marbhttp-body` and adds
//! secure trailer validation, framing-header rejection, underscore policy, and EOF enforcement.
//!
//! ```
//! use marbhttp_body_secure::{Framing, SecureBodyConfig, SecureBodyDecoder, Step};
//! let cfg = SecureBodyConfig::new().with_max_body(1024).with_max_trailers(8);
//! let mut dec = SecureBodyDecoder::new(Framing::Chunked, cfg).unwrap();
//! let wire = b"5\r\nhello\r\n0\r\nX-Digest: sha256\r\n\r\n";
//! let Step::Data { data, consumed } = dec.step(wire).unwrap() else { unreachable!() };
//! assert_eq!(data, b"hello");
//! let Step::End { trailers, .. } = dec.step(&wire[consumed..]).unwrap() else { unreachable!() };
//! assert_eq!(trailers, b"X-Digest: sha256\r\n");
//! ```
//! # Validating trailers and iterating with `SecureTrailerIter`
//! ```
//! use marbhttp_body_secure::{SecureBodyConfig, SecureBodyError, SecureTrailerIter, Trailer, validate_trailers};
//! let cfg = SecureBodyConfig::new();
//! let raw = b"X-Digest: sha256=abc\r\n";
//! assert_eq!(validate_trailers(raw, &cfg), Ok(()));
//! let mut it = SecureTrailerIter::new(raw, cfg);
//! assert_eq!(it.next(), Some(Ok(Trailer { name: b"X-Digest", value: b"sha256=abc" })));
//! assert_eq!(validate_trailers(b"Content-Length: 5\r\n", &cfg), Err(SecureBodyError::TrailerFramingHeader));
//! ```
//!
//! # In-place secure chunked decoding
//! ```
//! use marbhttp_body_secure::{SecureBodyConfig, decode_secure_chunked_in_place};
//! let mut buf = *b"5\r\nhello\r\n0\r\nX-Check: ok\r\n\r\n";
//! let dec = decode_secure_chunked_in_place(&mut buf, &SecureBodyConfig::new()).unwrap();
//! assert_eq!(dec.body(&buf), b"hello");
//! assert_eq!(dec.trailers(&buf), b"X-Check: ok\r\n");
//! ```
#![cfg_attr(not(any(test, feature = "std")), no_std)]
#![forbid(unsafe_code)]
#![deny(missing_docs)]
use marbhttp_body::{_guard as g, response_has_no_body, trailer_step_parts, trim_ows, BodyError as BE, BodyPolicy, TrailerStep};
pub use marbhttp_body::{DecodedChunked, Framing, InPlaceDecoded, InPlaceStep, RequestMethod, Step, Trailer};
use marbhttp_header_secure::_swar::{is_content_length_14, is_transfer_encoding_17, NAME_HOST};
use marbhttp_header_secure::{normalized_eq_security, stripped_eq_security, value_control_free, SecureOutcome as SO, SecureResponseOutcome as SRO, TE_TOKEN_CHARS};
use {Framing as SF, RequestMethod as RM, SecureBodyConfig as SC, SecureBodyError as SE};
type R<T> = Result<T, SE>;

marbhttp_body::_define_types! { @error #[doc = "Errors returned by secure HTTP body decoders and trailer validators."] SecureBodyError {
    Incomplete => "incomplete HTTP body", BodyTooLarge => "body exceeds configured maximum size", MalformedChunkSize => "malformed chunk size",
    ChunkSizeOverflow => "chunk size overflow", MalformedChunkExtension => "malformed chunk extension", MissingChunkTerminator => "missing chunk terminator",
    MalformedTrailer => "malformed trailer", TrailerFramingHeader => "forbidden framing header in trailer", TrailerUnderscore => "underscore not allowed in trailer name",
    TrailerMalformedName => "malformed trailer header name", TrailerMalformedValue => "malformed trailer header value", FramingConflict => "conflicting HTTP body framing headers",
    MalformedContentLength => "malformed Content-Length header", OverheadTooLarge => "chunked framing overhead exceeds limit",
} from BE { Incomplete, MalformedChunkSize, ChunkSizeOverflow, MalformedChunkExtension, MissingChunkTerminator, MalformedTrailer, BodyTooLarge, MalformedContentLength, FramingConflict, OverheadTooLarge } }
marbhttp_body::_define_types! { @config #[doc = "Secure-by-default body decoding limits."] SecureBodyConfig {
    /// Maximum decoded body size in bytes (default: 16 MiB).
    max_body: u64 = 16 * 1024 * 1024 => with_max_body,
    /// Maximum chunk-extension byte length (default: 1024).
    max_extension: usize = 1024 => with_max_extension,
    /// Require strict `\r\n` line terminators (default: `true`).
    strict_crlf: bool = true => with_strict_crlf,
    /// Reject underscores `_` in trailer and raw header names (default: `true`).
    strict_no_underscores: bool = true => with_strict_no_underscores,
    /// Maximum number of trailer header lines (default: 64).
    max_trailers: usize = 64 => with_max_trailers,
    /// Maximum byte length of a single trailer line (default: 8192).
    max_trailer_line: usize = 8192 => with_max_trailer_line,
    /// Accept RFC 9112 stacked `Transfer-Encoding` lists ending in a single `chunked` (default: `false`).
    allow_te_list: bool = false => with_allow_te_list
} }
/// Body framing decided from a validated secure head outcome (alias for [`Framing`]).
pub type SecureFraming = Framing;
marbhttp_body::_define_types! { @items
    #[inline(always)] fn decide(cl: Option<u64>, ch: bool, def: SF) -> R<SF> { match (ch, cl) { (true, Some(_)) => Err(SE::FramingConflict), (true, None) => Ok(SF::Chunked), (false, c) => Ok(c.map_or(def, SF::ContentLength)) } }
    #[doc = "Decides secure request body framing from a validated [`SecureOutcome`](marbhttp_header_secure::SecureOutcome)."] #[inline] pub fn framing_from_secure_outcome(o: &SO) -> R<SF> { decide(o.content_length, o.is_chunked, SF::NoBody) }
    #[doc = "Decides secure response body framing from Content-Length, chunked flag, status code, and originating [`RequestMethod`]."] #[inline] pub fn framing_from_secure_response(cl: Option<u64>, ch: bool, st: u16, m: RM) -> R<SF> { if response_has_no_body(st, m) { Ok(SF::NoBody) } else { decide(cl, ch, SF::CloseDelimited) } }
    #[doc = "Decides secure response body framing from a validated [`SecureResponseOutcome`](marbhttp_header_secure::SecureResponseOutcome) and originating [`RequestMethod`]."] #[inline] pub fn framing_from_secure_response_outcome(o: &SRO, m: RM) -> R<SF> { framing_from_secure_response(o.content_length, o.is_chunked, o.code, m) }
    #[inline] fn reject_underscore_in_name(name: &[u8], strict_no_underscores: bool) -> bool {
        const SEC: [&[u8]; 6] = [b"content-length", b"transfer-encoding", b"host", b"connection", b"http2-settings", b"upgrade"];
        name.contains(&b'_') && (strict_no_underscores || SEC.iter().any(|&t| normalized_eq_security(name, t) || stripped_eq_security(name, t)))
    }
    #[doc = "Decides secure body framing from raw `(name, value)` header pairs under `cfg`."]
    #[inline]
    pub fn framing_from_secure_headers<'a>(headers: impl IntoIterator<Item = (&'a [u8], &'a [u8])>, version: u8, default: SF, cfg: &SC) -> R<SF> {
        g!(@e version <= 1, SE::FramingConflict);
        marbhttp_body::framing_from_fallible_pairs(
            headers.into_iter().map(|(name, val)| {
                g!(@e !reject_underscore_in_name(name, cfg.strict_no_underscores), SE::FramingConflict);
                Ok((name, val))
            }),
            version,
            default,
            cfg.allow_te_list,
        )
    }
    #[doc = "Decides secure request body framing from raw `(name, value)` header pairs under `cfg`."]
    #[inline]
    pub fn framing_from_secure_request_headers<'a>(headers: impl IntoIterator<Item = (&'a [u8], &'a [u8])>, version: u8, cfg: &SC) -> R<SF> { framing_from_secure_headers(headers, version, SF::NoBody, cfg) }
    #[doc = "Decides secure response body framing from raw `(name, value)` header pairs under `cfg`."]
    #[inline]
    pub fn framing_from_secure_response_headers<'a>(headers: impl IntoIterator<Item = (&'a [u8], &'a [u8])>, version: u8, code: u16, method: RM, cfg: &SC) -> R<SF> {
        let f = framing_from_secure_headers(headers, version, SF::CloseDelimited, cfg)?;
        let forbidden = ((code < 200 || code == 204) && !matches!(f, SF::CloseDelimited)) || (code == 304 && matches!(f, SF::Chunked));
        g!(@e !forbidden, SE::FramingConflict);
        Ok(if response_has_no_body(code, method) { SF::NoBody } else { f })
    }
    const SWAR_LO: u64 = 0x0101_0101_0101_0101;
    const SWAR_HI: u64 = 0x8080_8080_8080_8080;
    const SWAR_0X60: u64 = 0x6060_6060_6060_6060;
    const TCHAR_NO_UNDERSCORE: [bool; 256] = { let mut t = TE_TOKEN_CHARS; t[b'_' as usize] = false; t };
}

#[cold]
#[inline(never)]
fn scan_and_validate_trailer_line_slow(s: &[u8], c: &SC) -> R<(usize, usize, usize)> {
    let st = trailer_step_parts(s, 0, c.strict_crlf, c.max_trailer_line)?.ok_or(SE::Incomplete)?;
    g!(@e st.colon <= 256, SE::TrailerMalformedName);
    let (name, framing) = (&s[..st.colon], [b"host".as_slice(), b"content-length", b"transfer-encoding"]);
    g!(@e !framing.iter().any(|t| name.eq_ignore_ascii_case(t)), SE::TrailerFramingHeader);
    if name.contains(&b'_') {
        g!(@e !framing.iter().any(|t| normalized_eq_security(name, t) || stripped_eq_security(name, t)), SE::TrailerFramingHeader);
        g!(@e !c.strict_no_underscores, SE::TrailerUnderscore);
    }
    g!(@e name.iter().all(|&b| b == b'_' || TE_TOKEN_CHARS[b as usize]), SE::TrailerMalformedName);
    g!(@e value_control_free(&s[st.colon + 1..st.eol]), SE::TrailerMalformedValue);
    Ok((st.after, st.colon, st.eol))
}

/// Leaf 8-byte SWAR scan for trailer value EOL; returns `usize::MAX` on missing EOL or CTL byte.
#[inline(always)]
fn scan_trl_val(v: &[u8]) -> usize {
    let (chunks, _) = v.as_chunks::<8>();
    let mut i = 0usize;
    for chunk in chunks {
        let vw = u64::from_le_bytes(*chunk);
        let ctrl = (vw | vw.wrapping_add(SWAR_LO) | !vw.wrapping_add(SWAR_0X60)) & SWAR_HI;
        if ctrl != 0 {
            i += (ctrl.trailing_zeros() >> 3) as usize;
            break;
        }
        i += 8;
    }
    while i < v.len() {
        let b = v[i];
        if b == b'\r' || b == b'\n' {
            return i;
        }
        if (b < 0x20 && b != b'\t') || b == 0x7F {
            return usize::MAX;
        }
        i += 1;
    }
    usize::MAX
}

/// Bounded LUT name scan + leaf SWAR value scan for one secure trailer line.
#[inline(always)]
fn scan_trl_line(s: &[u8], count: usize, c: &SC) -> R<(usize, usize, usize)> {
    g!(@e count <= c.max_trailers, SE::MalformedTrailer);
    let scan_end = s.len().min(c.max_trailer_line.saturating_add(1));
    let (ns, mut col) = (&s[..scan_end.min(257)], 0usize);
    while col + 4 <= ns.len() && (TCHAR_NO_UNDERSCORE[ns[col] as usize] & TCHAR_NO_UNDERSCORE[ns[col + 1] as usize] & TCHAR_NO_UNDERSCORE[ns[col + 2] as usize] & TCHAR_NO_UNDERSCORE[ns[col + 3] as usize]) {
        col += 4;
    }
    while col < ns.len() && TCHAR_NO_UNDERSCORE[ns[col] as usize] {
        col += 1;
    }
    g!(col != 0 && col <= 256 && col < scan_end && s[col] == b':', scan_and_validate_trailer_line_slow(s, c));
    let rel_eol = scan_trl_val(&s[col + 1..scan_end]);
    g!(rel_eol != usize::MAX, scan_and_validate_trailer_line_slow(s, c));
    let eol = col + 1 + rel_eol;
    let after = if eol + 1 < s.len() && s[eol] == b'\r' && s[eol + 1] == b'\n' {
        eol + 2
    } else if !c.strict_crlf && s[eol] == b'\n' {
        eol + 1
    } else {
        return scan_and_validate_trailer_line_slow(s, c);
    };
    let name = &s[..col];
    g!(@e !match col { 4 => ((u32::from_le_bytes([name[0], name[1], name[2], name[3]]) as u64) | 0x2020_2020) == NAME_HOST, 14 => is_content_length_14(name), 17 => is_transfer_encoding_17(name), _ => false }, SE::TrailerFramingHeader);
    Ok((after, col, eol))
}

marbhttp_body::_define_trailer_iter! { #[doc = "Zero-allocation iterator over a raw HTTP trailer block with full [`SecureBodyConfig`] validation."] SecureTrailerIter, SecureBodyConfig, SecureBodyError, |raw, pos, count, c| { let line = &raw[pos..]; let (consumed, col, eol) = scan_trl_line(line, count + 1, c).map_err(|e| if e == SE::Incomplete { SE::MalformedTrailer } else { e })?; Ok((&line[..col], trim_ows(&line[col + 1..eol]), pos + consumed)) } }
marbhttp_body::_define_types! { @items
    #[doc = "Validates a raw trailer block against all [`SecureBodyConfig`] rules."] pub fn validate_trailers(raw: &[u8], c: &SC) -> R<()> { let (mut pos, mut count) = (0usize, 0usize); while pos < raw.len() { count += 1; pos += scan_trl_line(&raw[pos..], count, c).map_err(|e| if e == SE::Incomplete { SE::MalformedTrailer } else { e })?.0; } Ok(()) }
    impl BodyPolicy<SE> for SC {
        #[inline(always)] fn limits(&self) -> (u64, usize, bool) { (self.max_body, self.max_extension, self.strict_crlf) }
        #[inline(always)] fn trailer_line(&self, b: &[u8], p: usize, nc: usize) -> R<Option<TrailerStep>> { match scan_trl_line(&b[p..], nc, self) { Ok((n, col, eol)) => Ok(Some(TrailerStep { after: p + n, eol: p + eol, colon: col })), Err(SE::Incomplete) => Ok(None), Err(e) => Err(e) } }
    }
}

marbhttp_body::_define_body_api! { SecureBodyConfig, SecureBodyError, Framing;
    #[doc = "Eager secure Content-Length decode: returns the first `content_length` bytes without copying."] decode_secure_cl,
    #[doc = "Eager secure chunked decode: calls `f` per chunk slice, validates trailers, and returns total consumed bytes."] decode_secure_chunked_with,
    #[doc = "Eager secure chunked decode returning total `consumed` bytes and validated raw `trailers` slice."] decode_secure_chunked_with_trailers,
    #[doc = "Single-pass eager secure chunked decode invoking `f` per chunk slice and `on_trailer` per validated [`Trailer`]."] decode_secure_chunked_with_trailer_cb,
    #[doc = "One-shot in-place secure chunked decoder for a buffered `&mut [u8]` slice."] decode_secure_chunked_in_place;
    #[doc = "Zero-copy streaming / pull secure chunked decoder enforcing all [`SecureBodyConfig`] invariants."] SecureChunkedDecoder,
    #[doc = "Stateful, zero-allocation, safe in-place secure chunked decoder."] SecureInPlaceChunkedDecoder;
    #[doc = "Zero-copy streaming / pull secure Content-Length decoder."] SecureClDecoder,
    #[doc = "Zero-copy streaming decoder for close-delimited secure HTTP response bodies."] SecureCloseDelimitedDecoder;
    #[doc = "Unified, stack-allocated streaming secure HTTP/1.1 body decoder with config-preserving [`Self::reset`]."] SecureBodyDecoder, SecureBodyDecoderInner
}
marbhttp_body::_define_types! { @items
    impl SecureBodyDecoder {
        #[doc = "Constructs a [`SecureBodyDecoder`] from a validated [`SecureOutcome`](marbhttp_header_secure::SecureOutcome)."] #[inline] pub fn from_secure_outcome(o: &SO, c: SC) -> R<Self> { Self::new(framing_from_secure_outcome(o)?, c) }
        #[doc = "Constructs a [`SecureBodyDecoder`] from a validated [`SecureResponseOutcome`](marbhttp_header_secure::SecureResponseOutcome) and originating [`RequestMethod`]."] #[inline] pub fn from_secure_response_outcome(o: &SRO, m: RequestMethod, c: SC) -> R<Self> { Self::new(framing_from_secure_response_outcome(o, m)?, c) }
        #[doc = "Constructs a [`SecureBodyDecoder`] from raw request `(name, value)` header pairs under `cfg`."] #[inline] pub fn from_request_headers<'a>(headers: impl IntoIterator<Item = (&'a [u8], &'a [u8])>, version: u8, cfg: SC) -> R<Self> { Self::new(framing_from_secure_request_headers(headers, version, &cfg)?, cfg) }
        #[doc = "Constructs a [`SecureBodyDecoder`] from raw response `(name, value)` header pairs under `cfg`."] #[inline] pub fn from_response_headers<'a>(headers: impl IntoIterator<Item = (&'a [u8], &'a [u8])>, version: u8, code: u16, method: RequestMethod, cfg: SC) -> R<Self> { Self::new(framing_from_secure_response_headers(headers, version, code, method, &cfg)?, cfg) }
    }
}
