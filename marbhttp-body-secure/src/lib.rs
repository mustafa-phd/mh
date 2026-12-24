//! marbhttp-body-secure: zero-copy, zero-dependency, `no_std`-capable secure HTTP/1.1 body decoder
//! coupled to `marbhttp-header-secure` outcomes. Shares chunk syntax with `marbhttp-body` via generic
//! [`BodyPolicy`] and adds secure RFC 9110 §6.5.1 trailer validation, underscore policy, and CWE-444
//! raw-header framing enforcement.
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
//!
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
#![cfg_attr(not(feature = "std"), no_std)]
#![forbid(unsafe_code)]
#![deny(missing_docs)]

use marbhttp_body::{apply_te_slow, decide_framing, decide_response_framing, is_chunked_7, response_has_no_body, scan_trailer_line, starts_with_crlf, swar_find_word_hit, validate_token_name, BodyError as BE};
pub use marbhttp_body::{
    chunk_encoded_len, encode_chunk, encode_chunk_end, frame_chunk_vectored, frame_final_chunk_vectored, outbound_request_framing, outbound_response_framing, BodyPolicy, ByteSink, ClEncoder, DecodedChunked, DrainStep,
    EncodeError, Framing, InPlaceDecoded, InPlaceStep, IntoHeaderPair, RequestMethod, SinkOverflow, SliceSink, Step, Trailer, VectoredChunk,
};
use marbhttp_header_secure::_swar::{is_content_length_14, is_host_w4, is_transfer_encoding_17, word_has_mask};
use marbhttp_header_secure::{bail_if, compact_items, host_valid, impl_default, parse_content_length, trim_ows, value_control_free, SecureOutcome as SO, SecureResponseOutcome as SRO, TE_TOKEN_CHARS};

use {Framing as SF, RequestMethod as RM, SecureBodyConfig as SC, SecureBodyError as SE};

type R<T> = Result<T, SE>;

marbhttp_body::define_body_error!(
    /// Errors returned by secure HTTP body decoders and trailer validators.
    SecureBodyError {
        /// Incomplete HTTP body.
        Incomplete => "incomplete HTTP body",
        /// Body exceeds configured maximum size.
        BodyTooLarge => "body exceeds configured maximum size",
        /// Malformed chunk size.
        MalformedChunkSize => "malformed chunk size",
        /// Chunk size overflow.
        ChunkSizeOverflow => "chunk size overflow",
        /// Malformed chunk extension.
        MalformedChunkExtension => "malformed chunk extension",
        /// Missing chunk terminator.
        MissingChunkTerminator => "missing chunk terminator",
        /// Malformed trailer.
        MalformedTrailer => "malformed trailer",
        /// Forbidden framing, routing, authentication, conditional, or range header in trailer (RFC 9110 §6.5.1).
        TrailerFramingHeader => "forbidden framing header in trailer",
        /// Underscore not allowed in trailer name.
        TrailerUnderscore => "underscore not allowed in trailer name",
        /// Malformed trailer header name.
        TrailerMalformedName => "malformed trailer header name",
        /// Malformed trailer header value.
        TrailerMalformedValue => "malformed trailer header value",
        /// Conflicting HTTP body framing headers.
        FramingConflict => "conflicting HTTP body framing headers",
        /// Malformed Content-Length header.
        MalformedContentLength => "malformed Content-Length header",
        /// Chunked framing overhead exceeds limit.
        OverheadTooLarge => "chunked framing overhead exceeds limit",
    }
);

marbhttp_body::define_config_builders!(
    /// Secure-by-default body decoding limits.
    SecureBodyConfig {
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
        allow_te_list: bool = false => with_allow_te_list,
    }
);

compact_items! {
    impl From<BE> for SecureBodyError {
        #[inline(always)] fn from(e: BE) -> Self {
            match e {
                BE::Incomplete => Self::Incomplete, BE::MalformedChunkSize => Self::MalformedChunkSize, BE::ChunkSizeOverflow => Self::ChunkSizeOverflow,
                BE::MalformedChunkExtension => Self::MalformedChunkExtension, BE::MissingChunkTerminator => Self::MissingChunkTerminator, BE::MalformedTrailer => Self::MalformedTrailer,
                BE::BodyTooLarge => Self::BodyTooLarge, BE::MalformedContentLength => Self::MalformedContentLength, BE::OverheadTooLarge => Self::OverheadTooLarge, _ => Self::FramingConflict,
            }
        }
    }

    /// Body framing decided from a validated secure head outcome (alias for [`Framing`]).
    pub type SecureFraming = Framing;
    /// Zero-allocation iterator over a raw HTTP trailer block with full [`SecureBodyConfig`] validation.
    pub type SecureTrailerIter<'a> = marbhttp_body::TrailerIter<'a, SecureBodyConfig>;
    /// Zero-copy streaming / pull secure chunked decoder enforcing all [`SecureBodyConfig`] invariants.
    pub type SecureChunkedDecoder = marbhttp_body::ChunkedDecoder<SecureBodyConfig>;
    /// Stateful, zero-allocation, safe in-place secure chunked decoder.
    pub type SecureInPlaceChunkedDecoder = marbhttp_body::InPlaceChunkedDecoder<SecureBodyConfig>;
    /// Zero-copy streaming / pull secure Content-Length decoder.
    pub type SecureClDecoder = marbhttp_body::ClDecoder<SecureBodyConfig>;
    /// Zero-copy streaming decoder for close-delimited secure HTTP response bodies.
    pub type SecureCloseDelimitedDecoder = marbhttp_body::CloseDelimitedDecoder<SecureBodyConfig>;
    /// Unified, stack-allocated streaming secure HTTP/1.1 body decoder with config-preserving [`Self::reset`].
    pub type SecureBodyDecoder = marbhttp_body::BodyDecoder<SecureBodyConfig>;

    const FRAMING_HEADERS: &[&[u8]] = &[b"content-length", b"transfer-encoding", b"host", b"connection", b"http2-settings", b"upgrade"];
    const SWAR_LO: u64 = 0x0101_0101_0101_0101;
    const SWAR_HI: u64 = 0x8080_8080_8080_8080;
    const SWAR_0X60: u64 = 0x6060_6060_6060_6060;
    const TCHAR_NO_UNDERSCORE: [bool; 256] = { let mut t = TE_TOKEN_CHARS; t[b'_' as usize] = false; t };

    #[inline(always)] fn is_host_4(n: &[u8]) -> bool { n.len() == 4 && is_host_w4(u32::from_le_bytes([n[0], n[1], n[2], n[3]]) | 0x2020_2020) }
    #[inline(always)] fn is_connection_10(n: &[u8]) -> bool {
        n.len() == 10 && (u64::from_le_bytes([n[0], n[1], n[2], n[3], n[4], n[5], n[6], n[7]]) | 0x2020_2020_2020_2020) == u64::from_le_bytes(*b"connecti")
            && (u16::from_le_bytes([n[8], n[9]]) | 0x2020) == u16::from_le_bytes(*b"on")
    }
    #[cold] #[inline(never)] fn validate_connection_tokens(val: &[u8]) -> R<()> {
        let bad = |t: &[u8]| is_host_4(t) || is_content_length_14(t) || is_transfer_encoding_17(t) || (has_underscore(t) && matches_obfuscated(t, &FRAMING_HEADERS[..3]));
        bail_if!(val.split(|&b| b == b',').map(trim_ows).any(bad), SE::FramingConflict);
        Ok(())
    }

    /// Single-pass O(1) length/prefix framing classifier: inspects each header name at most once.
    #[inline] fn framing_from_secure_pairs<'a>(headers: impl IntoIterator<Item = (&'a [u8], &'a [u8])>, version: u8, response_status: Option<u16>, require_host: bool, default: SF, max_cl: u64, cfg: &SC) -> R<SF> {
        let (mut cl, mut te_seen, mut is_chunked, mut host_seen) = (None, false, false, false);
        for (name, val) in headers {
            bail_if!(name.len() > 256 || val.len() > 8192 || !value_control_free(val), SE::FramingConflict);
            let has_us = validate_token_name(name).ok_or(SE::FramingConflict)?;
            if has_us { bail_if!(cfg.strict_no_underscores || matches_obfuscated(name, FRAMING_HEADERS), SE::FramingConflict); continue; }
            match name.len() {
                4 if is_host_4(name) => { bail_if!(response_status.is_none() && (host_seen || !host_valid(trim_ows(val))), SE::FramingConflict); host_seen = true; }
                10 if is_connection_10(name) => validate_connection_tokens(val)?,
                14 if is_content_length_14(name) => {
                    bail_if!(cl.is_some(), SE::FramingConflict);
                    let n = parse_content_length(trim_ows(val)).ok_or(SE::MalformedContentLength)?;
                    bail_if!(n > max_cl, SE::BodyTooLarge);
                    cl = Some(n);
                }
                17 if is_transfer_encoding_17(name) => {
                    let v = trim_ows(val);
                    if version == 1 && !te_seen && is_chunked_7(v) { (te_seen, is_chunked) = (true, true); } else { apply_te_slow(v, version, cfg.allow_te_list, &mut te_seen, &mut is_chunked)?; }
                }
                _ => {}
            }
        }
        bail_if!(
            version > 1 || (te_seen && (cl.is_some() || !is_chunked))
                || matches!(response_status, Some(s) if ((s < 200 || s == 204) && (cl.is_some() || te_seen)) || (s == 304 && te_seen))
                || (require_host && version == 1 && !host_seen),
            SE::FramingConflict
        );
        Ok(if is_chunked { SF::Chunked } else { cl.map_or(default, SF::ContentLength) })
    }

    /// Branchless 8-byte SWAR scan for `_`.
    #[inline(always)] fn has_underscore(s: &[u8]) -> bool {
        let (chunks, rem) = s.as_chunks::<8>();
        chunks.iter().any(|c| word_has_mask(u64::from_le_bytes(*c), b'_') != 0) || rem.contains(&b'_')
    }

    // RFC 9110 §6.5.1 forbidden trailer field names.
    const FORBIDDEN_TRAILERS: &[&[u8]] = &[
        b"te", b"age", b"via", b"date", b"host", b"vary", b"range", b"cookie", b"expect", b"pragma", b"expires", b"trailer", b"upgrade", b"warning", b"if-match", b"if-range", b"location", b"forwarded", b"connection",
        b"keep-alive", b"set-cookie", b"retry-after", b"content-type", b"max-forwards", b"authorization", b"cache-control", b"content-range", b"if-none-match", b"content-length", b"http2-settings", b"content-encoding",
        b"content-location", b"proxy-connection", b"www-authenticate", b"if-modified-since", b"transfer-encoding", b"proxy-authenticate", b"authentication-info", b"if-unmodified-since", b"proxy-authorization",
        b"proxy-authentication-info",
    ];
    const FORBIDDEN_LEN_MASKS: ([u32; 32], [u32; 32]) = {
        let (mut f, mut l, mut i) = ([0u32; 32], [0u32; 32], 0usize);
        while i < FORBIDDEN_TRAILERS.len() {
            let s = FORBIDDEN_TRAILERS[i];
            let bit = 1u32 << s.len();
            (f[(s[0] & 0x1F) as usize], l[(s[s.len() - 1] & 0x1F) as usize], i) = (f[(s[0] & 0x1F) as usize] | bit, l[(s[s.len() - 1] & 0x1F) as usize] | bit, i + 1);
        }
        (f, l)
    };

    /// O(1) exact RFC 9110 §6.5.1 forbidden trailer matcher (at most 2 comparisons per `(len, first_byte)` bucket).
    #[cold] #[inline(never)] fn is_forbidden_trailer_match(name: &[u8]) -> bool {
        macro_rules! fb { ($(($l:literal, $c:literal => $($lit:literal)|+)),* $(,)?) => { match (name.len(), name[0] | 0x20) { $(($l, $c) => $(name.eq_ignore_ascii_case($lit))||+,)* _ => false } }; }
        fb!(
            (2, b't' => b"te"), (3, b'a' => b"age"), (3, b'v' => b"via"), (4, b'd' => b"date"), (4, b'h' => b"host"), (4, b'v' => b"vary"), (5, b'r' => b"range"),
            (6, b'c' => b"cookie"), (6, b'e' => b"expect"), (6, b'p' => b"pragma"), (7, b'e' => b"expires"), (7, b't' => b"trailer"), (7, b'u' => b"upgrade"), (7, b'w' => b"warning"),
            (8, b'i' => b"if-match" | b"if-range"), (8, b'l' => b"location"), (9, b'f' => b"forwarded"), (10, b'c' => b"connection"), (10, b'k' => b"keep-alive"), (10, b's' => b"set-cookie"),
            (11, b'r' => b"retry-after"), (12, b'c' => b"content-type"), (12, b'm' => b"max-forwards"), (13, b'a' => b"authorization"), (13, b'c' => b"cache-control" | b"content-range"),
            (13, b'i' => b"if-none-match"), (14, b'c' => b"content-length"), (14, b'h' => b"http2-settings"), (16, b'c' => b"content-encoding" | b"content-location"),
            (16, b'p' => b"proxy-connection"), (16, b'w' => b"www-authenticate"), (17, b'i' => b"if-modified-since"), (17, b't' => b"transfer-encoding"), (18, b'p' => b"proxy-authenticate"),
            (19, b'a' => b"authentication-info"), (19, b'i' => b"if-unmodified-since"), (19, b'p' => b"proxy-authorization"), (25, b'p' => b"proxy-authentication-info"),
        )
    }

    /// O(1) first-byte + last-byte + length bitmask prefilter for RFC 9110 §6.5.1 forbidden trailer names.
    #[inline(always)] fn is_forbidden_trailer_fast(name: &[u8]) -> bool {
        let len = name.len();
        len != 0 && len < 32 && (((FORBIDDEN_LEN_MASKS.0[(name[0] & 0x1F) as usize] & FORBIDDEN_LEN_MASKS.1[(name[len - 1] & 0x1F) as usize]) >> len) & 1) != 0 && is_forbidden_trailer_match(name)
    }

    /// Checks if an underscore-containing `name` matches any target in `list` after stripping `_` and `-`.
    #[cold] #[inline(never)] fn matches_obfuscated(name: &[u8], list: &[&[u8]]) -> bool {
        let (mut buf, mut len) = ([0u8; 32], 0usize);
        for &b in name.iter().filter(|&&b| b != b'_' && b != b'-') {
            if len >= buf.len() { return false; }
            (buf[len], len) = (b.to_ascii_lowercase(), len + 1);
        }
        len != 0 && list.iter().any(|&lit| lit.iter().copied().filter(|&b| b != b'-').eq(buf[..len].iter().copied()))
    }

    #[cold] #[inline(never)] fn scan_and_validate_trailer_line_slow(s: &[u8], c: &SC) -> R<(usize, usize, usize)> {
        let (colon, eol, after) = scan_trailer_line(s, 0, c.strict_crlf, c.max_trailer_line)?.ok_or(SE::Incomplete)?;
        let name = &s[..colon];
        bail_if!(colon > 256, SE::TrailerMalformedName);
        let has_us = has_underscore(name);
        bail_if!(is_forbidden_trailer_fast(name) || (has_us && matches_obfuscated(name, FORBIDDEN_TRAILERS)), SE::TrailerFramingHeader);
        bail_if!(has_us && c.strict_no_underscores, SE::TrailerUnderscore);
        bail_if!(!name.iter().all(|&b| TE_TOKEN_CHARS[b as usize]), SE::TrailerMalformedName);
        bail_if!(!value_control_free(&s[colon + 1..eol]), SE::TrailerMalformedValue);
        Ok((after, colon, eol))
    }

    /// Leaf 4-byte unrolled `TCHAR_NO_UNDERSCORE` LUT name scan.
    #[inline(always)] fn scan_trl_name(ns: &[u8]) -> usize {
        let mut col = 0usize;
        while col + 4 <= ns.len() && (TCHAR_NO_UNDERSCORE[ns[col] as usize] & TCHAR_NO_UNDERSCORE[ns[col + 1] as usize] & TCHAR_NO_UNDERSCORE[ns[col + 2] as usize] & TCHAR_NO_UNDERSCORE[ns[col + 3] as usize]) { col += 4; }
        while col < ns.len() && TCHAR_NO_UNDERSCORE[ns[col] as usize] { col += 1; }
        col
    }

    /// Leaf 16-byte unrolled GPR SWAR scan for trailer value EOL; returns `usize::MAX` on missing EOL or CTL byte.
    #[inline(always)] fn scan_trl_val(v: &[u8]) -> usize {
        let mut i = swar_find_word_hit(v, |vw| (vw | vw.wrapping_add(SWAR_LO) | !vw.wrapping_add(SWAR_0X60)) & SWAR_HI);
        while i < v.len() {
            match v[i] { b'\r' | b'\n' => return i, b if (b < 0x20 && b != b'\t') || b == 0x7F => return usize::MAX, _ => i += 1 }
        }
        usize::MAX
    }

    /// SWAR name scan + 16-byte unrolled SWAR value scan for one secure trailer line.
    #[inline(always)] fn scan_trl_line(s: &[u8], count: usize, c: &SC) -> R<(usize, usize, usize)> {
        bail_if!(count > c.max_trailers, SE::MalformedTrailer);
        let scan_end = s.len().min(c.max_trailer_line.saturating_add(1));
        let col = scan_trl_name(&s[..scan_end.min(257)]);
        if col == 0 || col > 256 || col >= scan_end || s[col] != b':' { return scan_and_validate_trailer_line_slow(s, c); }
        let rel_eol = scan_trl_val(&s[col + 1..scan_end]);
        if rel_eol == usize::MAX { return scan_and_validate_trailer_line_slow(s, c); }
        let eol = col + 1 + rel_eol;
        let after = if starts_with_crlf(&s[eol..]) { eol + 2 } else if !c.strict_crlf && s[eol] == b'\n' { eol + 1 } else { return scan_and_validate_trailer_line_slow(s, c); };
        if is_forbidden_trailer_fast(&s[..col]) { Err(SE::TrailerFramingHeader) } else { Ok((after, col, eol)) }
    }

    #[inline(always)] fn secure_trailer_name_fast_ok(name: &[u8]) -> bool { name.len() <= 256 && !is_forbidden_trailer_fast(name) && !has_underscore(name) }

    /// Validates a raw trailer block against all [`SecureBodyConfig`] rules.
    #[inline] pub fn validate_trailers(mut rem: &[u8], c: &SC) -> R<()> {
        for _ in 0..c.max_trailers {
            if rem.is_empty() { return Ok(()); }
            rem = &rem[scan_trl_line(rem, 0, c).map_err(|e| if e == SE::Incomplete { SE::MalformedTrailer } else { e })?.0..];
        }
        rem.is_empty().then_some(()).ok_or(SE::MalformedTrailer)
    }

    #[inline] fn check_outbound_trailer(count: usize, name: &[u8], value: &[u8], has_us: bool, cfg: &SC, allowlist: Option<&[&[u8]]>) -> Result<(), EncodeError> {
        bail_if!(name.len() > 256, EncodeError::InvalidTrailerName);
        bail_if!(
            count > cfg.max_trailers || name.len().saturating_add(2).saturating_add(value.len()) > cfg.max_trailer_line
                || is_forbidden_trailer_fast(name) || (has_us && (matches_obfuscated(name, FORBIDDEN_TRAILERS) || cfg.strict_no_underscores))
                || allowlist.is_some_and(|allowed| !allowed.iter().any(|&a| name.eq_ignore_ascii_case(a))),
            EncodeError::ForbiddenTrailer
        );
        Ok(())
    }

    /// Outbound trailer security policy enforcing RFC 9110 §6.5.1 forbidden checks and an optional allowlist.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)] pub struct SecureEncodePolicy { config: SC, allowlist: Option<&'static [&'static [u8]]> }
    impl SecureEncodePolicy {
        /// Creates a new outbound policy using `config` with no allowlist restriction.
        #[inline(always)] pub const fn new(config: SC) -> Self { Self { config, allowlist: None } }
        /// Restricts emitted trailer names (case-insensitively) to `allowlist` in addition to RFC 9110 §6.5.1 checks.
        #[inline(always)] pub const fn with_trailer_allowlist(mut self, allowlist: &'static [&'static [u8]]) -> Self { (self.allowlist = Some(allowlist), self).1 }
    }
    impl marbhttp_body::EncodePolicy for SecureEncodePolicy {
        #[inline] fn check_trailer(&self, count: usize, name: &[u8], value: &[u8], has_us: bool) -> Result<(), EncodeError> { check_outbound_trailer(count, name, value, has_us, &self.config, self.allowlist) }
    }
}

impl_default!(SecureEncodePolicy => Self::new(SC::new()); ChunkedEncoder => Self::new(););

macro_rules! pub_fns {
    ($($(#[$m:meta])* $name:ident $([$($g:tt)*])? ($($p:ident: $pt:ty),*) -> $ret:ty => $body:expr;)*) => {
        $($(#[$m])* #[inline] pub fn $name $(<$($g)*>)? ($($p: $pt),*) -> $ret { $body })*
    };
}

pub_fns!(
    /// Decides secure request body framing from a validated [`SecureOutcome`](marbhttp_header_secure::SecureOutcome).
    framing_from_secure_outcome(o: &SO) -> R<SF> => decide_framing(o.content_length, o.is_chunked, SF::NoBody);
    /// Decides secure response body framing from Content-Length, chunked flag, status code, and originating [`RequestMethod`].
    framing_from_secure_response(cl: Option<u64>, ch: bool, st: u16, m: RM) -> R<SF> => decide_response_framing(cl, ch, st, m);
    /// Decides secure response body framing from a validated [`SecureResponseOutcome`](marbhttp_header_secure::SecureResponseOutcome) and originating [`RequestMethod`].
    framing_from_secure_response_outcome(o: &SRO, m: RM) -> R<SF> => framing_from_secure_response(o.content_length, o.is_chunked, o.code, m);
    /// Decides secure body framing from raw `(name, value)` header pairs under `cfg`.
    framing_from_secure_headers['a](headers: impl IntoIterator<Item = (&'a [u8], &'a [u8])>, version: u8, default: SF, cfg: &SC) -> R<SF> => framing_from_secure_pairs(headers, version, None, false, default, cfg.max_body, cfg);
    /// Decides secure request body framing from raw `(name, value)` header pairs under `cfg`.
    framing_from_secure_request_headers['a](headers: impl IntoIterator<Item = (&'a [u8], &'a [u8])>, version: u8, cfg: &SC) -> R<SF> => framing_from_secure_pairs(headers, version, None, true, SF::NoBody, cfg.max_body, cfg);
    /// Decides secure response body framing from raw `(name, value)` header pairs under `cfg`.
    framing_from_secure_response_headers['a](headers: impl IntoIterator<Item = (&'a [u8], &'a [u8])>, version: u8, code: u16, method: RM, cfg: &SC) -> R<SF> => {
        bail_if!(!(100..=999).contains(&code), SE::FramingConflict);
        let no_body = response_has_no_body(code, method);
        let f = framing_from_secure_pairs(headers, version, Some(code), false, SF::CloseDelimited, if no_body { u64::MAX } else { cfg.max_body }, cfg)?;
        bail_if!(matches!(method, RM::Connect) && (200..300).contains(&code) && f != SF::CloseDelimited, SE::FramingConflict);
        Ok(if no_body { SF::NoBody } else { f })
    };
    /// Writes the terminating chunk (`0\r\n`), RFC 9110 §6.5.1-checked trailer lines, and final `\r\n` into `out`.
    encode_chunk_end_with_trailers['a, S: ByteSink + ?Sized](trailers: impl IntoIterator<Item = (&'a [u8], &'a [u8])>, out: &mut S) -> Result<usize, EncodeError> => encode_chunk_end_with_trailers_config(trailers, &SC::new(), None, out);
    /// Writes the terminating chunk and trailer lines checked against `cfg` (RFC 9110 §6.5.1) and optional `allowlist`.
    encode_chunk_end_with_trailers_config['a, S: ByteSink + ?Sized](trailers: impl IntoIterator<Item = (&'a [u8], &'a [u8])>, cfg: &SC, allowlist: Option<&[&[u8]]>, out: &mut S) -> Result<usize, EncodeError> => marbhttp_body::encode::encode_chunk_end_with_trailers_checked(trailers, out, |n, name, val, has_us| check_outbound_trailer(n, name, val, has_us, cfg, allowlist));
);

marbhttp_body::impl_body_policy!(
    SecureBodyConfig,
    SecureBodyError,
    |s, b, p, nc| match scan_trl_line(&b[p..], nc, s) {
        Ok((n, col, eol)) => Ok(Some((col, p + eol, p + n))),
        Err(SE::Incomplete) => Ok(None),
        Err(e) => Err(e),
    },
    secure_trailer_name_fast_ok,
    |s, headers, version| framing_from_secure_request_headers(headers.into_iter().map(IntoHeaderPair::into_header_pair), version, s),
    |s, headers, version, code, method| framing_from_secure_response_headers(headers.into_iter().map(IntoHeaderPair::into_header_pair), version, code, method, s)
);

marbhttp_body::define_decode_wrappers!(SC, SE, decode_secure_cl, decode_secure_chunked_with, decode_secure_chunked_with_trailers, decode_secure_chunked_with_trailer_cb, decode_secure_chunked_in_place);

macro_rules! impl_secure_encoder {
    ($name:ident, $alias:ident, $inner:ident, $(#[$dm:meta])*
     const_fns: [ $($(#[$cm:meta])* $cf:ident($($cp:ident: $ct:ty),*) -> $cr:ty => $cb:expr;)* ]
     methods: [ $($(#[$mm:meta])* $mf:ident $([$($mg:tt)*])? (&mut $ms:ident $(, $mp:ident: $mt:ty)*) -> $mr:ty => $mb:expr;)* ]
     $(extra: { $($extra:tt)* })?) => {
        $(#[$dm])*
        #[repr(transparent)] #[derive(Clone, Copy, Debug, PartialEq, Eq)] pub struct $name(marbhttp_body::$inner<SecureEncodePolicy>);
        /// Alias for [`Self`].
        pub type $alias = $name;
        impl $name {
            /// Restricts emitted trailer names (case-insensitively) to `allowlist` in addition to RFC 9110 §6.5.1 forbidden checks.
            #[inline(always)] pub const fn with_trailer_allowlist(self, allowlist: &'static [&'static [u8]]) -> Self { Self(self.0.set_policy(self.0.policy().with_trailer_allowlist(allowlist))) }
            /// Returns total unframed payload bytes written so far.
            #[inline(always)] pub const fn total_payload(&self) -> u64 { self.0.total_payload() }
            /// Returns total wire bytes written so far (including chunked framing overhead).
            #[inline(always)] pub const fn wire_written(&self) -> u64 { self.0.wire_written() }
            /// Returns `true` when the outbound body is complete.
            #[inline(always)] pub const fn is_finished(&self) -> bool { self.0.is_finished() }
            /// Frames `payload` as a zero-copy [`VectoredChunk`] without copying payload bytes.
            #[inline] pub fn frame_chunk<'a>(&mut self, payload: &'a [u8]) -> Result<VectoredChunk<'a>, EncodeError> { self.0.frame_chunk(payload) }
            /// Frames the final `payload` coalesced with `0\r\n\r\n` (when chunked) as a zero-copy [`VectoredChunk`], marking the encoder finished.
            #[inline] pub fn frame_final_chunk<'a>(&mut self, payload: &'a [u8]) -> Result<VectoredChunk<'a>, EncodeError> { self.0.frame_final_chunk(payload) }
            /// Finishes the body (writing `0\r\n\r\n` for chunked, or checking `Content-Length` completion).
            #[inline] pub fn finish<S: ByteSink + ?Sized>(&mut self, out: &mut S) -> Result<usize, EncodeError> { self.0.finish(out) }
            /// Finishes with RFC 9110 §6.5.1-checked trailer lines into `out`.
            #[inline] pub fn finish_with_trailers<'a, S: ByteSink + ?Sized>(&mut self, trailers: impl IntoIterator<Item = (&'a [u8], &'a [u8])>, out: &mut S) -> Result<usize, EncodeError> { self.0.finish_with_trailers(trailers, out) }
            /// Finishes with trailer lines checked against RFC 9110 §6.5.1 and runtime `allowlist`.
            #[inline] pub fn finish_with_allowed_trailers<'a, S: ByteSink + ?Sized>(&mut self, trailers: impl IntoIterator<Item = (&'a [u8], &'a [u8])>, allowlist: &[&[u8]], out: &mut S) -> Result<usize, EncodeError> {
                let cfg = self.0.policy().config;
                self.0.finish_with_trailers_checked(trailers, out, |n, name, val, has_us| check_outbound_trailer(n, name, val, has_us, &cfg, Some(allowlist)))
            }
            $($(#[$cm])* #[inline(always)] pub const fn $cf($($cp: $ct),*) -> $cr { $cb })*
            $($(#[$mm])* #[inline] pub fn $mf $(<$($mg)*>)? (&mut $ms $(, $mp: $mt)*) -> $mr { $mb })*
            $($($extra)*)?
        }
    };
}

impl_secure_encoder!(ChunkedEncoder, SecureChunkedEncoder, ChunkedEncoder,
    /// Stateful, zero-allocation secure HTTP/1.1 chunked encoder enforcing RFC 9110 §6.5.1 forbidden trailer checks and optional allowlist.
    const_fns: [
        /// Creates a new secure chunked encoder with default [`SecureBodyConfig`].
        new() -> Self => Self::with_config(SC::new());
        /// Creates a new secure chunked encoder enforcing `config`.
        with_config(config: SC) -> Self => Self(marbhttp_body::ChunkedEncoder::with_policy(SecureEncodePolicy::new(config)));
    ]
    methods: [
        /// Resets the encoder for reuse on a new message while preserving config and allowlist.
        reset(&mut self) -> () => self.0.reset();
        /// Encodes `data` as one chunk frame into `out`, returning wire bytes written.
        write_chunk[S: ByteSink + ?Sized](&mut self, data: &[u8], out: &mut S) -> Result<usize, EncodeError> => self.0.write_chunk(data, out);
    ]
);

impl_secure_encoder!(BodyEncoder, SecureBodyEncoder, BodyEncoder,
    /// Unified, stack-allocated secure outbound HTTP/1.1 body encoder enforcing RFC 9110 §6.5.1 trailer policy and optional allowlist.
    const_fns: [
        /// Creates a new unified secure body encoder for `framing` with default [`SecureBodyConfig`].
        new(framing: Framing) -> Self => Self::with_config(framing, SC::new());
        /// Creates a new unified secure body encoder for `framing` enforcing `config`.
        with_config(framing: Framing, config: SC) -> Self => Self(marbhttp_body::BodyEncoder::with_policy(framing, SecureEncodePolicy::new(config)));
        /// Derives RFC 9112 outbound response framing and constructs a secure [`BodyEncoder`] with default config.
        for_response(version: u8, status: u16, method: RequestMethod, content_length: Option<u64>) -> Result<Self, EncodeError> => Self::for_response_with_config(version, status, method, content_length, SC::new());
        /// Derives RFC 9112 outbound response framing and constructs a secure [`BodyEncoder`] enforcing `config`.
        for_response_with_config(version: u8, status: u16, method: RequestMethod, content_length: Option<u64>, config: SC) -> Result<Self, EncodeError> => match marbhttp_body::BodyEncoder::for_response_with_policy(version, status, method, content_length, SecureEncodePolicy::new(config)) { Ok(enc) => Ok(Self(enc)), Err(e) => Err(e) };
        /// Derives RFC 9112 outbound request framing and constructs a secure [`BodyEncoder`] with default config.
        for_request(version: u8, content_length: Option<u64>, chunked: bool) -> Result<Self, EncodeError> => Self::for_request_with_config(version, content_length, chunked, SC::new());
        /// Derives RFC 9112 outbound request framing and constructs a secure [`BodyEncoder`] enforcing `config`.
        for_request_with_config(version: u8, content_length: Option<u64>, chunked: bool, config: SC) -> Result<Self, EncodeError> => match marbhttp_body::BodyEncoder::for_request_with_policy(version, content_length, chunked, SecureEncodePolicy::new(config)) { Ok(enc) => Ok(Self(enc)), Err(e) => Err(e) };
    ]
    methods: [
        /// Resets the encoder for a new `framing` mode while preserving config and allowlist.
        reset(&mut self, framing: Framing) -> () => self.0.reset(framing);
        /// Writes `data` into `out` according to the active [`Framing`] mode, returning wire bytes written.
        write[S: ByteSink + ?Sized](&mut self, data: &[u8], out: &mut S) -> Result<usize, EncodeError> => self.0.write(data, out);
    ]
    extra: {
        /// Returns the active [`Framing`] mode of this encoder.
        #[inline(always)] pub const fn framing(&self) -> Framing { self.0.framing() }
    }
);
