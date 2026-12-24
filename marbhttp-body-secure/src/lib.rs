//! marbhttp-body-secure: zero-copy, zero-dependency, `no_std`-capable secure HTTP/1.1 body decoder and encoder
//! sharing chunk syntax with `marbhttp-body` via [`BodyPolicy`] and adding RFC 9110 §6.5.1 trailer validation,
//! underscore policy, and CWE-444 raw-header framing enforcement.
//!
//! ```
//! use marbhttp_body_secure::{Framing, SecureBodyConfig, SecureBodyError, SecureTrailerIter, Trailer, decode_secure_chunked_in_place, validate_trailers};
//! let cfg = SecureBodyConfig::new().with_max_body(1024);
//! let mut buf = *b"5\r\nhello\r\n0\r\nX-Digest: sha256\r\n\r\n";
//! let dec = decode_secure_chunked_in_place(&mut buf, &cfg).unwrap();
//! assert_eq!((dec.body(&buf), validate_trailers(dec.trailers(&buf), &cfg)), (b"hello".as_slice(), Ok(())));
//! assert_eq!(SecureTrailerIter::new(dec.trailers(&buf), cfg).next(), Some(Ok(Trailer { name: b"X-Digest", value: b"sha256" })));
//! assert_eq!(validate_trailers(b"Content-Length: 5\r\n", &cfg), Err(SecureBodyError::TrailerFramingHeader));
//! ```
#![cfg_attr(not(feature = "std"), no_std)]
#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub use marbhttp_body::{
    chunk_encoded_len, encode_chunk, encode_chunk_end, frame_chunk_vectored, frame_final_chunk_vectored, outbound_request_framing, outbound_response_framing, BodyPolicy, ByteSink, ClEncoder, DecodedChunked, DrainStep,
    EncodeError, Framing, InPlaceDecoded, InPlaceStep, IntoHeaderPair, RequestMethod, ResumableTrailerEncoder, SinkOverflow, SizeHint, SliceSink, Step, Trailer, VectoredChunk, VectoredTrailer,
};
use marbhttp_body::{
    decide_framing, decide_response_framing, is_connection_10, is_expect_6, scan_standalone_trailers_fast, scan_trailer_line, scan_trl_val_ctl, starts_with_crlf, validate_token_name, wrap_response_framing_ka,
    BodyError as BE, FramingAccum, TCHAR_NO_UNDERSCORE,
};
use marbhttp_header_secure::_swar::{is_content_length_14, is_host_w4, is_transfer_encoding_17};
pub use marbhttp_header_secure::KnownHeader;
use marbhttp_header_secure::{bail_if, classify_known_header, compact_items, host_valid, impl_default, trim_ows, value_control_free, SecureOutcome as SO, SecureResponseOutcome as SRO};

use {Framing as SF, RequestMethod as RM, SecureBodyConfig as SC, SecureBodyError as SE};

type R<T> = Result<T, SE>;

marbhttp_body::define_body_error!(
    /// Errors returned by secure HTTP body decoders and trailer validators.
    SecureBodyError {
        Incomplete => "incomplete HTTP body", BodyTooLarge => "body exceeds configured maximum size",
        MalformedChunkSize => "malformed chunk size", ChunkSizeOverflow => "chunk size overflow",
        MalformedChunkExtension => "malformed chunk extension", MissingChunkTerminator => "missing chunk terminator",
        MalformedTrailer => "malformed trailer", TrailerFramingHeader => "forbidden framing header in trailer",
        TrailerUnderscore => "underscore not allowed in trailer name", TrailerMalformedName => "malformed trailer header name",
        TrailerMalformedValue => "malformed trailer header value", FramingConflict => "conflicting HTTP body framing headers",
        MalformedContentLength => "malformed Content-Length header", OverheadTooLarge => "chunked framing overhead exceeds limit",
    }
);

marbhttp_body::define_config_builders!(
    /// Secure-by-default body decoding limits.
    SecureBodyConfig {
        max_body: u64 = 16 * 1024 * 1024 => with_max_body : "Maximum decoded body size in bytes (default: 16 MiB).",
        max_extension: usize = 1024 => with_max_extension : "Maximum chunk-extension byte length per chunk (default: 1024).",
        max_total_ext_bytes: usize = 16 * 1024 => with_max_total_ext_bytes : "Maximum cumulative chunk-extension bytes across an entire chunked body (default: 16 KiB).",
        strict_crlf: bool = true => with_strict_crlf : "Require strict `\\r\\n` line terminators (default: `true`).",
        strict_no_underscores: bool = true => with_strict_no_underscores : "Reject underscores `_` in trailer and raw header names (default: `true`).",
        max_trailers: usize = 64 => with_max_trailers : "Maximum number of trailer header lines (default: 64).",
        max_trailer_line: usize = 8192 => with_max_trailer_line : "Maximum byte length of a single trailer line including line terminator (default: 8192).",
        max_total_trailer_bytes: usize = 16 * 1024 => with_max_total_trailer_bytes : "Maximum cumulative byte length of all trailer lines across a chunked body (default: 16 KiB).",
        max_trailer_name: usize = 256 => with_max_trailer_name : "Maximum byte length of a single trailer or raw header name (default: 256).",
        allow_te_list: bool = false => with_allow_te_list : "Accept RFC 9112 stacked `Transfer-Encoding` lists ending in a single `chunked` (default: `false`).",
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

    #[doc = "Body framing decided from a validated secure head outcome (alias for [`Framing`])."] pub type SecureFraming = Framing;
    #[doc = "Zero-allocation iterator over a raw HTTP trailer block with full [`SecureBodyConfig`] validation."] pub type SecureTrailerIter<'a> = marbhttp_body::TrailerIter<'a, SecureBodyConfig>;
    #[doc = "Zero-copy streaming / pull secure chunked decoder enforcing all [`SecureBodyConfig`] invariants."] pub type SecureChunkedDecoder = marbhttp_body::ChunkedDecoder<SecureBodyConfig>;
    #[doc = "Stateful, zero-allocation, safe in-place secure chunked decoder."] pub type SecureInPlaceChunkedDecoder = marbhttp_body::InPlaceChunkedDecoder<SecureBodyConfig>;
    #[doc = "Zero-copy streaming / pull secure Content-Length decoder."] pub type SecureClDecoder = marbhttp_body::ClDecoder<SecureBodyConfig>;
    #[doc = "Zero-copy streaming decoder for close-delimited secure HTTP response bodies."] pub type SecureCloseDelimitedDecoder = marbhttp_body::CloseDelimitedDecoder<SecureBodyConfig>;
    #[doc = "Unified, stack-allocated streaming secure HTTP/1.1 body decoder with config-preserving [`Self::reset`]."] pub type SecureBodyDecoder = marbhttp_body::BodyDecoder<SecureBodyConfig>;

    const OBF_TRAILER: u8 = 1; const OBF_FRAMING: u8 = 2; const OBF_CONN: u8 = 4; const OBF_F: u8 = OBF_TRAILER | OBF_FRAMING; const OBF_C: u8 = OBF_TRAILER | OBF_FRAMING | OBF_CONN;

    #[inline(always)] fn is_host_4(n: &[u8]) -> bool { n.len() == 4 && is_host_w4(u32::from_le_bytes([n[0], n[1], n[2], n[3]]) | 0x2020_2020) }
    #[cold] #[inline(never)] fn parse_and_validate_connection(val: &[u8], acc: &mut FramingAccum) -> R<()> {
        for tok in val.split(|&b| b == b',').map(trim_ows) {
            bail_if!(is_host_4(tok) || is_content_length_14(tok) || is_transfer_encoding_17(tok) || (tok.contains(&b'_') && matches_obfuscated(tok, OBF_CONN)), SE::FramingConflict);
            acc.push_connection_token(tok);
        }
        Ok(())
    }

    /// Single-pass O(1) length/prefix framing + keep-alive + Expect classifier: inspects each header name and Connection token at most once.
    #[inline] fn framing_ka_expect_from_secure_pairs<'a>(headers: impl IntoIterator<Item: IntoHeaderPair<'a>>, version: u8, response_status: Option<u16>, require_host: bool, default: SF, max_cl: u64, cfg: &SC) -> R<(SF, bool, bool)> {
        let (mut acc, mut host_seen) = (FramingAccum::new(response_status.is_some(), cfg.allow_te_list, max_cl), false);
        for h in headers {
            let (name, val) = h.into_header_pair();
            bail_if!(name.len() > cfg.max_trailer_name || val.len() > 8192 || !value_control_free(val), SE::FramingConflict);
            if validate_token_name(name).ok_or(SE::FramingConflict)? { bail_if!(cfg.strict_no_underscores || matches_obfuscated(name, OBF_FRAMING), SE::FramingConflict); continue; }
            match name.len() {
                4 if is_host_4(name) => { bail_if!(response_status.is_none() && (host_seen || !host_valid(trim_ows(val))), SE::FramingConflict); host_seen = true; }
                6 if response_status.is_none() && is_expect_6(name) => acc.push_expect_value(val),
                10 if is_connection_10(name) => parse_and_validate_connection(val, &mut acc)?,
                14 if is_content_length_14(name) => acc.push_framing_pair(name, val, version)?,
                17 if is_transfer_encoding_17(name) => acc.push_framing_pair(name, val, version)?,
                _ => {}
            }
        }
        bail_if!(require_host && version == 1 && !host_seen, SE::FramingConflict);
        Ok(acc.finish_with_keep_alive_and_expect(version, response_status, default)?)
    }

    // Single source of truth for RFC 9110 §6.5.1 forbidden trailer field names, O(1) exact matcher, and O(1) perfect-hash obfuscated table.
    macro_rules! define_forbidden_trailers {
        ($(($l:literal, $c:literal => $($lit:literal : $mask:ident)|+)),* $(,)?) => {
            const FORBIDDEN_TRAILERS: &[(&[u8], u8)] = &[$($(($lit, $mask),)+)*];
            #[cold] #[inline(never)] fn is_forbidden_trailer_match(name: &[u8]) -> bool {
                match (name.len(), name[0] | 0x20) { $(($l, $c) => $(name.eq_ignore_ascii_case($lit))||+,)* _ => false }
            }
        };
    }
    define_forbidden_trailers!(
        (2, b't' => b"te": OBF_F), (3, b'a' => b"age": OBF_TRAILER), (3, b'v' => b"via": OBF_TRAILER), (4, b'd' => b"date": OBF_TRAILER), (4, b'h' => b"host": OBF_C), (4, b'v' => b"vary": OBF_TRAILER),
        (5, b'r' => b"range": OBF_TRAILER), (6, b'c' => b"cookie": OBF_TRAILER), (6, b'e' => b"expect": OBF_TRAILER), (6, b'p' => b"pragma": OBF_TRAILER), (7, b'e' => b"expires": OBF_TRAILER),
        (7, b't' => b"trailer": OBF_TRAILER), (7, b'u' => b"upgrade": OBF_F), (7, b'w' => b"warning": OBF_TRAILER), (8, b'i' => b"if-match": OBF_TRAILER | b"if-range": OBF_TRAILER), (8, b'l' => b"location": OBF_TRAILER),
        (9, b'f' => b"forwarded": OBF_TRAILER), (10, b'c' => b"connection": OBF_F), (10, b'k' => b"keep-alive": OBF_F), (10, b's' => b"set-cookie": OBF_TRAILER), (11, b'r' => b"retry-after": OBF_TRAILER),
        (12, b'c' => b"content-type": OBF_TRAILER), (12, b'm' => b"max-forwards": OBF_TRAILER), (13, b'a' => b"authorization": OBF_TRAILER), (13, b'c' => b"cache-control": OBF_TRAILER | b"content-range": OBF_TRAILER),
        (13, b'i' => b"if-none-match": OBF_TRAILER), (14, b'c' => b"content-length": OBF_C), (14, b'h' => b"http2-settings": OBF_F), (16, b'c' => b"content-encoding": OBF_TRAILER | b"content-location": OBF_TRAILER),
        (16, b'p' => b"proxy-connection": OBF_F), (16, b'w' => b"www-authenticate": OBF_TRAILER), (17, b'i' => b"if-modified-since": OBF_TRAILER), (17, b't' => b"transfer-encoding": OBF_C),
        (18, b'p' => b"proxy-authenticate": OBF_TRAILER), (19, b'a' => b"authentication-info": OBF_TRAILER), (19, b'i' => b"if-unmodified-since": OBF_TRAILER), (19, b'p' => b"proxy-authorization": OBF_TRAILER),
        (25, b'p' => b"proxy-authentication-info": OBF_TRAILER),
    );
    const FORBIDDEN_LEN_MASKS: ([u32; 32], [u32; 32]) = {
        let (mut f, mut l, mut i) = ([0u32; 32], [0u32; 32], 0usize);
        while i < FORBIDDEN_TRAILERS.len() { let s = FORBIDDEN_TRAILERS[i].0; let bit = 1u32 << s.len(); (f[(s[0] & 0x1F) as usize], l[(s[s.len() - 1] & 0x1F) as usize], i) = (f[(s[0] & 0x1F) as usize] | bit, l[(s[s.len() - 1] & 0x1F) as usize] | bit, i + 1); }
        (f, l)
    };
    type ObfEntry = ([u8; 24], u8, u8);
    // Compile-time zero-collision 256-slot perfect hash table over all 41 hyphen-stripped forbidden names.
    const OBF_TABLE: ([ObfEntry; FORBIDDEN_TRAILERS.len()], [u8; 256]) = {
        let (mut entries, mut idx, mut i) = ([([0u8; 24], 0u8, 0u8); FORBIDDEN_TRAILERS.len()], [0xFFu8; 256], 0usize);
        while i < FORBIDDEN_TRAILERS.len() {
            let ((s, mask), mut bytes, mut len, mut h, mut j) = (FORBIDDEN_TRAILERS[i], [0u8; 24], 0usize, 0u8, 0usize);
            while j < s.len() { let b = s[j]; if b != b'-' { (bytes[len], len, h) = (b, len + 1, (h ^ b).wrapping_mul(131)); } j += 1; }
            assert!(idx[h as usize] == 0xFF, "obfuscated forbidden trailer hash collision"); (entries[i], idx[h as usize], i) = ((bytes, len as u8, mask), i as u8, i + 1);
        }
        (entries, idx)
    };

    /// O(1) first-byte + last-byte + length bitmask prefilter for RFC 9110 §6.5.1 forbidden trailer names.
    #[inline(always)] fn is_forbidden_trailer_fast(name: &[u8]) -> bool {
        let len = name.len();
        len != 0 && len < 32 && (((FORBIDDEN_LEN_MASKS.0[(name[0] & 0x1F) as usize] & FORBIDDEN_LEN_MASKS.1[(name[len - 1] & 0x1F) as usize]) >> len) & 1) != 0 && is_forbidden_trailer_match(name)
    }

    /// O(1) perfect-hash lookup checking if an underscore-containing `name` matches any target in `kind` after stripping `_` and `-`.
    #[cold] #[inline(never)] fn matches_obfuscated(name: &[u8], kind: u8) -> bool {
        let (mut buf, mut len, mut h) = ([0u8; 24], 0usize, 0u8);
        for &b in name {
            if b == b'_' || b == b'-' { continue; } else if len >= buf.len() { return false; }
            let lo = b.to_ascii_lowercase(); (buf[len], len, h) = (lo, len + 1, (h ^ lo).wrapping_mul(131));
        }
        let idx = OBF_TABLE.1[h as usize] as usize; if len == 0 || idx >= OBF_TABLE.0.len() { return false; }
        let (ref bytes, slen, mask) = OBF_TABLE.0[idx]; (mask & kind) != 0 && slen as usize == len && bytes[..len] == buf[..len]
    }

    #[cold] #[inline(never)] fn scan_and_validate_trailer_line_slow(s: &[u8], c: &SC) -> R<(usize, usize, usize)> {
        let (colon, eol, after) = scan_trailer_line(s, 0, c.strict_crlf, c.max_trailer_line.saturating_sub(if c.strict_crlf { 2 } else { 1 }))?.ok_or(SE::Incomplete)?;
        bail_if!(after > c.max_trailer_line, SE::MalformedTrailer); bail_if!(colon > c.max_trailer_name, SE::TrailerMalformedName);
        let (name, has_us) = (&s[..colon], s[..colon].contains(&b'_'));
        bail_if!(is_forbidden_trailer_fast(name) || (has_us && matches_obfuscated(name, OBF_TRAILER)), SE::TrailerFramingHeader);
        bail_if!(has_us && c.strict_no_underscores, SE::TrailerUnderscore);
        bail_if!(validate_token_name(name).is_none(), SE::TrailerMalformedName); bail_if!(!value_control_free(&s[colon + 1..eol]), SE::TrailerMalformedValue);
        Ok((after, colon, eol))
    }

    /// Leaf 4-byte unrolled `TCHAR_NO_UNDERSCORE` LUT name scan.
    #[inline(always)] fn scan_trl_name(ns: &[u8]) -> usize {
        let mut col = 0usize;
        while col + 4 <= ns.len() && (TCHAR_NO_UNDERSCORE[ns[col] as usize] & TCHAR_NO_UNDERSCORE[ns[col + 1] as usize] & TCHAR_NO_UNDERSCORE[ns[col + 2] as usize] & TCHAR_NO_UNDERSCORE[ns[col + 3] as usize]) { col += 4; }
        while col < ns.len() && TCHAR_NO_UNDERSCORE[ns[col] as usize] { col += 1; }
        col
    }

    /// SWAR name scan + 16-byte unrolled SWAR value scan for one secure trailer line.
    #[inline(always)] fn scan_trl_line(s: &[u8], count: usize, c: &SC) -> R<(usize, usize, usize)> {
        bail_if!(count > c.max_trailers, SE::MalformedTrailer);
        let max_content = c.max_trailer_line.saturating_sub(if c.strict_crlf { 2 } else { 1 });
        let scan_end = s.len().min(max_content.saturating_add(1));
        let col = scan_trl_name(&s[..scan_end.min(c.max_trailer_name.saturating_add(1))]);
        if col == 0 || col > c.max_trailer_name || col >= scan_end || s[col] != b':' { return scan_and_validate_trailer_line_slow(s, c); }
        let rel_eol = scan_trl_val_ctl(&s[col + 1..scan_end]);
        if rel_eol == usize::MAX { return scan_and_validate_trailer_line_slow(s, c); }
        let eol = col + 1 + rel_eol;
        let after = if starts_with_crlf(&s[eol..]) { eol + 2 } else if !c.strict_crlf && s[eol] == b'\n' { eol + 1 } else { return scan_and_validate_trailer_line_slow(s, c); };
        bail_if!(after > c.max_trailer_line, SE::MalformedTrailer);
        if is_forbidden_trailer_fast(&s[..col]) { Err(SE::TrailerFramingHeader) } else { Ok((after, col, eol)) }
    }

    #[inline(always)] fn secure_trailer_name_fast_ok(name: &[u8], max_name: usize) -> bool { name.len() <= max_name && !is_forbidden_trailer_fast(name) }

    #[cold] #[inline(never)] fn validate_trailers_slow(mut rem: &[u8], cnt: usize, mut total: usize, c: &SC) -> R<()> {
        for _ in cnt..c.max_trailers {
            if rem.is_empty() { return Ok(()); }
            let n = scan_trl_line(rem, 0, c).map_err(|e| if e == SE::Incomplete { SE::MalformedTrailer } else { e })?.0;
            total = total.saturating_add(n); bail_if!(total > c.max_total_trailer_bytes, SE::MalformedTrailer); rem = &rem[n..];
        }
        rem.is_empty().then_some(()).ok_or(SE::MalformedTrailer)
    }
    /// Validates a raw trailer block against all [`SecureBodyConfig`] rules.
    #[inline] pub fn validate_trailers(rem: &[u8], c: &SC) -> R<()> {
        bail_if!(rem.len() > c.max_total_trailer_bytes, SE::MalformedTrailer);
        let (pos, cnt) = c.trailer_crlf_content_limit().map_or((0, 0), |mc| scan_standalone_trailers_fast::<false, true, _, _>(rem, c.strict_crlf, (c.max_trailers, mc, c.max_total_trailer_bytes), |n| secure_trailer_name_fast_ok(n, c.max_trailer_name), |_| {}));
        if pos == rem.len() { Ok(()) } else { validate_trailers_slow(&rem[pos..], cnt, pos, c) }
    }

    #[doc = "Maximum number of non-[`KnownHeader`] custom trailer names stored in a [`TrailerAllowlist`] (`16`)."] pub const MAX_CUSTOM_ALLOWLIST: usize = 16;
    const ALLOWLIST_OVERFLOW: u8 = u8::MAX;

    #[inline(always)] const fn eq_ascii_ci_const(a: &[u8], b: &[u8]) -> bool {
        if a.len() != b.len() { return false; } let mut i = 0usize; while i < a.len() { if !a[i].eq_ignore_ascii_case(&b[i]) { return false; } i += 1; } true
    }
    #[inline(always)] const fn known_hash_const(s: &[u8]) -> usize { let l = s.len(); ((((s[0] | 0x20) as usize) * 31) ^ (((s[1] | 0x20) as usize) * 19) ^ (((s[l - 1] | 0x20) as usize) * 109) ^ (((s[l - 2] | 0x20) as usize) * 67) ^ (((s[l >> 1] | 0x20) as usize) * 131) ^ (l * 17)) & 255 }
    // Compile-time zero-collision 256-slot O(1) perfect hash table over all 64 KnownHeader variants.
    const KNOWN_HASH_TABLE: [u8; 256] = {
        let (mut t, mut i) = ([0xFFu8; 256], 0usize);
        while i < KnownHeader::COUNT { let h = known_hash_const(KnownHeader::ALL[i].as_bytes()); assert!(t[h] == 0xFF, "KnownHeader perfect hash collision"); (t[h], i) = (i as u8, i + 1); }
        t
    };
    #[inline(always)] const fn find_known_header_const(name: &[u8]) -> Option<KnownHeader> {
        if name.len() < 2 || name.len() > 32 { return None; }
        let idx = KNOWN_HASH_TABLE[known_hash_const(name)] as usize;
        if idx < KnownHeader::COUNT && eq_ascii_ci_const(name, KnownHeader::ALL[idx].as_bytes()) { Some(KnownHeader::ALL[idx]) } else { None }
    }

    #[doc = "Compiled O(1) outbound trailer allowlist using a 64-bit [`KnownHeader`] bitmask plus up to [`MAX_CUSTOM_ALLOWLIST`] (16) custom names."]
    #[derive(Clone, Copy, Debug, PartialEq, Eq)] pub struct TrailerAllowlist<'a> { known_mask: u64, custom_len_mask: u32, custom_first_mask: u32, custom_len: u8, custom: [&'a [u8]; MAX_CUSTOM_ALLOWLIST] }
    impl<'a> TrailerAllowlist<'a> {
        #[doc = "Creates an empty allowlist rejecting all trailer names until entries are added."] #[inline(always)] pub const fn empty() -> Self { Self { known_mask: 0, custom_len_mask: 0, custom_first_mask: 0, custom_len: 0, custom: [b""; MAX_CUSTOM_ALLOWLIST] } }
        #[inline(always)] const fn overflowed() -> Self { Self { known_mask: 0, custom_len_mask: 0, custom_first_mask: 0, custom_len: ALLOWLIST_OVERFLOW, custom: [b""; MAX_CUSTOM_ALLOWLIST] } }
        #[doc = "Returns `true` if construction exceeded [`MAX_CUSTOM_ALLOWLIST`] custom names (causing this allowlist to fail closed)."] #[inline(always)] pub const fn is_overflowed(&self) -> bool { self.custom_len == ALLOWLIST_OVERFLOW }
        #[doc = "Allows standard [`KnownHeader`] `h` in O(1) via bitmask."] #[inline(always)] pub const fn with_known(mut self, h: KnownHeader) -> Self { if !self.is_overflowed() { self.known_mask |= 1u64 << h.index(); } self }
        #[inline] const fn build_from_slice(names: &[&'a [u8]]) -> Result<Self, EncodeError> {
            let (mut out, mut i) = (Self::empty(), 0usize);
            while i < names.len() {
                let n = names[i];
                if !n.is_empty() {
                    if let Some(kh) = find_known_header_const(n) { out.known_mask |= 1u64 << kh.index(); }
                    else if (out.custom_len as usize) < MAX_CUSTOM_ALLOWLIST {
                        (out.custom[out.custom_len as usize], out.custom_len) = (n, out.custom_len + 1);
                        out.custom_len_mask |= 1u32 << if n.len() < 32 { n.len() } else { 31 }; out.custom_first_mask |= 1u32 << (n[0] & 0x1F);
                    } else { return Err(EncodeError::ForbiddenTrailer); }
                }
                i += 1;
            }
            Ok(out)
        }
        #[doc = "Compiles a slice of trailer names into an O(1) [`TrailerAllowlist`], returning `Err(EncodeError::ForbiddenTrailer)` if more than [`MAX_CUSTOM_ALLOWLIST`] (16) custom names are supplied."] #[inline] pub const fn try_from_slice(names: &[&'a [u8]]) -> Result<Self, EncodeError> { Self::build_from_slice(names) }
        #[doc = "Compiles a slice of trailer names into an O(1) [`TrailerAllowlist`]; fails closed (rejecting all trailers, [`Self::is_overflowed`] `== true`) if more than [`MAX_CUSTOM_ALLOWLIST`] (16) custom names are supplied instead of silently truncating."] #[inline] pub const fn from_slice(names: &[&'a [u8]]) -> Self { match Self::build_from_slice(names) { Ok(v) => v, Err(_) => Self::overflowed() } }
        #[doc = "Returns `true` if `name` is permitted by this allowlist (always `false` if [`Self::is_overflowed`])."]
        #[inline(always)] pub fn contains(&self, name: &[u8]) -> bool {
            if name.is_empty() || self.is_overflowed() { return false; }
            if let Some(kh) = classify_known_header(name) { return (self.known_mask & (1u64 << kh.index())) != 0; }
            if self.custom_len == 0 || (self.custom_len_mask & (1u32 << name.len().min(31))) == 0 || (self.custom_first_mask & (1u32 << (name[0] & 0x1F))) == 0 { return false; }
            self.custom[..self.custom_len as usize].iter().any(|&a| name.eq_ignore_ascii_case(a))
        }
    }

    #[inline] fn check_outbound_trailer(count: usize, total_bytes: usize, name: &[u8], value: &[u8], has_us: bool, cfg: &SC, allowlist: Option<&TrailerAllowlist<'_>>) -> Result<(), EncodeError> {
        bail_if!(name.len() > cfg.max_trailer_name, EncodeError::InvalidTrailerName);
        bail_if!(
            count > cfg.max_trailers || total_bytes > cfg.max_total_trailer_bytes || name.len().saturating_add(value.len()).saturating_add(4) > cfg.max_trailer_line
                || is_forbidden_trailer_fast(name) || (has_us && (matches_obfuscated(name, OBF_TRAILER) || cfg.strict_no_underscores))
                || allowlist.is_some_and(|allowed| !allowed.contains(name)),
            EncodeError::ForbiddenTrailer
        );
        Ok(())
    }

    #[doc = "Outbound trailer security policy enforcing RFC 9110 §6.5.1 forbidden checks and an optional O(1) [`TrailerAllowlist`] (up to [`MAX_CUSTOM_ALLOWLIST`] custom names)."]
    #[derive(Clone, Copy, Debug, PartialEq, Eq)] pub struct SecureEncodePolicy { config: SC, allowlist: Option<TrailerAllowlist<'static>> }
    impl SecureEncodePolicy {
        #[doc = "Creates a new outbound policy using `config` with no allowlist restriction."] #[inline(always)] pub const fn new(config: SC) -> Self { Self { config, allowlist: None } }
        #[doc = "Restricts emitted trailer names (case-insensitively) to `allowlist`, returning `Err(EncodeError::ForbiddenTrailer)` if more than [`MAX_CUSTOM_ALLOWLIST`] (16) custom names are supplied."] #[inline(always)] pub const fn try_with_trailer_allowlist(mut self, allowlist: &'static [&'static [u8]]) -> Result<Self, EncodeError> { match TrailerAllowlist::try_from_slice(allowlist) { Ok(a) => { self.allowlist = Some(a); Ok(self) } Err(e) => Err(e) } }
        #[doc = "Restricts emitted trailer names (case-insensitively) to `allowlist` (fails closed if more than [`MAX_CUSTOM_ALLOWLIST`] custom names are supplied; prefer [`Self::try_with_trailer_allowlist`] for eager error reporting)."] #[inline(always)] pub const fn with_trailer_allowlist(mut self, allowlist: &'static [&'static [u8]]) -> Self { (self.allowlist = Some(TrailerAllowlist::from_slice(allowlist)), self).1 }
        #[doc = "Restricts emitted trailer names to a precompiled O(1) [`TrailerAllowlist`]."] #[inline(always)] pub const fn with_compiled_allowlist(mut self, allowlist: TrailerAllowlist<'static>) -> Self { (self.allowlist = Some(allowlist), self).1 }
    }
    impl marbhttp_body::EncodePolicy for SecureEncodePolicy {
        #[inline] fn check_trailer(&self, count: usize, total_bytes: usize, name: &[u8], value: &[u8], has_us: bool) -> Result<(), EncodeError> { check_outbound_trailer(count, total_bytes, name, value, has_us, &self.config, self.allowlist.as_ref()) }
    }
}

impl_default!(SecureEncodePolicy => Self::new(SC::new()); ChunkedEncoder => Self::new(););

macro_rules! pub_fns {
    ($($name:ident $([$($g:tt)*])? ($($p:ident: $pt:ty),*) -> $ret:ty : $doc:literal => $body:expr;)*) => {
        $(#[doc = $doc] #[inline] pub fn $name $(<$($g)*>)? ($($p: $pt),*) -> $ret { $body })*
    };
}

pub_fns!(
    framing_from_secure_outcome(o: &SO) -> R<SF> : "Decides secure request body framing from a validated [`SecureOutcome`](marbhttp_header_secure::SecureOutcome)." => decide_framing(o.content_length, o.is_chunked, SF::NoBody);
    framing_from_secure_response(cl: Option<u64>, ch: bool, st: u16, m: RM) -> R<SF> : "Decides secure response body framing from Content-Length, chunked flag, status code, and originating [`RequestMethod`]." => decide_response_framing(cl, ch, st, m);
    framing_from_secure_response_outcome(o: &SRO, m: RM) -> R<SF> : "Decides secure response body framing from a validated [`SecureResponseOutcome`](marbhttp_header_secure::SecureResponseOutcome) and originating [`RequestMethod`]." => framing_from_secure_response(o.content_length, o.is_chunked, o.code, m);
    framing_from_secure_headers['a](headers: impl IntoIterator<Item: IntoHeaderPair<'a>>, version: u8, default: SF, cfg: &SC) -> R<SF> : "Decides secure body framing from header pairs under `cfg`." => framing_ka_expect_from_secure_pairs(headers, version, None, false, default, cfg.max_body, cfg).map(|(f, _, _)| f);
    framing_from_secure_request_headers['a](headers: impl IntoIterator<Item: IntoHeaderPair<'a>>, version: u8, cfg: &SC) -> R<SF> : "Decides secure request body framing from header pairs under `cfg`." => framing_ka_expect_from_secure_pairs(headers, version, None, true, SF::NoBody, cfg.max_body, cfg).map(|(f, _, _)| f);
    framing_from_secure_response_headers['a](headers: impl IntoIterator<Item: IntoHeaderPair<'a>>, version: u8, code: u16, method: RM, cfg: &SC) -> R<SF> : "Decides secure response body framing from header pairs under `cfg`." => wrap_response_framing_ka(code, method, cfg.max_body, |lim| framing_ka_expect_from_secure_pairs(headers, version, Some(code), false, SF::CloseDelimited, lim, cfg).map(|(f, ka, _)| (f, ka))).map(|(f, _)| f);
    encode_chunk_end_with_trailers['a, S: ByteSink + ?Sized](trailers: impl IntoIterator<Item = (&'a [u8], &'a [u8])>, out: &mut S) -> Result<usize, EncodeError> : "Writes the terminating chunk (`0\\r\\n`), RFC 9110 §6.5.1-checked trailer lines, and final `\\r\\n` into `out`." => encode_chunk_end_with_trailers_config(trailers, &SC::new(), None, out);
    encode_chunk_end_with_trailers_config['a, S: ByteSink + ?Sized](trailers: impl IntoIterator<Item = (&'a [u8], &'a [u8])>, cfg: &SC, allowlist: Option<&[&[u8]]>, out: &mut S) -> Result<usize, EncodeError> : "Writes the terminating chunk and trailer lines checked against `cfg` (RFC 9110 §6.5.1) and optional `allowlist`." => {
        let compiled = match allowlist { Some(a) => Some(TrailerAllowlist::try_from_slice(a)?), None => None };
        marbhttp_body::encode::encode_chunk_end_with_trailers_checked(trailers, out, |n, tb, name, val, has_us| check_outbound_trailer(n, tb, name, val, has_us, cfg, compiled.as_ref()))
    };
);

marbhttp_body::impl_body_policy!(
    SecureBodyConfig, SecureBodyError,
    |s, b, p, nc| match scan_trl_line(&b[p..], nc, s) { Ok((n, col, eol)) => Ok(Some((col, p + eol, p + n))), Err(SE::Incomplete) => Ok(None), Err(e) => Err(e) },
    |s, name| secure_trailer_name_fast_ok(name, s.max_trailer_name),
    |s, headers, version| framing_ka_expect_from_secure_pairs(headers, version, None, true, SF::NoBody, s.max_body, s),
    |s, headers, version, code, method| wrap_response_framing_ka(code, method, s.max_body, |lim| framing_ka_expect_from_secure_pairs(headers, version, Some(code), false, SF::CloseDelimited, lim, s).map(|(f, ka, _)| (f, ka))),
    ctl: true, crlf_line: |s| s.max_trailer_line.checked_sub(2), max_content: |s| s.max_trailer_line.saturating_sub(if s.strict_crlf { 2 } else { 1 })
);

marbhttp_body::define_decode_wrappers!(SC, SE, decode_secure_cl, decode_secure_chunked_with, decode_secure_chunked_with_trailers, decode_secure_chunked_with_trailer_cb, decode_secure_chunked_in_place);

macro_rules! impl_secure_encoder {
    ($name:ident, $alias:ident, $inner:ident, $doc:literal,
     const_fns: [ $($cf:ident($($cp:ident: $ct:ty),*) -> $cr:ty : $cdoc:literal => $cb:expr;)* ]
     methods: [ $($mf:ident $([$($mg:tt)*])? (&mut $ms:ident $(, $mp:ident: $mt:ty)*) -> $mr:ty : $mdoc:literal => $mb:expr;)* ]
     $(extra: { $($extra:tt)* })?) => {
        #[doc = $doc] #[repr(transparent)] #[derive(Clone, Copy, Debug, PartialEq, Eq)] pub struct $name(marbhttp_body::$inner<SecureEncodePolicy>);
        #[doc = "Alias for [`Self`]."] pub type $alias = $name;
        impl $name {
            #[doc = "Restricts emitted trailer names (case-insensitively) to `allowlist`, returning `Err(EncodeError::ForbiddenTrailer)` if more than [`MAX_CUSTOM_ALLOWLIST`] (16) custom names are supplied."] #[inline(always)] pub const fn try_with_trailer_allowlist(self, allowlist: &'static [&'static [u8]]) -> Result<Self, EncodeError> { match self.0.policy().try_with_trailer_allowlist(allowlist) { Ok(p) => Ok(Self(self.0.set_policy(p))), Err(e) => Err(e) } }
            #[doc = "Restricts emitted trailer names (case-insensitively) to `allowlist` (fails closed if more than [`MAX_CUSTOM_ALLOWLIST`] custom names are supplied; prefer [`Self::try_with_trailer_allowlist`] for eager error reporting)."] #[inline(always)] pub const fn with_trailer_allowlist(self, allowlist: &'static [&'static [u8]]) -> Self { Self(self.0.set_policy(self.0.policy().with_trailer_allowlist(allowlist))) }
            #[doc = "Restricts emitted trailer names to a precompiled O(1) [`TrailerAllowlist`]."] #[inline(always)] pub const fn with_compiled_allowlist(self, allowlist: TrailerAllowlist<'static>) -> Self { Self(self.0.set_policy(self.0.policy().with_compiled_allowlist(allowlist))) }
            #[doc = "Returns total unframed payload bytes written so far."] #[inline(always)] pub const fn total_payload(&self) -> u64 { self.0.total_payload() }
            #[doc = "Returns total wire bytes written so far (including chunked framing overhead)."] #[inline(always)] pub const fn wire_written(&self) -> u64 { self.0.wire_written() }
            #[doc = "Returns `true` when the outbound body is complete."] #[inline(always)] pub const fn is_finished(&self) -> bool { self.0.is_finished() }
            #[doc = "Returns remaining payload size bounds."] #[inline(always)] pub const fn size_hint(&self) -> SizeHint { self.0.size_hint() }
            #[doc = "Frames `payload` as a zero-copy [`VectoredChunk`] without copying payload bytes."] #[inline] pub fn frame_chunk<'a>(&mut self, payload: &'a [u8]) -> Result<VectoredChunk<'a>, EncodeError> { self.0.frame_chunk(payload) }
            #[doc = "Frames the final `payload` coalesced with `0\\r\\n\\r\\n` (when chunked) as a zero-copy [`VectoredChunk`], marking the encoder finished."] #[inline] pub fn frame_final_chunk<'a>(&mut self, payload: &'a [u8]) -> Result<VectoredChunk<'a>, EncodeError> { self.0.frame_final_chunk(payload) }
            #[doc = "Finishes the body (writing `0\\r\\n\\r\\n` for chunked, or checking `Content-Length` completion)."] #[inline] pub fn finish<S: ByteSink + ?Sized>(&mut self, out: &mut S) -> Result<usize, EncodeError> { self.0.finish(out) }
            #[doc = "Finishes with RFC 9110 §6.5.1-checked trailer lines into `out`."] #[inline] pub fn finish_with_trailers<'a, S: ByteSink + ?Sized>(&mut self, trailers: impl IntoIterator<Item = (&'a [u8], &'a [u8])>, out: &mut S) -> Result<usize, EncodeError> { self.0.finish_with_trailers(trailers, out) }
            #[doc = "Finishes with trailer lines checked against RFC 9110 §6.5.1 and runtime `allowlist`."]
            #[inline] pub fn finish_with_allowed_trailers<'a, S: ByteSink + ?Sized>(&mut self, trailers: impl IntoIterator<Item = (&'a [u8], &'a [u8])>, allowlist: &[&[u8]], out: &mut S) -> Result<usize, EncodeError> {
                let (cfg, compiled) = (self.0.policy().config, TrailerAllowlist::try_from_slice(allowlist)?);
                self.0.finish_with_trailers_checked(trailers, out, |n, tb, name, val, has_us| check_outbound_trailer(n, tb, name, val, has_us, &cfg, Some(&compiled)))
            }
            #[doc = "Transitions this encoder into finished state and returns a policy-enforcing [`ResumableTrailerEncoder`]."] #[inline] pub fn resumable_trailers<'a>(&mut self, trailers: &'a [(&'a [u8], &'a [u8])]) -> Result<ResumableTrailerEncoder<'a, SecureEncodePolicy>, EncodeError> { self.0.resumable_trailers(trailers) }
            $(#[doc = $cdoc] #[inline(always)] pub const fn $cf($($cp: $ct),*) -> $cr { $cb })*
            $(#[doc = $mdoc] #[inline] pub fn $mf $(<$($mg)*>)? (&mut $ms $(, $mp: $mt)*) -> $mr { $mb })*
            $($($extra)*)?
        }
    };
}

impl_secure_encoder!(ChunkedEncoder, SecureChunkedEncoder, ChunkedEncoder,
    "Stateful, zero-allocation secure HTTP/1.1 chunked encoder enforcing RFC 9110 §6.5.1 forbidden trailer checks and optional allowlist.",
    const_fns: [
        new() -> Self : "Creates a new secure chunked encoder with default [`SecureBodyConfig`]." => Self::with_config(SC::new());
        with_config(config: SC) -> Self : "Creates a new secure chunked encoder enforcing `config`." => Self(marbhttp_body::ChunkedEncoder::with_policy(SecureEncodePolicy::new(config)));
    ]
    methods: [
        reset(&mut self) -> () : "Resets the encoder for reuse on a new message while preserving config and allowlist." => self.0.reset();
        write_chunk[S: ByteSink + ?Sized](&mut self, data: &[u8], out: &mut S) -> Result<usize, EncodeError> : "Encodes `data` as one chunk frame into `out`, returning wire bytes written." => self.0.write_chunk(data, out);
    ]
);

impl_secure_encoder!(BodyEncoder, SecureBodyEncoder, BodyEncoder,
    "Unified, stack-allocated secure outbound HTTP/1.1 body encoder enforcing RFC 9110 §6.5.1 trailer policy and optional allowlist.",
    const_fns: [
        new(framing: Framing) -> Self : "Creates a new unified secure body encoder for `framing` with default [`SecureBodyConfig`]." => Self::with_config(framing, SC::new());
        with_config(framing: Framing, config: SC) -> Self : "Creates a new unified secure body encoder for `framing` enforcing `config`." => Self(marbhttp_body::BodyEncoder::with_policy(framing, SecureEncodePolicy::new(config)));
        for_response(version: u8, status: u16, method: RequestMethod, content_length: Option<u64>) -> Result<Self, EncodeError> : "Derives RFC 9112 outbound response framing and constructs a secure [`BodyEncoder`] with default config." => Self::for_response_with_config(version, status, method, content_length, SC::new());
        for_response_with_config(version: u8, status: u16, method: RequestMethod, content_length: Option<u64>, config: SC) -> Result<Self, EncodeError> : "Derives RFC 9112 outbound response framing and constructs a secure [`BodyEncoder`] enforcing `config`." => match marbhttp_body::BodyEncoder::for_response_with_policy(version, status, method, content_length, SecureEncodePolicy::new(config)) { Ok(enc) => Ok(Self(enc)), Err(e) => Err(e) };
        for_request(version: u8, content_length: Option<u64>, chunked: bool) -> Result<Self, EncodeError> : "Derives RFC 9112 outbound request framing and constructs a secure [`BodyEncoder`] with default config." => Self::for_request_with_config(version, content_length, chunked, SC::new());
        for_request_with_config(version: u8, content_length: Option<u64>, chunked: bool, config: SC) -> Result<Self, EncodeError> : "Derives RFC 9112 outbound request framing and constructs a secure [`BodyEncoder`] enforcing `config`." => match marbhttp_body::BodyEncoder::for_request_with_policy(version, content_length, chunked, SecureEncodePolicy::new(config)) { Ok(enc) => Ok(Self(enc)), Err(e) => Err(e) };
    ]
    methods: [
        reset(&mut self, framing: Framing) -> () : "Resets the encoder for a new `framing` mode while preserving config and allowlist." => self.0.reset(framing);
        write[S: ByteSink + ?Sized](&mut self, data: &[u8], out: &mut S) -> Result<usize, EncodeError> : "Writes `data` into `out` according to the active [`Framing`] mode, returning wire bytes written." => self.0.write(data, out);
    ]
    extra: { #[doc = "Returns the active [`Framing`] mode of this encoder."] #[inline(always)] pub const fn framing(&self) -> Framing { self.0.framing() } }
);
