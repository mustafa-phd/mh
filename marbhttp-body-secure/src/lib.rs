//! marbhttp-body-secure: zero-copy, zero-dependency, `no_std`-capable secure HTTP/1.1 body decoder
//! coupled to `marbhttp-header-secure` outcomes. Shares chunk syntax with `marbhttp-body` and adds
//! secure trailer validation, framing-header rejection, underscore policy, and EOF enforcement.
//!
//! ```
//! use marbhttp_body_secure::{SecureBodyConfig, SecureBodyDecoder, Step};
//! use marbhttp_header_secure::{ConnectionSignals, SecureOutcome, Span};
//!
//! let outcome = SecureOutcome {
//!     consumed: 0, method: Span::default(), path: Span::default(), version: 1,
//!     header_count: 1, content_length: None, is_chunked: true, host: None,
//!     upgrade: None, h2c_upgrade: false, connection: ConnectionSignals::default(),
//! };
//! let cfg = SecureBodyConfig::new().with_max_body(1024).with_max_trailers(8);
//! let mut dec = SecureBodyDecoder::from_secure_outcome(&outcome, cfg).unwrap();
//! let wire = b"5\r\nhello\r\n0\r\nX-Digest: sha256\r\n\r\n";
//! let Step::Data { data, consumed } = dec.step(wire).unwrap() else { unreachable!() };
//! assert_eq!(data, b"hello");
//! let Step::End { trailers, .. } = dec.step(&wire[consumed..]).unwrap() else { unreachable!() };
//! assert_eq!(trailers, b"X-Digest: sha256\r\n");
//! ```
#![cfg_attr(not(any(test, feature = "std")), no_std)]
#![forbid(unsafe_code)]
use marbhttp_body::{
    scan_trailer_block, trailer_step_parts, trim_ows, BodyError as BE, BodyPolicy,
    TrailerBlockOutcome,
};
pub use marbhttp_body::{
    DecodedChunked, Frame, InPlaceDecoded, InPlaceStep, RequestMethod, Step, Trailer,
};
use marbhttp_header_secure::_swar::{
    is_content_length_14, is_transfer_encoding_17, word_has_mask, NAME_HOST,
};
use marbhttp_header_secure::{
    normalized_eq_security, stripped_eq_security, value_control_free, SecureOutcome as SO,
    SecureResponseOutcome as SRO, TE_TOKEN_CHARS,
};
use {RequestMethod as RM, SecureBodyConfig as SC, SecureBodyError as SE, SecureFraming as SF};
type R<T> = Result<T, SE>;

macro_rules! ensure {
    ($c:expr, $e:expr) => {
        if !($c) {
            return Err($e);
        }
    };
}

marbhttp_body::_define_error! {
    /// Errors returned by secure HTTP body decoders and trailer validators.
    SecureBodyError {
        Incomplete => "incomplete HTTP body", BodyTooLarge => "body exceeds configured maximum size",
        MalformedChunkSize => "malformed chunk size", ChunkSizeOverflow => "chunk size overflow",
        MalformedChunkExtension => "malformed chunk extension", MissingChunkTerminator => "missing chunk terminator",
        MalformedTrailer => "malformed trailer", TrailerFramingHeader => "forbidden framing header in trailer",
        TrailerUnderscore => "underscore not allowed in trailer name", TrailerMalformedName => "malformed trailer header name",
        TrailerMalformedValue => "malformed trailer header value", FramingConflict => "conflicting HTTP body framing headers",
        MalformedContentLength => "malformed Content-Length header", OverheadTooLarge => "chunked framing overhead exceeds limit",
    } from BE { Incomplete, MalformedChunkSize, ChunkSizeOverflow, MalformedChunkExtension, MissingChunkTerminator, MalformedTrailer, BodyTooLarge, MalformedContentLength, FramingConflict, OverheadTooLarge }
}
marbhttp_body::_define_config! { /// Secure-by-default body decoding limits.
SecureBodyConfig { max_body: u64 = 16 * 1024 * 1024 => with_max_body, max_extension: usize = 1024 => with_max_extension, strict_crlf: bool = true => with_strict_crlf, strict_no_underscores: bool = true => with_strict_no_underscores, max_trailers: usize = 64 => with_max_trailers, max_trailer_line: usize = 8192 => with_max_trailer_line } }
marbhttp_body::_define_enum! { /// Body framing decided from a validated secure head outcome.
pub enum SecureFraming { NoBody, ContentLength(u64), Chunked, CloseDelimited } }

#[inline(always)]
fn decide(cl: Option<u64>, ch: bool, def: SF) -> R<SF> {
    match (ch, cl) {
        (true, Some(_)) => Err(SE::FramingConflict),
        (true, None) => Ok(SF::Chunked),
        (false, c) => Ok(c.map_or(def, SF::ContentLength)),
    }
}
#[inline]
pub fn framing_from_secure_outcome(o: &SO) -> R<SF> {
    decide(o.content_length, o.is_chunked, SF::NoBody)
}
#[inline]
pub fn framing_from_secure_response(cl: Option<u64>, ch: bool, st: u16) -> R<SF> {
    if (100..200).contains(&st) || matches!(st, 204 | 304) {
        Ok(SF::NoBody)
    } else {
        decide(cl, ch, SF::CloseDelimited)
    }
}
#[inline]
pub fn framing_from_secure_response_outcome(o: &SRO) -> R<SF> {
    framing_from_secure_response(o.content_length, o.is_chunked, o.code)
}
#[inline]
pub fn framing_from_secure_response_for_method(cl: Option<u64>, ch: bool, st: u16, m: RM) -> R<SF> {
    if m == RM::Head || (m == RM::Connect && (200..300).contains(&st)) {
        Ok(SF::NoBody)
    } else {
        framing_from_secure_response(cl, ch, st)
    }
}
#[inline]
pub fn framing_from_secure_response_outcome_for_method(o: &SRO, m: RM) -> R<SF> {
    framing_from_secure_response_for_method(o.content_length, o.is_chunked, o.code, m)
}

const SWAR_LO: u64 = 0x0101_0101_0101_0101;
const SWAR_HI: u64 = 0x8080_8080_8080_8080;
const SWAR_0X60: u64 = 0x6060_6060_6060_6060;
const TCHAR_NO_UNDERSCORE: [bool; 256] = {
    let mut t = TE_TOKEN_CHARS;
    t[b'_' as usize] = false;
    t
};

#[cold]
#[inline(never)]
fn value_control_free_slow(v: &[u8]) -> bool {
    value_control_free(v)
}
#[cold]
#[inline(never)]
fn validate_trailer_name_slow(name: &[u8], no_u: bool) -> R<()> {
    let framing = [b"host".as_slice(), b"content-length", b"transfer-encoding"];
    ensure!(!framing.iter().any(|t| name.eq_ignore_ascii_case(t)), SE::TrailerFramingHeader);
    if name.contains(&b'_') {
        ensure!(
            !framing
                .iter()
                .any(|t| normalized_eq_security(name, t) || stripped_eq_security(name, t)),
            SE::TrailerFramingHeader
        );
        ensure!(!no_u, SE::TrailerUnderscore);
    }
    ensure!(
        name.iter().all(|&b| b == b'_' || TE_TOKEN_CHARS[b as usize]),
        SE::TrailerMalformedName
    );
    Ok(())
}
#[cold]
#[inline(never)]
fn scan_and_validate_trailer_line_slow(s: &[u8], c: &SC) -> R<(usize, usize, usize)> {
    let st = trailer_step_parts(s, 0, c.strict_crlf, c.max_trailer_line)?.ok_or(SE::Incomplete)?;
    ensure!(st.colon <= 256, SE::TrailerMalformedName);
    validate_trailer_name_slow(&s[..st.colon], c.strict_no_underscores)?;
    ensure!(value_control_free(&s[st.colon + 1..st.eol]), SE::TrailerMalformedValue);
    Ok((st.after, st.colon, st.eol))
}

/// Bounded LUT name scan + 3-constant 8-byte SWAR value scan for one secure trailer line.
#[inline]
fn scan_trl_line(s: &[u8], count: usize, c: &SC) -> R<(usize, usize, usize)> {
    ensure!(count <= c.max_trailers, SE::MalformedTrailer);
    let scan_end = s.len().min(c.max_trailer_line);
    let (ns, mut col) = (&s[..scan_end.min(257)], 0usize);
    while col + 4 <= ns.len() && ns[col..col + 4].iter().all(|&b| TCHAR_NO_UNDERSCORE[b as usize]) {
        col += 4;
    }
    while col < ns.len() && TCHAR_NO_UNDERSCORE[ns[col] as usize] {
        col += 1;
    }
    if col == 0 || col > 256 || col >= scan_end || s[col] != b':' {
        return scan_and_validate_trailer_line_slow(s, c);
    }
    let (chunks, rem) = s[col + 1..scan_end].as_chunks::<8>();
    let (mut bad_ctrl, mut off, mut eol) = (0u64, col + 1, usize::MAX);
    for chunk in chunks {
        let vw = u64::from_le_bytes(*chunk);
        let ctrl = (vw | vw.wrapping_add(SWAR_LO) | !vw.wrapping_add(SWAR_0X60)) & SWAR_HI;
        if ctrl != 0 {
            let vcrlf = word_has_mask(vw, b'\r') | word_has_mask(vw, b'\n');
            if vcrlf != 0 {
                let ew = (vcrlf.trailing_zeros() >> 3) as usize;
                if ew > 0 {
                    bad_ctrl |= ctrl & ((1u64 << (ew * 8)) - 1);
                }
                eol = off + ew;
                break;
            }
            bad_ctrl |= ctrl;
        }
        off += 8;
    }
    if eol == usize::MAX {
        for (i, &b) in rem.iter().enumerate() {
            if b == b'\r' || b == b'\n' {
                eol = off + i;
                break;
            }
            if !(0x20..=0x7E).contains(&b) {
                bad_ctrl |= 1;
            }
        }
        if eol == usize::MAX {
            return if scan_end >= s.len() {
                Err(SE::Incomplete)
            } else {
                scan_and_validate_trailer_line_slow(s, c)
            };
        }
    }
    if eol + 1 >= s.len() || s[eol] != b'\r' || s[eol + 1] != b'\n' {
        return scan_and_validate_trailer_line_slow(s, c);
    }
    let name = &s[..col];
    ensure!(
        !match col {
            4 => ((u32::from_le_bytes(name.try_into().unwrap()) as u64) | 0x2020_2020) == NAME_HOST,
            14 => is_content_length_14(name),
            17 => is_transfer_encoding_17(name),
            _ => false,
        },
        SE::TrailerFramingHeader
    );
    ensure!(bad_ctrl == 0 || value_control_free_slow(&s[col + 1..eol]), SE::TrailerMalformedValue);
    Ok((eol + 2, col, eol))
}

marbhttp_body::_define_trailer_iter! {
    /// Zero-allocation iterator over a raw HTTP trailer block with full [`SecureBodyConfig`] validation.
    SecureTrailerIter, SecureBodyConfig, SecureBodyError, |raw, pos, count, c| {
        let line = &raw[pos..];
        let (consumed, col, eol) = scan_trl_line(line, count + 1, c).map_err(|e| if e == SE::Incomplete { SE::MalformedTrailer } else { e })?;
        Ok((&line[..col], trim_ows(&line[col + 1..eol]), pos + consumed))
    }
}

/// Validates a raw trailer block against all [`SecureBodyConfig`] rules.
pub fn validate_trailers(raw: &[u8], c: &SC) -> R<()> {
    let (mut pos, mut count) = (0usize, 0usize);
    while pos < raw.len() {
        count += 1;
        pos += scan_trl_line(&raw[pos..], count, c)
            .map_err(|e| if e == SE::Incomplete { SE::MalformedTrailer } else { e })?
            .0;
    }
    Ok(())
}
/// Eager secure Content-Length decode: returns the first `content_length` bytes without copying.
#[inline(always)]
pub fn decode_secure_cl<'a>(buf: &'a [u8], cl: u64, c: &SC) -> R<&'a [u8]> {
    ensure!(cl <= c.max_body, SE::BodyTooLarge);
    buf.get(..usize::try_from(cl).map_err(|_| SE::BodyTooLarge)?).ok_or(SE::Incomplete)
}

impl BodyPolicy<SE> for SC {
    #[inline(always)]
    fn limits(&self) -> (u64, usize, bool) {
        (self.max_body, self.max_extension, self.strict_crlf)
    }
    #[inline(always)]
    fn scan_trailers(&self, b: &[u8], s: usize, c: usize, l: usize) -> R<TrailerBlockOutcome> {
        scan_trailer_block(b, s, c, self.strict_crlf, l, |p, nc| {
            match scan_trl_line(&b[p..], nc, self) {
                Ok((n, _, _)) => Ok(Some(p + n)),
                Err(SE::Incomplete) => Ok(None),
                Err(e) => Err(e),
            }
        })
    }
}

marbhttp_body::_define_body_api! {
    SecureBodyConfig, SecureBodyError, SecureFraming;
    /// Eager secure chunked decode: calls `f` per chunk slice, validates trailers, and returns total consumed bytes.
    decode_secure_chunked_with,
    /// Eager secure chunked decode returning total `consumed` bytes and validated raw `trailers` slice.
    decode_secure_chunked_with_trailers,
    /// One-shot in-place secure chunked decoder for a buffered `&mut [u8]` slice.
    decode_secure_chunked_in_place;
    /// Zero-copy streaming / pull secure chunked decoder enforcing all [`SecureBodyConfig`] invariants.
    SecureChunkedDecoder,
    /// Stateful, zero-allocation, safe in-place secure chunked decoder.
    SecureInPlaceChunkedDecoder;
    /// Zero-copy streaming / pull secure Content-Length decoder.
    SecureClDecoder,
    /// Zero-copy streaming decoder for close-delimited secure HTTP response bodies.
    SecureCloseDelimitedDecoder;
    /// Unified, stack-allocated streaming secure HTTP/1.1 body decoder with config-preserving [`Self::reset`].
    SecureBodyDecoder, SecureBodyDecoderInner
}
impl SecureBodyDecoder {
    #[inline]
    pub fn from_secure_outcome(o: &SO, c: SC) -> R<Self> {
        Self::new(framing_from_secure_outcome(o)?, c)
    }
    #[inline]
    pub fn from_secure_response_outcome(o: &SRO, c: SC) -> R<Self> {
        Self::new(framing_from_secure_response_outcome(o)?, c)
    }
    #[inline]
    pub fn from_secure_response_outcome_for_method(o: &SRO, m: RequestMethod, c: SC) -> R<Self> {
        Self::new(framing_from_secure_response_outcome_for_method(o, m)?, c)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use marbhttp_header_secure::Span;
    use {RequestMethod as M, SecureBodyConfig as C, SecureBodyError as E, SecureFraming as F};
    marbhttp_body::_body_test_harness! { C, E, F, SecureClDecoder, SecureCloseDelimitedDecoder, SecureChunkedDecoder, SecureInPlaceChunkedDecoder, SecureBodyDecoder, SecureTrailerIter, decode_secure_cl, decode_secure_chunked_with, decode_secure_chunked_with_trailers, decode_secure_chunked_in_place }
    macro_rules! mk_req {
        ($cl:expr, $ch:expr) => {
            SO {
                consumed: 0,
                method: Span::default(),
                path: Span::default(),
                version: 1,
                header_count: 0,
                content_length: $cl,
                is_chunked: $ch,
                host: None,
                upgrade: None,
                h2c_upgrade: false,
                connection: Default::default(),
            }
        };
    }
    macro_rules! mk_resp {
        ($code:expr, $cl:expr, $ch:expr) => {
            SRO {
                consumed: 32,
                version: 1,
                code: $code,
                reason: Span { off: 13, len: 2 },
                header_count: 1,
                content_length: $cl,
                is_chunked: $ch,
                upgrade: None,
                h2c_upgrade: false,
                connection: Default::default(),
            }
        };
    }

    #[test]
    fn policy_precedence_cwe444_swar_and_trailer_iter() {
        let (c, len, ns, lim) = (
            C::default(),
            C::new().with_strict_no_underscores(false),
            C::new().with_strict_crlf(false),
            C::new().with_max_trailer_line(8).with_max_trailers(2),
        );
        marbhttp_body::_body_test_harness!(@all all_err, E;
            b"0\r\nContent-Length: 5\r\n\r\n", c => TrailerFramingHeader; b"0\r\nTrAnSfEr-EnCoDiNg: chunked\r\n\r\n", c => TrailerFramingHeader;
            b"0\r\nhOsT: evil\r\n\r\n", c => TrailerFramingHeader; b"0\r\nContent_Length: 5\r\n\r\n", c => TrailerFramingHeader;
            b"0\r\nContent_Length: 5\r\n\r\n", len => TrailerFramingHeader; b"0\r\nH_o_s_t: evil\r\n\r\n", len => TrailerFramingHeader;
            b"0\r\nX_Custom: v\r\n\r\n", c => TrailerUnderscore; b"0\r\nBad;Name: v\r\n\r\n", c => TrailerMalformedName;
            b"0\r\n X-Fold: v\r\n\r\n", c => TrailerMalformedName; b"0\r\nX-T: a\x01b\r\n\r\n", c => TrailerMalformedValue;
            b"0\r\nX-T: a\x7fb\r\n\r\n", c => TrailerMalformedValue; b"0\r\nnocolon\r\n\r\n", c => MalformedTrailer;
            b"0\r\n:empty\r\n\r\n", c => MalformedTrailer; b"0\r\nX-T: 1234\r\n\r\n", lim => MalformedTrailer;
            b"0\r\nX-A: 1\r\nX-B: 2\r\nX-C: 3", lim => MalformedTrailer; b"5;ext\x01bad\r\nhello\r\n0\r\nContent-Length: 5\r\n\r\n", c => MalformedChunkExtension;
            b"5\r\nhello\r\n0\r\nContent-Length: 5\r\n\r\n", C::new().with_max_body(4) => BodyTooLarge; b"0\r\nBad;Name: val", c => Incomplete;
        );
        assert!(
            decode_secure_chunked_with(b"0\r\nX_Custom: v\r\n\r\n", &len, |_| {}).is_ok()
                && decode_secure_chunked_with(b"0\r\nX-V: ok\t\x80\xff\r\n\r\n", &c, |_| {})
                    .is_ok()
        );
        for n in 1..=20 {
            for v in 0..=24 {
                assert!(validate_trailers(
                    &[vec![b'X'; n].as_slice(), b":", &vec![b'v'; v], b"\r\n"].concat(),
                    &c
                )
                .is_ok());
            }
        }
        for ctrl in [0x00u8, 0x01, 0x08, 0x0B, 0x1F, 0x7F] {
            for pos in [0usize, 1, 7, 8, 15, 17, 39] {
                let mut val = vec![b'a'; 41];
                val[pos] = ctrl;
                let raw = [b"X-Swar: ".as_slice(), &val, b"\r\n"].concat();
                marbhttp_body::_body_test_harness!(@eq validate_trailers(&raw, &c) => Err(E::TrailerMalformedValue); SecureTrailerIter::new(&raw, c).next().unwrap() => Err(E::TrailerMalformedValue));
            }
        }
        for n in [1usize, 128, 256, 257] {
            assert_eq!(
                validate_trailers(&[vec![b'X'; n].as_slice(), b": v\r\n"].concat(), &c),
                if n <= 256 { Ok(()) } else { Err(E::TrailerMalformedName) }
            );
        }
        let lf = b"5\nhello\n0\nX-T: v\nX-U: w\n\n";
        marbhttp_body::_body_test_harness!(@eq validate_trailers(b"X_Bad;1: v\r\n", &c) => Err(E::TrailerUnderscore); validate_trailers(b"X_Bad;1: v\r\n", &len) => Err(E::TrailerMalformedName); drive_ch(lf, ns, 1).unwrap() => (b"hello".to_vec(), lf.len(), b"X-T: v\nX-U: w\n".to_vec()));
        check_iter_fold(&[
            (b"", c),
            (b"grpc-status:\t 0 \r\nX-Ok:  v \t\r\n", c),
            (b"X-A: 1\r\nHost: bad\r\nX-C: 3\r\n", c),
            (b"X_Ok:  1 \r\n", len),
        ]);
    }

    #[test]
    fn framing_streaming_dos_resets_and_bounds() {
        let (c, rc) = (C::default(), C::new().with_max_body(32).with_strict_no_underscores(true));
        test_shared_streaming_dos_and_resets(c, C::new().with_max_body(4 * 1024 * 1024), rc);
        macro_rules! rf { ($($code:expr, $cl:expr, $ch:expr, $m:ident => $e:expr);* $(;)?) => { $(assert_eq!((framing_from_secure_response_for_method($cl, $ch, $code, M::$m), framing_from_secure_response_outcome_for_method(&mk_resp!($code, $cl, $ch), M::$m)), ($e, $e));)* }; }
        rf!(100, Some(5), false, Other => Ok(F::NoBody); 204, Some(5), false, Other => Ok(F::NoBody); 304, Some(5), true, Other => Ok(F::NoBody); 200, Some(9), false, Head => Ok(F::NoBody); 200, Some(9), false, Connect => Ok(F::NoBody); 407, Some(15), false, Connect => Ok(F::ContentLength(15)); 200, None, true, Other => Ok(F::Chunked); 200, None, false, Other => Ok(F::CloseDelimited); 200, Some(5), true, Other => Err(E::FramingConflict));
        let mut d = SecureBodyDecoder::from_secure_outcome(&mk_req!(None, true), rc).unwrap();
        marbhttp_body::_body_test_harness!(@eq
            framing_from_secure_outcome(&mk_req!(None, false)) => Ok(F::NoBody); framing_from_secure_outcome(&mk_req!(Some(7), false)) => Ok(F::ContentLength(7));
            framing_from_secure_outcome(&mk_req!(Some(7), true)) => Err(E::FramingConflict); framing_from_secure_response_outcome(&mk_resp!(200, None, true)) => Ok(F::Chunked);
            d.step(b"0\r\nX_Bad: 1\r\n\r\n") => Err(E::TrailerUnderscore); d.reset(F::ContentLength(99)) => Err(E::BodyTooLarge); d.framing() => F::NoBody; d.is_done() => true;
            SecureBodyDecoder::from_secure_response_outcome(&mk_resp!(200, None, true), rc).unwrap().framing() => F::Chunked;
            SecureBodyDecoder::from_secure_response_outcome_for_method(&mk_resp!(200, None, true), M::Head, rc).unwrap().framing() => F::NoBody;
        );
        marbhttp_body::_body_test_harness!(@disp E; Incomplete; BodyTooLarge; MalformedChunkSize; ChunkSizeOverflow; MalformedChunkExtension; MissingChunkTerminator; MalformedTrailer; TrailerFramingHeader; TrailerUnderscore; TrailerMalformedName; TrailerMalformedValue; FramingConflict; MalformedContentLength; OverheadTooLarge);
        assert!(
            core::mem::size_of::<SecureChunkedDecoder>() <= 104
                && core::mem::size_of::<SecureInPlaceChunkedDecoder>() <= 104
                && core::mem::size_of::<SecureBodyDecoder>() < 144
        );
    }
}
