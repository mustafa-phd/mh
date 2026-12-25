//! RFC 9113 HTTP/2 connection and stream state machine with security hardening, O(1) stream lookup, `h2c` upgrade, RFC 9218 priority scheduling, and body-length enforcement.

pub use crate::sched::PriorityScheduler;
use crate::{
    bdp::{clamp_stream_window_target, plan_conn_window_update, BdpAckPlan, BdpState, ConnWindowPlan, ConnWindowSnapshot},
    error::{ErrorCode, H2Error, StreamErrorContext},
    frame::{
        decode_raw_header, encode_frame, encode_settings, encode_settings_unchecked, encode_settings_with, parse_frame_for_conn_raw, write_client_preface, Frame, FrameFlags, FrameHeader, FrameType, PrioritySpec,
        RawHeader, Setting, SettingId, StreamPriority, DEFAULT_INITIAL_WINDOW_SIZE, FRAME_HEADER_LEN, MAX_MAX_FRAME_SIZE, MAX_WINDOW_SIZE, MIN_MAX_FRAME_SIZE, STREAM_ID_MASK,
    },
    hpack::{HeaderBlockScratch, HpackDecoder, HpackEncoder, IndexingMode, DEFAULT_HEADER_TABLE_SIZE},
    outbound::{try_validate_request_fast, try_validate_response_fast, validate_outbound_request, validate_outbound_response, validate_outbound_trailers, write_header_frames, OutboundEncoder, OutboundHeaders},
    sched::{next_seed32, StreamEntry, StreamInit, StreamQueues, StreamTable, QUEUE_READY, QUEUE_WRITABLE, SLOT_NONE},
    validate::{validate_h2_response, validate_h2_trailers, validate_req_cold, H2RequestHead, H2ResponseHead, RequestMethod},
};
use alloc::{boxed::Box, collections::VecDeque, vec::Vec};
use marbhttp_header_secure::{
    binary_http::{expected_response_body_len, write_atomic, IntMap, IntSet},
    ByteSink, SecureConfig, SecureError,
};

macro_rules! h2_getter_aliases { ($s:ident; $($a:ident / $($b:ident)/+ : $t:ty => $e:expr, $d:literal;)*) => { $(#[doc = $d] #[inline] pub const fn $a(&$s) -> $t { $e } $(#[doc = $d] #[inline] pub const fn $b(&$s) -> $t { $s.$a() })+)* }; }

/// Cleartext HTTP/2 (`h2c`) prior-knowledge detection (RFC 9113 §3.4) and HTTP/1.1 `Upgrade: h2c` validation (RFC 7540 §3.2).
pub mod h2c {

    use crate::{
        conn::H2Config,
        error::H2Error,
        frame::{Setting, SettingId, CLIENT_PREFACE},
        hpack::{HeaderBlockScratch, HPACK_ENTRY_OVERHEAD},
        validate::{map_err, H2RequestHead},
    };
    use alloc::vec::Vec;
    use marbhttp_header_secure::{
        _swar,
        binary_http::{http1_target_to_path, is_valid_strict_pchar, path_valid, FIELD_BLOCK_INLINE_BUF},
        host_valid, matches_obfuscated_header, trim_ows, validate_method, FramingState, Header as SpanHeader, ParseError, SecureConfig, SecureError, Span, OBF_FRAMING, TE_TOKEN_CHARS,
    };

    /// Standard HTTP/1.1 `101 Switching Protocols` response for accepted `h2c` upgrades (RFC 7540 §3.2).
    pub const H2C_UPGRADE_RESPONSE: &[u8; 71] = b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: h2c\r\n\r\n";
    const MAX_H2C_SETTINGS_BYTES: usize = 64 * 6;

    doc_enum! {
        /// Result of inspecting the leading bytes of a cleartext TCP connection.
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        pub enum CleartextProtocol { H2cPriorKnowledge => "Complete 24-byte HTTP/2 client connection preface (`h2c` prior knowledge)."; Http1 => "Leading bytes represent an HTTP/1.x request."; Incomplete => "Input is too short to distinguish `h2c` prior knowledge from HTTP/1.x."; Invalid => "Input is neither a valid HTTP/2 preface nor a valid HTTP/1.x request start."; }
    }

    const B64URL_DEC: [u8; 128] = {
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
    const fn b64_dec(b: u8) -> u8 {
        B64URL_DEC[(b & 0x7F) as usize] | ((b as i8 >> 7) as u8)
    }
    #[doc = "Fast, zero-allocation cleartext protocol detector (RFC 9113 §3.4)."]
    #[inline(always)]
    pub fn detect_cleartext_protocol(buf: &[u8]) -> CleartextProtocol {
        if let Some(head) = buf.first_chunk::<24>() {
            if head[0] == b'P' {
                if head == CLIENT_PREFACE {
                    return CleartextProtocol::H2cPriorKnowledge;
                } else if &head[..4] == b"PRI " {
                    return CleartextProtocol::Invalid;
                }
            } else if &head[..4] == b"GET " || &head[..4] == b"PUT " {
                return CleartextProtocol::Http1;
            }
        } else {
            if buf.is_empty() {
                return CleartextProtocol::Incomplete;
            } else if buf[0] == b'P' {
                if CLIENT_PREFACE.starts_with(buf) {
                    return CleartextProtocol::Incomplete;
                } else if buf.starts_with(b"PRI ") {
                    return CleartextProtocol::Invalid;
                }
            }
        }
        for (i, &b) in buf.iter().enumerate() {
            if b == b' ' {
                return if i == 0 { CleartextProtocol::Invalid } else { CleartextProtocol::Http1 };
            } else if !TE_TOKEN_CHARS[b as usize] {
                return CleartextProtocol::Invalid;
            }
        }
        CleartextProtocol::Http1
    }
    #[inline(always)]
    fn decode_base64url_into_slice(input: &[u8], dst: &mut [u8]) -> Result<usize, H2Error> {
        let (mut w, (chunks, tail)) = (0usize, input.as_chunks::<4>());
        for &[c0, c1, c2, c3] in chunks {
            let (a, b, c, d) = (b64_dec(c0), b64_dec(c1), b64_dec(c2), b64_dec(c3));
            ensure!((a | b | c | d) != 0xFF, H2Error::InvalidH2cUpgrade);
            (dst[w], dst[w + 1], dst[w + 2], w) = ((a << 2) | (b >> 4), (b << 4) | (c >> 2), (c << 6) | d, w + 3);
        }
        match tail {
            [c0, c1] => {
                let (a, b) = (b64_dec(*c0), b64_dec(*c1));
                ensure!((a | b) != 0xFF && (b & 0x0F) == 0, H2Error::InvalidH2cUpgrade);
                (dst[w], w) = ((a << 2) | (b >> 4), w + 1);
            }
            [c0, c1, c2] => {
                let (a, b, c) = (b64_dec(*c0), b64_dec(*c1), b64_dec(*c2));
                ensure!((a | b | c) != 0xFF && (c & 0x03) == 0, H2Error::InvalidH2cUpgrade);
                (dst[w], dst[w + 1], w) = ((a << 2) | (b >> 4), (b << 4) | (c >> 2), w + 2);
            }
            _ => {}
        }
        Ok(w)
    }
    #[inline]
    fn b64url_decoded_len(n: usize) -> Result<usize, H2Error> {
        let r = n & 3;
        ensure!(r != 1, H2Error::InvalidH2cUpgrade);
        Ok((n / 4) * 3 + r.saturating_sub(1))
    }
    #[inline]
    fn decode_b64url_vec(input: &[u8], dl: usize, out: &mut Vec<u8>) -> Result<usize, H2Error> {
        let sl = out.len();
        out.resize(sl + dl, 0);
        decode_base64url_into_slice(input, &mut out[sl..]).inspect_err(|_| out.truncate(sl))?;
        Ok(dl)
    }
    #[doc = "Decodes unpadded base64url bytes (RFC 4648 §5) into `out`, returning the number of bytes written."]
    pub fn decode_base64url_no_pad(input: &[u8], out: &mut Vec<u8>) -> Result<usize, H2Error> {
        decode_b64url_vec(input, b64url_decoded_len(input.len())?, out)
    }
    #[inline(always)]
    fn decode_b64url_setting8(&[c0, c1, c2, c3, c4, c5, c6, c7]: &[u8; 8]) -> Option<[u8; 6]> {
        let (a0, a1, a2, a3, a4, a5, a6, a7) = (b64_dec(c0), b64_dec(c1), b64_dec(c2), b64_dec(c3), b64_dec(c4), b64_dec(c5), b64_dec(c6), b64_dec(c7));
        if (a0 | a1 | a2 | a3 | a4 | a5 | a6 | a7) == 0xFF {
            return None;
        }
        Some([(a0 << 2) | (a1 >> 4), (a1 << 4) | (a2 >> 2), (a2 << 6) | a3, (a4 << 2) | (a5 >> 4), (a5 << 4) | (a6 >> 2), (a6 << 6) | a7])
    }
    #[doc = "Decodes and validates an `HTTP2-Settings` header value (RFC 7540 §3.2.1)."]
    pub fn decode_http2_settings(input: &[u8], max_frame_size: u32, out: &mut Vec<u8>) -> Result<(), H2Error> {
        out.clear();
        let dl = b64url_decoded_len(input.len())?;
        ensure!(dl <= max_frame_size as usize && dl.is_multiple_of(6), H2Error::FrameSizeError);
        out.reserve(dl);
        for chunk in input.as_chunks::<8>().0 {
            let Some(b) = decode_b64url_setting8(chunk) else {
                out.clear();
                return Err(H2Error::InvalidH2cUpgrade);
            };
            if let Err(e) = (Setting { id: SettingId::from_u16(u16::from_be_bytes([b[0], b[1]])), value: u32::from_be_bytes([b[2], b[3], b[4], b[5]]) }).validate() {
                out.clear();
                return Err(e);
            }
            out.extend_from_slice(&b);
        }
        Ok(())
    }
    pub(crate) fn decode_h2c_settings<'a>(input: &[u8], max_frame_size: u32, stack: &'a mut [u8; 64], heap: &'a mut Vec<u8>) -> Result<&'a [u8], H2Error> {
        let dl = b64url_decoded_len(input.len())?;
        ensure!(dl <= MAX_H2C_SETTINGS_BYTES, H2Error::ControlFrameLimitExceeded);
        ensure!(dl <= max_frame_size as usize && dl.is_multiple_of(6), H2Error::FrameSizeError);
        if dl <= stack.len() {
            let n = decode_base64url_into_slice(input, stack)?;
            Ok(&stack[..n])
        } else {
            heap.clear();
            decode_b64url_vec(input, dl, heap)?;
            Ok(heap.as_slice())
        }
    }
    #[inline(always)]
    fn ascii_lower_hash64(s: &[u8]) -> u64 {
        s.iter().fold(0x517cc1b727220a95u64 ^ (s.len() as u64), |h, &b| h.wrapping_mul(0x100000001b3) ^ ((b | 0x20) as u64))
    }
    #[cold]
    #[inline(never)]
    fn matches_extra_hop(bloom: u64, extra_hops: &[&[u8]], name: &[u8]) -> bool {
        (bloom & (1u64 << (ascii_lower_hash64(name) & 63))) != 0 && extra_hops.iter().any(|t| t.eq_ignore_ascii_case(name))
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
    fn is_std_hop_token(t: &[u8]) -> bool {
        match t.len() {
            2 => t.eq_ignore_ascii_case(b"te"),
            7 => t.eq_ignore_ascii_case(b"upgrade"),
            10 => t.eq_ignore_ascii_case(b"connection") || t.eq_ignore_ascii_case(b"keep-alive"),
            14 => t.eq_ignore_ascii_case(b"http2-settings"),
            16 => t.eq_ignore_ascii_case(b"proxy-connection"),
            17 => t.eq_ignore_ascii_case(b"transfer-encoding"),
            _ => false,
        }
    }
    #[cold]
    #[inline(never)]
    fn parse_connection_slow<'a>(value: &'a [u8], has_u: &mut bool, has_s: &mut bool, bloom: &mut u64, extra: &mut Vec<&'a [u8]>) {
        for t in value.split(|&b| b == b',').map(trim_ows).filter(|t| !t.is_empty()) {
            if t.eq_ignore_ascii_case(b"upgrade") {
                *has_u = true;
            } else if t.eq_ignore_ascii_case(b"http2-settings") {
                *has_s = true;
            } else if !is_std_hop_token(t) {
                *bloom |= 1u64 << (ascii_lower_hash64(t) & 63);
                extra.push(t);
            }
        }
    }
    #[cold]
    #[inline(never)]
    fn validate_h2c_path_slow(pre: &[u8], tail: &[u8], method: &[u8], cfg: &SecureConfig) -> Result<(), H2Error> {
        if pre.is_empty() {
            return path_valid(tail, method, cfg).map_err(map_err);
        }
        let mut tmp = Vec::with_capacity(pre.len() + tail.len());
        tmp.extend_from_slice(pre);
        tmp.extend_from_slice(tail);
        path_valid(&tmp, method, cfg).map_err(map_err)
    }
    #[inline(always)]
    fn find_space_swar(s: &[u8], mut i: usize) -> Option<usize> {
        while let Some(ch) = s[i..].first_chunk::<8>() {
            let m = _swar::word_has_mask(u64::from_le_bytes(*ch), b' ');
            if m != 0 {
                return Some(i + (m.trailing_zeros() >> 3) as usize);
            }
            i += 8;
        }
        s[i..].iter().position(|&b| b == b' ').map(|p| i + p)
    }
    #[inline(always)]
    fn scan_crlf<const CHECK_VAL: bool>(buf: &[u8], mut i: usize, truncated: bool) -> Result<(usize, bool), H2Error> {
        let (eof_err, mut bad) = (|| if truncated { H2Error::HeaderSecurity(SecureError::TooLarge) } else { H2Error::Incomplete }, false);
        while i < buf.len() {
            if let Some(ch) = buf[i..].first_chunk::<8>() {
                let w = u64::from_le_bytes(*ch);
                let m = if CHECK_VAL { ((w.wrapping_sub(0x2020_2020_2020_2020) & !w) & 0x8080_8080_8080_8080) | _swar::word_has_mask(w, 0x7f) } else { _swar::word_has_mask(w, b'\r') | _swar::word_has_mask(w, b'\n') };
                if m == 0 {
                    i += 8;
                    continue;
                }
                i += (m.trailing_zeros() >> 3) as usize;
            }
            let b = buf[i];
            if b == b'\n' {
                return Err(SecureError::BareLineEnding.into());
            } else if b == b'\r' {
                return if i + 1 == buf.len() {
                    Err(eof_err())
                } else if buf[i + 1] == b'\n' {
                    Ok((i, bad))
                } else {
                    Err(SecureError::BareLineEnding.into())
                };
            } else if CHECK_VAL && ((b < 0x20 && b != b'\t') || b == 0x7f) {
                bad = true;
            }
            i += 1;
        }
        Err(eof_err())
    }
    #[inline(always)]
    fn scan_header_name(buf: &[u8], mut cur: usize, eof_err: impl Fn() -> H2Error) -> Result<(usize, bool), H2Error> {
        let mut has_us = false;
        while cur < buf.len() {
            if let Some(ch) = buf[cur..].first_chunk::<8>() {
                let w = u64::from_le_bytes(*ch);
                let bad = _swar::swar_bad_alnum8(w) & !_swar::word_has_mask(w, b'-');
                if bad == 0 {
                    cur += 8;
                    continue;
                }
                cur += (bad.trailing_zeros() >> 3) as usize;
            }
            let b = buf[cur];
            if b == b':' {
                return Ok((cur, has_us));
            } else if b == b'\r' || b == b'\n' {
                return Err(if b == b'\r' && buf.get(cur + 1) == Some(&b'\n') { SecureError::MalformedHeaderName } else { SecureError::BareLineEnding }.into());
            }
            ensure!(TE_TOKEN_CHARS[b as usize], H2Error::HeaderSecurity(SecureError::MalformedHeaderName));
            has_us |= b == b'_';
            cur += 1;
        }
        Err(eof_err())
    }
    #[inline(always)]
    fn scan_h2c_header_line(buf: &[u8], pos: usize, truncated: bool) -> Result<(usize, usize, usize, usize, bool), H2Error> {
        let eof_err = || if truncated { H2Error::HeaderSecurity(SecureError::TooLarge) } else { H2Error::Incomplete };
        let (cur, has_us) = scan_header_name(buf, pos, eof_err)?;
        ensure!(cur > pos, H2Error::HeaderSecurity(SecureError::MalformedHeaderName));
        let vs = _swar::skip_ows(buf, cur + 1);
        let (eol, val_bad) = scan_crlf::<true>(buf, vs, truncated)?;
        ensure!(!val_bad, H2Error::HeaderSecurity(SecureError::MalformedHeaderValue));
        let mut ve = eol;
        while ve > vs && matches!(buf[ve - 1], b' ' | b'\t') {
            ve -= 1;
        }
        Ok((cur, vs, ve, eol, has_us))
    }
    #[inline(always)]
    fn is_conn_upgrade_settings(v: &[u8]) -> bool {
        v.len() == 23
            && ((_swar::eq_ascii_8(v, 0, b"upgrade,") && v[8] == b' ' && _swar::eq_ascii_8(v, 9, b"http2-se") && _swar::eq_ascii_8(v, 15, b"settings"))
                || (_swar::eq_ascii_8(v, 0, b"http2-se") && _swar::eq_ascii_8(v, 6, b"settings") && v[14] == b',' && v[15] == b' ' && _swar::eq_ascii_8(v, 15, b" upgrade")))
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
            7 if _swar::eq_ascii_4(n, 0, b"upgr") && _swar::eq_ascii_4(n, 3, b"rade") => H2cHdr::Upgrade,
            10 if _swar::eq_ascii_8(n, 0, b"connecti") && (u16::from_le_bytes([n[8], n[9]]) | 0x2020) == u16::from_le_bytes(*b"on") => H2cHdr::Conn,
            10 if _swar::eq_ascii_8(n, 0, b"keep-ali") && (u16::from_le_bytes([n[8], n[9]]) | 0x2020) == u16::from_le_bytes(*b"ve") => H2cHdr::Drop,
            14 if n[4] == b'2' && n[5] == b'-' && _swar::eq_ascii_4(n, 0, b"http") && _swar::eq_ascii_8(n, 6, b"settings") => H2cHdr::Settings,
            14 if _swar::is_content_length_14(n) => H2cHdr::ContentLength,
            16 if n[5] == b'-' && _swar::eq_ascii_8(n, 0, b"proxy-co") && _swar::eq_ascii_8(n, 8, b"nnection") => H2cHdr::Drop,
            17 if _swar::is_transfer_encoding_17(n) => H2cHdr::TransferEncoding,
            _ => H2cHdr::Keep,
        }
    }
    pub(crate) struct H2cParsed<'a> {
        pub(crate) method: &'a [u8],
        scheme: &'a [u8],
        host: &'a [u8],
        path_pre: &'a [u8],
        path_tail: &'a [u8],
        pub(crate) settings_raw: &'a [u8],
        content_length: Option<u64>,
        pub(crate) consumed: usize,
        pub(crate) kept_count: usize,
        extra_bloom: u64,
        extra_hops: Vec<&'a [u8]>,
    }
    #[cold]
    #[inline(never)]
    fn ensure_framing<'a>(f: &'a mut Option<FramingState>, cfg: &SecureConfig, raw: &[u8], host: Option<(Span, Span)>, ver: u8) -> &'a mut FramingState {
        f.get_or_insert_with(|| {
            let mut fr = FramingState::new(cfg);
            if let Some((ns, vs)) = host {
                fr.header_no_underscores(raw, ns, vs, ver, true);
            }
            fr
        })
    }
    #[derive(Clone, Copy)]
    pub(crate) struct H2cResume {
        pos: u16,
        line_end: u16,
        sp1: u16,
        count: u16,
        kept: [(u16, u16, u16, u16); 8],
        host_pair: (u16, u16, u16, u16),
        settings_span: (u16, u16),
        kept_count: u8,
        flags: u8,
    }
    impl H2cResume {
        const EMPTY: Self = Self { pos: 0, line_end: 0, sp1: 0, count: 0, kept: [(0, 0, 0, 0); 8], host_pair: (0, 0, 0, 0), settings_span: (0, 0), kept_count: 0, flags: 0 };
    }
    #[cold]
    #[inline(never)]
    pub(crate) fn parse_h2c_upgrade_head<'a>(raw: &'a [u8], config: &H2Config, resume: H2cResume, stack: &mut [SpanHeader; 8], heap: &mut Vec<SpanHeader>) -> Result<H2cParsed<'a>, H2Error> {
        let (cfg, (buf, truncated)) = (&config.header_security, (&raw[..raw.len().min(config.header_security.max_head).min(u32::MAX as usize)], raw.len() > config.header_security.max_head));
        let eof_err = || if truncated { H2Error::HeaderSecurity(SecureError::TooLarge) } else { H2Error::Incomplete };
        let (sp1, sp2, version, mut pos) = if resume.pos != 0 {
            (resume.sp1 as usize, (resume.line_end as usize) - 9, 1u8, resume.pos as usize)
        } else {
            let (line_end, _) = scan_crlf::<false>(buf, 0, truncated)?;
            let line = &buf[..line_end];
            let (s1, s2, v) = if line.len() >= 14
                && &line[line.len() - 9..] == b" HTTP/1.1"
                && let Some(s1) = if line[3] == b' ' { Some(3) } else { line.iter().position(|&b| b == b' ') }
                && s1 + 1 < line.len() - 9
            {
                (s1, line.len() - 9, 1u8)
            } else {
                let s1 = line.iter().position(|&b| b == b' ').ok_or(SecureError::Parse(ParseError::Invalid))?;
                let s2 = find_space_swar(line, s1 + 1).ok_or(SecureError::Parse(ParseError::Invalid))?;
                let v = match &line[s2 + 1..] {
                    b"HTTP/1.0" => 0u8,
                    b"HTTP/1.1" => 1u8,
                    _ => return Err(SecureError::Parse(ParseError::Invalid).into()),
                };
                (s1, s2, v)
            };
            (s1, s2, v, line_end + 2)
        };
        let (method_sp, path_sp) = (Span { off: 0, len: sp1 as u32 }, Span { off: (sp1 + 1) as u32, len: (sp2 - sp1 - 1) as u32 });
        let method = &raw[..sp1];
        if resume.pos == 0 && !matches!(method, b"GET" | b"POST" | b"HEAD" | b"PUT") {
            validate_method(buf, method_sp, cfg)?;
        }
        let (mut framing, mut host_pair, mut count, mut kept_count) = (
            None::<FramingState>,
            (resume.host_pair.1 != 0).then_some((Span { off: resume.host_pair.0 as u32, len: resume.host_pair.1 as u32 }, Span { off: resume.host_pair.2 as u32, len: resume.host_pair.3 as u32 })),
            resume.count as usize,
            resume.kept_count as usize,
        );
        for i in 0..kept_count {
            let (no, nl, vo, vl) = resume.kept[i];
            stack[i] = SpanHeader { name: Span { off: no as u32, len: nl as u32 }, value: Span { off: vo as u32, len: vl as u32 } };
        }
        let (mut has_conn_upgrade, mut has_conn_settings, mut has_upgrade_h2c, mut http2_settings, mut extra_bloom, mut extra_hops) = (
            (resume.flags & 1) != 0,
            (resume.flags & 1) != 0,
            (resume.flags & 2) != 0,
            ((resume.flags & 8) != 0).then(|| &raw[resume.settings_span.0 as usize..resume.settings_span.0 as usize + resume.settings_span.1 as usize]),
            0u64,
            Vec::new(),
        );
        if (resume.flags & 4) == 0 {
            loop {
                if pos >= buf.len() {
                    return Err(eof_err());
                }
                if buf[pos] == b'\r' {
                    if pos + 1 >= buf.len() {
                        return Err(eof_err());
                    }
                    ensure!(buf[pos + 1] == b'\n', H2Error::HeaderSecurity(SecureError::BareLineEnding));
                    pos += 2;
                    break;
                }
                ensure!(buf[pos] != b'\n', H2Error::HeaderSecurity(SecureError::BareLineEnding));
                count += 1;
                ensure!(count <= cfg.max_headers, H2Error::HeaderSecurity(SecureError::TooLarge));
                let (cur, vs, ve, eol, has_us) = scan_h2c_header_line(buf, pos, truncated)?;
                let ns = Span { off: pos as u32, len: (cur - pos) as u32 };
                let (val_sp, name, value, mut keep) = (Span { off: vs as u32, len: (ve - vs) as u32 }, &raw[pos..cur], &raw[vs..ve], true);
                ensure!((ns.len as usize) <= cfg.max_name && (val_sp.len as usize) <= cfg.max_value, H2Error::HeaderSecurity(SecureError::TooLarge));
                if has_us {
                    ensure!(!(cfg.strict_no_underscores || matches_obfuscated_header(name, OBF_FRAMING)), H2Error::HeaderSecurity(SecureError::UnderscoreInHeaderName));
                    ensure_framing(&mut framing, cfg, raw, host_pair, version).header(raw, ns, val_sp, version, true);
                } else {
                    match classify_h2c_hdr(name) {
                        H2cHdr::Te => keep = value.eq_ignore_ascii_case(b"trailers"),
                        H2cHdr::Host => {
                            keep = false;
                            if framing.is_none() && host_pair.is_none() {
                                host_pair = Some((ns, val_sp));
                            } else {
                                ensure_framing(&mut framing, cfg, raw, host_pair, version).header_no_underscores(raw, ns, val_sp, version, true);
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
                                ensure_framing(&mut framing, cfg, raw, host_pair, version).header_no_underscores(raw, ns, val_sp, version, true);
                                parse_connection_slow(value, &mut has_conn_upgrade, &mut has_conn_settings, &mut extra_bloom, &mut extra_hops);
                            }
                        }
                        H2cHdr::Drop => keep = false,
                        H2cHdr::Settings => {
                            keep = false;
                            ensure!(http2_settings.is_none(), H2Error::InvalidH2cUpgrade);
                            http2_settings = Some(value);
                        }
                        H2cHdr::ContentLength => ensure_framing(&mut framing, cfg, raw, host_pair, version).header_no_underscores(raw, ns, val_sp, version, true),
                        H2cHdr::TransferEncoding => {
                            keep = false;
                            ensure_framing(&mut framing, cfg, raw, host_pair, version).header_no_underscores(raw, ns, val_sp, version, true);
                        }
                        H2cHdr::Keep => {}
                    }
                }
                if keep {
                    let hdr = SpanHeader { name: ns, value: val_sp };
                    if heap.is_empty() && kept_count < stack.len() {
                        stack[kept_count] = hdr;
                    } else {
                        if heap.is_empty() {
                            heap.reserve(16);
                            heap.extend_from_slice(stack);
                        }
                        heap.push(hdr);
                    }
                    kept_count += 1;
                }
                pos = eol + 2;
            }
        }
        let raw_target = path_sp.as_slice(raw);
        let (host, content_length, fast_origin) = if framing.is_none()
            && version == 1
            && let Some((_, hs)) = host_pair
            && !raw_target.is_empty()
            && raw_target[0] == b'/'
            && !(raw_target.len() > 1 && raw_target[1] == b'/')
            && raw_target.len() <= cfg.max_target
            && method != b"CONNECT"
            && is_valid_strict_pchar(raw_target)
        {
            let h = hs.as_slice(raw);
            ensure!(host_valid(h), H2Error::HeaderSecurity(SecureError::MalformedHost));
            (h, None, true)
        } else {
            let meta = ensure_framing(&mut framing, cfg, raw, host_pair, version).finish(raw, Some(method_sp), Some(path_sp), version, None)?;
            let h = meta.host.ok_or(H2Error::InvalidH2cUpgrade)?.as_slice(raw);
            ensure!(version == 1 && !meta.is_chunked && meta.content_length.is_none_or(|cl| cl == 0) && method != b"CONNECT", H2Error::InvalidH2cUpgrade);
            (h, meta.content_length, false)
        };
        ensure!(config.role == crate::conn::H2Role::Server, H2Error::ProtocolError);
        ensure!(config.max_concurrent_streams > 0, H2Error::MaxConcurrentStreamsExceeded);
        ensure!(has_conn_upgrade && has_conn_settings && has_upgrade_h2c, H2Error::InvalidH2cUpgrade);
        let settings_raw = http2_settings.ok_or(H2Error::InvalidH2cUpgrade)?;
        let scheme: &'a [u8] = if !fast_origin && raw_target.len() >= 8 && raw_target[..8].eq_ignore_ascii_case(b"https://") {
            b"https"
        } else if !fast_origin && raw_target.len() >= 7 && raw_target[..7].eq_ignore_ascii_case(b"http://") {
            b"http"
        } else if host.ends_with(b":443") {
            b"https"
        } else {
            b"http"
        };
        let (path_pre, path_tail) = if fast_origin {
            (b"".as_slice(), raw_target)
        } else {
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
            (pre, tail)
        };
        Ok(H2cParsed { method, scheme, host, path_pre, path_tail, settings_raw, content_length, consumed: pos, kept_count, extra_bloom, extra_hops })
    }
    #[derive(Clone, Copy)]
    pub(crate) struct FastH2c<'a> {
        pub(crate) method: &'a [u8],
        scheme: &'a [u8],
        host: &'a [u8],
        path: &'a [u8],
        pub(crate) priority_val: Option<&'a [u8]>,
        pub(crate) consumed: usize,
        kept: [(u16, u16, u16, u16); 8],
        kept_count: u8,
        te_mask: u8,
        pub(crate) mcs: Option<u32>,
        pub(crate) iws: u32,
        pub(crate) mfs: u32,
        pub(crate) mhls: Option<u32>,
    }
    #[inline(always)]
    pub(crate) fn parse_h2c_fast<'a>(raw: &'a [u8], config: &H2Config) -> Result<FastH2c<'a>, H2cResume> {
        let cfg = &config.header_security;
        if !config.allow_h2c_upgrade || config.role != crate::conn::H2Role::Server || config.max_concurrent_streams == 0 || raw.len() > cfg.max_head || raw.len() > u16::MAX as usize {
            return Err(H2cResume::EMPTY);
        }
        let Ok((line_end, _)) = scan_crlf::<false>(raw, 0, false) else {
            return Err(H2cResume::EMPTY);
        };
        if line_end < 14 || &raw[line_end - 9..line_end] != b" HTTP/1.1" {
            return Err(H2cResume::EMPTY);
        }
        let Some(sp1) = (if raw[3] == b' ' { Some(3) } else { raw[..line_end - 9].iter().position(|&b| b == b' ') }) else {
            return Err(H2cResume::EMPTY);
        };
        if sp1 + 1 >= line_end - 9 {
            return Err(H2cResume::EMPTY);
        }
        let (method, path) = (&raw[..sp1], &raw[sp1 + 1..line_end - 9]);
        if !matches!(method, b"GET" | b"POST" | b"HEAD" | b"PUT") || path.is_empty() || path[0] != b'/' || path.len() > cfg.max_target || (path.len() > 1 && (path[1] == b'/' || !is_valid_strict_pchar(path))) {
            return Err(H2cResume::EMPTY);
        }
        let (mut kept, mut kept_count, mut te_mask, mut count, mut pos) = ([(0u16, 0u16, 0u16, 0u16); 8], 0usize, 0u8, 0usize, line_end + 2);
        let (mut host_pair, mut settings_span, mut has_settings, mut priority_val, mut has_conn, mut has_upg, mut total_bytes, mut list_size) =
            ((0u16, 0u16, 0u16, 0u16), (0u16, 0u16), false, None::<&'a [u8]>, false, false, 0usize, 0usize);
        macro_rules! bail_h2c {
            ($done:expr) => {
                return Err(H2cResume {
                    pos: pos as u16,
                    line_end: line_end as u16,
                    sp1: sp1 as u16,
                    count: count as u16,
                    kept,
                    host_pair,
                    settings_span,
                    kept_count: kept_count as u8,
                    flags: u8::from(has_conn) | (u8::from(has_upg) << 1) | (u8::from($done) << 2) | (u8::from(has_settings) << 3),
                })
            };
        }
        loop {
            if pos + 1 >= raw.len() {
                bail_h2c!(false);
            }
            if raw[pos] == b'\r' {
                if raw[pos + 1] != b'\n' {
                    bail_h2c!(false);
                }
                pos += 2;
                break;
            }
            if count + 1 > cfg.max_headers {
                bail_h2c!(false);
            }
            let Ok((cur, has_us)) = scan_header_name(raw, pos, || H2Error::Incomplete) else {
                bail_h2c!(false);
            };
            if has_us || cur == pos {
                bail_h2c!(false);
            }
            let vs = _swar::skip_ows(raw, cur + 1);
            let Ok((eol, val_bad)) = scan_crlf::<true>(raw, vs, false) else {
                bail_h2c!(false);
            };
            if val_bad {
                bail_h2c!(false);
            }
            let mut ve = eol;
            while ve > vs && matches!(raw[ve - 1], b' ' | b'\t') {
                ve -= 1;
            }
            let (name, value, mut keep, mut is_te) = (&raw[pos..cur], &raw[vs..ve], true, false);
            if name.len() > cfg.max_name || value.len() > cfg.max_value {
                bail_h2c!(false);
            }
            match classify_h2c_hdr(name) {
                H2cHdr::Te => {
                    keep = value.eq_ignore_ascii_case(b"trailers");
                    is_te = keep;
                }
                H2cHdr::Host => {
                    if host_pair.1 != 0 {
                        bail_h2c!(false);
                    }
                    host_pair = (pos as u16, name.len() as u16, vs as u16, value.len() as u16);
                    keep = false;
                }
                H2cHdr::Upgrade => {
                    if !value.eq_ignore_ascii_case(b"h2c") {
                        bail_h2c!(false);
                    }
                    has_upg = true;
                    keep = false;
                }
                H2cHdr::Conn => {
                    if !is_conn_upgrade_settings(value) {
                        bail_h2c!(false);
                    }
                    has_conn = true;
                    keep = false;
                }
                H2cHdr::Drop => keep = false,
                H2cHdr::Settings => {
                    if has_settings {
                        bail_h2c!(false);
                    }
                    (settings_span, has_settings, keep) = ((vs as u16, value.len() as u16), true, false);
                }
                H2cHdr::ContentLength | H2cHdr::TransferEncoding => bail_h2c!(false),
                H2cHdr::Keep => {
                    if name.len() == 8 && priority_val.is_none() && _swar::eq_ascii_8(name, 0, b"priority") {
                        priority_val = Some(value);
                    }
                }
            }
            if keep {
                if kept_count >= 8 {
                    bail_h2c!(false);
                }
                te_mask |= u8::from(is_te) << kept_count;
                kept[kept_count] = (pos as u16, name.len() as u16, vs as u16, value.len() as u16);
                kept_count += 1;
                let add = name.len() + value.len();
                total_bytes += add;
                list_size += add + HPACK_ENTRY_OVERHEAD;
            }
            count += 1;
            pos = eol + 2;
        }
        if !has_conn || !has_upg || host_pair.1 == 0 || !has_settings || 4 + kept_count > cfg.max_headers {
            bail_h2c!(true);
        }
        let (host, settings_raw) = (&raw[host_pair.2 as usize..host_pair.2 as usize + host_pair.3 as usize], &raw[settings_span.0 as usize..settings_span.0 as usize + settings_span.1 as usize]);
        if !host_valid(host) {
            bail_h2c!(true);
        }
        let scheme: &'a [u8] = if host.ends_with(b":443") { b"https" } else { b"http" };
        let base = method.len() + scheme.len() + host.len() + path.len() + 29;
        if base + total_bytes > FIELD_BLOCK_INLINE_BUF || base + 4 * HPACK_ENTRY_OVERHEAD + list_size > config.max_header_list_size {
            bail_h2c!(true);
        }
        if settings_raw.len() > 48 || (settings_raw.len() & 7) != 0 {
            bail_h2c!(true);
        }
        let (mut mcs, mut iws, mut mfs, mut mhls) = (None, crate::frame::DEFAULT_INITIAL_WINDOW_SIZE, crate::frame::MIN_MAX_FRAME_SIZE, None);
        for chunk in settings_raw.as_chunks::<8>().0 {
            let Some(b) = decode_b64url_setting8(chunk) else {
                bail_h2c!(true);
            };
            let (id, val) = (u16::from_be_bytes([b[0], b[1]]), u32::from_be_bytes([b[2], b[3], b[4], b[5]]));
            match id {
                2 if val > 1 => bail_h2c!(true),
                3 => mcs = Some(val),
                4 => {
                    if val > crate::frame::MAX_WINDOW_SIZE {
                        bail_h2c!(true);
                    }
                    iws = val;
                }
                5 => {
                    if !(crate::frame::MIN_MAX_FRAME_SIZE..=crate::frame::MAX_MAX_FRAME_SIZE).contains(&val) {
                        bail_h2c!(true);
                    }
                    mfs = val;
                }
                6 => mhls = Some(val),
                1 | 8 | 9 => bail_h2c!(true),
                _ => {}
            }
        }
        Ok(FastH2c { method, scheme, host, path, priority_val, consumed: pos, kept, kept_count: kept_count as u8, te_mask, mcs, iws, mfs, mhls })
    }
    #[cold]
    #[inline(never)]
    fn copy_large(dst: &mut [u8], src: &[u8]) {
        dst[..src.len()].copy_from_slice(src);
    }
    #[inline(always)]
    fn copy_small(dst: &mut [u8], src: &[u8]) {
        let n = src.len();
        if n <= 16 {
            if n >= 8 {
                dst[..8].copy_from_slice(&src[..8]);
                dst[n - 8..n].copy_from_slice(&src[n - 8..n]);
            } else if n >= 4 {
                dst[..4].copy_from_slice(&src[..4]);
                dst[n - 4..n].copy_from_slice(&src[n - 4..n]);
            } else if n >= 2 {
                dst[..2].copy_from_slice(&src[..2]);
                dst[n - 2..n].copy_from_slice(&src[n - 2..n]);
            } else if n == 1 {
                dst[0] = src[0];
            }
        } else if n <= 32 {
            dst[..16].copy_from_slice(&src[..16]);
            dst[n - 16..n].copy_from_slice(&src[n - 16..n]);
        } else if n <= 64 {
            dst[..32].copy_from_slice(&src[..32]);
            dst[n - 32..n].copy_from_slice(&src[n - 32..n]);
        } else {
            copy_large(dst, src);
        }
    }
    #[inline(always)]
    fn copy_lower_ascii(dst: &mut [u8], src: &[u8]) {
        let (mut i, n) = (0usize, src.len());
        while i + 8 <= n {
            let w = u64::from_le_bytes(*src[i..].first_chunk::<8>().unwrap());
            let u = (w.wrapping_add(0x3F3F_3F3F_3F3F_3F3F) & !w.wrapping_add(0x2525_2525_2525_2525) & !w) & 0x8080_8080_8080_8080;
            dst[i..i + 8].copy_from_slice(&(w | (u >> 2)).to_le_bytes());
            i += 8;
        }
        while i < n {
            dst[i] = src[i].to_ascii_lowercase();
            i += 1;
        }
    }
    #[inline(always)]
    pub(crate) fn populate_h2c_fast<'a>(raw: &'a [u8], v: &FastH2c<'a>, scratch: &mut HeaderBlockScratch) -> H2RequestHead {
        let parts = scratch.fresh_inline_parts();
        let (buf, hdrs, mut bp) = (parts.buf, parts.headers, 0usize);
        macro_rules! put_p {
            ($idx:expr, $n:expr, $val:expr) => {{
                let (nl, vl) = ($n.len(), $val.len());
                buf[bp..bp + nl].copy_from_slice($n);
                let vo = bp + nl;
                copy_small(&mut buf[vo..vo + vl], $val);
                let sp = Span { off: vo as u32, len: vl as u32 };
                hdrs[$idx] = SpanHeader { name: Span { off: bp as u32, len: nl as u32 }, value: sp };
                bp = vo + vl;
                sp
            }};
        }
        let (method, scheme, authority, path) = (put_p!(0, b":method", v.method), put_p!(1, b":scheme", v.scheme), put_p!(2, b":authority", v.host), put_p!(3, b":path", v.path));
        let mut hi = 4usize;
        for (i, &(noff, nlen, voff, vlen)) in v.kept[..v.kept_count as usize].iter().enumerate() {
            let no = bp;
            let (nl, vl) = if ((v.te_mask >> i) & 1) != 0 {
                buf[bp..bp + 10].copy_from_slice(b"tetrailers");
                bp += 10;
                (2, 8)
            } else {
                let (nl, vl) = (nlen as usize, vlen as usize);
                copy_lower_ascii(&mut buf[bp..bp + nl], &raw[noff as usize..noff as usize + nl]);
                bp += nl;
                copy_small(&mut buf[bp..bp + vl], &raw[voff as usize..voff as usize + vl]);
                bp += vl;
                (nl, vl)
            };
            hdrs[hi] = SpanHeader { name: Span { off: no as u32, len: nl as u32 }, value: Span { off: (no + nl) as u32, len: vl as u32 } };
            hi += 1;
        }
        (*parts.buf_len, *parts.hdr_len) = (bp, hi);
        H2RequestHead { method, scheme: Some(scheme), authority: Some(authority), path: Some(path), protocol: None, host: None, content_length: None, regular_start: 4, header_count: hi }
    }
    #[cold]
    #[inline(never)]
    pub(crate) fn populate_h2c_scratch_slow<'a>(raw: &'a [u8], kept: &[SpanHeader], v: &H2cParsed<'a>, config: &H2Config, scratch: &mut HeaderBlockScratch) -> Result<(H2RequestHead, Option<&'a [u8]>), H2Error> {
        let (max_list, mut list_size, mut priority_val) = (config.max_header_list_size, v.method.len() + v.scheme.len() + v.host.len() + v.path_pre.len() + v.path_tail.len() + 29 + 4 * HPACK_ENTRY_OVERHEAD, None);
        ensure!(list_size <= max_list, H2Error::HeaderListTooLarge);
        let (method, scheme, authority, path) = (
            scratch.push_raw_prefixed(b":method", b"", v.method)?.value,
            scratch.push_raw_prefixed(b":scheme", b"", v.scheme)?.value,
            scratch.push_raw_prefixed(b":authority", b"", v.host)?.value,
            scratch.push_raw_prefixed(b":path", v.path_pre, v.path_tail)?.value,
        );
        for h in kept {
            let (name, value) = (h.name.as_slice(raw), h.value.as_slice(raw));
            if v.extra_bloom != 0 && matches_extra_hop(v.extra_bloom, &v.extra_hops, name) {
                continue;
            }
            let (n, val, lower) = if name.len() == 2 && (u16::from_le_bytes([name[0], name[1]]) | 0x2020) == u16::from_le_bytes(*b"te") {
                (b"te".as_slice(), b"trailers".as_slice(), false)
            } else {
                if name.len() == 8 && priority_val.is_none() && _swar::eq_ascii_8(name, 0, b"priority") {
                    priority_val = Some(value);
                }
                (name, value, true)
            };
            list_size = list_size.saturating_add(n.len() + val.len() + HPACK_ENTRY_OVERHEAD);
            ensure!(list_size <= max_list, H2Error::HeaderListTooLarge);
            if lower {
                scratch.push_raw_lower_name(n, val)?;
            } else {
                scratch.push_raw_prefixed(n, b"", val)?;
            }
        }
        ensure!(scratch.len() <= config.header_security.max_headers, H2Error::HeaderSecurity(SecureError::TooLarge));
        Ok((
            H2RequestHead { method, scheme: Some(scheme), authority: Some(authority), path: Some(path), protocol: None, host: None, content_length: v.content_length, regular_start: 4, header_count: scratch.len() },
            priority_val,
        ))
    }
}

use h2c::{decode_h2c_settings, parse_h2c_fast, parse_h2c_upgrade_head, populate_h2c_fast, populate_h2c_scratch_slow, H2cResume};

doc_enum! {
    /// Endpoint role for an [`H2Connection`] (RFC 9113 §5.1.1).
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub enum H2Role { Server => "Server role: accepts odd streams and emits responses."; Client => "Client role: initiates odd streams and receives responses."; }
}
impl_default!(H2Role => Self::Server);

macro_rules! define_h2_config {
    ($($field:ident: $ty:ty = $default:expr, $setter:ident($arg:ident) = $val:expr, $doc:literal;)*) => {
        /// Security-hardened configuration for an [`H2Connection`].
        #[non_exhaustive] #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub struct H2Config { $(#[doc = $doc] pub $field: $ty,)* }
        impl H2Config {
            /// Creates a fail-closed HTTP/2 configuration with RFC 9113 defaults and DoS guards (see [`Self::strict`] for mandatory preface + initial `SETTINGS`).
            pub const fn new() -> Self { Self { $($field: $default,)* } }
            /// Creates a strict RFC 9113 §3.4/§3.5 HTTP/2 configuration with `require_preface: true`.
            pub const fn strict() -> Self { Self::new().with_require_preface(true) }
            $(#[doc = $doc] pub const fn $setter(mut self, $arg: $ty) -> Self { self.$field = $val; self })*
        }
        impl Default for H2Config { fn default() -> Self { Self::new() } }
    };
}

define_h2_config! {
    max_frame_size: u32 = MIN_MAX_FRAME_SIZE, with_max_frame_size(v) = match v { ..MIN_MAX_FRAME_SIZE => MIN_MAX_FRAME_SIZE, MAX_MAX_FRAME_SIZE.. => MAX_MAX_FRAME_SIZE, v => v }, "Max accepted frame payload size (`16_384..=16_777_215`)."; max_header_list_size: usize = 65_536, with_max_header_list_size(v) = v, "Max decoded header list size in RFC 9113 §6.5.2 bytes.";
    max_concurrent_streams: u32 = 100, with_max_concurrent_streams(v) = v, "Max concurrent active remote streams."; max_local_concurrent_streams: u32 = 1_024, with_max_local_concurrent_streams(v) = v, "Local O(1) upper bound on concurrent active locally-initiated outbound streams.";
    max_continuation_frames: u32 = 8, with_max_continuation_frames(v) = v, "Max `CONTINUATION` frames per header block."; max_rst_stream_per_conn: u32 = 100, with_max_rst_stream_per_conn(v) = v, "Max `RST_STREAM` frames or stream errors per connection burst (CVE-2023-44487 / CVE-2025-8671 guard).";
    rst_stream_window_us: u64 = 10_000_000, with_rst_stream_window_us(v) = v, "Token-bucket refill window in microseconds for `max_rst_stream_per_conn` (`0` disables time-based refill)."; max_control_frames: u32 = 1_000, with_max_control_frames(v) = v, "Max consecutive control, error, or empty `DATA` frames without progress.";
    max_informational_responses: u32 = 8, with_max_informational_responses(v) = v, "Max `1xx` informational responses per stream."; initial_window_size: u32 = DEFAULT_INITIAL_WINDOW_SIZE, with_initial_window_size(v) = if v > MAX_WINDOW_SIZE { MAX_WINDOW_SIZE } else { v }, "Initial stream flow-control window size (`0..=2^31 - 1`).";
    initial_connection_window_size: u32 = DEFAULT_INITIAL_WINDOW_SIZE, with_initial_connection_window_size(v) = match v { ..DEFAULT_INITIAL_WINDOW_SIZE => DEFAULT_INITIAL_WINDOW_SIZE, MAX_WINDOW_SIZE.. => MAX_WINDOW_SIZE, v => v }, "Initial connection receive flow-control window size (`65_535..=2^31 - 1`)."; window_update_threshold: u32 = 0, with_window_update_threshold(v) = if v > MAX_WINDOW_SIZE { MAX_WINDOW_SIZE } else { v }, "Min accumulated released bytes before `release_capacity` emits a coalesced `WINDOW_UPDATE`.";
    header_table_size: usize = DEFAULT_HEADER_TABLE_SIZE, with_header_table_size(v) = v, "HPACK `SETTINGS_HEADER_TABLE_SIZE` upper bound."; encoder_header_table_size: Option<usize> = None, with_encoder_header_table_size(v) = v, "Optional separate HPACK encoder dynamic table cap (`None` defaults to `header_table_size`)."; header_security: SecureConfig = SecureConfig::new(), with_header_security(v) = v, "`marbhttp-header-secure` policy applied to decoded HTTP/2 headers.";
    max_body: u64 = 16 * 1024 * 1024, with_max_body(v) = v, "Max allowed request or response body size in bytes across `DATA` frames (exempting established `2xx` `CONNECT` tunnels)."; allow_h2c_upgrade: bool = true, with_allow_h2c_upgrade(v) = v, "Whether HTTP/1.1 `Upgrade: h2c` cleartext upgrades are permitted.";
    role: H2Role = H2Role::Server, with_role(v) = v, "Connection endpoint role (`Server` or `Client`)."; enable_connect_protocol: bool = false, with_enable_connect_protocol(v) = v, "Whether to advertise RFC 8441 `SETTINGS_ENABLE_CONNECT_PROTOCOL`.";
    no_rfc7540_priorities: bool = false, with_no_rfc7540_priorities(v) = v, "Whether to advertise RFC 9218 `SETTINGS_NO_RFC7540_PRIORITIES`."; require_preface: bool = false, with_require_preface(v) = v, "Enforce RFC 9113 §3.4 client connection preface and mandatory initial `SETTINGS` frame.";
    bdp_auto_tune_stream_window: bool = false, with_bdp_auto_tune_stream_window(v) = v, "Whether [`H2Connection::on_bdp_ping_ack`] also scales local `SETTINGS_INITIAL_WINDOW_SIZE`."; bdp_max_window_size: u32 = 0, with_bdp_max_window_size(v) = if v > MAX_WINDOW_SIZE { MAX_WINDOW_SIZE } else { v }, "Max connection receive window for automatic BDP scaling in [`H2Connection::feed_frame_into`] (`0` disables)."; settings_ack_timeout_us: u64 = 0, with_settings_ack_timeout_us(v) = v, "Timeout in microseconds for unacknowledged local `SETTINGS` (`0` disables).";
    keep_alive_interval_us: u64 = 0, with_keep_alive_interval_us(v) = v, "Idle interval in microseconds before sending a keep-alive `PING` (`0` disables)."; keep_alive_timeout_us: u64 = 0, with_keep_alive_timeout_us(v) = v, "Timeout in microseconds awaiting a keep-alive `PING ACK` (`0` disables).";
    keep_alive_while_idle: bool = false, with_keep_alive_while_idle(v) = v, "Whether to send keep-alive `PING` probes when no streams are active (`false` by default to avoid `ENHANCE_YOUR_CALM` on idle pooled connections)."; graceful_shutdown_timeout_us: u64 = 0, with_graceful_shutdown_timeout_us(v) = v, "Fallback timeout in microseconds to emit Phase-2 `GOAWAY(last_remote_stream_id)` if the peer does not acknowledge the Phase-1 graceful-shutdown `PING` (`0` disables).";
}

doc_enum! {
    /// RFC 9113 §5.1 HTTP/2 stream lifecycle state.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub enum StreamState { Idle => "Not opened yet."; Open => "Open in both directions."; HalfClosedRemote => "Remote sent `END_STREAM`."; HalfClosedLocal => "Local sent `END_STREAM`."; Closed => "Closed."; }
}

const MAX_PENDING_PRIORITIES: usize = 64;
const MAX_PENDING_LOCAL_SETTINGS: usize = 64;
const MAX_LOCAL_RESET_STREAMS: usize = 64;
const MAX_SETTINGS_PARAMS: usize = 64;
const DEFAULT_PRE_ACK_MAX_CONCURRENT_STREAMS: u32 = 100;
const RST_DECAY_CLEAN_STREAMS: u8 = 8;
const FLAG_METHOD_MASK: u16 = 3 << 3;
const F_FAST_READY: u16 = 1 << 0;
const F_PREFACE_RECV: u16 = 1 << 1;
const F_REM_SETTINGS_RECV: u16 = 1 << 2;
const F_LOC_SETTINGS_SENT: u16 = 1 << 3;
const F_LOC_PUSH_DISABLED: u16 = 1 << 4;
const F_CONN_WIN_ANNOUNCED: u16 = 1 << 5;
const F_REM_EXT_CONNECT: u16 = 1 << 6;
const F_SERVER: u16 = 1 << 7;
const F_LOC_NO_PRIO_SET: u16 = 1 << 8;
const F_LOC_NO_PRIO_VAL: u16 = 1 << 9;
const F_REM_NO_PRIO_SET: u16 = 1 << 10;
const F_REM_NO_PRIO_VAL: u16 = 1 << 11;
const GOAWAY_NONE: u32 = 0;
#[derive(Clone, Copy, Debug)]
enum PendingReply {
    SettingsAck,
    PingAck([u8; 8]),
    RstStream(u32, ErrorCode),
    GoAway(u32, ErrorCode),
    ConnWindowUpdate,
}
#[derive(Clone, Debug, Default)]
struct BoundedIdSet {
    queue: VecDeque<u32>,
    set: IntSet,
}
impl BoundedIdSet {
    #[inline(always)]
    fn contains(&self, sid: u32) -> bool {
        self.set.contains(sid as u64)
    }
    #[cold]
    #[inline(never)]
    fn insert(&mut self, sid: u32, cap: usize) {
        if !self.set.insert(sid as u64) {
            return;
        }
        if self.queue.len() >= cap
            && let Some(old) = self.queue.pop_front()
        {
            self.set.remove(old as u64);
        }
        self.queue.push_back(sid);
    }
}
#[derive(Clone, Copy, Debug)]
struct StreamRecvWindow {
    target: u32,
    active: u32,
}
#[derive(Clone, Debug, Default)]
struct ColdQueues {
    pending_priorities: IntMap<StreamPriority>,
    stream_recv_windows: IntMap<StreamRecvWindow>,
    pending_local_settings: VecDeque<PendingLocalSettings>,
    local_reset_streams: BoundedIdSet,
    peer_reset_streams: BoundedIdSet,
    goaway_aborted_streams: Vec<u32>,
    bdp: BdpState,
    last_now_us: Option<u64>,
    rst_bucket_last_us: Option<u64>,
    rst_refill_rem_us: u64,
    outbound_pending_min: Option<u32>,
    outbound_pending_final: Option<u32>,
    settings_deadline_us: Option<u64>,
    keep_alive_next_probe_us: Option<u64>,
    keep_alive_ping_deadline_us: Option<u64>,
    keep_alive_opaque: [u8; 8],
    keep_alive_seq: u64,
    graceful_shutdown_ping: Option<[u8; 8]>,
    graceful_shutdown_deadline_us: Option<u64>,
    bdp_ping_seq: u64,
    unblocked_ring: [(u64, u32); 16],
    unblocked_pos: u8,
    pending_reply: Option<PendingReply>,
    window_epoch: u64,
    active_conn_recv_window: u32,
    pending_conn_release: u32,
    peer_header_table_size: Option<u32>,
    clean_stream_completions: u8,
    continuation: Option<Box<ContinuationState>>,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HeaderBlockKind {
    Request,
    Response,
    Trailers,
    Refused(H2Error),
    Ignored,
    PushPromise { promised_stream_id: u32 },
}
#[derive(Clone, Debug)]
struct ContinuationState {
    stream_id: u32,
    end_stream: bool,
    kind: HeaderBlockKind,
    frames_seen: u32,
    header_block: Vec<u8>,
}
#[derive(Clone, Copy, Debug, Default)]
struct PendingLocalSettings {
    header_table_size_min: Option<usize>,
    header_table_size: Option<usize>,
    max_frame_size: Option<u32>,
    max_concurrent_streams: Option<u32>,
    max_header_list_size: Option<usize>,
    initial_window_size: Option<(u32, u32, u32)>,
    enable_push: Option<bool>,
}
#[doc = "Zero-allocation iterator over active `(stream_id, StreamState)` entries in an [`H2Connection`]."]
#[derive(Clone, Debug)]
pub struct ActiveStreams<'a> {
    streams: &'a StreamTable,
    inline_mask: u8,
    overflow_idx: usize,
    remaining: usize,
}
impl Iterator for ActiveStreams<'_> {
    type Item = (u32, StreamState);
    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        if self.inline_mask != 0 {
            self.inline_mask = 0;
            self.remaining -= 1;
            let e = self.streams.get_slot(0);
            return Some((e.sid, e.state));
        }
        let e = self.streams.overflow_slice().get(self.overflow_idx)?;
        self.overflow_idx += 1;
        self.remaining -= 1;
        Some((e.sid, e.state))
    }
    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        (self.remaining, Some(self.remaining))
    }
}
impl ExactSizeIterator for ActiveStreams<'_> {}
impl core::iter::FusedIterator for ActiveStreams<'_> {}
#[inline(always)]
fn add_window_i32(win: &mut i32, delta: i64) -> Result<(), H2Error> {
    let next = (*win as i64) + delta;
    ensure!(next <= MAX_WINDOW_SIZE as i64 && next >= i32::MIN as i64, H2Error::WindowOverflow);
    *win = next as i32;
    Ok(())
}
#[inline(always)]
fn update_connect_protocol(flag: &mut bool, val: u32) -> Result<(), H2Error> {
    ensure!(val <= 1 && (val == 1 || !*flag), H2Error::ProtocolError);
    *flag |= val == 1;
    Ok(())
}
#[inline(always)]
fn update_immutable_bool_setting(slot: &mut Option<bool>, val: u32) -> Result<(), H2Error> {
    ensure!(val <= 1, H2Error::ProtocolError);
    let b = val == 1;
    if let Some(prev) = *slot {
        ensure!(prev == b, H2Error::ProtocolError);
    } else {
        *slot = Some(b);
    }
    Ok(())
}

doc_struct_enum! {
    /// Events emitted by [`H2Connection::feed_frame`].
    #[non_exhaustive] #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum H2Event<'a> {
        Settings => "Validated `SETTINGS` or `SETTINGS ACK`." { ack: bool => "`ACK` flag.", }
        Ping => "Received `PING` or `PING ACK`." { ack: bool => "`ACK` flag.", opaque_data: [u8; 8] => "8-byte opaque payload.", }
        WindowUpdate => "Received `WINDOW_UPDATE`." { stream_id: u32 => "Target stream ID (`0` for connection).", increment: u32 => "Applied window increment.", }
        GoAway => "Received `GOAWAY`." { last_stream_id: u32 => "Highest stream ID processed by peer.", error_code: ErrorCode => "Peer error code.", debug_data: &'a [u8] => "Opaque debug data.", }
        RstStream => "Received `RST_STREAM`." { stream_id: u32 => "Reset stream ID.", error_code: ErrorCode => "Peer error code.", }
        Priority => "Received `PRIORITY`." { stream_id: u32 => "Target stream ID.", priority: PrioritySpec => "Priority spec.", }
        PriorityUpdate => "Received RFC 9218 `PRIORITY_UPDATE` (`0x10`/`0x11`)." { push: bool => "`true` for push (`0x11`), `false` for request (`0x10`).", prioritized_element_id: u32 => "Prioritized stream/push ID.", priority_field_value: &'a [u8] => "Structured Fields priority value.", }
        AltSvc => "Received RFC 7838 `ALTSVC` (`0x0a`) frame." { stream_id: u32 => "Target stream ID (`0` when `origin` is non-empty).", origin: &'a [u8] => "ASCII origin (non-empty only when `stream_id == 0`).", field_value: &'a [u8] => "Alt-Svc field value.", }
        Origin => "Received RFC 8336 `ORIGIN` (`0x0c`) frame (iterate with [`crate::OriginIter`])." { payload: &'a [u8] => "Raw 16-bit length-prefixed ASCII origin entries.", }
        RequestHeaders => "Validated HTTP/2 request head (spans in [`H2Connection::header_scratch`])." { stream_id: u32 => "Stream ID.", head: H2RequestHead => "Request head metadata.", end_stream: bool => "`END_STREAM` flag.", }
        InformationalResponse => "Validated `1xx` informational response head (spans in [`H2Connection::header_scratch`])." { stream_id: u32 => "Stream ID.", head: H2ResponseHead => "1xx response head metadata.", }
        Response => "Validated final response head (spans in [`H2Connection::header_scratch`])." { stream_id: u32 => "Stream ID.", head: H2ResponseHead => "Response head metadata.", end_stream: bool => "`END_STREAM` flag.", }
        Trailers => "Validated trailing header block (spans in [`H2Connection::header_scratch`])." { stream_id: u32 => "Stream ID.", }
        Data => "Validated `DATA` frame payload." { stream_id: u32 => "Stream ID.", data: &'a [u8] => "Unpadded payload slice.", end_stream: bool => "`END_STREAM` flag.", }
        ContinuationPending => "`HEADERS`/`CONTINUATION` without `END_HEADERS` buffered." { stream_id: u32 => "Stream ID awaiting `CONTINUATION`.", }
        PushPromiseCancelled => "Pre-ACK `PUSH_PROMISE` decoded to keep HPACK synchronized; caller should emit `RST_STREAM(CANCEL)` for `promised_stream_id`." { stream_id: u32 => "Associated request stream ID.", promised_stream_id: u32 => "Promised server stream ID to cancel.", }
        Ignored => "Unknown or grace-window frame ignored per RFC 9113." { frame_type: FrameType => "Frame type.", stream_id: u32 => "Stream ID.", }
    }
}

impl H2Event<'_> {
    #[doc = "Returns the associated HTTP/2 stream ID for stream-scoped events, or `None` for connection-level events (`stream_id == 0`)."]
    #[inline]
    pub const fn stream_id(&self) -> Option<u32> {
        match *self {
            Self::WindowUpdate { stream_id, .. } | Self::AltSvc { stream_id, .. } | Self::Ignored { stream_id, .. } => {
                if stream_id != 0 {
                    Some(stream_id)
                } else {
                    None
                }
            }
            Self::RstStream { stream_id, .. }
            | Self::Priority { stream_id, .. }
            | Self::RequestHeaders { stream_id, .. }
            | Self::InformationalResponse { stream_id, .. }
            | Self::Response { stream_id, .. }
            | Self::Trailers { stream_id }
            | Self::Data { stream_id, .. }
            | Self::ContinuationPending { stream_id }
            | Self::PushPromiseCancelled { stream_id, .. } => Some(stream_id),
            Self::Settings { .. } | Self::Ping { .. } | Self::GoAway { .. } | Self::PriorityUpdate { .. } | Self::Origin { .. } => None,
        }
    }
    #[doc = "Returns `true` if this event carried `END_STREAM` (including trailing `HEADERS`)."]
    #[inline]
    pub const fn is_end_stream(&self) -> bool {
        match *self {
            Self::RequestHeaders { end_stream, .. } | Self::Response { end_stream, .. } | Self::Data { end_stream, .. } => end_stream,
            Self::Trailers { .. } => true,
            _ => false,
        }
    }
}

doc_struct! {
    /// Error outcome of [`H2Connection::feed_frame_into`], preserving consumed input bytes and automatic reply bytes written.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub struct FeedError { error: H2Error => "Triggering [`H2Error`]."; consumed: usize => "Input wire bytes consumed from `buf`."; written: usize => "Automatic reply bytes written into `out`."; }
}

#[doc = "Successful outcome of [`H2Connection::feed_frame_into`]."]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FeedOutcome<'a> {
    #[doc = "Decoded and validated HTTP/2 event."]
    pub event: H2Event<'a>,
    #[doc = "Number of input wire bytes consumed from `buf`."]
    pub consumed: usize,
    #[doc = "Number of automatic reply bytes written into `out`."]
    pub written: usize,
}
impl core::fmt::Display for FeedError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        core::fmt::Display::fmt(&self.error, f)
    }
}
impl core::error::Error for FeedError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        Some(&self.error)
    }
}
#[inline]
fn sink_has_capacity(out: &mut (impl ByteSink + ?Sized), n: usize) -> bool {
    if out.is_unbounded() {
        return true;
    }
    let start = out.len();
    if out.try_claim_slice(n).is_some() {
        out.truncate(start);
        true
    } else {
        false
    }
}
#[doc = "RFC 9113 HTTP/2 connection and stream state machine supporting both server and client roles."]
#[derive(Clone, Debug)]
pub struct H2Connection {
    config: H2Config,
    flags: u16,
    hpack: HpackDecoder,
    scratch: HeaderBlockScratch,
    outbound: Option<Box<OutboundEncoder>>,
    streams: StreamTable,
    queues: StreamQueues,
    cold: Option<Box<ColdQueues>>,
    last_remote_stream_id: u32,
    last_local_stream_id: u32,
    next_local_stream_id: u32,
    conn_recv_window: i32,
    conn_send_window: i32,
    last_data_flow_len: u32,
    last_consumed_frame_len: u32,
    remote_initial_window_size: u32,
    remote_max_frame_size: u32,
    remote_max_header_list_size: Option<u32>,
    active_max_frame_size: u32,
    active_max_concurrent_streams: u32,
    active_max_header_list_size: usize,
    active_initial_window_size: u32,
    remote_header_table_size: u32,
    remote_max_concurrent_streams: Option<u32>,
    local_goaway_last_stream_id: u32,
    remote_goaway_last_stream_id: u32,
    rst_stream_count: u32,
    control_frame_streak: u32,
    last_stream_error: Option<StreamErrorContext>,
}

impl_default!(H2Connection => Self::new(H2Config::new()));

impl H2Connection {
    #[inline(always)]
    const fn has_flag(&self, f: u16) -> bool {
        (self.flags & f) != 0
    }
    #[inline(always)]
    fn set_flag(&mut self, f: u16, v: bool) {
        if v {
            self.flags |= f;
        } else {
            self.flags &= !f;
        }
    }
    #[inline(always)]
    const fn opt_bool_flag(&self, set_bit: u16, val_bit: u16) -> Option<bool> {
        if (self.flags & set_bit) != 0 {
            Some((self.flags & val_bit) != 0)
        } else {
            None
        }
    }
    #[inline(always)]
    fn set_opt_bool_flag(&mut self, set_bit: u16, val_bit: u16, v: Option<bool>) {
        self.flags &= !(set_bit | val_bit);
        if let Some(b) = v {
            self.flags |= set_bit | if b { val_bit } else { 0 };
        }
    }
    #[inline(always)]
    const fn goaway_opt(v: u32) -> Option<u32> {
        if v == GOAWAY_NONE {
            None
        } else {
            Some(v - 1)
        }
    }
    #[inline(always)]
    fn active_conn_recv_window(&self) -> u32 {
        self.cold.as_deref().map_or(self.config.initial_connection_window_size, |c| if c.active_conn_recv_window == 0 { self.config.initial_connection_window_size } else { c.active_conn_recv_window })
    }
    #[inline(always)]
    fn pending_conn_release(&self) -> u32 {
        self.cold.as_deref().map_or(0, |c| c.pending_conn_release)
    }
    #[inline(always)]
    fn has_continuation(&self) -> bool {
        self.cold.as_deref().is_some_and(|c| c.continuation.is_some())
    }
    #[doc = "Creates a new [`H2Connection`] using `config` (defaults to [`H2Role::Server`])."]
    #[inline]
    pub fn new(mut config: H2Config) -> Self {
        (config.max_frame_size, config.initial_window_size, config.initial_connection_window_size, config.window_update_threshold, config.bdp_max_window_size, config.header_security.allow_extended_connect) = (
            config.max_frame_size.clamp(MIN_MAX_FRAME_SIZE, MAX_MAX_FRAME_SIZE),
            config.initial_window_size.min(MAX_WINDOW_SIZE),
            config.initial_connection_window_size.clamp(DEFAULT_INITIAL_WINDOW_SIZE, MAX_WINDOW_SIZE),
            config.window_update_threshold.min(MAX_WINDOW_SIZE),
            config.bdp_max_window_size.min(MAX_WINDOW_SIZE),
            config.enable_connect_protocol,
        );
        let (enc_cap, flags) = (
            match config.encoder_header_table_size {
                Some(v) => v,
                None => config.header_table_size,
            },
            (u16::from(!config.require_preface) * F_FAST_READY)
                | (u16::from(config.initial_connection_window_size == DEFAULT_INITIAL_WINDOW_SIZE) * F_CONN_WIN_ANNOUNCED)
                | (u16::from(config.role == H2Role::Server) * F_SERVER),
        );
        Self {
            hpack: HpackDecoder::new(config.header_table_size),
            scratch: HeaderBlockScratch::new(),
            outbound: None,
            streams: StreamTable::new(),
            queues: StreamQueues::new(),
            cold: None,
            last_remote_stream_id: 0,
            last_local_stream_id: 0,
            next_local_stream_id: if config.role == H2Role::Client { 1 } else { 2 },
            conn_recv_window: config.initial_connection_window_size as i32,
            conn_send_window: DEFAULT_INITIAL_WINDOW_SIZE as i32,
            last_data_flow_len: 0,
            last_consumed_frame_len: 0,
            remote_initial_window_size: DEFAULT_INITIAL_WINDOW_SIZE,
            remote_max_frame_size: MIN_MAX_FRAME_SIZE,
            remote_max_header_list_size: None,
            active_max_frame_size: config.max_frame_size,
            active_max_concurrent_streams: config.max_concurrent_streams,
            active_max_header_list_size: config.max_header_list_size,
            active_initial_window_size: config.initial_window_size,
            remote_header_table_size: DEFAULT_HEADER_TABLE_SIZE.min(enc_cap) as u32,
            remote_max_concurrent_streams: None,
            local_goaway_last_stream_id: GOAWAY_NONE,
            remote_goaway_last_stream_id: GOAWAY_NONE,
            rst_stream_count: 0,
            control_frame_streak: 0,
            last_stream_error: None,
            flags,
            config,
        }
    }
    #[doc = "Creates a new client-role [`H2Connection`]."]
    pub fn new_client(config: H2Config) -> Self {
        Self::new(config.with_role(H2Role::Client))
    }
    #[doc = "Creates a new [`H2Connection`] with an explicit [`H2Role`]."]
    pub fn with_role(config: H2Config, role: H2Role) -> Self {
        Self::new(config.with_role(role))
    }
    #[doc = "Marks `stream_id` as locally closed."]
    pub fn close_local(&mut self, stream_id: u32) {
        self.close_stream_side(stream_id, StreamState::HalfClosedRemote, StreamState::HalfClosedLocal);
    }
    #[doc = "Appends the 24-byte client connection preface to `out` (client role only)."]
    pub fn write_client_preface(&mut self, out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
        ensure!(self.config.role == H2Role::Client, H2Error::ProtocolError);
        write_client_preface(out)
    }
    #[doc = "Encodes a client request (`HEADERS` + `CONTINUATION`) into `out`, returning the allocated odd stream ID."]
    pub fn send_request(&mut self, headers: &[(&[u8], &[u8])], end_stream: bool, out: &mut (impl ByteSink + ?Sized)) -> Result<u32, H2Error> {
        ensure!(self.config.role == H2Role::Client, H2Error::ProtocolError);
        let (m, cl, sz) = match try_validate_request_fast(headers, self.remote_max_header_list_size, &self.config.header_security) {
            Some(v) => v,
            None => validate_outbound_request(headers.iter().copied(), self.remote_enable_connect_protocol(), self.remote_max_header_list_size, &self.config.header_security)?,
        };
        self.send_request_inner(end_stream, m, cl, sz, out, OutboundHeaders::Pairs(headers))
    }
    #[doc = "Encodes a client request with per-header [`IndexingMode`] control into `out`."]
    pub fn send_request_with_modes(&mut self, headers: &[(&[u8], &[u8], IndexingMode)], end_stream: bool, out: &mut (impl ByteSink + ?Sized)) -> Result<u32, H2Error> {
        ensure!(self.config.role == H2Role::Client, H2Error::ProtocolError);
        let (m, cl, sz) = validate_outbound_request(headers.iter().map(|&(n, v, _)| (n, v)), self.remote_enable_connect_protocol(), self.remote_max_header_list_size, &self.config.header_security)?;
        self.send_request_inner(end_stream, m, cl, sz, out, OutboundHeaders::Modes(headers))
    }
    #[doc = "Encodes a server `1xx` informational response into `out`."]
    pub fn send_informational_response(&mut self, stream_id: u32, headers: &[(&[u8], &[u8])], out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
        ensure!(self.config.role == H2Role::Server, H2Error::ProtocolError);
        let (_, _, sz) = match try_validate_response_fast(headers, true, false, self.remote_max_header_list_size, &self.config.header_security) {
            Some(v) => v,
            None => validate_outbound_response(headers.iter().copied(), true, false, self.remote_max_header_list_size, &self.config.header_security)?,
        };
        self.writable_stream(stream_id, false)?;
        self.encode_and_write_headers(stream_id, false, sz, out, OutboundHeaders::Pairs(headers))
    }
    #[doc = "Encodes a server final response (`HEADERS` + `CONTINUATION`) into `out`."]
    pub fn send_response(&mut self, stream_id: u32, headers: &[(&[u8], &[u8])], end_stream: bool, out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
        ensure!(self.config.role == H2Role::Server, H2Error::ProtocolError);
        let is_c = self.streams.get(stream_id).is_some_and(|e| e.request_method() == RequestMethod::Connect);
        let meta = match try_validate_response_fast(headers, false, is_c, self.remote_max_header_list_size, &self.config.header_security) {
            Some(v) => v,
            None => validate_outbound_response(headers.iter().copied(), false, is_c, self.remote_max_header_list_size, &self.config.header_security)?,
        };
        self.send_response_inner(stream_id, meta, end_stream, out, OutboundHeaders::Pairs(headers))
    }
    #[doc = "Encodes a server final response with per-header [`IndexingMode`] control into `out`."]
    pub fn send_response_with_modes(&mut self, stream_id: u32, headers: &[(&[u8], &[u8], IndexingMode)], end_stream: bool, out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
        ensure!(self.config.role == H2Role::Server, H2Error::ProtocolError);
        let is_c = self.streams.get(stream_id).is_some_and(|e| e.request_method() == RequestMethod::Connect);
        let meta = validate_outbound_response(headers.iter().map(|&(n, v, _)| (n, v)), false, is_c, self.remote_max_header_list_size, &self.config.header_security)?;
        self.send_response_inner(stream_id, meta, end_stream, out, OutboundHeaders::Modes(headers))
    }
    #[doc = "Encodes trailing `HEADERS` (`END_STREAM`) into `out`."]
    pub fn send_trailers(&mut self, stream_id: u32, headers: &[(&[u8], &[u8])], out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
        let sz = validate_outbound_trailers(headers.iter().copied(), self.remote_max_header_list_size, &self.config.header_security)?;
        self.send_trailers_inner(stream_id, sz, out, OutboundHeaders::Pairs(headers))
    }
    #[doc = "Encodes trailing `HEADERS` with per-header [`IndexingMode`] control into `out`."]
    pub fn send_trailers_with_modes(&mut self, stream_id: u32, headers: &[(&[u8], &[u8], IndexingMode)], out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
        let sz = validate_outbound_trailers(headers.iter().map(|&(n, v, _)| (n, v)), self.remote_max_header_list_size, &self.config.header_security)?;
        self.send_trailers_inner(stream_id, sz, out, OutboundHeaders::Modes(headers))
    }
    #[doc = "Encodes a `SETTINGS ACK` frame into `out`."]
    pub fn send_settings_ack(&mut self, out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
        encode_frame(&Frame::Settings { ack: true, payload: &[] }, out)
    }
    #[doc = "Encodes a `PING` or `PING ACK` frame into `out`."]
    pub fn send_ping(&mut self, opaque_data: [u8; 8], ack: bool, out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
        encode_frame(&Frame::Ping { ack, opaque_data }, out)
    }
    #[inline]
    fn apply_recv_window_inc(&mut self, stream_id: u32, increment: u32) {
        if stream_id == 0 {
            self.conn_recv_window += increment as i32;
            let new_win = self.conn_recv_window.max(0) as u32;
            let cur_active = self.active_conn_recv_window();
            if new_win > cur_active || self.cold.is_some() {
                let c = self.cold_mut();
                c.pending_conn_release = c.pending_conn_release.saturating_sub(increment);
                c.active_conn_recv_window = cur_active.max(new_win);
            }
        } else if let Some(e) = self.streams.get_mut(stream_id) {
            e.recv_window += increment as i32;
            e.pending_release = e.pending_release.saturating_sub(increment);
            let new_win = e.recv_window.max(0) as u32;
            if let Some(c) = self.cold.as_deref_mut()
                && let Some(w) = c.stream_recv_windows.get_mut(stream_id as u64)
            {
                w.active = w.active.max(new_win);
            }
        }
    }
    #[doc = "Transactionally replenishes the connection or stream receive window and encodes `WINDOW_UPDATE` into `out`."]
    pub fn send_window_update(&mut self, stream_id: u32, increment: u32, out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
        ensure!(increment != 0 && increment <= MAX_WINDOW_SIZE, H2Error::WindowOverflow);
        let cur = if stream_id == 0 { self.conn_recv_window } else { self.active_stream_mut(stream_id)?.recv_window };
        ensure!((cur as i64) + (increment as i64) <= MAX_WINDOW_SIZE as i64, H2Error::WindowOverflow);
        let w = encode_frame(&Frame::WindowUpdate { stream_id, increment }, out)?;
        self.apply_recv_window_inc(stream_id, increment);
        Ok(w)
    }
    #[doc = "Resets `stream_id`, records it in the local-reset grace window, and encodes `RST_STREAM` into `out`."]
    pub fn send_rst_stream(&mut self, stream_id: u32, error_code: ErrorCode, out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
        ensure!(stream_id != 0 && self.is_known_stream(stream_id), H2Error::ProtocolError);
        let w = encode_frame(&Frame::RstStream { stream_id, error_code }, out)?;
        self.remove_stream(stream_id);
        self.record_local_reset(stream_id);
        Ok(w)
    }
    #[doc = "Records `last_stream_id` and encodes a `GOAWAY` frame into `out`."]
    pub fn send_goaway(&mut self, last_stream_id: u32, error_code: ErrorCode, debug_data: &[u8], out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
        ensure!(last_stream_id <= STREAM_ID_MASK, H2Error::InvalidStreamId);
        ensure!(self.local_goaway_last_stream_id == GOAWAY_NONE || last_stream_id < self.local_goaway_last_stream_id, H2Error::ProtocolError);
        ensure!(8usize.saturating_add(debug_data.len()) <= self.remote_max_frame_size as usize, H2Error::FrameSizeError);
        let w = encode_frame(&Frame::GoAway { last_stream_id, error_code, debug_data }, out)?;
        self.local_goaway_last_stream_id = last_stream_id + 1;
        if last_stream_id < STREAM_ID_MASK
            && let Some(c) = self.cold.as_deref_mut()
        {
            (c.graceful_shutdown_ping, c.graceful_shutdown_deadline_us) = (None, None);
        }
        Ok(w)
    }
    #[doc = "Phase 1 of RFC 9113 §6.8 graceful shutdown: sends `GOAWAY(2^31 - 1, NO_ERROR)` + `PING` and arms automatic Phase-2 `GOAWAY` on matching `PING ACK` or fallback timeout."]
    pub fn begin_graceful_shutdown(&mut self, ping_data: [u8; 8], out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
        let prev = self.local_goaway_last_stream_id;
        let written = write_atomic(out, |out| self.send_goaway(STREAM_ID_MASK, ErrorCode::NoError, &[], out).and_then(|_| self.send_ping(ping_data, false, out)).map(|_| ()))
            .inspect_err(|_| self.local_goaway_last_stream_id = prev)?;
        let timeout = self.config.graceful_shutdown_timeout_us;
        let c = self.cold_mut();
        c.graceful_shutdown_ping = Some(ping_data);
        c.graceful_shutdown_deadline_us = if timeout > 0 { c.last_now_us.map(|now| now.saturating_add(timeout)) } else { None };
        Ok(written)
    }
    #[doc = "Phase 2 of RFC 9113 §6.8 graceful shutdown: sends `GOAWAY(last_remote_stream_id, NO_ERROR)`."]
    pub fn finish_graceful_shutdown(&mut self, out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
        let w = self.send_goaway(self.last_remote_stream_id, ErrorCode::NoError, &[], out)?;
        if let Some(c) = self.cold.as_deref_mut() {
            (c.graceful_shutdown_ping, c.graceful_shutdown_deadline_us) = (None, None);
        }
        Ok(w)
    }
    #[doc = "Returns `true` when a final `GOAWAY` has been sent and all active streams have drained."]
    #[inline]
    pub fn is_drained(&self) -> bool {
        self.local_goaway_last_stream_id != GOAWAY_NONE && (self.local_goaway_last_stream_id - 1) < STREAM_ID_MASK && self.active_stream_count() == 0
    }
    #[doc = "Encodes an RFC 9218 `PRIORITY_UPDATE` frame (`0x10`) into `out` (client role only)."]
    pub fn send_priority_update(&mut self, prioritized_element_id: u32, priority_field_value: &[u8], out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
        ensure!(self.config.role == H2Role::Client, H2Error::ProtocolError);
        ensure!(4usize.saturating_add(priority_field_value.len()) <= self.remote_max_frame_size as usize, H2Error::FrameSizeError);
        encode_frame(&Frame::PriorityUpdate { push: false, prioritized_element_id, priority_field_value }, out)
    }
    #[doc = "Encodes an RFC 7838 `ALTSVC` frame (`0x0a`) into `out` (server role only)."]
    pub fn send_altsvc(&mut self, stream_id: u32, origin: &[u8], field_value: &[u8], out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
        ensure!(self.config.role == H2Role::Server, H2Error::ProtocolError);
        ensure!(stream_id <= STREAM_ID_MASK, H2Error::InvalidStreamId);
        ensure!((stream_id == 0) != origin.is_empty(), H2Error::ProtocolError);
        ensure!(origin.len() <= u16::MAX as usize && 2usize.checked_add(origin.len()).and_then(|n| n.checked_add(field_value.len())).is_some_and(|l| l <= self.remote_max_frame_size as usize), H2Error::FrameSizeError);
        encode_frame(&Frame::AltSvc { stream_id, origin, field_value }, out)
    }
    #[doc = "Encodes an RFC 8336 `ORIGIN` frame (`0x0c`) into `out` (server role only)."]
    pub fn send_origin(&mut self, origins: &[&[u8]], out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
        ensure!(self.config.role == H2Role::Server, H2Error::ProtocolError);
        let mut plen = 0usize;
        for &o in origins {
            ensure!(o.len() <= u16::MAX as usize, H2Error::FrameSizeError);
            plen = plen.checked_add(2 + o.len()).ok_or(H2Error::FrameSizeError)?;
        }
        ensure!(plen <= self.remote_max_frame_size as usize, H2Error::FrameSizeError);
        out.reserve(FRAME_HEADER_LEN + plen);
        write_atomic(out, |out| -> Result<(), H2Error> {
            FrameHeader { length: plen as u32, frame_type: FrameType::Origin, flags: 0, stream_id: 0 }.encode_into(out)?;
            for &o in origins {
                out.try_extend_from_slice(&(o.len() as u16).to_be_bytes())?;
                if !o.is_empty() {
                    out.try_extend_from_slice(o)?;
                }
            }
            Ok(())
        })
    }
    #[doc = "Alias for [`Self::send_origin`] matching `marbhttp-h3::H3Connection::encode_origin`."]
    #[inline]
    pub fn encode_origin(&mut self, origins: &[&[u8]], out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
        self.send_origin(origins, out)
    }
    #[doc = "Verifies and consumes the 24-byte client connection preface from `buf`."]
    pub fn feed_preface(&mut self, buf: &[u8]) -> Result<usize, H2Error> {
        let c = crate::frame::verify_preface(buf)?;
        self.flags |= F_PREFACE_RECV;
        self.sync_fast_ready();
        Ok(c)
    }
    #[inline(always)]
    fn sync_fast_ready(&mut self) {
        self.set_flag(F_FAST_READY, (!self.config.require_preface || (self.has_flag(F_REM_SETTINGS_RECV) && (self.config.role != H2Role::Server || self.has_flag(F_PREFACE_RECV)))) && !self.has_continuation());
    }
    #[doc = "Consumes and returns the most recent stream-level [`StreamErrorContext`], if any."]
    #[inline]
    pub fn take_last_stream_error(&mut self) -> Option<StreamErrorContext> {
        self.last_stream_error.take()
    }
    #[doc = "Returns the RFC 9218 [`StreamPriority`] of `stream_id` (active, pending idle, or default)."]
    #[inline]
    pub fn stream_priority(&self, stream_id: u32) -> StreamPriority {
        self.streams.get(stream_id).map(|e| e.priority).or_else(|| self.cold.as_ref()?.pending_priorities.get(stream_id as u64).copied()).unwrap_or_default()
    }
    #[doc = "Updates the RFC 9218 [`StreamPriority`] of an active stream, returning `true` if active."]
    #[inline]
    pub fn set_stream_priority(&mut self, stream_id: u32, priority: StreamPriority) -> bool {
        self.queues.set_priority(&mut self.streams, stream_id, priority)
    }
    #[doc = "Marks an active stream as data-ready (`ready = true`) or idle (`ready = false`) in O(1)."]
    #[inline]
    pub fn set_stream_data_ready(&mut self, stream_id: u32, ready: bool) -> bool {
        self.queues.set_data_ready(&mut self.streams, stream_id, ready)
    }
    #[doc = "Returns `true` if `stream_id` is active and marked data-ready."]
    #[inline]
    pub fn is_stream_data_ready(&self, stream_id: u32) -> bool {
        self.streams.get(stream_id).is_some_and(StreamEntry::is_data_ready)
    }
    #[doc = "Returns the highest-priority active writable stream in O(1)."]
    #[inline(always)]
    pub fn next_writable_stream(&self) -> Option<u32> {
        self.queues.next::<QUEUE_WRITABLE>(&self.streams, self.conn_send_window)
    }
    #[doc = "Returns the highest-priority active data-ready writable stream in O(1)."]
    #[inline(always)]
    pub fn next_ready_writable_stream(&self) -> Option<u32> {
        self.queues.next::<QUEUE_READY>(&self.streams, self.conn_send_window)
    }
    #[inline(always)]
    fn keep_alive_probing_enabled(&self) -> bool {
        self.config.keep_alive_interval_us > 0 && (self.config.keep_alive_while_idle || self.active_stream_count() > 0)
    }
    #[doc = "Returns the earliest active sans-IO timer deadline in microseconds (`SETTINGS ACK`, graceful-shutdown fallback, or keep-alive `PING`), if any."]
    #[inline]
    pub fn next_timeout_us(&self) -> Option<u64> {
        let c = self.cold.as_deref()?;
        let ka_probe = if self.keep_alive_probing_enabled() { c.keep_alive_next_probe_us } else { None };
        [c.settings_deadline_us, c.graceful_shutdown_deadline_us, c.keep_alive_ping_deadline_us, ka_probe].into_iter().flatten().min()
    }
    #[doc = "Returns a zero-allocation iterator over all currently active `(stream_id, StreamState)` pairs."]
    #[inline]
    pub fn active_streams(&self) -> ActiveStreams<'_> {
        ActiveStreams { streams: &self.streams, inline_mask: self.streams.inline_mask(), overflow_idx: 0, remaining: self.streams.len() }
    }
    #[doc = "Encodes `DATA` frame(s) into `out` (alias for [`Self::send_data`] matching `marbhttp-h3::H3Connection::encode_data`)."]
    #[inline]
    pub fn encode_data(&mut self, stream_id: u32, data: &[u8], end_stream: bool, out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
        self.send_data(stream_id, data, end_stream, out)
    }
    #[doc = "Encodes trailing `HEADERS` into `out` (alias for [`Self::send_trailers`] matching `marbhttp-h3::H3Connection::encode_trailers`)."]
    #[inline]
    pub fn encode_trailers(&mut self, stream_id: u32, headers: &[(&[u8], &[u8])], out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
        self.send_trailers(stream_id, headers, out)
    }
    #[doc = "Records `last_stream_id` and encodes a `GOAWAY` frame into `out` (alias for [`Self::send_goaway`] matching `marbhttp-h3::H3Connection::encode_goaway`)."]
    #[inline]
    pub fn encode_goaway(&mut self, last_stream_id: u32, error_code: ErrorCode, debug_data: &[u8], out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
        self.send_goaway(last_stream_id, error_code, debug_data, out)
    }
    #[doc = "Encodes an RFC 9218 `PRIORITY_UPDATE` frame into `out` (alias for [`Self::send_priority_update`] matching `marbhttp-h3::H3Connection::encode_priority_update`)."]
    #[inline]
    pub fn encode_priority_update(&mut self, prioritized_element_id: u32, priority_field_value: &[u8], out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
        self.send_priority_update(prioritized_element_id, priority_field_value, out)
    }
    #[doc = "Returns local stream IDs aborted by peer `GOAWAY(last_stream_id)` that have not yet been cleared or taken."]
    #[inline]
    pub fn goaway_aborted_streams(&self) -> &[u32] {
        self.cold.as_deref().map_or(&[], |c| c.goaway_aborted_streams.as_slice())
    }
    #[doc = "Consumes and returns local stream IDs aborted by peer `GOAWAY(last_stream_id)`."]
    #[inline]
    pub fn take_goaway_aborted_streams(&mut self) -> Vec<u32> {
        self.cold.as_deref_mut().map_or_else(Vec::new, |c| core::mem::take(&mut c.goaway_aborted_streams))
    }
    #[doc = "Clears the recorded list of local stream IDs aborted by peer `GOAWAY`."]
    #[inline]
    pub fn clear_goaway_aborted_streams(&mut self) {
        if let Some(c) = self.cold.as_deref_mut() {
            c.goaway_aborted_streams.clear();
        }
    }
    #[doc = "Records peer/transport activity at `now_us`, updating the monotonic clock, refilling the Rapid Reset token bucket, and resetting the idle keep-alive probe deadline when configured."]
    #[inline]
    pub fn record_activity(&mut self, now_us: u64) {
        self.note_now_us(now_us);
        let interval = self.config.keep_alive_interval_us;
        if interval > 0 {
            let c = self.cold_mut();
            if c.keep_alive_ping_deadline_us.is_none() {
                c.keep_alive_next_probe_us = Some(now_us.saturating_add(interval));
            }
        }
    }
    #[doc = "Drives sans-IO `SETTINGS ACK` timeout, Phase-2 graceful-shutdown fallback, and keep-alive `PING` probing/ACK timeout at `now_us`, writing any emitted frames into `out`."]
    pub fn poll_timers(&mut self, now_us: u64, out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
        self.note_now_us(now_us);
        let (mut written, s_to, ka_int, ka_to) = (0usize, self.config.settings_ack_timeout_us, self.config.keep_alive_interval_us, self.config.keep_alive_timeout_us);
        if s_to > 0 {
            if self.pending_settings_acks() > 0 {
                let dl = *self.cold_mut().settings_deadline_us.get_or_insert_with(|| now_us.saturating_add(s_to));
                ensure!(now_us < dl, H2Error::SettingsTimeout);
            } else if let Some(c) = self.cold.as_deref_mut() {
                c.settings_deadline_us = None;
            }
        }
        if let Some(dl) = self.cold.as_deref().and_then(|c| c.graceful_shutdown_deadline_us)
            && now_us >= dl
        {
            written += self.finish_graceful_shutdown(out)?;
        }
        if let Some(dl) = self.cold.as_deref().and_then(|c| c.keep_alive_ping_deadline_us) {
            ensure!(now_us < dl, H2Error::KeepAliveTimeout);
        } else if self.keep_alive_probing_enabled() {
            let probe_at = *self.cold_mut().keep_alive_next_probe_us.get_or_insert_with(|| now_us.saturating_add(ka_int));
            if now_us >= probe_at {
                let seq = {
                    let c = self.cold_mut();
                    c.keep_alive_seq = c.keep_alive_seq.wrapping_add(1);
                    c.keep_alive_seq
                };
                let opaque = (0x4B41_0000_0000_0000u64 | (seq & 0x0000_FFFF_FFFF_FFFF)).to_be_bytes();
                written += self.send_ping(opaque, false, out)?;
                let c = self.cold_mut();
                (c.keep_alive_opaque, c.keep_alive_ping_deadline_us, c.keep_alive_next_probe_us) = (opaque, (ka_to > 0).then(|| now_us.saturating_add(ka_to)), (ka_to == 0).then(|| now_us.saturating_add(ka_int)));
            }
        } else if ka_int > 0
            && let Some(c) = self.cold.as_deref_mut()
        {
            c.keep_alive_next_probe_us = Some(now_us.saturating_add(ka_int));
        }
        Ok(written)
    }
    #[inline(always)]
    const fn is_peer_initiated(&self, sid: u32) -> bool {
        sid > 0 && ((sid & 1) == 1) == matches!(self.config.role, H2Role::Server)
    }
    #[inline(always)]
    const fn is_local_initiated(&self, sid: u32) -> bool {
        sid > 0 && ((sid & 1) == 1) == matches!(self.config.role, H2Role::Client)
    }
    #[inline(always)]
    const fn is_known_closed(&self, sid: u32) -> bool {
        (self.is_peer_initiated(sid) && sid <= self.last_remote_stream_id) || (self.is_local_initiated(sid) && sid <= self.last_local_stream_id)
    }
    #[inline(always)]
    const fn is_goaway_refused(&self, sid: u32) -> bool {
        self.is_peer_initiated(sid) && self.local_goaway_last_stream_id != GOAWAY_NONE && sid >= self.local_goaway_last_stream_id
    }
    #[inline(always)]
    fn is_known_stream(&self, sid: u32) -> bool {
        self.streams.get(sid).is_some() || self.is_known_closed(sid) || self.is_goaway_refused(sid)
    }
    #[cold]
    #[inline(never)]
    fn clear_stream_recv_window_cold(&mut self, sid: u32) {
        if let Some(c) = self.cold.as_deref_mut()
            && !c.stream_recv_windows.is_empty()
        {
            c.stream_recv_windows.remove(sid as u64);
        }
    }
    #[inline(always)]
    fn remove_stream_slot(&mut self, slot: u32) {
        if self.cold.is_some() {
            let sid = self.streams.get_slot(slot).sid;
            self.queues.remove_slot(&mut self.streams, slot);
            self.clear_stream_recv_window_cold(sid);
        } else {
            self.queues.remove_slot(&mut self.streams, slot);
        }
    }
    #[inline(always)]
    fn remove_stream(&mut self, sid: u32) -> bool {
        let removed = self.queues.remove_stream(&mut self.streams, sid);
        if removed && self.cold.is_some() {
            self.clear_stream_recv_window_cold(sid);
        }
        removed
    }
    #[inline]
    fn record_clean_completion(&mut self) {
        if self.rst_stream_count > 0 {
            let c = self.cold_mut();
            c.clean_stream_completions = c.clean_stream_completions.wrapping_add(1);
            if c.clean_stream_completions >= RST_DECAY_CLEAN_STREAMS {
                c.clean_stream_completions = 0;
                self.rst_stream_count -= 1;
            }
        }
    }
    #[inline]
    fn note_now_us(&mut self, now_us: u64) {
        let (s_to, gs_to) = (self.config.settings_ack_timeout_us, self.config.graceful_shutdown_timeout_us);
        let c = self.cold_mut();
        let now = c.last_now_us.map_or(now_us, |p| p.max(now_us));
        c.last_now_us = Some(now);
        if s_to > 0 && !c.pending_local_settings.is_empty() && c.settings_deadline_us.is_none() {
            c.settings_deadline_us = Some(now.saturating_add(s_to));
        }
        if gs_to > 0 && c.graceful_shutdown_ping.is_some() && c.graceful_shutdown_deadline_us.is_none() {
            c.graceful_shutdown_deadline_us = Some(now.saturating_add(gs_to));
        }
        if self.rst_stream_count > 0 {
            self.refill_rst_bucket();
        }
    }
    #[cold]
    #[inline(never)]
    fn refill_rst_bucket(&mut self) {
        let (cap, win) = (self.config.max_rst_stream_per_conn, self.config.rst_stream_window_us);
        if self.rst_stream_count == 0 || cap == 0 || win == 0 {
            return;
        }
        let Some(c) = self.cold.as_deref_mut() else { return };
        let Some(now) = c.last_now_us else { return };
        let Some(last) = c.rst_bucket_last_us else {
            c.rst_bucket_last_us = Some(now);
            return;
        };
        let elapsed = now.saturating_sub(last);
        if elapsed == 0 {
            return;
        }
        let total = (elapsed as u128).saturating_mul(cap as u128).saturating_add(c.rst_refill_rem_us as u128);
        let refilled = total / (win as u128);
        c.rst_bucket_last_us = Some(now);
        if refilled >= self.rst_stream_count as u128 {
            (self.rst_stream_count, c.clean_stream_completions, c.rst_refill_rem_us) = (0, 0, 0);
        } else {
            self.rst_stream_count -= refilled as u32;
            c.rst_refill_rem_us = (total % (win as u128)) as u64;
        }
    }
    #[cold]
    #[inline(never)]
    fn record_rst_event(&mut self) -> Result<(), H2Error> {
        if self.rst_stream_count > 0 {
            self.refill_rst_bucket();
        }
        if self.rst_stream_count == 0
            && let Some(c) = self.cold.as_deref_mut()
        {
            (c.rst_bucket_last_us, c.rst_refill_rem_us) = (c.last_now_us, 0);
        }
        self.rst_stream_count = self.rst_stream_count.saturating_add(1);
        ensure!(self.rst_stream_count <= self.config.max_rst_stream_per_conn, H2Error::RapidResetLimitExceeded);
        Ok(())
    }
    #[inline]
    fn push_pending_local_settings(&mut self, pending: PendingLocalSettings) {
        let s_to = self.config.settings_ack_timeout_us;
        let c = self.cold_mut();
        c.pending_local_settings.push_back(pending);
        if s_to > 0
            && c.settings_deadline_us.is_none()
            && let Some(now) = c.last_now_us
        {
            c.settings_deadline_us = Some(now.saturating_add(s_to));
        }
    }
    #[cold]
    #[inline(never)]
    fn cold_mut(&mut self) -> &mut ColdQueues {
        self.cold.get_or_insert_with(|| Box::new(ColdQueues::default()))
    }
    #[cold]
    #[inline(never)]
    fn record_local_reset(&mut self, sid: u32) {
        self.cold_mut().local_reset_streams.insert(sid, MAX_LOCAL_RESET_STREAMS);
    }
    #[cold]
    #[inline(never)]
    fn record_peer_reset(&mut self, sid: u32) {
        self.cold_mut().peer_reset_streams.insert(sid, MAX_LOCAL_RESET_STREAMS);
    }
    #[inline]
    fn is_locally_reset(&self, sid: u32) -> bool {
        self.cold.as_deref().is_some_and(|c| c.local_reset_streams.contains(sid))
    }
    #[inline]
    fn closed_stream_error(&self, sid: u32) -> Option<H2Error> {
        if self.is_locally_reset(sid) {
            None
        } else if self.cold.as_deref().is_some_and(|c| c.peer_reset_streams.contains(sid)) {
            Some(H2Error::StreamClosed)
        } else {
            Some(H2Error::ConnectionStreamClosed)
        }
    }
    #[inline]
    fn active_stream_mut(&mut self, sid: u32) -> Result<&mut StreamEntry, H2Error> {
        let c = self.is_known_closed(sid);
        self.streams.get_mut(sid).ok_or(if c { H2Error::StreamClosed } else { H2Error::ProtocolError })
    }
    #[inline]
    fn fail_stream<T>(&mut self, sid: u32, res: Result<T, H2Error>) -> Result<T, H2Error> {
        res.inspect_err(|_| {
            self.remove_stream(sid);
        })
    }
    #[inline(always)]
    fn record_control_frame(&mut self) -> Result<(), H2Error> {
        self.control_frame_streak = self.control_frame_streak.saturating_add(1);
        ensure!(self.control_frame_streak <= self.config.max_control_frames, H2Error::ControlFrameLimitExceeded);
        Ok(())
    }

    pub_getters! {
        #[inline] const config(&self) -> &H2Config => &self.config, "Returns the active [`H2Config`]."; #[inline] const role(&self) -> H2Role => self.config.role, "Returns the endpoint [`H2Role`].";
        #[inline] const preface_received(&self) -> bool => self.has_flag(F_PREFACE_RECV), "Returns `true` after the 24-byte client connection preface has been verified."; #[inline] const conn_send_window(&self) -> i64 => self.conn_send_window as i64, "Returns the current connection-level send window.";
        #[inline] const conn_recv_window(&self) -> i64 => self.conn_recv_window as i64, "Returns the current connection-level receive window."; #[inline] const last_data_flow_len(&self) -> u32 => self.last_data_flow_len, "Returns the total flow-controlled byte length (including padding) of the most recent `DATA` frame.";
        #[inline] const last_consumed_frame_len(&self) -> usize => self.last_consumed_frame_len as usize, "Returns the wire byte length of the frame processed by the most recent [`Self::feed_frame`] call."; #[inline] const rst_stream_count(&self) -> u32 => self.rst_stream_count, "Returns the total number of `RST_STREAM` frames and peer-induced stream errors observed.";
        #[inline] const last_stream_error(&self) -> Option<StreamErrorContext> => self.last_stream_error, "Returns the [`StreamErrorContext`] of the most recent stream-level error, if any."; #[inline] pending_settings_acks(&self) -> u32 => self.cold.as_ref().map_or(0, |c| c.pending_local_settings.len() as u32), "Returns the number of unacknowledged local `SETTINGS` frames in flight.";
        #[inline] const local_enable_connect_protocol(&self) -> bool => self.config.enable_connect_protocol, "Returns whether RFC 8441 `SETTINGS_ENABLE_CONNECT_PROTOCOL` is enabled locally."; #[inline] const local_no_rfc7540_priorities(&self) -> bool => match self.opt_bool_flag(F_LOC_NO_PRIO_SET, F_LOC_NO_PRIO_VAL) { Some(v) => v, None => self.config.no_rfc7540_priorities }, "Returns whether RFC 9218 `SETTINGS_NO_RFC7540_PRIORITIES` is enabled locally.";
        #[inline] const last_remote_stream_id(&self) -> u32 => self.last_remote_stream_id, "Returns the highest peer-initiated stream ID processed so far."; #[inline] const last_local_stream_id(&self) -> u32 => self.last_local_stream_id, "Returns the highest locally-initiated stream ID sent so far.";
        #[inline] const header_scratch(&self) -> &HeaderBlockScratch => &self.scratch, "Returns the reusable [`HeaderBlockScratch`] containing the most recently decoded header block."; #[inline] const hpack(&self) -> &HpackDecoder => &self.hpack, "Returns a shared reference to the internal [`HpackDecoder`] (matching `marbhttp-h3::H3Connection::qpack`)."; #[inline] const active_stream_count(&self) -> usize => self.streams.len(), "Returns the number of currently active (non-closed) streams.";
        #[inline] has_active_stream(&self, stream_id: u32) -> bool => self.streams.get(stream_id).is_some(), "Returns `true` if `stream_id` is currently tracked as an active stream (matching `marbhttp-h3::H3Connection::has_active_stream`)."; #[inline] stream_recv_window(&self, stream_id: u32) -> Option<i64> => self.streams.get(stream_id).map(|e| e.recv_window as i64), "Returns the current receive flow-control window of active `stream_id`.";
        #[inline] stream_send_window(&self, stream_id: u32) -> Option<i64> => self.streams.get(stream_id).map(|e| e.send_window as i64), "Returns the current send flow-control window of active `stream_id`."; #[inline] available_send_window(&self, stream_id: u32) -> Option<usize> => self.streams.get(stream_id).map(|e| self.conn_send_window.min(e.send_window).max(0) as usize), "Returns the minimum of connection and stream send windows for active `stream_id`.";
        stream_state(&self, stream_id: u32) -> StreamState => self.streams.get(stream_id).map_or_else(|| if self.is_known_closed(stream_id) { StreamState::Closed } else { StreamState::Idle }, |e| e.state), "Returns the current [`StreamState`] of `stream_id`.";
    }
    h2_getter_aliases! {
        self;
        remote_settings_received / peer_settings_received: bool => self.has_flag(F_REM_SETTINGS_RECV), "Returns `true` after the peer's initial non-ACK `SETTINGS` frame has been processed."; remote_initial_window_size / peer_initial_window_size: u32 => self.remote_initial_window_size, "Returns the peer's advertised `SETTINGS_INITIAL_WINDOW_SIZE`.";
        remote_max_frame_size / peer_max_frame_size: u32 => self.remote_max_frame_size, "Returns the peer's advertised `SETTINGS_MAX_FRAME_SIZE`."; remote_max_header_list_size / peer_max_header_list_size: Option<usize> => match self.remote_max_header_list_size { Some(v) => Some(v as usize), None => None }, "Returns the peer's advertised `SETTINGS_MAX_HEADER_LIST_SIZE`, if any.";
        remote_max_concurrent_streams / peer_max_concurrent_streams: Option<u32> => self.remote_max_concurrent_streams, "Returns the peer's advertised `SETTINGS_MAX_CONCURRENT_STREAMS`, if any."; remote_header_table_size / peer_header_table_size: usize => self.remote_header_table_size as usize, "Returns the effective outbound HPACK dynamic table size (clamped to local cap).";
        peer_enable_connect_protocol / remote_enable_connect_protocol: bool => self.has_flag(F_REM_EXT_CONNECT), "Returns whether the peer advertised RFC 8441 `SETTINGS_ENABLE_CONNECT_PROTOCOL = 1`."; peer_no_rfc7540_priorities / remote_no_rfc7540_priorities: bool => self.has_flag(F_REM_NO_PRIO_SET) && self.has_flag(F_REM_NO_PRIO_VAL), "Returns whether the peer advertised RFC 9218 `SETTINGS_NO_RFC7540_PRIORITIES = 1`.";
        local_goaway_last_stream_id / local_goaway_id: Option<u32> => Self::goaway_opt(self.local_goaway_last_stream_id), "Returns the `last_stream_id` sent in our `GOAWAY` frame, if any."; remote_goaway_last_stream_id / remote_goaway_id / peer_goaway_last_stream_id / peer_goaway_id: Option<u32> => Self::goaway_opt(self.remote_goaway_last_stream_id), "Returns the `last_stream_id` received in a peer `GOAWAY` frame, if any.";
    }

    #[cold]
    #[inline(never)]
    fn record_stream_error(&mut self, stream_id: u32, err: H2Error) -> H2Error {
        self.last_stream_error = Some(StreamErrorContext { stream_id, error_code: err.error_code(), error: err });
        if stream_id != 0 && !matches!(err, H2Error::StreamClosed | H2Error::RefusedStream | H2Error::MaxConcurrentStreamsExceeded) {
            self.record_peer_reset(stream_id);
        }
        self.record_rst_event().err().or_else(|| self.record_control_frame().err()).unwrap_or(err)
    }
    #[inline(always)]
    pub(crate) fn window_epoch(&self) -> u64 {
        self.cold.as_deref().map_or(1, |c| if c.window_epoch == 0 { 1 } else { c.window_epoch })
    }
    #[cold]
    #[inline(never)]
    fn record_window_unblocked(&mut self, sid: u32) {
        let c = self.cold_mut();
        if c.window_epoch <= 1 {
            c.window_epoch = ((next_seed32() as u64) << 32) | 1;
        }
        c.window_epoch = c.window_epoch.wrapping_add(1);
        let ep = c.window_epoch;
        let idx = (c.unblocked_pos & 15) as usize;
        c.unblocked_ring[idx] = (ep, sid);
        c.unblocked_pos = c.unblocked_pos.wrapping_add(1);
    }
    #[inline]
    pub(crate) fn for_each_unblocked_since(&self, since: u64, mut f: impl FnMut(u32)) -> bool {
        let diff = self.window_epoch().wrapping_sub(since);
        if diff == 0 {
            return true;
        } else if diff > 16 {
            return false;
        }
        let Some(c) = self.cold.as_deref() else { return false };
        for &(ep, sid) in &c.unblocked_ring {
            if ep != 0 && ep.wrapping_sub(since).wrapping_sub(1) < diff {
                if sid == 0 {
                    return false;
                }
                f(sid);
            }
        }
        true
    }
    #[inline(always)]
    const fn effective_encoder_header_table_size(&self) -> usize {
        match self.config.encoder_header_table_size {
            Some(v) => v,
            None => self.config.header_table_size,
        }
    }
    #[inline(always)]
    fn ensure_outbound(&mut self) -> &mut OutboundEncoder {
        let (cap, default_cap) = (self.remote_header_table_size as usize, DEFAULT_HEADER_TABLE_SIZE.min(self.effective_encoder_header_table_size()));
        let (pmin, pfin) = self.cold.as_deref_mut().map_or((None, None), |c| (c.outbound_pending_min.take(), c.outbound_pending_final.take()));
        self.outbound.get_or_insert_with(|| {
            let mut hpack = HpackEncoder::new(if pmin.is_some() { default_cap } else { cap });
            if let Some(m) = pmin {
                hpack.queue_size_update(m as usize);
                if let Some(f) = pfin
                    && f != m
                {
                    hpack.queue_size_update(f as usize);
                }
            }
            Box::new(OutboundEncoder { hpack, buf: Vec::new() })
        })
    }
    #[cold]
    #[inline(never)]
    fn encode_and_write_headers_checked(&mut self, stream_id: u32, end_stream: bool, out: &mut (impl ByteSink + ?Sized), headers: OutboundHeaders<'_>) -> Result<usize, H2Error> {
        let (max_f, had_outbound, (saved_min, saved_fin)) = (self.remote_max_frame_size, self.outbound.is_some(), self.cold.as_deref().map_or((None, None), |c| (c.outbound_pending_min, c.outbound_pending_final)));
        let ob = self.ensure_outbound();
        ob.buf.clear();
        match headers {
            OutboundHeaders::Pairs(h) => ob.hpack.encode_into_stateless(h, &mut ob.buf),
            OutboundHeaders::Modes(h) => ob.hpack.encode_headers_with_modes_stateless(h, &mut ob.buf),
        }
        match write_header_frames(stream_id, end_stream, &ob.buf, max_f, out) {
            Ok(w) => {
                ob.hpack.commit_pending_size_updates();
                Ok(w)
            }
            Err(e) => {
                if !had_outbound {
                    self.outbound = None;
                }
                let cold = self.cold.as_deref_mut();
                if let Some(c) = cold {
                    (c.outbound_pending_min, c.outbound_pending_final) = (saved_min, saved_fin);
                }
                Err(e)
            }
        }
    }
    #[inline]
    fn encode_and_write_headers(&mut self, stream_id: u32, end_stream: bool, list_size: usize, out: &mut (impl ByteSink + ?Sized), headers: OutboundHeaders<'_>) -> Result<usize, H2Error> {
        let max_f = self.remote_max_frame_size;
        if let OutboundHeaders::Pairs(h) = headers
            && h.len() <= max_f as usize
            && let Some(ob) = self.outbound.as_ref()
        {
            let start = out.len();
            if let Some(dst) = out.try_claim_slice(FRAME_HEADER_LEN + h.len()) {
                if let Some(n) = ob.hpack.try_encode_warm_indexed(h, &mut dst[FRAME_HEADER_LEN..]) {
                    FrameHeader { length: n as u32, frame_type: FrameType::Headers, flags: 0x04 | u8::from(end_stream), stream_id }.encode((&mut dst[..FRAME_HEADER_LEN]).try_into().unwrap())?;
                    return Ok(FRAME_HEADER_LEN + n);
                }
                out.truncate(start);
            }
        }
        let max_enc = list_size.saturating_add(24);
        let max_wire = max_enc.div_ceil(max_f as usize).max(1).saturating_mul(FRAME_HEADER_LEN).saturating_add(max_enc);
        if sink_has_capacity(out, max_wire) {
            let ob = self.ensure_outbound();
            if let OutboundHeaders::Pairs(h) = headers
                && max_enc <= max_f as usize
            {
                let start = out.len();
                if let Some(dst) = out.try_claim_slice(FRAME_HEADER_LEN + max_enc) {
                    if let Some(payload_len) = ob.hpack.encode_into_slice(h, &mut dst[FRAME_HEADER_LEN..]) {
                        FrameHeader { length: payload_len as u32, frame_type: FrameType::Headers, flags: 0x04 | u8::from(end_stream), stream_id }.encode((&mut dst[..FRAME_HEADER_LEN]).try_into().unwrap())?;
                        out.truncate(start + FRAME_HEADER_LEN + payload_len);
                        return Ok(FRAME_HEADER_LEN + payload_len);
                    }
                    out.truncate(start);
                }
            }
            ob.buf.clear();
            ob.buf.extend_from_slice(&[0u8; FRAME_HEADER_LEN]);
            match headers {
                OutboundHeaders::Pairs(h) => ob.hpack.encode_into(h, &mut ob.buf),
                OutboundHeaders::Modes(h) => ob.hpack.encode_headers_with_modes(h, &mut ob.buf),
            }
            let payload_len = ob.buf.len() - FRAME_HEADER_LEN;
            if payload_len <= max_f as usize {
                FrameHeader { length: payload_len as u32, frame_type: FrameType::Headers, flags: 0x04 | u8::from(end_stream), stream_id }.encode((&mut ob.buf[..FRAME_HEADER_LEN]).try_into().unwrap())?;
                out.try_extend_from_slice(&ob.buf)?;
                return Ok(ob.buf.len());
            }
            return write_header_frames(stream_id, end_stream, &ob.buf[FRAME_HEADER_LEN..], max_f, out);
        }
        self.encode_and_write_headers_checked(stream_id, end_stream, out, headers)
    }
    #[inline(always)]
    fn advance_last_remote_stream_id(&mut self, sid: u32, inclusive: bool) {
        self.last_remote_stream_id = sid;
        if self.cold.is_some() {
            self.prune_pending_priorities(if inclusive { sid } else { sid.saturating_sub(1) });
        }
    }
    #[cold]
    #[inline(never)]
    fn prune_pending_priorities(&mut self, max_sid: u32) {
        let Some(c) = self.cold.as_deref_mut() else { return };
        if c.pending_priorities.is_empty() {
            return;
        }
        let (mut stale, mut n) = ([0u32; MAX_PENDING_PRIORITIES], 0usize);
        c.pending_priorities.for_each_mut(|k, _| {
            if k <= max_sid as u64 && n < stale.len() {
                stale[n] = k as u32;
                n += 1;
            }
        });
        for &sid in &stale[..n] {
            c.pending_priorities.remove(sid as u64);
        }
    }
    #[cold]
    #[inline(never)]
    fn abort_unprocessed_local_streams(&mut self, last_stream_id: u32) {
        let (start, has_in) = (self.cold.as_deref().map_or(0, |c| c.goaway_aborted_streams.len()), self.streams.inline_mask() != 0);
        let check = |this: &mut Self, slot: u32| {
            let sid = this.streams.get_slot(slot).sid;
            if this.is_local_initiated(sid) && sid > last_stream_id {
                this.remove_stream_slot(slot);
                this.cold_mut().goaway_aborted_streams.push(sid);
            }
        };
        if has_in {
            check(self, 0);
        }
        for slot in self.streams.overflow_slot_range().rev() {
            check(self, slot);
        }
        if let Some(c) = self.cold.as_deref_mut()
            && c.goaway_aborted_streams.len() > start + 1
        {
            c.goaway_aborted_streams[start..].sort_unstable();
        }
    }
    #[inline(always)]
    fn insert_stream(&mut self, stream_id: u32, init: StreamInit) -> Result<(), H2Error> {
        let e = StreamEntry::new(stream_id, self.active_initial_window_size, self.remote_initial_window_size, if init.method == RequestMethod::Connect { u64::MAX } else { self.config.max_body }, init)?;
        self.queues.insert_stream(&mut self.streams, stream_id, e);
        Ok(())
    }
    #[inline]
    fn close_stream_side(&mut self, stream_id: u32, expected_other: StreamState, next_state: StreamState) {
        let Some(slot) = self.streams.slot_of(stream_id) else { return };
        let e = self.streams.get_slot_mut(slot);
        if e.state == expected_other {
            self.remove_stream_slot(slot);
            self.record_clean_completion();
        } else {
            e.state = next_state;
            if next_state == StreamState::HalfClosedLocal {
                self.queues.on_half_closed_local_slot(&mut self.streams, slot);
            }
        }
    }
    #[inline]
    fn writable_stream(&self, stream_id: u32, expect_headers_sent: bool) -> Result<&StreamEntry, H2Error> {
        let e = self.streams.get(stream_id).ok_or(if self.is_known_closed(stream_id) { H2Error::StreamClosed } else { H2Error::ProtocolError })?;
        ensure!(matches!(e.state, StreamState::Open | StreamState::HalfClosedRemote), H2Error::StreamClosed);
        ensure!(e.local_headers_sent() == expect_headers_sent, H2Error::ProtocolError);
        Ok(e)
    }
    #[doc = "Accepts a cleartext HTTP/1.1 `Upgrade: h2c` request from raw wire bytes (RFC 7540 §3.2)."]
    #[inline(always)]
    pub fn from_h2c_upgrade(config: H2Config, raw: &[u8]) -> Result<(Self, H2RequestHead, usize), H2Error> {
        let f = match parse_h2c_fast(raw, &config) {
            Ok(f) => f,
            Err(resume) => return Self::from_h2c_upgrade_slow(config, raw, resume),
        };
        let mut conn = Self::new(config);
        let head = populate_h2c_fast(raw, &f, &mut conn.scratch);
        (conn.remote_max_concurrent_streams, conn.remote_initial_window_size, conn.remote_max_frame_size, conn.remote_max_header_list_size, conn.last_remote_stream_id) = (f.mcs, f.iws, f.mfs, f.mhls, 1);
        let (method, prio) = (if f.method == b"HEAD" { RequestMethod::Head } else { RequestMethod::Other }, if let Some(pv) = f.priority_val { StreamPriority::parse_or_default(pv) } else { StreamPriority::DEFAULT });
        conn.streams.insert_first(StreamEntry::new_fast(
            1,
            conn.active_initial_window_size,
            f.iws,
            StreamInit { state: StreamState::HalfClosedRemote, expected: None, out_expected: None, headers_received: true, local_headers_sent: false, method, priority: prio },
        ));
        if f.iws > 0 {
            conn.queues.note_lazy_writable(0, 1, prio.urgency);
        }
        Ok((conn, head, f.consumed))
    }
    #[cold]
    #[inline(never)]
    fn from_h2c_upgrade_slow(config: H2Config, raw: &[u8], resume: H2cResume) -> Result<(Self, H2RequestHead, usize), H2Error> {
        ensure!(config.allow_h2c_upgrade, H2Error::H2cUpgradeDisabled);
        let max_frame_size = config.max_frame_size.clamp(MIN_MAX_FRAME_SIZE, MAX_MAX_FRAME_SIZE);
        let (mut stack, mut heap, mut s_stack, mut s_heap) = ([marbhttp_header_secure::Header::default(); 8], Vec::new(), [0u8; 64], Vec::new());
        let parsed = parse_h2c_upgrade_head(raw, &config, resume, &mut stack, &mut heap)?;
        let settings_bytes = decode_h2c_settings(parsed.settings_raw, max_frame_size, &mut s_stack, &mut s_heap)?;
        let kept = if heap.is_empty() { &stack[..parsed.kept_count] } else { &heap };
        let mut conn = Self::new(config);
        let (head, prio_val) = populate_h2c_scratch_slow(raw, kept, &parsed, &conn.config, &mut conn.scratch)?;
        conn.apply_remote_settings(settings_bytes)?;
        conn.last_remote_stream_id = 1;
        let method = head.request_method(&conn.scratch);
        conn.insert_stream(
            1,
            StreamInit {
                state: StreamState::HalfClosedRemote,
                expected: head.content_length,
                out_expected: None,
                headers_received: true,
                local_headers_sent: false,
                method,
                priority: prio_val.map_or(StreamPriority::DEFAULT, StreamPriority::parse_or_default),
            },
        )?;
        Ok((conn, head, parsed.consumed))
    }
    #[inline]
    fn effective_stream_initial_window_size(&self) -> u32 {
        self.cold.as_deref().and_then(|c| c.pending_local_settings.iter().rev().find_map(|p| p.initial_window_size.map(|(_, _, f)| f))).unwrap_or(self.active_initial_window_size)
    }
    #[doc = "Resizes local `SETTINGS_INITIAL_WINDOW_SIZE` safely within RFC 9113 §6.9.2 bounds, emitting a `SETTINGS` frame when changed."]
    pub fn set_stream_recv_window_target(&mut self, target: u32, out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
        let base = self.effective_stream_initial_window_size();
        let safe = clamp_stream_window_target(target, base, self.active_initial_window_size, &mut self.streams);
        if safe == base {
            Ok(0)
        } else {
            self.send_settings(&[Setting { id: SettingId::InitialWindowSize, value: safe }], out)
        }
    }
    #[doc = "Returns the active receive-window target for `stream_id` (per-stream override if set, otherwise active `SETTINGS_INITIAL_WINDOW_SIZE`), or `None` if not active."]
    #[inline]
    pub fn stream_recv_window_target(&self, stream_id: u32) -> Option<u32> {
        self.streams.get(stream_id)?;
        Some(self.cold.as_deref().and_then(|c| c.stream_recv_windows.get(stream_id as u64).map(|w| w.target)).unwrap_or(self.active_initial_window_size))
    }
    #[doc = "Resizes an individual active stream's receive-window target at runtime (`0..=2^31 - 1`), emitting a stream `WINDOW_UPDATE` on growth or absorbing shrinkage during [`Self::release_capacity`]."]
    pub fn set_stream_recv_window_size(&mut self, stream_id: u32, target: u32, out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
        ensure!(stream_id != 0, H2Error::ProtocolError);
        let (recv_window, can_recv) = {
            let e = self.active_stream_mut(stream_id)?;
            (e.recv_window, matches!(e.state, StreamState::Open | StreamState::HalfClosedLocal))
        };
        let clamped = target.min(MAX_WINDOW_SIZE);
        let active = self.cold.as_deref().and_then(|c| c.stream_recv_windows.get(stream_id as u64).map(|w| w.active)).unwrap_or(self.active_initial_window_size);
        let pending_peak_delta =
            self.cold.as_deref().and_then(|c| c.pending_local_settings.iter().filter_map(|p| p.initial_window_size.map(|(_, hi, _)| (hi as i64) - (self.active_initial_window_size as i64))).max()).unwrap_or(0).max(0);
        let effective_recv = (recv_window as i64) + pending_peak_delta;
        let max_inc = ((MAX_WINDOW_SIZE as i64) - effective_recv).clamp(0, MAX_WINDOW_SIZE as i64) as u32;
        let inc = if can_recv && clamped > active { (clamped - active).min(max_inc) } else { 0 };
        let written = if inc > 0 { encode_frame(&Frame::WindowUpdate { stream_id, increment: inc }, out)? } else { 0 };
        if inc > 0
            && let Some(e) = self.streams.get_mut(stream_id)
        {
            e.recv_window = ((recv_window as i64) + (inc as i64)) as i32;
        }
        self.cold_mut().stream_recv_windows.insert(stream_id as u64, StreamRecvWindow { target: clamped, active: active + inc });
        Ok(written)
    }
    #[inline]
    fn commit_conn_window_update(&mut self, plan: ConnWindowPlan) {
        let cur_active = self.active_conn_recv_window();
        if !self.has_flag(F_CONN_WIN_ANNOUNCED) {
            self.conn_recv_window = ((self.conn_recv_window as i64) + (plan.clamped as i64) - (cur_active as i64)).clamp(0, MAX_WINDOW_SIZE as i64) as i32;
            self.cold_mut().active_conn_recv_window = plan.clamped;
            self.flags |= F_CONN_WIN_ANNOUNCED;
        } else if plan.increment > 0 {
            self.conn_recv_window += plan.increment as i32;
            self.cold_mut().active_conn_recv_window = cur_active + plan.increment;
        }
        self.config.initial_connection_window_size = plan.clamped;
        if self.config.window_update_threshold > 0 {
            self.config.window_update_threshold = (plan.clamped / 2).max(1);
        }
    }
    #[inline]
    fn conn_window_snapshot(&self) -> ConnWindowSnapshot {
        ConnWindowSnapshot { current_target: self.config.initial_connection_window_size, announced: self.has_flag(F_CONN_WIN_ANNOUNCED), active_window: self.active_conn_recv_window(), recv_window: self.conn_recv_window }
    }
    #[doc = "Resizes the connection receive-window target at runtime (`65_535..=2^31 - 1`), emitting a `WINDOW_UPDATE` if increased."]
    pub fn set_conn_recv_window_target(&mut self, target: u32, out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
        let plan = plan_conn_window_update(target, self.conn_window_snapshot());
        let w = if plan.increment > 0 { encode_frame(&Frame::WindowUpdate { stream_id: 0, increment: plan.increment }, out)? } else { 0 };
        self.commit_conn_window_update(plan);
        Ok(w)
    }
    #[doc = "Sends a `PING` probe to start a PING-RTT BDP measurement window at `now_us`."]
    pub fn send_bdp_ping(&mut self, now_us: u64, opaque_data: [u8; 8], out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
        self.note_now_us(now_us);
        let w = self.send_ping(opaque_data, false, out)?;
        self.cold_mut().bdp.start_ping(now_us, opaque_data);
        Ok(w)
    }
    #[doc = "Transactionally processes a matching `PING ACK` at `now_us` for BDP auto-tuning up to `max_window`."]
    pub fn on_bdp_ping_ack(&mut self, opaque_data: [u8; 8], now_us: u64, max_window: u32, out: &mut (impl ByteSink + ?Sized)) -> Result<Option<u32>, H2Error> {
        self.note_now_us(now_us);
        let Some((ping_sent_us, bytes)) = self.cold.as_deref().and_then(|c| c.bdp.match_ack(opaque_data)) else { return Ok(None) };
        let plan = BdpAckPlan::compute(
            bytes,
            max_window,
            self.conn_window_snapshot(),
            self.config.bdp_auto_tune_stream_window.then(|| (self.effective_stream_initial_window_size(), self.active_initial_window_size)),
            &mut self.streams,
        );
        if plan.stream_iws.is_some() {
            ensure!(self.pending_settings_acks() < MAX_PENDING_LOCAL_SETTINGS as u32, H2Error::ControlFrameLimitExceeded);
        }
        plan.write_frames(out)?;
        if let Some(c) = plan.conn {
            self.commit_conn_window_update(c);
        }
        if let Some(st) = plan.stream_iws {
            self.push_pending_local_settings(PendingLocalSettings { initial_window_size: Some((st, st, st)), ..PendingLocalSettings::default() });
        }
        if let Some(cold) = self.cold.as_mut() {
            cold.bdp.complete_ack(ping_sent_us, now_us);
        }
        Ok(plan.effective_target())
    }
    #[doc = "Returns the most recent PING-RTT sample in microseconds recorded by [`Self::on_bdp_ping_ack`]."]
    #[inline]
    pub fn last_rtt_us(&self) -> Option<u64> {
        self.cold.as_deref().and_then(|c| c.bdp.last_rtt_us())
    }
    #[doc = "Replenishes the connection (`stream_id == 0`) or stream receive flow-control window."]
    pub fn replenish_recv_window(&mut self, stream_id: u32, increment: u32) -> Result<(), H2Error> {
        ensure!(increment != 0 && increment <= MAX_WINDOW_SIZE, H2Error::WindowOverflow);
        let cur = if stream_id == 0 { self.conn_recv_window } else { self.active_stream_mut(stream_id)?.recv_window };
        ensure!((cur as i64) + (increment as i64) <= MAX_WINDOW_SIZE as i64, H2Error::WindowOverflow);
        self.apply_recv_window_inc(stream_id, increment);
        Ok(())
    }
    #[doc = "Transactionally releases `consumed` bytes of received `DATA` capacity, emitting coalesced `WINDOW_UPDATE` frames once [`H2Config::window_update_threshold`] is reached."]
    pub fn release_capacity(&mut self, stream_id: u32, consumed: u32, out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
        self.release_capacity_inner(stream_id, consumed, self.config.window_update_threshold, out)
    }
    #[doc = "Flushes all accumulated coalesced receive-window bytes for the connection (and optional `stream_id`) into `out`."]
    pub fn flush_window_updates(&mut self, stream_id: Option<u32>, out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
        self.release_capacity_inner(stream_id.unwrap_or(0), 0, 0, out)
    }
    fn release_capacity_inner(&mut self, stream_id: u32, consumed: u32, threshold: u32, out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
        let active_conn = self.active_conn_recv_window();
        let total_conn = self.pending_conn_release().saturating_add(consumed);
        let absorb = total_conn.min(active_conn.saturating_sub(self.config.initial_connection_window_size));
        let conn_threshold = if threshold == 0 { 0 } else { threshold.min(((active_conn - absorb) / 2).max(1)) };
        let (replenish_conn, emit_conn) = (total_conn - absorb, total_conn > absorb && (conn_threshold == 0 || total_conn - absorb >= conn_threshold));
        let (stream_can_recv, total_stream, stream_win) = if stream_id != 0 {
            self.streams.get(stream_id).map_or((false, 0, 0), |e| {
                let ok = matches!(e.state, StreamState::Open | StreamState::HalfClosedLocal);
                (ok, if ok { e.pending_release.saturating_add(consumed) } else { 0 }, e.recv_window as i64)
            })
        } else {
            (false, 0, 0)
        };
        let (stream_target, stream_active) = if stream_can_recv {
            self.cold.as_deref().and_then(|c| c.stream_recv_windows.get(stream_id as u64).map(|w| (w.target, w.active))).unwrap_or((self.active_initial_window_size, self.active_initial_window_size))
        } else {
            (self.active_initial_window_size, self.active_initial_window_size)
        };
        let stream_absorb = total_stream.min(stream_active.saturating_sub(stream_target));
        let replenish_stream = total_stream - stream_absorb;
        let stream_threshold = if threshold == 0 { 0 } else { threshold.min(((stream_active - stream_absorb) / 2).max(1)) };
        let emit_stream = stream_can_recv && replenish_stream > 0 && (stream_threshold == 0 || replenish_stream >= stream_threshold);
        ensure!(!emit_conn || (replenish_conn <= MAX_WINDOW_SIZE && (self.conn_recv_window as i64) + (replenish_conn as i64) <= MAX_WINDOW_SIZE as i64), H2Error::WindowOverflow);
        ensure!(!emit_stream || (replenish_stream <= MAX_WINDOW_SIZE && stream_win + (replenish_stream as i64) <= MAX_WINDOW_SIZE as i64), H2Error::WindowOverflow);
        let written = write_atomic(out, |out| -> Result<(), H2Error> {
            if emit_conn {
                encode_frame(&Frame::WindowUpdate { stream_id: 0, increment: replenish_conn }, out)?;
            }
            if emit_stream {
                encode_frame(&Frame::WindowUpdate { stream_id, increment: replenish_stream }, out)?;
            }
            Ok(())
        })?;
        if absorb > 0 {
            self.cold_mut().active_conn_recv_window = active_conn - absorb;
        }
        if emit_conn {
            self.conn_recv_window += replenish_conn as i32;
            if let Some(c) = self.cold.as_deref_mut() {
                c.pending_conn_release = 0;
            }
        } else if replenish_conn > 0 || self.cold.is_some() {
            self.cold_mut().pending_conn_release = replenish_conn;
        }
        if stream_absorb > 0
            && let Some(c) = self.cold.as_deref_mut()
            && let Some(w) = c.stream_recv_windows.get_mut(stream_id as u64)
        {
            w.active = w.active.saturating_sub(stream_absorb);
        }
        if stream_can_recv && let Some(e) = self.streams.get_mut(stream_id) {
            if emit_stream {
                (e.recv_window, e.pending_release) = (e.recv_window + replenish_stream as i32, 0);
            } else {
                e.pending_release = replenish_stream;
            }
        }
        Ok(written)
    }
    fn send_request_inner(&mut self, end_stream: bool, method: RequestMethod, content_length: Option<u64>, list_size: usize, out: &mut (impl ByteSink + ?Sized), headers: OutboundHeaders<'_>) -> Result<u32, H2Error> {
        let sid = self.next_local_stream_id;
        ensure!(sid <= STREAM_ID_MASK, H2Error::InvalidStreamId);
        ensure!(self.remote_goaway_last_stream_id == GOAWAY_NONE, H2Error::RefusedStream);
        ensure!(!(end_stream && content_length.is_some_and(|cl| cl != 0)), H2Error::ContentLengthMismatch);
        let max_out = self.remote_max_concurrent_streams.map_or(self.config.max_local_concurrent_streams, |m| m.min(self.config.max_local_concurrent_streams));
        ensure!(self.active_stream_count() < max_out as usize, H2Error::MaxConcurrentStreamsExceeded);
        self.encode_and_write_headers(sid, end_stream, list_size, out, headers)?;
        (self.next_local_stream_id, self.last_local_stream_id) = (sid.saturating_add(2), sid);
        self.insert_stream(
            sid,
            StreamInit {
                state: if end_stream { StreamState::HalfClosedLocal } else { StreamState::Open },
                expected: None,
                out_expected: content_length,
                headers_received: false,
                local_headers_sent: true,
                method,
                priority: StreamPriority::default(),
            },
        )?;
        Ok(sid)
    }
    fn send_response_inner(
        &mut self, stream_id: u32, (status, content_length, list_size): (u16, Option<u64>, usize), end_stream: bool, out: &mut (impl ByteSink + ?Sized), headers: OutboundHeaders<'_>,
    ) -> Result<usize, H2Error> {
        let method = self.writable_stream(stream_id, false)?.request_method();
        let expected = expected_response_body_len(status, content_length, method);
        ensure!(!(end_stream && expected.is_some_and(|cl| cl != 0)), H2Error::ContentLengthMismatch);
        let w = self.encode_and_write_headers(stream_id, end_stream, list_size, out, headers)?;
        if let Some(e) = self.streams.get_mut(stream_id) {
            e.set_local_headers_sent();
            e.set_out_body_expected(expected);
            if status >= 300 && e.request_method() == RequestMethod::Connect {
                e.flags &= !FLAG_METHOD_MASK;
            }
        }
        if end_stream {
            self.close_local(stream_id);
        }
        Ok(w)
    }
    fn send_trailers_inner(&mut self, stream_id: u32, list_size: usize, out: &mut (impl ByteSink + ?Sized), headers: OutboundHeaders<'_>) -> Result<usize, H2Error> {
        let e = self.writable_stream(stream_id, true)?;
        ensure!(e.request_method() != RequestMethod::Connect, H2Error::ProtocolError);
        e.finish_out_body()?;
        let w = self.encode_and_write_headers(stream_id, true, list_size, out, headers)?;
        self.close_local(stream_id);
        Ok(w)
    }
    fn write_data_slice(&mut self, stream_id: u32, slice: &[u8], end_stream: bool, out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
        if let Some(e) = self.streams.get(stream_id) {
            e.check_out_body(slice.len(), end_stream)?;
        }
        let max_f = self.remote_max_frame_size as usize;
        let written = write_atomic(out, |out| -> Result<(), H2Error> {
            if slice.is_empty() {
                encode_frame(&Frame::Data { stream_id, end_stream, data: &[], pad_len: 0 }, out)?;
            } else {
                let mut rem = slice;
                while !rem.is_empty() {
                    let (chunk, next) = rem.split_at(rem.len().min(max_f));
                    encode_frame(&Frame::Data { stream_id, end_stream: end_stream && next.is_empty(), data: chunk, pad_len: 0 }, out)?;
                    rem = next;
                }
            }
            Ok(())
        })?;
        if !slice.is_empty() {
            let len = slice.len() as i32;
            self.conn_send_window -= len;
            if let Some(slot) = self.streams.slot_of(stream_id) {
                let e = self.streams.get_slot_mut(slot);
                e.send_window -= len;
                e.advance_out_body(slice.len());
                let (u, dep, inc) = (e.priority.urgency.min(7) as usize, e.send_window <= 0, e.priority.incremental);
                if !end_stream {
                    if inc && !dep && self.queues.is_lazy_writable() {
                        self.queues.materialize_writable(&mut self.streams);
                    }
                    let e = self.streams.get_slot(slot);
                    let (rw, rr) = (inc && e.links[QUEUE_WRITABLE].next != SLOT_NONE && e.is_linked(QUEUE_WRITABLE), inc && e.links[QUEUE_READY].next != SLOT_NONE && e.is_linked(QUEUE_READY));
                    self.queues.on_data_sent_slot(&mut self.streams, slot, u, dep, rw, rr);
                }
            }
        }
        if end_stream {
            self.close_local(stream_id);
        }
        Ok(written)
    }
    #[doc = "Encodes `DATA` frame(s) respecting peer `max_frame_size` and deducting connection & stream send windows."]
    pub fn send_data(&mut self, stream_id: u32, data: &[u8], end_stream: bool, out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
        let e = self.writable_stream(stream_id, true)?;
        e.check_out_body(data.len(), end_stream)?;
        let send_win = e.send_window as i64;
        ensure!(data.is_empty() || ((data.len() as i64) <= (self.conn_send_window as i64) && (data.len() as i64) <= send_win), H2Error::FlowControlError);
        self.write_data_slice(stream_id, data, end_stream, out)
    }
    #[doc = "Encodes as much of `data` as fits in available send windows, returning `(payload_bytes_sent, wire_bytes_written)`."]
    pub fn send_data_partial(&mut self, stream_id: u32, data: &[u8], end_stream: bool, out: &mut (impl ByteSink + ?Sized)) -> Result<(usize, usize), H2Error> {
        let e = self.writable_stream(stream_id, true)?;
        e.check_out_body(data.len(), end_stream)?;
        let send_win = e.send_window;
        if data.is_empty() {
            return self.write_data_slice(stream_id, &[], end_stream, out).map(|w| (0, w));
        }
        let avail = self.conn_send_window.min(send_win).max(0) as usize;
        if avail == 0 {
            return Ok((0, 0));
        }
        let n = data.len().min(avail);
        Ok((n, self.write_data_slice(stream_id, &data[..n], end_stream && n == data.len(), out)?))
    }
    #[doc = "Encodes a `SETTINGS` frame into `out`, validating parameters and queuing changes to take effect on `SETTINGS ACK`."]
    pub fn send_settings(&mut self, settings: &[Setting], out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
        ensure!(self.pending_settings_acks() < MAX_PENDING_LOCAL_SETTINGS as u32, H2Error::ControlFrameLimitExceeded);
        ensure!(settings.len().checked_mul(6).is_some_and(|l| l <= self.remote_max_frame_size as usize), H2Error::FrameSizeError);
        let (role, mut enable_connect, mut no_prio, mut pending) = (self.config.role, self.config.enable_connect_protocol, self.opt_bool_flag(F_LOC_NO_PRIO_SET, F_LOC_NO_PRIO_VAL), PendingLocalSettings::default());
        let written = encode_settings_with(settings, out, |s| {
            s.validate()?;
            match s.id {
                SettingId::EnablePush => {
                    ensure!(role != H2Role::Server || s.value == 0, H2Error::ProtocolError);
                    pending.enable_push = Some(s.value != 0);
                }
                SettingId::EnableConnectProtocol => update_connect_protocol(&mut enable_connect, s.value)?,
                SettingId::NoRfc7540Priorities => update_immutable_bool_setting(&mut no_prio, s.value)?,
                SettingId::HeaderTableSize => {
                    let v = s.value as usize;
                    pending.header_table_size_min = Some(pending.header_table_size_min.map_or(v, |m| m.min(v)));
                    pending.header_table_size = Some(v);
                }
                SettingId::MaxFrameSize => pending.max_frame_size = Some(s.value),
                SettingId::MaxConcurrentStreams => pending.max_concurrent_streams = Some(s.value),
                SettingId::MaxHeaderListSize => pending.max_header_list_size = Some(s.value as usize),
                SettingId::InitialWindowSize => pending.initial_window_size = Some(pending.initial_window_size.map_or((s.value, s.value, s.value), |(lo, hi, _)| (lo.min(s.value), hi.max(s.value), s.value))),
                _ => {}
            }
            Ok(())
        })?;
        (self.config.enable_connect_protocol, self.config.header_security.allow_extended_connect) = (enable_connect, enable_connect);
        self.set_opt_bool_flag(F_LOC_NO_PRIO_SET, F_LOC_NO_PRIO_VAL, no_prio);
        if let Some(v) = no_prio {
            self.config.no_rfc7540_priorities = v;
        }
        if let Some(sz) = pending.header_table_size
            && sz > self.hpack.protocol_max_table_size()
        {
            self.hpack.set_protocol_max_table_size(sz);
        }
        (self.active_max_frame_size, self.active_max_concurrent_streams, self.active_max_header_list_size) = (
            pending.max_frame_size.map_or(self.active_max_frame_size, |v| self.active_max_frame_size.max(v)),
            pending.max_concurrent_streams.map_or(self.active_max_concurrent_streams, |v| self.active_max_concurrent_streams.max(v)),
            pending.max_header_list_size.map_or(self.active_max_header_list_size, |v| self.active_max_header_list_size.max(v)),
        );
        self.push_pending_local_settings(pending);
        Ok(written)
    }
    #[doc = "Encodes this connection's local [`H2Config`] parameters as `SETTINGS` (plus connection `WINDOW_UPDATE` if `initial_connection_window_size > 65_535`)."]
    pub fn send_local_settings(&mut self, out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
        ensure!(self.pending_settings_acks() < MAX_PENDING_LOCAL_SETTINGS as u32, H2Error::ControlFrameLimitExceeded);
        if self.has_flag(F_LOC_SETTINGS_SENT) {
            let written = encode_settings(&[], out)?;
            self.push_pending_local_settings(PendingLocalSettings::default());
            return Ok(written);
        }
        let (mut settings, mut n) = ([Setting { id: SettingId::HeaderTableSize, value: 0 }; 8], 0usize);
        let mut push = |id, value| {
            settings[n] = Setting { id, value };
            n += 1;
        };
        push(SettingId::HeaderTableSize, self.config.header_table_size.min(u32::MAX as usize) as u32);
        if self.config.role == H2Role::Client {
            push(SettingId::EnablePush, 0);
        }
        for (id, v) in [
            (SettingId::MaxConcurrentStreams, self.config.max_concurrent_streams),
            (SettingId::InitialWindowSize, self.config.initial_window_size),
            (SettingId::MaxFrameSize, self.config.max_frame_size),
            (SettingId::MaxHeaderListSize, self.config.max_header_list_size.min(u32::MAX as usize) as u32),
        ] {
            push(id, v);
        }
        for (cond, id) in [(self.config.enable_connect_protocol, SettingId::EnableConnectProtocol), (self.config.no_rfc7540_priorities, SettingId::NoRfc7540Priorities)] {
            if cond {
                push(id, 1);
            }
        }
        let written = write_atomic(out, |out| -> Result<(), H2Error> {
            encode_settings_unchecked(&settings[..n], out)?;
            let d = self.config.initial_connection_window_size - DEFAULT_INITIAL_WINDOW_SIZE;
            if !self.has_flag(F_CONN_WIN_ANNOUNCED) && d > 0 {
                encode_frame(&Frame::WindowUpdate { stream_id: 0, increment: d }, out)?;
            }
            Ok(())
        })?;
        self.flags |= F_CONN_WIN_ANNOUNCED | F_LOC_SETTINGS_SENT;
        if self.config.no_rfc7540_priorities && !self.has_flag(F_LOC_NO_PRIO_SET) {
            self.flags |= F_LOC_NO_PRIO_SET | F_LOC_NO_PRIO_VAL;
        }
        if self.hpack.protocol_max_table_size() < DEFAULT_HEADER_TABLE_SIZE {
            self.hpack.raise_initial_max_table_size(DEFAULT_HEADER_TABLE_SIZE);
        }
        (self.active_initial_window_size, self.active_max_concurrent_streams, self.active_max_header_list_size) =
            (self.active_initial_window_size.max(DEFAULT_INITIAL_WINDOW_SIZE), self.active_max_concurrent_streams.max(DEFAULT_PRE_ACK_MAX_CONCURRENT_STREAMS), self.active_max_header_list_size.max(65_536));
        let iws = self.config.initial_window_size;
        self.push_pending_local_settings(PendingLocalSettings {
            header_table_size_min: Some(self.config.header_table_size),
            header_table_size: Some(self.config.header_table_size),
            max_frame_size: Some(self.config.max_frame_size),
            max_concurrent_streams: Some(self.config.max_concurrent_streams),
            max_header_list_size: Some(self.config.max_header_list_size),
            initial_window_size: Some((iws, iws, iws)),
            enable_push: (self.config.role == H2Role::Client).then_some(false),
        });
        Ok(written)
    }
    fn max_pending<T: Ord + Default>(&self, f: fn(&PendingLocalSettings) -> Option<T>) -> T {
        self.cold.as_deref().and_then(|c| c.pending_local_settings.iter().filter_map(f).max()).unwrap_or_default()
    }
    fn check_stream_windows(&mut self, d_lo: i64, d_hi: i64, recv: bool) -> Result<(), H2Error> {
        self.streams.try_for_each_mut(|e| {
            let w = if recv { e.recv_window } else { e.send_window } as i64;
            ensure!(w + d_hi <= MAX_WINDOW_SIZE as i64 && w + d_lo >= i32::MIN as i64, H2Error::WindowOverflow);
            Ok(())
        })
    }
    fn apply_acked_local_settings(&mut self) -> Result<(), H2Error> {
        let acked = self.cold.as_deref().and_then(|c| c.pending_local_settings.front().copied()).ok_or(H2Error::ProtocolError)?;
        if let Some((lo, hi, _)) = acked.initial_window_size
            && !self.streams.is_empty()
        {
            self.check_stream_windows((lo as i64) - (self.active_initial_window_size as i64), (hi as i64) - (self.active_initial_window_size as i64), true)?;
        }
        if let Some(c) = self.cold.as_deref_mut() {
            c.pending_local_settings.pop_front();
            c.settings_deadline_us = c.last_now_us.filter(|_| !c.pending_local_settings.is_empty() && self.config.settings_ack_timeout_us > 0).map(|now| now.saturating_add(self.config.settings_ack_timeout_us));
        }
        if let Some(ep) = acked.enable_push {
            self.set_flag(F_LOC_PUSH_DISABLED, !ep);
        }
        if let Some(min_sz) = acked.header_table_size_min {
            self.hpack.set_protocol_max_table_size(min_sz);
        }
        if let Some(sz) = acked.header_table_size {
            self.config.header_table_size = sz;
            self.hpack.set_protocol_max_table_size(sz.max(self.max_pending(|p| p.header_table_size)));
        }
        if let Some(v) = acked.max_frame_size {
            (self.config.max_frame_size, self.active_max_frame_size) = (v, v.max(self.max_pending(|p| p.max_frame_size)));
        }
        if let Some(v) = acked.max_concurrent_streams {
            (self.config.max_concurrent_streams, self.active_max_concurrent_streams) = (v, v.max(self.max_pending(|p| p.max_concurrent_streams)));
        }
        if let Some(v) = acked.max_header_list_size {
            (self.config.max_header_list_size, self.active_max_header_list_size) = (v, v.max(self.max_pending(|p| p.max_header_list_size)));
        }
        if let Some((_, _, iws)) = acked.initial_window_size {
            let d = (iws as i64) - (self.active_initial_window_size as i64);
            (self.config.initial_window_size, self.active_initial_window_size) = (iws, iws);
            let _ = self.streams.try_for_each_mut(|e| {
                e.recv_window = ((e.recv_window as i64) + d) as i32;
                Ok(())
            });
            if let Some(c) = self.cold.as_deref_mut() {
                c.stream_recv_windows.for_each_mut(|_, w| {
                    w.active = ((w.active as i64) + d).clamp(0, MAX_WINDOW_SIZE as i64) as u32;
                });
            }
        }
        Ok(())
    }
    #[cold]
    #[inline(never)]
    fn handle_parse_error_raw(&mut self, raw: RawHeader, err: H2Error) -> H2Error {
        self.last_consumed_frame_len = 0;
        if !err.is_stream_error() {
            return err;
        }
        if self.config.require_preface && !self.has_flag(F_REM_SETTINGS_RECV) {
            return H2Error::ProtocolError;
        } else if self.has_continuation() {
            return H2Error::ContinuationRequired;
        } else if !self.is_known_stream(raw.sid) {
            return H2Error::ProtocolError;
        }
        self.last_consumed_frame_len = (FRAME_HEADER_LEN as u32) + raw.length();
        self.remove_stream(raw.sid);
        self.record_stream_error(raw.sid, err)
    }
    #[cold]
    #[inline(never)]
    fn feed_frame_incomplete(&mut self) -> H2Error {
        self.last_consumed_frame_len = 0;
        if self.config.require_preface && self.config.role == H2Role::Server && !self.has_flag(F_PREFACE_RECV) {
            H2Error::InvalidPreface
        } else {
            H2Error::Incomplete
        }
    }
    #[inline(always)]
    fn finish_frame<'a>(&mut self, sid: u32, consumed: usize, res: Result<H2Event<'a>, H2Error>) -> Result<(H2Event<'a>, usize), H2Error> {
        match res {
            Ok(ev) => Ok((ev, consumed)),
            Err(e) => Err(if e.is_stream_error() { self.record_stream_error(sid, e) } else { e }),
        }
    }
    #[inline(always)]
    fn feed_frame_raw<'a>(&mut self, raw: RawHeader, rest: &'a [u8]) -> Result<(H2Event<'a>, usize), H2Error> {
        if self.last_stream_error.is_some() {
            self.last_stream_error = None;
        }
        if self.has_flag(F_FAST_READY) {
            let (len, ty) = (raw.length() as usize, raw.ty());
            if len <= (self.active_max_frame_size as usize).min(rest.len()) && ty <= 1 && ((raw.sid == 0) as u8 | (raw.flags & (FrameFlags::PADDED | (ty << 5)))) == 0 {
                let (payload, consumed) = (&rest[..len], FRAME_HEADER_LEN + len);
                self.last_consumed_frame_len = consumed as u32;
                let r = if ty == 0 {
                    self.handle_data(raw.sid, (raw.flags & FrameFlags::END_STREAM) != 0, payload, len as i32, 0)
                } else {
                    self.handle_headers(raw.sid, (raw.flags & FrameFlags::END_STREAM) != 0, (raw.flags & FrameFlags::END_HEADERS) != 0, payload)
                };
                return self.finish_frame(raw.sid, consumed, r);
            }
        }
        self.feed_frame_slow_raw(raw, rest)
    }
    #[doc = "Parses and processes a single HTTP/2 frame from `buf`, returning `(H2Event, bytes_consumed)` and recording [`Self::last_consumed_frame_len`]."]
    #[inline(always)]
    pub fn feed_frame<'a>(&mut self, buf: &'a [u8]) -> Result<(H2Event<'a>, usize), H2Error> {
        if let Some((hdr_bytes, rest)) = buf.split_first_chunk::<FRAME_HEADER_LEN>() {
            self.feed_frame_raw(decode_raw_header(hdr_bytes), rest)
        } else {
            if self.last_stream_error.is_some() {
                self.last_stream_error = None;
            }
            Err(self.feed_frame_incomplete())
        }
    }
    #[cold]
    #[inline(never)]
    fn feed_frame_slow_raw<'a>(&mut self, raw: RawHeader, rest: &'a [u8]) -> Result<(H2Event<'a>, usize), H2Error> {
        if self.config.require_preface && self.config.role == H2Role::Server && !self.has_flag(F_PREFACE_RECV) {
            self.last_consumed_frame_len = 0;
            return Err(H2Error::InvalidPreface);
        }
        let (frame, consumed) = match parse_frame_for_conn_raw(raw, rest, self.active_max_frame_size) {
            Ok(v) => v,
            Err(err) => return Err(self.handle_parse_error_raw(raw, err)),
        };
        if self.config.require_preface && !self.has_flag(F_REM_SETTINGS_RECV) && !matches!(frame, Frame::Settings { ack: false, .. }) {
            self.last_consumed_frame_len = 0;
            return Err(H2Error::ProtocolError);
        }
        if let Some(cont) = self.cold.as_deref().and_then(|c| c.continuation.as_deref())
            && !matches!(frame, Frame::Continuation { stream_id, .. } if stream_id == cont.stream_id)
        {
            self.last_consumed_frame_len = 0;
            return Err(H2Error::ContinuationRequired);
        }
        self.last_consumed_frame_len = consumed as u32;
        let mut frame_sid = 0u32;
        let res = match frame {
            Frame::Headers { stream_id, end_stream, end_headers, header_block, .. } => {
                frame_sid = stream_id;
                self.handle_headers(stream_id, end_stream, end_headers, header_block)
            }
            Frame::Data { stream_id, end_stream, data, .. } => {
                frame_sid = stream_id;
                let fl = consumed - FRAME_HEADER_LEN;
                self.handle_data(stream_id, end_stream, data, fl as i32, fl.saturating_sub(data.len()) as u32)
            }
            other => self.handle_control_frame(other, &mut frame_sid),
        };
        self.finish_frame(frame_sid, consumed, res)
    }
    #[doc = "Parses and processes a single HTTP/2 frame from `buf`, returning `Err((error, consumed))` on failure so callers can advance past stream-scoped errors."]
    #[inline]
    pub fn feed_frame_with_consumed<'a>(&mut self, buf: &'a [u8]) -> Result<(H2Event<'a>, usize), (H2Error, usize)> {
        self.feed_frame(buf).map_err(|err| (err, self.last_consumed_frame_len as usize))
    }
    #[cold]
    #[inline(never)]
    fn emit_pending_reply(&mut self, reply: PendingReply, out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
        match reply {
            PendingReply::SettingsAck => encode_frame(&Frame::Settings { ack: true, payload: &[] }, out),
            PendingReply::PingAck(opaque_data) => encode_frame(&Frame::Ping { ack: true, opaque_data }, out),
            PendingReply::RstStream(stream_id, error_code) => encode_frame(&Frame::RstStream { stream_id, error_code }, out),
            PendingReply::GoAway(last_stream_id, error_code) => self.send_goaway(last_stream_id, error_code, &[], out),
            PendingReply::ConnWindowUpdate => self.release_capacity_inner(0, 0, 0, out),
        }
    }
    #[cold]
    #[inline(never)]
    fn flush_pending_reply(&mut self, out: &mut (impl ByteSink + ?Sized)) -> Result<usize, FeedError> {
        let Some(reply) = self.cold.as_deref().and_then(|c| c.pending_reply) else { return Ok(0) };
        let w = self.emit_pending_reply(reply, out).map_err(|error| FeedError { error, consumed: 0, written: 0 })?;
        if let Some(c) = self.cold.as_deref_mut() {
            c.pending_reply = None;
        }
        Ok(w)
    }
    #[cold]
    #[inline(never)]
    fn precheck_reply_capacity_raw(&self, raw: RawHeader, rest: &[u8], out: &mut (impl ByteSink + ?Sized)) -> bool {
        if out.is_unbounded() || self.has_continuation() || (self.config.require_preface && self.config.role == H2Role::Server && !self.has_flag(F_PREFACE_RECV)) {
            return true;
        }
        let length = raw.length();
        if (length as usize) > rest.len() {
            return true;
        }
        let need = match raw.ty() {
            0 if length > 0 && raw.sid != 0 && self.streams.get(raw.sid).is_none() && (self.is_goaway_refused(raw.sid) || self.is_locally_reset(raw.sid)) => 13,
            4 if (raw.flags & FrameFlags::ACK) == 0 => 9,
            6 if (raw.flags & FrameFlags::ACK) == 0 => 17,
            6 if length == 8 && self.cold.as_deref().and_then(|c| c.graceful_shutdown_ping).is_some_and(|p| rest[..8] == p) => 17,
            5 => 13,
            _ => return true,
        };
        sink_has_capacity(out, need)
    }
    #[cold]
    #[inline(never)]
    fn auto_bdp_on_event(&mut self, event: &H2Event<'_>, out: &mut (impl ByteSink + ?Sized)) -> usize {
        let max_win = self.config.bdp_max_window_size;
        if max_win <= self.config.initial_connection_window_size {
            return 0;
        }
        match *event {
            H2Event::Data { data, .. } if !data.is_empty() && !self.cold.as_deref().is_some_and(|c| c.bdp.is_in_flight()) => {
                let (now, seq) = {
                    let c = self.cold_mut();
                    c.bdp_ping_seq = c.bdp_ping_seq.wrapping_add(1);
                    (c.last_now_us.unwrap_or(0), c.bdp_ping_seq)
                };
                self.send_bdp_ping(now, (0x4244_5000_0000_0000u64 | (seq & 0x0000_FFFF_FFFF_FFFF)).to_be_bytes(), out).unwrap_or(0)
            }
            H2Event::Ping { ack: true, opaque_data } if self.cold.as_deref().and_then(|c| c.bdp.match_ack(opaque_data)).is_some() => {
                let (now, before) = (self.cold.as_deref().and_then(|c| c.last_now_us).unwrap_or(0), out.len());
                if self.on_bdp_ping_ack(opaque_data, now, max_win, out).is_ok() {
                    out.len().saturating_sub(before)
                } else {
                    0
                }
            }
            _ => 0,
        }
    }
    #[doc = "Drains any queued automatic control reply (`GOAWAY`, `RST_STREAM`, `SETTINGS ACK`, `PING ACK`, or `WINDOW_UPDATE`) into `out`."]
    #[inline]
    pub fn drain_pending_into(&mut self, out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
        if self.cold.as_deref().is_some_and(|c| c.pending_reply.is_some()) {
            self.flush_pending_reply(out).map_err(|fe| fe.error)
        } else {
            Ok(0)
        }
    }
    #[cold]
    #[inline(never)]
    fn finish_feed_into_err(&mut self, error: H2Error, consumed: usize, prev_written: usize, out: &mut (impl ByteSink + ?Sized)) -> FeedError {
        let reply = if error.is_stream_error() {
            self.take_last_stream_error().map(|c| PendingReply::RstStream(c.stream_id, c.error_code))
        } else if error.is_connection_error() && (self.local_goaway_last_stream_id == GOAWAY_NONE || self.last_remote_stream_id < self.local_goaway_last_stream_id) {
            Some(PendingReply::GoAway(self.last_remote_stream_id, error.error_code()))
        } else {
            None
        };
        if let Some(r) = reply {
            match self.emit_pending_reply(r, out) {
                Ok(w) => return FeedError { error, consumed, written: prev_written + w },
                Err(e) => {
                    if e == H2Error::BufferTooSmall {
                        self.cold_mut().pending_reply = Some(r);
                    }
                }
            }
        }
        FeedError { error, consumed, written: prev_written }
    }
    #[doc = "Transactionally processes a single HTTP/2 frame from `buf` and emits mandatory RFC 9113 replies (`SETTINGS ACK`, `PING ACK`, `RST_STREAM`, `GOAWAY`, ignored `DATA` connection `WINDOW_UPDATE`, and optional automatic BDP probes/updates) atomically into `out`."]
    #[inline]
    pub fn feed_frame_into<'a>(&mut self, buf: &'a [u8], out: &mut (impl ByteSink + ?Sized)) -> Result<FeedOutcome<'a>, FeedError> {
        let prev_w = if self.cold.as_deref().is_some_and(|c| c.pending_reply.is_some()) { self.flush_pending_reply(out)? } else { 0 };
        let res = if let Some((hdr_bytes, rest)) = buf.split_first_chunk::<FRAME_HEADER_LEN>() {
            let raw = decode_raw_header(hdr_bytes);
            if !out.is_unbounded() && !self.precheck_reply_capacity_raw(raw, rest, out) {
                return Err(FeedError { error: H2Error::BufferTooSmall, consumed: 0, written: prev_w });
            }
            self.feed_frame_raw(raw, rest).map_err(|err| (err, self.last_consumed_frame_len as usize))
        } else {
            if self.last_stream_error.is_some() {
                self.last_stream_error = None;
            }
            Err((self.feed_frame_incomplete(), 0))
        };
        match res {
            Ok((event, consumed)) => {
                let reply = match event {
                    H2Event::Settings { ack: false } => Some(PendingReply::SettingsAck),
                    H2Event::Ping { ack: false, opaque_data } => Some(PendingReply::PingAck(opaque_data)),
                    H2Event::Ping { ack: true, opaque_data } if self.cold.as_deref().and_then(|c| c.graceful_shutdown_ping) == Some(opaque_data) => {
                        Some(PendingReply::GoAway(self.last_remote_stream_id, ErrorCode::NoError))
                    }
                    H2Event::PushPromiseCancelled { promised_stream_id, .. } => Some(PendingReply::RstStream(promised_stream_id, ErrorCode::Cancel)),
                    H2Event::Ignored { frame_type: FrameType::Data, .. } if self.pending_conn_release() > 0 => Some(PendingReply::ConnWindowUpdate),
                    _ => None,
                };
                let mut written = prev_w;
                if let Some(r) = reply {
                    match self.emit_pending_reply(r, out) {
                        Ok(w) => written += w,
                        Err(error) => {
                            if error == H2Error::BufferTooSmall {
                                self.cold_mut().pending_reply = Some(r);
                            }
                            return Err(FeedError { error, consumed, written });
                        }
                    }
                }
                if self.config.bdp_max_window_size > self.config.initial_connection_window_size {
                    written += self.auto_bdp_on_event(&event, out);
                }
                Ok(FeedOutcome { event, consumed, written })
            }
            Err((err, consumed)) => Err(self.finish_feed_into_err(err, consumed, prev_w, out)),
        }
    }
    #[cold]
    #[inline(never)]
    fn handle_control_frame<'a>(&mut self, frame: Frame<'a>, frame_sid: &mut u32) -> Result<H2Event<'a>, H2Error> {
        match frame {
            Frame::Settings { ack, payload } => {
                if ack {
                    self.apply_acked_local_settings()?;
                } else {
                    ensure!(self.control_frame_streak < self.config.max_control_frames, H2Error::ControlFrameLimitExceeded);
                    self.apply_remote_settings(payload)?;
                    self.control_frame_streak = self.control_frame_streak.saturating_add(1);
                    self.flags |= F_REM_SETTINGS_RECV;
                    self.sync_fast_ready();
                }
                Ok(H2Event::Settings { ack })
            }
            Frame::Ping { ack, opaque_data } => {
                self.record_control_frame()?;
                if ack
                    && let Some(c) = self.cold.as_deref_mut()
                    && c.keep_alive_ping_deadline_us.is_some()
                    && c.keep_alive_opaque == opaque_data
                {
                    c.keep_alive_ping_deadline_us = None;
                    if self.config.keep_alive_interval_us > 0 {
                        c.keep_alive_next_probe_us = c.last_now_us.map(|now| now.saturating_add(self.config.keep_alive_interval_us));
                    }
                }
                Ok(H2Event::Ping { ack, opaque_data })
            }
            Frame::GoAway { last_stream_id, error_code, debug_data } => {
                self.record_control_frame()?;
                ensure!(self.remote_goaway_last_stream_id == GOAWAY_NONE || last_stream_id < self.remote_goaway_last_stream_id, H2Error::ProtocolError);
                self.remote_goaway_last_stream_id = last_stream_id + 1;
                self.abort_unprocessed_local_streams(last_stream_id);
                Ok(H2Event::GoAway { last_stream_id, error_code, debug_data })
            }
            Frame::Priority { stream_id, priority } => self.record_control_frame().map(|()| H2Event::Priority { stream_id, priority }),
            Frame::PriorityUpdate { push, prioritized_element_id, priority_field_value } => {
                ensure!(self.config.role == H2Role::Server, H2Error::ProtocolError);
                self.record_control_frame()?;
                if !push
                    && let Some(prio) = StreamPriority::try_parse(priority_field_value)
                    && !self.set_stream_priority(prioritized_element_id, prio)
                    && !self.is_known_closed(prioritized_element_id)
                {
                    let m = &mut self.cold_mut().pending_priorities;
                    if m.get(prioritized_element_id as u64).is_some() || m.len() < MAX_PENDING_PRIORITIES {
                        m.insert(prioritized_element_id as u64, prio);
                    }
                }
                Ok(H2Event::PriorityUpdate { push, prioritized_element_id, priority_field_value })
            }
            Frame::WindowUpdate { stream_id, increment } => {
                *frame_sid = stream_id;
                self.record_control_frame()?;
                self.apply_window_update(stream_id, increment).map(|()| H2Event::WindowUpdate { stream_id, increment })
            }
            Frame::RstStream { stream_id, error_code } => {
                *frame_sid = stream_id;
                self.handle_rst_stream(stream_id).map(|()| H2Event::RstStream { stream_id, error_code })
            }
            Frame::Continuation { stream_id, end_headers, header_block } => {
                *frame_sid = stream_id;
                self.handle_continuation(stream_id, end_headers, header_block)
            }
            Frame::PushPromise { stream_id, end_headers, promised_stream_id, header_block, .. } => {
                *frame_sid = stream_id;
                self.handle_push_promise(stream_id, end_headers, promised_stream_id, header_block)
            }
            Frame::AltSvc { stream_id, origin, field_value } => {
                self.record_control_frame()?;
                if self.config.role == H2Role::Server || (stream_id == 0) == origin.is_empty() {
                    Ok(H2Event::Ignored { frame_type: FrameType::AltSvc, stream_id })
                } else {
                    Ok(H2Event::AltSvc { stream_id, origin, field_value })
                }
            }
            Frame::Origin { payload } => {
                self.record_control_frame()?;
                if self.config.role == H2Role::Server {
                    Ok(H2Event::Ignored { frame_type: FrameType::Origin, stream_id: 0 })
                } else {
                    Ok(H2Event::Origin { payload })
                }
            }
            Frame::Unknown { header, .. } => self.record_control_frame().map(|()| H2Event::Ignored { frame_type: header.frame_type, stream_id: header.stream_id }),
            Frame::Headers { .. } | Frame::Data { .. } => unreachable!(),
        }
    }
    #[cold]
    #[inline(never)]
    fn apply_remote_settings(&mut self, payload: &[u8]) -> Result<(), H2Error> {
        ensure!(payload.len() <= MAX_SETTINGS_PARAMS * 6, H2Error::ControlFrameLimitExceeded);
        let (orig_iws, mut seen_iws, mut min_delta, mut max_delta, mut final_delta) = (self.remote_initial_window_size as i64, false, 0i64, 0i64, 0i64);
        let (mut peer_hts, mut hts_min, mut hts_final, mut hts_shrunk) =
            (self.cold.as_deref().and_then(|c| c.peer_header_table_size).map_or(DEFAULT_HEADER_TABLE_SIZE, |v| v as usize), None::<usize>, None::<usize>, false);
        let (mut rem_mcs, mut rem_iws, mut rem_mfs, mut rem_mhls, mut rem_ecp, mut rem_nrp) = (
            self.remote_max_concurrent_streams,
            self.remote_initial_window_size,
            self.remote_max_frame_size,
            self.remote_max_header_list_size,
            self.has_flag(F_REM_EXT_CONNECT),
            self.opt_bool_flag(F_REM_NO_PRIO_SET, F_REM_NO_PRIO_VAL),
        );
        for c in payload.as_chunks::<6>().0 {
            let s = Setting { id: SettingId::from_u16(u16::from_be_bytes([c[0], c[1]])), value: u32::from_be_bytes([c[2], c[3], c[4], c[5]]) };
            if let Err(e) = s.validate() {
                self.last_consumed_frame_len = 0;
                return Err(e);
            }
            match s.id {
                SettingId::HeaderTableSize => {
                    let (peer_sz, capped) = (s.value as usize, (s.value as usize).min(self.effective_encoder_header_table_size()));
                    hts_shrunk |= peer_sz < peer_hts;
                    peer_hts = peer_sz;
                    hts_min = Some(hts_min.map_or(capped, |m| m.min(capped)));
                    hts_final = Some(capped);
                }
                SettingId::EnablePush => ensure!(self.config.role != H2Role::Client || s.value == 0, H2Error::ProtocolError),
                SettingId::MaxConcurrentStreams => rem_mcs = Some(s.value),
                SettingId::MaxFrameSize => rem_mfs = s.value,
                SettingId::MaxHeaderListSize => rem_mhls = Some(s.value),
                SettingId::InitialWindowSize => {
                    rem_iws = s.value;
                    let d = (s.value as i64) - orig_iws;
                    if !seen_iws {
                        (seen_iws, min_delta, max_delta) = (true, d, d);
                    } else {
                        (min_delta, max_delta) = (min_delta.min(d), max_delta.max(d));
                    }
                    final_delta = d;
                }
                SettingId::EnableConnectProtocol => update_connect_protocol(&mut rem_ecp, s.value)?,
                SettingId::NoRfc7540Priorities => update_immutable_bool_setting(&mut rem_nrp, s.value)?,
                _ => {}
            }
        }
        if seen_iws && !self.streams.is_empty() {
            self.check_stream_windows(min_delta, max_delta, false)?;
        }
        (self.remote_max_concurrent_streams, self.remote_initial_window_size, self.remote_max_frame_size, self.remote_max_header_list_size) = (rem_mcs, rem_iws, rem_mfs, rem_mhls);
        self.set_opt_bool_flag(F_REM_NO_PRIO_SET, F_REM_NO_PRIO_VAL, rem_nrp);
        self.set_flag(F_REM_EXT_CONNECT, rem_ecp);
        if let (Some(min_c), Some(fin_c)) = (hts_min, hts_final) {
            self.cold_mut().peer_header_table_size = Some(peer_hts.min(u32::MAX as usize) as u32);
            let cur_hts = self.remote_header_table_size as usize;
            let (min_u32, fin_u32) = (min_c.min(u32::MAX as usize) as u32, fin_c.min(u32::MAX as usize) as u32);
            if let Some(ob) = self.outbound.as_mut() {
                if hts_shrunk || min_c < cur_hts {
                    ob.hpack.queue_size_update(min_c);
                    if fin_c != min_c {
                        ob.hpack.queue_size_update(fin_c);
                    }
                } else if fin_c != cur_hts {
                    ob.hpack.set_max_table_size(fin_c);
                }
            } else if hts_shrunk || min_c != cur_hts || fin_c != cur_hts || self.cold.as_deref().is_some_and(|c| c.outbound_pending_min.is_some()) {
                let c = self.cold_mut();
                (c.outbound_pending_min, c.outbound_pending_final) = (Some(c.outbound_pending_min.map_or(min_u32, |m| m.min(min_u32))), Some(fin_u32));
            }
            self.remote_header_table_size = fin_u32;
        }
        if seen_iws && !self.streams.is_empty() {
            let _ = self.streams.try_for_each_mut(|e| {
                e.send_window = ((e.send_window as i64) + final_delta) as i32;
                Ok(())
            });
            if final_delta != 0 {
                self.queues.rebuild_all(&mut self.streams);
                if final_delta > 0 {
                    self.record_window_unblocked(0);
                }
            }
        }
        Ok(())
    }
    fn apply_window_update(&mut self, stream_id: u32, increment: u32) -> Result<(), H2Error> {
        if stream_id == 0 {
            return add_window_i32(&mut self.conn_send_window, increment as i64);
        }
        let closed = self.is_known_closed(stream_id) || self.is_goaway_refused(stream_id);
        if let Some(slot) = self.streams.slot_of(stream_id) {
            let entry = self.streams.get_slot_mut(slot);
            let (was_blocked, u, ready, next) = (entry.send_window <= 0, entry.priority.urgency.min(7) as usize, entry.is_data_ready(), (entry.send_window as i64) + (increment as i64));
            if next > MAX_WINDOW_SIZE as i64 {
                self.remove_stream_slot(slot);
                return Err(H2Error::StreamFlowControlError);
            }
            entry.send_window = next as i32;
            if was_blocked && entry.send_window > 0 && matches!(entry.state, StreamState::Open | StreamState::HalfClosedRemote) {
                self.queues.on_window_opened_slot(&mut self.streams, slot, u, ready);
                self.record_window_unblocked(stream_id);
            }
            Ok(())
        } else if closed {
            Ok(())
        } else {
            Err(H2Error::ProtocolError)
        }
    }
    fn finish_or_buffer_headers<'a>(&mut self, stream_id: u32, end_stream: bool, end_headers: bool, kind: HeaderBlockKind, header_block: &[u8]) -> Result<H2Event<'a>, H2Error> {
        if end_headers {
            return self.finalize_header_block(stream_id, end_stream, kind, header_block);
        }
        ensure!(header_block.len() <= self.active_max_header_list_size, H2Error::HeaderListTooLarge);
        self.cold_mut().continuation = Some(Box::new(ContinuationState { stream_id, end_stream, kind, frames_seen: 0, header_block: header_block.to_vec() }));
        self.flags &= !F_FAST_READY;
        Ok(H2Event::ContinuationPending { stream_id })
    }
    fn handle_push_promise<'a>(&mut self, stream_id: u32, end_headers: bool, promised_stream_id: u32, header_block: &[u8]) -> Result<H2Event<'a>, H2Error> {
        ensure!(self.config.role == H2Role::Client && !self.has_flag(F_LOC_PUSH_DISABLED), H2Error::ProtocolError);
        let assoc_ok = self.is_local_initiated(stream_id) && (self.streams.get(stream_id).is_some_and(|e| matches!(e.state, StreamState::Open | StreamState::HalfClosedLocal)) || self.is_locally_reset(stream_id));
        ensure!(assoc_ok && promised_stream_id > self.last_remote_stream_id, H2Error::ProtocolError);
        self.advance_last_remote_stream_id(promised_stream_id, true);
        self.finish_or_buffer_headers(stream_id, false, end_headers, HeaderBlockKind::PushPromise { promised_stream_id }, header_block)
    }
    fn handle_rst_stream(&mut self, stream_id: u32) -> Result<(), H2Error> {
        ensure!(self.remove_stream(stream_id) || self.is_known_closed(stream_id) || self.is_goaway_refused(stream_id), H2Error::ProtocolError);
        self.record_peer_reset(stream_id);
        self.record_rst_event()?;
        self.record_control_frame()
    }
    #[cold]
    #[inline(never)]
    fn resolve_request_priority(&mut self, stream_id: u32) -> StreamPriority {
        self.cold
            .as_mut()
            .and_then(|c| c.pending_priorities.remove(stream_id as u64))
            .unwrap_or_else(|| self.scratch.priority_value().map_or(StreamPriority::DEFAULT, |v| StreamPriority::parse_or_default(v.as_slice(self.scratch.buffer()))))
    }
    #[inline(always)]
    fn finish_request_headers<'a>(&mut self, stream_id: u32, end_stream: bool) -> Result<H2Event<'a>, H2Error> {
        let (head, method) = if let Some(h) = self.scratch.try_fast_request(&self.config.header_security) {
            (h.into(), RequestMethod::Other)
        } else {
            let h = validate_req_cold(&self.scratch, &self.config.header_security)?;
            (h, h.request_method(&self.scratch))
        };
        if let Some(cl) = head.content_length {
            ensure!(cl <= self.config.max_body, H2Error::BodyTooLarge);
            if end_stream {
                ensure!(cl == 0, H2Error::ContentLengthMismatch);
            }
        }
        let prio = if self.cold.is_none() && self.scratch.priority_value().is_none() { StreamPriority::DEFAULT } else { self.resolve_request_priority(stream_id) };
        let entry = StreamEntry::new_fast(
            stream_id,
            self.active_initial_window_size,
            self.remote_initial_window_size,
            StreamInit {
                state: if end_stream { StreamState::HalfClosedRemote } else { StreamState::Open },
                expected: head.content_length,
                out_expected: None,
                headers_received: true,
                local_headers_sent: false,
                method,
                priority: prio,
            },
        );
        self.queues.insert_stream(&mut self.streams, stream_id, entry);
        if self.control_frame_streak > 0 {
            self.control_frame_streak = self.control_frame_streak.saturating_sub(2);
        }
        Ok(H2Event::RequestHeaders { stream_id, head, end_stream })
    }
    #[inline(always)]
    fn handle_headers<'a>(&mut self, stream_id: u32, end_stream: bool, end_headers: bool, header_block: &[u8]) -> Result<H2Event<'a>, H2Error> {
        if self.has_flag(F_SERVER)
            && end_headers
            && (stream_id & 1) == 1
            && stream_id > self.last_remote_stream_id
            && self.local_goaway_last_stream_id == GOAWAY_NONE
            && self.active_stream_count() < self.active_max_concurrent_streams as usize
        {
            self.advance_last_remote_stream_id(stream_id, false);
            self.hpack.decode_for_conn(header_block, &mut self.scratch, self.active_max_header_list_size)?;
            return self.finish_request_headers(stream_id, end_stream);
        }
        self.handle_headers_slow(stream_id, end_stream, end_headers, header_block)
    }
    #[cold]
    #[inline(never)]
    fn handle_headers_slow<'a>(&mut self, stream_id: u32, end_stream: bool, end_headers: bool, header_block: &[u8]) -> Result<H2Event<'a>, H2Error> {
        let kind = match self.config.role {
            H2Role::Server => {
                if (stream_id & 1) == 1 && stream_id > self.last_remote_stream_id {
                    if self.local_goaway_last_stream_id != GOAWAY_NONE && stream_id >= self.local_goaway_last_stream_id {
                        if self.is_locally_reset(stream_id) {
                            HeaderBlockKind::Ignored
                        } else {
                            HeaderBlockKind::Refused(H2Error::RefusedStream)
                        }
                    } else if self.active_stream_count() >= self.active_max_concurrent_streams as usize {
                        HeaderBlockKind::Refused(H2Error::MaxConcurrentStreamsExceeded)
                    } else {
                        self.advance_last_remote_stream_id(stream_id, false);
                        HeaderBlockKind::Request
                    }
                } else if let Some(entry) = self.streams.get(stream_id) {
                    if entry.state == StreamState::HalfClosedRemote {
                        HeaderBlockKind::Refused(H2Error::StreamClosed)
                    } else {
                        ensure!(end_stream && entry.request_method() != RequestMethod::Connect, H2Error::ProtocolError);
                        HeaderBlockKind::Trailers
                    }
                } else if !self.is_peer_initiated(stream_id) {
                    return Err(H2Error::InvalidStreamId);
                } else {
                    self.closed_stream_error(stream_id).map_or(HeaderBlockKind::Ignored, HeaderBlockKind::Refused)
                }
            }
            H2Role::Client => {
                if let Some(entry) = self.streams.get(stream_id) {
                    if entry.state == StreamState::HalfClosedRemote {
                        HeaderBlockKind::Refused(H2Error::StreamClosed)
                    } else if !entry.headers_received() {
                        HeaderBlockKind::Response
                    } else {
                        ensure!(end_stream && entry.request_method() != RequestMethod::Connect, H2Error::ProtocolError);
                        HeaderBlockKind::Trailers
                    }
                } else if self.is_known_closed(stream_id) {
                    self.closed_stream_error(stream_id).map_or(HeaderBlockKind::Ignored, HeaderBlockKind::Refused)
                } else {
                    return Err(H2Error::InvalidStreamId);
                }
            }
        };
        self.finish_or_buffer_headers(stream_id, end_stream, end_headers, kind, header_block)
    }
    fn handle_continuation<'a>(&mut self, stream_id: u32, end_headers: bool, header_block: &[u8]) -> Result<H2Event<'a>, H2Error> {
        let cont = self.cold.as_deref_mut().and_then(|c| c.continuation.as_mut()).ok_or(H2Error::UnexpectedContinuation)?;
        ensure!(cont.stream_id == stream_id, H2Error::ContinuationRequired);
        cont.frames_seen += 1;
        let (kind, frames_seen, new_len) = (cont.kind, cont.frames_seen, cont.header_block.len().saturating_add(header_block.len()));
        let abort_err = if frames_seen > self.config.max_continuation_frames {
            Some(H2Error::ContinuationLimitExceeded)
        } else if new_len > self.active_max_header_list_size {
            Some(H2Error::HeaderListTooLarge)
        } else {
            self.record_control_frame().err()
        };
        if let Some(err) = abort_err {
            if let Some(c) = self.cold.as_deref_mut() {
                c.continuation = None;
            }
            self.sync_fast_ready();
            if matches!(kind, HeaderBlockKind::Response | HeaderBlockKind::Trailers) {
                self.remove_stream(stream_id);
            }
            return Err(err);
        }
        let cont = self.cold.as_deref_mut().and_then(|c| c.continuation.as_mut()).ok_or(H2Error::UnexpectedContinuation)?;
        cont.header_block.extend_from_slice(header_block);
        if !end_headers {
            return Ok(H2Event::ContinuationPending { stream_id });
        }
        let c = self.cold.as_deref_mut().and_then(|c| c.continuation.take()).ok_or(H2Error::UnexpectedContinuation)?;
        self.sync_fast_ready();
        self.finalize_header_block(c.stream_id, c.end_stream, c.kind, &c.header_block)
    }
    fn finalize_header_block<'a>(&mut self, stream_id: u32, end_stream: bool, kind: HeaderBlockKind, header_block: &[u8]) -> Result<H2Event<'a>, H2Error> {
        if let Err(e) = self.hpack.decode_into(header_block, &mut self.scratch, self.active_max_header_list_size) {
            if matches!(kind, HeaderBlockKind::Response | HeaderBlockKind::Trailers) {
                self.remove_stream(stream_id);
            }
            return Err(e);
        }
        match kind {
            HeaderBlockKind::Ignored => {
                self.record_control_frame()?;
                Ok(H2Event::Ignored { frame_type: FrameType::Headers, stream_id })
            }
            HeaderBlockKind::PushPromise { promised_stream_id } => {
                self.record_control_frame()?;
                self.record_local_reset(promised_stream_id);
                Ok(H2Event::PushPromiseCancelled { stream_id, promised_stream_id })
            }
            HeaderBlockKind::Refused(err) => {
                if err == H2Error::MaxConcurrentStreamsExceeded && stream_id > self.last_remote_stream_id {
                    self.advance_last_remote_stream_id(stream_id, true);
                } else if err == H2Error::StreamClosed {
                    self.remove_stream(stream_id);
                }
                Err(err)
            }
            HeaderBlockKind::Trailers => {
                let res = validate_h2_trailers(&self.scratch, &self.config.header_security).and_then(|()| self.streams.get(stream_id).map_or(Ok(()), StreamEntry::finish_body));
                self.fail_stream(stream_id, res)?;
                self.close_stream_side(stream_id, StreamState::HalfClosedLocal, StreamState::HalfClosedRemote);
                Ok(H2Event::Trailers { stream_id })
            }
            HeaderBlockKind::Request => self.finish_request_headers(stream_id, end_stream),
            HeaderBlockKind::Response => self.finalize_response_block(stream_id, end_stream),
        }
    }
    #[inline(never)]
    fn finalize_response_block<'a>(&mut self, stream_id: u32, end_stream: bool) -> Result<H2Event<'a>, H2Error> {
        let head = self.fail_stream(stream_id, validate_h2_response(&self.scratch, &self.config.header_security))?;
        if head.status < 200 {
            self.fail_stream(stream_id, if end_stream { Err(H2Error::StreamProtocolError) } else { Ok(()) })?;
            let max_info = self.config.max_informational_responses;
            if let Some(e) = self.streams.get_mut(stream_id) {
                e.informational_count = e.informational_count.saturating_add(1);
                if (e.informational_count as u32) > max_info {
                    self.remove_stream(stream_id);
                    return Err(H2Error::ControlFrameLimitExceeded);
                }
            }
            self.record_control_frame()?;
            return Ok(H2Event::InformationalResponse { stream_id, head });
        }
        if let Some(slot) = self.streams.slot_of(stream_id) {
            let e = self.streams.get_slot_mut(slot);
            let tunnel = e.request_method() == RequestMethod::Connect
                && if head.status < 300 {
                    true
                } else {
                    e.flags &= !FLAG_METHOD_MASK;
                    false
                };
            if tunnel && head.content_length.is_some() {
                self.remove_stream_slot(slot);
                return Err(H2Error::HeaderSecurity(SecureError::UnexpectedBody));
            }
            let expected = expected_response_body_len(head.status, head.content_length, e.request_method());
            if let Err(err) = e.set_body_expected(expected, if tunnel { u64::MAX } else { self.config.max_body }).and_then(|()| if end_stream { e.finish_body() } else { Ok(()) }) {
                self.remove_stream_slot(slot);
                return Err(err);
            }
            e.set_headers_received();
            if end_stream {
                if e.state == StreamState::HalfClosedLocal {
                    self.remove_stream_slot(slot);
                    self.record_clean_completion();
                } else {
                    e.state = StreamState::HalfClosedRemote;
                }
            }
        }
        self.control_frame_streak = self.control_frame_streak.saturating_sub(2);
        Ok(H2Event::Response { stream_id, head, end_stream })
    }
    #[inline(always)]
    fn consume_rejected_data(&mut self, conn_win: i32, flow_len: i32) {
        (self.conn_recv_window, self.last_data_flow_len) = (conn_win - flow_len, flow_len as u32);
        if flow_len > 0 {
            let c = self.cold_mut();
            c.pending_conn_release = c.pending_conn_release.saturating_add(flow_len as u32);
        }
    }
    #[cold]
    #[inline(never)]
    fn reject_data_slot(&mut self, slot: u32, conn_win: i32, flow_len: i32, err: H2Error) -> H2Error {
        self.consume_rejected_data(conn_win, flow_len);
        self.remove_stream_slot(slot);
        err
    }
    #[cold]
    #[inline(never)]
    fn finish_data_remove(&mut self, slot: u32) {
        self.remove_stream_slot(slot);
        self.record_clean_completion();
    }
    #[cold]
    #[inline(never)]
    fn handle_data_guard_err(&mut self, slot: u32, conn_win: i32, flow_len: i32) -> H2Error {
        if flow_len > 0 && flow_len > conn_win {
            return H2Error::FlowControlError;
        }
        let entry = self.streams.get_slot(slot);
        if entry.state == StreamState::HalfClosedRemote {
            return self.reject_data_slot(slot, conn_win, flow_len, H2Error::StreamClosed);
        }
        if !entry.headers_received() {
            return H2Error::ProtocolError;
        }
        self.reject_data_slot(slot, conn_win, flow_len, H2Error::StreamFlowControlError)
    }
    #[inline(always)]
    fn handle_data<'a>(&mut self, stream_id: u32, end_stream: bool, data: &'a [u8], flow_len: i32, pad_bytes: u32) -> Result<H2Event<'a>, H2Error> {
        let (max_body, conn_win) = (self.config.max_body, self.conn_recv_window);
        if let Some(slot) = self.streams.slot_of_nonzero(stream_id) {
            let entry = self.streams.get_slot_mut(slot);
            if (entry.state == StreamState::HalfClosedRemote) | !entry.headers_received() | ((flow_len > 0) & (flow_len > conn_win.min(entry.recv_window))) {
                return Err(self.handle_data_guard_err(slot, conn_win, flow_len));
            }
            entry.recv_window -= flow_len;
            if pad_bytes != 0 {
                entry.pending_release = entry.pending_release.saturating_add(pad_bytes);
            }
            let body_res = entry.push_body(data.len(), max_body).and_then(|()| if end_stream { entry.finish_body() } else { Ok(()) });
            let close_both = end_stream && entry.state == StreamState::HalfClosedLocal;
            if let Err(e) = body_res {
                return Err(self.reject_data_slot(slot, conn_win, flow_len, e));
            }
            if end_stream && !close_both {
                entry.state = StreamState::HalfClosedRemote;
            }
            (self.conn_recv_window, self.last_data_flow_len) = (conn_win - flow_len, flow_len as u32);
            if pad_bytes != 0 {
                let c = self.cold_mut();
                c.pending_conn_release = c.pending_conn_release.saturating_add(pad_bytes);
            }
            if close_both {
                self.finish_data_remove(slot);
            }
            if data.is_empty() && !end_stream {
                self.record_control_frame()?;
            } else if self.control_frame_streak > 0 && data.len() >= 64 {
                self.control_frame_streak = self.control_frame_streak.saturating_sub((data.len() >> 6) as u32);
            }
            if let Some(c) = self.cold.as_mut() {
                c.bdp.record_bytes(data.len());
            }
            return Ok(H2Event::Data { stream_id, data, end_stream });
        }
        self.handle_data_closed(stream_id, conn_win, flow_len)
    }
    #[cold]
    #[inline(never)]
    fn handle_data_closed<'a>(&mut self, stream_id: u32, conn_win: i32, flow_len: i32) -> Result<H2Event<'a>, H2Error> {
        let goaway_refused = self.is_goaway_refused(stream_id);
        ensure!(self.is_known_closed(stream_id) || goaway_refused, H2Error::ProtocolError);
        ensure!(flow_len == 0 || flow_len <= conn_win, H2Error::FlowControlError);
        self.consume_rejected_data(conn_win, flow_len);
        if goaway_refused {
            self.record_control_frame()?;
            return Ok(H2Event::Ignored { frame_type: FrameType::Data, stream_id });
        }
        match self.closed_stream_error(stream_id) {
            None => {
                self.record_control_frame()?;
                Ok(H2Event::Ignored { frame_type: FrameType::Data, stream_id })
            }
            Some(err) => Err(err),
        }
    }
}
