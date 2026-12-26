//! RFC 9113 HTTP/2 connection and stream state machine with security hardening, O(1) stream lookup, `h2c` upgrade, RFC 9218 priority scheduling, and body-length enforcement.

pub use crate::sched::PriorityScheduler;
use crate::{
    bdp::{clamp_stream_window_target, plan_conn_window_update, BdpAckPlan, BdpState, ConnWindowPlan, ConnWindowSnapshot},
    error::{ErrorCode, H2Error, StreamErrorContext},
    frame::{
        decode_raw_header, encode_frame, encode_settings_unchecked, encode_settings_with, fast_unpadded_stream_payload, parse_frame_for_conn_raw, write_client_preface, Capsule, CapsuleReader, Frame, FrameFlags,
        FrameHeader, FrameType, PrioritySpec, RawHeader, Setting, SettingId, StreamPriority, DEFAULT_INITIAL_WINDOW_SIZE, FRAME_HEADER_LEN, MAX_MAX_FRAME_SIZE, MAX_WINDOW_SIZE, MIN_MAX_FRAME_SIZE, STREAM_ID_MASK,
    },
    hpack::{HeaderBlockScratch, HpackDecoder, HpackEncoder, IndexingMode, DEFAULT_HEADER_TABLE_SIZE},
    outbound::{write_header_frames, H2OutboundKind, H2OutboundMeta, H2OutboundValidator, OutboundEncoder, OutboundHeaders},
    sched::{next_seed32, StreamEntry, StreamInit, StreamQueues, StreamTable, QUEUE_READY, QUEUE_WRITABLE, SLOT_NONE},
    validate::{validate_h2_response, validate_h2_trailers, validate_req_cold, H2RequestHead, H2ResponseHead, RequestMethod},
};
use alloc::{boxed::Box, collections::VecDeque, vec::Vec};
use marbhttp_header_secure::{
    binary_http::{expected_response_body_len, write_atomic, BoundedIdSet, IntMap, IntSet},
    ByteSink, SecureConfig, SecureError,
};

macro_rules! h2_getter_aliases { ($s:ident; $($a:ident / $($b:ident)/+ : $t:ty => $e:expr, $d:literal;)*) => { $(#[doc = $d] #[inline] pub const fn $a(&$s) -> $t { $e } $(#[doc = $d] #[inline] pub const fn $b(&$s) -> $t { $s.$a() })+)* }; }

/// Cleartext HTTP/2 (`h2c`) prior-knowledge detection (RFC 9113 §3.4) and HTTP/1.1 `Upgrade: h2c` validation (RFC 7540 §3.2).
pub mod h2c {

    use crate::{
        conn::{H2Config, RemoteSettingsState},
        error::H2Error,
        frame::{Setting, SettingId, CLIENT_PREFACE},
        hpack::{HeaderBlockScratch, HPACK_ENTRY_OVERHEAD},
        validate::{map_err, H2RequestHead},
    };
    use alloc::vec::Vec;
    use marbhttp_header_secure::{
        _swar,
        binary_http::{copy_short_inline, http1_target_to_path, is_valid_strict_pchar, path_valid, FIELD_BLOCK_INLINE_BUF, FIELD_BLOCK_INLINE_HDRS},
        host_valid, matches_obfuscated_header, trim_ows, validate_method, value_control_free, FramingState, Header as SpanHeader, ParseError, SecureConfig, SecureError, Span, OBF_FRAMING, TE_TOKEN_CHARS,
    };

    /// Standard HTTP/1.1 `101 Switching Protocols` response for accepted `h2c` upgrades (RFC 7540 §3.2).
    pub const H2C_UPGRADE_RESPONSE: &[u8; 71] = b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: h2c\r\n\r\n";
    const MAX_H2C_SETTINGS_BYTES: usize = 64 * 6;

    doc_enum! {
        /// Result of inspecting the leading bytes of a cleartext TCP connection.
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        pub enum CleartextProtocol { H2cPriorKnowledge => "Complete 24-byte HTTP/2 client connection preface (`h2c` prior knowledge)."; Http1 => "Leading bytes represent an HTTP/1.x request."; Incomplete => "Input is too short to distinguish `h2c` prior knowledge from HTTP/1.x."; Invalid => "Input is neither a valid HTTP/2 preface nor a valid HTTP/1.x request start."; }
    }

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
    #[inline(always)]
    fn b64url_decoded_len(n: usize) -> Result<usize, H2Error> {
        let r = n & 3;
        ensure!(r != 1, H2Error::InvalidH2cUpgrade);
        Ok((n / 4) * 3 + r.saturating_sub(1))
    }
    #[doc = "Decodes unpadded base64url bytes (RFC 4648 §5) into `out`, returning the number of bytes written."]
    pub fn decode_base64url_no_pad(input: &[u8], out: &mut Vec<u8>) -> Result<usize, H2Error> {
        let dl = b64url_decoded_len(input.len())?;
        let sl = out.len();
        out.resize(sl + dl, 0);
        decode_base64url_into_slice(input, &mut out[sl..]).inspect_err(|_| out.truncate(sl))?;
        Ok(dl)
    }
    #[inline(always)]
    fn decode_b64url_setting8(&[c0, c1, c2, c3, c4, c5, c6, c7]: &[u8; 8]) -> Option<[u8; 6]> {
        let (a0, a1, a2, a3, a4, a5, a6, a7) = (b64_dec(c0), b64_dec(c1), b64_dec(c2), b64_dec(c3), b64_dec(c4), b64_dec(c5), b64_dec(c6), b64_dec(c7));
        if (a0 | a1 | a2 | a3 | a4 | a5 | a6 | a7) == 0xFF {
            return None;
        }
        Some([(a0 << 2) | (a1 >> 4), (a1 << 4) | (a2 >> 2), (a2 << 6) | a3, (a4 << 2) | (a5 >> 4), (a5 << 4) | (a6 >> 2), (a6 << 6) | a7])
    }
    #[inline(always)]
    fn for_each_http2_setting(input: &[u8], max_frame_size: u32, max_bytes: usize, mut on_setting: impl FnMut(Setting, [u8; 6]) -> Result<(), H2Error>) -> Result<(), H2Error> {
        let dl = b64url_decoded_len(input.len())?;
        ensure!(dl <= max_bytes, H2Error::ControlFrameLimitExceeded);
        ensure!(dl <= max_frame_size as usize && dl.is_multiple_of(6), H2Error::FrameSizeError);
        for chunk in input.as_chunks::<8>().0 {
            let b = decode_b64url_setting8(chunk).ok_or(H2Error::InvalidH2cUpgrade)?;
            let s = Setting { id: SettingId::from_u16(u16::from_be_bytes([b[0], b[1]])), value: u32::from_be_bytes([b[2], b[3], b[4], b[5]]) };
            s.validate()?;
            on_setting(s, b)?;
        }
        Ok(())
    }
    #[doc = "Decodes and validates an `HTTP2-Settings` header value (RFC 7540 §3.2.1)."]
    pub fn decode_http2_settings(input: &[u8], max_frame_size: u32, out: &mut Vec<u8>) -> Result<(), H2Error> {
        out.clear();
        for_each_http2_setting(input, max_frame_size, usize::MAX, |_, b| {
            out.extend_from_slice(&b);
            Ok(())
        })
        .inspect_err(|_| out.clear())
    }
    pub(crate) type H2cExtSettings = Option<Vec<(u16, u32)>>;
    #[inline(always)]
    pub(crate) fn decode_h2c_settings_state(input: &[u8], max_frame_size: u32, eff_enc_hts: usize) -> Result<(super::RemoteSettingsState, H2cExtSettings), H2Error> {
        let mut st = super::RemoteSettingsState::default_initial();
        let mut exts: Option<Vec<(u16, u32)>> = None;
        for_each_http2_setting(input, max_frame_size, MAX_H2C_SETTINGS_BYTES, |s, _| {
            if let SettingId::Unknown(id) = s.id {
                exts.get_or_insert_with(Vec::new).push((id, s.value));
                Ok(())
            } else {
                st.apply_setting(s, eff_enc_hts, false)
            }
        })?;
        Ok((st, exts))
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
    fn parse_connection_slow<'a>(value: &'a [u8], has_u: &mut bool, has_s: &mut bool, bloom: &mut u64, extra: &mut Vec<&'a [u8]>) {
        for t in value.split(|&b| b == b',').map(trim_ows).filter(|t| !t.is_empty()) {
            if t.eq_ignore_ascii_case(b"upgrade") {
                *has_u = true;
            } else if t.eq_ignore_ascii_case(b"http2-settings") {
                *has_s = true;
            } else if !matches!(classify_h2c_hdr(t), H2cHdr::Te | H2cHdr::Upgrade | H2cHdr::Conn | H2cHdr::Settings | H2cHdr::Drop | H2cHdr::TransferEncoding) {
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
        let total = pre.len() + tail.len();
        if total <= 512 {
            let mut stack = [0u8; 512];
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
    #[inline(always)]
    fn scan_h2c_header_line(buf: &[u8], pos: usize, truncated: bool) -> Result<(usize, usize, usize, usize, bool), H2Error> {
        let Some(colon) = _swar::find_colon_swar(buf, pos) else {
            return Err(malformed_h2c_no_colon_err(buf, pos, truncated));
        };
        let Some(has_us) = _swar::validate_token_name(&buf[pos..colon]) else {
            return Err(malformed_h2c_name_err(buf, pos, colon));
        };
        let vs = _swar::skip_ows(buf, colon + 1);
        let eol = find_line_crlf(&buf[vs..], truncated)? + vs;
        let mut ve = eol;
        while ve > vs && matches!(buf[ve - 1], b' ' | b'\t') {
            ve -= 1;
        }
        ensure!(value_control_free(&buf[vs..ve]), H2Error::HeaderSecurity(SecureError::MalformedHeaderValue));
        Ok((colon, vs, ve, eol, has_us))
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
            2 if is_te_2(n) => H2cHdr::Te,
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
    #[inline(always)]
    fn copy_lower_ascii(dst: &mut [u8], src: &[u8]) {
        let (chunks, rem) = src.as_chunks::<8>();
        let mut i = 0usize;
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
    pub(crate) struct H2cPreParsed<'a> {
        pub(crate) method: &'a [u8],
        pub(crate) host: &'a [u8],
        pub(crate) path_pre: &'a [u8],
        pub(crate) path_tail: &'a [u8],
        pub(crate) content_length: Option<u64>,
        pub(crate) priority: crate::frame::StreamPriority,
        pub(crate) settings: RemoteSettingsState,
        pub(crate) ext_settings: Option<Vec<(u16, u32)>>,
        pub(crate) kept_inline: [(Span, Span); 12],
        pub(crate) kept_te_mask: u16,
        pub(crate) kept_inline_len: u8,
        pub(crate) kept_overflow: Vec<(Span, Span, bool)>,
        pub(crate) kept_bytes: usize,
        pub(crate) total_hdr_count: usize,
        pub(crate) consumed: usize,
    }
    #[cold]
    #[inline(never)]
    fn materialize_h2c_spill(raw: &[u8], pre: &H2cPreParsed<'_>, scratch: &mut HeaderBlockScratch) -> Result<H2RequestHead, H2Error> {
        scratch.clear();
        let (method, scheme, authority, path) = (
            scratch.push_raw_prefixed(b":method", b"", pre.method)?.value,
            scratch.push_raw_prefixed(b":scheme", b"", b"http")?.value,
            scratch.push_raw_prefixed(b":authority", b"", pre.host)?.value,
            scratch.push_raw_prefixed(b":path", pre.path_pre, pre.path_tail)?.value,
        );
        for (idx, &(ns, vs)) in pre.kept_inline[..pre.kept_inline_len as usize].iter().enumerate() {
            if (pre.kept_te_mask & (1u16 << idx)) != 0 {
                scratch.push_raw_prefixed(b"te", b"", b"trailers")?;
            } else {
                scratch.push_raw_lower_name(ns.as_slice(raw), vs.as_slice(raw))?;
            }
        }
        for &(ns, vs, is_te) in &pre.kept_overflow {
            if is_te {
                scratch.push_raw_prefixed(b"te", b"", b"trailers")?;
            } else {
                scratch.push_raw_lower_name(ns.as_slice(raw), vs.as_slice(raw))?;
            }
        }
        Ok(H2RequestHead { method, scheme: Some(scheme), authority: Some(authority), path: Some(path), protocol: None, host: None, content_length: pre.content_length, regular_start: 4, header_count: scratch.len() })
    }
    #[inline(always)]
    pub(crate) fn pre_parse_h2c_upgrade<'a>(raw: &'a [u8], config: &H2Config, max_frame_size: u32, eff_enc_hts: usize) -> Result<H2cPreParsed<'a>, H2Error> {
        let (cfg, (buf, truncated)) = (&config.header_security, (&raw[..raw.len().min(config.header_security.max_head).min(u32::MAX as usize)], raw.len() > config.header_security.max_head));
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
        let method = &raw[..sp1];
        if !matches!(method, b"GET" | b"POST" | b"HEAD" | b"PUT") {
            validate_method(buf, method_sp, cfg)?;
        }
        let (mut framing, mut host_pair, mut count, mut kept_bytes, mut pos) = (None::<FramingState>, None::<(Span, Span)>, 0usize, 0usize, line_end + 2);
        let (mut has_conn_upgrade, mut has_conn_settings, mut has_upgrade_h2c, mut http2_settings, mut priority_val, mut extra_bloom, mut extra_hops) =
            (false, false, false, None::<&'a [u8]>, None::<&'a [u8]>, 0u64, Vec::new());
        let mut kept_inline = [(Span::default(), Span::default()); 12];
        let mut kept_te_mask = 0u16;
        let mut kept_inline_len = 0usize;
        let mut kept_overflow = Vec::new();
        loop {
            if pos >= buf.len() {
                return Err(eof_err(truncated));
            }
            if buf[pos] == b'\r' {
                if pos + 1 >= buf.len() {
                    return Err(eof_err(truncated));
                }
                ensure!(buf[pos + 1] == b'\n', H2Error::HeaderSecurity(SecureError::BareLineEnding));
                pos += 2;
                break;
            }
            ensure!(buf[pos] != b'\n', H2Error::HeaderSecurity(SecureError::BareLineEnding));
            count += 1;
            ensure!(count <= cfg.max_headers, H2Error::HeaderSecurity(SecureError::TooLarge));
            let (cur, vs, ve, eol, has_us) = scan_h2c_header_line(buf, pos, truncated)?;
            let (ns, val_sp) = (Span { off: pos as u32, len: (cur - pos) as u32 }, Span { off: vs as u32, len: (ve - vs) as u32 });
            let (name, value, mut keep, mut is_te_trailers) = (&raw[pos..cur], &raw[vs..ve], true, false);
            ensure!((ns.len as usize) <= cfg.max_name && (val_sp.len as usize) <= cfg.max_value, H2Error::HeaderSecurity(SecureError::TooLarge));
            if has_us {
                ensure!(!(cfg.strict_no_underscores || matches_obfuscated_header(name, OBF_FRAMING)), H2Error::HeaderSecurity(SecureError::UnderscoreInHeaderName));
                ensure_framing(&mut framing, cfg, raw, host_pair, version).header(raw, ns, val_sp, version, true);
            } else {
                match classify_h2c_hdr(name) {
                    H2cHdr::Te => {
                        keep = value.eq_ignore_ascii_case(b"trailers");
                        is_te_trailers = keep;
                    }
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
                if kept_inline_len < kept_inline.len() {
                    kept_inline[kept_inline_len] = (ns, val_sp);
                    kept_te_mask |= u16::from(is_te_trailers) << kept_inline_len;
                    kept_inline_len += 1;
                } else {
                    kept_overflow.push((ns, val_sp, is_te_trailers));
                }
            }
            pos = eol + 2;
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
            && (raw_target.len() == 1 || is_valid_strict_pchar(raw_target))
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
        ensure!(has_conn_upgrade && has_conn_settings && has_upgrade_h2c, H2Error::InvalidH2cUpgrade);
        let settings_raw = http2_settings.ok_or(H2Error::InvalidH2cUpgrade)?;
        // RFC 7540 §3.2: cleartext `h2c` upgrade MUST NOT synthesize or accept an `https` scheme.
        if !fast_origin && raw_target.len() >= 8 && raw_target[..8].eq_ignore_ascii_case(b"https://") {
            return Err(H2Error::InvalidH2cUpgrade);
        }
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
        let mut prio = if extra_bloom == 0 { priority_val.map(crate::frame::StreamPriority::parse_or_default) } else { None };
        if extra_bloom != 0 {
            kept_bytes = 0;
            let mut w = 0usize;
            let mut new_te_mask = 0u16;
            for r in 0..kept_inline_len {
                let (ns, vs) = kept_inline[r];
                let is_te = (kept_te_mask & (1u16 << r)) != 0;
                let name = ns.as_slice(raw);
                if !is_te && matches_extra_hop(extra_bloom, &extra_hops, name) {
                    continue;
                }
                if !is_te && prio.is_none() && is_priority_8(name) {
                    prio = Some(crate::frame::StreamPriority::parse_or_default(vs.as_slice(raw)));
                }
                kept_bytes = kept_bytes.saturating_add(if is_te { 10 } else { ns.len as usize + vs.len as usize });
                kept_inline[w] = (ns, vs);
                new_te_mask |= u16::from(is_te) << w;
                w += 1;
            }
            kept_inline_len = w;
            kept_te_mask = new_te_mask;
            kept_overflow.retain(|item| {
                let name = item.0.as_slice(raw);
                if !item.2 && matches_extra_hop(extra_bloom, &extra_hops, name) {
                    return false;
                }
                if !item.2 && prio.is_none() && is_priority_8(name) {
                    prio = Some(crate::frame::StreamPriority::parse_or_default(item.1.as_slice(raw)));
                }
                kept_bytes = kept_bytes.saturating_add(if item.2 { 10 } else { item.0.len as usize + item.1.len as usize });
                true
            });
        }
        let total_hdr_count = 4 + kept_inline_len + kept_overflow.len();
        ensure!(total_hdr_count <= cfg.max_headers, H2Error::HeaderSecurity(SecureError::TooLarge));
        let pseudo_bytes = method.len() + 4 + host.len() + path_pre.len() + path_tail.len() + 29;
        let total_list = pseudo_bytes.saturating_add(kept_bytes).saturating_add(total_hdr_count * HPACK_ENTRY_OVERHEAD);
        ensure!(total_list <= config.max_header_list_size, H2Error::HeaderListTooLarge);
        let (settings, ext_settings) = decode_h2c_settings_state(settings_raw, max_frame_size, eff_enc_hts)?;
        Ok(H2cPreParsed {
            method,
            host,
            path_pre,
            path_tail,
            content_length,
            priority: prio.unwrap_or(crate::frame::StreamPriority::DEFAULT),
            settings,
            ext_settings,
            kept_inline,
            kept_te_mask,
            kept_inline_len: kept_inline_len as u8,
            kept_overflow,
            kept_bytes,
            total_hdr_count,
            consumed: pos,
        })
    }
    #[inline(always)]
    pub(crate) fn materialize_h2c_scratch(raw: &[u8], pre: &H2cPreParsed<'_>, scratch: &mut HeaderBlockScratch) -> Result<H2RequestHead, H2Error> {
        let pseudo_bytes = pre.method.len() + 4 + pre.host.len() + pre.path_pre.len() + pre.path_tail.len() + 29;
        if pre.kept_overflow.is_empty()
            && pre.total_hdr_count <= FIELD_BLOCK_INLINE_HDRS
            && pseudo_bytes + pre.kept_bytes <= FIELD_BLOCK_INLINE_BUF
            && let Some(parts) = scratch.fresh_inline_parts()
        {
            let mut bp = 0usize;
            macro_rules! put_p {
                ($idx:expr, $n:expr, $pre:expr, $val:expr) => {{
                    let (nl, pl, vl) = ($n.len(), $pre.len(), $val.len());
                    parts.buf[bp..bp + nl].copy_from_slice($n);
                    let vo = bp + nl;
                    if pl != 0 {
                        parts.buf[vo..vo + pl].copy_from_slice($pre);
                    }
                    copy_short_inline(&mut parts.buf[vo + pl..vo + pl + vl], $val);
                    let sp = Span { off: vo as u32, len: (pl + vl) as u32 };
                    parts.headers[$idx] = SpanHeader { name: Span { off: bp as u32, len: nl as u32 }, value: sp };
                    bp = vo + pl + vl;
                    sp
                }};
            }
            let (m_sp, s_sp, a_sp, p_sp) = (put_p!(0, b":method", b"", pre.method), put_p!(1, b":scheme", b"", b"http"), put_p!(2, b":authority", b"", pre.host), put_p!(3, b":path", pre.path_pre, pre.path_tail));
            let mut hi = 4usize;
            for (idx, &(ns, vs)) in pre.kept_inline[..pre.kept_inline_len as usize].iter().enumerate() {
                let no = bp;
                let (nl, vl) = if (pre.kept_te_mask & (1u16 << idx)) != 0 {
                    parts.buf[bp..bp + 10].copy_from_slice(b"tetrailers");
                    bp += 10;
                    (2, 8)
                } else {
                    let (name, value) = (ns.as_slice(raw), vs.as_slice(raw));
                    copy_lower_ascii(&mut parts.buf[bp..bp + name.len()], name);
                    bp += name.len();
                    copy_short_inline(&mut parts.buf[bp..bp + value.len()], value);
                    bp += value.len();
                    (name.len(), value.len())
                };
                parts.headers[hi] = SpanHeader { name: Span { off: no as u32, len: nl as u32 }, value: Span { off: (no + nl) as u32, len: vl as u32 } };
                hi += 1;
            }
            (*parts.buf_len, *parts.hdr_len) = (bp, hi);
            return Ok(H2RequestHead { method: m_sp, scheme: Some(s_sp), authority: Some(a_sp), path: Some(p_sp), protocol: None, host: None, content_length: pre.content_length, regular_start: 4, header_count: hi });
        }
        materialize_h2c_spill(raw, pre, scratch)
    }
}

use h2c::{materialize_h2c_scratch, pre_parse_h2c_upgrade};

doc_enum! {
    /// Endpoint role for an [`H2Connection`] (RFC 9113 §5.1.1).
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub enum H2Role { Server => "Server role: accepts odd streams and emits responses."; Client => "Client role: initiates odd streams and receives responses."; }
}
impl_default!(H2Role => Self::Server);

macro_rules! define_h2_config {
    ($($field:ident: $ty:ty = $default:expr, $setter:ident($arg:ident) = $val:expr, $doc:literal;)*) => {
        /// Security-hardened configuration for an [`H2Connection`].
        #[non_exhaustive] #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        pub struct H2Config { $(#[doc = $doc] pub $field: $ty,)* }
        impl H2Config {
            /// Creates a fail-closed HTTP/2 configuration with RFC 9113 defaults and DoS guards.
            ///
            /// `header_security` defaults to `SecureConfig::new()` (`require_authority_or_host = false`)
            /// to preserve compatibility with HTTP/2 requests that omit `:authority`/`host` for non-origin
            /// or legacy cases. Use [`Self::strict`] to enforce `require_preface = true` and
            /// `header_security.require_authority_or_host = true` (matching `marbhttp-h3`'s `H3Config::new()`).
            pub const fn new() -> Self { Self { $($field: $default,)* } }
            /// Creates a strict RFC 9113 §3.4/§3.5/§8.3.1 HTTP/2 configuration with `require_preface: true`
            /// and `header_security` requiring `:authority` or `host` (`require_authority_or_host = true`),
            /// matching `marbhttp-h3`'s `H3Config::new()` default.
            pub const fn strict() -> Self { Self::new().with_require_preface(true).with_header_security(SecureConfig::new().with_require_authority_or_host(true)) }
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
    keep_alive_min_ping_interval_us: u64 = 0, with_keep_alive_min_ping_interval_us(v) = v, "Minimum interval in microseconds between incoming client `PING` frames on server connections (`0` disables strike enforcement)."; keep_alive_permit_without_stream: bool = false, with_keep_alive_permit_without_stream(v) = v, "Whether server connections permit incoming client `PING` frames at `keep_alive_min_ping_interval_us` when no streams are active (`false` enforces a 2-hour idle minimum).";
    keep_alive_max_ping_strikes: u32 = 2, with_keep_alive_max_ping_strikes(v) = v, "Maximum consecutive early client `PING` strikes allowed on server connections before sending `GOAWAY(ENHANCE_YOUR_CALM, \"too_many_pings\")`.";
    max_connection_idle_us: u64 = 0, with_max_connection_idle_us(v) = v, "Server-side maximum idle duration in microseconds with zero active streams before emitting `GOAWAY(NO_ERROR)` (`0` disables)."; max_connection_age_us: u64 = 0, with_max_connection_age_us(v) = v, "Server-side maximum connection lifetime in microseconds before starting two-phase graceful `GOAWAY` rotation (`0` disables).";
    max_connection_age_grace_us: u64 = 0, with_max_connection_age_grace_us(v) = v, "Server-side grace period in microseconds after max-age rotation begins before returning [`H2Error::ConnectionAgeGraceExpired`] if streams remain active (`0` disables)."; max_connection_age_jitter_pct: u8 = 10, with_max_connection_age_jitter_pct(v) = if v > 50 { 50 } else { v }, "Percentage (`0..=50`, default `10`) of +/- random jitter applied to `max_connection_age_us` to avoid synchronized reconnect storms.";
}

doc_enum! {
    /// RFC 9113 §5.1 HTTP/2 stream lifecycle state.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub enum StreamState { Idle => "Not opened yet."; Open => "Open in both directions."; HalfClosedRemote => "Remote sent `END_STREAM`."; HalfClosedLocal => "Local sent `END_STREAM`."; Closed => "Closed."; }
}

const MAX_PENDING_PRIORITIES: usize = 64;
const MAX_PENDING_LOCAL_SETTINGS: usize = 64;
const MAX_LOCAL_RESET_STREAMS: usize = 64;
const MAX_PENDING_EOF_CAPSULES: usize = 64;
const MAX_REMOTE_EXTENSION_SETTINGS: usize = 32;
const MAX_SETTINGS_PARAMS: usize = 64;
const IDLE_MIN_PING_INTERVAL_US: u64 = 7_200_000_000;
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
    GoAway(u32, ErrorCode, &'static [u8]),
    ConnWindowUpdate,
}
#[inline(always)]
const fn is_builtin_frame_type(frame_type: u8) -> bool {
    matches!(frame_type, 0x00..=0x09 | 0x0a | 0x0c | 0x10 | 0x11)
}
#[derive(Clone, Copy, Debug)]
struct StreamRecvWindow {
    target: u32,
    active: u32,
}
#[derive(Clone, Debug, Default)]
struct TimerState {
    bdp: BdpState,
    last_now_us: Option<u64>,
    rst_bucket_last_us: Option<u64>,
    rst_refill_rem_us: u64,
    settings_deadline_us: Option<u64>,
    keep_alive_next_probe_us: Option<u64>,
    keep_alive_ping_deadline_us: Option<u64>,
    keep_alive_opaque: [u8; 8],
    keep_alive_seq: u64,
    last_peer_ping_us: Option<u64>,
    ping_strikes: u32,
    reset_ping_strikes: bool,
    idle_deadline_us: Option<u64>,
    max_age_deadline_us: Option<u64>,
    max_age_grace_deadline_us: Option<u64>,
    max_age_armed: bool,
    rotation_ping_seq: u64,
    graceful_shutdown_ping: Option<[u8; 8]>,
    graceful_shutdown_deadline_us: Option<u64>,
    bdp_ping_seq: u64,
}
#[derive(Clone, Debug, Default)]
struct ExtState {
    extension_frame_mask: [u64; 4],
    remote_ext_settings: IntMap<u32>,
    remote_ext_setting_ids: Vec<u16>,
}
impl ExtState {
    #[inline]
    fn with_seed(seed: u64) -> Self {
        Self { extension_frame_mask: [0; 4], remote_ext_settings: if seed != 0 { IntMap::with_seed(seed) } else { IntMap::new() }, remote_ext_setting_ids: Vec::new() }
    }
}
#[derive(Clone, Debug, Default)]
struct CapsuleState {
    capsule_readers: IntMap<CapsuleReader>,
    capsule_buffered_bytes: usize,
    pending_eof_capsule_queue: VecDeque<u32>,
    pending_eof_capsules: IntSet,
}
impl CapsuleState {
    #[inline]
    fn with_seed(seed: u64) -> Self {
        Self {
            capsule_readers: if seed != 0 { IntMap::with_seed(seed) } else { IntMap::new() },
            capsule_buffered_bytes: 0,
            pending_eof_capsule_queue: VecDeque::new(),
            pending_eof_capsules: if seed != 0 { IntSet::with_seed(seed) } else { IntSet::new() },
        }
    }
    #[inline]
    fn record_pending_eof(&mut self, sid: u32) {
        if self.pending_eof_capsules.insert(sid as u64) {
            if self.pending_eof_capsule_queue.len() >= MAX_PENDING_EOF_CAPSULES
                && let Some(evicted) = self.pending_eof_capsule_queue.pop_front()
            {
                self.pending_eof_capsules.remove(evicted as u64);
                if let Some(r) = self.capsule_readers.remove(evicted as u64) {
                    self.capsule_buffered_bytes = self.capsule_buffered_bytes.saturating_sub(r.buffered_len());
                }
            }
            self.pending_eof_capsule_queue.push_back(sid);
        }
    }
    #[inline]
    fn take_pending_eof(&mut self, sid: u32) -> bool {
        if !self.pending_eof_capsules.remove(sid as u64) {
            return false;
        }
        if self.pending_eof_capsules.is_empty() {
            self.pending_eof_capsule_queue.clear();
        } else {
            while self.pending_eof_capsule_queue.front().is_some_and(|&f| !self.pending_eof_capsules.contains(f as u64)) {
                self.pending_eof_capsule_queue.pop_front();
            }
        }
        true
    }
}
#[derive(Clone, Debug, Default)]
struct ColdQueues {
    pending_priorities: IntMap<StreamPriority>,
    stream_recv_windows: IntMap<StreamRecvWindow>,
    pending_local_settings: VecDeque<PendingLocalSettings>,
    local_reset_streams: BoundedIdSet,
    peer_reset_streams: BoundedIdSet,
    goaway_aborted_streams: Vec<u32>,
    outbound_pending_min: Option<u32>,
    outbound_pending_final: Option<u32>,
    unblocked_log: VecDeque<(u64, u32)>,
    pending_reply: Option<PendingReply>,
    window_epoch: u64,
    active_conn_recv_window: u32,
    pending_conn_release: u32,
    peer_header_table_size: Option<u32>,
    clean_stream_completions: u8,
    hash_seed: u64,
    continuation: Option<Box<ContinuationState>>,
    timers: Option<Box<TimerState>>,
    ext: Option<Box<ExtState>>,
    capsules: Option<Box<CapsuleState>>,
}
impl ColdQueues {
    #[inline]
    fn new_with_seed(seed: u64) -> Self {
        if seed == 0 {
            return Self::default();
        }
        Self {
            pending_priorities: IntMap::with_seed(seed),
            stream_recv_windows: IntMap::with_seed(seed),
            local_reset_streams: BoundedIdSet::with_seed(seed),
            peer_reset_streams: BoundedIdSet::with_seed(seed),
            hash_seed: seed,
            ..Self::default()
        }
    }
    #[inline]
    fn timers_mut(&mut self) -> &mut TimerState {
        self.timers.get_or_insert_with(|| Box::new(TimerState::default()))
    }
    #[inline]
    fn ext_mut(&mut self) -> &mut ExtState {
        let seed = self.hash_seed;
        self.ext.get_or_insert_with(|| Box::new(ExtState::with_seed(seed)))
    }
    #[inline]
    fn capsules_mut(&mut self) -> &mut CapsuleState {
        let seed = self.hash_seed;
        self.capsules.get_or_insert_with(|| Box::new(CapsuleState::with_seed(seed)))
    }
    #[inline]
    fn record_remote_ext_setting(&mut self, id: u16, value: u32) {
        let ext = self.ext_mut();
        if ext.remote_ext_settings.contains_key(id as u64) {
            ext.remote_ext_settings.insert(id as u64, value);
        } else if ext.remote_ext_settings.len() < MAX_REMOTE_EXTENSION_SETTINGS {
            ext.remote_ext_settings.insert(id as u64, value);
            ext.remote_ext_setting_ids.push(id);
        }
    }
    #[inline]
    fn record_pending_eof_capsule(&mut self, sid: u32) {
        self.capsules_mut().record_pending_eof(sid);
    }
    #[inline]
    fn take_pending_eof_capsule(&mut self, sid: u32) -> bool {
        self.capsules.as_deref_mut().is_some_and(|cap| cap.take_pending_eof(sid))
    }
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
    cur: Option<u32>,
    remaining: usize,
}
impl Iterator for ActiveStreams<'_> {
    type Item = (u32, StreamState);
    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        let slot = self.cur?;
        self.cur = self.streams.next_active(slot);
        self.remaining -= 1;
        let e = self.streams.get_slot(slot);
        Some((e.sid, e.state))
    }
    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        (self.remaining, Some(self.remaining))
    }
}
impl ExactSizeIterator for ActiveStreams<'_> {}
impl core::iter::FusedIterator for ActiveStreams<'_> {}
#[doc = "Zero-allocation iterator over bounded peer extension `(id, value)` `SETTINGS` parameters received by an [`H2Connection`]."]
#[derive(Clone, Debug)]
pub struct RemoteExtensionSettings<'a> {
    ids: core::slice::Iter<'a, u16>,
    map: Option<&'a IntMap<u32>>,
}
impl Iterator for RemoteExtensionSettings<'_> {
    type Item = (u16, u32);
    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        let map = self.map?;
        for &id in self.ids.by_ref() {
            if let Some(&val) = map.get(id as u64) {
                return Some((id, val));
            }
        }
        None
    }
    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        let n = self.ids.len();
        (n, Some(n))
    }
}
impl ExactSizeIterator for RemoteExtensionSettings<'_> {}
impl core::iter::FusedIterator for RemoteExtensionSettings<'_> {}
#[inline(always)]
fn add_window_i32(win: &mut i32, delta: i64) -> Result<(), H2Error> {
    let next = (*win as i64) + delta;
    ensure!(next <= MAX_WINDOW_SIZE as i64 && next >= i32::MIN as i64, H2Error::WindowOverflow);
    *win = next as i32;
    Ok(())
}
#[inline(always)]
fn track_min_final(min_slot: &mut Option<usize>, final_slot: &mut Option<usize>, val: usize) {
    *min_slot = Some(min_slot.map_or(val, |m| m.min(val)));
    *final_slot = Some(val);
}
#[derive(Clone, Copy)]
pub(crate) struct RemoteSettingsState {
    pub(crate) mcs: Option<u32>,
    pub(crate) iws: u32,
    pub(crate) mfs: u32,
    pub(crate) mhls: Option<u32>,
    pub(crate) ecp: bool,
    pub(crate) nrp: Option<bool>,
    pub(crate) peer_hts: usize,
    pub(crate) hts_min: Option<usize>,
    pub(crate) hts_final: Option<usize>,
    pub(crate) hts_shrunk: bool,
}
impl RemoteSettingsState {
    #[inline(always)]
    pub(crate) const fn default_initial() -> Self {
        Self { mcs: None, iws: DEFAULT_INITIAL_WINDOW_SIZE, mfs: MIN_MAX_FRAME_SIZE, mhls: None, ecp: false, nrp: None, peer_hts: DEFAULT_HEADER_TABLE_SIZE, hts_min: None, hts_final: None, hts_shrunk: false }
    }
    #[inline(always)]
    pub(crate) fn apply_setting(&mut self, s: Setting, eff_enc_hts: usize, check_enable_push_client: bool) -> Result<(), H2Error> {
        match s.id {
            SettingId::HeaderTableSize => {
                let (peer_sz, capped) = (s.value as usize, (s.value as usize).min(eff_enc_hts));
                self.hts_shrunk |= peer_sz < self.peer_hts;
                self.peer_hts = peer_sz;
                track_min_final(&mut self.hts_min, &mut self.hts_final, capped);
            }
            SettingId::EnablePush => ensure!(!check_enable_push_client || s.value == 0, H2Error::ProtocolError),
            SettingId::MaxConcurrentStreams => self.mcs = Some(s.value),
            SettingId::InitialWindowSize => self.iws = s.value,
            SettingId::MaxFrameSize => self.mfs = s.value,
            SettingId::MaxHeaderListSize => self.mhls = Some(s.value),
            SettingId::EnableConnectProtocol => update_connect_protocol(&mut self.ecp, s.value)?,
            SettingId::NoRfc7540Priorities => update_immutable_bool_setting(&mut self.nrp, s.value)?,
            _ => {}
        }
        Ok(())
    }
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
        Capsule => "Decoded RFC 9297 HTTP Capsule received on an Extended CONNECT stream." { stream_id: u32 => "Extended CONNECT stream ID.", capsule: Capsule<'a> => "Decoded capsule.", }
        ContinuationPending => "`HEADERS`/`CONTINUATION` without `END_HEADERS` buffered." { stream_id: u32 => "Stream ID awaiting `CONTINUATION`.", }
        PushPromiseCancelled => "Pre-ACK `PUSH_PROMISE` decoded to keep HPACK synchronized; caller should emit `RST_STREAM(CANCEL)` for `promised_stream_id`." { stream_id: u32 => "Associated request stream ID.", promised_stream_id: u32 => "Promised server stream ID to cancel.", }
        ExtensionFrame => "Received registered HTTP/2 extension frame." { frame_type: u8 => "Raw extension frame type identifier.", flags: u8 => "Raw 8-bit frame flags.", stream_id: u32 => "Stream ID (`0` for connection-level).", payload: &'a [u8] => "Zero-copy frame payload slice.", }
        Ignored => "Unknown or grace-window frame ignored per RFC 9113." { frame_type: FrameType => "Frame type.", stream_id: u32 => "Stream ID.", }
    }
}

impl H2Event<'_> {
    #[doc = "Returns the associated HTTP/2 stream ID for stream-scoped events, or `None` for connection-level events (`stream_id == 0`)."]
    #[inline]
    pub const fn stream_id(&self) -> Option<u32> {
        match *self {
            Self::WindowUpdate { stream_id, .. } | Self::AltSvc { stream_id, .. } | Self::ExtensionFrame { stream_id, .. } | Self::Ignored { stream_id, .. } => {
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
            | Self::Capsule { stream_id, .. }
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
    #[non_exhaustive] #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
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
    #[doc = "Creates a new [`H2Connection`] with an explicit `no_std` CSPRNG hash seed for HashDoS resistance parity with [`marbhttp_header_secure::HeaderMap::with_seed`]."]
    #[inline]
    pub fn with_seed(config: H2Config, seed: u64) -> Self {
        let mut conn = Self::new(config);
        conn.hpack = HpackDecoder::with_seed(conn.config.header_table_size, seed);
        conn.streams.set_hash_seed(seed);
        conn
    }
    #[doc = "Creates a new client-role [`H2Connection`]."]
    pub fn new_client(config: H2Config) -> Self {
        Self::new(config.with_role(H2Role::Client))
    }
    #[doc = "Creates a new client-role [`H2Connection`] with an explicit `no_std` CSPRNG hash seed."]
    #[inline]
    pub fn new_client_with_seed(config: H2Config, seed: u64) -> Self {
        Self::with_seed(config.with_role(H2Role::Client), seed)
    }
    #[doc = "Creates a new [`H2Connection`] with an explicit [`H2Role`]."]
    pub fn with_role(config: H2Config, role: H2Role) -> Self {
        Self::new(config.with_role(role))
    }
    #[doc = "Returns `true` if the internal stream table currently holds a heap-allocated multi-stream overflow buffer."]
    #[inline]
    pub fn has_stream_overflow(&self) -> bool {
        self.streams.has_overflow()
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
        self.send_request_inner(end_stream, out, OutboundHeaders::Pairs(headers))
    }
    #[cold]
    #[inline(never)]
    fn with_lowered_headers_spill<R>(prefix: &[(&[u8], &[u8])], headers: &marbhttp_header_secure::HeaderMap, skip_host: bool, f: impl FnOnce(&[(&[u8], &[u8])]) -> Result<R, H2Error>) -> Result<R, H2Error> {
        type HeapSpan<'a> = (Option<&'a [u8]>, usize, usize, &'a [u8]);
        let mut lower_buf = Vec::new();
        let mut spans: Vec<HeapSpan<'_>> = Vec::with_capacity(headers.len());
        for (name, value) in headers.iter() {
            if skip_host && name.eq_ignore_ascii_case(b"host") {
                continue;
            }
            if name.iter().any(u8::is_ascii_uppercase) {
                let off = lower_buf.len();
                lower_buf.extend(name.iter().map(u8::to_ascii_lowercase));
                spans.push((None, off, name.len(), value));
            } else {
                spans.push((Some(name), 0, 0, value));
            }
        }
        let mut pairs: Vec<(&[u8], &[u8])> = Vec::with_capacity(prefix.len() + spans.len());
        pairs.extend_from_slice(prefix);
        for &(borrowed, off, len, val) in &spans {
            pairs.push((borrowed.unwrap_or(&lower_buf[off..off + len]), val));
        }
        f(&pairs)
    }
    #[inline]
    fn with_lowered_headers<R>(prefix: &[(&[u8], &[u8])], headers: &marbhttp_header_secure::HeaderMap, skip_host: bool, f: impl FnOnce(&[(&[u8], &[u8])]) -> Result<R, H2Error>) -> Result<R, H2Error> {
        type StackSpan<'a> = (Option<&'a [u8]>, u16, u16, &'a [u8]);
        const STACK_PAIRS: usize = 32;
        const STACK_LOWER: usize = 512;
        let mut lower_buf = [0u8; STACK_LOWER];
        let mut lower_len = 0usize;
        let mut refs: [StackSpan<'_>; STACK_PAIRS] = [(None, 0, 0, &[]); STACK_PAIRS];
        let mut n = prefix.len();
        if n > STACK_PAIRS {
            return Self::with_lowered_headers_spill(prefix, headers, skip_host, f);
        }
        for (i, &(k, v)) in prefix.iter().enumerate() {
            refs[i] = (Some(k), 0, 0, v);
        }
        for (name, value) in headers.iter() {
            if skip_host && name.eq_ignore_ascii_case(b"host") {
                continue;
            }
            if n == STACK_PAIRS {
                return Self::with_lowered_headers_spill(prefix, headers, skip_host, f);
            }
            if name.iter().any(u8::is_ascii_uppercase) {
                if lower_len + name.len() > STACK_LOWER {
                    return Self::with_lowered_headers_spill(prefix, headers, skip_host, f);
                }
                for (i, &b) in name.iter().enumerate() {
                    lower_buf[lower_len + i] = b.to_ascii_lowercase();
                }
                refs[n] = (None, lower_len as u16, name.len() as u16, value);
                lower_len += name.len();
            } else {
                refs[n] = (Some(name), 0, 0, value);
            }
            n += 1;
        }
        let mut pairs: [(&[u8], &[u8]); STACK_PAIRS] = [(&[], &[]); STACK_PAIRS];
        for i in 0..n {
            let (borrowed, off, len, val) = refs[i];
            pairs[i] = (borrowed.unwrap_or(&lower_buf[off as usize..off as usize + len as usize]), val);
        }
        f(&pairs[..n])
    }
    #[doc = "Encodes a client request from a [`marbhttp_header_secure::RequestHead`] into `out`, returning the allocated odd stream ID."]
    pub fn send_request_head(&mut self, head: &marbhttp_header_secure::RequestHead, scheme: &[u8], authority: Option<&[u8]>, end_stream: bool, out: &mut (impl ByteSink + ?Sized)) -> Result<u32, H2Error> {
        ensure!(self.config.role == H2Role::Client, H2Error::ProtocolError);
        let auth = authority.or_else(|| head.headers().get(b"host"));
        let mut pre = [(&[][..], &[][..]); 4];
        let mut pn = 2usize;
        pre[0] = (b":method", head.method());
        pre[1] = (b":scheme", scheme);
        if let Some(a) = auth {
            pre[pn] = (b":authority", a);
            pn += 1;
        }
        pre[pn] = (b":path", head.target());
        pn += 1;
        Self::with_lowered_headers(&pre[..pn], head.headers(), authority.is_some(), |pairs| self.send_request_inner(end_stream, out, OutboundHeaders::Pairs(pairs)))
    }
    #[doc = "Encodes a client request with per-header [`IndexingMode`] control into `out`."]
    pub fn send_request_with_modes(&mut self, headers: &[(&[u8], &[u8], IndexingMode)], end_stream: bool, out: &mut (impl ByteSink + ?Sized)) -> Result<u32, H2Error> {
        ensure!(self.config.role == H2Role::Client, H2Error::ProtocolError);
        self.send_request_inner(end_stream, out, OutboundHeaders::Modes(headers))
    }
    #[doc = "Encodes a server `1xx` informational response into `out`."]
    pub fn send_informational_response(&mut self, stream_id: u32, headers: &[(&[u8], &[u8])], out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
        ensure!(self.config.role == H2Role::Server, H2Error::ProtocolError);
        let (_, (), written) = self.validate_and_write_headers(stream_id, false, H2OutboundKind::Response { informational: true, is_connect: false }, OutboundHeaders::Pairs(headers), out, |this, _| {
            this.writable_stream(stream_id, false).map(|_| ())
        })?;
        Ok(written)
    }
    #[doc = "Encodes a server final response (`HEADERS` + `CONTINUATION`) into `out`."]
    pub fn send_response(&mut self, stream_id: u32, headers: &[(&[u8], &[u8])], end_stream: bool, out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
        ensure!(self.config.role == H2Role::Server, H2Error::ProtocolError);
        self.send_response_inner(stream_id, end_stream, out, OutboundHeaders::Pairs(headers))
    }
    #[doc = "Encodes a server response from a [`marbhttp_header_secure::ResponseHead`] into `out`."]
    pub fn send_response_head(&mut self, stream_id: u32, head: &marbhttp_header_secure::ResponseHead, end_stream: bool, out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
        ensure!(self.config.role == H2Role::Server, H2Error::ProtocolError);
        let st = head.status();
        let status_bytes = [b'0' + ((st / 100) as u8), b'0' + (((st / 10) % 10) as u8), b'0' + ((st % 10) as u8)];
        let pre = [(b":status".as_slice(), status_bytes.as_slice())];
        Self::with_lowered_headers(&pre, head.headers(), false, |pairs| {
            if st < 200 {
                self.send_informational_response(stream_id, pairs, out)
            } else {
                self.send_response_inner(stream_id, end_stream, out, OutboundHeaders::Pairs(pairs))
            }
        })
    }
    #[doc = "Encodes a server final response with per-header [`IndexingMode`] control into `out`."]
    pub fn send_response_with_modes(&mut self, stream_id: u32, headers: &[(&[u8], &[u8], IndexingMode)], end_stream: bool, out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
        ensure!(self.config.role == H2Role::Server, H2Error::ProtocolError);
        self.send_response_inner(stream_id, end_stream, out, OutboundHeaders::Modes(headers))
    }
    #[doc = "Encodes trailing `HEADERS` (`END_STREAM`) into `out`."]
    pub fn send_trailers(&mut self, stream_id: u32, headers: &[(&[u8], &[u8])], out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
        self.send_trailers_inner(stream_id, out, OutboundHeaders::Pairs(headers))
    }
    #[doc = "Encodes trailing `HEADERS` with per-header [`IndexingMode`] control into `out`."]
    pub fn send_trailers_with_modes(&mut self, stream_id: u32, headers: &[(&[u8], &[u8], IndexingMode)], out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
        self.send_trailers_inner(stream_id, out, OutboundHeaders::Modes(headers))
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
        let empty = self.streams.is_empty();
        if let Some(t) = self.timers_mut_existing() {
            (t.idle_deadline_us, t.max_age_deadline_us) = (None, None);
            if last_stream_id < STREAM_ID_MASK {
                (t.graceful_shutdown_ping, t.graceful_shutdown_deadline_us) = (None, None);
                if empty {
                    t.max_age_grace_deadline_us = None;
                }
            }
        }
        Ok(w)
    }
    #[doc = "Phase 1 of RFC 9113 §6.8 graceful shutdown: sends `GOAWAY(2^31 - 1, NO_ERROR)` + `PING` and arms automatic Phase-2 `GOAWAY` on matching `PING ACK` or fallback timeout."]
    pub fn begin_graceful_shutdown(&mut self, ping_data: [u8; 8], out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
        let prev = self.local_goaway_last_stream_id;
        let prev_deadlines = self.timers().map(|t| (t.idle_deadline_us, t.max_age_deadline_us));
        let written = write_atomic(out, |out| self.send_goaway(STREAM_ID_MASK, ErrorCode::NoError, &[], out).and_then(|_| self.send_ping(ping_data, false, out)).map(|_| ())).inspect_err(|_| {
            self.local_goaway_last_stream_id = prev;
            if let (Some((idle_dl, age_dl)), Some(t)) = (prev_deadlines, self.timers_mut_existing()) {
                (t.idle_deadline_us, t.max_age_deadline_us) = (idle_dl, age_dl);
            }
        })?;
        let timeout = self.config.graceful_shutdown_timeout_us;
        let t = self.timers_mut();
        t.graceful_shutdown_ping = Some(ping_data);
        t.graceful_shutdown_deadline_us = if timeout > 0 { t.last_now_us.map(|now| now.saturating_add(timeout)) } else { None };
        Ok(written)
    }
    #[doc = "Phase 2 of RFC 9113 §6.8 graceful shutdown: sends `GOAWAY(last_remote_stream_id, NO_ERROR)`."]
    pub fn finish_graceful_shutdown(&mut self, out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
        let w = self.send_goaway(self.last_remote_stream_id, ErrorCode::NoError, &[], out)?;
        if let Some(t) = self.timers_mut_existing() {
            (t.graceful_shutdown_ping, t.graceful_shutdown_deadline_us) = (None, None);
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
    #[doc = "Returns the earliest active sans-IO timer deadline in microseconds (`SETTINGS ACK`, graceful-shutdown fallback, keep-alive `PING`, or connection rotation), if any."]
    #[inline]
    pub fn next_timeout_us(&self) -> Option<u64> {
        let t = self.timers()?;
        let ka_probe = if self.keep_alive_probing_enabled() { t.keep_alive_next_probe_us } else { None };
        let idle = if self.active_stream_count() == 0 && self.local_goaway_last_stream_id == GOAWAY_NONE { t.idle_deadline_us } else { None };
        let max_age = if self.local_goaway_last_stream_id == GOAWAY_NONE { t.max_age_deadline_us } else { None };
        let grace = if !self.is_drained() { t.max_age_grace_deadline_us } else { None };
        [t.settings_deadline_us, t.graceful_shutdown_deadline_us, t.keep_alive_ping_deadline_us, ka_probe, idle, max_age, grace].into_iter().flatten().min()
    }
    #[doc = "Returns a zero-allocation iterator over all currently active `(stream_id, StreamState)` pairs."]
    #[inline]
    pub fn active_streams(&self) -> ActiveStreams<'_> {
        ActiveStreams { streams: &self.streams, cur: self.streams.active_head(), remaining: self.streams.len() }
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
    #[doc = "Records peer/transport activity at `now_us`, updating the monotonic clock, refilling the Rapid Reset token bucket, and resetting the idle keep-alive probe and idle rotation deadlines when configured."]
    #[inline]
    pub fn record_activity(&mut self, now_us: u64) {
        let now = self.note_now_us(now_us);
        let (interval, is_srv, idle_us, no_goaway, empty) =
            (self.config.keep_alive_interval_us, self.config.role == H2Role::Server, self.config.max_connection_idle_us, self.local_goaway_last_stream_id == GOAWAY_NONE, self.active_stream_count() == 0);
        if interval > 0 || (is_srv && idle_us > 0 && empty && no_goaway) {
            let t = self.timers_mut();
            if interval > 0 && t.keep_alive_ping_deadline_us.is_none() {
                t.keep_alive_next_probe_us = Some(now.saturating_add(interval));
            }
            if is_srv && idle_us > 0 && empty && no_goaway {
                t.idle_deadline_us = Some(now.saturating_add(idle_us));
            }
        }
    }
    #[doc = "Drives sans-IO `SETTINGS ACK` timeout, Phase-2 graceful-shutdown fallback, keep-alive `PING` probing/ACK timeout, and server idle/max-age connection rotation at `now_us`, writing any emitted frames into `out`."]
    pub fn poll_timers(&mut self, now_us: u64, out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
        let now = self.note_now_us(now_us);
        let (s_to, ka_int, ka_to) = (self.config.settings_ack_timeout_us, self.config.keep_alive_interval_us, self.config.keep_alive_timeout_us);
        if s_to > 0 {
            if self.pending_settings_acks() > 0 {
                let dl = *self.timers_mut().settings_deadline_us.get_or_insert_with(|| now.saturating_add(s_to));
                ensure!(now < dl, H2Error::SettingsTimeout);
            } else if let Some(t) = self.timers_mut_existing() {
                t.settings_deadline_us = None;
            }
        }
        let ka_ping_dl = self.timers().and_then(|t| t.keep_alive_ping_deadline_us);
        if let Some(dl) = ka_ping_dl {
            ensure!(now < dl, H2Error::KeepAliveTimeout);
        }
        if self.is_drained() {
            if let Some(t) = self.timers_mut_existing() {
                t.max_age_grace_deadline_us = None;
            }
        } else if let Some(dl) = self.timers().and_then(|t| t.max_age_grace_deadline_us) {
            ensure!(now < dl, H2Error::ConnectionAgeGraceExpired);
        }
        let do_shutdown = self.timers().and_then(|t| t.graceful_shutdown_deadline_us).is_some_and(|dl| now >= dl);
        let do_max_age = !do_shutdown && self.local_goaway_last_stream_id == GOAWAY_NONE && self.timers().and_then(|t| t.max_age_deadline_us).is_some_and(|dl| now >= dl);
        let do_idle = !do_shutdown && !do_max_age && self.local_goaway_last_stream_id == GOAWAY_NONE && self.active_stream_count() == 0 && self.timers().and_then(|t| t.idle_deadline_us).is_some_and(|dl| now >= dl);
        let ka_probe = if ka_ping_dl.is_none() && self.keep_alive_probing_enabled() {
            let probe_at = *self.timers_mut().keep_alive_next_probe_us.get_or_insert_with(|| now.saturating_add(ka_int));
            if now >= probe_at {
                let seq = self.timers().map_or(0, |t| t.keep_alive_seq).wrapping_add(1);
                Some((seq, (0x4B41_0000_0000_0000u64 | (seq & 0x0000_FFFF_FFFF_FFFF)).to_be_bytes()))
            } else {
                None
            }
        } else {
            if ka_ping_dl.is_none()
                && ka_int > 0
                && let Some(t) = self.timers_mut_existing()
            {
                t.keep_alive_next_probe_us = Some(now.saturating_add(ka_int));
            }
            None
        };
        if !do_shutdown && !do_max_age && !do_idle && ka_probe.is_none() {
            return Ok(0);
        }
        let prev_goaway = self.local_goaway_last_stream_id;
        let prev_gs = self.timers().map(|t| (t.graceful_shutdown_ping, t.graceful_shutdown_deadline_us, t.idle_deadline_us, t.max_age_deadline_us, t.max_age_grace_deadline_us, t.rotation_ping_seq));
        let rot_ping = if do_max_age {
            let seq = self.timers().map_or(0, |t| t.rotation_ping_seq).wrapping_add(1);
            Some((seq, (0x4147_4500_0000_0000u64 | (seq & 0x0000_FFFF_FFFF_FFFF)).to_be_bytes()))
        } else {
            None
        };
        let written = write_atomic(out, |out| -> Result<(), H2Error> {
            if do_shutdown || do_idle {
                self.finish_graceful_shutdown(out)?;
            } else if let Some((_, opaque)) = rot_ping {
                self.begin_graceful_shutdown(opaque, out)?;
            }
            if let Some((_, opaque)) = ka_probe {
                self.send_ping(opaque, false, out)?;
            }
            Ok(())
        })
        .inspect_err(|_| {
            self.local_goaway_last_stream_id = prev_goaway;
            if let (Some((ping, dl, idle_dl, age_dl, grace_dl, rot_seq)), Some(t)) = (prev_gs, self.timers_mut_existing()) {
                (t.graceful_shutdown_ping, t.graceful_shutdown_deadline_us, t.idle_deadline_us, t.max_age_deadline_us, t.max_age_grace_deadline_us, t.rotation_ping_seq) = (ping, dl, idle_dl, age_dl, grace_dl, rot_seq);
            }
        })?;
        if let Some((seq, _)) = rot_ping {
            let grace = self.config.max_connection_age_grace_us;
            let t = self.timers_mut();
            t.rotation_ping_seq = seq;
            (t.max_age_deadline_us, t.idle_deadline_us) = (None, None);
            if grace > 0 {
                t.max_age_grace_deadline_us = Some(now.saturating_add(grace));
            }
        }
        if let Some((seq, opaque)) = ka_probe {
            let t = self.timers_mut();
            t.keep_alive_seq = seq;
            (t.keep_alive_opaque, t.keep_alive_ping_deadline_us, t.keep_alive_next_probe_us) = (opaque, (ka_to > 0).then(|| now.saturating_add(ka_to)), (ka_to == 0).then(|| now.saturating_add(ka_int)));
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
        if let Some(c) = self.cold.as_deref_mut() {
            if !c.stream_recv_windows.is_empty() {
                c.stream_recv_windows.remove(sid as u64);
            }
            if let Some(cap) = c.capsules.as_deref_mut() {
                if !cap.capsule_readers.is_empty()
                    && let Some(r) = cap.capsule_readers.remove(sid as u64)
                {
                    cap.capsule_buffered_bytes = cap.capsule_buffered_bytes.saturating_sub(r.buffered_len());
                }
                if !cap.pending_eof_capsules.is_empty() {
                    cap.take_pending_eof(sid);
                }
            }
        }
    }
    #[cold]
    #[inline(never)]
    fn on_streams_empty_cold(&mut self) {
        let is_drained = self.is_drained();
        let (is_srv, idle_us, no_goaway) = (self.config.role == H2Role::Server, self.config.max_connection_idle_us, self.local_goaway_last_stream_id == GOAWAY_NONE);
        if let Some(t) = self.timers_mut_existing() {
            if is_drained {
                t.max_age_grace_deadline_us = None;
            } else if is_srv
                && idle_us > 0
                && no_goaway
                && let Some(now) = t.last_now_us
            {
                t.idle_deadline_us = Some(now.saturating_add(idle_us));
            }
        }
    }
    #[inline(always)]
    fn remove_stream_slot(&mut self, slot: u32) {
        if self.cold.is_some() {
            let sid = self.streams.get_slot(slot).sid;
            self.queues.remove_slot(&mut self.streams, slot);
            self.clear_stream_recv_window_cold(sid);
            if self.streams.is_empty() {
                self.on_streams_empty_cold();
            }
        } else {
            self.queues.remove_slot(&mut self.streams, slot);
        }
    }
    #[inline(always)]
    fn remove_stream(&mut self, sid: u32) -> bool {
        let removed = self.queues.remove_stream(&mut self.streams, sid);
        if removed && self.cold.is_some() {
            self.clear_stream_recv_window_cold(sid);
            if self.streams.is_empty() {
                self.on_streams_empty_cold();
            }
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
    fn note_now_us(&mut self, now_us: u64) -> u64 {
        let (s_to, gs_to, is_srv, idle_us, age_us, jitter_pct, active_cnt, no_goaway) = (
            self.config.settings_ack_timeout_us,
            self.config.graceful_shutdown_timeout_us,
            self.config.role == H2Role::Server,
            self.config.max_connection_idle_us,
            self.config.max_connection_age_us,
            self.config.max_connection_age_jitter_pct.min(50),
            self.active_stream_count(),
            self.local_goaway_last_stream_id == GOAWAY_NONE,
        );
        let c = self.cold_mut();
        let has_pending_settings = !c.pending_local_settings.is_empty();
        let t = c.timers_mut();
        let now = t.last_now_us.map_or(now_us, |p| p.max(now_us));
        t.last_now_us = Some(now);
        if s_to > 0 && has_pending_settings && t.settings_deadline_us.is_none() {
            t.settings_deadline_us = Some(now.saturating_add(s_to));
        }
        if gs_to > 0 && t.graceful_shutdown_ping.is_some() && t.graceful_shutdown_deadline_us.is_none() {
            t.graceful_shutdown_deadline_us = Some(now.saturating_add(gs_to));
        }
        if is_srv && age_us > 0 && !t.max_age_armed {
            t.max_age_armed = true;
            if no_goaway {
                let dur = if jitter_pct == 0 {
                    age_us
                } else {
                    let max_j = ((age_us as u128) * (jitter_pct as u128)) / 100;
                    let seed = next_seed32();
                    let off = if max_j == 0 { 0 } else { (((seed & 0x7FFF_FFFF) as u128) % (max_j + 1)) as u64 };
                    if (seed & 0x8000_0000) != 0 {
                        age_us.saturating_sub(off)
                    } else {
                        age_us.saturating_add(off)
                    }
                };
                t.max_age_deadline_us = Some(now.saturating_add(dur));
            }
        }
        if is_srv && idle_us > 0 && active_cnt == 0 && no_goaway && t.idle_deadline_us.is_none() {
            t.idle_deadline_us = Some(now.saturating_add(idle_us));
        }
        if self.rst_stream_count > 0 {
            self.refill_rst_bucket();
        }
        now
    }
    #[cold]
    #[inline(never)]
    fn refill_rst_bucket(&mut self) {
        let (cap, win) = (self.config.max_rst_stream_per_conn, self.config.rst_stream_window_us);
        if self.rst_stream_count == 0 || cap == 0 || win == 0 {
            return;
        }
        let Some(c) = self.cold.as_deref_mut() else { return };
        let Some(t) = c.timers.as_deref_mut() else { return };
        let Some(now) = t.last_now_us else { return };
        let Some(last) = t.rst_bucket_last_us else {
            t.rst_bucket_last_us = Some(now);
            return;
        };
        let elapsed = now.saturating_sub(last);
        if elapsed == 0 {
            return;
        }
        let total = (elapsed as u128).saturating_mul(cap as u128).saturating_add(t.rst_refill_rem_us as u128);
        let refilled = total / (win as u128);
        t.rst_bucket_last_us = Some(now);
        if refilled >= self.rst_stream_count as u128 {
            (self.rst_stream_count, c.clean_stream_completions, t.rst_refill_rem_us) = (0, 0, 0);
        } else {
            self.rst_stream_count -= refilled as u32;
            t.rst_refill_rem_us = (total % (win as u128)) as u64;
        }
    }
    #[cold]
    #[inline(never)]
    fn record_rst_event(&mut self) -> Result<(), H2Error> {
        if self.rst_stream_count > 0 {
            self.refill_rst_bucket();
        }
        if self.rst_stream_count == 0
            && let Some(t) = self.timers_mut_existing()
        {
            (t.rst_bucket_last_us, t.rst_refill_rem_us) = (t.last_now_us, 0);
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
            && let Some(t) = c.timers.as_deref_mut()
            && t.settings_deadline_us.is_none()
            && let Some(now) = t.last_now_us
        {
            t.settings_deadline_us = Some(now.saturating_add(s_to));
        }
    }
    #[cold]
    #[inline(never)]
    fn cold_mut(&mut self) -> &mut ColdQueues {
        let seed = self.streams.hash_seed();
        self.cold.get_or_insert_with(|| Box::new(ColdQueues::new_with_seed(seed)))
    }
    #[inline(always)]
    fn timers(&self) -> Option<&TimerState> {
        self.cold.as_deref().and_then(|c| c.timers.as_deref())
    }
    #[inline(always)]
    fn timers_mut_existing(&mut self) -> Option<&mut TimerState> {
        self.cold.as_deref_mut().and_then(|c| c.timers.as_deref_mut())
    }
    #[inline]
    fn timers_mut(&mut self) -> &mut TimerState {
        self.cold_mut().timers_mut()
    }
    #[cold]
    #[inline(never)]
    fn record_local_reset(&mut self, sid: u32) {
        self.cold_mut().local_reset_streams.insert(sid as u64, MAX_LOCAL_RESET_STREAMS);
    }
    #[cold]
    #[inline(never)]
    fn record_peer_reset(&mut self, sid: u32) {
        self.cold_mut().peer_reset_streams.insert(sid as u64, MAX_LOCAL_RESET_STREAMS);
    }
    #[inline]
    fn is_locally_reset(&self, sid: u32) -> bool {
        self.cold.as_deref().is_some_and(|c| c.local_reset_streams.contains(sid as u64))
    }
    #[inline]
    fn closed_stream_error(&self, sid: u32) -> Option<H2Error> {
        if self.is_locally_reset(sid) {
            None
        } else if self.cold.as_deref().is_some_and(|c| c.peer_reset_streams.contains(sid as u64)) {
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
        let cap = self.streams.len().saturating_mul(2).max(256);
        let c = self.cold_mut();
        if c.window_epoch <= 1 {
            c.window_epoch = ((next_seed32() as u64) << 32) | 1;
        }
        c.window_epoch = c.window_epoch.wrapping_add(1);
        let ep = c.window_epoch;
        if sid == 0 {
            c.unblocked_log.clear();
        } else if c.unblocked_log.len() >= cap {
            c.unblocked_log.pop_front();
        }
        c.unblocked_log.push_back((ep, sid));
    }
    #[inline]
    pub(crate) fn for_each_unblocked_since(&self, since: u64, mut f: impl FnMut(u32)) -> bool {
        let cur_epoch = self.window_epoch();
        let diff = cur_epoch.wrapping_sub(since);
        if diff == 0 {
            return true;
        }
        let Some(c) = self.cold.as_deref() else { return false };
        if (c.unblocked_log.len() as u64) < diff {
            return false;
        }
        let start = c.unblocked_log.len() - (diff as usize);
        for &(ep, sid) in c.unblocked_log.range(start..) {
            if sid == 0 || ep.wrapping_sub(since).wrapping_sub(1) >= diff {
                return false;
            }
            f(sid);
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
        let (cap, default_cap, seed) = (self.remote_header_table_size as usize, DEFAULT_HEADER_TABLE_SIZE.min(self.effective_encoder_header_table_size()), self.hpack.hash_seed());
        let (pmin, pfin) = self.cold.as_deref_mut().map_or((None, None), |c| (c.outbound_pending_min.take(), c.outbound_pending_final.take()));
        self.outbound.get_or_insert_with(|| {
            let init_cap = if pmin.is_some() { default_cap } else { cap };
            let mut hpack = if seed != 0 { HpackEncoder::with_seed(init_cap, seed) } else { HpackEncoder::new(init_cap) };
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
    #[inline]
    fn validate_and_write_headers<'a, T>(
        &mut self, stream_id: u32, end_stream: bool, kind: H2OutboundKind, headers: OutboundHeaders<'a>, out: &mut (impl ByteSink + ?Sized), mut check_precond: impl FnMut(&Self, H2OutboundMeta) -> Result<T, H2Error>,
    ) -> Result<(H2OutboundMeta, T, usize), H2Error> {
        let (max_f, max_list, sec_cfg) = (self.remote_max_frame_size, self.remote_max_header_list_size, self.config.header_security);
        let mut val = H2OutboundValidator::new(kind, max_list, &sec_cfg);
        let mut prefix_n = 0usize;
        let mut prefix_bytes = [0u8; 64];
        if let OutboundHeaders::Pairs(h) = headers
            && h.len() <= max_f as usize
            && let Some(ob) = self.outbound.as_ref()
        {
            let start = out.len();
            if let Some(dst) = out.try_claim_slice(FRAME_HEADER_LEN + h.len()) {
                match ob.hpack.try_encode_warm_indexed_validated(h, &mut dst[FRAME_HEADER_LEN..], |n, v| val.push(n, v)) {
                    Ok(Ok(n)) => match val.finish().and_then(|meta| check_precond(self, meta).map(|t| (meta, t))) {
                        Ok((meta, t)) => {
                            let mut hdr = [0u8; FRAME_HEADER_LEN];
                            FrameHeader { length: n as u32, frame_type: FrameType::Headers, flags: 0x04 | u8::from(end_stream), stream_id }.encode(&mut hdr)?;
                            dst[..FRAME_HEADER_LEN].copy_from_slice(&hdr);
                            if let Some(t) = self.timers_mut_existing() {
                                t.reset_ping_strikes = true;
                            }
                            return Ok((meta, t, FRAME_HEADER_LEN + n));
                        }
                        Err(e) => {
                            out.truncate(start);
                            return Err(e);
                        }
                    },
                    Ok(Err(p)) => {
                        if p <= prefix_bytes.len() {
                            prefix_bytes[..p].copy_from_slice(&dst[FRAME_HEADER_LEN..FRAME_HEADER_LEN + p]);
                            prefix_n = p;
                        } else {
                            val = H2OutboundValidator::new(kind, max_list, &sec_cfg);
                        }
                        out.truncate(start);
                    }
                    Err(e) => {
                        out.truncate(start);
                        return Err(e);
                    }
                }
            }
        }
        match headers {
            OutboundHeaders::Pairs(h) => {
                for &(n, v) in &h[prefix_n..] {
                    val.push(n, v)?;
                }
            }
            OutboundHeaders::Modes(h) => {
                for &(n, v, _) in &h[prefix_n..] {
                    val.push(n, v)?;
                }
            }
        }
        let meta = val.finish()?;
        let extra = check_precond(self, meta)?;
        let (had_outbound, (saved_min, saved_fin)) = (self.outbound.is_some(), self.cold.as_deref().map_or((None, None), |c| (c.outbound_pending_min, c.outbound_pending_final)));
        let ob = self.ensure_outbound();
        ob.buf.clear();
        ob.buf.extend_from_slice(&[0u8; FRAME_HEADER_LEN]);
        if prefix_n > 0 {
            ob.buf.extend_from_slice(&prefix_bytes[..prefix_n]);
        }
        let deferred = if out.is_unbounded() {
            ob.hpack.encode_prevalidated_direct(headers, prefix_n, &mut ob.buf);
            None
        } else {
            Some(ob.hpack.encode_prevalidated_deferred(headers, prefix_n, &mut ob.buf))
        };
        let payload_len = ob.buf.len() - FRAME_HEADER_LEN;
        let write_res = if payload_len <= max_f as usize {
            let mut hdr = [0u8; FRAME_HEADER_LEN];
            FrameHeader { length: payload_len as u32, frame_type: FrameType::Headers, flags: 0x04 | u8::from(end_stream), stream_id }
                .encode(&mut hdr)
                .and_then(|()| {
                    ob.buf[..FRAME_HEADER_LEN].copy_from_slice(&hdr);
                    out.try_extend_from_slice(&ob.buf).map_err(H2Error::from)
                })
                .map(|()| ob.buf.len())
        } else {
            write_header_frames(stream_id, end_stream, &ob.buf[FRAME_HEADER_LEN..], max_f, out)
        };
        match write_res {
            Ok(w) => {
                if let Some(log) = deferred {
                    ob.hpack.commit_tx_log(&log);
                }
                ob.hpack.commit_pending_size_updates();
                if let Some(t) = self.timers_mut_existing() {
                    t.reset_ping_strikes = true;
                }
                Ok((meta, extra, w))
            }
            Err(e) => {
                if !had_outbound {
                    self.outbound = None;
                }
                if let Some(c) = self.cold.as_deref_mut() {
                    (c.outbound_pending_min, c.outbound_pending_final) = (saved_min, saved_fin);
                }
                Err(e)
            }
        }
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
        let start = self.cold.as_deref().map_or(0, |c| c.goaway_aborted_streams.len());
        let mut cur = self.streams.active_head();
        while let Some(slot) = cur {
            cur = self.streams.next_active(slot);
            let sid = self.streams.get_slot(slot).sid;
            if self.is_local_initiated(sid) && sid > last_stream_id {
                self.remove_stream_slot(slot);
                self.cold_mut().goaway_aborted_streams.push(sid);
            }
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
        if let Some(t) = self.timers_mut_existing() {
            t.idle_deadline_us = None;
        }
        Ok(())
    }
    #[inline]
    fn close_stream_side_slot(&mut self, slot: u32, expected_other: StreamState, next_state: StreamState) {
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
    fn close_stream_side(&mut self, stream_id: u32, expected_other: StreamState, next_state: StreamState) {
        if let Some(slot) = self.streams.slot_of(stream_id) {
            self.close_stream_side_slot(slot, expected_other, next_state);
        }
    }
    #[inline]
    fn writable_stream_slot(&self, stream_id: u32, expect_headers_sent: bool) -> Result<u32, H2Error> {
        let slot = self.streams.slot_of(stream_id).ok_or(if self.is_known_closed(stream_id) { H2Error::StreamClosed } else { H2Error::ProtocolError })?;
        let e = self.streams.get_slot(slot);
        ensure!(matches!(e.state, StreamState::Open | StreamState::HalfClosedRemote), H2Error::StreamClosed);
        ensure!(e.local_headers_sent() == expect_headers_sent, H2Error::ProtocolError);
        Ok(slot)
    }
    #[inline]
    fn writable_stream(&self, stream_id: u32, expect_headers_sent: bool) -> Result<&StreamEntry, H2Error> {
        self.writable_stream_slot(stream_id, expect_headers_sent).map(|slot| self.streams.get_slot(slot))
    }
    #[inline(always)]
    fn commit_remote_settings(&mut self, st: RemoteSettingsState) {
        (self.remote_max_concurrent_streams, self.remote_initial_window_size, self.remote_max_frame_size, self.remote_max_header_list_size) = (st.mcs, st.iws, st.mfs, st.mhls);
        self.set_opt_bool_flag(F_REM_NO_PRIO_SET, F_REM_NO_PRIO_VAL, st.nrp);
        self.set_flag(F_REM_EXT_CONNECT, st.ecp);
        if let (Some(min_c), Some(fin_c)) = (st.hts_min, st.hts_final) {
            self.apply_remote_hts(st.peer_hts, min_c, fin_c, st.hts_shrunk);
        }
    }
    #[doc = "Accepts a cleartext HTTP/1.1 `Upgrade: h2c` request from raw wire bytes (RFC 7540 §3.2)."]
    pub fn from_h2c_upgrade(config: H2Config, raw: &[u8]) -> Result<(Self, H2RequestHead, usize), H2Error> {
        ensure!(config.allow_h2c_upgrade, H2Error::H2cUpgradeDisabled);
        ensure!(config.role == H2Role::Server, H2Error::ProtocolError);
        ensure!(config.max_concurrent_streams > 0, H2Error::MaxConcurrentStreamsExceeded);
        let max_frame_size = config.max_frame_size.clamp(MIN_MAX_FRAME_SIZE, MAX_MAX_FRAME_SIZE);
        let eff_enc_hts = config.encoder_header_table_size.unwrap_or(config.header_table_size);
        let pre = pre_parse_h2c_upgrade(raw, &config, max_frame_size, eff_enc_hts)?;
        let mut conn = Self::new(config);
        let head = materialize_h2c_scratch(raw, &pre, &mut conn.scratch)?;
        conn.last_remote_stream_id = 1;
        conn.commit_remote_settings(pre.settings);
        if let Some(exts) = pre.ext_settings {
            let c = conn.cold_mut();
            for (id, val) in exts {
                c.record_remote_ext_setting(id, val);
            }
        }
        let method = if pre.method == b"HEAD" { RequestMethod::Head } else { RequestMethod::Other };
        conn.queues.insert_first(
            &mut conn.streams,
            StreamEntry::new_fast(
                1,
                conn.active_initial_window_size,
                pre.settings.iws,
                StreamInit { state: StreamState::HalfClosedRemote, expected: head.content_length, out_expected: None, headers_received: true, local_headers_sent: false, method, priority: pre.priority },
            ),
        );
        Ok((conn, head, pre.consumed))
    }
    #[cold]
    #[inline(never)]
    fn apply_remote_hts(&mut self, peer_hts: usize, min_c: usize, fin_c: usize, hts_shrunk: bool) {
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
    #[inline]
    fn effective_stream_initial_window_size(&self) -> u32 {
        self.cold.as_deref().and_then(|c| c.pending_local_settings.iter().rev().find_map(|p| p.initial_window_size.map(|(_, _, f)| f))).unwrap_or(self.active_initial_window_size)
    }
    #[doc = "Resizes local `SETTINGS_INITIAL_WINDOW_SIZE` safely within RFC 9113 §6.9.2 bounds, emitting a `SETTINGS` frame when changed."]
    pub fn set_stream_recv_window_target(&mut self, target: u32, out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
        let base = self.effective_stream_initial_window_size();
        let safe = clamp_stream_window_target(target, base, self.active_initial_window_size, &self.streams);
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
        let now = self.note_now_us(now_us);
        let w = self.send_ping(opaque_data, false, out)?;
        self.timers_mut().bdp.start_ping(now, opaque_data);
        Ok(w)
    }
    #[doc = "Transactionally processes a matching `PING ACK` at `now_us` for BDP auto-tuning up to `max_window`."]
    pub fn on_bdp_ping_ack(&mut self, opaque_data: [u8; 8], now_us: u64, max_window: u32, out: &mut (impl ByteSink + ?Sized)) -> Result<Option<u32>, H2Error> {
        let now = self.note_now_us(now_us);
        let Some((ping_sent_us, bytes)) = self.timers().and_then(|t| t.bdp.match_ack(opaque_data)) else { return Ok(None) };
        let plan = BdpAckPlan::compute(
            bytes,
            max_window,
            self.conn_window_snapshot(),
            self.config.bdp_auto_tune_stream_window.then(|| (self.effective_stream_initial_window_size(), self.active_initial_window_size)),
            &self.streams,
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
        if let Some(t) = self.timers_mut_existing() {
            t.bdp.complete_ack(ping_sent_us, now);
        }
        Ok(plan.effective_target())
    }
    #[doc = "Returns the most recent PING-RTT sample in microseconds recorded by [`Self::on_bdp_ping_ack`]."]
    #[inline]
    pub fn last_rtt_us(&self) -> Option<u64> {
        self.timers().and_then(|t| t.bdp.last_rtt_us())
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
    #[inline(always)]
    fn plan_window_release(total: u32, active: u32, target: u32, threshold: u32) -> (u32, u32, bool) {
        let absorb = total.min(active.saturating_sub(target));
        let replenish = total - absorb;
        let eff_thresh = if threshold == 0 { 0 } else { threshold.min(((active - absorb) / 2).max(1)) };
        (absorb, replenish, replenish > 0 && (eff_thresh == 0 || replenish >= eff_thresh))
    }
    fn release_capacity_inner(&mut self, stream_id: u32, consumed: u32, threshold: u32, out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
        let active_conn = self.active_conn_recv_window();
        let (absorb, replenish_conn, emit_conn) = Self::plan_window_release(self.pending_conn_release().saturating_add(consumed), active_conn, self.config.initial_connection_window_size, threshold);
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
        let (stream_absorb, replenish_stream, want_stream) = Self::plan_window_release(total_stream, stream_active, stream_target, threshold);
        let emit_stream = stream_can_recv && want_stream;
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
    fn send_request_inner(&mut self, end_stream: bool, out: &mut (impl ByteSink + ?Sized), headers: OutboundHeaders<'_>) -> Result<u32, H2Error> {
        let sid = self.next_local_stream_id;
        let (meta, (), _) = self.validate_and_write_headers(sid, end_stream, H2OutboundKind::Request { allow_connect_proto: self.remote_enable_connect_protocol() }, headers, out, |this, meta| {
            ensure!(sid <= STREAM_ID_MASK, H2Error::InvalidStreamId);
            ensure!(this.remote_goaway_last_stream_id == GOAWAY_NONE, H2Error::RefusedStream);
            ensure!(!(end_stream && meta.content_length.is_some_and(|cl| cl != 0)), H2Error::ContentLengthMismatch);
            let max_out = this.remote_max_concurrent_streams.map_or(this.config.max_local_concurrent_streams, |m| m.min(this.config.max_local_concurrent_streams));
            ensure!(this.active_stream_count() < max_out as usize, H2Error::MaxConcurrentStreamsExceeded);
            Ok(())
        })?;
        (self.next_local_stream_id, self.last_local_stream_id) = (sid.saturating_add(2), sid);
        self.insert_stream(
            sid,
            StreamInit {
                state: if end_stream { StreamState::HalfClosedLocal } else { StreamState::Open },
                expected: None,
                out_expected: meta.content_length,
                headers_received: false,
                local_headers_sent: true,
                method: meta.method,
                priority: StreamPriority::default(),
            },
        )?;
        if meta.is_ext_connect
            && let Some(e) = self.streams.get_mut(sid)
        {
            e.set_ext_connect(true);
        }
        Ok(sid)
    }
    fn send_response_inner(&mut self, stream_id: u32, end_stream: bool, out: &mut (impl ByteSink + ?Sized), headers: OutboundHeaders<'_>) -> Result<usize, H2Error> {
        let is_c = self.streams.get(stream_id).is_some_and(|e| e.request_method() == RequestMethod::Connect);
        let (meta, expected, w) = self.validate_and_write_headers(stream_id, end_stream, H2OutboundKind::Response { informational: false, is_connect: is_c }, headers, out, |this, meta| {
            let method = this.writable_stream(stream_id, false)?.request_method();
            let expected = expected_response_body_len(meta.status, meta.content_length, method);
            ensure!(!(end_stream && expected.is_some_and(|cl| cl != 0)), H2Error::ContentLengthMismatch);
            Ok(expected)
        })?;
        if let Some(e) = self.streams.get_mut(stream_id) {
            e.set_local_headers_sent();
            e.set_out_body_expected(expected);
            if meta.status >= 300 && e.request_method() == RequestMethod::Connect {
                e.flags &= !FLAG_METHOD_MASK;
                e.set_ext_connect(false);
            }
        }
        if end_stream {
            self.close_local(stream_id);
        }
        Ok(w)
    }
    fn send_trailers_inner(&mut self, stream_id: u32, out: &mut (impl ByteSink + ?Sized), headers: OutboundHeaders<'_>) -> Result<usize, H2Error> {
        let (_, (), w) = self.validate_and_write_headers(stream_id, true, H2OutboundKind::Trailers, headers, out, |this, _| {
            let e = this.writable_stream(stream_id, true)?;
            ensure!(e.request_method() != RequestMethod::Connect, H2Error::ProtocolError);
            e.finish_out_body()
        })?;
        self.close_local(stream_id);
        Ok(w)
    }
    fn write_data_slice(&mut self, stream_id: u32, slot: u32, slice: &[u8], end_stream: bool, out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
        self.write_data_parts(stream_id, slot, slice, &[], end_stream, out)
    }
    fn write_data_parts(&mut self, stream_id: u32, slot: u32, p0: &[u8], p1: &[u8], end_stream: bool, out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
        let max_f = self.remote_max_frame_size as usize;
        let total = p0.len().checked_add(p1.len()).ok_or(H2Error::FrameSizeError)?;
        let written = write_atomic(out, |out| -> Result<(), H2Error> {
            if total == 0 {
                encode_frame(&Frame::Data { stream_id, end_stream, data: &[], pad_len: 0 }, out)?;
            } else if p1.is_empty() {
                let mut rem = p0;
                while !rem.is_empty() {
                    let (chunk, next) = rem.split_at(rem.len().min(max_f));
                    encode_frame(&Frame::Data { stream_id, end_stream: end_stream && next.is_empty(), data: chunk, pad_len: 0 }, out)?;
                    rem = next;
                }
            } else if total <= max_f {
                let hdr = FrameHeader { length: total as u32, frame_type: FrameType::Data, flags: if end_stream { FrameFlags::END_STREAM } else { 0 }, stream_id };
                hdr.encode_into(out)?;
                if !p0.is_empty() {
                    out.try_extend_from_slice(p0)?;
                }
                out.try_extend_from_slice(p1)?;
            } else {
                let mut r0 = p0;
                let mut r1 = p1;
                while !r0.is_empty() || !r1.is_empty() {
                    let take0 = r0.len().min(max_f);
                    let take1 = r1.len().min(max_f - take0);
                    let flen = take0 + take1;
                    let is_last = take0 == r0.len() && take1 == r1.len();
                    let hdr = FrameHeader { length: flen as u32, frame_type: FrameType::Data, flags: if end_stream && is_last { FrameFlags::END_STREAM } else { 0 }, stream_id };
                    hdr.encode_into(out)?;
                    if take0 > 0 {
                        out.try_extend_from_slice(&r0[..take0])?;
                        r0 = &r0[take0..];
                    }
                    if take1 > 0 {
                        out.try_extend_from_slice(&r1[..take1])?;
                        r1 = &r1[take1..];
                    }
                }
            }
            Ok(())
        })?;
        if let Some(t) = self.timers_mut_existing() {
            t.reset_ping_strikes = true;
        }
        if total > 0 {
            let len = total as i32;
            self.conn_send_window -= len;
            let e = self.streams.get_slot_mut(slot);
            e.send_window -= len;
            e.advance_out_body(total);
            let (u, dep, inc) = (e.priority.urgency.min(7) as usize, e.send_window <= 0, e.priority.incremental);
            if !end_stream {
                let e = self.streams.get_slot(slot);
                let (rw, rr) = (
                    inc && (self.queues.is_lazy_u3() && self.streams.len() > 1 || e.links[QUEUE_WRITABLE].next != SLOT_NONE && e.is_linked(QUEUE_WRITABLE)),
                    inc && e.links[QUEUE_READY].next != SLOT_NONE && e.is_linked(QUEUE_READY),
                );
                self.queues.on_data_sent_slot(&mut self.streams, slot, u, dep, rw, rr);
            }
        }
        if end_stream {
            self.close_stream_side_slot(slot, StreamState::HalfClosedRemote, StreamState::HalfClosedLocal);
        }
        Ok(written)
    }
    #[doc = "Encodes `DATA` frame(s) respecting peer `max_frame_size` and deducting connection & stream send windows."]
    pub fn send_data(&mut self, stream_id: u32, data: &[u8], end_stream: bool, out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
        let slot = self.writable_stream_slot(stream_id, true)?;
        let e = self.streams.get_slot(slot);
        e.check_out_body(data.len(), end_stream)?;
        let send_win = e.send_window as i64;
        ensure!(data.is_empty() || ((data.len() as i64) <= (self.conn_send_window as i64) && (data.len() as i64) <= send_win), H2Error::FlowControlError);
        self.write_data_slice(stream_id, slot, data, end_stream, out)
    }
    #[doc = "Encodes as much of `data` as fits in available send windows, returning `(payload_bytes_sent, wire_bytes_written)`."]
    pub fn send_data_partial(&mut self, stream_id: u32, data: &[u8], end_stream: bool, out: &mut (impl ByteSink + ?Sized)) -> Result<(usize, usize), H2Error> {
        let slot = self.writable_stream_slot(stream_id, true)?;
        let e = self.streams.get_slot(slot);
        e.check_out_body(data.len(), end_stream)?;
        let send_win = e.send_window;
        if data.is_empty() {
            return self.write_data_slice(stream_id, slot, &[], end_stream, out).map(|w| (0, w));
        }
        let avail = self.conn_send_window.min(send_win).max(0) as usize;
        if avail == 0 {
            return Ok((0, 0));
        }
        let n = data.len().min(avail);
        Ok((n, self.write_data_slice(stream_id, slot, &data[..n], end_stream && n == data.len(), out)?))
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
                SettingId::HeaderTableSize => track_min_final(&mut pending.header_table_size_min, &mut pending.header_table_size, s.value as usize),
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
    #[doc = "Returns the most recent value of a peer-advertised extension `SETTINGS` parameter (`SettingId::Unknown(id)`), if stored (capped at 32 distinct IDs)."]
    #[inline]
    pub fn remote_extension_setting(&self, id: u16) -> Option<u32> {
        self.cold.as_deref().and_then(|c| c.ext.as_deref()).and_then(|e| e.remote_ext_settings.get(id as u64).copied())
    }
    #[doc = "Returns a zero-allocation iterator over stored peer extension `(id, value)` `SETTINGS` parameters."]
    #[inline]
    pub fn remote_extension_settings(&self) -> RemoteExtensionSettings<'_> {
        match self.cold.as_deref().and_then(|c| c.ext.as_deref()) {
            Some(e) => RemoteExtensionSettings { ids: e.remote_ext_setting_ids.iter(), map: Some(&e.remote_ext_settings) },
            None => RemoteExtensionSettings { ids: [].iter(), map: None },
        }
    }
    #[doc = "Registers an HTTP/2 extension frame type to be delivered as [`H2Event::ExtensionFrame`] instead of [`H2Event::Ignored`]. Rejects core RFC 9113 (`0x00..=0x09`) and built-in handled (`0x0a`, `0x0c`, `0x10`, `0x11`) frame types."]
    pub fn register_extension_frame_type(&mut self, frame_type: u8) -> Result<(), H2Error> {
        ensure!(!is_builtin_frame_type(frame_type), H2Error::ProtocolError);
        self.cold_mut().ext_mut().extension_frame_mask[(frame_type >> 6) as usize] |= 1u64 << (frame_type & 63);
        Ok(())
    }
    #[doc = "Unregisters a previously registered HTTP/2 extension frame type so future frames revert to [`H2Event::Ignored`]."]
    #[inline]
    pub fn unregister_extension_frame_type(&mut self, frame_type: u8) {
        if let Some(e) = self.cold.as_deref_mut().and_then(|c| c.ext.as_deref_mut()) {
            e.extension_frame_mask[(frame_type >> 6) as usize] &= !(1u64 << (frame_type & 63));
        }
    }
    #[inline]
    fn is_extension_frame_registered(&self, frame_type: u8) -> bool {
        self.cold.as_deref().and_then(|c| c.ext.as_deref()).is_some_and(|e| (e.extension_frame_mask[(frame_type >> 6) as usize] & (1u64 << (frame_type & 63))) != 0)
    }
    #[doc = "Encodes a validated HTTP/2 extension frame into `out`, rejecting core RFC 9113 (`0x00..=0x09`) and built-in handled (`0x0a`, `0x0c`, `0x10`, `0x11`) frame types and enforcing `STREAM_ID_MASK` and `remote_max_frame_size`."]
    pub fn send_extension_frame(&mut self, frame_type: u8, flags: u8, stream_id: u32, payload: &[u8], out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
        ensure!(!is_builtin_frame_type(frame_type), H2Error::ProtocolError);
        ensure!(stream_id <= STREAM_ID_MASK, H2Error::InvalidStreamId);
        ensure!(payload.len() <= self.remote_max_frame_size as usize, H2Error::FrameSizeError);
        encode_frame(&Frame::Unknown { header: FrameHeader { length: payload.len() as u32, frame_type: FrameType::from_u8(frame_type), flags, stream_id }, payload }, out)
    }
    #[doc = "Encodes this connection's local [`H2Config`] parameters plus custom `SettingId::Unknown` extension settings in one atomic `SETTINGS` frame (plus connection `WINDOW_UPDATE` if `initial_connection_window_size > 65_535`)."]
    pub fn send_local_settings_with_extensions(&mut self, extensions: &[Setting], out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
        ensure!(self.pending_settings_acks() < MAX_PENDING_LOCAL_SETTINGS as u32, H2Error::ControlFrameLimitExceeded);
        for &s in extensions {
            ensure!(matches!(s.id, SettingId::Unknown(_)), H2Error::ProtocolError);
        }
        if self.has_flag(F_LOC_SETTINGS_SENT) {
            ensure!(extensions.len() <= MAX_SETTINGS_PARAMS, H2Error::ControlFrameLimitExceeded);
            ensure!(extensions.len().checked_mul(6).is_some_and(|l| l <= self.remote_max_frame_size as usize), H2Error::FrameSizeError);
            let written = encode_settings_unchecked(extensions, out)?;
            self.push_pending_local_settings(PendingLocalSettings::default());
            return Ok(written);
        }
        let (mut settings, mut n) = ([Setting { id: SettingId::HeaderTableSize, value: 0 }; MAX_SETTINGS_PARAMS], 0usize);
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
        ensure!(n.checked_add(extensions.len()).is_some_and(|tot| tot <= MAX_SETTINGS_PARAMS), H2Error::ControlFrameLimitExceeded);
        let total = n + extensions.len();
        ensure!(total.checked_mul(6).is_some_and(|l| l <= self.remote_max_frame_size as usize), H2Error::FrameSizeError);
        settings[n..total].copy_from_slice(extensions);
        let written = write_atomic(out, |out| -> Result<(), H2Error> {
            encode_settings_unchecked(&settings[..total], out)?;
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
    #[doc = "Encodes this connection's local [`H2Config`] parameters as `SETTINGS` (plus connection `WINDOW_UPDATE` if `initial_connection_window_size > 65_535`)."]
    #[inline]
    pub fn send_local_settings(&mut self, out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
        self.send_local_settings_with_extensions(&[], out)
    }
    fn max_pending<T: Ord + Default>(&self, f: fn(&PendingLocalSettings) -> Option<T>) -> T {
        self.cold.as_deref().and_then(|c| c.pending_local_settings.iter().filter_map(f).max()).unwrap_or_default()
    }
    fn check_stream_windows(&self, d_lo: i64, d_hi: i64, recv: bool) -> Result<(), H2Error> {
        if let Some((lo, hi)) = self.streams.window_bounds(recv) {
            ensure!((hi as i64) + d_hi <= MAX_WINDOW_SIZE as i64 && (lo as i64) + d_lo >= i32::MIN as i64, H2Error::WindowOverflow);
        }
        Ok(())
    }
    fn apply_acked_local_settings(&mut self) -> Result<(), H2Error> {
        let acked = self.cold.as_deref().and_then(|c| c.pending_local_settings.front().copied()).ok_or(H2Error::ProtocolError)?;
        if let Some((lo, hi, _)) = acked.initial_window_size
            && !self.streams.is_empty()
            && (lo != self.active_initial_window_size || hi != self.active_initial_window_size)
        {
            self.check_stream_windows((lo as i64) - (self.active_initial_window_size as i64), (hi as i64) - (self.active_initial_window_size as i64), true)?;
        }
        if let Some(c) = self.cold.as_deref_mut() {
            c.pending_local_settings.pop_front();
            if let Some(t) = c.timers.as_deref_mut() {
                t.settings_deadline_us = t.last_now_us.filter(|_| !c.pending_local_settings.is_empty() && self.config.settings_ack_timeout_us > 0).map(|now| now.saturating_add(self.config.settings_ack_timeout_us));
            }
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
            if d != 0 {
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
        if self.has_flag(F_FAST_READY)
            && let Some((ty, payload, consumed)) = fast_unpadded_stream_payload(raw, rest, self.active_max_frame_size)
        {
            self.last_consumed_frame_len = consumed as u32;
            let r = if ty == 0 {
                self.handle_data(raw.sid, (raw.flags & FrameFlags::END_STREAM) != 0, payload, payload.len() as i32, 0)
            } else {
                self.handle_headers(raw.sid, (raw.flags & FrameFlags::END_STREAM) != 0, (raw.flags & FrameFlags::END_HEADERS) != 0, payload)
            };
            return self.finish_frame(raw.sid, consumed, r);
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
    #[doc = "Returns `true` if `stream_id` is an active RFC 8441 Extended CONNECT stream."]
    #[inline]
    pub fn is_extended_connect_stream(&self, stream_id: u32) -> bool {
        self.streams.get(stream_id).is_some_and(StreamEntry::is_ext_connect)
    }
    #[doc = "Returns total partial RFC 9297 capsule bytes currently buffered across all Extended CONNECT streams."]
    #[inline]
    pub fn capsule_buffered_bytes(&self) -> usize {
        self.cold.as_deref().and_then(|c| c.capsules.as_deref()).map_or(0, |cap| cap.capsule_buffered_bytes)
    }
    #[doc = "Encodes an RFC 9297 [`Capsule`] directly as `DATA` frame(s) on an active Extended CONNECT `stream_id` with zero intermediate heap allocations."]
    pub fn send_capsule(&mut self, stream_id: u32, capsule: &Capsule<'_>, end_stream: bool, out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
        ensure!(self.is_extended_connect_stream(stream_id), H2Error::CapsuleError);
        let payload = capsule.payload();
        let mut hdr = [0u8; 16];
        let hdr_len = marbhttp_header_secure::capsule::encode_raw_capsule_header(capsule.capsule_type(), payload.len() as u64, &mut hdr).map_err(|_| H2Error::CapsuleError)?;
        let total = hdr_len.checked_add(payload.len()).ok_or(H2Error::CapsuleError)?;
        let slot = self.writable_stream_slot(stream_id, true)?;
        let e = self.streams.get_slot(slot);
        e.check_out_body(total, end_stream)?;
        let send_win = e.send_window as i64;
        ensure!((total as i64) <= (self.conn_send_window as i64) && (total as i64) <= send_win, H2Error::FlowControlError);
        self.write_data_parts(stream_id, slot, &hdr[..hdr_len], payload, end_stream, out)
    }
    #[cold]
    #[inline(never)]
    fn fail_capsule_stream(&mut self, stream_id: u32) -> H2Error {
        let err = self.record_stream_error(stream_id, H2Error::CapsuleError);
        self.remove_stream(stream_id);
        err
    }
    #[doc = "Feeds incremental `DATA` bytes from an active (or pending-EOF) Extended CONNECT stream into its bounded RFC 9297 [`CapsuleReader`], emitting [`H2Event::Capsule`] events and isolating framing errors to `stream_id`."]
    pub fn feed_capsule_data<F: FnMut(H2Event<'_>, &H2Connection)>(&mut self, stream_id: u32, data: &[u8], end_stream: bool, mut on_event: F) -> Result<(), H2Error> {
        let is_active = self.is_extended_connect_stream(stream_id);
        let is_pending_eof = !is_active && self.cold.as_deref_mut().is_some_and(|c| c.take_pending_eof_capsule(stream_id));
        ensure!(is_active || is_pending_eof, H2Error::CapsuleError);
        let reader = self.cold.as_deref_mut().and_then(|c| c.capsules.as_deref_mut()).and_then(|cap| {
            let r = cap.capsule_readers.remove(stream_id as u64)?;
            cap.capsule_buffered_bytes = cap.capsule_buffered_bytes.saturating_sub(r.buffered_len());
            Some(r)
        });
        let max_budget = self.config.max_body.min(1024 * 1024) as usize;
        let rem_budget = max_budget.saturating_sub(self.capsule_buffered_bytes());
        let mut reader = match reader {
            Some(mut r) => {
                r.set_max_capsule_len(rem_budget);
                r
            }
            None => CapsuleReader::new(rem_budget),
        };
        if !data.is_empty() && reader.feed(data, |capsule| on_event(H2Event::Capsule { stream_id, capsule }, self)).is_err() {
            return Err(self.fail_capsule_stream(stream_id));
        }
        if end_stream || is_pending_eof {
            if reader.finish().is_err() {
                return Err(self.fail_capsule_stream(stream_id));
            }
        } else if !reader.is_empty() {
            if reader.buffered_len() > rem_budget {
                return Err(self.fail_capsule_stream(stream_id));
            }
            let cap = self.cold_mut().capsules_mut();
            cap.capsule_buffered_bytes = cap.capsule_buffered_bytes.saturating_add(reader.buffered_len());
            if let Some(prev) = cap.capsule_readers.insert(stream_id as u64, reader) {
                cap.capsule_buffered_bytes = cap.capsule_buffered_bytes.saturating_sub(prev.buffered_len());
            }
        }
        Ok(())
    }
    #[cold]
    #[inline(never)]
    fn emit_pending_reply(&mut self, reply: PendingReply, out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
        match reply {
            PendingReply::SettingsAck => encode_frame(&Frame::Settings { ack: true, payload: &[] }, out),
            PendingReply::PingAck(opaque_data) => encode_frame(&Frame::Ping { ack: true, opaque_data }, out),
            PendingReply::RstStream(stream_id, error_code) => {
                let w = encode_frame(&Frame::RstStream { stream_id, error_code }, out)?;
                self.record_local_reset(stream_id);
                Ok(w)
            }
            PendingReply::GoAway(last_stream_id, error_code, debug_data) => self.send_goaway(last_stream_id, error_code, debug_data, out),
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
            6 if length == 8 && self.timers().and_then(|t| t.graceful_shutdown_ping).is_some_and(|p| rest[..8] == p) => 17,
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
            H2Event::Data { data, .. } if !data.is_empty() && !self.timers().is_some_and(|t| t.bdp.is_in_flight()) => {
                let (now, seq) = {
                    let t = self.timers_mut();
                    t.bdp_ping_seq = t.bdp_ping_seq.wrapping_add(1);
                    (t.last_now_us.unwrap_or(0), t.bdp_ping_seq)
                };
                self.send_bdp_ping(now, (0x4244_5000_0000_0000u64 | (seq & 0x0000_FFFF_FFFF_FFFF)).to_be_bytes(), out).unwrap_or(0)
            }
            H2Event::Ping { ack: true, opaque_data } if self.timers().and_then(|t| t.bdp.match_ack(opaque_data)).is_some() => {
                let (now, before) = (self.timers().and_then(|t| t.last_now_us).unwrap_or(0), out.len());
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
            let debug = if error == H2Error::PingStrikeLimitExceeded { b"too_many_pings".as_slice() } else { &[] };
            Some(PendingReply::GoAway(self.last_remote_stream_id, error.error_code(), debug))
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
                    H2Event::Ping { ack: true, opaque_data } if self.timers().and_then(|t| t.graceful_shutdown_ping) == Some(opaque_data) => {
                        Some(PendingReply::GoAway(self.last_remote_stream_id, ErrorCode::NoError, &[]))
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
                if ack {
                    let ka_int = self.config.keep_alive_interval_us;
                    if let Some(t) = self.timers_mut_existing()
                        && t.keep_alive_ping_deadline_us.is_some()
                        && t.keep_alive_opaque == opaque_data
                    {
                        t.keep_alive_ping_deadline_us = None;
                        if ka_int > 0 {
                            t.keep_alive_next_probe_us = t.last_now_us.map(|now| now.saturating_add(ka_int));
                        }
                    }
                } else if self.config.role == H2Role::Server && self.config.keep_alive_min_ping_interval_us > 0 {
                    let min_int = if self.active_stream_count() == 0 && !self.config.keep_alive_permit_without_stream { IDLE_MIN_PING_INTERVAL_US } else { self.config.keep_alive_min_ping_interval_us };
                    let max_strikes = self.config.keep_alive_max_ping_strikes;
                    if let Some(t) = self.timers_mut_existing()
                        && let Some(now) = t.last_now_us
                    {
                        if t.reset_ping_strikes {
                            (t.ping_strikes, t.reset_ping_strikes) = (0, false);
                        }
                        if let Some(last) = t.last_peer_ping_us
                            && now.saturating_sub(last) < min_int
                        {
                            t.ping_strikes = t.ping_strikes.saturating_add(1);
                            ensure!(t.ping_strikes <= max_strikes, H2Error::PingStrikeLimitExceeded);
                        } else {
                            t.ping_strikes = 0;
                        }
                        t.last_peer_ping_us = Some(now);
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
            Frame::Unknown { header, payload } => {
                self.record_control_frame()?;
                let raw_ty = header.frame_type.as_u8();
                if self.is_extension_frame_registered(raw_ty) {
                    Ok(H2Event::ExtensionFrame { frame_type: raw_ty, flags: header.flags, stream_id: header.stream_id, payload })
                } else {
                    Ok(H2Event::Ignored { frame_type: header.frame_type, stream_id: header.stream_id })
                }
            }
            Frame::Headers { .. } | Frame::Data { .. } => Err(H2Error::ProtocolError),
        }
    }
    #[cold]
    #[inline(never)]
    fn apply_remote_settings(&mut self, payload: &[u8]) -> Result<(), H2Error> {
        ensure!(payload.len() <= MAX_SETTINGS_PARAMS * 6, H2Error::ControlFrameLimitExceeded);
        let (orig_iws, mut seen_iws, mut min_delta, mut max_delta, mut final_delta) = (self.remote_initial_window_size as i64, false, 0i64, 0i64, 0i64);
        let eff_enc_hts = self.effective_encoder_header_table_size();
        let is_client = self.config.role == H2Role::Client;
        let mut st = RemoteSettingsState {
            mcs: self.remote_max_concurrent_streams,
            iws: self.remote_initial_window_size,
            mfs: self.remote_max_frame_size,
            mhls: self.remote_max_header_list_size,
            ecp: self.has_flag(F_REM_EXT_CONNECT),
            nrp: self.opt_bool_flag(F_REM_NO_PRIO_SET, F_REM_NO_PRIO_VAL),
            peer_hts: self.cold.as_deref().and_then(|c| c.peer_header_table_size).map_or(DEFAULT_HEADER_TABLE_SIZE, |v| v as usize),
            hts_min: None,
            hts_final: None,
            hts_shrunk: false,
        };
        let (mut ext_buf, mut ext_n) = ([(0u16, 0u32); MAX_SETTINGS_PARAMS], 0usize);
        for c in payload.as_chunks::<6>().0 {
            let s = Setting { id: SettingId::from_u16(u16::from_be_bytes([c[0], c[1]])), value: u32::from_be_bytes([c[2], c[3], c[4], c[5]]) };
            if let Err(e) = s.validate() {
                self.last_consumed_frame_len = 0;
                return Err(e);
            }
            if let SettingId::Unknown(id) = s.id {
                ext_buf[ext_n] = (id, s.value);
                ext_n += 1;
                continue;
            }
            st.apply_setting(s, eff_enc_hts, is_client)?;
            if s.id == SettingId::InitialWindowSize {
                let d = (s.value as i64) - orig_iws;
                if !seen_iws {
                    (seen_iws, min_delta, max_delta) = (true, d, d);
                } else {
                    (min_delta, max_delta) = (min_delta.min(d), max_delta.max(d));
                }
                final_delta = d;
            }
        }
        if seen_iws && (min_delta != 0 || max_delta != 0) && !self.streams.is_empty() {
            self.check_stream_windows(min_delta, max_delta, false)?;
        }
        self.commit_remote_settings(st);
        if ext_n > 0 {
            let c = self.cold_mut();
            for &(id, val) in &ext_buf[..ext_n] {
                c.record_remote_ext_setting(id, val);
            }
        }
        if seen_iws && final_delta != 0 && !self.streams.is_empty() {
            self.queues.apply_send_window_delta(&mut self.streams, final_delta);
            if final_delta > 0 {
                self.record_window_unblocked(0);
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
        let removed = self.remove_stream(stream_id);
        ensure!(removed || self.is_known_closed(stream_id) || self.is_goaway_refused(stream_id), H2Error::ProtocolError);
        if !removed && self.cold.is_some() {
            self.clear_stream_recv_window_cold(stream_id);
        }
        self.record_peer_reset(stream_id);
        self.record_rst_event()?;
        self.record_control_frame()
    }
    #[cold]
    #[inline(never)]
    fn resolve_request_priority(&mut self, stream_id: u32) -> StreamPriority {
        if let Some(c) = self.cold.as_deref_mut() {
            if let Some(t) = c.timers.as_deref_mut() {
                t.idle_deadline_us = None;
            }
            if let Some(p) = c.pending_priorities.remove(stream_id as u64) {
                return p;
            }
        }
        self.scratch.priority_value().map_or(StreamPriority::DEFAULT, |v| StreamPriority::parse_or_default(v.as_slice(self.scratch.buffer())))
    }
    #[cold]
    #[inline(never)]
    fn mark_ext_connect_cold(&mut self, stream_id: u32) {
        if let Some(e) = self.streams.get_mut(stream_id) {
            e.set_ext_connect(true);
        }
    }
    #[inline(always)]
    fn finish_request_headers<'a>(&mut self, stream_id: u32, end_stream: bool) -> Result<H2Event<'a>, H2Error> {
        let (head, method, is_ext_connect) = if let Some(h) = self.scratch.try_fast_request(&self.config.header_security) {
            (h.into(), RequestMethod::Other, false)
        } else {
            let h = validate_req_cold(&self.scratch, &self.config.header_security)?;
            (h, h.request_method(&self.scratch), h.protocol.is_some())
        };
        if let Some(cl) = head.content_length {
            ensure!(cl <= self.config.max_body, H2Error::BodyTooLarge);
            if end_stream {
                ensure!(cl == 0, H2Error::ContentLengthMismatch);
            }
        }
        let prio = if self.cold.is_none() && self.scratch.priority_value().is_none() { StreamPriority::DEFAULT } else { self.resolve_request_priority(stream_id) };
        self.queues.insert_request_stream(&mut self.streams, stream_id, (self.active_initial_window_size, self.remote_initial_window_size), head.content_length, (end_stream, method, prio));
        if is_ext_connect {
            self.mark_ext_connect_cold(stream_id);
        }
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
        let kind = if self.config.role == H2Role::Server && (stream_id & 1) == 1 && stream_id > self.last_remote_stream_id {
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
            } else if self.config.role == H2Role::Client && !entry.headers_received() {
                HeaderBlockKind::Response
            } else {
                ensure!(end_stream && entry.request_method() != RequestMethod::Connect, H2Error::ProtocolError);
                HeaderBlockKind::Trailers
            }
        } else if self.is_known_closed(stream_id) {
            self.closed_stream_error(stream_id).map_or(HeaderBlockKind::Ignored, HeaderBlockKind::Refused)
        } else {
            return Err(H2Error::InvalidStreamId);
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
                    e.set_ext_connect(false);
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
        let e = self.streams.get_slot(slot);
        if e.is_ext_connect() {
            let sid = e.sid;
            self.queues.remove_slot(&mut self.streams, slot);
            let c = self.cold_mut();
            if !c.stream_recv_windows.is_empty() {
                c.stream_recv_windows.remove(sid as u64);
            }
            c.record_pending_eof_capsule(sid);
            if self.streams.is_empty() {
                self.on_streams_empty_cold();
            }
        } else {
            self.remove_stream_slot(slot);
        }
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
            if let Some(t) = self.timers_mut_existing() {
                t.bdp.record_bytes(data.len());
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
