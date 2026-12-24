//! RFC 9113 HTTP/2 connection and stream state machine with security hardening,
//! O(1) stream lookup, cleartext `h2c` upgrade support, RFC 9218 priority scheduling,
//! and body-length enforcement.

use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::vec::Vec;
use marbhttp_header_secure::binary_http::{expected_response_body_len, is_forbidden_header_name, is_valid_strict_header_name, is_valid_strict_header_value, write_atomic, IntMap};
use marbhttp_header_secure::{value_control_free, ByteSink, Header as SpanHeader, SecureConfig, TE_TOKEN_CHARS};

use crate::error::{ErrorCode, H2Error, StreamErrorContext};
use crate::frame::{
    encode_frame, encode_settings, parse_frame, write_client_preface, Frame, FrameType, PrioritySpec, Setting, SettingId, SettingsIter, StreamPriority, DEFAULT_INITIAL_WINDOW_SIZE, FRAME_HEADER_LEN, MAX_MAX_FRAME_SIZE,
    MAX_WINDOW_SIZE, MIN_MAX_FRAME_SIZE, STREAM_ID_MASK,
};
use crate::hpack::{HeaderBlockScratch, HpackDecoder, HpackEncoder, IndexingMode, DEFAULT_HEADER_TABLE_SIZE, HPACK_ENTRY_OVERHEAD};
use crate::validate::{validate_h2_request, validate_h2_response, validate_h2_trailers, H2RequestHead, H2ResponseHead, RequestMethod};

/// Cleartext HTTP/2 (`h2c`) support: prior-knowledge detection (RFC 9113 §3.4)
/// and HTTP/1.1 `Upgrade: h2c` validation & `HTTP2-Settings` decoding (RFC 7540 §3.2).
pub mod h2c {
    use alloc::vec::Vec;
    use marbhttp_header_secure::binary_http::{http1_target_to_path, path_valid};
    use marbhttp_header_secure::{_swar, normalized_eq_security, stripped_eq_security, trim_ows, validate_method, FramingState, Header as SpanHeader, ParseError, SecureConfig, SecureError, Span, TE_TOKEN_CHARS};

    use crate::conn::H2Config;
    use crate::error::H2Error;
    use crate::frame::{SettingsIter, CLIENT_PREFACE};
    use crate::hpack::{HeaderBlockScratch, HPACK_ENTRY_OVERHEAD};
    use crate::validate::{map_err, H2RequestHead};

    /// Standard HTTP/1.1 `101 Switching Protocols` response for accepted `h2c` upgrades (RFC 7540 §3.2).
    pub const H2C_UPGRADE_RESPONSE: &[u8; 71] = b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: h2c\r\n\r\n";
    const MAX_H2C_SETTINGS_BYTES: usize = 64 * 6;

    doc_enum! {
        /// Result of inspecting the leading bytes of a cleartext TCP connection.
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        pub enum CleartextProtocol {
            H2cPriorKnowledge => "Complete 24-byte HTTP/2 client connection preface (`h2c` prior knowledge, RFC 9113 §3.4).";
            Http1 => "Leading bytes represent an HTTP/1.x request (not HTTP/2 prior knowledge).";
            Incomplete => "Input is too short to distinguish `h2c` prior knowledge from HTTP/1.x; read more bytes.";
            Invalid => "Input is neither a valid HTTP/2 preface nor a valid HTTP/1.x request start (e.g. malformed `PRI` or binary/TLS).";
        }
    }

    compact_items! {
        const B64URL_DEC: [u8; 256] = {
            let (mut t, mut i) = ([0xFFu8; 256], 0usize);
            while i < 26 { (t[b'A' as usize + i], t[b'a' as usize + i]) = (i as u8, (i + 26) as u8); if i < 10 { t[b'0' as usize + i] = (i + 52) as u8; } i += 1; }
            (t[b'-' as usize], t[b'_' as usize]) = (62, 63);
            t
        };
        /// Fast, zero-allocation cleartext protocol detector (RFC 9113 §3.4).
        #[inline(always)] pub fn detect_cleartext_protocol(buf: &[u8]) -> CleartextProtocol {
            if buf.is_empty() { return CleartextProtocol::Incomplete; }
            if buf[0] == b'P' {
                if let Some(head) = buf.first_chunk::<24>() {
                    if head == CLIENT_PREFACE { return CleartextProtocol::H2cPriorKnowledge; }
                } else if CLIENT_PREFACE.starts_with(buf) { return CleartextProtocol::Incomplete; }
                if buf.starts_with(b"PRI ") { return CleartextProtocol::Invalid; }
            }
            for (idx, &b) in buf.iter().enumerate() {
                if b == b' ' { return if idx == 0 { CleartextProtocol::Invalid } else { CleartextProtocol::Http1 }; }
                if !TE_TOKEN_CHARS[b as usize] { return CleartextProtocol::Invalid; }
            }
            CleartextProtocol::Http1
        }
        #[inline] fn decode_base64url_into_slice(input: &[u8], dst: &mut [u8]) -> Result<usize, H2Error> {
            let (mut w, (chunks, tail)) = (0usize, input.as_chunks::<4>());
            for &[c0, c1, c2, c3] in chunks { let (a, b, c, d) = (B64URL_DEC[c0 as usize], B64URL_DEC[c1 as usize], B64URL_DEC[c2 as usize], B64URL_DEC[c3 as usize]); ensure!((a | b | c | d) != 0xFF, H2Error::InvalidH2cUpgrade); (dst[w], dst[w + 1], dst[w + 2], w) = ((a << 2) | (b >> 4), (b << 4) | (c >> 2), (c << 6) | d, w + 3); }
            match tail {
                [c0, c1] => { let (a, b) = (B64URL_DEC[*c0 as usize], B64URL_DEC[*c1 as usize]); ensure!((a | b) != 0xFF && (b & 0x0F) == 0, H2Error::InvalidH2cUpgrade); (dst[w], w) = ((a << 2) | (b >> 4), w + 1); }
                [c0, c1, c2] => { let (a, b, c) = (B64URL_DEC[*c0 as usize], B64URL_DEC[*c1 as usize], B64URL_DEC[*c2 as usize]); ensure!((a | b | c) != 0xFF && (c & 0x03) == 0, H2Error::InvalidH2cUpgrade); (dst[w], dst[w + 1], w) = ((a << 2) | (b >> 4), (b << 4) | (c >> 2), w + 2); }
                _ => {}
            }
            Ok(w)
        }
        #[inline] fn b64url_decoded_len(input_len: usize) -> Result<usize, H2Error> { let rem = input_len & 3; ensure!(rem != 1, H2Error::InvalidH2cUpgrade); Ok((input_len / 4) * 3 + rem.saturating_sub(1)) }
        /// Decodes unpadded base64url bytes (RFC 4648 §5) into `out`, returning the number of bytes written.
        pub fn decode_base64url_no_pad(input: &[u8], out: &mut Vec<u8>) -> Result<usize, H2Error> { let (dl, sl) = (b64url_decoded_len(input.len())?, out.len()); out.resize(sl + dl, 0); decode_base64url_into_slice(input, &mut out[sl..]).inspect_err(|_| out.truncate(sl))?; Ok(dl) }
        /// Decodes and validates an `HTTP2-Settings` header value (RFC 7540 §3.2.1).
        pub fn decode_http2_settings(input: &[u8], max_frame_size: u32, out: &mut Vec<u8>) -> Result<(), H2Error> { out.clear(); let dl = decode_base64url_no_pad(input, out)?; if dl > max_frame_size as usize || !dl.is_multiple_of(6) { out.clear(); return Err(H2Error::FrameSizeError); } SettingsIter::new(out).try_for_each(|i| i.map(|_| ())) }
        #[inline] fn push_checked(scratch: &mut HeaderBlockScratch, name: &[u8], val_prefix: &[u8], value: &[u8], list_size: &mut usize, max_list_size: usize) -> Result<Span, H2Error> { let next = list_size.saturating_add(name.len() + val_prefix.len() + value.len() + HPACK_ENTRY_OVERHEAD); ensure!(next <= max_list_size, H2Error::HeaderListTooLarge); *list_size = next; Ok(scratch.push_raw_prefixed(name, val_prefix, value)?.value) }
        pub(crate) fn decode_h2c_settings<'a>(input: &[u8], max_frame_size: u32, stack: &'a mut [u8; 64], heap: &'a mut Vec<u8>) -> Result<&'a [u8], H2Error> {
            let dl = b64url_decoded_len(input.len())?;
            ensure!(dl <= MAX_H2C_SETTINGS_BYTES, H2Error::ControlFrameLimitExceeded);
            ensure!(dl <= max_frame_size as usize && dl.is_multiple_of(6), H2Error::FrameSizeError);
            if dl <= stack.len() { let n = decode_base64url_into_slice(input, stack)?; Ok(&stack[..n]) }
            else { heap.clear(); decode_base64url_no_pad(input, heap)?; Ok(heap.as_slice()) }
        }
        pub(crate) struct H2cParsed<'a> {
            pub(crate) method: &'a [u8], pub(crate) scheme: &'a [u8], pub(crate) host: &'a [u8], pub(crate) path_pre: &'a [u8], pub(crate) path_tail: &'a [u8],
            pub(crate) settings_raw: &'a [u8], pub(crate) content_length: Option<u64>, pub(crate) consumed: usize, pub(crate) kept_count: usize, pub(crate) extra_bloom: u64, pub(crate) extra_hops: Vec<&'a [u8]>,
        }
        #[cold] #[inline(never)] fn is_obscured_h2_hop(name: &[u8]) -> bool {
            const EXTRA: [&[u8]; 3] = [b"keep-alive", b"proxy-connection", b"te"];
            EXTRA.iter().any(|&t| normalized_eq_security(name, t) || stripped_eq_security(name, t))
        }
        #[inline(always)] fn ascii_lower_hash64(s: &[u8]) -> u64 {
            let mut h = 0x517cc1b727220a95u64 ^ (s.len() as u64);
            for &b in s { h = h.wrapping_mul(0x100000001b3) ^ ((b | 0x20) as u64); }
            h
        }
        #[cold] #[inline(never)] fn matches_extra_hop(bloom: u64, extra_hops: &[&[u8]], name: &[u8]) -> bool {
            let bit = 1u64 << (ascii_lower_hash64(name) & 63);
            (bloom & bit) != 0 && extra_hops.iter().any(|t| t.eq_ignore_ascii_case(name))
        }
        #[cold] #[inline(never)] fn parse_upgrade_slow(value: &[u8], has_upgrade_h2c: &mut bool) -> Result<(), H2Error> {
            for t in value.split(|&b| b == b',').map(trim_ows) { ensure!(!t.eq_ignore_ascii_case(b"h2"), H2Error::InvalidH2cUpgrade); *has_upgrade_h2c |= t.eq_ignore_ascii_case(b"h2c"); }
            Ok(())
        }
        #[cold] #[inline(never)] fn parse_connection_slow<'a>(value: &'a [u8], has_u: &mut bool, has_s: &mut bool, bloom: &mut u64, extra: &mut Vec<&'a [u8]>) {
            for t in value.split(|&b| b == b',').map(trim_ows).filter(|t| !t.is_empty()) {
                if t.eq_ignore_ascii_case(b"upgrade") { *has_u = true; }
                else if t.eq_ignore_ascii_case(b"http2-settings") { *has_s = true; }
                else if !is_std_hop_token(t) { *bloom |= 1u64 << (ascii_lower_hash64(t) & 63); extra.push(t); }
            }
        }
        #[inline(always)] fn is_std_hop_token(t: &[u8]) -> bool {
            match t.len() {
                2 => t.eq_ignore_ascii_case(b"te"), 7 => t.eq_ignore_ascii_case(b"upgrade"),
                10 => t.eq_ignore_ascii_case(b"connection") || t.eq_ignore_ascii_case(b"keep-alive"),
                14 => t.eq_ignore_ascii_case(b"http2-settings"), 16 => t.eq_ignore_ascii_case(b"proxy-connection"), 17 => t.eq_ignore_ascii_case(b"transfer-encoding"), _ => false,
            }
        }
        #[cold] #[inline(never)] fn validate_h2c_path_slow(path_pre: &[u8], path_tail: &[u8], method: &[u8], cfg: &SecureConfig) -> Result<(), H2Error> {
            if path_pre.is_empty() { return path_valid(path_tail, method, cfg).map_err(map_err); }
            let mut tmp = Vec::with_capacity(path_pre.len() + path_tail.len());
            tmp.extend_from_slice(path_pre); tmp.extend_from_slice(path_tail);
            path_valid(&tmp, method, cfg).map_err(map_err)
        }
        #[inline(always)] fn scan_crlf(buf: &[u8], mut i: usize, truncated: bool, check_val: bool) -> Result<(usize, bool), H2Error> {
            let (eof_err, mut bad) = (|| if truncated { H2Error::HeaderSecurity(SecureError::TooLarge) } else { H2Error::Incomplete }, false);
            while i + 8 <= buf.len() {
                let w = u64::from_le_bytes(buf[i..i + 8].try_into().unwrap());
                let m = if check_val { ((w.wrapping_sub(0x2020_2020_2020_2020) & !w) | w.wrapping_add(0x0101_0101_0101_0101)) & 0x8080_8080_8080_8080 } else { _swar::word_has_mask(w, b'\r') | _swar::word_has_mask(w, b'\n') };
                if m == 0 { i += 8; continue; }
                let idx = i + (m.trailing_zeros() >> 3) as usize;
                let b = buf[idx];
                if b == b'\n' { return Err(SecureError::BareLineEnding.into()); }
                if b == b'\r' { return if idx + 1 == buf.len() { Err(eof_err()) } else if buf[idx + 1] == b'\n' { Ok((idx, bad)) } else { Err(SecureError::BareLineEnding.into()) }; }
                if check_val && b != b'\t' && b < 0x80 { bad = true; }
                i = idx + 1;
            }
            while i < buf.len() {
                let b = buf[i];
                if b == b'\n' { return Err(SecureError::BareLineEnding.into()); }
                if b == b'\r' { return if i + 1 == buf.len() { Err(eof_err()) } else if buf[i + 1] == b'\n' { Ok((i, bad)) } else { Err(SecureError::BareLineEnding.into()) }; }
                if check_val && ((b < 0x20 && b != b'\t') || b == 0x7f) { bad = true; }
                i += 1;
            }
            Err(eof_err())
        }
        #[inline(always)] fn eq_ci4(s: &[u8], off: usize, pat: &[u8; 4]) -> bool {
            (u32::from_le_bytes(s[off..off + 4].try_into().unwrap()) | 0x2020_2020) == u32::from_le_bytes(*pat)
        }
        #[inline(always)] fn eq_ci8(s: &[u8], off: usize, pat: &[u8; 8]) -> bool {
            (u64::from_le_bytes(s[off..off + 8].try_into().unwrap()) | 0x2020_2020_2020_2020) == u64::from_le_bytes(*pat)
        }
        #[inline(always)] fn find_space_swar(s: &[u8], mut i: usize) -> Option<usize> {
            while i + 8 <= s.len() {
                let m = _swar::word_has_mask(u64::from_le_bytes(s[i..i + 8].try_into().unwrap()), b' ');
                if m != 0 { return Some(i + (m.trailing_zeros() >> 3) as usize); }
                i += 8;
            }
            while i < s.len() { if s[i] == b' ' { return Some(i); } i += 1; }
            None
        }
        #[inline(always)] fn scan_header_name(buf: &[u8], mut cur: usize, eof_err: impl Fn() -> H2Error) -> Result<(usize, bool), H2Error> {
            let mut has_us = false;
            while cur + 8 <= buf.len() {
                let w = u64::from_le_bytes(buf[cur..cur + 8].try_into().unwrap());
                let lo = w | 0x2020_2020_2020_2020;
                let out_alpha = (lo.wrapping_sub(0x6161_6161_6161_6161) | 0x7a7a_7a7a_7a7a_7a7au64.wrapping_sub(lo)) & 0x8080_8080_8080_8080;
                let out_digit = (w.wrapping_sub(0x3030_3030_3030_3030) | 0x3939_3939_3939_3939u64.wrapping_sub(w)) & 0x8080_8080_8080_8080;
                let bad = (w | (out_alpha & out_digit & !_swar::word_has_mask(w, b'-'))) & 0x8080_8080_8080_8080;
                if bad == 0 { cur += 8; continue; }
                let idx = cur + (bad.trailing_zeros() >> 3) as usize;
                let b = buf[idx];
                if b == b':' { return Ok((idx, has_us)); }
                if b == b'\r' || b == b'\n' { return Err(if b == b'\r' && buf.get(idx + 1) == Some(&b'\n') { SecureError::MalformedHeaderName } else { SecureError::BareLineEnding }.into()); }
                ensure!(TE_TOKEN_CHARS[b as usize], H2Error::HeaderSecurity(SecureError::MalformedHeaderName));
                has_us |= b == b'_';
                cur = idx + 1;
            }
            while cur < buf.len() {
                let b = buf[cur];
                if b == b':' { return Ok((cur, has_us)); }
                if b == b'\r' || b == b'\n' { return Err(if b == b'\r' && buf.get(cur + 1) == Some(&b'\n') { SecureError::MalformedHeaderName } else { SecureError::BareLineEnding }.into()); }
                ensure!(TE_TOKEN_CHARS[b as usize], H2Error::HeaderSecurity(SecureError::MalformedHeaderName));
                has_us |= b == b'_';
                cur += 1;
            }
            Err(eof_err())
        }
        #[inline(never)] pub(crate) fn parse_h2c_upgrade_head<'a>(raw: &'a [u8], config: &H2Config, stack: &mut [SpanHeader; 8], heap: &mut Vec<SpanHeader>) -> Result<H2cParsed<'a>, H2Error> {
            let cfg = &config.header_security;
            let limit = raw.len().min(cfg.max_head).min(u32::MAX as usize);
            let (buf, truncated) = (&raw[..limit], raw.len() > cfg.max_head);
            let eof_err = || if truncated { H2Error::HeaderSecurity(SecureError::TooLarge) } else { H2Error::Incomplete };
            let (line_end, _) = scan_crlf(buf, 0, truncated, false)?;
            let line = &buf[..line_end];
            let sp1 = line.iter().position(|&b| b == b' ').ok_or(SecureError::Parse(ParseError::Invalid))?;
            let sp2 = find_space_swar(line, sp1 + 1).ok_or(SecureError::Parse(ParseError::Invalid))?;
            let version = match &line[sp2 + 1..] { b"HTTP/1.0" => 0u8, b"HTTP/1.1" => 1u8, _ => return Err(SecureError::Parse(ParseError::Invalid).into()) };
            let (method_sp, path_sp) = (Span { off: 0, len: sp1 as u32 }, Span { off: (sp1 + 1) as u32, len: (sp2 - sp1 - 1) as u32 });
            validate_method(raw, method_sp, cfg)?;
            let (mut framing, mut pos, mut count, mut kept_count) = (FramingState::new(cfg), line_end + 2, 0usize, 0usize);
            let (mut has_conn_upgrade, mut has_conn_settings, mut has_upgrade_h2c, mut http2_settings) = (false, false, false, None);
            let (mut extra_bloom, mut extra_hops) = (0u64, Vec::new());
            loop {
                if pos >= buf.len() { return Err(eof_err()); }
                if buf[pos] == b'\r' { if pos + 1 >= buf.len() { return Err(eof_err()); } ensure!(buf[pos + 1] == b'\n', H2Error::HeaderSecurity(SecureError::BareLineEnding)); pos += 2; break; }
                ensure!(buf[pos] != b'\n', H2Error::HeaderSecurity(SecureError::BareLineEnding));
                count += 1;
                ensure!(count <= cfg.max_headers, H2Error::HeaderSecurity(SecureError::TooLarge));
                let (cur, has_us) = scan_header_name(buf, pos, eof_err)?;
                ensure!(cur > pos, H2Error::HeaderSecurity(SecureError::MalformedHeaderName));
                let (ns, mut vs) = (Span { off: pos as u32, len: (cur - pos) as u32 }, cur + 1);
                while vs < buf.len() && matches!(buf[vs], b' ' | b'\t') { vs += 1; }
                let (eol, val_bad) = scan_crlf(buf, vs, truncated, true)?;
                ensure!(!val_bad, H2Error::HeaderSecurity(SecureError::Parse(ParseError::Invalid)));
                let mut ve = eol;
                while ve > vs && matches!(buf[ve - 1], b' ' | b'\t') { ve -= 1; }
                let (val_sp, name, value) = (Span { off: vs as u32, len: (ve - vs) as u32 }, &raw[pos..cur], &raw[vs..ve]);
                ensure!((ns.len as usize) <= cfg.max_name && (val_sp.len as usize) <= cfg.max_value, H2Error::HeaderSecurity(SecureError::TooLarge));
                let mut keep = true;
                if has_us {
                    ensure!(!is_obscured_h2_hop(name), H2Error::HeaderSecurity(SecureError::UnderscoreInHeaderName));
                    framing.header(raw, ns, val_sp, version, true);
                } else {
                    match name.len() {
                        2 if (u16::from_le_bytes([name[0], name[1]]) | 0x2020) == u16::from_le_bytes(*b"te") => keep = value.eq_ignore_ascii_case(b"trailers"),
                        4 if eq_ci4(name, 0, b"host") => { keep = false; framing.header_no_underscores(raw, ns, val_sp, version, true); }
                        7 if eq_ci4(name, 0, b"upgr") && eq_ci4(name, 3, b"rade") => { keep = false; if value.eq_ignore_ascii_case(b"h2c") { has_upgrade_h2c = true; } else { parse_upgrade_slow(value, &mut has_upgrade_h2c)?; } }
                        10 if eq_ci8(name, 0, b"connecti") && (u16::from_le_bytes([name[8], name[9]]) | 0x2020) == u16::from_le_bytes(*b"on") => {
                            keep = false;
                            if value.eq_ignore_ascii_case(b"upgrade, http2-settings") || value.eq_ignore_ascii_case(b"http2-settings, upgrade") { (has_conn_upgrade, has_conn_settings) = (true, true); }
                            else { framing.header_no_underscores(raw, ns, val_sp, version, true); parse_connection_slow(value, &mut has_conn_upgrade, &mut has_conn_settings, &mut extra_bloom, &mut extra_hops); }
                        }
                        10 if eq_ci8(name, 0, b"keep-ali") && (u16::from_le_bytes([name[8], name[9]]) | 0x2020) == u16::from_le_bytes(*b"ve") => keep = false,
                        14 if name[4] == b'2' && name[5] == b'-' && eq_ci4(name, 0, b"http") && eq_ci8(name, 6, b"settings") => { keep = false; ensure!(http2_settings.is_none(), H2Error::InvalidH2cUpgrade); http2_settings = Some(value); }
                        14 if name[7] == b'-' && eq_ci8(name, 0, b"content-") && eq_ci8(name, 6, b"t-length") => framing.header_no_underscores(raw, ns, val_sp, version, true),
                        16 if name[5] == b'-' && eq_ci8(name, 0, b"proxy-co") && eq_ci8(name, 8, b"nnection") => keep = false,
                        17 if name[8] == b'-' && eq_ci8(name, 0, b"transfer") && eq_ci8(name, 9, b"encoding") => { keep = false; framing.header_no_underscores(raw, ns, val_sp, version, true); }
                        _ => {}
                    }
                }
                if keep {
                    let hdr = SpanHeader { name: ns, value: val_sp };
                    if heap.is_empty() && kept_count < stack.len() { stack[kept_count] = hdr; }
                    else { if heap.is_empty() { heap.reserve(16); heap.extend_from_slice(stack); } heap.push(hdr); }
                    kept_count += 1;
                }
                pos = eol + 2;
            }
            let meta = framing.finish(raw, Some(method_sp), Some(path_sp), version, None)?;
            ensure!(config.role == crate::conn::H2Role::Server, H2Error::ProtocolError);
            ensure!(config.max_concurrent_streams > 0, H2Error::MaxConcurrentStreamsExceeded);
            ensure!(version == 1, H2Error::InvalidH2cUpgrade);
            let host = meta.host.ok_or(H2Error::InvalidH2cUpgrade)?.as_slice(raw);
            ensure!(!meta.is_chunked && meta.content_length.is_none_or(|cl| cl == 0), H2Error::InvalidH2cUpgrade);
            let method = method_sp.as_slice(raw);
            ensure!(method != b"CONNECT", H2Error::InvalidH2cUpgrade);
            ensure!(has_conn_upgrade && has_conn_settings && has_upgrade_h2c, H2Error::InvalidH2cUpgrade);
            let settings_raw = http2_settings.ok_or(H2Error::InvalidH2cUpgrade)?;
            let raw_target = path_sp.as_slice(raw);
            let scheme: &'a [u8] = if raw_target.len() >= 8 && raw_target[..8].eq_ignore_ascii_case(b"https://") { b"https" }
                else if raw_target.len() >= 7 && raw_target[..7].eq_ignore_ascii_case(b"http://") { b"http" }
                else if host.ends_with(b":443") { b"https" } else { b"http" };
            let (path_pre, path_tail) = http1_target_to_path(raw_target);
            if path_pre.is_empty() && path_tail.len() == raw_target.len() {
                ensure!(!path_tail.is_empty(), H2Error::InvalidPseudoHeader);
                if path_tail == b"*" { ensure!(method == b"OPTIONS", H2Error::HeaderSecurity(SecureError::MalformedRequestTarget)); }
                else { ensure!(path_tail[0] == b'/' && !(path_tail.len() > 1 && path_tail[1] == b'/'), H2Error::HeaderSecurity(SecureError::MalformedRequestTarget)); }
            } else { validate_h2c_path_slow(path_pre, path_tail, method, cfg)?; }
            Ok(H2cParsed { method, scheme, host, path_pre, path_tail, settings_raw, content_length: meta.content_length, consumed: pos, kept_count, extra_bloom, extra_hops })
        }
        #[inline] pub(crate) fn populate_h2c_scratch<'a>(raw: &'a [u8], kept: &[SpanHeader], v: &H2cParsed<'a>, config: &H2Config, scratch: &mut HeaderBlockScratch) -> Result<(H2RequestHead, Option<&'a [u8]>), H2Error> {
            let max_list = config.max_header_list_size;
            let mut list_size = v.method.len() + v.scheme.len() + v.host.len() + v.path_pre.len() + v.path_tail.len() + 29 + 4 * HPACK_ENTRY_OVERHEAD;
            ensure!(list_size <= max_list, H2Error::HeaderListTooLarge);
            let method_span = scratch.push_raw_prefixed(b":method", b"", v.method)?.value;
            let scheme_span = scratch.push_raw_prefixed(b":scheme", b"", v.scheme)?.value;
            let authority_span = scratch.push_raw_prefixed(b":authority", b"", v.host)?.value;
            let path_span = scratch.push_raw_prefixed(b":path", v.path_pre, v.path_tail)?.value;
            let mut priority_val = None;
            for h in kept {
                let (name, value) = (h.name.as_slice(raw), h.value.as_slice(raw));
                if v.extra_bloom != 0 && matches_extra_hop(v.extra_bloom, &v.extra_hops, name) { continue; }
                if name.len() == 2 && (u16::from_le_bytes([name[0], name[1]]) | 0x2020) == u16::from_le_bytes(*b"te") { push_checked(scratch, b"te", b"", b"trailers", &mut list_size, max_list)?; continue; }
                if name.len() == 8 && priority_val.is_none() && eq_ci8(name, 0, b"priority") { priority_val = Some(value); }
                let next = list_size.saturating_add(name.len() + value.len() + HPACK_ENTRY_OVERHEAD);
                ensure!(next <= max_list, H2Error::HeaderListTooLarge);
                list_size = next;
                scratch.push_raw_lower_name(name, value)?;
            }
            ensure!(scratch.len() <= config.header_security.max_headers, H2Error::HeaderSecurity(SecureError::TooLarge));
            Ok((H2RequestHead { method: method_span, scheme: Some(scheme_span), authority: Some(authority_span), path: Some(path_span), protocol: None, host: None, content_length: v.content_length, regular_start: 4, header_count: scratch.len() }, priority_val))
        }
    }
}

use h2c::{decode_h2c_settings, parse_h2c_upgrade_head, populate_h2c_scratch};

doc_enum! {
    /// Endpoint role for an [`H2Connection`] (RFC 9113 §5.1.1).
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub enum H2Role {
        Server => "Server role: accepts client-initiated odd streams and emits responses.";
        Client => "Client role: initiates odd streams and receives server responses.";
    }
}

impl_default!(H2Role => Self::Server);

macro_rules! define_h2_config {
    ($($field:ident: $ty:ty = $default:expr, $setter:ident($arg:ident) = $val:expr, $doc:literal;)*) => {
        /// Security-hardened configuration for an [`H2Connection`].
        #[non_exhaustive] #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub struct H2Config { $(#[doc = $doc] pub $field: $ty,)* }
        impl H2Config {
            /// Creates a fail-closed HTTP/2 configuration with RFC 9113 defaults and DoS guards.
            ///
            /// For network-facing endpoints that receive raw TCP/TLS streams, prefer [`Self::strict`]
            /// (which sets `require_preface: true`) to enforce the RFC 9113 §3.4 client connection
            /// preface and mandatory initial `SETTINGS` frame before accepting any other frames.
            pub const fn new() -> Self { Self { $($field: $default,)* } }
            /// Creates a strict RFC 9113 §3.4/§3.5 HTTP/2 configuration with `require_preface: true`.
            pub const fn strict() -> Self { Self::new().with_require_preface(true) }
            $(#[doc = $doc] pub const fn $setter(mut self, $arg: $ty) -> Self { self.$field = $val; self })*
        }
        impl Default for H2Config { fn default() -> Self { Self::new() } }
    };
}

define_h2_config! {
    max_frame_size: u32 = MIN_MAX_FRAME_SIZE, with_max_frame_size(v) = match v { ..MIN_MAX_FRAME_SIZE => MIN_MAX_FRAME_SIZE, MAX_MAX_FRAME_SIZE.. => MAX_MAX_FRAME_SIZE, v => v }, "Maximum accepted frame payload size (`16_384..=16_777_215`, default `16_384`).";
    max_header_list_size: usize = 65_536, with_max_header_list_size(v) = v, "Maximum decoded header list size in RFC 9113 §6.5.2 bytes (default `65_536`).";
    max_concurrent_streams: u32 = 100, with_max_concurrent_streams(v) = v, "Maximum concurrent active remote streams (default `100`).";
    max_continuation_frames: u32 = 8, with_max_continuation_frames(v) = v, "Maximum `CONTINUATION` frames allowed per header block (flood protection, default `8`).";
    max_rst_stream_per_conn: u32 = 100, with_max_rst_stream_per_conn(v) = v, "Maximum `RST_STREAM` frames or peer-induced stream errors allowed per connection (CVE-2023-44487 / CVE-2025-8671 guard, default `100`).";
    max_control_frames: u32 = 1_000, with_max_control_frames(v) = v, "Maximum consecutive control, error, or empty `DATA` frames allowed without productive request/data progress (default `1_000`).";
    max_informational_responses: u32 = 8, with_max_informational_responses(v) = v, "Maximum `1xx` informational responses allowed per stream (flood protection, default `8`).";
    initial_window_size: u32 = DEFAULT_INITIAL_WINDOW_SIZE, with_initial_window_size(v) = if v > MAX_WINDOW_SIZE { MAX_WINDOW_SIZE } else { v }, "Initial stream flow-control window size (`0..=2^31 - 1`, default `65_535`).";
    initial_connection_window_size: u32 = DEFAULT_INITIAL_WINDOW_SIZE, with_initial_connection_window_size(v) = match v { ..DEFAULT_INITIAL_WINDOW_SIZE => DEFAULT_INITIAL_WINDOW_SIZE, MAX_WINDOW_SIZE.. => MAX_WINDOW_SIZE, v => v }, "Initial connection-level receive flow-control window size (`65_535..=2^31 - 1`, default `65_535`).";
    window_update_threshold: u32 = 0, with_window_update_threshold(v) = if v > MAX_WINDOW_SIZE { MAX_WINDOW_SIZE } else { v }, "Minimum accumulated released bytes before `release_capacity` emits a coalesced `WINDOW_UPDATE` (`0` = emit immediately, e.g. `32_768` for half-window coalescing).";
    header_table_size: usize = DEFAULT_HEADER_TABLE_SIZE, with_header_table_size(v) = v, "HPACK `SETTINGS_HEADER_TABLE_SIZE` upper bound (default `4096`).";
    header_security: SecureConfig = SecureConfig::new(), with_header_security(v) = v, "`marbhttp-header-secure` policy applied to decoded HTTP/2 headers.";
    max_body: u64 = 16 * 1024 * 1024, with_max_body(v) = v, "Maximum allowed request body size in bytes across `DATA` frames (default `16 MiB`).";
    allow_h2c_upgrade: bool = true, with_allow_h2c_upgrade(v) = v, "Whether HTTP/1.1 `Upgrade: h2c` cleartext upgrades are permitted (default `true`).";
    role: H2Role = H2Role::Server, with_role(v) = v, "Connection endpoint role (`Server` or `Client`, default `Server`).";
    enable_connect_protocol: bool = false, with_enable_connect_protocol(v) = v, "Whether to advertise RFC 8441 `SETTINGS_ENABLE_CONNECT_PROTOCOL` (`0x08`, default `false`).";
    no_rfc7540_priorities: bool = false, with_no_rfc7540_priorities(v) = v, "Whether to advertise RFC 9218 `SETTINGS_NO_RFC7540_PRIORITIES` (`0x09`, default `false`).";
    require_preface: bool = false, with_require_preface(v) = v, "Enforce RFC 9113 §3.4 client connection preface (server) and mandatory initial `SETTINGS` frame before accepting other frames (default `false`).";
    bdp_auto_tune_stream_window: bool = false, with_bdp_auto_tune_stream_window(v) = v, "Whether [`H2Connection::on_bdp_ping_ack`] also scales local `SETTINGS_INITIAL_WINDOW_SIZE` via a transactional `SETTINGS` frame (default `false`).";
}

doc_enum! {
    /// RFC 9113 §5.1 HTTP/2 stream lifecycle state.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum StreamState {
        Idle => "Stream has not been opened yet.";
        Open => "Stream is open in both directions.";
        HalfClosedRemote => "Remote peer sent `END_STREAM`; no further `DATA` or `HEADERS` allowed from remote.";
        HalfClosedLocal => "Local peer sent `END_STREAM`.";
        Closed => "Stream is closed.";
    }
}

compact_items! {
    /// True O(1) RFC 9218 §9 priority scheduler using 8 urgency buckets (`0..=7`), a non-empty bitmask,
    /// and a generation-stamped O(1) active-stream [`IntMap`] for lazy deduplication, removal, and reprioritization.
    #[derive(Clone, Debug, Default)] pub struct PriorityScheduler { buckets: [VecDeque<(u32, u32)>; 8], non_empty_mask: u8, active: IntMap<u32>, next_gen: u32 }
    impl PriorityScheduler {
        /// Creates an empty [`PriorityScheduler`].
        #[inline] pub const fn new() -> Self { Self { buckets: [VecDeque::new(), VecDeque::new(), VecDeque::new(), VecDeque::new(), VecDeque::new(), VecDeque::new(), VecDeque::new(), VecDeque::new()], non_empty_mask: 0, active: IntMap::new(), next_gen: 1 } }
        /// Returns `true` if no streams are currently queued.
        #[inline(always)] pub const fn is_empty(&self) -> bool { self.active.is_empty() }
        /// Queues `stream_id` into its RFC 9218 urgency bucket (`0..=7`) in O(1).
        #[inline] pub fn push(&mut self, stream_id: u32, priority: StreamPriority) {
            if stream_id == 0 { return; }
            let u = priority.urgency.min(7) as u32;
            if self.active.get(stream_id as u64).is_some_and(|&m| (m & 7) == u) { return; }
            let g = self.next_gen;
            self.next_gen = g.wrapping_add(1) & 0x1FFF_FFFF;
            if self.next_gen == 0 { self.next_gen = 1; }
            self.active.insert(stream_id as u64, (g << 3) | u);
            self.buckets[u as usize].push_back((stream_id, g));
            self.non_empty_mask |= 1u8 << u;
        }
        /// Removes `stream_id` in O(1) via lazy generation invalidation (stale deque entries are discarded on pop).
        #[inline] pub fn remove(&mut self, stream_id: u32) { self.active.remove(stream_id as u64); }
        /// Updates `stream_id`'s bucket when its RFC 9218 [`StreamPriority`] changes in O(1).
        #[inline] pub fn reprioritize(&mut self, stream_id: u32, priority: StreamPriority) { self.push(stream_id, priority); }
        /// Pops the next highest-priority writable stream in O(1) amortized via `trailing_zeros()`, skipping flow-control-blocked streams without heap allocation.
        #[inline] pub fn next_stream(&mut self, conn: &H2Connection, requeue_if_incremental: bool) -> Option<u32> {
            if conn.conn_send_window() <= 0 { return None; }
            let mut mask = self.non_empty_mask;
            while mask != 0 {
                let u = mask.trailing_zeros() as usize;
                let mut remaining = self.buckets[u].len();
                let mut jumped_higher = false;
                while remaining > 0 {
                    remaining -= 1;
                    let Some((sid, g)) = self.buckets[u].pop_front() else { break };
                    let Some(&meta) = self.active.get(sid as u64) else { continue };
                    if (meta >> 3) != g || (meta & 7) as usize != u { continue; }
                    if !matches!(conn.stream_state(sid), StreamState::Open | StreamState::HalfClosedRemote) { self.active.remove(sid as u64); continue; }
                    let prio = conn.stream_priority(sid);
                    let nu = prio.urgency.min(7) as usize;
                    if nu != u {
                        self.push(sid, prio);
                        mask |= 1u8 << nu;
                        if nu < u { jumped_higher = true; break; }
                        continue;
                    }
                    if conn.stream_send_window(sid).is_some_and(|w| w <= 0) {
                        self.buckets[u].push_back((sid, g));
                        continue;
                    }
                    if requeue_if_incremental {
                        if prio.incremental { self.buckets[u].push_back((sid, g)); } else { self.buckets[u].push_front((sid, g)); }
                    } else { self.active.remove(sid as u64); }
                    if self.buckets[u].is_empty() { self.non_empty_mask &= !(1u8 << u); }
                    return Some(sid);
                }
                if self.buckets[u].is_empty() { self.non_empty_mask &= !(1u8 << u); }
                if !jumped_higher { mask &= !(1u8 << u); }
            }
            None
        }
    }
    const MAX_PENDING_PRIORITIES: usize = 64;
    const MAX_LOCAL_RESET_STREAMS: usize = 64;
    const MAX_SETTINGS_PARAMS: usize = 64;
    const DEFAULT_PRE_ACK_MAX_CONCURRENT_STREAMS: u32 = 100;
    const RST_DECAY_CLEAN_STREAMS: u8 = 8;
    const FLAG_HAS_CL: u8 = 1 << 0;
    const FLAG_HEADERS_RECV: u8 = 1 << 1;
    const FLAG_LOCAL_HDRS_SENT: u8 = 1 << 2;
    const FLAG_METHOD_SHIFT: u8 = 3;
    const FLAG_WRITABLE_LINKED: u8 = 1 << 5;
    const FLAG_DATA_READY: u8 = 1 << 6;
    const FLAG_READY_LINKED: u8 = 1 << 7;
    #[inline(always)] const fn pack_method(m: RequestMethod) -> u8 { match m { RequestMethod::Other => 0, RequestMethod::Head => 1, RequestMethod::Connect => 2 } }
    #[inline(always)] const fn unpack_method(flags: u8) -> RequestMethod { match (flags >> FLAG_METHOD_SHIFT) & 0x3 { 1 => RequestMethod::Head, 2 => RequestMethod::Connect, _ => RequestMethod::Other } }
    /// Compact 56-byte stream state slot with intrusive O(1) writable and data-ready list links.
    #[derive(Clone, Copy, Debug)] struct StreamEntry { sid: u32, recv_window: i32, send_window: i32, pending_release: u32, informational_count: u32, w_prev: u32, w_next: u32, r_prev: u32, r_next: u32, body_expected: u64, body_received: u64, priority: StreamPriority, state: StreamState, flags: u8 }
    #[derive(Clone, Copy, Debug)] struct StreamInit { state: StreamState, expected: Option<u64>, headers_received: bool, local_headers_sent: bool, method: RequestMethod, priority: StreamPriority }
    #[derive(Clone, Debug, Default)] struct BoundedIdSet { queue: VecDeque<u32>, set: IntMap<()> }
    impl BoundedIdSet {
        #[inline(always)] fn contains(&self, sid: u32) -> bool { self.set.get(sid as u64).is_some() }
        #[cold] #[inline(never)] fn insert(&mut self, sid: u32, cap: usize) {
            if self.set.get(sid as u64).is_some() { return; }
            if self.queue.len() >= cap { if let Some(old) = self.queue.pop_front() { self.set.remove(old as u64); } }
            self.queue.push_back(sid);
            self.set.insert(sid as u64, ());
        }
    }
    #[derive(Clone, Copy, Debug, Default)] struct BdpState { ping_sent_us: u64, ping_opaque: [u8; 8], ping_in_flight: bool, bytes_since_ping: u64, last_rtt_us: Option<u64> }
    #[derive(Clone, Debug, Default)] struct ColdQueues { pending_priorities: IntMap<StreamPriority>, pending_local_settings: VecDeque<PendingLocalSettings>, local_reset_streams: BoundedIdSet, peer_reset_streams: BoundedIdSet, bdp: BdpState }
    impl StreamEntry {
        const EMPTY: Self = Self { sid: 0, recv_window: 0, send_window: 0, pending_release: 0, informational_count: 0, w_prev: 0, w_next: 0, r_prev: 0, r_next: 0, body_expected: 0, body_received: 0, priority: StreamPriority::DEFAULT, state: StreamState::Idle, flags: 0 };
        #[inline(always)] fn new(sid: u32, recv_window: u32, send_window: u32, max_body: u64, init: StreamInit) -> Result<Self, H2Error> {
            let (body_expected, has_cl) = match init.expected { Some(cl) => { ensure!(cl <= max_body, H2Error::BodyTooLarge); (cl, FLAG_HAS_CL) } None => (0, 0) };
            let flags = has_cl | if init.headers_received { FLAG_HEADERS_RECV } else { 0 } | if init.local_headers_sent { FLAG_LOCAL_HDRS_SENT } else { 0 } | (pack_method(init.method) << FLAG_METHOD_SHIFT);
            Ok(Self { sid, recv_window: recv_window as i32, send_window: send_window as i32, pending_release: 0, informational_count: 0, w_prev: 0, w_next: 0, r_prev: 0, r_next: 0, body_expected, body_received: 0, priority: init.priority, state: init.state, flags })
        }
        #[inline(always)] const fn headers_received(&self) -> bool { (self.flags & FLAG_HEADERS_RECV) != 0 }
        #[inline(always)] const fn local_headers_sent(&self) -> bool { (self.flags & FLAG_LOCAL_HDRS_SENT) != 0 }
        #[inline(always)] const fn request_method(&self) -> RequestMethod { unpack_method(self.flags) }
        #[inline(always)] fn set_headers_received(&mut self) { self.flags |= FLAG_HEADERS_RECV; }
        #[inline(always)] fn set_local_headers_sent(&mut self) { self.flags |= FLAG_LOCAL_HDRS_SENT; }
        #[inline(always)] fn set_body_expected(&mut self, expected: Option<u64>, max_body: u64) -> Result<(), H2Error> {
            match expected {
                Some(cl) => { ensure!(cl <= max_body, H2Error::BodyTooLarge); (self.body_expected, self.body_received) = (cl, 0); self.flags |= FLAG_HAS_CL; }
                None => { (self.body_expected, self.body_received) = (0, 0); self.flags &= !FLAG_HAS_CL; }
            }
            Ok(())
        }
        #[inline(always)] fn push_body(&mut self, len: usize, max_body: u64) -> Result<(), H2Error> {
            let n = len as u64;
            if (self.flags & FLAG_HAS_CL) != 0 { ensure!(n <= self.body_expected - self.body_received, H2Error::ContentLengthMismatch); } else { ensure!(n <= max_body - self.body_received, H2Error::BodyTooLarge); }
            self.body_received += n; Ok(())
        }
        #[inline(always)] const fn finish_body(&self) -> Result<(), H2Error> { if (self.flags & FLAG_HAS_CL) != 0 && self.body_received != self.body_expected { return Err(H2Error::ContentLengthMismatch); } Ok(()) }
    }
    #[derive(Clone, Copy, Debug, PartialEq, Eq)] enum HeaderBlockKind { Request, Response, Trailers, Refused(H2Error), Ignored }
    #[derive(Clone, Debug)] struct ContinuationState { stream_id: u32, end_stream: bool, kind: HeaderBlockKind, frames_seen: u32, header_block: Vec<u8> }
    #[derive(Clone, Debug)] struct OutboundEncoder { hpack: HpackEncoder, buf: Vec<u8> }
    #[derive(Clone, Copy)] enum OutboundHeaders<'a> { Pairs(&'a [(&'a [u8], &'a [u8])]), Modes(&'a [(&'a [u8], &'a [u8], IndexingMode)]) }
    #[derive(Clone, Copy, Debug, Default)] struct PendingLocalSettings { header_table_size: Option<usize>, max_frame_size: Option<u32>, max_concurrent_streams: Option<u32>, max_header_list_size: Option<usize>, initial_window_size: Option<u32> }
    #[inline(always)] fn add_window(win: &mut i64, delta: i64) -> Result<(), H2Error> { let next = *win + delta; ensure!(next <= MAX_WINDOW_SIZE as i64, H2Error::WindowOverflow); *win = next; Ok(()) }
    #[inline(always)] fn add_window_i32(win: &mut i32, delta: i64) -> Result<(), H2Error> { let next = (*win as i64) + delta; ensure!(next <= MAX_WINDOW_SIZE as i64 && next >= i32::MIN as i64, H2Error::WindowOverflow); *win = next as i32; Ok(()) }
    #[inline(always)] fn update_connect_protocol(flag: &mut bool, val: u32) -> Result<(), H2Error> { ensure!(val <= 1 && (val == 1 || !*flag), H2Error::ProtocolError); *flag |= val == 1; Ok(()) }
    #[inline(always)] fn update_immutable_bool_setting(slot: &mut Option<bool>, val: u32) -> Result<(), H2Error> { ensure!(val <= 1, H2Error::ProtocolError); let b = val == 1; if let Some(prev) = *slot { ensure!(prev == b, H2Error::ProtocolError); } else { *slot = Some(b); } Ok(()) }
    #[inline(always)] const fn entry_size(n: usize, v: usize) -> usize { n.saturating_add(v).saturating_add(HPACK_ENTRY_OVERHEAD) }
    #[cold] #[inline(never)] fn validate_outbound_name_slow(name: &[u8]) -> Result<(), H2Error> {
        ensure!(!name.is_empty() && name.iter().all(|&b| TE_TOKEN_CHARS[b as usize] && !b.is_ascii_uppercase()), H2Error::InvalidHeaderName);
        Ok(())
    }
    #[cold] #[inline(never)] fn validate_outbound_value_slow(value: &[u8]) -> Result<(), H2Error> {
        if let (Some(&f), Some(&l)) = (value.first(), value.last()) { ensure!(!matches!(f, b' ' | b'\t') && !matches!(l, b' ' | b'\t'), H2Error::InvalidHeaderValue); }
        ensure!(value_control_free(value), H2Error::InvalidHeaderValue);
        Ok(())
    }
    #[cold] #[inline(never)] fn validate_outbound_scheme_slow(v: &[u8]) -> Result<(), H2Error> {
        ensure!(!v.is_empty() && v[0].is_ascii_alphabetic() && v[1..].iter().all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.')), H2Error::InvalidPseudoHeader);
        Ok(())
    }
    #[inline(always)] fn validate_outbound_val(value: &[u8]) -> Result<(), H2Error> {
        if !is_valid_strict_header_value(value) { validate_outbound_value_slow(value)?; }
        Ok(())
    }
    #[inline(always)] fn validate_outbound_regular_header(name: &[u8], value: &[u8], trailers: bool) -> Result<(), H2Error> {
        if !is_valid_strict_header_name(name) { validate_outbound_name_slow(name)?; }
        validate_outbound_val(value)?;
        ensure!(!is_forbidden_header_name(name) && !(name == b"te" && (trailers || value != b"trailers")) && !(trailers && matches!(name, b"host" | b"content-length")), H2Error::ForbiddenHeader);
        Ok(())
    }
    #[inline(always)] fn parse_outbound_status(v: &[u8]) -> Option<u16> {
        let &[a, b, c] = v else { return None };
        let (d0, d1, d2) = (a.wrapping_sub(b'0'), b.wrapping_sub(b'0'), c.wrapping_sub(b'0'));
        if d0 == 0 || d0 > 5 || d1 > 9 || d2 > 9 { return None; }
        let code = (d0 as u16) * 100 + (d1 as u16) * 10 + (d2 as u16);
        (code != 101).then_some(code)
    }
    #[inline] fn validate_request_outbound<'a>(iter: impl Iterator<Item = (&'a [u8], &'a [u8])>, allow_connect_proto: bool) -> Result<(RequestMethod, usize), H2Error> {
        let (mut in_pseudo, mut method, mut scheme, mut authority, mut path, mut has_proto, mut total) = (true, None, false, false, false, false, 0usize);
        for (n, v) in iter {
            total = total.saturating_add(entry_size(n.len(), v.len()));
            if n.first() == Some(&b':') {
                ensure!(in_pseudo, H2Error::InvalidPseudoHeader);
                validate_outbound_val(v)?;
                match n {
                    b":method" if method.is_none() => { ensure!(!v.is_empty() && v.iter().all(|&b| TE_TOKEN_CHARS[b as usize]), H2Error::InvalidPseudoHeader); method = Some(v); }
                    b":scheme" if !scheme => { if v != b"https" && v != b"http" { validate_outbound_scheme_slow(v)?; } scheme = true; }
                    b":authority" if !authority => { authority = true; }
                    b":path" if !path => { ensure!(!v.is_empty(), H2Error::InvalidPseudoHeader); path = true; }
                    b":protocol" if !has_proto => { ensure!(allow_connect_proto, H2Error::ProtocolError); ensure!(!v.is_empty() && v.iter().all(|&b| TE_TOKEN_CHARS[b as usize]), H2Error::InvalidPseudoHeader); has_proto = true; }
                    _ => return Err(H2Error::InvalidPseudoHeader),
                }
            } else {
                in_pseudo = false;
                validate_outbound_regular_header(n, v, false)?;
            }
        }
        let m_kind = RequestMethod::from_bytes(method.ok_or(H2Error::InvalidPseudoHeader)?);
        if m_kind == RequestMethod::Connect {
            ensure!(authority && if has_proto { scheme && path } else { !scheme && !path }, H2Error::InvalidPseudoHeader);
        } else {
            ensure!(!has_proto && scheme && path, H2Error::InvalidPseudoHeader);
        }
        Ok((m_kind, total))
    }
    #[inline] fn validate_response_outbound<'a>(iter: impl Iterator<Item = (&'a [u8], &'a [u8])>, informational: bool) -> Result<usize, H2Error> {
        let (mut in_pseudo, mut has_status, mut total) = (true, false, 0usize);
        for (n, v) in iter {
            total = total.saturating_add(entry_size(n.len(), v.len()));
            if n.first() == Some(&b':') {
                ensure!(in_pseudo && n == b":status" && !has_status, H2Error::InvalidPseudoHeader);
                validate_outbound_val(v)?;
                let code = parse_outbound_status(v).ok_or(H2Error::InvalidPseudoHeader)?;
                ensure!(if informational { code < 200 } else { code >= 200 }, H2Error::InvalidPseudoHeader);
                has_status = true;
            } else {
                in_pseudo = false;
                validate_outbound_regular_header(n, v, false)?;
            }
        }
        ensure!(has_status, H2Error::InvalidPseudoHeader);
        Ok(total)
    }
    #[inline] fn validate_trailers_outbound<'a>(iter: impl Iterator<Item = (&'a [u8], &'a [u8])>) -> Result<usize, H2Error> {
        let mut total = 0usize;
        for (n, v) in iter {
            ensure!(n.first() != Some(&b':'), H2Error::InvalidPseudoHeader);
            validate_outbound_regular_header(n, v, true)?;
            total = total.saturating_add(entry_size(n.len(), v.len()));
        }
        Ok(total)
    }
    #[inline] fn write_header_frames(stream_id: u32, end_stream: bool, block: &[u8], max_frame_size: u32, out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
        let max_f = max_frame_size as usize;
        write_atomic(out, |out| {
            let (first, mut rem) = block.split_at(block.len().min(max_f));
            encode_frame(&Frame::Headers { stream_id, end_stream, end_headers: rem.is_empty(), priority: None, header_block: first, pad_len: 0 }, out)?;
            while !rem.is_empty() { let (chunk, next) = rem.split_at(rem.len().min(max_f)); encode_frame(&Frame::Continuation { stream_id, end_headers: next.is_empty(), header_block: chunk }, out)?; rem = next; }
            Ok(())
        })
    }
}

doc_struct_enum! {
    /// Events emitted by [`H2Connection::feed_frame`].
    #[non_exhaustive]
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum H2Event<'a> {
        Settings => "A validated `SETTINGS` frame (or `SETTINGS ACK`) was processed." { ack: bool => "Whether the `ACK` flag was set.", }
        Ping => "A `PING` frame (or `PING ACK`) was received." { ack: bool => "Whether the `ACK` flag was set.", opaque_data: [u8; 8] => "8-byte opaque ping payload.", }
        WindowUpdate => "A `WINDOW_UPDATE` frame updated the connection (`stream_id == 0`) or stream send window." { stream_id: u32 => "Target stream ID (`0` for connection).", increment: u32 => "Applied window increment.", }
        GoAway => "A `GOAWAY` frame was received." { last_stream_id: u32 => "Highest stream ID the peer processed.", error_code: ErrorCode => "Peer error code.", debug_data: &'a [u8] => "Opaque debug data slice.", }
        RstStream => "A `RST_STREAM` frame closed `stream_id`." { stream_id: u32 => "Reset stream identifier.", error_code: ErrorCode => "Peer error code.", }
        Priority => "A `PRIORITY` frame was received." { stream_id: u32 => "Target stream identifier.", priority: PrioritySpec => "Priority specification.", }
        PriorityUpdate => "An RFC 9218 `PRIORITY_UPDATE` frame (`0x10` / `0x11`) was received." { push: bool => "`true` for push-stream (`0x11`), `false` for request-stream (`0x10`).", prioritized_element_id: u32 => "Non-zero 31-bit prioritized stream or push identifier.", priority_field_value: &'a [u8] => "Structured Fields priority value bytes.", }
        RequestHeaders => "A complete, HPACK-decoded, and `marbhttp-header-secure`-validated HTTP/2 request head.\n\nSpans inside `head` index into [`H2Connection::header_scratch`]." { stream_id: u32 => "Stream identifier.", head: H2RequestHead => "Validated request head metadata.", end_stream: bool => "Whether `END_STREAM` was set on the `HEADERS` frame.", }
        InformationalResponse => "A validated HTTP/2 `1xx` informational response head (client role).\n\nSpans inside `head` index into [`H2Connection::header_scratch`]." { stream_id: u32 => "Stream identifier.", head: H2ResponseHead => "Validated 1xx response head metadata.", }
        Response => "A complete, HPACK-decoded, and `marbhttp-header-secure`-validated HTTP/2 final response head (client role).\n\nSpans inside `head` index into [`H2Connection::header_scratch`]." { stream_id: u32 => "Stream identifier.", head: H2ResponseHead => "Validated response head metadata.", end_stream: bool => "Whether `END_STREAM` was set on the `HEADERS` frame.", }
        Trailers => "A complete, validated HTTP/2 trailing header block (spans in [`H2Connection::header_scratch`])." { stream_id: u32 => "Stream identifier.", }
        Data => "A validated `DATA` frame payload for `stream_id`." { stream_id: u32 => "Stream identifier.", data: &'a [u8] => "Unpadded application payload slice.", end_stream: bool => "Whether `END_STREAM` was set.", }
        ContinuationPending => "A `HEADERS` or `CONTINUATION` frame without `END_HEADERS` was buffered." { stream_id: u32 => "Stream identifier awaiting further `CONTINUATION` frames.", }
        Ignored => "An unknown extension frame was ignored per RFC 9113 §4.1." { frame_type: FrameType => "Unknown frame type.", stream_id: u32 => "Stream identifier.", }
    }
}

compact_items! {
    #[derive(Clone, Debug)] struct WritableBuckets { head: [u32; 8], tail: [u32; 8], mask: u8 }
    impl WritableBuckets { #[inline(always)] const fn new() -> Self { Self { head: [0; 8], tail: [0; 8], mask: 0 } } }
    /// RFC 9113 HTTP/2 connection and stream state machine supporting both server and client roles.
    #[derive(Clone, Debug)] pub struct H2Connection {
        config: H2Config, preface_received: bool, remote_settings_received: bool, local_settings_sent: bool, conn_window_announced: bool,
        remote_enable_connect_protocol: bool, local_no_rfc7540_priorities: Option<bool>, remote_no_rfc7540_priorities: Option<bool>,
        hpack: HpackDecoder, scratch: HeaderBlockScratch, outbound: Option<Box<OutboundEncoder>>,
        inline_streams: [StreamEntry; 8], inline_count: u8, streams: IntMap<StreamEntry>, writable: WritableBuckets, ready_writable: WritableBuckets, cold: Option<Box<ColdQueues>>,
        last_remote_stream_id: u32, last_local_stream_id: u32, next_local_stream_id: u32,
        conn_recv_window: i64, conn_send_window: i64, active_conn_recv_window: u32, pending_conn_release: u32, last_data_flow_len: u32, last_consumed_frame_len: u32,
        remote_initial_window_size: u32, remote_max_frame_size: u32, remote_max_header_list_size: Option<u32>,
        active_max_frame_size: u32, active_max_concurrent_streams: u32, active_max_header_list_size: usize, active_initial_window_size: u32,
        remote_header_table_size: usize, peer_header_table_size: usize, outbound_pending_min: Option<u32>, outbound_pending_final: Option<u32>, remote_max_concurrent_streams: Option<u32>,
        local_goaway_last_stream_id: Option<u32>, remote_goaway_last_stream_id: Option<u32>,
        rst_stream_count: u32, clean_stream_completions: u8, control_frame_streak: u32,
        last_stream_error: Option<StreamErrorContext>, continuation: Option<ContinuationState>,
    }
    #[inline(always)] const fn is_entry_writable(e: &StreamEntry) -> bool { e.sid != 0 && e.send_window > 0 && matches!(e.state, StreamState::Open | StreamState::HalfClosedRemote) }
    #[inline(always)] const fn inline_slot(sid: u32) -> usize { ((sid >> 1) & 7) as usize }
}

impl_default!(H2Connection => Self::new(H2Config::new()));

impl H2Connection {
    compact_items! {
        /// Creates a new [`H2Connection`] using `config` (defaults to [`H2Role::Server`]).
        #[inline] pub fn new(mut config: H2Config) -> Self {
            config.max_frame_size = config.max_frame_size.clamp(MIN_MAX_FRAME_SIZE, MAX_MAX_FRAME_SIZE);
            config.initial_window_size = config.initial_window_size.min(MAX_WINDOW_SIZE);
            config.initial_connection_window_size = config.initial_connection_window_size.clamp(DEFAULT_INITIAL_WINDOW_SIZE, MAX_WINDOW_SIZE);
            config.window_update_threshold = config.window_update_threshold.min(MAX_WINDOW_SIZE);
            config.header_security.allow_extended_connect = config.enable_connect_protocol;
            Self {
                hpack: HpackDecoder::new(config.header_table_size), scratch: HeaderBlockScratch::new(), outbound: None,
                inline_streams: [StreamEntry::EMPTY; 8], inline_count: 0, streams: IntMap::new(), writable: WritableBuckets::new(), ready_writable: WritableBuckets::new(), cold: None,
                last_remote_stream_id: 0, last_local_stream_id: 0, next_local_stream_id: if config.role == H2Role::Client { 1 } else { 2 },
                conn_recv_window: config.initial_connection_window_size as i64, conn_send_window: DEFAULT_INITIAL_WINDOW_SIZE as i64, active_conn_recv_window: config.initial_connection_window_size,
                pending_conn_release: 0, last_data_flow_len: 0, last_consumed_frame_len: 0, conn_window_announced: config.initial_connection_window_size == DEFAULT_INITIAL_WINDOW_SIZE,
                remote_initial_window_size: DEFAULT_INITIAL_WINDOW_SIZE, remote_max_frame_size: MIN_MAX_FRAME_SIZE, remote_max_header_list_size: None,
                active_max_frame_size: config.max_frame_size, active_max_concurrent_streams: config.max_concurrent_streams,
                active_max_header_list_size: config.max_header_list_size, active_initial_window_size: config.initial_window_size,
                remote_header_table_size: DEFAULT_HEADER_TABLE_SIZE.min(config.header_table_size), peer_header_table_size: DEFAULT_HEADER_TABLE_SIZE, outbound_pending_min: None, outbound_pending_final: None,
                remote_max_concurrent_streams: None, remote_enable_connect_protocol: false, local_no_rfc7540_priorities: None, remote_no_rfc7540_priorities: None,
                local_goaway_last_stream_id: None, remote_goaway_last_stream_id: None, rst_stream_count: 0, clean_stream_completions: 0,
                control_frame_streak: 0, last_stream_error: None, continuation: None, config, preface_received: false, remote_settings_received: false, local_settings_sent: false,
            }
        }
        /// Creates a new client-role [`H2Connection`] with the given [`H2Config`].
        pub fn new_client(config: H2Config) -> Self { Self::new(config.with_role(H2Role::Client)) }
        /// Creates a new [`H2Connection`] with an explicit [`H2Role`].
        pub fn with_role(config: H2Config, role: H2Role) -> Self { Self::new(config.with_role(role)) }
        /// Marks `stream_id` as locally closed (e.g. after sending a response with `END_STREAM`).
        pub fn close_local(&mut self, stream_id: u32) { self.close_stream_side(stream_id, StreamState::HalfClosedRemote, StreamState::HalfClosedLocal); }
        /// Appends the 24-byte client connection preface to `out` (client role only).
        pub fn write_client_preface(&mut self, out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> { ensure!(self.config.role == H2Role::Client, H2Error::ProtocolError); write_client_preface(out) }
        /// Encodes a client request (`HEADERS` + `CONTINUATION` if needed) into `out`, returning the allocated odd stream ID.
        pub fn send_request(&mut self, headers: &[(&[u8], &[u8])], end_stream: bool, out: &mut (impl ByteSink + ?Sized)) -> Result<u32, H2Error> {
            ensure!(self.config.role == H2Role::Client, H2Error::ProtocolError);
            let (m, sz) = validate_request_outbound(headers.iter().copied(), self.remote_enable_connect_protocol)?;
            self.send_request_inner(end_stream, m, sz, out, OutboundHeaders::Pairs(headers))
        }
        /// Encodes a client request with per-header [`IndexingMode`] control into `out`, returning the allocated odd stream ID.
        pub fn send_request_with_modes(&mut self, headers: &[(&[u8], &[u8], IndexingMode)], end_stream: bool, out: &mut (impl ByteSink + ?Sized)) -> Result<u32, H2Error> {
            ensure!(self.config.role == H2Role::Client, H2Error::ProtocolError);
            let (m, sz) = validate_request_outbound(headers.iter().map(|&(n, v, _)| (n, v)), self.remote_enable_connect_protocol)?;
            self.send_request_inner(end_stream, m, sz, out, OutboundHeaders::Modes(headers))
        }
        /// Encodes a server final response (`HEADERS` + `CONTINUATION` if needed) into `out`.
        pub fn send_response(&mut self, stream_id: u32, headers: &[(&[u8], &[u8])], end_stream: bool, out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
            ensure!(self.config.role == H2Role::Server, H2Error::ProtocolError);
            let sz = validate_response_outbound(headers.iter().copied(), false)?;
            self.send_response_inner(stream_id, end_stream, sz, out, OutboundHeaders::Pairs(headers))
        }
        /// Encodes a server final response with per-header [`IndexingMode`] control into `out`.
        pub fn send_response_with_modes(&mut self, stream_id: u32, headers: &[(&[u8], &[u8], IndexingMode)], end_stream: bool, out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
            ensure!(self.config.role == H2Role::Server, H2Error::ProtocolError);
            let sz = validate_response_outbound(headers.iter().map(|&(n, v, _)| (n, v)), false)?;
            self.send_response_inner(stream_id, end_stream, sz, out, OutboundHeaders::Modes(headers))
        }
        /// Encodes trailing `HEADERS` (`END_STREAM`, splitting into `CONTINUATION` if needed) into `out`.
        pub fn send_trailers(&mut self, stream_id: u32, headers: &[(&[u8], &[u8])], out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> { let sz = validate_trailers_outbound(headers.iter().copied())?; self.send_trailers_inner(stream_id, sz, out, OutboundHeaders::Pairs(headers)) }
        /// Encodes trailing `HEADERS` with per-header [`IndexingMode`] control into `out`.
        pub fn send_trailers_with_modes(&mut self, stream_id: u32, headers: &[(&[u8], &[u8], IndexingMode)], out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> { let sz = validate_trailers_outbound(headers.iter().map(|&(n, v, _)| (n, v)))?; self.send_trailers_inner(stream_id, sz, out, OutboundHeaders::Modes(headers)) }
        /// Encodes a `SETTINGS ACK` frame into `out`.
        pub fn send_settings_ack(&mut self, out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> { encode_frame(&Frame::Settings { ack: true, payload: &[] }, out) }
        /// Encodes a `PING` or `PING ACK` frame into `out`.
        pub fn send_ping(&mut self, opaque_data: [u8; 8], ack: bool, out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> { encode_frame(&Frame::Ping { ack, opaque_data }, out) }
        /// Replenishes the connection (`stream_id == 0`) or stream receive window and encodes a `WINDOW_UPDATE` frame into `out`.
        ///
        /// Transactional: if `out` overflows (`BufferTooSmall`), no window state is mutated.
        pub fn send_window_update(&mut self, stream_id: u32, increment: u32, out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
            ensure!(increment != 0 && increment <= MAX_WINDOW_SIZE, H2Error::WindowOverflow);
            let cur = if stream_id == 0 { self.conn_recv_window } else { self.active_stream_mut(stream_id)?.recv_window as i64 };
            ensure!(cur + (increment as i64) <= MAX_WINDOW_SIZE as i64, H2Error::WindowOverflow);
            let written = encode_frame(&Frame::WindowUpdate { stream_id, increment }, out)?;
            self.replenish_recv_window(stream_id, increment)?;
            Ok(written)
        }
        /// Resets `stream_id`, removes it from active streams, records it in the local-reset grace window, and encodes a `RST_STREAM` frame into `out`.
        pub fn send_rst_stream(&mut self, stream_id: u32, error_code: ErrorCode, out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
            ensure!(stream_id != 0 && (self.get_stream(stream_id).is_some() || self.is_known_closed(stream_id) || self.is_goaway_refused(stream_id)), H2Error::ProtocolError);
            let w = encode_frame(&Frame::RstStream { stream_id, error_code }, out)?;
            self.remove_stream(stream_id); self.record_local_reset(stream_id); Ok(w)
        }
        /// Records `last_stream_id` (preventing new peer streams above it) and encodes a `GOAWAY` frame into `out`.
        pub fn send_goaway(&mut self, last_stream_id: u32, error_code: ErrorCode, debug_data: &[u8], out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> { ensure!(last_stream_id <= STREAM_ID_MASK, H2Error::InvalidStreamId); ensure!(self.local_goaway_last_stream_id.is_none_or(|p| last_stream_id <= p), H2Error::ProtocolError); let w = encode_frame(&Frame::GoAway { last_stream_id, error_code, debug_data }, out)?; self.local_goaway_last_stream_id = Some(last_stream_id); Ok(w) }
        /// Phase 1 of RFC 9113 §6.8 two-phase graceful shutdown: sends `GOAWAY(2^31 - 1, NO_ERROR)` plus a `PING` probe so in-flight client streams complete cleanly.
        pub fn begin_graceful_shutdown(&mut self, ping_data: [u8; 8], out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
            let prev = self.local_goaway_last_stream_id;
            write_atomic(out, |out| self.send_goaway(STREAM_ID_MASK, ErrorCode::NoError, &[], out).and_then(|_| self.send_ping(ping_data, false, out)).map(|_| ())).inspect_err(|_| self.local_goaway_last_stream_id = prev)
        }
        /// Phase 2 of RFC 9113 §6.8 two-phase graceful shutdown (after `PING ACK`): sends `GOAWAY(last_remote_stream_id, NO_ERROR)` refusing any higher peer streams.
        pub fn finish_graceful_shutdown(&mut self, out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> { self.send_goaway(self.last_remote_stream_id, ErrorCode::NoError, &[], out) }
        /// Returns `true` when a final `GOAWAY` (`last_stream_id < 2^31 - 1`) has been sent and all active streams have drained.
        #[inline] pub fn is_drained(&self) -> bool { self.local_goaway_last_stream_id.is_some_and(|last| last < STREAM_ID_MASK) && self.active_stream_count() == 0 }
        /// Encodes an RFC 9218 `PRIORITY_UPDATE` frame (`0x10`) for `prioritized_element_id` into `out` (client role only).
        pub fn send_priority_update(&mut self, prioritized_element_id: u32, priority_field_value: &[u8], out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
            ensure!(self.config.role == H2Role::Client, H2Error::ProtocolError);
            encode_frame(&Frame::PriorityUpdate { push: false, prioritized_element_id, priority_field_value }, out)
        }
        /// Verifies and consumes the 24-byte client connection preface from `buf`.
        pub fn feed_preface(&mut self, buf: &[u8]) -> Result<usize, H2Error> { let c = crate::frame::verify_preface(buf)?; self.preface_received = true; Ok(c) }
        /// Consumes and returns the most recent stream-level [`StreamErrorContext`], if any.
        #[inline] pub fn take_last_stream_error(&mut self) -> Option<StreamErrorContext> { self.last_stream_error.take() }
        /// Returns the RFC 9218 [`StreamPriority`] associated with `stream_id` (active, pending idle, or default `u=3, i=?0`).
        #[inline] pub fn stream_priority(&self, stream_id: u32) -> StreamPriority {
            if let Some(e) = self.get_stream(stream_id) { return e.priority; }
            self.cold.as_ref().and_then(|c| c.pending_priorities.get(stream_id as u64).copied()).unwrap_or_default()
        }
        /// Updates the RFC 9218 [`StreamPriority`] of an active stream, returning `true` if the stream was active.
        #[inline] pub fn set_stream_priority(&mut self, stream_id: u32, priority: StreamPriority) -> bool {
            let new_prio = StreamPriority::new(priority.urgency, priority.incremental);
            let Some(e) = self.get_stream_mut(stream_id) else { return false };
            let (old_u, new_u) = (e.priority.urgency.min(7) as usize, new_prio.urgency as usize);
            if old_u == new_u { e.priority = new_prio; return true; }
            let (was_w, was_r) = ((e.flags & FLAG_WRITABLE_LINKED) != 0, (e.flags & FLAG_READY_LINKED) != 0);
            if was_w { self.unlink_writable_entry(stream_id, old_u); }
            if was_r { self.unlink_ready_entry(stream_id, old_u); }
            if let Some(e) = self.get_stream_mut(stream_id) {
                e.priority = new_prio;
                let (w, r) = (is_entry_writable(e), (e.flags & FLAG_DATA_READY) != 0);
                if w { self.link_writable_entry(stream_id, new_u); if r { self.link_ready_entry(stream_id, new_u); } }
            }
            true
        }
        /// Marks an active stream as having pending outbound data (`ready = true`) or idle (`ready = false`) in O(1), returning `true` if the stream was active.
        #[inline] pub fn set_stream_data_ready(&mut self, stream_id: u32, ready: bool) -> bool {
            let Some(e) = self.get_stream_mut(stream_id) else { return false };
            let u = e.priority.urgency.min(7) as usize;
            if ready {
                e.flags |= FLAG_DATA_READY;
                if is_entry_writable(e) && (e.flags & FLAG_READY_LINKED) == 0 { self.link_ready_entry(stream_id, u); }
            } else {
                e.flags &= !FLAG_DATA_READY;
                if (e.flags & FLAG_READY_LINKED) != 0 { self.unlink_ready_entry(stream_id, u); }
            }
            true
        }
        /// Returns `true` if `stream_id` is active and currently marked as data-ready via [`Self::set_stream_data_ready`].
        #[inline] pub fn is_stream_data_ready(&self, stream_id: u32) -> bool { self.get_stream(stream_id).is_some_and(|e| (e.flags & FLAG_DATA_READY) != 0) }
        #[inline(always)] const fn is_peer_initiated(&self, sid: u32) -> bool { sid > 0 && ((sid & 1) == 1) == matches!(self.config.role, H2Role::Server) }
        #[inline(always)] const fn is_local_initiated(&self, sid: u32) -> bool { sid > 0 && ((sid & 1) == 1) == matches!(self.config.role, H2Role::Client) }
        #[inline(always)] const fn is_known_closed(&self, sid: u32) -> bool { (self.is_peer_initiated(sid) && sid <= self.last_remote_stream_id) || (self.is_local_initiated(sid) && sid <= self.last_local_stream_id) }
        #[inline(always)] const fn is_goaway_refused(&self, sid: u32) -> bool {
            self.is_peer_initiated(sid) && matches!(self.local_goaway_last_stream_id, Some(last) if sid > last)
        }
        #[inline(always)] fn get_stream(&self, sid: u32) -> Option<&StreamEntry> { if sid == 0 { return None; } let e = &self.inline_streams[inline_slot(sid)]; if e.sid == sid { Some(e) } else { self.streams.get(sid as u64) } }
        #[inline(always)] fn get_stream_mut(&mut self, sid: u32) -> Option<&mut StreamEntry> { if sid == 0 { return None; } let slot = inline_slot(sid); if self.inline_streams[slot].sid == sid { Some(&mut self.inline_streams[slot]) } else { self.streams.get_mut(sid as u64) } }
        #[inline(always)] fn remove_stream(&mut self, sid: u32) -> bool {
            let removed = if sid != 0 && self.inline_streams[inline_slot(sid)].sid == sid {
                let slot = inline_slot(sid); let e = self.inline_streams[slot]; self.inline_streams[slot].sid = 0; self.inline_count -= 1; Some(e)
            } else { self.streams.remove(sid as u64) };
            removed.is_some_and(|e| {
                let u = e.priority.urgency.min(7) as usize;
                if (e.flags & FLAG_WRITABLE_LINKED) != 0 { self.unlink_writable_links(e.w_prev, e.w_next, u); }
                if (e.flags & FLAG_READY_LINKED) != 0 { self.unlink_ready_links(e.r_prev, e.r_next, u); }
                true
            })
        }
        #[inline] fn record_clean_completion(&mut self) {
            if self.rst_stream_count > 0 { self.clean_stream_completions = self.clean_stream_completions.wrapping_add(1); if self.clean_stream_completions >= RST_DECAY_CLEAN_STREAMS { (self.clean_stream_completions, self.rst_stream_count) = (0, self.rst_stream_count - 1); } }
        }
        #[cold] #[inline(never)] fn cold_mut(&mut self) -> &mut ColdQueues { self.cold.get_or_insert_with(|| Box::new(ColdQueues::default())) }
        #[cold] #[inline(never)] fn record_local_reset(&mut self, sid: u32) { self.cold_mut().local_reset_streams.insert(sid, MAX_LOCAL_RESET_STREAMS); }
        #[cold] #[inline(never)] fn record_peer_reset(&mut self, sid: u32) { self.cold_mut().peer_reset_streams.insert(sid, MAX_LOCAL_RESET_STREAMS); }
        #[inline] fn is_locally_reset(&self, sid: u32) -> bool { self.cold.as_deref().is_some_and(|c| c.local_reset_streams.contains(sid)) }
        #[inline] fn is_peer_reset(&self, sid: u32) -> bool { self.cold.as_deref().is_some_and(|c| c.peer_reset_streams.contains(sid)) }
        #[inline] fn closed_stream_error(&self, sid: u32) -> Option<H2Error> {
            if self.is_locally_reset(sid) { None } else if self.is_peer_reset(sid) { Some(H2Error::StreamClosed) } else { Some(H2Error::ConnectionStreamClosed) }
        }
        #[inline] fn try_for_each_stream_mut(&mut self, mut f: impl FnMut(&mut StreamEntry) -> Result<(), H2Error>) -> Result<(), H2Error> {
            for e in &mut self.inline_streams { if e.sid != 0 { f(e)?; } }
            self.streams.try_for_each_mut(|_, e| f(e))
        }
        #[inline] fn active_stream_mut(&mut self, sid: u32) -> Result<&mut StreamEntry, H2Error> { let c = self.is_known_closed(sid); self.get_stream_mut(sid).ok_or(if c { H2Error::StreamClosed } else { H2Error::ProtocolError }) }
        #[inline] fn fail_stream<T>(&mut self, sid: u32, res: Result<T, H2Error>) -> Result<T, H2Error> { res.inspect_err(|_| { self.remove_stream(sid); }) }
        #[inline] fn close_stream_remote(&mut self, sid: u32) { self.close_stream_side(sid, StreamState::HalfClosedLocal, StreamState::HalfClosedRemote); }
        #[inline(always)] fn record_control_frame(&mut self) -> Result<(), H2Error> { self.control_frame_streak = self.control_frame_streak.saturating_add(1); ensure!(self.control_frame_streak <= self.config.max_control_frames, H2Error::ControlFrameLimitExceeded); Ok(()) }
    }

    pub_getters! {
        #[inline] const config(&self) -> &H2Config => &self.config, "Returns the active [`H2Config`].";
        #[inline] const role(&self) -> H2Role => self.config.role, "Returns the endpoint [`H2Role`].";
        #[inline] const preface_received(&self) -> bool => self.preface_received, "Returns `true` after the 24-byte client connection preface has been verified.";
        #[inline] const remote_settings_received(&self) -> bool => self.remote_settings_received, "Returns `true` after the peer's initial non-ACK `SETTINGS` frame has been processed.";
        #[inline] const conn_send_window(&self) -> i64 => self.conn_send_window, "Returns the current connection-level send window.";
        #[inline] const conn_recv_window(&self) -> i64 => self.conn_recv_window, "Returns the current connection-level receive window.";
        #[inline] const last_data_flow_len(&self) -> u32 => self.last_data_flow_len, "Returns the total flow-controlled byte length (including padding) of the most recent `DATA` frame.";
        #[inline] const last_consumed_frame_len(&self) -> usize => self.last_consumed_frame_len as usize, "Returns the exact wire byte length of the frame processed by the most recent [`Self::feed_frame`] call (including on stream-scoped errors so callers can advance past the offending frame; `0` on `Incomplete` or pre-frame errors).";
        #[inline] const rst_stream_count(&self) -> u32 => self.rst_stream_count, "Returns the total number of `RST_STREAM` frames and peer-induced stream errors observed on this connection.";
        #[inline] const last_stream_error(&self) -> Option<StreamErrorContext> => self.last_stream_error, "Returns the [`StreamErrorContext`] of the most recent stream-level error, if any.";
        #[inline] const remote_initial_window_size(&self) -> u32 => self.remote_initial_window_size, "Returns the peer's advertised `SETTINGS_INITIAL_WINDOW_SIZE`.";
        #[inline] const remote_max_frame_size(&self) -> u32 => self.remote_max_frame_size, "Returns the peer's advertised `SETTINGS_MAX_FRAME_SIZE`.";
        #[inline] const remote_max_header_list_size(&self) -> Option<usize> => match self.remote_max_header_list_size { Some(v) => Some(v as usize), None => None }, "Returns the peer's advertised `SETTINGS_MAX_HEADER_LIST_SIZE`, if any.";
        #[inline] const remote_header_table_size(&self) -> usize => self.remote_header_table_size, "Returns the effective outbound HPACK dynamic table size (clamped to local cap).";
        #[inline] pending_settings_acks(&self) -> u32 => self.cold.as_ref().map_or(0, |c| c.pending_local_settings.len() as u32), "Returns the number of unacknowledged local `SETTINGS` frames in flight.";
        #[inline] const local_enable_connect_protocol(&self) -> bool => self.config.enable_connect_protocol, "Returns whether RFC 8441 `SETTINGS_ENABLE_CONNECT_PROTOCOL` is enabled locally.";
        #[inline] const peer_enable_connect_protocol(&self) -> bool => self.remote_enable_connect_protocol, "Returns whether the peer has advertised RFC 8441 `SETTINGS_ENABLE_CONNECT_PROTOCOL = 1`.";
        #[inline] const local_no_rfc7540_priorities(&self) -> bool => match self.local_no_rfc7540_priorities { Some(v) => v, None => self.config.no_rfc7540_priorities }, "Returns whether RFC 9218 `SETTINGS_NO_RFC7540_PRIORITIES` is enabled locally.";
        #[inline] const peer_no_rfc7540_priorities(&self) -> bool => matches!(self.remote_no_rfc7540_priorities, Some(true)), "Returns whether the peer has advertised RFC 9218 `SETTINGS_NO_RFC7540_PRIORITIES = 1`.";
        #[inline] const last_remote_stream_id(&self) -> u32 => self.last_remote_stream_id, "Returns the highest peer-initiated stream identifier processed so far.";
        #[inline] const last_local_stream_id(&self) -> u32 => self.last_local_stream_id, "Returns the highest locally-initiated stream identifier sent so far.";
        #[inline] const local_goaway_last_stream_id(&self) -> Option<u32> => self.local_goaway_last_stream_id, "Returns the `last_stream_id` sent in our `GOAWAY` frame, if any.";
        #[inline] const remote_goaway_last_stream_id(&self) -> Option<u32> => self.remote_goaway_last_stream_id, "Returns the `last_stream_id` received in a peer `GOAWAY` frame, if any.";
        #[inline] const header_scratch(&self) -> &HeaderBlockScratch => &self.scratch, "Returns the reusable [`HeaderBlockScratch`] containing the most recently decoded header block.";
        #[inline] const active_stream_count(&self) -> usize => (self.inline_count as usize) + self.streams.len(), "Returns the number of currently active (non-closed) streams.";
        #[inline] stream_recv_window(&self, stream_id: u32) -> Option<i64> => self.get_stream(stream_id).map(|e| e.recv_window as i64), "Returns the current receive flow-control window of active `stream_id`, if open.";
        #[inline] stream_send_window(&self, stream_id: u32) -> Option<i64> => self.get_stream(stream_id).map(|e| e.send_window as i64), "Returns the current send flow-control window of active `stream_id`, if open.";
        #[inline] available_send_window(&self, stream_id: u32) -> Option<usize> => self.get_stream(stream_id).map(|e| self.conn_send_window.min(e.send_window as i64).max(0) as usize), "Returns the minimum of connection and stream send windows for active `stream_id` (`0` if blocked).";
        stream_state(&self, stream_id: u32) -> StreamState => self.get_stream(stream_id).map_or_else(|| if self.is_known_closed(stream_id) { StreamState::Closed } else { StreamState::Idle }, |e| e.state), "Returns the current [`StreamState`] of `stream_id`.";
    }

    compact_items! {
        #[inline(always)] fn link_writable_entry(&mut self, sid: u32, u: usize) {
            let tail = self.writable.tail[u];
            let Some(e) = self.get_stream_mut(sid) else { return };
            if (e.flags & FLAG_WRITABLE_LINKED) != 0 { return; }
            (e.w_prev, e.w_next, e.flags) = (tail, 0, e.flags | FLAG_WRITABLE_LINKED);
            if tail == 0 { self.writable.head[u] = sid; } else if let Some(te) = self.get_stream_mut(tail) { te.w_next = sid; }
            self.writable.tail[u] = sid;
            self.writable.mask |= 1u8 << u;
        }
        #[inline(always)] fn unlink_writable_links(&mut self, prev: u32, next: u32, u: usize) {
            if prev == 0 { self.writable.head[u] = next; } else if let Some(pe) = self.get_stream_mut(prev) { pe.w_next = next; }
            if next == 0 { self.writable.tail[u] = prev; } else if let Some(ne) = self.get_stream_mut(next) { ne.w_prev = prev; }
            if self.writable.head[u] == 0 { self.writable.mask &= !(1u8 << u); }
        }
        #[inline(always)] fn unlink_writable_entry(&mut self, sid: u32, u: usize) {
            let Some(e) = self.get_stream_mut(sid) else { return };
            if (e.flags & FLAG_WRITABLE_LINKED) == 0 { return; }
            let (prev, next) = (e.w_prev, e.w_next);
            (e.w_prev, e.w_next, e.flags) = (0, 0, e.flags & !FLAG_WRITABLE_LINKED);
            self.unlink_writable_links(prev, next, u);
        }
        #[inline(always)] fn link_ready_entry(&mut self, sid: u32, u: usize) {
            let tail = self.ready_writable.tail[u];
            let Some(e) = self.get_stream_mut(sid) else { return };
            if (e.flags & FLAG_READY_LINKED) != 0 { return; }
            (e.r_prev, e.r_next, e.flags) = (tail, 0, e.flags | FLAG_READY_LINKED);
            if tail == 0 { self.ready_writable.head[u] = sid; } else if let Some(te) = self.get_stream_mut(tail) { te.r_next = sid; }
            self.ready_writable.tail[u] = sid;
            self.ready_writable.mask |= 1u8 << u;
        }
        #[inline(always)] fn unlink_ready_links(&mut self, prev: u32, next: u32, u: usize) {
            if prev == 0 { self.ready_writable.head[u] = next; } else if let Some(pe) = self.get_stream_mut(prev) { pe.r_next = next; }
            if next == 0 { self.ready_writable.tail[u] = prev; } else if let Some(ne) = self.get_stream_mut(next) { ne.r_prev = prev; }
            if self.ready_writable.head[u] == 0 { self.ready_writable.mask &= !(1u8 << u); }
        }
        #[inline(always)] fn unlink_ready_entry(&mut self, sid: u32, u: usize) {
            let Some(e) = self.get_stream_mut(sid) else { return };
            if (e.flags & FLAG_READY_LINKED) == 0 { return; }
            let (prev, next) = (e.r_prev, e.r_next);
            (e.r_prev, e.r_next, e.flags) = (0, 0, e.flags & !FLAG_READY_LINKED);
            self.unlink_ready_links(prev, next, u);
        }
        #[cold] #[inline(never)] fn refresh_writable_after_window_delta(&mut self) {
            (self.writable, self.ready_writable) = (WritableBuckets::new(), WritableBuckets::new());
            let mut to_link = Vec::new();
            let _ = self.try_for_each_stream_mut(|e| {
                (e.flags, e.w_prev, e.w_next, e.r_prev, e.r_next) = (e.flags & !(FLAG_WRITABLE_LINKED | FLAG_READY_LINKED), 0, 0, 0, 0);
                if is_entry_writable(e) { to_link.push((e.sid, e.priority.urgency.min(7) as usize, (e.flags & FLAG_DATA_READY) != 0)); }
                Ok(())
            });
            for (sid, u, ready) in to_link { self.link_writable_entry(sid, u); if ready { self.link_ready_entry(sid, u); } }
        }
        /// Returns the highest-priority active writable stream with positive send window (RFC 9218 urgency order) in O(1).
        #[inline(always)] pub fn next_writable_stream(&self) -> Option<u32> {
            if self.conn_send_window <= 0 || self.writable.mask == 0 { return None; }
            Some(self.writable.head[self.writable.mask.trailing_zeros() as usize])
        }
        /// Returns the highest-priority active writable stream that is also marked data-ready via [`Self::set_stream_data_ready`] (RFC 9218 urgency order) in O(1) with zero heap allocation.
        #[inline(always)] pub fn next_ready_writable_stream(&self) -> Option<u32> {
            if self.conn_send_window <= 0 || self.ready_writable.mask == 0 { return None; }
            Some(self.ready_writable.head[self.ready_writable.mask.trailing_zeros() as usize])
        }
        #[cold] #[inline(never)] fn record_stream_error(&mut self, stream_id: u32, err: H2Error) -> H2Error {
            self.last_stream_error = Some(StreamErrorContext { stream_id, error_code: err.error_code(), error: err });
            if stream_id != 0 && !matches!(err, H2Error::StreamClosed | H2Error::RefusedStream | H2Error::MaxConcurrentStreamsExceeded) { self.record_peer_reset(stream_id); }
            self.rst_stream_count = self.rst_stream_count.saturating_add(1);
            if self.rst_stream_count > self.config.max_rst_stream_per_conn { return H2Error::RapidResetLimitExceeded; }
            if let Err(limit_err) = self.record_control_frame() { return limit_err; }
            err
        }
        #[inline] fn check_remote_header_list_size(&self, list_size: usize) -> Result<(), H2Error> { ensure!(self.remote_max_header_list_size.is_none_or(|max| list_size <= max as usize), H2Error::HeaderListTooLarge); Ok(()) }
        #[inline(always)] fn ensure_outbound(&mut self) -> &mut OutboundEncoder {
            let (cap, default_cap) = (self.remote_header_table_size, DEFAULT_HEADER_TABLE_SIZE.min(self.config.header_table_size));
            let (pmin, pfin) = (self.outbound_pending_min.take(), self.outbound_pending_final.take());
            self.outbound.get_or_insert_with(|| {
                let mut hpack = HpackEncoder::new(if pmin.is_some() { default_cap } else { cap });
                if let Some(m) = pmin { hpack.queue_size_update(m as usize); if let Some(f) = pfin { if f != m { hpack.queue_size_update(f as usize); } } }
                Box::new(OutboundEncoder { hpack, buf: Vec::new() })
            })
        }
        #[cold] #[inline(never)] fn encode_and_write_headers_checked(&mut self, stream_id: u32, end_stream: bool, out: &mut (impl ByteSink + ?Sized), headers: OutboundHeaders<'_>) -> Result<usize, H2Error> {
            let (max_f, had_outbound, saved_min, saved_fin) = (self.remote_max_frame_size, self.outbound.is_some(), self.outbound_pending_min, self.outbound_pending_final);
            let ob = self.ensure_outbound();
            ob.buf.clear();
            match headers {
                OutboundHeaders::Pairs(h) => ob.hpack.encode_into_stateless(h, &mut ob.buf),
                OutboundHeaders::Modes(h) => ob.hpack.encode_headers_with_modes_stateless(h, &mut ob.buf),
            }
            match write_header_frames(stream_id, end_stream, &ob.buf, max_f, out) {
                Ok(w) => { ob.hpack.commit_pending_size_updates(); Ok(w) }
                Err(e) => {
                    if !had_outbound { self.outbound = None; }
                    (self.outbound_pending_min, self.outbound_pending_final) = (saved_min, saved_fin);
                    Err(e)
                }
            }
        }
        #[inline] fn encode_and_write_headers(&mut self, stream_id: u32, end_stream: bool, list_size: usize, out: &mut (impl ByteSink + ?Sized), headers: OutboundHeaders<'_>) -> Result<usize, H2Error> {
            let (max_f, max_encoded, start) = (self.remote_max_frame_size, list_size.saturating_add(24), out.len());
            let max_wire = max_encoded.div_ceil(max_f as usize).max(1).saturating_mul(FRAME_HEADER_LEN).saturating_add(max_encoded);
            if out.try_claim_slice(max_wire).is_some() {
                out.truncate(start);
                let ob = self.ensure_outbound();
                ob.buf.clear();
                match headers {
                    OutboundHeaders::Pairs(h) => ob.hpack.encode_into(h, &mut ob.buf),
                    OutboundHeaders::Modes(h) => ob.hpack.encode_headers_with_modes(h, &mut ob.buf),
                }
                return write_header_frames(stream_id, end_stream, &ob.buf, max_f, out);
            }
            self.encode_and_write_headers_checked(stream_id, end_stream, out, headers)
        }
        #[inline] fn take_pending_priority(&mut self, stream_id: u32) -> Option<StreamPriority> { self.cold.as_mut()?.pending_priorities.remove(stream_id as u64) }
        #[inline] fn record_pending_priority(&mut self, stream_id: u32, priority: StreamPriority) {
            let m = &mut self.cold_mut().pending_priorities;
            if m.get(stream_id as u64).is_some() || m.len() < MAX_PENDING_PRIORITIES { m.insert(stream_id as u64, priority); }
        }
        #[inline] fn insert_stream(&mut self, stream_id: u32, init: StreamInit) -> Result<(), H2Error> {
            let mut entry = StreamEntry::new(stream_id, self.active_initial_window_size, self.remote_initial_window_size, self.config.max_body, init)?;
            let writable = is_entry_writable(&entry);
            let u = entry.priority.urgency.min(7) as usize;
            let tail = if writable {
                let t = self.writable.tail[u];
                (entry.w_prev, entry.w_next, entry.flags) = (t, 0, entry.flags | FLAG_WRITABLE_LINKED);
                t
            } else { 0 };
            let slot = inline_slot(stream_id);
            if self.inline_streams[slot].sid == 0 { self.inline_streams[slot] = entry; self.inline_count += 1; } else { self.streams.insert(stream_id as u64, entry); }
            if writable {
                if tail == 0 { self.writable.head[u] = stream_id; } else if let Some(te) = self.get_stream_mut(tail) { te.w_next = stream_id; }
                self.writable.tail[u] = stream_id;
                self.writable.mask |= 1u8 << u;
            }
            Ok(())
        }
        #[inline] fn close_stream_side(&mut self, stream_id: u32, expected_other: StreamState, next_state: StreamState) {
            let (should_remove, unlink_w, unlink_r) = if let Some(e) = self.get_stream_mut(stream_id) {
                if e.state == expected_other {
                    (true, None, None)
                } else {
                    e.state = next_state;
                    if next_state == StreamState::HalfClosedLocal {
                        let u = e.priority.urgency.min(7) as usize;
                        let uw = if (e.flags & FLAG_WRITABLE_LINKED) != 0 { let i = (e.w_prev, e.w_next, u); (e.w_prev, e.w_next, e.flags) = (0, 0, e.flags & !FLAG_WRITABLE_LINKED); Some(i) } else { None };
                        let ur = if (e.flags & FLAG_READY_LINKED) != 0 { let i = (e.r_prev, e.r_next, u); (e.r_prev, e.r_next, e.flags) = (0, 0, e.flags & !FLAG_READY_LINKED); Some(i) } else { None };
                        (false, uw, ur)
                    } else { (false, None, None) }
                }
            } else { return; };
            if should_remove { self.remove_stream(stream_id); self.record_clean_completion(); }
            else {
                if let Some((prev, next, u)) = unlink_w { self.unlink_writable_links(prev, next, u); }
                if let Some((prev, next, u)) = unlink_r { self.unlink_ready_links(prev, next, u); }
            }
        }
        #[inline] fn writable_stream(&self, stream_id: u32, expect_headers_sent: bool) -> Result<&StreamEntry, H2Error> {
            let entry = self.get_stream(stream_id).ok_or(if self.is_known_closed(stream_id) { H2Error::StreamClosed } else { H2Error::ProtocolError })?;
            ensure!(matches!(entry.state, StreamState::Open | StreamState::HalfClosedRemote), H2Error::StreamClosed);
            ensure!(entry.local_headers_sent() == expect_headers_sent, H2Error::ProtocolError);
            Ok(entry)
        }
        #[cold] #[inline(never)] fn parse_h2c_priority(v: &[u8]) -> StreamPriority { StreamPriority::parse_or_default(v) }
        /// Accepts a cleartext HTTP/1.1 `Upgrade: h2c` request from raw wire bytes (RFC 7540 §3.2).
        pub fn from_h2c_upgrade(config: H2Config, raw: &[u8]) -> Result<(Self, H2RequestHead, usize), H2Error> {
            ensure!(config.allow_h2c_upgrade, H2Error::H2cUpgradeDisabled);
            let (mut stack, mut heap) = ([SpanHeader::default(); 8], Vec::new());
            let parsed = parse_h2c_upgrade_head(raw, &config, &mut stack, &mut heap)?;
            let (mut settings_stack, mut settings_heap) = ([0u8; 64], Vec::new());
            let settings_bytes = decode_h2c_settings(parsed.settings_raw, config.max_frame_size, &mut settings_stack, &mut settings_heap)?;
            let kept = if heap.is_empty() { &stack[..parsed.kept_count] } else { &heap };
            let mut conn = Self::new(config);
            let (head, priority_val) = populate_h2c_scratch(raw, kept, &parsed, &conn.config, &mut conn.scratch)?;
            conn.apply_remote_settings(settings_bytes)?;
            conn.last_remote_stream_id = 1;
            let priority = match priority_val { Some(v) => Self::parse_h2c_priority(v), None => StreamPriority::DEFAULT };
            conn.insert_stream(1, StreamInit { state: StreamState::HalfClosedRemote, expected: head.content_length, headers_received: true, local_headers_sent: false, method: RequestMethod::Other, priority })?;
            Ok((conn, head, parsed.consumed))
        }
        #[inline] fn effective_stream_initial_window_size(&self) -> u32 {
            self.cold.as_deref().and_then(|c| c.pending_local_settings.iter().rev().find_map(|p| p.initial_window_size)).unwrap_or(self.active_initial_window_size)
        }
        #[cold] #[inline(never)] fn safe_stream_window_target(&mut self, desired: u32, base_iws: u32) -> u32 {
            let clamped = desired.min(MAX_WINDOW_SIZE);
            let pending_delta = (base_iws as i64) - (self.active_initial_window_size as i64);
            let (mut max_win, mut min_win, mut has_active) = (i64::MIN, i64::MAX, false);
            let _ = self.try_for_each_stream_mut(|e| {
                let w = (e.recv_window as i64) + pending_delta;
                (max_win, min_win, has_active) = (max_win.max(w), min_win.min(w), true);
                Ok(())
            });
            if !has_active { return clamped; }
            let delta = (clamped as i64) - (base_iws as i64);
            if delta > 0 {
                let max_add = (MAX_WINDOW_SIZE as i64 - max_win).max(0);
                (base_iws as i64 + delta.min(max_add)) as u32
            } else if delta < 0 {
                let max_sub = (min_win - (i32::MIN as i64)).max(0);
                (base_iws as i64 - (-delta).min(max_sub)) as u32
            } else { base_iws }
        }
        /// Resizes local `SETTINGS_INITIAL_WINDOW_SIZE` safely within RFC 9113 §6.9.2 active-stream bounds, emitting a transactional `SETTINGS` frame into `out` when the effective target changes.
        pub fn set_stream_recv_window_target(&mut self, target: u32, out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
            let base_iws = self.effective_stream_initial_window_size();
            let safe = self.safe_stream_window_target(target, base_iws);
            if safe == base_iws { return Ok(0); }
            self.send_settings(&[Setting { id: SettingId::InitialWindowSize, value: safe }], out)
        }
        #[inline] fn plan_conn_window_update(&self, target: u32) -> (u32, u32) {
            let clamped = target.clamp(DEFAULT_INITIAL_WINDOW_SIZE, MAX_WINDOW_SIZE);
            if !self.conn_window_announced { (clamped, clamped - DEFAULT_INITIAL_WINDOW_SIZE) }
            else if clamped > self.active_conn_recv_window {
                let delta = clamped - self.active_conn_recv_window;
                let max_add = (MAX_WINDOW_SIZE as i64 - self.conn_recv_window).max(0) as u32;
                (clamped, delta.min(max_add))
            } else { (clamped, 0) }
        }
        #[inline] fn commit_conn_window_update(&mut self, clamped: u32, inc: u32) {
            if !self.conn_window_announced {
                let adj = (clamped as i64) - (self.active_conn_recv_window as i64);
                self.conn_recv_window = (self.conn_recv_window + adj).clamp(0, MAX_WINDOW_SIZE as i64);
                self.active_conn_recv_window = clamped;
                self.conn_window_announced = true;
            } else if inc > 0 {
                self.conn_recv_window += inc as i64;
                self.active_conn_recv_window += inc;
            }
            self.config.initial_connection_window_size = clamped;
            if self.config.window_update_threshold > 0 { self.config.window_update_threshold = (clamped / 2).max(1); }
        }
        /// Resizes the connection receive-window target at runtime (clamped to `65_535..=2^31 - 1`), emitting a connection `WINDOW_UPDATE` if the target exceeds the currently granted connection window.
        pub fn set_conn_recv_window_target(&mut self, target: u32, out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
            let (clamped, inc) = self.plan_conn_window_update(target);
            let written = if inc > 0 { encode_frame(&Frame::WindowUpdate { stream_id: 0, increment: inc }, out)? } else { 0 };
            self.commit_conn_window_update(clamped, inc);
            Ok(written)
        }
        /// Sends a `PING` probe to start a PING-RTT BDP measurement window at `now_us` (microseconds).
        pub fn send_bdp_ping(&mut self, now_us: u64, opaque_data: [u8; 8], out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
            let written = self.send_ping(opaque_data, false, out)?;
            let bdp = &mut self.cold_mut().bdp;
            (bdp.ping_sent_us, bdp.ping_opaque, bdp.ping_in_flight, bdp.bytes_since_ping) = (now_us, opaque_data, true, 0);
            Ok(written)
        }
        /// Processes a matching `PING ACK` at `now_us` (microseconds) for BDP auto-tuning, growing the connection receive window (and local `SETTINGS_INITIAL_WINDOW_SIZE` when [`H2Config::bdp_auto_tune_stream_window`] is enabled) up to `max_window` within RFC 9113 limits.
        ///
        /// Transactional: if `out` overflows (`BufferTooSmall`), no BDP, window, or pending `SETTINGS` state is mutated.
        pub fn on_bdp_ping_ack(&mut self, opaque_data: [u8; 8], now_us: u64, max_window: u32, out: &mut (impl ByteSink + ?Sized)) -> Result<Option<u32>, H2Error> {
            let (ping_sent_us, bytes) = {
                let Some(cold) = self.cold.as_deref() else { return Ok(None) };
                if !cold.bdp.ping_in_flight || cold.bdp.ping_opaque != opaque_data { return Ok(None); }
                (cold.bdp.ping_sent_us, cold.bdp.bytes_since_ping)
            };
            let cap = max_window.clamp(DEFAULT_INITIAL_WINDOW_SIZE, MAX_WINDOW_SIZE);
            let cur = self.config.initial_connection_window_size;
            let mut conn_target = if bytes >= (cur as u64).saturating_mul(2) / 3 && cur < cap {
                Some((bytes.saturating_mul(2).max((cur as u64).saturating_mul(2))).min(cap as u64) as u32)
            } else { None };
            let stream_target = if self.config.bdp_auto_tune_stream_window {
                let base_iws = self.effective_stream_initial_window_size();
                if bytes >= (base_iws as u64).saturating_mul(2) / 3 && base_iws < cap {
                    let desired = (bytes.saturating_mul(2).max((base_iws as u64).saturating_mul(2))).min(cap as u64) as u32;
                    let safe = self.safe_stream_window_target(desired, base_iws);
                    (safe > base_iws).then_some(safe)
                } else { None }
            } else { None };
            if let Some(st) = stream_target { if conn_target.is_none() && st > cur { conn_target = Some(st.min(cap)); } }
            let conn_plan = conn_target.map(|t| self.plan_conn_window_update(t));
            if conn_plan.is_some() || stream_target.is_some() {
                write_atomic(out, |out| -> Result<(), H2Error> {
                    if let Some((_, inc)) = conn_plan { if inc > 0 { encode_frame(&Frame::WindowUpdate { stream_id: 0, increment: inc }, out)?; } }
                    if let Some(st) = stream_target { encode_settings(&[Setting { id: SettingId::InitialWindowSize, value: st }], out)?; }
                    Ok(())
                })?;
                if let Some((clamped, inc)) = conn_plan { self.commit_conn_window_update(clamped, inc); }
                if let Some(st) = stream_target {
                    self.cold_mut().pending_local_settings.push_back(PendingLocalSettings { initial_window_size: Some(st), ..PendingLocalSettings::default() });
                }
            }
            if let Some(cold) = self.cold.as_mut() {
                cold.bdp.ping_in_flight = false;
                cold.bdp.last_rtt_us = Some(now_us.saturating_sub(ping_sent_us).max(1));
            }
            Ok(conn_plan.map(|(clamped, _)| clamped).or(stream_target))
        }
        /// Returns the most recent PING-RTT sample in microseconds recorded by [`Self::on_bdp_ping_ack`], if any.
        #[inline] pub fn last_rtt_us(&self) -> Option<u64> { self.cold.as_deref().and_then(|c| c.bdp.last_rtt_us) }
        /// Replenishes the connection (`stream_id == 0`) or stream (`stream_id > 0`) receive flow-control window after the application consumes `DATA` and emits a `WINDOW_UPDATE` frame.
        pub fn replenish_recv_window(&mut self, stream_id: u32, increment: u32) -> Result<(), H2Error> {
            ensure!(increment != 0 && increment <= MAX_WINDOW_SIZE, H2Error::WindowOverflow);
            if stream_id == 0 {
                add_window(&mut self.conn_recv_window, increment as i64)?;
                self.pending_conn_release = self.pending_conn_release.saturating_sub(increment);
                self.active_conn_recv_window = self.active_conn_recv_window.max(self.conn_recv_window.clamp(0, MAX_WINDOW_SIZE as i64) as u32);
            } else { let e = self.active_stream_mut(stream_id)?; add_window_i32(&mut e.recv_window, increment as i64)?; e.pending_release = e.pending_release.saturating_sub(increment); }
            Ok(())
        }
        /// Releases `consumed` bytes of received `DATA` capacity (plus any accumulated `DATA` padding or rejected closed-stream `DATA` bytes so connection flow-control never deadlocks), emitting coalesced connection and stream `WINDOW_UPDATE` frames once [`H2Config::window_update_threshold`] is reached.
        ///
        /// Transactional: if `out` overflows (`BufferTooSmall`), no window or pending-release state is mutated.
        pub fn release_capacity(&mut self, stream_id: u32, consumed: u32, out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> { self.release_capacity_inner(stream_id, consumed, self.config.window_update_threshold, out) }
        /// Flushes all accumulated coalesced receive-window bytes for the connection (and `stream_id` if `Some`) immediately into `out`, regardless of [`H2Config::window_update_threshold`].
        pub fn flush_window_updates(&mut self, stream_id: Option<u32>, out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> { self.release_capacity_inner(stream_id.unwrap_or(0), 0, 0, out) }
        fn release_capacity_inner(&mut self, stream_id: u32, consumed: u32, threshold: u32, out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
            let total_conn = self.pending_conn_release.saturating_add(consumed);
            let excess = self.active_conn_recv_window.saturating_sub(self.config.initial_connection_window_size);
            let absorb = total_conn.min(excess);
            let replenish_conn = total_conn - absorb;
            let emit_conn = replenish_conn > 0 && (threshold == 0 || replenish_conn >= threshold);
            let (stream_can_recv, total_stream, stream_win) = if stream_id != 0 {
                self.get_stream(stream_id).map_or((false, 0, 0), |e| { let ok = matches!(e.state, StreamState::Open | StreamState::HalfClosedLocal); (ok, if ok { e.pending_release.saturating_add(consumed) } else { 0 }, e.recv_window as i64) })
            } else { (false, 0, 0) };
            let emit_stream = stream_can_recv && total_stream > 0 && (threshold == 0 || total_stream >= threshold);
            ensure!(!emit_conn || (replenish_conn <= MAX_WINDOW_SIZE && self.conn_recv_window + (replenish_conn as i64) <= MAX_WINDOW_SIZE as i64), H2Error::WindowOverflow);
            ensure!(!emit_stream || (total_stream <= MAX_WINDOW_SIZE && stream_win + (total_stream as i64) <= MAX_WINDOW_SIZE as i64), H2Error::WindowOverflow);
            let written = write_atomic(out, |out| -> Result<(), H2Error> {
                if emit_conn { encode_frame(&Frame::WindowUpdate { stream_id: 0, increment: replenish_conn }, out)?; }
                if emit_stream { encode_frame(&Frame::WindowUpdate { stream_id, increment: total_stream }, out)?; }
                Ok(())
            })?;
            self.active_conn_recv_window -= absorb;
            if emit_conn { (self.conn_recv_window, self.pending_conn_release) = (self.conn_recv_window + replenish_conn as i64, 0); } else { self.pending_conn_release = replenish_conn; }
            if stream_can_recv { if let Some(e) = self.get_stream_mut(stream_id) { if emit_stream { (e.recv_window, e.pending_release) = (e.recv_window + total_stream as i32, 0); } else { e.pending_release = total_stream; } } }
            Ok(written)
        }
        fn send_request_inner(&mut self, end_stream: bool, method: RequestMethod, list_size: usize, out: &mut (impl ByteSink + ?Sized), headers: OutboundHeaders<'_>) -> Result<u32, H2Error> {
            self.check_remote_header_list_size(list_size)?;
            let stream_id = self.next_local_stream_id;
            ensure!(stream_id <= STREAM_ID_MASK, H2Error::InvalidStreamId);
            ensure!(self.remote_goaway_last_stream_id.is_none_or(|last| stream_id <= last), H2Error::RefusedStream);
            ensure!(self.remote_max_concurrent_streams.is_none_or(|max| self.active_stream_count() < max as usize), H2Error::MaxConcurrentStreamsExceeded);
            self.encode_and_write_headers(stream_id, end_stream, list_size, out, headers)?;
            (self.next_local_stream_id, self.last_local_stream_id) = (stream_id.saturating_add(2), stream_id);
            self.insert_stream(stream_id, StreamInit { state: if end_stream { StreamState::HalfClosedLocal } else { StreamState::Open }, expected: None, headers_received: false, local_headers_sent: true, method, priority: StreamPriority::default() })?;
            Ok(stream_id)
        }
        /// Encodes a server `1xx` informational response (`HEADERS` + `CONTINUATION` if needed) into `out`.
        pub fn send_informational_response(&mut self, stream_id: u32, headers: &[(&[u8], &[u8])], out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
            ensure!(self.config.role == H2Role::Server, H2Error::ProtocolError);
            let list_size = validate_response_outbound(headers.iter().copied(), true)?;
            self.check_remote_header_list_size(list_size)?;
            self.writable_stream(stream_id, false)?;
            self.encode_and_write_headers(stream_id, false, list_size, out, OutboundHeaders::Pairs(headers))
        }
        fn send_response_inner(&mut self, stream_id: u32, end_stream: bool, list_size: usize, out: &mut (impl ByteSink + ?Sized), headers: OutboundHeaders<'_>) -> Result<usize, H2Error> {
            self.check_remote_header_list_size(list_size)?;
            self.writable_stream(stream_id, false)?;
            let written = self.encode_and_write_headers(stream_id, end_stream, list_size, out, headers)?;
            if let Some(e) = self.get_stream_mut(stream_id) { e.set_local_headers_sent(); }
            if end_stream { self.close_local(stream_id); }
            Ok(written)
        }
        fn send_trailers_inner(&mut self, stream_id: u32, list_size: usize, out: &mut (impl ByteSink + ?Sized), headers: OutboundHeaders<'_>) -> Result<usize, H2Error> {
            self.check_remote_header_list_size(list_size)?;
            self.writable_stream(stream_id, true)?;
            let written = self.encode_and_write_headers(stream_id, true, list_size, out, headers)?;
            self.close_local(stream_id);
            Ok(written)
        }
        fn write_data_slice(&mut self, stream_id: u32, slice: &[u8], end_stream: bool, out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
            let max_f = self.remote_max_frame_size as usize;
            let written = write_atomic(out, |out| -> Result<(), H2Error> {
                if slice.is_empty() { encode_frame(&Frame::Data { stream_id, end_stream, data: &[], pad_len: 0 }, out)?; }
                else { let mut rem = slice; while !rem.is_empty() { let (chunk, next) = rem.split_at(rem.len().min(max_f)); encode_frame(&Frame::Data { stream_id, end_stream: end_stream && next.is_empty(), data: chunk, pad_len: 0 }, out)?; rem = next; } }
                Ok(())
            })?;
            if !slice.is_empty() {
                let len = slice.len() as i64;
                self.conn_send_window -= len;
                if let Some(e) = self.get_stream_mut(stream_id) {
                    e.send_window -= len as i32;
                    let (u, dep) = (e.priority.urgency.min(7) as usize, e.send_window <= 0);
                    let (rot_w, rot_r) = (e.priority.incremental && e.w_next != 0 && (e.flags & FLAG_WRITABLE_LINKED) != 0, e.priority.incremental && e.r_next != 0 && (e.flags & FLAG_READY_LINKED) != 0);
                    if !end_stream {
                        if dep { self.unlink_writable_entry(stream_id, u); self.unlink_ready_entry(stream_id, u); }
                        else {
                            if rot_w { self.unlink_writable_entry(stream_id, u); self.link_writable_entry(stream_id, u); }
                            if rot_r { self.unlink_ready_entry(stream_id, u); self.link_ready_entry(stream_id, u); }
                        }
                    }
                }
            }
            if end_stream { self.close_local(stream_id); }
            Ok(written)
        }
        /// Encodes `DATA` frame(s) respecting peer `max_frame_size` and deducting connection & stream send windows.
        pub fn send_data(&mut self, stream_id: u32, data: &[u8], end_stream: bool, out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
            let send_win = self.writable_stream(stream_id, true)?.send_window as i64;
            let len = data.len() as i64;
            ensure!(data.is_empty() || (len <= self.conn_send_window && len <= send_win), H2Error::FlowControlError);
            self.write_data_slice(stream_id, data, end_stream, out)
        }
        /// Encodes as much of `data` as fits in the available connection and stream send windows, returning `(payload_bytes_sent, wire_bytes_written)`. Sets `END_STREAM` only when the entire slice is sent.
        pub fn send_data_partial(&mut self, stream_id: u32, data: &[u8], end_stream: bool, out: &mut (impl ByteSink + ?Sized)) -> Result<(usize, usize), H2Error> {
            let send_win = self.writable_stream(stream_id, true)?.send_window as i64;
            if data.is_empty() { return self.write_data_slice(stream_id, &[], end_stream, out).map(|w| (0, w)); }
            let avail = self.conn_send_window.min(send_win).max(0) as usize;
            if avail == 0 { return Ok((0, 0)); }
            let to_send = data.len().min(avail);
            Ok((to_send, self.write_data_slice(stream_id, &data[..to_send], end_stream && to_send == data.len(), out)?))
        }
        /// Encodes a `SETTINGS` frame into `out`, validating all parameters and queuing local setting changes to take effect cleanly upon receipt of `SETTINGS ACK` (RFC 9113 §6.5.3).
        pub fn send_settings(&mut self, settings: &[Setting], out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
            let (mut enable_connect, mut no_prio, mut pending) = (self.config.enable_connect_protocol, self.local_no_rfc7540_priorities, PendingLocalSettings::default());
            for s in settings {
                s.validate()?;
                match s.id {
                    SettingId::EnablePush if self.config.role == H2Role::Server && s.value == 1 => return Err(H2Error::ProtocolError),
                    SettingId::EnableConnectProtocol => update_connect_protocol(&mut enable_connect, s.value)?,
                    SettingId::NoRfc7540Priorities => update_immutable_bool_setting(&mut no_prio, s.value)?,
                    SettingId::HeaderTableSize => pending.header_table_size = Some(s.value as usize),
                    SettingId::MaxFrameSize => pending.max_frame_size = Some(s.value),
                    SettingId::MaxConcurrentStreams => pending.max_concurrent_streams = Some(s.value),
                    SettingId::MaxHeaderListSize => pending.max_header_list_size = Some(s.value as usize),
                    SettingId::InitialWindowSize => pending.initial_window_size = Some(s.value),
                    _ => {}
                }
            }
            let written = encode_settings(settings, out)?;
            (self.config.enable_connect_protocol, self.config.header_security.allow_extended_connect, self.local_no_rfc7540_priorities) = (enable_connect, enable_connect, no_prio);
            if let Some(v) = no_prio { self.config.no_rfc7540_priorities = v; }
            if let Some(sz) = pending.header_table_size { if sz > self.hpack.protocol_max_table_size() { self.hpack.set_protocol_max_table_size(sz); } }
            if let Some(v) = pending.max_frame_size { self.active_max_frame_size = self.active_max_frame_size.max(v); }
            if let Some(v) = pending.max_concurrent_streams { self.active_max_concurrent_streams = self.active_max_concurrent_streams.max(v); }
            if let Some(v) = pending.max_header_list_size { self.active_max_header_list_size = self.active_max_header_list_size.max(v); }
            self.cold_mut().pending_local_settings.push_back(pending);
            Ok(written)
        }
        /// Encodes this connection's configured local [`H2Config`] parameters as a `SETTINGS` frame into `out` (plus a connection-level `WINDOW_UPDATE` if `initial_connection_window_size > 65_535`).
        pub fn send_local_settings(&mut self, out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
            let (mut settings, mut n) = ([Setting { id: SettingId::HeaderTableSize, value: 0 }; 8], 0usize);
            let mut push = |id, value| { settings[n] = Setting { id, value }; n += 1; };
            push(SettingId::HeaderTableSize, self.config.header_table_size.min(u32::MAX as usize) as u32);
            if self.config.role == H2Role::Client { push(SettingId::EnablePush, 0); }
            for (id, v) in [(SettingId::MaxConcurrentStreams, self.config.max_concurrent_streams), (SettingId::InitialWindowSize, self.config.initial_window_size), (SettingId::MaxFrameSize, self.config.max_frame_size), (SettingId::MaxHeaderListSize, self.config.max_header_list_size.min(u32::MAX as usize) as u32)] { push(id, v); }
            if self.config.enable_connect_protocol { push(SettingId::EnableConnectProtocol, 1); }
            if self.config.no_rfc7540_priorities { push(SettingId::NoRfc7540Priorities, 1); }
            let written = write_atomic(out, |out| -> Result<(), H2Error> {
                encode_settings(&settings[..n], out)?;
                let delta = self.config.initial_connection_window_size - DEFAULT_INITIAL_WINDOW_SIZE;
                if !self.conn_window_announced && delta > 0 { encode_frame(&Frame::WindowUpdate { stream_id: 0, increment: delta }, out)?; }
                Ok(())
            })?;
            self.conn_window_announced = true;
            if self.config.no_rfc7540_priorities && self.local_no_rfc7540_priorities.is_none() { self.local_no_rfc7540_priorities = Some(true); }
            let pending = if !self.local_settings_sent {
                self.local_settings_sent = true;
                if self.hpack.protocol_max_table_size() < DEFAULT_HEADER_TABLE_SIZE { self.hpack.raise_initial_max_table_size(DEFAULT_HEADER_TABLE_SIZE); }
                (self.active_initial_window_size, self.active_max_concurrent_streams, self.active_max_header_list_size) = (
                    self.active_initial_window_size.max(DEFAULT_INITIAL_WINDOW_SIZE),
                    self.active_max_concurrent_streams.max(DEFAULT_PRE_ACK_MAX_CONCURRENT_STREAMS),
                    self.active_max_header_list_size.max(65_536),
                );
                PendingLocalSettings { header_table_size: Some(self.config.header_table_size), max_frame_size: Some(self.config.max_frame_size), max_concurrent_streams: Some(self.config.max_concurrent_streams), max_header_list_size: Some(self.config.max_header_list_size), initial_window_size: Some(self.config.initial_window_size) }
            } else { PendingLocalSettings::default() };
            self.cold_mut().pending_local_settings.push_back(pending);
            Ok(written)
        }
        fn max_pending<T: Ord + Default>(&self, f: fn(&PendingLocalSettings) -> Option<T>) -> T {
            self.cold.as_deref().and_then(|c| c.pending_local_settings.iter().filter_map(f).max()).unwrap_or_default()
        }
        fn apply_acked_local_settings(&mut self, acked: PendingLocalSettings) -> Result<(), H2Error> {
            if let Some(sz) = acked.header_table_size { self.config.header_table_size = sz; self.hpack.set_protocol_max_table_size(sz.max(self.max_pending(|p| p.header_table_size))); }
            if let Some(mfs) = acked.max_frame_size { self.config.max_frame_size = mfs; self.active_max_frame_size = mfs.max(self.max_pending(|p| p.max_frame_size)); }
            if let Some(mcs) = acked.max_concurrent_streams { self.config.max_concurrent_streams = mcs; self.active_max_concurrent_streams = mcs.max(self.max_pending(|p| p.max_concurrent_streams)); }
            if let Some(mhls) = acked.max_header_list_size { self.config.max_header_list_size = mhls; self.active_max_header_list_size = mhls.max(self.max_pending(|p| p.max_header_list_size)); }
            if let Some(iws) = acked.initial_window_size {
                let delta = (iws as i64) - (self.active_initial_window_size as i64);
                (self.config.initial_window_size, self.active_initial_window_size) = (iws, iws);
                self.try_for_each_stream_mut(|e| add_window_i32(&mut e.recv_window, delta))?;
            }
            Ok(())
        }
        /// Parses and processes a single HTTP/2 frame from `buf`, returning `(H2Event, bytes_consumed)`.
        ///
        /// On stream-scoped errors (see [`H2Error::is_stream_error`]), [`Self::last_consumed_frame_len`] records the exact wire byte length of the offending frame so streaming callers can advance their buffer and emit `RST_STREAM` without losing framing synchronization.
        pub fn feed_frame<'a>(&mut self, buf: &'a [u8]) -> Result<(H2Event<'a>, usize), H2Error> {
            if self.last_stream_error.is_some() { self.last_stream_error = None; }
            if self.config.require_preface && self.config.role == H2Role::Server && !self.preface_received { self.last_consumed_frame_len = 0; return Err(H2Error::InvalidPreface); }
            let (frame, consumed) = match parse_frame(buf, self.active_max_frame_size) {
                Ok(v) => v,
                Err(err) => {
                    self.last_consumed_frame_len = 0;
                    if err.is_stream_error() && buf.len() >= FRAME_HEADER_LEN {
                        if self.config.require_preface && !self.remote_settings_received { return Err(H2Error::ProtocolError); }
                        if self.continuation.is_some() { return Err(H2Error::ContinuationRequired); }
                        let sid = u32::from_be_bytes([buf[5], buf[6], buf[7], buf[8]]) & STREAM_ID_MASK;
                        if buf[3] == FrameType::WindowUpdate.as_u8() && self.get_stream(sid).is_none() && !self.is_known_closed(sid) && !self.is_goaway_refused(sid) { return Err(H2Error::ProtocolError); }
                        self.last_consumed_frame_len = (FRAME_HEADER_LEN + (((buf[0] as usize) << 16) | ((buf[1] as usize) << 8) | (buf[2] as usize))) as u32;
                        self.remove_stream(sid);
                        return Err(self.record_stream_error(sid, err));
                    }
                    return Err(err);
                }
            };
            if self.config.require_preface && !self.remote_settings_received && !matches!(frame, Frame::Settings { ack: false, .. }) { self.last_consumed_frame_len = 0; return Err(H2Error::ProtocolError); }
            if let Some(cont) = &self.continuation { if !matches!(frame, Frame::Continuation { stream_id, .. } if stream_id == cont.stream_id) { self.last_consumed_frame_len = 0; return Err(H2Error::ContinuationRequired); } }
            self.last_consumed_frame_len = consumed as u32;
            let mut frame_sid = 0u32;
            let res = match frame {
                Frame::Headers { stream_id, end_stream, end_headers, header_block, .. } => { frame_sid = stream_id; self.handle_headers(stream_id, end_stream, end_headers, header_block) }
                Frame::Data { stream_id, end_stream, data, .. } => { frame_sid = stream_id; self.handle_data(stream_id, end_stream, data, (consumed - FRAME_HEADER_LEN) as i64) }
                other => self.handle_control_frame(other, &mut frame_sid),
            };
            match res { Ok(event) => Ok((event, consumed)), Err(err) => Err(if err.is_stream_error() { self.record_stream_error(frame_sid, err) } else { err }) }
        }
        /// Parses and processes a single HTTP/2 frame from `buf`, returning `Ok((event, consumed))` on success or `Err((error, consumed))` on failure.
        ///
        /// On stream-scoped errors, `consumed` is the exact wire byte length of the offending frame so streaming callers can advance their read buffer and emit `RST_STREAM` without tearing down the connection. On `Incomplete` or pre-frame errors, `consumed` is `0`.
        #[inline] pub fn feed_frame_with_consumed<'a>(&mut self, buf: &'a [u8]) -> Result<(H2Event<'a>, usize), (H2Error, usize)> {
            self.feed_frame(buf).map_err(|err| (err, self.last_consumed_frame_len as usize))
        }
        #[cold] #[inline(never)] fn handle_control_frame<'a>(&mut self, frame: Frame<'a>, frame_sid: &mut u32) -> Result<H2Event<'a>, H2Error> {
            match frame {
                Frame::Settings { ack, payload } => {
                    if ack { let acked = self.cold.as_mut().and_then(|c| c.pending_local_settings.pop_front()).ok_or(H2Error::ProtocolError)?; self.apply_acked_local_settings(acked)?; }
                    else { self.record_control_frame()?; self.apply_remote_settings(payload)?; self.remote_settings_received = true; }
                    Ok(H2Event::Settings { ack })
                }
                Frame::Ping { ack, opaque_data } => self.record_control_frame().map(|()| H2Event::Ping { ack, opaque_data }),
                Frame::GoAway { last_stream_id, error_code, debug_data } => { self.record_control_frame()?; ensure!(self.remote_goaway_last_stream_id.is_none_or(|prev| last_stream_id <= prev), H2Error::ProtocolError); self.remote_goaway_last_stream_id = Some(last_stream_id); Ok(H2Event::GoAway { last_stream_id, error_code, debug_data }) }
                Frame::Priority { stream_id, priority } => self.record_control_frame().map(|()| H2Event::Priority { stream_id, priority }),
                Frame::PriorityUpdate { push, prioritized_element_id, priority_field_value } => {
                    ensure!(self.config.role == H2Role::Server, H2Error::ProtocolError);
                    self.record_control_frame()?;
                    if !push { if let Some(prio) = StreamPriority::try_parse(priority_field_value) { if !self.set_stream_priority(prioritized_element_id, prio) && !self.is_known_closed(prioritized_element_id) { self.record_pending_priority(prioritized_element_id, prio); } } }
                    Ok(H2Event::PriorityUpdate { push, prioritized_element_id, priority_field_value })
                }
                Frame::WindowUpdate { stream_id, increment } => { *frame_sid = stream_id; self.record_control_frame()?; self.apply_window_update(stream_id, increment).map(|()| H2Event::WindowUpdate { stream_id, increment }) }
                Frame::RstStream { stream_id, error_code } => { *frame_sid = stream_id; self.handle_rst_stream(stream_id).map(|()| H2Event::RstStream { stream_id, error_code }) }
                Frame::Continuation { stream_id, end_headers, header_block } => { *frame_sid = stream_id; self.handle_continuation(stream_id, end_headers, header_block) }
                Frame::PushPromise { .. } => Err(H2Error::ProtocolError),
                Frame::Unknown { header, .. } => self.record_control_frame().map(|()| H2Event::Ignored { frame_type: header.frame_type, stream_id: header.stream_id }),
                Frame::Headers { .. } | Frame::Data { .. } => unreachable!(),
            }
        }
        fn apply_remote_settings(&mut self, payload: &[u8]) -> Result<(), H2Error> {
            ensure!(payload.len() <= MAX_SETTINGS_PARAMS * 6, H2Error::ControlFrameLimitExceeded);
            let orig_iws = self.remote_initial_window_size as i64;
            let (mut seen_iws, mut min_delta, mut max_delta, mut final_delta) = (false, 0i64, 0i64, 0i64);
            for item in SettingsIter::new(payload) {
                let s = item?;
                match s.id {
                    SettingId::HeaderTableSize => {
                        let peer_sz = s.value as usize;
                        let shrunk = peer_sz < self.peer_header_table_size;
                        self.peer_header_table_size = peer_sz;
                        let capped = peer_sz.min(self.config.header_table_size);
                        let capped_u32 = capped.min(u32::MAX as usize) as u32;
                        if let Some(ob) = self.outbound.as_mut() { if shrunk { ob.hpack.queue_size_update(capped); } else if capped != self.remote_header_table_size { ob.hpack.set_max_table_size(capped); } }
                        else if shrunk || capped != self.remote_header_table_size || self.outbound_pending_min.is_some() { (self.outbound_pending_min, self.outbound_pending_final) = (Some(self.outbound_pending_min.map_or(capped_u32, |m| m.min(capped_u32))), Some(capped_u32)); }
                        self.remote_header_table_size = capped;
                    }
                    SettingId::EnablePush => ensure!(self.config.role != H2Role::Client || s.value == 0, H2Error::ProtocolError),
                    SettingId::MaxConcurrentStreams => self.remote_max_concurrent_streams = Some(s.value),
                    SettingId::InitialWindowSize => {
                        self.remote_initial_window_size = s.value;
                        let d = (s.value as i64) - orig_iws;
                        if !seen_iws { (seen_iws, min_delta, max_delta) = (true, d, d); } else { (min_delta, max_delta) = (min_delta.min(d), max_delta.max(d)); }
                        final_delta = d;
                    }
                    SettingId::MaxFrameSize => self.remote_max_frame_size = s.value,
                    SettingId::MaxHeaderListSize => self.remote_max_header_list_size = Some(s.value),
                    SettingId::EnableConnectProtocol => update_connect_protocol(&mut self.remote_enable_connect_protocol, s.value)?,
                    SettingId::NoRfc7540Priorities => update_immutable_bool_setting(&mut self.remote_no_rfc7540_priorities, s.value)?,
                    _ => {}
                }
            }
            if seen_iws && (self.inline_count != 0 || !self.streams.is_empty()) {
                self.try_for_each_stream_mut(|e| {
                    let w = e.send_window as i64;
                    ensure!(w + max_delta <= MAX_WINDOW_SIZE as i64 && w + min_delta >= i32::MIN as i64, H2Error::WindowOverflow);
                    e.send_window = (w + final_delta) as i32;
                    Ok(())
                })?;
                if final_delta != 0 { self.refresh_writable_after_window_delta(); }
            }
            Ok(())
        }
        fn apply_window_update(&mut self, stream_id: u32, increment: u32) -> Result<(), H2Error> {
            if stream_id == 0 { return add_window(&mut self.conn_send_window, increment as i64); }
            let closed = self.is_known_closed(stream_id) || self.is_goaway_refused(stream_id);
            if let Some(entry) = self.get_stream_mut(stream_id) {
                let (was_blocked, u, ready, next) = (entry.send_window <= 0, entry.priority.urgency.min(7) as usize, (entry.flags & FLAG_DATA_READY) != 0, (entry.send_window as i64) + (increment as i64));
                if next > MAX_WINDOW_SIZE as i64 { self.remove_stream(stream_id); return Err(H2Error::StreamFlowControlError); }
                entry.send_window = next as i32;
                if was_blocked && entry.send_window > 0 && matches!(entry.state, StreamState::Open | StreamState::HalfClosedRemote) {
                    self.link_writable_entry(stream_id, u);
                    if ready { self.link_ready_entry(stream_id, u); }
                }
                Ok(())
            } else if closed { Ok(()) } else { Err(H2Error::ProtocolError) }
        }
        fn handle_rst_stream(&mut self, stream_id: u32) -> Result<(), H2Error> {
            ensure!(self.remove_stream(stream_id) || self.is_known_closed(stream_id) || self.is_goaway_refused(stream_id), H2Error::ProtocolError);
            self.record_peer_reset(stream_id);
            self.rst_stream_count = self.rst_stream_count.saturating_add(1);
            ensure!(self.rst_stream_count <= self.config.max_rst_stream_per_conn, H2Error::RapidResetLimitExceeded);
            self.record_control_frame()
        }
        #[cold] #[inline(never)] fn resolve_request_priority(&mut self, stream_id: u32) -> StreamPriority {
            if let Some(p) = self.take_pending_priority(stream_id) { return p; }
            self.scratch.priority_value().map_or(StreamPriority::DEFAULT, |v| StreamPriority::parse_or_default(v.as_slice(self.scratch.buffer())))
        }
        #[inline(always)] fn finish_request_headers<'a>(&mut self, stream_id: u32, end_stream: bool) -> Result<H2Event<'a>, H2Error> {
            let head = validate_h2_request(&self.scratch, &self.config.header_security)?;
            if let Some(cl) = head.content_length { ensure!(cl <= self.config.max_body, H2Error::BodyTooLarge); if end_stream { ensure!(cl == 0, H2Error::ContentLengthMismatch); } }
            let prio = if self.cold.is_none() && self.scratch.priority_value().is_none() { StreamPriority::DEFAULT } else { self.resolve_request_priority(stream_id) };
            self.insert_stream(stream_id, StreamInit { state: if end_stream { StreamState::HalfClosedRemote } else { StreamState::Open }, expected: head.content_length, headers_received: true, local_headers_sent: false, method: RequestMethod::Other, priority: prio })?;
            self.control_frame_streak = 0;
            Ok(H2Event::RequestHeaders { stream_id, head, end_stream })
        }
        #[inline(always)] fn handle_headers<'a>(&mut self, stream_id: u32, end_stream: bool, end_headers: bool, header_block: &[u8]) -> Result<H2Event<'a>, H2Error> {
            if self.config.role == H2Role::Server && end_headers && (stream_id & 1) == 1 && stream_id > self.last_remote_stream_id && self.local_goaway_last_stream_id.is_none() && self.active_stream_count() < self.active_max_concurrent_streams as usize {
                self.last_remote_stream_id = stream_id;
                self.hpack.decode_into(header_block, &mut self.scratch, self.active_max_header_list_size)?;
                return self.finish_request_headers(stream_id, end_stream);
            }
            self.handle_headers_slow(stream_id, end_stream, end_headers, header_block)
        }
        #[cold] #[inline(never)] fn handle_headers_slow<'a>(&mut self, stream_id: u32, end_stream: bool, end_headers: bool, header_block: &[u8]) -> Result<H2Event<'a>, H2Error> {
            let kind = match self.config.role {
                H2Role::Server => {
                    if (stream_id & 1) == 1 && stream_id > self.last_remote_stream_id {
                        if self.local_goaway_last_stream_id.is_some_and(|last| stream_id > last) {
                            if self.is_locally_reset(stream_id) { HeaderBlockKind::Ignored } else { HeaderBlockKind::Refused(H2Error::RefusedStream) }
                        } else if self.active_stream_count() >= self.active_max_concurrent_streams as usize { HeaderBlockKind::Refused(H2Error::MaxConcurrentStreamsExceeded) }
                        else { self.last_remote_stream_id = stream_id; HeaderBlockKind::Request }
                    } else if let Some(entry) = self.get_stream(stream_id) {
                        if entry.state == StreamState::HalfClosedRemote { HeaderBlockKind::Refused(H2Error::StreamClosed) } else { ensure!(end_stream, H2Error::ProtocolError); HeaderBlockKind::Trailers }
                    } else if !self.is_peer_initiated(stream_id) { return Err(H2Error::InvalidStreamId); }
                    else { self.closed_stream_error(stream_id).map_or(HeaderBlockKind::Ignored, HeaderBlockKind::Refused) }
                }
                H2Role::Client => {
                    if let Some(entry) = self.get_stream(stream_id) {
                        if entry.state == StreamState::HalfClosedRemote { HeaderBlockKind::Refused(H2Error::StreamClosed) }
                        else if !entry.headers_received() { HeaderBlockKind::Response } else { ensure!(end_stream, H2Error::ProtocolError); HeaderBlockKind::Trailers }
                    } else if self.is_known_closed(stream_id) {
                        self.closed_stream_error(stream_id).map_or(HeaderBlockKind::Ignored, HeaderBlockKind::Refused)
                    }
                    else { return Err(H2Error::InvalidStreamId); }
                }
            };
            if !end_headers {
                ensure!(header_block.len() <= self.active_max_header_list_size, H2Error::HeaderListTooLarge);
                self.continuation = Some(ContinuationState { stream_id, end_stream, kind, frames_seen: 0, header_block: header_block.to_vec() });
                return Ok(H2Event::ContinuationPending { stream_id });
            }
            self.finalize_header_block(stream_id, end_stream, kind, header_block)
        }
        fn handle_continuation<'a>(&mut self, stream_id: u32, end_headers: bool, header_block: &[u8]) -> Result<H2Event<'a>, H2Error> {
            let cont = self.continuation.as_mut().ok_or(H2Error::UnexpectedContinuation)?;
            ensure!(cont.stream_id == stream_id, H2Error::ContinuationRequired);
            cont.frames_seen += 1;
            let kind = cont.kind;
            let abort_err = if cont.frames_seen > self.config.max_continuation_frames { Some(H2Error::ContinuationLimitExceeded) }
                else if cont.header_block.len().saturating_add(header_block.len()) > self.active_max_header_list_size { Some(H2Error::HeaderListTooLarge) }
                else { None };
            if let Some(err) = abort_err {
                self.continuation = None;
                if !matches!(kind, HeaderBlockKind::Request | HeaderBlockKind::Refused(_) | HeaderBlockKind::Ignored) { self.remove_stream(stream_id); }
                return Err(err);
            }
            cont.header_block.extend_from_slice(header_block);
            if !end_headers { return Ok(H2Event::ContinuationPending { stream_id }); }
            let c = self.continuation.take().ok_or(H2Error::UnexpectedContinuation)?;
            self.finalize_header_block(c.stream_id, c.end_stream, c.kind, &c.header_block)
        }
        fn finalize_header_block<'a>(&mut self, stream_id: u32, end_stream: bool, kind: HeaderBlockKind, header_block: &[u8]) -> Result<H2Event<'a>, H2Error> {
            if let Err(e) = self.hpack.decode_into(header_block, &mut self.scratch, self.active_max_header_list_size) {
                if !matches!(kind, HeaderBlockKind::Request | HeaderBlockKind::Refused(_) | HeaderBlockKind::Ignored) { self.remove_stream(stream_id); }
                return Err(e);
            }
            match kind {
                HeaderBlockKind::Ignored => { self.record_control_frame()?; Ok(H2Event::Ignored { frame_type: FrameType::Headers, stream_id }) }
                HeaderBlockKind::Refused(err) => {
                    if err == H2Error::MaxConcurrentStreamsExceeded && stream_id > self.last_remote_stream_id { self.last_remote_stream_id = stream_id; }
                    else if err == H2Error::StreamClosed { self.remove_stream(stream_id); }
                    Err(err)
                }
                HeaderBlockKind::Trailers => {
                    let res = validate_h2_trailers(&self.scratch, &self.config.header_security).and_then(|()| self.get_stream(stream_id).map_or(Ok(()), StreamEntry::finish_body));
                    self.fail_stream(stream_id, res)?;
                    self.close_stream_remote(stream_id);
                    Ok(H2Event::Trailers { stream_id })
                }
                HeaderBlockKind::Request => self.finish_request_headers(stream_id, end_stream),
                HeaderBlockKind::Response => self.finalize_response_block(stream_id, end_stream),
            }
        }
        #[inline(never)] fn finalize_response_block<'a>(&mut self, stream_id: u32, end_stream: bool) -> Result<H2Event<'a>, H2Error> {
            let head = self.fail_stream(stream_id, validate_h2_response(&self.scratch, &self.config.header_security))?;
            if head.status < 200 {
                self.fail_stream(stream_id, if end_stream { Err(H2Error::StreamProtocolError) } else { Ok(()) })?;
                let max_info = self.config.max_informational_responses;
                if let Some(e) = self.get_stream_mut(stream_id) { e.informational_count = e.informational_count.saturating_add(1); if e.informational_count > max_info { self.remove_stream(stream_id); return Err(H2Error::ControlFrameLimitExceeded); } }
                self.record_control_frame()?;
                return Ok(H2Event::InformationalResponse { stream_id, head });
            }
            let max_body = self.config.max_body;
            if let Some(e) = self.get_stream_mut(stream_id) {
                let expected = expected_response_body_len(head.status, head.content_length, e.request_method());
                if let Err(err) = e.set_body_expected(expected, max_body).and_then(|()| if end_stream { e.finish_body() } else { Ok(()) }) { self.remove_stream(stream_id); return Err(err); }
                e.set_headers_received();
                if end_stream { if e.state == StreamState::HalfClosedLocal { self.remove_stream(stream_id); self.record_clean_completion(); } else { e.state = StreamState::HalfClosedRemote; } }
            }
            self.control_frame_streak = 0;
            Ok(H2Event::Response { stream_id, head, end_stream })
        }
        #[inline(always)] fn consume_rejected_data(&mut self, conn_win: i64, flow_len: i64) { (self.conn_recv_window, self.pending_conn_release, self.last_data_flow_len) = (conn_win - flow_len, self.pending_conn_release.saturating_add(flow_len as u32), flow_len as u32); }
        #[cold] #[inline(never)] fn record_bdp_data(&mut self, len: usize) {
            if let Some(c) = self.cold.as_mut() { if c.bdp.ping_in_flight { c.bdp.bytes_since_ping = c.bdp.bytes_since_ping.saturating_add(len as u64); } }
        }
        #[inline(always)] fn handle_data<'a>(&mut self, stream_id: u32, end_stream: bool, data: &'a [u8], flow_len: i64) -> Result<H2Event<'a>, H2Error> {
            let (max_body, conn_win, pad_bytes) = (self.config.max_body, self.conn_recv_window, (flow_len as usize).saturating_sub(data.len()) as u32);
            if let Some(entry) = self.get_stream_mut(stream_id) {
                ensure!(flow_len == 0 || flow_len <= conn_win, H2Error::FlowControlError);
                if entry.state == StreamState::HalfClosedRemote { self.consume_rejected_data(conn_win, flow_len); self.remove_stream(stream_id); return Err(H2Error::StreamClosed); }
                ensure!(entry.headers_received(), H2Error::ProtocolError);
                if flow_len > 0 && flow_len > entry.recv_window as i64 { self.consume_rejected_data(conn_win, flow_len); self.remove_stream(stream_id); return Err(H2Error::StreamFlowControlError); }
                entry.recv_window -= flow_len as i32;
                entry.pending_release = entry.pending_release.saturating_add(pad_bytes);
                let body_res = entry.push_body(data.len(), max_body).and_then(|()| if end_stream { entry.finish_body() } else { Ok(()) });
                let closed_clean = body_res.is_ok() && end_stream && entry.state == StreamState::HalfClosedLocal;
                let should_remove = body_res.is_err() || closed_clean;
                if !should_remove && end_stream { entry.state = StreamState::HalfClosedRemote; }
                (self.conn_recv_window, self.last_data_flow_len) = (conn_win - flow_len, flow_len as u32);
                if let Err(e) = body_res { self.pending_conn_release = self.pending_conn_release.saturating_add(flow_len as u32); self.remove_stream(stream_id); return Err(e); }
                self.pending_conn_release = self.pending_conn_release.saturating_add(pad_bytes);
                if should_remove { self.remove_stream(stream_id); if closed_clean { self.record_clean_completion(); } }
                if data.is_empty() && !end_stream { self.record_control_frame()?; } else if data.len() >= 64 { self.control_frame_streak = self.control_frame_streak.saturating_sub((data.len() >> 6) as u32); }
                if self.cold.is_some() { self.record_bdp_data(data.len()); }
                return Ok(H2Event::Data { stream_id, data, end_stream });
            }
            self.handle_data_closed(stream_id, conn_win, flow_len)
        }
        #[cold] #[inline(never)] fn handle_data_closed<'a>(&mut self, stream_id: u32, conn_win: i64, flow_len: i64) -> Result<H2Event<'a>, H2Error> {
            let goaway_refused = self.is_goaway_refused(stream_id);
            ensure!(self.is_known_closed(stream_id) || goaway_refused, H2Error::ProtocolError);
            ensure!(flow_len == 0 || flow_len <= conn_win, H2Error::FlowControlError);
            self.consume_rejected_data(conn_win, flow_len);
            if goaway_refused { self.record_control_frame()?; return Ok(H2Event::Ignored { frame_type: FrameType::Data, stream_id }); }
            match self.closed_stream_error(stream_id) {
                None => { self.record_control_frame()?; Ok(H2Event::Ignored { frame_type: FrameType::Data, stream_id }) }
                Some(err) => Err(err),
            }
        }
    }
}
