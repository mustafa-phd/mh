//! Transactional outbound HTTP/2 header validation and `HEADERS`/`CONTINUATION` framing.

use alloc::vec::Vec;
use marbhttp_header_secure::binary_http::{is_forbidden_header_name, is_valid_strict_header_name, is_valid_strict_header_value, path_valid, write_atomic, RequestMethod};
use marbhttp_header_secure::{host_valid, normalized_eq_security, parse_content_length, stripped_eq_security, value_control_free, ByteSink, SecureConfig, SecureError, TE_TOKEN_CHARS};

use crate::error::H2Error;
use crate::frame::{encode_frame, Frame};
use crate::hpack::{HpackEncoder, IndexingMode, HPACK_ENTRY_OVERHEAD};
use crate::validate::map_err;

compact_items! {
    #[derive(Clone, Debug)] pub(crate) struct OutboundEncoder { pub(crate) hpack: HpackEncoder, pub(crate) buf: Vec<u8> }
    #[derive(Clone, Copy)] pub(crate) enum OutboundHeaders<'a> { Pairs(&'a [(&'a [u8], &'a [u8])]), Modes(&'a [(&'a [u8], &'a [u8], IndexingMode)]) }
    #[inline(always)] const fn entry_size(n: usize, v: usize) -> usize { n.saturating_add(v).saturating_add(HPACK_ENTRY_OVERHEAD) }
    #[inline(always)] fn is_token(v: &[u8]) -> bool { !v.is_empty() && v.iter().all(|&b| TE_TOKEN_CHARS[b as usize]) }
    #[inline] fn has_non_empty_port(auth: &[u8]) -> bool {
        let after = if auth.first() == Some(&b'[') { auth.iter().position(|&b| b == b']').map_or(&[][..], |i| &auth[i + 1..]) } else { auth };
        after.iter().position(|&b| b == b':').is_some_and(|i| i + 1 < after.len())
    }
    /// O(1) length-and-first-byte check for RFC 9110 §6.5.1 forbidden HTTP trailer fields.
    #[inline] pub(crate) fn is_forbidden_trailer_name(name: &[u8]) -> bool {
        if name.is_empty() { return false; }
        match (name.len(), name[0]) {
            (2, b't') => name == b"te",
            (3, b'a') => name == b"age",
            (4, b'd') => name == b"date",
            (4, b'h') => name == b"host",
            (4, b'v') => name == b"vary",
            (5, b'r') => name == b"range",
            (6, b'c') => name == b"cookie",
            (6, b'e') => name == b"expect",
            (6, b'p') => name == b"pragma",
            (7, b'e') => name == b"expires",
            (7, b't') => name == b"trailer",
            (7, b'u') => name == b"upgrade",
            (7, b'w') => name == b"warning",
            (8, b'i') => name == b"if-match" || name == b"if-range",
            (8, b'l') => name == b"location",
            (10, b'c') => name == b"connection",
            (10, b'k') => name == b"keep-alive",
            (10, b's') => name == b"set-cookie",
            (11, b'r') => name == b"retry-after",
            (12, b'c') => name == b"content-type",
            (12, b'm') => name == b"max-forwards",
            (13, b'a') => name == b"authorization",
            (13, b'c') => name == b"cache-control" || name == b"content-range",
            (13, b'i') => name == b"if-none-match",
            (14, b'c') => name == b"content-length",
            (16, b'c') => name == b"content-encoding" || name == b"content-location",
            (16, b'p') => name == b"proxy-connection",
            (16, b'w') => name == b"www-authenticate",
            (17, b'i') => name == b"if-modified-since",
            (17, b't') => name == b"transfer-encoding",
            (18, b'p') => name == b"proxy-authenticate",
            (19, b'i') => name == b"if-unmodified-since",
            (19, b'p') => name == b"proxy-authorization",
            _ => false,
        }
    }
    const OBSCURED_SEC_NAMES: [&[u8]; 8] = [b"content-length", b"transfer-encoding", b"host", b"connection", b"keep-alive", b"proxy-connection", b"upgrade", b"te"];
    #[cold] #[inline(never)] fn validate_name_slow(name: &[u8], cfg: &SecureConfig) -> Result<(), H2Error> {
        ensure!(is_token(name) && !name.iter().any(u8::is_ascii_uppercase), H2Error::InvalidHeaderName);
        if name.contains(&b'_') && (cfg.strict_no_underscores || OBSCURED_SEC_NAMES.iter().any(|&t| (normalized_eq_security(name, t) || stripped_eq_security(name, t)) && name != t)) {
            return Err(H2Error::HeaderSecurity(SecureError::UnderscoreInHeaderName));
        }
        Ok(())
    }
    #[cold] #[inline(never)] fn validate_value_slow(value: &[u8]) -> Result<(), H2Error> {
        if let (Some(&f), Some(&l)) = (value.first(), value.last()) { ensure!(!matches!(f, b' ' | b'\t') && !matches!(l, b' ' | b'\t'), H2Error::InvalidHeaderValue); }
        ensure!(value_control_free(value), H2Error::InvalidHeaderValue); Ok(())
    }
    #[cold] #[inline(never)] fn validate_scheme_slow(v: &[u8]) -> Result<(), H2Error> {
        ensure!(!v.is_empty() && v[0].is_ascii_alphabetic() && v[1..].iter().all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.')), H2Error::InvalidPseudoHeader); Ok(())
    }
    #[inline(always)] fn validate_value(value: &[u8]) -> Result<(), H2Error> { if !is_valid_strict_header_value(value) { validate_value_slow(value)?; } Ok(()) }
    #[inline(always)] fn validate_regular_header(name: &[u8], value: &[u8], trailers: bool, cfg: &SecureConfig) -> Result<(), H2Error> {
        if !is_valid_strict_header_name(name) { validate_name_slow(name, cfg)?; }
        validate_value(value)?;
        ensure!(!is_forbidden_header_name(name) && !(name == b"te" && (trailers || value != b"trailers")) && !(trailers && is_forbidden_trailer_name(name)), H2Error::ForbiddenHeader);
        Ok(())
    }
    #[inline(always)] fn parse_cl(value: &[u8], current: &mut Option<u64>, cfg: &SecureConfig) -> Result<(), H2Error> {
        let Some(cl) = parse_content_length(value) else {
            ensure!(current.is_none(), H2Error::HeaderSecurity(SecureError::DuplicateContentLength));
            return Err(H2Error::HeaderSecurity(SecureError::MalformedContentLength));
        };
        ensure!(current.is_none(), H2Error::HeaderSecurity(SecureError::DuplicateContentLength));
        ensure!(cl <= cfg.max_content_length, H2Error::HeaderSecurity(SecureError::ContentLengthTooLarge));
        *current = Some(cl);
        Ok(())
    }
    #[inline(always)] fn parse_status(v: &[u8]) -> Option<u16> {
        let &[a, b, c] = v else { return None };
        let (d0, d1, d2) = (a.wrapping_sub(b'0'), b.wrapping_sub(b'0'), c.wrapping_sub(b'0'));
        if d0 == 0 || d0 > 5 || d1 > 9 || d2 > 9 { return None; }
        let code = (d0 as u16) * 100 + (d1 as u16) * 10 + (d2 as u16);
        (code != 101).then_some(code)
    }
    #[inline] pub(crate) fn validate_outbound_request<'a>(iter: impl Iterator<Item = (&'a [u8], &'a [u8])>, allow_connect_proto: bool, cfg: &SecureConfig) -> Result<(RequestMethod, usize), H2Error> {
        let (mut in_pseudo, mut method, mut scheme, mut authority, mut path, mut host, mut content_length, mut has_proto, mut total) = (true, None, false, None, None, None, None, false, 0usize);
        for (n, v) in iter {
            total = total.saturating_add(entry_size(n.len(), v.len()));
            if n.first() == Some(&b':') {
                ensure!(in_pseudo, H2Error::InvalidPseudoHeader);
                validate_value(v)?;
                match n {
                    b":method" if method.is_none() => { ensure!(is_token(v), H2Error::InvalidPseudoHeader); method = Some(v); }
                    b":scheme" if !scheme => { if v != b"https" && v != b"http" { validate_scheme_slow(v)?; } scheme = true; }
                    b":authority" if authority.is_none() => { ensure!(host_valid(v), H2Error::HeaderSecurity(SecureError::MalformedHost)); authority = Some(v); }
                    b":path" if path.is_none() => { ensure!(!v.is_empty(), H2Error::InvalidPseudoHeader); path = Some(v); }
                    b":protocol" if !has_proto => { ensure!(allow_connect_proto, H2Error::ProtocolError); ensure!(is_token(v), H2Error::InvalidPseudoHeader); has_proto = true; }
                    _ => return Err(H2Error::InvalidPseudoHeader),
                }
            } else {
                in_pseudo = false;
                validate_regular_header(n, v, false, cfg)?;
                if n.len() == 4 && n == b"host" {
                    ensure!(host_valid(v), H2Error::HeaderSecurity(SecureError::MalformedHost));
                    ensure!(host.is_none(), H2Error::HeaderSecurity(SecureError::DuplicateHost));
                    host = Some(v);
                } else if n.len() == 14 && n == b"content-length" {
                    parse_cl(v, &mut content_length, cfg)?;
                }
            }
        }
        let m_bytes = method.ok_or(H2Error::InvalidPseudoHeader)?;
        let m_kind = RequestMethod::from_bytes(m_bytes);
        if m_kind == RequestMethod::Connect {
            let auth = authority.ok_or(H2Error::InvalidPseudoHeader)?;
            ensure!(content_length.is_none(), H2Error::HeaderSecurity(SecureError::UnexpectedBody));
            if has_proto {
                ensure!(scheme, H2Error::InvalidPseudoHeader);
                path_valid(path.ok_or(H2Error::InvalidPseudoHeader)?, m_bytes, cfg).map_err(map_err)?;
            } else {
                ensure!(!scheme && path.is_none(), H2Error::InvalidPseudoHeader);
                ensure!(has_non_empty_port(auth), H2Error::HeaderSecurity(SecureError::MalformedHost));
            }
        } else {
            ensure!(!has_proto && scheme, H2Error::InvalidPseudoHeader);
            path_valid(path.ok_or(H2Error::InvalidPseudoHeader)?, m_bytes, cfg).map_err(map_err)?;
        }
        if let (Some(a), Some(h)) = (authority, host) { ensure!(a.eq_ignore_ascii_case(h), H2Error::HeaderSecurity(SecureError::HostAuthorityMismatch)); }
        Ok((m_kind, total))
    }
    #[inline] pub(crate) fn validate_outbound_response<'a>(iter: impl Iterator<Item = (&'a [u8], &'a [u8])>, informational: bool, cfg: &SecureConfig) -> Result<usize, H2Error> {
        let (mut in_pseudo, mut status, mut content_length, mut total) = (true, None, None, 0usize);
        for (n, v) in iter {
            total = total.saturating_add(entry_size(n.len(), v.len()));
            if n.first() == Some(&b':') {
                ensure!(in_pseudo && n == b":status" && status.is_none(), H2Error::InvalidPseudoHeader);
                validate_value(v)?;
                let code = parse_status(v).ok_or(H2Error::InvalidPseudoHeader)?;
                ensure!(if informational { code < 200 } else { code >= 200 }, H2Error::InvalidPseudoHeader);
                status = Some(code);
            } else {
                in_pseudo = false;
                validate_regular_header(n, v, false, cfg)?;
                if n.len() == 14 && n == b"content-length" { parse_cl(v, &mut content_length, cfg)?; }
            }
        }
        let code = status.ok_or(H2Error::InvalidPseudoHeader)?;
        ensure!(!(code < 200 || code == 204) || content_length.is_none(), H2Error::HeaderSecurity(SecureError::UnexpectedBody));
        Ok(total)
    }
    #[inline] pub(crate) fn validate_outbound_trailers<'a>(iter: impl Iterator<Item = (&'a [u8], &'a [u8])>, cfg: &SecureConfig) -> Result<usize, H2Error> {
        let mut total = 0usize;
        for (n, v) in iter { ensure!(n.first() != Some(&b':'), H2Error::InvalidPseudoHeader); validate_regular_header(n, v, true, cfg)?; total = total.saturating_add(entry_size(n.len(), v.len())); }
        Ok(total)
    }
    #[inline] pub(crate) fn write_header_frames(stream_id: u32, end_stream: bool, block: &[u8], max_frame_size: u32, out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
        let max_f = max_frame_size as usize;
        write_atomic(out, |out| {
            let (first, mut rem) = block.split_at(block.len().min(max_f));
            encode_frame(&Frame::Headers { stream_id, end_stream, end_headers: rem.is_empty(), priority: None, header_block: first, pad_len: 0 }, out)?;
            while !rem.is_empty() { let (chunk, next) = rem.split_at(rem.len().min(max_f)); encode_frame(&Frame::Continuation { stream_id, end_headers: next.is_empty(), header_block: chunk }, out)?; rem = next; }
            Ok(())
        })
    }
}
