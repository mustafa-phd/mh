//! Transactional zero-copy outbound HTTP/2 header validation and `HEADERS`/`CONTINUATION` framing.

use alloc::vec::Vec;
use marbhttp_header_secure::binary_http::{is_forbidden_header_name, is_valid_strict_header_name, is_valid_strict_header_value, path_valid, write_atomic, RequestMethod};
use marbhttp_header_secure::{host_valid, is_forbidden_trailer_name, matches_obfuscated_header, parse_content_length, value_control_free, ByteSink, SecureConfig, SecureError, OBF_FRAMING, TE_TOKEN_CHARS};

use crate::error::H2Error;
use crate::frame::{encode_frame, Frame};
use crate::hpack::{HpackEncoder, IndexingMode, HPACK_ENTRY_OVERHEAD};
use crate::validate::map_err;

compact_items! {
    #[derive(Clone, Debug)] pub(crate) struct OutboundEncoder { pub(crate) hpack: HpackEncoder, pub(crate) buf: Vec<u8> }
    #[derive(Clone, Copy)] pub(crate) enum OutboundHeaders<'a> { Pairs(&'a [(&'a [u8], &'a [u8])]), Modes(&'a [(&'a [u8], &'a [u8], IndexingMode)]) }
    #[inline(always)] const fn entry_size(n: usize, v: usize) -> usize { n.saturating_add(v).saturating_add(HPACK_ENTRY_OVERHEAD) }
    #[inline(always)] fn add_size(total: &mut usize, n: &[u8], v: &[u8], max_list: Option<u32>) -> Result<(), H2Error> {
        *total = total.saturating_add(entry_size(n.len(), v.len()));
        ensure!(max_list.is_none_or(|m| *total <= m as usize), H2Error::HeaderListTooLarge);
        Ok(())
    }
    #[cold] #[inline(never)] fn validate_name_slow(n: &[u8], strict_no_underscores: bool) -> Result<(), H2Error> {
        let mut has_us = false;
        for &b in n {
            ensure!(TE_TOKEN_CHARS[b as usize] && !b.is_ascii_uppercase(), H2Error::InvalidHeaderName);
            has_us |= b == b'_';
        }
        if has_us { ensure!(!(strict_no_underscores || matches_obfuscated_header(n, OBF_FRAMING)), H2Error::HeaderSecurity(SecureError::UnderscoreInHeaderName)); }
        Ok(())
    }
    #[inline(always)] fn validate_name(n: &[u8], strict_no_underscores: bool) -> Result<(), H2Error> {
        ensure!(!n.is_empty(), H2Error::InvalidHeaderName);
        if is_valid_strict_header_name(n) { Ok(()) } else { validate_name_slow(n, strict_no_underscores) }
    }
    #[cold] #[inline(never)] fn validate_value_slow(v: &[u8]) -> Result<(), H2Error> {
        if let (Some(&f), Some(&l)) = (v.first(), v.last()) { ensure!(!matches!(f, b' ' | b'\t') && !matches!(l, b' ' | b'\t'), H2Error::InvalidHeaderValue); }
        ensure!(value_control_free(v), H2Error::InvalidHeaderValue);
        Ok(())
    }
    #[inline(always)] fn validate_value(v: &[u8]) -> Result<(), H2Error> { if is_valid_strict_header_value(v) { Ok(()) } else { validate_value_slow(v) } }
    #[inline(always)] fn is_forbidden_regular(n: &[u8], v: &[u8]) -> bool { (n == b"te" && v != b"trailers") || is_forbidden_header_name(n) }
    #[inline] fn scheme_valid(s: &[u8]) -> bool { s == b"https" || s == b"http" || (s.first().is_some_and(u8::is_ascii_alphabetic) && s.iter().all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))) }
    #[inline] fn has_non_empty_port(h: &[u8]) -> bool {
        let colon = if h.first() == Some(&b'[') { h.iter().position(|&b| b == b']').and_then(|c| (h.get(c + 1) == Some(&b':')).then_some(c + 1)) } else { h.iter().position(|&b| b == b':') };
        colon.is_some_and(|c| c + 1 < h.len())
    }
    #[inline] fn parse_status(v: &[u8]) -> Option<u16> {
        let &[a, b, c] = v else { return None };
        let (d0, d1, d2) = (a.wrapping_sub(b'0'), b.wrapping_sub(b'0'), c.wrapping_sub(b'0'));
        if d0 == 0 || d0 > 5 || d1 > 9 || d2 > 9 { return None; }
        let code = (d0 as u16) * 100 + (d1 as u16) * 10 + (d2 as u16);
        (code != 101).then_some(code)
    }
    #[inline] fn parse_cl_outbound(v: &[u8], current: &mut Option<u64>, max_cl: u64) -> Result<(), H2Error> {
        let Some(cl) = parse_content_length(v) else {
            validate_value(v)?;
            ensure!(current.is_none(), H2Error::HeaderSecurity(SecureError::DuplicateContentLength));
            return Err(H2Error::HeaderSecurity(SecureError::MalformedContentLength));
        };
        ensure!(current.is_none(), H2Error::HeaderSecurity(SecureError::DuplicateContentLength));
        ensure!(cl <= max_cl, H2Error::HeaderSecurity(SecureError::ContentLengthTooLarge));
        *current = Some(cl);
        Ok(())
    }
    #[inline] pub(crate) fn validate_outbound_request<'a>(iter: impl Iterator<Item = (&'a [u8], &'a [u8])>, allow_connect_proto: bool, max_list: Option<u32>, cfg: &SecureConfig) -> Result<(RequestMethod, usize), H2Error> {
        let [mut method, mut scheme, mut authority, mut path, mut protocol]: [Option<&[u8]>; 5] = [None; 5];
        let (mut host, mut host_eq_auth, mut content_length, mut saw_regular, mut total) = (None::<&[u8]>, false, None::<u64>, false, 0usize);
        for (n, v) in iter {
            add_size(&mut total, n, v, max_list)?;
            if n.first() == Some(&b':') {
                ensure!(!saw_regular, H2Error::InvalidPseudoHeader);
                match n {
                    b":method" if method.is_none() => {
                        if !matches!(v, b"GET" | b"POST" | b"HEAD" | b"PUT" | b"DELETE" | b"OPTIONS" | b"PATCH" | b"CONNECT") {
                            validate_value(v)?;
                            ensure!(!v.is_empty() && v.iter().all(|&b| TE_TOKEN_CHARS[b as usize]), H2Error::InvalidPseudoHeader);
                        }
                        method = Some(v);
                    }
                    b":scheme" if scheme.is_none() => {
                        if v != b"https" && v != b"http" { validate_value(v)?; ensure!(scheme_valid(v), H2Error::InvalidPseudoHeader); }
                        scheme = Some(v);
                    }
                    b":authority" if authority.is_none() => {
                        if !host_valid(v) { validate_value(v)?; return Err(H2Error::HeaderSecurity(SecureError::MalformedHost)); }
                        authority = Some(v);
                    }
                    b":path" if path.is_none() => { path = Some(v); }
                    b":protocol" => {
                        ensure!(allow_connect_proto, H2Error::ProtocolError);
                        ensure!(protocol.is_none() && !v.is_empty() && v.iter().all(|&b| TE_TOKEN_CHARS[b as usize]), H2Error::InvalidPseudoHeader);
                        protocol = Some(v);
                    }
                    _ => return Err(H2Error::InvalidPseudoHeader),
                }
            } else {
                saw_regular = true;
                validate_name(n, cfg.strict_no_underscores)?;
                match (n.len(), n[0]) {
                    (4, b'h') if n == b"host" => {
                        if authority.is_some_and(|a| v == a) { host_eq_auth = true; }
                        else if !host_valid(v) { validate_value(v)?; ensure!(host.is_none(), H2Error::HeaderSecurity(SecureError::DuplicateHost)); return Err(H2Error::HeaderSecurity(SecureError::MalformedHost)); }
                        ensure!(host.is_none(), H2Error::HeaderSecurity(SecureError::DuplicateHost));
                        host = Some(v);
                    }
                    (14, b'c') if n == b"content-length" => parse_cl_outbound(v, &mut content_length, cfg.max_content_length)?,
                    _ => { ensure!(!is_forbidden_regular(n, v), H2Error::ForbiddenHeader); validate_value(v)?; }
                }
            }
        }
        let m = method.ok_or(H2Error::InvalidPseudoHeader)?;
        if m == b"CONNECT" {
            let auth = authority.ok_or(H2Error::InvalidPseudoHeader)?;
            ensure!(content_length.is_none(), H2Error::HeaderSecurity(SecureError::UnexpectedBody));
            if protocol.is_some() {
                ensure!(scheme.is_some(), H2Error::InvalidPseudoHeader);
                let p = path.ok_or(H2Error::InvalidPseudoHeader)?;
                if let Err(e) = path_valid(p, m, cfg) { validate_value(p)?; return Err(map_err(e)); }
            } else {
                ensure!(scheme.is_none() && path.is_none(), H2Error::InvalidPseudoHeader);
                ensure!(has_non_empty_port(auth), H2Error::HeaderSecurity(SecureError::MalformedHost));
            }
        } else {
            ensure!(protocol.is_none() && scheme.is_some(), H2Error::InvalidPseudoHeader);
            let p = path.ok_or(H2Error::InvalidPseudoHeader)?;
            if let Err(e) = path_valid(p, m, cfg) { validate_value(p)?; return Err(map_err(e)); }
        }
        if let (Some(a), Some(h)) = (authority, host) && !host_eq_auth { ensure!(a.eq_ignore_ascii_case(h), H2Error::HeaderSecurity(SecureError::HostAuthorityMismatch)); }
        Ok((RequestMethod::from_bytes(m), total))
    }
    #[inline] pub(crate) fn validate_outbound_response<'a>(mut iter: impl Iterator<Item = (&'a [u8], &'a [u8])>, informational: bool, max_list: Option<u32>, cfg: &SecureConfig) -> Result<usize, H2Error> {
        let mut total = 0usize;
        let Some((n0, v0)) = iter.next() else { return Err(H2Error::InvalidPseudoHeader) };
        add_size(&mut total, n0, v0, max_list)?;
        ensure!(n0 == b":status", H2Error::InvalidPseudoHeader);
        let Some(status) = parse_status(v0) else { validate_value(v0)?; return Err(H2Error::InvalidPseudoHeader); };
        ensure!(if informational { status < 200 } else { status >= 200 }, H2Error::InvalidPseudoHeader);
        let mut content_length = None;
        for (n, v) in iter {
            add_size(&mut total, n, v, max_list)?;
            ensure!(n.first() != Some(&b':'), H2Error::InvalidPseudoHeader);
            validate_name(n, cfg.strict_no_underscores)?;
            if n.len() == 14 && n == b"content-length" { parse_cl_outbound(v, &mut content_length, cfg.max_content_length)?; }
            else { ensure!(!is_forbidden_regular(n, v), H2Error::ForbiddenHeader); validate_value(v)?; }
        }
        ensure!(!((status < 200 || status == 204) && content_length.is_some()), H2Error::HeaderSecurity(SecureError::UnexpectedBody));
        Ok(total)
    }
    #[inline] pub(crate) fn validate_outbound_trailers<'a>(iter: impl Iterator<Item = (&'a [u8], &'a [u8])>, max_list: Option<u32>, cfg: &SecureConfig) -> Result<usize, H2Error> {
        let mut total = 0usize;
        for (n, v) in iter {
            add_size(&mut total, n, v, max_list)?;
            ensure!(n.first() != Some(&b':'), H2Error::InvalidPseudoHeader);
            validate_name(n, cfg.strict_no_underscores)?;
            ensure!(!is_forbidden_trailer_name(n), H2Error::ForbiddenHeader);
            validate_value(v)?;
        }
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
    #[inline(always)] fn is_sensitive_header_name(n: &[u8]) -> bool {
        match n.len() { 6 => n == b"cookie", 10 => n == b"set-cookie", 13 => n == b"authorization", 19 => n == b"proxy-authorization", _ => false }
    }
    #[inline(always)] fn effective_mode(n: &[u8], m: IndexingMode) -> IndexingMode { if m == IndexingMode::WithoutIndexing && is_sensitive_header_name(n) { IndexingMode::NeverIndexed } else { m } }
    #[inline] pub(crate) fn encode_headers_modes(hpack: &mut HpackEncoder, headers: &[(&[u8], &[u8], IndexingMode)], out: &mut Vec<u8>) {
        if headers.iter().any(|&(n, _, m)| m == IndexingMode::WithoutIndexing && is_sensitive_header_name(n)) {
            for &(n, v, m) in headers { hpack.encode_header_with_mode(n, v, effective_mode(n, m), out); }
        } else {
            hpack.encode_headers_with_modes(headers, out);
        }
    }
    #[cold] #[inline(never)] pub(crate) fn encode_headers_modes_stateless(hpack: &HpackEncoder, headers: &[(&[u8], &[u8], IndexingMode)], out: &mut Vec<u8>) {
        if !headers.iter().any(|&(n, _, m)| m == IndexingMode::WithoutIndexing && is_sensitive_header_name(n)) {
            hpack.encode_headers_with_modes_stateless(headers, out);
            return;
        }
        if headers.len() <= 32 {
            let mut stack = [(b"".as_slice(), b"".as_slice(), IndexingMode::Indexed); 32];
            for (dst, &(n, v, m)) in stack.iter_mut().zip(headers.iter()) { *dst = (n, v, effective_mode(n, m)); }
            hpack.encode_headers_with_modes_stateless(&stack[..headers.len()], out);
        } else {
            let upgraded: Vec<_> = headers.iter().map(|&(n, v, m)| (n, v, effective_mode(n, m))).collect();
            hpack.encode_headers_with_modes_stateless(&upgraded, out);
        }
    }
}
