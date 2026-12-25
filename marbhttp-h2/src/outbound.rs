//! Transactional zero-copy outbound HTTP/2 header validation and `HEADERS`/`CONTINUATION` framing.

use crate::{
    error::H2Error,
    frame::{encode_frame, Frame},
    hpack::{HpackEncoder, IndexingMode, HPACK_ENTRY_OVERHEAD},
    validate::map_err,
};
use alloc::vec::Vec;
use marbhttp_header_secure::{
    binary_http::{has_non_empty_port, is_forbidden_regular, parse_cl_checked, parse_status, path_valid, scheme_valid, validate_name, validate_value, write_atomic, RequestMethod},
    host_valid, is_forbidden_trailer_name, ByteSink, SecureConfig, SecureError, TE_TOKEN_CHARS,
};

compact_items! {
    #[derive(Clone, Debug)] pub(crate) struct OutboundEncoder { pub(crate) hpack: HpackEncoder, pub(crate) buf: Vec<u8> }
    #[derive(Clone, Copy)] pub(crate) enum OutboundHeaders<'a> { Pairs(&'a [(&'a [u8], &'a [u8])]), Modes(&'a [(&'a [u8], &'a [u8], IndexingMode)]) }
    #[inline(always)] fn add_entry(count: &mut usize, total: &mut usize, n: &[u8], v: &[u8], max_list: Option<u32>, cfg: &SecureConfig, is_pseudo: bool) -> Result<(), H2Error> {
        *count += 1; ensure!(*count <= cfg.max_headers && (is_pseudo || n.len() <= cfg.max_name) && v.len() <= cfg.max_value, H2Error::HeaderSecurity(SecureError::TooLarge));
        *total = total.saturating_add(n.len().saturating_add(v.len()).saturating_add(HPACK_ENTRY_OVERHEAD)); ensure!(max_list.is_none_or(|m| *total <= m as usize), H2Error::HeaderListTooLarge); Ok(())
    }
    #[inline] pub(crate) fn validate_outbound_request<'a>(iter: impl Iterator<Item = (&'a [u8], &'a [u8])>, allow_connect_proto: bool, max_list: Option<u32>, cfg: &SecureConfig) -> Result<(RequestMethod, Option<u64>, usize), H2Error> {
        let [mut method, mut scheme, mut authority, mut path, mut protocol]: [Option<&[u8]>; 5] = [None; 5];
        let (mut host, mut host_eq_auth, mut content_length, mut saw_regular, mut count, mut total) = (None::<&[u8]>, false, None::<u64>, false, 0usize, 0usize);
        for (n, v) in iter {
            let is_pseudo = n.first() == Some(&b':');
            add_entry(&mut count, &mut total, n, v, max_list, cfg, is_pseudo)?;
            if is_pseudo {
                ensure!(!saw_regular, H2Error::InvalidPseudoHeader);
                match n {
                    b":method" if method.is_none() => { if !matches!(v, b"GET" | b"POST" | b"HEAD" | b"PUT" | b"DELETE" | b"OPTIONS" | b"PATCH" | b"CONNECT") { validate_value(v, cfg).map_err(map_err)?; ensure!(!v.is_empty() && v.iter().all(|&b| TE_TOKEN_CHARS[b as usize]), H2Error::InvalidPseudoHeader); } method = Some(v); }
                    b":scheme" if scheme.is_none() => { if v != b"https" && v != b"http" { validate_value(v, cfg).map_err(map_err)?; ensure!(scheme_valid(v), H2Error::InvalidPseudoHeader); } scheme = Some(v); }
                    b":authority" if authority.is_none() => { if !host_valid(v) { validate_value(v, cfg).map_err(map_err)?; return Err(H2Error::HeaderSecurity(SecureError::MalformedHost)); } authority = Some(v); }
                    b":path" if path.is_none() => path = Some(v),
                    b":protocol" => { ensure!(allow_connect_proto, H2Error::ProtocolError); ensure!(protocol.is_none() && !v.is_empty() && v.iter().all(|&b| TE_TOKEN_CHARS[b as usize]), H2Error::InvalidPseudoHeader); protocol = Some(v); }
                    _ => return Err(H2Error::InvalidPseudoHeader),
                }
            } else {
                saw_regular = true; validate_name(n, cfg).map_err(map_err)?;
                match (n.len(), n[0]) {
                    (4, b'h') if n == b"host" => {
                        if authority.is_some_and(|a| v == a) { host_eq_auth = true; }
                        else if !host_valid(v) { validate_value(v, cfg).map_err(map_err)?; ensure!(host.is_none(), H2Error::HeaderSecurity(SecureError::DuplicateHost)); return Err(H2Error::HeaderSecurity(SecureError::MalformedHost)); }
                        ensure!(host.is_none(), H2Error::HeaderSecurity(SecureError::DuplicateHost)); host = Some(v);
                    }
                    (14, b'c') if n == b"content-length" => parse_cl_checked(v, &mut content_length, cfg).map_err(map_err)?,
                    _ => { ensure!(!is_forbidden_regular(n, v), H2Error::ForbiddenHeader); validate_value(v, cfg).map_err(map_err)?; }
                }
            }
        }
        let m = method.ok_or(H2Error::InvalidPseudoHeader)?;
        if m == b"CONNECT" {
            let auth = authority.ok_or(H2Error::InvalidPseudoHeader)?; ensure!(content_length.is_none(), H2Error::HeaderSecurity(SecureError::UnexpectedBody));
            if protocol.is_some() { ensure!(scheme.is_some(), H2Error::InvalidPseudoHeader); let p = path.ok_or(H2Error::InvalidPseudoHeader)?; if let Err(e) = path_valid(p, m, cfg) { validate_value(p, cfg).map_err(map_err)?; return Err(map_err(e)); } }
            else { ensure!(scheme.is_none() && path.is_none(), H2Error::InvalidPseudoHeader); ensure!(has_non_empty_port(auth), H2Error::HeaderSecurity(SecureError::MalformedHost)); }
        } else {
            ensure!(protocol.is_none() && scheme.is_some(), H2Error::InvalidPseudoHeader);
            let p = path.ok_or(H2Error::InvalidPseudoHeader)?; if let Err(e) = path_valid(p, m, cfg) { validate_value(p, cfg).map_err(map_err)?; return Err(map_err(e)); }
        }
        if let (Some(a), Some(h)) = (authority, host) && !host_eq_auth { ensure!(a.eq_ignore_ascii_case(h), H2Error::HeaderSecurity(SecureError::HostAuthorityMismatch)); }
        Ok((RequestMethod::from_bytes(m), content_length, total))
    }
    #[inline] pub(crate) fn validate_outbound_response<'a>(mut iter: impl Iterator<Item = (&'a [u8], &'a [u8])>, informational: bool, is_connect: bool, max_list: Option<u32>, cfg: &SecureConfig) -> Result<(u16, Option<u64>, usize), H2Error> {
        let (mut count, mut total, mut content_length) = (0usize, 0usize, None); let Some((n0, v0)) = iter.next() else { return Err(H2Error::InvalidPseudoHeader) };
        add_entry(&mut count, &mut total, n0, v0, max_list, cfg, true)?; ensure!(n0 == b":status", H2Error::InvalidPseudoHeader);
        let Some(status) = parse_status(v0) else { validate_value(v0, cfg).map_err(map_err)?; return Err(H2Error::InvalidPseudoHeader); }; ensure!(if informational { status < 200 } else { status >= 200 }, H2Error::InvalidPseudoHeader);
        for (n, v) in iter { ensure!(n.first() != Some(&b':'), H2Error::InvalidPseudoHeader); add_entry(&mut count, &mut total, n, v, max_list, cfg, false)?; validate_name(n, cfg).map_err(map_err)?; if n.len() == 14 && n == b"content-length" { parse_cl_checked(v, &mut content_length, cfg).map_err(map_err)?; } else { ensure!(!is_forbidden_regular(n, v), H2Error::ForbiddenHeader); validate_value(v, cfg).map_err(map_err)?; } }
        ensure!(!((status < 200 || status == 204 || (is_connect && status < 300)) && content_length.is_some()), H2Error::HeaderSecurity(SecureError::UnexpectedBody)); Ok((status, content_length, total))
    }
    #[inline] pub(crate) fn validate_outbound_trailers<'a>(iter: impl Iterator<Item = (&'a [u8], &'a [u8])>, max_list: Option<u32>, cfg: &SecureConfig) -> Result<usize, H2Error> {
        let (mut count, mut total) = (0usize, 0usize); for (n, v) in iter { ensure!(n.first() != Some(&b':'), H2Error::InvalidPseudoHeader); add_entry(&mut count, &mut total, n, v, max_list, cfg, false)?; validate_name(n, cfg).map_err(map_err)?; ensure!(!is_forbidden_trailer_name(n), H2Error::ForbiddenHeader); validate_value(v, cfg).map_err(map_err)?; } Ok(total)
    }
    #[inline] pub(crate) fn write_header_frames(stream_id: u32, end_stream: bool, block: &[u8], max_frame_size: u32, out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
        let max_f = max_frame_size as usize;
        write_atomic(out, |out| { let (first, mut rem) = block.split_at(block.len().min(max_f)); encode_frame(&Frame::Headers { stream_id, end_stream, end_headers: rem.is_empty(), priority: None, header_block: first, pad_len: 0 }, out)?; while !rem.is_empty() { let (chunk, next) = rem.split_at(rem.len().min(max_f)); encode_frame(&Frame::Continuation { stream_id, end_headers: next.is_empty(), header_block: chunk }, out)?; rem = next; } Ok(()) })
    }
}
