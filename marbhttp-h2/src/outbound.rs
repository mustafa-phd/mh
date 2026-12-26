//! Transactional zero-copy outbound HTTP/2 header validation and `HEADERS`/`CONTINUATION` framing.

use crate::{
    error::H2Error,
    frame::{encode_frame, Frame},
    hpack::{HpackEncoder, IndexingMode, HPACK_ENTRY_OVERHEAD},
    validate::map_err,
};
use alloc::vec::Vec;
use marbhttp_header_secure::{
    binary_http::{
        has_non_empty_port, is_forbidden_regular, is_valid_strict_header_name, is_valid_strict_header_value, is_valid_strict_pchar, parse_cl_checked, parse_status, path_valid, scheme_valid, validate_name,
        validate_outbound_trailers as sec_validate_trailers, validate_value, write_atomic, RequestMethod,
    },
    host_valid, validate_method, ByteSink, SecureConfig, SecureError, Span, TE_TOKEN_CHARS,
};
#[derive(Clone, Debug)]
pub(crate) struct OutboundEncoder {
    pub(crate) hpack: HpackEncoder,
    pub(crate) buf: Vec<u8>,
}
#[derive(Clone, Copy)]
pub(crate) enum OutboundHeaders<'a> {
    Pairs(&'a [(&'a [u8], &'a [u8])]),
    Modes(&'a [(&'a [u8], &'a [u8], IndexingMode)]),
}
#[inline(always)]
fn entry_list_bytes(n: &[u8], v: &[u8]) -> usize {
    n.len().saturating_add(v.len()).saturating_add(HPACK_ENTRY_OVERHEAD)
}
#[inline(always)]
fn validate_outbound_regular<'a>(
    iter: impl Iterator<Item = (&'a [u8], &'a [u8])>, pseudo_count: usize, mut total: usize, forbid_cl: bool, authority: Option<&[u8]>, cfg: &SecureConfig,
) -> Result<(bool, Option<u64>, usize), H2Error> {
    let (mut count, mut has_host, mut cl_val) = (pseudo_count, false, None::<u64>);
    for (name, value) in iter {
        count += 1;
        ensure!(count <= cfg.max_headers, H2Error::HeaderSecurity(SecureError::TooLarge));
        ensure!(name.first() != Some(&b':'), H2Error::InvalidPseudoHeader);
        if name.len() > cfg.max_name || !is_valid_strict_header_name(name) {
            validate_name(name, cfg).map_err(map_err)?;
        }
        ensure!(!is_forbidden_regular(name, value), H2Error::ForbiddenHeader);
        match (name.len(), name[0]) {
            (4, b'h') if name == b"host" => {
                if value.len() > cfg.max_value || !is_valid_strict_header_value(value) {
                    validate_value(value, cfg).map_err(map_err)?;
                }
                ensure!(!has_host, H2Error::HeaderSecurity(SecureError::DuplicateHost));
                if authority != Some(value) {
                    ensure!(host_valid(value), H2Error::HeaderSecurity(SecureError::MalformedHost));
                    if let Some(a) = authority {
                        ensure!(a.eq_ignore_ascii_case(value), H2Error::HeaderSecurity(SecureError::HostAuthorityMismatch));
                    }
                }
                has_host = true;
            }
            (14, b'c') if name == b"content-length" => {
                parse_cl_checked(value, &mut cl_val, cfg).map_err(map_err)?;
                ensure!(!forbid_cl, H2Error::HeaderSecurity(SecureError::UnexpectedBody));
            }
            _ => {
                if value.len() > cfg.max_value || !is_valid_strict_header_value(value) {
                    validate_value(value, cfg).map_err(map_err)?;
                }
            }
        }
        total = total.saturating_add(entry_list_bytes(name, value));
    }
    Ok((has_host, cl_val, total))
}
#[inline]
pub(crate) fn validate_outbound_request<'a>(
    iter: impl Iterator<Item = (&'a [u8], &'a [u8])>, allow_connect_proto: bool, max_list: Option<u32>, cfg: &SecureConfig,
) -> Result<(RequestMethod, Option<u64>, usize), H2Error> {
    let ([mut method, mut scheme, mut authority, mut path, mut protocol], mut pseudo_count, mut total) = ([None::<&[u8]>; 5], 0usize, 0usize);
    let mut iter = iter.peekable();
    while let Some(&(n, _)) = iter.peek() {
        if n.first() != Some(&b':') {
            break;
        }
        let (n, v) = iter.next().unwrap();
        pseudo_count += 1;
        total = total.saturating_add(entry_list_bytes(n, v));
        match n {
            b":method" if method.is_none() => method = Some(v),
            b":scheme" if scheme.is_none() => scheme = Some(v),
            b":authority" if authority.is_none() => authority = Some(v),
            b":path" if path.is_none() => path = Some(v),
            b":protocol" => {
                ensure!(allow_connect_proto, H2Error::ProtocolError);
                ensure!(v.len() <= cfg.max_value, H2Error::HeaderSecurity(SecureError::TooLarge));
                ensure!(protocol.is_none() && !v.is_empty() && v.iter().all(|&b| TE_TOKEN_CHARS[b as usize]), H2Error::InvalidPseudoHeader);
                protocol = Some(v);
            }
            _ => return Err(H2Error::InvalidPseudoHeader),
        }
    }
    let m = method.ok_or(H2Error::InvalidPseudoHeader)?;
    if !matches!(m, b"GET" | b"POST" | b"HEAD" | b"PUT" | b"DELETE" | b"OPTIONS" | b"PATCH" | b"CONNECT" | b"TRACE") || m.len() > cfg.max_value {
        validate_value(m, cfg).map_err(map_err)?;
        validate_method(m, Span { off: 0, len: m.len() as u32 }, cfg).map_err(H2Error::HeaderSecurity)?;
    }
    if let Some(s) = scheme
        && ((s != b"https" && s != b"http") || s.len() > cfg.max_value)
    {
        validate_value(s, cfg).map_err(map_err)?;
        ensure!(scheme_valid(s), H2Error::InvalidPseudoHeader);
    }
    if let Some(a) = authority {
        ensure!(a.len() <= cfg.max_value, H2Error::HeaderSecurity(SecureError::TooLarge));
        if !host_valid(a) {
            validate_value(a, cfg).map_err(map_err)?;
            return Err(H2Error::HeaderSecurity(SecureError::MalformedHost));
        }
    }
    if let Some(p) = path {
        ensure!(p.len() <= cfg.max_value, H2Error::HeaderSecurity(SecureError::TooLarge));
    }
    ensure!(pseudo_count <= cfg.max_headers, H2Error::HeaderSecurity(SecureError::TooLarge));
    let is_connect = m == b"CONNECT";
    if protocol.is_some() {
        ensure!(is_connect && scheme.is_some() && authority.is_some() && path.is_some(), H2Error::InvalidPseudoHeader);
        path_valid(path.unwrap(), b"GET", cfg).map_err(map_err)?;
    } else if is_connect {
        let a = authority.ok_or(H2Error::InvalidPseudoHeader)?;
        ensure!(scheme.is_none() && path.is_none(), H2Error::InvalidPseudoHeader);
        ensure!(has_non_empty_port(a), H2Error::HeaderSecurity(SecureError::MalformedHost));
    } else {
        let _ = scheme.ok_or(H2Error::InvalidPseudoHeader)?;
        let p = path.ok_or(H2Error::InvalidPseudoHeader)?;
        if p.is_empty() || p.len() > cfg.max_target || p[0] != b'/' || p.get(1) == Some(&b'/') || (p.len() > 1 && !is_valid_strict_pchar(&p[1..])) {
            path_valid(p, m, cfg).map_err(map_err)?;
        }
    }
    let (has_host, content_length, total) = validate_outbound_regular(iter, pseudo_count, total, is_connect, authority, cfg)?;
    if !is_connect
        && cfg.require_authority_or_host
        && authority.is_none()
        && !has_host
        && let Some(s) = scheme
    {
        ensure!(!(s.eq_ignore_ascii_case(b"http") || s.eq_ignore_ascii_case(b"https")), H2Error::HeaderSecurity(SecureError::MissingHost));
    }
    ensure!(max_list.is_none_or(|lim| total <= lim as usize), H2Error::HeaderListTooLarge);
    Ok((RequestMethod::from_bytes(m), content_length, total))
}
#[inline]
pub(crate) fn validate_outbound_response<'a>(
    mut iter: impl Iterator<Item = (&'a [u8], &'a [u8])>, informational: bool, is_connect: bool, max_list: Option<u32>, cfg: &SecureConfig,
) -> Result<(u16, Option<u64>, usize), H2Error> {
    let Some((n0, v0)) = iter.next() else { return Err(H2Error::InvalidPseudoHeader) };
    ensure!(n0 == b":status", H2Error::InvalidPseudoHeader);
    let Some(status) = parse_status(v0) else {
        validate_value(v0, cfg).map_err(map_err)?;
        return Err(H2Error::InvalidPseudoHeader);
    };
    ensure!(if informational { status < 200 } else { status >= 200 }, H2Error::InvalidPseudoHeader);
    ensure!(1 <= cfg.max_headers && 3 <= cfg.max_value, H2Error::HeaderSecurity(SecureError::TooLarge));
    let (_, content_length, total) = validate_outbound_regular(iter, 1, entry_list_bytes(n0, v0), status < 200 || status == 204 || (is_connect && status < 300), None, cfg)?;
    ensure!(max_list.is_none_or(|lim| total <= lim as usize), H2Error::HeaderListTooLarge);
    Ok((status, content_length, total))
}
#[inline]
pub(crate) fn validate_outbound_trailers<'a>(iter: impl Iterator<Item = (&'a [u8], &'a [u8])>, max_list: Option<u32>, cfg: &SecureConfig) -> Result<usize, H2Error> {
    let mut total = 0usize;
    sec_validate_trailers(
        iter.inspect(|&(n, v)| {
            total = total.saturating_add(entry_list_bytes(n, v));
        }),
        cfg,
    )
    .map_err(map_err)?;
    ensure!(max_list.is_none_or(|lim| total <= lim as usize), H2Error::HeaderListTooLarge);
    Ok(total)
}
#[inline]
pub(crate) fn write_header_frames(stream_id: u32, end_stream: bool, block: &[u8], max_frame_size: u32, out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
    let max_f = max_frame_size as usize;
    write_atomic(out, |out| {
        let (first, mut rem) = block.split_at(block.len().min(max_f));
        encode_frame(&Frame::Headers { stream_id, end_stream, end_headers: rem.is_empty(), priority: None, header_block: first, pad_len: 0 }, out)?;
        while !rem.is_empty() {
            let (chunk, next) = rem.split_at(rem.len().min(max_f));
            encode_frame(&Frame::Continuation { stream_id, end_headers: next.is_empty(), header_block: chunk }, out)?;
            rem = next;
        }
        Ok(())
    })
}
