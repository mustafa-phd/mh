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
        parse_status, validate_outbound_request as sec_validate_request, validate_outbound_response as sec_validate_response, validate_outbound_trailers as sec_validate_trailers, validate_value, write_atomic,
        RequestMethod,
    },
    ByteSink, SecureConfig, SecureError, TE_TOKEN_CHARS,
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
    let (mut has_host, mut reg_count) = (false, 0usize);
    let reg = iter.inspect(|&(n, v)| {
        total = total.saturating_add(entry_list_bytes(n, v));
        reg_count += 1;
        has_host |= n == b"host";
    });
    let content_length = if protocol.is_some() {
        ensure!(m == b"CONNECT" && scheme.is_some() && authority.is_some() && path.is_some(), H2Error::InvalidPseudoHeader);
        let cl = sec_validate_request(b"GET", scheme, authority, path, reg, cfg).map_err(map_err)?;
        ensure!(cl.is_none(), H2Error::HeaderSecurity(SecureError::UnexpectedBody));
        ensure!(pseudo_count.saturating_add(reg_count) <= cfg.max_headers, H2Error::HeaderSecurity(SecureError::TooLarge));
        cl
    } else {
        let cl = sec_validate_request(m, scheme, authority, path, reg, cfg).map_err(map_err)?;
        if m != b"CONNECT"
            && cfg.require_authority_or_host
            && authority.is_none()
            && !has_host
            && let Some(s) = scheme
        {
            ensure!(!(s.eq_ignore_ascii_case(b"http") || s.eq_ignore_ascii_case(b"https")), H2Error::HeaderSecurity(SecureError::MissingHost));
        }
        cl
    };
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
    let mut total = entry_list_bytes(n0, v0);
    let content_length = sec_validate_response(
        status,
        iter.inspect(|&(n, v)| {
            total = total.saturating_add(entry_list_bytes(n, v));
        }),
        cfg,
    )
    .map_err(map_err)?;
    ensure!(!(is_connect && status < 300 && content_length.is_some()), H2Error::HeaderSecurity(SecureError::UnexpectedBody));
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
