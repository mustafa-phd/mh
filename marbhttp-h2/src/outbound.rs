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
        is_forbidden_header_name, is_valid_strict_pchar, parse_status, validate_outbound_request as sec_validate_request, validate_outbound_response as sec_validate_response,
        validate_outbound_trailers as sec_validate_trailers, validate_value, write_atomic, RequestMethod,
    },
    host_valid, parse_content_length, ByteSink, SecureConfig, SecureError, TE_TOKEN_CHARS,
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
fn is_lower_name_fast(n: &[u8]) -> bool {
    let l = n.len();
    if l == 0 {
        return false;
    }
    #[inline(always)]
    const fn ok8(w: u64) -> bool {
        (w & 0x8080_8080_8080_8080) == 0
            && (((w.wrapping_add(0x1f1f_1f1f_1f1f_1f1f) & !w.wrapping_add(0x0505_0505_0505_0505)) | !(w ^ 0x2d2d_2d2d_2d2d_2d2d).wrapping_add(0x7f7f_7f7f_7f7f_7f7f)) & 0x8080_8080_8080_8080) == 0x8080_8080_8080_8080
    }
    #[inline(always)]
    const fn ok4(w: u32) -> bool {
        (w & 0x8080_8080) == 0 && (((w.wrapping_add(0x1f1f_1f1f) & !w.wrapping_add(0x0505_0505)) | !(w ^ 0x2d2d_2d2d).wrapping_add(0x7f7f_7f7f)) & 0x8080_8080) == 0x8080_8080
    }
    if l >= 8 {
        if l >= 16 {
            let (chunks, _) = n.as_chunks::<8>();
            for c in chunks {
                if !ok8(u64::from_ne_bytes(*c)) {
                    return false;
                }
            }
            ok8(u64::from_ne_bytes(*n.last_chunk::<8>().unwrap()))
        } else {
            ok8(u64::from_ne_bytes(*n.first_chunk::<8>().unwrap())) && ok8(u64::from_ne_bytes(*n.last_chunk::<8>().unwrap()))
        }
    } else if l >= 4 {
        ok4(u32::from_ne_bytes(*n.first_chunk::<4>().unwrap())) && ok4(u32::from_ne_bytes(*n.last_chunk::<4>().unwrap()))
    } else {
        n.iter().all(|&b| b.is_ascii_lowercase() || b == b'-')
    }
}
#[inline(always)]
fn is_vchar_sp_fast(v: &[u8]) -> bool {
    let l = v.len();
    if l == 0 {
        return true;
    }
    if matches!(v[0], b' ' | b'\t') || matches!(v[l - 1], b' ' | b'\t') {
        return false;
    }
    #[inline(always)]
    const fn bad8(w: u64) -> bool {
        ((w | w.wrapping_sub(0x2020_2020_2020_2020) | w.wrapping_add(0x0101_0101_0101_0101)) & 0x8080_8080_8080_8080) != 0
    }
    if l >= 8 {
        if l >= 16 {
            let mut acc = 0u64;
            let (chunks, _) = v.as_chunks::<8>();
            for c in chunks {
                let w = u64::from_ne_bytes(*c);
                acc |= w | w.wrapping_sub(0x2020_2020_2020_2020) | w.wrapping_add(0x0101_0101_0101_0101);
            }
            let tail = u64::from_ne_bytes(*v.last_chunk::<8>().unwrap());
            acc |= tail | tail.wrapping_sub(0x2020_2020_2020_2020) | tail.wrapping_add(0x0101_0101_0101_0101);
            (acc & 0x8080_8080_8080_8080) == 0
        } else {
            !bad8(u64::from_ne_bytes(*v.first_chunk::<8>().unwrap())) && !bad8(u64::from_ne_bytes(*v.last_chunk::<8>().unwrap()))
        }
    } else if l >= 4 {
        let w0 = u32::from_ne_bytes(*v.first_chunk::<4>().unwrap());
        let w1 = u32::from_ne_bytes(*v.last_chunk::<4>().unwrap());
        (((w0 | w0.wrapping_sub(0x2020_2020) | w0.wrapping_add(0x0101_0101)) | (w1 | w1.wrapping_sub(0x2020_2020) | w1.wrapping_add(0x0101_0101))) & 0x8080_8080) == 0
    } else {
        v.iter().fold(0u8, |a, &b| a | b.wrapping_sub(0x20).saturating_sub(0x5e)) == 0
    }
}
#[inline(always)]
pub(crate) fn try_validate_request_fast(headers: &[(&[u8], &[u8])], max_list: Option<u32>, cfg: &SecureConfig) -> Option<(RequestMethod, Option<u64>, usize)> {
    let n = headers.len();
    if n < 4 || n > cfg.max_headers {
        return None;
    }
    let (method, scheme, authority, path) = if headers[0].0 == b":method" && headers[1].0 == b":scheme" && headers[2].0 == b":authority" && headers[3].0 == b":path" {
        (headers[0].1, headers[1].1, headers[2].1, headers[3].1)
    } else {
        let ([mut m, mut s, mut a, mut p], mut i) = ([None::<&[u8]>; 4], 0usize);
        while i < 4 {
            match headers[i].0 {
                b":method" if m.is_none() => m = Some(headers[i].1),
                b":scheme" if s.is_none() => s = Some(headers[i].1),
                b":authority" if a.is_none() => a = Some(headers[i].1),
                b":path" if p.is_none() => p = Some(headers[i].1),
                _ => return None,
            }
            i += 1;
        }
        (m?, s?, a?, p?)
    };
    let req_method = match method {
        b"HEAD" => RequestMethod::Head,
        b"GET" | b"POST" | b"PUT" | b"DELETE" | b"PATCH" | b"OPTIONS" => RequestMethod::Other,
        _ => return None,
    };
    if !matches!(scheme, b"https" | b"http")
        || method.len() > cfg.max_value
        || scheme.len() > cfg.max_value
        || authority.is_empty()
        || authority.len() > cfg.max_value
        || !host_valid(authority)
        || path.is_empty()
        || path.len() > cfg.max_target
        || path[0] != b'/'
        || path.get(1) == Some(&b'/')
        || (path.len() > 1 && !is_valid_strict_pchar(&path[1..]))
    {
        return None;
    }
    let mut total = method.len() + scheme.len() + authority.len() + path.len() + 29 + 4 * HPACK_ENTRY_OVERHEAD;
    let mut cl = None::<u64>;
    for &(name, value) in &headers[4..] {
        if name.len() > cfg.max_name || value.len() > cfg.max_value || !is_lower_name_fast(name) || is_forbidden_header_name(name) || name == b"host" || name == b"te" {
            return None;
        }
        if name.len() == 14 && name == b"content-length" {
            if cl.is_some() {
                return None;
            }
            let v = parse_content_length(value)?;
            if v > cfg.max_content_length {
                return None;
            }
            cl = Some(v);
        } else if !is_vchar_sp_fast(value) {
            return None;
        }
        total = total.saturating_add(entry_list_bytes(name, value));
    }
    if max_list.is_some_and(|lim| total > lim as usize) {
        return None;
    }
    Some((req_method, cl, total))
}
#[inline(always)]
pub(crate) fn try_validate_response_fast(headers: &[(&[u8], &[u8])], informational: bool, is_connect: bool, max_list: Option<u32>, cfg: &SecureConfig) -> Option<(u16, Option<u64>, usize)> {
    let n = headers.len();
    if n == 0 || n > cfg.max_headers || headers[0].0 != b":status" {
        return None;
    }
    let status = parse_status(headers[0].1)?;
    if if informational { status >= 200 } else { status < 200 } {
        return None;
    }
    let mut total = entry_list_bytes(headers[0].0, headers[0].1);
    let mut cl = None::<u64>;
    for &(name, value) in &headers[1..] {
        if name.len() > cfg.max_name || value.len() > cfg.max_value || !is_lower_name_fast(name) || is_forbidden_header_name(name) || name == b"te" {
            return None;
        }
        if name.len() == 14 && name == b"content-length" {
            if cl.is_some() || status < 200 || status == 204 || (is_connect && status < 300) {
                return None;
            }
            let v = parse_content_length(value)?;
            if v > cfg.max_content_length {
                return None;
            }
            cl = Some(v);
        } else if !is_vchar_sp_fast(value) {
            return None;
        }
        total = total.saturating_add(entry_list_bytes(name, value));
    }
    if max_list.is_some_and(|lim| total > lim as usize) {
        return None;
    }
    Some((status, cl, total))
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
