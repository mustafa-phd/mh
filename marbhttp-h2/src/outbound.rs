//! Transactional outbound HTTP/2 header validation and `HEADERS`/`CONTINUATION` framing.
//!
//! Reuses `marbhttp-header-secure` validation primitives (`is_valid_strict_header_name`,
//! `is_valid_strict_header_value`, `is_forbidden_header_name`, `value_control_free`,
//! `TE_TOKEN_CHARS`, `write_atomic`) with zero duplication and cold slow paths.

use alloc::vec::Vec;
use marbhttp_header_secure::binary_http::{is_forbidden_header_name, is_valid_strict_header_name, is_valid_strict_header_value, write_atomic, RequestMethod};
use marbhttp_header_secure::{value_control_free, ByteSink, TE_TOKEN_CHARS};

use crate::error::H2Error;
use crate::frame::{encode_frame, Frame};
use crate::hpack::{HpackEncoder, IndexingMode, HPACK_ENTRY_OVERHEAD};

compact_items! {
    #[derive(Clone, Debug)] pub(crate) struct OutboundEncoder { pub(crate) hpack: HpackEncoder, pub(crate) buf: Vec<u8> }
    #[derive(Clone, Copy)] pub(crate) enum OutboundHeaders<'a> { Pairs(&'a [(&'a [u8], &'a [u8])]), Modes(&'a [(&'a [u8], &'a [u8], IndexingMode)]) }

    #[inline(always)] const fn entry_size(n: usize, v: usize) -> usize { n.saturating_add(v).saturating_add(HPACK_ENTRY_OVERHEAD) }
    #[inline(always)] fn is_token(v: &[u8]) -> bool { !v.is_empty() && v.iter().all(|&b| TE_TOKEN_CHARS[b as usize]) }

    #[cold] #[inline(never)] fn validate_name_slow(name: &[u8]) -> Result<(), H2Error> {
        ensure!(is_token(name) && !name.iter().any(u8::is_ascii_uppercase), H2Error::InvalidHeaderName);
        Ok(())
    }
    #[cold] #[inline(never)] fn validate_value_slow(value: &[u8]) -> Result<(), H2Error> {
        if let (Some(&f), Some(&l)) = (value.first(), value.last()) {
            ensure!(!matches!(f, b' ' | b'\t') && !matches!(l, b' ' | b'\t'), H2Error::InvalidHeaderValue);
        }
        ensure!(value_control_free(value), H2Error::InvalidHeaderValue);
        Ok(())
    }
    #[cold] #[inline(never)] fn validate_scheme_slow(v: &[u8]) -> Result<(), H2Error> {
        ensure!(!v.is_empty() && v[0].is_ascii_alphabetic() && v[1..].iter().all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.')), H2Error::InvalidPseudoHeader);
        Ok(())
    }
    #[inline(always)] fn validate_value(value: &[u8]) -> Result<(), H2Error> {
        if !is_valid_strict_header_value(value) { validate_value_slow(value)?; }
        Ok(())
    }
    #[inline(always)] fn validate_regular_header(name: &[u8], value: &[u8], trailers: bool) -> Result<(), H2Error> {
        if !is_valid_strict_header_name(name) { validate_name_slow(name)?; }
        validate_value(value)?;
        ensure!(
            !is_forbidden_header_name(name) && !(name == b"te" && (trailers || value != b"trailers")) && !(trailers && matches!(name, b"host" | b"content-length")),
            H2Error::ForbiddenHeader
        );
        Ok(())
    }
    #[inline(always)] fn parse_status(v: &[u8]) -> Option<u16> {
        let &[a, b, c] = v else { return None };
        let (d0, d1, d2) = (a.wrapping_sub(b'0'), b.wrapping_sub(b'0'), c.wrapping_sub(b'0'));
        if d0 == 0 || d0 > 5 || d1 > 9 || d2 > 9 { return None; }
        let code = (d0 as u16) * 100 + (d1 as u16) * 10 + (d2 as u16);
        (code != 101).then_some(code)
    }

    /// Validates an outbound HTTP/2 request header list in a single pass prior to HPACK encoding.
    #[inline] pub(crate) fn validate_outbound_request<'a>(iter: impl Iterator<Item = (&'a [u8], &'a [u8])>, allow_connect_proto: bool) -> Result<(RequestMethod, usize), H2Error> {
        let (mut in_pseudo, mut method, mut scheme, mut authority, mut path, mut has_proto, mut total) = (true, None, false, false, false, false, 0usize);
        for (n, v) in iter {
            total = total.saturating_add(entry_size(n.len(), v.len()));
            if n.first() == Some(&b':') {
                ensure!(in_pseudo, H2Error::InvalidPseudoHeader);
                validate_value(v)?;
                match n {
                    b":method" if method.is_none() => { ensure!(is_token(v), H2Error::InvalidPseudoHeader); method = Some(v); }
                    b":scheme" if !scheme => { if v != b"https" && v != b"http" { validate_scheme_slow(v)?; } scheme = true; }
                    b":authority" if !authority => { authority = true; }
                    b":path" if !path => { ensure!(!v.is_empty(), H2Error::InvalidPseudoHeader); path = true; }
                    b":protocol" if !has_proto => { ensure!(allow_connect_proto, H2Error::ProtocolError); ensure!(is_token(v), H2Error::InvalidPseudoHeader); has_proto = true; }
                    _ => return Err(H2Error::InvalidPseudoHeader),
                }
            } else {
                in_pseudo = false;
                validate_regular_header(n, v, false)?;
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

    /// Validates an outbound HTTP/2 final (`informational = false`) or `1xx` (`informational = true`) response header list.
    #[inline] pub(crate) fn validate_outbound_response<'a>(iter: impl Iterator<Item = (&'a [u8], &'a [u8])>, informational: bool) -> Result<usize, H2Error> {
        let (mut in_pseudo, mut has_status, mut total) = (true, false, 0usize);
        for (n, v) in iter {
            total = total.saturating_add(entry_size(n.len(), v.len()));
            if n.first() == Some(&b':') {
                ensure!(in_pseudo && n == b":status" && !has_status, H2Error::InvalidPseudoHeader);
                validate_value(v)?;
                let code = parse_status(v).ok_or(H2Error::InvalidPseudoHeader)?;
                ensure!(if informational { code < 200 } else { code >= 200 }, H2Error::InvalidPseudoHeader);
                has_status = true;
            } else {
                in_pseudo = false;
                validate_regular_header(n, v, false)?;
            }
        }
        ensure!(has_status, H2Error::InvalidPseudoHeader);
        Ok(total)
    }

    /// Validates an outbound HTTP/2 trailing header list (forbids pseudo-headers and `host`/`content-length`/`te`).
    #[inline] pub(crate) fn validate_outbound_trailers<'a>(iter: impl Iterator<Item = (&'a [u8], &'a [u8])>) -> Result<usize, H2Error> {
        let mut total = 0usize;
        for (n, v) in iter {
            ensure!(n.first() != Some(&b':'), H2Error::InvalidPseudoHeader);
            validate_regular_header(n, v, true)?;
            total = total.saturating_add(entry_size(n.len(), v.len()));
        }
        Ok(total)
    }

    /// Transactionally encodes an HPACK header block into `HEADERS` + `CONTINUATION` frames within `max_frame_size`.
    #[inline] pub(crate) fn write_header_frames(stream_id: u32, end_stream: bool, block: &[u8], max_frame_size: u32, out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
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
}
