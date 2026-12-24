//! Transactional outbound HTTP/2 header validation and `HEADERS`/`CONTINUATION` framing.

use alloc::vec::Vec;
use marbhttp_header_secure::binary_http::{validate_request, validate_response, validate_trailers, write_atomic, BinaryHttpError, FieldBlock, RequestMethod};
use marbhttp_header_secure::{ByteSink, SecureConfig, SecureError};

use crate::error::H2Error;
use crate::frame::{encode_frame, Frame};
use crate::hpack::{HpackEncoder, IndexingMode, HPACK_ENTRY_OVERHEAD};
use crate::validate::map_err;

compact_items! {
    #[derive(Clone, Debug)] pub(crate) struct OutboundEncoder { pub(crate) hpack: HpackEncoder, pub(crate) buf: Vec<u8> }
    #[derive(Clone, Copy)] pub(crate) enum OutboundHeaders<'a> { Pairs(&'a [(&'a [u8], &'a [u8])]), Modes(&'a [(&'a [u8], &'a [u8], IndexingMode)]) }
    #[inline(always)] const fn entry_size(n: usize, v: usize) -> usize { n.saturating_add(v).saturating_add(HPACK_ENTRY_OVERHEAD) }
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
    #[inline] fn outbound_cfg(cfg: &SecureConfig, allow_connect_proto: bool) -> SecureConfig {
        let mut c = *cfg;
        c.allow_any_method = true;
        c.require_authority_or_host = false;
        c.allow_extended_connect = allow_connect_proto;
        c.max_headers = usize::MAX;
        c.max_name = usize::MAX;
        c.max_value = usize::MAX;
        c
    }
    #[inline] fn collect_block<'a>(iter: impl Iterator<Item = (&'a [u8], &'a [u8])>, mut check: impl FnMut(&[u8]) -> Result<(), H2Error>) -> Result<(FieldBlock, usize), H2Error> {
        let (mut block, mut total) = (FieldBlock::new(), 0usize);
        for (n, v) in iter {
            check(n)?;
            total = total.saturating_add(entry_size(n.len(), v.len()));
            block.push(n, v);
        }
        Ok((block, total))
    }
    #[inline] pub(crate) fn validate_outbound_request<'a>(iter: impl Iterator<Item = (&'a [u8], &'a [u8])>, allow_connect_proto: bool, cfg: &SecureConfig) -> Result<(RequestMethod, usize), H2Error> {
        let (block, total) = collect_block(iter, |n| { ensure!(allow_connect_proto || n != b":protocol", H2Error::ProtocolError); Ok(()) })?;
        let head = validate_request::<false, true>(block.headers(), block.buffer(), (0, 0), &outbound_cfg(cfg, allow_connect_proto))
            .map_err(|e| if matches!(e, BinaryHttpError::HeaderSecurity(SecureError::MalformedMethod)) { H2Error::InvalidPseudoHeader } else { map_err(e) })?;
        Ok((RequestMethod::from_bytes(head.method.as_slice(block.buffer())), total))
    }
    #[inline] pub(crate) fn validate_outbound_response<'a>(iter: impl Iterator<Item = (&'a [u8], &'a [u8])>, informational: bool, cfg: &SecureConfig) -> Result<usize, H2Error> {
        let (block, total) = collect_block(iter, |_| Ok(()))?;
        let head = validate_response::<false>(block.headers(), block.buffer(), (0, 0), &outbound_cfg(cfg, false)).map_err(map_err)?;
        ensure!(if informational { head.status < 200 } else { head.status >= 200 }, H2Error::InvalidPseudoHeader);
        Ok(total)
    }
    #[inline] pub(crate) fn validate_outbound_trailers<'a>(iter: impl Iterator<Item = (&'a [u8], &'a [u8])>, cfg: &SecureConfig) -> Result<usize, H2Error> {
        let (block, total) = collect_block(iter, |n| { ensure!(!is_forbidden_trailer_name(n), H2Error::ForbiddenHeader); Ok(()) })?;
        validate_trailers::<false>(block.headers(), block.buffer(), (0, 0), &outbound_cfg(cfg, false)).map_err(map_err)?;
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
