//! Transactional zero-copy outbound HTTP/2 header validation and `HEADERS`/`CONTINUATION` framing.

use crate::{
    error::H2Error,
    frame::{encode_frame, Frame},
    hpack::{HpackEncoder, IndexingMode},
    validate::map_err,
};
use alloc::vec::Vec;
use marbhttp_header_secure::{
    binary_http::{write_atomic, OutboundHeaderValidator, OutboundMode, RequestMethod},
    ByteSink, HeaderMap, SecureConfig, SecureError,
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
    Head { prefix: &'a [(&'a [u8], &'a [u8])], headers: &'a HeaderMap, skip_host: bool },
}
#[derive(Clone, Copy)]
pub(crate) enum H2OutboundKind {
    Request { allow_connect_proto: bool },
    Response { informational: bool, is_connect: bool },
    Trailers,
}
#[derive(Clone, Copy)]
pub(crate) struct H2OutboundMeta {
    pub(crate) method: RequestMethod,
    pub(crate) status: u16,
    pub(crate) content_length: Option<u64>,
    pub(crate) is_ext_connect: bool,
}

#[inline(always)]
pub(crate) fn with_lowered_name<R>(name: &[u8], f: impl FnOnce(&[u8]) -> R) -> R {
    if !name.iter().any(u8::is_ascii_uppercase) {
        return f(name);
    }
    if name.len() <= 256 {
        let mut buf = [0u8; 256];
        for (d, &b) in buf.iter_mut().zip(name) {
            *d = b.to_ascii_lowercase();
        }
        return f(&buf[..name.len()]);
    }
    let lower: Vec<u8> = name.iter().map(u8::to_ascii_lowercase).collect();
    f(&lower)
}

pub(crate) struct H2OutboundValidator<'a> {
    inner: OutboundHeaderValidator<'a>,
    kind: H2OutboundKind,
    cfg: SecureConfig,
    max_list: Option<u32>,
    flags: u8,
}
const OVF_SEEN_REG: u8 = 1 << 0;
const OVF_AUTH_OR_HOST: u8 = 1 << 1;
const OVF_SCHEME_HTTP: u8 = 1 << 2;
const OVF_RESP_LT_300: u8 = 1 << 3;
const OVF_HAS_PROTO: u8 = 1 << 4;

impl<'a> H2OutboundValidator<'a> {
    #[inline]
    pub(crate) fn new(kind: H2OutboundKind, max_list: Option<u32>, cfg: &SecureConfig) -> Self {
        let mut eff_cfg = *cfg;
        let mode = match kind {
            H2OutboundKind::Request { allow_connect_proto } => {
                eff_cfg.allow_extended_connect = allow_connect_proto;
                OutboundMode::Request
            }
            H2OutboundKind::Response { .. } => OutboundMode::Response,
            H2OutboundKind::Trailers => OutboundMode::Trailers,
        };
        Self { inner: OutboundHeaderValidator::new(mode), kind, cfg: eff_cfg, max_list, flags: 0 }
    }
    #[inline(always)]
    pub(crate) fn push(&mut self, name: &[u8], value: &'a [u8]) -> Result<(), H2Error> {
        if name.first() == Some(&b':') {
            if let H2OutboundKind::Request { allow_connect_proto } = self.kind {
                if (self.flags & OVF_SEEN_REG) == 0 && name == b":protocol" {
                    ensure!(allow_connect_proto, H2Error::ProtocolError);
                    self.flags |= OVF_HAS_PROTO;
                } else if name == b":authority" {
                    self.flags |= OVF_AUTH_OR_HOST;
                } else if name == b":scheme" && (value.eq_ignore_ascii_case(b"http") || value.eq_ignore_ascii_case(b"https")) {
                    self.flags |= OVF_SCHEME_HTTP;
                }
            }
            self.inner.push(name, value, &self.cfg).map_err(map_err)?;
            if let H2OutboundKind::Response { informational, .. } = self.kind {
                let first = value.first().copied().unwrap_or(0);
                ensure!(informational == (first == b'1'), H2Error::InvalidPseudoHeader);
                if first < b'3' {
                    self.flags |= OVF_RESP_LT_300;
                }
            }
            return Ok(());
        }
        self.flags |= OVF_SEEN_REG | if name == b"host" { OVF_AUTH_OR_HOST } else { 0 };
        self.inner.push_regular(name, value, false, false, &self.cfg).map_err(map_err)?;
        ensure!(!(matches!(self.kind, H2OutboundKind::Response { is_connect: true, .. }) && (self.flags & OVF_RESP_LT_300) != 0 && name == b"content-length"), H2Error::HeaderSecurity(SecureError::UnexpectedBody));
        Ok(())
    }
    #[inline]
    pub(crate) fn finish(&self) -> Result<H2OutboundMeta, H2Error> {
        let s = self.inner.finish(&self.cfg).map_err(map_err)?;
        ensure!(self.max_list.is_none_or(|lim| s.total_list_size <= lim as usize), H2Error::HeaderListTooLarge);
        match self.kind {
            H2OutboundKind::Request { .. } => {
                let method = s.method.unwrap_or(RequestMethod::Other);
                ensure!(
                    !(method != RequestMethod::Connect && self.cfg.require_authority_or_host && (self.flags & OVF_AUTH_OR_HOST) == 0 && (self.flags & OVF_SCHEME_HTTP) != 0),
                    H2Error::HeaderSecurity(SecureError::MissingHost)
                );
                Ok(H2OutboundMeta { method, status: 0, content_length: s.content_length, is_ext_connect: method == RequestMethod::Connect && (self.flags & OVF_HAS_PROTO) != 0 })
            }
            H2OutboundKind::Response { informational, is_connect } => {
                let status = s.status.unwrap_or(0);
                ensure!(if informational { status < 200 } else { status >= 200 }, H2Error::InvalidPseudoHeader);
                ensure!(!(is_connect && status < 300 && s.content_length.is_some()), H2Error::HeaderSecurity(SecureError::UnexpectedBody));
                Ok(H2OutboundMeta { method: RequestMethod::Other, status, content_length: s.content_length, is_ext_connect: false })
            }
            H2OutboundKind::Trailers => Ok(H2OutboundMeta { method: RequestMethod::Other, status: 0, content_length: None, is_ext_connect: false }),
        }
    }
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
