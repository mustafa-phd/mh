//! Transactional zero-copy outbound HTTP/2 header validation and `HEADERS`/`CONTINUATION` framing.

use crate::{
    error::H2Error,
    frame::{encode_frame, Frame, StreamPriority},
    hpack::{HpackEncoder, IndexingMode},
    validate::map_err,
};
use alloc::vec::Vec;
use marbhttp_header_secure::{
    binary_http::{write_atomic, OutboundHeaderValidator, OutboundMode, RequestMethod},
    ByteSink, HeaderMap, SecureConfig, SecureError,
};

const PRIO_HAS_URGENCY: u8 = 1 << 3;
const PRIO_INCREMENTAL: u8 = 1 << 4;
const PRIO_HAS_INCREMENTAL: u8 = 1 << 5;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct OutboundPriority(u8);

impl OutboundPriority {
    pub(crate) const EMPTY: Self = Self(0);

    #[inline(always)]
    pub(crate) const fn is_empty(self) -> bool {
        self.0 == 0
    }

    #[inline(always)]
    pub(crate) const fn apply(self, base: StreamPriority) -> StreamPriority {
        let urgency = if (self.0 & PRIO_HAS_URGENCY) != 0 { self.0 & 0x07 } else { base.urgency };
        let incremental = if (self.0 & PRIO_HAS_INCREMENTAL) != 0 { (self.0 & PRIO_INCREMENTAL) != 0 } else { base.incremental };
        StreamPriority::new(urgency, incremental)
    }

    #[cold]
    #[inline(never)]
    pub(crate) fn merge_field(&mut self, value: &[u8]) {
        let mut lo = StreamPriority::new(0, false);
        if lo.merge(value).is_none() {
            return;
        }
        let mut hi = StreamPriority::new(7, true);
        let _ = hi.merge(value);
        if lo.urgency == hi.urgency {
            self.0 = (self.0 & !0x07) | (lo.urgency & 0x07) | PRIO_HAS_URGENCY;
        }
        if lo.incremental == hi.incremental {
            self.0 = (self.0 & !PRIO_INCREMENTAL) | if lo.incremental { PRIO_INCREMENTAL } else { 0 } | PRIO_HAS_INCREMENTAL;
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) struct OutboundEncoder {
    pub(crate) hpack: HpackEncoder,
    pub(crate) buf: Vec<u8>,
    pub(crate) wmeta: [(u16, u16, u8); crate::hpack::ENC_SEC_HDR_MAX],
}
#[derive(Clone, Copy)]
pub(crate) enum OutboundHeaders<'a> {
    Pairs(&'a [(&'a [u8], &'a [u8])]),
    Modes(&'a [(&'a [u8], &'a [u8], IndexingMode)]),
    Head { prefix: &'a [(&'a [u8], &'a [u8])], headers: &'a HeaderMap, skip_host: bool, skip_protocol: bool },
}
#[derive(Clone, Copy)]
pub(crate) enum H2OutboundKind {
    Request { allow_connect_proto: bool },
    PushPromise,
    Response { informational: bool, is_connect: bool },
    Trailers,
}

impl H2OutboundKind {
    #[inline(always)]
    pub(crate) const fn tag(self) -> u8 {
        match self {
            Self::Request { allow_connect_proto: false } => 1,
            Self::Request { allow_connect_proto: true } => 2,
            Self::Response { informational: false, is_connect: false } => 3,
            Self::Response { informational: false, is_connect: true } => 4,
            Self::Response { informational: true, is_connect: false } => 5,
            Self::Response { informational: true, is_connect: true } => 6,
            Self::Trailers => 7,
            Self::PushPromise => 8,
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct H2OutboundMeta {
    pub(crate) method: RequestMethod,
    pub(crate) status: u16,
    pub(crate) content_length: Option<u64>,
    pub(crate) is_ext_connect: bool,
    pub(crate) priority: OutboundPriority,
    pub(crate) total_list_size: u32,
}

impl H2OutboundMeta {
    pub(crate) const EMPTY: Self = Self { method: RequestMethod::Other, status: 0, content_length: None, is_ext_connect: false, priority: OutboundPriority::EMPTY, total_list_size: 0 };
}

pub(crate) struct H2OutboundValidator<'a, 'c> {
    inner: OutboundHeaderValidator<'a>,
    kind: H2OutboundKind,
    cfg: &'c SecureConfig,
    max_list: Option<u32>,
    priority: OutboundPriority,
}

impl<'a, 'c> H2OutboundValidator<'a, 'c> {
    #[inline]
    pub(crate) fn new(kind: H2OutboundKind, max_list: Option<u32>, cfg: &'c SecureConfig) -> Self {
        let (mode, allow_ext) = match kind {
            H2OutboundKind::Request { allow_connect_proto } => (OutboundMode::Request, Some(allow_connect_proto)),
            H2OutboundKind::PushPromise => (OutboundMode::Request, Some(false)),
            H2OutboundKind::Response { .. } => (OutboundMode::Response, None),
            H2OutboundKind::Trailers => (OutboundMode::Trailers, None),
        };
        let inner = match allow_ext {
            Some(allow) => OutboundHeaderValidator::new(mode).with_allow_extended_connect(allow),
            None => OutboundHeaderValidator::new(mode),
        };
        Self { inner, kind, cfg, max_list, priority: OutboundPriority::EMPTY }
    }
    #[inline]
    pub(crate) fn push(&mut self, name: &[u8], value: &'a [u8]) -> Result<(), H2Error> {
        if name.first() == Some(&b':') {
            match self.kind {
                H2OutboundKind::Request { allow_connect_proto: false } if name == b":protocol" => return Err(H2Error::ProtocolError),
                H2OutboundKind::PushPromise if name == b":method" => ensure!(value == b"GET" || value == b"HEAD", H2Error::ProtocolError),
                _ => {}
            }
            return self.inner.push(name, value, self.cfg).map_err(map_err);
        }
        self.inner.push_regular(name, value, false, false, self.cfg).map_err(map_err)?;
        if name == b"priority" && !matches!(self.kind, H2OutboundKind::Trailers | H2OutboundKind::Response { informational: true, .. }) {
            self.priority.merge_field(value);
        }
        Ok(())
    }
    #[inline]
    pub(crate) fn finish(&self) -> Result<H2OutboundMeta, H2Error> {
        let s = self.inner.finish(self.cfg).map_err(map_err)?;
        ensure!(self.max_list.is_none_or(|lim| s.total_list_size <= lim as usize), H2Error::HeaderListTooLarge);
        let total_list_size = s.total_list_size.min(u32::MAX as usize) as u32;
        match self.kind {
            H2OutboundKind::Request { .. } => {
                Ok(H2OutboundMeta { method: s.method.unwrap_or(RequestMethod::Other), status: 0, content_length: s.content_length, is_ext_connect: s.is_extended_connect, priority: self.priority, total_list_size })
            }
            H2OutboundKind::PushPromise => {
                ensure!(s.content_length.is_none(), H2Error::ProtocolError);
                Ok(H2OutboundMeta { method: s.method.unwrap_or(RequestMethod::Other), status: 0, content_length: None, is_ext_connect: false, priority: self.priority, total_list_size })
            }
            H2OutboundKind::Response { informational, is_connect } => {
                let status = s.status.unwrap_or(0);
                ensure!(if informational { status < 200 } else { status >= 200 }, H2Error::InvalidPseudoHeader);
                ensure!(!(is_connect && status < 300 && s.content_length.is_some()), H2Error::HeaderSecurity(SecureError::UnexpectedBody));
                Ok(H2OutboundMeta { method: RequestMethod::Other, status, content_length: s.content_length, is_ext_connect: false, priority: self.priority, total_list_size })
            }
            H2OutboundKind::Trailers => Ok(H2OutboundMeta { method: RequestMethod::Other, status: 0, content_length: None, is_ext_connect: false, priority: OutboundPriority::EMPTY, total_list_size }),
        }
    }
}

#[inline]
fn write_continuation_chunks(stream_id: u32, mut rem: &[u8], max_f: usize, out: &mut dyn ByteSink) -> Result<(), H2Error> {
    while !rem.is_empty() {
        let (chunk, next) = rem.split_at(rem.len().min(max_f));
        encode_frame(&Frame::Continuation { stream_id, end_headers: next.is_empty(), header_block: chunk }, out)?;
        rem = next;
    }
    Ok(())
}

#[inline]
pub(crate) fn write_header_frames(stream_id: u32, end_stream: bool, block: &[u8], max_frame_size: u32, pad_len: u8, out: &mut dyn ByteSink) -> Result<usize, H2Error> {
    let max_f = max_frame_size as usize;
    let pad_overhead = if pad_len > 0 { 1 + pad_len as usize } else { 0 };
    let first_max = max_f.saturating_sub(pad_overhead);
    write_atomic(out, |out| {
        let (first, rem) = block.split_at(block.len().min(first_max));
        encode_frame(&Frame::Headers { stream_id, end_stream, end_headers: rem.is_empty(), priority: None, header_block: first, pad_len }, out)?;
        write_continuation_chunks(stream_id, rem, max_f, out)
    })
}

#[inline]
pub(crate) fn write_push_promise_frames(stream_id: u32, promised_stream_id: u32, block: &[u8], max_frame_size: u32, pad_len: u8, out: &mut dyn ByteSink) -> Result<usize, H2Error> {
    let max_f = max_frame_size as usize;
    let pad_overhead = if pad_len > 0 { 1 + pad_len as usize } else { 0 };
    let first_max = max_f.saturating_sub(4 + pad_overhead);
    write_atomic(out, |out| {
        let (first, rem) = block.split_at(block.len().min(first_max));
        encode_frame(&Frame::PushPromise { stream_id, end_headers: rem.is_empty(), promised_stream_id, header_block: first, pad_len }, out)?;
        write_continuation_chunks(stream_id, rem, max_f, out)
    })
}
