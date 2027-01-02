//! Transactional zero-copy outbound HTTP/2 header validation and `HEADERS`/`CONTINUATION` framing.

use crate::{
    error::H2Error,
    frame::{encode_frame_inner, Frame, StreamPriority},
    hpack::{HpackEncoder, IndexingMode, CACHE_SLOTS},
    validate::map_err,
};
use alloc::{boxed::Box, vec::Vec};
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

#[derive(Clone, Copy, Debug)]
pub(crate) struct ValidatedSlotMeta {
    pub(crate) sig: u64,
    pub(crate) kind_tag: u8,
    pub(crate) varied_tail_safe: bool,
    pub(crate) total_list_size: u32,
    pub(crate) prefix_list_size: u32,
    pub(crate) meta: H2OutboundMeta,
}
impl ValidatedSlotMeta {
    pub(crate) const EMPTY: Self = Self {
        sig: 0,
        kind_tag: 0,
        varied_tail_safe: false,
        total_list_size: 0,
        prefix_list_size: 0,
        meta: H2OutboundMeta { method: RequestMethod::Other, status: 0, content_length: None, is_ext_connect: false, is_wt_session: false, priority: OutboundPriority::EMPTY },
    };
}
#[inline(always)]
pub(crate) fn is_varied_tail_safe_name(name: &[u8]) -> bool {
    if name.is_empty() || name[0] == b':' {
        return false;
    }
    !matches!(
        (name.len(), name[0]),
        (2, b't') if name == b"te"
    ) && !matches!(
        (name.len(), name[0]),
        (4, b'h') if name == b"host"
    ) && !matches!(
        (name.len(), name[0]),
        (6, b'c') if name == b"cookie"
    ) && !matches!(
        (name.len(), name[0]),
        (7, b'u') if name == b"upgrade"
    ) && !matches!(
        (name.len(), name[0]),
        (8, b'p') if name == b"priority"
    ) && !matches!(
        (name.len(), name[0]),
        (10, b'c') if name == b"connection"
    ) && !matches!(
        (name.len(), name[0]),
        (10, b'k') if name == b"keep-alive"
    ) && !matches!(
        (name.len(), name[0]),
        (14, b'c') if name == b"content-length"
    ) && !matches!(
        (name.len(), name[0]),
        (16, b'c') if name == b"capsule-protocol"
    ) && !matches!(
        (name.len(), name[0]),
        (16, b'p') if name == b"proxy-connection"
    ) && !matches!(
        (name.len(), name[0]),
        (17, b't') if name == b"transfer-encoding"
    )
}
#[derive(Clone, Debug)]
pub(crate) struct OutboundEncoder {
    pub(crate) hpack: HpackEncoder,
    pub(crate) buf: Vec<u8>,
    pub(crate) slot_meta: Option<Box<[ValidatedSlotMeta; CACHE_SLOTS]>>,
}
impl OutboundEncoder {
    #[inline(always)]
    pub(crate) fn get_slot_meta(&self, slot: usize, sig: u64, kind_tag: u8) -> Option<ValidatedSlotMeta> {
        let sm = self.slot_meta.as_deref()?[slot & (CACHE_SLOTS - 1)];
        (sm.kind_tag == kind_tag && sm.sig == sig).then_some(sm)
    }
    #[cold]
    #[inline(never)]
    pub(crate) fn set_slot_meta(&mut self, slot: usize, meta: ValidatedSlotMeta) {
        let tbl = crate::get_or_alloc_boxed(&mut self.slot_meta, || [ValidatedSlotMeta::EMPTY; CACHE_SLOTS]);
        tbl[slot & (CACHE_SLOTS - 1)] = meta;
    }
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
            Self::PushPromise => 3,
            Self::Response { informational: true, is_connect: false } => 4,
            Self::Response { informational: true, is_connect: true } => 5,
            Self::Response { informational: false, is_connect: false } => 6,
            Self::Response { informational: false, is_connect: true } => 7,
            Self::Trailers => 8,
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct H2OutboundMeta {
    pub(crate) method: RequestMethod,
    pub(crate) status: u16,
    pub(crate) content_length: Option<u64>,
    pub(crate) is_ext_connect: bool,
    pub(crate) is_wt_session: bool,
    pub(crate) priority: OutboundPriority,
}
pub(crate) struct H2OutboundValidator<'a, 'c> {
    inner: OutboundHeaderValidator<'a>,
    kind: H2OutboundKind,
    cfg: &'c SecureConfig,
    max_list: Option<u32>,
    is_wt_session: bool,
    priority: OutboundPriority,
}

impl<'a, 'c> H2OutboundValidator<'a, 'c> {
    #[inline]
    pub(crate) fn new(kind: H2OutboundKind, max_list: Option<u32>, cfg: &'c SecureConfig) -> Self {
        let inner = match kind {
            H2OutboundKind::Request { allow_connect_proto } => OutboundHeaderValidator::new(OutboundMode::Request).with_allow_extended_connect(allow_connect_proto),
            H2OutboundKind::PushPromise => OutboundHeaderValidator::new(OutboundMode::Request).with_allow_extended_connect(false),
            H2OutboundKind::Response { .. } => OutboundHeaderValidator::new(OutboundMode::Response),
            H2OutboundKind::Trailers => OutboundHeaderValidator::new(OutboundMode::Trailers),
        };
        Self { inner, kind, cfg, max_list, is_wt_session: false, priority: OutboundPriority::EMPTY }
    }
    #[inline]
    pub(crate) fn push(&mut self, name: &[u8], value: &'a [u8]) -> Result<(), H2Error> {
        if name.first() == Some(&b':') {
            match self.kind {
                H2OutboundKind::Request { allow_connect_proto: false } if name == b":protocol" => return Err(H2Error::ProtocolError),
                H2OutboundKind::Request { allow_connect_proto: true } if name == b":protocol" => self.is_wt_session = value.eq_ignore_ascii_case(crate::webtransport::PROTOCOL_WEBTRANSPORT),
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
    #[inline(always)]
    pub(crate) const fn total_list_size(&self) -> usize {
        self.inner.total_list_size()
    }
    #[inline]
    pub(crate) fn finish(&self) -> Result<H2OutboundMeta, H2Error> {
        let s = self.inner.finish(self.cfg).map_err(map_err)?;
        ensure!(self.max_list.is_none_or(|lim| s.total_list_size <= lim as usize), H2Error::HeaderListTooLarge);
        let mut meta = H2OutboundMeta { method: RequestMethod::Other, status: 0, content_length: None, is_ext_connect: false, is_wt_session: false, priority: self.priority };
        match self.kind {
            H2OutboundKind::Request { .. } => {
                (meta.method, meta.content_length, meta.is_ext_connect, meta.is_wt_session) =
                    (s.method.unwrap_or(RequestMethod::Other), s.content_length, s.is_extended_connect, s.is_extended_connect && self.is_wt_session);
            }
            H2OutboundKind::PushPromise => {
                ensure!(s.content_length.is_none(), H2Error::ProtocolError);
                meta.method = s.method.unwrap_or(RequestMethod::Other);
            }
            H2OutboundKind::Response { informational, is_connect } => {
                let status = s.status.unwrap_or(0);
                ensure!(if informational { status < 200 } else { status >= 200 }, H2Error::InvalidPseudoHeader);
                ensure!(!(is_connect && status < 300 && s.content_length.is_some()), H2Error::HeaderSecurity(SecureError::UnexpectedBody));
                (meta.status, meta.content_length) = (status, s.content_length);
            }
            H2OutboundKind::Trailers => meta.priority = OutboundPriority::EMPTY,
        }
        Ok(meta)
    }
}
#[inline]
pub(crate) fn write_header_block_frames(
    stream_id: u32, block: &[u8], max_frame_size: u32, pad_len: u8, fixed_prefix: usize, out: &mut dyn ByteSink, first_frame: impl FnOnce(&[u8], bool) -> Frame<'_>,
) -> Result<usize, H2Error> {
    let max_f = max_frame_size as usize;
    ensure!(max_f > 0, H2Error::FrameSizeError);
    let first_max = max_f.saturating_sub(fixed_prefix + if pad_len > 0 { 1 + pad_len as usize } else { 0 });
    write_atomic(out, |out| {
        let (first, mut rem) = block.split_at(block.len().min(first_max));
        encode_frame_inner(&first_frame(first, rem.is_empty()), out)?;
        while !rem.is_empty() {
            let (chunk, next) = rem.split_at(rem.len().min(max_f));
            encode_frame_inner(&Frame::Continuation { stream_id, end_headers: next.is_empty(), header_block: chunk }, out)?;
            rem = next;
        }
        Ok(())
    })
}
#[inline]
pub(crate) fn write_header_frames(stream_id: u32, end_stream: bool, block: &[u8], max_frame_size: u32, pad_len: u8, out: &mut dyn ByteSink) -> Result<usize, H2Error> {
    write_header_block_frames(stream_id, block, max_frame_size, pad_len, 0, out, |header_block, end_headers| Frame::Headers { stream_id, end_stream, end_headers, priority: None, header_block, pad_len })
}
