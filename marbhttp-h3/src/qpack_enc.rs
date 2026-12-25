//! Transactional RFC 9204 QPACK encoder with RAII rollback, sensitive-header enforcement, and zero-copy staging.

compact_items! {
    use alloc::{boxed::Box, collections::{btree_map::Entry, BTreeMap, VecDeque}, vec::Vec};
    use marbhttp_header_secure::{binary_http::{encode_string_prefixed, fast_hash_pair, is_sensitive_header, IntMap}, huffman as shared_huff, ByteSink, SliceSink};
    use crate::{error::H3Error, qpack::{drain_decoder_stream, encode_encoder_instruction, encode_encoder_instruction_into, encode_prefixed_int, encode_prefixed_int_into, encode_required_insert_count, static_lookup, IndexingMode, QpackDecoderInstruction, QpackDynamicTable, QpackEncoderInstruction, QPACK_ENTRY_OVERHEAD, QPACK_STATIC_TABLE}};
    const DEFAULT_MAX_TRACKED_SECTIONS: usize = 256; const MAX_TRACKED_SECTIONS_PER_STREAM: usize = 4; const INLINE_SECTION_REFS: usize = 8; const WARM_MAX_HEADERS: usize = 64;
    const LIT_CACHE_SLOTS: usize = 16; const LIT_CACHE_NAME_MAX: usize = 20; const LIT_CACHE_VAL_MAX: usize = 40; const LIT_CACHE_WIRE_MAX: usize = 64;
    const LIT_SAFE_REG_BIT: u32 = 1u32 << 31; const LIT_SAFE_TRL_BIT: u32 = 1u32 << 30;
    const ENC_SEC_SLOTS: usize = 2; const ENC_SEC_HDR_MAX: usize = 12; const ENC_SEC_WIRE_MAX: usize = 256; const SEC_KV_USABLE: usize = 512; const SEC_KV_BYTES: usize = SEC_KV_USABLE + 128; const STAGE_BUF_LEN: usize = 512; const STAGE_FLUSH_LIM: usize = 448;
    const STATIC_SENSITIVE_MASK: u128 = { let (mut m, mut i) = (0u128, 0usize); while i < QPACK_STATIC_TABLE.len() { if is_sensitive_header(QPACK_STATIC_TABLE[i].0) { m |= 1u128 << i; } i += 1; } m };
    #[inline(always)] fn effective_indexing_mode(name: &[u8], req: IndexingMode) -> IndexingMode { if is_sensitive_header(name) { IndexingMode::NeverIndexed } else { req } }
    #[inline(always)] const fn mode_key(mode: IndexingMode, use_huff: bool) -> u8 { (match mode { IndexingMode::Indexed => 0, IndexingMode::WithoutIndexing => 1, IndexingMode::NeverIndexed => 2 }) | (if use_huff { 4 } else { 0 }) }
    #[inline(always)] fn emit_indexed_6bit<S: ByteSink + ?Sized>(val: u64, prefix: u8, out: &mut S) -> Result<(), H3Error> { if val < 63 { out.try_push(prefix | (val as u8))?; Ok(()) } else { encode_prefixed_int_into(val, 6, prefix, out) } }
    #[inline(always)] fn emit_ric_and_zero_delta<S: ByteSink + ?Sized>(ric: u64, max_cap: usize, out: &mut S) -> Result<(), H3Error> { let enc_ric = encode_required_insert_count(ric, max_cap); if enc_ric < 255 { out.try_push(enc_ric as u8)?; } else { encode_prefixed_int_into(enc_ric, 8, 0x00, out)?; } out.try_push(0x00)?; Ok(()) }
    #[derive(Clone, Debug)] struct SectionRef { ric: u64, inline_refs: [u64; INLINE_SECTION_REFS], inline_len: u8, extra_refs: Vec<u64> }
    #[derive(Clone, Debug, Default)] struct StreamRefState { first: Option<SectionRef>, more: VecDeque<SectionRef>, max_ric: u64 }
    struct PendingSectionRefs { stream_id: u64, ric: u64, sec: SectionRef }
    type WarmCacheInfo = (u64, u64, [u8; 40], usize, [u8; ENC_SEC_HDR_MAX], u8); type WarmEncRes = Result<(usize, Option<PendingSectionRefs>, Option<WarmCacheInfo>), H3Error>; type FramedBuf<'b> = (&'b mut Vec<u8>, Option<(u64, usize)>); type PrePlan<'p> = (&'p mut [u64], usize, u64, u64);
    impl SectionRef {
        #[inline(always)] fn new(ric: u64) -> Self { Self { ric, inline_refs: [0; INLINE_SECTION_REFS], inline_len: 0, extra_refs: Vec::new() } }
        #[inline(always)] fn push(&mut self, abs: u64) { let l = self.inline_len as usize; if l < INLINE_SECTION_REFS { self.inline_refs[l] = abs; self.inline_len = (l + 1) as u8; } else { self.extra_refs.push(abs); } }
        #[inline(always)] fn add_all_refs(&self, d: &mut QpackDynamicTable) { for &a in &self.inline_refs[..self.inline_len as usize] { d.add_ref(a); } for &a in &self.extra_refs { d.add_ref(a); } }
        #[inline(always)] fn release_all(self, d: &mut QpackDynamicTable) { for &a in &self.inline_refs[..self.inline_len as usize] { d.release_ref(a); } for a in self.extra_refs { d.release_ref(a); } }
    }
    impl StreamRefState {
        #[inline(always)] fn len(&self) -> usize { usize::from(self.first.is_some()) + self.more.len() } #[inline(always)] fn is_empty(&self) -> bool { self.first.is_none() }
        #[inline(always)] fn push_back(&mut self, sec: SectionRef) { if self.first.is_none() { self.first = Some(sec); } else { self.more.push_back(sec); } }
        #[inline(always)] fn pop_front(&mut self) -> Option<SectionRef> { let sec = self.first.take()?; if !self.more.is_empty() { self.first = self.more.pop_front(); } Some(sec) }
        #[inline(always)] fn recompute_max_ric(&self) -> u64 { self.more.iter().fold(self.first.as_ref().map_or(0, |s| s.ric), |m, s| m.max(s.ric)) }
    }
    #[derive(Clone, Copy, Debug)] pub(crate) struct OutboundMeta { pub(crate) valid: bool, pub(crate) is_trailers: bool, pub(crate) is_client_req: bool, pub(crate) has_auth_or_host: bool, pub(crate) has_cl: bool, pub(crate) method_code: u8, pub(crate) status: u16, pub(crate) max_name: u16, pub(crate) max_val: u16, pub(crate) path_len: u16, pub(crate) cl: u64, pub(crate) total_size: u64 }
    impl OutboundMeta { pub(crate) const NONE: Self = Self { valid: false, is_trailers: false, is_client_req: false, has_auth_or_host: false, has_cl: false, method_code: 0, status: 0, max_name: 0, max_val: 0, path_len: 0, cl: 0, total_size: 0 }; }
    pub(crate) trait OutboundValidator<'a> { type Output; fn check_cached(&self, meta: OutboundMeta) -> Result<Option<Self::Output>, H3Error>; fn step(&mut self, name: &'a [u8], val: &'a [u8], safe_reg: bool, safe_trl: bool) -> Result<u8, H3Error>; fn finish(&self) -> Result<Option<(OutboundMeta, Self::Output)>, H3Error>; }
    #[repr(C, align(64))] #[derive(Clone, Debug)] struct LitSlot { meta: u32, name: [u8; LIT_CACHE_NAME_MAX], val: [u8; LIT_CACHE_VAL_MAX], wire: [u8; LIT_CACHE_WIRE_MAX] }
    #[repr(C)] #[derive(Clone, Debug)] struct SecKv { meta: [(u16, u8, u8); ENC_SEC_HDR_MAX], bytes: [u8; SEC_KV_BYTES] }
    #[repr(C, align(64))] #[derive(Clone, Debug)] struct EncSecSlot { sig: u64, wire_len: u16, hdr_len: u8, use_huff: bool, valid: bool, out_meta: OutboundMeta, kv: SecKv, wire: [u8; ENC_SEC_WIRE_MAX] }
    #[repr(C, align(64))] #[derive(Clone, Debug)] struct DynSecSlot { ric: u64, drain_ok: bool, valid: bool, hdr_len: u8, wire_len: u8, refs_len: u8, ref_rels: [u8; ENC_SEC_HDR_MAX], wire: [u8; 42], out_meta: OutboundMeta, kv: SecKv }
    #[derive(Clone, Debug)] struct EncodeLitCache { sec_order: [u8; ENC_SEC_SLOTS], last_miss_sig: u64, lit_admit: [u32; LIT_CACHE_SLOTS], sections: [EncSecSlot; ENC_SEC_SLOTS], slots: [LitSlot; LIT_CACHE_SLOTS], stage: [u8; STAGE_BUF_LEN] }
    impl SecKv { const EMPTY: Self = Self { meta: [(0, 0, 0); ENC_SEC_HDR_MAX], bytes: [0; SEC_KV_BYTES] }; }
    impl EncodeLitCache { const EMPTY_SLOT: LitSlot = LitSlot { meta: 0x0000_f000, name: [0; LIT_CACHE_NAME_MAX], val: [0; LIT_CACHE_VAL_MAX], wire: [0; LIT_CACHE_WIRE_MAX] }; const EMPTY_SEC: EncSecSlot = EncSecSlot { sig: 0, wire_len: 0, hdr_len: 0, use_huff: false, valid: false, out_meta: OutboundMeta::NONE, kv: SecKv::EMPTY, wire: [0; ENC_SEC_WIRE_MAX] }; #[cold] #[inline(never)] fn new() -> Self { Self { sec_order: [0, 1], last_miss_sig: 0, lit_admit: [0; LIT_CACHE_SLOTS], sections: [Self::EMPTY_SEC; ENC_SEC_SLOTS], slots: [Self::EMPTY_SLOT; LIT_CACHE_SLOTS], stage: [0u8; STAGE_BUF_LEN] } } }
    impl DynSecSlot { #[cold] #[inline(never)] fn new() -> Self { Self { ric: 0, drain_ok: false, valid: false, hdr_len: 0, wire_len: 0, refs_len: 0, ref_rels: [0; ENC_SEC_HDR_MAX], wire: [0; 42], out_meta: OutboundMeta::NONE, kv: SecKv::EMPTY } } }
    #[inline(always)] fn r64(s: &[u8], i: usize) -> u64 { u64::from_ne_bytes(s[i..i + 8].try_into().unwrap()) }
    #[inline(always)] fn r32(s: &[u8], i: usize) -> u32 { u32::from_ne_bytes(s[i..i + 4].try_into().unwrap()) }
    #[inline(always)] fn slice_sig(s: &[u8]) -> u64 { let n = s.len(); if n >= 8 { r64(s, 0) ^ r64(s, n - 8).rotate_left(19) ^ (n as u64) } else if n >= 4 { (r32(s, 0) as u64) ^ ((r32(s, n - 4) as u64) << 32) ^ (n as u64) } else if n > 0 { (s[0] as u64) | ((s[n - 1] as u64) << 8) | ((n as u64) << 16) } else { 0 } }
    #[inline(always)] fn store_kv(kv: &mut SecKv, headers: &[(&[u8], &[u8])]) -> bool { let mut off = 0usize; for (m, &(n, v)) in kv.meta.iter_mut().zip(headers) { if n.len().wrapping_sub(1) >= LIT_CACHE_NAME_MAX || v.len().wrapping_sub(1) >= LIT_CACHE_VAL_MAX || off + n.len() + v.len() > SEC_KV_USABLE { return false; } *m = (off as u16, n.len() as u8, v.len() as u8); kv.bytes[off..off + n.len()].copy_from_slice(n); off += n.len(); kv.bytes[off..off + v.len()].copy_from_slice(v); off += v.len(); } true }
    #[inline(always)] fn diff_at<const MAX: usize>(buf: &[u8; SEC_KV_BYTES], off: usize, b: &[u8], n: usize) -> u64 { if n >= 8 { let mut x = (r64(buf, off) ^ r64(b, 0)) | (r64(buf, off + n - 8) ^ r64(b, b.len() - 8)); if n > 16 { if MAX <= 20 { x |= (r32(buf, off + 8) ^ r32(b, 8)) as u64; } else { x |= r64(buf, off + 8) ^ r64(b, 8); if n > 24 { x |= (r64(buf, off + 16) ^ r64(b, 16)) | (r64(buf, off + n - 16) ^ r64(b, b.len() - 16)); } } } x } else if n >= 4 { ((r32(buf, off) ^ r32(b, 0)) | (r32(buf, off + n - 4) ^ r32(b, b.len() - 4))) as u64 } else { ((buf[off] ^ b[0]) | (buf[off + (n >> 1)] ^ b[b.len() >> 1]) | (buf[off + n - 1] ^ b[b.len() - 1])) as u64 } }
    #[inline(always)] fn eq_same_len(a: &[u8], b: &[u8]) -> bool {
        let n = a.len();
        if n >= 8 {
            let mut x = (r64(a, 0) ^ r64(b, 0)) | (r64(a, n - 8) ^ r64(b, n - 8));
            if n > 16 { x |= r64(a, 8) ^ r64(b, 8); if n > 24 { x |= (r64(a, 16) ^ r64(b, 16)) | (r64(a, n - 16) ^ r64(b, n - 16)); } }
            return x == 0;
        }
        if n >= 4 { return r32(a, 0) == r32(b, 0) && r32(a, n - 4) == r32(b, n - 4); }
        if n == 0 { return true; }
        ((a[0] ^ b[0]) | (a[n >> 1] ^ b[n >> 1]) | (a[n - 1] ^ b[n - 1])) == 0
    }
    #[inline(never)] fn kv_matches(kv: &SecKv, headers: &[(&[u8], &[u8])]) -> bool {
        let mut diff = 0u64;
        macro_rules! chk { ($($i:expr),+) => { $(if headers.len() <= $i { return diff == 0; } let ((off, nl, vl), (name, value)) = (kv.meta[$i], headers[$i]); let (o, nlu, vlu) = ((off as usize) & 511, (nl & 31) as usize, (vl & 63) as usize); if name.len() != nlu || value.len() != vlu { return false; } diff |= diff_at::<20>(&kv.bytes, o, name, nlu) | diff_at::<40>(&kv.bytes, o + nlu, value, vlu);)+ }; }
        chk!(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11);
        diff == 0
    }
    #[inline(always)] fn lit_slot_idx(tag_len: u32, name0: u8, val0: u8) -> usize { ((tag_len | ((name0 as u32) << 12) | ((val0 as u32) << 20)).wrapping_mul(0x9e37_79b1) >> 28) as usize }
    #[inline(always)] fn push_short_idx_buf(buf: &mut [u8; STAGE_BUF_LEN], pos: &mut usize, idx: usize, pfx: u8, max1: usize) { if idx < max1 { buf[*pos] = pfx | (idx as u8); *pos += 1; } else { (buf[*pos], buf[*pos + 1], *pos) = (pfx | (max1 as u8), (idx - max1) as u8, *pos + 2); } }
    #[inline(always)] fn push_str_buf<S: ByteSink + ?Sized>(buf: &mut [u8; STAGE_BUF_LEN], pos: &mut usize, out: &mut S, input: &[u8], (prefix_bits, h_bit, pfx): (u8, u8, u8), use_huff: bool) -> Result<bool, H3Error> {
        let (mask, lim) = ((1usize << prefix_bits) - 1, STAGE_FLUSH_LIM);
        if input.len() < mask + 128 && 2 + input.len() <= lim {
            let (hdr_len, mut flushed) = (1 + usize::from(input.len() >= mask), false); if *pos + hdr_len + input.len() > lim { out.try_extend_from_slice(&buf[..*pos])?; *pos = 0; flushed = true; }
            let p = *pos; if use_huff && input.len() > 1 && let Some(hlen) = shared_huff::huffman_encode_into_slice(input, &mut buf[p + hdr_len..p + hdr_len - 1 + input.len()]) { if hlen < mask { if hdr_len == 2 { buf.copy_within(p + 2..p + 2 + hlen, p + 1); } (buf[p], *pos) = (pfx | h_bit | (hlen as u8), p + 1 + hlen); } else { (buf[p], buf[p + 1], *pos) = (pfx | h_bit | (mask as u8), (hlen - mask) as u8, p + 2 + hlen); } return Ok(flushed); }
            if hdr_len == 1 { buf[p] = pfx | (input.len() as u8); } else { (buf[p], buf[p + 1]) = (pfx | (mask as u8), (input.len() - mask) as u8); } buf[p + hdr_len..p + hdr_len + input.len()].copy_from_slice(input); *pos = p + hdr_len + input.len(); return Ok(flushed);
        }
        if *pos > 0 { out.try_extend_from_slice(&buf[..*pos])?; *pos = 0; } encode_string_prefixed(input, prefix_bits, h_bit, pfx, use_huff, out).map_err(H3Error::from)?; Ok(true)
    }
    #[derive(Clone, Copy)] enum DeferredOp<'a> { None, Dup { rel_idx: u64 }, InsertStatic { s_idx: u8, name: &'a [u8], val: &'a [u8], hash: u64 }, InsertDyn { rel_idx: u64, name: &'a [u8], val: &'a [u8], hash: u64 }, InsertLit { name: &'a [u8], val: &'a [u8], hash: u64 } }
    #[inline(always)] fn write_framed_via_stack<S: ByteSink + ?Sized, F: FnMut(&mut dyn ByteSink) -> Result<usize, H3Error>>(hdr_buf: &mut Vec<u8>, push_meta: Option<(u64, usize)>, out: &mut S, mut encode: F) -> Result<usize, H3Error> {
        if let Some((push_id, max_payload)) = push_meta { hdr_buf.clear(); encode(hdr_buf)?; bail_if!(crate::varint::varint_len(push_id).ok_or(H3Error::VarIntOverflow)?.saturating_add(hdr_buf.len()) > max_payload, H3Error::FrameTooLarge); return crate::frame::encode_h3_frame(&crate::frame::H3Frame::PushPromise { push_id, encoded_field_section: hdr_buf }, out); }
        let mut stack = [0u8; 256]; if let Ok(n) = encode(&mut SliceSink::new(&mut stack[3..])) { let start = if n <= 63 { (stack[1], stack[2]) = (0x01, n as u8); 1 } else { let b = ((n as u16) | 0x4000).to_be_bytes(); (stack[0], stack[1], stack[2]) = (0x01, b[0], b[1]); 0 }; out.try_extend_from_slice(&stack[start..3 + n])?; return Ok(3 + n - start); } hdr_buf.clear(); encode(hdr_buf)?; crate::frame::encode_h3_frame(&crate::frame::H3Frame::Headers { encoded_field_section: hdr_buf }, out)
    }
    #[doc = "RFC 9204 QPACK encoder with static/dynamic tables, O(1) KRC/blocked-stream gating, reference tracking, and Huffman compression."] #[derive(Clone, Debug)] pub struct QpackEncoder { dynamic: QpackDynamicTable, peer_max_table_capacity: usize, use_huffman: bool, announced_capacity: usize, known_received_count: u64, max_blocked_streams: u64, max_tracked_sections: usize, total_unacked_sections: usize, stream_refs: IntMap<StreamRefState>, blocked_streams_count: u64, ric_buckets: BTreeMap<u64, u64>, last_dyn_miss_sig: u64, lit_cache: Option<Box<EncodeLitCache>>, dyn_sec: Option<Box<DynSecSlot>> }
}

impl QpackEncoder {
    compact_items! {
        pub_getters! { "Returns a reference to the encoder's [`QpackDynamicTable`]." => pub const fn dynamic_table(&self) -> &QpackDynamicTable { &self.dynamic }; "Returns the peer decoder's advertised `SETTINGS_QPACK_MAX_TABLE_CAPACITY` used for RFC 9204 §4.5.1.1 RIC encoding." => pub const fn peer_max_table_capacity(&self) -> usize { self.peer_max_table_capacity }; "Returns the peer's Known Received Count (RFC 9204 §2.1.4)." => pub const fn known_received_count(&self) -> u64 { self.known_received_count }; "Returns the configured peer `SETTINGS_QPACK_BLOCKED_STREAMS` limit." => pub const fn max_blocked_streams(&self) -> u64 { self.max_blocked_streams }; "Returns the configured maximum total unacknowledged sections tracked across streams." => pub const fn max_tracked_sections(&self) -> usize { self.max_tracked_sections }; "Returns the total number of unacknowledged field sections currently tracked across all streams." => pub const fn unacked_section_count(&self) -> usize { self.total_unacked_sections }; "Returns `true` if any unacknowledged field sections are currently tracked." => pub const fn has_tracked_sections(&self) -> bool { self.total_unacked_sections > 0 }; "Returns the number of tracked streams currently referencing entries above `known_received_count` in O(1)." => pub const fn potentially_blocked_stream_count(&self) -> u64 { self.blocked_streams_count }; }
        #[doc = "Encodes `headers` into `field_section_out`, optionally appending dynamic-table insertions to `encoder_stream_out`."] #[inline] pub fn encode_field_section(&mut self, headers: &[(&[u8], &[u8])], field_section_out: &mut Vec<u8>, encoder_stream_out: Option<&mut Vec<u8>>) { let _ = self.encode_field_section_into(headers, field_section_out, encoder_stream_out); }
        #[doc = "Encodes `headers` for `stream_id` with dynamic-table reference tracking."] #[inline] pub fn encode_field_section_for_stream(&mut self, stream_id: u64, headers: &[(&[u8], &[u8])], field_section_out: &mut Vec<u8>, encoder_stream_out: Option<&mut Vec<u8>>) { let _ = self.encode_field_section_for_stream_into(stream_id, headers, field_section_out, encoder_stream_out); }
        #[doc = "Encodes `headers` with per-header [`IndexingMode`] controls (including `NeverIndexed` `N = 1`)."] #[inline] pub fn encode_field_section_with_modes(&mut self, headers: &[(&[u8], &[u8], IndexingMode)], field_section_out: &mut Vec<u8>, encoder_stream_out: Option<&mut Vec<u8>>) { let _ = self.encode_field_section_with_modes_into(headers, field_section_out, encoder_stream_out); }
        #[doc = "Encodes `headers` for `stream_id` with both per-header [`IndexingMode`] and dynamic-table reference tracking."] #[inline] pub fn encode_field_section_for_stream_with_modes(&mut self, stream_id: u64, headers: &[(&[u8], &[u8], IndexingMode)], field_section_out: &mut Vec<u8>, encoder_stream_out: Option<&mut Vec<u8>>) { let _ = self.encode_field_section_for_stream_with_modes_into(stream_id, headers, field_section_out, encoder_stream_out); }
        #[doc = "Creates a new [`QpackEncoder`] with `max_table_capacity` (`0` for static+literal only) and optional Huffman."] #[inline] pub fn new(max_table_capacity: usize, use_huffman: bool) -> Self { Self { dynamic: QpackDynamicTable::new(max_table_capacity), peer_max_table_capacity: max_table_capacity, use_huffman, announced_capacity: 0, known_received_count: 0, max_blocked_streams: u64::MAX, max_tracked_sections: DEFAULT_MAX_TRACKED_SECTIONS, total_unacked_sections: 0, stream_refs: IntMap::new(), blocked_streams_count: 0, ric_buckets: BTreeMap::new(), last_dyn_miss_sig: 0, lit_cache: None, dyn_sec: None } }
        #[inline] pub(crate) const fn needs_capacity_announcement(&self) -> bool { self.announced_capacity != self.dynamic.capacity() } #[inline(always)] pub(crate) const fn is_static_only(&self) -> bool { ((self.dynamic.capacity() as u64) | (self.announced_capacity as u64) | self.dynamic.insert_count()) == 0 }
        #[inline(always)] fn invalidate_dyn_sec(&mut self) { if let Some(ds) = self.dyn_sec.as_deref_mut() { ds.valid = false; } }
        #[inline] fn ensure_capacity_announced(&mut self, out: &mut Vec<u8>) { if self.announced_capacity != self.dynamic.capacity() { encode_encoder_instruction(&QpackEncoderInstruction::SetDynamicTableCapacity(self.dynamic.capacity() as u64), self.use_huffman, out); self.announced_capacity = self.dynamic.capacity(); self.invalidate_dyn_sec(); } }
        #[doc = "Configures the encoder's dynamic table maximum capacity (RFC 9204 §3.2.2 leaves capacity unchanged if shrinking would evict referenced entries)."] pub fn set_max_table_capacity(&mut self, max_capacity: usize, encoder_stream_out: Option<&mut Vec<u8>>) { self.invalidate_dyn_sec(); if (self.dynamic.max_capacity() == max_capacity && self.dynamic.capacity() == max_capacity) || self.dynamic.try_set_max_capacity(max_capacity) { self.peer_max_table_capacity = max_capacity; if let Some(out) = encoder_stream_out { self.ensure_capacity_announced(out); } } }
        #[doc = "Configures the peer decoder's advertised `SETTINGS_QPACK_MAX_TABLE_CAPACITY` for RFC 9204 §4.5.1.1 RIC encoding without raising the local usable table cap."] #[inline] pub fn set_peer_max_table_capacity(&mut self, peer_max_capacity: usize) { self.peer_max_table_capacity = peer_max_capacity; self.invalidate_dyn_sec(); }
        #[doc = "Configures the peer's `SETTINGS_QPACK_BLOCKED_STREAMS` limit for RFC 9204 §2.1.2 KRC gating."] #[inline] pub fn set_max_blocked_streams(&mut self, max_blocked_streams: u64) { self.max_blocked_streams = max_blocked_streams; self.invalidate_dyn_sec(); } #[doc = "Configures the maximum total unacknowledged field sections tracked in `stream_refs` before falling back to `RIC = 0`."] #[inline] pub fn set_max_tracked_sections(&mut self, max_tracked_sections: usize) { self.max_tracked_sections = max_tracked_sections; }
        #[doc = "Emits an RFC 9204 §4.3.4 `Duplicate` instruction for an existing dynamic table entry at `abs_idx` into any [`ByteSink`]."] pub fn duplicate<S: ByteSink + ?Sized>(&mut self, abs_idx: u64, encoder_stream_out: &mut S) -> Result<u64, H3Error> {
            let (name, value) = self.dynamic.get_absolute(abs_idx).ok_or(H3Error::QpackEncoderStreamError)?; let esz = name.len().saturating_add(value.len()).saturating_add(QPACK_ENTRY_OVERHEAD); bail_if!(esz > self.dynamic.capacity() || self.dynamic.would_evict(esz, abs_idx), H3Error::QpackEncoderStreamError);
            let (rel_idx, mut tmp, announce) = (self.dynamic.insert_count().checked_sub(abs_idx + 1).ok_or(H3Error::QpackEncoderStreamError)?, [0u8; 32], self.announced_capacity != self.dynamic.capacity()); let mut sink = SliceSink::new(&mut tmp);
            if announce { encode_encoder_instruction_into(&QpackEncoderInstruction::SetDynamicTableCapacity(self.dynamic.capacity() as u64), self.use_huffman, &mut sink)?; }; encode_encoder_instruction_into(&QpackEncoderInstruction::Duplicate(rel_idx), self.use_huffman, &mut sink)?; encoder_stream_out.try_extend_from_slice(sink.as_slice())?; if announce { self.announced_capacity = self.dynamic.capacity(); }; self.invalidate_dyn_sec(); self.dynamic.insert_from_self(rel_idx, None)
        }
        #[inline] fn update_blocked_bucket(&mut self, old_max: u64, new_max: u64) { let krc = self.known_received_count; if old_max > krc { self.blocked_streams_count = self.blocked_streams_count.saturating_sub(1); if let Entry::Occupied(mut e) = self.ric_buckets.entry(old_max) { if *e.get() <= 1 { e.remove(); } else { *e.get_mut() -= 1; } } }; if new_max > krc { self.blocked_streams_count += 1; *self.ric_buckets.entry(new_max).or_insert(0) += 1; } }
        #[inline] fn advance_krc(&mut self, new_krc: u64) { if new_krc <= self.known_received_count { return; } self.known_received_count = new_krc; while let Some(e) = self.ric_buckets.first_entry() && *e.key() <= new_krc { self.blocked_streams_count = self.blocked_streams_count.saturating_sub(e.remove()); } }
        #[inline] fn record_section_refs(&mut self, sid: u64, ric: u64, sec: SectionRef) { let (old_max, new_max) = { let st = self.stream_refs.get_or_insert_with(sid, StreamRefState::default); let om = st.max_ric; st.push_back(sec); st.max_ric = om.max(ric); (om, st.max_ric) }; if new_max != old_max { self.update_blocked_bucket(old_max, new_max); } self.total_unacked_sections += 1; }
        #[doc = "Applies a single RFC 9204 §4.4 [`QpackDecoderInstruction`] from the peer's decoder stream in O(log B) over distinct RIC buckets."] pub fn apply_decoder_instruction(&mut self, inst: QpackDecoderInstruction) -> Result<(), H3Error> {
            match inst {
                QpackDecoderInstruction::SectionAck(stream_id) => { let (sec, old_max, new_max, remove_stream) = { let st = self.stream_refs.get_mut(stream_id).ok_or(H3Error::QpackDecoderStreamError)?; let sec = st.pop_front().ok_or(H3Error::QpackDecoderStreamError)?; let (om, nm) = (st.max_ric, st.recompute_max_ric()); st.max_ric = nm; (sec, om, nm, st.is_empty()) }; if remove_stream { self.stream_refs.remove(stream_id); } self.total_unacked_sections = self.total_unacked_sections.saturating_sub(1); if old_max != new_max { self.update_blocked_bucket(old_max, new_max); } let ric = sec.ric; sec.release_all(&mut self.dynamic); self.advance_krc(ric); }
                QpackDecoderInstruction::StreamCancellation(stream_id) => if let Some(st) = self.stream_refs.remove(stream_id) { self.total_unacked_sections = self.total_unacked_sections.saturating_sub(st.len()); if st.max_ric > 0 { self.update_blocked_bucket(st.max_ric, 0); } for sec in st.first.into_iter().chain(st.more) { sec.release_all(&mut self.dynamic); } }
                QpackDecoderInstruction::InsertCountIncrement(inc) => { bail_if!(inc == 0, H3Error::QpackDecoderStreamError); let next = self.known_received_count.checked_add(inc).ok_or(H3Error::QpackDecoderStreamError)?; bail_if!(next > self.dynamic.insert_count(), H3Error::QpackDecoderStreamError); self.advance_krc(next); }
            } Ok(())
        }
        #[doc = "Decodes and applies all complete RFC 9204 §4.4 decoder stream instructions in `buf`, returning bytes consumed."] pub fn feed_decoder_stream(&mut self, buf: &[u8]) -> Result<usize, H3Error> { drain_decoder_stream(buf, |inst| self.apply_decoder_instruction(inst)) }
        #[inline(always)] fn commit_pending(&mut self, pending: Option<PendingSectionRefs>) { if let Some(p) = pending { p.sec.add_all_refs(&mut self.dynamic); self.record_section_refs(p.stream_id, p.ric, p.sec); } }
        #[cold] #[inline(never)] fn store_dyn_sec(&mut self, (ric, min_abs): (u64, u64), headers: &[(&[u8], &[u8])], wire: &[u8], (ref_rels, refs_len): ([u8; ENC_SEC_HDR_MAX], u8), out_meta: OutboundMeta) { if headers.is_empty() || wire.len() < 2 || wire.len() > 40 || headers.len() > ENC_SEC_HDR_MAX || self.needs_capacity_announcement() || self.dynamic.is_empty() { return; } let drain_ok = self.dynamic.len() < 4 || (self.dynamic.size() as u64) * 4 < (self.dynamic.capacity() as u64) * 3 || min_abs >= self.dynamic.dropped_count() + ((self.dynamic.len() as u64) >> 2); let ds = self.dyn_sec.get_or_insert_with(|| Box::new(DynSecSlot::new())); if !store_kv(&mut ds.kv, headers) { return; } (ds.ric, ds.drain_ok, ds.valid, ds.hdr_len, ds.wire_len, ds.refs_len, ds.ref_rels, ds.out_meta) = (ric, drain_ok, true, headers.len() as u8, wire.len() as u8, refs_len, ref_rels, out_meta); (ds.wire[0], ds.wire[1]) = (0x01, wire.len() as u8); ds.wire[2..2 + wire.len()].copy_from_slice(wire); }
        #[inline(never)] fn encode_dyn_pairs_miss<const FRAMED: bool, S: ByteSink + ?Sized>(&mut self, stream_id: Option<u64>, headers: &[(&[u8], &[u8])], field_section_out: &mut S, enc_out: Option<&mut Vec<u8>>, hdr_buf: Option<&mut Vec<u8>>) -> Result<usize, H3Error> {
            let has_enc_stream = enc_out.is_some();
            if !self.dynamic.is_empty() && headers.len() <= WARM_MAX_HEADERS && !self.needs_capacity_announcement() && !(stream_id.is_some() && self.total_unacked_sections >= self.max_tracked_sections) {
                let existing_st = stream_id.and_then(|sid| self.stream_refs.get(sid));
                if !existing_st.is_some_and(|st| st.len() >= MAX_TRACKED_SECTIONS_PER_STREAM) {
                    let drain_before = if has_enc_stream && self.dynamic.len() >= 4 && self.dynamic.size().saturating_mul(4) >= self.dynamic.capacity().saturating_mul(3) { self.dynamic.dropped_count() + ((self.dynamic.len() as u64) >> 2) } else { 0 };
                    let mut plans = [0u64; WARM_MAX_HEADERS];
                    let (matched, ric, min_ref) = self.dynamic.plan_warm_headers(headers, &mut plans[..headers.len()], self.max_ref_abs(existing_st), drain_before, STATIC_SENSITIVE_MASK);
                    if matched == headers.len() && let Some(res) = self.emit_warm_planned_inner::<FRAMED, S>(stream_id, headers, &plans[..headers.len()], ric, field_section_out) {
                        return res.map(|(w, pending, cache_info)| { if let Some((ric, min_abs, wire, wl, ref_rels, refs_len)) = cache_info { let sig = Self::enc_sec_sig64(headers, self.use_huffman); let admit = sig == self.last_dyn_miss_sig; self.last_dyn_miss_sig = sig; if admit { self.store_dyn_sec((ric, min_abs), headers, &wire[..wl], (ref_rels, refs_len), OutboundMeta::NONE); } } self.commit_pending(pending); w });
                    }
                    return self.encode_inner((stream_id, headers.len()), headers.iter().map(|&(n, v)| (n, v, effective_indexing_mode(n, IndexingMode::Indexed))), field_section_out, enc_out, hdr_buf.map(|b| (b, None)), Some((&mut plans[..headers.len()], matched, ric, min_ref)));
                }
            }
            self.encode_inner((stream_id, headers.len()), headers.iter().map(|&(n, v)| (n, v, effective_indexing_mode(n, IndexingMode::Indexed))), field_section_out, enc_out, hdr_buf.map(|b| (b, None)), None)
        }
        #[inline(always)] fn encode_dyn_pairs<const FRAMED: bool, S: ByteSink + ?Sized>(&mut self, stream_id: Option<u64>, headers: &[(&[u8], &[u8])], field_section_out: &mut S, enc_out: Option<&mut Vec<u8>>, hdr_buf: Option<&mut Vec<u8>>) -> Result<usize, H3Error> {
            let has_enc_stream = enc_out.is_some();
            if let Some(ds) = self.dyn_sec.as_deref() && ds.valid && (ds.hdr_len as usize) == headers.len() && (!has_enc_stream || ds.drain_ok) {
                let can_use = match stream_id {
                    None => ds.ric == 0 || ds.ric <= self.max_ref_abs(None),
                    Some(sid) => self.total_unacked_sections < self.max_tracked_sections && { let st = self.stream_refs.get(sid); !st.is_some_and(|s| s.len() >= MAX_TRACKED_SECTIONS_PER_STREAM) && (ds.ric == 0 || ds.ric <= self.max_ref_abs(st)) },
                };
                if can_use && kv_matches(&ds.kv, headers) {
                    let (start, total) = if FRAMED { (0usize, (ds.wire_len as usize) + 2) } else { (2usize, ds.wire_len as usize) };
                    let (ric, refs_len, ref_rels) = (ds.ric, ds.refs_len as usize, ds.ref_rels);
                    let res = field_section_out.try_extend_from_slice(&ds.wire[start..start + total]).map(|()| total).map_err(H3Error::from);
                    if res.is_ok() && let Some(sid) = stream_id && ric > 0 { let mut sec = SectionRef::new(ric); for &rel in &ref_rels[..refs_len] { sec.push(ric - 1 - (rel as u64)); } self.commit_pending(Some(PendingSectionRefs { stream_id: sid, ric, sec })); }
                    return res;
                }
            }
            self.encode_dyn_pairs_miss::<FRAMED, S>(stream_id, headers, field_section_out, enc_out, hdr_buf)
        }
        #[inline(always)] fn encode_pairs_dispatch<const FRAMED: bool, S: ByteSink + ?Sized>(&mut self, sid: Option<u64>, headers: &[(&[u8], &[u8])], out: &mut S, enc_out: Option<&mut Vec<u8>>, hdr_buf: Option<&mut Vec<u8>>, push_meta: Option<(u64, usize)>) -> Result<usize, H3Error> { if self.is_static_only() { if FRAMED { write_framed_via_stack(hdr_buf.unwrap(), push_meta, out, |sink| self.encode_static_only_pairs(headers, sink)) } else { self.encode_static_only_pairs(headers, out) } } else if push_meta.is_none() { self.encode_dyn_pairs::<FRAMED, S>(sid, headers, out, enc_out, hdr_buf) } else { self.encode_inner((sid, headers.len()), headers.iter().map(|&(n, v)| (n, v, effective_indexing_mode(n, IndexingMode::Indexed))), out, enc_out, hdr_buf.map(|b| (b, push_meta)), None) } }
        #[inline(always)] fn encode_modes_dispatch<const FRAMED: bool, S: ByteSink + ?Sized>(&mut self, sid: Option<u64>, headers: &[(&[u8], &[u8], IndexingMode)], out: &mut S, enc_out: Option<&mut Vec<u8>>, hdr_buf: Option<&mut Vec<u8>>) -> Result<usize, H3Error> { if self.is_static_only() { if FRAMED { self.encode_framed_static_only(headers.iter().copied(), headers.len(), hdr_buf.unwrap(), None, out) } else { self.encode_static_only(headers.iter().copied(), headers.len(), out) } } else { self.encode_inner((sid, headers.len()), headers.iter().copied(), out, enc_out, hdr_buf.map(|b| (b, None)), None) } }
        #[doc = "Encodes `headers` into any [`ByteSink`], returning bytes written, and optionally appends dynamic-table insertions to `encoder_stream_out`."] #[inline] pub fn encode_field_section_into<S: ByteSink + ?Sized>(&mut self, headers: &[(&[u8], &[u8])], field_section_out: &mut S, encoder_stream_out: Option<&mut Vec<u8>>) -> Result<usize, H3Error> { self.encode_pairs_dispatch::<false, S>(None, headers, field_section_out, encoder_stream_out, None, None) }
        #[doc = "Encodes `headers` for `stream_id` into any [`ByteSink`] with dynamic-table reference tracking, returning bytes written."] #[inline] pub fn encode_field_section_for_stream_into<S: ByteSink + ?Sized>(&mut self, stream_id: u64, headers: &[(&[u8], &[u8])], field_section_out: &mut S, encoder_stream_out: Option<&mut Vec<u8>>) -> Result<usize, H3Error> { self.encode_pairs_dispatch::<false, S>(Some(stream_id), headers, field_section_out, encoder_stream_out, None, None) }
        #[doc = "Encodes `headers` with per-header [`IndexingMode`] controls into any [`ByteSink`], returning bytes written."] #[inline] pub fn encode_field_section_with_modes_into<S: ByteSink + ?Sized>(&mut self, headers: &[(&[u8], &[u8], IndexingMode)], field_section_out: &mut S, encoder_stream_out: Option<&mut Vec<u8>>) -> Result<usize, H3Error> { self.encode_modes_dispatch::<false, S>(None, headers, field_section_out, encoder_stream_out, None) }
        #[doc = "Encodes `headers` for `stream_id` with per-header [`IndexingMode`] controls and reference tracking into any [`ByteSink`], returning bytes written."] #[inline] pub fn encode_field_section_for_stream_with_modes_into<S: ByteSink + ?Sized>(&mut self, stream_id: u64, headers: &[(&[u8], &[u8], IndexingMode)], field_section_out: &mut S, encoder_stream_out: Option<&mut Vec<u8>>) -> Result<usize, H3Error> { self.encode_modes_dispatch::<false, S>(Some(stream_id), headers, field_section_out, encoder_stream_out, None) }
        #[inline] fn encode_framed_static_only<'a, S: ByteSink + ?Sized, I: Iterator<Item = (&'a [u8], &'a [u8], IndexingMode)> + Clone>(&mut self, headers: I, hdr_len: usize, hdr_buf: &mut Vec<u8>, push_meta: Option<(u64, usize)>, out: &mut S) -> Result<usize, H3Error> { write_framed_via_stack(hdr_buf, push_meta, out, |sink| self.encode_static_only(headers.clone(), hdr_len, sink)) }
        #[inline] pub(crate) fn encode_framed_headers<S: ByteSink + ?Sized>(&mut self, stream_id: u64, headers: &[(&[u8], &[u8])], hdr_buf: &mut Vec<u8>, out: &mut S, encoder_stream_out: Option<&mut Vec<u8>>) -> Result<usize, H3Error> { self.encode_pairs_dispatch::<true, S>(Some(stream_id), headers, out, encoder_stream_out, Some(hdr_buf), None) }
        #[inline] pub(crate) fn encode_framed_push_promise<S: ByteSink + ?Sized>(&mut self, stream_id: u64, push_meta: (u64, usize), headers: &[(&[u8], &[u8])], hdr_buf: &mut Vec<u8>, out: &mut S, encoder_stream_out: Option<&mut Vec<u8>>) -> Result<usize, H3Error> { self.encode_pairs_dispatch::<true, S>(Some(stream_id), headers, out, encoder_stream_out, Some(hdr_buf), Some(push_meta)) }
        #[inline] pub(crate) fn encode_framed_headers_with_modes<S: ByteSink + ?Sized>(&mut self, stream_id: u64, headers: &[(&[u8], &[u8], IndexingMode)], hdr_buf: &mut Vec<u8>, out: &mut S, encoder_stream_out: Option<&mut Vec<u8>>) -> Result<usize, H3Error> { self.encode_modes_dispatch::<true, S>(Some(stream_id), headers, out, encoder_stream_out, Some(hdr_buf)) }
        #[inline(always)] fn max_ref_abs(&self, existing_st: Option<&StreamRefState>) -> u64 { if self.max_blocked_streams == u64::MAX || (self.max_blocked_streams > 0 && (existing_st.is_some_and(|st| st.max_ric > self.known_received_count) || self.blocked_streams_count < self.max_blocked_streams)) { u64::MAX } else { self.known_received_count } }
        #[inline(always)] fn emit_warm_planned_with<const FRAMED: bool, const BUF_N: usize, const CACHE: bool, S: ByteSink + ?Sized>(&self, stream_id: Option<u64>, headers: &[(&[u8], &[u8])], plans: &[u64], ric: u64, field_section_out: &mut S) -> Option<WarmEncRes> {
            const STATIC_BIT: u64 = 1u64 << 60; const VAL_MASK: u64 = (1u64 << 59) - 1;
            let (enc_ric, mut fast_written, mut cache_info) = (encode_required_insert_count(ric, self.peer_max_table_capacity), None, None);
            if enc_ric < 255 {
                let (mut buf, start, mut ok, mut min_abs, mut ref_rels, mut refs_len) = ([0u8; BUF_N], if FRAMED { if CACHE { 2usize } else { 3usize } } else { 0usize }, true, u64::MAX, [0u8; ENC_SEC_HDR_MAX], 0u8); let mut pos = start + 2; (buf[start], buf[start + 1]) = (enc_ric as u8, 0);
                for &p in plans { let val = p & VAL_MASK; let (v, pfx) = if (p & STATIC_BIT) != 0 { (val, 0xc0u8) } else { let rel = ric - val - 1; if CACHE { min_abs = min_abs.min(val); if (refs_len as usize) < ENC_SEC_HDR_MAX && rel < 191 { ref_rels[refs_len as usize] = rel as u8; refs_len += 1; } } (rel, 0x80u8) }; if v < 63 { buf[pos] = pfx | (v as u8); pos += 1; } else if v < 191 { (buf[pos], buf[pos + 1], pos) = (pfx | 63, (v - 63) as u8, pos + 2); } else { ok = false; break; } }
                if ok {
                    let flen = pos - start;
                    if CACHE && headers.len() <= ENC_SEC_HDR_MAX && flen <= 40 { let mut cbuf = [0u8; 40]; cbuf[..flen].copy_from_slice(&buf[start..pos]); cache_info = Some((ric, min_abs, cbuf, flen, ref_rels, refs_len)); }
                    let ws = if FRAMED { if CACHE || flen <= 63 { (buf[start - 2], buf[start - 1]) = (0x01, flen as u8); start - 2 } else { let b = ((flen as u16) | 0x4000).to_be_bytes(); (buf[0], buf[1], buf[2]) = (0x01, b[0], b[1]); 0 } } else { 0 };
                    fast_written = Some(field_section_out.try_extend_from_slice(&buf[ws..pos]).map(|()| pos - ws).map_err(H3Error::from));
                }
            }
            if FRAMED && fast_written.is_none() { return None; }
            let written = match fast_written.unwrap_or_else(|| crate::write_atomic(field_section_out, |out| { out.reserve(plans.len() * 2 + 4); emit_ric_and_zero_delta(ric, self.peer_max_table_capacity, out)?; for &p in plans { let val = p & VAL_MASK; if (p & STATIC_BIT) != 0 { emit_indexed_6bit(val, 0xc0, out)?; } else { emit_indexed_6bit(ric - val - 1, 0x80, out)?; } } Ok(()) })) { Ok(n) => n, Err(e) => return Some(Err(e)) };
            Some(Ok((written, stream_id.filter(|_| ric > 0).map(|sid| { let mut sec = SectionRef::new(ric); for &p in plans { if (p & STATIC_BIT) == 0 { sec.push(p & VAL_MASK); } } PendingSectionRefs { stream_id: sid, ric, sec } }), cache_info)))
        }
        #[cold] #[inline(never)] fn emit_warm_planned_wide<const FRAMED: bool, S: ByteSink + ?Sized>(&self, stream_id: Option<u64>, headers: &[(&[u8], &[u8])], plans: &[u64], ric: u64, field_section_out: &mut S) -> Option<WarmEncRes> { self.emit_warm_planned_with::<FRAMED, 136, false, S>(stream_id, headers, plans, ric, field_section_out) }
        #[inline(never)] fn emit_warm_planned_inner<const FRAMED: bool, S: ByteSink + ?Sized>(&self, stream_id: Option<u64>, headers: &[(&[u8], &[u8])], plans: &[u64], ric: u64, field_section_out: &mut S) -> Option<WarmEncRes> { if headers.len() > 16 { return self.emit_warm_planned_wide::<FRAMED, S>(stream_id, headers, plans, ric, field_section_out); } self.emit_warm_planned_with::<FRAMED, 40, true, S>(stream_id, headers, plans, ric, field_section_out) }
        #[cold] #[inline(never)] fn alloc_lit_cache(&mut self) -> &mut EncodeLitCache { self.lit_cache.insert(Box::new(EncodeLitCache::new())) }
        #[inline] fn encode_static_miss<S: ByteSink + ?Sized>(buf: &mut [u8; STAGE_BUF_LEN], mut pos: usize, (slots, lit_admit): (&mut [LitSlot; LIT_CACHE_SLOTS], &mut [u32; LIT_CACHE_SLOTS]), out: &mut S, (name, value, raw_mode): (&[u8], &[u8], IndexingMode), use_huff: bool, cache_key: Option<(u32, usize, u32)>) -> Result<usize, H3Error> {
            let mode = effective_indexing_mode(name, raw_mode); let never = mode == IndexingMode::NeverIndexed; if cache_key.is_some() && pos + 96 > STAGE_FLUSH_LIM { out.try_extend_from_slice(&buf[..pos])?; pos = 0; } let start = pos;
            let flushed = match static_lookup(name, value) {
                Some((s_idx, true)) if mode == IndexingMode::Indexed => { if cache_key.is_none() && pos + 2 > STAGE_FLUSH_LIM { out.try_extend_from_slice(&buf[..pos])?; pos = 0; } push_short_idx_buf(buf, &mut pos, s_idx, 0xc0, 63); false }
                Some((s_idx, _)) => { if cache_key.is_none() && pos + 2 > STAGE_FLUSH_LIM { out.try_extend_from_slice(&buf[..pos])?; pos = 0; } push_short_idx_buf(buf, &mut pos, s_idx, if never { 0x70 } else { 0x50 }, 15); push_str_buf(buf, &mut pos, out, value, (7, 0x80, 0x00), use_huff)? }
                None => { let f1 = push_str_buf(buf, &mut pos, out, name, (3, 0x08, if never { 0x30 } else { 0x20 }), use_huff)?; push_str_buf(buf, &mut pos, out, value, (7, 0x80, 0x00), use_huff)? || f1 }
            };
            if let Some((tag, idx, extra_flags)) = cache_key && !flushed && pos - start <= LIT_CACHE_WIRE_MAX {
                let (nl, vl, wl) = (name.len(), value.len(), pos - start);
                let admit_sig = tag ^ ((name[nl - 1] as u32) << 16) ^ ((value[vl - 1] as u32) << 24) | 1;
                if lit_admit[idx] != admit_sig { lit_admit[idx] = admit_sig; }
                else { let slot = &mut slots[idx]; slot.meta = tag | ((wl as u32) << 16) | extra_flags; slot.name[..nl].copy_from_slice(name); slot.val[..vl].copy_from_slice(value); slot.wire[..wl].copy_from_slice(&buf[start..pos]); }
            } Ok(pos)
        }
        #[cold] #[inline(never)] fn rollback_err<S: ByteSink + ?Sized>(out: &mut S, start_len: usize, e: H3Error) -> Result<usize, H3Error> { out.truncate(start_len); Err(e) }
        #[inline(always)] fn enc_sec_sig64(headers: &[(&[u8], &[u8])], use_huff: bool) -> u64 { let len = headers.len(); if len == 0 { return 1; } let (h0, hm, hl) = (headers[0], headers[len >> 1], headers[len - 1]); let h3 = headers[3.min(len - 1)]; let raw = (len as u64) ^ (u64::from(use_huff) << 63) ^ slice_sig(h0.1).rotate_left(7) ^ slice_sig(h3.1).rotate_left(23) ^ slice_sig(hm.1).rotate_left(37) ^ slice_sig(hl.1).rotate_left(51); raw.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1 }
        #[inline(always)] fn enc_sec_matches(sec: &EncSecSlot, sig: u64, headers: &[(&[u8], &[u8])], use_huff: bool) -> bool { sec.valid && sec.sig == sig && (sec.hdr_len as usize) == headers.len() && sec.use_huff == use_huff && kv_matches(&sec.kv, headers) }
        #[cold] #[inline(never)] fn store_enc_sec(sec: &mut EncSecSlot, sig: u64, headers: &[(&[u8], &[u8])], use_huff: bool, wire: &[u8], out_meta: OutboundMeta) { if wire.len() < 2 || wire.len() > ENC_SEC_WIRE_MAX || !store_kv(&mut sec.kv, headers) { return; } (sec.sig, sec.hdr_len, sec.use_huff, sec.valid, sec.wire_len, sec.out_meta) = (sig, headers.len() as u8, use_huff, true, wire.len() as u16, out_meta); sec.wire[..wire.len()].copy_from_slice(wire); }
        #[inline(never)] fn encode_static_only_pairs_miss<S: ByteSink + ?Sized>(&mut self, headers: &[(&[u8], &[u8])], field_section_out: &mut S) -> Result<usize, H3Error> {
            let (use_huff, cacheable) = (self.use_huffman, (1..=ENC_SEC_HDR_MAX).contains(&headers.len()));
            let sig = if cacheable { Self::enc_sec_sig64(headers, use_huff) } else { 0 };
            if cacheable && let Some(cache) = self.lit_cache.as_deref_mut() {
                for k in 1..ENC_SEC_SLOTS { let idx = cache.sec_order[k] as usize; if Self::enc_sec_matches(&cache.sections[idx], sig, headers, use_huff) { cache.sec_order[..=k].rotate_right(1); let sec = &cache.sections[idx]; let wl = sec.wire_len as usize; field_section_out.try_extend_from_slice(&sec.wire[..wl]).map_err(H3Error::from)?; return Ok(wl); } }
            }
            let start = field_section_out.len(); let written = self.encode_static_only(headers.iter().map(|&(n, v)| (n, v, IndexingMode::Indexed)), headers.len(), field_section_out)?;
            if cacheable && written <= ENC_SEC_WIRE_MAX { let cache = self.lit_cache.as_deref_mut().unwrap(); let admit = sig == cache.last_miss_sig; cache.last_miss_sig = sig; if admit && written <= cache.stage.len() && field_section_out.len() == start + written { let victim = cache.sec_order[ENC_SEC_SLOTS - 1] as usize; cache.sec_order.rotate_right(1); Self::store_enc_sec(&mut cache.sections[victim], sig, headers, use_huff, &cache.stage[..written], OutboundMeta::NONE); } } Ok(written)
        }
        #[inline(always)] fn encode_static_only_pairs<S: ByteSink + ?Sized>(&mut self, headers: &[(&[u8], &[u8])], field_section_out: &mut S) -> Result<usize, H3Error> { if !headers.is_empty() && let Some(cache) = self.lit_cache.as_deref() { let sec = &cache.sections[(cache.sec_order[0] & 1) as usize]; if sec.valid && (sec.hdr_len as usize) == headers.len() && sec.use_huff == self.use_huffman && kv_matches(&sec.kv, headers) { let wl = sec.wire_len as usize; field_section_out.try_extend_from_slice(&sec.wire[..wl]).map_err(H3Error::from)?; return Ok(wl); } } self.encode_static_only_pairs_miss(headers, field_section_out) }
        #[inline(never)] fn encode_static_only<'a, S: ByteSink + ?Sized, I: Iterator<Item = (&'a [u8], &'a [u8], IndexingMode)>>(&mut self, headers: I, _hdr_len: usize, field_section_out: &mut S) -> Result<usize, H3Error> {
            let use_huff = self.use_huffman; if self.lit_cache.is_none() { self.alloc_lit_cache(); } let cache = self.lit_cache.as_deref_mut().unwrap(); let (start_len, buf, slots, lit_admit, mut pos) = (field_section_out.len(), &mut cache.stage, &mut cache.slots, &mut cache.lit_admit, 2usize); (buf[0], buf[1]) = (0, 0);
            for (name, value, raw_mode) in headers {
                let (nl, vl) = (name.len(), value.len());
                let cache_key = if nl.wrapping_sub(1) < LIT_CACHE_NAME_MAX && vl.wrapping_sub(1) < LIT_CACHE_VAL_MAX {
                    let tag_len = (nl as u32) | ((vl as u32) << 6); let (idx, tag) = (lit_slot_idx(tag_len, name[0], value[0]), tag_len | ((mode_key(raw_mode, use_huff) as u32) << 12)); let s = &slots[idx];
                    if (s.meta & 0x7fff) == tag && eq_same_len(&s.name[..nl], name) && eq_same_len(&s.val[..vl], value) { let wl = ((s.meta >> 16) & 0xff) as usize; if pos > STAGE_FLUSH_LIM { if let Err(e) = field_section_out.try_extend_from_slice(&buf[..pos]) { return Self::rollback_err(field_section_out, start_len, H3Error::from(e)); } pos = 0; } buf[pos..pos + 32].copy_from_slice(&s.wire[..32]); if wl > 32 { buf[pos + 32..pos + 64].copy_from_slice(&s.wire[32..64]); } pos += wl; continue; }
                    Some((tag, idx, 0u32))
                } else { None };
                match Self::encode_static_miss(buf, pos, (slots, lit_admit), field_section_out, (name, value, raw_mode), use_huff, cache_key) { Ok(p) => pos = p, Err(e) => return Self::rollback_err(field_section_out, start_len, e) }
            }
            if pos > 0 && let Err(e) = field_section_out.try_extend_from_slice(&buf[..pos]) { return Self::rollback_err(field_section_out, start_len, H3Error::from(e)); } Ok(field_section_out.len() - start_len)
        }
        #[inline] pub(crate) fn encode_framed_static_fused<'a, S: ByteSink + ?Sized, V: OutboundValidator<'a>>(&mut self, headers: &[(&'a [u8], &'a [u8])], hdr_buf: &mut Vec<u8>, out: &mut S, encoder_stream_out: Option<&mut Vec<u8>>, validator: &mut V) -> Result<Option<(usize, V::Output)>, H3Error> {
            let use_huff = self.use_huffman;
            if !headers.is_empty() && let Some(cache) = self.lit_cache.as_deref_mut() {
                for ord in 0..ENC_SEC_SLOTS {
                    let idx = (cache.sec_order[ord] & 1) as usize;
                    let sec = &cache.sections[idx];
                    if sec.valid && sec.out_meta.valid && (sec.hdr_len as usize) == headers.len() && sec.use_huff == use_huff && kv_matches(&sec.kv, headers) {
                        if let Some(res) = validator.check_cached(sec.out_meta)? {
                            let wl = sec.wire_len as usize;
                            let mut hdr = [0u8; 3];
                            let hs = if wl <= 63 { (hdr[0], hdr[1]) = (0x01, wl as u8); 2 } else { let b = ((wl as u16) | 0x4000).to_be_bytes(); (hdr[0], hdr[1], hdr[2]) = (0x01, b[0], b[1]); 3 };
                            let written = crate::write_atomic(out, |o| { o.try_extend_from_slice(&hdr[..hs])?; o.try_extend_from_slice(&sec.wire[..wl])?; Ok::<(), H3Error>(()) })?;
                            if ord > 0 { cache.sec_order.swap(0, ord); }
                            if self.needs_capacity_announcement() && self.dynamic.capacity() == 0 && let Some(enc_out) = encoder_stream_out { self.ensure_capacity_announced(enc_out); }
                            return Ok(Some((written, res)));
                        }
                        break;
                    }
                }
            }
            if self.lit_cache.is_none() { self.alloc_lit_cache(); }
            let cache = self.lit_cache.as_deref_mut().unwrap();
            let (buf, slots, lit_admit) = (&mut cache.stage, &mut cache.slots, &mut cache.lit_admit);
            hdr_buf.clear();
            let (mut pos, mut spilled) = (2usize, false);
            (buf[0], buf[1]) = (0, 0);
            for &(name, value) in headers {
                let (nl, vl) = (name.len(), value.len());
                let cache_key = if nl.wrapping_sub(1) < LIT_CACHE_NAME_MAX && vl.wrapping_sub(1) < LIT_CACHE_VAL_MAX {
                    let tag_len = (nl as u32) | ((vl as u32) << 6); let (idx, tag) = (lit_slot_idx(tag_len, name[0], value[0]), tag_len | ((mode_key(IndexingMode::Indexed, use_huff) as u32) << 12)); let s = &slots[idx];
                    if (s.meta & 0x7fff) == tag && eq_same_len(&s.name[..nl], name) && eq_same_len(&s.val[..vl], value) {
                        let _ = validator.step(name, value, (s.meta & LIT_SAFE_REG_BIT) != 0, (s.meta & LIT_SAFE_TRL_BIT) != 0)?;
                        let wl = ((s.meta >> 16) & 0xff) as usize;
                        if pos > STAGE_FLUSH_LIM { hdr_buf.extend_from_slice(&buf[..pos]); spilled = true; pos = 0; }
                        buf[pos..pos + 32].copy_from_slice(&s.wire[..32]); if wl > 32 { buf[pos + 32..pos + 64].copy_from_slice(&s.wire[32..64]); } pos += wl; continue;
                    }
                    Some((tag, idx))
                } else { None };
                let safe_bits = validator.step(name, value, false, false)?;
                let extra_flags = (if (safe_bits & 1) != 0 { LIT_SAFE_REG_BIT } else { 0 }) | (if (safe_bits & 2) != 0 { LIT_SAFE_TRL_BIT } else { 0 });
                let prev_hdr_len = hdr_buf.len();
                pos = Self::encode_static_miss(buf, pos, (slots, lit_admit), hdr_buf, (name, value, IndexingMode::Indexed), use_huff, cache_key.map(|(t, i)| (t, i, extra_flags)))?;
                if hdr_buf.len() != prev_hdr_len { spilled = true; }
            }
            let Some((out_meta, res)) = validator.finish()? else { return Ok(None); };
            let written = if !spilled {
                let wl = pos;
                let mut hdr = [0u8; 3];
                let hs = if wl <= 63 { (hdr[0], hdr[1]) = (0x01, wl as u8); 2 } else { let b = ((wl as u16) | 0x4000).to_be_bytes(); (hdr[0], hdr[1], hdr[2]) = (0x01, b[0], b[1]); 3 };
                let written = crate::write_atomic(out, |o| { o.try_extend_from_slice(&hdr[..hs])?; o.try_extend_from_slice(&buf[..wl])?; Ok::<(), H3Error>(()) })?;
                if out_meta.valid && (1..=ENC_SEC_HDR_MAX).contains(&headers.len()) && wl <= ENC_SEC_WIRE_MAX {
                    let sig = Self::enc_sec_sig64(headers, use_huff); let admit = sig == cache.last_miss_sig; cache.last_miss_sig = sig;
                    if admit { let victim = cache.sec_order[ENC_SEC_SLOTS - 1] as usize; cache.sec_order.rotate_right(1); Self::store_enc_sec(&mut cache.sections[victim], sig, headers, use_huff, &cache.stage[..wl], out_meta); }
                }
                written
            } else {
                if pos > 0 { hdr_buf.extend_from_slice(&buf[..pos]); }
                crate::frame::encode_h3_frame(&crate::frame::H3Frame::Headers { encoded_field_section: hdr_buf }, out)?
            };
            if self.needs_capacity_announcement() && self.dynamic.capacity() == 0 && let Some(enc_out) = encoder_stream_out { self.ensure_capacity_announced(enc_out); }
            Ok(Some((written, res)))
        }
        #[inline] fn emit_planned<'a, S: ByteSink + ?Sized, I: Iterator<Item = (&'a [u8], &'a [u8], IndexingMode)>>(plans: &[u64], headers: I, ric: u64, peer_max_cap: usize, use_huff: bool, out: &mut S) -> Result<usize, H3Error> {
            const TAG_SHIFT: u32 = 60; const NEVER_BIT: u64 = 1u64 << 59; const VAL_MASK: u64 = (1u64 << 59) - 1;
            let start_len = out.len();
            let enc_ric = encode_required_insert_count(ric, peer_max_cap);
            let mut buf = [0u8; STAGE_BUF_LEN];
            let mut pos = 0usize;
            if enc_ric < 255 { buf[0] = enc_ric as u8; buf[1] = 0; pos = 2; }
            else if let Err(e) = emit_ric_and_zero_delta(ric, peer_max_cap, out) { return Self::rollback_err(out, start_len, e); }
            for (&plan, (name, value, _)) in plans.iter().zip(headers) {
                let (val, never) = (plan & VAL_MASK, (plan & NEVER_BIT) != 0);
                let step_res: Result<(), H3Error> = match plan >> TAG_SHIFT {
                    1 => { if pos + 2 > STAGE_FLUSH_LIM { out.try_extend_from_slice(&buf[..pos]).map_err(H3Error::from)?; pos = 0; }; if val < 191 { push_short_idx_buf(&mut buf, &mut pos, val as usize, 0xc0, 63); Ok(()) } else { if pos > 0 { out.try_extend_from_slice(&buf[..pos]).map_err(H3Error::from)?; pos = 0; }; emit_indexed_6bit(val, 0xc0, out) } }
                    2 => { let rel = ric - val - 1; if pos + 2 > STAGE_FLUSH_LIM { out.try_extend_from_slice(&buf[..pos]).map_err(H3Error::from)?; pos = 0; }; if rel < 191 { push_short_idx_buf(&mut buf, &mut pos, rel as usize, 0x80, 63); Ok(()) } else { if pos > 0 { out.try_extend_from_slice(&buf[..pos]).map_err(H3Error::from)?; pos = 0; }; emit_indexed_6bit(rel, 0x80, out) } }
                    tag => (|| {
                        match tag {
                            3 => { if pos + 2 > STAGE_FLUSH_LIM { out.try_extend_from_slice(&buf[..pos]).map_err(H3Error::from)?; pos = 0; } let pfx = if never { 0x70 } else { 0x50 }; if val < 143 { push_short_idx_buf(&mut buf, &mut pos, val as usize, pfx, 15); } else { if pos > 0 { out.try_extend_from_slice(&buf[..pos]).map_err(H3Error::from)?; pos = 0; } encode_prefixed_int_into(val, 4, pfx, out)?; } }
                            4 => { let rel = ric - val - 1; if pos + 2 > STAGE_FLUSH_LIM { out.try_extend_from_slice(&buf[..pos]).map_err(H3Error::from)?; pos = 0; } let pfx = if never { 0x60 } else { 0x40 }; if rel < 143 { push_short_idx_buf(&mut buf, &mut pos, rel as usize, pfx, 15); } else { if pos > 0 { out.try_extend_from_slice(&buf[..pos]).map_err(H3Error::from)?; pos = 0; } encode_prefixed_int_into(rel, 4, pfx, out)?; } }
                            _ => { let _ = push_str_buf(&mut buf, &mut pos, out, name, (3, 0x08, if never { 0x30 } else { 0x20 }), use_huff)?; }
                        }
                        let _ = push_str_buf(&mut buf, &mut pos, out, value, (7, 0x80, 0x00), use_huff)?;
                        Ok(())
                    })(),
                };
                if let Err(e) = step_res { return Self::rollback_err(out, start_len, e); }
            }
            if pos > 0 && let Err(e) = out.try_extend_from_slice(&buf[..pos]) { return Self::rollback_err(out, start_len, H3Error::from(e)); }
            Ok(out.len() - start_len)
        }
        #[inline(never)] fn encode_inner<'a, S: ByteSink + ?Sized, I: Iterator<Item = (&'a [u8], &'a [u8], IndexingMode)> + Clone>(&mut self, (stream_id, hdr_len): (Option<u64>, usize), headers: I, field_section_out: &mut S, encoder_stream_out: Option<&mut Vec<u8>>, framed_buf: Option<FramedBuf<'_>>, preplanned: Option<PrePlan<'_>>) -> Result<usize, H3Error> {
            let existing_st = stream_id.and_then(|sid| self.stream_refs.get(sid)); let tracking_full = stream_id.is_some() && (self.total_unacked_sections >= self.max_tracked_sections || existing_st.is_some_and(|st| st.len() >= MAX_TRACKED_SECTIONS_PER_STREAM));
            let (can_insert, announce_zero, max_ref_abs) = (!tracking_full && encoder_stream_out.is_some() && self.dynamic.capacity() > 0, self.needs_capacity_announcement() && self.dynamic.capacity() == 0, self.max_ref_abs(existing_st));
            if tracking_full || (!can_insert && (self.dynamic.insert_count() == 0 || max_ref_abs <= self.dynamic.dropped_count())) { let w = if let Some((fb, pm)) = framed_buf { self.encode_framed_static_only(headers, hdr_len, fb, pm, field_section_out)? } else { self.encode_static_only(headers, hdr_len, field_section_out)? }; if announce_zero && let Some(enc_out) = encoder_stream_out { self.ensure_capacity_announced(enc_out); } return Ok(w); }
            const TAG_SHIFT: u32 = 60; const NEVER_BIT: u64 = 1u64 << 59; const VAL_MASK: u64 = (1u64 << 59) - 1;
            let (mut stack_plan, mut heap_plan) = ([0u64; WARM_MAX_HEADERS], Vec::new());
            let (plans, start_idx, mut ric, mut min_ref): (&mut [u64], usize, u64, u64) = if let Some((pp, matched, pric, pmin)) = preplanned { (pp, matched, pric, pmin) } else if hdr_len <= stack_plan.len() { (&mut stack_plan[..hdr_len], 0, 0, u64::MAX) } else { heap_plan.resize(hdr_len, 0); (&mut heap_plan, 0, 0, u64::MAX) };
            let (mut sim_size, mut sim_dropped, mut sim_ic) = (self.dynamic.size(), self.dynamic.dropped_count(), self.dynamic.insert_count());
            let (mut stack_ops, mut stack_ops_len, mut heap_ops) = ([DeferredOp::None; 16], 0usize, Vec::<DeferredOp<'a>>::new()); let mut push_op = |op: DeferredOp<'a>| { if stack_ops_len < 16 { stack_ops[stack_ops_len] = op; stack_ops_len += 1; } else { heap_ops.push(op); } };
            for (slot, (name, value, raw_mode)) in plans[start_idx..].iter_mut().zip(headers.clone().skip(start_idx)) {
                let (mode, static_hit) = (effective_indexing_mode(name, raw_mode), static_lookup(name, value));
                if mode == IndexingMode::Indexed {
                    if let Some((s, true)) = static_hit { *slot = (1 << TAG_SHIFT) | (s as u64); continue; }
                    let pair_hash = fast_hash_pair(name, value);
                    if let Some(mut abs) = self.dynamic.find_exact_fast_hashed(pair_hash, name, value, max_ref_abs).filter(|&a| a >= sim_dropped) { if can_insert && self.dynamic.is_draining(abs) && sim_ic < max_ref_abs { let esz = name.len().saturating_add(value.len()).saturating_add(QPACK_ENTRY_OVERHEAD); if esz * 2 <= self.dynamic.capacity() && self.dynamic.sim_evict(esz, &mut sim_size, &mut sim_dropped, min_ref.min(abs)) { let na = sim_ic; sim_ic += 1; push_op(DeferredOp::Dup { rel_idx: na - abs - 1 }); abs = na; } }; (ric, min_ref, *slot) = (ric.max(abs + 1), min_ref.min(abs), (2 << TAG_SHIFT) | abs); continue; }
                    if can_insert { let (entry_size, mut try_size, mut try_drop) = (name.len().saturating_add(value.len()).saturating_add(QPACK_ENTRY_OVERHEAD), sim_size, sim_dropped); if self.dynamic.sim_evict(entry_size, &mut try_size, &mut try_drop, min_ref) { let dyn_rel = if static_hit.is_none() { self.dynamic.find_name_fast(name, u64::MAX).filter(|&na| na >= try_drop).and_then(|na| sim_ic.checked_sub(na + 1)) } else { None }; (sim_size, sim_dropped) = (try_size, try_drop); let abs = sim_ic; sim_ic += 1; push_op(if let Some((s, _)) = static_hit { DeferredOp::InsertStatic { s_idx: s as u8, name, val: value, hash: pair_hash } } else if let Some(rel) = dyn_rel { DeferredOp::InsertDyn { rel_idx: rel, name, val: value, hash: pair_hash } } else { DeferredOp::InsertLit { name, val: value, hash: pair_hash } }); if abs < max_ref_abs { (ric, min_ref, *slot) = (ric.max(abs + 1), min_ref.min(abs), (2 << TAG_SHIFT) | abs); continue; } }; if let Some((s, _)) = static_hit { *slot = (3 << TAG_SHIFT) | (s as u64); } continue; }
                }
                let nf = if mode == IndexingMode::NeverIndexed { NEVER_BIT } else { 0 }; *slot = if let Some((s, _)) = static_hit { (3 << TAG_SHIFT) | nf | (s as u64) } else if let Some(abs) = self.dynamic.find_name_fast(name, max_ref_abs).filter(|&a| a >= sim_dropped) { (ric, min_ref) = (ric.max(abs + 1), min_ref.min(abs)); (4 << TAG_SHIFT) | nf | abs } else { nf };
            }
            let (peer_cap, use_huff) = (self.peer_max_table_capacity, self.use_huffman);
            let written = if let Some((fb, pm)) = framed_buf { write_framed_via_stack(fb, pm, field_section_out, |sink| Self::emit_planned(plans, headers.clone(), ric, peer_cap, use_huff, sink))? } else { Self::emit_planned(plans, headers, ric, peer_cap, use_huff, field_section_out)? };
            if let Some(enc_out) = encoder_stream_out { if announce_zero || stack_ops_len > 0 { self.invalidate_dyn_sec(); self.ensure_capacity_announced(enc_out); }; for op in stack_ops[..stack_ops_len].iter().copied().chain(heap_ops) { match op { DeferredOp::None => {} DeferredOp::Dup { rel_idx } => { encode_encoder_instruction(&QpackEncoderInstruction::Duplicate(rel_idx), use_huff, enc_out); let _ = self.dynamic.insert_from_self(rel_idx, None); } DeferredOp::InsertStatic { s_idx, name, val, hash } => { let _ = self.dynamic.insert_unvalidated_hashed(name, val, hash); encode_prefixed_int(s_idx as u64, 6, 0xc0, enc_out); let _ = encode_string_prefixed(val, 7, 0x80, 0x00, use_huff, enc_out); } DeferredOp::InsertDyn { rel_idx, name, val, hash } => { let _ = self.dynamic.insert_unvalidated_hashed(name, val, hash); encode_prefixed_int(rel_idx, 6, 0x80, enc_out); let _ = encode_string_prefixed(val, 7, 0x80, 0x00, use_huff, enc_out); } DeferredOp::InsertLit { name, val, hash } => { let _ = self.dynamic.insert_unvalidated_hashed(name, val, hash); let _ = encode_string_prefixed(name, 5, 0x20, 0x40, use_huff, enc_out); let _ = encode_string_prefixed(val, 7, 0x80, 0x00, use_huff, enc_out); } } } }
            if let Some(sid) = stream_id.filter(|_| ric > 0) { let mut sec = SectionRef::new(ric); for &p in plans.iter() { if matches!(p >> TAG_SHIFT, 2 | 4) { sec.push(p & VAL_MASK); } } self.commit_pending(Some(PendingSectionRefs { stream_id: sid, ric, sec })); } Ok(written)
        }
    }
}
