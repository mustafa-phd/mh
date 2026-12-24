//! Transactional RFC 9204 QPACK encoder with RAII rollback, sensitive-header enforcement, and zero-copy staging.

use alloc::{boxed::Box, collections::VecDeque, vec::Vec};
use marbhttp_header_secure::{
    binary_http::{encode_string_prefixed, fast_hash_pair, IntMap},
    huffman as shared_huff, ByteSink, SliceSink,
};

use crate::{
    error::H3Error,
    qpack::{
        drain_decoder_stream, encode_encoder_instruction, encode_encoder_instruction_into, encode_prefixed_int, encode_prefixed_int_into, encode_required_insert_count, eq_bytes_fast, static_lookup, IndexingMode,
        QpackDecoderInstruction, QpackDynamicTable, QpackEncoderInstruction, QPACK_ENTRY_OVERHEAD, QPACK_STATIC_TABLE,
    },
};

compact_items! {
    const DEFAULT_MAX_TRACKED_SECTIONS: usize = 256; const MAX_TRACKED_SECTIONS_PER_STREAM: usize = 4; const INLINE_SECTION_REFS: usize = 8;
    const LIT_CACHE_SETS: usize = 64; const LIT_CACHE_KV_MAX: usize = 52; const LIT_CACHE_WIRE_MAX: usize = 64;
    #[inline(always)] const fn eq_ic(a: &[u8], b: &[u8]) -> bool { if a.len() != b.len() { return false; } let mut i = 0; while i < a.len() { if !a[i].eq_ignore_ascii_case(&b[i]) { return false; } i += 1; } true }
    #[inline(always)] const fn is_sensitive_header(name: &[u8]) -> bool { if name.is_empty() || name[0] == b':' { return false; } match name.len() { 6 => eq_ic(name, b"cookie"), 10 => eq_ic(name, b"set-cookie"), 13 => eq_ic(name, b"authorization"), 19 => eq_ic(name, b"proxy-authorization"), _ => false } }
    const STATIC_SENSITIVE_MASK: u128 = { let (mut m, mut i) = (0u128, 0usize); while i < QPACK_STATIC_TABLE.len() { if is_sensitive_header(QPACK_STATIC_TABLE[i].0) { m |= 1u128 << i; } i += 1; } m };
    #[inline(always)] fn effective_indexing_mode(name: &[u8], req: IndexingMode) -> IndexingMode { if is_sensitive_header(name) { IndexingMode::NeverIndexed } else { req } }
    #[inline(always)] const fn mode_key(mode: IndexingMode, use_huff: bool) -> u8 { (match mode { IndexingMode::Indexed => 0, IndexingMode::WithoutIndexing => 1, IndexingMode::NeverIndexed => 2 }) | (if use_huff { 4 } else { 0 }) }
    #[inline(always)] fn emit_indexed_6bit<S: ByteSink + ?Sized>(val: u64, prefix: u8, out: &mut S) -> Result<(), H3Error> { if val < 63 { out.try_push(prefix | (val as u8))?; Ok(()) } else { encode_prefixed_int_into(val, 6, prefix, out) } }
    #[inline(always)] fn emit_ric_and_zero_delta<S: ByteSink + ?Sized>(ric: u64, max_cap: usize, out: &mut S) -> Result<(), H3Error> {
        let enc_ric = encode_required_insert_count(ric, max_cap); if enc_ric < 255 { out.try_push(enc_ric as u8)?; } else { encode_prefixed_int_into(enc_ric, 8, 0x00, out)?; } out.try_push(0x00)?; Ok(())
    }

    #[derive(Clone, Debug)] struct SectionRef { ric: u64, inline_refs: [u64; INLINE_SECTION_REFS], inline_len: u8, extra_refs: Vec<u64> }
    #[derive(Clone, Debug, Default)] struct StreamRefState { first: Option<SectionRef>, more: VecDeque<SectionRef>, max_ric: u64 }
    struct PendingSectionRefs { stream_id: u64, ric: u64, sec: SectionRef }
    impl SectionRef {
        #[inline(always)] fn new(ric: u64) -> Self { Self { ric, inline_refs: [0; INLINE_SECTION_REFS], inline_len: 0, extra_refs: Vec::new() } }
        #[inline(always)] fn push(&mut self, abs: u64) { let l = self.inline_len as usize; if l < INLINE_SECTION_REFS { self.inline_refs[l] = abs; self.inline_len = (l + 1) as u8; } else { self.extra_refs.push(abs); } }
        #[inline(always)] fn add_all_refs(&self, d: &mut QpackDynamicTable) { for &a in &self.inline_refs[..self.inline_len as usize] { d.add_ref(a); } for &a in &self.extra_refs { d.add_ref(a); } }
        #[inline(always)] fn release_all(self, d: &mut QpackDynamicTable) { for &a in &self.inline_refs[..self.inline_len as usize] { d.release_ref(a); } for a in self.extra_refs { d.release_ref(a); } }
    }
    impl StreamRefState {
        #[inline(always)] fn len(&self) -> usize { usize::from(self.first.is_some()) + self.more.len() }
        #[inline(always)] fn is_empty(&self) -> bool { self.first.is_none() }
        #[inline(always)] fn push_back(&mut self, sec: SectionRef) { if self.first.is_none() { self.first = Some(sec); } else { self.more.push_back(sec); } }
        #[inline(always)] fn pop_front(&mut self) -> Option<SectionRef> { let sec = self.first.take()?; if !self.more.is_empty() { self.first = self.more.pop_front(); } Some(sec) }
        #[inline(always)] fn recompute_max_ric(&self) -> u64 { self.more.iter().fold(self.first.as_ref().map_or(0, |s| s.ric), |m, s| m.max(s.ric)) }
    }

    #[repr(C, align(64))] #[derive(Clone, Debug)] struct LitSlot { hash: u64, name_len: u8, val_len: u8, wire_len: u8, key_flags: u8, kv: [u8; LIT_CACHE_KV_MAX], wire: [u8; LIT_CACHE_WIRE_MAX] }
    #[derive(Clone, Debug)] struct EncodeLitCache { slots: [LitSlot; LIT_CACHE_SETS * 2], stage: [u8; 320] }
    impl EncodeLitCache { const EMPTY_SLOT: LitSlot = LitSlot { hash: 0, name_len: 0, val_len: 0, wire_len: 0, key_flags: 0xff, kv: [0; LIT_CACHE_KV_MAX], wire: [0; LIT_CACHE_WIRE_MAX] }; #[cold] #[inline(never)] fn new() -> Self { Self { slots: [Self::EMPTY_SLOT; LIT_CACHE_SETS * 2], stage: [0u8; 320] } } }
    #[inline(always)] fn push_short_idx_buf(buf: &mut [u8; 320], pos: &mut usize, idx: usize, pfx: u8, max1: usize) { if idx < max1 { buf[*pos] = pfx | (idx as u8); *pos += 1; } else { (buf[*pos], buf[*pos + 1], *pos) = (pfx | (max1 as u8), (idx - max1) as u8, *pos + 2); } }
    #[inline(always)] fn push_str_buf<S: ByteSink + ?Sized>(buf: &mut [u8; 320], pos: &mut usize, out: &mut S, input: &[u8], (prefix_bits, h_bit, pfx): (u8, u8, u8), use_huff: bool) -> Result<bool, H3Error> {
        let (mask, lim) = ((1usize << prefix_bits) - 1, 256usize);
        if input.len() < mask { let mut flushed = false; if *pos + 1 + input.len() > lim { out.try_extend_from_slice(&buf[..*pos])?; *pos = 0; flushed = true; } let p = *pos; if use_huff && input.len() > 1 && let Some(hlen) = shared_huff::huffman_encode_into_slice(input, &mut buf[p + 1..p + input.len()]) { (buf[p], *pos) = (pfx | h_bit | (hlen as u8), p + 1 + hlen); return Ok(flushed); } buf[p] = pfx | (input.len() as u8); buf[p + 1..p + 1 + input.len()].copy_from_slice(input); *pos = p + 1 + input.len(); return Ok(flushed); }
        if input.len() < mask + 128 && 2 + input.len() <= lim { let mut flushed = false; if *pos + 2 + input.len() > lim { out.try_extend_from_slice(&buf[..*pos])?; *pos = 0; flushed = true; } let p = *pos; if use_huff && input.len() > 1 && let Some(hlen) = shared_huff::huffman_encode_into_slice(input, &mut buf[p + 2..p + 1 + input.len()]) { if hlen >= mask { (buf[p], buf[p + 1], *pos) = (pfx | h_bit | (mask as u8), (hlen - mask) as u8, p + 2 + hlen); } else { buf[p] = pfx | h_bit | (hlen as u8); buf.copy_within(p + 2..p + 2 + hlen, p + 1); *pos = p + 1 + hlen; } return Ok(flushed); } (buf[p], buf[p + 1]) = (pfx | (mask as u8), (input.len() - mask) as u8); buf[p + 2..p + 2 + input.len()].copy_from_slice(input); *pos = p + 2 + input.len(); return Ok(flushed); }
        if *pos > 0 { out.try_extend_from_slice(&buf[..*pos])?; *pos = 0; } encode_string_prefixed(input, prefix_bits, h_bit, pfx, use_huff, out).map_err(H3Error::from)?; Ok(true)
    }

    struct EncoderTx<'a, 'e> { enc: &'a mut QpackEncoder, enc_out: Option<&'e mut Vec<u8>>, enc_start: usize, dyn_backup: Option<(QpackDynamicTable, usize)>, unbounded: bool, committed: bool }
    impl<'a, 'e> EncoderTx<'a, 'e> {
        #[inline(always)] fn new(enc: &'a mut QpackEncoder, enc_out: Option<&'e mut Vec<u8>>, unbounded: bool) -> Self { Self { enc_start: enc_out.as_ref().map_or(0, |v| v.len()), enc, enc_out, dyn_backup: None, unbounded, committed: false } }
        #[inline] fn checkpoint_dynamic(&mut self) { if !self.unbounded && self.dyn_backup.is_none() { self.dyn_backup = Some((self.enc.dynamic.clone(), self.enc.announced_capacity)); } }
        #[inline] fn ensure_capacity_announced(&mut self) { if self.enc.needs_capacity_announcement() && self.enc_out.is_some() { self.checkpoint_dynamic(); let (cap, huff) = (self.enc.dynamic.capacity(), self.enc.use_huffman); if let Some(out) = self.enc_out.as_deref_mut() { encode_encoder_instruction(&QpackEncoderInstruction::SetDynamicTableCapacity(cap as u64), huff, out); } self.enc.announced_capacity = cap; } }
        #[inline(always)] fn commit(mut self, pending: Option<PendingSectionRefs>) { self.committed = true; if let Some(p) = pending { p.sec.add_all_refs(&mut self.enc.dynamic); self.enc.record_section_refs(p.stream_id, p.ric, p.sec); } }
    }
    impl Drop for EncoderTx<'_, '_> {
        #[inline] fn drop(&mut self) { if !self.committed { if let Some((d, a)) = self.dyn_backup.take() { (self.enc.dynamic, self.enc.announced_capacity) = (d, a); }
            if let Some(out) = self.enc_out.as_deref_mut() { out.truncate(self.enc_start); } } }
    }

    /// RFC 9204 QPACK encoder with static/dynamic tables, O(1) KRC/blocked-stream gating, reference tracking, and Huffman compression.
    #[derive(Clone, Debug)] pub struct QpackEncoder {
        dynamic: QpackDynamicTable, peer_max_table_capacity: usize, use_huffman: bool, announced_capacity: usize, known_received_count: u64, max_blocked_streams: u64,
        max_tracked_sections: usize, total_unacked_sections: usize, stream_refs: IntMap<StreamRefState>, blocked_streams_count: u64, ric_buckets: Vec<(u64, u64)>, lit_cache: Option<Box<EncodeLitCache>>,
    }
}

impl QpackEncoder {
    pub_getters! {
        "Returns a reference to the encoder's [`QpackDynamicTable`]." => pub const fn dynamic_table(&self) -> &QpackDynamicTable { &self.dynamic };
        "Returns the peer decoder's advertised `SETTINGS_QPACK_MAX_TABLE_CAPACITY` used for RFC 9204 §4.5.1.1 RIC encoding." => pub const fn peer_max_table_capacity(&self) -> usize { self.peer_max_table_capacity };
        "Returns the peer's Known Received Count (RFC 9204 §2.1.4)." => pub const fn known_received_count(&self) -> u64 { self.known_received_count };
        "Returns the configured peer `SETTINGS_QPACK_BLOCKED_STREAMS` limit." => pub const fn max_blocked_streams(&self) -> u64 { self.max_blocked_streams };
        "Returns the configured maximum total unacknowledged sections tracked across streams." => pub const fn max_tracked_sections(&self) -> usize { self.max_tracked_sections };
        "Returns the total number of unacknowledged field sections currently tracked across all streams." => pub const fn unacked_section_count(&self) -> usize { self.total_unacked_sections };
        "Returns `true` if any unacknowledged field sections are currently tracked." => pub const fn has_tracked_sections(&self) -> bool { self.total_unacked_sections > 0 };
        "Returns the number of tracked streams currently referencing entries above `known_received_count` in O(1)." => pub const fn potentially_blocked_stream_count(&self) -> u64 { self.blocked_streams_count };
    }
    pub_getters! {
        "Encodes `headers` into `field_section_out`, optionally appending dynamic-table insertions to `encoder_stream_out`." => pub fn encode_field_section(&mut self, headers: &[(&[u8], &[u8])], field_section_out: &mut Vec<u8>, encoder_stream_out: Option<&mut Vec<u8>>) { let _ = self.encode_field_section_into(headers, field_section_out, encoder_stream_out); };
        "Encodes `headers` for `stream_id` with dynamic-table reference tracking." => pub fn encode_field_section_for_stream(&mut self, stream_id: u64, headers: &[(&[u8], &[u8])], field_section_out: &mut Vec<u8>, encoder_stream_out: Option<&mut Vec<u8>>) { let _ = self.encode_field_section_for_stream_into(stream_id, headers, field_section_out, encoder_stream_out); };
        "Encodes `headers` with per-header [`IndexingMode`] controls (including `NeverIndexed` `N = 1`)." => pub fn encode_field_section_with_modes(&mut self, headers: &[(&[u8], &[u8], IndexingMode)], field_section_out: &mut Vec<u8>, encoder_stream_out: Option<&mut Vec<u8>>) { let _ = self.encode_field_section_with_modes_into(headers, field_section_out, encoder_stream_out); };
        "Encodes `headers` for `stream_id` with both per-header [`IndexingMode`] and dynamic-table reference tracking." => pub fn encode_field_section_for_stream_with_modes(&mut self, stream_id: u64, headers: &[(&[u8], &[u8], IndexingMode)], field_section_out: &mut Vec<u8>, encoder_stream_out: Option<&mut Vec<u8>>) { let _ = self.encode_field_section_for_stream_with_modes_into(stream_id, headers, field_section_out, encoder_stream_out); };
    }
    compact_items! {
        /// Creates a new [`QpackEncoder`] with `max_table_capacity` (`0` for static+literal only) and optional Huffman.
        #[inline] pub fn new(max_table_capacity: usize, use_huffman: bool) -> Self { Self { dynamic: QpackDynamicTable::new(max_table_capacity), peer_max_table_capacity: max_table_capacity, use_huffman, announced_capacity: 0, known_received_count: 0, max_blocked_streams: u64::MAX, max_tracked_sections: DEFAULT_MAX_TRACKED_SECTIONS, total_unacked_sections: 0, stream_refs: IntMap::new(), blocked_streams_count: 0, ric_buckets: Vec::new(), lit_cache: None } }
        #[inline] pub(crate) const fn needs_capacity_announcement(&self) -> bool { self.announced_capacity != self.dynamic.capacity() }
        #[inline(always)] const fn is_static_only(&self) -> bool { self.dynamic.capacity() == 0 && self.dynamic.insert_count() == 0 && !self.needs_capacity_announcement() }
        #[inline] fn ensure_capacity_announced(&mut self, out: &mut Vec<u8>) { if self.announced_capacity != self.dynamic.capacity() { encode_encoder_instruction(&QpackEncoderInstruction::SetDynamicTableCapacity(self.dynamic.capacity() as u64), self.use_huffman, out); self.announced_capacity = self.dynamic.capacity(); } }
        /// Configures the encoder's dynamic table maximum capacity (RFC 9204 §3.2.2 leaves capacity unchanged if shrinking would evict referenced entries).
        pub fn set_max_table_capacity(&mut self, max_capacity: usize, encoder_stream_out: Option<&mut Vec<u8>>) { if (self.dynamic.max_capacity() == max_capacity && self.dynamic.capacity() == max_capacity) || self.dynamic.try_set_max_capacity(max_capacity) { self.peer_max_table_capacity = max_capacity; if let Some(out) = encoder_stream_out { self.ensure_capacity_announced(out); } } }
        /// Configures the peer decoder's advertised `SETTINGS_QPACK_MAX_TABLE_CAPACITY` for RFC 9204 §4.5.1.1 RIC encoding without raising the local usable table cap.
        #[inline] pub fn set_peer_max_table_capacity(&mut self, peer_max_capacity: usize) { self.peer_max_table_capacity = peer_max_capacity; }
        /// Emits an RFC 9204 §4.3.4 `Duplicate` instruction for an existing dynamic table entry at `abs_idx` into any [`ByteSink`].
        pub fn duplicate<S: ByteSink + ?Sized>(&mut self, abs_idx: u64, encoder_stream_out: &mut S) -> Result<u64, H3Error> {
            let (name, value) = self.dynamic.get_absolute(abs_idx).ok_or(H3Error::QpackEncoderStreamError)?;
            let entry_size = name.len().saturating_add(value.len()).saturating_add(QPACK_ENTRY_OVERHEAD);
            bail_if!(entry_size > self.dynamic.capacity() || self.dynamic.would_evict(entry_size, abs_idx), H3Error::QpackEncoderStreamError);
            let rel_idx = self.dynamic.insert_count().checked_sub(abs_idx + 1).ok_or(H3Error::QpackEncoderStreamError)?;
            let (mut tmp, announce) = ([0u8; 32], self.announced_capacity != self.dynamic.capacity()); let mut sink = SliceSink::new(&mut tmp);
            if announce { encode_encoder_instruction_into(&QpackEncoderInstruction::SetDynamicTableCapacity(self.dynamic.capacity() as u64), self.use_huffman, &mut sink)?; }
            encode_encoder_instruction_into(&QpackEncoderInstruction::Duplicate(rel_idx), self.use_huffman, &mut sink)?;
            encoder_stream_out.try_extend_from_slice(sink.as_slice())?; if announce { self.announced_capacity = self.dynamic.capacity(); }
            self.dynamic.insert_from_self(rel_idx, None)
        }
        /// Configures the peer's `SETTINGS_QPACK_BLOCKED_STREAMS` limit for RFC 9204 §2.1.2 KRC gating.
        #[inline] pub fn set_max_blocked_streams(&mut self, max_blocked_streams: u64) { self.max_blocked_streams = max_blocked_streams; }
        /// Configures the maximum total unacknowledged field sections tracked in `stream_refs` before falling back to `RIC = 0`.
        #[inline] pub fn set_max_tracked_sections(&mut self, max_tracked_sections: usize) { self.max_tracked_sections = max_tracked_sections; }
        #[inline] fn update_blocked_bucket(&mut self, old_max: u64, new_max: u64) {
            let krc = self.known_received_count;
            if old_max > krc { self.blocked_streams_count = self.blocked_streams_count.saturating_sub(1); if let Ok(i) = self.ric_buckets.binary_search_by(|&(r, _)| old_max.cmp(&r)) { self.ric_buckets[i].1 -= 1; if self.ric_buckets[i].1 == 0 { self.ric_buckets.remove(i); } } }
            if new_max > krc { self.blocked_streams_count += 1; match self.ric_buckets.binary_search_by(|&(r, _)| new_max.cmp(&r)) { Ok(i) => self.ric_buckets[i].1 += 1, Err(i) => self.ric_buckets.insert(i, (new_max, 1)) } }
        }
        #[inline] fn advance_krc(&mut self, new_krc: u64) { if new_krc <= self.known_received_count { return; } self.known_received_count = new_krc; while let Some(&(ric, cnt)) = self.ric_buckets.last() { if ric > new_krc { break; } self.ric_buckets.pop(); self.blocked_streams_count = self.blocked_streams_count.saturating_sub(cnt); } }
        #[inline] fn record_section_refs(&mut self, sid: u64, ric: u64, sec: SectionRef) { let (old_max, new_max) = { let st = self.stream_refs.get_or_insert_with(sid, StreamRefState::default); let om = st.max_ric; st.push_back(sec); st.max_ric = om.max(ric); (om, st.max_ric) }; if new_max != old_max { self.update_blocked_bucket(old_max, new_max); } self.total_unacked_sections += 1; }
        /// Applies a single RFC 9204 §4.4 [`QpackDecoderInstruction`] from the peer's decoder stream in O(log B) over distinct RIC buckets.
        pub fn apply_decoder_instruction(&mut self, inst: QpackDecoderInstruction) -> Result<(), H3Error> {
            match inst {
                QpackDecoderInstruction::SectionAck(stream_id) => {
                    let (sec, old_max, new_max, remove_stream) = { let st = self.stream_refs.get_mut(stream_id).ok_or(H3Error::QpackDecoderStreamError)?; let sec = st.pop_front().ok_or(H3Error::QpackDecoderStreamError)?; let (om, nm) = (st.max_ric, st.recompute_max_ric()); st.max_ric = nm; (sec, om, nm, st.is_empty()) };
                    if remove_stream { self.stream_refs.remove(stream_id); } self.total_unacked_sections = self.total_unacked_sections.saturating_sub(1);
                    if old_max != new_max { self.update_blocked_bucket(old_max, new_max); } let ric = sec.ric; sec.release_all(&mut self.dynamic); self.advance_krc(ric);
                }
                QpackDecoderInstruction::StreamCancellation(stream_id) => if let Some(st) = self.stream_refs.remove(stream_id) {
                    self.total_unacked_sections = self.total_unacked_sections.saturating_sub(st.len()); if st.max_ric > 0 { self.update_blocked_bucket(st.max_ric, 0); }
                    if let Some(sec) = st.first { sec.release_all(&mut self.dynamic); } for sec in st.more { sec.release_all(&mut self.dynamic); }
                },
                QpackDecoderInstruction::InsertCountIncrement(inc) => { bail_if!(inc == 0, H3Error::QpackDecoderStreamError); let next = self.known_received_count.checked_add(inc).ok_or(H3Error::QpackDecoderStreamError)?; bail_if!(next > self.dynamic.insert_count(), H3Error::QpackDecoderStreamError); self.advance_krc(next); }
            }
            Ok(())
        }
        /// Decodes and applies all complete RFC 9204 §4.4 decoder stream instructions in `buf`, returning bytes consumed.
        pub fn feed_decoder_stream(&mut self, buf: &[u8]) -> Result<usize, H3Error> { drain_decoder_stream(buf, |inst| self.apply_decoder_instruction(inst)) }
        #[inline(always)] fn run_tx<F: FnOnce(&mut EncoderTx<'_, '_>) -> Result<(usize, Option<PendingSectionRefs>), H3Error>>(&mut self, encoder_stream_out: Option<&mut Vec<u8>>, unbounded: bool, f: F) -> Result<usize, H3Error> { let mut tx = EncoderTx::new(self, encoder_stream_out, unbounded); let (written, pending) = f(&mut tx)?; tx.commit(pending); Ok(written) }
        #[inline(always)] fn try_warm_fast<S: ByteSink + ?Sized>(&mut self, stream_id: Option<u64>, headers: &[(&[u8], &[u8])], field_section_out: &mut S, has_enc_stream: bool) -> Option<Result<usize, H3Error>> {
            if self.dynamic.is_empty() || headers.len() > 16 || self.needs_capacity_announcement() || (stream_id.is_some() && self.total_unacked_sections >= self.max_tracked_sections) { return None; }
            let res = self.try_encode_warm_indexed_inner(stream_id, headers, field_section_out, has_enc_stream)?;
            Some(res.map(|(w, pending)| { if let Some(p) = pending { p.sec.add_all_refs(&mut self.dynamic); self.record_section_refs(p.stream_id, p.ric, p.sec); } w }))
        }
        /// Encodes `headers` into any [`ByteSink`], returning bytes written, and optionally appends dynamic-table insertions to `encoder_stream_out`.
        #[inline] pub fn encode_field_section_into<S: ByteSink + ?Sized>(&mut self, headers: &[(&[u8], &[u8])], field_section_out: &mut S, encoder_stream_out: Option<&mut Vec<u8>>) -> Result<usize, H3Error> {
            if self.is_static_only() { return self.encode_static_only(headers.iter().map(|&(n, v)| (n, v, IndexingMode::Indexed)), headers.len(), field_section_out); }
            if let Some(res) = self.try_warm_fast(None, headers, field_section_out, encoder_stream_out.is_some()) { return res; }
            self.run_tx(encoder_stream_out, field_section_out.is_unbounded(), |tx| Self::encode_inner_tx(tx, None, headers.iter().map(|&(n, v)| (n, v, effective_indexing_mode(n, IndexingMode::Indexed))), headers.len(), field_section_out))
        }
        /// Encodes `headers` for `stream_id` into any [`ByteSink`] with dynamic-table reference tracking, returning bytes written.
        #[inline] pub fn encode_field_section_for_stream_into<S: ByteSink + ?Sized>(&mut self, stream_id: u64, headers: &[(&[u8], &[u8])], field_section_out: &mut S, encoder_stream_out: Option<&mut Vec<u8>>) -> Result<usize, H3Error> {
            if self.is_static_only() { return self.encode_static_only(headers.iter().map(|&(n, v)| (n, v, IndexingMode::Indexed)), headers.len(), field_section_out); }
            if let Some(res) = self.try_warm_fast(Some(stream_id), headers, field_section_out, encoder_stream_out.is_some()) { return res; }
            self.run_tx(encoder_stream_out, field_section_out.is_unbounded(), |tx| Self::encode_inner_tx(tx, Some(stream_id), headers.iter().map(|&(n, v)| (n, v, effective_indexing_mode(n, IndexingMode::Indexed))), headers.len(), field_section_out))
        }
        /// Encodes `headers` with per-header [`IndexingMode`] controls into any [`ByteSink`], returning bytes written.
        #[inline] pub fn encode_field_section_with_modes_into<S: ByteSink + ?Sized>(&mut self, headers: &[(&[u8], &[u8], IndexingMode)], field_section_out: &mut S, encoder_stream_out: Option<&mut Vec<u8>>) -> Result<usize, H3Error> { if self.is_static_only() { return self.encode_static_only(headers.iter().copied(), headers.len(), field_section_out); } self.run_tx(encoder_stream_out, field_section_out.is_unbounded(), |tx| Self::encode_inner_tx(tx, None, headers.iter().copied(), headers.len(), field_section_out)) }
        /// Encodes `headers` for `stream_id` with per-header [`IndexingMode`] controls and reference tracking into any [`ByteSink`], returning bytes written.
        #[inline] pub fn encode_field_section_for_stream_with_modes_into<S: ByteSink + ?Sized>(&mut self, stream_id: u64, headers: &[(&[u8], &[u8], IndexingMode)], field_section_out: &mut S, encoder_stream_out: Option<&mut Vec<u8>>) -> Result<usize, H3Error> { if self.is_static_only() { return self.encode_static_only(headers.iter().copied(), headers.len(), field_section_out); } self.run_tx(encoder_stream_out, field_section_out.is_unbounded(), |tx| Self::encode_inner_tx(tx, Some(stream_id), headers.iter().copied(), headers.len(), field_section_out)) }
        #[inline] fn encode_framed_static_only<'a, S: ByteSink + ?Sized, I: Iterator<Item = (&'a [u8], &'a [u8], IndexingMode)> + Clone>(&mut self, headers: I, hdr_len: usize, hdr_buf: &mut Vec<u8>, out: &mut S) -> Result<usize, H3Error> {
            let mut stack = [0u8; 256];
            if let Ok(n) = self.encode_static_only(headers.clone(), hdr_len, &mut SliceSink::new(&mut stack[3..])) { let start = if n <= 63 { (stack[1], stack[2]) = (0x01, n as u8); 1 } else { let b = ((n as u16) | 0x4000).to_be_bytes(); (stack[0], stack[1], stack[2]) = (0x01, b[0], b[1]); 0 }; out.try_extend_from_slice(&stack[start..3 + n])?; return Ok(3 + n - start); }
            hdr_buf.clear(); self.encode_static_only(headers, hdr_len, hdr_buf)?; crate::frame::encode_h3_frame(&crate::frame::H3Frame::Headers { encoded_field_section: hdr_buf }, out)
        }
        #[inline] pub(crate) fn encode_framed_headers<S: ByteSink + ?Sized>(&mut self, stream_id: u64, headers: &[(&[u8], &[u8])], hdr_buf: &mut Vec<u8>, out: &mut S, encoder_stream_out: Option<&mut Vec<u8>>) -> Result<usize, H3Error> {
            if self.is_static_only() { return self.encode_framed_static_only(headers.iter().map(|&(n, v)| (n, v, IndexingMode::Indexed)), headers.len(), hdr_buf, out); }
            hdr_buf.clear();
            self.run_tx(encoder_stream_out, out.is_unbounded(), |tx| { let (_, p) = if !tx.enc.dynamic.is_empty() && headers.len() <= 16 && !tx.enc.needs_capacity_announcement() && tx.enc.total_unacked_sections < tx.enc.max_tracked_sections && let Some(res) = tx.enc.try_encode_warm_indexed_inner(Some(stream_id), headers, hdr_buf, tx.enc_out.is_some()) { res? } else { Self::encode_inner_tx(tx, Some(stream_id), headers.iter().map(|&(n, v)| (n, v, effective_indexing_mode(n, IndexingMode::Indexed))), headers.len(), hdr_buf)? }; Ok((crate::frame::encode_h3_frame(&crate::frame::H3Frame::Headers { encoded_field_section: hdr_buf }, out)?, p)) })
        }
        #[inline] pub(crate) fn encode_framed_headers_with_modes<S: ByteSink + ?Sized>(&mut self, stream_id: u64, headers: &[(&[u8], &[u8], IndexingMode)], hdr_buf: &mut Vec<u8>, out: &mut S, encoder_stream_out: Option<&mut Vec<u8>>) -> Result<usize, H3Error> { if self.is_static_only() { return self.encode_framed_static_only(headers.iter().copied(), headers.len(), hdr_buf, out); } hdr_buf.clear(); self.run_tx(encoder_stream_out, out.is_unbounded(), |tx| { let (_, p) = Self::encode_inner_tx(tx, Some(stream_id), headers.iter().copied(), headers.len(), hdr_buf)?; Ok((crate::frame::encode_h3_frame(&crate::frame::H3Frame::Headers { encoded_field_section: hdr_buf }, out)?, p)) }) }
        #[inline(always)] fn try_encode_warm_indexed_inner<S: ByteSink + ?Sized>(&self, stream_id: Option<u64>, headers: &[(&[u8], &[u8])], field_section_out: &mut S, has_enc_stream: bool) -> Option<Result<(usize, Option<PendingSectionRefs>), H3Error>> {
            let existing_st = stream_id.and_then(|sid| self.stream_refs.get(sid)); if existing_st.is_some_and(|st| st.len() >= MAX_TRACKED_SECTIONS_PER_STREAM) { return None; }
            let max_ref_abs = if self.max_blocked_streams == u64::MAX || (self.max_blocked_streams > 0 && (existing_st.is_some_and(|st| st.max_ric > self.known_received_count) || self.blocked_streams_count < self.max_blocked_streams)) { u64::MAX } else { self.known_received_count };
            let drain_before = if has_enc_stream && self.dynamic.len() >= 4 && self.dynamic.size().saturating_mul(4) >= self.dynamic.capacity().saturating_mul(3) { self.dynamic.dropped_count() + ((self.dynamic.len() as u64) >> 2) } else { 0 };
            const STATIC_BIT: u64 = 1u64 << 63; let mut plans = [0u64; 16];
            let ric = self.dynamic.plan_warm_headers(headers, &mut plans, max_ref_abs, drain_before, STATIC_SENSITIVE_MASK)?;
            let (enc_ric, mut fast_written) = (encode_required_insert_count(ric, self.peer_max_table_capacity), None);
            if enc_ric < 255 {
                let (mut buf, mut pos, mut ok) = ([0u8; 36], 2usize, true); (buf[0], buf[1]) = (enc_ric as u8, 0);
                for &p in &plans[..headers.len()] {
                    let (v, pfx) = if (p & STATIC_BIT) != 0 { (p & !STATIC_BIT, 0xc0u8) } else { (ric - p - 1, 0x80u8) };
                    if v < 63 { buf[pos] = pfx | (v as u8); pos += 1; } else if v < 191 { (buf[pos], buf[pos + 1], pos) = (pfx | 63, (v - 63) as u8, pos + 2); } else { ok = false; break; }
                }
                if ok { fast_written = Some(field_section_out.try_extend_from_slice(&buf[..pos]).map(|()| pos).map_err(H3Error::from)); }
            }
            let written = match fast_written.unwrap_or_else(|| crate::write_atomic(field_section_out, |out| {
                out.reserve(headers.len() * 2 + 4); emit_ric_and_zero_delta(ric, self.peer_max_table_capacity, out)?;
                for &p in &plans[..headers.len()] { if (p & STATIC_BIT) != 0 { emit_indexed_6bit(p & !STATIC_BIT, 0xc0, out)?; } else { emit_indexed_6bit(ric - p - 1, 0x80, out)?; } } Ok(())
            })) { Ok(n) => n, Err(e) => return Some(Err(e)) };
            let pending = stream_id.filter(|_| ric > 0).map(|sid| { let mut sec = SectionRef::new(ric); for &p in &plans[..headers.len()] { if (p & STATIC_BIT) == 0 { sec.push(p); } } PendingSectionRefs { stream_id: sid, ric, sec } });
            Some(Ok((written, pending)))
        }
        #[cold] #[inline(never)] fn alloc_lit_cache(&mut self) -> &mut EncodeLitCache { self.lit_cache.insert(Box::new(EncodeLitCache::new())) }
        #[inline] fn encode_static_only<'a, S: ByteSink + ?Sized, I: Iterator<Item = (&'a [u8], &'a [u8], IndexingMode)>>(&mut self, headers: I, _hdr_len: usize, field_section_out: &mut S) -> Result<usize, H3Error> {
            let use_huff = self.use_huffman; if self.lit_cache.is_none() { self.alloc_lit_cache(); } let cache = self.lit_cache.as_deref_mut().unwrap();
            crate::write_atomic(field_section_out, |out| {
                let (buf, slots, mut pos) = (&mut cache.stage, &mut cache.slots, 2usize); (buf[0], buf[1]) = (0, 0);
                for (name, value, raw_mode) in headers {
                    let (nl, vl) = (name.len(), value.len());
                    if nl + vl <= LIT_CACHE_KV_MAX {
                        let (h, kf) = (fast_hash_pair(name, value), mode_key(raw_mode, use_huff)); let base = (((h >> 24) as usize) & (LIT_CACHE_SETS - 1)) << 1; let s0 = &slots[base];
                        let hit = if s0.hash == h && s0.key_flags == kf && (s0.name_len as usize) == nl && (s0.val_len as usize) == vl && eq_bytes_fast(&s0.kv[..nl], name) && eq_bytes_fast(&s0.kv[nl..nl + vl], value) { Some(s0) }
                        else { let s1 = &slots[base + 1]; if s1.hash == h && s1.key_flags == kf && (s1.name_len as usize) == nl && (s1.val_len as usize) == vl && eq_bytes_fast(&s1.kv[..nl], name) && eq_bytes_fast(&s1.kv[nl..nl + vl], value) { Some(s1) } else { None } };
                        if let Some(s) = hit { let wl = s.wire_len as usize; if pos + wl > 256 { out.try_extend_from_slice(&buf[..pos])?; pos = 0; } buf[pos..pos + 32].copy_from_slice(&s.wire[..32]); if wl > 32 { buf[pos + 32..pos + 64].copy_from_slice(&s.wire[32..64]); } pos += wl; continue; }
                        if pos + 96 > 256 { out.try_extend_from_slice(&buf[..pos])?; pos = 0; } let (start, mode) = (pos, effective_indexing_mode(name, raw_mode)); let never = mode == IndexingMode::NeverIndexed;
                        let flushed = match static_lookup(name, value) {
                            Some((s_idx, true)) if mode == IndexingMode::Indexed => { push_short_idx_buf(buf, &mut pos, s_idx, 0xc0, 63); false }
                            Some((s_idx, _)) => { push_short_idx_buf(buf, &mut pos, s_idx, if never { 0x70 } else { 0x50 }, 15); push_str_buf(buf, &mut pos, out, value, (7, 0x80, 0x00), use_huff)? }
                            None => { let f1 = push_str_buf(buf, &mut pos, out, name, (3, 0x08, if never { 0x30 } else { 0x20 }), use_huff)?; push_str_buf(buf, &mut pos, out, value, (7, 0x80, 0x00), use_huff)? || f1 }
                        };
                        if !flushed && pos - start <= LIT_CACHE_WIRE_MAX { let wl = pos - start; slots.swap(base, base + 1); let slot = &mut slots[base]; (slot.hash, slot.name_len, slot.val_len, slot.wire_len, slot.key_flags) = (h, nl as u8, vl as u8, wl as u8, kf); slot.kv[..nl].copy_from_slice(name); slot.kv[nl..nl + vl].copy_from_slice(value); slot.wire[..wl].copy_from_slice(&buf[start..pos]); }
                        continue;
                    }
                    let mode = effective_indexing_mode(name, raw_mode); let never = mode == IndexingMode::NeverIndexed;
                    match static_lookup(name, value) {
                        Some((s_idx, true)) if mode == IndexingMode::Indexed => { if pos + 2 > 256 { out.try_extend_from_slice(&buf[..pos])?; pos = 0; } push_short_idx_buf(buf, &mut pos, s_idx, 0xc0, 63); }
                        Some((s_idx, _)) => { if pos + 2 > 256 { out.try_extend_from_slice(&buf[..pos])?; pos = 0; } push_short_idx_buf(buf, &mut pos, s_idx, if never { 0x70 } else { 0x50 }, 15); push_str_buf(buf, &mut pos, out, value, (7, 0x80, 0x00), use_huff)?; }
                        None => { push_str_buf(buf, &mut pos, out, name, (3, 0x08, if never { 0x30 } else { 0x20 }), use_huff)?; push_str_buf(buf, &mut pos, out, value, (7, 0x80, 0x00), use_huff)?; }
                    }
                }
                if pos > 0 { out.try_extend_from_slice(&buf[..pos])?; } Ok(())
            })
        }
        #[inline] fn encode_inner_tx<'a, S: ByteSink + ?Sized, I: Iterator<Item = (&'a [u8], &'a [u8], IndexingMode)> + Clone>(tx: &mut EncoderTx<'_, '_>, stream_id: Option<u64>, headers: I, hdr_len: usize, field_section_out: &mut S) -> Result<(usize, Option<PendingSectionRefs>), H3Error> {
            let tracking_full = stream_id.is_some_and(|sid| tx.enc.total_unacked_sections >= tx.enc.max_tracked_sections || tx.enc.stream_refs.get(sid).is_some_and(|st| st.len() >= MAX_TRACKED_SECTIONS_PER_STREAM));
            let can_insert = !tracking_full && tx.enc_out.is_some() && tx.enc.dynamic.capacity() > 0;
            if tx.enc.needs_capacity_announcement() && tx.enc.dynamic.capacity() == 0 { tx.ensure_capacity_announced(); }
            if tracking_full || (!can_insert && tx.enc.dynamic.insert_count() == 0) { return Ok((tx.enc.encode_static_only(headers, hdr_len, field_section_out)?, None)); }
            let can_block = tx.enc.max_blocked_streams == u64::MAX || (tx.enc.max_blocked_streams > 0 && (stream_id.is_some_and(|sid| tx.enc.stream_refs.get(sid).is_some_and(|st| st.max_ric > tx.enc.known_received_count)) || tx.enc.blocked_streams_count < tx.enc.max_blocked_streams));
            let max_ref_abs = if can_block { u64::MAX } else { tx.enc.known_received_count };
            if !can_insert && max_ref_abs <= tx.enc.dynamic.dropped_count() { return Ok((tx.enc.encode_static_only(headers, hdr_len, field_section_out)?, None)); }
            const TAG_SHIFT: u32 = 60; const NEVER_BIT: u64 = 1u64 << 59; const VAL_MASK: u64 = (1u64 << 59) - 1;
            let (mut stack_plan, mut heap_plan) = ([0u64; 16], Vec::new());
            let plans: &mut [u64] = if hdr_len <= stack_plan.len() { &mut stack_plan[..hdr_len] } else { heap_plan.resize(hdr_len, 0); &mut heap_plan };
            let (mut ric, mut min_ref) = (0u64, u64::MAX);
            for (slot, (name, value, raw_mode)) in plans.iter_mut().zip(headers.clone()) {
                let (mode, static_hit, mut pair_hash) = (effective_indexing_mode(name, raw_mode), static_lookup(name, value), 0u64);
                if mode == IndexingMode::Indexed {
                    if let Some((s, true)) = static_hit { *slot = (1 << TAG_SHIFT) | (s as u64); continue; }
                    pair_hash = fast_hash_pair(name, value);
                    if let Some(mut abs) = tx.enc.dynamic.find_exact_fast_hashed(pair_hash, name, value, max_ref_abs) {
                        if can_insert && tx.enc.dynamic.is_draining(abs) {
                            let esz = name.len().saturating_add(value.len()).saturating_add(QPACK_ENTRY_OVERHEAD);
                            if esz * 2 <= tx.enc.dynamic.capacity() && !tx.enc.dynamic.would_evict(esz, min_ref.min(abs)) && tx.enc_out.is_some() {
                                tx.checkpoint_dynamic(); if let Some(enc_out) = tx.enc_out.as_deref_mut() && let Ok(na) = tx.enc.duplicate(abs, enc_out) && na < max_ref_abs { abs = na; }
                            }
                        }
                        (ric, min_ref, *slot) = (ric.max(abs + 1), min_ref.min(abs), (2 << TAG_SHIFT) | abs); continue;
                    }
                }
                if mode != IndexingMode::Indexed || !can_insert {
                    let nf = if mode == IndexingMode::NeverIndexed { NEVER_BIT } else { 0 };
                    *slot = if let Some((s, _)) = static_hit { (3 << TAG_SHIFT) | nf | (s as u64) } else if let Some(abs) = tx.enc.dynamic.find_name_fast(name, max_ref_abs) { (ric, min_ref) = (ric.max(abs + 1), min_ref.min(abs)); (4 << TAG_SHIFT) | nf | abs } else { nf };
                    continue;
                }
                let entry_size = name.len().saturating_add(value.len()).saturating_add(QPACK_ENTRY_OVERHEAD);
                if entry_size <= tx.enc.dynamic.capacity() && !tx.enc.dynamic.would_evict(entry_size, min_ref) {
                    let dyn_name_rel = if static_hit.is_none() { tx.enc.dynamic.find_name_fast(name, u64::MAX).filter(|&na| !tx.enc.dynamic.would_evict(entry_size, na)).and_then(|na| tx.enc.dynamic.insert_count().checked_sub(na + 1)) } else { None };
                    tx.checkpoint_dynamic();
                    if let Ok(abs) = tx.enc.dynamic.insert_unvalidated_hashed(name, value, pair_hash) {
                        tx.ensure_capacity_announced();
                        if let Some(enc_out) = tx.enc_out.as_deref_mut() {
                            if let Some((s, _)) = static_hit { encode_prefixed_int(s as u64, 6, 0xc0, enc_out); } else if let Some(rel) = dyn_name_rel { encode_prefixed_int(rel, 6, 0x80, enc_out); } else { let _ = encode_string_prefixed(name, 5, 0x20, 0x40, tx.enc.use_huffman, enc_out); }
                            let _ = encode_string_prefixed(value, 7, 0x80, 0x00, tx.enc.use_huffman, enc_out);
                        }
                        if abs < max_ref_abs { (ric, min_ref, *slot) = (ric.max(abs + 1), min_ref.min(abs), (2 << TAG_SHIFT) | abs); continue; }
                    }
                }
                if let Some((s, _)) = static_hit { *slot = (3 << TAG_SHIFT) | (s as u64); }
            }
            let written = crate::write_atomic(field_section_out, |out| {
                out.reserve(hdr_len * 2 + 4); emit_ric_and_zero_delta(ric, tx.enc.peer_max_table_capacity, out)?;
                for (&plan, (name, value, _)) in plans.iter().zip(headers) {
                    let (val, never) = (plan & VAL_MASK, (plan & NEVER_BIT) != 0);
                    match plan >> TAG_SHIFT {
                        1 => emit_indexed_6bit(val, 0xc0, out)?, 2 => emit_indexed_6bit(ric - val - 1, 0x80, out)?,
                        tag => { match tag { 3 => encode_prefixed_int_into(val, 4, if never { 0x70 } else { 0x50 }, out)?, 4 => encode_prefixed_int_into(ric - val - 1, 4, if never { 0x60 } else { 0x40 }, out)?, _ => encode_string_prefixed(name, 3, 0x08, if never { 0x30 } else { 0x20 }, tx.enc.use_huffman, out)? } encode_string_prefixed(value, 7, 0x80, 0x00, tx.enc.use_huffman, out)?; }
                    }
                }
                Ok::<(), H3Error>(())
            })?;
            let pending = stream_id.filter(|_| ric > 0).map(|sid| { let mut sec = SectionRef::new(ric); for &p in plans.iter() { if matches!(p >> TAG_SHIFT, 2 | 4) { sec.push(p & VAL_MASK); } } PendingSectionRefs { stream_id: sid, ric, sec } });
            Ok((written, pending))
        }
    }
}
