//! O(1) RFC 9218 priority scheduling, slot-indexed slab stream table, and intrusive dual stream queues.

use crate::{
    conn::{H2Connection, StreamState},
    error::H2Error,
    frame::StreamPriority,
};
use alloc::{boxed::Box, vec::Vec};
use marbhttp_header_secure::{
    _swar::splitmix64_mix,
    binary_http::{next_intmap_seed, BodyTracker, IntMap, IntrusiveKey, IntrusiveLink, IntrusiveList, PendingRecheckAction, RequestMethod, SlabPriorityScheduler, UrgencyBuckets},
    impl_default,
};

pub(crate) const SLOT_NONE: u32 = u32::MAX;
const INLINE_SLOTS: usize = 1;
const FULL_INLINE_MASK: u16 = (1u16 << INLINE_SLOTS) - 1;
const STREAM_SEED_FALLBACK: u64 = 0x9E37_79B9_7F4A_7C15;
#[inline(always)]
pub(crate) const fn normalize_stream_seed(seed: u64) -> u64 {
    if seed == 0 {
        STREAM_SEED_FALLBACK
    } else {
        seed | 1
    }
}
#[inline(always)]
const fn derive_dir_seed(hash_seed: u64) -> u32 {
    let mixed = splitmix64_mix(normalize_stream_seed(hash_seed));
    ((mixed ^ (mixed >> 32)) as u32) | 1
}
#[inline]
pub(crate) fn next_seed32() -> u32 {
    next_intmap_seed() as u32
}

#[inline(always)]
fn rotate_bucket<S>(b: &mut UrgencyBuckets<u32>, u: usize, slot: u32, store: &mut S, mut link_of: impl FnMut(&mut S, u32) -> Option<&mut IntrusiveLink<u32>>) {
    if b.tail(u) != Some(slot) {
        b.unlink(u, slot, store, &mut link_of);
        b.push_back(u, slot, store, link_of);
    }
}

/// Bounded O(1) writable-only RFC 9218 §9 priority scheduler using a reusable slab, intrusive urgency buckets (`0..=7`), and O(1) blocked-stream unlinking.
///
/// ```
/// use marbhttp_h2::{H2Config, H2Connection, PriorityScheduler, StreamPriority};
/// let mut sched = PriorityScheduler::with_seed(0x9e37_79b9);
/// sched.push(1, StreamPriority { urgency: 5, incremental: false });
/// sched.push(3, StreamPriority { urgency: 1, incremental: true });
/// let conn = H2Connection::new(H2Config::new());
/// assert!(!sched.is_empty());
/// assert!(sched.next_stream(&conn, false).is_none());
/// ```
#[derive(Clone, Debug)]
pub struct PriorityScheduler {
    inner: SlabPriorityScheduler<u32>,
    last_window_epoch: u64,
}
impl_default!(PriorityScheduler => Self::new());
impl PriorityScheduler {
    #[doc = "Creates an empty [`PriorityScheduler`]."]
    #[inline]
    pub const fn new() -> Self {
        Self { inner: SlabPriorityScheduler::new(), last_window_epoch: 0 }
    }
    #[doc = "Creates an empty [`PriorityScheduler`] with a caller-supplied 64-bit hash seed for `no_std` collision resistance."]
    #[inline]
    pub const fn with_seed(seed: u64) -> Self {
        Self { inner: SlabPriorityScheduler::with_seed(seed), last_window_epoch: 0 }
    }
    #[doc = "Returns `true` if no streams are currently queued."]
    #[inline(always)]
    pub const fn is_empty(&self) -> bool {
        self.inner.active_len() == 0 && self.inner.blocked_len() == 0
    }
    #[doc = "Queues or reprioritizes `stream_id` into its RFC 9218 urgency bucket (`0..=7`) in O(1) with zero stale entries."]
    #[inline]
    pub fn push(&mut self, stream_id: u32, priority: StreamPriority) {
        if stream_id != 0 {
            self.inner.push(stream_id, priority);
        }
    }
    #[doc = "Removes `stream_id` in O(1) with immediate intrusive unlinking and slab slot reuse."]
    #[inline]
    pub fn remove(&mut self, stream_id: u32) {
        let _ = self.inner.remove(stream_id);
    }
    #[doc = "Updates `stream_id`'s bucket when its RFC 9218 [`StreamPriority`] changes in O(1)."]
    #[inline]
    pub fn reprioritize(&mut self, stream_id: u32, priority: StreamPriority) {
        self.push(stream_id, priority);
    }
    #[doc = "Unlinks flow-control-blocked `stream_id` from writable urgency queues in O(1) until unblocked."]
    #[inline]
    pub fn on_stream_blocked(&mut self, stream_id: u32) {
        let _ = self.inner.mark_blocked(stream_id);
    }
    #[doc = "Re-links previously blocked `stream_id` into its writable urgency queue in O(1) on `WINDOW_UPDATE`."]
    #[inline]
    pub fn on_window_update(&mut self, stream_id: u32) {
        let _ = self.inner.mark_unblocked(stream_id);
    }
    #[cold]
    #[inline(never)]
    fn sync_unblocked(&mut self, conn: &H2Connection) {
        let epoch = conn.window_epoch();
        if !conn.for_each_unblocked_since(self.last_window_epoch, |sid| {
            if self.inner.mark_unblocked(sid) {
                let _ = self.inner.reprioritize(sid, conn.stream_priority(sid));
            }
        }) {
            self.inner.move_blocked_to_pending_recheck();
            self.inner.drain_pending_recheck(|sid| match conn.stream_sched_info(sid) {
                Some((StreamState::Open | StreamState::HalfClosedRemote, _, send_win)) if send_win > 0 => PendingRecheckAction::Unblock,
                Some((StreamState::Open | StreamState::HalfClosedRemote, _, _)) => PendingRecheckAction::KeepBlocked,
                _ => PendingRecheckAction::Remove,
            });
        }
        self.last_window_epoch = epoch;
    }
    #[doc = "Pops the next highest-priority writable stream in O(1) amortized using writable-only urgency queues with immediate unlinking of flow-control-blocked streams."]
    #[inline]
    pub fn next_stream(&mut self, conn: &H2Connection, requeue_if_incremental: bool) -> Option<u32> {
        if conn.conn_send_window() <= 0 {
            return None;
        }
        let epoch = conn.window_epoch();
        if self.inner.blocked_len() > 0 && epoch != self.last_window_epoch {
            self.sync_unblocked(conn);
        }
        loop {
            let sid = self.inner.peek_next()?;
            match conn.stream_sched_info(sid) {
                Some((StreamState::Open | StreamState::HalfClosedRemote, prio, send_win)) => {
                    if send_win <= 0 {
                        let _ = self.inner.mark_blocked(sid);
                        self.last_window_epoch = epoch;
                        continue;
                    }
                    let _ = self.inner.reprioritize(sid, prio);
                    if self.inner.peek_next() != Some(sid) {
                        continue;
                    }
                    if requeue_if_incremental {
                        let _ = self.inner.next_stream();
                    } else {
                        let _ = self.inner.remove(sid);
                    }
                    return Some(sid);
                }
                _ => {
                    let _ = self.inner.remove(sid);
                }
            }
        }
    }
}

pub(crate) const QUEUE_WRITABLE: usize = 0;
pub(crate) const QUEUE_READY: usize = 1;
const FLAG_HEADERS_RECV: u16 = 1 << 1;
const FLAG_LOCAL_HDRS_SENT: u16 = 1 << 2;
const FLAG_METHOD_SHIFT: u16 = 3;
pub(crate) const FLAG_WRITABLE_LINKED: u16 = 1 << 5;
pub(crate) const FLAG_DATA_READY: u16 = 1 << 6;
pub(crate) const FLAG_READY_LINKED: u16 = 1 << 7;
const FLAG_HAS_OUT_CL: u16 = 1 << 8;
const FLAG_EXT_CONNECT: u16 = 1 << 9;
const FLAG_PUSHED: u16 = 1 << 10;
#[inline(always)]
const fn linked_flag(q: usize) -> u16 {
    if q == QUEUE_WRITABLE {
        FLAG_WRITABLE_LINKED
    } else {
        FLAG_READY_LINKED
    }
}
#[inline(always)]
const fn pack_method(m: RequestMethod) -> u16 {
    match m {
        RequestMethod::Other => 0,
        RequestMethod::Head => 1,
        RequestMethod::Connect => 2,
    }
}
#[inline(always)]
const fn unpack_method(f: u16) -> RequestMethod {
    match (f >> FLAG_METHOD_SHIFT) & 3 {
        1 => RequestMethod::Head,
        2 => RequestMethod::Connect,
        _ => RequestMethod::Other,
    }
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct StreamEntry {
    pub(crate) sid: u32,
    pub(crate) recv_window: i32,
    pub(crate) send_window: i32,
    pub(crate) pending_release: u32,
    in_body: BodyTracker,
    out_body_remaining: u64,
    pub(crate) flags: u16,
    pub(crate) informational_count: u16,
    pub(crate) priority: StreamPriority,
    pub(crate) state: StreamState,
    pub(crate) links: [IntrusiveLink<u32>; 2],
}
const _: () = assert!(core::mem::size_of::<StreamEntry>() <= 64);
#[derive(Clone, Copy, Debug)]
pub(crate) struct StreamInit {
    pub(crate) state: StreamState,
    pub(crate) expected: Option<u64>,
    pub(crate) out_expected: Option<u64>,
    pub(crate) headers_received: bool,
    pub(crate) local_headers_sent: bool,
    pub(crate) method: RequestMethod,
    pub(crate) priority: StreamPriority,
}
impl StreamEntry {
    pub(crate) const EMPTY: Self = Self {
        sid: 0,
        recv_window: 0,
        send_window: 0,
        pending_release: 0,
        in_body: BodyTracker::UNBOUNDED,
        out_body_remaining: 0,
        informational_count: 0,
        links: [IntrusiveLink { prev: 0, next: 0 }; 2],
        priority: StreamPriority { urgency: 0, incremental: false },
        state: StreamState::Idle,
        flags: 0,
    };
    #[inline]
    const fn from_parts(sid: u32, recv_window: u32, send_window: u32, in_body: BodyTracker, init: StreamInit) -> Self {
        let (out_body_remaining, has_out_cl) = match init.out_expected {
            Some(cl) => (cl, FLAG_HAS_OUT_CL),
            None => (0, 0),
        };
        let flags = has_out_cl | if init.headers_received { FLAG_HEADERS_RECV } else { 0 } | if init.local_headers_sent { FLAG_LOCAL_HDRS_SENT } else { 0 } | (pack_method(init.method) << FLAG_METHOD_SHIFT);
        Self {
            sid,
            recv_window: recv_window as i32,
            send_window: send_window as i32,
            pending_release: 0,
            in_body,
            out_body_remaining,
            informational_count: 0,
            links: [IntrusiveLink::EMPTY; 2],
            priority: init.priority,
            state: init.state,
            flags,
        }
    }
    #[inline(always)]
    pub(crate) fn new_fast(sid: u32, recv_window: u32, send_window: u32, eff_max: u64, init: StreamInit) -> Self {
        let in_body = match BodyTracker::new(init.expected, eff_max) {
            Ok(t) => t,
            Err(_) => BodyTracker::UNBOUNDED,
        };
        Self::from_parts(sid, recv_window, send_window, in_body, init)
    }
    #[inline(always)]
    pub(crate) fn new(sid: u32, recv_window: u32, send_window: u32, max_body: u64, init: StreamInit) -> Result<Self, H2Error> {
        let eff_max = if init.method == RequestMethod::Connect { u64::MAX } else { max_body };
        Ok(Self::from_parts(sid, recv_window, send_window, BodyTracker::new(init.expected, eff_max)?, init))
    }
    #[inline(always)]
    pub(crate) const fn is_writable(&self) -> bool {
        self.sid != 0 && self.send_window > 0 && matches!(self.state, StreamState::Open | StreamState::HalfClosedRemote)
    }
    #[inline(always)]
    pub(crate) const fn is_data_ready(&self) -> bool {
        (self.flags & FLAG_DATA_READY) != 0
    }
    #[inline(always)]
    pub(crate) const fn is_linked(&self, q: usize) -> bool {
        (self.flags & linked_flag(q)) != 0
    }
    #[inline(always)]
    pub(crate) const fn headers_received(&self) -> bool {
        (self.flags & FLAG_HEADERS_RECV) != 0
    }
    #[inline(always)]
    pub(crate) const fn local_headers_sent(&self) -> bool {
        (self.flags & FLAG_LOCAL_HDRS_SENT) != 0
    }
    #[inline(always)]
    pub(crate) const fn request_method(&self) -> RequestMethod {
        unpack_method(self.flags)
    }
    #[inline(always)]
    pub(crate) const fn is_ext_connect(&self) -> bool {
        (self.flags & FLAG_EXT_CONNECT) != 0
    }
    #[inline(always)]
    pub(crate) fn set_ext_connect(&mut self, v: bool) {
        self.flags = if v { self.flags | FLAG_EXT_CONNECT } else { self.flags & !FLAG_EXT_CONNECT };
    }
    #[inline(always)]
    pub(crate) const fn is_pushed(&self) -> bool {
        (self.flags & FLAG_PUSHED) != 0
    }
    #[inline(always)]
    pub(crate) fn set_pushed(&mut self, v: bool) {
        self.flags = if v { self.flags | FLAG_PUSHED } else { self.flags & !FLAG_PUSHED };
    }
    #[inline(always)]
    pub(crate) fn set_headers_received(&mut self) {
        self.flags |= FLAG_HEADERS_RECV;
    }
    #[inline(always)]
    pub(crate) fn set_local_headers_sent(&mut self) {
        self.flags |= FLAG_LOCAL_HDRS_SENT;
    }
    #[inline(always)]
    pub(crate) fn set_body_expected(&mut self, expected: Option<u64>, max_body: u64) -> Result<(), H2Error> {
        self.in_body = BodyTracker::new(expected, max_body)?;
        Ok(())
    }
    #[inline(always)]
    pub(crate) fn push_body(&mut self, len: usize) -> Result<(), H2Error> {
        self.in_body.push(len).map_err(H2Error::from)
    }
    #[inline(always)]
    pub(crate) const fn finish_body(&self) -> Result<(), H2Error> {
        if self.in_body.finish().is_ok() {
            Ok(())
        } else {
            Err(H2Error::ContentLengthMismatch)
        }
    }
    #[inline(always)]
    pub(crate) fn set_out_body_expected(&mut self, expected: Option<u64>) {
        (self.out_body_remaining, self.flags) = match expected {
            Some(cl) => (cl, self.flags | FLAG_HAS_OUT_CL),
            None => (0, self.flags & !FLAG_HAS_OUT_CL),
        };
    }
    #[inline(always)]
    pub(crate) const fn check_out_body(&self, len: usize, end_stream: bool) -> Result<(), H2Error> {
        if (self.flags & FLAG_HAS_OUT_CL) != 0 {
            let n = len as u64;
            ensure!(n <= self.out_body_remaining, H2Error::ContentLengthMismatch);
            ensure!(!end_stream || n == self.out_body_remaining, H2Error::ContentLengthMismatch);
        }
        Ok(())
    }
    #[inline(always)]
    pub(crate) fn advance_out_body(&mut self, len: usize) {
        if (self.flags & FLAG_HAS_OUT_CL) != 0 {
            self.out_body_remaining -= len as u64;
        }
    }
    #[inline(always)]
    pub(crate) const fn finish_out_body(&self) -> Result<(), H2Error> {
        ensure!((self.flags & FLAG_HAS_OUT_CL) == 0 || self.out_body_remaining == 0, H2Error::ContentLengthMismatch);
        Ok(())
    }
}

#[derive(Clone, Debug)]
struct StreamOverflow {
    entries: Vec<StreamEntry>,
    dir: Vec<u32>,
    index: Option<Box<IntMap<u32>>>,
    active: IntrusiveList<u32>,
    active_links: Vec<IntrusiveLink<u32>>,
    head_idx: usize,
    free_head: u32,
    dir_seed: u32,
    dir_mask: u32,
    last_sid: u32,
    last_slot: u32,
    first_sid: u32,
    max_sid: u32,
    dir_shift: u8,
    sorted: bool,
    contiguous: bool,
    fast_append: bool,
}
impl StreamOverflow {
    #[inline]
    fn new(hash_seed: u64) -> Self {
        let dir_seed = derive_dir_seed(hash_seed);
        Self {
            entries: Vec::new(),
            dir: Vec::new(),
            index: None,
            active: IntrusiveList::EMPTY,
            active_links: Vec::new(),
            head_idx: 0,
            free_head: SLOT_NONE,
            dir_seed,
            dir_mask: 0,
            last_sid: 0,
            last_slot: 0,
            first_sid: 0,
            max_sid: 0,
            dir_shift: 26,
            sorted: true,
            contiguous: true,
            fast_append: true,
        }
    }
    #[inline(always)]
    fn dir_index(&self, sid: u32) -> usize {
        ((((sid >> 1) ^ (sid >> 16)).wrapping_mul(self.dir_seed) >> self.dir_shift) & self.dir_mask) as usize
    }
    #[inline]
    fn reset_retaining_capacity(&mut self) {
        self.entries.clear();
        self.dir.clear();
        self.index = None;
        (self.active, self.head_idx, self.free_head, self.last_sid, self.first_sid, self.max_sid, self.sorted, self.contiguous) = (IntrusiveList::EMPTY, 0, SLOT_NONE, 0, 0, 0, true, true);
        self.active_links.clear();
        self.fast_append = true;
    }
    #[inline]
    fn new_index(seed: u64) -> Box<IntMap<u32>> {
        Box::new(IntMap::with_seed(normalize_stream_seed(seed)))
    }
    #[inline(always)]
    fn link_active(&mut self, slot: u32) {
        let idx = slot as usize;
        if idx >= self.active_links.len() {
            self.active_links.resize(idx + 1, IntrusiveLink::EMPTY);
        }
        let l = self.active.link_tail(slot, &mut self.active_links, |links, s| Some(&mut links[s as usize]));
        self.active_links[idx] = l;
    }
    #[inline(always)]
    fn unlink_active(&mut self, slot: u32) {
        let l = core::mem::replace(&mut self.active_links[slot as usize], IntrusiveLink::EMPTY);
        self.active.unlink_links(l, &mut self.active_links, |links, s| Some(&mut links[s as usize]));
    }
    #[cold]
    #[inline(never)]
    fn materialize_active(&mut self, inline_mask: u16) {
        self.fast_append = false;
        self.active_links.resize(INLINE_SLOTS + self.entries.len(), IntrusiveLink::EMPTY);
        let mut m = inline_mask;
        while m != 0 {
            let s = m.trailing_zeros();
            m &= m - 1;
            self.link_active(s);
        }
        for i in self.head_idx..self.entries.len() {
            if self.entries[i].sid != 0 {
                self.link_active((INLINE_SLOTS + i) as u32);
            }
        }
    }
    #[cold]
    #[inline(never)]
    fn rebuild_dir(&mut self, next_len: usize, hash_seed: u64) {
        self.fast_append = false;
        let cap = next_len.next_power_of_two().max(64);
        self.dir_mask = (cap - 1) as u32;
        self.dir_shift = (32 - cap.trailing_zeros()) as u8;
        self.dir.clear();
        self.dir.resize(cap, SLOT_NONE);
        if let Some(ix) = self.index.as_deref_mut() {
            ix.clear();
        }
        let mut any_collision = false;
        for (i, e) in self.entries.iter().enumerate() {
            if e.sid != 0 {
                let (slot, di) = ((INLINE_SLOTS + i) as u32, self.dir_index(e.sid));
                if self.dir[di] == SLOT_NONE {
                    self.dir[di] = slot;
                } else {
                    self.index.get_or_insert_with(|| Self::new_index(hash_seed)).insert(e.sid as u64, slot);
                    any_collision = true;
                }
            }
        }
        if !any_collision {
            self.index = None;
        }
    }
    #[cold]
    #[inline(never)]
    fn insert_collision_cold(&mut self, sid: u32, slot: u32, hash_seed: u64) {
        self.index.get_or_insert_with(|| Self::new_index(hash_seed)).insert(sid as u64, slot);
    }
    #[cold]
    #[inline(never)]
    fn grow_entries(&mut self) {
        let cur = self.entries.capacity();
        let next = match cur {
            0 => 64,
            1..=128 => cur * 4,
            _ => cur * 2,
        };
        self.entries.reserve_exact(next - self.entries.len());
    }
    #[cold]
    #[inline(never)]
    fn remove_collision_cold(&mut self, old_sid: u32) {
        if let Some(ix) = self.index.as_deref_mut() {
            ix.remove(old_sid as u64);
            if ix.is_empty() {
                self.index = None;
            }
        }
    }
    #[inline(always)]
    fn lookup_dir_or_index(&self, sid: u32) -> Option<u32> {
        if !self.dir.is_empty() {
            let s = self.dir[self.dir_index(sid)];
            if s != SLOT_NONE {
                if self.entries[(s as usize) - INLINE_SLOTS].sid == sid {
                    return Some(s);
                }
            } else if self.index.is_none() {
                return None;
            }
        }
        self.index.as_deref().and_then(|ix| ix.get(sid as u64).copied())
    }
    #[inline(always)]
    fn record_dir(&mut self, sid: u32, slot: u32, hash_seed: u64) {
        let di = self.dir_index(sid);
        if self.dir[di] == SLOT_NONE {
            self.dir[di] = slot;
        } else {
            self.insert_collision_cold(sid, slot, hash_seed);
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) struct StreamTable {
    inline: [StreamEntry; INLINE_SLOTS],
    inline_sids: [u32; INLINE_SLOTS],
    overflow: Option<Box<StreamOverflow>>,
    count: u32,
    inline_max_sid: u32,
    retain_cap: u16,
    inline_mask: u16,
    hash_seed: u64,
}
impl StreamTable {
    #[inline(always)]
    pub(crate) const fn with_hash_seed(seed: u64) -> Self {
        Self { inline: [StreamEntry::EMPTY; INLINE_SLOTS], inline_sids: [0; INLINE_SLOTS], overflow: None, count: 0, inline_max_sid: 0, retain_cap: 16, inline_mask: 0, hash_seed: normalize_stream_seed(seed) }
    }
    #[inline(always)]
    fn seed_or_init(&mut self) -> u64 {
        if self.hash_seed == 0 {
            self.hash_seed = normalize_stream_seed(next_intmap_seed());
        }
        self.hash_seed
    }
    #[inline(always)]
    pub(crate) fn set_retain_cap(&mut self, cap: u32) {
        self.retain_cap = cap.clamp(16, 4096) as u16;
        if self.count == 0 {
            self.on_empty_overflow();
        }
    }
    #[inline(always)]
    pub(crate) const fn hash_seed(&self) -> u64 {
        self.hash_seed
    }
    #[inline(always)]
    pub(crate) const fn len(&self) -> usize {
        self.count as usize
    }
    #[inline(always)]
    pub(crate) const fn is_empty(&self) -> bool {
        self.count == 0
    }
    #[inline(always)]
    fn find_inline_slot(&self, sid: u32) -> Option<u32> {
        if sid > self.inline_max_sid {
            return None;
        }
        if self.inline_sids[0] == sid {
            return Some(0);
        }
        if INLINE_SLOTS > 1 && self.inline_mask > 1 {
            for (i, &slot_sid) in self.inline_sids.iter().enumerate().skip(1) {
                if slot_sid == sid {
                    return Some(i as u32);
                }
            }
        }
        None
    }
    #[inline(always)]
    pub(crate) fn active_head(&self) -> Option<u32> {
        if let Some(ov) = self.overflow.as_deref() {
            if !ov.active_links.is_empty() {
                return ov.active.head();
            }
            if self.inline_mask != 0 {
                return Some(self.inline_mask.trailing_zeros());
            }
            return (ov.head_idx < ov.entries.len()).then_some((INLINE_SLOTS + ov.head_idx) as u32);
        }
        (self.inline_mask != 0).then(|| self.inline_mask.trailing_zeros())
    }
    #[inline]
    pub(crate) fn next_active(&self, slot: u32) -> Option<u32> {
        if let Some(ov) = self.overflow.as_deref()
            && !ov.active_links.is_empty()
        {
            return u32::from_link(ov.active_links[slot as usize].next);
        }
        if (slot as usize) < INLINE_SLOTS {
            let rest = self.inline_mask & !((2u16 << slot) - 1);
            if rest != 0 {
                return Some(rest.trailing_zeros());
            }
            return self.overflow.as_deref().and_then(|ov| (ov.head_idx < ov.entries.len()).then_some((INLINE_SLOTS + ov.head_idx) as u32));
        }
        let ov = self.overflow.as_deref()?;
        let mut next = (slot as usize) + 1 - INLINE_SLOTS;
        while next < ov.entries.len() && ov.entries[next].sid == 0 {
            next += 1;
        }
        (next < ov.entries.len()).then_some((INLINE_SLOTS + next) as u32)
    }
    #[cold]
    #[inline(never)]
    fn binary_search_entry_idx(ov: &StreamOverflow, sid: u32) -> Option<usize> {
        ov.entries[ov.head_idx..].binary_search_by_key(&sid, |e| e.sid).ok().map(|i| ov.head_idx + i)
    }
    #[inline(always)]
    fn sorted_entry_idx(ov: &StreamOverflow, sid: u32) -> Option<usize> {
        let first = ov.first_sid;
        if first != 0 && sid >= first && ((sid - first) & 1) == 0 {
            let idx = ov.head_idx + (((sid - first) >> 1) as usize);
            if let Some(e) = ov.entries.get(idx)
                && e.sid == sid
            {
                return Some(idx);
            }
        }
        if ov.contiguous {
            return None;
        }
        Self::binary_search_entry_idx(ov, sid)
    }
    #[inline(always)]
    pub(crate) fn slot_of_nonzero(&self, sid: u32) -> Option<u32> {
        if let Some(s) = self.find_inline_slot(sid) {
            return Some(s);
        }
        let ov = self.overflow.as_deref()?;
        if ov.last_sid == sid {
            return Some(ov.last_slot);
        }
        if ov.dir.is_empty() && ov.sorted {
            return Self::sorted_entry_idx(ov, sid).map(|i| (INLINE_SLOTS + i) as u32);
        }
        ov.lookup_dir_or_index(sid)
    }
    #[inline(always)]
    pub(crate) fn slot_of(&self, sid: u32) -> Option<u32> {
        (sid != 0).then(|| self.slot_of_nonzero(sid)).flatten()
    }
    #[inline(always)]
    pub(crate) fn get_slot(&self, slot: u32) -> &StreamEntry {
        if (slot as usize) < INLINE_SLOTS {
            &self.inline[slot as usize]
        } else {
            self.overflow.as_deref().map_or(&self.inline[0], |ov| &ov.entries[(slot as usize) - INLINE_SLOTS])
        }
    }
    #[inline(always)]
    pub(crate) fn get_slot_mut(&mut self, slot: u32) -> &mut StreamEntry {
        if (slot as usize) < INLINE_SLOTS {
            &mut self.inline[slot as usize]
        } else {
            self.overflow.as_deref_mut().map_or(&mut self.inline[0], |ov| &mut ov.entries[(slot as usize) - INLINE_SLOTS])
        }
    }
    #[inline(always)]
    pub(crate) fn get(&self, sid: u32) -> Option<&StreamEntry> {
        self.slot_of(sid).map(|s| self.get_slot(s))
    }
    #[cold]
    #[inline(never)]
    fn get_mut_overflow_slow(ov: &mut StreamOverflow, count: u32, hash_seed: u64, sid: u32) -> Option<(u32, &mut StreamEntry)> {
        if ov.dir.is_empty() {
            if ov.sorted {
                let idx = Self::sorted_entry_idx(ov, sid)?;
                let s = (INLINE_SLOTS + idx) as u32;
                (ov.last_sid, ov.last_slot) = (sid, s);
                return Some((s, &mut ov.entries[idx]));
            }
            if ov.entries.is_empty() {
                return None;
            }
            ov.rebuild_dir((count as usize) * 4, hash_seed);
        }
        let s = ov.lookup_dir_or_index(sid)?;
        (ov.last_sid, ov.last_slot) = (sid, s);
        Some((s, &mut ov.entries[(s as usize) - INLINE_SLOTS]))
    }
    #[inline(always)]
    pub(crate) fn get_mut_with_slot_nonzero(&mut self, sid: u32) -> Option<(u32, &mut StreamEntry)> {
        if let Some(s) = self.find_inline_slot(sid) {
            return Some((s, &mut self.inline[s as usize]));
        }
        let (count, hash_seed) = (self.count, self.hash_seed);
        let ov = self.overflow.as_deref_mut()?;
        if ov.last_sid == sid {
            let s = ov.last_slot;
            return Some((s, &mut ov.entries[(s as usize) - INLINE_SLOTS]));
        }
        if ov.fast_append {
            let idx = Self::sorted_entry_idx(ov, sid)?;
            let s = (INLINE_SLOTS + idx) as u32;
            (ov.last_sid, ov.last_slot) = (sid, s);
            return Some((s, &mut ov.entries[idx]));
        }
        Self::get_mut_overflow_slow(ov, count, hash_seed, sid)
    }
    #[inline(always)]
    pub(crate) fn get_mut(&mut self, sid: u32) -> Option<&mut StreamEntry> {
        (sid != 0).then(|| self.get_mut_with_slot_nonzero(sid)).flatten().map(|(_, e)| e)
    }
    #[inline(always)]
    pub(crate) fn insert_first(&mut self, entry: StreamEntry) {
        self.inline_sids[0] = entry.sid;
        self.inline_max_sid = entry.sid;
        self.inline[0] = entry;
        self.inline_mask = 1;
        self.count = 1;
    }
    #[cold]
    #[inline(never)]
    fn insert_new_request_slow(&mut self, sid: u32, entry: StreamEntry) -> u32 {
        self.insert_slot(sid, entry)
    }
    #[inline(always)]
    pub(crate) fn insert_new_request_slot(&mut self, sid: u32, entry: StreamEntry) -> u32 {
        if self.inline_mask == FULL_INLINE_MASK
            && let Some(ov) = self.overflow.as_deref_mut()
            && ov.fast_append
            && ov.entries.len() < ov.entries.capacity()
            && sid > ov.max_sid
        {
            if ov.entries.len() == ov.head_idx {
                ov.first_sid = sid;
                ov.contiguous = true;
            } else if sid != ov.max_sid + 2 {
                ov.contiguous = false;
            }
            let slot = (INLINE_SLOTS + ov.entries.len()) as u32;
            ov.entries.push(entry);
            self.count += 1;
            (ov.last_sid, ov.last_slot, ov.max_sid) = (sid, slot, sid);
            return slot;
        }
        self.insert_new_request_slow(sid, entry)
    }
    #[inline(always)]
    pub(crate) fn insert_slot(&mut self, sid: u32, entry: StreamEntry) -> u32 {
        if let Some(s) = self.find_inline_slot(sid) {
            self.inline[s as usize] = entry;
            return s;
        }
        if self.inline_mask != FULL_INLINE_MASK {
            let s = (!self.inline_mask).trailing_zeros() as usize;
            self.inline[s] = entry;
            self.inline_sids[s] = sid;
            if sid > self.inline_max_sid {
                self.inline_max_sid = sid;
            }
            self.inline_mask |= 1u16 << s;
            self.count += 1;
            if let Some(ov) = self.overflow.as_deref_mut()
                && !ov.active_links.is_empty()
            {
                ov.link_active(s as u32);
            }
            return s as u32;
        }
        if let Some(ov) = self.overflow.as_deref_mut()
            && ov.free_head == SLOT_NONE
            && ov.entries.len() < ov.entries.capacity()
            && ov.active_links.is_empty()
            && ((ov.dir.is_empty() && ov.sorted && sid > ov.max_sid && (ov.contiguous || ov.entries.len() == ov.head_idx || sid == ov.max_sid + 2)) || (!ov.dir.is_empty() && ((self.count as usize) + 1) < ov.dir.len()))
        {
            if ov.entries.len() == ov.head_idx {
                ov.first_sid = sid;
                ov.contiguous = true;
            } else if sid != ov.max_sid + 2 {
                ov.contiguous = false;
            }
            let slot = (INLINE_SLOTS + ov.entries.len()) as u32;
            ov.entries.push(entry);
            self.count += 1;
            if !ov.dir.is_empty() {
                ov.record_dir(sid, slot, self.hash_seed);
            }
            if sid > ov.max_sid {
                ov.max_sid = sid;
            }
            (ov.last_sid, ov.last_slot) = (sid, slot);
            return slot;
        }
        self.insert_overflow(sid, entry)
    }
    #[inline(never)]
    fn insert_overflow(&mut self, sid: u32, entry: StreamEntry) -> u32 {
        let hash_seed = self.seed_or_init();
        let inline_mask = self.inline_mask;
        let ov = self.overflow.get_or_insert_with(|| Box::new(StreamOverflow::new(hash_seed)));
        let slot = if ov.free_head != SLOT_NONE {
            ov.sorted = false;
            ov.contiguous = false;
            ov.fast_append = false;
            let s = ov.free_head;
            let idx = (s as usize) - INLINE_SLOTS;
            ov.free_head = ov.entries[idx].links[0].next;
            ov.entries[idx] = entry;
            s
        } else {
            if ov.entries.len() == ov.entries.capacity() {
                ov.grow_entries();
            }
            if ov.entries.len() == ov.head_idx {
                ov.first_sid = sid;
                ov.contiguous = true;
            } else {
                if sid != ov.max_sid + 2 {
                    ov.contiguous = false;
                }
                if sid <= ov.max_sid {
                    ov.sorted = false;
                    ov.fast_append = false;
                }
            }
            if sid > ov.max_sid {
                ov.max_sid = sid;
            }
            let s = (INLINE_SLOTS + ov.entries.len()) as u32;
            ov.entries.push(entry);
            s
        };
        let has_tombstones = !ov.contiguous && ov.dir.is_empty() && (self.count as usize) + 1 < (ov.entries.len() - ov.head_idx) + (self.inline_mask.count_ones() as usize);
        if has_tombstones {
            ov.sorted = false;
            ov.fast_append = false;
            if ov.active_links.is_empty() {
                ov.materialize_active(inline_mask);
            }
        } else if !ov.active_links.is_empty() {
            ov.link_active(slot);
        }
        self.count += 1;
        (ov.last_sid, ov.last_slot) = (sid, slot);
        if !has_tombstones && ov.dir.is_empty() && ov.sorted {
            return slot;
        }
        if (self.count as usize) >= ov.dir.len() {
            ov.rebuild_dir((self.count as usize) * 4, hash_seed);
            return slot;
        }
        ov.record_dir(sid, slot, hash_seed);
        slot
    }
    #[inline]
    fn on_empty_overflow(&mut self) {
        if let Some(ov) = self.overflow.as_deref_mut() {
            if ov.entries.capacity() <= self.retain_cap as usize {
                ov.reset_retaining_capacity();
            } else {
                self.overflow = None;
            }
        }
    }
    #[inline(always)]
    pub(crate) fn remove_slot(&mut self, slot: u32) {
        if (slot as usize) < INLINE_SLOTS {
            let s = slot as usize;
            self.inline[s].sid = 0;
            self.inline_sids[s] = 0;
            self.inline_mask &= !(1u16 << s);
            self.count -= 1;
            if self.overflow.is_some() {
                self.remove_inline_overflow(slot);
            }
        } else {
            self.remove_overflow(slot);
        }
    }
    #[cold]
    #[inline(never)]
    fn remove_inline_overflow(&mut self, slot: u32) {
        if self.count == 0 {
            self.on_empty_overflow();
        } else if let Some(ov) = self.overflow.as_deref_mut()
            && !ov.active_links.is_empty()
        {
            ov.unlink_active(slot);
        }
    }
    #[inline(never)]
    fn remove_overflow(&mut self, slot: u32) {
        self.count -= 1;
        if self.count == 0 {
            self.on_empty_overflow();
            return;
        }
        let inline_mask = self.inline_mask;
        let Some(ov) = self.overflow.as_deref_mut() else { return };
        if ov.last_slot == slot {
            ov.last_sid = 0;
        }
        let idx = (slot as usize) - INLINE_SLOTS;
        if ov.active_links.is_empty() && ov.dir.is_empty() {
            if ov.contiguous {
                ov.entries[idx].sid = 0;
                if idx == ov.head_idx {
                    while ov.head_idx < ov.entries.len() && ov.entries[ov.head_idx].sid == 0 {
                        ov.head_idx += 1;
                    }
                    ov.first_sid = if ov.head_idx < ov.entries.len() { ov.entries[ov.head_idx].sid } else { 0 };
                } else if idx + 1 == ov.entries.len() {
                    while ov.entries.len() > ov.head_idx && ov.entries[ov.entries.len() - 1].sid == 0 {
                        ov.entries.pop();
                    }
                    ov.max_sid = if ov.head_idx < ov.entries.len() { ov.entries[ov.entries.len() - 1].sid } else { 0 };
                }
                return;
            }
            if idx == ov.head_idx {
                ov.entries[idx].sid = 0;
                ov.head_idx += 1;
                ov.first_sid = if ov.head_idx < ov.entries.len() { ov.entries[ov.head_idx].sid } else { 0 };
                return;
            }
            if idx + 1 == ov.entries.len() {
                ov.entries.pop();
                ov.max_sid = if ov.head_idx < ov.entries.len() { ov.entries[ov.entries.len() - 1].sid } else { 0 };
                return;
            }
        }
        let hash_seed = self.seed_or_init();
        let Some(ov) = self.overflow.as_deref_mut() else { return };
        ov.sorted = false;
        ov.contiguous = false;
        ov.fast_append = false;
        if ov.active_links.is_empty() {
            ov.materialize_active(inline_mask);
        }
        ov.unlink_active(slot);
        let old_sid = ov.entries[idx].sid;
        (ov.entries[idx].sid, ov.entries[idx].links[0].next, ov.free_head) = (0, ov.free_head, slot);
        if ov.dir.is_empty() {
            ov.rebuild_dir((self.count as usize) * 4, hash_seed);
            return;
        }
        let di = ov.dir_index(old_sid);
        if ov.dir[di] == slot {
            ov.dir[di] = SLOT_NONE;
        }
        if ov.index.is_some() {
            ov.remove_collision_cold(old_sid);
        }
    }
    #[inline(always)]
    pub(crate) fn reset_for_upgrade(&mut self, retain_cap: u32) {
        if self.inline_mask > 1 {
            self.inline_sids = [0; INLINE_SLOTS];
        } else {
            self.inline_sids[0] = 0;
        }
        self.inline_max_sid = 0;
        self.inline_mask = 0;
        self.count = 0;
        self.retain_cap = retain_cap.clamp(16, 4096) as u16;
        if self.overflow.is_some() {
            self.on_empty_overflow();
        }
    }
    #[inline]
    pub(crate) fn has_overflow(&self) -> bool {
        self.overflow.is_some()
    }
    #[inline]
    pub(crate) fn window_bounds(&self, recv: bool) -> Option<(i32, i32)> {
        let mut cur = self.active_head();
        let (mut lo, mut hi, mut any) = (i32::MAX, i32::MIN, false);
        while let Some(slot) = cur {
            let e = self.get_slot(slot);
            if if recv { e.state.has_active_recv_window() } else { e.state.has_active_send_window() } {
                let w = if recv { e.recv_window } else { e.send_window };
                (lo, hi, any) = (lo.min(w), hi.max(w), true);
            }
            cur = self.next_active(slot);
        }
        any.then_some((lo, hi))
    }
    #[inline]
    pub(crate) fn try_for_each_mut(&mut self, mut f: impl FnMut(&mut StreamEntry) -> Result<(), H2Error>) -> Result<(), H2Error> {
        let mut cur = self.active_head();
        while let Some(slot) = cur {
            cur = self.next_active(slot);
            f(self.get_slot_mut(slot))?;
        }
        Ok(())
    }
}

#[derive(Clone, Debug)]
pub(crate) struct StreamQueues {
    inner: Option<Box<[UrgencyBuckets<u32>; 2]>>,
}
impl StreamQueues {
    #[inline(always)]
    pub(crate) const fn new() -> Self {
        Self { inner: None }
    }
    #[inline(always)]
    pub(crate) fn reset(&mut self) {
        if self.inner.is_some() {
            self.inner = None;
        }
    }
    #[inline(always)]
    pub(crate) const fn is_lazy_u3(&self) -> bool {
        self.inner.is_none()
    }
    #[inline(always)]
    fn after_insert(&mut self, table: &mut StreamTable, slot: u32, writable: bool, u: usize) {
        if self.inner.is_none() && writable && u == 3 {
            return;
        }
        let _ = self.ensure_inner(table);
        if writable {
            self.link_slot::<QUEUE_WRITABLE>(table, slot, u);
        }
    }
    #[inline(always)]
    pub(crate) fn insert_first(&mut self, table: &mut StreamTable, entry: StreamEntry) {
        let (writable, u) = (entry.is_writable(), entry.priority.urgency.min(7) as usize);
        table.insert_first(entry);
        self.after_insert(table, 0, writable, u);
    }
    #[cold]
    #[inline(never)]
    fn materialize_inner(&mut self, table: &mut StreamTable) -> &mut [UrgencyBuckets<u32>; 2] {
        let (mut buckets, mut cur) = ([UrgencyBuckets::EMPTY; 2], table.active_head());
        while let Some(slot) = cur {
            cur = table.next_active(slot);
            let e = table.get_slot(slot);
            if e.is_writable() {
                let u = e.priority.urgency.min(7) as usize;
                let l = buckets[QUEUE_WRITABLE].link_tail(u, slot, table, Self::slot_link_mut::<QUEUE_WRITABLE>);
                let e = table.get_slot_mut(slot);
                (e.links[QUEUE_WRITABLE], e.flags) = (l, e.flags | FLAG_WRITABLE_LINKED);
            }
        }
        self.inner.insert(Box::new(buckets))
    }
    #[inline(always)]
    fn ensure_inner(&mut self, table: &mut StreamTable) -> &mut [UrgencyBuckets<u32>; 2] {
        match self.inner {
            Some(ref mut inner) => inner,
            None => self.materialize_inner(table),
        }
    }
    #[inline]
    pub(crate) fn next<const Q: usize>(&self, table: &StreamTable, conn_send_window: i32) -> Option<u32> {
        if conn_send_window <= 0 {
            return None;
        }
        let slot = if let Some(inner) = self.inner.as_deref() {
            inner[Q].peek_highest()
        } else if Q == QUEUE_WRITABLE {
            table.active_head()
        } else {
            None
        };
        slot.map(|s| table.get_slot(s).sid)
    }
    #[inline(always)]
    fn slot_link_mut<const Q: usize>(t: &mut StreamTable, s: u32) -> Option<&mut IntrusiveLink<u32>> {
        if (s as usize) < INLINE_SLOTS {
            Some(&mut t.inline[s as usize].links[Q])
        } else {
            t.overflow.as_deref_mut().and_then(|ov| ov.entries.get_mut((s as usize) - INLINE_SLOTS)).map(|e| &mut e.links[Q])
        }
    }
    #[inline(always)]
    fn link_slot<const Q: usize>(&mut self, table: &mut StreamTable, slot: u32, u: usize) {
        let inner = self.ensure_inner(table);
        if (table.get_slot(slot).flags & linked_flag(Q)) != 0 {
            return;
        }
        let l = inner[Q].link_tail(u, slot, table, Self::slot_link_mut::<Q>);
        let e = table.get_slot_mut(slot);
        (e.links[Q], e.flags) = (l, e.flags | linked_flag(Q));
    }
    #[inline(always)]
    fn unlink_slot<const Q: usize>(&mut self, table: &mut StreamTable, slot: u32, u: usize) {
        let e = table.get_slot_mut(slot);
        if (e.flags & linked_flag(Q)) == 0 {
            return;
        }
        let link = core::mem::replace(&mut e.links[Q], IntrusiveLink::EMPTY);
        e.flags &= !linked_flag(Q);
        if let Some(inner) = self.inner.as_deref_mut() {
            inner[Q].unlink_links(u, link, table, Self::slot_link_mut::<Q>);
        }
    }
    #[inline(always)]
    fn unlink_both_slots(&mut self, table: &mut StreamTable, slot: u32, u: usize) {
        self.unlink_slot::<QUEUE_WRITABLE>(table, slot, u);
        self.unlink_slot::<QUEUE_READY>(table, slot, u);
    }
    #[inline(always)]
    pub(crate) fn insert_request_stream(
        &mut self, table: &mut StreamTable, sid: u32, (recv_window, send_window): (u32, u32), max_body: u64, expected: Option<u64>, (end_stream, method, priority): (bool, RequestMethod, StreamPriority),
    ) {
        let entry = StreamEntry::new_fast(
            sid,
            recv_window,
            send_window,
            max_body,
            StreamInit { state: if end_stream { StreamState::HalfClosedRemote } else { StreamState::Open }, expected, out_expected: None, headers_received: true, local_headers_sent: false, method, priority },
        );
        let (u, writable) = (priority.urgency.min(7) as usize, send_window > 0);
        let slot = table.insert_new_request_slot(sid, entry);
        self.after_insert(table, slot, writable, u);
    }
    #[inline(always)]
    pub(crate) fn insert_stream(&mut self, table: &mut StreamTable, sid: u32, entry: StreamEntry) {
        let (u, writable) = (entry.priority.urgency.min(7) as usize, entry.is_writable());
        let slot = table.insert_slot(sid, entry);
        self.after_insert(table, slot, writable, u);
    }
    #[inline(always)]
    pub(crate) fn remove_slot(&mut self, table: &mut StreamTable, slot: u32) {
        if self.inner.is_some() {
            let e = table.get_slot(slot);
            if (e.flags & (FLAG_WRITABLE_LINKED | FLAG_READY_LINKED)) != 0 {
                self.unlink_both_slots(table, slot, e.priority.urgency.min(7) as usize);
            }
        }
        table.remove_slot(slot);
    }
    #[inline(always)]
    pub(crate) fn on_half_closed_local_slot(&mut self, table: &mut StreamTable, slot: u32) {
        if self.inner.is_none() {
            let _ = self.materialize_inner(table);
        }
        let e = table.get_slot(slot);
        if (e.flags & (FLAG_WRITABLE_LINKED | FLAG_READY_LINKED)) != 0 {
            self.unlink_both_slots(table, slot, e.priority.urgency.min(7) as usize);
        }
    }
    #[inline]
    pub(crate) fn set_priority(&mut self, table: &mut StreamTable, sid: u32, priority: StreamPriority) -> bool {
        let (new_prio, Some(slot)) = (StreamPriority::new(priority.urgency, priority.incremental), table.slot_of(sid)) else { return false };
        let e = table.get_slot_mut(slot);
        let (old_u, new_u) = (e.priority.urgency.min(7) as usize, new_prio.urgency as usize);
        if old_u == new_u {
            e.priority = new_prio;
            return true;
        }
        let _ = self.ensure_inner(table);
        self.unlink_both_slots(table, slot, old_u);
        let e = table.get_slot_mut(slot);
        e.priority = new_prio;
        if e.is_writable() {
            let r = e.is_data_ready();
            self.on_window_opened_slot(table, slot, new_u, r);
        }
        true
    }
    #[inline]
    pub(crate) fn set_data_ready(&mut self, table: &mut StreamTable, sid: u32, ready: bool) -> bool {
        let Some(slot) = table.slot_of(sid) else { return false };
        let (writable, u) = {
            let e = table.get_slot_mut(slot);
            if ready {
                e.flags |= FLAG_DATA_READY;
            } else {
                e.flags &= !FLAG_DATA_READY;
            }
            (e.is_writable(), e.priority.urgency.min(7) as usize)
        };
        if ready {
            if writable {
                self.link_slot::<QUEUE_READY>(table, slot, u);
            }
        } else if self.inner.is_some() {
            self.unlink_slot::<QUEUE_READY>(table, slot, u);
        }
        true
    }
    #[inline(always)]
    pub(crate) fn on_window_opened_slot(&mut self, table: &mut StreamTable, slot: u32, u: usize, ready: bool) {
        self.link_slot::<QUEUE_WRITABLE>(table, slot, u);
        if ready {
            self.link_slot::<QUEUE_READY>(table, slot, u);
        }
    }
    #[inline]
    pub(crate) fn on_reserved_local_opened_slot(&mut self, table: &mut StreamTable, slot: u32) {
        let e = table.get_slot(slot);
        let (writable, u, ready) = (e.is_writable(), e.priority.urgency.min(7) as usize, e.is_data_ready());
        if writable {
            if self.inner.is_none() && u == 3 {
                return;
            }
            self.on_window_opened_slot(table, slot, u, ready);
        }
    }
    #[inline(always)]
    pub(crate) fn on_data_sent_slot(&mut self, table: &mut StreamTable, slot: u32, u: usize, depleted: bool, rot_w: bool, rot_r: bool) {
        if !(depleted || rot_w || rot_r) {
            return;
        }
        let inner = self.ensure_inner(table);
        if depleted {
            self.unlink_both_slots(table, slot, u);
        } else {
            if rot_w {
                rotate_bucket(&mut inner[QUEUE_WRITABLE], u, slot, table, Self::slot_link_mut::<QUEUE_WRITABLE>);
            }
            if rot_r {
                rotate_bucket(&mut inner[QUEUE_READY], u, slot, table, Self::slot_link_mut::<QUEUE_READY>);
            }
        }
    }
    #[cold]
    #[inline(never)]
    pub(crate) fn apply_send_window_delta(&mut self, table: &mut StreamTable, delta: i64) {
        let (mut cur, mut any_blocked) = (table.active_head(), false);
        while let Some(slot) = cur {
            cur = table.next_active(slot);
            let e = table.get_slot_mut(slot);
            if !e.state.has_active_send_window() {
                continue;
            }
            let was = e.is_writable();
            e.send_window = ((e.send_window as i64) + delta) as i32;
            let now = e.is_writable();
            if self.inner.is_none() {
                any_blocked |= !now;
            } else if was != now {
                let (u, ready) = (e.priority.urgency.min(7) as usize, e.is_data_ready());
                if now {
                    self.on_window_opened_slot(table, slot, u, ready);
                } else {
                    self.unlink_both_slots(table, slot, u);
                }
            }
        }
        if self.inner.is_none() && any_blocked {
            let _ = self.materialize_inner(table);
        }
    }
}
