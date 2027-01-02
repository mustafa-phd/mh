//! Zero-hash O(1) indexed generational connection slab keyed by packed `u64` tokens.
//!
//! Token encoding: `((generation & 0x7fff_ffff) << 32) | (slot_index + 1)`,
//! reserving `0` for `LISTENER_TOKEN` and leaving bit 63 clear for caller-defined
//! tags (such as client vs. upstream sockets in reverse-proxy epoll workers).

/// O(1) indexed generational slab keyed by packed `u64` tokens stored in `epoll_event.data`.
pub struct ConnSlab<T> {
    slots: Vec<SlabSlot<T>>,
    free: Vec<u32>,
    active: usize,
}

struct SlabSlot<T> {
    generation: u32,
    item: Option<T>,
}

const GEN_MASK: u32 = 0x7fff_ffff;

impl<T> ConnSlab<T> {
    /// Creates an empty slab with pre-allocated slot capacity.
    pub fn with_capacity(cap: usize) -> Self {
        Self { slots: Vec::with_capacity(cap), free: Vec::with_capacity(cap), active: 0 }
    }

    /// Returns the number of active items currently stored in the slab.
    #[inline]
    pub fn len(&self) -> usize {
        self.active
    }

    /// Returns `true` if no items are currently stored in the slab.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.active == 0
    }

    /// Encodes `(slot_index, generation)` into a non-zero `u64` token with bit 63 clear.
    #[inline]
    pub fn encode(idx: usize, generation: u32) -> u64 {
        (u64::from(generation & GEN_MASK) << 32) | ((idx as u64) + 1)
    }

    /// Decodes a token produced by [`Self::encode`] back into `(slot_index, generation)`.
    #[inline]
    pub fn decode(token: u64) -> Option<(usize, u32)> {
        let low = (token & 0xffff_ffff) as u32;
        if low == 0 {
            return None;
        }
        Some(((low - 1) as usize, ((token >> 32) as u32) & GEN_MASK))
    }

    /// Inserts `item` and returns its generational token (always non-zero, bit 63 clear).
    #[inline]
    pub fn insert(&mut self, item: T) -> u64 {
        self.active += 1;
        if let Some(idx_u32) = self.free.pop() {
            let idx = idx_u32 as usize;
            let slot = &mut self.slots[idx];
            slot.item = Some(item);
            Self::encode(idx, slot.generation)
        } else {
            let idx = self.slots.len();
            self.slots.push(SlabSlot { generation: 0, item: Some(item) });
            Self::encode(idx, 0)
        }
    }

    /// Looks up a shared reference by generational token in O(1) time.
    #[inline]
    pub fn get(&self, token: u64) -> Option<&T> {
        let (idx, generation) = Self::decode(token)?;
        let slot = self.slots.get(idx)?;
        if (slot.generation & GEN_MASK) == generation {
            slot.item.as_ref()
        } else {
            None
        }
    }

    /// Looks up a mutable reference by generational token in O(1) time.
    #[inline]
    pub fn get_mut(&mut self, token: u64) -> Option<&mut T> {
        let (idx, generation) = Self::decode(token)?;
        let slot = self.slots.get_mut(idx)?;
        if (slot.generation & GEN_MASK) == generation {
            slot.item.as_mut()
        } else {
            None
        }
    }

    /// Removes and returns the item for `token`, bumping the slot generation to invalidate stale tokens.
    #[inline]
    pub fn remove(&mut self, token: u64) -> Option<T> {
        let (idx, generation) = Self::decode(token)?;
        let slot = self.slots.get_mut(idx)?;
        if (slot.generation & GEN_MASK) != generation {
            return None;
        }
        let item = slot.item.take()?;
        slot.generation = slot.generation.wrapping_add(1) & GEN_MASK;
        self.free.push(idx as u32);
        self.active -= 1;
        Some(item)
    }

    /// Iterates over `(token, &T)` for all active items in the slab.
    #[inline]
    pub fn iter(&self) -> impl Iterator<Item = (u64, &T)> {
        self.slots.iter().enumerate().filter_map(|(idx, slot)| slot.item.as_ref().map(|item| (Self::encode(idx, slot.generation), item)))
    }
}
