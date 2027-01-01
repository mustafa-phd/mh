//! Compiled O(1) RFC 9110 §6.5.1 trailer allowlist shared across HTTP/1.1, HTTP/2, and HTTP/3.
//!
//! Uses a 128-bit [`KnownHeader`] bitmask plus up to [`MAX_CUSTOM_ALLOWLIST`] (16) custom names
//! indexed by a seeded 24-slot tagged open-addressed hash table with zero heap allocation.
//!
//! ```
//! use marbhttp_header_secure::{KnownHeader, TrailerAllowlist};
//!
//! let allow = TrailerAllowlist::from_trailer_header(b"ETag, X-Checksum").unwrap();
//! assert!(allow.contains(b"etag"));
//! assert!(allow.contains(b"x-checksum"));
//! assert!(!allow.contains(b"x-other"));
//! let allow2 = TrailerAllowlist::empty().with_known(KnownHeader::ETag);
//! assert!(allow2.contains(b"ETag"));
//! ```

use crate::{_swar, bail_if, classify_known_header, doc_err_enum, is_forbidden_trailer_name, matches_obfuscated_header, tchar_name_valid_no_us, trim_ows, KnownHeader, OBF_TRAILER};
/// Maximum number of non-[`KnownHeader`] custom trailer names stored in a [`TrailerAllowlist`] (`16`).
pub const MAX_CUSTOM_ALLOWLIST: usize = 16;
const ALLOWLIST_INLINE_MAX: usize = 4;
const ALLOWLIST_OVERFLOW: u8 = u8::MAX;
const ALLOWLIST_SLOTS: usize = 24;
const ALLOWLIST_EMPTY_SLOT: u8 = 0;
const DEFAULT_ALLOWLIST_SEED: u64 = 0x243f_6a88_85a3_08d3;
const _: () = assert!(KnownHeader::COUNT <= 128);
doc_err_enum! {
    /// Error returned when compiling or extending a [`TrailerAllowlist`].
    #[non_exhaustive]
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub enum TrailerAllowlistError {
        Overflow => "More than `MAX_CUSTOM_ALLOWLIST` (16) custom trailer names were supplied.", "trailer allowlist custom-slot overflow";
        ForbiddenTrailer => "Declared trailer name is forbidden by RFC 9110 §6.5.1.", "forbidden trailer header name";
        MalformedName => "Declared trailer name violated RFC 9110 token syntax.", "malformed trailer header name";
    }
}
#[inline(always)]
const fn known_has(mask: [u64; 2], idx: usize) -> bool {
    (mask[idx >> 6] & (1u64 << (idx & 63))) != 0
}
#[inline(always)]
const fn known_set(mask: &mut [u64; 2], idx: usize) {
    mask[idx >> 6] |= 1u64 << (idx & 63);
}
#[inline]
fn next_allowlist_seed() -> u64 {
    #[cfg(feature = "std")]
    {
        use core::hash::{BuildHasher, Hasher};
        let mut h = std::collections::hash_map::RandomState::new().build_hasher();
        h.write_u64(DEFAULT_ALLOWLIST_SEED);
        h.finish()
    }
    #[cfg(not(feature = "std"))]
    {
        _swar::next_intmap_seed()
    }
}
#[inline(always)]
const fn fold_allowlist_seed(seed: u64) -> u32 {
    (seed ^ (seed >> 32)) as u32
}
#[inline(always)]
fn hash_header_ci(name: &[u8], seed: u32) -> u32 {
    let wide = DEFAULT_ALLOWLIST_SEED ^ u64::from(seed) ^ (u64::from(seed.rotate_left(13)) << 32);
    let mixed = _swar::hash_bytes_wy::<true>(name, wide);
    (mixed ^ (mixed >> 32)) as u32
}
#[inline(always)]
const fn next_allowlist_slot(slot: usize) -> usize {
    let next = slot + 1;
    if next == ALLOWLIST_SLOTS {
        0
    } else {
        next
    }
}
#[inline(always)]
fn allowlist_slot_and_tag(h: u32) -> (usize, u8) {
    let slot = ((u64::from(h) * (ALLOWLIST_SLOTS as u64)) >> 32) as usize;
    let tag = ((h >> 24) as u8) & 0x0F;
    (slot, (if tag == 0 { 1 } else { tag }) << 4)
}
#[inline(always)]
fn is_forbidden_trailer_obf(name: &[u8], has_us: bool) -> bool {
    is_forbidden_trailer_name(name) || (has_us && matches_obfuscated_header(name, OBF_TRAILER))
}
/// Compiled O(1) trailer allowlist using a 128-bit [`KnownHeader`] bitmask plus up to
/// [`MAX_CUSTOM_ALLOWLIST`] (16) custom names indexed by a seeded 24-slot tagged open-addressed hash table.
#[derive(Clone, Copy, Debug)]
pub struct TrailerAllowlist<'a> {
    known_mask: [u64; 2],
    seed: u32,
    custom_len_mask: u16,
    custom_len: u8,
    slots: [u8; ALLOWLIST_SLOTS],
    custom: [&'a [u8]; MAX_CUSTOM_ALLOWLIST],
}
const _: () = assert!(core::mem::size_of::<TrailerAllowlist<'_>>() <= 304);
const _: () = assert!(core::mem::align_of::<TrailerAllowlist<'_>>() == core::mem::align_of::<u64>());
impl PartialEq for TrailerAllowlist<'_> {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        if self.is_overflowed() || other.is_overflowed() {
            return self.is_overflowed() && other.is_overflowed();
        }
        if self.known_mask != other.known_mask || self.custom_len != other.custom_len || self.custom_len_mask != other.custom_len_mask {
            return false;
        }
        self.custom[..self.custom_len as usize].iter().all(|&c| other._contains_custom(c))
    }
}
impl Eq for TrailerAllowlist<'_> {}
impl core::hash::Hash for TrailerAllowlist<'_> {
    #[inline]
    fn hash<H: core::hash::Hasher>(&self, state: &mut H) {
        if self.is_overflowed() {
            state.write_u8(ALLOWLIST_OVERFLOW);
            return;
        }
        state.write_u8(0);
        self.known_mask.hash(state);
        self.custom_len.hash(state);
        self.custom_len_mask.hash(state);
        let (mut xor, mut sum) = (0u64, 0u64);
        for &c in &self.custom[..self.custom_len as usize] {
            let h = _swar::hash_bytes_wy::<true>(c, DEFAULT_ALLOWLIST_SEED);
            xor ^= h;
            sum = sum.wrapping_add(h);
        }
        state.write_u64(xor);
        state.write_u64(sum);
    }
}
impl<'a> TrailerAllowlist<'a> {
    /// Creates an empty allowlist rejecting all trailer names until entries are added.
    #[inline(always)]
    pub const fn empty() -> Self {
        Self::empty_with_seed(DEFAULT_ALLOWLIST_SEED)
    }
    /// Creates an empty allowlist initialized with an explicit hash `seed` (useful in `no_std` or deterministic environments).
    #[inline(always)]
    pub const fn empty_with_seed(seed: u64) -> Self {
        Self { known_mask: [0; 2], seed: fold_allowlist_seed(seed), custom_len_mask: 0, custom_len: 0, slots: [ALLOWLIST_EMPTY_SLOT; ALLOWLIST_SLOTS], custom: [b""; MAX_CUSTOM_ALLOWLIST] }
    }
    #[inline(always)]
    const fn overflowed() -> Self {
        Self {
            known_mask: [0; 2],
            seed: fold_allowlist_seed(DEFAULT_ALLOWLIST_SEED),
            custom_len_mask: 0,
            custom_len: ALLOWLIST_OVERFLOW,
            slots: [ALLOWLIST_EMPTY_SLOT; ALLOWLIST_SLOTS],
            custom: [b""; MAX_CUSTOM_ALLOWLIST],
        }
    }
    /// Returns `true` if construction exceeded [`MAX_CUSTOM_ALLOWLIST`] custom names (causing this allowlist to fail closed).
    #[inline(always)]
    pub const fn is_overflowed(&self) -> bool {
        self.custom_len == ALLOWLIST_OVERFLOW
    }
    /// Allows standard [`KnownHeader`] `h` in O(1) via bitmask.
    #[inline]
    pub const fn with_known(mut self, h: KnownHeader) -> Self {
        if !self.is_overflowed() {
            known_set(&mut self.known_mask, h.index());
        }
        self
    }
    /// Returns `true` if any [`KnownHeader`] bit is set in this allowlist.
    #[doc(hidden)]
    #[inline(always)]
    pub const fn _has_known(&self) -> bool {
        (self.known_mask[0] | self.known_mask[1]) != 0
    }
    #[inline(always)]
    fn contains_custom_inline(&self, name: &[u8], len: usize) -> bool {
        self.custom[..len].iter().any(|&c| _swar::eq_ascii_ci(name, c))
    }
    #[inline]
    fn insert_slot(&mut self, idx: usize) {
        let (mut slot, want_tag) = allowlist_slot_and_tag(hash_header_ci(self.custom[idx], self.seed));
        while self.slots[slot] != ALLOWLIST_EMPTY_SLOT {
            slot = next_allowlist_slot(slot);
        }
        self.slots[slot] = want_tag | (idx as u8);
    }
    #[cold]
    #[inline(never)]
    fn promote_to_hash_table(&mut self, auto_seed: bool) {
        if auto_seed {
            self.seed = fold_allowlist_seed(next_allowlist_seed());
        }
        for j in 0..ALLOWLIST_INLINE_MAX {
            self.insert_slot(j);
        }
    }
    #[inline]
    fn push_name_classified(&mut self, n: &'a [u8], known: Option<KnownHeader>, auto_seed: bool) -> bool {
        if let Some(kh) = known {
            known_set(&mut self.known_mask, kh.index());
            return true;
        }
        let len = self.custom_len as usize;
        let len_bit = 1u16 << n.len().min(15);
        if len <= ALLOWLIST_INLINE_MAX {
            if (self.custom_len_mask & len_bit) != 0 && self.contains_custom_inline(n, len) {
                return true;
            }
            if len < ALLOWLIST_INLINE_MAX {
                self.custom[len] = n;
                self.custom_len = (len + 1) as u8;
                self.custom_len_mask |= len_bit;
                return true;
            }
            self.promote_to_hash_table(auto_seed);
        }
        let (mut slot, want_tag) = allowlist_slot_and_tag(hash_header_ci(n, self.seed));
        loop {
            let entry = self.slots[slot];
            if entry == ALLOWLIST_EMPTY_SLOT {
                if len >= MAX_CUSTOM_ALLOWLIST {
                    return false;
                }
                self.custom[len] = n;
                self.slots[slot] = want_tag | (len as u8);
                self.custom_len = (len + 1) as u8;
                self.custom_len_mask |= len_bit;
                return true;
            } else if (entry & 0xF0) == want_tag && _swar::eq_ascii_ci(n, self.custom[(entry & 0x0F) as usize]) {
                return true;
            }
            slot = next_allowlist_slot(slot);
        }
    }
    #[inline]
    fn push_name(&mut self, n: &'a [u8], auto_seed: bool) -> bool {
        self.push_name_classified(n, classify_known_header(n), auto_seed)
    }
    #[inline]
    pub(crate) fn from_raw_slice_unchecked(names: &[&'a [u8]]) -> Option<Self> {
        let mut out = Self::empty();
        for &n in names {
            if !out.push_name(n, true) {
                return None;
            }
        }
        Some(out)
    }
    #[cold]
    #[inline(never)]
    fn rollback_extend(&mut self, saved_known: [u64; 2], saved_len: u8, saved_len_mask: u16) {
        self.known_mask = saved_known;
        self.custom_len_mask = saved_len_mask;
        let (cur, prev) = (self.custom_len as usize, saved_len as usize);
        if cur > prev {
            self.custom[prev..cur].fill(b"");
            self.custom_len = saved_len;
            if cur > ALLOWLIST_INLINE_MAX {
                self.slots.fill(ALLOWLIST_EMPTY_SLOT);
                if prev > ALLOWLIST_INLINE_MAX {
                    for j in 0..prev {
                        self.insert_slot(j);
                    }
                }
            }
        }
    }
    #[inline]
    fn try_from_slice_inner(names: &[&'a [u8]], seed: u64, auto_seed: bool) -> Result<Self, TrailerAllowlistError> {
        let mut out = Self::empty_with_seed(seed);
        for &n in names {
            if !n.is_empty() && !out.push_name(n, auto_seed) {
                return Err(TrailerAllowlistError::Overflow);
            }
        }
        Ok(out)
    }
    /// Compiles a slice of trailer names into an O(1) [`TrailerAllowlist`] using an explicit hash `seed`,
    /// returning `Err(TrailerAllowlistError::Overflow)` if more than [`MAX_CUSTOM_ALLOWLIST`] (16) custom names are supplied.
    #[inline]
    pub fn try_from_slice_with_seed(names: &[&'a [u8]], seed: u64) -> Result<Self, TrailerAllowlistError> {
        Self::try_from_slice_inner(names, seed, false)
    }
    /// Compiles a slice of trailer names into an O(1) [`TrailerAllowlist`],
    /// returning `Err(TrailerAllowlistError::Overflow)` if more than [`MAX_CUSTOM_ALLOWLIST`] (16) custom names are supplied.
    #[inline]
    pub fn try_from_slice(names: &[&'a [u8]]) -> Result<Self, TrailerAllowlistError> {
        Self::try_from_slice_inner(names, DEFAULT_ALLOWLIST_SEED, true)
    }
    /// Compiles a slice of trailer names into an O(1) [`TrailerAllowlist`] using an explicit hash `seed`;
    /// fails closed if more than [`MAX_CUSTOM_ALLOWLIST`] (16) custom names are supplied.
    #[inline]
    pub fn from_slice_with_seed(names: &[&'a [u8]], seed: u64) -> Self {
        Self::try_from_slice_with_seed(names, seed).unwrap_or_else(|_| Self::overflowed())
    }
    /// Compiles a slice of trailer names into an O(1) [`TrailerAllowlist`];
    /// fails closed (rejecting all trailers, [`Self::is_overflowed`] `== true`) if more than
    /// [`MAX_CUSTOM_ALLOWLIST`] (16) custom names are supplied instead of silently truncating.
    #[inline]
    pub fn from_slice(names: &[&'a [u8]]) -> Self {
        Self::try_from_slice(names).unwrap_or_else(|_| Self::overflowed())
    }
    #[inline]
    fn extend_from_trailer_header_inner(&mut self, value: &'a [u8], auto_seed: bool) -> Result<(), TrailerAllowlistError> {
        bail_if!(self.is_overflowed(), TrailerAllowlistError::Overflow);
        let (saved_known, saved_len, saved_len_mask) = (self.known_mask, self.custom_len, self.custom_len_mask);
        for tok in value.split(|&b| b == b',').map(trim_ows).filter(|t| !t.is_empty()) {
            if let Some(kh) = classify_known_header(tok) {
                if kh.is_forbidden_trailer() {
                    self.rollback_extend(saved_known, saved_len, saved_len_mask);
                    return Err(TrailerAllowlistError::ForbiddenTrailer);
                }
                known_set(&mut self.known_mask, kh.index());
                continue;
            }
            let Ok(has_us) = tchar_name_valid_no_us(tok) else {
                self.rollback_extend(saved_known, saved_len, saved_len_mask);
                return Err(TrailerAllowlistError::MalformedName);
            };
            if is_forbidden_trailer_obf(tok, has_us) {
                self.rollback_extend(saved_known, saved_len, saved_len_mask);
                return Err(TrailerAllowlistError::ForbiddenTrailer);
            } else if !self.push_name_classified(tok, None, auto_seed) {
                *self = Self::overflowed();
                return Err(TrailerAllowlistError::Overflow);
            }
        }
        Ok(())
    }
    /// Parses an RFC 9110 `Trailer` header value (`#field-name`) and merges its declared field names into this
    /// allowlist atomically, rejecting malformed tokens, RFC 9110 §6.5.1 forbidden trailer names, and custom-slot overflow.
    #[inline]
    pub fn extend_from_trailer_header(&mut self, value: &'a [u8]) -> Result<(), TrailerAllowlistError> {
        let auto_seed = self.seed == fold_allowlist_seed(DEFAULT_ALLOWLIST_SEED);
        self.extend_from_trailer_header_inner(value, auto_seed)
    }
    /// Parses an RFC 9110 `Trailer` header value (`#field-name`) into an O(1) [`TrailerAllowlist`] using an explicit hash `seed`,
    /// rejecting malformed tokens, RFC 9110 §6.5.1 forbidden trailer names, and custom-slot overflow.
    #[inline]
    pub fn from_trailer_header_with_seed(value: &'a [u8], seed: u64) -> Result<Self, TrailerAllowlistError> {
        let mut out = Self::empty_with_seed(seed);
        out.extend_from_trailer_header_inner(value, false)?;
        Ok(out)
    }
    /// Parses an RFC 9110 `Trailer` header value (`#field-name`) into an O(1) [`TrailerAllowlist`],
    /// rejecting malformed tokens, RFC 9110 §6.5.1 forbidden trailer names, and custom-slot overflow.
    #[inline]
    pub fn from_trailer_header(value: &'a [u8]) -> Result<Self, TrailerAllowlistError> {
        let mut out = Self::empty();
        out.extend_from_trailer_header_inner(value, true)?;
        Ok(out)
    }
    /// Checks whether `name` is in the custom-name table (ASCII case-insensitive).
    #[doc(hidden)]
    #[inline]
    pub fn _contains_custom(&self, name: &[u8]) -> bool {
        if (self.custom_len_mask & (1u16 << name.len().min(15))) == 0 {
            return false;
        }
        let len = self.custom_len as usize;
        if len <= ALLOWLIST_INLINE_MAX {
            return self.contains_custom_inline(name, len);
        }
        let (mut slot, want_tag) = allowlist_slot_and_tag(hash_header_ci(name, self.seed));
        loop {
            let entry = self.slots[slot];
            if entry == ALLOWLIST_EMPTY_SLOT {
                return false;
            } else if (entry & 0xF0) == want_tag && _swar::eq_ascii_ci(name, self.custom[(entry & 0x0F) as usize]) {
                return true;
            }
            slot = next_allowlist_slot(slot);
        }
    }
    /// Checks whether `name` (with pre-classified `known`) is permitted by this allowlist.
    #[doc(hidden)]
    #[inline(always)]
    pub fn _contains_classified(&self, name: &[u8], known: Option<KnownHeader>) -> bool {
        if name.is_empty() || self.is_overflowed() {
            return false;
        } else if let Some(kh) = known {
            return known_has(self.known_mask, kh.index());
        }
        self._contains_custom(name)
    }
    /// Returns `true` if `name` is permitted by this allowlist (always `false` if [`Self::is_overflowed`]).
    #[inline(always)]
    pub fn contains(&self, name: &[u8]) -> bool {
        if name.is_empty() || self.is_overflowed() {
            return false;
        }
        if !self._has_known() {
            return self._contains_custom(name);
        }
        self._contains_classified(name, classify_known_header(name))
    }
}
