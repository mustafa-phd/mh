//! Zero-copy, stack-allocated, `no_std` streaming multipart decoder and encoder (RFC 2046 / RFC 7578).
//!
//! ```rust
//! use marbhttp_body::{SliceSink, multipart::{MultipartConfig, MultipartDecoder, MultipartEncoder, MultipartStep}};
//! let (mut buf, mut enc) = ([0u8; 128], MultipartEncoder::new(b"bnd").unwrap());
//! let mut sink = SliceSink::new(&mut buf);
//! enc.start_form_part(b"k", None, None, [], &mut sink).unwrap();
//! enc.write_body(b"hi", &mut sink).unwrap(); enc.finish(&mut sink).unwrap();
//! let mut dec = MultipartDecoder::new(b"bnd", MultipartConfig::new()).unwrap();
//! let wire = sink.as_slice();
//! assert!(matches!(dec.step(wire), Ok(MultipartStep::PartStart { .. })));
//! ```

#[cfg(feature = "alloc")]
use marbhttp_header_secure::_swar::{hash_bytes_wy, next_intmap_seed, splitmix64};
pub use marbhttp_header_secure::ContentRange;
use marbhttp_header_secure::{
    _swar::{is_ctl_byte, scan_quoted_checked, skip_ows, u64_dec_len, word_has_mask, write_u64_slice, HEX_LOWER},
    bail_if,
    binary_http::write_atomic,
    content_disposition::_parse_disposition_raw_strict,
    doc_struct_enum, trim_ows, value_control_free, ByteSink, SinkOverflow, SliceSink, TE_TOKEN_CHARS_STATIC,
};

use crate::{find_byte_simd, find_simd_32_16, find_two_bytes_simd, is_common_hdr_byte, scan_trailer_line_fast, scan_val_ctl_or_eol, validate_token_name, HEX_UPPER_STATIC};

#[doc = "Maximum RFC 2046 boundary length in bytes (`70`)."]
pub const MAX_BOUNDARY_LEN: usize = 70;
const MAX_DELIM_LEN: usize = MAX_BOUNDARY_LEN + 4;
const MAX_TRANSPORT_PAD: usize = 64;
#[inline(always)]
const fn is_bchar(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'\'' | b'(' | b')' | b'+' | b'_' | b',' | b'-' | b'.' | b'/' | b':' | b'=' | b'?' | b' ')
}
#[inline(always)]
fn is_attr_char(b: u8) -> bool {
    TE_TOKEN_CHARS_STATIC[b as usize] && b != b'%' && b != b'\'' && b != b'*'
}
#[inline(always)]
const fn is_safe_q(b: u8) -> bool {
    b >= 0x20 && b < 0x7F && b != b'"' && b != b'\\'
}
#[inline(always)]
const fn is_strict_ctl(b: u8) -> bool {
    b < 0x20 || b == 0x7F
}
#[inline(always)]
fn boundary_needs_quotes(bnd: &[u8]) -> bool {
    let mut i = 0;
    while i < bnd.len() {
        if !TE_TOKEN_CHARS_STATIC[bnd[i] as usize] {
            return true;
        }
        i += 1;
    }
    false
}
define_body_error!(#[doc = "Errors returned by streaming multipart decoders, encoders, and `Content-Disposition` parsing."] MultipartError { InvalidBoundary => "invalid RFC 2046 multipart boundary", TooManyParts => "multipart stream exceeds maximum part count", TooManyHeaders => "multipart part exceeds maximum header count", HeaderLineTooLong => "multipart part header line exceeds maximum length", HeaderBytesTooLarge => "multipart headers exceed maximum byte budget", MalformedHeader => "malformed multipart part header", PartBodyTooLarge => "multipart part body exceeds maximum size", TotalBodyTooLarge => "multipart total body exceeds maximum size", PreambleTooLarge => "multipart preamble exceeds maximum size", EpilogueTooLarge => "multipart epilogue exceeds maximum size", MalformedDelimiter => "malformed multipart boundary delimiter", PrematureEof => "multipart stream ended before closing boundary", InvalidContentDisposition => "malformed Content-Disposition header", InvalidField => "invalid control or forbidden character in multipart field", InvalidRange => "invalid byte range for multipart/byteranges", AlreadyFinished => "multipart encoder already finished", SinkOverflow => "destination byte sink overflow", ForbiddenHeader => "multipart header rejected by security policy", FieldNotAllowed => "multipart field name not permitted by allowlist" });
define_config_builders!(#[doc = "Secure-by-default limits for streaming multipart decoding."] MultipartConfig {
    max_parts: usize = 1024 => with_max_parts : "Maximum number of parts in a multipart stream (default: 1024).", max_part_headers: usize = 64 => with_max_part_headers : "Maximum number of header lines per part (default: 64).",
    max_part_header_line: usize = 8192 => with_max_part_header_line : "Maximum byte length of a single part header line excluding line terminator (default: 8192).", max_header_bytes_per_part: usize = 16 * 1024 => with_max_header_bytes_per_part : "Maximum cumulative header bytes per part (default: 16 KiB).",
    max_total_header_bytes: usize = 64 * 1024 => with_max_total_header_bytes : "Maximum cumulative header bytes across all parts (default: 64 KiB).", max_part_body: u64 = 16 * 1024 * 1024 => with_max_part_body : "Maximum payload bytes for a single part (default: 16 MiB).",
    max_total_body: u64 = 64 * 1024 * 1024 => with_max_total_body : "Maximum cumulative payload bytes across all parts (default: 64 MiB).", max_preamble_bytes: usize = 4096 => with_max_preamble_bytes : "Maximum ignored preamble bytes before the first boundary (default: 4096).",
    max_epilogue_bytes: usize = 4096 => with_max_epilogue_bytes : "Maximum ignored epilogue bytes after the closing boundary (default: 4096).", max_boundary_len: usize = MAX_BOUNDARY_LEN => with_max_boundary_len : "Maximum accepted boundary byte length, clamped to RFC 2046 limit 70 (default: 70).",
    strict_crlf: bool = true => with_strict_crlf : "Require strict `\\r\\n` line terminators (default: `true`).",
});
doc_struct_enum!(#[doc = "One explicit-advance pull step from [`MultipartDecoder::step`]."] #[must_use] #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)] pub enum MultipartStep<'a> {
    PartStart => "A new part delimiter was consumed; part headers follow." { consumed: usize => "Number of input bytes to advance before the next `step()` call.", }
    Header => "One validated part header line (`name` and OWS-trimmed `value`)." { name: &'a [u8] => "Header field name bytes.", value: &'a [u8] => "OWS-trimmed header field value bytes.", consumed: usize => "Number of input bytes to advance before the next `step()` call.", }
    HeadersEnd => "End of the current part's header section; part body follows." { consumed: usize => "Number of input bytes to advance before the next `step()` call.", }
    Body => "Zero-copy slice of the current part's payload bytes." { data: &'a [u8] => "Zero-copy payload slice borrowed from the caller buffer.", consumed: usize => "Number of input bytes to advance before the next `step()` call.", }
    PartEnd => "End of the current part (next boundary or closing delimiter reached)." { consumed: usize => "Number of input bytes to advance before the next `step()` call.", }
    Done => "Closing `--boundary--` delimiter was reached (or trailing epilogue bytes were consumed)." { consumed: usize => "Number of input bytes to advance.", }
    Incomplete => "Need more input bytes; advance caller buffer by `consumed` first." { consumed: usize => "Number of input bytes already consumed before stalling.", }
});
type ME = MultipartError;
type MS<'a> = MultipartStep<'a>;
impl From<SinkOverflow> for ME {
    #[inline(always)]
    fn from(_: SinkOverflow) -> Self {
        Self::SinkOverflow
    }
}
#[doc = "Validates an RFC 2046 §5.1.1 multipart boundary against `max_len` (clamped to `70`)."]
#[inline]
pub const fn validate_boundary(boundary: &[u8], max_len: usize) -> Result<(), ME> {
    let cap = if max_len < MAX_BOUNDARY_LEN { max_len } else { MAX_BOUNDARY_LEN };
    if boundary.is_empty() || boundary.len() > cap || boundary[boundary.len() - 1] == b' ' {
        return Err(ME::InvalidBoundary);
    }
    let mut i = 0;
    while i < boundary.len() {
        if !is_bchar(boundary[i]) {
            return Err(ME::InvalidBoundary);
        }
        i += 1;
    }
    Ok(())
}
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DecState {
    Preamble,
    Headers,
    Body,
    AfterNextDelim,
    CloseEol,
    CloseCr,
    Done,
    Errored,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DelimSuffix {
    NextPart(usize),
    Close(usize),
    NotDelimiter,
    NeedMore,
}
#[doc = "Per-field multipart policy rule matching a `Content-Disposition` `name` parameter with an optional tighter body byte limit."]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct FieldRule<'a> {
    #[doc = "Expected `Content-Disposition` `name` parameter bytes."]
    pub name: &'a [u8],
    #[doc = "Optional tighter per-part body byte cap (clamped to `config.max_part_body`)."]
    pub max_body: Option<u64>,
}
impl<'a> FieldRule<'a> {
    #[doc = "Creates a rule matching field `name` with the decoder's default `max_part_body`."]
    #[inline(always)]
    pub const fn new(name: &'a [u8]) -> Self {
        Self { name, max_body: None }
    }
    #[doc = "Sets a per-field maximum body byte limit."]
    #[inline(always)]
    pub const fn with_max_body(mut self, max_body: u64) -> Self {
        (self.max_body = Some(max_body), self).1
    }
}
const DEFAULT_FIELD_RULE_SEED: u64 = 0x9E37_79B9_7F4A_7C15;
const MAX_INLINE_FIELD_RULES: usize = 16;
const INLINE_RULE_SLOTS: usize = 32;
const INLINE_RULE_EMPTY: u8 = 0;

#[inline]
const fn hash_field_rule_name(name: &[u8], seed: u64) -> u32 {
    let mut h = seed ^ ((name.len() as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15));
    let mut i = 0;
    while i < name.len() {
        h = (h ^ (name[i] as u64)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        h ^= h >> 27;
        i += 1;
    }
    h = h.wrapping_mul(0x94D0_49BB_1331_11EB);
    (h ^ (h >> 32)) as u32
}

#[inline(always)]
const fn inline_rule_slot_and_tag(h: u32) -> (usize, u8) {
    let slot = (h as usize) & (INLINE_RULE_SLOTS - 1);
    let tag = ((h >> 24) as u8) & 0x0F;
    (slot, (if tag == 0 { 1 } else { tag }) << 4)
}

#[inline]
const fn bytes_eq_const(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut i = 0;
    while i < a.len() {
        if a[i] != b[i] {
            return false;
        }
        i += 1;
    }
    true
}

#[inline]
const fn build_inline_rule_index(rules: &[FieldRule<'_>], seed: u64) -> ([u8; INLINE_RULE_SLOTS], u32, bool) {
    let mut slots = [INLINE_RULE_EMPTY; INLINE_RULE_SLOTS];
    let mut len_mask = 0u32;
    let mut i = 0;
    while i < rules.len() {
        let l = rules[i].name.len();
        len_mask |= 1u32 << if l < 31 { l } else { 31 };
        i += 1;
    }
    if rules.len() > MAX_INLINE_FIELD_RULES {
        return (slots, len_mask, false);
    }
    let mut j = 0;
    while j < rules.len() {
        let (mut slot, want_tag) = inline_rule_slot_and_tag(hash_field_rule_name(rules[j].name, seed));
        loop {
            let entry = slots[slot];
            if entry == INLINE_RULE_EMPTY {
                slots[slot] = want_tag | (j as u8);
                break;
            }
            if (entry & 0xF0) == want_tag && bytes_eq_const(rules[(entry & 0x0F) as usize].name, rules[j].name) {
                break;
            }
            slot = (slot + 1) & (INLINE_RULE_SLOTS - 1);
        }
        j += 1;
    }
    (slots, len_mask, true)
}

#[doc = "Optional zero-allocation per-field size limits and field-name allowlist for [`MultipartDecoder`]."]
#[derive(Clone, Copy, Debug)]
pub struct MultipartFieldRules<'a> {
    #[doc = "Field rules matched against each part's `Content-Disposition` `name` parameter."]
    pub rules: &'a [FieldRule<'a>],
    #[doc = "When `true`, reject parts whose `name` is missing or not listed in `rules` with [`MultipartError::FieldNotAllowed`]."]
    pub allowlist_only: bool,
    slots: [u8; INLINE_RULE_SLOTS],
    len_mask: u32,
    seed: u64,
    indexed: bool,
}
impl PartialEq for MultipartFieldRules<'_> {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        self.rules == other.rules && self.allowlist_only == other.allowlist_only
    }
}
impl Eq for MultipartFieldRules<'_> {}
impl core::hash::Hash for MultipartFieldRules<'_> {
    #[inline]
    fn hash<H: core::hash::Hasher>(&self, state: &mut H) {
        self.rules.hash(state);
        self.allowlist_only.hash(state);
    }
}
impl<'a> MultipartFieldRules<'a> {
    #[doc = "Creates per-field limit rules without rejecting unlisted field names."]
    #[inline]
    pub const fn new(rules: &'a [FieldRule<'a>]) -> Self {
        Self::new_with_seed(rules, DEFAULT_FIELD_RULE_SEED)
    }
    #[doc = "Creates per-field limit rules indexed with an explicit hash `seed`."]
    #[inline]
    pub const fn new_with_seed(rules: &'a [FieldRule<'a>], seed: u64) -> Self {
        let (slots, len_mask, indexed) = build_inline_rule_index(rules, seed);
        Self { rules, allowlist_only: false, slots, len_mask, seed, indexed }
    }
    #[doc = "Creates a strict allowlist rejecting any field name not present in `rules`."]
    #[inline]
    pub const fn allowlist(rules: &'a [FieldRule<'a>]) -> Self {
        Self::new(rules).with_allowlist_only(true)
    }
    #[doc = "Re-indexes these rules with an explicit hash `seed` for deterministic or DoS-hardened lookup."]
    #[inline]
    pub const fn with_seed(self, seed: u64) -> Self {
        let (slots, len_mask, indexed) = build_inline_rule_index(self.rules, seed);
        Self { rules: self.rules, allowlist_only: self.allowlist_only, slots, len_mask, seed, indexed }
    }
    #[doc = "Configures whether unlisted or unnamed parts are rejected."]
    #[inline(always)]
    pub const fn with_allowlist_only(mut self, allowlist_only: bool) -> Self {
        (self.allowlist_only = allowlist_only, self).1
    }
}
#[doc = "Shared per-field multipart rule matcher unifying borrowed [`MultipartFieldRules`] and owned `MultipartConstraints`."]
pub trait MultipartRuleMatcher {
    #[doc = "Returns `true` when parts whose `Content-Disposition` `name` is missing or unlisted must be rejected with [`MultipartError::FieldNotAllowed`]."]
    fn allowlist_only(&self) -> bool;
    #[doc = "Matches an unescaped `Content-Disposition` `name`, returning `Some(max_body)` if a rule exists for `name`."]
    fn match_field(&self, name: &[u8]) -> Option<Option<u64>>;
    #[doc(hidden)]
    #[inline]
    fn match_escaped_long(&self, _raw_name: &[u8], _min_len: usize) -> Option<Option<u64>> {
        None
    }
    #[doc(hidden)]
    #[inline]
    fn step_decoder<'a, D: MultipartStreamDecoder + ?Sized>(&self, dec: &mut D, buf: &'a [u8]) -> Result<MS<'a>, ME> {
        dec.step(buf)
    }
    #[doc(hidden)]
    #[cfg(feature = "alloc")]
    #[inline]
    fn collect_bounded<D: MultipartStreamDecoder>(&self, dec: &mut D, input: &[u8], max_total_bytes: usize) -> Result<alloc::vec::Vec<CollectedPart>, ME> {
        collect_multipart_inner(dec, input, max_total_bytes, |d, b| self.step_decoder(d, b))
    }
}
impl<T: MultipartRuleMatcher + ?Sized> MultipartRuleMatcher for &T {
    #[inline(always)]
    fn allowlist_only(&self) -> bool {
        (**self).allowlist_only()
    }
    #[inline(always)]
    fn match_field(&self, name: &[u8]) -> Option<Option<u64>> {
        (**self).match_field(name)
    }
    #[inline]
    fn match_escaped_long(&self, raw_name: &[u8], min_len: usize) -> Option<Option<u64>> {
        (**self).match_escaped_long(raw_name, min_len)
    }
    #[inline]
    fn step_decoder<'a, D: MultipartStreamDecoder + ?Sized>(&self, dec: &mut D, buf: &'a [u8]) -> Result<MS<'a>, ME> {
        (**self).step_decoder(dec, buf)
    }
    #[cfg(feature = "alloc")]
    #[inline]
    fn collect_bounded<D: MultipartStreamDecoder>(&self, dec: &mut D, input: &[u8], max_total_bytes: usize) -> Result<alloc::vec::Vec<CollectedPart>, ME> {
        (**self).collect_bounded(dec, input, max_total_bytes)
    }
}
impl MultipartRuleMatcher for MultipartFieldRules<'_> {
    #[inline(always)]
    fn allowlist_only(&self) -> bool {
        self.allowlist_only
    }
    #[inline]
    fn match_field(&self, name: &[u8]) -> Option<Option<u64>> {
        if (self.len_mask & (1u32 << name.len().min(31))) == 0 {
            return None;
        }
        if self.indexed {
            let (mut slot, want_tag) = inline_rule_slot_and_tag(hash_field_rule_name(name, self.seed));
            loop {
                let entry = self.slots[slot];
                if entry == INLINE_RULE_EMPTY {
                    return None;
                }
                if (entry & 0xF0) == want_tag {
                    let rule = &self.rules[(entry & 0x0F) as usize];
                    if rule.name == name {
                        return Some(rule.max_body);
                    }
                }
                slot = (slot + 1) & (INLINE_RULE_SLOTS - 1);
            }
        }
        self.rules.iter().find(|r| r.name == name).map(|r| r.max_body)
    }
    #[inline]
    fn match_escaped_long(&self, raw_name: &[u8], min_len: usize) -> Option<Option<u64>> {
        if (self.len_mask & (1u32 << 31)) == 0 {
            return None;
        }
        #[cfg(feature = "alloc")]
        {
            let unescaped = unescape_param_vec(raw_name).ok()?;
            (unescaped.len() > min_len).then(|| self.match_field(&unescaped)).flatten()
        }
        #[cfg(not(feature = "alloc"))]
        {
            self.rules.iter().find(|r| r.name.len() > min_len && r.name.len() <= raw_name.len() && unescaped_name_eq(raw_name, r.name).unwrap_or(false)).map(|r| r.max_body)
        }
    }
    #[inline]
    fn step_decoder<'a, D: MultipartStreamDecoder + ?Sized>(&self, dec: &mut D, buf: &'a [u8]) -> Result<MS<'a>, ME> {
        dec.step_with_rules(buf, self)
    }
    #[cfg(feature = "alloc")]
    #[inline]
    fn collect_bounded<D: MultipartStreamDecoder>(&self, dec: &mut D, input: &[u8], max_total_bytes: usize) -> Result<alloc::vec::Vec<CollectedPart>, ME> {
        dec.collect_with_field_rules(input, max_total_bytes, self)
    }
}
#[cfg(feature = "alloc")]
#[inline(always)]
fn constraint_slot_cap(entry_cap: usize, min_cap: usize) -> usize {
    if entry_cap == 0 {
        0
    } else {
        (entry_cap.saturating_mul(4).saturating_add(2) / 3).next_power_of_two().max(min_cap)
    }
}
#[cfg(feature = "alloc")]
#[inline(always)]
fn mix_rule_hash(acc: u64, name_hash: u64, name_len: usize, max_body: Option<u64>) -> u64 {
    let mb = match max_body {
        Some(v) => v ^ 0x9E37_79B9_7F4A_7C15,
        None => 0x517C_C1B7_2722_0A95,
    };
    splitmix64(acc ^ name_hash ^ ((name_len as u64).wrapping_mul(0xBF58_476D_1CE4_E5B9)) ^ mb)
}
#[cfg(feature = "alloc")]
const CONSTRAINT_EMPTY_SLOT: u32 = u32::MAX;
#[cfg(feature = "alloc")]
#[derive(Clone, Debug)]
struct OpenAddrSlots {
    slots: alloc::vec::Vec<u32>,
}
#[cfg(feature = "alloc")]
impl OpenAddrSlots {
    #[inline(always)]
    const fn new() -> Self {
        Self { slots: alloc::vec::Vec::new() }
    }
    #[inline]
    fn with_capacity_for(len: usize, min_cap: usize) -> Self {
        Self { slots: alloc::vec![CONSTRAINT_EMPTY_SLOT; constraint_slot_cap(len, min_cap)] }
    }
    #[inline(always)]
    fn len(&self) -> usize {
        self.slots.len()
    }
    #[inline(always)]
    fn is_empty(&self) -> bool {
        self.slots.is_empty()
    }
    #[inline]
    fn find(&self, hash: u64, mut matches: impl FnMut(usize) -> bool) -> Option<usize> {
        let cap = self.slots.len();
        if cap == 0 {
            return None;
        }
        let (mask, mut pos) = (cap - 1, (hash as usize) & (cap - 1));
        loop {
            let slot = self.slots[pos];
            if slot == CONSTRAINT_EMPTY_SLOT {
                return None;
            }
            let idx = slot as usize;
            if matches(idx) {
                return Some(idx);
            }
            pos = (pos + 1) & mask;
        }
    }
    #[inline]
    fn insert_new(&mut self, hash: u64, idx: u32) {
        let (mask, mut pos) = (self.slots.len() - 1, (hash as usize) & (self.slots.len() - 1));
        while self.slots[pos] != CONSTRAINT_EMPTY_SLOT {
            pos = (pos + 1) & mask;
        }
        self.slots[pos] = idx;
    }
    #[inline]
    fn insert_if_absent(&mut self, hash: u64, idx: u32, mut eq: impl FnMut(usize) -> bool) {
        let (mask, mut pos) = (self.slots.len() - 1, (hash as usize) & (self.slots.len() - 1));
        loop {
            let slot = self.slots[pos];
            if slot == CONSTRAINT_EMPTY_SLOT {
                self.slots[pos] = idx;
                return;
            }
            if eq(slot as usize) {
                return;
            }
            pos = (pos + 1) & mask;
        }
    }
    #[cold]
    #[inline(never)]
    fn rebuild(&mut self, new_cap: usize, hashes: impl Iterator<Item = (usize, u64)>) {
        let mut next = Self { slots: alloc::vec![CONSTRAINT_EMPTY_SLOT; new_cap] };
        for (idx, hash) in hashes {
            next.insert_new(hash, idx as u32);
        }
        *self = next;
    }
}
#[cfg(feature = "alloc")]
#[derive(Clone, Copy, Debug)]
struct ConstraintEntry {
    off: u32,
    len: u32,
    hash: u64,
    max_body: Option<u64>,
}
#[cfg(feature = "alloc")]
const _: () = assert!(core::mem::size_of::<ConstraintEntry>() <= 32);
#[cfg(feature = "alloc")]
#[doc = "Owned O(1) runtime per-field multipart constraints indexed by a keyed open-addressed hash table.\n\nUnder `std`, the table seed is drawn automatically from `std::collections::hash_map::RandomState`. In `no_std` + `alloc` deployments without ASLR handling untrusted input, pass a CSPRNG-derived seed via [`MultipartConstraints::with_seed`] or [`MultipartConstraints::allowlist_with_seed`]."]
#[derive(Clone, Debug)]
pub struct MultipartConstraints {
    names: alloc::vec::Vec<u8>,
    entries: alloc::vec::Vec<ConstraintEntry>,
    slots: OpenAddrSlots,
    seed: u64,
    allowlist_only: bool,
}
#[cfg(feature = "alloc")]
impl MultipartConstraints {
    #[doc = "Creates an empty runtime constraint set (per-field limits only; unlisted fields permitted)."]
    #[inline]
    pub fn new() -> Self {
        Self { names: alloc::vec::Vec::new(), entries: alloc::vec::Vec::new(), slots: OpenAddrSlots::new(), seed: next_intmap_seed(), allowlist_only: false }
    }
    #[doc = "Creates an empty runtime constraint set presized for `entry_cap` rules and `name_bytes` total field-name bytes."]
    #[inline]
    pub fn with_capacity(entry_cap: usize, name_bytes: usize) -> Self {
        Self::with_capacity_and_seed(entry_cap, name_bytes, next_intmap_seed())
    }
    #[doc = "Creates an empty runtime constraint set with an explicit hash `seed` for `no_std` + `alloc` hash-flooding DoS resistance."]
    #[inline]
    pub const fn with_seed(seed: u64) -> Self {
        Self { names: alloc::vec::Vec::new(), entries: alloc::vec::Vec::new(), slots: OpenAddrSlots::new(), seed: splitmix64(seed) | 1, allowlist_only: false }
    }
    #[doc = "Creates an empty runtime constraint set presized for `entry_cap` rules and `name_bytes` total field-name bytes with an explicit hash `seed`."]
    #[inline]
    pub fn with_capacity_and_seed(entry_cap: usize, name_bytes: usize, seed: u64) -> Self {
        Self {
            names: alloc::vec::Vec::with_capacity(name_bytes),
            entries: alloc::vec::Vec::with_capacity(entry_cap),
            slots: OpenAddrSlots::with_capacity_for(entry_cap, 8),
            seed: splitmix64(seed) | 1,
            allowlist_only: false,
        }
    }
    #[doc = "Creates a strict runtime allowlist rejecting any field name not explicitly registered."]
    #[inline]
    pub fn allowlist() -> Self {
        Self::new().with_allowlist_only(true)
    }
    #[doc = "Creates a strict runtime allowlist with an explicit hash `seed`."]
    #[inline]
    pub const fn allowlist_with_seed(seed: u64) -> Self {
        Self::with_seed(seed).with_allowlist_only(true)
    }
    #[doc = "Configures whether unlisted or unnamed parts are rejected with [`MultipartError::FieldNotAllowed`]."]
    #[inline(always)]
    pub const fn with_allowlist_only(mut self, allowlist_only: bool) -> Self {
        self.allowlist_only = allowlist_only;
        self
    }
    #[doc = "Updates whether unlisted or unnamed parts are rejected with [`MultipartError::FieldNotAllowed`]."]
    #[inline(always)]
    pub fn set_allowlist_only(&mut self, allowlist_only: bool) {
        self.allowlist_only = allowlist_only;
    }
    fn build_from_field_rules(rules: MultipartFieldRules<'_>, seed: u64) -> Self {
        let mut out = Self::with_capacity_and_seed(rules.rules.len(), rules.rules.iter().map(|r| r.name.len()).sum(), seed).with_allowlist_only(rules.allowlist_only);
        for r in rules.rules {
            out.insert_or_update(r.name, r.max_body, true);
        }
        out
    }
    #[doc = "Builds owned constraints from borrowed [`MultipartFieldRules`]."]
    pub fn from_field_rules(rules: MultipartFieldRules<'_>) -> Self {
        Self::build_from_field_rules(rules, next_intmap_seed())
    }
    #[doc = "Builds owned constraints from borrowed [`MultipartFieldRules`] with an explicit hash `seed`."]
    pub fn from_field_rules_with_seed(rules: MultipartFieldRules<'_>, seed: u64) -> Self {
        Self::build_from_field_rules(rules, seed)
    }
    #[inline(always)]
    fn entry_name(&self, e: &ConstraintEntry) -> &[u8] {
        let off = e.off as usize;
        &self.names[off..off + e.len as usize]
    }
    #[cold]
    #[inline(never)]
    fn grow(&mut self) {
        let new_cap = (self.slots.len().saturating_mul(2)).max(8);
        self.slots.rebuild(new_cap, self.entries.iter().enumerate().map(|(i, e)| (i, e.hash)));
    }
    #[inline]
    fn find_entry_index(&self, name: &[u8], hash: u64) -> Option<usize> {
        self.slots.find(hash, |idx| {
            let e = &self.entries[idx];
            e.hash == hash && self.entry_name(e) == name
        })
    }
    fn insert_or_update(&mut self, name: &[u8], max_body: Option<u64>, overwrite: bool) {
        let hash = hash_bytes_wy::<false>(name, self.seed);
        if let Some(idx) = self.find_entry_index(name, hash) {
            if overwrite {
                self.entries[idx].max_body = max_body;
            }
            return;
        }
        if self.entries.len() >= (CONSTRAINT_EMPTY_SLOT as usize) {
            return;
        }
        let (Ok(off), Ok(len)) = (u32::try_from(self.names.len()), u32::try_from(name.len())) else {
            return;
        };
        if off.checked_add(len).is_none() {
            return;
        }
        if self.slots.is_empty() || (self.entries.len() + 1).saturating_mul(4) > self.slots.len().saturating_mul(3) {
            self.grow();
        }
        self.names.extend_from_slice(name);
        let idx = self.entries.len() as u32;
        self.entries.push(ConstraintEntry { off, len, hash, max_body });
        self.slots.insert_new(hash, idx);
    }
    #[doc = "Registers or updates a rule for field `name` with optional per-part `max_body` byte limit."]
    #[inline]
    pub fn add_field(&mut self, name: &[u8], max_body: Option<u64>) {
        self.insert_or_update(name, max_body, true);
    }
    #[doc = "Allows field `name` (inserting it without overriding an existing per-field size cap)."]
    #[inline]
    pub fn allow_field(mut self, name: impl AsRef<[u8]>) -> Self {
        self.insert_or_update(name.as_ref(), None, false);
        self
    }
    #[doc = "Registers or updates field `name` with a per-part `max_body` byte cap (clamped to `config.max_part_body`)."]
    #[inline]
    pub fn with_field_limit(mut self, name: impl AsRef<[u8]>, max_body: u64) -> Self {
        self.insert_or_update(name.as_ref(), Some(max_body), true);
        self
    }
    #[doc = "Registers or updates a borrowed [`FieldRule`]."]
    #[inline]
    pub fn with_field_rule(mut self, rule: FieldRule<'_>) -> Self {
        self.insert_or_update(rule.name, rule.max_body, true);
        self
    }
    #[doc = "Returns the number of registered field rules."]
    #[inline(always)]
    pub fn len(&self) -> usize {
        self.entries.len()
    }
    #[doc = "Returns `true` when no field rules are registered."]
    #[inline(always)]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
    #[doc = "Returns `true` when unlisted or unnamed parts are rejected with [`MultipartError::FieldNotAllowed`]."]
    #[inline(always)]
    pub const fn is_allowlist_only(&self) -> bool {
        self.allowlist_only
    }
    #[doc = "Returns `true` if `name` has a registered rule in O(1) expected time."]
    #[inline]
    pub fn contains(&self, name: &[u8]) -> bool {
        self.max_body_for(name).is_some()
    }
    #[doc = "Looks up `name` in O(1) expected time, returning `Some(max_body)` if registered or `None` if absent."]
    #[inline]
    pub fn max_body_for(&self, name: &[u8]) -> Option<Option<u64>> {
        let h = hash_bytes_wy::<false>(name, self.seed);
        self.find_entry_index(name, h).map(|i| self.entries[i].max_body)
    }
}
#[cfg(feature = "alloc")]
impl Default for MultipartConstraints {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}
#[cfg(feature = "alloc")]
impl PartialEq for MultipartConstraints {
    fn eq(&self, other: &Self) -> bool {
        self.allowlist_only == other.allowlist_only && self.entries.len() == other.entries.len() && self.entries.iter().all(|e| other.max_body_for(self.entry_name(e)) == Some(e.max_body))
    }
}
#[cfg(feature = "alloc")]
impl Eq for MultipartConstraints {}
#[cfg(feature = "alloc")]
impl MultipartRuleMatcher for MultipartConstraints {
    #[inline(always)]
    fn allowlist_only(&self) -> bool {
        self.allowlist_only
    }
    #[inline]
    fn match_field(&self, name: &[u8]) -> Option<Option<u64>> {
        self.max_body_for(name)
    }
    #[inline]
    fn match_escaped_long(&self, raw_name: &[u8], min_len: usize) -> Option<Option<u64>> {
        let unescaped = unescape_param_vec(raw_name).ok()?;
        (unescaped.len() > min_len).then(|| self.max_body_for(&unescaped)).flatten()
    }
    #[inline]
    fn step_decoder<'a, D: MultipartStreamDecoder + ?Sized>(&self, dec: &mut D, buf: &'a [u8]) -> Result<MS<'a>, ME> {
        dec.step_with_constraints(buf, self)
    }
}
#[cold]
#[inline(never)]
fn compute_kmp_lps(pat: &[u8], lps: &mut [u8; MAX_DELIM_LEN]) {
    let (m, mut i, mut len) = (pat.len(), 1usize, 0usize);
    lps[0] = 0;
    while i < m {
        if pat[i] == pat[len] {
            len += 1;
            lps[i] = len as u8;
            i += 1;
        } else if len != 0 {
            len = lps[len - 1] as usize;
        } else {
            lps[i] = 0;
            i += 1;
        }
    }
}
#[cold]
#[inline(never)]
fn find_boundary_kmp(buf: &[u8], start: usize, pat: &[u8], strict: bool) -> Option<(usize, usize)> {
    let mut lps = [0u8; MAX_DELIM_LEN];
    compute_kmp_lps(pat, &mut lps);
    let (m, mut bi, mut j, first) = (pat.len(), start, 0usize, pat[0]);
    while bi < buf.len() {
        if j == 0 {
            bi += find_byte_simd(&buf[bi..], first)?;
            if buf.len() - bi < m {
                return None;
            }
            j = 1;
            bi += 1;
        } else if buf[bi] == pat[j] {
            bi += 1;
            j += 1;
            if j == m {
                let hit = bi - m;
                return Some(if !strict && hit > 0 && buf[hit - 1] == b'\r' { (hit - 1, m + 1) } else { (hit, m) });
            }
        } else {
            j = lps[j - 1] as usize;
        }
    }
    None
}
#[doc = "Zero-cost policy trait parameterizing [`MultipartDecoder`] limits and part header validation."]
pub trait MultipartPolicy: Copy {
    #[doc = "Returns the effective [`MultipartConfig`] limits for this policy."]
    fn config(&self) -> MultipartConfig;
    #[doc = "Normalizes this policy on decoder construction."]
    #[inline(always)]
    fn normalize(self) -> Self {
        self
    }
    #[doc = "Maximum byte length of a single part header name (defaults to `max_part_header_line`)."]
    #[inline(always)]
    fn max_header_name(&self) -> usize {
        self.config().max_part_header_line
    }
    #[doc = "Validates one decoded part header `(name, value, has_underscore)` before emission."]
    #[inline(always)]
    fn check_header(&self, _name: &[u8], _value: &[u8], _has_underscore: bool) -> Result<(), ME> {
        Ok(())
    }
}
impl MultipartPolicy for MultipartConfig {
    #[inline(always)]
    fn config(&self) -> MultipartConfig {
        *self
    }
}
#[derive(Clone, Copy, Debug)]
struct CdSpan {
    off: u32,
    len: u32,
}
impl CdSpan {
    const NONE: Self = Self { off: u32::MAX, len: 0 };
    #[inline(always)]
    fn from_subslice(base: &[u8], sub: Option<&[u8]>) -> Option<Self> {
        let Some(s) = sub else {
            return Some(Self::NONE);
        };
        Some(Self { off: u32::try_from(s.as_ptr() as usize - base.as_ptr() as usize).ok()?, len: u32::try_from(s.len()).ok()? })
    }
    #[inline(always)]
    fn get(self, base: &[u8]) -> Option<&[u8]> {
        if self.off == u32::MAX {
            None
        } else {
            base.get(self.off as usize..self.off as usize + self.len as usize)
        }
    }
}
#[derive(Clone, Copy, Debug)]
struct CdCache {
    disp: CdSpan,
    name: CdSpan,
    filename: CdSpan,
    filename_ext: CdSpan,
}
impl CdCache {
    const EMPTY: Self = Self { disp: CdSpan::NONE, name: CdSpan::NONE, filename: CdSpan::NONE, filename_ext: CdSpan::NONE };
    #[inline]
    fn store(base: &[u8], cd: ContentDisposition<'_>) -> Self {
        let (Some(disp), Some(name), Some(filename), Some(filename_ext)) =
            (CdSpan::from_subslice(base, Some(cd.disposition_type)), CdSpan::from_subslice(base, cd.name), CdSpan::from_subslice(base, cd.filename), CdSpan::from_subslice(base, cd.filename_ext))
        else {
            return Self::EMPTY;
        };
        Self { disp, name, filename, filename_ext }
    }
    #[inline]
    fn restore<'a>(self, base: &'a [u8]) -> Option<ContentDisposition<'a>> {
        Some(ContentDisposition { disposition_type: self.disp.get(base)?, name: self.name.get(base), filename: self.filename.get(base), filename_ext: self.filename_ext.get(base) })
    }
}
#[inline(always)]
fn scan_param_clean_swar(s: &[u8]) -> usize {
    let mut i = 0usize;
    let (chunks, _) = s.as_chunks::<8>();
    for c in chunks {
        let w = u64::from_le_bytes(*c);
        let ctl_lo = w.wrapping_sub(0x2020_2020_2020_2020) & !w & 0x8080_8080_8080_8080;
        let m = ctl_lo | word_has_mask(w, 0x7F) | word_has_mask(w, b'\\') | word_has_mask(w, b'"');
        if m != 0 {
            return i + (m.trailing_zeros() >> 3) as usize;
        }
        i += 8;
    }
    while i < s.len() {
        let b = s[i];
        if is_strict_ctl(b) || b == b'\\' || b == b'"' {
            break;
        }
        i += 1;
    }
    i
}
#[inline]
fn walk_param_chunks<'a, const STRICT_CTL: bool>(raw: &'a [u8], on_slice: impl FnMut(&'a [u8]) -> Result<(), ME>) -> Result<(), ME> {
    marbhttp_header_secure::binary_http::walk_quoted_chunks::<true, ME>(raw, |c| if STRICT_CTL { is_strict_ctl(c) } else { is_ctl_byte(c) }, ME::InvalidContentDisposition, ME::InvalidContentDisposition, on_slice)
}
#[inline]
fn walk_param_strict_chunks<'a>(raw: &'a [u8], on_slice: impl FnMut(&'a [u8]) -> Result<(), ME>) -> Result<(), ME> {
    walk_param_chunks::<true>(raw, on_slice)
}
#[cfg(feature = "alloc")]
#[inline]
fn unescape_param_vec(raw: &[u8]) -> Result<alloc::vec::Vec<u8>, ME> {
    let mut out = alloc::vec::Vec::with_capacity(raw.len());
    walk_param_strict_chunks(raw, |seg| {
        out.extend_from_slice(seg);
        Ok(())
    })?;
    Ok(out)
}
#[cfg(not(feature = "alloc"))]
#[inline]
fn unescaped_name_eq(raw: &[u8], target: &[u8]) -> Result<bool, ME> {
    let (mut idx, mut matched) = (0usize, true);
    walk_param_strict_chunks(raw, |seg| {
        if matched {
            if target.get(idx..idx + seg.len()) == Some(seg) {
                idx += seg.len();
            } else {
                matched = false;
            }
        }
        Ok(())
    })?;
    Ok(matched && idx == target.len())
}
const HDR_COLON_NONE: u32 = u32::MAX;
const MP_FLG_US: u8 = 1;
const MP_FLG_ALLOWED: u8 = 2;
const MP_FLG_CD_NAME_NO_ESC: u8 = 4;
const MP_FLG_CD_FN_NO_ESC: u8 = 8;
const MP_FLG_AT_DELIM: u8 = 16;
const MP_FLG_SEEN_CD: u8 = 32;
const MP_FLG_HAS_RULES: u8 = 128;
const NEEDLE_LEN_MASK: u8 = 0x7F;
const NEEDLE_FLG_ALLOWLIST: u8 = 0x80;
#[cfg(feature = "alloc")]
const RULE_INDEX_THRESHOLD: usize = 8;

#[cfg(feature = "alloc")]
fn rules_fingerprint(rules: &[FieldRule<'_>], seed: u64) -> u64 {
    let mut h = splitmix64(seed ^ (rules.len() as u64));
    for r in rules {
        h = mix_rule_hash(h, hash_bytes_wy::<false>(r.name, seed), r.name.len(), r.max_body);
    }
    h
}

#[cfg(feature = "alloc")]
#[derive(Clone, Debug)]
struct RuleIndex {
    rules_ptr: usize,
    rules_len: usize,
    seed: u64,
    fingerprint: u64,
    is_static_stored: bool,
    slots: OpenAddrSlots,
}
#[cfg(feature = "alloc")]
impl RuleIndex {
    fn build(rules: &[FieldRule<'_>], is_static_stored: bool) -> Self {
        let seed = next_intmap_seed() | 1;
        let mut fingerprint = if is_static_stored { 0 } else { splitmix64(seed ^ (rules.len() as u64)) };
        let mut slots = OpenAddrSlots::with_capacity_for(rules.len(), 16);
        for (i, r) in rules.iter().enumerate() {
            let h = hash_bytes_wy::<false>(r.name, seed);
            if !is_static_stored {
                fingerprint = mix_rule_hash(fingerprint, h, r.name.len(), r.max_body);
            }
            let Ok(idx) = u32::try_from(i) else { continue };
            if idx == CONSTRAINT_EMPTY_SLOT {
                continue;
            }
            slots.insert_if_absent(h, idx, |existing| rules[existing].name == r.name);
        }
        Self { rules_ptr: rules.as_ptr() as usize, rules_len: rules.len(), seed, fingerprint, is_static_stored, slots }
    }
    #[inline(always)]
    fn matches_ptr_len(&self, rules: &[FieldRule<'_>], is_static_stored: bool) -> bool {
        self.is_static_stored == is_static_stored && self.rules_ptr == (rules.as_ptr() as usize) && self.rules_len == rules.len()
    }
    #[inline]
    fn matches_slice(&self, rules: &[FieldRule<'_>]) -> bool {
        !self.is_static_stored && self.rules_len == rules.len() && self.fingerprint == rules_fingerprint(rules, self.seed)
    }
    #[inline]
    fn lookup(&self, rules: &[FieldRule<'_>], name: &[u8]) -> Option<Option<u64>> {
        let h = hash_bytes_wy::<false>(name, self.seed);
        let idx = self.slots.find(h, |slot| rules[slot].name == name)?;
        Some(rules[idx].max_body)
    }
}
struct StoredSliceRules<'a> {
    rules: &'a [FieldRule<'a>],
    allowlist_only: bool,
}
impl MultipartRuleMatcher for StoredSliceRules<'_> {
    #[inline(always)]
    fn allowlist_only(&self) -> bool {
        self.allowlist_only
    }
    #[inline]
    fn match_field(&self, name: &[u8]) -> Option<Option<u64>> {
        self.rules.iter().find(|r| r.name == name).map(|r| r.max_body)
    }
    #[inline]
    fn match_escaped_long(&self, raw_name: &[u8], min_len: usize) -> Option<Option<u64>> {
        #[cfg(feature = "alloc")]
        {
            let unescaped = unescape_param_vec(raw_name).ok()?;
            (unescaped.len() > min_len).then(|| self.match_field(&unescaped)).flatten()
        }
        #[cfg(not(feature = "alloc"))]
        {
            self.rules.iter().find(|r| r.name.len() > min_len && r.name.len() <= raw_name.len() && unescaped_name_eq(raw_name, r.name).unwrap_or(false)).map(|r| r.max_body)
        }
    }
}
#[cfg(feature = "alloc")]
struct IndexedFieldRules<'a, 'b> {
    rules: &'a [FieldRule<'a>],
    allowlist_only: bool,
    index: &'b RuleIndex,
    stale: Option<&'b core::cell::Cell<bool>>,
}
#[cfg(feature = "alloc")]
impl IndexedFieldRules<'_, '_> {
    #[inline]
    fn lookup_verified(&self, name: &[u8]) -> Option<Option<u64>> {
        if let Some(hit) = self.index.lookup(self.rules, name) {
            return Some(hit);
        }
        if let Some(stale) = self.stale
            && !self.index.matches_slice(self.rules)
        {
            stale.set(true);
            return self.rules.iter().find(|r| r.name == name).map(|r| r.max_body);
        }
        None
    }
}
#[cfg(feature = "alloc")]
impl MultipartRuleMatcher for IndexedFieldRules<'_, '_> {
    #[inline(always)]
    fn allowlist_only(&self) -> bool {
        self.allowlist_only
    }
    #[inline]
    fn match_field(&self, name: &[u8]) -> Option<Option<u64>> {
        self.lookup_verified(name)
    }
    #[inline]
    fn match_escaped_long(&self, raw_name: &[u8], min_len: usize) -> Option<Option<u64>> {
        let unescaped = unescape_param_vec(raw_name).ok()?;
        (unescaped.len() > min_len).then(|| self.lookup_verified(&unescaped)).flatten()
    }
}

#[cfg(feature = "alloc")]
#[inline(always)]
fn is_content_disposition_line(buf: &[u8]) -> bool {
    buf.len() >= 20 && buf[..19].eq_ignore_ascii_case(b"content-disposition") && buf[19] == b':'
}

#[doc = "Lifetime-bound streaming session that borrows [`MultipartFieldRules`] for a multipart stream and compiles or reuses an O(1) rule index once on entry (under `alloc`)."]
#[derive(Debug)]
pub struct MultipartRuleSession<'d, 'r, P = MultipartConfig> {
    decoder: &'d mut MultipartDecoder<P>,
    rules: &'r MultipartFieldRules<'r>,
    #[cfg(feature = "alloc")]
    index: Option<alloc::boxed::Box<RuleIndex>>,
}

impl<P> Drop for MultipartRuleSession<'_, '_, P> {
    #[inline]
    fn drop(&mut self) {
        #[cfg(feature = "alloc")]
        if let Some(idx) = self.index.take()
            && self.decoder.rule_index.is_none()
        {
            self.decoder.rule_index = Some(idx);
        }
    }
}

impl<P: MultipartPolicy> MultipartRuleSession<'_, '_, P> {
    #[doc = "Advances decoding on `buf` while enforcing the session's borrowed [`MultipartFieldRules`]."]
    #[inline]
    pub fn step<'a>(&mut self, buf: &'a [u8]) -> Result<MS<'a>, ME> {
        if self.decoder.state != DecState::Headers {
            return self.decoder.step_inner::<MultipartFieldRules<'_>>(buf, None).map_err(|e| self.decoder.latch(e));
        }
        #[cfg(feature = "alloc")]
        if let Some(ref idx) = self.index {
            let matcher = IndexedFieldRules { rules: self.rules.rules, allowlist_only: self.rules.allowlist_only, index: idx, stale: None };
            return self.decoder.step_inner(buf, Some(&matcher)).map_err(|e| self.decoder.latch(e));
        }
        self.decoder.step_inner(buf, Some(self.rules)).map_err(|e| self.decoder.latch(e))
    }
    #[doc = "Verifies that the multipart stream reached its closing `--boundary--` before EOF."]
    #[inline]
    pub fn finish_eof(&mut self) -> Result<(), ME> {
        self.decoder.finish_eof()
    }
    #[doc = "Returns `true` once the closing `--boundary--` delimiter has been reached cleanly."]
    #[inline(always)]
    pub const fn is_done(&self) -> bool {
        self.decoder.is_done()
    }
    #[doc = "Returns the validated boundary bytes."]
    #[inline(always)]
    pub const fn boundary(&self) -> &[u8] {
        self.decoder.boundary()
    }
    #[doc = "Returns the number of parts started so far."]
    #[inline(always)]
    pub const fn part_count(&self) -> usize {
        self.decoder.part_count()
    }
    #[doc = "Returns cumulative part payload bytes emitted so far."]
    #[inline(always)]
    pub const fn total_body_bytes(&self) -> u64 {
        self.decoder.total_body_bytes()
    }
    #[doc = "Returns a shared reference to the underlying [`MultipartDecoder`]."]
    #[inline(always)]
    pub const fn decoder(&self) -> &MultipartDecoder<P> {
        self.decoder
    }
    #[doc = "Returns a mutable reference to the underlying [`MultipartDecoder`]."]
    #[inline(always)]
    pub fn decoder_mut(&mut self) -> &mut MultipartDecoder<P> {
        self.decoder
    }
}

#[doc = "Stack-allocated, zero-copy streaming multipart decoder with SIMD/SWAR boundary search and cached O(N) KMP fallback."]
#[derive(Clone, Debug)]
pub struct MultipartDecoder<P = MultipartConfig> {
    state: DecState,
    latched_err: u8,
    flags: u8,
    needle_len: u8,
    part_count: usize,
    part_header_count: u32,
    total_header_bytes: u32,
    phase_bytes: u32,
    hdr_colon: u32,
    active_part_max_body: u64,
    part_phase_bytes: u64,
    total_body_bytes: u64,
    config: P,
    field_rules: &'static [FieldRule<'static>],
    #[cfg(feature = "alloc")]
    rule_index: Option<alloc::boxed::Box<RuleIndex>>,
    last_cd: CdCache,
    needle: [u8; MAX_DELIM_LEN],
}
const _: () = assert!(core::mem::size_of::<MultipartDecoder>() <= 272);
impl<P: MultipartPolicy> MultipartDecoder<P> {
    #[doc = "Creates a new streaming multipart decoder for `boundary` and `config`."]
    pub fn new(boundary: &[u8], config: P) -> Result<Self, ME> {
        let config = config.normalize();
        let base = config.config();
        validate_boundary(boundary, base.max_boundary_len)?;
        let mut needle = [0u8; MAX_DELIM_LEN];
        (needle[0], needle[1], needle[2], needle[3]) = (b'\r', b'\n', b'-', b'-');
        needle[4..4 + boundary.len()].copy_from_slice(boundary);
        Ok(Self {
            config,
            field_rules: &[],
            #[cfg(feature = "alloc")]
            rule_index: None,
            last_cd: CdCache::EMPTY,
            needle,
            needle_len: (boundary.len() + 4) as u8,
            state: DecState::Preamble,
            latched_err: 0,
            flags: 0,
            part_count: 0,
            part_header_count: 0,
            total_header_bytes: 0,
            phase_bytes: 0,
            hdr_colon: HDR_COLON_NONE,
            active_part_max_body: base.max_part_body,
            part_phase_bytes: 0,
            total_body_bytes: 0,
        })
    }
    #[doc = "Extracts and strictly validates the `boundary` parameter from a `Content-Type: multipart/...` header and constructs a decoder."]
    pub fn from_content_type(content_type: &[u8], config: P) -> Result<Self, ME> {
        let config = config.normalize();
        Self::new(extract_multipart_boundary(content_type, config.config().max_boundary_len)?, config)
    }
    #[doc = "Configures optional per-field size limits and field-name allowlist (zero-cost when unset)."]
    #[inline(always)]
    pub const fn with_field_rules(mut self, rules: MultipartFieldRules<'static>) -> Self {
        self.field_rules = rules.rules;
        self.flags |= MP_FLG_HAS_RULES;
        self.needle_len = (self.needle_len & NEEDLE_LEN_MASK) | if rules.allowlist_only { NEEDLE_FLG_ALLOWLIST } else { 0 };
        self
    }
    #[doc = "Replaces or clears optional per-field size limits and field-name allowlist."]
    #[inline(always)]
    pub fn set_field_rules(&mut self, rules: Option<MultipartFieldRules<'static>>) {
        match rules {
            Some(r) => {
                self.field_rules = r.rules;
                self.flags |= MP_FLG_HAS_RULES;
                self.needle_len = (self.needle_len & NEEDLE_LEN_MASK) | if r.allowlist_only { NEEDLE_FLG_ALLOWLIST } else { 0 };
            }
            None => {
                self.field_rules = &[];
                self.flags &= !MP_FLG_HAS_RULES;
                self.needle_len &= NEEDLE_LEN_MASK;
            }
        }
        #[cfg(feature = "alloc")]
        {
            self.rule_index = None;
        }
    }
    #[inline(always)]
    const fn stored_slice_rules(&self) -> StoredSliceRules<'static> {
        StoredSliceRules { rules: self.field_rules, allowlist_only: (self.needle_len & NEEDLE_FLG_ALLOWLIST) != 0 }
    }
    #[inline(always)]
    const fn needle_len(&self) -> usize {
        (self.needle_len & NEEDLE_LEN_MASK) as usize
    }
    #[doc = "Resets the decoder for a new multipart stream while preserving boundary, configuration, and field rules."]
    #[inline]
    pub fn reset(&mut self) {
        let base = self.config.config();
        (
            self.state,
            self.latched_err,
            self.flags,
            self.part_count,
            self.part_header_count,
            self.total_header_bytes,
            self.phase_bytes,
            self.hdr_colon,
            self.active_part_max_body,
            self.part_phase_bytes,
            self.total_body_bytes,
            self.last_cd,
        ) = (DecState::Preamble, 0, self.flags & MP_FLG_HAS_RULES, 0, 0, 0, 0, HDR_COLON_NONE, base.max_part_body, 0, 0, CdCache::EMPTY);
        #[cfg(feature = "alloc")]
        if self.rule_index.as_ref().is_some_and(|idx| !idx.is_static_stored) {
            self.rule_index = None;
        }
    }
    #[doc = "Returns the validated boundary bytes."]
    #[inline(always)]
    pub const fn boundary(&self) -> &[u8] {
        self.needle.split_at(self.needle_len()).0.split_at(4).1
    }
    #[doc = "Returns a copy of the effective [`MultipartConfig`] limits."]
    #[inline(always)]
    pub fn config(&self) -> MultipartConfig {
        self.config.config()
    }
    #[doc = "Returns a copy of the decoder's full policy configuration."]
    #[inline(always)]
    pub const fn policy(&self) -> P {
        self.config
    }
    #[doc = "Returns a copy of the decoder's full policy configuration (compatibility alias for [`Self::policy`])."]
    #[inline(always)]
    pub const fn secure_config(&self) -> P {
        self.config
    }
    #[doc = "Returns `true` once the closing `--boundary--` delimiter has been reached cleanly."]
    #[inline(always)]
    pub const fn is_done(&self) -> bool {
        matches!(self.state, DecState::Done)
    }
    #[doc = "Returns the number of parts started so far."]
    #[inline(always)]
    pub const fn part_count(&self) -> usize {
        self.part_count
    }
    #[doc = "Returns cumulative part payload bytes emitted so far."]
    #[inline(always)]
    pub const fn total_body_bytes(&self) -> u64 {
        self.total_body_bytes
    }
    #[doc = "Returns `true` if the most recently emitted part header name contained an underscore (`_`)."]
    #[inline(always)]
    pub const fn last_header_has_underscore(&self) -> bool {
        (self.flags & MP_FLG_US) != 0
    }
    #[doc = "Verifies that the multipart stream reached its closing `--boundary--` before EOF."]
    #[inline]
    pub fn finish_eof(&mut self) -> Result<(), ME> {
        match self.state {
            DecState::Done => Ok(()),
            DecState::CloseEol => {
                (self.state, self.phase_bytes) = (DecState::Done, 0);
                Ok(())
            }
            DecState::CloseCr if !self.config.config().strict_crlf => {
                (self.state, self.phase_bytes) = (DecState::Done, 0);
                Ok(())
            }
            DecState::CloseCr => Err(self.latch(ME::MalformedDelimiter)),
            DecState::Errored => Err(self.latched()),
            _ => Err(self.latch(ME::PrematureEof)),
        }
    }
    #[doc = "Advances decoding on `buf`, returning the next [`MultipartStep`] and bytes consumed."]
    pub fn step<'a>(&mut self, buf: &'a [u8]) -> Result<MS<'a>, ME> {
        if self.state == DecState::Headers && (self.flags & MP_FLG_HAS_RULES) != 0 {
            let rules = self.stored_slice_rules();
            #[cfg(feature = "alloc")]
            if rules.rules.len() > RULE_INDEX_THRESHOLD && (self.flags & MP_FLG_SEEN_CD) == 0 && is_content_disposition_line(buf) {
                return self.step_indexed_rules(buf, rules.rules, rules.allowlist_only, true);
            }
            return self.step_inner(buf, Some(&rules)).map_err(|e| self.latch(e));
        }
        self.step_inner::<MultipartFieldRules<'_>>(buf, None).map_err(|e| self.latch(e))
    }
    #[doc = "Starts a lifetime-bound streaming rule session borrowing `rules` immutably, building or reusing an O(1) index once on entry (under `alloc`)."]
    #[inline]
    pub fn rule_session<'r>(&mut self, rules: &'r MultipartFieldRules<'r>) -> MultipartRuleSession<'_, 'r, P> {
        #[cfg(feature = "alloc")]
        let index = if !rules.indexed && rules.rules.len() > RULE_INDEX_THRESHOLD {
            Some(match self.rule_index.take() {
                Some(idx) if !idx.is_static_stored && idx.matches_slice(rules.rules) => idx,
                _ => alloc::boxed::Box::new(RuleIndex::build(rules.rules, false)),
            })
        } else {
            None
        };
        MultipartRuleSession {
            decoder: self,
            rules,
            #[cfg(feature = "alloc")]
            index,
        }
    }
    #[doc = "Advances decoding on `buf` while enforcing runtime-scoped `rules` (per-field size limits and optional field allowlist)."]
    pub fn step_with_rules<'a>(&mut self, buf: &'a [u8], rules: &MultipartFieldRules<'_>) -> Result<MS<'a>, ME> {
        if self.state != DecState::Headers {
            return self.step_inner::<MultipartFieldRules<'_>>(buf, None).map_err(|e| self.latch(e));
        }
        #[cfg(feature = "alloc")]
        if !rules.indexed && rules.rules.len() > RULE_INDEX_THRESHOLD && (self.flags & MP_FLG_SEEN_CD) == 0 && is_content_disposition_line(buf) {
            return self.step_indexed_rules(buf, rules.rules, rules.allowlist_only, false);
        }
        self.step_inner(buf, Some(rules)).map_err(|e| self.latch(e))
    }
    #[cfg(feature = "alloc")]
    #[inline]
    fn step_indexed_rules<'a>(&mut self, buf: &'a [u8], rules: &[FieldRule<'_>], allowlist_only: bool, is_static_stored: bool) -> Result<MS<'a>, ME> {
        let idx_box = match self.rule_index.take() {
            Some(idx) if idx.matches_ptr_len(rules, is_static_stored) => idx,
            _ => alloc::boxed::Box::new(RuleIndex::build(rules, is_static_stored)),
        };
        let stale = core::cell::Cell::new(false);
        let res = {
            let matcher = IndexedFieldRules { rules, allowlist_only, index: &idx_box, stale: (!is_static_stored).then_some(&stale) };
            self.step_inner(buf, Some(&matcher))
        };
        if !stale.get() {
            self.rule_index = Some(idx_box);
        }
        res.map_err(|e| self.latch(e))
    }
    #[cfg(feature = "alloc")]
    #[doc = "Advances decoding on `buf` while enforcing owned O(1) runtime `constraints`."]
    pub fn step_with_constraints<'a>(&mut self, buf: &'a [u8], constraints: &MultipartConstraints) -> Result<MS<'a>, ME> {
        self.step_inner(buf, Some(constraints)).map_err(|e| self.latch(e))
    }
    #[inline(always)]
    fn latched(&self) -> ME {
        ME::_from_u8(self.latched_err).unwrap_or(ME::MalformedDelimiter)
    }
    #[cold]
    #[inline(never)]
    fn latch(&mut self, e: ME) -> ME {
        if self.state != DecState::Errored {
            (self.state, self.latched_err) = (DecState::Errored, e._to_u8());
        }
        self.latched()
    }
    #[inline]
    fn find_boundary(&mut self, buf: &[u8]) -> Option<(usize, usize)> {
        let strict = self.config.config().strict_crlf;
        let (pat_start, pat_end) = (usize::from(!strict), self.needle_len());
        let m = pat_end - pat_start;
        if buf.len() < m {
            return None;
        }
        let (last, lf_off, mut pos, span, mut misses) = (self.needle[pat_end - 1], usize::from(strict), 0usize, buf.len() - m + 1, 0usize);
        while pos < span {
            let i = pos + find_two_bytes_simd(&buf[pos + lf_off..span + lf_off], b'\n', &buf[pos + m - 1..span + m - 1], last)?;
            let near = (!strict || buf[i] == b'\r') && u16::from_le_bytes([buf[i + lf_off + 1], buf[i + lf_off + 2]]) == u16::from_le_bytes(*b"--");
            if near && buf[i..i + m] == self.needle[pat_start..pat_end] {
                return Some(if !strict && i > 0 && buf[i - 1] == b'\r' { (i - 1, m + 1) } else { (i, m) });
            }
            pos = i + 1;
            misses += if near { 8 } else { 1 };
            if misses >= 32 && misses.saturating_mul(16) > pos {
                return find_boundary_kmp(buf, pos, &self.needle[pat_start..pat_end], strict);
            }
        }
        None
    }
    #[inline]
    fn scan_pad_eol(&self, s: &[u8], allow_not_delim: bool) -> Result<DelimSuffix, ME> {
        let strict = self.config.config().strict_crlf;
        let mut i = 0;
        while i < s.len() && (s[i] == b' ' || s[i] == b'\t') {
            i += 1;
            if i > MAX_TRANSPORT_PAD {
                return if allow_not_delim { Ok(DelimSuffix::NotDelimiter) } else { Err(ME::MalformedDelimiter) };
            }
        }
        if i == s.len() {
            return Ok(DelimSuffix::NeedMore);
        }
        match s[i] {
            b'\r' => {
                if i + 1 >= s.len() {
                    Ok(DelimSuffix::NeedMore)
                } else if s[i + 1] == b'\n' {
                    Ok(DelimSuffix::NextPart(i + 2))
                } else if allow_not_delim {
                    Ok(DelimSuffix::NotDelimiter)
                } else {
                    Err(ME::MalformedDelimiter)
                }
            }
            b'\n' => {
                bail_if!(strict, ME::MalformedDelimiter);
                Ok(DelimSuffix::NextPart(i + 1))
            }
            _ if allow_not_delim => Ok(DelimSuffix::NotDelimiter),
            _ => Err(ME::MalformedDelimiter),
        }
    }
    fn parse_delim_suffix(&self, after: &[u8]) -> Result<DelimSuffix, ME> {
        if after.is_empty() {
            Ok(DelimSuffix::NeedMore)
        } else if after[0] == b'-' {
            Ok(if after.len() < 2 {
                DelimSuffix::NeedMore
            } else if after[1] == b'-' {
                DelimSuffix::Close(2)
            } else {
                DelimSuffix::NotDelimiter
            })
        } else {
            self.scan_pad_eol(after, true)
        }
    }
    #[inline]
    fn begin_part(&mut self) -> Result<(), ME> {
        let base = self.config.config();
        let next = self.part_count.checked_add(1).ok_or(ME::TooManyParts)?;
        bail_if!(next > base.max_parts, ME::TooManyParts);
        (self.part_count, self.part_header_count, self.part_phase_bytes, self.phase_bytes, self.hdr_colon, self.flags, self.active_part_max_body, self.last_cd, self.state) =
            (next, 0, 0, 0, HDR_COLON_NONE, self.flags & MP_FLG_HAS_RULES, base.max_part_body, CdCache::EMPTY, DecState::Headers);
        Ok(())
    }
    #[inline]
    fn add_preamble(&mut self, n: usize) -> Result<(), ME> {
        let next = (self.phase_bytes as usize).saturating_add(n);
        bail_if!(next > self.config.config().max_preamble_bytes, ME::PreambleTooLarge);
        self.phase_bytes = u32::try_from(next).map_err(|_| ME::PreambleTooLarge)?;
        Ok(())
    }
    #[inline]
    fn step_close_eol<'a>(&mut self, buf: &'a [u8], pre: usize) -> Result<MS<'a>, ME> {
        let s = &buf[pre..];
        match self.scan_pad_eol(s, false)? {
            DelimSuffix::NextPart(eol) => {
                (self.state, self.phase_bytes) = (DecState::Done, 0);
                Ok(MS::Done { consumed: pre + eol })
            }
            _ if s.last() == Some(&b'\r') => {
                self.state = DecState::CloseCr;
                Ok(MS::Incomplete { consumed: buf.len() })
            }
            _ => Ok(MS::Incomplete { consumed: pre }),
        }
    }
    fn consume_preamble_delim<'a>(&mut self, buf: &'a [u8], dlen: usize) -> Result<MS<'a>, ME> {
        match self.parse_delim_suffix(&buf[dlen..])? {
            DelimSuffix::NextPart(suf) => {
                self.begin_part()?;
                Ok(MS::PartStart { consumed: dlen + suf })
            }
            DelimSuffix::Close(suf) => {
                self.state = DecState::CloseEol;
                self.step_close_eol(buf, dlen + suf)
            }
            DelimSuffix::NeedMore => Ok(MS::Incomplete { consumed: 0 }),
            DelimSuffix::NotDelimiter => {
                self.add_preamble(dlen)?;
                Ok(MS::Incomplete { consumed: dlen })
            }
        }
    }
    fn step_preamble<'a>(&mut self, buf: &'a [u8]) -> Result<MS<'a>, ME> {
        if buf.is_empty() {
            return Ok(MS::Incomplete { consumed: 0 });
        }
        let bare_len = self.needle_len() - 2;
        if self.phase_bytes == 0 {
            let bare = &self.needle[2..self.needle_len()];
            if buf.len() < bare_len {
                if bare.starts_with(buf) {
                    return Ok(MS::Incomplete { consumed: 0 });
                }
            } else if buf.starts_with(bare) {
                return self.consume_preamble_delim(buf, bare_len);
            }
        }
        if let Some((pos, dlen)) = self.find_boundary(buf) {
            return if pos > 0 {
                self.add_preamble(pos)?;
                Ok(MS::Incomplete { consumed: pos })
            } else {
                self.consume_preamble_delim(buf, dlen)
            };
        }
        let safe = buf.len().saturating_sub(self.needle_len() - 1);
        if safe > 0 {
            self.add_preamble(safe)?;
            Ok(MS::Incomplete { consumed: safe })
        } else {
            Ok(MS::Incomplete { consumed: 0 })
        }
    }
    #[inline]
    fn check_header_budget(&self, buf: &[u8]) -> Result<(), ME> {
        let base = self.config.config();
        let est = buf.len().saturating_add((if base.strict_crlf { 2usize } else { 1 }).saturating_sub(usize::from(buf.last() == Some(&b'\r'))));
        bail_if!(self.part_phase_bytes.saturating_add(est as u64) > base.max_header_bytes_per_part as u64 || (self.total_header_bytes as usize).saturating_add(est) > base.max_total_header_bytes, ME::HeaderBytesTooLarge);
        Ok(())
    }
    #[cold]
    #[inline(never)]
    fn apply_field_rules<M: MultipartRuleMatcher + ?Sized>(&mut self, val: &[u8], rules: &M) -> Result<(), ME> {
        let (disposition_type, name, filename, filename_quoted, filename_ext) = _parse_disposition_raw_strict(val).map_err(|_| ME::InvalidContentDisposition)?;
        let cd = ContentDisposition { disposition_type, name, filename, filename_ext };
        self.last_cd = CdCache::store(val, cd);
        self.flags &= !(MP_FLG_CD_NAME_NO_ESC | MP_FLG_CD_FN_NO_ESC);
        if !filename_quoted {
            self.flags |= MP_FLG_CD_FN_NO_ESC;
        }
        let Some(raw_name) = cd.name else {
            return if rules.allowlist_only() { Err(ME::FieldNotAllowed) } else { Ok(()) };
        };
        let matched = match find_byte_simd(raw_name, b'\\') {
            None => {
                self.flags |= MP_FLG_CD_NAME_NO_ESC;
                rules.match_field(raw_name)
            }
            Some(bs) => match_escaped_field(rules, raw_name, bs)?,
        };
        if let Some(max_body) = matched {
            self.flags |= MP_FLG_ALLOWED;
            if let Some(lim) = max_body {
                self.active_part_max_body = self.active_part_max_body.min(lim);
            }
            Ok(())
        } else if rules.allowlist_only() {
            Err(ME::FieldNotAllowed)
        } else {
            Ok(())
        }
    }
    fn step_headers<'a, M: MultipartRuleMatcher + ?Sized>(&mut self, buf: &'a [u8], rules: Option<&M>) -> Result<MS<'a>, ME> {
        let base = self.config.config();
        if (self.phase_bytes as usize) > buf.len() {
            (self.phase_bytes, self.hdr_colon, self.flags) = (0, HDR_COLON_NONE, self.flags & !MP_FLG_US);
        }
        if buf.is_empty() {
            return Ok(MS::Incomplete { consumed: 0 });
        }
        if self.phase_bytes == 0 && (buf[0] == b'\r' || buf[0] == b'\n') {
            let consumed = if buf[0] == b'\r' {
                if buf.len() < 2 {
                    return Ok(MS::Incomplete { consumed: 0 });
                }
                bail_if!(buf[1] != b'\n', ME::MalformedHeader);
                2
            } else {
                bail_if!(base.strict_crlf, ME::MalformedHeader);
                1
            };
            bail_if!(rules.is_some_and(MultipartRuleMatcher::allowlist_only) && (self.flags & MP_FLG_ALLOWED) == 0, ME::FieldNotAllowed);
            (self.part_phase_bytes, self.state) = (0, DecState::Body);
            return Ok(MS::HeadersEnd { consumed });
        }
        let (max_line, max_name) = (base.max_part_header_line, self.config.max_header_name());
        if self.phase_bytes == 0
            && self.hdr_colon == HDR_COLON_NONE
            && let Some((col, eol, after)) = scan_trailer_line_fast::<true>(buf, max_line, max_name, base.strict_crlf)
        {
            self.flags &= !MP_FLG_US;
            return self.finish_header(buf, col, eol, after, rules);
        }
        let lim = buf.len().min(max_line.saturating_add(1));
        if self.hdr_colon == HDR_COLON_NONE {
            if self.phase_bytes == 0 {
                self.flags &= !MP_FLG_US;
            }
            let (name_lim, mut i) = (lim.min(max_name.saturating_add(1)), self.phase_bytes as usize);
            while i < name_lim {
                i += find_simd_32_16(&buf[i..name_lim], |b| !is_common_hdr_byte(b));
                while i < name_lim {
                    let b = buf[i];
                    if b == b':' {
                        bail_if!(i == 0, ME::MalformedHeader);
                        (self.hdr_colon, self.phase_bytes) = (u32::try_from(i).map_err(|_| ME::HeaderLineTooLong)?, u32::try_from(i + 1).map_err(|_| ME::HeaderLineTooLong)?);
                        break;
                    }
                    bail_if!(!TE_TOKEN_CHARS_STATIC[b as usize], ME::MalformedHeader);
                    if b == b'_' {
                        self.flags |= MP_FLG_US;
                    }
                    i += 1;
                }
                if self.hdr_colon != HDR_COLON_NONE {
                    break;
                }
            }
            if self.hdr_colon == HDR_COLON_NONE {
                bail_if!(buf.len() > max_line && name_lim > max_line, ME::HeaderLineTooLong);
                bail_if!(name_lim > max_name, ME::ForbiddenHeader);
                self.phase_bytes = u32::try_from(name_lim).map_err(|_| ME::HeaderLineTooLong)?;
                self.check_header_budget(buf)?;
                return Ok(MS::Incomplete { consumed: 0 });
            }
        }
        let col = self.hdr_colon as usize;
        match scan_val_ctl_or_eol(&buf[self.phase_bytes as usize..lim]) {
            Ok(Some(rel)) => {
                let eol = self.phase_bytes as usize + rel;
                let after = if buf[eol] == b'\r' {
                    if eol + 1 >= buf.len() {
                        bail_if!(eol > max_line, ME::HeaderLineTooLong);
                        self.phase_bytes = u32::try_from(eol).map_err(|_| ME::HeaderLineTooLong)?;
                        self.check_header_budget(buf)?;
                        return Ok(MS::Incomplete { consumed: 0 });
                    }
                    bail_if!(buf[eol + 1] != b'\n', ME::MalformedHeader);
                    eol + 2
                } else {
                    bail_if!(base.strict_crlf, ME::MalformedHeader);
                    eol + 1
                };
                bail_if!(eol > max_line, ME::HeaderLineTooLong);
                (self.phase_bytes, self.hdr_colon) = (0, HDR_COLON_NONE);
                self.finish_header(buf, col, eol, after, rules)
            }
            Ok(None) => {
                bail_if!(lim > max_line, ME::HeaderLineTooLong);
                self.phase_bytes = u32::try_from(lim).map_err(|_| ME::HeaderLineTooLong)?;
                self.check_header_budget(buf)?;
                Ok(MS::Incomplete { consumed: 0 })
            }
            Err(_) => Err(ME::MalformedHeader),
        }
    }
    #[inline]
    fn finish_header<'a, M: MultipartRuleMatcher + ?Sized>(&mut self, buf: &'a [u8], col: usize, eol: usize, after: usize, rules: Option<&M>) -> Result<MS<'a>, ME> {
        let base = self.config.config();
        self.last_cd = CdCache::EMPTY;
        self.flags &= !(MP_FLG_CD_NAME_NO_ESC | MP_FLG_CD_FN_NO_ESC);
        let next_hc = (self.part_header_count as usize).saturating_add(1);
        bail_if!(next_hc > base.max_part_headers, ME::TooManyHeaders);
        self.part_header_count = u32::try_from(next_hc).map_err(|_| ME::TooManyHeaders)?;
        let next_thb = (self.total_header_bytes as usize).saturating_add(after);
        self.part_phase_bytes = self.part_phase_bytes.saturating_add(after as u64);
        bail_if!(self.part_phase_bytes > base.max_header_bytes_per_part as u64 || next_thb > base.max_total_header_bytes, ME::HeaderBytesTooLarge);
        self.total_header_bytes = u32::try_from(next_thb).map_err(|_| ME::HeaderBytesTooLarge)?;
        let (name, value) = (&buf[..col], trim_ows(&buf[col + 1..eol]));
        self.config.check_header(name, value, (self.flags & MP_FLG_US) != 0)?;
        if name.len() == 19 && name.eq_ignore_ascii_case(b"content-disposition") {
            bail_if!((self.flags & MP_FLG_SEEN_CD) != 0, ME::InvalidContentDisposition);
            self.flags |= MP_FLG_SEEN_CD;
            if let Some(r) = rules {
                self.apply_field_rules(value, r)?;
            }
        }
        Ok(MS::Header { name, value, consumed: after })
    }
    #[inline]
    fn emit_body<'a>(&mut self, data: &'a [u8]) -> Result<MS<'a>, ME> {
        let (np, nt) = (self.part_phase_bytes.saturating_add(data.len() as u64), self.total_body_bytes.saturating_add(data.len() as u64));
        bail_if!(np > self.active_part_max_body, ME::PartBodyTooLarge);
        bail_if!(nt > self.config.config().max_total_body, ME::TotalBodyTooLarge);
        (self.part_phase_bytes, self.total_body_bytes) = (np, nt);
        Ok(MS::Body { data, consumed: data.len() })
    }
    #[inline]
    fn finish_body_delim<'a>(&mut self, buf: &'a [u8], dlen: usize) -> Result<MS<'a>, ME> {
        match self.parse_delim_suffix(&buf[dlen..])? {
            DelimSuffix::NextPart(suf) => {
                self.state = DecState::AfterNextDelim;
                Ok(MS::PartEnd { consumed: dlen + suf })
            }
            DelimSuffix::Close(suf) => {
                self.state = DecState::CloseEol;
                Ok(MS::PartEnd { consumed: dlen + suf })
            }
            DelimSuffix::NeedMore => {
                self.flags |= MP_FLG_AT_DELIM;
                self.phase_bytes = dlen as u32;
                Ok(MS::Incomplete { consumed: 0 })
            }
            DelimSuffix::NotDelimiter => self.emit_body(&buf[..dlen]),
        }
    }
    fn step_body<'a>(&mut self, buf: &'a [u8]) -> Result<MS<'a>, ME> {
        if buf.is_empty() {
            return Ok(MS::Incomplete { consumed: 0 });
        }
        if (self.flags & MP_FLG_AT_DELIM) != 0 {
            self.flags &= !MP_FLG_AT_DELIM;
            let (dlen, strict) = (self.phase_bytes as usize, self.config.config().strict_crlf);
            let pat = &self.needle[usize::from(!strict)..self.needle_len()];
            let m = pat.len();
            let aligned = if dlen == m { buf.len() >= m && &buf[..m] == pat } else { !strict && dlen == m + 1 && buf.len() >= dlen && buf[0] == b'\r' && &buf[1..dlen] == pat };
            if aligned {
                return self.finish_body_delim(buf, dlen);
            }
        }
        if let Some((pos, dlen)) = self.find_boundary(buf) {
            return if pos > 0 {
                self.flags |= MP_FLG_AT_DELIM;
                self.phase_bytes = dlen as u32;
                self.emit_body(&buf[..pos])
            } else {
                self.finish_body_delim(buf, dlen)
            };
        }
        let safe = buf.len().saturating_sub(self.needle_len() - 1);
        if safe > 0 {
            self.emit_body(&buf[..safe])
        } else {
            Ok(MS::Incomplete { consumed: 0 })
        }
    }
    fn step_inner<'a, M: MultipartRuleMatcher + ?Sized>(&mut self, buf: &'a [u8], rules: Option<&M>) -> Result<MS<'a>, ME> {
        match self.state {
            DecState::Preamble => self.step_preamble(buf),
            DecState::Headers => self.step_headers(buf, rules),
            DecState::Body => self.step_body(buf),
            DecState::AfterNextDelim => {
                self.begin_part()?;
                Ok(MS::PartStart { consumed: 0 })
            }
            DecState::CloseEol => self.step_close_eol(buf, 0),
            DecState::CloseCr => {
                if buf.is_empty() {
                    Ok(MS::Incomplete { consumed: 0 })
                } else if buf[0] == b'\n' {
                    (self.state, self.phase_bytes) = (DecState::Done, 0);
                    Ok(MS::Done { consumed: 1 })
                } else {
                    Err(ME::MalformedDelimiter)
                }
            }
            DecState::Done => {
                let next = (self.phase_bytes as usize).saturating_add(buf.len());
                bail_if!(next > self.config.config().max_epilogue_bytes, ME::EpilogueTooLarge);
                self.phase_bytes = u32::try_from(next).map_err(|_| ME::EpilogueTooLarge)?;
                Ok(MS::Done { consumed: buf.len() })
            }
            DecState::Errored => Err(self.latched()),
        }
    }
}
#[cold]
#[inline(never)]
fn match_escaped_field<M: MultipartRuleMatcher + ?Sized>(rules: &M, raw_name: &[u8], bs: usize) -> Result<Option<Option<u64>>, ME> {
    let (mut stack, mut len, mut overflowed) = ([0u8; 256], bs.min(256), bs > 256);
    stack[..len].copy_from_slice(&raw_name[..len]);
    walk_param_strict_chunks(&raw_name[bs..], |seg| {
        if !overflowed && seg.len() <= stack.len() - len {
            stack[len..len + seg.len()].copy_from_slice(seg);
            len += seg.len();
        } else {
            overflowed = true;
        }
        Ok(())
    })?;
    Ok(if !overflowed { rules.match_field(&stack[..len]) } else { rules.match_escaped_long(raw_name, stack.len()) })
}
#[doc = "Zero-copy parsed `Content-Disposition` header value (RFC 6266 / RFC 7578)."]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ContentDisposition<'a> {
    #[doc = "Disposition type token (e.g., `b\"form-data\"`, `b\"attachment\"`)."]
    pub disposition_type: &'a [u8],
    #[doc = "Optional `name` parameter value (unquoted slice)."]
    pub name: Option<&'a [u8]>,
    #[doc = "Optional `filename` parameter value (unquoted slice)."]
    pub filename: Option<&'a [u8]>,
    #[doc = "Optional raw RFC 5987 `filename*` parameter value (without percent-decoding)."]
    pub filename_ext: Option<&'a [u8]>,
}
type ParsedParam<'a> = (&'a [u8], &'a [u8], bool, &'a [u8]);
#[inline]
fn next_param<'a>(rest: &'a [u8], err: ME) -> Result<ParsedParam<'a>, ME> {
    let next_after = |s: &'a [u8]| -> Result<&'a [u8], ME> {
        let r = trim_ows(s);
        bail_if!(r.is_empty(), err);
        Ok(r)
    };
    let eq = find_byte_simd(rest, b'=').ok_or(err)?;
    let (param, after_eq) = (trim_ows(&rest[..eq]), &rest[skip_ows(rest, eq + 1)..]);
    bail_if!(validate_token_name(param).is_none() || after_eq.is_empty(), err);
    if after_eq[0] == b'"' {
        let (inner, nx, _) = scan_quoted_checked(after_eq, 1, is_ctl_byte, err, err)?;
        let tail = &after_eq[skip_ows(after_eq, nx)..];
        let next = if tail.is_empty() {
            b"".as_slice()
        } else {
            bail_if!(tail[0] != b';', err);
            next_after(&tail[1..])?
        };
        Ok((param, inner, true, next))
    } else {
        let s = find_byte_simd(after_eq, b';').unwrap_or(after_eq.len());
        let raw = trim_ows(&after_eq[..s]);
        bail_if!(raw.is_empty(), err);
        Ok((param, raw, false, if s < after_eq.len() { next_after(&after_eq[s + 1..])? } else { b"".as_slice() }))
    }
}
fn parse_multipart_ct_boundary(content_type: &[u8]) -> Result<(&[u8], bool), ME> {
    let rest = trim_ows(content_type);
    let semi = find_byte_simd(rest, b';').ok_or(ME::InvalidBoundary)?;
    let media = trim_ows(&rest[..semi]);
    let slash = find_byte_simd(media, b'/').ok_or(ME::InvalidBoundary)?;
    bail_if!(!media[..slash].eq_ignore_ascii_case(b"multipart") || validate_token_name(&media[slash + 1..]).is_none(), ME::InvalidBoundary);
    let (mut params, mut found) = (trim_ows(&rest[semi + 1..]), None);
    bail_if!(params.is_empty(), ME::InvalidBoundary);
    while !params.is_empty() {
        let (name, val, quoted, next) = next_param(params, ME::InvalidBoundary)?;
        if !quoted {
            bail_if!(validate_token_name(val).is_none(), ME::InvalidBoundary);
        }
        if name.len() == 8 && name.eq_ignore_ascii_case(b"boundary") {
            bail_if!(found.is_some(), ME::InvalidBoundary);
            found = Some((val, quoted));
        }
        params = next;
    }
    found.ok_or(ME::InvalidBoundary)
}
#[doc = "Extracts and strictly validates the `boundary` parameter from a `Content-Type: multipart/...` header (zero-copy)."]
pub fn extract_multipart_boundary(content_type: &[u8], max_len: usize) -> Result<&[u8], ME> {
    let (raw, _quoted) = parse_multipart_ct_boundary(content_type)?;
    validate_boundary(raw, max_len)?;
    Ok(raw)
}
fn decode_rfc8187_utf8_into<const VALIDATE_UTF8: bool, S: ByteSink + ?Sized>(ext_value: &[u8], out: &mut S) -> Result<usize, ME> {
    use marbhttp_header_secure::content_disposition::{_parse_ext_value, DispositionError};
    let ev = _parse_ext_value(ext_value).map_err(|_| ME::InvalidContentDisposition)?;
    bail_if!(!ev.charset.eq_ignore_ascii_case(b"utf-8"), ME::InvalidContentDisposition);
    ev._decode_with::<VALIDATE_UTF8, true, S>(out).map_err(|e| if e == DispositionError::BufferTooSmall { ME::SinkOverflow } else { ME::InvalidContentDisposition })
}
#[doc = "Decodes an RFC 8187 `UTF-8'<lang>'<pct-encoded>` parameter value into `buf` with strict percent-escape, control-byte, and UTF-8 validation."]
pub fn decode_rfc8187_utf8<'b>(ext_value: &[u8], buf: &'b mut [u8]) -> Result<&'b str, ME> {
    let w = decode_rfc8187_utf8_into::<false, _>(ext_value, &mut SliceSink::new(buf))?;
    core::str::from_utf8(&buf[..w]).map_err(|_| ME::InvalidContentDisposition)
}
#[inline]
fn unescape_into<'b, const STRICT_CTL: bool>(raw: &[u8], buf: &'b mut [u8]) -> Result<&'b [u8], ME> {
    let mut w = 0usize;
    walk_param_chunks::<STRICT_CTL>(raw, |seg| {
        bail_if!(seg.len() > buf.len() - w, ME::SinkOverflow);
        buf[w..w + seg.len()].copy_from_slice(seg);
        w += seg.len();
        Ok(())
    })?;
    Ok(&buf[..w])
}
#[doc = "Unescapes an RFC 9110 `quoted-string` payload (processing `\\<char>` escapes) into `buf`."]
#[inline]
pub fn unescape_quoted_string<'b>(raw: &[u8], buf: &'b mut [u8]) -> Result<&'b [u8], ME> {
    unescape_into::<false>(raw, buf)
}
#[inline]
fn unescape_param_no_ctl<'b>(raw: &[u8], buf: &'b mut [u8]) -> Result<&'b [u8], ME> {
    unescape_into::<true>(raw, buf)
}
impl ContentDisposition<'_> {
    #[doc = "Percent-decodes `filename*` (RFC 8187 `UTF-8''...`) into `buf`, validating escapes and UTF-8."]
    #[inline]
    pub fn decode_filename_ext<'b>(&self, buf: &'b mut [u8]) -> Result<Option<&'b str>, ME> {
        self.filename_ext.map(|raw| decode_rfc8187_utf8(raw, buf)).transpose()
    }
    #[doc = "Unescapes RFC 9110 `quoted-pair` sequences in `name` into `buf` while strictly rejecting control bytes."]
    #[inline]
    pub fn unescape_name<'b>(&self, buf: &'b mut [u8]) -> Result<Option<&'b [u8]>, ME> {
        self.name.map(|raw| unescape_param_no_ctl(raw, buf)).transpose()
    }
    #[doc = "Unescapes RFC 9110 `quoted-pair` sequences in `filename` into `buf` while strictly rejecting control bytes."]
    #[inline]
    pub fn unescape_filename<'b>(&self, buf: &'b mut [u8]) -> Result<Option<&'b [u8]>, ME> {
        self.filename.map(|raw| unescape_param_no_ctl(raw, buf)).transpose()
    }
    #[doc = "Resolves the effective UTF-8 filename per RFC 6266 §4.3 (`filename*` preferred over unescaped `filename`)."]
    #[inline]
    pub fn resolved_filename<'b>(&self, buf: &'b mut [u8]) -> Result<Option<&'b str>, ME> {
        if let Some(raw) = self.filename_ext {
            return Ok(Some(decode_rfc8187_utf8(raw, buf)?));
        }
        self.filename.map(|raw| core::str::from_utf8(unescape_param_no_ctl(raw, buf)?).map_err(|_| ME::InvalidContentDisposition)).transpose()
    }
    #[doc = "Losslessly converts a parsed `marbhttp_header_secure` `ContentDisposition` (including RFC 8187 `filename*`) by reassembling `charset'language'value` into `ext_buf` when present."]
    pub fn from_header_into<'a, 'b>(cd: marbhttp_header_secure::content_disposition::ContentDisposition<'a>, ext_buf: &'b mut [u8]) -> Result<ContentDisposition<'b>, ME>
    where
        'a: 'b,
    {
        let filename_ext = if let Some(ev) = cd.filename_ext {
            let lang = ev.language.unwrap_or(&[]);
            let total = ev.charset.len().checked_add(1).and_then(|n| n.checked_add(lang.len())).and_then(|n| n.checked_add(1)).and_then(|n| n.checked_add(ev.value.len())).ok_or(ME::SinkOverflow)?;
            bail_if!(total > ext_buf.len(), ME::SinkOverflow);
            let mut p = 0;
            for s in [ev.charset, b"'", lang, b"'", ev.value] {
                ext_buf[p..p + s.len()].copy_from_slice(s);
                p += s.len();
            }
            Some(&ext_buf[..total])
        } else {
            None
        };
        Ok(ContentDisposition { disposition_type: cd.kind.as_bytes(), name: cd.name, filename: cd.filename, filename_ext })
    }
}
impl<'a> TryFrom<ContentDisposition<'a>> for marbhttp_header_secure::content_disposition::ContentDisposition<'a> {
    type Error = marbhttp_header_secure::content_disposition::DispositionError;
    #[inline]
    fn try_from(cd: ContentDisposition<'a>) -> Result<Self, Self::Error> {
        use marbhttp_header_secure::content_disposition::{_parse_ext_value, DispositionType};
        let kind = if cd.disposition_type.eq_ignore_ascii_case(b"inline") {
            DispositionType::Inline
        } else if cd.disposition_type.eq_ignore_ascii_case(b"attachment") {
            DispositionType::Attachment
        } else if cd.disposition_type.eq_ignore_ascii_case(b"form-data") {
            DispositionType::FormData
        } else {
            DispositionType::Other(cd.disposition_type)
        };
        Ok(Self { kind, name: cd.name, name_quoted: cd.name.is_some(), filename: cd.filename, filename_quoted: cd.filename.is_some(), filename_ext: cd.filename_ext.map(_parse_ext_value).transpose()? })
    }
}
impl<'a> TryFrom<marbhttp_header_secure::content_disposition::ContentDisposition<'a>> for ContentDisposition<'a> {
    type Error = ME;
    #[inline]
    fn try_from(cd: marbhttp_header_secure::content_disposition::ContentDisposition<'a>) -> Result<Self, Self::Error> {
        bail_if!(cd.filename_ext.is_some(), ME::InvalidContentDisposition);
        Ok(Self { disposition_type: cd.kind.as_bytes(), name: cd.name, filename: cd.filename, filename_ext: None })
    }
}
#[doc = "Parses a `Content-Disposition` header value with zero heap allocations and strict validation."]
pub fn parse_content_disposition(value: &[u8]) -> Result<ContentDisposition<'_>, ME> {
    let (disposition_type, name, filename, _, filename_ext) = _parse_disposition_raw_strict(value).map_err(|_| ME::InvalidContentDisposition)?;
    Ok(ContentDisposition { disposition_type, name, filename, filename_ext })
}
#[inline(always)]
fn is_safe_quoted_param(s: &[u8]) -> bool {
    scan_param_clean_swar(s) == s.len()
}
#[inline(always)]
const fn is_val_ctl_free_const(s: &[u8]) -> bool {
    let mut i = 0;
    while i < s.len() {
        if is_ctl_byte(s[i]) {
            return false;
        }
        i += 1;
    }
    true
}
#[inline]
const fn escaped_quoted_len(s: &[u8]) -> Option<usize> {
    let (mut i, mut n) = (0usize, 0usize);
    while i < s.len() {
        let b = s[i];
        if b < 0x20 || b == 0x7F {
            return None;
        }
        let Some(next) = n.checked_add(if b == b'"' || b == b'\\' { 2 } else { 1 }) else { return None };
        (n, i) = (next, i + 1);
    }
    Some(n)
}
#[inline]
fn push_escaped_quoted_from(s: &[u8], mut i: usize, b: &mut BatchSink<'_>) -> Result<(), ME> {
    if i > 0 {
        b.push(&s[..i])?;
    }
    while i < s.len() {
        let c = s[i];
        bail_if!(is_strict_ctl(c), ME::InvalidField);
        b.push(&[b'\\', c])?;
        i += 1;
        let run = scan_param_clean_swar(&s[i..]);
        if run > 0 {
            b.push(&s[i..i + run])?;
            i += run;
        }
    }
    Ok(())
}
#[doc = "Metadata for one `multipart/form-data` part used to compute exact wire `Content-Length` via [`MultipartEncoder::form_data_wire_len`]."]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct FormPartSpec<'a> {
    #[doc = "Field `name` parameter bytes."]
    pub name: &'a [u8],
    #[doc = "Optional `filename` parameter bytes."]
    pub filename: Option<&'a [u8]>,
    #[doc = "Optional `Content-Type` header value bytes."]
    pub content_type: Option<&'a [u8]>,
    #[doc = "Part body payload length in bytes."]
    pub body_len: u64,
}
impl<'a> FormPartSpec<'a> {
    #[doc = "Creates a form part spec with `name` and `body_len`."]
    #[inline(always)]
    pub const fn new(name: &'a [u8], body_len: u64) -> Self {
        Self { name, filename: None, content_type: None, body_len }
    }
    #[doc = "Attaches an optional `filename` parameter."]
    #[inline(always)]
    pub const fn with_filename(mut self, filename: &'a [u8]) -> Self {
        (self.filename = Some(filename), self).1
    }
    #[doc = "Attaches an optional part `Content-Type`."]
    #[inline(always)]
    pub const fn with_content_type(mut self, content_type: &'a [u8]) -> Self {
        (self.content_type = Some(content_type), self).1
    }
}
struct BatchSink<'a> {
    out: &'a mut dyn ByteSink,
    buf: &'a mut [u8],
    pos: usize,
}
impl<'a> BatchSink<'a> {
    #[inline(always)]
    fn new(out: &'a mut dyn ByteSink, buf: &'a mut [u8]) -> Self {
        Self { out, buf, pos: 0 }
    }
    #[inline(always)]
    fn total_len(&self) -> usize {
        self.out.len() + self.pos
    }
    #[inline(always)]
    fn reserve(&mut self, additional: usize) {
        self.out.reserve(additional);
    }
    #[inline]
    fn flush(&mut self) -> Result<(), ME> {
        if self.pos > 0 {
            self.out.try_extend_from_slice(&self.buf[..self.pos])?;
            self.pos = 0;
        }
        Ok(())
    }
    #[inline(always)]
    fn push_byte(&mut self, byte: u8) -> Result<(), ME> {
        if self.pos < self.buf.len() {
            self.buf[self.pos] = byte;
            self.pos += 1;
            return Ok(());
        }
        self.flush()?;
        if !self.buf.is_empty() {
            self.buf[0] = byte;
            self.pos = 1;
        } else {
            self.out.try_push(byte)?;
        }
        Ok(())
    }
    #[inline]
    fn push(&mut self, s: &[u8]) -> Result<(), ME> {
        if s.is_empty() {
            return Ok(());
        }
        if self.buf.is_empty() {
            self.out.try_extend_from_slice(s)?;
            return Ok(());
        }
        if s.len() <= self.buf.len() - self.pos {
            self.buf[self.pos..self.pos + s.len()].copy_from_slice(s);
            self.pos += s.len();
            return Ok(());
        }
        self.flush()?;
        if s.len() <= self.buf.len() {
            self.buf[..s.len()].copy_from_slice(s);
            self.pos = s.len();
        } else {
            self.out.try_extend_from_slice(s)?;
        }
        Ok(())
    }
    #[inline]
    fn put(&mut self, parts: &[&[u8]]) -> Result<(), ME> {
        for s in parts {
            self.push(s)?;
        }
        Ok(())
    }
}
#[inline(always)]
fn copy_segments(dst: &mut [u8], segs: &[&[u8]]) {
    let mut p = 0;
    for s in segs {
        if !s.is_empty() {
            dst[p..p + s.len()].copy_from_slice(s);
            p += s.len();
        }
    }
}
#[cold]
#[inline(never)]
fn write_segments_dyn(out: &mut dyn ByteSink, segs: &[&[u8]], total: usize) -> Result<usize, ME> {
    if !out.claim_is_zero_fill()
        && let Some(dst) = out.try_claim_slice(total)
    {
        copy_segments(dst, segs);
        return Ok(total);
    }
    if total <= 256 {
        let mut scratch = [0u8; 256];
        copy_segments(&mut scratch[..total], segs);
        out.try_extend_from_slice(&scratch[..total])?;
        return Ok(total);
    }
    write_atomic(out, |out| -> Result<(), ME> {
        out.reserve(total);
        for s in segs {
            if !s.is_empty() {
                out.try_extend_from_slice(s)?;
            }
        }
        Ok(())
    })
}
#[inline]
fn write_segments<S: ByteSink + ?Sized>(out: &mut S, segs: &[&[u8]]) -> Result<usize, ME> {
    let mut total = 0usize;
    for s in segs {
        total = total.checked_add(s.len()).ok_or(ME::SinkOverflow)?;
    }
    if out.is_unbounded() {
        out.reserve(total);
        for s in segs {
            if !s.is_empty() {
                out.try_extend_from_slice(s)?;
            }
        }
        return Ok(total);
    }
    if !out.claim_is_zero_fill()
        && let Some(dst) = out.try_claim_slice(total)
    {
        copy_segments(dst, segs);
        return Ok(total);
    }
    write_segments_dyn(&mut marbhttp_header_secure::binary_http::as_dyn_sink(out), segs, total)
}
#[inline(always)]
fn copy_at(dst: &mut [u8], p: &mut usize, s: &[u8]) {
    dst[*p..*p + s.len()].copy_from_slice(s);
    *p += s.len();
}
macro_rules! cadd { ($a:expr $(, $b:expr)*) => {{ let mut v: u64 = $a; $(let Some(n) = v.checked_add($b) else { return None }; v = n;)* v }}; }
const ENC_FLG_FINISHED: u8 = 1;
const ENC_FLG_NEEDS_QUOTES: u8 = 2;
#[cfg_attr(feature = "alloc", doc = "Compile-time encoding policy for [`MultipartEncoder`] and [`MultipartBodyBuilder`].")]
#[cfg_attr(not(feature = "alloc"), doc = "Compile-time encoding policy for [`MultipartEncoder`] and `MultipartBodyBuilder`.")]
pub trait MultipartEncodePolicy: Copy {
    #[doc = "Whether synthetic part headers (`Content-Disposition`, `Content-Type`, `Content-Range`) are charged to [`Self::check_header`]."]
    const CHARGE_SYNTHETIC_HEADERS: bool = false;
    #[doc = "Per-part header budget accumulator committed only after the part header block is written."]
    type PartBudget: Copy;
    #[doc = "Per-write body budget accumulator committed only after payload bytes are written."]
    type BodyBudget: Copy;
    #[doc = "Validates that the encoder's boundary satisfies policy before emitting wire bytes."]
    #[inline(always)]
    fn check_boundary(&self) -> Result<(), ME> {
        Ok(())
    }
    #[doc = "Begins a new part after `parts_started` parts have already been started."]
    fn begin_part(&self, parts_started: u64) -> Result<Self::PartBudget, ME>;
    #[doc = "Validates and charges one header `(name, val_len, token_has_underscore, value_ctl_free)`."]
    fn check_header(&self, budget: &mut Self::PartBudget, name: &[u8], val_len: usize, tok: Option<bool>, ctl_ok: bool) -> Result<(), ME>;
    #[doc = "Commits `budget` after a part header block has been written to the sink."]
    #[inline(always)]
    fn commit_part(&mut self, _budget: Self::PartBudget) {}
    #[doc = "Validates and prepares charging `len` payload bytes against per-part and cumulative body budgets."]
    fn check_body(&self, len: u64) -> Result<Self::BodyBudget, ME>;
    #[doc = "Commits `budget` after payload bytes have been written to the sink."]
    #[inline(always)]
    fn commit_body(&mut self, _budget: Self::BodyBudget) {}
    #[doc = "Validates and commits a streaming part chunk of `chunk_len` bytes against per-part and total body budgets, accounting for `reserved_bytes` already charged at build time."]
    #[inline(always)]
    fn check_and_commit_stream_chunk(&mut self, _prev_part_bytes: u64, _reserved_bytes: u64, _chunk_len: u64) -> Result<(), ME> {
        Ok(())
    }
    #[doc = "Resets stateful per-stream counters when [`MultipartEncoder::reset`] is called."]
    #[inline(always)]
    fn reset(&mut self) {}
}
#[cfg_attr(feature = "alloc", doc = "Configuration-driven policy factory enabling policy-parameterized [`MultipartEncoder`] and [`MultipartBodyBuilder`] constructors.")]
#[cfg_attr(not(feature = "alloc"), doc = "Configuration-driven policy factory enabling policy-parameterized [`MultipartEncoder`] and `MultipartBodyBuilder` constructors.")]
pub trait MultipartPolicyConfig: MultipartEncodePolicy {
    #[doc = "Configuration type accepted by policy-parameterized constructors."]
    type Config: Copy;
    #[doc = "Returns the maximum boundary length permitted by `config`."]
    fn max_boundary_len(config: Self::Config) -> usize;
    #[doc = "Constructs an encoding policy from `config` and whether the generated boundary satisfies `config`."]
    fn from_config(config: Self::Config, boundary_valid: bool) -> Self;
    #[doc = "Returns the active configuration snapshot."]
    fn config(&self) -> Self::Config;
}
impl MultipartEncodePolicy for () {
    type PartBudget = ();
    type BodyBudget = ();
    #[inline(always)]
    fn begin_part(&self, _parts_started: u64) -> Result<(), ME> {
        Ok(())
    }
    #[inline(always)]
    fn check_header(&self, _budget: &mut (), _name: &[u8], _val_len: usize, tok: Option<bool>, ctl_ok: bool) -> Result<(), ME> {
        tok.ok_or(ME::InvalidField)?;
        ctl_ok.then_some(()).ok_or(ME::InvalidField)
    }
    #[inline(always)]
    fn check_body(&self, _len: u64) -> Result<(), ME> {
        Ok(())
    }
}
#[doc = "Stack-allocated, zero-copy streaming multipart encoder targeting any [`ByteSink`]."]
#[derive(Clone, Copy)]
pub struct MultipartEncoder<P = ()> {
    boundary: [u8; MAX_BOUNDARY_LEN],
    boundary_len: u8,
    parts_started: u64,
    wire_written: u64,
    flags: u8,
    policy: P,
}
const _: () = assert!(core::mem::size_of::<MultipartEncoder>() <= 104);
const _: () = assert!(validate_boundary(MultipartEncoder::from_random_bytes([0u8; 30]).boundary(), MAX_BOUNDARY_LEN).is_ok());
const _: () = assert!(validate_boundary(MultipartEncoder::from_random_bytes([0xffu8; 30]).boundary(), MAX_BOUNDARY_LEN).is_ok());
impl<P: PartialEq> PartialEq for MultipartEncoder<P> {
    #[inline]
    fn eq(&self, o: &Self) -> bool {
        self.boundary() == o.boundary() && self.parts_started == o.parts_started && self.wire_written == o.wire_written && self.flags == o.flags && self.policy == o.policy
    }
}
impl<P: Eq> Eq for MultipartEncoder<P> {}
impl<P> core::fmt::Debug for MultipartEncoder<P> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("MultipartEncoder").field("boundary", &self.boundary()).field("parts_started", &self.parts_started).field("wire_written", &self.wire_written).field("finished", &self.is_finished()).finish()
    }
}
#[cfg(feature = "std")]
#[inline]
fn random_boundary_bytes() -> [u8; 30] {
    use core::hash::{BuildHasher, Hasher};
    use std::collections::hash_map::RandomState;
    let state = RandomState::new();
    let (mut out, mut i) = ([0u8; 30], 0usize);
    while i < 3 {
        let mut h = state.build_hasher();
        h.write_u8(i as u8);
        out[i * 8..(i + 1) * 8].copy_from_slice(&h.finish().to_le_bytes());
        i += 1;
    }
    let mut h = state.build_hasher();
    h.write_u8(3);
    out[24..30].copy_from_slice(&h.finish().to_le_bytes()[..6]);
    out
}
impl MultipartEncoder<()> {
    #[doc = "Creates a new multipart encoder after validating `boundary` per RFC 2046."]
    #[inline]
    pub fn new(boundary: &[u8]) -> Result<Self, ME> {
        Self::with_policy(boundary, MAX_BOUNDARY_LEN, ())
    }
    #[doc = "Creates a new multipart encoder with a 60-character lowercase hex RFC 2046 boundary derived from 30 caller-supplied CSPRNG bytes."]
    #[inline]
    pub const fn from_random_bytes(bytes: [u8; 30]) -> Self {
        Self::from_random_bytes_with_policy(bytes, ())
    }
    #[cfg(feature = "std")]
    #[doc = "Creates a new multipart encoder with a 60-character lowercase hex boundary derived from `std::collections::hash_map::RandomState` (per-thread OS-seeded 128-bit SipHash entropy). For full 240-bit CSPRNG entropy, use [`Self::from_random_bytes`]."]
    #[inline]
    pub fn with_random_boundary() -> Self {
        Self::from_random_bytes(random_boundary_bytes())
    }
    #[doc = "Computes the exact checked wire `Content-Length` for a `multipart/form-data` payload matching [`Self::start_form_part`] / [`Self::start_form_part_escaped`] + [`Self::write_body`] + [`Self::finish`]."]
    pub const fn form_data_wire_len(boundary: &[u8], parts: &[FormPartSpec<'_>]) -> Option<u64> {
        if validate_boundary(boundary, MAX_BOUNDARY_LEN).is_err() {
            return None;
        }
        let (blen, mut wire, mut i) = (boundary.len() as u64, 0u64, 0usize);
        while i < parts.len() {
            let p = parts[i];
            let Some(nlen) = escaped_quoted_len(p.name) else { return None };
            let fn_len = match p.filename {
                Some(f) => {
                    let Some(fl) = escaped_quoted_len(f) else { return None };
                    13u64 + fl as u64
                }
                None => 0,
            };
            let ct_len = match p.content_type {
                Some(ct) => {
                    if ct.is_empty() || !is_val_ctl_free_const(ct) {
                        return None;
                    }
                    16u64 + ct.len() as u64
                }
                None => 0,
            };
            wire = cadd!(wire, blen, if i == 0 { 4 } else { 6 }, 41, nlen as u64, fn_len, ct_len, 2, p.body_len);
            i += 1;
        }
        Some(cadd!(wire, blen, if parts.is_empty() { 6 } else { 8 }))
    }
    #[doc = "Computes the exact checked wire `Content-Length` for a `multipart/byteranges` response."]
    pub const fn byteranges_wire_len(boundary: &[u8], content_type: &[u8], total: u64, ranges: &[(u64, u64)]) -> Option<u64> {
        if validate_boundary(boundary, MAX_BOUNDARY_LEN).is_err() || content_type.is_empty() || !is_val_ctl_free_const(content_type) {
            return None;
        }
        let (ct_hdr, blen, total_digits, mut wire, mut i) = (cadd!(16, content_type.len() as u64), boundary.len() as u64, u64_dec_len(total), 0u64, 0usize);
        while i < ranges.len() {
            let (start, end) = ranges[i];
            if start > end || end >= total {
                return None;
            }
            wire = cadd!(wire, blen, if i == 0 { 4 } else { 6 }, ct_hdr, 27, u64_dec_len(start), u64_dec_len(end), total_digits, end - start, 1);
            i += 1;
        }
        Some(cadd!(wire, blen, if ranges.is_empty() { 6 } else { 8 }))
    }
}
impl<P> MultipartEncoder<P> {
    #[doc = "Creates a new multipart encoder enforcing `policy` after validating `boundary` against `max_len`."]
    #[inline]
    pub fn with_policy(boundary: &[u8], max_len: usize, policy: P) -> Result<Self, ME> {
        validate_boundary(boundary, max_len)?;
        let mut buf = [0u8; MAX_BOUNDARY_LEN];
        buf[..boundary.len()].copy_from_slice(boundary);
        Ok(Self { boundary: buf, boundary_len: boundary.len() as u8, parts_started: 0, wire_written: 0, flags: if boundary_needs_quotes(boundary) { ENC_FLG_NEEDS_QUOTES } else { 0 }, policy })
    }
    #[doc = "Creates a new multipart encoder with a 60-character lowercase hex RFC 2046 boundary derived from 30 CSPRNG bytes and `policy`."]
    #[inline]
    pub const fn from_random_bytes_with_policy(bytes: [u8; 30], policy: P) -> Self {
        let (mut buf, mut i) = ([0u8; MAX_BOUNDARY_LEN], 0usize);
        while i < 30 {
            let b = bytes[i];
            (buf[i * 2], buf[i * 2 + 1]) = (HEX_LOWER[(b >> 4) as usize], HEX_LOWER[(b & 0x0f) as usize]);
            i += 1;
        }
        Self { boundary: buf, boundary_len: 60, parts_started: 0, wire_written: 0, flags: 0, policy }
    }
    #[cfg(feature = "std")]
    #[doc = "Creates a new multipart encoder with a random 60-character lowercase hex boundary enforcing `policy`."]
    #[inline]
    pub fn with_random_boundary_and_policy(policy: P) -> Self {
        Self::from_random_bytes_with_policy(random_boundary_bytes(), policy)
    }
    #[doc = "Returns a reference to the active encoding policy."]
    #[inline(always)]
    pub const fn policy(&self) -> &P {
        &self.policy
    }
    #[doc = "Returns the validated boundary bytes."]
    #[inline(always)]
    pub const fn boundary(&self) -> &[u8] {
        self.boundary.split_at(self.boundary_len as usize).0
    }
    #[doc = "Returns total wire bytes written so far."]
    #[inline(always)]
    pub const fn wire_written(&self) -> u64 {
        self.wire_written
    }
    #[doc = "Returns `true` once [`Self::finish`] has emitted the closing `--boundary--\\r\\n`."]
    #[inline(always)]
    pub const fn is_finished(&self) -> bool {
        (self.flags & ENC_FLG_FINISHED) != 0
    }
    #[doc = "Returns the exact byte length of the formatted `multipart/form-data; boundary=...` header value."]
    #[inline]
    pub const fn content_type_len(&self) -> usize {
        30 + self.boundary_len as usize + if self.needs_quotes() { 2 } else { 0 }
    }
    #[inline(always)]
    const fn needs_quotes(&self) -> bool {
        (self.flags & ENC_FLG_NEEDS_QUOTES) != 0
    }
    #[inline(always)]
    const fn delim_prefix(&self) -> &'static [u8] {
        if self.parts_started > 0 {
            b"\r\n--"
        } else {
            b"--"
        }
    }
    #[inline(always)]
    fn commit_part_base(&mut self, n: usize) -> Result<usize, ME> {
        (self.parts_started, self.wire_written) = (self.parts_started + 1, self.wire_written + n as u64);
        Ok(n)
    }
}
impl<P: MultipartEncodePolicy> MultipartEncoder<P> {
    #[doc = "Resets the encoder for reuse on a new multipart stream with the same boundary and policy."]
    #[inline]
    pub fn reset(&mut self) {
        (self.parts_started, self.wire_written) = (0, 0);
        self.flags &= !ENC_FLG_FINISHED;
        self.policy.reset();
    }
    #[inline]
    fn write_headers_checked_kv<'a>(headers: impl IntoIterator<Item = (&'a [u8], &'a [u8])>, b: &mut BatchSink<'_>, mut check: impl FnMut(&[u8], usize, Option<bool>, bool) -> Result<(), ME>) -> Result<(), ME> {
        for (n, v) in headers {
            check(n, v.len(), validate_token_name(n), value_control_free(v))?;
            b.put(&[n, b": ", v, b"\r\n"])?;
        }
        Ok(())
    }
    #[inline(never)]
    fn emit_part_dyn(&mut self, out: &mut dyn ByteSink, f: &mut dyn FnMut(&mut BatchSink<'_>) -> Result<(), ME>) -> Result<usize, ME> {
        bail_if!(self.is_finished(), ME::AlreadyFinished);
        let (pre, bnd) = (self.delim_prefix(), &self.boundary[..self.boundary_len as usize]);
        let mut run = |b: &mut BatchSink<'_>| -> Result<(), ME> {
            b.put(&[pre, bnd, b"\r\n"])?;
            f(b)?;
            b.push(b"\r\n")
        };
        let n = write_atomic(out, |out| -> Result<(), ME> {
            let mut scratch = [0u8; 256];
            let mut b = BatchSink::new(out, &mut scratch);
            run(&mut b)?;
            b.flush()
        })?;
        self.commit_part_base(n)
    }
    #[inline]
    fn emit_form_part_dyn<'a>(
        &mut self, content_type: Option<&[u8]>, extra_headers: impl IntoIterator<Item = (&'a [u8], &'a [u8])>, out: &mut dyn ByteSink, mut write_cd: impl FnMut(&mut BatchSink<'_>) -> Result<(), ME>,
    ) -> Result<usize, ME> {
        self.policy.check_boundary()?;
        bail_if!(self.is_finished(), ME::AlreadyFinished);
        let policy = self.policy;
        let mut budget = policy.begin_part(self.parts_started)?;
        let mut has_ct = content_type.is_some();
        let mut iter = Some(extra_headers.into_iter());
        let n = self.emit_part_dyn(out, &mut |b| {
            bail_if!(content_type.is_some_and(|ct| ct.is_empty() || !value_control_free(ct)), ME::InvalidField);
            b.push(b"Content-Disposition: ")?;
            let cd_val_start = b.total_len();
            b.push(b"form-data; name=\"")?;
            write_cd(b)?;
            if P::CHARGE_SYNTHETIC_HEADERS {
                policy.check_header(&mut budget, b"Content-Disposition", b.total_len() - cd_val_start, Some(false), true)?;
            }
            b.push(b"\r\n")?;
            if let Some(ct) = content_type {
                if P::CHARGE_SYNTHETIC_HEADERS {
                    policy.check_header(&mut budget, b"Content-Type", ct.len(), Some(false), true)?;
                }
                b.put(&[b"Content-Type: ", ct, b"\r\n"])?;
            }
            if let Some(it) = iter.take() {
                Self::write_headers_checked_kv(it, b, |n, vlen, tok, ctl_ok| {
                    policy.check_header(&mut budget, n, vlen, tok, ctl_ok)?;
                    bail_if!(n.eq_ignore_ascii_case(b"content-disposition"), ME::InvalidField);
                    if n.eq_ignore_ascii_case(b"content-type") {
                        bail_if!(has_ct, ME::InvalidField);
                        has_ct = true;
                    }
                    Ok(())
                })?;
            }
            Ok(())
        })?;
        self.policy.commit_part(budget);
        Ok(n)
    }
    #[inline]
    fn write_segments_generic<S: ByteSink + ?Sized>(out: &mut S, segs: &[&[u8]]) -> Result<usize, ME> {
        write_segments(out, segs)
    }
    #[inline]
    fn emit_form_part_fast<S: ByteSink + ?Sized>(&mut self, name: &[u8], filename: Option<&[u8]>, utf8_ext: bool, content_type: Option<&[u8]>, out: &mut S) -> Result<usize, ME> {
        self.policy.check_boundary()?;
        bail_if!(self.is_finished(), ME::AlreadyFinished);
        let policy = self.policy;
        let mut budget = policy.begin_part(self.parts_started)?;
        if P::CHARGE_SYNTHETIC_HEADERS {
            let cd_len = if utf8_ext {
                let fb_len = filename.map_or(0, <[u8]>::len);
                18usize.saturating_add(name.len()).saturating_add(32).saturating_add(fb_len.saturating_mul(2))
            } else {
                let mut len = 18usize.saturating_add(name.len());
                if let Some(f) = filename {
                    len = len.saturating_add(13).saturating_add(f.len());
                }
                len
            };
            policy.check_header(&mut budget, b"Content-Disposition", cd_len, Some(false), true)?;
            if let Some(ct) = content_type {
                policy.check_header(&mut budget, b"Content-Type", ct.len(), Some(false), true)?;
            }
        }
        let (fn_pre, fn_val, fn_ext_pre, fn_ext_val, fn_suf) = match (filename, utf8_ext) {
            (Some(f), true) => (b"; filename=\"".as_slice(), f, b"\"; filename*=UTF-8''".as_slice(), f, b"".as_slice()),
            (Some(f), false) => (b"; filename=\"".as_slice(), f, b"".as_slice(), b"".as_slice(), b"\"".as_slice()),
            (None, _) => (b"".as_slice(), b"".as_slice(), b"".as_slice(), b"".as_slice(), b"".as_slice()),
        };
        let (ct_pre, ct_val) = match content_type {
            Some(ct) => (b"\r\nContent-Type: ".as_slice(), ct),
            None => (b"".as_slice(), b"".as_slice()),
        };
        let n = Self::write_segments_generic(
            out,
            &[self.delim_prefix(), self.boundary(), b"\r\nContent-Disposition: form-data; name=\"", name, b"\"", fn_pre, fn_val, fn_ext_pre, fn_ext_val, fn_suf, ct_pre, ct_val, b"\r\n\r\n"],
        )?;
        self.commit_part_base(n)?;
        self.policy.commit_part(budget);
        Ok(n)
    }
    #[inline]
    fn emit_form_part_utf8_fast<S: ByteSink + ?Sized>(&mut self, name: &[u8], fb: &[u8], pref: usize, content_type: Option<&[u8]>, out: &mut S) -> Result<usize, ME> {
        self.policy.check_boundary()?;
        bail_if!(self.is_finished(), ME::AlreadyFinished);
        bail_if!(!is_safe_quoted_param(name), ME::InvalidField);
        bail_if!(content_type.is_some_and(|ct| ct.is_empty() || !value_control_free(ct)), ME::InvalidField);
        let mut ext_extra = 0usize;
        for &c in &fb[pref..] {
            bail_if!(is_strict_ctl(c), ME::InvalidField);
            if !is_attr_char(c) {
                ext_extra += 2;
            }
        }
        let ext_len = fb.len().checked_add(ext_extra).ok_or(ME::SinkOverflow)?;
        let policy = self.policy;
        let mut budget = policy.begin_part(self.parts_started)?;
        if P::CHARGE_SYNTHETIC_HEADERS {
            let cd_len = 50usize.saturating_add(name.len()).saturating_add(fb.len()).saturating_add(ext_len);
            policy.check_header(&mut budget, b"Content-Disposition", cd_len, Some(false), true)?;
            if let Some(ct) = content_type {
                policy.check_header(&mut budget, b"Content-Type", ct.len(), Some(false), true)?;
            }
        }
        let (delim, bnd) = (self.delim_prefix(), self.boundary());
        let (ct_pre, ct_val) = match content_type {
            Some(ct) => (b"\r\nContent-Type: ".as_slice(), ct),
            None => (b"".as_slice(), b"".as_slice()),
        };
        let total = delim
            .len()
            .checked_add(bnd.len())
            .and_then(|n| n.checked_add(40 + 13 + 20 + 4))
            .and_then(|n| n.checked_add(name.len()))
            .and_then(|n| n.checked_add(fb.len()))
            .and_then(|n| n.checked_add(ext_len))
            .and_then(|n| n.checked_add(ct_pre.len()))
            .and_then(|n| n.checked_add(ct_val.len()))
            .ok_or(ME::SinkOverflow)?;
        if !out.claim_is_zero_fill()
            && let Some(dst) = out.try_claim_slice(total)
        {
            let mut p = 0usize;
            for s in [delim, bnd, b"\r\nContent-Disposition: form-data; name=\"", name, b"\"; filename=\"", &fb[..pref]] {
                if !s.is_empty() {
                    dst[p..p + s.len()].copy_from_slice(s);
                    p += s.len();
                }
            }
            for &c in &fb[pref..] {
                dst[p] = if is_safe_q(c) { c } else { b'_' };
                p += 1;
            }
            for s in [b"\"; filename*=UTF-8''".as_slice(), &fb[..pref]] {
                if !s.is_empty() {
                    dst[p..p + s.len()].copy_from_slice(s);
                    p += s.len();
                }
            }
            for &c in &fb[pref..] {
                if is_attr_char(c) {
                    dst[p] = c;
                    p += 1;
                } else {
                    dst[p] = b'%';
                    dst[p + 1] = HEX_UPPER_STATIC[(c >> 4) as usize];
                    dst[p + 2] = HEX_UPPER_STATIC[(c & 0xF) as usize];
                    p += 3;
                }
            }
            for s in [ct_pre, ct_val, b"\r\n\r\n".as_slice()] {
                if !s.is_empty() {
                    dst[p..p + s.len()].copy_from_slice(s);
                    p += s.len();
                }
            }
            self.commit_part_base(total)?;
            self.policy.commit_part(budget);
            return Ok(total);
        }
        let n = write_atomic(out, |out| -> Result<(), ME> {
            out.reserve(total);
            for s in [delim, bnd, b"\r\nContent-Disposition: form-data; name=\"", name, b"\"; filename=\"", &fb[..pref]] {
                if !s.is_empty() {
                    out.try_extend_from_slice(s)?;
                }
            }
            let mut i = pref;
            while i < fb.len() {
                let s = i;
                while i < fb.len() && is_safe_q(fb[i]) {
                    i += 1;
                }
                if i > s {
                    out.try_extend_from_slice(&fb[s..i])?;
                }
                if i < fb.len() {
                    out.try_push(b'_')?;
                    i += 1;
                }
            }
            out.try_extend_from_slice(b"\"; filename*=UTF-8''")?;
            if pref > 0 {
                out.try_extend_from_slice(&fb[..pref])?;
            }
            let mut j = pref;
            while j < fb.len() {
                let s = j;
                while j < fb.len() && is_attr_char(fb[j]) {
                    j += 1;
                }
                if j > s {
                    out.try_extend_from_slice(&fb[s..j])?;
                }
                if let Some(&c) = fb.get(j) {
                    out.try_extend_from_slice(&[b'%', HEX_UPPER_STATIC[(c >> 4) as usize], HEX_UPPER_STATIC[(c & 0xF) as usize]])?;
                    j += 1;
                }
            }
            for s in [ct_pre, ct_val, b"\r\n\r\n".as_slice()] {
                if !s.is_empty() {
                    out.try_extend_from_slice(s)?;
                }
            }
            Ok(())
        })?;
        self.commit_part_base(n)?;
        self.policy.commit_part(budget);
        Ok(n)
    }
    #[inline]
    fn write_utf8_filename_params(fb: &[u8], pref: usize, b: &mut BatchSink<'_>) -> Result<(), ME> {
        if pref == fb.len() {
            return b.put(&[b"; filename=\"", fb, b"\"; filename*=UTF-8''", fb]);
        }
        b.reserve(64usize.saturating_add(fb.len().saturating_mul(4)));
        b.put(&[b"; filename=\"", &fb[..pref]])?;
        let mut i = pref;
        while i < fb.len() {
            let s = i;
            while i < fb.len() && is_safe_q(fb[i]) {
                i += 1;
            }
            if i > s {
                b.push(&fb[s..i])?;
            }
            let Some(&c) = fb.get(i) else { break };
            bail_if!(is_strict_ctl(c), ME::InvalidField);
            b.push_byte(b'_')?;
            i += 1;
        }
        b.put(&[b"\"; filename*=UTF-8''", &fb[..pref]])?;
        let mut j = pref;
        while j < fb.len() {
            let s = j;
            while j < fb.len() && is_attr_char(fb[j]) {
                j += 1;
            }
            if j > s {
                b.push(&fb[s..j])?;
            }
            let Some(&c) = fb.get(j) else { break };
            b.push(&[b'%', HEX_UPPER_STATIC[(c >> 4) as usize], HEX_UPPER_STATIC[(c & 0xF) as usize]])?;
            j += 1;
        }
        Ok(())
    }
    #[inline]
    fn attr_char_prefix(fb: &[u8]) -> usize {
        let mut pref = 0usize;
        while pref < fb.len() && is_attr_char(fb[pref]) {
            pref += 1;
        }
        pref
    }
    #[doc = "Starts a new generic multipart part with validated `headers`, returning wire bytes written."]
    #[inline]
    pub fn start_part<'a, S: ByteSink + ?Sized>(&mut self, headers: impl IntoIterator<Item = (&'a [u8], &'a [u8])>, out: &mut S) -> Result<usize, ME> {
        self.policy.check_boundary()?;
        bail_if!(self.is_finished(), ME::AlreadyFinished);
        let policy = self.policy;
        let mut budget = policy.begin_part(self.parts_started)?;
        let mut iter = Some(headers.into_iter());
        let n = self.emit_part_dyn(&mut marbhttp_header_secure::binary_http::as_dyn_sink(out), &mut |b| {
            if let Some(it) = iter.take() {
                Self::write_headers_checked_kv(it, b, |n, vlen, tok, ctl_ok| policy.check_header(&mut budget, n, vlen, tok, ctl_ok))?;
            }
            Ok(())
        })?;
        self.policy.commit_part(budget);
        Ok(n)
    }
    #[doc = "Starts a `multipart/form-data` part with `Content-Disposition`, optional `Content-Type`, and extra headers."]
    #[inline]
    pub fn start_form_part<'a, S: ByteSink + ?Sized>(
        &mut self, name: &[u8], filename: Option<&[u8]>, content_type: Option<&[u8]>, extra_headers: impl IntoIterator<Item = (&'a [u8], &'a [u8])>, out: &mut S,
    ) -> Result<usize, ME> {
        let mut extra = extra_headers.into_iter();
        if let Some(first) = extra.next() {
            let mut sink = marbhttp_header_secure::binary_http::as_dyn_sink(out);
            return self.emit_form_part_dyn(content_type, core::iter::once(first).chain(extra), &mut sink, |b| {
                bail_if!(!is_safe_quoted_param(name) || filename.is_some_and(|f| !is_safe_quoted_param(f)), ME::InvalidField);
                b.put(&[name, b"\""])?;
                if let Some(f) = filename {
                    b.put(&[b"; filename=\"", f, b"\""])
                } else {
                    Ok(())
                }
            });
        }
        bail_if!(!is_safe_quoted_param(name) || filename.is_some_and(|f| !is_safe_quoted_param(f)), ME::InvalidField);
        bail_if!(content_type.is_some_and(|ct| ct.is_empty() || !value_control_free(ct)), ME::InvalidField);
        self.emit_form_part_fast(name, filename, false, content_type, out)
    }
    #[doc = "Starts a `multipart/form-data` part emitting an RFC 8187 `filename*=UTF-8''...` parameter (plus safe ASCII fallback `filename`)."]
    #[inline]
    pub fn start_form_part_utf8<'a, S: ByteSink + ?Sized>(
        &mut self, name: &[u8], filename_utf8: Option<&str>, content_type: Option<&[u8]>, extra_headers: impl IntoIterator<Item = (&'a [u8], &'a [u8])>, out: &mut S,
    ) -> Result<usize, ME> {
        let mut extra = extra_headers.into_iter();
        let first_extra = extra.next();
        let fb_pref = filename_utf8.map(|s| {
            let fb = s.as_bytes();
            (fb, Self::attr_char_prefix(fb))
        });
        if first_extra.is_none() {
            if let Some((fb, pref)) = fb_pref {
                if pref == fb.len() {
                    bail_if!(!is_safe_quoted_param(name), ME::InvalidField);
                    bail_if!(content_type.is_some_and(|ct| ct.is_empty() || !value_control_free(ct)), ME::InvalidField);
                    return self.emit_form_part_fast(name, Some(fb), true, content_type, out);
                }
                return self.emit_form_part_utf8_fast(name, fb, pref, content_type, out);
            } else {
                return self.start_form_part(name, None, content_type, core::iter::empty(), out);
            }
        }
        let mut sink = marbhttp_header_secure::binary_http::as_dyn_sink(out);
        self.emit_form_part_dyn(content_type, first_extra.into_iter().chain(extra), &mut sink, |b| {
            bail_if!(!is_safe_quoted_param(name), ME::InvalidField);
            b.put(&[name, b"\""])?;
            if let Some((fb, pref)) = fb_pref {
                Self::write_utf8_filename_params(fb, pref, b)?;
            }
            Ok(())
        })
    }
    #[inline(never)]
    fn start_byterange_part_dyn(&mut self, content_type: &[u8], start: u64, end: u64, total: u64, out: &mut dyn ByteSink) -> Result<usize, ME> {
        self.policy.check_boundary()?;
        bail_if!(start > end || end >= total, ME::InvalidRange);
        bail_if!(self.is_finished(), ME::AlreadyFinished);
        bail_if!(content_type.is_empty() || !value_control_free(content_type), ME::InvalidField);
        let policy = self.policy;
        let mut budget = policy.begin_part(self.parts_started)?;
        let (mut tail, mut p) = ([0u8; 66], 0usize);
        p += write_u64_slice(start, &mut tail[p..]).unwrap_or(0);
        tail[p] = b'-';
        p += 1;
        p += write_u64_slice(end, &mut tail[p..]).unwrap_or(0);
        tail[p] = b'/';
        p += 1;
        p += write_u64_slice(total, &mut tail[p..]).unwrap_or(0);
        if P::CHARGE_SYNTHETIC_HEADERS {
            policy.check_header(&mut budget, b"Content-Type", content_type.len(), Some(false), true)?;
            policy.check_header(&mut budget, b"Content-Range", 6usize.saturating_add(p), Some(false), true)?;
        }
        copy_at(&mut tail, &mut p, b"\r\n\r\n");
        let n = write_segments(out, &[self.delim_prefix(), self.boundary(), b"\r\nContent-Type: ", content_type, b"\r\nContent-Range: bytes ", &tail[..p]])?;
        self.commit_part_base(n)?;
        self.policy.commit_part(budget);
        Ok(n)
    }
    #[doc = "Starts a `multipart/byteranges` part with `Content-Type` and `Content-Range: bytes start-end/total`."]
    #[inline(always)]
    pub fn start_byterange_part<S: ByteSink + ?Sized>(&mut self, content_type: &[u8], start: u64, end: u64, total: u64, out: &mut S) -> Result<usize, ME> {
        self.start_byterange_part_dyn(content_type, start, end, total, &mut marbhttp_header_secure::binary_http::as_dyn_sink(out))
    }
    #[doc = "Writes part payload bytes directly into `out`."]
    #[inline]
    pub fn write_body<S: ByteSink + ?Sized>(&mut self, data: &[u8], out: &mut S) -> Result<usize, ME> {
        self.policy.check_boundary()?;
        bail_if!(self.is_finished(), ME::AlreadyFinished);
        bail_if!(self.parts_started == 0, ME::MalformedDelimiter);
        let body_budget = self.policy.check_body(data.len() as u64)?;
        if !data.is_empty() {
            out.try_extend_from_slice(data)?;
            self.wire_written += data.len() as u64;
        }
        self.policy.commit_body(body_budget);
        Ok(data.len())
    }
    #[inline(never)]
    fn finish_dyn(&mut self, out: &mut dyn ByteSink) -> Result<usize, ME> {
        self.policy.check_boundary()?;
        bail_if!(self.is_finished(), ME::AlreadyFinished);
        let n = write_segments(out, &[self.delim_prefix(), self.boundary(), b"--\r\n"])?;
        self.flags |= ENC_FLG_FINISHED;
        self.wire_written += n as u64;
        Ok(n)
    }
    #[doc = "Writes the closing `--boundary--\\r\\n` delimiter into `out`, marking the encoder finished."]
    #[inline(always)]
    pub fn finish<S: ByteSink + ?Sized>(&mut self, out: &mut S) -> Result<usize, ME> {
        self.finish_dyn(&mut marbhttp_header_secure::binary_http::as_dyn_sink(out))
    }
    #[doc = "Writes the `multipart/form-data; boundary=...` `Content-Type` header value into `out`, quoting the boundary if required by RFC 2046."]
    #[inline]
    pub fn write_content_type<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, ME> {
        self.policy.check_boundary()?;
        let q: &[u8] = if self.needs_quotes() { b"\"" } else { b"" };
        write_segments(out, &[b"multipart/form-data; boundary=", q, self.boundary(), q])
    }
    #[doc = "Starts a `multipart/form-data` part, safely backslash-escaping `\"` and `\\` in `name` and `filename` while rejecting control characters."]
    #[inline]
    pub fn start_form_part_escaped<'a, S: ByteSink + ?Sized>(
        &mut self, name: &[u8], filename: Option<&[u8]>, content_type: Option<&[u8]>, extra_headers: impl IntoIterator<Item = (&'a [u8], &'a [u8])>, out: &mut S,
    ) -> Result<usize, ME> {
        let mut extra = extra_headers.into_iter();
        let first_extra = extra.next();
        let name_clean = scan_param_clean_swar(name);
        let fn_clean = filename.map(scan_param_clean_swar);
        if first_extra.is_none() && name_clean == name.len() && filename.zip(fn_clean).is_none_or(|(f, c)| c == f.len()) {
            bail_if!(content_type.is_some_and(|ct| ct.is_empty() || !value_control_free(ct)), ME::InvalidField);
            return self.emit_form_part_fast(name, filename, false, content_type, out);
        }
        let mut sink = marbhttp_header_secure::binary_http::as_dyn_sink(out);
        self.emit_form_part_dyn(content_type, first_extra.into_iter().chain(extra), &mut sink, |b| {
            push_escaped_quoted_from(name, name_clean, b)?;
            b.push(b"\"")?;
            if let Some((f, c)) = filename.zip(fn_clean) {
                b.push(b"; filename=\"")?;
                push_escaped_quoted_from(f, c, b)?;
                b.push(b"\"")?;
            }
            Ok(())
        })
    }
}
#[doc = "Computes the exact checked wire `Content-Length` for a `multipart/byteranges` response."]
#[inline(always)]
pub const fn byteranges_wire_len(boundary: &[u8], content_type: &[u8], total: u64, ranges: &[(u64, u64)]) -> Option<u64> {
    MultipartEncoder::byteranges_wire_len(boundary, content_type, total, ranges)
}
#[doc = "Streaming pull-based multipart decoder interface shared by [`MultipartDecoder`] and policy-enforcing wrappers (such as `SecureMultipartDecoder`)."]
pub trait MultipartStreamDecoder {
    #[doc = "Advances decoding on `buf`, returning the next [`MultipartStep`] and bytes consumed."]
    fn step<'a>(&mut self, buf: &'a [u8]) -> Result<MS<'a>, ME>;
    #[doc = "Advances decoding on `buf` while enforcing runtime-scoped `rules`."]
    fn step_with_rules<'a>(&mut self, buf: &'a [u8], rules: &MultipartFieldRules<'_>) -> Result<MS<'a>, ME>;
    #[cfg(feature = "alloc")]
    #[doc = "Advances decoding on `buf` while enforcing owned O(1) runtime `constraints`."]
    #[inline]
    fn step_with_constraints<'a>(&mut self, buf: &'a [u8], _constraints: &MultipartConstraints) -> Result<MS<'a>, ME> {
        self.step(buf)
    }
    #[doc = "Verifies that the multipart stream reached its closing `--boundary--` before EOF."]
    fn finish_eof(&mut self) -> Result<(), ME>;
    #[doc = "Returns `true` once the closing `--boundary--` delimiter has been reached cleanly."]
    fn is_done(&self) -> bool;
    #[doc = "Returns the validated boundary bytes."]
    fn boundary(&self) -> &[u8];
    #[doc = "Returns the number of parts started so far."]
    fn part_count(&self) -> usize;
    #[doc = "Returns cumulative part payload bytes emitted so far."]
    fn total_body_bytes(&self) -> u64;
    #[doc(hidden)]
    #[inline(always)]
    fn max_buffered_bytes(&self) -> usize {
        MAX_DELIM_LEN + MAX_TRANSPORT_PAD + 8192 + 8
    }
    #[doc(hidden)]
    #[inline(always)]
    fn last_parsed_cd<'a>(&self, _value: &'a [u8]) -> Option<ContentDisposition<'a>> {
        None
    }
    #[doc(hidden)]
    #[inline(always)]
    fn last_parsed_cd_flags(&self) -> u8 {
        0
    }
    #[doc(hidden)]
    #[cfg(feature = "alloc")]
    #[inline]
    fn collect_with_field_rules(&mut self, input: &[u8], max_total_bytes: usize, rules: &MultipartFieldRules<'_>) -> Result<alloc::vec::Vec<CollectedPart>, ME>
    where
        Self: Sized,
    {
        collect_multipart_inner(self, input, max_total_bytes, |d, b| d.step_with_rules(b, rules))
    }
}
impl<P: MultipartPolicy> MultipartStreamDecoder for MultipartDecoder<P> {
    #[inline]
    fn step<'a>(&mut self, buf: &'a [u8]) -> Result<MS<'a>, ME> {
        MultipartDecoder::step(self, buf)
    }
    #[inline]
    fn step_with_rules<'a>(&mut self, buf: &'a [u8], rules: &MultipartFieldRules<'_>) -> Result<MS<'a>, ME> {
        MultipartDecoder::step_with_rules(self, buf, rules)
    }
    #[cfg(feature = "alloc")]
    #[inline]
    fn step_with_constraints<'a>(&mut self, buf: &'a [u8], constraints: &MultipartConstraints) -> Result<MS<'a>, ME> {
        MultipartDecoder::step_with_constraints(self, buf, constraints)
    }
    #[inline]
    fn finish_eof(&mut self) -> Result<(), ME> {
        MultipartDecoder::finish_eof(self)
    }
    #[inline(always)]
    fn is_done(&self) -> bool {
        MultipartDecoder::is_done(self)
    }
    #[inline(always)]
    fn boundary(&self) -> &[u8] {
        MultipartDecoder::boundary(self)
    }
    #[inline(always)]
    fn part_count(&self) -> usize {
        MultipartDecoder::part_count(self)
    }
    #[inline(always)]
    fn total_body_bytes(&self) -> u64 {
        MultipartDecoder::total_body_bytes(self)
    }
    #[inline(always)]
    fn max_buffered_bytes(&self) -> usize {
        self.config.config().max_part_header_line.saturating_add(8).max(MAX_DELIM_LEN + MAX_TRANSPORT_PAD + 8)
    }
    #[inline(always)]
    fn last_parsed_cd<'a>(&self, value: &'a [u8]) -> Option<ContentDisposition<'a>> {
        self.last_cd.restore(value)
    }
    #[inline(always)]
    fn last_parsed_cd_flags(&self) -> u8 {
        self.flags & (MP_FLG_CD_NAME_NO_ESC | MP_FLG_CD_FN_NO_ESC)
    }
    #[cfg(feature = "alloc")]
    #[inline]
    fn collect_with_field_rules(&mut self, input: &[u8], max_total_bytes: usize, rules: &MultipartFieldRules<'_>) -> Result<alloc::vec::Vec<CollectedPart>, ME> {
        let mut session = self.rule_session(rules);
        collect_multipart_inner(&mut session, input, max_total_bytes, |s, b| s.step(b))
    }
}
impl<P: MultipartPolicy> MultipartStreamDecoder for MultipartRuleSession<'_, '_, P> {
    #[inline]
    fn step<'a>(&mut self, buf: &'a [u8]) -> Result<MS<'a>, ME> {
        MultipartRuleSession::step(self, buf)
    }
    #[inline]
    fn step_with_rules<'a>(&mut self, buf: &'a [u8], rules: &MultipartFieldRules<'_>) -> Result<MS<'a>, ME> {
        self.decoder.step_with_rules(buf, rules)
    }
    #[cfg(feature = "alloc")]
    #[inline]
    fn step_with_constraints<'a>(&mut self, buf: &'a [u8], constraints: &MultipartConstraints) -> Result<MS<'a>, ME> {
        self.decoder.step_with_constraints(buf, constraints)
    }
    #[inline]
    fn finish_eof(&mut self) -> Result<(), ME> {
        self.decoder.finish_eof()
    }
    #[inline(always)]
    fn is_done(&self) -> bool {
        self.decoder.is_done()
    }
    #[inline(always)]
    fn boundary(&self) -> &[u8] {
        self.decoder.boundary()
    }
    #[inline(always)]
    fn part_count(&self) -> usize {
        self.decoder.part_count()
    }
    #[inline(always)]
    fn total_body_bytes(&self) -> u64 {
        self.decoder.total_body_bytes()
    }
    #[inline(always)]
    fn max_buffered_bytes(&self) -> usize {
        MultipartStreamDecoder::max_buffered_bytes(self.decoder)
    }
    #[inline(always)]
    fn last_parsed_cd<'a>(&self, value: &'a [u8]) -> Option<ContentDisposition<'a>> {
        MultipartStreamDecoder::last_parsed_cd(self.decoder, value)
    }
    #[inline(always)]
    fn last_parsed_cd_flags(&self) -> u8 {
        MultipartStreamDecoder::last_parsed_cd_flags(self.decoder)
    }
}
#[cfg(feature = "alloc")]
type OwnedCdFields = (Option<alloc::vec::Vec<u8>>, Option<alloc::vec::Vec<u8>>);
#[cfg(feature = "alloc")]
fn unescape_owned(raw: Option<&[u8]>, known_no_esc: bool) -> Result<Option<alloc::vec::Vec<u8>>, ME> {
    match raw {
        Some(r) if known_no_esc || find_byte_simd(r, b'\\').is_none() => Ok(Some(r.to_vec())),
        Some(r) => Ok(Some(unescape_param_vec(r)?)),
        None => Ok(None),
    }
}
#[cfg(feature = "alloc")]
fn resolve_cd_from_parsed(cd: ContentDisposition<'_>, cd_flags: u8) -> Result<OwnedCdFields, ME> {
    let name = unescape_owned(cd.name, (cd_flags & MP_FLG_CD_NAME_NO_ESC) != 0)?;
    let filename = if let Some(raw_ext) = cd.filename_ext {
        let mut buf = alloc::vec::Vec::with_capacity(raw_ext.len().saturating_sub(7));
        decode_rfc8187_utf8_into::<true, _>(raw_ext, &mut buf)?;
        Some(buf)
    } else {
        unescape_owned(cd.filename, (cd_flags & MP_FLG_CD_FN_NO_ESC) != 0)?
    };
    Ok((name, filename))
}
#[cfg(feature = "alloc")]
type PartMetaMut<'a> = (&'a mut Option<alloc::vec::Vec<u8>>, &'a mut Option<alloc::vec::Vec<u8>>, &'a mut Option<alloc::vec::Vec<u8>>, &'a mut Option<ContentRange>, &'a mut bool);
#[cfg(feature = "alloc")]
fn capture_part_header(
    (part_name, part_filename, part_ct, part_range, seen_cd): PartMetaMut<'_>, headers: &mut alloc::vec::Vec<(alloc::vec::Vec<u8>, alloc::vec::Vec<u8>)>, hn: &[u8], hv: &[u8],
    cached_cd: Option<(ContentDisposition<'_>, u8)>,
) -> Result<(), ME> {
    if hn.len() == 19 && hn.eq_ignore_ascii_case(b"content-disposition") {
        bail_if!(*seen_cd, ME::InvalidContentDisposition);
        *seen_cd = true;
        let (cd, flg) = match cached_cd {
            Some(c) => c,
            None => {
                let (disposition_type, name, filename, filename_quoted, filename_ext) = _parse_disposition_raw_strict(hv).map_err(|_| ME::InvalidContentDisposition)?;
                (ContentDisposition { disposition_type, name, filename, filename_ext }, if filename_quoted { 0 } else { MP_FLG_CD_FN_NO_ESC })
            }
        };
        (*part_name, *part_filename) = resolve_cd_from_parsed(cd, flg)?;
    } else if hn.len() == 12 && hn.eq_ignore_ascii_case(b"content-type") && part_ct.is_none() {
        *part_ct = Some(hv.to_vec());
    } else if hn.len() == 13 && hn.eq_ignore_ascii_case(b"content-range") {
        bail_if!(part_range.is_some(), ME::InvalidRange);
        *part_range = Some(ContentRange::parse(hv).map_err(|_| ME::InvalidRange)?);
    }
    headers.push((hn.to_vec(), hv.to_vec()));
    Ok(())
}
#[cfg(feature = "alloc")]
#[doc = "Owned multipart part collected by [`collect_multipart_bounded`], [`collect_multipart_bounded_with_rules`], or `MultipartReader::collect_all`."]
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct CollectedPart {
    #[doc = "Parsed `Content-Disposition` `name` parameter (unescaped if quoted), if present."]
    pub name: Option<alloc::vec::Vec<u8>>,
    #[doc = "Resolved `Content-Disposition` filename (`filename*` UTF-8 preferred over unescaped `filename`), if present."]
    pub filename: Option<alloc::vec::Vec<u8>>,
    #[doc = "Part `Content-Type` header value, if present."]
    pub content_type: Option<alloc::vec::Vec<u8>>,
    #[doc = "Parsed `Content-Range` header value, if present."]
    pub content_range: Option<ContentRange>,
    #[doc = "All validated part headers `(name, value)` in wire order."]
    pub headers: alloc::vec::Vec<(alloc::vec::Vec<u8>, alloc::vec::Vec<u8>)>,
    #[doc = "Part payload bytes."]
    pub body: alloc::vec::Vec<u8>,
}
#[cfg(feature = "alloc")]
macro_rules! impl_part_utf8_accessors {
    () => {
        #[doc = "Returns the parsed `Content-Disposition` `name` parameter as UTF-8, if present and valid UTF-8."]
        #[inline]
        pub fn name_str(&self) -> Option<&str> {
            self.name.as_deref().and_then(|b| core::str::from_utf8(b).ok())
        }
        #[doc = "Returns the resolved `Content-Disposition` filename as UTF-8, if present and valid UTF-8."]
        #[inline]
        pub fn filename_str(&self) -> Option<&str> {
            self.filename.as_deref().and_then(|b| core::str::from_utf8(b).ok())
        }
        #[doc = "Returns the part `Content-Type` header value as UTF-8, if present and valid UTF-8."]
        #[inline]
        pub fn content_type_str(&self) -> Option<&str> {
            self.content_type.as_deref().and_then(|b| core::str::from_utf8(b).ok())
        }
    };
}
#[cfg(feature = "alloc")]
impl CollectedPart {
    impl_part_utf8_accessors!();
    #[doc = "Returns the part payload bytes as a UTF-8 string slice."]
    #[inline]
    pub fn body_str(&self) -> Result<&str, core::str::Utf8Error> {
        core::str::from_utf8(&self.body)
    }
}
#[cfg(feature = "alloc")]
fn collect_multipart_inner<D: MultipartStreamDecoder, F: for<'a> FnMut(&mut D, &'a [u8]) -> Result<MS<'a>, ME>>(
    dec: &mut D, input: &[u8], max_total_bytes: usize, mut step_fn: F,
) -> Result<alloc::vec::Vec<CollectedPart>, ME> {
    let (mut parts, mut cur, mut seen_cd, mut pos, mut total) = (alloc::vec::Vec::new(), None::<CollectedPart>, false, 0usize, 0usize);
    loop {
        match step_fn(dec, &input[pos..])? {
            MS::PartStart { consumed } => {
                pos += consumed;
                cur = Some(CollectedPart::default());
                seen_cd = false;
            }
            MS::Header { name, value, consumed } => {
                if let Some(part) = cur.as_mut() {
                    let cached = dec.last_parsed_cd(value).map(|cd| (cd, dec.last_parsed_cd_flags()));
                    capture_part_header((&mut part.name, &mut part.filename, &mut part.content_type, &mut part.content_range, &mut seen_cd), &mut part.headers, name, value, cached)?;
                }
                pos += consumed;
            }
            MS::HeadersEnd { consumed } => {
                pos += consumed;
            }
            MS::Body { data, consumed } => {
                let next = total.saturating_add(data.len());
                bail_if!(next > max_total_bytes, ME::TotalBodyTooLarge);
                total = next;
                if let Some(part) = cur.as_mut() {
                    part.body.extend_from_slice(data);
                }
                pos += consumed;
            }
            MS::PartEnd { consumed } => {
                pos += consumed;
                if let Some(part) = cur.take() {
                    parts.push(part);
                }
            }
            MS::Done { consumed } => {
                pos += consumed;
                if consumed == 0 || pos >= input.len() {
                    break;
                }
            }
            MS::Incomplete { consumed } => {
                pos += consumed;
                if consumed == 0 {
                    break;
                }
            }
        }
    }
    dec.finish_eof()?;
    Ok(parts)
}
#[cfg(feature = "alloc")]
#[doc = "Collects all parts from `input` using any [`MultipartStreamDecoder`], enforcing `max_total_bytes` on cumulative collected payload bytes in addition to all decoder limits."]
pub fn collect_multipart_bounded<D: MultipartStreamDecoder>(dec: &mut D, input: &[u8], max_total_bytes: usize) -> Result<alloc::vec::Vec<CollectedPart>, ME> {
    collect_multipart_inner(dec, input, max_total_bytes, |d, b| d.step(b))
}
#[cfg(feature = "alloc")]
#[doc = "Collects all parts from `input` using any [`MultipartStreamDecoder`] while enforcing runtime `rules` ([`MultipartFieldRules`] or [`MultipartConstraints`]) and `max_total_bytes`."]
pub fn collect_multipart_bounded_with_rules<D: MultipartStreamDecoder, M: MultipartRuleMatcher + ?Sized>(dec: &mut D, input: &[u8], max_total_bytes: usize, rules: &M) -> Result<alloc::vec::Vec<CollectedPart>, ME> {
    rules.collect_bounded(dec, input, max_total_bytes)
}
#[cfg(feature = "alloc")]
impl<P: MultipartPolicy> MultipartDecoder<P> {
    #[doc = "Collects all parts from `input` into [`CollectedPart`] entries, enforcing `max_total_bytes` on cumulative collected payload bytes in addition to all decoder limits."]
    #[inline]
    pub fn collect_bounded(&mut self, input: &[u8], max_total_bytes: usize) -> Result<alloc::vec::Vec<CollectedPart>, ME> {
        collect_multipart_bounded(self, input, max_total_bytes)
    }
    #[doc = "Collects all parts from `input` into [`CollectedPart`] entries while enforcing runtime `rules` ([`MultipartFieldRules`] or [`MultipartConstraints`]) and `max_total_bytes`."]
    #[inline]
    pub fn collect_bounded_with_rules<M: MultipartRuleMatcher + ?Sized>(&mut self, input: &[u8], max_total_bytes: usize, rules: &M) -> Result<alloc::vec::Vec<CollectedPart>, ME> {
        collect_multipart_bounded_with_rules(self, input, max_total_bytes, rules)
    }
    #[doc = "Wraps this decoder and `body` into a pull-based streaming [`BodyMultipart`]."]
    #[inline]
    pub fn into_body_multipart<B: crate::Body, const BUF: usize>(self, body: B) -> BodyMultipart<B, Self, BUF> {
        BodyMultipart::new(body, self)
    }
}
#[cfg(feature = "alloc")]
#[doc = "Error returned by [`BodyMultipart`] and [`BodyMultipartField`]."]
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BodyMultipartError<E> {
    #[doc = "Underlying [`crate::Body`] error."]
    Body(E),
    #[doc = "Multipart framing, limit, or security policy error from the decoder."]
    Multipart(ME),
    #[doc = "Part payload was not valid UTF-8."]
    InvalidUtf8(core::str::Utf8Error),
}
#[cfg(feature = "alloc")]
impl<E: core::fmt::Display> core::fmt::Display for BodyMultipartError<E> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Body(e) => core::fmt::Display::fmt(e, f),
            Self::Multipart(e) => core::fmt::Display::fmt(e, f),
            Self::InvalidUtf8(e) => core::fmt::Display::fmt(e, f),
        }
    }
}
#[cfg(feature = "alloc")]
impl<E: core::error::Error + 'static> core::error::Error for BodyMultipartError<E> {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Body(e) => Some(e),
            Self::Multipart(e) => Some(e),
            Self::InvalidUtf8(e) => Some(e),
        }
    }
}
#[cfg(feature = "alloc")]
impl<E> From<ME> for BodyMultipartError<E> {
    #[inline(always)]
    fn from(e: ME) -> Self {
        Self::Multipart(e)
    }
}
#[cfg(feature = "alloc")]
impl<E> From<core::str::Utf8Error> for BodyMultipartError<E> {
    #[inline(always)]
    fn from(e: core::str::Utf8Error) -> Self {
        Self::InvalidUtf8(e)
    }
}
#[cfg(feature = "alloc")]
struct ParsedFieldMeta {
    name: Option<alloc::vec::Vec<u8>>,
    filename: Option<alloc::vec::Vec<u8>>,
    content_type: Option<alloc::vec::Vec<u8>>,
    content_range: Option<ContentRange>,
    headers: alloc::vec::Vec<(alloc::vec::Vec<u8>, alloc::vec::Vec<u8>)>,
}
#[cfg(feature = "alloc")]
trait MultipartPullSource {
    type Error: From<ME>;
    fn base_and_buffered(&self) -> (usize, &[u8]);
    fn buffered(&self) -> &[u8];
    fn slice_range(&self, start: usize, end: usize) -> &[u8];
    fn maybe_reset(&mut self);
    fn advance(&mut self, n: usize, compact: bool);
    fn refill(&mut self, max_buf: usize) -> Result<bool, Self::Error>;
}
#[cfg(feature = "alloc")]
fn mp_handle_incomplete<S: MultipartPullSource, D: MultipartStreamDecoder>(src: &mut S, decoder: &mut D, in_part: &mut bool, done: &mut bool, consumed: usize) -> Result<bool, S::Error> {
    src.advance(consumed, true);
    if (consumed == 0 || src.buffered().is_empty()) && !src.refill(decoder.max_buffered_bytes())? {
        decoder.finish_eof()?;
        (*in_part, *done) = (false, true);
        return Ok(true);
    }
    Ok(false)
}
#[cfg(feature = "alloc")]
fn mp_drain_current_part<S: MultipartPullSource, D: MultipartStreamDecoder>(src: &mut S, decoder: &mut D, in_part: &mut bool, done: &mut bool) -> Result<(), S::Error> {
    src.maybe_reset();
    while *in_part {
        match decoder.step(src.buffered())? {
            MS::Body { consumed, .. } => src.advance(consumed, true),
            MS::PartEnd { consumed } => {
                src.advance(consumed, true);
                *in_part = false;
            }
            MS::Incomplete { consumed } => {
                mp_handle_incomplete(src, decoder, in_part, done, consumed)?;
            }
            _ => return Err(ME::MalformedDelimiter.into()),
        }
    }
    Ok(())
}
#[cfg(feature = "alloc")]
fn mp_next_field_meta<S: MultipartPullSource, D: MultipartStreamDecoder>(
    src: &mut S, decoder: &mut D, constraints: Option<&MultipartConstraints>, in_part: &mut bool, done: &mut bool,
) -> Result<Option<ParsedFieldMeta>, S::Error> {
    if *in_part {
        mp_drain_current_part(src, decoder, in_part, done)?;
    }
    src.maybe_reset();
    if *done {
        return Ok(None);
    }
    let (mut name, mut filename, mut content_type, mut content_range, mut seen_cd, mut headers) = (None, None, None, None, false, alloc::vec::Vec::new());
    loop {
        let step = match constraints {
            Some(c) => decoder.step_with_constraints(src.buffered(), c)?,
            None => decoder.step(src.buffered())?,
        };
        match step {
            MS::PartStart { consumed } => {
                src.advance(consumed, true);
                seen_cd = false;
            }
            MS::Header { name: hn, value: hv, consumed } => {
                let cached = decoder.last_parsed_cd(hv).map(|cd| (cd, decoder.last_parsed_cd_flags()));
                capture_part_header((&mut name, &mut filename, &mut content_type, &mut content_range, &mut seen_cd), &mut headers, hn, hv, cached)?;
                src.advance(consumed, true);
            }
            MS::HeadersEnd { consumed } => {
                src.advance(consumed, true);
                *in_part = true;
                return Ok(Some(ParsedFieldMeta { name, filename, content_type, content_range, headers }));
            }
            MS::Done { consumed } => {
                src.advance(consumed, true);
                *done = true;
                return Ok(None);
            }
            MS::Incomplete { consumed } => {
                if mp_handle_incomplete(src, decoder, in_part, done, consumed)? {
                    return Ok(None);
                }
            }
            _ => return Err(ME::MalformedDelimiter.into()),
        }
    }
}
#[cfg(feature = "alloc")]
fn mp_pull_chunk_range<S: MultipartPullSource, D: MultipartStreamDecoder>(src: &mut S, decoder: &mut D, in_part: &mut bool, done: &mut bool, finished: &mut bool) -> Result<Option<(usize, usize)>, S::Error> {
    src.maybe_reset();
    if *finished {
        return Ok(None);
    }
    loop {
        let (base_ptr, slice) = src.base_and_buffered();
        match decoder.step(slice)? {
            MS::Body { data, consumed } => {
                let (start, len) = (data.as_ptr() as usize - base_ptr, data.len());
                src.advance(consumed, false);
                return Ok(Some((start, start + len)));
            }
            MS::PartEnd { consumed } => {
                src.advance(consumed, true);
                (*in_part, *finished) = (false, true);
                return Ok(None);
            }
            MS::Incomplete { consumed } => {
                if mp_handle_incomplete(src, decoder, in_part, done, consumed)? {
                    *finished = true;
                    return Ok(None);
                }
            }
            _ => return Err(ME::MalformedDelimiter.into()),
        }
    }
}
#[cfg(feature = "alloc")]
fn mp_drain_epilogue<S: MultipartPullSource, D: MultipartStreamDecoder>(src: &mut S, decoder: &mut D, in_part: &mut bool, done: &mut bool) -> Result<(), S::Error> {
    loop {
        src.maybe_reset();
        if src.buffered().is_empty() && !src.refill(decoder.max_buffered_bytes())? {
            decoder.finish_eof()?;
            break;
        }
        match decoder.step(src.buffered())? {
            MS::Done { consumed } => {
                src.advance(consumed, true);
                if consumed == 0 && !src.refill(decoder.max_buffered_bytes())? {
                    decoder.finish_eof()?;
                    break;
                }
            }
            MS::Incomplete { consumed } => {
                if mp_handle_incomplete(src, decoder, in_part, done, consumed)? {
                    break;
                }
            }
            _ => return Err(ME::MalformedDelimiter.into()),
        }
    }
    Ok(())
}
#[cfg(feature = "alloc")]
struct BodyMultipartSource<B: crate::Body, const BUF: usize> {
    body: B,
    current: Option<B::Data>,
    cur_pos: usize,
    buf: alloc::vec::Vec<u8>,
    pos: usize,
    eof: bool,
}
#[cfg(feature = "alloc")]
impl<B: crate::Body + core::fmt::Debug, const BUF: usize> core::fmt::Debug for BodyMultipartSource<B, BUF> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("BodyMultipartSource")
            .field("body", &self.body)
            .field("has_current", &self.current.is_some())
            .field("cur_pos", &self.cur_pos)
            .field("buf_len", &self.buf.len())
            .field("pos", &self.pos)
            .field("eof", &self.eof)
            .finish()
    }
}
#[cfg(feature = "alloc")]
impl<B: crate::Body, const BUF: usize> BodyMultipartSource<B, BUF>
where
    B::Data: AsRef<[u8]>,
{
    #[inline(always)]
    fn active_slice(&self) -> &[u8] {
        if self.pos < self.buf.len() {
            &self.buf[self.pos..]
        } else if let Some(ref cur) = self.current {
            &cur.as_ref()[self.cur_pos..]
        } else {
            &[]
        }
    }
    #[inline(always)]
    fn clear_if_empty(&mut self) {
        if self.pos >= self.buf.len() {
            self.buf.clear();
            self.pos = 0;
        }
        if let Some(ref cur) = self.current
            && self.cur_pos >= cur.as_ref().len()
        {
            self.current = None;
            self.cur_pos = 0;
        }
    }
}
#[cfg(feature = "alloc")]
impl<B: crate::Body, const BUF: usize> MultipartPullSource for BodyMultipartSource<B, BUF>
where
    B::Data: AsRef<[u8]>,
{
    type Error = BodyMultipartError<B::Error>;
    #[inline(always)]
    fn base_and_buffered(&self) -> (usize, &[u8]) {
        if self.pos < self.buf.len() {
            (self.buf.as_ptr() as usize, &self.buf[self.pos..])
        } else if let Some(ref cur) = self.current {
            let s = cur.as_ref();
            (s.as_ptr() as usize, &s[self.cur_pos..])
        } else {
            (0, &[])
        }
    }
    #[inline(always)]
    fn buffered(&self) -> &[u8] {
        self.active_slice()
    }
    #[inline(always)]
    fn slice_range(&self, start: usize, end: usize) -> &[u8] {
        if !self.buf.is_empty() {
            &self.buf[start..end]
        } else if let Some(ref cur) = self.current {
            &cur.as_ref()[start..end]
        } else {
            &[]
        }
    }
    #[inline(always)]
    fn maybe_reset(&mut self) {
        self.clear_if_empty();
    }
    #[inline(always)]
    fn advance(&mut self, n: usize, compact: bool) {
        if self.pos < self.buf.len() {
            self.pos += n;
            if compact && self.pos >= self.buf.len() {
                self.buf.clear();
                self.pos = 0;
            }
        } else if self.current.is_some() {
            self.cur_pos += n;
            if compact {
                self.clear_if_empty();
            }
        }
    }
    fn refill(&mut self, max_buf: usize) -> Result<bool, Self::Error> {
        if self.pos > 0 {
            if self.pos >= self.buf.len() {
                self.buf.clear();
            } else {
                self.buf.copy_within(self.pos.., 0);
                self.buf.truncate(self.buf.len() - self.pos);
            }
            self.pos = 0;
        }
        // If buf is empty and current still has unread bytes, we need more bytes across a boundary:
        // spill current into buf (enforcing max_buf BEFORE copying).
        if self.buf.is_empty()
            && let Some(cur) = self.current.take()
        {
            let rem = &cur.as_ref()[self.cur_pos..];
            self.cur_pos = 0;
            if !rem.is_empty() {
                if rem.len() >= max_buf {
                    return Err(BodyMultipartError::Multipart(ME::MalformedDelimiter));
                }
                if self.buf.capacity() == 0 && BUF > 0 {
                    self.buf.reserve(BUF.min(max_buf).max(rem.len()));
                }
                self.buf.extend_from_slice(rem);
            }
        }
        // If buf is non-empty and current has leftover bytes from a previous capped spill, move them first.
        if !self.buf.is_empty()
            && let Some(cur) = self.current.take()
        {
            let rem = &cur.as_ref()[self.cur_pos..];
            if !rem.is_empty() {
                if self.buf.len() >= max_buf {
                    return Err(BodyMultipartError::Multipart(ME::MalformedDelimiter));
                }
                let room = max_buf - self.buf.len();
                if rem.len() <= room {
                    self.buf.extend_from_slice(rem);
                    self.cur_pos = 0;
                } else {
                    self.buf.extend_from_slice(&rem[..room]);
                    self.cur_pos += room;
                    self.current = Some(cur);
                }
                return Ok(true);
            }
            self.cur_pos = 0;
        }
        if self.eof {
            return Ok(false);
        }
        if self.buf.len() >= max_buf {
            return Err(BodyMultipartError::Multipart(ME::MalformedDelimiter));
        }
        loop {
            match self.body.next_frame().map_err(BodyMultipartError::Body)? {
                Some(crate::BodyFrame::Data(chunk)) => {
                    let s = chunk.as_ref();
                    if s.is_empty() {
                        continue;
                    }
                    if self.buf.is_empty() {
                        // Zero-copy fast path: hold chunk directly without copying into heap Vec!
                        self.current = Some(chunk);
                        self.cur_pos = 0;
                        return Ok(true);
                    }
                    let room = max_buf - self.buf.len();
                    if self.buf.capacity() == 0 && BUF > 0 {
                        self.buf.reserve(BUF.min(max_buf).max(s.len().min(room)));
                    }
                    if s.len() <= room {
                        self.buf.extend_from_slice(s);
                    } else {
                        self.buf.extend_from_slice(&s[..room]);
                        self.current = Some(chunk);
                        self.cur_pos = room;
                    }
                    return Ok(true);
                }
                Some(crate::BodyFrame::Trailers(_)) => {}
                None => {
                    self.eof = true;
                    return Ok(false);
                }
            }
        }
    }
}
#[cfg(feature = "alloc")]
#[doc = "Ergonomic `no_std + alloc` streaming multipart field reader over any [`crate::Body`] and [`MultipartStreamDecoder`].\n\nYields one [`BodyMultipartField`] per part via [`Self::next_field`]. If a field is dropped before its body is completely consumed, the next [`Self::next_field`] call automatically drains the remainder of the previous part while still enforcing all decoder size and framing limits."]
#[derive(Debug)]
pub struct BodyMultipart<B: crate::Body, D = MultipartDecoder, const BUF: usize = 8192> {
    src: BodyMultipartSource<B, BUF>,
    decoder: D,
    constraints: Option<MultipartConstraints>,
    in_part: bool,
    done: bool,
}
#[cfg(feature = "alloc")]
impl<B: crate::Body, P: MultipartPolicy, const BUF: usize> BodyMultipart<B, MultipartDecoder<P>, BUF> {
    #[doc = "Creates a new `Body`-backed streaming multipart reader for `boundary` and `config`."]
    #[inline]
    pub fn from_boundary(body: B, boundary: &[u8], config: P) -> Result<Self, ME> {
        Ok(Self::new(body, MultipartDecoder::new(boundary, config)?))
    }
    #[doc = "Creates a new `Body`-backed streaming multipart reader from a `Content-Type: multipart/...` header value."]
    #[inline]
    pub fn from_content_type(body: B, content_type: &[u8], config: P) -> Result<Self, ME> {
        Ok(Self::new(body, MultipartDecoder::from_content_type(content_type, config)?))
    }
}
#[cfg(feature = "alloc")]
impl<B: crate::Body, D, const BUF: usize> BodyMultipart<B, D, BUF> {
    #[doc = "Wraps `body` and `decoder` into a streaming multipart field reader."]
    #[inline]
    pub fn new(body: B, decoder: D) -> Self {
        Self { src: BodyMultipartSource { body, current: None, cur_pos: 0, buf: alloc::vec::Vec::new(), pos: 0, eof: false }, decoder, constraints: None, in_part: false, done: false }
    }
    #[doc = "Attaches owned O(1) runtime [`MultipartConstraints`] enforced on every subsequent part."]
    #[inline]
    pub fn with_constraints(mut self, constraints: MultipartConstraints) -> Self {
        self.constraints = Some(constraints);
        self
    }
    #[doc = "Replaces or clears owned O(1) runtime [`MultipartConstraints`] enforced on subsequent parts."]
    #[inline]
    pub fn set_constraints(&mut self, constraints: Option<MultipartConstraints>) {
        self.constraints = constraints;
    }
    #[doc = "Returns a shared reference to the active runtime [`MultipartConstraints`], if configured."]
    #[inline(always)]
    pub const fn constraints(&self) -> Option<&MultipartConstraints> {
        self.constraints.as_ref()
    }
    #[doc = "Returns `true` once the closing `--boundary--` delimiter has been reached cleanly."]
    #[inline(always)]
    pub const fn is_done(&self) -> bool {
        self.done
    }
    #[doc = "Returns a shared reference to the underlying multipart decoder."]
    #[inline(always)]
    pub const fn decoder(&self) -> &D {
        &self.decoder
    }
    #[doc = "Returns a mutable reference to the underlying multipart decoder."]
    #[inline(always)]
    pub const fn decoder_mut(&mut self) -> &mut D {
        &mut self.decoder
    }
    #[doc = "Returns a shared reference to the underlying [`crate::Body`]."]
    #[inline(always)]
    pub const fn body(&self) -> &B {
        &self.src.body
    }
    #[doc = "Returns a mutable reference to the underlying [`crate::Body`]."]
    #[inline(always)]
    pub const fn body_mut(&mut self) -> &mut B {
        &mut self.src.body
    }
    #[doc = "Consumes this reader and returns the underlying `(body, decoder)` pair."]
    #[inline]
    pub fn into_inner(self) -> (B, D) {
        (self.src.body, self.decoder)
    }
}
#[cfg(feature = "alloc")]
impl<B: crate::Body, D, const BUF: usize> BodyMultipart<B, D, BUF>
where
    B::Data: AsRef<[u8]>,
{
    #[doc = "Returns any unconsumed bytes currently buffered after the last consumed token (such as epilogue bytes after `--boundary--`)."]
    #[inline]
    pub fn remaining_buffered(&self) -> &[u8] {
        self.src.active_slice()
    }
}
#[cfg(feature = "alloc")]
impl<B, D, const BUF: usize> BodyMultipart<B, D, BUF>
where
    B: crate::Body,
    B::Data: AsRef<[u8]>,
    D: MultipartStreamDecoder,
{
    #[doc = "Advances to the next part in the multipart stream, returning `Ok(None)` at the closing boundary.\n\nAutomatically drains any unread body bytes from the previous part before reading the next. Stops immediately at the closing `--boundary--` delimiter without draining trailing epilogue bytes, preserving any trailing or pipelined bytes in [`Self::remaining_buffered`]."]
    pub fn next_field(&mut self) -> Result<Option<BodyMultipartField<'_, B, D, BUF>>, BodyMultipartError<B::Error>> {
        let Some(meta) = mp_next_field_meta(&mut self.src, &mut self.decoder, self.constraints.as_ref(), &mut self.in_part, &mut self.done)? else {
            return Ok(None);
        };
        Ok(Some(BodyMultipartField { reader: self, name: meta.name, filename: meta.filename, content_type: meta.content_type, content_range: meta.content_range, headers: meta.headers, finished: false }))
    }
    #[doc = "Collects all remaining parts from the stream into [`CollectedPart`] entries while enforcing `max_total_bytes` on cumulative collected payload bytes and draining trailing epilogue bytes through the decoder (enforcing `max_epilogue_bytes` like [`collect_multipart_bounded`])."]
    pub fn collect_all(&mut self, max_total_bytes: usize) -> Result<alloc::vec::Vec<CollectedPart>, BodyMultipartError<B::Error>> {
        let (mut parts, mut total) = (alloc::vec::Vec::new(), 0usize);
        while let Some(mut field) = self.next_field()? {
            let mut body = alloc::vec::Vec::new();
            while let Some(chunk) = field.next_chunk()? {
                let next = total.saturating_add(chunk.len());
                if next > max_total_bytes {
                    return Err(ME::TotalBodyTooLarge.into());
                }
                total = next;
                body.extend_from_slice(chunk);
            }
            parts.push(CollectedPart {
                name: field.name.take(),
                filename: field.filename.take(),
                content_type: field.content_type.take(),
                content_range: field.content_range,
                headers: core::mem::take(&mut field.headers),
                body,
            });
        }
        mp_drain_epilogue(&mut self.src, &mut self.decoder, &mut self.in_part, &mut self.done)?;
        Ok(parts)
    }
}
#[cfg(feature = "alloc")]
#[doc = "Streaming handle to one multipart part yielded by [`BodyMultipart::next_field`].\n\nProvides zero-copy chunk iteration via [`Self::next_chunk`] as well as bounded collection helpers ([`Self::bytes_bounded`], [`Self::bytes`], [`Self::text_bounded`], [`Self::text`])."]
#[derive(Debug)]
pub struct BodyMultipartField<'a, B: crate::Body, D = MultipartDecoder, const BUF: usize = 8192> {
    reader: &'a mut BodyMultipart<B, D, BUF>,
    name: Option<alloc::vec::Vec<u8>>,
    filename: Option<alloc::vec::Vec<u8>>,
    content_type: Option<alloc::vec::Vec<u8>>,
    content_range: Option<ContentRange>,
    headers: alloc::vec::Vec<(alloc::vec::Vec<u8>, alloc::vec::Vec<u8>)>,
    finished: bool,
}
#[cfg(feature = "alloc")]
impl<B: crate::Body, D, const BUF: usize> BodyMultipartField<'_, B, D, BUF> {
    impl_part_utf8_accessors!();
    #[doc = "Returns the parsed `Content-Disposition` `name` parameter bytes, if present."]
    #[inline]
    pub fn name(&self) -> Option<&[u8]> {
        self.name.as_deref()
    }
    #[doc = "Returns the resolved `Content-Disposition` filename bytes, if present."]
    #[inline]
    pub fn filename(&self) -> Option<&[u8]> {
        self.filename.as_deref()
    }
    #[doc = "Returns the part `Content-Type` header value bytes, if present."]
    #[inline]
    pub fn content_type(&self) -> Option<&[u8]> {
        self.content_type.as_deref()
    }
    #[doc = "Returns the parsed `Content-Range` header value, if present."]
    #[inline(always)]
    pub const fn content_range(&self) -> Option<ContentRange> {
        self.content_range
    }
    #[doc = "Returns all validated part headers `(name, value)` in wire order."]
    #[inline]
    pub fn headers(&self) -> &[(alloc::vec::Vec<u8>, alloc::vec::Vec<u8>)] {
        &self.headers
    }
    #[doc = "Returns `true` once this part's body has been completely consumed."]
    #[inline(always)]
    pub const fn is_finished(&self) -> bool {
        self.finished
    }
}
#[cfg(feature = "alloc")]
impl<B, D, const BUF: usize> BodyMultipartField<'_, B, D, BUF>
where
    B: crate::Body,
    B::Data: AsRef<[u8]>,
    D: MultipartStreamDecoder,
{
    #[doc = "Returns the next zero-copy chunk of this part's payload, or `Ok(None)` at end of part."]
    pub fn next_chunk(&mut self) -> Result<Option<&[u8]>, BodyMultipartError<B::Error>> {
        let range = mp_pull_chunk_range(&mut self.reader.src, &mut self.reader.decoder, &mut self.reader.in_part, &mut self.reader.done, &mut self.finished)?;
        Ok(range.map(|(s, e)| self.reader.src.slice_range(s, e)))
    }
    #[doc = "Collects the remaining bytes of this part's payload up to `max_bytes`."]
    pub fn bytes_bounded(&mut self, max_bytes: usize) -> Result<alloc::vec::Vec<u8>, BodyMultipartError<B::Error>> {
        let mut out = alloc::vec::Vec::new();
        while let Some(chunk) = self.next_chunk()? {
            if out.len().saturating_add(chunk.len()) > max_bytes {
                return Err(ME::PartBodyTooLarge.into());
            }
            out.extend_from_slice(chunk);
        }
        Ok(out)
    }
    #[doc = "Collects the remaining bytes of this part's payload (subject to decoder part/total limits)."]
    #[inline]
    pub fn bytes(&mut self) -> Result<alloc::vec::Vec<u8>, BodyMultipartError<B::Error>> {
        self.bytes_bounded(usize::MAX)
    }
    #[doc = "Collects the remaining bytes of this part's payload up to `max_bytes` and validates UTF-8."]
    pub fn text_bounded(&mut self, max_bytes: usize) -> Result<alloc::string::String, BodyMultipartError<B::Error>> {
        alloc::string::String::from_utf8(self.bytes_bounded(max_bytes)?).map_err(|e| BodyMultipartError::InvalidUtf8(e.utf8_error()))
    }
    #[doc = "Collects the remaining bytes of this part's payload and validates UTF-8."]
    #[inline]
    pub fn text(&mut self) -> Result<alloc::string::String, BodyMultipartError<B::Error>> {
        self.text_bounded(usize::MAX)
    }
}
#[cfg(feature = "std")]
impl<P: MultipartPolicy> MultipartDecoder<P> {
    #[doc = "Wraps this decoder and `reader` into a [`MultipartReader`]."]
    #[inline]
    pub fn into_reader<R, const BUF: usize>(self, reader: R) -> MultipartReader<R, Self, BUF> {
        MultipartReader::new(reader, self)
    }
}
define_io_codec_error!(#[doc = "Error returned by [`MultipartReader`] and [`MultipartField`]."] MultipartReadError, Multipart(ME) => "Multipart framing, limit, or security policy error from the decoder.");
#[cfg(feature = "std")]
#[doc = "Ergonomic streaming multipart field reader over any [`std::io::Read`] and [`MultipartStreamDecoder`].\n\nYields one [`MultipartField`] per part via [`Self::next_field`]. If a field is dropped before its body is completely consumed, the next [`Self::next_field`] call automatically drains the remainder of the previous part while still enforcing all decoder size and framing limits."]
#[derive(Debug)]
pub struct MultipartReader<R, D = MultipartDecoder, const BUF: usize = 4096> {
    io: crate::io::BufferedReaderCore<R, BUF>,
    decoder: D,
    constraints: Option<MultipartConstraints>,
    in_part: bool,
    done: bool,
}
#[cfg(feature = "std")]
impl<R, P: MultipartPolicy, const BUF: usize> MultipartReader<R, MultipartDecoder<P>, BUF> {
    #[doc = "Creates a new streaming multipart reader for `boundary` and `config`."]
    #[inline]
    pub fn from_boundary(reader: R, boundary: &[u8], config: P) -> Result<Self, ME> {
        Ok(Self::new(reader, MultipartDecoder::new(boundary, config)?))
    }
    #[doc = "Creates a new streaming multipart reader from a `Content-Type: multipart/...` header value."]
    #[inline]
    pub fn from_content_type(reader: R, content_type: &[u8], config: P) -> Result<Self, ME> {
        Ok(Self::new(reader, MultipartDecoder::from_content_type(content_type, config)?))
    }
}
#[cfg(feature = "std")]
impl<R, D, const BUF: usize> MultipartReader<R, D, BUF> {
    #[doc = "Wraps `reader` and `decoder` into a streaming multipart field reader."]
    #[inline]
    pub fn new(reader: R, decoder: D) -> Self {
        Self { io: crate::io::BufferedReaderCore::new(reader), decoder, constraints: None, in_part: false, done: false }
    }
    #[doc = "Attaches owned O(1) runtime [`MultipartConstraints`] enforced on every subsequent part."]
    #[inline]
    pub fn with_constraints(mut self, constraints: MultipartConstraints) -> Self {
        self.constraints = Some(constraints);
        self
    }
    #[doc = "Replaces or clears owned O(1) runtime [`MultipartConstraints`] enforced on subsequent parts."]
    #[inline]
    pub fn set_constraints(&mut self, constraints: Option<MultipartConstraints>) {
        self.constraints = constraints;
    }
    #[doc = "Returns a shared reference to the active runtime [`MultipartConstraints`], if configured."]
    #[inline(always)]
    pub const fn constraints(&self) -> Option<&MultipartConstraints> {
        self.constraints.as_ref()
    }
    #[doc = "Returns `true` once the closing `--boundary--` delimiter has been reached cleanly."]
    #[inline(always)]
    pub const fn is_done(&self) -> bool {
        self.done
    }
    crate::io::impl_stream_reader_accessors!(D, "multipart decoder");
}
#[cfg(feature = "std")]
impl<R: std::io::Read, const BUF: usize> MultipartPullSource for crate::io::BufferedReaderCore<R, BUF> {
    type Error = MultipartReadError;
    #[inline(always)]
    fn base_and_buffered(&self) -> (usize, &[u8]) {
        self.base_and_slice()
    }
    #[inline(always)]
    fn buffered(&self) -> &[u8] {
        crate::io::BufferedReaderCore::buffered(self)
    }
    #[inline(always)]
    fn slice_range(&self, start: usize, end: usize) -> &[u8] {
        crate::io::BufferedReaderCore::slice_range(self, start, end)
    }
    #[inline(always)]
    fn maybe_reset(&mut self) {
        crate::io::BufferedReaderCore::maybe_reset(self);
    }
    #[inline(always)]
    fn advance(&mut self, n: usize, compact: bool) {
        crate::io::BufferedReaderCore::advance(self, n, compact);
    }
    #[inline]
    fn refill(&mut self, max_buf: usize) -> Result<bool, Self::Error> {
        crate::io::BufferedReaderCore::refill(self, max_buf, MultipartReadError::Io, || MultipartReadError::Multipart(ME::MalformedDelimiter))
    }
}
#[cfg(feature = "std")]
impl<R: std::io::Read, D: MultipartStreamDecoder, const BUF: usize> MultipartReader<R, D, BUF> {
    #[doc = "Advances to the next part in the multipart stream, returning `Ok(None)` at the closing boundary.\n\nAutomatically drains any unread body bytes from the previous part before reading the next. Stops immediately at the closing `--boundary--` delimiter without draining trailing epilogue bytes, preserving any trailing or pipelined bytes in [`Self::remaining_buffered`]."]
    pub fn next_field(&mut self) -> Result<Option<MultipartField<'_, R, D, BUF>>, MultipartReadError> {
        let Some(meta) = mp_next_field_meta(&mut self.io, &mut self.decoder, self.constraints.as_ref(), &mut self.in_part, &mut self.done)? else {
            return Ok(None);
        };
        Ok(Some(MultipartField {
            reader: self,
            name: meta.name,
            filename: meta.filename,
            content_type: meta.content_type,
            content_range: meta.content_range,
            headers: meta.headers,
            pending_start: 0,
            pending_end: 0,
            finished: false,
        }))
    }
    #[doc = "Collects all remaining parts from the stream into [`CollectedPart`] entries while enforcing `max_total_bytes` on cumulative collected payload bytes and draining trailing epilogue bytes through the decoder (enforcing `max_epilogue_bytes` like [`collect_multipart_bounded`])."]
    pub fn collect_all(&mut self, max_total_bytes: usize) -> Result<alloc::vec::Vec<CollectedPart>, MultipartReadError> {
        let (mut parts, mut total) = (alloc::vec::Vec::new(), 0usize);
        while let Some(mut field) = self.next_field()? {
            let mut body = alloc::vec::Vec::new();
            while let Some(chunk) = field.next_chunk()? {
                let next = total.saturating_add(chunk.len());
                if next > max_total_bytes {
                    return Err(ME::TotalBodyTooLarge.into());
                }
                total = next;
                body.extend_from_slice(chunk);
            }
            parts.push(CollectedPart {
                name: field.name.take(),
                filename: field.filename.take(),
                content_type: field.content_type.take(),
                content_range: field.content_range,
                headers: core::mem::take(&mut field.headers),
                body,
            });
        }
        mp_drain_epilogue(&mut self.io, &mut self.decoder, &mut self.in_part, &mut self.done)?;
        Ok(parts)
    }
}
#[cfg(feature = "std")]
#[doc = "Streaming handle to one multipart part yielded by [`MultipartReader::next_field`].\n\nImplements [`std::io::Read`] and provides zero-copy chunk iteration via [`Self::next_chunk`] as well as bounded collection helpers ([`Self::bytes_bounded`], [`Self::bytes`], [`Self::text`])."]
#[derive(Debug)]
pub struct MultipartField<'a, R, D = MultipartDecoder, const BUF: usize = 4096> {
    reader: &'a mut MultipartReader<R, D, BUF>,
    name: Option<alloc::vec::Vec<u8>>,
    filename: Option<alloc::vec::Vec<u8>>,
    content_type: Option<alloc::vec::Vec<u8>>,
    content_range: Option<ContentRange>,
    headers: alloc::vec::Vec<(alloc::vec::Vec<u8>, alloc::vec::Vec<u8>)>,
    pending_start: usize,
    pending_end: usize,
    finished: bool,
}
#[cfg(feature = "std")]
impl<R, D, const BUF: usize> MultipartField<'_, R, D, BUF> {
    impl_part_utf8_accessors!();
    #[doc = "Returns the parsed `Content-Disposition` `name` parameter bytes, if present."]
    #[inline]
    pub fn name(&self) -> Option<&[u8]> {
        self.name.as_deref()
    }
    #[doc = "Returns the resolved `Content-Disposition` filename bytes, if present."]
    #[inline]
    pub fn filename(&self) -> Option<&[u8]> {
        self.filename.as_deref()
    }
    #[doc = "Returns the part `Content-Type` header value bytes, if present."]
    #[inline]
    pub fn content_type(&self) -> Option<&[u8]> {
        self.content_type.as_deref()
    }
    #[doc = "Returns the parsed `Content-Range` header value, if present."]
    #[inline(always)]
    pub const fn content_range(&self) -> Option<ContentRange> {
        self.content_range
    }
    #[doc = "Returns all validated part headers `(name, value)` in wire order."]
    #[inline]
    pub fn headers(&self) -> &[(alloc::vec::Vec<u8>, alloc::vec::Vec<u8>)] {
        &self.headers
    }
    #[doc = "Returns `true` once this part's body has been completely consumed."]
    #[inline(always)]
    pub const fn is_finished(&self) -> bool {
        self.finished
    }
}
#[cfg(feature = "std")]
impl<R: std::io::Read, D: MultipartStreamDecoder, const BUF: usize> MultipartField<'_, R, D, BUF> {
    fn pull_chunk_range(&mut self) -> Result<Option<(usize, usize)>, MultipartReadError> {
        if self.pending_start < self.pending_end {
            let range = (self.pending_start, self.pending_end);
            self.pending_start = self.pending_end;
            return Ok(Some(range));
        }
        mp_pull_chunk_range(&mut self.reader.io, &mut self.reader.decoder, &mut self.reader.in_part, &mut self.reader.done, &mut self.finished)
    }
    #[doc = "Returns the next zero-copy chunk of this part's payload, or `Ok(None)` at end of part."]
    pub fn next_chunk(&mut self) -> Result<Option<&[u8]>, MultipartReadError> {
        Ok(self.pull_chunk_range()?.map(|(s, e)| self.reader.io.slice_range(s, e)))
    }
    #[doc = "Collects the remaining bytes of this part's payload up to `max_bytes`."]
    pub fn bytes_bounded(&mut self, max_bytes: usize) -> Result<alloc::vec::Vec<u8>, MultipartReadError> {
        let mut out = alloc::vec::Vec::new();
        while let Some(chunk) = self.next_chunk()? {
            if out.len().saturating_add(chunk.len()) > max_bytes {
                return Err(ME::PartBodyTooLarge.into());
            }
            out.extend_from_slice(chunk);
        }
        Ok(out)
    }
    #[doc = "Collects the remaining bytes of this part's payload (subject to decoder part/total limits)."]
    #[inline]
    pub fn bytes(&mut self) -> Result<alloc::vec::Vec<u8>, MultipartReadError> {
        self.bytes_bounded(usize::MAX)
    }
    #[doc = "Collects the remaining bytes of this part's payload and validates UTF-8."]
    pub fn text(&mut self) -> Result<alloc::string::String, MultipartReadError> {
        alloc::string::String::from_utf8(self.bytes()?).map_err(|e| MultipartReadError::Io(std::io::Error::new(std::io::ErrorKind::InvalidData, e)))
    }
}
#[cfg(feature = "std")]
impl<R: std::io::Read, D: MultipartStreamDecoder, const BUF: usize> std::io::Read for MultipartField<'_, R, D, BUF> {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        if self.pending_start == self.pending_end {
            match self.pull_chunk_range() {
                Ok(Some((s, e))) => (self.pending_start, self.pending_end) = (s, e),
                Ok(None) => return Ok(0),
                Err(MultipartReadError::Io(e)) => return Err(e),
                Err(MultipartReadError::Multipart(e)) => return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, e)),
            }
        }
        let n = (self.pending_end - self.pending_start).min(out.len());
        out[..n].copy_from_slice(self.reader.io.slice_range(self.pending_start, self.pending_start + n));
        self.pending_start += n;
        if self.pending_start == self.pending_end {
            self.reader.io.maybe_reset();
        }
        Ok(n)
    }
}
#[doc = "Streaming multipart encoder interface shared by [`MultipartEncoder`] and policy-enforcing wrappers (such as `SecureMultipartEncoder`)."]
pub trait MultipartStreamEncoder {
    #[doc = "Returns the validated boundary bytes."]
    fn boundary(&self) -> &[u8];
    #[doc = "Returns total wire bytes written so far."]
    fn wire_written(&self) -> u64;
    #[doc = "Returns `true` once [`Self::finish`] has emitted the closing `--boundary--\\r\\n`."]
    fn is_finished(&self) -> bool;
    #[doc = "Returns the exact byte length of the formatted `multipart/form-data; boundary=...` header value."]
    fn content_type_len(&self) -> usize;
    #[doc = "Writes the `multipart/form-data; boundary=...` `Content-Type` header value into `out`."]
    fn write_content_type<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, ME>;
    #[doc = "Starts a generic multipart part with validated `headers`."]
    fn start_part<'a, S: ByteSink + ?Sized>(&mut self, headers: impl IntoIterator<Item = (&'a [u8], &'a [u8])>, out: &mut S) -> Result<usize, ME>;
    #[doc = "Starts a `multipart/form-data` part with `Content-Disposition`, optional `Content-Type`, and extra headers."]
    fn start_form_part<'a, S: ByteSink + ?Sized>(
        &mut self, name: &[u8], filename: Option<&[u8]>, content_type: Option<&[u8]>, extra_headers: impl IntoIterator<Item = (&'a [u8], &'a [u8])>, out: &mut S,
    ) -> Result<usize, ME>;
    #[doc = "Starts a `multipart/form-data` part, escaping `\"` and `\\` in `name` and `filename`."]
    fn start_form_part_escaped<'a, S: ByteSink + ?Sized>(
        &mut self, name: &[u8], filename: Option<&[u8]>, content_type: Option<&[u8]>, extra_headers: impl IntoIterator<Item = (&'a [u8], &'a [u8])>, out: &mut S,
    ) -> Result<usize, ME>;
    #[doc = "Starts a `multipart/form-data` part with an RFC 8187 `filename*=UTF-8''...` parameter."]
    fn start_form_part_utf8<'a, S: ByteSink + ?Sized>(
        &mut self, name: &[u8], filename_utf8: Option<&str>, content_type: Option<&[u8]>, extra_headers: impl IntoIterator<Item = (&'a [u8], &'a [u8])>, out: &mut S,
    ) -> Result<usize, ME>;
    #[doc = "Starts a `multipart/byteranges` part with `Content-Type` and `Content-Range`."]
    fn start_byterange_part<S: ByteSink + ?Sized>(&mut self, content_type: &[u8], start: u64, end: u64, total: u64, out: &mut S) -> Result<usize, ME>;
    #[doc = "Writes part payload bytes directly into `out`."]
    fn write_body<S: ByteSink + ?Sized>(&mut self, data: &[u8], out: &mut S) -> Result<usize, ME>;
    #[doc = "Writes the closing `--boundary--\\r\\n` delimiter into `out`."]
    fn finish<S: ByteSink + ?Sized>(&mut self, out: &mut S) -> Result<usize, ME>;
}
impl<P: MultipartEncodePolicy> MultipartStreamEncoder for MultipartEncoder<P> {
    #[inline(always)]
    fn boundary(&self) -> &[u8] {
        MultipartEncoder::boundary(self)
    }
    #[inline(always)]
    fn wire_written(&self) -> u64 {
        MultipartEncoder::wire_written(self)
    }
    #[inline(always)]
    fn is_finished(&self) -> bool {
        MultipartEncoder::is_finished(self)
    }
    #[inline(always)]
    fn content_type_len(&self) -> usize {
        MultipartEncoder::content_type_len(self)
    }
    #[inline]
    fn write_content_type<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, ME> {
        MultipartEncoder::write_content_type(self, out)
    }
    #[inline]
    fn start_part<'a, S: ByteSink + ?Sized>(&mut self, headers: impl IntoIterator<Item = (&'a [u8], &'a [u8])>, out: &mut S) -> Result<usize, ME> {
        MultipartEncoder::start_part(self, headers, out)
    }
    #[inline]
    fn start_form_part<'a, S: ByteSink + ?Sized>(
        &mut self, name: &[u8], filename: Option<&[u8]>, content_type: Option<&[u8]>, extra_headers: impl IntoIterator<Item = (&'a [u8], &'a [u8])>, out: &mut S,
    ) -> Result<usize, ME> {
        MultipartEncoder::start_form_part(self, name, filename, content_type, extra_headers, out)
    }
    #[inline]
    fn start_form_part_escaped<'a, S: ByteSink + ?Sized>(
        &mut self, name: &[u8], filename: Option<&[u8]>, content_type: Option<&[u8]>, extra_headers: impl IntoIterator<Item = (&'a [u8], &'a [u8])>, out: &mut S,
    ) -> Result<usize, ME> {
        MultipartEncoder::start_form_part_escaped(self, name, filename, content_type, extra_headers, out)
    }
    #[inline]
    fn start_form_part_utf8<'a, S: ByteSink + ?Sized>(
        &mut self, name: &[u8], filename_utf8: Option<&str>, content_type: Option<&[u8]>, extra_headers: impl IntoIterator<Item = (&'a [u8], &'a [u8])>, out: &mut S,
    ) -> Result<usize, ME> {
        MultipartEncoder::start_form_part_utf8(self, name, filename_utf8, content_type, extra_headers, out)
    }
    #[inline]
    fn start_byterange_part<S: ByteSink + ?Sized>(&mut self, content_type: &[u8], start: u64, end: u64, total: u64, out: &mut S) -> Result<usize, ME> {
        MultipartEncoder::start_byterange_part(self, content_type, start, end, total, out)
    }
    #[inline]
    fn write_body<S: ByteSink + ?Sized>(&mut self, data: &[u8], out: &mut S) -> Result<usize, ME> {
        MultipartEncoder::write_body(self, data, out)
    }
    #[inline]
    fn finish<S: ByteSink + ?Sized>(&mut self, out: &mut S) -> Result<usize, ME> {
        MultipartEncoder::finish(self, out)
    }
}
#[cfg(feature = "std")]
impl<P> MultipartEncoder<P> {
    #[doc = "Wraps `writer` and this encoder into a streaming [`MultipartWriter`]."]
    #[inline(always)]
    pub const fn into_writer<W>(self, writer: W) -> MultipartWriter<W, Self> {
        MultipartWriter::from_encoder(writer, self)
    }
}
define_io_codec_error!(#[doc = "Error returned by [`MultipartWriter`]."] MultipartWriteError, Multipart(ME) => "Multipart framing, validation, or security policy error from the encoder.");
#[cfg(feature = "std")]
const BOUNDARY_UNCHECKED: u8 = 0;
#[cfg(feature = "std")]
const BOUNDARY_VALID: u8 = 1;
#[cfg(feature = "std")]
const BOUNDARY_INVALID: u8 = 2;

#[cfg(feature = "std")]
#[doc = "Ergonomic streaming multipart writer over any [`std::io::Write`] and [`MultipartStreamEncoder`]."]
#[derive(Debug)]
pub struct MultipartWriter<W, E = MultipartEncoder> {
    io: crate::io::BufferedWriterCore<W>,
    encoder: E,
    boundary_state: u8,
}
#[cfg(feature = "std")]
#[doc = "Streaming multipart encoder capable of generating a default 60-hex-character random boundary for [`MultipartWriter::with_random_boundary`]."]
pub trait RandomBoundaryEncoder: MultipartStreamEncoder + Sized {
    #[doc = "Constructs a new encoder with a 60-character lowercase hex boundary derived from 30 caller-supplied CSPRNG bytes."]
    fn from_random_bytes_default(bytes: [u8; 30]) -> Self;
    #[doc = "Constructs a new encoder with a 60-character lowercase hex boundary derived from `RandomState` (per-thread OS-seeded 128-bit SipHash entropy)."]
    #[inline]
    fn with_random_boundary_default() -> Self {
        Self::from_random_bytes_default(random_boundary_bytes())
    }
}
#[cfg(feature = "std")]
impl<P: MultipartEncodePolicy + Default> RandomBoundaryEncoder for MultipartEncoder<P> {
    #[inline]
    fn from_random_bytes_default(bytes: [u8; 30]) -> Self {
        MultipartEncoder::from_random_bytes_with_policy(bytes, P::default())
    }
}
#[cfg(feature = "std")]
impl<W> MultipartWriter<W, MultipartEncoder> {
    #[doc = "Creates a new streaming multipart writer after validating `boundary` per RFC 2046."]
    #[inline]
    pub fn new(writer: W, boundary: &[u8]) -> Result<Self, ME> {
        Ok(Self { io: crate::io::BufferedWriterCore::new(writer), encoder: MultipartEncoder::new(boundary)?, boundary_state: BOUNDARY_VALID })
    }
}
#[cfg(feature = "std")]
impl<W, E: RandomBoundaryEncoder> MultipartWriter<W, E> {
    #[doc = "Creates a new streaming multipart writer with a 60-character lowercase hex boundary derived from `std::collections::hash_map::RandomState` (per-thread OS-seeded 128-bit SipHash entropy). For full 240-bit CSPRNG entropy, use [`Self::from_random_bytes`]."]
    #[inline]
    pub fn with_random_boundary(writer: W) -> Self {
        Self { io: crate::io::BufferedWriterCore::new(writer), encoder: E::with_random_boundary_default(), boundary_state: BOUNDARY_UNCHECKED }
    }
    #[doc = "Creates a new streaming multipart writer with a 60-character lowercase hex boundary derived from 30 caller-supplied CSPRNG bytes."]
    #[inline]
    pub fn from_random_bytes(writer: W, bytes: [u8; 30]) -> Self {
        Self { io: crate::io::BufferedWriterCore::new(writer), encoder: E::from_random_bytes_default(bytes), boundary_state: BOUNDARY_UNCHECKED }
    }
}
#[cfg(feature = "std")]
impl<W, E> MultipartWriter<W, E> {
    #[doc = "Wraps `writer` and `encoder` into a streaming multipart writer."]
    #[inline(always)]
    pub const fn from_encoder(writer: W, encoder: E) -> Self {
        Self { io: crate::io::BufferedWriterCore::new(writer), encoder, boundary_state: BOUNDARY_UNCHECKED }
    }
    #[doc = "Returns a shared reference to the underlying writer."]
    #[inline(always)]
    pub const fn get_ref(&self) -> &W {
        self.io.get_ref()
    }
    #[doc = "Returns a mutable reference to the underlying writer."]
    #[inline(always)]
    pub const fn get_mut(&mut self) -> &mut W {
        self.io.get_mut()
    }
    #[doc = "Returns a shared reference to the underlying multipart encoder."]
    #[inline(always)]
    pub const fn encoder(&self) -> &E {
        &self.encoder
    }
    #[doc = "Returns a mutable reference to the underlying multipart encoder."]
    #[inline(always)]
    pub const fn encoder_mut(&mut self) -> &mut E {
        self.boundary_state = BOUNDARY_UNCHECKED;
        &mut self.encoder
    }
    #[doc = "Consumes this writer and returns the underlying `W`."]
    #[inline]
    pub fn into_inner(self) -> W {
        self.io.into_inner()
    }
}
#[cfg(feature = "std")]
impl<W, E: MultipartStreamEncoder> MultipartWriter<W, E> {
    #[inline]
    fn validate_enc_boundary(&self) -> Result<(), ME> {
        match self.boundary_state {
            BOUNDARY_VALID => Ok(()),
            BOUNDARY_INVALID => Err(ME::InvalidBoundary),
            _ => validate_boundary(self.encoder.boundary(), MAX_BOUNDARY_LEN),
        }
    }
    #[inline]
    fn ensure_valid_boundary(&mut self) -> Result<(), ME> {
        let res = self.validate_enc_boundary();
        if self.boundary_state == BOUNDARY_UNCHECKED {
            self.boundary_state = if res.is_ok() { BOUNDARY_VALID } else { BOUNDARY_INVALID };
        }
        res
    }
    #[doc = "Returns the validated boundary bytes."]
    #[inline(always)]
    pub fn boundary(&self) -> &[u8] {
        self.encoder.boundary()
    }
    #[doc = "Returns total wire bytes written so far."]
    #[inline(always)]
    pub fn wire_written(&self) -> u64 {
        self.encoder.wire_written()
    }
    #[doc = "Returns `true` once [`Self::finish`] has emitted the closing `--boundary--\\r\\n`."]
    #[inline(always)]
    pub fn is_finished(&self) -> bool {
        self.encoder.is_finished()
    }
    #[doc = "Writes the `multipart/form-data; boundary=...` `Content-Type` header value into `out`."]
    #[inline]
    pub fn write_content_type<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, ME> {
        self.validate_enc_boundary()?;
        self.encoder.write_content_type(out)
    }
    #[doc = "Returns the formatted `multipart/form-data; boundary=...` `Content-Type` header value (empty if the encoder's boundary fails RFC 2046 validation)."]
    #[inline]
    pub fn content_type(&self) -> alloc::string::String {
        let mut out = alloc::vec::Vec::with_capacity(self.encoder.content_type_len());
        if self.write_content_type(&mut out).is_err() {
            return alloc::string::String::new();
        }
        alloc::string::String::from_utf8(out).unwrap_or_default()
    }
}
#[cfg(feature = "std")]
impl<W: std::io::Write, E: MultipartStreamEncoder> MultipartWriter<W, E> {
    #[inline]
    fn flush_part(&mut self, f: impl FnOnce(&mut E, &mut crate::io::VecFlushSink<'_, W>) -> Result<usize, ME>) -> Result<MultipartPartWriter<'_, W, E>, MultipartWriteError> {
        self.ensure_valid_boundary()?;
        self.io.run_sink::<MultipartWriteError, _, _>(|s| f(&mut self.encoder, s))?;
        Ok(MultipartPartWriter { writer: self })
    }
    #[doc = "Starts a generic multipart part and returns a borrowed [`MultipartPartWriter`] implementing [`std::io::Write`]."]
    pub fn start_part<'a>(&mut self, headers: impl IntoIterator<Item = (&'a [u8], &'a [u8])>) -> Result<MultipartPartWriter<'_, W, E>, MultipartWriteError> {
        self.flush_part(|e, s| e.start_part(headers, s))
    }
    #[doc = "Starts a `multipart/form-data` part and returns a borrowed [`MultipartPartWriter`] implementing [`std::io::Write`]."]
    pub fn start_form_part<'a>(
        &mut self, name: &[u8], filename: Option<&[u8]>, content_type: Option<&[u8]>, extra_headers: impl IntoIterator<Item = (&'a [u8], &'a [u8])>,
    ) -> Result<MultipartPartWriter<'_, W, E>, MultipartWriteError> {
        self.flush_part(|e, s| e.start_form_part(name, filename, content_type, extra_headers, s))
    }
    #[doc = "Starts a `multipart/form-data` part (backslash-escaping `\"` and `\\` in `name` and `filename`) and returns a borrowed [`MultipartPartWriter`]."]
    pub fn start_form_part_escaped<'a>(
        &mut self, name: &[u8], filename: Option<&[u8]>, content_type: Option<&[u8]>, extra_headers: impl IntoIterator<Item = (&'a [u8], &'a [u8])>,
    ) -> Result<MultipartPartWriter<'_, W, E>, MultipartWriteError> {
        self.flush_part(|e, s| e.start_form_part_escaped(name, filename, content_type, extra_headers, s))
    }
    #[doc = "Starts a `multipart/form-data` part with RFC 8187 `filename*=UTF-8''...` and returns a borrowed [`MultipartPartWriter`]."]
    pub fn start_form_part_utf8<'a>(
        &mut self, name: &[u8], filename_utf8: Option<&str>, content_type: Option<&[u8]>, extra_headers: impl IntoIterator<Item = (&'a [u8], &'a [u8])>,
    ) -> Result<MultipartPartWriter<'_, W, E>, MultipartWriteError> {
        self.flush_part(|e, s| e.start_form_part_utf8(name, filename_utf8, content_type, extra_headers, s))
    }
    #[doc = "Starts a `multipart/byteranges` part and returns a borrowed [`MultipartPartWriter`]."]
    pub fn start_byterange_part(&mut self, content_type: &[u8], start: u64, end: u64, total: u64) -> Result<MultipartPartWriter<'_, W, E>, MultipartWriteError> {
        self.flush_part(|e, s| e.start_byterange_part(content_type, start, end, total, s))
    }
    #[inline]
    fn write_body_direct(&mut self, buf: &[u8]) -> Result<usize, MultipartWriteError> {
        let mut sink = crate::io::DirectWriteSink::new(self.io.get_mut());
        let res = self.encoder.write_body(buf, &mut sink);
        if let Some(e) = sink.take_io_err() {
            return Err(MultipartWriteError::Io(e));
        }
        res.map_err(MultipartWriteError::Multipart)
    }
    #[doc = "Convenience helper writing a complete `multipart/form-data` field (`name` and `value`)."]
    pub fn write_form_field(&mut self, name: &[u8], value: &[u8]) -> Result<(), MultipartWriteError> {
        self.ensure_valid_boundary()?;
        let inline = value.len() <= 256;
        self.io.run_sink::<MultipartWriteError, ME, _>(|s| {
            self.encoder.start_form_part(name, None, None, [], s)?;
            if inline {
                self.encoder.write_body(value, s)?;
            }
            Ok(())
        })?;
        if !inline {
            self.write_body_direct(value)?;
        }
        Ok(())
    }
    #[doc = "Writes the closing `--boundary--\\r\\n` delimiter and returns the underlying writer `W`."]
    pub fn finish(mut self) -> Result<W, MultipartWriteError> {
        self.ensure_valid_boundary()?;
        self.io.run_sink::<MultipartWriteError, _, _>(|s| self.encoder.finish(s))?;
        Ok(self.io.into_inner())
    }
}
#[cfg(feature = "std")]
#[doc = "Borrowed [`std::io::Write`] handle for streaming one part's payload into a [`MultipartWriter`]."]
#[derive(Debug)]
pub struct MultipartPartWriter<'a, W, E = MultipartEncoder> {
    writer: &'a mut MultipartWriter<W, E>,
}
#[cfg(feature = "std")]
impl<W: std::io::Write, E: MultipartStreamEncoder> std::io::Write for MultipartPartWriter<'_, W, E> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        self.writer.write_body_direct(buf).map_err(|e| match e {
            MultipartWriteError::Io(io_e) => io_e,
            MultipartWriteError::Multipart(mp_e) => std::io::Error::new(std::io::ErrorKind::InvalidInput, mp_e),
        })
    }
    #[inline]
    fn flush(&mut self) -> std::io::Result<()> {
        self.writer.io.get_mut().flush()
    }
}

#[cfg(feature = "alloc")]
mod body_builder {
    use alloc::boxed::Box;
    use alloc::collections::VecDeque;
    use alloc::string::String;
    use alloc::vec::Vec;
    use core::fmt;

    use super::{MultipartEncoder, MultipartError as ME};
    use crate::body::{Body, BodyFrame};
    use crate::SizeHint;

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum MultipartKind {
        FormData,
        ByteRanges,
    }

    trait ErasedPartBody<E> {
        fn next_data(&mut self) -> Result<Option<Vec<u8>>, E>;
    }

    struct PartBodyAdapter<B>(B);

    impl<B, E> ErasedPartBody<E> for PartBodyAdapter<B>
    where
        B: Body<Error = E>,
        B::Data: Into<Vec<u8>>,
    {
        fn next_data(&mut self) -> Result<Option<Vec<u8>>, E> {
            loop {
                match self.0.next_frame()? {
                    Some(BodyFrame::Data(d)) => {
                        let v: Vec<u8> = d.into();
                        if !v.is_empty() {
                            return Ok(Some(v));
                        }
                    }
                    Some(BodyFrame::Trailers(_)) => continue,
                    None => return Ok(None),
                }
            }
        }
    }

    /// Error returned while polling a [`MultipartBody`].
    #[non_exhaustive]
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum MultipartBodyError<E = core::convert::Infallible> {
        /// Error yielded by an underlying streaming part [`Body`].
        Stream(E),
        /// Multipart policy or byte-range length violation detected while streaming.
        Multipart(ME),
    }

    impl<E: fmt::Display> fmt::Display for MultipartBodyError<E> {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            match self {
                Self::Stream(e) => fmt::Display::fmt(e, f),
                Self::Multipart(e) => fmt::Display::fmt(e, f),
            }
        }
    }

    impl<E: core::error::Error + 'static> core::error::Error for MultipartBodyError<E> {
        fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
            match self {
                Self::Stream(e) => Some(e),
                Self::Multipart(e) => Some(e),
            }
        }
    }

    impl<E> From<ME> for MultipartBodyError<E> {
        #[inline(always)]
        fn from(e: ME) -> Self {
            Self::Multipart(e)
        }
    }

    struct StreamPartState<E> {
        body: Box<dyn ErasedPartBody<E> + Send>,
        reserved: u64,
        yielded: u64,
        expected_exact: Option<u64>,
    }

    enum QueueItem<E> {
        Bytes(Vec<u8>),
        Stream(StreamPartState<E>),
    }

    fn format_content_type<P>(encoder: &MultipartEncoder<P>, kind: MultipartKind) -> String {
        let prefix = match kind {
            MultipartKind::FormData => b"multipart/form-data; boundary=".as_slice(),
            MultipartKind::ByteRanges => b"multipart/byteranges; boundary=".as_slice(),
        };
        let (b, q) = (encoder.boundary(), super::boundary_needs_quotes(encoder.boundary()));
        let mut out = Vec::with_capacity(prefix.len() + b.len() + if q { 2 } else { 0 });
        out.extend_from_slice(prefix);
        if q {
            out.push(b'"');
        }
        out.extend_from_slice(b);
        if q {
            out.push(b'"');
        }
        String::from_utf8(out).unwrap_or_default()
    }

    #[inline]
    fn add_hint(lower: &mut u64, upper: &mut Option<u64>, hint: SizeHint) {
        *lower = lower.saturating_add(hint.lower());
        *upper = match (*upper, hint.upper()) {
            (Some(a), Some(b)) => a.checked_add(b),
            _ => None,
        };
    }

    #[derive(Clone, Copy)]
    enum PartHeaderSpec<'a> {
        Form { name: &'a [u8], filename: Option<&'a [u8]>, content_type: Option<&'a [u8]> },
        FormUtf8 { name: &'a [u8], filename_utf8: Option<&'a str>, content_type: Option<&'a [u8]> },
        Raw,
    }

    /// Pull-based streaming multipart [`Body`] builder supporting both `multipart/form-data` and `multipart/byteranges`.
    ///
    /// Computes an exact [`SizeHint`] whenever all parts have known sizes (including in-memory fields/files and sized streaming parts).
    pub struct MultipartBodyBuilder<E = core::convert::Infallible, P = ()> {
        encoder: MultipartEncoder<P>,
        kind: MultipartKind,
        items: VecDeque<QueueItem<E>>,
        lower: u64,
        upper: Option<u64>,
    }

    impl<E, P> fmt::Debug for MultipartBodyBuilder<E, P> {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.debug_struct("MultipartBodyBuilder").field("boundary", &self.encoder.boundary()).field("kind", &self.kind).field("items", &self.items.len()).field("lower", &self.lower).field("upper", &self.upper).finish()
        }
    }

    #[inline]
    fn with_tail_buf<E, R>(items: &mut VecDeque<QueueItem<E>>, f: impl FnOnce(&mut Vec<u8>) -> R) -> R {
        let (mut buf, existed) = match items.pop_back() {
            Some(QueueItem::Bytes(b)) => (b, true),
            Some(other) => {
                items.push_back(other);
                (Vec::new(), false)
            }
            None => (Vec::new(), false),
        };
        let r = f(&mut buf);
        if existed || !buf.is_empty() {
            items.push_back(QueueItem::Bytes(buf));
        }
        r
    }

    impl<E, P: super::MultipartEncodePolicy + Default> MultipartBodyBuilder<E, P> {
        /// Creates a new `multipart/form-data` body builder after validating `boundary` per RFC 2046.
        #[inline]
        pub fn new(boundary: &[u8]) -> Result<Self, ME> {
            Ok(Self::with_encoder(MultipartEncoder::with_policy(boundary, super::MAX_BOUNDARY_LEN, P::default())?, MultipartKind::FormData))
        }

        /// Creates a new `multipart/form-data` body builder with a 60-character lowercase hex boundary derived from 30 caller-supplied CSPRNG bytes.
        #[inline]
        pub fn from_random_bytes(bytes: [u8; 30]) -> Self {
            Self::with_encoder(MultipartEncoder::from_random_bytes_with_policy(bytes, P::default()), MultipartKind::FormData)
        }

        /// Creates a new `multipart/form-data` body builder with a random 60-character lowercase hex boundary.
        #[cfg(feature = "std")]
        #[inline]
        pub fn with_random_boundary() -> Self {
            Self::with_encoder(MultipartEncoder::with_random_boundary_and_policy(P::default()), MultipartKind::FormData)
        }

        /// Creates a new `multipart/byteranges` body builder after validating `boundary` per RFC 2046.
        #[inline]
        pub fn byteranges(boundary: &[u8]) -> Result<Self, ME> {
            Ok(Self::with_encoder(MultipartEncoder::with_policy(boundary, super::MAX_BOUNDARY_LEN, P::default())?, MultipartKind::ByteRanges))
        }

        /// Creates a new `multipart/byteranges` body builder with a 60-character lowercase hex boundary derived from 30 caller-supplied CSPRNG bytes.
        #[inline]
        pub fn byteranges_from_random_bytes(bytes: [u8; 30]) -> Self {
            Self::with_encoder(MultipartEncoder::from_random_bytes_with_policy(bytes, P::default()), MultipartKind::ByteRanges)
        }

        /// Creates a new `multipart/byteranges` body builder with a random 60-character lowercase hex boundary.
        #[cfg(feature = "std")]
        #[inline]
        pub fn byteranges_with_random_boundary() -> Self {
            Self::with_encoder(MultipartEncoder::with_random_boundary_and_policy(P::default()), MultipartKind::ByteRanges)
        }
    }

    impl<E, P: super::MultipartPolicyConfig> MultipartBodyBuilder<E, P> {
        /// Creates a new `multipart/form-data` body builder enforcing `config`.
        #[inline]
        pub fn with_config(boundary: &[u8], config: P::Config) -> Result<Self, ME> {
            Self::with_policy(boundary, P::max_boundary_len(config), P::from_config(config, true))
        }

        /// Creates a new `multipart/form-data` body builder with a 60-character lowercase hex boundary
        /// derived from 30 caller-supplied CSPRNG bytes enforcing `config`.
        #[inline]
        pub fn from_random_bytes_with_config(bytes: [u8; 30], config: P::Config) -> Result<Self, ME> {
            if P::max_boundary_len(config) < 60 {
                return Err(ME::InvalidBoundary);
            }
            Ok(Self::from_random_bytes_with_policy(bytes, P::from_config(config, true)))
        }

        /// Creates a new `multipart/form-data` body builder with a random 60-character lowercase hex boundary
        /// enforcing `config`.
        #[cfg(feature = "std")]
        #[inline]
        pub fn with_random_boundary_and_config(config: P::Config) -> Result<Self, ME> {
            if P::max_boundary_len(config) < 60 {
                return Err(ME::InvalidBoundary);
            }
            Ok(Self::with_random_boundary_and_policy(P::from_config(config, true)))
        }

        /// Creates a new `multipart/byteranges` body builder enforcing `config`.
        #[inline]
        pub fn byteranges_with_config(boundary: &[u8], config: P::Config) -> Result<Self, ME> {
            Self::byteranges_with_policy(boundary, P::max_boundary_len(config), P::from_config(config, true))
        }

        /// Returns a copy of the active policy configuration.
        #[inline(always)]
        pub fn config(&self) -> P::Config {
            self.encoder.policy().config()
        }
    }

    impl<E, P> MultipartBodyBuilder<E, P> {
        #[inline(always)]
        const fn with_encoder(encoder: MultipartEncoder<P>, kind: MultipartKind) -> Self {
            Self { encoder, kind, items: VecDeque::new(), lower: 0, upper: Some(0) }
        }

        /// Creates a new `multipart/form-data` body builder enforcing `policy` after validating `boundary` against `max_len`.
        #[inline]
        pub fn with_policy(boundary: &[u8], max_len: usize, policy: P) -> Result<Self, ME> {
            Ok(Self::with_encoder(MultipartEncoder::with_policy(boundary, max_len, policy)?, MultipartKind::FormData))
        }

        /// Creates a new `multipart/form-data` body builder with a 60-character lowercase hex boundary derived from 30 CSPRNG bytes and `policy`.
        #[inline]
        pub const fn from_random_bytes_with_policy(bytes: [u8; 30], policy: P) -> Self {
            Self::with_encoder(MultipartEncoder::from_random_bytes_with_policy(bytes, policy), MultipartKind::FormData)
        }

        /// Creates a new `multipart/form-data` body builder with a random 60-character lowercase hex boundary enforcing `policy`.
        #[cfg(feature = "std")]
        #[inline]
        pub fn with_random_boundary_and_policy(policy: P) -> Self {
            Self::with_encoder(MultipartEncoder::with_random_boundary_and_policy(policy), MultipartKind::FormData)
        }

        /// Creates a new `multipart/byteranges` body builder enforcing `policy` after validating `boundary` against `max_len`.
        #[inline]
        pub fn byteranges_with_policy(boundary: &[u8], max_len: usize, policy: P) -> Result<Self, ME> {
            Ok(Self::with_encoder(MultipartEncoder::with_policy(boundary, max_len, policy)?, MultipartKind::ByteRanges))
        }

        /// Creates a new `multipart/byteranges` body builder with a 60-character lowercase hex boundary derived from 30 CSPRNG bytes and `policy`.
        #[inline]
        pub const fn byteranges_from_random_bytes_with_policy(bytes: [u8; 30], policy: P) -> Self {
            Self::with_encoder(MultipartEncoder::from_random_bytes_with_policy(bytes, policy), MultipartKind::ByteRanges)
        }

        /// Creates a new `multipart/byteranges` body builder with a random 60-character lowercase hex boundary enforcing `policy`.
        #[cfg(feature = "std")]
        #[inline]
        pub fn byteranges_with_random_boundary_and_policy(policy: P) -> Self {
            Self::with_encoder(MultipartEncoder::with_random_boundary_and_policy(policy), MultipartKind::ByteRanges)
        }

        /// Returns a reference to the active encoding policy.
        #[inline(always)]
        pub const fn policy(&self) -> &P {
            self.encoder.policy()
        }

        /// Returns the validated boundary bytes.
        #[inline(always)]
        pub fn boundary(&self) -> &[u8] {
            self.encoder.boundary()
        }

        /// Returns the formatted `Content-Type` header value (`multipart/form-data; boundary=...` or `multipart/byteranges; boundary=...`).
        #[inline]
        pub fn content_type(&self) -> String {
            format_content_type(&self.encoder, self.kind)
        }
    }

    impl<E, P: super::MultipartEncodePolicy> MultipartBodyBuilder<E, P> {
        #[inline(always)]
        fn require_form_data(&self) -> Result<(), ME> {
            if self.kind != MultipartKind::FormData {
                return Err(ME::InvalidField);
            }
            Ok(())
        }

        #[inline(always)]
        fn check_byterange(&self, start: u64, end: u64, total: u64) -> Result<u64, ME> {
            if self.kind != MultipartKind::ByteRanges || start > end || end >= total {
                return Err(ME::InvalidRange);
            }
            Ok(end - start + 1)
        }

        #[inline]
        fn push_in_memory(&mut self, data: Vec<u8>, write_hdr: impl FnOnce(&mut MultipartEncoder<P>, &mut Vec<u8>) -> Result<usize, ME>) -> Result<(), ME> {
            let data_len = data.len();
            let (hdr_len, push_separate) = with_tail_buf(&mut self.items, |buf| -> Result<_, ME> {
                let hdr_len = write_hdr(&mut self.encoder, buf)?;
                let body_budget = self.encoder.policy.check_body(data_len as u64)?;
                self.encoder.policy.commit_body(body_budget);
                if data_len <= 256 {
                    buf.extend_from_slice(&data);
                    Ok((hdr_len, None))
                } else {
                    Ok((hdr_len, Some(data)))
                }
            })?;
            if let Some(d) = push_separate {
                self.items.push_back(QueueItem::Bytes(d));
            }
            add_hint(&mut self.lower, &mut self.upper, SizeHint::with_exact((hdr_len + data_len) as u64));
            Ok(())
        }

        #[inline]
        fn push_stream<B>(&mut self, body: B, min_body_bytes: u64, expected_exact: Option<u64>, write_hdr: impl FnOnce(&mut MultipartEncoder<P>, &mut Vec<u8>) -> Result<usize, ME>) -> Result<(), ME>
        where
            B: Body<Error = E> + Send + 'static,
            B::Data: Into<Vec<u8>>,
        {
            let hdr_len = with_tail_buf(&mut self.items, |buf| write_hdr(&mut self.encoder, buf))?;
            let body_budget = self.encoder.policy.check_body(min_body_bytes)?;
            self.encoder.policy.commit_body(body_budget);
            add_hint(&mut self.lower, &mut self.upper, SizeHint::with_exact(hdr_len as u64));
            let body_hint = match expected_exact {
                Some(exp) => SizeHint::with_exact(exp),
                None => body.size_hint(),
            };
            add_hint(&mut self.lower, &mut self.upper, body_hint);
            self.items.push_back(QueueItem::Stream(StreamPartState { body: Box::new(PartBodyAdapter(body)), reserved: min_body_bytes, yielded: 0, expected_exact }));
            Ok(())
        }

        #[inline]
        fn write_part_header<'a, 'b>(enc: &mut MultipartEncoder<P>, spec: PartHeaderSpec<'a>, headers: impl IntoIterator<Item = (&'b [u8], &'b [u8])>, buf: &mut Vec<u8>) -> Result<usize, ME> {
            match spec {
                PartHeaderSpec::Form { name, filename, content_type } => enc.start_form_part(name, filename, content_type, headers, buf),
                PartHeaderSpec::FormUtf8 { name, filename_utf8, content_type } => enc.start_form_part_utf8(name, filename_utf8, content_type, headers, buf),
                PartHeaderSpec::Raw => enc.start_part(headers, buf),
            }
        }

        #[inline]
        fn push_part_bytes<'a, 'b>(&mut self, spec: PartHeaderSpec<'a>, headers: impl IntoIterator<Item = (&'b [u8], &'b [u8])>, data: Vec<u8>) -> Result<(), ME> {
            if !matches!(spec, PartHeaderSpec::Raw) {
                self.require_form_data()?;
            }
            self.push_in_memory(data, |enc, buf| Self::write_part_header(enc, spec, headers, buf))
        }

        #[inline]
        fn push_part_stream<'a, 'b, B>(&mut self, spec: PartHeaderSpec<'a>, headers: impl IntoIterator<Item = (&'b [u8], &'b [u8])>, body: B) -> Result<(), ME>
        where
            B: Body<Error = E> + Send + 'static,
            B::Data: Into<Vec<u8>>,
        {
            if !matches!(spec, PartHeaderSpec::Raw) {
                self.require_form_data()?;
            }
            let min_bytes = body.size_hint().lower();
            self.push_stream(body, min_bytes, None, |enc, buf| Self::write_part_header(enc, spec, headers, buf))
        }

        /// Adds an in-memory `multipart/form-data` field part (`name` and `value`).
        pub fn field(self, name: &[u8], value: impl Into<Vec<u8>>) -> Result<Self, ME> {
            self.field_with_headers(name, value, core::iter::empty())
        }

        /// Adds an in-memory `multipart/form-data` field part with additional per-part headers.
        pub fn field_with_headers<'a>(mut self, name: &[u8], value: impl Into<Vec<u8>>, extra_headers: impl IntoIterator<Item = (&'a [u8], &'a [u8])>) -> Result<Self, ME> {
            self.push_part_bytes(PartHeaderSpec::Form { name, filename: None, content_type: None }, extra_headers, value.into())?;
            Ok(self)
        }

        /// Adds an in-memory `multipart/form-data` file part with ASCII `filename` and optional `content_type`.
        pub fn file(self, name: &[u8], filename: &[u8], content_type: Option<&[u8]>, data: impl Into<Vec<u8>>) -> Result<Self, ME> {
            self.file_with_headers(name, filename, content_type, core::iter::empty(), data)
        }

        /// Adds an in-memory `multipart/form-data` file part with ASCII `filename`, optional `content_type`, and additional per-part headers.
        pub fn file_with_headers<'a>(mut self, name: &[u8], filename: &[u8], content_type: Option<&[u8]>, extra_headers: impl IntoIterator<Item = (&'a [u8], &'a [u8])>, data: impl Into<Vec<u8>>) -> Result<Self, ME> {
            self.push_part_bytes(PartHeaderSpec::Form { name, filename: Some(filename), content_type }, extra_headers, data.into())?;
            Ok(self)
        }

        /// Adds an in-memory `multipart/form-data` file part with RFC 8187 UTF-8 `filename*` and optional `content_type`.
        pub fn file_utf8(self, name: &[u8], filename_utf8: &str, content_type: Option<&[u8]>, data: impl Into<Vec<u8>>) -> Result<Self, ME> {
            self.file_utf8_with_headers(name, filename_utf8, content_type, core::iter::empty(), data)
        }

        /// Adds an in-memory `multipart/form-data` file part with RFC 8187 UTF-8 `filename*`, optional `content_type`, and additional per-part headers.
        pub fn file_utf8_with_headers<'a>(
            mut self, name: &[u8], filename_utf8: &str, content_type: Option<&[u8]>, extra_headers: impl IntoIterator<Item = (&'a [u8], &'a [u8])>, data: impl Into<Vec<u8>>,
        ) -> Result<Self, ME> {
            self.push_part_bytes(PartHeaderSpec::FormUtf8 { name, filename_utf8: Some(filename_utf8), content_type }, extra_headers, data.into())?;
            Ok(self)
        }

        /// Adds a pull-based streaming `multipart/form-data` part backed by any `Send` [`Body`].
        pub fn stream_part<B>(self, name: &[u8], filename: Option<&[u8]>, content_type: Option<&[u8]>, body: B) -> Result<Self, ME>
        where
            B: Body<Error = E> + Send + 'static,
            B::Data: Into<Vec<u8>>,
        {
            self.stream_part_with_headers(name, filename, content_type, core::iter::empty(), body)
        }

        /// Adds a pull-based streaming `multipart/form-data` part with additional per-part headers backed by any `Send` [`Body`].
        pub fn stream_part_with_headers<'a, B>(mut self, name: &[u8], filename: Option<&[u8]>, content_type: Option<&[u8]>, extra_headers: impl IntoIterator<Item = (&'a [u8], &'a [u8])>, body: B) -> Result<Self, ME>
        where
            B: Body<Error = E> + Send + 'static,
            B::Data: Into<Vec<u8>>,
        {
            self.push_part_stream(PartHeaderSpec::Form { name, filename, content_type }, extra_headers, body)?;
            Ok(self)
        }

        /// Adds a pull-based streaming `multipart/form-data` part with RFC 8187 UTF-8 `filename*` backed by any `Send` [`Body`].
        pub fn stream_part_utf8<B>(self, name: &[u8], filename_utf8: Option<&str>, content_type: Option<&[u8]>, body: B) -> Result<Self, ME>
        where
            B: Body<Error = E> + Send + 'static,
            B::Data: Into<Vec<u8>>,
        {
            self.stream_part_utf8_with_headers(name, filename_utf8, content_type, core::iter::empty(), body)
        }

        /// Adds a pull-based streaming `multipart/form-data` part with RFC 8187 UTF-8 `filename*` and additional per-part headers backed by any `Send` [`Body`].
        pub fn stream_part_utf8_with_headers<'a, B>(
            mut self, name: &[u8], filename_utf8: Option<&str>, content_type: Option<&[u8]>, extra_headers: impl IntoIterator<Item = (&'a [u8], &'a [u8])>, body: B,
        ) -> Result<Self, ME>
        where
            B: Body<Error = E> + Send + 'static,
            B::Data: Into<Vec<u8>>,
        {
            self.push_part_stream(PartHeaderSpec::FormUtf8 { name, filename_utf8, content_type }, extra_headers, body)?;
            Ok(self)
        }

        /// Adds a generic in-memory multipart part with caller-specified `headers` and payload `data`.
        pub fn part_with_headers<'a>(mut self, headers: impl IntoIterator<Item = (&'a [u8], &'a [u8])>, data: impl Into<Vec<u8>>) -> Result<Self, ME> {
            self.push_part_bytes(PartHeaderSpec::Raw, headers, data.into())?;
            Ok(self)
        }

        /// Adds a generic pull-based streaming multipart part with caller-specified `headers` backed by any `Send` [`Body`].
        pub fn stream_with_headers<'a, B>(mut self, headers: impl IntoIterator<Item = (&'a [u8], &'a [u8])>, body: B) -> Result<Self, ME>
        where
            B: Body<Error = E> + Send + 'static,
            B::Data: Into<Vec<u8>>,
        {
            self.push_part_stream(PartHeaderSpec::Raw, headers, body)?;
            Ok(self)
        }

        /// Adds an in-memory `multipart/byteranges` part with `Content-Type` and `Content-Range: bytes start-end/total`.
        pub fn byterange_bytes(mut self, content_type: &[u8], start: u64, end: u64, total: u64, data: impl Into<Vec<u8>>) -> Result<Self, ME> {
            let expected = self.check_byterange(start, end, total)?;
            let data = data.into();
            if (data.len() as u64) != expected {
                return Err(ME::InvalidRange);
            }
            self.push_in_memory(data, |enc, buf| enc.start_byterange_part(content_type, start, end, total, buf))?;
            Ok(self)
        }

        /// Adds a pull-based streaming `multipart/byteranges` part backed by any `Send` [`Body`].
        pub fn byterange_stream<B>(mut self, content_type: &[u8], start: u64, end: u64, total: u64, body: B) -> Result<Self, ME>
        where
            B: Body<Error = E> + Send + 'static,
            B::Data: Into<Vec<u8>>,
        {
            let expected = self.check_byterange(start, end, total)?;
            let hint = body.size_hint();
            if hint.lower() > expected || hint.upper().is_some_and(|u| u < expected) {
                return Err(ME::InvalidRange);
            }
            self.push_stream(body, expected, Some(expected), |enc, buf| enc.start_byterange_part(content_type, start, end, total, buf))?;
            Ok(self)
        }

        /// Finalizes the builder into a pull-based streaming [`MultipartBody`] implementing [`Body`].
        pub fn build(mut self) -> Result<MultipartBody<E, P>, ME> {
            let close_len = with_tail_buf(&mut self.items, |buf| self.encoder.finish(buf))?;
            add_hint(&mut self.lower, &mut self.upper, SizeHint::with_exact(close_len as u64));
            Ok(MultipartBody { encoder: self.encoder, kind: self.kind, items: self.items, remaining_lower: self.lower, remaining_upper: self.upper, done: false, latched_err: None })
        }
    }

    /// Pull-based streaming multipart [`Body`] produced by [`MultipartBodyBuilder::build`].
    pub struct MultipartBody<E = core::convert::Infallible, P = ()> {
        encoder: MultipartEncoder<P>,
        kind: MultipartKind,
        items: VecDeque<QueueItem<E>>,
        remaining_lower: u64,
        remaining_upper: Option<u64>,
        done: bool,
        latched_err: Option<ME>,
    }

    impl<E, P> fmt::Debug for MultipartBody<E, P> {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.debug_struct("MultipartBody")
                .field("boundary", &self.encoder.boundary())
                .field("kind", &self.kind)
                .field("queued_items", &self.items.len())
                .field("done", &self.done)
                .field("latched_err", &self.latched_err)
                .finish()
        }
    }

    impl<E, P> MultipartBody<E, P> {
        /// Returns the validated boundary bytes.
        #[inline(always)]
        pub fn boundary(&self) -> &[u8] {
            self.encoder.boundary()
        }

        /// Returns the formatted `Content-Type` header value (`multipart/form-data; boundary=...` or `multipart/byteranges; boundary=...`).
        #[inline]
        pub fn content_type(&self) -> String {
            format_content_type(&self.encoder, self.kind)
        }

        #[inline(always)]
        fn consume_hint(&mut self, n: usize) {
            let n = n as u64;
            self.remaining_lower = self.remaining_lower.saturating_sub(n);
            if let Some(u) = self.remaining_upper {
                self.remaining_upper = Some(u.saturating_sub(n));
            }
        }
        #[cold]
        #[inline(never)]
        fn fail(&mut self, err: MultipartBodyError<E>) -> MultipartBodyError<E> {
            self.done = true;
            self.items.clear();
            self.latched_err = Some(match &err {
                MultipartBodyError::Multipart(me) => *me,
                MultipartBodyError::Stream(_) => ME::PrematureEof,
            });
            err
        }
    }

    impl<E, P: super::MultipartEncodePolicy> Body for MultipartBody<E, P> {
        type Data = Vec<u8>;
        type Trailers = ();
        type Error = MultipartBodyError<E>;

        fn next_frame(&mut self) -> Result<Option<BodyFrame<Self::Data, Self::Trailers>>, Self::Error> {
            if let Some(me) = self.latched_err {
                return Err(MultipartBodyError::Multipart(me));
            }
            if self.done {
                return Ok(None);
            }
            loop {
                match self.items.front_mut() {
                    Some(QueueItem::Bytes(_)) => {
                        if let Some(QueueItem::Bytes(v)) = self.items.pop_front()
                            && !v.is_empty()
                        {
                            self.consume_hint(v.len());
                            if self.items.is_empty() {
                                self.done = true;
                            }
                            return Ok(Some(BodyFrame::Data(v)));
                        }
                    }
                    Some(QueueItem::Stream(stream)) => match stream.body.next_data() {
                        Ok(Some(chunk)) => {
                            let len = chunk.len() as u64;
                            let Some(next_yielded) = stream.yielded.checked_add(len) else {
                                return Err(self.fail(MultipartBodyError::Multipart(ME::PartBodyTooLarge)));
                            };
                            if stream.expected_exact.is_some_and(|exp| next_yielded > exp) {
                                return Err(self.fail(MultipartBodyError::Multipart(ME::InvalidRange)));
                            }
                            if let Err(e) = self.encoder.policy.check_and_commit_stream_chunk(stream.yielded, stream.reserved, len) {
                                return Err(self.fail(MultipartBodyError::Multipart(e)));
                            }
                            stream.yielded = next_yielded;
                            self.consume_hint(chunk.len());
                            return Ok(Some(BodyFrame::Data(chunk)));
                        }
                        Ok(None) => {
                            if stream.expected_exact.is_some_and(|exp| stream.yielded != exp) {
                                return Err(self.fail(MultipartBodyError::Multipart(ME::InvalidRange)));
                            }
                            self.items.pop_front();
                        }
                        Err(e) => return Err(self.fail(MultipartBodyError::Stream(e))),
                    },
                    None => {
                        self.done = true;
                        return Ok(None);
                    }
                }
            }
        }

        #[inline(always)]
        fn is_end_stream(&self) -> bool {
            self.done && self.latched_err.is_none()
        }

        #[inline(always)]
        fn size_hint(&self) -> SizeHint {
            if self.done {
                SizeHint::with_exact(0)
            } else {
                SizeHint::new(self.remaining_lower, self.remaining_upper)
            }
        }
    }
}

#[cfg(feature = "alloc")]
pub use body_builder::{MultipartBody, MultipartBodyBuilder, MultipartBodyError};
