use super::{
    bit_rev_u16, build_canonical_codes, build_huff_lengths, build_huff_lengths_and_codes_with_scratch, build_huff_lengths_from_active, drain_vec_out, ensure_boxed, Aligned64, CodecError as CE, CodecProgress,
    CompressionLevel, HashChain, LsbBitWriter, RingWindow, StreamCodec, DEFAULT_MAX_BROTLI_WINDOW_BYTES,
};
use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
use marbhttp_header_secure::bail_if;
/// Default maximum byte length accepted when constructing a [`BrotliSharedDictionary`] (16 MiB).
pub const DEFAULT_MAX_BROTLI_DICT_BYTES: usize = 16 * 1024 * 1024;
#[derive(Clone, Debug)]
struct BrotliSharedDictInner {
    bytes: Vec<u8>,
    sha256: [u8; 32],
    prefix_start: usize,
    hc: BrHashChain,
}
impl BrotliSharedDictInner {
    #[inline(always)]
    fn prefix(&self) -> &[u8] {
        &self.bytes[self.prefix_start..]
    }
}
/// Reusable, pre-indexed raw shared dictionary for [`BrotliDecoder`], [`BrotliEncoder`], and
/// RFC 9842 `dcb` (Dictionary-Compressed Brotli) streams.
///
/// Cloning is O(1) (`Arc`-backed) so one dictionary can be shared across concurrent encoders and
/// decoders without copying dictionary bytes or re-indexing the match hash table.
///
/// ```
/// # fn main() -> Result<(), marbhttp_body::CodecError> {
/// use marbhttp_body::{BrotliDecoder, BrotliEncoder, BrotliSharedDictionary, StreamCodec};
/// let dict = BrotliSharedDictionary::new(b"shared HTTP API response prefix: {\"status\":\"ok\"}")?;
/// let payload = b"shared HTTP API response prefix: {\"status\":\"ok\",\"id\":42}";
/// let (mut enc, mut dec) = (BrotliEncoder::new().with_dictionary(dict.clone()), BrotliDecoder::new().with_dictionary(dict));
/// let (mut wire, mut plain) = ([0u8; 256], [0u8; 256]);
/// let ep = enc.process(payload, &mut wire, true)?;
/// let dp = dec.process(&wire[..ep.produced], &mut plain, true)?;
/// assert_eq!(&plain[..dp.produced], payload);
/// # Ok(())
/// # }
/// ```
#[derive(Clone, Debug)]
pub struct BrotliSharedDictionary {
    inner: Arc<BrotliSharedDictInner>,
}
impl BrotliSharedDictionary {
    /// Creates a reusable Brotli shared dictionary enforcing [`DEFAULT_MAX_BROTLI_DICT_BYTES`].
    #[inline]
    pub fn new(bytes: &[u8]) -> Result<Self, CE> {
        Self::with_max_size(bytes, DEFAULT_MAX_BROTLI_DICT_BYTES)
    }
    /// Creates a reusable Brotli shared dictionary enforcing an explicit `max_dict_bytes` cap.
    pub fn with_max_size(bytes: &[u8], max_dict_bytes: usize) -> Result<Self, CE> {
        bail_if!(bytes.len() > max_dict_bytes, CE::DecompressedTooLarge);
        let sha256 = crate::digest::Sha256::digest(bytes);
        let prefix_start = bytes.len().saturating_sub(BR_ENC_WIN_SIZE);
        let owned = bytes.to_vec();
        let prefix = &owned[prefix_start..];
        let mut hc = BrHashChain::new();
        if prefix.len() >= 4 {
            hc.ensure_tables(true);
            for pos in 0..=prefix.len() - 4 {
                let _ = hc.insert(prefix, pos, 1, true);
            }
        }
        Ok(Self { inner: Arc::new(BrotliSharedDictInner { bytes: owned, sha256, prefix_start, hc }) })
    }
    /// Returns the raw dictionary bytes.
    #[inline(always)]
    pub fn as_bytes(&self) -> &[u8] {
        &self.inner.bytes
    }
    /// Returns the precomputed RFC 9842 SHA-256 digest of the dictionary bytes.
    #[inline(always)]
    pub fn sha256(&self) -> [u8; 32] {
        self.inner.sha256
    }
}
/// RFC 7932 Appendix A static dictionary (122,784 bytes) stored in pure `.rodata`.
const DICT_DATA: &[u8; 122_784] = include_bytes!("brotli_dict.bin");
const DICT_MIN_LEN: usize = 4;
const DICT_MAX_LEN: usize = 24;
const DICT_SIZE_BITS: [u8; 25] = [0, 0, 0, 0, 10, 10, 11, 11, 10, 10, 10, 10, 10, 9, 9, 8, 7, 7, 8, 7, 7, 6, 6, 5, 5];
static DICT_OFFSETS: Aligned64<[u32; 25]> = Aligned64([0, 0, 0, 0, 0, 4096, 9216, 21504, 35840, 44032, 53248, 63488, 74752, 87040, 93696, 100864, 104704, 106752, 108928, 113536, 115968, 118528, 119872, 121280, 122016]);
/// Packed RFC 7932 Appendix B transform descriptor indexing into [`TRANSFORM_BYTES`] (4 bytes, zero pointers).
/// Bit layout: `prefix_off (9) | (prefix_len (4) << 9) | (suffix_len (4) << 13) | (op (5) << 17)`.
#[derive(Clone, Copy)]
struct TransformDesc(u32);
impl TransformDesc {
    const fn pack(prefix_off: usize, prefix_len: usize, op: u8, suffix_len: usize) -> Self {
        Self((prefix_off as u32) | ((prefix_len as u32) << 9) | ((suffix_len as u32) << 13) | ((op as u32) << 17))
    }
    #[inline(always)]
    fn prefix(self) -> &'static [u8] {
        let off = (self.0 & 0x1FF) as usize;
        let len = ((self.0 >> 9) & 0xF) as usize;
        &TRANSFORM_BYTES.0[off..off + len]
    }
    #[inline(always)]
    fn suffix(self) -> &'static [u8] {
        let off = ((self.0 & 0x1FF) + ((self.0 >> 9) & 0xF)) as usize;
        let len = ((self.0 >> 13) & 0xF) as usize;
        &TRANSFORM_BYTES.0[off..off + len]
    }
    #[inline(always)]
    const fn op(self) -> u8 {
        ((self.0 >> 17) & 0x1F) as u8
    }
}
const TRANSFORM_SPEC: [(&[u8], u8, &[u8]); 121] = [
    (b"", 0, b""),
    (b"", 0, b" "),
    (b" ", 0, b" "),
    (b"", 12, b""),
    (b"", 10, b" "),
    (b"", 0, b" the "),
    (b" ", 0, b""),
    (b"s ", 0, b" "),
    (b"", 0, b" of "),
    (b"", 10, b""),
    (b"", 0, b" and "),
    (b"", 13, b""),
    (b"", 1, b""),
    (b", ", 0, b" "),
    (b"", 0, b", "),
    (b" ", 10, b" "),
    (b"", 0, b" in "),
    (b"", 0, b" to "),
    (b"e ", 0, b" "),
    (b"", 0, b"\""),
    (b"", 0, b"."),
    (b"", 0, b"\">"),
    (b"", 0, b"\n"),
    (b"", 3, b""),
    (b"", 0, b"]"),
    (b"", 0, b" for "),
    (b"", 14, b""),
    (b"", 2, b""),
    (b"", 0, b" a "),
    (b"", 0, b" that "),
    (b" ", 10, b""),
    (b"", 0, b". "),
    (b".", 0, b""),
    (b" ", 0, b", "),
    (b"", 15, b""),
    (b"", 0, b" with "),
    (b"", 0, b"'"),
    (b"", 0, b" from "),
    (b"", 0, b" by "),
    (b"", 16, b""),
    (b"", 17, b""),
    (b" the ", 0, b""),
    (b"", 4, b""),
    (b"", 0, b". The "),
    (b"", 11, b""),
    (b"", 0, b" on "),
    (b"", 0, b" as "),
    (b"", 0, b" is "),
    (b"", 7, b""),
    (b"", 1, b"ing "),
    (b"", 0, b"\n\t"),
    (b"", 0, b":"),
    (b" ", 0, b". "),
    (b"", 0, b"ed "),
    (b"", 20, b""),
    (b"", 18, b""),
    (b"", 6, b""),
    (b"", 0, b"("),
    (b"", 10, b", "),
    (b"", 8, b""),
    (b"", 0, b" at "),
    (b"", 0, b"ly "),
    (b" the ", 0, b" of "),
    (b"", 5, b""),
    (b"", 9, b""),
    (b" ", 10, b", "),
    (b"", 10, b"\""),
    (b".", 0, b"("),
    (b"", 11, b" "),
    (b"", 10, b"\">"),
    (b"", 0, b"=\""),
    (b" ", 0, b"."),
    (b".com/", 0, b""),
    (b" the ", 0, b" of the "),
    (b"", 10, b"'"),
    (b"", 0, b". This "),
    (b"", 0, b","),
    (b".", 0, b" "),
    (b"", 10, b"("),
    (b"", 10, b"."),
    (b"", 0, b" not "),
    (b" ", 0, b"=\""),
    (b"", 0, b"er "),
    (b" ", 11, b" "),
    (b"", 0, b"al "),
    (b" ", 11, b""),
    (b"", 0, b"='"),
    (b"", 11, b"\""),
    (b"", 10, b". "),
    (b" ", 0, b"("),
    (b"", 0, b"ful "),
    (b" ", 10, b". "),
    (b"", 0, b"ive "),
    (b"", 0, b"less "),
    (b"", 11, b"'"),
    (b"", 0, b"est "),
    (b" ", 10, b"."),
    (b"", 11, b"\">"),
    (b" ", 0, b"='"),
    (b"", 10, b","),
    (b"", 0, b"ize "),
    (b"", 11, b"."),
    (b"\xc2\xa0", 0, b""),
    (b" ", 0, b","),
    (b"", 10, b"=\""),
    (b"", 11, b"=\""),
    (b"", 0, b"ous "),
    (b"", 11, b", "),
    (b"", 10, b"='"),
    (b" ", 10, b","),
    (b" ", 11, b"=\""),
    (b" ", 11, b", "),
    (b"", 11, b","),
    (b"", 11, b"("),
    (b"", 11, b". "),
    (b" ", 11, b"."),
    (b"", 11, b"='"),
    (b" ", 11, b". "),
    (b" ", 10, b"=\""),
    (b" ", 11, b"='"),
    (b" ", 10, b"='"),
];
const TRANSFORM_BYTES_LEN: usize = {
    let mut total = 0usize;
    let mut i = 0usize;
    while i < TRANSFORM_SPEC.len() {
        total += TRANSFORM_SPEC[i].0.len() + TRANSFORM_SPEC[i].2.len();
        i += 1;
    }
    total
};
/// RFC 7932 Appendix B flat prefix/suffix byte pool in pure `.rodata` (zero PIE relocations).
static TRANSFORM_BYTES: Aligned64<[u8; TRANSFORM_BYTES_LEN]> = {
    let mut buf = [0u8; TRANSFORM_BYTES_LEN];
    let mut off = 0usize;
    let mut i = 0usize;
    while i < TRANSFORM_SPEC.len() {
        let pre = TRANSFORM_SPEC[i].0;
        let mut j = 0usize;
        while j < pre.len() {
            buf[off] = pre[j];
            off += 1;
            j += 1;
        }
        let suf = TRANSFORM_SPEC[i].2;
        let mut k = 0usize;
        while k < suf.len() {
            buf[off] = suf[k];
            off += 1;
            k += 1;
        }
        i += 1;
    }
    Aligned64(buf)
};
/// RFC 7932 Appendix B static dictionary transforms (121 entries) in pure `.rodata` (zero PIE relocations).
static TRANSFORMS: Aligned64<[TransformDesc; 121]> = {
    let mut out = [TransformDesc(0); 121];
    let mut off = 0usize;
    let mut i = 0usize;
    while i < TRANSFORM_SPEC.len() {
        let (pre, op, suf) = TRANSFORM_SPEC[i];
        out[i] = TransformDesc::pack(off, pre.len(), op, suf.len());
        off += pre.len() + suf.len();
        i += 1;
    }
    Aligned64(out)
};
/// RFC 7932 §7.1 context lookup tables: LUT0 (UTF8 p1), LUT1 (UTF8 p2), LUT2 (Signed).
static CTX_LUT0: Aligned64<[u8; 256]> = Aligned64([
    0, 0, 0, 0, 0, 0, 0, 0, 0, 4, 4, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 8, 12, 16, 12, 12, 20, 12, 16, 24, 28, 12, 12, 32, 12, 36, 12, 44, 44, 44, 44, 44, 44, 44, 44, 44, 44, 32, 32, 24, 40,
    28, 12, 12, 48, 52, 52, 52, 48, 52, 52, 52, 48, 52, 52, 52, 52, 52, 48, 52, 52, 52, 52, 52, 48, 52, 52, 52, 52, 52, 24, 12, 28, 12, 12, 12, 56, 60, 60, 60, 56, 60, 60, 60, 56, 60, 60, 60, 60, 60, 56, 60, 60, 60, 60,
    60, 56, 60, 60, 60, 60, 60, 24, 12, 28, 12, 0, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1,
    0, 1, 0, 1, 0, 1, 0, 1, 2, 3, 2, 3, 2, 3, 2, 3, 2, 3, 2, 3, 2, 3, 2, 3, 2, 3, 2, 3, 2, 3, 2, 3, 2, 3, 2, 3, 2, 3, 2, 3, 2, 3, 2, 3, 2, 3, 2, 3, 2, 3, 2, 3, 2, 3, 2, 3, 2, 3, 2, 3, 2, 3, 2, 3, 2, 3, 2, 3, 2, 3, 2, 3,
]);
static CTX_LUT1: Aligned64<[u8; 256]> = Aligned64([
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1, 2, 2, 2, 2, 2, 2, 2,
    2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 1, 1, 1, 1, 1, 1, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2,
]);
static CTX_LUT2: Aligned64<[u8; 256]> = Aligned64([
    0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 3, 3, 3, 3, 3, 3, 3, 3,
    3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4,
    4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5,
    5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 7,
]);
static INSERT_BASE: super::Aligned64<[u16; 24]> = super::Aligned64([0, 1, 2, 3, 4, 5, 6, 8, 10, 14, 18, 26, 34, 50, 66, 98, 130, 194, 322, 578, 1090, 2114, 6210, 22594]);
static INSERT_EXTRA: super::Aligned64<[u8; 24]> = super::Aligned64([0, 0, 0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 7, 8, 9, 10, 12, 14, 24]);
static COPY_BASE: super::Aligned64<[u16; 24]> = super::Aligned64([2, 3, 4, 5, 6, 7, 8, 9, 10, 12, 14, 18, 22, 30, 38, 54, 70, 102, 134, 198, 326, 582, 1094, 2118]);
static COPY_EXTRA: super::Aligned64<[u8; 24]> = super::Aligned64([0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 7, 8, 9, 10, 24]);
static INSERT_RANGE_LUT: [u8; 11] = [0, 0, 0, 0, 8, 8, 0, 16, 8, 16, 16];
static COPY_RANGE_LUT: [u8; 11] = [0, 8, 0, 8, 0, 8, 16, 0, 16, 8, 16];
static BLEN_BASE: super::Aligned64<[u16; 26]> = super::Aligned64([1, 5, 9, 13, 17, 25, 33, 41, 49, 65, 81, 97, 113, 145, 177, 209, 241, 305, 369, 497, 753, 1265, 2289, 4337, 8433, 16625]);
static BLEN_EXTRA: super::Aligned64<[u8; 26]> = super::Aligned64([2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 6, 6, 7, 8, 9, 10, 11, 12, 13, 24]);
static CL_CODE_ORDER: [u8; 18] = [1, 2, 3, 4, 0, 5, 17, 6, 16, 7, 8, 9, 10, 11, 12, 13, 14, 15];
/// Fixed 4-bit LUT for RFC 7932 §3.5 code-length prefix code: `(symbol_len, bits_consumed)`.
static CL_FIXED_LUT: super::Aligned64<[(u8, u8); 16]> = super::Aligned64([
    (0, 2), // 0000
    (4, 2), // 0001
    (3, 2), // 0010
    (2, 3), // 0011
    (0, 2), // 0100
    (4, 2), // 0101
    (3, 2), // 0110
    (1, 4), // 0111
    (0, 2), // 1000
    (4, 2), // 1001
    (3, 2), // 1010
    (2, 3), // 1011
    (0, 2), // 1100
    (4, 2), // 1101
    (3, 2), // 1110
    (5, 4), // 1111
]);
static DIST_SHORT_RING_IDX: super::Aligned64<[u8; 16]> = super::Aligned64([0, 1, 2, 3, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 1, 1]);
static DIST_SHORT_DELTA: super::Aligned64<[i8; 16]> = super::Aligned64([0, 0, 0, 0, -1, 1, -2, 2, -3, 3, -1, 1, -2, 2, -3, 3]);
const MAX_HEADER_BUF: usize = 256 * 1024;
const BR_FAST_BITS: usize = 9;
const BR_FAST_SIZE: usize = 1 << BR_FAST_BITS;
const BR_FAST_MASK: usize = BR_FAST_SIZE - 1;
const BR_SUB_FLAG: u16 = 0x8000;
#[inline(always)]
fn lit_context(mode: u8, p1: u8, p2: u8) -> usize {
    match mode {
        0 => usize::from(p1 & 0x3F),
        1 => usize::from(p1 >> 2),
        2 => usize::from(CTX_LUT0.0[usize::from(p1)] | CTX_LUT1.0[usize::from(p2)]),
        _ => usize::from((CTX_LUT2.0[usize::from(p1)] << 3) | CTX_LUT2.0[usize::from(p2)]),
    }
}
#[inline]
fn ferment_at(buf: &mut [u8], pos: usize) -> usize {
    if pos >= buf.len() {
        return 0;
    }
    let c = buf[pos];
    if c < 192 {
        if c.is_ascii_lowercase() {
            buf[pos] = c ^ 32;
        }
        1
    } else if c < 224 {
        if pos + 1 < buf.len() {
            buf[pos + 1] ^= 32;
        }
        2
    } else {
        if pos + 2 < buf.len() {
            buf[pos + 2] ^= 5;
        }
        3
    }
}
#[cold]
fn apply_dict_transform(word: &[u8], transform_id: usize, out: &mut [u8; 64]) -> Result<usize, CE> {
    let desc = *TRANSFORMS.0.get(transform_id).ok_or(CE::InvalidData)?;
    let (prefix, suffix, op) = (desc.prefix(), desc.suffix(), desc.op());
    let mut len = 0usize;
    out[..prefix.len()].copy_from_slice(prefix);
    len += prefix.len();
    let wlen = word.len();
    let (body_start, body_end) = if (1..=9).contains(&op) {
        (0usize, wlen.saturating_sub(usize::from(op)))
    } else if (12..=20).contains(&op) {
        let skip = usize::from(op - 11);
        (skip.min(wlen), wlen)
    } else {
        (0usize, wlen)
    };
    let body = &word[body_start..body_end];
    let body_off = len;
    out[len..len + body.len()].copy_from_slice(body);
    len += body.len();
    if op == 10 {
        ferment_at(&mut out[body_off..len], 0);
    } else if op == 11 {
        let mut p = 0usize;
        while p < len - body_off {
            let step = ferment_at(&mut out[body_off..len], p);
            if step == 0 {
                break;
            }
            p += step;
        }
    }
    out[len..len + suffix.len()].copy_from_slice(suffix);
    len += suffix.len();
    Ok(len)
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BrReadErr {
    NeedMore,
    Codec(CE),
}
impl From<CE> for BrReadErr {
    #[inline(always)]
    fn from(e: CE) -> Self {
        Self::Codec(e)
    }
}
#[derive(Clone, Debug)]
struct BitBuf {
    buf: Vec<u8>,
    byte_pos: usize,
    bits: u64,
    nbits: u8,
}
impl BitBuf {
    const fn new() -> Self {
        Self { buf: Vec::new(), byte_pos: 0, bits: 0, nbits: 0 }
    }
    fn reset(&mut self) {
        self.buf.clear();
        (self.byte_pos, self.bits, self.nbits) = (0, 0, 0);
    }
}
/// Zero-copy borrowed LSB bit reader over either the caller's `input` slice or the persistent spill buffer.
struct BitReader<'a> {
    src: &'a [u8],
    byte_pos: usize,
    bits: u64,
    nbits: u8,
}
impl<'a> BitReader<'a> {
    #[inline(always)]
    const fn new(src: &'a [u8], byte_pos: usize, bits: u64, nbits: u8) -> Self {
        Self { src, byte_pos, bits, nbits }
    }
    #[inline(always)]
    const fn save(&self) -> (usize, u64, u8) {
        (self.byte_pos, self.bits, self.nbits)
    }
    #[inline(always)]
    fn restore(&mut self, saved: (usize, u64, u8)) {
        (self.byte_pos, self.bits, self.nbits) = saved;
    }
    #[inline(always)]
    fn bytes_unread(&self) -> usize {
        self.src.len().saturating_sub(self.byte_pos) + usize::from(self.nbits >> 3)
    }
    #[inline(always)]
    fn rewind_unused_bytes(&mut self) {
        let whole = usize::from(self.nbits >> 3);
        if whole > 0 {
            self.byte_pos -= whole;
            self.nbits &= 7;
            self.bits &= (1u64 << self.nbits) - 1;
        }
    }
    #[inline(always)]
    fn refill(&mut self) {
        if self.nbits <= 56 {
            if let Some(chunk) = self.src.get(self.byte_pos..).and_then(|s| s.first_chunk::<8>()) {
                let word = u64::from_le_bytes(*chunk);
                let take = (64 - self.nbits) >> 3;
                let new_nbits = self.nbits + (take << 3);
                self.bits = (self.bits | (word << self.nbits)) & (!0u64 >> (64 - new_nbits));
                self.nbits = new_nbits;
                self.byte_pos += usize::from(take);
            } else {
                while self.nbits <= 56 && self.byte_pos < self.src.len() {
                    self.bits |= u64::from(self.src[self.byte_pos]) << self.nbits;
                    self.nbits += 8;
                    self.byte_pos += 1;
                }
            }
        }
    }
    #[inline(always)]
    fn read_bits(&mut self, nbits: u8) -> Result<u32, BrReadErr> {
        if nbits == 0 {
            return Ok(0);
        }
        if self.nbits < nbits {
            self.refill();
            if self.nbits < nbits {
                return Err(BrReadErr::NeedMore);
            }
        }
        let mask = if nbits >= 32 { u64::from(u32::MAX) } else { (1u64 << nbits) - 1 };
        let val = (self.bits & mask) as u32;
        self.bits >>= nbits;
        self.nbits -= nbits;
        Ok(val)
    }
    fn align_to_byte_zero(&mut self) -> Result<(), BrReadErr> {
        let rem = self.nbits & 7;
        if rem != 0 {
            let pad = self.read_bits(rem)?;
            if pad != 0 {
                return Err(BrReadErr::Codec(CE::InvalidData));
            }
        }
        self.rewind_unused_bytes();
        Ok(())
    }
}
/// Two-level compact 16-bit canonical LSB-first Huffman table for RFC 7932 prefix codes (up to 15-bit codes, up to 704 symbols).
///
/// Entry encoding (`u16`):
/// - Leaf (`bit 15 == 0`): `(len << 11) | sym` (`len` in `1..=15` in bits `14..11`, `sym` in `0..=2047` in bits `10..0`).
/// - Subtable pointer (`bit 15 == 1`): `0x8000 | ((sb - 1) << 12) | (sub_off >> 1)` (`sb` in `1..=6`, even `sub_off <= 8190`).
#[derive(Clone, Debug)]
struct PrefixTree {
    fast: Vec<u16>,
    sub: Vec<u16>,
    fast_mask: usize,
    single_sym: Option<u16>,
}
impl PrefixTree {
    const fn empty() -> Self {
        Self { fast: Vec::new(), sub: Vec::new(), fast_mask: 0, single_sym: None }
    }
    #[inline]
    fn set_single(&mut self, sym: u16) {
        self.fast_mask = 0;
        self.single_sym = Some(sym);
    }
    fn build_simple_into(&mut self, syms: &[u16; 4], n: usize, tree_select: u32) {
        self.single_sym = None;
        self.sub.clear();
        match n {
            2 => {
                let (s0, s1) = if syms[0] < syms[1] { (syms[0], syms[1]) } else { (syms[1], syms[0]) };
                if self.fast.len() < 2 {
                    self.fast.resize(2, 0);
                }
                self.fast[0] = (1u16 << 11) | s0;
                self.fast[1] = (1u16 << 11) | s1;
                self.fast_mask = 1;
            }
            3 => {
                let (a, b) = if syms[1] < syms[2] { (syms[1], syms[2]) } else { (syms[2], syms[1]) };
                let e0 = (1u16 << 11) | syms[0];
                if self.fast.len() < 4 {
                    self.fast.resize(4, 0);
                }
                self.fast[..4].copy_from_slice(&[e0, (2u16 << 11) | a, e0, (2u16 << 11) | b]);
                self.fast_mask = 3;
            }
            _ if tree_select == 0 => {
                let mut s = *syms;
                s.sort_unstable();
                if self.fast.len() < 4 {
                    self.fast.resize(4, 0);
                }
                self.fast[..4].copy_from_slice(&[(2u16 << 11) | s[0], (2u16 << 11) | s[2], (2u16 << 11) | s[1], (2u16 << 11) | s[3]]);
                self.fast_mask = 3;
            }
            _ => {
                let (a, b) = if syms[2] < syms[3] { (syms[2], syms[3]) } else { (syms[3], syms[2]) };
                let e0 = (1u16 << 11) | syms[0];
                let e1 = (2u16 << 11) | syms[1];
                if self.fast.len() < 8 {
                    self.fast.resize(8, 0);
                }
                self.fast[..8].copy_from_slice(&[e0, e1, e0, (3u16 << 11) | a, e0, e1, e0, (3u16 << 11) | b]);
                self.fast_mask = 7;
            }
        }
    }
    #[inline(always)]
    fn fill_fast(fast: &mut [u16], entry: u16, l: usize, rev: u16) {
        let (step, mut p, len) = (1usize << l, usize::from(rev), fast.len());
        let step4 = step << 2;
        while p + step4 <= len {
            (fast[p], fast[p + step], fast[p + step * 2], fast[p + step * 3]) = (entry, entry, entry, entry);
            p += step4;
        }
        while p < len {
            fast[p] = entry;
            p += step;
        }
    }
    fn build_from_lengths_into(&mut self, lengths: &[u8]) -> Result<(), CE> {
        let mut nz_packed = [0u16; 128];
        let (max_bits, non_zero, last_sym, mut next_code, _) = super::prepare_canonical_huff(lengths, &mut nz_packed, true, false)?;
        if non_zero == 0 {
            return Err(CE::InvalidData);
        }
        if non_zero == 1 {
            self.set_single(last_sym);
            return Ok(());
        }
        let fast_bits = usize::from(max_bits).min(BR_FAST_BITS);
        let fast_size = 1usize << fast_bits;
        if self.fast.len() < fast_size {
            self.fast.resize(fast_size, 0);
        }
        self.fast_mask = fast_size - 1;
        self.sub.clear();
        self.single_sym = None;
        if usize::from(max_bits) <= BR_FAST_BITS {
            // Complete prefix code (`left == 0`) with max_bits <= BR_FAST_BITS overwrites every slot in `0..fast_size`.
            let fast = &mut self.fast[..fast_size];
            if non_zero <= nz_packed.len() {
                for &pk in &nz_packed[..non_zero] {
                    let (sym, len) = (pk >> 4, (pk & 0xF) as u8);
                    let (l, rev) = (usize::from(len), bit_rev_u16(next_code[usize::from(len)], len));
                    next_code[l] += 1;
                    Self::fill_fast(fast, (u16::from(len) << 11) | sym, l, rev);
                }
            } else {
                let _ = super::for_each_nonzero_len(lengths, |sym, len| {
                    let (l, rev) = (usize::from(len), bit_rev_u16(next_code[usize::from(len)], len));
                    next_code[l] += 1;
                    Self::fill_fast(fast, (u16::from(len) << 11) | (sym as u16), l, rev);
                    Ok(())
                });
            }
            return Ok(());
        }
        let mut long_next_code = next_code;
        self.fast[..fast_size].fill(0);
        let _ = super::for_each_nonzero_len(lengths, |sym, len| {
            let l = usize::from(len);
            let rev = bit_rev_u16(next_code[l], len);
            next_code[l] += 1;
            if l <= BR_FAST_BITS {
                Self::fill_fast(&mut self.fast[..fast_size], (u16::from(len) << 11) | (sym as u16), l, rev);
            } else {
                let p = usize::from(rev) & BR_FAST_MASK;
                self.fast[p] = self.fast[p].max(u16::from(len - BR_FAST_BITS as u8));
            }
            Ok(())
        });
        super::for_each_nonzero_len(lengths, |sym, len| {
            let l = usize::from(len);
            let rev = bit_rev_u16(long_next_code[l], len);
            long_next_code[l] += 1;
            if l <= BR_FAST_BITS {
                return Ok(());
            }
            let p = usize::from(rev) & BR_FAST_MASK;
            if (self.fast[p] & BR_SUB_FLAG) == 0 {
                let sb = self.fast[p] as u8;
                let sub_size = 1usize << sb;
                let sub_off = self.sub.len();
                bail_if!((sub_off >> 1) > 0x0FFF, CE::InvalidData);
                self.sub.resize(sub_off + sub_size, 0);
                self.fast[p] = BR_SUB_FLAG | (u16::from(sb - 1) << 12) | ((sub_off >> 1) as u16);
            }
            let f = self.fast[p];
            let sb = usize::from((f >> 12) & 7) + 1;
            let sub_off = usize::from(f & 0x0FFF) << 1;
            let sub_size = 1usize << sb;
            let entry = (u16::from(len) << 11) | (sym as u16);
            let step = 1usize << (l - BR_FAST_BITS);
            let mut idx = usize::from(rev) >> BR_FAST_BITS;
            let sub = &mut self.sub[sub_off..sub_off + sub_size];
            while idx < sub.len() {
                sub[idx] = entry;
                idx += step;
            }
            Ok(())
        })
    }
    #[inline(always)]
    fn decode(&self, br: &mut BitReader<'_>) -> Result<u16, BrReadErr> {
        if let Some(sym) = self.single_sym {
            return Ok(sym);
        }
        if br.nbits < 15 {
            br.refill();
        }
        if br.nbits == 0 {
            return Err(BrReadErr::NeedMore);
        }
        let bits = br.bits as usize;
        let mut entry = self.fast[bits & self.fast_mask];
        if (entry & BR_SUB_FLAG) != 0 {
            let sb = usize::from((entry >> 12) & 7) + 1;
            let sub_off = usize::from(entry & 0x0FFF) << 1;
            let idx = (bits >> BR_FAST_BITS) & ((1usize << sb) - 1);
            entry = self.sub[sub_off + idx];
        }
        let len = (entry >> 11) as u8;
        if len == 0 {
            return Err(BrReadErr::Codec(CE::InvalidData));
        }
        if br.nbits < len {
            return Err(BrReadErr::NeedMore);
        }
        br.bits >>= len;
        br.nbits -= len;
        Ok(entry & 0x07FF)
    }
}
#[derive(Clone, Copy, Debug)]
struct PrefixTreeSlot {
    fast_off: u32,
    sub_off: u32,
    fast_mask: u16,
    single_sym: u16,
}
const EMPTY_PREFIX_TREE_SLOT: PrefixTreeSlot = PrefixTreeSlot { fast_off: 0, sub_off: 0, fast_mask: 0, single_sym: u16::MAX };
/// Flat arena storing all prefix trees for a meta-block category (literal, command, or distance)
/// in a single contiguous `Vec<u16>`, eliminating up to 512 separate heap allocations per stream.
#[derive(Clone, Debug)]
struct PrefixTreeGroup {
    slots: Vec<PrefixTreeSlot>,
    arena: Vec<u16>,
    arena_pos: usize,
    len: usize,
}
impl PrefixTreeGroup {
    const fn new() -> Self {
        Self { slots: Vec::new(), arena: Vec::new(), arena_pos: 0, len: 0 }
    }
    #[inline]
    fn clear(&mut self) {
        self.len = 0;
        self.arena_pos = 0;
    }
    #[inline]
    fn prepare(&mut self, target: usize) {
        self.len = 0;
        self.arena_pos = 0;
        if self.slots.len() < target {
            self.slots.resize(target, EMPTY_PREFIX_TREE_SLOT);
        }
    }
    #[inline]
    fn alloc_arena(&mut self, n: usize, zero: bool) -> usize {
        let off = self.arena_pos;
        let end = off + n;
        let old_len = self.arena.len();
        if old_len < end {
            if zero && off < old_len {
                self.arena[off..old_len].fill(0);
            }
            self.arena.resize(end, 0);
        } else if zero {
            self.arena[off..end].fill(0);
        }
        self.arena_pos = end;
        off
    }
    #[inline(always)]
    fn single_sym(&self, idx: usize) -> Option<u16> {
        let s = self.slots[idx].single_sym;
        (s != u16::MAX).then_some(s)
    }
    #[inline(always)]
    fn fast_slice_if_no_sub(&self, idx: usize) -> Option<(&[u16], usize)> {
        let slot = self.slots[idx];
        if slot.single_sym != u16::MAX || slot.sub_off != 0 {
            return None;
        }
        let off = slot.fast_off as usize;
        let mask = usize::from(slot.fast_mask);
        Some((&self.arena[off..off + mask + 1], mask))
    }
    #[inline(always)]
    fn fast_slice(&self, idx: usize) -> (&[u16], usize) {
        let slot = self.slots[idx];
        if slot.single_sym != u16::MAX {
            return (&[], 0);
        }
        let off = slot.fast_off as usize;
        let mask = usize::from(slot.fast_mask);
        (&self.arena[off..off + mask + 1], mask)
    }
    #[inline(always)]
    fn decode(&self, idx: usize, br: &mut BitReader<'_>) -> Result<u16, BrReadErr> {
        let slot = self.slots[idx];
        if slot.single_sym != u16::MAX {
            return Ok(slot.single_sym);
        }
        if br.nbits < 15 {
            br.refill();
        }
        if br.nbits == 0 {
            return Err(BrReadErr::NeedMore);
        }
        let bits = br.bits as usize;
        let mut entry = self.arena[slot.fast_off as usize + (bits & usize::from(slot.fast_mask))];
        if (entry & BR_SUB_FLAG) != 0 {
            let sb = usize::from((entry >> 12) & 7) + 1;
            let sub_rel = usize::from(entry & 0x0FFF) << 1;
            let idx2 = (bits >> BR_FAST_BITS) & ((1usize << sb) - 1);
            entry = self.arena[slot.sub_off as usize + sub_rel + idx2];
        }
        let len = (entry >> 11) as u8;
        if len == 0 {
            return Err(BrReadErr::Codec(CE::InvalidData));
        }
        if br.nbits < len {
            return Err(BrReadErr::NeedMore);
        }
        br.bits >>= len;
        br.nbits -= len;
        Ok(entry & 0x07FF)
    }
    #[inline]
    fn set_single(&mut self, idx: usize, sym: u16) {
        self.slots[idx] = PrefixTreeSlot { fast_off: 0, sub_off: 0, fast_mask: 0, single_sym: sym };
    }
    fn build_simple_into(&mut self, idx: usize, syms: &[u16; 4], n: usize, tree_select: u32) {
        let (fast_off, fast_mask): (usize, u16) = match n {
            2 => {
                let (s0, s1) = if syms[0] < syms[1] { (syms[0], syms[1]) } else { (syms[1], syms[0]) };
                let off = self.alloc_arena(2, false);
                self.arena[off..off + 2].copy_from_slice(&[(1u16 << 11) | s0, (1u16 << 11) | s1]);
                (off, 1)
            }
            3 => {
                let (a, b) = if syms[1] < syms[2] { (syms[1], syms[2]) } else { (syms[2], syms[1]) };
                let e0 = (1u16 << 11) | syms[0];
                let off = self.alloc_arena(4, false);
                self.arena[off..off + 4].copy_from_slice(&[e0, (2u16 << 11) | a, e0, (2u16 << 11) | b]);
                (off, 3)
            }
            _ if tree_select == 0 => {
                let mut s = *syms;
                s.sort_unstable();
                let off = self.alloc_arena(4, false);
                self.arena[off..off + 4].copy_from_slice(&[(2u16 << 11) | s[0], (2u16 << 11) | s[2], (2u16 << 11) | s[1], (2u16 << 11) | s[3]]);
                (off, 3)
            }
            _ => {
                let (a, b) = if syms[2] < syms[3] { (syms[2], syms[3]) } else { (syms[3], syms[2]) };
                let e0 = (1u16 << 11) | syms[0];
                let e1 = (2u16 << 11) | syms[1];
                let off = self.alloc_arena(8, false);
                self.arena[off..off + 8].copy_from_slice(&[e0, e1, e0, (3u16 << 11) | a, e0, e1, e0, (3u16 << 11) | b]);
                (off, 7)
            }
        };
        self.slots[idx] = PrefixTreeSlot { fast_off: fast_off as u32, sub_off: 0, fast_mask, single_sym: u16::MAX };
    }
    fn build_from_packed_into(&mut self, idx: usize, max_bits: u8, nz_packed: &[u16], mut next_code: [u16; 16]) -> Result<(), CE> {
        if nz_packed.is_empty() {
            return Err(CE::InvalidData);
        }
        if nz_packed.len() == 1 {
            self.set_single(idx, nz_packed[0] >> 4);
            return Ok(());
        }
        let fast_bits = usize::from(max_bits).min(BR_FAST_BITS);
        let fast_size = 1usize << fast_bits;
        if usize::from(max_bits) <= BR_FAST_BITS {
            // Complete prefix code (`space == 0`) overwrites every slot in `fast_off..fast_off + fast_size`.
            let fast_off = self.alloc_arena(fast_size, false);
            let fast = &mut self.arena[fast_off..fast_off + fast_size];
            for &pk in nz_packed {
                let (sym, len) = (pk >> 4, (pk & 0xF) as u8);
                let (l, rev) = (usize::from(len), bit_rev_u16(next_code[usize::from(len)], len));
                next_code[l] += 1;
                PrefixTree::fill_fast(fast, (u16::from(len) << 11) | sym, l, rev);
            }
            self.slots[idx] = PrefixTreeSlot { fast_off: fast_off as u32, sub_off: 0, fast_mask: (fast_size - 1) as u16, single_sym: u16::MAX };
            return Ok(());
        }
        let fast_off = self.alloc_arena(fast_size, true);
        let mut long_next_code = next_code;
        for &pk in nz_packed {
            let (sym, len) = (pk >> 4, (pk & 0xF) as u8);
            let l = usize::from(len);
            let rev = bit_rev_u16(next_code[l], len);
            next_code[l] += 1;
            if l <= BR_FAST_BITS {
                PrefixTree::fill_fast(&mut self.arena[fast_off..fast_off + fast_size], (u16::from(len) << 11) | sym, l, rev);
            } else {
                let p = fast_off + (usize::from(rev) & BR_FAST_MASK);
                self.arena[p] = self.arena[p].max(u16::from(len - BR_FAST_BITS as u8));
            }
        }
        let sub_base = self.arena_pos;
        for &pk in nz_packed {
            let (sym, len) = (pk >> 4, (pk & 0xF) as u8);
            let l = usize::from(len);
            let rev = bit_rev_u16(long_next_code[l], len);
            long_next_code[l] += 1;
            if l <= BR_FAST_BITS {
                continue;
            }
            let p = fast_off + (usize::from(rev) & BR_FAST_MASK);
            if (self.arena[p] & BR_SUB_FLAG) == 0 {
                let sb = self.arena[p] as u8;
                let sub_size = 1usize << sb;
                let sub_rel = self.arena_pos - sub_base;
                bail_if!((sub_rel >> 1) > 0x0FFF, CE::InvalidData);
                self.alloc_arena(sub_size, true);
                self.arena[p] = BR_SUB_FLAG | (u16::from(sb - 1) << 12) | ((sub_rel >> 1) as u16);
            }
            let f = self.arena[p];
            let sb = usize::from((f >> 12) & 7) + 1;
            let sub_off = sub_base + (usize::from(f & 0x0FFF) << 1);
            let sub_size = 1usize << sb;
            let entry = (u16::from(len) << 11) | sym;
            let step = 1usize << (l - BR_FAST_BITS);
            let mut idx2 = usize::from(rev) >> BR_FAST_BITS;
            let sub = &mut self.arena[sub_off..sub_off + sub_size];
            while idx2 < sub.len() {
                sub[idx2] = entry;
                idx2 += step;
            }
        }
        self.slots[idx] = PrefixTreeSlot { fast_off: fast_off as u32, sub_off: sub_base as u32, fast_mask: (fast_size - 1) as u16, single_sym: u16::MAX };
        Ok(())
    }
    fn build_from_lengths_into(&mut self, idx: usize, lengths: &[u8]) -> Result<(), CE> {
        let mut nz_packed = [0u16; 128];
        let (max_bits, non_zero, last_sym, mut next_code, _) = super::prepare_canonical_huff(lengths, &mut nz_packed, true, false)?;
        if non_zero == 0 {
            return Err(CE::InvalidData);
        }
        if non_zero == 1 {
            self.set_single(idx, last_sym);
            return Ok(());
        }
        let fast_bits = usize::from(max_bits).min(BR_FAST_BITS);
        let fast_size = 1usize << fast_bits;
        if usize::from(max_bits) <= BR_FAST_BITS {
            let fast_off = self.alloc_arena(fast_size, false);
            let fast = &mut self.arena[fast_off..fast_off + fast_size];
            if non_zero <= nz_packed.len() {
                for &pk in &nz_packed[..non_zero] {
                    let (sym, len) = (pk >> 4, (pk & 0xF) as u8);
                    let (l, rev) = (usize::from(len), bit_rev_u16(next_code[usize::from(len)], len));
                    next_code[l] += 1;
                    PrefixTree::fill_fast(fast, (u16::from(len) << 11) | sym, l, rev);
                }
            } else {
                let _ = super::for_each_nonzero_len(lengths, |sym, len| {
                    let (l, rev) = (usize::from(len), bit_rev_u16(next_code[usize::from(len)], len));
                    next_code[l] += 1;
                    PrefixTree::fill_fast(fast, (u16::from(len) << 11) | (sym as u16), l, rev);
                    Ok(())
                });
            }
            self.slots[idx] = PrefixTreeSlot { fast_off: fast_off as u32, sub_off: 0, fast_mask: (fast_size - 1) as u16, single_sym: u16::MAX };
            return Ok(());
        }
        let fast_off = self.alloc_arena(fast_size, true);
        let mut long_next_code = next_code;
        let _ = super::for_each_nonzero_len(lengths, |sym, len| {
            let l = usize::from(len);
            let rev = bit_rev_u16(next_code[l], len);
            next_code[l] += 1;
            if l <= BR_FAST_BITS {
                PrefixTree::fill_fast(&mut self.arena[fast_off..fast_off + fast_size], (u16::from(len) << 11) | (sym as u16), l, rev);
            } else {
                let p = fast_off + (usize::from(rev) & BR_FAST_MASK);
                self.arena[p] = self.arena[p].max(u16::from(len - BR_FAST_BITS as u8));
            }
            Ok(())
        });
        let sub_base = self.arena_pos;
        super::for_each_nonzero_len(lengths, |sym, len| {
            let l = usize::from(len);
            let rev = bit_rev_u16(long_next_code[l], len);
            long_next_code[l] += 1;
            if l <= BR_FAST_BITS {
                return Ok(());
            }
            let p = fast_off + (usize::from(rev) & BR_FAST_MASK);
            if (self.arena[p] & BR_SUB_FLAG) == 0 {
                let sb = self.arena[p] as u8;
                let sub_size = 1usize << sb;
                let sub_rel = self.arena_pos - sub_base;
                bail_if!((sub_rel >> 1) > 0x0FFF, CE::InvalidData);
                self.alloc_arena(sub_size, true);
                self.arena[p] = BR_SUB_FLAG | (u16::from(sb - 1) << 12) | ((sub_rel >> 1) as u16);
            }
            let f = self.arena[p];
            let sb = usize::from((f >> 12) & 7) + 1;
            let sub_off = sub_base + (usize::from(f & 0x0FFF) << 1);
            let sub_size = 1usize << sb;
            let entry = (u16::from(len) << 11) | (sym as u16);
            let step = 1usize << (l - BR_FAST_BITS);
            let mut idx2 = usize::from(rev) >> BR_FAST_BITS;
            let sub = &mut self.arena[sub_off..sub_off + sub_size];
            while idx2 < sub.len() {
                sub[idx2] = entry;
                idx2 += step;
            }
            Ok(())
        })?;
        self.slots[idx] = PrefixTreeSlot { fast_off: fast_off as u32, sub_off: sub_base as u32, fast_mask: (fast_size - 1) as u16, single_sym: u16::MAX };
        Ok(())
    }
}
trait PrefixTreeSink {
    fn set_single(&mut self, sym: u16);
    fn build_simple_into(&mut self, syms: &[u16; 4], n: usize, tree_select: u32);
    fn build_from_lengths_into(&mut self, lengths: &[u8]) -> Result<(), CE>;
}
impl PrefixTreeSink for PrefixTree {
    #[inline]
    fn set_single(&mut self, sym: u16) {
        PrefixTree::set_single(self, sym);
    }
    #[inline]
    fn build_simple_into(&mut self, syms: &[u16; 4], n: usize, tree_select: u32) {
        PrefixTree::build_simple_into(self, syms, n, tree_select);
    }
    #[inline]
    fn build_from_lengths_into(&mut self, lengths: &[u8]) -> Result<(), CE> {
        PrefixTree::build_from_lengths_into(self, lengths)
    }
}
struct GroupSlotSink<'a>(&'a mut PrefixTreeGroup, usize);
impl PrefixTreeSink for GroupSlotSink<'_> {
    #[inline]
    fn set_single(&mut self, sym: u16) {
        self.0.set_single(self.1, sym);
    }
    #[inline]
    fn build_simple_into(&mut self, syms: &[u16; 4], n: usize, tree_select: u32) {
        self.0.build_simple_into(self.1, syms, n, tree_select);
    }
    #[inline]
    fn build_from_lengths_into(&mut self, lengths: &[u8]) -> Result<(), CE> {
        self.0.build_from_lengths_into(self.1, lengths)
    }
}
/// Incremental/resumable RFC 7932 §3.5 prefix-code parser (zero rollback across `NeedMore`).
#[derive(Clone, Debug)]
enum PrefixCodeParser {
    HSkip { alphabet_size: usize },
    SimpleNsym { alphabet_size: usize },
    SimpleSyms { alphabet_size: usize, nsym: usize, al_bits: u8, syms: [u16; 4], idx: usize },
    SimpleTreeSelect { syms: [u16; 4] },
    ComplexClLens { alphabet_size: usize, idx: usize, cl_lens: [u8; 18], space: i32, num_cl_syms: usize, single_cl: u8 },
    ComplexSymLens { alphabet_size: usize, sym: usize, prev_len: u8, repeat: usize, repeat_code_len: u8, sym_space: i32, pending_code: Option<u16> },
}
impl PrefixCodeParser {
    #[inline]
    const fn new(alphabet_size: usize) -> Self {
        Self::HSkip { alphabet_size }
    }
    #[inline(never)]
    fn step(&mut self, br: &mut BitReader<'_>, out: &mut dyn PrefixTreeSink, scratch_lens: &mut Vec<u8>, scratch_cl_tree: &mut PrefixTree) -> Result<(), BrReadErr> {
        loop {
            match self {
                Self::HSkip { alphabet_size } => {
                    let al = *alphabet_size;
                    if al == 0 {
                        return Err(BrReadErr::Codec(CE::InvalidData));
                    }
                    let hskip = br.read_bits(2)?;
                    if hskip == 1 {
                        *self = Self::SimpleNsym { alphabet_size: al };
                    } else {
                        *self = Self::ComplexClLens { alphabet_size: al, idx: hskip as usize, cl_lens: [0u8; 18], space: 32, num_cl_syms: 0, single_cl: 0 };
                    }
                }
                Self::SimpleNsym { alphabet_size } => {
                    let al = *alphabet_size;
                    let nsym = (br.read_bits(2)? + 1) as usize;
                    let al_bits = if al <= 1 { 0u8 } else { (usize::BITS - (al - 1).leading_zeros()) as u8 };
                    *self = Self::SimpleSyms { alphabet_size: al, nsym, al_bits, syms: [0u16; 4], idx: 0 };
                }
                Self::SimpleSyms { alphabet_size, nsym, al_bits, syms, idx } => {
                    while *idx < *nsym {
                        let s = br.read_bits(*al_bits)? as usize;
                        if s >= *alphabet_size || syms[..*idx].contains(&(s as u16)) {
                            return Err(BrReadErr::Codec(CE::InvalidData));
                        }
                        syms[*idx] = s as u16;
                        *idx += 1;
                    }
                    if *nsym == 1 {
                        out.set_single(syms[0]);
                        return Ok(());
                    }
                    let (syms_copy, n) = (*syms, *nsym);
                    if n == 4 {
                        *self = Self::SimpleTreeSelect { syms: syms_copy };
                        continue;
                    }
                    out.build_simple_into(&syms_copy, n, 0);
                    return Ok(());
                }
                Self::SimpleTreeSelect { syms } => {
                    let tree_select = br.read_bits(1)?;
                    out.build_simple_into(syms, 4, tree_select);
                    return Ok(());
                }
                Self::ComplexClLens { alphabet_size, idx, cl_lens, space, num_cl_syms, single_cl } => {
                    while *idx < 18 && *space > 0 {
                        if br.nbits < 4 {
                            br.refill();
                        }
                        if br.nbits == 0 {
                            return Err(BrReadErr::NeedMore);
                        }
                        let peek = (br.bits & 0x0F) as usize;
                        let (v, nb) = CL_FIXED_LUT.0[peek];
                        if br.nbits < nb {
                            return Err(BrReadErr::NeedMore);
                        }
                        br.bits >>= nb;
                        br.nbits -= nb;
                        let cl_sym = usize::from(CL_CODE_ORDER[*idx]);
                        *idx += 1;
                        cl_lens[cl_sym] = v;
                        if v != 0 {
                            *space -= 32 >> v;
                            *num_cl_syms += 1;
                            *single_cl = cl_sym as u8;
                        }
                    }
                    if *num_cl_syms == 0 || (*num_cl_syms > 1 && *space != 0) {
                        return Err(BrReadErr::Codec(CE::InvalidData));
                    }
                    if *num_cl_syms == 1 {
                        scratch_cl_tree.set_single(u16::from(*single_cl));
                    } else {
                        scratch_cl_tree.build_from_lengths_into(cl_lens)?;
                    }
                    let al = *alphabet_size;
                    if scratch_lens.len() < al {
                        scratch_lens.resize(al, 0);
                    }
                    *self = Self::ComplexSymLens { alphabet_size: al, sym: 0, prev_len: 8, repeat: 0, repeat_code_len: 0, sym_space: 32768, pending_code: None };
                }
                Self::ComplexSymLens { alphabet_size, sym, prev_len, repeat, repeat_code_len, sym_space, pending_code } => {
                    let al = *alphabet_size;
                    let lens = &mut scratch_lens[..al];
                    let (mut cur_sym, mut cur_prev, mut cur_rep, mut cur_rcl, mut cur_space, mut cur_pend) = (*sym, *prev_len, *repeat, *repeat_code_len, *sym_space, *pending_code);
                    let apply_repeat = |lens: &mut [u8], cur_sym: &mut usize, cur_prev: u8, cur_rep: &mut usize, cur_rcl: &mut u8, cur_space: &mut i32, is_code16: bool, extra: usize| -> Result<(), BrReadErr> {
                        let (target_rcl, shift) = if is_code16 { (cur_prev, 2u32) } else { (0u8, 3u32) };
                        if *cur_rcl != target_rcl {
                            *cur_rep = 0;
                            *cur_rcl = target_rcl;
                        }
                        let old_repeat = *cur_rep;
                        if *cur_rep > 0 {
                            *cur_rep = (*cur_rep - 2) << shift;
                        }
                        *cur_rep = cur_rep.checked_add(extra + 3).ok_or(BrReadErr::Codec(CE::InvalidData))?;
                        let delta = cur_rep.saturating_sub(old_repeat);
                        if *cur_sym + delta > al {
                            return Err(BrReadErr::Codec(CE::InvalidData));
                        }
                        if is_code16 {
                            let cost = (32768i32 >> cur_prev).checked_mul(delta as i32).ok_or(BrReadErr::Codec(CE::InvalidData))?;
                            *cur_space -= cost;
                            if *cur_space < 0 {
                                return Err(BrReadErr::Codec(CE::InvalidData));
                            }
                            lens[*cur_sym..*cur_sym + delta].fill(cur_prev);
                        } else {
                            lens[*cur_sym..*cur_sym + delta].fill(0);
                        }
                        *cur_sym += delta;
                        Ok(())
                    };
                    let apply_lit = |lens: &mut [u8], cur_sym: &mut usize, cur_prev: &mut u8, cur_rep: &mut usize, cur_space: &mut i32, l: u8| {
                        lens[*cur_sym] = l;
                        *cur_sym += 1;
                        if l != 0 {
                            *cur_prev = l;
                            *cur_space -= 32768 >> l;
                        }
                        *cur_rep = 0;
                    };
                    let res = (|| -> Result<(), BrReadErr> {
                        if cur_pend.is_none() && scratch_cl_tree.single_sym.is_none() {
                            let (cl_mask, cl_fast) = (scratch_cl_tree.fast_mask, &scratch_cl_tree.fast);
                            let (mut bits, mut nbits) = (br.bits, br.nbits);
                            let fast_res: Result<(), BrReadErr> = (|| {
                                while cur_sym < al && cur_space > 0 {
                                    if nbits < 8 {
                                        (br.bits, br.nbits) = (bits, nbits);
                                        br.refill();
                                        (bits, nbits) = (br.bits, br.nbits);
                                    }
                                    let entry = cl_fast[(bits as usize) & cl_mask];
                                    let bl = (entry >> 11) as u8;
                                    if bl == 0 || nbits < bl {
                                        return Err(if bl == 0 { BrReadErr::Codec(CE::InvalidData) } else { BrReadErr::NeedMore });
                                    }
                                    let code = entry & 0x7FF;
                                    (bits, nbits) = (bits >> bl, nbits - bl);
                                    if code < 16 {
                                        apply_lit(lens, &mut cur_sym, &mut cur_prev, &mut cur_rep, &mut cur_space, code as u8);
                                    } else {
                                        let need = if code == 16 { 2u8 } else { 3u8 };
                                        if nbits < need {
                                            (br.bits, br.nbits) = (bits, nbits);
                                            br.refill();
                                            (bits, nbits) = (br.bits, br.nbits);
                                            if nbits < need {
                                                cur_pend = Some(code);
                                                return Err(BrReadErr::NeedMore);
                                            }
                                        }
                                        let extra = (bits & ((1u64 << need) - 1)) as usize;
                                        (bits, nbits) = (bits >> need, nbits - need);
                                        apply_repeat(lens, &mut cur_sym, cur_prev, &mut cur_rep, &mut cur_rcl, &mut cur_space, code == 16, extra)?;
                                    }
                                }
                                Ok(())
                            })();
                            (br.bits, br.nbits) = (bits, nbits);
                            return fast_res;
                        }
                        while cur_sym < al && cur_space > 0 {
                            let code = match cur_pend.take() {
                                Some(c) => c,
                                None => scratch_cl_tree.decode(br)?,
                            };
                            if code < 16 {
                                apply_lit(lens, &mut cur_sym, &mut cur_prev, &mut cur_rep, &mut cur_space, code as u8);
                            } else {
                                let extra = br.read_bits(if code == 16 { 2 } else { 3 }).inspect_err(|_| cur_pend = Some(code))? as usize;
                                apply_repeat(lens, &mut cur_sym, cur_prev, &mut cur_rep, &mut cur_rcl, &mut cur_space, code == 16, extra)?;
                            }
                        }
                        Ok(())
                    })();
                    if let Err(e) = res {
                        (*sym, *prev_len, *repeat, *repeat_code_len, *sym_space, *pending_code) = (cur_sym, cur_prev, cur_rep, cur_rcl, cur_space, cur_pend);
                        return Err(e);
                    }
                    if cur_space != 0 {
                        return Err(BrReadErr::Codec(CE::InvalidData));
                    }
                    return out.build_from_lengths_into(&lens[..cur_sym]).map_err(BrReadErr::Codec);
                }
            }
        }
    }
}
fn read_nbltypes_or_ntrees(br: &mut BitReader<'_>) -> Result<usize, BrReadErr> {
    let saved = br.save();
    let res = (|| -> Result<usize, BrReadErr> {
        if br.read_bits(1)? == 0 {
            return Ok(1);
        }
        let nbits = br.read_bits(3)? as u8;
        if nbits == 0 {
            return Ok(2);
        }
        let extra = br.read_bits(nbits)? as usize;
        Ok((1usize << nbits) + extra + 1)
    })();
    if res.is_err() {
        br.restore(saved);
    }
    res
}
fn read_block_len(br: &mut BitReader<'_>, tree: &PrefixTree) -> Result<u32, BrReadErr> {
    let saved = br.save();
    let res = (|| -> Result<u32, BrReadErr> {
        let code = usize::from(tree.decode(br)?);
        if code >= BLEN_BASE.0.len() {
            return Err(BrReadErr::Codec(CE::InvalidData));
        }
        let extra = br.read_bits(BLEN_EXTRA.0[code])?;
        Ok(u32::from(BLEN_BASE.0[code]) + extra)
    })();
    if res.is_err() {
        br.restore(saved);
    }
    res
}
/// Incremental/resumable RFC 7932 §7.3 context-map parser (zero rollback across `NeedMore`).
#[derive(Clone, Debug)]
enum ContextMapParser {
    Init { map_size: usize, num_trees: usize },
    ReadMaxRle { map_size: usize, num_trees: usize },
    ReadTree { map_size: usize, num_trees: usize, max_rle: usize, tree_parser: PrefixCodeParser, tree: PrefixTree },
    DecodeEntries { map_size: usize, num_trees: usize, max_rle: usize, tree: PrefixTree, pending_rle_sym: Option<usize> },
    ReadImtf,
}
impl ContextMapParser {
    #[inline]
    const fn new(map_size: usize, num_trees: usize) -> Self {
        Self::Init { map_size, num_trees }
    }
    fn step(&mut self, br: &mut BitReader<'_>, out: &mut Vec<u8>, scratch_lens: &mut Vec<u8>, scratch_cl_tree: &mut PrefixTree) -> Result<(), BrReadErr> {
        loop {
            match self {
                Self::Init { map_size, num_trees } => {
                    let (ms, nt) = (*map_size, *num_trees);
                    if nt <= 1 {
                        out.clear();
                        out.resize(ms, 0);
                        return Ok(());
                    }
                    let use_rle = br.read_bits(1)? != 0;
                    if use_rle {
                        *self = Self::ReadMaxRle { map_size: ms, num_trees: nt };
                    } else {
                        *self = Self::ReadTree { map_size: ms, num_trees: nt, max_rle: 0, tree_parser: PrefixCodeParser::new(nt), tree: PrefixTree::empty() };
                    }
                }
                Self::ReadMaxRle { map_size, num_trees } => {
                    let (ms, nt) = (*map_size, *num_trees);
                    let max_rle = (br.read_bits(4)? + 1) as usize;
                    *self = Self::ReadTree { map_size: ms, num_trees: nt, max_rle, tree_parser: PrefixCodeParser::new(nt + max_rle), tree: PrefixTree::empty() };
                }
                Self::ReadTree { map_size, num_trees, max_rle, tree_parser, tree } => {
                    tree_parser.step(br, tree, scratch_lens, scratch_cl_tree)?;
                    let (ms, nt, mr) = (*map_size, *num_trees, *max_rle);
                    let done_tree = core::mem::replace(tree, PrefixTree::empty());
                    out.clear();
                    out.reserve(ms);
                    *self = Self::DecodeEntries { map_size: ms, num_trees: nt, max_rle: mr, tree: done_tree, pending_rle_sym: None };
                }
                Self::DecodeEntries { map_size, num_trees, max_rle, tree, pending_rle_sym } => {
                    while out.len() < *map_size {
                        let sym = match *pending_rle_sym {
                            Some(s) => s,
                            None => usize::from(tree.decode(br)?),
                        };
                        if sym == 0 {
                            out.push(0);
                        } else if sym <= *max_rle {
                            *pending_rle_sym = Some(sym);
                            let extra = br.read_bits(sym as u8)? as usize;
                            *pending_rle_sym = None;
                            let run = (1usize << sym) + extra;
                            if out.len() + run > *map_size {
                                return Err(BrReadErr::Codec(CE::InvalidData));
                            }
                            out.resize(out.len() + run, 0);
                        } else {
                            let val = sym - *max_rle;
                            if val >= *num_trees {
                                return Err(BrReadErr::Codec(CE::InvalidData));
                            }
                            out.push(val as u8);
                        }
                    }
                    *self = Self::ReadImtf;
                }
                Self::ReadImtf => {
                    if br.read_bits(1)? != 0 {
                        apply_inverse_mtf(out);
                    }
                    return Ok(());
                }
            }
        }
    }
}
#[inline]
fn apply_inverse_mtf(out: &mut [u8]) {
    let mut mtf = [0u8; 256];
    for (i, slot) in mtf.iter_mut().enumerate() {
        *slot = i as u8;
    }
    for entry in out.iter_mut() {
        let idx = usize::from(*entry);
        let val = mtf[idx];
        *entry = val;
        if idx > 0 {
            mtf.copy_within(0..idx, 1);
            mtf[0] = val;
        }
    }
}
#[derive(Clone, Debug)]
enum BlockTrackHeaderParser {
    NBlTypes,
    TypeTree(PrefixCodeParser),
    LenTree(PrefixCodeParser),
    InitLen,
}
#[derive(Clone, Debug)]
struct BlockTrack {
    num_types: usize,
    cur_type: usize,
    prev_type: usize,
    rem_len: u32,
    type_tree: PrefixTree,
    len_tree: PrefixTree,
}
impl BlockTrack {
    const fn new() -> Self {
        Self { num_types: 1, cur_type: 0, prev_type: 1, rem_len: 1 << 24, type_tree: PrefixTree::empty(), len_tree: PrefixTree::empty() }
    }
    #[inline(always)]
    fn reset_single(&mut self) {
        (self.num_types, self.cur_type, self.prev_type, self.rem_len) = (1, 0, 1, 1 << 24);
    }
    fn step_header(&mut self, parser: &mut BlockTrackHeaderParser, br: &mut BitReader<'_>, scratch_lens: &mut Vec<u8>, scratch_cl_tree: &mut PrefixTree) -> Result<(), BrReadErr> {
        loop {
            match parser {
                BlockTrackHeaderParser::NBlTypes => {
                    let n = read_nbltypes_or_ntrees(br)?;
                    self.num_types = n;
                    self.cur_type = 0;
                    self.prev_type = 1;
                    if n >= 2 {
                        *parser = BlockTrackHeaderParser::TypeTree(PrefixCodeParser::new(n + 2));
                    } else {
                        self.rem_len = 1 << 24;
                        return Ok(());
                    }
                }
                BlockTrackHeaderParser::TypeTree(p) => {
                    p.step(br, &mut self.type_tree, scratch_lens, scratch_cl_tree)?;
                    *parser = BlockTrackHeaderParser::LenTree(PrefixCodeParser::new(26));
                }
                BlockTrackHeaderParser::LenTree(p) => {
                    p.step(br, &mut self.len_tree, scratch_lens, scratch_cl_tree)?;
                    *parser = BlockTrackHeaderParser::InitLen;
                }
                BlockTrackHeaderParser::InitLen => {
                    self.rem_len = read_block_len(br, &self.len_tree)?;
                    return Ok(());
                }
            }
        }
    }
    #[cold]
    fn switch_block(&mut self, br: &mut BitReader<'_>) -> Result<(), BrReadErr> {
        let saved = br.save();
        let sym = match self.type_tree.decode(br) {
            Ok(s) => usize::from(s),
            Err(e) => {
                br.restore(saved);
                return Err(e);
            }
        };
        let next_len = match read_block_len(br, &self.len_tree) {
            Ok(l) => l,
            Err(e) => {
                br.restore(saved);
                return Err(e);
            }
        };
        let next_type = if sym == 0 {
            self.prev_type
        } else if sym == 1 {
            let t = self.cur_type + 1;
            if t >= self.num_types {
                0
            } else {
                t
            }
        } else {
            let t = sym - 2;
            if t >= self.num_types {
                return Err(BrReadErr::Codec(CE::InvalidData));
            }
            t
        };
        self.prev_type = self.cur_type;
        self.cur_type = next_type;
        self.rem_len = next_len;
        Ok(())
    }
}
/// Incremental/resumable compressed meta-block header parser (eliminates quadratic rollback DoS).
#[derive(Clone, Debug)]
enum CompressedHeaderPhase {
    BlkL(BlockTrackHeaderParser),
    BlkI(BlockTrackHeaderParser),
    BlkD(BlockTrackHeaderParser),
    NPostfixNDirect,
    CtxModes,
    NTreesL,
    CmapL { ntrees_l: usize, parser: Box<ContextMapParser> },
    NTreesD { ntrees_l: usize },
    CmapD { ntrees_l: usize, ntrees_d: usize, parser: Box<ContextMapParser> },
    TreesL { ntrees_l: usize, ntrees_d: usize, parser: PrefixCodeParser },
    TreesI { ntrees_d: usize, parser: PrefixCodeParser },
    TreesD { ntrees_d: usize, dist_alpha: usize, parser: PrefixCodeParser },
}
#[derive(Clone, Debug)]
struct CompressedHeaderParser {
    phase: CompressedHeaderPhase,
    bytes_consumed: usize,
}
impl CompressedHeaderParser {
    const fn new() -> Self {
        Self { phase: CompressedHeaderPhase::BlkL(BlockTrackHeaderParser::NBlTypes), bytes_consumed: 0 }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BrDecState {
    StreamHeader,
    MetaHeader,
    MetadataSkip,
    Uncompressed,
    CompressedHeader,
    CompressedCmd,
    CompressedLiterals,
    CompressedDist,
    CompressedCopy,
    CompressedDictEmit,
    Done,
    Errored(CE),
}
#[derive(Clone, Debug)]
struct BrotliDecInner {
    br: BitBuf,
    ring: RingWindow,
    window_size: usize,
    is_last: bool,
    meta_rem: usize,
    skip_rem: usize,
    dist_ring: [usize; 4],
    dist_idx: usize,
    prev1: u8,
    prev2: u8,
    // Compressed meta-block state
    hdr_parser: CompressedHeaderParser,
    blk_l: BlockTrack,
    blk_i: BlockTrack,
    blk_d: BlockTrack,
    npostfix: u8,
    ndirect: usize,
    ctx_modes: Vec<u8>,
    cmap_l: Vec<u8>,
    cmap_d: Vec<u8>,
    trees_l: PrefixTreeGroup,
    trees_i: PrefixTreeGroup,
    trees_d: PrefixTreeGroup,
    scratch_lens: Vec<u8>,
    scratch_cl_tree: PrefixTree,
    // Active command state
    insert_rem: usize,
    copy_len: usize,
    use_dist0: bool,
    copy_dist: usize,
    dict_buf: [u8; 64],
    dict_pos: usize,
    dict_len: usize,
    dict: Option<BrotliSharedDictionary>,
}
impl BrotliDecInner {
    fn new() -> Self {
        Self {
            br: BitBuf::new(),
            ring: RingWindow::new(),
            window_size: 0,
            is_last: false,
            meta_rem: 0,
            skip_rem: 0,
            dist_ring: [16, 15, 11, 4],
            dist_idx: 3,
            prev1: 0,
            prev2: 0,
            hdr_parser: CompressedHeaderParser::new(),
            blk_l: BlockTrack::new(),
            blk_i: BlockTrack::new(),
            blk_d: BlockTrack::new(),
            npostfix: 0,
            ndirect: 0,
            ctx_modes: Vec::new(),
            cmap_l: Vec::new(),
            cmap_d: Vec::new(),
            trees_l: PrefixTreeGroup::new(),
            trees_i: PrefixTreeGroup::new(),
            trees_d: PrefixTreeGroup::new(),
            scratch_lens: Vec::new(),
            scratch_cl_tree: PrefixTree::empty(),
            insert_rem: 0,
            copy_len: 0,
            use_dist0: false,
            copy_dist: 0,
            dict_buf: [0; 64],
            dict_pos: 0,
            dict_len: 0,
            dict: None,
        }
    }
    fn reset(&mut self) {
        self.br.reset();
        self.ring.reset(0);
        (self.window_size, self.is_last, self.meta_rem, self.skip_rem, self.dist_ring, self.dist_idx, self.prev1, self.prev2) = (0, false, 0, 0, [16, 15, 11, 4], 3, 0, 0);
        (self.hdr_parser, self.insert_rem, self.copy_len, self.use_dist0, self.copy_dist, self.dict_pos, self.dict_len) = (CompressedHeaderParser::new(), 0, 0, false, 0, 0, 0);
    }
    fn start_compressed_header(&mut self) {
        self.hdr_parser = CompressedHeaderParser::new();
        self.ctx_modes.clear();
        self.trees_l.clear();
        self.trees_i.clear();
        self.trees_d.clear();
    }
    #[inline(always)]
    fn push_dist_ring(&mut self, dist: usize) {
        self.dist_idx = (self.dist_idx + 1) & 3;
        self.dist_ring[self.dist_idx] = dist;
    }
    fn parse_wbits(&mut self, br: &mut BitReader<'_>, max_window_bytes: usize) -> Result<(), BrReadErr> {
        let saved = br.save();
        let wbits = (|| -> Result<u32, BrReadErr> {
            if br.read_bits(1)? == 0 {
                return Ok(16);
            }
            let n = br.read_bits(3)?;
            if n != 0 {
                return Ok(17 + n);
            }
            let m = br.read_bits(3)?;
            if m == 0 {
                Ok(17)
            } else if m == 1 {
                Err(BrReadErr::Codec(CE::UnsupportedMethod))
            } else {
                Ok(8 + m)
            }
        })();
        match wbits {
            Ok(w) => {
                let win = (1usize << w) - 16;
                if win > max_window_bytes {
                    return Err(BrReadErr::Codec(CE::DecompressedTooLarge));
                }
                self.window_size = win;
                self.ring.reset(win);
                Ok(())
            }
            Err(e) => {
                br.restore(saved);
                Err(e)
            }
        }
    }
    fn parse_meta_header(&mut self, br: &mut BitReader<'_>) -> Result<BrDecState, BrReadErr> {
        let saved = br.save();
        let res = (|| -> Result<BrDecState, BrReadErr> {
            let is_last = br.read_bits(1)? != 0;
            self.is_last = is_last;
            if is_last && br.read_bits(1)? != 0 {
                br.align_to_byte_zero()?;
                return Ok(BrDecState::Done);
            }
            let mnibbles_code = br.read_bits(2)?;
            if mnibbles_code == 3 {
                // Metadata block
                if br.read_bits(1)? != 0 {
                    return Err(BrReadErr::Codec(CE::InvalidData));
                }
                let mskipbytes = br.read_bits(2)? as usize;
                let skip_len = if mskipbytes == 0 {
                    0usize
                } else {
                    let raw = br.read_bits((mskipbytes * 8) as u8)? as usize;
                    if mskipbytes > 1 && (raw >> ((mskipbytes - 1) * 8)) == 0 {
                        return Err(BrReadErr::Codec(CE::InvalidData));
                    }
                    raw + 1
                };
                br.align_to_byte_zero()?;
                self.skip_rem = skip_len;
                return Ok(BrDecState::MetadataSkip);
            }
            let mnibbles = (mnibbles_code + 4) as usize;
            let raw_mlen = br.read_bits((mnibbles * 4) as u8)? as usize;
            if mnibbles > 4 && (raw_mlen >> ((mnibbles - 1) * 4)) == 0 {
                return Err(BrReadErr::Codec(CE::InvalidData));
            }
            self.meta_rem = raw_mlen + 1;
            if !is_last && br.read_bits(1)? != 0 {
                br.align_to_byte_zero()?;
                return Ok(BrDecState::Uncompressed);
            }
            Ok(BrDecState::CompressedHeader)
        })();
        if res.is_err() {
            br.restore(saved);
        }
        res
    }
    #[inline]
    fn start_trees_l_phase(&mut self, ntrees_l: usize, ntrees_d: usize) {
        self.trees_l.prepare(ntrees_l);
        self.hdr_parser.phase = CompressedHeaderPhase::TreesL { ntrees_l, ntrees_d, parser: PrefixCodeParser::new(256) };
    }
    #[inline(always)]
    fn try_consume_single_tree_header_bits(&mut self, br: &mut BitReader<'_>) -> Option<u8> {
        if br.nbits < 13 {
            br.refill();
        }
        if br.nbits < 13 || (br.bits & 0x1807) != 0 {
            return None;
        }
        let bits = br.bits;
        br.bits >>= 13;
        br.nbits -= 13;
        let npostfix = ((bits >> 3) & 0x3) as u8;
        self.npostfix = npostfix;
        self.ndirect = (((bits >> 5) & 0xF) as usize) << npostfix;
        Some(((bits >> 9) & 0x3) as u8)
    }
    #[inline(always)]
    fn copy_uncompressed_bytes(&mut self, br: &mut BitReader<'_>, output: &mut [u8], out_pos: &mut usize, take: usize) {
        let src = &br.src[br.byte_pos..br.byte_pos + take];
        output[*out_pos..*out_pos + take].copy_from_slice(src);
        self.update_prev(src);
        (br.byte_pos, *out_pos, self.meta_rem) = (br.byte_pos + take, *out_pos + take, self.meta_rem - take);
    }
    fn parse_compressed_header(&mut self, br: &mut BitReader<'_>) -> Result<(), BrReadErr> {
        let start_pos = br.byte_pos;
        if matches!(self.hdr_parser.phase, CompressedHeaderPhase::BlkL(BlockTrackHeaderParser::NBlTypes))
            && let Some(ctx_mode) = self.try_consume_single_tree_header_bits(br)
        {
            for blk in [&mut self.blk_l, &mut self.blk_i, &mut self.blk_d] {
                blk.reset_single();
            }
            self.ctx_modes.clear();
            self.ctx_modes.push(ctx_mode);
            self.cmap_l.clear();
            self.cmap_l.resize(64, 0);
            self.cmap_d.clear();
            self.cmap_d.resize(4, 0);
            self.start_trees_l_phase(1, 1);
        }
        let res = (|| -> Result<(), BrReadErr> {
            loop {
                if self.hdr_parser.bytes_consumed.saturating_add(br.byte_pos.saturating_sub(start_pos)) > MAX_HEADER_BUF {
                    return Err(BrReadErr::Codec(CE::InvalidData));
                }
                match &mut self.hdr_parser.phase {
                    CompressedHeaderPhase::BlkL(p) => {
                        self.blk_l.step_header(p, br, &mut self.scratch_lens, &mut self.scratch_cl_tree)?;
                        self.hdr_parser.phase = CompressedHeaderPhase::BlkI(BlockTrackHeaderParser::NBlTypes);
                    }
                    CompressedHeaderPhase::BlkI(p) => {
                        self.blk_i.step_header(p, br, &mut self.scratch_lens, &mut self.scratch_cl_tree)?;
                        self.hdr_parser.phase = CompressedHeaderPhase::BlkD(BlockTrackHeaderParser::NBlTypes);
                    }
                    CompressedHeaderPhase::BlkD(p) => {
                        self.blk_d.step_header(p, br, &mut self.scratch_lens, &mut self.scratch_cl_tree)?;
                        self.hdr_parser.phase = CompressedHeaderPhase::NPostfixNDirect;
                    }
                    CompressedHeaderPhase::NPostfixNDirect => {
                        let saved = br.save();
                        let (npostfix, ndirect) = (|| -> Result<(u8, usize), BrReadErr> {
                            let npostfix = br.read_bits(2)? as u8;
                            Ok((npostfix, (br.read_bits(4)? as usize) << npostfix))
                        })()
                        .inspect_err(|_| br.restore(saved))?;
                        (self.npostfix, self.ndirect) = (npostfix, ndirect);
                        self.ctx_modes.clear();
                        self.ctx_modes.reserve(self.blk_l.num_types);
                        self.hdr_parser.phase = CompressedHeaderPhase::CtxModes;
                    }
                    CompressedHeaderPhase::CtxModes => {
                        while self.ctx_modes.len() < self.blk_l.num_types {
                            self.ctx_modes.push(br.read_bits(2)? as u8);
                        }
                        self.hdr_parser.phase = CompressedHeaderPhase::NTreesL;
                    }
                    CompressedHeaderPhase::NTreesL => {
                        let ntrees_l = read_nbltypes_or_ntrees(br)?;
                        if ntrees_l <= 1 {
                            self.cmap_l.clear();
                            self.cmap_l.resize(self.blk_l.num_types * 64, 0);
                            self.hdr_parser.phase = CompressedHeaderPhase::NTreesD { ntrees_l };
                        } else {
                            self.hdr_parser.phase = CompressedHeaderPhase::CmapL { ntrees_l, parser: Box::new(ContextMapParser::new(self.blk_l.num_types * 64, ntrees_l)) };
                        }
                    }
                    CompressedHeaderPhase::CmapL { ntrees_l, parser } => {
                        let ntl = *ntrees_l;
                        parser.step(br, &mut self.cmap_l, &mut self.scratch_lens, &mut self.scratch_cl_tree)?;
                        self.hdr_parser.phase = CompressedHeaderPhase::NTreesD { ntrees_l: ntl };
                    }
                    CompressedHeaderPhase::NTreesD { ntrees_l } => {
                        let ntl = *ntrees_l;
                        let ntrees_d = read_nbltypes_or_ntrees(br)?;
                        if ntrees_d <= 1 {
                            self.cmap_d.clear();
                            self.cmap_d.resize(self.blk_d.num_types * 4, 0);
                            self.start_trees_l_phase(ntl, ntrees_d);
                        } else {
                            self.hdr_parser.phase = CompressedHeaderPhase::CmapD { ntrees_l: ntl, ntrees_d, parser: Box::new(ContextMapParser::new(self.blk_d.num_types * 4, ntrees_d)) };
                        }
                    }
                    CompressedHeaderPhase::CmapD { ntrees_l, ntrees_d, parser } => {
                        let (ntl, ntd) = (*ntrees_l, *ntrees_d);
                        parser.step(br, &mut self.cmap_d, &mut self.scratch_lens, &mut self.scratch_cl_tree)?;
                        self.start_trees_l_phase(ntl, ntd);
                    }
                    CompressedHeaderPhase::TreesL { ntrees_l, ntrees_d, parser } => {
                        let (ntl, ntd) = (*ntrees_l, *ntrees_d);
                        Self::step_prefix_trees(br, &mut self.trees_l, ntl, 256, parser, &mut self.scratch_lens, &mut self.scratch_cl_tree)?;
                        self.trees_i.prepare(self.blk_i.num_types);
                        self.hdr_parser.phase = CompressedHeaderPhase::TreesI { ntrees_d: ntd, parser: PrefixCodeParser::new(704) };
                    }
                    CompressedHeaderPhase::TreesI { ntrees_d, parser } => {
                        let ntd = *ntrees_d;
                        let target = self.blk_i.num_types;
                        Self::step_prefix_trees(br, &mut self.trees_i, target, 704, parser, &mut self.scratch_lens, &mut self.scratch_cl_tree)?;
                        let dist_alpha = 16 + self.ndirect + (48usize << self.npostfix);
                        self.trees_d.prepare(ntd);
                        self.hdr_parser.phase = CompressedHeaderPhase::TreesD { ntrees_d: ntd, dist_alpha, parser: PrefixCodeParser::new(dist_alpha) };
                    }
                    CompressedHeaderPhase::TreesD { ntrees_d, dist_alpha, parser } => {
                        let (ntd, da) = (*ntrees_d, *dist_alpha);
                        Self::step_prefix_trees(br, &mut self.trees_d, ntd, da, parser, &mut self.scratch_lens, &mut self.scratch_cl_tree)?;
                        self.hdr_parser = CompressedHeaderParser::new();
                        return Ok(());
                    }
                }
            }
        })();
        if res.is_err() {
            self.hdr_parser.bytes_consumed = self.hdr_parser.bytes_consumed.saturating_add(br.byte_pos.saturating_sub(start_pos));
        }
        res
    }
    fn step_prefix_trees(
        br: &mut BitReader<'_>, trees: &mut PrefixTreeGroup, target: usize, alphabet: usize, parser: &mut PrefixCodeParser, scratch_lens: &mut Vec<u8>, scratch_cl_tree: &mut PrefixTree,
    ) -> Result<(), BrReadErr> {
        while trees.len < target {
            let idx = trees.len;
            parser.step(br, &mut GroupSlotSink(trees, idx), scratch_lens, scratch_cl_tree)?;
            trees.len += 1;
            if trees.len < target {
                *parser = PrefixCodeParser::new(alphabet);
            }
        }
        Ok(())
    }
    #[inline(always)]
    fn decode_br_dist_code(br: &mut BitReader<'_>, dcode: usize, ndirect: usize, npostfix: u8, dist_ring: &[usize; 4], dist_idx: usize) -> Result<(usize, bool), BrReadErr> {
        if dcode < 16 {
            let r_idx = (dist_idx.wrapping_sub(usize::from(DIST_SHORT_RING_IDX.0[dcode]))) & 3;
            let val = (dist_ring[r_idx] as i64) + i64::from(DIST_SHORT_DELTA.0[dcode]);
            if val <= 0 {
                return Err(BrReadErr::Codec(CE::InvalidData));
            }
            Ok((val as usize, dcode != 0))
        } else if dcode < 16 + ndirect {
            Ok((dcode - 15, true))
        } else {
            let adj = dcode - 16 - ndirect;
            let ndistbits = 1 + (adj >> (usize::from(npostfix) + 1));
            if ndistbits > 24 {
                return Err(BrReadErr::Codec(CE::InvalidData));
            }
            let extra = br.read_bits(ndistbits as u8)? as usize;
            let hcode = adj >> usize::from(npostfix);
            let lcode = adj & ((1usize << npostfix) - 1);
            let offset = ((2 + (hcode & 1)) << ndistbits) - 4;
            Ok((((offset + extra) << usize::from(npostfix)) + lcode + ndirect + 1, true))
        }
    }
    #[inline(always)]
    fn decode_iac_codes(br: &mut BitReader<'_>, iac: usize) -> Result<(usize, usize, bool), BrReadErr> {
        let group = iac >> 6;
        if group >= 11 {
            return Err(BrReadErr::Codec(CE::InvalidData));
        }
        let ins_code = usize::from(INSERT_RANGE_LUT[group]) + ((iac >> 3) & 7);
        let copy_code = usize::from(COPY_RANGE_LUT[group]) + (iac & 7);
        let ins_len = (u32::from(INSERT_BASE.0[ins_code]) + br.read_bits(INSERT_EXTRA.0[ins_code])?) as usize;
        let copy_len = (u32::from(COPY_BASE.0[copy_code]) + br.read_bits(COPY_EXTRA.0[copy_code])?) as usize;
        Ok((ins_len, copy_len, group < 2))
    }
    #[inline(always)]
    fn decode_next_cmd(&mut self, br: &mut BitReader<'_>) -> Result<(), BrReadErr> {
        let saved = br.save();
        let saved_blk = (self.blk_i.cur_type, self.blk_i.prev_type, self.blk_i.rem_len);
        let res = (|| -> Result<(), BrReadErr> {
            if self.blk_i.rem_len == 0 {
                self.blk_i.switch_block(br)?;
            }
            if br.nbits < 48 {
                br.refill();
            }
            let iac = usize::from(self.trees_i.decode(self.blk_i.cur_type, br)?);
            let (ins_len, copy_len, use_dist0) = Self::decode_iac_codes(br, iac)?;
            self.blk_i.rem_len -= 1;
            self.insert_rem = ins_len;
            self.copy_len = copy_len;
            self.use_dist0 = use_dist0;
            Ok(())
        })();
        if res.is_err() {
            br.restore(saved);
            (self.blk_i.cur_type, self.blk_i.prev_type, self.blk_i.rem_len) = saved_blk;
        }
        res
    }
    #[inline(always)]
    fn decode_next_dist(&mut self, br: &mut BitReader<'_>, max_dist: usize) -> Result<usize, BrReadErr> {
        if self.use_dist0 {
            return Ok(self.dist_ring[self.dist_idx]);
        }
        let saved = br.save();
        let saved_blk = (self.blk_d.cur_type, self.blk_d.prev_type, self.blk_d.rem_len);
        let res = (|| -> Result<usize, BrReadErr> {
            if self.blk_d.rem_len == 0 {
                self.blk_d.switch_block(br)?;
            }
            if br.nbits < 40 {
                br.refill();
            }
            let dctx = self.copy_len.saturating_sub(2).min(3);
            let tree_idx = usize::from(self.cmap_d[self.blk_d.cur_type * 4 + dctx]);
            let dcode = usize::from(self.trees_d.decode(tree_idx, br)?);
            let (dist, push) = Self::decode_br_dist_code(br, dcode, self.ndirect, self.npostfix, &self.dist_ring, self.dist_idx)?;
            self.blk_d.rem_len -= 1;
            if push && dist <= max_dist {
                self.push_dist_ring(dist);
            }
            Ok(dist)
        })();
        if res.is_err() {
            br.restore(saved);
            (self.blk_d.cur_type, self.blk_d.prev_type, self.blk_d.rem_len) = saved_blk;
        }
        res
    }
    #[inline(always)]
    fn update_prev(&mut self, slice: &[u8]) {
        let n = slice.len();
        if n >= 2 {
            (self.prev2, self.prev1) = (slice[n - 2], slice[n - 1]);
        } else if n == 1 {
            (self.prev2, self.prev1) = (self.prev1, slice[0]);
        }
    }
    #[inline(always)]
    fn max_back_dist(&self, out_pos: usize) -> usize {
        let frame_avail = self.ring.total_written.saturating_add(out_pos as u64);
        let avail = if let Some(ref d) = self.dict { frame_avail.saturating_add(d.as_bytes().len() as u64) } else { frame_avail };
        avail.min(self.window_size as u64) as usize
    }
    #[inline(always)]
    fn copy_match_out(ring: &RingWindow, dict: &[u8], out_pos: usize, dist: usize, len: usize, output: &mut [u8]) {
        super::copy_match_with_dict(ring, dict, 0, out_pos, dist, len, output);
    }
    #[inline]
    fn decode_literals_single(&mut self, br: &mut BitReader<'_>, output: &mut [u8], out_pos: &mut usize) -> Result<bool, BrReadErr> {
        let avail_out = output.len() - *out_pos;
        if avail_out == 0 {
            return Ok(false);
        }
        if self.meta_rem == 0 {
            return Err(BrReadErr::Codec(CE::InvalidData));
        }
        let max_run = self.insert_rem.min(avail_out).min(self.meta_rem);
        let dst = &mut output[*out_pos..*out_pos + max_run];
        if let Some(sym) = self.trees_l.single_sym(0) {
            dst.fill(sym as u8);
            *out_pos += max_run;
            self.insert_rem -= max_run;
            self.meta_rem -= max_run;
            return Ok(self.insert_rem == 0);
        }
        let mut produced_run = 0usize;
        let mut err: Option<BrReadErr> = None;
        {
            if let Some((fast, fast_mask)) = self.trees_l.fast_slice_if_no_sub(0) {
                produced_run = Self::decode_fast_literals_4x(br, fast, fast_mask, &mut dst[..max_run]);
            }
            while produced_run < max_run {
                match self.trees_l.decode(0, br) {
                    Ok(sym) => {
                        dst[produced_run] = sym as u8;
                        produced_run += 1;
                    }
                    Err(e) => {
                        err = Some(e);
                        break;
                    }
                }
            }
        }
        if produced_run > 0 {
            *out_pos += produced_run;
            self.insert_rem -= produced_run;
            self.meta_rem -= produced_run;
        }
        if let Some(e) = err {
            return Err(e);
        }
        Ok(self.insert_rem == 0)
    }
    #[inline]
    fn decode_literals_multi(&mut self, br: &mut BitReader<'_>, output: &mut [u8], out_pos: &mut usize) -> Result<bool, BrReadErr> {
        // Multi-tree context-modeled literals: hoist block-type state and cmap row across the run.
        while self.insert_rem > 0 {
            let avail_out = output.len() - *out_pos;
            if avail_out == 0 {
                return Ok(false);
            }
            if self.meta_rem == 0 {
                return Err(BrReadErr::Codec(CE::InvalidData));
            }
            if self.blk_l.rem_len == 0 {
                let saved = br.save();
                let saved_blk = (self.blk_l.cur_type, self.blk_l.prev_type, self.blk_l.rem_len);
                if let Err(e) = self.blk_l.switch_block(br) {
                    br.restore(saved);
                    (self.blk_l.cur_type, self.blk_l.prev_type, self.blk_l.rem_len) = saved_blk;
                    return Err(e);
                }
            }
            let cur_type = self.blk_l.cur_type;
            let mode = self.ctx_modes[cur_type];
            let cmap_base = cur_type * 64;
            let run = self.insert_rem.min(avail_out).min(self.meta_rem).min(self.blk_l.rem_len as usize);
            let mut prev1 = self.prev1;
            let mut prev2 = self.prev2;
            let mut op = *out_pos;
            let mut produced_run = 0usize;
            let mut err: Option<BrReadErr> = None;
            {
                let cmap_row = &self.cmap_l[cmap_base..cmap_base + 64];
                let trees = &self.trees_l;
                while produced_run < run {
                    if br.nbits < 30 {
                        br.refill();
                    }
                    let ctx = lit_context(mode, prev1, prev2);
                    let tree_idx = usize::from(cmap_row[ctx]);
                    match trees.decode(tree_idx, br) {
                        Ok(sym) => {
                            let b = sym as u8;
                            output[op] = b;
                            op += 1;
                            prev2 = prev1;
                            prev1 = b;
                            produced_run += 1;
                        }
                        Err(e) => {
                            err = Some(e);
                            break;
                        }
                    }
                }
            }
            if produced_run > 0 {
                *out_pos = op;
                self.prev1 = prev1;
                self.prev2 = prev2;
                self.blk_l.rem_len -= produced_run as u32;
                self.insert_rem -= produced_run;
                self.meta_rem -= produced_run;
            }
            if let Some(e) = err {
                return Err(e);
            }
        }
        Ok(true)
    }
    #[inline]
    fn decode_literals_fast(&mut self, br: &mut BitReader<'_>, output: &mut [u8], out_pos: &mut usize) -> Result<bool, BrReadErr> {
        if self.blk_l.num_types == 1 && self.trees_l.len == 1 {
            let start_out = *out_pos;
            let res = self.decode_literals_single(br, output, out_pos);
            if *out_pos > start_out {
                self.update_prev(&output[start_out..*out_pos]);
            }
            return res;
        }
        self.decode_literals_multi(br, output, out_pos)
    }
    #[inline]
    fn run_compressed_loop(&mut self, br: &mut BitReader<'_>, output: &mut [u8], out_pos: &mut usize) -> Result<(BrDecState, bool), CE> {
        if self.blk_l.num_types == 1 && self.trees_l.len == 1 {
            let start_out = *out_pos;
            let res = self.run_compressed_loop_impl::<true>(br, output, out_pos);
            if *out_pos > start_out {
                self.update_prev(&output[start_out..*out_pos]);
            }
            return res;
        }
        self.run_compressed_loop_impl::<false>(br, output, out_pos)
    }
    #[inline]
    fn run_compressed_loop_impl<const SINGLE_TREE: bool>(&mut self, br: &mut BitReader<'_>, output: &mut [u8], out_pos: &mut usize) -> Result<(BrDecState, bool), CE> {
        while self.meta_rem > 0 {
            // 1. Decode command
            match self.decode_next_cmd(br) {
                Ok(()) => {}
                Err(BrReadErr::NeedMore) => return Ok((BrDecState::CompressedCmd, true)),
                Err(BrReadErr::Codec(e)) => return Err(e),
            }
            // 2. Decode literals
            if self.insert_rem > 0 {
                let lit_res = if SINGLE_TREE { self.decode_literals_single(br, output, out_pos) } else { self.decode_literals_multi(br, output, out_pos) };
                match lit_res {
                    Ok(true) => {}
                    Ok(false) => return Ok((BrDecState::CompressedLiterals, false)),
                    Err(BrReadErr::NeedMore) => return Ok((BrDecState::CompressedLiterals, true)),
                    Err(BrReadErr::Codec(e)) => return Err(e),
                }
                if self.meta_rem == 0 {
                    return Ok((BrDecState::CompressedCmd, false));
                }
            }
            // 3. Decode distance
            let max_dist = self.max_back_dist(*out_pos);
            let dist = match self.decode_next_dist(br, max_dist) {
                Ok(d) => d,
                Err(BrReadErr::NeedMore) => return Ok((BrDecState::CompressedDist, true)),
                Err(BrReadErr::Codec(e)) => return Err(e),
            };
            // 4. Execute copy or static dictionary word
            let avail_out = output.len() - *out_pos;
            if dist <= max_dist {
                let clen = self.copy_len;
                bail_if!(clen > self.meta_rem, CE::InvalidData);
                let take = clen.min(avail_out);
                if take > 0 {
                    let dict_bytes = self.dict.as_ref().map_or(&[][..], BrotliSharedDictionary::as_bytes);
                    Self::copy_match_out(&self.ring, dict_bytes, *out_pos, dist, take, output);
                    if !SINGLE_TREE {
                        self.update_prev(&output[*out_pos..*out_pos + take]);
                    }
                    *out_pos += take;
                    self.meta_rem -= take;
                }
                self.copy_len = clen - take;
                if self.copy_len == 0 {
                    continue;
                }
                self.copy_dist = dist;
                return Ok((BrDecState::CompressedCopy, false));
            } else {
                let mut tmp = [0u8; 64];
                let tlen = Self::resolve_dict_word(dist, max_dist, self.copy_len, self.meta_rem, &mut tmp)?;
                let take = tlen.min(avail_out);
                if take > 0 {
                    output[*out_pos..*out_pos + take].copy_from_slice(&tmp[..take]);
                    if !SINGLE_TREE {
                        self.update_prev(&output[*out_pos..*out_pos + take]);
                    }
                    *out_pos += take;
                    self.meta_rem -= take;
                }
                if take == tlen {
                    continue;
                }
                self.dict_buf = tmp;
                self.dict_pos = take;
                self.dict_len = tlen;
                return Ok((BrDecState::CompressedDictEmit, false));
            }
        }
        Ok((BrDecState::CompressedCmd, false))
    }
    #[cold]
    #[inline(never)]
    fn resolve_dict_word(dist: usize, max_dist: usize, clen: usize, meta_rem: usize, tmp: &mut [u8; 64]) -> Result<usize, CE> {
        bail_if!(!(DICT_MIN_LEN..=DICT_MAX_LEN).contains(&clen), CE::InvalidData);
        let word_id = dist - max_dist - 1;
        let nbits = DICT_SIZE_BITS[clen];
        let nwords = 1usize << nbits;
        let word_idx = word_id & (nwords - 1);
        let transform_id = word_id >> nbits;
        bail_if!(transform_id >= TRANSFORMS.0.len(), CE::InvalidData);
        let off = DICT_OFFSETS.0[clen] as usize + word_idx * clen;
        let tlen = apply_dict_transform(&DICT_DATA[off..off + clen], transform_id, tmp)?;
        bail_if!(tlen > meta_rem, CE::InvalidData);
        Ok(tlen)
    }
    #[inline]
    fn decode_fast_literals_4x(br: &mut BitReader<'_>, fast: &[u16], fast_mask: usize, dst: &mut [u8]) -> usize {
        let mut p = 0usize;
        let mut bits = br.bits;
        let mut nbits = br.nbits;
        while p + 4 <= dst.len() {
            if nbits < 36 {
                br.bits = bits;
                br.nbits = nbits;
                br.refill();
                bits = br.bits;
                nbits = br.nbits;
                if nbits < 36 {
                    break;
                }
            }
            let bits0 = bits;
            let e0 = fast[(bits as usize) & fast_mask];
            let l0 = (e0 >> 11) as u8;
            bits >>= l0;
            let e1 = fast[(bits as usize) & fast_mask];
            let l1 = (e1 >> 11) as u8;
            bits >>= l1;
            let e2 = fast[(bits as usize) & fast_mask];
            let l2 = (e2 >> 11) as u8;
            bits >>= l2;
            let e3 = fast[(bits as usize) & fast_mask];
            let l3 = (e3 >> 11) as u8;
            bits >>= l3;
            if ((e0 | e1 | e2 | e3) & BR_SUB_FLAG) != 0 || l0 == 0 || l1 == 0 || l2 == 0 || l3 == 0 {
                bits = bits0;
                break;
            }
            nbits -= l0 + l1 + l2 + l3;
            dst[p..p + 4].copy_from_slice(&[e0 as u8, e1 as u8, e2 as u8, e3 as u8]);
            p += 4;
        }
        br.bits = bits;
        br.nbits = nbits;
        p
    }
    #[inline(always)]
    fn decode_fast_no_sub(br: &mut BitReader<'_>, tbl: &[u16], mask: usize) -> Result<usize, BrReadErr> {
        let entry = tbl[(br.bits as usize) & mask];
        let len = (entry >> 11) as u8;
        if len == 0 || br.nbits < len {
            return Err(if len == 0 { BrReadErr::Codec(CE::InvalidData) } else { BrReadErr::NeedMore });
        }
        br.bits >>= len;
        br.nbits -= len;
        Ok(usize::from(entry & 0x07FF))
    }
    #[inline]
    fn run_compressed_oneshot<const SINGLE_TREE: bool>(&mut self, br: &mut BitReader<'_>, output: &mut [u8], out_pos: &mut usize) -> Result<(), BrReadErr> {
        let mut op = *out_pos;
        let mut meta_rem = self.meta_rem;
        let (win_size, ndirect, npostfix) = (self.window_size, self.ndirect, self.npostfix);
        let (mut dist_ring, mut dist_idx) = (self.dist_ring, self.dist_idx);
        let (mut prev1, mut prev2, mode) = if SINGLE_TREE { (0, 0, 0) } else { (self.prev1, self.prev2, self.ctx_modes[0]) };
        let (trees_l, trees_i, trees_d) = (&self.trees_l, &self.trees_i, &self.trees_d);
        let (cmap_l, cmap_d) = (if SINGLE_TREE { &[][..] } else { &self.cmap_l[..64] }, if SINGLE_TREE { &[][..] } else { &self.cmap_d[..4] });
        let l_single = trees_l.single_sym(0);
        let (l_fast, l_fast_mask) = trees_l.fast_slice(0);
        let l_has_fast = !l_fast.is_empty();
        let i_fast = trees_i.fast_slice_if_no_sub(0);
        let i_single = trees_i.single_sym(0);
        let d_fast = if SINGLE_TREE { trees_d.fast_slice_if_no_sub(0) } else { None };
        let d_single = if SINGLE_TREE { trees_d.single_sym(0) } else { None };
        while meta_rem > 0 {
            if br.nbits < 48 {
                br.refill();
            }
            let iac = if let Some((tbl, mask)) = i_fast {
                Self::decode_fast_no_sub(br, tbl, mask)?
            } else if let Some(s) = i_single {
                usize::from(s)
            } else {
                usize::from(trees_i.decode(0, br)?)
            };
            let (ins_len, copy_len, use_dist0) = Self::decode_iac_codes(br, iac)?;
            if ins_len > 0 {
                if ins_len > meta_rem {
                    return Err(BrReadErr::Codec(CE::InvalidData));
                }
                let dst = &mut output[op..op + ins_len];
                if SINGLE_TREE {
                    if let Some(sym) = l_single {
                        dst.fill(sym as u8);
                    } else {
                        let mut p = 0usize;
                        while p < ins_len {
                            if l_has_fast && ins_len - p >= 4 {
                                p += Self::decode_fast_literals_4x(br, l_fast, l_fast_mask, &mut dst[p..]);
                                if p >= ins_len {
                                    break;
                                }
                            }
                            dst[p] = trees_l.decode(0, br)? as u8;
                            p += 1;
                        }
                    }
                } else {
                    for slot in dst.iter_mut() {
                        if br.nbits < 30 {
                            br.refill();
                        }
                        let b = trees_l.decode(usize::from(cmap_l[lit_context(mode, prev1, prev2)]), br)? as u8;
                        (*slot, prev2, prev1) = (b, prev1, b);
                    }
                }
                op += ins_len;
                meta_rem -= ins_len;
                if meta_rem == 0 {
                    break;
                }
            }
            let max_dist = op.min(win_size);
            let dist = if use_dist0 {
                dist_ring[dist_idx]
            } else {
                if br.nbits < 40 {
                    br.refill();
                }
                let dcode = if SINGLE_TREE {
                    if let Some((tbl, mask)) = d_fast {
                        Self::decode_fast_no_sub(br, tbl, mask)?
                    } else if let Some(s) = d_single {
                        usize::from(s)
                    } else {
                        usize::from(trees_d.decode(0, br)?)
                    }
                } else {
                    let dtree_idx = usize::from(cmap_d[copy_len.saturating_sub(2).min(3)]);
                    usize::from(trees_d.decode(dtree_idx, br)?)
                };
                let (d, push) = Self::decode_br_dist_code(br, dcode, ndirect, npostfix, &dist_ring, dist_idx)?;
                if push && d <= max_dist {
                    dist_idx = (dist_idx + 1) & 3;
                    dist_ring[dist_idx] = d;
                }
                d
            };
            let written = if dist <= max_dist {
                if copy_len > meta_rem {
                    return Err(BrReadErr::Codec(CE::InvalidData));
                }
                if copy_len > 0 {
                    super::copy_match_in_output(output, op, dist, copy_len);
                }
                copy_len
            } else {
                let mut tmp = [0u8; 64];
                let tlen = Self::resolve_dict_word(dist, max_dist, copy_len, meta_rem, &mut tmp).map_err(BrReadErr::Codec)?;
                output[op..op + tlen].copy_from_slice(&tmp[..tlen]);
                tlen
            };
            if written > 0 {
                if !SINGLE_TREE {
                    if written >= 2 {
                        (prev2, prev1) = (output[op + written - 2], output[op + written - 1]);
                    } else {
                        (prev2, prev1) = (prev1, output[op]);
                    }
                }
                op += written;
                meta_rem -= written;
            }
        }
        let start_out = *out_pos;
        (*out_pos, self.meta_rem, self.dist_ring, self.dist_idx) = (op, 0, dist_ring, dist_idx);
        if SINGLE_TREE {
            if op > start_out && !self.is_last {
                self.update_prev(&output[start_out..op]);
            }
        } else {
            (self.prev1, self.prev2) = (prev1, prev2);
        }
        Ok(())
    }
    #[inline(always)]
    fn finish_oneshot(state: &mut BrDecState, br: &BitReader<'_>) -> Result<bool, BrReadErr> {
        if br.bytes_unread() > 0 {
            return Err(BrReadErr::Codec(CE::InvalidData));
        }
        *state = BrDecState::Done;
        Ok(true)
    }
    #[inline(never)]
    fn decode_prefix_tree_oneshot(br: &mut BitReader<'_>, alphabet: usize, trees: &mut PrefixTreeGroup) -> Result<(), BrReadErr> {
        let sym_bits = (usize::BITS - (alphabet - 1).leading_zeros()) as u8;
        if br.nbits < 48 {
            br.refill();
        }
        if br.nbits < 2 {
            return Err(BrReadErr::NeedMore);
        }
        let hskip = (br.bits & 3) as usize;
        if hskip == 1 {
            if br.nbits < 4 {
                return Err(BrReadErr::NeedMore);
            }
            let nsym = (((br.bits >> 2) & 3) as usize) + 1;
            let need = 4 + sym_bits * (nsym as u8) + u8::from(nsym == 4);
            let mut syms = [0u16; 4];
            let tree_select;
            if br.nbits >= need {
                let mut bits = br.bits >> 4;
                let mask = (1u64 << sym_bits) - 1;
                for i in 0..nsym {
                    let s = (bits & mask) as usize;
                    if s >= alphabet || syms[..i].contains(&(s as u16)) {
                        return Err(BrReadErr::Codec(CE::InvalidData));
                    }
                    syms[i] = s as u16;
                    bits >>= sym_bits;
                }
                tree_select = if nsym == 4 { (bits & 1) as u32 } else { 0 };
                br.bits >>= need;
                br.nbits -= need;
            } else {
                br.bits >>= 4;
                br.nbits -= 4;
                for i in 0..nsym {
                    let s = br.read_bits(sym_bits)? as usize;
                    if s >= alphabet || syms[..i].contains(&(s as u16)) {
                        return Err(BrReadErr::Codec(CE::InvalidData));
                    }
                    syms[i] = s as u16;
                }
                tree_select = if nsym == 4 { br.read_bits(1)? } else { 0 };
            }
            if nsym == 1 {
                trees.set_single(0, syms[0]);
            } else {
                trees.build_simple_into(0, &syms, nsym, tree_select);
            }
            return Ok(());
        }
        // Single-pass complex prefix code decode directly into stack `nz_packed` + `bl_count`,
        // eliminating intermediate `scratch_lens` writes/zero-fills and double-scanning.
        br.bits >>= 2;
        br.nbits -= 2;
        let mut cl_lens = [0u8; 18];
        let mut space = 32i32;
        let mut num_cl_syms = 0usize;
        let mut single_cl = 0u8;
        let mut idx = hskip;
        while idx < 18 && space > 0 {
            if br.nbits < 4 {
                br.refill();
            }
            if br.nbits == 0 {
                return Err(BrReadErr::NeedMore);
            }
            let (v, nb) = CL_FIXED_LUT[(br.bits & 0x0F) as usize];
            if br.nbits < nb {
                return Err(BrReadErr::NeedMore);
            }
            br.bits >>= nb;
            br.nbits -= nb;
            let cl_sym = usize::from(CL_CODE_ORDER[idx]);
            idx += 1;
            cl_lens[cl_sym] = v;
            if v != 0 {
                space -= 32 >> v;
                num_cl_syms += 1;
                single_cl = cl_sym as u8;
            }
        }
        if num_cl_syms == 0 || (num_cl_syms > 1 && space != 0) {
            return Err(BrReadErr::Codec(CE::InvalidData));
        }
        let mut cl_fast = [0u16; 32];
        let mut cl_mask = 0usize;
        if num_cl_syms > 1 {
            let mut bl_count = [0u16; 6];
            let mut max_cl = 0usize;
            for &l in &cl_lens {
                if l != 0 {
                    bl_count[usize::from(l)] += 1;
                    max_cl = max_cl.max(usize::from(l));
                }
            }
            let mut next_code = [0u16; 6];
            let mut code = 0u16;
            for b in 1..=max_cl {
                code = (code + bl_count[b - 1]) << 1;
                next_code[b] = code;
            }
            let cl_size = 1usize << max_cl;
            cl_mask = cl_size - 1;
            for (sym, &len) in cl_lens.iter().enumerate() {
                if len != 0 {
                    let l = usize::from(len);
                    let rev = usize::from(bit_rev_u16(next_code[l], len));
                    next_code[l] += 1;
                    let entry = (u16::from(len) << 11) | (sym as u16);
                    let step = 1usize << l;
                    let mut p = rev;
                    while p < cl_size {
                        cl_fast[p] = entry;
                        p += step;
                    }
                }
            }
        }
        let mut nz_packed = [0u16; 704];
        let mut bl_count = [0u16; 16];
        let (mut non_zero, mut max_bits) = (0usize, 0u8);
        let (mut cur_sym, mut cur_prev, mut cur_rep, mut cur_rcl, mut cur_space) = (0usize, 8u8, 0usize, 0u8, 32768i32);
        let (mut bits, mut nbits) = (br.bits, br.nbits);
        while cur_sym < alphabet && cur_space > 0 {
            let code = if num_cl_syms == 1 {
                u16::from(single_cl)
            } else {
                if nbits < 8 {
                    (br.bits, br.nbits) = (bits, nbits);
                    br.refill();
                    (bits, nbits) = (br.bits, br.nbits);
                }
                let entry = cl_fast[(bits as usize) & cl_mask];
                let bl = (entry >> 11) as u8;
                if bl == 0 || nbits < bl {
                    (br.bits, br.nbits) = (bits, nbits);
                    return Err(if bl == 0 { BrReadErr::Codec(CE::InvalidData) } else { BrReadErr::NeedMore });
                }
                (bits, nbits) = (bits >> bl, nbits - bl);
                entry & 0x7FF
            };
            if code < 16 {
                let l = code as u8;
                if l != 0 {
                    cur_prev = l;
                    cur_space -= 32768 >> l;
                    bl_count[usize::from(l)] += 1;
                    max_bits = max_bits.max(l);
                    nz_packed[non_zero] = ((cur_sym as u16) << 4) | u16::from(l);
                    non_zero += 1;
                }
                cur_sym += 1;
                cur_rep = 0;
            } else {
                let is_16 = code == 16;
                let need = if is_16 { 2u8 } else { 3u8 };
                if nbits < need {
                    (br.bits, br.nbits) = (bits, nbits);
                    br.refill();
                    (bits, nbits) = (br.bits, br.nbits);
                    if nbits < need {
                        return Err(BrReadErr::NeedMore);
                    }
                }
                let extra = (bits & ((1u64 << need) - 1)) as usize;
                (bits, nbits) = (bits >> need, nbits - need);
                let (target_rcl, shift) = if is_16 { (cur_prev, 2u32) } else { (0u8, 3u32) };
                if cur_rcl != target_rcl {
                    cur_rep = 0;
                    cur_rcl = target_rcl;
                }
                let old_repeat = cur_rep;
                if cur_rep > 0 {
                    cur_rep = (cur_rep - 2) << shift;
                }
                cur_rep = cur_rep.checked_add(extra + 3).ok_or(BrReadErr::Codec(CE::InvalidData))?;
                let delta = cur_rep.saturating_sub(old_repeat);
                if cur_sym + delta > alphabet {
                    (br.bits, br.nbits) = (bits, nbits);
                    return Err(BrReadErr::Codec(CE::InvalidData));
                }
                if is_16 {
                    let cost = (32768i32 >> cur_prev).checked_mul(delta as i32).ok_or(BrReadErr::Codec(CE::InvalidData))?;
                    cur_space -= cost;
                    if cur_space < 0 {
                        (br.bits, br.nbits) = (bits, nbits);
                        return Err(BrReadErr::Codec(CE::InvalidData));
                    }
                    bl_count[usize::from(cur_prev)] += delta as u16;
                    max_bits = max_bits.max(cur_prev);
                    let l_u16 = u16::from(cur_prev);
                    for s in cur_sym..cur_sym + delta {
                        nz_packed[non_zero] = ((s as u16) << 4) | l_u16;
                        non_zero += 1;
                    }
                }
                cur_sym += delta;
            }
        }
        (br.bits, br.nbits) = (bits, nbits);
        if cur_space != 0 {
            return Err(BrReadErr::Codec(CE::InvalidData));
        }
        let mut next_code = [0u16; 16];
        let mut code = 0u16;
        for b in 1..=usize::from(max_bits) {
            code = code.wrapping_add(bl_count[b - 1]) << 1;
            next_code[b] = code;
        }
        trees.build_from_packed_into(0, max_bits, &nz_packed[..non_zero], next_code).map_err(BrReadErr::Codec)
    }
    #[inline(always)]
    fn finish_block_drive(&self, state: &mut BrDecState, br: &BitReader<'_>) -> Result<Option<DriveStep>, CE> {
        if self.is_last {
            bail_if!(br.bytes_unread() > 0, CE::InvalidData);
            *state = BrDecState::Done;
            return Ok(Some(DriveStep::Done));
        }
        *state = BrDecState::MetaHeader;
        Ok(None)
    }
    fn try_decode_oneshot(&mut self, state: &mut BrDecState, br: &mut BitReader<'_>, output: &mut [u8], out_pos: &mut usize, max_window_bytes: usize) -> Result<bool, BrReadErr> {
        self.parse_wbits(br, max_window_bytes)?;
        *state = BrDecState::MetaHeader;
        loop {
            let next = self.parse_meta_header(br)?;
            match next {
                BrDecState::Done => return Self::finish_oneshot(state, br),
                BrDecState::MetadataSkip => {
                    br.rewind_unused_bytes();
                    let avail = br.src.len() - br.byte_pos;
                    if avail < self.skip_rem {
                        return Err(BrReadErr::NeedMore);
                    }
                    br.byte_pos += self.skip_rem;
                    self.skip_rem = 0;
                    if self.is_last {
                        return Self::finish_oneshot(state, br);
                    }
                }
                BrDecState::Uncompressed => {
                    if self.meta_rem > output.len() - *out_pos {
                        *state = BrDecState::Uncompressed;
                        return Ok(false);
                    }
                    br.rewind_unused_bytes();
                    let avail = br.src.len() - br.byte_pos;
                    if avail < self.meta_rem {
                        return Err(BrReadErr::NeedMore);
                    }
                    let take = self.meta_rem;
                    self.copy_uncompressed_bytes(br, output, out_pos, take);
                    if self.is_last {
                        return Self::finish_oneshot(state, br);
                    }
                }
                BrDecState::CompressedHeader => {
                    if self.meta_rem > output.len() - *out_pos {
                        self.start_compressed_header();
                        *state = BrDecState::CompressedHeader;
                        return Ok(false);
                    }
                    // Fast single-block-type, single-tree header path (13 bits: 3x nbltypes=1, npostfix, ndirect, ctx_mode, ntrees_l=1, ntrees_d=1).
                    if self.try_consume_single_tree_header_bits(br).is_some() {
                        (self.blk_l.num_types, self.blk_i.num_types, self.blk_d.num_types) = (1, 1, 1);
                        for trees in [&mut self.trees_l, &mut self.trees_i, &mut self.trees_d] {
                            trees.prepare(1);
                            trees.len = 1;
                        }
                        let start_pos = br.byte_pos;
                        Self::decode_prefix_tree_oneshot(br, 256, &mut self.trees_l)?;
                        Self::decode_prefix_tree_oneshot(br, 704, &mut self.trees_i)?;
                        let dist_alpha = 16 + self.ndirect + (48usize << self.npostfix);
                        Self::decode_prefix_tree_oneshot(br, dist_alpha, &mut self.trees_d)?;
                        if br.byte_pos.saturating_sub(start_pos) > MAX_HEADER_BUF {
                            return Err(BrReadErr::Codec(CE::InvalidData));
                        }
                        self.run_compressed_oneshot::<true>(br, output, out_pos)?;
                    } else {
                        self.start_compressed_header();
                        self.parse_compressed_header(br)?;
                        if self.blk_l.num_types == 1 && self.blk_i.num_types == 1 && self.blk_d.num_types == 1 && self.trees_l.len == 1 && self.trees_d.len == 1 {
                            self.run_compressed_oneshot::<true>(br, output, out_pos)?;
                        } else if self.blk_l.num_types == 1 && self.blk_i.num_types == 1 && self.blk_d.num_types == 1 {
                            self.run_compressed_oneshot::<false>(br, output, out_pos)?;
                        } else {
                            let (next_state, need_more) = self.run_compressed_loop(br, output, out_pos).map_err(BrReadErr::Codec)?;
                            if need_more {
                                return Err(BrReadErr::NeedMore);
                            }
                            if !matches!(next_state, BrDecState::CompressedCmd) || self.meta_rem != 0 {
                                *state = next_state;
                                return Ok(false);
                            }
                        }
                    }
                    if self.is_last {
                        br.align_to_byte_zero()?;
                        return Self::finish_oneshot(state, br);
                    }
                }
                other => {
                    *state = other;
                    return Ok(false);
                }
            }
        }
    }
    fn drive(&mut self, state: &mut BrDecState, br: &mut BitReader<'_>, output: &mut [u8], out_pos: &mut usize, max_window_bytes: usize) -> Result<DriveStep, CE> {
        let res: Result<DriveStep, BrReadErr> = (|| loop {
            match *state {
                BrDecState::StreamHeader => {
                    self.parse_wbits(br, max_window_bytes)?;
                    *state = BrDecState::MetaHeader;
                }
                BrDecState::MetaHeader => {
                    *state = self.parse_meta_header(br)?;
                    if *state == BrDecState::CompressedHeader {
                        self.start_compressed_header();
                    } else if *state == BrDecState::Done {
                        if br.bytes_unread() > 0 {
                            return Err(BrReadErr::Codec(CE::InvalidData));
                        }
                        return Ok(DriveStep::Done);
                    }
                }
                BrDecState::MetadataSkip => {
                    if self.skip_rem == 0 {
                        if let Some(done) = self.finish_block_drive(state, br).map_err(BrReadErr::Codec)? {
                            return Ok(done);
                        }
                        continue;
                    }
                    br.rewind_unused_bytes();
                    let avail = br.src.len() - br.byte_pos;
                    if avail == 0 {
                        return Ok(DriveStep::NeedMore);
                    }
                    let take = avail.min(self.skip_rem);
                    br.byte_pos += take;
                    self.skip_rem -= take;
                }
                BrDecState::Uncompressed => {
                    if self.meta_rem == 0 {
                        if let Some(done) = self.finish_block_drive(state, br).map_err(BrReadErr::Codec)? {
                            return Ok(done);
                        }
                        continue;
                    }
                    let avail_out = output.len() - *out_pos;
                    if avail_out == 0 {
                        return Ok(DriveStep::OutFull);
                    }
                    br.rewind_unused_bytes();
                    let avail_in = br.src.len() - br.byte_pos;
                    if avail_in == 0 {
                        return Ok(DriveStep::NeedMore);
                    }
                    let take = avail_in.min(self.meta_rem).min(avail_out);
                    self.copy_uncompressed_bytes(br, output, out_pos, take);
                }
                BrDecState::CompressedHeader => match self.parse_compressed_header(br) {
                    Ok(()) => *state = BrDecState::CompressedCmd,
                    Err(BrReadErr::NeedMore) if self.hdr_parser.bytes_consumed >= MAX_HEADER_BUF => return Err(BrReadErr::Codec(CE::InvalidData)),
                    Err(e) => return Err(e),
                },
                BrDecState::CompressedCmd => {
                    if self.meta_rem == 0 {
                        if self.is_last && br.align_to_byte_zero().is_err() {
                            return Err(BrReadErr::Codec(CE::InvalidData));
                        }
                        if let Some(done) = self.finish_block_drive(state, br).map_err(BrReadErr::Codec)? {
                            return Ok(done);
                        }
                        continue;
                    }
                    let (next_state, need_more) = self.run_compressed_loop(br, output, out_pos).map_err(BrReadErr::Codec)?;
                    *state = next_state;
                    if need_more {
                        return Ok(DriveStep::NeedMore);
                    } else if !matches!(*state, BrDecState::CompressedCmd) {
                        return Ok(DriveStep::OutFull);
                    }
                }
                BrDecState::CompressedLiterals => {
                    if !self.decode_literals_fast(br, output, out_pos)? {
                        return Ok(DriveStep::OutFull);
                    }
                    *state = if self.meta_rem == 0 { BrDecState::CompressedCmd } else { BrDecState::CompressedDist };
                }
                BrDecState::CompressedDist => {
                    let max_dist = self.max_back_dist(*out_pos);
                    let dist = self.decode_next_dist(br, max_dist)?;
                    if dist <= max_dist {
                        if self.copy_len > self.meta_rem {
                            return Err(BrReadErr::Codec(CE::InvalidData));
                        }
                        (self.copy_dist, *state) = (dist, BrDecState::CompressedCopy);
                    } else {
                        let mut tmp = [0u8; 64];
                        let tlen = Self::resolve_dict_word(dist, max_dist, self.copy_len, self.meta_rem, &mut tmp).map_err(BrReadErr::Codec)?;
                        (self.dict_buf, self.dict_pos, self.dict_len, *state) = (tmp, 0, tlen, BrDecState::CompressedDictEmit);
                    }
                }
                BrDecState::CompressedCopy => {
                    if self.copy_len == 0 {
                        *state = BrDecState::CompressedCmd;
                        continue;
                    }
                    let avail_out = output.len() - *out_pos;
                    if avail_out == 0 {
                        return Ok(DriveStep::OutFull);
                    }
                    let take = self.copy_len.min(avail_out);
                    let dict_bytes = self.dict.as_ref().map_or(&[][..], BrotliSharedDictionary::as_bytes);
                    BrotliDecInner::copy_match_out(&self.ring, dict_bytes, *out_pos, self.copy_dist, take, output);
                    self.update_prev(&output[*out_pos..*out_pos + take]);
                    (*out_pos, self.copy_len, self.meta_rem) = (*out_pos + take, self.copy_len - take, self.meta_rem - take);
                    if self.copy_len == 0 {
                        *state = BrDecState::CompressedCmd;
                    }
                }
                BrDecState::CompressedDictEmit => {
                    let rem = self.dict_len - self.dict_pos;
                    if rem == 0 {
                        *state = BrDecState::CompressedCmd;
                        continue;
                    }
                    let avail_out = output.len() - *out_pos;
                    if avail_out == 0 {
                        return Ok(DriveStep::OutFull);
                    }
                    let take = rem.min(avail_out);
                    output[*out_pos..*out_pos + take].copy_from_slice(&self.dict_buf[self.dict_pos..self.dict_pos + take]);
                    self.update_prev(&output[*out_pos..*out_pos + take]);
                    (self.dict_pos, self.meta_rem, *out_pos) = (self.dict_pos + take, self.meta_rem - take, *out_pos + take);
                    if self.dict_pos == self.dict_len {
                        *state = BrDecState::CompressedCmd;
                    }
                }
                BrDecState::Done => return Ok(DriveStep::Done),
                BrDecState::Errored(e) => return Err(BrReadErr::Codec(e)),
            }
        })();
        match res {
            Ok(step) => Ok(step),
            Err(BrReadErr::NeedMore) => Ok(DriveStep::NeedMore),
            Err(BrReadErr::Codec(e)) => Err(e),
        }
    }
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum DriveStep {
    Done,
    OutFull,
    NeedMore,
}
/// Pure-Rust, zero-dependency, `no_std` + `alloc` streaming RFC 7932 Brotli decoder
/// with bounded circular history window and full static dictionary + transform support.
///
/// ```rust
/// use marbhttp_body::codec::{BrotliDecoder, BrotliEncoder, StreamCodec};
///
/// let mut enc = BrotliEncoder::new();
/// let mut compressed = [0u8; 64];
/// let p = enc.process(b"hello brotli", &mut compressed, true).unwrap();
/// assert!(enc.is_finished());
///
/// let mut dec = BrotliDecoder::new();
/// let mut plain = [0u8; 64];
/// let d = dec.process(&compressed[..p.produced], &mut plain, true).unwrap();
/// assert!(dec.is_finished());
/// assert_eq!(&plain[..d.produced], b"hello brotli");
/// ```
#[derive(Clone, Debug)]
pub struct BrotliDecoder {
    state: BrDecState,
    max_window_bytes: usize,
    inner: Option<Box<BrotliDecInner>>,
}
const _: () = assert!(core::mem::size_of::<BrotliDecoder>() <= 64);
marbhttp_header_secure::impl_default!(BrotliDecoder => Self::new());
impl BrotliDecoder {
    /// Creates a new streaming RFC 7932 Brotli decoder with the default 16 MiB maximum window.
    #[inline]
    pub fn new() -> Self {
        Self::with_max_window_bytes(DEFAULT_MAX_BROTLI_WINDOW_BYTES)
    }
    /// Creates a new streaming RFC 7932 Brotli decoder enforcing `max_window_bytes` as the upper
    /// bound on stream window allocation.
    #[inline]
    pub fn with_max_window_bytes(max_window_bytes: usize) -> Self {
        Self { state: BrDecState::StreamHeader, max_window_bytes, inner: None }
    }
    /// Returns the configured maximum history window size in bytes.
    #[inline(always)]
    pub const fn max_window_bytes(&self) -> usize {
        self.max_window_bytes
    }
    /// Attaches a reusable [`BrotliSharedDictionary`] for RFC 9842 shared-dictionary decoding.
    #[inline]
    pub fn with_dictionary(mut self, dict: BrotliSharedDictionary) -> Self {
        let inner = ensure_boxed(&mut self.inner, BrotliDecInner::new);
        inner.dict = Some(dict);
        self
    }
    /// Returns the attached [`BrotliSharedDictionary`], if any.
    #[inline(always)]
    pub fn dictionary(&self) -> Option<&BrotliSharedDictionary> {
        self.inner.as_deref().and_then(|i| i.dict.as_ref())
    }
}
impl StreamCodec for BrotliDecoder {
    fn process(&mut self, input: &[u8], output: &mut [u8], is_eof: bool) -> Result<CodecProgress, CE> {
        if let BrDecState::Errored(e) = self.state {
            return Err(e);
        }
        if matches!(self.state, BrDecState::Done) {
            return super::check_done(input);
        }
        let max_window_bytes = self.max_window_bytes;
        let mut state = self.state;
        let inner = ensure_boxed(&mut self.inner, BrotliDecInner::new);
        let (mut in_pos, mut out_pos) = (0usize, 0usize);
        // Contiguous oneshot fast path: decode complete single-buffer frames directly from `input`
        // without spill-buffer copying or per-command save()/restore() cycles.
        if matches!(state, BrDecState::StreamHeader) && is_eof && inner.br.buf.is_empty() && inner.br.nbits == 0 && inner.dict.is_none() && inner.ring.total_written == 0 {
            let mut br = BitReader::new(input, 0, 0, 0);
            match inner.try_decode_oneshot(&mut state, &mut br, output, &mut out_pos, max_window_bytes) {
                Ok(true) => {
                    self.state = BrDecState::Done;
                    return Ok(CodecProgress { consumed: input.len(), produced: out_pos, finished: true });
                }
                Ok(false) => {
                    br.rewind_unused_bytes();
                    (in_pos, inner.br.bits, inner.br.nbits) = (br.byte_pos, br.bits, br.nbits);
                }
                Err(err) => {
                    let e = match err {
                        BrReadErr::NeedMore => CE::UnexpectedEof,
                        BrReadErr::Codec(e) => e,
                    };
                    self.state = BrDecState::Errored(e);
                    return Err(e);
                }
            }
        }
        let res: Result<bool, CE> = (|| {
            // If leftover spill bytes exist from a prior streaming boundary, drain them first.
            if inner.br.byte_pos < inner.br.buf.len() {
                let mut spill = core::mem::take(&mut inner.br.buf);
                let mut spill_pos = inner.br.byte_pos;
                let spill_res: Result<Option<bool>, CE> = loop {
                    let mut br = BitReader::new(&spill, spill_pos, inner.br.bits, inner.br.nbits);
                    let step = inner.drive(&mut state, &mut br, output, &mut out_pos, max_window_bytes);
                    br.rewind_unused_bytes();
                    spill_pos = br.byte_pos;
                    (inner.br.bits, inner.br.nbits) = (br.bits, br.nbits);
                    match step {
                        Ok(DriveStep::Done) => break if in_pos < input.len() { Err(CE::InvalidData) } else { Ok(Some(true)) },
                        Ok(DriveStep::OutFull) => {
                            if spill_pos >= spill.len() {
                                spill.clear();
                                spill_pos = 0;
                            }
                            break Ok(Some(false));
                        }
                        Ok(DriveStep::NeedMore) => {
                            if spill_pos >= spill.len() {
                                spill.clear();
                                spill_pos = 0;
                                break Ok(None);
                            }
                            if spill_pos >= 16_384 && spill_pos.saturating_mul(2) >= spill.len() {
                                spill.copy_within(spill_pos.., 0);
                                spill.truncate(spill.len() - spill_pos);
                                spill_pos = 0;
                            }
                            let avail = input.len() - in_pos;
                            if avail == 0 {
                                break Ok(Some(false));
                            }
                            let take = avail.min(65_536);
                            spill.extend_from_slice(&input[in_pos..in_pos + take]);
                            in_pos += take;
                        }
                        Err(e) => break Err(e),
                    }
                };
                (inner.br.buf, inner.br.byte_pos) = (spill, spill_pos);
                if let Some(done) = spill_res? {
                    return Ok(done);
                }
            } else if !inner.br.buf.is_empty() {
                inner.br.buf.clear();
                inner.br.byte_pos = 0;
            }
            // Zero-copy fast path: read directly from caller `input[in_pos..]`.
            let slice = &input[in_pos..];
            let mut br = BitReader::new(slice, 0, inner.br.bits, inner.br.nbits);
            let step = inner.drive(&mut state, &mut br, output, &mut out_pos, max_window_bytes)?;
            match step {
                DriveStep::Done => {
                    (in_pos, inner.br.bits, inner.br.nbits) = (input.len(), 0, 0);
                    Ok(true)
                }
                DriveStep::OutFull | DriveStep::NeedMore => {
                    br.rewind_unused_bytes();
                    if matches!(step, DriveStep::OutFull) {
                        in_pos += br.byte_pos;
                    } else {
                        if br.byte_pos < slice.len() {
                            inner.br.buf.clear();
                            inner.br.buf.extend_from_slice(&slice[br.byte_pos..]);
                            inner.br.byte_pos = 0;
                        }
                        in_pos = input.len();
                    }
                    (inner.br.bits, inner.br.nbits) = (br.bits, br.nbits);
                    Ok(false)
                }
            }
        })();
        if out_pos > 0 && !matches!(res, Ok(true)) {
            inner.ring.push_slice(&output[..out_pos]);
        }
        self.state = state;
        super::inflate::finish_step(res, is_eof, in_pos, input.len(), out_pos, output.len(), |e| self.state = BrDecState::Errored(e))
    }
    #[inline(always)]
    fn is_finished(&self) -> bool {
        matches!(self.state, BrDecState::Done)
    }
    fn reset(&mut self) {
        self.state = BrDecState::StreamHeader;
        if let Some(inner) = self.inner.as_deref_mut() {
            inner.reset();
        }
    }
}
// ============================================================================
// Streaming RFC 7932 Brotli Encoder
// ============================================================================
const BR_ENC_WIN_SIZE: usize = (1 << 18) - 16; // WBITS = 18 -> window_size = 262_128 (256 KiB)
const BR_ENC_BLOCK_MAX: usize = 65_536;
const BR_ENC_HASH_BITS: usize = 15;
type BrHashChain = HashChain<BR_ENC_HASH_BITS, BR_ENC_WIN_SIZE, BR_ENC_WIN_SIZE, 16_384>;
#[inline(always)]
fn write_cl_fixed<W: super::BitOut>(bw: &mut LsbBitWriter<'_, W>, len: u8) {
    const LUT: [(u8, u8); 6] = [(0b00, 2), (0b0111, 4), (0b011, 3), (0b10, 2), (0b01, 2), (0b1111, 4)];
    let (code, nb) = LUT[usize::from(len.min(5))];
    bw.put_bits_fast(u32::from(code), nb);
}
#[derive(Clone, Copy)]
struct PrefixInfo {
    nz: usize,
    syms: [u16; 4],
    tree_select: u8,
}
#[inline(never)]
fn prepare_complex_prefix_code(lens: &[u8], alphabet_size: usize, tokens: &mut [(u8, u8, u8)]) -> (usize, [u8; 18], [u16; 18], usize) {
    // Find last non-zero symbol
    let mut trim_len = lens.len().min(alphabet_size);
    while trim_len > 0 && lens[trim_len - 1] == 0 {
        trim_len -= 1;
    }
    // RFC 7932 §3.5 multi-token symbol-17 zero-run RLE (`r = 8*(r_prev - 2) + extra + 3`).
    let mut n_tokens = 0usize;
    let mut i = 0usize;
    let mut cl_freqs = [0u32; 18];
    while i < trim_len {
        let l = lens[i];
        if l == 0 {
            let mut run = 1usize;
            while i + run < trim_len && lens[i + run] == 0 {
                run += 1;
            }
            if run >= 3 {
                let (mut r, mut digs, mut nd) = (run, [0u8; 4], 0usize);
                while r > 10 {
                    (digs[nd], r, nd) = (((r - 3) & 7) as u8, ((r - 3) >> 3) + 2, nd + 1);
                }
                (digs[nd], nd) = ((r - 3) as u8, nd + 1);
                for d in (0..nd).rev() {
                    (tokens[n_tokens], cl_freqs[17], n_tokens) = ((17, digs[d], 3), cl_freqs[17] + 1, n_tokens + 1);
                }
                i += run;
                continue;
            }
        }
        tokens[n_tokens] = (l, 0, 0);
        cl_freqs[usize::from(l)] += 1;
        n_tokens += 1;
        i += 1;
    }
    let mut cl_lens = [0u8; 18];
    build_huff_lengths::<18>(&cl_freqs, 5, &mut cl_lens);
    let mut cl_codes = [0u16; 18];
    build_canonical_codes(&cl_lens, &mut cl_codes);
    let mut cl_nz = 0usize;
    for &l in &cl_lens {
        if l > 0 {
            cl_nz += 1;
        }
    }
    (n_tokens, cl_lens, cl_codes, cl_nz)
}
#[inline(never)]
fn write_prefix_code<W: super::BitOut>(bw: &mut LsbBitWriter<'_, W>, lens: &[u8], alphabet_size: usize, info: PrefixInfo, tokens: &mut [(u8, u8, u8)]) {
    let al_bits = if alphabet_size <= 1 { 0u8 } else { (usize::BITS - (alphabet_size - 1).leading_zeros()) as u8 };
    if info.nz == 0 {
        // Simple prefix code with 1 dummy symbol 0
        bw.put_bits_fast(1, 4);
        bw.put_bits_fast(0, al_bits);
        return;
    }
    if info.nz <= 4 {
        bw.put_bits_fast(1 | (((info.nz - 1) as u32) << 2), 4);
        for &sym in &info.syms[..info.nz] {
            bw.put_bits_fast(u32::from(sym), al_bits);
        }
        if info.nz == 4 {
            bw.put_bits_fast(u32::from(info.tree_select), 1);
        }
        return;
    }
    // Complex prefix code (hskip = 0)
    bw.put_bits_fast(0, 2);
    let (n_tokens, cl_lens, cl_codes, cl_nz) = prepare_complex_prefix_code(lens, alphabet_size, tokens);
    let mut space = 32i32;
    for &cl_sym in &CL_CODE_ORDER {
        let l = cl_lens[usize::from(cl_sym)];
        write_cl_fixed(bw, l);
        if l > 0 {
            space -= 32 >> l;
            if space <= 0 {
                break;
            }
        }
    }
    if cl_nz > 1 {
        for &(sym, extra, nb) in &tokens[..n_tokens] {
            let s = usize::from(sym);
            let cl = cl_lens[s];
            bw.put_bits_fast(u32::from(cl_codes[s]) | (u32::from(extra) << cl), cl + nb);
        }
    } else {
        for &(_, extra, nb) in &tokens[..n_tokens] {
            bw.put_bits_fast(u32::from(extra), nb);
        }
    }
}
static INSERT_SMALL_CODE: Aligned64<[u8; 130]> = {
    let mut lut = [0u8; 130];
    let mut v = 0usize;
    while v < 130 {
        let mut c = 0usize;
        while c + 1 < 24 && (INSERT_BASE.0[c + 1] as usize) <= v {
            c += 1;
        }
        lut[v] = c as u8;
        v += 1;
    }
    Aligned64(lut)
};
static COPY_SMALL_CODE: Aligned64<[u8; 132]> = {
    let mut lut = [0u8; 132];
    let mut v = 0usize;
    while v < 132 {
        let copy = v + 2;
        let mut c = 0usize;
        while c + 1 < 24 && (COPY_BASE.0[c + 1] as usize) <= copy {
            c += 1;
        }
        lut[v] = c as u8;
        v += 1;
    }
    Aligned64(lut)
};
#[inline(always)]
fn find_insert_code(ins: usize) -> (usize, u32, u8) {
    let code = if ins < 130 {
        usize::from(INSERT_SMALL_CODE.0[ins])
    } else if ins < 2114 {
        let log2 = (usize::BITS - 1 - (ins - 66).leading_zeros()) as usize;
        10 + log2
    } else if ins < 6210 {
        21
    } else if ins < 22594 {
        22
    } else {
        23
    };
    (code, (ins - INSERT_BASE.0[code] as usize) as u32, INSERT_EXTRA.0[code])
}
#[inline(always)]
fn find_copy_code(copy: usize) -> (usize, u32, u8) {
    let adj = copy - 2;
    let code = if adj < 132 {
        usize::from(COPY_SMALL_CODE.0[adj])
    } else {
        let log2 = (usize::BITS - 1 - (copy - 70).leading_zeros()) as usize;
        (12 + log2).min(23)
    };
    (code, (copy - COPY_BASE.0[code] as usize) as u32, COPY_EXTRA.0[code])
}
#[inline]
fn combine_iac(ins_code: usize, copy_code: usize) -> u16 {
    let ins_grp = ins_code >> 3;
    let copy_grp = copy_code >> 3;
    // Choose a group with explicit distance (groups 2..=10)
    let group = match (ins_grp, copy_grp) {
        (0, 0) => 2,
        (0, 1) => 3,
        (1, 0) => 4,
        (1, 1) => 5,
        (0, 2) => 6,
        (2, 0) => 7,
        (1, 2) => 8,
        (2, 1) => 9,
        _ => 10,
    };
    ((group << 6) | ((ins_code & 7) << 3) | (copy_code & 7)) as u16
}
#[inline]
fn encode_br_distance(dist: usize) -> (u8, u16, u8) {
    // NPOSTFIX = 0, NDIRECT = 0: dcode >= 16 (max 45 for dist <= 65_520)
    // offset = ((2 + (hcode & 1)) << ndistbits) - 4, dist = offset + extra + 1
    let d = dist + 3;
    let nb = (usize::BITS - 1 - d.leading_zeros()) as usize - 1;
    let half = (d >> nb) & 1;
    let dcode = 16 + ((nb - 1) << 1) + half;
    let base = ((2 + half) << nb) - 3;
    let extra = (dist - base) as u16;
    (dcode as u8, extra, nb as u8)
}
const NO_DCODE: u8 = u8::MAX;
#[inline]
fn encode_br_distance_with_ring(dist: usize, ins_code: usize, copy_code: usize, last_dist: &mut [usize; 4]) -> (u16, u8, u16, u8) {
    if dist == last_dist[0] {
        if ins_code < 8 && copy_code < 16 {
            let group = copy_code >> 3; // 0 or 1: implicit distance code 0
            let iac = ((group << 6) | (ins_code << 3) | (copy_code & 7)) as u16;
            return (iac, NO_DCODE, 0, 0);
        }
        return (combine_iac(ins_code, copy_code), 0, 0, 0);
    }
    let iac = combine_iac(ins_code, copy_code);
    let d0 = last_dist[0];
    let d1 = last_dist[1];
    let short_code = if dist == d1 {
        Some(1u8)
    } else if dist == last_dist[2] {
        Some(2u8)
    } else if dist == last_dist[3] {
        Some(3u8)
    } else if d0 > 1 && dist == d0 - 1 {
        Some(4u8)
    } else if dist == d0 + 1 {
        Some(5u8)
    } else if d0 > 2 && dist == d0 - 2 {
        Some(6u8)
    } else if dist == d0 + 2 {
        Some(7u8)
    } else if d0 > 3 && dist == d0 - 3 {
        Some(8u8)
    } else if dist == d0 + 3 {
        Some(9u8)
    } else if d1 > 1 && dist == d1 - 1 {
        Some(10u8)
    } else if dist == d1 + 1 {
        Some(11u8)
    } else if d1 > 2 && dist == d1 - 2 {
        Some(12u8)
    } else if dist == d1 + 2 {
        Some(13u8)
    } else if d1 > 3 && dist == d1 - 3 {
        Some(14u8)
    } else if dist == d1 + 3 {
        Some(15u8)
    } else {
        None
    };
    *last_dist = [dist, last_dist[0], last_dist[1], last_dist[2]];
    if let Some(sc) = short_code {
        (iac, sc, 0, 0)
    } else {
        let (dcode, dist_ex, dist_nb) = encode_br_distance(dist);
        (iac, dcode, dist_ex, dist_nb)
    }
}
#[derive(Clone, Copy, Debug)]
struct BrCmd {
    lit_start: u32,
    ins_len: u32,
    iac: u16,
    ins_ex: u16,
    copy_ex: u16,
    dist_ex: u16,
    /// Distance code (`0..=63` when explicit distance is emitted, `NO_DCODE` for trailing literal-only or implicit-dist0 commands).
    dcode: u8,
    ins_nb: u8,
    copy_nb: u8,
    dist_nb: u8,
}
const _: () = assert!(core::mem::size_of::<BrCmd>() == 20);
#[inline(always)]
fn push_br_match_cmd(cmds: &mut Vec<BrCmd>, anchor: usize, pos: usize, copy_len: usize, dist: usize, last_dist: &mut [usize; 4]) {
    let ins_len = pos - anchor;
    let (ins_c, ins_ex, ins_nb) = find_insert_code(ins_len);
    let (copy_c, copy_ex, copy_nb) = find_copy_code(copy_len);
    let (iac, dcode, dist_ex, dist_nb) = encode_br_distance_with_ring(dist, ins_c, copy_c, last_dist);
    cmds.push(BrCmd { lit_start: anchor as u32, ins_len: ins_len as u32, iac, ins_ex: ins_ex as u16, copy_ex: copy_ex as u16, dist_ex, dcode, ins_nb, copy_nb, dist_nb });
}
#[inline(always)]
fn push_br_static_dict_cmd(cmds: &mut Vec<BrCmd>, anchor: usize, pos: usize, (clen, widx, tid): (usize, usize, usize), max_dist: usize) {
    let ins_len = pos - anchor;
    let (ins_c, ins_ex, ins_nb) = find_insert_code(ins_len);
    let (copy_c, copy_ex, copy_nb) = find_copy_code(clen);
    let iac = combine_iac(ins_c, copy_c);
    let word_id = (tid << usize::from(DICT_SIZE_BITS[clen])) | widx;
    let (dcode, dist_ex, dist_nb) = encode_br_distance(max_dist + 1 + word_id);
    // Static dictionary matches (dist > max_dist) do NOT push into `last_dist`.
    cmds.push(BrCmd { lit_start: anchor as u32, ins_len: ins_len as u32, iac, ins_ex: ins_ex as u16, copy_ex: copy_ex as u16, dist_ex, dcode, ins_nb, copy_nb, dist_nb });
}
/// Single contiguous heap-allocated scratch buffer for Brotli Huffman tree building and context modeling.
#[derive(Clone, Debug)]
struct BrotliHuffScratch {
    lit_freqs: [u32; 256],
    lit_freqs2: [u32; 256],
    iac_freqs: [u32; 704],
    dist_freqs: [u32; 64],
    lit_lens: [u8; 256],
    lit_lens2: [u8; 256],
    iac_lens: [u8; 704],
    dist_lens: [u8; 64],
    lit_codes: [u16; 256],
    lit_codes2: [u16; 256],
    iac_codes: [u16; 704],
    dist_codes: [u16; 64],
    huff_a: [u32; 704],
    huff_syms: [u16; 704],
    rle_tokens: [(u8, u8, u8); 704],
}
impl BrotliHuffScratch {
    #[cold]
    fn new() -> Self {
        Self {
            lit_freqs: [0; 256],
            lit_freqs2: [0; 256],
            iac_freqs: [0; 704],
            dist_freqs: [0; 64],
            lit_lens: [0; 256],
            lit_lens2: [0; 256],
            iac_lens: [0; 704],
            dist_lens: [0; 64],
            lit_codes: [0; 256],
            lit_codes2: [0; 256],
            iac_codes: [0; 704],
            dist_codes: [0; 64],
            huff_a: [0; 704],
            huff_syms: [0; 704],
            rle_tokens: [(0, 0, 0); 704],
        }
    }
}
/// Compact open-addressed index over RFC 7932 static dictionary words (lengths 4..=12).
///
/// Each non-zero slot packs `(clen << 11) | word_idx` (`clen in 4..=12`, `word_idx < 2048`).
#[derive(Clone, Debug)]
struct BrotliStaticDictIndex {
    slots: [u16; 16_384],
}
impl BrotliStaticDictIndex {
    #[inline(always)]
    const fn hash4_at(b: &[u8], off: usize) -> usize {
        let v = u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]]);
        ((v.wrapping_mul(0x1E35_A7BD)) >> 18) as usize
    }
    const fn build() -> Self {
        let mut slots = [0u16; 16_384];
        // Insert longest words first so probing prefers longer dictionary matches.
        let mut clen = 12usize;
        while clen >= 4 {
            let nwords = 1usize << DICT_SIZE_BITS[clen];
            let base = DICT_OFFSETS.0[clen] as usize;
            let mut widx = 0usize;
            while widx < nwords {
                let off = base + widx * clen;
                let h = Self::hash4_at(DICT_DATA, off);
                let entry = ((clen as u16) << 11) | (widx as u16);
                let mut probe = 0usize;
                while probe < 8 {
                    let idx = (h + probe) & 16_383;
                    if slots[idx] == 0 {
                        slots[idx] = entry;
                        break;
                    }
                    probe += 1;
                }
                widx += 1;
            }
            clen -= 1;
        }
        Self { slots }
    }
    #[inline(always)]
    fn probe_slice(&self, slice: &[u8], best: &mut Option<(usize, usize, usize, usize)>, map_match: impl Fn(usize, &[u8]) -> (usize, usize)) {
        let h = Self::hash4_at(slice, 0);
        for probe in 0..8usize {
            let entry = self.slots[(h + probe) & 16_383];
            if entry == 0 {
                break;
            }
            let clen = usize::from(entry >> 11);
            if clen > slice.len() {
                continue;
            }
            let widx = usize::from(entry & 0x07FF);
            let off = DICT_OFFSETS.0[clen] as usize + widx * clen;
            if DICT_DATA[off..off + clen] == slice[..clen] {
                let (tlen, tid) = map_match(clen, slice);
                if best.is_none_or(|b| tlen > b.0) {
                    *best = Some((tlen, clen, widx, tid));
                }
            }
        }
    }
    /// Searches for a static dictionary word match at `slice`, returning `(output_len, dict_clen, word_idx, transform_id)`.
    #[inline]
    fn find_match(&self, slice: &[u8]) -> Option<(usize, usize, usize, usize)> {
        if slice.len() < 4 {
            return None;
        }
        let mut best = None;
        let b0 = slice[0];
        if b0.is_ascii_lowercase() {
            // 1. Direct match with common RFC 7932 Appendix B suffixes.
            self.probe_slice(slice, &mut best, |clen, s| {
                let tail = &s[clen..];
                if tail.starts_with(b" the ") {
                    (clen + 5, 5)
                } else if tail.starts_with(b" and ") {
                    (clen + 5, 10)
                } else if tail.starts_with(b" for ") {
                    (clen + 5, 25)
                } else if tail.starts_with(b" with ") {
                    (clen + 6, 35)
                } else if tail.starts_with(b" from ") {
                    (clen + 6, 37)
                } else if tail.starts_with(b" of ") {
                    (clen + 4, 8)
                } else if tail.starts_with(b" in ") {
                    (clen + 4, 16)
                } else if tail.starts_with(b" to ") {
                    (clen + 4, 17)
                } else if tail.starts_with(b" by ") {
                    (clen + 4, 38)
                } else if tail.starts_with(b". ") {
                    (clen + 2, 31)
                } else if tail.starts_with(b", ") {
                    (clen + 2, 14)
                } else if tail.starts_with(b"\">") {
                    (clen + 2, 21)
                } else if tail.starts_with(b"=\"") {
                    (clen + 2, 70)
                } else if tail.starts_with(b"='") {
                    (clen + 2, 86)
                } else if tail.starts_with(b"\n\t") {
                    (clen + 2, 50)
                } else {
                    match tail.first() {
                        Some(b' ') => (clen + 1, 1),
                        Some(b'"') => (clen + 1, 19),
                        Some(b'.') => (clen + 1, 20),
                        Some(b'\n') => (clen + 1, 22),
                        Some(b']') => (clen + 1, 24),
                        Some(b'\'') => (clen + 1, 36),
                        Some(b':') => (clen + 1, 51),
                        Some(b'(') => (clen + 1, 57),
                        Some(b',') => (clen + 1, 76),
                        _ => (clen, 0),
                    }
                }
            });
        } else if b0 == b' ' && slice.len() >= 5 {
            // 2. Leading-space transforms.
            self.probe_slice(&slice[1..], &mut best, |clen, sub| {
                let tail = &sub[clen..];
                if tail.starts_with(b"=\"") {
                    (clen + 3, 81)
                } else if tail.starts_with(b", ") {
                    (clen + 3, 33)
                } else if tail.starts_with(b". ") {
                    (clen + 3, 52)
                } else if tail.starts_with(b"='") {
                    (clen + 3, 98)
                } else {
                    match tail.first() {
                        Some(b' ') => (clen + 2, 2),
                        Some(b'.') => (clen + 2, 71),
                        Some(b'(') => (clen + 2, 89),
                        Some(b',') => (clen + 2, 103),
                        _ => (clen + 1, 6),
                    }
                }
            });
        } else if b0 == b'.' && slice.len() >= 5 {
            // 3. Leading-dot transforms.
            self.probe_slice(&slice[1..], &mut best, |clen, sub| match sub.get(clen) {
                Some(b'(') => (clen + 2, 67),
                Some(b' ') => (clen + 2, 77),
                _ => (clen + 1, 32),
            });
        } else if b0 == b',' && slice.len() >= 6 && slice[1] == b' ' {
            // 4. Leading `", "` transform (`", " + word + " "` -> tid 13).
            self.probe_slice(&slice[2..], &mut best, |clen, sub| if sub.get(clen) == Some(&b' ') { (clen + 3, 13) } else { (0, 0) });
            if best.is_some_and(|b| b.0 == 0) {
                best = None;
            }
        } else if b0.is_ascii_uppercase() {
            // 5. Capitalized-first-letter transforms (RFC 7932 op 10: UppercaseFirst).
            let mut lc = [0u8; 12];
            let n = slice.len().min(12);
            lc[..n].copy_from_slice(&slice[..n]);
            lc[0] = b0.to_ascii_lowercase();
            self.probe_slice(&lc[..n], &mut best, |clen, _| {
                let tail = &slice[clen..];
                if tail.starts_with(b", ") {
                    (clen + 2, 58)
                } else if tail.starts_with(b"\">") {
                    (clen + 2, 69)
                } else if tail.starts_with(b". ") {
                    (clen + 2, 88)
                } else if tail.starts_with(b"=\"") {
                    (clen + 2, 104)
                } else {
                    match tail.first() {
                        Some(b' ') => (clen + 1, 4),
                        Some(b'"') => (clen + 1, 66),
                        Some(b'\'') => (clen + 1, 74),
                        Some(b'(') => (clen + 1, 78),
                        Some(b'.') => (clen + 1, 79),
                        Some(b',') => (clen + 1, 99),
                        _ => (clen, 9),
                    }
                }
            });
        } else {
            // Fallback for non-ASCII-letter dictionary entries (e.g. HTML tags `<div`, symbols).
            self.probe_slice(slice, &mut best, |clen, s| match s.get(clen) {
                Some(b' ') => (clen + 1, 1),
                Some(b'"') => (clen + 1, 19),
                Some(b'.') => (clen + 1, 20),
                Some(b'\n') => (clen + 1, 22),
                _ => (clen, 0),
            });
        }
        best
    }
}
/// Compile-time static dictionary lookup index in pure `.rodata` (eliminates per-encoder 32 KiB rebuilds).
static BROTLI_STATIC_DICT_INDEX: Aligned64<BrotliStaticDictIndex> = Aligned64(BrotliStaticDictIndex::build());
#[inline]
fn count_nz_freqs(freqs: &[u32]) -> PrefixInfo {
    let mut nz = 0usize;
    let mut syms = [0u16; 4];
    for (sym, &f) in freqs.iter().enumerate() {
        if f > 0 {
            if nz < 4 {
                syms[nz] = sym as u16;
            }
            nz += 1;
        }
    }
    PrefixInfo { nz, syms, tree_select: 0 }
}
#[inline]
fn build_huff_for_alphabet(freqs: &[u32], lens: &mut [u8], codes: &mut [u16], huff_a: &mut [u32], huff_syms: &mut [u16]) -> PrefixInfo {
    let info = count_nz_freqs(freqs);
    build_huff_for_alphabet_with_info(info, freqs, lens, codes, huff_a, huff_syms)
}
#[inline]
fn build_huff_for_alphabet_with_info(mut info: PrefixInfo, freqs: &[u32], lens: &mut [u8], codes: &mut [u16], huff_a: &mut [u32], huff_syms: &mut [u16]) -> PrefixInfo {
    let assign = |lens: &mut [u8], codes: &mut [u16], entries: &[(usize, u8, u16)]| {
        for &(s, l, c) in entries {
            (lens[s], codes[s]) = (l, c);
        }
    };
    match info.nz {
        0 | 1 => info,
        2 => {
            let (s0, s1) = if info.syms[0] < info.syms[1] { (info.syms[0], info.syms[1]) } else { (info.syms[1], info.syms[0]) };
            assign(lens, codes, &[(usize::from(s0), 1, 0), (usize::from(s1), 1, 1)]);
            info.syms = [s0, s1, 0, 0];
            info
        }
        3 => {
            let mut s = [usize::from(info.syms[0]), usize::from(info.syms[1]), usize::from(info.syms[2])];
            // Put highest-frequency symbol at index 0 (length 1), sort remaining two ascending (length 2).
            let best = (1..3).fold(0usize, |b, i| if freqs[s[i]] > freqs[s[b]] { i } else { b });
            s.swap(0, best);
            if s[1] > s[2] {
                s.swap(1, 2);
            }
            assign(lens, codes, &[(s[0], 1, 0), (s[1], 2, 1), (s[2], 2, 3)]);
            info.syms = [s[0] as u16, s[1] as u16, s[2] as u16, 0];
            info
        }
        4 => {
            let mut order = info.syms.map(|sym| (freqs[usize::from(sym)], usize::from(sym)));
            // Sort 4 elements descending by frequency (5-compare sorting network).
            for (a, b) in [(0, 1), (2, 3), (0, 2), (1, 3), (1, 2)] {
                if order[a].0 < order[b].0 {
                    order.swap(a, b);
                }
            }
            if order[0].0 > order[2].0.saturating_add(order[3].0) {
                let (s0, s1) = (order[0].1, order[1].1);
                let (a, b) = if order[2].1 < order[3].1 { (order[2].1, order[3].1) } else { (order[3].1, order[2].1) };
                assign(lens, codes, &[(s0, 1, 0), (s1, 2, 1), (a, 3, 3), (b, 3, 7)]);
                info.syms = [s0 as u16, s1 as u16, a as u16, b as u16];
                info.tree_select = 1;
            } else {
                // Balanced tree (tree_select = 0): all 4 symbols have length 2, sorted ascending.
                let mut s = info.syms;
                s.sort_unstable();
                assign(lens, codes, &[(usize::from(s[0]), 2, 0), (usize::from(s[1]), 2, 2), (usize::from(s[2]), 2, 1), (usize::from(s[3]), 2, 3)]);
                info.syms = s;
                info.tree_select = 0;
            }
            info
        }
        _ => {
            build_huff_lengths_and_codes_with_scratch(freqs, 15, lens, codes, huff_a, huff_syms);
            info
        }
    }
}
#[inline]
fn build_prefix_for_active(active: &mut [u16], freqs: &[u32], lens: &mut [u8], codes: &mut [u16], huff_a: &mut [u32], huff_syms: &mut [u16]) -> PrefixInfo {
    let nz = active.len();
    if nz <= 4 {
        let mut syms = [0u16; 4];
        for (i, &s) in active.iter().enumerate() {
            syms[i] = s;
        }
        return build_huff_for_alphabet_with_info(PrefixInfo { nz, syms, tree_select: 0 }, freqs, lens, codes, huff_a, huff_syms);
    }
    build_huff_lengths_from_active(active, freqs, 15, lens, codes, huff_a, huff_syms);
    PrefixInfo { nz, syms: [0; 4], tree_select: 0 }
}
#[inline(always)]
const fn mnibbles_for_mlen(mlen: usize) -> (u32, u8) {
    let code = if mlen < (1 << 16) {
        0u32
    } else if mlen < (1 << 20) {
        1u32
    } else {
        2u32
    };
    (code, ((code + 4) * 4) as u8)
}
struct BrMetaOut<'a, W: super::BitOut = Vec<u8>> {
    buf: &'a mut W,
    bit_buf: &'a mut u64,
    bit_len: &'a mut u8,
    header_emitted: bool,
    is_last: bool,
    use_ctx_model: bool,
    block_start: usize,
    prev1: u8,
    prev2: u8,
}
#[inline(always)]
fn lit_utf8_tree(win: &[u8], i: usize, block_start: usize, prev1: u8, prev2: u8) -> usize {
    let p1 = if i > block_start { win[i - 1] } else { prev1 };
    let p2 = if i > block_start + 1 {
        win[i - 2]
    } else if i == block_start + 1 {
        prev1
    } else {
        prev2
    };
    usize::from((CTX_LUT0.0[usize::from(p1)] | CTX_LUT1.0[usize::from(p2)]) >= 44)
}
#[cold]
#[inline(never)]
fn try_build_two_lit_trees(win: &[u8], cmds: &[BrCmd], scratch: &mut BrotliHuffScratch, bounds: (usize, usize), ctx: (usize, u8, u8)) -> Option<(PrefixInfo, PrefixInfo, usize, usize)> {
    let ((min_lit, max_lit), (block_start, prev1, prev2)) = (bounds, ctx);
    let (mut c0_total, mut c1_total, mut max_l1) = (0usize, 0usize, 0usize);
    for cmd in cmds {
        let s = cmd.lit_start as usize;
        for i in s..s + cmd.ins_len as usize {
            if lit_utf8_tree(win, i, block_start, prev1, prev2) == 1 {
                let sym = usize::from(win[i]);
                scratch.lit_freqs2[sym] += 1;
                c1_total += 1;
                max_l1 = max_l1.max(sym);
            } else {
                c0_total += 1;
            }
        }
    }
    let mut res = None;
    if c0_total >= 32 && c1_total >= 32 {
        let (mut lit0_lens_buf, mut lit0_codes_buf, mut c0_freqs) = ([0u8; 256], [0u16; 256], [0u32; 256]);
        let (mut bits_1tree, mut max_l0) = (0u64, 0usize);
        for sym in min_lit..=max_lit {
            let f_all = scratch.lit_freqs[sym];
            if f_all > 0 {
                bits_1tree += u64::from(f_all) * u64::from(scratch.lit_lens[sym]);
                let f0 = f_all - scratch.lit_freqs2[sym];
                c0_freqs[sym] = f0;
                if f0 > 0 {
                    max_l0 = sym;
                }
            }
        }
        let (b0, b1) = (max_l0 + 1, max_l1 + 1);
        let info0 = build_huff_for_alphabet(&c0_freqs[..b0], &mut lit0_lens_buf[..b0], &mut lit0_codes_buf[..b0], &mut scratch.huff_a[..], &mut scratch.huff_syms[..]);
        let info1 = build_huff_for_alphabet(&scratch.lit_freqs2[..b1], &mut scratch.lit_lens2[..b1], &mut scratch.lit_codes2[..b1], &mut scratch.huff_a[..], &mut scratch.huff_syms[..]);
        let huff_bits = |freqs: &[u32], lens: &[u8]| -> u64 { freqs.iter().zip(lens).map(|(&f, &l)| u64::from(f) * u64::from(l)).sum() };
        if huff_bits(&c0_freqs[..b0], &lit0_lens_buf[..b0]) + huff_bits(&scratch.lit_freqs2[..b1], &scratch.lit_lens2[..b1]) + 256 < bits_1tree {
            scratch.lit_lens[..b0].copy_from_slice(&lit0_lens_buf[..b0]);
            scratch.lit_codes[..b0].copy_from_slice(&lit0_codes_buf[..b0]);
            res = Some((info0, info1, b0, b1));
        }
    }
    scratch.lit_freqs2[min_lit..=max_lit].fill(0);
    res
}
fn emit_compressed_meta_from_cmds<W: super::BitOut>(win: &[u8], raw_len: usize, cmds: &[BrCmd], scratch: &mut BrotliHuffScratch, out: BrMetaOut<'_, W>) -> bool {
    let (mut max_iac, mut max_dist, mut has_dist, mut min_lit, mut max_lit, mut total_lits) = (0usize, 0usize, false, 255usize, 0usize, 0usize);
    let (mut iac_nz, mut iac_active) = (0usize, [0u16; 704]);
    let (mut dist_nz, mut dist_active) = (0usize, [0u16; 64]);
    let (mut lit_nz_cnt, mut lit_syms) = (0usize, [0u16; 4]);
    for cmd in cmds {
        let iac = usize::from(cmd.iac);
        let prev_i = scratch.iac_freqs[iac];
        if prev_i == 0 {
            iac_active[iac_nz] = cmd.iac;
            iac_nz += 1;
            max_iac = max_iac.max(iac);
        }
        scratch.iac_freqs[iac] = prev_i + 1;
        if cmd.dcode != NO_DCODE {
            let dc = usize::from(cmd.dcode);
            let prev_d = scratch.dist_freqs[dc];
            if prev_d == 0 {
                dist_active[dist_nz] = u16::from(cmd.dcode);
                dist_nz += 1;
                has_dist = true;
                max_dist = max_dist.max(dc);
            }
            scratch.dist_freqs[dc] = prev_d + 1;
        }
        if cmd.ins_len > 0 {
            let (s, len) = (cmd.lit_start as usize, cmd.ins_len as usize);
            total_lits += len;
            for &b in &win[s..s + len] {
                let idx = usize::from(b);
                let prev = scratch.lit_freqs[idx];
                if prev == 0 {
                    if lit_nz_cnt < 4 {
                        lit_syms[lit_nz_cnt] = b as u16;
                    }
                    lit_nz_cnt += 1;
                    (min_lit, max_lit) = (min_lit.min(idx), max_lit.max(idx));
                }
                scratch.lit_freqs[idx] = prev + 1;
            }
        }
    }
    let lit_bound = if total_lits > 0 { max_lit + 1 } else { 0 };
    let lit_info = build_huff_for_alphabet_with_info(
        PrefixInfo { nz: if total_lits == 0 { 0 } else { lit_nz_cnt }, syms: lit_syms, tree_select: 0 },
        &scratch.lit_freqs[..lit_bound],
        &mut scratch.lit_lens[..lit_bound],
        &mut scratch.lit_codes[..lit_bound],
        &mut scratch.huff_a[..],
        &mut scratch.huff_syms[..],
    );
    // Optional 2-tree UTF8 literal context modeling at high/best compression levels.
    let two_lit_trees = if out.use_ctx_model && total_lits >= 256 { try_build_two_lit_trees(win, cmds, scratch, (min_lit, max_lit), (out.block_start, out.prev1, out.prev2)) } else { None };
    let iac_bound = max_iac + 1;
    let iac_info =
        build_prefix_for_active(&mut iac_active[..iac_nz], &scratch.iac_freqs[..iac_bound], &mut scratch.iac_lens[..iac_bound], &mut scratch.iac_codes[..iac_bound], &mut scratch.huff_a[..], &mut scratch.huff_syms[..]);
    let dist_bound = if has_dist { max_dist + 1 } else { 0 };
    let dist_info = build_prefix_for_active(
        &mut dist_active[..dist_nz],
        &scratch.dist_freqs[..dist_bound],
        &mut scratch.dist_lens[..dist_bound],
        &mut scratch.dist_codes[..dist_bound],
        &mut scratch.huff_a[..],
        &mut scratch.huff_syms[..],
    );
    // Maintain all-zero invariant on `lit_freqs`, `iac_freqs`, and `dist_freqs` across all exit paths.
    for &sym in &iac_active[..iac_nz] {
        scratch.iac_freqs[usize::from(sym)] = 0;
    }
    for &sym in &dist_active[..dist_nz] {
        scratch.dist_freqs[usize::from(sym)] = 0;
    }
    if total_lits > 0 {
        if total_lits <= 64 {
            for cmd in cmds {
                if cmd.ins_len > 0 {
                    let s = cmd.lit_start as usize;
                    for &b in &win[s..s + cmd.ins_len as usize] {
                        scratch.lit_freqs[usize::from(b)] = 0;
                    }
                }
            }
        } else {
            scratch.lit_freqs[min_lit..=max_lit].fill(0);
        }
    }
    // Encode directly into `out.buf`, truncating back to `out_start` if compressed size >= raw_len.
    let out_start = out.buf.cur_len();
    out.buf.reserve_extra(raw_len + 64);
    let mut bw = LsbBitWriter::from_parts(out.buf, *out.bit_buf, *out.bit_len);
    if !out.header_emitted {
        bw.put_bits_fast(0b0011, 4); // WBITS = 18 (256 KiB window)
    }
    let mlen = raw_len - 1;
    let (mnibbles_code, mlen_bits) = mnibbles_for_mlen(mlen);
    bw.put_bits_fast(u32::from(out.is_last), 1);
    if out.is_last {
        bw.put_bits_fast(0, 1); // ISLASTEMPTY = 0
    }
    bw.put_bits_fast(mnibbles_code, 2);
    bw.put_bits_fast(mlen as u32, mlen_bits);
    if !out.is_last {
        bw.put_bits_fast(0, 1); // ISUNCOMPRESSED = 0
    }
    // NBLTYPESL = 1, NBLTYPESI = 1, NBLTYPESD = 1
    bw.put_bits_fast(0, 3);
    if let Some((lit0_info, lit1_info, lit0_bound, lit1_bound)) = two_lit_trees {
        // NPOSTFIX = 0 (2 bits), NDIRECT = 0 (4 bits), Context mode 0 = UTF8 (2 bits: 0b10), NTREESL = 2 (0b0001)
        bw.put_bits_fast(0x80 | (0b0001 << 8), 12);
        // Context map (64 entries): use_rle=0, simple 2-sym prefix {0,1} = 0x25 (6 bits), 44x0, 20x1, IMTF=0, NTREESD=1 (0).
        bw.put_bits_fast(0x25 << 1, 7);
        bw.put_bits_fast(0, 22);
        bw.put_bits_fast(0, 22);
        bw.put_bits_fast((1u32 << 20) - 1, 22);
        write_prefix_code(&mut bw, &scratch.lit_lens[..lit0_bound], 256, lit0_info, &mut scratch.rle_tokens[..]);
        write_prefix_code(&mut bw, &scratch.lit_lens2[..lit1_bound], 256, lit1_info, &mut scratch.rle_tokens[..]);
    } else {
        // NPOSTFIX = 0 (2), NDIRECT = 0 (4), Context mode 0 = LSB6 (2), NTREESL = 1 (1), NTREESD = 1 (1)
        bw.put_bits_fast(0, 10);
        write_prefix_code(&mut bw, &scratch.lit_lens[..lit_bound], 256, lit_info, &mut scratch.rle_tokens[..]);
    }
    write_prefix_code(&mut bw, &scratch.iac_lens[..iac_bound], 704, iac_info, &mut scratch.rle_tokens[..]);
    let dist_slice = if has_dist { &scratch.dist_lens[..=max_dist] } else { &[] };
    write_prefix_code(&mut bw, dist_slice, 64, dist_info, &mut scratch.rle_tokens[..]);
    let (lit_nz, iac_nz, dist_nz) = (lit_info.nz, iac_info.nz, dist_info.nz);
    for cmd in cmds {
        if iac_nz > 1 {
            let s = usize::from(cmd.iac);
            bw.put_bits_fast(u32::from(scratch.iac_codes[s]), scratch.iac_lens[s]);
        }
        bw.put_bits_fast(u32::from(cmd.ins_ex), cmd.ins_nb);
        bw.put_bits_fast(u32::from(cmd.copy_ex), cmd.copy_nb);
        if cmd.ins_len > 0 {
            let lit_start = cmd.lit_start as usize;
            let lit_end = lit_start + cmd.ins_len as usize;
            if let Some((lit0_info, lit1_info, _, _)) = two_lit_trees {
                for i in lit_start..lit_end {
                    let s = usize::from(win[i]);
                    if lit_utf8_tree(win, i, out.block_start, out.prev1, out.prev2) == 0 {
                        if lit0_info.nz > 1 {
                            bw.put_bits_fast(u32::from(scratch.lit_codes[s]), scratch.lit_lens[s]);
                        }
                    } else if lit1_info.nz > 1 {
                        bw.put_bits_fast(u32::from(scratch.lit_codes2[s]), scratch.lit_lens2[s]);
                    }
                }
            } else if lit_nz > 1 {
                for &b in &win[lit_start..lit_end] {
                    let s = usize::from(b);
                    bw.put_bits_fast(u32::from(scratch.lit_codes[s]), scratch.lit_lens[s]);
                }
            }
        }
        if cmd.dcode != NO_DCODE {
            if dist_nz > 1 {
                let s = usize::from(cmd.dcode);
                bw.put_bits_fast(u32::from(scratch.dist_codes[s]), scratch.dist_lens[s]);
            }
            bw.put_bits_fast(u32::from(cmd.dist_ex), cmd.dist_nb);
        }
    }
    // Maintain all-zero invariant on `iac_lens` and `dist_lens` for sparse active-index Huffman building.
    for &sym in &iac_active[..iac_nz] {
        scratch.iac_lens[usize::from(sym)] = 0;
    }
    for &sym in &dist_active[..dist_nz] {
        scratch.dist_lens[usize::from(sym)] = 0;
    }
    if out.is_last {
        bw.align_zero();
    }
    let (next_bit_buf, next_bit_len) = bw.into_parts_flushed();
    if out.buf.cur_len() - out_start >= raw_len {
        out.buf.truncate_to(out_start);
        return false;
    }
    *out.bit_buf = next_bit_buf;
    *out.bit_len = next_bit_len;
    true
}
#[inline(always)]
fn push_br_tail_lits(cmds: &mut Vec<BrCmd>, anchor: usize, end: usize) {
    if anchor < end {
        let ins_len = end - anchor;
        let (ins_c, ins_ex, ins_nb) = find_insert_code(ins_len);
        let iac = combine_iac(ins_c, 0);
        cmds.push(BrCmd { lit_start: anchor as u32, ins_len: ins_len as u32, iac, ins_ex: ins_ex as u16, copy_ex: 0, dist_ex: 0, dcode: NO_DCODE, ins_nb, copy_nb: 0, dist_nb: 0 });
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BrEncState {
    Streaming,
    Finishing,
    Done,
}
#[derive(Clone, Debug)]
struct BrotliEncInner {
    window: Vec<u8>,
    block_start: usize,
    win_base: u32,
    dict_slid: usize,
    total_written: usize,
    last_dist: [usize; 4],
    prev1: u8,
    prev2: u8,
    out_buf: Vec<u8>,
    out_pos: usize,
    bit_buf: u64,
    bit_len: u8,
    header_emitted: bool,
    hc: BrHashChain,
    cmds: Vec<BrCmd>,
    huff_scratch: Option<Box<BrotliHuffScratch>>,
    dict: Option<BrotliSharedDictionary>,
    oneshot_htab: super::OneshotHtab,
}
impl BrotliEncInner {
    fn new() -> Self {
        Self {
            window: Vec::new(),
            block_start: 0,
            win_base: 1,
            dict_slid: 0,
            total_written: 0,
            last_dist: [4, 11, 15, 16],
            prev1: 0,
            prev2: 0,
            out_buf: Vec::new(),
            out_pos: 0,
            bit_buf: 0,
            bit_len: 0,
            header_emitted: false,
            hc: BrHashChain::new(),
            cmds: Vec::new(),
            huff_scratch: None,
            dict: None,
            oneshot_htab: super::OneshotHtab::new(),
        }
    }
    fn reset(&mut self) {
        let used = self.window.len();
        self.window.clear();
        self.out_buf.clear();
        self.cmds.clear();
        (self.block_start, self.dict_slid, self.total_written, self.last_dist, self.prev1, self.prev2, self.out_pos, self.bit_buf, self.bit_len, self.header_emitted) = (0, 0, 0, [4, 11, 15, 16], 0, 0, 0, 0, 0, false);
        self.hc.reset_advance(&mut self.win_base, used);
    }
    #[inline(always)]
    fn record_window_block(&mut self, raw_len: usize) {
        let end = self.window.len();
        (self.prev2, self.prev1) = if raw_len >= 2 { (self.window[end - 2], self.window[end - 1]) } else { (self.prev1, self.window[end - 1]) };
        self.total_written = self.total_written.saturating_add(raw_len);
    }
    #[inline(always)]
    fn put_bits(&mut self, val: u32, nbits: u8) {
        let mut bw = LsbBitWriter::from_parts(&mut self.out_buf, self.bit_buf, self.bit_len);
        bw.put_bits(val, nbits);
        (self.bit_buf, self.bit_len) = bw.into_parts_flushed();
    }
    #[inline(always)]
    fn align_zero(&mut self) {
        let mut bw = LsbBitWriter::from_parts(&mut self.out_buf, self.bit_buf, self.bit_len);
        bw.align_zero();
        (self.bit_buf, self.bit_len) = bw.into_parts();
    }
    fn ensure_stream_header(&mut self) {
        if !self.header_emitted {
            // WBITS = 18 (256 KiB window): bit 1 followed by n=1 (3 bits) -> 0b0011
            self.put_bits(0b0011, 4);
            self.header_emitted = true;
        }
    }
    fn emit_uncompressed_meta_from_window(&mut self) {
        let raw_len = self.window.len() - self.block_start;
        if raw_len == 0 {
            return;
        }
        self.ensure_stream_header();
        let mlen = raw_len - 1;
        let (mnibbles_code, mlen_bits) = mnibbles_for_mlen(mlen);
        self.put_bits(0, 1); // ISLAST = 0
        self.put_bits(mnibbles_code, 2);
        self.put_bits(mlen as u32, mlen_bits);
        self.put_bits(1, 1); // ISUNCOMPRESSED = 1
        self.align_zero();
        self.out_buf.extend_from_slice(&self.window[self.block_start..]);
        self.record_window_block(raw_len);
    }
    fn emit_empty_last_meta(&mut self) {
        self.ensure_stream_header();
        self.put_bits(1, 1); // ISLAST = 1
        self.put_bits(1, 1); // ISLASTEMPTY = 1
        self.align_zero();
    }
    fn emit_empty_metadata_sync(&mut self) {
        self.ensure_stream_header();
        self.put_bits(0, 1); // ISLAST = 0
        self.put_bits(3, 2); // MNIBBLES = 0 (metadata)
        self.put_bits(0, 1); // reserved = 0
        self.put_bits(0, 2); // MSKIPBYTES = 0
        self.align_zero();
    }
    fn try_emit_compressed_meta(&mut self, level: CompressionLevel, is_last: bool) -> bool {
        let max_chain = level.max_chain();
        let start = self.block_start;
        let end = self.window.len();
        let raw_len = end - start;
        if raw_len < 16 {
            return false;
        }
        let use_prev = max_chain > 1;
        let use_static_dict = level.brotli_use_static_dict();
        self.hc.ensure_tables(use_prev);
        self.cmds.clear();
        let saved_last_dist = self.last_dist;
        let mut last_dist = self.last_dist;
        let win = &self.window;
        let win_base = self.win_base;
        let mut pos = start;
        let mut anchor = start;
        let mut misses = 0usize;
        let mut matched_bytes = 0usize;
        let dict_inner = self.dict.as_ref().map(|d| &*d.inner);
        let dict_prefix_len = dict_inner.map_or(0, |d| d.prefix().len());
        let dict_slid = self.dict_slid;
        let static_dict = if use_static_dict { Some(&BROTLI_STATIC_DICT_INDEX.0) } else { None };
        let stream_base = self.total_written;
        while pos + 4 <= end {
            let cand = self.hc.insert(win, pos, win_base, use_prev);
            let mut best = (0usize, 0usize);
            let r0 = last_dist[0];
            if r0 > 0 && r0 <= BR_ENC_WIN_SIZE && pos >= r0 {
                let rp = pos - r0;
                if win[rp] == win[pos] && win[rp + 1] == win[pos + 1] && win[rp + 2] == win[pos + 2] && win[rp + 3] == win[pos + 3] {
                    let max_m = (end - pos).min(16_384);
                    best = (super::match_len_u64(win, rp, pos, 4, max_m), r0);
                }
            }
            let (best_len, best_dist) = self.hc.probe_with_dict(win, (pos, win_base, cand), max_chain, best, dict_inner.map(|d| (&d.hc, d.prefix(), dict_slid)), true);
            // If LZ77 match is short/absent and static dictionary is enabled, probe RFC 7932 static dictionary.
            let mut dict_hit: Option<(usize, usize, usize, usize)> = None;
            if best_len < 6
                && let Some(sd) = static_dict
                && let Some(hit) = sd.find_match(&win[pos..end])
                && hit.0 >= 6
                && hit.0 > best_len + 1
            {
                dict_hit = Some(hit);
            }
            if let Some((tlen, clen, widx, tid)) = dict_hit {
                misses = 0;
                matched_bytes += tlen;
                let max_dist = stream_base.saturating_add(pos - start).saturating_add(dict_prefix_len).min(BR_ENC_WIN_SIZE);
                push_br_static_dict_cmd(&mut self.cmds, anchor, pos, (clen, widx, tid), max_dist);
                self.hc.insert_intermediate(win, pos, tlen, win_base, use_prev);
                pos += tlen;
                anchor = pos;
            } else if best_len >= 4 {
                let (mut best_len, mut best_dist) = (best_len, best_dist);
                if level.as_level() >= 7
                    && let Some((nl, nd)) = self.hc.try_lazy_match(win, (pos, end, win_base), use_prev, max_chain, (best_len, best_len + 1))
                {
                    (pos, best_len, best_dist) = (pos + 1, nl, nd);
                }
                misses = 0;
                matched_bytes += best_len;
                push_br_match_cmd(&mut self.cmds, anchor, pos, best_len, best_dist, &mut last_dist);
                self.hc.insert_intermediate(win, pos, best_len, win_base, use_prev);
                pos += best_len;
                anchor = pos;
            } else {
                misses += 1;
                pos += 1 + (misses >> 5).min(15);
            }
        }
        // Fast bailout on incompressible blocks before allocating/zeroing freq tables or building 3 Huffman trees.
        if raw_len >= 256 && !level.brotli_use_context_model() && (self.cmds.is_empty() || matched_bytes <= self.cmds.len() * 2 + 8) {
            self.last_dist = saved_last_dist;
            return false;
        }
        push_br_tail_lits(&mut self.cmds, anchor, end);
        let scratch = ensure_boxed(&mut self.huff_scratch, BrotliHuffScratch::new);
        let meta_out = BrMetaOut {
            buf: &mut self.out_buf,
            bit_buf: &mut self.bit_buf,
            bit_len: &mut self.bit_len,
            header_emitted: self.header_emitted,
            is_last,
            use_ctx_model: level.brotli_use_context_model(),
            block_start: start,
            prev1: self.prev1,
            prev2: self.prev2,
        };
        if emit_compressed_meta_from_cmds(win, raw_len, &self.cmds, scratch, meta_out) {
            self.header_emitted = true;
            self.last_dist = last_dist;
            self.record_window_block(raw_len);
            true
        } else {
            self.last_dist = saved_last_dist;
            false
        }
    }
    fn flush_block(&mut self, level: CompressionLevel, is_last: bool) {
        let raw_len = self.window.len() - self.block_start;
        if raw_len == 0 {
            if is_last {
                self.emit_empty_last_meta();
            }
            return;
        }
        if level.max_chain() == 0 || !self.try_emit_compressed_meta(level, is_last) {
            // Fallback: uncompressed meta-block
            self.emit_uncompressed_meta_from_window();
            if is_last {
                self.emit_empty_last_meta();
            }
        }
        self.hc.slide_window_tracked(&mut self.window, &mut self.block_start, &mut self.win_base, &mut self.dict_slid);
    }
    #[inline(never)]
    fn encode_oneshot_from_window(&mut self, level: CompressionLevel, output: &mut [u8], out_pos: &mut usize) -> bool {
        let win = &self.window[..];
        let end = win.len();
        let dst = &mut output[*out_pos..];
        if end == 0 {
            self.header_emitted = true;
            if !dst.is_empty() {
                dst[0] = 0x06;
                *out_pos += 1;
                return true;
            }
            self.out_buf.push(0x06);
            return false;
        }
        let emit_uncomp = |out_buf: &mut Vec<u8>, dst: &mut [u8], out_pos: &mut usize| -> bool {
            let mlen = (end - 1) as u32;
            let hdr = (mlen << 4) | (1u32 << 20);
            if dst.len() >= end + 4 {
                dst[0] = hdr as u8;
                dst[1] = (hdr >> 8) as u8;
                dst[2] = (hdr >> 16) as u8;
                dst[3..3 + end].copy_from_slice(win);
                dst[3 + end] = 0x03;
                *out_pos += end + 4;
                true
            } else {
                out_buf.reserve(end + 4);
                out_buf.push(hdr as u8);
                out_buf.push((hdr >> 8) as u8);
                out_buf.push((hdr >> 16) as u8);
                out_buf.extend_from_slice(win);
                out_buf.push(0x03);
                false
            }
        };
        if level.is_none() || end <= 32 {
            self.header_emitted = true;
            return emit_uncomp(&mut self.out_buf, dst, out_pos);
        }
        self.cmds.clear();
        let mut last_dist = [4usize, 11, 15, 16];
        let (cmds, htab) = (&mut self.cmds, &mut self.oneshot_htab);
        let (anchor, matched_bytes) = if level.as_level() >= 4 && end > 4096 {
            let (mut pos, mut anchor, mut matched, mut misses) = (0usize, 0usize, 0usize, 0usize);
            let gen_base = htab.alloc_gen(end);
            while pos + 4 <= end {
                let (mut best_len, mut best_dist) = (0usize, 0usize);
                if let Some(cand) = htab.probe_insert(win, pos, gen_base)
                    && cand < pos
                    && pos - cand <= BR_ENC_WIN_SIZE
                    && win[cand..cand + 4] == win[pos..pos + 4]
                {
                    best_len = super::match_len_u64(win, cand, pos, 4, (end - pos).min(16_384));
                    best_dist = pos - cand;
                }
                if best_len < 6
                    && let Some((tlen, clen, widx, tid)) = BROTLI_STATIC_DICT_INDEX.0.find_match(&win[pos..end])
                    && tlen >= 6
                    && tlen > best_len + 1
                {
                    misses = 0;
                    matched += tlen;
                    push_br_static_dict_cmd(cmds, anchor, pos, (clen, widx, tid), pos.min(BR_ENC_WIN_SIZE));
                    pos += tlen;
                    anchor = pos;
                } else if best_len >= 4 {
                    misses = 0;
                    matched += best_len;
                    push_br_match_cmd(cmds, anchor, pos, best_len, best_dist, &mut last_dist);
                    pos += best_len;
                    anchor = pos;
                } else {
                    misses += 1;
                    pos += 1 + (misses >> 5).min(15);
                }
            }
            (anchor, matched)
        } else {
            htab.scan::<15, false>(win, 0, |anchor, pos, len, dist| {
                push_br_match_cmd(cmds, anchor, pos, len, dist, &mut last_dist);
                0
            })
        };
        let cmds_len = self.cmds.len();
        if cmds_len > 0 && (matched_bytes > cmds_len * 2 + 8 || end < 256) {
            push_br_tail_lits(&mut self.cmds, anchor, end);
            let scratch = ensure_boxed(&mut self.huff_scratch, BrotliHuffScratch::new);
            let (mut bit_buf, mut bit_len) = (0u64, 1u8);
            if dst.len() >= end + 4 {
                let mut direct = super::SliceOut::<true>::new(dst);
                let meta_out = BrMetaOut { buf: &mut direct, bit_buf: &mut bit_buf, bit_len: &mut bit_len, header_emitted: true, is_last: true, use_ctx_model: false, block_start: 0, prev1: 0, prev2: 0 };
                if emit_compressed_meta_from_cmds(win, end, &self.cmds, scratch, meta_out) && direct.pos != usize::MAX {
                    *out_pos += direct.pos;
                    self.header_emitted = true;
                    return true;
                }
            } else {
                let saved_len = self.out_buf.len();
                let meta_out = BrMetaOut { buf: &mut self.out_buf, bit_buf: &mut bit_buf, bit_len: &mut bit_len, header_emitted: true, is_last: true, use_ctx_model: false, block_start: 0, prev1: 0, prev2: 0 };
                if emit_compressed_meta_from_cmds(win, end, &self.cmds, scratch, meta_out) {
                    self.header_emitted = true;
                    return false;
                }
                self.out_buf.truncate(saved_len);
            }
        }
        self.header_emitted = true;
        emit_uncomp(&mut self.out_buf, dst, out_pos)
    }
    #[inline]
    fn drain_out(&mut self, output: &mut [u8], out_pos: &mut usize) {
        drain_vec_out(&mut self.out_buf, &mut self.out_pos, output, out_pos);
    }
}
/// Pure-Rust, zero-dependency, `no_std` + `alloc` streaming RFC 7932 Brotli encoder
/// implementing [`StreamCodec`] with uncompressed and LZ77+Huffman compressed meta-blocks.
///
/// ```rust
/// use marbhttp_body::codec::{BrotliDecoder, BrotliEncoder, CompressionLevel, StreamCodec};
///
/// let mut enc = BrotliEncoder::with_level(CompressionLevel::Fast);
/// let mut wire = [0u8; 128];
/// let e = enc.process(b"brotli roundtrip!", &mut wire, true).unwrap();
/// assert!(enc.is_finished());
///
/// let mut dec = BrotliDecoder::new();
/// let mut out = [0u8; 64];
/// let d = dec.process(&wire[..e.produced], &mut out, true).unwrap();
/// assert_eq!(&out[..d.produced], b"brotli roundtrip!");
/// ```
#[derive(Clone, Debug)]
pub struct BrotliEncoder {
    state: BrEncState,
    level: CompressionLevel,
    inner: Option<Box<BrotliEncInner>>,
}
const _: () = assert!(core::mem::size_of::<BrotliEncoder>() <= 24);
marbhttp_header_secure::impl_default!(BrotliEncoder => Self::new());
impl BrotliEncoder {
    /// Creates a new streaming RFC 7932 Brotli encoder using [`CompressionLevel::Default`].
    #[inline]
    pub fn new() -> Self {
        Self::with_level(CompressionLevel::Default)
    }
    /// Creates a new streaming RFC 7932 Brotli encoder with the given [`CompressionLevel`].
    #[inline]
    pub fn with_level(level: CompressionLevel) -> Self {
        Self { state: BrEncState::Streaming, level, inner: None }
    }
    /// Returns the configured [`CompressionLevel`].
    #[inline(always)]
    pub const fn level(&self) -> CompressionLevel {
        self.level
    }
    /// Attaches a reusable [`BrotliSharedDictionary`] for RFC 9842 shared-dictionary encoding.
    #[inline]
    pub fn with_dictionary(mut self, dict: BrotliSharedDictionary) -> Self {
        let inner = ensure_boxed(&mut self.inner, BrotliEncInner::new);
        inner.dict = Some(dict);
        self
    }
    /// Returns the attached [`BrotliSharedDictionary`], if any.
    #[inline(always)]
    pub fn dictionary(&self) -> Option<&BrotliSharedDictionary> {
        self.inner.as_deref().and_then(|i| i.dict.as_ref())
    }
    #[inline(always)]
    fn is_at_stream_start(&self) -> bool {
        self.inner.as_deref().is_none_or(|i| !i.header_emitted && i.window.is_empty() && i.out_buf.is_empty())
    }
    #[inline(always)]
    fn emit_oneshot_uncompressed(&mut self, input: &[u8], output: &mut [u8]) -> CodecProgress {
        let len = input.len();
        let mlen = (len - 1) as u32;
        let hdr = (mlen << 4) | (1u32 << 20);
        output[0] = hdr as u8;
        output[1] = (hdr >> 8) as u8;
        output[2] = (hdr >> 16) as u8;
        output[3..3 + len].copy_from_slice(input);
        output[3 + len] = 0x03;
        self.state = BrEncState::Done;
        CodecProgress { consumed: len, produced: len + 4, finished: true }
    }
    #[inline]
    fn try_encode_oneshot(&mut self, input: &[u8], output: &mut [u8]) -> Option<CodecProgress> {
        if input.is_empty() {
            if output.is_empty() {
                return None;
            }
            output[0] = 0x06;
            self.state = BrEncState::Done;
            return Some(CodecProgress { consumed: 0, produced: 1, finished: true });
        }
        let has_dict = self.inner.as_deref().is_some_and(|i| i.dict.is_some());
        if (self.level.is_none() || (!has_dict && input.len() <= 32)) && input.len() <= 65_536 && output.len() >= input.len() + 4 {
            return Some(self.emit_oneshot_uncompressed(input, output));
        }
        // Balanced-high/best levels (`>= 6`) use deeper hash chains + static dictionary + context modeling.
        if self.level.as_level() >= 6 {
            return None;
        }
        if !has_dict && self.is_at_stream_start() && input.len() <= 16_384 && output.len() >= input.len() + 4 {
            let inner = ensure_boxed(&mut self.inner, BrotliEncInner::new);
            inner.cmds.clear();
            let mut last_dist = [4usize, 11, 15, 16];
            let end = input.len();
            let cmds = &mut inner.cmds;
            let (anchor, matched_bytes) = if self.level.as_level() >= 4 && end > 4096 {
                // Default oneshot payloads in (4 KiB..=16 KiB]: combine oneshot LZ77 with static dictionary probes.
                let mut pos = 0usize;
                let mut anchor = 0usize;
                let mut matched = 0usize;
                let mut misses = 0usize;
                let htab = &mut inner.oneshot_htab;
                let gen_base = htab.alloc_gen(end);
                while pos + 4 <= end {
                    let mut best_len = 0usize;
                    let mut best_dist = 0usize;
                    if let Some(cand) = htab.probe_insert(input, pos, gen_base)
                        && cand < pos
                        && pos - cand <= BR_ENC_WIN_SIZE
                        && input[cand..cand + 4] == input[pos..pos + 4]
                    {
                        best_len = super::match_len_u64(input, cand, pos, 4, (end - pos).min(16_384));
                        best_dist = pos - cand;
                    }
                    if best_len < 6
                        && let Some((tlen, clen, widx, tid)) = BROTLI_STATIC_DICT_INDEX.0.find_match(&input[pos..end])
                        && tlen >= 6
                        && tlen > best_len + 1
                    {
                        misses = 0;
                        matched += tlen;
                        push_br_static_dict_cmd(cmds, anchor, pos, (clen, widx, tid), pos.min(BR_ENC_WIN_SIZE));
                        pos += tlen;
                        anchor = pos;
                    } else if best_len >= 4 {
                        misses = 0;
                        matched += best_len;
                        push_br_match_cmd(cmds, anchor, pos, best_len, best_dist, &mut last_dist);
                        pos += best_len;
                        anchor = pos;
                    } else {
                        misses += 1;
                        pos += 1 + (misses >> 5).min(15);
                    }
                }
                (anchor, matched)
            } else {
                inner.oneshot_htab.scan::<15, false>(input, 0, |anchor, pos, len, dist| {
                    push_br_match_cmd(cmds, anchor, pos, len, dist, &mut last_dist);
                    0
                })
            };
            let cmds_len = inner.cmds.len();
            if cmds_len > 0 && (matched_bytes > cmds_len * 2 + 8 || end < 256) {
                push_br_tail_lits(&mut inner.cmds, anchor, end);
                let scratch = ensure_boxed(&mut inner.huff_scratch, BrotliHuffScratch::new);
                let (mut bit_buf, mut bit_len) = (0u64, 1u8);
                let mut direct = super::SliceOut::<true>::new(output);
                let meta_out = BrMetaOut { buf: &mut direct, bit_buf: &mut bit_buf, bit_len: &mut bit_len, header_emitted: true, is_last: true, use_ctx_model: false, block_start: 0, prev1: 0, prev2: 0 };
                let ok = emit_compressed_meta_from_cmds(input, end, &inner.cmds, scratch, meta_out);
                if ok && direct.pos != usize::MAX {
                    let produced = direct.pos;
                    self.state = BrEncState::Done;
                    return Some(CodecProgress { consumed: end, produced, finished: true });
                }
            }
            return Some(self.emit_oneshot_uncompressed(input, output));
        }
        None
    }
}
impl StreamCodec for BrotliEncoder {
    fn process(&mut self, input: &[u8], output: &mut [u8], is_eof: bool) -> Result<CodecProgress, CE> {
        if matches!(self.state, BrEncState::Done) {
            return super::check_done(input);
        }
        if matches!(self.state, BrEncState::Streaming)
            && is_eof
            && self.is_at_stream_start()
            && let Some(prog) = self.try_encode_oneshot(input, output)
        {
            return Ok(prog);
        }
        let level = self.level;
        let mut state = self.state;
        let inner = ensure_boxed(&mut self.inner, BrotliEncInner::new);
        let (mut in_pos, mut out_pos) = (0usize, 0usize);
        loop {
            inner.drain_out(output, &mut out_pos);
            if inner.out_pos < inner.out_buf.len() {
                self.state = state;
                return Ok(CodecProgress { consumed: in_pos, produced: out_pos, finished: false });
            }
            match state {
                BrEncState::Streaming => {
                    if in_pos < input.len() {
                        let pending = inner.window.len() - inner.block_start;
                        let room = BR_ENC_BLOCK_MAX - pending;
                        let take = room.min(input.len() - in_pos);
                        inner.window.extend_from_slice(&input[in_pos..in_pos + take]);
                        in_pos += take;
                        if inner.window.len() - inner.block_start == BR_ENC_BLOCK_MAX && (in_pos < input.len() || !is_eof) {
                            inner.flush_block(level, false);
                        }
                        continue;
                    }
                    if is_eof {
                        if !inner.header_emitted && inner.block_start == 0 && inner.out_buf.is_empty() && inner.dict.is_none() && level.as_level() < 6 && inner.window.len() <= 16_384 {
                            if inner.encode_oneshot_from_window(level, output, &mut out_pos) {
                                self.state = BrEncState::Done;
                                return Ok(CodecProgress { consumed: in_pos, produced: out_pos, finished: true });
                            }
                            state = BrEncState::Finishing;
                            continue;
                        }
                        inner.flush_block(level, true);
                        state = BrEncState::Finishing;
                        continue;
                    }
                    self.state = state;
                    return Ok(CodecProgress { consumed: in_pos, produced: out_pos, finished: false });
                }
                BrEncState::Finishing | BrEncState::Done => {
                    self.state = BrEncState::Done;
                    return Ok(CodecProgress { consumed: in_pos, produced: out_pos, finished: true });
                }
            }
        }
    }
    fn sync_flush(&mut self, output: &mut [u8]) -> Result<CodecProgress, CE> {
        if matches!(self.state, BrEncState::Done) {
            return Ok(CodecProgress { consumed: 0, produced: 0, finished: true });
        }
        let level = self.level;
        let state = self.state;
        let inner = ensure_boxed(&mut self.inner, BrotliEncInner::new);
        let mut out_pos = 0usize;
        if matches!(state, BrEncState::Streaming) {
            if inner.window.len() > inner.block_start {
                inner.flush_block(level, false);
            }
            if inner.bit_len != 0 {
                inner.emit_empty_metadata_sync();
            }
        }
        inner.drain_out(output, &mut out_pos);
        Ok(CodecProgress { consumed: 0, produced: out_pos, finished: inner.out_pos == inner.out_buf.len() })
    }
    #[inline(always)]
    fn is_finished(&self) -> bool {
        matches!(self.state, BrEncState::Done)
    }
    fn reset(&mut self) {
        self.state = BrEncState::Streaming;
        if let Some(inner) = self.inner.as_deref_mut()
            && !(inner.window.is_empty() && inner.out_buf.is_empty() && !inner.header_emitted && inner.dict.is_none())
        {
            inner.reset();
        }
    }
}
