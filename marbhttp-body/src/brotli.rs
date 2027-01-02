use super::{
    bit_rev_u16, build_huff_lengths_and_codes_with_scratch, build_huff_lengths_from_active, drain_vec_out, ensure_boxed, Aligned64, CodecError as CE, CodecProgress, CompressionLevel, HashChain, LsbBitWriter, RingWindow,
    StreamCodec, DEFAULT_MAX_BROTLI_WINDOW_BYTES,
};
use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
use marbhttp_header_secure::bail_if;
/// Default maximum byte length accepted when constructing a [`BrotliSharedDictionary`] (16 MiB).
pub const DEFAULT_MAX_BROTLI_DICT_BYTES: usize = 16 * 1024 * 1024;
#[derive(Debug)]
struct BrotliSharedDictInner {
    bytes: Vec<u8>,
    sha256: [u8; 32],
    prefix_start: usize,
    #[cfg(feature = "std")]
    hc: std::sync::OnceLock<BrHashChain>,
}
impl BrotliSharedDictInner {
    #[inline(always)]
    fn prefix(&self) -> &[u8] {
        &self.bytes[self.prefix_start..]
    }
    fn build_hc(prefix: &[u8]) -> BrHashChain {
        let mut hc = BrHashChain::new();
        if prefix.len() >= 4 {
            let win = prefix.len().min(BR_ENC_WIN_SIZE);
            hc.ensure_tables_for(true, win);
            for pos in 0..=prefix.len() - 4 {
                let _ = hc.insert(prefix, pos, 1, true, win);
            }
        }
        hc
    }
    #[cfg(feature = "std")]
    fn encoder_hc(&self) -> &BrHashChain {
        self.hc.get_or_init(|| Self::build_hc(self.prefix()))
    }
}
/// Reusable, pre-indexed raw shared dictionary for [`BrotliDecoder`], [`BrotliEncoder`], and RFC 9842 `dcb` (Dictionary-Compressed Brotli) streams.
///
/// Cloning is O(1) (`Arc`-backed) so one dictionary can be shared across concurrent encoders and decoders without copying dictionary bytes or re-indexing the match hash table.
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
    pub fn new(bytes: &[u8]) -> Result<Self, CE> {
        Self::with_max_size(bytes, DEFAULT_MAX_BROTLI_DICT_BYTES)
    }
    /// Creates a reusable Brotli shared dictionary enforcing an explicit `max_dict_bytes` cap.
    pub fn with_max_size(bytes: &[u8], max_dict_bytes: usize) -> Result<Self, CE> {
        bail_if!(bytes.len() > max_dict_bytes, CE::DecompressedTooLarge);
        let sha256 = crate::digest::Sha256::digest(bytes);
        let prefix_start = bytes.len().saturating_sub(BR_ENC_WIN_SIZE);
        let owned = bytes.to_vec();
        Ok(Self {
            inner: Arc::new(BrotliSharedDictInner {
                bytes: owned,
                sha256,
                prefix_start,
                #[cfg(feature = "std")]
                hc: std::sync::OnceLock::new(),
            }),
        })
    }
    /// Returns the raw dictionary bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.inner.bytes
    }
    /// Returns the precomputed RFC 9842 SHA-256 digest of the dictionary bytes.
    pub fn sha256(&self) -> [u8; 32] {
        self.inner.sha256
    }
}
/// RFC 7932 Appendix A static dictionary (122,784 bytes) stored in `.rodata`.
static DICT_DATA: [u8; 122_784] = *include_bytes!("brotli_dict.bin");
const DICT_MIN_LEN: usize = 4;
const DICT_MAX_LEN: usize = 24;
const DICT_SIZE_BITS: [u8; 25] = [0, 0, 0, 0, 10, 10, 11, 11, 10, 10, 10, 10, 10, 9, 9, 8, 7, 7, 8, 7, 7, 6, 6, 5, 5];
static DICT_OFFSETS: [u32; 25] = [0, 0, 0, 0, 0, 4096, 9216, 21504, 35840, 44032, 53248, 63488, 74752, 87040, 93696, 100864, 104704, 106752, 108928, 113536, 115968, 118528, 119872, 121280, 122016];
/// Packed RFC 7932 Appendix B transform descriptor indexing into [`TRANSFORM_BYTES`] (4 bytes, zero pointers). Bit layout: `prefix_off (9) | (prefix_len (4) << 9) | (suffix_len (4) << 13) | (op (5) << 17)`.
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
        &TRANSFORM_BYTES[off..off + len]
    }
    #[inline(always)]
    fn suffix(self) -> &'static [u8] {
        let off = ((self.0 & 0x1FF) + ((self.0 >> 9) & 0xF)) as usize;
        let len = ((self.0 >> 13) & 0xF) as usize;
        &TRANSFORM_BYTES[off..off + len]
    }
    #[inline(always)]
    const fn op(self) -> u8 {
        ((self.0 >> 17) & 0x1F) as u8
    }
}
const TRANSFORM_SPEC: [u8; 121] = [
    0, 0, 0, 12, 10, 0, 0, 0, 0, 10, 0, 13, 1, 0, 0, 10, 0, 0, 0, 0, 0, 0, 0, 3, 0, 0, 14, 2, 0, 0, 10, 0, 0, 0, 15, 0, 0, 0, 0, 16, 17, 0, 4, 0, 11, 0, 0, 0, 7, 1, 0, 0, 0, 0, 20, 18, 6, 0, 10, 8, 0, 0, 0, 5, 9, 10,
    10, 0, 11, 10, 0, 0, 0, 0, 10, 0, 0, 0, 10, 10, 0, 0, 0, 11, 0, 11, 0, 11, 10, 0, 0, 10, 0, 0, 11, 0, 10, 11, 0, 10, 0, 11, 0, 0, 10, 11, 0, 11, 10, 10, 11, 11, 11, 11, 11, 11, 11, 11, 10, 11, 10,
];
const TRANSFORM_STRS: &[u8] = b"\0\0\0 \0 \0 \0\0\0\0 \0\0 the \0 \0\0s \0 \0\0 of \0\0\0\0 and \0\0\0\0\0, \0 \0\0, \0 \0 \0\0 in \0\0 to \0e \0 \0\0\"\0\0.\0\0\">\0\0\n\0\0\0\0]\0\0 for \0\0\0\0\0\0 a \
\0\0 that \0 \0\0\0. \0.\0\0 \0, \0\0\0\0 with \0\0'\0\0 from \0\0 by \0\0\0\0\0 the \0\0\0\0\0. The \0\0\0\0 on \0\0 as \0\0 is \0\0\0\0ing \0\0\n\t\0\0:\0 \0. \0\0ed \
\0\0\0\0\0\0\0\0(\0\0, \0\0\0\0 at \0\0ly \0 the \0 of \0\0\0\0\0 \0, \0\0\"\0.\0(\0\0 \0\0\">\0\0=\"\0 \0.\0.com/\0\0 the \0 of the \0\0'\0\0. This \0\0,\0.\0 \0\0(\0\0.\
\0\0 not \0 \0=\"\0\0er \0 \0 \0\0al \0 \0\0\0='\0\0\"\0\0. \0 \0(\0\0ful \0 \0. \0\0ive \0\0less \0\0'\0\0est \0 \0.\0\0\">\0 \0='\0\0,\0\0ize \0\0.\0\xc2\xa0\0\0 \0,\
\0\0=\"\0\0=\"\0\0ous \0\0, \0\0='\0 \0,\0 \0=\"\0 \0, \0\0,\0\0(\0\0. \0 \0.\0\0='\0 \0. \0 \0=\"\0 \0='\0 \0='\0";
const TRANSFORM_BYTES_LEN: usize = TRANSFORM_STRS.len() - 242;
/// RFC 7932 Appendix B flat prefix/suffix byte pool in pure `.rodata` (zero PIE relocations).
static TRANSFORM_BYTES: [u8; TRANSFORM_BYTES_LEN] = {
    let mut buf = [0u8; TRANSFORM_BYTES_LEN];
    let (mut off, mut i) = (0usize, 0usize);
    while i < TRANSFORM_STRS.len() {
        let b = TRANSFORM_STRS[i];
        if b != 0 {
            buf[off] = b;
            off += 1;
        }
        i += 1;
    }
    buf
};
/// RFC 7932 Appendix B static dictionary transforms (121 entries) in pure `.rodata` (zero PIE relocations).
static TRANSFORMS: [TransformDesc; 121] = {
    let mut out = [TransformDesc(0); 121];
    let (mut off, mut pos, mut i) = (0usize, 0usize, 0usize);
    while i < 121 {
        let p0 = pos;
        while TRANSFORM_STRS[pos] != 0 {
            pos += 1;
        }
        let pre_len = pos - p0;
        pos += 1;
        let s0 = pos;
        while TRANSFORM_STRS[pos] != 0 {
            pos += 1;
        }
        let suf_len = pos - s0;
        pos += 1;
        out[i] = TransformDesc::pack(off, pre_len, TRANSFORM_SPEC[i], suf_len);
        off += pre_len + suf_len;
        i += 1;
    }
    out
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
#[repr(C, align(64))]
struct BrotliTables {
    insert_base: [u16; 24],
    copy_base: [u16; 24],
    blen_base: [u16; 26],
    cl_fixed_lut: [(u8, u8); 16],
    insert_extra: [u8; 24],
    copy_extra: [u8; 24],
    blen_extra: [u8; 26],
    dist_short_ring_idx: [u8; 16],
    dist_short_delta: [i8; 16],
    cl_code_order: [u8; 18],
    insert_range_lut: [u8; 11],
    copy_range_lut: [u8; 11],
}
static BR_TABLES: BrotliTables = BrotliTables {
    insert_base: [0, 1, 2, 3, 4, 5, 6, 8, 10, 14, 18, 26, 34, 50, 66, 98, 130, 194, 322, 578, 1090, 2114, 6210, 22594],
    copy_base: [2, 3, 4, 5, 6, 7, 8, 9, 10, 12, 14, 18, 22, 30, 38, 54, 70, 102, 134, 198, 326, 582, 1094, 2118],
    blen_base: [1, 5, 9, 13, 17, 25, 33, 41, 49, 65, 81, 97, 113, 145, 177, 209, 241, 305, 369, 497, 753, 1265, 2289, 4337, 8433, 16625],
    // Fixed 4-bit LUT for RFC 7932 §3.5 code-length prefix code: `(symbol_len, bits_consumed)`.
    cl_fixed_lut: [(0, 2), (4, 2), (3, 2), (2, 3), (0, 2), (4, 2), (3, 2), (1, 4), (0, 2), (4, 2), (3, 2), (2, 3), (0, 2), (4, 2), (3, 2), (5, 4)],
    insert_extra: [0, 0, 0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 7, 8, 9, 10, 12, 14, 24],
    copy_extra: [0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 7, 8, 9, 10, 24],
    blen_extra: [2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 6, 6, 7, 8, 9, 10, 11, 12, 13, 24],
    dist_short_ring_idx: [0, 1, 2, 3, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 1, 1],
    dist_short_delta: [0, 0, 0, 0, -1, 1, -2, 2, -3, 3, -1, 1, -2, 2, -3, 3],
    cl_code_order: [1, 2, 3, 4, 0, 5, 17, 6, 16, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    insert_range_lut: [0, 0, 0, 0, 8, 8, 0, 16, 8, 16, 16],
    copy_range_lut: [0, 8, 0, 8, 0, 8, 16, 0, 16, 8, 16],
};
// Precomputed 704-entry IAC LUT: bits [0..16]=ins_base, [16..32]=copy_base, [32..40]=ins_extra, [40..48]=copy_extra.
static BR_IAC_LUT: Aligned64<[u64; 704]> = {
    let mut lut = [0u64; 704];
    let mut iac = 0usize;
    while iac < 704 {
        let group = iac >> 6;
        let ic = BR_TABLES.insert_range_lut[group] as usize + ((iac >> 3) & 7);
        let cc = BR_TABLES.copy_range_lut[group] as usize + (iac & 7);
        lut[iac] = (BR_TABLES.insert_base[ic] as u64) | ((BR_TABLES.copy_base[cc] as u64) << 16) | ((BR_TABLES.insert_extra[ic] as u64) << 32) | ((BR_TABLES.copy_extra[cc] as u64) << 40);
        iac += 1;
    }
    Aligned64(lut)
};
const MAX_HEADER_BUF: usize = 256 * 1024;
const BR_FAST_BITS: usize = 10;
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
#[inline]
fn apply_dict_transform(word: &[u8], transform_id: usize, out: &mut [u8]) -> Result<usize, CE> {
    if transform_id == 0 {
        out[..word.len()].copy_from_slice(word);
        return Ok(word.len());
    }
    let desc = *TRANSFORMS.get(transform_id).ok_or(CE::InvalidData)?;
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
        if self.nbits <= 56 && !super::refill_lsb64::<false>(self.src, &mut self.byte_pos, &mut self.bits, &mut self.nbits) {
            self.bits &= (1u64 << self.nbits) - 1;
            while self.nbits <= 56 && self.byte_pos < self.src.len() {
                self.bits |= u64::from(self.src[self.byte_pos]) << self.nbits;
                self.nbits += 8;
                self.byte_pos += 1;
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
            bail_if!(self.nbits < nbits, BrReadErr::NeedMore);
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
            bail_if!(pad != 0, BrReadErr::Codec(CE::InvalidData));
        }
        self.rewind_unused_bytes();
        Ok(())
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
fn build_simple_entries(syms: &[u16; 4], n: usize, tree_select: u32) -> ([u16; 8], usize) {
    let mut out = [0u16; 8];
    match n {
        2 => {
            let (s0, s1) = if syms[0] < syms[1] { (syms[0], syms[1]) } else { (syms[1], syms[0]) };
            out[..2].copy_from_slice(&[(1u16 << 11) | s0, (1u16 << 11) | s1]);
            (out, 2)
        }
        3 => {
            let (a, b) = if syms[1] < syms[2] { (syms[1], syms[2]) } else { (syms[2], syms[1]) };
            let e0 = (1u16 << 11) | syms[0];
            out[..4].copy_from_slice(&[e0, (2u16 << 11) | a, e0, (2u16 << 11) | b]);
            (out, 4)
        }
        _ if tree_select == 0 => {
            let mut s = *syms;
            s.sort_unstable();
            out[..4].copy_from_slice(&[(2u16 << 11) | s[0], (2u16 << 11) | s[2], (2u16 << 11) | s[1], (2u16 << 11) | s[3]]);
            (out, 4)
        }
        _ => {
            let (a, b) = if syms[2] < syms[3] { (syms[2], syms[3]) } else { (syms[3], syms[2]) };
            let (e0, e1) = ((1u16 << 11) | syms[0], (2u16 << 11) | syms[1]);
            out.copy_from_slice(&[e0, e1, e0, (3u16 << 11) | a, e0, e1, e0, (3u16 << 11) | b]);
            (out, 8)
        }
    }
}
#[inline]
fn alloc_arena_region(arena: &mut Vec<u16>, arena_pos: &mut usize, n: usize, zero: bool) -> usize {
    let off = *arena_pos;
    let end = off + n;
    let old_len = arena.len();
    if old_len < end {
        if zero && off < old_len {
            arena[off..old_len].fill(0);
        }
        arena.resize(end, 0);
    } else if zero {
        arena[off..end].fill(0);
    }
    *arena_pos = end;
    off
}
#[inline(always)]
fn decode_prefix_slot(arena: &[u16], slot: PrefixTreeSlot, br: &mut BitReader<'_>) -> Result<u16, BrReadErr> {
    if slot.single_sym != u16::MAX {
        return Ok(slot.single_sym);
    }
    if br.nbits < 15 {
        br.refill();
    }
    bail_if!(br.nbits == 0, BrReadErr::NeedMore);
    let bits = br.bits as usize;
    let mut entry = arena[slot.fast_off as usize + (bits & usize::from(slot.fast_mask))];
    if (entry & BR_SUB_FLAG) != 0 {
        let sb = usize::from((entry >> 12) & 7) + 1;
        let sub_rel = usize::from(entry & 0x0FFF) << 1;
        let idx2 = (bits >> BR_FAST_BITS) & ((1usize << sb) - 1);
        entry = arena[slot.sub_off as usize + sub_rel + idx2];
    }
    let len = (entry >> 11) as u8;
    bail_if!(len == 0, BrReadErr::Codec(CE::InvalidData));
    bail_if!(br.nbits < len, BrReadErr::NeedMore);
    br.bits >>= len;
    br.nbits -= len;
    Ok(entry & 0x07FF)
}
fn build_prefix_slot_from_packed(arena: &mut Vec<u16>, arena_pos: &mut usize, max_bits: u8, nz_packed: &[u16], mut next_code: [u16; 16]) -> Result<PrefixTreeSlot, CE> {
    bail_if!(nz_packed.is_empty(), CE::InvalidData);
    if nz_packed.len() == 1 {
        return Ok(PrefixTreeSlot { fast_off: 0, sub_off: 0, fast_mask: 0, single_sym: nz_packed[0] >> 4 });
    }
    let fast_size = 1usize << usize::from(max_bits).min(BR_FAST_BITS);
    if usize::from(max_bits) <= BR_FAST_BITS {
        let fast_off = alloc_arena_region(arena, arena_pos, fast_size, false);
        let fast = &mut arena[fast_off..fast_off + fast_size];
        for &pk in nz_packed {
            let (sym, len) = (pk >> 4, (pk & 0xF) as u8);
            let (l, rev) = (usize::from(len), bit_rev_u16(next_code[usize::from(len)], len));
            next_code[l] += 1;
            super::fill_huff_stride(fast, (u16::from(len) << 11) | sym, l, rev);
        }
        return Ok(PrefixTreeSlot { fast_off: fast_off as u32, sub_off: 0, fast_mask: (fast_size - 1) as u16, single_sym: u16::MAX });
    }
    let fast_off = alloc_arena_region(arena, arena_pos, fast_size, true);
    let mut long_next_code = next_code;
    for &pk in nz_packed {
        let (sym, len) = (pk >> 4, (pk & 0xF) as u8);
        let (l, rev) = (usize::from(len), bit_rev_u16(next_code[usize::from(len)], len));
        next_code[l] += 1;
        if l <= BR_FAST_BITS {
            super::fill_huff_stride(&mut arena[fast_off..fast_off + fast_size], (u16::from(len) << 11) | sym, l, rev);
        } else {
            let p = fast_off + (usize::from(rev) & BR_FAST_MASK);
            arena[p] = arena[p].max(u16::from(len - BR_FAST_BITS as u8));
        }
    }
    let sub_base = *arena_pos;
    for &pk in nz_packed {
        let (sym, len) = (pk >> 4, (pk & 0xF) as u8);
        let l = usize::from(len);
        let rev = bit_rev_u16(long_next_code[l], len);
        long_next_code[l] += 1;
        if l <= BR_FAST_BITS {
            continue;
        }
        let p = fast_off + (usize::from(rev) & BR_FAST_MASK);
        if (arena[p] & BR_SUB_FLAG) == 0 {
            let sb = arena[p] as u8;
            let sub_rel = *arena_pos - sub_base;
            bail_if!((sub_rel >> 1) > 0x0FFF, CE::InvalidData);
            alloc_arena_region(arena, arena_pos, 1usize << sb, true);
            arena[p] = BR_SUB_FLAG | (u16::from(sb - 1) << 12) | ((sub_rel >> 1) as u16);
        }
        let f = arena[p];
        let (sb, sub_off) = (usize::from((f >> 12) & 7) + 1, sub_base + (usize::from(f & 0x0FFF) << 1));
        let (entry, step, mut idx2) = ((u16::from(len) << 11) | sym, 1usize << (l - BR_FAST_BITS), usize::from(rev) >> BR_FAST_BITS);
        let sub = &mut arena[sub_off..sub_off + (1usize << sb)];
        while idx2 < sub.len() {
            sub[idx2] = entry;
            idx2 += step;
        }
    }
    Ok(PrefixTreeSlot { fast_off: fast_off as u32, sub_off: sub_base as u32, fast_mask: (fast_size - 1) as u16, single_sym: u16::MAX })
}
fn build_prefix_slot_from_lengths(arena: &mut Vec<u16>, arena_pos: &mut usize, st: &ComplexSymLenState, nz_packed: &[u16; 704]) -> Result<PrefixTreeSlot, CE> {
    let next_code = super::canonical_next_codes(&st.bl_count, usize::from(st.max_bits));
    build_prefix_slot_from_packed(arena, arena_pos, st.max_bits, &nz_packed[..st.non_zero], next_code)
}
/// Two-level compact 16-bit canonical LSB-first Huffman table for RFC 7932 prefix codes (up to 15-bit codes, up to 704 symbols).
///
/// Entry encoding (`u16`):
/// - Leaf (`bit 15 == 0`): `(len << 11) | sym` (`len` in `1..=15` in bits `14..11`, `sym` in `0..=2047` in bits `10..0`).
/// - Subtable pointer (`bit 15 == 1`): `0x8000 | ((sb - 1) << 12) | (sub_off >> 1)` (`sb` in `1..=6`, even `sub_off <= 8190`).
#[derive(Clone, Debug)]
struct PrefixTree {
    arena: Vec<u16>,
    slot: PrefixTreeSlot,
}
fn build_simple_slot(arena: &mut Vec<u16>, arena_pos: &mut usize, syms: &[u16; 4], n: usize, tree_select: u32) -> PrefixTreeSlot {
    let (entries, sz) = build_simple_entries(syms, n, tree_select);
    let off = alloc_arena_region(arena, arena_pos, sz, false);
    arena[off..off + sz].copy_from_slice(&entries[..sz]);
    PrefixTreeSlot { fast_off: off as u32, sub_off: 0, fast_mask: (sz - 1) as u16, single_sym: u16::MAX }
}
impl PrefixTree {
    const fn empty() -> Self {
        Self { arena: Vec::new(), slot: EMPTY_PREFIX_TREE_SLOT }
    }
    fn set_single(&mut self, sym: u16) {
        self.slot = PrefixTreeSlot { fast_off: 0, sub_off: 0, fast_mask: 0, single_sym: sym };
    }
    fn build_simple_into(&mut self, syms: &[u16; 4], n: usize, tree_select: u32) {
        let mut pos = 0usize;
        self.slot = build_simple_slot(&mut self.arena, &mut pos, syms, n, tree_select);
    }
    fn build_from_complex_into(&mut self, st: &ComplexSymLenState, nz_packed: &[u16; 704]) -> Result<(), CE> {
        let mut pos = 0usize;
        self.slot = build_prefix_slot_from_lengths(&mut self.arena, &mut pos, st, nz_packed)?;
        Ok(())
    }
    #[inline(always)]
    fn decode(&self, br: &mut BitReader<'_>) -> Result<u16, BrReadErr> {
        decode_prefix_slot(&self.arena, self.slot, br)
    }
}
/// Flat arena storing all prefix trees for a meta-block category (literal, command, or distance) in a single contiguous `Vec<u16>`, eliminating up to 512 separate heap allocations per stream.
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
        let (off, mask) = (slot.fast_off as usize, usize::from(slot.fast_mask));
        Some((&self.arena[off..off + mask + 1], mask))
    }
    #[inline(always)]
    fn fast_slice(&self, idx: usize) -> (&[u16], usize) {
        let slot = self.slots[idx];
        if slot.single_sym != u16::MAX {
            return (&[], 0);
        }
        let (off, mask) = (slot.fast_off as usize, usize::from(slot.fast_mask));
        (&self.arena[off..off + mask + 1], mask)
    }
    #[inline(always)]
    fn decode(&self, idx: usize, br: &mut BitReader<'_>) -> Result<u16, BrReadErr> {
        decode_prefix_slot(&self.arena, self.slots[idx], br)
    }
    fn set_single(&mut self, idx: usize, sym: u16) {
        self.slots[idx] = PrefixTreeSlot { fast_off: 0, sub_off: 0, fast_mask: 0, single_sym: sym };
    }
    fn build_simple_into(&mut self, idx: usize, syms: &[u16; 4], n: usize, tree_select: u32) {
        self.slots[idx] = build_simple_slot(&mut self.arena, &mut self.arena_pos, syms, n, tree_select);
    }
    fn build_from_complex_into(&mut self, idx: usize, st: &ComplexSymLenState, nz_packed: &[u16; 704]) -> Result<(), CE> {
        self.slots[idx] = build_prefix_slot_from_lengths(&mut self.arena, &mut self.arena_pos, st, nz_packed)?;
        Ok(())
    }
}
#[derive(Clone, Debug)]
struct PrefixScratch {
    cl: ClFastTable,
    nz: [u16; 704],
}
impl PrefixScratch {
    const fn new() -> Self {
        Self { cl: ClFastTable::empty(), nz: [0; 704] }
    }
}
trait PrefixTreeSink {
    fn set_single(&mut self, sym: u16);
    fn build_simple_into(&mut self, syms: &[u16; 4], n: usize, tree_select: u32);
    fn build_from_complex_into(&mut self, st: &ComplexSymLenState, nz_packed: &[u16; 704]) -> Result<(), CE>;
}
impl PrefixTreeSink for PrefixTree {
    fn set_single(&mut self, sym: u16) {
        PrefixTree::set_single(self, sym);
    }
    fn build_simple_into(&mut self, syms: &[u16; 4], n: usize, tree_select: u32) {
        PrefixTree::build_simple_into(self, syms, n, tree_select);
    }
    fn build_from_complex_into(&mut self, st: &ComplexSymLenState, nz_packed: &[u16; 704]) -> Result<(), CE> {
        PrefixTree::build_from_complex_into(self, st, nz_packed)
    }
}
struct GroupSlotSink<'a>(&'a mut PrefixTreeGroup, usize);
impl PrefixTreeSink for GroupSlotSink<'_> {
    fn set_single(&mut self, sym: u16) {
        self.0.set_single(self.1, sym);
    }
    fn build_simple_into(&mut self, syms: &[u16; 4], n: usize, tree_select: u32) {
        self.0.build_simple_into(self.1, syms, n, tree_select);
    }
    fn build_from_complex_into(&mut self, st: &ComplexSymLenState, nz_packed: &[u16; 704]) -> Result<(), CE> {
        self.0.build_from_complex_into(self.1, st, nz_packed)
    }
}
/// Single-pass complex prefix-code symbol-length state shared by both streaming (`PrefixCodeParser`) and oneshot (`decode_prefix_tree_oneshot`) decoders.
#[derive(Clone, Debug)]
struct ComplexSymLenState {
    alphabet_size: usize,
    sym: usize,
    prev_len: u8,
    repeat: usize,
    repeat_code_len: u8,
    sym_space: i32,
    pending_code: Option<u16>,
    bl_count: [u16; 16],
    non_zero: usize,
    max_bits: u8,
}
impl ComplexSymLenState {
    const fn new(alphabet_size: usize) -> Self {
        Self { alphabet_size, sym: 0, prev_len: 8, repeat: 0, repeat_code_len: 0, sym_space: 32768, pending_code: None, bl_count: [0u16; 16], non_zero: 0, max_bits: 0 }
    }
    #[inline(always)]
    fn step(&mut self, br: &mut BitReader<'_>, cl: &ClFastTable, nz_packed: &mut [u16; 704]) -> Result<(), BrReadErr> {
        let al = self.alphabet_size;
        while self.sym < al && self.sym_space > 0 {
            let code = match self.pending_code.take() {
                Some(c) => c,
                None => cl.decode(br)?,
            };
            if code < 16 {
                let l = code as u8;
                if l != 0 {
                    self.prev_len = l;
                    self.sym_space -= 32768 >> l;
                    self.bl_count[usize::from(l)] += 1;
                    self.max_bits = self.max_bits.max(l);
                    nz_packed[self.non_zero] = ((self.sym as u16) << 4) | u16::from(l);
                    self.non_zero += 1;
                }
                (self.sym, self.repeat) = (self.sym + 1, 0);
            } else {
                let is_16 = code == 16;
                let extra = br.read_bits(if is_16 { 2 } else { 3 }).inspect_err(|_| self.pending_code = Some(code))? as usize;
                let delta = advance_cl_repeat(self.sym, al, is_16.then_some(self.prev_len), &mut self.repeat, &mut self.repeat_code_len, &mut self.sym_space, extra)?;
                if is_16 {
                    let p = self.prev_len;
                    self.bl_count[usize::from(p)] += delta as u16;
                    self.max_bits = self.max_bits.max(p);
                    for s in self.sym..self.sym + delta {
                        nz_packed[self.non_zero] = ((s as u16) << 4) | u16::from(p);
                        self.non_zero += 1;
                    }
                }
                self.sym += delta;
            }
        }
        bail_if!(self.sym_space != 0, BrReadErr::Codec(CE::InvalidData));
        Ok(())
    }
    #[inline(always)]
    fn finish<S: PrefixTreeSink + ?Sized>(&self, out: &mut S, nz_packed: &[u16; 704]) -> Result<(), BrReadErr> {
        out.build_from_complex_into(self, nz_packed).map_err(BrReadErr::Codec)
    }
}
#[inline(always)]
fn read_simple_prefix_syms(br: &mut BitReader<'_>, alphabet: usize, al_bits: u8, nsym: usize, syms: &mut [u16; 4], idx: &mut usize) -> Result<(), BrReadErr> {
    while *idx < nsym {
        let s = br.read_bits(al_bits)? as usize;
        bail_if!(s >= alphabet || syms[..*idx].contains(&(s as u16)), BrReadErr::Codec(CE::InvalidData));
        syms[*idx] = s as u16;
        *idx += 1;
    }
    Ok(())
}
#[inline(always)]
fn apply_simple_prefix<S: PrefixTreeSink + ?Sized>(out: &mut S, syms: &[u16; 4], nsym: usize, tree_select: u32) {
    if nsym == 1 {
        out.set_single(syms[0]);
    } else {
        out.build_simple_into(syms, nsym, tree_select);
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
    ComplexSymLens(ComplexSymLenState),
}
#[inline(always)]
fn read_cl_lens_loop(br: &mut BitReader<'_>, idx: &mut usize, cl_lens: &mut [u8; 18], space: &mut i32, num_cl_syms: &mut usize, single_cl: &mut u8) -> Result<(), BrReadErr> {
    while *idx < 18 && *space > 0 {
        if br.nbits < 4 {
            br.refill();
        }
        bail_if!(br.nbits == 0, BrReadErr::NeedMore);
        let (v, nb) = BR_TABLES.cl_fixed_lut[(br.bits & 0x0F) as usize];
        bail_if!(br.nbits < nb, BrReadErr::NeedMore);
        br.bits >>= nb;
        br.nbits -= nb;
        let cl_sym = usize::from(BR_TABLES.cl_code_order[*idx]);
        *idx += 1;
        cl_lens[cl_sym] = v;
        if v != 0 {
            *space -= 32 >> v;
            *num_cl_syms += 1;
            *single_cl = cl_sym as u8;
        }
    }
    bail_if!(*num_cl_syms == 0 || (*num_cl_syms > 1 && *space != 0), BrReadErr::Codec(CE::InvalidData));
    Ok(())
}
#[inline(always)]
fn advance_cl_repeat(cur_sym: usize, alphabet: usize, repeat_prev: Option<u8>, cur_rep: &mut usize, cur_rcl: &mut u8, cur_space: &mut i32, extra: usize) -> Result<usize, BrReadErr> {
    let (target_rcl, shift) = match repeat_prev {
        Some(prev) => (prev, 2u32),
        None => (0u8, 3u32),
    };
    if *cur_rcl != target_rcl {
        (*cur_rep, *cur_rcl) = (0, target_rcl);
    }
    let old_repeat = *cur_rep;
    if *cur_rep > 0 {
        *cur_rep = (*cur_rep - 2) << shift;
    }
    *cur_rep = cur_rep.checked_add(extra + 3).ok_or(BrReadErr::Codec(CE::InvalidData))?;
    let delta = cur_rep.saturating_sub(old_repeat);
    bail_if!(cur_sym + delta > alphabet, BrReadErr::Codec(CE::InvalidData));
    if let Some(prev) = repeat_prev {
        let cost = (32768i32 >> prev).checked_mul(delta as i32).ok_or(BrReadErr::Codec(CE::InvalidData))?;
        *cur_space -= cost;
        bail_if!(*cur_space < 0, BrReadErr::Codec(CE::InvalidData));
    }
    Ok(delta)
}
/// Compact stack-allocated fast LUT for RFC 7932 code-length prefix codes (max 5 bits, 32 entries).
#[repr(C, align(64))]
#[derive(Clone, Debug)]
struct ClFastTable {
    fast: [u16; 32],
    mask: usize,
    single: Option<u8>,
}
impl ClFastTable {
    const fn empty() -> Self {
        Self { fast: [0u16; 32], mask: 0, single: None }
    }
    fn build(&mut self, cl_lens: &[u8; 18], num_cl_syms: usize, single_cl: u8) {
        if num_cl_syms == 1 {
            self.single = Some(single_cl);
            self.mask = 0;
            return;
        }
        self.single = None;
        let (mut bl_count, mut max_cl) = ([0u16; 6], 0usize);
        for &l in cl_lens {
            if l != 0 {
                (bl_count[usize::from(l)], max_cl) = (bl_count[usize::from(l)] + 1, max_cl.max(usize::from(l)));
            }
        }
        let mut next_code = super::canonical_next_codes(&bl_count, max_cl);
        let cl_size = 1usize << max_cl;
        self.mask = cl_size - 1;
        for (sym, &len) in cl_lens.iter().enumerate() {
            if len != 0 {
                let l = usize::from(len);
                let rev = bit_rev_u16(next_code[l], len);
                next_code[l] += 1;
                super::fill_huff_stride(&mut self.fast[..cl_size], (u16::from(len) << 11) | (sym as u16), l, rev);
            }
        }
    }
    #[inline(always)]
    fn decode_regs(&self, br: &mut BitReader<'_>, bits: &mut u64, nbits: &mut u8) -> Result<u16, BrReadErr> {
        if let Some(s) = self.single {
            return Ok(u16::from(s));
        }
        if *nbits < 8 {
            (br.bits, br.nbits) = (*bits, *nbits);
            br.refill();
            (*bits, *nbits) = (br.bits, br.nbits);
        }
        let entry = self.fast[(*bits as usize) & self.mask];
        let bl = (entry >> 11) as u8;
        if bl == 0 || *nbits < bl {
            (br.bits, br.nbits) = (*bits, *nbits);
            return Err(if bl == 0 { BrReadErr::Codec(CE::InvalidData) } else { BrReadErr::NeedMore });
        }
        (*bits, *nbits) = (*bits >> bl, *nbits - bl);
        Ok(entry & 0x7FF)
    }
    #[inline(always)]
    fn decode(&self, br: &mut BitReader<'_>) -> Result<u16, BrReadErr> {
        let (mut bits, mut nbits) = (br.bits, br.nbits);
        let sym = self.decode_regs(br, &mut bits, &mut nbits)?;
        (br.bits, br.nbits) = (bits, nbits);
        Ok(sym)
    }
}
impl PrefixCodeParser {
    const fn new(alphabet_size: usize) -> Self {
        Self::HSkip { alphabet_size }
    }
    #[inline(never)]
    fn step(&mut self, br: &mut BitReader<'_>, out: &mut dyn PrefixTreeSink, scratch: &mut PrefixScratch) -> Result<(), BrReadErr> {
        loop {
            match self {
                Self::HSkip { alphabet_size } => {
                    let al = *alphabet_size;
                    bail_if!(al == 0, BrReadErr::Codec(CE::InvalidData));
                    let hskip = br.read_bits(2)?;
                    *self = if hskip == 1 { Self::SimpleNsym { alphabet_size: al } } else { Self::ComplexClLens { alphabet_size: al, idx: hskip as usize, cl_lens: [0u8; 18], space: 32, num_cl_syms: 0, single_cl: 0 } };
                }
                Self::SimpleNsym { alphabet_size } => {
                    let al = *alphabet_size;
                    let nsym = (br.read_bits(2)? + 1) as usize;
                    let al_bits = if al <= 1 { 0u8 } else { (usize::BITS - (al - 1).leading_zeros()) as u8 };
                    *self = Self::SimpleSyms { alphabet_size: al, nsym, al_bits, syms: [0u16; 4], idx: 0 };
                }
                Self::SimpleSyms { alphabet_size, nsym, al_bits, syms, idx } => {
                    read_simple_prefix_syms(br, *alphabet_size, *al_bits, *nsym, syms, idx)?;
                    let (syms_copy, n) = (*syms, *nsym);
                    if n == 4 {
                        *self = Self::SimpleTreeSelect { syms: syms_copy };
                        continue;
                    }
                    apply_simple_prefix(out, &syms_copy, n, 0);
                    return Ok(());
                }
                Self::SimpleTreeSelect { syms } => {
                    out.build_simple_into(syms, 4, br.read_bits(1)?);
                    return Ok(());
                }
                Self::ComplexClLens { alphabet_size, idx, cl_lens, space, num_cl_syms, single_cl } => {
                    read_cl_lens_loop(br, idx, cl_lens, space, num_cl_syms, single_cl)?;
                    scratch.cl.build(cl_lens, *num_cl_syms, *single_cl);
                    *self = Self::ComplexSymLens(ComplexSymLenState::new(*alphabet_size));
                }
                Self::ComplexSymLens(st) => {
                    st.step(br, &scratch.cl, &mut scratch.nz)?;
                    return st.finish(out, &scratch.nz);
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
        bail_if!(code >= BR_TABLES.blen_base.len(), BrReadErr::Codec(CE::InvalidData));
        let extra = br.read_bits(BR_TABLES.blen_extra[code])?;
        Ok(u32::from(BR_TABLES.blen_base[code]) + extra)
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
    ReadTree { map_size: usize, num_trees: usize, max_rle: usize, tree_parser: PrefixCodeParser },
    DecodeEntries { map_size: usize, num_trees: usize, max_rle: usize, pending_rle_sym: Option<usize> },
    ReadImtf,
}
impl ContextMapParser {
    const fn new(map_size: usize, num_trees: usize) -> Self {
        Self::Init { map_size, num_trees }
    }
    fn step(&mut self, br: &mut BitReader<'_>, out: &mut Vec<u8>, tree: &mut PrefixTree, scratch: &mut PrefixScratch) -> Result<(), BrReadErr> {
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
                        *self = Self::ReadTree { map_size: ms, num_trees: nt, max_rle: 0, tree_parser: PrefixCodeParser::new(nt) };
                    }
                }
                Self::ReadMaxRle { map_size, num_trees } => {
                    let (ms, nt) = (*map_size, *num_trees);
                    let max_rle = (br.read_bits(4)? + 1) as usize;
                    *self = Self::ReadTree { map_size: ms, num_trees: nt, max_rle, tree_parser: PrefixCodeParser::new(nt + max_rle) };
                }
                Self::ReadTree { map_size, num_trees, max_rle, tree_parser } => {
                    tree_parser.step(br, tree, scratch)?;
                    let (ms, nt, mr) = (*map_size, *num_trees, *max_rle);
                    out.clear();
                    out.reserve(ms);
                    *self = Self::DecodeEntries { map_size: ms, num_trees: nt, max_rle: mr, pending_rle_sym: None };
                }
                Self::DecodeEntries { map_size, num_trees, max_rle, pending_rle_sym } => {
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
                            bail_if!(out.len() + run > *map_size, BrReadErr::Codec(CE::InvalidData));
                            out.resize(out.len() + run, 0);
                        } else {
                            let val = sym - *max_rle;
                            bail_if!(val >= *num_trees, BrReadErr::Codec(CE::InvalidData));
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
    fn step_header(&mut self, parser: &mut BlockTrackHeaderParser, br: &mut BitReader<'_>, scratch: &mut PrefixScratch) -> Result<(), BrReadErr> {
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
                    p.step(br, &mut self.type_tree, scratch)?;
                    *parser = BlockTrackHeaderParser::LenTree(PrefixCodeParser::new(26));
                }
                BlockTrackHeaderParser::LenTree(p) => {
                    p.step(br, &mut self.len_tree, scratch)?;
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
            bail_if!(t >= self.num_types, BrReadErr::Codec(CE::InvalidData));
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
    CmapL { ntrees_l: usize },
    NTreesD { ntrees_l: usize },
    CmapD { ntrees_l: usize, ntrees_d: usize },
    TreesL { ntrees_l: usize, ntrees_d: usize, parser: PrefixCodeParser },
    TreesI { ntrees_d: usize, parser: PrefixCodeParser },
    TreesD { ntrees_d: usize, dist_alpha: usize, parser: PrefixCodeParser },
}
#[derive(Clone, Debug)]
struct CompressedHeaderParser {
    phase: CompressedHeaderPhase,
    cmap_parser: ContextMapParser,
    cmap_tree: PrefixTree,
    bytes_consumed: usize,
}
impl CompressedHeaderParser {
    const fn new() -> Self {
        Self { phase: CompressedHeaderPhase::BlkL(BlockTrackHeaderParser::NBlTypes), cmap_parser: ContextMapParser::new(0, 0), cmap_tree: PrefixTree::empty(), bytes_consumed: 0 }
    }
    fn reset(&mut self) {
        self.phase = CompressedHeaderPhase::BlkL(BlockTrackHeaderParser::NBlTypes);
        self.bytes_consumed = 0;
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
    large_window: bool,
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
    prefix_scratch: PrefixScratch,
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
            large_window: false,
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
            prefix_scratch: PrefixScratch::new(),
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
        (self.window_size, self.large_window, self.is_last, self.meta_rem, self.skip_rem, self.dist_ring, self.dist_idx, self.prev1, self.prev2) = (0, false, false, 0, 0, [16, 15, 11, 4], 3, 0, 0);
        self.hdr_parser.reset();
        (self.insert_rem, self.copy_len, self.use_dist0, self.copy_dist, self.dict_pos, self.dict_len) = (0, 0, false, 0, 0, 0);
    }
    fn start_compressed_header(&mut self) {
        self.hdr_parser.reset();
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
        let wbits = (|| -> Result<(u32, bool), BrReadErr> {
            if br.read_bits(1)? == 0 {
                return Ok((16, false));
            }
            let n = br.read_bits(3)?;
            if n != 0 {
                return Ok((17 + n, false));
            }
            let m = br.read_bits(3)?;
            if m == 0 {
                Ok((17, false))
            } else if m == 1 {
                let lw = br.read_bits(6)?;
                bail_if!(!(10..=30).contains(&lw), BrReadErr::Codec(CE::InvalidData));
                Ok((lw, true))
            } else {
                Ok((8 + m, false))
            }
        })();
        match wbits {
            Ok((w, large_window)) => {
                if w >= usize::BITS {
                    br.restore(saved);
                    return Err(BrReadErr::Codec(CE::DecompressedTooLarge));
                }
                let win = (1usize << w) - 16;
                if win > max_window_bytes {
                    br.restore(saved);
                    return Err(BrReadErr::Codec(CE::DecompressedTooLarge));
                }
                self.window_size = win;
                self.large_window = large_window;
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
                bail_if!(br.read_bits(1)? != 0, BrReadErr::Codec(CE::InvalidData));
                let mskipbytes = br.read_bits(2)? as usize;
                let skip_len = if mskipbytes == 0 {
                    0usize
                } else {
                    let raw = br.read_bits((mskipbytes * 8) as u8)? as usize;
                    bail_if!(mskipbytes > 1 && (raw >> ((mskipbytes - 1) * 8)) == 0, BrReadErr::Codec(CE::InvalidData));
                    raw + 1
                };
                br.align_to_byte_zero()?;
                self.skip_rem = skip_len;
                return Ok(BrDecState::MetadataSkip);
            }
            let mnibbles = (mnibbles_code + 4) as usize;
            let raw_mlen = br.read_bits((mnibbles * 4) as u8)? as usize;
            bail_if!(mnibbles > 4 && (raw_mlen >> ((mnibbles - 1) * 4)) == 0, BrReadErr::Codec(CE::InvalidData));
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
                bail_if!(self.hdr_parser.bytes_consumed.saturating_add(br.byte_pos.saturating_sub(start_pos)) > MAX_HEADER_BUF, BrReadErr::Codec(CE::InvalidData));
                match &mut self.hdr_parser.phase {
                    CompressedHeaderPhase::BlkL(p) => {
                        self.blk_l.step_header(p, br, &mut self.prefix_scratch)?;
                        self.hdr_parser.phase = CompressedHeaderPhase::BlkI(BlockTrackHeaderParser::NBlTypes);
                    }
                    CompressedHeaderPhase::BlkI(p) => {
                        self.blk_i.step_header(p, br, &mut self.prefix_scratch)?;
                        self.hdr_parser.phase = CompressedHeaderPhase::BlkD(BlockTrackHeaderParser::NBlTypes);
                    }
                    CompressedHeaderPhase::BlkD(p) => {
                        self.blk_d.step_header(p, br, &mut self.prefix_scratch)?;
                        self.hdr_parser.phase = CompressedHeaderPhase::NPostfixNDirect;
                    }
                    CompressedHeaderPhase::NPostfixNDirect => {
                        let v = br.read_bits(6)?;
                        (self.npostfix, self.ndirect) = ((v & 3) as u8, ((v >> 2) as usize) << (v & 3));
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
                            self.hdr_parser.cmap_parser = ContextMapParser::new(self.blk_l.num_types * 64, ntrees_l);
                            self.hdr_parser.phase = CompressedHeaderPhase::CmapL { ntrees_l };
                        }
                    }
                    CompressedHeaderPhase::CmapL { ntrees_l } => {
                        let ntl = *ntrees_l;
                        self.hdr_parser.cmap_parser.step(br, &mut self.cmap_l, &mut self.hdr_parser.cmap_tree, &mut self.prefix_scratch)?;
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
                            self.hdr_parser.cmap_parser = ContextMapParser::new(self.blk_d.num_types * 4, ntrees_d);
                            self.hdr_parser.phase = CompressedHeaderPhase::CmapD { ntrees_l: ntl, ntrees_d };
                        }
                    }
                    CompressedHeaderPhase::CmapD { ntrees_l, ntrees_d } => {
                        let (ntl, ntd) = (*ntrees_l, *ntrees_d);
                        self.hdr_parser.cmap_parser.step(br, &mut self.cmap_d, &mut self.hdr_parser.cmap_tree, &mut self.prefix_scratch)?;
                        self.start_trees_l_phase(ntl, ntd);
                    }
                    CompressedHeaderPhase::TreesL { ntrees_l, ntrees_d, parser } => {
                        let (ntl, ntd) = (*ntrees_l, *ntrees_d);
                        Self::step_prefix_trees(br, &mut self.trees_l, ntl, 256, parser, &mut self.prefix_scratch)?;
                        self.trees_i.prepare(self.blk_i.num_types);
                        self.hdr_parser.phase = CompressedHeaderPhase::TreesI { ntrees_d: ntd, parser: PrefixCodeParser::new(704) };
                    }
                    CompressedHeaderPhase::TreesI { ntrees_d, parser } => {
                        let ntd = *ntrees_d;
                        let target = self.blk_i.num_types;
                        Self::step_prefix_trees(br, &mut self.trees_i, target, 704, parser, &mut self.prefix_scratch)?;
                        let dist_alpha = 16 + self.ndirect + ((if self.large_window { 62usize } else { 48usize }) << self.npostfix);
                        self.trees_d.prepare(ntd);
                        self.hdr_parser.phase = CompressedHeaderPhase::TreesD { ntrees_d: ntd, dist_alpha, parser: PrefixCodeParser::new(dist_alpha) };
                    }
                    CompressedHeaderPhase::TreesD { ntrees_d, dist_alpha, parser } => {
                        let (ntd, da) = (*ntrees_d, *dist_alpha);
                        Self::step_prefix_trees(br, &mut self.trees_d, ntd, da, parser, &mut self.prefix_scratch)?;
                        self.hdr_parser.reset();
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
    fn step_prefix_trees(br: &mut BitReader<'_>, trees: &mut PrefixTreeGroup, target: usize, alphabet: usize, parser: &mut PrefixCodeParser, scratch: &mut PrefixScratch) -> Result<(), BrReadErr> {
        while trees.len < target {
            let idx = trees.len;
            parser.step(br, &mut GroupSlotSink(trees, idx), scratch)?;
            trees.len += 1;
            if trees.len < target {
                *parser = PrefixCodeParser::new(alphabet);
            }
        }
        Ok(())
    }
    #[inline(always)]
    fn decode_br_dist_code(br: &mut BitReader<'_>, dcode: usize, ndirect: usize, npostfix: u8, dist_ring: &[usize; 4], dist_idx: usize, large_window: bool) -> Result<(usize, bool), BrReadErr> {
        if dcode < 16 {
            let r_idx = (dist_idx.wrapping_sub(usize::from(BR_TABLES.dist_short_ring_idx[dcode]))) & 3;
            let val = (dist_ring[r_idx] as i64) + i64::from(BR_TABLES.dist_short_delta[dcode]);
            bail_if!(val <= 0, BrReadErr::Codec(CE::InvalidData));
            Ok((val as usize, dcode != 0))
        } else if dcode < 16 + ndirect {
            Ok((dcode - 15, true))
        } else {
            let adj = dcode - 16 - ndirect;
            let ndistbits = 1 + (adj >> (usize::from(npostfix) + 1));
            let max_dist_bits = if large_window { 31 } else { 24 };
            bail_if!(ndistbits > max_dist_bits, BrReadErr::Codec(CE::InvalidData));
            let nb = ndistbits as u8;
            let extra = if br.nbits >= nb {
                let v = (br.bits & ((1u64 << nb) - 1)) as usize;
                br.bits >>= nb;
                br.nbits -= nb;
                v
            } else {
                br.read_bits(nb)? as usize
            };
            let hcode = adj >> usize::from(npostfix);
            let lcode = adj & ((1usize << npostfix) - 1);
            let offset = ((2u64 + ((hcode & 1) as u64)) << ndistbits) - 4;
            let dist = ((offset + (extra as u64)) << u32::from(npostfix)) + (lcode as u64) + (ndirect as u64) + 1;
            let dist = usize::try_from(dist).map_err(|_| BrReadErr::Codec(CE::InvalidData))?;
            Ok((dist, true))
        }
    }
    #[inline(always)]
    fn decode_iac_codes(br: &mut BitReader<'_>, iac: usize) -> Result<(usize, usize, bool), BrReadErr> {
        let Some(&packed) = BR_IAC_LUT.0.get(iac) else {
            return Err(BrReadErr::Codec(CE::InvalidData));
        };
        let (ie, ce) = (((packed >> 32) & 0xFF) as u8, ((packed >> 40) & 0xFF) as u8);
        let (ins_extra, copy_extra) = if br.nbits >= ie + ce {
            let iv = (br.bits & ((1u64 << ie) - 1)) as u32;
            br.bits >>= ie;
            let cv = (br.bits & ((1u64 << ce) - 1)) as u32;
            br.bits >>= ce;
            br.nbits -= ie + ce;
            (iv, cv)
        } else {
            (br.read_bits(ie)?, br.read_bits(ce)?)
        };
        let ins_len = ((packed & 0xFFFF) as u32 + ins_extra) as usize;
        let copy_len = (((packed >> 16) & 0xFFFF) as u32 + copy_extra) as usize;
        Ok((ins_len, copy_len, iac < 128))
    }
    #[inline(always)]
    fn with_blk_rollback<T>(br: &mut BitReader<'_>, blk: &mut BlockTrack, f: impl FnOnce(&mut BitReader<'_>, &mut BlockTrack) -> Result<T, BrReadErr>) -> Result<T, BrReadErr> {
        let saved = br.save();
        let saved_blk = (blk.cur_type, blk.prev_type, blk.rem_len);
        let res = f(br, blk);
        if res.is_err() {
            br.restore(saved);
            (blk.cur_type, blk.prev_type, blk.rem_len) = saved_blk;
        }
        res
    }
    #[inline(always)]
    fn decode_next_cmd(&mut self, br: &mut BitReader<'_>) -> Result<(), BrReadErr> {
        let trees_i = &self.trees_i;
        let (ins_len, copy_len, use_dist0) = Self::with_blk_rollback(br, &mut self.blk_i, |br, blk| {
            if blk.rem_len == 0 {
                blk.switch_block(br)?;
            }
            if br.nbits < 48 {
                br.refill();
            }
            let iac = usize::from(trees_i.decode(blk.cur_type, br)?);
            let decoded = Self::decode_iac_codes(br, iac)?;
            blk.rem_len -= 1;
            Ok(decoded)
        })?;
        (self.insert_rem, self.copy_len, self.use_dist0) = (ins_len, copy_len, use_dist0);
        Ok(())
    }
    #[inline(always)]
    fn decode_next_dist(&mut self, br: &mut BitReader<'_>, max_dist: usize) -> Result<usize, BrReadErr> {
        if self.use_dist0 {
            return Ok(self.dist_ring[self.dist_idx]);
        }
        let (cmap_d, trees_d, copy_len, ndirect, npostfix, dist_ring, dist_idx) = (&self.cmap_d, &self.trees_d, self.copy_len, self.ndirect, self.npostfix, self.dist_ring, self.dist_idx);
        let (dist, push) = Self::with_blk_rollback(br, &mut self.blk_d, |br, blk| {
            if blk.rem_len == 0 {
                blk.switch_block(br)?;
            }
            if br.nbits < 40 {
                br.refill();
            }
            let dctx = copy_len.saturating_sub(2).min(3);
            let tree_idx = usize::from(cmap_d[blk.cur_type * 4 + dctx]);
            let dcode = usize::from(trees_d.decode(tree_idx, br)?);
            let decoded = Self::decode_br_dist_code(br, dcode, ndirect, npostfix, &dist_ring, dist_idx, self.large_window)?;
            blk.rem_len -= 1;
            Ok(decoded)
        })?;
        if push && dist <= max_dist {
            self.push_dist_ring(dist);
        }
        Ok(dist)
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
    #[inline(always)]
    fn emit_copy_chunk<const UPDATE_PREV: bool>(&mut self, output: &mut [u8], out_pos: &mut usize, dist: usize, take: usize) {
        let dict_bytes = self.dict.as_ref().map_or(&[][..], BrotliSharedDictionary::as_bytes);
        Self::copy_match_out(&self.ring, dict_bytes, *out_pos, dist, take, output);
        if UPDATE_PREV {
            self.update_prev(&output[*out_pos..*out_pos + take]);
        }
        (*out_pos, self.meta_rem) = (*out_pos + take, self.meta_rem - take);
    }
    #[inline(always)]
    fn emit_dict_chunk<const UPDATE_PREV: bool>(&mut self, output: &mut [u8], out_pos: &mut usize, src_off: usize, take: usize) {
        output[*out_pos..*out_pos + take].copy_from_slice(&self.dict_buf[src_off..src_off + take]);
        if UPDATE_PREV {
            self.update_prev(&output[*out_pos..*out_pos + take]);
        }
        (*out_pos, self.meta_rem) = (*out_pos + take, self.meta_rem - take);
    }
    #[inline(always)]
    fn decode_single_tree_lits(trees_l: &PrefixTreeGroup, br: &mut BitReader<'_>, dst: &mut [u8]) -> (usize, Option<BrReadErr>) {
        if let Some(sym) = trees_l.single_sym(0) {
            dst.fill(sym as u8);
            return (dst.len(), None);
        }
        if let Some((l_fast, l_fast_mask)) = trees_l.fast_slice_if_no_sub(0) {
            return Self::decode_fast_literals::<false, true>(br, l_fast, l_fast_mask, dst);
        }
        let (l_fast, l_fast_mask) = trees_l.fast_slice(0);
        let mut n = 0usize;
        while n < dst.len() {
            if !l_fast.is_empty() && dst.len() - n >= 4 {
                n += Self::decode_fast_literals::<true, false>(br, l_fast, l_fast_mask, &mut dst[n..]).0;
                if n >= dst.len() {
                    break;
                }
            }
            match trees_l.decode(0, br) {
                Ok(sym) => {
                    dst[n] = sym as u8;
                    n += 1;
                }
                Err(e) => return (n, Some(e)),
            }
        }
        (n, None)
    }
    #[inline]
    fn decode_literals_single(&mut self, br: &mut BitReader<'_>, output: &mut [u8], out_pos: &mut usize) -> Result<bool, BrReadErr> {
        let avail_out = output.len() - *out_pos;
        if avail_out == 0 {
            return Ok(false);
        }
        bail_if!(self.meta_rem == 0, BrReadErr::Codec(CE::InvalidData));
        let max_run = self.insert_rem.min(avail_out).min(self.meta_rem);
        let (produced_run, err) = Self::decode_single_tree_lits(&self.trees_l, br, &mut output[*out_pos..*out_pos + max_run]);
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
    #[inline(always)]
    fn decode_multi_step<const NEED_REFILL: bool>(arena: &[u16], slot: PrefixTreeSlot, src: &[u8], byte_pos: &mut usize, bits: &mut u64, nbits: &mut u8) -> Result<u8, BrReadErr> {
        if slot.single_sym != u16::MAX {
            return Ok(slot.single_sym as u8);
        }
        if NEED_REFILL && *nbits < 15 {
            Self::refill_fast_bits(src, byte_pos, bits, nbits);
        }
        bail_if!(*nbits == 0, BrReadErr::NeedMore);
        let b = *bits as usize;
        let mut entry = arena[slot.fast_off as usize + (b & usize::from(slot.fast_mask))];
        if (entry & BR_SUB_FLAG) != 0 {
            let sb = usize::from((entry >> 12) & 7) + 1;
            let sub_rel = usize::from(entry & 0x0FFF) << 1;
            let idx2 = (b >> BR_FAST_BITS) & ((1usize << sb) - 1);
            entry = arena[slot.sub_off as usize + sub_rel + idx2];
        }
        let len = (entry >> 11) as u8;
        bail_if!(len == 0, BrReadErr::Codec(CE::InvalidData));
        bail_if!(*nbits < len, BrReadErr::NeedMore);
        *bits >>= len;
        *nbits -= len;
        Ok((entry & 0x07FF) as u8)
    }
    #[inline(always)]
    fn decode_multi_run<const MODE: u8>(arena: &[u16], slots: &[PrefixTreeSlot], cmap_row: &[u8], br: &mut BitReader<'_>, dst: &mut [u8], prev1: &mut u8, prev2: &mut u8) -> (usize, Option<BrReadErr>) {
        let src = br.src;
        let (mut byte_pos, mut bits, mut nbits) = (br.byte_pos, br.bits, br.nbits);
        let (mut p1, mut p2, mut produced, mut err) = (*prev1, *prev2, 0usize, None);
        let run = dst.len();
        #[inline(always)]
        fn ctx_for<const MODE: u8>(p1: u8, p2: u8) -> usize {
            match MODE {
                0 => usize::from(p1 & 0x3F),
                1 => usize::from(p1 >> 2),
                2 => usize::from(CTX_LUT0.0[usize::from(p1)] | CTX_LUT1.0[usize::from(p2)]),
                _ => usize::from((CTX_LUT2.0[usize::from(p1)] << 3) | CTX_LUT2.0[usize::from(p2)]),
            }
        }
        while produced + 2 <= run {
            if nbits < 30 {
                Self::refill_fast_bits(src, &mut byte_pos, &mut bits, &mut nbits);
                if nbits < 30 {
                    break;
                }
            }
            let slot0 = slots[usize::from(cmap_row[ctx_for::<MODE>(p1, p2)])];
            match Self::decode_multi_step::<false>(arena, slot0, src, &mut byte_pos, &mut bits, &mut nbits) {
                Ok(b0) => {
                    dst[produced] = b0;
                    p2 = p1;
                    p1 = b0;
                    produced += 1;
                }
                Err(e) => {
                    err = Some(e);
                    break;
                }
            }
            let slot1 = slots[usize::from(cmap_row[ctx_for::<MODE>(p1, p2)])];
            match Self::decode_multi_step::<false>(arena, slot1, src, &mut byte_pos, &mut bits, &mut nbits) {
                Ok(b1) => {
                    dst[produced] = b1;
                    p2 = p1;
                    p1 = b1;
                    produced += 1;
                }
                Err(e) => {
                    err = Some(e);
                    break;
                }
            }
        }
        while err.is_none() && produced < run {
            let slot = slots[usize::from(cmap_row[ctx_for::<MODE>(p1, p2)])];
            match Self::decode_multi_step::<true>(arena, slot, src, &mut byte_pos, &mut bits, &mut nbits) {
                Ok(b) => {
                    dst[produced] = b;
                    p2 = p1;
                    p1 = b;
                    produced += 1;
                }
                Err(e) => err = Some(e),
            }
        }
        (br.byte_pos, br.bits, br.nbits) = (byte_pos, bits, nbits);
        (*prev1, *prev2) = (p1, p2);
        (produced, err)
    }
    #[inline]
    fn decode_literals_multi(&mut self, br: &mut BitReader<'_>, output: &mut [u8], out_pos: &mut usize) -> Result<bool, BrReadErr> {
        // Multi-tree context-modeled literals: hoist mode dispatch, block-type state, cmap row, and bit-reader registers across the run.
        while self.insert_rem > 0 {
            let avail_out = output.len() - *out_pos;
            if avail_out == 0 {
                return Ok(false);
            }
            bail_if!(self.meta_rem == 0, BrReadErr::Codec(CE::InvalidData));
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
            let op = *out_pos;
            let dst = &mut output[op..op + run];
            let cmap_row = &self.cmap_l[cmap_base..cmap_base + 64];
            let (arena, slots) = (&self.trees_l.arena, &self.trees_l.slots);
            let (produced_run, err) = match mode {
                0 => Self::decode_multi_run::<0>(arena, slots, cmap_row, br, dst, &mut self.prev1, &mut self.prev2),
                1 => Self::decode_multi_run::<1>(arena, slots, cmap_row, br, dst, &mut self.prev1, &mut self.prev2),
                2 => Self::decode_multi_run::<2>(arena, slots, cmap_row, br, dst, &mut self.prev1, &mut self.prev2),
                _ => Self::decode_multi_run::<3>(arena, slots, cmap_row, br, dst, &mut self.prev1, &mut self.prev2),
            };
            if produced_run > 0 {
                *out_pos = op + produced_run;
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
                    if SINGLE_TREE {
                        self.emit_copy_chunk::<false>(output, out_pos, dist, take);
                    } else {
                        self.emit_copy_chunk::<true>(output, out_pos, dist, take);
                    }
                }
                self.copy_len = clen - take;
                if self.copy_len == 0 {
                    continue;
                }
                self.copy_dist = dist;
                return Ok((BrDecState::CompressedCopy, false));
            } else {
                let tlen = Self::resolve_dict_word(dist, max_dist, self.copy_len, self.meta_rem, &mut self.dict_buf)?;
                let take = tlen.min(avail_out);
                if take > 0 {
                    if SINGLE_TREE {
                        self.emit_dict_chunk::<false>(output, out_pos, 0, take);
                    } else {
                        self.emit_dict_chunk::<true>(output, out_pos, 0, take);
                    }
                }
                if take == tlen {
                    continue;
                }
                self.dict_pos = take;
                self.dict_len = tlen;
                return Ok((BrDecState::CompressedDictEmit, false));
            }
        }
        Ok((BrDecState::CompressedCmd, false))
    }
    #[inline]
    fn resolve_dict_word(dist: usize, max_dist: usize, clen: usize, meta_rem: usize, tmp: &mut [u8]) -> Result<usize, CE> {
        bail_if!(!(DICT_MIN_LEN..=DICT_MAX_LEN).contains(&clen), CE::InvalidData);
        let word_id = dist - max_dist - 1;
        let nbits = DICT_SIZE_BITS[clen];
        let nwords = 1usize << nbits;
        let word_idx = word_id & (nwords - 1);
        let transform_id = word_id >> nbits;
        bail_if!(transform_id >= TRANSFORMS.len(), CE::InvalidData);
        let off = DICT_OFFSETS[clen] as usize + word_idx * clen;
        let tlen = apply_dict_transform(&DICT_DATA[off..off + clen], transform_id, tmp)?;
        bail_if!(tlen > meta_rem, CE::InvalidData);
        Ok(tlen)
    }
    #[inline(always)]
    fn refill_fast_bits(src: &[u8], byte_pos: &mut usize, bits: &mut u64, nbits: &mut u8) {
        if !super::refill_lsb64::<false>(src, byte_pos, bits, nbits) {
            *bits &= (1u64 << *nbits) - 1;
            while *nbits <= 56 && *byte_pos < src.len() {
                *bits |= u64::from(src[*byte_pos]) << *nbits;
                (*nbits, *byte_pos) = (*nbits + 8, *byte_pos + 1);
            }
        }
    }
    #[inline(always)]
    fn decode_fast_literals<const CHECK_SUB: bool, const HANDLE_TAIL: bool>(br: &mut BitReader<'_>, fast: &[u16], fast_mask: usize, dst: &mut [u8]) -> (usize, Option<BrReadErr>) {
        let src = br.src;
        let (mut byte_pos, mut bits, mut nbits, mut p) = (br.byte_pos, br.bits, br.nbits, 0usize);
        let (chunks, _) = dst.as_chunks_mut::<4>();
        for chunk in chunks {
            if nbits < 40 {
                Self::refill_fast_bits(src, &mut byte_pos, &mut bits, &mut nbits);
                if nbits < 40 {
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
            if CHECK_SUB && (((e0 | e1 | e2 | e3) & BR_SUB_FLAG) != 0 || l0 == 0 || l1 == 0 || l2 == 0 || l3 == 0) {
                bits = bits0;
                break;
            }
            nbits -= l0 + l1 + l2 + l3;
            *chunk = [e0 as u8, e1 as u8, e2 as u8, e3 as u8];
            p += 4;
        }
        if HANDLE_TAIL && p < dst.len() {
            if nbits < 30 {
                Self::refill_fast_bits(src, &mut byte_pos, &mut bits, &mut nbits);
            }
            if nbits >= 30 && dst.len() - p <= 3 {
                for slot in &mut dst[p..] {
                    let e = fast[(bits as usize) & fast_mask];
                    let l = (e >> 11) as u8;
                    (bits, nbits, *slot) = (bits >> l, nbits - l, e as u8);
                }
                p = dst.len();
            } else {
                while p < dst.len() {
                    if nbits < 10 {
                        Self::refill_fast_bits(src, &mut byte_pos, &mut bits, &mut nbits);
                    }
                    let e = fast[(bits as usize) & fast_mask];
                    let l = (e >> 11) as u8;
                    if nbits < l {
                        (br.byte_pos, br.bits, br.nbits) = (byte_pos, bits, nbits);
                        return (p, Some(BrReadErr::NeedMore));
                    }
                    (bits, nbits, dst[p], p) = (bits >> l, nbits - l, e as u8, p + 1);
                }
            }
        }
        (br.byte_pos, br.bits, br.nbits) = (byte_pos, bits, nbits);
        (p, None)
    }
    #[inline(always)]
    fn decode_fast_no_sub(br: &mut BitReader<'_>, tbl: &[u16], mask: usize) -> Result<usize, BrReadErr> {
        let entry = tbl[(br.bits as usize) & mask];
        let len = (entry >> 11) as u8;
        bail_if!(len == 0 || br.nbits < len, if len == 0 { BrReadErr::Codec(CE::InvalidData) } else { BrReadErr::NeedMore });
        br.bits >>= len;
        br.nbits -= len;
        Ok(usize::from(entry & 0x07FF))
    }
    #[inline(always)]
    fn decode_single_or_fast(br: &mut BitReader<'_>, fast: Option<(&[u16], usize)>, single: Option<u16>, trees: &PrefixTreeGroup) -> Result<usize, BrReadErr> {
        if let Some((tbl, mask)) = fast {
            Self::decode_fast_no_sub(br, tbl, mask)
        } else if let Some(s) = single {
            Ok(usize::from(s))
        } else {
            Ok(usize::from(trees.decode(0, br)?))
        }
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
        let l_fast = if SINGLE_TREE { trees_l.fast_slice_if_no_sub(0) } else { None };
        let i_fast = trees_i.fast_slice_if_no_sub(0);
        let i_single = trees_i.single_sym(0);
        let d_fast = if SINGLE_TREE { trees_d.fast_slice_if_no_sub(0) } else { None };
        let d_single = if SINGLE_TREE { trees_d.single_sym(0) } else { None };
        while meta_rem > 0 {
            if br.nbits < 48 {
                br.refill();
            }
            let iac = Self::decode_single_or_fast(br, i_fast, i_single, trees_i)?;
            let (ins_len, copy_len, use_dist0) = Self::decode_iac_codes(br, iac)?;
            if ins_len > 0 {
                bail_if!(ins_len > meta_rem, BrReadErr::Codec(CE::InvalidData));
                let dst = &mut output[op..op + ins_len];
                if SINGLE_TREE {
                    let err = if let Some((lf, lm)) = l_fast { Self::decode_fast_literals::<false, true>(br, lf, lm, dst).1 } else { Self::decode_single_tree_lits(trees_l, br, dst).1 };
                    if let Some(e) = err {
                        return Err(e);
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
                    Self::decode_single_or_fast(br, d_fast, d_single, trees_d)?
                } else {
                    let dtree_idx = usize::from(cmap_d[copy_len.saturating_sub(2).min(3)]);
                    usize::from(trees_d.decode(dtree_idx, br)?)
                };
                let (d, push) = Self::decode_br_dist_code(br, dcode, ndirect, npostfix, &dist_ring, dist_idx, self.large_window)?;
                if push && d <= max_dist {
                    dist_idx = (dist_idx + 1) & 3;
                    dist_ring[dist_idx] = d;
                }
                d
            };
            let written = if dist <= max_dist {
                bail_if!(copy_len > meta_rem, BrReadErr::Codec(CE::InvalidData));
                if copy_len > 0 {
                    super::copy_match_in_output(output, op, dist, copy_len);
                }
                copy_len
            } else if output.len() - op >= 64 {
                Self::resolve_dict_word(dist, max_dist, copy_len, meta_rem, &mut output[op..op + 64]).map_err(BrReadErr::Codec)?
            } else {
                let tlen = Self::resolve_dict_word(dist, max_dist, copy_len, meta_rem, &mut self.dict_buf).map_err(BrReadErr::Codec)?;
                output[op..op + tlen].copy_from_slice(&self.dict_buf[..tlen]);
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
        bail_if!(br.bytes_unread() > 0, BrReadErr::Codec(CE::InvalidData));
        *state = BrDecState::Done;
        Ok(true)
    }
    #[inline(never)]
    fn decode_prefix_tree_oneshot(br: &mut BitReader<'_>, alphabet: usize, trees: &mut PrefixTreeGroup, nz_packed: &mut [u16; 704]) -> Result<(), BrReadErr> {
        let mut sink = GroupSlotSink(trees, 0);
        let sym_bits = (usize::BITS - (alphabet - 1).leading_zeros()) as u8;
        let hskip = br.read_bits(2)? as usize;
        if hskip == 1 {
            let nsym = (br.read_bits(2)? as usize) + 1;
            let (mut syms, mut idx) = ([0u16; 4], 0usize);
            read_simple_prefix_syms(br, alphabet, sym_bits, nsym, &mut syms, &mut idx)?;
            let tree_select = if nsym == 4 { br.read_bits(1)? } else { 0 };
            apply_simple_prefix(&mut sink, &syms, nsym, tree_select);
            return Ok(());
        }
        let (mut cl_lens, mut space, mut num_cl_syms, mut single_cl, mut idx) = ([0u8; 18], 32i32, 0usize, 0u8, hskip);
        read_cl_lens_loop(br, &mut idx, &mut cl_lens, &mut space, &mut num_cl_syms, &mut single_cl)?;
        let mut cl_tbl = ClFastTable::empty();
        cl_tbl.build(&cl_lens, num_cl_syms, single_cl);
        let mut sym_st = ComplexSymLenState::new(alphabet);
        sym_st.step(br, &cl_tbl, nz_packed)?;
        sym_st.finish(&mut sink, nz_packed)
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
                    bail_if!(avail < self.skip_rem, BrReadErr::NeedMore);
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
                    bail_if!(avail < self.meta_rem, BrReadErr::NeedMore);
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
                        Self::decode_prefix_tree_oneshot(br, 256, &mut self.trees_l, &mut self.prefix_scratch.nz)?;
                        Self::decode_prefix_tree_oneshot(br, 704, &mut self.trees_i, &mut self.prefix_scratch.nz)?;
                        let dist_alpha = 16 + self.ndirect + ((if self.large_window { 62usize } else { 48usize }) << self.npostfix);
                        Self::decode_prefix_tree_oneshot(br, dist_alpha, &mut self.trees_d, &mut self.prefix_scratch.nz)?;
                        bail_if!(br.byte_pos.saturating_sub(start_pos) > MAX_HEADER_BUF, BrReadErr::Codec(CE::InvalidData));
                        self.run_compressed_oneshot::<true>(br, output, out_pos)?;
                    } else {
                        self.start_compressed_header();
                        self.parse_compressed_header(br)?;
                        if self.blk_l.num_types == 1 && self.blk_i.num_types == 1 && self.blk_d.num_types == 1 {
                            if self.trees_l.len == 1 && self.trees_d.len == 1 {
                                self.run_compressed_oneshot::<true>(br, output, out_pos)?;
                            } else {
                                self.run_compressed_oneshot::<false>(br, output, out_pos)?;
                            }
                        } else {
                            let (next_state, need_more) = self.run_compressed_loop(br, output, out_pos).map_err(BrReadErr::Codec)?;
                            bail_if!(need_more, BrReadErr::NeedMore);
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
                        bail_if!(br.bytes_unread() > 0, BrReadErr::Codec(CE::InvalidData));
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
                        bail_if!(self.is_last && br.align_to_byte_zero().is_err(), BrReadErr::Codec(CE::InvalidData));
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
                        bail_if!(self.copy_len > self.meta_rem, BrReadErr::Codec(CE::InvalidData));
                        (self.copy_dist, *state) = (dist, BrDecState::CompressedCopy);
                    } else {
                        let tlen = Self::resolve_dict_word(dist, max_dist, self.copy_len, self.meta_rem, &mut self.dict_buf).map_err(BrReadErr::Codec)?;
                        (self.dict_pos, self.dict_len, *state) = (0, tlen, BrDecState::CompressedDictEmit);
                    }
                }
                BrDecState::CompressedCopy | BrDecState::CompressedDictEmit => {
                    let is_copy = matches!(*state, BrDecState::CompressedCopy);
                    let rem = if is_copy { self.copy_len } else { self.dict_len - self.dict_pos };
                    if rem == 0 {
                        *state = BrDecState::CompressedCmd;
                        continue;
                    }
                    let avail_out = output.len() - *out_pos;
                    if avail_out == 0 {
                        return Ok(DriveStep::OutFull);
                    }
                    let take = rem.min(avail_out);
                    if is_copy {
                        let dist = self.copy_dist;
                        self.emit_copy_chunk::<true>(output, out_pos, dist, take);
                        self.copy_len -= take;
                    } else {
                        let pos = self.dict_pos;
                        self.emit_dict_chunk::<true>(output, out_pos, pos, take);
                        self.dict_pos += take;
                    }
                    if take == rem {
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
/// Pure-Rust, zero-dependency, `no_std` + `alloc` streaming RFC 7932 Brotli decoder with bounded circular history window and full static dictionary + transform support.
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
    pub fn new() -> Self {
        Self::with_max_window_bytes(DEFAULT_MAX_BROTLI_WINDOW_BYTES)
    }
    /// Creates a new streaming RFC 7932 Brotli decoder enforcing `max_window_bytes` as the upper bound on stream window allocation.
    pub fn with_max_window_bytes(max_window_bytes: usize) -> Self {
        Self { state: BrDecState::StreamHeader, max_window_bytes, inner: None }
    }
    /// Returns the configured maximum history window size in bytes.
    pub const fn max_window_bytes(&self) -> usize {
        self.max_window_bytes
    }
    /// Attaches a reusable [`BrotliSharedDictionary`] for RFC 9842 shared-dictionary decoding.
    pub fn with_dictionary(mut self, dict: BrotliSharedDictionary) -> Self {
        let inner = ensure_boxed(&mut self.inner, BrotliDecInner::new);
        inner.dict = Some(dict);
        self
    }
    /// Returns the attached [`BrotliSharedDictionary`], if any.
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
const BR_ENC_WIN_SIZE: usize = (1 << 18) - 16; // Default WBITS = 18 -> window_size = 262_128 (256 KiB)
const BR_ENC_MIN_WBITS: u8 = 10;
const BR_ENC_DEFAULT_WBITS: u8 = 18;
const BR_ENC_MAX_WBITS: u8 = 24;
const BR_ENC_BLOCK_MAX: usize = 65_536;
const BR_ENC_LARGE_BLOCK_MAX: usize = 262_144;
const BR_ENC_HASH_BITS: usize = 15;
#[inline(always)]
const fn encode_br_wbits(wbits: u8) -> (u32, u8) {
    match wbits {
        16 => (0, 1),
        17 => (0b000_0001, 7),
        18..=24 => (1 | (((wbits - 17) as u32) << 1), 4),
        10..=15 => (1 | (((wbits - 8) as u32) << 4), 7),
        _ => (0b0011, 4),
    }
}
#[inline(always)]
const fn br_win_size_for_bits(wbits: u8) -> usize {
    (1usize << wbits) - 16
}
type BrHashChain = HashChain<BR_ENC_HASH_BITS, BR_ENC_WIN_SIZE, BR_ENC_WIN_SIZE, 16_384>;
enum BrBitSink<'a> {
    Vec(&'a mut Vec<u8>),
    Slice { dst: &'a mut [u8], pos: usize },
}
impl BrBitSink<'_> {
    #[inline(always)]
    fn slice_pos(&self) -> usize {
        match self {
            Self::Slice { pos, .. } => *pos,
            Self::Vec(v) => v.len(),
        }
    }
}
impl super::BitOut for BrBitSink<'_> {
    #[inline(never)]
    fn push_byte(&mut self, b: u8) {
        match self {
            Self::Vec(v) => v.push(b),
            Self::Slice { dst, pos } => {
                if let Some(slot) = dst.get_mut(*pos) {
                    *slot = b;
                    *pos += 1;
                } else {
                    *pos = usize::MAX;
                }
            }
        }
    }
    #[inline(never)]
    fn push_slice(&mut self, s: &[u8]) {
        match self {
            Self::Vec(v) => v.extend_from_slice(s),
            Self::Slice { dst, pos } => {
                let next = pos.saturating_add(s.len());
                if next <= dst.len() {
                    dst[*pos..next].copy_from_slice(s);
                    *pos = next;
                } else {
                    *pos = usize::MAX;
                }
            }
        }
    }
    #[inline(always)]
    fn reserve_extra(&mut self, extra: usize) {
        if let Self::Vec(v) = self {
            v.reserve(extra);
        }
    }
    #[inline(always)]
    fn cur_len(&self) -> usize {
        match self {
            Self::Vec(v) => v.len(),
            Self::Slice { pos, .. } => *pos,
        }
    }
    #[inline(always)]
    fn truncate_to(&mut self, len: usize) {
        match self {
            Self::Vec(v) => v.truncate(len),
            Self::Slice { pos, .. } => {
                if *pos != usize::MAX {
                    *pos = len;
                }
            }
        }
    }
}
#[inline(always)]
fn write_cl_fixed(bw: &mut LsbBitWriter<'_, BrBitSink<'_>>, len: u8) {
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
    let mut cl_codes = [0u16; 18];
    let mut a = [0u32; 18];
    let mut sym_ids = [0u16; 18];
    super::build_huff_lengths_opt_codes(&cl_freqs, 5, &mut cl_lens, Some(&mut cl_codes), &mut a, &mut sym_ids);
    let mut cl_nz = 0usize;
    for &l in &cl_lens {
        if l > 0 {
            cl_nz += 1;
        }
    }
    (n_tokens, cl_lens, cl_codes, cl_nz)
}
#[inline(never)]
fn write_prefix_code(bw: &mut LsbBitWriter<'_, BrBitSink<'_>>, lens: &[u8], alphabet_size: usize, info: PrefixInfo, tokens: &mut [(u8, u8, u8)]) {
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
    for &cl_sym in &BR_TABLES.cl_code_order {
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
static INSERT_SMALL_CODE: Aligned64<[u8; 130]> = Aligned64({
    let mut lut = [0u8; 130];
    let mut v = 0usize;
    while v < 130 {
        let mut c = 0usize;
        while c + 1 < 24 && (BR_TABLES.insert_base[c + 1] as usize) <= v {
            c += 1;
        }
        lut[v] = c as u8;
        v += 1;
    }
    lut
});
static COPY_SMALL_CODE: Aligned64<[u8; 132]> = Aligned64({
    let mut lut = [0u8; 132];
    let mut v = 0usize;
    while v < 132 {
        let copy = v + 2;
        let mut c = 0usize;
        while c + 1 < 24 && (BR_TABLES.copy_base[c + 1] as usize) <= copy {
            c += 1;
        }
        lut[v] = c as u8;
        v += 1;
    }
    lut
});
#[inline(always)]
fn find_insert_code(ins: usize) -> (usize, u32, u8) {
    let code = if ins < 130 {
        usize::from(INSERT_SMALL_CODE[ins])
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
    (code, (ins - BR_TABLES.insert_base[code] as usize) as u32, BR_TABLES.insert_extra[code])
}
#[inline(always)]
fn find_copy_code(copy: usize) -> (usize, u32, u8) {
    let adj = copy - 2;
    let code = if adj < 132 {
        usize::from(COPY_SMALL_CODE[adj])
    } else {
        let log2 = (usize::BITS - 1 - (copy - 70).leading_zeros()) as usize;
        (12 + log2).min(23)
    };
    (code, (copy - BR_TABLES.copy_base[code] as usize) as u32, BR_TABLES.copy_extra[code])
}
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
const BR_NDIRECT_HIGH: u8 = 15;
const BR_MAX_DIST_ALPHA: usize = 80;
#[inline(always)]
fn encode_br_distance(dist: usize, ndirect: usize) -> (u8, u32, u8) {
    // NPOSTFIX = 0, NDIRECT = ndirect (0 or 15): dcode in 16..79 (supports up to WBITS=24 + static dict)
    if dist <= ndirect {
        return ((15 + dist) as u8, 0, 0);
    }
    let adj_dist = dist - ndirect;
    let d = adj_dist + 3;
    let nb = (usize::BITS - 1 - d.leading_zeros()) as usize - 1;
    let half = (d >> nb) & 1;
    let dcode = 16 + ndirect + ((nb - 1) << 1) + half;
    let base = ((2 + half) << nb) - 3;
    let extra = (adj_dist - base) as u32;
    (dcode as u8, extra, nb as u8)
}
const NO_DCODE: u8 = u8::MAX;
#[inline(always)]
fn encode_br_distance_with_ring(dist: usize, ins_code: usize, copy_code: usize, last_dist: &mut [usize; 4], ndirect: usize) -> (u16, u8, u32, u8) {
    if dist == last_dist[0] {
        if ins_code < 8 && copy_code < 16 {
            let group = copy_code >> 3; // 0 or 1: implicit distance code 0
            let iac = ((group << 6) | (ins_code << 3) | (copy_code & 7)) as u16;
            return (iac, NO_DCODE, 0, 0);
        }
        return (combine_iac(ins_code, copy_code), 0, 0, 0);
    }
    let iac = combine_iac(ins_code, copy_code);
    let (d0, d1) = (last_dist[0], last_dist[1]);
    let short_code = if dist == d1 {
        Some(1u8)
    } else if dist == last_dist[2] {
        Some(2u8)
    } else if dist == last_dist[3] {
        Some(3u8)
    } else if dist.abs_diff(d0) <= 3 {
        let diff = dist.abs_diff(d0) as u8;
        Some(2 + diff * 2 + u8::from(dist > d0))
    } else if dist.abs_diff(d1) <= 3 {
        let diff = dist.abs_diff(d1) as u8;
        Some(8 + diff * 2 + u8::from(dist > d1))
    } else {
        None
    };
    *last_dist = [dist, last_dist[0], last_dist[1], last_dist[2]];
    if let Some(sc) = short_code {
        (iac, sc, 0, 0)
    } else {
        let (dcode, dist_ex, dist_nb) = encode_br_distance(dist, ndirect);
        (iac, dcode, dist_ex, dist_nb)
    }
}
#[derive(Clone, Copy, Debug)]
struct BrCmd {
    lit_start: u32,
    ins_len: u32,
    ins_ex: u32,
    dist_ex: u32,
    iac: u16,
    copy_ex: u16,
    /// Distance code (`0..=78` when explicit distance is emitted, `NO_DCODE` for trailing literal-only or implicit-dist0 commands).
    dcode: u8,
    ins_nb: u8,
    copy_nb: u8,
    dist_nb: u8,
}
const _: () = assert!(core::mem::size_of::<BrCmd>() <= 24);
#[inline(always)]
fn push_br_match_cmd(cmds: &mut Vec<BrCmd>, anchor: usize, pos: usize, copy_len: usize, dist: usize, last_dist: &mut [usize; 4], ndirect: usize) {
    let ins_len = pos - anchor;
    let (ins_c, ins_ex, ins_nb) = find_insert_code(ins_len);
    let (copy_c, copy_ex, copy_nb) = find_copy_code(copy_len);
    let (iac, dcode, dist_ex, dist_nb) = encode_br_distance_with_ring(dist, ins_c, copy_c, last_dist, ndirect);
    cmds.push(BrCmd { lit_start: anchor as u32, ins_len: ins_len as u32, ins_ex, dist_ex, iac, copy_ex: copy_ex as u16, dcode, ins_nb, copy_nb, dist_nb });
}
#[inline(always)]
fn push_br_static_dict_cmd(cmds: &mut Vec<BrCmd>, anchor: usize, pos: usize, (clen, widx, tid): (usize, usize, usize), max_dist: usize, ndirect: usize) {
    let ins_len = pos - anchor;
    let (ins_c, ins_ex, ins_nb) = find_insert_code(ins_len);
    let (copy_c, copy_ex, copy_nb) = find_copy_code(clen);
    let iac = combine_iac(ins_c, copy_c);
    let word_id = (tid << usize::from(DICT_SIZE_BITS[clen])) | widx;
    let (dcode, dist_ex, dist_nb) = encode_br_distance(max_dist + 1 + word_id, ndirect);
    // Static dictionary matches (dist > max_dist) do NOT push into `last_dist`.
    cmds.push(BrCmd { lit_start: anchor as u32, ins_len: ins_len as u32, ins_ex, dist_ex, iac, copy_ex: copy_ex as u16, dcode, ins_nb, copy_nb, dist_nb });
}
/// Single contiguous heap-allocated scratch buffer for Brotli Huffman tree building and context modeling.
#[repr(C, align(64))]
#[derive(Clone, Debug)]
struct BrotliHuffScratch {
    lit_freqs: [u32; 256],
    lit_freqs2: [u32; 256],
    lit_freqs3: [u32; 256],
    lit_freqs4: [u32; 256],
    iac_freqs: [u32; 704],
    dist_freqs: [u32; BR_MAX_DIST_ALPHA],
    lit_lens: [u8; 256],
    lit_lens2: [u8; 256],
    lit_lens3: [u8; 256],
    lit_lens4: [u8; 256],
    iac_lens: [u8; 704],
    dist_lens: [u8; BR_MAX_DIST_ALPHA],
    dist_lens2: [u8; BR_MAX_DIST_ALPHA],
    lit_codes: [u16; 256],
    lit_codes2: [u16; 256],
    lit_codes3: [u16; 256],
    lit_codes4: [u16; 256],
    iac_codes: [u16; 704],
    dist_codes: [u16; BR_MAX_DIST_ALPHA],
    dist_codes2: [u16; BR_MAX_DIST_ALPHA],
    huff_a: [u32; 704],
    huff_syms: [u16; 704],
    rle_tokens: [(u8, u8, u8); 704],
    iac_active: [u16; 704],
    dist_active: [u16; BR_MAX_DIST_ALPHA],
    c0_freqs: [u32; 256],
    lit0_lens: [u8; 256],
    lit0_codes: [u16; 256],
}
impl BrotliHuffScratch {
    #[cold]
    #[inline(never)]
    fn new_boxed() -> Box<Self> {
        Box::new(Self {
            lit_freqs: [0; 256],
            lit_freqs2: [0; 256],
            lit_freqs3: [0; 256],
            lit_freqs4: [0; 256],
            iac_freqs: [0; 704],
            dist_freqs: [0; BR_MAX_DIST_ALPHA],
            lit_lens: [0; 256],
            lit_lens2: [0; 256],
            lit_lens3: [0; 256],
            lit_lens4: [0; 256],
            iac_lens: [0; 704],
            dist_lens: [0; BR_MAX_DIST_ALPHA],
            dist_lens2: [0; BR_MAX_DIST_ALPHA],
            lit_codes: [0; 256],
            lit_codes2: [0; 256],
            lit_codes3: [0; 256],
            lit_codes4: [0; 256],
            iac_codes: [0; 704],
            dist_codes: [0; BR_MAX_DIST_ALPHA],
            dist_codes2: [0; BR_MAX_DIST_ALPHA],
            huff_a: [0; 704],
            huff_syms: [0; 704],
            rle_tokens: [(0, 0, 0); 704],
            iac_active: [0; 704],
            dist_active: [0; BR_MAX_DIST_ALPHA],
            c0_freqs: [0; 256],
            lit0_lens: [0; 256],
            lit0_codes: [0; 256],
        })
    }
}
/// Compact open-addressed index over RFC 7932 static dictionary words (lengths 4..=12).
///
/// Each non-zero slot packs `(clen << 11) | word_idx` (`clen in 4..=12`, `word_idx < 2048`).
#[derive(Clone, Debug)]
struct BrotliStaticDictIndex {
    slots: Box<[u16]>,
}
impl BrotliStaticDictIndex {
    #[inline(always)]
    const fn hash4_at(b: &[u8], off: usize) -> usize {
        let v = u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]]);
        ((v.wrapping_mul(0x1E35_A7BD)) >> 18) as usize
    }
    #[cold]
    #[inline(never)]
    fn build() -> Self {
        let mut slots = alloc::vec![0u16; 16_384].into_boxed_slice();
        // Insert longest words first so probing prefers longer dictionary matches.
        let mut clen = 12usize;
        while clen >= 4 {
            let nwords = 1usize << DICT_SIZE_BITS[clen];
            let base = DICT_OFFSETS[clen] as usize;
            let mut widx = 0usize;
            while widx < nwords {
                let off = base + widx * clen;
                let h = Self::hash4_at(&DICT_DATA, off);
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
            let off = DICT_OFFSETS[clen] as usize + widx * clen;
            if DICT_DATA[off..off + clen] == slice[..clen] {
                let (tlen, tid) = map_match(clen, slice);
                if best.is_none_or(|b| tlen > b.0) {
                    *best = Some((tlen, clen, widx, tid));
                }
            }
        }
    }
    #[inline(always)]
    fn match_suffix(tail: &[u8], base_len: usize, default_tid: usize, multi: &[(&[u8], usize)], single: &[(u8, usize)]) -> (usize, usize) {
        for &(s, tid) in multi {
            if tail.starts_with(s) {
                return (base_len + s.len(), tid);
            }
        }
        if let Some(&b) = tail.first() {
            for &(c, tid) in single {
                if b == c {
                    return (base_len + 1, tid);
                }
            }
        }
        (base_len, default_tid)
    }
    /// Searches for a static dictionary word match at `slice`, returning `(output_len, dict_clen, word_idx, transform_id)`.
    fn find_match(&self, slice: &[u8]) -> Option<(usize, usize, usize, usize)> {
        if slice.len() < 4 {
            return None;
        }
        let mut best = None;
        let b0 = slice[0];
        if b0.is_ascii_lowercase() {
            const MULTI: &[(&[u8], usize)] = &[
                (b". This ", 75),
                (b". The ", 43),
                (b" that ", 29),
                (b" with ", 35),
                (b" from ", 37),
                (b" the ", 5),
                (b" and ", 10),
                (b" for ", 25),
                (b" not ", 80),
                (b"less ", 93),
                (b" of ", 8),
                (b" in ", 16),
                (b" to ", 17),
                (b" by ", 38),
                (b" on ", 45),
                (b" as ", 46),
                (b" is ", 47),
                (b" at ", 60),
                (b"ful ", 90),
                (b"ive ", 92),
                (b"est ", 95),
                (b"ize ", 100),
                (b"ous ", 106),
                (b" a ", 28),
                (b"ed ", 53),
                (b"ly ", 61),
                (b"er ", 82),
                (b"al ", 84),
                (b". ", 31),
                (b", ", 14),
                (b"\">", 21),
                (b"=\"", 70),
                (b"='", 86),
                (b"\n\t", 50),
            ];
            const SINGLE: &[(u8, usize)] = &[(b' ', 1), (b'"', 19), (b'.', 20), (b'\n', 22), (b']', 24), (b'\'', 36), (b':', 51), (b'(', 57), (b',', 76)];
            self.probe_slice(slice, &mut best, |clen, s| Self::match_suffix(&s[clen..], clen, 0, MULTI, SINGLE));
        } else if b0 == b' ' && slice.len() >= 5 {
            if slice.len() >= 9 && slice.starts_with(b" the ") {
                self.probe_slice(&slice[5..], &mut best, |clen, sub| Self::match_suffix(&sub[clen..], clen + 5, 41, &[(b" of the ", 73), (b" of ", 62)], &[]));
            }
            if slice[1].is_ascii_uppercase() {
                const MULTI_UC: &[(&[u8], usize)] = &[(b", ", 65), (b". ", 91), (b"=\"", 118), (b"='", 120)];
                const SINGLE_UC: &[(u8, usize)] = &[(b' ', 15), (b'.', 96), (b',', 109)];
                let (mut lc, n) = ([0u8; 12], (slice.len() - 1).min(12));
                lc[..n].copy_from_slice(&slice[1..1 + n]);
                lc[0] = slice[1].to_ascii_lowercase();
                self.probe_slice(&lc[..n], &mut best, |clen, _| Self::match_suffix(&slice[1 + clen..], clen + 1, 30, MULTI_UC, SINGLE_UC));
            }
            const MULTI: &[(&[u8], usize)] = &[(b"=\"", 81), (b", ", 33), (b". ", 52), (b"='", 98)];
            const SINGLE: &[(u8, usize)] = &[(b' ', 2), (b'.', 71), (b'(', 89), (b',', 103)];
            self.probe_slice(&slice[1..], &mut best, |clen, sub| Self::match_suffix(&sub[clen..], clen + 1, 6, MULTI, SINGLE));
        } else if b0 == b'.' && slice.len() >= 5 {
            if slice.len() >= 9 && slice.starts_with(b".com/") {
                self.probe_slice(&slice[5..], &mut best, |clen, _| (clen + 5, 72));
            }
            self.probe_slice(&slice[1..], &mut best, |clen, sub| Self::match_suffix(&sub[clen..], clen + 1, 32, &[], &[(b'(', 67), (b' ', 77)]));
        } else if b0 == b',' && slice.len() >= 6 && slice[1] == b' ' {
            self.probe_slice(&slice[2..], &mut best, |clen, sub| if sub.get(clen) == Some(&b' ') { (clen + 3, 13) } else { (0, 0) });
            if best.is_some_and(|b| b.0 == 0) {
                best = None;
            }
        } else if b0.is_ascii_uppercase() {
            const MULTI: &[(&[u8], usize)] = &[(b", ", 58), (b"\">", 69), (b". ", 88), (b"=\"", 104), (b"='", 108)];
            const SINGLE: &[(u8, usize)] = &[(b' ', 4), (b'"', 66), (b'\'', 74), (b'(', 78), (b'.', 79), (b',', 99)];
            let (mut lc, n) = ([0u8; 12], slice.len().min(12));
            lc[..n].copy_from_slice(&slice[..n]);
            if slice[1].is_ascii_uppercase() {
                const MULTI_ALL: &[(&[u8], usize)] = &[(b"\">", 97), (b"=\"", 105), (b", ", 107), (b". ", 114), (b"='", 116)];
                const SINGLE_ALL: &[(u8, usize)] = &[(b' ', 68), (b'"', 87), (b'\'', 94), (b'.', 101), (b',', 112), (b'(', 113)];
                let mut all_up = 0usize;
                while all_up < n && slice[all_up].is_ascii_uppercase() {
                    lc[all_up] = slice[all_up].to_ascii_lowercase();
                    all_up += 1;
                }
                if all_up >= 4 {
                    self.probe_slice(&lc[..all_up], &mut best, |clen, _| Self::match_suffix(&slice[clen..], clen, 44, MULTI_ALL, SINGLE_ALL));
                }
                lc[..n].copy_from_slice(&slice[..n]);
            }
            lc[0] = b0.to_ascii_lowercase();
            self.probe_slice(&lc[..n], &mut best, |clen, _| Self::match_suffix(&slice[clen..], clen, 9, MULTI, SINGLE));
        } else {
            self.probe_slice(slice, &mut best, |clen, s| Self::match_suffix(&s[clen..], clen, 0, &[], &[(b' ', 1), (b'"', 19), (b'.', 20), (b'\n', 22)]));
        }
        best
    }
}
/// Lazily initialized static dictionary lookup index (zero `.rodata` footprint for decode-only and lean builds).
#[cfg(feature = "std")]
static BROTLI_STATIC_DICT_INDEX: std::sync::OnceLock<Box<Aligned64<BrotliStaticDictIndex>>> = std::sync::OnceLock::new();
#[cfg(feature = "std")]
#[inline]
fn get_static_dict_index() -> &'static BrotliStaticDictIndex {
    &BROTLI_STATIC_DICT_INDEX.get_or_init(|| Box::new(Aligned64(BrotliStaticDictIndex::build()))).0
}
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
fn build_huff_for_alphabet(freqs: &[u32], lens: &mut [u8], codes: &mut [u16], huff_a: &mut [u32], huff_syms: &mut [u16]) -> PrefixInfo {
    let info = count_nz_freqs(freqs);
    build_huff_for_alphabet_with_info(info, freqs, lens, codes, huff_a, huff_syms)
}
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
struct BrMetaOut<'a, 'b> {
    buf: &'a mut BrBitSink<'b>,
    bit_buf: &'a mut u64,
    bit_len: &'a mut u8,
    header_emitted: bool,
    wbits: u8,
    is_last: bool,
    max_lit_trees: u8,
    ndirect: u8,
    block_start: usize,
    prev1: u8,
    prev2: u8,
}
#[inline(always)]
fn lit_utf8_ctx(win: &[u8], i: usize, block_start: usize, prev1: u8, prev2: u8) -> u8 {
    let p1 = if i > block_start { win[i - 1] } else { prev1 };
    let p2 = if i > block_start + 1 {
        win[i - 2]
    } else if i == block_start + 1 {
        prev1
    } else {
        prev2
    };
    CTX_LUT0.0[usize::from(p1)] | CTX_LUT1.0[usize::from(p2)]
}
#[inline(always)]
fn lit_utf8_tree2(win: &[u8], i: usize, block_start: usize, prev1: u8, prev2: u8) -> usize {
    usize::from(lit_utf8_ctx(win, i, block_start, prev1, prev2) >= 44)
}
#[inline(always)]
fn lit_utf8_tree4(win: &[u8], i: usize, block_start: usize, prev1: u8, prev2: u8) -> usize {
    let c = lit_utf8_ctx(win, i, block_start, prev1, prev2);
    if c < 8 {
        0
    } else if c < 44 {
        1
    } else if c < 56 {
        2
    } else {
        3
    }
}
enum LitTreePlan {
    One,
    Two(PrefixInfo, PrefixInfo, usize, usize),
    Four([PrefixInfo; 4], [usize; 4]),
}
#[cold]
#[inline(never)]
fn try_build_lit_trees(win: &[u8], cmds: &[BrCmd], scratch: &mut BrotliHuffScratch, bounds: (usize, usize), ctx: (usize, u8, u8), max_trees: u8, total_lits: usize) -> LitTreePlan {
    let ((min_lit, max_lit), (block_start, prev1, prev2)) = (bounds, ctx);
    let huff_bits = |freqs: &[u32], lens: &[u8]| -> u64 { freqs.iter().zip(lens).map(|(&f, &l)| u64::from(f) * u64::from(l)).sum() };
    let bits_1tree: u64 = (min_lit..=max_lit).map(|s| u64::from(scratch.lit_freqs[s]) * u64::from(scratch.lit_lens[s])).sum();
    // Try 4-tree UTF-8 context clustering at High/Best levels (>= 7) when literal count is large enough.
    if max_trees >= 4 && total_lits >= 512 {
        let (mut counts, mut max_s) = ([0usize; 4], [0usize; 4]);
        for cmd in cmds {
            let s = cmd.lit_start as usize;
            for i in s..s + cmd.ins_len as usize {
                let sym = usize::from(win[i]);
                let b = lit_utf8_tree4(win, i, block_start, prev1, prev2);
                counts[b] += 1;
                max_s[b] = max_s[b].max(sym);
                match b {
                    0 => scratch.c0_freqs[sym] += 1,
                    1 => scratch.lit_freqs2[sym] += 1,
                    2 => scratch.lit_freqs3[sym] += 1,
                    _ => scratch.lit_freqs4[sym] += 1,
                }
            }
        }
        if counts.iter().all(|&c| c >= 32) {
            let bnds = [max_s[0] + 1, max_s[1] + 1, max_s[2] + 1, max_s[3] + 1];
            scratch.lit0_lens[..bnds[0]].fill(0);
            scratch.lit_lens2[..bnds[1]].fill(0);
            scratch.lit_lens3[..bnds[2]].fill(0);
            scratch.lit_lens4[..bnds[3]].fill(0);
            let i0 = build_huff_for_alphabet(&scratch.c0_freqs[..bnds[0]], &mut scratch.lit0_lens[..bnds[0]], &mut scratch.lit0_codes[..bnds[0]], &mut scratch.huff_a[..], &mut scratch.huff_syms[..]);
            let i1 = build_huff_for_alphabet(&scratch.lit_freqs2[..bnds[1]], &mut scratch.lit_lens2[..bnds[1]], &mut scratch.lit_codes2[..bnds[1]], &mut scratch.huff_a[..], &mut scratch.huff_syms[..]);
            let i2 = build_huff_for_alphabet(&scratch.lit_freqs3[..bnds[2]], &mut scratch.lit_lens3[..bnds[2]], &mut scratch.lit_codes3[..bnds[2]], &mut scratch.huff_a[..], &mut scratch.huff_syms[..]);
            let i3 = build_huff_for_alphabet(&scratch.lit_freqs4[..bnds[3]], &mut scratch.lit_lens4[..bnds[3]], &mut scratch.lit_codes4[..bnds[3]], &mut scratch.huff_a[..], &mut scratch.huff_syms[..]);
            let bits_4tree = huff_bits(&scratch.c0_freqs[..bnds[0]], &scratch.lit0_lens[..bnds[0]])
                + huff_bits(&scratch.lit_freqs2[..bnds[1]], &scratch.lit_lens2[..bnds[1]])
                + huff_bits(&scratch.lit_freqs3[..bnds[2]], &scratch.lit_lens3[..bnds[2]])
                + huff_bits(&scratch.lit_freqs4[..bnds[3]], &scratch.lit_lens4[..bnds[3]]);
            scratch.c0_freqs[min_lit..=max_lit].fill(0);
            scratch.lit_freqs2[min_lit..=max_lit].fill(0);
            scratch.lit_freqs3[min_lit..=max_lit].fill(0);
            scratch.lit_freqs4[min_lit..=max_lit].fill(0);
            if bits_4tree + 640 < bits_1tree {
                scratch.lit_lens[..bnds[0]].copy_from_slice(&scratch.lit0_lens[..bnds[0]]);
                scratch.lit_codes[..bnds[0]].copy_from_slice(&scratch.lit0_codes[..bnds[0]]);
                return LitTreePlan::Four([i0, i1, i2, i3], bnds);
            }
        } else {
            scratch.c0_freqs[min_lit..=max_lit].fill(0);
            scratch.lit_freqs2[min_lit..=max_lit].fill(0);
            scratch.lit_freqs3[min_lit..=max_lit].fill(0);
            scratch.lit_freqs4[min_lit..=max_lit].fill(0);
        }
    }
    let (mut c0_total, mut c1_total, mut max_l1) = (0usize, 0usize, 0usize);
    for cmd in cmds {
        let s = cmd.lit_start as usize;
        for i in s..s + cmd.ins_len as usize {
            if lit_utf8_tree2(win, i, block_start, prev1, prev2) == 1 {
                let sym = usize::from(win[i]);
                scratch.lit_freqs2[sym] += 1;
                c1_total += 1;
                max_l1 = max_l1.max(sym);
            } else {
                c0_total += 1;
            }
        }
    }
    let mut res = LitTreePlan::One;
    if c0_total >= 32 && c1_total >= 32 {
        let mut max_l0 = 0usize;
        for sym in min_lit..=max_lit {
            let f_all = scratch.lit_freqs[sym];
            if f_all > 0 {
                let f0 = f_all - scratch.lit_freqs2[sym];
                scratch.c0_freqs[sym] = f0;
                if f0 > 0 {
                    max_l0 = sym;
                }
            }
        }
        let (b0, b1) = (max_l0 + 1, max_l1 + 1);
        scratch.lit0_lens[..b0].fill(0);
        scratch.lit_lens2[..b1].fill(0);
        let info0 = build_huff_for_alphabet(&scratch.c0_freqs[..b0], &mut scratch.lit0_lens[..b0], &mut scratch.lit0_codes[..b0], &mut scratch.huff_a[..], &mut scratch.huff_syms[..]);
        let info1 = build_huff_for_alphabet(&scratch.lit_freqs2[..b1], &mut scratch.lit_lens2[..b1], &mut scratch.lit_codes2[..b1], &mut scratch.huff_a[..], &mut scratch.huff_syms[..]);
        if huff_bits(&scratch.c0_freqs[..b0], &scratch.lit0_lens[..b0]) + huff_bits(&scratch.lit_freqs2[..b1], &scratch.lit_lens2[..b1]) + 256 < bits_1tree {
            scratch.lit_lens[..b0].copy_from_slice(&scratch.lit0_lens[..b0]);
            scratch.lit_codes[..b0].copy_from_slice(&scratch.lit0_codes[..b0]);
            res = LitTreePlan::Two(info0, info1, b0, b1);
        }
        scratch.c0_freqs[min_lit..=max_lit].fill(0);
    }
    scratch.lit_freqs2[min_lit..=max_lit].fill(0);
    res
}
#[inline(always)]
fn tally_active(sym: u16, freqs: &mut [u32], active: &mut [u16], nz: &mut usize, max_s: &mut usize) {
    let idx = usize::from(sym);
    if freqs[idx] == 0 {
        active[*nz] = sym;
        *nz += 1;
        *max_s = (*max_s).max(idx);
    }
    freqs[idx] += 1;
}
#[inline(always)]
fn dist_ctx_tree2(iac: u16) -> usize {
    usize::from(((BR_IAC_LUT.0[usize::from(iac)] >> 16) & 0xFFFF) >= 5)
}
#[derive(Clone, Copy)]
enum DistTreePlan {
    One,
    Two(PrefixInfo, PrefixInfo, usize, usize),
}
#[inline(never)]
fn try_build_dist_trees(cmds: &[BrCmd], scratch: &mut BrotliHuffScratch, dist_bound: usize) -> DistTreePlan {
    let mut single_bits = 0u64;
    for s in 0..dist_bound {
        single_bits += u64::from(scratch.dist_freqs[s]) * u64::from(scratch.dist_lens[s]);
    }
    let (mut f0, mut f1) = ([0u32; BR_MAX_DIST_ALPHA], [0u32; BR_MAX_DIST_ALPHA]);
    let (mut n0, mut n1, mut max0, mut max1) = (0usize, 0usize, 0usize, 0usize);
    for cmd in cmds {
        if cmd.dcode != NO_DCODE {
            let s = usize::from(cmd.dcode);
            if dist_ctx_tree2(cmd.iac) == 0 {
                f0[s] += 1;
                n0 += 1;
                max0 = max0.max(s);
            } else {
                f1[s] += 1;
                n1 += 1;
                max1 = max1.max(s);
            }
        }
    }
    if n0 < 32 || n1 < 32 {
        return DistTreePlan::One;
    }
    let (b0, b1) = (max0 + 1, max1 + 1);
    let (mut l0, mut c0) = ([0u8; BR_MAX_DIST_ALPHA], [0u16; BR_MAX_DIST_ALPHA]);
    let info0 = build_huff_for_alphabet(&f0[..b0], &mut l0[..b0], &mut c0[..b0], &mut scratch.huff_a[..], &mut scratch.huff_syms[..]);
    let info1 = build_huff_for_alphabet(&f1[..b1], &mut scratch.dist_lens2[..b1], &mut scratch.dist_codes2[..b1], &mut scratch.huff_a[..], &mut scratch.huff_syms[..]);
    let mut two_bits = 0u64;
    for s in 0..b0 {
        two_bits += u64::from(f0[s]) * u64::from(l0[s]);
    }
    for s in 0..b1 {
        two_bits += u64::from(f1[s]) * u64::from(scratch.dist_lens2[s]);
    }
    if two_bits + 200 < single_bits {
        scratch.dist_lens[..dist_bound].fill(0);
        scratch.dist_lens[..b0].copy_from_slice(&l0[..b0]);
        scratch.dist_codes[..b0].copy_from_slice(&c0[..b0]);
        DistTreePlan::Two(info0, info1, b0, b1)
    } else {
        scratch.dist_lens2[..b1].fill(0);
        DistTreePlan::One
    }
}
#[inline(always)]
fn emit_br_cmds(
    bw: &mut LsbBitWriter<'_, BrBitSink<'_>>, cmds: &[BrCmd], scratch: &BrotliHuffScratch, (iac_nz, dist_plan, dist_nz): (usize, DistTreePlan, usize),
    mut emit_lits: impl FnMut(&mut LsbBitWriter<'_, BrBitSink<'_>>, usize, usize),
) {
    for cmd in cmds {
        if iac_nz > 1 {
            let s = usize::from(cmd.iac);
            bw.put_bits_fast(u32::from(scratch.iac_codes[s]), scratch.iac_lens[s]);
        }
        bw.put_bits_fast(cmd.ins_ex, cmd.ins_nb);
        bw.put_bits_fast(u32::from(cmd.copy_ex), cmd.copy_nb);
        if cmd.ins_len > 0 {
            emit_lits(bw, cmd.lit_start as usize, cmd.ins_len as usize);
        }
        if cmd.dcode != NO_DCODE {
            match dist_plan {
                DistTreePlan::One => {
                    if dist_nz > 1 {
                        let s = usize::from(cmd.dcode);
                        bw.put_bits_fast(u32::from(scratch.dist_codes[s]), scratch.dist_lens[s]);
                    }
                }
                DistTreePlan::Two(d0_info, d1_info, _, _) => {
                    let s = usize::from(cmd.dcode);
                    if dist_ctx_tree2(cmd.iac) == 0 {
                        if d0_info.nz > 1 {
                            bw.put_bits_fast(u32::from(scratch.dist_codes[s]), scratch.dist_lens[s]);
                        }
                    } else if d1_info.nz > 1 {
                        bw.put_bits_fast(u32::from(scratch.dist_codes2[s]), scratch.dist_lens2[s]);
                    }
                }
            }
            bw.put_bits_fast(cmd.dist_ex, cmd.dist_nb);
        }
    }
}
struct PreparedBrMeta {
    lit_bound: usize,
    min_lit: usize,
    max_lit: usize,
    total_lits: usize,
    iac_bound: usize,
    dist_bound: usize,
    lit_info: PrefixInfo,
    iac_info: PrefixInfo,
    dist_info: PrefixInfo,
    lit_plan: LitTreePlan,
    dist_plan: DistTreePlan,
}
#[inline(never)]
fn prepare_compressed_meta(win: &[u8], cmds: &[BrCmd], scratch: &mut BrotliHuffScratch, max_lit_trees: u8, ctx: (usize, u8, u8)) -> PreparedBrMeta {
    let (mut max_iac, mut max_dist, mut min_lit, mut max_lit, mut total_lits, mut total_dists) = (0usize, 0usize, 255usize, 0usize, 0usize, 0usize);
    let (mut iac_nz, mut dist_nz) = (0usize, 0usize);
    for cmd in cmds {
        tally_active(cmd.iac, &mut scratch.iac_freqs, &mut scratch.iac_active, &mut iac_nz, &mut max_iac);
        if cmd.dcode != NO_DCODE {
            total_dists += 1;
            tally_active(u16::from(cmd.dcode), &mut scratch.dist_freqs, &mut scratch.dist_active, &mut dist_nz, &mut max_dist);
        }
        if cmd.ins_len > 0 {
            let (s, len) = (cmd.lit_start as usize, cmd.ins_len as usize);
            total_lits += len;
            for &b in &win[s..s + len] {
                let idx = usize::from(b);
                scratch.lit_freqs[idx] += 1;
                min_lit = min_lit.min(idx);
                max_lit = max_lit.max(idx);
            }
        }
    }
    let lit_bound = if total_lits > 0 { max_lit + 1 } else { 0 };
    let lit_info = build_huff_for_alphabet(&scratch.lit_freqs[..lit_bound], &mut scratch.lit_lens[..lit_bound], &mut scratch.lit_codes[..lit_bound], &mut scratch.huff_a[..], &mut scratch.huff_syms[..]);
    let lit_plan = if max_lit_trees >= 2 && total_lits >= 256 { try_build_lit_trees(win, cmds, scratch, (min_lit, max_lit), ctx, max_lit_trees, total_lits) } else { LitTreePlan::One };
    let (iac_bound, dist_bound) = (max_iac + 1, if dist_nz > 0 { max_dist + 1 } else { 0 });
    let iac_info = build_prefix_for_active(
        &mut scratch.iac_active[..iac_nz],
        &scratch.iac_freqs[..iac_bound],
        &mut scratch.iac_lens[..iac_bound],
        &mut scratch.iac_codes[..iac_bound],
        &mut scratch.huff_a[..],
        &mut scratch.huff_syms[..],
    );
    let dist_info = build_prefix_for_active(
        &mut scratch.dist_active[..dist_nz],
        &scratch.dist_freqs[..dist_bound],
        &mut scratch.dist_lens[..dist_bound],
        &mut scratch.dist_codes[..dist_bound],
        &mut scratch.huff_a[..],
        &mut scratch.huff_syms[..],
    );
    let dist_plan = if max_lit_trees >= 2 && total_dists >= 128 && dist_info.nz > 2 { try_build_dist_trees(cmds, scratch, dist_bound) } else { DistTreePlan::One };
    for &sym in &scratch.iac_active[..iac_nz] {
        scratch.iac_freqs[usize::from(sym)] = 0;
    }
    for &sym in &scratch.dist_active[..dist_nz] {
        scratch.dist_freqs[usize::from(sym)] = 0;
    }
    if total_lits > 0 {
        scratch.lit_freqs[min_lit..=max_lit].fill(0);
    }
    PreparedBrMeta { lit_bound, min_lit, max_lit, total_lits, iac_bound, dist_bound, lit_info, iac_info, dist_info, lit_plan, dist_plan }
}
#[inline(never)]
fn emit_compressed_meta_from_cmds(win: &[u8], raw_len: usize, cmds: &[BrCmd], scratch: &mut BrotliHuffScratch, out: BrMetaOut<'_, '_>) -> bool {
    let PreparedBrMeta { lit_bound, min_lit, max_lit, total_lits, iac_bound, dist_bound, lit_info, iac_info, dist_info, lit_plan, dist_plan } =
        prepare_compressed_meta(win, cmds, scratch, out.max_lit_trees, (out.block_start, out.prev1, out.prev2));
    let out_start = super::BitOut::cur_len(out.buf);
    super::BitOut::reserve_extra(out.buf, raw_len + 64);
    let mut bw = LsbBitWriter::from_parts(out.buf, *out.bit_buf, *out.bit_len);
    if !out.header_emitted {
        let (wb_val, wb_nb) = encode_br_wbits(out.wbits);
        bw.put_bits_fast(wb_val, wb_nb);
    }
    let mlen = raw_len - 1;
    let (mnibbles_code, mlen_bits) = mnibbles_for_mlen(mlen);
    if out.is_last {
        bw.put_bits_fast(1 | (mnibbles_code << 2), 4);
        bw.put_bits_fast(mlen as u32, mlen_bits);
        bw.put_bits_fast(0, 3);
    } else {
        bw.put_bits_fast(mnibbles_code << 1, 3);
        bw.put_bits_fast(mlen as u32, mlen_bits);
        bw.put_bits_fast(0, 4);
    }
    let ndirect_bits = u32::from(out.ndirect) << 2;
    let dist_alpha = 64 + usize::from(out.ndirect);
    match lit_plan {
        LitTreePlan::Four(_, _) => {
            bw.put_bits_fast(ndirect_bits | 0x80 | (0x13 << 8), 13);
            bw.put_bits_fast(0x1C9A, 14);
            bw.put_bits_fast(0, 16);
            for _ in 0..3 {
                bw.put_bits_fast(0xAA_AAAA, 24);
            }
            bw.put_bits_fast(0x55_5555, 24);
            bw.put_bits_fast(0xFFFF, 17);
        }
        LitTreePlan::Two(_, _, _, _) => {
            bw.put_bits_fast(ndirect_bits | 0x80 | (0b0001 << 8), 12);
            bw.put_bits_fast(0x25 << 1, 7);
            bw.put_bits_fast(0, 22);
            bw.put_bits_fast(0, 22);
            bw.put_bits_fast((1u32 << 20) - 1, 21);
        }
        LitTreePlan::One => {
            bw.put_bits_fast(ndirect_bits, 9);
        }
    }
    match dist_plan {
        DistTreePlan::One => bw.put_bits_fast(0, 1),
        DistTreePlan::Two(_, _, _, _) => bw.put_bits_fast(0x44A1, 16),
    }
    match lit_plan {
        LitTreePlan::Four(infos, bnds) => {
            write_prefix_code(&mut bw, &scratch.lit_lens[..bnds[0]], 256, infos[0], &mut scratch.rle_tokens[..]);
            write_prefix_code(&mut bw, &scratch.lit_lens2[..bnds[1]], 256, infos[1], &mut scratch.rle_tokens[..]);
            write_prefix_code(&mut bw, &scratch.lit_lens3[..bnds[2]], 256, infos[2], &mut scratch.rle_tokens[..]);
            write_prefix_code(&mut bw, &scratch.lit_lens4[..bnds[3]], 256, infos[3], &mut scratch.rle_tokens[..]);
        }
        LitTreePlan::Two(lit0_info, lit1_info, lit0_bound, lit1_bound) => {
            write_prefix_code(&mut bw, &scratch.lit_lens[..lit0_bound], 256, lit0_info, &mut scratch.rle_tokens[..]);
            write_prefix_code(&mut bw, &scratch.lit_lens2[..lit1_bound], 256, lit1_info, &mut scratch.rle_tokens[..]);
        }
        LitTreePlan::One => {
            write_prefix_code(&mut bw, &scratch.lit_lens[..lit_bound], 256, lit_info, &mut scratch.rle_tokens[..]);
        }
    }
    write_prefix_code(&mut bw, &scratch.iac_lens[..iac_bound], 704, iac_info, &mut scratch.rle_tokens[..]);
    match dist_plan {
        DistTreePlan::One => {
            write_prefix_code(&mut bw, &scratch.dist_lens[..dist_bound], dist_alpha, dist_info, &mut scratch.rle_tokens[..]);
        }
        DistTreePlan::Two(d0_info, d1_info, d0_bound, d1_bound) => {
            write_prefix_code(&mut bw, &scratch.dist_lens[..d0_bound], dist_alpha, d0_info, &mut scratch.rle_tokens[..]);
            write_prefix_code(&mut bw, &scratch.dist_lens2[..d1_bound], dist_alpha, d1_info, &mut scratch.rle_tokens[..]);
        }
    }
    let (lit_nz, iac_nz, dist_nz) = (lit_info.nz, iac_info.nz, dist_info.nz);
    match lit_plan {
        LitTreePlan::Four(infos, _) => {
            emit_br_cmds(&mut bw, cmds, scratch, (iac_nz, dist_plan, dist_nz), |bw, lit_start, ins_len| {
                for i in lit_start..lit_start + ins_len {
                    let s = usize::from(win[i]);
                    let b = lit_utf8_tree4(win, i, out.block_start, out.prev1, out.prev2);
                    if infos[b].nz > 1 {
                        let (codes, lens) = match b {
                            0 => (&scratch.lit_codes, &scratch.lit_lens),
                            1 => (&scratch.lit_codes2, &scratch.lit_lens2),
                            2 => (&scratch.lit_codes3, &scratch.lit_lens3),
                            _ => (&scratch.lit_codes4, &scratch.lit_lens4),
                        };
                        bw.put_bits_fast(u32::from(codes[s]), lens[s]);
                    }
                }
            });
        }
        LitTreePlan::Two(lit0_info, lit1_info, _, _) => {
            emit_br_cmds(&mut bw, cmds, scratch, (iac_nz, dist_plan, dist_nz), |bw, lit_start, ins_len| {
                for i in lit_start..lit_start + ins_len {
                    let s = usize::from(win[i]);
                    let (info, codes, lens) =
                        if lit_utf8_tree2(win, i, out.block_start, out.prev1, out.prev2) == 0 { (lit0_info, &scratch.lit_codes, &scratch.lit_lens) } else { (lit1_info, &scratch.lit_codes2, &scratch.lit_lens2) };
                    if info.nz > 1 {
                        bw.put_bits_fast(u32::from(codes[s]), lens[s]);
                    }
                }
            });
        }
        LitTreePlan::One => {
            emit_br_cmds(&mut bw, cmds, scratch, (iac_nz, dist_plan, dist_nz), |bw, lit_start, ins_len| {
                if lit_nz > 1 {
                    let (chunks, rem) = win[lit_start..lit_start + ins_len].as_chunks::<2>();
                    for &[b0, b1] in chunks {
                        let (s0, s1) = (usize::from(b0), usize::from(b1));
                        let (c0, l0) = (u32::from(scratch.lit_codes[s0]), scratch.lit_lens[s0]);
                        let (c1, l1) = (u32::from(scratch.lit_codes[s1]), scratch.lit_lens[s1]);
                        bw.put_bits_fast(c0 | (c1 << l0), l0 + l1);
                    }
                    if let Some(&b) = rem.first() {
                        let s = usize::from(b);
                        bw.put_bits_fast(u32::from(scratch.lit_codes[s]), scratch.lit_lens[s]);
                    }
                }
            });
        }
    }
    if total_lits > 0 {
        scratch.lit_lens[min_lit..=max_lit].fill(0);
    }
    for &sym in &scratch.iac_active[..iac_nz] {
        scratch.iac_lens[usize::from(sym)] = 0;
    }
    for &sym in &scratch.dist_active[..dist_nz] {
        scratch.dist_lens[usize::from(sym)] = 0;
    }
    if let DistTreePlan::Two(_, _, _, d1_bound) = dist_plan {
        scratch.dist_lens2[..d1_bound].fill(0);
    }
    if out.is_last {
        bw.align_zero();
    }
    let (next_bit_buf, next_bit_len) = bw.into_parts_flushed();
    if super::BitOut::cur_len(out.buf) - out_start >= raw_len {
        super::BitOut::truncate_to(out.buf, out_start);
        return false;
    }
    (*out.bit_buf, *out.bit_len) = (next_bit_buf, next_bit_len);
    true
}
#[inline(always)]
fn push_br_tail_lits(cmds: &mut Vec<BrCmd>, anchor: usize, end: usize) {
    if anchor < end {
        let ins_len = end - anchor;
        let (ins_c, ins_ex, ins_nb) = find_insert_code(ins_len);
        let iac = combine_iac(ins_c, 0);
        cmds.push(BrCmd { lit_start: anchor as u32, ins_len: ins_len as u32, ins_ex, dist_ex: 0, iac, copy_ex: 0, dcode: NO_DCODE, ins_nb, copy_nb: 0, dist_nb: 0 });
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
    #[cfg(not(feature = "std"))]
    dict_hc: Option<BrHashChain>,
    oneshot_htab: super::OneshotHtab,
    #[cfg(not(feature = "std"))]
    static_dict: Option<Box<Aligned64<BrotliStaticDictIndex>>>,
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
            #[cfg(not(feature = "std"))]
            dict_hc: None,
            oneshot_htab: super::OneshotHtab::new(),
            #[cfg(not(feature = "std"))]
            static_dict: None,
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
    fn record_window_block(&mut self, end: usize, raw_len: usize) {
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
    fn ensure_stream_header(&mut self, wbits: u8) {
        if !self.header_emitted {
            let (val, nb) = encode_br_wbits(wbits);
            self.put_bits(val, nb);
            self.header_emitted = true;
        }
    }
    fn emit_uncompressed_meta_range(&mut self, wbits: u8, end: usize) {
        let raw_len = end - self.block_start;
        if raw_len == 0 {
            return;
        }
        self.ensure_stream_header(wbits);
        let (mnibbles_code, mlen_bits) = mnibbles_for_mlen(raw_len - 1);
        self.put_bits(mnibbles_code << 1, 3);
        self.put_bits((raw_len - 1) as u32, mlen_bits);
        self.put_bits(1, 1);
        self.align_zero();
        self.out_buf.extend_from_slice(&self.window[self.block_start..end]);
        self.record_window_block(end, raw_len);
    }
    fn emit_empty_last_meta(&mut self, wbits: u8) {
        self.ensure_stream_header(wbits);
        self.put_bits(0b11, 2);
        self.align_zero();
    }
    fn emit_empty_metadata_sync(&mut self, wbits: u8) {
        self.ensure_stream_header(wbits);
        self.put_bits(0b00_0110, 6);
        self.align_zero();
    }
    fn should_split_block(data: &[u8]) -> bool {
        let mid = data.len() / 2;
        let (mut h1, mut h2, mut samples) = ([0u32; 256], [0u32; 256], 0u32);
        let mut i = 0usize;
        while i < mid {
            h1[usize::from(data[i])] += 1;
            h2[usize::from(data[mid + i])] += 1;
            samples += 1;
            i += 4;
        }
        let l1: u32 = h1.iter().zip(&h2).map(|(&a, &b)| a.abs_diff(b)).sum();
        l1 > (samples * 3) / 4
    }
    fn try_emit_compressed_meta_range(&mut self, level: CompressionLevel, wbits: u8, end: usize, is_last: bool) -> bool {
        let max_chain = level.max_chain();
        let win_size = br_win_size_for_bits(wbits);
        let start = self.block_start;
        let raw_len = end - start;
        if raw_len < 16 {
            return false;
        }
        let ndirect = if level.as_level() >= 6 { usize::from(BR_NDIRECT_HIGH) } else { 0 };
        let use_prev = max_chain > 1;
        let use_static_dict = level.brotli_use_static_dict();
        let hc_win = if is_last && start == 0 { raw_len.min(win_size) } else { win_size };
        self.hc.ensure_tables_for(use_prev, hc_win);
        self.cmds.clear();
        let saved_last_dist = self.last_dist;
        let mut last_dist = self.last_dist;
        let win = &self.window[..end];
        let win_base = self.win_base;
        let mut pos = start;
        let mut anchor = start;
        let mut misses = 0usize;
        let mut matched_bytes = 0usize;
        let dict_inner = self.dict.as_ref().map(|d| &*d.inner);
        let dict_prefix_len = dict_inner.map_or(0, |d| d.prefix().len());
        let dict_slid = self.dict_slid;
        #[cfg(feature = "std")]
        let dict_probe = dict_inner.map(|d| (d.encoder_hc(), d.prefix(), dict_slid));
        #[cfg(not(feature = "std"))]
        let dict_probe = if let Some(d) = dict_inner {
            let hc = self.dict_hc.get_or_insert_with(|| BrotliSharedDictInner::build_hc(d.prefix()));
            Some((&*hc, d.prefix(), dict_slid))
        } else {
            None
        };
        #[cfg(feature = "std")]
        let static_dict = if use_static_dict { Some(get_static_dict_index()) } else { None };
        #[cfg(not(feature = "std"))]
        let static_dict = if use_static_dict { Some(&ensure_boxed(&mut self.static_dict, || Aligned64(BrotliStaticDictIndex::build())).0) } else { None };
        let stream_base = self.total_written;
        while pos + 4 <= end {
            let cand = self.hc.insert(win, pos, win_base, use_prev, win_size);
            let mut best = (0usize, 0usize);
            let r0 = last_dist[0];
            if r0 > 0 && r0 <= win_size && pos >= r0 {
                let rp = pos - r0;
                if win[rp] == win[pos] && win[rp + 1] == win[pos + 1] && win[rp + 2] == win[pos + 2] && win[rp + 3] == win[pos + 3] {
                    let max_m = (end - pos).min(16_384);
                    best = (super::match_len_u64(win, rp, pos, 4, max_m), r0);
                }
            }
            let (mut best_len, mut best_dist) = self.hc.probe_with_dict(win, (pos, win_base, cand), best, dict_probe, true, super::ProbeLimits { max_chain, max_dist: win_size });
            let max_sd_dist = stream_base.saturating_add(pos - start).saturating_add(dict_prefix_len).min(win_size);
            let sd_hit = Self::probe_static_dict(static_dict, best_len, &win[pos..end]);
            if sd_hit.is_none()
                && best_len >= 4
                && level.as_level() >= 7
                && let Some((nl, nd)) = self.hc.try_lazy_match(win, (pos, end, win_base), use_prev, max_chain, (best_len, best_len + 1), win_size)
            {
                (pos, best_len, best_dist) = (pos + 1, nl, nd);
            }
            let match_pos = pos;
            if let Some(advance) = Self::emit_lz77_or_static_dict_step(&mut self.cmds, sd_hit, max_sd_dist, ndirect, (best_len, best_dist), &mut last_dist, (&mut pos, &mut anchor, &mut misses, &mut matched_bytes)) {
                self.hc.insert_intermediate(win, match_pos, advance, win_base, use_prev, win_size);
            }
        }
        // Fast bailout on incompressible blocks before allocating/zeroing freq tables or building 3 Huffman trees.
        if !level.brotli_use_context_model() && Self::is_incompressible_cmds(raw_len, self.cmds.len(), matched_bytes) {
            self.last_dist = saved_last_dist;
            return false;
        }
        push_br_tail_lits(&mut self.cmds, anchor, end);
        let scratch = self.huff_scratch.get_or_insert_with(BrotliHuffScratch::new_boxed);
        let max_lit_trees = if !level.brotli_use_context_model() {
            1
        } else if level.as_level() >= 7 {
            4
        } else {
            2
        };
        let mut sink = BrBitSink::Vec(&mut self.out_buf);
        let meta_out = BrMetaOut {
            buf: &mut sink,
            bit_buf: &mut self.bit_buf,
            bit_len: &mut self.bit_len,
            header_emitted: self.header_emitted,
            wbits,
            is_last,
            max_lit_trees,
            ndirect: ndirect as u8,
            block_start: start,
            prev1: self.prev1,
            prev2: self.prev2,
        };
        if emit_compressed_meta_from_cmds(win, raw_len, &self.cmds, scratch, meta_out) {
            self.header_emitted = true;
            self.last_dist = last_dist;
            self.record_window_block(end, raw_len);
            true
        } else {
            self.last_dist = saved_last_dist;
            false
        }
    }
    fn flush_range(&mut self, level: CompressionLevel, wbits: u8, end: usize, is_last: bool) {
        if level.max_chain() == 0 || !self.try_emit_compressed_meta_range(level, wbits, end, is_last) {
            self.emit_uncompressed_meta_range(wbits, end);
            if is_last {
                self.emit_empty_last_meta(wbits);
            }
        }
    }
    fn flush_range_split(&mut self, level: CompressionLevel, wbits: u8, end: usize, is_last: bool, depth: u8) {
        let raw_len = end - self.block_start;
        if depth > 0 && raw_len >= 16_384 && Self::should_split_block(&self.window[self.block_start..end]) {
            let mid = self.block_start + raw_len / 2;
            self.flush_range_split(level, wbits, mid, false, depth - 1);
            self.block_start = mid;
            self.flush_range_split(level, wbits, end, is_last, depth - 1);
        } else {
            self.flush_range(level, wbits, end, is_last);
        }
    }
    fn flush_block(&mut self, level: CompressionLevel, wbits: u8, is_last: bool) {
        let end = self.window.len();
        let raw_len = end - self.block_start;
        if raw_len == 0 {
            if is_last {
                self.emit_empty_last_meta(wbits);
            }
            return;
        }
        let split_depth = if level.as_level() >= 7 && raw_len >= 65_536 {
            2
        } else if level.as_level() >= 6 && raw_len >= 16_384 {
            1
        } else {
            0
        };
        self.flush_range_split(level, wbits, end, is_last, split_depth);
        self.hc.slide_window_tracked(&mut self.window, &mut self.block_start, &mut self.win_base, &mut self.dict_slid, br_win_size_for_bits(wbits));
    }
    #[inline(always)]
    fn probe_static_dict(sd: Option<&BrotliStaticDictIndex>, best_len: usize, slice: &[u8]) -> Option<(usize, usize, usize, usize)> {
        if best_len < 6
            && let Some(sd) = sd
            && let Some(hit) = sd.find_match(slice)
            && hit.0 >= 6
            && hit.0 > best_len + 1
        {
            return Some(hit);
        }
        None
    }
    #[inline(always)]
    fn is_incompressible_cmds(raw_len: usize, cmds_len: usize, matched_bytes: usize) -> bool {
        raw_len >= 256 && (cmds_len == 0 || matched_bytes <= cmds_len * 2 + 8)
    }
    #[inline(always)]
    fn emit_lz77_or_static_dict_step(
        cmds: &mut Vec<BrCmd>, sd_hit: Option<(usize, usize, usize, usize)>, max_sd_dist: usize, ndirect: usize, (best_len, best_dist): (usize, usize), last_dist: &mut [usize; 4],
        (pos, anchor, misses, matched_bytes): (&mut usize, &mut usize, &mut usize, &mut usize),
    ) -> Option<usize> {
        let advance = if let Some((tlen, clen, widx, tid)) = sd_hit {
            push_br_static_dict_cmd(cmds, *anchor, *pos, (clen, widx, tid), max_sd_dist, ndirect);
            tlen
        } else if best_len >= 4 {
            push_br_match_cmd(cmds, *anchor, *pos, best_len, best_dist, last_dist, ndirect);
            best_len
        } else {
            *misses += 1;
            *pos += 1 + (*misses >> 5).min(15);
            return None;
        };
        *misses = 0;
        *matched_bytes += advance;
        *pos += advance;
        *anchor = *pos;
        Some(advance)
    }
    fn scan_oneshot_cmds(
        src: &[u8], level: CompressionLevel, htab: &mut super::OneshotHtab, cmds: &mut Vec<BrCmd>, #[cfg(not(feature = "std"))] static_dict_slot: &mut Option<Box<Aligned64<BrotliStaticDictIndex>>>,
    ) -> (usize, usize) {
        cmds.clear();
        let mut last_dist = [4usize, 11, 15, 16];
        let end = src.len();
        if level.as_level() >= 4 && end > 4096 {
            #[cfg(feature = "std")]
            let sd = get_static_dict_index();
            #[cfg(not(feature = "std"))]
            let sd = &ensure_boxed(static_dict_slot, || Aligned64(BrotliStaticDictIndex::build())).0;
            let (mut pos, mut anchor, mut matched, mut misses) = (0usize, 0usize, 0usize, 0usize);
            let gen_base = htab.alloc_gen(end);
            while pos + 4 <= end {
                let (mut best_len, mut best_dist) = (0usize, 0usize);
                if let Some(cand) = htab.probe_insert(src, pos, gen_base)
                    && cand < pos
                    && pos - cand <= BR_ENC_WIN_SIZE
                    && src[cand..cand + 4] == src[pos..pos + 4]
                {
                    best_len = super::match_len_u64(src, cand, pos, 4, (end - pos).min(16_384));
                    best_dist = pos - cand;
                }
                let sd_hit = Self::probe_static_dict(Some(sd), best_len, &src[pos..end]);
                Self::emit_lz77_or_static_dict_step(cmds, sd_hit, pos.min(BR_ENC_WIN_SIZE), 0, (best_len, best_dist), &mut last_dist, (&mut pos, &mut anchor, &mut misses, &mut matched));
            }
            (anchor, matched)
        } else {
            htab.scan::<15, false>(src, 0, |anchor, pos, len, dist| {
                push_br_match_cmd(cmds, anchor, pos, len, dist, &mut last_dist, 0);
                0
            })
        }
    }
    #[inline(always)]
    const fn can_oneshot_uncompressed(level: CompressionLevel, has_dict: bool, len: usize) -> bool {
        (level.is_none() || (!has_dict && len <= 32)) && len <= 65_536
    }
    #[inline(always)]
    const fn can_oneshot_compressed(level: CompressionLevel, wbits: u8, len: usize) -> bool {
        level.as_level() < 6 && wbits >= 16 && len <= super::ONESHOT_LZ77_MAX_U16_LEN
    }
    #[inline(always)]
    fn write_oneshot_uncompressed_slice(src: &[u8], dst: &mut [u8]) -> usize {
        let len = src.len();
        let hdr = (((len - 1) as u32) << 4) | (1u32 << 20);
        dst[0] = hdr as u8;
        dst[1] = (hdr >> 8) as u8;
        dst[2] = (hdr >> 16) as u8;
        dst[3..3 + len].copy_from_slice(src);
        dst[3 + len] = 0x03;
        len + 4
    }
    fn encode_oneshot_into_slice(&mut self, src: &[u8], level: CompressionLevel, dst: &mut [u8]) -> usize {
        self.try_encode_oneshot_compressed(src, level, dst).unwrap_or_else(|| Self::write_oneshot_uncompressed_slice(src, dst))
    }
    fn try_encode_oneshot_compressed(&mut self, src: &[u8], level: CompressionLevel, out: &mut [u8]) -> Option<usize> {
        let end = src.len();
        let (anchor, matched_bytes) = Self::scan_oneshot_cmds(
            src,
            level,
            &mut self.oneshot_htab,
            &mut self.cmds,
            #[cfg(not(feature = "std"))]
            &mut self.static_dict,
        );
        let cmds_len = self.cmds.len();
        if cmds_len == 0 || Self::is_incompressible_cmds(end, cmds_len, matched_bytes) {
            return None;
        }
        push_br_tail_lits(&mut self.cmds, anchor, end);
        let scratch = self.huff_scratch.get_or_insert_with(BrotliHuffScratch::new_boxed);
        let (mut bit_buf, mut bit_len, mut direct) = (0u64, 1u8, BrBitSink::Slice { dst: out, pos: 0 });
        let meta_out = BrMetaOut { buf: &mut direct, bit_buf: &mut bit_buf, bit_len: &mut bit_len, header_emitted: true, wbits: 16, is_last: true, max_lit_trees: 1, ndirect: 0, block_start: 0, prev1: 0, prev2: 0 };
        let ok = emit_compressed_meta_from_cmds(src, src.len(), &self.cmds, scratch, meta_out);
        let written = direct.slice_pos();
        (ok && written != usize::MAX).then_some(written)
    }
    fn try_encode_buffered_oneshot(&mut self, level: CompressionLevel, wbits: u8, output: &mut [u8], out_pos: &mut usize) -> Option<bool> {
        let src_len = self.window.len();
        if src_len == 0 {
            if *out_pos == 0 && !output.is_empty() {
                output[0] = 0x06;
                *out_pos = 1;
                return Some(true);
            }
            self.out_buf.push(0x06);
            return Some(false);
        }
        if Self::can_oneshot_uncompressed(level, false, src_len) {
            let needed = src_len + 4;
            if *out_pos == 0 && output.len() >= needed {
                *out_pos = Self::write_oneshot_uncompressed_slice(&self.window, output);
                return Some(true);
            }
            self.out_buf.resize(needed, 0);
            let p = Self::write_oneshot_uncompressed_slice(&self.window, &mut self.out_buf);
            self.out_buf.truncate(p);
            return Some(false);
        }
        if !Self::can_oneshot_compressed(level, wbits, src_len) {
            return None;
        }
        let mut src = core::mem::take(&mut self.window);
        let needed = src_len + 4;
        let res = if *out_pos == 0 && output.len() >= needed {
            *out_pos = self.encode_oneshot_into_slice(&src, level, output);
            Some(true)
        } else {
            let mut tmp = core::mem::take(&mut self.out_buf);
            tmp.resize(needed, 0);
            let p = self.encode_oneshot_into_slice(&src, level, &mut tmp);
            tmp.truncate(p);
            self.out_buf = tmp;
            Some(false)
        };
        src.clear();
        self.window = src;
        res
    }
    fn drain_out(&mut self, output: &mut [u8], out_pos: &mut usize) {
        drain_vec_out(&mut self.out_buf, &mut self.out_pos, output, out_pos);
    }
}
/// Pure-Rust, zero-dependency, `no_std` + `alloc` streaming RFC 7932 Brotli encoder implementing [`StreamCodec`] with uncompressed and LZ77+Huffman compressed meta-blocks.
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
    window_bits: u8,
    inner: Option<Box<BrotliEncInner>>,
}
const _: () = assert!(core::mem::size_of::<BrotliEncoder>() <= 24);
marbhttp_header_secure::impl_default!(BrotliEncoder => Self::new());
impl BrotliEncoder {
    /// Creates a new streaming RFC 7932 Brotli encoder using [`CompressionLevel::Default`].
    pub fn new() -> Self {
        Self::with_level(CompressionLevel::Default)
    }
    /// Creates a new streaming RFC 7932 Brotli encoder with the given [`CompressionLevel`].
    pub fn with_level(level: CompressionLevel) -> Self {
        let window_bits = if level.as_level() >= 6 { 22 } else { BR_ENC_DEFAULT_WBITS };
        Self { state: BrEncState::Streaming, level, window_bits, inner: None }
    }
    /// Configures the RFC 7932 LZ77 sliding window size in bits (`10..=24`, i.e., ~1 KiB to 16 MiB, clamped to `10..=24` to stay within [`DEFAULT_MAX_BROTLI_WINDOW_BYTES`]).
    pub const fn with_window_bits(mut self, window_bits: u8) -> Self {
        self.window_bits = if window_bits < BR_ENC_MIN_WBITS {
            BR_ENC_MIN_WBITS
        } else if window_bits > BR_ENC_MAX_WBITS {
            BR_ENC_MAX_WBITS
        } else {
            window_bits
        };
        self
    }
    /// Returns the configured RFC 7932 window size in bits (`10..=24`).
    pub const fn window_bits(&self) -> u8 {
        self.window_bits
    }
    /// Returns the configured [`CompressionLevel`].
    pub const fn level(&self) -> CompressionLevel {
        self.level
    }
    /// Attaches a reusable [`BrotliSharedDictionary`] for RFC 9842 shared-dictionary encoding.
    pub fn with_dictionary(mut self, dict: BrotliSharedDictionary) -> Self {
        let inner = ensure_boxed(&mut self.inner, BrotliEncInner::new);
        inner.dict = Some(dict);
        self
    }
    /// Returns the attached [`BrotliSharedDictionary`], if any.
    pub fn dictionary(&self) -> Option<&BrotliSharedDictionary> {
        self.inner.as_deref().and_then(|i| i.dict.as_ref())
    }
    fn is_at_stream_start(&self) -> bool {
        self.inner.as_deref().is_none_or(|i| !i.header_emitted && i.window.is_empty() && i.out_buf.is_empty())
    }
    #[inline(always)]
    fn emit_oneshot_uncompressed(&mut self, input: &[u8], output: &mut [u8]) -> CodecProgress {
        let produced = BrotliEncInner::write_oneshot_uncompressed_slice(input, output);
        self.state = BrEncState::Done;
        CodecProgress { consumed: input.len(), produced, finished: true }
    }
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
        if BrotliEncInner::can_oneshot_uncompressed(self.level, has_dict, input.len()) && output.len() >= input.len() + 4 {
            return Some(self.emit_oneshot_uncompressed(input, output));
        }
        // Balanced-high/best levels (`>= 6`) or non-default small windows use the full streaming/multi-block path.
        if !has_dict && self.is_at_stream_start() && BrotliEncInner::can_oneshot_compressed(self.level, self.window_bits, input.len()) && output.len() >= input.len() + 4 {
            let inner = ensure_boxed(&mut self.inner, BrotliEncInner::new);
            let produced = inner.encode_oneshot_into_slice(input, self.level, output);
            self.state = BrEncState::Done;
            return Some(CodecProgress { consumed: input.len(), produced, finished: true });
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
        let (level, wbits) = (self.level, self.window_bits);
        let block_max = if level.as_level() >= 6 && wbits >= 20 { BR_ENC_LARGE_BLOCK_MAX } else { BR_ENC_BLOCK_MAX };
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
                        let room = block_max - pending;
                        let take = room.min(input.len() - in_pos);
                        inner.window.extend_from_slice(&input[in_pos..in_pos + take]);
                        in_pos += take;
                        if inner.window.len() - inner.block_start == block_max && (in_pos < input.len() || !is_eof) {
                            inner.flush_block(level, wbits, false);
                        }
                        continue;
                    }
                    if is_eof {
                        if !inner.header_emitted
                            && inner.dict.is_none()
                            && inner.block_start == 0
                            && inner.out_buf.is_empty()
                            && let Some(done_direct) = inner.try_encode_buffered_oneshot(level, wbits, output, &mut out_pos)
                        {
                            if done_direct {
                                self.state = BrEncState::Done;
                                return Ok(CodecProgress { consumed: in_pos, produced: out_pos, finished: true });
                            }
                            state = BrEncState::Finishing;
                            continue;
                        }
                        inner.flush_block(level, wbits, true);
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
        let (level, wbits, state) = (self.level, self.window_bits, self.state);
        let inner = ensure_boxed(&mut self.inner, BrotliEncInner::new);
        let mut out_pos = 0usize;
        if matches!(state, BrEncState::Streaming) {
            if inner.window.len() > inner.block_start {
                inner.flush_block(level, wbits, false);
            }
            if inner.bit_len != 0 {
                inner.emit_empty_metadata_sync(wbits);
            }
        }
        inner.drain_out(output, &mut out_pos);
        Ok(CodecProgress { consumed: 0, produced: out_pos, finished: inner.out_pos == inner.out_buf.len() })
    }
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
