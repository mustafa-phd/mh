//! Streaming compression/decompression codec interfaces with built-in decompression-bomb guards and pure-Rust RFC 1951/1950/1952 decoders.
//!
//! ```rust
//! use marbhttp_body::codec::{BoundedDecoder, DecompressionGuardConfig, IdentityCodec, StreamCodec};
//! let mut dec = BoundedDecoder::new(IdentityCodec::new(), DecompressionGuardConfig::new().with_max_output_bytes(64));
//! let mut out = [0u8; 16];
//! let p = dec.process(b"hello", &mut out, true).unwrap();
//! assert_eq!((&out[..p.produced], p.finished), (b"hello".as_slice(), true));
//! ```

define_body_error!(
    #[doc = "Errors returned by streaming compression/decompression codecs and decompression-bomb guards."]
    CodecError {
        DecompressedTooLarge => "decompressed output exceeds maximum byte limit",
        ExpansionRatioExceeded => "decompression expansion ratio exceeds security limit",
        InvalidData => "corrupt or invalid compressed stream",
        ChecksumMismatch => "compressed stream checksum mismatch",
        LengthMismatch => "gzip stream ISIZE length mismatch",
        UnexpectedEof => "compressed stream ended unexpectedly before trailer",
        UnsupportedMethod => "unsupported compression method or header flags",
        AlreadyFinished => "streaming codec already finished",
    }
);

define_config_builders!(
    #[doc = "Security limits protecting streaming decoders against decompression bombs (zip bombs)."]
    DecompressionGuardConfig {
        max_output_bytes: u64 = 16 * 1024 * 1024 => with_max_output_bytes : "Maximum cumulative decompressed output bytes allowed (default: 16 MiB).",
        max_expansion_ratio: u32 = 100 => with_max_expansion_ratio : "Maximum output-to-input expansion ratio above `ratio_grace_bytes` (`0` disables ratio enforcement; default: 100).",
        ratio_grace_bytes: u64 = 16 * 1024 => with_ratio_grace_bytes : "Output byte threshold below which expansion ratio is not enforced (default: 16 KiB).",
    }
);

type CE = CodecError;

impl From<core::convert::Infallible> for CodecError {
    #[inline(always)]
    fn from(never: core::convert::Infallible) -> Self {
        match never {}
    }
}

/// Progress returned by a single [`StreamCodec::process`] call.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CodecProgress {
    /// Number of bytes consumed from the input slice.
    pub consumed: usize,
    /// Number of bytes written into the output slice.
    pub produced: usize,
    /// Whether the codec has cleanly reached end-of-stream.
    pub finished: bool,
}

/// Byte-oriented streaming compression or decompression codec interface.
pub trait StreamCodec {
    /// Processes as many bytes as possible from `input` into `output`, returning bytes consumed/produced and completion status.
    fn process(&mut self, input: &[u8], output: &mut [u8], is_eof: bool) -> Result<CodecProgress, CE>;
    /// Returns `true` once the codec has cleanly finished its stream.
    fn is_finished(&self) -> bool;
    /// Resets the codec to its initial state for reuse on a new stream.
    fn reset(&mut self);
}

/// Stateful decompression-bomb guard enforcing both cumulative byte ceilings and expansion-ratio bounds.
///
/// Once a limit or ratio error triggers, the error is latched so subsequent calls immediately return the same
/// error until [`Self::reset`] is called.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DecompressionGuard {
    config: DecompressionGuardConfig,
    in_bytes: u64,
    out_bytes: u64,
    latched_err: Option<CE>,
}

impl DecompressionGuard {
    /// Creates a new decompression guard enforcing `config`.
    #[inline(always)]
    pub const fn new(config: DecompressionGuardConfig) -> Self {
        Self { config, in_bytes: 0, out_bytes: 0, latched_err: None }
    }

    /// Resets byte counters and any latched error while preserving configuration.
    #[inline(always)]
    pub fn reset(&mut self) {
        (self.in_bytes, self.out_bytes, self.latched_err) = (0, 0, None);
    }

    /// Returns a copy of the guard's configuration.
    #[inline(always)]
    pub const fn config(&self) -> DecompressionGuardConfig {
        self.config
    }

    /// Returns cumulative compressed input bytes recorded so far.
    #[inline(always)]
    pub const fn in_bytes(&self) -> u64 {
        self.in_bytes
    }

    /// Returns cumulative decompressed output bytes recorded so far.
    #[inline(always)]
    pub const fn out_bytes(&self) -> u64 {
        self.out_bytes
    }

    /// Returns the latched limit/ratio error if this guard has previously rejected the stream.
    #[inline(always)]
    pub const fn latched_error(&self) -> Option<CE> {
        self.latched_err
    }

    /// Records `consumed` input bytes and `produced` output bytes, returning an error if any limit is exceeded.
    #[inline]
    pub fn record(&mut self, consumed: usize, produced: usize) -> Result<(), CE> {
        if let Some(err) = self.latched_err {
            return Err(err);
        }
        (self.in_bytes, self.out_bytes) = (self.in_bytes.saturating_add(consumed as u64), self.out_bytes.saturating_add(produced as u64));
        if self.out_bytes > self.config.max_output_bytes {
            self.latched_err = Some(CE::DecompressedTooLarge);
            return Err(CE::DecompressedTooLarge);
        }
        if self.config.max_expansion_ratio > 0
            && self.out_bytes > self.config.ratio_grace_bytes
            && self.out_bytes > self.in_bytes.max(1).saturating_mul(self.config.max_expansion_ratio as u64).saturating_add(self.config.ratio_grace_bytes)
        {
            self.latched_err = Some(CE::ExpansionRatioExceeded);
            return Err(CE::ExpansionRatioExceeded);
        }
        Ok(())
    }

    #[inline]
    fn max_safe_out_cap(&self, pending_in: usize) -> usize {
        let rem_abs = self.config.max_output_bytes.saturating_sub(self.out_bytes).saturating_add(1);
        let rem = if self.config.max_expansion_ratio > 0 {
            let allowed = self.in_bytes.saturating_add(pending_in as u64).max(1).saturating_mul(self.config.max_expansion_ratio as u64).saturating_add(self.config.ratio_grace_bytes);
            rem_abs.min(allowed.saturating_sub(self.out_bytes).saturating_add(1))
        } else {
            rem_abs
        };
        rem.min(usize::MAX as u64) as usize
    }
}

/// Zero-cost pass-through [`StreamCodec`] copying input bytes directly to output.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IdentityCodec {
    finished: bool,
}

impl IdentityCodec {
    /// Creates a new identity codec.
    #[inline(always)]
    pub const fn new() -> Self {
        Self { finished: false }
    }
}

impl StreamCodec for IdentityCodec {
    #[inline]
    fn process(&mut self, input: &[u8], output: &mut [u8], is_eof: bool) -> Result<CodecProgress, CE> {
        if self.finished {
            if !input.is_empty() {
                return Err(CE::AlreadyFinished);
            }
            return Ok(CodecProgress { consumed: 0, produced: 0, finished: true });
        }
        let n = input.len().min(output.len());
        if n > 0 {
            output[..n].copy_from_slice(&input[..n]);
        }
        let done = is_eof && n == input.len();
        if done {
            self.finished = true;
        }
        Ok(CodecProgress { consumed: n, produced: n, finished: done })
    }

    #[inline(always)]
    fn is_finished(&self) -> bool {
        self.finished
    }

    #[inline(always)]
    fn reset(&mut self) {
        self.finished = false;
    }
}

/// Wraps any [`StreamCodec`] with a [`DecompressionGuard`] enforcing cumulative output and expansion-ratio limits.
#[derive(Clone, Debug)]
pub struct BoundedDecoder<C> {
    inner: C,
    guard: DecompressionGuard,
}

impl<C> BoundedDecoder<C> {
    /// Wraps `inner` with a decompression guard enforcing `config`.
    #[inline(always)]
    pub const fn new(inner: C, config: DecompressionGuardConfig) -> Self {
        Self { inner, guard: DecompressionGuard::new(config) }
    }

    /// Returns a shared reference to the inner codec.
    #[inline(always)]
    pub const fn inner(&self) -> &C {
        &self.inner
    }

    /// Returns a mutable reference to the inner codec.
    #[inline(always)]
    pub const fn inner_mut(&mut self) -> &mut C {
        &mut self.inner
    }

    /// Returns a shared reference to the [`DecompressionGuard`].
    #[inline(always)]
    pub const fn guard(&self) -> &DecompressionGuard {
        &self.guard
    }

    /// Consumes this wrapper and returns the inner codec.
    #[inline]
    pub fn into_inner(self) -> C {
        self.inner
    }
}

impl<C: StreamCodec> StreamCodec for BoundedDecoder<C> {
    #[inline]
    fn process(&mut self, input: &[u8], output: &mut [u8], is_eof: bool) -> Result<CodecProgress, CE> {
        if let Some(err) = self.guard.latched_error() {
            return Err(err);
        }
        let cap = self.guard.max_safe_out_cap(input.len()).min(output.len());
        let p = self.inner.process(input, &mut output[..cap], is_eof)?;
        self.guard.record(p.consumed, p.produced)?;
        Ok(p)
    }

    #[inline(always)]
    fn is_finished(&self) -> bool {
        self.inner.is_finished()
    }

    #[inline]
    fn reset(&mut self) {
        self.inner.reset();
        self.guard.reset();
    }
}

static CRC32_TABLES: [[u32; 256]; 16] = {
    let mut tables = [[0u32; 256]; 16];
    let mut i = 0usize;
    while i < 256 {
        let mut c = i as u32;
        let mut k = 0;
        while k < 8 {
            c = if (c & 1) != 0 { 0xEDB8_8320 ^ (c >> 1) } else { c >> 1 };
            k += 1;
        }
        tables[0][i] = c;
        i += 1;
    }
    let mut t = 1usize;
    while t < 16 {
        let mut j = 0usize;
        while j < 256 {
            let prev = tables[t - 1][j];
            tables[t][j] = (prev >> 8) ^ tables[0][(prev & 0xFF) as usize];
            j += 1;
        }
        t += 1;
    }
    tables
};

/// Updates a running ISO 3309 / RFC 1952 IEEE CRC-32 checksum (pass `0` initially) using slice-by-16 table lookup.
#[inline]
pub fn crc32_update(crc: u32, data: &[u8]) -> u32 {
    let mut c = !crc;
    let (chunks16, rem) = data.as_chunks::<16>();
    for ch in chunks16 {
        let w0 = c ^ u32::from_le_bytes([ch[0], ch[1], ch[2], ch[3]]);
        let w1 = u32::from_le_bytes([ch[4], ch[5], ch[6], ch[7]]);
        let w2 = u32::from_le_bytes([ch[8], ch[9], ch[10], ch[11]]);
        let w3 = u32::from_le_bytes([ch[12], ch[13], ch[14], ch[15]]);
        let p0 = CRC32_TABLES[15][(w0 & 0xFF) as usize] ^ CRC32_TABLES[14][((w0 >> 8) & 0xFF) as usize] ^ CRC32_TABLES[13][((w0 >> 16) & 0xFF) as usize] ^ CRC32_TABLES[12][(w0 >> 24) as usize];
        let p1 = CRC32_TABLES[11][(w1 & 0xFF) as usize] ^ CRC32_TABLES[10][((w1 >> 8) & 0xFF) as usize] ^ CRC32_TABLES[9][((w1 >> 16) & 0xFF) as usize] ^ CRC32_TABLES[8][(w1 >> 24) as usize];
        let p2 = CRC32_TABLES[7][(w2 & 0xFF) as usize] ^ CRC32_TABLES[6][((w2 >> 8) & 0xFF) as usize] ^ CRC32_TABLES[5][((w2 >> 16) & 0xFF) as usize] ^ CRC32_TABLES[4][(w2 >> 24) as usize];
        let p3 = CRC32_TABLES[3][(w3 & 0xFF) as usize] ^ CRC32_TABLES[2][((w3 >> 8) & 0xFF) as usize] ^ CRC32_TABLES[1][((w3 >> 16) & 0xFF) as usize] ^ CRC32_TABLES[0][(w3 >> 24) as usize];
        c = (p0 ^ p1) ^ (p2 ^ p3);
    }
    let (chunks8, rem) = rem.as_chunks::<8>();
    for ch in chunks8 {
        let lo = c ^ u32::from_le_bytes([ch[0], ch[1], ch[2], ch[3]]);
        let hi = u32::from_le_bytes([ch[4], ch[5], ch[6], ch[7]]);
        c = (CRC32_TABLES[7][(lo & 0xFF) as usize] ^ CRC32_TABLES[6][((lo >> 8) & 0xFF) as usize] ^ CRC32_TABLES[5][((lo >> 16) & 0xFF) as usize] ^ CRC32_TABLES[4][(lo >> 24) as usize])
            ^ (CRC32_TABLES[3][(hi & 0xFF) as usize] ^ CRC32_TABLES[2][((hi >> 8) & 0xFF) as usize] ^ CRC32_TABLES[1][((hi >> 16) & 0xFF) as usize] ^ CRC32_TABLES[0][(hi >> 24) as usize]);
    }
    for &b in rem {
        c = CRC32_TABLES[0][((c ^ u32::from(b)) & 0xFF) as usize] ^ (c >> 8);
    }
    !c
}

/// Updates a running RFC 1950 Adler-32 checksum (pass `1` initially) using 16-byte chunked accumulation.
#[inline]
pub fn adler32_update(adler: u32, data: &[u8]) -> u32 {
    const MOD: u32 = 65521;
    let (mut s1, mut s2) = (adler & 0xFFFF, (adler >> 16) & 0xFFFF);
    for chunk in data.chunks(5552) {
        let (blocks, rem) = chunk.as_chunks::<16>();
        for b in blocks {
            s2 = s2.wrapping_add(s1.wrapping_mul(16));
            let b0 = u32::from(b[0]);
            let b1 = u32::from(b[1]);
            let b2 = u32::from(b[2]);
            let b3 = u32::from(b[3]);
            let b4 = u32::from(b[4]);
            let b5 = u32::from(b[5]);
            let b6 = u32::from(b[6]);
            let b7 = u32::from(b[7]);
            let b8 = u32::from(b[8]);
            let b9 = u32::from(b[9]);
            let b10 = u32::from(b[10]);
            let b11 = u32::from(b[11]);
            let b12 = u32::from(b[12]);
            let b13 = u32::from(b[13]);
            let b14 = u32::from(b[14]);
            let b15 = u32::from(b[15]);
            s1 = s1.wrapping_add(b0 + b1 + b2 + b3 + b4 + b5 + b6 + b7 + b8 + b9 + b10 + b11 + b12 + b13 + b14 + b15);
            s2 = s2.wrapping_add(b0 * 16 + b1 * 15 + b2 * 14 + b3 * 13 + b4 * 12 + b5 * 11 + b6 * 10 + b7 * 9 + b8 * 8 + b9 * 7 + b10 * 6 + b11 * 5 + b12 * 4 + b13 * 3 + b14 * 2 + b15);
        }
        for &b in rem {
            s1 += u32::from(b);
            s2 += s1;
        }
        s1 %= MOD;
        s2 %= MOD;
    }
    (s2 << 16) | s1
}

#[cfg(feature = "alloc")]
const LEN_BASE_INIT: [u16; 29] = [3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258];
#[cfg(feature = "alloc")]
static LEN_BASE: [u16; 29] = LEN_BASE_INIT;
#[cfg(feature = "alloc")]
static LEN_EXTRA: [u8; 29] = [0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0];
#[cfg(feature = "alloc")]
static DIST_BASE: [u16; 30] = [1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577];
#[cfg(feature = "alloc")]
static DIST_EXTRA: [u8; 30] = [0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13];

#[cfg(feature = "alloc")]
static CL_ORDER: [usize; 19] = [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15];

#[cfg(feature = "alloc")]
#[inline(always)]
const fn bit_rev_u16(mut v: u16, bits: u8) -> u16 {
    let mut r = 0u16;
    let mut i = 0u8;
    while i < bits {
        r = (r << 1) | (v & 1);
        v >>= 1;
        i += 1;
    }
    r
}

#[cfg(feature = "alloc")]
mod inflate {
    use alloc::boxed::Box;
    use alloc::vec::Vec;
    use marbhttp_header_secure::bail_if;

    use super::{adler32_update, bit_rev_u16, crc32_update, CodecError as CE, CodecProgress, StreamCodec, CL_ORDER, DIST_BASE, DIST_EXTRA, LEN_BASE, LEN_EXTRA};
    use crate::body::{Body, BodyFrame};
    use crate::SizeHint;

    const WIN_SIZE: usize = 32768;
    const WIN_MASK: usize = WIN_SIZE - 1;
    const FAST_BITS: usize = 10;
    const FAST_SIZE: usize = 1 << FAST_BITS;
    const FAST_MASK: u64 = (FAST_SIZE as u64) - 1;
    const DEFAULT_MAX_GZIP_HEADER_BYTES: u32 = 64 * 1024;
    const MAX_PENDING_IN_STALL: usize = 64 * 1024;

    static FIXED_DIST_LUT: [u8; 32] = {
        let mut t = [0u8; 32];
        let mut i = 0usize;
        while i < 32 {
            t[i] = bit_rev_u16(i as u16, 5) as u8;
            i += 1;
        }
        t
    };

    #[inline(always)]
    fn fill_fixed(buf: &mut [u8], buf_len: &mut u8, target: usize, input: &[u8], in_pos: &mut usize) -> bool {
        let len = *buf_len as usize;
        let take = (target - len).min(input.len() - *in_pos);
        buf[len..len + take].copy_from_slice(&input[*in_pos..*in_pos + take]);
        (*buf_len, *in_pos) = ((len + take) as u8, *in_pos + take);
        (*buf_len as usize) >= target
    }

    #[inline(always)]
    fn finish_step(res: Result<bool, CE>, is_eof: bool, in_pos: usize, in_len: usize, out_pos: usize, out_len: usize, latch: impl FnOnce(CE)) -> Result<CodecProgress, CE> {
        match res {
            Ok(finished) => {
                if !finished && is_eof && in_pos == in_len && out_pos == 0 && out_len > 0 {
                    latch(CE::UnexpectedEof);
                    return Err(CE::UnexpectedEof);
                }
                Ok(CodecProgress { consumed: in_pos, produced: out_pos, finished })
            }
            Err(e) => {
                latch(e);
                Err(e)
            }
        }
    }

    static FIXED_LIT_FAST: [u16; FAST_SIZE] = {
        let mut fast = [0u16; FAST_SIZE];
        let mut sym = 0usize;
        while sym < 288 {
            let (raw, len) = if sym <= 143 {
                ((0x30 + sym) as u16, 8usize)
            } else if sym <= 255 {
                ((0x190 + (sym - 144)) as u16, 9usize)
            } else if sym <= 279 {
                ((sym - 256) as u16, 7usize)
            } else {
                ((0xC0 + (sym - 280)) as u16, 8usize)
            };
            let entry = ((len as u16) << 10) | (sym as u16);
            let step = 1usize << len;
            let mut p = bit_rev_u16(raw, len as u8) as usize;
            while p < FAST_SIZE {
                fast[p] = entry;
                p += step;
            }
            sym += 1;
        }
        fast
    };

    #[inline(always)]
    fn decode_fixed_lit(bits: u64, nbits: u8) -> Option<(u16, u8)> {
        let entry = FIXED_LIT_FAST[(bits & FAST_MASK) as usize];
        let len = (entry >> 10) as u8;
        (nbits >= len).then_some((entry & 0x3FF, len))
    }

    #[inline(always)]
    fn decode_fixed_dist(bits: u64, nbits: u8) -> Option<(u16, u8)> {
        (nbits >= 5).then_some((u16::from(FIXED_DIST_LUT[(bits & 31) as usize]), 5))
    }

    #[derive(Clone, Debug)]
    struct HuffTable {
        fast: [u16; FAST_SIZE],
        counts: [u16; 16],
        first_code: [u16; 16],
        first_sym: [u16; 16],
        syms: Vec<u16>,
        max_bits: u8,
    }

    impl HuffTable {
        fn empty() -> Self {
            Self { fast: [0; FAST_SIZE], counts: [0; 16], first_code: [0; 16], first_sym: [0; 16], syms: Vec::new(), max_bits: 0 }
        }

        #[inline(always)]
        fn decode(&self, bits: u64, nbits: u8) -> Result<Option<(u16, u8)>, CE> {
            bail_if!(self.max_bits == 0, CE::InvalidData);
            let entry = self.fast[(bits & FAST_MASK) as usize];
            if entry != 0 {
                let len = (entry >> 10) as u8;
                return Ok((nbits >= len).then_some((entry & 0x3FF, len)));
            }
            self.decode_slow(bits, nbits)
        }

        #[cold]
        #[inline(never)]
        fn decode_slow(&self, bits: u64, nbits: u8) -> Result<Option<(u16, u8)>, CE> {
            let mut code = 0u16;
            for len in 1..=self.max_bits {
                if nbits < len {
                    return Ok(None);
                }
                code = (code << 1) | (((bits >> (len - 1)) & 1) as u16);
                let l = len as usize;
                let (cnt, fc) = (self.counts[l], self.first_code[l]);
                if code >= fc && (code - fc) < cnt {
                    return Ok(Some((self.syms[self.first_sym[l] as usize + (code - fc) as usize], len)));
                }
            }
            Err(CE::InvalidData)
        }

        fn build(&mut self, lengths: &[u8], allow_single: bool) -> Result<(), CE> {
            self.fast.fill(0);
            self.counts.fill(0);
            let mut max_bits = 0u8;
            for &l in lengths {
                bail_if!(l > 15, CE::InvalidData);
                if l > 0 {
                    self.counts[l as usize] += 1;
                    max_bits = max_bits.max(l);
                }
            }
            self.max_bits = max_bits;
            if max_bits == 0 {
                bail_if!(!allow_single, CE::InvalidData);
                self.syms.clear();
                return Ok(());
            }
            let mut left = 1i32;
            for &cnt in &self.counts[1..=15] {
                left = (left << 1) - i32::from(cnt);
                bail_if!(left < 0, CE::InvalidData);
            }
            bail_if!(left > 0 && !(allow_single && max_bits == 1 && self.counts[1] == 1), CE::InvalidData);
            let (mut next_code, mut code, mut sym_off) = ([0u16; 16], 0u16, 0u16);
            for b in 1..=15 {
                (self.first_code[b], self.first_sym[b], next_code[b]) = (code, sym_off, code);
                code = code.wrapping_add(self.counts[b]) << 1;
                sym_off += self.counts[b];
            }
            self.syms.clear();
            self.syms.resize(sym_off as usize, 0);
            let mut cur_off = self.first_sym;
            for (sym, &len) in lengths.iter().enumerate() {
                if len == 0 {
                    continue;
                }
                let l = len as usize;
                self.syms[cur_off[l] as usize] = sym as u16;
                cur_off[l] += 1;
                let c = next_code[l];
                next_code[l] += 1;
                if l <= FAST_BITS {
                    let (entry, step, mut p) = (((l as u16) << 10) | (sym as u16), 1usize << l, bit_rev_u16(c, l as u8) as usize);
                    while p < FAST_SIZE {
                        self.fast[p] = entry;
                        p += step;
                    }
                }
            }
            Ok(())
        }
    }

    #[derive(Clone, Debug)]
    struct DynTables {
        lit: HuffTable,
        dist: HuffTable,
        cl_lens: [u8; 19],
        code_lens: [u8; 320],
    }

    impl DynTables {
        fn new() -> Self {
            Self { lit: HuffTable::empty(), dist: HuffTable::empty(), cl_lens: [0; 19], code_lens: [0; 320] }
        }
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum InfState {
        BlockHeader,
        StoredLen,
        StoredData,
        DynHeader,
        DynCodeLens,
        DynLengths,
        HuffLitLen,
        HuffLenExtra(u16, u8),
        HuffDist(u16),
        HuffDistExtra(u16, u16, u8),
        Copy(u16, u16),
        Done,
        Errored(CE),
    }

    /// Pure-Rust, zero-dependency streaming RFC 1951 DEFLATE decoder implementing [`StreamCodec`].
    #[derive(Clone, Debug)]
    pub struct DeflateDecoder {
        state: InfState,
        bfinal: bool,
        use_fixed: bool,
        nbits: u8,
        stored_rem: u16,
        hlit: u16,
        hdist: u16,
        hclen: u8,
        cl_idx: u16,
        bits: u64,
        win_pos: usize,
        win_filled: usize,
        window: Vec<u8>,
        dyn_tables: Option<Box<DynTables>>,
    }

    const _: () = assert!(core::mem::size_of::<DeflateDecoder>() <= 96);

    impl Default for DeflateDecoder {
        #[inline]
        fn default() -> Self {
            Self::new()
        }
    }

    impl DeflateDecoder {
        /// Creates a new streaming RFC 1951 DEFLATE decoder (lazily allocates its 32 KiB sliding window and dynamic tables on first use).
        #[inline]
        pub fn new() -> Self {
            Self {
                state: InfState::BlockHeader,
                bfinal: false,
                use_fixed: false,
                nbits: 0,
                stored_rem: 0,
                hlit: 0,
                hdist: 0,
                hclen: 0,
                cl_idx: 0,
                bits: 0,
                win_pos: 0,
                win_filled: 0,
                window: Vec::new(),
                dyn_tables: None,
            }
        }

        #[inline(always)]
        fn ensure_window(&mut self) {
            if self.window.len() != WIN_SIZE {
                self.window.resize(WIN_SIZE, 0);
            }
        }

        #[inline(always)]
        fn ensure_dyn_tables(&mut self) -> &mut DynTables {
            self.dyn_tables.get_or_insert_with(|| Box::new(DynTables::new()))
        }

        #[inline(always)]
        fn decode_lit(&self) -> Result<Option<(u16, u8)>, CE> {
            if self.use_fixed {
                Ok(decode_fixed_lit(self.bits, self.nbits))
            } else if let Some(dt) = self.dyn_tables.as_deref() {
                dt.lit.decode(self.bits, self.nbits)
            } else {
                Ok(decode_fixed_lit(self.bits, self.nbits))
            }
        }

        #[inline(always)]
        fn decode_dist(&self) -> Result<Option<(u16, u8)>, CE> {
            if self.use_fixed {
                Ok(decode_fixed_dist(self.bits, self.nbits))
            } else if let Some(dt) = self.dyn_tables.as_deref() {
                dt.dist.decode(self.bits, self.nbits)
            } else {
                Ok(decode_fixed_dist(self.bits, self.nbits))
            }
        }

        #[inline(always)]
        fn refill(&mut self, input: &[u8], in_pos: &mut usize) {
            if self.nbits < 56 {
                if let Some(chunk) = input[*in_pos..].first_chunk::<8>() {
                    let word = u64::from_le_bytes(*chunk);
                    let avail_bytes = (63 - self.nbits) >> 3;
                    let new_nbits = self.nbits + (avail_bytes << 3);
                    self.bits |= word << self.nbits;
                    self.bits &= (1u64 << new_nbits) - 1;
                    self.nbits = new_nbits;
                    *in_pos += avail_bytes as usize;
                    return;
                }
                while self.nbits <= 56 && *in_pos < input.len() {
                    self.bits |= u64::from(input[*in_pos]) << self.nbits;
                    self.nbits += 8;
                    *in_pos += 1;
                }
            }
        }

        #[inline(always)]
        fn take_bits(&mut self, n: u8) -> Option<u32> {
            if self.nbits < n {
                return None;
            }
            let v = (self.bits & ((1u64 << n) - 1)) as u32;
            self.bits >>= n;
            self.nbits -= n;
            Some(v)
        }

        #[inline]
        fn push_slice_to_window(&mut self, data: &[u8]) {
            let len = data.len();
            if len == 0 {
                return;
            }
            if len >= WIN_SIZE {
                self.window[..WIN_SIZE].copy_from_slice(&data[len - WIN_SIZE..]);
                self.win_pos = 0;
                self.win_filled = WIN_SIZE;
                return;
            }
            let first = (WIN_SIZE - self.win_pos).min(len);
            self.window[self.win_pos..self.win_pos + first].copy_from_slice(&data[..first]);
            if first < len {
                self.window[..len - first].copy_from_slice(&data[first..]);
            }
            self.win_pos = (self.win_pos + len) & WIN_MASK;
            self.win_filled = (self.win_filled + len).min(WIN_SIZE);
        }

        #[inline]
        fn copy_from_window(&self, dist: usize, dst: &mut [u8]) {
            let src = self.win_pos.wrapping_sub(dist) & WIN_MASK;
            let first = (WIN_SIZE - src).min(dst.len());
            dst[..first].copy_from_slice(&self.window[src..src + first]);
            if first < dst.len() {
                let second = dst.len() - first;
                dst[first..].copy_from_slice(&self.window[..second]);
            }
        }

        #[inline]
        fn copy_match(&self, take: usize, dist: usize, output: &mut [u8], out_pos: &mut usize) {
            let start = *out_pos;
            if dist <= start {
                let src = start - dist;
                if dist == 1 {
                    let b = output[src];
                    output[start..start + take].fill(b);
                } else if dist >= take {
                    output.copy_within(src..src + take, start);
                } else {
                    output.copy_within(src..start, start);
                    let mut copied = dist;
                    while copied < take {
                        let step = copied.min(take - copied);
                        output.copy_within(start..start + step, start + copied);
                        copied += step;
                    }
                }
            } else {
                let from_win = dist - start;
                let win_take = take.min(from_win);
                self.copy_from_window(from_win, &mut output[start..start + win_take]);
                let mut copied = win_take;
                while copied < take {
                    let src_off = copied - from_win;
                    let step = dist.min(take - copied);
                    output.copy_within(src_off..src_off + step, start + copied);
                    copied += step;
                }
            }
            *out_pos = start + take;
        }

        #[inline]
        fn rewind_unused_bytes(&mut self, in_pos: &mut usize) {
            let back = ((self.nbits / 8) as usize).min(*in_pos);
            if back > 0 {
                *in_pos -= back;
                self.nbits -= (back as u8) * 8;
                self.bits &= (1u64 << self.nbits) - 1;
            }
        }

        #[inline(always)]
        const fn has_unused_bytes(&self) -> bool {
            self.nbits >= 8
        }

        #[inline]
        fn drain_unused_bytes(&mut self, dst: &mut [u8]) -> usize {
            let pad = self.nbits & 7;
            self.bits >>= pad;
            self.nbits -= pad;
            let mut n = 0;
            while self.nbits >= 8 && n < dst.len() {
                dst[n] = (self.bits & 0xFF) as u8;
                self.bits >>= 8;
                self.nbits -= 8;
                n += 1;
            }
            n
        }

        #[inline(never)]
        fn inflate_huff_loop<const FIXED: bool>(&mut self, input: &[u8], in_pos: &mut usize, output: &mut [u8], out_pos: &mut usize) -> Result<bool, CE> {
            let mut bits = self.bits;
            let mut nbits = self.nbits;
            let mut ip = *in_pos;
            let mut op = *out_pos;
            let in_len = input.len();
            let out_len = output.len();
            let win_filled = self.win_filled;

            let fast_res: Result<bool, CE> = (|| {
                if in_len.saturating_sub(ip) >= 8 && out_len.saturating_sub(op) >= 258 {
                    let in_fast_end = in_len - 8;
                    let out_fast_end = out_len - 258;
                    let dt = if FIXED { None } else { self.dyn_tables.as_deref() };
                    let lit_fast = if FIXED { &FIXED_LIT_FAST } else { &dt.ok_or(CE::InvalidData)?.lit.fast };
                    let dist_fast = dt.map(|t| &t.dist.fast);

                    while ip <= in_fast_end && op <= out_fast_end {
                        if nbits < 32 {
                            let Some(ch) = input[ip..].first_chunk::<8>() else {
                                break;
                            };
                            let adv = ((63 - nbits) >> 3) as usize;
                            let new_nbits = nbits | 56;
                            bits |= u64::from_le_bytes(*ch) << nbits;
                            bits &= (1u64 << new_nbits) - 1;
                            nbits = new_nbits;
                            ip += adv;
                        }
                        let entry = lit_fast[(bits & FAST_MASK) as usize];
                        let (sym, bu) = if entry != 0 {
                            (entry & 0x3FF, (entry >> 10) as u8)
                        } else if !FIXED {
                            let Some(v) = dt.ok_or(CE::InvalidData)?.lit.decode_slow(bits, nbits)? else {
                                break;
                            };
                            v
                        } else {
                            return Err(CE::InvalidData);
                        };
                        bits >>= bu;
                        nbits -= bu;
                        if sym < 256 {
                            output[op] = sym as u8;
                            op += 1;
                            if op <= out_fast_end && nbits >= 10 {
                                let e2 = lit_fast[(bits & FAST_MASK) as usize];
                                if e2 != 0 && (e2 & 0x3FF) < 256 {
                                    let l2 = (e2 >> 10) as u8;
                                    bits >>= l2;
                                    nbits -= l2;
                                    output[op] = (e2 & 0xFF) as u8;
                                    op += 1;
                                }
                            }
                        } else if sym == 256 {
                            self.state = if self.bfinal { InfState::Done } else { InfState::BlockHeader };
                            return Ok(true);
                        } else if sym <= 285 {
                            if nbits < 36
                                && ip <= in_fast_end
                                && let Some(ch) = input[ip..].first_chunk::<8>()
                            {
                                let adv = ((63 - nbits) >> 3) as usize;
                                let new_nbits = nbits | 56;
                                bits |= u64::from_le_bytes(*ch) << nbits;
                                bits &= (1u64 << new_nbits) - 1;
                                nbits = new_nbits;
                                ip += adv;
                            }
                            let idx = (sym - 257) as usize;
                            let (mut mlen, le) = (usize::from(LEN_BASE[idx]), LEN_EXTRA[idx]);
                            if le > 0 {
                                mlen += (bits & ((1u64 << le) - 1)) as usize;
                                bits >>= le;
                                nbits -= le;
                            }
                            let (dsym, dbu) = if FIXED {
                                (u16::from(FIXED_DIST_LUT[(bits & 31) as usize]), 5u8)
                            } else {
                                let df = dist_fast.ok_or(CE::InvalidData)?;
                                let de_entry = df[(bits & FAST_MASK) as usize];
                                if de_entry != 0 {
                                    (de_entry & 0x3FF, (de_entry >> 10) as u8)
                                } else {
                                    let Some(v) = dt.ok_or(CE::InvalidData)?.dist.decode_slow(bits, nbits)? else {
                                        self.state = InfState::HuffDist(mlen as u16);
                                        return Ok(false);
                                    };
                                    v
                                }
                            };
                            bail_if!(dsym >= 30, CE::InvalidData);
                            bits >>= dbu;
                            nbits -= dbu;
                            let (db, de) = (usize::from(DIST_BASE[dsym as usize]), DIST_EXTRA[dsym as usize]);
                            let dist = if de == 0 {
                                db
                            } else {
                                let v = (bits & ((1u64 << de) - 1)) as usize;
                                bits >>= de;
                                nbits -= de;
                                db + v
                            };
                            bail_if!(dist > win_filled.saturating_add(op), CE::InvalidData);
                            if dist <= op {
                                let src = op - dist;
                                if dist >= mlen {
                                    output.copy_within(src..src + mlen, op);
                                } else if dist == 1 {
                                    let b = output[src];
                                    output[op..op + mlen].fill(b);
                                } else {
                                    output.copy_within(src..op, op);
                                    let mut copied = dist;
                                    while copied < mlen {
                                        let step = copied.min(mlen - copied);
                                        output.copy_within(op..op + step, op + copied);
                                        copied += step;
                                    }
                                }
                                op += mlen;
                            } else {
                                self.copy_match(mlen, dist, output, &mut op);
                            }
                        } else {
                            return Err(CE::InvalidData);
                        }
                    }
                }
                Ok(false)
            })();

            (self.bits, self.nbits, *in_pos, *out_pos) = (bits, nbits, ip, op);
            if fast_res? {
                return Ok(true);
            }
            if !matches!(self.state, InfState::HuffLitLen) {
                return Ok(false);
            }
            self.inflate_huff_tail(input, in_pos, output, out_pos)
        }

        #[cold]
        #[inline(never)]
        fn inflate_huff_tail(&mut self, input: &[u8], in_pos: &mut usize, output: &mut [u8], out_pos: &mut usize) -> Result<bool, CE> {
            loop {
                self.refill(input, in_pos);
                let Some((sym, bu)) = self.decode_lit()? else {
                    return Ok(false);
                };
                if sym < 256 {
                    if *out_pos >= output.len() {
                        return Ok(false);
                    }
                    self.bits >>= bu;
                    self.nbits -= bu;
                    output[*out_pos] = sym as u8;
                    *out_pos += 1;
                } else if sym == 256 {
                    self.bits >>= bu;
                    self.nbits -= bu;
                    self.state = if self.bfinal { InfState::Done } else { InfState::BlockHeader };
                    return Ok(true);
                } else if sym <= 285 {
                    self.bits >>= bu;
                    self.nbits -= bu;
                    let idx = (sym - 257) as usize;
                    let (mut mlen, le) = (LEN_BASE[idx], LEN_EXTRA[idx]);
                    if le > 0 {
                        let Some(v) = self.take_bits(le) else {
                            self.state = InfState::HuffLenExtra(mlen, le);
                            return Ok(false);
                        };
                        mlen += v as u16;
                    }
                    self.refill(input, in_pos);
                    let Some((dsym, dbu)) = self.decode_dist()? else {
                        self.state = InfState::HuffDist(mlen);
                        return Ok(false);
                    };
                    bail_if!(dsym >= 30, CE::InvalidData);
                    self.bits >>= dbu;
                    self.nbits -= dbu;
                    let (db, de) = (DIST_BASE[dsym as usize], DIST_EXTRA[dsym as usize]);
                    let dist = if de == 0 {
                        db
                    } else {
                        let Some(v) = self.take_bits(de) else {
                            self.state = InfState::HuffDistExtra(mlen, db, de);
                            return Ok(false);
                        };
                        db + v as u16
                    };
                    bail_if!(usize::from(dist) > self.win_filled.saturating_add(*out_pos), CE::InvalidData);
                    let take = usize::from(mlen).min(output.len() - *out_pos);
                    if take > 0 {
                        self.copy_match(take, usize::from(dist), output, out_pos);
                    }
                    if take < usize::from(mlen) {
                        self.state = InfState::Copy(mlen - take as u16, dist);
                        return Ok(false);
                    }
                } else {
                    return Err(CE::InvalidData);
                }
            }
        }

        #[cold]
        #[inline(never)]
        fn process_stored(&mut self, input: &[u8], in_pos: &mut usize, output: &mut [u8], out_pos: &mut usize) -> Result<bool, CE> {
            if matches!(self.state, InfState::StoredLen) {
                self.refill(input, in_pos);
                let Some(v) = self.take_bits(32) else {
                    return Ok(false);
                };
                let (len, nlen) = ((v & 0xFFFF) as u16, (v >> 16) as u16);
                bail_if!(len != !nlen, CE::InvalidData);
                self.stored_rem = len;
                self.state = if len == 0 {
                    if self.bfinal {
                        InfState::Done
                    } else {
                        InfState::BlockHeader
                    }
                } else {
                    InfState::StoredData
                };
                if !matches!(self.state, InfState::StoredData) {
                    return Ok(true);
                }
            }
            while self.stored_rem > 0 && *out_pos < output.len() {
                if self.nbits >= 8 {
                    let b = (self.bits & 0xFF) as u8;
                    self.bits >>= 8;
                    self.nbits -= 8;
                    output[*out_pos] = b;
                    *out_pos += 1;
                    self.stored_rem -= 1;
                } else if *in_pos < input.len() {
                    let av = (input.len() - *in_pos).min(output.len() - *out_pos).min(usize::from(self.stored_rem));
                    output[*out_pos..*out_pos + av].copy_from_slice(&input[*in_pos..*in_pos + av]);
                    *in_pos += av;
                    *out_pos += av;
                    self.stored_rem -= av as u16;
                } else {
                    return Ok(false);
                }
            }
            if self.stored_rem == 0 {
                self.state = if self.bfinal { InfState::Done } else { InfState::BlockHeader };
                Ok(true)
            } else {
                Ok(false)
            }
        }

        #[cold]
        #[inline(never)]
        fn process_dyn_tables(&mut self, input: &[u8], in_pos: &mut usize) -> Result<bool, CE> {
            if matches!(self.state, InfState::DynHeader) {
                self.refill(input, in_pos);
                let Some(v) = self.take_bits(14) else {
                    return Ok(false);
                };
                let hlit = (v & 0x1F) as u16 + 257;
                let hdist = ((v >> 5) & 0x1F) as u16 + 1;
                let hclen = ((v >> 10) & 0x0F) as u8 + 4;
                bail_if!(hlit > 286 || hdist > 30, CE::InvalidData);
                (self.hlit, self.hdist, self.hclen, self.cl_idx) = (hlit, hdist, hclen, 0);
                self.ensure_dyn_tables().cl_lens = [0; 19];
                self.state = InfState::DynCodeLens;
            }
            if matches!(self.state, InfState::DynCodeLens) {
                while usize::from(self.cl_idx) < usize::from(self.hclen) {
                    self.refill(input, in_pos);
                    let Some(v) = self.take_bits(3) else {
                        return Ok(false);
                    };
                    let idx = CL_ORDER[usize::from(self.cl_idx)];
                    self.ensure_dyn_tables().cl_lens[idx] = v as u8;
                    self.cl_idx += 1;
                }
                let dt = self.ensure_dyn_tables();
                dt.lit.build(&dt.cl_lens, false)?;
                (self.cl_idx, self.state) = (0, InfState::DynLengths);
            }
            let total = usize::from(self.hlit) + usize::from(self.hdist);
            while usize::from(self.cl_idx) < total {
                self.refill(input, in_pos);
                let Some((sym, bu)) = self.dyn_tables.as_deref().ok_or(CE::InvalidData)?.lit.decode(self.bits, self.nbits)? else {
                    return Ok(false);
                };
                let cur = usize::from(self.cl_idx);
                if sym <= 15 {
                    self.bits >>= bu;
                    self.nbits -= bu;
                    self.ensure_dyn_tables().code_lens[cur] = sym as u8;
                    self.cl_idx += 1;
                } else {
                    let (eb, base, val) = match sym {
                        16 => {
                            bail_if!(cur == 0, CE::InvalidData);
                            let prev = self.dyn_tables.as_deref().ok_or(CE::InvalidData)?.code_lens[cur - 1];
                            (2u8, 3usize, prev)
                        }
                        17 => (3, 3, 0),
                        18 => (7, 11, 0),
                        _ => return Err(CE::InvalidData),
                    };
                    if self.nbits < bu + eb {
                        return Ok(false);
                    }
                    self.bits >>= bu;
                    self.nbits -= bu;
                    let rep = base + (self.bits & ((1u64 << eb) - 1)) as usize;
                    self.bits >>= eb;
                    self.nbits -= eb;
                    bail_if!(cur + rep > total, CE::InvalidData);
                    self.ensure_dyn_tables().code_lens[cur..cur + rep].fill(val);
                    self.cl_idx = (cur + rep) as u16;
                }
            }
            let hlit = usize::from(self.hlit);
            let dt = self.ensure_dyn_tables();
            bail_if!(dt.code_lens[256] == 0, CE::InvalidData);
            dt.lit.build(&dt.code_lens[..hlit], false)?;
            dt.dist.build(&dt.code_lens[hlit..total], true)?;
            self.state = InfState::HuffLitLen;
            Ok(true)
        }

        #[cold]
        #[inline(never)]
        fn process_partial_huff(&mut self, input: &[u8], in_pos: &mut usize, output: &mut [u8], out_pos: &mut usize) -> Result<bool, CE> {
            match self.state {
                InfState::HuffLenExtra(base, extra) => {
                    self.refill(input, in_pos);
                    let Some(v) = self.take_bits(extra) else {
                        return Ok(false);
                    };
                    self.state = InfState::HuffDist(base + v as u16);
                }
                InfState::HuffDist(len) => {
                    self.refill(input, in_pos);
                    let Some((sym, bu)) = self.decode_dist()? else {
                        return Ok(false);
                    };
                    bail_if!(sym >= 30, CE::InvalidData);
                    self.bits >>= bu;
                    self.nbits -= bu;
                    let (db, de) = (DIST_BASE[sym as usize], DIST_EXTRA[sym as usize]);
                    self.state = if de == 0 {
                        bail_if!(usize::from(db) > self.win_filled.saturating_add(*out_pos), CE::InvalidData);
                        InfState::Copy(len, db)
                    } else {
                        InfState::HuffDistExtra(len, db, de)
                    };
                }
                InfState::HuffDistExtra(len, db, de) => {
                    self.refill(input, in_pos);
                    let Some(v) = self.take_bits(de) else {
                        return Ok(false);
                    };
                    let dist = db + v as u16;
                    bail_if!(usize::from(dist) > self.win_filled.saturating_add(*out_pos), CE::InvalidData);
                    self.state = InfState::Copy(len, dist);
                }
                InfState::Copy(mut rem, dist) => {
                    let take = usize::from(rem).min(output.len() - *out_pos);
                    if take > 0 {
                        self.copy_match(take, usize::from(dist), output, out_pos);
                        rem -= take as u16;
                    }
                    if rem == 0 {
                        self.state = InfState::HuffLitLen;
                    } else {
                        self.state = InfState::Copy(rem, dist);
                        return Ok(false);
                    }
                }
                _ => {}
            }
            Ok(true)
        }
    }

    impl StreamCodec for DeflateDecoder {
        fn process(&mut self, input: &[u8], output: &mut [u8], is_eof: bool) -> Result<CodecProgress, CE> {
            if let InfState::Errored(e) = self.state {
                return Err(e);
            } else if matches!(self.state, InfState::Done) {
                if !input.is_empty() {
                    return Err(CE::AlreadyFinished);
                }
                return Ok(CodecProgress { consumed: 0, produced: 0, finished: true });
            }
            let (mut in_pos, mut out_pos) = (0usize, 0usize);
            let res: Result<bool, CE> = (|| loop {
                match self.state {
                    InfState::BlockHeader => {
                        self.refill(input, &mut in_pos);
                        let Some(hdr) = self.take_bits(3) else {
                            return Ok(false);
                        };
                        self.bfinal = (hdr & 1) != 0;
                        match hdr >> 1 {
                            0 => {
                                let d = self.nbits & 7;
                                self.bits >>= d;
                                self.nbits -= d;
                                self.state = InfState::StoredLen;
                            }
                            1 => {
                                self.use_fixed = true;
                                self.state = InfState::HuffLitLen;
                            }
                            2 => {
                                self.use_fixed = false;
                                self.state = InfState::DynHeader;
                            }
                            _ => return Err(CE::InvalidData),
                        }
                    }
                    InfState::HuffLitLen => {
                        let done_block =
                            if self.use_fixed { self.inflate_huff_loop::<true>(input, &mut in_pos, output, &mut out_pos)? } else { self.inflate_huff_loop::<false>(input, &mut in_pos, output, &mut out_pos)? };
                        if !done_block {
                            return Ok(false);
                        }
                    }
                    InfState::StoredLen | InfState::StoredData => {
                        if !self.process_stored(input, &mut in_pos, output, &mut out_pos)? {
                            return Ok(false);
                        }
                    }
                    InfState::DynHeader | InfState::DynCodeLens | InfState::DynLengths => {
                        if !self.process_dyn_tables(input, &mut in_pos)? {
                            return Ok(false);
                        }
                    }
                    InfState::HuffLenExtra(..) | InfState::HuffDist(..) | InfState::HuffDistExtra(..) | InfState::Copy(..) => {
                        if !self.process_partial_huff(input, &mut in_pos, output, &mut out_pos)? {
                            return Ok(false);
                        }
                    }
                    InfState::Done => {
                        self.rewind_unused_bytes(&mut in_pos);
                        return Ok(true);
                    }
                    InfState::Errored(e) => return Err(e),
                }
            })();
            if out_pos > 0 && !matches!(res, Ok(true)) {
                self.ensure_window();
                self.push_slice_to_window(&output[..out_pos]);
            }
            finish_step(res, is_eof, in_pos, input.len(), out_pos, output.len(), |e| self.state = InfState::Errored(e))
        }

        #[inline(always)]
        fn is_finished(&self) -> bool {
            matches!(self.state, InfState::Done)
        }

        fn reset(&mut self) {
            (self.state, self.bfinal, self.use_fixed, self.bits, self.nbits, self.stored_rem, self.win_pos, self.win_filled) = (InfState::BlockHeader, false, false, 0, 0, 0, 0, 0);
        }
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum ZlibState {
        Header,
        Body,
        Trailer,
        Done,
        Errored(CE),
    }

    /// Pure-Rust, zero-dependency streaming RFC 1950 zlib decoder implementing [`StreamCodec`].
    #[derive(Clone, Debug)]
    pub struct ZlibDecoder {
        state: ZlibState,
        deflate: DeflateDecoder,
        buf: [u8; 4],
        buf_len: u8,
        adler: u32,
    }

    impl Default for ZlibDecoder {
        #[inline]
        fn default() -> Self {
            Self::new()
        }
    }

    impl ZlibDecoder {
        /// Creates a new streaming RFC 1950 zlib decoder.
        #[inline]
        pub fn new() -> Self {
            Self { state: ZlibState::Header, deflate: DeflateDecoder::new(), buf: [0; 4], buf_len: 0, adler: 1 }
        }
    }

    impl StreamCodec for ZlibDecoder {
        fn process(&mut self, input: &[u8], output: &mut [u8], is_eof: bool) -> Result<CodecProgress, CE> {
            if let ZlibState::Errored(e) = self.state {
                return Err(e);
            } else if matches!(self.state, ZlibState::Done) {
                if !input.is_empty() {
                    return Err(CE::AlreadyFinished);
                }
                return Ok(CodecProgress { consumed: 0, produced: 0, finished: true });
            }
            let (mut in_pos, mut out_pos) = (0usize, 0usize);
            let res: Result<bool, CE> = (|| loop {
                match self.state {
                    ZlibState::Header => {
                        if !fill_fixed(&mut self.buf, &mut self.buf_len, 2, input, &mut in_pos) {
                            return Ok(false);
                        }
                        let (cmf, flg) = (self.buf[0], self.buf[1]);
                        bail_if!((cmf & 0x0F) != 8 || (cmf >> 4) > 7 || (flg & 0x20) != 0, CE::UnsupportedMethod);
                        bail_if!((u16::from(cmf) * 256 + u16::from(flg)) % 31 != 0, CE::InvalidData);
                        (self.buf_len, self.state) = (0, ZlibState::Body);
                    }
                    ZlibState::Body => {
                        let p = self.deflate.process(&input[in_pos..], &mut output[out_pos..], is_eof)?;
                        if p.produced > 0 {
                            self.adler = adler32_update(self.adler, &output[out_pos..out_pos + p.produced]);
                            out_pos += p.produced;
                        }
                        in_pos += p.consumed;
                        if p.finished {
                            self.buf_len = self.deflate.drain_unused_bytes(&mut self.buf) as u8;
                            self.state = ZlibState::Trailer;
                        } else {
                            return Ok(false);
                        }
                    }
                    ZlibState::Trailer => {
                        if !fill_fixed(&mut self.buf, &mut self.buf_len, 4, input, &mut in_pos) {
                            return Ok(false);
                        }
                        bail_if!(u32::from_be_bytes(self.buf) != self.adler, CE::ChecksumMismatch);
                        bail_if!(self.deflate.has_unused_bytes(), CE::InvalidData);
                        self.state = ZlibState::Done;
                        return Ok(true);
                    }
                    ZlibState::Done => return Ok(true),
                    ZlibState::Errored(e) => return Err(e),
                }
            })();
            finish_step(res, is_eof, in_pos, input.len(), out_pos, output.len(), |e| self.state = ZlibState::Errored(e))
        }

        #[inline(always)]
        fn is_finished(&self) -> bool {
            matches!(self.state, ZlibState::Done)
        }

        fn reset(&mut self) {
            self.state = ZlibState::Header;
            self.deflate.reset();
            (self.buf_len, self.adler) = (0, 1);
        }
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum GzipState {
        Header,
        ExtraLen,
        ExtraData,
        Fname,
        Fcomment,
        Fhcrc,
        Body,
        Trailer,
        MemberEnd,
        Done,
        Errored(CE),
    }

    /// Pure-Rust, zero-dependency streaming RFC 1952 gzip decoder supporting multi-member streams and bounded header DoS protection.
    #[derive(Clone, Debug)]
    pub struct GzipDecoder {
        state: GzipState,
        deflate: DeflateDecoder,
        buf: [u8; 10],
        buf_len: u8,
        flg: u8,
        skip_rem: u16,
        header_bytes: u32,
        max_header_bytes: u32,
        hdr_crc: u32,
        crc: u32,
        isize_mod: u32,
    }

    impl Default for GzipDecoder {
        #[inline]
        fn default() -> Self {
            Self::new()
        }
    }

    impl GzipDecoder {
        /// Creates a new streaming RFC 1952 gzip decoder with a default 64 KiB header byte cap.
        #[inline]
        pub fn new() -> Self {
            Self {
                state: GzipState::Header,
                deflate: DeflateDecoder::new(),
                buf: [0; 10],
                buf_len: 0,
                flg: 0,
                skip_rem: 0,
                header_bytes: 0,
                max_header_bytes: DEFAULT_MAX_GZIP_HEADER_BYTES,
                hdr_crc: 0,
                crc: 0,
                isize_mod: 0,
            }
        }

        /// Configures the maximum cumulative gzip header bytes allowed across the stream (default: 64 KiB).
        #[inline(always)]
        pub const fn with_max_header_bytes(mut self, max_header_bytes: usize) -> Self {
            self.max_header_bytes = if max_header_bytes > u32::MAX as usize { u32::MAX } else { max_header_bytes as u32 };
            self
        }

        #[inline(always)]
        fn charge_header(&mut self, bytes: usize) -> Result<(), CE> {
            let add = u32::try_from(bytes).unwrap_or(u32::MAX);
            let next = self.header_bytes.saturating_add(add);
            bail_if!(next > self.max_header_bytes, CE::InvalidData);
            self.header_bytes = next;
            Ok(())
        }

        #[inline]
        fn next_hdr_state(&self, after: GzipState) -> GzipState {
            let (f, rank) = (
                self.flg,
                match after {
                    GzipState::Header => 0,
                    GzipState::ExtraData => 1,
                    GzipState::Fname => 2,
                    GzipState::Fcomment => 3,
                    _ => 4,
                },
            );
            if rank < 1 && (f & 0x04) != 0 {
                GzipState::ExtraLen
            } else if rank < 2 && (f & 0x08) != 0 {
                GzipState::Fname
            } else if rank < 3 && (f & 0x10) != 0 {
                GzipState::Fcomment
            } else if rank < 4 && (f & 0x02) != 0 {
                GzipState::Fhcrc
            } else {
                GzipState::Body
            }
        }
        #[cold]
        #[inline(never)]
        fn process_optional_header(&mut self, input: &[u8], in_pos: &mut usize) -> Result<bool, CE> {
            match self.state {
                GzipState::ExtraLen => {
                    let before = *in_pos;
                    let ready = fill_fixed(&mut self.buf, &mut self.buf_len, 2, input, in_pos);
                    self.charge_header(*in_pos - before)?;
                    if (self.flg & 0x02) != 0 && *in_pos > before {
                        self.hdr_crc = crc32_update(self.hdr_crc, &input[before..*in_pos]);
                    }
                    if !ready {
                        return Ok(false);
                    }
                    (self.skip_rem, self.buf_len, self.state) = (u16::from_le_bytes([self.buf[0], self.buf[1]]), 0, GzipState::ExtraData);
                }
                GzipState::ExtraData => {
                    let take = usize::from(self.skip_rem).min(input.len() - *in_pos);
                    self.charge_header(take)?;
                    if (self.flg & 0x02) != 0 && take > 0 {
                        self.hdr_crc = crc32_update(self.hdr_crc, &input[*in_pos..*in_pos + take]);
                    }
                    *in_pos += take;
                    self.skip_rem -= take as u16;
                    if self.skip_rem > 0 {
                        return Ok(false);
                    }
                    self.state = self.next_hdr_state(GzipState::ExtraData);
                }
                GzipState::Fname | GzipState::Fcomment => {
                    let cur = self.state;
                    let rem_budget = (self.max_header_bytes.saturating_sub(self.header_bytes)) as usize;
                    let avail = input.len() - *in_pos;
                    let scan_len = avail.min(rem_budget);
                    if let Some(nul) = crate::find_byte_simd(&input[*in_pos..*in_pos + scan_len], 0) {
                        self.charge_header(nul + 1)?;
                        if (self.flg & 0x02) != 0 {
                            self.hdr_crc = crc32_update(self.hdr_crc, &input[*in_pos..*in_pos + nul + 1]);
                        }
                        *in_pos += nul + 1;
                        self.state = self.next_hdr_state(cur);
                    } else if avail > rem_budget {
                        return Err(CE::InvalidData);
                    } else {
                        self.charge_header(avail)?;
                        if (self.flg & 0x02) != 0 && avail > 0 {
                            self.hdr_crc = crc32_update(self.hdr_crc, &input[*in_pos..]);
                        }
                        *in_pos = input.len();
                        return Ok(false);
                    }
                }
                GzipState::Fhcrc => {
                    let before = *in_pos;
                    let ready = fill_fixed(&mut self.buf, &mut self.buf_len, 2, input, in_pos);
                    self.charge_header(*in_pos - before)?;
                    if !ready {
                        return Ok(false);
                    }
                    bail_if!(u16::from_le_bytes([self.buf[0], self.buf[1]]) != (self.hdr_crc & 0xFFFF) as u16, CE::ChecksumMismatch);
                    (self.buf_len, self.state) = (0, GzipState::Body);
                }
                _ => {}
            }
            Ok(true)
        }
    }

    impl StreamCodec for GzipDecoder {
        fn process(&mut self, input: &[u8], output: &mut [u8], is_eof: bool) -> Result<CodecProgress, CE> {
            if let GzipState::Errored(e) = self.state {
                return Err(e);
            } else if matches!(self.state, GzipState::Done) {
                if !input.is_empty() {
                    return Err(CE::AlreadyFinished);
                }
                return Ok(CodecProgress { consumed: 0, produced: 0, finished: true });
            }
            let (mut in_pos, mut out_pos) = (0usize, 0usize);
            let res: Result<bool, CE> = (|| loop {
                match self.state {
                    GzipState::Header => {
                        let before = in_pos;
                        let ready = fill_fixed(&mut self.buf, &mut self.buf_len, 10, input, &mut in_pos);
                        self.charge_header(in_pos - before)?;
                        if !ready {
                            return Ok(false);
                        }
                        bail_if!(self.buf[0] != 0x1F || self.buf[1] != 0x8B, CE::InvalidData);
                        bail_if!(self.buf[2] != 8 || (self.buf[3] & 0xE0) != 0, CE::UnsupportedMethod);
                        (self.flg, self.buf_len) = (self.buf[3], 0);
                        self.hdr_crc = if (self.flg & 0x02) != 0 { crc32_update(0, &self.buf) } else { 0 };
                        self.state = self.next_hdr_state(GzipState::Header);
                    }
                    GzipState::ExtraLen | GzipState::ExtraData | GzipState::Fname | GzipState::Fcomment | GzipState::Fhcrc => {
                        if !self.process_optional_header(input, &mut in_pos)? {
                            return Ok(false);
                        }
                    }
                    GzipState::Body => {
                        let p = self.deflate.process(&input[in_pos..], &mut output[out_pos..], is_eof)?;
                        if p.produced > 0 {
                            self.crc = crc32_update(self.crc, &output[out_pos..out_pos + p.produced]);
                            self.isize_mod = self.isize_mod.wrapping_add(p.produced as u32);
                            out_pos += p.produced;
                        }
                        in_pos += p.consumed;
                        if p.finished {
                            self.buf_len = self.deflate.drain_unused_bytes(&mut self.buf[..8]) as u8;
                            self.state = GzipState::Trailer;
                        } else {
                            return Ok(false);
                        }
                    }
                    GzipState::Trailer => {
                        if !fill_fixed(&mut self.buf, &mut self.buf_len, 8, input, &mut in_pos) {
                            return Ok(false);
                        }
                        bail_if!(u32::from_le_bytes([self.buf[0], self.buf[1], self.buf[2], self.buf[3]]) != self.crc, CE::ChecksumMismatch);
                        bail_if!(u32::from_le_bytes([self.buf[4], self.buf[5], self.buf[6], self.buf[7]]) != self.isize_mod, CE::LengthMismatch);
                        self.state = GzipState::MemberEnd;
                    }
                    GzipState::MemberEnd => {
                        if in_pos < input.len() {
                            bail_if!(input[in_pos] != 0x1F, CE::InvalidData);
                            self.deflate.reset();
                            (self.buf_len, self.flg, self.skip_rem, self.hdr_crc, self.crc, self.isize_mod) = (0, 0, 0, 0, 0, 0);
                            self.state = GzipState::Header;
                        } else if is_eof {
                            self.state = GzipState::Done;
                            return Ok(true);
                        } else {
                            return Ok(false);
                        }
                    }
                    GzipState::Done => return Ok(true),
                    GzipState::Errored(e) => return Err(e),
                }
            })();
            finish_step(res, is_eof, in_pos, input.len(), out_pos, output.len(), |e| self.state = GzipState::Errored(e))
        }

        #[inline(always)]
        fn is_finished(&self) -> bool {
            matches!(self.state, GzipState::Done)
        }

        fn reset(&mut self) {
            self.state = GzipState::Header;
            self.deflate.reset();
            (self.buf_len, self.flg, self.skip_rem, self.header_bytes, self.hdr_crc, self.crc, self.isize_mod) = (0, 0, 0, 0, 0, 0, 0);
        }
    }

    /// Streaming [`Body`] adapter applying any [`StreamCodec`] (such as `BoundedDecoder<GzipDecoder>`) to an inner body.
    #[derive(Debug)]
    pub struct CodecBody<B: Body, C, const OUT: usize = 8192> {
        inner: B,
        codec: C,
        current_in: Option<B::Data>,
        cur_pos: usize,
        pending_in: Vec<u8>,
        in_pos: usize,
        scratch: Vec<u8>,
        pending_trailers: Option<B::Trailers>,
        inner_eof: bool,
        codec_done: bool,
        done: bool,
    }

    impl<B: Body, C, const OUT: usize> CodecBody<B, C, OUT> {
        /// Wraps `inner` and `codec` into a streaming [`Body`] adapter.
        #[inline]
        pub fn new(inner: B, codec: C) -> Self {
            Self { inner, codec, current_in: None, cur_pos: 0, pending_in: Vec::new(), in_pos: 0, scratch: Vec::new(), pending_trailers: None, inner_eof: false, codec_done: false, done: false }
        }

        /// Returns a shared reference to the underlying body.
        #[inline(always)]
        pub const fn inner(&self) -> &B {
            &self.inner
        }

        /// Returns a shared reference to the codec.
        #[inline(always)]
        pub const fn codec(&self) -> &C {
            &self.codec
        }

        /// Consumes this adapter and returns the underlying body and codec.
        #[inline]
        pub fn into_parts(self) -> (B, C) {
            (self.inner, self.codec)
        }
    }

    impl<B, C, const OUT: usize> CodecBody<B, C, OUT>
    where
        B: Body,
        B::Data: AsRef<[u8]>,
        B::Error: Into<CE>,
    {
        fn compact_pending(&mut self) {
            if self.in_pos >= self.pending_in.len() {
                self.pending_in.clear();
                self.in_pos = 0;
            } else if self.in_pos >= self.pending_in.len() / 2 {
                let rem = self.pending_in.len() - self.in_pos;
                self.pending_in.copy_within(self.in_pos.., 0);
                self.pending_in.truncate(rem);
                self.in_pos = 0;
            }
        }

        fn pull_next_input(&mut self, append_to_pending: bool) -> Result<(), CE> {
            if append_to_pending {
                self.compact_pending();
                if let Some(cur) = self.current_in.take() {
                    let s = cur.as_ref();
                    if self.cur_pos < s.len() {
                        self.pending_in.extend_from_slice(&s[self.cur_pos..]);
                    }
                    self.cur_pos = 0;
                }
            }
            loop {
                match self.inner.next_frame() {
                    Ok(Some(BodyFrame::Data(d))) => {
                        let s = d.as_ref();
                        if s.is_empty() {
                            continue;
                        }
                        if append_to_pending || !self.pending_in.is_empty() {
                            if self.pending_in.len().saturating_sub(self.in_pos).saturating_add(s.len()) > MAX_PENDING_IN_STALL.max(OUT) {
                                self.done = true;
                                return Err(CE::InvalidData);
                            }
                            self.pending_in.extend_from_slice(s);
                        } else {
                            self.current_in = Some(d);
                            self.cur_pos = 0;
                        }
                        return Ok(());
                    }
                    Ok(Some(BodyFrame::Trailers(t))) => {
                        self.pending_trailers = Some(t);
                        self.inner_eof = true;
                        return Ok(());
                    }
                    Ok(None) => {
                        self.inner_eof = true;
                        return Ok(());
                    }
                    Err(e) => {
                        self.done = true;
                        return Err(e.into());
                    }
                }
            }
        }

        #[inline(always)]
        fn has_unconsumed_input(&self) -> bool {
            self.in_pos < self.pending_in.len() || self.current_in.as_ref().is_some_and(|d| self.cur_pos < d.as_ref().len())
        }

        fn poll_trailers_after_codec_eof(&mut self) -> Result<Option<B::Trailers>, CE> {
            if self.has_unconsumed_input() {
                self.done = true;
                return Err(CE::InvalidData);
            }
            if let Some(t) = self.pending_trailers.take() {
                if self.inner_eof {
                    self.done = true;
                }
                return Ok(Some(t));
            }
            while !self.inner_eof {
                match self.inner.next_frame() {
                    Ok(Some(BodyFrame::Trailers(t))) => {
                        return Ok(Some(t));
                    }
                    Ok(Some(BodyFrame::Data(d))) => {
                        if !d.as_ref().is_empty() {
                            self.done = true;
                            return Err(CE::InvalidData);
                        }
                    }
                    Ok(None) => {
                        self.inner_eof = true;
                        self.done = true;
                        return Ok(None);
                    }
                    Err(e) => {
                        self.done = true;
                        return Err(e.into());
                    }
                }
            }
            self.done = true;
            Ok(None)
        }
    }

    impl<B, C, const OUT: usize> Body for CodecBody<B, C, OUT>
    where
        B: Body,
        B::Data: AsRef<[u8]>,
        B::Error: Into<CE>,
        C: StreamCodec,
    {
        type Data = Vec<u8>;
        type Trailers = B::Trailers;
        type Error = CE;

        fn next_frame(&mut self) -> Result<Option<BodyFrame<Self::Data, Self::Trailers>>, Self::Error> {
            if self.done {
                return Ok(None);
            }
            if self.codec_done {
                return Ok(self.poll_trailers_after_codec_eof()?.map(BodyFrame::Trailers));
            }
            let out_cap = OUT.max(64);
            if self.scratch.len() != out_cap {
                self.scratch.resize(out_cap, 0);
            }
            loop {
                let has_pending = self.in_pos < self.pending_in.len();
                let has_current = self.current_in.as_ref().is_some_and(|d| self.cur_pos < d.as_ref().len());
                if !has_pending && !has_current && !self.inner_eof {
                    self.pending_in.clear();
                    self.in_pos = 0;
                    self.current_in = None;
                    self.cur_pos = 0;
                    self.pull_next_input(false)?;
                }
                let p = if self.in_pos < self.pending_in.len() {
                    let res = self.codec.process(&self.pending_in[self.in_pos..], &mut self.scratch, self.inner_eof);
                    match res {
                        Ok(p) => {
                            self.in_pos += p.consumed;
                            if self.in_pos >= self.pending_in.len() {
                                self.pending_in.clear();
                                self.in_pos = 0;
                            }
                            p
                        }
                        Err(e) => {
                            self.done = true;
                            return Err(e);
                        }
                    }
                } else if let Some(ref cur) = self.current_in {
                    let slice = &cur.as_ref()[self.cur_pos..];
                    match self.codec.process(slice, &mut self.scratch, self.inner_eof) {
                        Ok(p) => {
                            self.cur_pos += p.consumed;
                            if self.cur_pos >= cur.as_ref().len() {
                                self.current_in = None;
                                self.cur_pos = 0;
                            }
                            p
                        }
                        Err(e) => {
                            self.done = true;
                            return Err(e);
                        }
                    }
                } else {
                    match self.codec.process(&[], &mut self.scratch, self.inner_eof) {
                        Ok(p) => p,
                        Err(e) => {
                            self.done = true;
                            return Err(e);
                        }
                    }
                };
                if p.finished {
                    self.codec_done = true;
                }
                if p.produced > 0 {
                    let data = if p.produced >= out_cap / 2 || self.codec_done {
                        let mut buf = core::mem::take(&mut self.scratch);
                        buf.truncate(p.produced);
                        buf
                    } else {
                        self.scratch[..p.produced].to_vec()
                    };
                    if self.codec_done && self.inner_eof && self.pending_trailers.is_none() && !self.has_unconsumed_input() {
                        self.done = true;
                    }
                    return Ok(Some(BodyFrame::Data(data)));
                } else if self.codec_done {
                    return Ok(self.poll_trailers_after_codec_eof()?.map(BodyFrame::Trailers));
                } else if p.consumed == 0 {
                    if self.inner_eof {
                        self.done = true;
                        return Err(CE::UnexpectedEof);
                    }
                    self.pull_next_input(true)?;
                }
            }
        }

        #[inline(always)]
        fn is_end_stream(&self) -> bool {
            self.done
        }

        #[inline(always)]
        fn size_hint(&self) -> SizeHint {
            if self.done {
                SizeHint::with_exact(0)
            } else {
                SizeHint::default()
            }
        }
    }
}

#[cfg(feature = "alloc")]
pub use inflate::{CodecBody, DeflateDecoder, GzipDecoder, ZlibDecoder};

#[cfg(feature = "alloc")]
mod deflate {
    use alloc::vec;
    use alloc::vec::Vec;

    use super::{adler32_update, crc32_update, CodecError as CE, CodecProgress, StreamCodec};

    const WIN_SIZE: usize = 32768;
    const WIN_MASK: usize = WIN_SIZE - 1;
    const MAX_MATCH: usize = 258;
    const MIN_MATCH: usize = 3;
    const SLIDE_TRIGGER: usize = 65535 - MAX_MATCH;
    const HASH_BITS: usize = 12;
    const HASH_SIZE: usize = 1 << HASH_BITS;
    const HASH_MASK: usize = HASH_SIZE - 1;
    const TOK_CAP: usize = 16384;
    const TABLES_LEN: usize = HASH_SIZE + WIN_SIZE + TOK_CAP;
    const MAX_STORED_BLOCK: usize = 65535;

    use super::{bit_rev_u16, CL_ORDER, DIST_BASE, DIST_EXTRA, LEN_BASE, LEN_BASE_INIT, LEN_EXTRA};

    static FIXED_LITLEN: ([u16; 286], [u8; 286]) = {
        let mut codes = [0u16; 286];
        let mut lens = [0u8; 286];
        let mut sym = 0usize;
        while sym < 286 {
            let (raw, len) = if sym <= 143 {
                ((0x30 + sym) as u16, 8u8)
            } else if sym <= 255 {
                ((0x190 + (sym - 144)) as u16, 9u8)
            } else if sym <= 279 {
                ((sym - 256) as u16, 7u8)
            } else {
                ((0xC0 + (sym - 280)) as u16, 8u8)
            };
            codes[sym] = bit_rev_u16(raw, len);
            lens[sym] = len;
            sym += 1;
        }
        (codes, lens)
    };

    static FIXED_DIST: [u16; 30] = {
        let mut codes = [0u16; 30];
        let mut sym = 0usize;
        while sym < 30 {
            codes[sym] = bit_rev_u16(sym as u16, 5);
            sym += 1;
        }
        codes
    };

    static FIXED_DIST_LENS: [u8; 30] = [5; 30];

    static LEN_CODE_TABLE: [u8; 259] = {
        let mut t = [0u8; 259];
        let mut idx = 0usize;
        while idx < 29 {
            let base = LEN_BASE_INIT[idx] as usize;
            let end = if idx == 28 { 259 } else { LEN_BASE_INIT[idx + 1] as usize };
            let mut l = base;
            while l < end {
                t[l] = idx as u8;
                l += 1;
            }
            idx += 1;
        }
        t
    };

    #[inline(always)]
    fn dist_code_index(dist: usize) -> usize {
        if dist <= 4 {
            return dist - 1;
        }
        let d = dist - 1;
        let msb = (usize::BITS - 1 - d.leading_zeros()) as usize;
        ((msb - 1) * 2 + ((d >> (msb - 1)) & 1)) + 2
    }

    #[inline(always)]
    fn hash3_at(win: &[u8], idx: usize) -> usize {
        let v = (u32::from(win[idx]) << 16) | (u32::from(win[idx + 1]) << 8) | u32::from(win[idx + 2]);
        ((v.wrapping_mul(0x1E35_A7BD)) >> (32 - HASH_BITS)) as usize & HASH_MASK
    }

    #[inline(always)]
    fn put_bits(out: &mut Vec<u8>, bit_buf: &mut u64, bit_len: &mut u8, bits: u32, nbits: u8) {
        *bit_buf |= u64::from(bits) << *bit_len;
        *bit_len += nbits;
        if *bit_len >= 32 {
            out.extend_from_slice(&(*bit_buf as u32).to_le_bytes());
            *bit_buf >>= 32;
            *bit_len -= 32;
        }
    }

    fn build_huff_lengths(freqs: &[u32], max_bits: u8, lens: &mut [u8]) {
        lens.fill(0);
        let mut syms = [(0u32, 0u16); 286];
        let mut n = 0usize;
        for (s, &f) in freqs.iter().enumerate() {
            if f > 0 {
                syms[n] = (f, s as u16);
                n += 1;
            }
        }
        if n == 0 {
            return;
        }
        if n == 1 {
            lens[syms[0].1 as usize] = 1;
            return;
        }
        syms[..n].sort_unstable();
        let mut weight = [0u64; 572];
        let mut parent = [0u16; 572];
        for i in 0..n {
            weight[i] = u64::from(syms[i].0);
        }
        let (mut leaf_i, mut node_i, mut next_node) = (0usize, n, n);
        for _ in 0..(n - 1) {
            let mut sum = 0u64;
            for _ in 0..2 {
                let pick = if leaf_i < n && (node_i >= next_node || weight[leaf_i] <= weight[node_i]) {
                    let p = leaf_i;
                    leaf_i += 1;
                    p
                } else {
                    let p = node_i;
                    node_i += 1;
                    p
                };
                parent[pick] = next_node as u16;
                sum += weight[pick];
            }
            weight[next_node] = sum;
            next_node += 1;
        }
        let mut depth = [0u8; 572];
        let mut bl_count = [0u16; 16];
        let mb = usize::from(max_bits);
        for i in (0..(next_node - 1)).rev() {
            depth[i] = depth[parent[i] as usize] + 1;
        }
        let mut kraft = 0u32;
        let target = 1u32 << mb;
        for &d in &depth[..n] {
            let cd = usize::from(d).min(mb);
            bl_count[cd] += 1;
            kraft += 1u32 << (mb - cd);
        }
        while kraft > target {
            let mut d = mb - 1;
            while d > 0 && bl_count[d] == 0 {
                d -= 1;
            }
            bl_count[d] -= 1;
            bl_count[d + 1] += 1;
            kraft -= 1u32 << (mb - d - 1);
        }
        while kraft < target {
            let mut d = 2usize;
            while d <= mb {
                let gain = 1u32 << (mb - d);
                if bl_count[d] > 0 && kraft + gain <= target {
                    bl_count[d] -= 1;
                    bl_count[d - 1] += 1;
                    kraft += gain;
                    break;
                }
                d += 1;
            }
        }
        let mut sym_idx = n;
        for (d, &cnt) in bl_count.iter().enumerate().take(mb + 1).skip(1) {
            for _ in 0..cnt {
                sym_idx -= 1;
                lens[syms[sym_idx].1 as usize] = d as u8;
            }
        }
    }

    fn build_canonical_codes(lens: &[u8], codes: &mut [u16]) {
        let mut bl_count = [0u16; 16];
        for &l in lens {
            if l > 0 {
                bl_count[usize::from(l)] += 1;
            }
        }
        let mut next_code = [0u16; 16];
        let mut code = 0u16;
        for b in 1..=15 {
            code = (code + bl_count[b - 1]) << 1;
            next_code[b] = code;
        }
        for (i, &l) in lens.iter().enumerate() {
            if l > 0 {
                let c = next_code[usize::from(l)];
                next_code[usize::from(l)] += 1;
                codes[i] = bit_rev_u16(c, l);
            } else {
                codes[i] = 0;
            }
        }
    }

    fn rle_encode_lengths(lens: &[u8], out: &mut [(u8, u8); 320]) -> usize {
        let (mut n, mut i) = (0usize, 0usize);
        while i < lens.len() {
            let v = lens[i];
            let mut run = 1usize;
            while i + run < lens.len() && lens[i + run] == v {
                run += 1;
            }
            if v == 0 {
                while run >= 11 {
                    let take = run.min(138);
                    out[n] = (18, (take - 11) as u8);
                    n += 1;
                    run -= take;
                }
                if run >= 3 {
                    out[n] = (17, (run - 3) as u8);
                    n += 1;
                    run = 0;
                }
                while run > 0 {
                    out[n] = (0, 0);
                    n += 1;
                    run -= 1;
                }
            } else {
                out[n] = (v, 0);
                n += 1;
                run -= 1;
                while run >= 3 {
                    let take = run.min(6);
                    out[n] = (16, (take - 3) as u8);
                    n += 1;
                    run -= take;
                }
                while run > 0 {
                    out[n] = (v, 0);
                    n += 1;
                    run -= 1;
                }
            }
            i += lens[i..].iter().take_while(|&&x| x == v).count();
        }
        n
    }

    /// Compression level for [`DeflateEncoder`], [`ZlibEncoder`], and [`GzipEncoder`].
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
    pub enum CompressionLevel {
        /// No compression (RFC 1951 stored blocks, fastest possible framing).
        None,
        /// Fast LZ77 + optimal dynamic/fixed Huffman compression with shallow hash-chain search.
        Fast,
        /// Balanced LZ77 + optimal dynamic/fixed Huffman compression (default).
        #[default]
        Default,
    }

    impl CompressionLevel {
        #[inline(always)]
        const fn max_chain(self) -> usize {
            match self {
                Self::None => 0,
                Self::Fast => 4,
                Self::Default => 12,
            }
        }

        #[inline(always)]
        const fn nice_match(self) -> usize {
            match self {
                Self::None => 0,
                Self::Fast => 32,
                Self::Default => 64,
            }
        }

        #[inline(always)]
        const fn max_insert(self) -> usize {
            match self {
                Self::None => 0,
                Self::Fast => 16,
                Self::Default => 32,
            }
        }

        #[inline(always)]
        const fn zlib_flg(self) -> u8 {
            match self {
                Self::None => 0x01,
                Self::Fast => 0x5E,
                Self::Default => 0x9C,
            }
        }

        #[inline(always)]
        const fn gzip_xfl(self) -> u8 {
            match self {
                Self::Fast => 4,
                Self::None | Self::Default => 0,
            }
        }
    }

    /// Pure-Rust, zero-dependency streaming RFC 1951 raw DEFLATE encoder implementing [`StreamCodec`].
    #[derive(Clone, Debug)]
    pub struct DeflateEncoder {
        level: CompressionLevel,
        win: Vec<u8>,
        tables: Vec<u16>,
        pos: usize,
        end: usize,
        block_raw_start: usize,
        tok_len: usize,
        out_buf: Vec<u8>,
        out_pos: usize,
        bit_buf: u64,
        bit_len: u8,
        finished_encoding: bool,
        done: bool,
    }

    impl Default for DeflateEncoder {
        #[inline]
        fn default() -> Self {
            Self::new()
        }
    }

    impl DeflateEncoder {
        /// Creates a new streaming raw DEFLATE encoder using [`CompressionLevel::Default`].
        #[inline]
        pub fn new() -> Self {
            Self::with_level(CompressionLevel::Default)
        }

        /// Creates a new streaming raw DEFLATE encoder with the given [`CompressionLevel`].
        #[inline]
        pub fn with_level(level: CompressionLevel) -> Self {
            Self { level, win: Vec::new(), tables: Vec::new(), pos: 0, end: 0, block_raw_start: 0, tok_len: 0, out_buf: Vec::new(), out_pos: 0, bit_buf: 0, bit_len: 0, finished_encoding: false, done: false }
        }

        /// Returns the configured [`CompressionLevel`].
        #[inline(always)]
        pub const fn level(&self) -> CompressionLevel {
            self.level
        }

        #[inline(always)]
        fn ensure_lz77_tables(&mut self, est_out: usize) {
            if self.win.is_empty() {
                self.win = vec![0u8; 2 * WIN_SIZE];
                self.tables = vec![0u16; TABLES_LEN];
                self.out_buf.reserve(est_out.clamp(4096, 16384));
            }
        }

        #[inline(always)]
        fn flush_bits(&mut self) {
            while self.bit_len >= 8 {
                self.out_buf.push(self.bit_buf as u8);
                self.bit_buf >>= 8;
                self.bit_len -= 8;
            }
            if self.bit_len > 0 {
                self.out_buf.push(self.bit_buf as u8);
                self.bit_buf = 0;
                self.bit_len = 0;
            }
        }

        #[inline]
        fn drain_out(&mut self, output: &mut [u8]) -> usize {
            let avail = self.out_buf.len() - self.out_pos;
            if avail == 0 || output.is_empty() {
                return 0;
            }
            let n = avail.min(output.len());
            output[..n].copy_from_slice(&self.out_buf[self.out_pos..self.out_pos + n]);
            self.out_pos += n;
            if self.out_pos == self.out_buf.len() {
                self.out_buf.clear();
                self.out_pos = 0;
            }
            n
        }

        fn emit_stored_block(&mut self, is_final: bool) {
            let len = self.win.len();
            let header = u8::from(is_final);
            self.out_buf.reserve(5 + len);
            self.out_buf.push(header);
            let len16 = len as u16;
            self.out_buf.extend_from_slice(&len16.to_le_bytes());
            self.out_buf.extend_from_slice(&(!len16).to_le_bytes());
            self.out_buf.extend_from_slice(&self.win);
            self.win.clear();
        }

        fn slide_window(&mut self) {
            self.win.copy_within(WIN_SIZE..self.end, 0);
            self.pos -= WIN_SIZE;
            self.end -= WIN_SIZE;
            self.block_raw_start = self.block_raw_start.saturating_sub(WIN_SIZE);
            for slot in &mut self.tables[..HASH_SIZE + WIN_SIZE] {
                *slot = slot.saturating_sub(WIN_SIZE as u16);
            }
        }

        fn emit_tokens(out: &mut Vec<u8>, bit_buf: &mut u64, bit_len: &mut u8, tokens: &[u16], (lit_codes, lit_lens): (&[u16; 286], &[u8; 286]), (dist_codes, dist_lens): (&[u16; 30], &[u8; 30])) {
            let mut i = 0usize;
            while i < tokens.len() {
                let t = tokens[i];
                if t < 256 {
                    let s = usize::from(t);
                    put_bits(out, bit_buf, bit_len, u32::from(lit_codes[s]), lit_lens[s]);
                    i += 1;
                } else {
                    let len = usize::from(t - 256) + MIN_MATCH;
                    let dist = usize::from(tokens[i + 1]) + 1;
                    i += 2;
                    let lidx = usize::from(LEN_CODE_TABLE[len]);
                    let lsym = 257 + lidx;
                    put_bits(out, bit_buf, bit_len, u32::from(lit_codes[lsym]), lit_lens[lsym]);
                    let lextra = LEN_EXTRA[lidx];
                    if lextra > 0 {
                        put_bits(out, bit_buf, bit_len, (len - usize::from(LEN_BASE[lidx])) as u32, lextra);
                    }
                    let didx = dist_code_index(dist);
                    put_bits(out, bit_buf, bit_len, u32::from(dist_codes[didx]), dist_lens[didx]);
                    let dextra = DIST_EXTRA[didx];
                    if dextra > 0 {
                        put_bits(out, bit_buf, bit_len, (dist - usize::from(DIST_BASE[didx])) as u32, dextra);
                    }
                }
            }
            put_bits(out, bit_buf, bit_len, u32::from(lit_codes[256]), lit_lens[256]);
        }

        fn flush_block(&mut self, is_final: bool) {
            let tokens = &self.tables[HASH_SIZE + WIN_SIZE..HASH_SIZE + WIN_SIZE + self.tok_len];
            let raw = &self.win[self.block_raw_start..self.pos];
            let raw_len = raw.len();

            let mut lit_freq = [0u32; 286];
            let mut dist_freq = [0u32; 30];
            let mut extra_bits = 0u64;
            let mut i = 0usize;
            while i < tokens.len() {
                let t = tokens[i];
                if t < 256 {
                    lit_freq[usize::from(t)] += 1;
                    i += 1;
                } else {
                    let len = usize::from(t - 256) + MIN_MATCH;
                    let dist = usize::from(tokens[i + 1]) + 1;
                    i += 2;
                    let lidx = usize::from(LEN_CODE_TABLE[len]);
                    lit_freq[257 + lidx] += 1;
                    extra_bits += u64::from(LEN_EXTRA[lidx]);
                    let didx = dist_code_index(dist);
                    dist_freq[didx] += 1;
                    extra_bits += u64::from(DIST_EXTRA[didx]);
                }
            }
            lit_freq[256] = 1;

            let mut fixed_bits = 3u64 + extra_bits;
            for s in 0..286 {
                if lit_freq[s] > 0 {
                    fixed_bits += u64::from(lit_freq[s]) * u64::from(FIXED_LITLEN.1[s]);
                }
            }
            for &f in &dist_freq {
                if f > 0 {
                    fixed_bits += u64::from(f) * 5;
                }
            }

            let stored_bits = if raw_len <= MAX_STORED_BLOCK {
                let pad = (8 - ((usize::from(self.bit_len) + 3) & 7)) & 7;
                3u64 + pad as u64 + 32 + (raw_len as u64) * 8
            } else {
                u64::MAX
            };

            let mut lit_lens = [0u8; 286];
            let mut dist_lens = [0u8; 30];
            let mut dyn_bits = u64::MAX;
            let mut hlit = 257usize;
            let mut hdist = 1usize;
            let mut hclen = 4usize;
            let mut rle = [(0u8, 0u8); 320];
            let mut rle_len = 0usize;
            let mut cl_lens = [0u8; 19];

            if tokens.len() >= 24 {
                build_huff_lengths(&lit_freq, 15, &mut lit_lens);
                if lit_lens[256] == 1 && lit_freq.iter().filter(|&&f| f > 0).count() == 1 {
                    lit_lens[0] = 1;
                }
                build_huff_lengths(&dist_freq, 15, &mut dist_lens);
                hlit = 286;
                while hlit > 257 && lit_lens[hlit - 1] == 0 {
                    hlit -= 1;
                }
                hdist = 30;
                while hdist > 1 && dist_lens[hdist - 1] == 0 {
                    hdist -= 1;
                }
                let mut combined = [0u8; 316];
                combined[..hlit].copy_from_slice(&lit_lens[..hlit]);
                combined[hlit..hlit + hdist].copy_from_slice(&dist_lens[..hdist]);
                rle_len = rle_encode_lengths(&combined[..hlit + hdist], &mut rle);
                let mut cl_freq = [0u32; 19];
                for &(sym, _) in &rle[..rle_len] {
                    cl_freq[usize::from(sym)] += 1;
                }
                build_huff_lengths(&cl_freq, 7, &mut cl_lens);
                if cl_freq.iter().filter(|&&f| f > 0).count() == 1 {
                    let only = cl_freq.iter().position(|&f| f > 0).unwrap_or(0);
                    let other = if only == 0 { 1 } else { 0 };
                    cl_lens[only] = 1;
                    cl_lens[other] = 1;
                }
                hclen = 19;
                while hclen > 4 && cl_lens[CL_ORDER[hclen - 1]] == 0 {
                    hclen -= 1;
                }
                let mut db = 3u64 + 14 + (hclen as u64) * 3 + extra_bits;
                for &(sym, _) in &rle[..rle_len] {
                    db += u64::from(cl_lens[usize::from(sym)]);
                    db += match sym {
                        16 => 2,
                        17 => 3,
                        18 => 7,
                        _ => 0,
                    };
                }
                for s in 0..hlit {
                    if lit_freq[s] > 0 {
                        db += u64::from(lit_freq[s]) * u64::from(lit_lens[s]);
                    }
                }
                for d in 0..hdist {
                    if dist_freq[d] > 0 {
                        db += u64::from(dist_freq[d]) * u64::from(dist_lens[d]);
                    }
                }
                dyn_bits = db;
            }

            let best_bits = stored_bits.min(fixed_bits).min(dyn_bits);
            self.out_buf.reserve((best_bits as usize / 8) + 16);
            let mut bit_buf = self.bit_buf;
            let mut bit_len = self.bit_len;
            let fin_bit = u32::from(is_final);

            if stored_bits <= fixed_bits && stored_bits <= dyn_bits {
                put_bits(&mut self.out_buf, &mut bit_buf, &mut bit_len, fin_bit, 3);
                while bit_len >= 8 {
                    self.out_buf.push(bit_buf as u8);
                    bit_buf >>= 8;
                    bit_len -= 8;
                }
                if bit_len > 0 {
                    self.out_buf.push(bit_buf as u8);
                    bit_buf = 0;
                    bit_len = 0;
                }
                let len16 = raw_len as u16;
                self.out_buf.extend_from_slice(&len16.to_le_bytes());
                self.out_buf.extend_from_slice(&(!len16).to_le_bytes());
                self.out_buf.extend_from_slice(raw);
            } else if dyn_bits < fixed_bits {
                let mut lit_codes = [0u16; 286];
                let mut dist_codes = [0u16; 30];
                let mut cl_codes = [0u16; 19];
                build_canonical_codes(&lit_lens[..hlit], &mut lit_codes[..hlit]);
                build_canonical_codes(&dist_lens[..hdist], &mut dist_codes[..hdist]);
                build_canonical_codes(&cl_lens, &mut cl_codes);
                put_bits(&mut self.out_buf, &mut bit_buf, &mut bit_len, fin_bit | 0b100, 3);
                put_bits(&mut self.out_buf, &mut bit_buf, &mut bit_len, (hlit - 257) as u32, 5);
                put_bits(&mut self.out_buf, &mut bit_buf, &mut bit_len, (hdist - 1) as u32, 5);
                put_bits(&mut self.out_buf, &mut bit_buf, &mut bit_len, (hclen - 4) as u32, 4);
                for &ord in &CL_ORDER[..hclen] {
                    put_bits(&mut self.out_buf, &mut bit_buf, &mut bit_len, u32::from(cl_lens[ord]), 3);
                }
                for &(sym, extra) in &rle[..rle_len] {
                    let s = usize::from(sym);
                    put_bits(&mut self.out_buf, &mut bit_buf, &mut bit_len, u32::from(cl_codes[s]), cl_lens[s]);
                    match sym {
                        16 => put_bits(&mut self.out_buf, &mut bit_buf, &mut bit_len, u32::from(extra), 2),
                        17 => put_bits(&mut self.out_buf, &mut bit_buf, &mut bit_len, u32::from(extra), 3),
                        18 => put_bits(&mut self.out_buf, &mut bit_buf, &mut bit_len, u32::from(extra), 7),
                        _ => {}
                    }
                }
                Self::emit_tokens(&mut self.out_buf, &mut bit_buf, &mut bit_len, tokens, (&lit_codes, &lit_lens), (&dist_codes, &dist_lens));
            } else {
                put_bits(&mut self.out_buf, &mut bit_buf, &mut bit_len, fin_bit | 0b010, 3);
                Self::emit_tokens(&mut self.out_buf, &mut bit_buf, &mut bit_len, tokens, (&FIXED_LITLEN.0, &FIXED_LITLEN.1), (&FIXED_DIST, &FIXED_DIST_LENS));
            }

            (self.bit_buf, self.bit_len, self.tok_len, self.block_raw_start) = (bit_buf, bit_len, 0, self.pos);
            if is_final {
                self.flush_bits();
                self.finished_encoding = true;
            }
        }

        fn encode_lz77(&mut self, is_eof: bool, out_limit: usize) {
            let max_chain = self.level.max_chain();
            let nice_match = self.level.nice_match();
            let max_insert = self.level.max_insert();
            let min_lookahead = if is_eof { 1 } else { MAX_MATCH };

            while self.end - self.pos >= min_lookahead && self.out_buf.len() < out_limit {
                if self.pos >= SLIDE_TRIGGER {
                    if self.tok_len > 0 {
                        self.flush_block(false);
                    }
                    self.slide_window();
                }
                if self.tok_len + 2 > TOK_CAP || self.pos - self.block_raw_start >= MAX_STORED_BLOCK - MAX_MATCH {
                    self.flush_block(false);
                    if self.out_buf.len() >= out_limit {
                        break;
                    }
                }

                let win = &self.win[..];
                let (head, rest) = self.tables.split_at_mut(HASH_SIZE);
                let (prev, tokens) = rest.split_at_mut(WIN_SIZE);
                let mut pos = self.pos;
                let end = self.end;
                let mut tok_len = self.tok_len;
                let raw_limit = (self.block_raw_start + MAX_STORED_BLOCK - MAX_MATCH).min(SLIDE_TRIGGER);

                while end - pos >= min_lookahead && tok_len + 2 <= TOK_CAP && pos < raw_limit {
                    let avail = end - pos;
                    let mut best_len = 0usize;
                    let mut best_dist = 0usize;

                    if avail >= MIN_MATCH {
                        let h = hash3_at(win, pos);
                        let mut cand = usize::from(head[h]);
                        prev[pos & WIN_MASK] = head[h];
                        head[h] = (pos + 1) as u16;

                        let max_len = avail.min(MAX_MATCH);
                        let min_pos = pos.saturating_sub(WIN_SIZE);
                        let mut steps = max_chain;
                        let b0 = win[pos];
                        let b1 = win[pos + 1];
                        let b2 = win[pos + 2];

                        while cand > 0 && steps > 0 {
                            let cpos = cand - 1;
                            if cpos < min_pos || cpos >= pos {
                                break;
                            }
                            if (best_len < MIN_MATCH || win[cpos + best_len] == win[pos + best_len]) && win[cpos] == b0 && win[cpos + 1] == b1 && win[cpos + 2] == b2 {
                                let mut mlen = 3usize;
                                while mlen + 8 <= max_len {
                                    let (Some(ca), Some(cb)) = (win[cpos + mlen..].first_chunk::<8>(), win[pos + mlen..].first_chunk::<8>()) else {
                                        break;
                                    };
                                    let diff = u64::from_le_bytes(*ca) ^ u64::from_le_bytes(*cb);
                                    if diff != 0 {
                                        mlen += (diff.trailing_zeros() >> 3) as usize;
                                        break;
                                    }
                                    mlen += 8;
                                }
                                while mlen < max_len && win[cpos + mlen] == win[pos + mlen] {
                                    mlen += 1;
                                }
                                if mlen > best_len {
                                    best_len = mlen;
                                    best_dist = pos - cpos;
                                    if best_len >= nice_match || best_len == max_len {
                                        break;
                                    }
                                }
                            }
                            cand = usize::from(prev[cpos & WIN_MASK]);
                            steps -= 1;
                        }
                    }

                    if best_len >= MIN_MATCH {
                        tokens[tok_len] = 256 + (best_len - MIN_MATCH) as u16;
                        tokens[tok_len + 1] = (best_dist - 1) as u16;
                        tok_len += 2;
                        let limit = (pos + best_len).min(end.saturating_sub(2));
                        if best_len <= max_insert {
                            let mut p = pos + 1;
                            while p < limit {
                                let h = hash3_at(win, p);
                                prev[p & WIN_MASK] = head[h];
                                head[h] = (p + 1) as u16;
                                p += 1;
                            }
                        } else {
                            let mut p = pos + 1;
                            let cap = (pos + 4).min(limit);
                            while p < cap {
                                let h = hash3_at(win, p);
                                prev[p & WIN_MASK] = head[h];
                                head[h] = (p + 1) as u16;
                                p += 1;
                            }
                        }
                        pos += best_len;
                    } else {
                        tokens[tok_len] = u16::from(win[pos]);
                        tok_len += 1;
                        pos += 1;
                    }
                }
                self.pos = pos;
                self.tok_len = tok_len;
            }

            if is_eof && self.pos == self.end && !self.finished_encoding {
                self.flush_block(true);
            }
        }
    }

    impl StreamCodec for DeflateEncoder {
        fn process(&mut self, input: &[u8], output: &mut [u8], is_eof: bool) -> Result<CodecProgress, CE> {
            if self.done {
                if !input.is_empty() {
                    return Err(CE::AlreadyFinished);
                }
                return Ok(CodecProgress { consumed: 0, produced: 0, finished: true });
            }

            let mut out_pos = self.drain_out(output);
            if self.out_pos < self.out_buf.len() {
                return Ok(CodecProgress { consumed: 0, produced: out_pos, finished: false });
            }
            if self.finished_encoding {
                self.done = true;
                return Ok(CodecProgress { consumed: 0, produced: out_pos, finished: true });
            }

            let mut in_pos = 0usize;
            if self.level == CompressionLevel::None {
                if self.win.is_empty() && self.out_buf.is_empty() {
                    while in_pos < input.len() {
                        let rem = input.len() - in_pos;
                        if rem < MAX_STORED_BLOCK && !is_eof {
                            break;
                        }
                        let take = rem.min(MAX_STORED_BLOCK);
                        if output.len() - out_pos < 5 + take {
                            break;
                        }
                        let final_now = is_eof && in_pos + take == input.len();
                        let len16 = take as u16;
                        output[out_pos] = u8::from(final_now);
                        output[out_pos + 1..out_pos + 3].copy_from_slice(&len16.to_le_bytes());
                        output[out_pos + 3..out_pos + 5].copy_from_slice(&(!len16).to_le_bytes());
                        output[out_pos + 5..out_pos + 5 + take].copy_from_slice(&input[in_pos..in_pos + take]);
                        out_pos += 5 + take;
                        in_pos += take;
                        if final_now {
                            self.finished_encoding = true;
                            self.done = true;
                            return Ok(CodecProgress { consumed: in_pos, produced: out_pos, finished: true });
                        }
                    }
                    if is_eof && in_pos == input.len() && !self.finished_encoding && output.len() - out_pos >= 5 {
                        output[out_pos..out_pos + 5].copy_from_slice(&[0x01, 0x00, 0x00, 0xFF, 0xFF]);
                        out_pos += 5;
                        self.finished_encoding = true;
                        self.done = true;
                        return Ok(CodecProgress { consumed: in_pos, produced: out_pos, finished: true });
                    }
                }
                while in_pos < input.len() {
                    let space = MAX_STORED_BLOCK - self.win.len();
                    let take = space.min(input.len() - in_pos);
                    self.win.extend_from_slice(&input[in_pos..in_pos + take]);
                    in_pos += take;
                    if self.win.len() == MAX_STORED_BLOCK {
                        let final_now = is_eof && in_pos == input.len();
                        self.emit_stored_block(final_now);
                        if final_now {
                            self.finished_encoding = true;
                        }
                        out_pos += self.drain_out(&mut output[out_pos..]);
                        if self.out_pos < self.out_buf.len() {
                            return Ok(CodecProgress { consumed: in_pos, produced: out_pos, finished: false });
                        }
                    }
                }
                if is_eof && !self.finished_encoding {
                    self.emit_stored_block(true);
                    self.finished_encoding = true;
                    out_pos += self.drain_out(&mut output[out_pos..]);
                }
                if self.finished_encoding && self.out_buf.is_empty() {
                    self.done = true;
                }
                return Ok(CodecProgress { consumed: in_pos, produced: out_pos, finished: self.done });
            }

            if self.win.is_empty() && is_eof && input.len() < MIN_MATCH {
                let mut bit_buf = self.bit_buf;
                let mut bit_len = self.bit_len;
                put_bits(&mut self.out_buf, &mut bit_buf, &mut bit_len, 0b011, 3);
                for &b in input {
                    let s = usize::from(b);
                    put_bits(&mut self.out_buf, &mut bit_buf, &mut bit_len, u32::from(FIXED_LITLEN.0[s]), FIXED_LITLEN.1[s]);
                }
                put_bits(&mut self.out_buf, &mut bit_buf, &mut bit_len, u32::from(FIXED_LITLEN.0[256]), FIXED_LITLEN.1[256]);
                (self.bit_buf, self.bit_len) = (bit_buf, bit_len);
                self.flush_bits();
                self.finished_encoding = true;
                out_pos += self.drain_out(&mut output[out_pos..]);
                if self.out_buf.is_empty() {
                    self.done = true;
                }
                return Ok(CodecProgress { consumed: input.len(), produced: out_pos, finished: self.done });
            }

            self.ensure_lz77_tables(output.len().max(input.len() / 2 + 1024));
            let out_limit = output.len().max(4096);
            loop {
                if self.pos >= SLIDE_TRIGGER {
                    if self.tok_len > 0 {
                        self.flush_block(false);
                    }
                    self.slide_window();
                }
                let space = self.win.len() - self.end;
                let take = space.min(input.len() - in_pos);
                if take > 0 {
                    self.win[self.end..self.end + take].copy_from_slice(&input[in_pos..in_pos + take]);
                    self.end += take;
                    in_pos += take;
                }
                let at_eof = is_eof && in_pos == input.len();
                self.encode_lz77(at_eof, out_limit);
                out_pos += self.drain_out(&mut output[out_pos..]);
                if self.out_pos < self.out_buf.len() || out_pos == output.len() {
                    break;
                }
                if self.finished_encoding {
                    self.done = true;
                    break;
                }
                if in_pos == input.len() {
                    break;
                }
            }
            if self.finished_encoding && self.out_buf.is_empty() {
                self.done = true;
            }
            Ok(CodecProgress { consumed: in_pos, produced: out_pos, finished: self.done })
        }

        #[inline(always)]
        fn is_finished(&self) -> bool {
            self.done
        }

        fn reset(&mut self) {
            if self.level == CompressionLevel::None {
                self.win.clear();
            } else if !self.tables.is_empty() {
                self.tables[..HASH_SIZE].fill(0);
            }
            self.pos = 0;
            self.end = 0;
            self.block_raw_start = 0;
            self.tok_len = 0;
            self.out_buf.clear();
            self.out_pos = 0;
            self.bit_buf = 0;
            self.bit_len = 0;
            self.finished_encoding = false;
            self.done = false;
        }
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum WrapperEncState {
        Header,
        Body,
        Trailer,
        Done,
    }

    #[inline(always)]
    fn emit_fixed(bytes: &[u8], pos: &mut u8, output: &mut [u8], out_pos: &mut usize) -> bool {
        let p = usize::from(*pos);
        let rem = bytes.len() - p;
        let take = rem.min(output.len() - *out_pos);
        output[*out_pos..*out_pos + take].copy_from_slice(&bytes[p..p + take]);
        *out_pos += take;
        *pos += take as u8;
        usize::from(*pos) == bytes.len()
    }

    trait WrapperTrailer {
        fn on_consumed(&mut self, chunk: &[u8]);
        fn finish(&self) -> ([u8; 8], usize);
    }

    #[derive(Clone, Debug)]
    struct WrapperEncCore {
        state: WrapperEncState,
        deflate: DeflateEncoder,
        buf_pos: u8,
    }

    impl WrapperEncCore {
        #[inline]
        fn with_level(level: CompressionLevel) -> Self {
            Self { state: WrapperEncState::Header, deflate: DeflateEncoder::with_level(level), buf_pos: 0 }
        }

        #[inline(always)]
        const fn is_finished(&self) -> bool {
            matches!(self.state, WrapperEncState::Done)
        }

        #[inline]
        fn reset(&mut self) {
            self.state = WrapperEncState::Header;
            self.deflate.reset();
            self.buf_pos = 0;
        }

        #[inline]
        fn process<T: WrapperTrailer>(&mut self, hdr: &[u8], input: &[u8], output: &mut [u8], is_eof: bool, trl_state: &mut T) -> Result<CodecProgress, CE> {
            if self.state == WrapperEncState::Done {
                if !input.is_empty() {
                    return Err(CE::AlreadyFinished);
                }
                return Ok(CodecProgress { consumed: 0, produced: 0, finished: true });
            }
            let (mut in_pos, mut out_pos) = (0usize, 0usize);
            loop {
                match self.state {
                    WrapperEncState::Header => {
                        if !emit_fixed(hdr, &mut self.buf_pos, output, &mut out_pos) {
                            return Ok(CodecProgress { consumed: in_pos, produced: out_pos, finished: false });
                        }
                        self.buf_pos = 0;
                        self.state = WrapperEncState::Body;
                    }
                    WrapperEncState::Body => {
                        let p = self.deflate.process(&input[in_pos..], &mut output[out_pos..], is_eof)?;
                        if p.consumed > 0 {
                            trl_state.on_consumed(&input[in_pos..in_pos + p.consumed]);
                            in_pos += p.consumed;
                        }
                        out_pos += p.produced;
                        if p.finished {
                            self.buf_pos = 0;
                            self.state = WrapperEncState::Trailer;
                        } else {
                            return Ok(CodecProgress { consumed: in_pos, produced: out_pos, finished: false });
                        }
                    }
                    WrapperEncState::Trailer => {
                        let (trl, trl_len) = trl_state.finish();
                        if !emit_fixed(&trl[..trl_len], &mut self.buf_pos, output, &mut out_pos) {
                            return Ok(CodecProgress { consumed: in_pos, produced: out_pos, finished: false });
                        }
                        self.state = WrapperEncState::Done;
                        return Ok(CodecProgress { consumed: in_pos, produced: out_pos, finished: true });
                    }
                    WrapperEncState::Done => {
                        return Ok(CodecProgress { consumed: in_pos, produced: out_pos, finished: true });
                    }
                }
            }
        }
    }

    #[derive(Clone, Copy, Debug)]
    struct ZlibTrailer(u32);

    impl WrapperTrailer for ZlibTrailer {
        #[inline(always)]
        fn on_consumed(&mut self, chunk: &[u8]) {
            self.0 = adler32_update(self.0, chunk);
        }

        #[inline(always)]
        fn finish(&self) -> ([u8; 8], usize) {
            let b = self.0.to_be_bytes();
            ([b[0], b[1], b[2], b[3], 0, 0, 0, 0], 4)
        }
    }

    #[derive(Clone, Copy, Debug)]
    struct GzipTrailer {
        crc: u32,
        isize_mod: u32,
    }

    impl WrapperTrailer for GzipTrailer {
        #[inline(always)]
        fn on_consumed(&mut self, chunk: &[u8]) {
            self.crc = crc32_update(self.crc, chunk);
            self.isize_mod = self.isize_mod.wrapping_add(chunk.len() as u32);
        }

        #[inline(always)]
        fn finish(&self) -> ([u8; 8], usize) {
            let c = self.crc.to_le_bytes();
            let l = self.isize_mod.to_le_bytes();
            ([c[0], c[1], c[2], c[3], l[0], l[1], l[2], l[3]], 8)
        }
    }

    /// Pure-Rust, zero-dependency streaming RFC 1950 zlib encoder implementing [`StreamCodec`].
    #[derive(Clone, Debug)]
    pub struct ZlibEncoder {
        core: WrapperEncCore,
        trailer: ZlibTrailer,
    }

    impl Default for ZlibEncoder {
        #[inline]
        fn default() -> Self {
            Self::new()
        }
    }

    impl ZlibEncoder {
        /// Creates a new streaming RFC 1950 zlib encoder using [`CompressionLevel::Default`].
        #[inline]
        pub fn new() -> Self {
            Self::with_level(CompressionLevel::Default)
        }

        /// Creates a new streaming RFC 1950 zlib encoder with the given [`CompressionLevel`].
        #[inline]
        pub fn with_level(level: CompressionLevel) -> Self {
            Self { core: WrapperEncCore::with_level(level), trailer: ZlibTrailer(1) }
        }

        /// Returns the configured [`CompressionLevel`].
        #[inline(always)]
        pub const fn level(&self) -> CompressionLevel {
            self.core.deflate.level()
        }
    }

    impl StreamCodec for ZlibEncoder {
        fn process(&mut self, input: &[u8], output: &mut [u8], is_eof: bool) -> Result<CodecProgress, CE> {
            let hdr = [0x78u8, self.core.deflate.level().zlib_flg()];
            self.core.process(&hdr, input, output, is_eof, &mut self.trailer)
        }

        #[inline(always)]
        fn is_finished(&self) -> bool {
            self.core.is_finished()
        }

        fn reset(&mut self) {
            self.core.reset();
            self.trailer = ZlibTrailer(1);
        }
    }

    /// Pure-Rust, zero-dependency streaming RFC 1952 gzip encoder implementing [`StreamCodec`].
    #[derive(Clone, Debug)]
    pub struct GzipEncoder {
        core: WrapperEncCore,
        trailer: GzipTrailer,
    }

    impl Default for GzipEncoder {
        #[inline]
        fn default() -> Self {
            Self::new()
        }
    }

    impl GzipEncoder {
        /// Creates a new streaming RFC 1952 gzip encoder using [`CompressionLevel::Default`].
        #[inline]
        pub fn new() -> Self {
            Self::with_level(CompressionLevel::Default)
        }

        /// Creates a new streaming RFC 1952 gzip encoder with the given [`CompressionLevel`].
        #[inline]
        pub fn with_level(level: CompressionLevel) -> Self {
            Self { core: WrapperEncCore::with_level(level), trailer: GzipTrailer { crc: 0, isize_mod: 0 } }
        }

        /// Returns the configured [`CompressionLevel`].
        #[inline(always)]
        pub const fn level(&self) -> CompressionLevel {
            self.core.deflate.level()
        }
    }

    impl StreamCodec for GzipEncoder {
        fn process(&mut self, input: &[u8], output: &mut [u8], is_eof: bool) -> Result<CodecProgress, CE> {
            let hdr = [0x1Fu8, 0x8B, 8, 0, 0, 0, 0, 0, self.core.deflate.level().gzip_xfl(), 255];
            self.core.process(&hdr, input, output, is_eof, &mut self.trailer)
        }

        #[inline(always)]
        fn is_finished(&self) -> bool {
            self.core.is_finished()
        }

        fn reset(&mut self) {
            self.core.reset();
            self.trailer = GzipTrailer { crc: 0, isize_mod: 0 };
        }
    }
}

#[cfg(feature = "alloc")]
pub use deflate::{CompressionLevel, DeflateEncoder, GzipEncoder, ZlibEncoder};

#[cfg(feature = "std")]
mod std_io {
    use std::io::{self, ErrorKind, Read, Write};

    use super::{CodecError, StreamCodec};
    use crate::io::SpillBuf;

    const MAX_STALLED_INPUT_BYTES: usize = 64 * 1024;

    /// Streaming [`std::io::Write`] adapter applying any [`StreamCodec`] (such as [`crate::codec::GzipEncoder`]) to an underlying writer.
    #[derive(Debug)]
    pub struct CodecWriter<W, C, const BUF: usize = 8192> {
        writer: W,
        codec: C,
        out: alloc::vec::Vec<u8>,
    }

    impl<W, C, const BUF: usize> CodecWriter<W, C, BUF> {
        /// Wraps `writer` and `codec` into a streaming [`std::io::Write`] adapter (lazily allocates its output buffer on first write).
        #[inline(always)]
        pub const fn new(writer: W, codec: C) -> Self {
            Self { writer, codec, out: alloc::vec::Vec::new() }
        }

        /// Returns a shared reference to the underlying codec.
        #[inline(always)]
        pub const fn codec(&self) -> &C {
            &self.codec
        }

        /// Returns a mutable reference to the underlying codec.
        #[inline(always)]
        pub const fn codec_mut(&mut self) -> &mut C {
            &mut self.codec
        }

        /// Consumes this writer and returns the underlying `W` without finalizing the codec stream.
        #[inline]
        pub fn into_inner(self) -> W {
            self.writer
        }
    }

    impl<W: Write, C: StreamCodec, const BUF: usize> CodecWriter<W, C, BUF> {
        #[inline(always)]
        fn ensure_out(&mut self) {
            let cap = BUF.max(64);
            if self.out.len() != cap {
                self.out.resize(cap, 0);
            }
        }

        /// Finalizes the codec stream (flushing all pending compressed/decoded bytes and trailers), flushes the underlying writer, and returns `W`.
        pub fn finish(mut self) -> io::Result<W> {
            self.ensure_out();
            loop {
                let p = self.codec.process(&[], &mut self.out, true).map_err(|e: CodecError| io::Error::new(ErrorKind::InvalidData, e))?;
                if p.produced > 0 {
                    self.writer.write_all(&self.out[..p.produced])?;
                }
                if p.finished {
                    self.writer.flush()?;
                    return Ok(self.writer);
                }
                if p.produced == 0 {
                    return Err(io::Error::new(ErrorKind::UnexpectedEof, CodecError::UnexpectedEof));
                }
            }
        }
    }

    impl<W: Write, C: StreamCodec, const BUF: usize> Write for CodecWriter<W, C, BUF> {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            if buf.is_empty() {
                return Ok(0);
            }
            self.ensure_out();
            loop {
                let p = self.codec.process(buf, &mut self.out, false).map_err(|e: CodecError| io::Error::new(ErrorKind::InvalidData, e))?;
                if p.produced > 0 {
                    self.writer.write_all(&self.out[..p.produced])?;
                }
                if p.consumed > 0 {
                    return Ok(p.consumed);
                }
                if p.produced == 0 {
                    return Err(io::Error::new(ErrorKind::WriteZero, CodecError::AlreadyFinished));
                }
            }
        }

        #[inline]
        fn flush(&mut self) -> io::Result<()> {
            self.writer.flush()
        }
    }

    /// Streaming [`std::io::Read`] adapter applying any [`StreamCodec`] (such as `BoundedDecoder<GzipDecoder>`) to an underlying reader.
    #[derive(Debug)]
    pub struct CodecReader<R, C, const BUF: usize = 8192> {
        reader: R,
        codec: C,
        buf: SpillBuf<BUF>,
        eof: bool,
        trailing_checked: bool,
    }

    impl<R, C, const BUF: usize> CodecReader<R, C, BUF> {
        /// Wraps `reader` and `codec` into a streaming [`std::io::Read`] adapter (lazily allocates its read buffer on first read).
        #[inline(always)]
        pub const fn new(reader: R, codec: C) -> Self {
            Self { reader, codec, buf: SpillBuf::new(), eof: false, trailing_checked: false }
        }

        /// Returns a shared reference to the underlying codec.
        #[inline(always)]
        pub const fn codec(&self) -> &C {
            &self.codec
        }

        /// Returns a mutable reference to the underlying codec.
        #[inline(always)]
        pub const fn codec_mut(&mut self) -> &mut C {
            &mut self.codec
        }

        /// Consumes this reader and returns the underlying `R`.
        #[inline]
        pub fn into_inner(self) -> R {
            self.reader
        }
    }

    impl<R: Read, C: StreamCodec, const BUF: usize> CodecReader<R, C, BUF> {
        #[inline]
        fn refill(&mut self) -> io::Result<bool> {
            let cap = BUF.max(64).max(MAX_STALLED_INPUT_BYTES);
            self.buf.refill_state(&mut self.reader, &mut self.eof, cap, |e| e, || io::Error::new(ErrorKind::InvalidData, CodecError::InvalidData))
        }

        fn check_trailing_eof(&mut self) -> io::Result<()> {
            if self.trailing_checked {
                return Ok(());
            }
            self.trailing_checked = true;
            if !self.buf.is_empty() {
                return Err(io::Error::new(ErrorKind::InvalidData, CodecError::InvalidData));
            }
            if !self.eof {
                let mut probe = [0u8; 1];
                loop {
                    match self.reader.read(&mut probe) {
                        Ok(0) => {
                            self.eof = true;
                            break;
                        }
                        Ok(_) => return Err(io::Error::new(ErrorKind::InvalidData, CodecError::InvalidData)),
                        Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                        Err(e) => return Err(e),
                    }
                }
            }
            Ok(())
        }
    }

    impl<R: Read, C: StreamCodec, const BUF: usize> Read for CodecReader<R, C, BUF> {
        fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
            if out.is_empty() {
                return Ok(0);
            }
            if self.codec.is_finished() {
                self.check_trailing_eof()?;
                return Ok(0);
            }
            loop {
                self.buf.maybe_reset();
                if self.buf.is_empty() && !self.eof {
                    let _ = self.refill()?;
                }
                let p = self.codec.process(self.buf.buffered(), out, self.eof).map_err(|e: CodecError| io::Error::new(ErrorKind::InvalidData, e))?;
                self.buf.advance(p.consumed, true);
                if p.produced > 0 {
                    return Ok(p.produced);
                }
                if p.finished {
                    self.check_trailing_eof()?;
                    return Ok(0);
                }
                if p.consumed == 0 {
                    if self.eof {
                        return Err(io::Error::new(ErrorKind::UnexpectedEof, CodecError::UnexpectedEof));
                    }
                    let _ = self.refill()?;
                }
            }
        }

        fn read_to_end(&mut self, out: &mut alloc::vec::Vec<u8>) -> io::Result<usize> {
            if self.codec.is_finished() {
                self.check_trailing_eof()?;
                return Ok(0);
            }
            let start = out.len();
            let mut written = start;
            let mut chunk = BUF.max(4096);
            let max_chunk = BUF.max(64 * 1024);
            loop {
                self.buf.maybe_reset();
                if self.buf.is_empty()
                    && !self.eof
                    && let Err(e) = self.refill()
                {
                    out.truncate(written);
                    return Err(e);
                }
                if out.len() - written < chunk {
                    out.resize(written + chunk, 0);
                }
                match self.codec.process(self.buf.buffered(), &mut out[written..], self.eof) {
                    Ok(p) => {
                        written += p.produced;
                        self.buf.advance(p.consumed, true);
                        if p.produced >= chunk && chunk < max_chunk {
                            chunk = (chunk * 2).min(max_chunk);
                        }
                        if p.finished {
                            out.truncate(written);
                            self.check_trailing_eof()?;
                            return Ok(written - start);
                        }
                        if p.produced == 0 && p.consumed == 0 {
                            if self.eof {
                                out.truncate(written);
                                return Err(io::Error::new(ErrorKind::UnexpectedEof, CodecError::UnexpectedEof));
                            }
                            if let Err(e) = self.refill() {
                                out.truncate(written);
                                return Err(e);
                            }
                        }
                    }
                    Err(e) => {
                        out.truncate(written);
                        return Err(io::Error::new(ErrorKind::InvalidData, e));
                    }
                }
            }
        }
    }
}

#[cfg(feature = "std")]
pub use std_io::{CodecReader, CodecWriter};
