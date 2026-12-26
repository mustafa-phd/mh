//! Streaming compression/decompression codec interfaces with built-in decompression-bomb guards and pure-Rust RFC 1951/1950/1952 decoders.
//!
//! ```rust
//! use marbhttp_body::codec::{BoundedDecoder, DecompressionGuardConfig, IdentityCodec, StreamCodec};
//! let mut dec = BoundedDecoder::new(IdentityCodec::new(), DecompressionGuardConfig::new().with_max_output_bytes(64));
//! let mut out = [0u8; 16];
//! let p = dec.process(b"hello", &mut out, true).unwrap();
//! assert_eq!((&out[..p.produced], p.finished), (b"hello".as_slice(), true));
//! ```

use marbhttp_header_secure::bail_if;

define_body_error!(#[doc = "Errors returned by streaming compression/decompression codecs and decompression-bomb guards."] CodecError {
    DecompressedTooLarge => "decompressed output exceeds maximum byte limit", ExpansionRatioExceeded => "decompression expansion ratio exceeds security limit",
    InvalidData => "corrupt or invalid compressed stream", ChecksumMismatch => "compressed stream checksum mismatch",
    LengthMismatch => "gzip stream ISIZE length mismatch", UnexpectedEof => "compressed stream ended unexpectedly before trailer",
    UnsupportedMethod => "unsupported compression method or header flags", AlreadyFinished => "streaming codec already finished",
});
define_config_builders!(#[doc = "Security limits protecting streaming decoders against decompression bombs (zip bombs)."] DecompressionGuardConfig {
    max_output_bytes: u64 = 16 * 1024 * 1024 => with_max_output_bytes : "Maximum cumulative decompressed output bytes allowed (default: 16 MiB).",
    max_expansion_ratio: u32 = 100 => with_max_expansion_ratio : "Maximum output-to-input expansion ratio above `ratio_grace_bytes` (`0` disables ratio enforcement; default: 100).",
    ratio_grace_bytes: u64 = 16 * 1024 => with_ratio_grace_bytes : "Output byte threshold below which expansion ratio is not enforced (default: 16 KiB).",
});
type CE = CodecError;
impl From<core::convert::Infallible> for CodecError {
    #[inline(always)]
    fn from(never: core::convert::Infallible) -> Self {
        match never {}
    }
}
#[doc = "Progress returned by a single [`StreamCodec::process`] call."]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CodecProgress {
    #[doc = "Number of bytes consumed from the input slice."]
    pub consumed: usize,
    #[doc = "Number of bytes written into the output slice."]
    pub produced: usize,
    #[doc = "Whether the codec has cleanly reached end-of-stream."]
    pub finished: bool,
}
#[doc = "Byte-oriented streaming compression or decompression codec interface."]
pub trait StreamCodec {
    #[doc = "Processes as many bytes as possible from `input` into `output`, returning bytes consumed/produced and completion status."]
    fn process(&mut self, input: &[u8], output: &mut [u8], is_eof: bool) -> Result<CodecProgress, CE>;
    #[doc = "Returns `true` once the codec has cleanly finished its stream."]
    fn is_finished(&self) -> bool;
    #[doc = "Resets the codec to its initial state for reuse on a new stream."]
    fn reset(&mut self);
}
#[doc = "Stateful decompression-bomb guard enforcing both cumulative byte ceilings and expansion-ratio bounds."]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DecompressionGuard {
    config: DecompressionGuardConfig,
    in_bytes: u64,
    out_bytes: u64,
}
impl DecompressionGuard {
    #[doc = "Creates a new decompression guard enforcing `config`."]
    #[inline(always)]
    pub const fn new(config: DecompressionGuardConfig) -> Self {
        Self { config, in_bytes: 0, out_bytes: 0 }
    }
    #[doc = "Resets byte counters while preserving configuration."]
    #[inline(always)]
    pub fn reset(&mut self) {
        (self.in_bytes, self.out_bytes) = (0, 0);
    }
    #[doc = "Returns a copy of the guard's configuration."]
    #[inline(always)]
    pub const fn config(&self) -> DecompressionGuardConfig {
        self.config
    }
    #[doc = "Returns cumulative compressed input bytes recorded so far."]
    #[inline(always)]
    pub const fn in_bytes(&self) -> u64 {
        self.in_bytes
    }
    #[doc = "Returns cumulative decompressed output bytes recorded so far."]
    #[inline(always)]
    pub const fn out_bytes(&self) -> u64 {
        self.out_bytes
    }
    #[doc = "Records `consumed` input bytes and `produced` output bytes, returning an error if any limit is exceeded."]
    #[inline]
    pub fn record(&mut self, consumed: usize, produced: usize) -> Result<(), CE> {
        (self.in_bytes, self.out_bytes) = (self.in_bytes.saturating_add(consumed as u64), self.out_bytes.saturating_add(produced as u64));
        bail_if!(self.out_bytes > self.config.max_output_bytes, CE::DecompressedTooLarge);
        if self.config.max_expansion_ratio > 0 && self.out_bytes > self.config.ratio_grace_bytes {
            bail_if!(self.out_bytes > self.in_bytes.max(1).saturating_mul(self.config.max_expansion_ratio as u64).saturating_add(self.config.ratio_grace_bytes), CE::ExpansionRatioExceeded);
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
#[doc = "Zero-cost pass-through [`StreamCodec`] copying input bytes directly to output."]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IdentityCodec {
    finished: bool,
}
impl IdentityCodec {
    #[doc = "Creates a new identity codec."]
    #[inline(always)]
    pub const fn new() -> Self {
        Self { finished: false }
    }
}
impl StreamCodec for IdentityCodec {
    #[inline]
    fn process(&mut self, input: &[u8], output: &mut [u8], is_eof: bool) -> Result<CodecProgress, CE> {
        if self.finished {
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
#[doc = "Wraps any [`StreamCodec`] with a [`DecompressionGuard`] enforcing cumulative output and expansion-ratio limits."]
#[derive(Clone, Debug)]
pub struct BoundedDecoder<C> {
    inner: C,
    guard: DecompressionGuard,
}
impl<C> BoundedDecoder<C> {
    #[doc = "Wraps `inner` with a decompression guard enforcing `config`."]
    #[inline(always)]
    pub const fn new(inner: C, config: DecompressionGuardConfig) -> Self {
        Self { inner, guard: DecompressionGuard::new(config) }
    }
    #[doc = "Returns a shared reference to the inner codec."]
    #[inline(always)]
    pub const fn inner(&self) -> &C {
        &self.inner
    }
    #[doc = "Returns a mutable reference to the inner codec."]
    #[inline(always)]
    pub const fn inner_mut(&mut self) -> &mut C {
        &mut self.inner
    }
    #[doc = "Returns a shared reference to the [`DecompressionGuard`]."]
    #[inline(always)]
    pub const fn guard(&self) -> &DecompressionGuard {
        &self.guard
    }
    #[doc = "Consumes this wrapper and returns the inner codec."]
    #[inline]
    pub fn into_inner(self) -> C {
        self.inner
    }
}
impl<C: StreamCodec> StreamCodec for BoundedDecoder<C> {
    #[inline]
    fn process(&mut self, input: &[u8], output: &mut [u8], is_eof: bool) -> Result<CodecProgress, CE> {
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
const CRC32_TABLE: [u32; 256] = {
    let (mut t, mut i) = ([0u32; 256], 0usize);
    while i < 256 {
        let (mut c, mut k) = (i as u32, 0);
        while k < 8 {
            c = if (c & 1) != 0 { 0xEDB8_8320 ^ (c >> 1) } else { c >> 1 };
            k += 1;
        }
        t[i] = c;
        i += 1;
    }
    t
};
#[doc = "Updates a running ISO 3309 / RFC 1952 IEEE CRC-32 checksum (pass `0` initially)."]
#[inline]
pub fn crc32_update(crc: u32, data: &[u8]) -> u32 {
    let mut c = !crc;
    for &b in data {
        c = CRC32_TABLE[((c ^ b as u32) & 0xFF) as usize] ^ (c >> 8);
    }
    !c
}
#[doc = "Updates a running RFC 1950 Adler-32 checksum (pass `1` initially)."]
#[inline]
pub fn adler32_update(adler: u32, data: &[u8]) -> u32 {
    const MOD: u32 = 65521;
    let (mut s1, mut s2) = (adler & 0xFFFF, (adler >> 16) & 0xFFFF);
    for chunk in data.chunks(5552) {
        for &b in chunk {
            s1 += b as u32;
            s2 += s1;
        }
        s1 %= MOD;
        s2 %= MOD;
    }
    (s2 << 16) | s1
}

#[cfg(feature = "alloc")]
mod inflate {
    use super::{adler32_update, crc32_update, CodecError as CE, CodecProgress, StreamCodec};
    use crate::body::{Body, BodyFrame};
    use crate::SizeHint;
    use alloc::vec::Vec;
    use marbhttp_header_secure::bail_if;

    const WIN_SIZE: usize = 32768;
    const WIN_MASK: usize = WIN_SIZE - 1;
    const FAST_BITS: usize = 9;
    const FAST_SIZE: usize = 1 << FAST_BITS;
    const FAST_MASK: u64 = (FAST_SIZE as u64) - 1;
    const CL_ORDER: [usize; 19] = [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15];
    const LEN_BASE: [u16; 29] = [3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258];
    const LEN_EXTRA: [u8; 29] = [0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0];
    const DIST_BASE: [u16; 30] = [1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577];
    const DIST_EXTRA: [u8; 30] = [0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13];
    #[inline(always)]
    const fn bit_rev(mut v: u16, bits: usize) -> usize {
        let (mut r, mut i) = (0usize, 0);
        while i < bits {
            r = (r << 1) | ((v & 1) as usize);
            v >>= 1;
            i += 1;
        }
        r
    }
    #[inline(always)]
    fn fill_fixed(buf: &mut [u8], buf_len: &mut u8, target: usize, input: &[u8], in_pos: &mut usize) -> bool {
        let len = *buf_len as usize;
        let take = (target - len).min(input.len() - *in_pos);
        buf[len..len + take].copy_from_slice(&input[*in_pos..*in_pos + take]);
        (*buf_len, *in_pos) = ((len + take) as u8, *in_pos + take);
        (*buf_len as usize) >= target
    }
    #[inline(always)]
    fn finish_step(res: Result<bool, CE>, is_eof: bool, in_pos: usize, in_len: usize, out_pos: usize, latch: impl FnOnce(CE)) -> Result<CodecProgress, CE> {
        match res {
            Ok(finished) => {
                if !finished && is_eof && in_pos == in_len && out_pos == 0 {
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
                    let (entry, step, mut p) = (((l as u16) << 10) | (sym as u16), 1usize << l, bit_rev(c, l));
                    while p < FAST_SIZE {
                        self.fast[p] = entry;
                        p += step;
                    }
                }
            }
            Ok(())
        }
        #[inline]
        fn decode(&self, bits: u64, nbits: u8) -> Result<Option<(u16, u8)>, CE> {
            bail_if!(self.max_bits == 0, CE::InvalidData);
            let entry = self.fast[(bits & FAST_MASK) as usize];
            if entry != 0 {
                let len = (entry >> 10) as u8;
                return Ok((nbits >= len).then_some((entry & 0x3FF, len)));
            }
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
    #[doc = "Pure-Rust, zero-dependency streaming RFC 1951 DEFLATE decoder implementing [`StreamCodec`]."]
    #[derive(Clone, Debug)]
    pub struct DeflateDecoder {
        state: InfState,
        bfinal: bool,
        bits: u64,
        nbits: u8,
        stored_rem: u16,
        hlit: usize,
        hdist: usize,
        hclen: usize,
        cl_idx: usize,
        cl_lens: [u8; 19],
        code_lens: [u8; 320],
        lit_tab: HuffTable,
        dist_tab: HuffTable,
        cl_tab: HuffTable,
        window: Vec<u8>,
        win_pos: usize,
        win_filled: usize,
    }
    impl Default for DeflateDecoder {
        #[inline]
        fn default() -> Self {
            Self::new()
        }
    }
    impl DeflateDecoder {
        #[doc = "Creates a new streaming RFC 1951 DEFLATE decoder (lazily allocates its 32 KiB sliding window on first use)."]
        #[inline]
        pub fn new() -> Self {
            Self {
                state: InfState::BlockHeader,
                bfinal: false,
                bits: 0,
                nbits: 0,
                stored_rem: 0,
                hlit: 0,
                hdist: 0,
                hclen: 0,
                cl_idx: 0,
                cl_lens: [0; 19],
                code_lens: [0; 320],
                lit_tab: HuffTable::empty(),
                dist_tab: HuffTable::empty(),
                cl_tab: HuffTable::empty(),
                window: Vec::new(),
                win_pos: 0,
                win_filled: 0,
            }
        }
        #[inline(always)]
        fn ensure_window(&mut self) {
            if self.window.len() != WIN_SIZE {
                self.window.resize(WIN_SIZE, 0);
            }
        }
        #[inline(always)]
        fn refill(&mut self, input: &[u8], in_pos: &mut usize) {
            while self.nbits <= 56 && *in_pos < input.len() {
                self.bits |= u64::from(input[*in_pos]) << self.nbits;
                self.nbits += 8;
                *in_pos += 1;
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
        #[inline(always)]
        fn push_byte(&mut self, b: u8, output: &mut [u8], out_pos: &mut usize) {
            self.window[self.win_pos] = b;
            self.win_pos = (self.win_pos + 1) & WIN_MASK;
            if self.win_filled < WIN_SIZE {
                self.win_filled += 1;
            }
            output[*out_pos] = b;
            *out_pos += 1;
        }
        fn build_fixed_tables(&mut self) -> Result<(), CE> {
            let mut lit = [8u8; 288];
            lit[144..256].fill(9);
            lit[256..280].fill(7);
            self.lit_tab.build(&lit, false)?;
            self.dist_tab.build(&[5u8; 32], true)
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
    }
    impl StreamCodec for DeflateDecoder {
        fn process(&mut self, input: &[u8], output: &mut [u8], is_eof: bool) -> Result<CodecProgress, CE> {
            if let InfState::Errored(e) = self.state {
                return Err(e);
            } else if matches!(self.state, InfState::Done) {
                return Ok(CodecProgress { consumed: 0, produced: 0, finished: true });
            }
            self.ensure_window();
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
                                self.build_fixed_tables()?;
                                self.state = InfState::HuffLitLen;
                            }
                            2 => self.state = InfState::DynHeader,
                            _ => return Err(CE::InvalidData),
                        }
                    }
                    InfState::StoredLen => {
                        self.refill(input, &mut in_pos);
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
                    }
                    InfState::StoredData => {
                        while self.stored_rem > 0 && out_pos < output.len() {
                            if self.nbits >= 8 {
                                let b = (self.bits & 0xFF) as u8;
                                self.bits >>= 8;
                                self.nbits -= 8;
                                self.push_byte(b, output, &mut out_pos);
                                self.stored_rem -= 1;
                            } else if in_pos < input.len() {
                                let av = (input.len() - in_pos).min(output.len() - out_pos).min(self.stored_rem as usize);
                                for &b in &input[in_pos..in_pos + av] {
                                    self.push_byte(b, output, &mut out_pos);
                                }
                                in_pos += av;
                                self.stored_rem -= av as u16;
                            } else {
                                return Ok(false);
                            }
                        }
                        if self.stored_rem == 0 {
                            self.state = if self.bfinal { InfState::Done } else { InfState::BlockHeader };
                        } else {
                            return Ok(false);
                        }
                    }
                    InfState::DynHeader => {
                        self.refill(input, &mut in_pos);
                        let Some(v) = self.take_bits(14) else {
                            return Ok(false);
                        };
                        (self.hlit, self.hdist, self.hclen) = ((v & 0x1F) as usize + 257, ((v >> 5) & 0x1F) as usize + 1, ((v >> 10) & 0x0F) as usize + 4);
                        bail_if!(self.hlit > 286 || self.hdist > 30, CE::InvalidData);
                        (self.cl_lens, self.cl_idx, self.state) = ([0; 19], 0, InfState::DynCodeLens);
                    }
                    InfState::DynCodeLens => {
                        while self.cl_idx < self.hclen {
                            self.refill(input, &mut in_pos);
                            let Some(v) = self.take_bits(3) else {
                                return Ok(false);
                            };
                            self.cl_lens[CL_ORDER[self.cl_idx]] = v as u8;
                            self.cl_idx += 1;
                        }
                        self.cl_tab.build(&self.cl_lens, false)?;
                        (self.cl_idx, self.state) = (0, InfState::DynLengths);
                    }
                    InfState::DynLengths => {
                        let total = self.hlit + self.hdist;
                        while self.cl_idx < total {
                            self.refill(input, &mut in_pos);
                            let Some((sym, bu)) = self.cl_tab.decode(self.bits, self.nbits)? else {
                                return Ok(false);
                            };
                            if sym <= 15 {
                                self.bits >>= bu;
                                self.nbits -= bu;
                                self.code_lens[self.cl_idx] = sym as u8;
                                self.cl_idx += 1;
                            } else {
                                let (eb, base, val) = match sym {
                                    16 => {
                                        bail_if!(self.cl_idx == 0, CE::InvalidData);
                                        (2u8, 3usize, self.code_lens[self.cl_idx - 1])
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
                                bail_if!(self.cl_idx + rep > total, CE::InvalidData);
                                self.code_lens[self.cl_idx..self.cl_idx + rep].fill(val);
                                self.cl_idx += rep;
                            }
                        }
                        bail_if!(self.code_lens[256] == 0, CE::InvalidData);
                        self.lit_tab.build(&self.code_lens[..self.hlit], false)?;
                        self.dist_tab.build(&self.code_lens[self.hlit..total], true)?;
                        self.state = InfState::HuffLitLen;
                    }
                    InfState::HuffLitLen => {
                        self.refill(input, &mut in_pos);
                        let Some((sym, bu)) = self.lit_tab.decode(self.bits, self.nbits)? else {
                            return Ok(false);
                        };
                        if sym < 256 {
                            if out_pos >= output.len() {
                                return Ok(false);
                            }
                            self.bits >>= bu;
                            self.nbits -= bu;
                            self.push_byte(sym as u8, output, &mut out_pos);
                        } else if sym == 256 {
                            self.bits >>= bu;
                            self.nbits -= bu;
                            self.state = if self.bfinal { InfState::Done } else { InfState::BlockHeader };
                        } else if sym <= 285 {
                            self.bits >>= bu;
                            self.nbits -= bu;
                            let idx = (sym - 257) as usize;
                            let (b, e) = (LEN_BASE[idx], LEN_EXTRA[idx]);
                            self.state = if e == 0 { InfState::HuffDist(b) } else { InfState::HuffLenExtra(b, e) };
                        } else {
                            return Err(CE::InvalidData);
                        }
                    }
                    InfState::HuffLenExtra(base, extra) => {
                        self.refill(input, &mut in_pos);
                        let Some(v) = self.take_bits(extra) else {
                            return Ok(false);
                        };
                        self.state = InfState::HuffDist(base + v as u16);
                    }
                    InfState::HuffDist(len) => {
                        self.refill(input, &mut in_pos);
                        let Some((sym, bu)) = self.dist_tab.decode(self.bits, self.nbits)? else {
                            return Ok(false);
                        };
                        bail_if!(sym >= 30, CE::InvalidData);
                        self.bits >>= bu;
                        self.nbits -= bu;
                        let (db, de) = (DIST_BASE[sym as usize], DIST_EXTRA[sym as usize]);
                        self.state = if de == 0 {
                            bail_if!(usize::from(db) > self.win_filled, CE::InvalidData);
                            InfState::Copy(len, db)
                        } else {
                            InfState::HuffDistExtra(len, db, de)
                        };
                    }
                    InfState::HuffDistExtra(len, db, de) => {
                        self.refill(input, &mut in_pos);
                        let Some(v) = self.take_bits(de) else {
                            return Ok(false);
                        };
                        let dist = db + v as u16;
                        bail_if!(usize::from(dist) > self.win_filled, CE::InvalidData);
                        self.state = InfState::Copy(len, dist);
                    }
                    InfState::Copy(mut rem, dist) => {
                        let d = usize::from(dist);
                        while rem > 0 && out_pos < output.len() {
                            let b = self.window[self.win_pos.wrapping_sub(d) & WIN_MASK];
                            self.push_byte(b, output, &mut out_pos);
                            rem -= 1;
                        }
                        if rem == 0 {
                            self.state = InfState::HuffLitLen;
                        } else {
                            self.state = InfState::Copy(rem, dist);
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
            finish_step(res, is_eof, in_pos, input.len(), out_pos, |e| self.state = InfState::Errored(e))
        }
        #[inline(always)]
        fn is_finished(&self) -> bool {
            matches!(self.state, InfState::Done)
        }
        fn reset(&mut self) {
            (self.state, self.bfinal, self.bits, self.nbits, self.stored_rem, self.win_pos, self.win_filled) = (InfState::BlockHeader, false, 0, 0, 0, 0, 0);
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
    #[doc = "Pure-Rust, zero-dependency streaming RFC 1950 zlib decoder implementing [`StreamCodec`]."]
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
        #[doc = "Creates a new streaming RFC 1950 zlib decoder."]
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
                        self.state = ZlibState::Done;
                        return Ok(true);
                    }
                    ZlibState::Done => return Ok(true),
                    ZlibState::Errored(e) => return Err(e),
                }
            })();
            finish_step(res, is_eof, in_pos, input.len(), out_pos, |e| self.state = ZlibState::Errored(e))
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
        Done,
        Errored(CE),
    }
    #[doc = "Pure-Rust, zero-dependency streaming RFC 1952 gzip decoder implementing [`StreamCodec`]."]
    #[derive(Clone, Debug)]
    pub struct GzipDecoder {
        state: GzipState,
        deflate: DeflateDecoder,
        buf: [u8; 10],
        buf_len: u8,
        flg: u8,
        skip_rem: u16,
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
        #[doc = "Creates a new streaming RFC 1952 gzip decoder."]
        #[inline]
        pub fn new() -> Self {
            Self { state: GzipState::Header, deflate: DeflateDecoder::new(), buf: [0; 10], buf_len: 0, flg: 0, skip_rem: 0, crc: 0, isize_mod: 0 }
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
    }
    impl StreamCodec for GzipDecoder {
        fn process(&mut self, input: &[u8], output: &mut [u8], is_eof: bool) -> Result<CodecProgress, CE> {
            if let GzipState::Errored(e) = self.state {
                return Err(e);
            } else if matches!(self.state, GzipState::Done) {
                return Ok(CodecProgress { consumed: 0, produced: 0, finished: true });
            }
            let (mut in_pos, mut out_pos) = (0usize, 0usize);
            let res: Result<bool, CE> = (|| loop {
                match self.state {
                    GzipState::Header => {
                        if !fill_fixed(&mut self.buf, &mut self.buf_len, 10, input, &mut in_pos) {
                            return Ok(false);
                        }
                        bail_if!(self.buf[0] != 0x1F || self.buf[1] != 0x8B, CE::InvalidData);
                        bail_if!(self.buf[2] != 8 || (self.buf[3] & 0xE0) != 0, CE::UnsupportedMethod);
                        (self.flg, self.buf_len) = (self.buf[3], 0);
                        self.state = self.next_hdr_state(GzipState::Header);
                    }
                    GzipState::ExtraLen => {
                        if !fill_fixed(&mut self.buf, &mut self.buf_len, 2, input, &mut in_pos) {
                            return Ok(false);
                        }
                        (self.skip_rem, self.buf_len, self.state) = (u16::from_le_bytes([self.buf[0], self.buf[1]]), 0, GzipState::ExtraData);
                    }
                    GzipState::ExtraData => {
                        let take = (self.skip_rem as usize).min(input.len() - in_pos);
                        in_pos += take;
                        self.skip_rem -= take as u16;
                        if self.skip_rem > 0 {
                            return Ok(false);
                        }
                        self.state = self.next_hdr_state(GzipState::ExtraData);
                    }
                    GzipState::Fname | GzipState::Fcomment => {
                        let cur = self.state;
                        if let Some(nul) = crate::find_byte_simd(&input[in_pos..], 0) {
                            in_pos += nul + 1;
                            self.state = self.next_hdr_state(cur);
                        } else {
                            in_pos = input.len();
                            return Ok(false);
                        }
                    }
                    GzipState::Fhcrc => {
                        if !fill_fixed(&mut self.buf, &mut self.buf_len, 2, input, &mut in_pos) {
                            return Ok(false);
                        }
                        (self.buf_len, self.state) = (0, GzipState::Body);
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
                        self.state = GzipState::Done;
                        return Ok(true);
                    }
                    GzipState::Done => return Ok(true),
                    GzipState::Errored(e) => return Err(e),
                }
            })();
            finish_step(res, is_eof, in_pos, input.len(), out_pos, |e| self.state = GzipState::Errored(e))
        }
        #[inline(always)]
        fn is_finished(&self) -> bool {
            matches!(self.state, GzipState::Done)
        }
        fn reset(&mut self) {
            self.state = GzipState::Header;
            self.deflate.reset();
            (self.buf_len, self.flg, self.skip_rem, self.crc, self.isize_mod) = (0, 0, 0, 0, 0);
        }
    }
    #[doc = "Streaming [`Body`] adapter applying any [`StreamCodec`] (such as `BoundedDecoder<GzipDecoder>`) to an inner body."]
    #[derive(Debug)]
    pub struct CodecBody<B: Body, C, const OUT: usize = 8192> {
        inner: B,
        codec: C,
        pending_in: Vec<u8>,
        in_pos: usize,
        pending_trailers: Option<B::Trailers>,
        inner_eof: bool,
        done: bool,
    }
    impl<B: Body, C, const OUT: usize> CodecBody<B, C, OUT> {
        #[doc = "Wraps `inner` and `codec` into a streaming [`Body`] adapter."]
        #[inline]
        pub fn new(inner: B, codec: C) -> Self {
            Self { inner, codec, pending_in: Vec::new(), in_pos: 0, pending_trailers: None, inner_eof: false, done: false }
        }
        #[doc = "Returns a shared reference to the underlying body."]
        #[inline(always)]
        pub const fn inner(&self) -> &B {
            &self.inner
        }
        #[doc = "Returns a shared reference to the codec."]
        #[inline(always)]
        pub const fn codec(&self) -> &C {
            &self.codec
        }
        #[doc = "Consumes this adapter and returns the underlying body and codec."]
        #[inline]
        pub fn into_parts(self) -> (B, C) {
            (self.inner, self.codec)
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
            let mut out = alloc::vec![0u8; OUT.max(64)];
            loop {
                if self.in_pos >= self.pending_in.len() && !self.inner_eof {
                    self.pending_in.clear();
                    self.in_pos = 0;
                    match self.inner.next_frame() {
                        Ok(Some(BodyFrame::Data(d))) => {
                            let s = d.as_ref();
                            if !s.is_empty() {
                                self.pending_in.extend_from_slice(s);
                            }
                        }
                        Ok(Some(BodyFrame::Trailers(t))) => {
                            self.pending_trailers = Some(t);
                            self.inner_eof = true;
                        }
                        Err(e) => {
                            self.done = true;
                            return Err(e.into());
                        }
                        Ok(None) => self.inner_eof = true,
                    }
                }
                let p = match self.codec.process(&self.pending_in[self.in_pos..], &mut out, self.inner_eof) {
                    Ok(p) => p,
                    Err(e) => {
                        self.done = true;
                        return Err(e);
                    }
                };
                self.in_pos += p.consumed;
                if p.produced > 0 {
                    out.truncate(p.produced);
                    if p.finished && self.pending_trailers.is_none() {
                        self.done = true;
                    }
                    return Ok(Some(BodyFrame::Data(out)));
                } else if p.finished {
                    self.done = true;
                    return Ok(self.pending_trailers.take().map(BodyFrame::Trailers));
                } else if p.consumed == 0 && self.inner_eof {
                    self.done = true;
                    return Err(CE::UnexpectedEof);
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

#[cfg(feature = "std")]
mod std_io {
    use super::{CodecError, StreamCodec};
    #[doc = "Streaming [`std::io::Read`] adapter applying any [`StreamCodec`] (such as `BoundedDecoder<GzipDecoder>`) to an underlying reader."]
    #[derive(Debug)]
    pub struct CodecReader<R, C, const BUF: usize = 8192> {
        reader: R,
        codec: C,
        buf: alloc::vec::Vec<u8>,
        pos: usize,
        eof: bool,
    }
    impl<R, C, const BUF: usize> CodecReader<R, C, BUF> {
        #[doc = "Wraps `reader` and `codec` into a streaming [`std::io::Read`] adapter (lazily allocates its read buffer on first read)."]
        #[inline(always)]
        pub const fn new(reader: R, codec: C) -> Self {
            Self { reader, codec, buf: alloc::vec::Vec::new(), pos: 0, eof: false }
        }
        #[doc = "Returns a shared reference to the underlying codec."]
        #[inline(always)]
        pub const fn codec(&self) -> &C {
            &self.codec
        }
        #[doc = "Returns a mutable reference to the underlying codec."]
        #[inline(always)]
        pub const fn codec_mut(&mut self) -> &mut C {
            &mut self.codec
        }
        #[doc = "Consumes this reader and returns the underlying `R`."]
        #[inline]
        pub fn into_inner(self) -> R {
            self.reader
        }
    }
    impl<R: std::io::Read, C: StreamCodec, const BUF: usize> CodecReader<R, C, BUF> {
        fn read_more(&mut self, cap: usize) -> std::io::Result<bool> {
            if self.pos >= self.buf.len() {
                self.buf.clear();
                self.pos = 0;
            } else if self.pos > 0 {
                let rem = self.buf.len() - self.pos;
                self.buf.copy_within(self.pos.., 0);
                self.buf.truncate(rem);
                self.pos = 0;
            }
            let old = self.buf.len();
            self.buf.resize(old + cap, 0);
            match self.reader.read(&mut self.buf[old..]) {
                Ok(0) => {
                    self.buf.truncate(old);
                    self.eof = true;
                    Ok(true)
                }
                Ok(n) => {
                    self.buf.truncate(old + n);
                    Ok(true)
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {
                    self.buf.truncate(old);
                    Ok(false)
                }
                Err(e) => {
                    self.buf.truncate(old);
                    Err(e)
                }
            }
        }
    }
    impl<R: std::io::Read, C: StreamCodec, const BUF: usize> std::io::Read for CodecReader<R, C, BUF> {
        fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
            if out.is_empty() || self.codec.is_finished() {
                return Ok(0);
            }
            let cap = BUF.max(64);
            loop {
                if self.pos >= self.buf.len() && !self.eof && !self.read_more(cap)? {
                    continue;
                }
                let p = self.codec.process(&self.buf[self.pos..], out, self.eof).map_err(|e: CodecError| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
                self.pos += p.consumed;
                if p.produced > 0 || p.finished {
                    return Ok(p.produced);
                }
                if p.consumed == 0 {
                    if self.eof {
                        return Err(std::io::Error::new(std::io::ErrorKind::UnexpectedEof, CodecError::UnexpectedEof));
                    }
                    if !self.read_more(cap)? {
                        continue;
                    }
                }
            }
        }
    }
}

#[cfg(feature = "std")]
pub use std_io::CodecReader;
