//! Pure-Rust, zero-dependency, `no_std`-compatible FIPS 180-4 SHA-256 and SHA-512 streaming hashers
//! and RFC 9530 HTTP `Content-Digest` / `Repr-Digest` body combinators and `std::io` adapters.
//!
//! ```rust
//! use marbhttp_body::digest::{BodyDigestHasher, DigestAlgorithms, Sha256};
//! use marbhttp_header_secure::digest::ContentDigest;
//!
//! let mut h = BodyDigestHasher::new(DigestAlgorithms::sha256());
//! h.update(b"hello");
//! let computed = h.finalize();
//! let mut buf = [0u8; 64];
//! let n = computed.format_sfv(&mut buf).unwrap();
//! let parsed = ContentDigest::parse(&buf[..n]).unwrap();
//! assert!(parsed.get(b"sha-256").is_some());
//! assert_eq!(computed.sha256(), Some(&Sha256::digest(b"hello")));
//! ```

#[cfg(feature = "alloc")]
use alloc::string::String;
#[cfg(feature = "alloc")]
use alloc::vec::Vec;

use marbhttp_header_secure::{
    base64,
    digest::{DigestError, WantContentDigest, WantReprDigest},
    ByteSink,
};

#[cfg(feature = "alloc")]
use crate::body::{Body, MergeTrailers, NextFrame, WithDeferredTrailers};
#[cfg(feature = "alloc")]
use crate::SizeHint;

use crate::codec::Aligned64;

const SHA256_INIT: [u32; 8] = [0x6a09_e667, 0xbb67_ae85, 0x3c6e_f372, 0xa54f_f53a, 0x510e_527f, 0x9b05_688c, 0x1f83_d9ab, 0x5be0_cd19];

static SHA256_K: Aligned64<[u32; 64]> = Aligned64([
    0x428a_2f98,
    0x7137_4491,
    0xb5c0_fbcf,
    0xe9b5_dba5,
    0x3956_c25b,
    0x59f1_11f1,
    0x923f_82a4,
    0xab1c_5ed5,
    0xd807_aa98,
    0x1283_5b01,
    0x2431_85be,
    0x550c_7dc3,
    0x72be_5d74,
    0x80de_b1fe,
    0x9bdc_06a7,
    0xc19b_f174,
    0xe49b_69c1,
    0xefbe_4786,
    0x0fc1_9dc6,
    0x240c_a1cc,
    0x2de9_2c6f,
    0x4a74_84aa,
    0x5cb0_a9dc,
    0x76f9_88da,
    0x983e_5152,
    0xa831_c66d,
    0xb003_27c8,
    0xbf59_7fc7,
    0xc6e0_0bf3,
    0xd5a7_9147,
    0x06ca_6351,
    0x1429_2967,
    0x27b7_0a85,
    0x2e1b_2138,
    0x4d2c_6dfc,
    0x5338_0d13,
    0x650a_7354,
    0x766a_0abb,
    0x81c2_c92e,
    0x9272_2c85,
    0xa2bf_e8a1,
    0xa81a_664b,
    0xc24b_8b70,
    0xc76c_51a3,
    0xd192_e819,
    0xd699_0624,
    0xf40e_3585,
    0x106a_a070,
    0x19a4_c116,
    0x1e37_6c08,
    0x2748_774c,
    0x34b0_bcb5,
    0x391c_0cb3,
    0x4ed8_aa4a,
    0x5b9c_ca4f,
    0x682e_6ff3,
    0x748f_82ee,
    0x78a5_636f,
    0x84c8_7814,
    0x8cc7_0208,
    0x90be_fffa,
    0xa450_6ceb,
    0xbef9_a3f7,
    0xc671_78f2,
]);

const SHA512_INIT: [u64; 8] = [0x6a09_e667_f3bc_c908, 0xbb67_ae85_84ca_a73b, 0x3c6e_f372_fe94_f82b, 0xa54f_f53a_5f1d_36f1, 0x510e_527f_ade6_82d1, 0x9b05_688c_2b3e_6c1f, 0x1f83_d9ab_fb41_bd6b, 0x5be0_cd19_137e_2179];

static SHA512_K: Aligned64<[u64; 80]> = Aligned64([
    0x428a_2f98_d728_ae22,
    0x7137_4491_23ef_65cd,
    0xb5c0_fbcf_ec4d_3b2f,
    0xe9b5_dba5_8189_dbbc,
    0x3956_c25b_f348_b538,
    0x59f1_11f1_b605_d019,
    0x923f_82a4_af19_4f9b,
    0xab1c_5ed5_da6d_8118,
    0xd807_aa98_a303_0242,
    0x1283_5b01_4570_6fbe,
    0x2431_85be_4ee4_b28c,
    0x550c_7dc3_d5ff_b4e2,
    0x72be_5d74_f27b_896f,
    0x80de_b1fe_3b16_96b1,
    0x9bdc_06a7_25c7_1235,
    0xc19b_f174_cf69_2694,
    0xe49b_69c1_9ef1_4ad2,
    0xefbe_4786_384f_25e3,
    0x0fc1_9dc6_8b8c_d5b5,
    0x240c_a1cc_77ac_9c65,
    0x2de9_2c6f_592b_0275,
    0x4a74_84aa_6ea6_e483,
    0x5cb0_a9dc_bd41_fbd4,
    0x76f9_88da_8311_53b5,
    0x983e_5152_ee66_dfab,
    0xa831_c66d_2db4_3210,
    0xb003_27c8_98fb_213f,
    0xbf59_7fc7_beef_0ee4,
    0xc6e0_0bf3_3da8_8fc2,
    0xd5a7_9147_930a_a725,
    0x06ca_6351_e003_826f,
    0x1429_2967_0a0e_6e70,
    0x27b7_0a85_46d2_2ffc,
    0x2e1b_2138_5c26_c926,
    0x4d2c_6dfc_5ac4_2aed,
    0x5338_0d13_9d95_b3df,
    0x650a_7354_8baf_63de,
    0x766a_0abb_3c77_b2a8,
    0x81c2_c92e_47ed_aee6,
    0x9272_2c85_1482_353b,
    0xa2bf_e8a1_4cf1_0364,
    0xa81a_664b_bc42_3001,
    0xc24b_8b70_d0f8_9791,
    0xc76c_51a3_0654_be30,
    0xd192_e819_d6ef_5218,
    0xd699_0624_5565_a910,
    0xf40e_3585_5771_202a,
    0x106a_a070_32bb_d1b8,
    0x19a4_c116_b8d2_d0c8,
    0x1e37_6c08_5141_ab53,
    0x2748_774c_df8e_eb99,
    0x34b0_bcb5_e19b_48a8,
    0x391c_0cb3_c5c9_5a63,
    0x4ed8_aa4a_e341_8acb,
    0x5b9c_ca4f_7763_e373,
    0x682e_6ff3_d6b2_b8a3,
    0x748f_82ee_5def_b2fc,
    0x78a5_636f_4317_2f60,
    0x84c8_7814_a1f0_ab72,
    0x8cc7_0208_1a64_39ec,
    0x90be_fffa_2363_1e28,
    0xa450_6ceb_de82_bde9,
    0xbef9_a3f7_b2c6_7915,
    0xc671_78f2_e372_532b,
    0xca27_3ece_ea26_619c,
    0xd186_b8c7_21c0_c207,
    0xeada_7dd6_cde0_eb1e,
    0xf57d_4f7f_ee6e_d178,
    0x06f0_67aa_7217_6fba,
    0x0a63_7dc5_a2c8_98a6,
    0x113f_9804_bef9_0dae,
    0x1b71_0b35_131c_471b,
    0x28db_77f5_2304_7d84,
    0x32ca_ab7b_40c7_2493,
    0x3c9e_be0a_15c9_bebc,
    0x431d_67c4_9c10_0d4c,
    0x4cc5_d4be_cb3e_42b6,
    0x597f_299c_fc65_7e2a,
    0x5fcb_6fab_3ad6_faec,
    0x6c44_198c_4a47_5817,
]);

#[inline]
fn update_blocks<const B: usize>(block: &mut [u8; B], block_len: &mut usize, mut data: &[u8], mut compress: impl FnMut(&[u8; B])) {
    if *block_len > 0 {
        let need = B - *block_len;
        if data.len() < need {
            block[*block_len..*block_len + data.len()].copy_from_slice(data);
            *block_len += data.len();
            return;
        }
        block[*block_len..B].copy_from_slice(&data[..need]);
        compress(block);
        *block_len = 0;
        data = &data[need..];
    }

    let (chunks, rem) = data.as_chunks::<B>();
    for chunk in chunks {
        compress(chunk);
    }
    if !rem.is_empty() {
        block[..rem.len()].copy_from_slice(rem);
        *block_len = rem.len();
    }
}

#[inline]
fn finalize_blocks<const B: usize, const PAD_LIMIT: usize>(block: &mut [u8; B], block_len: &mut usize, len_be: &[u8], mut compress: impl FnMut(&[u8; B])) {
    block[*block_len] = 0x80;
    *block_len += 1;

    if *block_len > PAD_LIMIT {
        block[*block_len..B].fill(0);
        compress(block);
        *block_len = 0;
    }
    block[*block_len..PAD_LIMIT].fill(0);
    block[PAD_LIMIT..B].copy_from_slice(len_be);
    compress(block);
}

/// Pure-safe, `no_std` FIPS 180-4 SHA-256 streaming hasher.
#[derive(Clone, Debug)]
pub struct Sha256 {
    state: [u32; 8],
    block: [u8; 64],
    block_len: usize,
    total_bytes: u64,
}

impl Default for Sha256 {
    #[inline(always)]
    fn default() -> Self {
        Self::new()
    }
}

impl Sha256 {
    /// Output digest size in bytes (`32`).
    pub const DIGEST_LEN: usize = 32;
    /// Internal compression block size in bytes (`64`).
    pub const BLOCK_LEN: usize = 64;

    /// Creates a new SHA-256 streaming hasher.
    #[inline(always)]
    pub const fn new() -> Self {
        Self { state: SHA256_INIT, block: [0u8; 64], block_len: 0, total_bytes: 0 }
    }

    /// Resets the hasher state to its initial value for reuse.
    #[inline(always)]
    pub fn reset(&mut self) {
        self.state = SHA256_INIT;
        self.block_len = 0;
        self.total_bytes = 0;
    }

    /// Computes the SHA-256 digest of `data` in one shot.
    #[inline]
    pub fn digest(data: &[u8]) -> [u8; 32] {
        let mut state = SHA256_INIT;
        let (chunks, rem) = data.as_chunks::<64>();
        for chunk in chunks {
            Self::compress(&mut state, chunk);
        }

        let mut block = [0u8; 64];
        block[..rem.len()].copy_from_slice(rem);
        block[rem.len()] = 0x80;
        if rem.len() >= 56 {
            Self::compress(&mut state, &block);
            block = [0u8; 64];
        }
        block[56..64].copy_from_slice(&(data.len() as u64).wrapping_mul(8).to_be_bytes());
        Self::compress(&mut state, &block);

        let mut out = [0u8; 32];
        for (dst, &word) in out.as_chunks_mut::<4>().0.iter_mut().zip(&state) {
            *dst = word.to_be_bytes();
        }
        out
    }

    #[inline]
    fn compress(state: &mut [u32; 8], block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for (slot, chunk) in w[..16].iter_mut().zip(block.as_chunks::<4>().0) {
            *slot = u32::from_be_bytes(*chunk);
        }
        let mut i = 16usize;
        while i < 64 {
            let mut t = [0u32; 4];
            for (j, slot) in t.iter_mut().enumerate() {
                let x = w[i + j - 15];
                let s0 = x.rotate_right(7) ^ x.rotate_right(18) ^ (x >> 3);
                *slot = w[i + j - 16].wrapping_add(s0).wrapping_add(w[i + j - 7]);
            }
            let x0 = w[i - 2];
            let s1_0 = x0.rotate_right(17) ^ x0.rotate_right(19) ^ (x0 >> 10);
            let w0 = t[0].wrapping_add(s1_0);
            let x1 = w[i - 1];
            let s1_1 = x1.rotate_right(17) ^ x1.rotate_right(19) ^ (x1 >> 10);
            let w1 = t[1].wrapping_add(s1_1);
            let s1_2 = w0.rotate_right(17) ^ w0.rotate_right(19) ^ (w0 >> 10);
            let w2 = t[2].wrapping_add(s1_2);
            let s1_3 = w1.rotate_right(17) ^ w1.rotate_right(19) ^ (w1 >> 10);
            let w3 = t[3].wrapping_add(s1_3);
            w[i] = w0;
            w[i + 1] = w1;
            w[i + 2] = w2;
            w[i + 3] = w3;
            i += 4;
        }
        let mut wk = [0u32; 64];
        for ((dst, &wi), &ki) in wk.iter_mut().zip(&w).zip(&SHA256_K.0) {
            *dst = wi.wrapping_add(ki);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
        macro_rules! round256 {
            ($a:ident, $b:ident, $c:ident, $d:ident, $e:ident, $f:ident, $g:ident, $h:ident, $idx:expr) => {{
                let s1 = $e.rotate_right(6) ^ $e.rotate_right(11) ^ $e.rotate_right(25);
                let ch = ($e & $f) ^ ((!$e) & $g);
                let t1 = $h.wrapping_add(s1).wrapping_add(ch).wrapping_add(wk[$idx]);
                let s0 = $a.rotate_right(2) ^ $a.rotate_right(13) ^ $a.rotate_right(22);
                let maj = ($a & $b) ^ ($a & $c) ^ ($b & $c);
                $d = $d.wrapping_add(t1);
                $h = t1.wrapping_add(s0).wrapping_add(maj);
            }};
        }
        let mut i = 0usize;
        while i < 64 {
            round256!(a, b, c, d, e, f, g, h, i);
            round256!(h, a, b, c, d, e, f, g, i + 1);
            round256!(g, h, a, b, c, d, e, f, i + 2);
            round256!(f, g, h, a, b, c, d, e, i + 3);
            round256!(e, f, g, h, a, b, c, d, i + 4);
            round256!(d, e, f, g, h, a, b, c, i + 5);
            round256!(c, d, e, f, g, h, a, b, i + 6);
            round256!(b, c, d, e, f, g, h, a, i + 7);
            i += 8;
        }

        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
        state[4] = state[4].wrapping_add(e);
        state[5] = state[5].wrapping_add(f);
        state[6] = state[6].wrapping_add(g);
        state[7] = state[7].wrapping_add(h);
    }

    /// Feeds `data` into the SHA-256 hasher.
    pub fn update(&mut self, data: &[u8]) {
        if data.is_empty() {
            return;
        }
        self.total_bytes = self.total_bytes.wrapping_add(data.len() as u64);
        let state = &mut self.state;
        update_blocks::<64>(&mut self.block, &mut self.block_len, data, |blk| Self::compress(state, blk));
    }

    /// Finalizes the SHA-256 computation and returns the 32-byte digest.
    #[inline]
    pub fn finalize(mut self) -> [u8; 32] {
        self.finalize_reset()
    }

    /// Finalizes the SHA-256 computation, returns the 32-byte digest, and resets the hasher for reuse.
    pub fn finalize_reset(&mut self) -> [u8; 32] {
        let len_be = self.total_bytes.wrapping_mul(8).to_be_bytes();
        let state = &mut self.state;
        finalize_blocks::<64, 56>(&mut self.block, &mut self.block_len, &len_be, |blk| Self::compress(state, blk));

        let mut out = [0u8; 32];
        for (dst, &word) in out.as_chunks_mut::<4>().0.iter_mut().zip(&self.state) {
            *dst = word.to_be_bytes();
        }
        self.reset();
        out
    }
}

/// Pure-safe, `no_std` FIPS 180-4 SHA-512 streaming hasher.
#[derive(Clone, Debug)]
pub struct Sha512 {
    state: [u64; 8],
    block: [u8; 128],
    block_len: usize,
    total_bytes: u128,
}

impl Default for Sha512 {
    #[inline(always)]
    fn default() -> Self {
        Self::new()
    }
}

impl Sha512 {
    /// Output digest size in bytes (`64`).
    pub const DIGEST_LEN: usize = 64;
    /// Internal compression block size in bytes (`128`).
    pub const BLOCK_LEN: usize = 128;

    /// Creates a new SHA-512 streaming hasher.
    #[inline(always)]
    pub const fn new() -> Self {
        Self { state: SHA512_INIT, block: [0u8; 128], block_len: 0, total_bytes: 0 }
    }

    /// Resets the hasher state to its initial value for reuse.
    #[inline(always)]
    pub fn reset(&mut self) {
        self.state = SHA512_INIT;
        self.block_len = 0;
        self.total_bytes = 0;
    }

    /// Computes the SHA-512 digest of `data` in one shot.
    #[inline]
    pub fn digest(data: &[u8]) -> [u8; 64] {
        let mut state = SHA512_INIT;
        let (chunks, rem) = data.as_chunks::<128>();
        for chunk in chunks {
            Self::compress(&mut state, chunk);
        }

        let mut block = [0u8; 128];
        block[..rem.len()].copy_from_slice(rem);
        block[rem.len()] = 0x80;
        if rem.len() >= 112 {
            Self::compress(&mut state, &block);
            block = [0u8; 128];
        }
        block[112..128].copy_from_slice(&(data.len() as u128).wrapping_mul(8).to_be_bytes());
        Self::compress(&mut state, &block);

        let mut out = [0u8; 64];
        for (dst, &word) in out.as_chunks_mut::<8>().0.iter_mut().zip(&state) {
            *dst = word.to_be_bytes();
        }
        out
    }

    #[inline]
    fn compress(state: &mut [u64; 8], block: &[u8; 128]) {
        let mut w = [0u64; 80];
        for (slot, chunk) in w[..16].iter_mut().zip(block.as_chunks::<8>().0) {
            *slot = u64::from_be_bytes(*chunk);
        }
        let mut i = 16usize;
        while i < 80 {
            let mut t = [0u64; 4];
            for (j, slot) in t.iter_mut().enumerate() {
                let x = w[i + j - 15];
                let s0 = x.rotate_right(1) ^ x.rotate_right(8) ^ (x >> 7);
                *slot = w[i + j - 16].wrapping_add(s0).wrapping_add(w[i + j - 7]);
            }
            let x0 = w[i - 2];
            let s1_0 = x0.rotate_right(19) ^ x0.rotate_right(61) ^ (x0 >> 6);
            let w0 = t[0].wrapping_add(s1_0);
            let x1 = w[i - 1];
            let s1_1 = x1.rotate_right(19) ^ x1.rotate_right(61) ^ (x1 >> 6);
            let w1 = t[1].wrapping_add(s1_1);
            let s1_2 = w0.rotate_right(19) ^ w0.rotate_right(61) ^ (w0 >> 6);
            let w2 = t[2].wrapping_add(s1_2);
            let s1_3 = w1.rotate_right(19) ^ w1.rotate_right(61) ^ (w1 >> 6);
            let w3 = t[3].wrapping_add(s1_3);
            w[i] = w0;
            w[i + 1] = w1;
            w[i + 2] = w2;
            w[i + 3] = w3;
            i += 4;
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
        macro_rules! round512 {
            ($a:ident, $b:ident, $c:ident, $d:ident, $e:ident, $f:ident, $g:ident, $h:ident, $idx:expr) => {{
                let s1 = $e.rotate_right(14) ^ $e.rotate_right(18) ^ $e.rotate_right(41);
                let ch = ($e & $f) ^ ((!$e) & $g);
                let t1 = $h.wrapping_add(s1).wrapping_add(ch).wrapping_add(SHA512_K.0[$idx]).wrapping_add(w[$idx]);
                let s0 = $a.rotate_right(28) ^ $a.rotate_right(34) ^ $a.rotate_right(39);
                let maj = ($a & $b) ^ ($a & $c) ^ ($b & $c);
                $d = $d.wrapping_add(t1);
                $h = t1.wrapping_add(s0).wrapping_add(maj);
            }};
        }
        let mut i = 0usize;
        while i < 80 {
            round512!(a, b, c, d, e, f, g, h, i);
            round512!(h, a, b, c, d, e, f, g, i + 1);
            round512!(g, h, a, b, c, d, e, f, i + 2);
            round512!(f, g, h, a, b, c, d, e, i + 3);
            round512!(e, f, g, h, a, b, c, d, i + 4);
            round512!(d, e, f, g, h, a, b, c, i + 5);
            round512!(c, d, e, f, g, h, a, b, i + 6);
            round512!(b, c, d, e, f, g, h, a, i + 7);
            i += 8;
        }

        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
        state[4] = state[4].wrapping_add(e);
        state[5] = state[5].wrapping_add(f);
        state[6] = state[6].wrapping_add(g);
        state[7] = state[7].wrapping_add(h);
    }

    /// Feeds `data` into the SHA-512 hasher.
    pub fn update(&mut self, data: &[u8]) {
        if data.is_empty() {
            return;
        }
        self.total_bytes = self.total_bytes.wrapping_add(data.len() as u128);
        let state = &mut self.state;
        update_blocks::<128>(&mut self.block, &mut self.block_len, data, |blk| Self::compress(state, blk));
    }

    /// Finalizes the SHA-512 computation and returns the 64-byte digest.
    #[inline]
    pub fn finalize(mut self) -> [u8; 64] {
        self.finalize_reset()
    }

    /// Finalizes the SHA-512 computation, returns the 64-byte digest, and resets the hasher for reuse.
    pub fn finalize_reset(&mut self) -> [u8; 64] {
        let len_be = self.total_bytes.wrapping_mul(8).to_be_bytes();
        let state = &mut self.state;
        finalize_blocks::<128, 112>(&mut self.block, &mut self.block_len, &len_be, |blk| Self::compress(state, blk));

        let mut out = [0u8; 64];
        for (dst, &word) in out.as_chunks_mut::<8>().0.iter_mut().zip(&self.state) {
            *dst = word.to_be_bytes();
        }
        self.reset();
        out
    }
}

/// Supported RFC 9530 cryptographic hash algorithms.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DigestAlgorithm {
    /// FIPS 180-4 SHA-256 (`sha-256`).
    Sha256,
    /// FIPS 180-4 SHA-512 (`sha-512`).
    Sha512,
}

impl DigestAlgorithm {
    /// Returns the RFC 9530 SFV dictionary key bytes (`b"sha-256"` or `b"sha-512"`).
    #[inline(always)]
    pub const fn as_sfv_key(self) -> &'static [u8] {
        match self {
            Self::Sha256 => b"sha-256",
            Self::Sha512 => b"sha-512",
        }
    }

    /// Returns the RFC 9530 SFV dictionary key string (`"sha-256"` or `"sha-512"`).
    #[inline(always)]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Sha256 => "sha-256",
            Self::Sha512 => "sha-512",
        }
    }

    /// Parses an RFC 9530 SFV dictionary key into a supported [`DigestAlgorithm`].
    #[inline]
    pub fn from_sfv_key(key: &[u8]) -> Option<Self> {
        match key {
            b"sha-256" => Some(Self::Sha256),
            b"sha-512" => Some(Self::Sha512),
            _ => None,
        }
    }

    /// Returns the raw digest length in bytes (`32` for SHA-256, `64` for SHA-512).
    #[inline(always)]
    pub const fn digest_len(self) -> usize {
        match self {
            Self::Sha256 => Sha256::DIGEST_LEN,
            Self::Sha512 => Sha512::DIGEST_LEN,
        }
    }

    /// Returns the padded standard Base64 length in bytes (`44` for SHA-256, `88` for SHA-512).
    #[inline(always)]
    pub const fn base64_len(self) -> usize {
        match self {
            Self::Sha256 => 44,
            Self::Sha512 => 88,
        }
    }
}

/// Bitmask selecting one or more supported RFC 9530 digest algorithms for single-pass hashing.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct DigestAlgorithms(u8);

impl Default for DigestAlgorithms {
    #[inline(always)]
    fn default() -> Self {
        Self::sha256()
    }
}

impl DigestAlgorithms {
    const SHA256_BIT: u8 = 1 << 0;
    const SHA512_BIT: u8 = 1 << 1;

    /// Empty algorithm set.
    #[inline(always)]
    pub const fn none() -> Self {
        Self(0)
    }

    /// Selects only SHA-256 (`sha-256`).
    #[inline(always)]
    pub const fn sha256() -> Self {
        Self(Self::SHA256_BIT)
    }

    /// Selects only SHA-512 (`sha-512`).
    #[inline(always)]
    pub const fn sha512() -> Self {
        Self(Self::SHA512_BIT)
    }

    /// Selects both SHA-256 and SHA-512 (`sha-256` and `sha-512`).
    #[inline(always)]
    pub const fn both() -> Self {
        Self(Self::SHA256_BIT | Self::SHA512_BIT)
    }

    /// Constructs a set containing a single [`DigestAlgorithm`].
    #[inline(always)]
    pub const fn from_algorithm(alg: DigestAlgorithm) -> Self {
        match alg {
            DigestAlgorithm::Sha256 => Self::sha256(),
            DigestAlgorithm::Sha512 => Self::sha512(),
        }
    }

    /// Enables or disables SHA-256 in the set.
    #[inline(always)]
    pub const fn with_sha256(self, enabled: bool) -> Self {
        if enabled {
            Self(self.0 | Self::SHA256_BIT)
        } else {
            Self(self.0 & !Self::SHA256_BIT)
        }
    }

    /// Enables or disables SHA-512 in the set.
    #[inline(always)]
    pub const fn with_sha512(self, enabled: bool) -> Self {
        if enabled {
            Self(self.0 | Self::SHA512_BIT)
        } else {
            Self(self.0 & !Self::SHA512_BIT)
        }
    }

    /// Returns `true` if `alg` is selected.
    #[inline(always)]
    pub const fn contains(self, alg: DigestAlgorithm) -> bool {
        let bit = match alg {
            DigestAlgorithm::Sha256 => Self::SHA256_BIT,
            DigestAlgorithm::Sha512 => Self::SHA512_BIT,
        };
        (self.0 & bit) != 0
    }

    /// Returns `true` if no algorithms are selected.
    #[inline(always)]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }
}

/// Target RFC 9530 HTTP header/trailer field kind.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DigestHeaderKind {
    /// RFC 9530 §2 `Content-Digest` (integrity over wire-encoded content bytes).
    ContentDigest,
    /// RFC 9530 §3 `Repr-Digest` (integrity over decoded representation bytes).
    ReprDigest,
}

impl DigestHeaderKind {
    /// Returns the canonical HTTP/1.1 header/trailer field name (`b"Content-Digest"` or `b"Repr-Digest"`).
    #[inline(always)]
    pub const fn header_name(self) -> &'static [u8] {
        match self {
            Self::ContentDigest => b"Content-Digest",
            Self::ReprDigest => b"Repr-Digest",
        }
    }

    /// Returns the lowercase HTTP/2 & HTTP/3 header/trailer field name (`b"content-digest"` or `b"repr-digest"`).
    #[inline(always)]
    pub const fn lowercase_name(self) -> &'static [u8] {
        match self {
            Self::ContentDigest => b"content-digest",
            Self::ReprDigest => b"repr-digest",
        }
    }
}

#[inline]
fn scan_want_weights<'a>(iter: impl Iterator<Item = marbhttp_header_secure::digest::DigestPreference<'a>>) -> (u8, u8) {
    let (mut p256, mut p512) = (0u8, 0u8);
    for pref in iter {
        if pref.algorithm == b"sha-256" {
            p256 = pref.weight;
        } else if pref.algorithm == b"sha-512" {
            p512 = pref.weight;
        }
    }
    (p256, p512)
}

#[inline(always)]
fn negotiate_from_weights(p256: u8, p512: u8) -> Option<DigestAlgorithm> {
    if p256 == 0 && p512 == 0 {
        None
    } else if p512 > p256 {
        Some(DigestAlgorithm::Sha512)
    } else {
        Some(DigestAlgorithm::Sha256)
    }
}

#[inline(always)]
fn negotiate_all_from_weights(p256: u8, p512: u8) -> DigestAlgorithms {
    DigestAlgorithms::none().with_sha256(p256 > 0).with_sha512(p512 > 0)
}

/// Selects the highest-preference supported algorithm (`sha-256` or `sha-512`) from a parsed `Want-Content-Digest` header.
///
/// Entries with preference weight `0` are excluded per RFC 9530 §4; ties prefer `sha-256`.
#[inline]
pub fn negotiate_want_content_digest(want: &WantContentDigest<'_>) -> Option<DigestAlgorithm> {
    let (p256, p512) = scan_want_weights(want.iter());
    negotiate_from_weights(p256, p512)
}

/// Selects the highest-preference supported algorithm (`sha-256` or `sha-512`) from a parsed `Want-Repr-Digest` header.
///
/// Entries with preference weight `0` are excluded per RFC 9530 §4; ties prefer `sha-256`.
#[inline]
pub fn negotiate_want_repr_digest(want: &WantReprDigest<'_>) -> Option<DigestAlgorithm> {
    let (p256, p512) = scan_want_weights(want.iter());
    negotiate_from_weights(p256, p512)
}

/// Returns all supported algorithms (`sha-256` and/or `sha-512`) requested with non-zero weight in `Want-Content-Digest`.
#[inline]
pub fn negotiate_want_content_digests(want: &WantContentDigest<'_>) -> DigestAlgorithms {
    let (p256, p512) = scan_want_weights(want.iter());
    negotiate_all_from_weights(p256, p512)
}

/// Returns all supported algorithms (`sha-256` and/or `sha-512`) requested with non-zero weight in `Want-Repr-Digest`.
#[inline]
pub fn negotiate_want_repr_digests(want: &WantReprDigest<'_>) -> DigestAlgorithms {
    let (p256, p512) = scan_want_weights(want.iter());
    negotiate_all_from_weights(p256, p512)
}

static B64_STD_ENC: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

#[inline(always)]
fn encode_b64_fast_standard(src: &[u8], dst: &mut [u8]) {
    let (chunks, rem) = src.as_chunks::<3>();
    let mut wi = 0usize;
    for &[b0, b1, b2] in chunks {
        dst[wi] = B64_STD_ENC[(b0 >> 2) as usize];
        dst[wi + 1] = B64_STD_ENC[(((b0 & 3) << 4) | (b1 >> 4)) as usize];
        dst[wi + 2] = B64_STD_ENC[(((b1 & 0xF) << 2) | (b2 >> 6)) as usize];
        dst[wi + 3] = B64_STD_ENC[(b2 & 0x3F) as usize];
        wi += 4;
    }
    match rem {
        [b0] => {
            dst[wi] = B64_STD_ENC[(b0 >> 2) as usize];
            dst[wi + 1] = B64_STD_ENC[((b0 & 3) << 4) as usize];
            dst[wi + 2] = b'=';
            dst[wi + 3] = b'=';
        }
        [b0, b1] => {
            dst[wi] = B64_STD_ENC[(b0 >> 2) as usize];
            dst[wi + 1] = B64_STD_ENC[(((b0 & 3) << 4) | (b1 >> 4)) as usize];
            dst[wi + 2] = B64_STD_ENC[((b1 & 0xF) << 2) as usize];
            dst[wi + 3] = b'=';
        }
        _ => {}
    }
}

/// Constant-time encodes a raw 32-byte SHA-256 digest into 44 padded standard Base64 bytes.
#[inline]
pub fn encode_sha256_base64(digest: &[u8; 32]) -> [u8; 44] {
    let mut out = [0u8; 44];
    let _ = base64::encode_standard(digest, &mut out);
    out
}

/// Constant-time encodes a raw 64-byte SHA-512 digest into 88 padded standard Base64 bytes.
#[inline]
pub fn encode_sha512_base64(digest: &[u8; 64]) -> [u8; 88] {
    let mut out = [0u8; 88];
    let _ = base64::encode_standard(digest, &mut out);
    out
}

#[inline(always)]
fn write_sha256_sfv_into(digest: &[u8; 32], dst: &mut [u8]) -> usize {
    dst[..9].copy_from_slice(b"sha-256=:");
    encode_b64_fast_standard(digest, &mut dst[9..53]);
    dst[53] = b':';
    54
}

#[inline(always)]
fn write_sha512_sfv_into(digest: &[u8; 64], dst: &mut [u8]) -> usize {
    dst[..9].copy_from_slice(b"sha-512=:");
    encode_b64_fast_standard(digest, &mut dst[9..97]);
    dst[97] = b':';
    98
}

/// Formats a single SHA-256 digest as an RFC 9530 SFV dictionary (`sha-256=:...:`) into `out`.
#[inline]
pub fn encode_digest_sha256<S: ByteSink + ?Sized>(digest: &[u8; 32], out: &mut S) -> Result<usize, DigestError> {
    if !out.claim_is_zero_fill()
        && let Some(dst) = out.try_claim_slice(54)
    {
        return Ok(write_sha256_sfv_into(digest, dst));
    }
    let mut buf = [0u8; 54];
    write_sha256_sfv_into(digest, &mut buf);
    out.try_extend_from_slice(&buf)?;
    Ok(54)
}

/// Formats a single SHA-512 digest as an RFC 9530 SFV dictionary (`sha-512=:...:`) into `out`.
#[inline]
pub fn encode_digest_sha512<S: ByteSink + ?Sized>(digest: &[u8; 64], out: &mut S) -> Result<usize, DigestError> {
    if !out.claim_is_zero_fill()
        && let Some(dst) = out.try_claim_slice(98)
    {
        return Ok(write_sha512_sfv_into(digest, dst));
    }
    let mut buf = [0u8; 98];
    write_sha512_sfv_into(digest, &mut buf);
    out.try_extend_from_slice(&buf)?;
    Ok(98)
}

/// Finalized digest bytes produced by [`BodyDigestHasher`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ComputedDigests {
    sha256: Option<[u8; 32]>,
    sha512: Option<[u8; 64]>,
}

impl ComputedDigests {
    /// Maximum encoded RFC 9530 SFV dictionary length when both `sha-256` and `sha-512` are present (`154` bytes).
    pub const MAX_SFV_LEN: usize = 54 + 2 + 98;

    /// Returns the computed SHA-256 digest bytes, if SHA-256 was enabled.
    #[inline(always)]
    pub const fn sha256(&self) -> Option<&[u8; 32]> {
        self.sha256.as_ref()
    }

    /// Returns the computed SHA-512 digest bytes, if SHA-512 was enabled.
    #[inline(always)]
    pub const fn sha512(&self) -> Option<&[u8; 64]> {
        self.sha512.as_ref()
    }

    /// Returns `true` if no digests were computed.
    #[inline(always)]
    pub const fn is_empty(&self) -> bool {
        self.sha256.is_none() && self.sha512.is_none()
    }

    #[inline(always)]
    const fn sfv_len(&self) -> usize {
        match (self.sha256.is_some(), self.sha512.is_some()) {
            (true, false) => 54,
            (false, true) => 98,
            (true, true) => Self::MAX_SFV_LEN,
            (false, false) => 0,
        }
    }

    #[inline(always)]
    fn write_sfv_into(&self, dst: &mut [u8]) -> usize {
        let mut pos = 0usize;
        if let Some(ref d256) = self.sha256 {
            pos += write_sha256_sfv_into(d256, &mut dst[pos..]);
        }
        if let Some(ref d512) = self.sha512 {
            if pos > 0 {
                dst[pos] = b',';
                dst[pos + 1] = b' ';
                pos += 2;
            }
            pos += write_sha512_sfv_into(d512, &mut dst[pos..]);
        }
        pos
    }

    /// Encodes all computed digests as an RFC 9530 SFV dictionary into `out`.
    #[inline]
    pub fn encode_sfv<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, DigestError> {
        let needed = self.sfv_len();
        if needed == 0 {
            return Err(DigestError::Empty);
        }
        if !out.claim_is_zero_fill()
            && let Some(dst) = out.try_claim_slice(needed)
        {
            return Ok(self.write_sfv_into(dst));
        }
        match (&self.sha256, &self.sha512) {
            (Some(d256), None) => {
                let mut buf = [0u8; 54];
                write_sha256_sfv_into(d256, &mut buf);
                out.try_extend_from_slice(&buf)?;
                Ok(54)
            }
            (None, Some(d512)) => {
                let mut buf = [0u8; 98];
                write_sha512_sfv_into(d512, &mut buf);
                out.try_extend_from_slice(&buf)?;
                Ok(98)
            }
            (Some(_), Some(_)) => {
                let mut buf = [0u8; Self::MAX_SFV_LEN];
                self.write_sfv_into(&mut buf);
                out.try_extend_from_slice(&buf)?;
                Ok(Self::MAX_SFV_LEN)
            }
            (None, None) => Err(DigestError::Empty),
        }
    }

    /// Formats all computed digests as an RFC 9530 SFV dictionary into `buf`, returning bytes written.
    #[inline]
    pub fn format_sfv(&self, buf: &mut [u8]) -> Result<usize, DigestError> {
        let needed = self.sfv_len();
        if needed == 0 {
            return Err(DigestError::Empty);
        }
        if buf.len() < needed {
            return Err(DigestError::Overflow);
        }
        Ok(self.write_sfv_into(&mut buf[..needed]))
    }

    /// Formats all computed digests as an owned RFC 9530 SFV dictionary byte vector.
    #[cfg(feature = "alloc")]
    pub fn to_sfv_vec(&self) -> Result<Vec<u8>, DigestError> {
        let needed = self.sfv_len();
        if needed == 0 {
            return Err(DigestError::Empty);
        }
        let mut out = Vec::with_capacity(needed);
        self.encode_sfv(&mut out)?;
        Ok(out)
    }

    /// Formats all computed digests as an owned RFC 9530 SFV dictionary UTF-8 string.
    #[cfg(feature = "alloc")]
    pub fn to_sfv_string(&self) -> Result<String, DigestError> {
        let bytes = self.to_sfv_vec()?;
        String::from_utf8(bytes).map_err(|_| DigestError::InvalidDigestValue)
    }

    /// Formats all computed digests into an owned `(header_name, header_value)` trailer pair.
    #[cfg(feature = "alloc")]
    pub fn to_trailer_pair(&self, kind: DigestHeaderKind) -> Result<(Vec<u8>, Vec<u8>), DigestError> {
        Ok((kind.header_name().to_vec(), self.to_sfv_vec()?))
    }
}

/// Multi-algorithm streaming RFC 9530 body hasher updating SHA-256 and/or SHA-512 in a single pass.
#[derive(Clone, Debug)]
pub struct BodyDigestHasher {
    algorithms: DigestAlgorithms,
    sha256: Option<Sha256>,
    sha512: Option<Sha512>,
}

impl BodyDigestHasher {
    /// Creates a new multi-algorithm streaming body hasher for `algorithms`.
    #[inline(always)]
    pub const fn new(algorithms: DigestAlgorithms) -> Self {
        Self { algorithms, sha256: if algorithms.contains(DigestAlgorithm::Sha256) { Some(Sha256::new()) } else { None }, sha512: if algorithms.contains(DigestAlgorithm::Sha512) { Some(Sha512::new()) } else { None } }
    }

    /// Creates a SHA-256-only streaming body hasher.
    #[inline(always)]
    pub const fn sha256() -> Self {
        Self::new(DigestAlgorithms::sha256())
    }

    /// Creates a SHA-512-only streaming body hasher.
    #[inline(always)]
    pub const fn sha512() -> Self {
        Self::new(DigestAlgorithms::sha512())
    }

    /// Returns the configured [`DigestAlgorithms`] set.
    #[inline(always)]
    pub const fn algorithms(&self) -> DigestAlgorithms {
        self.algorithms
    }

    /// Feeds `data` into every enabled hasher in a single pass.
    #[inline]
    pub fn update(&mut self, data: &[u8]) {
        if let Some(ref mut h) = self.sha256 {
            h.update(data);
        }
        if let Some(ref mut h) = self.sha512 {
            h.update(data);
        }
    }

    /// Resets all enabled hashers while keeping the configured algorithm set.
    #[inline]
    pub fn reset(&mut self) {
        if let Some(ref mut h) = self.sha256 {
            h.reset();
        }
        if let Some(ref mut h) = self.sha512 {
            h.reset();
        }
    }

    /// Finalizes all enabled hashers and returns [`ComputedDigests`].
    #[inline]
    pub fn finalize(self) -> ComputedDigests {
        ComputedDigests { sha256: self.sha256.map(Sha256::finalize), sha512: self.sha512.map(Sha512::finalize) }
    }
}

#[cfg(feature = "alloc")]
type OwnedTrailers = Vec<(Vec<u8>, Vec<u8>)>;

#[cfg(feature = "alloc")]
fn digest_body_on_data(state: &mut (BodyDigestHasher, DigestHeaderKind), chunk: &[u8]) {
    state.0.update(chunk);
}

#[cfg(feature = "alloc")]
fn digest_body_finish((hasher, kind): (BodyDigestHasher, DigestHeaderKind)) -> Option<OwnedTrailers> {
    let computed = hasher.finalize();
    computed.to_trailer_pair(kind).ok().map(|pair| alloc::vec![pair])
}

#[cfg(feature = "alloc")]
type DigestBodyState = (BodyDigestHasher, DigestHeaderKind);
#[cfg(feature = "alloc")]
type DigestBodyOnData = fn(&mut DigestBodyState, &[u8]);
#[cfg(feature = "alloc")]
type DigestBodyFinish = fn(DigestBodyState) -> Option<OwnedTrailers>;

/// Single-pass streaming [`Body`] combinator built on [`WithDeferredTrailers`] that computes
/// RFC 9530 `Content-Digest` or `Repr-Digest` trailers at EOF without buffering the payload.
#[cfg(feature = "alloc")]
#[derive(Clone, Debug)]
pub struct DigestBody<B> {
    inner: WithDeferredTrailers<B, DigestBodyState, DigestBodyOnData, DigestBodyFinish>,
}

#[cfg(feature = "alloc")]
impl<B> DigestBody<B> {
    /// Wraps `inner` to hash streamed chunks and emit an RFC 9530 trailer of `kind` at EOF.
    #[inline]
    pub fn new(inner: B, kind: DigestHeaderKind, algorithms: DigestAlgorithms) -> Self {
        Self { inner: WithDeferredTrailers::new(inner, (BodyDigestHasher::new(algorithms), kind), digest_body_on_data, digest_body_finish) }
    }

    /// Wraps `inner` to emit an RFC 9530 `Content-Digest` trailer for `algorithms` at EOF.
    #[inline]
    pub fn content_digest(inner: B, algorithms: DigestAlgorithms) -> Self {
        Self::new(inner, DigestHeaderKind::ContentDigest, algorithms)
    }

    /// Wraps `inner` to emit an RFC 9530 `Repr-Digest` trailer for `algorithms` at EOF.
    #[inline]
    pub fn repr_digest(inner: B, algorithms: DigestAlgorithms) -> Self {
        Self::new(inner, DigestHeaderKind::ReprDigest, algorithms)
    }

    /// Wraps `inner` to emit a SHA-256 `Content-Digest` trailer at EOF.
    #[inline]
    pub fn sha256_content_digest(inner: B) -> Self {
        Self::content_digest(inner, DigestAlgorithms::sha256())
    }

    /// Wraps `inner` to emit a SHA-512 `Content-Digest` trailer at EOF.
    #[inline]
    pub fn sha512_content_digest(inner: B) -> Self {
        Self::content_digest(inner, DigestAlgorithms::sha512())
    }

    /// Wraps `inner` to emit a SHA-256 `Repr-Digest` trailer at EOF.
    #[inline]
    pub fn sha256_repr_digest(inner: B) -> Self {
        Self::repr_digest(inner, DigestAlgorithms::sha256())
    }

    /// Wraps `inner` to emit a SHA-512 `Repr-Digest` trailer at EOF.
    #[inline]
    pub fn sha512_repr_digest(inner: B) -> Self {
        Self::repr_digest(inner, DigestAlgorithms::sha512())
    }

    /// Returns a shared reference to the wrapped body.
    #[inline(always)]
    pub const fn inner(&self) -> &B {
        self.inner.get_ref()
    }

    /// Returns a mutable reference to the wrapped body.
    #[inline(always)]
    pub const fn inner_mut(&mut self) -> &mut B {
        self.inner.get_mut()
    }

    /// Consumes this combinator and returns the wrapped body.
    #[inline(always)]
    pub fn into_inner(self) -> B {
        self.inner.into_inner()
    }
}

#[cfg(feature = "alloc")]
impl<B> Body for DigestBody<B>
where
    B: Body,
    B::Data: AsRef<[u8]>,
    B::Trailers: MergeTrailers<OwnedTrailers>,
{
    type Data = B::Data;
    type Trailers = <B::Trailers as MergeTrailers<OwnedTrailers>>::Output;
    type Error = B::Error;

    #[inline]
    fn next_frame(&mut self) -> NextFrame<Self::Data, Self::Trailers, Self::Error> {
        self.inner.next_frame()
    }

    #[inline(always)]
    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    #[inline(always)]
    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

/// Streaming `std::io::Read` adapter computing RFC 9530 digests in a single pass as bytes are read.
#[cfg(feature = "std")]
#[derive(Clone, Debug)]
pub struct DigestReader<R> {
    inner: R,
    hasher: BodyDigestHasher,
}

#[cfg(feature = "std")]
impl<R> DigestReader<R> {
    /// Wraps `inner` with a [`BodyDigestHasher`] configured for `algorithms`.
    #[inline(always)]
    pub const fn new(inner: R, algorithms: DigestAlgorithms) -> Self {
        Self { inner, hasher: BodyDigestHasher::new(algorithms) }
    }

    /// Wraps `inner` with a SHA-256 streaming reader.
    #[inline(always)]
    pub const fn sha256(inner: R) -> Self {
        Self::new(inner, DigestAlgorithms::sha256())
    }

    /// Wraps `inner` with a SHA-512 streaming reader.
    #[inline(always)]
    pub const fn sha512(inner: R) -> Self {
        Self::new(inner, DigestAlgorithms::sha512())
    }

    /// Returns a shared reference to the underlying reader.
    #[inline(always)]
    pub const fn inner(&self) -> &R {
        &self.inner
    }

    /// Returns a mutable reference to the underlying reader.
    #[inline(always)]
    pub const fn inner_mut(&mut self) -> &mut R {
        &mut self.inner
    }

    /// Returns a shared reference to the streaming hasher.
    #[inline(always)]
    pub const fn hasher(&self) -> &BodyDigestHasher {
        &self.hasher
    }

    /// Consumes this reader and returns the underlying reader without finalizing the digest.
    #[inline(always)]
    pub fn into_inner(self) -> R {
        self.inner
    }

    /// Consumes this reader and returns `(inner, computed_digests)`.
    #[inline]
    pub fn finalize(self) -> (R, ComputedDigests) {
        (self.inner, self.hasher.finalize())
    }
}

#[cfg(feature = "std")]
impl<R: std::io::Read> std::io::Read for DigestReader<R> {
    #[inline]
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buf)?;
        if n > 0 {
            self.hasher.update(&buf[..n]);
        }
        Ok(n)
    }
}

/// Streaming `std::io::Write` adapter computing RFC 9530 digests in a single pass as bytes are written.
#[cfg(feature = "std")]
#[derive(Clone, Debug)]
pub struct DigestWriter<W> {
    inner: W,
    hasher: BodyDigestHasher,
}

#[cfg(feature = "std")]
impl<W> DigestWriter<W> {
    /// Wraps `inner` with a [`BodyDigestHasher`] configured for `algorithms`.
    #[inline(always)]
    pub const fn new(inner: W, algorithms: DigestAlgorithms) -> Self {
        Self { inner, hasher: BodyDigestHasher::new(algorithms) }
    }

    /// Wraps `inner` with a SHA-256 streaming writer.
    #[inline(always)]
    pub const fn sha256(inner: W) -> Self {
        Self::new(inner, DigestAlgorithms::sha256())
    }

    /// Wraps `inner` with a SHA-512 streaming writer.
    #[inline(always)]
    pub const fn sha512(inner: W) -> Self {
        Self::new(inner, DigestAlgorithms::sha512())
    }

    /// Returns a shared reference to the underlying writer.
    #[inline(always)]
    pub const fn inner(&self) -> &W {
        &self.inner
    }

    /// Returns a mutable reference to the underlying writer.
    #[inline(always)]
    pub const fn inner_mut(&mut self) -> &mut W {
        &mut self.inner
    }

    /// Returns a shared reference to the streaming hasher.
    #[inline(always)]
    pub const fn hasher(&self) -> &BodyDigestHasher {
        &self.hasher
    }

    /// Consumes this writer and returns the underlying writer without finalizing the digest.
    #[inline(always)]
    pub fn into_inner(self) -> W {
        self.inner
    }

    /// Consumes this writer and returns `(inner, computed_digests)`.
    #[inline]
    pub fn finalize(self) -> (W, ComputedDigests) {
        (self.inner, self.hasher.finalize())
    }
}

#[cfg(feature = "std")]
impl<W: std::io::Write> std::io::Write for DigestWriter<W> {
    #[inline]
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let n = self.inner.write(buf)?;
        if n > 0 {
            self.hasher.update(&buf[..n]);
        }
        Ok(n)
    }

    #[inline]
    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}
