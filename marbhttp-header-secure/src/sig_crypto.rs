//! Constant-time cryptographic primitives for RFC 9421 HTTP Message Signatures.
//!
//! Pure-Rust, `#![no_std]`, `#![forbid(unsafe_code)]`, zero-dependency implementations of:
//! - Constant-time byte-slice equality (`ct_eq`)
//! - FIPS 180-4 SHA-256 and RFC 2104 HMAC-SHA256
//! - FIPS 180-4 SHA-512 and RFC 2104 HMAC-SHA512
//! - RFC 8032 Ed25519 key derivation, signing, and strict verification

/// Compares two byte slices in constant time with respect to their contents.
///
/// Returns `false` immediately when lengths differ (length is not secret for
/// fixed-size MACs and signatures); when lengths match, every byte is XORed
/// into an accumulator without data-dependent branches.
#[inline]
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    let mut i = 0usize;
    while i < a.len() {
        diff |= a[i] ^ b[i];
        i += 1;
    }
    core::hint::black_box(diff) == 0
}

// ============================================================================
// SHA-256 (FIPS 180-4) & HMAC-SHA256 (RFC 2104)
// ============================================================================

/// FIPS 180-4 SHA-256 round constants.
pub static SHA256_K: [u32; 64] = [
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
];

#[derive(Clone)]
struct Sha256 {
    state: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total_bytes: u64,
}

impl Sha256 {
    const fn new() -> Self {
        Self { state: [0x6a09_e667, 0xbb67_ae85, 0x3c6e_f372, 0xa54f_f53a, 0x510e_527f, 0x9b05_688c, 0x1f83_d9ab, 0x5be0_cd19], buf: [0u8; 64], buf_len: 0, total_bytes: 0 }
    }

    fn compress(state: &mut [u32; 8], block: &[u8; 64]) {
        let mut w = [0u32; 64];
        let mut i = 0usize;
        while i < 16 {
            let o = i * 4;
            w[i] = u32::from_be_bytes([block[o], block[o + 1], block[o + 2], block[o + 3]]);
            i += 1;
        }
        while i < 64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
            i += 1;
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
        i = 0;
        while i < 64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = h.wrapping_add(s1).wrapping_add(ch).wrapping_add(SHA256_K[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
            i += 1;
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

    fn update(&mut self, mut data: &[u8]) {
        self.total_bytes = self.total_bytes.wrapping_add(data.len() as u64);
        if self.buf_len > 0 {
            let take = (64 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 64 {
                let block = self.buf;
                Self::compress(&mut self.state, &block);
                self.buf_len = 0;
            }
        }
        while let Some((chunk, rest)) = data.split_first_chunk::<64>() {
            Self::compress(&mut self.state, chunk);
            data = rest;
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    fn finalize(mut self) -> [u8; 32] {
        let bit_len = self.total_bytes.wrapping_mul(8);
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;
        if self.buf_len > 56 {
            self.buf[self.buf_len..64].fill(0);
            let block = self.buf;
            Self::compress(&mut self.state, &block);
            self.buf_len = 0;
        }
        self.buf[self.buf_len..56].fill(0);
        self.buf[56..64].copy_from_slice(&bit_len.to_be_bytes());
        let block = self.buf;
        Self::compress(&mut self.state, &block);
        let mut out = [0u8; 32];
        let mut i = 0usize;
        while i < 8 {
            out[i * 4..i * 4 + 4].copy_from_slice(&self.state[i].to_be_bytes());
            i += 1;
        }
        out
    }

    fn digest(data: &[u8]) -> [u8; 32] {
        let mut h = Self::new();
        h.update(data);
        h.finalize()
    }
}

/// Computes an RFC 2104 HMAC-SHA256 authentication tag over `msg` using `key`.
pub fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut k_block = [0u8; 64];
    if key.len() > 64 {
        k_block[..32].copy_from_slice(&Sha256::digest(key));
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    let mut i = 0usize;
    while i < 64 {
        ipad[i] ^= k_block[i];
        opad[i] ^= k_block[i];
        i += 1;
    }
    let mut inner = Sha256::new();
    inner.update(&ipad);
    inner.update(msg);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(&opad);
    outer.update(&inner_hash);
    outer.finalize()
}

/// Verifies an RFC 2104 HMAC-SHA256 tag in constant time.
#[inline]
pub fn verify_hmac_sha256(key: &[u8], msg: &[u8], mac: &[u8]) -> bool {
    let expected = hmac_sha256(key, msg);
    ct_eq(&expected, mac)
}

// ============================================================================
// SHA-512 (FIPS 180-4) & HMAC-SHA512 (RFC 2104)
// ============================================================================

/// FIPS 180-4 SHA-512 round constants.
pub static SHA512_K: [u64; 80] = [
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
];

#[derive(Clone)]
struct Sha512 {
    state: [u64; 8],
    buf: [u8; 128],
    buf_len: usize,
    total_bytes: u128,
}

impl Sha512 {
    const fn new() -> Self {
        Self {
            state: [0x6a09_e667_f3bc_c908, 0xbb67_ae85_84ca_a73b, 0x3c6e_f372_fe94_f82b, 0xa54f_f53a_5f1d_36f1, 0x510e_527f_ade6_82d1, 0x9b05_688c_2b3e_6c1f, 0x1f83_d9ab_fb41_bd6b, 0x5be0_cd19_137e_2179],
            buf: [0u8; 128],
            buf_len: 0,
            total_bytes: 0,
        }
    }

    fn compress(state: &mut [u64; 8], block: &[u8; 128]) {
        let mut w = [0u64; 80];
        let mut i = 0usize;
        while i < 16 {
            let o = i * 8;
            w[i] = u64::from_be_bytes([block[o], block[o + 1], block[o + 2], block[o + 3], block[o + 4], block[o + 5], block[o + 6], block[o + 7]]);
            i += 1;
        }
        while i < 80 {
            let s0 = w[i - 15].rotate_right(1) ^ w[i - 15].rotate_right(8) ^ (w[i - 15] >> 7);
            let s1 = w[i - 2].rotate_right(19) ^ w[i - 2].rotate_right(61) ^ (w[i - 2] >> 6);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
            i += 1;
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
        i = 0;
        while i < 80 {
            let s1 = e.rotate_right(14) ^ e.rotate_right(18) ^ e.rotate_right(41);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = h.wrapping_add(s1).wrapping_add(ch).wrapping_add(SHA512_K[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(28) ^ a.rotate_right(34) ^ a.rotate_right(39);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
            i += 1;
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

    fn update(&mut self, mut data: &[u8]) {
        self.total_bytes = self.total_bytes.wrapping_add(data.len() as u128);
        if self.buf_len > 0 {
            let take = (128 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 128 {
                let block = self.buf;
                Self::compress(&mut self.state, &block);
                self.buf_len = 0;
            }
        }
        while let Some((chunk, rest)) = data.split_first_chunk::<128>() {
            Self::compress(&mut self.state, chunk);
            data = rest;
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    fn finalize(mut self) -> [u8; 64] {
        let bit_len = self.total_bytes.wrapping_mul(8);
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;
        if self.buf_len > 112 {
            self.buf[self.buf_len..128].fill(0);
            let block = self.buf;
            Self::compress(&mut self.state, &block);
            self.buf_len = 0;
        }
        self.buf[self.buf_len..112].fill(0);
        self.buf[112..128].copy_from_slice(&bit_len.to_be_bytes());
        let block = self.buf;
        Self::compress(&mut self.state, &block);
        let mut out = [0u8; 64];
        let mut i = 0usize;
        while i < 8 {
            out[i * 8..i * 8 + 8].copy_from_slice(&self.state[i].to_be_bytes());
            i += 1;
        }
        out
    }

    fn digest(data: &[u8]) -> [u8; 64] {
        let mut h = Self::new();
        h.update(data);
        h.finalize()
    }
}

/// Computes an RFC 2104 HMAC-SHA512 authentication tag over `msg` using `key`.
pub fn hmac_sha512(key: &[u8], msg: &[u8]) -> [u8; 64] {
    let mut k_block = [0u8; 128];
    if key.len() > 128 {
        k_block[..64].copy_from_slice(&Sha512::digest(key));
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; 128];
    let mut opad = [0x5cu8; 128];
    let mut i = 0usize;
    while i < 128 {
        ipad[i] ^= k_block[i];
        opad[i] ^= k_block[i];
        i += 1;
    }
    let mut inner = Sha512::new();
    inner.update(&ipad);
    inner.update(msg);
    let inner_hash = inner.finalize();

    let mut outer = Sha512::new();
    outer.update(&opad);
    outer.update(&inner_hash);
    outer.finalize()
}

/// Verifies an RFC 2104 HMAC-SHA512 tag in constant time.
#[inline]
pub fn verify_hmac_sha512(key: &[u8], msg: &[u8], mac: &[u8]) -> bool {
    let expected = hmac_sha512(key, msg);
    ct_eq(&expected, mac)
}

// ============================================================================
// RFC 8032 Ed25519 (GF(2^255 - 19), Extended Edwards Coordinates)
// ============================================================================

const MASK51: u64 = (1u64 << 51) - 1;
// 4 * p in 5x51-bit limbs: prevents underflow when subtracting limbs < 2^52.
const FOUR_P0: u64 = 4 * ((1u64 << 51) - 19);
const FOUR_PN: u64 = 4 * ((1u64 << 51) - 1);

/// Element of GF(2^255 - 19) in 5 radix-2^51 limbs.
#[derive(Clone, Copy)]
struct Fe([u64; 5]);

impl Fe {
    const ZERO: Self = Self([0; 5]);
    const ONE: Self = Self([1, 0, 0, 0, 0]);
    const TWO: Self = Self([2, 0, 0, 0, 0]);
    /// Edwards curve constant `d = -121665 / 121666 mod p`.
    const D: Self = Self([929_955_233_495_203, 466_365_720_129_213, 1_662_059_464_998_953, 2_033_849_074_728_123, 1_442_794_654_840_575]);
    /// `2 * d mod p`.
    const D2: Self = Self([1_859_910_466_990_425, 932_731_440_258_426, 1_072_319_116_312_658, 1_815_898_335_770_999, 633_789_495_995_903]);
    /// `sqrt(-1) = 2^((p - 1) / 4) mod p`.
    const SQRT_M1: Self = Self([1_718_705_420_411_056, 234_908_883_556_509, 2_233_514_472_574_048, 2_117_202_627_021_982, 765_476_049_583_133]);

    #[inline]
    const fn carry(mut h: [u64; 5]) -> Self {
        let mut c = h[0] >> 51;
        h[0] &= MASK51;
        h[1] += c;
        c = h[1] >> 51;
        h[1] &= MASK51;
        h[2] += c;
        c = h[2] >> 51;
        h[2] &= MASK51;
        h[3] += c;
        c = h[3] >> 51;
        h[3] &= MASK51;
        h[4] += c;
        c = h[4] >> 51;
        h[4] &= MASK51;
        h[0] += c * 19;
        Self(h)
    }

    #[inline]
    const fn add(self, rhs: Self) -> Self {
        Self::carry([self.0[0] + rhs.0[0], self.0[1] + rhs.0[1], self.0[2] + rhs.0[2], self.0[3] + rhs.0[3], self.0[4] + rhs.0[4]])
    }

    #[inline]
    const fn sub(self, rhs: Self) -> Self {
        Self::carry([self.0[0] + FOUR_P0 - rhs.0[0], self.0[1] + FOUR_PN - rhs.0[1], self.0[2] + FOUR_PN - rhs.0[2], self.0[3] + FOUR_PN - rhs.0[3], self.0[4] + FOUR_PN - rhs.0[4]])
    }

    #[inline]
    const fn neg(self) -> Self {
        Self::ZERO.sub(self)
    }

    #[inline]
    fn mul(self, rhs: Self) -> Self {
        let [a0, a1, a2, a3, a4] = [self.0[0] as u128, self.0[1] as u128, self.0[2] as u128, self.0[3] as u128, self.0[4] as u128];
        let [b0, b1, b2, b3, b4] = [rhs.0[0] as u128, rhs.0[1] as u128, rhs.0[2] as u128, rhs.0[3] as u128, rhs.0[4] as u128];
        let [b1_19, b2_19, b3_19, b4_19] = [b1 * 19, b2 * 19, b3 * 19, b4 * 19];

        let mut t0 = a0 * b0 + a1 * b4_19 + a2 * b3_19 + a3 * b2_19 + a4 * b1_19;
        let mut t1 = a0 * b1 + a1 * b0 + a2 * b4_19 + a3 * b3_19 + a4 * b2_19;
        let mut t2 = a0 * b2 + a1 * b1 + a2 * b0 + a3 * b4_19 + a4 * b3_19;
        let mut t3 = a0 * b3 + a1 * b2 + a2 * b1 + a3 * b0 + a4 * b4_19;
        let mut t4 = a0 * b4 + a1 * b3 + a2 * b2 + a3 * b1 + a4 * b0;

        let mut r0 = (t0 as u64) & MASK51;
        t1 += t0 >> 51;
        let mut r1 = (t1 as u64) & MASK51;
        t2 += t1 >> 51;
        let r2 = (t2 as u64) & MASK51;
        t3 += t2 >> 51;
        let r3 = (t3 as u64) & MASK51;
        t4 += t3 >> 51;
        let r4 = (t4 as u64) & MASK51;
        t0 = (r0 as u128) + (t4 >> 51) * 19;
        r0 = (t0 as u64) & MASK51;
        r1 += (t0 >> 51) as u64;
        Self([r0, r1, r2, r3, r4])
    }

    #[inline]
    fn sq(self) -> Self {
        let [a0, a1, a2, a3, a4] = [self.0[0] as u128, self.0[1] as u128, self.0[2] as u128, self.0[3] as u128, self.0[4] as u128];
        let [a0_2, a1_2, a3_19, a4_19] = [a0 * 2, a1 * 2, a3 * 19, a4 * 19];
        let [a3_38, a4_38] = [a3_19 * 2, a4_19 * 2];

        let mut t0 = a0 * a0 + a1 * a4_38 + a2 * a3_38;
        let mut t1 = a0_2 * a1 + a2 * a4_38 + a3 * a3_19;
        let mut t2 = a0_2 * a2 + a1 * a1 + a3 * a4_38;
        let mut t3 = a0_2 * a3 + a1_2 * a2 + a4 * a4_19;
        let mut t4 = a0_2 * a4 + a1_2 * a3 + a2 * a2;

        let mut r0 = (t0 as u64) & MASK51;
        t1 += t0 >> 51;
        let mut r1 = (t1 as u64) & MASK51;
        t2 += t1 >> 51;
        let r2 = (t2 as u64) & MASK51;
        t3 += t2 >> 51;
        let r3 = (t3 as u64) & MASK51;
        t4 += t3 >> 51;
        let r4 = (t4 as u64) & MASK51;
        t0 = (r0 as u128) + (t4 >> 51) * 19;
        r0 = (t0 as u64) & MASK51;
        r1 += (t0 >> 51) as u64;
        Self([r0, r1, r2, r3, r4])
    }

    fn sq_n(mut self, n: usize) -> Self {
        let mut i = 0usize;
        while i < n {
            self = self.sq();
            i += 1;
        }
        self
    }

    /// Computes `self^((p - 5) / 8) = self^(2^252 - 3)`.
    fn pow22523(self) -> Self {
        let t0 = self.sq(); // 2
        let t1 = t0.sq_n(2); // 8
        let t2 = self.mul(t1); // 9
        let t3 = t0.mul(t2); // 11
        let t4 = t3.sq(); // 22
        let t5 = t2.mul(t4); // 2^5 - 1
        let t6 = t5.sq_n(5).mul(t5); // 2^10 - 1
        let t7 = t6.sq_n(10).mul(t6); // 2^20 - 1
        let t8 = t7.sq_n(20).mul(t7); // 2^40 - 1
        let t9 = t8.sq_n(10).mul(t6); // 2^50 - 1
        let t10 = t9.sq_n(50).mul(t9); // 2^100 - 1
        let t11 = t10.sq_n(100).mul(t10); // 2^200 - 1
        let t12 = t11.sq_n(50).mul(t9); // 2^250 - 1
        t12.sq_n(2).mul(self) // 2^252 - 3
    }

    /// Computes `self^(p - 2) = self^(-1) mod p` (returns 0 for 0).
    fn invert(self) -> Self {
        // p - 2 = 2^255 - 21 = 8 * (2^252 - 3) + 3.
        let p2523 = self.pow22523();
        let x3 = self.sq().mul(self);
        p2523.sq_n(3).mul(x3)
    }

    fn to_bytes(self) -> [u8; 32] {
        let mut h = Self::carry(Self::carry(self.0).0).0;
        let mut q = (h[0] + 19) >> 51;
        q = (h[1] + q) >> 51;
        q = (h[2] + q) >> 51;
        q = (h[3] + q) >> 51;
        q = (h[4] + q) >> 51;

        h[0] += 19 * q;
        let mut c = h[0] >> 51;
        h[0] &= MASK51;
        h[1] += c;
        c = h[1] >> 51;
        h[1] &= MASK51;
        h[2] += c;
        c = h[2] >> 51;
        h[2] &= MASK51;
        h[3] += c;
        c = h[3] >> 51;
        h[3] &= MASK51;
        h[4] += c;
        h[4] &= MASK51;

        let mut out = [0u8; 32];
        let w0 = h[0] | (h[1] << 51);
        let w1 = (h[1] >> 13) | (h[2] << 38);
        let w2 = (h[2] >> 26) | (h[3] << 25);
        let w3 = (h[3] >> 39) | (h[4] << 12);
        out[0..8].copy_from_slice(&w0.to_le_bytes());
        out[8..16].copy_from_slice(&w1.to_le_bytes());
        out[16..24].copy_from_slice(&w2.to_le_bytes());
        out[24..32].copy_from_slice(&w3.to_le_bytes());
        out
    }

    /// Decodes a 255-bit canonical `y` coordinate and top sign bit from a compressed Ed25519 point.
    /// Rejects non-canonical encodings `y >= 2^255 - 19`.
    fn from_compressed_y(bytes: &[u8; 32]) -> Option<(Self, u8)> {
        let sign = bytes[31] >> 7;
        let mut b = *bytes;
        b[31] &= 0x7f;
        let w0 = u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]);
        let w1 = u64::from_le_bytes([b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]]);
        let w2 = u64::from_le_bytes([b[16], b[17], b[18], b[19], b[20], b[21], b[22], b[23]]);
        let w3 = u64::from_le_bytes([b[24], b[25], b[26], b[27], b[28], b[29], b[30], b[31]]);

        let h0 = w0 & MASK51;
        let h1 = ((w0 >> 51) | (w1 << 13)) & MASK51;
        let h2 = ((w1 >> 38) | (w2 << 26)) & MASK51;
        let h3 = ((w2 >> 25) | (w3 << 39)) & MASK51;
        let h4 = (w3 >> 12) & MASK51;

        if h1 == MASK51 && h2 == MASK51 && h3 == MASK51 && h4 == MASK51 && h0 >= (MASK51 - 18) {
            return None;
        }
        Some((Self([h0, h1, h2, h3, h4]), sign))
    }

    #[inline]
    const fn ct_select(a: Self, b: Self, choice: u64) -> Self {
        let mask = 0u64.wrapping_sub(choice & 1);
        Self([a.0[0] ^ (mask & (a.0[0] ^ b.0[0])), a.0[1] ^ (mask & (a.0[1] ^ b.0[1])), a.0[2] ^ (mask & (a.0[2] ^ b.0[2])), a.0[3] ^ (mask & (a.0[3] ^ b.0[3])), a.0[4] ^ (mask & (a.0[4] ^ b.0[4]))])
    }
}

/// Precomputed cached representation `(Y - X, Y + X, 2*Z, 2*d*T)` for fast unified addition.
#[derive(Clone, Copy)]
struct CachedPoint {
    y_minus_x: Fe,
    y_plus_x: Fe,
    z2: Fe,
    t2d: Fe,
}

impl CachedPoint {
    const IDENTITY: Self = Self { y_minus_x: Fe::ONE, y_plus_x: Fe::ONE, z2: Fe::TWO, t2d: Fe::ZERO };

    #[inline]
    fn from_point(p: Point) -> Self {
        Self { y_minus_x: p.y.sub(p.x), y_plus_x: p.y.add(p.x), z2: p.z.add(p.z), t2d: p.t.mul(Fe::D2) }
    }

    #[inline]
    const fn ct_select(a: Self, b: Self, choice: u64) -> Self {
        Self { y_minus_x: Fe::ct_select(a.y_minus_x, b.y_minus_x, choice), y_plus_x: Fe::ct_select(a.y_plus_x, b.y_plus_x, choice), z2: Fe::ct_select(a.z2, b.z2, choice), t2d: Fe::ct_select(a.t2d, b.t2d, choice) }
    }
}

/// Extended twisted Edwards point `(X : Y : Z : T)` with `x = X/Z`, `y = Y/Z`, `x*y = T/Z`.
#[derive(Clone, Copy)]
struct Point {
    x: Fe,
    y: Fe,
    z: Fe,
    t: Fe,
}

impl Point {
    const IDENTITY: Self = Self { x: Fe::ZERO, y: Fe::ONE, z: Fe::ONE, t: Fe::ZERO };

    /// Standard Ed25519 base point `B` (RFC 8032 §5.1).
    const BASE: Self = Self {
        x: Fe([1_738_742_601_995_546, 1_146_398_526_822_698, 2_070_867_633_025_821, 562_264_141_797_630, 587_772_402_128_613]),
        y: Fe([1_801_439_850_948_184, 1_351_079_888_211_148, 450_359_962_737_049, 900_719_925_474_099, 1_801_439_850_948_198]),
        z: Fe::ONE,
        t: Fe([1_841_354_044_333_475, 16_398_895_984_059, 755_974_180_946_558, 900_171_276_175_154, 1_821_297_809_914_039]),
    };

    /// Dedicated doubling for `a = -1` twisted Edwards curves (`dbl-2008-hwcd`).
    #[inline]
    fn double(self) -> Self {
        let a = self.x.sq();
        let b = self.y.sq();
        let c = self.z.sq();
        let c = c.add(c);
        let g = b.sub(a);
        let f = c.sub(g);
        let h = a.add(b);
        let e = self.x.add(self.y).sq().sub(h);
        Self { x: e.mul(f), y: g.mul(h), z: f.mul(g), t: e.mul(h) }
    }

    /// Complete unified addition with a [`CachedPoint`] (`add-2008-hwcd-3`).
    #[inline]
    fn add_cached(self, rhs: CachedPoint) -> Self {
        let a = self.y.sub(self.x).mul(rhs.y_minus_x);
        let b = self.y.add(self.x).mul(rhs.y_plus_x);
        let c = self.t.mul(rhs.t2d);
        let d = self.z.mul(rhs.z2);
        let e = b.sub(a);
        let f = d.sub(c);
        let g = d.add(c);
        let h = b.add(a);
        Self { x: e.mul(f), y: g.mul(h), z: f.mul(g), t: e.mul(h) }
    }

    #[inline]
    const fn neg(self) -> Self {
        Self { x: self.x.neg(), y: self.y, z: self.z, t: self.t.neg() }
    }

    fn build_window_table(self) -> [CachedPoint; 16] {
        let mut table = [CachedPoint::IDENTITY; 16];
        let p_cached = CachedPoint::from_point(self);
        table[1] = p_cached;
        let mut cur = self;
        let mut i = 2usize;
        while i < 16 {
            cur = cur.add_cached(p_cached);
            table[i] = CachedPoint::from_point(cur);
            i += 1;
        }
        table
    }

    #[inline]
    fn ct_lookup_window(table: &[CachedPoint; 16], idx: u8) -> CachedPoint {
        let mut res = table[0];
        let mut i = 1usize;
        while i < 16 {
            let eq = (((idx ^ (i as u8)) as u64).wrapping_sub(1) >> 63) & 1;
            res = CachedPoint::ct_select(res, table[i], eq);
            i += 1;
        }
        res
    }

    /// Constant-time 4-bit fixed-window scalar multiplication `scalar * self`.
    fn scalar_mul(self, scalar: &[u8; 32]) -> Self {
        let table = self.build_window_table();
        let mut acc = Self::IDENTITY;
        let mut nibble_idx = 64usize;
        while nibble_idx > 0 {
            nibble_idx -= 1;
            if nibble_idx < 63 {
                acc = acc.double().double().double().double();
            }
            let nib = (scalar[nibble_idx >> 1] >> ((nibble_idx & 1) << 2)) & 0x0f;
            acc = acc.add_cached(Self::ct_lookup_window(&table, nib));
        }
        acc
    }

    /// Constant-time 4-bit Shamir's trick double scalar multiplication `s1 * p1 + s2 * p2`.
    fn double_scalar_mul(s1: &[u8; 32], p1: Self, s2: &[u8; 32], p2: Self) -> Self {
        let t1 = p1.build_window_table();
        let t2 = p2.build_window_table();
        let mut acc = Self::IDENTITY;
        let mut nibble_idx = 64usize;
        while nibble_idx > 0 {
            nibble_idx -= 1;
            if nibble_idx < 63 {
                acc = acc.double().double().double().double();
            }
            let byte_idx = nibble_idx >> 1;
            let shift = (nibble_idx & 1) << 2;
            let n1 = (s1[byte_idx] >> shift) & 0x0f;
            let n2 = (s2[byte_idx] >> shift) & 0x0f;
            acc = acc.add_cached(Self::ct_lookup_window(&t1, n1));
            acc = acc.add_cached(Self::ct_lookup_window(&t2, n2));
        }
        acc
    }

    fn to_bytes(self) -> [u8; 32] {
        let z_inv = self.z.invert();
        let x = self.x.mul(z_inv);
        let y = self.y.mul(z_inv);
        let mut out = y.to_bytes();
        out[31] |= (x.to_bytes()[0] & 1) << 7;
        out
    }

    /// Strict RFC 8032 §5.1.3 point decompression.
    fn from_bytes(bytes: &[u8; 32]) -> Option<Self> {
        let (y, sign) = Fe::from_compressed_y(bytes)?;
        let y2 = y.sq();
        let u = y2.sub(Fe::ONE);
        let v = Fe::D.mul(y2).add(Fe::ONE);

        // x = u * v^3 * (u * v^7)^((p - 5) / 8)
        let v2 = v.sq();
        let v3 = v2.mul(v);
        let v7 = v3.sq().mul(v);
        let uv3 = u.mul(v3);
        let uv7 = u.mul(v7);
        let mut x = uv3.mul(uv7.pow22523());

        let vx2 = v.mul(x.sq());
        let vx2_bytes = vx2.to_bytes();
        let u_bytes = u.to_bytes();
        let neg_u_bytes = u.neg().to_bytes();
        if ct_eq(&vx2_bytes, &u_bytes) {
            // x is valid
        } else if ct_eq(&vx2_bytes, &neg_u_bytes) {
            x = x.mul(Fe::SQRT_M1);
        } else {
            return None;
        }

        let x_bytes = x.to_bytes();
        let is_zero = ct_eq(&x_bytes, &[0u8; 32]);
        if is_zero && sign == 1 {
            return None;
        }
        if (x_bytes[0] & 1) != sign {
            x = x.neg();
        }
        Some(Self { x, y, z: Fe::ONE, t: x.mul(y) })
    }
}

/// Group order `L = 2^252 + 27742317777372353535851937790883648493` in 4 little-endian `u64` limbs.
static SCALAR_L: [u64; 4] = [0x5812_631a_5cf5_d3ed, 0x14de_f9de_a2f7_9cd6, 0x0000_0000_0000_0000, 0x1000_0000_0000_0000];

/// Returns `true` iff the 256-bit little-endian scalar is strictly less than `L`.
fn scalar_is_canonical(s: &[u8; 32]) -> bool {
    let limbs = [
        u64::from_le_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]]),
        u64::from_le_bytes([s[8], s[9], s[10], s[11], s[12], s[13], s[14], s[15]]),
        u64::from_le_bytes([s[16], s[17], s[18], s[19], s[20], s[21], s[22], s[23]]),
        u64::from_le_bytes([s[24], s[25], s[26], s[27], s[28], s[29], s[30], s[31]]),
    ];
    let mut borrow = 0u64;
    let mut i = 0usize;
    while i < 4 {
        let (d0, b0) = limbs[i].overflowing_sub(SCALAR_L[i]);
        let (_, b1) = d0.overflowing_sub(borrow);
        borrow = u64::from(b0 || b1);
        i += 1;
    }
    borrow == 1
}

/// Constant-time reduction of a 512-bit little-endian integer modulo `L`.
fn reduce_512_mod_l(x: &[u64; 8]) -> [u8; 32] {
    let mut rem = [0u64; 4];
    let mut bit_idx = 512usize;
    while bit_idx > 0 {
        bit_idx -= 1;
        let bit = (x[bit_idx >> 6] >> (bit_idx & 63)) & 1;
        rem[3] = (rem[3] << 1) | (rem[2] >> 63);
        rem[2] = (rem[2] << 1) | (rem[1] >> 63);
        rem[1] = (rem[1] << 1) | (rem[0] >> 63);
        rem[0] = (rem[0] << 1) | bit;

        let mut diff = [0u64; 4];
        let mut borrow = 0u64;
        let mut k = 0usize;
        while k < 4 {
            let (d0, b0) = rem[k].overflowing_sub(SCALAR_L[k]);
            let (d1, b1) = d0.overflowing_sub(borrow);
            diff[k] = d1;
            borrow = u64::from(b0 || b1);
            k += 1;
        }
        let mask = borrow.wrapping_sub(1);
        k = 0;
        while k < 4 {
            rem[k] = (diff[k] & mask) | (rem[k] & !mask);
            k += 1;
        }
    }
    let mut out = [0u8; 32];
    out[0..8].copy_from_slice(&rem[0].to_le_bytes());
    out[8..16].copy_from_slice(&rem[1].to_le_bytes());
    out[16..24].copy_from_slice(&rem[2].to_le_bytes());
    out[24..32].copy_from_slice(&rem[3].to_le_bytes());
    out
}

fn scalar_from_hash64(hash: &[u8; 64]) -> [u8; 32] {
    let mut x = [0u64; 8];
    let mut i = 0usize;
    while i < 8 {
        let o = i * 8;
        x[i] = u64::from_le_bytes([hash[o], hash[o + 1], hash[o + 2], hash[o + 3], hash[o + 4], hash[o + 5], hash[o + 6], hash[o + 7]]);
        i += 1;
    }
    reduce_512_mod_l(&x)
}

/// Computes `(a * b + c) mod L` in constant time.
fn scalar_muladd(a: &[u8; 32], b: &[u8; 32], c: &[u8; 32]) -> [u8; 32] {
    let to_limbs = |s: &[u8; 32]| -> [u64; 4] {
        [
            u64::from_le_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]]),
            u64::from_le_bytes([s[8], s[9], s[10], s[11], s[12], s[13], s[14], s[15]]),
            u64::from_le_bytes([s[16], s[17], s[18], s[19], s[20], s[21], s[22], s[23]]),
            u64::from_le_bytes([s[24], s[25], s[26], s[27], s[28], s[29], s[30], s[31]]),
        ]
    };
    let (al, bl, cl) = (to_limbs(a), to_limbs(b), to_limbs(c));
    let mut prod = [0u64; 8];
    let mut i = 0usize;
    while i < 4 {
        let mut carry = 0u128;
        let mut j = 0usize;
        while j < 4 {
            let acc = (prod[i + j] as u128) + (al[i] as u128) * (bl[j] as u128) + carry;
            prod[i + j] = acc as u64;
            carry = acc >> 64;
            j += 1;
        }
        prod[i + 4] = prod[i + 4].wrapping_add(carry as u64);
        i += 1;
    }
    let mut carry = 0u128;
    i = 0;
    while i < 4 {
        let acc = (prod[i] as u128) + (cl[i] as u128) + carry;
        prod[i] = acc as u64;
        carry = acc >> 64;
        i += 1;
    }
    while i < 8 && carry != 0 {
        let acc = (prod[i] as u128) + carry;
        prod[i] = acc as u64;
        carry = acc >> 64;
        i += 1;
    }
    reduce_512_mod_l(&prod)
}

#[inline]
fn clamp_ed25519_scalar(mut s: [u8; 32]) -> [u8; 32] {
    s[0] &= 248;
    s[31] &= 127;
    s[31] |= 64;
    s
}

/// Derives the 32-byte RFC 8032 Ed25519 public key from a 32-byte private seed.
pub fn ed25519_public_key(seed: &[u8; 32]) -> [u8; 32] {
    let h = Sha512::digest(seed);
    let mut a = [0u8; 32];
    a.copy_from_slice(&h[..32]);
    let a = clamp_ed25519_scalar(a);
    Point::BASE.scalar_mul(&a).to_bytes()
}

/// Signs `msg` with a 32-byte RFC 8032 Ed25519 private seed, returning the 64-byte signature `(R || S)`.
pub fn ed25519_sign(seed: &[u8; 32], msg: &[u8]) -> [u8; 64] {
    let h = Sha512::digest(seed);
    let mut a = [0u8; 32];
    a.copy_from_slice(&h[..32]);
    let a = clamp_ed25519_scalar(a);
    let prefix = &h[32..64];
    let pk = Point::BASE.scalar_mul(&a).to_bytes();

    let mut r_hash = Sha512::new();
    r_hash.update(prefix);
    r_hash.update(msg);
    let r = scalar_from_hash64(&r_hash.finalize());
    let cap_r = Point::BASE.scalar_mul(&r).to_bytes();

    let mut k_hash = Sha512::new();
    k_hash.update(&cap_r);
    k_hash.update(&pk);
    k_hash.update(msg);
    let k = scalar_from_hash64(&k_hash.finalize());
    let s = scalar_muladd(&k, &a, &r);

    let mut sig = [0u8; 64];
    sig[..32].copy_from_slice(&cap_r);
    sig[32..64].copy_from_slice(&s);
    sig
}

/// Verifies an RFC 8032 Ed25519 signature over `msg` against `public_key`.
///
/// Enforces canonical scalar `S < L` and canonical point decoding for both
/// `public_key` and `R`, checking `S * B - k * A == R` in constant time.
pub fn ed25519_verify(public_key: &[u8; 32], msg: &[u8], signature: &[u8; 64]) -> bool {
    let mut r_bytes = [0u8; 32];
    let mut s_bytes = [0u8; 32];
    r_bytes.copy_from_slice(&signature[..32]);
    s_bytes.copy_from_slice(&signature[32..64]);

    if !scalar_is_canonical(&s_bytes) {
        return false;
    }
    let Some(a_point) = Point::from_bytes(public_key) else {
        return false;
    };
    let Some(r_point) = Point::from_bytes(&r_bytes) else {
        return false;
    };

    let mut k_hash = Sha512::new();
    k_hash.update(&r_bytes);
    k_hash.update(public_key);
    k_hash.update(msg);
    let k = scalar_from_hash64(&k_hash.finalize());

    let check = Point::double_scalar_mul(&s_bytes, Point::BASE, &k, a_point.neg());
    let rx_z = r_point.x.mul(check.z);
    let ry_z = r_point.y.mul(check.z);
    ct_eq(&check.x.to_bytes(), &rx_z.to_bytes()) & ct_eq(&check.y.to_bytes(), &ry_z.to_bytes())
}
