//! Constant-time cryptographic primitives for RFC 9421 HTTP Message Signatures.
//!
//! ```
//! use marbhttp_header_secure::sig_crypto::{ct_eq, Sha256};
//!
//! let digest = Sha256::digest(b"marbhttp-rfc9421");
//! assert!(ct_eq(&digest, &digest));
//! # #[cfg(feature = "crypto")]
//! # {
//! #     use marbhttp_header_secure::sig_crypto::{ed25519_public_key, ed25519_sign, ed25519_verify};
//! #     let seed = [7u8; 32];
//! #     let pk = ed25519_public_key(&seed);
//! #     let sig = ed25519_sign(&seed, b"marbhttp-rfc9421");
//! #     assert!(ed25519_verify(&pk, b"marbhttp-rfc9421", &sig));
//! #     assert!(!ed25519_verify(&pk, b"tampered", &sig));
//! # }
//! ```

/// Compares two byte slices in constant time with respect to their contents.
#[inline]
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    crate::ret_if!(a.len() != b.len(), false);
    let (mut diff, mut i) = (0u8, 0usize);
    while i < a.len() {
        diff |= a[i] ^ b[i];
        i += 1;
    }
    core::hint::black_box(diff) == 0
}
crate::pub_getters! {
#[inline] fn constant_time_eq(a: &[u8], b: &[u8]) -> bool => ct_eq(a, b), "Alias for [`ct_eq`]: compares two byte slices in constant time without early exit on mismatch.";
}
#[cfg(feature = "crypto")]
#[doc = "Derives the 32-byte RFC 8032 Ed25519 public key from a 32-byte private seed."]
pub fn ed25519_public_key(seed: &[u8; 32]) -> [u8; 32] {
    ed25519_impl::public_key_inner(seed)
}
#[inline(always)]
fn zeroize_slice<T: Copy>(buf: &mut [T], zero: T) {
    buf.fill(zero);
    core::hint::black_box(buf);
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}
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
// SHA-256 (FIPS 180-4) & HMAC-SHA256 (RFC 2104)
/// FIPS 180-4 SHA-256 round constants (64-byte aligned).
pub static SHA256_K: crate::Aligned64<[u32; 64]> = crate::Aligned64([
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
macro_rules! def_sha2_hmac {
    (
        struct $name:ident, doc = $doc:literal, alg = $alg:literal,
        word = $word:ty, word_bytes = $wb:literal,
        block = $blk:literal, pad_lim = $pad:literal, digest = $dig:literal,
        rounds = $rnd:literal, len_ty = $lty:ty, k = $k:ident,
        iv = [$($iv:expr),+ $(,)?],
        s0_w = ($w0a:literal, $w0b:literal, $w0c:literal),
        s1_w = ($w1a:literal, $w1b:literal, $w1c:literal),
        s0_r = ($r0a:literal, $r0b:literal, $r0c:literal),
        s1_r = ($r1a:literal, $r1b:literal, $r1c:literal),
        hmac = $hmac_fn:ident, hmac_doc = $hmac_doc:literal,
        verify = $ver_fn:ident, verify_doc = $ver_doc:literal
    ) => {
        #[doc = $doc]
        #[derive(Clone, Debug)]
        pub struct $name {
            state: [$word; 8],
            block: [u8; $blk],
            block_len: usize,
            total_bytes: $lty,
        }
        crate::impl_default!($name => Self::new());
        impl Drop for $name {
            #[inline]
            fn drop(&mut self) {
                zeroize_slice(&mut self.state, 0);
                zeroize_slice(&mut self.block, 0);
                self.block_len = 0;
                self.total_bytes = 0;
            }
        }
        impl $name {
            #[doc = concat!("Output digest size in bytes (`", stringify!($dig), "`).")]
            pub const DIGEST_LEN: usize = $dig;
            #[doc = concat!("Internal compression block size in bytes (`", stringify!($blk), "`).")]
            pub const BLOCK_LEN: usize = $blk;
            const INIT: [$word; 8] = [$($iv),+];
            #[inline(always)]
            const fn from_iv(iv: [$word; 8]) -> Self {
                Self { state: iv, block: [0u8; $blk], block_len: 0, total_bytes: 0 }
            }
            #[doc = concat!("Creates a new ", $alg, " streaming hasher.")]
            #[inline(always)]
            pub const fn new() -> Self {
                Self::from_iv(Self::INIT)
            }
            #[inline(always)]
            fn reset_with_iv(&mut self, iv: [$word; 8]) {
                zeroize_slice(&mut self.state, 0);
                zeroize_slice(&mut self.block, 0);
                self.state = iv;
                self.block_len = 0;
                self.total_bytes = 0;
            }
            #[doc = "Resets the hasher state to its initial value for reuse."]
            #[inline(always)]
            pub fn reset(&mut self) {
                self.reset_with_iv(Self::INIT);
            }
            #[inline(always)]
            fn encode_state(state: &[$word; 8]) -> [u8; $dig] {
                let mut out = [0u8; $dig];
                for (dst, &word) in out.as_chunks_mut::<$wb>().0.iter_mut().zip(state) {
                    *dst = word.to_be_bytes();
                }
                out
            }
            #[inline]
            pub(crate) fn compress(state: &mut [$word; 8], block: &[u8; $blk]) {
                let mut w = [0 as $word; $rnd];
                for (slot, chunk) in w[..16].iter_mut().zip(block.as_chunks::<$wb>().0) {
                    *slot = <$word>::from_be_bytes(*chunk);
                }
                let sigma1 = |x: $word| x.rotate_right($w1a) ^ x.rotate_right($w1b) ^ (x >> $w1c);
                let mut i = 16usize;
                while i < $rnd {
                    let mut t = [0 as $word; 4];
                    for (j, slot) in t.iter_mut().enumerate() {
                        let x = w[i + j - 15];
                        let s0 = x.rotate_right($w0a) ^ x.rotate_right($w0b) ^ (x >> $w0c);
                        *slot = w[i + j - 16].wrapping_add(s0).wrapping_add(w[i + j - 7]);
                    }
                    let w0 = t[0].wrapping_add(sigma1(w[i - 2]));
                    let w1 = t[1].wrapping_add(sigma1(w[i - 1]));
                    let w2 = t[2].wrapping_add(sigma1(w0));
                    let w3 = t[3].wrapping_add(sigma1(w1));
                    w[i..i + 4].copy_from_slice(&[w0, w1, w2, w3]);
                    i += 4;
                }
                for (wi, &ki) in w.iter_mut().zip(&$k.0) {
                    *wi = wi.wrapping_add(ki);
                }
                let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
                macro_rules! round {
                    ($a:ident, $b:ident, $c:ident, $d:ident, $e:ident, $f:ident, $g:ident, $h:ident, $idx:expr) => {{
                        let s1 = $e.rotate_right($r1a) ^ $e.rotate_right($r1b) ^ $e.rotate_right($r1c);
                        let ch = ($e & $f) ^ ((!$e) & $g);
                        let t1 = $h.wrapping_add(s1).wrapping_add(ch).wrapping_add(w[$idx]);
                        let s0 = $a.rotate_right($r0a) ^ $a.rotate_right($r0b) ^ $a.rotate_right($r0c);
                        let maj = ($a & $b) ^ ($a & $c) ^ ($b & $c);
                        $d = $d.wrapping_add(t1);
                        $h = t1.wrapping_add(s0).wrapping_add(maj);
                    }};
                }
                let mut i = 0usize;
                while i < $rnd {
                    round!(a, b, c, d, e, f, g, h, i);
                    round!(h, a, b, c, d, e, f, g, i + 1);
                    round!(g, h, a, b, c, d, e, f, i + 2);
                    round!(f, g, h, a, b, c, d, e, i + 3);
                    round!(e, f, g, h, a, b, c, d, i + 4);
                    round!(d, e, f, g, h, a, b, c, i + 5);
                    round!(c, d, e, f, g, h, a, b, i + 6);
                    round!(b, c, d, e, f, g, h, a, i + 7);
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
                zeroize_slice(&mut w, 0 as $word);
            }
            #[doc = concat!("Feeds `data` into the ", $alg, " hasher.")]
            pub fn update(&mut self, data: &[u8]) {
                crate::ret_if!(data.is_empty());
                self.total_bytes = self.total_bytes.wrapping_add(data.len() as $lty);
                let state = &mut self.state;
                update_blocks::<$blk>(&mut self.block, &mut self.block_len, data, |blk| Self::compress(state, blk));
            }
            #[doc = concat!("Finalizes the ", $alg, " computation and returns the ", stringify!($dig), "-byte digest.")]
            #[inline]
            pub fn finalize(mut self) -> [u8; $dig] {
                let len_be = self.total_bytes.wrapping_mul(8).to_be_bytes();
                let state = &mut self.state;
                finalize_blocks::<$blk, $pad>(&mut self.block, &mut self.block_len, &len_be, |blk| Self::compress(state, blk));
                Self::encode_state(&self.state)
            }
            fn finalize_state_reset(&mut self, iv: [$word; 8]) -> [$word; 8] {
                let len_be = self.total_bytes.wrapping_mul(8).to_be_bytes();
                let state = &mut self.state;
                finalize_blocks::<$blk, $pad>(&mut self.block, &mut self.block_len, &len_be, |blk| Self::compress(state, blk));
                let out = self.state;
                self.reset_with_iv(iv);
                out
            }
            #[doc = concat!("Finalizes the ", $alg, " computation, returns the ", stringify!($dig), "-byte digest, and resets the hasher for reuse.")]
            pub fn finalize_reset(&mut self) -> [u8; $dig] {
                let mut state = self.finalize_state_reset(Self::INIT);
                let out = Self::encode_state(&state);
                zeroize_slice(&mut state, 0 as $word);
                out
            }
            fn digest_state_with_iv(iv: [$word; 8], data: &[u8]) -> [$word; 8] {
                let mut state = iv;
                let (chunks, rem) = data.as_chunks::<$blk>();
                for chunk in chunks {
                    Self::compress(&mut state, chunk);
                }
                let (mut block, mut block_len) = ([0u8; $blk], rem.len());
                block[..block_len].copy_from_slice(rem);
                let len_be = (data.len() as $lty).wrapping_mul(8).to_be_bytes();
                finalize_blocks::<$blk, $pad>(&mut block, &mut block_len, &len_be, |blk| Self::compress(&mut state, blk));
                zeroize_slice(&mut block, 0u8);
                state
            }
            #[doc = concat!("Computes the ", $alg, " digest of `data` in one shot.")]
            #[inline]
            pub fn digest(data: &[u8]) -> [u8; $dig] {
                let mut state = Self::digest_state_with_iv(Self::INIT, data);
                let out = Self::encode_state(&state);
                zeroize_slice(&mut state, 0 as $word);
                out
            }
            #[cfg(feature = "crypto")]
            #[inline]
            fn digest_secret(data: &[u8]) -> [u8; $dig] {
                let mut h = Self::new();
                h.update(data);
                h.finalize()
            }
        }
        #[cfg(feature = "crypto")]
        #[doc = $hmac_doc]
        pub fn $hmac_fn(key: &[u8], msg: &[u8]) -> [u8; $dig] {
            let mut k_block = crate::auth::ZeroizeBuf([0u8; $blk]);
            if key.len() > $blk {
                let hashed_key = crate::auth::ZeroizeBuf($name::digest_secret(key));
                k_block.0[..$dig].copy_from_slice(&hashed_key.0);
            } else {
                k_block.0[..key.len()].copy_from_slice(key);
            }
            let mut ipad = crate::auth::ZeroizeBuf([0x36u8; $blk]);
            let mut opad = crate::auth::ZeroizeBuf([0x5cu8; $blk]);
            for i in 0..$blk {
                ipad.0[i] ^= k_block.0[i];
                opad.0[i] ^= k_block.0[i];
            }
            let mut inner = $name::new();
            inner.update(&ipad.0);
            inner.update(msg);
            let (inner_hash, mut outer) = (crate::auth::ZeroizeBuf(inner.finalize()), $name::new());
            outer.update(&opad.0);
            outer.update(&inner_hash.0);
            outer.finalize()
        }
        #[cfg(feature = "crypto")]
        #[doc = $ver_doc]
        #[inline]
        pub fn $ver_fn(key: &[u8], msg: &[u8], mac: &[u8]) -> bool {
            let expected = crate::auth::ZeroizeBuf($hmac_fn(key, msg));
            ct_eq(&expected.0, mac)
        }
    };
}
def_sha2_hmac! {
    struct Sha256, doc = "Pure-safe, `no_std` FIPS 180-4 SHA-256 streaming hasher.", alg = "SHA-256",
    word = u32, word_bytes = 4,
    block = 64, pad_lim = 56, digest = 32, rounds = 64, len_ty = u64, k = SHA256_K,
    iv = [0x6a09_e667, 0xbb67_ae85, 0x3c6e_f372, 0xa54f_f53a, 0x510e_527f, 0x9b05_688c, 0x1f83_d9ab, 0x5be0_cd19],
    s0_w = (7, 18, 3), s1_w = (17, 19, 10),
    s0_r = (2, 13, 22), s1_r = (6, 11, 25),
    hmac = hmac_sha256, hmac_doc = "Computes an RFC 2104 HMAC-SHA256 authentication tag over `msg` using `key`.",
    verify = verify_hmac_sha256, verify_doc = "Verifies an RFC 2104 HMAC-SHA256 tag in constant time."
}
// SHA-512 (FIPS 180-4) & HMAC-SHA512 (RFC 2104)
/// FIPS 180-4 SHA-512 round constants (64-byte aligned).
pub static SHA512_K: crate::Aligned64<[u64; 80]> = crate::Aligned64([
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
def_sha2_hmac! {
    struct Sha512, doc = "Pure-safe, `no_std` FIPS 180-4 SHA-512 streaming hasher.", alg = "SHA-512",
    word = u64, word_bytes = 8,
    block = 128, pad_lim = 112, digest = 64, rounds = 80, len_ty = u128, k = SHA512_K,
    iv = [0x6a09_e667_f3bc_c908, 0xbb67_ae85_84ca_a73b, 0x3c6e_f372_fe94_f82b, 0xa54f_f53a_5f1d_36f1, 0x510e_527f_ade6_82d1, 0x9b05_688c_2b3e_6c1f, 0x1f83_d9ab_fb41_bd6b, 0x5be0_cd19_137e_2179],
    s0_w = (1, 8, 7), s1_w = (19, 61, 6),
    s0_r = (28, 34, 39), s1_r = (14, 18, 41),
    hmac = hmac_sha512, hmac_doc = "Computes an RFC 2104 HMAC-SHA512 authentication tag over `msg` using `key`.",
    verify = verify_hmac_sha512, verify_doc = "Verifies an RFC 2104 HMAC-SHA512 tag in constant time."
}
/// Pure-safe, `no_std` FIPS 180-4 SHA-384 streaming hasher sharing [`Sha512`] compression and `SHA512_K`.
#[derive(Clone, Debug)]
pub struct Sha384 {
    inner: Sha512,
}
crate::impl_default!(Sha384 => Self::new());
impl Sha384 {
    crate::pub_consts! {
        "Output digest size in bytes (`48`)." => DIGEST_LEN: usize = 48;
        "Internal compression block size in bytes (`128`)." => BLOCK_LEN: usize = 128;
    }
    const INIT: [u64; 8] = [0xcbbb_9d5d_c105_9ed8, 0x629a_292a_367c_d507, 0x9159_015a_3070_dd17, 0x152f_ecd8_f70e_5939, 0x6733_2667_ffc0_0b31, 0x8eb4_4a87_6858_1511, 0xdb0c_2e0d_64f9_8fa7, 0x47b5_481d_befa_4fa4];
    crate::pub_getters! {
    #[inline] const fn new() -> Self => Self { inner: Sha512::from_iv(Self::INIT) }, "Creates a new SHA-384 streaming hasher.";
    }
    crate::pub_getters! {
        #[inline] reset(&mut self) => self.inner.reset_with_iv(Self::INIT), "Resets the hasher state to its initial value for reuse.";
        #[inline] update(&mut self, data: &[u8]) => self.inner.update(data), "Feeds `data` into the SHA-384 hasher.";
    }
    #[doc = "Finalizes the SHA-384 computation, returns the 48-byte digest, and resets the hasher for reuse."]
    #[inline]
    pub fn finalize_reset(&mut self) -> [u8; 48] {
        let mut state = self.inner.finalize_state_reset(Self::INIT);
        let out = Self::encode_state(&state);
        zeroize_slice(&mut state, 0u64);
        out
    }
    #[doc = "Computes the SHA-384 digest of `data` in one shot."]
    #[inline]
    pub fn digest(data: &[u8]) -> [u8; 48] {
        let mut state = Sha512::digest_state_with_iv(Self::INIT, data);
        let out = Self::encode_state(&state);
        zeroize_slice(&mut state, 0u64);
        out
    }
    #[inline]
    fn encode_state(state: &[u64; 8]) -> [u8; 48] {
        let mut out = [0u8; 48];
        for (dst, &word) in out.as_chunks_mut::<8>().0.iter_mut().zip(&state[..6]) {
            *dst = word.to_be_bytes();
        }
        out
    }
    /// Finalizes the SHA-384 computation and returns the 48-byte digest.
    #[inline]
    pub fn finalize(mut self) -> [u8; 48] {
        let len_be = self.inner.total_bytes.wrapping_mul(8).to_be_bytes();
        let state = &mut self.inner.state;
        finalize_blocks::<128, 112>(&mut self.inner.block, &mut self.inner.block_len, &len_be, |blk| Sha512::compress(state, blk));
        Self::encode_state(&self.inner.state)
    }
}
// RFC 8032 Ed25519 (GF(2^255 - 19), Extended Edwards Coordinates)
#[cfg(feature = "crypto")]
mod ed25519_impl {
    use super::{zeroize_slice, Sha512};
    const MASK51: u64 = (1u64 << 51) - 1;
    // 2 * p and 4 * p in 5x51-bit limbs: prevent underflow without per-op carry propagation.
    const TWO_P0: u64 = 2 * ((1u64 << 51) - 19);
    const TWO_PN: u64 = 2 * ((1u64 << 51) - 1);
    const FOUR_P0: u64 = 4 * ((1u64 << 51) - 19);
    const FOUR_PN: u64 = 4 * ((1u64 << 51) - 1);
    /// Element of GF(2^255 - 19) in 5 radix-2^51 limbs.
    #[derive(Clone, Copy)]
    struct Fe([u64; 5]);
    impl Fe {
        const ZERO: Self = Self([0; 5]);
        const ONE: Self = Self([1, 0, 0, 0, 0]);
        /// Edwards curve constant `d = -121665 / 121666 mod p`.
        const D: Self = Self([929_955_233_495_203, 466_365_720_129_213, 1_662_059_464_998_953, 2_033_849_074_728_123, 1_442_794_654_840_575]);
        /// `2 * d mod p`.
        const D2: Self = Self([1_859_910_466_990_425, 932_731_440_258_426, 1_072_319_116_312_658, 1_815_898_335_770_999, 633_789_495_995_903]);
        /// `sqrt(-1) = 2^((p - 1) / 4) mod p`.
        const SQRT_M1: Self = Self([1_718_705_420_411_056, 234_908_883_556_509, 2_233_514_472_574_048, 2_117_202_627_021_982, 765_476_049_583_133]);
        #[inline]
        const fn carry(mut h: [u64; 5]) -> Self {
            let mut i = 0usize;
            while i < 4 {
                h[i + 1] += h[i] >> 51;
                h[i] &= MASK51;
                i += 1;
            }
            h[0] += (h[4] >> 51) * 19;
            h[4] &= MASK51;
            Self(h)
        }
        #[inline(always)]
        const fn reduce_u128([mut t0, mut t1, mut t2, mut t3, mut t4]: [u128; 5]) -> Self {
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
        #[inline(always)]
        const fn add(self, rhs: Self) -> Self {
            Self([self.0[0] + rhs.0[0], self.0[1] + rhs.0[1], self.0[2] + rhs.0[2], self.0[3] + rhs.0[3], self.0[4] + rhs.0[4]])
        }
        #[inline(always)]
        const fn neg(self) -> Self {
            Self::ZERO.sub2(self)
        }
        #[inline(always)]
        const fn sub2(self, rhs: Self) -> Self {
            Self([self.0[0] + TWO_P0 - rhs.0[0], self.0[1] + TWO_PN - rhs.0[1], self.0[2] + TWO_PN - rhs.0[2], self.0[3] + TWO_PN - rhs.0[3], self.0[4] + TWO_PN - rhs.0[4]])
        }
        #[inline(always)]
        const fn sub(self, rhs: Self) -> Self {
            Self([self.0[0] + FOUR_P0 - rhs.0[0], self.0[1] + FOUR_PN - rhs.0[1], self.0[2] + FOUR_PN - rhs.0[2], self.0[3] + FOUR_PN - rhs.0[3], self.0[4] + FOUR_PN - rhs.0[4]])
        }
        const fn sq_n(mut self, n: usize) -> Self {
            let mut i = 0usize;
            while i < n {
                self = self.sq();
                i += 1;
            }
            self
        }
        #[inline]
        const fn mul(self, rhs: Self) -> Self {
            let [a0, a1, a2, a3, a4] = [self.0[0] as u128, self.0[1] as u128, self.0[2] as u128, self.0[3] as u128, self.0[4] as u128];
            let [b0, b1, b2, b3, b4] = [rhs.0[0] as u128, rhs.0[1] as u128, rhs.0[2] as u128, rhs.0[3] as u128, rhs.0[4] as u128];
            let [b1_19, b2_19, b3_19, b4_19] = [b1 * 19, b2 * 19, b3 * 19, b4 * 19];
            Self::reduce_u128([
                a0 * b0 + a1 * b4_19 + a2 * b3_19 + a3 * b2_19 + a4 * b1_19,
                a0 * b1 + a1 * b0 + a2 * b4_19 + a3 * b3_19 + a4 * b2_19,
                a0 * b2 + a1 * b1 + a2 * b0 + a3 * b4_19 + a4 * b3_19,
                a0 * b3 + a1 * b2 + a2 * b1 + a3 * b0 + a4 * b4_19,
                a0 * b4 + a1 * b3 + a2 * b2 + a3 * b1 + a4 * b0,
            ])
        }
        #[inline]
        const fn sq(self) -> Self {
            let [a0, a1, a2, a3, a4] = [self.0[0] as u128, self.0[1] as u128, self.0[2] as u128, self.0[3] as u128, self.0[4] as u128];
            let [a0_2, a1_2, a3_19, a4_19] = [a0 * 2, a1 * 2, a3 * 19, a4 * 19];
            let [a3_38, a4_38] = [a3_19 * 2, a4_19 * 2];
            Self::reduce_u128([a0 * a0 + a1 * a4_38 + a2 * a3_38, a0_2 * a1 + a2 * a4_38 + a3 * a3_19, a0_2 * a2 + a1 * a1 + a3 * a4_38, a0_2 * a3 + a1_2 * a2 + a4 * a4_19, a0_2 * a4 + a1_2 * a3 + a2 * a2])
        }
        /// Computes `self^((p - 5) / 8) = self^(2^252 - 3)`.
        const fn pow22523(self) -> Self {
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
        const fn invert(self) -> Self {
            // p - 2 = 2^255 - 21 = 8 * (2^252 - 3) + 3.
            let (p2523, x3) = (self.pow22523(), self.sq().mul(self));
            p2523.sq_n(3).mul(x3)
        }
        /// Packs a field element into canonical 256-bit 4x64-bit little-endian limbs (`< 2^255 - 19`).
        const fn pack(self) -> [u64; 4] {
            let mut h = Self::carry(Self::carry(self.0).0).0;
            let mut q = (h[0] + 19) >> 51;
            q = (h[1] + q) >> 51;
            q = (h[2] + q) >> 51;
            q = (h[3] + q) >> 51;
            q = (h[4] + q) >> 51;
            h[0] += 19 * q;
            let mut i = 0usize;
            while i < 4 {
                h[i + 1] += h[i] >> 51;
                h[i] &= MASK51;
                i += 1;
            }
            h[4] &= MASK51;
            [h[0] | (h[1] << 51), (h[1] >> 13) | (h[2] << 38), (h[2] >> 26) | (h[3] << 25), (h[3] >> 39) | (h[4] << 12)]
        }
        /// Unpacks 4x64-bit little-endian limbs into 5 radix-2^51 limbs.
        #[inline(always)]
        const fn unpack(w: [u64; 4]) -> Self {
            Self([w[0] & MASK51, ((w[0] >> 51) | (w[1] << 13)) & MASK51, ((w[1] >> 38) | (w[2] << 26)) & MASK51, ((w[2] >> 25) | (w[3] << 39)) & MASK51, (w[3] >> 12) & MASK51])
        }
        fn to_bytes(self) -> [u8; 32] {
            let words = self.pack();
            let mut out = [0u8; 32];
            for (i, w) in words.iter().enumerate() {
                out[i * 8..(i + 1) * 8].copy_from_slice(&w.to_le_bytes());
            }
            out
        }
        /// Decodes a 255-bit canonical `y` coordinate and top sign bit from a compressed Ed25519 point. Rejects non-canonical encodings `y >= 2^255 - 19`.
        fn from_compressed_y(bytes: &[u8; 32]) -> Option<(Self, u8)> {
            let (sign, mut b) = (bytes[31] >> 7, *bytes);
            b[31] &= 0x7f;
            let [w0, w1, w2, w3] = bytes32_to_limbs4(&b);
            let (h0, h1, h2) = (w0 & MASK51, ((w0 >> 51) | (w1 << 13)) & MASK51, ((w1 >> 38) | (w2 << 26)) & MASK51);
            let (h3, h4) = (((w2 >> 25) | (w3 << 39)) & MASK51, (w3 >> 12) & MASK51);
            crate::ret_if!(h1 == MASK51 && h2 == MASK51 && h3 == MASK51 && h4 == MASK51 && h0 >= (MASK51 - 18), None);
            Some((Self([h0, h1, h2, h3, h4]), sign))
        }
        #[inline(always)]
        fn ct_select(a: Self, b: Self, choice: u64) -> Self {
            let mask = core::hint::black_box(0u64.wrapping_sub(choice & 1));
            Self([a.0[0] ^ (mask & (a.0[0] ^ b.0[0])), a.0[1] ^ (mask & (a.0[1] ^ b.0[1])), a.0[2] ^ (mask & (a.0[2] ^ b.0[2])), a.0[3] ^ (mask & (a.0[3] ^ b.0[3])), a.0[4] ^ (mask & (a.0[4] ^ b.0[4]))])
        }
    }
    /// Precomputed affine Niels representation `(y + x, y - x, 2 * d * x * y)` for 7M mixed addition.
    #[derive(Clone, Copy)]
    struct NielsPoint {
        y_plus_x: Fe,
        y_minus_x: Fe,
        xy2d: Fe,
    }
    impl NielsPoint {
        const IDENTITY: Self = Self { y_plus_x: Fe::ONE, y_minus_x: Fe::ONE, xy2d: Fe::ZERO };
        #[inline(always)]
        const fn from_affine(x: Fe, y: Fe) -> Self {
            Self { y_plus_x: y.add(x), y_minus_x: y.sub2(x), xy2d: x.mul(y).mul(Fe::D2) }
        }
        #[inline(always)]
        const fn neg(self) -> Self {
            Self { y_plus_x: self.y_minus_x, y_minus_x: self.y_plus_x, xy2d: self.xy2d.neg() }
        }
        #[inline(always)]
        fn ct_select(a: Self, b: Self, choice: u64) -> Self {
            let choice = core::hint::black_box(choice);
            Self { y_plus_x: Fe::ct_select(a.y_plus_x, b.y_plus_x, choice), y_minus_x: Fe::ct_select(a.y_minus_x, b.y_minus_x, choice), xy2d: Fe::ct_select(a.xy2d, b.xy2d, choice) }
        }
    }
    /// Compact 96-byte packed affine Niels point (`3 x [u64; 4]`) for `.rodata` base tables.
    #[derive(Clone, Copy)]
    struct PackedNielsPoint([[u64; 4]; 3]);
    impl PackedNielsPoint {
        const IDENTITY: Self = Self::pack(NielsPoint::IDENTITY);
        const fn pack(p: NielsPoint) -> Self {
            Self([p.y_plus_x.pack(), p.y_minus_x.pack(), p.xy2d.pack()])
        }
        #[inline(always)]
        const fn unpack(self) -> NielsPoint {
            NielsPoint { y_plus_x: Fe::unpack(self.0[0]), y_minus_x: Fe::unpack(self.0[1]), xy2d: Fe::unpack(self.0[2]) }
        }
        #[inline(always)]
        fn ct_select(a: Self, b: Self, choice: u64) -> Self {
            let mask = core::hint::black_box(0u64.wrapping_sub(choice & 1));
            let mut out = [[0u64; 4]; 3];
            let mut c = 0usize;
            while c < 3 {
                let mut i = 0usize;
                while i < 4 {
                    out[c][i] = a.0[c][i] ^ (mask & (a.0[c][i] ^ b.0[c][i]));
                    i += 1;
                }
                c += 1;
            }
            Self(out)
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
        const IDENTITY: Self = Self { y_minus_x: Fe::ONE, y_plus_x: Fe::ONE, z2: Fe([2, 0, 0, 0, 0]), t2d: Fe::ZERO };
        #[inline]
        const fn from_point(p: Point) -> Self {
            Self { y_minus_x: p.y.sub(p.x), y_plus_x: p.y.add(p.x), z2: p.z.add(p.z), t2d: p.t.mul(Fe::D2) }
        }
        #[inline(always)]
        const fn neg(self) -> Self {
            Self { y_minus_x: self.y_plus_x, y_plus_x: self.y_minus_x, z2: self.z2, t2d: self.t2d.neg() }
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
    const fn batch_to_packed_niels<const N: usize>(pts: &[Point; N]) -> [PackedNielsPoint; N] {
        let mut prods = [Fe::ONE; N];
        let mut out = [PackedNielsPoint::IDENTITY; N];
        prods[0] = pts[0].z;
        let mut i = 1usize;
        while i < N {
            prods[i] = prods[i - 1].mul(pts[i].z);
            i += 1;
        }
        let (mut inv, mut j) = (prods[N - 1].invert(), N);
        while j > 1 {
            j -= 1;
            let z_inv = inv.mul(prods[j - 1]);
            inv = inv.mul(pts[j].z);
            out[j] = PackedNielsPoint::pack(NielsPoint::from_affine(pts[j].x.mul(z_inv), pts[j].y.mul(z_inv)));
        }
        out[0] = PackedNielsPoint::pack(NielsPoint::from_affine(pts[0].x.mul(inv), pts[0].y.mul(inv)));
        out
    }
    const fn build_base_table() -> [[PackedNielsPoint; 8]; 16] {
        let mut flat = [Point::IDENTITY; 128];
        let (mut base, mut p) = (Point::BASE, 0usize);
        while p < 16 {
            let (base_cached, mut cur) = (CachedPoint::from_point(base), base);
            flat[p * 8] = cur;
            let mut m = 1usize;
            while m < 8 {
                cur = cur.add_cached(base_cached);
                flat[p * 8 + m] = cur;
                m += 1;
            }
            let mut d = 0usize;
            while d < 15 {
                base = base.double_no_t();
                d += 1;
            }
            base = base.double();
            p += 1;
        }
        let niels = batch_to_packed_niels(&flat);
        let mut table = [[PackedNielsPoint::IDENTITY; 8]; 16];
        let mut idx = 0usize;
        while idx < 128 {
            table[idx >> 3][idx & 7] = niels[idx];
            idx += 1;
        }
        table
    }
    static BASE_TABLE: crate::Aligned64<[[PackedNielsPoint; 8]; 16]> = crate::Aligned64(build_base_table());
    const fn build_base_wnaf_table() -> [PackedNielsPoint; 16] {
        let b2 = CachedPoint::from_point(Point::BASE.double());
        let mut flat = [Point::IDENTITY; 16];
        flat[0] = Point::BASE;
        let mut i = 1usize;
        while i < 16 {
            flat[i] = flat[i - 1].add_cached(b2);
            i += 1;
        }
        batch_to_packed_niels(&flat)
    }
    static BASE_WNAF_TABLE: crate::Aligned64<[PackedNielsPoint; 16]> = crate::Aligned64(build_base_wnaf_table());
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
        #[inline(always)]
        const fn double_inner<const WITH_T: bool>(self) -> Self {
            let (a, b, c) = (self.x.sq(), self.y.sq(), self.z.sq());
            let (c, g) = (c.add(c), b.sub2(a));
            let (f, h) = (c.sub(g), a.add(b));
            let e = self.x.add(self.y).sq().sub(h);
            Self { x: e.mul(f), y: g.mul(h), z: f.mul(g), t: if WITH_T { e.mul(h) } else { Fe::ZERO } }
        }
        #[inline]
        const fn double(self) -> Self {
            self.double_inner::<true>()
        }
        #[inline]
        const fn neg(self) -> Self {
            Self { x: self.x.neg(), y: self.y, z: self.z, t: self.t.neg() }
        }
        fn to_bytes(self) -> [u8; 32] {
            let z_inv = self.z.invert();
            let (x, y) = (self.x.mul(z_inv), self.y.mul(z_inv));
            let mut out = y.to_bytes();
            out[31] |= (x.to_bytes()[0] & 1) << 7;
            out
        }
        /// Doubling without computing `T` (safe when immediately followed by another doubling).
        #[inline]
        const fn double_no_t(self) -> Self {
            self.double_inner::<false>()
        }
        #[inline(always)]
        const fn finish_add(a: Fe, b: Fe, c: Fe, d: Fe) -> Self {
            let (e, f, g, h) = (b.sub2(a), d.sub2(c), d.add(c), b.add(a));
            Self { x: e.mul(f), y: g.mul(h), z: f.mul(g), t: e.mul(h) }
        }
        /// Complete unified addition with a [`CachedPoint`] (`add-2008-hwcd-3`).
        #[inline]
        const fn add_cached(self, rhs: CachedPoint) -> Self {
            Self::finish_add(self.y.sub2(self.x).mul(rhs.y_minus_x), self.y.add(self.x).mul(rhs.y_plus_x), self.t.mul(rhs.t2d), self.z.mul(rhs.z2))
        }
        /// Complete mixed addition with an affine [`NielsPoint`] (7M, `Z2 = 1`).
        #[inline]
        const fn add_niels(self, rhs: NielsPoint) -> Self {
            Self::finish_add(self.y.sub2(self.x).mul(rhs.y_minus_x), self.y.add(self.x).mul(rhs.y_plus_x), self.t.mul(rhs.xy2d), self.z.add(self.z))
        }
        fn build_wnaf_table(self) -> [CachedPoint; 8] {
            let mut table = [CachedPoint::IDENTITY; 8];
            let p2 = CachedPoint::from_point(self.double());
            table[0] = CachedPoint::from_point(self);
            let (mut cur, mut i) = (self, 1usize);
            while i < 8 {
                cur = cur.add_cached(p2);
                table[i] = CachedPoint::from_point(cur);
                i += 1;
            }
            table
        }
        #[inline]
        fn recode_wnaf<const W: usize>(scalar: &[u8; 32]) -> [i8; 256] {
            let mut naf = [0i8; 256];
            let l4 = bytes32_to_limbs4(scalar);
            let (mut limbs, half, mod_w) = ([l4[0], l4[1], l4[2], l4[3], 0u64], 1i32 << (W - 1), 1i32 << W);
            let (mask, mut pos) = (mod_w - 1, 0usize);
            while pos < 256 {
                if ((limbs[pos >> 6] >> (pos & 63)) & 1) == 0 {
                    pos += 1;
                    continue;
                }
                let (word, bit) = (pos >> 6, pos & 63);
                let mut val = (limbs[word] >> bit) as i32;
                if bit + W > 64 {
                    val |= (limbs[word + 1] << (64 - bit)) as i32;
                }
                val &= mask;
                let digit = if val >= half { val - mod_w } else { val };
                naf[pos] = digit as i8;
                if digit < 0 {
                    let c_pos = pos + W;
                    let mut c_word = c_pos >> 6;
                    let (sum, mut carry) = limbs[c_word].overflowing_add(1u64 << (c_pos & 63));
                    limbs[c_word] = sum;
                    while carry {
                        c_word += 1;
                        let (s, c) = limbs[c_word].overflowing_add(1);
                        limbs[c_word] = s;
                        carry = c;
                    }
                }
                pos += W;
            }
            naf
        }
        #[inline]
        fn recode_radix16(scalar: &[u8; 32]) -> [i8; 64] {
            let mut e = [0i8; 64];
            let mut i = 0usize;
            while i < 32 {
                e[2 * i] = (scalar[i] & 0x0f) as i8;
                e[2 * i + 1] = (scalar[i] >> 4) as i8;
                i += 1;
            }
            let (mut carry, mut j) = (0i8, 0usize);
            while j < 63 {
                e[j] += carry;
                carry = (e[j] + 8) >> 4;
                e[j] -= carry << 4;
                j += 1;
            }
            e[63] += carry;
            e
        }
        #[inline]
        fn ct_lookup_niels(table: &[PackedNielsPoint; 8], digit: i8) -> NielsPoint {
            let (sign, mask) = (((digit >> 7) as u8) & 1, digit >> 7);
            let (abs, mut res, mut j) = (((digit + mask) ^ mask) as u8, PackedNielsPoint::IDENTITY, 1u8);
            while j <= 8 {
                let eq = core::hint::black_box((((abs ^ j) as u64).wrapping_sub(1) >> 63) & 1);
                res = PackedNielsPoint::ct_select(res, table[(j - 1) as usize], eq);
                j += 1;
            }
            let unpacked = res.unpack();
            NielsPoint::ct_select(unpacked, unpacked.neg(), core::hint::black_box(sign as u64))
        }
        /// Constant-time fixed-base scalar multiplication `scalar * B` for `scalar < 2^255`.
        fn scalar_mul_base(scalar: &[u8; 32]) -> Self {
            let (mut e, mut acc, mut pass) = (Self::recode_radix16(scalar), Self::IDENTITY, 4usize);
            while pass > 0 {
                pass -= 1;
                if pass < 3 {
                    acc = acc.double_no_t().double_no_t().double_no_t().double();
                }
                let mut p = 0usize;
                while p < 16 {
                    acc = acc.add_niels(Self::ct_lookup_niels(&BASE_TABLE[p], e[4 * p + pass]));
                    p += 1;
                }
            }
            zeroize_slice(&mut e, 0i8);
            acc
        }
        /// Variable-time width-6/width-5 wNAF Straus-Shamir `s1 * B + s2 * p2` for public verification inputs.
        fn double_scalar_mul_base(s1: &[u8; 32], s2: &[u8; 32], p2: Self) -> Self {
            let (n1, n2, t2) = (Self::recode_wnaf::<6>(s1), Self::recode_wnaf::<5>(s2), p2.build_wnaf_table());
            let mut i = 255usize;
            while i > 0 && (n1[i] | n2[i]) == 0 {
                i -= 1;
            }
            crate::ret_if!((n1[i] | n2[i]) == 0, Self::IDENTITY);
            let mut acc = Self::IDENTITY;
            loop {
                let (d1, d2) = (n1[i], n2[i]);
                if d1 != 0 {
                    let pt = BASE_WNAF_TABLE[(d1.unsigned_abs() >> 1) as usize].unpack();
                    acc = acc.add_niels(if d1 > 0 { pt } else { pt.neg() });
                }
                if d2 != 0 {
                    let pt = t2[(d2.unsigned_abs() >> 1) as usize];
                    acc = acc.add_cached(if d2 > 0 { pt } else { pt.neg() });
                }
                crate::brk_if!(i == 0);
                i -= 1;
                acc = if (n1[i] | n2[i]) == 0 { acc.double_no_t() } else { acc.double() };
            }
            acc
        }
        /// Returns `true` iff `self` lies in the 8-torsion subgroup (`[8]self == identity`).
        #[inline]
        fn is_small_order(self) -> bool {
            let p8 = self.double_no_t().double_no_t().double_no_t();
            ct_eq(&p8.x.to_bytes(), &[0u8; 32]) & ct_eq(&p8.y.sub(p8.z).to_bytes(), &[0u8; 32])
        }
        /// Strict RFC 8032 §5.1.3 point decompression.
        fn from_bytes(bytes: &[u8; 32]) -> Option<Self> {
            let (y, sign) = Fe::from_compressed_y(bytes)?;
            let y2 = y.sq();
            let (u, v) = (y2.sub2(Fe::ONE), Fe::D.mul(y2).add(Fe::ONE));
            // x = u * v^3 * (u * v^7)^((p - 5) / 8)
            let v2 = v.sq();
            let v3 = v2.mul(v);
            let (v7, uv3) = (v3.sq().mul(v), u.mul(v3));
            let uv7 = u.mul(v7);
            let mut x = uv3.mul(uv7.pow22523());
            let vx2 = v.mul(x.sq());
            if ct_eq(&vx2.sub(u).to_bytes(), &[0u8; 32]) {
                // x is valid
            } else if ct_eq(&vx2.add(u).to_bytes(), &[0u8; 32]) {
                x = x.mul(Fe::SQRT_M1);
            } else {
                return None;
            }
            let x_bytes = x.to_bytes();
            let is_zero = ct_eq(&x_bytes, &[0u8; 32]);
            crate::ret_if!(is_zero && sign == 1, None);
            if (x_bytes[0] & 1) != sign {
                x = Fe::carry(x.neg().0);
            }
            Some(Self { x, y, z: Fe::ONE, t: x.mul(y) })
        }
    }
    /// Group order `L = 2^252 + 27742317777372353535851937790883648493` in 4 little-endian `u64` limbs.
    static SCALAR_L: crate::Aligned64<[u64; 4]> = crate::Aligned64([0x5812_631a_5cf5_d3ed, 0x14de_f9de_a2f7_9cd6, 0x0000_0000_0000_0000, 0x1000_0000_0000_0000]);
    /// Decodes a 32-byte little-endian integer into 4 `u64` limbs.
    #[inline]
    fn bytes32_to_limbs4(s: &[u8; 32]) -> [u64; 4] {
        [
            u64::from_le_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]]),
            u64::from_le_bytes([s[8], s[9], s[10], s[11], s[12], s[13], s[14], s[15]]),
            u64::from_le_bytes([s[16], s[17], s[18], s[19], s[20], s[21], s[22], s[23]]),
            u64::from_le_bytes([s[24], s[25], s[26], s[27], s[28], s[29], s[30], s[31]]),
        ]
    }
    /// Computes `limbs - SCALAR_L`, returning `(diff, borrow)`.
    #[inline]
    fn sub_scalar_l(limbs: &[u64; 4]) -> ([u64; 4], u64) {
        let (mut diff, mut borrow, mut i) = ([0u64; 4], 0u64, 0usize);
        while i < 4 {
            let (d0, b0) = limbs[i].overflowing_sub(SCALAR_L[i]);
            let (d1, b1) = d0.overflowing_sub(borrow);
            (diff[i], borrow, i) = (d1, u64::from(b0 || b1), i + 1);
        }
        (diff, borrow)
    }
    /// Returns `true` iff the 256-bit little-endian scalar is strictly less than `L`.
    fn scalar_is_canonical(s: &[u8; 32]) -> bool {
        sub_scalar_l(&bytes32_to_limbs4(s)).1 == 1
    }
    /// Constant-time reduction of a 512-bit little-endian integer modulo `L`.
    fn reduce_512_mod_l(x: &[u64; 8]) -> [u8; 32] {
        const C256: [u64; 4] = [0xd6ec_3174_8d98_951d, 0xc6ef_5bf4_737d_cf70, 0xffff_ffff_ffff_fffe, 0x0fff_ffff_ffff_ffff];
        const C384: [u64; 4] = [0x3982_2129_a02a_6271, 0xb64a_7f43_5e4f_dd95, 0x7ed9_ce5a_30a2_c131, 0x0210_6215_d086_329a];
        const M16: [u64; 3] = [0x8126_31a5_cf5d_3ed0, 0x4def_9dea_2f79_cd65, 0x0000_0000_0000_0001];
        const THREE_L: [u64; 4] = [0x0837_294f_16e1_7bc7, 0x3e9c_ed9b_e8e6_d683, 0x0000_0000_0000_0000, 0x3000_0000_0000_0000];
        let mut y = [x[0], x[1], x[2], x[3], 0u64, 0u64];
        for (xs, coeff) in [([x[4], x[5]], C256), ([x[6], x[7]], C384)] {
            for (i, &xi) in xs.iter().enumerate() {
                let mut carry = 0u128;
                for j in 0..4 {
                    let acc = (y[i + j] as u128) + (xi as u128) * (coeff[j] as u128) + carry;
                    (y[i + j], carry) = (acc as u64, acc >> 64);
                }
                let mut k = i + 4;
                while k < 6 {
                    let acc = (y[k] as u128) + carry;
                    (y[k], carry) = (acc as u64, acc >> 64);
                    k += 1;
                }
            }
        }
        let mut p = [0u64; 4];
        for (i, &yi) in [y[4], y[5]].iter().enumerate() {
            let mut carry = 0u128;
            for j in 0..3 {
                let acc = (p[i + j] as u128) + (yi as u128) * (M16[j] as u128) + carry;
                (p[i + j], carry) = (acc as u64, acc >> 64);
            }
            if i + 3 < 4 {
                p[i + 3] = p[i + 3].wrapping_add(carry as u64);
            }
        }
        let mut z = [0u64; 5];
        let mut carry = 0u128;
        for i in 0..4 {
            let acc = (y[i] as u128) + (THREE_L[i] as u128) + carry;
            (z[i], carry) = (acc as u64, acc >> 64);
        }
        z[4] = carry as u64;
        let mut borrow = 0u64;
        for i in 0..4 {
            let (d0, b0) = z[i].overflowing_sub(p[i]);
            let (d1, b1) = d0.overflowing_sub(borrow);
            (z[i], borrow) = (d1, u64::from(b0 || b1));
        }
        z[4] = z[4].wrapping_sub(borrow);
        let (q3, mut r3) = ((z[3] >> 60) | (z[4] << 4), [z[0], z[1], z[2], z[3] & 0x0fff_ffff_ffff_ffff]);
        let t0 = (q3 as u128) * (SCALAR_L[0] as u128);
        let t1 = (q3 as u128) * (SCALAR_L[1] as u128) + (t0 >> 64);
        let (mut t, mut b) = ([t0 as u64, t1 as u64, (t1 >> 64) as u64, 0u64], 0u64);
        for i in 0..4 {
            let (d0, b0) = r3[i].overflowing_sub(t[i]);
            let (d1, b1) = d0.overflowing_sub(b);
            (r3[i], b) = (d1, u64::from(b0 || b1));
        }
        let (mask, mut c) = (core::hint::black_box(0u64.wrapping_sub(b)), 0u128);
        for i in 0..4 {
            let acc = (r3[i] as u128) + ((SCALAR_L[i] & mask) as u128) + c;
            (r3[i], c) = (acc as u64, acc >> 64);
        }
        let mut out = [0u8; 32];
        for i in 0..4 {
            out[i * 8..i * 8 + 8].copy_from_slice(&r3[i].to_le_bytes());
        }
        zeroize_slice(&mut y, 0);
        zeroize_slice(&mut p, 0);
        zeroize_slice(&mut z, 0);
        zeroize_slice(&mut t, 0);
        zeroize_slice(&mut r3, 0);
        out
    }
    fn scalar_from_hash64(hash: &[u8; 64]) -> [u8; 32] {
        let mut x = [0u64; 8];
        for (i, slot) in x.iter_mut().enumerate() {
            let o = i * 8;
            *slot = u64::from_le_bytes([hash[o], hash[o + 1], hash[o + 2], hash[o + 3], hash[o + 4], hash[o + 5], hash[o + 6], hash[o + 7]]);
        }
        let out = reduce_512_mod_l(&x);
        zeroize_slice(&mut x, 0);
        out
    }
    /// Computes `(a * b + c) mod L` in constant time.
    fn scalar_muladd(a: &[u8; 32], b: &[u8; 32], c: &[u8; 32]) -> [u8; 32] {
        let (mut al, mut bl, mut cl, mut prod) = (bytes32_to_limbs4(a), bytes32_to_limbs4(b), bytes32_to_limbs4(c), [0u64; 8]);
        for i in 0..4 {
            let mut carry = 0u128;
            for j in 0..4 {
                let acc = (prod[i + j] as u128) + (al[i] as u128) * (bl[j] as u128) + carry;
                (prod[i + j], carry) = (acc as u64, acc >> 64);
            }
            prod[i + 4] = prod[i + 4].wrapping_add(carry as u64);
        }
        let mut carry = 0u128;
        for i in 0..4 {
            let acc = (prod[i] as u128) + (cl[i] as u128) + carry;
            (prod[i], carry) = (acc as u64, acc >> 64);
        }
        for slot in &mut prod[4..] {
            let acc = (*slot as u128) + carry;
            (*slot, carry) = (acc as u64, acc >> 64);
        }
        let out = reduce_512_mod_l(&prod);
        zeroize_slice(&mut al, 0);
        zeroize_slice(&mut bl, 0);
        zeroize_slice(&mut cl, 0);
        zeroize_slice(&mut prod, 0);
        out
    }
    #[inline]
    fn ed25519_expand_seed(seed: &[u8; 32]) -> (crate::auth::ZeroizeBuf<64>, crate::auth::ZeroizeBuf<32>) {
        let h = crate::auth::ZeroizeBuf(Sha512::digest_secret(seed));
        let mut a = crate::auth::ZeroizeBuf([0u8; 32]);
        a.0.copy_from_slice(&h.0[..32]);
        a.0[0] &= 248;
        a.0[31] = (a.0[31] & 127) | 64;
        (h, a)
    }
    pub(super) fn public_key_inner(seed: &[u8; 32]) -> [u8; 32] {
        let (_h, a) = ed25519_expand_seed(seed);
        Point::scalar_mul_base(&a.0).to_bytes()
    }
    pub(super) use super::ct_eq;
    pub(super) fn sign_inner(seed: &[u8; 32], msg: &[u8]) -> [u8; 64] {
        let (h, a) = ed25519_expand_seed(seed);
        let (pk, mut r_hash) = (Point::scalar_mul_base(&a.0).to_bytes(), Sha512::new());
        r_hash.update(&h.0[32..64]);
        r_hash.update(msg);
        let r = crate::auth::ZeroizeBuf(scalar_from_hash64(&crate::auth::ZeroizeBuf(r_hash.finalize()).0));
        let (cap_r, mut k_hash) = (Point::scalar_mul_base(&r.0).to_bytes(), Sha512::new());
        k_hash.update(&cap_r);
        k_hash.update(&pk);
        k_hash.update(msg);
        let k_digest = crate::auth::ZeroizeBuf(k_hash.finalize());
        let k = crate::auth::ZeroizeBuf(scalar_from_hash64(&k_digest.0));
        let s = scalar_muladd(&k.0, &a.0, &r.0);
        let mut sig = [0u8; 64];
        sig[..32].copy_from_slice(&cap_r);
        sig[32..64].copy_from_slice(&s);
        sig
    }
    pub(super) fn verify_inner(public_key: &[u8; 32], msg: &[u8], signature: &[u8; 64]) -> bool {
        let mut r_bytes = [0u8; 32];
        let mut s_bytes = [0u8; 32];
        r_bytes.copy_from_slice(&signature[..32]);
        s_bytes.copy_from_slice(&signature[32..64]);
        crate::ret_if!(!scalar_is_canonical(&s_bytes), false);
        let Some(a_point) = Point::from_bytes(public_key) else {
            return false;
        };
        crate::ret_if!(a_point.is_small_order(), false);
        let Some(r_point) = Point::from_bytes(&r_bytes) else {
            return false;
        };
        crate::ret_if!(r_point.is_small_order(), false);
        let mut k_hash = Sha512::new();
        k_hash.update(&r_bytes);
        k_hash.update(public_key);
        k_hash.update(msg);
        let k = scalar_from_hash64(&k_hash.finalize());
        let check = Point::double_scalar_mul_base(&s_bytes, &k, a_point.neg());
        let (rx_z, ry_z) = (r_point.x.mul(check.z), r_point.y.mul(check.z));
        ct_eq(&check.x.sub(rx_z).to_bytes(), &[0u8; 32]) & ct_eq(&check.y.sub(ry_z).to_bytes(), &[0u8; 32])
    }
}
/// Signs `msg` with a 32-byte RFC 8032 Ed25519 private seed, returning the 64-byte signature `(R || S)`.
#[cfg(feature = "crypto")]
pub fn ed25519_sign(seed: &[u8; 32], msg: &[u8]) -> [u8; 64] {
    ed25519_impl::sign_inner(seed, msg)
}
/// Verifies an RFC 8032 Ed25519 signature over `msg` against `public_key`.
#[cfg(feature = "crypto")]
pub fn ed25519_verify(public_key: &[u8; 32], msg: &[u8], signature: &[u8; 64]) -> bool {
    ed25519_impl::verify_inner(public_key, msg, signature)
}
