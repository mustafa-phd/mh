//! Exact CPython-compatible MT19937 PRNG (`random.Random(seed)` + `randint(0, 255)`) and fast UUID v4 generator.

use std::cell::RefCell;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

const N: usize = 624;
const M: usize = 397;
const MATRIX_A: u32 = 0x9908_b0df;
const UPPER_MASK: u32 = 0x8000_0000;
const LOWER_MASK: u32 = 0x7fff_ffff;

/// CPython-compatible Mersenne Twister MT19937 PRNG.
pub struct Mt19937 {
    mt: [u32; N],
    index: usize,
}

impl Mt19937 {
    /// Seeds using CPython's `init_genrand(19650218)` + `init_by_array(init_key)`.
    pub fn from_key(init_key: &[u32]) -> Self {
        let mut mt = [0u32; N];
        mt[0] = 19_650_218;
        for i in 1..N {
            mt[i] = 1_812_433_253u32.wrapping_mul(mt[i - 1] ^ (mt[i - 1] >> 30)).wrapping_add(i as u32);
        }
        let mut i = 1usize;
        let mut j = 0usize;
        let key_len = init_key.len();
        let mut k = N.max(key_len);
        while k > 0 {
            mt[i] = (mt[i] ^ (mt[i - 1] ^ (mt[i - 1] >> 30)).wrapping_mul(1_664_525)).wrapping_add(init_key[j]).wrapping_add(j as u32);
            i += 1;
            j += 1;
            if i >= N {
                mt[0] = mt[N - 1];
                i = 1;
            }
            if j >= key_len {
                j = 0;
            }
            k -= 1;
        }
        for _ in 0..(N - 1) {
            mt[i] = (mt[i] ^ (mt[i - 1] ^ (mt[i - 1] >> 30)).wrapping_mul(1_566_083_941)).wrapping_sub(i as u32);
            i += 1;
            if i >= N {
                mt[0] = mt[N - 1];
                i = 1;
            }
        }
        mt[0] = 0x8000_0000;
        Self { mt, index: N }
    }

    /// Parses an arbitrary-precision Python decimal integer seed string (`[-+]?[0-9]+`)
    /// into CPython's little-endian `u32` limb array and seeds MT19937.
    pub fn from_decimal_seed(seed_str: &str) -> Option<Self> {
        let s = seed_str.trim();
        let s = s.strip_prefix('-').or_else(|| s.strip_prefix('+')).unwrap_or(s);
        if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        // Fast path for <= 18 digits (fits in u64)
        if s.len() <= 18 {
            let v: u64 = s.parse().ok()?;
            if v == 0 {
                return Some(Self::from_key(&[0]));
            }
            let lo = v as u32;
            let hi = (v >> 32) as u32;
            return if hi == 0 { Some(Self::from_key(&[lo])) } else { Some(Self::from_key(&[lo, hi])) };
        }
        // Arbitrary-precision decimal to little-endian base 2^32 limbs
        let mut limbs: Vec<u32> = Vec::with_capacity(4);
        for &b in s.as_bytes() {
            let mut carry = u64::from(b - b'0');
            for limb in &mut limbs {
                let prod = u64::from(*limb) * 10 + carry;
                *limb = prod as u32;
                carry = prod >> 32;
            }
            if carry != 0 {
                limbs.push(carry as u32);
            }
        }
        if limbs.is_empty() {
            limbs.push(0);
        }
        Some(Self::from_key(&limbs))
    }

    /// Seeds from an entropy source (fast non-blocking counter + timestamp mix).
    pub fn from_entropy() -> Self {
        let r = next_entropy_u64();
        Self::from_key(&[r as u32, (r >> 32) as u32])
    }

    #[inline(never)]
    fn twist(&mut self) {
        const MAG01: [u32; 2] = [0, MATRIX_A];
        for kk in 0..(N - M) {
            let y = (self.mt[kk] & UPPER_MASK) | (self.mt[kk + 1] & LOWER_MASK);
            self.mt[kk] = self.mt[kk + M] ^ (y >> 1) ^ MAG01[(y & 1) as usize];
        }
        for kk in (N - M)..(N - 1) {
            let y = (self.mt[kk] & UPPER_MASK) | (self.mt[kk + 1] & LOWER_MASK);
            self.mt[kk] = self.mt[kk + M - N] ^ (y >> 1) ^ MAG01[(y & 1) as usize];
        }
        let y = (self.mt[N - 1] & UPPER_MASK) | (self.mt[0] & LOWER_MASK);
        self.mt[N - 1] = self.mt[M - 1] ^ (y >> 1) ^ MAG01[(y & 1) as usize];
        self.index = 0;
    }

    #[inline(always)]
    pub fn next_u32(&mut self) -> u32 {
        if self.index >= N {
            self.twist();
        }
        let mut y = self.mt[self.index];
        self.index += 1;
        y ^= y >> 11;
        y ^= (y << 7) & 0x9d2c_5680;
        y ^= (y << 15) & 0xefc6_0000;
        y ^= y >> 18;
        y
    }

    /// Matches Python 3 `random.randint(0, 255)` -> `_randbelow_with_getrandbits(256)`:
    /// since `(256).bit_length() == 9`, CPython draws `getrandbits(9)` (`genrand_int32() >> 23`)
    /// and rejects values `>= 256`.
    #[inline(always)]
    pub fn next_py_byte(&mut self) -> u8 {
        loop {
            let v = self.next_u32() >> 23;
            if v < 256 {
                return v as u8;
            }
        }
    }

    /// Fills `dst` directly with Python `random.randint(0, 255)` bytes.
    pub fn fill_py_bytes(&mut self, dst: &mut [u8]) {
        for slot in dst.iter_mut() {
            *slot = self.next_py_byte();
        }
    }
}

const MAX_SEED_CACHE_ENTRIES: usize = 4;
const MAX_SEED_CACHE_BYTES: usize = 100 * 1024;

struct SeedCacheEntry {
    seed: String,
    rng: Mt19937,
    bytes: Vec<u8>,
}

thread_local! {
    static SEED_CACHE: RefCell<Vec<SeedCacheEntry>> = const { RefCell::new(Vec::new()) };
}

/// Appends `len` deterministic CPython `random.Random(seed).randint(0, 255)` bytes starting at
/// `offset` directly into `dst`, using a bounded lock-free thread-local cache so repeated seeded
/// `/bytes/<n>?seed=...` and `/stream-bytes/<n>?seed=...` requests run in O(1) `memcpy` time
/// without re-seeding MT19937 or pre-zeroing `dst`. Returns `false` if `seed_str` is invalid.
pub fn append_seeded_py_bytes_slice(seed_str: &str, offset: usize, len: usize, dst: &mut Vec<u8>) -> bool {
    let end = match offset.checked_add(len) {
        Some(e) => e,
        None => return false,
    };
    let trimmed = seed_str.trim();
    if trimmed.is_empty() {
        return false;
    }
    if end > MAX_SEED_CACHE_BYTES {
        let Some(mut rng) = Mt19937::from_decimal_seed(trimmed) else {
            return false;
        };
        for _ in 0..offset {
            let _ = rng.next_py_byte();
        }
        dst.reserve(len);
        let mut buf = [0u8; 512];
        let mut rem = len;
        while rem > 0 {
            let take = rem.min(buf.len());
            rng.fill_py_bytes(&mut buf[..take]);
            dst.extend_from_slice(&buf[..take]);
            rem -= take;
        }
        return true;
    }
    SEED_CACHE.with(|cell| {
        let mut cache = cell.borrow_mut();
        let pos = if let Some(idx) = cache.iter().position(|e| e.seed == trimmed) {
            idx
        } else {
            let Some(rng) = Mt19937::from_decimal_seed(trimmed) else {
                return false;
            };
            if cache.len() >= MAX_SEED_CACHE_ENTRIES {
                cache.remove(0);
            }
            cache.push(SeedCacheEntry { seed: trimmed.to_owned(), rng, bytes: Vec::with_capacity(end.max(4096)) });
            cache.len() - 1
        };
        let entry = &mut cache[pos];
        if entry.bytes.len() < end {
            let need = end - entry.bytes.len();
            entry.bytes.reserve(need);
            let mut buf = [0u8; 512];
            let mut rem = need;
            while rem > 0 {
                let take = rem.min(buf.len());
                entry.rng.fill_py_bytes(&mut buf[..take]);
                entry.bytes.extend_from_slice(&buf[..take]);
                rem -= take;
            }
        }
        dst.extend_from_slice(&entry.bytes[offset..end]);
        true
    })
}

/// Appends `len` deterministic CPython `random.Random(seed).randint(0, 255)` bytes directly into
/// `dst` using the thread-local seed cache. Returns `false` if `seed_str` is invalid.
#[inline]
pub fn append_seeded_py_bytes(seed_str: &str, len: usize, dst: &mut Vec<u8>) -> bool {
    append_seeded_py_bytes_slice(seed_str, 0, len, dst)
}

static ENTROPY_COUNTER: AtomicU64 = AtomicU64::new(0x9e37_79b9_7f4a_7c15);

/// Fast splitmix64 entropy generator seeded from wall clock + atomic counter.
#[inline]
pub fn next_entropy_u64() -> u64 {
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_nanos() as u64);
    let cnt = ENTROPY_COUNTER.fetch_add(0x9e37_79b9_7f4a_7c15, Ordering::Relaxed);
    let mut z = nanos.wrapping_add(cnt);
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

/// Fills `dst` with high-throughput pseudo-random bytes using a per-connection `splitmix64`
/// state (8 bytes per step) for unseeded `/bytes/<n>` and `/stream-bytes/<n>` routes.
#[inline]
pub fn fill_fast_random_bytes(state: &mut u64, dst: &mut [u8]) {
    let mut s = *state;
    let (chunks, rem) = dst.as_chunks_mut::<8>();
    for chunk in chunks {
        s = s.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = s;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^= z >> 31;
        *chunk = z.to_ne_bytes();
    }
    if !rem.is_empty() {
        s = s.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = s;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^= z >> 31;
        let tail = z.to_ne_bytes();
        rem.copy_from_slice(&tail[..rem.len()]);
    }
    *state = s;
}

/// Appends `len` high-throughput pseudo-random bytes directly into `dst` without pre-zeroing `dst`.
#[inline]
pub fn append_fast_random_bytes(state: &mut u64, dst: &mut Vec<u8>, len: usize) {
    dst.reserve(len);
    let mut chunk = [0u8; 512];
    let mut rem = len;
    while rem > 0 {
        let take = rem.min(chunk.len());
        fill_fast_random_bytes(state, &mut chunk[..take]);
        dst.extend_from_slice(&chunk[..take]);
        rem -= take;
    }
}

/// Formats an RFC 4122 v4 UUID (36 lowercase ASCII bytes) directly into `out`.
pub fn generate_uuid_v4(out: &mut [u8; 36]) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut bytes = [0u8; 16];
    let a = next_entropy_u64().to_le_bytes();
    let b = next_entropy_u64().to_le_bytes();
    bytes[..8].copy_from_slice(&a);
    bytes[8..].copy_from_slice(&b);
    bytes[6] = (bytes[6] & 0x0f) | 0x40; // version 4
    bytes[8] = (bytes[8] & 0x3f) | 0x80; // variant 1

    let mut pos = 0usize;
    for (i, &byte) in bytes.iter().enumerate() {
        if matches!(i, 4 | 6 | 8 | 10) {
            out[pos] = b'-';
            pos += 1;
        }
        out[pos] = HEX[(byte >> 4) as usize];
        out[pos + 1] = HEX[(byte & 0x0f) as usize];
        pos += 2;
    }
}

/// Formats 16 random bytes as 32 lowercase hex characters (used for ETags & Digest nonces).
pub fn generate_hex32(out: &mut [u8; 32]) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut bytes = [0u8; 16];
    bytes[..8].copy_from_slice(&next_entropy_u64().to_le_bytes());
    bytes[8..].copy_from_slice(&next_entropy_u64().to_le_bytes());
    for (i, &b) in bytes.iter().enumerate() {
        out[i * 2] = HEX[(b >> 4) as usize];
        out[i * 2 + 1] = HEX[(b & 0x0f) as usize];
    }
}
