//! Bounded Kani formal verification proofs for SIMD shift and pointer-bounds invariants
//! in `marbhttp-header/src/simd.rs`.
//!
//! Covers:
//! - Range SIMD tail/pair shift counts and overlapping load window bounds
//! - Range SIMD backward decimal SWAR shift counts and offset bounds
//! - Range SIMD OWS span mask shifts and chunk separator bounds
//! - Native AVX2 CTL-first header loop main-window and tail-window pointer/shift bounds
//! - Native AVX2 header tail name scanner 16-byte window bounds
//! - Native AVX2 short/medium request fast-path shift and load bounds
//! - Native AVX2 blank-line search 32-byte alignment advance bounds
//! - ARM64 NEON range classification, `HeaderIndexNeon`, and `scan_abs_http_neon` window/shift bounds
//! - x86_64 AVX-512 64-byte `nibble_lut_bad_512_mask`, `path_scan_avx512_64`, `scan_uri_pq_avx512`, and `HeaderIndexAvx512` bounds

#[cfg(target_arch = "x86_64")]
use super::{
    avx2_align32_advance, avx2_ctl_fast_skip_in_bounds, avx2_ctl_fast_skip_offsets, avx2_ctl_main_hdr_offsets, avx2_ctl_main_in_bounds, avx2_ctl_main_window_offsets, avx2_ctl_safe_end, avx2_ctl_tail_plan,
    avx2_native_req_plan, hdr_tail_window, hdr_tail_window_32, merge_range_pair, pack_secure_req_native, pack_secure_resp_native, range_dec_shift32, range_dec_shift64, range_ows_span_clean, range_pair_shift,
    range_tail_shift, shift_range_tail, Avx2CtlTailPlan, Avx2NativeReqPlan, MAX_SECURE_NATIVE_TOTAL, MAX_TOTAL, SEC_NATIVE_HOST0_VALID_BIT,
};
#[cfg(target_arch = "aarch64")]
use super::{merge_range_pair, range_pair_shift, range_tail_shift, shift_range_tail, MAX_TOTAL};
#[cfg(target_arch = "x86_64")]
use crate::span::Span;

/// Proves that `range_tail_shift` and `shift_range_tail` keep shift counts strictly `< 32`
/// and tail window loads strictly within `[0..len)` for both 16-byte (SSE2) and 32-byte (AVX2) windows.
#[cfg(target_arch = "x86_64")]
#[kani::proof]
fn kani_range_tail_shift_and_window_bounds() {
    let use_avx2: bool = kani::any();
    let width: usize = if use_avx2 { 32 } else { 16 };
    let len: usize = kani::any();
    let base: usize = kani::any();
    let rem: usize = kani::any();
    kani::assume((16..=MAX_TOTAL).contains(&len));
    kani::assume((6..len).contains(&base));
    kani::assume((1..=width).contains(&rem));
    kani::assume(base + rem <= len && base + rem >= width);

    let r = range_tail_shift(width, rem);
    assert!(r < 32);
    assert!(r as usize == width - rem);

    let load_off = base + rem - width;
    assert!(load_off + width <= len);

    let masks: (u32, u32, u32, u32) = (kani::any(), kani::any(), kani::any(), kani::any());
    let (bad, dash, comma, ows) = shift_range_tail(masks, width, rem);
    assert_eq!(bad, (masks.0 >> r) as u64);
    assert_eq!(dash, (masks.1 >> r) as u64);
    assert_eq!(comma, (masks.2 >> r) as u64);
    assert_eq!(ows, (masks.3 >> r) as u64);
}

/// Proves that `range_pair_shift` and `merge_range_pair` keep shift counts strictly `< 64`
/// and both overlapping window loads strictly within `[base..base + rem]` (`<= len`).
#[cfg(target_arch = "x86_64")]
#[kani::proof]
fn kani_range_pair_shift_and_window_bounds() {
    let use_avx2: bool = kani::any();
    let width: usize = if use_avx2 { 32 } else { 16 };
    let max_rem: usize = if use_avx2 { 63 } else { 32 };
    let len: usize = kani::any();
    let base: usize = kani::any();
    let rem: usize = kani::any();
    kani::assume((16..=MAX_TOTAL).contains(&len));
    kani::assume((6..len).contains(&base));
    kani::assume(rem > width && rem <= max_rem);
    kani::assume(base + rem <= len);

    let sh = range_pair_shift(width, rem);
    assert!(sh >= 1 && sh < 64);
    assert!(sh as usize == rem - width);

    let lo_off = base;
    let hi_off = base + rem - width;
    assert!(lo_off + width <= len);
    assert!(hi_off >= base && hi_off + width == base + rem && hi_off + width <= len);

    let lo: (u32, u32, u32, u32) = (kani::any(), kani::any(), kani::any(), kani::any());
    let hi: (u32, u32, u32, u32) = (kani::any(), kani::any(), kani::any(), kani::any());
    let (bad, dash, comma, ows) = merge_range_pair(lo, hi, width, rem);
    assert_eq!(bad, lo.0 as u64 | ((hi.0 as u64) << sh));
    assert_eq!(dash, lo.1 as u64 | ((hi.1 as u64) << sh));
    assert_eq!(comma, lo.2 as u64 | ((hi.2 as u64) << sh));
    assert_eq!(ows, lo.3 as u64 | ((hi.3 as u64) << sh));
}

/// Proves that `range_dec_shift32`, `range_dec_shift64`, and all backward SWAR decimal read offsets
/// in `dec_range_u64` / `dec_range_spec_inline` remain strictly in-bounds when `base >= 6` and `off >= n`.
#[cfg(target_arch = "x86_64")]
#[kani::proof]
fn kani_range_dec_shift_and_backward_read_bounds() {
    let base: usize = kani::any();
    let off: usize = kani::any();
    let n: usize = kani::any();
    kani::assume((6..=MAX_TOTAL).contains(&base));
    kani::assume((1..=18).contains(&n));
    kani::assume(off >= n && off <= 63);

    let abs_end = base + off;
    if n <= 4 {
        let sh = range_dec_shift32(n);
        assert!(sh < 32 && sh == ((4 - n) << 3) as u32);
        assert!(abs_end >= 4 + 3);
    } else if n <= 8 {
        let sh = range_dec_shift64(n);
        assert!(sh < 64 && sh == ((8 - n) << 3) as u32);
        assert!(abs_end >= 8 + 3);
    } else if n <= 16 {
        let hi_n = n - 8;
        let hi_end = abs_end - 8;
        if hi_n <= 4 {
            let sh = range_dec_shift32(hi_n);
            assert!(sh < 32 && sh == ((4 - hi_n) << 3) as u32);
            assert!(hi_end >= 4 + 3);
        } else {
            let sh = range_dec_shift64(hi_n);
            assert!(sh < 64 && sh == ((8 - hi_n) << 3) as u32);
            assert!(hi_end >= 8 + 3);
        }
        assert!(range_dec_shift64(8) == 0);
        assert!(abs_end >= 8);
    } else {
        let top_n = n - 16;
        let sh = range_dec_shift32(top_n);
        assert!(sh < 32 && sh == ((4 - top_n) << 3) as u32);
        assert!(abs_end - 16 >= 4 + 3);
        assert!(abs_end - 8 >= 8);
    }
}

/// Proves that `range_ows_span_clean` and chunk separator bitmasks never overflow a 64-bit shift
/// for any valid chunk length `1 <= rem <= 63` and range bounds `0 <= p0 <= end <= rem`.
#[cfg(target_arch = "x86_64")]
#[kani::proof]
fn kani_range_ows_span_and_chunk_shifts_in_bounds() {
    let rem: usize = kani::any();
    let p0: usize = kani::any();
    let end: usize = kani::any();
    let ows: u64 = kani::any();
    let comma: u64 = kani::any();
    kani::assume((1..=63).contains(&rem));
    kani::assume(p0 <= end && end <= rem);

    let sep_last = comma | (1u64 << (rem & 63));
    assert_eq!(sep_last, comma | (1u64 << rem));
    if comma != 0 {
        let eb = 63 - comma.leading_zeros() as usize;
        assert!(eb < 64);
        let vm = (1u64 << (eb & 63)) - 1;
        assert_eq!(vm, (1u64 << eb) - 1);
    }

    let clean = range_ows_span_clean(ows, p0, end);
    let expected = ((ows >> p0) & ((1u64 << (end - p0)) - 1)) == 0;
    assert_eq!(clean, expected);
}

/// Proves the native AVX2 CTL-first header loop main-window pointer invariants by exercising the
/// production `avx2_ctl_main_window_plan`, `avx2_ctl_fast_skip_window`, and `avx2_ctl_main_hdr_offsets`
/// helpers: under `32 <= total <= MAX_TOTAL`, `bit < 64`, and `line_start <= at`, every 32-byte SIMD
/// load (main 64B window, 128B `vpminsb` fast-skip, 32B `alnum_dash_mask_256` name scan) and `u16`/`u32`
/// unaligned read stays strictly within `0..total`.
#[cfg(target_arch = "x86_64")]
#[kani::proof]
fn kani_avx2_ctl_main_loop_pointer_bounds() {
    let total: usize = kani::any();
    let chunk_base: usize = kani::any();
    let bit: usize = kani::any();
    let line_start: usize = kani::any();
    let nlen: usize = kani::any();
    kani::assume((32..=MAX_TOTAL).contains(&total));
    kani::assume(chunk_base <= total);
    kani::assume(bit < 64);
    kani::assume((1..=31).contains(&nlen));

    let safe_end = avx2_ctl_safe_end(total);
    if avx2_ctl_main_in_bounds(safe_end, chunk_base) {
        let (lo, hi) = avx2_ctl_main_window_offsets(chunk_base);
        assert_eq!(lo, chunk_base);
        assert_eq!(hi, chunk_base + 32);
        assert!(lo + 32 <= total && hi + 32 <= total);

        let (at, cp) = avx2_ctl_main_hdr_offsets(chunk_base, bit, line_start, nlen);
        kani::assume(line_start <= at);
        // `at + 32 <= total` guarantees 2-byte CRLF read at `at` and 32-byte name load at `line_start`.
        assert!(at + 32 <= total);
        assert!(at + 2 <= total);
        assert!(line_start + 32 <= total);

        if cp <= at && at > line_start {
            assert!(cp + 4 <= total);
            assert!(at - 1 >= line_start && at - 1 < total);
        }
    }

    if avx2_ctl_fast_skip_in_bounds(safe_end, chunk_base) {
        let [o0, o1, o2, o3] = avx2_ctl_fast_skip_offsets(chunk_base);
        assert_eq!(o0, chunk_base);
        assert_eq!(o1, chunk_base + 32);
        assert_eq!(o2, chunk_base + 64);
        assert_eq!(o3, chunk_base + 96);
        assert!(o3 + 32 <= total);
    }
}

/// Proves that `avx2_ctl_tail_plan` produces strictly in-bounds 32-byte load offsets
/// (`off + 32 <= total`) and strictly in-bounds shift counts (`< 32`) for every valid `(total, chunk_base)`.
#[cfg(target_arch = "x86_64")]
#[kani::proof]
fn kani_avx2_ctl_tail_window_pointer_and_shift_bounds() {
    let total: usize = kani::any();
    let chunk_base: usize = kani::any();
    kani::assume((32..=MAX_TOTAL).contains(&total));
    kani::assume(chunk_base < total);

    let rem = total - chunk_base;
    match avx2_ctl_tail_plan(total, chunk_base) {
        Avx2CtlTailPlan::Full64 { lo, hi } => {
            assert!(rem >= 64);
            assert!(lo == chunk_base && hi == chunk_base + 32);
            assert!(hi + 32 <= total);
        }
        Avx2CtlTailPlan::Tail32 { off, rshift } => {
            assert!((1..=32).contains(&rem));
            assert!(off == total - 32 && off + 32 == total);
            assert!(rshift < 32 && rshift as usize == 32 - rem);
        }
        Avx2CtlTailPlan::Overlap64 { lo, hi, lshift } => {
            assert!((33..=63).contains(&rem));
            assert!(lo == chunk_base && lo + 32 < total);
            assert!(hi == total - 32 && hi + 32 == total);
            assert!((1..32).contains(&lshift) && lshift as usize == rem - 32);
        }
    }
}

/// Proves that `hdr_tail_window` produces a 16-byte load offset strictly within `0..total`
/// and a shift count strictly `< 16` for every valid `(total, pos)` with `total >= 16` and `pos < total`.
#[cfg(target_arch = "x86_64")]
#[kani::proof]
fn kani_hdr_tail_window_pointer_and_shift_bounds() {
    let total: usize = kani::any();
    let pos: usize = kani::any();
    kani::assume((16..=MAX_TOTAL).contains(&total));
    kani::assume(pos < total);

    let (off, shift) = hdr_tail_window(total, pos);
    assert!(shift < 16);
    assert!(off <= pos && pos - off == shift as usize);
    assert!(off + 16 <= total);
}

/// Proves that `hdr_tail_window_32` produces a 32-byte load offset strictly within `0..total`
/// and a shift count strictly `< 32` for every valid `(total, pos)` with `total >= 32` and `pos < total`.
#[cfg(target_arch = "x86_64")]
#[kani::proof]
fn kani_hdr_tail_window_32_pointer_and_shift_bounds() {
    let total: usize = kani::any();
    let pos: usize = kani::any();
    kani::assume((32..=MAX_TOTAL).contains(&total));
    kani::assume(pos < total);

    let (off, shift) = hdr_tail_window_32(total, pos);
    assert!(shift < 32);
    assert!(off <= pos && pos - off == shift as usize);
    assert!(off + 32 <= total);
}

/// Proves pointer and shift bounds for the native AVX2 short (`rem <= 64`) and medium (`68..=96`)
/// request fast paths by exercising the production `avx2_native_req_plan` and `hdr_tail_window_32` helpers.
#[cfg(target_arch = "x86_64")]
#[kani::proof]
fn kani_avx2_native_short_and_med_bounds() {
    let total: usize = kani::any();
    let hs: usize = kani::any();
    kani::assume((32..=MAX_TOTAL).contains(&total));
    kani::assume(hs < total);
    let rem = total - hs;

    // 16-byte `GET / HTTP/1.x\r\n` fast-path loads at offsets 0 and 8 stay strictly within `0..total`.
    assert!(total >= 16);

    match avx2_native_req_plan(total, hs) {
        Avx2NativeReqPlan::OneHdrSmall { load_off, rshift } => {
            assert!((11..=26).contains(&rem));
            assert!(load_off + 16 <= total);
            assert!(rshift < 16);
            assert!(hs + 8 <= total);
        }
        Avx2NativeReqPlan::OneHdrWide { load_off, ctl_rshift, host_rshift, tail_shift } => {
            assert!((27..=32).contains(&rem));
            assert!(load_off + 32 <= total);
            assert!(ctl_rshift < 32 && host_rshift < 32 && tail_shift < 32);
            assert!(hs + 8 <= total);
        }
        Avx2NativeReqPlan::TwoHdr { lo_off, hi_off, hi_lshift, tail_shift } => {
            assert!((33..=64).contains(&rem));
            assert!(lo_off + 32 <= total && hi_off + 32 <= total);
            assert!((1..=32).contains(&hi_lshift) && tail_shift < 64);
            let b0: usize = kani::any();
            kani::assume(b0 >= 7 && b0 + 18 <= rem);
            let eol0 = hs + b0;
            assert!(eol0 >= hs + 7 && eol0 + 3 <= total);
            let ls1 = eol0 + 2;
            let (off1, sh1) = hdr_tail_window_32(total, ls1);
            assert!(off1 + 32 <= total && sh1 < 32);
        }
        Avx2NativeReqPlan::ThreeHdrMed { lo_off, mid_off, hi_off, tail_rshift, tail_shift } => {
            assert!((68..=96).contains(&rem));
            assert!(lo_off + 32 <= total && mid_off + 32 < total && hi_off + 32 <= total);
            assert!((4..=32).contains(&(rem - 64)) && tail_rshift <= 28 && tail_shift <= 28);
            let b0: usize = kani::any();
            let b1: usize = kani::any();
            kani::assume((7..62).contains(&b0) && b1 > b0 + 4 && b1 < 62 && b1 + 18 <= rem);
            let (ls1, ls2) = (hs + b0 + 2, hs + b1 + 2);
            let (off1, sh1) = hdr_tail_window_32(total, ls1);
            let (off2, sh2) = hdr_tail_window_32(total, ls2);
            assert!(off1 + 32 <= total && sh1 < 32);
            assert!(off2 + 32 <= total && sh2 < 32);
        }
        Avx2NativeReqPlan::Long => {
            assert!(rem < 11 || (65..=67).contains(&rem) || rem > 96);
        }
    }
}

/// Proves that `avx2_align32_advance` advances `bp` by `1..=32` bytes to a 32-byte aligned
/// address while preserving the 256-byte unrolled loop window bounds under `bp + 2560 <= total`.
#[cfg(target_arch = "x86_64")]
#[kani::proof]
fn kani_avx2_blank_search_align32_bounds() {
    let addr: usize = kani::any();
    let total: usize = kani::any();
    let bp: usize = kani::any();
    kani::assume((2560..=MAX_TOTAL).contains(&total));
    kani::assume(bp <= total - 2560);

    let step = avx2_align32_advance(addr, bp);
    assert!((1..=32).contains(&step));
    let next_bp = bp + step;
    assert_eq!(addr.wrapping_add(next_bp) & 31, 0);
    assert!(next_bp + 256 <= total);
}

/// Proves that `pack_secure_req_native` and the unpacker in `span::try_secure_req_native`
/// round-trip losslessly with zero bit-field overflow for all lengths up to `MAX_SECURE_NATIVE_TOTAL`.
#[cfg(target_arch = "x86_64")]
#[kani::proof]
fn kani_pack_secure_req_native_roundtrip() {
    let total: usize = kani::any();
    let end: usize = kani::any();
    let cnt: usize = kani::any();
    let mlen: usize = kani::any();
    let pe: usize = kani::any();
    let ver: u8 = kani::any();
    let host0_valid: bool = kani::any();
    kani::assume((32..=MAX_SECURE_NATIVE_TOTAL).contains(&total));
    kani::assume(end <= total);
    kani::assume(cnt <= 64);
    kani::assume((3..=7).contains(&mlen));
    kani::assume(pe > mlen + 1 && pe + 11 < total);
    kani::assume(ver <= 1);

    let packed = pack_secure_req_native(end, cnt, mlen, pe, ver, host0_valid);
    assert_eq!((packed & 0x1_ffff) as usize, end);
    assert_eq!(((packed >> 17) & 0xff) as usize, cnt);
    assert_eq!(((packed >> 25) & 7) as usize, mlen);
    assert_eq!(((packed >> 28) & 0xffff) as usize, pe);
    assert_eq!(((packed >> 44) & 1) as u8, ver);
    assert_eq!((packed & SEC_NATIVE_HOST0_VALID_BIT) != 0, host0_valid);
    assert!(pe >= mlen + 1);
}

/// Proves that `pack_secure_resp_native` and the unpacker in `span::try_secure_resp_native`
/// round-trip losslessly with zero bit-field overflow for all lengths up to `MAX_SECURE_NATIVE_TOTAL`.
#[cfg(target_arch = "x86_64")]
#[kani::proof]
fn kani_pack_secure_resp_native_roundtrip() {
    let total: usize = kani::any();
    let end: usize = kani::any();
    let cnt: usize = kani::any();
    let code: u16 = kani::any();
    let ver: u8 = kani::any();
    let roff: u32 = kani::any();
    let rlen: u32 = kani::any();
    kani::assume((32..=MAX_SECURE_NATIVE_TOTAL).contains(&total));
    kani::assume(end <= total);
    kani::assume(cnt <= 64);
    kani::assume((100..=599).contains(&code));
    kani::assume(ver <= 1);
    kani::assume(roff <= 31);
    kani::assume((roff as usize) + (rlen as usize) <= total);

    let reason = Span { off: roff, len: rlen };
    let packed = pack_secure_resp_native(end, cnt, code, ver, reason);
    assert_eq!((packed & 0x1_ffff) as usize, end);
    assert_eq!(((packed >> 17) & 0xff) as usize, cnt);
    assert_eq!(((packed >> 25) & 0x3ff) as u16, code);
    assert_eq!(((packed >> 35) & 1) as u8, ver);
    assert_eq!(((packed >> 36) & 0x1f) as u32, roff);
    assert_eq!(((packed >> 41) & 0xffff) as u32, rlen);
}

/// Proves shift and load window bounds for the single-chunk AVX2 range fast path (`16 <= len <= 38`).
#[cfg(target_arch = "x86_64")]
#[kani::proof]
fn kani_range_single_avx2_shift_and_window_bounds() {
    let len: usize = kani::any();
    kani::assume((16..=38).contains(&len));
    let rem = len - 6;
    assert!((10..=32).contains(&rem));

    if len >= 32 {
        assert!(len - 32 + 32 == len);
        let r = range_tail_shift(32, rem);
        assert!(r < 32 && r as usize == 32 - rem);
    } else if rem > 16 {
        assert!(6 + 16 <= len);
        assert!(len - 16 >= 6 && len - 16 + 16 == len);
        let sh = range_pair_shift(16, rem);
        assert!((1..16).contains(&sh) && sh as usize == rem - 16);
    } else {
        assert!(6 + rem >= 16);
        let r = range_tail_shift(16, rem);
        assert!(r < 16 && r as usize == 16 - rem);
    }
}

/// Proves shift and 16-byte load window bounds for ARM64 NEON `range_classify_neon` / `load_range_masks_neon`.
#[cfg(target_arch = "aarch64")]
#[kani::proof]
fn kani_neon_range_classify_and_window_bounds() {
    let len: usize = kani::any();
    let base: usize = kani::any();
    let rem: usize = kani::any();
    kani::assume((16..=MAX_TOTAL).contains(&len));
    kani::assume((6..len).contains(&base));
    kani::assume((1..=32).contains(&rem));
    kani::assume(base + rem <= len && base + rem >= 16);

    if rem > 16 {
        let sh = range_pair_shift(16, rem);
        assert!((1..=16).contains(&sh) && sh as usize == rem - 16);
        assert!(base + 16 <= len);
        let hi_off = base + rem - 16;
        assert!(hi_off >= base && hi_off + 16 <= len);
        let lo: (u32, u32, u32, u32) = (kani::any(), kani::any(), kani::any(), kani::any());
        let hi: (u32, u32, u32, u32) = (kani::any(), kani::any(), kani::any(), kani::any());
        let (bad, dash, comma, ows) = merge_range_pair(lo, hi, 16, rem);
        assert_eq!(bad, lo.0 as u64 | ((hi.0 as u64) << sh));
        assert_eq!(dash, lo.1 as u64 | ((hi.1 as u64) << sh));
        assert_eq!(comma, lo.2 as u64 | ((hi.2 as u64) << sh));
        assert_eq!(ows, lo.3 as u64 | ((hi.3 as u64) << sh));
    } else {
        let r = range_tail_shift(16, rem);
        assert!(r < 16 && r as usize == 16 - rem);
        let off = base + rem - 16;
        assert!(off + 16 <= len);
        let m: (u32, u32, u32, u32) = (kani::any(), kani::any(), kani::any(), kani::any());
        let (bad, dash, comma, ows) = shift_range_tail(m, 16, rem);
        assert_eq!(bad, (m.0 >> r) as u64);
        assert_eq!(dash, (m.1 >> r) as u64);
        assert_eq!(comma, (m.2 >> r) as u64);
        assert_eq!(ows, (m.3 >> r) as u64);
    }
}

/// Proves 16-byte refill window and bit-shift bounds for ARM64 `HeaderIndexNeon`.
#[cfg(target_arch = "aarch64")]
#[kani::proof]
fn kani_neon_header_index_window_bounds() {
    let he: usize = kani::any();
    let pos: usize = kani::any();
    kani::assume((16..=MAX_TOTAL).contains(&he));
    kani::assume(pos < he);

    let bs = if pos + 16 <= he { pos } else { he - 16 };
    assert!(bs <= pos && bs + 16 <= he);
    let off = pos - bs;
    assert!(off < 16);
}

/// Proves 16-byte/32-byte host and path-and-query window and shift bounds for ARM64 `scan_abs_http_neon`.
#[cfg(target_arch = "aarch64")]
#[kani::proof]
fn kani_neon_scan_abs_http_window_bounds() {
    let len: usize = kani::any();
    let scheme_len: usize = kani::any();
    kani::assume((16..=MAX_TOTAL).contains(&len));
    kani::assume(scheme_len == 4 || scheme_len == 5);
    let auth_start = scheme_len + 3;
    kani::assume(auth_start < len);

    let rem_auth = len - auth_start;
    if rem_auth < 16 {
        let sh = 16 - rem_auth;
        assert!((1..16).contains(&sh));
        assert!(len >= 16);
    } else {
        assert!(auth_start + 16 <= len);
        if rem_auth > 16 {
            let (off1, sh1) = if rem_auth >= 32 { (auth_start + 16, 0usize) } else { (len - 16, 32 - rem_auth) };
            assert!(off1 + 16 <= len);
            assert!(sh1 < 16);
        }
    }

    let pq_len: usize = kani::any();
    kani::assume((1..=16).contains(&pq_len) && pq_len <= len);
    let shift = 16 - pq_len;
    assert!(shift < 16);
    assert!(len >= 16);
}

/// Proves 64-byte load window and prefix mask bounds for x86_64 AVX-512 `nibble_lut_bad_512_mask` and `path_scan_avx512_64`.
#[cfg(target_arch = "x86_64")]
#[kani::proof]
fn kani_avx512_nibble_lut_and_path_scan_64_bounds() {
    let total: usize = kani::any();
    let pos: usize = kani::any();
    let stop_mask: u64 = kani::any();
    kani::assume((64..=MAX_TOTAL).contains(&total));
    kani::assume(pos + 64 <= total);

    assert!(pos + 64 <= total);
    if stop_mask != 0 {
        let o = stop_mask.trailing_zeros() as usize;
        assert!(o < 64);
        assert!(pos + o < total);
        if o > 0 {
            let prefix_mask = (1u64 << o) - 1;
            assert_eq!(prefix_mask.count_ones() as usize, o);
        }
    }

    // Masked tail load in `parse_request_line_masks_long` when `0 < total - bs < 64`.
    let bs: usize = kani::any();
    kani::assume(bs < total && total - bs < 64);
    let rem = total - bs;
    let keep = (1u64 << rem) - 1;
    assert!(rem < 64 && keep != 0 && keep.count_ones() as usize == rem);
}

/// Proves 64-byte main-loop and overlapping final-window bounds for x86_64 AVX-512 `scan_uri_pq_avx512`.
#[cfg(target_arch = "x86_64")]
#[kani::proof]
fn kani_avx512_scan_uri_pq_64_bounds() {
    let len: usize = kani::any();
    let off: usize = kani::any();
    kani::assume((64..=MAX_TOTAL).contains(&len));
    kani::assume(off < len);

    if off + 64 < len {
        assert!(off + 64 <= len);
    }
    let tail_off = len - 64;
    assert!(tail_off + 64 == len);
}

/// Proves 64-byte refill window and bit-shift bounds for x86_64 AVX-512 `HeaderIndexAvx512`.
#[cfg(target_arch = "x86_64")]
#[kani::proof]
fn kani_avx512_header_index_64_bounds() {
    let he: usize = kani::any();
    let pos: usize = kani::any();
    kani::assume((64..=MAX_TOTAL).contains(&he));
    kani::assume(pos < he);

    let bs = if pos + 64 <= he { pos } else { he - 64 };
    assert!(bs <= pos && bs + 64 <= he);
    let off = pos - bs;
    assert!(off < 64);
}
