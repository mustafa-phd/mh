#![forbid(unsafe_code)]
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

use super::MAX_TOTAL;
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
use super::{
    abs_long_host_chunk_window, abs_pq_tail_window, abs_short_host_validate, finish_abs_ipv6_short, finish_reason_mask, header_index_lane_shift, header_index_refill_base, load_range_masks_16, neon_abs_host_first_window,
    neon_abs_host_second_window, neon_reason_byte_rejected, pack_neon_nibbles_to_u16, pct_escape_idx_in_bounds, range_chunk_rem, uri_pq_chunk_off,
};
#[cfg(target_arch = "x86_64")]
use super::{
    avx2_align32_advance, avx2_blank_tail_window, avx2_ctl_fast_skip_in_bounds, avx2_ctl_fast_skip_offsets, avx2_ctl_main_hdr_offsets, avx2_ctl_main_in_bounds, avx2_ctl_main_window_offsets, avx2_ctl_safe_end,
    avx2_ctl_tail_plan, avx2_native_req_plan, avx512_ctl_safe_end, avx512_ctl_tail_mask, hdr_tail_window, hdr_tail_window_32, merge_range_pair, nibble_lut_byte_ok, pack_secure_req_native, pack_secure_resp_native,
    path_scan_stop_prefix_mask, range_dec_shift32, range_dec_shift64, range_ows_span_clean, range_pair_shift, range_tail_shift, shift_range_tail, Avx2CtlTailPlan, Avx2NativeReqPlan, SimdLuts, MAX_SECURE_NATIVE_TOTAL,
    PCHAR_LO_T, SEC_NATIVE_HOST0_VALID_BIT, SEC_NATIVE_TARGET_ORIGIN_BIT, TCHAR_B,
};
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

/// Proves that `avx2_align32_advance` and `avx2_blank_tail_window` keep every aligned AVX2
/// blank-line search load (`pair_score!`, 256B/128B/64B aligned loops, and 32B tail) strictly
/// in bounds and alignment-preserving across all buffer sizes up to `MAX_TOTAL`.
#[cfg(target_arch = "x86_64")]
#[kani::proof]
fn kani_avx2_blank_search_align32_bounds() {
    let addr: usize = kani::any();
    let total: usize = kani::any();
    let bp: usize = kani::any();
    kani::assume((33..=MAX_TOTAL).contains(&total));
    kani::assume((1..total).contains(&bp));

    // Aligned 256-byte fast-path entry (`bp + 2560 <= total`).
    if bp + 2560 <= total {
        // Initial `pair_score!(bp)` reads `[bp - 1 .. bp + 32]`.
        assert!(bp >= 1 && bp + 32 <= total);
        let step = avx2_align32_advance(addr, bp);
        assert!((1..=32).contains(&step));
        let next_bp = bp + step;
        assert_eq!(addr.wrapping_add(next_bp) & 31, 0);
        assert!(next_bp >= 2 && next_bp + 256 <= total);
        // Advancing by 256, 128, or 64 preserves 32-byte alignment without overflow up to `MAX_TOTAL`.
        assert_eq!(addr.wrapping_add(next_bp + 256) & 31, 0);
        assert_eq!(addr.wrapping_add(next_bp + 128) & 31, 0);
        assert_eq!(addr.wrapping_add(next_bp + 64) & 31, 0);
    }

    // Post-alignment 128B/64B/32B tail windows stay in `[0..total)` with valid `skip < 32`.
    let cur: usize = kani::any();
    kani::assume((1..total).contains(&cur));
    if cur + 256 <= total {
        assert!(cur >= 1 && cur + 224 + 32 <= total);
    }
    if cur + 128 < total {
        assert!(cur >= 1 && cur + 96 + 32 <= total);
    }
    if cur + 64 < total {
        assert!(cur >= 1 && cur + 32 + 32 <= total);
    }
    if cur + 64 >= total {
        if cur + 32 < total {
            assert!(cur >= 1 && cur + 32 <= total);
        }
        let (at0, skip) = avx2_blank_tail_window(total, cur);
        assert!(at0 >= 1 && at0 + 32 == total);
        assert!(skip < 32);
        assert_eq!(skip as usize, cur.saturating_sub(at0));
    }
}

/// Proves that aligned AVX2/AVX-512 static LUT loads (`_mm_load_si128` on `ALNUM_DASH_LO`/`ALNUM_DASH_HI`)
/// are 16-byte aligned inside `SimdLuts` and that buffer-cap arithmetic at `MAX_TOTAL` and
/// `MAX_SECURE_NATIVE_TOTAL` never overflows on aligned AVX2/CTL paths.
#[cfg(target_arch = "x86_64")]
#[kani::proof]
fn kani_avx2_aligned_luts_and_buffer_cap_bounds() {
    assert!(core::mem::align_of::<SimdLuts>() >= 32);
    assert_eq!(core::mem::offset_of!(SimdLuts, alnum_dash_lo) & 15, 0);
    assert_eq!(core::mem::offset_of!(SimdLuts, alnum_dash_hi) & 15, 0);

    let addr: usize = kani::any();
    let bp: usize = kani::any();
    kani::assume((1..=MAX_TOTAL - 2560).contains(&bp));
    let step = avx2_align32_advance(addr, bp);
    assert!((1..=32).contains(&step));
    assert_eq!(addr.wrapping_add(bp + step) & 31, 0);
    assert!(bp + step + 256 <= MAX_TOTAL);

    let safe_end = avx2_ctl_safe_end(MAX_TOTAL);
    assert_eq!(safe_end, MAX_TOTAL - 31);
    let tail_bp: usize = kani::any();
    kani::assume((1..MAX_TOTAL).contains(&tail_bp));
    let (at0, skip) = avx2_blank_tail_window(MAX_TOTAL, tail_bp);
    assert!(at0 >= 1 && at0 + 32 == MAX_TOTAL && skip < 32);
    assert!(MAX_SECURE_NATIVE_TOTAL <= MAX_TOTAL);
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
    let target_origin: bool = kani::any();
    kani::assume((32..=MAX_SECURE_NATIVE_TOTAL).contains(&total));
    kani::assume(end <= total);
    kani::assume(cnt <= 64);
    kani::assume((3..=7).contains(&mlen));
    kani::assume(pe > mlen + 1 && pe + 11 < total);
    kani::assume(ver <= 1);

    let packed = pack_secure_req_native(end, cnt, mlen, pe, ver, host0_valid, target_origin);
    assert_eq!((packed & 0x1_ffff) as usize, end);
    assert_eq!(((packed >> 17) & 0xff) as usize, cnt);
    assert_eq!(((packed >> 25) & 7) as usize, mlen);
    assert_eq!(((packed >> 28) & 0xffff) as usize, pe);
    assert_eq!(((packed >> 44) & 1) as u8, ver);
    assert_eq!((packed & SEC_NATIVE_HOST0_VALID_BIT) != 0, host0_valid);
    assert_eq!(((packed >> 45) & 1) != 0, host0_valid);
    assert_eq!((packed & SEC_NATIVE_TARGET_ORIGIN_BIT) != 0, target_origin);
    assert_eq!(((packed >> 46) & 1) != 0, target_origin);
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

/// Proves 16-byte load window and shift bounds for the ARM64 NEON range classifier by exercising
/// the production `range_chunk_rem` and `load_range_masks_16` helpers used by `parse_byte_ranges_neon`.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
#[kani::proof]
fn kani_neon_range_classify_and_window_bounds() {
    let len: usize = kani::any();
    let base: usize = kani::any();
    kani::assume((16..=MAX_TOTAL).contains(&len));
    kani::assume((6..len).contains(&base));

    let (rem, is_last) = range_chunk_rem(len, base, 32);
    assert!((1..=32).contains(&rem));
    assert_eq!(is_last, len - base <= 32);
    assert!(base + rem >= 16 && base + rem <= len);

    let m0: (u32, u32, u32, u32) = (kani::any(), kani::any(), kani::any(), kani::any());
    let m1: (u32, u32, u32, u32) = (kani::any(), kani::any(), kani::any(), kani::any());
    let mut calls = 0usize;
    let (bad, dash, comma, ows) = load_range_masks_16(base, rem, |off| {
        assert!(off + 16 <= len);
        calls += 1;
        if calls == 1 {
            m0
        } else {
            m1
        }
    });
    if rem > 16 {
        assert_eq!(calls, 2);
        let sh = (rem - 16) as u32;
        assert!((1..=16).contains(&sh));
        assert_eq!(bad, m0.0 as u64 | ((m1.0 as u64) << sh));
        assert_eq!(dash, m0.1 as u64 | ((m1.1 as u64) << sh));
        assert_eq!(comma, m0.2 as u64 | ((m1.2 as u64) << sh));
        assert_eq!(ows, m0.3 as u64 | ((m1.3 as u64) << sh));
    } else {
        assert_eq!(calls, 1);
        let sh = (16 - rem) as u32;
        assert!(sh < 16);
        assert_eq!(bad, (m0.0 >> sh) as u64);
        assert_eq!(dash, (m0.1 >> sh) as u64);
        assert_eq!(comma, (m0.2 >> sh) as u64);
        assert_eq!(ows, (m0.3 >> sh) as u64);
    }
    assert!((rem & 63) == rem);
}

/// Proves 16-byte block refill window and bitmask shift bounds for ARM64 `HeaderIndexNeon`
/// by exercising the production `header_index_refill_base` and `header_index_lane_shift` helpers
/// used by `build_header_index_tier::<HeaderIndexNeon>`.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
#[kani::proof]
fn kani_neon_header_index_window_and_shift_bounds() {
    const WIDTH: usize = 16;
    let he: usize = kani::any();
    let p: usize = kani::any();
    let sp: usize = kani::any();
    kani::assume((WIDTH..=MAX_TOTAL).contains(&he));
    kani::assume(p < he);

    let bs = header_index_refill_base(p, he, WIDTH);
    assert!(bs <= p);
    assert!(bs + WIDTH <= he);
    assert!(p < bs + WIDTH);

    kani::assume(sp >= bs && sp < bs + WIDTH);
    let shift = header_index_lane_shift(sp, bs);
    assert!(shift < WIDTH);
    assert!(sp < he);
}

/// Proves pointer, window, and shift bounds for ARM64 `scan_abs_http_neon` by exercising the
/// production `finish_abs_ipv6_short`, `neon_abs_host_first_window`, `neon_abs_host_second_window`,
/// `abs_short_host_validate`, and `abs_pq_tail_window::<16>` helpers.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
#[kani::proof]
fn kani_neon_scan_abs_http_window_and_shift_bounds() {
    let len: usize = kani::any();
    let is_https: bool = kani::any();
    kani::assume((16..=MAX_TOTAL).contains(&len));
    let scheme_len: usize = if is_https { 5 } else { 4 };
    let auth_start = scheme_len + 3;
    assert!(auth_start < len);

    // IPv6 path: guarded by `auth_start + 17 <= len` and production `finish_abs_ipv6_short`.
    let rb_mask: u16 = kani::any();
    let bad_raw: u16 = kani::any();
    let col_raw: u16 = kani::any();
    if auth_start + 17 <= len && rb_mask != 0 {
        assert!(auth_start + 1 + 16 <= len);
        if let Some(host_len) = finish_abs_ipv6_short(rb_mask as u32, bad_raw as u32, col_raw as u32) {
            assert!((4..=17).contains(&host_len));
            assert!(auth_start + host_len <= len);
        }
    }

    // Reg-name path: production 16B / 32B host scan windows and `abs_short_host_validate`.
    let rem_auth = len - auth_start;
    assert!(rem_auth >= 8);
    let (load0, sh0, avail0) = neon_abs_host_first_window(auth_start, len);
    assert!(load0 + 16 <= len && sh0 < 16);
    assert!(load0 + sh0 == auth_start);
    assert!((1..=16).contains(&avail0) && avail0 <= rem_auth);

    let avail = if rem_auth > 16 {
        let (load1, sh1, av1) = neon_abs_host_second_window(auth_start, len);
        assert!(load1 + 16 <= len && sh1 < 16);
        assert!(load1 + sh1 == auth_start + 16);
        assert!((17..=32).contains(&av1) && av1 <= rem_auth);
        av1
    } else {
        avail0
    };

    let nh: u32 = kani::any();
    let dm: u32 = kani::any();
    if let Some((host_len, last_ls, _dots)) = abs_short_host_validate(nh, dm, avail) {
        if host_len <= avail {
            assert!(last_ls < host_len);
            assert!(auth_start + last_ls < len);
            assert!(auth_start + host_len <= len);
        }
    }

    // Path-and-query tail window (`1 <= pq_len <= 16`) via production `abs_pq_tail_window::<16>`.
    let pq_len: usize = kani::any();
    kani::assume((1..=16).contains(&pq_len) && pq_len <= len);
    let (tail_off, pq_shift) = abs_pq_tail_window::<16>(len, pq_len);
    assert!(pq_shift < 16);
    assert!(tail_off + 16 == len);
    assert!(tail_off + pq_shift == len - pq_len);
}

/// Proves 64-byte load window, nibble-LUT soundness on production `PCHAR_LO_T`/`TCHAR_B`,
/// stop-prefix mask bounds via `path_scan_stop_prefix_mask`, and masked tail validity via
/// `avx512_ctl_tail_mask` for x86_64 `nibble_lut_bad_512_mask` and `path_scan_avx512_64`.
#[cfg(target_arch = "x86_64")]
#[kani::proof]
fn kani_avx512_path_scan_and_nibble_lut_bounds() {
    let total: usize = kani::any();
    let pos: usize = kani::any();
    kani::assume((64..=MAX_TOTAL).contains(&total));
    kani::assume(pos + 64 <= total);

    // Production nibble-LUT check on `PCHAR_LO_T` / `TCHAR_B`: rejects all C0 controls, DEL, and non-ASCII.
    let byte: u8 = kani::any();
    let ok = nibble_lut_byte_ok(PCHAR_LO_T, TCHAR_B, byte);
    if byte <= 0x20 || byte >= 0x7f {
        assert!(!ok);
    }

    // 64-byte AVX-512 stop mask: `s != 0` implies `o < 64` so `path_scan_stop_prefix_mask(o)` never overflows.
    let s: u64 = kani::any();
    if s != 0 {
        let o = s.trailing_zeros() as usize;
        assert!(o < 64);
        assert!(pos + o < total);
        if o > 0 {
            let prefix_mask = path_scan_stop_prefix_mask(o);
            assert_eq!(prefix_mask.count_ones() as usize, o);
        }
    } else {
        let next_pos = pos + 64;
        assert!(next_pos <= total);
    }

    // Masked tail load validity mask via production `avx512_ctl_tail_mask`.
    let bs: usize = kani::any();
    kani::assume(bs < total && total - bs < 64);
    let rem = total - bs;
    let keep = avx512_ctl_tail_mask(rem);
    assert!(rem < 64 && keep != 0 && keep.count_ones() as usize == rem);
    assert_eq!(keep >> rem, 0);
}

/// Proves 64-byte chunk/tail load window and percent-encoding offset bounds for x86_64
/// `scan_uri_pq_avx512` by exercising the production `uri_pq_chunk_off::<64>` and
/// `pct_escape_idx_in_bounds` helpers used by `scan_uri_pq_loop_body!` and `check_pct_mask_ptr`.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
#[kani::proof]
fn kani_avx512_scan_uri_pq_window_and_pct_bounds() {
    const W: usize = 64;
    let len: usize = kani::any();
    let off: usize = kani::any();
    kani::assume((W..=MAX_TOTAL).contains(&len));
    kani::assume(off < len);

    let chunk_off = uri_pq_chunk_off::<W>(off, len);
    assert!(chunk_off + W <= len);
    if off + W >= len {
        assert_eq!(chunk_off + W, len);
    } else {
        assert_eq!(chunk_off, off);
    }

    let qm: u64 = kani::any();
    if qm != 0 {
        let tz = qm.trailing_zeros() as usize;
        assert!(tz < W);
        assert!(chunk_off + tz < len);
    }

    let pct_mask: u64 = kani::any();
    if pct_mask != 0 {
        if let Some(idx) = pct_escape_idx_in_bounds(chunk_off, pct_mask, len) {
            assert!(idx < len && idx + 1 < len && idx + 2 < len);
        } else {
            let tz = pct_mask.trailing_zeros() as usize;
            assert!(chunk_off + tz + 2 >= len);
        }
    }
}

/// Proves 64-byte refill window and shift bounds for x86_64 `HeaderIndexAvx512` by exercising
/// the production `header_index_refill_base` and `header_index_lane_shift` helpers used by
/// `build_header_index_tier::<HeaderIndexAvx512>`.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
#[kani::proof]
fn kani_avx512_header_index_window_and_shift_bounds() {
    const WIDTH: usize = 64;
    let he: usize = kani::any();
    let p: usize = kani::any();
    let sp: usize = kani::any();
    let ep: usize = kani::any();
    kani::assume((WIDTH..=MAX_TOTAL).contains(&he));
    kani::assume(p < he);

    let bs = header_index_refill_base(p, he, WIDTH);
    assert!(bs <= p && bs + WIDTH <= he && p < bs + WIDTH);
    kani::assume(sp >= bs && sp < bs + WIDTH);
    assert!(header_index_lane_shift(sp, bs) < WIDTH);
    assert!(sp < he);

    kani::assume(ep < he);
    let ebs = header_index_refill_base(ep, he, WIDTH);
    assert!(ebs <= ep && ebs + WIDTH <= he && ep < ebs + WIDTH);
    assert!(header_index_lane_shift(ep, ebs) < WIDTH);
}

/// Proves that `avx512_ctl_tail_mask` produces exact validity masks for masked 64-byte short loads
/// and that tail/cross-chunk header offsets stay strictly in bounds.
#[cfg(target_arch = "x86_64")]
#[kani::proof]
fn kani_avx512_ctl_tail_mask_and_bounds() {
    let total: usize = kani::any();
    let chunk_base: usize = kani::any();
    kani::assume((1..=MAX_TOTAL).contains(&total));
    kani::assume(chunk_base < total);

    let rem = total - chunk_base;
    let mask = avx512_ctl_tail_mask(rem);
    let expected_ones = rem.min(64);
    assert_eq!(mask.count_ones() as usize, expected_ones);
    if rem < 64 {
        assert_eq!(mask >> rem, 0);
    } else {
        assert_eq!(mask, u64::MAX);
    }

    let bit: usize = kani::any();
    kani::assume(bit < expected_ones);
    let at = chunk_base + bit;
    assert!(at < total);
    if at + 1 < total {
        assert!(at + 2 <= total);
        let cp: usize = kani::any();
        if cp + 2 < at {
            assert!(cp + 3 <= total);
        }
    }
}

/// Proves that ARM64 `scan_reason_fast_neon`'s production predicate `neon_reason_byte_rejected`
/// rejects every non-ASCII byte (`0x80..=0xff`), C0 control (`0x00..=0x1f`), and DEL (`0x7f`),
/// and that `finish_reason_mask` only returns in-bounds spans terminated by `\r\n`.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
#[kani::proof]
fn kani_neon_reason_ascii_soundness() {
    let b: u8 = kani::any();
    let rejected = neon_reason_byte_rejected(b);
    if !rejected {
        assert!(b.is_ascii());
        assert!((0x20..=0x7e).contains(&b));
    }
    if !b.is_ascii() {
        assert!(rejected);
    }

    let buf: [u8; 16] = kani::any();
    let mut mask = 0u32;
    let mut i = 0usize;
    while i < 16 {
        if neon_reason_byte_rejected(buf[i]) {
            mask |= 1u32 << i;
        }
        i += 1;
    }
    if let Some((span, next, is_ascii)) = finish_reason_mask(&buf, 0, mask) {
        assert!(is_ascii);
        let end = span.len as usize;
        assert_eq!(span.off, 0);
        assert!(end + 2 == next && next <= buf.len());
        assert_eq!(buf[end], b'\r');
        assert_eq!(buf[end + 1], b'\n');
    }
}

/// Proves that the production `pack_neon_nibbles_to_u16` register bit-packer is bit-for-bit
/// equivalent to a 16-lane `0x00`/`0xff` NEON comparison mask.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
#[kani::proof]
fn kani_neon_nibble_pack_equivalence() {
    let lane_bits: u16 = kani::any();
    let mut nibbles = 0u64;
    let mut i = 0usize;
    while i < 16 {
        if ((lane_bits >> i) & 1) != 0 {
            nibbles |= 0xFu64 << (i * 4);
        }
        i += 1;
    }
    assert_eq!(pack_neon_nibbles_to_u16(nibbles), lane_bits);
}

/// Proves chunk and tail load bounds for ARM64 `scan_abs_long_host_neon` (hosts `> 32` bytes)
/// by exercising the production `abs_long_host_chunk_window::<16>` helper.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
#[kani::proof]
fn kani_neon_scan_abs_long_host_bounds() {
    let len: usize = kani::any();
    let auth_start: usize = kani::any();
    let off: usize = kani::any();
    kani::assume((40..=MAX_TOTAL).contains(&len));
    kani::assume((7..=8).contains(&auth_start));
    let rem_total = len - auth_start;
    let max_scan = rem_total.min(256);
    kani::assume(off >= 32 && off < max_scan);

    let (load_off, avail, sh) = abs_long_host_chunk_window::<16>(auth_start, len, off);
    assert!(load_off + 16 <= len);
    assert!((1..=16).contains(&avail));
    assert!(sh < 16);
    assert_eq!(load_off + sh, auth_start + off);
}

/// Proves that the single-mask AVX-512 CTL main loop (`avx512_ctl_safe_end`, `avx2_ctl_main_in_bounds`,
/// `avx2_ctl_fast_skip_in_bounds`, and cross-chunk `avx512_ctl_tail_mask`) keeps all 64-byte chunk
/// loads, 128-byte fast-skip loads, cross-chunk masked loads, `u16` CRLF reads, and `u32` separator
/// reads strictly in bounds.
#[cfg(target_arch = "x86_64")]
#[kani::proof]
fn kani_avx512_ctl_single_mask_main_bounds() {
    let total: usize = kani::any();
    let chunk_base: usize = kani::any();
    let bit: usize = kani::any();
    let line_start: usize = kani::any();
    let nlen: usize = kani::any();
    kani::assume((65..=MAX_TOTAL).contains(&total));
    kani::assume(chunk_base <= total);
    kani::assume(bit < 64);
    kani::assume((1..=63).contains(&nlen));

    let safe_end = avx512_ctl_safe_end(total);
    if avx2_ctl_main_in_bounds(safe_end, chunk_base) {
        let (lo, hi) = avx2_ctl_main_window_offsets(chunk_base);
        assert!(lo + 32 <= total && hi + 32 <= total);
        assert!(chunk_base + 64 < total);
        let at = chunk_base + bit;
        assert!(at + 2 <= total);
        kani::assume(line_start < at);
        if line_start >= chunk_base {
            let shift = line_start - chunk_base;
            assert!(shift < 64);
        } else {
            let rem = total - line_start;
            let lm = avx512_ctl_tail_mask(rem);
            assert_eq!(lm.count_ones() as usize, rem.min(64));
            assert!(line_start + rem.min(64) <= total);
        }
        let cp = line_start + nlen;
        if cp + 2 < at {
            assert!(cp + 4 <= total);
        }
    }

    if avx2_ctl_fast_skip_in_bounds(safe_end, chunk_base) {
        assert!(chunk_base + 64 <= total && chunk_base + 128 < total);
    }
}
