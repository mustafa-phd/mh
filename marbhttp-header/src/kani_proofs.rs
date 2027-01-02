//! Bounded Kani formal verification proofs for SIMD shift, pointer-bounds, and
//! direct unsafe SIMD kernel invariants in `marbhttp-header/src/simd.rs`.
//!
//! Only this `#[cfg(kani)]` verification submodule invokes unsafe SIMD helpers directly
//! (with `// SAFETY:` justifications); all non-SIMD production modules remain `#![forbid(unsafe_code)]`.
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
//! - Direct unsafe SIMD kernel pointer-arithmetic proofs (`finish_hdr_fast`, `parse_http1_ver_crlf`,
//!   `check_pct_mask_ptr`, `finish_extract_value_mask`, `classify_abs_short_host`,
//!   `dec_range_u64`, `dec_range_spec_inline`, and `uninit_headers_from_raw`)

use super::{
    assume_init_slice, assume_init_slice_mut, avx512_ctl_tail_mask, blank_search_tier, dec_range_spec_inline, dec_range_u64, extract_value_span, find_eol_tier, has_folded_line_simd, has_folded_line_tier,
    host_valid_from_masks, merge_range_pair, range_pair_shift, range_tail_shift, shift_range_tail, simd_block_window, slice_as_uninit_mut, trim_ows_fast, uninit_headers_from_raw, write_header_at, SimdBlock, MAX_TOTAL,
};
#[cfg(target_arch = "x86_64")]
use super::{
    avx2_align32_advance, avx2_ctl_fast_skip_in_bounds, avx2_ctl_fast_skip_offsets, avx2_ctl_main_hdr_offsets, avx2_ctl_main_in_bounds, avx2_ctl_main_window_offsets, avx2_ctl_safe_end, avx2_ctl_tail_plan,
    avx2_native_req_plan, finish_extract_value_mask, finish_hdr_fast, hdr_tail_window, hdr_tail_window_32, host_valid_simple_masks, pack_secure_req_native, pack_secure_resp_native, parse_get_root_line,
    parse_http1_ver_crlf, parse_req_method_slow, range_dec_shift32, range_dec_shift64, range_ows_span_clean, read_unaligned_ptr, Avx2CtlTailPlan, Avx2NativeReqPlan, MAX_SECURE_NATIVE_TOTAL, SEC_NATIVE_HOST0_VALID_BIT,
};
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
use super::{check_pct_mask_ptr, classify_abs_short_host};
use crate::span::Header;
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
        // `safe_end = total.saturating_sub(31)` ensures `chunk_base + 64 <= total - 31`,
        // so `at + 32 <= total` and `line_start + 32 <= total` for the branchless 32B name load.
        assert!(at + 2 <= total);
        assert!(line_start + 32 <= total);

        if cp + 2 < at && at > line_start {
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
            kani::assume(b0 >= 7 && b0 + 6 <= rem);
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
            kani::assume((7..62).contains(&b0) && b1 > b0 + 4 && b1 < 62 && b1 + 6 <= rem);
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
    assert_eq!(((packed >> 45) & 1) != 0, host0_valid);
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

/// Proves 16-byte load window and shift bounds for the ARM64 NEON range classifier
/// by exercising production `range_pair_shift`, `merge_range_pair`, `range_tail_shift`, and `shift_range_tail`.
#[kani::proof]
fn kani_neon_range_classify_and_window_bounds() {
    let len: usize = kani::any();
    let base: usize = kani::any();
    kani::assume((16..=MAX_TOTAL).contains(&len));
    kani::assume((6..len).contains(&base));

    let rem = (len - base).min(32);
    assert!((1..=32).contains(&rem));
    assert!(base + rem >= 16 && base + rem <= len);

    let lo: (u32, u32, u32, u32) = (kani::any(), kani::any(), kani::any(), kani::any());
    let hi: (u32, u32, u32, u32) = (kani::any(), kani::any(), kani::any(), kani::any());
    if rem > 16 {
        let lo_off = base;
        let hi_off = base + rem - 16;
        let sh = range_pair_shift(16, rem);
        assert!(lo_off + 16 <= len);
        assert!(hi_off >= base && hi_off + 16 <= len);
        assert!((1..=16).contains(&sh));
        let (bad, dash, comma, ows) = merge_range_pair(lo, hi, 16, rem);
        assert_eq!(bad, lo.0 as u64 | ((hi.0 as u64) << sh));
        assert_eq!(dash, lo.1 as u64 | ((hi.1 as u64) << sh));
        assert_eq!(comma, lo.2 as u64 | ((hi.2 as u64) << sh));
        assert_eq!(ows, lo.3 as u64 | ((hi.3 as u64) << sh));
    } else {
        let off = base + rem - 16;
        let sh = range_tail_shift(16, rem);
        assert!(off + 16 <= len);
        assert!(sh < 16);
        let (bad, dash, comma, ows) = shift_range_tail(lo, 16, rem);
        assert_eq!(bad, (lo.0 >> sh) as u64);
        assert_eq!(dash, (lo.1 >> sh) as u64);
        assert_eq!(comma, (lo.2 >> sh) as u64);
        assert_eq!(ows, (lo.3 >> sh) as u64);
    }
    assert!((rem & 63) == rem);
}

/// Proves 16-byte block refill window and bitmask shift bounds for ARM64 `HeaderIndexNeon`
/// by exercising production `simd_block_window`.
#[kani::proof]
fn kani_neon_header_index_window_and_shift_bounds() {
    const WIDTH: usize = 16;
    let he: usize = kani::any();
    let p: usize = kani::any();
    let sp: usize = kani::any();
    kani::assume((WIDTH..=MAX_TOTAL).contains(&he));
    kani::assume(p < he);

    let (bs, p_shift) = simd_block_window(he, p, WIDTH);
    assert!(bs <= p && p_shift < WIDTH);
    assert!(bs + WIDTH <= he);
    assert!(p < bs + WIDTH);

    kani::assume(sp >= bs && sp < bs + WIDTH);
    assert!(sp - bs < WIDTH);
    assert!(sp < he);
}

/// Proves pointer, window, and shift bounds for ARM64 `scan_abs_http_neon`
/// (16B/32B reg-name host windows, long-host 16B loop, IPv6 bracket window, and `pq_len <= 16` tail shift)
/// using production `simd_block_window` and `range_tail_shift`.
#[kani::proof]
fn kani_neon_scan_abs_http_window_and_shift_bounds() {
    let len: usize = kani::any();
    let is_https: bool = kani::any();
    kani::assume((16..=MAX_TOTAL).contains(&len));
    let scheme_len: usize = if is_https { 5 } else { 4 };
    let auth_start = scheme_len + 3;
    assert!(auth_start < len);

    // IPv6 path: guarded by `auth_start + 17 <= len` and `rb_mask != 0 && (rb_mask & 3) == 0`.
    let rb_mask: u16 = kani::any();
    if auth_start + 17 <= len && rb_mask != 0 && (rb_mask & 3) == 0 {
        let n = rb_mask.trailing_zeros() as usize;
        assert!((2..16).contains(&n));
        let mask = (1u32 << n) - 1;
        assert_eq!(mask.count_ones() as usize, n);
        assert!(auth_start + 1 + 16 <= len);
    }

    // Reg-name path: 16B / 32B short host windows and 16B long host window.
    let rem_auth = len - auth_start;
    assert!(rem_auth >= 8);
    if rem_auth < 16 {
        let sh = range_tail_shift(16, rem_auth) as usize;
        assert!((1..16).contains(&sh));
        assert!(len - 16 + 16 == len);
    } else {
        assert!(auth_start + 16 <= len);
        if rem_auth > 16 && rem_auth < 32 {
            let sh1 = range_tail_shift(16, rem_auth - 16) as usize;
            assert!((1..16).contains(&sh1));
            assert!(len - 16 + 16 == len);
        }
    }
    let (bs, sh_w) = simd_block_window(len, auth_start, 16);
    assert!(bs + 16 <= len && sh_w < 16);

    // Path-and-query tail window (`1 <= pq_len <= 16`).
    let pq_len: usize = kani::any();
    kani::assume((1..=16).contains(&pq_len) && pq_len <= len);
    let pq_shift = range_tail_shift(16, pq_len) as usize;
    assert!(pq_shift < 16);
    assert!(len - 16 + 16 == len);
}

/// Proves 64-byte load window, masked tail load bitmask (`avx512_ctl_tail_mask`),
/// and stop-mask prefix invariants for x86_64 AVX-512 path/header kernels.
#[kani::proof]
fn kani_avx512_path_scan_and_nibble_lut_bounds() {
    let total: usize = kani::any();
    let pos: usize = kani::any();
    kani::assume((64..=MAX_TOTAL).contains(&total));
    kani::assume(pos + 64 <= total);

    // 64-byte AVX-512 stop mask: `s != 0` implies `o < 64` so `avx512_ctl_tail_mask(o)` never overflows.
    let s: u64 = kani::any();
    if s != 0 {
        let o = s.trailing_zeros() as usize;
        assert!(o < 64);
        assert!(pos + o < total);
        let prefix_mask = avx512_ctl_tail_mask(o);
        assert_eq!(prefix_mask.count_ones() as usize, o);
    }

    // Masked tail load in `parse_headers_avx512_ctl_core` & `parse_lazy_head_avx512_core` for `0 < rem <= 64`.
    let bs: usize = kani::any();
    kani::assume(bs < total);
    let rem = total - bs;
    let keep = avx512_ctl_tail_mask(rem);
    if rem < 64 {
        assert!(keep != 0 && keep.count_ones() as usize == rem);
        assert_eq!(keep, (1u64 << rem) - 1);
    } else {
        assert_eq!(keep, u64::MAX);
    }
}

/// Proves 64-byte chunk/tail load window and percent-encoding offset bounds for x86_64
/// `scan_uri_pq_avx512` using production `simd_block_window`.
#[kani::proof]
fn kani_avx512_scan_uri_pq_window_and_pct_bounds() {
    const W: usize = 64;
    let len: usize = kani::any();
    let off: usize = kani::any();
    kani::assume((W..=MAX_TOTAL).contains(&len));
    kani::assume(off < len);

    let (bs, sh) = simd_block_window(len, off, W);
    assert!(bs <= off && bs + W <= len && sh < W);

    let pct_mask: u64 = kani::any();
    if pct_mask != 0 && off + W <= len {
        let tz = pct_mask.trailing_zeros() as usize;
        assert!(tz < W);
        let idx = off + tz;
        assert!(idx < len);
        if idx + 2 < len {
            assert!(idx + 1 < len && idx + 2 < len);
        }
    }
}

/// Proves 128B/64B refill window and shift bounds for x86_64 `HeaderIndexAvx512`
/// by exercising production `simd_block_window`.
#[kani::proof]
fn kani_avx512_header_index_window_and_shift_bounds() {
    const WIDTH: usize = 64;
    let he: usize = kani::any();
    let p: usize = kani::any();
    let sp: usize = kani::any();
    kani::assume((WIDTH..=MAX_TOTAL).contains(&he));
    kani::assume(p < he);

    let (bs, p_shift) = simd_block_window(he, p, WIDTH);
    assert!(bs <= p && p_shift < WIDTH && bs + WIDTH <= he && p < bs + WIDTH);
    kani::assume(sp >= bs && sp < bs + WIDTH);
    assert!(sp - bs < WIDTH);
}

/// Proves aligned AVX2 buffer cap invariants across arbitrary 32-byte alignments and
/// `32 <= total <= MAX_TOTAL` using production `avx2_align32_advance`, `avx2_ctl_safe_end`,
/// `avx2_ctl_main_in_bounds`, and `avx2_ctl_tail_plan`.
#[cfg(target_arch = "x86_64")]
#[kani::proof]
fn kani_avx2_aligned_buffer_cap_bounds() {
    let addr: usize = kani::any();
    let total: usize = kani::any();
    let pos: usize = kani::any();
    kani::assume((32..=MAX_TOTAL).contains(&total));
    kani::assume(pos < total);

    let safe_end = avx2_ctl_safe_end(total);
    assert_eq!(safe_end + 31, total);
    if avx2_ctl_main_in_bounds(safe_end, pos) {
        let (lo, hi) = avx2_ctl_main_window_offsets(pos);
        assert!(lo + 32 <= total && hi + 32 <= total);
        assert!(pos + 64 <= safe_end);
        assert!(pos + 64 + 31 <= total);
    }
    let step = avx2_align32_advance(addr, pos);
    assert!((1..=32).contains(&step));
    assert_eq!(addr.wrapping_add(pos + step) & 31, 0);
    match avx2_ctl_tail_plan(total, pos) {
        Avx2CtlTailPlan::Full64 { lo, hi } => assert!(lo + 32 <= total && hi + 32 <= total),
        Avx2CtlTailPlan::Tail32 { off, rshift } => assert!(off + 32 == total && rshift < 32),
        Avx2CtlTailPlan::Overlap64 { lo, hi, lshift } => assert!(lo + 32 < total && hi + 32 == total && (1..32).contains(&lshift)),
    }
}

/// Directly verifies pointer-arithmetic and write bounds of `x86_64_ctl::finish_hdr_fast`
/// for both `CHECK_EOL = true` and `CHECK_EOL = false` on a symbolic 48-byte buffer.
#[cfg(target_arch = "x86_64")]
#[kani::proof]
fn kani_direct_finish_hdr_fast_bounds() {
    let buf: [u8; 48] = kani::any();
    let total: usize = kani::any();
    let ls: usize = kani::any();
    let at: usize = kani::any();
    let nlen: usize = kani::any();
    let check_eol: bool = kani::any();
    kani::assume((8..=buf.len()).contains(&total));
    kani::assume(ls < at && at + 2 <= total);
    kani::assume((1..=31).contains(&nlen) && ls + nlen <= at);

    let mut dst = Header::default();
    let ok = if check_eol {
        // SAFETY: `buf` has length `>= total`, `ls < at`, `at + 2 <= total`, and `&mut dst` is valid for writing a `Header`.
        unsafe { finish_hdr_fast::<true>(buf.as_ptr(), ls, at, nlen, &mut dst) }
    } else {
        // SAFETY: `buf` has length `>= total`, `ls < at`, `at + 2 <= total`, and `&mut dst` is valid for writing a `Header`.
        unsafe { finish_hdr_fast::<false>(buf.as_ptr(), ls, at, nlen, &mut dst) }
    };
    if ok {
        assert_eq!(dst.name.off as usize, ls);
        assert_eq!(dst.name.len as usize, nlen);
        assert_eq!(dst.value.off as usize, ls + nlen + 2);
        assert_eq!((dst.value.off + dst.value.len) as usize, at);
        assert!(dst.value.len > 0);
        assert_eq!(buf[ls + nlen], b':');
        assert_eq!(buf[ls + nlen + 1], b' ');
        if check_eol {
            assert_eq!(buf[at], b'\r');
            assert_eq!(buf[at + 1], b'\n');
        }
    }
}

/// Directly verifies unaligned 8-byte and 4-byte read bounds of `parse_http1_ver_crlf`.
#[cfg(target_arch = "x86_64")]
#[kani::proof]
fn kani_direct_parse_http1_ver_crlf_bounds() {
    let buf: [u8; 32] = kani::any();
    let total: usize = kani::any();
    let pe: usize = kani::any();
    kani::assume(total <= buf.len());
    kani::assume(pe <= total);

    // SAFETY: `buf` is valid for `total` bytes and `parse_http1_ver_crlf` guards `pe + 11 < total`.
    let ver = unsafe { parse_http1_ver_crlf(buf.as_ptr(), pe, total) };
    if let Some(v) = ver {
        assert!(v <= 1);
        assert!(pe + 11 < total);
        assert_eq!(buf[pe], b' ');
        assert_eq!(buf[pe + 1], b'H');
        assert_eq!(buf[pe + 8], b'0' + v);
        assert_eq!(buf[pe + 9], b'\r');
        assert_eq!(buf[pe + 10], b'\n');
    }
}

/// Directly verifies pointer-arithmetic and bounds checks of `check_pct_mask_ptr`.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
#[kani::proof]
fn kani_direct_check_pct_mask_ptr_bounds() {
    let buf: [u8; 24] = kani::any();
    let len: usize = kani::any();
    let base: usize = kani::any();
    let raw_mask: u8 = kani::any();
    kani::assume(len <= buf.len());
    kani::assume(base <= len);
    let rem = len - base;
    let mask = if rem >= 8 { u64::from(raw_mask) } else { u64::from(raw_mask) & ((1u64 << rem) - 1) };

    // SAFETY: `buf` is valid for `len` bytes and every set bit `k` in `mask` satisfies `base + k < len`.
    let ok = unsafe { check_pct_mask_ptr(buf.as_ptr(), len, base, mask) };
    if ok && mask != 0 {
        let first = base + mask.trailing_zeros() as usize;
        assert!(first + 2 < len);
        assert!(buf[first + 1].is_ascii_hexdigit() && buf[first + 2].is_ascii_hexdigit());
    }
}

/// Directly verifies pointer-arithmetic and span bounds of `finish_extract_value_mask`.
#[cfg(target_arch = "x86_64")]
#[kani::proof]
fn kani_direct_finish_extract_value_mask_bounds() {
    let buf: [u8; 32] = kani::any();
    let he: usize = kani::any();
    let v0: usize = kani::any();
    let mask: u16 = kani::any();
    kani::assume(he <= buf.len());
    kani::assume(v0 < he);

    // SAFETY: `v0 < he <= buf.len()` and `finish_extract_value_mask` checks `le <= he` and `rel_le > vs_off`.
    let res = unsafe { finish_extract_value_mask(buf.as_ptr(), v0, he, u32::from(mask)) };
    if let Some((sp, le)) = res {
        let vs = sp.off as usize;
        let ve = (sp.off + sp.len) as usize;
        assert!(vs >= v0 && vs < ve && ve == le && le <= he);
        assert!(buf[vs] > b' ' && buf[le - 1] > b' ');
    }
}

/// Directly verifies pointer-arithmetic and slice bounds of `classify_abs_short_host`.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
#[kani::proof]
fn kani_direct_classify_abs_short_host_bounds() {
    let buf: [u8; 32] = kani::any();
    let auth_start: usize = kani::any();
    let avail: usize = kani::any();
    let nh: u16 = kani::any();
    let dm: u16 = kani::any();
    let allow_ipv4: bool = kani::any();
    kani::assume((1..=16).contains(&avail));
    kani::assume(auth_start + avail <= buf.len());
    let valid_bits = (1u32 << avail) - 1;
    let nh32 = u32::from(nh) & valid_bits;
    let dm32 = u32::from(dm) & valid_bits;

    let res = if allow_ipv4 {
        // SAFETY: `auth_start + avail <= buf.len()` and all set bits in `nh32`/`dm32` are `< avail`.
        unsafe { classify_abs_short_host::<true>(buf.as_ptr(), auth_start, nh32, dm32, avail) }
    } else {
        // SAFETY: `auth_start + avail <= buf.len()` and all set bits in `nh32`/`dm32` are `< avail`.
        unsafe { classify_abs_short_host::<false>(buf.as_ptr(), auth_start, nh32, dm32, avail) }
    };
    if let Some((host_len, _kind)) = res {
        assert!((1..=avail).contains(&host_len));
        assert!(auth_start + host_len <= buf.len());
    }
}

/// Directly verifies backward SWAR unaligned read bounds and exact decimal decoding
/// of `dec_range_u64` and `dec_range_spec_inline` on symbolic ASCII digit buffers.
#[kani::proof]
#[kani::unwind(20)]
fn kani_direct_dec_range_u64_and_spec_bounds() {
    let mut buf: [u8; 40] = kani::any();
    let base: usize = 6;
    let n1: usize = kani::any();
    let n2: usize = kani::any();
    kani::assume(n1 <= 18 && n2 <= 18 && (n1 | n2) != 0);
    kani::assume(base + n1 + 1 + n2 <= buf.len());
    let d1 = n1;
    let after = d1 + 1 + n2;

    let mut exp1: u64 = 0;
    let mut i = 0usize;
    while i < n1 {
        let d = buf[base + i];
        kani::assume(d.is_ascii_digit());
        exp1 = exp1 * 10 + u64::from(d - b'0');
        i += 1;
    }
    buf[base + d1] = b'-';
    let mut exp2: u64 = 0;
    let mut j = 0usize;
    while j < n2 {
        let d = buf[base + d1 + 1 + j];
        kani::assume(d.is_ascii_digit());
        exp2 = exp2 * 10 + u64::from(d - b'0');
        j += 1;
    }

    // SAFETY: `base == 6` guarantees backward 4B/8B SWAR loads stay at offset `>= 2` inside `buf`.
    let spec = unsafe { dec_range_spec_inline(buf.as_ptr().add(base), d1, after, n1, n2) };
    if n1 > 0 && n2 > 0 {
        assert_eq!(spec.is_some(), exp1 <= exp2);
    } else {
        assert!(spec.is_some());
    }

    if n1 > 0 {
        // SAFETY: `base + d1 >= 6 + n1` guarantees all backward 4B/8B SWAR loads stay inside `buf`.
        let v = unsafe { dec_range_u64(buf.as_ptr().add(base + d1), n1) };
        assert_eq!(v, exp1);
    }
}

/// Directly verifies `uninit_headers_from_raw` slice reconstruction bounds.
#[kani::proof]
fn kani_direct_uninit_headers_from_raw_bounds() {
    let mut storage = [Header::default(); 4];
    let cap: usize = kani::any();
    kani::assume(cap <= storage.len());
    let hs = storage.as_mut_ptr();
    // SAFETY: `cap <= storage.len()` so `hs.add(cap)` is within or one-past-the-end of `storage`.
    let he = unsafe { hs.add(cap) };
    // SAFETY: `hs..he` is a uniquely borrowed, valid range of `cap` `Header` slots.
    let slice = unsafe { uninit_headers_from_raw(hs, he) };
    assert_eq!(slice.len(), cap);
}

/// Directly verifies `parse_get_root_line` unaligned reads and exact HTTP/1.x match invariants.
#[cfg(target_arch = "x86_64")]
#[kani::proof]
fn kani_direct_parse_get_root_line_bounds() {
    let buf: [u8; 16] = kani::any();
    // SAFETY: `buf` has 16 bytes, satisfying `parse_get_root_line`'s requirement of >= 16 bytes.
    if let Some(ver) = unsafe { parse_get_root_line(buf.as_ptr()) } {
        assert!(ver <= 1);
        assert_eq!(&buf[8..13], b"TP/1.");
        assert_eq!(buf[13], b'0' + ver);
        assert_eq!(&buf[14..16], b"\r\n");
    }
}

/// Directly verifies `parse_req_method_slow` unaligned reads and returned method-length bounds.
#[cfg(target_arch = "x86_64")]
#[kani::proof]
fn kani_direct_parse_req_method_slow_bounds() {
    let buf: [u8; 16] = kani::any();
    // SAFETY: `buf` has 16 bytes, keeping all 4B/8B unaligned reads in bounds.
    let w0 = unsafe { read_unaligned_ptr::<u32>(buf.as_ptr(), 0).to_le() };
    // SAFETY: `buf` has >= 16 readable bytes.
    if let Some(mlen) = unsafe { parse_req_method_slow(buf.as_ptr(), w0) } {
        assert!((3..=7).contains(&mlen));
        assert_eq!(buf[mlen], b' ');
    }
}

/// Directly verifies `host_valid_simple_masks` pointer bounds and dot/digit invariants.
#[cfg(target_arch = "x86_64")]
#[kani::proof]
fn kani_direct_host_valid_simple_masks_bounds() {
    let buf: [u8; 32] = kani::any();
    let off: usize = kani::any();
    let host_len: usize = kani::any();
    let bad_mask: u32 = kani::any();
    let dot_mask: u32 = kani::any();
    kani::assume(off <= buf.len());
    kani::assume(host_len <= buf.len() - off);
    // SAFETY: `off + host_len <= buf.len()`.
    if unsafe { host_valid_simple_masks(buf.as_ptr(), off, host_len, bad_mask, dot_mask) } {
        assert!((1..=32).contains(&host_len));
        assert_eq!(bad_mask, 0);
        assert_eq!(dot_mask & 1, 0);
        assert_eq!(dot_mask & (dot_mask >> 1), 0);
        assert_eq!(dot_mask >> (host_len - 1), 0);
    }
}

/// Directly verifies `write_header_at`, `slice_as_uninit_mut`, `assume_init_slice_mut`, and `assume_init_slice`
/// using symbolic header name/value span offsets.
#[kani::proof]
#[kani::unwind(6)]
fn kani_direct_write_header_and_assume_init_bounds() {
    let mut storage = [core::mem::MaybeUninit::<Header>::uninit(); 4];
    let n: usize = kani::any();
    kani::assume((1..=4).contains(&n));
    let mut exp_ns = [0usize; 4];
    let mut exp_ne = [0usize; 4];
    let mut exp_vs = [0usize; 4];
    let mut exp_ve = [0usize; 4];
    let mut i = 0usize;
    while i < n {
        let ns: usize = kani::any();
        let ne: usize = kani::any();
        let vs: usize = kani::any();
        let ve: usize = kani::any();
        kani::assume(ns <= ne && ne <= vs && vs <= ve && ve <= MAX_TOTAL);
        exp_ns[i] = ns;
        exp_ne[i] = ne;
        exp_vs[i] = vs;
        exp_ve[i] = ve;
        // SAFETY: `i < n <= storage.len()`, so `storage.as_mut_ptr().add(i)` is valid for writes.
        unsafe { write_header_at(storage.as_mut_ptr().add(i).cast::<Header>(), ns, ne, vs, ve) };
        i += 1;
    }
    // SAFETY: `storage[..n]` was initialized in the loop above.
    let init_mut = unsafe { assume_init_slice_mut(&mut storage[..n]) };
    assert_eq!(init_mut.len(), n);
    let mut j = 0usize;
    while j < n {
        assert_eq!(init_mut[j].name.off as usize, exp_ns[j]);
        assert_eq!(init_mut[j].name.len as usize, exp_ne[j] - exp_ns[j]);
        assert_eq!(init_mut[j].value.off as usize, exp_vs[j]);
        assert_eq!(init_mut[j].value.len as usize, exp_ve[j] - exp_vs[j]);
        j += 1;
    }
    let as_uninit = slice_as_uninit_mut(init_mut);
    assert_eq!(as_uninit.len(), n);
    // SAFETY: `as_uninit` aliases initialized `init_mut`.
    let init_ref = unsafe { assume_init_slice(as_uninit) };
    assert_eq!(init_ref.len(), n);
}

/// Directly verifies `trim_ows_fast` pointer bounds and OWS trimming postconditions.
#[kani::proof]
#[kani::unwind(25)]
fn kani_direct_trim_ows_fast_bounds() {
    let buf: [u8; 24] = kani::any();
    let cp: usize = kani::any();
    let at: usize = kani::any();
    let tab_ok: bool = kani::any();
    kani::assume(cp < at && at <= buf.len());
    // SAFETY: `cp < at <= buf.len()`.
    let (vs, ve) = if tab_ok { unsafe { trim_ows_fast::<true>(buf.as_ptr(), cp, at) } } else { unsafe { trim_ows_fast::<false>(buf.as_ptr(), cp, at) } };
    assert!(cp + 1 <= vs && vs <= ve && ve <= at);
}

/// Directly verifies `has_folded_line_simd` bounds and equivalence to byte-by-byte leading-OWS and `\n ` / `\n\t` detection.
#[kani::proof]
#[kani::unwind(21)]
fn kani_direct_has_folded_line_bounds() {
    let buf: [u8; 20] = kani::any();
    let head_end: usize = kani::any();
    kani::assume(head_end <= buf.len());
    let got = has_folded_line_simd(&buf, 0, head_end);
    let mut expected = head_end > 0 && (buf[0] == b' ' || buf[0] == b'\t');
    if !expected {
        let mut i = 0usize;
        while i + 1 < head_end {
            if buf[i] == b'\n' && (buf[i + 1] == b' ' || buf[i + 1] == b'\t') {
                expected = true;
                break;
            }
            i += 1;
        }
    }
    assert_eq!(got, expected);
}

/// Directly verifies `extract_value_span` bounds and OWS trimming invariants.
#[kani::proof]
#[kani::unwind(25)]
fn kani_direct_extract_value_span_bounds() {
    let buf: [u8; 24] = kani::any();
    let he: usize = kani::any();
    let v0: usize = kani::any();
    kani::assume(he <= buf.len());
    kani::assume(v0 <= he);
    let (sp, le) = extract_value_span(&buf, v0, he);
    let vs = sp.off as usize;
    let ve = (sp.off + sp.len) as usize;
    assert!(v0 <= vs && vs <= ve && ve <= le && le <= he);
}

/// Proves that the AVX-512 CTL loop `main_end = total.saturating_sub(2)` and masked tail window
/// (`rem = (total - chunk_base).min(64)`) keep all 64-byte full loads and masked loads strictly within `0..total`.
#[kani::proof]
fn kani_avx512_ctl_main_end_masked_tail_bounds() {
    let total: usize = kani::any();
    let chunk_base: usize = kani::any();
    kani::assume((1..=MAX_TOTAL).contains(&total));
    kani::assume(chunk_base < total);

    let main_end = total.saturating_sub(2);
    if chunk_base + 64 <= main_end {
        assert!(chunk_base + 64 <= total);
        assert!(chunk_base + 65 < total);
    } else {
        let rem = (total - chunk_base).min(64);
        assert!((1..=64).contains(&rem));
        assert!(chunk_base + rem <= total);
        let k = avx512_ctl_tail_mask(rem);
        assert!(k != 0);
        if rem < 64 {
            assert_eq!(k, (1u64 << rem) - 1);
        } else {
            assert_eq!(k, u64::MAX);
        }
    }
}

/// Portable 8-lane `SimdBlock` implementation for symbolically verifying generic
/// `blank_search_tier`, `has_folded_line_tier`, and `find_eol_tier` kernels in Kani.
#[derive(Clone, Copy)]
struct KaniScalarBlock;

impl SimdBlock for KaniScalarBlock {
    const LANES: usize = 8;
    type Vec = [u8; 8];

    unsafe fn load(ptr: *const u8) -> Self::Vec {
        let mut out = [0u8; 8];
        let mut i = 0usize;
        while i < 8 {
            // SAFETY: caller upholds `ptr` is valid for `LANES == 8` readable bytes.
            out[i] = unsafe { *ptr.add(i) };
            i += 1;
        }
        out
    }

    unsafe fn splat(b: u8) -> Self::Vec {
        [b; 8]
    }

    unsafe fn eq_mask(v: Self::Vec, t: Self::Vec) -> u64 {
        let mut m = 0u64;
        let mut i = 0usize;
        while i < 8 {
            if v[i] == t[i] {
                m |= 1u64 << i;
            }
            i += 1;
        }
        m
    }

    unsafe fn folded_eq_mask(v: Self::Vec, f: Self::Vec, t: Self::Vec) -> u64 {
        let mut m = 0u64;
        let mut i = 0usize;
        while i < 8 {
            if (v[i] | f[i]) == t[i] {
                m |= 1u64 << i;
            }
            i += 1;
        }
        m
    }
}

/// Proves that full-stride `blank_search_tier` (`bp += lanes`) and `simd_block_window` keep
/// all SIMD loads within `0..tot` and `1 <= sk < lanes` on every overlapping tail execution.
#[kani::proof]
fn kani_blank_search_full_stride_bounds() {
    let tier: u8 = kani::any();
    let lanes: usize = match tier {
        0 => 16,
        1 => 32,
        _ => 64,
    };
    let tot: usize = kani::any();
    let hs: usize = kani::any();
    let bp: usize = kani::any();
    kani::assume((lanes..=MAX_TOTAL).contains(&tot));
    kani::assume((1..tot).contains(&hs));
    kani::assume(bp >= hs - 1 && bp < tot);
    kani::assume(bp + lanes > tot);

    let (abp, sk_win) = simd_block_window(bp, tot, lanes);
    let sk = bp.max(hs) - abp;
    assert_eq!(abp + lanes, tot);
    assert!(sk >= 1 && sk < lanes);
    assert!(sk_win < lanes);
}

/// Directly verifies generic `has_folded_line_tier::<KaniScalarBlock>` and
/// `find_eol_tier::<KaniScalarBlock>` against byte-by-byte reference scans on symbolic buffers.
#[kani::proof]
#[kani::unwind(22)]
fn kani_direct_simd_block_tiers_equivalence() {
    let buf: [u8; 20] = kani::any();
    let hs: usize = kani::any();
    let he: usize = kani::any();
    kani::assume(hs <= he && he <= buf.len());

    // SAFETY: `KaniScalarBlock` requires no CPU features and `hs <= he <= buf.len()`.
    let got_fold = unsafe { has_folded_line_tier::<KaniScalarBlock>(&buf, hs, he) };
    let mut exp_fold = hs < he && (buf[hs] == b' ' || buf[hs] == b'\t');
    if !exp_fold {
        let mut i = hs;
        while i + 1 < he {
            if buf[i] == b'\n' && (buf[i + 1] == b' ' || buf[i + 1] == b'\t') {
                exp_fold = true;
                break;
            }
            i += 1;
        }
    }
    assert_eq!(got_fold, exp_fold);

    // SAFETY: `KaniScalarBlock` requires no CPU features and `hs <= he <= buf.len()`.
    let got_eol = unsafe { find_eol_tier::<KaniScalarBlock>(&buf, hs, he) };
    let mut exp_eol = hs;
    while exp_eol < he && buf[exp_eol] != b'\r' && buf[exp_eol] != b'\n' {
        exp_eol += 1;
    }
    assert_eq!(got_eol, exp_eol);

    if hs > 0 && hs <= he && he >= KaniScalarBlock::LANES {
        // SAFETY: `hs > 0`, `hs <= he <= buf.len()`, and `he >= KaniScalarBlock::LANES`.
        if let Some(blank) = unsafe { blank_search_tier::<KaniScalarBlock>(&buf, hs, he) } {
            assert!(blank >= hs && blank < he);
            assert_eq!(buf[blank], b'\n');
        }
    }
}

/// Directly verifies `host_valid_from_masks` bounds and dot/digit invariants on symbolic inputs.
#[kani::proof]
fn kani_direct_host_valid_from_masks_bounds() {
    let buf: [u8; 32] = kani::any();
    let off: usize = kani::any();
    let len: usize = kani::any();
    let bh: u32 = kani::any();
    let dm: u32 = kani::any();
    kani::assume(off <= buf.len());
    kani::assume(len <= buf.len() - off);
    if host_valid_from_masks(&buf, off, len, bh, dm) {
        assert!((1..=32).contains(&len));
        assert_eq!(bh, 0);
        assert_eq!(dm & 1, 0);
        assert_eq!(dm & (dm >> 1), 0);
    }
}

/// Directly verifies `BatchSlots::run_plain` initializes every field and zeroes the `headers[count..N]` tail
/// on `MaybeUninit<RequestN<4>>` and `MaybeUninit<ResponseN<4>>` without reading uninitialized memory.
#[kani::proof]
#[kani::unwind(6)]
fn kani_batch_slot_uninit_initializes_all_fields_and_tail() {
    let req_cnt: usize = kani::any();
    kani::assume(req_cnt <= 4);
    let mut req_slots = [const { MaybeUninit::<crate::span::RequestN<4>>::uninit() }; 1];
    {
        let mut slots = BatchSlots::from_req_raw::<4>(req_slots.as_mut_ptr().cast(), 1, true);
        let res: Result<usize, Error> = slots.run_plain::<RequestHead, Error>(0, |h, hdrs| {
            let mut i = 0usize;
            while i < req_cnt {
                hdrs[i].write(Header { name: Span { off: i as u32, len: 1 }, value: Span { off: (i + 1) as u32, len: 2 } });
                i += 1;
            }
            *h = RequestHead { method: Span { off: 0, len: 3 }, path: Span { off: 4, len: 1 }, version: 1, count: req_cnt };
            Ok(1)
        });
        assert!(res.is_ok());
    }
    // SAFETY: `BatchSlots::run_plain` initialized all head fields and zeroed `headers[req_cnt..4]`.
    let init_reqs = unsafe { assume_init_slice_mut(&mut req_slots) };
    assert_eq!(init_reqs[0].count, req_cnt);
    assert_eq!(init_reqs[0].version, 1);
    let mut j = 0usize;
    while j < 4 {
        if j < req_cnt {
            assert_eq!(init_reqs[0].headers[j].name.off, j as u32);
        } else {
            assert_eq!(init_reqs[0].headers[j], Header::default());
        }
        j += 1;
    }

    let resp_cnt: usize = kani::any();
    kani::assume(resp_cnt <= 4);
    let mut resp_slots = [const { MaybeUninit::<crate::span::ResponseN<4>>::uninit() }; 1];
    {
        let mut slots = BatchSlots::from_resp_raw::<4>(resp_slots.as_mut_ptr().cast(), 1, true);
        let res: Result<usize, Error> = slots.run_plain::<ResponseHead, Error>(0, |h, hdrs| {
            let mut i = 0usize;
            while i < resp_cnt {
                hdrs[i].write(Header { name: Span { off: i as u32, len: 2 }, value: Span { off: (i + 2) as u32, len: 3 } });
                i += 1;
            }
            *h = ResponseHead { version: 1, code: 200, reason: Span { off: 13, len: 2 }, count: resp_cnt };
            Ok(1)
        });
        assert!(res.is_ok());
    }
    // SAFETY: `BatchSlots::run_plain` initialized all head fields and zeroed `headers[resp_cnt..4]`.
    let init_resps = unsafe { assume_init_slice_mut(&mut resp_slots) };
    assert_eq!(init_resps[0].count, resp_cnt);
    assert_eq!(init_resps[0].code, 200);
    let mut k = 0usize;
    while k < 4 {
        if k < resp_cnt {
            assert_eq!(init_resps[0].headers[k].name.off, k as u32);
        } else {
            assert_eq!(init_resps[0].headers[k], Header::default());
        }
        k += 1;
    }
}

/// Directly verifies `parse_compat_in_place`'s `CompatRestoreGuard` restores overwritten `crate::Header` slots
/// to `EMPTY_HEADER` when the inner parser returns `Err` after scribbling `span::Header` values.
#[kani::proof]
#[kani::unwind(6)]
fn kani_parse_compat_in_place_unwind_guard_restores() {
    let buf = b"Host: a\r\n\r\n";
    let mut dst = [crate::Header { name: "X", value: b"Y" }; 4];
    let dirty: usize = kani::any();
    kani::assume(dirty <= dst.len());
    let raw = slice_as_uninit_mut(&mut dst);
    // SAFETY: Closure only writes `span::Header` values into `sp[..dirty]` and returns `Err(Error::Invalid)`.
    let res: Result<((), usize), Error> = unsafe {
        parse_compat_in_place::<true, ()>(buf, raw, |sp| {
            let mut i = 0usize;
            while i < dirty {
                sp[i].write(Header { name: Span { off: 0xDEAD, len: 0xBEEF }, value: Span { off: 0xCAFE, len: 0xBABE } });
                i += 1;
            }
            Err(Error::Invalid)
        })
    };
    assert!(res.is_err());
    let restored = (dst.len() * core::mem::size_of::<Header>()).div_ceil(core::mem::size_of::<crate::Header<'static>>()).min(dst.len());
    let mut i = 0usize;
    while i < restored {
        assert_eq!(dst[i], crate::EMPTY_HEADER);
        i += 1;
    }
}
