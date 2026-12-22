//! SIMD tiers, one file per type
//! `src/simd/`: AVX512, AVX2, SSE4.2, NEON and SWAR. The
//! shared tier_loop serves AVX512 and AVX2, which differ
//! only in block width and mask computation, not in
//! decisions; SSE4.2 and NEON run their own loops over the
//! shared SWAR scans. Strict-parser masks live in
//! `strict`, beside the tiers.
#![allow(missing_docs)]
// Tchar nibble tables for the AVX512/AVX2 name masks. A byte
// is tchar iff (A[lo] & B[hi]) != 0, where lo is the low
// nibble and hi the high nibble. B gives one bit per high
// nibble (hi 2..7, the only highs tchar bytes have); A gives,
// per low nibble, the bitmask of highs that form a tchar byte
// with it. Brute-force verified over all 256 bytes against
// the token map. A range-compare mask for the same set
// needs 24 ops per block against 7 for the shuffle, so the
// shuffle is the production check; the scalar range form
// is a test oracle (is_tchar_range, cfg(test)).
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
pub(crate) static TCHAR_A: [u8; 16] = [58, 63, 62, 63, 63, 63, 63, 63, 62, 62, 61, 21, 52, 21, 61, 28];
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
pub(crate) static TCHAR_B: [u8; 16] = [0, 0, 1, 2, 4, 8, 16, 32, 0, 0, 0, 0, 0, 0, 0, 0];
// Forbidden-value nibble tables, same (C[lo] & D[hi]) != 0
// shape: a value byte is forbidden iff it is a control
// other than TAB, or DEL — {0..=8, 10..=31, 127}. CR and
// LF are in the set on purpose: the scan treats them as
// stops and tells them apart through the CR/LF mask.
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
pub(crate) static BADVAL_C: [u8; 16] = [3, 3, 3, 3, 3, 3, 3, 3, 3, 2, 3, 3, 3, 3, 3, 7];
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
pub(crate) static BADVAL_D: [u8; 16] = [1, 2, 0, 0, 0, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0];
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
macro_rules! tier_loop {
    ($buf:ident, $hptr:ident, $hcap:ident, $pos:ident, $total:ident, $count:ident, $version_val:ident, $block_ptr:ident, $block_end:ident, $bad_name_mask:ident, $bad_val_mask:ident, $mask:ty, $accum:ident, $fused:expr) => {{
        let mut all_crlf = true;
        loop {
            if $pos >= $total { return Err(Error::Incomplete); }
            // SAFETY: pos < total, checked above.
            let b0 = unsafe { *$buf.get_unchecked($pos) };
            if b0 < 32 {
                if b0 == b'\r' {
                    if $pos + 1 >= $total { return Err(Error::Incomplete); }
                    if unsafe { *$buf.get_unchecked($pos + 1) } != b'\n' { return Err(Error::Invalid); }
                    $pos += 2;
                    break;
                }
                if b0 == b'\n' { $pos += 1; break; }
                return Err(Error::Invalid);
            }
            // First-byte check only for the cap case: a
            // malformed 49th line is Invalid, not
            // TooManyHeaders.
            if $count >= $hcap { if b0 == b' ' { return Err(Error::Invalid); } return Err(Error::TooManyHeaders); }
            let nstart = $pos;
            let colon_pos: usize;
            {
                let mut sp = $pos;
                loop {
                    // Name scan: ':' is not a tchar, so bad_name_mask already
                    // has a set bit at every ':'. First set bit is either ':'
                    // (end of name) or an invalid/EOL byte (Invalid).
                    ensure_name!(sp);
                    let off = sp - $block_ptr;
                    let comb = $bad_name_mask >> off;
                    if comb == 0 {
                        if $block_end >= $total {
                            if !crate::simd::swar::partial_name_is_tchar($buf, nstart) { return Err(Error::Invalid); }
                            return Err(Error::Incomplete);
                        }
                        sp = $block_end;
                        continue;
                    }
                    let idx = comb.trailing_zeros() as usize;
                    // SAFETY: sp + idx < block_end <= total.
                    if unsafe { *$buf.get_unchecked(sp + idx) } == b':' { colon_pos = sp + idx; break; }
                    return Err(Error::Invalid);
                }
            }
            if colon_pos == nstart { return Err(Error::Invalid); }
            let nlen = colon_pos - nstart;
            if colon_pos + 1 >= $total { return Err(Error::Incomplete); }
            // EOL scan first, from colon+1, before the OWS loop:
            // OWS bytes (space/TAB) are never in bad_val, so the
            // first bad_val/EOL at or after colon+1 is the same as
            // the first at or after vstart, and the EOL tzcnt no
            // longer waits for the OWS load chain.
            const CRLF: u16 = u16::from_le_bytes(*b"\r\n");
            let eol_pos: usize;
            let is_cr: bool;
            let next_pos: usize;
            {
                let mut sp = colon_pos + 1;
                loop {
                    // Value scan: first set bit in bad_val is an
                    // EOL, or a bad byte before any EOL (Invalid).
                    // Bad bytes after the EOL are ignored.
                    ensure_value!(sp);
                    let off = sp - $block_ptr;
                    let comb = $bad_val_mask >> off;
                    if comb == 0 {
                        if $block_end >= $total { return Err(Error::Incomplete); }
                        sp = $block_end;
                        continue;
                    }
                    let idx = comb.trailing_zeros() as usize;
                    let at = sp + idx;
                    // SAFETY: at < block_end <= total.
                    if at + 1 < $total {
                        let w = unsafe { core::ptr::read_unaligned($buf.as_ptr().add(at) as *const u16) }.to_le();
                        if w == CRLF {
                            eol_pos = at;
                            is_cr = true;
                            next_pos = at + 2;
                            break;
                        }
                        if (w as u8) == b'\n' {
                            eol_pos = at;
                            is_cr = false;
                            next_pos = at + 1;
                            break;
                        }
                        return Err(Error::Invalid);
                    }
                    let eb = unsafe { *$buf.get_unchecked(at) };
                    if eb == b'\n' {
                        eol_pos = at;
                        is_cr = false;
                        next_pos = at + 1;
                        break;
                    }
                    if eb == b'\r' { return Err(Error::Incomplete); }
                    return Err(Error::Invalid);
                }
            }
            // Branchless fast path for the 99% case: single SP after ':'.
            // buf[eol_pos] is CR or LF (!= ' '), so this never steps past eol_pos.
            // In [colon_pos+1, eol_pos), bad_val_mask already rejected all bytes <= 32
            // except SP (32) and HT (9), so <= b' ' is exact for OWS.
            let mut vstart = colon_pos + 1;
            vstart += (unsafe { *$buf.get_unchecked(vstart) } == b' ') as usize;
            if vstart < eol_pos && unsafe { *$buf.get_unchecked(vstart) } <= b' ' {
                vstart += 1;
                while vstart < eol_pos && unsafe { *$buf.get_unchecked(vstart) } <= b' ' {
                    vstart += 1;
                }
            }
            let mut vend = eol_pos;
            // SAFETY: vend > vstart, vend <= eol_pos < total.
            // Trim with one compare: bad-value check already rejected every byte <=32
            // except space and TAB in [vstart, eol), so <=32 here means space or TAB.
            while vend > vstart && unsafe { *$buf.get_unchecked(vend - 1) } <= 32 { vend -= 1; }
            $pos = next_pos;
            unsafe {
                core::ptr::write(
                    $hptr.add($count),
                    Header {
                        name: Span { off: nstart as u32, len: nlen as u32 },
                        value: Span { off: vstart as u32, len: (vend - vstart) as u32 },
                    },
                );
            }
            if $fused {
                all_crlf &= is_cr;
            }
            $count += 1;
        }
        if $fused {
            if let Some(a) = $accum.as_deref_mut() {
                for i in 0..$count {
                    // SAFETY: 0..$count were initialized via ptr::write($hptr.add(i)) above.
                    let h = unsafe { core::ptr::read($hptr.add(i)) };
                    a.header($buf, h.name, h.value, $version_val, all_crlf);
                }
            }
        }
        Ok(($pos, $count))
    }};
}


pub const MAX_TOTAL: usize = 1_048_576;
pub mod runtime;
pub(crate) mod strict;
#[cfg(target_arch = "x86_64")]
pub mod avx512;
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
pub mod avx2;
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
pub mod sse42;
#[cfg(target_arch = "aarch64")]
pub mod neon;
pub mod swar;
