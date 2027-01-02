//! Shared, zero-allocation, constant-time Base64 and Base64URL codecs (`no_std`, `#![forbid(unsafe_code)]`).
//!
//! ```
//! use marbhttp_header_secure::base64::{decode_standard_ct, encode_standard};
//!
//! let mut enc = [0u8; 8];
//! let enc_len = encode_standard(b"hello", &mut enc);
//! assert_eq!(&enc[..enc_len], b"aGVsbG8=");
//!
//! let mut dec = [0u8; 8];
//! let (dec_len, err) = decode_standard_ct(&enc[..enc_len], &mut dec).unwrap();
//! assert_eq!((err, &dec[..dec_len]), (0, b"hello".as_slice()));
//! ```

use crate::{bad_b64_16, chunk16, is_nonzero16, or16, scan_all_16, CF_SFV_B64, CHAR_FLAGS};
/// Constant-time standard Base64 character decoder returning `(6-bit value, 0x00 if valid else 0xFF)`.
#[inline(always)]
pub fn ct_val(b: u8) -> (u8, u8) {
    let (m_up, m_lo, m_dg, m_pl, m_sl) = (
        core::hint::black_box(0u8.wrapping_sub(u8::from(b.wrapping_sub(b'A') <= 25))),
        core::hint::black_box(0u8.wrapping_sub(u8::from(b.wrapping_sub(b'a') <= 25))),
        core::hint::black_box(0u8.wrapping_sub(u8::from(b.wrapping_sub(b'0') <= 9))),
        core::hint::black_box(0u8.wrapping_sub(u8::from(b == b'+'))),
        core::hint::black_box(0u8.wrapping_sub(u8::from(b == b'/'))),
    );
    ((m_up & b.wrapping_sub(b'A')) | (m_lo & b.wrapping_sub(b'a' - 26)) | (m_dg & b.wrapping_add(4)) | (m_pl & 62) | (m_sl & 63), !(m_up | m_lo | m_dg | m_pl | m_sl))
}
/// Constant-time standard Base64 6-bit value encoder.
#[inline(always)]
pub fn ct_enc(v: u8) -> u8 {
    let x = v & 0x3F;
    x.wrapping_add(65)
        .wrapping_add(core::hint::black_box(0u8.wrapping_sub(u8::from(x >= 26))) & 6)
        .wrapping_sub(core::hint::black_box(0u8.wrapping_sub(u8::from(x >= 52))) & 75)
        .wrapping_sub(core::hint::black_box(0u8.wrapping_sub(u8::from(x >= 62))) & 15)
        .wrapping_add(core::hint::black_box(0u8.wrapping_sub(u8::from(x == 63))) & 3)
}
/// Returns the valid trailing `'='` padding count (`0`, `1`, or `2`) for a non-empty multiple-of-4 Base64 slice.
#[inline(always)]
pub fn pad_len(b: &[u8]) -> Option<usize> {
    let len = b.len();
    crate::ret_if!(len == 0 || !len.is_multiple_of(4), None);
    let pad = usize::from(b[len - 1] == b'=') + usize::from(b[len - 2] == b'=');
    (!(pad == 1 && b[len - 2] == b'=')).then_some(pad)
}
/// Returns `true` when canonical non-zero trailing padding bits are clear for a standard Base64 slice with `pad` trailing `'='`.
#[inline(always)]
pub fn trailing_bits_ok(b: &[u8], pad: usize) -> bool {
    let len = b.len();
    if pad == 2 {
        (ct_val(b[len - 3]).0 & 0x0F) == 0
    } else if pad == 1 {
        (ct_val(b[len - 2]).0 & 0x03) == 0
    } else {
        true
    }
}
#[doc = "Decodes four 6-bit Base64 values into 3 output bytes."]
#[inline(always)]
pub fn decode_quad([v0, v1, v2, v3]: [u8; 4], out: &mut [u8]) {
    (out[0], out[1], out[2]) = ((v0 << 2) | (v1 >> 4), (v1 << 4) | (v2 >> 2), (v2 << 6) | v3);
}
#[doc = "Constant-time encodes 3 bytes into 4 standard Base64 characters."]
#[inline(always)]
pub fn encode_3(inp: &[u8; 3], out: &mut [u8; 4]) {
    let idx = pack_3(inp[0], inp[1], inp[2]);
    for i in 0..4 {
        out[i] = ct_enc(idx[i]);
    }
}
#[doc = "Decodes unpadded Base64URL `input` into `out`, rolling back `out` on error."]
#[inline]
pub fn decode_url_nopad_into_sink<E: From<crate::SinkOverflow>, S: crate::ByteSink + ?Sized>(input: &[u8], out: &mut S, invalid_err: E) -> Result<usize, E> {
    decode_url_nopad_into_sink_dyn(input, &mut crate::sink::DynSinkRef(out), invalid_err)
}
crate::pub_getters! {
#[inline(always)] fn url_dec(b: u8) -> u8 => if b < 128 { B64URL_DEC[b as usize] } else { 0xFF }, "Decodes a single Base64URL character (`A-Za-z0-9-_`) to `0..=63`, or `0xFF` if invalid.";
#[inline(always)] fn url_enc(v: u8) -> u8 => B64URL_ENC[(v & 0x3F) as usize], "Encodes a 6-bit value (`0..=63`) as a Base64URL character.";
}
crate::pub_getters! {
    "Encodes `input` as unpadded Base64URL into `out`, rolling back `out` on sink overflow." =>
        fn encode_url_nopad_into_sink[S: crate::ByteSink + ?Sized](input: &[u8], out: &mut S) -> Result<usize, crate::SinkOverflow>  = encode_url_nopad_into_sink_dyn(input, &mut crate::sink::DynSinkRef(out));
}
crate::pub_getters! {
#[inline(always)] const fn url_nopad_encoded_len(n: usize) -> usize => (n / 3) * 4 + match n % 3 { 0 => 0, 1 => 2, _ => 3, }, "Returns the unpadded Base64URL encoded length for `n` raw bytes.";
}
#[doc = "Returns the unpadded Base64URL decoded length for `n` encoded bytes, or `None` if `n % 4 == 1`."]
#[inline(always)]
pub const fn url_nopad_decoded_len(n: usize) -> Option<usize> {
    let r = n & 3;
    if r == 1 {
        None
    } else {
        Some((n / 4) * 3 + r.saturating_sub(1))
    }
}
/// Constant-time decodes 16 standard Base64 characters into 12 bytes, accumulating invalid-byte masks into `err_acc`.
#[inline(always)]
pub fn decode_16(inp: &[u8; 16], out: &mut [u8; 12], err_acc: &mut [u8; 16]) {
    let inp = core::hint::black_box(*inp);
    let mut v = [0u8; 16];
    let mut e = [0u8; 16];
    for i in 0..16 {
        let b = inp[i];
        let m_up = 0u8.wrapping_sub(u8::from(b.wrapping_sub(b'A') <= 25));
        let m_lo = 0u8.wrapping_sub(u8::from(b.wrapping_sub(b'a') <= 25));
        let m_dg = 0u8.wrapping_sub(u8::from(b.wrapping_sub(b'0') <= 9));
        let m_pl = 0u8.wrapping_sub(u8::from(b == b'+'));
        let m_sl = 0u8.wrapping_sub(u8::from(b == b'/'));
        v[i] = (m_up & b.wrapping_sub(b'A')) | (m_lo & b.wrapping_sub(b'a' - 26)) | (m_dg & b.wrapping_add(4)) | (m_pl & 62) | (m_sl & 63);
        e[i] = !(m_up | m_lo | m_dg | m_pl | m_sl);
    }
    let v = core::hint::black_box(v);
    for i in 0..16 {
        err_acc[i] |= e[i];
    }
    for q in 0..4 {
        decode_quad([v[q * 4], v[q * 4 + 1], v[q * 4 + 2], v[q * 4 + 3]], &mut out[q * 3..q * 3 + 3]);
    }
}
#[inline(always)]
fn pack_3(b0: u8, b1: u8, b2: u8) -> [u8; 4] {
    [b0 >> 2, ((b0 & 3) << 4) | (b1 >> 4), ((b1 & 0xF) << 2) | (b2 >> 6), b2 & 0x3F]
}
/// Constant-time encodes 12 bytes into 16 standard Base64 characters.
#[inline(always)]
pub fn encode_12(inp: &[u8; 12], out: &mut [u8; 16]) {
    let mut idx = [0u8; 16];
    for q in 0..4 {
        idx[q * 4..q * 4 + 4].copy_from_slice(&pack_3(inp[q * 3], inp[q * 3 + 1], inp[q * 3 + 2]));
    }
    let idx = core::hint::black_box(idx);
    let mut tmp = [0u8; 16];
    for i in 0..16 {
        let x = idx[i] & 0x3F;
        tmp[i] = x
            .wrapping_add(65)
            .wrapping_add(0u8.wrapping_sub(u8::from(x >= 26)) & 6)
            .wrapping_sub(0u8.wrapping_sub(u8::from(x >= 52)) & 75)
            .wrapping_sub(0u8.wrapping_sub(u8::from(x >= 62)) & 15)
            .wrapping_add(0u8.wrapping_sub(u8::from(x == 63)) & 3);
    }
    *out = core::hint::black_box(tmp);
}
/// Constant-time encodes complete 3-byte groups of `src` into `dst`, returning `(remaining_bytes, bytes_written)`.
#[inline(never)]
pub fn encode_slice<'a>(src: &'a [u8], mut dst: &mut [u8]) -> (&'a [u8], usize) {
    let ((in12, rem12), (out16, _), mut written) = (src.as_chunks::<12>(), dst.as_chunks_mut::<16>(), 0usize);
    for (ic, oc) in in12.iter().zip(out16.iter_mut()) {
        encode_12(ic, oc);
        written += 16;
    }
    dst = &mut dst[written..];
    let ((in3, rem3), (out4, _)) = (rem12.as_chunks::<3>(), dst.as_chunks_mut::<4>());
    for (ic, oc) in in3.iter().zip(out4.iter_mut()).take(3) {
        encode_3(ic, oc);
        written += 4;
    }
    (rem3, written)
}
/// Constant-time encodes a 1- or 2-byte trailing remainder into 4 padded standard Base64 characters in `dst`.
#[inline(always)]
pub fn encode_tail(rem: &[u8], dst: &mut [u8]) {
    if !rem.is_empty() {
        let (b0, b1) = (rem[0], if rem.len() > 1 { rem[1] } else { 0 });
        (dst[0], dst[1], dst[2], dst[3]) = (ct_enc(b0 >> 2), ct_enc(((b0 & 3) << 4) | (b1 >> 4)), if rem.len() > 1 { ct_enc((b1 & 0xF) << 2) } else { b'=' }, b'=');
    }
}
/// Constant-time encodes `src` into `dst` as padded standard Base64, returning bytes written.
#[inline]
pub fn encode_standard(src: &[u8], dst: &mut [u8]) -> usize {
    let (rem, wi) = encode_slice(src, dst);
    if rem.is_empty() {
        wi
    } else {
        encode_tail(rem, &mut dst[wi..]);
        wi + 4
    }
}
/// Constant-time decodes padded standard Base64 `encoded` into `out`, returning `(decoded_len, bad_mask)` or `None` if `encoded` has invalid length/padding or `out` is too small.
#[inline]
pub fn decode_standard_ct(encoded: &[u8], out: &mut [u8]) -> Option<(usize, u8)> {
    let pad = pad_len(encoded)?;
    let len = encoded.len();
    let (out_len, full_quads) = ((len / 4) * 3 - pad, len / 4 - usize::from(pad > 0));
    crate::ret_if!(out.len() < out_len, None);
    let ((in16, in_rem), (out12, out_rem), mut err_acc, mut bad, mut pos) = (encoded[..full_quads * 4].as_chunks::<16>(), out[..full_quads * 3].as_chunks_mut::<12>(), [0u8; 16], 0u8, 0usize);
    for (ic, oc) in in16.iter().zip(out12.iter_mut()) {
        decode_16(ic, oc, &mut err_acc);
        pos += 12;
    }
    bad |= u8::from(u128::from_ne_bytes(err_acc) != 0);
    for (ic, oc) in in_rem.as_chunks::<4>().0.iter().zip(out_rem.as_chunks_mut::<3>().0.iter_mut()).take(3) {
        let ((v0, e0), (v1, e1), (v2, e2), (v3, e3)) = (ct_val(ic[0]), ct_val(ic[1]), ct_val(ic[2]), ct_val(ic[3]));
        bad |= e0 | e1 | e2 | e3;
        decode_quad([v0, v1, v2, v3], oc);
        pos += 3;
    }
    if pad > 0 {
        let tail = &encoded[full_quads * 4..];
        let ((v0, e0), (v1, e1)) = (ct_val(tail[0]), ct_val(tail[1]));
        (bad, out[pos]) = (bad | e0 | e1, (v0 << 2) | (v1 >> 4));
        if pad == 2 {
            bad |= v1 & 0x0F;
        } else {
            let (v2, e2) = ct_val(tail[2]);
            (bad, out[pos + 1]) = (bad | e2 | (v2 & 0x03), (v1 << 4) | (v2 >> 2));
        }
    }
    Some((out_len, bad))
}
#[cfg(all(feature = "alloc", feature = "proto-h2-h3"))]
#[inline(always)]
fn fast_b64_val(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}
/// Fast non-constant-time canonical standard Base64 decoder for public, non-secret tokens (e.g. ALPN identifiers).
#[cfg(all(feature = "alloc", feature = "proto-h2-h3"))]
#[inline]
pub(crate) fn decode_standard_fast(encoded: &[u8], out: &mut [u8]) -> Option<usize> {
    crate::ret_if!(encoded.is_empty(), Some(0));
    let pad = pad_len(encoded)?;
    let len = encoded.len();
    let (out_len, full_quads) = ((len / 4) * 3 - pad, len / 4 - usize::from(pad > 0));
    crate::ret_if!(out.len() < out_len, None);
    let mut pos = 0usize;
    for chunk in encoded[..full_quads * 4].as_chunks::<4>().0 {
        let (v0, v1, v2, v3) = (fast_b64_val(chunk[0])?, fast_b64_val(chunk[1])?, fast_b64_val(chunk[2])?, fast_b64_val(chunk[3])?);
        decode_quad([v0, v1, v2, v3], &mut out[pos..pos + 3]);
        pos += 3;
    }
    if pad > 0 {
        let tail = &encoded[full_quads * 4..];
        let (v0, v1) = (fast_b64_val(tail[0])?, fast_b64_val(tail[1])?);
        out[pos] = (v0 << 2) | (v1 >> 4);
        if pad == 2 {
            crate::ret_if!((v1 & 0x0F) != 0, None);
        } else {
            let v2 = fast_b64_val(tail[2])?;
            crate::ret_if!((v2 & 0x03) != 0, None);
            out[pos + 1] = (v1 << 4) | (v2 >> 2);
        }
    }
    Some(out_len)
}
/// Returns `true` when every byte in `body` is in the standard Base64 alphabet (`A-Za-z0-9+/`).
#[inline]
pub fn is_valid_standard_body(body: &[u8]) -> bool {
    if body.len() >= 16 {
        if body.len() <= 32 {
            !is_nonzero16(or16(bad_b64_16(chunk16(body, 0)), bad_b64_16(chunk16(body, body.len() - 16))))
        } else {
            scan_all_16(body, bad_b64_16)
        }
    } else {
        body.iter().all(|&c| (CHAR_FLAGS[c as usize] & CF_SFV_B64) != 0)
    }
}
/// Validates a canonical standard Base64 slice (with optional `allow_empty` for RFC 9651 Byte Sequences).
#[inline]
pub fn is_valid_standard(b: &[u8], allow_empty: bool) -> bool {
    crate::ret_if!(b.is_empty(), allow_empty);
    let Some(pad) = pad_len(b) else { return false };
    is_valid_standard_body(&b[..b.len() - pad]) && trailing_bits_ok(b, pad)
}
/// Validates a fixed-length canonical standard Base64 token with exact expected padding (`expected_pad`).
#[inline]
pub fn is_valid_standard_fixed(s: &[u8], expected_len: usize, expected_pad: usize) -> bool {
    s.len() == expected_len && pad_len(s) == Some(expected_pad) && trailing_bits_ok(s, expected_pad) && is_valid_standard_body(&s[..expected_len - expected_pad])
}
#[inline(always)]
fn bad_csp_b64_only_16(c: &[u8; 16]) -> [u8; 16] {
    let mut bad = [0u8; 16];
    for i in 0..16 {
        let b = c[i];
        bad[i] = (b | 0x20).wrapping_sub(b'a').saturating_sub(25).min(b.wrapping_sub(b'0').saturating_sub(9)).min(b ^ b'+').min(b ^ b'/').min(b ^ b'-').min(b ^ b'_');
    }
    bad
}
#[inline(always)]
fn bad_csp_b64_16(c: &[u8; 16]) -> ([u8; 16], [u8; 16]) {
    let (mut bad, mut url) = ([0u8; 16], [0u8; 16]);
    for i in 0..16 {
        let b = c[i];
        let (is_dash, is_under) = (b ^ b'-', b ^ b'_');
        bad[i] = (b | 0x20).wrapping_sub(b'a').saturating_sub(25).min(b.wrapping_sub(b'0').saturating_sub(9)).min(b ^ b'+').min(b ^ b'/').min(is_dash).min(is_under);
        url[i] = u8::from(is_dash == 0) | u8::from(is_under == 0);
    }
    (bad, url)
}
/// Validates a CSP Level 3 Base64 / Base64URL nonce or digest token.
#[inline]
pub fn is_valid_csp_token(val: &[u8]) -> bool {
    let len = val.len();
    crate::ret_if!(len == 0, false);
    let pad = if val[len - 1] == b'=' {
        if len >= 2 && val[len - 2] == b'=' {
            crate::ret_if!(len >= 3 && val[len - 3] == b'=', false);
            2
        } else {
            1
        }
    } else {
        0
    };
    let body = &val[..len - pad];
    crate::ret_if!(body.is_empty() || (pad > 0 && !len.is_multiple_of(4)), false);
    let need_url = pad > 0 && !trailing_bits_ok(val, pad);
    if !need_url {
        if body.len() >= 16 {
            return if body.len() <= 32 { !is_nonzero16(or16(bad_csp_b64_only_16(chunk16(body, 0)), bad_csp_b64_only_16(chunk16(body, body.len() - 16)))) } else { scan_all_16(body, bad_csp_b64_only_16) };
        }
        return body.iter().all(|&b| (CHAR_FLAGS[b as usize] & CF_SFV_B64) != 0 || b == b'-' || b == b'_');
    }
    if body.len() >= 16 {
        if body.len() <= 32 {
            let (b0, u0) = bad_csp_b64_16(chunk16(body, 0));
            let (b1, u1) = bad_csp_b64_16(chunk16(body, body.len() - 16));
            crate::ret_if!(is_nonzero16(or16(b0, b1)), false);
            is_nonzero16(or16(u0, u1))
        } else {
            let (mut bad_acc, mut url_acc) = ([0u8; 16], [0u8; 16]);
            let (chunks, _) = body.as_chunks::<16>();
            for c in chunks {
                let (b, u) = bad_csp_b64_16(c);
                (bad_acc, url_acc) = (or16(bad_acc, b), or16(url_acc, u));
            }
            let (bt, ut) = bad_csp_b64_16(chunk16(body, body.len() - 16));
            crate::ret_if!(is_nonzero16(or16(bad_acc, bt)), false);
            is_nonzero16(or16(url_acc, ut))
        }
    } else {
        let mut url = false;
        for &b in body {
            if (CHAR_FLAGS[b as usize] & CF_SFV_B64) == 0 {
                if b == b'-' || b == b'_' {
                    url = true;
                } else {
                    return false;
                }
            }
        }
        url
    }
}
static B64URL_ENC: crate::Aligned64<[u8; 64]> = crate::Aligned64(*b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_");
static B64URL_DEC: crate::Aligned64<[u8; 128]> = crate::Aligned64({
    let (mut t, mut i) = ([0xFFu8; 128], 0usize);
    while i < 26 {
        (t[b'A' as usize + i], t[b'a' as usize + i]) = (i as u8, (i + 26) as u8);
        if i < 10 {
            t[b'0' as usize + i] = (i + 52) as u8;
        }
        i += 1;
    }
    (t[b'-' as usize], t[b'_' as usize]) = (62, 63);
    t
});
#[inline]
#[cfg(any(feature = "crypto", all(feature = "alloc", feature = "proto-h2-h3")))]
pub(crate) fn encode_standard_into_sink(src: &[u8], out: &mut dyn crate::ByteSink) -> Result<usize, crate::SinkOverflow> {
    let b64_len = src.len().div_ceil(3).checked_mul(4).ok_or(crate::SinkOverflow)?;
    crate::ret_if!(b64_len == 0, Ok(0));
    if !out.claim_is_zero_fill()
        && let Some(dst) = out.try_claim_slice(b64_len)
    {
        let _ = encode_standard(src, dst);
        return Ok(b64_len);
    }
    let (mut chunk_buf, mut rest) = ([0u8; 512], src);
    while !rest.is_empty() {
        let (head, tail) = rest.split_at(rest.len().min(384));
        let n = encode_standard(head, &mut chunk_buf);
        out.try_extend_from_slice(&chunk_buf[..n])?;
        rest = tail;
    }
    Ok(b64_len)
}
#[inline(never)]
fn decode_url_nopad_into_sink_dyn<E: From<crate::SinkOverflow>>(input: &[u8], out: &mut dyn crate::ByteSink, invalid_err: E) -> Result<usize, E> {
    let Some(dl) = url_nopad_decoded_len(input.len()) else { return Err(invalid_err) };
    let start = out.len();
    if let Some(dst) = out.try_claim_slice(dl) {
        return decode_url_nopad_into(input, dst).ok_or(invalid_err).inspect_err(|_| out.truncate(start));
    }
    let mut rem = input;
    let mut tmp = [0u8; 48];
    while !rem.is_empty() {
        let take = if rem.len() > 64 { 64 } else { rem.len() };
        let Some(n) = decode_url_nopad_into(&rem[..take], &mut tmp) else {
            out.truncate(start);
            return Err(invalid_err);
        };
        out.try_extend_from_slice(&tmp[..n]).inspect_err(|_| out.truncate(start))?;
        rem = &rem[take..];
    }
    Ok(dl)
}
#[inline(never)]
fn encode_url_nopad_into_sink_dyn(input: &[u8], out: &mut dyn crate::ByteSink) -> Result<usize, crate::SinkOverflow> {
    let (el, start) = (url_nopad_encoded_len(input.len()), out.len());
    if let Some(dst) = out.try_claim_slice(el) {
        let _ = encode_url_nopad_into(input, dst);
        return Ok(el);
    }
    let mut rem = input;
    let mut tmp = [0u8; 64];
    while !rem.is_empty() {
        let take = if rem.len() > 48 { 48 } else { rem.len() };
        let n = encode_url_nopad_into(&rem[..take], &mut tmp).unwrap_or(0);
        out.try_extend_from_slice(&tmp[..n]).inspect_err(|_| out.truncate(start))?;
        rem = &rem[take..];
    }
    Ok(el)
}
/// Encodes `src` as unpadded Base64URL into `dst`, returning the number of bytes written or `None` if `dst` is too small.
#[inline]
pub fn encode_url_nopad_into(src: &[u8], dst: &mut [u8]) -> Option<usize> {
    let (full, rem_len) = (src.len() / 3, src.len() % 3);
    let out_len = full * 4 + if rem_len == 0 { 0 } else { rem_len + 1 };
    crate::ret_if!(dst.len() < out_len, None);
    let (in3, rem) = src.as_chunks::<3>();
    let (out4, out_tail) = dst[..out_len].as_chunks_mut::<4>();
    for (ic, oc) in in3.iter().zip(out4.iter_mut()) {
        let idx = pack_3(ic[0], ic[1], ic[2]);
        for i in 0..4 {
            oc[i] = url_enc(idx[i]);
        }
    }
    match rem {
        [b0] => (out_tail[0], out_tail[1]) = (url_enc(b0 >> 2), url_enc((b0 & 3) << 4)),
        [b0, b1] => (out_tail[0], out_tail[1], out_tail[2]) = (url_enc(b0 >> 2), url_enc(((b0 & 3) << 4) | (b1 >> 4)), url_enc((b1 & 0xF) << 2)),
        _ => {}
    }
    Some(out_len)
}
/// Decodes unpadded canonical Base64URL `src` into `dst`, returning the decoded length or `None` on invalid alphabet, length, non-canonical trailing bits, or insufficient `dst` capacity.
#[inline]
pub fn decode_url_nopad_into(src: &[u8], dst: &mut [u8]) -> Option<usize> {
    let rem_len = src.len() & 3;
    crate::ret_if!(rem_len == 1, None);
    let full = src.len() / 4;
    let out_len = full * 3 + rem_len.saturating_sub(1);
    crate::ret_if!(dst.len() < out_len, None);
    let (in4, tail) = src.as_chunks::<4>();
    let (out3, out_tail) = dst[..out_len].as_chunks_mut::<3>();
    let mut err = 0u8;
    for (&[c0, c1, c2, c3], oc) in in4.iter().zip(out3.iter_mut()) {
        let (a, b, c, d) = (url_dec(c0), url_dec(c1), url_dec(c2), url_dec(c3));
        err |= a | b | c | d;
        decode_quad([a, b, c, d], oc);
    }
    crate::ret_if!((err & 0x80) != 0, None);
    match tail {
        [] => {}
        [c0, c1] => {
            let (a, b) = (url_dec(*c0), url_dec(*c1));
            crate::ret_if!((a | b) == 0xFF || (b & 0x0F) != 0, None);
            out_tail[0] = (a << 2) | (b >> 4);
        }
        [c0, c1, c2] => {
            let (a, b, c) = (url_dec(*c0), url_dec(*c1), url_dec(*c2));
            crate::ret_if!((a | b | c) == 0xFF || (c & 0x03) != 0, None);
            (out_tail[0], out_tail[1]) = ((a << 2) | (b >> 4), (b << 4) | (c >> 2));
        }
        _ => return None,
    }
    Some(out_len)
}
