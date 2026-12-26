pub fn b64url_no_pad(input: &[u8]) -> Vec<u8> {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let (mut out, (chunks, tail)) = (Vec::with_capacity(input.len().div_ceil(3) * 4), input.as_chunks::<3>());
    for &[b0, b1, b2] in chunks {
        let n = ((b0 as u32) << 16) | ((b1 as u32) << 8) | (b2 as u32);
        out.extend_from_slice(&[A[(n >> 18) as usize & 63], A[(n >> 12) as usize & 63], A[(n >> 6) as usize & 63], A[n as usize & 63]]);
    }
    if let [b0] = *tail {
        out.extend_from_slice(&[A[(b0 >> 2) as usize], A[((b0 & 3) << 4) as usize]]);
    } else if let [b0, b1] = *tail {
        let n = ((b0 as u32) << 16) | ((b1 as u32) << 8);
        out.extend_from_slice(&[A[(n >> 18) as usize & 63], A[(n >> 12) as usize & 63], A[(n >> 6) as usize & 63]]);
    }
    out
}
