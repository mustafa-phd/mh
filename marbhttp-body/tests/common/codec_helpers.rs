use alloc::vec;
use alloc::vec::Vec;

use marbhttp_body::codec::StreamCodec;

pub fn push_lcg(buf: &mut Vec<u8>, seed: &mut u64, n: usize, shift: u32) {
    for _ in 0..n {
        *seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        buf.push((*seed >> shift) as u8);
    }
}

pub fn lcg_bytes(mut seed: u64, len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    push_lcg(&mut out, &mut seed, len, 33);
    out
}

pub fn feed_and_sync_flush<C: StreamCodec>(enc: &mut C, input: &[u8], wire: &mut Vec<u8>, buf_sz: usize) {
    let mut tmp = vec![0u8; buf_sz];
    let mut pos = 0usize;
    while pos < input.len() {
        let p = enc.process(&input[pos..], &mut tmp, false).unwrap();
        pos += p.consumed;
        wire.extend_from_slice(&tmp[..p.produced]);
        assert!(!p.finished && (p.consumed > 0 || p.produced > 0));
    }
    loop {
        let p = enc.sync_flush(&mut tmp).unwrap();
        wire.extend_from_slice(&tmp[..p.produced]);
        if p.finished {
            break;
        }
        assert!(p.produced > 0);
    }
}

pub fn drain_codec<C: StreamCodec>(codec: &mut C, input: &[u8], pos: &mut usize, out: &mut Vec<u8>, is_eof: bool, buf_sz: usize) -> bool {
    let mut tmp = vec![0u8; buf_sz];
    loop {
        let p = codec.process(&input[*pos..], &mut tmp, is_eof).unwrap();
        *pos += p.consumed;
        out.extend_from_slice(&tmp[..p.produced]);
        if p.finished {
            return true;
        }
        if !is_eof && *pos == input.len() && p.produced == 0 {
            return false;
        }
    }
}
