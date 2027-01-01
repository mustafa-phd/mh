use alloc::vec;
use alloc::vec::Vec;

use marbhttp_body::codec::{CodecError, StreamCodec};
use marbhttp_body::{Body, BodyFrame};

pub const G1: &[u8] = &[
    31, 139, 8, 0, 118, 200, 47, 107, 2, 255, 243, 72, 205, 201, 201, 215, 81, 200, 77, 44, 74, 202, 40, 41, 41, 80, 40, 46, 41, 74, 77, 204, 205, 204, 75, 87, 72, 206, 79, 73, 77, 86, 84, 240, 24, 85, 48, 170, 128,
    190, 10, 0, 134, 165, 12, 232, 148, 2, 0, 0,
];

pub const BOMB: &[u8] = &[
    31, 139, 8, 0, 118, 200, 47, 107, 2, 255, 237, 193, 1, 1, 0, 0, 0, 128, 144, 254, 175, 238, 8, 10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 106, 235, 142, 151, 215, 0, 0, 1, 0,
];

pub struct LsbBitWriter {
    out: Vec<u8>,
    acc: u64,
    bits: u32,
}

impl LsbBitWriter {
    pub const fn new() -> Self {
        Self { out: Vec::new(), acc: 0, bits: 0 }
    }

    pub fn put(&mut self, val: u64, n: u32) {
        if n == 0 {
            return;
        }
        self.acc |= (val & ((1u64 << n) - 1)) << self.bits;
        self.bits += n;
        while self.bits >= 8 {
            self.out.push(self.acc as u8);
            self.acc >>= 8;
            self.bits -= 8;
        }
    }

    pub fn put_varlen_u8(&mut self, v: usize) {
        if v == 0 {
            self.put(0, 1);
        } else {
            self.put(1, 1);
            let nbits = usize::BITS - v.leading_zeros() - 1;
            self.put(nbits as u64, 3);
            self.put((v - (1usize << nbits)) as u64, nbits);
        }
    }

    pub fn align_zero(&mut self) {
        if self.bits > 0 {
            self.out.push(self.acc as u8);
            self.acc = 0;
            self.bits = 0;
        }
    }

    pub fn push_bytes(&mut self, bytes: &[u8]) {
        self.align_zero();
        self.out.extend_from_slice(bytes);
    }

    pub fn put_simple_1sym(&mut self, sym: u64, sym_bits: u32) {
        self.put(1, 2);
        self.put(0, 2);
        self.put(sym, sym_bits);
    }

    pub fn finish(mut self) -> Vec<u8> {
        self.align_zero();
        self.out
    }
}

pub fn assert_send<T: Send>() {}

pub fn drain_body_data<B: Body>(mut body: B) -> Result<Vec<u8>, B::Error>
where
    B::Data: AsRef<[u8]>,
{
    let mut out = Vec::new();
    while let Some(frame) = body.next_frame()? {
        if let BodyFrame::Data(d) = frame {
            out.extend_from_slice(d.as_ref());
        }
    }
    Ok(out)
}

pub fn run_codec_chunked<C: StreamCodec>(codec: &mut C, input: &[u8], in_step: usize, out_step: usize) -> Result<Vec<u8>, CodecError> {
    let (mut out, mut tmp, mut pos) = (Vec::new(), vec![0u8; out_step], 0usize);
    loop {
        let end = (pos + in_step).min(input.len());
        let is_eof = end == input.len();
        let p = codec.process(&input[pos..end], &mut tmp, is_eof)?;
        pos += p.consumed;
        out.extend_from_slice(&tmp[..p.produced]);
        if p.finished {
            return Ok(out);
        }
        if p.consumed == 0 && p.produced == 0 && is_eof {
            return Err(CodecError::UnexpectedEof);
        }
    }
}

pub fn codec_all<C: StreamCodec>(mut codec: C, input: &[u8]) -> Result<Vec<u8>, CodecError> {
    run_codec_chunked(&mut codec, input, input.len().max(1), 256)
}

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

pub fn decode_hex(s: &str) -> Vec<u8> {
    let b = s.as_bytes();
    assert!(b.len().is_multiple_of(2));
    b.as_chunks::<2>()
        .0
        .iter()
        .map(|p| {
            let v = |c: u8| match c {
                b'0'..=b'9' => c - b'0',
                b'a'..=b'f' => c - b'a' + 10,
                b'A'..=b'F' => c - b'A' + 10,
                _ => panic!("bad hex"),
            };
            (v(p[0]) << 4) | v(p[1])
        })
        .collect()
}

#[test]
fn common_codec_helpers_smoke() {
    let mut bw = LsbBitWriter::new();
    bw.put_varlen_u8(0);
    bw.put_simple_1sym(1, 2);
    bw.push_bytes(b"z");
    assert!(!bw.finish().is_empty());
    assert_eq!((lcg_bytes(1, 4).len(), decode_hex("0aFF")), (4, vec![0x0a, 0xff]));
    let mut id = marbhttp_body::codec::IdentityCodec::new();
    let mut id_wire = Vec::new();
    feed_and_sync_flush(&mut id, b"hi", &mut id_wire, 16);
    let mut id_pos = 0;
    let mut id_out = Vec::new();
    assert!(drain_codec(&mut id, &[], &mut id_pos, &mut id_wire, true, 16));
    assert_eq!(codec_all(marbhttp_body::codec::IdentityCodec::new(), &id_wire).unwrap(), b"hi");
    assert_eq!(run_codec_chunked(&mut marbhttp_body::codec::IdentityCodec::new(), b"hi", 1, 1).unwrap(), b"hi");
    assert!(drain_codec(&mut marbhttp_body::codec::IdentityCodec::new(), &id_wire, &mut id_pos, &mut id_out, true, 16));
    assert_eq!(id_out, b"hi");
    #[cfg(all(feature = "std", feature = "deflate"))]
    {
        let (mut enc, mut wire, mut out, mut pos) = (marbhttp_body::codec::DeflateEncoder::new(), Vec::new(), Vec::new(), 0);
        feed_and_sync_flush(&mut enc, b"hi", &mut wire, 64);
        assert!(drain_codec(&mut enc, &[], &mut pos, &mut wire, true, 64));
        assert!(drain_codec(&mut marbhttp_body::codec::DeflateDecoder::new(), &wire, &mut pos, &mut out, true, 64));
        assert_eq!(out, b"hi");
    }
    assert!(!G1.is_empty() && !BOMB.is_empty());
}
