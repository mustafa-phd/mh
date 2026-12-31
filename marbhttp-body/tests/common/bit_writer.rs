use alloc::vec::Vec;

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
