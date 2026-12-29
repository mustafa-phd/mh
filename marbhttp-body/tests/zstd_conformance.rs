//! RFC 8878 Zstandard streaming decoder conformance, ring-window, and security tests.

#[cfg(feature = "alloc")]
extern crate alloc;

use marbhttp_body::codec::{ContentEncoding, DEFAULT_MAX_ZSTD_WINDOW_BYTES};

#[test]
fn zstd_content_encoding_and_defaults_no_std() {
    assert_eq!(DEFAULT_MAX_ZSTD_WINDOW_BYTES, 8 * 1024 * 1024);
    assert_eq!(ContentEncoding::from_token(b"zstd"), Ok(ContentEncoding::Zstd));
    assert_eq!(ContentEncoding::from_token(b"ZSTD"), Ok(ContentEncoding::Zstd));
    assert_eq!(ContentEncoding::from_token(b"ZsTd"), Ok(ContentEncoding::Zstd));
    assert_eq!(ContentEncoding::Zstd.as_str(), "zstd");
    assert_eq!(ContentEncoding::Zstd.header_value(), Some("zstd"));
}

#[cfg(feature = "alloc")]
#[path = "common/codec_driver.rs"]
mod codec_driver;

#[cfg(feature = "alloc")]
mod alloc_zstd_tests {
    use alloc::vec;
    use alloc::vec::Vec;

    use marbhttp_body::body::{Body, BodyFrame, Full};
    use marbhttp_body::codec::{parse_content_encoding, BoundedDecoder, CodecBody, CodecError, ContentEncoding, ContentEncodingDecoder, DecompressionGuardConfig, GzipEncoder, StreamCodec, ZstdDecoder};

    use super::codec_driver::{codec_all, run_codec_chunked};

    const ZSTD_MAGIC: [u8; 4] = 0xFD2F_B528u32.to_le_bytes();

    // Reference XXH64 (seed = 0) for constructing RFC 8878 checksummed test frames.
    fn xxh64_u32(data: &[u8]) -> u32 {
        const P1: u64 = 0x9E37_79B1_85EB_CA87;
        const P2: u64 = 0xC2B2_AE3D_27D4_EB4F;
        const P3: u64 = 0x1656_67B1_9E37_79F9;
        const P4: u64 = 0x85EB_CA77_C2B2_AE63;
        const P5: u64 = 0x27D4_EB2F_1656_67C5;
        let round = |acc: u64, x: u64| acc.wrapping_add(x.wrapping_mul(P2)).rotate_left(31).wrapping_mul(P1);
        let merge = |acc: u64, v: u64| (acc ^ round(0, v)).wrapping_mul(P1).wrapping_add(P4);

        let mut h = if data.len() >= 32 {
            let (mut v1, mut v2, mut v3, mut v4) = (P1.wrapping_add(P2), P2, 0u64, 0u64.wrapping_sub(P1));
            let mut p = 0;
            while p + 32 <= data.len() {
                v1 = round(v1, u64::from_le_bytes(data[p..p + 8].try_into().unwrap()));
                v2 = round(v2, u64::from_le_bytes(data[p + 8..p + 16].try_into().unwrap()));
                v3 = round(v3, u64::from_le_bytes(data[p + 16..p + 24].try_into().unwrap()));
                v4 = round(v4, u64::from_le_bytes(data[p + 24..p + 32].try_into().unwrap()));
                p += 32;
            }
            let mut acc = v1.rotate_left(1).wrapping_add(v2.rotate_left(7)).wrapping_add(v3.rotate_left(12)).wrapping_add(v4.rotate_left(18));
            acc = merge(acc, v1);
            acc = merge(acc, v2);
            acc = merge(acc, v3);
            merge(acc, v4)
        } else {
            P5
        };
        h = h.wrapping_add(data.len() as u64);
        let mut p = (data.len() / 32) * 32;
        while p + 8 <= data.len() {
            h ^= round(0, u64::from_le_bytes(data[p..p + 8].try_into().unwrap()));
            h = h.rotate_left(27).wrapping_mul(P1).wrapping_add(P4);
            p += 8;
        }
        if p + 4 <= data.len() {
            h ^= u64::from(u32::from_le_bytes(data[p..p + 4].try_into().unwrap())).wrapping_mul(P1);
            h = h.rotate_left(23).wrapping_mul(P2).wrapping_add(P3);
            p += 4;
        }
        while p < data.len() {
            h ^= u64::from(data[p]).wrapping_mul(P5);
            h = h.rotate_left(11).wrapping_mul(P1);
            p += 1;
        }
        h ^= h >> 33;
        h = h.wrapping_mul(P2);
        h ^= h >> 29;
        h = h.wrapping_mul(P3);
        h ^= h >> 32;
        h as u32
    }

    fn push_block_header(dst: &mut Vec<u8>, last: bool, block_type: u8, size: usize) {
        let v = (u32::from(last)) | (u32::from(block_type) << 1) | ((size as u32) << 3);
        let b = v.to_le_bytes();
        dst.extend_from_slice(&b[..3]);
    }

    fn frame_raw(payload: &[u8], single_segment: bool, checksum: bool, wd: u8) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&ZSTD_MAGIC);
        let mut fhd = if checksum { 0x04 } else { 0 };
        if single_segment {
            fhd |= 0x20;
            if payload.len() <= 255 {
                out.push(fhd);
                out.push(payload.len() as u8);
            } else if payload.len() <= 65535 + 256 {
                fhd |= 1 << 6;
                out.push(fhd);
                out.extend_from_slice(&((payload.len() - 256) as u16).to_le_bytes());
            } else {
                fhd |= 2 << 6;
                out.push(fhd);
                out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
            }
        } else {
            out.push(fhd);
            out.push(wd);
        }
        if payload.is_empty() {
            push_block_header(&mut out, true, 0, 0);
        } else {
            let chunks: Vec<&[u8]> = payload.chunks(1024).collect();
            for (i, ch) in chunks.iter().enumerate() {
                push_block_header(&mut out, i + 1 == chunks.len(), 0, ch.len());
                out.extend_from_slice(ch);
            }
        }
        if checksum {
            out.extend_from_slice(&xxh64_u32(payload).to_le_bytes());
        }
        out
    }

    fn frame_rle(byte: u8, count: usize, checksum: bool) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&ZSTD_MAGIC);
        let fhd = (if checksum { 0x04 } else { 0 }) | (2 << 6);
        out.push(fhd);
        out.push(0x38); // window = 128 KiB (exponent 7 -> 2^17)
        out.extend_from_slice(&(count as u32).to_le_bytes());
        let mut rem = count;
        if rem == 0 {
            push_block_header(&mut out, true, 1, 0);
            out.push(byte);
        } else {
            while rem > 0 {
                let take = rem.min(128 * 1024);
                rem -= take;
                push_block_header(&mut out, rem == 0, 1, take);
                out.push(byte);
            }
        }
        if checksum {
            let full = vec![byte; count];
            out.extend_from_slice(&xxh64_u32(&full).to_le_bytes());
        }
        out
    }

    fn skippable_frame(magic_low: u8, payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        let magic = 0x184D_2A50u32 | u32::from(magic_low & 0x0F);
        out.extend_from_slice(&magic.to_le_bytes());
        out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        out.extend_from_slice(payload);
        out
    }

    /// Helper to pack bits into an RFC 8878 reverse bitstream (bits pushed in the exact order the
    /// decoder reads them MSB-first; sentinel `1` is placed above the first pushed bit).
    struct RevBitWriter {
        bits: Vec<u8>,
    }

    impl RevBitWriter {
        fn new() -> Self {
            Self { bits: Vec::new() }
        }

        fn push_bits(&mut self, val: u32, n: u8) {
            for i in (0..n).rev() {
                self.bits.push(((val >> i) & 1) as u8);
            }
        }

        fn finish(self) -> Vec<u8> {
            // In the final byte array, bit index 0 is LSB of byte 0 (last bit read by decoder),
            // bit index total-1 is first bit read by decoder, and bit index total is the sentinel 1.
            let total = self.bits.len();
            let byte_len = (total + 1).div_ceil(8);
            let mut out = vec![0u8; byte_len];
            for (read_idx, &bit) in self.bits.iter().enumerate() {
                let bit_pos = total - 1 - read_idx;
                if bit != 0 {
                    out[bit_pos / 8] |= 1u8 << (bit_pos % 8);
                }
            }
            out[total / 8] |= 1u8 << (total % 8);
            out
        }
    }

    /// Forward LSB-first bit writer for FSE distribution table headers.
    struct FwdBitWriter {
        bytes: Vec<u8>,
        bit_pos: usize,
    }

    impl FwdBitWriter {
        fn new() -> Self {
            Self { bytes: Vec::new(), bit_pos: 0 }
        }

        fn push_bits(&mut self, val: u32, n: u8) {
            for i in 0..n {
                let byte_idx = self.bit_pos / 8;
                let bit_off = self.bit_pos % 8;
                if byte_idx >= self.bytes.len() {
                    self.bytes.push(0);
                }
                if ((val >> i) & 1) != 0 {
                    self.bytes[byte_idx] |= 1u8 << bit_off;
                }
                self.bit_pos += 1;
            }
        }

        fn finish(self) -> Vec<u8> {
            self.bytes
        }
    }

    fn encode_fse_header(accuracy_log: u8, probs: &[i16]) -> Vec<u8> {
        let mut bw = FwdBitWriter::new();
        bw.push_bits(u32::from(accuracy_log - 5), 4);
        let mut remaining = (1i32 << accuracy_log) + 1;
        let mut threshold = 1i32 << accuracy_log;
        let mut nb_bits = accuracy_log + 1;
        let mut i = 0usize;
        while i < probs.len() && remaining > 1 {
            let prob = probs[i];
            let count = (prob + 1) as u32;
            let max_small = (2 * threshold - 1 - remaining) as u32;
            if count < max_small {
                bw.push_bits(count, nb_bits - 1);
            } else {
                let encoded = if count >= threshold as u32 { count + max_small } else { count };
                bw.push_bits(encoded, nb_bits);
            }
            remaining -= if prob < 0 { 1 } else { i32::from(prob) };
            while remaining < threshold {
                nb_bits -= 1;
                threshold >>= 1;
            }
            i += 1;
            if prob == 0 && remaining > 1 {
                let mut zeros = 0usize;
                while i < probs.len() && probs[i] == 0 {
                    zeros += 1;
                    i += 1;
                }
                loop {
                    let chunk = zeros.min(3);
                    bw.push_bits(chunk as u32, 2);
                    if chunk < 3 {
                        break;
                    }
                    zeros -= 3;
                }
            }
        }
        assert_eq!(remaining, 1);
        bw.finish()
    }

    #[test]
    fn raw_rle_skippable_multiframe_and_1byte_streaming() {
        // Verify XXH64 known standard vector for empty input: low 32 bits of 0xEF46DB3751D8E999 is 0x51D8E999.
        assert_eq!(xxh64_u32(b""), 0x51D8_E999);

        let payload = b"RFC 8878 streaming ZstdDecoder verification payload! ".repeat(40);
        let raw_single = frame_raw(&payload, true, true, 0);
        let raw_win = frame_raw(&payload, false, true, 0x00); // 1 KiB window
        let empty = frame_raw(b"", true, true, 0);
        let rle_frame = frame_rle(b'Z', 5000, true);

        for (wire, expected) in [(raw_single.as_slice(), payload.as_slice()), (raw_win.as_slice(), payload.as_slice()), (empty.as_slice(), b"".as_slice()), (rle_frame.as_slice(), vec![b'Z'; 5000].as_slice())] {
            assert_eq!(codec_all(ZstdDecoder::new(), wire).unwrap(), expected);
            let mut dec = ZstdDecoder::new();
            assert_eq!(run_codec_chunked(&mut dec, wire, 1, 1).unwrap(), expected);
            assert!(dec.is_finished());
            dec.reset();
            assert!(!dec.is_finished());
            assert_eq!(run_codec_chunked(&mut dec, wire, 7, 13).unwrap(), expected);
        }

        // All 16 skippable frame magics + concatenated multi-frame stream.
        let mut multi = Vec::new();
        for low in 0..16u8 {
            multi.extend_from_slice(&skippable_frame(low, &[low; 5]));
        }
        multi.extend_from_slice(&frame_raw(b"part1-", true, true, 0));
        multi.extend_from_slice(&skippable_frame(0x0A, b"metadata"));
        multi.extend_from_slice(&frame_rle(b'!', 4, true));
        multi.extend_from_slice(&frame_raw(b"-part2", false, false, 0x00));
        let mut dec = ZstdDecoder::default();
        assert_eq!(run_codec_chunked(&mut dec, &multi, 1, 3).unwrap(), b"part1-!!!!-part2");
        assert!(dec.is_finished());

        // Standalone skippable frame decodes to empty output cleanly.
        assert_eq!(codec_all(ZstdDecoder::new(), &skippable_frame(0, b"skip-only")).unwrap(), b"");
    }

    #[test]
    fn compressed_block_rle_tables_repeat_offsets_and_repeat_tables() {
        // Block 1: Raw literals "ABCD", 1 sequence with RLE tables:
        // LL=4 (all 4 literals), OF=2 (offset_val = 4 + 3 = 7 -> actual_offset = 4, rep=[4,1,4]), ML=5 (ml = 8 -> "ABCDABCD")
        // Output of Block 1: "ABCDABCDABCD" (12 bytes), rep=[4, 1, 4].
        // Block 2: RLE literals "X" * 3, 2 sequences using Repeat tables (modes = 0xFC: LL=3, OF=3, ML=3)?
        // Wait: RLE tables have fixed symbols; let's use Predefined tables in Block 2 to test repeat offsets 1, 2, 3!
        let mut block1 = Vec::new();
        // Raw literals: size_format=0 (1-byte header), len=4 => (4 << 3) | 0 = 0x20
        block1.push(0x20);
        block1.extend_from_slice(b"ABCD");
        // Sequences: num_seq = 1
        block1.push(1);
        // Modes: LL=RLE(1), OF=RLE(1), ML=RLE(1), reserved=0 => (1<<6)|(1<<4)|(1<<2) = 0x54
        block1.push(0x54);
        block1.push(4); // LL symbol 4 -> ll=4, 0 extra bits
        block1.push(2); // OF symbol 2 -> 2 extra bits, offset_val = 4 + extra
        block1.push(5); // ML symbol 5 -> ml=8, 0 extra bits
        let mut bw1 = RevBitWriter::new();
        // RLE tables have accuracy_log=0 (no init bits). Extra bits: OF=3 (2 bits -> 4+3=7 -> actual_offset=4), ML=0 bits, LL=0 bits.
        bw1.push_bits(3, 2);
        block1.extend_from_slice(&bw1.finish());

        // Block 2: RLE literals ('X' repeated 4 times -> header (4<<3)|1 = 0x21, byte b'X'),
        // Reuse ALL 3 RLE tables from Block 1 via Repeat mode (0xFC)!
        // Sequence: ll=4 ("XXXX"), actual_offset=4 (from OF=2, extra=3 -> offset_val=7 -> actual_offset=4), ml=8 -> "XXXXXXXX".
        // Output of Block 2: "XXXXXXXXXXXX" (12 bytes).
        let mut block2 = vec![
            0x21, // RLE literals, len=4
            b'X', 1,    // num_seq = 1
            0xFC, // LL=Repeat(3), OF=Repeat(3), ML=Repeat(3)
        ];
        let mut bw2 = RevBitWriter::new();
        bw2.push_bits(3, 2); // OF extra = 3 -> actual_offset = 4
        block2.extend_from_slice(&bw2.finish());

        // Block 3: Compressed block with num_seq = 0 (literals-only) + RLE literals of '!' * 2.
        let block3 = vec![(2 << 3) | 1, b'!', 0];

        let expected = b"ABCDABCDABCDXXXXXXXXXXXX!!";
        let mut frame = Vec::new();
        frame.extend_from_slice(&ZSTD_MAGIC);
        frame.push(0x24); // single_segment=1, checksum=1, fcs_flag=0 (1-byte fcs)
        frame.push(expected.len() as u8);
        push_block_header(&mut frame, false, 2, block1.len());
        frame.extend_from_slice(&block1);
        push_block_header(&mut frame, false, 2, block2.len());
        frame.extend_from_slice(&block2);
        push_block_header(&mut frame, true, 2, block3.len());
        frame.extend_from_slice(&block3);
        frame.extend_from_slice(&xxh64_u32(expected).to_le_bytes());

        assert_eq!(codec_all(ZstdDecoder::new(), &frame).unwrap(), expected);
        let mut dec = ZstdDecoder::new();
        assert_eq!(run_codec_chunked(&mut dec, &frame, 1, 1).unwrap(), expected);
    }

    #[test]
    fn compressed_block_huffman_direct_and_fse_weights_4stream_and_treeless() {
        // Symbols 'A' (65) and 'B' (66) with equal weight 1 (1-bit codes: 'A' -> 0, 'B' -> 1).
        // Direct Huffman tree description: header_byte = 127 + 66 = 193 (66 weights for symbols 0..65, last symbol 66 reconstructed!).
        // Weights 0..64 are 0, weight 65 ('A') is 1 -> weight_sum = 1, max_bits = 1, leftover = 1 -> last_weight (sym 66 = 'B') = 1!
        let mut direct_tree = vec![127 + 66];
        let mut nibbles = [0u8; 66];
        nibbles[65] = 1;
        for pair in nibbles.chunks(2) {
            direct_tree.push((pair[0] << 4) | pair[1]);
        }

        // Single-stream Huffman literals: "ABBAABBA" (8 bytes) -> bits 0,1,1,0,0,1,1,0
        let mut hbw = RevBitWriter::new();
        for &b in b"ABBAABBA" {
            hbw.push_bits(u32::from(b == b'B'), 1);
        }
        let hstream = hbw.finish();
        let comp_len = direct_tree.len() + hstream.len();
        let mut block1 = Vec::new();
        // Compressed literals (2), size_format=0 (1 stream, 3-byte header): regen=8, comp=comp_len
        let lhdr: u32 = 2 | (8 << 4) | ((comp_len as u32) << 14);
        block1.extend_from_slice(&lhdr.to_le_bytes()[..3]);
        block1.extend_from_slice(&direct_tree);
        block1.extend_from_slice(&hstream);
        block1.push(0); // 0 sequences

        // Block 2: Treeless literals (3), 4-stream (size_format=1, 3-byte header), 16 bytes "AAAABBBBAAAABBBB"
        let lit2 = b"AAAABBBBAAAABBBB";
        let mut s_streams = Vec::new();
        for ch in lit2.chunks(4) {
            let mut bw = RevBitWriter::new();
            for &b in ch {
                bw.push_bits(u32::from(b == b'B'), 1);
            }
            s_streams.push(bw.finish());
        }
        let mut payload2 = Vec::new();
        for s in &s_streams[..3] {
            payload2.extend_from_slice(&(s.len() as u16).to_le_bytes());
        }
        for s in &s_streams {
            payload2.extend_from_slice(s);
        }
        let mut block2 = Vec::new();
        let lhdr2: u32 = 3 | (1 << 2) | ((lit2.len() as u32) << 4) | ((payload2.len() as u32) << 14);
        block2.extend_from_slice(&lhdr2.to_le_bytes()[..3]);
        block2.extend_from_slice(&payload2);
        block2.push(0); // 0 sequences

        // Block 3: Compressed literals with FSE-compressed Huffman weights!
        // Symbols 0 and 1 both have weight 1 -> num_weights = 1 (weight[0] = 1, weight[1] reconstructed = 1).
        // Actually 2-state interleaved FSE always emits at least 2 weights; let's emit weights [1, 1] for symbols 0, 1
        // and reconstructed symbol 2 gets weight 2 (sum = 1+1 = 2, max_bits = 2, leftover = 2 -> last_weight = 2)!
        // Codes (max_bits=2):
        //   rank 1 (num_bits=2): sym 0 -> 00, sym 1 -> 01
        //   rank 2 (num_bits=1): sym 2 -> 1x (1)
        // FSE table for weights: accuracy_log=5 (table_size=32), prob[0]=16, prob[1]=16 -> all states have num_bits=1!
        let fse_hdr = encode_fse_header(5, &[16, 16]);
        // Pick states that decode symbol 1 for both state1 and state2, with 0 remaining bits after init!
        // In table of size 32 with prob[0]=16, prob[1]=16: step = 16+4+3 = 23.
        // Symbol 0 occupies first 16 positions (0, 23, 14, ...), symbol 1 occupies the other 16 positions.
        // Position 1 is NOT visited in first 16 steps? Let's compute exact first position of symbol 1:
        let mut table_sym = [0u8; 32];
        let mut pos = 0usize;
        for _ in 0..16 {
            table_sym[pos] = 0;
            pos = (pos + 23) & 31;
        }
        for _ in 0..16 {
            table_sym[pos] = 1;
            pos = (pos + 23) & 31;
        }
        let s_one = table_sym.iter().position(|&s| s == 1).unwrap() as u32;
        let mut wbw = RevBitWriter::new();
        wbw.push_bits(s_one, 5); // state1 -> emits 1, then bits_remaining=0 < num_bits(1) -> emits state2 -> 1!
        wbw.push_bits(s_one, 5); // state2 -> emits 1
        let fse_bits = wbw.finish();
        let mut fse_tree = Vec::new();
        fse_tree.push((fse_hdr.len() + fse_bits.len()) as u8);
        fse_tree.extend_from_slice(&fse_hdr);
        fse_tree.extend_from_slice(&fse_bits);

        let lit3: &[u8] = &[0, 1, 2, 2, 0, 1];
        let mut hbw3 = RevBitWriter::new();
        for &sym in lit3 {
            match sym {
                0 => hbw3.push_bits(0b00, 2),
                1 => hbw3.push_bits(0b01, 2),
                _ => hbw3.push_bits(0b1, 1),
            }
        }
        let hstream3 = hbw3.finish();
        let comp3 = fse_tree.len() + hstream3.len();
        let mut block3 = Vec::new();
        let lhdr3: u32 = 2 | ((lit3.len() as u32) << 4) | ((comp3 as u32) << 14);
        block3.extend_from_slice(&lhdr3.to_le_bytes()[..3]);
        block3.extend_from_slice(&fse_tree);
        block3.extend_from_slice(&hstream3);
        block3.push(0);

        let mut expected = Vec::new();
        expected.extend_from_slice(b"ABBAABBA");
        expected.extend_from_slice(lit2);
        expected.extend_from_slice(lit3);

        let mut frame = Vec::new();
        frame.extend_from_slice(&ZSTD_MAGIC);
        frame.push(0x04); // single_segment=0, checksum=1, fcs_flag=0
        frame.push(0x00); // window = 1 KiB (max_block_size = 1024 >= block1.len())
        push_block_header(&mut frame, false, 2, block1.len());
        frame.extend_from_slice(&block1);
        push_block_header(&mut frame, false, 2, block2.len());
        frame.extend_from_slice(&block2);
        push_block_header(&mut frame, true, 2, block3.len());
        frame.extend_from_slice(&block3);
        frame.extend_from_slice(&xxh64_u32(&expected).to_le_bytes());

        assert_eq!(codec_all(ZstdDecoder::new(), &frame).unwrap(), expected);
        let mut dec = ZstdDecoder::new();
        assert_eq!(run_codec_chunked(&mut dec, &frame, 1, 1).unwrap(), expected);
    }

    #[test]
    fn compressed_block_explicit_fse_tables_and_repeat_offsets_1_2_3() {
        // Explicit FSE tables with low-prob (-1) and zero-prob runs!
        // Build a 1-sequence block using Predefined tables (mode = 0x00) and a second block with explicit FSE tables.
        // First, test repeat offsets 1, 2, 3 with ll > 0 and ll == 0 using RLE tables in successive blocks:
        // Start of frame: rep = [1, 4, 8].
        // Seed history with Raw block "0123456789" (10 bytes).
        // Block 2 (Compressed, RLE tables): ll=1 ("a"), OF=0 (offset_val=1 -> rep[0]=1 -> 'a'), ml=3 ("aaa") -> rep stays [1,4,8].
        // Block 3 (Compressed, RLE tables): ll=1 ("b"), OF=1 (extra=0 -> offset_val=2 -> rep[1]=4 -> "aaab"[:3]="aaa"), ml=3 -> rep becomes [4,1,8].
        // Block 4 (Compressed, RLE tables): ll=0, OF=0 (offset_val=1 -> rep[1]=1 -> 'a'), ml=3 -> rep becomes [1,4,8].
        // Block 5 (Compressed, RLE tables): ll=0, OF=1 (extra=0 -> offset_val=2 -> rep[2]=8), ml=3 -> rep becomes [8,1,4].
        // Block 6 (Compressed, RLE tables): ll=0, OF=1 (extra=1 -> offset_val=3 -> rep[0]-1=7), ml=3 -> rep becomes [7,8,1].
        let mk_rle_seq_block = |lits: &[u8], ll_sym: u8, of_sym: u8, of_extra: u32, ml_sym: u8| -> Vec<u8> {
            let mut blk = Vec::new();
            blk.push((lits.len() as u8) << 3); // Raw literals
            blk.extend_from_slice(lits);
            blk.push(1); // 1 sequence
            blk.push(0x54); // RLE, RLE, RLE
            blk.push(ll_sym);
            blk.push(of_sym);
            blk.push(ml_sym);
            let mut bw = RevBitWriter::new();
            if of_sym > 0 {
                bw.push_bits(of_extra, of_sym);
            }
            blk.extend_from_slice(&bw.finish());
            blk
        };

        let b2 = mk_rle_seq_block(b"a", 1, 0, 0, 0); // ll=1, off=1, ml=3 -> "aaaa"
        let b3 = mk_rle_seq_block(b"b", 1, 1, 0, 0); // ll=1, off=4 (copies "aaa"), ml=3 -> "baaa"
        let b4 = mk_rle_seq_block(b"", 0, 0, 0, 0); // ll=0, off=rep[1]=1 (copies "aaa"), ml=3 -> "aaa"
        let b5 = mk_rle_seq_block(b"", 0, 1, 0, 0); // ll=0, off=rep[2]=8 (from "0123456789aaaabaaaaaa", 8 back is 'a','b','a'), ml=3 -> "aba"
        let b6 = mk_rle_seq_block(b"", 0, 1, 1, 0); // ll=0, off=rep[0]-1=7 (7 back is 'a','a','a'), ml=3 -> "aaa"

        // Also test FSE-compressed sequence tables (mode = 0xAA: FSE, FSE, FSE) with -1 and 0 probs!
        // LL probs: [31, 0, 0, 0, -1] (accuracy_log = 5, table_size = 32; sym 0 has prob 31, sym 4 has prob -1 at index 31)
        // OF probs: [31, -1] (sym 0 prob 31, sym 1 prob -1)
        // ML probs: [31, -1] (sym 0 prob 31, sym 1 prob -1)
        let fse_ll = encode_fse_header(5, &[31, 0, 0, 0, -1]);
        let fse_of = encode_fse_header(5, &[31, -1]);
        let fse_ml = encode_fse_header(5, &[31, -1]);
        let mut b7 = Vec::new();
        b7.push(4 << 3); // Raw literals "WXYZ"
        b7.extend_from_slice(b"WXYZ");
        b7.push(1); // 1 sequence
        b7.push(0xA8); // FSE(2), FSE(2), FSE(2), reserved=0
        b7.extend_from_slice(&fse_ll);
        b7.extend_from_slice(&fse_of);
        b7.extend_from_slice(&fse_ml);
        let mut bw7 = RevBitWriter::new();
        // state 31 in each table holds the -1 symbol! LL=4, OF=1, ML=1 (ml=4).
        bw7.push_bits(31, 5); // ll_state = 31 -> sym 4 (ll=4)
        bw7.push_bits(31, 5); // of_state = 31 -> sym 1 (1 extra bit)
        bw7.push_bits(31, 5); // ml_state = 31 -> sym 1 (ml=4)
                              // Extra bits: OF=0 (1 bit -> offset_val=2 -> rep[1]=8; with ll=4, rep[1]=8 -> copies 8 back!)
        bw7.push_bits(0, 1);
        b7.extend_from_slice(&bw7.finish());

        // Compute expected output step by step:
        let mut expected = b"0123456789".to_vec();
        expected.extend_from_slice(b"aaaa"); // b2
        expected.extend_from_slice(b"baaa"); // b3
        expected.extend_from_slice(b"aaa"); // b4
        let start5 = expected.len() - 8;
        let m5 = expected[start5..start5 + 3].to_vec();
        expected.extend_from_slice(&m5); // b5
        let start6 = expected.len() - 7;
        let m6 = expected[start6..start6 + 3].to_vec();
        expected.extend_from_slice(&m6); // b6
        expected.extend_from_slice(b"WXYZ"); // b7 lits
        let start7 = expected.len() - 8;
        let m7 = expected[start7..start7 + 4].to_vec();
        expected.extend_from_slice(&m7); // b7 match

        let mut frame = Vec::new();
        frame.extend_from_slice(&ZSTD_MAGIC);
        frame.push(0x24);
        frame.push(expected.len() as u8);
        push_block_header(&mut frame, false, 0, 10);
        frame.extend_from_slice(b"0123456789");
        for blk in [&b2, &b3, &b4, &b5, &b6] {
            push_block_header(&mut frame, false, 2, blk.len());
            frame.extend_from_slice(blk);
        }
        push_block_header(&mut frame, true, 2, b7.len());
        frame.extend_from_slice(&b7);
        frame.extend_from_slice(&xxh64_u32(&expected).to_le_bytes());

        assert_eq!(codec_all(ZstdDecoder::new(), &frame).unwrap(), expected);
        assert_eq!(run_codec_chunked(&mut ZstdDecoder::new(), &frame, 1, 1).unwrap(), expected);
    }

    #[test]
    fn compressed_block_predefined_multi_sequence_and_missing_repeat_errors() {
        // Build a 2-sequence block using Predefined FSE tables (modes = 0x00: LL=Predefined, OF=Predefined, ML=Predefined)
        // plus trailing literals!
        // Compute the exact predefined FSE tables (RFC 8878 §3.1.1.3.2.2) to pick states & state transitions:
        fn build_predef(log: u8, probs: &[i16]) -> Vec<(u8, u8, u16)> {
            let size = 1usize << log;
            let mask = size - 1;
            let step = (size >> 1) + (size >> 3) + 3;
            let mut syms = vec![0u8; size];
            let mut next = vec![0u16; probs.len()];
            let mut high = size;
            for (s, &p) in probs.iter().enumerate() {
                if p == -1 {
                    high -= 1;
                    syms[high] = s as u8;
                    next[s] = 1;
                } else if p > 0 {
                    next[s] = p as u16;
                }
            }
            let mut pos = 0usize;
            for (s, &p) in probs.iter().enumerate() {
                for _ in 0..p.max(0) {
                    syms[pos] = s as u8;
                    pos = (pos + step) & mask;
                    while pos >= high {
                        pos = (pos + step) & mask;
                    }
                }
            }
            syms.into_iter()
                .map(|s| {
                    let ns = next[usize::from(s)];
                    next[usize::from(s)] += 1;
                    let nb = log - (15 - ns.leading_zeros()) as u8;
                    let base = ((usize::from(ns) << nb) - size) as u16;
                    (s, nb, base)
                })
                .collect()
        }

        const PREDEF_LL: [i16; 36] = [4, 3, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 1, 1, 1, 2, 2, 2, 2, 2, 2, 2, 2, 2, 3, 2, 1, 1, 1, 1, 1, -1, -1, -1, -1];
        const PREDEF_OF: [i16; 29] = [1, 1, 1, 1, 1, 1, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, -1, -1, -1, -1, -1];
        const PREDEF_ML: [i16; 53] = [1, 4, 3, 2, 2, 2, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, -1, -1, -1, -1, -1, -1, -1];

        let ll_tbl = build_predef(6, &PREDEF_LL);
        let of_tbl = build_predef(5, &PREDEF_OF);
        let ml_tbl = build_predef(6, &PREDEF_ML);

        // Sequence 1: LL=4 ("ABCD"), OF=2 (extra=3 -> offset_val=7 -> actual_offset=4), ML=1 (ml=4 -> "ABCD")
        // Sequence 2: LL=2 ("EF"), OF=0 (offset_val=1 -> rep[0]=4 -> "CDEF"[:3]="CDE"? No, 4 back from "ABCDABCDEF" is "CDEF"!), ML=0 (ml=3 -> "CDE")
        // Trailing literals: "!" (1 byte)
        // Expected: "ABCDABCD" + "EF" + "CDE" + "!" = "ABCDABCDEFCDE!"
        let find_transition = |tbl: &[(u8, u8, u16)], sym1: u8, sym2: u8| -> (usize, u32, u8) {
            for (s1, &(sym, nb, base)) in tbl.iter().enumerate() {
                if sym == sym1 {
                    for bits in 0..(1u32 << nb) {
                        let s2 = usize::from(base) + bits as usize;
                        if tbl[s2].0 == sym2 {
                            return (s1, bits, nb);
                        }
                    }
                }
            }
            panic!("transition not found");
        };
        let (ll_s1, ll_tr, ll_nb) = find_transition(&ll_tbl, 4, 2);
        let (of_s1, of_tr, of_nb) = find_transition(&of_tbl, 2, 0);
        let (ml_s1, ml_tr, ml_nb) = find_transition(&ml_tbl, 1, 0);

        let mut blk = Vec::new();
        let lits = b"ABCDEF!";
        blk.push((lits.len() as u8) << 3); // Raw literals, len=7
        blk.extend_from_slice(lits);
        blk.push(2); // 2 sequences
        blk.push(0x00); // Predefined LL, OF, ML
        let mut bw = RevBitWriter::new();
        // Init states: LL(6), OF(5), ML(6)
        bw.push_bits(ll_s1 as u32, 6);
        bw.push_bits(of_s1 as u32, 5);
        bw.push_bits(ml_s1 as u32, 6);
        // Seq 1 extra bits: OF(2 bits = 3 -> offset_val=7 -> actual_offset=4), ML(0 bits), LL(0 bits)
        bw.push_bits(3, 2);
        // State updates after Seq 1: LL, ML, OF!
        bw.push_bits(ll_tr, ll_nb);
        bw.push_bits(ml_tr, ml_nb);
        bw.push_bits(of_tr, of_nb);
        // Seq 2 extra bits: OF=0 (0 bits -> offset_val=1 -> rep[0]=4), ML=0 (0 bits), LL=2 (0 bits)
        blk.extend_from_slice(&bw.finish());

        let expected = b"ABCDABCDEFCDE!";
        let mut frame = Vec::new();
        frame.extend_from_slice(&ZSTD_MAGIC);
        frame.push(0x04); // single_segment=0, checksum=1, fcs_flag=0
        frame.push(0x00); // window = 1 KiB (max_block_size = 1024 >= blk.len())
        push_block_header(&mut frame, true, 2, blk.len());
        frame.extend_from_slice(&blk);
        frame.extend_from_slice(&xxh64_u32(expected).to_le_bytes());

        assert_eq!(codec_all(ZstdDecoder::new(), &frame).unwrap(), expected);
        assert_eq!(run_codec_chunked(&mut ZstdDecoder::new(), &frame, 1, 1).unwrap(), expected);

        // Treeless literals without prior Huffman table -> InvalidData
        let mut treeless_first = ZSTD_MAGIC.to_vec();
        treeless_first.push(0x20);
        treeless_first.push(4);
        let lhdr: u32 = 3 | (4 << 4) | (1 << 14);
        let mut tb = lhdr.to_le_bytes()[..3].to_vec();
        tb.push(0x01);
        tb.push(0);
        push_block_header(&mut treeless_first, true, 2, tb.len());
        treeless_first.extend_from_slice(&tb);
        assert_eq!(codec_all(ZstdDecoder::new(), &treeless_first), Err(CodecError::InvalidData));

        // Repeat sequence table without prior FSE table -> InvalidData
        for mode in [0xC0u8, 0x30, 0x0C] {
            let mut rep_first = ZSTD_MAGIC.to_vec();
            rep_first.push(0x20);
            rep_first.push(4);
            let rb = vec![0x00, 1, mode, 0x01];
            push_block_header(&mut rep_first, true, 2, rb.len());
            rep_first.extend_from_slice(&rb);
            assert_eq!(codec_all(ZstdDecoder::new(), &rep_first), Err(CodecError::InvalidData));
        }
    }

    #[test]
    fn circular_ring_window_wraparound_and_backref_bounds() {
        // Window_Size = 1024 (wd = 0x00). Emit 3072 bytes via Raw blocks + a Compressed block
        // referencing 1024 bytes back (exact ring wrap boundary!).
        let mut frame = Vec::new();
        frame.extend_from_slice(&ZSTD_MAGIC);
        frame.push(0x04); // single_segment=0, checksum=1, fcs_flag=0
        frame.push(0x00); // window_size = 1024

        let mut expected = Vec::new();
        for chunk_id in 0..3u8 {
            let mut blk = vec![0u8; 1024];
            for (i, b) in blk.iter_mut().enumerate() {
                *b = chunk_id.wrapping_mul(37).wrapping_add((i & 0xFF) as u8);
            }
            push_block_header(&mut frame, false, 0, blk.len());
            frame.extend_from_slice(&blk);
            expected.extend_from_slice(&blk);
        }
        // Compressed block: 0 literals, 1 sequence copying 16 bytes from offset 1024 (offset_val = 1027 = 1024 + 3 -> OF=10, extra=3).
        let mut cblk = vec![
            0x00, // Raw literals, len=0
            1,    // 1 sequence
            0x54, // RLE, RLE, RLE
            0,    // LL=0
            10,   // OF=10 (2^10 = 1024, 10 extra bits)
            13,   // ML=13 -> ml=16
        ];
        let mut bw = RevBitWriter::new();
        bw.push_bits(3, 10); // offset_val = 1024 + 3 = 1027 -> actual_offset = 1024
        cblk.extend_from_slice(&bw.finish());
        push_block_header(&mut frame, true, 2, cblk.len());
        frame.extend_from_slice(&cblk);
        let tail_start = expected.len() - 1024;
        let copied = expected[tail_start..tail_start + 16].to_vec();
        expected.extend_from_slice(&copied);
        frame.extend_from_slice(&xxh64_u32(&expected).to_le_bytes());

        let dec = ZstdDecoder::with_max_window_bytes(1024);
        assert_eq!(dec.max_window_bytes(), 1024);
        assert_eq!(codec_all(dec, &frame).unwrap(), expected);

        // Now reference offset 1025 (> 1024 window_size) -> must be rejected with InvalidData.
        let mut bad = frame[..frame.len() - cblk.len() - 7].to_vec();
        let mut bad_cblk = vec![0x00, 1, 0x54, 0, 10, 13];
        let mut bbw = RevBitWriter::new();
        bbw.push_bits(4, 10); // offset_val = 1028 -> actual_offset = 1025 > 1024!
        bad_cblk.extend_from_slice(&bbw.finish());
        push_block_header(&mut bad, true, 2, bad_cblk.len());
        bad.extend_from_slice(&bad_cblk);
        bad.extend_from_slice(&[0; 4]);
        assert_eq!(codec_all(ZstdDecoder::with_max_window_bytes(1024), &bad), Err(CodecError::InvalidData));
    }

    #[test]
    fn prealloc_window_rejection_dict_rejection_checksum_trailing_eof_and_latching() {
        // 1. Oversized Window_Size (exponent 14 -> 16 MiB > default 8 MiB) rejected BEFORE allocation.
        let mut big_win = Vec::new();
        big_win.extend_from_slice(&ZSTD_MAGIC);
        big_win.push(0x00); // single_segment=0
        big_win.push(14 << 3); // 1 << (10 + 14) = 16 MiB
        let mut dec = ZstdDecoder::new();
        assert_eq!(dec.process(&big_win, &mut [0u8; 64], true), Err(CodecError::DecompressedTooLarge));
        // Latched until reset()
        assert_eq!(dec.process(&frame_raw(b"ok", true, false, 0), &mut [0u8; 64], true), Err(CodecError::DecompressedTooLarge));
        dec.reset();
        assert_eq!(codec_all(dec, &frame_raw(b"ok", true, false, 0)).unwrap(), b"ok");

        // 2. Oversized single-segment Frame_Content_Size (e.g. 1 GiB) rejected BEFORE allocation.
        let mut big_fcs = Vec::new();
        big_fcs.extend_from_slice(&ZSTD_MAGIC);
        big_fcs.push(0x20 | (2 << 6)); // single_segment=1, fcs_flag=2 (4-byte FCS)
        big_fcs.extend_from_slice(&(1u32 << 30).to_le_bytes());
        assert_eq!(ZstdDecoder::with_max_window_bytes(4096).process(&big_fcs, &mut [0u8; 64], true), Err(CodecError::DecompressedTooLarge));

        // 3. External dictionary (Dictionary_ID_Flag != 0) rejected with UnsupportedMethod before allocation.
        for dict_flag in 1..=3u8 {
            let mut dict_frame = Vec::new();
            dict_frame.extend_from_slice(&ZSTD_MAGIC);
            dict_frame.push(dict_flag);
            assert_eq!(ZstdDecoder::new().process(&dict_frame, &mut [0u8; 64], true), Err(CodecError::UnsupportedMethod));
        }

        // 4. Reserved bit -> UnsupportedMethod; Unused bit -> InvalidData.
        let mut res_frame = ZSTD_MAGIC.to_vec();
        res_frame.push(0x08);
        assert_eq!(ZstdDecoder::new().process(&res_frame, &mut [0u8; 64], true), Err(CodecError::UnsupportedMethod));
        let mut unused_frame = ZSTD_MAGIC.to_vec();
        unused_frame.push(0x10);
        assert_eq!(ZstdDecoder::new().process(&unused_frame, &mut [0u8; 64], true), Err(CodecError::InvalidData));

        // 5. Checksum mismatch + latching.
        let mut bad_ck = frame_raw(b"checksum-test", true, true, 0);
        *bad_ck.last_mut().unwrap() ^= 0x01;
        let mut dec_ck = ZstdDecoder::new();
        assert_eq!(run_codec_chunked(&mut dec_ck, &bad_ck, 5, 5), Err(CodecError::ChecksumMismatch));
        assert_eq!(dec_ck.process(b"", &mut [0u8; 8], true), Err(CodecError::ChecksumMismatch));
        dec_ck.reset();
        assert_eq!(codec_all(dec_ck, &frame_raw(b"ok", true, true, 0)).unwrap(), b"ok");

        // 6. Trailing garbage (1 byte and 4 bytes) rejected with InvalidData; truncated skippable magic byte rejected with UnexpectedEof.
        let valid = frame_raw(b"clean", true, true, 0);
        for garbage in [b"!".as_slice(), b"GARB".as_slice()] {
            let mut with_garbage = valid.clone();
            with_garbage.extend_from_slice(garbage);
            assert_eq!(codec_all(ZstdDecoder::new(), &with_garbage), Err(CodecError::InvalidData));
        }
        let mut trunc_skip = valid.clone();
        trunc_skip.push(0x58); // first byte of skippable magic 0x184D2A58
        assert_eq!(codec_all(ZstdDecoder::new(), &trunc_skip), Err(CodecError::UnexpectedEof));

        // 7. Truncation at every byte boundary returns UnexpectedEof.
        for cut in 0..valid.len() {
            assert_eq!(codec_all(ZstdDecoder::new(), &valid[..cut]), Err(CodecError::UnexpectedEof));
        }

        // 8. Frame_Content_Size mismatch -> InvalidData.
        let mut bad_fcs = frame_raw(b"hello", true, false, 0);
        bad_fcs[5] = 6; // declare 6 bytes instead of 5
        assert_eq!(codec_all(ZstdDecoder::new(), &bad_fcs), Err(CodecError::InvalidData));
    }

    #[test]
    fn decompression_bomb_and_stacked_content_encoding_body_and_reader() {
        // 512 KiB RLE bomb in ~35 bytes of zstd!
        let bomb = frame_rle(0u8, 512 * 1024, false);
        assert!(bomb.len() < 64);

        // Max output bytes guard
        let mut guard_bytes = BoundedDecoder::new(ZstdDecoder::new(), DecompressionGuardConfig::new().with_max_output_bytes(64 * 1024).with_max_expansion_ratio(0));
        assert_eq!(run_codec_chunked(&mut guard_bytes, &bomb, 16, 4096), Err(CodecError::DecompressedTooLarge));
        assert_eq!(guard_bytes.process(b"", &mut [0u8; 64], true), Err(CodecError::DecompressedTooLarge));

        // Expansion ratio guard
        let mut guard_ratio = BoundedDecoder::new(ZstdDecoder::new(), DecompressionGuardConfig::new().with_max_output_bytes(1024 * 1024).with_max_expansion_ratio(20).with_ratio_grace_bytes(4096));
        assert_eq!(run_codec_chunked(&mut guard_ratio, &bomb, 16, 4096), Err(CodecError::ExpansionRatioExceeded));

        // parse_content_encoding & ContentEncodingDecoder standalone and stacked (zstd, gzip and gzip, zstd).
        assert_eq!(parse_content_encoding(b"zstd, gzip", 4), Ok(vec![ContentEncoding::Gzip, ContentEncoding::Zstd]));
        assert_eq!(parse_content_encoding(b"gzip, ZSTD", 4), Ok(vec![ContentEncoding::Zstd, ContentEncoding::Gzip]));

        let plain = b"Stacked zstd + gzip HTTP body payload! ".repeat(30);
        let zstd_inner = frame_raw(&plain, true, true, 0);
        let zstd_then_gzip = codec_all(GzipEncoder::new(), &zstd_inner).unwrap();
        let gzip_inner = codec_all(GzipEncoder::new(), &plain).unwrap();
        let gzip_then_zstd = frame_raw(&gzip_inner, false, true, 0x00);

        for (hdr, wire) in [(b"zstd".as_slice(), zstd_inner.as_slice()), (b"zstd, gzip", zstd_then_gzip.as_slice()), (b"gzip, zstd", gzip_then_zstd.as_slice())] {
            let dec = ContentEncodingDecoder::from_header(hdr).unwrap();
            assert_eq!(codec_all(dec, wire).unwrap(), plain);

            // CodecBody integration
            let mut body = CodecBody::from_content_encoding(Full::new(wire), hdr).unwrap();
            let mut body_out = Vec::new();
            while let Some(frame) = body.next_frame().unwrap() {
                if let BodyFrame::Data(d) = frame {
                    body_out.extend_from_slice(&d);
                }
            }
            assert_eq!(body_out, plain);
        }

        #[cfg(feature = "std")]
        {
            use marbhttp_body::codec::CodecReader;
            use std::io::{Cursor, Read};

            for (hdr, wire) in [(b"zstd".as_slice(), zstd_inner.as_slice()), (b"zstd, gzip", zstd_then_gzip.as_slice()), (b"gzip, zstd", gzip_then_zstd.as_slice())] {
                let mut reader = CodecReader::from_content_encoding(Cursor::new(wire), hdr).unwrap();
                let mut out = Vec::new();
                reader.read_to_end(&mut out).unwrap();
                assert_eq!(out, plain);
            }
        }
    }

    #[test]
    fn compact_struct_size_max_block_size_enforcement_and_4stream_reuse() {
        // ZstdDecoder must keep a compact stack footprint (cold/large state lazily boxed).
        assert!(core::mem::size_of::<ZstdDecoder>() <= 64);

        // Compressed block with block_size > frame max_block_size must be rejected with InvalidData.
        let mut oversized_blk = ZSTD_MAGIC.to_vec();
        oversized_blk.push(0x20); // single_segment=1, 1-byte FCS
        oversized_blk.push(10); // FCS = 10 -> max_block_size = 10
        let fake_comp = [0u8; 12]; // block_size = 12 > 10
        push_block_header(&mut oversized_blk, true, 2, fake_comp.len());
        oversized_blk.extend_from_slice(&fake_comp);
        assert_eq!(codec_all(ZstdDecoder::new(), &oversized_blk), Err(CodecError::InvalidData));

        // 4-stream Huffman edge lengths (6, 7, 9, 13, 15, 32) + reuse across reset().
        let mut reusable = ZstdDecoder::new();
        for &n in &[6usize, 7, 9, 13, 15, 32] {
            let plain: Vec<u8> = (0..n).map(|i| (i & 3) as u8).collect();
            let q = n.div_ceil(4);
            let mut streams = Vec::new();
            for s in 0..4 {
                let start = (s * q).min(n);
                let end = if s == 3 { n } else { ((s + 1) * q).min(n) };
                let mut bw = RevBitWriter::new();
                for &b in &plain[start..end] {
                    bw.push_bits(u32::from(b), 2);
                }
                streams.push(bw.finish());
            }
            let mut huff = vec![130u8, 0x22, 0x20]; // 4-sym 2-bit direct weights
            huff.extend_from_slice(&(streams[0].len() as u16).to_le_bytes());
            huff.extend_from_slice(&(streams[1].len() as u16).to_le_bytes());
            huff.extend_from_slice(&(streams[2].len() as u16).to_le_bytes());
            for st in &streams {
                huff.extend_from_slice(st);
            }
            let lit_hdr = 2u32 | (1u32 << 2) | ((n as u32) << 4) | ((huff.len() as u32) << 14);
            let mut cblk = Vec::new();
            cblk.extend_from_slice(&lit_hdr.to_le_bytes()[..3]);
            cblk.extend_from_slice(&huff);
            cblk.push(0); // 0 sequences

            let mut frame = ZSTD_MAGIC.to_vec();
            frame.push(0x04); // window descriptor + checksum
            frame.push(0x00); // window = 1024
            push_block_header(&mut frame, true, 2, cblk.len());
            frame.extend_from_slice(&cblk);
            frame.extend_from_slice(&xxh64_u32(&plain).to_le_bytes());

            reusable.reset();
            assert_eq!(run_codec_chunked(&mut reusable, &frame, 7, 5).unwrap(), plain);
        }
    }
}
