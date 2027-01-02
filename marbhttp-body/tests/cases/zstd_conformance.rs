//! RFC 8878 Zstandard streaming decoder conformance, ring-window, and security tests.

#[cfg(feature = "alloc")]
extern crate alloc;

use marbhttp_body::codec::{ContentEncoding, DEFAULT_MAX_ZSTD_WINDOW_BYTES};

#[test]
fn zstd_content_encoding_and_defaults_no_std() {
    assert_eq!((DEFAULT_MAX_ZSTD_WINDOW_BYTES, ContentEncoding::Zstd.as_str(), ContentEncoding::Zstd.header_value()), (8 * 1024 * 1024, "zstd", Some("zstd")));
    for tok in [b"zstd", b"ZSTD", b"ZsTd"] {
        assert_eq!(ContentEncoding::from_token(tok), Ok(ContentEncoding::Zstd));
    }
}

#[cfg(feature = "zstd")]
mod alloc_zstd_tests {
    use alloc::vec;
    use alloc::vec::Vec;

    #[cfg(feature = "deflate")]
    use marbhttp_body::body::Full;
    #[cfg(feature = "deflate")]
    use marbhttp_body::codec::{parse_content_encoding, BoundedDecoder, CodecBody, ContentEncoding, ContentEncodingDecoder, DecompressionGuardConfig, GzipEncoder};
    use marbhttp_body::codec::{CodecError, StreamCodec, ZstdDecoder};

    #[cfg(feature = "deflate")]
    use crate::common::codec::drain_body_data;
    use crate::common::codec::{codec_all, run_codec_chunked};

    fn rle_seq_block(lits: &[u8], ll_sym: u8, of_sym: u8, of_extra: u32, ml_sym: u8) -> Vec<u8> {
        let mut blk = Vec::with_capacity(lits.len() + 10);
        blk.push((lits.len() as u8) << 3); // Raw literals
        blk.extend_from_slice(lits);
        blk.extend_from_slice(&[1, 0x54, ll_sym, of_sym, ml_sym]); // 1 seq; RLE, RLE, RLE
        let mut bw = RevBitWriter::new();
        if of_sym > 0 {
            bw.push_bits(of_extra, of_sym);
        }
        blk.extend_from_slice(&bw.finish());
        blk
    }

    const ZSTD_MAGIC: [u8; 4] = 0xFD2F_B528u32.to_le_bytes();

    // Reference XXH64 (seed = 0) for constructing RFC 8878 checksummed test frames.
    fn xxh64_u32(data: &[u8]) -> u32 {
        const P: [u64; 5] = [0x9E37_79B1_85EB_CA87, 0xC2B2_AE3D_27D4_EB4F, 0x1656_67B1_9E37_79F9, 0x85EB_CA77_C2B2_AE63, 0x27D4_EB2F_1656_67C5];
        let round = |acc: u64, x: u64| acc.wrapping_add(x.wrapping_mul(P[1])).rotate_left(31).wrapping_mul(P[0]);
        let merge = |acc: u64, v: u64| (acc ^ round(0, v)).wrapping_mul(P[0]).wrapping_add(P[3]);
        let (stripes, mut rem) = data.as_chunks::<32>();
        let mut h = if !stripes.is_empty() {
            let mut v = [P[0].wrapping_add(P[1]), P[1], 0u64, 0u64.wrapping_sub(P[0])];
            for s in stripes {
                for (lane, ch) in v.iter_mut().zip(s.as_chunks::<8>().0) {
                    *lane = round(*lane, u64::from_le_bytes(*ch));
                }
            }
            let acc = v[0].rotate_left(1).wrapping_add(v[1].rotate_left(7)).wrapping_add(v[2].rotate_left(12)).wrapping_add(v[3].rotate_left(18));
            v.into_iter().fold(acc, merge)
        } else {
            P[4]
        };
        h = h.wrapping_add(data.len() as u64);
        while let Some((ch, rest)) = rem.split_first_chunk::<8>() {
            h = (h ^ round(0, u64::from_le_bytes(*ch))).rotate_left(27).wrapping_mul(P[0]).wrapping_add(P[3]);
            rem = rest;
        }
        if let Some((ch, rest)) = rem.split_first_chunk::<4>() {
            h = (h ^ u64::from(u32::from_le_bytes(*ch)).wrapping_mul(P[0])).rotate_left(23).wrapping_mul(P[1]).wrapping_add(P[2]);
            rem = rest;
        }
        for &b in rem {
            h = (h ^ u64::from(b).wrapping_mul(P[4])).rotate_left(11).wrapping_mul(P[0]);
        }
        h = ((h ^ (h >> 33)).wrapping_mul(P[1]) ^ ((h ^ (h >> 33)).wrapping_mul(P[1]) >> 29)).wrapping_mul(P[2]);
        (h ^ (h >> 32)) as u32
    }

    fn push_block_header(dst: &mut Vec<u8>, last: bool, block_type: u8, size: usize) {
        let v = u32::from(last) | (u32::from(block_type) << 1) | ((size as u32) << 3);
        dst.extend_from_slice(&v.to_le_bytes()[..3]);
    }

    fn wrap_blocks(fhd: u8, hdr_extra: &[u8], blocks: &[(u8, &[u8])], checksum_of: Option<&[u8]>) -> Vec<u8> {
        let mut frame = ZSTD_MAGIC.to_vec();
        frame.push(fhd);
        frame.extend_from_slice(hdr_extra);
        for (i, &(btype, data)) in blocks.iter().enumerate() {
            push_block_header(&mut frame, i + 1 == blocks.len(), btype, data.len());
            frame.extend_from_slice(data);
        }
        if let Some(plain) = checksum_of {
            frame.extend_from_slice(&xxh64_u32(plain).to_le_bytes());
        }
        frame
    }

    fn assert_decodes_both(frame: &[u8], expected: &[u8]) {
        assert_eq!(codec_all(ZstdDecoder::new(), frame).unwrap(), expected);
        assert_eq!(run_codec_chunked(&mut ZstdDecoder::new(), frame, 1, 1).unwrap(), expected);
    }

    fn pack_4streams(streams: &[Vec<u8>]) -> Vec<u8> {
        let mut out = Vec::new();
        for s in &streams[..3] {
            out.extend_from_slice(&(s.len() as u16).to_le_bytes());
        }
        for s in streams {
            out.extend_from_slice(s);
        }
        out
    }

    fn lit_comp_block(lit_type: u32, size_fmt: u32, regen: usize, payload: &[u8]) -> Vec<u8> {
        let lhdr: u32 = lit_type | (size_fmt << 2) | ((regen as u32) << 4) | ((payload.len() as u32) << 14);
        let mut blk = lhdr.to_le_bytes()[..3].to_vec();
        blk.extend_from_slice(payload);
        blk.push(0); // 0 sequences
        blk
    }

    fn frame_raw(payload: &[u8], single_segment: bool, checksum: bool, wd: u8) -> Vec<u8> {
        let mut fhd = if checksum { 0x04 } else { 0 };
        let hdr_extra = if single_segment {
            fhd |= 0x20;
            if payload.len() <= 255 {
                vec![payload.len() as u8]
            } else if payload.len() <= 65535 + 256 {
                fhd |= 1 << 6;
                ((payload.len() - 256) as u16).to_le_bytes().to_vec()
            } else {
                fhd |= 2 << 6;
                (payload.len() as u32).to_le_bytes().to_vec()
            }
        } else {
            vec![wd]
        };
        let blocks: Vec<(u8, &[u8])> = if payload.is_empty() { vec![(0, b"")] } else { payload.chunks(1024).map(|ch| (0, ch)).collect() };
        wrap_blocks(fhd, &hdr_extra, &blocks, checksum.then_some(payload))
    }

    fn frame_rle(byte: u8, count: usize, checksum: bool) -> Vec<u8> {
        let mut out = [ZSTD_MAGIC.as_slice(), &[(if checksum { 0x04 } else { 0 }) | (2 << 6), 0x38], &(count as u32).to_le_bytes()].concat();
        let mut rem = count;
        loop {
            let take = rem.min(128 * 1024);
            rem -= take;
            push_block_header(&mut out, rem == 0, 1, take);
            out.push(byte);
            if rem == 0 {
                break;
            }
        }
        if checksum {
            out.extend_from_slice(&xxh64_u32(&vec![byte; count]).to_le_bytes());
        }
        out
    }

    fn skippable_frame(magic_low: u8, payload: &[u8]) -> Vec<u8> {
        [&(0x184D_2A50u32 | u32::from(magic_low & 0x0F)).to_le_bytes()[..], &(payload.len() as u32).to_le_bytes(), payload].concat()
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

    fn encode_fse_header(accuracy_log: u8, probs: &[i16]) -> Vec<u8> {
        let mut bw = crate::common::codec::LsbBitWriter::new();
        bw.put(u64::from(accuracy_log - 5), 4);
        let mut remaining = (1i32 << accuracy_log) + 1;
        let mut threshold = 1i32 << accuracy_log;
        let mut nb_bits = accuracy_log + 1;
        let mut i = 0usize;
        while i < probs.len() && remaining > 1 {
            let prob = probs[i];
            let count = (prob + 1) as u32;
            let max_small = (2 * threshold - 1 - remaining) as u32;
            if count < max_small {
                bw.put(u64::from(count), u32::from(nb_bits - 1));
            } else {
                let encoded = if count >= threshold as u32 { count + max_small } else { count };
                bw.put(u64::from(encoded), u32::from(nb_bits));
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
                    bw.put(chunk as u64, 2);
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
        // Block 1: Raw literals "ABCD", 1 sequence with RLE tables: LL=4, OF=2 (extra=3 -> offset=4), ML=5 (ml=8) -> "ABCDABCDABCD".
        let block1 = rle_seq_block(b"ABCD", 4, 2, 3, 5);

        // Block 2: RLE literals ('X' * 4), reuse ALL 3 RLE tables from Block 1 via Repeat mode (0xFC) -> "XXXXXXXXXXXX".
        let mut bw2 = RevBitWriter::new();
        bw2.push_bits(3, 2); // OF extra = 3 -> actual_offset = 4
        let block2 = [&[0x21, b'X', 1, 0xFC][..], &bw2.finish()].concat();

        // Block 3: Compressed block with num_seq = 0 (literals-only) + RLE literals of '!' * 2.
        let block3 = [(2 << 3) | 1, b'!', 0];

        let expected = b"ABCDABCDABCDXXXXXXXXXXXX!!";
        let frame = wrap_blocks(0x24, &[expected.len() as u8], &[(2, &block1), (2, &block2), (2, &block3)], Some(expected));
        assert_decodes_both(&frame, expected);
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
        let block1 = lit_comp_block(2, 0, 8, &[direct_tree.as_slice(), &hstream].concat());

        // Block 2: Treeless literals (3), 4-stream (size_format=1, 3-byte header), 16 bytes "AAAABBBBAAAABBBB"
        let lit2 = b"AAAABBBBAAAABBBB";
        let s_streams: Vec<Vec<u8>> = lit2
            .chunks(4)
            .map(|ch| {
                let mut bw = RevBitWriter::new();
                for &b in ch {
                    bw.push_bits(u32::from(b == b'B'), 1);
                }
                bw.finish()
            })
            .collect();
        let block2 = lit_comp_block(3, 1, lit2.len(), &pack_4streams(&s_streams));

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
        let block3 = lit_comp_block(2, 0, lit3.len(), &[fse_tree.as_slice(), &hstream3].concat());
        let expected = [b"ABBAABBA".as_slice(), lit2, lit3].concat();
        let frame = wrap_blocks(0x04, &[0x00], &[(2, &block1), (2, &block2), (2, &block3)], Some(&expected));
        assert_decodes_both(&frame, &expected);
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
        let b2 = rle_seq_block(b"a", 1, 0, 0, 0); // ll=1, off=1, ml=3 -> "aaaa"
        let b3 = rle_seq_block(b"b", 1, 1, 0, 0); // ll=1, off=4 (copies "aaa"), ml=3 -> "baaa"
        let b4 = rle_seq_block(b"", 0, 0, 0, 0); // ll=0, off=rep[1]=1 (copies "aaa"), ml=3 -> "aaa"
        let b5 = rle_seq_block(b"", 0, 1, 0, 0); // ll=0, off=rep[2]=8 (from "0123456789aaaabaaaaaa", 8 back is 'a','b','a'), ml=3 -> "aba"
        let b6 = rle_seq_block(b"", 0, 1, 1, 0); // ll=0, off=rep[0]-1=7 (7 back is 'a','a','a'), ml=3 -> "aaa"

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

        let mut expected = b"0123456789aaaabaaaaaa".to_vec();
        for (back, len) in [(8usize, 3usize), (7, 3)] {
            let s = expected.len() - back;
            expected.extend_from_within(s..s + len);
        }
        expected.extend_from_slice(b"WXYZ");
        let s7 = expected.len() - 8;
        expected.extend_from_within(s7..s7 + 4);

        let frame = wrap_blocks(0x24, &[expected.len() as u8], &[(0, b"0123456789"), (2, &b2), (2, &b3), (2, &b4), (2, &b5), (2, &b6), (2, &b7)], Some(&expected));
        assert_decodes_both(&frame, &expected);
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
        let frame = wrap_blocks(0x04, &[0x00], &[(2, &blk)], Some(expected));
        assert_decodes_both(&frame, expected);

        // Treeless literals without prior Huffman table -> InvalidData
        let tb = lit_comp_block(3, 0, 4, &[0x01]);
        assert_eq!(codec_all(ZstdDecoder::new(), &wrap_blocks(0x20, &[4], &[(2, &tb)], None)), Err(CodecError::InvalidData));

        // Repeat sequence table without prior FSE table -> InvalidData
        for mode in [0xC0u8, 0x30, 0x0C] {
            assert_eq!(codec_all(ZstdDecoder::new(), &wrap_blocks(0x20, &[4], &[(2, &[0x00, 1, mode, 0x01])], None)), Err(CodecError::InvalidData));
        }
    }

    #[test]
    fn circular_ring_window_wraparound_and_backref_bounds() {
        // Window_Size = 1024 (wd = 0x00). Emit 3072 bytes via Raw blocks + a Compressed block referencing 1024 bytes back.
        let raw_blks: Vec<Vec<u8>> = (0..3u8).map(|id| (0..1024usize).map(|i| id.wrapping_mul(37).wrapping_add((i & 0xFF) as u8)).collect()).collect();
        let mut expected: Vec<u8> = raw_blks.iter().flat_map(|b| b.iter().copied()).collect();
        let tail_start = expected.len() - 1024;
        expected.extend_from_within(tail_start..tail_start + 16);

        let cblk = rle_seq_block(b"", 0, 10, 3, 13); // offset_val = 1027 -> actual_offset = 1024
        let frame = wrap_blocks(0x04, &[0x00], &[(0, &raw_blks[0]), (0, &raw_blks[1]), (0, &raw_blks[2]), (2, &cblk)], Some(&expected));
        let dec = ZstdDecoder::with_max_window_bytes(1024);
        assert_eq!((dec.max_window_bytes(), codec_all(dec, &frame).unwrap()), (1024, expected));

        // Reference offset 1025 (> 1024 window_size) -> must be rejected with InvalidData.
        let bad_cblk = rle_seq_block(b"", 0, 10, 4, 13);
        let bad = wrap_blocks(0x04, &[0x00], &[(0, &raw_blks[0]), (0, &raw_blks[1]), (0, &raw_blks[2]), (2, &bad_cblk)], Some(b""));
        assert_eq!(codec_all(ZstdDecoder::with_max_window_bytes(1024), &bad), Err(CodecError::InvalidData));
    }

    #[test]
    fn prealloc_window_rejection_dict_rejection_checksum_trailing_eof_and_latching() {
        // 1. Oversized Window_Size (16 MiB > 8 MiB) rejected pre-alloc + latched until reset().
        let big_win = [ZSTD_MAGIC.as_slice(), &[0x00, 14 << 3]].concat();
        let mut dec = ZstdDecoder::new();
        assert_eq!((dec.process(&big_win, &mut [0u8; 64], true), dec.process(&frame_raw(b"ok", true, false, 0), &mut [0u8; 64], true)), (Err(CodecError::DecompressedTooLarge), Err(CodecError::DecompressedTooLarge)));
        dec.reset();
        assert_eq!(codec_all(dec, &frame_raw(b"ok", true, false, 0)).unwrap(), b"ok");

        // 2-4. Oversized single-segment FCS, external dict (1..=3), reserved bit, and unused bit rejected pre-alloc.
        let big_fcs = [ZSTD_MAGIC.as_slice(), &[0x20 | (2 << 6)], &(1u32 << 30).to_le_bytes()].concat();
        assert_eq!(ZstdDecoder::with_max_window_bytes(4096).process(&big_fcs, &mut [0u8; 64], true), Err(CodecError::DecompressedTooLarge));
        for (fhd, expected_err) in [(1u8, CodecError::UnsupportedMethod), (2, CodecError::UnsupportedMethod), (3, CodecError::UnsupportedMethod), (0x08, CodecError::UnsupportedMethod), (0x10, CodecError::InvalidData)] {
            assert_eq!(ZstdDecoder::new().process(&[ZSTD_MAGIC.as_slice(), &[fhd]].concat(), &mut [0u8; 64], true), Err(expected_err));
        }

        // 5. Checksum mismatch + latching.
        let mut bad_ck = frame_raw(b"checksum-test", true, true, 0);
        *bad_ck.last_mut().unwrap() ^= 0x01;
        let mut dec_ck = ZstdDecoder::new();
        assert_eq!((run_codec_chunked(&mut dec_ck, &bad_ck, 5, 5), dec_ck.process(b"", &mut [0u8; 8], true)), (Err(CodecError::ChecksumMismatch), Err(CodecError::ChecksumMismatch)));
        dec_ck.reset();
        assert_eq!(codec_all(dec_ck, &frame_raw(b"ok", true, true, 0)).unwrap(), b"ok");

        // 6-8. Trailing garbage, truncated skippable magic, every byte truncation, and FCS mismatch.
        let valid = frame_raw(b"clean", true, true, 0);
        for (tail, err) in [(b"!".as_slice(), CodecError::InvalidData), (b"GARB", CodecError::InvalidData), (&[0x58], CodecError::UnexpectedEof)] {
            assert_eq!(codec_all(ZstdDecoder::new(), &[valid.as_slice(), tail].concat()), Err(err));
        }
        for cut in 0..valid.len() {
            assert_eq!(codec_all(ZstdDecoder::new(), &valid[..cut]), Err(CodecError::UnexpectedEof));
        }
        let mut bad_fcs = frame_raw(b"hello", true, false, 0);
        bad_fcs[5] = 6;
        assert_eq!(codec_all(ZstdDecoder::new(), &bad_fcs), Err(CodecError::InvalidData));
    }

    #[cfg(feature = "deflate")]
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
            assert_eq!(drain_body_data(CodecBody::from_content_encoding(Full::new(wire), hdr).unwrap()).unwrap(), plain);

            #[cfg(feature = "std")]
            {
                use marbhttp_body::codec::CodecReader;
                use std::io::{Cursor, Read};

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
        let oversized_blk = wrap_blocks(0x20, &[10], &[(2, &[0u8; 12])], None);
        assert_eq!(codec_all(ZstdDecoder::new(), &oversized_blk), Err(CodecError::InvalidData));

        fn pack_4stream_2bit(plain: &[u8]) -> Vec<u8> {
            let q = plain.len().div_ceil(4);
            let streams: Vec<Vec<u8>> = (0..4)
                .map(|s| {
                    let (start, end) = ((s * q).min(plain.len()), if s == 3 { plain.len() } else { ((s + 1) * q).min(plain.len()) });
                    let mut bw = RevBitWriter::new();
                    for &b in &plain[start..end] {
                        bw.push_bits(u32::from(b), 2);
                    }
                    bw.finish()
                })
                .collect();
            pack_4streams(&streams)
        }

        // 4-stream Huffman edge lengths (6, 7, 9, 13, 15, 32) + reuse across reset().
        let mut reusable = ZstdDecoder::new();
        for &n in &[6usize, 7, 9, 13, 15, 32] {
            let plain: Vec<u8> = (0..n).map(|i| (i & 3) as u8).collect();
            let huff = [&[130u8, 0x22, 0x20][..], &pack_4stream_2bit(&plain)].concat();
            let cblk = lit_comp_block(2, 1, n, &huff);
            let frame = wrap_blocks(0x04, &[0x00], &[(2, &cblk)], Some(&plain));
            reusable.reset();
            assert_eq!(run_codec_chunked(&mut reusable, &frame, 7, 5).unwrap(), plain);
        }

        // Multi-block 4-stream Huffman (Compressed + Treeless) verified both contiguously and chunked.
        let blk_plain: Vec<u8> = (0..1024usize).map(|i| ((i * 7 + (i >> 3)) & 3) as u8).collect();
        let packed = pack_4stream_2bit(&blk_plain);
        let huff1 = [&[130u8, 0x22, 0x20][..], &packed].concat();
        let mk_blk4 = |lit_type: u32, payload: &[u8]| {
            let lhdr: u32 = lit_type | (2 << 2) | ((blk_plain.len() as u32) << 4) | ((payload.len() as u32) << 18);
            [lhdr.to_le_bytes().as_slice(), payload, &[0]].concat()
        };
        let (cblk1, cblk2) = (mk_blk4(2, &huff1), mk_blk4(3, &packed));
        let expected = [blk_plain.as_slice(), blk_plain.as_slice()].concat();
        let multi_frame = wrap_blocks(0x04, &[0x00], &[(2, &cblk1), (2, &cblk2)], Some(&expected));
        assert_eq!(codec_all(ZstdDecoder::new(), &multi_frame).unwrap(), expected);
        assert_eq!(run_codec_chunked(&mut ZstdDecoder::new(), &multi_frame, 19, 97).unwrap(), expected);
    }
}

#[cfg(feature = "zstd")]
#[test]
fn zstd_oneshot_256k_ratio_and_multiblock_decode() {
    use alloc::vec;
    use marbhttp_body::codec::{StreamCodec, ZstdDecoder, ZstdEncoder};

    let pattern = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nCache-Control: public, max-age=3600\r\n{\"status\":\"ok\",\"service\":\"marbhttp\",\"items\":[1,2,3,4,5,6,7,8]}\r\n";
    let mut raw = alloc::vec::Vec::with_capacity(256 * 1024);
    while raw.len() < 256 * 1024 {
        let take = (256 * 1024 - raw.len()).min(pattern.len());
        raw.extend_from_slice(&pattern[..take]);
    }
    let mut enc = ZstdEncoder::new();
    let mut compressed = vec![0u8; raw.len() + 4096];
    let ep = enc.process(&raw, &mut compressed, true).unwrap();
    assert!(ep.finished);
    assert_eq!(ep.consumed, raw.len());
    compressed.truncate(ep.produced);
    // Cross-block LZ77 history must keep 256 KiB repetitive payload tightly compressed (< 4% of raw).
    assert!(compressed.len() < raw.len() / 25, "expected strong 256 KiB Zstd oneshot compression ratio, got {} / {} bytes", compressed.len(), raw.len());

    let mut dec = ZstdDecoder::new();
    let mut decoded = vec![0u8; raw.len() + 64];
    let dp = dec.process(&compressed, &mut decoded, true).unwrap();
    assert!(dp.finished);
    assert_eq!(dp.consumed, compressed.len());
    assert_eq!(&decoded[..dp.produced], raw.as_slice());
}

#[cfg(feature = "zstd")]
#[test]
fn zstd_oneshot_no_fcs_decode_and_small_multichunk_streaming_encode() {
    use alloc::vec;
    use alloc::vec::Vec;
    use marbhttp_body::codec::{CodecError, CompressionLevel, StreamCodec, ZstdDecoder, ZstdEncoder};

    let pattern = b"{\"service\":\"marbhttp\",\"status\":\"ok\",\"path\":\"/v1/items\",\"items\":[1,2,3,4,5,6,7,8]}\n";
    let mut payload = Vec::with_capacity(8192);
    while payload.len() < 8192 {
        let take = (8192 - payload.len()).min(pattern.len());
        payload.extend_from_slice(&pattern[..take]);
    }

    // 1. Streaming-encoded frame WITHOUT Frame_Content_Size (8 KiB > 4 KiB default oneshot threshold -> streaming header without FCS).
    let mut enc_stream = ZstdEncoder::new().with_checksum(true);
    let mut wire_no_fcs = Vec::new();
    let mut out_tmp = [0u8; 4096];
    let p1 = enc_stream.process(&payload[..4096], &mut out_tmp, false).unwrap();
    assert_eq!(p1.consumed, 4096);
    wire_no_fcs.extend_from_slice(&out_tmp[..p1.produced]);
    let p2 = enc_stream.process(&payload[4096..], &mut out_tmp, false).unwrap();
    assert_eq!(p2.consumed, 4096);
    wire_no_fcs.extend_from_slice(&out_tmp[..p2.produced]);
    loop {
        let pf = enc_stream.process(&[], &mut out_tmp, true).unwrap();
        wire_no_fcs.extend_from_slice(&out_tmp[..pf.produced]);
        if pf.finished {
            break;
        }
    }
    // Verify the frame header indeed omits Frame_Content_Size (single_segment=0, fcs_flag=0).
    assert_eq!(wire_no_fcs[4] & 0xE0, 0x00, "expected streaming frame without Frame_Content_Size");

    // Decode on oneshot path (contiguous buffer with enough output room).
    let mut dec = ZstdDecoder::new();
    let mut out = vec![0u8; payload.len() + 64];
    let dp = dec.process(&wire_no_fcs, &mut out, true).unwrap();
    assert!(dp.finished && dp.consumed == wire_no_fcs.len());
    assert_eq!(&out[..dp.produced], payload.as_slice());

    // Small output buffer must fall back cleanly to streaming without error.
    let small_out = crate::common::codec::run_codec_chunked(&mut ZstdDecoder::new(), &wire_no_fcs, wire_no_fcs.len(), 256).unwrap();
    assert_eq!(small_out, payload);

    // Corrupted checksum on no-FCS oneshot frame must still return ChecksumMismatch.
    let mut bad_ck = wire_no_fcs.clone();
    *bad_ck.last_mut().unwrap() ^= 0xFF;
    assert_eq!(ZstdDecoder::new().process(&bad_ck, &mut out, true), Err(CodecError::ChecksumMismatch));

    // Truncated no-FCS frame must return UnexpectedEof.
    assert_eq!(crate::common::codec::run_codec_chunked(&mut ZstdDecoder::new(), &wire_no_fcs[..wire_no_fcs.len() - 2], wire_no_fcs.len(), out.len()), Err(CodecError::UnexpectedEof));

    // 2. Small multi-chunk streaming ZstdEncoder (2x2KiB) routes through inline oneshot path.
    let small_payload = &payload[..4096];
    for &(level, checksum) in &[(CompressionLevel::Fast, false), (CompressionLevel::Default, true), (CompressionLevel::None, true)] {
        let mut enc = ZstdEncoder::with_level(level).with_checksum(checksum);
        let mut wire = Vec::new();
        let mut scratch = [0u8; 8192];
        let c1 = enc.process(&small_payload[..2048], &mut scratch, false).unwrap();
        assert_eq!(c1.consumed, 2048);
        wire.extend_from_slice(&scratch[..c1.produced]);
        let c2 = enc.process(&small_payload[2048..], &mut scratch, false).unwrap();
        assert_eq!(c2.consumed, 2048);
        wire.extend_from_slice(&scratch[..c2.produced]);
        loop {
            let cf = enc.process(&[], &mut scratch, true).unwrap();
            wire.extend_from_slice(&scratch[..cf.produced]);
            if cf.finished {
                break;
            }
        }
        let dec_out = crate::common::codec::run_codec_chunked(&mut ZstdDecoder::new(), &wire, wire.len(), 8192).unwrap();
        assert_eq!(dec_out.as_slice(), small_payload);

        // Also verify small output buffer (64B) during multi-chunk oneshot finalization.
        let mut enc_small_out = ZstdEncoder::with_level(level).with_checksum(checksum);
        let mut tiny = [0u8; 64];
        let mut wire_tiny = Vec::new();
        let _ = enc_small_out.process(&small_payload[..2048], &mut tiny, false).unwrap();
        let _ = enc_small_out.process(&small_payload[2048..], &mut tiny, false).unwrap();
        loop {
            let cf = enc_small_out.process(&[], &mut tiny, true).unwrap();
            wire_tiny.extend_from_slice(&tiny[..cf.produced]);
            if cf.finished {
                break;
            }
        }
        assert_eq!(crate::common::codec::run_codec_chunked(&mut ZstdDecoder::new(), &wire_tiny, wire_tiny.len(), 8192).unwrap().as_slice(), small_payload);
    }

    // Content-size mismatch on deferred multi-chunk stream returns LengthMismatch.
    let mut enc_len = ZstdEncoder::new().with_content_size(100);
    let mut buf = [0u8; 256];
    let _ = enc_len.process(&small_payload[..64], &mut buf, false).unwrap();
    assert_eq!(enc_len.process(&[], &mut buf, true), Err(CodecError::LengthMismatch));

    // sync_flush mid-stream while deferred flushes cleanly and round-trips.
    let mut enc_sf = ZstdEncoder::new().with_checksum(true);
    let mut sf_wire = Vec::new();
    let _ = enc_sf.process(&small_payload[..1024], &mut out_tmp, false).unwrap();
    loop {
        let p = enc_sf.sync_flush(&mut out_tmp).unwrap();
        sf_wire.extend_from_slice(&out_tmp[..p.produced]);
        if p.finished {
            break;
        }
    }
    let _ = enc_sf.process(&small_payload[1024..2048], &mut out_tmp, false).unwrap();
    loop {
        let p = enc_sf.process(&[], &mut out_tmp, true).unwrap();
        sf_wire.extend_from_slice(&out_tmp[..p.produced]);
        if p.finished {
            break;
        }
    }
    assert_eq!(crate::common::codec::run_codec_chunked(&mut ZstdDecoder::new(), &sf_wire, sf_wire.len(), 4096).unwrap().as_slice(), &small_payload[..2048]);

    #[cfg(feature = "std")]
    {
        use marbhttp_body::codec::CodecWriter;
        use std::io::Write;
        let mut cw = CodecWriter::<_, _, 8192>::new(Vec::new(), ZstdEncoder::new().with_checksum(true));
        cw.write_all(&small_payload[..2048]).unwrap();
        cw.write_all(&small_payload[2048..]).unwrap();
        let wire = cw.finish().unwrap();
        let dec_out = crate::common::codec::run_codec_chunked(&mut ZstdDecoder::new(), &wire, wire.len(), 8192).unwrap();
        assert_eq!(dec_out.as_slice(), small_payload);
    }
}

#[cfg(feature = "zstd")]
#[test]
fn zstd_configurable_window_log_and_large_payload_ratio() {
    use alloc::format;
    use alloc::vec::Vec;
    use marbhttp_body::codec::{CompressionLevel, ZstdDecoder, ZstdEncoder};
    assert_eq!(ZstdEncoder::new().window_log(), 18);
    assert_eq!(ZstdEncoder::with_level(CompressionLevel::Best).window_log(), 22);
    assert_eq!(ZstdEncoder::new().with_window_log(4).window_log(), 10);
    assert_eq!(ZstdEncoder::new().with_window_log(30).window_log(), 23);

    // Roundtrip across RFC 8878 window_log values including min/default/high/max and adaptive FSE logs.
    let sample = b"{\"event\":\"metric\",\"host\":\"edge-01\",\"latency_ms\":12.5,\"tags\":[\"http\",\"zstd\"]}\n".repeat(120);
    for wl in [10u8, 12, 16, 18, 20, 22, 23] {
        let mut enc = ZstdEncoder::with_level(CompressionLevel::Best).with_window_log(wl).with_checksum(true);
        let wire = crate::common::codec::run_codec_chunked(&mut enc, &sample, 2048, 4096).unwrap();
        let plain = crate::common::codec::run_codec_chunked(&mut ZstdDecoder::new(), &wire, 1024, 4096).unwrap();
        assert_eq!(plain, sample, "zstd roundtrip failed for window_log={wl}");
    }

    // Large payload (> 512 KiB) with long-range repetition separated by > 256 KiB:
    // window_log=22 must beat window_log=18 significantly and roundtrip identically.
    let mut big = Vec::with_capacity(600 * 1024);
    let mut prng = 0xD1B5_4A32_D192_ED03u64;
    let mut block_a = Vec::with_capacity(128 * 1024);
    for i in 0..(128 * 1024 / 32) {
        prng = prng.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        let tag = format!("zrec-{i:06}-{prng:016x}\n");
        block_a.extend_from_slice(tag.as_bytes());
    }
    big.extend_from_slice(&block_a);
    for i in 0..(300 * 1024 / 29) {
        prng = prng.wrapping_mul(6364136223846793005).wrapping_add(1);
        let tag = format!("zfill-{i:05}-{prng:016x}\n");
        big.extend_from_slice(tag.as_bytes());
    }
    big.extend_from_slice(&block_a);

    let wire_w18 = crate::common::codec::run_codec_chunked(&mut ZstdEncoder::with_level(CompressionLevel::Default).with_window_log(18).with_checksum(true), &big, 65536, 65536).unwrap();
    let wire_w22 = crate::common::codec::run_codec_chunked(&mut ZstdEncoder::with_level(CompressionLevel::Default).with_window_log(22).with_checksum(true), &big, 65536, 65536).unwrap();
    assert!(wire_w22.len() + 32_768 < wire_w18.len(), "expected window_log=22 ({}) to beat window_log=18 ({}) by >32 KiB", wire_w22.len(), wire_w18.len());
    let dec = crate::common::codec::run_codec_chunked(&mut ZstdDecoder::new(), &wire_w22, 65536, 65536).unwrap();
    assert_eq!(dec, big);
}

#[cfg(feature = "zstd")]
#[test]
fn zstd_large_window_log_and_ldm_parity() {
    use alloc::format;
    use alloc::vec::Vec;
    use marbhttp_body::codec::{CompressionLevel, ZstdDecoder, ZstdEncoder};

    assert_eq!(ZstdEncoder::new().with_large_window_log(4).window_log(), 10);
    assert_eq!(ZstdEncoder::new().with_large_window_log(27).window_log(), 27);
    assert_eq!(ZstdEncoder::new().with_large_window_log(31).window_log(), 27);
    assert!(!ZstdEncoder::new().long_distance_matching());
    assert!(ZstdEncoder::new().with_long_distance_matching(true).long_distance_matching());

    // Payload with two identical 128 KiB blocks separated by 600 KiB of distinct filler (> 256 KiB default window).
    let mut prng = 0xA5A5_5A5A_1234_5678u64;
    let mut block = Vec::with_capacity(128 * 1024);
    for i in 0..(128 * 1024 / 32) {
        prng = prng.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        block.extend_from_slice(format!("ldm-{i:06}-{prng:016x}\n").as_bytes());
    }
    let mut big = Vec::with_capacity(900 * 1024);
    big.extend_from_slice(&block);
    for i in 0..(600 * 1024 / 29) {
        prng = prng.wrapping_mul(6364136223846793005).wrapping_add(1);
        big.extend_from_slice(format!("pad-{i:06}-{prng:016x}\n").as_bytes());
    }
    big.extend_from_slice(&block);

    let wire_w18 = crate::common::codec::run_codec_chunked(&mut ZstdEncoder::with_level(CompressionLevel::Default).with_window_log(18), &big, 65536, 65536).unwrap();
    let wire_ldm = crate::common::codec::run_codec_chunked(&mut ZstdEncoder::with_level(CompressionLevel::Default).with_large_window_log(24).with_long_distance_matching(true), &big, 65536, 65536).unwrap();
    assert!(wire_ldm.len() + 32_768 < wire_w18.len(), "expected large-window LDM ({}) to beat window_log=18 ({}) by >32 KiB", wire_ldm.len(), wire_w18.len());
    let dec = crate::common::codec::run_codec_chunked(&mut ZstdDecoder::with_max_window_bytes(16 * 1024 * 1024), &wire_ldm, 65536, 65536).unwrap();
    assert_eq!(dec, big);

    // Best level (>= 9, 2-position lazy match lookahead) roundtrip.
    let sample = b"{\"service\":\"edge\",\"status\":200,\"headers\":{\"content-type\":\"application/json\"},\"ok\":true}\n".repeat(120);
    let wire_best = crate::common::codec::run_codec_chunked(&mut ZstdEncoder::with_level(CompressionLevel::Best), &sample, 4096, 4096).unwrap();
    let dec_best = crate::common::codec::run_codec_chunked(&mut ZstdDecoder::new(), &wire_best, 4096, 4096).unwrap();
    assert_eq!(dec_best, sample);
}
