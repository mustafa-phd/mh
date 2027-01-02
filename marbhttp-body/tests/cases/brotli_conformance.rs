//! Conformance and regression tests for RFC 7932 Brotli encoder and decoder optimizations:
//! 1. One-shot encoder zero-alloc reuse across `reset()`, flat `BrotliHuffScratch`, and sparse frequency clearing.
//! 2. Decoder `scratch_cl_tree` reuse across complex trees and `reset()`.
//! 3. Decoder `single_sym` `slice::fill` fast path and 4-symbol batched literal decoding with scalar tail / `NeedMore` / `InvalidData`.
//! 4. Decoder hoisted `update_prev` across single-tree to multi-tree meta-block boundaries and all loop exit paths.

#[cfg(feature = "alloc")]
extern crate alloc;

#[cfg(feature = "alloc")]
mod alloc_brotli_tests {
    use crate::common::codec::lcg_bytes;
    use alloc::vec;
    use alloc::vec::Vec;
    use marbhttp_body::codec::{BrotliDecoder, BrotliEncoder, CodecError, CompressionLevel, StreamCodec};

    use crate::common::codec::LsbBitWriter as BitWriter;

    fn make_realistic_json(target_len: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(target_len + 128);
        out.extend_from_slice(b"{\"items\":[");
        let mut id = 0u32;
        while out.len() < target_len {
            if id > 0 {
                out.push(b',');
            }
            let row = alloc::format!(
                "{{\"id\":{},\"name\":\"service-{}\",\"status\":\"{}\",\"latency_ms\":{},\"region\":\"us-west-{}\"}}",
                id,
                id % 17,
                if id.is_multiple_of(5) { "degraded" } else { "healthy" },
                (id * 37) % 250,
                id % 4
            );
            out.extend_from_slice(row.as_bytes());
            id += 1;
        }
        out.truncate(target_len);
        out
    }

    fn encode_oneshot(enc: &mut BrotliEncoder, input: &[u8]) -> Vec<u8> {
        let mut out = vec![0u8; input.len() + 64];
        let p = enc.process(input, &mut out, true).unwrap();
        assert_eq!(p.consumed, input.len());
        assert!(p.finished);
        assert!(enc.is_finished());
        out.truncate(p.produced);
        out
    }

    fn decode_all(dec: &mut BrotliDecoder, wire: &[u8], expected_len: usize) -> Vec<u8> {
        let mut out = vec![0u8; expected_len + 64];
        let p = dec.process(wire, &mut out, true).unwrap();
        assert_eq!(p.consumed, wire.len());
        assert!(p.finished);
        assert!(dec.is_finished());
        out.truncate(p.produced);
        out
    }

    #[test]
    fn brotli_struct_size_invariants_and_incompressible_oneshot() {
        assert!(core::mem::size_of::<BrotliEncoder>() <= 24);
        assert!(core::mem::size_of::<BrotliDecoder>() <= 64);

        let incomp = lcg_bytes(0xDEAD_BEEF_CAFE_BABE, 4096);
        let mut enc = BrotliEncoder::new();
        let wire = encode_oneshot(&mut enc, &incomp);
        assert_eq!(wire.len(), 4100);

        let mut dec = BrotliDecoder::new();
        assert_eq!(decode_all(&mut dec, &wire, incomp.len()), incomp);
    }

    #[test]
    fn brotli_oneshot_reuse_byte_identical_across_resets_and_modes() {
        let bodybench_4k = b"{\"status\":\"ok\",\"message\":\"hello brotli benchmark payload\"}".repeat(71)[..4096].to_vec();
        let real_4k = make_realistic_json(4096);
        let real_16k = make_realistic_json(16_384);
        let small = b"short brotli payload".to_vec();
        let empty = Vec::new();
        let incomp_4k = lcg_bytes(0x1234_5678_9ABC_DEF0, 4096);

        let payloads: [&[u8]; 6] = [&bodybench_4k, &real_4k, &real_16k, &small, &empty, &incomp_4k];

        let mut reused_enc = BrotliEncoder::new();
        let mut reused_dec = BrotliDecoder::new();

        for round in 0..3 {
            for &payload in &payloads {
                let mut fresh_enc = BrotliEncoder::new();
                let fresh_wire = encode_oneshot(&mut fresh_enc, payload);

                reused_enc.reset();
                let reused_wire = encode_oneshot(&mut reused_enc, payload);
                assert_eq!(reused_wire, fresh_wire, "round {round}, len={}", payload.len());

                reused_dec.reset();
                let plain = decode_all(&mut reused_dec, &reused_wire, payload.len());
                assert_eq!(plain, payload);
            }
        }

        // Streaming -> reset -> oneshot -> reset -> streaming must stay byte-identical.
        let mut stream_then_oneshot = BrotliEncoder::new();
        let streamed = crate::common::codec::run_codec_chunked(&mut stream_then_oneshot, &real_4k, 512, 256).unwrap();
        assert_eq!(crate::common::codec::codec_all(BrotliDecoder::new(), &streamed).unwrap(), real_4k);

        stream_then_oneshot.reset();
        let oneshot_after_stream = encode_oneshot(&mut stream_then_oneshot, &real_4k);
        let fresh_real_4k = encode_oneshot(&mut BrotliEncoder::new(), &real_4k);
        assert_eq!(oneshot_after_stream, fresh_real_4k);
    }

    #[test]
    fn brotli_sparse_freq_clear_on_early_fallback_and_minimal_literals() {
        // Construct a payload that has a few short matches (passes LZ77 bailout for < 256 bytes)
        // but high entropy overall so `emit_compressed_meta_from_cmds` builds trees and then
        // takes the early-fallback `out.buf.len() - out_start >= raw_len` return false path.
        let mut barely = lcg_bytes(0x9E37_79B9_7F4A_7C15, 220);
        // Inject one 4-byte repeat so `cmds` is non-empty and `end < 256`.
        let pattern = [barely[10], barely[11], barely[12], barely[13]];
        barely[100..104].copy_from_slice(&pattern);

        let all_same = vec![b'A'; 4096];
        let real_4k = make_realistic_json(4096);

        let mut enc = BrotliEncoder::new();
        let w_barely = encode_oneshot(&mut enc, &barely);
        assert_eq!(decode_all(&mut BrotliDecoder::new(), &w_barely, barely.len()), barely);

        // Immediately reuse after early fallback: stale `iac_freqs` or `dist_freqs` would corrupt output!
        enc.reset();
        let w_real_reused = encode_oneshot(&mut enc, &real_4k);
        let w_real_fresh = encode_oneshot(&mut BrotliEncoder::new(), &real_4k);
        assert_eq!(w_real_reused, w_real_fresh);
        assert_eq!(decode_all(&mut BrotliDecoder::new(), &w_real_reused, real_4k.len()), real_4k);

        // Reuse with single-byte repeated payload (minimal literals), then back to diverse literals.
        enc.reset();
        let w_same_reused = encode_oneshot(&mut enc, &all_same);
        let w_same_fresh = encode_oneshot(&mut BrotliEncoder::new(), &all_same);
        assert_eq!(w_same_reused, w_same_fresh);
        assert_eq!(decode_all(&mut BrotliDecoder::new(), &w_same_reused, all_same.len()), all_same);

        enc.reset();
        let w_real_again = encode_oneshot(&mut enc, &real_4k);
        assert_eq!(w_real_again, w_real_fresh);

        // Verify CompressionLevel::None still works after reset.
        let mut none_enc = BrotliEncoder::with_level(CompressionLevel::None);
        let w_none1 = encode_oneshot(&mut none_enc, &real_4k);
        none_enc.reset();
        let w_none2 = encode_oneshot(&mut none_enc, &real_4k);
        assert_eq!(w_none1, w_none2);
        assert_eq!(w_none1.len(), real_4k.len() + 4);
    }

    #[test]
    fn brotli_decoder_single_sym_fill_and_4sym_batched_streaming() {
        // 1. Hand-crafted RFC 7932 stream with single-symbol literal tree (`single_sym` `slice::fill` path):
        // WBITS=16 (0), ISLAST=1 (1), ISLASTEMPTY=0 (0), MNIBBLES=0 (00), MLEN=199 (200 bytes, 16 bits).
        // NBLTYPESL=1 (0), NBLTYPESI=1 (0), NBLTYPESD=1 (0), NPOSTFIX=0 (00), NDIRECT=0 (0000),
        // CMODE0=0 (00), NTREESL=1 (0), NTREESD=1 (0).
        // Literal tree: simple 1-sym (hskip=1 [01], nsym-1=0 [00], sym='Z' (0x5A) [8 bits]).
        // IAC tree: simple 1-sym (hskip=1 [01], nsym-1=0 [00], sym=16*8+... -> ins_code=16 -> base=130, extra=6 bits -> 130+70=200; group=7 => (7<<6)|(0<<3)|0 = 448; 10 bits).
        // Dist tree: simple 1-sym (hskip=1 [01], nsym-1=0 [00], sym=0 [6 bits]).
        // Command bits: ins_extra (6 bits = 70), copy_extra (0 bits for copy_code=0).
        let mut bw = BitWriter::new();
        bw.put(0, 1); // WBITS = 16
        bw.put(1, 1); // ISLAST = 1
        bw.put(0, 1); // ISLASTEMPTY = 0
        bw.put(0, 2); // MNIBBLES = 4
        bw.put(199, 16); // MLEN - 1 = 199 => 200 bytes
        bw.put(0, 3); // NBLTYPES L/I/D = 1
        bw.put(0, 8); // NPOSTFIX=0, NDIRECT=0, CMODE0=0
        bw.put(0, 2); // NTREESL=1, NTREESD=1
                      // Literal tree: simple 1-sym 'Z'
        bw.put_simple_1sym(u64::from(b'Z'), 8);
        // IAC tree: simple 1-sym 456 (ins_code=17: base 194 + 7 extra bits; copy_code=0: base 2 + 0 extra bits)
        bw.put_simple_1sym(456, 10);
        // Dist tree: simple 1-sym 0 (alphabet size = 16 + 0 + 48 = 64 => 6 bits)
        bw.put_simple_1sym(0, 6);
        // Command: ins_extra = 6 (7 bits) -> ins_len = 194 + 6 = 200; meta_rem hits 0 right after literals.
        bw.put(6, 7);
        let single_sym_wire = bw.finish();

        let expected = vec![b'Z'; 200];
        assert_eq!(decode_all(&mut BrotliDecoder::new(), &single_sym_wire, 200), expected);
        for &(in_chunk, out_chunk) in &[(1, 1), (1, 7), (3, 13), (2, 200)] {
            let mut dec = BrotliDecoder::new();
            let got = crate::common::codec::run_codec_chunked(&mut dec, &single_sym_wire, in_chunk, out_chunk).unwrap();
            assert_eq!(got, expected, "in={in_chunk}, out={out_chunk}");
        }

        // 2. 4-symbol batched literal decoding with small alphabet (sub.is_empty()) and odd run lengths.
        let mut small_alpha = Vec::new();
        let alphabet = b"abcdefgh01234567";
        let mut seed = 0x5555_AAAA_1111_2222u64;
        for _ in 0..2048 {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            small_alpha.push(alphabet[((seed >> 32) as usize) & 15]);
        }
        // Add a repeated block so the encoder emits a compressed meta-block with long literal runs + matches.
        let copy_block = small_alpha[..256].to_vec();
        small_alpha.extend_from_slice(&copy_block);

        let wire = encode_oneshot(&mut BrotliEncoder::new(), &small_alpha);
        for &(in_chunk, out_chunk) in &[(1, 1), (1, 5), (2, 3), (3, 7), (5, 11), (17, 64), (4096, 4096)] {
            let mut dec = BrotliDecoder::new();
            let got = crate::common::codec::run_codec_chunked(&mut dec, &wire, in_chunk, out_chunk).unwrap();
            assert_eq!(got, small_alpha, "4-sym batch chunking in={in_chunk}, out={out_chunk}");
        }

        // 3. Truncated compressed stream must return UnexpectedEof on EOF.
        let truncated = &wire[..wire.len() - 1];
        let err = crate::common::codec::codec_all(BrotliDecoder::new(), truncated).unwrap_err();
        assert_eq!(err, CodecError::UnexpectedEof);
    }

    #[test]
    fn brotli_decoder_scratch_cl_tree_reuse_and_1byte_header_streaming() {
        let payloads = [make_realistic_json(4096), make_realistic_json(8192), make_realistic_json(16_384)];
        let wires: Vec<Vec<u8>> = payloads.iter().map(|p| encode_oneshot(&mut BrotliEncoder::new(), p)).collect();

        let mut dec = BrotliDecoder::new();
        for (idx, (payload, wire)) in payloads.iter().zip(wires.iter()).enumerate() {
            dec.reset();
            // 1-byte input chunks force `NeedMore` pauses inside `ComplexClLens` and `ComplexSymLens`.
            let decoded = crate::common::codec::run_codec_chunked(&mut dec, wire, 1, 512).unwrap();
            assert_eq!(&decoded, payload, "payload {idx} 1-byte streaming");

            dec.reset();
            let decoded_fast = decode_all(&mut dec, wire, payload.len());
            assert_eq!(&decoded_fast, payload, "payload {idx} oneshot");
        }
    }

    #[test]
    fn brotli_decoder_hoisted_update_prev_single_to_multi_tree_metablock() {
        // Construct a 2-meta-block Brotli stream:
        // Meta-block 1 (ISLAST=0, single literal tree): emits 12 bytes: 8 literals "ABCDEFGH" + 4-byte copy at dist=4 ("EFGH").
        //   At the end of Meta-block 1, `prev2 = b'G' (0x47)` and `prev1 = b'H' (0x48)`.
        // Meta-block 2 (ISLAST=1, 2 literal trees with LSB6 context mode):
        //   In LSB6 mode, context = prev1 & 63.
        //   For prev1 = b'H' (0x48 = 72): 72 & 63 = 8 -> maps to tree 1 (emits 'X' = 0x58).
        //   Next prev1 = b'X' (0x58 = 88): 88 & 63 = 24 -> maps to tree 0 (emits 'Y' = 0x59).
        //   If `prev1` was NOT updated at the end of Meta-block 1 (e.g. stayed 0), context 0 would select tree 0 and emit 'Y' instead of 'X'!
        let mut bw = BitWriter::new();
        bw.put(0, 1); // WBITS = 16

        // --- Meta-block 1: ISLAST=0, 12 bytes, single literal tree ---
        bw.put(0, 1); // ISLAST = 0
        bw.put(0, 2); // MNIBBLES = 4
        bw.put(11, 16); // MLEN - 1 = 11 => 12 bytes
        bw.put(0, 1); // ISUNCOMPRESSED = 0
        bw.put(0, 3); // NBLTYPES L/I/D = 1
        bw.put(0, 8); // NPOSTFIX=0, NDIRECT=0, CMODE0=0 (LSB6)
        bw.put(0, 2); // NTREESL=1, NTREESD=1

        // Literal tree: complex 8-symbol tree for 'A'..'H' (0x41..=0x48), all length 3.
        // Build with simple 4-sym? We need 8 syms, or just 4 syms "EFGH" repeated!
        // Even simpler: use 4 syms 'E','F','G','H' (0x45..=0x48) with simple 4-sym tree_select=0 (all 2 bits):
        //   codes: 'E'=00, 'F'=10, 'G'=01, 'H'=11 (sorted: s0='E'->00, s1='F'->10, s2='G'->01, s3='H'->11 in LSB-first?
        //   Wait: in `build_simple_into` tree_select=0: fast=[s0, s2, s1, s3], so bits 00->s0='E', 01->s2='G', 10->s1='F', 11->s3='H').
        bw.put(1, 2); // hskip = 1 (simple)
        bw.put(3, 2); // nsym = 4
        bw.put(u64::from(b'E'), 8);
        bw.put(u64::from(b'F'), 8);
        bw.put(u64::from(b'G'), 8);
        bw.put(u64::from(b'H'), 8);
        bw.put(0, 1); // tree_select = 0 (all 2-bit codes)

        // IAC tree: simple 1-sym for ins=8, copy=4 with explicit distance:
        //   ins_code=7 (base=6, extra=1 bit -> +2 => 8), copy_code=2 (base=4, extra=0 bits -> 4).
        //   group=2 (ins_grp=0, copy_grp=0): iac = (2<<6) | (7<<3) | 2 = 128 + 56 + 2 = 186.
        bw.put(1, 2);
        bw.put(0, 2);
        bw.put(186, 10);

        // Dist tree: simple 1-sym for short code 0 (dist_ring[3] = 4!).
        bw.put(1, 2);
        bw.put(0, 2);
        bw.put(0, 6);

        // Command 1: ins_extra=1 (1 bit -> ins_len = 6 + 1? Wait: INSERT_BASE[7] = 8, INSERT_EXTRA[7] = 1 -> 8 + 0 = 8!).
        // Check INSERT_BASE: [0,1,2,3,4,5, 6(+1b), 8(+1b)] => ins_code=7 has base=8, extra=1 bit!
        bw.put(0, 1); // ins_extra = 0 => ins_len = 8
                      // 8 literals: "EFGHEFGH" -> 'E'(00), 'F'(10), 'G'(01), 'H'(11) twice
        for _ in 0..2 {
            bw.put(0b00, 2); // 'E'
            bw.put(0b10, 2); // 'F'
            bw.put(0b01, 2); // 'G'
            bw.put(0b11, 2); // 'H'
        }
        // Dist symbol = 0 (0 bits since single_sym), copies 4 bytes at dist=4 => "EFGH".
        // Total meta-block 1 output: "EFGHEFGHEFGH" (12 bytes), ending in prev2='G', prev1='H'.

        // --- Meta-block 2: ISLAST=1, 2 bytes, 2 literal trees, LSB6 context map ---
        bw.put(1, 1); // ISLAST = 1
        bw.put(0, 1); // ISLASTEMPTY = 0
        bw.put(0, 2); // MNIBBLES = 4
        bw.put(1, 16); // MLEN - 1 = 1 => 2 bytes
        bw.put(0, 3); // NBLTYPES L/I/D = 1
        bw.put(0, 8); // NPOSTFIX=0, NDIRECT=0, CMODE0=0 (LSB6)
                      // NTREESL = 2: bit 1 (not 1), nbits = 0 (3 bits) => 2
        bw.put(1, 1);
        bw.put(0, 3);
        // Context map for 64 entries with 2 trees:
        // use_rle = 0 (1 bit), tree = simple 2-sym {0, 1} (hskip=1, nsym-1=1, sym0=0 [1b], sym1=1 [1b])
        bw.put(0, 1); // use_rle = 0
        bw.put(1, 2); // simple
        bw.put(1, 2); // nsym = 2
        bw.put(0, 1); // sym 0
        bw.put(1, 1); // sym 1
                      // 64 entries: entry 8 = 1 (for prev1='H', 0x48 & 63 == 8), all others = 0
        for ctx in 0..64u32 {
            bw.put(u64::from(ctx == 8), 1);
        }
        bw.put(0, 1); // imtf = 0
                      // NTREESD = 1
        bw.put(0, 1);

        // Literal tree 0: simple 1-sym 'Y'
        bw.put_simple_1sym(u64::from(b'Y'), 8);
        // Literal tree 1: simple 1-sym 'X'
        bw.put_simple_1sym(u64::from(b'X'), 8);

        // IAC tree: simple 1-sym for ins=2, copy=2: group=2, ins_code=2, copy_code=0 => (2<<6)|(2<<3)|0 = 144
        bw.put_simple_1sym(144, 10);

        // Dist tree: simple 1-sym 0
        bw.put_simple_1sym(0, 6);
        // No extra bits needed; 2 literals consume meta_rem=2 and finish the stream!

        let wire = bw.finish();
        let expected = b"EFGHEFGHEFGHXY";

        assert_eq!(decode_all(&mut BrotliDecoder::new(), &wire, expected.len()), expected);
        // Test every output/input chunking combination to exercise output-full pauses on literals & copies and NeedMore!
        for &(in_chunk, out_chunk) in &[(1, 1), (1, 2), (1, 3), (1, 5), (2, 1), (3, 4), (64, 1), (64, 9), (64, 12)] {
            let mut dec = BrotliDecoder::new();
            let got = crate::common::codec::run_codec_chunked(&mut dec, &wire, in_chunk, out_chunk).unwrap();
            assert_eq!(got, expected, "multi-metablock prev1/prev2 in={in_chunk}, out={out_chunk}");
        }
    }

    #[test]
    fn brotli_3_and_4_symbol_simple_prefix_codes_and_oneshot_decoder_parity() {
        // 3-symbol alphabet (triggers RFC 7932 3-symbol simple prefix code)
        let mut p3 = Vec::with_capacity(1024);
        for _ in 0..128 {
            p3.extend_from_slice(b"aabacaba");
        }
        // 4-symbol balanced alphabet (triggers 4-symbol tree_select = 0)
        let mut p4_bal = Vec::with_capacity(1024);
        for _ in 0..128 {
            p4_bal.extend_from_slice(b"abcdacbd");
        }
        // 4-symbol skewed alphabet (triggers 4-symbol tree_select = 1: lens [1,2,3,3])
        let mut p4_skew = Vec::with_capacity(1024);
        for _ in 0..64 {
            p4_skew.extend_from_slice(b"aaaaaaaaaabbbbcde");
        }
        p4_skew.retain(|&b| b != b'e');

        let mut enc = BrotliEncoder::with_level(CompressionLevel::Default);
        let mut dec = BrotliDecoder::new();
        for (label, payload) in [("3-sym", p3.as_slice()), ("4-sym-bal", p4_bal.as_slice()), ("4-sym-skew", p4_skew.as_slice())] {
            enc.reset();
            let mut wire = vec![0u8; payload.len() + 256];
            let ep = enc.process(payload, &mut wire, true).unwrap();
            assert!(ep.finished && ep.consumed == payload.len(), "{label}");
            let wire = &wire[..ep.produced];
            assert!(wire.len() < payload.len() / 2, "{label} should compress well");

            // Oneshot decoder fast path
            dec.reset();
            let mut out = vec![0u8; payload.len() + 16];
            let dp = dec.process(wire, &mut out, true).unwrap();
            assert!(dp.finished && dp.consumed == wire.len(), "{label} oneshot");
            assert_eq!(&out[..dp.produced], payload, "{label} oneshot parity");

            // Small output buffer falls back cleanly from oneshot to streaming drive()
            let got_small = crate::common::codec::run_codec_chunked(&mut BrotliDecoder::new(), wire, wire.len(), 32).unwrap();
            assert_eq!(got_small.as_slice(), payload, "{label} small-out fallback");

            // 1-byte streaming parity
            let got_1b = crate::common::codec::run_codec_chunked(&mut BrotliDecoder::new(), wire, 1, 7).unwrap();
            assert_eq!(got_1b.as_slice(), payload, "{label} 1-byte streaming");
        }
    }

    #[test]
    fn brotli_small_multichunk_streaming_oneshot_and_codec_writer() {
        let pattern = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n{\"service\":\"marbhttp\",\"items\":[1,2,3,4,5,6,7,8]}\r\n";
        let mut payload = Vec::with_capacity(8192);
        while payload.len() < 8192 {
            let take = (8192 - payload.len()).min(pattern.len());
            payload.extend_from_slice(&pattern[..take]);
        }
        for &(len, level) in &[(0usize, CompressionLevel::Default), (16, CompressionLevel::Default), (4096, CompressionLevel::Fast), (4096, CompressionLevel::Default), (8192, CompressionLevel::Default)] {
            let data = &payload[..len];
            let mid = len / 2;
            let mut enc = BrotliEncoder::with_level(level);
            let mut scratch = [0u8; 8192 + 64];
            let mut wire = Vec::new();
            let p1 = enc.process(&data[..mid], &mut scratch, false).unwrap();
            assert_eq!(p1.consumed, mid);
            wire.extend_from_slice(&scratch[..p1.produced]);
            let p2 = enc.process(&data[mid..], &mut scratch, false).unwrap();
            assert_eq!(p2.consumed, len - mid);
            wire.extend_from_slice(&scratch[..p2.produced]);
            loop {
                let pf = enc.process(&[], &mut scratch, true).unwrap();
                wire.extend_from_slice(&scratch[..pf.produced]);
                if pf.finished {
                    break;
                }
            }
            let decoded = crate::common::codec::run_codec_chunked(&mut BrotliDecoder::new(), &wire, wire.len(), 8192).unwrap();
            assert_eq!(decoded.as_slice(), data);

            // Small output buffer (64B) during multi-chunk oneshot finalization.
            let mut enc_tiny = BrotliEncoder::with_level(level);
            let mut tiny = [0u8; 64];
            let mut wire_tiny = Vec::new();
            let _ = enc_tiny.process(&data[..mid], &mut tiny, false).unwrap();
            let _ = enc_tiny.process(&data[mid..], &mut tiny, false).unwrap();
            loop {
                let pf = enc_tiny.process(&[], &mut tiny, true).unwrap();
                wire_tiny.extend_from_slice(&tiny[..pf.produced]);
                if pf.finished {
                    break;
                }
            }
            let decoded_tiny = crate::common::codec::run_codec_chunked(&mut BrotliDecoder::new(), &wire_tiny, wire_tiny.len(), 8192).unwrap();
            assert_eq!(decoded_tiny.as_slice(), data);
        }

        #[cfg(feature = "std")]
        {
            use marbhttp_body::codec::CodecWriter;
            use std::io::Write;
            let mut cw = CodecWriter::<_, _, 8192>::new(Vec::new(), BrotliEncoder::new());
            cw.write_all(&payload[..2048]).unwrap();
            cw.write_all(&payload[2048..4096]).unwrap();
            let wire = cw.finish().unwrap();
            let decoded = crate::common::codec::run_codec_chunked(&mut BrotliDecoder::new(), &wire, wire.len(), 8192).unwrap();
            assert_eq!(decoded.as_slice(), &payload[..4096]);
        }
    }
}

#[test]
fn brotli_configurable_window_bits_and_large_payload_ratio() {
    use marbhttp_body::codec::{BrotliDecoder, BrotliEncoder, CompressionLevel};
    assert_eq!(BrotliEncoder::new().window_bits(), 18);
    assert_eq!(BrotliEncoder::with_level(CompressionLevel::Best).window_bits(), 22);
    assert_eq!(BrotliEncoder::new().with_window_bits(4).window_bits(), 10);
    assert_eq!(BrotliEncoder::new().with_window_bits(30).window_bits(), 24);

    // Roundtrip across RFC 7932 window_bits 10..=24 including every encoding form.
    let sample = b"{\"status\":\"ok\",\"items\":[{\"id\":1,\"name\":\"alpha\"},{\"id\":2,\"name\":\"beta\"}]}".repeat(64);
    for wb in 10u8..=24u8 {
        let mut enc = BrotliEncoder::with_level(CompressionLevel::Default).with_window_bits(wb);
        let wire = crate::common::codec::run_codec_chunked(&mut enc, &sample, 2048, 4096).unwrap();
        let plain = crate::common::codec::run_codec_chunked(&mut BrotliDecoder::new(), &wire, 1024, 4096).unwrap();
        assert_eq!(plain, sample, "brotli roundtrip failed for window_bits={wb}");
    }

    // Large payload (> 512 KiB) with long-range repetition separated by > 256 KiB:
    // window_bits=22 must beat window_bits=18 significantly and roundtrip identically.
    let mut big = Vec::with_capacity(600 * 1024);
    let mut prng = 0x9E37_79B9_7F4A_7C15u64;
    let mut block_a = Vec::with_capacity(128 * 1024);
    for i in 0..(128 * 1024 / 32) {
        prng = prng.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        let tag = format!("record-{i:05}-{prng:016x}\n");
        block_a.extend_from_slice(tag.as_bytes());
    }
    big.extend_from_slice(&block_a);
    // Insert 300 KiB of distinct filler (> 256 KiB window_bits=18 ceiling) before repeating block_a.
    for i in 0..(300 * 1024 / 30) {
        prng = prng.wrapping_mul(6364136223846793005).wrapping_add(1);
        let tag = format!("filler-{i:05}-{prng:016x}\n");
        big.extend_from_slice(tag.as_bytes());
    }
    big.extend_from_slice(&block_a);

    let wire_w18 = crate::common::codec::run_codec_chunked(&mut BrotliEncoder::with_level(CompressionLevel::Default).with_window_bits(18), &big, 65536, 65536).unwrap();
    let wire_w22 = crate::common::codec::run_codec_chunked(&mut BrotliEncoder::with_level(CompressionLevel::Default).with_window_bits(22), &big, 65536, 65536).unwrap();
    assert!(wire_w22.len() + 32_768 < wire_w18.len(), "expected window_bits=22 ({}) to beat window_bits=18 ({}) by >32 KiB", wire_w22.len(), wire_w18.len());
    let dec = crate::common::codec::run_codec_chunked(&mut BrotliDecoder::new(), &wire_w22, 65536, 65536).unwrap();
    assert_eq!(dec, big);
}

#[test]
fn brotli_ndirect_multiblock_4tree_and_static_dict_transforms() {
    use marbhttp_body::codec::{BrotliDecoder, BrotliEncoder, CompressionLevel};

    // 1. Heterogeneous 24 KiB payload: 12 KiB structured HTML/English text + 12 KiB pseudo-random binary.
    // Exercises multi-block splitting, 4-tree UTF-8 context clustering, NDIRECT=15, and static dictionary transforms.
    let mut mixed = Vec::with_capacity(24 * 1024);
    let text_chunk = b"<div class=\"article\">The quick brown fox jumped over the lazy dog. This is a helpful and colorful example from example.com/about with STATUS=\"OK\" and VALUES='12345'.\n</div>";
    while mixed.len() < 12 * 1024 {
        mixed.extend_from_slice(text_chunk);
    }
    mixed.truncate(12 * 1024);
    let mut prng = 0x517C_C1B7_2722_0A95u64;
    for _ in 0..(12 * 1024) {
        prng = prng.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        mixed.push((prng >> 56) as u8);
    }
    let wire_fast = crate::common::codec::run_codec_chunked(&mut BrotliEncoder::with_level(CompressionLevel::Fast), &mixed, 32768, 32768).unwrap();
    let wire_best = crate::common::codec::run_codec_chunked(&mut BrotliEncoder::with_level(CompressionLevel::Best), &mixed, 32768, 32768).unwrap();
    assert!(wire_best.len() < wire_fast.len(), "expected Best ({}) < Fast ({}) on heterogeneous payload", wire_best.len(), wire_fast.len());
    let dec = crate::common::codec::run_codec_chunked(&mut BrotliDecoder::new(), &wire_best, 4096, 4096).unwrap();
    assert_eq!(dec, mixed);

    // 2. Short-distance (1..=15) pattern exercising NDIRECT=15 direct distance codes at level >= 6.
    let mut short_dist = Vec::with_capacity(8192);
    for i in 0..512u32 {
        let pat = [b'a' + (i % 7) as u8, b'0' + (i % 5) as u8, b'-', b'x'];
        short_dist.extend_from_slice(&pat);
        short_dist.extend_from_slice(&pat);
        short_dist.push(b',');
        short_dist.extend_from_slice(&pat);
        short_dist.extend_from_slice(b";\n");
    }
    for lvl in [CompressionLevel::Default, CompressionLevel::Best] {
        let wire = crate::common::codec::run_codec_chunked(&mut BrotliEncoder::with_level(lvl), &short_dist, 4096, 4096).unwrap();
        let plain = crate::common::codec::run_codec_chunked(&mut BrotliDecoder::new(), &wire, 1024, 4096).unwrap();
        assert_eq!(plain, short_dist, "brotli roundtrip failed for {lvl:?}");
    }
}
