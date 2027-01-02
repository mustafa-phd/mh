extern crate alloc;

use alloc::vec::Vec;

use crate::common::codec::{codec_all, run_codec_chunked};
use marbhttp_body::codec::{CodecError, CompressionLevel, StreamCodec, ZstdDecoder, ZstdDecoderDictionary, ZstdEncoder, ZstdEncoderDictionary, DEFAULT_MAX_ZSTD_DICT_BYTES};

const ZSTD_MAGIC: u32 = 0xFD2F_B528;
const ZSTD_DICT_MAGIC: u32 = 0xEC30_A437;

/// Builds a valid minimal RFC 8878 §5 formatted dictionary:
/// - Magic `0xEC30A437`
/// - `dict_id` (u32 LE)
/// - Direct Huffman tree: 2 symbols (0x00 and 0x01? No: symbols 'a'..'d' or direct 2-symbol tree covering 0x00 and 0x01, weight 1 each -> header 128 -> 1 weight byte 0x10 -> sym0=1, sym1=1)
/// - OF FSE table: accuracy_log=5, sym 0 prob=32 (valid minimal FSE header)
/// - ML FSE table: accuracy_log=5, sym 0 prob=32
/// - LL FSE table: accuracy_log=5, sym 0 prob=32
/// - Repeat offsets `[r0, r1, r2]`
/// - Content bytes
fn build_formatted_dict(dict_id: u32, rep: [u32; 3], content: &[u8]) -> Vec<u8> {
    // Minimal valid FSE table header (accuracy_log = 5 -> header_bits = 0):
    // remaining starts at 33 (1<<5 + 1), threshold = 32, nb_bits = 6.
    // sym 0 count = 33 (prob = 32) -> small = 33 >= max_small(31), so 6-bit val = 33 + 31?
    // Wait: in read_fse_header:
    //   threshold = 32, remaining = 33, max_small = 2*32 - 1 - 33 = 30.
    //   If we want count = 33 (prob = 32 -> remaining becomes 1):
    //   small = val & 31. For count = 33 >= threshold(32), val = count + max_small = 33 + 30 = 63 (6 bits: 0b111111).
    //   Wait: small = 63 & 31 = 31 >= 30, so read 6 bits = 63 >= 32 -> val -= 30 -> 33 -> prob = 32 -> remaining = 1!
    //   Bit layout (LSB-first): bits 0..3 = 0 (accuracy_log=5), bits 4..9 = 63 (0b111111) -> 10 bits -> 2 bytes: [0xF0, 0x03].
    let single_sym0_fse: &[u8] = &[0xF0, 0x03];

    // Direct Huffman tree description for 2 symbols (sym 0 weight=1, sym 1 inferred weight=1):
    // header_byte = 128 -> num_weights = 128 - 127 = 1, 1 byte = 0x10 (high nibble = 1).
    // Wait: let's make symbols b'A' (65) and b'B' (66) have weight 1 so we can also decode treeless literals b"ABAB"!
    // header_byte = 127 + 66 = 193 -> 66 weights (indices 0..65), 33 bytes:
    // indices 0..64 = 0, index 65 ('A') = 1 -> byte 32 (indices 64,65) = 0x01; last symbol (index 66 = 'B') inferred weight = 1!
    let mut huff_desc = Vec::with_capacity(34);
    huff_desc.push(127 + 66);
    huff_desc.resize(1 + 33, 0);
    huff_desc[33] = 0x01; // index 65 ('A') has weight 1 (low nibble of byte 32)

    let mut dict = Vec::new();
    dict.extend_from_slice(&ZSTD_DICT_MAGIC.to_le_bytes());
    dict.extend_from_slice(&dict_id.to_le_bytes());
    dict.extend_from_slice(&huff_desc);
    dict.extend_from_slice(single_sym0_fse); // OF
    dict.extend_from_slice(single_sym0_fse); // ML
    dict.extend_from_slice(single_sym0_fse); // LL
    for r in rep {
        dict.extend_from_slice(&r.to_le_bytes());
    }
    dict.extend_from_slice(content);
    dict
}

#[test]
fn zstd_struct_size_invariants() {
    assert!(core::mem::size_of::<ZstdDecoder>() <= 64);
    assert!(core::mem::size_of::<ZstdEncoder>() <= 32);
}

#[test]
fn zstd_raw_dictionary_roundtrip_compression_and_reset() {
    let dict_bytes = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nCache-Control: public, max-age=3600\r\nX-Service-Region: us-west-2\r\n{\"status\":\"ok\",\"version\":\"1.2.3\",\"items\":[";
    let payload = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nCache-Control: public, max-age=3600\r\n{\"status\":\"ok\",\"version\":\"1.2.3\",\"items\":[42]}";

    let enc_dict = ZstdEncoderDictionary::from_raw(dict_bytes).unwrap();
    let dec_dict = ZstdDecoderDictionary::from_raw(dict_bytes).unwrap();
    assert_eq!(enc_dict.dict_id(), None);
    assert_eq!(dec_dict.dict_id(), None);
    assert!(!dec_dict.is_formatted());

    // Compress with dictionary vs without dictionary
    let mut enc_with = ZstdEncoder::with_level(CompressionLevel::Default).with_dictionary(enc_dict.clone()).with_content_size(payload.len() as u64);
    let wire_with = run_codec_chunked(&mut enc_with, payload, 19, 13).unwrap();

    let mut enc_plain = ZstdEncoder::with_level(CompressionLevel::Default).with_content_size(payload.len() as u64);
    let wire_plain = run_codec_chunked(&mut enc_plain, payload, 19, 13).unwrap();
    assert!(wire_with.len() < wire_plain.len(), "dictionary should compress better: {} vs {}", wire_with.len(), wire_plain.len());

    // Decode with dictionary (streaming small chunks)
    let mut dec = ZstdDecoder::with_dictionary(dec_dict.clone());
    let decoded = run_codec_chunked(&mut dec, &wire_with, 7, 11).unwrap();
    assert_eq!(decoded, payload);

    // Reset both encoder and decoder and verify attached dictionaries are retained
    enc_with.reset();
    dec.reset();
    assert!(enc_with.dictionary().is_some());
    assert!(dec.dictionary().is_some());

    let wire2 = run_codec_chunked(&mut enc_with, payload, 64, 64).unwrap();
    let decoded2 = run_codec_chunked(&mut dec, &wire2, 5, 5).unwrap();
    assert_eq!(decoded2, payload);

    // Multi-frame stream with raw dictionary
    let mut multi_wire = wire_with.clone();
    multi_wire.extend_from_slice(&wire2);
    dec.reset();
    let multi_decoded = run_codec_chunked(&mut dec, &multi_wire, 13, 17).unwrap();
    assert_eq!(multi_decoded, [payload.as_slice(), payload.as_slice()].concat());
}

#[test]
fn zstd_formatted_dictionary_1_2_4_byte_ids_and_checksums() {
    let content = b"marbhttp-zstd-formatted-dictionary-history-prefix-0123456789abcdef-repeat-token-alpha-beta-gamma";
    let payload = b"marbhttp-zstd-formatted-dictionary-history-prefix-0123456789abcdef-custom-suffix-repeat-token-alpha-beta-gamma";

    for &dict_id in &[0x2Au32, 0x1234u32, 0xDEAD_BEEFu32] {
        let dict_bytes = build_formatted_dict(dict_id, [1, 4, 8], content);
        let enc_dict = ZstdEncoderDictionary::new(&dict_bytes).unwrap();
        let dec_dict = ZstdDecoderDictionary::new(&dict_bytes).unwrap();
        assert_eq!(enc_dict.dict_id(), Some(dict_id));
        assert_eq!(dec_dict.dict_id(), Some(dict_id));
        assert!(dec_dict.is_formatted());

        for &(checksum, with_fcs) in &[(true, true), (true, false), (false, true), (false, false)] {
            let mut enc = ZstdEncoder::new().with_checksum(checksum).with_dictionary(enc_dict.clone());
            if with_fcs {
                enc = enc.with_content_size(payload.len() as u64);
            }
            let wire = run_codec_chunked(&mut enc, payload, 23, 19).unwrap();

            // Verify Dictionary_ID_Flag is set in frame header descriptor
            let expected_flag = if dict_id <= 0xFF {
                1
            } else if dict_id <= 0xFFFF {
                2
            } else {
                3
            };
            assert_eq!(wire[4] & 0x03, expected_flag);

            let mut dec = ZstdDecoder::with_dictionary(dec_dict.clone());
            let decoded = run_codec_chunked(&mut dec, &wire, 9, 13).unwrap();
            assert_eq!(decoded, payload);

            // Missing dictionary must error
            let mut dec_no_dict = ZstdDecoder::new();
            assert_eq!(run_codec_chunked(&mut dec_no_dict, &wire, 64, 256), Err(CodecError::UnsupportedMethod));

            // Mismatched Dictionary_ID must error
            let wrong_dict_bytes = build_formatted_dict(dict_id.wrapping_add(1).max(1), [1, 4, 8], content);
            let wrong_dict = ZstdDecoderDictionary::from_formatted(&wrong_dict_bytes).unwrap();
            let mut dec_wrong = ZstdDecoder::with_dictionary(wrong_dict);
            assert_eq!(run_codec_chunked(&mut dec_wrong, &wire, 64, 256), Err(CodecError::InvalidData));
        }
    }
}

#[test]
fn zstd_formatted_dictionary_treeless_huffman_and_repeat_fse_first_block() {
    // Build a formatted dictionary with Huffman tree for 'A' (code 0, 1 bit) and 'B' (code 1, 1 bit),
    // OF/ML/LL FSE tables all mapping to symbol 0, and custom repeat offsets [12, 6, 3].
    let content = b"HELLO_WORLD!"; // len = 12, so rep[0] = 12 points to 'H'
    let dict_id = 0x1020_3040u32;
    let dict_bytes = build_formatted_dict(dict_id, [12, 6, 3], content);
    let dec_dict = ZstdDecoderDictionary::from_formatted(&dict_bytes).unwrap();

    // Handcraft a zstd frame referencing dict_id with ONE compressed block whose:
    // - Literals section uses Treeless Huffman (lit_type = 3, single stream, regen_size = 4, comp_size = 1)
    //   decoding 4 literals: 'A' (bit 0), 'B' (bit 1), 'A' (bit 0), 'B' (bit 1) -> "ABAB".
    //   In RevBitReader (MSB-first after sentinel bit):
    //   byte = 0b0001_0101 -> sentinel at bit 4 (leading_zeros=3, rem_in_last=4): bits read = 0, 1, 0, 1 -> A, B, A, B!
    // - Sequences section: 1 sequence, Symbol_Compression_Modes = 0xFC (Repeat for LL=3, OF=3, ML=3!)
    //   With OF=sym0 (nb=0, offset_val=1 -> with ll=0, offset_val=1 means rep[1]=6!),
    //   ML=sym0 (ml=3), LL=sym0 (ll=0):
    //   Wait: initial states are 5 bits each (all 0) -> 15 bits + sentinel = 16 bits = [0x00, 0x80].
    //   Sequence emits ll=0 literals, then copies ml=3 bytes from offset rep[1]=6 -> "WORLD!"[0..3] = "WOR",
    //   followed by the 4 trailing literals "ABAB" -> total output = "WORABAB" (7 bytes)!
    let mut frame = Vec::new();
    frame.extend_from_slice(&ZSTD_MAGIC.to_le_bytes());
    // FHD: Single_Segment=0, FCS_Flag=2 (4-byte FCS), DID_Flag=3 (4-byte dict_id)
    frame.push(0x80 | 0x03);
    frame.push(0x00); // Window_Descriptor = 0 -> 1024-byte window
    frame.extend_from_slice(&dict_id.to_le_bytes());
    frame.extend_from_slice(&7u32.to_le_bytes()); // FCS = 7 bytes

    let mut block = Vec::new();
    // Literals header: lit_type=3 (Treeless), size_format=0 (1 stream, 10-bit regen + 10-bit comp)
    // v = 3 | (4 << 4) | (1 << 14) = 0x4043 -> 3 LE bytes
    let lh: u32 = 3 | (4 << 4) | (1 << 14);
    block.push((lh & 0xFF) as u8);
    block.push(((lh >> 8) & 0xFF) as u8);
    block.push(((lh >> 16) & 0xFF) as u8);
    block.push(0b0001_0101); // 4 Huffman bits: 0, 1, 0, 1 -> "ABAB"

    // Sequences section:
    block.push(1); // num_seq = 1
    block.push(0xFC); // LL=Repeat(3), OF=Repeat(3), ML=Repeat(3), reserved=0
                      // Bitstream: 5 bits LL=0, 5 bits OF=0, 5 bits ML=0, then sentinel 1 at bit 15 -> [0x00, 0x80]
    block.extend_from_slice(&[0x00, 0x80]);

    let bh: u32 = 1 | (2 << 1) | ((block.len() as u32) << 3);
    frame.extend_from_slice(&bh.to_le_bytes()[..3]);
    frame.extend_from_slice(&block);

    let mut dec = ZstdDecoder::with_dictionary(dec_dict);
    let out = run_codec_chunked(&mut dec, &frame, 5, 3).unwrap();
    assert_eq!(out, b"WORABAB");
}

#[test]
fn zstd_dictionary_bounds_and_validation_errors() {
    assert_eq!(DEFAULT_MAX_ZSTD_DICT_BYTES, 8 * 1024 * 1024);

    // Oversized dictionary rejected at construction
    assert_eq!(ZstdDecoderDictionary::with_max_size(&[0u8; 32], 16).unwrap_err(), CodecError::DecompressedTooLarge);
    assert_eq!(ZstdEncoderDictionary::with_max_size(&[0u8; 32], 16).unwrap_err(), CodecError::DecompressedTooLarge);

    // Dictionary content exceeding decoder max_window_bytes rejected on decode
    let dict = ZstdDecoderDictionary::from_raw(&[b'x'; 256]).unwrap();
    let enc_dict = ZstdEncoderDictionary::from_raw(&[b'x'; 256]).unwrap();
    let wire = codec_all(ZstdEncoder::new().with_dictionary(enc_dict).with_content_size(8), b"xxxxxxxx").unwrap();
    let dec = ZstdDecoder::with_dictionary_and_max_window(dict, 128);
    assert_eq!(codec_all(dec, &wire), Err(CodecError::DecompressedTooLarge));

    // Malformed formatted dictionaries
    assert_eq!(ZstdDecoderDictionary::from_formatted(b"not-magic").unwrap_err(), CodecError::InvalidData);
    assert_eq!(ZstdDecoderDictionary::from_formatted(&build_formatted_dict(0, [1, 2, 3], b"abcdef")).unwrap_err(), CodecError::InvalidData);
    assert_eq!(ZstdDecoderDictionary::from_formatted(&build_formatted_dict(1, [0, 1, 2], b"abcdef")).unwrap_err(), CodecError::InvalidData);
    assert_eq!(ZstdDecoderDictionary::from_formatted(&build_formatted_dict(1, [1, 2, 99], b"abcdef")).unwrap_err(), CodecError::InvalidData);
    assert_eq!(ZstdDecoderDictionary::from_formatted(&build_formatted_dict(1, [1, 1, 1], b"")).unwrap_err(), CodecError::InvalidData);
}

#[test]
fn zstd_dictionary_edge_cases_raw_mismatch_zero_did_empty_and_large_prefix() {
    // 1. Frame with non-zero dict_id decoded against a raw dictionary (dict_id == None) -> InvalidData
    let content = b"raw-vs-formatted-dict-id-mismatch-history-bytes";
    let fmt_bytes = build_formatted_dict(0x42, [1, 4, 8], content);
    let enc_fmt = ZstdEncoderDictionary::from_formatted(&fmt_bytes).unwrap();
    let dec_fmt = ZstdDecoderDictionary::from_formatted(&fmt_bytes).unwrap();
    assert_eq!(dec_fmt.content(), content);
    assert_eq!(enc_fmt.prefix(), content);

    let wire_with_did = codec_all(ZstdEncoder::new().with_dictionary(enc_fmt), b"raw-vs-formatted-dict-id-mismatch-payload").unwrap();
    let raw_dec_dict = ZstdDecoderDictionary::from_raw(content).unwrap();
    assert_eq!(raw_dec_dict.content(), content);
    assert_eq!(codec_all(ZstdDecoder::with_dictionary(raw_dec_dict), &wire_with_did), Err(CodecError::InvalidData));

    // 2. DID_Flag != 0 with dict_id == 0: rejected without dictionary (UnsupportedMethod), accepted with any dictionary (dict_id == 0 -> None)
    for (did_flag, did_bytes) in [(1u8, &[0u8][..]), (2u8, &[0u8, 0][..]), (3u8, &[0u8, 0, 0, 0][..])] {
        let mut frame = Vec::new();
        frame.extend_from_slice(&ZSTD_MAGIC.to_le_bytes());
        // Single_Segment = 1 (0x20), FCS_Flag = 0 (1-byte FCS), DID_Flag = did_flag
        frame.push(0x20 | did_flag);
        frame.extend_from_slice(did_bytes);
        frame.push(2); // FCS = 2
        let bh: u32 = 1 | (2u32 << 3); // last_block = 1, Raw block (type 0), size = 2
        frame.extend_from_slice(&bh.to_le_bytes()[..3]);
        frame.extend_from_slice(b"ok");
        assert_eq!(codec_all(ZstdDecoder::new(), &frame), Err(CodecError::UnsupportedMethod));
        assert_eq!(codec_all(ZstdDecoder::with_dictionary(dec_fmt.clone()), &frame).unwrap(), b"ok");
    }

    // 3. Empty raw dictionaries
    let empty_enc = ZstdEncoderDictionary::from_raw(b"").unwrap();
    let empty_dec = ZstdDecoderDictionary::from_raw(b"").unwrap();
    assert_eq!((empty_enc.dict_id(), empty_enc.prefix().len()), (None, 0));
    assert_eq!((empty_dec.dict_id(), empty_dec.content().len(), empty_dec.is_formatted()), (None, 0, false));
    let wire_empty = codec_all(ZstdEncoder::new().with_dictionary(empty_enc), b"empty-raw-dict-payload").unwrap();
    assert_eq!(codec_all(ZstdDecoder::with_dictionary(empty_dec), &wire_empty).unwrap(), b"empty-raw-dict-payload");

    // 4. Formatted dictionary exceeding ENC_WINDOW_SIZE (128 KiB): prefix() retains trailing 128 KiB
    const ENC_WINDOW_SIZE: usize = 128 * 1024;
    let big_content: Vec<u8> = (0..ENC_WINDOW_SIZE + 512).map(|i| b'a' + (i % 26) as u8).collect();
    let big_fmt = build_formatted_dict(0x9999, [1, 4, 8], &big_content);
    let big_enc = ZstdEncoderDictionary::from_formatted(&big_fmt).unwrap();
    let big_dec = ZstdDecoderDictionary::from_formatted(&big_fmt).unwrap();
    assert_eq!(big_dec.content().len(), ENC_WINDOW_SIZE + 512);
    assert_eq!(big_enc.prefix().len(), ENC_WINDOW_SIZE);
    assert_eq!(big_enc.prefix(), &big_content[512..]);

    let tail_payload = &big_content[big_content.len() - 64..];
    let big_wire = codec_all(ZstdEncoder::new().with_dictionary(big_enc), tail_payload).unwrap();
    assert_eq!(codec_all(ZstdDecoder::with_dictionary(big_dec), &big_wire).unwrap(), tail_payload);
}

#[cfg(feature = "zstd")]
#[test]
fn zstd_dict_borrowed_entropy_reset_and_adaptive_roundtrip() {
    let mut dict_content = Vec::new();
    for i in 0..64 {
        dict_content.extend_from_slice(b"{\"status\":\"ok\",\"region\":\"us-east-1\",\"idx\":");
        dict_content.push(b'0' + (i % 10) as u8);
        dict_content.extend_from_slice(b",\"msg\":\"borrowed-entropy-table-seed\"}\n");
    }
    let fmt = build_formatted_dict(0x4242, [1, 4, 8], &dict_content);
    let enc_dict = ZstdEncoderDictionary::from_formatted(&fmt).unwrap();
    let dec_dict = ZstdDecoderDictionary::from_formatted(&fmt).unwrap();

    // Multi-block payload (>128 KiB) exercises adaptive/repeat entropy updates across blocks,
    // followed by reset() re-borrowing the immutable shared dictionary tables cleanly.
    let mut multi_block = Vec::with_capacity(140 * 1024);
    while multi_block.len() < 140 * 1024 {
        multi_block.extend_from_slice(&dict_content);
    }

    for level in [CompressionLevel::Default, CompressionLevel::Best] {
        let mut enc = ZstdEncoder::with_level(level).with_dictionary(enc_dict.clone());
        let enc_clone = enc.clone();
        for round in 0..3 {
            let input = if round == 1 { &multi_block[..] } else { &dict_content[..512] };
            let mut compressed = Vec::new();
            let mut out = [0u8; 4096];
            let mut pos = 0;
            loop {
                let p = enc.process(&input[pos..], &mut out, true).unwrap();
                pos += p.consumed;
                compressed.extend_from_slice(&out[..p.produced]);
                if p.finished {
                    break;
                }
            }
            let decoded = codec_all(ZstdDecoder::with_dictionary(dec_dict.clone()), &compressed).unwrap();
            assert_eq!(decoded, input, "level={level:?} round={round}");
            enc.reset();
        }
        let cloned_wire = codec_all(enc_clone, &dict_content[..256]).unwrap();
        assert_eq!(codec_all(ZstdDecoder::with_dictionary(dec_dict.clone()), &cloned_wire).unwrap(), &dict_content[..256]);
    }
}
