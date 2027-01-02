use marbhttp_h2::hpack::{HeaderBlockScratch, HpackDecoder, HpackEncoder, IndexingMode};

type OwnedHeaders = Vec<(Vec<u8>, Vec<u8>)>;
type StaticCase<'a> = (&'a [u8], &'a [(&'a [u8], &'a [u8])]);

fn assert_spans_in_bounds_and_eq(scratch: &HeaderBlockScratch, expected: &[(&[u8], &[u8])]) {
    let buf = scratch.buffer();
    for h in scratch.headers() {
        let name_end = (h.name.off as usize).saturating_add(h.name.len as usize);
        let val_end = (h.value.off as usize).saturating_add(h.value.len as usize);
        assert!(name_end <= buf.len(), "stale name span {:?} out of bounds for buffer len {}", h.name, buf.len());
        assert!(val_end <= buf.len(), "stale value span {:?} out of bounds for buffer len {}", h.value, buf.len());
    }
    let got: Vec<(&[u8], &[u8])> = scratch.iter().collect();
    assert_eq!(got, expected);
}

fn encode_lit_without_indexing(enc: &mut HpackEncoder, headers: &[(&[u8], &[u8])]) -> Vec<u8> {
    let mut wire = Vec::new();
    let entries: Vec<(&[u8], &[u8], IndexingMode)> = headers.iter().map(|&(k, v)| (k, v, IndexingMode::WithoutIndexing)).collect();
    enc.encode_headers_with_modes(&entries, &mut wire);
    wire
}

/// Deterministic reproduction of stale `dc.tail` after `DecArena::ensure_space` fails
/// (e.g. when `DEC_AUX_MAX` = 256 is exhausted across live slots) followed by a shorter
/// varied-tail block sharing the previous MRU prefix on a reused `HeaderBlockScratch`.
#[test]
fn hpack_ensure_space_failure_does_not_leave_stale_tail_spans() {
    let mut scratch = HeaderBlockScratch::new();
    let mut enc = HpackEncoder::new(0);

    // Build a 6-header block with a regular literal tail header (eligible for BF_TAIL_REG).
    let tail_block_a =
        encode_lit_without_indexing(&mut enc, &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"example.com"), (b":path", b"/index.html"), (b"accept", b"*/*"), (b"x-req-id", b"aaa-short")]);
    let tail_block_b = encode_lit_without_indexing(&mut enc, &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"example.com"), (b":path", b"/index.html"), (b"accept", b"*/*"), (b"x-req-id", b"bbb-tail")]);
    let expected_b: &[(&[u8], &[u8])] = &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"example.com"), (b":path", b"/index.html"), (b"accept", b"*/*"), (b"x-req-id", b"bbb-tail")];

    // Build 20 distinct 20-header blocks (20 * 20 = 400 > DEC_AUX_MAX = 256) so that
    // caching them across slots forces `ensure_space` to return `false` while `scratch`
    // holds a much larger decoded buffer (~300+ bytes) than `tail_block_b` (~80 bytes).
    let mut big_blocks: Vec<(Vec<u8>, OwnedHeaders)> = Vec::new();
    for i in 0..20usize {
        let mut hdrs: Vec<(Vec<u8>, Vec<u8>)> = vec![
            (b":method".to_vec(), b"GET".to_vec()),
            (b":scheme".to_vec(), b"https".to_vec()),
            (b":authority".to_vec(), format!("s{i}.example.com").into_bytes()),
            (b":path".to_vec(), format!("/v{i}/resource").into_bytes()),
        ];
        for j in 0..16usize {
            hdrs.push((format!("x-h{j}").into_bytes(), format!("val-{i:02}-{j:02}-pad").into_bytes()));
        }
        let refs: Vec<(&[u8], &[u8])> = hdrs.iter().map(|(k, v)| (k.as_slice(), v.as_slice())).collect();
        let wire = encode_lit_without_indexing(&mut enc, &refs);
        big_blocks.push((wire, hdrs));
    }

    // Try multiple deterministic seeds so every cache set distribution is exercised.
    for seed in [1u64, 7, 42, 0x1234_5678_9abc_def1, 0xdead_beef_cafe_bab1] {
        let mut dec = HpackDecoder::with_seed(4096, seed);
        // Step 1: decode tail_block_a to populate MRU + tail metadata (BF_TAIL_REG).
        dec.decode_into(&tail_block_a, &mut scratch, 65_536).unwrap();

        // Step 2: decode big 20-header blocks until `ensure_space` fails; after each big
        // block, decode `tail_block_b` reusing `scratch`.
        for (wire, hdrs) in &big_blocks {
            let refs: Vec<(&[u8], &[u8])> = hdrs.iter().map(|(k, v)| (k.as_slice(), v.as_slice())).collect();
            dec.decode_into(wire, &mut scratch, 65_536).unwrap();
            assert_spans_in_bounds_and_eq(&scratch, &refs);

            // Immediately decode the shorter varied-tail block on the SAME scratch.
            dec.decode_into(&tail_block_b, &mut scratch, 65_536).unwrap();
            assert_spans_in_bounds_and_eq(&scratch, expected_b);

            // Re-establish `tail_block_a` as MRU before the next big block.
            dec.decode_into(&tail_block_a, &mut scratch, 65_536).unwrap();
        }
    }
}

/// Multi-iteration stress test reusing a single `HeaderBlockScratch` across many
/// `HpackDecoder` instances (randomized default seeds), varying block lengths,
/// static-only blocks, dynamic table inserts/evictions, table size updates,
/// varied-tail sequences, and heap-spilled (>24 header / >512 byte) blocks.
#[test]
fn hpack_reused_scratch_multi_seed_stress_never_panics() {
    let mut scratch = HeaderBlockScratch::new();

    // Static-only 1..=6 byte blocks (exercises `static_key` fast path).
    let static_blocks: &[StaticCase<'_>] = &[
        (&[0x82, 0x86, 0x84], &[(b":method", b"GET"), (b":scheme", b"http"), (b":path", b"/")]),
        (&[0x82, 0x87, 0x85, 0x88, 0x90, 0x82], &[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/index.html"), (b":status", b"200"), (b"accept-encoding", b"gzip, deflate"), (b":method", b"GET")]),
    ];

    for iter in 0..24usize {
        let mut enc = HpackEncoder::new(4096);
        let mut dec = HpackDecoder::default(); // fresh randomized seed per iteration

        // Interleave static-only blocks across fresh decoders on the same reused scratch.
        for &(wire, exp) in static_blocks {
            dec.decode_into(wire, &mut scratch, 65_536).unwrap();
            assert_spans_in_bounds_and_eq(&scratch, exp);
        }

        // Dynamic + literal + varied-tail sequence of varying lengths (short -> long -> short).
        for step in 0..48usize {
            let hdr_count = match step % 6 {
                0 => 6,
                1 => 22, // near inline header cap, large buffer
                2 => 6,  // back to short varied-tail
                3 => 30, // heap spill (>24 headers)
                4 => 8,  // back to inline
                _ => 18,
            };
            let mut hdrs: Vec<(Vec<u8>, Vec<u8>)> = vec![
                (b":method".to_vec(), b"GET".to_vec()),
                (b":scheme".to_vec(), b"https".to_vec()),
                (b":authority".to_vec(), b"cdn.example.org".to_vec()),
                (b":path".to_vec(), format!("/a/{}", step % 5).into_bytes()),
                (b"accept".to_vec(), b"application/json".to_vec()),
            ];
            for j in 5..hdr_count {
                let k = format!("x-k{j}").into_bytes();
                let v = if j + 1 == hdr_count { format!("tail-{iter}-{step}").into_bytes() } else { format!("v-{}-{j}-{}", step % 7, "x".repeat((step + j) % 19)).into_bytes() };
                hdrs.push((k, v));
            }
            let refs: Vec<(&[u8], &[u8])> = hdrs.iter().map(|(k, v)| (k.as_slice(), v.as_slice())).collect();

            if step == 20 {
                dec.set_protocol_max_table_size(256);
                enc.set_max_table_size(256);
            } else if step == 30 {
                dec.set_protocol_max_table_size(4096);
                enc.set_max_table_size(4096);
            }

            let mut wire = Vec::new();
            if step % 3 == 0 {
                let modes: Vec<(&[u8], &[u8], IndexingMode)> = refs.iter().map(|&(k, v)| (k, v, IndexingMode::WithoutIndexing)).collect();
                enc.encode_headers_with_modes(&modes, &mut wire);
            } else {
                enc.encode_into(&refs, &mut wire);
            }

            dec.decode_into(&wire, &mut scratch, 65_536).unwrap();
            assert_spans_in_bounds_and_eq(&scratch, &refs);

            // Repeat decode immediately to exercise MRU exact hit + dynamic replay paths.
            if step % 4 == 1 {
                // Only repeat when block had no dynamic table size update that already took effect.
                let mut enc2 = HpackEncoder::new(0);
                let w2 = encode_lit_without_indexing(&mut enc2, &refs);
                dec.decode_into(&w2, &mut scratch, 65_536).unwrap();
                assert_spans_in_bounds_and_eq(&scratch, &refs);
                dec.decode_into(&w2, &mut scratch, 65_536).unwrap();
                assert_spans_in_bounds_and_eq(&scratch, &refs);
            }
        }
    }
}
