//! Regression tests for O(1) connection/transport state tracking, single-pass QPACK encoding/decoding,
//! SWAR >40B cache equality, >64 unknown SETTINGS, QUIC varint PN bounds, and transactional priority merging.

use marbhttp_h3::{
    encode_h3_frame, encode_h3_settings, validate_h3_request, H3Config, H3Connection, H3Error, H3ErrorCode, H3Frame, H3Priority, H3Setting, H3SettingId, H3TransportDriver, IndexingMode, QpackDecoder, QpackEncoder,
    QpackScratch, QuicLifecycle, QuicPacketHeader, QuicTransport, TransportEvent, ZeroRttPolicy, MAX_VARINT,
};
use marbhttp_header_secure::{SecureConfig, SliceSink};

#[derive(Default)]
struct MockTransport {
    bidi: Vec<(u64, Vec<u8>, bool)>,
    uni: Vec<(u64, Vec<u8>, bool)>,
    resets: Vec<(u64, H3ErrorCode)>,
    stops: Vec<(u64, H3ErrorCode)>,
}

impl QuicTransport for MockTransport {
    type Error = ();
    fn send_uni_stream(&mut self, sid: u64, data: &[u8]) -> Result<usize, ()> {
        self.uni.push((sid, data.to_vec(), false));
        Ok(data.len())
    }
    fn send_uni_stream_fin(&mut self, sid: u64, data: &[u8], fin: bool) -> Result<usize, ()> {
        self.uni.push((sid, data.to_vec(), fin));
        Ok(data.len())
    }
    fn send_bidi_stream(&mut self, sid: u64, data: &[u8], fin: bool) -> Result<usize, ()> {
        self.bidi.push((sid, data.to_vec(), fin));
        Ok(data.len())
    }
    fn close_connection(&mut self, _code: H3ErrorCode, _reason: &[u8]) -> Result<(), ()> {
        Ok(())
    }
    fn reset_stream(&mut self, sid: u64, code: H3ErrorCode) -> Result<(), ()> {
        self.resets.push((sid, code));
        Ok(())
    }
    fn stop_sending(&mut self, sid: u64, code: H3ErrorCode) -> Result<(), ()> {
        self.stops.push((sid, code));
        Ok(())
    }
}

#[test]
fn qpack_cache_detects_single_byte_diff_beyond_byte_40() {
    let val_a = b"0123456789abcdef0123456789abcdef01234567_A_middle_bytes_end_1234";
    let val_b = b"0123456789abcdef0123456789abcdef01234567_B_middle_bytes_end_1234";
    assert_eq!(val_a.len(), 64);
    assert_eq!(val_b.len(), 64);
    assert_eq!(&val_a[..41], &val_b[..41]);
    assert_eq!(&val_a[42..], &val_b[42..]);

    let hdrs_a: &[(&[u8], &[u8])] = &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"longval.example"), (b":path", b"/long"), (b"x-long-value", val_a)];
    let hdrs_b: &[(&[u8], &[u8])] = &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"longval.example"), (b":path", b"/long"), (b"x-long-value", val_b)];

    for cap in [0usize, 4096] {
        let (mut enc, mut dec, mut sc) = (QpackEncoder::new(cap, true), QpackDecoder::new(cap, 4), QpackScratch::new());
        let (mut out_a, mut out_b, mut es) = (Vec::new(), Vec::new(), Vec::new());
        // Warm 2-hit caches with hdrs_a
        for _ in 0..3 {
            out_a.clear();
            es.clear();
            enc.encode_field_section(hdrs_a, &mut out_a, (cap > 0).then_some(&mut es));
            if !es.is_empty() {
                dec.feed_encoder_stream(&es).unwrap();
            }
            dec.decode_field_section(&out_a, &mut sc, 65_536).unwrap();
            assert_eq!(sc.iter().collect::<Vec<_>>(), hdrs_a);
        }
        // Now encode/decode hdrs_b differing ONLY at byte 41 (>40B)
        out_b.clear();
        es.clear();
        enc.encode_field_section(hdrs_b, &mut out_b, (cap > 0).then_some(&mut es));
        if !es.is_empty() {
            dec.feed_encoder_stream(&es).unwrap();
        }
        assert_ne!(out_a, out_b);
        dec.decode_field_section(&out_b, &mut sc, 65_536).unwrap();
        assert_eq!(sc.iter().collect::<Vec<_>>(), hdrs_b);
    }
}

#[test]
fn qpack_decode_inline_spill_preserves_validation_provenance() {
    let (mut enc, mut dec, mut sc) = (QpackEncoder::new(0, true), QpackDecoder::new(0, 0), QpackScratch::new());
    let mut vals = Vec::new();
    for i in 0..20usize {
        vals.push(format!("value-padding-to-exceed-512-byte-inline-buffer-{i:04}"));
    }
    let mut hdrs: Vec<(&[u8], &[u8])> = vec![(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"spill.example"), (b":path", b"/spill-test")];
    for v in &vals {
        hdrs.push((b"x-custom-spill", v.as_bytes()));
    }
    let mut blk = Vec::new();
    enc.encode_field_section(&hdrs, &mut blk, None);
    dec.decode_field_section(&blk, &mut sc, 65_536).unwrap();
    assert_eq!(sc.len(), hdrs.len());
    let head = validate_h3_request(&sc, &SecureConfig::new()).unwrap();
    assert_eq!(head.header_count, hdrs.len());

    // Now place a forbidden header (connection: keep-alive) AFTER header 16 (in the spilled region)
    let mut bad_hdrs = hdrs.clone();
    bad_hdrs.push((b"connection", b"keep-alive"));
    blk.clear();
    enc.encode_field_section(&bad_hdrs, &mut blk, None);
    dec.decode_field_section(&blk, &mut sc, 65_536).unwrap();
    assert!(validate_h3_request(&sc, &SecureConfig::new()).is_err());

    // Now place an invalid value (CRLF) AFTER header 16 (in the spilled region)
    let mut bad_val_hdrs = hdrs;
    bad_val_hdrs.push((b"x-bad-val", b"ok\r\nevil: 1"));
    blk.clear();
    enc.encode_field_section(&bad_val_hdrs, &mut blk, None);
    dec.decode_field_section(&blk, &mut sc, 65_536).unwrap();
    assert!(validate_h3_request(&sc, &SecureConfig::new()).is_err());
}

#[test]
fn qpack_single_pass_encoder_transactional_rollback_and_post_base_roundtrip() {
    let mut enc = QpackEncoder::new(4096, true);
    let mut dec = QpackDecoder::new(4096, 8);
    let mut sc = QpackScratch::new();
    let hdrs: &[(&[u8], &[u8])] = &[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"singlepass.example"), (b":path", b"/v1/items/42"), (b"x-alpha", b"first-value"), (b"x-beta", b"second-value")];

    // Tiny sink triggers overflow -> zero-clone transactional rollback
    let mut tiny = [0u8; 4];
    let mut es = Vec::new();
    let res = enc.encode_field_section_for_stream_into(0, hdrs, &mut SliceSink::new(&mut tiny), Some(&mut es));
    assert_eq!(res, Err(H3Error::BufferTooSmall));
    assert!(es.is_empty());
    assert_eq!(enc.dynamic_table().insert_count(), 0);
    assert_eq!(enc.unacked_section_count(), 0);

    // Sufficient sink succeeds and uses post-base indexed (S=1) for newly inserted entries
    let mut fs = Vec::new();
    enc.encode_field_section_for_stream_into(0, hdrs, &mut fs, Some(&mut es)).unwrap();
    assert!(!es.is_empty());
    assert!(enc.dynamic_table().insert_count() > 0);
    assert_eq!(enc.unacked_section_count(), 1);
    dec.feed_encoder_stream(&es).unwrap();
    let ric = dec.decode_field_section(&fs, &mut sc, 65_536).unwrap();
    assert_eq!(ric, enc.dynamic_table().insert_count());
    assert_eq!(sc.iter().collect::<Vec<_>>(), hdrs);
}

#[test]
fn invalid_response_headers_with_priority_do_not_mutate_stream_priority() {
    let mut drv = H3TransportDriver::new(H3Connection::new_established(H3Config::new()));
    let mut tr = MockTransport::default();
    let initial = H3Priority { urgency: 5, incremental: false };
    drv.set_stream_priority(0, initial);

    // Invalid response (:status missing / malformed) WITH a valid priority header
    let bad_resp: &[(&[u8], &[u8])] = &[(b":status", b"200"), (b"priority", b"u=1, i"), (b"connection", b"keep-alive")];
    assert!(drv.send_response(&mut tr, 0, bad_resp, None, true).is_err());
    assert_eq!(drv.connection().stream_priority(0), initial);

    let bad_resp_modes: &[(&[u8], &[u8], IndexingMode)] =
        &[(b":status", b"200", IndexingMode::Indexed), (b"priority", b"u=0, i", IndexingMode::WithoutIndexing), (b"transfer-encoding", b"chunked", IndexingMode::Indexed)];
    assert!(drv.send_response_with_modes(&mut tr, 0, bad_resp_modes, None, true).is_err());
    assert_eq!(drv.connection().stream_priority(0), initial);

    // Valid response with priority header DOES merge priority
    let good_resp: &[(&[u8], &[u8])] = &[(b":status", b"200"), (b"priority", b"u=1, i")];
    drv.send_response(&mut tr, 0, good_resp, None, false).unwrap();
    assert_eq!(drv.connection().stream_priority(0), H3Priority { urgency: 1, incremental: true });
}

#[test]
fn settings_supports_64_unknown_entries_and_rejects_duplicates_and_overflow() {
    let mut conn = H3Connection::new_established(H3Config::new());
    let mut settings = Vec::new();
    for i in 0..64u64 {
        settings.push(H3Setting { id: H3SettingId::Unknown(0x200 + i), value: i });
    }
    let mut wire = Vec::new();
    encode_h3_settings(&settings, &mut wire).unwrap();
    let (_, consumed) = conn.feed_control_frame(&wire).unwrap();
    assert_eq!(consumed, wire.len());
    assert_eq!(conn.peer_unknown_settings().len(), 64);

    // 65th unknown setting exceeds DoS bound and must be rejected
    let mut conn_over = H3Connection::new_established(H3Config::new());
    let mut over_settings = settings.clone();
    over_settings.push(H3Setting { id: H3SettingId::Unknown(0x200 + 64), value: 64 });
    wire.clear();
    encode_h3_settings(&over_settings, &mut wire).unwrap();
    assert_eq!(conn_over.feed_control_frame(&wire), Err(H3Error::SettingsError));

    // Duplicate unknown setting among 64 entries must be rejected in O(1)
    let mut conn2 = H3Connection::new_established(H3Config::new());
    let mut dup_settings = settings;
    dup_settings[63] = H3Setting { id: H3SettingId::Unknown(0x200 + 42), value: 999 };
    wire.clear();
    encode_h3_settings(&dup_settings, &mut wire).unwrap();
    assert_eq!(conn2.feed_control_frame(&wire), Err(H3Error::SettingsError));
}

#[test]
fn quic_lifecycle_rejects_packet_number_above_max_varint() {
    let mut lc = QuicLifecycle::established(ZeroRttPolicy::Disabled);
    let h0 = QuicPacketHeader::ShortOneRtt { spin_bit: false, key_phase: false, pn_len: 1, dcid: b"\x01\x02\x03\x04" };
    let h1 = QuicPacketHeader::ShortOneRtt { spin_bit: false, key_phase: true, pn_len: 1, dcid: b"\x01\x02\x03\x04" };
    assert_eq!(lc.on_short_header_with_pn(&h0, 0), Ok(false));
    assert_eq!(lc.on_short_header_with_pn(&h0, MAX_VARINT), Ok(false));
    assert_eq!(lc.on_short_header_with_pn(&h0, MAX_VARINT + 1), Err(H3Error::InvalidQuicPacket));
    assert_eq!(lc.on_short_header_with_pn(&h0, u64::MAX), Err(H3Error::InvalidQuicPacket));
    // Key phase 1 starts clean (sentinel u64::MAX does not collide with PN 0)
    assert_eq!(lc.on_short_header_with_pn(&h1, 0), Ok(false));
}

#[test]
fn stream_registry_slow_displaced_and_method_table_lru_and_out_stream_bounded_id_set() {
    let mut drv = H3TransportDriver::new(H3Connection::new_established(H3Config::new().with_max_concurrent_streams(128)));
    let mut tr = MockTransport::default();
    let mut enc = QpackEncoder::new(0, true);
    let mut head_blk = Vec::new();
    enc.encode_field_section(&[(b":method", b"HEAD"), (b":scheme", b"https"), (b":authority", b"lru.example"), (b":path", b"/check")], &mut head_blk, None);
    let mut req_wire = Vec::new();
    encode_h3_frame(&H3Frame::Headers { encoded_field_section: &head_blk }, &mut req_wire).unwrap();
    let resp: &[(&[u8], &[u8])] = &[(b":status", b"200"), (b"content-length", b"1024")];

    // Send 220 sequential HEAD requests + responses (exercises MethodTable LRU eviction & OutStreamTable BoundedIdSet compaction)
    for i in 0..220u64 {
        let sid = i * 4;
        drv.process_event(&mut tr, TransportEvent::BidiStreamData { stream_id: sid, data: &req_wire, fin: true }, |_, _| {}).unwrap();
        drv.send_response(&mut tr, sid, resp, None, true).unwrap();
        // Duplicate send on already-finished stream must fail
        assert_eq!(drv.send_response(&mut tr, sid, resp, None, true), Err(H3Error::FrameUnexpected));
    }
    assert_eq!(drv.connection().active_stream_count(), 0);
}
