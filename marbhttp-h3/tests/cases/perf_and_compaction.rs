use marbhttp_h3::quic::{encode_quic_packet_header, encode_quic_packet_header_into_slice, QuicPacketHeader};
use marbhttp_h3::{encode_h3_frame, H3Config, H3Connection, H3Error, H3ErrorCode, H3Event, H3Frame, H3FrameHeader, H3FrameType, H3Priority, H3Role, QpackDecoder, QpackEncoder, QpackScratch};

#[test]
fn frame_header_encode_into_slice_parity_and_bounds() {
    let cases = [
        H3FrameHeader { frame_type: H3FrameType::Data, length: 0 },
        H3FrameHeader { frame_type: H3FrameType::Headers, length: 63 },
        H3FrameHeader { frame_type: H3FrameType::Settings, length: 64 },
        H3FrameHeader { frame_type: H3FrameType::GoAway, length: 16_384 },
        H3FrameHeader { frame_type: H3FrameType::Unknown(0x21), length: 1_073_741_824 },
        H3FrameHeader { frame_type: H3FrameType::Unknown(0x1f_0000_0000), length: 4096 },
    ];
    for hdr in cases {
        let mut vec_out = Vec::new();
        let n_vec = hdr.encode(&mut vec_out).unwrap();
        assert_eq!(n_vec, vec_out.len());

        let mut buf = [0u8; 32];
        let n_slice = hdr.encode_into_slice(&mut buf).unwrap();
        assert_eq!(n_slice, n_vec);
        assert_eq!(&buf[..n_slice], vec_out.as_slice());

        // Short slice must return BufferTooSmall without panicking.
        for short_len in 0..n_vec {
            let mut short_buf = vec![0u8; short_len];
            assert_eq!(hdr.encode_into_slice(&mut short_buf), Err(H3Error::BufferTooSmall));
        }
    }
}

#[test]
fn quic_packet_header_encode_into_slice_parity_and_bounds() {
    let dcid8 = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
    let scid4 = [0xaa, 0xbb, 0xcc, 0xdd];
    let cases = [
        QuicPacketHeader::ShortOneRtt { spin_bit: false, key_phase: false, pn_len: 1, dcid: &dcid8 },
        QuicPacketHeader::ShortOneRtt { spin_bit: true, key_phase: true, pn_len: 4, dcid: &dcid8 },
        QuicPacketHeader::ShortOneRtt { spin_bit: false, key_phase: true, pn_len: 2, dcid: &[1, 2, 3] },
        QuicPacketHeader::Initial { version: 1, dcid: &dcid8, scid: &scid4, token: &[], payload_len: 1200, pn_len: 2 },
        QuicPacketHeader::Initial { version: 1, dcid: &dcid8, scid: &scid4, token: b"tok", payload_len: 500, pn_len: 4 },
        QuicPacketHeader::Handshake { version: 1, dcid: &dcid8, scid: &scid4, payload_len: 256, pn_len: 2 },
        QuicPacketHeader::ZeroRtt { version: 1, dcid: &dcid8, scid: &scid4, payload_len: 64, pn_len: 1 },
    ];
    for hdr in cases {
        let mut vec_out = Vec::new();
        let n_vec = encode_quic_packet_header(&hdr, &mut vec_out).unwrap();
        assert_eq!(n_vec, vec_out.len());

        let mut buf = [0u8; 128];
        let n_slice = encode_quic_packet_header_into_slice(&hdr, &mut buf).unwrap();
        assert_eq!(n_slice, n_vec);
        assert_eq!(&buf[..n_slice], vec_out.as_slice());

        for short_len in 0..n_vec {
            let mut short_buf = vec![0u8; short_len];
            assert_eq!(encode_quic_packet_header_into_slice(&hdr, &mut short_buf), Err(H3Error::BufferTooSmall));
        }
    }
}

#[test]
fn stream_registry_64_concurrent_streams_parity() {
    let mut client = H3Connection::new_client_established(H3Config::new());
    let mut server = H3Connection::with_role_established(H3Config::new(), H3Role::Server);
    let req_hdrs: &[(&[u8], &[u8])] = &[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"example.com"), (b":path", b"/upload"), (b"content-length", b"4")];

    // Open 64 concurrent bidirectional request streams (IDs 0, 4, 8, ..., 252).
    for i in 0..64u64 {
        let sid = i * 4;
        let mut wire = Vec::new();
        client.send_headers(sid, req_hdrs, &mut wire, None).unwrap();
        let (ev, n) = server.feed_request_frame(sid, &wire, false).unwrap();
        assert_eq!(n, wire.len());
        assert!(matches!(ev, H3Event::RequestHeaders { stream_id, .. } if stream_id == sid));
    }

    // Update priorities on a subset, reset one, and finish the rest with DATA + FIN.
    for i in 0..64u64 {
        let sid = i * 4;
        if i == 17 {
            let _ = server.on_stream_reset(sid, H3ErrorCode::RequestCancelled);
            continue;
        }
        let prio = H3Priority { urgency: (i % 8) as u8, incremental: (i & 1) != 0 };
        let mut pu = Vec::new();
        client.encode_priority_update(false, sid, format!("u={}, i", prio.urgency).as_bytes(), &mut pu).unwrap();
        let mut data_wire = Vec::new();
        encode_h3_frame(&H3Frame::Data { payload: b"ping" }, &mut data_wire).unwrap();
        let (ev, n) = server.feed_request_frame(sid, &data_wire, true).unwrap();
        assert_eq!(n, data_wire.len());
        assert!(matches!(ev, H3Event::Data { stream_id, data, fin: true } if stream_id == sid && data == b"ping"));
    }
}

#[test]
fn qpack_lazy_inline_refs_materialize_before_eviction_and_second_stream() {
    let mut enc = QpackEncoder::new(256, true);
    enc.set_max_blocked_streams(16);
    let mut dec = QpackDecoder::new(256, 16);
    let mut scratch = QpackScratch::new();

    let hdrs_a: &[(&[u8], &[u8])] = &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"api.example.com"), (b":path", b"/v1/items"), (b"x-tenant", b"alpha-tenant-0001")];
    let hdrs_b: &[(&[u8], &[u8])] = &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"api.example.com"), (b":path", b"/v1/items"), (b"x-tenant", b"beta-tenant-0002")];

    // Warm dynamic table on stream 0 and acknowledge it.
    let (mut fs, mut es) = (Vec::new(), Vec::new());
    enc.encode_field_section_for_stream(0, hdrs_a, &mut fs, Some(&mut es));
    dec.feed_encoder_stream(&es).unwrap();
    let ric0 = dec.decode_field_section(&fs, &mut scratch, 65_536).unwrap();
    if ric0 > 0 {
        enc.feed_decoder_stream(&[0x80]).unwrap();
    }

    // Stream 4 hits MRU cache with lazy inline ref (unacked!).
    fs.clear();
    es.clear();
    enc.encode_field_section_for_stream(4, hdrs_a, &mut fs, Some(&mut es));
    assert!(enc.unacked_section_count() >= 1);
    dec.feed_encoder_stream(&es).unwrap();
    dec.decode_field_section(&fs, &mut scratch, 65_536).unwrap();
    assert_eq!(scratch.len(), hdrs_a.len());

    // Stream 8 arrives while stream 4 is still unacked: lazy inline ref MUST materialize
    // so both streams are tracked and referenced entries cannot be evicted prematurely.
    fs.clear();
    es.clear();
    enc.encode_field_section_for_stream(8, hdrs_b, &mut fs, Some(&mut es));
    assert!(enc.unacked_section_count() >= 2);
    dec.feed_encoder_stream(&es).unwrap();
    dec.decode_field_section(&fs, &mut scratch, 65_536).unwrap();
    assert_eq!(scratch.len(), hdrs_b.len());

    // Attempt to shrink capacity to 0 while streams 4 and 8 still reference entries:
    // RFC 9204 §2.1.1 / §3.2.2 forbids evicting referenced entries and leaves capacity unchanged.
    enc.set_max_table_capacity(0, None);
    assert_eq!(enc.dynamic_table().max_capacity(), 256);

    // Acknowledge stream 4 (0x84) and stream 8 (0x88); now unacked count drops to 0.
    enc.feed_decoder_stream(&[0x84, 0x88]).unwrap();
    assert_eq!(enc.unacked_section_count(), 0);
}
