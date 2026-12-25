mod common;
marbhttp_header_secure::compact_items! {
    use common::{enc_frame, enc_headers as encode_block};
    use marbhttp_h2::{encode_frame, encode_settings, validate_h2_request, Frame, H2Config, H2Connection, H2Error, H2Event, H2Role, HeaderBlockScratch, HpackDecoder, HpackEncoder, IndexingMode, Setting, SettingId};
    use marbhttp_header_secure::{SecureConfig, SecureError};

    fn make_server() -> H2Connection { H2Connection::new(H2Config::new().with_require_preface(false)) }
    fn make_client() -> H2Connection { H2Connection::new(H2Config::new().with_role(H2Role::Client).with_require_preface(false)) }
    fn hdr_f(sid: u32, es: bool, blk: &[u8]) -> Vec<u8> { enc_frame(&Frame::Headers { stream_id: sid, end_stream: es, end_headers: true, priority: None, header_block: blk, pad_len: 0 }) }
    fn open_client_stream(conn: &mut H2Connection, stream_id: u32, path: &[u8]) {
        let block = encode_block(&[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"example.com"), (b":path", path)], 0);
        let wire = hdr_f(stream_id, false, &block);
        let (ev, consumed) = conn.feed_frame(&wire).unwrap();
        assert_eq!(consumed, wire.len()); assert!(matches!(ev, H2Event::RequestHeaders { stream_id: s, .. } if s == stream_id));
    }

    #[test] fn peer_settings_is_atomic_on_invalid_param_and_window_overflow() {
        let mut server = make_server();
        open_client_stream(&mut server, 1, b"/a"); open_client_stream(&mut server, 3, b"/b");
        let wu = enc_frame(&Frame::WindowUpdate { stream_id: 3, increment: i32::MAX as u32 - 65_535 });
        assert!(matches!(server.feed_frame(&wu).unwrap().0, H2Event::WindowUpdate { stream_id: 3, .. }));
        let (s1_before, s3_before, mcs_before, mfs_before, iws_before) = (server.stream_send_window(1).unwrap(), server.stream_send_window(3).unwrap(), server.remote_max_concurrent_streams(), server.remote_max_frame_size(), server.remote_initial_window_size());

        let mut bad_push = vec![0, 0, 18, 0x04, 0, 0, 0, 0, 0];
        bad_push.extend_from_slice(&[0, 3, 0, 0, 0, 42, 0, 5, 0, 0, 0x80, 0, 0, 2, 0, 0, 0, 2]);
        assert_eq!(server.feed_frame(&bad_push).unwrap_err(), H2Error::ProtocolError);
        assert_eq!((server.remote_max_concurrent_streams(), server.remote_max_frame_size(), server.remote_initial_window_size()), (mcs_before, mfs_before, iws_before));

        let mut overflow_settings = Vec::new();
        encode_settings(&[Setting { id: SettingId::MaxConcurrentStreams, value: 77 }, Setting { id: SettingId::InitialWindowSize, value: 65_536 }], &mut overflow_settings).unwrap();
        assert_eq!(server.feed_frame(&overflow_settings).unwrap_err(), H2Error::WindowOverflow);
        assert_eq!((server.remote_max_concurrent_streams(), server.remote_initial_window_size(), server.stream_send_window(1), server.stream_send_window(3)), (mcs_before, iws_before, Some(s1_before), Some(s3_before)));
    }

    #[test] fn local_settings_ack_is_atomic_on_recv_window_overflow() {
        let mut server = make_server();
        open_client_stream(&mut server, 1, b"/one"); open_client_stream(&mut server, 3, b"/two");
        let mut out = Vec::new(); server.send_window_update(3, (i32::MAX - 65_535) as u32, &mut out).unwrap();
        let (s1_before, s3_before) = (server.stream_recv_window(1).unwrap(), server.stream_recv_window(3).unwrap());
        out.clear();
        server.send_settings(&[Setting { id: SettingId::InitialWindowSize, value: 65_545 }, Setting { id: SettingId::InitialWindowSize, value: 65_535 }], &mut out).unwrap();
        assert_eq!(server.pending_settings_acks(), 1);
        let ack = enc_frame(&Frame::Settings { ack: true, payload: &[] });
        assert_eq!(server.feed_frame(&ack).unwrap_err(), H2Error::WindowOverflow);
        assert_eq!((server.stream_recv_window(1), server.stream_recv_window(3), server.pending_settings_acks()), (Some(s1_before), Some(s3_before), 1));
    }

    #[test] fn connect_rejects_trailing_headers_and_2xx_content_length_but_allows_non_2xx_body() {
        let mut server = make_server();
        let wire = hdr_f(1, false, &encode_block(&[(b":method", b"CONNECT"), (b":authority", b"tunnel.example.com:443")], 0));
        assert!(matches!(server.feed_frame(&wire).unwrap().0, H2Event::RequestHeaders { stream_id: 1, .. }));

        let mut resp_out = Vec::new();
        assert_eq!(server.send_response(1, &[(b":status", b"200"), (b"content-length", b"0")], false, &mut resp_out), Err(H2Error::HeaderSecurity(SecureError::UnexpectedBody)));
        server.send_response(1, &[(b":status", b"200")], false, &mut resp_out).unwrap();
        assert_eq!(server.send_trailers(1, &[(b"x-trailer", b"1")], &mut resp_out), Err(H2Error::ProtocolError));

        let trailer_wire = hdr_f(1, true, &encode_block(&[(b"x-client-trailer", b"nope")], 0));
        assert_eq!(server.feed_frame(&trailer_wire).unwrap_err(), H2Error::ProtocolError);

        let (mut server2, mut out2) = (make_server(), Vec::new());
        server2.feed_frame(&wire).unwrap();
        server2.send_response(1, &[(b":status", b"403"), (b"content-length", b"6")], false, &mut out2).unwrap();
        server2.send_data(1, b"denied", true, &mut out2).unwrap();

        let (mut client, mut req_out) = (make_client(), Vec::new());
        assert_eq!(client.send_request(&[(b":method", b"CONNECT"), (b":authority", b"tunnel.example.com:443")], false, &mut req_out).unwrap(), 1);
        let ok_wire = hdr_f(1, false, &encode_block(&[(b":status", b"200")], 0));
        assert!(matches!(client.feed_frame(&ok_wire).unwrap().0, H2Event::Response { stream_id: 1, .. }));
        assert_eq!(client.feed_frame(&trailer_wire).unwrap_err(), H2Error::ProtocolError);
    }

    #[test] fn hpack_warm_encoder_static_non_pseudo_exact_and_direct_string_encoding() {
        let (mut enc, mut dec, mut scratch) = (HpackEncoder::default(), HpackDecoder::default(), HeaderBlockScratch::new());
        let warm: &[(&[u8], &[u8])] = &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"cdn.example.com"), (b":path", b"/assets/app.js"), (b"accept-encoding", b"gzip, deflate"), (b"etag", b""), (b"x-custom", b"warm-value-12345")];
        let (mut b1, mut b2) = (Vec::new(), Vec::new());
        enc.encode_into(warm, &mut b1); dec.decode_into(&b1, &mut scratch, 65_536).unwrap();
        enc.encode_into(warm, &mut b2);
        assert_eq!(b2.len(), warm.len(), "every warm/static exact header should encode to 1 byte");
        assert_eq!((b2[4], b2[5]), (0x80 | 16, 0x80 | 34));
        dec.decode_into(&b2, &mut scratch, 65_536).unwrap();
        for (i, &(n, v)) in warm.iter().enumerate() { assert_eq!(scratch.get(i), Some((n, v))); }

        let (exp_val, comp_val, long_comp, long_exp): (Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>) = ((0..40).map(|i| b'!' + (i % 15)).collect(), b"application/json; charset=utf-8".to_vec(), vec![b'a'; 200], (0..180).map(|i| b'!' + (i % 15)).collect());
        let edge_hdrs: &[(&[u8], &[u8])] = &[(b"x-exp", &exp_val), (b"x-comp", &comp_val), (b"x-long-comp", &long_comp), (b"x-long-exp", &long_exp)];
        let mut b3 = Vec::new(); enc.encode_into(edge_hdrs, &mut b3); dec.decode_into(&b3, &mut scratch, 65_536).unwrap();
        for (i, &(n, v)) in edge_hdrs.iter().enumerate() { assert_eq!(scratch.get(i), Some((n, v))); }

        let (mut enc_small, mut dec_small) = (HpackEncoder::new(512), HpackDecoder::new(512));
        for round in 0..32u32 {
            let v = format!("round-value-{round:04}-padding-bytes");
            let hdrs: &[(&[u8], &[u8])] = &[(b"x-round", v.as_bytes()), (b"x-fixed", b"stays-or-rebuilds")];
            let mut blk = Vec::new(); enc_small.encode_into(hdrs, &mut blk); dec_small.decode_into(&blk, &mut scratch, 65_536).unwrap();
            assert_eq!((scratch.get(0), scratch.get(1)), (Some((&b"x-round"[..], v.as_bytes())), Some((&b"x-fixed"[..], &b"stays-or-rebuilds"[..]))));
        }
    }

    #[test] fn compact_huff_cache_and_dyn_decode_eviction_preserve_validation_provenance() {
        let (sec, mut enc, mut dec, mut sc) = (SecureConfig::new(), HpackEncoder::new(256), HpackDecoder::new(256), HeaderBlockScratch::new());
        for i in 0..80u32 {
            let (auth, path, custom) = (format!("svc-{i:03}.example.com:8443"), format!("/api/v1/items/{i}?filter=active&page={}", i % 7), format!("val-{i:03}"));
            let hdrs: &[(&[u8], &[u8])] = &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", auth.as_bytes()), (b":path", path.as_bytes()), (b"x-item", custom.as_bytes())];
            let mut blk = Vec::new(); enc.encode_into(hdrs, &mut blk); dec.decode_into(&blk, &mut sc, 65_536).unwrap();
            assert_eq!(validate_h2_request(&sc, &sec).unwrap().header_count, 5);
            assert_eq!((sc.get(2), sc.get(3)), (Some((&b":authority"[..], auth.as_bytes())), Some((&b":path"[..], path.as_bytes()))));
        }
        let (mut raw_enc, mut raw_dec) = (HpackEncoder::new(4096), HpackDecoder::new(4096)); raw_enc.set_use_huffman(false);
        let bad: &[(&[u8], &[u8])] = &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"bad host:80"), (b":path", b"/ok?x=1")];
        let (mut b1, mut b2) = (Vec::new(), Vec::new()); raw_enc.encode_into(bad, &mut b1); raw_enc.encode_into(bad, &mut b2);
        raw_dec.decode_into(&b1, &mut sc, 65_536).unwrap(); assert!(validate_h2_request(&sc, &sec).is_err());
        raw_dec.decode_into(&b2, &mut sc, 65_536).unwrap(); assert!(validate_h2_request(&sc, &sec).is_err());
    }

    #[test] fn raw_header_fast_path_and_zero_copy_outbound_validation_parity() {
        let (mut s_fast, mut s_pad) = (make_server(), make_server());
        let block = encode_block(&[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"api.example.com"), (b":path", b"/v1"), (b"content-length", b"5")], 0);
        let (mut w_fast, mut w_pad) = (Vec::new(), Vec::new());
        encode_frame(&Frame::Headers { stream_id: 1, end_stream: false, end_headers: true, priority: None, header_block: &block, pad_len: 0 }, &mut w_fast).unwrap();
        encode_frame(&Frame::Headers { stream_id: 1, end_stream: false, end_headers: true, priority: None, header_block: &block, pad_len: 4 }, &mut w_pad).unwrap();
        encode_frame(&Frame::Data { stream_id: 1, end_stream: true, data: b"hello", pad_len: 0 }, &mut w_fast).unwrap();
        encode_frame(&Frame::Data { stream_id: 1, end_stream: true, data: b"hello", pad_len: 3 }, &mut w_pad).unwrap();
        let (mut off_f, mut off_p) = (0, 0);
        while off_f < w_fast.len() {
            let ((ef, cf), (ep, cp)) = (s_fast.feed_frame(&w_fast[off_f..]).unwrap(), s_pad.feed_frame(&w_pad[off_p..]).unwrap());
            off_f += cf; off_p += cp;
            match (ef, ep) {
                (H2Event::RequestHeaders { stream_id: a, end_stream: ea, .. }, H2Event::RequestHeaders { stream_id: b, end_stream: eb, .. }) => assert_eq!((a, ea), (b, eb)),
                (H2Event::Data { stream_id: a, end_stream: ea, data: da, .. }, H2Event::Data { stream_id: b, end_stream: eb, data: db, .. }) => assert_eq!((a, ea, da), (b, eb, db)),
                other => panic!("unexpected event mismatch: {other:?}"),
            }
        }
        let (mut client, mut out) = (make_client(), Vec::new());
        let bad_pairs: &[(&[u8], &[u8])] = &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"a.com"), (b":path", b"/"), (b"connection", b"keep-alive")];
        assert!(client.send_request(bad_pairs, true, &mut out).is_err() && out.is_empty());
        let bad_modes: &[(&[u8], &[u8], IndexingMode)] = &[(b":method", b"GET", IndexingMode::Indexed), (b":scheme", b"https", IndexingMode::Indexed), (b":authority", b"a.com", IndexingMode::Indexed), (b":path", b"/", IndexingMode::Indexed), (b"X-Upper", b"1", IndexingMode::WithoutIndexing)];
        assert!(client.send_request_with_modes(bad_modes, true, &mut out).is_err() && out.is_empty());
    }
}
