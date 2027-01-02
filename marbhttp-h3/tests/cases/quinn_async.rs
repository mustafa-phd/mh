use crate::quinn_loopback::{accept_wt_session, join_driver, make_quinn_pair, open_wt_session, spawn_uni, wait_peer_settings, wt_async_cfg, QuinnH3Pair};
use marbhttp_h3::{
    encode_h3_frame, encode_h3_settings, encode_varint, H3Connection, H3Error, H3ErrorCode, H3Frame, H3FrameHeader, H3FrameType, H3Priority, H3Role, H3Setting, H3SettingId, QuinnH3Connection, QuinnH3Error,
    QuinnH3StreamFrame, QuinnH3UniStream, UniStreamType,
};
use std::time::Duration;

#[tokio::test]
async fn quinn_loopback_h3_request_response_body_trailers_and_1xx() {
    let (_cep, _sep, c_raw, s_raw) = make_quinn_pair(b"h3", false).await;

    let client = QuinnH3Connection::new_client(c_raw, crate::common::h3_cfg()).unwrap();
    let server = QuinnH3Connection::new_server(s_raw, crate::common::h3_cfg()).unwrap();

    let c_ctrl = client.open_control_streams().await.unwrap();
    let s_ctrl = server.open_control_streams().await.unwrap();
    assert_eq!(c_ctrl & 0x03, 0x02);
    assert_eq!(s_ctrl & 0x03, 0x03);

    let c_uni = spawn_uni(&client);
    let s_uni = spawn_uni(&server);

    let server_task = tokio::spawn({
        let s = server.clone();
        async move {
            let mut stream = s.accept_request_stream().await.unwrap();
            let req = match stream.recv_frame().await.unwrap().unwrap() {
                QuinnH3StreamFrame::RequestHeaders(h) => h,
                other => panic!("expected RequestHeaders, got {other:?}"),
            };
            assert_eq!(req.method(), b"POST");
            assert_eq!(req.scheme(), b"https");
            assert_eq!(req.authority(), b"example.com");
            assert_eq!(req.path(), b"/v1/echo");
            assert_eq!(req.content_length, Some(11));
            assert!(!req.fin);

            let body = match stream.recv_frame().await.unwrap().unwrap() {
                QuinnH3StreamFrame::Data { data, fin } => {
                    assert!(!fin);
                    data
                }
                other => panic!("expected Data, got {other:?}"),
            };
            assert_eq!(body, b"hello quinn");

            let trailers = match stream.recv_frame().await.unwrap().unwrap() {
                QuinnH3StreamFrame::Trailers { headers } => headers,
                other => panic!("expected Trailers, got {other:?}"),
            };
            assert_eq!(trailers.iter().collect::<Vec<_>>(), vec![(b"x-checksum".as_slice(), b"ok".as_slice())]);
            assert_eq!(stream.recv_frame().await.unwrap(), None);

            stream.send_response(&[(b":status", b"103"), (b"link", b"</style.css>; rel=preload")], false).await.unwrap();
            stream.send_response(&[(b":status", b"200"), (b"content-length", b"12")], false).await.unwrap();
            stream.send_data(b"pong from h3", true).await.unwrap();
        }
    });

    let mut req_stream = client.open_request_stream().await.unwrap();
    req_stream.set_priority(H3Priority { urgency: 1, incremental: true }).unwrap();
    req_stream.send_request(&[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"example.com"), (b":path", b"/v1/echo"), (b"content-length", b"11")], false).await.unwrap();
    req_stream.send_data(b"hello quinn", false).await.unwrap();
    req_stream.send_trailers(&[(b"x-checksum", b"ok")]).await.unwrap();

    let (status_1xx, hdrs_1xx) = match tokio::time::timeout(Duration::from_secs(5), req_stream.recv_frame()).await.unwrap().unwrap().unwrap() {
        QuinnH3StreamFrame::InformationalResponse { status, headers } => (status, headers),
        other => panic!("expected InformationalResponse, got {other:?}"),
    };
    assert_eq!(status_1xx, 103);
    assert!(hdrs_1xx.iter().any(|(k, v)| k == b"link" && v == b"</style.css>; rel=preload"));

    let resp = match tokio::time::timeout(Duration::from_secs(5), req_stream.recv_frame()).await.unwrap().unwrap().unwrap() {
        QuinnH3StreamFrame::ResponseHeaders(h) => h,
        other => panic!("expected ResponseHeaders, got {other:?}"),
    };
    assert_eq!(resp.status, 200);
    assert_eq!(resp.content_length, Some(12));
    assert!(!resp.fin);

    let resp_body = match tokio::time::timeout(Duration::from_secs(5), req_stream.recv_frame()).await.unwrap().unwrap().unwrap() {
        QuinnH3StreamFrame::Data { data, .. } => data,
        other => panic!("expected Data, got {other:?}"),
    };
    assert_eq!(resp_body, b"pong from h3");
    assert_eq!(req_stream.recv_frame().await.unwrap(), None);

    server_task.await.unwrap();

    // Wait briefly for SETTINGS exchange if not yet observed on both sides.
    wait_peer_settings(&[&client, &server]).await;
    assert!(client.stats().frames_recv > 0);
    assert!(server.stats().frames_recv > 0);

    client.close(H3ErrorCode::NoError, b"done");
    join_driver(c_uni).await;
    join_driver(s_uni).await;
}

#[tokio::test]
async fn quinn_loopback_h3_datagram_roundtrip() {
    let (_cep, _sep, c_raw, s_raw) = make_quinn_pair(b"h3", true).await;
    let cfg = crate::common::h3_cfg().with_enable_h3_datagram(true);
    let client = QuinnH3Connection::new_client(c_raw, cfg).unwrap();
    let server = QuinnH3Connection::new_server(s_raw, cfg).unwrap();

    assert!(client.max_datagram_size().is_some());
    assert!(server.max_datagram_size().is_some());

    // Pre-SETTINGS datagrams must be rejected with SettingsError before wire allocation.
    assert!(matches!(client.send_datagram(0, b"too-early"), Err(QuinnH3Error::H3(H3Error::SettingsError))));
    assert!(matches!(server.recv_datagram().await, Err(QuinnH3Error::H3(H3Error::SettingsError))));

    client.open_control_streams().await.unwrap();
    server.open_control_streams().await.unwrap();
    let c_uni = spawn_uni(&client);
    let s_uni = spawn_uni(&server);
    wait_peer_settings(&[&client, &server]).await;

    // Inactive stream IDs must be rejected with RequestRejected.
    assert!(matches!(client.send_datagram(0, b"no-stream"), Err(QuinnH3Error::H3(H3Error::RequestRejected))));

    // Open two request streams (0 and 4 -> quarter_stream_id 0 and 1) to verify no double-shift bug.
    let mut c_s0 = client.open_request_stream().await.unwrap();
    c_s0.send_request(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"dg.example"), (b":path", b"/0")], false).await.unwrap();
    let mut s_s0 = server.accept_request_stream().await.unwrap();
    assert!(matches!(s_s0.recv_frame().await.unwrap(), Some(QuinnH3StreamFrame::RequestHeaders(_))));

    let mut c_s4 = client.open_request_stream().await.unwrap();
    assert_eq!(c_s4.stream_id(), 4);
    c_s4.send_request(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"dg.example"), (b":path", b"/4")], false).await.unwrap();
    let mut s_s4 = server.accept_request_stream().await.unwrap();
    assert!(matches!(s_s4.recv_frame().await.unwrap(), Some(QuinnH3StreamFrame::RequestHeaders(_))));

    // Non-client-bidi stream IDs (e.g. 1, 2, 3) must be rejected with IdError.
    assert!(client.max_datagram_payload_size(1).is_none());
    assert!(matches!(client.send_datagram(1, b"bad-id"), Err(QuinnH3Error::H3(H3Error::IdError))));

    // Oversized datagram must be rejected with FrameTooLarge before allocation.
    let max_payload = client.max_datagram_payload_size(4).unwrap();
    assert!(matches!(client.send_datagram(4, &vec![0u8; max_payload + 1]), Err(QuinnH3Error::H3(H3Error::FrameTooLarge))));

    // Full client-initiated bidi stream IDs (0 and 4) are used consistently across send_datagram and recv_datagram.
    client.send_datagram(0, b"h3-dgram-payload").unwrap();
    let (sid, payload) = tokio::time::timeout(Duration::from_secs(5), server.recv_datagram()).await.unwrap().unwrap();
    assert_eq!((sid, payload.as_slice()), (0, b"h3-dgram-payload".as_slice()));

    client.send_datagram(4, b"h3-dgram-stream-4").unwrap();
    let (sid4, payload4) = tokio::time::timeout(Duration::from_secs(5), server.recv_datagram()).await.unwrap().unwrap();
    assert_eq!((sid4, payload4.as_slice()), (4, b"h3-dgram-stream-4".as_slice()));

    // Echoing back using the stream_id returned by recv_datagram() directly must work seamlessly.
    server.send_datagram(sid4, b"h3-dgram-ack-4").unwrap();
    let (sid2, payload2) = tokio::time::timeout(Duration::from_secs(5), client.recv_datagram()).await.unwrap().unwrap();
    assert_eq!((sid2, payload2.as_slice()), (4, b"h3-dgram-ack-4".as_slice()));

    client.close(H3ErrorCode::NoError, b"done");
    join_driver(c_uni).await;
    join_driver(s_uni).await;
}

#[tokio::test]
async fn quinn_loopback_graceful_shutdown_and_close() {
    let (_cep, _sep, c_raw, s_raw) = make_quinn_pair(b"h3", false).await;
    let client = QuinnH3Connection::new_client(c_raw, crate::common::h3_cfg()).unwrap();
    let server = QuinnH3Connection::new_server(s_raw, crate::common::h3_cfg()).unwrap();

    client.open_control_streams().await.unwrap();
    server.open_control_streams().await.unwrap();

    let c_uni = spawn_uni(&client);
    let s_uni = spawn_uni(&server);

    server.begin_graceful_shutdown().await.unwrap();
    tokio::time::timeout(Duration::from_secs(2), async {
        while client.peer_goaway_id().is_none() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(client.peer_goaway_id(), Some(marbhttp_h3::MAX_CLIENT_BIDI_STREAM_ID));

    server.finish_graceful_shutdown().await.unwrap();
    tokio::time::timeout(Duration::from_secs(2), async {
        while client.peer_goaway_id() != Some(0) {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(client.peer_goaway_id(), Some(0));

    server.close(H3ErrorCode::NoError, b"graceful");
    let closed_err = tokio::time::timeout(Duration::from_secs(2), client.closed()).await.unwrap();
    match closed_err {
        quinn::ConnectionError::ApplicationClosed(ac) => {
            assert_eq!(ac.error_code.into_inner(), H3ErrorCode::NoError.as_u64());
            assert_eq!(ac.reason.as_ref(), b"graceful");
        }
        other => panic!("expected ApplicationClosed, got {other:?}"),
    }

    join_driver(c_uni).await;
    join_driver(s_uni).await;
}

#[tokio::test]
async fn quinn_loopback_rejects_non_h3_alpn() {
    let (_cep, _sep, c_raw, s_raw) = make_quinn_pair(b"hq-29", false).await;
    let c_err = QuinnH3Connection::new_client(c_raw, crate::common::h3_cfg()).unwrap_err();
    let s_err = QuinnH3Connection::new_server(s_raw, crate::common::h3_cfg()).unwrap_err();
    assert!(matches!(c_err, QuinnH3Error::H3(H3Error::InvalidAlpn)));
    assert!(matches!(s_err, QuinnH3Error::H3(H3Error::InvalidAlpn)));
}

#[tokio::test]
async fn quinn_loopback_closed_critical_stream_closes_connection() {
    let (_cep, _sep, c_raw, s_raw) = make_quinn_pair(b"h3", false).await;
    let server = QuinnH3Connection::new_server(s_raw, crate::common::h3_cfg()).unwrap();

    // Client opens Control stream, sends SETTINGS, and illegally closes it with FIN.
    let mut ctrl = c_raw.open_uni().await.unwrap();
    let mut wire = Vec::new();
    UniStreamType::Control.encode(&mut wire).unwrap();
    encode_h3_settings(&[H3Setting { id: H3SettingId::MaxFieldSectionSize, value: 65_536 }], &mut wire).unwrap();
    ctrl.write_all(&wire).await.unwrap();
    ctrl.finish().unwrap();

    let uni = tokio::time::timeout(Duration::from_secs(2), server.accept_uni()).await.unwrap().unwrap();
    let err = match uni {
        QuinnH3UniStream::Control { stream_id, recv, buffered } => tokio::time::timeout(Duration::from_secs(2), server.drive_control_stream(stream_id, recv, buffered)).await.unwrap().unwrap_err(),
        other => panic!("expected Control stream, got {other:?}"),
    };
    assert!(matches!(err, QuinnH3Error::H3(H3Error::ClosedCriticalStream)));

    let client_closed = tokio::time::timeout(Duration::from_secs(2), c_raw.closed()).await.unwrap();
    match client_closed {
        quinn::ConnectionError::ApplicationClosed(ac) => {
            assert_eq!(ac.error_code.into_inner(), H3ErrorCode::ClosedCriticalStream.as_u64());
        }
        other => panic!("expected ApplicationClosed(ClosedCriticalStream), got {other:?}"),
    }
}

async fn send_client_control_settings(c_raw: &quinn::Connection) -> quinn::SendStream {
    let mut ctrl = c_raw.open_uni().await.unwrap();
    let mut wire = Vec::new();
    UniStreamType::Control.encode(&mut wire).unwrap();
    encode_h3_settings(&[H3Setting { id: H3SettingId::MaxFieldSectionSize, value: 65_536 }], &mut wire).unwrap();
    ctrl.write_all(&wire).await.unwrap();
    ctrl
}

#[tokio::test]
async fn quinn_uni_stalled_stream_does_not_block_control_stream() {
    let (_cep, _sep, c_raw, s_raw) = make_quinn_pair(b"h3", false).await;
    let server = QuinnH3Connection::new_server(s_raw, crate::common::h3_cfg()).unwrap();
    let s_uni = spawn_uni(&server);

    // Unauthenticated peer opens a stalled uni stream with a partial 2-byte varint and never finishes it.
    let mut stalled = c_raw.open_uni().await.unwrap();
    stalled.write_all(&[0x40]).await.unwrap();

    // Legitimate Control stream opened afterward must still be accepted and processed immediately.
    let _ctrl = send_client_control_settings(&c_raw).await;
    wait_peer_settings(&[&server]).await;
    assert_eq!(server.peer_settings().max_field_section_size, Some(65_536));
    assert!(!s_uni.is_finished());

    server.close(H3ErrorCode::NoError, b"done");
    join_driver(s_uni).await;
}

#[tokio::test]
async fn quinn_uni_reset_before_type_does_not_exit_drive_loop() {
    let (_cep, _sep, c_raw, s_raw) = make_quinn_pair(b"h3", false).await;
    let server = QuinnH3Connection::new_server(s_raw, crate::common::h3_cfg()).unwrap();
    let s_uni = spawn_uni(&server);

    // Peer opens an unclassified uni stream and immediately resets it with RESET_STREAM.
    let mut reset_uni = c_raw.open_uni().await.unwrap();
    reset_uni.reset(quinn::VarInt::from_u32(0x0100)).unwrap();

    // drive_uni_streams must treat the per-stream reset as non-fatal and continue accepting Control.
    let _ctrl = send_client_control_settings(&c_raw).await;
    wait_peer_settings(&[&server]).await;
    assert_eq!(server.peer_settings().max_field_section_size, Some(65_536));
    assert!(!s_uni.is_finished());

    server.close(H3ErrorCode::NoError, b"done");
    join_driver(s_uni).await;
}

#[tokio::test]
async fn quinn_uni_empty_fin_before_type_does_not_abort_connection() {
    let (_cep, _sep, c_raw, s_raw) = make_quinn_pair(b"h3", false).await;
    let server = QuinnH3Connection::new_server(s_raw, crate::common::h3_cfg()).unwrap();
    let s_uni = spawn_uni(&server);

    // Peer opens an unclassified uni stream and immediately closes it with FIN (0 bytes) per RFC 9114 §6.2.
    let mut empty_uni = c_raw.open_uni().await.unwrap();
    empty_uni.finish().unwrap();

    // Connection must remain open and process the subsequent Control stream cleanly.
    let _ctrl = send_client_control_settings(&c_raw).await;
    wait_peer_settings(&[&server]).await;
    assert_eq!(server.peer_settings().max_field_section_size, Some(65_536));
    assert!(c_raw.close_reason().is_none());
    assert!(!s_uni.is_finished());

    server.close(H3ErrorCode::NoError, b"done");
    join_driver(s_uni).await;
}

#[tokio::test]
async fn quinn_loopback_webtransport_uni_bidi_and_capsules() {
    let cfg = crate::common::h3_cfg().with_enable_connect_protocol(true).with_enable_h3_datagram(true).with_enable_webtransport(true).with_wt_enabled(true);
    let pair = QuinnH3Pair::established(cfg, cfg, true).await;
    let (client, server) = (&pair.client, &pair.server);

    // Establish WebTransport session on stream 0 via Extended CONNECT.
    let mut c_sess = client.open_request_stream().await.unwrap();
    let session_id = c_sess.stream_id();
    c_sess.send_request(&marbhttp_h3::webtransport_request_headers(b"wt.example", b"/wt"), false).await.unwrap();
    let (mut s_sess, _) = accept_wt_session(server).await;
    let resp = c_sess.recv_frame().await.unwrap().unwrap();
    assert!(matches!(resp, QuinnH3StreamFrame::ResponseHeaders(ref r) if r.status == 200));

    // 1. WebTransport unidirectional stream: client -> server via drive_uni_streams + accept_webtransport_uni.
    let mut c_wt_uni = client.open_webtransport_uni(session_id).await.unwrap();
    c_wt_uni.write(b"hello-wt-uni").await.unwrap();
    c_wt_uni.finish().unwrap();
    let mut s_wt_uni = tokio::time::timeout(Duration::from_secs(5), server.accept_webtransport_uni()).await.unwrap().unwrap().unwrap();
    assert_eq!(s_wt_uni.session_id(), session_id);
    let mut uni_buf = vec![0u8; 64];
    let n = s_wt_uni.read(&mut uni_buf).await.unwrap().unwrap();
    assert_eq!(&uni_buf[..n], b"hello-wt-uni");
    assert_eq!(s_wt_uni.read(&mut uni_buf).await.unwrap(), None);

    // 2. WebTransport bidirectional stream: client <-> server.
    let mut c_wt_bidi = client.open_webtransport_bidi(session_id).await.unwrap();
    c_wt_bidi.write(b"wt-bidi-ping").await.unwrap();
    c_wt_bidi.finish().unwrap();
    let mut s_wt_bidi = tokio::time::timeout(Duration::from_secs(5), server.accept_webtransport_bidi()).await.unwrap().unwrap();
    assert_eq!(s_wt_bidi.session_id(), session_id);
    let mut bidi_buf = vec![0u8; 64];
    let bn = s_wt_bidi.read(&mut bidi_buf).await.unwrap().unwrap();
    assert_eq!(&bidi_buf[..bn], b"wt-bidi-ping");
    s_wt_bidi.write(b"wt-bidi-pong").await.unwrap();
    s_wt_bidi.finish().unwrap();
    let rn = c_wt_bidi.read(&mut bidi_buf).await.unwrap().unwrap();
    assert_eq!(&bidi_buf[..rn], b"wt-bidi-pong");

    // 3. WebTransport capsules on the session stream.
    c_sess.send_capsule(&marbhttp_h3::Capsule::DrainWebTransportSession, false).await.unwrap();
    let caps = tokio::time::timeout(Duration::from_secs(5), s_sess.recv_capsules()).await.unwrap().unwrap().unwrap();
    assert_eq!(caps, vec![marbhttp_h3::QuinnH3Capsule::DrainWebTransportSession]);

    s_sess.send_capsule(&marbhttp_h3::Capsule::CloseWebTransportSession { error_code: 42, message: b"bye" }, true).await.unwrap();
    let close_caps = tokio::time::timeout(Duration::from_secs(5), c_sess.recv_capsules()).await.unwrap().unwrap().unwrap();
    assert_eq!(close_caps, vec![marbhttp_h3::QuinnH3Capsule::CloseWebTransportSession { error_code: 42, message: b"bye".to_vec() }]);

    pair.close_and_join().await;
}

#[tokio::test]
async fn quinn_concurrent_qpack_encoder_inserts_and_goaway_ordering() {
    let cfg = crate::common::h3_cfg().with_qpack_max_table_capacity(4096).with_qpack_blocked_streams(16);
    let pair = QuinnH3Pair::established(cfg, cfg, false).await;
    let (client, server) = (&pair.client, &pair.server);

    const NUM_REQS: usize = 16;
    let server_task = tokio::spawn({
        let s = server.clone();
        async move {
            let mut handles = Vec::with_capacity(NUM_REQS);
            for _ in 0..NUM_REQS {
                let mut stream = s.accept_request_stream().await.unwrap();
                handles.push(tokio::spawn(async move {
                    let req = match tokio::time::timeout(Duration::from_secs(5), stream.recv_frame()).await.unwrap().unwrap().unwrap() {
                        QuinnH3StreamFrame::RequestHeaders(h) => h,
                        other => panic!("expected RequestHeaders, got {other:?}"),
                    };
                    let custom = req.headers.iter().find(|(k, _)| k == b"x-req-id").map(|(_, v)| v.to_vec()).unwrap();
                    stream.send_response(&[(b":status", b"200"), (b"x-echo-id", custom.as_slice())], true).await.unwrap();
                }));
            }
            for h in handles {
                h.await.unwrap();
            }
        }
    });

    let mut client_handles = Vec::with_capacity(NUM_REQS);
    for i in 0..NUM_REQS {
        let c = client.clone();
        client_handles.push(tokio::spawn(async move {
            let mut stream = c.open_request_stream().await.unwrap();
            let path = format!("/item/{i}");
            let val = format!("dynamic-value-{i:04}-payload");
            stream.send_request(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"qpack.example"), (b":path", path.as_bytes()), (b"x-req-id", val.as_bytes())], true).await.unwrap();
            let resp = match tokio::time::timeout(Duration::from_secs(5), stream.recv_frame()).await.unwrap().unwrap().unwrap() {
                QuinnH3StreamFrame::ResponseHeaders(h) => h,
                other => panic!("expected ResponseHeaders, got {other:?}"),
            };
            assert_eq!(resp.status, 200);
            let echoed = resp.headers.iter().find(|(k, _)| k == b"x-echo-id").map(|(_, v)| v).unwrap();
            assert_eq!(echoed, val.as_bytes());
        }));
    }
    for h in client_handles {
        h.await.unwrap();
    }
    server_task.await.unwrap();

    // Concurrent GOAWAY calls under contention must never reorder frames on the wire.
    let ids: [u64; 8] = [400, 320, 240, 160, 120, 80, 40, 4];
    let mut goaway_handles = Vec::with_capacity(ids.len());
    for id in ids {
        let s = server.clone();
        goaway_handles.push(tokio::spawn(async move { s.send_goaway(id).await }));
    }
    let mut min_sent = u64::MAX;
    for (id, h) in ids.into_iter().zip(goaway_handles) {
        match h.await.unwrap() {
            Ok(()) => min_sent = min_sent.min(id),
            Err(QuinnH3Error::H3(H3Error::IdError)) => {}
            Err(other) => panic!("unexpected GOAWAY error for id {id}: {other:?}"),
        }
    }
    assert_ne!(min_sent, u64::MAX);
    tokio::time::timeout(Duration::from_secs(2), async {
        while client.peer_goaway_id() != Some(min_sent) {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    assert!(client.quic_connection().close_reason().is_none());

    pair.close_and_join().await;
}

#[tokio::test]
async fn quinn_pre_init_qpack_encoder_bytes_buffered_and_flushed_on_open() {
    let (_cep, _sep, c_raw, s_raw) = make_quinn_pair(b"h3", false).await;
    let cfg = crate::common::h3_cfg().with_qpack_max_table_capacity(4096).with_qpack_blocked_streams(8);
    let client = QuinnH3Connection::new_client(c_raw, cfg).unwrap();
    let server = QuinnH3Connection::new_server(s_raw, cfg).unwrap();

    // Server opens control streams and starts driving uni streams.
    server.open_control_streams().await.unwrap();
    let c_uni = spawn_uni(&client);
    let s_uni = spawn_uni(&server);

    // Wait for client to learn server's dynamic QPACK settings before client calls open_control_streams().
    wait_peer_settings(&[&client]).await;

    // Send a request with dynamic-table headers BEFORE client.open_control_streams().
    let mut c_stream = client.open_request_stream().await.unwrap();
    c_stream.send_request(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"preinit.example"), (b":path", b"/buffered"), (b"x-preinit-token", b"must-not-be-dropped-before-open")], true).await.unwrap();

    // Now open client control/QPACK streams: buffered encoder bytes must be flushed on the encoder stream.
    client.open_control_streams().await.unwrap();

    let mut s_stream = tokio::time::timeout(Duration::from_secs(5), server.accept_request_stream()).await.unwrap().unwrap();
    let req = match tokio::time::timeout(Duration::from_secs(5), s_stream.recv_frame()).await.unwrap().unwrap().unwrap() {
        QuinnH3StreamFrame::RequestHeaders(h) => h,
        other => panic!("expected RequestHeaders, got {other:?}"),
    };
    assert_eq!(req.path(), b"/buffered");
    assert!(req.headers.iter().any(|(k, v)| k == b"x-preinit-token" && v == b"must-not-be-dropped-before-open"));

    s_stream.send_response(&[(b":status", b"200")], true).await.unwrap();
    let resp = match tokio::time::timeout(Duration::from_secs(5), c_stream.recv_frame()).await.unwrap().unwrap().unwrap() {
        QuinnH3StreamFrame::ResponseHeaders(h) => h,
        other => panic!("expected ResponseHeaders, got {other:?}"),
    };
    assert_eq!(resp.status, 200);

    client.close(H3ErrorCode::NoError, b"done");
    join_driver(c_uni).await;
    join_driver(s_uni).await;
}

#[tokio::test]
async fn quinn_dynamic_qpack_blocked_request_wakes_on_encoder_stream() {
    let (_cep, _sep, c_raw, s_raw) = make_quinn_pair(b"h3", false).await;
    let cfg = crate::common::h3_cfg().with_qpack_max_table_capacity(4096).with_qpack_blocked_streams(8);
    let server = QuinnH3Connection::new_server(s_raw, cfg).unwrap();
    server.open_control_streams().await.unwrap();
    let s_uni = spawn_uni(&server);

    // Build a raw client H3Connection that knows server's QPACK capacity/blocked settings so it emits
    // dynamic-table-referencing HEADERS + encoder stream instructions separately.
    let mut raw_client_h3 = H3Connection::new(cfg.with_role(H3Role::Client));
    raw_client_h3.lifecycle_mut().on_handshake_alpn(b"h3").unwrap();
    raw_client_h3.lifecycle_mut().confirm_handshake().unwrap();
    let mut server_settings_wire = Vec::new();
    encode_h3_settings(&[H3Setting { id: H3SettingId::QpackMaxTableCapacity, value: 4096 }, H3Setting { id: H3SettingId::QpackBlockedStreams, value: 8 }], &mut server_settings_wire).unwrap();
    raw_client_h3.feed_control_frame(&server_settings_wire).unwrap();

    // Open raw client Control stream with SETTINGS.
    let _c_ctrl = send_client_control_settings(&c_raw).await;

    // Encode request HEADERS referencing a dynamic table insert, capturing encoder stream bytes separately.
    let (mut c_send, mut c_recv) = c_raw.open_bi().await.unwrap();
    let sid = u64::from(c_send.id());
    let mut hdr_wire = Vec::new();
    let mut enc_wire = Vec::new();
    raw_client_h3
        .send_headers(sid, &[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"blocked.example"), (b":path", b"/wake"), (b"x-dynamic-secret", b"unblock-me-cleanly")], &mut hdr_wire, Some(&mut enc_wire))
        .unwrap();
    assert!(!enc_wire.is_empty(), "expected QPACK encoder stream inserts for dynamic header");

    let mut data_wire = Vec::new();
    encode_h3_frame(&H3Frame::Data { payload: b"after-unblock" }, &mut data_wire).unwrap();

    // Send HEADERS + DATA + FIN BEFORE opening/writing the QPACK encoder stream!
    c_send.write_all(&hdr_wire).await.unwrap();
    c_send.write_all(&data_wire).await.unwrap();
    c_send.finish().unwrap();

    let server_req_task = tokio::spawn({
        let s = server.clone();
        async move {
            let mut stream = s.accept_request_stream().await.unwrap();
            let req = match stream.recv_frame().await.unwrap().unwrap() {
                QuinnH3StreamFrame::RequestHeaders(h) => h,
                other => panic!("expected unblocked RequestHeaders, got {other:?}"),
            };
            assert_eq!(req.path(), b"/wake");
            assert!(req.headers.iter().any(|(k, v)| k == b"x-dynamic-secret" && v == b"unblock-me-cleanly"));
            let body = match stream.recv_frame().await.unwrap().unwrap() {
                QuinnH3StreamFrame::Data { data, .. } => data,
                other => panic!("expected Data after unblocked headers, got {other:?}"),
            };
            assert_eq!(body, b"after-unblock");
            assert_eq!(stream.recv_frame().await.unwrap(), None);
            stream.send_response(&[(b":status", b"200")], true).await.unwrap();
        }
    });

    // Give the server task time to receive HEADERS and block on QPACK dynamic table.
    tokio::time::sleep(Duration::from_millis(40)).await;
    assert!(!server_req_task.is_finished(), "server stream should still be blocked awaiting QPACK encoder stream");

    // Now open the QPACK encoder stream and send the dynamic table insert instructions.
    let mut c_enc = c_raw.open_uni().await.unwrap();
    let mut enc_stream_bytes = Vec::new();
    UniStreamType::QpackEncoder.encode(&mut enc_stream_bytes).unwrap();
    enc_stream_bytes.extend_from_slice(&enc_wire);
    c_enc.write_all(&enc_stream_bytes).await.unwrap();

    // Server must wake up, decode the blocked request, and send the 200 response.
    tokio::time::timeout(Duration::from_secs(5), server_req_task).await.unwrap().unwrap();
    let mut resp_buf = vec![0u8; 256];
    let n = tokio::time::timeout(Duration::from_secs(2), c_recv.read(&mut resp_buf)).await.unwrap().unwrap().unwrap();
    assert!(n > 0);

    server.close(H3ErrorCode::NoError, b"done");
    join_driver(s_uni).await;
}

#[tokio::test]
async fn quinn_125_reset_aborted_and_early_dropped_streams_do_not_exhaust_slots() {
    let (_cep, _sep, c_raw, s_raw) = make_quinn_pair(b"h3", false).await;
    let cfg = crate::common::h3_cfg().with_max_concurrent_streams(64);
    let client = QuinnH3Connection::new_client(c_raw, cfg).unwrap();
    let server = QuinnH3Connection::new_server(s_raw, cfg).unwrap();

    client.open_control_streams().await.unwrap();
    server.open_control_streams().await.unwrap();
    let c_uni = spawn_uni(&client);
    let s_uni = spawn_uni(&server);

    const TOTAL_ABORTS: usize = 130;
    let (hdr_ack_tx, mut hdr_ack_rx) = tokio::sync::mpsc::unbounded_channel::<usize>();
    let server_task = tokio::spawn({
        let s = server.clone();
        async move {
            for i in 0..TOTAL_ABORTS {
                let mut stream = s.accept_request_stream().await.unwrap();
                let req = stream.recv_frame().await.unwrap().unwrap();
                assert!(matches!(req, QuinnH3StreamFrame::RequestHeaders(_)));
                let _ = hdr_ack_tx.send(i);
                match i % 4 {
                    0 => {
                        // Peer resets stream after server has registered HEADERS -> recv_frame returns ReadError::Reset.
                        let err = stream.recv_frame().await.unwrap_err();
                        assert!(matches!(err, QuinnH3Error::Read(quinn::ReadError::Reset(_))));
                    }
                    1 => {
                        // Server explicitly stops receive stream.
                        stream.stop(H3ErrorCode::RequestCancelled).unwrap();
                    }
                    2 => {
                        // Server drops stream handle early without reading to EOF or calling stop().
                        drop(stream);
                    }
                    _ => {
                        // Server sends response headers, then peer stops/resets.
                        let _ = stream.send_response(&[(b":status", b"200")], false).await;
                        let _ = stream.reset(H3ErrorCode::RequestCancelled);
                        drop(stream);
                    }
                }
            }

            // Final healthy request after 130 aborts must succeed cleanly (proving zero slot leaks).
            let mut final_stream = s.accept_request_stream().await.unwrap();
            let req = match final_stream.recv_frame().await.unwrap().unwrap() {
                QuinnH3StreamFrame::RequestHeaders(h) => h,
                other => panic!("expected final RequestHeaders, got {other:?}"),
            };
            assert_eq!(req.path(), b"/after-130-aborts");
            assert_eq!(final_stream.recv_frame().await.unwrap(), None);
            final_stream.send_response(&[(b":status", b"200")], true).await.unwrap();
        }
    });

    for i in 0..TOTAL_ABORTS {
        let mut stream = client.open_request_stream().await.unwrap();
        let path = format!("/abort/{i}");
        stream.send_request(&[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"slots.example"), (b":path", path.as_bytes())], false).await.unwrap();
        // Wait until server has accepted and registered the stream slot in H3Connection before resetting/dropping.
        let acked = tokio::time::timeout(Duration::from_secs(2), hdr_ack_rx.recv()).await.unwrap().unwrap();
        assert_eq!(acked, i);
        match i % 4 {
            0 => {
                stream.reset(H3ErrorCode::RequestCancelled).unwrap();
            }
            1 => {
                let _ = stream.recv_frame().await;
            }
            2 => {
                drop(stream);
            }
            _ => {
                stream.stop(H3ErrorCode::RequestCancelled).unwrap();
                stream.reset(H3ErrorCode::RequestCancelled).unwrap();
            }
        }
    }

    let mut final_req = client.open_request_stream().await.unwrap();
    final_req.send_request(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"slots.example"), (b":path", b"/after-130-aborts")], true).await.unwrap();
    let resp = match tokio::time::timeout(Duration::from_secs(5), final_req.recv_frame()).await.unwrap().unwrap().unwrap() {
        QuinnH3StreamFrame::ResponseHeaders(h) => h,
        other => panic!("expected final ResponseHeaders, got {other:?}"),
    };
    assert_eq!(resp.status, 200);
    server_task.await.unwrap();

    client.close(H3ErrorCode::NoError, b"done");
    join_driver(c_uni).await;
    join_driver(s_uni).await;
}

#[tokio::test]
async fn quinn_24_unhandled_extension_uni_streams_do_not_exhaust_uni_limit() {
    let (_cep, _sep, c_raw, s_raw) = make_quinn_pair(b"h3", false).await;
    let mut s_h3 = H3Connection::new(crate::common::h3_cfg().with_role(H3Role::Server));
    s_h3.lifecycle_mut().on_handshake_alpn(b"h3").unwrap();
    s_h3.lifecycle_mut().confirm_handshake().unwrap();
    s_h3.register_extension_uni_stream_type(0x42).unwrap();
    let server = QuinnH3Connection::from_parts(s_raw, s_h3);

    let s_uni = spawn_uni(&server);

    // Open 24 registered-but-unhandled extension uni-streams (exceeding default 16 max_uni_streams limit).
    let mut type_buf = [0u8; 8];
    let type_len = encode_varint(0x42, &mut type_buf).unwrap();
    for _ in 0..24 {
        let mut uni = c_raw.open_uni().await.unwrap();
        uni.write_all(&type_buf[..type_len]).await.unwrap();
        let _ = tokio::time::timeout(Duration::from_secs(2), uni.stopped()).await.unwrap();
    }

    // Connection must remain healthy and still accept Control SETTINGS afterward.
    let _ctrl = send_client_control_settings(&c_raw).await;
    wait_peer_settings(&[&server]).await;
    assert!(c_raw.close_reason().is_none());
    assert!(!s_uni.is_finished());

    server.close(H3ErrorCode::NoError, b"done");
    join_driver(s_uni).await;
}

#[tokio::test]
async fn quinn_truncated_uni_stream_and_critical_stream_errors() {
    // 1. Truncated stream type varint + FIN must return FrameError and close with H3_FRAME_ERROR.
    {
        let (_cep, _sep, c_raw, s_raw) = make_quinn_pair(b"h3", false).await;
        let server = QuinnH3Connection::new_server(s_raw, crate::common::h3_cfg()).unwrap();

        let mut trunc = c_raw.open_uni().await.unwrap();
        trunc.write_all(&[0x40]).await.unwrap();
        trunc.finish().unwrap();

        let err = tokio::time::timeout(Duration::from_secs(2), server.accept_uni()).await.unwrap().unwrap_err();
        assert!(matches!(err, QuinnH3Error::H3(H3Error::FrameError)), "expected FrameError, got {err:?}");

        let closed = tokio::time::timeout(Duration::from_secs(2), c_raw.closed()).await.unwrap();
        match closed {
            quinn::ConnectionError::ApplicationClosed(ac) => {
                assert_eq!(ac.error_code.into_inner(), H3ErrorCode::FrameError.as_u64());
            }
            other => panic!("expected ApplicationClosed(FrameError), got {other:?}"),
        }
    }

    // 2. Truncated QPACK encoder critical stream + FIN must return ClosedCriticalStream.
    {
        let (_cep, _sep, c_raw, s_raw) = make_quinn_pair(b"h3", false).await;
        let server = QuinnH3Connection::new_server(s_raw, crate::common::h3_cfg()).unwrap();

        let mut enc = c_raw.open_uni().await.unwrap();
        let mut wire = Vec::new();
        UniStreamType::QpackEncoder.encode(&mut wire).unwrap();
        // Partial Set Dynamic Table Capacity instruction (truncated varint).
        wire.push(0x3f);
        enc.write_all(&wire).await.unwrap();
        enc.finish().unwrap();

        let uni = tokio::time::timeout(Duration::from_secs(2), server.accept_uni()).await.unwrap().unwrap();
        let err = match uni {
            QuinnH3UniStream::QpackEncoder { stream_id, recv, buffered } => tokio::time::timeout(Duration::from_secs(2), server.drive_qpack_encoder_stream(stream_id, recv, buffered)).await.unwrap().unwrap_err(),
            other => panic!("expected QpackEncoder stream, got {other:?}"),
        };
        assert!(matches!(err, QuinnH3Error::H3(H3Error::ClosedCriticalStream)));

        let closed = tokio::time::timeout(Duration::from_secs(2), c_raw.closed()).await.unwrap();
        match closed {
            quinn::ConnectionError::ApplicationClosed(ac) => {
                assert_eq!(ac.error_code.into_inner(), H3ErrorCode::ClosedCriticalStream.as_u64());
            }
            other => panic!("expected ApplicationClosed(ClosedCriticalStream), got {other:?}"),
        }
    }
}

#[tokio::test]
async fn quinn_large_data_frame_streams_without_spurious_rejection_and_detects_truncation() {
    let (_cep, _sep, c_raw, s_raw) = make_quinn_pair(b"h3", false).await;
    // Set max_frame_payload_size to 64 KiB to prove single DATA frames >> max_frame_payload_size stream cleanly.
    let cfg = crate::common::h3_cfg().with_max_frame_payload_size(64 * 1024);
    let server = QuinnH3Connection::new_server(s_raw, cfg).unwrap();
    server.open_control_streams().await.unwrap();
    let s_uni = spawn_uni(&server);

    let _c_ctrl = send_client_control_settings(&c_raw).await;

    // 1. Single raw 256 KiB DATA frame (4x max_frame_payload_size) + 2 MiB response via send_data.
    const SINGLE_FRAME_LEN: usize = 256 * 1024;
    const MULTI_MIB_LEN: usize = 2 * 1024 * 1024;
    let payload: Vec<u8> = (0..SINGLE_FRAME_LEN).map(|i| (i % 251) as u8).collect();
    let resp_payload: Vec<u8> = (0..MULTI_MIB_LEN).map(|i| ((i * 7) % 251) as u8).collect();

    let mut raw_client_h3 = H3Connection::new(cfg.with_role(H3Role::Client));
    raw_client_h3.lifecycle_mut().on_handshake_alpn(b"h3").unwrap();
    raw_client_h3.lifecycle_mut().confirm_handshake().unwrap();

    let (mut c_send, mut c_recv) = c_raw.open_bi().await.unwrap();
    let sid = u64::from(c_send.id());
    let mut hdr_wire = Vec::new();
    let cl_str = SINGLE_FRAME_LEN.to_string();
    raw_client_h3.send_headers(sid, &[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"large.example"), (b":path", b"/upload"), (b"content-length", cl_str.as_bytes())], &mut hdr_wire, None).unwrap();
    let mut data_hdr = Vec::new();
    H3FrameHeader { frame_type: H3FrameType::Data, length: SINGLE_FRAME_LEN as u64 }.encode(&mut data_hdr).unwrap();

    let expected_req = payload.clone();
    let expected_resp = resp_payload.clone();
    let server_task = tokio::spawn({
        let s = server.clone();
        async move {
            let mut stream = s.accept_request_stream().await.unwrap();
            let req = match stream.recv_frame().await.unwrap().unwrap() {
                QuinnH3StreamFrame::RequestHeaders(h) => h,
                other => panic!("expected RequestHeaders, got {other:?}"),
            };
            assert_eq!(req.content_length, Some(SINGLE_FRAME_LEN as u64));

            let mut received = Vec::with_capacity(SINGLE_FRAME_LEN);
            while let Some(frame) = stream.recv_frame().await.unwrap() {
                match frame {
                    QuinnH3StreamFrame::Data { data, .. } => received.extend_from_slice(&data),
                    other => panic!("expected Data chunk, got {other:?}"),
                }
            }
            assert_eq!(received.len(), SINGLE_FRAME_LEN);
            assert_eq!(received, expected_req);

            let cl_resp = MULTI_MIB_LEN.to_string();
            stream.send_response(&[(b":status", b"200"), (b"content-length", cl_resp.as_bytes())], false).await.unwrap();
            stream.send_data(&expected_resp, true).await.unwrap();
        }
    });

    c_send.write_all(&hdr_wire).await.unwrap();
    c_send.write_all(&data_hdr).await.unwrap();
    c_send.write_all(&payload).await.unwrap();
    c_send.finish().unwrap();

    // Read full 2 MiB response back on client raw stream and verify total bytes received.
    let raw_resp = tokio::time::timeout(Duration::from_secs(10), c_recv.read_to_end(MULTI_MIB_LEN + 65_536)).await.unwrap().unwrap();
    assert!(raw_resp.len() > MULTI_MIB_LEN);
    server_task.await.unwrap();

    // 2. Truncated large DATA frame (declares 100_000 bytes, sends 1_000 bytes + FIN) must return FrameError.
    let (mut t_send, _t_recv) = c_raw.open_bi().await.unwrap();
    let t_sid = u64::from(t_send.id());
    let mut t_hdr = Vec::new();
    raw_client_h3.send_headers(t_sid, &[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"large.example"), (b":path", b"/trunc")], &mut t_hdr, None).unwrap();
    let mut t_data_hdr = Vec::new();
    H3FrameHeader { frame_type: H3FrameType::Data, length: 100_000 }.encode(&mut t_data_hdr).unwrap();
    t_send.write_all(&t_hdr).await.unwrap();
    t_send.write_all(&t_data_hdr).await.unwrap();
    t_send.write_all(&vec![0xaa; 1000]).await.unwrap();
    t_send.finish().unwrap();

    let mut s_trunc = tokio::time::timeout(Duration::from_secs(2), server.accept_request_stream()).await.unwrap().unwrap();
    assert!(matches!(s_trunc.recv_frame().await.unwrap(), Some(QuinnH3StreamFrame::RequestHeaders(_))));
    let got_err = loop {
        match s_trunc.recv_frame().await {
            Ok(Some(QuinnH3StreamFrame::Data { .. })) => {}
            Ok(other) => panic!("expected truncation FrameError, got {other:?}"),
            Err(err) => break err,
        }
    };
    assert!(matches!(got_err, QuinnH3Error::H3(H3Error::FrameError)), "expected FrameError on truncated DATA frame, got {got_err:?}");

    join_driver(s_uni).await;
}

#[tokio::test]
async fn quinn_h3_early_data_425_and_vectored_bytes_data() {
    use bytes::Bytes;
    use marbhttp_h3::{EarlyDataDecision, EarlyDataPolicy, TooEarlyReason, TOO_EARLY_STATUS};

    let (_c_ep, _s_ep, c_raw, s_raw) = make_quinn_pair(b"h3", false).await;
    let cfg = crate::common::h3_cfg().with_max_frame_payload_size(4096);
    let server = QuinnH3Connection::new_server(s_raw, cfg).unwrap();
    let client = QuinnH3Connection::new_client(c_raw, cfg).unwrap();

    server.open_control_streams().await.unwrap();
    client.open_control_streams().await.unwrap();
    let s_uni = spawn_uni(&server);
    let c_uni = spawn_uni(&client);

    let large_body: Vec<u8> = (0..10_000).map(|i| ((i * 31 + 7) & 0xff) as u8).collect();
    let expected_body = large_body.clone();

    let server_task = tokio::spawn(async move {
        // Stream 1: POST with Early-Data: 1 -> auto-rejected with 425 Too Early.
        let mut s1 = server.accept_request_stream().await.unwrap();
        let Some(QuinnH3StreamFrame::RequestHeaders(req1)) = s1.recv_frame().await.unwrap() else {
            panic!("expected RequestHeaders on stream 1");
        };
        assert!(req1.has_early_data_header());
        assert_eq!(server.evaluate_early_data(&req1, false, &EarlyDataPolicy::new()), EarlyDataDecision::RejectTooEarly(TooEarlyReason::UnsafeMethod));
        let dec1 = s1.reject_if_too_early(&req1, false, &EarlyDataPolicy::new()).await.unwrap();
        assert_eq!(dec1, EarlyDataDecision::RejectTooEarly(TooEarlyReason::UnsafeMethod));

        // Stream 2: GET with query string in simulated 0-RTT -> rejected under strict policy.
        let mut s2 = server.accept_request_stream().await.unwrap();
        let Some(QuinnH3StreamFrame::RequestHeaders(req2)) = s2.recv_frame().await.unwrap() else {
            panic!("expected RequestHeaders on stream 2");
        };
        let dec2 = s2.reject_if_too_early(&req2, true, &EarlyDataPolicy::strict()).await.unwrap();
        assert_eq!(dec2, EarlyDataDecision::RejectTooEarly(TooEarlyReason::QueryStringDisallowed));

        // Stream 3: GET /ok with Authorization in simulated 0-RTT -> allowed under default policy, responds via send_data_bytes (> max_frame_payload_size).
        let mut s3 = server.accept_request_stream().await.unwrap();
        let Some(QuinnH3StreamFrame::RequestHeaders(req3)) = s3.recv_frame().await.unwrap() else {
            panic!("expected RequestHeaders on stream 3");
        };
        assert!(req3.has_credentials());
        let dec3 = s3.reject_if_too_early(&req3, true, &EarlyDataPolicy::new()).await.unwrap();
        assert_eq!(dec3, EarlyDataDecision::AllowAndForwardHeader);
        let cl = expected_body.len().to_string();
        s3.send_response(&[(b":status", b"200"), (b"content-length", cl.as_bytes())], false).await.unwrap();
        let written = s3.send_data_bytes(Bytes::from(expected_body), true).await.unwrap();
        assert!(written > 10_000);
    });

    // Request 1: POST /orders with early-data: 1 -> expect 425 Too Early with content-length: 0.
    let mut c1 = client.open_request_stream().await.unwrap();
    c1.send_request(&[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"early.example"), (b":path", b"/orders"), (b"early-data", b"1")], true).await.unwrap();
    let Some(QuinnH3StreamFrame::ResponseHeaders(resp1)) = c1.recv_frame().await.unwrap() else {
        panic!("expected 425 ResponseHeaders on stream 1");
    };
    assert_eq!((resp1.status, resp1.content_length), (TOO_EARLY_STATUS, Some(0)));
    if !resp1.fin {
        assert!(c1.recv_frame().await.unwrap().is_none());
    }

    // Request 2: GET /search?q=1 -> expect 425 Too Early.
    let mut c2 = client.open_request_stream().await.unwrap();
    c2.send_request(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"early.example"), (b":path", b"/search?q=1")], true).await.unwrap();
    let Some(QuinnH3StreamFrame::ResponseHeaders(resp2)) = c2.recv_frame().await.unwrap() else {
        panic!("expected 425 ResponseHeaders on stream 2");
    };
    assert_eq!((resp2.status, resp2.content_length), (TOO_EARLY_STATUS, Some(0)));
    if !resp2.fin {
        assert!(c2.recv_frame().await.unwrap().is_none());
    }

    // Request 3: GET /ok with authorization -> expect 200 + full 10_000-byte body from send_data_bytes.
    let mut c3 = client.open_request_stream().await.unwrap();
    c3.send_request(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"early.example"), (b":path", b"/ok"), (b"authorization", b"Bearer tok")], true).await.unwrap();
    let Some(QuinnH3StreamFrame::ResponseHeaders(resp3)) = c3.recv_frame().await.unwrap() else {
        panic!("expected 200 ResponseHeaders on stream 3");
    };
    assert_eq!((resp3.status, resp3.content_length), (200, Some(10_000)));
    let mut got_body = Vec::with_capacity(10_000);
    while let Some(frame) = c3.recv_frame().await.unwrap() {
        match frame {
            QuinnH3StreamFrame::Data { data, .. } => got_body.extend_from_slice(&data),
            other => panic!("unexpected frame {other:?}"),
        }
    }
    assert_eq!(got_body, large_body);

    server_task.await.unwrap();
    client.close(H3ErrorCode::NoError, b"done");
    join_driver(s_uni).await;
    join_driver(c_uni).await;
}

#[tokio::test]
async fn quinn_h3_webtransport_drain_close_and_piggybacked_stream_payloads() {
    let cfg = wt_async_cfg(16_384, 8, 8);
    let pair = QuinnH3Pair::established(cfg, cfg, true).await;
    let (client, server) = (&pair.client, &pair.server);

    let srv_handle = tokio::spawn({
        let server = server.clone();
        async move {
            let (mut sess, sid) = accept_wt_session(&server).await;

            // Accept WT uni stream with payload bytes arriving immediately after the session ID header.
            let mut wt_uni = server.accept_webtransport_uni().await.unwrap().expect("expected WT uni stream");
            assert_eq!(wt_uni.session_id(), sid);
            let mut uni_got = Vec::new();
            let mut buf = [0u8; 64];
            while let Some(n) = wt_uni.read(&mut buf).await.unwrap() {
                uni_got.extend_from_slice(&buf[..n]);
            }
            assert_eq!(uni_got, b"uni-piggyback-payload");

            // Accept WT bidi stream and echo payload back.
            let mut wt_bidi = server.accept_webtransport_bidi().await.unwrap();
            assert_eq!(wt_bidi.session_id(), sid);
            let mut bidi_got = Vec::new();
            while let Some(n) = wt_bidi.read(&mut buf).await.unwrap() {
                bidi_got.extend_from_slice(&buf[..n]);
            }
            assert_eq!(bidi_got, b"bidi-piggyback-payload");
            wt_bidi.write(b"bidi-ack").await.unwrap();
            wt_bidi.finish().unwrap();

            // Send drain then close via ergonomic session helpers.
            sess.drain_webtransport_session().await.unwrap();
            sess.close_webtransport_session(42, b"bye").await.unwrap();
        }
    });

    let (mut c_sess, sid) = open_wt_session(client, b"wt.example", b"/ergo").await;

    let mut wt_uni = client.open_webtransport_uni(sid).await.unwrap();
    wt_uni.write(b"uni-piggyback-payload").await.unwrap();
    wt_uni.finish().unwrap();

    let mut wt_bidi = client.open_webtransport_bidi(sid).await.unwrap();
    wt_bidi.write(b"bidi-piggyback-payload").await.unwrap();
    wt_bidi.finish().unwrap();
    let mut ack = Vec::new();
    let mut buf = [0u8; 64];
    while let Some(n) = wt_bidi.read(&mut buf).await.unwrap() {
        ack.extend_from_slice(&buf[..n]);
    }
    assert_eq!(ack, b"bidi-ack");

    let mut got_drain = false;
    let mut got_close = None;
    while let Some(caps) = c_sess.recv_capsules().await.unwrap() {
        for cap in caps {
            match cap {
                marbhttp_h3::QuinnH3Capsule::DrainWebTransportSession => {
                    got_drain = true;
                }
                marbhttp_h3::QuinnH3Capsule::CloseWebTransportSession { error_code, message } => {
                    got_close = Some((error_code, message));
                }
                other => panic!("unexpected capsule {other:?}"),
            }
        }
    }
    assert!(got_drain);
    assert_eq!(got_close, Some((42, b"bye".to_vec())));

    srv_handle.await.unwrap();
    pair.close_and_join().await;
}

#[tokio::test]
async fn quinn_wt_stream_credit_replenishment() {
    let wt_cfg = wt_async_cfg(16_384, 2, 2);
    let pair = QuinnH3Pair::established(wt_cfg, wt_cfg, true).await;
    let client = pair.client.clone();
    let server = pair.server.clone();

    let srv_handle = tokio::spawn(async move {
        let (mut sess, _) = accept_wt_session(&server).await;

        // Accept 1 peer uni stream and close it (remaining 1 <= 2/2 -> replenishes uni credit to 3).
        let mut u = server.accept_webtransport_uni().await.unwrap().unwrap();
        let mut tmp = [0u8; 16];
        while u.read(&mut tmp).await.unwrap().is_some() {}
        drop(u);

        // Accept 1 peer bidi stream and finish both halves (remaining 1 <= 2/2 -> replenishes bidi credit to 3).
        let mut b = server.accept_webtransport_bidi().await.unwrap();
        while b.read(&mut tmp).await.unwrap().is_some() {}
        b.finish().unwrap();
        drop(b);

        assert!(sess.flush_wt_max_data().await.unwrap());
        // Wait for client's 3rd uni stream (only allowed once WtMaxStreamsUni was received).
        let mut u2 = server.accept_webtransport_uni().await.unwrap().unwrap();
        let mut u3 = server.accept_webtransport_uni().await.unwrap().unwrap();
        while u2.read(&mut tmp).await.unwrap().is_some() {}
        while u3.read(&mut tmp).await.unwrap().is_some() {}
        sess.close_webtransport_session(0, b"done").await.unwrap();
    });

    let (mut c_sess, sid) = open_wt_session(&client, b"localhost", b"/wt-fc").await;

    let mut u1 = client.open_webtransport_uni(sid).await.unwrap();
    u1.write(b"u1").await.unwrap();
    u1.finish().unwrap();

    let mut b1 = client.open_webtransport_bidi(sid).await.unwrap();
    b1.write(b"b1").await.unwrap();
    b1.finish().unwrap();
    let mut tmp = [0u8; 16];
    while b1.read(&mut tmp).await.unwrap().is_some() {}

    // Receive WT_MAX_STREAMS_UNI and WT_MAX_STREAMS_BIDI replenishment capsules.
    let (mut got_uni, mut got_bidi) = (false, false);
    while !(got_uni && got_bidi) {
        for cap in c_sess.recv_capsules().await.unwrap().unwrap() {
            match cap {
                marbhttp_h3::QuinnH3Capsule::WtMaxStreamsUni(max_streams) if max_streams >= 3 => got_uni = true,
                marbhttp_h3::QuinnH3Capsule::WtMaxStreamsBidi(max_streams) if max_streams >= 3 => got_bidi = true,
                _ => {}
            }
        }
    }
    // Now opening 2 more uni streams (total 3 > initial limit 2) must succeed!
    for msg in [b"u2".as_slice(), b"u3".as_slice()] {
        let mut u = client.open_webtransport_uni(sid).await.unwrap();
        u.write(msg).await.unwrap();
        u.finish().unwrap();
    }
    srv_handle.await.unwrap();
    pair.close_and_join().await;
}

#[tokio::test]
async fn wt_per_session_demux_isolation_and_split_control_replenishment() {
    let wt_cfg = wt_async_cfg(4096, 128, 128).with_max_uni_streams(128).with_wt_max_buffered_streams(16);
    let pair = QuinnH3Pair::established(wt_cfg, wt_cfg, true).await;
    let client = pair.client.clone();
    let server = pair.server.clone();

    let srv_handle = tokio::spawn(async move {
        let (mut sess_a, sid_a) = accept_wt_session(&server).await;
        let (mut sess_b, sid_b) = accept_wt_session(&server).await;

        // Do NOT accept from session A at all while session B accepts its uni & bidi streams via per-session demux.
        let mut b_uni = tokio::time::timeout(Duration::from_secs(5), server.accept_webtransport_uni_for_session(sid_b)).await.unwrap().unwrap().expect("session B uni stream must not be starved by session A");
        assert_eq!(b_uni.session_id(), sid_b);
        let mut buf = [0u8; 64];
        let mut got_uni = Vec::new();
        while let Some(n) = b_uni.read(&mut buf).await.unwrap() {
            got_uni.extend_from_slice(&buf[..n]);
        }
        assert_eq!(got_uni, b"hello-b-uni");

        // Test QuinnH3WebTransportBidiStream::split() on session B.
        let b_bidi = tokio::time::timeout(Duration::from_secs(5), server.accept_webtransport_bidi_for_session(sid_b)).await.unwrap().unwrap();
        assert_eq!(b_bidi.session_id(), sid_b);
        let (mut b_send, mut b_recv) = b_bidi.split();
        let mut got_bidi = Vec::new();
        while let Some(n) = b_recv.read(&mut buf).await.unwrap() {
            got_bidi.extend_from_slice(&buf[..n]);
        }
        assert_eq!(got_bidi, b"hello-b-bidi");
        b_send.write(b"ack-b-bidi").await.unwrap();
        b_send.finish().unwrap();

        // Verify session A still has buffered streams waiting independently.
        let a_uni = tokio::time::timeout(Duration::from_secs(5), server.accept_webtransport_uni_for_session(sid_a)).await.unwrap().unwrap().expect("session A should still have its queued streams");
        assert_eq!(a_uni.session_id(), sid_a);

        sess_a.close_webtransport_session(0, b"a-done").await.unwrap();
        sess_b.close_webtransport_session(0, b"b-done").await.unwrap();
    });

    let (_c_sess_a, sid_a) = open_wt_session(&client, b"wt.example", b"/a").await;
    let (_c_sess_b, sid_b) = open_wt_session(&client, b"wt.example", b"/b").await;

    // Flood session A beyond per-session queue capacity (16) without server accepting session A.
    for _ in 0..24 {
        let mut u = client.open_webtransport_uni(sid_a).await.unwrap();
        let _ = u.write(b"flood-a").await;
        let _ = u.finish();
    }

    // Session B must remain completely isolated and responsive.
    let mut u_b = client.open_webtransport_uni(sid_b).await.unwrap();
    u_b.write(b"hello-b-uni").await.unwrap();
    u_b.finish().unwrap();

    let b_b = client.open_webtransport_bidi(sid_b).await.unwrap();
    let (mut b_send, mut b_recv) = b_b.split();
    b_send.write(b"hello-b-bidi").await.unwrap();
    b_send.finish().unwrap();
    let mut ack = Vec::new();
    let mut buf = [0u8; 64];
    while let Some(n) = b_recv.read(&mut buf).await.unwrap() {
        ack.extend_from_slice(&buf[..n]);
    }
    assert_eq!(ack, b"ack-b-bidi");

    srv_handle.await.unwrap();
    pair.close_and_join().await;
}

#[tokio::test]
async fn wt_async_flow_control_backpressure_and_split_session_control() {
    // Tight flow-control windows: 64 bytes data, 1 uni stream, 1 bidi stream.
    let wt_cfg = wt_async_cfg(64, 1, 1);
    let pair = QuinnH3Pair::established(wt_cfg, wt_cfg, true).await;
    let client = pair.client.clone();
    let server = pair.server.clone();

    let srv_handle = tokio::spawn(async move {
        let (sess, _) = accept_wt_session(&server).await;

        // Split the session control stream! recv_capsules() must automatically flush WT_MAX_DATA / WT_MAX_STREAMS_*!
        let (mut ctrl_send, mut ctrl_recv) = sess.split();
        let cap_pump = tokio::spawn(async move { while matches!(ctrl_recv.recv_capsules().await, Ok(Some(_))) {} });

        // Accept first uni stream and consume 128 bytes (exceeding initial 64-byte window, requiring WT_MAX_DATA replenishment).
        let mut u1 = server.accept_webtransport_uni().await.unwrap().unwrap();
        let mut got = Vec::new();
        let mut buf = [0u8; 32];
        while let Some(n) = u1.read(&mut buf).await.unwrap() {
            got.extend_from_slice(&buf[..n]);
        }
        assert_eq!(got.len(), 128);
        drop(u1);

        // Dropping u1 replenishes WT_MAX_STREAMS_UNI; accept the 2nd uni stream that was waiting in open_webtransport_uni().
        let mut u2 = tokio::time::timeout(Duration::from_secs(5), server.accept_webtransport_uni()).await.unwrap().unwrap().unwrap();
        let mut got2 = Vec::new();
        while let Some(n) = u2.read(&mut buf).await.unwrap() {
            got2.extend_from_slice(&buf[..n]);
        }
        assert_eq!(got2, b"second-uni");
        drop(u2);

        ctrl_send.close_webtransport_session(0, b"ok").await.unwrap();
        cap_pump.abort();
        let _ = cap_pump.await;
    });

    let (c_sess, sid) = open_wt_session(&client, b"wt.example", b"/bp").await;

    // Pump incoming WT_MAX_DATA / WT_MAX_STREAMS_* capsules on client control stream.
    let (_c_send, mut c_recv) = c_sess.split();
    let c_cap_pump = tokio::spawn(async move { while matches!(c_recv.recv_capsules().await, Ok(Some(_))) {} });

    // Open 1st uni stream; 2nd non-blocking try_open_webtransport_uni must immediately fail with MaxConcurrentStreamsExceeded.
    let mut u1 = client.try_open_webtransport_uni(sid).await.unwrap();
    assert!(matches!(client.try_open_webtransport_uni(sid).await, Err(QuinnH3Error::H3(H3Error::MaxConcurrentStreamsExceeded))));

    // Exhaust the 64-byte WT_MAX_DATA window using try_write, then verify next try_write returns BodyTooLarge.
    let chunk = [b'x'; 64];
    u1.try_write(&chunk).await.unwrap();
    assert!(matches!(u1.try_write(b"more").await, Err(QuinnH3Error::H3(H3Error::BodyTooLarge))));

    // Async write() must wait for WT_MAX_DATA replenishment (flushed automatically by server's split recv_capsules) and succeed!
    tokio::time::timeout(Duration::from_secs(5), u1.write(&chunk)).await.unwrap().unwrap();
    u1.finish().unwrap();
    drop(u1);

    // Async open_webtransport_uni() must wait for WT_MAX_STREAMS_UNI replenishment and succeed!
    let mut u2 = tokio::time::timeout(Duration::from_secs(5), client.open_webtransport_uni(sid)).await.unwrap().unwrap();
    u2.write(b"second-uni").await.unwrap();
    u2.finish().unwrap();

    srv_handle.await.unwrap();
    let _ = c_cap_pump.await;
    pair.close_and_join().await;
}

#[tokio::test]
async fn rfc9297_datagram_drop_masque_and_0rtt_safety() {
    use marbhttp_h3::masque::{AssignedAddress, IpAddressRange, IpCapsule, RequestedAddress};
    use std::net::Ipv4Addr;

    let cfg = crate::common::h3_cfg().with_enable_connect_protocol(true).with_enable_h3_datagram(true);
    let pair = QuinnH3Pair::established(cfg, cfg, true).await;
    let client = pair.client.clone();
    let server = pair.server.clone();

    // 1. RFC 9297 §2.1: raw datagram for unknown stream (stream_id = 40 -> quarter_id = 10) is silently dropped by recv_datagram.
    let mut unknown_dg = Vec::new();
    marbhttp_h3::encode_h3_datagram(40, b"stale-unknown", &mut unknown_dg).unwrap();
    client.quic_connection().send_datagram(bytes::Bytes::from(unknown_dg)).unwrap();

    // 2. MASQUE connect-udp + connect-ip roundtrip over QuinnH3Connection.
    let srv_handle = tokio::spawn(async move {
        // Accept connect-udp stream.
        let mut udp_s = server.accept_request_stream().await.unwrap();
        let udp_req = match udp_s.recv_frame().await.unwrap().unwrap() {
            QuinnH3StreamFrame::RequestHeaders(r) => r,
            other => panic!("expected connect-udp request, got {other:?}"),
        };
        assert_eq!(udp_req.protocol(), Some(b"connect-udp".as_slice()));
        udp_s.send_masque_response().await.unwrap();

        // Receive MASQUE UDP datagram (the earlier unknown stream datagram must have been silently dropped).
        let (dg_sid, ctx_id, payload) = tokio::time::timeout(Duration::from_secs(5), server.recv_masque_datagram()).await.unwrap().unwrap();
        assert_eq!(dg_sid, udp_s.stream_id());
        assert_eq!(ctx_id, 0);
        assert_eq!(payload, b"udp-packet");
        server.send_masque_datagram(dg_sid, 0, b"udp-reply").unwrap();

        // Accept connect-ip stream and exchange IP capsules.
        let mut ip_s = server.accept_request_stream().await.unwrap();
        let ip_req = match ip_s.recv_frame().await.unwrap().unwrap() {
            QuinnH3StreamFrame::RequestHeaders(r) => r,
            other => panic!("expected connect-ip request, got {other:?}"),
        };
        assert_eq!(ip_req.protocol(), Some(b"connect-ip".as_slice()));
        ip_s.send_masque_response().await.unwrap();

        let caps = ip_s.recv_capsules().await.unwrap().unwrap();
        let ip_cap = caps[0].as_ip_capsule().unwrap();
        assert!(matches!(ip_cap, IpCapsule::AddressRequest(_)));

        let assign = [AssignedAddress { request_id: 1, addr: std::net::IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)), prefix_len: 32 }];
        ip_s.send_masque_address_assign(&assign, false).await.unwrap();
        let route = [IpAddressRange { start: std::net::IpAddr::V4(Ipv4Addr::new(10, 0, 0, 0)), end: std::net::IpAddr::V4(Ipv4Addr::new(10, 0, 0, 255)), ip_protocol: 0 }];
        ip_s.send_masque_route_advertisement(&route, true).await.unwrap();
    });

    let mut udp_c = client.open_connect_udp(b"proxy.example", b"/.well-known/masque/udp/192.0.2.1/443/").await.unwrap();
    assert!(matches!(udp_c.recv_frame().await.unwrap().unwrap(), QuinnH3StreamFrame::ResponseHeaders(r) if r.status == 200));
    assert!(client.max_masque_datagram_payload_size(udp_c.stream_id(), 0).is_some());
    client.send_masque_datagram(udp_c.stream_id(), 0, b"udp-packet").unwrap();
    let (r_sid, r_ctx, r_pay) = tokio::time::timeout(Duration::from_secs(5), client.recv_masque_datagram()).await.unwrap().unwrap();
    assert_eq!((r_sid, r_ctx, r_pay.as_slice()), (udp_c.stream_id(), 0, b"udp-reply".as_slice()));

    let mut ip_c = client.open_connect_ip(b"proxy.example", b"/.well-known/masque/ip/*/*/").await.unwrap();
    assert!(matches!(ip_c.recv_frame().await.unwrap().unwrap(), QuinnH3StreamFrame::ResponseHeaders(r) if r.status == 200));
    let req_addr = [RequestedAddress { request_id: 1, addr: std::net::IpAddr::V4(Ipv4Addr::UNSPECIFIED), prefix_len: 0 }];
    ip_c.send_masque_address_request(&req_addr, false).await.unwrap();
    let mut saw_assign = false;
    let mut saw_route = false;
    while let Some(caps) = ip_c.recv_capsules().await.unwrap() {
        for c in caps {
            match c.as_ip_capsule().unwrap() {
                IpCapsule::AddressAssign(_) => saw_assign = true,
                IpCapsule::RouteAdvertisement(_) => saw_route = true,
                _ => {}
            }
        }
    }
    assert!(saw_assign && saw_route);

    srv_handle.await.unwrap();

    // 3. Test 0-RTT confirmation race safety & rejection recovery on a fresh 0-RTT-marked connection.
    let (_cep, _sep, c_raw, s_raw) = make_quinn_pair(b"h3", false).await;
    let z_cfg = crate::common::h3_cfg().with_zero_rtt_policy(marbhttp_h3::ZeroRttPolicy::AllowAll);
    let c0 = QuinnH3Connection::from_0rtt(c_raw, z_cfg, H3Role::Client, 1).unwrap();
    let s0 = QuinnH3Connection::new_server(s_raw, z_cfg).unwrap();
    let _c0_ctrl = c0.open_control_streams().await.unwrap();
    let _s0_ctrl = s0.open_control_streams().await.unwrap();
    let c0_uni = spawn_uni(&c0);
    let s0_uni = spawn_uni(&s0);

    // Stream opened while 0-RTT is active snapshots is_early_data() == true across complete_0rtt().
    let early_stream = c0.open_request_stream().await.unwrap();
    assert!(early_stream.is_early_data());
    let (e_send, e_recv) = early_stream.split();
    assert!(e_send.is_early_data() && e_recv.is_early_data());

    // Simulate 0-RTT rejection: complete_0rtt(false) confirms 1-RTT and cleanly reopens local control & QPACK streams.
    c0.complete_0rtt(false).await.unwrap();
    assert!(!c0.is_in_early_data());
    // Previously snapshotted stream retains its true early_data value; newly opened 1-RTT stream sees false.
    assert!(e_send.is_early_data() && e_recv.is_early_data());
    let late_stream = c0.open_request_stream().await.unwrap();
    assert!(!late_stream.is_early_data());

    c0.close(H3ErrorCode::NoError, b"done");
    join_driver(c0_uni).await;
    join_driver(s0_uni).await;
    pair.close_and_join().await;
}

#[tokio::test]
async fn quinn_finished_recv_drop_then_send_drop_cleans_up_wt_session_and_datagram_stream() {
    // Allow at most 1 concurrent WebTransport session so any leaked session blocks opening session #2.
    let cfg = crate::common::h3_cfg().with_enable_connect_protocol(true).with_enable_h3_datagram(true).with_enable_webtransport(true).with_webtransport_max_sessions(1).with_wt_enabled(true);
    let pair = QuinnH3Pair::established(cfg, cfg, true).await;
    let client = pair.client.clone();
    let server = pair.server.clone();

    let (wt_cleaned_tx, wt_cleaned_rx) = tokio::sync::oneshot::channel::<u64>();
    let (dg_cleaned_tx, dg_cleaned_rx) = tokio::sync::oneshot::channel::<u64>();
    let srv_handle = tokio::spawn(async move {
        // 1. WebTransport session: peer finishes recv half -> recv drops FIRST -> send drops LATER.
        let (s_wt, wt_sid) = accept_wt_session(&server).await;

        let (s_wt_send, mut s_wt_recv) = s_wt.split();
        // Wait for client FIN on the session stream -> marks STREAM_FLAG_RECV_DONE.
        assert_eq!(tokio::time::timeout(Duration::from_secs(5), s_wt_recv.recv_frame()).await.unwrap().unwrap(), None);
        // Drop finished recv half FIRST while send half is still alive.
        drop(s_wt_recv);
        // Now drop send half -> must clean up WT session & datagram state (not skip due to premature CLEANED_UP).
        drop(s_wt_send);
        let _ = wt_cleaned_tx.send(wt_sid);

        // Second WebTransport session MUST succeed (proving the single WT session slot was NOT leaked).
        let (mut s_wt2, _) = tokio::time::timeout(Duration::from_secs(5), accept_wt_session(&server)).await.unwrap();
        s_wt2.close_webtransport_session(0, b"ok").await.unwrap();

        // 2. Normal request stream with active datagram state: recv finishes with FIN -> recv drops FIRST -> send drops without finish().
        let s_dg = tokio::time::timeout(Duration::from_secs(5), server.accept_request_stream()).await.unwrap().unwrap();
        let dg_sid = s_dg.stream_id();
        let (s_dg_send, mut s_dg_recv) = s_dg.split();
        let req = match s_dg_recv.recv_frame().await.unwrap().unwrap() {
            QuinnH3StreamFrame::RequestHeaders(h) => h,
            other => panic!("expected RequestHeaders, got {other:?}"),
        };
        if !req.fin {
            assert_eq!(s_dg_recv.recv_frame().await.unwrap(), None);
        }
        drop(s_dg_recv);
        drop(s_dg_send);
        // Active datagram state for dg_sid must be cleaned up immediately after both halves are dropped.
        assert!(matches!(server.send_datagram(dg_sid, b"stale-dg"), Err(QuinnH3Error::H3(H3Error::RequestRejected))));
        let _ = dg_cleaned_tx.send(dg_sid);
    });

    // Establish WT session #1, then finish client send half so server recv sees clean FIN.
    let (mut c_wt1, _) = open_wt_session(&client, b"wt.example", b"/s1").await;
    c_wt1.finish().unwrap();
    let wt1_sid = tokio::time::timeout(Duration::from_secs(5), wt_cleaned_rx).await.unwrap().unwrap();
    assert!(matches!(pair.server.send_datagram(wt1_sid, b"after-wt-drop"), Err(QuinnH3Error::H3(H3Error::RequestRejected))));
    drop(c_wt1);

    // Open WT session #2 (max_sessions == 1): succeeds only if session #1 was cleaned up.
    let (mut c_wt2, _) = open_wt_session(&client, b"wt.example", b"/s2").await;
    while matches!(c_wt2.recv_capsules().await, Ok(Some(_))) {}

    // Open normal GET request with FIN for datagram stream cleanup verification.
    let mut c_dg = client.open_request_stream().await.unwrap();
    c_dg.send_request(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"dg.example"), (b":path", b"/fin")], true).await.unwrap();
    let _dg_sid = tokio::time::timeout(Duration::from_secs(5), dg_cleaned_rx).await.unwrap().unwrap();

    srv_handle.await.unwrap();
    pair.close_and_join().await;
}

#[tokio::test]
async fn quinn_recv_frame_cancel_mid_select_does_not_duplicate_frames() {
    let cfg = crate::common::h3_cfg().with_qpack_max_table_capacity(4096).with_qpack_blocked_streams(16);
    let pair = QuinnH3Pair::established(cfg, cfg, false).await;
    let client = pair.client.clone();
    let server = pair.server.clone();

    const ROUNDS: usize = 8;
    let srv_handle = tokio::spawn(async move {
        for i in 0..ROUNDS {
            let mut stream = server.accept_request_stream().await.unwrap();
            let mut headers_count = 0usize;
            let mut body = Vec::new();
            let mut expected_hdr_val = None;
            loop {
                let maybe_frame = tokio::select! {
                    biased;
                    _ = tokio::task::yield_now() => continue,
                    res = stream.recv_frame() => res.unwrap(),
                };
                match maybe_frame {
                    Some(QuinnH3StreamFrame::RequestHeaders(h)) => {
                        headers_count += 1;
                        expected_hdr_val = h.headers.iter().find(|(k, _)| k == b"x-cancel-token").map(|(_, v)| v.to_vec());
                    }
                    Some(QuinnH3StreamFrame::Data { data, .. }) => body.extend_from_slice(&data),
                    Some(other) => panic!("unexpected frame {other:?}"),
                    None => break,
                }
            }
            assert_eq!(headers_count, 1, "RequestHeaders must not be duplicated or dropped on round {i}");
            assert_eq!(expected_hdr_val.as_deref(), Some(format!("tok-{i:02}").as_bytes()));
            assert_eq!(body, format!("payload-{i:02}").as_bytes());
            stream.send_response(&[(b":status", b"200")], true).await.unwrap();
        }
    });

    for i in 0..ROUNDS {
        let mut s = client.open_request_stream().await.unwrap();
        let tok = format!("tok-{i:02}");
        let body = format!("payload-{i:02}");
        s.send_request(&[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"cancel.example"), (b":path", b"/test"), (b"x-cancel-token", tok.as_bytes())], false).await.unwrap();
        s.send_data(body.as_bytes(), true).await.unwrap();
        let resp = tokio::time::timeout(Duration::from_secs(5), s.recv_frame()).await.unwrap().unwrap().unwrap();
        assert!(matches!(resp, QuinnH3StreamFrame::ResponseHeaders(r) if r.status == 200));
    }

    srv_handle.await.unwrap();
    pair.close_and_join().await;
}

#[tokio::test]
async fn quinn_flush_wt_max_data_preserves_unsent_updates_on_cancellation() {
    use core::future::Future;
    use core::task::{Context, Waker};

    let wt_cfg = wt_async_cfg(64, 2, 2);
    let pair = QuinnH3Pair::established(wt_cfg, wt_cfg, true).await;
    let client = pair.client.clone();
    let server = pair.server.clone();

    let srv_handle = tokio::spawn(async move {
        let (mut sess, _) = accept_wt_session(&server).await;

        // Trigger all 3 replenishment metrics: WT_MAX_DATA (64 bytes consumed), WT_MAX_STREAMS_UNI, and WT_MAX_STREAMS_BIDI.
        let mut u = server.accept_webtransport_uni().await.unwrap().unwrap();
        let mut tmp = [0u8; 64];
        let mut total = 0;
        while let Some(n) = u.read(&mut tmp).await.unwrap() {
            total += n;
        }
        assert_eq!(total, 64);
        drop(u);

        let mut b = server.accept_webtransport_bidi().await.unwrap();
        while b.read(&mut tmp).await.unwrap().is_some() {}
        b.finish().unwrap();
        drop(b);

        // Poll flush_wt_max_data() once with a noop waker and immediately drop (cancel) it if Pending.
        // Any in-flight or remaining queued flow-control capsules MUST be preserved and sent on the subsequent flush!
        {
            let mut fut = Box::pin(sess.flush_wt_max_data());
            let mut cx = Context::from_waker(Waker::noop());
            let _ = fut.as_mut().poll(&mut cx);
        }
        // Subsequent flush must deliver every remaining pending replenishment capsule cleanly.
        let _ = sess.flush_wt_max_data().await.unwrap();
        sess.close_webtransport_session(0, b"done").await.unwrap();
    });

    let (mut c_sess, sid) = open_wt_session(&client, b"wt.example", b"/fc-cancel").await;

    let mut u1 = client.open_webtransport_uni(sid).await.unwrap();
    u1.write(&[b'a'; 64]).await.unwrap();
    u1.finish().unwrap();

    let mut b1 = client.open_webtransport_bidi(sid).await.unwrap();
    b1.finish().unwrap();
    let mut tmp = [0u8; 16];
    while b1.read(&mut tmp).await.unwrap().is_some() {}

    let (mut got_data, mut got_uni, mut got_bidi) = (false, false, false);
    while let Some(caps) = tokio::time::timeout(Duration::from_secs(5), c_sess.recv_capsules()).await.unwrap().unwrap() {
        for cap in caps {
            match cap {
                marbhttp_h3::QuinnH3Capsule::WtMaxData(v) if v > 64 => got_data = true,
                marbhttp_h3::QuinnH3Capsule::WtMaxStreamsUni(v) if v >= 3 => got_uni = true,
                marbhttp_h3::QuinnH3Capsule::WtMaxStreamsBidi(v) if v >= 3 => got_bidi = true,
                _ => {}
            }
        }
    }
    assert!(got_data, "WT_MAX_DATA replenishment must not be dropped on cancellation");
    assert!(got_uni, "WT_MAX_STREAMS_UNI replenishment must not be dropped on cancellation");
    assert!(got_bidi, "WT_MAX_STREAMS_BIDI replenishment must not be dropped on cancellation");

    srv_handle.await.unwrap();
    pair.close_and_join().await;
}

#[tokio::test]
async fn quinn_wt_concurrent_flow_control_driver_wakeup_ordering() {
    // Single-stream, 64-byte window forces a wakeup on every single round.
    let wt_cfg = wt_async_cfg(64, 1, 1);
    let pair = QuinnH3Pair::established(wt_cfg, wt_cfg, true).await;
    let client = pair.client.clone();
    let server = pair.server.clone();

    const ROUNDS: usize = 12;
    let srv_handle = tokio::spawn(async move {
        let (sess, _) = accept_wt_session(&server).await;

        let (mut ctrl_send, mut ctrl_recv) = sess.split();
        // Drive flow-control replenishment via drive_wt_flow_control() concurrently with capsule reads and stream reads.
        let fc_driver = tokio::spawn(async move { ctrl_send.drive_wt_flow_control().await });
        let cap_reader = tokio::spawn(async move { while matches!(ctrl_recv.recv_capsules().await, Ok(Some(_))) {} });

        for _ in 0..ROUNDS {
            let mut u = tokio::time::timeout(Duration::from_secs(5), server.accept_webtransport_uni()).await.unwrap().unwrap().unwrap();
            let mut buf = [0u8; 64];
            let mut got = 0usize;
            while let Some(n) = u.read(&mut buf).await.unwrap() {
                got += n;
            }
            assert_eq!(got, 64);
            drop(u);
        }

        // Wait for client's CLOSE_WEBTRANSPORT_SESSION to wake and cleanly terminate both cap_reader and fc_driver.
        tokio::time::timeout(Duration::from_secs(5), cap_reader).await.unwrap().unwrap();
        tokio::time::timeout(Duration::from_secs(5), fc_driver).await.unwrap().unwrap().unwrap();
    });

    let (c_sess, sid) = open_wt_session(&client, b"wt.example", b"/fc-wake").await;

    let (mut c_send, mut c_recv) = c_sess.split();
    let c_cap_pump = tokio::spawn(async move { while matches!(c_recv.recv_capsules().await, Ok(Some(_))) {} });

    for r in 0..ROUNDS {
        let mut u = tokio::time::timeout(Duration::from_secs(5), client.open_webtransport_uni(sid)).await.unwrap().unwrap();
        tokio::time::timeout(Duration::from_secs(5), u.write(&[r as u8; 64])).await.unwrap().unwrap();
        u.finish().unwrap();
        drop(u);
    }

    c_send.close_webtransport_session(0, b"done").await.unwrap();
    srv_handle.await.unwrap();
    c_cap_pump.abort();
    let _ = c_cap_pump.await;
    pair.close_and_join().await;
}

#[tokio::test]
async fn quinn_async_wt_close_resets_and_stops_active_children_with_session_gone() {
    use marbhttp_h3::QuinnH3Capsule;
    let wt_cfg = wt_async_cfg(4096, 4, 4);
    let pair = QuinnH3Pair::established(wt_cfg, wt_cfg, true).await;
    let client = pair.client.clone();
    let server = pair.server.clone();

    let srv_handle = tokio::spawn(async move {
        let (mut sess, _) = accept_wt_session(&server).await;

        let mut s_bidi = tokio::time::timeout(Duration::from_secs(5), server.accept_webtransport_bidi()).await.unwrap().unwrap();
        let mut s_uni = tokio::time::timeout(Duration::from_secs(5), server.accept_webtransport_uni()).await.unwrap().unwrap().unwrap();

        let mut buf = [0u8; 32];
        let n = s_bidi.read(&mut buf).await.unwrap().unwrap();
        assert_eq!(&buf[..n], b"ping");
        let n2 = s_uni.read(&mut buf).await.unwrap().unwrap();
        assert_eq!(&buf[..n2], b"uni-ping");

        // Close the WebTransport session from the server side while child streams are still open.
        sess.close_webtransport_session(0, b"closing").await.unwrap();

        // Keep child handles alive briefly so the client observes WT_SESSION_GONE.
        tokio::time::sleep(Duration::from_millis(50)).await;
        drop(s_bidi);
        drop(s_uni);
    });

    let (mut c_sess, sid) = open_wt_session(&client, b"wt.example", b"/teardown").await;

    let mut c_bidi = client.open_webtransport_bidi(sid).await.unwrap();
    c_bidi.write(b"ping").await.unwrap();
    let mut c_uni = client.open_webtransport_uni(sid).await.unwrap();
    c_uni.write(b"uni-ping").await.unwrap();

    // Expect peer reset on c_bidi read with WT_SESSION_GONE (0x170d7b68).
    let mut buf = [0u8; 32];
    let bidi_err = tokio::time::timeout(Duration::from_secs(5), c_bidi.read(&mut buf)).await.unwrap().unwrap_err();
    assert!(matches!(bidi_err, QuinnH3Error::Read(quinn::ReadError::Reset(code)) if code.into_inner() == marbhttp_h3::WT_SESSION_GONE), "expected WT_SESSION_GONE reset on WT bidi child, got {bidi_err:?}");
    // Reading capsules on the session stream receives CLOSE_WEBTRANSPORT_SESSION and also cleans up local children.
    let caps = tokio::time::timeout(Duration::from_secs(5), c_sess.recv_capsules()).await.unwrap().unwrap().unwrap();
    assert!(caps.iter().any(|c| matches!(c, QuinnH3Capsule::CloseWebTransportSession { error_code: 0, .. })));

    srv_handle.await.unwrap();
    pair.close_and_join().await;
}

#[tokio::test]
async fn quinn_async_direct_accept_when_wt_disabled() {
    let cfg = crate::common::h3_cfg();
    assert!(!cfg.enable_webtransport);
    let pair = QuinnH3Pair::established(cfg, cfg, true).await;
    let client = pair.client.clone();
    let server = pair.server.clone();

    let srv_handle = tokio::spawn(async move {
        for expected in [b"small-body".as_slice(), b"bytes-payload-hello".as_slice()] {
            let mut stream = server.accept_request_stream().await.unwrap();
            assert!(matches!(stream.recv_frame().await.unwrap().unwrap(), QuinnH3StreamFrame::RequestHeaders(_)));
            let mut got = Vec::new();
            while let Some(frame) = stream.recv_frame().await.unwrap() {
                if let QuinnH3StreamFrame::Data { data, fin } = frame {
                    got.extend_from_slice(&data);
                    if fin {
                        break;
                    }
                }
            }
            assert_eq!(got, expected);
            stream.send_response(&[(b":status", b"200")], false).await.unwrap();
            stream.send_data_bytes(bytes::Bytes::from_static(b"ok-bytes"), true).await.unwrap();
        }
    });

    let mut s1 = client.open_request_stream().await.unwrap();
    s1.send_request(&[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"direct.example"), (b":path", b"/1")], false).await.unwrap();
    s1.send_data(b"small-body", true).await.unwrap();
    assert!(matches!(s1.recv_frame().await.unwrap().unwrap(), QuinnH3StreamFrame::ResponseHeaders(r) if r.status == 200));
    assert!(matches!(s1.recv_frame().await.unwrap().unwrap(), QuinnH3StreamFrame::Data { data, .. } if data == b"ok-bytes"));

    let mut s2 = client.open_request_stream().await.unwrap();
    s2.send_request(&[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"direct.example"), (b":path", b"/2")], false).await.unwrap();
    s2.send_data_bytes(bytes::Bytes::from_static(b"bytes-payload-hello"), true).await.unwrap();
    assert!(matches!(s2.recv_frame().await.unwrap().unwrap(), QuinnH3StreamFrame::ResponseHeaders(r) if r.status == 200));
    assert!(matches!(s2.recv_frame().await.unwrap().unwrap(), QuinnH3StreamFrame::Data { data, .. } if data == b"ok-bytes"));

    srv_handle.await.unwrap();
    pair.close_and_join().await;
}

#[tokio::test]
async fn quinn_async_send_data_bytes_chunked_and_empty_fin() {
    let cfg = crate::common::h3_cfg().with_max_frame_payload_size(512);
    let pair = QuinnH3Pair::established(cfg, cfg, true).await;
    let client = pair.client.clone();
    let server = pair.server.clone();

    let payload: Vec<u8> = (0..1_500usize).map(|i| ((i * 13 + 3) & 0xff) as u8).collect();
    let expected = payload.clone();

    let srv_handle = tokio::spawn(async move {
        let mut s1 = server.accept_request_stream().await.unwrap();
        assert!(matches!(s1.recv_frame().await.unwrap().unwrap(), QuinnH3StreamFrame::RequestHeaders(_)));
        let mut got = Vec::new();
        while let Some(frame) = s1.recv_frame().await.unwrap() {
            if let QuinnH3StreamFrame::Data { data, fin } = frame {
                got.extend_from_slice(&data);
                if fin {
                    break;
                }
            }
        }
        assert_eq!(got, expected);
        s1.send_response(&[(b":status", b"200")], false).await.unwrap();
        assert_eq!(s1.send_data_bytes(bytes::Bytes::new(), true).await.unwrap(), 2);
    });

    let mut c1 = client.open_request_stream().await.unwrap();
    c1.send_request(&[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"zc.example"), (b":path", b"/chunked")], false).await.unwrap();
    let written = c1.send_data_bytes(bytes::Bytes::from(payload), true).await.unwrap();
    assert!(written > 1_500);
    assert!(matches!(c1.recv_frame().await.unwrap().unwrap(), QuinnH3StreamFrame::ResponseHeaders(r) if r.status == 200));
    assert!(matches!(c1.recv_frame().await.unwrap().unwrap(), QuinnH3StreamFrame::Data { data, .. } if data.is_empty()));
    assert_eq!(c1.recv_frame().await.unwrap(), None);

    srv_handle.await.unwrap();
    pair.close_and_join().await;
}

#[tokio::test]
async fn quinn_async_error_paths_control_uninit_closed_stream_and_critical_uni() {
    let (_cep, _sep, c_raw, s_raw) = make_quinn_pair(b"h3", false).await;
    let client = QuinnH3Connection::new_client(c_raw.clone(), crate::common::h3_cfg()).unwrap();
    let server = QuinnH3Connection::new_server(s_raw, crate::common::h3_cfg()).unwrap();

    // 1. Control stream frames before open_control_streams() return ControlStreamNotInitialized.
    let err = client.send_goaway(0).await.unwrap_err();
    assert!(matches!(err, QuinnH3Error::ControlStreamNotInitialized));
    assert!(!err.to_string().is_empty());
    assert!(std::error::Error::source(&err).is_none());
    assert!(matches!(client.send_origin(&[b"https://example.com"]).await, Err(QuinnH3Error::ControlStreamNotInitialized)));
    assert!(matches!(client.send_priority_update(false, 0, b"u=1").await, Err(QuinnH3Error::ControlStreamNotInitialized)));

    // Verify Error::source() returns Some for tuple variants.
    let h3_err = QuinnH3Error::H3(H3Error::FrameError);
    assert!(std::error::Error::source(&h3_err).is_some());
    assert!(!h3_err.to_string().is_empty());

    // 2. Open control streams, then verify closed-stream send error on a finished request stream.
    client.open_control_streams().await.unwrap();
    server.open_control_streams().await.unwrap();
    let c_uni = spawn_uni(&client);
    let s_uni = spawn_uni(&server);
    wait_peer_settings(&[&client, &server]).await;

    let mut req = client.open_request_stream().await.unwrap();
    req.send_request(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"err.example"), (b":path", b"/")], true).await.unwrap();
    let after_fin = req.send_data(b"late", true).await.unwrap_err();
    assert!(matches!(after_fin, QuinnH3Error::Write(_) | QuinnH3Error::ClosedStream | QuinnH3Error::H3(_)), "unexpected error after FIN: {after_fin:?}");

    // 3. Duplicate QPACK decoder stream (type 0x03) triggers StreamCreationError and closes connection.
    let mut dup_dec = c_raw.open_uni().await.unwrap();
    dup_dec.write_all(&[0x03]).await.unwrap();

    let conn_err = tokio::time::timeout(Duration::from_secs(5), client.closed()).await.unwrap();
    assert!(
        matches!(conn_err, quinn::ConnectionError::ApplicationClosed(ref a) if a.error_code.into_inner() == H3ErrorCode::StreamCreationError.as_u64()),
        "expected StreamCreationError application close, got {conn_err:?}"
    );
    let _ = tokio::time::timeout(Duration::from_secs(5), s_uni).await;
    let _ = tokio::time::timeout(Duration::from_secs(5), c_uni).await;
}

#[tokio::test]
async fn quinn_async_qpack_decoder_feedback_section_ack_and_invalid_instruction() {
    // 1. Dynamic QPACK roundtrip: server decodes dynamic headers and automatically flushes
    //    SectionAcknowledgement feedback over the QPACK decoder unidirectional stream.
    let cfg = crate::common::h3_cfg().with_qpack_max_table_capacity(4096).with_qpack_blocked_streams(16);
    let pair = QuinnH3Pair::established(cfg, cfg, true).await;
    let client = pair.client.clone();
    let server = pair.server.clone();

    let srv_task = tokio::spawn(async move {
        for expected_val in [b"alpha-value-0001".as_slice(), b"alpha-value-0001".as_slice()] {
            let mut s = server.accept_request_stream().await.unwrap();
            let req = match s.recv_frame().await.unwrap().unwrap() {
                QuinnH3StreamFrame::RequestHeaders(h) => h,
                other => panic!("expected RequestHeaders, got {other:?}"),
            };
            assert!(req.headers.iter().any(|(k, v)| k == b"x-dyn-token" && v == expected_val));
            s.send_response(&[(b":status", b"200"), (b"x-srv-dyn", b"server-dynamic-entry-value")], true).await.unwrap();
        }
    });

    for path in [b"/dyn1".as_slice(), b"/dyn2".as_slice()] {
        let mut c = client.open_request_stream().await.unwrap();
        c.send_request(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"qpack.example"), (b":path", path), (b"x-dyn-token", b"alpha-value-0001")], true).await.unwrap();
        let resp = match tokio::time::timeout(Duration::from_secs(5), c.recv_frame()).await.unwrap().unwrap().unwrap() {
            QuinnH3StreamFrame::ResponseHeaders(h) => h,
            other => panic!("expected ResponseHeaders, got {other:?}"),
        };
        assert_eq!(resp.status, 200);
        assert!(resp.headers.iter().any(|(k, v)| k == b"x-srv-dyn" && v == b"server-dynamic-entry-value"));
        assert_eq!(c.recv_frame().await.unwrap(), None);
    }

    srv_task.await.unwrap();
    pair.close_and_join().await;

    // 2. Invalid QPACK decoder instruction (InsertCountIncrement(0) == 0x00) on peer's QPACK decoder
    //    stream triggers H3Error::QpackDecoderStreamError and closes the QUIC connection.
    let (_cep, _sep, c_raw, s_raw) = make_quinn_pair(b"h3", false).await;
    let client2 = QuinnH3Connection::new_client(c_raw.clone(), cfg).unwrap();
    let server2 = QuinnH3Connection::new_server(s_raw, cfg).unwrap();
    server2.open_control_streams().await.unwrap();

    // Send raw client Control stream (SETTINGS) and raw QPACK Decoder stream with invalid 0x00 instruction.
    let _c_ctrl = send_client_control_settings(&c_raw).await;
    let mut bad_dec = c_raw.open_uni().await.unwrap();
    bad_dec.write_all(&[0x03, 0x00]).await.unwrap();

    let dec_err = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let QuinnH3UniStream::QpackDecoder { stream_id, recv, buffered } = server2.accept_uni().await.unwrap() {
                return server2.drive_qpack_decoder_stream(stream_id, recv, buffered).await.unwrap_err();
            }
        }
    })
    .await
    .unwrap();
    assert!(matches!(dec_err, QuinnH3Error::H3(H3Error::QpackDecoderStreamError)), "expected QpackDecoderStreamError, got {dec_err:?}");

    let c2_closed = tokio::time::timeout(Duration::from_secs(5), client2.closed()).await.unwrap();
    assert!(
        matches!(c2_closed, quinn::ConnectionError::ApplicationClosed(ref a) if a.error_code.into_inner() == H3ErrorCode::QpackDecoderStreamError.as_u64()),
        "expected QpackDecoderStreamError application close, got {c2_closed:?}"
    );
}

#[test]
fn zero_rtt_settings_cache_roundtrip_and_downgrade_validation() {
    let cache = marbhttp_h3::ZeroRttSettingsCache::new(2);
    let s1 = marbhttp_h3::PeerSettings::new().with_max_field_section_size(Some(8192)).with_h3_datagram(true).with_enable_connect_protocol(true);
    cache.insert("origin-a.example:443", s1);
    cache.insert("origin-b.example:443", marbhttp_h3::PeerSettings::default());
    assert_eq!(cache.get("origin-a.example:443").and_then(|s| s.max_field_section_size), Some(8192));
    cache.insert("origin-c.example:443", marbhttp_h3::PeerSettings::default());
    assert!(cache.get("origin-a.example:443").is_none() && cache.get("origin-b.example:443").is_some() && cache.get("origin-c.example:443").is_some());
    let mut conn = H3Connection::with_role_established(marbhttp_h3::H3Config::new().with_enable_h3_datagram(true), H3Role::Client);
    assert!(conn.restore_zero_rtt_settings(s1).is_ok() && conn.h3_datagram_enabled());
    let mut settings_wire = Vec::new();
    assert!(H3Connection::with_role_established(marbhttp_h3::H3Config::new().with_max_field_section_size(4096), H3Role::Server).encode_local_control_stream(&mut settings_wire).is_ok());
    assert!(matches!(conn.feed_control_frame(&settings_wire[1..]), Err(H3Error::SettingsError)));
}

#[tokio::test]
async fn p2_quinn_webtransport_session_handle_datagram_demux_and_blocked_flow() {
    let pair = QuinnH3Pair::established(wt_async_cfg(65536, 8, 8), wt_async_cfg(65536, 8, 8), true).await;
    let c_dgram = tokio::spawn({
        let c = pair.client.clone();
        async move {
            let _ = c.drive_webtransport_datagrams().await;
        }
    });
    let s_dgram = tokio::spawn({
        let s = pair.server.clone();
        async move {
            let _ = s.drive_webtransport_datagrams().await;
        }
    });

    let srv_task = tokio::spawn({
        let s = pair.server.clone();
        async move {
            let mut stream = s.accept_request_stream().await.unwrap();
            let req = match stream.recv_frame().await.unwrap().unwrap() {
                QuinnH3StreamFrame::RequestHeaders(h) => h,
                other => panic!("expected RequestHeaders, got {other:?}"),
            };
            assert_eq!(req.protocol(), Some(b"webtransport".as_slice()));
            stream.send_response(&[(b":status", b"200")], false).await.unwrap();
            let session = s.accept_webtransport_session(stream);
            let got = tokio::time::timeout(Duration::from_secs(5), session.recv_datagram()).await.unwrap().unwrap();
            assert_eq!(got.as_deref(), Some(b"hello-wt-dgram".as_slice()));
            session.send_datagram(b"pong-wt-dgram").unwrap();
            session
        }
    });

    let cli_session = pair.client.open_webtransport_session(b"wt.example", b"/session").await.unwrap();
    assert_eq!(cli_session.response().map(|r| r.status), Some(200));
    cli_session.send_datagram(b"hello-wt-dgram").unwrap();
    let echoed = tokio::time::timeout(Duration::from_secs(5), cli_session.recv_datagram()).await.unwrap().unwrap();
    assert_eq!(echoed.as_deref(), Some(b"pong-wt-dgram".as_slice()));
    let _srv_session = srv_task.await.unwrap();
    c_dgram.abort();
    s_dgram.abort();
    pair.close_and_join().await;
}

#[tokio::test]
async fn wt_peer_closed_session_cleans_up_wt_fc_pending() {
    use marbhttp_h3::QuinnH3Capsule;

    // Verify wt_fc_pending is cleaned up on peer FIN (no CLOSE capsule), peer CLOSE capsule, and peer RESET_STREAM.
    for close_mode in [0u8, 1, 2] {
        let pair = QuinnH3Pair::established(wt_async_cfg(1024, 4, 4), wt_async_cfg(1024, 4, 4), true).await;
        let srv_task = tokio::spawn({
            let s = pair.server.clone();
            async move {
                let mut stream = s.accept_request_stream().await.unwrap();
                let req = match stream.recv_frame().await.unwrap().unwrap() {
                    QuinnH3StreamFrame::RequestHeaders(h) => h,
                    other => panic!("expected RequestHeaders, got {other:?}"),
                };
                assert_eq!(req.protocol(), Some(b"webtransport".as_slice()));
                stream.send_response(&[(b":status", b"200")], false).await.unwrap();
                let mut session = s.accept_webtransport_session(stream);

                // Consume >50% of initial WT data window (600B of 1024B) + close a WT uni stream so wt_fc_pending is populated.
                let mut wt_in = tokio::time::timeout(Duration::from_secs(5), session.accept_uni()).await.unwrap().unwrap().unwrap();
                let mut total = 0usize;
                let mut tmp = [0u8; 1024];
                while let Some(n) = wt_in.read(&mut tmp).await.unwrap() {
                    total += n;
                }
                assert_eq!(total, 600);
                drop(wt_in);

                // Wait for peer to close the WebTransport session (without flushing wt_fc_pending first).
                match close_mode {
                    0 => {
                        // Peer sends FIN directly on the Extended CONNECT stream (no CLOSE_WEBTRANSPORT_SESSION capsule).
                        assert_eq!(tokio::time::timeout(Duration::from_secs(5), session.stream_mut().recv_frame()).await.unwrap().unwrap(), None);
                    }
                    1 => {
                        // Peer sends CLOSE_WEBTRANSPORT_SESSION capsule with FIN.
                        let caps = tokio::time::timeout(Duration::from_secs(5), session.recv_capsules()).await.unwrap().unwrap().unwrap();
                        assert!(matches!(caps.as_slice(), [QuinnH3Capsule::CloseWebTransportSession { error_code: 77, message }] if message == b"bye"));
                    }
                    _ => {
                        // Peer resets the Extended CONNECT stream.
                        let err = tokio::time::timeout(Duration::from_secs(5), session.stream_mut().recv_frame()).await.unwrap().unwrap_err();
                        assert!(matches!(err, QuinnH3Error::Read(quinn::ReadError::Reset(_))), "expected Reset, got {err:?}");
                    }
                }

                // wt_fc_pending must already be cleaned up: flush_flow_control returns Ok(false) and drive_wt_flow_control exits cleanly.
                assert!(!session.flush_flow_control().await.unwrap(), "wt_fc_pending leaked for close_mode={close_mode}");
                let (mut send, _recv) = session.into_stream().split();
                tokio::time::timeout(Duration::from_secs(5), send.drive_wt_flow_control()).await.unwrap().unwrap();
            }
        });

        let mut cli_session = pair.client.open_webtransport_session(b"wt.example", b"/fc-leak").await.unwrap();
        assert_eq!(cli_session.response().map(|r| r.status), Some(200));

        let mut wt_out = cli_session.open_uni().await.unwrap();
        wt_out.write(&[0xABu8; 600]).await.unwrap();
        wt_out.finish().unwrap();

        // Give server a moment to read the child stream and queue wt_fc_pending, then close session via the selected mode.
        tokio::time::sleep(Duration::from_millis(20)).await;
        match close_mode {
            0 => cli_session.stream_mut().finish().unwrap(),
            1 => {
                let _ = cli_session.close(77, b"bye").await.unwrap();
            }
            _ => cli_session.stream_mut().reset(H3ErrorCode::NoError).unwrap(),
        }

        srv_task.await.unwrap();
        pair.close_and_join().await;
    }
}

#[tokio::test]
async fn quinn_masque_connect_ip_propagates_malformed_capsule_errors_and_ignores_unknown() {
    use core::net::{IpAddr, Ipv4Addr};
    use marbhttp_h3::masque::{AssignedAddress, CAPSULE_TYPE_ADDRESS_ASSIGN, CAPSULE_TYPE_ADDRESS_REQUEST, CAPSULE_TYPE_ROUTE_ADVERTISEMENT};
    use marbhttp_h3::Capsule;

    let cfg = crate::common::h3_cfg().with_enable_connect_protocol(true).with_enable_h3_datagram(true);
    let pair = QuinnH3Pair::established(cfg, cfg, true).await;

    // 1. Unknown extension capsule (0x4242) is ignored per RFC 9297 §3.2 while valid ADDRESS_ASSIGN + DATAGRAM succeed.
    let srv_ok = tokio::spawn({
        let s = pair.server.clone();
        async move {
            let mut st = s.accept_request_stream().await.unwrap();
            let req = match st.recv_frame().await.unwrap().unwrap() {
                QuinnH3StreamFrame::RequestHeaders(h) => h,
                other => panic!("expected RequestHeaders, got {other:?}"),
            };
            assert_eq!(req.protocol(), Some(b"connect-ip".as_slice()));
            st.send_masque_response().await.unwrap();
            let mut tun = s.accept_masque_tunnel(st, true).unwrap();
            tun.stream_mut().send_capsule(&Capsule::Unknown { capsule_type: 0x4242, value: b"ignored-ext" }, false).await.unwrap();
            tun.stream_mut().send_masque_address_assign(&[AssignedAddress { request_id: 1, addr: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)), prefix_len: 32 }], false).await.unwrap();
            // Send a DATAGRAM capsule directly so recv_packet processes all capsules on the stream.
            let mut dgram_payload = Vec::new();
            marbhttp_h3::masque::encode_masque_datagram(0, b"ip-payload", &mut dgram_payload).unwrap();
            tun.stream_mut().send_capsule(&Capsule::Datagram { payload: &dgram_payload }, true).await.unwrap();
        }
    });

    let mut cli_tun = pair.client.open_masque_ip_tunnel(b"proxy.example", b"/.well-known/masque/ip/").await.unwrap();
    assert_eq!(cli_tun.response().map(|r| r.status), Some(200));
    let pkt = tokio::time::timeout(Duration::from_secs(5), cli_tun.recv_packet()).await.unwrap().unwrap();
    assert_eq!(pkt, Some((0, b"ip-payload".to_vec())));
    assert!(cli_tun.ip_session().unwrap().is_assigned(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))));
    srv_ok.await.unwrap();

    // 2. Malformed RFC 9484 CONNECT-IP capsules (0x01, 0x02, 0x03) must propagate H3Error::CapsuleError.
    let malformed_cases: &[(u64, &[u8])] = &[
        // ADDRESS_ASSIGN (0x01): truncated IPv4 address.
        (CAPSULE_TYPE_ADDRESS_ASSIGN, &[0x01, 0x04, 10, 0]),
        // ADDRESS_REQUEST (0x02): forbidden request_id == 0 with IPv4 10.0.0.1/32.
        (CAPSULE_TYPE_ADDRESS_REQUEST, &[0x00, 0x04, 10, 0, 0, 1, 32]),
        // ROUTE_ADVERTISEMENT (0x03): start (10.0.0.2) > end (10.0.0.1).
        (CAPSULE_TYPE_ROUTE_ADVERTISEMENT, &[0x04, 10, 0, 0, 2, 10, 0, 0, 1, 0]),
    ];

    for &(cap_ty, bad_val) in malformed_cases {
        let srv_bad = tokio::spawn({
            let s = pair.server.clone();
            async move {
                let mut st = s.accept_request_stream().await.unwrap();
                assert!(matches!(st.recv_frame().await.unwrap().unwrap(), QuinnH3StreamFrame::RequestHeaders(_)));
                st.send_masque_response().await.unwrap();
                st.send_capsule(&Capsule::Unknown { capsule_type: cap_ty, value: bad_val }, true).await.unwrap();
            }
        });

        let mut bad_tun = pair.client.open_masque_ip_tunnel(b"proxy.example", b"/.well-known/masque/ip/").await.unwrap();
        assert_eq!(bad_tun.response().map(|r| r.status), Some(200));
        let err = tokio::time::timeout(Duration::from_secs(5), bad_tun.recv_packet()).await.unwrap().unwrap_err();
        assert!(matches!(err, QuinnH3Error::H3(H3Error::CapsuleError)), "expected CapsuleError for type {cap_ty:#x}, got {err:?}");
        srv_bad.await.unwrap();
    }

    pair.close_and_join().await;
}

#[test]
fn zero_rtt_settings_cache_update_remove_and_early_data_policy_edge_cases() {
    use marbhttp_h3::{EarlyDataDecision, EarlyDataPolicy, EarlyDataRequest, PeerSettings, ZeroRttSettingsCache};

    let cache = ZeroRttSettingsCache::new(2);
    assert!(cache.is_empty());
    let s_old = PeerSettings::new().with_max_field_section_size(Some(4096)).with_h3_datagram(true);
    let s_new = PeerSettings::new().with_max_field_section_size(Some(16_384)).with_h3_datagram(true).with_enable_connect_protocol(true);
    cache.insert("edge.example:443", s_old);
    // Updating an existing origin overwrites in-place without growing len.
    cache.insert("edge.example:443", s_new);
    assert_eq!(cache.len(), 1);
    assert_eq!(cache.get("edge.example:443").and_then(|s| s.max_field_section_size), Some(16_384));
    assert_eq!(cache.remove("edge.example:443"), Some(s_new));
    assert!(cache.is_empty());

    // Compatible server SETTINGS (equal or greater limits) after 0-RTT restore succeeds.
    let mut conn = H3Connection::with_role_established(marbhttp_h3::H3Config::new().with_enable_h3_datagram(true).with_enable_connect_protocol(true), H3Role::Client);
    conn.restore_zero_rtt_settings(s_new).unwrap();
    let mut srv_settings = Vec::new();
    H3Connection::with_role_established(marbhttp_h3::H3Config::new().with_max_field_section_size(32_768).with_enable_h3_datagram(true).with_enable_connect_protocol(true), H3Role::Server)
        .encode_local_control_stream(&mut srv_settings)
        .unwrap();
    assert!(conn.feed_control_frame(&srv_settings[1..]).is_ok());

    // EarlyDataPolicy: safe GET allowed in 0-RTT, unsafe POST rejected with 425 Too Early.
    let policy = EarlyDataPolicy::new();
    let get_req = EarlyDataRequest { method: b"GET", target: b"/items", received_in_early_data: true, has_early_data_header: false, has_credentials: false };
    let post_req = EarlyDataRequest { method: b"POST", target: b"/items", received_in_early_data: true, has_early_data_header: false, has_credentials: false };
    assert!(matches!(policy.evaluate(&get_req), EarlyDataDecision::Allow | EarlyDataDecision::AllowAndForwardHeader));
    assert!(matches!(policy.evaluate(&post_req), EarlyDataDecision::RejectTooEarly(_)));
}

#[tokio::test]
async fn quinn_wt_concurrent_bidi_teardown_no_deadlock_and_masque_malformed_dgram_isolation() {
    let pair = QuinnH3Pair::established(wt_async_cfg(1 << 20, 32, 32), wt_async_cfg(1 << 20, 32, 32), true).await;
    let (server, client) = (pair.server.clone(), pair.client.clone());

    // 1. Concurrent WebTransport bidi stream open/split/drop stresses finish_wt_bidi_half + enqueue_wt_stream
    // to verify strict lock ordering (wt_demux -> h3) never AB-BA deadlocks.
    let s_wt = server.clone();
    let srv_wt = tokio::spawn(async move {
        let mut sess_stream = s_wt.accept_request_stream().await.unwrap();
        assert!(matches!(sess_stream.recv_frame().await.unwrap(), Some(QuinnH3StreamFrame::RequestHeaders(_))));
        sess_stream.send_response(&[(b":status", b"200")], false).await.unwrap();
        let sess = s_wt.accept_webtransport_session(sess_stream);
        let mut tasks = Vec::new();
        for _ in 0..16 {
            let b = tokio::time::timeout(Duration::from_secs(5), sess.accept_bidi()).await.unwrap().unwrap();
            tasks.push(tokio::spawn(async move {
                let (mut tx, mut rx) = b.split();
                let mut buf = [0u8; 16];
                let _ = rx.read(&mut buf).await;
                let _ = tx.finish();
            }));
        }
        for t in tasks {
            t.await.unwrap();
        }
    });

    let c_sess = client.open_webtransport_session(b"wt.example", b"/deadlock-test").await.unwrap();
    assert_eq!(c_sess.response().map(|r| r.status), Some(200));
    let mut c_tasks = Vec::new();
    for _ in 0..16 {
        let b = tokio::time::timeout(Duration::from_secs(5), c_sess.open_bidi()).await.unwrap().unwrap();
        c_tasks.push(tokio::spawn(async move {
            let (mut tx, mut rx) = b.split();
            let _ = tx.write(b"ping").await;
            let _ = tx.finish();
            let mut buf = [0u8; 16];
            let _ = rx.read(&mut buf).await;
        }));
    }
    for t in c_tasks {
        t.await.unwrap();
    }
    tokio::time::timeout(Duration::from_secs(5), srv_wt).await.unwrap().unwrap();

    // 2. Malformed MASQUE datagram (empty context-id payload) must be dropped without aborting drive_masque_datagrams.
    let s_dg = server.clone();
    let dg_driver = tokio::spawn(async move { s_dg.drive_masque_datagrams().await });
    let s_tun = server.clone();
    let srv_tun = tokio::spawn(async move {
        let mut st = s_tun.accept_request_stream().await.unwrap();
        assert!(matches!(st.recv_frame().await.unwrap(), Some(QuinnH3StreamFrame::RequestHeaders(_))));
        st.send_masque_response().await.unwrap();
        let mut tun = s_tun.accept_masque_tunnel(st, false).unwrap();
        tokio::time::timeout(Duration::from_secs(5), tun.recv_packet()).await.unwrap().unwrap()
    });

    let mut c_tun = client.open_masque_udp_tunnel(b"proxy.example", b"/.well-known/masque/udp/192.0.2.1/443/").await.unwrap();
    assert_eq!(c_tun.response().map(|r| r.status), Some(200));
    // Send a malformed MASQUE datagram (valid H3 quarter-stream-id for tunnel, but empty MASQUE payload -> missing context_id).
    client.send_datagram(c_tun.stream_id(), b"").unwrap();
    // Immediately send a valid MASQUE datagram: must still arrive!
    c_tun.send_packet(0, b"after-malformed").await.unwrap();
    let got = srv_tun.await.unwrap();
    assert_eq!(got, Some((0, b"after-malformed".to_vec())));
    client.close(H3ErrorCode::NoError, b"done");
    let _ = tokio::time::timeout(Duration::from_secs(5), dg_driver).await;
}

#[tokio::test]
async fn quinn_restore_zero_rtt_settings_error_path_does_not_deadlock() {
    let pair = QuinnH3Pair::established(marbhttp_h3::H3Config::new(), marbhttp_h3::H3Config::new(), true).await;
    // Peer 1-RTT SETTINGS have already been exchanged by QuinnH3Pair::established(..., true),
    // so calling restore_zero_rtt_settings now returns H3Error::SettingsError (connection-scoped),
    // which invokes propagate_conn_error -> close_with_h3_code -> lock_h3().
    let client = pair.client.clone();
    let res = tokio::time::timeout(Duration::from_secs(5), tokio::task::spawn_blocking(move || client.restore_zero_rtt_settings(marbhttp_h3::PeerSettings::new().with_max_field_section_size(Some(8192)))))
        .await
        .expect("restore_zero_rtt_settings deadlocked on error path")
        .unwrap();
    assert!(matches!(res, Err(QuinnH3Error::H3(H3Error::SettingsError))), "expected SettingsError, got {res:?}");
    let closed = tokio::time::timeout(Duration::from_secs(5), pair.server.closed()).await.unwrap();
    assert!(matches!(closed, quinn::ConnectionError::ApplicationClosed(ref a) if a.error_code.into_inner() == H3ErrorCode::SettingsError.as_u64()), "expected peer SettingsError close, got {closed:?}");
}

#[tokio::test]
async fn quinn_cancel_qpack_decoder_flush_and_capsule_write_under_select() {
    use core::future::Future;
    use core::task::{Context, Waker};

    // 1. Repeatedly cancel recv_frame() inside tokio::select! with dynamic QPACK enabled so
    //    flush_qpack_decoder() is interrupted mid-flight; verify zero dropped/truncated Section Acks.
    let qpack_cfg = crate::common::h3_cfg().with_qpack_max_table_capacity(4096).with_qpack_blocked_streams(16);
    let pair = QuinnH3Pair::established(qpack_cfg, qpack_cfg, false).await;
    let client = pair.client.clone();
    let server = pair.server.clone();

    const ROUNDS: usize = 16;
    let srv_handle = tokio::spawn(async move {
        for i in 0..ROUNDS {
            let mut st = server.accept_request_stream().await.unwrap();
            let mut saw_hdr = false;
            loop {
                let frame = tokio::select! {
                    biased;
                    _ = tokio::task::yield_now() => continue,
                    r = st.recv_frame() => r.unwrap(),
                };
                match frame {
                    Some(QuinnH3StreamFrame::RequestHeaders(h)) => {
                        saw_hdr = true;
                        let expected = format!("val-{i:02}");
                        assert!(h.headers.iter().any(|(k, v)| k == b"x-qpack-cancel" && v == expected.as_bytes()));
                    }
                    Some(QuinnH3StreamFrame::Data { .. }) => {}
                    Some(other) => panic!("unexpected frame {other:?}"),
                    None => break,
                }
            }
            assert!(saw_hdr);
            st.send_response(&[(b":status", b"200")], true).await.unwrap();
        }
    });

    for i in 0..ROUNDS {
        let mut s = client.open_request_stream().await.unwrap();
        let val = format!("val-{i:02}");
        s.send_request(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"qpack-cancel.example"), (b":path", b"/item"), (b"x-qpack-cancel", val.as_bytes())], true).await.unwrap();
        let resp = tokio::time::timeout(Duration::from_secs(5), s.recv_frame()).await.unwrap().unwrap().unwrap();
        assert!(matches!(resp, QuinnH3StreamFrame::ResponseHeaders(r) if r.status == 200));
    }
    srv_handle.await.unwrap();
    pair.close_and_join().await;

    // 2. Cancel write_capsule_on_send() mid-write with a large capsule under QUIC backpressure,
    //    then send a follow-up capsule and verify exact framing with zero duplication or truncation.
    let wt_cfg = wt_async_cfg(1024, 4, 4).with_max_frame_payload_size(512 * 1024);
    let wt_pair = QuinnH3Pair::established(wt_cfg, wt_cfg, true).await;
    let wt_client = wt_pair.client.clone();
    let wt_server = wt_pair.server.clone();

    let big_payload = vec![0x5Au8; 200_000];
    let expected_big = big_payload.clone();
    let wt_srv = tokio::spawn(async move {
        let (mut sess, _) = accept_wt_session(&wt_server).await;
        let mut got_big = false;
        let mut got_small = false;
        while let Some(caps) = tokio::time::timeout(Duration::from_secs(5), sess.recv_capsules()).await.unwrap().unwrap() {
            for cap in caps {
                match cap {
                    marbhttp_h3::QuinnH3Capsule::Datagram(p) if p == expected_big => {
                        assert!(!got_big, "large capsule must not be duplicated after cancellation");
                        got_big = true;
                    }
                    marbhttp_h3::QuinnH3Capsule::Datagram(p) if p == b"after-cancel" => got_small = true,
                    marbhttp_h3::QuinnH3Capsule::CloseWebTransportSession { .. } => {}
                    other => panic!("unexpected capsule {other:?}"),
                }
            }
        }
        assert!(got_big, "large capsule must arrive intact after cancellation");
        assert!(got_small, "follow-up capsule must arrive intact after cancellation");
    });

    let (mut c_sess, _) = open_wt_session(&wt_client, b"wt.example", b"/cap-cancel").await;
    let big_cap = marbhttp_h3::Capsule::Datagram { payload: &big_payload };
    // Poll send_capsule once and immediately drop it (cancelling mid-write under QUIC flow control).
    {
        let mut fut = Box::pin(c_sess.send_capsule(&big_cap, false));
        let mut cx = Context::from_waker(Waker::noop());
        let _ = fut.as_mut().poll(&mut cx);
    }
    // Subsequent capsule write MUST finish draining the partial big_cap first before framing the new capsule!
    c_sess.send_capsule(&marbhttp_h3::Capsule::Datagram { payload: b"after-cancel" }, false).await.unwrap();
    c_sess.close_webtransport_session(0, b"done").await.unwrap();

    wt_srv.await.unwrap();
    wt_pair.close_and_join().await;
}

#[tokio::test]
async fn p1_p2_pool_singleflight_select_target_goaway_and_cancel() {
    use marbhttp_h3::quinn_async::QuinnH3ClientPool;
    use marbhttp_h3::H3Config;
    use marbhttp_header_secure::pool::{PoolConfig, PoolKey};
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    };
    use tokio::sync::Notify;

    let pcfg = PoolConfig::new().with_max_active_per_origin(1);
    let pool = Arc::new(QuinnH3ClientPool::new(pcfg, Default::default()));
    let key = PoolKey::new(b"https", b"sf.example", 443);

    // 1. select_target must NOT leak dial slots before acquire_or_dial.
    let _ = pool.select_target(&key, &[b"h3"]).unwrap();
    let _ = pool.select_target(&key, &[b"h3"]).unwrap();

    // 2. Concurrent acquire_or_dial with max_per_origin == 1 coalesces behind a single dial.
    let dial_count = Arc::new(AtomicUsize::new(0));
    let release = Arc::new(Notify::new());
    let started = Arc::new(Notify::new());
    let pair = QuinnH3Pair::established(H3Config::new(), H3Config::new(), false).await;

    let p1 = Arc::clone(&pool);
    let k1 = key.clone();
    let d1 = Arc::clone(&dial_count);
    let r1 = Arc::clone(&release);
    let s1 = Arc::clone(&started);
    let c1 = pair.client.clone();
    let t1 = tokio::spawn(async move {
        p1.acquire_or_dial(&k1, 16, || async move {
            d1.fetch_add(1, Ordering::SeqCst);
            s1.notify_one();
            r1.notified().await;
            Ok::<_, marbhttp_h3::QuinnH3Error>(c1)
        })
        .await
    });

    started.notified().await;
    let p2 = Arc::clone(&pool);
    let k2 = key.clone();
    let d2 = Arc::clone(&dial_count);
    let c2 = pair.client.clone();
    let t2 = tokio::spawn(async move {
        p2.acquire_or_dial(&k2, 16, || async move {
            d2.fetch_add(1, Ordering::SeqCst);
            Ok::<_, marbhttp_h3::QuinnH3Error>(c2)
        })
        .await
    });

    // Also spawn a third waiter and cancel it immediately to verify clean waiter drop.
    let p3 = Arc::clone(&pool);
    let k3 = key.clone();
    let c3 = pair.client.clone();
    let t3 = tokio::spawn(async move { p3.acquire_or_dial(&k3, 16, || async move { Ok::<_, marbhttp_h3::QuinnH3Error>(c3) }).await });
    tokio::task::yield_now().await;
    t3.abort();
    let _ = t3.await;

    release.notify_one();
    let (id1, _) = t1.await.unwrap().unwrap();
    let (id2, _) = t2.await.unwrap().unwrap();
    assert_eq!(dial_count.load(Ordering::SeqCst), 1, "concurrent callers must coalesce to 1 dial");
    assert_eq!(id1, id2, "coalesced callers must share the same pooled connection");
    pool.release_stream(id1);
    pool.release_stream(id2);

    // 3. GOAWAY connection must NOT be reused by acquire_or_dial.
    pair.server.send_goaway(0).await.unwrap();
    tokio::time::timeout(Duration::from_secs(5), async {
        while pair.client.peer_goaway_id().is_none() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    let pair2 = QuinnH3Pair::established(H3Config::new(), H3Config::new(), false).await;
    let (id_fresh, _) = pool.acquire_or_dial(&key, 16, || async { Ok::<_, marbhttp_h3::QuinnH3Error>(pair2.client.clone()) }).await.unwrap();
    assert_ne!(id_fresh, id1, "GOAWAY connection must not be reused");
    pool.release_stream(id_fresh);
    pair2.close_and_join().await;
    pair.close_and_join().await;
}

#[tokio::test]
async fn p1_p2_final_data_fin_capsules_truncation_and_non_2xx_preservation() {
    use marbhttp_h3::{Capsule, H3Config, QuinnH3Capsule};

    // 1. Final DATA+FIN frame carrying a capsule must be delivered by recv_capsules() before returning None.
    let cfg = H3Config::new().with_enable_connect_protocol(true).with_enable_h3_datagram(true);
    let pair = QuinnH3Pair::established(cfg, cfg, true).await;
    let srv = tokio::spawn({
        let s = pair.server.clone();
        async move {
            let mut st = s.accept_request_stream().await.unwrap();
            let _ = st.recv_frame().await.unwrap().unwrap();
            st.send_masque_response().await.unwrap();
            let caps = tokio::time::timeout(Duration::from_secs(5), st.recv_capsules()).await.unwrap().unwrap().unwrap();
            assert_eq!(caps, vec![QuinnH3Capsule::Datagram(b"\x00final-cap".to_vec())]);
            assert_eq!(tokio::time::timeout(Duration::from_secs(5), st.recv_capsules()).await.unwrap().unwrap(), None);
        }
    });
    let mut cli_st = pair.client.open_connect_udp(b"proxy.example", b"/.well-known/masque/udp/192.0.2.1/443/").await.unwrap();
    let resp = cli_st.recv_frame().await.unwrap().unwrap();
    assert!(matches!(resp, QuinnH3StreamFrame::ResponseHeaders(r) if r.status == 200));
    cli_st.send_capsule(&Capsule::Datagram { payload: b"\x00final-cap" }, true).await.unwrap();
    srv.await.unwrap();

    // 2. Truncated capsule bytes followed by empty FIN must return an error (not silently Ok(None)).
    let srv_trunc = tokio::spawn({
        let s = pair.server.clone();
        async move {
            let mut st = s.accept_request_stream().await.unwrap();
            let _ = st.recv_frame().await.unwrap().unwrap();
            st.send_masque_response().await.unwrap();
            let res = tokio::time::timeout(Duration::from_secs(5), st.recv_capsules()).await.unwrap();
            assert!(matches!(res, Err(QuinnH3Error::H3(_))), "truncated capsule + FIN must error, got {res:?}");
        }
    });
    let mut cli_trunc = pair.client.open_connect_udp(b"proxy.example", b"/.well-known/masque/udp/192.0.2.1/443/").await.unwrap();
    let _ = cli_trunc.recv_frame().await.unwrap().unwrap();
    // Send a DATA frame containing capsule type=0x00, length=10, but only 2 payload bytes, then FIN.
    cli_trunc.send_data(&[0x00, 0x0a, 0x01, 0x02], false).await.unwrap();
    cli_trunc.finish().unwrap();
    srv_trunc.await.unwrap();

    // 3. recv_capsules() receiving a non-2xx ResponseHeaders must preserve it for subsequent recv_frame().
    let srv_403 = tokio::spawn({
        let s = pair.server.clone();
        async move {
            let mut st = s.accept_request_stream().await.unwrap();
            let _ = st.recv_frame().await.unwrap().unwrap();
            st.send_response(&[(b":status", b"403")], true).await.unwrap();
        }
    });
    let mut cli_403 = pair.client.open_connect_udp(b"proxy.example", b"/.well-known/masque/udp/192.0.2.1/443/").await.unwrap();
    assert_eq!(cli_403.recv_capsules().await.unwrap(), None);
    let preserved = cli_403.recv_frame().await.unwrap().unwrap();
    assert!(matches!(preserved, QuinnH3StreamFrame::ResponseHeaders(r) if r.status == 403));
    srv_403.await.unwrap();
    pair.close_and_join().await;
}

#[tokio::test]
async fn p1_p2_unified_datagram_demux_and_wt_masque_handshake_negotiation() {
    let pair = QuinnH3Pair::established(wt_async_cfg(65536, 8, 8), wt_async_cfg(65536, 8, 8), true).await;
    pair.server.set_wt_origin_policy(marbhttp_h3::webtransport::H3OriginPolicy::AllowAny);
    let c_dgram = tokio::spawn({
        let c = pair.client.clone();
        async move {
            let _ = c.drive_datagrams().await;
        }
    });
    let s_dgram = tokio::spawn({
        let s = pair.server.clone();
        async move {
            let _ = s.drive_datagrams().await;
        }
    });

    // Server handles: (1) WT session with origin + protocol negotiation, (2) MASQUE UDP tunnel,
    // (3) WT session with disallowed origin -> 403, (4) MASQUE UDP tunnel rejected with 502.
    let srv = tokio::spawn({
        let s = pair.server.clone();
        async move {
            // 1. Negotiated WebTransport session.
            let mut st1 = s.accept_request_stream().await.unwrap();
            let req1 = match st1.recv_frame().await.unwrap().unwrap() {
                QuinnH3StreamFrame::RequestHeaders(h) => h,
                other => panic!("expected req1, got {other:?}"),
            };
            let wt_sess = s.negotiate_webtransport_session(st1, &req1, Some(&[b"https://app.example"]), &[b"proto-b", b"proto-a"]).await.unwrap();

            // 2. MASQUE UDP tunnel on the SAME connection.
            let mut st2 = s.accept_request_stream().await.unwrap();
            let _ = st2.recv_frame().await.unwrap().unwrap();
            st2.send_masque_response().await.unwrap();
            let mut masque_tun = s.accept_masque_tunnel(st2, false).unwrap();

            // Echo both datagrams concurrently through the single unified drive_datagrams() demuxer!
            let wt_rx = tokio::time::timeout(Duration::from_secs(5), wt_sess.recv_datagram()).await.unwrap().unwrap().unwrap();
            assert_eq!(wt_rx, b"wt-ping");
            wt_sess.send_datagram(b"wt-pong").unwrap();

            let (cid, mp) = tokio::time::timeout(Duration::from_secs(5), masque_tun.recv_packet()).await.unwrap().unwrap().unwrap();
            assert_eq!((cid, mp.as_slice()), (0, b"masque-ping".as_slice()));
            masque_tun.send_packet(0, b"masque-pong").await.unwrap();

            // 3. Disallowed origin -> negotiate_webtransport_session sends 403 and returns RequestRejected.
            let mut st3 = s.accept_request_stream().await.unwrap();
            let req3 = match st3.recv_frame().await.unwrap().unwrap() {
                QuinnH3StreamFrame::RequestHeaders(h) => h,
                other => panic!("expected req3, got {other:?}"),
            };
            let rej = s.negotiate_webtransport_session(st3, &req3, Some(&[b"https://app.example"]), &[]).await;
            assert!(matches!(rej, Err(QuinnH3Error::H3(H3Error::RequestRejected))));

            // 4. Non-2xx MASQUE response -> client open_masque_udp_tunnel returns RequestRejected.
            let mut st4 = s.accept_request_stream().await.unwrap();
            let _ = st4.recv_frame().await.unwrap().unwrap();
            st4.send_response(&[(b":status", b"502")], true).await.unwrap();
            (wt_sess, masque_tun)
        }
    });

    // 1. Open WT session with origin & wt-available-protocols.
    let wt_cli = pair.client.open_webtransport_session_with_options(b"wt.example", b"/wt", Some(b"https://app.example"), Some(b"\"proto-a\", \"proto-b\"")).await.unwrap();
    assert_eq!(wt_cli.response().map(|r| r.status), Some(200));
    assert_eq!(wt_cli.negotiated_protocol(), Some(b"\"proto-a\"".as_slice()));

    // 2. Open MASQUE UDP tunnel on the same connection.
    let mut masque_cli = pair.client.open_masque_udp_tunnel(b"proxy.example", b"/.well-known/masque/udp/192.0.2.1/443/").await.unwrap();
    assert_eq!(masque_cli.response().map(|r| r.status), Some(200));

    // Send both WT and MASQUE datagrams on the same connection.
    wt_cli.send_datagram(b"wt-ping").unwrap();
    masque_cli.send_packet(0, b"masque-ping").await.unwrap();
    assert_eq!(tokio::time::timeout(Duration::from_secs(5), wt_cli.recv_datagram()).await.unwrap().unwrap().as_deref(), Some(b"wt-pong".as_slice()));
    assert_eq!(tokio::time::timeout(Duration::from_secs(5), masque_cli.recv_packet()).await.unwrap().unwrap(), Some((0, b"masque-pong".to_vec())));

    // 3. Disallowed origin rejected on client side too.
    let bad_wt = pair.client.open_webtransport_session_with_options(b"wt.example", b"/wt", Some(b"https://evil.example"), None).await;
    assert!(matches!(bad_wt, Err(QuinnH3Error::H3(H3Error::RequestRejected))));

    // 4. Non-2xx MASQUE response rejected.
    let bad_masque = pair.client.open_masque_udp_tunnel(b"proxy.example", b"/.well-known/masque/udp/192.0.2.1/443/").await;
    assert!(matches!(bad_masque, Err(QuinnH3Error::H3(H3Error::RequestRejected))));

    let _ = srv.await.unwrap();
    c_dgram.abort();
    s_dgram.abort();
    pair.close_and_join().await;
}

#[tokio::test]
async fn p1_p2_zero_rtt_rejection_clears_settings_and_allows_lower_1rtt_settings() {
    use marbhttp_h3::{H3Config, PeerSettings, ZeroRttSettingsCache};

    let (_cep, _sep, c_raw, s_raw) = make_quinn_pair(b"h3", false).await;
    let cache = ZeroRttSettingsCache::new(4);
    let remembered = PeerSettings::new().with_max_field_section_size(Some(16_384)).with_h3_datagram(true);
    cache.insert("localhost:443", remembered);

    // Server advertises LOWER max_field_section_size (4096 < remembered 16384).
    let srv_cfg = H3Config::new().with_max_field_section_size(4096).with_enable_h3_datagram(true);
    let srv_h3 = QuinnH3Connection::new_server(s_raw, srv_cfg).unwrap();
    srv_h3.open_control_streams().await.unwrap();
    let srv_task = tokio::spawn({
        let h3 = srv_h3.clone();
        async move {
            let mut st = h3.accept_request_stream().await.unwrap();
            let _ = st.recv_frame().await.unwrap().unwrap();
            st.send_response(&[(b":status", b"200")], true).await.unwrap();
        }
    });

    let cli_h3 = QuinnH3Connection::from_0rtt_with_settings(c_raw, H3Config::new().with_enable_h3_datagram(true), H3Role::Client, 1, Some(remembered)).unwrap();
    assert_eq!(cli_h3.zero_rtt_peer_settings(), Some(remembered));
    cli_h3.open_control_streams().await.unwrap();

    // Simulate 0-RTT rejection: complete_0rtt(false) must clear zero_rtt_peer_settings and reset peer_settings.
    cli_h3.complete_0rtt(false).await.unwrap();
    assert_eq!(cli_h3.zero_rtt_peer_settings(), None);

    // Drive uni streams: server's lower 1-RTT SETTINGS (4096) must be accepted cleanly without SettingsError!
    let c_uni = spawn_uni(&cli_h3);
    let mut req = cli_h3.open_request_stream().await.unwrap();
    req.send_request(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"localhost"), (b":path", b"/ok")], true).await.unwrap();
    let resp = tokio::time::timeout(Duration::from_secs(5), req.recv_frame()).await.unwrap().unwrap().unwrap();
    assert!(matches!(resp, QuinnH3StreamFrame::ResponseHeaders(r) if r.status == 200));
    wait_peer_settings(&[&cli_h3]).await;
    assert_eq!(cli_h3.peer_settings().max_field_section_size, Some(4096));

    srv_task.await.unwrap();
    cli_h3.close(H3ErrorCode::NoError, b"done");
    srv_h3.close(H3ErrorCode::NoError, b"done");
    join_driver(c_uni).await;
}

#[test]
fn zero_rtt_settings_cache_eviction_overwrite_compaction_and_error_chains() {
    use core::error::Error as _;
    use marbhttp_h3::{H3Error, PeerSettings, QuinnH3Error, ZeroRttSettingsCache};
    use marbhttp_header_secure::SecureError;

    // 1. Capacity 0 clamps to 1.
    let c1 = ZeroRttSettingsCache::new(0);
    assert!(c1.is_empty());
    let s1 = PeerSettings::new().with_max_field_section_size(Some(1024));
    let s2 = PeerSettings::new().with_max_field_section_size(Some(2048));
    c1.insert("a:443", s1);
    assert_eq!((c1.len(), c1.get("a:443")), (1, Some(s1)));
    c1.insert("b:443", s2);
    assert_eq!((c1.len(), c1.get("a:443"), c1.get("b:443")), (1, None, Some(s2)));

    // 2. Overwrite preserves capacity & does not evict peers; remove + reinsert triggers stale queue compaction cleanly.
    let cache = ZeroRttSettingsCache::new(3);
    for i in 0..3u64 {
        cache.insert(format!("o{i}:443"), PeerSettings::new().with_max_field_section_size(Some(1000 + i)));
    }
    assert_eq!(cache.len(), 3);
    let updated = PeerSettings::new().with_max_field_section_size(Some(9999)).with_h3_datagram(true);
    cache.insert("o0:443", updated);
    assert_eq!((cache.len(), cache.get("o0:443")), (3, Some(updated)));
    for i in 0..10u64 {
        cache.remove("o1:443");
        cache.insert("o1:443", PeerSettings::new().with_max_field_section_size(Some(2000 + i)));
    }
    assert_eq!(cache.len(), 3);
    assert!(cache.get("o0:443").is_some() && cache.get("o1:443").is_some() && cache.get("o2:443").is_some());
    // Inserting a 4th origin evicts the oldest live entry ("o0:443").
    cache.insert("o3:443", s1);
    assert_eq!((cache.len(), cache.get("o0:443"), cache.get("o3:443")), (3, None, Some(s1)));
    cache.clear();
    assert!(cache.is_empty());

    // 3. Multi-level Error::source() chain: QuinnH3Error::H3 -> H3Error::HeaderSecurity -> SecureError.
    let qerr = QuinnH3Error::from(H3Error::HeaderSecurity(SecureError::TooLarge));
    let h3_src = qerr.source().expect("QuinnH3Error::H3 must expose H3Error source");
    let sec_src = h3_src.source().expect("H3Error::HeaderSecurity must expose SecureError source");
    assert_eq!(sec_src.downcast_ref::<SecureError>(), Some(&SecureError::TooLarge));
    assert!(QuinnH3Error::ControlStreamNotInitialized.source().is_none());
}

#[tokio::test]
async fn zero_rtt_confirmation_preserves_settings_and_completes_request() {
    use marbhttp_h3::{H3Config, PeerSettings, ZeroRttPolicy};

    let (_cep, _sep, c_raw, s_raw) = make_quinn_pair(b"h3", false).await;
    let remembered = PeerSettings::new().with_max_field_section_size(Some(8192)).with_h3_datagram(true);
    let srv_cfg = H3Config::new().with_max_field_section_size(16_384).with_enable_h3_datagram(true).with_zero_rtt_policy(ZeroRttPolicy::RejectNonIdempotent);
    let srv_h3 = QuinnH3Connection::new_server(s_raw, srv_cfg).unwrap();
    srv_h3.open_control_streams().await.unwrap();
    let srv_task = tokio::spawn({
        let h3 = srv_h3.clone();
        async move {
            let mut st = h3.accept_request_stream().await.unwrap();
            let _ = st.recv_frame().await.unwrap().unwrap();
            st.send_response(&[(b":status", b"200")], true).await.unwrap();
        }
    });

    let cli_h3 = QuinnH3Connection::from_0rtt_with_settings(c_raw, H3Config::new().with_enable_h3_datagram(true), H3Role::Client, 1, Some(remembered)).unwrap();
    cli_h3.open_control_streams().await.unwrap();
    // Confirm 0-RTT (accepted == true): remembered settings remain intact for RFC 9114 §7.2.4.2 downgrade validation.
    cli_h3.complete_0rtt(true).await.unwrap();
    assert_eq!(cli_h3.zero_rtt_peer_settings(), Some(remembered));

    let c_uni = spawn_uni(&cli_h3);
    let mut req = cli_h3.open_request_stream().await.unwrap();
    req.send_request(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"localhost"), (b":path", b"/confirmed")], true).await.unwrap();
    let resp = tokio::time::timeout(Duration::from_secs(5), req.recv_frame()).await.unwrap().unwrap().unwrap();
    assert!(matches!(resp, QuinnH3StreamFrame::ResponseHeaders(r) if r.status == 200));
    wait_peer_settings(&[&cli_h3]).await;
    assert_eq!(cli_h3.peer_settings().max_field_section_size, Some(16_384));

    srv_task.await.unwrap();
    cli_h3.close(H3ErrorCode::NoError, b"done");
    srv_h3.close(H3ErrorCode::NoError, b"done");
    join_driver(c_uni).await;
}

#[tokio::test]
async fn wave126_split_recv_drop_before_eof_preserves_send_half_and_active_count() {
    let pair = QuinnH3Pair::established(crate::common::h3_cfg(), crate::common::h3_cfg(), false).await;

    let srv = tokio::spawn({
        let s = pair.server.clone();
        async move {
            let mut st = s.accept_request_stream().await.unwrap();
            assert!(matches!(st.recv_frame().await.unwrap().unwrap(), QuinnH3StreamFrame::RequestHeaders(_)));
            let mut body = Vec::new();
            while let Some(frame) = st.recv_frame().await.unwrap() {
                if let QuinnH3StreamFrame::Data { data, .. } = frame {
                    body.extend_from_slice(&data);
                }
            }
            assert_eq!(body, b"chunk1-chunk2");
            // Client already dropped recv_half (which sends STOP_SENDING), so sending a response may return Write(Stopped).
            let _ = st.send_response(&[(b":status", b"200")], true).await;
        }
    });

    let req = pair.client.open_request_stream().await.unwrap();
    assert_eq!(pair.client.active_request_streams(), 1);
    let (mut send_half, recv_half) = req.split();

    send_half.send_headers(&[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"example.com"), (b":path", b"/upload")], false).await.unwrap();
    send_half.send_data(b"chunk1-", false).await.unwrap();

    // Drop recv half BEFORE server sends response / EOF.
    drop(recv_half);
    // Active request stream count must stay 1 while send_half is still active.
    assert_eq!(pair.client.active_request_streams(), 1);

    // Send half must continue uploading and finish cleanly without the stream being reset.
    send_half.send_data(b"chunk2", true).await.unwrap();
    srv.await.unwrap();
    drop(send_half);
    assert_eq!(pair.client.active_request_streams(), 0);

    pair.close_and_join().await;
}

#[tokio::test]
async fn wave126_real_0rtt_accepted_rejected_and_alpn_validation() {
    use crate::quinn_loopback::make_quinn_0rtt_endpoints;
    use marbhttp_h3::{H3Config, PeerSettings};

    // 1. Real 0-RTT accepted handshake using TLS session ticket resumption.
    let (client_ep, server_ep, server_addr) = make_quinn_0rtt_endpoints(b"h3", true).await;

    // Warm up a 1-RTT connection so the client receives a TLS 1.3 resumption ticket.
    let (warm_c, warm_s) =
        tokio::time::timeout(Duration::from_secs(5), async { tokio::join!(async { client_ep.connect(server_addr, "example.com").unwrap().await.unwrap() }, async { server_ep.accept().await.unwrap().await.unwrap() },) })
            .await
            .unwrap();
    // Exchange one tiny stream so NewSessionTicket is delivered before closing warmup.
    let (mut ws, mut wr) = warm_c.open_bi().await.unwrap();
    ws.write_all(b"hi").await.unwrap();
    ws.finish().unwrap();
    let (mut ss, mut sr) = warm_s.accept_bi().await.unwrap();
    let _ = sr.read_to_end(16).await.unwrap();
    ss.write_all(b"ok").await.unwrap();
    ss.finish().unwrap();
    let _ = wr.read_to_end(16).await.unwrap();
    warm_c.close(0u32.into(), b"warm");

    // Second connection uses real Quinn into_0rtt().
    let srv_accept = tokio::spawn({
        let ep = server_ep.clone();
        async move {
            let incoming = ep.accept().await.unwrap();
            let (s_raw, s_0rtt) = incoming.accept().unwrap().into_0rtt().expect("server into_0rtt");
            let srv = QuinnH3Connection::from_0rtt(s_raw, H3Config::new(), H3Role::Server, 1).unwrap();
            srv.open_control_streams().await.unwrap();
            let mut st = srv.accept_request_stream().await.unwrap();
            assert!(matches!(st.recv_frame().await.unwrap().unwrap(), QuinnH3StreamFrame::RequestHeaders(_)));
            let _ = s_0rtt.await;
            srv.complete_0rtt(true).await.unwrap();
            st.send_response(&[(b":status", b"200")], true).await.unwrap();
            srv
        }
    });

    let (c_raw, c_0rtt) = client_ep.connect(server_addr, "example.com").unwrap().into_0rtt().expect("client into_0rtt after ticket");
    let remembered = PeerSettings::new().with_max_field_section_size(Some(65_536));
    let cli = QuinnH3Connection::from_0rtt_with_settings(c_raw, H3Config::new(), H3Role::Client, 1, Some(remembered)).unwrap();
    assert!(cli.is_in_early_data());
    cli.open_control_streams().await.unwrap();
    let mut req = cli.open_request_stream().await.unwrap();
    req.send_request(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"example.com"), (b":path", b"/early")], true).await.unwrap();

    let accepted = tokio::time::timeout(Duration::from_secs(5), c_0rtt).await.unwrap();
    assert!(accepted, "real 0-RTT handshake should be accepted with ticket");
    cli.complete_0rtt(accepted).await.unwrap();
    assert!(!cli.is_in_early_data());

    let resp = tokio::time::timeout(Duration::from_secs(5), req.recv_frame()).await.unwrap().unwrap().unwrap();
    assert!(matches!(resp, QuinnH3StreamFrame::ResponseHeaders(r) if r.status == 200));
    let srv = srv_accept.await.unwrap();
    cli.close(H3ErrorCode::NoError, b"done");
    srv.close(H3ErrorCode::NoError, b"done");

    // 2. from_0rtt rejects non-h3 ALPN immediately when handshake data is already available.
    let (_cep2, _sep2, c_bad_alpn, _s_bad_alpn) = make_quinn_pair(b"hq-29", false).await;
    let bad_res = QuinnH3Connection::from_0rtt(c_bad_alpn, H3Config::new(), H3Role::Client, 1);
    assert!(matches!(bad_res, Err(QuinnH3Error::H3(H3Error::InvalidAlpn))));

    // 3. Real 0-RTT rejected handshake (client has ticket, server rejects early data with max_early_data_size = 0)
    //    must reset partial critical streams, clear is_in_early_data(), preserve local H3_DATAGRAM, and complete 1-RTT.
    let (_cep3, server_ep_rej, server_addr_rej) = make_quinn_0rtt_endpoints(b"h3", false).await;
    let dg_cfg = H3Config::new().with_enable_h3_datagram(true);
    let srv_rej = tokio::spawn({
        let ep = server_ep_rej.clone();
        async move {
            let s_raw = ep.accept().await.unwrap().await.unwrap();
            let srv = QuinnH3Connection::new_server(s_raw, dg_cfg).unwrap();
            srv.open_control_streams().await.unwrap();
            let mut st = srv.accept_request_stream().await.unwrap();
            assert!(matches!(st.recv_frame().await.unwrap().unwrap(), QuinnH3StreamFrame::RequestHeaders(_)));
            st.send_response(&[(b":status", b"200")], true).await.unwrap();
            srv
        }
    });
    // Reuse client_ep (which already holds a TLS resumption ticket for "example.com") against server_ep_rej (different key/no 0-RTT).
    let (c_raw_rej, c_0rtt_rej) = client_ep.connect(server_addr_rej, "example.com").unwrap().into_0rtt().expect("client into_0rtt attempt");
    let cli_rej = QuinnH3Connection::from_0rtt_with_settings(c_raw_rej, dg_cfg, H3Role::Client, 2, Some(remembered)).unwrap();
    assert!(cli_rej.is_in_early_data());
    cli_rej.open_control_streams().await.unwrap();
    let accepted_rej = tokio::time::timeout(Duration::from_secs(5), c_0rtt_rej).await.unwrap();
    assert!(!accepted_rej, "server with max_early_data_size=0 must reject 0-RTT");
    cli_rej.complete_0rtt(false).await.unwrap();
    assert!(!cli_rej.is_in_early_data());
    tokio::time::timeout(Duration::from_secs(5), cli_rej.wait_peer_settings()).await.unwrap().unwrap();
    assert!(cli_rej.peer_settings().h3_datagram, "peer H3_DATAGRAM setting should be received");
    assert!(matches!(cli_rej.send_datagram(400, b"x"), Err(QuinnH3Error::H3(H3Error::RequestRejected))), "0-RTT rejection must preserve local H3_DATAGRAM (so inactive stream returns RequestRejected, not SettingsError)");
    let mut req_rej = cli_rej.open_request_stream().await.unwrap();
    req_rej.send_request(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"example.com"), (b":path", b"/1rtt-fallback")], true).await.unwrap();
    let resp_rej = tokio::time::timeout(Duration::from_secs(5), req_rej.recv_frame()).await.unwrap().unwrap().unwrap();
    assert!(matches!(resp_rej, QuinnH3StreamFrame::ResponseHeaders(r) if r.status == 200));
    let srv_rej_conn = srv_rej.await.unwrap();
    cli_rej.close(H3ErrorCode::NoError, b"done");
    srv_rej_conn.close(H3ErrorCode::NoError, b"done");
}

#[tokio::test]
async fn wave126_open_control_streams_cancel_safety_preserves_pending_qpack_decoder_bytes() {
    use marbhttp_h3::H3Config;
    use std::future::Future;

    let qpack_cfg = H3Config::new().with_qpack_max_table_capacity(4096).with_qpack_blocked_streams(16);
    let (_cep, _sep, c_raw, s_raw) = make_quinn_pair(b"h3", false).await;
    let client = QuinnH3Connection::new_client(c_raw, qpack_cfg).unwrap();
    let server = QuinnH3Connection::new_server(s_raw, qpack_cfg).unwrap();

    // Poll open_control_streams once and drop it mid-flight, then call it again to completion.
    {
        let waker = std::task::Waker::noop();
        let mut cx = std::task::Context::from_waker(waker);
        let mut fut = Box::pin(client.open_control_streams());
        let _ = fut.as_mut().poll(&mut cx);
    }
    client.open_control_streams().await.unwrap();
    server.open_control_streams().await.unwrap();

    // Exchange dynamic-table headers to confirm QPACK encoder & decoder streams are healthy after retry.
    let srv = tokio::spawn({
        let s = server.clone();
        async move {
            let mut st = s.accept_request_stream().await.unwrap();
            let req = match st.recv_frame().await.unwrap().unwrap() {
                QuinnH3StreamFrame::RequestHeaders(r) => r,
                other => panic!("expected RequestHeaders, got {other:?}"),
            };
            assert!(req.headers.iter().any(|(k, v)| k == b"x-dyn" && v == b"cancel-safe-value"));
            st.send_response(&[(b":status", b"200")], true).await.unwrap();
        }
    });

    tokio::time::timeout(Duration::from_secs(3), client.wait_peer_settings()).await.unwrap().unwrap();
    tokio::time::timeout(Duration::from_secs(3), server.wait_peer_settings()).await.unwrap().unwrap();
    let mut req = client.open_request_stream().await.unwrap();
    req.send_request(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"example.com"), (b":path", b"/cs"), (b"x-dyn", b"cancel-safe-value")], true).await.unwrap();
    let resp = tokio::time::timeout(Duration::from_secs(3), req.recv_frame()).await.unwrap().unwrap().unwrap();
    assert!(matches!(resp, QuinnH3StreamFrame::ResponseHeaders(r) if r.status == 200));
    srv.await.unwrap();
    client.close(H3ErrorCode::NoError, b"done");
    server.close(H3ErrorCode::NoError, b"done");
}

#[tokio::test]
async fn wave126_client_pool_sni_isolation_liveness_eviction_and_h2_parity_helpers() {
    use marbhttp_h3::quinn_async::QuinnH3ClientPool;
    use marbhttp_header_secure::altsvc::AltSvcCacheConfig;
    use marbhttp_header_secure::pool::{AltSvcPoolDecision, PoolConfig, PoolKey};

    let mut pcfg = PoolConfig::default();
    pcfg.max_total_mux = 2;
    pcfg.idle_timeout_secs = 42;
    let pool = QuinnH3ClientPool::new(pcfg, AltSvcCacheConfig::default());
    assert_eq!(pool.idle_timeout_secs(), 42);
    assert!(!pool.is_drained());

    let pair1 = QuinnH3Pair::established(crate::common::h3_cfg(), crate::common::h3_cfg(), false).await;
    let key_a = PoolKey::new(b"https", b"a.example", 443).with_sni(b"sni-a.example");
    let key_b_same_sni = PoolKey::new(b"https", b"b.example", 443).with_sni(b"sni-a.example");
    let key_b_diff_sni = PoolKey::new(b"https", b"b.example", 443).with_sni(b"sni-b.example");

    let (id1, _) = pool.acquire_or_dial(&key_a, 4, || async { Ok::<_, QuinnH3Error>(pair1.client.clone()) }).await.unwrap();
    pool.release_stream(id1);
    assert!(!pool.is_drained());

    let mut origin_wire = Vec::new();
    for origin in [b"https://a.example:443".as_slice(), b"https://b.example:443".as_slice()] {
        origin_wire.extend_from_slice(&(origin.len() as u16).to_be_bytes());
        origin_wire.extend_from_slice(origin);
    }
    let added = pool.register_coalesced_origin_frame(id1, &origin_wire, |host, _| host.ends_with(b".example")).unwrap();
    assert_eq!(added, 2);

    // Mismatched explicit SNI must NOT coalesce in find_coalesced_mux or select_target, and must NOT leak stream slots!
    assert!(pool.find_coalesced_mux(&key_b_diff_sni).is_none());
    let dec_diff = pool.select_target(&key_b_diff_sni, &[b"h3"]).unwrap();
    assert!(matches!(dec_diff, AltSvcPoolDecision::OriginNeedNew { .. }), "mismatched SNI must dial origin, got {dec_diff:?}");

    // Matching SNI coalesces cleanly; if previous call had leaked a slot, max_streams=1 would block this!
    pool.update_mux_max_streams(id1, 1);
    assert_eq!(pool.find_coalesced_mux(&key_b_same_sni), Some(id1));
    let dec_same = pool.select_target(&key_b_same_sni, &[b"h3"]).unwrap();
    assert!(matches!(dec_same, AltSvcPoolDecision::Coalesced { id, .. } if id == id1));
    pool.release_stream(id1);

    // Dead QUIC liveness filtering in select_target prunes closed connection and dials fresh origin.
    pair1.client.close(H3ErrorCode::NoError, b"dead");
    let dec_dead = pool.select_target(&key_a, &[b"h3"]).unwrap();
    assert!(matches!(dec_dead, AltSvcPoolDecision::OriginNeedNew { .. }), "closed QUIC conn must not be reused, got {dec_dead:?}");
    assert!(pool.remove_mux_conn(id1).is_none(), "dead conn should already be pruned");
    pool.start_drain();
    assert!(pool.is_drained());
    pair1.close_and_join().await;
}

#[tokio::test]
async fn wave126_wt_async_read_write_and_auto_driven_uni_control_streams() {
    use core::future::poll_fn;
    use core::pin::Pin;
    use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

    async fn async_write_all_and_shutdown<W: AsyncWrite + Unpin>(w: &mut W, mut data: &[u8]) {
        while !data.is_empty() {
            let n = poll_fn(|cx| Pin::new(&mut *w).poll_write(cx, data)).await.unwrap();
            assert!(n > 0);
            data = &data[n..];
        }
        poll_fn(|cx| Pin::new(&mut *w).poll_shutdown(cx)).await.unwrap();
    }

    async fn async_read_to_end<R: AsyncRead + Unpin>(r: &mut R) -> Vec<u8> {
        let mut out = Vec::new();
        let mut tmp = [0u8; 64];
        loop {
            let n = poll_fn(|cx| {
                let mut rb = ReadBuf::new(&mut tmp);
                match Pin::new(&mut *r).poll_read(cx, &mut rb) {
                    std::task::Poll::Pending => std::task::Poll::Pending,
                    std::task::Poll::Ready(res) => std::task::Poll::Ready(res.map(|()| rb.filled().len())),
                }
            })
            .await
            .unwrap();
            if n == 0 {
                break;
            }
            out.extend_from_slice(&tmp[..n]);
        }
        out
    }

    // Do NOT manually call spawn_uni(): open_control_streams + wait_peer_settings + request/WT must auto-drive uni streams!
    let (_cep, _sep, c_raw, s_raw) = make_quinn_pair(b"h3", true).await;
    let client = QuinnH3Connection::new_client(c_raw, wt_async_cfg(65_536, 8, 8)).unwrap();
    let server = QuinnH3Connection::new_server(s_raw, wt_async_cfg(65_536, 8, 8)).unwrap();
    client.open_control_streams().await.unwrap();
    server.open_control_streams().await.unwrap();

    tokio::time::timeout(Duration::from_secs(3), client.wait_peer_settings()).await.unwrap().unwrap();
    tokio::time::timeout(Duration::from_secs(3), server.wait_peer_settings()).await.unwrap().unwrap();

    let srv = tokio::spawn({
        let s = server.clone();
        async move {
            let mut st = s.accept_request_stream().await.unwrap();
            let req = match st.recv_frame().await.unwrap().unwrap() {
                QuinnH3StreamFrame::RequestHeaders(r) => r,
                other => panic!("expected RequestHeaders, got {other:?}"),
            };
            let wt = s.negotiate_webtransport_session(st, &req, None, &[]).await.unwrap();
            let mut bidi = tokio::time::timeout(Duration::from_secs(3), wt.accept_bidi()).await.unwrap().unwrap();
            assert_eq!(async_read_to_end(&mut bidi).await, b"async-io-bidi-ping");
            async_write_all_and_shutdown(&mut bidi, b"async-io-bidi-pong").await;

            let mut uni = tokio::time::timeout(Duration::from_secs(3), wt.accept_uni()).await.unwrap().unwrap().unwrap();
            assert_eq!(async_read_to_end(&mut uni).await, b"async-io-uni-msg");
        }
    });

    let wt_cli = tokio::time::timeout(Duration::from_secs(3), client.open_webtransport_session(b"wt.example", b"/io")).await.unwrap().unwrap();
    let mut bidi = wt_cli.open_bidi().await.unwrap();
    async_write_all_and_shutdown(&mut bidi, b"async-io-bidi-ping").await;
    assert_eq!(async_read_to_end(&mut bidi).await, b"async-io-bidi-pong");

    let mut uni = wt_cli.open_uni().await.unwrap();
    async_write_all_and_shutdown(&mut uni, b"async-io-uni-msg").await;

    srv.await.unwrap();
    client.close(H3ErrorCode::NoError, b"done");
    server.close(H3ErrorCode::NoError, b"done");
}

#[tokio::test]
async fn wave129d_large_data_chunk_cancel_safety_preserves_frame_boundary() {
    use core::future::Future;

    let pair = QuinnH3Pair::established(crate::common::h3_cfg(), crate::common::h3_cfg(), false).await;
    let client = pair.client.clone();
    let server = pair.server.clone();

    let (start_read_tx, start_read_rx) = tokio::sync::oneshot::channel::<()>();
    let large_payload: Vec<u8> = (0..(2 * 1024 * 1024)).map(|i| (i % 251) as u8).collect();
    let tail_payload = b"after-cancel-intact".to_vec();
    let mut expected = large_payload.clone();
    expected.extend_from_slice(&tail_payload);

    let srv_task = tokio::spawn(async move {
        let mut st = server.accept_request_stream().await.unwrap();
        let req = match st.recv_frame().await.unwrap().unwrap() {
            QuinnH3StreamFrame::RequestHeaders(h) => h,
            other => panic!("expected RequestHeaders, got {other:?}"),
        };
        assert_eq!(req.method(), b"POST");
        // Hold off reading until the client has canceled its large send_data mid-write.
        let _ = start_read_rx.await;
        let mut received = Vec::new();
        while let Some(frame) = st.recv_frame().await.unwrap() {
            if let QuinnH3StreamFrame::Data { data, .. } = frame {
                received.extend_from_slice(&data);
            }
        }
        assert_eq!(received.len(), expected.len());
        assert_eq!(received, expected);
        st.send_response(&[(b":status", b"200")], true).await.unwrap();
    });

    let mut req = client.open_request_stream().await.unwrap();
    req.send_request(&[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"example.com"), (b":path", b"/cancel-large")], false).await.unwrap();

    // Poll send_data(&large_payload, false) until it yields Pending (having written the DATA header + partial body),
    // then drop the future to trigger DataChunkCancelGuard.
    {
        let waker = std::task::Waker::noop();
        let mut cx = std::task::Context::from_waker(waker);
        let mut fut = Box::pin(req.send_data(&large_payload, false));
        assert!(matches!(fut.as_mut().poll(&mut cx), std::task::Poll::Pending), "2 MiB write with unread peer must yield Pending so cancel guard is exercised");
    }

    // Now let the server drain and send a follow-up DATA chunk with fin=true.
    let _ = start_read_tx.send(());
    req.send_data(&tail_payload, true).await.unwrap();

    let resp = tokio::time::timeout(Duration::from_secs(10), req.recv_frame()).await.unwrap().unwrap().unwrap();
    assert!(matches!(resp, QuinnH3StreamFrame::ResponseHeaders(r) if r.status == 200));
    srv_task.await.unwrap();
    pair.close_and_join().await;
}

#[tokio::test]
async fn wave129d_wt_async_write_backpressure_waits_for_max_data_instead_of_would_block() {
    use core::future::poll_fn;
    use core::pin::Pin;
    use tokio::io::AsyncWrite;

    // Tight initial WT_MAX_DATA = 16 bytes so a 96-byte AsyncWriteExt::write_all must block and wait for WT_MAX_DATA.
    let wt_cfg = wt_async_cfg(16, 8, 8);
    let pair = QuinnH3Pair::established(wt_cfg, wt_cfg, true).await;
    let client = pair.client.clone();
    let server = pair.server.clone();

    let payload: Vec<u8> = (0..96u8).collect();
    let expected = payload.clone();

    let srv_task = tokio::spawn(async move {
        let (sess, _sid) = accept_wt_session(&server).await;
        let (_ctrl_send, mut ctrl_recv) = sess.split();
        let cap_pump = tokio::spawn(async move { while matches!(ctrl_recv.recv_capsules().await, Ok(Some(_))) {} });

        let mut u = tokio::time::timeout(Duration::from_secs(5), server.accept_webtransport_uni()).await.unwrap().unwrap().unwrap();
        let mut got = Vec::new();
        let mut buf = [0u8; 16];
        while let Some(n) = u.read(&mut buf).await.unwrap() {
            got.extend_from_slice(&buf[..n]);
        }
        assert_eq!(got, expected);
        cap_pump.abort();
    });

    let (c_sess, sid) = open_wt_session(&client, b"wt.example", b"/async-bp").await;
    let (_c_send, mut c_recv) = c_sess.split();
    let c_cap_pump = tokio::spawn(async move { while matches!(c_recv.recv_capsules().await, Ok(Some(_))) {} });

    let mut uni = client.open_webtransport_uni(sid).await.unwrap();
    // Before Wave 129-D, poll_write returned Err(WouldBlock) as soon as the 16-byte WT_MAX_DATA window emptied.
    tokio::time::timeout(Duration::from_secs(5), async {
        let mut rem = payload.as_slice();
        while !rem.is_empty() {
            let n = poll_fn(|cx| Pin::new(&mut uni).poll_write(cx, rem)).await.unwrap();
            assert!(n > 0);
            rem = &rem[n..];
        }
        poll_fn(|cx| Pin::new(&mut uni).poll_shutdown(cx)).await.unwrap();
    })
    .await
    .unwrap();

    srv_task.await.unwrap();
    c_cap_pump.abort();
    pair.close_and_join().await;
}

#[tokio::test]
async fn wave129d_wt_concurrent_streams_atomic_max_data_reservation_and_cancel_refund() {
    use core::future::Future;

    // Initial WT_MAX_DATA = 32 bytes across 2 concurrent uni streams, each writing 64 bytes.
    let wt_cfg = wt_async_cfg(32, 8, 8);
    let pair = QuinnH3Pair::established(wt_cfg, wt_cfg, true).await;
    let client = pair.client.clone();
    let server = pair.server.clone();

    let srv_task = tokio::spawn(async move {
        let (sess, _sid) = accept_wt_session(&server).await;
        let (_ctrl_send, mut ctrl_recv) = sess.split();
        let cap_pump = tokio::spawn(async move { while matches!(ctrl_recv.recv_capsules().await, Ok(Some(_))) {} });

        let u1 = tokio::time::timeout(Duration::from_secs(5), server.accept_webtransport_uni()).await.unwrap().unwrap().unwrap();
        let u2 = tokio::time::timeout(Duration::from_secs(5), server.accept_webtransport_uni()).await.unwrap().unwrap().unwrap();
        let read_all = |mut u: marbhttp_h3::QuinnH3WebTransportUniStream| async move {
            let mut out = Vec::new();
            let mut buf = [0u8; 32];
            while let Some(n) = u.read(&mut buf).await.unwrap() {
                out.extend_from_slice(&buf[..n]);
            }
            out
        };
        let (d1, d2) = tokio::join!(read_all(u1), read_all(u2));
        // u1 sends 64 bytes (possibly preceded by partial bytes from the canceled write) and u2 sends 64 bytes.
        assert!(d1.len() + d2.len() >= 128, "expected >= 128 total bytes, got {}", d1.len() + d2.len());
        cap_pump.abort();
    });

    let (c_sess, sid) = open_wt_session(&client, b"wt.example", b"/atomic-fc").await;
    let (_c_send, mut c_recv) = c_sess.split();
    let c_cap_pump = tokio::spawn(async move { while matches!(c_recv.recv_capsules().await, Ok(Some(_))) {} });

    let mut u1 = client.open_webtransport_uni(sid).await.unwrap();
    let mut u2 = client.open_webtransport_uni(sid).await.unwrap();

    // Poll a 64-byte write on u1 once and drop it while pending (exceeding the 32B window) to exercise credit refund.
    {
        let waker = std::task::Waker::noop();
        let mut cx = std::task::Context::from_waker(waker);
        let mut fut = Box::pin(u1.write(&[b'x'; 64]));
        let _ = fut.as_mut().poll(&mut cx);
    }

    // Both streams concurrently write 64 bytes each; atomic reservation prevents overshooting peer WT_MAX_DATA.
    let t1 = tokio::spawn(async move {
        u1.write(&[b'a'; 64]).await.unwrap();
        u1.finish().unwrap();
    });
    let t2 = tokio::spawn(async move {
        u2.write(&[b'b'; 64]).await.unwrap();
        u2.finish().unwrap();
    });

    tokio::time::timeout(Duration::from_secs(5), async {
        t1.await.unwrap();
        t2.await.unwrap();
    })
    .await
    .unwrap();

    tokio::time::timeout(Duration::from_secs(5), srv_task).await.unwrap().unwrap();
    c_cap_pump.abort();
    pair.close_and_join().await;
}

#[tokio::test]
async fn wave129d_wt_outbound_setup_failure_resets_stream_instead_of_fin() {
    let wt_cfg = wt_async_cfg(4096, 2, 2);
    let pair = QuinnH3Pair::established(wt_cfg, wt_cfg, true).await;
    let client = pair.client.clone();
    let server = pair.server.clone();

    let srv_task = tokio::spawn(async move {
        let (_sess, sid) = accept_wt_session(&server).await;
        // Accept a subsequent valid uni stream to prove the connection was NOT corrupted by the failed outbound setup.
        let mut u = tokio::time::timeout(Duration::from_secs(5), server.accept_webtransport_uni_for_session(sid)).await.unwrap().unwrap().unwrap();
        let mut got = Vec::new();
        let mut buf = [0u8; 32];
        while let Some(n) = u.read(&mut buf).await.unwrap() {
            got.extend_from_slice(&buf[..n]);
        }
        assert_eq!(got, b"valid-after-reset");
    });

    let (_c_sess, sid) = open_wt_session(&client, b"wt.example", b"/setup-reset").await;

    // Attempt to open outbound WT uni & bidi streams on a non-existent session ID:
    // registration fails after opening the QUIC stream, which must RESET_STREAM (never emit clean FIN).
    let invalid_sid = sid + 400;
    assert!(client.open_webtransport_uni(invalid_sid).await.is_err());
    assert!(client.open_webtransport_bidi(invalid_sid).await.is_err());

    // Connection and real WT session remain completely healthy.
    let mut valid_uni = client.open_webtransport_uni(sid).await.unwrap();
    valid_uni.write(b"valid-after-reset").await.unwrap();
    valid_uni.finish().unwrap();

    srv_task.await.unwrap();
    pair.close_and_join().await;
}

#[tokio::test]
async fn wave129d_client_pool_weak_conns_zero_retained_after_idle_eviction() {
    use marbhttp_h3::quinn_async::QuinnH3ClientPool;
    use marbhttp_header_secure::altsvc::AltSvcCacheConfig;
    use marbhttp_header_secure::pool::{PoolConfig, PoolKey};

    let mut pcfg = PoolConfig::default();
    pcfg.max_total_mux = 4;
    pcfg.idle_timeout_secs = 1;
    let pool = QuinnH3ClientPool::new(pcfg, AltSvcCacheConfig::default());

    let pair1 = QuinnH3Pair::established(crate::common::h3_cfg(), crate::common::h3_cfg(), false).await;
    let pair2 = QuinnH3Pair::established(crate::common::h3_cfg(), crate::common::h3_cfg(), false).await;
    let key1 = PoolKey::new(b"https", b"one.example", 443);
    let key2 = PoolKey::new(b"https", b"two.example", 443);

    let (id1, conn1) = pool.acquire_or_dial(&key1, 4, || async { Ok::<_, QuinnH3Error>(pair1.client.clone()) }).await.unwrap();
    let (id2, conn2) = pool.acquire_or_dial(&key2, 4, || async { Ok::<_, QuinnH3Error>(pair2.client.clone()) }).await.unwrap();
    assert_eq!(pool.debug_tracked_conn_count(), 2);

    pool.release_stream(id1);
    pool.release_stream(id2);
    drop(conn1);
    drop(conn2);

    // Wait past the 1s idle timeout, then evict expired connections.
    tokio::time::sleep(Duration::from_millis(1150)).await;
    let evicted = pool.evict_expired();
    assert_eq!(evicted.len(), 2, "both idle connections should be evicted");
    drop(evicted);

    // Pool tracking map must retain zero entries after idle eviction.
    assert_eq!(pool.debug_tracked_conn_count(), 0);
    assert_eq!(pool.mux_stats().mux_connections, 0);

    pair1.close_and_join().await;
    pair2.close_and_join().await;
}

#[tokio::test]
async fn wave129d_wt_demux_ready_lists_bounded_under_per_session_reads_and_churn() {
    let wt_cfg = wt_async_cfg(65_536, 64, 64).with_max_uni_streams(128).with_wt_max_buffered_streams(32);
    let pair = QuinnH3Pair::established(wt_cfg, wt_cfg, true).await;
    let client = pair.client.clone();
    let server = pair.server.clone();

    let srv_task = tokio::spawn({
        let server = server.clone();
        async move {
            let (mut sess, sid) = accept_wt_session(&server).await;

            // Read 12 uni streams and 12 bidi streams exclusively via per-session accept APIs.
            for _ in 0..12 {
                let mut u = tokio::time::timeout(Duration::from_secs(5), server.accept_webtransport_uni_for_session(sid)).await.unwrap().unwrap().unwrap();
                let mut buf = [0u8; 16];
                while u.read(&mut buf).await.unwrap().is_some() {}
                let (uni_len, bidi_len, dgram_len) = server.debug_wt_ready_lens();
                assert!(uni_len <= 1 && bidi_len <= 1 && dgram_len <= 1, "ready lists must stay <= active sessions, got ({uni_len}, {bidi_len}, {dgram_len})");
            }
            for _ in 0..12 {
                let b = tokio::time::timeout(Duration::from_secs(5), server.accept_webtransport_bidi_for_session(sid)).await.unwrap().unwrap();
                let (mut send, mut recv) = b.split();
                let mut buf = [0u8; 16];
                while recv.read(&mut buf).await.unwrap().is_some() {}
                send.finish().unwrap();
                let (uni_len, bidi_len, dgram_len) = server.debug_wt_ready_lens();
                assert!(uni_len <= 1 && bidi_len <= 1 && dgram_len <= 1, "ready lists must stay <= active sessions, got ({uni_len}, {bidi_len}, {dgram_len})");
            }

            // After draining all per-session queues, all ready lists must be empty.
            assert_eq!(server.debug_wt_ready_lens(), (0, 0, 0));
            sess.close_webtransport_session(0, b"done").await.unwrap();

            // Churn 4 short-lived sessions that receive a stream before closing without reading it.
            for _ in 0..4 {
                let (mut s_churn, _sid_churn) = accept_wt_session(&server).await;
                tokio::time::sleep(Duration::from_millis(15)).await;
                s_churn.close_webtransport_session(0, b"churn").await.unwrap();
            }
            assert_eq!(server.debug_wt_ready_lens(), (0, 0, 0), "closing sessions must unlink ready-list entries");
        }
    });

    let (_c_sess, sid) = open_wt_session(&client, b"wt.example", b"/bounded-demux").await;
    for _ in 0..12 {
        let mut u = client.open_webtransport_uni(sid).await.unwrap();
        u.write(b"u").await.unwrap();
        u.finish().unwrap();
    }
    for _ in 0..12 {
        let b = client.open_webtransport_bidi(sid).await.unwrap();
        let (mut send, mut recv) = b.split();
        send.write(b"b").await.unwrap();
        send.finish().unwrap();
        let mut buf = [0u8; 16];
        while recv.read(&mut buf).await.unwrap().is_some() {}
    }

    let mut churn_sessions = Vec::new();
    for _ in 0..4 {
        let (cs, csid) = open_wt_session(&client, b"wt.example", b"/churn").await;
        if let Ok(mut u) = client.open_webtransport_uni(csid).await {
            let _ = u.write(b"unclaimed").await;
            let _ = u.finish();
        }
        churn_sessions.push(cs);
    }

    srv_task.await.unwrap();
    drop(churn_sessions);
    pair.close_and_join().await;
}

#[tokio::test]
async fn wt_async_write_wakes_immediately_on_remote_close() {
    use core::future::poll_fn;
    use core::pin::Pin;
    use tokio::io::AsyncWrite;

    let wt_cfg = wt_async_cfg(16, 8, 8);
    let pair = QuinnH3Pair::established(wt_cfg, wt_cfg, true).await;
    let client = pair.client.clone();
    let server = pair.server.clone();

    let srv_task = tokio::spawn(async move {
        let (_sess, _sid) = accept_wt_session(&server).await;
        // Accept the uni stream but deliberately never read so WT_MAX_DATA stays exhausted at 0.
        let _u = tokio::time::timeout(Duration::from_secs(5), server.accept_webtransport_uni()).await.unwrap().unwrap().unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        server.close(H3ErrorCode::NoError, b"remote-close-while-wt-write-blocked");
    });

    let (_c_sess, sid) = open_wt_session(&client, b"wt.example", b"/remote-close-write").await;
    let mut uni = client.open_webtransport_uni(sid).await.unwrap();

    // Exhaust the full 16-byte peer WT_MAX_DATA window.
    let first = poll_fn(|cx| Pin::new(&mut uni).poll_write(cx, &[b'a'; 16])).await.unwrap();
    assert_eq!(first, 16);

    // Next AsyncWrite::poll_write blocks on peer WT_MAX_DATA = 0 and must wake immediately with BrokenPipe on remote close.
    let err = tokio::time::timeout(Duration::from_secs(3), poll_fn(|cx| Pin::new(&mut uni).poll_write(cx, &[b'b'; 16])))
        .await
        .expect("wt_poll_write deadlocked instead of waking on remote close")
        .expect_err("expected error on remote close");
    assert_eq!(err.kind(), std::io::ErrorKind::BrokenPipe);

    srv_task.await.unwrap();
    pair.close_and_join().await;
}

#[tokio::test]
async fn wt_outbound_setup_cancel_after_header_write_preserves_stream_credit() {
    use crate::quinn_loopback::make_quinn_pair_with_transport;
    use std::sync::Arc;

    // 1-byte server stream receive window forces 2-byte WT uni header [0x54, sid] to write byte 0 and block on byte 1.
    let mut srv_tr = quinn::TransportConfig::default();
    srv_tr.stream_receive_window(quinn::VarInt::from_u32(1));
    let cli_tr = Arc::new(quinn::TransportConfig::default());
    let (c_ep, s_ep, c_raw, s_raw) = make_quinn_pair_with_transport(b"h3", Arc::new(srv_tr), cli_tr).await;

    let wt_cfg = wt_async_cfg(4096, 1, 1);
    let client = QuinnH3Connection::new_client(c_raw, wt_cfg).unwrap();
    let server = QuinnH3Connection::new_server(s_raw, wt_cfg).unwrap();
    let c_uni = spawn_uni(&client);
    let s_uni = spawn_uni(&server);
    let (c_res, s_res) = tokio::join!(client.open_control_streams(), server.open_control_streams());
    c_res.unwrap();
    s_res.unwrap();
    wait_peer_settings(&[&client, &server]).await;

    let srv_accept = tokio::spawn({
        let server = server.clone();
        async move { accept_wt_session(&server).await }
    });
    let (_c_sess, sid) = open_wt_session(&client, b"wt.example", b"/setup-credit").await;
    let (_s_sess, _s_sid) = srv_accept.await.unwrap();

    // Stop server uni driver so new uni stream stays unread and its 1-byte receive window does not advance.
    s_uni.abort();
    let _ = s_uni.await;

    // Start opening the single allowed WT uni stream; byte 0 (0x54) writes, byte 1 (sid) blocks, then cancel/drop.
    {
        let mut open_fut = Box::pin(client.try_open_webtransport_uni(sid));
        let timed_out = tokio::time::timeout(Duration::from_millis(60), &mut open_fut).await.is_err();
        assert!(timed_out, "expected outbound WT stream header write to block after byte 0 on 1B stream receive window");
    }

    // Because stream header bytes were already written on the wire, WtOutboundSetupGuard must NOT roll back WT_MAX_STREAMS_UNI.
    let second = client.try_open_webtransport_uni(sid).await;
    assert!(matches!(second, Err(QuinnH3Error::H3(H3Error::MaxConcurrentStreamsExceeded))), "expected MaxConcurrentStreamsExceeded, got {second:?}");

    client.close(H3ErrorCode::NoError, b"done");
    server.close(H3ErrorCode::NoError, b"done");
    join_driver(c_uni).await;
    c_ep.wait_idle().await;
    s_ep.wait_idle().await;
}
