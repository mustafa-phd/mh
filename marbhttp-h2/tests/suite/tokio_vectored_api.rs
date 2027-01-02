//! Wave 127-E integration tests: zero-copy vectored owned sends, bounded send backpressure
//! (`reserve_capacity` / `poll_capacity` / `capacity`), `FlowControl` handle parity,
//! async Extended CONNECT / Capsules / WebTransport-over-H2 / 103 Early Hints / 425 / PRIORITY_UPDATE,
//! and async cleartext `h2c` upgrade + prior-knowledge entry points.

use super::common::block_on;
use core::task::Poll;
use marbhttp_h2::{
    tokio_async::{FlowControl, TokioH2Driver, TokioH2Error, TokioH2Event},
    webtransport::WtCapsule,
    H2Config, H2Error, H2Role,
};

#[test]
fn send_stream_capacity_poll_capacity_and_flow_control_backpressure() {
    block_on(async {
        let (client_io, server_io) = tokio::io::duplex(65_536);
        let srv_cfg = H2Config::new().with_initial_window_size(64);
        let (server_handle, mut accept, server_conn) = TokioH2Driver::new(server_io, srv_cfg).split_server();
        let server_task = tokio::spawn(server_conn);
        let (client_handle, client_conn) = TokioH2Driver::new(client_io, H2Config::new().with_role(H2Role::Client)).with_max_write_buf(16_384).split();
        let client_task = tokio::spawn(client_conn);

        // Wait for server SETTINGS(initial_window_size=64) to apply.
        client_handle.ping().await.unwrap();

        let (mut send, mut recv) = client_handle.open_stream(&[(b":method".as_slice(), b"POST".as_slice()), (b":scheme", b"https"), (b":authority", b"cap.example"), (b":path", b"/stream")], false).await.unwrap();
        assert_eq!(send.capacity(), 0);
        let granted = send.reserve_capacity(128).await.unwrap();
        assert_eq!(granted, 64);
        assert_eq!(send.capacity(), 64);

        // Sending 64 bytes exhausts both reserved_capacity and the peer's 64-byte stream window.
        send.send_data_owned(vec![b'a'; 64], false).await.unwrap();
        assert_eq!(send.capacity(), 0);

        // Next poll_capacity must be Pending until the server releases receive window capacity.
        let mut polled_pending = false;
        let poll_res = core::future::poll_fn(|cx| match send.poll_capacity(cx, 32) {
            Poll::Pending => {
                polled_pending = true;
                Poll::Ready(None)
            }
            Poll::Ready(r) => Poll::Ready(Some(r)),
        })
        .await;
        assert!(polled_pending && poll_res.is_none());

        let srv_task = tokio::spawn(async move {
            let mut req = accept.accept_request().await.unwrap();
            let fc: FlowControl = req.recv.flow_control();
            let mut got = Vec::new();
            while let Some(Ok(ev)) = req.recv.recv_event().await {
                if let TokioH2Event::Data { data, end_stream, .. } = ev {
                    got.extend_from_slice(&data);
                    assert_eq!(fc.used_capacity(), data.len() as u32);
                    let released = fc.release_all().await.unwrap();
                    assert_eq!(released, data.len() as u32);
                    assert_eq!(fc.used_capacity(), 0);
                    if end_stream {
                        break;
                    }
                }
            }
            req.send.send_response(&[(b":status".as_slice(), b"200".as_slice())], true).await.unwrap();
            drop(server_handle);
            got
        });

        // Once server releases capacity, reserve_capacity unblocks and grants up to 32 bytes.
        let granted2 = send.reserve_capacity(32).await.unwrap();
        assert!(granted2 >= 32);
        assert_eq!(send.capacity(), granted2);
        send.send_data_owned(vec![b'b'; 32], true).await.unwrap();
        assert_eq!(send.capacity(), granted2 - 32);

        while let Some(Ok(ev)) = recv.recv_event().await {
            if matches!(ev, TokioH2Event::ResponseHeaders { end_stream: true, .. }) {
                break;
            }
        }
        let received = srv_task.await.unwrap();
        assert_eq!(received.len(), 96);
        assert!(received[..64].iter().all(|&b| b == b'a'));
        assert!(received[64..].iter().all(|&b| b == b'b'));

        drop(client_handle);
        let _ = (client_task.await, server_task.await);
    });
}

#[test]
fn bounded_outbound_queue_blocks_reserve_capacity_under_slow_peer() {
    block_on(async {
        // Tiny duplex buffer (1024 B) so outbound write_queue fills up when peer does not read.
        let (client_io, server_io) = tokio::io::duplex(1024);
        let (client_handle, client_conn) = TokioH2Driver::new(client_io, H2Config::new().with_role(H2Role::Client)).with_max_write_buf(16_384).split();
        let client_task = tokio::spawn(client_conn);

        let (mut send1, _recv1) = client_handle.open_stream(&[(b":method".as_slice(), b"POST".as_slice()), (b":scheme", b"https"), (b":authority", b"slow.example"), (b":path", b"/1")], false).await.unwrap();
        let (mut send3, _recv3) = client_handle.open_stream(&[(b":method".as_slice(), b"POST".as_slice()), (b":scheme", b"https"), (b":authority", b"slow.example"), (b":path", b"/3")], false).await.unwrap();

        // Enqueue a 24 KiB write on stream 1 (exceeds 16 KiB max_write_buf while peer is stalled).
        let big_send = tokio::spawn(async move { send1.send_data_owned(vec![b'x'; 24 * 1024], true).await });
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }

        // Stream 3 still has full 65535B flow-control window, yet poll_capacity must be Pending because
        // the connection's bounded outbound queue budget (16 KiB) is exhausted.
        let mut blocked_by_queue = false;
        let poll_res = core::future::poll_fn(|cx| match send3.poll_capacity(cx, 1024) {
            Poll::Pending => {
                blocked_by_queue = true;
                Poll::Ready(None)
            }
            Poll::Ready(r) => Poll::Ready(Some(r)),
        })
        .await;
        assert!(blocked_by_queue && poll_res.is_none());

        // Start draining server_io so outbound write_queue frees up -> stream 3 wakes up!
        let mut server = TokioH2Driver::new(server_io, H2Config::new());
        let srv_task = tokio::spawn(async move {
            server.handshake().await.unwrap();
            let mut total = 0usize;
            while let Some(ev) = server.next_event().await.unwrap() {
                if let TokioH2Event::Data { stream_id, data, end_stream } = ev {
                    total += data.len();
                    if !data.is_empty() {
                        server.release_capacity(stream_id, data.len() as u32).await.unwrap();
                    }
                    if end_stream && total >= 24 * 1024 + 512 {
                        break;
                    }
                }
            }
            total
        });

        let granted = send3.reserve_capacity(512).await.unwrap();
        assert!(granted >= 512);
        send3.send_data_owned(vec![b'y'; 512], true).await.unwrap();
        big_send.await.unwrap().unwrap();
        assert_eq!(srv_task.await.unwrap(), 24 * 1024 + 512);

        drop((send3, _recv1, _recv3, client_handle));
        let _ = client_task.await;
    });
}

#[test]
fn vectored_owned_multiframe_sends_on_driver_and_handle() {
    block_on(async {
        let (client_io, server_io) = tokio::io::duplex(128 * 1024);
        let mut client = TokioH2Driver::new(client_io, H2Config::new().with_role(H2Role::Client));
        let mut server = TokioH2Driver::new(server_io, H2Config::new());

        let payload: Vec<u8> = (0..(40 * 1024)).map(|i| (i % 251) as u8).collect();
        let expected = payload.clone();

        let srv_task = tokio::spawn(async move {
            server.handshake().await.unwrap();
            let mut got = Vec::new();
            while let Some(ev) = server.next_event().await.unwrap() {
                if let TokioH2Event::Data { stream_id, data, end_stream } = ev {
                    got.extend_from_slice(&data);
                    if !data.is_empty() {
                        server.release_capacity(stream_id, data.len() as u32).await.unwrap();
                    }
                    if end_stream {
                        server.send_early_hints(stream_id, &[(b"link", b"</app.js>; rel=preload")]).await.unwrap();
                        server.send_response(stream_id, &[(b":status", b"200")], false).await.unwrap();
                        let sent = server.send_data_owned(stream_id, b"done".to_vec(), true).await.unwrap();
                        assert_eq!(sent, 4);
                        while server.next_event().await.unwrap_or(None).is_some() {}
                        break;
                    }
                }
            }
            got
        });

        client.handshake().await.unwrap();
        let stream = client.open_stream(&[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"vec.example"), (b":path", b"/upload")], false).await.unwrap();
        let sent = stream.send_data_owned(&mut client, payload, true).await.unwrap();
        assert_eq!(sent, expected.len());

        let (mut saw_103, mut saw_200, mut body) = (false, false, Vec::new());
        while let Some(ev) = client.next_event().await.unwrap() {
            match ev {
                TokioH2Event::InformationalResponse { status: 103, headers, .. } => {
                    assert!(headers.iter().any(|(k, v)| k == b"link" && v == b"</app.js>; rel=preload"));
                    saw_103 = true;
                }
                TokioH2Event::ResponseHeaders { headers, .. } => {
                    saw_200 = headers.iter().any(|(k, v)| k == b":status" && v == b"200");
                }
                TokioH2Event::Data { data, end_stream, .. } => {
                    body.extend_from_slice(&data);
                    if end_stream {
                        break;
                    }
                }
                _ => {}
            }
        }
        assert!(saw_103 && saw_200 && body == b"done");
        drop(client);
        assert_eq!(srv_task.await.unwrap(), expected);
    });
}

#[test]
fn async_webtransport_capsules_early_hints_and_priority_update() {
    block_on(async {
        let (client_io, server_io) = tokio::io::duplex(65_536);
        let srv_cfg = H2Config::new().with_enable_connect_protocol(true).with_wt_max_sessions(4);
        let cli_cfg = H2Config::new().with_role(H2Role::Client).with_enable_connect_protocol(true).with_wt_max_sessions(4);
        let (server_handle, mut accept, server_conn) = TokioH2Driver::new(server_io, srv_cfg).split_server();
        let server_task = tokio::spawn(server_conn);
        let (client_handle, client_conn) = TokioH2Driver::new(client_io, cli_cfg).split();
        let client_task = tokio::spawn(client_conn);

        // Complete SETTINGS exchange so webtransport_negotiated() is true on both peers.
        client_handle.ping().await.unwrap();

        let srv_task = tokio::spawn(async move {
            let mut served = 0usize;
            while let Some(mut req) = accept.accept_request().await {
                if req.headers.iter().any(|(n, v)| n == b":protocol" && v == b"webtransport") {
                    req.send.accept_webtransport_session(&[]).await.unwrap();
                    let mut saw_cap = false;
                    while let Some(Ok(ev)) = req.recv.recv_event().await {
                        if matches!(ev, TokioH2Event::Capsule { .. }) {
                            assert_eq!(ev.as_wt_capsule(), Some(Ok(WtCapsule::Datagram { payload: b"wt-ping" })));
                            saw_cap = true;
                        }
                    }
                    assert!(saw_cap);
                    req.send.send_wt_capsule(&WtCapsule::Datagram { payload: b"wt-pong" }, true).await.unwrap();
                    served += 1;
                } else {
                    // Reject WT capsule on a regular non-WT stream with CapsuleError.
                    let err = req.send.send_wt_capsule(&WtCapsule::Datagram { payload: b"bad" }, false).await.unwrap_err();
                    assert!(matches!(err, TokioH2Error::H2(H2Error::CapsuleError)));
                    req.send.send_early_hints(&[(b"link", b"</style.css>; rel=preload")]).await.unwrap();
                    req.send.send_too_early().await.unwrap();
                    served += 1;
                }
                if served == 2 {
                    break;
                }
            }
            drop(server_handle);
        });

        // 1. WebTransport session + WtCapsule roundtrip.
        let (mut wt_send, mut wt_recv) = client_handle.open_webtransport_session(b"https", b"wt.example", b"/wt", &[]).await.unwrap();
        wt_send.send_priority_update(b"u=0, i").await.unwrap();
        wt_send.send_wt_capsule(&WtCapsule::Datagram { payload: b"wt-ping" }, true).await.unwrap();
        let mut saw_reply_cap = false;
        while let Some(Ok(ev)) = wt_recv.recv_event().await {
            if matches!(ev, TokioH2Event::Capsule { .. }) {
                assert_eq!(ev.as_wt_capsule(), Some(Ok(WtCapsule::Datagram { payload: b"wt-pong" })));
                saw_reply_cap = true;
            }
        }
        assert!(saw_reply_cap);

        // Also test TokioH2Event::as_wt_capsule helper directly.
        let cap_ev = TokioH2Event::Capsule { stream_id: 1, capsule_type: 0, payload: b"dgram".to_vec() };
        assert_eq!(cap_ev.as_wt_capsule(), Some(Ok(WtCapsule::Datagram { payload: b"dgram" })));

        // 2. Regular GET receiving 103 Early Hints + 425 Too Early.
        let (_s3, mut r3) = client_handle.open_stream(&[(b":method".as_slice(), b"GET".as_slice()), (b":scheme", b"https"), (b":authority", b"wt.example"), (b":path", b"/early")], true).await.unwrap();
        let (mut saw_103, mut saw_425) = (false, false);
        while let Some(Ok(ev)) = r3.recv_event().await {
            match ev {
                TokioH2Event::InformationalResponse { status: 103, .. } => saw_103 = true,
                TokioH2Event::ResponseHeaders { headers, .. } if headers.iter().any(|(k, v)| k == b":status" && v == b"425") => {
                    saw_425 = true;
                    break;
                }
                _ => {}
            }
        }
        assert!(saw_103 && saw_425);

        srv_task.await.unwrap();
        drop(client_handle);
        let _ = (client_task.await, server_task.await);
    });
}

#[test]
fn async_h2c_upgrade_and_prior_knowledge_roundtrip() {
    block_on(async {
        // 1. HTTP/1.1 Upgrade: h2c roundtrip (connect_h2c_upgrade <-> accept_h2c).
        let (c_io, s_io) = tokio::io::duplex(32 * 1024);
        let srv = tokio::spawn(async move {
            let (mut drv, head) = TokioH2Driver::accept_h2c(s_io, H2Config::new().with_allow_h2c_upgrade(true)).await.unwrap();
            assert!(head.is_some(), "expected initial HTTP/1.1 upgraded request head");
            // Wait for client's SETTINGS after preface, then respond on upgraded stream 1.
            assert_eq!(drv.next_event().await.unwrap(), Some(TokioH2Event::Settings));
            drv.send_response(1, &[(b":status", b"200")], false).await.unwrap();
            drv.send_data_owned(1, b"upgraded-h2c".to_vec(), true).await.unwrap();
            while drv.next_event().await.unwrap_or(None).is_some() {}
        });
        let mut cli = TokioH2Driver::connect_h2c_upgrade(c_io, H2Config::new(), b"GET", b"h2c.example", b"/hello", &[(b"x-test", b"1")]).await.unwrap();
        let (mut got_200, mut body) = (false, Vec::new());
        while let Some(ev) = cli.next_event().await.unwrap() {
            match ev {
                TokioH2Event::ResponseHeaders { stream_id: 1, headers, .. } => {
                    got_200 = headers.iter().any(|(k, v)| k == b":status" && v == b"200");
                }
                TokioH2Event::Data { stream_id: 1, data, end_stream } => {
                    body.extend_from_slice(&data);
                    if end_stream {
                        break;
                    }
                }
                _ => {}
            }
        }
        assert!(got_200 && body == b"upgraded-h2c");
        drop(cli);
        srv.await.unwrap();

        // 2. Cleartext h2c prior knowledge roundtrip (connect_h2c_prior_knowledge <-> accept_h2c).
        let (c_io2, s_io2) = tokio::io::duplex(32 * 1024);
        let srv2 = tokio::spawn(async move {
            let (mut drv, head) = TokioH2Driver::accept_h2c(s_io2, H2Config::new()).await.unwrap();
            assert!(head.is_none(), "prior knowledge must not synthesize an HTTP/1.1 upgrade head");
            while let Some(ev) = drv.next_event().await.unwrap() {
                if let TokioH2Event::RequestHeaders { stream_id, .. } = ev {
                    drv.send_response(stream_id, &[(b":status", b"200")], false).await.unwrap();
                    drv.send_data_owned(stream_id, b"prior-h2c".to_vec(), true).await.unwrap();
                    while drv.next_event().await.unwrap_or(None).is_some() {}
                    break;
                }
            }
        });
        let mut cli2 = TokioH2Driver::connect_h2c_prior_knowledge(c_io2, H2Config::new()).await.unwrap();
        let _s = cli2.open_stream(&[(b":method", b"GET"), (b":scheme", b"http"), (b":authority", b"h2c.example"), (b":path", b"/pk")], true).await.unwrap();
        let mut body2 = Vec::new();
        while let Some(ev) = cli2.next_event().await.unwrap() {
            if let TokioH2Event::Data { data, end_stream, .. } = ev {
                body2.extend_from_slice(&data);
                if end_stream {
                    break;
                }
            }
        }
        assert_eq!(body2, b"prior-h2c");
        drop(cli2);
        srv2.await.unwrap();
    });
}

#[test]
fn tokio_capsule_delivery_driver_and_split_including_multi_and_truncated() {
    block_on(async {
        // 1. TokioH2Driver::next_event delivers multiple back-to-back capsules from a single DATA frame.
        let (c_io, s_io) = tokio::io::duplex(32 * 1024);
        let cfg_srv = H2Config::new().with_enable_connect_protocol(true).with_wt_max_sessions(4);
        let cfg_cli = H2Config::new().with_role(H2Role::Client).with_enable_connect_protocol(true).with_wt_max_sessions(4);
        let mut srv = TokioH2Driver::new(s_io, cfg_srv);
        let mut cli = TokioH2Driver::new(c_io, cfg_cli);

        let srv_task = tokio::spawn(async move {
            srv.handshake().await.unwrap();
            let mut caps = Vec::new();
            while let Some(ev) = srv.next_event().await.unwrap() {
                match ev {
                    TokioH2Event::RequestHeaders { stream_id, .. } => {
                        srv.send_response(stream_id, &[(b":status", b"200")], false).await.unwrap();
                    }
                    TokioH2Event::Capsule { capsule_type, payload, .. } => {
                        caps.push((capsule_type, payload));
                        if caps.len() == 2 {
                            break;
                        }
                    }
                    _ => {}
                }
            }
            caps
        });

        cli.handshake().await.unwrap();
        while !matches!(cli.next_event().await.unwrap(), Some(TokioH2Event::Settings)) {}
        let st = cli.open_stream(&[(b":method", b"CONNECT"), (b":protocol", b"webtransport"), (b":scheme", b"https"), (b":authority", b"wt.example"), (b":path", b"/m")], false).await.unwrap();
        while !matches!(cli.next_event().await.unwrap(), Some(TokioH2Event::ResponseHeaders { .. })) {}
        // Encode two capsules (type 0 "one", type 0 "two") in a single DATA frame.
        let two_caps = [0u8, 3, b'o', b'n', b'e', 0, 3, b't', b'w', b'o'];
        st.send_data(&mut cli, &two_caps, true).await.unwrap();
        let caps = srv_task.await.unwrap();
        assert_eq!(caps, vec![(0, b"one".to_vec()), (0, b"two".to_vec())]);
        drop(cli);

        // 2. Truncated capsule on END_STREAM triggers CapsuleError + RST_STREAM on TokioH2Connection.
        let (c_io2, s_io2) = tokio::io::duplex(32 * 1024);
        let (srv_handle, mut accept, srv_conn) = TokioH2Driver::new(s_io2, H2Config::new().with_enable_connect_protocol(true).with_wt_max_sessions(4)).split_server();
        let srv_conn_task = tokio::spawn(srv_conn);
        let (cli_handle, cli_conn) = TokioH2Driver::new(c_io2, H2Config::new().with_role(H2Role::Client).with_enable_connect_protocol(true).with_wt_max_sessions(4)).split();
        let cli_conn_task = tokio::spawn(cli_conn);
        cli_handle.ping().await.unwrap();

        let srv_trunc = tokio::spawn(async move {
            let mut req = accept.accept_request().await.unwrap();
            req.send.accept_webtransport_session(&[]).await.unwrap();
            let err = req.recv.recv_event().await.expect("must deliver CapsuleError").unwrap_err();
            assert!(matches!(err, TokioH2Error::H2(H2Error::CapsuleError)), "expected CapsuleError, got {err:?}");
            drop((req, accept, srv_handle));
        });

        let (mut wt_send, mut wt_recv) = cli_handle.open_webtransport_session(b"https", b"wt.example", b"/trunc", &[]).await.unwrap();
        // Type 0, declared length 10, only 2 payload bytes + END_STREAM -> truncated capsule!
        wt_send.send_data(&[0u8, 10, b'a', b'b'], true).await.unwrap();
        let mut saw_rst = false;
        while let Some(ev) = wt_recv.recv_event().await {
            if matches!(ev, Ok(TokioH2Event::Reset { error_code: marbhttp_h2::ErrorCode::ProtocolError, .. })) {
                saw_rst = true;
                break;
            }
        }
        assert!(saw_rst, "truncated capsule must send RST_STREAM(PROTOCOL_ERROR) to peer");
        srv_trunc.await.unwrap();
        drop((wt_send, wt_recv, cli_handle));
        let _ = (srv_conn_task.await, cli_conn_task.await);
    });
}

#[test]
fn tokio_split_respects_peer_max_frame_size_on_incremental_send() {
    block_on(async {
        let (c_io, s_io) = tokio::io::duplex(128 * 1024);
        // Server advertises 16_384 max frame size; client advertises 32_768 locally.
        let srv_cfg = H2Config::new().with_max_frame_size(16_384);
        let cli_cfg = H2Config::new().with_role(H2Role::Client).with_max_frame_size(32_768);
        let (srv_handle, mut accept, srv_conn) = TokioH2Driver::new(s_io, srv_cfg).split_server();
        let srv_task = tokio::spawn(srv_conn);
        let (cli_handle, cli_conn) = TokioH2Driver::new(c_io, cli_cfg).split();
        let cli_task = tokio::spawn(cli_conn);
        // Exchange SETTINGS via PING so both peers observe each other's MAX_FRAME_SIZE.
        cli_handle.ping().await.unwrap();

        let payload = vec![b'X'; 40_000];
        let expected = payload.clone();
        let srv_reader = tokio::spawn(async move {
            let mut req = accept.accept_request().await.unwrap();
            let mut got = Vec::with_capacity(40_000);
            while let Some(ev) = req.recv.recv_event().await {
                if let TokioH2Event::Data { data, end_stream, .. } = ev.unwrap() {
                    assert!(data.len() <= 16_384, "peer must slice DATA frames to server MAX_FRAME_SIZE=16384, got {}", data.len());
                    got.extend_from_slice(&data);
                    if end_stream {
                        break;
                    }
                }
            }
            req.send.send_response(&[(b":status".as_slice(), b"200".as_slice())], true).await.unwrap();
            drop((req, accept, srv_handle));
            got
        });

        let (mut send, mut recv) = cli_handle.open_stream(&[(b":method".as_slice(), b"POST".as_slice()), (b":scheme", b"https"), (b":authority", b"ex"), (b":path", b"/mfs")], false).await.unwrap();
        send.send_data(&payload, true).await.unwrap();
        while let Some(ev) = recv.recv_event().await {
            if matches!(ev.unwrap(), TokioH2Event::ResponseHeaders { .. }) {
                break;
            }
        }
        let got = srv_reader.await.unwrap();
        assert_eq!(got, expected);
        drop((send, recv, cli_handle));
        let _ = (cli_task.await, srv_task.await);
    });
}

#[test]
fn tokio_h2c_upgrade_rejects_smuggling_and_reserved_headers() {
    block_on(async {
        type H2cBadCase<'a> = (&'a [u8], &'a [u8], &'a [u8], &'a [(&'a [u8], &'a [u8])]);
        let bad_cases: &[H2cBadCase<'_>] = &[
            (b"GET /evil HTTP/1.1\r\nX-Inj: 1", b"ex.com", b"/", &[]),
            (b"G\x00ET", b"ex.com", b"/", &[]),
            (b"GET", b"ex.com", b"/ HTTP/1.1\r\nHost: evil\r\n\r\nGET /admin", &[]),
            (b"GET", b"ex.com", b"/has space", &[]),
            (b"GET", b"ex.com\r\nX-Evil: 1", b"/", &[]),
            (b"GET", b"ex.com", b"/", &[(b"x-bad:name", b"1")]),
            (b"GET", b"ex.com", b"/", &[(b"x bad", b"1")]),
            (b"GET", b"ex.com", b"/", &[(b"x-ok", b"v\r\nX-Injected: 1")]),
            (b"GET", b"ex.com", b"/", &[(b"x-ok", b"v\x00")]),
            (b"GET", b"ex.com", b"/", &[(b"Host", b"evil.com")]),
            (b"GET", b"ex.com", b"/", &[(b"Transfer-Encoding", b"chunked")]),
            (b"GET", b"ex.com", b"/", &[(b"Content-Length", b"42")]),
            (b"GET", b"ex.com", b"/", &[(b"Connection", b"keep-alive")]),
            (b"GET", b"ex.com", b"/", &[(b"Upgrade", b"websocket")]),
            (b"GET", b"ex.com", b"/", &[(b"HTTP2-Settings", b"AAAA")]),
            (b"GET", b"ex.com", b"/", &[(b"TE", b"trailers")]),
            (b"GET", b"ex.com", b"/", &[(b"Keep-Alive", b"timeout=5")]),
            (b"GET", b"ex.com", b"/", &[(b"Proxy-Connection", b"keep-alive")]),
        ];
        for &(method, auth, path, hdrs) in bad_cases {
            let (c_io, mut s_io) = tokio::io::duplex(4096);
            let res = TokioH2Driver::connect_h2c_upgrade(c_io, H2Config::new(), method, auth, path, hdrs).await;
            assert!(res.is_err(), "expected connect_h2c_upgrade to reject ({:?}, {:?}, {:?}, {:?})", method, auth, path, hdrs);
            let mut leaked = [0u8; 64];
            let n = tokio::io::AsyncReadExt::read(&mut s_io, &mut leaked).await.unwrap();
            assert_eq!(n, 0, "rejected h2c upgrade must not write any bytes to wire");
        }
    });
}
