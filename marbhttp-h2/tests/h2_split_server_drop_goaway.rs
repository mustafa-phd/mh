//! Async regression tests for split server request/response multiplexing, stream `Drop` cancellation
//! and connection flow-control window reclamation, bounded queue backpressure, RFC 9218 priority
//! scheduling, and two-phase graceful `GOAWAY` shutdown.
#![cfg(feature = "tokio-async")]

use marbhttp_h2::{
    tokio_async::{TokioH2Driver, TokioH2Event},
    ErrorCode, H2Config, H2Role,
};
use std::time::Duration;

fn block_on<F: core::future::Future>(fut: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(fut)
}

#[test]
fn tokio_h2_split_server_multiplexing_informational_trailers_and_reset() {
    block_on(async {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let client = TokioH2Driver::new(client_io, H2Config::new().with_role(H2Role::Client));
        let server = TokioH2Driver::new(server_io, H2Config::new().with_role(H2Role::Server));

        let (srv_handle, mut srv_accept, srv_conn) = server.split_server();
        let srv_driver = tokio::spawn(srv_conn.drive());

        let srv_task = tokio::spawn(async move {
            let mut workers = Vec::new();
            while let Some(mut req) = srv_accept.accept_request().await {
                let h = srv_handle.clone();
                workers.push(tokio::spawn(async move {
                    let path = req.headers.iter().find(|(k, _)| k == b":path").map(|(_, v)| v.clone()).unwrap_or_default();
                    if path == b"/reset" {
                        h.reset_stream(req.stream_id, ErrorCode::Cancel).await.unwrap();
                        return;
                    }
                    let mut body = Vec::new();
                    if !req.end_stream {
                        while let Some(ev) = req.recv.recv_event().await {
                            if let TokioH2Event::Data { data, end_stream, .. } = ev.unwrap() {
                                body.extend_from_slice(&data);
                                if !data.is_empty() {
                                    req.recv.release_capacity(data.len() as u32).await.unwrap();
                                }
                                if end_stream {
                                    break;
                                }
                            }
                        }
                    }
                    req.send.send_informational_response(&[(b":status", b"103"), (b"link", b"</app.css>; rel=preload")]).await.unwrap();
                    req.send.send_response(&[(b":status", b"200"), (b"x-path", path.as_slice())], false).await.unwrap();
                    req.send.send_data(&body, false).await.unwrap();
                    req.send.send_trailers(&[(b"x-echo-len", body.len().to_string().as_bytes())]).await.unwrap();
                }));
            }
            for w in workers {
                w.await.unwrap();
            }
        });

        let (cli_handle, cli_conn) = client.split();
        let cli_driver = tokio::spawn(cli_conn.drive());

        let mut tasks = Vec::new();
        for i in 0..4u8 {
            let h = cli_handle.clone();
            tasks.push(tokio::spawn(async move {
                let path = format!("/echo/{i}");
                let payload = vec![b'a' + i; 128];
                let (mut send, mut recv) = h.open_stream(&[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"srv.test"), (b":path", path.as_bytes())], false).await.unwrap();
                send.send_data(&payload, true).await.unwrap();

                let (mut saw_103, mut saw_200, mut saw_trl, mut resp_body) = (false, false, false, Vec::new());
                while let Some(ev) = recv.recv_event().await {
                    match ev.unwrap() {
                        TokioH2Event::InformationalResponse { status: 103, .. } => saw_103 = true,
                        TokioH2Event::ResponseHeaders { headers, .. } => {
                            saw_200 = headers.iter().any(|(k, v)| k == b":status" && v == b"200");
                        }
                        TokioH2Event::Data { data, .. } => {
                            resp_body.extend_from_slice(&data);
                            if !data.is_empty() {
                                recv.release_capacity(data.len() as u32).await.unwrap();
                            }
                        }
                        TokioH2Event::Trailers { headers, .. } => {
                            assert!(headers.iter().any(|(k, v)| k == b"x-echo-len" && v == b"128"));
                            saw_trl = true;
                        }
                        _ => {}
                    }
                }
                assert!(saw_103 && saw_200 && saw_trl);
                assert_eq!(resp_body, payload);
            }));
        }

        // Also verify server-initiated RST_STREAM.
        let (s_rst, mut r_rst) = cli_handle.open_stream(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"srv.test"), (b":path", b"/reset")], true).await.unwrap();
        assert!(matches!(r_rst.recv_event().await.unwrap().unwrap(), TokioH2Event::Reset { error_code: ErrorCode::Cancel, .. }));
        drop((s_rst, r_rst));

        for t in tasks {
            t.await.unwrap();
        }
        drop(cli_handle);
        cli_driver.await.unwrap().unwrap();
        srv_driver.await.unwrap().unwrap();
        srv_task.await.unwrap();
    });
}

#[test]
fn tokio_h2_split_server_handle_accept_request_works() {
    block_on(async {
        let (client_io, server_io) = tokio::io::duplex(32 * 1024);
        let client = TokioH2Driver::new(client_io, H2Config::new().with_role(H2Role::Client));
        let server = TokioH2Driver::new(server_io, H2Config::new().with_role(H2Role::Server));

        let (srv_handle, srv_conn) = server.split();
        let srv_driver = tokio::spawn(srv_conn.drive());
        let srv_task = tokio::spawn(async move {
            let mut req = srv_handle.accept_request().await.unwrap();
            assert!(req.end_stream);
            req.send.send_response(&[(b":status", b"200")], false).await.unwrap();
            req.send.send_data(b"via-handle", true).await.unwrap();
        });

        let (cli_handle, cli_conn) = client.split();
        let cli_driver = tokio::spawn(cli_conn.drive());
        let (s, mut r) = cli_handle.open_stream(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"h.test"), (b":path", b"/ok")], true).await.unwrap();
        let mut body = Vec::new();
        while let Some(ev) = r.recv_event().await {
            if let TokioH2Event::Data { data, end_stream, .. } = ev.unwrap() {
                body.extend_from_slice(&data);
                if end_stream {
                    break;
                }
            }
        }
        assert_eq!(body, b"via-handle");
        drop((s, r, cli_handle));
        cli_driver.await.unwrap().unwrap();
        srv_task.await.unwrap();
        srv_driver.await.unwrap().unwrap();
    });
}

#[test]
fn tokio_h2_stream_drop_cancels_and_reclaims_connection_window() {
    block_on(async {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        // Tight 64-byte connection & stream window on the client so unread DATA on stream 1 exhausts the entire connection window.
        let cli_cfg = H2Config::new().with_role(H2Role::Client).with_initial_window_size(64).with_initial_connection_window_size(64);
        let client = TokioH2Driver::new(client_io, cli_cfg);
        let mut server = TokioH2Driver::new(server_io, H2Config::new().with_role(H2Role::Server));

        let srv_task = tokio::spawn(async move {
            server.handshake().await.unwrap();
            let mut saw_cancel_s1 = false;
            let mut s3_sent = false;
            while let Some(ev) = server.next_event().await.unwrap() {
                match ev {
                    TokioH2Event::RequestHeaders { stream_id: 1, .. } => {
                        server.send_response(1, &[(b":status", b"200")], false).await.unwrap();
                        let n = server.send_data(1, &[b'x'; 64], false).await.unwrap();
                        assert_eq!(n, 64);
                    }
                    TokioH2Event::Reset { stream_id: 1, error_code } => {
                        assert_eq!(error_code, ErrorCode::Cancel);
                        saw_cancel_s1 = true;
                    }
                    TokioH2Event::RequestHeaders { stream_id: 3, .. } => {
                        server.send_response(3, &[(b":status", b"200")], false).await.unwrap();
                    }
                    TokioH2Event::WindowUpdate { stream_id: 0, .. } if saw_cancel_s1 && !s3_sent && server.conn().stream_state(3) != marbhttp_h2::StreamState::Idle => {
                        let n = server.send_data(3, &[b'y'; 64], true).await.unwrap();
                        assert_eq!(n, 64);
                        s3_sent = true;
                    }
                    _ => {}
                }
                if saw_cancel_s1 && !s3_sent && server.conn().stream_state(3) == marbhttp_h2::StreamState::HalfClosedRemote && server.conn().conn_send_window() >= 64 {
                    let n = server.send_data(3, &[b'y'; 64], true).await.unwrap();
                    assert_eq!(n, 64);
                    s3_sent = true;
                }
            }
            assert!(saw_cancel_s1 && s3_sent);
        });

        let (handle, conn) = client.split();
        let driver = tokio::spawn(conn.drive());
        handle.ping().await.unwrap();

        // Stream 1 receives 64B DATA (exhausting connection window) and is dropped WITHOUT release_capacity or waiting for END_STREAM.
        let (s1, mut r1) = handle.open_stream(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"fc.test"), (b":path", b"/drop")], true).await.unwrap();
        let mut got_data = 0usize;
        while got_data < 64 {
            if let TokioH2Event::Data { data, .. } = r1.recv_event().await.unwrap().unwrap() {
                got_data += data.len();
            }
        }
        drop((s1, r1));

        // Stream 3 MUST receive 64B without deadlocking because dropping r1 reclaimed the 64B connection window and sent RST_STREAM(CANCEL).
        let (s3, mut r3) = handle.open_stream(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"fc.test"), (b":path", b"/ok")], true).await.unwrap();
        let mut s3_body = Vec::new();
        tokio::time::timeout(Duration::from_secs(2), async {
            while let Some(ev) = r3.recv_event().await {
                if let TokioH2Event::Data { data, end_stream, .. } = ev.unwrap() {
                    s3_body.extend_from_slice(&data);
                    if end_stream {
                        break;
                    }
                }
            }
        })
        .await
        .expect("stream 3 deadlocked on connection flow-control window after stream 1 drop");
        assert_eq!(s3_body, vec![b'y'; 64]);

        drop((s3, r3, handle));
        driver.await.unwrap().unwrap();
        srv_task.await.unwrap();
    });
}

#[test]
fn tokio_h2_send_stream_drop_sends_rst_cancel() {
    block_on(async {
        let (client_io, server_io) = tokio::io::duplex(32 * 1024);
        let client = TokioH2Driver::new(client_io, H2Config::new().with_role(H2Role::Client));
        let mut server = TokioH2Driver::new(server_io, H2Config::new().with_role(H2Role::Server));

        let srv_task = tokio::spawn(async move {
            server.handshake().await.unwrap();
            let mut saw_cancel = false;
            while let Some(ev) = server.next_event().await.unwrap() {
                if let TokioH2Event::Reset { stream_id: 1, error_code: ErrorCode::Cancel } = ev {
                    saw_cancel = true;
                    break;
                }
            }
            assert!(saw_cancel);
        });

        let (handle, conn) = client.split();
        let driver = tokio::spawn(conn.drive());
        let (send, _recv) = handle.open_stream(&[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"s.test"), (b":path", b"/abort")], false).await.unwrap();
        // Drop unfinished send stream without sending END_STREAM.
        drop(send);
        tokio::time::timeout(Duration::from_secs(2), srv_task).await.unwrap().unwrap();
        drop(handle);
        let _ = driver.await.unwrap();
    });
}

#[test]
fn tokio_h2_bounded_queue_backpressure_and_rfc9218_priority_scheduling() {
    block_on(async {
        // 1) Bounded server-accept & stream-recv backpressure with capacity = 1.
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let client = TokioH2Driver::new(client_io, H2Config::new().with_role(H2Role::Client)).with_split_capacities(2, 1, 1);
        let server = TokioH2Driver::new(server_io, H2Config::new().with_role(H2Role::Server)).with_split_capacities(2, 1, 1);
        let (_sh, mut accept, sconn) = server.split_server();
        let sdrv = tokio::spawn(sconn.drive());
        let (ch, cconn) = client.split();
        let cdrv = tokio::spawn(cconn.drive());

        let mut req_tasks = Vec::new();
        for i in 0..4u8 {
            let h = ch.clone();
            req_tasks.push(tokio::spawn(async move {
                let p = format!("/bp/{i}");
                let (_s, mut r) = h.open_stream(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"bp.test"), (b":path", p.as_bytes())], true).await.unwrap();
                let mut out = Vec::new();
                while let Some(ev) = r.recv_event().await {
                    if let TokioH2Event::Data { data, end_stream, .. } = ev.unwrap() {
                        out.extend_from_slice(&data);
                        if end_stream {
                            break;
                        }
                    }
                }
                assert_eq!(out, vec![i; 16]);
            }));
        }
        // Slowly drain server accept queue (capacity 1) — must not drop any of the 4 requests.
        for _ in 0..4 {
            tokio::task::yield_now().await;
            let mut req = accept.accept_request().await.unwrap();
            let idx = req.headers.iter().find(|(k, _)| k == b":path").unwrap().1.last().copied().unwrap() - b'0';
            req.send.send_response(&[(b":status", b"200")], false).await.unwrap();
            req.send.send_data(&[idx; 16], true).await.unwrap();
        }
        for t in req_tasks {
            t.await.unwrap();
        }
        drop((ch, _sh, accept));
        cdrv.await.unwrap().unwrap();
        sdrv.await.unwrap().unwrap();

        // 2) RFC 9218 priority scheduling: urgency 0 stream preempts urgency 7 stream under tight window.
        let (c2_io, s2_io) = tokio::io::duplex(64 * 1024);
        let c2 = TokioH2Driver::new(c2_io, H2Config::new().with_role(H2Role::Client));
        let mut s2 = TokioH2Driver::new(s2_io, H2Config::new().with_role(H2Role::Server).with_initial_window_size(32));
        let s2_task = tokio::spawn(async move {
            s2.handshake().await.unwrap();
            let mut first_data_stream = None;
            let mut done = 0usize;
            while let Some(ev) = s2.next_event().await.unwrap() {
                if let TokioH2Event::Data { stream_id, data, end_stream } = ev {
                    if first_data_stream.is_none() && !data.is_empty() {
                        first_data_stream = Some(stream_id);
                    }
                    if !data.is_empty() {
                        s2.release_capacity(stream_id, data.len() as u32).await.unwrap();
                    }
                    if end_stream {
                        s2.send_response(stream_id, &[(b":status", b"200")], true).await.unwrap();
                        done += 1;
                        if done == 2 {
                            break;
                        }
                    }
                }
            }
            first_data_stream
        });
        let (h2, conn2) = c2.split();
        let d2 = tokio::spawn(conn2.drive());
        h2.ping().await.unwrap();

        // Open low-priority stream 1 (u=7) first, then high-priority stream 3 (u=0), then enqueue both sends together.
        let (mut low_s, mut low_r) = h2.open_stream(&[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"p.test"), (b":path", b"/low"), (b"priority", b"u=7")], false).await.unwrap();
        let (mut hi_s, mut hi_r) = h2.open_stream(&[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"p.test"), (b":path", b"/hi"), (b"priority", b"u=0")], false).await.unwrap();
        let t_low = tokio::spawn(async move { low_s.send_data(&[b'L'; 32], true).await });
        let t_hi = tokio::spawn(async move { hi_s.send_data(&[b'H'; 32], true).await });
        t_low.await.unwrap().unwrap();
        t_hi.await.unwrap().unwrap();
        while low_r.recv_event().await.is_some() {}
        while hi_r.recv_event().await.is_some() {}
        drop((low_r, hi_r, h2));
        d2.await.unwrap().unwrap();
        let first_sid = s2_task.await.unwrap();
        assert_eq!(first_sid, Some(3), "expected u=0 stream 3 to be scheduled before u=7 stream 1");
    });
}

#[test]
fn tokio_h2_split_two_phase_graceful_goaway_allows_inflight_completion() {
    block_on(async {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let mut client = TokioH2Driver::new(client_io, H2Config::new().with_role(H2Role::Client));
        let server = TokioH2Driver::new(server_io, H2Config::new().with_role(H2Role::Server));

        let (srv_handle, mut srv_accept, srv_conn) = server.split_server();
        let srv_driver = tokio::spawn(srv_conn.drive());

        let srv_task = tokio::spawn(async move {
            let mut req = srv_accept.accept_request().await.unwrap();
            assert_eq!(req.stream_id, 1);
            // Initiate two-phase graceful GOAWAY while stream 1 is still in-flight!
            let ping_opaque = srv_handle.begin_graceful_shutdown().await.unwrap();
            assert_ne!(ping_opaque, [0u8; 8]);
            assert!(!srv_handle.is_alive());

            // Complete in-flight stream 1 cleanly after GOAWAY Phase 1 was initiated.
            req.send.send_response(&[(b":status", b"200")], false).await.unwrap();
            req.send.send_data(b"inflight-ok", true).await.unwrap();
            drop(srv_handle);
        });

        client.handshake().await.unwrap();
        let _s1 = client.open_stream(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"ga.test"), (b":path", b"/1")], true).await.unwrap();

        let mut goaways = Vec::new();
        let mut saw_ping = false;
        let mut body = Vec::new();
        while let Some(ev) = client.next_event().await.unwrap() {
            match ev {
                TokioH2Event::GoAway { last_stream_id, error_code } => {
                    assert_eq!(error_code, ErrorCode::NoError);
                    goaways.push(last_stream_id);
                }
                TokioH2Event::Ping(_) => saw_ping = true,
                TokioH2Event::Data { data, .. } => body.extend_from_slice(&data),
                _ => {}
            }
        }
        assert!(saw_ping, "expected Phase-1 PING between GOAWAY frames");
        assert_eq!(goaways, vec![0x7FFF_FFFF, 1], "expected Phase-1 GOAWAY(2^31-1) followed by Phase-2 GOAWAY(1)");
        assert_eq!(body, b"inflight-ok");

        srv_task.await.unwrap();
        srv_driver.await.unwrap().unwrap();
    });
}
