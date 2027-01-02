//! Wave 122-B async integration tests for `TokioH2Driver` and `TokioH2ClientPool` (`ConnectionPool` + `AltSvcCache`).
#![cfg(feature = "tokio-async")]

use marbhttp_h2::{
    tokio_async::{TokioH2ClientPool, TokioH2Driver, TokioH2Event, TokioH2Handle},
    ErrorCode, H2Config, H2Event, H2Role,
};
use marbhttp_header_secure::{
    altsvc::{AltSvcCacheConfig, OriginKey},
    pool::{AltSvcPoolDecision, PoolConfig, PoolKey},
};
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc,
};
use tokio::sync::Notify;

fn block_on<F: core::future::Future>(fut: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(fut)
}

#[test]
fn tokio_h2_driver_request_response_trailers_ping_goaway() {
    block_on(async {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let mut client = TokioH2Driver::new(client_io, H2Config::new().with_role(H2Role::Client));
        let mut server = TokioH2Driver::new(server_io, H2Config::new().with_role(H2Role::Server));

        let server_task = tokio::spawn(async move {
            server.handshake().await.unwrap();
            let mut saw_req = false;
            let mut body = Vec::new();
            let mut saw_trailers = false;
            while let Some(ev) = server.next_event().await.unwrap() {
                match ev {
                    TokioH2Event::RequestHeaders { stream_id, .. } => {
                        saw_req = true;
                        assert_eq!(stream_id, 1);
                    }
                    TokioH2Event::Data { stream_id, data, .. } => {
                        body.extend_from_slice(&data);
                        server.release_capacity(stream_id, data.len() as u32).await.unwrap();
                    }
                    TokioH2Event::Trailers { stream_id, .. } => {
                        saw_trailers = true;
                        server.send_response(stream_id, &[(b":status", b"200")], false).await.unwrap();
                        server.send_data(stream_id, b"pong-body", true).await.unwrap();
                    }
                    TokioH2Event::GoAway { .. } => break,
                    _ => {}
                }
            }
            assert!(saw_req && saw_trailers);
            assert_eq!(body, b"hello-h2");
        });

        client.handshake().await.unwrap();
        let stream = client.open_stream(&[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"example.com"), (b":path", b"/echo")], false).await.unwrap();
        stream.send_data(&mut client, b"hello-h2", false).await.unwrap();
        stream.send_trailers(&mut client, &[(b"x-checksum", b"abc")]).await.unwrap();
        let ping_data = client.send_keepalive_ping().await.unwrap();

        let mut got_status = false;
        let mut got_ping_ack = false;
        let mut resp_body = Vec::new();
        while !(got_status && got_ping_ack && resp_body == b"pong-body") {
            let Some(ev) = client.next_event().await.unwrap() else { break };
            match ev {
                TokioH2Event::ResponseHeaders { headers, .. } => {
                    got_status = headers.iter().any(|(k, v)| k == b":status" && v == b"200");
                }
                TokioH2Event::Data { data, .. } => resp_body.extend_from_slice(&data),
                TokioH2Event::PingAck(p) if p == ping_data => got_ping_ack = true,
                _ => {}
            }
        }
        assert!(got_status && got_ping_ack);
        assert_eq!(resp_body, b"pong-body");

        client.shutdown_graceful(ErrorCode::NoError, b"bye").await.unwrap();
        drop(client);
        server_task.await.unwrap();
    });
}

#[test]
fn tokio_h2_client_pool_singleflight_liveness_and_alt_svc() {
    block_on(async {
        let pool = Arc::new(TokioH2ClientPool::<Arc<AtomicUsize>>::new(PoolConfig::new(), AltSvcCacheConfig::new()));
        let key = PoolKey::new(b"https", b"api.example.com", 443).with_alpn(b"h2");
        let dial_count = Arc::new(AtomicUsize::new(0));
        let gate = Arc::new(Notify::new());

        // Launch 4 concurrent acquires; only 1 dial should execute and all 4 tasks should wake and share the same MuxConnId.
        let mut handles = Vec::new();
        for _ in 0..4 {
            let p = Arc::clone(&pool);
            let k = key.clone();
            let dc = Arc::clone(&dial_count);
            let g = Arc::clone(&gate);
            handles.push(tokio::spawn(async move {
                p.acquire_or_dial(
                    &k,
                    16,
                    |c| c.load(Ordering::Relaxed) == 1,
                    move || async move {
                        dc.fetch_add(1, Ordering::SeqCst);
                        g.notified().await;
                        Ok::<_, &'static str>(Arc::new(AtomicUsize::new(1)))
                    },
                )
                .await
            }));
        }
        // Wait until leader enters dial, then release gate
        while dial_count.load(Ordering::SeqCst) == 0 {
            tokio::task::yield_now().await;
        }
        tokio::task::yield_now().await;
        gate.notify_one();

        let mut ids = Vec::new();
        let mut conn_handle = None;
        for h in handles {
            let (id, conn) = h.await.unwrap().unwrap();
            ids.push(id);
            conn_handle = Some(conn);
        }
        assert_eq!(dial_count.load(Ordering::SeqCst), 1);
        assert!(ids.iter().all(|&id| id == ids[0]));
        for id in &ids {
            pool.release_stream(*id);
        }

        // Mark connection dead -> next acquire must evict dead connection and re-dial
        conn_handle.unwrap().store(0, Ordering::Relaxed);
        let (id2, _conn2) = pool
            .acquire_or_dial(
                &key,
                16,
                |c| c.load(Ordering::Relaxed) == 1,
                || async {
                    dial_count.fetch_add(1, Ordering::SeqCst);
                    Ok::<_, &'static str>(Arc::new(AtomicUsize::new(1)))
                },
            )
            .await
            .unwrap();
        assert_eq!(dial_count.load(Ordering::SeqCst), 2);
        pool.release_stream(id2);

        // Alt-Svc discovery + upgrade selection + failure backoff
        let origin = OriginKey::new(b"https", b"api.example.com", 443);
        pool.record_alt_svc(&origin, b"h3=\":443\"; ma=3600").unwrap();
        let dec = pool.select_target(&key, &[b"h3", b"h2"]).unwrap();
        match dec {
            AltSvcPoolDecision::AltSvcNeedNew { target_key, .. } => {
                assert_eq!(target_key.alpn(), Some(b"h3".as_slice()));
                let until = pool.report_alt_svc_failure(&origin, &target_key);
                assert!(until > 0);
            }
            other => panic!("expected AltSvcNeedNew upgrade, got {other:?}"),
        }
        // After failure backoff, select_target falls back to reusing existing h2 connection
        let dec2 = pool.select_target(&key, &[b"h3", b"h2"]).unwrap();
        assert!(matches!(dec2, AltSvcPoolDecision::OriginReused { .. }));
    });
}

fn assert_clone_send_sync<T: Clone + Send + Sync>() {}

#[test]
fn tokio_h2_split_concurrent_multiplexed_streams_and_ping_goaway() {
    assert_clone_send_sync::<TokioH2Handle>();
    block_on(async {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let client = TokioH2Driver::new(client_io, H2Config::new().with_role(H2Role::Client));
        let mut server = TokioH2Driver::new(server_io, H2Config::new().with_role(H2Role::Server));

        let server_task = tokio::spawn(async move {
            server.handshake().await.unwrap();
            let mut bodies: std::collections::HashMap<u32, Vec<u8>> = std::collections::HashMap::new();
            while let Some(ev) = server.next_event().await.unwrap() {
                match ev {
                    TokioH2Event::RequestHeaders { stream_id, end_stream, .. } => {
                        bodies.entry(stream_id).or_default();
                        if end_stream {
                            server.queue_response(stream_id, &[(b":status", b"200")], false).await.unwrap();
                            server.queue_data(stream_id, b"empty", true).await.unwrap();
                            server.flush().await.unwrap();
                        }
                    }
                    TokioH2Event::Data { stream_id, data, end_stream } => {
                        let buf = bodies.entry(stream_id).or_default();
                        buf.extend_from_slice(&data);
                        if !data.is_empty() {
                            server.queue_release_capacity(stream_id, data.len() as u32).await.unwrap();
                        }
                        if end_stream {
                            let echoed = bodies.remove(&stream_id).unwrap_or_default();
                            server.queue_response(stream_id, &[(b":status", b"200")], false).await.unwrap();
                            server.queue_data(stream_id, &echoed, true).await.unwrap();
                        }
                        server.flush().await.unwrap();
                    }
                    TokioH2Event::GoAway { .. } => break,
                    _ => {}
                }
            }
        });

        let (handle, conn) = client.split();
        let driver_task = tokio::spawn(conn.drive());

        let mut tasks = Vec::new();
        for i in 0..4u8 {
            let h = handle.clone();
            tasks.push(tokio::spawn(async move {
                let path = format!("/echo/{i}");
                let (mut send, mut recv) = h.open_stream(&[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"example.com"), (b":path", path.as_bytes())], false).await.unwrap();
                let payload = vec![b'a' + i; 256];
                send.send_data(&payload, true).await.unwrap();

                let mut got_200 = false;
                let mut body = Vec::new();
                while let Some(ev) = recv.recv_event().await {
                    match ev.unwrap() {
                        TokioH2Event::ResponseHeaders { headers, .. } => {
                            got_200 = headers.iter().any(|(k, v)| k == b":status" && v == b"200");
                        }
                        TokioH2Event::Data { data, end_stream, .. } => {
                            body.extend_from_slice(&data);
                            if !data.is_empty() {
                                recv.release_capacity(data.len() as u32).await.unwrap();
                            }
                            if end_stream {
                                break;
                            }
                        }
                        _ => {}
                    }
                }
                assert!(got_200);
                assert_eq!(body, payload);
            }));
        }

        let pong = handle.ping().await.unwrap();
        assert_ne!(pong, [0u8; 8]);
        for t in tasks {
            t.await.unwrap();
        }
        assert!(handle.is_alive());
        handle.goaway(ErrorCode::NoError, b"done").await.unwrap();
        assert!(!handle.is_alive());
        drop(handle);

        driver_task.await.unwrap().unwrap();
        server_task.await.unwrap();
    });
}

#[test]
fn tokio_h2_client_pool_with_real_split_handle() {
    block_on(async {
        let pool = Arc::new(TokioH2ClientPool::<TokioH2Handle>::new(PoolConfig::new(), AltSvcCacheConfig::new()));
        let key = PoolKey::new(b"https", b"pool.example.com", 443).with_alpn(b"h2");
        let dial_count = Arc::new(AtomicUsize::new(0));
        let server_tasks = Arc::new(tokio::sync::Mutex::new(Vec::new()));
        let driver_tasks = Arc::new(tokio::sync::Mutex::new(Vec::new()));

        let mut tasks = Vec::new();
        for idx in 0..4usize {
            let p = Arc::clone(&pool);
            let k = key.clone();
            let dc = Arc::clone(&dial_count);
            let st = Arc::clone(&server_tasks);
            let dt = Arc::clone(&driver_tasks);
            tasks.push(tokio::spawn(async move {
                let (conn_id, handle) = p
                    .acquire_or_dial(
                        &k,
                        16,
                        |h| h.is_alive(),
                        move || async move {
                            dc.fetch_add(1, Ordering::SeqCst);
                            let (c_io, s_io) = tokio::io::duplex(64 * 1024);
                            let client = TokioH2Driver::new(c_io, H2Config::new().with_role(H2Role::Client));
                            let mut server = TokioH2Driver::new(s_io, H2Config::new().with_role(H2Role::Server));
                            st.lock().await.push(tokio::spawn(async move {
                                server.handshake().await.unwrap();
                                while let Some(ev) = server.next_event().await.unwrap() {
                                    match ev {
                                        TokioH2Event::RequestHeaders { stream_id, .. } => {
                                            server.queue_response(stream_id, &[(b":status", b"200")], false).await.unwrap();
                                            server.queue_data(stream_id, b"pooled-ok", true).await.unwrap();
                                            server.flush().await.unwrap();
                                        }
                                        TokioH2Event::GoAway { .. } => break,
                                        _ => {}
                                    }
                                }
                            }));
                            let (h, conn) = client.split();
                            dt.lock().await.push(tokio::spawn(conn.drive()));
                            Ok::<_, &'static str>(h)
                        },
                    )
                    .await
                    .unwrap();

                let path = format!("/item/{idx}");
                let (_send, mut recv) = handle.send_request(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"pool.example.com"), (b":path", path.as_bytes())], true).await.unwrap();
                let mut body = Vec::new();
                while let Some(ev) = recv.recv_event().await {
                    if let TokioH2Event::Data { data, end_stream, .. } = ev.unwrap() {
                        body.extend_from_slice(&data);
                        if end_stream {
                            break;
                        }
                    }
                }
                assert_eq!(body, b"pooled-ok");
                p.release_stream(conn_id);
                conn_id
            }));
        }

        let mut ids = Vec::new();
        for t in tasks {
            ids.push(t.await.unwrap());
        }
        assert_eq!(dial_count.load(Ordering::SeqCst), 1);
        assert!(ids.iter().all(|&id| id == ids[0]));

        if let Some(h) = pool.mark_goaway(ids[0]) {
            h.goaway(ErrorCode::NoError, b"").await.unwrap();
            drop(h);
        }
        for d in driver_tasks.lock().await.drain(..) {
            d.await.unwrap().unwrap();
        }
        for s in server_tasks.lock().await.drain(..) {
            s.await.unwrap();
        }
    });
}

#[test]
fn tokio_h2_split_async_flow_control_backpressure() {
    block_on(async {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let client = TokioH2Driver::new(client_io, H2Config::new().with_role(H2Role::Client));
        let server_cfg = H2Config::new().with_role(H2Role::Server).with_initial_window_size(16);
        let mut server = TokioH2Driver::new(server_io, server_cfg);

        let server_task = tokio::spawn(async move {
            server.handshake().await.unwrap();
            let mut received = Vec::new();
            while let Some(ev) = server.next_event().await.unwrap() {
                match ev {
                    TokioH2Event::Data { stream_id, data, end_stream } => {
                        assert!(data.len() <= 16, "frame exceeded 16B peer initial window: {}", data.len());
                        received.extend_from_slice(&data);
                        tokio::task::yield_now().await;
                        if !data.is_empty() {
                            server.release_capacity(stream_id, data.len() as u32).await.unwrap();
                        }
                        if end_stream {
                            server.send_response(stream_id, &[(b":status", b"200")], true).await.unwrap();
                            break;
                        }
                    }
                    TokioH2Event::GoAway { .. } => break,
                    _ => {}
                }
            }
            received
        });

        let (handle, conn) = client.split();
        let driver_task = tokio::spawn(conn.drive());
        // Wait for server SETTINGS(initial_window_size=16) via ping round-trip.
        handle.ping().await.unwrap();

        let (mut send, mut recv) = handle.open_stream(&[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"example.com"), (b":path", b"/upload")], false).await.unwrap();
        let payload: Vec<u8> = (0..96u8).collect();
        send.send_data(&payload, true).await.unwrap();

        let mut got_200 = false;
        while let Some(ev) = recv.recv_event().await {
            if let TokioH2Event::ResponseHeaders { headers, .. } = ev.unwrap() {
                got_200 = headers.iter().any(|(k, v)| k == b":status" && v == b"200");
                break;
            }
        }
        assert!(got_200);
        drop(send);
        drop(recv);
        drop(handle);

        let received = server_task.await.unwrap();
        assert_eq!(received, payload);
        driver_task.await.unwrap().unwrap();
    });
}

#[test]
fn tokio_h2_split_max_concurrent_streams_backpressure() {
    block_on(async {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let client = TokioH2Driver::new(client_io, H2Config::new().with_role(H2Role::Client));
        let server_cfg = H2Config::new().with_role(H2Role::Server).with_max_concurrent_streams(2);
        let mut server = TokioH2Driver::new(server_io, server_cfg);
        let release_first = Arc::new(Notify::new());
        let release_first_srv = Arc::clone(&release_first);
        let two_opened = Arc::new(Notify::new());
        let two_opened_srv = Arc::clone(&two_opened);

        let server_task = tokio::spawn(async move {
            server.handshake().await.unwrap();
            let mut open_streams = Vec::new();
            let mut completed = 0usize;
            while let Some(ev) = server.next_event().await.unwrap() {
                match ev {
                    TokioH2Event::RequestHeaders { stream_id, .. } => {
                        open_streams.push(stream_id);
                        if completed == 0 && open_streams.len() == 2 {
                            two_opened_srv.notify_one();
                            release_first_srv.notified().await;
                            let sid = open_streams.remove(0);
                            server.send_response(sid, &[(b":status", b"200")], true).await.unwrap();
                            completed += 1;
                        } else if completed >= 1 {
                            while let Some(sid) = open_streams.pop() {
                                server.send_response(sid, &[(b":status", b"200")], true).await.unwrap();
                                completed += 1;
                            }
                            if completed == 3 {
                                break;
                            }
                        }
                    }
                    TokioH2Event::GoAway { .. } => break,
                    _ => {}
                }
            }
            assert_eq!(completed, 3);
        });

        let (handle, conn) = client.split();
        let driver_task = tokio::spawn(conn.drive());
        // Synchronize peer SETTINGS(MAX_CONCURRENT_STREAMS = 2) before opening streams.
        handle.ping().await.unwrap();

        let (_s1, mut r1) = handle.open_stream(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"example.com"), (b":path", b"/1")], true).await.unwrap();
        let (_s2, mut r2) = handle.open_stream(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"example.com"), (b":path", b"/2")], true).await.unwrap();

        two_opened.notified().await;

        // 3rd open_stream must asynchronously wait for a stream slot instead of failing.
        let h3 = handle.clone();
        let third_opened = Arc::new(AtomicUsize::new(0));
        let third_opened_task = Arc::clone(&third_opened);
        let t3 = tokio::spawn(async move {
            let (_s3, mut r3) = h3.open_stream(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"example.com"), (b":path", b"/3")], true).await.unwrap();
            third_opened_task.store(1, Ordering::SeqCst);
            let ev = r3.recv_event().await.unwrap().unwrap();
            assert!(matches!(ev, TokioH2Event::ResponseHeaders { .. }));
        });

        tokio::task::yield_now().await;
        assert_eq!(third_opened.load(Ordering::SeqCst), 0, "3rd stream should be queued while 2 streams are active");

        release_first.notify_one();
        assert!(matches!(r1.recv_event().await.unwrap().unwrap(), TokioH2Event::ResponseHeaders { .. }));
        t3.await.unwrap();
        assert_eq!(third_opened.load(Ordering::SeqCst), 1);
        assert!(matches!(r2.recv_event().await.unwrap().unwrap(), TokioH2Event::ResponseHeaders { .. }));

        drop(handle);
        server_task.await.unwrap();
        driver_task.await.unwrap().unwrap();
    });
}

#[test]
fn tokio_h2_driver_next_event_with_and_batched_queue_writes() {
    block_on(async {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let mut client = TokioH2Driver::new(client_io, H2Config::new().with_role(H2Role::Client));
        let mut server = TokioH2Driver::new(server_io, H2Config::new().with_role(H2Role::Server));

        let server_task = tokio::spawn(async move {
            server.handshake().await.unwrap();
            let mut body = Vec::new();
            let mut saw_trailers = false;
            while let Some(action) = server
                .next_event_with(|ev, scratch| match ev {
                    H2Event::RequestHeaders { stream_id, .. } => {
                        assert!(scratch.iter().any(|(k, v)| k == b":path" && v == b"/batched"));
                        Some((stream_id, 0u8, Vec::new()))
                    }
                    H2Event::Data { stream_id, data, .. } => Some((stream_id, 1u8, data.to_vec())),
                    H2Event::Trailers { stream_id } => {
                        assert!(scratch.iter().any(|(k, v)| k == b"x-end" && v == b"yes"));
                        Some((stream_id, 2u8, Vec::new()))
                    }
                    H2Event::GoAway { .. } => Some((0, 3u8, Vec::new())),
                    _ => None,
                })
                .await
                .unwrap()
            {
                if let Some((sid, kind, bytes)) = action {
                    match kind {
                        1 => body.extend_from_slice(&bytes),
                        2 => {
                            saw_trailers = true;
                            server.queue_response(sid, &[(b":status", b"200")], false).await.unwrap();
                            server.queue_data(sid, b"zero-copy-ok", true).await.unwrap();
                            server.flush().await.unwrap();
                        }
                        3 => break,
                        _ => {}
                    }
                }
            }
            assert!(saw_trailers);
            assert_eq!(body, b"batched-payload");
        });

        client.handshake().await.unwrap();
        let stream = client.queue_open_stream(&[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"example.com"), (b":path", b"/batched")], false).await.unwrap();
        client.queue_data(stream.stream_id(), b"batched-payload", false).await.unwrap();
        client.queue_trailers(stream.stream_id(), &[(b"x-end", b"yes")]).await.unwrap();
        client.flush().await.unwrap();

        let mut resp = Vec::new();
        while let Some(done) = client
            .next_event_with(|ev, _| match ev {
                H2Event::Data { data, end_stream, .. } => {
                    resp.extend_from_slice(data);
                    end_stream
                }
                _ => false,
            })
            .await
            .unwrap()
        {
            if done {
                break;
            }
        }
        assert_eq!(resp, b"zero-copy-ok");
        client.shutdown_graceful(ErrorCode::NoError, b"bye").await.unwrap();
        drop(client);
        server_task.await.unwrap();
    });
}

#[test]
fn tokio_h2_client_pool_origin_coalescing_san_and_sni_isolation() {
    block_on(async {
        let pool: marbhttp_h2::TokioH2ClientPool<u32> = marbhttp_h2::TokioH2ClientPool::new(PoolConfig::new().with_idle_timeout_secs(45), AltSvcCacheConfig::new());
        assert_eq!(pool.idle_timeout_secs(), 45);
        let key_a = PoolKey::new(b"https", b"a.example", 443);
        let (id, conn) = pool.acquire_or_dial(&key_a, 16, |_| true, || async { Ok::<u32, ()>(7) }).await.unwrap();
        assert_eq!(conn, 7);

        let mut origin_payload = Vec::new();
        for origin in [b"https://b.example".as_slice(), b"https://evil.example".as_slice(), b"http://plain.example".as_slice()] {
            origin_payload.extend_from_slice(&(origin.len() as u16).to_be_bytes());
            origin_payload.extend_from_slice(origin);
        }
        let registered = pool.register_coalesced_origin_frame(id, &origin_payload, |host, port| host == b"b.example" && port == 443).unwrap();
        assert_eq!(registered, 1);

        let key_b = PoolKey::new(b"https", b"b.example", 443);
        let key_evil = PoolKey::new(b"https", b"evil.example", 443);
        let key_plain = PoolKey::new(b"http", b"plain.example", 80);
        let key_b_mismatch_sni = PoolKey::new(b"https", b"b.example", 443).with_sni(b"other.example");
        let key_b_matching_sni = PoolKey::new(b"https", b"b.example", 443).with_sni(b"a.example");

        assert_eq!(pool.find_coalesced_mux(&key_b), Some(id));
        assert_eq!(pool.find_coalesced_mux(&key_b_matching_sni), Some(id));
        assert_eq!(pool.find_coalesced_mux(&key_evil), None);
        assert_eq!(pool.find_coalesced_mux(&key_plain), None);
        assert_eq!(pool.find_coalesced_mux(&key_b_mismatch_sni), None);

        assert!(pool.update_mux_max_streams(id, 32));
        pool.release_stream(id);
        let drained = pool.start_drain();
        assert_eq!(drained, vec![7]);
        assert!(pool.is_drained());
    });
}

#[test]
fn tokio_h2_client_pool_singleflight_origin_limit_one_and_lock_free_drop() {
    #[derive(Clone)]
    struct LockCheckConn {
        pool: Arc<marbhttp_h2::TokioH2ClientPool<LockCheckConn>>,
        dropped: Arc<AtomicUsize>,
    }
    impl Drop for LockCheckConn {
        fn drop(&mut self) {
            // Would deadlock if dropped while holding TokioH2ClientPool's internal Mutex.
            let _ = self.pool.mux_stats();
            self.dropped.fetch_add(1, Ordering::SeqCst);
        }
    }

    block_on(async {
        let pool: Arc<marbhttp_h2::TokioH2ClientPool<LockCheckConn>> =
            Arc::new(marbhttp_h2::TokioH2ClientPool::new(PoolConfig::new().with_max_active_per_origin(1).with_max_total_mux(4).with_idle_timeout_secs(60), AltSvcCacheConfig::new()));
        let key = PoolKey::new(b"https", b"sf1.example", 443);
        let gate = Arc::new(tokio::sync::Notify::new());
        let dials = Arc::new(AtomicUsize::new(0));
        let dropped = Arc::new(AtomicUsize::new(0));

        let (p1, p1_drop, k1, g1, d1, dr1) = (Arc::clone(&pool), Arc::clone(&pool), key.clone(), Arc::clone(&gate), Arc::clone(&dials), Arc::clone(&dropped));
        let t1 = tokio::spawn(async move {
            p1.acquire_or_dial(
                &k1,
                4,
                |_| true,
                || async move {
                    d1.fetch_add(1, Ordering::SeqCst);
                    g1.notified().await;
                    Ok::<LockCheckConn, ()>(LockCheckConn { pool: p1_drop, dropped: dr1 })
                },
            )
            .await
        });

        tokio::task::yield_now().await;
        assert_eq!(dials.load(Ordering::SeqCst), 1);

        let (p2, p2_drop, k2, d2, dr2) = (Arc::clone(&pool), Arc::clone(&pool), key.clone(), Arc::clone(&dials), Arc::clone(&dropped));
        let t2 = tokio::spawn(async move {
            p2.acquire_or_dial(
                &k2,
                4,
                |_| true,
                || async move {
                    d2.fetch_add(1, Ordering::SeqCst);
                    Ok::<LockCheckConn, ()>(LockCheckConn { pool: p2_drop, dropped: dr2 })
                },
            )
            .await
        });

        tokio::task::yield_now().await;
        assert_eq!(dials.load(Ordering::SeqCst), 1);
        gate.notify_one();

        let (id1, c1) = t1.await.unwrap().unwrap();
        let (id2, c2) = t2.await.unwrap().unwrap();
        assert_eq!(id1, id2);
        assert_eq!(dials.load(Ordering::SeqCst), 1);

        drop(c1);
        drop(c2);
        assert!(pool.mark_goaway(id1).is_none());
        pool.release_stream(id1);
        // Second release drains the connection and drops it outside the pool lock (no deadlock).
        pool.release_stream(id2);
        assert!(dropped.load(Ordering::SeqCst) >= 3);
        assert!(pool.remove_mux_conn(id1).is_none());
    });
}

#[test]
fn tokio_h2_driver_flush_and_next_event_cancel_safety() {
    use core::pin::Pin;
    use core::task::{Context, Poll};
    use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

    struct PendingOnceFlushIo<IO> {
        inner: IO,
        pending_flushes: Arc<AtomicUsize>,
        completed_flushes: Arc<AtomicUsize>,
    }
    impl<IO: AsyncRead + Unpin> AsyncRead for PendingOnceFlushIo<IO> {
        fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.inner).poll_read(cx, buf)
        }
    }
    impl<IO: AsyncWrite + Unpin> AsyncWrite for PendingOnceFlushIo<IO> {
        fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<std::io::Result<usize>> {
            Pin::new(&mut self.inner).poll_write(cx, buf)
        }
        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            let prev = self.pending_flushes.load(Ordering::SeqCst);
            if prev > 0 {
                self.pending_flushes.fetch_sub(1, Ordering::SeqCst);
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            match Pin::new(&mut self.inner).poll_flush(cx) {
                Poll::Ready(Ok(())) => {
                    self.completed_flushes.fetch_add(1, Ordering::SeqCst);
                    Poll::Ready(Ok(()))
                }
                other => other,
            }
        }
        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    }

    block_on(async {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let pending_flushes = Arc::new(AtomicUsize::new(0));
        let completed_flushes = Arc::new(AtomicUsize::new(0));
        let wrapped_server = PendingOnceFlushIo { inner: server_io, pending_flushes: Arc::clone(&pending_flushes), completed_flushes: Arc::clone(&completed_flushes) };
        let mut client = TokioH2Driver::new(client_io, H2Config::new().with_role(H2Role::Client));
        let mut server = TokioH2Driver::new(wrapped_server, H2Config::new().with_role(H2Role::Server));

        client.handshake().await.unwrap();
        server.handshake().await.unwrap();
        // Drain initial handshake SETTINGS so the next inbound frame is the client's PING, which triggers an auto-flushed PING ACK.
        assert!(matches!(server.next_event().await.unwrap(), Some(TokioH2Event::Settings)));
        let before = completed_flushes.load(Ordering::SeqCst);
        let ping_opaque = client.send_keepalive_ping().await.unwrap();

        // Arm one pending poll_flush, then cancel next_event() mid-flush by dropping its future after one Pending poll.
        pending_flushes.store(1, Ordering::SeqCst);
        {
            let mut fut = Box::pin(server.next_event());
            let first_poll = core::future::poll_fn(|cx| Poll::Ready(fut.as_mut().poll(cx))).await;
            assert!(first_poll.is_pending(), "expected Pending during poll_flush, got {first_poll:?}");
        }

        // Resuming next_event() MUST complete the deferred io.flush() and still deliver the exact Ping event without dropping it.
        let mut saw_ping = false;
        for _ in 0..3 {
            if let Some(TokioH2Event::Ping(op)) = server.next_event().await.unwrap() {
                assert_eq!(op, ping_opaque);
                saw_ping = true;
                break;
            }
        }
        assert!(saw_ping);
        assert!(completed_flushes.load(Ordering::SeqCst) > before);
    });
}

#[test]
fn wave124_c1_h2_pool_select_target_no_dial_leak_and_draining_error() {
    use marbhttp_h2::tokio_async::TokioH2PoolError;
    use marbhttp_header_secure::pool::PoolError;

    block_on(async {
        let pool: Arc<TokioH2ClientPool<u32>> = Arc::new(TokioH2ClientPool::new(PoolConfig::new().with_max_active_per_origin(1).with_max_total_mux(4).with_idle_timeout_secs(60), AltSvcCacheConfig::new()));
        let key = PoolKey::new(b"https", b"no-leak.example", 443);

        // 1. Repeated select_target() calls must NOT leak a pending dial slot under max_active_per_origin(1).
        for _ in 0..3 {
            assert!(matches!(pool.select_target(&key, &[b"h2"]), Ok(AltSvcPoolDecision::OriginNeedNew { .. })));
        }
        let (id1, c1) = pool.acquire_or_dial(&key, 8, |_| true, || async { Ok::<u32, &'static str>(11) }).await.unwrap();
        assert_eq!(c1, 11);
        assert!(pool.mark_goaway(id1).is_none());
        pool.release_stream(id1);

        // 2. Dial error and cancellation both release the dial slot and wake singleflight waiters.
        let gate = Arc::new(Notify::new());
        let started = Arc::new(Notify::new());
        let (p1, k1, g1, s1) = (Arc::clone(&pool), key.clone(), Arc::clone(&gate), Arc::clone(&started));
        let t_cancel = tokio::spawn(async move {
            let _ = p1
                .acquire_or_dial(
                    &k1,
                    8,
                    |_| true,
                    || async move {
                        s1.notify_one();
                        g1.notified().await;
                        Ok::<u32, &'static str>(99)
                    },
                )
                .await;
        });
        started.notified().await;
        let (p2, k2) = (Arc::clone(&pool), key.clone());
        let t_waiter = tokio::spawn(async move { p2.acquire_or_dial(&k2, 8, |_| true, || async { Ok::<u32, &'static str>(22) }).await });
        tokio::task::yield_now().await;
        t_cancel.abort();
        let _ = t_cancel.await;
        let (id2, c2) = t_waiter.await.unwrap().unwrap();
        assert_eq!(c2, 22);
        assert!(pool.mark_goaway(id2).is_none());
        pool.release_stream(id2);

        // Dial error releases the dial slot cleanly.
        let err = pool.acquire_or_dial(&key, 8, |_| true, || async { Err::<u32, &'static str>("dial-boom") }).await;
        assert!(matches!(err, Err(TokioH2PoolError::Dial("dial-boom"))));

        // 3. start_drain() during an in-flight dial surfaces PoolError::Draining (not OriginLimitReached).
        let drain_started = Arc::new(Notify::new());
        let drain_gate = Arc::new(Notify::new());
        let (p3, k3, ds3, dg3) = (Arc::clone(&pool), key.clone(), Arc::clone(&drain_started), Arc::clone(&drain_gate));
        let t_drain = tokio::spawn(async move {
            p3.acquire_or_dial(
                &k3,
                8,
                |_| true,
                || async move {
                    ds3.notify_one();
                    dg3.notified().await;
                    Ok::<u32, &'static str>(33)
                },
            )
            .await
        });
        drain_started.notified().await;
        let _ = pool.start_drain();
        drain_gate.notify_one();
        let drain_res = t_drain.await.unwrap();
        assert!(matches!(drain_res, Err(TokioH2PoolError::Pool(PoolError::Draining))), "expected PoolError::Draining, got {drain_res:?}");
    });
}
