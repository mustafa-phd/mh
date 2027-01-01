//! Wave 122-B async integration tests for `TokioH2Driver` and `TokioH2ClientPool` (`ConnectionPool` + `AltSvcCache`).
#![cfg(feature = "tokio-async")]

use marbhttp_h2::{
    tokio_async::{TokioH2ClientPool, TokioH2Driver, TokioH2Event},
    ErrorCode, H2Config, H2Role,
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
