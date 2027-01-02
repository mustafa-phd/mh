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

#[test]
fn tokio_h2_split_buffered_io_flushes_pending_writes_and_honors_flush_on_close() {
    use core::pin::Pin;
    use core::task::{Context, Poll};
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    };
    use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, BufWriter, ReadBuf};

    struct PendingFlushBufIo<IO> {
        inner: BufWriter<IO>,
        pending_flushes: Arc<AtomicUsize>,
        completed_flushes: Arc<AtomicUsize>,
    }
    impl<IO: AsyncRead + AsyncWrite + Unpin> AsyncRead for PendingFlushBufIo<IO> {
        fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<std::io::Result<()>> {
            Pin::new(self.inner.get_mut()).poll_read(cx, buf)
        }
    }
    impl<IO: AsyncWrite + Unpin> AsyncWrite for PendingFlushBufIo<IO> {
        fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<std::io::Result<usize>> {
            Pin::new(&mut self.inner).poll_write(cx, buf)
        }
        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            if self.pending_flushes.load(Ordering::SeqCst) > 0 {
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
        let pending_flushes = Arc::new(AtomicUsize::new(2));
        let completed_flushes = Arc::new(AtomicUsize::new(0));
        let wrapped_srv = PendingFlushBufIo { inner: BufWriter::with_capacity(64 * 1024, server_io), pending_flushes: Arc::clone(&pending_flushes), completed_flushes: Arc::clone(&completed_flushes) };
        let mut client = TokioH2Driver::new(client_io, H2Config::new().with_role(H2Role::Client));
        let server = TokioH2Driver::new(wrapped_srv, H2Config::new().with_role(H2Role::Server));

        let (srv_handle, mut srv_accept, srv_conn) = server.split_server();
        let srv_driver = tokio::spawn(srv_conn.drive());

        let srv_task = tokio::spawn(async move {
            let mut req = srv_accept.accept_request().await.unwrap();
            // Arm pending poll_flush right before writing the final response and dropping all handles.
            pending_flushes.store(2, Ordering::SeqCst);
            req.send.send_response(&[(b":status", b"200")], false).await.unwrap();
            req.send.send_data(b"flushed-over-bufwriter", true).await.unwrap();
            drop((req, srv_handle, srv_accept));
        });

        client.handshake().await.unwrap();
        // Complete initial SETTINGS exchange so client does not try to write SETTINGS ACK after half-closing its write side.
        assert!(matches!(client.next_event().await.unwrap(), Some(TokioH2Event::Settings)));
        let _s1 = client.open_stream(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"buf.test"), (b":path", b"/flush")], true).await.unwrap();
        // Half-close client write side while reading response so server observes read EOF while flushing.
        let (mut c_io, c_conn) = client.into_inner();
        c_io.shutdown().await.unwrap();
        let mut client = TokioH2Driver::from_conn(c_io, c_conn);

        let mut body = Vec::new();
        tokio::time::timeout(Duration::from_secs(2), async {
            while let Some(ev) = client.next_event().await.unwrap() {
                if let TokioH2Event::Data { data, end_stream, .. } = ev {
                    body.extend_from_slice(&data);
                    if end_stream {
                        break;
                    }
                }
            }
        })
        .await
        .expect("buffered split server stalled or exited before flushing response");
        assert_eq!(body, b"flushed-over-bufwriter");
        assert!(completed_flushes.load(Ordering::SeqCst) > 0);

        srv_task.await.unwrap();
        srv_driver.await.unwrap().unwrap();
    });
}

#[test]
fn tokio_h2_driver_next_event_with_cancel_safety_mid_flush() {
    use core::pin::Pin;
    use core::task::{Context, Poll};
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    };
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
            if self.pending_flushes.load(Ordering::SeqCst) > 0 {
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
        assert!(matches!(server.next_event().await.unwrap(), Some(TokioH2Event::Settings)));
        let before = completed_flushes.load(Ordering::SeqCst);
        let ping_opaque = client.send_keepalive_ping().await.unwrap();

        // Arm a pending poll_flush, cancel next_event_with() mid-flush, and verify callback was NOT invoked yet.
        pending_flushes.store(1, Ordering::SeqCst);
        let mut calls = 0usize;
        {
            let mut fut = Box::pin(server.next_event_with(|ev, _| {
                calls += 1;
                if let marbhttp_h2::H2Event::Ping { ack: false, opaque_data } = ev {
                    Some(opaque_data)
                } else {
                    None
                }
            }));
            let first = core::future::poll_fn(|cx| Poll::Ready(fut.as_mut().poll(cx))).await;
            assert!(first.is_pending(), "expected Pending during poll_flush, got {first:?}");
        }
        assert_eq!(calls, 0, "callback must not run before cancel-safe flush completes");

        // Resuming next_event_with() MUST finish the flush and deliver the buffered Ping exactly once.
        let mut saw = None;
        for _ in 0..3 {
            if let Some(Some(op)) = server
                .next_event_with(|ev, _| {
                    calls += 1;
                    if let marbhttp_h2::H2Event::Ping { ack: false, opaque_data } = ev {
                        Some(opaque_data)
                    } else {
                        None
                    }
                })
                .await
                .unwrap()
            {
                saw = Some(op);
                break;
            }
        }
        assert_eq!(saw, Some(ping_opaque));
        assert!(completed_flushes.load(Ordering::SeqCst) > before);
    });
}

#[test]
fn tokio_h2_split_server_preserves_requests_across_half_close_goaway_and_closed_accept() {
    use tokio::io::AsyncWriteExt;

    block_on(async {
        // 1) Half-close EOF with bounded accept queue (cap = 1) + client GOAWAY(0) must NOT discard active server requests.
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let mut client = TokioH2Driver::new(client_io, H2Config::new().with_role(H2Role::Client));
        let server = TokioH2Driver::new(server_io, H2Config::new().with_role(H2Role::Server)).with_split_capacities(4, 4, 1);

        let (_srv_handle, mut srv_accept, srv_conn) = server.split_server();
        let srv_driver = tokio::spawn(srv_conn.drive());

        client.handshake().await.unwrap();
        assert!(matches!(client.next_event().await.unwrap(), Some(TokioH2Event::Settings)));
        let _s1 = client.queue_open_stream(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"srv.test"), (b":path", b"/r1")], true).await.unwrap();
        let _s3 = client.queue_open_stream(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"srv.test"), (b":path", b"/r2")], true).await.unwrap();
        // Client sends GOAWAY(0) (which only refers to server-initiated streams) and half-closes write side.
        client.shutdown_graceful(ErrorCode::NoError, b"client-done").await.unwrap();
        let (mut c_io, c_conn) = client.into_inner();
        c_io.shutdown().await.unwrap();
        let mut client = TokioH2Driver::from_conn(c_io, c_conn);

        // Give server driver a chance to read both requests + GOAWAY(0) + EOF before accepting.
        tokio::task::yield_now().await;
        tokio::task::yield_now().await;

        let srv_task = tokio::spawn(async move {
            for _ in 0..2 {
                let mut req = srv_accept.accept_request().await.expect("server request must not be discarded");
                let path = req.headers.iter().find(|(k, _)| k == b":path").unwrap().1.clone();
                req.send.send_response(&[(b":status", b"200")], false).await.unwrap();
                req.send.send_data(&path, true).await.unwrap();
            }
        });

        let mut bodies = Vec::new();
        tokio::time::timeout(Duration::from_secs(2), async {
            while let Some(ev) = client.next_event().await.unwrap() {
                if let TokioH2Event::Data { data, .. } = ev {
                    bodies.push(data);
                    if bodies.len() == 2 {
                        break;
                    }
                }
            }
        })
        .await
        .expect("client did not receive both responses after half-close + GOAWAY(0)");
        bodies.sort();
        assert_eq!(bodies, vec![b"/r1".to_vec(), b"/r2".to_vec()]);

        srv_task.await.unwrap();
        srv_driver.await.unwrap().unwrap();

        // 2) Dropping TokioH2ServerAccept must refuse new incoming requests with RST_STREAM(REFUSED_STREAM) instead of silently hanging.
        let (c2_io, s2_io) = tokio::io::duplex(64 * 1024);
        let c2 = TokioH2Driver::new(c2_io, H2Config::new().with_role(H2Role::Client));
        let s2 = TokioH2Driver::new(s2_io, H2Config::new().with_role(H2Role::Server));
        let (sh2, accept2, sc2) = s2.split_server();
        let sd2 = tokio::spawn(sc2.drive());
        drop(accept2);

        let (ch2, cc2) = c2.split();
        let cd2 = tokio::spawn(cc2.drive());
        let (_s, mut r) = ch2.open_stream(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"srv.test"), (b":path", b"/refused")], true).await.unwrap();
        let ev = tokio::time::timeout(Duration::from_secs(2), r.recv_event()).await.expect("unaccepted request hung instead of returning RST_STREAM");
        assert!(matches!(ev, Some(Ok(TokioH2Event::Reset { error_code: ErrorCode::RefusedStream, .. }))));
        drop((_s, r, ch2, sh2));
        cd2.await.unwrap().unwrap();
        sd2.await.unwrap().unwrap();
    });
}

#[test]
fn tokio_h2_dropped_stream_reclaims_receive_window_without_leak() {
    block_on(async {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let cli_cfg = H2Config::new().with_role(H2Role::Client).with_initial_window_size(64).with_initial_connection_window_size(64);
        let client = TokioH2Driver::new(client_io, cli_cfg);
        let mut server = TokioH2Driver::new(server_io, H2Config::new().with_role(H2Role::Server));

        let srv_task = tokio::spawn(async move {
            server.handshake().await.unwrap();
            let mut s3_sent = false;
            while let Some(ev) = server.next_event().await.unwrap() {
                match ev {
                    TokioH2Event::RequestHeaders { stream_id: 1, .. } => {
                        server.send_response(1, &[(b":status", b"200")], false).await.unwrap();
                        // Send 64B DATA with END_STREAM=true (exhausting entire 64B connection window).
                        assert_eq!(server.send_data(1, &[b'a'; 64], true).await.unwrap(), 64);
                    }
                    TokioH2Event::RequestHeaders { stream_id: 3, .. } => {
                        server.send_response(3, &[(b":status", b"200")], false).await.unwrap();
                    }
                    _ => {}
                }
                if !s3_sent && server.conn().stream_state(3) == marbhttp_h2::StreamState::HalfClosedRemote && server.conn().conn_send_window() >= 64 {
                    assert_eq!(server.send_data(3, &[b'b'; 64], true).await.unwrap(), 64);
                    s3_sent = true;
                }
            }
            assert!(s3_sent);
        });

        let (handle, conn) = client.split();
        let driver = tokio::spawn(conn.drive());
        handle.ping().await.unwrap();

        // Stream 1 opens with END_STREAM=true, drops r1 IMMEDIATELY before DATA arrives (raced drop), never calling release_capacity.
        let (s1, r1) = handle.open_stream(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"win.test"), (b":path", b"/1")], true).await.unwrap();
        drop((s1, r1));
        handle.ping().await.unwrap();

        // Stream 3 MUST receive 64B cleanly, proving the connection window was reclaimed even when DATA arrived for a dropped receiver.
        let (s3, mut r3) = handle.open_stream(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"win.test"), (b":path", b"/3")], true).await.unwrap();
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
        .expect("stream 3 deadlocked due to leaked connection receive window");
        assert_eq!(s3_body, vec![b'b'; 64]);

        drop((s3, r3, handle));
        driver.await.unwrap().unwrap();
        srv_task.await.unwrap();
    });
}

#[test]
fn tokio_h2_split_trailers_never_overtake_backpressured_data() {
    block_on(async {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let client = TokioH2Driver::new(client_io, H2Config::new().with_role(H2Role::Client));
        let mut server = TokioH2Driver::new(server_io, H2Config::new().with_role(H2Role::Server).with_initial_window_size(16));

        let srv_task = tokio::spawn(async move {
            server.handshake().await.unwrap();
            let mut body = Vec::new();
            let mut saw_trailers = false;
            while let Some(ev) = server.next_event().await.unwrap() {
                match ev {
                    TokioH2Event::Data { stream_id: 1, data, end_stream } => {
                        assert!(!saw_trailers, "DATA arrived after Trailers!");
                        assert!(!end_stream);
                        body.extend_from_slice(&data);
                        tokio::task::yield_now().await;
                        if !data.is_empty() {
                            server.release_capacity(1, data.len() as u32).await.unwrap();
                        }
                    }
                    TokioH2Event::Trailers { stream_id: 1, headers } => {
                        assert_eq!(body.len(), 64, "Trailers overtook backpressured DATA (only {} bytes received)", body.len());
                        assert!(headers.iter().any(|(k, v)| k == b"x-order" && v == b"after-data"));
                        saw_trailers = true;
                        server.send_response(1, &[(b":status", b"200")], true).await.unwrap();
                        break;
                    }
                    _ => {}
                }
            }
            assert!(saw_trailers);
            body
        });

        let (handle, conn) = client.split();
        let driver = tokio::spawn(conn.drive());
        handle.ping().await.unwrap();

        let (s1, mut r1) = handle.open_stream(&[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"ord.test"), (b":path", b"/upload")], false).await.unwrap();
        let sid = s1.stream_id();
        let payload: Vec<u8> = (0..64u8).collect();

        // Queue backpressured DATA (64B > 16B window) and immediately queue Trailers via TokioH2Handle before DATA completes.
        let h_data = handle.clone();
        let p_clone = payload.clone();
        let t_data = tokio::spawn(async move { h_data.send_data(sid, &p_clone, false).await });
        tokio::task::yield_now().await;
        let h_trl = handle.clone();
        let t_trl = tokio::spawn(async move { h_trl.send_trailers(sid, &[(b"x-order", b"after-data")]).await });

        t_data.await.unwrap().unwrap();
        t_trl.await.unwrap().unwrap();
        let resp = r1.recv_event().await.unwrap().unwrap();
        assert!(matches!(resp, TokioH2Event::ResponseHeaders { end_stream: true, .. }));

        drop((s1, r1, handle));
        let received = srv_task.await.unwrap();
        assert_eq!(received, payload);
        driver.await.unwrap().unwrap();
    });
}
