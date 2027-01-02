use crate::common::{cli, feed_all, send_set1, srv};
use marbhttp_h2::*;

fn collect_last_headers(conn: &H2Connection) -> Vec<(Vec<u8>, Vec<u8>)> {
    conn.header_scratch().iter().map(|(k, v)| (k.to_vec(), v.to_vec())).collect()
}

#[test]
fn outbound_header_cache_exact_and_varied_tail_wire_equivalence() {
    let mut c = cli();
    let mut s = srv();
    let mut wire = Vec::new();
    let mut srv_wire = Vec::new();

    let req_a: &[(&[u8], &[u8])] = &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"cache.example"), (b":path", b"/v1/items"), (b"accept", b"application/json"), (b"user-agent", b"mh-test/1.0")];
    let req_b: &[(&[u8], &[u8])] = &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"cache.example"), (b":path", b"/v1/other"), (b"accept", b"text/plain")];

    // 1) MRU exact hits (req_a x4) and set-associative exact hits (alternating req_a / req_b).
    for &hdrs in &[req_a, req_a, req_a, req_a, req_b, req_a, req_b, req_a] {
        wire.clear();
        let sid = c.send_request(hdrs, true, &mut wire).unwrap();
        let want: Vec<(Vec<u8>, Vec<u8>)> = hdrs.iter().map(|(k, v)| (k.to_vec(), v.to_vec())).collect();
        let mut got_sid = None;
        feed_all(&mut s, &wire, |ev| {
            if let H2Event::RequestHeaders { stream_id, .. } = ev {
                got_sid = Some(stream_id);
            }
        });
        assert_eq!(got_sid, Some(sid));
        assert_eq!(collect_last_headers(&s), want);
    }

    // 2) Varied-tail-value cache hits (both short stack-encoded and >128B fallback).
    let long_val = vec![b'x'; 200];
    let tail_vals: Vec<Vec<u8>> = (0..12).map(|i| format!("req-id-{i:04}").into_bytes()).chain(core::iter::once(long_val)).collect();
    for tv in &tail_vals {
        let hdrs: &[(&[u8], &[u8])] = &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"cache.example"), (b":path", b"/v1/varied"), (b"accept", b"application/json"), (b"x-request-id", tv.as_slice())];
        wire.clear();
        let sid = c.send_request(hdrs, true, &mut wire).unwrap();
        let mut got_sid = None;
        feed_all(&mut s, &wire, |ev| {
            if let H2Event::RequestHeaders { stream_id, .. } = ev {
                got_sid = Some(stream_id);
            }
        });
        let want: Vec<(Vec<u8>, Vec<u8>)> = hdrs.iter().map(|(k, v)| (k.to_vec(), v.to_vec())).collect();
        assert_eq!(got_sid, Some(sid));
        assert_eq!(collect_last_headers(&s), want);

        // Also exercise server send_response exact & varied-tail cache hits.
        let etag = format!("\"etag-{sid}\"").into_bytes();
        let resp: &[(&[u8], &[u8])] = &[(b":status", b"200"), (b"content-type", b"application/json"), (b"etag", etag.as_slice())];
        srv_wire.clear();
        s.send_response(sid, resp, true, &mut srv_wire).unwrap();
        let mut got_resp_sid = None;
        feed_all(&mut c, &srv_wire, |ev| {
            if let H2Event::Response { stream_id, .. } = ev {
                got_resp_sid = Some(stream_id);
            }
        });
        let want_resp: Vec<(Vec<u8>, Vec<u8>)> = resp.iter().map(|(k, v)| (k.to_vec(), v.to_vec())).collect();
        assert_eq!(got_resp_sid, Some(sid));
        assert_eq!(collect_last_headers(&c), want_resp);
    }
}

#[test]
fn outbound_header_cache_security_invariants_and_transactional_rollback() {
    let mut cfg = H2Config::new().with_role(H2Role::Client);
    cfg.header_security.max_value = 64;
    let mut c = H2Connection::new(cfg);
    let mut s = srv();
    let mut c_init = Vec::new();
    let mut s_init = Vec::new();
    c.write_client_preface(&mut c_init).unwrap();
    send_set1(&mut s, SettingId::MaxHeaderListSize, 256, &mut s_init).unwrap();
    feed_all(&mut c, &s_init, |_| {});

    let mut wire = Vec::new();
    let warm: &[(&[u8], &[u8])] = &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"sec.example"), (b":path", b"/check"), (b"x-request-id", b"ok-1")];
    let sid1 = c.send_request(warm, true, &mut wire).unwrap();
    assert_eq!(sid1, 1);

    // Varied tail with CTL, NUL, leading/trailing space, or > max_value must be rejected without advancing stream id.
    for (bad_val, is_too_large) in [(&b"bad\r\nval"[..], false), (&b"bad\0val"[..], false), (&b" leading"[..], false), (&b"trailing "[..], false), (&[b'a'; 65][..], true)] {
        let bad_hdrs: &[(&[u8], &[u8])] = &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"sec.example"), (b":path", b"/check"), (b"x-request-id", bad_val)];
        wire.clear();
        let err = c.send_request(bad_hdrs, true, &mut wire).unwrap_err();
        if is_too_large {
            assert!(matches!(err, H2Error::HeaderSecurity(_)), "expected HeaderSecurity, got {err:?}");
        } else {
            assert_eq!(err, H2Error::InvalidHeaderValue);
        }
        assert!(wire.is_empty());
    }

    // Varied tail exceeding peer SETTINGS_MAX_HEADER_LIST_SIZE (240) must be rejected.
    let mut big_cfg = H2Config::new().with_role(H2Role::Client);
    big_cfg.header_security.max_value = 512;
    let mut c2 = H2Connection::new(big_cfg);
    let mut s2 = srv();
    c_init.clear();
    s_init.clear();
    c2.write_client_preface(&mut c_init).unwrap();
    send_set1(&mut s2, SettingId::MaxHeaderListSize, 240, &mut s_init).unwrap();
    feed_all(&mut c2, &s_init, |_| {});
    wire.clear();
    let _ = c2.send_request(warm, true, &mut wire).unwrap();
    let oversized_tail = vec![b'z'; 120];
    let over_hdrs: &[(&[u8], &[u8])] = &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"sec.example"), (b":path", b"/check"), (b"x-request-id", oversized_tail.as_slice())];
    assert_eq!(c2.send_request(over_hdrs, true, &mut wire), Err(H2Error::HeaderListTooLarge));

    // Non-varied-safe tail name (`content-length`) must still run full semantic validation.
    let cl_ok: &[(&[u8], &[u8])] = &[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"sec.example"), (b":path", b"/upload"), (b"content-length", b"4")];
    wire.clear();
    let cl_sid = c.send_request(cl_ok, false, &mut wire).unwrap();
    assert_eq!(cl_sid, 3);
    let cl_bad: &[(&[u8], &[u8])] = &[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"sec.example"), (b":path", b"/upload"), (b"content-length", b"abc")];
    wire.clear();
    assert!(c.send_request(cl_bad, false, &mut wire).is_err());

    // Transactional SliceSink rollback on exact hit and varied-tail hit.
    wire.clear();
    let sid_ok = c.send_request(warm, true, &mut wire).unwrap();
    assert_eq!(sid_ok, 5);
    let mut tiny = [0u8; 4];
    let mut tiny_sink = SliceSink::new(&mut tiny);
    assert_eq!(c.send_request(warm, true, &mut tiny_sink), Err(H2Error::BufferTooSmall));
    let varied_after: &[(&[u8], &[u8])] = &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"sec.example"), (b":path", b"/check"), (b"x-request-id", b"ok-2")];
    let mut tiny_sink2 = SliceSink::new(&mut tiny);
    assert_eq!(c.send_request(varied_after, true, &mut tiny_sink2), Err(H2Error::BufferTooSmall));
    // Stream ID 7 must still be unused and succeed once given enough buffer space.
    wire.clear();
    let sid_after = c.send_request(varied_after, true, &mut wire).unwrap();
    assert_eq!(sid_after, 7);
}

#[cfg(feature = "tokio-async")]
mod tokio_parity {
    use core::pin::Pin;
    use core::task::{Context, Poll};
    use marbhttp_h2::*;
    use marbhttp_header_secure::altsvc::{AltSvcCacheConfig, OriginKey};
    use marbhttp_header_secure::pool::{AltSvcPoolDecision, PoolConfig};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf};

    fn block_on<F: core::future::Future>(f: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(f)
    }

    struct NonVectoredCountingIo {
        inner: DuplexStream,
        write_calls: Arc<AtomicUsize>,
    }
    impl AsyncRead for NonVectoredCountingIo {
        fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.inner).poll_read(cx, buf)
        }
    }
    impl AsyncWrite for NonVectoredCountingIo {
        fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<std::io::Result<usize>> {
            let res = Pin::new(&mut self.inner).poll_write(cx, buf);
            if matches!(res, Poll::Ready(Ok(n)) if n > 0) {
                self.write_calls.fetch_add(1, Ordering::Relaxed);
            }
            res
        }
        fn is_write_vectored(&self) -> bool {
            false
        }
        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.inner).poll_flush(cx)
        }
        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    }

    #[test]
    fn tokio_non_vectored_small_data_coalesces_frame_header_and_payload() {
        block_on(async {
            let (c_io, s_io) = tokio::io::duplex(64 * 1024);
            let write_calls = Arc::new(AtomicUsize::new(0));
            let counting_c = NonVectoredCountingIo { inner: c_io, write_calls: Arc::clone(&write_calls) };
            let mut client = TokioH2Driver::new(counting_c, H2Config::new().with_role(H2Role::Client));
            let mut server = TokioH2Driver::new(s_io, H2Config::new().with_role(H2Role::Server));

            let srv_task = tokio::spawn(async move {
                server.handshake().await.unwrap();
                let mut total = 0usize;
                while let Some(ev) = server.next_event().await.unwrap() {
                    if let TokioH2Event::Data { stream_id, data, end_stream } = ev {
                        total += data.len();
                        if !data.is_empty() {
                            server.release_capacity(stream_id, data.len() as u32).await.unwrap();
                        }
                        if end_stream {
                            server.send_response(stream_id, &[(b":status", b"200")], true).await.unwrap();
                        }
                    }
                }
                total
            });

            client.handshake().await.unwrap();
            let stream = client.open_stream(&[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"coal.test"), (b":path", b"/small")], false).await.unwrap();
            // Reset write counter after handshake + HEADERS.
            write_calls.store(0, Ordering::Relaxed);
            for i in 0..5 {
                let end = i == 4;
                client.send_data_owned(stream.stream_id(), vec![b'a'; 128], end).await.unwrap();
            }
            let calls = write_calls.load(Ordering::Relaxed);
            assert_eq!(calls, 5, "expected 1 coalesced poll_write per small owned DATA frame on non-vectored I/O, got {calls}");
            while let Some(ev) = client.next_event().await.unwrap() {
                if matches!(ev, TokioH2Event::ResponseHeaders { end_stream: true, .. }) {
                    break;
                }
            }
            drop(client);
            assert_eq!(srv_task.await.unwrap(), 640);
        });
    }

    #[test]
    fn tokio_split_direct_send_respects_max_frame_size_and_reuses_write_buf() {
        block_on(async {
            let (c_io, s_io) = tokio::io::duplex(128 * 1024);
            let client = TokioH2Driver::new(c_io, H2Config::new().with_role(H2Role::Client));
            let mut server = TokioH2Driver::new(s_io, H2Config::new().with_role(H2Role::Server));

            let srv_task = tokio::spawn(async move {
                server.handshake().await.unwrap();
                let mut total = 0usize;
                let mut max_chunk = 0usize;
                while let Some(ev) = server.next_event().await.unwrap() {
                    if let TokioH2Event::Data { stream_id, data, end_stream } = ev {
                        max_chunk = max_chunk.max(data.len());
                        total += data.len();
                        if !data.is_empty() {
                            server.release_capacity(stream_id, data.len() as u32).await.unwrap();
                        }
                        if end_stream {
                            server.send_response(stream_id, &[(b":status", b"200")], true).await.unwrap();
                            break;
                        }
                    }
                }
                (total, max_chunk)
            });

            let (handle, conn) = client.split();
            let drv = tokio::spawn(conn.drive());
            handle.ping().await.unwrap();
            let (mut send, mut recv) = handle.open_stream(&[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"fast.test"), (b":path", b"/bulk")], false).await.unwrap();
            send.send_data_owned(vec![b'B'; 40_000], true).await.unwrap();
            while recv.recv_event().await.is_some() {}
            drop((send, recv, handle));
            drv.await.unwrap().unwrap();
            let (total, max_chunk) = srv_task.await.unwrap();
            assert_eq!(total, 40_000);
            assert!(max_chunk <= MIN_MAX_FRAME_SIZE as usize, "chunk {max_chunk} exceeded peer max_frame_size");
        });
    }

    #[test]
    fn tokio_split_live_settings_origin_altsvc_goaway_and_pool_sync() {
        block_on(async {
            let (c_io, mut s_io) = tokio::io::duplex(64 * 1024);
            let client = TokioH2Driver::new(c_io, H2Config::new().with_role(H2Role::Client));

            let srv_task = tokio::spawn(async move {
                let mut srv = H2Connection::new(H2Config::new().with_role(H2Role::Server));
                let mut out = Vec::new();
                // 1) Initial SETTINGS (MAX_CONCURRENT_STREAMS = 42, MAX_FRAME_SIZE = 32768).
                srv.send_settings(&[Setting { id: SettingId::MaxConcurrentStreams, value: 42 }, Setting { id: SettingId::MaxFrameSize, value: 32_768 }], &mut out).unwrap();
                // 2) ORIGIN frame advertising https://api.example.com and https://unverified.other.
                let mut origin_payload = Vec::new();
                for o in [b"https://api.example.com".as_slice(), b"https://unverified.other".as_slice()] {
                    origin_payload.extend_from_slice(&(o.len() as u16).to_be_bytes());
                    origin_payload.extend_from_slice(o);
                }
                encode_frame(&Frame::Origin { payload: &origin_payload }, &mut out).unwrap();
                // 3) Connection-scoped ALTSVC frame for https://app.example.com.
                encode_frame(&Frame::AltSvc { stream_id: 0, origin: b"https://app.example.com", field_value: b"h3=\":443\"; ma=3600" }, &mut out).unwrap();
                s_io.write_all(&out).await.unwrap();
                out.clear();

                // Feed client preface + PING and reply with PING ACK, then send GOAWAY.
                let mut rx = Vec::new();
                let mut buf = [0u8; 4096];
                let mut preface_done = false;
                let mut sent_goaway = false;
                while let Ok(n) = s_io.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    rx.extend_from_slice(&buf[..n]);
                    if !preface_done {
                        if rx.len() < CLIENT_PREFACE.len() {
                            continue;
                        }
                        assert_eq!(&rx[..CLIENT_PREFACE.len()], CLIENT_PREFACE);
                        srv.feed_preface(&rx[..CLIENT_PREFACE.len()]).unwrap();
                        rx.drain(..CLIENT_PREFACE.len());
                        preface_done = true;
                    }
                    let mut pos = 0usize;
                    let mut saw_ping = false;
                    while pos < rx.len() {
                        match srv.feed_frame(&rx[pos..]) {
                            Ok((_, 0)) => break,
                            Ok((ev, consumed)) => {
                                if let H2Event::Ping { opaque_data, ack: false } = ev {
                                    srv.send_ping(opaque_data, true, &mut out).unwrap();
                                    saw_ping = true;
                                }
                                pos += consumed;
                            }
                            Err(e) => panic!("srv feed_frame error: {e:?}"),
                        }
                    }
                    if pos > 0 {
                        rx.drain(..pos);
                    }
                    let _ = srv.drain_pending_into(&mut out);
                    if saw_ping && !sent_goaway {
                        srv.send_goaway(0, ErrorCode::NoError, b"bye", &mut out).unwrap();
                        sent_goaway = true;
                    }
                    if !out.is_empty() {
                        s_io.write_all(&out).await.unwrap();
                        out.clear();
                    }
                }
            });

            let (handle, conn) = client.split();
            let mut ctrl_rx = handle.subscribe_control_events();
            let drv = tokio::spawn(conn.drive());

            // Ensure handshake + server SETTINGS/ORIGIN/ALTSVC have arrived.
            tokio::time::timeout(std::time::Duration::from_secs(2), handle.ping()).await.expect("ping timed out").unwrap();

            let ps = handle.peer_settings();
            assert_eq!(ps.max_concurrent_streams, Some(42));
            assert_eq!(ps.max_frame_size, 32_768);
            assert_eq!(handle.remote_max_concurrent_streams(), Some(42));
            assert_eq!(handle.remote_max_frame_size(), 32_768);
            assert_eq!(handle.effective_max_send_frame_size(), 32_768);

            // Register this split handle into a TokioH2ClientPool and drive apply_control_event.
            let pool: TokioH2ClientPool<TokioH2Handle> = TokioH2ClientPool::new(PoolConfig::default(), AltSvcCacheConfig::default());
            let app_origin = OriginKey::new(b"https", b"app.example.com", 443);
            let app_key = TokioH2ClientPool::<TokioH2Handle>::pool_key(app_origin.clone(), Some(b"app.example.com"), 1);
            let h_clone = handle.clone();
            let (conn_id, acquired) = pool.acquire_or_dial_h2(&app_key, 4, || async move { Ok::<_, ()>(h_clone) }).await.unwrap();
            drop(acquired);
            let mut saw_settings = false;
            let mut saw_origin = false;
            let mut saw_altsvc = false;
            let mut saw_goaway = false;
            while let Some(ev) = tokio::time::timeout(std::time::Duration::from_secs(2), ctrl_rx.recv()).await.expect("ctrl_rx timed out") {
                match &ev {
                    TokioH2ControlEvent::Settings(s) if s.max_concurrent_streams == Some(42) => saw_settings = true,
                    TokioH2ControlEvent::Origin { .. } => saw_origin = true,
                    TokioH2ControlEvent::AltSvc { stream_id: 0, origin, field_value } if origin == b"https://app.example.com" && field_value.starts_with(b"h3=") => saw_altsvc = true,
                    TokioH2ControlEvent::GoAway { error_code: ErrorCode::NoError, last_stream_id: 0 } => saw_goaway = true,
                    _ => {}
                }
                pool.apply_control_event(conn_id, &app_origin, &ev, |host, port| host == b"api.example.com" && port == 443);
                if saw_goaway {
                    break;
                }
            }
            assert!(saw_settings && saw_origin && saw_altsvc && saw_goaway, "missing control events: settings={saw_settings} origin={saw_origin} altsvc={saw_altsvc} goaway={saw_goaway}");

            // Alt-Svc was recorded into the pool for app.example.com -> h3 upgrade!
            let decision = pool.select_target(&app_key, &[b"h3", b"h2"]).unwrap();
            match decision {
                AltSvcPoolDecision::AltSvcNeedNew { target_key, .. } => {
                    assert_eq!(target_key.alpn(), Some(b"h3".as_slice()));
                }
                other => panic!("expected AltSvcNeedNew from ALTSVC propagation, got {other:?}"),
            }

            // Re-verify ORIGIN coalescing on a fresh non-draining pool entry.
            let pool2: TokioH2ClientPool<TokioH2Handle> = TokioH2ClientPool::new(PoolConfig::default(), AltSvcCacheConfig::default());
            let h_clone2 = handle.clone();
            let (cid2, acquired2) = pool2.acquire_or_dial_h2(&app_key, 4, || async move { Ok::<_, ()>(h_clone2) }).await.unwrap();
            drop(acquired2);
            let mut origin_payload = Vec::new();
            for o in [b"https://api.example.com".as_slice(), b"https://unverified.other".as_slice()] {
                origin_payload.extend_from_slice(&(o.len() as u16).to_be_bytes());
                origin_payload.extend_from_slice(o);
            }
            pool2.apply_control_event(cid2, &app_origin, &TokioH2ControlEvent::Origin { payload: origin_payload }, |host, port| host == b"api.example.com" && port == 443);
            let api_key = TokioH2ClientPool::<TokioH2Handle>::pool_key(OriginKey::new(b"https", b"api.example.com", 443), Some(b"app.example.com"), 1);
            let unv_key = TokioH2ClientPool::<TokioH2Handle>::pool_key(OriginKey::new(b"https", b"unverified.other", 443), Some(b"app.example.com"), 1);
            assert_eq!(pool2.find_coalesced_mux(&api_key), Some(cid2));
            assert_eq!(pool2.find_coalesced_mux(&unv_key), None);

            pool.release_stream(conn_id);
            pool2.release_stream(cid2);
            drop((handle, pool, pool2));
            tokio::time::timeout(std::time::Duration::from_secs(2), drv).await.expect("drv timed out").unwrap().unwrap();
            tokio::time::timeout(std::time::Duration::from_secs(2), srv_task).await.expect("srv_task timed out").unwrap();
        });
    }

    #[test]
    fn tokio_split_closed_stream_release_capacity_no_double_window_credit() {
        block_on(async {
            let (c_io, s_io) = tokio::io::duplex(64 * 1024);
            // Send 36 KiB per stream (> 50% of 65_535 connection window) so each stream triggers a connection WINDOW_UPDATE.
            let client = TokioH2Driver::new(c_io, H2Config::new().with_role(H2Role::Client));
            let mut server = TokioH2Driver::new(s_io, H2Config::new().with_role(H2Role::Server));
            let chunk_size = 36_000usize;

            let srv_task = tokio::spawn(async move {
                server.handshake().await.unwrap();
                let mut conn_wu_total = 0u32;
                while let Some(ev) = server.next_event().await.unwrap() {
                    match ev {
                        TokioH2Event::RequestHeaders { stream_id, .. } => {
                            server.send_response(stream_id, &[(b":status", b"200")], false).await.unwrap();
                            server.send_data(stream_id, &vec![b'X'; chunk_size], true).await.unwrap();
                        }
                        TokioH2Event::WindowUpdate { stream_id: 0, increment } => {
                            conn_wu_total = conn_wu_total.saturating_add(increment);
                        }
                        _ => {}
                    }
                }
                conn_wu_total
            });

            let (handle, conn) = client.split();
            let drv = tokio::spawn(conn.drive());
            handle.ping().await.unwrap();

            // Stream 1: caller reads all 36_000 bytes (end_stream: true), explicitly calls release_capacity(36_000), then drops recv.
            let (_s1, mut r1) = handle.open_stream(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"win.test"), (b":path", b"/1")], true).await.unwrap();
            let mut got1 = 0usize;
            while let Some(ev) = r1.recv_event().await {
                if let TokioH2Event::Data { data, end_stream, .. } = ev.unwrap() {
                    got1 += data.len();
                    if end_stream {
                        r1.release_capacity(got1 as u32).await.unwrap();
                    }
                }
            }
            assert_eq!(got1, chunk_size);
            drop(r1);

            // Stream 3: caller reads all 36_000 bytes (end_stream: true), calls partial release_capacity(10_000), then drops recv (reclaiming remaining 26_000).
            let (_s3, mut r3) = handle.open_stream(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"win.test"), (b":path", b"/3")], true).await.unwrap();
            let mut got3 = 0usize;
            while let Some(ev) = r3.recv_event().await {
                if let TokioH2Event::Data { data, end_stream, .. } = ev.unwrap() {
                    got3 += data.len();
                    if end_stream {
                        r3.release_capacity(10_000).await.unwrap();
                    }
                }
            }
            assert_eq!(got3, chunk_size);
            drop(r3);

            handle.ping().await.unwrap();
            drop((_s1, _s3, handle));
            drv.await.unwrap().unwrap();
            let conn_wu_total = srv_task.await.unwrap();
            // Total received across both streams is 72_000. Must be EXACTLY 72_000 (never 108_000 or 144_000!).
            assert_eq!(conn_wu_total, (chunk_size * 2) as u32, "connection receive window must be credited exactly once per received byte");
        });
    }

    #[test]
    fn tokio_split_multi_capsule_and_trailers_under_full_channel_never_drops() {
        block_on(async {
            let (c_io, s_io) = tokio::io::duplex(64 * 1024);
            let client = TokioH2Driver::new(c_io, H2Config::new().with_role(H2Role::Client));
            let mut server = TokioH2Driver::new(s_io, H2Config::new().with_role(H2Role::Server).with_enable_connect_protocol(true));

            let srv_task = tokio::spawn(async move {
                server.handshake().await.unwrap();
                let mut saw_reset = false;
                while let Some(ev) = server.next_event().await.unwrap() {
                    match ev {
                        TokioH2Event::RequestHeaders { stream_id, headers, .. } => {
                            let is_connect = headers.iter().any(|(k, v)| k == b":method" && v == b"CONNECT");
                            server.send_response(stream_id, &[(b":status", b"200")], false).await.unwrap();
                            if is_connect {
                                // Pack 10 capsules into a single DATA frame so a single frame emits > MAX_STREAM_PENDING_EVENTS events.
                                let mut payload = Vec::new();
                                for i in 0u8..10 {
                                    encode_capsule(&Capsule::Unknown { capsule_type: 0x10 + u64::from(i), value: &[i; 4] }, &mut payload).unwrap();
                                }
                                server.send_data(stream_id, &payload, true).await.unwrap();
                            } else {
                                // Regular HTTP stream: multiple DATA frames + TRAILERS under full 1-slot channel.
                                for i in 0u8..6 {
                                    server.send_data(stream_id, &[i; 16], false).await.unwrap();
                                }
                                server.send_trailers(stream_id, &[(b"x-done", b"yes")]).await.unwrap();
                            }
                        }
                        TokioH2Event::Reset { .. } => saw_reset = true,
                        _ => {}
                    }
                }
                saw_reset
            });

            // Use stream_channel_cap = 1 so the stream channel saturates immediately on the response HEADERS.
            let (handle, conn) = client.with_split_capacities(32, 1, 8).split();
            let drv = tokio::spawn(conn.drive());
            handle.ping().await.unwrap();

            let (mut send_cap, mut recv_cap) = handle.open_extended_connect(b"connect-udp", b"https", b"cap.test", b"/tun", &[]).await.unwrap();
            // Let server push response HEADERS + 10-capsule DATA on stream 1 while receiver hasn't polled yet.
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;

            let mut saw_cap_headers = false;
            let mut capsules = Vec::new();
            while let Some(ev) = recv_cap.recv_event().await {
                match ev.unwrap() {
                    TokioH2Event::ResponseHeaders { .. } => saw_cap_headers = true,
                    TokioH2Event::Capsule { capsule_type, payload, .. } => capsules.push((capsule_type, payload)),
                    TokioH2Event::Data { data, end_stream: true, .. } if data.is_empty() => {}
                    other => panic!("unexpected capsule stream event: {other:?}"),
                }
            }
            assert!(saw_cap_headers);
            assert_eq!(capsules.len(), 10, "all 10 capsules must be delivered without drop");
            for (i, (ct, pl)) in capsules.iter().enumerate() {
                assert_eq!(*ct, 0x10 + i as u64);
                assert_eq!(pl.as_slice(), &[i as u8; 4]);
            }

            let (_send_tr, mut recv_tr) = handle.open_stream(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"cap.test"), (b":path", b"/tr")], true).await.unwrap();
            // Let server push response HEADERS + 6 DATA + TRAILERS on stream 3 while receiver hasn't polled yet.
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;

            let mut data_chunks = 0usize;
            let mut saw_trailers = false;
            while let Some(ev) = recv_tr.recv_event().await {
                match ev.unwrap() {
                    TokioH2Event::ResponseHeaders { .. } => {}
                    TokioH2Event::Data { data, .. } => data_chunks += data.len(),
                    TokioH2Event::Trailers { headers, .. } => {
                        assert_eq!(headers, vec![(b"x-done".to_vec(), b"yes".to_vec())]);
                        saw_trailers = true;
                    }
                    other => panic!("unexpected trailer stream event: {other:?}"),
                }
            }
            assert_eq!(data_chunks, 6 * 16);
            assert!(saw_trailers, "trailers after backpressured DATA must be delivered");
            send_cap.send_data(&[], true).await.unwrap();
            drop((send_cap, recv_cap, _send_tr, recv_tr, handle));
            drv.await.unwrap().unwrap();
            assert!(!srv_task.await.unwrap(), "no spurious RST_STREAM should be sent");
        });
    }

    #[test]
    fn tokio_split_saturated_stream_never_deadlocks_ping_or_healthy_streams() {
        block_on(async {
            let (c_io, s_io) = tokio::io::duplex(256 * 1024);
            let client = TokioH2Driver::new(c_io, H2Config::new().with_role(H2Role::Client));
            let mut server = TokioH2Driver::new(s_io, H2Config::new().with_role(H2Role::Server).with_enable_connect_protocol(true));

            let srv_task = tokio::spawn(async move {
                server.handshake().await.unwrap();
                while let Some(ev) = server.next_event().await.unwrap() {
                    if let TokioH2Event::RequestHeaders { stream_id, headers, .. } = ev {
                        let is_flood = headers.iter().any(|(k, v)| k == b":path" && v == b"/flood");
                        let is_cap_flood = headers.iter().any(|(k, v)| k == b":path" && v == b"/cap-flood");
                        if is_flood {
                            server.send_response(stream_id, &[(b":status", b"200")], false).await.unwrap();
                            // Send > 300 small DATA frames (exceeding MAX_STREAM_PENDING_EVENTS = 256) on slow stream.
                            for _ in 0..320 {
                                server.queue_data(stream_id, b"abcd", false).await.unwrap();
                            }
                            server.send_data(stream_id, b"end", true).await.unwrap();
                        } else if is_cap_flood {
                            server.send_response(stream_id, &[(b":status", b"200")], false).await.unwrap();
                            // Pack 280 distinct capsules (> MAX_STREAM_PENDING_EVENTS = 256) to trigger per-stream isolation.
                            let mut payload = Vec::new();
                            for i in 0u16..280 {
                                encode_capsule(&Capsule::Unknown { capsule_type: 0x10 + u64::from(i % 16), value: &[i as u8; 2] }, &mut payload).unwrap();
                            }
                            let _ = server.send_data(stream_id, &payload, false).await;
                        } else {
                            server.send_response(stream_id, &[(b":status", b"200")], false).await.unwrap();
                            server.send_data(stream_id, b"healthy-ok", true).await.unwrap();
                        }
                    }
                }
            });

            let (handle, conn) = client.with_split_capacities(32, 2, 8).split();
            let drv = tokio::spawn(conn.drive());
            handle.ping().await.unwrap();

            // 1. Open slow stream that receives 320 small DATA frames without being read yet.
            let (_s1, mut r1) = handle.open_stream(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"mux.test"), (b":path", b"/flood")], true).await.unwrap();
            tokio::time::sleep(std::time::Duration::from_millis(30)).await;

            // Control frames (PING) and unrelated healthy streams MUST NOT deadlock!
            tokio::time::timeout(std::time::Duration::from_secs(2), handle.ping()).await.expect("PING deadlocked by saturated stream").unwrap();
            let (_s3, mut r3) = handle.open_stream(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"mux.test"), (b":path", b"/healthy")], true).await.unwrap();
            let mut body3 = Vec::new();
            while let Some(ev) = tokio::time::timeout(std::time::Duration::from_secs(2), r3.recv_event()).await.expect("healthy stream deadlocked") {
                if let TokioH2Event::Data { data, .. } = ev.unwrap() {
                    body3.extend_from_slice(&data);
                }
            }
            assert_eq!(body3, b"healthy-ok");

            // Drain coalesced DATA on stream 1 and confirm all 320*4 + 3 bytes arrived intact.
            let mut body1_len = 0usize;
            while let Some(ev) = r1.recv_event().await {
                if let TokioH2Event::Data { data, .. } = ev.unwrap() {
                    body1_len += data.len();
                }
            }
            assert_eq!(body1_len, 320 * 4 + 3);

            // 2. Non-coalesceable capsule flood isolates ONLY that stream while connection stays alive.
            let (mut s5, mut r5) = handle.open_extended_connect(b"connect-udp", b"https", b"mux.test", b"/cap-flood", &[]).await.unwrap();
            tokio::time::sleep(std::time::Duration::from_millis(30)).await;
            tokio::time::timeout(std::time::Duration::from_secs(2), handle.ping()).await.expect("PING deadlocked by capsule flood").unwrap();
            let mut saw_err = false;
            while let Some(item) = r5.recv_event().await {
                if item.is_err() {
                    saw_err = true;
                    break;
                }
            }
            assert!(saw_err, "overflowed unread stream must be isolated with stream error");
            let _ = s5.reset(ErrorCode::Cancel).await;

            drop((_s1, r1, _s3, r3, s5, r5, handle));
            drv.await.unwrap().unwrap();
            srv_task.await.unwrap();
        });
    }

    #[test]
    fn tokio_split_capsule_and_stream_errors_never_leak_conn_window() {
        block_on(async {
            let (c_io, s_io) = tokio::io::duplex(256 * 1024);
            let c_cfg = H2Config::new().with_role(H2Role::Client).with_initial_connection_window_size(65_535).with_window_update_threshold(0);
            let s_cfg = H2Config::new().with_role(H2Role::Server).with_enable_connect_protocol(true).with_initial_connection_window_size(65_535).with_window_update_threshold(0);
            let client = TokioH2Driver::new(c_io, c_cfg);
            let mut server = TokioH2Driver::new(s_io, s_cfg);

            let srv_task = tokio::spawn(async move {
                server.handshake().await.unwrap();
                while let Some(ev) = server.next_event().await.unwrap() {
                    if let TokioH2Event::RequestHeaders { stream_id, headers, .. } = ev {
                        let path = headers.iter().find(|(k, _)| k == b":path").map(|(_, v)| v.as_slice()).unwrap_or(b"");
                        server.send_response(stream_id, &[(b":status", b"200")], false).await.unwrap();
                        if path == b"/good-cap" {
                            // Send > 2 * 65535 bytes of valid capsules (20 * 8000 = 160_000 bytes).
                            let chunk = vec![0x42u8; 8000];
                            for _ in 0..20 {
                                while server.conn().conn_send_window() < 8016 || server.conn().stream_send_window(stream_id).unwrap_or(0) < 8016 {
                                    if server.next_event().await.unwrap().is_none() {
                                        return;
                                    }
                                }
                                server.send_capsule(stream_id, 0x33, &chunk, false).await.unwrap();
                            }
                            server.send_data(stream_id, &[], true).await.unwrap();
                        } else if path == b"/bad-cap" {
                            // Truncated capsule: declares length 100000 but sends only 12000 bytes + END_STREAM.
                            let mut bad = Vec::with_capacity(12_008);
                            let mut hdr = [0u8; 16];
                            let hlen = marbhttp_header_secure::capsule::encode_raw_capsule_header(0x44, 100_000, &mut hdr).unwrap();
                            bad.extend_from_slice(&hdr[..hlen]);
                            bad.resize(12_000, 0x55);
                            let mut off = 0usize;
                            while off < bad.len() {
                                while server.conn().conn_send_window() <= 0 {
                                    if server.next_event().await.unwrap().is_none() {
                                        return;
                                    }
                                }
                                let n = server.send_data(stream_id, &bad[off..], true).await.unwrap();
                                off += n;
                            }
                        } else {
                            // Stream error: send DATA after END_STREAM via raw frame on a closed stream.
                            server.send_data(stream_id, b"ok", true).await.unwrap();
                        }
                    }
                }
            });

            let (handle, conn) = client.split();
            let drv = tokio::spawn(conn.drive());
            handle.ping().await.unwrap();

            // 1. Valid long-lived capsule stream exceeding 2x connection window without manual release_capacity.
            let (mut s_good, mut r_good) = handle.open_extended_connect(b"connect-udp", b"https", b"win.test", b"/good-cap", &[]).await.unwrap();
            let mut got_caps = 0usize;
            while let Some(ev) = tokio::time::timeout(std::time::Duration::from_secs(3), r_good.recv_event()).await.expect("valid capsule stream stalled on conn window") {
                if let TokioH2Event::Capsule { payload, .. } = ev.unwrap() {
                    assert_eq!(payload.len(), 8000);
                    got_caps += 1;
                }
            }
            assert_eq!(got_caps, 20);
            s_good.send_data(&[], true).await.unwrap();

            // 2. Repeated malformed capsules totaling > 2x connection window (12 * 12_000 = 144_000 bytes).
            for _ in 0..12 {
                let (mut s_bad, mut r_bad) = handle.open_extended_connect(b"connect-udp", b"https", b"win.test", b"/bad-cap", &[]).await.unwrap();
                let mut saw_err = false;
                while let Some(item) = tokio::time::timeout(std::time::Duration::from_secs(3), r_bad.recv_event()).await.expect("malformed capsule leaked conn window") {
                    if item.is_err() {
                        saw_err = true;
                        break;
                    }
                }
                assert!(saw_err, "malformed capsule must isolate stream error");
                let _ = s_bad.reset(ErrorCode::Cancel).await;
            }

            // Connection must still be healthy after all malformed capsules.
            handle.ping().await.unwrap();
            drop((s_good, r_good, handle));
            drv.await.unwrap().unwrap();
            srv_task.await.unwrap();
        });
    }

    #[test]
    fn tokio_h2c_head_upgrade_and_split_stream_one_delivery() {
        block_on(async {
            let (c_io, s_io) = tokio::io::duplex(64 * 1024);
            let srv_task = tokio::spawn(async move {
                let (mut server, upgraded_req) = TokioH2Driver::accept_h2c(s_io, H2Config::new()).await.unwrap();
                let req = upgraded_req.expect("expected HTTP/1.1 h2c upgrade request");
                assert_eq!(req.method(server.conn().header_scratch()), b"HEAD");
                // HEAD response with Content-Length: 1234 and empty body (END_STREAM) on stream 1.
                server.send_response(1, &[(b":status", b"200"), (b"content-length", b"1234")], true).await.unwrap();
                while let Some(ev) = server.next_event().await.unwrap() {
                    if let TokioH2Event::RequestHeaders { stream_id, .. } = ev {
                        server.send_response(stream_id, &[(b":status", b"200")], false).await.unwrap();
                        server.send_data(stream_id, b"stream3-ok", true).await.unwrap();
                    }
                }
            });

            let client = TokioH2Driver::connect_h2c_upgrade(c_io, H2Config::new().with_role(H2Role::Client), b"HEAD", b"head.example", b"/meta", &[]).await.unwrap();
            let (handle, conn) = client.split();
            let mut upgraded_rx = handle.take_upgraded_stream().expect("upgraded client stream 1 must be registered on split()");
            assert!(handle.take_upgraded_stream().is_none(), "second take_upgraded_stream must return None");
            let drv = tokio::spawn(conn.drive());

            // Stream 1 must receive 200 OK with Content-Length: 1234 and END_STREAM without ProtocolError!
            let mut saw_200 = false;
            while let Some(ev) = upgraded_rx.recv_event().await {
                match ev.unwrap() {
                    TokioH2Event::ResponseHeaders { stream_id, headers, end_stream } => {
                        assert_eq!((stream_id, end_stream), (1, true));
                        assert!(headers.iter().any(|(k, v)| k == b":status" && v == b"200"));
                        assert!(headers.iter().any(|(k, v)| k == b"content-length" && v == b"1234"));
                        saw_200 = true;
                    }
                    other => panic!("unexpected upgraded stream 1 event: {other:?}"),
                }
            }
            assert!(saw_200, "stream 1 HEAD response must be delivered after split()");

            // Subsequent multiplexed stream 3 must also succeed on the same connection.
            let (_s3, mut r3) = handle.open_stream(&[(b":method", b"GET"), (b":scheme", b"http"), (b":authority", b"head.example"), (b":path", b"/next")], true).await.unwrap();
            let mut body3 = Vec::new();
            while let Some(ev) = r3.recv_event().await {
                if let TokioH2Event::Data { data, .. } = ev.unwrap() {
                    body3.extend_from_slice(&data);
                }
            }
            assert_eq!(body3, b"stream3-ok");

            drop((upgraded_rx, _s3, r3, handle));
            drv.await.unwrap().unwrap();
            srv_task.await.unwrap();
        });
    }
}
