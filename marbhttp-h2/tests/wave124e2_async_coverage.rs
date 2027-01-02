#![cfg(feature = "tokio-async")]

use core::time::Duration;
use marbhttp_h2::{
    encode_frame,
    tokio_async::{TokioH2ClientPool, TokioH2Driver, TokioH2Error, TokioH2Event, TokioH2PoolError, TokioH2Stream},
    ErrorCode, Frame, FrameHeader, FrameType, H2Config, H2Connection, H2Error, H2Event, H2Role, HpackEncoder, PrioritySpec, CLIENT_PREFACE,
};
use marbhttp_header_secure::{
    altsvc::{AltSvcCacheConfig, OriginKey},
    pool::{PoolConfig, PoolKey},
};
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn block_on<F: core::future::Future>(f: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(f)
}

#[test]
fn tokio_h2_error_and_pool_error_display_and_source() {
    let io_err = std::io::Error::new(std::io::ErrorKind::BrokenPipe, "pipe broke");
    let e_io: TokioH2Error = io_err.into();
    assert!(format!("{e_io}").contains("pipe broke"));
    assert!(std::error::Error::source(&e_io).is_some());

    let e_h2: TokioH2Error = H2Error::ProtocolError.into();
    assert!(format!("{e_h2}").contains("H2 protocol error"));
    assert!(std::error::Error::source(&e_h2).is_some());

    let p_pool: TokioH2PoolError<std::io::Error> = TokioH2PoolError::Pool(marbhttp_header_secure::pool::PoolError::Draining);
    assert!(format!("{p_pool}").contains("H2 pool error"));
    assert!(core::error::Error::source(&p_pool).is_some());

    let p_dial: TokioH2PoolError<std::io::Error> = TokioH2PoolError::Dial(std::io::Error::new(std::io::ErrorKind::ConnectionRefused, "refused"));
    assert!(format!("{p_dial}").contains("refused"));
    assert!(core::error::Error::source(&p_dial).is_some());
}

#[test]
fn tokio_h2_driver_client_receives_all_wire_events_and_stream_helpers() {
    block_on(async {
        let (client_io, mut raw_server) = tokio::io::duplex(64 * 1024);
        let client_cfg = H2Config::new().with_role(H2Role::Client).with_enable_push(true);
        let mut client = TokioH2Driver::from_conn(client_io, H2Connection::new(client_cfg)).with_keepalive(Duration::from_secs(30));
        assert_eq!(client.conn().role(), H2Role::Client);
        client.conn_mut().register_extension_frame_type(0xfe).unwrap();

        let peer_task = tokio::spawn(async move {
            // Drain client preface + initial frames asynchronously in the background after sending server frames.
            let mut srv_wire = Vec::new();
            encode_frame(&Frame::Settings { ack: false, payload: &[] }, &mut srv_wire).unwrap();
            encode_frame(&Frame::Settings { ack: true, payload: &[] }, &mut srv_wire).unwrap();
            raw_server.write_all(&srv_wire).await.unwrap();
            raw_server.flush().await.unwrap();

            // Read client preface + SETTINGS + stream 1 request.
            let mut sink = [0u8; 4096];
            let _ = raw_server.read(&mut sink).await.unwrap();

            let mut wire = Vec::new();
            let mut enc = HpackEncoder::new(0);
            let mut hb = Vec::new();
            // 103 Early Hints informational response
            enc.encode_into(&[(b":status", b"103"), (b"link", b"</a.css>; rel=preload")], &mut hb);
            encode_frame(&Frame::Headers { stream_id: 1, end_stream: false, end_headers: true, priority: None, header_block: &hb, pad_len: 0 }, &mut wire).unwrap();
            // PUSH_PROMISE on stream 1 promising stream 2
            hb.clear();
            enc.encode_into(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"example.com"), (b":path", b"/pushed")], &mut hb);
            encode_frame(&Frame::PushPromise { stream_id: 1, end_headers: true, promised_stream_id: 2, header_block: &hb, pad_len: 0 }, &mut wire).unwrap();
            // ALTSVC, ORIGIN, registered ExtensionFrame (0xfe), and unregistered Ignored frame (0xfd)
            encode_frame(&Frame::AltSvc { stream_id: 0, origin: b"https://example.com", field_value: b"h3=\":443\"" }, &mut wire).unwrap();
            encode_frame(&Frame::Origin { payload: b"\x00\x13https://example.com" }, &mut wire).unwrap();
            encode_frame(&Frame::Unknown { header: FrameHeader { length: 3, frame_type: FrameType::Unknown(0xfe), flags: 0x05, stream_id: 0 }, payload: b"ext" }, &mut wire).unwrap();
            encode_frame(&Frame::Unknown { header: FrameHeader { length: 2, frame_type: FrameType::Unknown(0xfd), flags: 0, stream_id: 0 }, payload: b"ig" }, &mut wire).unwrap();
            // Response headers split across HEADERS (ContinuationPending) + CONTINUATION
            hb.clear();
            enc.encode_into(&[(b":status", b"200"), (b"x-cont", b"yes")], &mut hb);
            let mid = hb.len() / 2;
            encode_frame(&Frame::Headers { stream_id: 1, end_stream: false, end_headers: false, priority: None, header_block: &hb[..mid], pad_len: 0 }, &mut wire).unwrap();
            encode_frame(&Frame::Continuation { stream_id: 1, end_headers: true, header_block: &hb[mid..] }, &mut wire).unwrap();
            // DATA + Trailers on stream 1
            encode_frame(&Frame::Data { stream_id: 1, end_stream: false, data: b"ok", pad_len: 0 }, &mut wire).unwrap();
            hb.clear();
            enc.encode_into(&[(b"x-trl", b"1")], &mut hb);
            encode_frame(&Frame::Headers { stream_id: 1, end_stream: true, end_headers: true, priority: None, header_block: &hb, pad_len: 0 }, &mut wire).unwrap();
            // WINDOW_UPDATE + RST_STREAM on stream 3
            encode_frame(&Frame::WindowUpdate { stream_id: 0, increment: 1024 }, &mut wire).unwrap();
            encode_frame(&Frame::RstStream { stream_id: 3, error_code: ErrorCode::Cancel }, &mut wire).unwrap();
            raw_server.write_all(&wire).await.unwrap();
            raw_server.flush().await.unwrap();

            // Drain any remaining client writes until EOF.
            while raw_server.read(&mut sink).await.unwrap_or(0) > 0 {}
        });

        client.handshake().await.unwrap();
        assert_eq!(client.next_event().await.unwrap(), Some(TokioH2Event::Settings));
        assert_eq!(client.next_event().await.unwrap(), Some(TokioH2Event::SettingsAck));

        let s1 = client.open_stream(&[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"example.com"), (b":path", b"/1")], false).await.unwrap();
        assert_eq!(s1.stream_id(), 1);
        let s1_handle = TokioH2Stream::new(s1.stream_id());
        assert_eq!(s1_handle.send_data(&mut client, b"req", false).await.unwrap(), 3);
        s1_handle.send_trailers(&mut client, &[(b"x-req-trl", b"done")]).await.unwrap();
        let s3 = client.open_stream(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"example.com"), (b":path", b"/3")], true).await.unwrap();
        assert_eq!(s3.stream_id(), 3);
        let s5 = client.open_stream(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"example.com"), (b":path", b"/5")], false).await.unwrap();
        s5.reset(&mut client, ErrorCode::Cancel).await.unwrap();

        let (mut saw_info, mut saw_push, mut saw_altsvc, mut saw_origin, mut saw_ext, mut saw_resp, mut saw_trl, mut saw_wu, mut saw_rst3) = (false, false, false, false, false, false, false, false, false);
        while let Some(ev) = client.next_event().await.unwrap() {
            match ev {
                TokioH2Event::InformationalResponse { stream_id: 1, status: 103, .. } => saw_info = true,
                TokioH2Event::PushPromise { stream_id: 1, promised_stream_id: 2, .. } => saw_push = true,
                TokioH2Event::AltSvc { stream_id: 0, origin, field_value } => {
                    assert_eq!(origin, b"https://example.com");
                    assert_eq!(field_value, b"h3=\":443\"");
                    saw_altsvc = true;
                }
                TokioH2Event::Origin { payload } => {
                    assert_eq!(payload, b"\x00\x13https://example.com");
                    saw_origin = true;
                }
                TokioH2Event::ExtensionFrame { frame_type: 0xfe, flags: 0x05, stream_id: 0, payload } => {
                    assert_eq!(payload, b"ext");
                    saw_ext = true;
                }
                TokioH2Event::ResponseHeaders { stream_id: 1, headers, .. } => {
                    assert!(headers.iter().any(|(k, v)| k == b"x-cont" && v == b"yes"));
                    saw_resp = true;
                }
                TokioH2Event::Data { stream_id: 1, data, .. } => {
                    s1_handle.release_capacity(&mut client, data.len() as u32).await.unwrap();
                }
                TokioH2Event::Trailers { stream_id: 1, headers } => {
                    assert_eq!(headers, vec![(b"x-trl".to_vec(), b"1".to_vec())]);
                    saw_trl = true;
                }
                TokioH2Event::WindowUpdate { stream_id: 0, increment: 1024 } => saw_wu = true,
                TokioH2Event::Reset { stream_id: 3, error_code: ErrorCode::Cancel } => saw_rst3 = true,
                _ => {}
            }
            if saw_info && saw_push && saw_altsvc && saw_origin && saw_ext && saw_resp && saw_trl && saw_wu && saw_rst3 {
                break;
            }
        }
        assert!(saw_info && saw_push && saw_altsvc && saw_origin && saw_ext && saw_resp && saw_trl && saw_wu && saw_rst3);
        client.shutdown_graceful(ErrorCode::NoError, b"").await.unwrap();
        client.finish_graceful_shutdown().await.unwrap();
        let (io, conn) = client.into_inner();
        assert_eq!(conn.role(), H2Role::Client);
        drop(io);
        peer_task.await.unwrap();
    });
}

#[test]
fn tokio_h2_driver_server_receives_priority_priority_update_and_queue_helpers() {
    block_on(async {
        let (mut raw_client, server_io) = tokio::io::duplex(64 * 1024);
        let mut server = TokioH2Driver::new(server_io, H2Config::new().with_role(H2Role::Server));
        server.conn_mut().register_extension_frame_type(0xfe).unwrap();

        let cli_task = tokio::spawn(async move {
            let mut wire = Vec::new();
            wire.extend_from_slice(CLIENT_PREFACE);
            encode_frame(&Frame::Settings { ack: false, payload: &[] }, &mut wire).unwrap();
            let mut hb = Vec::new();
            HpackEncoder::new(0).encode_into(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"example.com"), (b":path", b"/")], &mut hb);
            encode_frame(&Frame::Headers { stream_id: 1, end_stream: false, end_headers: true, priority: None, header_block: &hb, pad_len: 0 }, &mut wire).unwrap();
            encode_frame(&Frame::Priority { stream_id: 1, priority: PrioritySpec { exclusive: false, dependency: 0, weight: 32 } }, &mut wire).unwrap();
            encode_frame(&Frame::PriorityUpdate { push: false, prioritized_element_id: 1, priority_field_value: b"u=1, i" }, &mut wire).unwrap();
            encode_frame(&Frame::Unknown { header: FrameHeader { length: 2, frame_type: FrameType::Unknown(0xfe), flags: 0x01, stream_id: 0 }, payload: b"hi" }, &mut wire).unwrap();
            raw_client.write_all(&wire).await.unwrap();
            raw_client.flush().await.unwrap();
            let mut sink = [0u8; 4096];
            while raw_client.read(&mut sink).await.unwrap_or(0) > 0 {}
        });

        server.handshake().await.unwrap();
        assert_eq!(server.next_event().await.unwrap(), Some(TokioH2Event::Settings));
        assert!(matches!(server.next_event().await.unwrap(), Some(TokioH2Event::RequestHeaders { stream_id: 1, .. })));
        assert_eq!(server.next_event().await.unwrap(), Some(TokioH2Event::Priority { stream_id: 1, priority: PrioritySpec { exclusive: false, dependency: 0, weight: 32 } }));
        assert_eq!(server.next_event().await.unwrap(), Some(TokioH2Event::PriorityUpdate { push: false, prioritized_element_id: 1, priority_field_value: b"u=1, i".to_vec() }));
        assert_eq!(server.next_event().await.unwrap(), Some(TokioH2Event::ExtensionFrame { frame_type: 0xfe, flags: 0x01, stream_id: 0, payload: b"hi".to_vec() }));
        server.queue_release_capacity(1, 0).await.unwrap();
        server.queue_reset_stream(1, ErrorCode::Cancel).await.unwrap();
        server.flush().await.unwrap();
        drop(server);
        cli_task.await.unwrap();
    });
}

#[test]
fn tokio_h2_driver_push_promise_cancelled_and_unexpected_eof() {
    block_on(async {
        let (client_io, mut server_io) = tokio::io::duplex(64 * 1024);
        let mut client = TokioH2Driver::new(client_io, H2Config::new().with_role(H2Role::Client));
        client.handshake().await.unwrap();
        let s1 = client.open_stream(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"example.com"), (b":path", b"/")], true).await.unwrap();
        assert_eq!(s1.stream_id(), 1);

        let mut wire = Vec::new();
        encode_frame(&Frame::Settings { ack: false, payload: &[] }, &mut wire).unwrap();
        let mut hblock = Vec::new();
        HpackEncoder::new(0).encode_into(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"example.com"), (b":path", b"/p")], &mut hblock);
        encode_frame(&Frame::PushPromise { stream_id: 1, end_headers: true, promised_stream_id: 2, header_block: &hblock, pad_len: 0 }, &mut wire).unwrap();
        server_io.write_all(&wire).await.unwrap();
        server_io.flush().await.unwrap();

        assert_eq!(client.next_event().await.unwrap(), Some(TokioH2Event::Settings));
        assert_eq!(client.next_event().await.unwrap(), Some(TokioH2Event::PushPromiseCancelled { stream_id: 1, promised_stream_id: 2 }));

        // Now write a truncated 4-byte frame header and close server_io to trigger UnexpectedEof.
        server_io.write_all(&[0x00, 0x00, 0x04, 0x00]).await.unwrap();
        drop(server_io);
        let err = client.next_event().await.unwrap_err();
        assert!(matches!(err, TokioH2Error::Io(ref e) if e.kind() == std::io::ErrorKind::UnexpectedEof));
    });
}

#[test]
fn tokio_h2_split_informational_trailers_reset_and_goaway_abort() {
    block_on(async {
        let (client_io, mut raw_server) = tokio::io::duplex(64 * 1024);
        let client = TokioH2Driver::new(client_io, H2Config::new().with_role(H2Role::Client));

        let server_task = tokio::spawn(async move {
            let mut srv_conn = H2Connection::new(H2Config::new().with_role(H2Role::Server).with_max_concurrent_streams(2));
            let mut out = Vec::new();
            srv_conn.send_local_settings(&mut out).unwrap();
            raw_server.write_all(&out).await.unwrap();
            raw_server.flush().await.unwrap();
            out.clear();

            let mut buf = Vec::new();
            let mut tmp = [0u8; 4096];
            let mut preface_done = false;
            let mut saw_req_trl = false;
            loop {
                let n = raw_server.read(&mut tmp).await.unwrap();
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(&tmp[..n]);
                let mut pos = 0;
                if !preface_done && buf.len() >= CLIENT_PREFACE.len() {
                    pos += srv_conn.feed_preface(&buf).unwrap();
                    preface_done = true;
                }
                let mut stop = false;
                while preface_done && pos < buf.len() {
                    match srv_conn.feed_frame_into(&buf[pos..], &mut out) {
                        Ok(outcome) => {
                            pos += outcome.consumed;
                            match outcome.event {
                                H2Event::RequestHeaders { stream_id: 1, .. } => {
                                    srv_conn.send_informational_response(1, &[(b":status".as_slice(), b"100".as_slice())], &mut out).unwrap();
                                }
                                H2Event::Trailers { stream_id: 1 } => {
                                    saw_req_trl = true;
                                    srv_conn.send_response(1, &[(b":status", b"200")], false, &mut out).unwrap();
                                    srv_conn.send_trailers(1, &[(b"x-resp-trl", b"ok")], &mut out).unwrap();
                                }
                                H2Event::RequestHeaders { stream_id: 3, .. } => {
                                    srv_conn.send_rst_stream(3, ErrorCode::Cancel, &mut out).unwrap();
                                }
                                H2Event::RequestHeaders { stream_id: 5, .. } => {
                                    // Emit GOAWAY(last_stream_id = 3) so stream 5 is aborted by peer GOAWAY.
                                    srv_conn.send_goaway(3, ErrorCode::EnhanceYourCalm, b"calm", &mut out).unwrap();
                                    stop = true;
                                }
                                _ => {}
                            }
                        }
                        Err(e) if e.error == H2Error::Incomplete => break,
                        Err(e) => panic!("unexpected server error: {:?}", e.error),
                    }
                }
                buf.drain(..pos);
                if !out.is_empty() {
                    raw_server.write_all(&out).await.unwrap();
                    raw_server.flush().await.unwrap();
                    out.clear();
                }
                if stop {
                    while raw_server.read(&mut tmp).await.unwrap_or(0) > 0 {}
                    break;
                }
            }
            assert!(saw_req_trl);
        });

        let (handle, conn) = client.split();
        let driver_task = tokio::spawn(conn.drive());
        handle.ping().await.unwrap();

        let (mut s1, mut r1) = handle.open_stream(&[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"example.com"), (b":path", b"/1")], false).await.unwrap();
        assert_eq!(s1.stream_id(), 1);
        assert_eq!(r1.stream_id(), 1);
        s1.release_capacity(0).await.unwrap();
        s1.send_trailers(&[(b"x-req-trl", b"ok")]).await.unwrap();

        assert!(matches!(r1.recv_event().await.unwrap().unwrap(), TokioH2Event::InformationalResponse { stream_id: 1, status: 100, .. }));
        assert!(matches!(r1.recv_event().await.unwrap().unwrap(), TokioH2Event::ResponseHeaders { stream_id: 1, end_stream: false, .. }));
        assert!(matches!(r1.recv_event().await.unwrap().unwrap(), TokioH2Event::Trailers { stream_id: 1, .. }));
        assert!(r1.recv_event().await.is_none());

        // Stream 3 reset by server.
        let (mut s3, mut r3) = handle.open_stream(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"example.com"), (b":path", b"/3")], false).await.unwrap();
        assert!(matches!(r3.recv_event().await.unwrap().unwrap(), TokioH2Event::Reset { stream_id: 3, error_code: ErrorCode::Cancel }));
        let _ = s3.reset(ErrorCode::Cancel).await;

        // Stream 5 aborted by server GOAWAY(last_stream_id = 3).
        let (_s5, mut r5) = handle.open_stream(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"example.com"), (b":path", b"/5")], true).await.unwrap();
        let err5 = r5.recv_event().await.unwrap().unwrap_err();
        assert!(matches!(err5, TokioH2Error::H2(H2Error::RefusedStream)));

        // After handle.goaway with no open streams, the driver exits cleanly and subsequent open_stream returns BrokenPipe.
        handle.goaway(ErrorCode::NoError, b"bye").await.unwrap();
        let open_after = handle.open_stream(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"example.com"), (b":path", b"/after")], true).await;
        assert!(matches!(open_after, Err(TokioH2Error::Io(ref e)) if e.kind() == std::io::ErrorKind::BrokenPipe));

        drop(handle);
        driver_task.await.unwrap().unwrap();
        server_task.await.unwrap();
    });
}

#[test]
fn tokio_h2_driver_next_event_with_skips_ignored_and_handles_eof() {
    block_on(async {
        let (client_io, mut server_io) = tokio::io::duplex(4096);
        let mut client = TokioH2Driver::new(client_io, H2Config::new().with_role(H2Role::Client));
        client.handshake().await.unwrap();

        let mut wire = Vec::new();
        encode_frame(&Frame::Settings { ack: false, payload: &[] }, &mut wire).unwrap();
        encode_frame(&Frame::Unknown { header: FrameHeader { length: 1, frame_type: FrameType::Unknown(0xfc), flags: 0, stream_id: 0 }, payload: b"x" }, &mut wire).unwrap();
        encode_frame(&Frame::Ping { ack: false, opaque_data: *b"12345678" }, &mut wire).unwrap();
        server_io.write_all(&wire).await.unwrap();
        server_io.flush().await.unwrap();

        let is_settings = client.next_event_with(|ev, _| matches!(ev, H2Event::Settings { ack: false })).await.unwrap();
        assert_eq!(is_settings, Some(true));
        let ping_data = client.next_event_with(|ev, _| if let H2Event::Ping { ack: false, opaque_data } = ev { Some(opaque_data) } else { None }).await.unwrap();
        assert_eq!(ping_data, Some(Some(*b"12345678")));
        drop(server_io);
        assert_eq!(client.next_event_with(|_, _| ()).await.unwrap(), None);
    });
}

#[test]
fn tokio_h2_client_pool_altsvc_eviction_origin_edge_cases_and_dial_error() {
    block_on(async {
        let pool: TokioH2ClientPool<u32> = TokioH2ClientPool::new(PoolConfig::new().with_idle_timeout_secs(0), AltSvcCacheConfig::new());
        let origin = OriginKey::new(b"https", b"alt.example", 443);
        let base_key = PoolKey::new(b"https", b"alt.example", 443).with_alpn(b"h2");
        pool.record_alt_svc(&origin, b"h2=\"alt2.example:8443\"; ma=60").unwrap();
        let dec = pool.select_target(&base_key, &[b"h2"]).unwrap();
        assert!(matches!(dec, marbhttp_header_secure::pool::AltSvcPoolDecision::AltSvcNeedNew { ref target_key } if target_key.origin().host() == b"alt2.example"));
        let failed_key = PoolKey::new(b"https", b"alt2.example", 8443).with_alpn(b"h2");
        let cooldown = pool.report_alt_svc_failure(&origin, &failed_key);
        assert!(cooldown > 0);

        // Dial error returns TokioH2PoolError::Dial and cancels in-flight slot cleanly.
        let dial_err = pool.acquire_or_dial(&base_key, 8, |_| true, || async { Err::<u32, &'static str>("boom") }).await;
        assert!(matches!(dial_err, Err(TokioH2PoolError::Dial("boom"))));

        // Dial cancellation drops H2DialGuard cleanly so subsequent dial succeeds.
        let started = Arc::new(AtomicUsize::new(0));
        let started_c = Arc::clone(&started);
        {
            let fut = pool.acquire_or_dial(
                &base_key,
                8,
                |_| true,
                move || async move {
                    started_c.fetch_add(1, Ordering::SeqCst);
                    core::future::pending::<Result<u32, &'static str>>().await
                },
            );
            let mut pinned = Box::pin(fut);
            let _ = core::future::poll_fn(|cx| core::task::Poll::Ready(pinned.as_mut().poll(cx))).await;
        }
        assert_eq!(started.load(Ordering::SeqCst), 1);

        let key_sni = PoolKey::new(b"https", b"orig.example", 443).with_sni(b"custom-sni.example");
        let (id, conn) = pool.acquire_or_dial(&key_sni, 8, |_| true, || async { Ok::<u32, &'static str>(42) }).await.unwrap();
        assert_eq!(conn, 42);

        // Test ORIGIN payload parsing: IPv6 literal, explicit port, port 0, path, non-https.
        let mut payload = Vec::new();
        for o in [
            b"https://[::1]".as_slice(),
            b"https://[::1]:8443".as_slice(),
            b"https://b.example:8443".as_slice(),
            b"https://bad.example:0".as_slice(),
            b"https://bad.example/path".as_slice(),
            b"http://plain.example".as_slice(),
        ] {
            payload.extend_from_slice(&(o.len() as u16).to_be_bytes());
            payload.extend_from_slice(o);
        }
        let n = pool.register_coalesced_origin_frame(id, &payload, |_, _| true).unwrap();
        assert_eq!(n, 3);
        // Port 0 origins must never be registered for coalescing.
        assert_eq!(pool.find_coalesced_mux(&PoolKey::new(b"https", b"bad.example", 0).with_sni(b"custom-sni.example")), None);
        // Candidate has explicit custom SNI != candidate host; request without matching SNI must not coalesce.
        assert_eq!(pool.find_coalesced_mux(&PoolKey::new(b"https", b"b.example", 8443)), None);
        assert_eq!(pool.find_coalesced_mux(&PoolKey::new(b"https", b"b.example", 8443).with_sni(b"custom-sni.example")), Some(id));
        // Malformed truncated ORIGIN payload returns Err.
        assert!(pool.register_coalesced_origin_frame(id, &[0x00, 0x05, b'a'], |_, _| true).is_err());

        pool.release_stream(id);
        let evicted = pool.evict_expired();
        assert_eq!(evicted, vec![42]);
        assert!(pool.remove_mux_conn(id).is_none());
        let stats = pool.mux_stats();
        assert_eq!(stats.mux_connections, 0);
    });
}

#[test]
fn tokio_h2_stream_error_isolation_keeps_connection_alive() {
    block_on(async {
        let (client_io, server_io) = tokio::io::duplex(65_536);
        let (server_handle, mut accept, server_conn) = TokioH2Driver::new(server_io, H2Config::new()).split_server();
        let server_task = tokio::spawn(server_conn);
        let (client_handle, client_conn) = TokioH2Driver::new(client_io, H2Config::new().with_role(H2Role::Client)).split();
        let client_task = tokio::spawn(client_conn);

        // Open stream 1 with content-length: 1 and violate it with 4 bytes (stream error), then open healthy stream 3.
        let (mut send1, recv1) =
            client_handle.send_request(&[(b":method".as_slice(), b"POST".as_slice()), (b":scheme", b"https"), (b":authority", b"iso.example"), (b":path", b"/bad"), (b"content-length", b"1")], false).await.unwrap();
        let _ = send1.send_data(b"1234", true).await;

        let (send3, mut recv3) = client_handle.send_request(&[(b":method".as_slice(), b"GET".as_slice()), (b":scheme", b"https"), (b":authority", b"iso.example"), (b":path", b"/ok")], true).await.unwrap();
        let _ = send3.available_send_window().await;

        let mut served_ok = false;
        while let Some(mut req) = accept.accept_request().await {
            if req.headers.iter().any(|(n, v)| n == b":path" && v == b"/ok") {
                req.send.send_response(&[(b":status".as_slice(), b"200".as_slice())], false).await.unwrap();
                req.send.send_data(b"alive", true).await.unwrap();
                served_ok = true;
                break;
            }
        }
        assert!(served_ok);

        let mut body = Vec::new();
        while let Some(Ok(ev)) = recv3.recv_event().await {
            if let TokioH2Event::Data { data, end_stream, .. } = ev {
                body.extend_from_slice(&data);
                if end_stream {
                    break;
                }
            }
        }
        assert_eq!(body, b"alive");
        drop(recv1);
        drop(client_handle);
        drop(server_handle);
        drop(accept);
        let _ = client_task.await;
        let _ = server_task.await;
    });
}

#[test]
fn tokio_h2_hol_free_slow_stream_and_flow_control_handle() {
    block_on(async {
        let (client_io, server_io) = tokio::io::duplex(65_536);
        let (server_handle, mut accept, server_conn) = TokioH2Driver::new(server_io, H2Config::new()).with_max_write_buf(128 * 1024).split_server();
        let server_task = tokio::spawn(server_conn);
        let (client_handle, client_conn) = TokioH2Driver::new(client_io, H2Config::new().with_role(H2Role::Client)).with_max_write_buf(128 * 1024).split();
        let client_task = tokio::spawn(client_conn);

        // Open stream 1 (never drained by client -> slow consumer) and stream 3 (actively drained).
        let (_send1, _recv1) = client_handle.send_request(&[(b":method".as_slice(), b"GET".as_slice()), (b":scheme", b"https"), (b":authority", b"hol.example"), (b":path", b"/slow")], true).await.unwrap();
        let (mut send3, mut recv3) = client_handle.send_request(&[(b":method".as_slice(), b"POST".as_slice()), (b":scheme", b"https"), (b":authority", b"hol.example"), (b":path", b"/fast")], false).await.unwrap();
        let cap = send3.reserve_capacity(5).await.unwrap();
        assert!(cap >= 5);
        send3.send_data_owned(b"hello".to_vec(), true).await.unwrap();
        let fc = recv3.capacity_handle();
        fc.release_capacity(0).await.unwrap();

        let srv_responder = tokio::spawn(async move {
            let mut got_fast_end = false;
            while let Some(mut req) = accept.accept_request().await {
                if req.headers.iter().any(|(n, v)| n == b":path" && v == b"/slow") {
                    req.send.send_response(&[(b":status".as_slice(), b"200".as_slice())], false).await.unwrap();
                    for _ in 0..40 {
                        req.send.send_data(&[b's'; 64], false).await.unwrap();
                    }
                } else if req.headers.iter().any(|(n, v)| n == b":path" && v == b"/fast") {
                    while let Some(Ok(ev)) = req.recv.recv_event().await {
                        if matches!(ev, TokioH2Event::Data { end_stream: true, .. }) {
                            req.send.send_response(&[(b":status".as_slice(), b"200".as_slice())], false).await.unwrap();
                            req.send.send_data(b"fast-ok", true).await.unwrap();
                            got_fast_end = true;
                            break;
                        }
                    }
                    break;
                }
            }
            assert!(got_fast_end);
            drop(server_handle);
        });

        let mut fast_body = Vec::new();
        while let Some(Ok(ev)) = recv3.recv_event().await {
            if let TokioH2Event::Data { data, end_stream, .. } = ev {
                fast_body.extend_from_slice(&data);
                if end_stream {
                    break;
                }
            }
        }
        assert_eq!(fast_body, b"fast-ok");
        srv_responder.await.unwrap();
        drop(_recv1);
        drop(client_handle);
        let _ = client_task.await;
        let _ = server_task.await;
    });
}

#[test]
fn tokio_h2_pool_sni_isolation_and_draining_liveness() {
    block_on(async {
        let pool: TokioH2ClientPool<marbhttp_h2::TokioH2Handle> = TokioH2ClientPool::new(PoolConfig::new(), AltSvcCacheConfig::new());
        let origin = OriginKey::new(b"https", b"pool.example", 443);
        let key_a = TokioH2ClientPool::<marbhttp_h2::TokioH2Handle>::pool_key(origin.clone(), Some(b"sni-a.example"), 1);
        let key_b = TokioH2ClientPool::<marbhttp_h2::TokioH2Handle>::pool_key(origin, Some(b"sni-b.example"), 1);
        assert_ne!(key_a, key_b);

        let (c1, s1) = tokio::io::duplex(16_384);
        let (h1, d1) = TokioH2Driver::new(c1, H2Config::new().with_role(H2Role::Client)).split();
        let t1 = tokio::spawn(d1);
        let (_sh1, sd1) = TokioH2Driver::new(s1, H2Config::new()).split();
        let st1 = tokio::spawn(sd1);

        assert_eq!(h1.liveness(), marbhttp_header_secure::pool::MuxLiveness::Alive);
        let (id1, got1) = pool.acquire_or_dial_h2(&key_a, 8, || async { Ok::<_, &'static str>(h1.clone()) }).await.unwrap();
        assert_eq!(got1.liveness(), marbhttp_header_secure::pool::MuxLiveness::Alive);
        // Open an active stream so GOAWAY transitions conn 1 to Draining (not immediately Dead).
        let (_hold_send, _hold_recv) = got1.send_request(&[(b":method".as_slice(), b"GET".as_slice()), (b":scheme", b"https"), (b":authority", b"pool.example"), (b":path", b"/hold")], false).await.unwrap();
        got1.goaway(ErrorCode::NoError, &[]).await.unwrap();
        assert_eq!(got1.liveness(), marbhttp_header_secure::pool::MuxLiveness::Draining);

        // Next acquire_or_dial_h2 must NOT reuse the draining handle; it must dial a fresh connection.
        let (c2, s2) = tokio::io::duplex(16_384);
        let (h2, d2) = TokioH2Driver::new(c2, H2Config::new().with_role(H2Role::Client)).split();
        let t2 = tokio::spawn(d2);
        let (_sh2, sd2) = TokioH2Driver::new(s2, H2Config::new()).split();
        let st2 = tokio::spawn(sd2);
        let (id2, got2) = pool.acquire_or_dial_h2(&key_a, 8, || async { Ok::<_, &'static str>(h2.clone()) }).await.unwrap();
        assert_ne!(id1, id2);
        assert_eq!(got2.liveness(), marbhttp_header_secure::pool::MuxLiveness::Alive);

        pool.release_stream(id1);
        pool.release_stream(id2);
        drop((pool, _hold_send, _hold_recv, got1, got2, h1, h2));
        let _ = (t1.await, st1.await, t2.await, st2.await);
    });
}

#[test]
fn tokio_h2_extended_features_priority_425_capsule_and_h2c_upgrade() {
    block_on(async {
        let (client_io, server_io) = tokio::io::duplex(65_536);
        let srv_cfg = H2Config::new().with_enable_connect_protocol(true).with_wt_max_sessions(4);
        let cli_cfg = H2Config::new().with_role(H2Role::Client).with_enable_connect_protocol(true).with_wt_max_sessions(4);
        let (server_handle, mut accept, server_conn) = TokioH2Driver::new(server_io, srv_cfg).split_server();
        let server_task = tokio::spawn(server_conn);
        let (client_handle, client_conn) = TokioH2Driver::new(client_io, cli_cfg).split();
        let client_task = tokio::spawn(client_conn);

        let srv_task = tokio::spawn(async move {
            while let Some(mut req) = accept.accept_request().await {
                if req.headers.iter().any(|(n, v)| n == b":path" && v == b"/early") {
                    server_handle.send_too_early(req.stream_id).await.unwrap();
                } else {
                    req.send.send_response(&[(b":status".as_slice(), b"200".as_slice())], false).await.unwrap();
                    while let Some(Ok(ev)) = req.recv.recv_event().await {
                        if matches!(ev, TokioH2Event::Data { end_stream: true, .. }) {
                            break;
                        }
                    }
                    server_handle.send_capsule(req.stream_id, 0, b"pong", true).await.unwrap();
                    break;
                }
            }
            drop(server_handle);
        });

        let (_s1, mut r1) = client_handle.send_request(&[(b":method".as_slice(), b"GET".as_slice()), (b":scheme", b"https"), (b":authority", b"ext.example"), (b":path", b"/early")], true).await.unwrap();
        let mut saw_425 = false;
        while let Some(Ok(ev)) = r1.recv_event().await {
            if let TokioH2Event::ResponseHeaders { headers, .. } = ev {
                saw_425 = headers.iter().any(|(n, v)| n == b":status" && v == b"425");
                break;
            }
        }
        assert!(saw_425);

        client_handle.send_priority_update(false, 3, b"u=1, i").await.unwrap();
        let (ec_send, mut ec_recv) = client_handle.open_extended_connect(b"websocket", b"https", b"ext.example", b"/ws", &[]).await.unwrap();
        client_handle.send_capsule(ec_send.stream_id(), 0, b"ping", true).await.unwrap();
        let mut got_capsule = Vec::new();
        while let Some(Ok(ev)) = ec_recv.recv_event().await {
            if let TokioH2Event::Data { data, end_stream, .. } = ev {
                got_capsule.extend_from_slice(&data);
                if end_stream {
                    break;
                }
            }
        }
        assert!(!got_capsule.is_empty());
        srv_task.await.unwrap();
        drop(client_handle);
        let _ = (client_task.await, server_task.await);

        // Verify h2c upgrade entry points construct cleanly.
        let upgrade_req = b"GET /h2c HTTP/1.1\r\nHost: ex.com\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABkAAQAAgAA\r\n\r\n";
        let (c_io, s_io) = tokio::io::duplex(16_384);
        let (_s_drv, head, consumed) = TokioH2Driver::from_h2c_upgrade(s_io, H2Config::new(), upgrade_req).unwrap();
        assert_eq!(consumed, upgrade_req.len());
        assert!(head.header_count >= 4);
        let _c_drv = TokioH2Driver::from_client_h2c_upgrade(c_io, H2Config::new().with_role(H2Role::Client)).unwrap();
    });
}
