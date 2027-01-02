//! Focused Wave 124-H3 regression tests:
//! - MASQUE CONNECT-IP O(1) reconciliation at scale
//! - RFC 9368 QUIC Compatible Version Negotiation GREASE & bounds
//! - `QuinnProtoError::source()` error chaining
//! - `H3Config::secure()` config harmony
//! - Final `DATA+FIN` capsule delivery & RFC 9297 truncated capsule on `FIN`
//! - `QuinnH3ClientPool` singleflight coalescing, GOAWAY non-reuse & cancellation cleanup
//! - Async cancellation safety on `QuinnH3RecvStream::recv_frame`

use core::net::{IpAddr, Ipv4Addr};
use marbhttp_h3::masque::{decode_ip_capsule, decode_ip_capsule_raw, encode_address_assign, encode_address_request, AssignedAddress, ConnectIpSession, RequestedAddress, CAPSULE_TYPE_ADDRESS_ASSIGN};
use marbhttp_h3::quic::{decode_version_information, encode_version_information, is_compatible_quic_version, MAX_VERSION_INFO_ENTRIES, QUIC_VERSION_1, QUIC_VERSION_2};
use marbhttp_h3::{decode_capsule, encode_capsule, encode_h3_settings, Capsule, H3Config, H3Connection, H3Error, H3Event, H3Role, H3Setting, H3SettingId, ZeroRttPolicy};

#[test]
fn wave124_connect_ip_reconcile_scale_and_edge_cases() {
    let mut session = ConnectIpSession::new();
    let mut req_buf = Vec::new();
    let reqs: Vec<RequestedAddress> = (1u64..=8_192).map(|i| RequestedAddress { request_id: i, addr: IpAddr::V4(Ipv4Addr::new(10, (i >> 8) as u8, (i & 0xff) as u8, 1)), prefix_len: 32 }).collect();
    encode_address_request(&reqs, &mut req_buf).unwrap();
    let (raw_req, _) = decode_capsule(&req_buf, req_buf.len()).unwrap();
    let req_cap = decode_ip_capsule(raw_req).unwrap();
    session.apply_capsule(&req_cap).unwrap();
    assert_eq!(session.pending_requests().len(), 8_192);

    // Assign every even request_id and verify O(1) reconciliation removes matched pending requests.
    let mut assign_buf = Vec::new();
    let assigns: Vec<AssignedAddress> = (2u64..=8_192).step_by(2).map(|i| AssignedAddress { request_id: i, addr: IpAddr::V4(Ipv4Addr::new(10, (i >> 8) as u8, (i & 0xff) as u8, 1)), prefix_len: 32 }).collect();
    encode_address_assign(&assigns, &mut assign_buf).unwrap();
    let (raw_assign, _) = decode_capsule(&assign_buf, assign_buf.len()).unwrap();
    let assign_cap = decode_ip_capsule(raw_assign).unwrap();
    session.apply_capsule(&assign_cap).unwrap();
    assert_eq!(session.assigned_addresses().len(), 4_096);
    assert_eq!(session.pending_requests().len(), 4_096);
    assert!(session.pending_requests().iter().all(|r| r.request_id % 2 == 1));

    // Empty ADDRESS_ASSIGN clears assigned addresses without touching remaining pending requests.
    let empty_cap = decode_ip_capsule_raw(CAPSULE_TYPE_ADDRESS_ASSIGN, &[]).unwrap();
    session.apply_capsule(&empty_cap).unwrap();
    assert!(session.assigned_addresses().is_empty());
    assert_eq!(session.pending_requests().len(), 4_096);
}

#[test]
fn wave124_rfc9368_version_info_grease_and_bounds() {
    // GREASE chosen version must be rejected in decode, encode, and compatibility checks.
    let grease = 0x1a2a_3a4au32;
    let mut bad_chosen = Vec::new();
    bad_chosen.extend_from_slice(&grease.to_be_bytes());
    bad_chosen.extend_from_slice(&QUIC_VERSION_1.to_be_bytes());
    assert_eq!(decode_version_information(&bad_chosen), Err(H3Error::InvalidQuicPacket));
    let mut enc_buf = Vec::new();
    assert_eq!(encode_version_information(grease, &[QUIC_VERSION_1], &mut enc_buf), Err(H3Error::InvalidQuicPacket));
    assert!(!is_compatible_quic_version(grease, QUIC_VERSION_1));
    assert!(!is_compatible_quic_version(QUIC_VERSION_1, grease));

    // Zero entry in other_versions must be rejected.
    let mut bad_zero = Vec::new();
    bad_zero.extend_from_slice(&QUIC_VERSION_1.to_be_bytes());
    bad_zero.extend_from_slice(&0u32.to_be_bytes());
    assert_eq!(decode_version_information(&bad_zero), Err(H3Error::InvalidQuicPacket));

    // Exactly MAX_VERSION_INFO_ENTRIES (64) available versions must succeed.
    let mut ok_64 = Vec::with_capacity(4 + MAX_VERSION_INFO_ENTRIES * 4);
    ok_64.extend_from_slice(&QUIC_VERSION_2.to_be_bytes());
    for i in 0..MAX_VERSION_INFO_ENTRIES {
        let v = if i % 2 == 0 { QUIC_VERSION_1 } else { QUIC_VERSION_2 };
        ok_64.extend_from_slice(&v.to_be_bytes());
    }
    let vi = decode_version_information(&ok_64).unwrap();
    assert_eq!(vi.chosen_version, QUIC_VERSION_2);
    assert_eq!(vi.other_version_count(), MAX_VERSION_INFO_ENTRIES);

    // MAX_VERSION_INFO_ENTRIES + 1 (65) must be rejected.
    ok_64.extend_from_slice(&QUIC_VERSION_1.to_be_bytes());
    assert_eq!(decode_version_information(&ok_64), Err(H3Error::InvalidQuicPacket));
    let too_many = vec![QUIC_VERSION_1; MAX_VERSION_INFO_ENTRIES + 1];
    assert_eq!(encode_version_information(QUIC_VERSION_2, &too_many, &mut enc_buf), Err(H3Error::InvalidQuicPacket));
}

#[test]
fn wave124_h3_config_secure_matches_strict() {
    let secure = H3Config::secure();
    let strict = H3Config::strict();
    assert_eq!(secure, strict);
    assert_eq!(secure.zero_rtt_policy, ZeroRttPolicy::Disabled);
    assert!(secure.header_security.require_authority_or_host);
}

#[test]
fn wave124_capsule_final_data_fin_and_truncated_fin() {
    let cfg = H3Config::new().with_enable_connect_protocol(true).with_enable_h3_datagram(true);
    let mut server = H3Connection::with_seed_established(cfg, 0x1234);
    let mut client = H3Connection::with_seed_established(cfg.with_role(H3Role::Client), 0x5678);
    let mut settings = Vec::new();
    encode_h3_settings(&[H3Setting { id: H3SettingId::EnableConnectProtocol, value: 1 }, H3Setting { id: H3SettingId::H3Datagram, value: 1 }], &mut settings).unwrap();
    client.feed_control_frame(&settings).unwrap();
    server.feed_control_frame(&settings).unwrap();

    // Open Extended CONNECT stream 0 on server.
    let mut req_wire = Vec::new();
    client
        .encode_headers(
            0,
            &[(b":method", b"CONNECT"), (b":protocol", b"connect-udp"), (b":scheme", b"https"), (b":authority", b"proxy.example"), (b":path", b"/.well-known/masque/udp/192.0.2.1/443/"), (b"capsule-protocol", b"?1")],
            &mut req_wire,
            None,
        )
        .unwrap();
    let (ev, _) = server.feed_request_frame(0, &req_wire, false).unwrap();
    assert!(matches!(ev, H3Event::RequestHeaders { stream_id: 0, fin: false, .. }));

    // Deliver a complete DATAGRAM capsule on final DATA+FIN.
    let mut cap_wire = Vec::new();
    encode_capsule(&Capsule::Datagram { payload: b"final-cap" }, &mut cap_wire).unwrap();
    let mut seen = Vec::new();
    server
        .feed_capsule_data(0, &cap_wire, true, |ev, _| {
            if let H3Event::Capsule { capsule: Capsule::Datagram { payload }, .. } = ev {
                seen.push(payload.to_vec());
            }
        })
        .unwrap();
    assert_eq!(seen, vec![b"final-cap".to_vec()]);
    assert!(server.finish_request_stream(0).is_ok());

    // Open stream 4 and feed a truncated capsule followed by FIN -> must fail with CapsuleError.
    let mut req_wire4 = Vec::new();
    client
        .encode_headers(
            4,
            &[(b":method", b"CONNECT"), (b":protocol", b"connect-udp"), (b":scheme", b"https"), (b":authority", b"proxy.example"), (b":path", b"/.well-known/masque/udp/192.0.2.1/443/"), (b"capsule-protocol", b"?1")],
            &mut req_wire4,
            None,
        )
        .unwrap();
    let _ = server.feed_request_frame(4, &req_wire4, false).unwrap();
    // Capsule type=0x00, length=10, only 3 payload bytes, fin=true
    let trunc = [0x00u8, 10, b'a', b'b', b'c'];
    let err = server.feed_capsule_data(4, &trunc, true, |_, _| {}).unwrap_err();
    assert_eq!(err, H3Error::CapsuleError);
}

#[cfg(feature = "quinn-proto")]
#[test]
fn wave124_quinn_proto_error_source_chain() {
    use core::error::Error as _;
    use marbhttp_h3::QuinnProtoError;
    assert!(QuinnProtoError::Stopped(0).source().is_none());
    assert!(QuinnProtoError::ClosedStream.source().is_none());
    assert!(QuinnProtoError::InvalidVarInt.source().is_none());
    let dgram_err = QuinnProtoError::SendDatagram(quinn_proto::SendDatagramError::Disabled);
    assert!(dgram_err.source().is_some());
}

#[cfg(feature = "quinn")]
#[tokio::test]
async fn wave124_quinn_client_pool_singleflight_goaway_and_cancel() {
    use marbhttp_h3::quinn_async::QuinnH3ClientPool;
    use marbhttp_header_secure::altsvc::AltSvcCacheConfig;
    use marbhttp_header_secure::pool::{PoolConfig, PoolKey};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::time::Duration;

    let (_ce, _se, client_quic, server_quic) = crate::quinn_loopback::make_quinn_pair(b"h3", false).await;
    let client = marbhttp_h3::QuinnH3Connection::new_client(client_quic, crate::common::h3_cfg()).unwrap();
    let server = marbhttp_h3::QuinnH3Connection::new_server(server_quic, crate::common::h3_cfg()).unwrap();

    let pool = Arc::new(QuinnH3ClientPool::new(PoolConfig::default(), AltSvcCacheConfig::default()));
    let key = PoolKey::new(b"https", b"example.com", 443);

    // 1. Cancellation cleanup: drop an in-flight dial future mid-flight; subsequent caller must start a fresh dial.
    let started = Arc::new(tokio::sync::Notify::new());
    let started_c = Arc::clone(&started);
    let pool_c = Arc::clone(&pool);
    let key_c = key.clone();
    let handle = tokio::spawn(async move {
        let _ = pool_c
            .acquire_or_dial::<&'static str, _, _>(&key_c, 16, || async move {
                started_c.notify_one();
                tokio::time::sleep(Duration::from_secs(10)).await;
                Err("never")
            })
            .await;
    });
    started.notified().await;
    handle.abort();
    let _ = handle.await;

    // 2. Singleflight coalescing: two concurrent callers share one dial.
    let dials = Arc::new(AtomicUsize::new(0));
    let (p1, p2) = (Arc::clone(&pool), Arc::clone(&pool));
    let (k1, k2) = (key.clone(), key.clone());
    let (d1, d2) = (Arc::clone(&dials), Arc::clone(&dials));
    let (c1, c2) = (client.clone(), client.clone());
    let (r1, r2) = tokio::join!(
        p1.acquire_or_dial::<&'static str, _, _>(&k1, 16, || async move {
            d1.fetch_add(1, Ordering::SeqCst);
            tokio::time::sleep(Duration::from_millis(25)).await;
            Ok(c1)
        }),
        p2.acquire_or_dial::<&'static str, _, _>(&k2, 16, || async move {
            d2.fetch_add(1, Ordering::SeqCst);
            Ok(c2)
        }),
    );
    let (id1, _conn1) = r1.unwrap();
    let (id2, _conn2) = r2.unwrap();
    assert_eq!(id1, id2);
    assert_eq!(dials.load(Ordering::SeqCst), 1);

    // 3. GOAWAY non-reuse: mark_goaway drains connection so next acquire triggers a new dial.
    pool.release_stream(id1);
    pool.release_stream(id2);
    assert!(pool.mark_goaway(id1).is_some());

    let (_ce2, _se2, cq2, _sq2) = crate::quinn_loopback::make_quinn_pair(b"h3", false).await;
    let client2 = marbhttp_h3::QuinnH3Connection::new_client(cq2, crate::common::h3_cfg()).unwrap();
    let (id3, _conn3) = pool.acquire_or_dial::<&'static str, _, _>(&key, 16, || async move { Ok(client2) }).await.unwrap();
    assert_ne!(id3, id1);
    drop(server);
}

#[cfg(feature = "quinn")]
#[tokio::test]
async fn wave124_quinn_async_recv_cancellation_safety() {
    use marbhttp_h3::{H3ErrorCode, QuinnH3Connection, QuinnH3StreamFrame};
    use std::time::Duration;

    let (_ce, _se, client_quic, server_quic) = crate::quinn_loopback::make_quinn_pair(b"h3", false).await;
    let client = QuinnH3Connection::new_client(client_quic, crate::common::h3_cfg()).unwrap();
    let server = QuinnH3Connection::new_server(server_quic, crate::common::h3_cfg()).unwrap();
    let (sr, cr) = tokio::join!(server.open_control_streams(), client.open_control_streams());
    sr.unwrap();
    cr.unwrap();
    let c_uni = crate::quinn_loopback::spawn_uni(&client);
    let s_uni = crate::quinn_loopback::spawn_uni(&server);

    let mut cstream = client.open_request_stream().await.unwrap();
    cstream.send_request(&[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"example.com"), (b":path", b"/cancel")], false).await.unwrap();

    let mut sstream = server.accept_request_stream().await.unwrap();
    let hdr = sstream.recv_frame().await.unwrap().unwrap();
    assert!(matches!(hdr, QuinnH3StreamFrame::RequestHeaders(_)));

    // Cancel recv_frame mid-flight while no DATA has arrived yet.
    assert!(tokio::time::timeout(Duration::from_millis(20), sstream.recv_frame()).await.is_err());

    // Now send DATA+FIN and verify the stream is uncorrupted and delivers the exact payload.
    cstream.send_data(b"after-cancel", true).await.unwrap();
    let frame = sstream.recv_frame().await.unwrap().unwrap();
    match frame {
        QuinnH3StreamFrame::Data { data, fin } => {
            assert_eq!(data, b"after-cancel");
            if !fin {
                assert_eq!(sstream.recv_frame().await.unwrap(), None);
            }
        }
        other => panic!("expected Data, got {other:?}"),
    }

    client.close(H3ErrorCode::NoError, b"done");
    crate::quinn_loopback::join_driver(c_uni).await;
    crate::quinn_loopback::join_driver(s_uni).await;
}

#[cfg(feature = "quinn")]
#[tokio::test]
async fn wave124_c1_h3_pool_peer_goaway_drains_without_premature_eviction_and_draining_error() {
    use marbhttp_h3::quinn_async::{QuinnH3ClientPool, QuinnH3PoolError};
    use marbhttp_h3::{H3ErrorCode, QuinnH3Connection};
    use marbhttp_header_secure::altsvc::AltSvcCacheConfig;
    use marbhttp_header_secure::pool::{PoolConfig, PoolError, PoolKey};
    use std::sync::Arc;
    use std::time::Duration;

    let (_ce1, _se1, cq1, sq1) = crate::quinn_loopback::make_quinn_pair(b"h3", false).await;
    let client1 = QuinnH3Connection::new_client(cq1, crate::common::h3_cfg()).unwrap();
    let server1 = QuinnH3Connection::new_server(sq1, crate::common::h3_cfg()).unwrap();
    let (sr1, cr1) = tokio::join!(server1.open_control_streams(), client1.open_control_streams());
    sr1.unwrap();
    cr1.unwrap();
    let c1_uni = crate::quinn_loopback::spawn_uni(&client1);
    let s1_uni = crate::quinn_loopback::spawn_uni(&server1);

    let pool = Arc::new(QuinnH3ClientPool::new(PoolConfig::default(), AltSvcCacheConfig::default()));
    let key = PoolKey::new(b"https", b"goaway-drain.example", 443);

    // Acquire two active streams on client1.
    let c1_dial = client1.clone();
    let (id1, _) = pool.acquire_or_dial::<&'static str, _, _>(&key, 16, || async move { Ok(c1_dial) }).await.unwrap();
    let (id1_b, _) = pool.acquire_or_dial::<&'static str, _, _>(&key, 16, || async { Err("unexpected dial") }).await.unwrap();
    assert_eq!(id1, id1_b);
    assert_eq!(pool.mux_stats().total_active_streams, 2);

    // Server sends GOAWAY while both streams are still active.
    server1.begin_graceful_shutdown().await.unwrap();
    tokio::time::timeout(Duration::from_secs(2), async {
        while client1.peer_goaway_id().is_none() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();

    // Next acquire_or_dial MUST transition client1 to Draining (NOT evict it prematurely) and dial client2.
    let (_ce2, _se2, cq2, _sq2) = crate::quinn_loopback::make_quinn_pair(b"h3", false).await;
    let client2 = QuinnH3Connection::new_client(cq2, crate::common::h3_cfg()).unwrap();
    let (id2, _) = pool.acquire_or_dial::<&'static str, _, _>(&key, 16, || async move { Ok(client2) }).await.unwrap();
    assert_ne!(id2, id1);
    let stats = pool.mux_stats();
    assert_eq!(stats.draining_mux_connections, 1, "client1 must remain tracked as draining while 2 streams are active");
    assert_eq!(stats.total_active_streams, 3, "2 active streams on draining client1 + 1 on client2");

    // Releasing the first stream keeps client1 draining; releasing the second stream completes eviction.
    pool.release_stream(id1);
    assert_eq!(pool.mux_stats().draining_mux_connections, 1);
    pool.release_stream(id1);
    assert_eq!(pool.mux_stats().draining_mux_connections, 0);
    pool.release_stream(id2);

    // start_drain() during an in-flight dial surfaces PoolError::Draining.
    let key_drain = PoolKey::new(b"https", b"drain-race.example", 443);
    let started = Arc::new(tokio::sync::Notify::new());
    let gate = Arc::new(tokio::sync::Notify::new());
    let (_ce3, _se3, cq3, _sq3) = crate::quinn_loopback::make_quinn_pair(b"h3", false).await;
    let client3 = QuinnH3Connection::new_client(cq3, crate::common::h3_cfg()).unwrap();
    let (p_d, k_d, s_d, g_d) = (Arc::clone(&pool), key_drain.clone(), Arc::clone(&started), Arc::clone(&gate));
    let t_drain = tokio::spawn(async move {
        p_d.acquire_or_dial::<&'static str, _, _>(&k_d, 16, || async move {
            s_d.notify_one();
            g_d.notified().await;
            Ok(client3)
        })
        .await
    });
    started.notified().await;
    let _ = pool.start_drain();
    gate.notify_one();
    let drain_res = t_drain.await.unwrap();
    assert!(matches!(drain_res, Err(QuinnH3PoolError::Pool(PoolError::Draining))));

    client1.close(H3ErrorCode::NoError, b"done");
    server1.close(H3ErrorCode::NoError, b"done");
    crate::quinn_loopback::join_driver(c1_uni).await;
    crate::quinn_loopback::join_driver(s1_uni).await;
}
