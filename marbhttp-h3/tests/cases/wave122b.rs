use marbhttp_h3::quic::{
    decode_version_information, encode_version_information, encode_version_negotiation_packet, is_compatible_quic_version, is_grease_quic_version, parse_quic_packet_header, select_compatible_version,
    validate_server_version_information, QuicPacketHeader, VersionInformation, QUIC_VERSION_1, QUIC_VERSION_2, TP_VERSION_INFORMATION,
};
use marbhttp_h3::H3Error;

#[test]
fn rfc9368_version_information_codec_and_helpers() {
    assert_eq!(TP_VERSION_INFORMATION, 0x11);
    assert!(is_grease_quic_version(0x0a0a_0a0a));
    assert!(is_grease_quic_version(0x1a2a_3a4a));
    assert!(!is_grease_quic_version(QUIC_VERSION_1));
    assert!(!is_grease_quic_version(QUIC_VERSION_2));

    assert!(is_compatible_quic_version(QUIC_VERSION_1, QUIC_VERSION_2));
    assert!(is_compatible_quic_version(QUIC_VERSION_2, QUIC_VERSION_1));
    assert!(is_compatible_quic_version(QUIC_VERSION_1, QUIC_VERSION_1));
    assert!(!is_compatible_quic_version(QUIC_VERSION_1, 0x0a0a_0a0a));

    let other = [QUIC_VERSION_2, QUIC_VERSION_1, 0x0a0a_0a0a];
    let mut wire = Vec::new();
    let written = encode_version_information(QUIC_VERSION_1, &other, &mut wire).unwrap();
    assert_eq!(written, 16);
    assert_eq!(wire.len(), 16);

    let decoded = decode_version_information(&wire).unwrap();
    assert_eq!(decoded.chosen_version, QUIC_VERSION_1);
    assert_eq!(decoded.other_version_count(), 3);
    let collected: Vec<u32> = decoded.other_versions_iter().collect();
    assert_eq!(collected, other);

    // Invalid encodings
    assert_eq!(decode_version_information(&[0, 0, 0]), Err(H3Error::InvalidQuicPacket));
    assert_eq!(decode_version_information(&[0, 0, 0, 0]), Err(H3Error::InvalidQuicPacket));
    assert_eq!(decode_version_information(&[0, 0, 0, 1, 0, 0]), Err(H3Error::InvalidQuicPacket));
}

#[test]
fn rfc9368_compatible_selection_and_downgrade_detection() {
    let mut wire = Vec::new();
    encode_version_information(QUIC_VERSION_1, &[0x0a0a_0a0a, QUIC_VERSION_2, QUIC_VERSION_1], &mut wire).unwrap();
    let client_info = decode_version_information(&wire).unwrap();

    // Server supports v2 and v1 -> selects v2 (client's first non-GREASE compatible preference)
    let chosen = select_compatible_version(QUIC_VERSION_1, &client_info, &[QUIC_VERSION_1, QUIC_VERSION_2]).unwrap();
    assert_eq!(chosen, QUIC_VERSION_2);

    // Server supports only v1 -> selects v1
    let chosen_v1 = select_compatible_version(QUIC_VERSION_1, &client_info, &[QUIC_VERSION_1]).unwrap();
    assert_eq!(chosen_v1, QUIC_VERSION_1);

    // Server supports no compatible version -> error
    assert_eq!(select_compatible_version(QUIC_VERSION_1, &client_info, &[0x1234_5678]), Err(H3Error::InvalidQuicPacket));

    // Client validates server version_information (no downgrade)
    let mut srv_wire = Vec::new();
    encode_version_information(QUIC_VERSION_2, &[QUIC_VERSION_2, QUIC_VERSION_1], &mut srv_wire).unwrap();
    let srv_info = decode_version_information(&srv_wire).unwrap();
    assert!(validate_server_version_information(QUIC_VERSION_2, &[QUIC_VERSION_2, QUIC_VERSION_1], &srv_info).is_ok());

    // Downgrade attack: client offered [v2, v1], server lists v2 in available versions, but negotiated v1
    let mut dg_wire = Vec::new();
    encode_version_information(QUIC_VERSION_1, &[QUIC_VERSION_2, QUIC_VERSION_1], &mut dg_wire).unwrap();
    let dg_info: VersionInformation<'_> = decode_version_information(&dg_wire).unwrap();
    assert_eq!(validate_server_version_information(QUIC_VERSION_1, &[QUIC_VERSION_2, QUIC_VERSION_1], &dg_info), Err(H3Error::InvalidQuicPacket));

    // Mismatched chosen_version
    assert_eq!(validate_server_version_information(QUIC_VERSION_2, &[QUIC_VERSION_2, QUIC_VERSION_1], &dg_info), Err(H3Error::InvalidQuicPacket));
}

#[test]
fn rfc9368_version_negotiation_packet_roundtrip() {
    let dcid = [0x11, 0x22, 0x33, 0x44];
    let scid = [0xaa, 0xbb, 0xcc, 0xdd, 0xee];
    let versions = [QUIC_VERSION_2, QUIC_VERSION_1, 0x0a0a_0a0a];
    let mut pkt = Vec::new();
    let n = encode_version_negotiation_packet(&dcid, &scid, &versions, &mut pkt).unwrap();
    assert_eq!(n, pkt.len());

    let (parsed, consumed) = parse_quic_packet_header(&pkt, 0).unwrap();
    assert_eq!(consumed, pkt.len());
    match parsed {
        QuicPacketHeader::VersionNegotiation { dcid: p_dcid, scid: p_scid, .. } => {
            assert_eq!(p_dcid, dcid);
            assert_eq!(p_scid, scid);
        }
        other => panic!("expected VersionNegotiation packet, got {other:?}"),
    }
    let parsed_versions: Vec<u32> = parsed.version_list().unwrap().collect();
    assert_eq!(parsed_versions, versions);
}

#[cfg(feature = "quinn")]
mod quinn_wave122b {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::time::Duration;

    use marbhttp_h3::quinn_async::{QuinnH3ClientPool, QuinnH3Connection, QuinnH3StreamFrame};
    use marbhttp_h3::{EarlyDataDecision, EarlyDataPolicy, H3Config, H3ErrorCode};
    use marbhttp_header_secure::altsvc::{AltSvcCacheConfig, OriginKey};
    use marbhttp_header_secure::pool::{AltSvcPoolDecision, PoolConfig, PoolKey};

    use crate::quinn_loopback::{make_quinn_pair, QuinnH3Pair};

    #[tokio::test]
    async fn quinn_h3_client_pool_singleflight_liveness_and_alt_svc() {
        let pool = Arc::new(QuinnH3ClientPool::new(PoolConfig::new(), AltSvcCacheConfig::new()));
        let origin = OriginKey::new(b"https", b"pool.example.com", 443);
        let base_key = PoolKey::new(b"https", b"pool.example.com", 443).with_alpn(b"h2");
        let h3_key = PoolKey::new(b"https", b"pool.example.com", 8443).with_alpn(b"h3");

        // Alt-Svc upgrade & failure backoff
        pool.record_alt_svc(&origin, b"h3=\":8443\"; ma=3600").unwrap();
        let decision = pool.select_target(&base_key, &[b"h3", b"h2"]).unwrap();
        match decision {
            AltSvcPoolDecision::AltSvcNeedNew { target_key, .. } => {
                assert_eq!(target_key.alpn(), Some(b"h3".as_slice()));
                let cooldown = pool.report_alt_svc_failure(&origin, &target_key);
                assert!(cooldown > 0);
            }
            other => panic!("expected AltSvcNeedNew upgrade, got {other:?}"),
        }
        // Backoff after failure falls back to origin
        let fallback = pool.select_target(&base_key, &[b"h3", b"h2"]).unwrap();
        assert!(matches!(fallback, AltSvcPoolDecision::OriginNeedNew { .. }));

        // Singleflight concurrent acquire_or_dial coalesces into a single dial
        let dial_count = Arc::new(AtomicUsize::new(0));
        let endpoints_holder = Arc::new(tokio::sync::Mutex::new(Vec::new()));

        let mut tasks = Vec::new();
        for _ in 0..4 {
            let pool_c = Arc::clone(&pool);
            let key_c = h3_key.clone();
            let dial_c = Arc::clone(&dial_count);
            let holder_c = Arc::clone(&endpoints_holder);
            tasks.push(tokio::spawn(async move {
                pool_c
                    .acquire_or_dial(&key_c, 64, || async {
                        dial_c.fetch_add(1, Ordering::SeqCst);
                        tokio::time::sleep(Duration::from_millis(25)).await;
                        let (c_ep, s_ep, c_raw, s_raw) = make_quinn_pair(b"h3", false).await;
                        let h3 = QuinnH3Connection::new_client(c_raw, H3Config::new()).map_err(|e| format!("{e:?}"))?;
                        holder_c.lock().await.push((c_ep, s_ep, s_raw));
                        Ok::<_, String>(h3)
                    })
                    .await
                    .unwrap()
            }));
        }

        let mut conns = Vec::new();
        for t in tasks {
            conns.push(t.await.unwrap());
        }
        assert_eq!(dial_count.load(Ordering::SeqCst), 1, "singleflight must coalesce concurrent dials");
        assert_eq!(pool.mux_stats().mux_connections, 1);

        // Reuse live pooled connection without dialing
        let (reused_id, reused_conn) = pool
            .acquire_or_dial(&h3_key, 64, || async {
                dial_count.fetch_add(1, Ordering::SeqCst);
                Err::<QuinnH3Connection, _>("should not dial while connection is live")
            })
            .await
            .unwrap();
        assert_eq!(dial_count.load(Ordering::SeqCst), 1);
        assert_eq!(reused_id, conns[0].0);

        // Close underlying QUIC connection -> liveness check evicts dead entry and redials
        reused_conn.close(H3ErrorCode::NoError, b"evict");
        tokio::time::sleep(Duration::from_millis(10)).await;

        let (_fresh_id, fresh_conn) = pool
            .acquire_or_dial(&h3_key, 64, || async {
                dial_count.fetch_add(1, Ordering::SeqCst);
                let (c_ep, s_ep, c_raw, s_raw) = make_quinn_pair(b"h3", false).await;
                let h3 = QuinnH3Connection::new_client(c_raw, H3Config::new()).map_err(|e| format!("{e:?}"))?;
                endpoints_holder.lock().await.push((c_ep, s_ep, s_raw));
                Ok::<_, String>(h3)
            })
            .await
            .unwrap();
        assert_eq!(dial_count.load(Ordering::SeqCst), 2, "closed QUIC connection must be evicted and redialed");
        fresh_conn.close(H3ErrorCode::NoError, b"done");
    }

    #[tokio::test]
    async fn quinn_h3_async_0rtt_replay_guard_and_completion() {
        let pair = QuinnH3Pair::established(H3Config::new(), H3Config::new(), false).await;
        let policy = EarlyDataPolicy::new();

        // 1. Non-idempotent POST received in 0-RTT early data -> auto-rejected with 425 Too Early
        let server_c = pair.server.clone();
        let srv_post = tokio::spawn(async move {
            let mut stream = server_c.accept_request_stream().await.unwrap();
            let req = match stream.recv_frame().await.unwrap().unwrap() {
                QuinnH3StreamFrame::RequestHeaders(r) => r,
                other => panic!("expected request headers, got {other:?}"),
            };
            let decision = stream.reject_if_too_early(&req, true, &policy).await.unwrap();
            assert!(matches!(decision, EarlyDataDecision::RejectTooEarly(_)));
        });

        let mut c_post = pair.client.open_request_stream().await.unwrap();
        let post_headers: &[(&[u8], &[u8])] = &[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"example.com"), (b":path", b"/submit"), (b"early-data", b"1")];
        c_post.send_request(post_headers, true).await.unwrap();
        match c_post.recv_frame().await.unwrap().unwrap() {
            QuinnH3StreamFrame::ResponseHeaders(resp) => assert_eq!(resp.status, 425),
            other => panic!("expected 425 Too Early response, got {other:?}"),
        }
        srv_post.await.unwrap();

        // 2. Safe GET received in 0-RTT early data -> allowed and answered with 200 OK
        let server_c2 = pair.server.clone();
        let srv_get = tokio::spawn(async move {
            let mut stream = server_c2.accept_request_stream().await.unwrap();
            let req = match stream.recv_frame().await.unwrap().unwrap() {
                QuinnH3StreamFrame::RequestHeaders(r) => r,
                other => panic!("expected request headers, got {other:?}"),
            };
            let decision = stream.reject_if_too_early(&req, true, &policy).await.unwrap();
            assert_eq!(decision, EarlyDataDecision::AllowAndForwardHeader);
            stream.send_response(&[(b":status", b"200")], true).await.unwrap();
        });

        let mut c_get = pair.client.open_request_stream().await.unwrap();
        let get_headers: &[(&[u8], &[u8])] = &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"example.com"), (b":path", b"/health")];
        c_get.send_request(get_headers, true).await.unwrap();
        match c_get.recv_frame().await.unwrap().unwrap() {
            QuinnH3StreamFrame::ResponseHeaders(resp) => assert_eq!(resp.status, 200),
            other => panic!("expected 200 OK response, got {other:?}"),
        }
        srv_get.await.unwrap();

        // 3. 0-RTT completion acceptance and rejection state transitions
        pair.client.complete_0rtt(true).await.unwrap();
        pair.client.complete_0rtt(false).await.unwrap();

        pair.close_and_join().await;
    }
}
