use marbhttp_header_secure::transcode::{is_compressible_content_type, negotiate_transcoding, TranscodeAction, TranscodeEncoding, TranscodeError, TranscodeGuardReason, TranscodePolicy, TranscodeRequest};

#[test]
fn transcode_policy_no_transform_and_partial_content_guards() {
    let policy = TranscodePolicy::new();
    let base = TranscodeRequest::new().with_status_code(200).with_accept_encoding(b"zstd, br, gzip").with_content_type(b"application/json; charset=utf-8").with_content_length(4096);

    // Baseline: encodes identity -> zstd
    let ok = negotiate_transcoding(&base, &policy).unwrap();
    assert_eq!(ok.action, TranscodeAction::Encode(TranscodeEncoding::Zstd));
    assert_eq!(ok.headers.content_encoding, Some("zstd"));
    assert!(ok.headers.add_vary_accept_encoding);
    assert!(ok.headers.remove_content_length);
    assert!(ok.headers.remove_accept_ranges);
    assert!(!ok.headers.weaken_etag);
    assert!(!ok.headers.strip_integrity_digests);

    // Request Cache-Control: no-transform -> PassThrough(NoTransform)
    let req_nt = base.with_req_cache_control(b"max-age=0, No-Transform");
    let p_req_nt = negotiate_transcoding(&req_nt, &policy).unwrap();
    assert!(p_req_nt.is_pass_through());
    assert_eq!(p_req_nt.guard_reason(), Some(TranscodeGuardReason::NoTransform));
    assert!(!p_req_nt.headers.remove_content_length);

    // Response Cache-Control: no-transform -> PassThrough(NoTransform)
    let resp_nt = base.with_resp_cache_control(b"public, no-transform, max-age=60");
    let p_resp_nt = negotiate_transcoding(&resp_nt, &policy).unwrap();
    assert_eq!(p_resp_nt.guard_reason(), Some(TranscodeGuardReason::NoTransform));

    // Quoted "no-transform" parameter value must NOT falsely trigger no-transform
    let quoted = base.with_resp_cache_control(b"public, ext=\"no-transform\"");
    assert_eq!(negotiate_transcoding(&quoted, &policy).unwrap().action, TranscodeAction::Encode(TranscodeEncoding::Zstd));

    // 206 Partial Content -> PassThrough(PartialContent)
    let partial_status = base.with_status_code(206);
    let p_206 = negotiate_transcoding(&partial_status, &policy).unwrap();
    assert!(p_206.is_pass_through());
    assert_eq!(p_206.guard_reason(), Some(TranscodeGuardReason::PartialContent));

    // Content-Range header -> PassThrough(PartialContent)
    let with_range = base.with_content_range(b"bytes 0-1023/4096");
    let p_range = negotiate_transcoding(&with_range, &policy).unwrap();
    assert_eq!(p_range.guard_reason(), Some(TranscodeGuardReason::PartialContent));
}

#[test]
fn transcode_policy_strong_etag_and_integrity_digest_guards() {
    let base = TranscodeRequest::new().with_status_code(200).with_accept_encoding(b"br, gzip").with_content_type(b"text/html").with_content_length(8192);

    // Strong ETag blocked when allow_weaken_strong_etag == false
    let strict_etag = TranscodePolicy::new().with_allow_weaken_strong_etag(false);
    let req_strong = base.with_etag(b"\"abc123\"");
    let blocked = negotiate_transcoding(&req_strong, &strict_etag).unwrap();
    assert!(blocked.is_pass_through());
    assert_eq!(blocked.guard_reason(), Some(TranscodeGuardReason::StrongETagPreserved));

    // Weak ETag is still allowed even when allow_weaken_strong_etag == false
    let req_weak = base.with_etag(b"W/\"abc123\"");
    let allowed_weak = negotiate_transcoding(&req_weak, &strict_etag).unwrap();
    assert_eq!(allowed_weak.action, TranscodeAction::Encode(TranscodeEncoding::Brotli));
    assert!(!allowed_weak.headers.weaken_etag);

    // Strong ETag allowed when allow_weaken_strong_etag == true -> sets weaken_etag = true
    let allow_weaken = TranscodePolicy::new().with_allow_weaken_strong_etag(true);
    let allowed_strong = negotiate_transcoding(&req_strong, &allow_weaken).unwrap();
    assert_eq!(allowed_strong.action, TranscodeAction::Encode(TranscodeEncoding::Brotli));
    assert!(allowed_strong.headers.weaken_etag);

    // Invalid ETag syntax rejected
    let bad_etag = base.with_etag(b"unquoted-etag");
    assert_eq!(negotiate_transcoding(&bad_etag, &allow_weaken), Err(TranscodeError::InvalidETag));

    // Integrity digest protected by default (allow_strip_integrity_digests == false)
    let req_digest = base.with_integrity_digest(true);
    let blocked_digest = negotiate_transcoding(&req_digest, &TranscodePolicy::new()).unwrap();
    assert!(blocked_digest.is_pass_through());
    assert_eq!(blocked_digest.guard_reason(), Some(TranscodeGuardReason::IntegrityDigestProtected));

    // Allowed when allow_strip_integrity_digests == true -> sets strip_integrity_digests = true
    let allow_strip = TranscodePolicy::new().with_allow_strip_integrity_digests(true);
    let stripped = negotiate_transcoding(&req_digest, &allow_strip).unwrap();
    assert_eq!(stripped.action, TranscodeAction::Encode(TranscodeEncoding::Brotli));
    assert!(stripped.headers.strip_integrity_digests);
}

#[test]
fn transcode_policy_stacked_encodings_and_rfc9842_dictionary_guards() {
    let policy = TranscodePolicy::new();
    let base = TranscodeRequest::new().with_status_code(200).with_accept_encoding(b"zstd, br, gzip").with_content_type(b"application/javascript").with_content_length(8192);

    // Stacked Content-Encoding: gzip, br -> PassThrough(StackedContentEncoding)
    let stacked = base.with_content_encoding(b"gzip, br");
    let p_stacked = negotiate_transcoding(&stacked, &policy).unwrap();
    assert_eq!(p_stacked.action, TranscodeAction::PassThrough { encoding: None, guard: Some(TranscodeGuardReason::StackedContentEncoding) });

    // RFC 9842 dcz / dcb origin responses -> PassThrough(CompressionDictionaryTransport)
    let dcz = base.with_content_encoding(b"dcz");
    assert_eq!(negotiate_transcoding(&dcz, &policy).unwrap().action, TranscodeAction::PassThrough { encoding: Some(TranscodeEncoding::Dcz), guard: Some(TranscodeGuardReason::CompressionDictionaryTransport) });
    let dcb = base.with_content_encoding(b"DCB");
    assert_eq!(negotiate_transcoding(&dcb, &policy).unwrap().action, TranscodeAction::PassThrough { encoding: Some(TranscodeEncoding::Dcb), guard: Some(TranscodeGuardReason::CompressionDictionaryTransport) });

    // Stacked list containing dcz -> CompressionDictionaryTransport
    let stacked_dict = base.with_content_encoding(b"br, dcz");
    assert_eq!(negotiate_transcoding(&stacked_dict, &policy).unwrap().guard_reason(), Some(TranscodeGuardReason::CompressionDictionaryTransport));

    // Request carrying Available-Dictionary -> CompressionDictionaryTransport when disabled
    let avail_dict = base.with_available_dictionary(b":AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=:");
    assert_eq!(negotiate_transcoding(&avail_dict, &policy).unwrap().guard_reason(), Some(TranscodeGuardReason::CompressionDictionaryTransport));

    // Client advertising dcb/dcz alongside gzip without dictionary transcoding selects gzip
    let dict_accept = base.with_accept_encoding(b"dcb, dcz, gzip;q=0.8");
    assert_eq!(negotiate_transcoding(&dict_accept, &policy).unwrap().action, TranscodeAction::Encode(TranscodeEncoding::Gzip));

    // Single-layer transcode (x-gzip -> zstd) and decode (br -> identity)
    let reencode = base.with_content_encoding(b"x-gzip").with_accept_encoding(b"zstd, identity;q=0.1");
    assert_eq!(negotiate_transcoding(&reencode, &policy).unwrap().action, TranscodeAction::Transcode { from: TranscodeEncoding::Gzip, to: TranscodeEncoding::Zstd });
    let decode = base.with_content_encoding(b"br").with_accept_encoding(b"identity");
    assert_eq!(negotiate_transcoding(&decode, &policy).unwrap().action, TranscodeAction::Decode(TranscodeEncoding::Brotli));

    // TooSmall, IncompressibleContentType, and malformed Accept-Encoding
    let tiny = base.with_content_length(128);
    assert_eq!(negotiate_transcoding(&tiny, &policy).unwrap().guard_reason(), Some(TranscodeGuardReason::TooSmall));
    let jpeg = base.with_content_type(b"image/jpeg");
    assert_eq!(negotiate_transcoding(&jpeg, &policy).unwrap().guard_reason(), Some(TranscodeGuardReason::IncompressibleContentType));
    assert!(is_compressible_content_type(b"image/svg+xml"));
    assert!(!is_compressible_content_type(b"video/mp4"));
    assert_eq!(negotiate_transcoding(&base.with_accept_encoding(b"gzip;q=1.5"), &policy), Err(TranscodeError::InvalidAcceptEncoding));
    assert_eq!(negotiate_transcoding(&base.with_content_encoding(b"x-custom"), &policy), Err(TranscodeError::UnsupportedEncoding));
}

#[cfg(feature = "alloc")]
mod alloc_wave112d {
    extern crate alloc;

    use marbhttp_header_secure::{
        origin::encode_payload_into,
        transcode::{negotiate_transcoding_headers, TranscodeAction, TranscodeEncoding, TranscodeGuardReason, TranscodePolicy},
        AcquireOutcome, AltSvcCache, AltSvcCacheConfig, AltSvcPoolDecision, ConnectionPool, DialFinishOutcome, DialOutcome, HeaderMap, KnownHeader, MuxAcquireOutcome, OriginKey, OriginKeyRef, PoolConfig, PoolError,
        PoolKey, PoolKeyRef, SliceSink,
    };

    #[test]
    fn transcode_headers_wrapper_enforces_multiline_and_all_digest_headers() {
        let policy = TranscodePolicy::new();
        let mut req = HeaderMap::new();
        req.insert(KnownHeader::AcceptEncoding, b"zstd, br, gzip").unwrap();

        // Multi-line Cache-Control: no-transform on response
        let mut resp = HeaderMap::new();
        resp.insert(KnownHeader::ContentType, b"application/json").unwrap();
        resp.insert(KnownHeader::ContentLength, b"4096").unwrap();
        resp.append(KnownHeader::CacheControl, b"public").unwrap();
        resp.append(KnownHeader::CacheControl, b"no-transform").unwrap();
        assert_eq!(negotiate_transcoding_headers(Some(200), Some(&req), &resp, &policy).unwrap().guard_reason(), Some(TranscodeGuardReason::NoTransform));

        // Multi-line stacked Content-Encoding
        let mut stacked = HeaderMap::new();
        stacked.insert(KnownHeader::ContentType, b"text/plain").unwrap();
        stacked.append(KnownHeader::ContentEncoding, b"gzip").unwrap();
        stacked.append(KnownHeader::ContentEncoding, b"br").unwrap();
        assert_eq!(negotiate_transcoding_headers(Some(200), Some(&req), &stacked, &policy).unwrap().guard_reason(), Some(TranscodeGuardReason::StackedContentEncoding));

        // All 5 integrity digest headers block transcoding when allow_strip_integrity_digests == false
        for digest_name in [b"digest".as_slice(), b"repr-digest", b"content-digest", b"content-md5", b"unencoded-digest"] {
            let mut r = HeaderMap::new();
            r.insert(KnownHeader::ContentType, b"application/json").unwrap();
            r.insert(KnownHeader::ContentLength, b"4096").unwrap();
            r.insert(digest_name, b"sha-256=:AAAA:").unwrap();
            let plan = negotiate_transcoding_headers(Some(200), Some(&req), &r, &policy).unwrap();
            assert_eq!(plan.guard_reason(), Some(TranscodeGuardReason::IntegrityDigestProtected), "digest header {digest_name:?} must be guarded");
        }

        // Request Available-Dictionary header blocks transcoding by default
        let mut req_dict = HeaderMap::new();
        req_dict.insert(KnownHeader::AcceptEncoding, b"dcz, zstd").unwrap();
        req_dict.insert(b"available-dictionary".as_slice(), b":AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=:").unwrap();
        let mut plain_resp = HeaderMap::new();
        plain_resp.insert(KnownHeader::ContentType, b"application/json").unwrap();
        plain_resp.insert(KnownHeader::ContentLength, b"4096").unwrap();
        assert_eq!(negotiate_transcoding_headers(Some(200), Some(&req_dict), &plain_resp, &policy).unwrap().guard_reason(), Some(TranscodeGuardReason::CompressionDictionaryTransport));

        // Normal clean headers negotiate Encode(Zstd)
        assert_eq!(negotiate_transcoding_headers(Some(200), Some(&req), &plain_resp, &policy).unwrap().action, TranscodeAction::Encode(TranscodeEncoding::Zstd));
    }

    #[test]
    fn altsvc_cache_o1_intrusive_eviction_refresh_and_zero_alloc_ref_lookup() {
        let mut cache = AltSvcCache::new(AltSvcCacheConfig::new().with_max_origins(3).with_default_max_age_secs(300));
        let o1 = OriginKey::new(b"https", b"one.example", 443);
        let o2 = OriginKey::new(b"https", b"two.example", 443);
        let o3 = OriginKey::new(b"https", b"three.example", 443);
        let o4 = OriginKey::new(b"https", b"four.example", 443);

        cache.ingest_header(&o1, b"h3=\":443\"; ma=300", 100).unwrap();
        cache.ingest_header(&o2, b"h3=\":443\"; ma=300", 101).unwrap();
        cache.ingest_header(&o3, b"h3=\":443\"; ma=300", 102).unwrap();

        // Refresh o1 -> moves o1 to tail, so o2 is now the oldest!
        cache.ingest_header(&o1, b"h3=\":8443\"; ma=300", 103).unwrap();

        // Ingesting o4 evicts o2 (oldest), keeping o1, o3, o4
        cache.ingest_header(&o4, b"h3=\":443\"; ma=300", 104).unwrap();
        assert_eq!(cache.origin_count(), 3);
        assert!(cache.lookup(&o2, 105).is_empty());
        assert_eq!(cache.lookup_ref(OriginKeyRef::new(b"HTTPS", b"ONE.EXAMPLE", 443), 105)[0].port, 8443);
        assert_eq!(cache.best_alternative_ref(OriginKeyRef::new(b"https", b"THREE.example", 443), &[b"h3"], 105).unwrap().port, 443);
        assert_eq!(cache.lookup(&o4, 105).len(), 1);

        // Stress O(1) eviction and freelist slot reuse across 64 distinct origins
        for i in 0..64usize {
            let host = alloc::format!("host-{i}.example");
            let ok = OriginKey::new(b"https", host.as_bytes(), 443);
            cache.ingest_header(&ok, b"h3=\":443\"; ma=300", 200 + i as u64).unwrap();
            assert!(cache.origin_count() <= 3);
        }
        assert_eq!(cache.origin_count(), 3);
        assert!(cache.lookup_ref(OriginKeyRef::new(b"https", b"host-61.example", 443), 300).len() == 1);
        assert!(cache.lookup_ref(OriginKeyRef::new(b"https", b"host-63.example", 443), 300).len() == 1);
        assert!(cache.lookup_ref(OriginKeyRef::new(b"https", b"host-60.example", 443), 300).is_empty());
    }

    #[test]
    fn pool_borrowed_ref_lookups_and_case_insensitive_parity() {
        let mut pool: ConnectionPool<u32> = ConnectionPool::new(PoolConfig::new());
        let origin = OriginKey::new(b"https", b"api.example.com", 443);
        let ref_upper = PoolKeyRef::new(b"HTTPS", b"API.EXAMPLE.COM", 443);

        assert_eq!(pool.acquire(&origin, 10), Ok(AcquireOutcome::NeedNew));
        assert_eq!(pool.key_counts_ref(ref_upper), (0, 1));
        assert_eq!(pool.release_key_ref(ref_upper, 42, 11), None);
        assert_eq!(pool.origin_counts(&origin), (1, 0));

        // Reuse via borrowed ref key
        assert_eq!(pool.acquire_key_ref(ref_upper, 12), Ok(AcquireOutcome::Reused(42)));
        assert_eq!(pool.release(&origin, 42, 13), None);

        // Clear via borrowed ref key
        assert_eq!(pool.clear_key_ref(ref_upper), alloc::vec![42]);
        assert_eq!(pool.stats().origins, 0);

        // Discard via borrowed ref key
        assert_eq!(pool.acquire_key_ref(ref_upper, 14), Ok(AcquireOutcome::NeedNew));
        pool.discard_key_ref(ref_upper);
        assert_eq!(pool.stats().origins, 0);
    }

    #[test]
    fn pool_dial_coalescing_and_bounded_max_total_mux_o1_idle_eviction() {
        let mut pool: ConnectionPool<&'static str> = ConnectionPool::new(PoolConfig::new().with_max_total_mux(2).with_idle_timeout_secs(50));
        let k1 = PoolKey::new(b"https", b"a.example.com", 443).with_alpn(b"h2");
        let k2 = PoolKey::new(b"https", b"b.example.com", 443).with_alpn(b"h2");
        let k3 = PoolKey::new(b"https", b"c.example.com", 443).with_alpn(b"h2");

        // In-flight dial coalescing: first caller starts dial, next two join in-flight
        assert_eq!(pool.begin_dial(&k1), Ok(DialOutcome::StartDial));
        assert!(pool.is_dial_in_flight(&k1));
        assert_eq!(pool.begin_dial(&k1), Ok(DialOutcome::JoinInFlight { waiters: 1 }));
        assert_eq!(pool.begin_dial(&k1), Ok(DialOutcome::JoinInFlight { waiters: 2 }));
        assert_eq!(pool.dial_waiters(&k1), 2);
        assert_eq!(pool.mux_stats().pending_mux_dials, 1);

        // Finish dial: registers mux conn, clears dial_in_flight, reports 2 waiters
        let fin1: DialFinishOutcome<&'static str> = pool.finish_dial(&k1, "mux-1", 10, 0, 100).unwrap();
        assert_eq!(fin1.waiters_notified, 2);
        assert_eq!(fin1.evicted_idle, None);
        assert!(!pool.is_dial_in_flight(&k1));
        assert_eq!(pool.dial_waiters(&k1), 0);

        // Cancel dial returns waiter count and cleans up empty bucket
        assert_eq!(pool.begin_dial(&k2), Ok(DialOutcome::StartDial));
        assert_eq!(pool.begin_dial(&k2), Ok(DialOutcome::JoinInFlight { waiters: 1 }));
        assert_eq!(pool.cancel_dial(&k2), 1);
        assert!(!pool.is_dial_in_flight(&k2));
        assert_eq!(pool.mux_stats().pending_mux_dials, 0);

        // Register second idle mux conn at t=110 (pool now at max_total_mux == 2)
        let (id2, ev2) = pool.register_mux_conn_evicting(&k2, "mux-2", 10, 0, 110).unwrap();
        assert_eq!(ev2, None);
        assert_eq!(pool.mux_stats().mux_connections, 2);

        // Registering a 3rd evicts oldest idle ("mux-1" at t=100) in O(1)
        let (id3, ev3) = pool.register_mux_conn_evicting(&k3, "mux-3", 10, 1, 120).unwrap();
        assert_eq!(ev3, Some("mux-1"));
        assert_eq!(pool.mux_stats().mux_connections, 2);
        assert_eq!(pool.mux_conn(fin1.id), None);

        // Checkout stream on id2 so BOTH id2 and id3 are now active -> registering another fails with Err(conn)
        assert_eq!(pool.acquire_mux_stream(&k2, 125), Ok(MuxAcquireOutcome::Reused { id: id2, active_streams: 1, max_streams: 10 }));
        assert_eq!(pool.register_mux_conn_evicting(&k1, "mux-rejected", 10, 1, 126), Err("mux-rejected"));

        // Release both to idle at t=130 and t=140, then verify bounded expired mux eviction
        let _ = pool.release_mux_stream(id2, 130);
        let _ = pool.release_mux_stream(id3, 140);
        assert_eq!(pool.evict_expired_mux_bounded(185, 1), alloc::vec!["mux-2"]);
        assert_eq!(pool.mux_stats().mux_connections, 1);
        assert_eq!(pool.evict_expired_mux_bounded(185, 5), alloc::vec!["mux-3"; 0]);
        assert_eq!(pool.evict_expired_mux_bounded(190, 5), alloc::vec!["mux-3"]);
        assert_eq!(pool.mux_stats().mux_connections, 0);

        // begin_dial rejects once pool starts draining
        assert!(pool.start_drain().is_empty());
        assert_eq!(pool.begin_dial(&k1), Err(PoolError::Draining));
    }

    #[test]
    fn altsvc_upgrade_from_active_h2_and_rfc8336_origin_suppression() {
        let mut pool: ConnectionPool<&'static str> = ConnectionPool::new(PoolConfig::new());
        let mut alt_svc = AltSvcCache::new(AltSvcCacheConfig::new().with_initial_broken_backoff_secs(60));

        let origin_a = OriginKey::new(b"https", b"a.example.com", 443);
        let origin_b = OriginKey::new(b"https", b"b.example.com", 443);
        let h2_a = PoolKey::from_origin(origin_a.clone()).with_alpn(b"h2");

        // 1. Active HTTP/2 connection exists for origin_a
        let h2_id = pool.register_mux_conn(&h2_a, "h2-conn", 100, 1, 1000).unwrap();
        assert_eq!(pool.is_mux_origin_set_initialized(h2_id), Some(false));
        assert!(pool.is_mux_authoritative_for(h2_id, &origin_a));

        // 2. Server advertises Alt-Svc: h3=":443" -> select_and_acquire_mux upgrades from active H2 to H3!
        alt_svc.ingest_header(&origin_a, b"h3=\":443\"; ma=3600", 1001).unwrap();
        let dec_up = pool.select_and_acquire_mux(&h2_a, &alt_svc, &[b"h3", b"h2"], 1002).unwrap();
        let h3_key = match dec_up {
            AltSvcPoolDecision::AltSvcNeedNew { target_key } => target_key,
            other => panic!("expected AltSvcNeedNew upgrade to h3, got {other:?}"),
        };
        assert_eq!(h3_key.alpn(), Some(b"h3".as_slice()));

        // If H3 fails, report_alt_svc_failure marks H3 broken and next selection reuses active H2
        let _ = pool.report_alt_svc_failure(&origin_a, &h3_key, &mut alt_svc, 1003);
        assert_eq!(pool.select_and_acquire_mux(&h2_a, &alt_svc, &[b"h3", b"h2"], 1004), Ok(AltSvcPoolDecision::OriginReused { id: h2_id, active_streams: 2, max_streams: 100 }));

        // Once H3 cools down and succeeds, H3 is reused directly
        let dec_h3_retry = pool.select_and_acquire_mux(&h2_a, &alt_svc, &[b"h3", b"h2"], 1100).unwrap();
        assert!(matches!(dec_h3_retry, AltSvcPoolDecision::AltSvcNeedNew { .. }));
        let h3_id = pool.register_mux_conn(&h3_key, "h3-conn", 100, 1, 1100).unwrap();
        assert_eq!(pool.select_and_acquire_mux(&h2_a, &alt_svc, &[b"h3", b"h2"], 1101), Ok(AltSvcPoolDecision::AltSvcReused { id: h3_id, target_key: h3_key.clone(), active_streams: 2, max_streams: 100 }));

        // 3. RFC 8336 ORIGIN frame suppression: empty ORIGIN frame suppresses h2_id's own origin_a!
        assert_eq!(pool.register_coalesced_origin_frame(h2_id, b""), Ok(0));
        assert_eq!(pool.is_mux_origin_set_initialized(h2_id), Some(true));
        assert!(!pool.is_mux_authoritative_for(h2_id, &origin_a));

        // With no Alt-Svc (empty cache), requesting h2_a MUST NOT reuse suppressed h2_id
        let empty_alt = AltSvcCache::new(AltSvcCacheConfig::new());
        assert_eq!(pool.select_and_acquire_mux(&h2_a, &empty_alt, &[b"h2"], 1102), Ok(AltSvcPoolDecision::OriginNeedNew { target_key: h2_a.clone() }));
        pool.discard_mux_dial(&h2_a);

        // 4. Explicit ORIGIN frame listing only origin_b: origin_a remains suppressed, origin_b coalesces!
        let mut buf = [0u8; 64];
        let mut sink = SliceSink::new(&mut buf);
        let n = encode_payload_into(&[b"https://b.example.com"], &mut sink).unwrap();
        assert_eq!(pool.register_coalesced_origin_frame(h2_id, &buf[..n]), Ok(1));
        assert!(!pool.is_mux_authoritative_for(h2_id, &origin_a));
        assert!(pool.is_mux_authoritative_for(h2_id, &origin_b));

        let h2_b = PoolKey::from_origin(origin_b).with_alpn(b"h2");
        assert_eq!(pool.select_and_acquire_mux(&h2_b, &empty_alt, &[b"h2"], 1103), Ok(AltSvcPoolDecision::Coalesced { id: h2_id, via_key: h2_a, active_streams: 3, max_streams: 100 }));
    }
}
