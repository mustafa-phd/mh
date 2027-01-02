extern crate alloc;

use crate::common::enc_with;
use alloc::{format, vec::Vec};
use marbhttp_header_secure::{
    origin::{encode_payload_into, OriginPayloadError},
    AcquireOutcome, AltSvcCache, AltSvcCacheConfig, AltSvcPoolDecision, ConnectionPool, DialFinishOutcome, DialOutcome, MuxAcquireOutcome, MuxConnState, MuxReleaseOutcome, OriginKey, OriginKeyRef, PoolConfig, PoolError,
    PoolKey, PoolKeyRef, ReuseOrder,
};

fn append_origin_entry(frame: &mut Vec<u8>, origin: &[u8]) {
    frame.extend_from_slice(&(origin.len() as u16).to_be_bytes());
    frame.extend_from_slice(origin);
}

#[test]
fn altsvc_cache_ttl_clear_persist_and_broken_backoff() {
    let origin = OriginKey::new(b"HTTPS", b"Example.COM", 443);
    assert_eq!((origin.scheme(), origin.host(), origin.port()), (b"https".as_slice(), b"example.com".as_slice(), 443));

    let cfg =
        AltSvcCacheConfig::new().with_max_origins(2).with_max_alternatives_per_origin(3).with_default_max_age_secs(100).with_max_max_age_secs(500).with_initial_broken_backoff_secs(30).with_max_broken_backoff_secs(120);
    let mut cache = AltSvcCache::new(cfg);

    // Ingest with mixed ma (omitted -> 100, capped -> 500, persist=1)
    cache.ingest_header(&origin, b"h3=\":443\"; ma=9999; persist=1, h2=\"alt.example.com:8443\"", 1000).unwrap();
    let alts = cache.lookup(&origin, 1000);
    assert_eq!(alts.len(), 2);
    assert_eq!((alts[0].protocol_id.as_ref(), alts[0].port, alts[0].expires_at, alts[0].persist), (b"h3".as_slice(), 443, 1500, true));
    assert_eq!((alts[1].protocol_id.as_ref(), alts[1].effective_host(origin.host()), alts[1].port, alts[1].expires_at, alts[1].persist), (b"h2".as_slice(), b"alt.example.com".as_slice(), 8443, 1100, false));

    // Preferred protocol selection
    let best = cache.best_alternative(&origin, &[b"h3", b"h2"], 1000).unwrap();
    assert_eq!(best.protocol_id.as_ref(), b"h3");

    // Broken H3 exponential backoff: 30s -> 60s -> 120s (capped)
    assert_eq!(cache.mark_h3_broken(&origin, 1010), 1040);
    assert!(cache.is_h3_broken(&origin, 1039));
    assert!(!cache.is_h3_broken(&origin, 1040));
    // While H3 is broken, best_alternative falls back to H2
    let fallback = cache.best_alternative(&origin, &[b"h3", b"h2"], 1020).unwrap();
    assert_eq!(fallback.protocol_id.as_ref(), b"h2");

    assert_eq!(cache.mark_h3_broken(&origin, 1040), 1100);
    assert_eq!(cache.mark_h3_broken(&origin, 1100), 1220);
    assert_eq!(cache.mark_h3_broken(&origin, 1220), 1340); // capped at 120s
    cache.mark_h3_healthy(&origin);
    assert!(!cache.is_h3_broken(&origin, 1220));

    // Specific broken alternative tracking + mark_healthy
    assert_eq!(cache.mark_broken(&origin, b"h2", Some(b"ALT.EXAMPLE.COM"), 8443, 1020), 1050);
    assert!(cache.is_broken(&origin, b"h2", Some(b"alt.example.com"), 8443, 1049));
    assert_eq!(cache.lookup(&origin, 1030).len(), 1);
    cache.mark_healthy(&origin, b"h2", Some(b"alt.example.com"), 8443);
    assert_eq!(cache.lookup(&origin, 1030).len(), 2);

    // Network change drops non-persist entries and keeps persist=1 entries
    cache.on_network_change();
    let after_net = cache.lookup(&origin, 1030);
    assert_eq!(after_net.len(), 1);
    assert_eq!(after_net[0].protocol_id.as_ref(), b"h3");

    // Expiration & prune_expired
    assert!(cache.lookup(&origin, 1500).is_empty());
    assert_eq!(cache.prune_expired(1500), 1);
    assert_eq!(cache.origin_count(), 0);

    // max_origins bound evicts oldest origin
    let o1 = OriginKey::new(b"https", b"a.example", 443);
    let o2 = OriginKey::new(b"https", b"b.example", 443);
    let o3 = OriginKey::new(b"https", b"c.example", 443);
    cache.ingest_header(&o1, b"h3=\":443\"; ma=300", 2000).unwrap();
    cache.ingest_header(&o2, b"h3=\":443\"; ma=300", 2001).unwrap();
    cache.ingest_header(&o3, b"h3=\":443\"; ma=300", 2002).unwrap();
    assert_eq!(cache.origin_count(), 2);
    assert!(cache.lookup(&o1, 2002).is_empty());
    assert_eq!(cache.lookup(&o2, 2002).len(), 1);
    assert_eq!(cache.lookup(&o3, 2002).len(), 1);

    // Alt-Svc: clear removes origin entries
    cache.ingest_header(&o2, b"clear", 2003).unwrap();
    assert!(cache.lookup(&o2, 2003).is_empty());
    assert_eq!(cache.origin_count(), 1);

    // ma=0 is treated as immediately expired and clears origin
    cache.ingest_header(&o3, b"h3=\":443\"; ma=0", 2004).unwrap();
    assert!(cache.lookup(&o3, 2004).is_empty());
    assert_eq!(cache.origin_count(), 0);
}

#[test]
fn connection_pool_lifo_fifo_limits_ttl_and_graceful_drain() {
    let o1 = OriginKey::new(b"https", b"api.example.com", 443);
    let o2 = OriginKey::new(b"https", b"cdn.example.com", 443);

    // LIFO pool with tight per-origin & global limits
    let mut lifo: ConnectionPool<u32> =
        ConnectionPool::new(PoolConfig::new().with_max_idle_per_origin(2).with_max_active_per_origin(2).with_max_total_idle(3).with_idle_timeout_secs(30).with_reuse_order(ReuseOrder::Lifo));

    assert_eq!(lifo.acquire(&o1, 100), Ok(AcquireOutcome::NeedNew));
    assert_eq!(lifo.acquire(&o1, 100), Ok(AcquireOutcome::NeedNew));
    assert_eq!(lifo.acquire(&o1, 100), Err(PoolError::OriginLimitReached));
    assert_eq!(lifo.origin_counts(&o1), (0, 2));

    assert_eq!(lifo.release(&o1, 10, 101), None);
    assert_eq!(lifo.release(&o1, 20, 102), None);
    assert_eq!(lifo.origin_counts(&o1), (2, 0));

    // LIFO pops 20 before 10
    assert_eq!(lifo.acquire(&o1, 105), Ok(AcquireOutcome::Reused(20)));
    assert_eq!(lifo.acquire(&o1, 105), Ok(AcquireOutcome::Reused(10)));

    // Releasing more than max_idle_per_origin evicts oldest
    assert_eq!(lifo.release(&o1, 10, 110), None);
    assert_eq!(lifo.release(&o1, 20, 111), None);
    assert_eq!(lifo.acquire(&o2, 112), Ok(AcquireOutcome::NeedNew));
    assert_eq!(lifo.acquire(&o2, 112), Ok(AcquireOutcome::NeedNew));
    assert_eq!(lifo.release(&o2, 30, 113), None);
    // Global max_total_idle is 3 -> releasing 40 evicts globally oldest idle (10 from o1)
    assert_eq!(lifo.release(&o2, 40, 114), Some(10));
    assert_eq!(lifo.stats().total_idle, 3);

    // Idle TTL eviction
    let expired = lifo.evict_expired(142); // 111 + 30 = 141 <= 142 (20 expired), 113+30=143 (30 fresh)
    assert_eq!(expired, alloc::vec![20]);
    assert_eq!(lifo.stats().total_idle, 2);

    // FIFO reuse order
    let mut fifo: ConnectionPool<u32> = ConnectionPool::new(PoolConfig::new().with_reuse_order(ReuseOrder::Fifo).with_idle_timeout_secs(60));
    assert_eq!(fifo.acquire(&o1, 10), Ok(AcquireOutcome::NeedNew));
    assert_eq!(fifo.acquire(&o1, 10), Ok(AcquireOutcome::NeedNew));
    assert_eq!(fifo.release(&o1, 1, 11), None);
    assert_eq!(fifo.release(&o1, 2, 12), None);
    assert_eq!(fifo.acquire(&o1, 13), Ok(AcquireOutcome::Reused(1)));
    assert_eq!(fifo.acquire(&o1, 13), Ok(AcquireOutcome::Reused(2)));

    // Discard releases active slot without pooling
    fifo.discard(&o1);
    assert_eq!(fifo.origin_counts(&o1), (0, 1));

    // Graceful drain
    let drained_idle = fifo.start_drain();
    assert!(drained_idle.is_empty());
    assert!(!fifo.is_drained());
    assert_eq!(fifo.acquire(&o1, 20), Err(PoolError::Draining));
    // Releasing remaining active connection during drain returns Some(conn) and finishes drain
    assert_eq!(fifo.release(&o1, 2, 21), Some(2));
    assert!(fifo.is_drained());
    assert_eq!(fifo.stats().origins, 0);
}

#[test]
fn altsvc_broken_sets_are_bounded_and_prune_expired() {
    let cfg = AltSvcCacheConfig::new().with_max_origins(8).with_max_alternatives_per_origin(4);
    let mut cache = AltSvcCache::new(cfg);
    let origin = OriginKey::new(b"https", b"example.com", 443);

    // Flood broken_alts with 200 distinct endpoints at t=100; cache must stay bounded
    for i in 0..200u16 {
        cache.mark_broken(&origin, b"h3", Some(b"alt.example.com"), 443 + i, 100);
    }
    // Flood broken_h3_origins with 200 distinct origins
    for i in 0..200u16 {
        let host = format!("host{i}.example.com");
        let k = OriginKey::new(b"https", host.as_bytes(), 443);
        cache.mark_h3_broken(&k, 100);
    }
    // Most recently inserted entry is retained
    assert!(cache.is_broken(&origin, b"h3", Some(b"alt.example.com"), 443 + 199, 101));
    assert!(cache.is_h3_broken(&OriginKey::new(b"https", b"host199.example.com", 443), 101));
    // Oldest entries were evicted to enforce the cap
    assert!(!cache.is_broken(&origin, b"h3", Some(b"alt.example.com"), 443, 101));
    assert!(!cache.is_h3_broken(&OriginKey::new(b"https", b"host0.example.com", 443), 101));
}

#[test]
fn pool_key_isolates_security_and_proxy_contexts() {
    let mut pool: ConnectionPool<u32> = ConnectionPool::new(PoolConfig::new());
    let base = PoolKey::new(b"https", b"api.example.com", 443);
    let diff_sni = base.clone().with_sni(b"alt-sni.example.com");
    let diff_alpn = base.clone().with_alpn(b"h2");
    let diff_proxy = base.clone().with_proxy(b"http://proxy.corp:8080");
    let diff_tls = base.clone().with_tls_context_id(42);

    assert_eq!(pool.acquire_key(&base, 10), Ok(AcquireOutcome::NeedNew));
    assert_eq!(pool.release_key(&base, 100, 11), None);

    // None of the distinct security/proxy contexts may reuse `base`'s idle connection 100!
    for other in [&diff_sni, &diff_alpn, &diff_proxy, &diff_tls] {
        assert_eq!(pool.acquire_key(other, 12), Ok(AcquireOutcome::NeedNew));
        pool.discard_key(other);
    }

    // Exact matching context reuses 100
    assert_eq!(pool.acquire_key(&base, 13), Ok(AcquireOutcome::Reused(100)));
    pool.discard_key(&base);
    assert_eq!(pool.stats().origins, 0);
}

#[test]
fn multiplexed_h2_h3_stream_slots_settings_and_goaway_drain() {
    let mut pool: ConnectionPool<&'static str> = ConnectionPool::new(PoolConfig::new().with_max_active_per_origin(2).with_idle_timeout_secs(30));
    let key = PoolKey::new(b"https", b"mux.example.com", 443).with_alpn(b"h2");

    // First acquire reserves a dial slot
    assert_eq!(pool.acquire_mux_stream(&key, 100), Ok(MuxAcquireOutcome::NeedNew));
    assert_eq!(pool.mux_stats().pending_mux_dials, 1);

    // Register connection with max_streams = 2, initial_streams = 1
    let id1 = pool.register_mux_conn(&key, "h2-conn-1", 2, 1, 100).unwrap();
    assert_eq!(pool.mux_stats().pending_mux_dials, 0);
    assert_eq!(pool.mux_stats().mux_connections, 1);
    assert_eq!(pool.mux_conn(id1), Some(&"h2-conn-1"));
    assert_eq!(pool.mux_state(id1), Some(MuxConnState::Active));

    // Second stream reuses id1 (2/2)
    assert_eq!(pool.acquire_mux_stream(&key, 101), Ok(MuxAcquireOutcome::Reused { id: id1, active_streams: 2, max_streams: 2 }));

    // Third stream sees id1 full -> reserves dial for second mux connection
    assert_eq!(pool.acquire_mux_stream(&key, 101), Ok(MuxAcquireOutcome::NeedNew));
    let id2 = pool.register_mux_conn(&key, "h2-conn-2", 4, 1, 101).unwrap();

    // Peer increases id1's SETTINGS_MAX_CONCURRENT_STREAMS to 3
    assert!(pool.update_mux_max_streams(id1, 3));
    assert_eq!(pool.mux_stream_counts(id1), Some((2, 3)));

    // Least-loaded selection picks id2 (1 active) before id1 (2 active)
    assert_eq!(pool.acquire_mux_stream(&key, 102), Ok(MuxAcquireOutcome::Reused { id: id2, active_streams: 2, max_streams: 4 }));

    // GOAWAY on id1: stops routing new streams to id1 while its 2 active streams finish cleanly
    assert_eq!(pool.mark_mux_goaway(id1), None);
    assert_eq!(pool.mux_state(id1), Some(MuxConnState::Draining));
    assert_eq!(pool.mux_stats().draining_mux_connections, 1);

    // New acquisitions only route to id2, never id1
    assert_eq!(pool.acquire_mux_stream(&key, 103), Ok(MuxAcquireOutcome::Reused { id: id2, active_streams: 3, max_streams: 4 }));

    // Releasing first stream on draining id1 leaves it draining with 1 active
    assert_eq!(pool.release_mux_stream(id1, 104), MuxReleaseOutcome::StillActive { active_streams: 1 });
    // Releasing final stream on draining id1 removes & returns it for closure
    assert_eq!(pool.release_mux_stream(id1, 105), MuxReleaseOutcome::Drained("h2-conn-1"));
    assert_eq!(pool.mux_conn(id1), None);
    assert_eq!(pool.mux_stats().draining_mux_connections, 0);

    // Pool start_drain marks active id2 as draining and rejects new acquisitions
    assert!(pool.start_drain().is_empty());
    assert!(!pool.is_drained());
    assert_eq!(pool.acquire_mux_stream(&key, 106), Err(PoolError::Draining));
    assert_eq!(pool.release_mux_stream(id2, 107), MuxReleaseOutcome::StillActive { active_streams: 2 });
    assert_eq!(pool.release_mux_stream(id2, 107), MuxReleaseOutcome::StillActive { active_streams: 1 });
    assert_eq!(pool.release_mux_stream(id2, 107), MuxReleaseOutcome::Drained("h2-conn-2"));
    assert!(pool.is_drained());
}

#[test]
fn bounded_and_o1_amortized_idle_eviction_across_many_origins() {
    let mut pool: ConnectionPool<usize> = ConnectionPool::new(PoolConfig::new().with_max_idle_per_origin(2).with_max_total_idle(5).with_idle_timeout_secs(50));

    // Fill 5 distinct origins at timestamps 100..105
    for i in 0..5usize {
        let host = format!("o{i}.example.com");
        let o = OriginKey::new(b"https", host.as_bytes(), 443);
        assert_eq!(pool.acquire(&o, 100 + i as u64), Ok(AcquireOutcome::NeedNew));
        assert_eq!(pool.release(&o, i, 100 + i as u64), None);
    }
    assert_eq!(pool.stats().total_idle, 5);

    // Adding a 6th evicts globally oldest (conn 0 at t=100)
    let o5 = OriginKey::new(b"https", b"o5.example.com", 443);
    assert_eq!(pool.acquire(&o5, 105), Ok(AcquireOutcome::NeedNew));
    assert_eq!(pool.release(&o5, 5, 105), Some(0));
    assert_eq!(pool.stats().total_idle, 5);

    // Bounded eviction at t=153: entries at t=101, 102, 103 are expired (diff >= 50), 104 & 105 are fresh
    let batch1 = pool.evict_expired_bounded(153, 2);
    assert_eq!(batch1, alloc::vec![1, 2]);
    assert_eq!(pool.stats().total_idle, 3);
    let batch2 = pool.evict_expired_bounded(153, 10);
    assert_eq!(batch2, alloc::vec![3]);
    assert_eq!(pool.stats().total_idle, 2);
}

#[test]
fn altsvc_selection_backoff_and_origin_frame_coalescing() {
    let mut pool: ConnectionPool<&'static str> = ConnectionPool::new(PoolConfig::new());
    let mut alt_svc = AltSvcCache::new(AltSvcCacheConfig::new().with_initial_broken_backoff_secs(30));

    let origin_a = OriginKey::new(b"https", b"a.example.com", 443);
    let origin_b = OriginKey::new(b"https", b"b.example.com", 443);
    alt_svc.ingest_header(&origin_a, b"h3=\"edge.example.com:443\"; ma=3600, h2=\":8443\"; ma=3600", 1000).unwrap();

    let base_a = PoolKey::from_origin(origin_a.clone()).with_tls_context_id(7);
    // 1) Selects preferred h3 alternative, preserving origin SNI ("a.example.com") and tls_context_id(7)
    let dec1 = pool.select_and_acquire_mux(&base_a, &alt_svc, &[b"h3", b"h2"], 1001).unwrap();
    let h3_target = match dec1 {
        AltSvcPoolDecision::AltSvcNeedNew { target_key } => target_key,
        other => panic!("expected AltSvcNeedNew, got {other:?}"),
    };
    assert_eq!(h3_target.origin().host(), b"edge.example.com");
    assert_eq!(h3_target.effective_sni(), b"a.example.com");
    assert_eq!(h3_target.alpn(), Some(b"h3".as_slice()));
    assert_eq!(h3_target.tls_context_id(), 7);

    // 2) Report H3 dial failure -> discards pending dial and marks H3 broken with backoff
    let until = pool.report_alt_svc_failure(&origin_a, &h3_target, &mut alt_svc, 1002);
    assert_eq!(until, 1032);
    assert!(alt_svc.is_h3_broken(&origin_a, 1010));
    assert_eq!(pool.mux_stats().pending_mux_dials, 0);

    // 3) Next selection automatically falls back to h2 alternative (:8443)
    let dec2 = pool.select_and_acquire_mux(&base_a, &alt_svc, &[b"h3", b"h2"], 1005).unwrap();
    let h2_target = match dec2 {
        AltSvcPoolDecision::AltSvcNeedNew { target_key } => target_key,
        other => panic!("expected h2 AltSvcNeedNew, got {other:?}"),
    };
    assert_eq!(h2_target.alpn(), Some(b"h2".as_slice()));
    assert_eq!(h2_target.origin().port(), 8443);

    // Register the H2 connection and advertise `https://b.example.com` via RFC 8336 ORIGIN frame
    let h2_id = pool.register_mux_conn(&h2_target, "h2-alt", 10, 1, 1005).unwrap();
    let frame = enc_with(128, |s| encode_payload_into(&[b"https://b.example.com", b"not-a-valid-origin"], s));
    assert_eq!(pool.register_coalesced_origin_frame(h2_id, &frame), Ok(1));

    // 4) Request for origin_b in SAME TLS context coalesces onto h2_id!
    let base_b_same_tls = PoolKey::from_origin(origin_b.clone()).with_tls_context_id(7);
    assert_eq!(pool.select_and_acquire_mux(&base_b_same_tls, &alt_svc, &[b"h3", b"h2"], 1006), Ok(AltSvcPoolDecision::Coalesced { id: h2_id, via_key: h2_target.clone(), active_streams: 2, max_streams: 10 }));

    // 5) Request for origin_b in DIFFERENT TLS context MUST NOT coalesce!
    let base_b_other_tls = PoolKey::from_origin(origin_b).with_tls_context_id(99);
    assert_eq!(pool.select_and_acquire_mux(&base_b_other_tls, &alt_svc, &[b"h3", b"h2"], 1006), Ok(AltSvcPoolDecision::OriginNeedNew { target_key: base_b_other_tls }));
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
        let host = format!("host-{i}.example");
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
    assert_eq!(pool.release_mux_stream(id2, 130), MuxReleaseOutcome::StillActive { active_streams: 0 });
    assert_eq!(pool.release_mux_stream(id3, 140), MuxReleaseOutcome::StillActive { active_streams: 0 });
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
    assert!(pool.report_alt_svc_failure(&origin_a, &h3_key, &mut alt_svc, 1003) > 1003);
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
    let frame = enc_with(64, |s| encode_payload_into(&[b"https://b.example.com"], s));
    assert_eq!(pool.register_coalesced_origin_frame(h2_id, &frame), Ok(1));
    assert!(!pool.is_mux_authoritative_for(h2_id, &origin_a));
    assert!(pool.is_mux_authoritative_for(h2_id, &origin_b));

    let h2_b = PoolKey::from_origin(origin_b).with_alpn(b"h2");
    assert_eq!(pool.select_and_acquire_mux(&h2_b, &empty_alt, &[b"h2"], 1103), Ok(AltSvcPoolDecision::Coalesced { id: h2_id, via_key: h2_a, active_streams: 3, max_streams: 100 }));
}

#[test]
fn origin_frame_rejects_http_origins_and_cleartext_conns() {
    let mut pool: ConnectionPool<&'static str> = ConnectionPool::new(PoolConfig::new());

    let https_a = PoolKey::new(b"https", b"a.example.com", 443).with_alpn(b"h2");
    let http_a = PoolKey::new(b"http", b"a.example.com", 80).with_alpn(b"h2c");
    let https_id = pool.register_mux_conn(&https_a, "h2-tls", 100, 1, 100).unwrap();
    let http_id = pool.register_mux_conn(&http_a, "h2c-clear", 100, 1, 100).unwrap();

    // 1. Mixed ORIGIN frame on HTTPS conn: http:// and ftp:// origins are ignored, https:// is accepted.
    let frame = enc_with(256, |s| encode_payload_into(&[b"http://b.example.com", b"http://c.example.com:8080", b"ftp://d.example.com:21", b"https://b.example.com", b"HTTPS://C.EXAMPLE.COM:8443"], s));
    assert_eq!(pool.register_coalesced_origin_frame(https_id, &frame), Ok(2));
    assert_eq!(pool.is_mux_origin_set_initialized(https_id), Some(true));
    assert_eq!(pool.mux_stats().coalesced_origins, 2);

    // Only the https origins are authoritative; http origins were rejected/ignored.
    assert!(pool.is_mux_authoritative_for(https_id, &OriginKey::new(b"https", b"b.example.com", 443)));
    assert!(pool.is_mux_authoritative_for(https_id, &OriginKey::new(b"https", b"c.example.com", 8443)));
    assert!(!pool.is_mux_authoritative_for(https_id, &OriginKey::new(b"http", b"b.example.com", 80)));
    assert!(!pool.is_mux_authoritative_for(https_id, &OriginKey::new(b"http", b"c.example.com", 8080)));

    // Direct register_coalesced_origins also ignores http:// origins on HTTPS conns.
    assert!(pool.register_coalesced_origins(https_id, &[OriginKey::new(b"http", b"clear.example.com", 80), OriginKey::new(b"https", b"d.example.com", 443)]));
    assert!(!pool.is_mux_authoritative_for(https_id, &OriginKey::new(b"http", b"clear.example.com", 80)));
    assert!(pool.is_mux_authoritative_for(https_id, &OriginKey::new(b"https", b"d.example.com", 443)));

    // 2. Cleartext HTTP multiplexed connection MUST NEVER participate in ORIGIN coalescing.
    let frame2 = enc_with(128, |s| encode_payload_into(&[b"https://victim.example.com", b"http://victim.example.com"], s));
    assert_eq!(pool.register_coalesced_origin_frame(http_id, &frame2), Ok(0));
    assert_eq!(pool.is_mux_origin_set_initialized(http_id), Some(false));
    assert!(!pool.register_coalesced_origins(http_id, &[OriginKey::new(b"https", b"victim.example.com", 443)]));
    assert_eq!(pool.find_coalesced_mux(&PoolKey::new(b"https", b"victim.example.com", 443)), None);
    assert_eq!(pool.find_coalesced_mux(&PoolKey::new(b"http", b"victim.example.com", 80)), None);

    // Truncated ORIGIN frame on a valid HTTPS conn still returns Err(Truncated).
    assert_eq!(pool.register_coalesced_origin_frame(https_id, &[0x00, 0x10, b'h', b't']), Err(OriginPayloadError::Truncated));
}

#[test]
fn find_coalesced_mux_prevents_cross_scheme_coalescing() {
    let mut pool: ConnectionPool<&'static str> = ConnectionPool::new(PoolConfig::new());
    let empty_alt = AltSvcCache::new(AltSvcCacheConfig::new());

    let https_a = PoolKey::new(b"https", b"a.example.com", 443).with_alpn(b"h2");
    let https_id = pool.register_mux_conn(&https_a, "h2-tls", 100, 1, 100).unwrap();

    let frame = enc_with(64, |s| encode_payload_into(&[b"https://b.example.com:443"], s));
    assert_eq!(pool.register_coalesced_origin_frame(https_id, &frame), Ok(1));

    // HTTPS request for b.example.com:443 coalesces onto https_id.
    let https_b = PoolKey::new(b"https", b"b.example.com", 443).with_alpn(b"h2");
    assert_eq!(pool.find_coalesced_mux(&https_b), Some(https_id));

    // HTTP request for same host/port MUST NOT coalesce onto https_id.
    let http_b_443 = PoolKey::new(b"http", b"b.example.com", 443).with_alpn(b"h2");
    let http_b_80 = PoolKey::new(b"http", b"b.example.com", 80).with_alpn(b"h2");
    assert_eq!(pool.find_coalesced_mux(&http_b_443), None);
    assert_eq!(pool.find_coalesced_mux(&http_b_80), None);
    assert_eq!(pool.select_and_acquire_mux(&http_b_443, &empty_alt, &[b"h2"], 101), Ok(AltSvcPoolDecision::OriginNeedNew { target_key: http_b_443.clone() }));
    pool.discard_mux_dial(&http_b_443);
}

#[test]
fn origin_frame_rejects_unknown_id_before_parsing_or_allocating() {
    let mut pool: ConnectionPool<&'static str> = ConnectionPool::new(PoolConfig::new());
    let https_a = PoolKey::new(b"https", b"a.example.com", 443).with_alpn(b"h2");
    let id = pool.register_mux_conn(&https_a, "h2-conn", 100, 1, 100).unwrap();
    assert_eq!(pool.remove_mux_conn(id), Some("h2-conn"));

    // Unknown id must short-circuit with Ok(0) BEFORE parsing payload (even truncated payloads) or allocating.
    assert_eq!(pool.register_coalesced_origin_frame(id, &[0xFF, 0xFF, b'x']), Ok(0));

    let frame = enc_with(64, |s| encode_payload_into(&[b"https://b.example.com"], s));
    assert_eq!(pool.register_coalesced_origin_frame(id, &frame), Ok(0));
    assert_eq!(pool.mux_stats().coalesced_origins, 0);
}

#[test]
fn register_mux_conn_enforces_max_active_per_origin_without_reservation() {
    // 1. max_active_per_origin == 0 rejects direct registration immediately.
    let mut zero_pool: ConnectionPool<&'static str> = ConnectionPool::new(PoolConfig::new().with_max_active_per_origin(0));
    let k0 = PoolKey::new(b"https", b"zero.example.com", 443).with_alpn(b"h2");
    assert_eq!(zero_pool.register_mux_conn(&k0, "c0", 10, 1, 10), Err("c0"));
    assert_eq!(zero_pool.mux_stats().mux_connections, 0);

    // 2. Direct register_mux_conn calls without prior reservation cannot exceed max_active_per_origin.
    let mut pool: ConnectionPool<&'static str> = ConnectionPool::new(PoolConfig::new().with_max_active_per_origin(2).with_max_total_mux(4));
    let k1 = PoolKey::new(b"https", b"a.example.com", 443).with_alpn(b"h2");
    let k2 = PoolKey::new(b"https", b"b.example.com", 443).with_alpn(b"h2");

    // Put an idle mux connection on k2 so we also verify rejection on k1 does NOT evict k2.
    let idle_k2 = pool.register_mux_conn(&k2, "k2-idle", 10, 0, 10).unwrap();
    let id1 = pool.register_mux_conn(&k1, "k1-1", 10, 1, 11).unwrap();
    let id2 = pool.register_mux_conn(&k1, "k1-2", 10, 1, 12).unwrap();
    assert_eq!(pool.register_mux_conn(&k1, "k1-over", 10, 1, 13), Err("k1-over"));
    assert_eq!(pool.register_mux_conn_evicting(&k1, "k1-over-ev", 10, 1, 14), Err("k1-over-ev"));
    assert_eq!(pool.mux_conn(idle_k2), Some(&"k2-idle"));
    assert_eq!(pool.mux_stats().mux_connections, 3);

    // Removing one connection frees a slot; reserved dial via begin_dial / acquire_mux_stream still succeeds.
    assert_eq!(pool.remove_mux_conn(id2), Some("k1-2"));
    assert_eq!(pool.begin_dial(&k1), Ok(DialOutcome::StartDial));
    let fin = pool.finish_dial(&k1, "k1-reserved", 10, 1, 15).unwrap();
    assert_eq!(pool.mux_conn(fin.id), Some(&"k1-reserved"));
    assert_eq!(pool.acquire_mux_stream(&k1, 16), Ok(MuxAcquireOutcome::Reused { id: id1, active_streams: 2, max_streams: 10 }));

    // Mixed exclusive active lease + direct register_mux_conn respects shared max_active_per_origin cap.
    let k3 = PoolKey::new(b"https", b"c.example.com", 443);
    assert_eq!(pool.acquire_key(&k3, 20), Ok(AcquireOutcome::NeedNew));
    assert_eq!(pool.acquire_key(&k3, 21), Ok(AcquireOutcome::NeedNew));
    assert_eq!(pool.acquire_key(&k3, 22), Err(PoolError::OriginLimitReached));
    assert_eq!(pool.register_mux_conn(&k3, "k3-mux-over", 10, 1, 23), Err("k3-mux-over"));
    pool.discard_key(&k3);
    assert!(pool.register_mux_conn(&k3, "k3-mux-ok", 10, 1, 24).is_ok());
}

#[test]
fn origin_frame_dos_30000_unique_and_duplicate_origins_strictly_bounded() {
    let mut pool: ConnectionPool<u32> = ConnectionPool::new(PoolConfig::new());
    let cfg = pool.config();
    assert_eq!(cfg.max_coalesced_origins_per_conn, 64);
    assert_eq!(cfg.max_total_coalesced_origins, 1024);

    let key = PoolKey::new(b"https", b"primary.example", 443).with_alpn(b"h2");
    let id = pool.register_mux_conn(&key, 1, 100, 1, 10).unwrap();

    // 1. Single adversarial ORIGIN frame carrying 30,000 distinct HTTPS origins.
    let mut giant_frame = Vec::with_capacity(30_000 * 24);
    for i in 0..30_000usize {
        let s = format!("https://o{i}.example");
        append_origin_entry(&mut giant_frame, s.as_bytes());
    }
    let added = pool.register_coalesced_origin_frame(id, &giant_frame).unwrap();
    assert_eq!(added, 64);
    assert_eq!(pool.mux_stats().coalesced_origins, 64);
    assert_eq!(pool.is_mux_origin_set_initialized(id), Some(true));

    // First 64 origins are coalesced; origin #64 and beyond are rejected/ignored.
    assert!(pool.is_mux_authoritative_for(id, &OriginKey::new(b"https", b"o0.example", 443)));
    assert!(pool.is_mux_authoritative_for(id, &OriginKey::new(b"https", b"o63.example", 443)));
    assert!(!pool.is_mux_authoritative_for(id, &OriginKey::new(b"https", b"o64.example", 443)));
    assert!(!pool.is_mux_authoritative_for(id, &OriginKey::new(b"https", b"o29999.example", 443)));

    // 2. Repeated follow-up ORIGIN frames on an already-capped connection add 0 entries in O(1) after framing check.
    let mut small_frame = Vec::new();
    for i in 0..60usize {
        let s = format!("https://repeat{i}.example");
        append_origin_entry(&mut small_frame, s.as_bytes());
    }
    for _ in 0..500 {
        assert_eq!(pool.register_coalesced_origin_frame(id, &small_frame), Ok(0));
    }
    assert_eq!(pool.mux_stats().coalesced_origins, 64);

    // 3. Adversarial 30,000 duplicate origins on a fresh connection still deduplicate to 1 entry.
    let key2 = PoolKey::new(b"https", b"dup.example", 443).with_alpn(b"h2");
    let id2 = pool.register_mux_conn(&key2, 2, 100, 1, 11).unwrap();
    let mut dup_frame = Vec::with_capacity(30_000 * 24);
    for _ in 0..30_000 {
        append_origin_entry(&mut dup_frame, b"https://same.example");
    }
    assert_eq!(pool.register_coalesced_origin_frame(id2, &dup_frame), Ok(1));
    assert_eq!(pool.mux_stats().coalesced_origins, 65);
}

#[test]
fn origin_coalescing_global_cap_cleanup_and_zero_cap() {
    let mut pool: ConnectionPool<u32> = ConnectionPool::new(PoolConfig::new().with_max_coalesced_origins_per_conn(16).with_max_total_coalesced_origins(40));

    // 3 connections * 16 per-conn cap = 48, but global cap is 40 -> third connection gets only 8.
    let mut ids = Vec::new();
    for (c, expected) in [16usize, 16, 8].into_iter().enumerate() {
        let host = format!("c{c}.example");
        let k = PoolKey::new(b"https", host.as_bytes(), 443).with_alpn(b"h2");
        let id = pool.register_mux_conn(&k, c as u32, 100, 1, 10).unwrap();
        ids.push(id);
        let mut frame = Vec::new();
        for i in 0..20usize {
            let o = format!("https://c{c}-o{i}.example");
            append_origin_entry(&mut frame, o.as_bytes());
        }
        assert_eq!(pool.register_coalesced_origin_frame(id, &frame), Ok(expected));
    }
    assert_eq!(pool.mux_stats().coalesced_origins, 40);

    // Slice API also respects global cap.
    let extra = [OriginKey::new(b"https", b"overflow.example", 443)];
    assert!(pool.register_coalesced_origins(ids[2], &extra));
    assert!(!pool.is_mux_authoritative_for(ids[2], &extra[0]));
    assert_eq!(pool.mux_stats().coalesced_origins, 40);

    // Removing conn 0 frees 16 global slots, allowing conn 2 to register up to its per-conn cap (8 more).
    assert_eq!(pool.remove_mux_conn(ids[0]), Some(0));
    assert_eq!(pool.mux_stats().coalesced_origins, 24);
    let more: Vec<OriginKey> = (0..12).map(|i| OriginKey::new(b"https", format!("freed{i}.example").as_bytes(), 443)).collect();
    assert!(pool.register_coalesced_origins(ids[2], &more));
    assert_eq!(pool.mux_stats().coalesced_origins, 32);

    // Zero-cap config still validates truncation and initializes Origin Set without storing entries.
    let mut zero_pool: ConnectionPool<u32> = ConnectionPool::new(PoolConfig::new().with_max_coalesced_origins_per_conn(0));
    let zk = PoolKey::new(b"https", b"zero.example", 443).with_alpn(b"h2");
    let zid = zero_pool.register_mux_conn(&zk, 9, 100, 1, 10).unwrap();
    assert_eq!(zero_pool.register_coalesced_origin_frame(zid, &[0x00, 0x05, b'a']), Err(OriginPayloadError::Truncated));
    assert_eq!(zero_pool.is_mux_origin_set_initialized(zid), Some(false));
    let mut one = Vec::new();
    append_origin_entry(&mut one, b"https://ignored.example");
    assert_eq!(zero_pool.register_coalesced_origin_frame(zid, &one), Ok(0));
    assert_eq!(zero_pool.is_mux_origin_set_initialized(zid), Some(true));
    assert_eq!(zero_pool.mux_stats().coalesced_origins, 0);
}

#[test]
fn pool_ref_keys_counts_clear_mux_mut_and_evict_idle_mux() {
    let origin = OriginKey::new(b"https", b"api.example", 443);
    let key = PoolKey::new(b"https", b"api.example", 443).with_alpn(b"h2");
    let key_ref = key.as_ref_key();
    assert_eq!(key_ref.to_owned_key(), key);
    let from_orig = PoolKeyRef::from_origin_ref(origin.as_ref_key());
    assert_eq!(from_orig.to_owned_key(), PoolKey::from_origin(origin));

    let mut pool: ConnectionPool<u32> = ConnectionPool::new(PoolConfig::new());
    assert_eq!(pool.begin_dial_ref(key_ref), Ok(DialOutcome::StartDial));
    assert_eq!(pool.cancel_dial(&key), 0);

    // Populate active then idle H1 connection, check key_counts/key_counts_ref, and clear_key
    assert_eq!(pool.acquire_key(&key, 10), Ok(AcquireOutcome::NeedNew));
    assert_eq!(pool.key_counts(&key), (0, 1));
    assert_eq!(pool.key_counts_ref(key_ref), (0, 1));
    assert_eq!(pool.release_key(&key, 77, 11), None);
    assert_eq!(pool.key_counts(&key), (1, 0));
    assert_eq!(pool.key_counts_ref(key_ref), (1, 0));
    assert_eq!(pool.clear_key(&key), vec![77]);
    assert_eq!(pool.key_counts(&key), (0, 0));

    // Register two idle mux connections, mutate via mux_conn_mut, check as_u64, and evict_oldest_idle_mux
    let id1 = pool.register_mux_conn(&key, 100, 10, 0, 1).unwrap();
    let id2 = pool.register_mux_conn(&key, 200, 10, 0, 2).unwrap();
    assert_ne!(id1.as_u64(), id2.as_u64());
    *pool.mux_conn_mut(id1).unwrap() = 101;
    assert_eq!(pool.evict_oldest_idle_mux(), Some(101));
    assert_eq!(pool.mux_conn_mut(id1), None);
    assert_eq!(pool.evict_oldest_idle_mux(), Some(200));
    assert_eq!(pool.evict_oldest_idle_mux(), None);
}

#[test]
fn singleflight_waker_dedup_and_wakeup_on_finish_and_cancel() {
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    };
    use std::task::{Wake, Waker};

    struct CountWake(AtomicUsize);
    impl Wake for CountWake {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
        fn wake_by_ref(self: &Arc<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    let mut pool: ConnectionPool<&'static str> = ConnectionPool::new(PoolConfig::new());
    let key = PoolKey::new(b"https", b"sf.example", 443).with_alpn(b"h2");
    let w1_cnt = Arc::new(CountWake(AtomicUsize::new(0)));
    let w2_cnt = Arc::new(CountWake(AtomicUsize::new(0)));
    let w1 = Waker::from(Arc::clone(&w1_cnt));
    let w1_dup = Waker::from(Arc::clone(&w1_cnt));
    let w2 = Waker::from(Arc::clone(&w2_cnt));

    // No dial in progress: register_dial_waker returns false.
    assert!(!pool.register_dial_waker(&key, &w1));
    assert_eq!(pool.dial_waker_count(&key), 0);

    // First caller starts dial (waker not stored because caller is the dialer).
    assert_eq!(pool.begin_dial_with_waker(&key, &w1), Ok(DialOutcome::StartDial));
    assert_eq!(pool.dial_waker_count(&key), 0);

    // Second and third callers join singleflight; duplicate w1 is deduplicated.
    assert_eq!(pool.begin_dial_with_waker(&key, &w1), Ok(DialOutcome::JoinInFlight { waiters: 1 }));
    assert_eq!(pool.begin_dial_ref_with_waker(key.as_ref_key(), &w1_dup), Ok(DialOutcome::JoinInFlight { waiters: 2 }));
    assert_eq!(pool.dial_waker_count(&key), 1);
    assert!(pool.register_dial_waker_ref(key.as_ref_key(), &w2));
    assert_eq!(pool.dial_waker_count(&key), 2);

    // finish_dial wakes both distinct wakers once and clears the queue.
    let fin = pool.finish_dial(&key, "h2-live", 100, 1, 10).unwrap();
    assert_eq!(fin.waiters_notified, 2);
    assert_eq!(w1_cnt.0.load(Ordering::SeqCst), 1);
    assert_eq!(w2_cnt.0.load(Ordering::SeqCst), 1);
    assert_eq!(pool.dial_waker_count(&key), 0);

    // Verify cancel_dial also wakes all registered wakers.
    let key2 = PoolKey::new(b"https", b"sf-cancel.example", 443).with_alpn(b"h2");
    assert_eq!(pool.begin_dial(&key2), Ok(DialOutcome::StartDial));
    assert_eq!(pool.begin_dial_with_waker(&key2, &w1), Ok(DialOutcome::JoinInFlight { waiters: 1 }));
    assert_eq!(pool.begin_dial_with_waker(&key2, &w2), Ok(DialOutcome::JoinInFlight { waiters: 2 }));
    assert_eq!(pool.dial_waker_count(&key2), 2);
    assert_eq!(pool.cancel_dial(&key2), 2);
    assert_eq!(w1_cnt.0.load(Ordering::SeqCst), 2);
    assert_eq!(w2_cnt.0.load(Ordering::SeqCst), 2);
    assert_eq!(pool.dial_waker_count(&key2), 0);
}

#[test]
fn idle_and_mux_liveness_hooks_skip_and_evict_dead_connections() {
    // 1. LIFO idle checkout skips dead sockets and returns first live one.
    let mut lifo: ConnectionPool<(u32, bool)> = ConnectionPool::new(PoolConfig::new());
    let key = PoolKey::new(b"https", b"live.example", 443);
    for _ in 0..3 {
        assert_eq!(lifo.acquire_key(&key, 1), Ok(AcquireOutcome::NeedNew));
    }
    for (id, alive) in [(1, true), (2, false), (3, false)] {
        assert_eq!(lifo.release_key(&key, (id, alive), 2), None);
    }
    assert_eq!(lifo.key_counts(&key), (3, 0));
    assert_eq!(lifo.acquire_key_if(&key, 3, |c| c.1), Ok(AcquireOutcome::Reused((1, true))));
    assert_eq!(lifo.key_counts(&key), (0, 1));
    assert_eq!(lifo.stats().total_idle, 0);

    // 2. FIFO idle checkout when all idle sockets are dead falls back to NeedNew.
    let mut fifo: ConnectionPool<(u32, bool)> = ConnectionPool::new(PoolConfig::new().with_reuse_order(ReuseOrder::Fifo));
    let fifo_origin = OriginKey::new(b"https", b"fifo.example", 443);
    assert_eq!(fifo.acquire(&fifo_origin, 1), Ok(AcquireOutcome::NeedNew));
    assert_eq!(fifo.acquire(&fifo_origin, 1), Ok(AcquireOutcome::NeedNew));
    assert_eq!(fifo.release(&fifo_origin, (10, false), 2), None);
    assert_eq!(fifo.release(&fifo_origin, (11, false), 4), None);
    assert_eq!(fifo.acquire_if(&fifo_origin, 5, |c| c.1), Ok(AcquireOutcome::NeedNew));
    assert_eq!(fifo.stats().total_idle, 0);
    assert_eq!(fifo.stats().total_active, 1);

    // 3. Mux liveness hook evicts dead mux conn (and its coalesced origins) and reuses healthy one.
    let mut mux_pool: ConnectionPool<(u32, bool)> = ConnectionPool::new(PoolConfig::new());
    let mk = PoolKey::new(b"https", b"mux.example", 443).with_alpn(b"h2");
    let dead_id = mux_pool.register_mux_conn(&mk, (1, false), 100, 0, 10).unwrap();
    let live_id = mux_pool.register_mux_conn(&mk, (2, true), 100, 0, 11).unwrap();
    let co = OriginKey::new(b"https", b"shared.example", 443);
    assert!(mux_pool.register_coalesced_origins(dead_id, std::slice::from_ref(&co)));
    assert!(mux_pool.register_coalesced_origins(live_id, std::slice::from_ref(&co)));
    assert_eq!(mux_pool.mux_stats().coalesced_origins, 1);

    assert_eq!(mux_pool.acquire_mux_stream_if(&mk, 12, |c| c.1), Ok(MuxAcquireOutcome::Reused { id: live_id, active_streams: 1, max_streams: 100 }));
    assert_eq!(mux_pool.mux_conn(dead_id), None);
    assert_eq!(mux_pool.mux_stats().mux_connections, 1);
    assert_eq!(mux_pool.mux_stats().coalesced_origins, 1);
    assert_eq!(mux_pool.find_coalesced_mux(&PoolKey::from_origin(co.clone()).with_alpn(b"h2")), Some(live_id));

    // Mark the remaining mux conn dead and verify fallback to NeedNew.
    mux_pool.mux_conn_mut(live_id).unwrap().1 = false;
    assert_eq!(mux_pool.acquire_mux_stream_if(&mk, 13, |c| c.1), Ok(MuxAcquireOutcome::NeedNew));
    assert_eq!(mux_pool.mux_stats().mux_connections, 0);
    assert_eq!(mux_pool.mux_stats().coalesced_origins, 0);
    assert_eq!(mux_pool.find_coalesced_mux(&PoolKey::from_origin(co).with_alpn(b"h2")), None);
}

#[test]
fn expired_idle_mux_evicted_before_reuse_direct_and_coalesced() {
    let mut pool: ConnectionPool<&'static str> = ConnectionPool::new(PoolConfig::new().with_idle_timeout_secs(30));
    let k1 = PoolKey::new(b"https", b"mux-ttl.example", 443).with_alpn(b"h2");
    let k2 = PoolKey::new(b"https", b"coalesce-ttl.example", 443).with_alpn(b"h2");
    let alt_svc = AltSvcCache::new(AltSvcCacheConfig::new());

    // 1. Expired idle mux conn is evicted on acquire_mux_stream; fresh idle conn is reused.
    let stale = pool.register_mux_conn(&k1, "stale-mux", 100, 0, 10).unwrap();
    let fresh = pool.register_mux_conn(&k1, "fresh-mux", 100, 0, 25).unwrap();
    // At t=40: stale (idle_since=10, age=30 >= 30) is expired; fresh (age=15 < 30) is valid.
    assert_eq!(pool.acquire_mux_stream(&k1, 40), Ok(MuxAcquireOutcome::Reused { id: fresh, active_streams: 1, max_streams: 100 }));
    assert_eq!(pool.mux_conn(stale), None);
    assert_eq!(pool.mux_stats().mux_connections, 1);

    // Release fresh at t=45, then advance to t=75 (age=30 >= 30) -> evicted and NeedNew returned.
    assert_eq!(pool.release_mux_stream(fresh, 45), MuxReleaseOutcome::StillActive { active_streams: 0 });
    assert_eq!(pool.acquire_mux_stream(&k1, 75), Ok(MuxAcquireOutcome::NeedNew));
    assert_eq!(pool.mux_conn(fresh), None);
    assert_eq!(pool.mux_stats().mux_connections, 0);
    pool.discard_mux_dial(&k1);

    // 2. select_and_acquire_mux evicts expired direct and ORIGIN-coalesced idle mux connections.
    let co_stale = pool.register_mux_conn(&k1, "co-stale", 100, 0, 100).unwrap();
    assert!(pool.register_coalesced_origins(co_stale, core::slice::from_ref(k2.origin())));
    // At t=130: co_stale is expired -> neither direct k1 nor coalesced k2 may reuse it.
    assert_eq!(pool.select_and_acquire_mux(&k2, &alt_svc, &[], 130), Ok(AltSvcPoolDecision::OriginNeedNew { target_key: k2.clone() }));
    assert_eq!(pool.mux_conn(co_stale), None);
    assert_eq!(pool.mux_stats().mux_connections, 0);
    assert_eq!(pool.mux_stats().coalesced_origins, 0);
    pool.discard_mux_dial(&k2);

    // Active (non-idle) mux conn is never expired even past idle_timeout_secs.
    let active = pool.register_mux_conn(&k1, "active-mux", 100, 1, 100).unwrap();
    assert_eq!(pool.acquire_mux_stream(&k1, 500), Ok(MuxAcquireOutcome::Reused { id: active, active_streams: 2, max_streams: 100 }));
}

#[cfg(feature = "std")]
#[test]
fn singleflight_dial_wakers_wake_after_mutex_drop_without_deadlock() {
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex,
    };
    use std::task::{Wake, Waker};

    struct ReentrantWake {
        pool: Arc<Mutex<ConnectionPool<&'static str>>>,
        key: PoolKey,
        wakes: AtomicUsize,
    }
    impl Wake for ReentrantWake {
        fn wake(self: Arc<Self>) {
            // Re-acquiring the pool mutex inside wake() would deadlock if the lock were still held!
            let guard = self.pool.try_lock().expect("pool mutex must be dropped before waking singleflight waiters");
            assert!(!guard.is_dial_in_flight(&self.key));
            drop(guard);
            self.wakes.fetch_add(1, Ordering::SeqCst);
        }
    }

    let pool = Arc::new(Mutex::new(ConnectionPool::new(PoolConfig::new())));
    let key = PoolKey::new(b"https", b"lockfree-sf.example", 443).with_alpn(b"h2");
    let wake_state = Arc::new(ReentrantWake { pool: Arc::clone(&pool), key: key.clone(), wakes: AtomicUsize::new(0) });
    let waker = Waker::from(Arc::clone(&wake_state));

    // 1. finish_dial_taking_wakers: drop lock before waking -> zero deadlock.
    {
        let mut g = pool.lock().unwrap();
        assert_eq!(g.begin_dial(&key), Ok(DialOutcome::StartDial));
        assert_eq!(g.begin_dial_with_waker(&key, &waker), Ok(DialOutcome::JoinInFlight { waiters: 1 }));
    }
    let (res, wakers) = {
        let mut g = pool.lock().unwrap();
        g.finish_dial_taking_wakers(&key, "h2-ok", 100, 1, 10)
    };
    let fin = res.unwrap();
    assert_eq!((fin.waiters_notified, wakers.len()), (1, 1));
    for w in wakers {
        w.wake();
    }
    assert_eq!(wake_state.wakes.load(Ordering::SeqCst), 1);

    // 2. cancel_dial_taking_wakers: drop lock before waking -> zero deadlock.
    let key2 = PoolKey::new(b"https", b"lockfree-cancel.example", 443).with_alpn(b"h2");
    let wake_state2 = Arc::new(ReentrantWake { pool: Arc::clone(&pool), key: key2.clone(), wakes: AtomicUsize::new(0) });
    let waker2 = Waker::from(Arc::clone(&wake_state2));
    {
        let mut g = pool.lock().unwrap();
        assert_eq!(g.begin_dial(&key2), Ok(DialOutcome::StartDial));
        assert_eq!(g.begin_dial_with_waker(&key2, &waker2), Ok(DialOutcome::JoinInFlight { waiters: 1 }));
    }
    let (waiters, wakers2) = {
        let mut g = pool.lock().unwrap();
        g.cancel_dial_taking_wakers(&key2)
    };
    assert_eq!((waiters, wakers2.len()), (1, 1));
    for w in wakers2 {
        w.wake();
    }
    assert_eq!(wake_state2.wakes.load(Ordering::SeqCst), 1);
}

#[test]
fn wave126b_sni_isolation_in_find_coalesced_mux_and_select_target() {
    use marbhttp_header_secure::pool::MuxClientPoolCore;

    let mut pool: ConnectionPool<&'static str> = ConnectionPool::new(PoolConfig::new());
    let tenant_a = PoolKey::new(b"https", b"a.example", 443).with_alpn(b"h2").with_sni(b"sni-a.example");
    let tenant_b = PoolKey::new(b"https", b"b.example", 443).with_alpn(b"h2").with_sni(b"sni-b.example");
    let shared_origin = OriginKey::new(b"https", b"shared.example", 443);

    let id_a = pool.register_mux_conn(&tenant_a, "conn-a", 100, 0, 10).unwrap();
    assert!(pool.register_coalesced_origins(id_a, std::slice::from_ref(&shared_origin)));

    // Querying shared.example with default SNI or mismatched SNI must NOT coalesce onto tenant_a.
    let q_default = PoolKey::from_origin(shared_origin.clone()).with_alpn(b"h2");
    let q_b = PoolKey::from_origin(shared_origin.clone()).with_alpn(b"h2").with_sni(b"sni-b.example");
    let q_a = PoolKey::from_origin(shared_origin.clone()).with_alpn(b"h2").with_sni(b"sni-a.example");
    assert_eq!(pool.find_coalesced_mux(&q_default), None);
    assert_eq!(pool.find_coalesced_mux(&q_b), None);
    assert_eq!(pool.find_coalesced_mux(&q_a), Some(id_a));

    // Register tenant_b on the same coalesced origin: multi-candidate lookup skips tenant_a and selects tenant_b.
    let id_b = pool.register_mux_conn(&tenant_b, "conn-b", 100, 0, 11).unwrap();
    assert!(pool.register_coalesced_origins(id_b, std::slice::from_ref(&shared_origin)));
    assert_eq!(pool.find_coalesced_mux(&q_b), Some(id_b));

    // GOAWAY-draining connection must be excluded from find_coalesced_mux.
    assert!(pool.mark_mux_goaway(id_b).is_some());
    assert_eq!(pool.find_coalesced_mux(&q_b), None);

    // MuxClientPoolCore::select_target enforces SNI isolation and does not leak a dial reservation.
    let mut core: MuxClientPoolCore<&'static str> = MuxClientPoolCore::new(PoolConfig::new(), AltSvcCacheConfig::new());
    let (res, _, _) = core.finish_dial_taking_wakers(&tenant_a, "core-a", 100, 20);
    let (cid_a, _) = res.unwrap();
    assert_eq!(core.release_stream(cid_a, 20), None);
    // Build an RFC 8336 ORIGIN frame payload with two origins: https://shared.example and https://denied.example.
    let mut frame = Vec::new();
    for o in [b"https://shared.example".as_slice(), b"https://denied.example".as_slice()] {
        frame.extend_from_slice(&(o.len() as u16).to_be_bytes());
        frame.extend_from_slice(o);
    }
    let reg = core.register_coalesced_origin_frame(cid_a, &frame, |host, _port| host == b"shared.example").unwrap();
    assert_eq!(reg, 1);

    // Compatible SNI reuses cid_a via coalesced origin.
    assert_eq!(core.select_target(&q_a, &[], 21), Ok(AltSvcPoolDecision::Coalesced { id: cid_a, via_key: tenant_a, active_streams: 1, max_streams: 100 }));
    // Mismatched SNI must NOT reuse cid_a and must return OriginNeedNew without reserving a dial slot.
    assert_eq!(core.select_target(&q_b, &[], 22), Ok(AltSvcPoolDecision::OriginNeedNew { target_key: q_b.clone() }));
    assert_eq!(core.mux_stats().pending_mux_dials, 0);
    // Denied origin was filtered out by the predicate and is not coalesced.
    let q_denied = PoolKey::new(b"https", b"denied.example", 443).with_alpn(b"h2").with_sni(b"sni-a.example");
    assert_eq!(core.select_target(&q_denied, &[], 23), Ok(AltSvcPoolDecision::OriginNeedNew { target_key: q_denied }));
}

#[test]
fn rfc8336_coalesced_origin_frame_rejects_zero_port_centrally() {
    use marbhttp_header_secure::pool::MuxClientPoolCore;

    let mut frame = Vec::new();
    for o in [b"https://bad.example:0".as_slice(), b"https://[::1]:0".as_slice(), b"https://good.example:8443".as_slice()] {
        frame.extend_from_slice(&(o.len() as u16).to_be_bytes());
        frame.extend_from_slice(o);
    }

    // 1. Direct ConnectionPool::register_coalesced_origin_frame must reject port 0.
    let mut pool: ConnectionPool<&'static str> = ConnectionPool::new(PoolConfig::new());
    let base_key = PoolKey::new(b"https", b"origin.example", 443).with_alpn(b"h2");
    let conn_id = pool.register_mux_conn(&base_key, "h2-conn", 100, 0, 10).unwrap();
    assert_eq!(pool.register_coalesced_origin_frame(conn_id, &frame), Ok(1));
    assert_eq!(pool.find_coalesced_mux(&PoolKey::new(b"https", b"bad.example", 0).with_alpn(b"h2")), None);
    assert_eq!(pool.find_coalesced_mux(&PoolKey::new(b"https", b"[::1]", 0).with_alpn(b"h2")), None);
    assert_eq!(pool.find_coalesced_mux(&PoolKey::new(b"https", b"good.example", 8443).with_alpn(b"h2")), Some(conn_id));

    // 2. MuxClientPoolCore::register_coalesced_origin_frame must reject port 0 BEFORE invoking tls_san_matches even when predicate returns true.
    let mut core: MuxClientPoolCore<&'static str> = MuxClientPoolCore::new(PoolConfig::new(), AltSvcCacheConfig::new());
    let (res, _, _) = core.finish_dial_taking_wakers(&base_key, "mux-conn", 100, 20);
    let (cid, _) = res.unwrap();
    let mut saw_zero_port = false;
    let mut seen_hosts: Vec<(Vec<u8>, u16)> = Vec::new();
    let added = core
        .register_coalesced_origin_frame(cid, &frame, |host, port| {
            if port == 0 {
                saw_zero_port = true;
            }
            seen_hosts.push((host.to_vec(), port));
            true
        })
        .unwrap();
    assert_eq!(added, 1);
    assert!(!saw_zero_port, "tls_san_matches must not be invoked for port == 0");
    assert_eq!(seen_hosts, vec![(b"good.example".to_vec(), 8443)]);
    assert_eq!(core.find_coalesced_mux(&PoolKey::new(b"https", b"bad.example", 0).with_alpn(b"h2")), None);
    assert_eq!(core.find_coalesced_mux(&PoolKey::new(b"https", b"good.example", 8443).with_alpn(b"h2")), Some(cid));
}

#[test]
fn wave128c_max_lifetime_exclusive_and_mux() {
    use marbhttp_header_secure::pool::{AcquireOutcome, MuxAcquireOutcome, MuxClientPoolCore, MuxReleaseOutcome, PoolConfig, PoolKey};

    // 1. Exclusive pool max_lifetime_secs: connection created at t=10 with max_lifetime=50
    //    remains valid at t=55 (idle_timeout=100), but expires at t=60 even though idle_timeout has not elapsed.
    let cfg = PoolConfig::new().with_idle_timeout_secs(100).with_max_lifetime_secs(50);
    let mut pool: ConnectionPool<&'static str> = ConnectionPool::new(cfg);
    let key = PoolKey::new(b"https", b"life.example", 443);

    assert_eq!(pool.release_key_with_created_at(&key, "c1", 10, 10), None);
    assert_eq!(pool.acquire_key(&key, 55), Ok(AcquireOutcome::Reused("c1")));
    // Re-release with original created_at=10 at now=55; at t=60 lifetime (10+50) is reached.
    assert_eq!(pool.release_key_with_created_at(&key, "c1", 10, 55), None);
    assert_eq!(pool.acquire_key(&key, 60), Ok(AcquireOutcome::NeedNew));
    pool.cancel_dial(&key);
    assert_eq!(pool.stats().total_idle, 0);

    // Release when already past max_lifetime_secs is dropped immediately.
    assert_eq!(pool.release_key_with_created_at(&key, "c_old", 10, 60), Some("c_old"));
    assert_eq!(pool.stats().total_idle, 0);

    // evict_expired evicts lifetime-expired exclusive entries even when idle_timeout is huge.
    assert_eq!(pool.release_key_with_created_at(&key, "c2", 100, 120), None);
    assert_eq!(pool.evict_expired(149).len(), 0);
    assert_eq!(pool.evict_expired(150).len(), 1);
    assert_eq!(pool.stats().total_idle, 0);

    // 2. Multiplexed pool max_lifetime_secs: active mux conn drains gracefully on lifetime expiry.
    let mut mux_pool: ConnectionPool<&'static str> = ConnectionPool::new(cfg);
    let h2_key = PoolKey::new(b"https", b"muxlife.example", 443).with_alpn(b"h2");
    let cid = mux_pool.register_mux_conn(&h2_key, "mux1", 10, 1, 10).unwrap();
    // At t=59 (age 49 < 50), another stream can be acquired.
    assert!(matches!(mux_pool.acquire_mux_stream(&h2_key, 59), Ok(MuxAcquireOutcome::Reused { id, .. }) if id == cid));
    // At t=60 (age 50 >= 50), no new stream can be acquired even though active streams exist.
    assert_eq!(mux_pool.acquire_mux_stream(&h2_key, 60), Ok(MuxAcquireOutcome::NeedNew));
    mux_pool.cancel_dial(&h2_key);
    // Releasing the two active streams at t=60 drains and removes the connection once active_streams hits 0.
    assert_eq!(mux_pool.release_mux_stream(cid, 60), MuxReleaseOutcome::StillActive { active_streams: 1 });
    assert_eq!(mux_pool.release_mux_stream(cid, 60), MuxReleaseOutcome::Drained("mux1"));
    assert_eq!(mux_pool.mux_stats().mux_connections, 0);

    // 3. MuxClientPoolCore exposes max_lifetime_secs and enforces it via select_target.
    let mut core: MuxClientPoolCore<&'static str> = MuxClientPoolCore::new(cfg, AltSvcCacheConfig::new());
    assert_eq!(core.max_lifetime_secs(), 50);
    let (res, _, _) = core.finish_dial_taking_wakers(&h2_key, "mux-core", 10, 10);
    let (core_cid, _) = res.unwrap();
    assert_eq!(core.release_stream(core_cid, 15), None);
    assert!(matches!(core.select_target(&h2_key, &[], 59), Ok(AltSvcPoolDecision::OriginReused { id, .. }) if id == core_cid));
    assert_eq!(core.release_stream(core_cid, 59), None);
    // At t=60, lifetime expired -> must request a new connection instead of reusing expired mux conn.
    assert!(matches!(core.select_target(&h2_key, &[], 60), Ok(AltSvcPoolDecision::OriginNeedNew { .. })));
}

#[test]
fn wave128c_single_pass_origin_frame_atomicity_and_sni_guard() {
    use marbhttp_header_secure::pool::MuxClientPoolCore;

    let mut core: MuxClientPoolCore<&'static str> = MuxClientPoolCore::new(PoolConfig::new().with_max_coalesced_origins_per_conn(2), AltSvcCacheConfig::new());
    let base_key = PoolKey::new(b"https", b"primary.example", 443).with_alpn(b"h2").with_sni(b"sni-a.example");
    let (res, _, _) = core.finish_dial_taking_wakers(&base_key, "mux-conn", 10, 10);
    let (cid, _) = res.unwrap();

    // 1. Truncated ORIGIN frame must fail atomically without registering preceding valid entries.
    let mut truncated = Vec::new();
    let o1 = b"https://valid-before-trunc.example";
    truncated.extend_from_slice(&(o1.len() as u16).to_be_bytes());
    truncated.extend_from_slice(o1);
    truncated.extend_from_slice(&20u16.to_be_bytes());
    truncated.extend_from_slice(b"https://short");
    assert!(core.register_coalesced_origin_frame(cid, &truncated, |_, _| true).is_err());
    assert_eq!(core.find_coalesced_mux(&PoolKey::new(b"https", b"valid-before-trunc.example", 443).with_alpn(b"h2").with_sni(b"sni-a.example")), None);

    // 2. Filtering past denied entries still fills up to max_coalesced_origins_per_conn (2).
    let mut filtered = Vec::new();
    for o in [b"https://deny1.example".as_slice(), b"https://deny2.example".as_slice(), b"https://allow1.example".as_slice(), b"https://allow2.example".as_slice()] {
        filtered.extend_from_slice(&(o.len() as u16).to_be_bytes());
        filtered.extend_from_slice(o);
    }
    let added = core.register_coalesced_origin_frame(cid, &filtered, |host, _| host.starts_with(b"allow")).unwrap();
    assert_eq!(added, 2);
    assert_eq!(core.find_coalesced_mux(&PoolKey::new(b"https", b"allow1.example", 443).with_alpn(b"h2").with_sni(b"sni-a.example")), Some(cid));
    assert_eq!(core.find_coalesced_mux(&PoolKey::new(b"https", b"allow2.example", 443).with_alpn(b"h2").with_sni(b"sni-a.example")), Some(cid));

    // 3. Mismatched SNI on coalesced origin MUST NOT reuse the connection via select_target.
    let wrong_sni = PoolKey::new(b"https", b"allow1.example", 443).with_alpn(b"h2").with_sni(b"sni-b.example");
    assert!(matches!(core.select_target(&wrong_sni, &[], 15), Ok(AltSvcPoolDecision::OriginNeedNew { .. })));
}

#[test]
fn lifetime_min_heap_evicts_out_of_order_idle_and_mux_in_order() {
    // Exclusive idle pool with out-of-order created_at timestamps.
    let cfg = PoolConfig::new().with_idle_timeout_secs(1_000).with_max_lifetime_secs(50);
    let mut pool: ConnectionPool<&'static str> = ConnectionPool::new(cfg);
    let k = PoolKey::new(b"https", b"heap.example", 443);
    for _ in 0..4 {
        assert_eq!(pool.acquire_key(&k, 100), Ok(AcquireOutcome::NeedNew));
    }
    // Release with out-of-order created_at: 80, 55, 90, 65 (all idle_since=100, age < 50).
    assert_eq!(pool.release_key_with_created_at(&k, "c80", 80, 100), None);
    assert_eq!(pool.release_key_with_created_at(&k, "c55", 55, 100), None);
    assert_eq!(pool.release_key_with_created_at(&k, "c90", 90, 100), None);
    assert_eq!(pool.release_key_with_created_at(&k, "c65", 65, 100), None);

    // At t=105: c55 (age=50 >= 50) expires; c65 (age=40), c80 (25), c90 (15) remain.
    assert_eq!(pool.evict_expired(105), vec!["c55"]);
    assert_eq!(pool.stats().total_idle, 3);

    // At t=115: c65 (age=50 >= 50) expires; c80 and c90 remain.
    assert_eq!(pool.evict_expired(115), vec!["c65"]);
    assert_eq!(pool.stats().total_idle, 2);

    // At t=140: both c80 and c90 expire.
    assert_eq!(pool.evict_expired(140), vec!["c80", "c90"]);
    assert_eq!(pool.stats().total_idle, 0);

    // Multiplexed pool lifetime heap eviction with out-of-order created_at.
    let mk = PoolKey::new(b"https", b"mux-heap.example", 443).with_alpn(b"h2");
    let m1 = pool.register_mux_conn(&mk, "m-old", 100, 0, 200).unwrap();
    let m2 = pool.register_mux_conn(&mk, "m-new", 100, 0, 230).unwrap();
    let m3 = pool.register_mux_conn(&mk, "m-mid", 100, 0, 215).unwrap();
    // Touch m1 to become active then idle later at t=240 (created_at stays 200).
    assert_eq!(pool.acquire_mux_stream(&mk, 240), Ok(MuxAcquireOutcome::Reused { id: m1, active_streams: 1, max_streams: 100 }));
    assert_eq!(pool.release_mux_stream(m1, 240), MuxReleaseOutcome::StillActive { active_streams: 0 });
    // At t=255: m1 (created=200, age=55 >= 50) expires even though idle_since=240; m2 and m3 stay.
    assert_eq!(pool.evict_expired(255), vec!["m-old"]);
    assert_eq!(pool.mux_conn(m1), None);
    assert!(pool.mux_conn(m2).is_some() && pool.mux_conn(m3).is_some());
    // At t=270: m3 (created=215, age=55 >= 50) expires; m2 (created=230, age=40) stays.
    assert_eq!(pool.evict_expired(270), vec!["m-mid"]);
    assert_eq!(pool.mux_conn(m3), None);
    assert!(pool.mux_conn(m2).is_some());
}

#[test]
fn passive_health_backoff_tracks_failures_and_recovers() {
    let cfg = PoolConfig::new().with_health_failure_threshold(2).with_health_base_backoff_secs(5).with_health_max_backoff_secs(15);
    let mut pool: ConnectionPool<&'static str> = ConnectionPool::new(cfg);
    let k = PoolKey::new(b"https", b"flaky.example", 443);

    assert!(pool.is_endpoint_healthy(&k, 100));
    assert_eq!(pool.endpoint_failure_count(&k), 0);

    // 1st failure: below threshold (2), still healthy.
    assert_eq!(pool.record_endpoint_failure(&k, 100), None);
    assert!(pool.is_endpoint_healthy(&k, 100));
    assert_eq!(pool.endpoint_failure_count(&k), 1);

    // 2nd failure: reaches threshold -> backoff 5s (until 105).
    assert_eq!(pool.record_endpoint_failure(&k, 100), Some(105));
    assert!(!pool.is_endpoint_healthy(&k, 100));
    assert_eq!(pool.endpoint_backoff_until(&k, 100), Some(105));
    assert_eq!(pool.acquire_key(&k, 104), Err(PoolError::EndpointUnhealthy));

    // 3rd failure at t=105: exponential backoff 10s (until 115).
    assert_eq!(pool.record_endpoint_failure(&k, 105), Some(115));
    assert_eq!(pool.acquire_key(&k, 114), Err(PoolError::EndpointUnhealthy));

    // 4th failure at t=115: capped at max_backoff_secs=15s (until 130).
    assert_eq!(pool.record_endpoint_failure(&k, 115), Some(130));
    assert_eq!(pool.endpoint_backoff_until(&k, 115), Some(130));

    // Once backoff expires at t=130, endpoint is healthy and acquire succeeds.
    assert!(pool.is_endpoint_healthy(&k, 130));
    assert_eq!(pool.acquire_key(&k, 130), Ok(AcquireOutcome::NeedNew));

    // Recording success resets failure count and clears backoff.
    pool.record_endpoint_success(&k);
    assert_eq!(pool.endpoint_failure_count(&k), 0);
    assert_eq!(pool.endpoint_backoff_until(&k, 130), None);
}
