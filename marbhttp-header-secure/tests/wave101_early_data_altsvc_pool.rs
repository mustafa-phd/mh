use marbhttp_header_secure::{
    binary_http::{write_http1_request, write_http1_response},
    decode_combined,
    early_data::{
        can_retry_after_425, encode_too_early_http1, has_early_data_header, is_idempotent_method, is_safe_method, EarlyData, EarlyDataDecision, EarlyDataError, EarlyDataPolicy, EarlyDataRequest, TooEarlyReason,
        EARLY_DATA_HEADER_NAME, TOO_EARLY_H2_H3_HEADERS, TOO_EARLY_HTTP1_RESPONSE, TOO_EARLY_STATUS,
    },
    ByteSink, Header, KnownHeader, SinkOverflow, SliceSink, Span, TypedHeader, TypedHeaderName,
};

#[test]
fn early_data_header_parse_encode_and_typed_header() {
    assert_eq!(EarlyData::NAME, TypedHeaderName::Custom(EARLY_DATA_HEADER_NAME));
    assert_eq!(KnownHeader::COUNT, 70);

    let ed = EarlyData::parse(b"1").unwrap();
    assert_eq!(ed.as_bytes(), b"1");
    assert_eq!(EarlyData::parse(b" \t1\t "), Ok(EarlyData));
    assert_eq!(EarlyData::parse(b""), Err(EarlyDataError::Empty));
    assert_eq!(EarlyData::parse(b"   "), Err(EarlyDataError::Empty));
    assert_eq!(EarlyData::parse(b"0"), Err(EarlyDataError::InvalidValue));
    assert_eq!(EarlyData::parse(b"1, 1"), Err(EarlyDataError::InvalidValue));
    assert_eq!(EarlyData::parse(b"true"), Err(EarlyDataError::InvalidValue));

    let mut buf = [0u8; 4];
    let mut sink = SliceSink::new(&mut buf);
    assert_eq!(TypedHeader::encode(&ed, &mut sink), Ok(1));
    assert_eq!(sink.as_slice(), b"1");

    let mut empty = [0u8; 0];
    let mut tiny = SliceSink::new(&mut empty);
    assert_eq!(ed.encode(&mut tiny), Err(SinkOverflow));

    // CombinableTypedHeader for multiple Early-Data: 1 lines
    assert_eq!(decode_combined::<EarlyData>([b"1".as_slice(), b" 1 ".as_slice()].into_iter()), Some(Ok(EarlyData)));
    assert_eq!(decode_combined::<EarlyData>([b"1".as_slice(), b"2".as_slice()].into_iter()), Some(Err(EarlyDataError::InvalidValue)));

    // RFC 8470 §5.1 multi-header presence ignores non-"1" values
    assert!(has_early_data_header([(b"Host".as_slice(), b"example.com".as_slice()), (b"Early-Data".as_slice(), b"0".as_slice()), (b"early-data".as_slice(), b" 1 ".as_slice())]));
    assert!(!has_early_data_header([(b"Early-Data".as_slice(), b"0".as_slice()), (b"Early-Data".as_slice(), b"2".as_slice())]));
}

#[test]
fn early_data_policy_rfc8470_semantics_and_425_helpers() {
    assert!(is_safe_method(b"GET") && is_safe_method(b"HEAD") && is_safe_method(b"OPTIONS") && is_safe_method(b"TRACE"));
    assert!(!is_safe_method(b"PUT") && !is_safe_method(b"DELETE") && !is_safe_method(b"POST") && !is_safe_method(b"get"));
    assert!(is_idempotent_method(b"PUT") && is_idempotent_method(b"DELETE") && is_idempotent_method(b"GET"));
    assert!(!is_idempotent_method(b"POST") && !is_idempotent_method(b"PATCH"));

    let default_policy = EarlyDataPolicy::new();

    // Non-early-data requests are always allowed regardless of method
    let post_normal = EarlyDataRequest::new(b"POST", b"/orders");
    assert!(!post_normal.is_early_data());
    assert_eq!(default_policy.evaluate(&post_normal), EarlyDataDecision::Allow);

    // Transport 0-RTT GET without Early-Data header -> AllowAndForwardHeader (RFC 8470 §5.1)
    let get_0rtt = EarlyDataRequest::new(b"GET", b"/items").with_received_in_early_data(true);
    assert!(get_0rtt.must_add_early_data_header());
    let dec = default_policy.evaluate(&get_0rtt);
    assert_eq!(dec, EarlyDataDecision::AllowAndForwardHeader);
    assert!(dec.is_allowed() && !dec.is_rejected() && dec.should_add_early_data_header() && dec.status_code().is_none());

    // Transport 0-RTT GET already carrying Early-Data: 1 -> Allow (no duplicate header needed)
    let get_0rtt_hdr = get_0rtt.with_has_early_data_header(true);
    assert!(!get_0rtt_hdr.must_add_early_data_header());
    assert_eq!(default_policy.evaluate(&get_0rtt_hdr), EarlyDataDecision::Allow);

    // Default policy rejects unsafe methods (POST, PUT, DELETE, PATCH)
    for m in [b"POST".as_slice(), b"PUT", b"DELETE", b"PATCH"] {
        let dec = default_policy.evaluate_method(m, true);
        assert_eq!(dec, EarlyDataDecision::RejectTooEarly(TooEarlyReason::UnsafeMethod));
        assert!(dec.is_rejected() && !dec.is_allowed() && dec.status_code() == Some(TOO_EARLY_STATUS));
    }

    // Opting into idempotent methods allows PUT/DELETE while still rejecting POST/PATCH
    let idemp_policy = EarlyDataPolicy::new().with_allow_idempotent_methods(true);
    assert_eq!(idemp_policy.evaluate_method(b"PUT", true), EarlyDataDecision::Allow);
    assert_eq!(idemp_policy.evaluate_method(b"DELETE", true), EarlyDataDecision::Allow);
    assert_eq!(idemp_policy.evaluate_method(b"POST", true), EarlyDataDecision::RejectTooEarly(TooEarlyReason::NonIdempotentMethod));

    // Strict policy rejects query strings and authenticated requests
    let strict = EarlyDataPolicy::strict();
    let get_query = EarlyDataRequest::new(b"GET", b"/search?q=1").with_has_early_data_header(true);
    assert_eq!(strict.evaluate(&get_query), EarlyDataDecision::RejectTooEarly(TooEarlyReason::QueryStringDisallowed));
    let get_auth = EarlyDataRequest::new(b"GET", b"/me").with_has_early_data_header(true).with_has_credentials(true);
    assert_eq!(strict.evaluate(&get_auth), EarlyDataDecision::RejectTooEarly(TooEarlyReason::AuthenticatedDisallowed));
    let get_clean = EarlyDataRequest::new(b"GET", b"/static/app.js").with_has_early_data_header(true);
    assert_eq!(strict.evaluate(&get_clean), EarlyDataDecision::Allow);

    // Reject-all policy rejects even clean GET
    let reject_all = EarlyDataPolicy::reject_all();
    assert_eq!(reject_all.evaluate(&get_clean), EarlyDataDecision::RejectTooEarly(TooEarlyReason::PolicyRejectAll));

    // 425 Too Early helpers
    assert!(can_retry_after_425(true));
    assert!(!can_retry_after_425(false));
    assert_eq!(TOO_EARLY_H2_H3_HEADERS, [(b":status".as_slice(), b"425".as_slice()), (b"content-length".as_slice(), b"0".as_slice())]);

    let mut out = [0u8; 64];
    let mut sink = SliceSink::new(&mut out);
    let n = encode_too_early_http1(&mut sink).unwrap();
    assert_eq!(n, TOO_EARLY_HTTP1_RESPONSE.len());
    assert_eq!(sink.as_slice(), TOO_EARLY_HTTP1_RESPONSE);

    let mut small = [0u8; 10];
    let mut small_sink = SliceSink::new(&mut small);
    assert_eq!(encode_too_early_http1(&mut small_sink), Err(SinkOverflow));
    assert_eq!(small_sink.len(), 0);

    #[cfg(feature = "alloc")]
    {
        let head = marbhttp_header_secure::early_data::too_early_response_head().unwrap();
        assert_eq!(head.status(), 425);
        assert_eq!(head.headers().get(KnownHeader::ContentLength), Some(b"0".as_slice()));
    }
}

#[cfg(feature = "alloc")]
#[test]
fn altsvc_cache_ttl_clear_persist_and_broken_backoff() {
    use marbhttp_header_secure::{AltSvcCache, AltSvcCacheConfig, OriginKey};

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

#[cfg(feature = "alloc")]
#[test]
fn connection_pool_lifo_fifo_limits_ttl_and_graceful_drain() {
    use marbhttp_header_secure::{AcquireOutcome, ConnectionPool, OriginKey, PoolConfig, PoolError, ReuseOrder};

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

#[cfg(feature = "alloc")]
extern crate alloc;

struct CountingSink<'a> {
    inner: SliceSink<'a>,
    writes: usize,
}

impl<'a> CountingSink<'a> {
    fn new(buf: &'a mut [u8]) -> Self {
        Self { inner: SliceSink::new(buf), writes: 0 }
    }
}

impl ByteSink for CountingSink<'_> {
    fn try_push(&mut self, byte: u8) -> Result<(), SinkOverflow> {
        self.writes += 1;
        self.inner.try_push(byte)
    }

    fn try_extend_from_slice(&mut self, bytes: &[u8]) -> Result<(), SinkOverflow> {
        self.writes += 1;
        self.inner.try_extend_from_slice(bytes)
    }

    fn len(&self) -> usize {
        self.inner.len()
    }

    fn truncate(&mut self, len: usize) {
        self.inner.truncate(len);
    }
}

#[test]
fn binary_http_h1_stage_batches_cookies_and_headers_into_single_sink_write() {
    let mut raw = [0u8; 512];
    let mut pos = 0usize;
    let mut push = |s: &[u8]| -> Span {
        let off = pos as u32;
        raw[pos..pos + s.len()].copy_from_slice(s);
        pos += s.len();
        Span { off, len: s.len() as u32 }
    };

    let method = push(b"GET");
    let authority = push(b"example.com");
    let path = push(b"/api/v1/items");
    let h_accept = Header { name: push(b"accept"), value: push(b"application/json") };
    let h_c1 = Header { name: push(b"cookie"), value: push(b"a=1") };
    let h_c2 = Header { name: push(b"cookie"), value: push(b"b=2") };
    let h_c3 = Header { name: push(b"cookie"), value: push(b"c=3") };
    let h_c4 = Header { name: push(b"cookie"), value: push(b"d=4") };
    let regular = [h_accept, h_c1, h_c2, h_c3, h_c4];

    let mut out_buf = [0u8; 512];
    let mut sink = CountingSink::new(&mut out_buf);
    write_http1_request(method, Some(authority), Some(path), None, &regular, &raw[..pos], &mut sink).unwrap();

    assert_eq!(sink.inner.as_slice(), b"GET /api/v1/items HTTP/1.1\r\nhost: example.com\r\naccept: application/json\r\ncookie: a=1; b=2; c=3; d=4\r\n\r\n");
    // Entire request head including 4 coalesced cookie headers flushes in 1 sink write!
    assert_eq!(sink.writes, 1);

    // Response with oversized header (> 512B) writes cleanly with minimal sink flushes
    let mut resp_raw = [0u8; 1024];
    let mut rpos = 0usize;
    let mut rpush = |s: &[u8]| -> Span {
        let off = rpos as u32;
        resp_raw[rpos..rpos + s.len()].copy_from_slice(s);
        rpos += s.len();
        Span { off, len: s.len() as u32 }
    };
    let big_val = [b'x'; 600];
    let h_big = Header { name: rpush(b"x-big"), value: rpush(&big_val) };
    let h_cl = Header { name: rpush(b"content-length"), value: rpush(b"0") };
    let mut resp_out = [0u8; 1024];
    let mut rsink = CountingSink::new(&mut resp_out);
    write_http1_response(200, &[h_big, h_cl], &resp_raw[..rpos], &mut rsink).unwrap();
    assert!(rsink.inner.as_slice().starts_with(b"HTTP/1.1 200 \r\nx-big: "));
    assert!(rsink.inner.as_slice().ends_with(b"\r\ncontent-length: 0\r\n\r\n"));
    assert!(rsink.writes <= 4);
}
