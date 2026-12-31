#[cfg(feature = "alloc")]
extern crate alloc;

#[test]
fn static_lookup_tables_are_64b_cache_line_aligned() {
    use marbhttp_header_secure::{_swar, HEX_LUT_STATIC, TE_TOKEN_CHARS_STATIC};

    let check = |ptr: *const (), name: &str| {
        assert_eq!(ptr.addr() % 64, 0, "{name} must be 64-byte aligned");
    };
    check(core::ptr::from_ref(&HEX_LUT_STATIC).cast(), "HEX_LUT_STATIC");
    check(core::ptr::from_ref(&TE_TOKEN_CHARS_STATIC).cast(), "TE_TOKEN_CHARS_STATIC");
    check(core::ptr::from_ref(&_swar::CHAR_FLAGS).cast(), "_swar::CHAR_FLAGS");
    check(core::ptr::from_ref(&_swar::DEC_PAIRS_STATIC).cast(), "_swar::DEC_PAIRS_STATIC");
    check(core::ptr::from_ref(&_swar::HEX_LOWER_STATIC).cast(), "_swar::HEX_LOWER_STATIC");
    check(core::ptr::from_ref(&_swar::HEX_UPPER_STATIC).cast(), "_swar::HEX_UPPER_STATIC");
    check(core::ptr::from_ref(&_swar::SHA256_K).cast(), "_swar::SHA256_K");
    check(core::ptr::from_ref(&_swar::SHA512_K).cast(), "_swar::SHA512_K");
}

#[cfg(feature = "std")]
mod vectored_http1_tests {
    use marbhttp_header_secure::{
        write_http1_request_map_vectored, write_http1_request_map_vectored_version, write_http1_request_vectored, write_http1_request_vectored_version, write_http1_response_map_vectored,
        write_http1_response_map_vectored_version, write_http1_response_vectored, write_http1_response_vectored_version, write_vectored_head_and_body, HeaderMap, Http1EncodeError, Http1WriteError, SecureConfig,
        SecureError,
    };
    use std::io::{self, ErrorKind, IoSlice, Write};

    struct ScriptedVectoredWriter {
        out: Vec<u8>,
        /// Script of outcomes per `write_vectored` call:
        /// - `Some(Ok(limit))` writes up to `limit` bytes across the provided slices (0 => WriteZero).
        /// - `Some(Err(kind))` returns an io::Error of `kind`.
        /// - `None` (or exhausted script) writes all bytes in one call.
        script: std::collections::VecDeque<Result<usize, ErrorKind>>,
        vectored_calls: usize,
        max_slices_seen: usize,
    }

    impl ScriptedVectoredWriter {
        fn new(script: impl IntoIterator<Item = Result<usize, ErrorKind>>) -> Self {
            Self { out: Vec::new(), script: script.into_iter().collect(), vectored_calls: 0, max_slices_seen: 0 }
        }
    }

    impl Write for ScriptedVectoredWriter {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.out.extend_from_slice(buf);
            Ok(buf.len())
        }

        fn write_vectored(&mut self, bufs: &[IoSlice<'_>]) -> io::Result<usize> {
            self.vectored_calls += 1;
            self.max_slices_seen = self.max_slices_seen.max(bufs.len());
            let limit = match self.script.pop_front() {
                Some(Err(kind)) => return Err(io::Error::new(kind, "scripted error")),
                Some(Ok(lim)) => lim,
                None => usize::MAX,
            };
            if limit == 0 {
                return Ok(0);
            }
            let mut written = 0usize;
            for b in bufs {
                if written >= limit {
                    break;
                }
                let take = (limit - written).min(b.len());
                self.out.extend_from_slice(&b[..take]);
                written += take;
            }
            Ok(written)
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn vectored_request_and_response_single_syscall_zero_copy() {
        let cfg = SecureConfig::new();
        let mut w = ScriptedVectoredWriter::new([]);
        let body = [IoSlice::new(b"hello "), IoSlice::new(b""), IoSlice::new(b"world!")];
        let n = write_http1_request_vectored(&mut w, b"POST", b"/submit", &[(b"host", b"example.com"), (b"content-length", b"12")], &body, &cfg).unwrap();
        let expected = b"POST /submit HTTP/1.1\r\nhost: example.com\r\ncontent-length: 12\r\n\r\nhello world!";
        assert_eq!(n, expected.len());
        assert_eq!(w.out, expected);
        assert_eq!(w.vectored_calls, 1);
        assert_eq!(w.max_slices_seen, 3); // head + 2 non-empty body slices

        let mut rw = ScriptedVectoredWriter::new([]);
        let rbody = [IoSlice::new(b"{\"ok\":true}")];
        let rn = write_http1_response_vectored(&mut rw, 200, &[(b"content-length", b"11")], &rbody, &cfg).unwrap();
        let rexpected = b"HTTP/1.1 200 OK\r\ncontent-length: 11\r\n\r\n{\"ok\":true}";
        assert_eq!(rn, rexpected.len());
        assert_eq!(rw.out, rexpected);
        assert_eq!(rw.vectored_calls, 1);
        assert_eq!(rw.max_slices_seen, 2);
    }

    #[test]
    fn vectored_handles_partial_writes_interrupted_and_empty_bodies() {
        let cfg = SecureConfig::new();

        // Empty body -> single write of head only
        let mut w_empty = ScriptedVectoredWriter::new([]);
        let n_empty = write_http1_request_vectored(&mut w_empty, b"GET", b"/", &[(b"host", b"a.test")], &[], &cfg).unwrap();
        assert_eq!(w_empty.out, b"GET / HTTP/1.1\r\nhost: a.test\r\n\r\n");
        assert_eq!(n_empty, w_empty.out.len());
        assert_eq!(w_empty.vectored_calls, 1);

        // Both empty head and empty body slices -> 0 calls
        let mut w_noop = ScriptedVectoredWriter::new([]);
        assert_eq!(write_vectored_head_and_body(&mut w_noop, b"", &[IoSlice::new(b""), IoSlice::new(b"")]).unwrap(), 0);
        assert_eq!(w_noop.vectored_calls, 0);

        // Partial writes splitting head, spanning head->body boundary, Interrupted retries, mid-slice splits
        let mut w_part = ScriptedVectoredWriter::new([
            Err(ErrorKind::Interrupted),
            Ok(5),  // mid-head
            Ok(10), // still in head
            Err(ErrorKind::Interrupted),
            Ok(25), // crosses end of head into body[0]
            Ok(3),  // mid-body[0] -> body[1]
            Ok(1),  // single byte
            Err(ErrorKind::Interrupted),
            Ok(100), // rest
        ]);
        let body = [IoSlice::new(b"alpha-"), IoSlice::new(b""), IoSlice::new(b"beta-"), IoSlice::new(b"gamma")];
        let n = write_http1_response_vectored_version(&mut w_part, 0, 201, &[(b"content-length", b"16")], &body, &cfg).unwrap();
        let expected = b"HTTP/1.0 201 Created\r\ncontent-length: 16\r\n\r\nalpha-beta-gamma";
        assert_eq!(n, expected.len());
        assert_eq!(w_part.out, expected);
        assert!(w_part.vectored_calls >= 6);
    }

    #[test]
    fn vectored_write_zero_and_hard_io_error_and_security_rejection() {
        let cfg = SecureConfig::new();

        // WriteZero stops immediately
        let mut w_zero = ScriptedVectoredWriter::new([Ok(4), Ok(0)]);
        let err = write_http1_request_vectored(&mut w_zero, b"GET", b"/", &[(b"host", b"ex.com")], &[IoSlice::new(b"abc")], &cfg).unwrap_err();
        match err {
            Http1WriteError::Io(e) => assert_eq!(e.kind(), ErrorKind::WriteZero),
            other => panic!("expected WriteZero, got {other:?}"),
        }

        // Non-Interrupted I/O error propagates
        let mut w_err = ScriptedVectoredWriter::new([Err(ErrorKind::BrokenPipe)]);
        let err = write_http1_response_vectored(&mut w_err, 200, &[], &[IoSlice::new(b"hi")], &cfg).unwrap_err();
        match err {
            Http1WriteError::Io(e) => assert_eq!(e.kind(), ErrorKind::BrokenPipe),
            other => panic!("expected BrokenPipe, got {other:?}"),
        }

        // Security validation failure aborts before touching writer
        let mut w_sec = ScriptedVectoredWriter::new([]);
        let err = write_http1_request_vectored(&mut w_sec, b"GET", b"/", &[], &[], &cfg).unwrap_err();
        match err {
            Http1WriteError::Encode(Http1EncodeError::Security(SecureError::MissingHost)) => {}
            other => panic!("expected MissingHost, got {other:?}"),
        }
        assert_eq!(w_sec.vectored_calls, 0);
        assert!(w_sec.out.is_empty());
    }

    #[test]
    fn vectored_large_head_fallback_many_body_slices_and_header_map_variants() {
        let cfg = SecureConfig::new();

        // Head > 1024B triggers BoundedVecSink fallback cleanly
        let big_val = vec![b'a'; 1400];
        let mut w_big = ScriptedVectoredWriter::new([]);
        let n = write_http1_request_vectored_version(&mut w_big, b"PUT", b"/upload", 1, &[(b"host", b"big.example"), (b"x-pad", &big_val), (b"content-length", b"4")], &[IoSlice::new(b"done")], &cfg).unwrap();
        assert_eq!(n, w_big.out.len());
        assert!(w_big.out.starts_with(b"PUT /upload HTTP/1.1\r\nhost: big.example\r\nx-pad: "));
        assert!(w_big.out.ends_with(b"\r\ncontent-length: 4\r\n\r\ndone"));
        assert_eq!(w_big.vectored_calls, 1);

        // > 64 body slices batches across multiple write_vectored calls without heap allocation
        let chunks: Vec<[u8; 2]> = (0..90u8).map(|i| [b'a' + (i % 26), b'0' + (i % 10)]).collect();
        let slices: Vec<IoSlice<'_>> = chunks.iter().map(|c| IoSlice::new(c)).collect();
        let mut w_many = ScriptedVectoredWriter::new([]);
        let total = write_vectored_head_and_body(&mut w_many, b"HEAD:", &slices).unwrap();
        assert_eq!(total, 5 + 90 * 2);
        assert_eq!(w_many.out.len(), total);
        assert!(w_many.out.starts_with(b"HEAD:a0b1"));
        assert_eq!(w_many.vectored_calls, 2);

        // HeaderMap variants (HTTP/1.1 & HTTP/1.0)
        let mut req_map = HeaderMap::new();
        req_map.append(b"host", b"map.example").unwrap();
        req_map.append(b"content-length", b"3").unwrap();
        let mut wm1 = ScriptedVectoredWriter::new([]);
        let n1 = write_http1_request_map_vectored(&mut wm1, b"POST", b"/m", &req_map, &[IoSlice::new(b"xyz")], &cfg).unwrap();
        assert_eq!(n1, wm1.out.len());
        assert_eq!(wm1.out, b"POST /m HTTP/1.1\r\nhost: map.example\r\ncontent-length: 3\r\n\r\nxyz");

        let mut wm0 = ScriptedVectoredWriter::new([]);
        write_http1_request_map_vectored_version(&mut wm0, b"GET", b"/v0", 0, &req_map, &[], &cfg).unwrap();
        assert!(wm0.out.starts_with(b"GET /v0 HTTP/1.0\r\n"));

        let mut resp_map = HeaderMap::new();
        resp_map.append(b"content-length", b"2").unwrap();
        let mut wrm1 = ScriptedVectoredWriter::new([]);
        write_http1_response_map_vectored(&mut wrm1, 200, &resp_map, &[IoSlice::new(b"ok")], &cfg).unwrap();
        assert_eq!(wrm1.out, b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok");

        let mut wrm0 = ScriptedVectoredWriter::new([]);
        write_http1_response_map_vectored_version(&mut wrm0, 0, 404, &resp_map, &[IoSlice::new(b"no")], &cfg).unwrap();
        assert_eq!(wrm0.out, b"HTTP/1.0 404 Not Found\r\ncontent-length: 2\r\n\r\nno");
    }
}

#[cfg(feature = "alloc")]
mod upgraded_pool_tests {
    use super::alloc;
    use marbhttp_header_secure::{
        origin::encode_payload_into, AcquireOutcome, AltSvcCache, AltSvcCacheConfig, AltSvcPoolDecision, ConnectionPool, MuxAcquireOutcome, MuxConnState, MuxReleaseOutcome, OriginKey, PoolConfig, PoolError, PoolKey,
        SliceSink,
    };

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
            let host = alloc::format!("o{i}.example.com");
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
        let mut frame_buf = [0u8; 128];
        let mut sink = SliceSink::new(&mut frame_buf);
        let flen = encode_payload_into(&[b"https://b.example.com", b"not-a-valid-origin"], &mut sink).unwrap();
        assert_eq!(pool.register_coalesced_origin_frame(h2_id, &frame_buf[..flen]), Ok(1));

        // 4) Request for origin_b in SAME TLS context coalesces onto h2_id!
        let base_b_same_tls = PoolKey::from_origin(origin_b.clone()).with_tls_context_id(7);
        assert_eq!(pool.select_and_acquire_mux(&base_b_same_tls, &alt_svc, &[b"h3", b"h2"], 1006), Ok(AltSvcPoolDecision::Coalesced { id: h2_id, via_key: h2_target.clone(), active_streams: 2, max_streams: 10 }));

        // 5) Request for origin_b in DIFFERENT TLS context MUST NOT coalesce!
        let base_b_other_tls = PoolKey::from_origin(origin_b).with_tls_context_id(99);
        assert_eq!(pool.select_and_acquire_mux(&base_b_other_tls, &alt_svc, &[b"h3", b"h2"], 1006), Ok(AltSvcPoolDecision::OriginNeedNew { target_key: base_b_other_tls }));
    }
}
