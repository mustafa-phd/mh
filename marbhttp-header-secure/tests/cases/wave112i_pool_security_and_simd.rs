use marbhttp_header_secure::{validate_response_headers, value_control_free, Header, SecureConfig, Span};

#[test]
fn value_control_free_and_relaxed_accumulated_simd_boundaries() {
    let lengths = [0usize, 1, 3, 4, 7, 8, 15, 16, 31, 32, 33, 63, 64, 65, 95, 96, 97, 127, 128, 129, 217, 231, 256, 300];
    let mut buf = [b'a'; 300];

    for &len in &lengths {
        let slice = &mut buf[..len];
        slice.fill(b'x');
        assert!(value_control_free(slice), "clean len={len}");

        // Tab is permitted in strict control-free values (via slow-path fallback)
        if len > 0 {
            for pos in [0, len / 2, len - 1] {
                slice[pos] = b'\t';
                assert!(value_control_free(slice), "tab allowed len={len} pos={pos}");
                slice[pos] = b'x';
            }
        }

        // Forbidden control bytes at every critical boundary position
        for bad in [0x00u8, 0x01, 0x08, 0x0a, 0x0d, 0x1f, 0x7f] {
            for pos in [0, 1, 31, 32, 63, 64, 95, 96, 127, 128, len.saturating_sub(33), len.saturating_sub(32), len.saturating_sub(1)] {
                if pos < len {
                    slice[pos] = bad;
                    assert!(!value_control_free(slice), "bad=0x{bad:02x} len={len} pos={pos}");
                    slice[pos] = b'x';
                }
            }
        }
    }

    // Exercise relaxed response value validation path (`value_relaxed_free_ge32`)
    // across lengths >= 32 (32, 63, 64, 65, 96, 128, 217, 231)
    let cfg_relaxed = SecureConfig::new().with_allow_relaxed_header_values(true);
    let mut resp = [0u8; 320];
    let prefix = b"HTTP/1.1 200 OK\r\nX-Cookie: ";
    for &vlen in &[32usize, 63, 64, 65, 96, 128, 217, 231] {
        let total = prefix.len() + vlen + 4;
        resp[..prefix.len()].copy_from_slice(prefix);
        resp[prefix.len()..prefix.len() + vlen].fill(b'v');
        resp[prefix.len() + vlen..total].copy_from_slice(b"\r\n\r\n");
        let hdrs = [Header { name: Span { off: 17, len: 8 }, value: Span { off: 27, len: vlen as u32 } }];
        // Clean relaxed value with non-NUL/CR/LF control byte 0x01 passes under relaxed response values
        resp[prefix.len() + vlen - 1] = 0x01;
        assert!(validate_response_headers(&resp[..total], &hdrs, &cfg_relaxed, 1, Some(200)).is_ok(), "relaxed 0x01 vlen={vlen}");

        // NUL, CR, LF must be rejected even under relaxed response values at start, middle, and end
        for bad in [0x00u8, b'\r', b'\n'] {
            for pos in [0, 31, 32, 63, 64, vlen / 2, vlen - 1] {
                if pos < vlen {
                    resp[prefix.len() + pos] = bad;
                    assert!(validate_response_headers(&resp[..total], &hdrs, &cfg_relaxed, 1, Some(200)).is_err(), "relaxed bad=0x{bad:02x} vlen={vlen} pos={pos}");
                    resp[prefix.len() + pos] = b'v';
                }
            }
        }
    }
}

#[cfg(feature = "alloc")]
mod alloc_tests {
    extern crate alloc;

    use marbhttp_header_secure::{
        altsvc::{AltSvcCache, AltSvcCacheConfig, OriginKey},
        origin::{encode_payload_into, OriginPayloadError},
        pool::{AcquireOutcome, AltSvcPoolDecision, ConnectionPool, DialOutcome, MuxAcquireOutcome, PoolConfig, PoolError, PoolKey},
        SliceSink,
    };

    #[test]
    fn origin_frame_rejects_http_origins_and_cleartext_conns() {
        let mut pool: ConnectionPool<&'static str> = ConnectionPool::new(PoolConfig::new());

        let https_a = PoolKey::new(b"https", b"a.example.com", 443).with_alpn(b"h2");
        let http_a = PoolKey::new(b"http", b"a.example.com", 80).with_alpn(b"h2c");
        let https_id = pool.register_mux_conn(&https_a, "h2-tls", 100, 1, 100).unwrap();
        let http_id = pool.register_mux_conn(&http_a, "h2c-clear", 100, 1, 100).unwrap();

        // 1. Mixed ORIGIN frame on HTTPS conn: http:// and ftp:// origins are ignored, https:// is accepted.
        let mut buf = [0u8; 256];
        let mut sink = SliceSink::new(&mut buf);
        let n = encode_payload_into(&[b"http://b.example.com", b"http://c.example.com:8080", b"ftp://d.example.com:21", b"https://b.example.com", b"HTTPS://C.EXAMPLE.COM:8443"], &mut sink).unwrap();
        assert_eq!(pool.register_coalesced_origin_frame(https_id, &buf[..n]), Ok(2));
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
        let mut buf2 = [0u8; 128];
        let mut sink2 = SliceSink::new(&mut buf2);
        let n2 = encode_payload_into(&[b"https://victim.example.com", b"http://victim.example.com"], &mut sink2).unwrap();
        assert_eq!(pool.register_coalesced_origin_frame(http_id, &buf2[..n2]), Ok(0));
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

        let mut buf = [0u8; 64];
        let mut sink = SliceSink::new(&mut buf);
        let n = encode_payload_into(&[b"https://b.example.com:443"], &mut sink).unwrap();
        assert_eq!(pool.register_coalesced_origin_frame(https_id, &buf[..n]), Ok(1));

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

        let mut buf = [0u8; 64];
        let mut sink = SliceSink::new(&mut buf);
        let n = encode_payload_into(&[b"https://b.example.com"], &mut sink).unwrap();
        assert_eq!(pool.register_coalesced_origin_frame(id, &buf[..n]), Ok(0));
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
}
