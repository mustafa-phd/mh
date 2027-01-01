use marbhttp_header_secure::{
    base64::{decode_url_nopad_into_sink, encode_url_nopad_into_sink},
    cors::{CorsAllowedOrigins, CorsPolicy},
    redirect::RedirectSanitizeConfig,
    transcode::{is_compressible_content_type, parse_qvalue, AcceptEncoding, TranscodeEncoding, TranscodeError, DEFAULT_TRANSCODE_PREFERENCE},
    ByteSink, SinkOverflow, SliceSink,
};

#[test]
fn canonical_accept_encoding_qvalue_and_compressible_mime_helpers() {
    // parse_qvalue valid & boundary cases
    assert_eq!(parse_qvalue(b"0"), Some(0));
    assert_eq!(parse_qvalue(b"0."), Some(0));
    assert_eq!(parse_qvalue(b"0.000"), Some(0));
    assert_eq!(parse_qvalue(b"0.001"), Some(1));
    assert_eq!(parse_qvalue(b"0.5"), Some(500));
    assert_eq!(parse_qvalue(b"0.75"), Some(750));
    assert_eq!(parse_qvalue(b"1"), Some(1000));
    assert_eq!(parse_qvalue(b"1."), Some(1000));
    assert_eq!(parse_qvalue(b"1.000"), Some(1000));
    assert_eq!(parse_qvalue(b" 0.85 "), Some(850));

    // parse_qvalue invalid cases
    for bad in [b"".as_slice(), b"1.001", b"1.5", b"2", b"0.1234", b"0.a", b"-0.5", b".5"] {
        assert_eq!(parse_qvalue(bad), None, "expected None for {bad:?}");
    }

    // AcceptEncoding parsing, max-q deduplication, wildcard, and select_filtered
    let ae = AcceptEncoding::parse(b"gzip;q=0.8, x-gzip;q=0.2, br;q=0.9, zstd;q=1.0").unwrap();
    assert_eq!(ae.explicit_quality(TranscodeEncoding::Gzip), Some(800));
    assert_eq!(ae.quality(TranscodeEncoding::Gzip), 800);
    assert_eq!(ae.quality(TranscodeEncoding::Brotli), 900);
    assert_eq!(ae.quality(TranscodeEncoding::Zstd), 1000);
    assert_eq!(ae.explicit_quality(TranscodeEncoding::Identity), None);
    assert_eq!(ae.quality(TranscodeEncoding::Identity), 1);
    assert!(ae.accepts(TranscodeEncoding::Identity));
    assert_eq!(ae.wildcard_quality(), None);
    assert_eq!(ae.select(&DEFAULT_TRANSCODE_PREFERENCE, false), Some(TranscodeEncoding::Zstd));
    assert_eq!(ae.select_filtered(&DEFAULT_TRANSCODE_PREFERENCE, |e| e != TranscodeEncoding::Zstd), Some(TranscodeEncoding::Brotli));

    // Duplicate q parameter on a single coding is rejected
    assert_eq!(AcceptEncoding::parse(b"gzip;q=0.5;q=0.8"), Err(TranscodeError::InvalidAcceptEncoding));

    // Wildcard rejection suppresses implicit identity
    let no_id = AcceptEncoding::parse(b"br, *;q=0").unwrap();
    assert_eq!(no_id.wildcard_quality(), Some(0));
    assert!(no_id.accepts(TranscodeEncoding::Brotli));
    assert!(!no_id.accepts(TranscodeEncoding::Identity));
    assert!(!no_id.accepts(TranscodeEncoding::Gzip));

    // Empty header defaults to identity_only (q=1000)
    let empty = AcceptEncoding::parse(b"   ").unwrap();
    assert_eq!(empty, AcceptEncoding::identity_only());
    assert_eq!(empty.quality(TranscodeEncoding::Identity), 1000);

    // MIME compressibility parity (including OWS around `/` and octet-stream/br)
    assert!(is_compressible_content_type(b"text/html; charset=utf-8"));
    assert!(is_compressible_content_type(b" text / plain "));
    assert!(is_compressible_content_type(b"application/json"));
    assert!(is_compressible_content_type(b"image/svg+xml"));
    assert!(!is_compressible_content_type(b"image/png"));
    assert!(!is_compressible_content_type(b"image / jpeg"));
    assert!(!is_compressible_content_type(b"application/octet-stream"));
    assert!(!is_compressible_content_type(b"application/br"));
    assert!(!is_compressible_content_type(b"font/woff2"));
}

#[test]
fn builder_and_sink_uniformity_cors_redirect_and_base64() {
    // CorsPolicy with_seed + with_headers is order-independent
    let origins: &[&[u8]] = &[b"https://a.example", b"https://b.example"];
    let headers: &[&[u8]] = &[b"x-custom-a", b"x-custom-b", b"authorization"];
    let p1 = CorsPolicy::new(CorsAllowedOrigins::List(origins)).with_seed(0xdead_beef).with_headers(headers);
    let p2 = CorsPolicy::new(CorsAllowedOrigins::List(origins)).with_headers(headers).with_seed(0xdead_beef);
    assert_eq!(p1, p2);

    // RedirectSanitizeConfig exposes complete const_setters! including with_strip_credentials
    let cfg = RedirectSanitizeConfig::new().with_strip_credentials(false).with_strip_referer_on_downgrade(false).with_strip_sensitive_entries(false);
    assert!(!cfg.strip_credentials);
    assert!(!cfg.strip_referer_on_downgrade);
    assert!(!cfg.strip_sensitive_entries);

    // base64 sink helpers accept both concrete ByteSink and &mut dyn ByteSink
    let mut enc_buf = [0u8; 32];
    let mut enc_sink = SliceSink::new(&mut enc_buf);
    let n = encode_url_nopad_into_sink(b"wave114e", &mut enc_sink).unwrap();
    let mut dec_buf = [0u8; 32];
    let mut dec_sink = SliceSink::new(&mut dec_buf);
    let dyn_sink: &mut dyn ByteSink = &mut dec_sink;
    let m = decode_url_nopad_into_sink(&enc_buf[..n], dyn_sink, SinkOverflow).unwrap();
    assert_eq!(&dec_buf[..m], b"wave114e");
}

#[cfg(feature = "alloc")]
mod alloc_wave114e {
    extern crate alloc;
    use alloc::{format, vec::Vec};
    use marbhttp_header_secure::{
        altsvc::OriginKey,
        origin::OriginPayloadError,
        pool::{ConnectionPool, PoolConfig, PoolKey},
    };

    fn append_origin_entry(frame: &mut Vec<u8>, origin: &[u8]) {
        frame.extend_from_slice(&(origin.len() as u16).to_be_bytes());
        frame.extend_from_slice(origin);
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
}
