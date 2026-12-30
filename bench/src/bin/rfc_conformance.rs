use bench::items;

items! {
    use bench::{die_arg, diff_oracle::{check_monotonic_secure, drive_sse, trim_ows, RequestOracle, ResponseOracle}, loopback::{h1_exchange, h2_connect_and_handshake, h2c_client_roundtrip, read_h2_frame, serve_h2_conn, spawn_h1_loopback, spawn_h2_loopback, H1_LOOPBACK_CASES}, parse_flags, parse_json_value, take_flag_val, DiffReport, JVal};
    use marbhttp_body::{decode_chunked_with_trailers, BodyConfig};
    use marbhttp_body_secure::{decode_secure_chunked_with_trailers, SecureBodyConfig};
    use marbhttp_h2::{encode_frame, huffman_decode, huffman_encode, parse_frame, validate_h2_request, validate_h2_response, validate_h2_trailers, ErrorCode, Frame, FrameHeader, FrameType, H2Config, H2Connection, H2Event, HeaderBlockScratch, HpackDecoder, HpackEncoder, StreamPriority, CLIENT_PREFACE, MIN_MAX_FRAME_SIZE};
    use marbhttp_h3::{decode_capsule, decode_varint, decode_varint_minimal, encode_capsule, encode_encoder_instruction, encode_h3_frame, encode_varint, parse_h3_frame, validate_h3_request, validate_h3_response, validate_h3_trailers, Capsule, H3Config, H3Connection, H3Error, H3Frame, H3Priority, QpackDecodeStatus, QpackDecoder, QpackEncoder, QpackEncoderInstruction, QpackScratch};
    use marbhttp_header::{cond::{if_match, if_none_match, parse_cache_control, parse_etag, parse_http_date}, lazy, media::{parse_accept_encoding, parse_media_type, AcceptEncoding}, range::{parse_byte_ranges_into, parse_content_range, parse_if_range, resolve_byte_ranges, ByteRangeSpec, ContentRange, IfRange, ResolvedByteRange}, span::{self, Request as SpanReq, Response as SpanResp, SecureConfig, SecureResponseStatus, SecureStatus}, uri::{parse_authority_bytes, parse_target_bytes, parse_target_with_browser, TargetForm}};
    use marbhttp_header_secure::{cookie::{parse_cookies, parse_set_cookie, SameSite}, sfv, Span};
    use std::{collections::HashMap, fs, io::Write, net::{TcpListener, TcpStream}, path::{Path, PathBuf}, process::{Command, ExitCode}, sync::{atomic::{AtomicBool, Ordering}, Arc}, thread};
    type HeaderList<'a> = &'a [(&'a [u8], &'a [u8])];
    #[derive(Debug, Default, Clone, Copy, PartialEq, Eq)] struct ConformanceReport { passed: usize, failed: usize, skipped: usize }
    impl ConformanceReport {
        fn check(&mut self, s: &str, n: &str, c: bool, d: &str) { if c { self.passed += 1; } else { self.failed += 1; eprintln!("[FAIL] {s}::{n}: {d}"); } }
        fn check_all(&mut self, s: &str, cs: &[(&str, bool, &str)]) { cs.iter().for_each(|&(n, c, d)| self.check(s, n, c, d)); }
        fn check_map<T>(&mut self, s: &str, xs: &[(&str, T)], mut p: impl FnMut(&T) -> bool, d: &str) { xs.iter().for_each(|(n, v)| self.check(s, n, p(v), d)); }
        fn skip(&mut self, s: &str, n: &str, d: &str, strict: bool) { if strict { self.check(s, n, false, d); } else { self.skipped += 1; eprintln!("[SKIP] {s}::{n}: {d}"); } }
    }
    impl DiffReport for ConformanceReport { fn has_failures(&self) -> bool { self.failed > 0 } }
    fn h1_req_ok(raw: &[u8]) -> bool { matches!(span::parse_request_secure_default(raw, &mut SpanReq::default()), Ok(SecureStatus::Complete(_))) }
    fn h1_resp_ok(raw: &[u8]) -> bool { matches!(span::parse_response_secure_default(raw, &mut SpanResp::default()), Ok(SecureResponseStatus::Complete(_))) }
    fn h2_dec(pairs: HeaderList<'_>, sc: &mut HeaderBlockScratch) -> bool { let mut b = Vec::new(); HpackEncoder::new(0).encode_into(pairs, &mut b); HpackDecoder::default().decode_into(&b, sc, 65_536).is_ok() }
    fn h3_dec(pairs: HeaderList<'_>, sc: &mut QpackScratch) -> bool { let mut b = Vec::new(); QpackEncoder::new(0, false).encode_field_section(pairs, &mut b, None); QpackDecoder::new(0, 0).decode_field_section(&b, sc, 65_536).is_ok() }
    fn get_req_with<'a>(e: (&'a [u8], &'a [u8])) -> [(&'a [u8], &'a [u8]); 4] { [(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/"), e] }

    fn run_rfc9110_9111_9112_h1spec(r: &mut ConformanceReport) {
        let (s, bcfg, scfg, mut out, folded) = ("rfc9110_9111_9112", BodyConfig::default(), SecureBodyConfig::default(), Vec::new(), b"GET / HTTP/1.1\r\nHost: a\r\nX-A: 1\r\n 2\r\n\r\n");
        let ok_ext = decode_chunked_with_trailers(b"5;ext=1;q=\"a\\\"b\"\r\nhello\r\n0\r\n\r\n", &bcfg, |c| out.extend_from_slice(c));
        let (cc, mut specs, mut res, st, wk) = (parse_cache_control(b"public, max-age=3600, s-maxage=60, stale-while-revalidate=30, immutable, must-revalidate").ok(), [ByteRangeSpec::From(0); 8], [ResolvedByteRange { start: 0, end: 0 }; 8], parse_etag(b"\"v1\"").ok(), parse_etag(b"W/\"v1\"").ok());
        r.check_all(s, &[
            ("valid_get_11", h1_req_ok(b"GET /index.html HTTP/1.1\r\nHost: example.com\r\n\r\n"), "valid GET rejected"), ("valid_resp_200", h1_resp_ok(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"), "valid 200 rejected"),
            ("obs_fold_resp", !h1_resp_ok(b"HTTP/1.1 200 OK\r\nX-A: 1\r\n 2\r\n\r\n"), "obs-fold response"), ("lazy_detects_obs_fold", lazy::parse_head(folded).is_ok_and(|(h, _)| lazy::has_folded_line(folded, &h)), "lazy obs-fold"),
            ("chunk_ext_valid", ok_ext.is_ok() && out == b"hello", "valid chunk-ext"), ("cc_valid_directives", cc.is_some_and(|c| c.public() && c.immutable() && c.must_revalidate() && c.max_age == Some(3600) && c.s_maxage == Some(60) && c.stale_while_revalidate == Some(30)), "Cache-Control"),
            ("cc_quoted_private", parse_cache_control(b"private=\"Set-Cookie, Authorization\", no-store").is_ok(), "quoted CC"), ("cc_invalid_neg_age_ignored", parse_cache_control(b"max-age=-1").is_ok_and(|c| c.max_age.is_none()), "neg max-age"),
            ("cc_invalid_alpha_age_ignored", parse_cache_control(b"max-age=abc").is_ok_and(|c| c.max_age.is_none()), "alpha max-age"), ("cc_empty_value_rejected", parse_cache_control(b"max-age=").is_err(), "empty directive"),
            ("range_valid_multi", parse_byte_ranges_into(b"bytes=0-499, 500-999, -200, 9000-", &mut specs) == Ok(4), "multi-range"), ("range_invalid_rev", parse_byte_ranges_into(b"bytes=10-5", &mut specs).is_err(), "reversed range"),
            ("range_zero_suffix_unsat", parse_byte_ranges_into(b"bytes=-0", &mut specs) == Ok(1) && specs[0] == ByteRangeSpec::Suffix(0) && resolve_byte_ranges(&specs[..1], 1000, &mut res) == Ok(0), "bytes=-0"),
            ("range_invalid_overflow", parse_byte_ranges_into(b"bytes=18446744073709551616-0", &mut specs).is_err(), "overflow range"), ("content_range_valid", parse_content_range(b"bytes 0-499/1234") == Ok(ContentRange::Bytes { start: 0, end: 499, complete_len: Some(1234) }), "CR valid"),
            ("content_range_unsat", parse_content_range(b"bytes */1234") == Ok(ContentRange::Unsatisfied { complete_len: 1234 }), "CR unsat"), ("content_range_bad_bounds", parse_content_range(b"bytes 500-400/1234").is_err(), "CR inverted"),
            ("if_range_strong_etag", matches!(parse_if_range(b"\"abc\""), Ok(IfRange::EntityTag(b"\"abc\""))), "strong If-Range"), ("if_range_weak_etag_rejected", parse_if_range(b"W/\"abc\"").is_err(), "weak If-Range"),
            ("if_range_http_date", matches!(parse_if_range(b"Wed, 21 Oct 2015 07:28:00 GMT"), Ok(IfRange::HttpDate(_))), "date If-Range"), ("etag_strong_weak_semantics", st.is_some_and(|st| wk.is_some_and(|wk| st.weak_eq(&wk) && !st.strong_eq(&wk) && st.strong_eq(&st) && !wk.strong_eq(&wk))), "ETag"),
            ("if_match_rejects_weak", st.is_some_and(|st| if_match(b"W/\"v1\"", Some(&st)) == Ok(false)), "If-Match weak"), ("if_none_match_uses_weak", st.is_some_and(|st| if_none_match(b"W/\"v1\"", Some(&st)) == Ok(false)), "If-None-Match weak"),
            ("http_date_leap_valid", parse_http_date(b"Thu, 29 Feb 2024 12:00:00 GMT").is_ok(), "leap 2024"), ("http_date_nonleap_invalid", parse_http_date(b"Wed, 29 Feb 2023 12:00:00 GMT").is_err(), "non-leap 2023"),
            ("chunk_cum_ext_budget", decode_secure_chunked_with_trailers(b"1;a=1234\r\na\r\n1;b=5678\r\nb\r\n0\r\n\r\n", &scfg.with_max_total_ext_bytes(8), |_| {}).is_err(), "cum ext budget"),
            ("chunk_cum_trl_budget", decode_secure_chunked_with_trailers(b"0\r\nX-A: 12345\r\nX-B: 67890\r\n\r\n", &scfg.with_max_total_trailer_bytes(16), |_| {}).is_err(), "cum trl budget"),
            ("cookie_valid_list", parse_cookies(b"a=1; b=\"2\"").collect::<Result<Vec<_>, _>>() == Ok(vec![(&b"a"[..], &b"1"[..]), (b"b", b"\"2\"")]), "Cookie"),
            ("set_cookie_attrs", parse_set_cookie(b"sid=abc; Path=/; HttpOnly; Secure; Max-Age=60; SameSite=Strict").is_ok_and(|c| c.name == b"sid" && c.http_only && c.secure && c.max_age == Some(60) && c.same_site == Some(SameSite::Strict)), "Set-Cookie"),
            ("set_cookie_bad_ctl", parse_set_cookie(b"sid=abc\r\nX-Evil: 1").is_err(), "Set-Cookie CRLF"),
            ("accept_encoding_q0", parse_accept_encoding(b"zstd, br;q=0.9, gzip;q=0").is_ok_and(|a| a.zstd() && a.br() && !a.gzip() && a.is_rejected(AcceptEncoding::GZIP)), "Accept-Encoding"),
            ("media_type_params", parse_media_type(b"multipart/form-data; boundary=\"--abc;1\"; charset=utf-8").is_ok_and(|m| m.is_type(b"multipart", b"form-data") && m.boundary() == Some(b"--abc;1".as_slice()) && m.charset() == Some(b"utf-8".as_slice())), "MediaType"),
        ]);
        {
            use marbhttp_body::{body::{Body as _, Full}, codec::{BrotliDecoder, CodecBody, CodecError, ContentEncodingDecoder, ContentEncodingEncoder, GzipDecoder, GzipEncoder, StreamCodec, ZlibDecoder, ZlibEncoder, ZstdDecoder}, multipart::MultipartBodyBuilder};
            use marbhttp_body_secure::{multipart::{SecureMultipartConfig, SecureMultipartDecoder}, timeout::{BodyTimeoutConfig, BodyTimeoutError, BodyTimeoutGuard}};
            use marbhttp_header_secure::{HeaderMap, KnownHeader};
            use std::time::Duration;
            fn codec_collect<C: StreamCodec>(src: &[u8], codec: C) -> Result<Vec<u8>, CodecError> {
                CodecBody::<_, _, 512>::new(Full::new(src), codec).collect().collect().map(|c| c.body)
            }
            let payload = b"rfc9110-wave62-conformance-payload";
            let gz = codec_collect(payload, GzipEncoder::new());
            let stacked = gz.as_ref().ok().and_then(|g| codec_collect(g, ZlibEncoder::new()).ok());
            let ce_rt_ok = stacked.as_ref().is_some_and(|w| ContentEncodingDecoder::from_header_with_max_depth(b"GZIP, deflate", 4).ok().and_then(|d| codec_collect(w, d).ok()).is_some_and(|b| b == payload));
            let ce_depth_ok = ContentEncodingDecoder::from_header_with_max_depth(b"gzip, deflate", 1).is_err() && ContentEncodingDecoder::from_header_with_max_depth(b"identity", 0).is_ok();
            let zstd_raw = bench::zstd_fixtures::raw_frame(payload, true, true, 0);
            let zstd_raw_ok = codec_collect(&zstd_raw, ZstdDecoder::new()).is_ok_and(|b| b == payload);
            let zstd_rle = bench::zstd_fixtures::rle_frame(b'Z', 128, true);
            let zstd_rle_ok = codec_collect(&zstd_rle, ZstdDecoder::new()).is_ok_and(|b| b == vec![b'Z'; 128]);
            let mut zstd_skip = bench::zstd_fixtures::skippable_frame(3, b"rfc8878-skip");
            zstd_skip.extend_from_slice(&bench::zstd_fixtures::raw_frame(payload, true, false, 0));
            let zstd_skip_ok = codec_collect(&zstd_skip, ZstdDecoder::new()).is_ok_and(|b| b == payload);
            let mut zstd_bad_ck = zstd_raw.clone();
            if let Some(last) = zstd_bad_ck.last_mut() { *last ^= 0x01; }
            let zstd_ck_err_ok = matches!(codec_collect(&zstd_bad_ck, ZstdDecoder::new()), Err(CodecError::ChecksumMismatch));
            let zstd_stacked_ok = codec_collect(&zstd_raw, GzipEncoder::new()).ok().and_then(|g| ContentEncodingDecoder::from_header_with_max_depth(b"zstd, gzip", 4).ok().and_then(|d| codec_collect(&g, d).ok())).is_some_and(|b| b == payload);
            let cee_rt = |tok: &[u8], dec: fn(&[u8]) -> Result<Vec<u8>, CodecError>| ContentEncodingEncoder::from_token(tok).ok().and_then(|e| codec_collect(payload, e).ok()).and_then(|w| dec(&w).ok()).is_some_and(|b| b == payload);
            let cee_id_ok = ContentEncodingEncoder::from_token(b"identity").ok().and_then(|e| codec_collect(payload, e).ok()).is_some_and(|b| b == payload);
            let cee_gz_ok = cee_rt(b"gzip", |w| codec_collect(w, GzipDecoder::new()));
            let cee_def_ok = cee_rt(b"deflate", |w| codec_collect(w, ZlibDecoder::new()));
            let cee_zstd_ok = cee_rt(b"zstd", |w| codec_collect(w, ZstdDecoder::new()));
            let cee_br_ok = cee_rt(b"br", |w| codec_collect(w, BrotliDecoder::new()));
            let cee_unsup_rej_ok = [b"lz4".as_slice(), b"x-unknown".as_slice()].into_iter().all(|tok| ContentEncodingEncoder::from_token(tok).err() == Some(CodecError::UnsupportedEncoding));
            let mp_ok = MultipartBodyBuilder::<std::convert::Infallible>::new(b"rfc7578bnd").and_then(|b| b.field(b"f1", b"v1".to_vec())).and_then(|b| b.file(b"up", b"a.txt", Some(b"text/plain"), payload.to_vec())).and_then(|b| b.build()).ok().and_then(|b| b.collect().collect().ok()).is_some_and(|c| SecureMultipartDecoder::new(b"rfc7578bnd", SecureMultipartConfig::new()).and_then(|mut d| d.collect_bounded(&c.body, 4096)).is_ok_and(|ps| ps.len() == 2 && ps[0].body == b"v1" && ps[1].body == payload));
            let mut tg = BodyTimeoutGuard::new(BodyTimeoutConfig::new().with_idle_timeout(Some(Duration::from_secs(2))).with_total_deadline(Some(Duration::from_secs(5))).with_min_bytes_per_sec(10).with_throughput_grace(Duration::from_secs(1)));
            let tg_ok = tg.record_progress(20, Duration::from_secs(0)).is_ok() && tg.check(Duration::from_secs(3)) == Err(BodyTimeoutError::IdleTimeout) && { tg.reset(); tg.record_progress(1, Duration::from_secs(0)).is_ok() && tg.record_progress(1, Duration::from_secs(2)) == Err(BodyTimeoutError::ThroughputTooLow) };
            let mut hm = HeaderMap::new();
            let _ = hm.append(KnownHeader::CacheControl, b"no-cache");
            let _ = hm.append(KnownHeader::Host, b"a.example");
            let _ = hm.append(KnownHeader::CacheControl, b"max-age=60");
            hm.retain(|_, v| v != b"no-cache");
            let hm_ok = hm.len() == 2 && hm.get_all(KnownHeader::CacheControl).collect::<Vec<_>>() == [b"max-age=60".as_slice()] && hm.get(KnownHeader::Host) == Some(b"a.example".as_slice());
            let cache_ok = {
                use marbhttp_header::cache::{CacheOptions, CachePolicy, CacheRequest, CacheResponse};
                let req = CacheRequest::new(b"GET", b"https://example.com/a", &[(b"accept-encoding", b"gzip")]);
                let resp = CacheResponse::new(200, &[(b"cache-control", b"public, max-age=60, s-maxage=120"), (b"vary", b"accept-encoding")]);
                let pol = CachePolicy::with_options(&req, &resp, CacheOptions::shared(), 1_700_000_000, 1_700_000_000);
                let ns = CachePolicy::with_options(&req, &CacheResponse::new(200, &[(b"cache-control", b"no-store")]), CacheOptions::shared(), 1_700_000_000, 1_700_000_000);
                pol.is_storable() && pol.satisfies_without_revalidation(&req, 1_700_000_090) && !pol.satisfies_without_revalidation(&req, 1_700_000_121) && !ns.is_storable()
            };
            let helmet_cookie_ok = {
                use marbhttp_header_secure::browser_sec::{ClearSiteData, HardenedResponseHeaders, OriginAgentCluster, PermissionsPolicy, XDnsPrefetchControl, XPermittedCrossDomainPolicies};
                use marbhttp_header_secure::cookie::CookieJar;
                let mut hmap = HeaderMap::new();
                let applied = HardenedResponseHeaders::helmet_defaults().apply_to_header_map(&mut hmap).is_ok()
                    && hmap.typed_try_get::<OriginAgentCluster>() == Ok(Some(OriginAgentCluster::Enabled))
                    && hmap.typed_try_get::<XDnsPrefetchControl>() == Ok(Some(XDnsPrefetchControl::Off))
                    && hmap.typed_try_get::<XPermittedCrossDomainPolicies>() == Ok(Some(XPermittedCrossDomainPolicies::None))
                    && ClearSiteData::parse(b"\"cache\", \"cookies\"").is_ok()
                    && PermissionsPolicy::parse(b"camera=(), geolocation=(self)").is_ok();
                let mut jar = CookieJar::with_seed(0x42);
                let mut hdr = Vec::new();
                applied
                    && jar.store_raw(b"s=1; Path=/", b"example.com", b"/a", true, 1_700_000_000) == Ok(true)
                    && jar.write_cookie_header(b"example.com", b"/a", true, 1_700_000_001, &mut hdr).is_ok()
                    && hdr == b"s=1"
            };
            let gzip_meta_ok = {
                use marbhttp_body::codec::{CompressionLevel, GzipHeaderBuilder, StreamCodec as _};
                let hdr = GzipHeaderBuilder::new().mtime(1_700_000_000).filename(b"rfc.txt").comment(b"ok").extra(b"ex").build();
                GzipEncoder::try_with_header(CompressionLevel::Default, &hdr).ok().is_some_and(|mut enc| {
                    let (mut z, mut d) = (vec![0u8; 256], vec![0u8; 256]);
                    let Ok(er) = enc.process(payload, &mut z, true) else { return false; };
                    let mut dec = GzipDecoder::new();
                    dec.process(&z[..er.produced], &mut d, true).is_ok_and(|dr| &d[..dr.produced] == payload)
                        && dec.header().is_some_and(|h| h.mtime == 1_700_000_000 && h.filename.as_deref() == Some(b"rfc.txt".as_slice()) && h.comment.as_deref() == Some(b"ok".as_slice()))
                })
            };
            let h2_limits_trailers_ok = {
                let cfg_lim = H2Config::new().with_require_preface(false).with_max_settings_entries(2).with_max_local_reset_streams(1);
                let (mut srv, mut cli, mut wire) = (H2Connection::new(cfg_lim), H2Connection::new_client(cfg_lim), Vec::new());
                let mut trl = HeaderMap::new();
                let _ = trl.append(b"x-digest".as_slice(), b"ok");
                let req_hdrs: [(&[u8], &[u8]); 4] = [(b":method", b"POST"), (b":scheme", b"https"), (b":path", b"/"), (b":authority", b"a")];
                let trl_ok = cli.send_request(&req_hdrs, false, &mut wire).is_ok_and(|sid| {
                    wire.clear();
                    cli.send_trailers_map(sid, &trl, &mut wire).is_ok()
                });
                let mut big_settings = Vec::new();
                let set_pl = [0u8, 3, 0, 0, 0, 10, 0, 4, 0, 1, 0, 0, 0, 5, 0, 0, 64, 0];
                let _ = encode_frame(&Frame::Settings { ack: false, payload: &set_pl }, &mut big_settings);
                trl_ok && srv.feed_frame(&big_settings).is_err()
            };
            let h3_ext_icmp_ok = {
                use marbhttp_h3::masque::{build_icmpv4_time_exceeded, parse_icmp_error_packet, validate_tunneled_icmp_error, AssignedAddress, IpAddressRange};
                use marbhttp_h3::{H3Event, H3QlogEvent, H3QlogObserver};
                use std::net::{IpAddr, Ipv4Addr};
                use std::sync::Mutex;
                struct CountObs(Mutex<usize>);
                impl H3QlogObserver for CountObs {
                    fn on_event(&self, _ev: H3QlogEvent) { *self.0.lock().unwrap() += 1; }
                }
                let mut inv = vec![0x45, 0, 0, 28, 0, 1, 0, 0, 1, 17, 0, 0, 192, 0, 2, 1, 198, 51, 100, 7, 0, 53, 0, 53, 0, 8, 0, 0];
                let csum = marbhttp_h3::ipv4_checksum(&inv[..20]);
                inv[10..12].copy_from_slice(&csum.to_be_bytes());
                let mut pkt = Vec::new();
                let icmp_ok = build_icmpv4_time_exceeded(Ipv4Addr::new(192, 0, 2, 254), &inv, &mut pkt).is_ok()
                    && parse_icmp_error_packet(&pkt).is_ok_and(|info| {
                        let assigned = [AssignedAddress { request_id: 1, addr: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), prefix_len: 32 }];
                        let routes = [IpAddressRange { start: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 0)), end: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 255)), ip_protocol: 17 }];
                        validate_tunneled_icmp_error(&pkt, &assigned, &routes) == Ok(info)
                    });
                let q = Arc::new(CountObs(Mutex::new(0)));
                let mut c = H3Connection::new_established(H3Config::new());
                c.set_qlog_observer(Some(q.clone()));
                let mut uni_w = Vec::new();
                let ext_ok = c.register_extension_uni_stream_type(0x52).is_ok()
                    && c.encode_extension_uni_stream_header(0x52, &mut uni_w).is_ok()
                    && c.open_uni_stream(10, &uni_w).is_ok()
                    && matches!(c.feed_extension_uni_stream(10, b"hi", true), Ok(H3Event::ExtensionUniStreamData { stream_id: 10, stream_type: 0x52, data: b"hi", fin: true }))
                    && c.stats().extension_uni_streams_opened >= 1
                    && *q.0.lock().unwrap() > 0;
                icmp_ok && ext_ok
            };
            let wave90_body_hdr_ok = {
                use marbhttp_body::{
                    codec::{AllowedEncodings, ZstdDecoder, ZstdDecoderDictionary, ZstdEncoder, ZstdEncoderDictionary},
                    digest::{negotiate_want_content_digest, BodyDigestHasher, DigestAlgorithm, DigestAlgorithms, DigestBody},
                };
                use marbhttp_body_secure::{
                    digest::{DigestVerifier, DigestVerifyError, VerifyDigestBody},
                    SecureDecompressionConfig,
                };
                use marbhttp_header_secure::{
                    cookie::{CookieJar, CookieRequestContext},
                    cors::{CorsAllowedOrigins, CorsMethod, CorsMethodMask, CorsPolicy, CorsRejectReason},
                    digest::{ContentDigest, WantContentDigest},
                    forwarded::{resolve_x_forwarded_for_client_cidrs, Ipv4Cidr},
                    IpCidr,
                };
                let w_want = WantContentDigest::parse(b"sha-512=2, sha-256=8").ok().and_then(|w| negotiate_want_content_digest(&w)) == Some(DigestAlgorithm::Sha256);
                let dcol = DigestBody::sha256_content_digest(Full::new(payload)).collect().collect().ok();
                let d_ok = dcol.as_ref().is_some_and(|c| {
                    c.trailers
                        .iter()
                        .find(|(k, _)| k.eq_ignore_ascii_case(b"content-digest"))
                        .and_then(|(_, v)| ContentDigest::parse(v).ok())
                        .is_some_and(|cd| {
                            VerifyDigestBody::from_content_digest(Full::new(payload), &cd).ok().and_then(|vb| vb.collect().collect().ok()).is_some_and(|vc| vc.body == payload)
                                && DigestVerifier::from_content_digest(&cd).ok().is_some_and(|mut dv| {
                                    dv.update(b"tampered");
                                    dv.verify() == Err(DigestVerifyError::DigestMismatch)
                                })
                        })
                });
                let mut h256 = BodyDigestHasher::new(DigestAlgorithms::sha256());
                h256.update(payload);
                let allow_ok = SecureDecompressionConfig::new().with_allowed_encodings(AllowedEncodings::none().with_gzip(true)).decoder_for_encoding(b"zstd").is_err();
                let dict_bytes = b"rfc8878-wave90-dict-content-shared-across-frames-0123456789";
                let zdict_ok = ZstdEncoderDictionary::from_raw(dict_bytes).ok().zip(ZstdDecoderDictionary::from_raw(dict_bytes).ok()).is_some_and(|(ed, dd)| {
                    codec_collect(dict_bytes, ZstdEncoder::new().with_dictionary(ed)).ok().and_then(|w| codec_collect(&w, ZstdDecoder::with_dictionary(dd)).ok()).is_some_and(|b| b == dict_bytes)
                });
                let mut jar = CookieJar::with_seed(90);
                let pk = CookieRequestContext::CROSS_SITE_SUBRESOURCE.with_partition_key(b"https://top.example");
                let mut chdr = Vec::new();
                let chips_ok = jar.store_raw_in_context(b"__Host-c=1; Path=/; Secure; SameSite=None; Partitioned", b"api.example", b"/", true, 1_700_000_000, pk) == Ok(true)
                    && jar.write_cookie_header_in_context(b"api.example", b"/", true, 1_700_000_001, pk, &mut chdr).is_ok()
                    && chdr == b"__Host-c=1";
                let mut mm = CorsMethodMask::EMPTY;
                mm.insert(CorsMethod::Get);
                let pna_pol = CorsPolicy::new(CorsAllowedOrigins::Exact(b"https://app.example")).with_methods(mm);
                let pna_ok = pna_pol.evaluate_preflight_with_pna(Some(b"https://app.example"), Some(b"GET"), None, Some(b"true")) == Err(CorsRejectReason::PrivateNetworkNotAllowed)
                    && pna_pol.with_allow_private_network(true).evaluate_preflight_with_pna(Some(b"https://app.example"), Some(b"GET"), None, Some(b"true")).is_ok_and(|d| d.allow_private_network);
                let cidr_ok = Ipv4Cidr::parse(b"10.0.0.0/8").ok().is_some_and(|c| resolve_x_forwarded_for_client_cidrs([b"198.51.100.5, 10.1.2.3".as_slice()], &[IpCidr::V4(c)]) == Ok(Some(b"198.51.100.5".as_slice())));
                w_want && d_ok && h256.finalize().sha256().is_some() && allow_ok && zdict_ok && chips_ok && pna_ok && cidr_ok
            };
            r.check_all(s, &[("content_encoding_decoder_stacked_rt", ce_rt_ok, "ContentEncodingDecoder stacked RT"), ("content_encoding_decoder_depth", ce_depth_ok, "ContentEncodingDecoder depth"), ("zstd_rfc8878_raw_checksum", zstd_raw_ok, "ZstdDecoder raw+checksum"), ("zstd_rfc8878_rle_checksum", zstd_rle_ok, "ZstdDecoder RLE+checksum"), ("zstd_rfc8878_skippable", zstd_skip_ok, "ZstdDecoder skippable+raw"), ("zstd_rfc8878_bad_checksum", zstd_ck_err_ok, "ZstdDecoder bad checksum"), ("zstd_stacked_content_encoding", zstd_stacked_ok, "ContentEncodingDecoder zstd+gzip"), ("content_encoding_encoder_rt", cee_id_ok && cee_gz_ok && cee_def_ok && cee_zstd_ok && cee_br_ok, "ContentEncodingEncoder RT"), ("content_encoding_encoder_unsupported_reject", cee_unsup_rej_ok, "ContentEncodingEncoder unsupported reject"), ("multipart_body_builder_rt", mp_ok, "MultipartBodyBuilder RT"), ("body_timeout_guard_enforcement", tg_ok, "BodyTimeoutGuard"), ("header_map_retain_chain_rebuild", hm_ok, "HeaderMap::retain"), ("rfc9111_cache_policy", cache_ok, "CachePolicy RFC 9111"), ("helmet_and_cookie_jar", helmet_cookie_ok, "Helmet + CookieJar"), ("rfc1952_gzip_header_metadata", gzip_meta_ok, "GzipHeaderBuilder metadata"), ("h2_limits_and_trailers_map", h2_limits_trailers_ok, "H2 limits + send_trailers_map"), ("h3_icmp_ext_uni_qlog_stats", h3_ext_icmp_ok, "H3 ICMP + ext uni + qlog/stats"), ("wave90_rfc9530_allowlist_zstd_dict_chips_pna_cidr", wave90_body_hdr_ok, "Wave 90-91 body + header-secure conformance")]);
        }
        r.check_map(s, bench::SHARED_REJECT_H1_REQUESTS, |b| !h1_req_ok(b), "malformed request");
        r.check_map(s, &[
            ("obs_fold_sp", &b"GET / HTTP/1.1\r\nHost: example.com\r\nX-A: 1\r\n 2\r\n\r\n"[..]), ("obs_fold_htab", b"GET / HTTP/1.1\r\nHost: example.com\r\nX-A: 1\r\n\t2\r\n\r\n"),
            ("bare_lf_req_line", b"GET / HTTP/1.1\nHost: example.com\r\n\r\n"), ("bare_cr_req_line", b"GET / HTTP/1.1\rHost: example.com\r\n\r\n"), ("bare_cr_in_val", b"GET / HTTP/1.1\r\nHost: example.com\r\nX-A: foo\rbar\r\n\r\n"),
            ("te_nonfinal_chunked", b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked, gzip\r\n\r\n"), ("missing_host_11", b"GET / HTTP/1.1\r\nUser-Agent: test\r\n\r\n"),
        ], |b| !h1_req_ok(b), "malformed request");
        r.check_map(s, bench::SHARED_REJECT_CHUNKED, |b| decode_secure_chunked_with_trailers(b, &scfg, |_| {}).is_err(), "malformed chunk");
        r.check_map(s, &[("chunk_ext_unterminated_quote", &b"4;a=\"unterminated\r\nWiki\r\n0\r\n\r\n"[..]), ("chunk_ext_ctl_in_quote", b"4;a=\"\x00\"\r\nWiki\r\n0\r\n\r\n")], |b| decode_secure_chunked_with_trailers(b, &scfg, |_| {}).is_err(), "malformed chunk");
    }

    fn run_rfc9113_h2spec_hpack(r: &mut ConformanceReport) {
        let (s, sec_cfg, mut dec, mut hdec, mut sc, mut hbuf, mut hout) = ("rfc9113_h2spec_hpack", SecureConfig::new(), HpackDecoder::default(), HpackDecoder::default(), HeaderBlockScratch::new(), Vec::new(), Vec::new());
        let sample = b"Mozilla/5.0 (X11; Linux x86_64) marbhttp-conformance/1.0\t\x7e";
        huffman_encode(sample, &mut hbuf);
        r.check_all(s, &[
            ("hpack_rfc7541_c2_1", dec.decode_into(b"\x40\x0acustom-key\x0dcustom-header", &mut sc, 65_536).is_ok() && sc.iter().collect::<Vec<_>>() == [(&b"custom-key"[..], &b"custom-header"[..])], "C.2.1"),
            ("hpack_rfc7541_c4_1_huffman", hdec.decode_into(&[0x82, 0x86, 0x84, 0x41, 0x8c, 0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff], &mut sc, 65_536).is_ok() && sc.iter().collect::<Vec<_>>() == [(&b":method"[..], &b"GET"[..]), (b":scheme", b"http"), (b":path", b"/"), (b":authority", b"www.example.com")], "C.4.1"),
            ("hpack_rfc7541_c4_2_dyn_huffman", hdec.decode_into(&[0x82, 0x86, 0x84, 0xbe, 0x58, 0x86, 0xa8, 0xeb, 0x10, 0x64, 0x9c, 0xbf], &mut sc, 65_536).is_ok() && sc.iter().collect::<Vec<_>>() == [(&b":method"[..], &b"GET"[..]), (b":scheme", b"http"), (b":path", b"/"), (b":authority", b"www.example.com"), (b"cache-control", b"no-cache")], "C.4.2"),
            ("huffman_roundtrip", huffman_decode(&hbuf, &mut hout, 256).is_ok() && hout == sample, "Huffman RT"),
            ("h2_valid_te_trailers", h2_dec(&[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/"), (b":authority", b"a.com"), (b"te", b"trailers")], &mut sc) && validate_h2_request(&sc, &sec_cfg).is_ok(), "te: trailers"),
            ("h2_valid_resp", h2_dec(&[(b":status", b"200"), (b"content-length", b"0")], &mut sc) && validate_h2_response(&sc, &sec_cfg).is_ok(), "valid H2 resp"),
            ("h2_trailer_with_pseudo_rejected", h2_dec(&[(b":status", b"200"), (b"x-sig", b"abc")], &mut sc) && validate_h2_trailers(&sc, &sec_cfg).is_err(), "pseudo in trailer"),
        ]);
        r.check_map(s, &[("huffman_bad_padding_zeros", &[0x00u8][..]), ("huffman_overlong_padding_8bits", &[0xff]), ("huffman_eos_symbol", &[0xff, 0xff, 0xff, 0xff])], |raw| { hout.clear(); huffman_decode(raw, &mut hout, 64).is_err() }, "bad Huffman");
        r.check_map(s, &[("hpack_index_zero", &[0x80u8][..]), ("hpack_oob_dyn_index", &[0xbe]), ("hpack_overlong_int", &[0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01]), ("hpack_tsu_after_header", &[0x82, 0x20]), ("hpack_tsu_exceeds_max", &[0x3f, 0xe2, 0x1f])], |b| HpackDecoder::default().decode_into(b, &mut sc, 65_536).is_err(), "malformed HPACK");
        r.check_map(s, &[("h2_uppercase_name", (&b"Host"[..], &b"a.com"[..])), ("h2_forbidden_connection", (b"connection", b"keep-alive")), ("h2_forbidden_te_chunked", (b"transfer-encoding", b"chunked")), ("h2_forbidden_upgrade", (b"upgrade", b"h2c")), ("h2_invalid_te_gzip", (b"te", b"gzip")), ("h2_crlf_in_value", (b"x-a", b"v\r\nX-Evil: 1")), ("h2_nul_in_value", (b"x-a", b"v\x00x"))], |&e| h2_dec(&get_req_with(e), &mut sc) && validate_h2_request(&sc, &sec_cfg).is_err(), "invalid H2 req");
        r.check_map::<HeaderList<'_>>(s, &[("h2_pseudo_after_regular", &[(b":method", b"GET"), (b"x-a", b"1"), (b":scheme", b"https"), (b":path", b"/")]), ("h2_dup_method", &[(b":method", b"GET"), (b":method", b"POST"), (b":scheme", b"https"), (b":path", b"/")]), ("h2_missing_path", &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"a.com")]), ("h2_connect_with_path", &[(b":method", b"CONNECT"), (b":authority", b"a.com:443"), (b":path", b"/")])], |&hs| h2_dec(hs, &mut sc) && validate_h2_request(&sc, &sec_cfg).is_err(), "invalid H2 req");
        r.check_map(s, &[("h2_frame_oversize", &[0u8, 0x40, 1, 0, 0, 0, 0, 0, 1][..]), ("h2_data_stream_zero", &[0, 0, 1, 0, 0, 0, 0, 0, 0, b'a']), ("h2_bad_padding", &[0, 0, 2, 0, 8, 0, 0, 0, 1, 2, 0]), ("h2_settings_nonzero_stream", &[0, 0, 0, 4, 0, 0, 0, 0, 1]), ("h2_settings_bad_len", &[0, 0, 5, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]), ("h2_ping_bad_len", &[0, 0, 7, 6, 0, 0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7]), ("h2_window_update_zero", &[0, 0, 4, 8, 0, 0, 0, 0, 0, 0, 0, 0, 0])], |b| parse_frame(b, MIN_MAX_FRAME_SIZE).is_err(), "malformed H2 frame");
        let (mut conn, mut wire, mut fh, mut srv, mut cli, mut c2s, mut bad) = (H2Connection::new(H2Config::new()), Vec::new(), [0u8; 9], H2Connection::new(H2Config::new()), H2Connection::new_client(H2Config::new()), Vec::new(), Vec::new());
        conn.feed_preface(CLIENT_PREFACE).unwrap(); encode_frame(&Frame::Settings { ack: false, payload: &[] }, &mut wire).unwrap(); conn.feed_frame(&wire).unwrap();
        wire.clear(); FrameHeader { length: 1, frame_type: FrameType::Headers, flags: 0, stream_id: 1 }.encode(&mut fh).unwrap(); wire.extend_from_slice(&fh); wire.push(0x82); conn.feed_frame(&wire).unwrap();
        wire.clear(); encode_frame(&Frame::Ping { ack: false, opaque_data: [0; 8] }, &mut wire).unwrap(); cli.write_client_preface(&mut c2s).unwrap(); cli.send_local_settings(&mut c2s).unwrap();
        let s1 = cli.send_request(&[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"a.com"), (b":path", b"/m")], false, &mut c2s).unwrap();
        cli.send_data(s1, b"chunk1", false, &mut c2s).unwrap(); cli.send_trailers(s1, &[(b"x-digest", b"ok")], &mut c2s).unwrap(); encode_frame(&Frame::Data { stream_id: s1, end_stream: true, data: b"late", pad_len: 0 }, &mut bad).unwrap();
        let (mut pos, mut flags) = (srv.feed_preface(&c2s).unwrap(), [false; 3]);
        while pos < c2s.len() { let (ev, n) = srv.feed_frame(&c2s[pos..]).unwrap(); pos += n; match ev { H2Event::RequestHeaders { stream_id, .. } if stream_id == s1 => flags[0] = true, H2Event::Data { stream_id, data, .. } if stream_id == s1 && data == b"chunk1" => flags[1] = true, H2Event::Trailers { stream_id, .. } if stream_id == s1 => flags[2] = true, _ => {} } }
        let h2_goaway_disp_ok = {
            let (mut gs, mut gc, mut w) = (H2Connection::new(H2Config::new().with_require_preface(false)), H2Connection::new_client(H2Config::new().with_require_preface(false)), Vec::new());
            let r1 = gc.send_request(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"a.com"), (b":path", b"/1")], true, &mut w);
            let r3 = gc.send_request(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"a.com"), (b":path", b"/3")], true, &mut w);
            w.clear();
            r1.ok().zip(r3.ok()).is_some_and(|(id1, id3)| gs.send_goaway(id1, ErrorCode::NoError, b"drain", &mut w).is_ok() && gc.feed_frame(&w).is_ok() && gc.take_goaway_aborted_streams() == [id3] && gc.remote_goaway_last_stream_id() == Some(id1))
        };
        r.check_all(s, &[("h2_continuation_interleave_ping", conn.feed_frame(&wire).is_err(), "PING during CONTINUATION"), ("h2_stateful_headers_data_trailers", flags == [true; 3], "stateful H2"), ("h2_stateful_data_after_end_stream_rejected", srv.feed_frame(&bad).is_err(), "DATA after END_STREAM"), ("h2_goaway_aborted_stream_disposition", h2_goaway_disp_ok, "H2 GOAWAY stream disposition")]);
    }

    fn run_rfc9114_h3spec_qpack(r: &mut ConformanceReport) {
        let (s, sec_cfg) = ("rfc9114_h3spec_qpack", SecureConfig::new());
        for &(val, exp) in &[(0u64, 1usize), (63, 1), (64, 2), (16_383, 2), (16_384, 4), (1_073_741_823, 4), (1_073_741_824, 8), ((1u64 << 62) - 1, 8)] {
            let mut b = [0u8; 8]; let el = encode_varint(val, &mut b).ok();
            r.check(s, "quic_varint_boundary", el == Some(exp) && el.and_then(|n| decode_varint(&b[..n]).ok()) == Some((val, exp)) && el.and_then(|n| decode_varint_minimal(&b[..n]).ok()) == Some((val, exp)), "varint boundary");
        }
        r.check_map(s, &[("h3_reserved_h2_priority", 0x02u8), ("h3_reserved_h2_ping", 0x06), ("h3_reserved_h2_window_update", 0x08), ("h3_reserved_h2_continuation", 0x09)], |&ft| parse_h3_frame(&[ft, 0x00], 65_536).is_err(), "reserved H2 frame");
        let (mut h3_srv, mut sw, mut dw, mut gw, mut es, mut fb, mut qdec, mut qsc) = (H3Connection::new_established(H3Config::new()), Vec::new(), Vec::new(), Vec::new(), Vec::new(), Vec::new(), QpackDecoder::new(4096, 0), QpackScratch::new());
        encode_h3_frame(&H3Frame::Settings { payload: &[] }, &mut sw).unwrap(); encode_h3_frame(&H3Frame::Data { payload: b"hi" }, &mut dw).unwrap(); encode_h3_frame(&H3Frame::GoAway { id: 0 }, &mut gw).unwrap();
        QpackEncoder::new(4096, true).encode_field_section(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"api.example.com"), (b":path", b"/v1/qpack"), (b"x-custom", b"value-123")], &mut fb, Some(&mut es));
        let (mut h3_m, mut h3_wire, mut h3_hb, mut h3_tb, mut cap_w, mut bdec, mut bsc) = (H3Connection::new_established(H3Config::new()), Vec::new(), Vec::new(), Vec::new(), Vec::new(), QpackDecoder::new(4096, 4), QpackScratch::new());
        QpackEncoder::new(0, false).encode_field_section(&[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"a.com"), (b":path", b"/h3")], &mut h3_hb, None);
        QpackEncoder::new(0, false).encode_field_section(&[(b"x-digest", b"ok")], &mut h3_tb, None);
        encode_h3_frame(&H3Frame::Headers { encoded_field_section: &h3_hb }, &mut h3_wire).unwrap(); encode_h3_frame(&H3Frame::Data { payload: b"body3" }, &mut h3_wire).unwrap(); encode_h3_frame(&H3Frame::Headers { encoded_field_section: &h3_tb }, &mut h3_wire).unwrap();
        let (((ev1, n1), (c1, c2)), qpack_blk_ok) = ((h3_m.feed_request_frame(0, &h3_wire, false).unwrap(), (Capsule::Datagram { payload: b"dgram-payload" }, Capsule::Unknown { capsule_type: 0x21, value: b"ext" })), matches!(bdec.decode_field_section_or_block(4, &fb, &mut bsc, 65_536), Ok(QpackDecodeStatus::Blocked { .. })) && bdec.feed_encoder_stream(&es).is_ok() && matches!(bdec.pop_unblocked(&mut bsc), Some(Ok((4, _)))) && validate_h3_request(&bsc, &sec_cfg).is_ok());
        let ((ev2, n2), cap_ok) = (h3_m.feed_request_frame(0, &h3_wire[n1..], false).unwrap(), encode_capsule(&c1, &mut cap_w).is_ok() && encode_capsule(&c2, &mut cap_w).is_ok() && matches!(decode_capsule(&cap_w, 65_536), Ok((c, x1)) if c == c1 && matches!(decode_capsule(&cap_w[x1..], 65_536), Ok((u, x2)) if u == c2 && x1 + x2 == cap_w.len())));
        let (ev3, n3) = h3_m.feed_request_frame(0, &h3_wire[n1 + n2..], true).unwrap();
        let h3_wave90_ok = {
            use marbhttp_h3::masque::{encode_proxy_status, parse_proxy_status, ProxyErrorType, ProxyStatusEntry};
            use marbhttp_h3::{check_same_origin, GoAwayStreamDisposition};
            let entry = ProxyStatusEntry::with_token("edge").with_error(ProxyErrorType::DnsTimeout);
            let mut psw = Vec::new();
            let ps_ok = encode_proxy_status(core::slice::from_ref(&entry), &mut psw).is_ok() && parse_proxy_status(&psw).is_ok_and(|es| es.len() == 1 && es[0].error == Some(ProxyErrorType::DnsTimeout));
            let wt_ok = check_same_origin(b"https://wt.example:443", b"https", b"wt.example") && !check_same_origin(b"https://evil.example", b"https", b"wt.example");
            let mut gc = H3Connection::new_client_established(H3Config::new());
            let mut g4 = Vec::new();
            let _ = encode_h3_frame(&H3Frame::GoAway { id: 4 }, &mut g4);
            let ga_ok = gc.feed_control_frame(&sw).is_ok()
                && gc.feed_control_frame(&g4).is_ok()
                && gc.is_peer_draining()
                && gc.stream_goaway_disposition(0) == GoAwayStreamDisposition::MayHaveBeenProcessed
                && gc.stream_goaway_disposition(4) == GoAwayStreamDisposition::GuaranteedUnprocessed
                && H3Error::RequestRejected.is_retryable_request_error();
            ps_ok && wt_ok && ga_ok
        };
        r.check_all(s, &[
            ("quic_varint_non_minimal_2b", decode_varint(&[0x40, 0x00]) == Ok((0, 2)) && decode_varint_minimal(&[0x40, 0x00]).is_err(), "non-min 2B"),
            ("quic_varint_non_minimal_4b", decode_varint(&[0x80, 0x00, 0x00, 0x3f]) == Ok((63, 4)) && decode_varint_minimal(&[0x80, 0x00, 0x00, 0x3f]).is_err(), "non-min 4B"),
            ("quic_varint_truncated", decode_varint(&[0x40]).is_err() && decode_varint(&[0x80, 0x01]).is_err(), "truncated varint"),
            ("h3_ctrl_first_settings_ok", h3_srv.feed_control_frame(&sw).is_ok(), "initial SETTINGS"), ("h3_ctrl_dup_settings_rejected", h3_srv.feed_control_frame(&sw).is_err(), "dup SETTINGS"),
            ("h3_ctrl_data_rejected", h3_srv.feed_control_frame(&dw).is_err(), "DATA on ctrl"), ("h3_req_settings_rejected", H3Connection::new_established(H3Config::new()).feed_request_frame(0, &sw, false).is_err(), "SETTINGS on req"),
            ("qpack_dyn_huffman_rt", qdec.feed_encoder_stream(&es).is_ok() && qdec.decode_field_section(&fb, &mut qsc, 65_536).is_ok() && validate_h3_request(&qsc, &sec_cfg).is_ok(), "QPACK dyn RT"),
            ("qpack_ric_exceeds_insert_count", QpackDecoder::new(4096, 0).decode_field_section(&[0x02, 0x00, 0x80], &mut qsc, 65_536).is_err(), "RIC > IC"),
            ("qpack_capacity_exceeds_max", QpackDecoder::new(64, 0).feed_encoder_stream(&[0x3f, 0xe1, 0x1f]).is_err(), "cap > max"),
            ("qpack_static_index_oob", QpackDecoder::new(4096, 0).decode_field_section(&[0x00, 0x00, 0xff, 0x40], &mut qsc, 65_536).is_err(), "OOB static"),
            ("qpack_dup_empty_table", QpackDecoder::new(4096, 0).feed_encoder_stream(&[0x00]).is_err(), "dup empty"),
            ("h3_valid_resp", h3_dec(&[(b":status", b"200")], &mut qsc) && validate_h3_response(&qsc, &sec_cfg).is_ok(), "valid H3 resp"), ("h3_resp_not_trailer", validate_h3_trailers(&qsc, &sec_cfg).is_err(), "H3 resp as trailer"),
            ("h3_stateful_headers_data_trailers", n1 + n2 + n3 == h3_wire.len() && matches!(ev1, marbhttp_h3::H3Event::RequestHeaders { .. }) && matches!(ev2, marbhttp_h3::H3Event::Data { data, .. } if data == b"body3") && matches!(ev3, marbhttp_h3::H3Event::Trailers { .. }), "stateful H3"),
            ("h3_stateful_ctrl_goaway_ok", h3_srv.feed_control_frame(&gw).is_ok(), "GOAWAY on ctrl"), ("h3_rfc9297_capsule_rt", cap_ok, "Capsule RT"), ("qpack_nonzero_blocked_unblock", qpack_blk_ok, "QPACK unblock"),
            ("h3_wave90_proxy_status_wt_goaway_disposition", h3_wave90_ok, "H3 Proxy-Status + WT + GOAWAY disposition"),
        ]);
        r.check_map(s, &[("h3_forbidden_connection", (&b"connection"[..], &b"close"[..])), ("h3_forbidden_te_chunked", (b"transfer-encoding", b"chunked")), ("h3_uppercase_hdr", (b"X-Upper", b"1")), ("h3_crlf_injection", (b"x-a", b"ok\r\nX-Smug: 1"))], |&e| h3_dec(&get_req_with(e), &mut qsc) && validate_h3_request(&qsc, &sec_cfg).is_err(), "invalid H3 req");
    }

    fn run_rfc3986_and_rfc9651(r: &mut ConformanceReport) {
        let s = "rfc3986_uri";
        r.check_map(s, &[("form_origin", (&b"/v1/items?a=1&b=2"[..], TargetForm::Origin)), ("form_absolute", (b"https://api.example.com:8443/v1?x=1", TargetForm::Absolute)), ("form_authority", (b"example.com:443", TargetForm::Authority)), ("form_asterisk", (b"*", TargetForm::Asterisk))], |&(u, f)| parse_target_bytes(u).is_ok_and(|t| t.form() == f), "target form");
        r.check_all(s, &[("ipv6_loopback_port", parse_authority_bytes(b"[::1]:8080").is_ok_and(|a| a.port == Some(8080) && a.host_unbracketed(b"[::1]:8080") == b"::1"), "IPv6 ::1"), ("ipv6_full_port", parse_authority_bytes(b"[2001:db8::1]:443").is_ok_and(|a| a.port == Some(443)), "IPv6 2001:db8::1")]);
        r.check_map(s, &[("ipv6_unclosed_bracket", &b"[::1"[..]), ("port_overflow_65536", b"example.com:65536"), ("port_non_digit", b"example.com:80a"), ("authority_space_rejected", b"bad host:80")], |a| parse_authority_bytes(a).is_err(), "malformed authority");
        r.check_map(s, &[("uri_backslash_confusion", &b"http://evil.com\\@good.com/"[..]), ("uri_space_in_path", b"/a b"), ("uri_nul_in_path", b"/a\x00b"), ("uri_cr_in_path", b"/a\rb"), ("uri_lf_in_path", b"/a\nb"), ("uri_empty", b""), ("uri_bad_port_overflow", b"http://example.com:99999/x"), ("uri_userinfo_double_at", b"http://a@b@c.com/")], |b| parse_target_bytes(b).is_err(), "adversarial URI");
        for &u in &[&b"/a/b/../c?k=%2F&v=%20"[..], b"/./a", b"http://[::1]:8080/path?q=1", b"https://example.com/a%20b"] { let st = parse_target_bytes(u); r.check(s, "uri_valid_monotonic", st.is_ok() && st == parse_target_with_browser(u, Span { off: 0, len: u.len() as u32 }, true), "URI monotonicity"); }
        let sf = "rfc9651_structured_fields";
        for &(name, raw, exp) in &[("prio_empty_default", &b""[..], Some((3u8, false))), ("prio_u0_inc", b"u=0, i", Some((0, true))), ("prio_u7_bool_true", b"u=7, i=?1", Some((7, true))), ("prio_u2_bool_false", b"u=2, i=?0", Some((2, false))), ("prio_unknown_params_ignored", b"u=1;foo=bar, x=99, i", Some((1, true))), ("prio_out_of_range_u8_ignored", b"u=8, i", Some((3, true))), ("prio_negative_u_ignored", b"u=-1", Some((3, false))), ("prio_dup_key_last_wins", b"u=1, u=5", Some((5, false))), ("prio_ctl_crlf_rejected", b"u=1\r\n", None), ("prio_ctl_nul_rejected", b"u=1\x00", None)] {
            let (h2p, h3p) = (StreamPriority::try_parse(raw), H3Priority::parse(raw));
            r.check(sf, name, exp.map_or(h2p.is_none() && h3p.is_none(), |(u, i)| h2p == Some(StreamPriority { urgency: u, incremental: i }) && h3p == Some(H3Priority { urgency: u, incremental: i })), "Priority parse");
            if let (Some(p2), Some(p3)) = (h2p, h3p) { let (mut b2, mut b3) = (Vec::new(), Vec::new()); r.check(sf, name, p2.encode(&mut b2).is_ok() && p3.encode(&mut b3).is_ok() && b2 == b3 && StreamPriority::try_parse(&b2) == Some(p2) && H3Priority::parse(&b3) == Some(p3), "Priority RT"); }
        }
        r.check_all(sf, &[("cc_empty_list_elements", parse_cache_control(b", , max-age=10, ").is_ok_and(|c| c.max_age == Some(10)), "empty list"), ("cc_escaped_quote_param", parse_cache_control(b"no-cache=\"X-Foo, \\\"Bar\\\"\", max-age=5").is_ok_and(|c| c.no_cache() && c.max_age == Some(5)), "escaped quote"), ("cc_unterminated_quote_rejected", parse_cache_control(b"private=\"unterminated").is_err(), "unterminated quote")]);
    }

    fn run_loopback_tcp_conformance(r: &mut ConformanceReport) {
        let s = "loopback_tcp_h1_h2c";
        let Ok((h1_addr, h1_srv)) = spawn_h1_loopback(H1_LOOPBACK_CASES.len()) else { return r.check(s, "h1_bind_loopback", false, "bind H1 failed"); };
        let h1_cases: Vec<_> = H1_LOOPBACK_CASES.iter().map(|&(name, req, pre, suf)| (name, (req, pre, suf))).collect();
        r.check_map(s, &h1_cases, |&(req, pre, suf)| h1_exchange(h1_addr, req).is_ok_and(|b| b.starts_with(pre) && b.ends_with(suf)), "H1 loopback");
        r.check(s, "h1_loopback_server_clean_exit", h1_srv.join().is_ok(), "H1 server panicked");
        let Ok((h2_addr, h2_srv)) = spawn_h2_loopback(3, b"pong", b"bad_frame") else { return r.check(s, "h2c_bind_loopback", false, "bind H2 failed"); };
        let h2_ok = h2c_client_roundtrip(h2_addr, *b"rfc9113!", b"/ping", b"pong", b"rfc9113-loopback");
        let h2_rst_and_goaway = (|| -> Result<(bool, bool, bool), String> {
            let ((mut c, mut cli, mut w, mut rb), mut bad_blk) = (h2_connect_and_handshake(h2_addr)?, Vec::new());
            HpackEncoder::new(0).encode_into(&[(b":method", b"GET"), (b":scheme", b"http"), (b":path", b"/"), (b"Host", b"bad")], &mut bad_blk);
            w.clear(); encode_frame(&Frame::Headers { stream_id: 1, end_stream: true, end_headers: true, priority: None, header_block: &bad_blk, pad_len: 0 }, &mut w).map_err(|e| format!("{e:?}"))?;
            c.write_all(&w).map_err(|e| e.to_string())?; read_h2_frame(&mut c, &mut rb)?;
            let got_rst = matches!(parse_frame(&rb, MIN_MAX_FRAME_SIZE), Ok((Frame::RstStream { stream_id: 1, error_code: ErrorCode::ProtocolError }, _)));
            w.clear(); cli.send_ping(*b"alive123", false, &mut w).map_err(|e| format!("{e:?}"))?; c.write_all(&w).map_err(|e| e.to_string())?; read_h2_frame(&mut c, &mut rb)?;
            let stayed_alive = matches!(cli.feed_frame(&rb), Ok((H2Event::Ping { ack: true, opaque_data }, _)) if opaque_data == *b"alive123");
            c.write_all(&[0, 0, 1, 0, 0, 0, 0, 0, 0, b'x']).map_err(|e| e.to_string())?; read_h2_frame(&mut c, &mut rb)?;
            Ok((got_rst, stayed_alive, matches!(cli.feed_frame(&rb), Ok((H2Event::GoAway { error_code: ErrorCode::ProtocolError, .. }, _)))))
        })();
        let h2_oversize = (|| -> Result<bool, String> { let (mut c, mut cli, _, mut rb) = h2_connect_and_handshake(h2_addr)?; c.write_all(&[0, 0x40, 1, 0, 0, 0, 0, 0, 1]).map_err(|e| e.to_string())?; read_h2_frame(&mut c, &mut rb)?; Ok(matches!(cli.feed_frame(&rb), Ok((H2Event::GoAway { error_code: ErrorCode::FrameSizeError, .. }, _)))) })();
        r.check_all(s, &[
            ("h2c_loopback_preface_and_settings", h2_ok.as_ref().is_ok_and(|x| x.0), "h2c handshake"), ("h2c_loopback_ping_ack", h2_ok.as_ref().is_ok_and(|x| x.1), "h2c PING"),
            ("h2c_loopback_get_headers_data", h2_ok.as_ref().is_ok_and(|x| x.2), "h2c GET"), ("h2c_loopback_post_headers_data_echo", h2_ok.as_ref().is_ok_and(|x| x.3), "h2c POST"),
            ("h2c_loopback_stream_error_rst_stream", h2_rst_and_goaway.as_ref().is_ok_and(|x| x.0), "RST_STREAM"), ("h2c_loopback_conn_alive_after_rst_stream", h2_rst_and_goaway.as_ref().is_ok_and(|x| x.1), "conn alive"),
            ("h2c_loopback_invalid_data_stream_zero_goaway", h2_rst_and_goaway.as_ref().is_ok_and(|x| x.2), "GOAWAY stream 0"), ("h2c_loopback_oversize_frame_goaway_frame_size_error", h2_oversize == Ok(true), "GOAWAY FrameSizeError"),
            ("h2c_loopback_server_clean_exit", h2_srv.join().is_ok(), "H2 server panicked"),
        ]);
    }
    #[derive(Debug, Clone, Default, PartialEq, Eq)] struct ConformanceCli { help: bool, strict: bool, corpora_dir: Option<PathBuf> }
    fn parse_cli<I: IntoIterator<Item = S>, S: AsRef<str>>(args: I) -> Result<ConformanceCli, String> { let mut cli = ConformanceCli::default(); parse_flags(args, |a, i, fl, inl| match fl { "-h" | "--help" if inl.is_none() => { cli.help = true; Ok(()) } "--strict" if inl.is_none() => { cli.strict = true; Ok(()) } "--corpora-dir" => { cli.corpora_dir = Some(PathBuf::from(take_flag_val(a, i, fl, inl)?)); Ok(()) } _ => Err(format!("unknown argument '{}'", a[*i])) })?; Ok(cli) }
    fn parse_json_bytes(raw: &[u8]) -> Result<JVal, String> { parse_json_value(std::str::from_utf8(raw).map_err(|_| "utf8")?) }
    fn fname_str(p: &Path) -> &str { p.file_name().and_then(|n| n.to_str()).unwrap_or("") }
    fn decode_hex(s: &str) -> Result<Vec<u8>, String> {
        let b = s.as_bytes(); if !b.len().is_multiple_of(2) { return Err("odd hex".into()); }
        let nib = |c: u8| match c { b'0'..=b'9' => Ok::<u8, String>(c - b'0'), b'a'..=b'f' => Ok(c - b'a' + 10), b'A'..=b'F' => Ok(c - b'A' + 10), _ => Err("hex".into()) };
        b.as_chunks::<2>().0.iter().map(|p| Ok((nib(p[0])? << 4) | nib(p[1])?)).collect()
    }
    fn sorted_paths(dir: &Path, pred: impl Fn(&Path) -> bool) -> Vec<PathBuf> { let mut v: Vec<PathBuf> = fs::read_dir(dir).into_iter().flatten().flatten().map(|e| e.path()).filter(|p| pred(p)).collect(); v.sort(); v }
    fn run_hpack_test_case_corpus(r: &mut ConformanceReport, root: &Path) -> usize {
        let (s, mut stories, mut cases_ok, mut rt_stories, mut rt_cases) = ("corpora_hpack_test_case", 0usize, 0usize, 0usize, 0usize);
        let (mut enc, mut dec, mut sc, mut wire, mut ok) = (HpackEncoder::new(4096), HpackDecoder::default(), HeaderBlockScratch::new(), Vec::new(), true);
        let mut run_dir = |dir: &Path, prefix: &str, rt: bool| {
            for sf in sorted_paths(dir, |p| p.extension().and_then(|x| x.to_str()) == Some("json")) {
                let label = format!("{prefix}/{}", fname_str(&sf));
                let Ok(doc) = fs::read(&sf).map_err(|_| ()).and_then(|b| parse_json_bytes(&b).map_err(|_| ())) else {
                    if rt { rt_stories += 1; } else { stories += 1; }
                    r.check(s, &label, false, "unreadable or invalid HPACK JSON");
                    continue;
                };
                let Some(cases) = doc.get("cases").and_then(JVal::as_arr) else {
                    if rt { rt_stories += 1; } else { stories += 1; }
                    r.check(s, &label, false, "missing cases array in HPACK JSON");
                    continue;
                };
                if rt { rt_stories += 1; } else { stories += 1; }
                (enc, dec, ok) = (HpackEncoder::new(4096), HpackDecoder::default(), true);
                for c in cases {
                    let Some(hdrs) = c.get("headers").and_then(JVal::as_arr) else { continue };
                    let exp: Vec<(&[u8], &[u8])> = hdrs.iter().filter_map(|h| if let Some([(k, JVal::Str(v))]) = h.as_obj() { Some((k.as_bytes(), v.as_bytes())) } else { None }).collect();
                    let w = if rt { wire.clear(); enc.encode_into(&exp, &mut wire); &wire[..] } else { if let Some(sz) = c.get("header_table_size").and_then(JVal::as_i64) && sz >= 0 { dec.set_protocol_max_table_size(sz as usize); } let Some(wh) = c.get("wire").and_then(JVal::as_str) else { continue }; let Ok(w) = decode_hex(wh) else { ok = false; break; }; wire = w; &wire[..] };
                    if dec.decode_into(w, &mut sc, 1_048_576).is_err() || sc.iter().collect::<Vec<_>>() != exp { ok = false; break; }
                    if rt { rt_cases += 1; } else { cases_ok += 1; }
                }
                r.check(s, &label, ok, if rt { "HPACK RT mismatch" } else { "HPACK story mismatch" });
            }
        };
        for d in sorted_paths(root, |p| p.is_dir()) { let n = fname_str(&d); if !matches!(n, ".git" | "raw-data" | "util") { run_dir(&d, n, false); } }
        let raw_dir = root.join("raw-data"); if raw_dir.is_dir() { run_dir(&raw_dir, "raw-data", true); }
        if stories + rt_stories > 0 { println!("  [corpora] hpack-test-case: stories={stories} cases={cases_ok} raw_rt_stories={rt_stories} raw_rt_cases={rt_cases}"); } stories + rt_stories
    }
    fn run_structured_fields_corpus(r: &mut ConformanceReport, root: &Path) -> usize {
        let (s, mut checked) = ("corpora_structured_fields", 0usize);
        for (fname, def_ty) in [("dictionary.json", "dictionary"), ("param-dict.json", "dictionary"), ("list.json", "list"), ("param-list.json", "list"), ("item.json", "item")] {
            let Ok(raw) = fs::read(root.join(fname)) else { continue };
            let Ok(val) = parse_json_bytes(&raw) else { r.check(s, fname, false, "bad JSON"); continue };
            let Some(arr) = val.as_arr() else { continue };
            let ok = arr.iter().all(|item| {
                let Some(lines) = item.get("raw").and_then(JVal::as_arr) else { return true };
                let wire = lines.iter().filter_map(JVal::as_str).collect::<Vec<_>>().join(", ");
                let (wb, hty, mf, cf) = (wire.as_bytes(), item.get("header_type").and_then(JVal::as_str).unwrap_or(def_ty), item.get("must_fail").and_then(JVal::as_bool).unwrap_or(false), item.get("can_fail").and_then(JVal::as_bool).unwrap_or(false));
                let sfv_ok = match hty { "dictionary" => sfv::parse_dict(wb).all(|x| x.is_ok()), "list" => sfv::parse_list(wb).all(|x| x.is_ok()), "item" => sfv::parse_item(wb).is_ok(), _ => true };
                if (mf && sfv_ok) || (!mf && !cf && !sfv_ok) { return false; }
                if hty == "dictionary" { let (h2p, h3p) = (StreamPriority::try_parse(wb), H3Priority::parse(wb)); if h2p.map(|p| (p.urgency, p.incremental)) != h3p.map(|p| (p.urgency, p.incremental)) { return false; } else if let (Some(p2), Some(p3)) = (h2p, h3p) { let (mut b2, mut b3) = (Vec::new(), Vec::new()); if p2.encode(&mut b2).is_err() || p3.encode(&mut b3).is_err() || b2 != b3 || StreamPriority::try_parse(&b2) != Some(p2) || H3Priority::parse(&b3) != Some(p3) { return false; } } }
                checked += 1; true
            });
            r.check(s, fname, ok, "structured-field-tests mismatch");
        }
        if checked > 0 { println!("  [corpora] structured-field-tests: cases={checked}"); } checked
    }
    fn run_wpt_url_corpus(r: &mut ConformanceReport, path: &Path) -> usize {
        let (s, Ok(raw)) = ("corpora_wpt_url", fs::read(path)) else { return 0 };
        let Ok(val) = parse_json_bytes(&raw) else { r.check(s, "parse_urltestdata_json", false, "bad WPT JSON"); return 0 };
        let (Some(arr), mut checked, mut abs_checked, mut parity_ok, mut rfc3986_ok) = (val.as_arr(), 0usize, 0usize, true, true) else { return 0 };
        for it in arr {
            let Some(inp) = it.get("input").and_then(JVal::as_str) else { continue };
            let (b, no_base, fast) = (inp.as_bytes(), matches!(it.get("base"), None | Some(JVal::Null)), parse_target_bytes(inp.as_bytes()));
            if fast != marbhttp_header_secure::uri::parse_target_bytes(b) || parse_authority_bytes(b) != marbhttp_header_secure::uri::parse_authority_bytes(b) || u32::try_from(b.len()).is_ok_and(|len| fast.is_ok() && parse_target_with_browser(b, Span { off: 0, len }, true) != fast) { parity_ok = false; }
            if no_base && let Ok(t) = fast && t.form() == TargetForm::Absolute {
                let raw_pct = t.authority().is_some_and(|a| a.host_unbracketed(b).contains(&b'%'));
                if it.get("failure").and_then(JVal::as_bool) == Some(true) { if !t.scheme_slice(b).is_some_and(|sc| sc.eq_ignore_ascii_case(b"file")) && !raw_pct { rfc3986_ok = false; } } else {
                    abs_checked += 1;
                    let sch = it.get("protocol").and_then(JVal::as_str).and_then(|p| p.strip_suffix(':')).or_else(|| it.get("scheme").and_then(JVal::as_str)).is_none_or(|x| t.scheme_slice(b).is_some_and(|sc| sc.eq_ignore_ascii_case(x.as_bytes())));
                    let port = it.get("port").and_then(JVal::as_str).filter(|p| !p.is_empty()).and_then(|p| p.parse::<u16>().ok()).is_none_or(|p| t.authority().and_then(|a| a.port) == Some(p));
                    let q = it.get("search").and_then(JVal::as_str).and_then(|q| q.strip_prefix('?')).filter(|q| !inp.contains('\'') || !q.contains("%27")).is_none_or(|q| t.query_slice(b) == Some(q.as_bytes()));
                    let h = it.get("hostname").and_then(JVal::as_str).or_else(|| it.get("host").and_then(JVal::as_str)).filter(|h| !raw_pct && !h.is_empty() && h.is_ascii() && !h.starts_with('[') && !h.contains('%')).is_none_or(|h| t.authority().is_some_and(|a| a.host_unbracketed(b).eq_ignore_ascii_case(h.as_bytes())));
                    if !(sch && port && q && h) { rfc3986_ok = false; }
                }
            }
            checked += 1;
        }
        r.check(s, "wpt_urltestdata_parity", checked > 0 && parity_ok && rfc3986_ok, "WPT urltestdata failed");
        if checked > 0 { println!("  [corpora] wpt-url: cases={checked} rfc3986_abs_checked={abs_checked}"); } checked
    }
    type QifsBlock = Vec<(Vec<u8>, Vec<u8>)>;
    fn decode_qifs_interop_stream(raw: &[u8], cap: usize, max_blocked: u64, expected: &[QifsBlock]) -> bool {
        let (mut dec, mut sc, mut enc_buf, mut pos, mut decoded) = (QpackDecoder::new(cap, max_blocked), QpackScratch::new(), Vec::new(), 0usize, 0usize);
        if cap > 0 { let mut init = Vec::new(); encode_encoder_instruction(&QpackEncoderInstruction::SetDynamicTableCapacity(cap as u64), false, &mut init); if dec.feed_encoder_stream(&init) != Ok(init.len()) { return false; } }
        let chk = |sid: u64, sc: &QpackScratch| sid.checked_sub(1).and_then(|i| expected.get(i as usize)).is_some_and(|exp| sc.len() == exp.len() && sc.iter().zip(exp).all(|((k, v), (ek, ev))| k == ek.as_slice() && v == ev.as_slice()));
        while pos + 12 <= raw.len() {
            let (sid, len) = (u64::from_be_bytes(raw[pos..pos + 8].try_into().unwrap()), u32::from_be_bytes(raw[pos + 8..pos + 12].try_into().unwrap()) as usize);
            let Some(pl) = raw.get(pos + 12..pos + 12 + len) else { return false }; pos += 12 + len;
            if sid == 0 { enc_buf.extend_from_slice(pl); let Ok(n) = dec.feed_encoder_stream(&enc_buf) else { return false }; enc_buf.drain(..n); while let Some(res) = dec.pop_unblocked(&mut sc) { let Ok((u, _)) = res else { return false }; if !chk(u, &sc) { return false; } decoded += 1; } }
            else { match dec.decode_field_section_or_block(sid, pl, &mut sc, 1_048_576) { Ok(QpackDecodeStatus::Decoded(_)) => { if !chk(sid, &sc) { return false; } decoded += 1; } Ok(QpackDecodeStatus::Blocked { .. }) => {} Err(_) => return false } }
        }
        pos == raw.len() && enc_buf.is_empty() && decoded == expected.len() && dec.blocked_stream_count() == 0
    }
    fn run_qifs_corpus(r: &mut ConformanceReport, root: &Path) -> usize {
        let (s, qdir, mut blocks_ok, mut files_ok, mut interop_ok, mut exp_map) = ("corpora_qifs", if root.join("qifs").is_dir() { root.join("qifs") } else { root.to_path_buf() }, 0usize, 0usize, 0usize, HashMap::<String, Vec<QifsBlock>>::new());
        for f in sorted_paths(&qdir, |p| p.extension().and_then(|x| x.to_str()) == Some("qif")) {
            let Ok(text) = fs::read_to_string(&f) else { continue };
            let ((mut enc, mut dec, mut sc, mut es, mut blk), (mut cur, mut blocks, mut ok)) = ((QpackEncoder::new(4096, true), QpackDecoder::new(4096, 0), QpackScratch::new(), Vec::new(), Vec::new()), (Vec::<(Vec<u8>, Vec<u8>)>::new(), Vec::new(), true));
            let mut flush = |pairs: &mut Vec<(Vec<u8>, Vec<u8>)>, blocks: &mut Vec<QifsBlock>| -> bool {
                if pairs.is_empty() { return true; }
                let refs: Vec<(&[u8], &[u8])> = pairs.iter().map(|(k, v)| (k.as_slice(), v.as_slice())).collect();
                es.clear(); blk.clear(); enc.encode_field_section(&refs, &mut blk, Some(&mut es));
                let eq = (es.is_empty() || dec.feed_encoder_stream(&es).is_ok()) && dec.decode_field_section(&blk, &mut sc, 1_048_576).is_ok() && sc.headers().iter().map(|h| (h.name.as_slice(sc.buffer()), h.value.as_slice(sc.buffer()))).collect::<Vec<_>>() == refs;
                blocks.push(std::mem::take(pairs)); eq
            };
            for line in text.lines().map(|l| l.trim_end_matches('\r')) { if line.is_empty() { if !flush(&mut cur, &mut blocks) { ok = false; break; } blocks_ok += 1; } else if !line.starts_with('#') && let Some((k, v)) = line.split_once('\t') { cur.push((k.as_bytes().to_vec(), v.as_bytes().to_vec())); } }
            if ok && !cur.is_empty() { if flush(&mut cur, &mut blocks) { blocks_ok += 1; } else { ok = false; } }
            if let Some(stem) = f.file_stem().and_then(|n| n.to_str()) { exp_map.insert(stem.to_string(), blocks); }
            files_ok += 1; r.check(s, fname_str(&f), ok, "QPACK QIF mismatch");
        }
        let enc_dir = root.join("encoded").join("qpack-05");
        if enc_dir.is_dir() {
            for impl_dir in sorted_paths(&enc_dir, |p| p.is_dir()) {
                let impl_name = fname_str(&impl_dir);
                for sf in sorted_paths(&impl_dir, |p| p.is_file()) {
                    let fname = fname_str(&sf); let Some((prefix, suffix)) = fname.split_once(".out.") else { continue };
                    let parts: Vec<&str> = suffix.split('.').collect();
                    let (Some(cap), Some(blk), Some(exp), Ok(raw)) = (parts.first().and_then(|x| x.parse().ok()), parts.get(1).and_then(|x| x.parse().ok()), exp_map.get(prefix.strip_suffix(".qif").unwrap_or(prefix)), fs::read(&sf)) else { continue };
                    let ok = decode_qifs_interop_stream(&raw, cap, blk, exp); interop_ok += usize::from(ok);
                    r.check(s, &format!("qpack-05/{impl_name}/{fname}"), ok, "QIFS interop mismatch");
                }
            }
        }
        if files_ok + interop_ok > 0 { println!("  [corpora] qifs: files={files_ok} blocks={blocks_ok} interop_streams={interop_ok}"); } files_ok + interop_ok
    }
    fn push_esc(src: &str, b: &[u8], i: &mut usize, out: &mut Vec<u8>, strict_hex: bool) -> bool {
        if b[*i] != b'\\' || *i + 1 >= b.len() { out.push(b[*i]); return true; }
        *i += 1;
        match b[*i] { b'r' => out.push(b'\r'), b'n' => out.push(b'\n'), b't' => out.push(b'\t'), b'f' => out.push(0x0c), b'0' => out.push(0), b'\\' | b'"' | b'\'' => out.push(b[*i]), b'x' if *i + 2 < b.len() => if let Ok(v) = u8::from_str_radix(&src[*i + 1..*i + 3], 16) { out.push(v); *i += 2; } else if strict_hex { return false; } else { out.push(b'x'); } o => out.push(o) }
        true
    }
    fn scan_py_literals(src: &str, allow_u: bool, mut on_lit: impl FnMut(u8, Vec<u8>)) {
        let (b, mut i) = (src.as_bytes(), 0usize);
        while i + 2 < b.len() {
            if (b[i] == b'b' || (allow_u && b[i] == b'u')) && matches!(b[i + 1], b'"' | b'\'') && (i == 0 || !b[i - 1].is_ascii_alphanumeric()) {
                let (pref, q, mut cur) = (b[i], b[i + 1], Vec::new());
                i += 2;
                while i < b.len() && b[i] != q { push_esc(src, b, &mut i, &mut cur, false); i += 1; }
                on_lit(pref, cur);
            }
            i += 1;
        }
    }
    fn extract_py_byte_literals(src: &str) -> Vec<Vec<u8>> { let mut out = Vec::new(); scan_py_literals(src, false, |_, cur| if cur.windows(7).any(|w| w == b"HTTP/1.") { out.push(cur); }); out }
    fn has_rfc9112_head_defect(raw: &[u8]) -> bool {
        let head = raw.windows(4).position(|w| w == b"\r\n\r\n").map_or(raw, |i| &raw[..i + 2]);
        if head.contains(&0)
            || head.starts_with(b"\n")
            || head.windows(2).any(|w| (w[0] == b'\r' && w[1] != b'\n') || (w[0] != b'\r' && w[1] == b'\n'))
            || head.ends_with(b"\r")
        {
            return true;
        }
        let (mut has_cl, mut te_count, mut resp_status) = (false, 0usize, None);
        for (idx, line) in head.split(|&b| b == b'\n').enumerate() {
            let line = line.strip_suffix(b"\r").unwrap_or(line);
            if idx == 0 {
                if line.starts_with(b"HTTP/1.") && line.len() >= 12 && line[8] == b' ' {
                    resp_status = std::str::from_utf8(&line[9..12]).ok().and_then(|s| s.parse::<u16>().ok());
                }
                continue;
            }
            if line.is_empty() { continue; }
            if matches!(line[0], b' ' | b'\t') { return true; }
            if let Some(colon) = line.iter().position(|&b| b == b':') {
                let name = &line[..colon];
                if name.is_empty() || name.iter().any(|&b| b == b' ' || b == b'\t') { return true; }
                if name.eq_ignore_ascii_case(b"content-length") { has_cl = true; }
                if name.eq_ignore_ascii_case(b"transfer-encoding") {
                    te_count += 1;
                    let val = trim_ows(&line[colon + 1..]);
                    if te_count > 1 || !val.eq_ignore_ascii_case(b"chunked") { return true; }
                }
            }
        }
        let has_te = te_count > 0;
        (has_cl && has_te) || matches!(resp_status, Some(s) if ((s < 200 || s == 204) && (has_cl || has_te)) || (s == 304 && has_te))
    }
    fn run_http_garden_corpus(r: &mut ConformanceReport, root: &Path) -> usize {
        let mut vecs: Vec<(Option<bool>, Vec<u8>)> = ["tools/probe_quirks.py", "tools/mutations.py"]
            .iter()
            .filter_map(|rel| fs::read_to_string(root.join(rel)).ok())
            .flat_map(|s| extract_py_byte_literals(&s))
            .map(|v| (has_rfc9112_head_defect(&v).then_some(false), v))
            .collect();
        for p in sorted_paths(root, |p| matches!(p.extension().and_then(|x| x.to_str()), Some("raw" | "http"))) {
            if let Ok(v) = fs::read(&p) {
                let low = fname_str(&p).to_ascii_lowercase();
                let expected = if low.contains("reject") || low.contains("invalid") || low.contains("smuggle") || low.contains("bad") || has_rfc9112_head_defect(&v) {
                    Some(false)
                } else if low.contains("valid") || low.contains("accept") {
                    Some(true)
                } else {
                    None
                };
                vecs.push((expected, v));
            }
        }
        if vecs.is_empty() { return 0; }
        let (mut mono_ok, mut gt_ok, mut gt_checked) = (true, true, 0usize);
        for (expected, v) in &vecs {
            let (sec_ok, ok) = check_monotonic_secure::<RequestOracle>(v);
            if !ok { mono_ok = false; }
            if let Some(exp) = *expected { gt_checked += 1; if sec_ok != exp { gt_ok = false; } }
        }
        r.check_all("corpora_http_garden", &[
            ("http_garden_monotonic_security", mono_ok, "HTTP Garden monotonicity failed"),
            ("http_garden_ground_truth_verdicts", gt_ok, "HTTP Garden ground-truth verdict mismatch"),
        ]);
        println!("  [corpora] http-garden: vectors={} ground_truth={gt_checked}", vecs.len());
        vecs.len()
    }
    struct LlhttpCase { raw: Vec<u8>, expected: Option<bool> }
    fn extract_llhttp_cases(md: &str, is_resp: bool) -> Vec<LlhttpCase> {
        let (mut rest, mut out) = (md, Vec::new());
        while let Some(start) = rest.find("```http\n") {
            let prefix = &rest[..start];
            let lenient = prefix.rfind("<!-- meta=").is_some_and(|m| prefix[m..].contains("lenient"));
            rest = &rest[start + 8..];
            let Some(end) = rest.find("```") else { break };
            let (blk, mut i, mut cur) = (&rest[..end], 0usize, Vec::with_capacity(end));
            let b = blk.as_bytes();
            while i < b.len() { if b[i] == b'\n' { cur.extend_from_slice(b"\r\n"); } else { push_esc(blk, b, &mut i, &mut cur, false); } i += 1; }
            rest = &rest[end + 3..];
            let next_http = rest.find("```http\n").unwrap_or(rest.len());
            let log_slice = rest[..next_http].find("```log\n").and_then(|ls| {
                let after = &rest[ls + 7..next_http];
                after.find("```").map(|le| &after[..le])
            });
            let expected = if has_rfc9112_head_defect(&cur) {
                Some(false)
            } else if let Some(log) = log_slice {
                let has_err = log.contains("error code=");
                let has_hdrs_done = log.contains("headers complete");
                let is_cb_or_pause = log.contains("PAUSED") || log.contains("CB_") || log.contains("User");
                if has_err && !has_hdrs_done && !is_cb_or_pause {
                    Some(false)
                } else if !lenient && !has_err && has_hdrs_done {
                    let has_end = cur.windows(4).any(|w| w == b"\r\n\r\n");
                    let clean_req = !is_resp && has_end && cur.starts_with(b"GET ") && cur.windows(10).any(|w| w == b"HTTP/1.1\r\n") && cur.windows(6).any(|w| w.eq_ignore_ascii_case(b"\r\nhost")) && !cur.contains(&b'_');
                    let clean_resp = is_resp && has_end && cur.starts_with(b"HTTP/1.1 ") && !cur.contains(&b'_');
                    (clean_req || clean_resp).then_some(true)
                } else {
                    None
                }
            } else {
                None
            };
            out.push(LlhttpCase { raw: cur, expected });
        }
        out
    }
    fn run_llhttp_dir(dir: &Path, is_resp: bool) -> (usize, usize, usize, bool, bool) {
        let (mut n, mut sec_ok, mut gt_checked, mut mono_ok, mut gt_ok) = (0usize, 0usize, 0usize, true, true);
        for f in sorted_paths(dir, |p| p.extension().and_then(|x| x.to_str()) == Some("md")) {
            let Ok(md) = fs::read_to_string(&f) else { continue };
            for case in extract_llhttp_cases(&md, is_resp) {
                n += 1;
                let (accepted, ok) = if is_resp { check_monotonic_secure::<ResponseOracle>(&case.raw) } else { check_monotonic_secure::<RequestOracle>(&case.raw) };
                if accepted { sec_ok += 1; }
                if !ok { mono_ok = false; }
                if let Some(exp) = case.expected { gt_checked += 1; if accepted != exp { gt_ok = false; } }
            }
        }
        (n, sec_ok, gt_checked, mono_ok, gt_ok)
    }
    fn run_llhttp_corpus(r: &mut ConformanceReport, root: &Path) -> usize {
        let ((req_n, req_sec_ok, req_gt, req_ok, req_gt_ok), (resp_n, resp_sec_ok, resp_gt, resp_ok, resp_gt_ok)) =
            (run_llhttp_dir(&root.join("test").join("request"), false), run_llhttp_dir(&root.join("test").join("response"), true));
        if req_n + resp_n == 0 { return 0; }
        r.check_all("corpora_llhttp", &[
            ("llhttp_request_monotonic_security", req_n > 0 && req_sec_ok > 0 && req_ok, "llhttp request parity failed"),
            ("llhttp_response_monotonic_security", resp_n > 0 && resp_sec_ok > 0 && resp_ok, "llhttp response parity failed"),
            ("llhttp_ground_truth_verdicts", req_gt_ok && resp_gt_ok, "llhttp ground-truth verdict mismatch"),
        ]);
        println!("  [corpora] llhttp: requests={req_n} (secure_ok={req_sec_ok} gt={req_gt}) responses={resp_n} (secure_ok={resp_sec_ok} gt={resp_gt})");
        req_n + resp_n
    }
    type SseEventLog = Vec<(u8, Vec<u8>)>;
    fn decode_sse_parity(raw: &[u8], one_by_one: bool) -> Result<SseEventLog, &'static str> {
        let cap = if one_by_one { 1 } else { raw.len().max(1) };
        let fast = drive_sse(raw, cap, false).map_err(|_| "fast err")?;
        let sec = drive_sse(raw, cap, true).map_err(|_| "sec err")?;
        if fast != sec { return Err("step mismatch"); }
        Ok(fast)
    }
    fn extract_wpt_sse_streams(src: &str) -> Vec<Vec<u8>> {
        let (mut out, mut ws, has_writer) = (Vec::new(), Vec::new(), src.contains("response.writer.write("));
        scan_py_literals(src, true, |pref, cur| {
            if pref == b'u' && has_writer && (cur.contains(&b'\n') || cur.contains(&b':') || cur == b"data") { ws.extend_from_slice(&cur); }
            else if pref == b'b' && cur.contains(&b'\n') && (cur.starts_with(b"data:") || cur.starts_with(b"id:") || cur.starts_with(b"retry:") || cur.starts_with(b"event:")) { out.push(cur); }
        });
        if !ws.is_empty() { out.push(ws); } out
    }
    fn run_wpt_eventsource_corpus(r: &mut ConformanceReport, root: &Path) -> usize {
        let (s, res_dir) = ("corpora_wpt_eventsource", if root.join("eventsource").join("resources").is_dir() { root.join("eventsource").join("resources") } else { root.to_path_buf() });
        let mut streams: Vec<Vec<u8>> = sorted_paths(&res_dir, |p| p.extension().and_then(|x| x.to_str()) == Some("event_stream")).into_iter().filter_map(|p| fs::read(p).ok()).collect();
        for f in sorted_paths(&res_dir, |p| p.extension().and_then(|x| x.to_str()) == Some("py")) { if let Ok(src) = fs::read_to_string(&f) { streams.extend(extract_wpt_sse_streams(&src)); } }
        if streams.is_empty() { return 0; }
        r.check_all(s, &[
            ("wpt_eventsource_stream_parity", streams.iter().all(|st| decode_sse_parity(st, false).is_ok_and(|a| decode_sse_parity(st, true).is_ok_and(|b| a == b))), "WPT SSE fast/secure/1-byte parity failed"),
            ("wpt_eventsource_id_reset_semantics", decode_sse_parity(b"id: 1\ndata: 1\n\nid\ndata:2\n\n", false).is_ok_and(|ev| ev == [(2, b"1".to_vec()), (0, b"1".to_vec()), (5, vec![]), (2, vec![]), (0, b"2".to_vec()), (5, vec![])]), "WPT last-event-id2 semantics failed"),
            ("wpt_eventsource_message2_semantics", decode_sse_parity(b"data:msg\ndata: msg\n\n:\nfalsefield:msg\n\nfalsefield:msg\nData:data\n\ndata\n\ndata:end\n\n", false).is_ok_and(|ev| ev == [(0, b"msg".to_vec()), (0, b"msg".to_vec()), (5, vec![]), (4, vec![]), (5, vec![]), (5, vec![]), (0, vec![]), (5, vec![]), (0, b"end".to_vec()), (5, vec![])]), "WPT message2 semantics failed"),
        ]);
        println!("  [corpora] wpt-eventsource: streams={}", streams.len()); streams.len()
    }
    fn extract_hs_bytes(src: &str, fn_name: &str) -> Option<Vec<u8>> { let rest = &src[src.find(&format!("\n{fn_name} "))?..]; let (b, mut i, mut out) = (rest.as_bytes(), rest.find('"')? + 1, Vec::new()); while i < b.len() && b[i] != b'"' { if !push_esc(rest, b, &mut i, &mut out, true) { return None; } i += 1; } Some(out) }
    fn run_h3spec_corpus(r: &mut ConformanceReport, root: &Path) -> usize {
        let (s, Ok(src)) = ("corpora_h3spec", fs::read_to_string(root.join("HTTP3Error.hs"))) else { return 0 };
        let (fw, mut checked) = (|f: &H3Frame<'_>| { let mut w = Vec::new(); encode_h3_frame(f, &mut w).unwrap(); w }, 0usize);
        for (n, e) in [("illegalHeader1", H3Error::InvalidPseudoHeader), ("illegalHeader2", H3Error::InvalidPseudoHeader), ("illegalHeader3", H3Error::InvalidPseudoHeader), ("illegalHeader4", H3Error::QpackDecompressionFailed), ("illegalHeader5", H3Error::QpackDecompressionFailed), ("illegalHeader6", H3Error::QpackDecompressionFailed), ("illegalHeader7", H3Error::InvalidHuffman)] {
            match extract_hs_bytes(&src, n) {
                Some(raw) => r.check(s, n, H3Connection::new_established(H3Config::new()).feed_request_frame(0, &fw(&H3Frame::Headers { encoded_field_section: &raw }), true) == Err(e), "h3spec header error"),
                None => r.check(s, n, false, "missing h3spec symbol in HTTP3Error.hs"),
            }
            checked += 1;
        }
        match extract_hs_bytes(&src, "illegalHeader0") {
            Some(raw) => { let mut qsc = QpackScratch::new(); r.check(s, "illegalHeader0_qpack_decode", QpackDecoder::new(4096, 0).decode_field_section(&raw, &mut qsc, 65_536).is_ok() && qsc.iter().collect::<Vec<_>>() == [(&b":method"[..], &b"GET"[..]), (b":scheme", b"https"), (b":path", b"/")], "h3spec illegalHeader0"); }
            None => r.check(s, "illegalHeader0_qpack_decode", false, "missing h3spec symbol in HTTP3Error.hs"),
        }
        checked += 1;
        for (n, e) in [("truncatedSettings", H3Error::FrameError), ("greaseThenHttp2Setting", H3Error::SettingsError), ("duplicateLargeSetting", H3Error::SettingsError), ("illegalSettings1", H3Error::SettingsError)] {
            match extract_hs_bytes(&src, n) {
                Some(raw) => r.check(s, n, H3Connection::new_established(H3Config::new()).feed_control_frame(&fw(&H3Frame::Settings { payload: &raw })) == Err(e), "h3spec SETTINGS error"),
                None => r.check(s, n, false, "missing h3spec symbol in HTTP3Error.hs"),
            }
            checked += 1;
        }
        let (mut h3_ns, mut h3, mut h3_req, mut qsc, sec) = (H3Connection::new_established(H3Config::new()), H3Connection::new_established(H3Config::new()), H3Connection::new_established(H3Config::new()), QpackScratch::new(), SecureConfig::new());
        let (w_set, w_dat, w_hdr, w_cp0, w_pp, big_unk) = (fw(&H3Frame::Settings { payload: &[] }), fw(&H3Frame::Data { payload: b"" }), fw(&H3Frame::Headers { encoded_field_section: b"" }), fw(&H3Frame::CancelPush { push_id: 0 }), fw(&H3Frame::PushPromise { push_id: 0, encoded_field_section: b"" }), vec![0u8; 40_000]);
        let (w_unk, conn_spec_ok) = (fw(&H3Frame::Unknown { frame_type: 0x21, payload: &big_unk }), [(&b"connection"[..], &b"close"[..]), (b"keep-alive", b"timeout=5"), (b"proxy-connection", b"keep-alive"), (b"transfer-encoding", b"chunked"), (b"upgrade", b"websocket"), (b"te", b"gzip")].iter().all(|&e| h3_dec(&get_req_with(e), &mut qsc) && validate_h3_request(&qsc, &sec).is_err()));
        r.check_all(s, &[
            ("startWithNonSettings", h3_ns.feed_control_frame(&fw(&H3Frame::MaxPushId { push_id: 1 })) == Err(H3Error::MissingSettings), "H3_MISSING_SETTINGS"), ("initialSettings", h3.feed_control_frame(&w_set).is_ok(), "initial SETTINGS"),
            ("doubleSettings", h3.feed_control_frame(&w_set) == Err(H3Error::FrameUnexpected), "dup SETTINGS"), ("controlData", h3.feed_control_frame(&w_dat) == Err(H3Error::FrameUnexpected), "DATA on ctrl"),
            ("controlHeaders", h3.feed_control_frame(&w_hdr) == Err(H3Error::FrameUnexpected), "HEADERS on ctrl"), ("cancelPushNotAllowed", h3.feed_control_frame(&w_cp0) == Err(H3Error::IdError), "CANCEL_PUSH"),
            ("maxPushIdDown", h3.feed_control_frame(&fw(&H3Frame::MaxPushId { push_id: 5 })).is_ok() && h3.feed_control_frame(&fw(&H3Frame::MaxPushId { push_id: 3 })) == Err(H3Error::IdError), "MAX_PUSH_ID down"),
            ("goawayUp", h3.feed_control_frame(&fw(&H3Frame::GoAway { id: 0 })).is_ok() && h3.feed_control_frame(&fw(&H3Frame::GoAway { id: 4 })) == Err(H3Error::IdError), "GOAWAY up"),
            ("maxPushIdTrailing", extract_hs_bytes(&src, "maxPushIdTrailing").is_some_and(|raw| { let mut w = vec![0x0d, raw.len() as u8]; w.extend_from_slice(&raw); h3.feed_control_frame(&w) == Err(H3Error::FrameError) }), "MAX_PUSH_ID trailing"),
            ("longUnknownFrame", matches!(h3.feed_control_frame(&w_unk), Ok((marbhttp_h3::H3Event::Ignored { frame_type: 0x21, .. }, _))), "ignore 40KB unknown"),
            ("requestIllegalData", h3_req.feed_request_frame(0, &w_dat, false) == Err(H3Error::FrameUnexpected), "DATA before HEADERS"), ("requestCancelPush", h3_req.feed_request_frame(4, &w_cp0, false) == Err(H3Error::FrameUnexpected), "CANCEL_PUSH on req"),
            ("requestPushPromise", h3_req.feed_request_frame(8, &w_pp, false) == Err(H3Error::FrameUnexpected), "PUSH_PROMISE on server"), ("overLongFrame", extract_hs_bytes(&src, "overLongFrame").is_some_and(|raw| parse_h3_frame(&raw, 65_536) == Err(H3Error::FrameTooLarge)), "over-long frame"),
            ("largeTableCapacity", extract_hs_bytes(&src, "largeTableCapacity").is_some_and(|raw| QpackDecoder::new(4096, 0).feed_encoder_stream(&raw) == Err(H3Error::QpackTableCapacityExceeded)), "QPACK cap > max"),
            ("zeroInsertCountIncrement", extract_hs_bytes(&src, "zeroInsertCountIncrement").is_some_and(|raw| H3Connection::new_established(H3Config::new()).feed_qpack_decoder_stream(&raw) == Err(H3Error::QpackDecoderStreamError)), "QPACK ICI=0"),
            ("connectionSpecificHeaders", conn_spec_ok, "RFC 9114 §4.2 forbidden"), ("teTrailersAllowed", h3_dec(&get_req_with((b"te", b"trailers")), &mut qsc) && validate_h3_request(&qsc, &sec).is_ok(), "te: trailers"),
            ("connectionTrailerRejected", h3_dec(&[(b"connection", b"close")], &mut qsc) && validate_h3_trailers(&qsc, &sec).is_err(), "connection in trailer"),
        ]);
        checked += 19; println!("  [corpora] h3spec: checks={checked}"); checked
    }
    fn is_executable_file(p: &Path) -> bool { #[cfg(unix)] { use std::os::unix::fs::PermissionsExt; p.is_file() && fs::metadata(p).is_ok_and(|m| m.permissions().mode() & 0o111 != 0) } #[cfg(not(unix))] { p.is_file() } }
    fn find_h2spec_bin() -> Option<PathBuf> { std::env::var_os("H2SPEC_DIR").filter(|v| !v.is_empty()).map(|d| PathBuf::from(d).join("h2spec")).filter(|p| is_executable_file(p)).or_else(|| std::env::var_os("PATH").and_then(|ps| std::env::split_paths(&ps).map(|d| d.join("h2spec")).find(|p| is_executable_file(p)))) }
    fn run_external_h2spec(r: &mut ConformanceReport, h2spec_bin: Option<&Path>, strict: bool) {
        let Some(bin) = h2spec_bin else { return r.skip("external_tools", "h2spec", "binary not found in PATH or H2SPEC_DIR (install: go install github.com/summerwind/h2spec/cmd/h2spec@latest)", strict); };
        let Ok(listener) = TcpListener::bind("127.0.0.1:0") else { return r.check("external_tools", "h2spec", false, "bind H2 failed"); };
        let Ok(addr) = listener.local_addr() else { return r.check("external_tools", "h2spec", false, "local_addr failed"); };
        let (stop, srv_stop) = { let s = Arc::new(AtomicBool::new(false)); (Arc::clone(&s), s) };
        let srv = thread::spawn(move || { while !srv_stop.load(Ordering::SeqCst) { let Ok((st, _)) = listener.accept() else { break }; if srv_stop.load(Ordering::SeqCst) { break; } thread::spawn(move || serve_h2_conn(st, b"ok-marbhttp-h2", b"proto")); } });
        let status = Command::new(bin).args(["-h", "127.0.0.1", "-p", &addr.port().to_string(), "-o", "2"]).status();
        stop.store(true, Ordering::SeqCst); let _ = (TcpStream::connect(addr), srv.join());
        r.check("external_tools", "h2spec", status.as_ref().is_ok_and(|s| s.success()), &format!("h2spec failed: {status:?}"));
    }
    fn run_official_corpora(r: &mut ConformanceReport, dir: &Path, strict: bool) {
        if !dir.is_dir() { return r.check("external_corpora", "corpora_dir_exists", false, &format!("not found: {}", dir.display())); }
        for (name, p, is_file, f) in [("hpack-test-case", dir.join("hpack-test-case"), false, run_hpack_test_case_corpus as fn(&mut ConformanceReport, &Path) -> usize), ("structured-field-tests", dir.join("structured-field-tests"), false, run_structured_fields_corpus), ("qifs", dir.join("qifs"), false, run_qifs_corpus), ("http-garden", dir.join("http-garden"), false, run_http_garden_corpus), ("wpt-url", dir.join("wpt-url").join("urltestdata.json"), true, run_wpt_url_corpus), ("llhttp", dir.join("llhttp"), false, run_llhttp_corpus), ("wpt-eventsource", dir.join("wpt-eventsource"), false, run_wpt_eventsource_corpus), ("h3spec", dir.join("h3spec"), false, run_h3spec_corpus)] {
            if (is_file && !p.is_file()) || (!is_file && !p.is_dir()) { r.skip("external_corpora", name, &format!("missing corpus: {}", p.display()), strict); } else if f(r, &p) == 0 { r.skip("external_corpora", name, &format!("no vectors in {}", p.display()), strict); }
        }
    }
    fn run_external_checks(r: &mut ConformanceReport, corpora_dir: Option<&Path>, h2spec_bin: Option<&Path>, strict: bool) { match corpora_dir { Some(dir) => run_official_corpora(r, dir, strict), None => r.skip("external_corpora", "corpora_dir", "not configured (pass --corpora-dir or set MH_CORPORA_DIR)", strict) } run_external_h2spec(r, h2spec_bin, strict); }
    fn run_all_conformance_with(corpora_dir: Option<&Path>, h2spec_bin: Option<&Path>, strict: bool) -> ConformanceReport { let mut r = ConformanceReport::default(); run_rfc9110_9111_9112_h1spec(&mut r); run_rfc9113_h2spec_hpack(&mut r); run_rfc9114_h3spec_qpack(&mut r); run_rfc3986_and_rfc9651(&mut r); run_loopback_tcp_conformance(&mut r); run_external_checks(&mut r, corpora_dir, h2spec_bin, strict); println!("rfc_conformance passed={} failed={} skipped={}", r.passed, r.failed, r.skipped); r }
    fn main() -> ExitCode {
        let cli = parse_cli(std::env::args().skip(1)).unwrap_or_else(die_arg);
        if cli.help { println!("Usage: rfc_conformance [OPTIONS]\n\nOptions:\n  --corpora-dir <path>   Run official upstream corpora cached at <path> (or set MH_CORPORA_DIR).\n  --strict               Fail (non-zero exit) if any external corpus or external tool (h2spec) is missing.\n  -h, --help             Print this help message and exit."); return ExitCode::SUCCESS; }
        let corpora_dir = cli.corpora_dir.or_else(|| std::env::var_os("MH_CORPORA_DIR").filter(|v| !v.is_empty()).map(PathBuf::from));
        run_all_conformance_with(corpora_dir.as_deref(), find_h2spec_bin().as_deref(), cli.strict).exit_code()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    items! {
        #[test] fn rfc_conformance_all_vectors_pass() {
            let (r, mut r_strict) = (run_all_conformance_with(None, None, false), ConformanceReport::default());
            assert!(r.passed >= 80 && !r.has_failures() && r.skipped == 2 && r.exit_code() == ExitCode::SUCCESS, "conformance: {r:?}");
            run_external_checks(&mut r_strict, None, None, true);
            assert!(r_strict.has_failures() && r_strict.failed == 2 && r_strict.skipped == 0 && r_strict.exit_code() == ExitCode::FAILURE, "strict: {r_strict:?}");
            assert_eq!((parse_cli(["--help"]).unwrap(), parse_cli(["-h"]).unwrap(), parse_cli::<[&str; 0], _>([]).unwrap()), (ConformanceCli { help: true, strict: false, corpora_dir: None }, ConformanceCli { help: true, strict: false, corpora_dir: None }, ConformanceCli { help: false, strict: false, corpora_dir: None }));
            assert_eq!((parse_cli(["--corpora-dir", "/tmp/c", "--strict"]).unwrap(), parse_cli(["--corpora-dir=/tmp/c2"]).unwrap()), (ConformanceCli { help: false, strict: true, corpora_dir: Some("/tmp/c".into()) }, ConformanceCli { help: false, strict: false, corpora_dir: Some("/tmp/c2".into()) }));
            [&["--unknown"][..], &["--corpora-dir"], &["--corpora-dir="], &["--help=1"], &["--strict=1"]].iter().for_each(|bad| assert!(parse_cli(bad.iter().copied()).is_err(), "{bad:?}"));
        }
        #[test] fn rfc_conformance_runs_synthetic_official_corpora_offline() {
            let dir = std::env::temp_dir().join(format!("marb_corpora_test_{}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            for (rel, body) in [
                ("hpack-test-case/nghttp2/story_00.json", r#"{"cases":[{"seqno":0,"wire":"828684","headers":[{":method":"GET"},{":scheme":"http"},{":path":"/"}]}]}"#),
                ("hpack-test-case/raw-data/story_00.json", r#"{"cases":[{"seqno":0,"headers":[{":method":"GET"},{":scheme":"https"},{":path":"/v1"},{"x-custom":"abc"}]}]}"#),
                ("structured-field-tests/dictionary.json", r#"[{"name":"prio","raw":["u=1, i"]},{"name":"empty","raw":[""]},{"name":"bad","raw":["=bad"],"must_fail":true}]"#),
                ("wpt-url/urltestdata.json", r#"["comment",{"input":"https://example.com:8443/v1?a=1","protocol":"https:","hostname":"example.com","host":"example.com:8443","port":"8443","search":"?a=1"},{"input":"http://evil.com\\@good.com/","failure":true},{"input":"file://example:1/","failure":true}]"#),
                ("qifs/qifs/sample.qif", "# comment\n:method\tGET\n:scheme\thttps\n:path\t/\n\n:method\tPOST\n:path\t/v1\n"),
                ("http-garden/tools/probe_quirks.py", "V = [b\"GET / HTTP/1.1\\r\\nHost: a\\r\\n\\r\\n\", b'POST / HTTP/1.1\\r\\nHost: a\\r\\nContent-Length: 5\\r\\nTransfer-Encoding: chunked\\r\\n\\r\\n']\n"),
                ("http-garden/valid_get.http", "GET /ok HTTP/1.1\r\nHost: a\r\n\r\n"),
                ("http-garden/reject_obs_fold.http", "GET / HTTP/1.1\r\nHost: a\r\nX-A: 1\r\n 2\r\n\r\n"),
                ("llhttp/test/request/sample.md", "```http\nGET / HTTP/1.1\nHost: a\n\n```\n```log\noff=25 headers complete method=1 v=1/1\n```\n```http\nGET / HTTP/1.1\nHost: a\nBad Name: 1\n\n```\n```log\noff=25 error code=15 reason=\"Invalid header token\"\n```\n"),
                ("llhttp/test/response/sample.md", "```http\nHTTP/1.1 200 OK\nContent-Length: 0\n\n```\n```log\noff=36 headers complete status=200 v=1/1\n```\n```http\nHTTP/1.1 200 OK\nBad Name: 1\n\n```\n```log\noff=16 error code=15 reason=\"Invalid header token\"\n```\n"),
                ("wpt-eventsource/eventsource/resources/sample.event_stream", "data: hello\n\n"),
                ("h3spec/HTTP3Error.hs", concat!(
                    "\nillegalHeader0 = \"\\x00\\x00\\xd1\\xd7\\xc1\"\n",
                    "illegalHeader1 = \"\\x00\\x00\\xd1\"\n",
                    "illegalHeader2 = \"\\x00\\x00\\xd7\"\n",
                    "illegalHeader3 = \"\\x00\\x00\\xc1\"\n",
                    "illegalHeader4 = \"\\x01\\x00\"\n",
                    "illegalHeader5 = \"\\x00\\x00\\xff\\x7f\"\n",
                    "illegalHeader6 = \"\\x00\\x00\\x80\"\n",
                    "illegalHeader7 = \"\\x00\\x00\\x50\\x84\\xff\\xff\\xff\\xff\"\n",
                    "truncatedSettings = \"\\x01\"\n",
                    "greaseThenHttp2Setting = \"\\x21\\x00\\x02\\x00\"\n",
                    "duplicateLargeSetting = \"\\x06\\x01\\x06\\x02\"\n",
                    "illegalSettings1 = \"\\x02\\x00\"\n",
                    "maxPushIdTrailing = \"\\x05\\x00\"\n",
                    "overLongFrame = \"\\x07\\xc0\\x00\\x00\\x00\\x40\\x00\\x00\\x00\"\n",
                    "largeTableCapacity = \"\\x3f\\xe1\\xc7\\xaf\\xa0\\x25\"\n",
                    "zeroInsertCountIncrement = \"\\x00\"\n",
                )),
            ] { let p = dir.join(rel); fs::create_dir_all(p.parent().unwrap()).unwrap(); fs::write(p, body).unwrap(); }
            let (mut qenc, mut es1, mut b1, mut es2, mut b2, mut stream) = (QpackEncoder::new(4096, true), Vec::new(), Vec::new(), Vec::new(), Vec::new(), Vec::new());
            qenc.encode_field_section(&[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/")], &mut b1, Some(&mut es1));
            qenc.encode_field_section(&[(b":method", b"POST"), (b":path", b"/v1")], &mut b2, Some(&mut es2));
            for (sid, pl) in [(1u64, &b1), (2u64, &b2), (0u64, &es1), (0u64, &es2)] { if !pl.is_empty() { stream.extend_from_slice(&sid.to_be_bytes()); stream.extend_from_slice(&(pl.len() as u32).to_be_bytes()); stream.extend_from_slice(pl); } }
            let qp = dir.join("qifs/encoded/qpack-05/marb/sample.out.4096.100.0"); fs::create_dir_all(qp.parent().unwrap()).unwrap(); fs::write(qp, &stream).unwrap();
            let (mut r, mut missing, empty_dir, mut pd, mut ps) = (ConformanceReport::default(), ConformanceReport::default(), dir.join("empty_corpora"), ConformanceReport::default(), ConformanceReport::default());
            fs::create_dir_all(&empty_dir).unwrap();
            run_official_corpora(&mut r, &dir, true); run_official_corpora(&mut missing, &dir.join("nonexistent"), false); run_official_corpora(&mut pd, &empty_dir, false); run_official_corpora(&mut ps, &empty_dir, true);
            assert!(r.passed >= 30 && !r.has_failures() && r.skipped == 0 && missing.has_failures() && !pd.has_failures() && pd.skipped == 8 && ps.has_failures() && ps.failed == 8 && ps.skipped == 0);
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let (mock_ok, mock_fail, mut fs_rep, mut fh_rep) = (dir.join("mock_h2spec_ok.sh"), dir.join("mock_h2spec_fail.sh"), ConformanceReport::default(), ConformanceReport::default());
                for (p, code) in [(&mock_ok, 0), (&mock_fail, 1)] { fs::write(p, format!("#!/bin/sh\nexit {code}\n")).unwrap(); fs::set_permissions(p, fs::Permissions::from_mode(0o755)).unwrap(); }
                run_external_checks(&mut fs_rep, Some(&dir), Some(&mock_ok), true); run_external_h2spec(&mut fh_rep, Some(&mock_fail), true);
                assert!(!fs_rep.has_failures() && fs_rep.skipped == 0 && fs_rep.exit_code() == ExitCode::SUCCESS && fh_rep.has_failures());
            }
            let _ = fs::remove_dir_all(&dir);
        }
        #[test] fn llhttp_strict_rfc9112_response_verdicts_pass() {
            let md = concat!(
                "```http\nHTTP/1.1 304 Not Modified\nTransfer-Encoding: chunked\n\n```\n```log\noff=55 headers complete status=304 v=1/1\n```\n",
                "```http\nHTTP/1.1 200 \\r\\n\\\nContent-Length: 0\\r\\n\\\n\\r\\n\n```\n```log\noff=35 headers complete status=200 v=1/1\n```\n",
                "```http\nHTTP/1.1 200 OK\nTransfer-Encoding: chunked, deflate\n\n```\n```log\noff=56 headers complete status=200 v=1/1\n```\n",
                "```http\nHTTP/1.1 200 OK\nTransfer-Encoding: chunked\nTransfer-Encoding: identity\n\n```\n```log\noff=76 headers complete status=200 v=1/1\n```\n",
                "```http\nHTTP/1.1 200 OK\nTransfer-Encoding: chunkedchunked\n\n```\n```log\noff=54 headers complete status=200 v=1/1\n```\n",
                "```http\nHTTP/1.1 204 No Content\nContent-Length: 0\n\n```\n```log\noff=46 headers complete status=204 v=1/1\n```\n",
                "```http\nHTTP/1.1 200 OK\nTransfer-Encoding: chunked\n\n```\n```log\noff=47 headers complete status=200 v=1/1\n```\n",
            );
            let cases = extract_llhttp_cases(md, true);
            assert_eq!(cases.len(), 7);
            for (i, c) in cases.iter().enumerate() {
                let exp = if i < 6 { Some(false) } else { Some(true) };
                assert_eq!(c.expected, exp, "case #{i}");
                let (accepted, mono_ok) = check_monotonic_secure::<ResponseOracle>(&c.raw);
                assert!(mono_ok && Some(accepted) == exp, "case #{i}: accepted={accepted} mono_ok={mono_ok}");
            }
        }
        #[test] fn corpora_malformed_hpack_json_and_missing_h3spec_symbols_fail_loudly() {
            let dir = std::env::temp_dir().join(format!("marb_corpora_fail_test_{}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            let hpack_dir = dir.join("hpack");
            fs::create_dir_all(hpack_dir.join("nghttp2")).unwrap();
            fs::write(hpack_dir.join("nghttp2/bad.json"), b"{not valid json").unwrap();
            fs::write(hpack_dir.join("nghttp2/nocases.json"), b"{\"other\":[]}").unwrap();
            let mut r_hpack = ConformanceReport::default();
            let hpack_n = run_hpack_test_case_corpus(&mut r_hpack, &hpack_dir);
            assert!(hpack_n == 2 && r_hpack.has_failures() && r_hpack.failed == 2, "expected 2 HPACK JSON failures, got: {r_hpack:?}");
            let h3_dir = dir.join("h3spec");
            fs::create_dir_all(&h3_dir).unwrap();
            fs::write(h3_dir.join("HTTP3Error.hs"), "\nmaxPushIdTrailing = \"\\x05\\x00\"\n").unwrap();
            let mut r_h3 = ConformanceReport::default();
            let h3_n = run_h3spec_corpus(&mut r_h3, &h3_dir);
            assert!(h3_n > 0 && r_h3.has_failures() && r_h3.failed >= 12, "expected missing h3spec symbol failures, got: {r_h3:?}");
            let _ = fs::remove_dir_all(&dir);
        }
    }
}
