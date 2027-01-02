use crate::common::{enc_with, with_sink};
use marbhttp_header_secure::{
    base64::{self, decode_url_nopad_into_sink, encode_url_nopad_into_sink},
    client_cert, compression_dict,
    cors::{CorsAllowedOrigins, CorsPolicy},
    csp,
    redirect::{self, RedirectSanitizeConfig},
    transcode::{
        self, is_compressible_content_type, negotiate_transcoding, parse_qvalue, AcceptEncoding, TranscodeAction, TranscodeEncoding, TranscodeError, TranscodeGuardReason, TranscodePolicy, TranscodeRequest,
        DEFAULT_TRANSCODE_PREFERENCE,
    },
    ByteSink, SinkOverflow,
};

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
    let enc_out = enc_with(32, |s| encode_url_nopad_into_sink(b"wave114e", s));
    let (m, dec_out) = with_sink::<32, _>(|s| {
        let dyn_sink: &mut dyn ByteSink = s;
        decode_url_nopad_into_sink(&enc_out, dyn_sink, SinkOverflow).unwrap()
    });
    assert_eq!((m, dec_out.as_slice()), (8, b"wave114e".as_slice()));
}

#[test]
fn transcode_csp_redirect_compression_client_cert_base64() {
    assert!(transcode::has_no_transform(b"public, max-age=60, No-Transform"));
    assert!(!transcode::has_no_transform(b"public, foo=\"no-transform\", max-age=60"));
    assert!(!transcode::has_no_transform(b"no-store"));
    assert!(transcode::is_valid_etag(b"\"0123456789abcdef0123456789abcdef\""));
    assert!(!transcode::is_valid_etag(b"\"0123456789\x7fabcdef\""));

    let origin = redirect::parse_uri_origin(b"HTTPS://Example.COM:8443/a/b?c=1#frag").unwrap();
    assert_eq!((origin.scheme, origin.host, origin.port), (&b"HTTPS"[..], &b"Example.COM"[..], Some(8443)));

    let pol = csp::ContentSecurityPolicy::parse(b"default-src 'self'   https://a.example\thttps://b.example; script-src 'nonce-abc'").unwrap();
    assert_eq!(pol.get(csp::CspDirective::ScriptSrc).unwrap().value, &b"'nonce-abc'"[..]);
    assert_eq!(pol.get_name(b"default-src").unwrap().sources().count(), 3);

    let uad = compression_dict::UseAsDictionary::parse(b"match=\"/app/*\", id=\"v1\", type=raw").unwrap();
    assert_eq!(enc_with(128, |s| uad.encode(s)), b"match=\"/app/*\", id=\"v1\", type=raw");

    let der = [0x30u8; 128];
    let cert_out = enc_with(256, |s| client_cert::encode_client_cert(&der, s));
    let parsed = client_cert::ClientCert::parse(&cert_out).unwrap();
    assert_eq!(enc_with(128, |s| parsed.decode_der_into(s)), der);

    let mut b64_out = [0u8; 64];
    let n = base64::decode_url_nopad_into(b"SGVsbG8td29ybGRfMTIz", &mut b64_out).unwrap();
    assert_eq!(&b64_out[..n], b"Hello-world_123");
    assert!(base64::decode_url_nopad_into(b"SGVsbG8!d29ybGQ", &mut b64_out).is_none());
}

#[cfg(feature = "alloc")]
#[test]
fn zero_copy_h1_to_h2_h3_header_lowering() {
    extern crate alloc;
    use alloc::vec::Vec;
    use marbhttp_header_secure::{RequestHead, ResponseHead};

    let mut req = RequestHead::new(b"GET", b"/v1/items?x=1").unwrap();
    req.headers_mut().append(b"Host", b"api.example.com").unwrap();
    req.headers_mut().append(b"Connection", b"keep-alive, x-custom-hop").unwrap();
    req.headers_mut().append(b"X-Custom-Hop", b"drop-me").unwrap();
    req.headers_mut().append(b"Keep-Alive", b"timeout=5").unwrap();
    req.headers_mut().append(b"Transfer-Encoding", b"chunked").unwrap();
    req.headers_mut().append(b"TE", b"Trailers").unwrap();
    req.headers_mut().append_sensitive(b"Authorization", b"Bearer secret").unwrap();
    req.headers_mut().append(b"X-Trace-Id", b"abc").unwrap();

    let mut out: Vec<(Vec<u8>, Vec<u8>, bool)> = Vec::new();
    req.visit_h2_h3_headers::<()>(b"https", None, |n, v, sens| {
        out.push((n.to_vec(), v.to_vec(), sens));
        Ok(())
    })
    .unwrap();

    // Pseudo-headers first
    assert_eq!(out[0], (b":method".to_vec(), b"GET".to_vec(), false));
    assert_eq!(out[1], (b":scheme".to_vec(), b"https".to_vec(), false));
    assert_eq!(out[2], (b":authority".to_vec(), b"api.example.com".to_vec(), false));
    assert_eq!(out[3], (b":path".to_vec(), b"/v1/items?x=1".to_vec(), false));

    // Hop-by-hop & Connection-nominated stripped, Host stripped (emitted as :authority)
    assert!(!out.iter().any(|(n, _, _)| n == b"host" || n == b"connection" || n == b"keep-alive" || n == b"transfer-encoding" || n == b"x-custom-hop"));
    // TE: trailers normalized to lowercase
    assert!(out.iter().any(|(n, v, _)| n == b"te" && v == b"trailers"));
    // Authorization preserved and marked sensitive
    assert!(out.iter().any(|(n, v, s)| n == b"authorization" && v == b"Bearer secret" && *s));
    // Custom header lowercased
    assert!(out.iter().any(|(n, v, s)| n == b"x-trace-id" && v == b"abc" && !*s));

    // Response lowering
    let mut resp = ResponseHead::new(200).unwrap();
    resp.headers_mut().append(b"Connection", b"close").unwrap();
    resp.headers_mut().append(b"Content-Type", b"application/json").unwrap();
    resp.headers_mut().append_sensitive(b"Set-Cookie", b"sid=1").unwrap();

    let mut rout: Vec<(Vec<u8>, Vec<u8>, bool)> = Vec::new();
    resp.visit_h2_h3_headers::<()>(|n, v, sens| {
        rout.push((n.to_vec(), v.to_vec(), sens));
        Ok(())
    })
    .unwrap();
    assert_eq!(rout[0], (b":status".to_vec(), b"200".to_vec(), false));
    assert!(!rout.iter().any(|(n, _, _)| n == b"connection"));
    assert!(rout.iter().any(|(n, v, _)| n == b"content-type" && v == b"application/json"));
    assert!(rout.iter().any(|(n, v, s)| n == b"set-cookie" && v == b"sid=1" && *s));
}

#[cfg(feature = "alloc")]
#[test]
fn visit_h2_h3_connection_header_filtering_cases() {
    extern crate alloc;
    use alloc::vec::Vec;
    use marbhttp_header_secure::{KnownHeader, RequestHead, ResponseHead};

    let collect_req = |req: &RequestHead| -> Vec<(Vec<u8>, Vec<u8>, bool)> {
        let mut out = Vec::new();
        req.visit_h2_h3_headers::<()>(b"https", None, |n, v, s| {
            out.push((n.to_vec(), v.to_vec(), s));
            Ok(())
        })
        .unwrap();
        out
    };

    // 1. Single-token fast path: Connection: keep-alive (with OWS / mixed case)
    let mut req_ka = RequestHead::new(b"GET", b"/ka").unwrap();
    req_ka.headers_mut().append(KnownHeader::Host, b"example.com").unwrap();
    req_ka.headers_mut().append(KnownHeader::Connection, b" Keep-Alive ").unwrap();
    req_ka.headers_mut().append(b"Keep-Alive", b"timeout=5").unwrap();
    req_ka.headers_mut().append(b"Proxy-Connection", b"keep-alive").unwrap();
    req_ka.headers_mut().append(KnownHeader::Accept, b"*/*").unwrap();
    req_ka.headers_mut().append(b"X-Custom", b"v1").unwrap();
    let out_ka = collect_req(&req_ka);
    assert!(!out_ka.iter().any(|(n, _, _)| n == b"connection" || n == b"keep-alive" || n == b"proxy-connection" || n == b"host"));
    assert!(out_ka.iter().any(|(n, v, _)| n == b"accept" && v == b"*/*"));
    assert!(out_ka.iter().any(|(n, v, _)| n == b"x-custom" && v == b"v1"));

    // 2. Single-token fast path: Connection: close
    let mut req_close = RequestHead::new(b"GET", b"/close").unwrap();
    req_close.headers_mut().append(KnownHeader::Host, b"example.com").unwrap();
    req_close.headers_mut().append(KnownHeader::Connection, b"CLOSE").unwrap();
    req_close.headers_mut().append(KnownHeader::CacheControl, b"no-cache").unwrap();
    let out_close = collect_req(&req_close);
    assert!(!out_close.iter().any(|(n, _, _)| n == b"connection"));
    assert!(out_close.iter().any(|(n, v, _)| n == b"cache-control" && v == b"no-cache"));

    // 3. Multi-token known headers: strips non-protected known headers, preserves protected targets
    let mut req_known = RequestHead::new(b"POST", b"/known").unwrap();
    req_known.headers_mut().append(KnownHeader::Host, b"example.com").unwrap();
    req_known.headers_mut().append(KnownHeader::Connection, b"Cache-Control, User-Agent, Authorization, Content-Length, Forwarded, X-Forwarded-For, X-Forwarded-Host, X-Forwarded-Proto").unwrap();
    req_known.headers_mut().append(KnownHeader::CacheControl, b"no-store").unwrap();
    req_known.headers_mut().append(KnownHeader::UserAgent, b"test-agent").unwrap();
    req_known.headers_mut().append(KnownHeader::Accept, b"application/json").unwrap();
    req_known.headers_mut().append_sensitive(KnownHeader::Authorization, b"Bearer tok").unwrap();
    req_known.headers_mut().append(KnownHeader::ContentLength, b"42").unwrap();
    req_known.headers_mut().append(KnownHeader::Forwarded, b"for=192.0.2.1").unwrap();
    req_known.headers_mut().append(KnownHeader::XForwardedFor, b"192.0.2.1").unwrap();
    req_known.headers_mut().append(KnownHeader::XForwardedHost, b"edge.example.com").unwrap();
    req_known.headers_mut().append(KnownHeader::XForwardedProto, b"https").unwrap();
    req_known.headers_mut().append(b"X-Keep", b"ok").unwrap();
    let out_known = collect_req(&req_known);
    assert!(!out_known.iter().any(|(n, _, _)| n == b"connection" || n == b"cache-control" || n == b"user-agent"));
    assert!(out_known.iter().any(|(n, v, _)| n == b"accept" && v == b"application/json"));
    assert!(out_known.iter().any(|(n, v, s)| n == b"authorization" && v == b"Bearer tok" && *s));
    assert!(out_known.iter().any(|(n, v, _)| n == b"content-length" && v == b"42"));
    assert!(out_known.iter().any(|(n, v, _)| n == b"forwarded" && v == b"for=192.0.2.1"));
    assert!(out_known.iter().any(|(n, v, _)| n == b"x-forwarded-for" && v == b"192.0.2.1"));
    assert!(out_known.iter().any(|(n, v, _)| n == b"x-forwarded-host" && v == b"edge.example.com"));
    assert!(out_known.iter().any(|(n, v, _)| n == b"x-forwarded-proto" && v == b"https"));
    assert!(out_known.iter().any(|(n, v, _)| n == b"x-keep" && v == b"ok"));

    // 4. Multi-line Connection with custom nominated headers + Connection: TE + TE: trailers
    let mut req_custom = RequestHead::new(b"GET", b"/custom").unwrap();
    req_custom.headers_mut().append(KnownHeader::Host, b"example.com").unwrap();
    req_custom.headers_mut().append(KnownHeader::Connection, b"TE, X-Hop-One").unwrap();
    req_custom.headers_mut().append(KnownHeader::Connection, b"x-hop-two, Vary").unwrap();
    req_custom.headers_mut().append(KnownHeader::Te, b"gzip, Trailers").unwrap();
    req_custom.headers_mut().append(KnownHeader::Te, b"trailers").unwrap();
    req_custom.headers_mut().append(KnownHeader::Vary, b"Accept-Encoding").unwrap();
    req_custom.headers_mut().append(b"X-Hop-One", b"drop1").unwrap();
    req_custom.headers_mut().append(b"X-HOP-TWO", b"drop2").unwrap();
    req_custom.headers_mut().append(b"X-Retain", b"keep").unwrap();
    let out_custom = collect_req(&req_custom);
    assert!(!out_custom.iter().any(|(n, _, _)| n == b"connection" || n == b"vary" || n == b"x-hop-one" || n == b"x-hop-two"));
    assert_eq!(out_custom.iter().filter(|(n, v, _)| n == b"te" && v == b"trailers").count(), 1);
    assert!(out_custom.iter().any(|(n, v, _)| n == b"x-retain" && v == b"keep"));

    // 5. Response lowering with multi-token known + custom nominations and TE stripped
    let mut resp = ResponseHead::new(200).unwrap();
    resp.headers_mut().append(KnownHeader::Connection, b"Server, X-Resp-Hop").unwrap();
    resp.headers_mut().append(KnownHeader::Server, b"mh").unwrap();
    resp.headers_mut().append(KnownHeader::Te, b"trailers").unwrap();
    resp.headers_mut().append(KnownHeader::ContentType, b"text/plain").unwrap();
    resp.headers_mut().append(b"X-Resp-Hop", b"drop").unwrap();
    resp.headers_mut().append(b"X-Resp-Keep", b"ok").unwrap();
    let mut out_resp = Vec::new();
    resp.visit_h2_h3_headers::<()>(|n, v, s| {
        out_resp.push((n.to_vec(), v.to_vec(), s));
        Ok(())
    })
    .unwrap();
    assert_eq!(out_resp[0], (b":status".to_vec(), b"200".to_vec(), false));
    assert!(!out_resp.iter().any(|(n, _, _)| n == b"connection" || n == b"server" || n == b"te" || n == b"x-resp-hop"));
    assert!(out_resp.iter().any(|(n, v, _)| n == b"content-type" && v == b"text/plain"));
    assert!(out_resp.iter().any(|(n, v, _)| n == b"x-resp-keep" && v == b"ok"));
}

#[cfg(feature = "alloc")]
#[test]
fn transcode_headers_wrapper_enforces_multiline_and_all_digest_headers() {
    use marbhttp_header_secure::transcode::negotiate_transcoding_headers;
    use marbhttp_header_secure::{HeaderMap, KnownHeader};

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

#[cfg(feature = "alloc")]
#[test]
fn apply_response_transcode_strips_unencoded_digest_case_insensitively() {
    use marbhttp_header_secure::transcode::{apply_response_transcode, negotiate_transcoding_headers, TranscodeMode};
    use marbhttp_header_secure::{HeaderMap, KnownHeader};

    let mut req = HeaderMap::new();
    req.insert(KnownHeader::AcceptEncoding, b"zstd, br, gzip").unwrap();

    // 1. Default policy (allow_strip_integrity_digests == false): negotiates PassThrough with
    //    strip_integrity_digests == false and preserves Unencoded-Digest untouched.
    let mut resp_protected = HeaderMap::new();
    resp_protected.insert(KnownHeader::ContentType, b"application/json").unwrap();
    resp_protected.insert(KnownHeader::ContentLength, b"4096").unwrap();
    resp_protected.insert(b"Unencoded-Digest".as_slice(), b"sha-256=:AAAA:").unwrap();
    let blocked = negotiate_transcoding_headers(Some(200), Some(&req), &resp_protected, &TranscodePolicy::new()).unwrap();
    assert!(blocked.is_pass_through());
    assert_eq!(blocked.guard_reason(), Some(TranscodeGuardReason::IntegrityDigestProtected));
    assert!(!blocked.headers.strip_integrity_digests);
    assert_eq!(resp_protected.get(b"unencoded-digest".as_slice()), Some(b"sha-256=:AAAA:".as_slice()));

    // 2. Policy allowing digest stripping (allow_strip_integrity_digests == true): negotiates Encode
    //    with strip_integrity_digests == true. Per RFC 9530, apply_response_transcode strips
    //    Content-Digest, Repr-Digest, Digest, and Content-MD5 for all modes, preserves Unencoded-Digest
    //    under RepresentationChange, and strips Unencoded-Digest case-insensitively under SemanticChange.
    let allow_strip = TranscodePolicy::new().with_allow_strip_integrity_digests(true);
    let plan = negotiate_transcoding_headers(Some(200), Some(&req), &resp_protected, &allow_strip).unwrap();
    assert_eq!(plan.action, TranscodeAction::Encode(TranscodeEncoding::Zstd));
    assert!(plan.headers.strip_integrity_digests);

    for (variant, mode) in [
        (b"Unencoded-Digest".as_slice(), TranscodeMode::RepresentationChange),
        (b"UNENCODED-DIGEST".as_slice(), TranscodeMode::SemanticChange),
        (b"unencoded-digest".as_slice(), TranscodeMode::RepresentationChange),
        (b"Unencoded-Digest".as_slice(), TranscodeMode::SemanticChange),
    ] {
        let mut resp = HeaderMap::new();
        resp.insert(KnownHeader::ContentType, b"application/json").unwrap();
        resp.insert(KnownHeader::ContentLength, b"4096").unwrap();
        resp.insert(KnownHeader::ETag, b"\"v1\"").unwrap();
        resp.insert(b"Content-MD5".as_slice(), b"Q2hlY2sgSW50ZWdyaXR5IQ==").unwrap();
        resp.insert(b"Content-Digest".as_slice(), b"sha-256=:BBBB:").unwrap();
        resp.insert(b"Repr-Digest".as_slice(), b"sha-256=:CCCC:").unwrap();
        resp.insert(b"Digest".as_slice(), b"sha-256=DDDD").unwrap();
        resp.insert(variant, b"sha-256=:EEEE:").unwrap();
        resp.insert(b"x-keep".as_slice(), b"ok").unwrap();

        apply_response_transcode(&mut resp, None, Some(b"zstd"), Some(1024), mode).unwrap();
        assert!(resp.get(b"content-md5".as_slice()).is_none());
        assert!(resp.get(b"content-digest".as_slice()).is_none());
        assert!(resp.get(b"repr-digest".as_slice()).is_none());
        assert!(resp.get(b"digest".as_slice()).is_none());
        if matches!(mode, TranscodeMode::RepresentationChange) {
            assert_eq!(resp.get(b"unencoded-digest".as_slice()), Some(b"sha-256=:EEEE:".as_slice()));
        } else {
            assert!(resp.get(b"unencoded-digest".as_slice()).is_none());
        }
        assert_eq!(resp.get(KnownHeader::ETag), Some(b"W/\"v1\"".as_slice()));
        assert_eq!(resp.get(KnownHeader::ContentEncoding), Some(b"zstd".as_slice()));
        assert_eq!(resp.get(KnownHeader::ContentLength), Some(b"1024".as_slice()));
        assert_eq!(resp.get(b"x-keep".as_slice()), Some(b"ok".as_slice()));
    }

    // 3. Cache-Control: no-transform rejects transcoding atomically and preserves Unencoded-Digest.
    let mut no_transform = HeaderMap::new();
    no_transform.insert(KnownHeader::CacheControl, b"public, no-transform").unwrap();
    no_transform.insert(b"Unencoded-Digest".as_slice(), b"sha-256=:FFFF:").unwrap();
    assert_eq!(apply_response_transcode(&mut no_transform, None, Some(b"zstd"), None, TranscodeMode::RepresentationChange), Err(TranscodeError::NoTransformForbidden));
    assert_eq!(no_transform.get(b"unencoded-digest".as_slice()), Some(b"sha-256=:FFFF:".as_slice()));
}

#[test]
fn rfc9842_wildcard_and_available_dictionary_compliance() {
    use marbhttp_header_secure::transcode::{negotiate_transcoding, AcceptEncoding, TranscodeAction, TranscodeEncoding, TranscodePolicy, TranscodeRequest};

    // Valid 32-byte SHA-256 SFV Byte Sequence (empty-string SHA-256).
    const VALID_DICT: &[u8] = b":47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=:";

    // 1. RFC 9842 §4/§5: wildcard `*` MUST NOT match `dcb` or `dcz`.
    let wild = AcceptEncoding::parse(b"*").unwrap();
    assert_eq!(wild.quality(TranscodeEncoding::Dcb), 0);
    assert_eq!(wild.quality(TranscodeEncoding::Dcz), 0);
    assert_eq!(wild.quality(TranscodeEncoding::Gzip), 1000);

    let policy =
        TranscodePolicy::new().with_allow_dictionary_transcode(true).with_preference([TranscodeEncoding::Dcz, TranscodeEncoding::Dcb, TranscodeEncoding::Zstd, TranscodeEncoding::Gzip, TranscodeEncoding::Identity]);
    let base = TranscodeRequest::new().with_status_code(200).with_content_type(b"application/json").with_content_length(4096);

    // Wildcard Accept-Encoding + valid Available-Dictionary must NEVER select dcb/dcz.
    let wild_with_dict = base.with_accept_encoding(b"*").with_available_dictionary(VALID_DICT);
    let plan = negotiate_transcoding(&wild_with_dict, &policy).unwrap();
    assert_eq!(plan.action, TranscodeAction::Encode(TranscodeEncoding::Zstd));

    // 2. Explicit `dcz, dcb` WITHOUT Available-Dictionary must NEVER select dcb/dcz.
    let no_dict = base.with_accept_encoding(b"dcz, dcb, gzip");
    let plan = negotiate_transcoding(&no_dict, &policy).unwrap();
    assert_eq!(plan.action, TranscodeAction::Encode(TranscodeEncoding::Gzip));
    assert!(!plan.headers.add_vary_available_dictionary);

    // 3. Explicit `dcz, dcb` with MALFORMED or wrong-length Available-Dictionary must NEVER select dcb/dcz.
    for bad_dict in [
        b"".as_slice(),
        b":AAAA:".as_slice(),         // 3 bytes, not 32
        b"not-a-byte-seq".as_slice(), // not SFV Byte Sequence
        b":!!!!:".as_slice(),         // invalid base64
    ] {
        let bad = base.with_accept_encoding(b"dcz, dcb, gzip").with_available_dictionary(bad_dict);
        let plan = negotiate_transcoding(&bad, &policy).unwrap();
        assert_eq!(plan.action, TranscodeAction::Encode(TranscodeEncoding::Gzip));
    }

    // 4. Explicit `dcz` + valid 32-byte Available-Dictionary + policy opt-in selects Dcz with Vary: Available-Dictionary.
    let valid = base.with_accept_encoding(b"dcz, gzip").with_available_dictionary(VALID_DICT);
    let plan = negotiate_transcoding(&valid, &policy).unwrap();
    assert_eq!(plan.action, TranscodeAction::Encode(TranscodeEncoding::Dcz));
    assert!(plan.headers.add_vary_accept_encoding);
    assert!(plan.headers.add_vary_available_dictionary);

    // 5. Upstream `Content-Encoding: dcb` with client `Accept-Encoding: dcb` but missing Available-Dictionary
    //    must NOT pass through `dcb` (decodes instead when policy permits).
    let upstream_dcb_no_dict = base.with_accept_encoding(b"dcb").with_content_encoding(b"dcb");
    let plan = negotiate_transcoding(&upstream_dcb_no_dict, &policy).unwrap();
    assert_eq!(plan.action, TranscodeAction::Decode(TranscodeEncoding::Dcb));
}

#[cfg(feature = "std")]
mod vectored_http1_tests {
    use crate::common::ScriptedVectoredWriter;
    use marbhttp_header_secure::{
        write_http1_request_map_vectored, write_http1_request_map_vectored_version, write_http1_request_vectored, write_http1_request_vectored_version, write_http1_response_map_vectored,
        write_http1_response_map_vectored_version, write_http1_response_vectored, write_http1_response_vectored_version, write_vectored_head_and_body, HeaderMap, Http1EncodeError, Http1WriteError, SecureConfig,
        SecureError,
    };
    use std::io::{ErrorKind, IoSlice};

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
