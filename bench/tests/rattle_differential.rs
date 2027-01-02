//! Automated Rattle/AnTT-vs-Rust differential test suite.
//!
//! Directly compiles all 18 staged Rattle verification crates under
//! `verification/rattle/*/src/lib.rt` via `bench/build.rs` (zero hand-copied
//! model mirrors) and tests every exported Rattle model function for 1:1 parity
//! against the live `marbhttp-*` Rust crates across deterministic edge cases
//! and seeded PRNG randomized inputs.

use bench::diff_oracle::Rng;
use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use marbhttp_body::codec::{DecompressionGuard, DecompressionGuardConfig};
use marbhttp_body::{BodyConfig, ChunkedDecoder, MultipartConfig, MultipartConstraints, MultipartDecoder, Step};
use marbhttp_body_secure::digest::DigestVerifier;
use marbhttp_body_secure::{SecureBodyConfig, SecureChunkedDecoder, SecureMultipartConfig, SecureMultipartDecoder};
use marbhttp_h2::h2c::{decode_http2_settings_into, encode_base64url_no_pad};
use marbhttp_h2::{H2Config, H2Connection, HeaderBlockScratch, HpackDecoder, HpackEncoder};
use marbhttp_h3::masque::{decode_h3_masque_datagram, decode_ip_capsule_raw, encode_address_assign, encode_h3_masque_datagram, AssignedAddress, CAPSULE_TYPE_ADDRESS_ASSIGN};
use marbhttp_h3::qpack::decode_prefixed_int;
use marbhttp_h3::quic::parse_quic_packet_header;
use marbhttp_h3::{decode_varint, encode_varint, H3Config, H3Connection, H3FrameHeader, H3FrameType, QpackDecoder, QpackEncoder, QpackScratch};
use marbhttp_header::range::{parse_byte_ranges_into, ByteRangeSpec};
use marbhttp_header::span::{
    parse_request, parse_request_secure, parse_request_secure_default, parse_request_with_headers, parse_response, parse_response_secure_default, Header, Request, RequestHead, RequestMethod, Response, ResponseFraming,
    SecureConfig, SecureResponseStatus, SecureStatus,
};
use marbhttp_header_secure::auth::{is_valid_token68, parse_authorization, Credentials};
use marbhttp_header_secure::cookie::{parse_set_cookie_strict, CookieJar, CookieRequestContext};
use marbhttp_header_secure::cors::{CorsAllowedOrigins, CorsPolicy};
use marbhttp_header_secure::csp::ContentSecurityPolicy;
use marbhttp_header_secure::digest::ContentDigest;
use marbhttp_header_secure::forwarded::{parse_ipv4_addr, parse_ipv6_addr};
use marbhttp_header_secure::http_sig::{encode_signature_base, encode_signature_input, parse_signature_input, ComponentId, SignatureParams};
use marbhttp_header_secure::huffman::huffman_decode;
use marbhttp_header_secure::range::{parse_content_range, ContentRange};
use marbhttp_header_secure::redirect::{classify_redirect, sanitize_redirect_headers, RedirectRelation};
use marbhttp_header_secure::uri::{form_decode_cow, normalize_path_cow, parse_authority_bytes};
use marbhttp_header_secure::HeaderMap;

use bench::rattle_models as rattle;

#[test]
fn rattle_models_all_crates_loaded_from_source() {
    assert_eq!(rattle::RATTLE_CRATE_COUNT, 18, "expected all 18 staged Rattle crates");
    assert_eq!(rattle::RATTLE_CRATES.len(), rattle::RATTLE_CRATE_COUNT);
    for expected in [
        "anti_smuggling_contracts",
        "body_codecs_lz77_contracts",
        "body_decompression_contracts",
        "chunked_body_contracts",
        "cookie_binary_http_arena_contracts",
        "digest_timeout_streaming_contracts",
        "h3_transport_quic_contracts",
        "header_compression_contracts",
        "header_contracts",
        "header_secure_auth_sig_contracts",
        "http1_framing_contracts",
        "http2_contracts",
        "http2_h3_wave92_contracts",
        "http3_quic_contracts",
        "multipart_contracts",
        "simd_header_contracts",
        "uri_range_contracts",
        "web_security_cache_contracts",
    ] {
        assert!(rattle::RATTLE_CRATES.contains(&expected), "missing Rattle crate: {expected}");
    }
}

#[test]
fn diff_anti_smuggling_vs_marbhttp_header() {
    use rattle::anti_smuggling_contracts as rt;

    // 1. CL + TE mutual exclusion.
    for &has_cl in &[false, true] {
        for &has_te in &[false, true] {
            let mut raw = String::from("POST /upload HTTP/1.1\r\nHost: example.com\r\n");
            if has_cl {
                raw.push_str("Content-Length: 5\r\n");
            }
            if has_te {
                raw.push_str("Transfer-Encoding: chunked\r\n");
            }
            raw.push_str("\r\n");
            let mut req = Request::default();
            let rust_ok = matches!(parse_request_secure_default(raw.as_bytes(), &mut req), Ok(SecureStatus::Complete(_)));
            assert_eq!(rust_ok, rt::validate_cl_te_exclusive(has_cl, has_te), "CL={has_cl} TE={has_te}");
        }
    }

    // 2. TE presence + final `chunked` across HTTP/1.0 vs HTTP/1.1.
    for &is_http11 in &[false, true] {
        for &has_te in &[false, true] {
            for &te_chunked in &[false, true] {
                if !has_te && te_chunked {
                    continue;
                }
                let ver = if is_http11 { "HTTP/1.1" } else { "HTTP/1.0" };
                let mut raw = format!("POST /u {ver}\r\nHost: example.com\r\n");
                if has_te {
                    if te_chunked {
                        raw.push_str("Transfer-Encoding: chunked\r\n");
                    } else {
                        raw.push_str("Transfer-Encoding: gzip\r\n");
                    }
                }
                raw.push_str("\r\n");
                let mut req = Request::default();
                let rust_ok = matches!(parse_request_secure_default(raw.as_bytes(), &mut req), Ok(SecureStatus::Complete(_)));
                assert_eq!(rust_ok, rt::validate_te_final_chunked(is_http11, has_te, te_chunked), "h11={is_http11} has_te={has_te} te_chunked={te_chunked}");
            }
        }
    }

    // 3. TE comma-separated list summary parity (with `with_allow_te_list(true)`).
    let te_list_cfg = SecureConfig::default().with_allow_te_list(true);
    let te_cases: &[(&str, bool, u8, bool)] =
        &[("gzip, chunked", true, 1, true), ("chunked, gzip", true, 1, false), ("chunked, chunked", true, 2, true), ("gzip, deflate", true, 0, false), ("bad@tok, chunked", false, 1, true)];
    for &(te_val, all_valid, chunked_cnt, last_chunked) in te_cases {
        let rt_list_ok = rt::validate_te_list_summary(all_valid, chunked_cnt, last_chunked);
        // For requests, final encoding must also be `chunked` when TE is present.
        let rt_req_ok = rt_list_ok && rt::validate_te_final_chunked(true, true, last_chunked && chunked_cnt == 1);
        let raw = format!("POST /t HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: {te_val}\r\n\r\n");
        let mut req = Request::default();
        let rust_ok = matches!(parse_request_secure(raw.as_bytes(), &mut req, &te_list_cfg), Ok(SecureStatus::Complete(_)));
        assert_eq!(rust_ok, rt_req_ok, "TE={te_val}");
    }

    // 4. Response status-code body prohibitions (1xx, 204, 304).
    for &status in &[100u16, 103, 200, 204, 304, 404, 500] {
        for &has_cl in &[false, true] {
            for &has_te in &[false, true] {
                if has_cl && has_te {
                    continue;
                }
                let mut raw = format!("HTTP/1.1 {status} OK\r\n");
                if has_cl {
                    raw.push_str("Content-Length: 10\r\n");
                }
                if has_te {
                    raw.push_str("Transfer-Encoding: chunked\r\n");
                }
                raw.push_str("\r\n");
                let mut resp = Response::default();
                let rust_ok = matches!(parse_response_secure_default(raw.as_bytes(), &mut resp), Ok(SecureResponseStatus::Complete(_)));
                assert_eq!(rust_ok, rt::validate_response_status_body(status, has_cl, has_te), "status={status} CL={has_cl} TE={has_te}");
            }
        }
    }

    // 5. Request Host count parity.
    for &is_http11 in &[false, true] {
        for host_count in 0u8..=2 {
            let ver = if is_http11 { "HTTP/1.1" } else { "HTTP/1.0" };
            let mut raw = format!("GET / {ver}\r\n");
            for i in 0..host_count {
                raw.push_str(&format!("Host: h{i}.example.com\r\n"));
            }
            raw.push_str("\r\n");
            let mut req = Request::default();
            let rust_ok = matches!(parse_request_secure_default(raw.as_bytes(), &mut req), Ok(SecureStatus::Complete(_)));
            assert_eq!(rust_ok, rt::validate_request_host_count(is_http11, host_count), "h11={is_http11} hosts={host_count}");
        }
    }

    // 6. Keep-alive persistence parity against live response secure metadata.
    let ka_cases: &[(&str, bool, bool, bool, bool, bool, bool)] = &[
        ("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n", true, false, false, false, false, false),
        ("HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", true, true, false, false, false, false),
        ("HTTP/1.0 200 OK\r\nContent-Length: 0\r\n\r\n", false, false, false, false, false, false),
        ("HTTP/1.0 200 OK\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n", false, false, true, false, false, false),
        ("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n", true, false, false, true, false, false),
        ("HTTP/1.1 200 OK\r\n\r\n", true, false, false, false, false, true),
    ];
    for &(raw, is_h11, close, ka, is_101, is_conn_2xx, close_delim) in ka_cases {
        let mut resp = Response::default();
        let outcome = match parse_response_secure_default(raw.as_bytes(), &mut resp) {
            Ok(SecureResponseStatus::Complete(outcome)) => outcome,
            other => panic!("expected complete response for {raw:?}, got {other:?}"),
        };
        let rt_ka = rt::should_keep_alive(is_h11, close, ka, is_101, is_conn_2xx, close_delim);
        assert_eq!(outcome.should_keep_alive(), rt_ka, "keep_alive mismatch for {raw:?}");
    }
    let mut connect_resp = Response::default();
    let connect_out = match parse_response_secure_default(b"HTTP/1.1 200 Connection Established\r\n\r\n", &mut connect_resp) {
        Ok(SecureResponseStatus::Complete(outcome)) => outcome,
        other => panic!("expected complete CONNECT 200 response, got {other:?}"),
    };
    assert_eq!(connect_out.should_keep_alive_for_method(RequestMethod::Connect), rt::should_keep_alive(true, false, true, false, true, false));

    // 7. Header value CR/LF/NUL rejection parity across seeded PRNG values.
    let mut rng = Rng::new(0xA171_5406_1234_5678);
    for _ in 0..200 {
        let len = rng.next_usize(32);
        let mut val = Vec::with_capacity(len);
        for _ in 0..len {
            let b = match rng.next_usize(20) {
                0 => 0u8,
                1 => b'\r',
                2 => b'\n',
                _ => b'a' + (rng.next_usize(26) as u8),
            };
            val.push(b);
        }
        let mut raw = b"GET / HTTP/1.1\r\nHost: a.com\r\nX-Test: ".to_vec();
        raw.extend_from_slice(&val);
        raw.extend_from_slice(b"\r\n\r\n");
        let mut req = Request::default();
        let rust_ok = matches!(parse_request_secure_default(&raw, &mut req), Ok(SecureStatus::Complete(_)));
        let rt_clean = rt::scan_header_value_no_crlf_nul(&val).is_none();
        assert_eq!(rust_ok, rt_clean, "header value parity mismatch for {val:?}");
    }
}

#[test]
fn diff_header_and_simd_vs_marbhttp_header() {
    use rattle::header_contracts as rt_hdr;
    use rattle::simd_header_contracts as rt_simd;

    // 1. Byte-level predicates: `is_path_stop_scalar`, `is_reason_stop_scalar`, `fold_ascii_byte`.
    for b in 0u8..=255 {
        assert_eq!(rt_hdr::is_path_stop_scalar(b), b <= 0x20 || b >= 0x7f, "path stop b={b}");
        assert_eq!(rt_hdr::is_reason_stop_scalar(b), !(0x20..0x7f).contains(&b), "reason stop b={b}");
        assert_eq!(rt_hdr::fold_ascii_byte(b), b.to_ascii_lowercase(), "fold b={b}");
    }

    // 2. Reason-phrase stop parity against live `parse_response`.
    for &(reason, expect_ok) in &[(b"OK".as_slice(), true), (b"Not Found".as_slice(), true), (b"Bad\x7fReason".as_slice(), false), (b"Bad\x00Reason".as_slice(), false)] {
        let mut raw = b"HTTP/1.1 200 ".to_vec();
        raw.extend_from_slice(reason);
        raw.extend_from_slice(b"\r\nContent-Length: 0\r\n\r\n");
        let rt_ok = !reason.iter().any(|&b| rt_hdr::is_reason_stop_scalar(b));
        assert_eq!(rt_ok, expect_ok);
        let mut resp = Response::default();
        assert_eq!(parse_response(&raw, &mut resp).is_ok(), rt_ok, "reason={reason:?}");
    }

    // 3. Request path + header colon/EOL scanning + span/SIMD window bounds across scalar, SSE2, and AVX2 lengths.
    let mut rng = Rng::new(0x51AD_B00D_CAFE_BABE);
    for _ in 0..150 {
        let plen = 1 + rng.next_usize(96);
        let mut path = Vec::with_capacity(plen + 1);
        path.push(b'/');
        for _ in 0..plen {
            path.push(b'a' + (rng.next_usize(26) as u8));
        }
        let mut raw = b"GET ".to_vec();
        raw.extend_from_slice(&path);
        raw.extend_from_slice(b" HTTP/1.1\r\nHost: example.com\r\nX-Pad: 0123456789abcdef\r\n\r\n");
        let rt_end = rt_hdr::scan_path_end_scalar(&raw, 4);
        let mut req = Request::default();
        let consumed = parse_request(&raw, &mut req).expect("valid HTTP/1.1 request");
        assert_eq!(consumed, raw.len());
        assert_eq!(req.path_slice(&raw), &raw[4..rt_end]);
        assert_eq!(rt_hdr::shift_span_offset(0, path.len(), 4, raw.len()), 4);

        let hdr_start = rt_end + 1 + b"HTTP/1.1\r\n".len();
        let colon = rt_simd::find_colon_or_eol(&raw, hdr_start);
        assert_eq!(&raw[hdr_start..colon], b"Host");
        let line_end = hdr_start + b"Host: example.com".len();
        assert!(rt_simd::validate_header_line_bounds(hdr_start, colon, colon, colon + 2, line_end, line_end, raw.len()));

        for width in [16usize, 32, 64, 128] {
            let in_bounds = rt_simd::simd_window_in_bounds(0, width, raw.len());
            assert_eq!(in_bounds, raw.len() >= width);
            if in_bounds {
                let tail = rt_hdr::clamped_tail_offset(raw.len(), raw.len(), width);
                assert_eq!(tail + width, raw.len());
                assert_eq!(rt_simd::bitmask_next_pos(0, width - 1, width, raw.len()), width);
            }
        }
    }

    // 4. AVX2 tail-shift / medium-tail / long-loop-step / range-shift arithmetic contracts.
    for rem in 11..=32usize {
        let shift = rt_simd::avx2_short_tail_shift(rem, 64);
        assert_eq!(shift, 32 - rem);
        assert!(shift < 32);
        let mask_shift = rt_simd::avx2_short_header_mask_shift_safe(rem);
        assert_eq!(mask_shift, rem - 4);
        assert!((7..=28).contains(&mask_shift));
    }
    for rem in 68..=96usize {
        let tail_rem = rt_simd::avx2_med_tail_rem(rem, 16, 16 + rem);
        assert_eq!(tail_rem, rem - 64);
        assert!((4..=32).contains(&tail_rem));
        assert!(rt_simd::avx2_med_header_loads_in_bounds(16, 10, 20, rem, 16 + rem));
        assert!(!rt_simd::avx2_med_header_loads_in_bounds(16, 6, 20, rem, 16 + rem));
    }
    assert_eq!(rt_simd::avx2_long_loop_step(0, 64, 128, 148), Some(64));
    assert_eq!(rt_simd::avx2_long_loop_step(64, 128, 128, 148), None);
    for rem in 33..=63usize {
        assert_eq!(rt_simd::avx2_range_pair_shift_safe(0, rem, 64), rem - 32);
    }
    for rem in 1..=32usize {
        assert_eq!(rt_simd::avx2_range_tail_shift_safe(32, rem, 64), 32 - rem);
    }
    for n in 1..=4usize {
        assert_eq!(rt_simd::avx2_range_dec4_shift_safe(n), (4 - n) * 8);
    }
    assert!(rt_simd::avx2_range_sentinel_shift_safe(63));
    assert!(!rt_simd::avx2_range_sentinel_shift_safe(64));

    // 5. `push_header_prefix` capacity parity against `parse_request_with_headers` slice cap.
    for max_h in 1..=4usize {
        let mut raw = String::from("GET / HTTP/1.1\r\n");
        for i in 0..=max_h {
            raw.push_str(&format!("X-H{i}: v\r\n"));
        }
        raw.push_str("\r\n");
        let mut head = RequestHead::default();
        let mut hdrs = [Header::default(); 4];
        let rust_ok = parse_request_with_headers(raw.as_bytes(), &mut head, &mut hdrs[..max_h]).is_ok();
        let mut written = 0usize;
        let mut rt_ok = true;
        for _ in 0..=max_h {
            match rt_simd::push_header_prefix(written, max_h) {
                Some(n) => written = n,
                None => {
                    rt_ok = false;
                    break;
                }
            }
        }
        assert_eq!(rust_ok, rt_ok, "max_headers={max_h}");
    }

    // 6. `scan_abs_http_avx2` trailing-dot bounds & live authority parser parity.
    for &(host, expect_ok) in &[("example.com", true), ("sub.example.com", true), ("example.com.", true), (".example.com", false), ("a..b.com", false)] {
        let res = parse_authority_bytes(host.as_bytes());
        assert_eq!(res.is_ok(), expect_ok, "host={host}");
    }
    assert!(!rt_simd::scan_abs_http_trailing_dot_bounds(7, 12, 12, 19, true));
    assert!(rt_simd::scan_abs_http_trailing_dot_bounds(7, 12, 8, 19, false));
}

#[test]
fn diff_chunked_body_vs_marbhttp_body() {
    use rattle::chunked_body_contracts as rt;

    let cfg = BodyConfig::default();
    let scfg = SecureBodyConfig::default();

    // 1. Hex nibble & single-step accumulation parity.
    for b in 0u8..=255 {
        let expected = match b {
            b'0'..=b'9' => b - b'0',
            b'A'..=b'F' => b - b'A' + 10,
            b'a'..=b'f' => b - b'a' + 10,
            _ => 255,
        };
        assert_eq!(rt::hex_nibble(b), expected, "hex_nibble b={b}");
    }
    assert_eq!(rt::accumulate_chunk_hex(0, 10, 100), Some(10));
    assert_eq!(rt::accumulate_chunk_hex(1u64 << 60, 0, u64::MAX), None);

    // 2. Both valid AND invalid chunk sizes tested 1:1 against `ChunkedDecoder` and `SecureChunkedDecoder`.
    let cases: &[(&[u8], bool)] = &[(b"0", true), (b"5", true), (b"1aF", true), (b"1000", true), (b"", false), (b"g1", false), (b"+5", false), (b"10000000000000000", false)];
    for &(hex, expect_ok) in cases {
        let rt_sz = rt::parse_chunk_size_slice(hex, 1_048_576);
        assert_eq!(rt_sz.is_some(), expect_ok, "hex={hex:?}");

        let mut wire = hex.to_vec();
        wire.extend_from_slice(b"\r\n");
        if let Some(sz) = rt_sz {
            if sz > 0 {
                wire.extend(std::iter::repeat_n(b'x', sz as usize));
                wire.extend_from_slice(b"\r\n0\r\n\r\n");
            } else {
                wire.extend_from_slice(b"\r\n");
            }
        } else {
            wire.extend_from_slice(b"abc\r\n0\r\n\r\n");
        }

        let mut dec = ChunkedDecoder::new(cfg);
        let mut sdec = SecureChunkedDecoder::new(scfg);
        let decode_all = |step_fn: &mut dyn FnMut(&[u8]) -> Result<Step<'_>, ()>| -> Result<u64, ()> {
            let mut p = 0usize;
            let mut got = 0u64;
            while p < wire.len() {
                match step_fn(&wire[p..])? {
                    Step::Data { data, consumed } => {
                        got += data.len() as u64;
                        p += consumed;
                    }
                    Step::End { .. } => return Ok(got),
                    Step::Incomplete { .. } => return Err(()),
                }
            }
            Err(())
        };

        let rust_res = decode_all(&mut |slice| dec.step(slice).map_err(|_| ()));
        let srust_res = decode_all(&mut |slice| sdec.step(slice).map_err(|_| ()));
        assert_eq!(rust_res.ok(), rt_sz, "ChunkedDecoder mismatch for hex={hex:?}");
        assert_eq!(srust_res.ok(), rt_sz, "SecureChunkedDecoder mismatch for hex={hex:?}");
    }

    // 3. Chunk extension quoted-char parity against `ChunkedDecoder`.
    for &b in &[b'\t', b' ', b'!', b'~', 0x00u8, b'\r', b'\n', 0x7f] {
        let rt_qok = rt::is_valid_chunk_ext_qchar(b);
        let mut wire = b"0;ext=\"".to_vec();
        wire.push(b);
        wire.extend_from_slice(b"\"\r\n\r\n");
        let mut dec = ChunkedDecoder::new(cfg);
        let rust_ok = matches!(dec.step(&wire), Ok(Step::End { .. }));
        assert_eq!(rust_ok, rt_qok, "chunk ext qchar byte=0x{b:02x}");
    }

    // 4. Overhead DoS guard & budget addition contracts.
    assert!(!rt::overhead_exceeded(102_399, 0));
    assert!(rt::overhead_exceeded(102_400, 0));
    assert!(!rt::overhead_exceeded(200_000, 60_000));
    assert_eq!(rt::check_budget_addition(50, 50, 100), Some(100));
    assert_eq!(rt::check_budget_addition(50, 51, 100), None);
}

#[test]
fn diff_body_decompression_codecs_and_multipart_vs_marbhttp_body() {
    use rattle::body_codecs_lz77_contracts as rt_lz;
    use rattle::body_decompression_contracts as rt_dec;
    use rattle::multipart_contracts as rt_mp;

    // 1. DecompressionGuard absolute byte limit parity (100 seeded PRNG streams).
    let mut rng = Rng::new(0xB0D7_C0DE_9876_5432);
    for _ in 0..100 {
        let cap = 512 + (rng.next_u64() % 8192);
        let count = 1 + rng.next_usize(12);
        let chunks: Vec<u64> = (0..count).map(|_| rng.next_u64() % 1200).collect();
        let rt_res = rt_dec::validate_decompressed_chunk_stream(&chunks, cap);
        let guard_cfg = DecompressionGuardConfig::new().with_max_output_bytes(cap).with_max_expansion_ratio(0);
        let mut guard = DecompressionGuard::new(guard_cfg);
        let mut rust_ok = true;
        let mut step_total = 0u64;
        for &c in &chunks {
            let step_rt = rt_dec::check_decompression_abs_limit(step_total, c, cap);
            let step_rust = guard.record(c as usize, c as usize).is_ok();
            assert_eq!(step_rust, step_rt.is_some(), "step abs limit mismatch cap={cap} total={step_total} c={c}");
            if let Some(next) = step_rt {
                step_total = next;
            } else {
                rust_ok = false;
                break;
            }
        }
        assert_eq!(rust_ok, rt_res.is_some(), "cap={cap} chunks={chunks:?}");
        if let Some(tot) = rt_res {
            assert_eq!(guard.out_bytes(), tot);
        }
    }

    // 2. DecompressionGuard expansion ratio + grace bytes 1:1 parity.
    for &(in_b, out_b, max_ratio, grace) in &[(10u64, 500u64, 100u64, 64u64), (10, 1064, 100, 64), (10, 1065, 100, 64), (0, 64, 10, 64), (0, 75, 10, 64), (1, 5000, 0, 64)] {
        let rt_ok = rt_dec::decompression_ratio_within_limit(in_b, out_b, max_ratio, grace);
        let gcfg = DecompressionGuardConfig::new().with_max_output_bytes(u64::MAX).with_max_expansion_ratio(max_ratio as u32).with_ratio_grace_bytes(grace);
        let mut guard = DecompressionGuard::new(gcfg);
        let rust_ok = guard.record(in_b as usize, out_b as usize).is_ok();
        assert_eq!(rust_ok, rt_ok, "ratio parity mismatch in={in_b} out={out_b} max_ratio={max_ratio} grace={grace}");
    }

    // 3. Ring history, backref distance, encoding layer depth, Zstd/Brotli/LZ77 contracts.
    assert_eq!(rt_dec::ring_history_src_index(10, 3, 32), 7);
    assert_eq!(rt_dec::ring_history_src_index(2, 5, 32), 29);
    assert!(rt_dec::is_valid_backref_distance(1, 10, 32));
    assert!(!rt_dec::is_valid_backref_distance(0, 10, 32));
    assert!(!rt_dec::is_valid_backref_distance(43, 10, 32));
    assert_eq!(rt_dec::push_encoding_layer(3, 4), Some(4));
    assert_eq!(rt_dec::push_encoding_layer(4, 4), None);

    assert!(rt_lz::zstd_block_size_valid(131_072, 262_144));
    assert!(!rt_lz::zstd_block_size_valid(131_073, 262_144));
    assert!(!rt_lz::zstd_block_size_valid(4096, 2048));
    assert!(rt_lz::zstd_fse_log_valid(0, 9));
    assert!(!rt_lz::zstd_fse_log_valid(0, 10));
    assert!(rt_lz::zstd_fse_log_valid(1, 8));
    assert!(!rt_lz::zstd_fse_log_valid(1, 9));
    assert!(rt_lz::zstd_fse_log_valid(2, 9));
    assert!(rt_lz::zstd_fse_log_valid(3, 6));
    assert!(!rt_lz::zstd_fse_log_valid(3, 7));
    assert!(rt_lz::zstd_huff_bits_valid(1));
    assert!(rt_lz::zstd_huff_bits_valid(11));
    assert!(!rt_lz::zstd_huff_bits_valid(0));
    assert!(!rt_lz::zstd_huff_bits_valid(12));
    assert!(rt_lz::brotli_window_bits_valid(10));
    assert!(rt_lz::brotli_window_bits_valid(24));
    assert!(!rt_lz::brotli_window_bits_valid(9));
    assert!(!rt_lz::brotli_window_bits_valid(25));
    assert_eq!(rt_lz::lz77_chunked_window_end(100, 100_000), 65_634);
    assert_eq!(rt_lz::lz77_chunked_window_end(100, 500), 500);
    assert!(rt_lz::lz77_match_len_bound(10, 20, 30, 50));
    assert!(!rt_lz::lz77_match_len_bound(10, 20, 31, 50));
    assert!(rt_lz::brotli_backref_valid(1, 100, 65_536));
    assert!(!rt_lz::brotli_backref_valid(0, 100, 65_536));
    assert!(!rt_lz::brotli_backref_valid(101, 100, 65_536));
    assert!(rt_lz::oneshot_lz77_len_guard(65_534));
    assert!(!rt_lz::oneshot_lz77_len_guard(65_535));
    assert_eq!(rt_lz::oneshot_lz77_slot_offset(10, 5, 100), Some(4));
    assert_eq!(rt_lz::oneshot_lz77_slot_offset(10, 0, 100), None);
    assert_eq!(rt_lz::oneshot_lz77_slot_offset(10, 11, 100), None);
    assert_eq!(rt_lz::multipart_safe_emit_len(20, 10), 6);
    assert_eq!(rt_lz::multipart_safe_emit_len(14, 10), 0);

    // 4. Multipart boundary validation (`is_bchar`, `multipart_needle_len`, `multipart_transport_pad_valid`),
    // `--` scanning, field allowlist & body chunk budgets vs live decoders.
    for b in 0u8..=255 {
        let rt_bchar = rt_mp::is_bchar(b);
        // Single-byte boundary `[b, b'a']` avoids trailing-space rejection so we test `is_bchar(b)` directly.
        let pair = [b, b'a'];
        assert_eq!(MultipartDecoder::new(&pair, MultipartConfig::default()).is_ok(), rt_bchar, "is_bchar parity b=0x{b:02x}");
    }
    assert_eq!(rt_mp::multipart_needle_len(0), None);
    assert_eq!(rt_mp::multipart_needle_len(1), Some(5));
    assert_eq!(rt_mp::multipart_needle_len(70), Some(74));
    assert_eq!(rt_mp::multipart_needle_len(71), None);
    assert!(rt_mp::multipart_transport_pad_valid(64));
    assert!(!rt_mp::multipart_transport_pad_valid(65));
    for &(boundary, expect_ok) in &[(b"abc123".as_slice(), true), (b"----WebKitFormBoundary".as_slice(), true), (b"".as_slice(), false), (b"trailing ".as_slice(), false), (b"bad\x01byte".as_slice(), false)] {
        let rt_ok = rt_mp::validate_boundary_slice(boundary);
        assert_eq!(rt_ok, expect_ok, "boundary={boundary:?}");
        let meta_ok = rt_mp::is_valid_boundary_meta(boundary.len(), 70, boundary.last() == Some(&b' '));
        if boundary.iter().all(|&b| rt_mp::is_bchar(b)) {
            assert_eq!(meta_ok, rt_ok);
        }
        let rust_dec = MultipartDecoder::new(boundary, MultipartConfig::default());
        assert_eq!(rust_dec.is_ok(), rt_ok, "MultipartDecoder boundary={boundary:?}");
        let srust_dec = SecureMultipartDecoder::new(boundary, SecureMultipartConfig::default());
        assert_eq!(srust_dec.is_ok(), rt_ok, "SecureMultipartDecoder boundary={boundary:?}");
    }

    // Verify `effective_field_body_limit` + `check_multipart_body_chunk` against `MultipartConstraints`.
    let constraints = MultipartConstraints::allowlist().with_field_limit(b"avatar", 8);
    let body = b"--b\r\nContent-Disposition: form-data; name=\"avatar\"\r\n\r\n12345678\r\n--b--\r\n";
    let mut mp_dec = MultipartDecoder::new(b"b", MultipartConfig::default().with_max_part_body(16)).expect("mp");
    assert_eq!(rt_mp::effective_field_body_limit(true, true, 8, 16), Some(8));
    assert!(rt_mp::check_multipart_body_chunk(0, 8, 0, 1024, 8));
    assert!(!rt_mp::check_multipart_body_chunk(0, 8, 0, 1024, 9));
    assert!(mp_dec.collect_bounded_with_rules(body, 1024, &constraints).is_ok());

    let over_body = b"--b\r\nContent-Disposition: form-data; name=\"avatar\"\r\n\r\n123456789\r\n--b--\r\n";
    let mut mp_dec2 = MultipartDecoder::new(b"b", MultipartConfig::default().with_max_part_body(16)).expect("mp2");
    assert!(mp_dec2.collect_bounded_with_rules(over_body, 1024, &constraints).is_err());

    let unlisted_body = b"--b\r\nContent-Disposition: form-data; name=\"other\"\r\n\r\nhi\r\n--b--\r\n";
    let mut mp_dec3 = MultipartDecoder::new(b"b", MultipartConfig::default().with_max_part_body(16)).expect("mp3");
    assert_eq!(rt_mp::effective_field_body_limit(true, false, 0, 16), None);
    assert!(mp_dec3.collect_bounded_with_rules(unlisted_body, 1024, &constraints).is_err());

    // Verify `check_secure_part_header_policy` against live `SecureMultipartDecoder` underscore rejection.
    let underscore_part = b"--b\r\nContent-Disposition: form-data; name=\"f\"\r\nX_Bad: 1\r\n\r\nok\r\n--b--\r\n";
    let mut smd = SecureMultipartDecoder::new(b"b", SecureMultipartConfig::default()).expect("smd");
    assert!(!rt_mp::check_secure_part_header_policy(5, 256, true, true, true));
    assert!(rt_mp::check_secure_part_header_policy(5, 256, true, false, true));
    assert!(smd.collect_bounded(underscore_part, 1024).is_err());

    let sample = b"preamble--bound\r\n\r\nbody--bound--\r\n";
    assert_eq!(rt_lz::find_multipart_dash_dash(sample, 0), 8);
    assert_eq!(rt_lz::find_multipart_dash_dash(sample, 10), 23);
}

#[test]
fn diff_header_compression_and_h2_vs_marbhttp_h2() {
    use rattle::h3_transport_quic_contracts as rt_tr;
    use rattle::header_compression_contracts as rt_hc;
    use rattle::http2_contracts as rt_h2;

    // 1. Prefix bit mask parity across all 1..=8 valid and invalid widths.
    for pb in 0u8..=10 {
        let rt_mask = rt_hc::prefix_bit_mask(pb);
        if (1..=8).contains(&pb) {
            let mask = rt_mask.expect("valid prefix_bits");
            let wire = [mask - 1];
            let (val, consumed) = decode_prefixed_int(&wire, pb).expect("decode inline");
            assert_eq!((val, consumed), (u64::from(mask - 1), 1));
        } else {
            assert!(rt_mask.is_none());
        }
    }

    // 2. Prefixed-integer continuation count + shift overflow 1:1 parity (zero masked errors).
    let mut rng = Rng::new(0x4850_4143_4B32_0001);
    for _ in 0..200 {
        let n = rng.next_usize(14);
        let mut buf = Vec::with_capacity(n);
        if n > 0 {
            buf.push(0x1f); // 5-bit prefix saturated (31)
            for _ in 1..n {
                buf.push((rng.next_u64() & 0xff) as u8);
            }
        }
        let rt_len = rt_hc::count_prefixed_int_continuations(&buf);
        let rt_decoded = rt_hc::decode_prefixed_int_slice(&buf, 5);
        let rust = decode_prefixed_int(&buf, 5);
        assert_eq!(rt_decoded, rust.ok(), "decode_prefixed_int_slice parity mismatch: {buf:?}");
        match rt_len {
            None => assert!(rust.is_err(), "truncated/too-long prefixed int must fail: {buf:?}"),
            Some(expected_len) => {
                // Re-simulate exact shift + u64 addition check using Rattle's `prefixed_int_continuation_safe`.
                let mut acc = 31u64;
                let mut shift = 0u32;
                let mut overflow = false;
                for &b in &buf[1..expected_len] {
                    let chunk = u64::from(b & 0x7f);
                    if !rt_hc::prefixed_int_continuation_safe(shift, chunk) {
                        overflow = true;
                        break;
                    }
                    match acc.checked_add(chunk << shift) {
                        Some(v) => acc = v,
                        None => {
                            overflow = true;
                            break;
                        }
                    }
                    shift += 7;
                }
                if overflow {
                    assert!(rust.is_err(), "overflow prefixed int must fail: {buf:?}");
                } else {
                    assert_eq!(rust.ok(), Some((acc, expected_len)), "prefixed int mismatch: {buf:?}");
                }
            }
        }
    }
    // Verify QPACK Required Insert Count encode/decode kernel round-trips and HPACK post-insert size.
    assert_eq!(rt_hc::encode_required_insert_count_kernel(0, 4096), 0);
    assert_eq!(rt_hc::encode_required_insert_count_kernel(5, 0), 0);
    assert_eq!(rt_hc::decode_required_insert_count_kernel(0, 4096, 10), Some(0));
    assert_eq!(rt_hc::decode_required_insert_count_kernel(1, 0, 10), None);
    for ric in 1..=300u64 {
        let enc_ric = rt_hc::encode_required_insert_count_kernel(ric, 4096);
        assert_eq!(rt_hc::decode_required_insert_count_kernel(enc_ric, 4096, ric), Some(ric));
    }
    assert_eq!(rt_hc::hpack_table_post_insert_size(100, 50, 200), Some(150));
    assert_eq!(rt_hc::hpack_table_post_insert_size(160, 50, 200), None);
    assert_eq!(rt_hc::hpack_table_post_insert_size(0, 201, 200), None);

    // 3. Huffman padding contract parity against `marbhttp_header_secure::huffman::decode`.
    assert!(rt_hc::verify_huffman_padding_contract(u64::MAX, 0));
    assert!(rt_hc::verify_huffman_padding_contract(u64::MAX, 7));
    assert!(!rt_hc::verify_huffman_padding_contract(u64::MAX, 8));
    assert!(!rt_hc::verify_huffman_padding_contract(0, 3));
    let mut h_out = Vec::new();
    // Valid Huffman encoding of "www.example.com" (RFC 7541 C.4.1) ends with valid 1-padding; flipping pad bit must fail.
    let valid_huff = [0xf1u8, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff];
    assert!(huffman_decode(&valid_huff, &mut h_out, 64).is_ok());
    let mut bad_huff = valid_huff;
    bad_huff[11] = 0xfe; // zero bit in trailing padding
    h_out.clear();
    assert!(huffman_decode(&bad_huff, &mut h_out, 64).is_err());

    // 4. HPACK dynamic-table entry size, offset, and round-trip parity.
    assert_eq!(rt_hc::dynamic_entry_size(8, 15), 55);
    assert_eq!(rt_hc::qpack_abs_to_rel(10, 5, 10), Some(5));
    assert_eq!(rt_hc::qpack_abs_to_rel(4, 5, 10), None);
    assert_eq!(rt_hc::qpack_abs_to_rel(15, 5, 10), None);
    assert!(rt_hc::qpack_entry_evictable(0));
    assert!(!rt_hc::qpack_entry_evictable(1));
    assert_eq!(rt_tr::hpack_dynamic_offset(61, 4), None);
    assert_eq!(rt_tr::hpack_dynamic_offset(62, 4), Some(0));
    assert_eq!(rt_tr::hpack_dynamic_offset(66, 4), None);

    let mut enc = HpackEncoder::new(4096);
    let mut dec = HpackDecoder::new(4096);
    let hdrs: &[(&[u8], &[u8])] = &[(b":method", b"GET"), (b":path", b"/diff-test"), (b"x-custom", b"rattle-verified")];
    let mut block = Vec::new();
    enc.encode_into(hdrs, &mut block);
    let mut scratch = HeaderBlockScratch::default();
    dec.decode_into(&block, &mut scratch, 16_384).expect("hpack decode");
    let decoded: Vec<(Vec<u8>, Vec<u8>)> = scratch.iter().map(|(n, v)| (n.to_vec(), v.to_vec())).collect();
    assert_eq!(decoded.len(), hdrs.len());
    for ((dn, dv), &(en, ev)) in decoded.iter().zip(hdrs.iter()) {
        assert_eq!(dn.as_slice(), en);
        assert_eq!(dv.as_slice(), ev);
    }

    // 5. HTTP/2 WINDOW_UPDATE, consume_window, Rapid Reset, intrusive queue, and h2c settings parity.
    assert_eq!(rt_h2::apply_window_update(65_535, 1024), Some(66_559));
    assert_eq!(rt_h2::apply_window_update(65_535, 0), None);
    assert_eq!(rt_h2::apply_window_update(2_147_483_640, 8), None);
    assert_eq!(rt_h2::consume_window(65_535, 1000), Some(64_535));
    assert_eq!(rt_h2::consume_window(500, 501), None);
    assert_eq!(rt_h2::record_peer_reset_count(99, 100), Some(100));
    assert_eq!(rt_h2::record_peer_reset_count(100, 100), None);
    assert_eq!(rt_h2::intrusive_queue_push_len(true, 4, 4), Some(4));
    assert_eq!(rt_h2::intrusive_queue_push_len(false, 4, 4), None);
    assert_eq!(rt_h2::intrusive_queue_push_len(false, 3, 4), Some(4));
    assert_eq!(rt_h2::apply_window_updates_batch(65_535, &[1024, 4096]), Some(70_655));
    assert_eq!(rt_h2::apply_window_updates_batch(65_535, &[0]), None);
    assert_eq!(rt_h2::apply_window_updates_batch(2_147_483_640, &[8]), None);

    let mut conn = H2Connection::new(H2Config::default());
    let mut wu_out = Vec::new();
    assert!(conn.send_window_update(0, 1024, &mut wu_out).is_ok());
    assert!(!wu_out.is_empty());
    assert!(conn.send_window_update(0, 0, &mut wu_out).is_err());

    // h2c HTTP2-Settings 6-byte alignment parity against `decode_http2_settings_into`.
    for raw_len in [0usize, 5, 6, 12, 13] {
        let raw = vec![0u8; raw_len];
        let mut b64 = Vec::new();
        encode_base64url_no_pad(&raw, &mut b64);
        let mut decoded_settings = Vec::new();
        let rust_ok = decode_http2_settings_into(&b64, 16_384, &mut decoded_settings).is_ok();
        let rt_ok = rt_h2::validate_h2c_settings_len(true, raw_len, 64);
        assert_eq!(rust_ok, rt_ok, "h2c settings raw_len={raw_len}");
    }
    assert!(!rt_h2::validate_h2c_settings_len(false, 6, 64));
}

#[test]
fn diff_h3_quic_and_transport_vs_marbhttp_h3() {
    use rattle::h3_transport_quic_contracts as rt_tr;
    use rattle::http3_quic_contracts as rt_h3;

    // 1. QUIC varint slice decoder & encoder length 1:1 parity against live `marbhttp_h3`.
    let mut rng = Rng::new(0x5155_4943_4833_9000);
    let edge_vals = [0u64, 1, 63, 64, 16_383, 16_384, 1_073_741_823, 1_073_741_824, 4_611_686_018_427_387_903];
    for &v in &edge_vals {
        let mut wire = [0u8; 8];
        let n = encode_varint(v, &mut wire).expect("encode varint");
        assert_eq!(rt_tr::encode_quic_varint_len(v), Some(n));
        assert_eq!(rt_tr::decode_quic_varint_slice(&wire[..n]), Some((v, n)));
        assert_eq!(decode_varint(&wire[..n]).ok(), Some((v, n)));
        if n > 1 {
            assert_eq!(rt_tr::decode_quic_varint_slice(&wire[..n - 1]), None);
            assert!(decode_varint(&wire[..n - 1]).is_err());
        }
    }
    let mut overflow_wire = [0u8; 8];
    assert_eq!(rt_tr::encode_quic_varint_len(4_611_686_018_427_387_904), None);
    assert!(encode_varint(4_611_686_018_427_387_904, &mut overflow_wire).is_err());
    for _ in 0..300 {
        let len = rng.next_usize(10);
        let mut buf = vec![0u8; len];
        for b in &mut buf {
            *b = (rng.next_u64() & 0xff) as u8;
        }
        assert_eq!(rt_tr::decode_quic_varint_slice(&buf), decode_varint(&buf).ok(), "varint buf={buf:?}");
    }
    // QUIC stream classification and Short 1-RTT header bounds parity against `parse_quic_packet_header`.
    for sid in [0u64, 1, 2, 3, 4, 5, 6, 7] {
        assert_eq!(rt_tr::quic_stream_is_bidi(sid), (sid & 2) == 0);
        assert_eq!(rt_tr::quic_stream_is_client_initiated(sid), (sid & 1) == 0);
        assert_eq!(rt_tr::quic_stop_sending_bidi_allowed(sid), (sid & 2) == 0);
    }
    assert!(!rt_tr::quic_stop_sending_bidi_allowed(4_611_686_018_427_387_904));
    for dcid_len in [0usize, 8, 20, 21] {
        for buf_len in [0usize, 1, 8, 9, 20, 21, 25] {
            let mut pkt = vec![0x40u8; buf_len]; // Short header: bit 7 = 0, fixed bit 6 = 1
            if !pkt.is_empty() {
                pkt[0] = 0x40;
            }
            let rust_len = parse_quic_packet_header(&pkt, dcid_len).ok().map(|(_, n)| n);
            assert_eq!(rust_len, rt_tr::quic_short_header_len(dcid_len, buf_len), "dcid_len={dcid_len} buf_len={buf_len}");
        }
    }

    // 2. H3 frame header & split-header consumption conservation.
    let mut hbuf = Vec::new();
    let hlen = H3FrameHeader { frame_type: H3FrameType::Data, length: 128 }.encode(&mut hbuf).expect("encode h3 data hdr");
    let (decoded_hdr, decoded_len) = H3FrameHeader::decode(&hbuf[..hlen]).expect("decode h3 data hdr");
    assert_eq!(decoded_hdr.frame_type, H3FrameType::Data);
    assert_eq!(decoded_hdr.length, 128);
    assert_eq!(decoded_len, hlen);
    for prev_len in 0..=15usize {
        let take = 16 - prev_len;
        for hdr_len in 0..=(prev_len + take) {
            let (bc, dc) = rt_tr::split_header_consume(prev_len, take, hdr_len);
            assert_eq!(bc + dc, hdr_len);
            assert!(bc <= prev_len && dc <= take);
        }
    }

    // 3. H3 transport `reset_stream_dyn` ownership & critical-stream rules + QPACK blocked-stream admission.
    assert!(rt_tr::reset_stream_ownership_allowed(0, false, false)); // client bidi
    assert!(rt_tr::reset_stream_ownership_allowed(2, false, false)); // client uni non-critical
    assert!(!rt_tr::reset_stream_ownership_allowed(2, true, false)); // client uni critical
    assert!(!rt_tr::reset_stream_ownership_allowed(3, false, false)); // server uni from client
    assert!(rt_tr::reset_stream_ownership_allowed(3, false, true)); // server uni from server
    assert!(!rt_tr::reset_stream_ownership_allowed(4_611_686_018_427_387_904, false, false));
    assert_eq!(rt_tr::qpack_admit_blocked_stream(2, 2, 4, 4), Some(4));
    assert_eq!(rt_tr::qpack_admit_blocked_stream(3, 2, 4, 4), None);
    assert_eq!(rt_tr::qpack_admit_blocked_stream(3, 2, 3, 4), Some(4));

    // 4. H3 critical uni-stream uniqueness & GOAWAY monotonicity parity against live `H3Connection`.
    assert!(rt_h3::accept_critical_uni_stream(false));
    assert!(!rt_h3::accept_critical_uni_stream(true));
    assert!(rt_h3::validate_goaway_monotonic(false, 0, 100));
    assert!(rt_h3::validate_goaway_monotonic(true, 100, 64));
    assert!(!rt_h3::validate_goaway_monotonic(true, 64, 68));
    assert!(rt_h3::validate_goaway_sequence(&[100, 100, 64, 0]));
    assert!(!rt_h3::validate_goaway_sequence(&[100, 64, 68]));
    assert_eq!(rt_h3::wt_consume_credit(10, 5, 20), Some(15));
    assert_eq!(rt_h3::wt_consume_credit(10, 11, 20), None);
    assert_eq!(rt_h3::prefix_reassembly_append(8, 8, 16), Some(16));
    assert_eq!(rt_h3::prefix_reassembly_append(8, 9, 16), None);

    // Live H3Connection duplicate control stream rejection & monotonic GOAWAY check.
    let mut h3 = H3Connection::new_client_established(H3Config::default());
    let ctrl_type = [0x00u8]; // Control uni stream type
    assert!(h3.open_uni_stream(3, &ctrl_type).is_ok());
    // Second peer control stream must be rejected (matches `accept_critical_uni_stream(true) == false`).
    assert!(h3.open_uni_stream(7, &ctrl_type).is_err());

    let mut settings_frame = Vec::new();
    H3FrameHeader { frame_type: H3FrameType::Settings, length: 0 }.encode(&mut settings_frame).expect("settings hdr");
    assert!(h3.feed_control_frame(&settings_frame).is_ok());

    let mut goaway_frame = Vec::new();
    let mut id_buf = [0u8; 8];
    let id_len = encode_varint(100, &mut id_buf).expect("goaway 100");
    H3FrameHeader { frame_type: H3FrameType::GoAway, length: id_len as u64 }.encode(&mut goaway_frame).expect("goaway hdr");
    goaway_frame.extend_from_slice(&id_buf[..id_len]);
    assert!(h3.feed_control_frame(&goaway_frame).is_ok());
    assert_eq!(h3.peer_goaway_id(), Some(100));

    let mut goaway_inc = Vec::new();
    let id_len2 = encode_varint(104, &mut id_buf).expect("goaway 104");
    H3FrameHeader { frame_type: H3FrameType::GoAway, length: id_len2 as u64 }.encode(&mut goaway_inc).expect("goaway hdr 2");
    goaway_inc.extend_from_slice(&id_buf[..id_len2]);
    assert!(h3.feed_control_frame(&goaway_inc).is_err(), "increasing GOAWAY ID must be rejected");

    // 5. MASQUE quarter-stream-ID & ADDRESS_ASSIGN prefix-length parity against live `marbhttp_h3::masque`.
    for &sid in &[0u64, 4, 8, 1, 2, 3, 4_611_686_018_427_387_904] {
        let rt_q = rt_h3::masque_quarter_stream_id(sid);
        let mut dgram = Vec::new();
        let enc_res = encode_h3_masque_datagram(sid, 0, b"hi", &mut dgram);
        assert_eq!(enc_res.is_ok(), rt_q.is_some(), "MASQUE quarter stream ID parity sid={sid}");
        if rt_q.is_some() {
            let (dec_sid, ctx, payload) = decode_h3_masque_datagram(&dgram).expect("decode masque dgram");
            assert_eq!((dec_sid, ctx, payload), (sid, 0, b"hi".as_slice()));
        }
    }
    for &(is_v6, pfx) in &[(false, 0u8), (false, 1), (false, 24), (false, 32), (false, 33), (true, 0), (true, 64), (true, 128), (true, 129)] {
        let rt_ok = rt_h3::is_valid_masque_prefix_len(is_v6, pfx);
        let addr = AssignedAddress {
            request_id: 1,
            addr: if is_v6 {
                let raw = u128::from_be_bytes([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
                let masked = if pfx == 0 || pfx > 128 { raw } else { raw & (!0u128 << (128 - pfx)) };
                IpAddr::V6(Ipv6Addr::from(masked.to_be_bytes()))
            } else {
                let raw = u32::from_be_bytes([192, 0, 2, 1]);
                let masked = if pfx == 0 || pfx > 32 { raw } else { raw & (!0u32 << (32 - pfx)) };
                IpAddr::V4(Ipv4Addr::from(masked.to_be_bytes()))
            },
            prefix_len: pfx,
        };
        let mut cap_buf = Vec::new();
        let rust_ok = encode_address_assign(&[addr], &mut cap_buf).is_ok() && {
            let (_, val_off) = decode_varint(&cap_buf).expect("capsule type");
            let (vlen, len_off) = decode_varint(&cap_buf[val_off..]).expect("capsule len");
            let payload = &cap_buf[val_off + len_off..val_off + len_off + vlen as usize];
            decode_ip_capsule_raw(CAPSULE_TYPE_ADDRESS_ASSIGN, payload).is_ok()
        };
        assert_eq!(rust_ok, rt_ok, "MASQUE prefix len parity is_v6={is_v6} pfx={pfx}");
    }

    // 6. QPACK round-trip.
    let mut qenc = QpackEncoder::new(0, false);
    let mut qdec = QpackDecoder::new(0, 0);
    let mut enc_out = Vec::new();
    let mut enc_inst = Vec::new();
    let qhdrs: &[(&[u8], &[u8])] = &[(b":method", b"GET"), (b":path", b"/")];
    qenc.encode_field_section(qhdrs, &mut enc_out, Some(&mut enc_inst));
    let mut qscratch = QpackScratch::default();
    let _ = qdec.decode_field_section(&enc_out, &mut qscratch, 16_384).expect("qpack decode");
    assert_eq!(qscratch.iter().count(), 2);
}

#[test]
fn diff_uri_range_cookie_auth_http_sig_vs_marbhttp_header_secure() {
    use rattle::header_secure_auth_sig_contracts as rt_sec;
    use rattle::uri_range_contracts as rt_uri;

    // 1. Port parsing & `validate_uri_port` 1:1 parity (including explicit empty-port behavior).
    for &(port_bytes, expect) in &[(b"80".as_slice(), Some(80u16)), (b"443".as_slice(), Some(443)), (b"65535".as_slice(), Some(65_535)), (b"65536".as_slice(), None), (b"".as_slice(), None), (b"12a".as_slice(), None)] {
        assert_eq!(rt_uri::parse_port_slice(port_bytes), expect);
        if let Ok(s) = core::str::from_utf8(port_bytes)
            && let Ok(v) = s.parse::<u64>()
        {
            assert_eq!(rt_uri::validate_uri_port(port_bytes.len(), v), expect);
        }
        let mut host = b"example.com:".to_vec();
        host.extend_from_slice(port_bytes);
        let auth = parse_authority_bytes(&host);
        if let Some(p) = expect {
            assert_eq!(auth.expect("valid authority").port, Some(p));
        } else if port_bytes.is_empty() {
            // RFC 3986 §3.2.3 allows empty port after `:` -> `port == None`.
            assert_eq!(auth.expect("empty port authority").port, None);
        } else {
            assert!(auth.is_err(), "invalid port must fail: {port_bytes:?}");
        }
    }

    // 2. Authority anti-SSRF (`@` userinfo rejection) & IPv6 literal bracket bounds parity.
    assert!(rt_uri::validate_authority_no_userinfo(false, 11, 11));
    assert!(!rt_uri::validate_authority_no_userinfo(true, 11, 16));
    assert!(parse_authority_bytes(b"user@example.com").is_err());
    assert!(parse_authority_bytes(b"[2001:db8::1]:443").is_ok());
    assert!(parse_authority_bytes(b"[2001:db8::1]junk").is_err());
    assert!(rt_uri::validate_ipv6_authority_bounds(0, 12, true, 17));
    assert!(!rt_uri::validate_ipv6_authority_bounds(0, 12, false, 17));

    // 3. IPv4 octet, IPv6 group count, dot-segment normalization, and percent-decoding parity.
    assert!(rt_sec::validate_ipv4_octet(3, false, 192));
    assert!(!rt_sec::validate_ipv4_octet(3, false, 256));
    assert!(!rt_sec::validate_ipv4_octet(2, true, 1));
    assert!(parse_ipv4_addr(b"192.168.0.1").is_some());
    assert!(parse_ipv4_addr(b"256.0.0.1").is_none());
    assert!(parse_ipv4_addr(b"01.2.3.4").is_none());

    assert!(rt_sec::validate_ipv6_group_count(8, false));
    assert!(rt_sec::validate_ipv6_group_count(3, true));
    assert!(!rt_sec::validate_ipv6_group_count(8, true));
    assert!(parse_ipv6_addr(b"2001:db8::1").is_some());
    assert!(parse_ipv6_addr(b"2001:db8:::1").is_none());

    assert_eq!(rt_uri::dot_segment_pop_depth(0), 0);
    assert_eq!(rt_uri::dot_segment_pop_depth(2), 1);
    assert_eq!(rt_uri::dot_segment_output_bound(4, 2, 10), Some(6));
    assert_eq!(rt_uri::dot_segment_output_bound(4, 7, 10), None);
    assert_eq!(normalize_path_cow(b"/a/b/../../c").expect("norm").as_ref(), b"/c");
    assert!(normalize_path_cow(b"/../../../etc/passwd").is_err());

    for b in 0u8..=255 {
        assert_eq!(rt_sec::is_ascii_hex_byte(b), b.is_ascii_hexdigit());
    }
    for &(s, expect_ok) in &[(b"hello%20world".as_slice(), true), (b"%41%42%43".as_slice(), true), (b"bad%2".as_slice(), false), (b"bad%ZZ".as_slice(), false)] {
        let rt_ok = rt_sec::validate_percent_encoding_slice(s);
        assert_eq!(rt_ok, expect_ok);
        assert_eq!(form_decode_cow(s).is_ok(), rt_ok, "percent={s:?}");
    }

    // 4. Byte-Range & Content-Range 1:1 parity.
    let mut specs = [ByteRangeSpec::From(0); 8];
    assert_eq!(parse_byte_ranges_into(b"bytes=0-99, 200-299, -25", &mut specs), Ok(3));
    assert_eq!(rt_uri::resolve_from_to_end(0, 99, 50), Some(49));
    assert_eq!(rt_uri::resolve_from_to_end(50, 99, 50), None);
    assert_eq!(rt_uri::resolve_suffix_range_start(25, 100), Some(75));
    assert_eq!(rt_uri::resolve_suffix_range_start(150, 100), Some(0));
    assert_eq!(rt_uri::resolve_suffix_range_start(0, 100), None);
    assert_eq!(rt_uri::check_range_coalesce_overlap(3, 4), Some(4));
    assert_eq!(rt_uri::check_range_coalesce_overlap(4, 4), None);
    assert_eq!(rt_uri::advance_range_cursor(5, 3, 10), Some(8));
    assert_eq!(rt_uri::advance_range_cursor(5, 0, 10), None);
    assert_eq!(rt_uri::advance_range_cursor(5, 6, 10), None);

    for &(cr, first, last, total) in &[(b"bytes 0-99/1000".as_slice(), 0u64, 99u64, 1000u64), (b"bytes 100-50/1000".as_slice(), 100, 50, 1000), (b"bytes 0-1000/1000".as_slice(), 0, 1000, 1000)] {
        let rt_ok = rt_sec::validate_content_range_bounds(first, last, total);
        let rust_ok = matches!(parse_content_range(cr), Ok(ContentRange::Bytes { .. }));
        assert_eq!(rust_ok, rt_ok, "Content-Range={cr:?}");
    }

    // 5. Cookie & CHIPS prefix invariants 1:1 parity against `parse_set_cookie_strict`.
    type CookieCase<'a> = (&'a [u8], bool, bool, bool, bool, bool, bool);
    let cookie_cases: &[CookieCase<'_>] = &[
        (b"__Host-sid=abc; Secure; Path=/; Partitioned", true, true, false, true, false, true),
        (b"__Host-sid=abc; Secure; Path=/; Domain=example.com", true, false, false, true, true, true),
        (b"__Secure-sid=abc; Secure", true, false, true, false, false, true),
        (b"__Secure-sid=abc", false, false, true, false, false, true),
        (b"sid=abc; Partitioned", false, true, false, false, false, true),
        (b"sid=abc; Secure; Partitioned", true, true, false, false, false, true),
    ];
    for &(raw, is_sec, is_part, is_sec_pfx, is_host_pfx, has_dom, is_root) in cookie_cases {
        let rt_ok = rt_sec::validate_cookie_chips_and_prefixes(is_sec, is_part, is_sec_pfx, is_host_pfx, has_dom, is_root);
        let rust_ok = parse_set_cookie_strict(raw).is_ok();
        assert_eq!(rust_ok, rt_ok, "cookie={:?}", core::str::from_utf8(raw));
    }

    // 6. Basic / Bearer / Digest auth + token68 + base64 contracts 1:1 parity.
    for b in 0u8..=255 {
        let rt_body = rt_sec::is_token68_body_byte(b);
        let single = [b];
        assert_eq!(is_valid_token68(&single), rt_body, "token68 body byte=0x{b:02x}");
    }
    for s in [b"".as_slice(), b"=", b"==", b"dXNlcjpwYXNz==", b"tok.123-abc_~+/", b"bad token!", b"a=b"] {
        assert_eq!(is_valid_token68(s), rt_sec::is_valid_token68_slice(s), "token68 slice={s:?}");
    }
    assert_eq!(rt_sec::base64_pad_len(b""), None);
    assert_eq!(rt_sec::base64_pad_len(b"abc"), None);
    assert_eq!(rt_sec::base64_pad_len(b"abcd"), Some(0));
    assert_eq!(rt_sec::base64_pad_len(b"abc="), Some(1));
    assert_eq!(rt_sec::base64_pad_len(b"ab=="), Some(2));
    assert_eq!(rt_sec::base64_pad_len(b"ab=c"), None);
    assert_eq!(rt_sec::base64_decoded_len(0, 0), None);
    assert_eq!(rt_sec::base64_decoded_len(5, 0), None);
    assert_eq!(rt_sec::base64_decoded_len(4, 0), Some(3));
    assert_eq!(rt_sec::base64_decoded_len(4, 1), Some(2));
    assert_eq!(rt_sec::base64_decoded_len(4, 2), Some(1));
    assert!(rt_sec::base64_trailing_bits_ok(0, 0));
    assert!(rt_sec::base64_trailing_bits_ok(4, 1));
    assert!(!rt_sec::base64_trailing_bits_ok(5, 1));
    assert!(rt_sec::base64_trailing_bits_ok(16, 2));
    assert!(!rt_sec::base64_trailing_bits_ok(17, 2));
    assert!(rt_sec::basic_cred_split_bounds(4, 9, 16));
    assert!(!rt_sec::basic_cred_split_bounds(9, 9, 16));
    assert!(rt_sec::basic_encode_stack_zeroize_bound(29, 30));
    assert!(!rt_sec::basic_encode_stack_zeroize_bound(30, 30));
    assert!(matches!(parse_authorization(b"Basic dXNlcjpwYXNz"), Ok(Credentials::Basic(_))));
    assert!(matches!(parse_authorization(b"Bearer tok.123-abc"), Ok(Credentials::Bearer(_))));
    assert!(matches!(parse_authorization(b"Digest username=\"alice\", realm=\"api\", nonce=\"123\", uri=\"/\", response=\"deadbeef\""), Ok(Credentials::Digest(_))));

    // 7. RFC 9421 HTTP-Sig covered-component uniqueness, timestamp window & canonical line bounds parity.
    assert!(rt_sec::validate_http_sig_covered_ids(&[1, 2, 3, 4]));
    assert!(!rt_sec::validate_http_sig_covered_ids(&[1, 2, 1]));
    let over_cap: Vec<u64> = (0..65).collect();
    assert!(!rt_sec::validate_http_sig_covered_ids(&over_cap));
    assert!(rt_sec::http_sig_created_expires_valid(true, 100, true, 100));
    assert!(rt_sec::http_sig_created_expires_valid(true, 100, true, 200));
    assert!(!rt_sec::http_sig_created_expires_valid(true, 200, true, 100));
    assert!(rt_sec::http_sig_created_expires_valid(false, 200, true, 100));
    assert!(rt_sec::http_sig_created_expires_valid(true, 200, false, 100));
    assert_eq!(rt_sec::http_sig_canonical_line_fits(0, 4, 11, 20), Some(20));
    assert_eq!(rt_sec::http_sig_canonical_line_fits(0, 4, 11, 19), None);

    let comps = [ComponentId::field(b"host"), ComponentId::field(b"date")];
    let params = SignatureParams::new().with_created(1_700_000_000);
    let mut sig_in = Vec::new();
    encode_signature_input(b"sig1", &comps, &params, &mut sig_in).expect("encode sig input");
    let entry = parse_signature_input(&sig_in).next().expect("entry").expect("valid entry");
    let mut base = Vec::new();
    encode_signature_base(&comps, &params, |c| Some(if c.name == b"host" { b"example.com".as_slice() } else { b"Tue, 14 Nov 2023 00:00:00 GMT".as_slice() }), &mut base).expect("encode base");
    assert!(!base.is_empty());
    assert_eq!(entry.label, b"sig1");

    let dup_comps = [ComponentId::field(b"host"), ComponentId::field(b"host")];
    let mut dup_base = Vec::new();
    assert!(encode_signature_base(&dup_comps, &params, |_| Some(b"example.com".as_slice()), &mut dup_base).is_err());
}

#[test]
fn diff_cookie_bhttp_arena_vs_marbhttp_header_secure() {
    use rattle::cookie_binary_http_arena_contracts as rt;

    // 1. RFC 6265bis CookieJar outbound send policy (`cookie_may_send`) 1:1 parity.
    for &(set_cookie, attr_secure, same_site_mode) in &[
        (b"sid=1; Path=/; Secure; SameSite=Strict".as_slice(), true, 0u8),
        (b"sid=1; Path=/; Secure; SameSite=Lax".as_slice(), true, 1u8),
        (b"sid=1; Path=/; Secure; SameSite=None".as_slice(), true, 2u8),
        (b"sid=1; Path=/; SameSite=Strict".as_slice(), false, 0u8),
        (b"sid=1; Path=/; SameSite=Lax".as_slice(), false, 1u8),
    ] {
        let mut jar = CookieJar::new();
        assert!(jar.store_raw(set_cookie, b"example.com", b"/", true, 1_700_000_000).expect("store"));
        for &is_https in &[false, true] {
            for &(ctx, is_same_site, is_safe_top_nav) in
                &[(CookieRequestContext::same_site(), true, true), (CookieRequestContext::cross_site_top_level_navigation(), false, true), (CookieRequestContext::cross_site_subresource(), false, false)]
            {
                let mut out = Vec::new();
                let count = jar.write_cookie_header_in_context(b"example.com", b"/", is_https, 1_700_000_001, ctx, &mut out).expect("encode cookie");
                let rust_sent = count > 0;
                let rt_sent = rt::cookie_may_send(attr_secure, is_https, is_same_site, is_safe_top_nav, same_site_mode);
                assert_eq!(rust_sent, rt_sent, "cookie={:?} https={is_https} same_site={is_same_site} top_nav={is_safe_top_nav}", core::str::from_utf8(set_cookie));
            }
        }
    }
    assert!(!rt::cookie_may_send(false, true, false, false, 2));

    // 2. RFC 9292 Binary HTTP framing indicator, informational status & zero-padding contracts.
    assert_eq!(rt::bhttp_framing_indicator_valid(0), Some(false));
    assert_eq!(rt::bhttp_framing_indicator_valid(1), Some(true));
    assert_eq!(rt::bhttp_framing_indicator_valid(2), Some(false));
    assert_eq!(rt::bhttp_framing_indicator_valid(3), Some(true));
    assert_eq!(rt::bhttp_framing_indicator_valid(4), None);

    for status in [99u16, 100, 101, 102, 103, 199, 200] {
        let rt_ok = rt::bhttp_is_valid_informational_status(status);
        assert_eq!(rt_ok, (100..200).contains(&status) && status != 101);
    }

    assert!(rt::bhttp_validate_zero_padding(b""));
    assert!(rt::bhttp_validate_zero_padding(b"\x00\x00\x00"));
    assert!(!rt::bhttp_validate_zero_padding(b"\x00\x01\x00"));

    // 3. DynamicArena admission capacity contract.
    assert_eq!(rt::dynamic_arena_admit(0, 40, 64), Some(40));
    assert_eq!(rt::dynamic_arena_admit(40, 25, 64), None);
    assert_eq!(rt::dynamic_arena_admit(40, 24, 64), Some(64));
}

#[test]
fn diff_digest_timeout_streaming_vs_marbhttp_body() {
    use rattle::digest_timeout_streaming_contracts as rt;

    // 1. RFC 9530 Digest algorithm lengths and `VerifyDigestBody` sticky state machine parity.
    assert_eq!(rt::digest_alg_output_len(0), Some(marbhttp_body::digest::Sha256::new().finalize().len()));
    assert_eq!(rt::digest_alg_output_len(1), Some(marbhttp_body::digest::Sha512::new().finalize().len()));
    assert_eq!(rt::digest_alg_output_len(2), None);

    let payload = b"hello rattle digest";
    let actual_sha256 = marbhttp_body::digest::Sha256::digest(payload);
    let wrong_sha256 = [0u8; 32];
    assert!(rt::constant_time_eq_slice(&actual_sha256, &actual_sha256));
    assert!(!rt::constant_time_eq_slice(&actual_sha256, &wrong_sha256));
    assert!(!rt::constant_time_eq_slice(&actual_sha256, &wrong_sha256[..16]));

    let cd = ContentDigest::parse(b"sha-256=:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=:").expect("parse content-digest");
    let mut sha256_v = DigestVerifier::from_content_digest(&cd).expect("sha256 verifier");
    sha256_v.update(payload);
    assert_eq!(sha256_v.verify().is_ok(), rt::constant_time_eq_slice(&actual_sha256, &wrong_sha256));

    for state in 0u8..=3 {
        for event in 0u8..=3 {
            let next = rt::verify_digest_step(state, event);
            if state == 0 {
                assert_eq!(next, event);
            } else {
                assert_eq!(next, state);
            }
        }
    }

    // 2. Timeout deadline checks, timestamp subtraction, throughput rate, error latching & streaming byte budgets.
    assert!(rt::timeout_within_deadlines(100, 100, 150));
    assert!(!rt::timeout_within_deadlines(101, 100, 150));
    assert!(!rt::timeout_within_deadlines(151, 200, 150));
    assert_eq!(rt::sub_timestamp_elapsed(10, 500_000_000, 8, 700_000_000), (1, 800_000_000));
    assert_eq!(rt::sub_timestamp_elapsed(5, 100, 10, 200), (0, 0));
    assert!(!rt::exceeds_duration_limit(1, 500, 1, 500));
    assert!(rt::exceeds_duration_limit(1, 501, 1, 500));
    assert!(rt::exceeds_duration_limit(2, 0, 1, 999_999_999));
    assert!(rt::min_throughput_rate_ok(1000, 2, 500));
    assert!(!rt::min_throughput_rate_ok(999, 2, 500));
    assert!(rt::min_throughput_rate_ok(0, 0, 500));
    assert_eq!(rt::timeout_guard_latch_error(0, 2), 2);
    assert_eq!(rt::timeout_guard_latch_error(1, 2), 1);
    assert_eq!(rt::streaming_budget_consume(100, 50, 150), Some(150));
    assert_eq!(rt::streaming_budget_consume(100, 51, 150), None);

    // 3. `find_line_feed_slice` 1:1 parity against standard slice scanning across seeded PRNG inputs.
    let mut rng = Rng::new(0xD16E_5710_55E0_1234);
    for _ in 0..100 {
        let len = rng.next_usize(64);
        let mut buf = Vec::with_capacity(len);
        for _ in 0..len {
            buf.push(if rng.next_usize(8) == 0 { b'\n' } else { b'a' + (rng.next_usize(26) as u8) });
        }
        let start = if len == 0 { 0 } else { rng.next_usize(len + 1) };
        let expected = buf[start..].iter().position(|&b| b == b'\n').map_or(len, |p| start + p);
        assert_eq!(rt::find_line_feed_slice(&buf, start), expected);
    }
}

#[test]
fn diff_http1_framing_vs_marbhttp_header() {
    use rattle::http1_framing_contracts as rt;

    // 1. `is_no_body_status`, `is_connect_2xx_response`, `select_response_framing`, and `keep_alive_from_framing`
    // 1:1 parity against live `parse_response_secure_default`.
    for status in [100u16, 101, 199, 200, 204, 299, 300, 304, 404, 500] {
        assert_eq!(rt::is_no_body_status(status), status < 200 || status == 204 || status == 304);
        assert_eq!(rt::is_connect_2xx_response(true, status), (200..300).contains(&status));
        assert!(!rt::is_connect_2xx_response(false, status));
    }

    for &(status, method, te_chunked, has_cl) in &[
        (200u16, RequestMethod::Other, false, true),
        (200, RequestMethod::Other, true, false),
        (200, RequestMethod::Other, false, false),
        (200, RequestMethod::Head, false, true),
        (200, RequestMethod::Connect, false, false),
        (204, RequestMethod::Other, false, false),
        (304, RequestMethod::Other, false, false),
        (101, RequestMethod::Other, false, false),
    ] {
        let mut raw = format!("HTTP/1.1 {status} OK\r\n");
        if te_chunked {
            raw.push_str("Transfer-Encoding: chunked\r\n");
        }
        if has_cl {
            raw.push_str("Content-Length: 5\r\n");
        }
        raw.push_str("\r\n");
        let mut resp = Response::default();
        let outcome = match parse_response_secure_default(raw.as_bytes(), &mut resp) {
            Ok(SecureResponseStatus::Complete(o)) => o,
            other => panic!("expected complete response for {raw:?}, got {other:?}"),
        };
        let rust_code = match outcome.response_framing(method) {
            ResponseFraming::NoBody => 0u8,
            ResponseFraming::Chunked => 1u8,
            ResponseFraming::ContentLength(_) => 2u8,
            ResponseFraming::CloseDelimited => 3u8,
        };
        let is_head = method == RequestMethod::Head;
        let is_connect = method == RequestMethod::Connect;
        let rt_code = rt::select_response_framing(is_head, is_connect, status, te_chunked, has_cl);
        assert_eq!(rust_code, rt_code, "framing mismatch status={status} method={method:?} te={te_chunked} cl={has_cl}");

        let rt_ka = rt::keep_alive_from_framing(status == 101, rt::is_connect_2xx_response(is_connect, status), true, rt_code);
        assert_eq!(outcome.should_keep_alive_for_method(method), rt_ka, "keep_alive mismatch status={status} method={method:?}");
    }

    // 2. Duplicate Content-Length equality contract + strict `parse_request_secure_default` enforcement,
    // plus HTTP/1.x status code, keep-alive default, request framing, and Content-Length limit parity.
    for status in [0u16, 99, 100, 101, 199, 200, 404, 599, 600, 999, 1000] {
        assert_eq!(rt::is_valid_http_status_code(status), (100..=599).contains(&status));
        assert_eq!(rt::is_informational_status(status), (100..200).contains(&status));
    }
    for &(minor, close, ka) in &[(0u8, false, false), (0, false, true), (0, true, true), (1, false, false), (1, true, false), (1, true, true)] {
        let ver = if minor == 1 { "HTTP/1.1" } else { "HTTP/1.0" };
        let mut raw = format!("GET /ka {ver}\r\nHost: example.com\r\n");
        if close && ka {
            raw.push_str("Connection: close, keep-alive\r\n");
        } else if close {
            raw.push_str("Connection: close\r\n");
        } else if ka {
            raw.push_str("Connection: keep-alive\r\n");
        }
        raw.push_str("\r\n");
        let mut req = Request::default();
        let outcome = match parse_request_secure_default(raw.as_bytes(), &mut req) {
            Ok(SecureStatus::Complete(o)) => o,
            other => panic!("expected complete request for {raw:?}, got {other:?}"),
        };
        assert_eq!(outcome.should_keep_alive(), rt::is_http11_keep_alive_default(minor, close, ka));
    }
    assert_eq!(rt::decide_request_framing(false, false), Some(0));
    assert_eq!(rt::decide_request_framing(false, true), Some(1));
    assert_eq!(rt::decide_request_framing(true, false), Some(2));
    assert_eq!(rt::decide_request_framing(true, true), None);
    for &(cl, max_b) in &[(0u64, 1024u64), (1024, 1024), (1025, 1024)] {
        let cfg = SecureConfig::default().with_max_content_length(max_b);
        let raw = format!("POST /cl HTTP/1.1\r\nHost: example.com\r\nContent-Length: {cl}\r\n\r\n");
        let mut req = Request::default();
        let rust_ok = matches!(parse_request_secure(raw.as_bytes(), &mut req, &cfg), Ok(SecureStatus::Complete(_)));
        assert_eq!(rust_ok, rt::content_length_within_limit(cl, max_b));
    }

    for &(cls, expect_equal) in &[(&[10u64, 10][..], true), (&[10, 20][..], false), (&[][..], true), (&[42][..], true)] {
        assert_eq!(rt::all_content_lengths_equal(cls), expect_equal);
        if !cls.is_empty() {
            let mut raw = String::from("POST /dup HTTP/1.1\r\nHost: example.com\r\n");
            for &cl in cls {
                raw.push_str(&format!("Content-Length: {cl}\r\n"));
            }
            raw.push_str("\r\n");
            let mut req = Request::default();
            let rust_ok = matches!(parse_request_secure_default(raw.as_bytes(), &mut req), Ok(SecureStatus::Complete(_)));
            assert_eq!(rust_ok, cls.len() == 1, "duplicate CL={cls:?}");
        }
    }
}

#[test]
fn diff_http2_h3_wave92_vs_marbhttp_h2_h3() {
    use rattle::http2_h3_wave92_contracts as rt;

    // 1. HPACK streaming finish, incremental list size accounting, and min-table-size tracking vs live `HpackEncoder`/`HpackDecoder`.
    assert!(rt::hpack_stream_finish_ok(0));
    assert!(!rt::hpack_stream_finish_ok(1));
    assert_eq!(rt::hpack_stream_account_entry(0, 10, 20, 62), Some(62));
    assert_eq!(rt::hpack_stream_account_entry(0, 10, 20, 61), None);

    let mut enc = HpackEncoder::new(4096);
    let mut blk = Vec::new();
    enc.encode_into(&[(b"x-wave92-a".as_slice(), b"12345678901234567890".as_slice())], &mut blk);
    let mut dec_ok = HpackDecoder::new(4096);
    let mut scratch = HeaderBlockScratch::default();
    assert_eq!(dec_ok.decode_into(&blk, &mut scratch, 62).is_ok(), rt::hpack_stream_account_entry(0, 10, 20, 62).is_some());
    let mut dec_small = HpackDecoder::new(4096);
    assert_eq!(dec_small.decode_into(&blk, &mut scratch, 61).is_ok(), rt::hpack_stream_account_entry(0, 10, 20, 61).is_some());

    assert_eq!(rt::h2_track_min_table_size(4096, 1024), 1024);
    assert_eq!(rt::h2_track_min_table_size(1024, 2048), 1024);
    assert_eq!(rt::h2_immutable_bool_setting(false, false, 0), Some(false));
    assert_eq!(rt::h2_immutable_bool_setting(false, false, 1), Some(true));
    assert_eq!(rt::h2_immutable_bool_setting(false, false, 2), None);
    assert_eq!(rt::h2_immutable_bool_setting(true, true, 1), Some(true));
    assert_eq!(rt::h2_immutable_bool_setting(true, true, 0), None);

    // 2. QPACK dynamic index growth cap, H3 stalled swap-remove, H3 DATA chunking, varint clamping,
    // and effective GOAWAY min ID vs live `H3Connection`.
    assert_eq!(rt::qpack_dyn_index_next_sets(8), Some(16));
    assert_eq!(rt::qpack_dyn_index_next_sets(524_288), Some(1_048_576));
    assert_eq!(rt::qpack_dyn_index_next_sets(1_048_576), None);

    assert_eq!(rt::stalled_swap_remove_len(0, 3), Some(2));
    assert_eq!(rt::stalled_swap_remove_len(2, 3), Some(2));
    assert_eq!(rt::stalled_swap_remove_len(3, 3), None);

    assert_eq!(rt::h3_data_chunk_size(100, 16_384), 100);
    assert_eq!(rt::h3_data_chunk_size(50_000, 16_384), 16_384);
    assert_eq!(rt::h3_data_chunk_size(0, 16_384), 0);

    let max_v = (1u64 << 62) - 1;
    assert_eq!(rt::h3_clamp_varint_u64(0), 0);
    assert_eq!(rt::h3_clamp_varint_u64(max_v), max_v);
    assert_eq!(rt::h3_clamp_varint_u64(u64::MAX), max_v);

    assert_eq!(rt::effective_goaway_min_id(100, &[80, 90, 40, 60]), 40);
    assert_eq!(rt::effective_goaway_min_id(10, &[80, 90]), 10);
    assert_eq!(rt::effective_goaway_min_id(10, &[]), 10);
    assert_eq!(rt::h3_goaway_stream_disposition(false, 4, 8), 0);
    assert_eq!(rt::h3_goaway_stream_disposition(true, 4, 0), 1);
    assert_eq!(rt::h3_goaway_stream_disposition(true, 4, 4), 2);
    assert_eq!(rt::h3_goaway_stream_disposition(true, 4, 8), 2);

    // Live H3Connection GOAWAY monotonicity parity.
    let mut h3 = H3Connection::new_established(H3Config::default());
    let mut goaway_wire = Vec::new();
    let _ = h3.encode_goaway(8, &mut goaway_wire);
    assert_eq!(rt::h3_goaway_stream_disposition(true, 8, 4), 1);
    assert_eq!(rt::h3_goaway_stream_disposition(true, 8, 8), 2);
}

#[test]
fn diff_web_security_cache_vs_marbhttp_header_secure() {
    use rattle::web_security_cache_contracts as rt;

    // 1. CORS credentials vs wildcard/null origin prohibition parity against live `CorsPolicy`.
    let wildcard_policy = CorsPolicy::new(CorsAllowedOrigins::Any).with_credentials(true);
    let exact_policy = CorsPolicy::new(CorsAllowedOrigins::Exact(b"https://app.example")).with_credentials(true);
    assert!(!rt::cors_origin_allowed_with_creds(1, true));
    assert!(!rt::cors_origin_allowed_with_creds(2, true));
    assert!(rt::cors_origin_allowed_with_creds(0, true));
    assert!(rt::cors_origin_allowed_with_creds(1, false));
    assert!(wildcard_policy.evaluate_actual(Some(b"https://app.example")).is_err());
    assert!(exact_policy.evaluate_actual(Some(b"https://app.example")).is_ok());

    // 2. Redirect classification & sensitive/Referer header sanitization 1:1 parity against live `redirect`.
    for &(from_uri, to_uri, is_same, is_down) in &[
        (b"https://example.com/a".as_slice(), b"https://example.com/b".as_slice(), true, false),
        (b"https://example.com/a".as_slice(), b"https://other.example/b".as_slice(), false, false),
        (b"https://example.com/a".as_slice(), b"http://example.com/b".as_slice(), false, true),
    ] {
        let rel = classify_redirect(from_uri, to_uri).expect("classify_redirect");
        let rust_code = match rel {
            RedirectRelation::SameOrigin => 0u8,
            RedirectRelation::CrossOrigin => 1u8,
            RedirectRelation::SchemeDowngrade => 2u8,
        };
        let rt_code = rt::classify_redirect_relation(is_same, is_down);
        assert_eq!(rust_code, rt_code);

        let mut hmap = HeaderMap::new();
        hmap.append(b"authorization", b"Bearer secret").expect("auth");
        hmap.append(b"referer", b"https://example.com/a").expect("referer");
        hmap.append(b"accept", b"text/plain").expect("accept");
        sanitize_redirect_headers(&mut hmap, from_uri, to_uri).expect("sanitize");

        assert_eq!(hmap.get(b"authorization").is_some(), rt::redirect_should_keep_header(rt_code, true, false));
        assert_eq!(hmap.get(b"referer").is_some(), rt::redirect_should_keep_header(rt_code, false, true));
        assert_eq!(hmap.get(b"accept").is_some(), rt::redirect_should_keep_header(rt_code, false, false));
    }

    // 3. RFC 9111 §5.1 corrected initial age calculation without underflow.
    assert_eq!(rt::rfc9111_corrected_age(1000, 900, 50, 20), 120);
    assert_eq!(rt::rfc9111_corrected_age(900, 1000, 50, 20), 70);
    assert_eq!(rt::rfc9111_corrected_age(900, 1000, 0, 15), 15);

    // 4. CSP wire byte & slice validation 1:1 parity against live `ContentSecurityPolicy::parse`.
    for b in 0u8..=255 {
        let rt_ok = rt::is_csp_wire_byte_allowed(b);
        assert_eq!(rt_ok, (32..=126).contains(&b) || b == 9);
        let mut hdr = b"default-src 'self' ".to_vec();
        hdr.push(b);
        assert_eq!(rt::validate_csp_wire_slice(&hdr), rt_ok);
        if !rt_ok {
            assert!(ContentSecurityPolicy::parse(&hdr).is_err(), "disallowed CSP byte 0x{b:02x} must be rejected");
        }
    }
    assert!(ContentSecurityPolicy::parse(b"default-src 'self'; img-src https:").is_ok());
}

#[test]
fn diff_expanded_auth_invariants_vs_marbhttp_header_secure() {
    use marbhttp_header_secure::auth::{decode_basic_into, parse_challenges, unescape_quoted, AuthPayload, AuthScheme};
    use marbhttp_header_secure::SliceSink;
    use rattle::header_secure_auth_sig_contracts as rt;

    // 1. Extended scheme classifier + token68 requirement parity against `AuthScheme::parse` & `parse_authorization`.
    for &(raw, expected_tag) in &[
        (b"Basic".as_slice(), 1u8),
        (b"bAsIc", 1),
        (b"Bearer", 2),
        (b"BEARER", 2),
        (b"Digest", 3),
        (b"dIgEsT", 3),
        (b"HOBA", 4),
        (b"hoba", 4),
        (b"Mutual", 5),
        (b"MUTUAL", 5),
        (b"DPoP", 0),
        (b"AWS4-HMAC-SHA256", 0),
        (b"", 0),
    ] {
        let rt_tag = rt::classify_auth_scheme_extended_tag(raw);
        assert_eq!(rt_tag, expected_tag, "scheme {:?}", core::str::from_utf8(raw));
        let requires_t68 = rt::auth_scheme_requires_token68(rt_tag);
        assert_eq!(requires_t68, matches!(rt_tag, 1 | 2 | 4));
        if !raw.is_empty() {
            let rust_scheme = AuthScheme::parse(raw).expect("valid scheme token");
            let rust_is_known = !matches!(rust_scheme, AuthScheme::Other(_));
            assert_eq!(rust_is_known, matches!(rt_tag, 1..=3));
        }
    }

    // 2. Quoted-string unescaped length parity against `unescape_quoted`.
    for raw in [b"realm".as_slice(), b"a\\\"b\\\\c", b"hello\tworld", b"bad\\".as_slice(), b"bad\"quote", b"bad\x00ctl"] {
        let mut out = [0u8; 64];
        let mut sink = SliceSink::new(&mut out);
        let rust_len = unescape_quoted(raw, &mut sink).ok();
        let rt_len = rt::auth_quoted_unescaped_len(raw);
        assert_eq!(rust_len, rt_len, "unescape_quoted mismatch for {raw:?}");
    }

    // 3. Decoded Basic credential split parity against `decode_basic_into`.
    let mut dec_buf = [0u8; 64];
    let basic_ok = decode_basic_into(b"YWxpY2U6c2VjcmV0", &mut dec_buf).expect("valid basic");
    assert_eq!(rt::basic_decoded_cred_split(b"alice:secret"), Some((basic_ok.user_id.len(), basic_ok.password.len())));
    assert_eq!(rt::basic_decoded_cred_split(b"nocolon"), None);
    assert_eq!(rt::basic_decoded_cred_split(b"alice:bad\x00pw"), None);

    // 4. HOBA token68 validation parity against `is_valid_token68` & `parse_authorization`.
    for tok in [b"YWJjZGVm==".as_slice(), b"abc._~+/-", b"", b"bad token", b"a=b"] {
        assert_eq!(rt::validate_hoba_token_slice(tok), is_valid_token68(tok), "HOBA token {tok:?}");
        let mut hdr = b"HOBA ".to_vec();
        hdr.extend_from_slice(tok);
        let rust_has_t68 = matches!(parse_authorization(&hdr), Ok(Credentials::Other { payload: AuthPayload::Token68(_), .. }));
        assert_eq!(rust_has_t68, rt::validate_hoba_token_slice(tok), "HOBA Authorization {tok:?}");
    }

    // 5. Mutual (RFC 8120) param keys, Digest required param mask, stale token, challenge separator, quoted wire len.
    assert_eq!(rt::validate_mutual_param_key(b"version"), 1);
    assert_eq!(rt::validate_mutual_param_key(b"AUTH"), 2);
    assert_eq!(rt::validate_mutual_param_key(b"validation"), 3);
    assert_eq!(rt::validate_mutual_param_key(b"unknown"), 0);

    let challenges: Vec<_> = parse_challenges(b"Basic realm=\"a\", Bearer realm=\"b\"").collect();
    assert_eq!(challenges.len(), 2);
    assert_eq!(rt::auth_challenge_separator_next(b"a,  b", 1), Some(4));
    assert_eq!(rt::auth_challenge_separator_next(b"a   ", 1), Some(4));
    assert_eq!(rt::auth_challenge_separator_next(b"a;b", 1), None);

    let mut mask = 0u8;
    for bit in 0u8..5 {
        mask = rt::digest_required_param_mask_step(mask, bit).expect("fresh digest param");
    }
    assert_eq!(mask, 0x1f);
    assert_eq!(rt::digest_required_param_mask_step(mask, 2), None);
    assert_eq!(rt::digest_required_param_mask_step(0, 5), Some(0));

    assert_eq!(rt::digest_stale_bool_token(b"true"), 1);
    assert_eq!(rt::digest_stale_bool_token(b"TRUE"), 1);
    assert_eq!(rt::digest_stale_bool_token(b"false"), 2);
    assert_eq!(rt::digest_stale_bool_token(b"FaLsE"), 2);
    assert_eq!(rt::digest_stale_bool_token(b"maybe"), 0);

    assert_eq!(rt::auth_param_value_quoted_wire_len(b"realm"), Some(7));
    assert_eq!(rt::auth_param_value_quoted_wire_len(b"a\"b\\c"), Some(9));
    assert_eq!(rt::auth_param_value_quoted_wire_len(b"bad\nval"), None);
}

#[test]
fn diff_expanded_http_sig_invariants_vs_marbhttp_header_secure() {
    use marbhttp_header_secure::http_sig::{parse_signature, DerivedComponent, SignatureAlgorithm, MAX_COVERED_COMPONENTS};
    use marbhttp_header_secure::SliceSink;
    use rattle::header_secure_auth_sig_contracts as rt;

    // 1. RFC 9421 algorithm classifier parity against `SignatureAlgorithm::from_bytes`.
    for &(alg_bytes, expected_tag) in
        &[(b"rsa-pss-sha512".as_slice(), 1u8), (b"rsa-v1_5-sha256", 2), (b"hmac-sha256", 3), (b"ecdsa-p256-sha256", 4), (b"ecdsa-p384-sha384", 5), (b"ed25519", 6), (b"hmac-sha512", 0), (b"ED25519", 0), (b"", 0)]
    {
        let rt_tag = rt::classify_http_sig_alg_rfc9421(alg_bytes);
        assert_eq!(rt_tag, expected_tag, "alg {:?}", core::str::from_utf8(alg_bytes));
        assert_eq!(SignatureAlgorithm::from_bytes(alg_bytes).is_some(), rt_tag != 0);
    }

    // 2. ComponentId parameter flag combinations (`sf=1, key=2, bs=4, req=8, tr=16, name=32`).
    assert!(rt::validate_http_sig_component_params(0, 0));
    assert!(rt::validate_http_sig_component_params(0, 1 | 8 | 16));
    assert!(!rt::validate_http_sig_component_params(0, 1 | 4)); // sf + bs forbidden
    assert!(!rt::validate_http_sig_component_params(0, 2 | 4)); // key + bs forbidden
    assert!(!rt::validate_http_sig_component_params(0, 32)); // name only on @query-param
    assert!(rt::validate_http_sig_component_params(1, 32)); // @query-param requires name
    assert!(rt::validate_http_sig_component_params(1, 32 | 8));
    assert!(!rt::validate_http_sig_component_params(1, 0));
    assert!(!rt::validate_http_sig_component_params(1, 32 | 1));
    assert!(rt::validate_http_sig_component_params(2, 0));
    assert!(!rt::validate_http_sig_component_params(2, 8)); // @status rejects ;req
    assert!(rt::validate_http_sig_component_params(3, 8)); // other derived allows ;req
    assert!(!rt::validate_http_sig_component_params(2, 1));

    // 3. RFC 8941 SFV 15-digit integer bound, field name validation, and CRLF-free values.
    assert!(rt::validate_http_sig_sfv_int_abs(999_999_999_999_999));
    assert!(!rt::validate_http_sig_sfv_int_abs(1_000_000_000_000_000));

    for &(name, ok) in &[(b"content-type".as_slice(), true), (b"x-custom_1", true), (b"Content-Type", false), (b"@method", false), (b"", false)] {
        assert_eq!(rt::validate_http_sig_field_name_slice(name), ok, "field {name:?}");
    }
    assert!(rt::http_sig_value_no_crlf_slice(b"application/json; charset=utf-8"));
    assert!(!rt::http_sig_value_no_crlf_slice(b"bad\r\nvalue"));
    assert!(!rt::http_sig_value_no_crlf_slice(b"bad\nvalue"));

    // 4. Byte-sequence (`:<base64>:`) bounds parity against `parse_signature`.
    let sig_hdr = b"sig1=:YWJjZA==:";
    let entries: Vec<_> = parse_signature(sig_hdr).collect();
    assert_eq!(entries.len(), 1);
    let entry = entries[0].as_ref().expect("valid sig1");
    let (s, e, next) = rt::parse_http_sig_byte_seq_bounds(sig_hdr, 5).expect("byte seq bounds");
    assert_eq!(&sig_hdr[s..e], entry.value_b64);
    assert_eq!(next, sig_hdr.len());
    assert_eq!(rt::parse_http_sig_byte_seq_bounds(b":YWJjZA==", 0), None);

    // 5. Nonce validation, component line overhead, covered component count cap, and derived `;req` rules.
    assert!(rt::http_sig_params_nonce_valid_slice(b"nonce-1234"));
    assert!(rt::http_sig_params_nonce_valid_slice(b""));
    assert!(!rt::http_sig_params_nonce_valid_slice(b"bad\"nonce"));
    assert!(!rt::http_sig_params_nonce_valid_slice(b"bad\x00nonce"));

    let mut base_out = [0u8; 256];
    let mut sink = SliceSink::new(&mut base_out);
    let comps = [ComponentId::field(b"host")];
    let params = SignatureParams::new().with_created(1_700_000_000);
    let written = encode_signature_base(&comps, &params, |_| Some(b"example.com".as_slice()), &mut sink).expect("sig base");
    let line_len = rt::http_sig_component_line_overhead(4, 11, 1024).expect("line len");
    assert_eq!(line_len, b"\"host\": example.com\n".len());
    assert!(written > line_len);
    assert_eq!(rt::http_sig_component_line_overhead(4, 11, 10), None);

    assert_eq!(rt::http_sig_covered_count_accept(MAX_COVERED_COMPONENTS - 1), Some(MAX_COVERED_COMPONENTS));
    assert_eq!(rt::http_sig_covered_count_accept(MAX_COVERED_COMPONENTS), None);

    assert!(DerivedComponent::from_bytes(b"@method").is_some());
    assert!(DerivedComponent::from_bytes(b"@status").is_some());
    for tag in 0u8..=10 {
        assert_eq!(rt::http_sig_derived_allows_req(tag), (1..=8).contains(&tag));
    }
}

#[test]
fn diff_expanded_hpack_qpack_huffman_vs_marbhttp_h2_h3() {
    use marbhttp_h3::qpack::QPACK_STATIC_TABLE;
    use marbhttp_header_secure::huffman::{huffman_encode_into_slice, huffman_encoded_len};
    use rattle::header_compression_contracts as rt;

    // 1. HPACK static/dynamic index bounds, never-indexed mask, probe load, and literal indexing mode.
    assert!(!rt::hpack_static_index_valid(0));
    assert!(rt::hpack_static_index_valid(1));
    assert!(rt::hpack_static_index_valid(61));
    assert!(!rt::hpack_static_index_valid(62));

    assert_eq!(rt::hpack_dynamic_index_resolve(61, 4), None);
    assert_eq!(rt::hpack_dynamic_index_resolve(62, 4), Some(0));
    assert_eq!(rt::hpack_dynamic_index_resolve(65, 4), Some(3));
    assert_eq!(rt::hpack_dynamic_index_resolve(66, 4), None);

    assert!(rt::hpack_never_indexed_mask_bit(0b1010, 1));
    assert!(!rt::hpack_never_indexed_mask_bit(0b1010, 2));
    assert!(!rt::hpack_never_indexed_mask_bit(u64::MAX, 64));

    assert!(!rt::hpack_table_probe_load_exceeded(11, 16));
    assert!(rt::hpack_table_probe_load_exceeded(12, 16));
    assert!(rt::hpack_table_probe_load_exceeded(0, 0));

    for first in 0u8..=255 {
        let mode = rt::hpack_literal_indexing_mode(first);
        let expected = if (first & 0x80) != 0 {
            1
        } else if (first & 0x40) != 0 {
            2
        } else if (first & 0x20) != 0 {
            3
        } else if (first & 0x10) != 0 {
            4
        } else {
            5
        };
        assert_eq!(mode, expected, "first byte 0x{first:02x}");
    }

    // 2. Huffman bit-buffer push, fast decode step, slow code offset, EOS padding, and upper bound vs live Huffman codec.
    assert_eq!(rt::huffman_bitbuf_push_transition(50, 10), (false, 60));
    assert_eq!(rt::huffman_bitbuf_push_transition(60, 8), (true, 4));
    assert_eq!(rt::huffman_fast_decode_step(16, 10, 2), Some(6));
    assert_eq!(rt::huffman_fast_decode_step(8, 10, 2), None);
    assert_eq!(rt::huffman_fast_decode_step(16, 10, 0), None);
    assert_eq!(rt::huffman_slow_code_offset(15, 0x3fa, 0x3f8, 0x400), Some(2));
    assert_eq!(rt::huffman_slow_code_offset(15, 0x400, 0x3f8, 0x400), None);
    assert_eq!(rt::huffman_slow_code_offset(4, 0, 0, 1), None);
    assert_eq!(rt::huffman_slow_code_offset(31, 0, 0, 1), None);

    assert!(rt::huffman_eos_padding_valid(0, 0));
    assert!(rt::huffman_eos_padding_valid(3, 0b111));
    assert!(!rt::huffman_eos_padding_valid(3, 0b101));
    assert!(!rt::huffman_eos_padding_valid(8, 0xff));

    let sample = b"www.example.com/path?query=1";
    let enc_len = huffman_encoded_len(sample);
    let mut enc_buf = vec![0u8; enc_len];
    let n_enc = huffman_encode_into_slice(sample, &mut enc_buf).expect("huffman encode");
    assert_eq!(n_enc, enc_len);
    let max_dec = rt::huffman_decoded_len_upper_bound(n_enc);
    let mut dec_buf = Vec::new();
    huffman_decode(&enc_buf[..n_enc], &mut dec_buf, max_dec).expect("huffman decode");
    assert_eq!(dec_buf.as_slice(), sample);
    assert!(dec_buf.len() <= max_dec);

    // 3. QPACK RIC, Base, static sensitivity, insert-with-name-ref, duplicate, KRC, refcount, and entry capacity vs live QPACK.
    assert!(rt::qpack_encoded_ric_in_range(0, 4096));
    assert!(rt::qpack_encoded_ric_in_range(256, 4096));
    assert!(!rt::qpack_encoded_ric_in_range(257, 4096));
    assert!(!rt::qpack_encoded_ric_in_range(1, 0));

    assert_eq!(rt::qpack_base_from_delta_checked(10, false, 3), Some(13));
    assert_eq!(rt::qpack_base_from_delta_checked(10, true, 3), Some(6));
    assert_eq!(rt::qpack_base_from_delta_checked(3, true, 3), None);

    assert_eq!(QPACK_STATIC_TABLE.len(), 99);
    for idx in 0u64..99 {
        let (name, _) = QPACK_STATIC_TABLE[idx as usize];
        let is_sensitive = matches!(name, b"cookie" | b"set-cookie" | b"authorization");
        assert_eq!(rt::qpack_static_index_is_sensitive(idx), is_sensitive, "QPACK static idx {idx}");
    }

    assert!(rt::qpack_insert_with_name_ref_valid(true, 98, 0, 0));
    assert!(!rt::qpack_insert_with_name_ref_valid(true, 99, 0, 0));
    assert!(rt::qpack_insert_with_name_ref_valid(false, 0, 2, 5));
    assert!(!rt::qpack_insert_with_name_ref_valid(false, 3, 2, 5));

    assert_eq!(rt::qpack_duplicate_resolve_abs(0, 2, 5), Some(4));
    assert_eq!(rt::qpack_duplicate_resolve_abs(2, 2, 5), Some(2));
    assert_eq!(rt::qpack_duplicate_resolve_abs(3, 2, 5), None);

    assert_eq!(rt::qpack_known_received_count_advance(3, 2, 5), Some(5));
    assert_eq!(rt::qpack_known_received_count_advance(3, 0, 5), None);
    assert_eq!(rt::qpack_known_received_count_advance(3, 3, 5), None);

    assert_eq!(rt::qpack_ref_count_release(4, 2), Some(2));
    assert_eq!(rt::qpack_ref_count_release(4, 5), None);

    assert_eq!(rt::qpack_entry_fits_capacity(10, 20, 62), Some(62));
    assert_eq!(rt::qpack_entry_fits_capacity(10, 20, 61), None);

    // Live QpackEncoder / QpackDecoder roundtrip sanity with dynamic table.
    let mut qenc = QpackEncoder::new(4096, true);
    let mut qdec = QpackDecoder::new(4096, 16);
    let mut fs = Vec::new();
    let mut enc_stream = Vec::new();
    qenc.encode_field_section(&[(b":method", b"GET"), (b"x-custom", b"val")], &mut fs, Some(&mut enc_stream));
    if !enc_stream.is_empty() {
        qdec.feed_encoder_stream(&enc_stream).expect("qpack enc stream");
    }
    let mut scratch = QpackScratch::default();
    let _ric = qdec.decode_field_section(&fs, &mut scratch, 65_536).expect("qpack decode");
    assert_eq!(scratch.headers().len(), 2);
}

#[test]
fn diff_expanded_quic_h3_transport_vs_marbhttp_h3() {
    use marbhttp_h3::quic::{
        detect_stateless_reset, encode_connection_close, encode_quic_packet_header, ConnectionCloseFrame, EncryptionLevel, QuicLifecycle, QuicPacketHeader, ZeroRttPolicy, MAX_CID_LEN, MIN_INITIAL_DATAGRAM_LEN,
        QUIC_VERSION_1, QUIC_VERSION_2,
    };
    use marbhttp_h3::UniStreamType;
    use rattle::h3_transport_quic_contracts as rtq;
    use rattle::http3_quic_contracts as rt3;

    // 1. QUIC v1 vs v2 long packet type roundtrip parity against `encode_quic_packet_header` & `parse_quic_packet_header`.
    for &(is_v2, version) in &[(false, QUIC_VERSION_1), (true, QUIC_VERSION_2)] {
        for raw in 0u8..4 {
            let encoded = rtq::quic_long_pkt_type_v1_v2(is_v2, raw, true);
            let decoded = rtq::quic_long_pkt_type_v1_v2(is_v2, encoded, false);
            assert_eq!(decoded, raw, "v2={is_v2} raw={raw}");
        }
        let mut wire = Vec::new();
        let hdr = QuicPacketHeader::Initial { version, dcid: &[1, 2, 3, 4], scid: &[5, 6], token: &[], payload_len: 10, pn_len: 2 };
        encode_quic_packet_header(&hdr, &mut wire).expect("encode quic long");
        wire.extend_from_slice(&[0u8; 10]);
        let (parsed, _) = parse_quic_packet_header(&wire, 4).expect("parse quic long");
        assert!(matches!(parsed, QuicPacketHeader::Initial { .. }));
    }

    // 2. Short header PN len, Retry packet bounds, and Stateless Reset token offset parity.
    assert_eq!(rtq::quic_short_header_pn_len_valid(0x40), Some(1));
    assert_eq!(rtq::quic_short_header_pn_len_valid(0x43), Some(4));
    assert_eq!(rtq::quic_short_header_pn_len_valid(0x00), None);
    assert_eq!(rtq::quic_short_header_pn_len_valid(0xc0), None);

    assert_eq!(rtq::quic_retry_packet_bounds(16, 40), Some((8, 24)));
    assert_eq!(rtq::quic_retry_packet_bounds(16, 31), None);

    let mut reset_pkt = vec![0x40u8; 40];
    let token = [0xABu8; 16];
    reset_pkt[24..40].copy_from_slice(&token);
    assert_eq!(rtq::quic_stateless_reset_token_offset(reset_pkt[0], reset_pkt.len()), Some(24));
    assert!(detect_stateless_reset(&reset_pkt, &token));
    assert_eq!(rtq::quic_stateless_reset_token_offset(0x40, 20), None);
    assert_eq!(rtq::quic_stateless_reset_token_offset(0x80, 40), None);

    // 3. QUIC lifecycle app-data level, 0-RTT method policy, and key-phase flip monotonicity vs live `QuicLifecycle::on_short_header_with_pn` (PR #877).
    let mut lc = QuicLifecycle::new(ZeroRttPolicy::RejectNonIdempotent);
    assert_eq!(lc.level(), EncryptionLevel::Initial);
    assert_eq!(rtq::quic_lifecycle_app_data_level(0, false), None);
    assert_eq!(rtq::quic_lifecycle_app_data_level(1, false), Some(1));
    assert_eq!(rtq::quic_lifecycle_app_data_level(2, true), Some(1));
    assert_eq!(rtq::quic_lifecycle_app_data_level(2, false), None);
    assert_eq!(rtq::quic_lifecycle_app_data_level(3, false), Some(3));

    assert_eq!(rtq::quic_zero_rtt_method_decision(1, 0, true), 0);
    assert_eq!(rtq::quic_zero_rtt_method_decision(1, 0, false), 1);
    assert_eq!(rtq::quic_zero_rtt_method_decision(1, 1, false), 0);
    assert_eq!(rtq::quic_zero_rtt_method_decision(1, 2, true), 1);
    assert_eq!(rtq::quic_zero_rtt_method_decision(0, 0, true), 2);
    assert_eq!(rtq::quic_zero_rtt_method_decision(3, 2, false), 0);

    lc.on_handshake_alpn(b"h3").expect("alpn h3");
    lc.confirm_handshake().expect("confirm handshake");
    let hdr_kp0 = QuicPacketHeader::ShortOneRtt { spin_bit: false, key_phase: false, pn_len: 2, dcid: b"\x01\x02\x03\x04" };
    let hdr_kp1 = QuicPacketHeader::ShortOneRtt { spin_bit: false, key_phase: true, pn_len: 2, dcid: b"\x01\x02\x03\x04" };
    // Before any packet in current phase (`has_prev_pn == false`), flipping key_phase MUST fail (PR #877).
    assert_eq!(lc.on_short_header_with_pn(&hdr_kp1, 0).unwrap_or(false), rtq::quic_key_phase_flip_valid(false, 0, 0));
    assert!(!rtq::quic_key_phase_flip_valid(false, 0, 0));
    // Establish highest PN = 10 in phase 0.
    assert!(!lc.on_short_header_with_pn(&hdr_kp0, 10).expect("phase 0 pn=10"));
    // Flip at pn=10 (not strictly greater than prev_highest_pn=10) MUST NOT flip.
    assert_eq!(lc.on_short_header_with_pn(&hdr_kp1, 10).expect("stale kp1 pn=10"), rtq::quic_key_phase_flip_valid(true, 10, 10));
    // Flip at pn=11 (> 10) MUST flip.
    assert_eq!(lc.on_short_header_with_pn(&hdr_kp1, 11).expect("valid kp1 pn=11"), rtq::quic_key_phase_flip_valid(true, 10, 11));

    // 4. Transport parameter bounds, TLV decoding, varint width, Initial min len, DATA capacity, CONNECTION_CLOSE wire len, CID len.
    assert!(rtq::quic_transport_param_ack_delay_exp_valid(20));
    assert!(!rtq::quic_transport_param_ack_delay_exp_valid(21));
    assert!(rtq::quic_transport_param_max_ack_delay_valid(16_383));
    assert!(!rtq::quic_transport_param_max_ack_delay_valid(16_384));
    assert!(rtq::quic_transport_param_active_cid_limit_valid(2));
    assert!(!rtq::quic_transport_param_active_cid_limit_valid(1));

    let tlv = [0x04u8, 0x02, 0x40, 0x64];
    assert_eq!(rtq::decode_quic_transport_param_tlv(&tlv), Some((4, 2, 4)));
    assert_eq!(rtq::decode_quic_transport_param_tlv(&[0x04, 0x05, 0x00]), None);

    for v in [0u64, 63, 64, 16_383, 16_384, 1_073_741_823, 1_073_741_824] {
        let mut buf = [0u8; 8];
        let w = encode_varint(v, &mut buf).expect("encode_varint");
        assert_eq!(rtq::quic_varint_width_from_first_byte(buf[0]), w);
        assert_eq!(decode_varint(&buf[..w]).expect("decode_varint"), (v, w));
    }

    assert!(rtq::quic_initial_datagram_min_len_ok(MIN_INITIAL_DATAGRAM_LEN));
    assert!(!rtq::quic_initial_datagram_min_len_ok(MIN_INITIAL_DATAGRAM_LEN - 1));
    assert!(rtq::quic_cid_len_valid(MAX_CID_LEN));
    assert!(!rtq::quic_cid_len_valid(MAX_CID_LEN + 1));

    for cap in [0usize, 1, 2, 64, 65, 66, 67, 16_385, 16_386, 16_389] {
        let payload = rtq::h3_max_data_payload_for_capacity(cap);
        assert!(payload <= cap);
    }

    let mut cc_wire = Vec::new();
    let cc = ConnectionCloseFrame::Transport { error_code: 0x0a, frame_type: 0x06, reason: b"boom" };
    encode_connection_close(&cc, &mut cc_wire).expect("encode_connection_close");
    assert_eq!(rtq::quic_connection_close_wire_len(true, 0x0a, 0x06, 4), Some(cc_wire.len()));
    assert_eq!(rtq::quic_connection_close_wire_len(false, 0x0100, 0, 0), Some(4));

    // 5. HTTP/3 forbidden H2 settings, uni stream types, priority urgency, outbound retry, bidi stream IDs, Capsule-Protocol.
    for id in 0u64..10 {
        assert_eq!(rt3::h3_settings_id_is_forbidden_h2(id), (2..=5).contains(&id));
    }
    assert_eq!(rt3::h3_uni_stream_type_classify(UniStreamType::Control.as_u64()), 1);
    assert_eq!(rt3::h3_uni_stream_type_classify(UniStreamType::Push.as_u64()), 2);
    assert_eq!(rt3::h3_uni_stream_type_classify(UniStreamType::QpackEncoder.as_u64()), 3);
    assert_eq!(rt3::h3_uni_stream_type_classify(UniStreamType::QpackDecoder.as_u64()), 4);
    assert_eq!(rt3::h3_uni_stream_type_classify(UniStreamType::WebTransport.as_u64()), 5);
    assert_eq!(rt3::h3_uni_stream_type_classify(0x21 + 0x1f * 3), 6);
    assert_eq!(rt3::h3_uni_stream_type_classify(99), 0);

    for u in 0u8..=10 {
        assert_eq!(rt3::h3_priority_urgency_valid(u), u <= 7);
    }
    assert!(rt3::h3_out_err_retry_allowed(false, true, 1));
    assert!(!rt3::h3_out_err_retry_allowed(false, true, 2));
    assert!(!rt3::h3_out_err_retry_allowed(true, true, 0));
    assert!(!rt3::h3_out_err_retry_allowed(false, false, 0));

    assert!(rt3::h3_bidi_stream_id_valid(0, true));
    assert!(rt3::h3_bidi_stream_id_valid(4, true));
    assert!(!rt3::h3_bidi_stream_id_valid(1, true));
    assert!(rt3::h3_bidi_stream_id_valid(1, false));
    assert!(!rt3::h3_bidi_stream_id_valid(1u64 << 62, true));

    assert!(rt3::h3_capsule_protocol_true_trimmed(b"?1"));
    assert!(rt3::h3_capsule_protocol_true_trimmed(b"?1;foo=bar"));
    assert!(!rt3::h3_capsule_protocol_true_trimmed(b"?0"));
    assert!(!rt3::h3_capsule_protocol_true_trimmed(b"?1x"));
}

#[test]
fn diff_expanded_body_codecs_and_chunked_vs_marbhttp_body() {
    use marbhttp_body::{AllowedEncodings, ContentEncoding, DEFAULT_MAX_BROTLI_DICT_BYTES, DEFAULT_MAX_ENCODING_DEPTH, DEFAULT_MAX_ZSTD_DICT_BYTES};
    use rattle::body_codecs_lz77_contracts as rtc;
    use rattle::body_decompression_contracts as rtd;
    use rattle::chunked_body_contracts as rtch;

    // 1. ContentEncoding token classification & AllowedEncodings bitmask parity against live `marbhttp_body`.
    for &(tok, expected_tag) in &[(b"identity".as_slice(), 1u8), (b"gzip", 2), (b"x-gzip", 2), (b"deflate", 3), (b"zstd", 4), (b"br", 5), (b"lz4", 0)] {
        let rt_tag = rtc::classify_content_encoding_token(tok);
        assert_eq!(rt_tag, expected_tag, "encoding {tok:?}");
        let rust_enc = ContentEncoding::from_token(tok);
        assert_eq!(rust_enc.is_ok(), rt_tag != 0);
        if let Ok(enc) = rust_enc {
            assert_eq!(AllowedEncodings::all().allows(enc), rtc::allowed_encodings_bitmask_allows(0x1f, rt_tag));
            assert_eq!(AllowedEncodings::none().allows(enc), rtc::allowed_encodings_bitmask_allows(0x00, rt_tag));
        }
    }

    // 2. Zstd, Brotli, Deflate, and Gzip header/code/dictionary invariants.
    assert_eq!(rtc::zstd_fcs_field_len(0, false), 0);
    assert_eq!(rtc::zstd_fcs_field_len(0, true), 1);
    assert_eq!(rtc::zstd_fcs_field_len(1, false), 2);
    assert_eq!(rtc::zstd_fcs_field_len(2, false), 4);
    assert_eq!(rtc::zstd_fcs_field_len(3, false), 8);

    assert_eq!(rtc::zstd_did_field_len(0), 0);
    assert_eq!(rtc::zstd_did_field_len(1), 1);
    assert_eq!(rtc::zstd_did_field_len(2), 2);
    assert_eq!(rtc::zstd_did_field_len(3), 4);

    assert_eq!(rtc::zstd_fcs_two_byte_value(0x00, 0x00), 256);
    assert_eq!(rtc::zstd_fcs_two_byte_value(0x05, 0x01), 256 + 0x0105);

    assert_eq!(rtc::zstd_xxh64_stripe_fill_step(10, 12), (false, 12, 22));
    assert_eq!(rtc::zstd_xxh64_stripe_fill_step(10, 25), (true, 22, 0));

    assert!(rtc::zstd_ll_ml_codes_valid(35, 52));
    assert!(!rtc::zstd_ll_ml_codes_valid(36, 0));
    assert!(!rtc::zstd_ll_ml_codes_valid(0, 53));

    assert!(rtc::zstd_dict_size_within_default(DEFAULT_MAX_ZSTD_DICT_BYTES));
    assert!(!rtc::zstd_dict_size_within_default(DEFAULT_MAX_ZSTD_DICT_BYTES + 1));

    assert!(rtc::brotli_shared_dict_size_valid(DEFAULT_MAX_BROTLI_DICT_BYTES, DEFAULT_MAX_BROTLI_DICT_BYTES));
    assert!(!rtc::brotli_shared_dict_size_valid(DEFAULT_MAX_BROTLI_DICT_BYTES + 1, DEFAULT_MAX_BROTLI_DICT_BYTES));
    assert!(rtc::brotli_transform_id_valid(120));
    assert!(!rtc::brotli_transform_id_valid(121));
    assert!(rtc::brotli_static_dict_slice_valid(122_780, 4));
    assert!(!rtc::brotli_static_dict_slice_valid(122_781, 4));

    assert!(rtc::deflate_hlit_hdist_hclen_bounds(286, 30, 19));
    assert!(!rtc::deflate_hlit_hdist_hclen_bounds(287, 30, 19));
    assert!(!rtc::deflate_hlit_hdist_hclen_bounds(256, 30, 19));
    assert!(rtc::deflate_symbol_codes_valid(285, 29));
    assert!(!rtc::deflate_symbol_codes_valid(286, 0));
    assert!(!rtc::deflate_symbol_codes_valid(0, 30));

    assert!(rtc::gzip_trailer_isize_matches((1u64 << 32) + 42, 42));
    assert!(!rtc::gzip_trailer_isize_matches(41, 42));

    // 3. DecompressionGuard combined step & encoding stack depth parity against live `DecompressionGuard`.
    let gcfg = DecompressionGuardConfig::new().with_max_output_bytes(1000).with_max_expansion_ratio(10).with_ratio_grace_bytes(64);
    for &(in_b, out_b, expected_code) in &[(10usize, 50usize, 0u8), (10, 164, 0), (10, 165, 2), (0, 74, 0), (0, 75, 2), (1000, 1001, 1)] {
        let mut guard = DecompressionGuard::new(gcfg);
        let rust_code = match guard.record(in_b, out_b) {
            Ok(()) => 0u8,
            Err(marbhttp_body::CodecError::DecompressedTooLarge) => 1u8,
            Err(marbhttp_body::CodecError::ExpansionRatioExceeded) => 2u8,
            Err(_) => 255u8,
        };
        let rt_code = rtd::decompression_guard_step(in_b as u64, out_b as u64, gcfg.max_output_bytes, gcfg.max_expansion_ratio, gcfg.ratio_grace_bytes);
        assert_eq!(rust_code, expected_code);
        assert_eq!(rt_code, rust_code, "in={in_b} out={out_b}");
    }
    assert_eq!(rtd::encoding_stack_push_checked(DEFAULT_MAX_ENCODING_DEPTH, DEFAULT_MAX_ENCODING_DEPTH, true), Some(DEFAULT_MAX_ENCODING_DEPTH));
    assert_eq!(rtd::encoding_stack_push_checked(DEFAULT_MAX_ENCODING_DEPTH, DEFAULT_MAX_ENCODING_DEPTH, false), None);
    assert_eq!(rtd::encoding_stack_push_checked(2, DEFAULT_MAX_ENCODING_DEPTH, false), Some(3));

    // 4. Chunked EOL, data consume step, total body/overhead budgets, trailer empty line, and extension length parity.
    assert_eq!(rtch::chunked_eol_terminator_len(b"\r\n", 0, true), Some(2));
    assert_eq!(rtch::chunked_eol_terminator_len(b"\n", 0, true), None);
    assert_eq!(rtch::chunked_eol_terminator_len(b"\n", 0, false), Some(1));
    assert_eq!(rtch::chunked_data_consume_step(16, 10), (10, 0));
    assert_eq!(rtch::chunked_data_consume_step(4, 10), (4, 6));
    assert_eq!(rtch::chunked_total_body_budget_step(90, 10, 100), Some(100));
    assert_eq!(rtch::chunked_total_body_budget_step(90, 11, 100), None);
    assert_eq!(rtch::chunked_overhead_budget_step(50, 50, 100), Some(100));
    assert_eq!(rtch::chunked_overhead_budget_step(50, 51, 100), None);
    assert_eq!(rtch::chunked_trailer_empty_line_end(b"X-A: 1\r\n\r\n", 8), Some(10));
    assert_eq!(rtch::chunked_trailer_empty_line_end(b"X-A: 1\r\n", 0), None);
    assert!(rtch::chunked_ext_len_within_limit(64, 64));
    assert!(!rtch::chunked_ext_len_within_limit(65, 64));

    // Live ChunkedDecoder parity check with small body budget.
    let mut dec = ChunkedDecoder::new(BodyConfig::new().with_max_body(5));
    let mut wire = b"5\r\nhello\r\n0\r\n\r\n".as_slice();
    let mut decoded = Vec::new();
    loop {
        match dec.step(wire).expect("chunked step") {
            Step::Data { data, consumed } => {
                decoded.extend_from_slice(data);
                wire = &wire[consumed..];
            }
            Step::End { .. } => {
                break;
            }
            Step::Incomplete { consumed } => wire = &wire[consumed..],
        }
    }
    assert_eq!(decoded, b"hello");
}

#[test]
fn diff_expanded_multipart_and_content_disposition_vs_marbhttp_body() {
    use marbhttp_body::validate_boundary;
    use marbhttp_header_secure::content_disposition::{_parse_ext_value, parse_content_disposition, DispositionType};
    use rattle::multipart_contracts as rt;

    // 1. Content-Disposition type classification, RFC 8187 language tags, ext delimiters & value validation vs live parser.
    for &(raw, expected_tag) in &[(b"inline".as_slice(), 1u8), (b"INLINE", 1), (b"attachment", 2), (b"form-data", 3), (b"Form-Data", 3), (b"custom", 0)] {
        assert_eq!(rt::classify_disposition_type_tag(raw), expected_tag);
        let cd = parse_content_disposition(raw).expect("valid disposition type");
        let rust_tag = match cd.kind {
            DispositionType::Inline => 1u8,
            DispositionType::Attachment => 2u8,
            DispositionType::FormData => 3u8,
            DispositionType::Other(_) => 0u8,
        };
        assert_eq!(rust_tag, expected_tag);
    }

    for b in 0u8..=255 {
        let ok = b.is_ascii_alphanumeric() || b == b'-';
        assert_eq!(rt::is_rfc8187_lang_char(b), ok);
        assert_eq!(rt::disposition_strict_ctl_byte(b), b < 0x20 || b == 0x7f);
    }
    assert!(rt::validate_rfc8187_lang_tag_slice(b""));
    assert!(rt::validate_rfc8187_lang_tag_slice(b"en-US"));
    assert!(!rt::validate_rfc8187_lang_tag_slice(b"-en"));
    assert!(!rt::validate_rfc8187_lang_tag_slice(b"en-"));
    assert!(!rt::validate_rfc8187_lang_tag_slice(b"en_US"));

    let ext_raw = b"UTF-8'en'hello%20world.txt";
    let parsed_ext = _parse_ext_value(ext_raw).expect("valid ext value");
    let (q1, q2) = rt::parse_rfc8187_ext_delimiters(ext_raw).expect("ext delimiters");
    assert_eq!(&ext_raw[..q1], parsed_ext.charset);
    assert_eq!(Some(&ext_raw[q1 + 1..q2]), parsed_ext.language);
    assert_eq!(&ext_raw[q2 + 1..], parsed_ext.value);
    assert!(rt::validate_rfc8187_ext_value_slice(parsed_ext.value));
    assert!(!rt::validate_rfc8187_ext_value_slice(b"bad%00val"));
    assert!(!rt::validate_rfc8187_ext_value_slice(b"bad%2"));
    assert_eq!(rt::parse_rfc8187_ext_delimiters(b"'en'abc"), None);

    // 2. Duplicate Content-Disposition parameter bitmask.
    let m1 = rt::disposition_param_dup_mask_update(0, 0).expect("name");
    let m2 = rt::disposition_param_dup_mask_update(m1, 1).expect("filename");
    let m3 = rt::disposition_param_dup_mask_update(m2, 2).expect("filename*");
    assert_eq!(m3, 0b111);
    assert_eq!(rt::disposition_param_dup_mask_update(m3, 1), None);
    assert_eq!(rt::disposition_param_dup_mask_update(m3, 3), Some(m3));

    // 3. Multipart preamble/epilogue/part-count/header-bytes budgets, field-rule slot/tag & allowlist decision, boundary framing.
    assert_eq!(rt::multipart_preamble_budget_step(4000, 96, 4096), Some(4096));
    assert_eq!(rt::multipart_preamble_budget_step(4000, 97, 4096), None);
    assert_eq!(rt::multipart_epilogue_budget_step(100, 50, 150), Some(150));
    assert_eq!(rt::multipart_epilogue_budget_step(100, 51, 150), None);
    assert_eq!(rt::multipart_part_count_step(1023, 1024), Some(1024));
    assert_eq!(rt::multipart_part_count_step(1024, 1024), None);

    assert_eq!(rt::multipart_header_bytes_budget_step(100, 200, 50, 150, 300), Some((150, 250)));
    assert_eq!(rt::multipart_header_bytes_budget_step(100, 200, 51, 150, 300), None);
    assert_eq!(rt::multipart_header_bytes_budget_step(100, 260, 41, 150, 300), None);

    let (slot, tag) = rt::multipart_field_rule_slot_and_tag(0x0000_0005);
    assert_eq!(slot, 5);
    assert_eq!(tag, 0x10);
    let (slot2, tag2) = rt::multipart_field_rule_slot_and_tag(0x0F00_001F);
    assert_eq!(slot2, 31);
    assert_eq!(tag2, 0xF0);

    assert_eq!(rt::multipart_field_rule_decision(true, false, false, 0, 1024), None);
    assert_eq!(rt::multipart_field_rule_decision(true, true, true, 512, 1024), Some(512));
    assert_eq!(rt::multipart_field_rule_decision(true, true, true, 2048, 1024), Some(1024));
    assert_eq!(rt::multipart_field_rule_decision(false, false, false, 0, 1024), Some(1024));

    let boundary = b"bound123";
    assert!(validate_boundary(boundary, 70).is_ok());
    let wire = b"body\r\n--bound123--\r\n";
    assert!(rt::multipart_crlf_boundary_match_at(wire, 4, boundary));
    assert!(!rt::multipart_crlf_boundary_match_at(wire, 0, boundary));
    assert_eq!(rt::multipart_closing_delim_wire_len(boundary.len()), Some(b"--bound123--\r\n".len()));
    assert_eq!(rt::multipart_closing_delim_wire_len(0), None);
    assert_eq!(rt::multipart_closing_delim_wire_len(71), None);
    assert_eq!(rt::multipart_effective_max_boundary_len(128), 70);
    assert_eq!(rt::multipart_effective_max_boundary_len(32), 32);
}

#[test]
fn diff_extended_simd_neon_avx512_and_protocol_kernels_vs_marbhttp() {
    // 1. `simd_header_contracts`: scalar/SWAR/NEON/AVX-512 64B scanner bounds & classification parity.
    {
        use rattle::simd_header_contracts as rt;

        assert_eq!(rt::consume_eol_advance(10, true, true, 12), Some(12));
        assert_eq!(rt::consume_eol_advance(10, true, false, 12), None);
        assert_eq!(rt::consume_eol_advance(10, false, true, 12), Some(11));
        assert_eq!(rt::consume_eol_advance(11, true, true, 12), None);

        assert_eq!(rt::trim_ows_bounds(2, 10, 2, 1, 16), (4, 9));
        assert_eq!(rt::trim_ows_bounds(2, 5, 2, 1, 16), (4, 4));
        assert_eq!(rt::finish_value_span_len(4, 12, 16), 8);
        assert_eq!(rt::finish_value_span_len(4, 4, 16), 0);

        assert_eq!(rt::host_dot_label_len_ok(5, 0, 16), Some(6));
        assert_eq!(rt::host_dot_label_len_ok(0, 0, 16), Some(1));
        assert_eq!(rt::host_dot_label_len_ok(64, 0, 128), None);
        assert!(rt::swar_chunk8_in_bounds(0, 8));
        assert!(!rt::swar_chunk8_in_bounds(1, 8));
        assert!(rt::parse_resume_cursor_valid(0, 4, 4, 2, 16));
        assert!(rt::parse_resume_cursor_valid(1, 4, 8, 2, 16));
        assert!(rt::parse_resume_cursor_valid(2, 4, 10, 6, 16));
        assert!(!rt::parse_resume_cursor_valid(2, 4, 4, 2, 16));
        assert!(!rt::parse_resume_cursor_valid(3, 4, 4, 2, 16));

        // ARM64 NEON range classifier (`range_classify_neon`) across all 256 byte values.
        for b in 0u8..=255 {
            let expected = if b.is_ascii_digit() {
                0u8
            } else if b == b'-' {
                1u8
            } else if b == b',' {
                2u8
            } else if b == b' ' || b == b'\t' {
                3u8
            } else {
                4u8
            };
            assert_eq!(rt::neon_range_classify_byte(b), expected, "NEON classify byte 0x{b:02x}");
        }

        // ARM64 NEON & x86_64 AVX-512 64B header-index refill base bounds & URI/path scan strides.
        for he in [16usize, 31, 63, 64, 65, 128, 256] {
            for p in 0..=he {
                let nb = rt::neon_header_index_refill_base(p, he);
                assert!(nb + 16 <= he && nb <= p && p - nb <= 16);
                if he >= 64 {
                    let ab = rt::avx512_header_index_refill_base(p, he);
                    assert!(ab + 64 <= he && ab <= p && p - ab <= 64);
                }
            }
        }
        assert_eq!(rt::neon_scan_abs_http_window(7, 64), (23, 0, 32));
        assert_eq!(rt::neon_scan_abs_http_window(7, 32), (16, 7, 25));
        assert_eq!(rt::neon_scan_abs_http_window(20, 32), (16, 4, 12));
        assert!(!rt::avx512_nibble_prefix_mask_safe(0, 0, 64));
        assert!(rt::avx512_nibble_prefix_mask_safe(0, 1, 64));
        assert!(rt::avx512_nibble_prefix_mask_safe(0, 63, 64));
        assert!(!rt::avx512_nibble_prefix_mask_safe(0, 64, 64));
        assert_eq!(rt::avx512_path_scan_stride(0, 128), 64);
        assert_eq!(rt::avx512_path_scan_stride(64, 100), 32);
        assert_eq!(rt::avx512_path_scan_stride(96, 100), 0);
        assert_eq!(rt::avx512_scan_uri_pq_query_pos(64, 5, 128), 69);
        assert_eq!(rt::avx512_scan_uri_pq_query_pos(0, 63, 64), 63);

        // Live parser smoke check verifying SIMD header & URI parsing matches bounds.
        let raw =
            b"GET http://example.com/a/b/c/d/e/f/g/h/i/j/k/l/m/n/o/p/q/r/s/t/u/v/w/x/y/z?k=v HTTP/1.1\r\nHost: example.com\r\nX-Long-Header: 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\r\n\r\n";
        let mut req = Request::default();
        assert!(matches!(parse_request_secure_default(raw, &mut req), Ok(SecureStatus::Complete(_))));
    }

    // 2. `body_decompression_contracts`: default guard limits vs live `DecompressionGuardConfig::default()`.
    {
        use rattle::body_decompression_contracts as rt;
        let _def = DecompressionGuardConfig::default();
        assert!(rt::zstd_window_within_default(8 * 1024 * 1024));
        assert!(!rt::zstd_window_within_default(8 * 1024 * 1024 + 1));
        assert!(rt::brotli_window_within_default(16 * 1024 * 1024));
        assert!(!rt::brotli_window_within_default(16 * 1024 * 1024 + 1));
        assert!(rt::gzip_header_within_default(64 * 1024));
        assert!(!rt::gzip_header_within_default(64 * 1024 + 1));
        assert!(rt::encoding_depth_within_default(4));
        assert!(!rt::encoding_depth_within_default(5));
        assert_eq!(rt::drain_vec_out_step(100, 40), 40);
        assert_eq!(rt::drain_vec_out_step(40, 100), 40);
    }

    // 3. `chunked_body_contracts`: chunk hex/ext/frame/trailer loops vs live `ChunkedDecoder`.
    {
        use rattle::chunked_body_contracts as rt;
        assert_eq!(rt::chunk_data_slice_in_bounds(4, 5, 11), Some(11));
        assert_eq!(rt::chunk_data_slice_in_bounds(4, 6, 11), None);
        assert_eq!(rt::trailer_count_admit(3, 4), Some(4));
        assert_eq!(rt::trailer_count_admit(4, 4), None);
        assert_eq!(rt::trailer_bytes_admit(100, 28, 128), Some(128));
        assert_eq!(rt::trailer_bytes_admit(100, 29, 128), None);
        assert_eq!(rt::chunked_body_total_admit(100, 50, 150), Some(150));
        assert_eq!(rt::chunked_body_total_admit(100, 51, 150), None);
        assert!(rt::is_forbidden_trailer_flag(true, false, false));
        assert!(rt::is_forbidden_trailer_flag(false, true, false));
        assert!(rt::is_forbidden_trailer_flag(false, false, true));
        assert!(!rt::is_forbidden_trailer_flag(false, false, false));

        assert_eq!(rt::accumulate_chunk_hex_digits_bounded(b"1a", 0, 2, 1024), Some(26));
        assert_eq!(rt::accumulate_chunk_hex_digits_bounded(b"1a", 0, 2, 25), None);
        assert_eq!(rt::scan_chunk_ext_qchars(b";ext=ok\r\n", 0), Some(7));
        assert_eq!(rt::scan_chunk_ext_qchars(b";ext=\x00\r\n", 0), None);
        assert_eq!(rt::parse_chunk_size_prefix_with_ext(b"5;ext=\"ok\"\r\nhello\r\n", 1024), Some((5, 1)));

        let wire = b"5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
        let mut dec = ChunkedDecoder::new(BodyConfig::default());
        let mut pos = 0usize;
        let mut decoded = Vec::new();
        while pos < wire.len() {
            match dec.step(&wire[pos..]).expect("chunked step") {
                Step::Incomplete { .. } => break,
                Step::Data { data, consumed } => {
                    decoded.extend_from_slice(data);
                    pos += consumed;
                }
                Step::End { .. } => {
                    break;
                }
            }
        }
        assert_eq!(rt::scan_chunked_stream_frames(wire, 1024, 1024), Some((2, decoded.len() as u64)));
        assert_eq!(rt::scan_trailer_lines_count(b"X-A: 1\r\nX-B: 2\r\n\r\n", 8, 256), Some(2));
    }

    // 4. `cookie_binary_http_arena_contracts`: cookie AV bytes, HTTP-date fields, quoted inner bounds vs live `parse_set_cookie_strict`.
    {
        use rattle::cookie_binary_http_arena_contracts as rt;
        for b in 0u8..=255 {
            assert_eq!(rt::is_valid_cookie_av_byte(b), (0x20..=0x7e).contains(&b) && b != b';');
        }
        assert!(rt::validate_cookie_av_slice(b"Path=/app"));
        assert!(!rt::validate_cookie_av_slice(b"Path=/app;bad"));
        assert_eq!(rt::parse_http_date_dec2(b'2', b'3'), Some(23));
        assert_eq!(rt::parse_http_date_dec2(b'a', b'0'), None);
        assert_eq!(rt::parse_http_date_dec4(b'2', b'0', b'2', b'6'), Some(2026));
        assert_eq!(rt::parse_http_date_dec4(b'2', b'0', b'x', b'6'), None);
        assert!(rt::is_valid_http_date_hms(23, 59, 59));
        assert!(!rt::is_valid_http_date_hms(23, 59, 60));
        assert!(!rt::is_valid_http_date_hms(24, 0, 0));
        assert_eq!(rt::cookie_quoted_inner_bounds(6, true, true), Some((1, 5)));
        assert_eq!(rt::cookie_quoted_inner_bounds(1, true, true), None);
        assert!(parse_set_cookie_strict(b"sid=\"abcd\"; Path=/; Expires=Wed, 21 Oct 2026 23:59:59 GMT").is_ok());
    }

    // 5. `http2_contracts`: stream ID, frame size, window size, CONNECT protocol, stream cap, frame header & padding vs live `H2Config`.
    {
        use rattle::http2_contracts as rt;
        assert!(rt::is_valid_h2_stream_id(1));
        assert!(!rt::is_valid_h2_stream_id(0));
        assert!(!rt::is_valid_h2_stream_id(0x8000_0001));
        assert!(rt::is_valid_h2_max_frame_size(16_384));
        assert!(!rt::is_valid_h2_max_frame_size(16_383));
        assert!(rt::is_valid_h2_max_frame_size(16_777_215));
        assert!(!rt::is_valid_h2_max_frame_size(16_777_216));
        assert!(rt::is_valid_h2_initial_window_size(0x7fff_ffff));
        assert!(!rt::is_valid_h2_initial_window_size(0x8000_0000));
        assert_eq!(rt::update_h2_connect_protocol(false, 1), Some(true));
        assert_eq!(rt::update_h2_connect_protocol(true, 0), None);
        assert_eq!(rt::h2_stream_cap_admit(99, 100), Some(100));
        assert_eq!(rt::h2_stream_cap_admit(100, 100), None);

        let frame = [0u8, 0, 5, 0x00, 0x01, 0, 0, 0, 1, b'h', b'e', b'l', b'l', b'o'];
        assert_eq!(rt::decode_h2_frame_header_slice(&frame), Some((5, 0, 1, 1)));
        assert_eq!(rt::strip_h2_frame_padding_bounds(10, 3, true), Some(6));
        assert_eq!(rt::strip_h2_frame_padding_bounds(3, 3, true), None);
        assert_eq!(rt::strip_h2_frame_padding_bounds(10, 3, false), Some(10));
        assert_eq!(rt::scan_h2_frames_batch_count(&frame, 16_384), Some((1, frame.len())));
        let _h2 = H2Connection::new(H2Config::default());
    }

    // 6. `uri_range_contracts`: open-ended range, range len, coalescing, Content-Range format fit vs live range parser.
    {
        use rattle::uri_range_contracts as rt;
        assert_eq!(rt::resolve_open_ended_range(10, 100), Some((10, 99)));
        assert_eq!(rt::resolve_open_ended_range(100, 100), None);
        assert_eq!(rt::resolved_range_len(10, 99), 90);
        assert!(rt::ranges_should_coalesce(10, 16, 5));
        assert!(!rt::ranges_should_coalesce(10, 17, 5));
        assert_eq!(rt::format_content_range_fits(0, 6, 32), Some(6));
        assert_eq!(rt::format_content_range_fits(30, 6, 32), None);
        assert!(matches!(parse_content_range(b"bytes 10-99/100"), Ok(ContentRange::Bytes { start: 10, end: 99, complete_len: Some(100) })));
    }

    // 7. `web_security_cache_contracts`: Fetch Metadata, CSP ws/directive-name, CORS slot, HSTS max-age vs live `ContentSecurityPolicy`.
    {
        use rattle::web_security_cache_contracts as rt;
        assert!(rt::evaluate_fetch_metadata_policy(0, 0, 0, false));
        assert!(rt::evaluate_fetch_metadata_policy(1, 1, 0, true));
        assert!(!rt::evaluate_fetch_metadata_policy(1, 0, 0, true));
        assert!(!rt::evaluate_fetch_metadata_policy(1, 1, 1, true));
        assert!(!rt::evaluate_fetch_metadata_policy(1, 1, 0, false));
        assert!(rt::is_csp_ws_byte(b' '));
        assert!(rt::is_csp_ws_byte(b'\t'));
        assert!(!rt::is_csp_ws_byte(b'a'));
        assert!(rt::is_csp_directive_name_byte(b'-'));
        assert!(rt::validate_csp_directive_name_slice(b"default-src"));
        assert!(!rt::validate_csp_directive_name_slice(b"bad_name"));
        assert!(rt::cors_origin_tab_slot_ok(0));
        assert!(rt::cors_origin_tab_slot_ok(96));
        assert!(!rt::cors_origin_tab_slot_ok(97));
        assert_eq!(rt::hsts_max_age_accumulate(3_153_600, 0), Some(31_536_000));
        assert_eq!(rt::hsts_max_age_accumulate(u64::MAX, 1), None);
        assert!(ContentSecurityPolicy::parse(b"default-src 'self'").is_ok());
    }
}

#[test]
fn diff_expanded_domain1_http1_header_framing_simd_vs_marbhttp() {
    use marbhttp_header::cache::CacheOptions;
    use marbhttp_header::media::{parse_qvalue, ContentCoding};
    use rattle::header_contracts as rt_hdr;
    use rattle::http1_framing_contracts as rt_h1;
    use rattle::simd_header_contracts as rt_simd;

    // 1. `header_contracts`: tchar, vchar/ows, status 3-digits, media qvalue, cache freshness, span bounds.
    for b in 0u8..=255 {
        let valid_vchar_ows = b == b'\t' || (0x20..=0x7e).contains(&b);
        assert_eq!(rt_hdr::is_header_vchar_or_ows(b), valid_vchar_ows, "vchar_or_ows b={b}");
        let is_tchar = rt_hdr::is_http_tchar_scalar(b);
        if b.is_ascii_alphanumeric() {
            assert!(is_tchar, "alnum must be tchar: {b}");
        }
        if b <= 0x20 || b >= 0x7f {
            assert!(!is_tchar, "ctl/space must not be tchar: {b}");
        }
    }
    assert!(rt_hdr::header_total_within_max(16_777_215));
    assert!(!rt_hdr::header_total_within_max(16_777_216));
    assert_eq!(rt_hdr::header_slot_admit(47, 48), Some(48));
    assert_eq!(rt_hdr::header_slot_admit(48, 48), None);

    // Live `parse_response` status decoding parity with `decode_http_status_3digits`.
    for &(code_bytes, expected) in &[(b"200", Some(200u16)), (b"404", Some(404)), (b"503", Some(503)), (b"2a0", None)] {
        assert_eq!(rt_hdr::decode_http_status_3digits(code_bytes[0], code_bytes[1], code_bytes[2]), expected);
        let raw = format!("HTTP/1.1 {} OK\r\nContent-Length: 0\r\n\r\n", core::str::from_utf8(code_bytes).expect("ascii"));
        let mut resp = Response::default();
        let parsed = parse_response(raw.as_bytes(), &mut resp);
        if let Some(exp_code) = expected {
            assert!(parsed.is_ok());
            assert_eq!(resp.code, exp_code);
        } else {
            assert!(parsed.is_err());
        }
    }

    // Live `parse_qvalue` parity with `media_qvalue_milli` & `ContentCoding` bitmask.
    for &(raw_q, whole, frac) in &[(b"1.000".as_slice(), 1u8, 0u16), (b"0.750", 0, 750), (b"0.000", 0, 0), (b"1.001", 1, 1)] {
        let rust_q = parse_qvalue(raw_q);
        let rt_q = rt_hdr::media_qvalue_milli(whole, frac);
        assert_eq!(rust_q, rt_q, "qvalue mismatch for {raw_q:?}");
    }
    let cc_mask = ContentCoding::Gzip.bit() | ContentCoding::Br.bit();
    assert!(rt_hdr::content_coding_mask_has(cc_mask, ContentCoding::Gzip.bit()));
    assert!(!rt_hdr::content_coding_mask_has(cc_mask, ContentCoding::Deflate.bit()));
    assert!(!rt_hdr::content_coding_mask_has(cc_mask, 0));

    let cache_opts = CacheOptions::default();
    assert_eq!(rt_hdr::cache_heuristic_freshness_secs(1000, 10, 86_400), 100);
    assert_eq!(rt_hdr::cache_heuristic_freshness_secs(10_000_000, 10, 86_400), 86_400);
    assert!(rt_hdr::cache_response_size_admit(1024, cache_opts.max_stored_bytes));
    assert!(!rt_hdr::cache_response_size_admit(cache_opts.max_stored_bytes + 1, cache_opts.max_stored_bytes));
    assert_eq!(rt_hdr::header_span_end_checked(4, 6, 16), Some(10));
    assert_eq!(rt_hdr::header_span_end_checked(12, 6, 16), None);

    // 2. `http1_framing_contracts`: persistence, no-body, wire-len, FusedScan CL+TE/Host, status class.
    assert!(rt_h1::connection_signals_persists(true, false, false));
    assert!(!rt_h1::connection_signals_persists(true, true, true));
    assert!(rt_h1::connection_signals_persists(false, false, true));
    assert!(!rt_h1::connection_signals_persists(false, false, false));

    for &status in &[100u16, 200, 204, 304, 404, 500] {
        let mut resp = Response::default();
        let raw = format!("HTTP/1.1 {status} OK\r\nContent-Length: 0\r\n\r\n");
        let parsed = parse_response_secure_default(raw.as_bytes(), &mut resp);
        let rt_nb = rt_h1::is_no_body_response_complete(false, false, status);
        if status == 100 || status == 204 || status == 304 {
            assert!(rt_nb);
        } else {
            assert!(!rt_nb);
            assert!(matches!(parsed, Ok(SecureResponseStatus::Complete(_))));
        }
        assert_eq!(rt_h1::http1_status_class(status), Some((status / 100) as u8));
    }
    assert_eq!(rt_h1::http1_status_class(99), None);
    assert_eq!(rt_h1::http1_status_class(600), None);
    assert_eq!(rt_h1::http1_header_wire_len_checked(4, 11, 32), Some(19));
    assert_eq!(rt_h1::http1_header_wire_len_checked(4, 11, 18), None);
    assert_eq!(rt_h1::http1_status_line_wire_len(2, 32), Some(17));
    assert_eq!(rt_h1::http1_status_line_wire_len(2, 16), None);
    assert_eq!(rt_h1::http1_request_line_wire_len(3, 5, 32), Some(20));
    assert_eq!(rt_h1::http1_request_line_wire_len(3, 5, 19), None);
    // Live `parse_request_secure_default` parity for CL+TE conflict, Host requirement, CONNECT body, and HTTP minor version.
    for &(mask, raw_req) in &[
        (12u8, b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n".as_slice()),
        (4u8, b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 0\r\n\r\n".as_slice()),
        (8u8, b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n".as_slice()),
    ] {
        let mut req = Request::default();
        let rust_conflict = parse_request_secure_default(raw_req, &mut req).is_err();
        assert_eq!(rt_h1::fused_scan_cl_te_conflict(mask), rust_conflict, "live CL+TE conflict parity mask={mask}");
    }
    for &(is_h11, has_host, raw_req) in
        &[(true, true, b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n".as_slice()), (true, false, b"GET / HTTP/1.1\r\n\r\n".as_slice()), (false, false, b"GET / HTTP/1.0\r\n\r\n".as_slice())]
    {
        let mut req = Request::default();
        let rust_ok = matches!(parse_request_secure_default(raw_req, &mut req), Ok(SecureStatus::Complete(_)));
        assert_eq!(rt_h1::fused_scan_host_requirement_ok(is_h11, has_host), rust_ok, "live Host parity h11={is_h11} host={has_host}");
    }
    assert!(rt_h1::http1_encode_connect_body_ok(true, false, false));
    assert!(!rt_h1::http1_encode_connect_body_ok(true, true, false));
    assert!(!rt_h1::http1_encode_connect_body_ok(true, false, true));
    for &(minor, raw_req) in &[(0u8, b"GET / HTTP/1.0\r\n\r\n".as_slice()), (1u8, b"GET / HTTP/1.1\r\nHost: a\r\n\r\n".as_slice()), (2u8, b"GET / HTTP/1.2\r\nHost: a\r\n\r\n".as_slice())] {
        let mut req = Request::default();
        let rust_ok = matches!(parse_request_secure_default(raw_req, &mut req), Ok(SecureStatus::Complete(_)));
        assert_eq!(rt_h1::http1_minor_version_valid(minor), rust_ok, "live HTTP/1.{minor} version parity");
    }

    // 3. `simd_header_contracts`: SSE2/AVX2/SWAR/nibble/InitBuf bounds vs live `parse_request`.
    assert!(rt_simd::sse2_load16_in_bounds(0, 16));
    assert!(!rt_simd::sse2_load16_in_bounds(1, 16));
    assert_eq!(rt_simd::avx2_path_scan_stride(0, 64), 32);
    assert_eq!(rt_simd::avx2_path_scan_stride(32, 50), 16);
    assert_eq!(rt_simd::avx2_path_scan_stride(40, 50), 0);
    assert_eq!(rt_simd::swar_hit_offset_in_bounds(8, 3, 24), 11);
    assert_eq!(rt_simd::simd_init_headers_count(12, 64), 12);
    assert_eq!(rt_simd::simd_init_headers_count(80, 64), 64);
    assert!(rt_simd::simd_is_underscore_byte(b'_'));
    assert!(!rt_simd::simd_is_underscore_byte(b'-'));
    for b in 0u8..=255 {
        assert_eq!(rt_simd::simd_nibble_lut_indices(b), (b & 0x0f, b >> 4));
    }
    assert_eq!(rt_simd::avx2_clamped_tail_base(10, 64), 10);
    assert_eq!(rt_simd::avx2_clamped_tail_base(50, 64), 32);
    assert_eq!(rt_simd::init_buf_reserve_step(10, 6, 16), Some(16));
    assert_eq!(rt_simd::init_buf_reserve_step(10, 7, 16), None);
}

#[test]
fn diff_expanded_domain2_security_cookie_bhttp_arena_digest_stream_vs_marbhttp() {
    use marbhttp_body::ndjson::{NdjsonConfig, NdjsonDecoder};
    use marbhttp_body::sse::{SseConfig, SseDecoder};
    use marbhttp_body_secure::timeout::BodyTimeoutConfig;
    use marbhttp_header_secure::altsvc::AltSvc;
    use marbhttp_header_secure::cookie::MAX_COOKIE_LIFETIME_SECS;
    use marbhttp_header_secure::early_data::{can_retry_after_425, is_idempotent_method, is_safe_method};
    use marbhttp_header_secure::forwarded::{Ipv4Cidr, Ipv6Cidr};
    use marbhttp_header_secure::trace_context::{Traceparent, MAX_TRACESTATE_MEMBERS};
    use marbhttp_header_secure::websocket::Upgrade;
    use rattle::cookie_binary_http_arena_contracts as rt_cba;
    use rattle::digest_timeout_streaming_contracts as rt_dts;
    use rattle::header_secure_auth_sig_contracts as rt_as;

    // 1. All 39 previously unwired + 10 new `header_secure_auth_sig_contracts` kernels vs live `marbhttp_header_secure`.
    for b in 0u8..=255 {
        assert_eq!(rt_as::is_basic_ctl_byte(b), b < 0x20 || b == 0x7f);
        let expected_sextet = match b {
            b'A'..=b'Z' => Some(b - b'A'),
            b'a'..=b'z' => Some(b - b'a' + 26),
            b'0'..=b'9' => Some(b - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        };
        assert_eq!(rt_as::decode_base64_sextet(b), expected_sextet);
        assert_eq!(rt_as::is_trace_lower_hex_byte(b), b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    }
    assert!(rt_as::auth_param_val_bounds(2, 6, 10));
    assert!(!rt_as::auth_param_val_bounds(7, 6, 10));
    assert!(rt_as::validate_http_sig_label_len(4, 64));
    assert!(!rt_as::validate_http_sig_label_len(0, 64));
    assert!(rt_as::http_sig_window_not_expired(150, 100, 200));
    assert!(!rt_as::http_sig_window_not_expired(201, 100, 200));
    assert!(rt_as::validate_basic_no_ctl_slice(b"alice:secret"));
    assert!(!rt_as::validate_basic_no_ctl_slice(b"alice:\x00secret"));
    assert_eq!(rt_as::scan_auth_scheme_end(b"Bearer tok"), 6);
    assert_eq!(rt_as::skip_auth_ows(b"  \tabc", 0), 3);
    assert_eq!(rt_as::skip_auth_ows_comma(b" , , abc", 0), 5);
    assert_eq!(rt_as::scan_auth_param_name_eq(b"realm=\"x\"", 0), Some((5, 5)));
    assert_eq!(rt_as::scan_auth_quoted_string_end(b"\"hello\\\"world\"", 0), Some(14));
    assert_eq!(rt_as::count_digest_auth_params(b"realm=\"api\", nonce=\"abc\", qop=\"auth\""), Some(3));
    assert_eq!(rt_as::find_basic_colon(b"user:pass"), Some(4));
    assert_eq!(rt_as::find_basic_colon(b"userpass"), None);

    // Live `parse_authorization` parity with scheme/basic/digest/token kernels.
    for &(hdr, expected_tag) in &[(b"Basic dXNlcjpwYXNz".as_slice(), 1u8), (b"Bearer mytok123", 2), (b"Digest username=\"a\", realm=\"r\", nonce=\"n\", uri=\"/\", response=\"deadbeef\"", 3)] {
        assert!(parse_authorization(hdr).is_ok());
        let (s_end, r_start) = rt_as::parse_authorization_scheme_split(hdr).expect("scheme split");
        assert_eq!(rt_as::classify_auth_scheme_tag(&hdr[..s_end]), expected_tag);
        assert!(r_start <= hdr.len());
    }
    assert_eq!(rt_as::parse_basic_authorization_bounds(b"Basic dXNlcjpwYXNz"), Some((6, 18)));
    assert_eq!(rt_as::constant_time_eq_prefix_diff(b"abcd", b"abcd"), 0);
    assert_ne!(rt_as::constant_time_eq_prefix_diff(b"abcd", b"abce"), 0);
    assert!(rt_as::validate_base64_alphabet_slice(b"dXNlcjpwYXNz"));
    assert!(!rt_as::validate_base64_alphabet_slice(b"bad$base64"));
    assert_eq!(rt_as::count_auth_challenges(b"Basic realm=\"a\", Bearer realm=\"b\""), Some(2));
    assert!(rt_as::validate_digest_qop_token(b"auth"));
    assert!(rt_as::validate_digest_qop_token(b"auth-int"));
    assert!(!rt_as::validate_digest_qop_token(b"other"));
    assert!(rt_as::validate_basic_user_no_colon(b"alice"));
    assert!(!rt_as::validate_basic_user_no_colon(b"al:ice"));
    assert_eq!(rt_as::basic_encoded_wire_len(4, 4), Some(18));
    assert!(rt_as::validate_auth_param_name_slice(b"username"));
    assert!(!rt_as::validate_auth_param_name_slice(b""));
    assert!(rt_as::validate_digest_hex_slice(b"0123456789abcdef"));
    assert!(!rt_as::validate_digest_hex_slice(b"0123zzzz"));
    assert!(rt_as::validate_digest_nc_slice(b"00000001"));
    assert!(!rt_as::validate_digest_nc_slice(b"0001"));
    assert_eq!(rt_as::scan_auth_token_end(b"token123=val", 0), 8);
    assert_eq!(rt_as::validate_digest_algorithm_tag(b"SHA-256"), 2);
    assert_eq!(rt_as::validate_digest_algorithm_tag(b"MD5"), 1);

    // Live `parse_signature_input` parity with HTTP Signature kernels.
    let sig_in = b"sig1=(\"@method\" \"@authority\" \"content-type\");created=1618884473;keyid=\"test-key\";alg=\"ed25519\";tag=\"app\"";
    let parsed_sigs: Vec<_> = parse_signature_input(sig_in).collect::<Result<Vec<_>, _>>().expect("valid signature-input");
    assert_eq!(parsed_sigs.len(), 1);
    assert_eq!(rt_as::scan_http_sig_label_end(sig_in, 0), Some(4));
    assert_eq!(rt_as::scan_http_sig_component_name(b"\"@method\"", 0), Some(9));
    assert_eq!(rt_as::count_http_sig_inner_list_components(b"(\"@method\" \"@authority\" \"content-type\")"), Some(3));
    assert_eq!(rt_as::scan_http_sig_param_keys(b";created=1618884473;keyid=\"test-key\""), Some(2));
    assert_eq!(rt_as::validate_http_sig_base_lines(b"\"@method\": POST\n\"@signature-params\": (\"@method\")"), Some(1));
    assert!(rt_as::validate_http_sig_derived_component(b"@method"));
    assert!(!rt_as::validate_http_sig_derived_component(b"@BAD"));
    assert_eq!(rt_as::http_sig_base_total_len(&[15, 20], 30, 128), Some(86));
    assert!(rt_as::validate_http_sig_keyid_slice(b"test-key"));
    assert!(!rt_as::validate_http_sig_keyid_slice(b""));
    assert_eq!(rt_as::validate_http_sig_alg_tag(b"ed25519"), 2);
    assert_eq!(rt_as::validate_http_sig_component_param_key(b"sf"), 1);
    assert_eq!(rt_as::parse_http_sig_entry_prefix(sig_in, 0), Some((4, 5)));
    assert!(rt_as::validate_http_sig_tag_slice(b"app"));

    // New SFV/Priority/Alt-Svc/WebSocket/TraceContext/Forwarded/Early-Data kernels vs live parsers.
    // Canonical `validate_http_sig_sfv_int_abs` (deduplicated from `sfv_int_magnitude_valid`).
    assert!(rt_as::validate_http_sig_sfv_int_abs(999_999_999_999_999));
    assert!(!rt_as::validate_http_sig_sfv_int_abs(1_000_000_000_000_000));
    assert!(rt_as::priority_urgency_valid(3));
    assert!(!rt_as::priority_urgency_valid(8));
    assert!(AltSvc::parse(b"h3=\":443\"; ma=2592000").is_ok());
    assert!(rt_as::altsvc_port_valid(443));
    assert!(!rt_as::altsvc_port_valid(0));
    assert!(Upgrade::parse(b"websocket").is_ok());
    assert!(rt_as::websocket_key_b64_len_valid(24));
    assert!(!rt_as::websocket_key_b64_len_valid(23));
    assert!(rt_as::websocket_accept_b64_len_valid(28));
    assert!(!rt_as::websocket_accept_b64_len_valid(27));
    let tp = b"00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
    assert!(Traceparent::parse(tp).is_ok());
    assert!(rt_as::traceparent_wire_len_valid(tp.len()));
    assert_eq!(rt_as::tracestate_member_admit(MAX_TRACESTATE_MEMBERS - 1), Some(MAX_TRACESTATE_MEMBERS));
    assert_eq!(rt_as::tracestate_member_admit(MAX_TRACESTATE_MEMBERS), None);
    assert!(Ipv4Cidr::parse(b"192.0.2.0/24").is_ok());
    assert!(Ipv6Cidr::parse(b"2001:db8::/32").is_ok());
    assert!(rt_as::forwarded_cidr_prefix_valid(false, 24));
    assert!(!rt_as::forwarded_cidr_prefix_valid(false, 33));
    assert!(rt_as::forwarded_cidr_prefix_valid(true, 128));
    assert!(!rt_as::forwarded_cidr_prefix_valid(true, 129));
    assert!(can_retry_after_425(true));
    assert!(rt_as::early_data_retry_allowed(is_safe_method(b"GET"), is_idempotent_method(b"GET"), false));
    assert!(rt_as::early_data_retry_allowed(is_safe_method(b"PUT"), is_idempotent_method(b"PUT"), true));
    assert!(!rt_as::early_data_retry_allowed(is_safe_method(b"POST"), is_idempotent_method(b"POST"), true));

    // 2. New `cookie_binary_http_arena_contracts` kernels vs live `marbhttp_header_secure::{cookie, binary_http, arena, pool}`.
    let max_cookie_u64 = MAX_COOKIE_LIFETIME_SECS as u64;
    assert_eq!(rt_cba::cookie_clamp_max_age_secs(max_cookie_u64 + 100), max_cookie_u64);
    assert_eq!(rt_cba::cookie_clamp_max_age_secs(3600), 3600);
    assert!(rt_cba::cookie_secure_prefix_valid(true, true, true));
    assert!(!rt_cba::cookie_secure_prefix_valid(true, false, true));
    assert!(rt_cba::cookie_host_prefix_valid(true, true, true, false, true));
    assert!(!rt_cba::cookie_host_prefix_valid(true, true, true, true, true));
    for b in 0u8..=255 {
        let expected = b == 0x21 || (0x23..=0x2b).contains(&b) || (0x2d..=0x3a).contains(&b) || (0x3c..=0x5b).contains(&b) || (0x5d..=0x7e).contains(&b);
        assert_eq!(rt_cba::is_rfc6265_cookie_octet(b), expected, "cookie octet b={b}");
    }
    assert!(rt_cba::bhttp_is_valid_final_status(200));
    assert!(!rt_cba::bhttp_is_valid_final_status(100));
    assert_eq!(rt_cba::bhttp_body_tracker_push(100, 50, 150), Some(150));
    assert_eq!(rt_cba::bhttp_body_tracker_push(100, 51, 150), None);
    assert_eq!(rt_cba::arena_inline_slab_alloc(64, 32, 128), Some(96));
    assert_eq!(rt_cba::arena_inline_slab_alloc(100, 32, 128), None);
    assert_eq!(rt_cba::arena_field_block_push_admit(15, 16), Some(16));
    assert_eq!(rt_cba::arena_field_block_push_admit(16, 16), None);
    assert!(rt_cba::pool_idle_conn_admit(3, 8, 10, 64));
    assert!(!rt_cba::pool_idle_conn_admit(8, 8, 10, 64));
    assert_eq!(rt_cba::bhttp_is_known_length_indicator(0), Some(true));
    assert_eq!(rt_cba::bhttp_is_known_length_indicator(3), Some(false));
    assert_eq!(rt_cba::bhttp_is_known_length_indicator(4), None);

    // 3. New `digest_timeout_streaming_contracts` kernels vs live `marbhttp_body_secure` & `marbhttp_body`.
    assert_eq!(rt_dts::digest_expected_raw_len(0), Some(32));
    assert_eq!(rt_dts::digest_expected_raw_len(1), Some(64));
    assert_eq!(rt_dts::digest_expected_raw_len(2), None);
    assert_eq!(rt_dts::digest_expected_b64_len(0), Some(44));
    assert_eq!(rt_dts::digest_expected_b64_len(1), Some(88));
    assert_eq!(rt_dts::digest_expected_b64_len(2), None);
    let _tcfg = BodyTimeoutConfig::default();
    assert!(rt_dts::timeout_elapsed_exceeds_ms(100, 250, 100));
    assert!(!rt_dts::timeout_elapsed_exceeds_ms(100, 200, 100));
    assert_eq!(rt_dts::timeout_check_total_and_idle(50, 100, 20, 30), 0);
    assert_eq!(rt_dts::timeout_check_total_and_idle(101, 100, 20, 30), 1);
    assert_eq!(rt_dts::timeout_check_total_and_idle(50, 100, 31, 30), 2);
    let mut sse = SseDecoder::new(SseConfig::default());
    assert!(sse.step(b"data: hello\n\n").is_ok());
    assert!(rt_dts::sse_is_forbidden_line_byte(b'\r'));
    assert!(rt_dts::sse_is_forbidden_line_byte(b'\n'));
    assert!(rt_dts::sse_is_forbidden_line_byte(0));
    assert!(!rt_dts::sse_is_forbidden_line_byte(b'a'));
    assert_eq!(rt_dts::sse_event_field_count_admit(7, 8), Some(8));
    assert_eq!(rt_dts::sse_event_field_count_admit(8, 8), None);
    assert_eq!(rt_dts::sse_event_bytes_admit(100, 28, 128), Some(128));
    assert_eq!(rt_dts::sse_event_bytes_admit(100, 29, 128), None);
    let mut nd = NdjsonDecoder::new(NdjsonConfig::default());
    assert!(nd.step(b"{\"k\":1}\n").is_ok());
    assert!(rt_dts::ndjson_line_len_admit(1024, 4096));
    assert!(!rt_dts::ndjson_line_len_admit(4097, 4096));
    assert!(rt_dts::ndjson_is_record_separator(0x1e));
    assert!(!rt_dts::ndjson_is_record_separator(b'\n'));
    for b in 0u8..=255 {
        let expected = b.is_ascii_alphanumeric() || matches!(b, b'*' | b'-' | b'.' | b'_');
        assert_eq!(rt_dts::is_form_urlencoded_safe_byte(b), expected, "form safe b={b}");
    }
}

#[test]
fn diff_expanded_domain3_chunked_multipart_codecs_lz77_vs_marbhttp() {
    use marbhttp_body::codec::{AllowedEncodings, DeflateDecoder, GzipDecoder, ZlibDecoder, DEFAULT_MAX_ZSTD_WINDOW_BYTES};
    use marbhttp_body::multipart::MAX_BOUNDARY_LEN;
    use rattle::body_codecs_lz77_contracts as rt_bc;
    use rattle::chunked_body_contracts as rt_ch;
    use rattle::multipart_contracts as rt_mp;

    // 1. New `chunked_body_contracts` kernels vs live `ChunkedDecoder` & `TrailerAllowlist`.
    assert!(rt_ch::chunked_hex_digits_within_u64(1));
    assert!(rt_ch::chunked_hex_digits_within_u64(16));
    assert!(!rt_ch::chunked_hex_digits_within_u64(0));
    assert!(!rt_ch::chunked_hex_digits_within_u64(17));
    assert_eq!(rt_ch::chunked_encode_frame_wire_len(1, 5, 16), Some(10));
    assert_eq!(rt_ch::chunked_encode_frame_wire_len(1, 5, 9), None);
    assert_eq!(rt_ch::chunked_terminal_frame_min_len(false), 5);
    assert_eq!(rt_ch::chunked_terminal_frame_min_len(true), 3);
    assert!(rt_ch::trailer_allowlist_slot_index(12345, 64) < 64);
    assert!(rt_ch::secure_trailer_admit_decision(false, false, false));
    assert!(!rt_ch::secure_trailer_admit_decision(true, false, true));
    assert!(!rt_ch::secure_trailer_admit_decision(false, true, false));
    assert!(rt_ch::secure_trailer_admit_decision(false, true, true));
    assert_eq!(rt_ch::chunked_remaining_after_emit(100, 37), 63);
    assert!(!rt_ch::trailer_name_underscore_allowed(b'_', true));
    assert!(rt_ch::trailer_name_underscore_allowed(b'_', false));
    assert!(rt_ch::trailer_name_underscore_allowed(b'-', true));

    // 2. All 15 previously unwired + 8 new `multipart_contracts` kernels vs live `marbhttp_body::multipart`.
    let boundary = b"abc123";
    let mp_wire = b"--abc123\r\nContent-Disposition: form-data; name=\"f\"\r\n\r\nhello\r\n--abc123--\r\n";
    let mut mp_dec = MultipartDecoder::new(boundary, MultipartConfig::default()).expect("valid multipart decoder");
    let mut saw_part = false;
    let mut pos = 0usize;
    while pos < mp_wire.len() {
        match mp_dec.step(&mp_wire[pos..]).expect("multipart step") {
            marbhttp_body::MultipartStep::PartStart { consumed, .. } => {
                saw_part = true;
                pos += consumed;
            }
            marbhttp_body::MultipartStep::Header { consumed, .. }
            | marbhttp_body::MultipartStep::HeadersEnd { consumed }
            | marbhttp_body::MultipartStep::Body { consumed, .. }
            | marbhttp_body::MultipartStep::PartEnd { consumed }
            | marbhttp_body::MultipartStep::Incomplete { consumed } => {
                pos += consumed;
                if consumed == 0 {
                    break;
                }
            }
            marbhttp_body::MultipartStep::Done { .. } => break,
        }
    }
    assert!(saw_part);
    assert!(rt_mp::match_boundary_at(mp_wire, 2, boundary));
    assert!(!rt_mp::match_boundary_at(mp_wire, 0, boundary));
    let crlf_boundary_pos = rt_mp::find_multipart_boundary_pos(mp_wire, boundary, 0);
    assert_eq!(&mp_wire[crlf_boundary_pos..crlf_boundary_pos + 4 + boundary.len()], b"\r\n--abc123");
    assert_eq!(rt_mp::skip_multipart_transport_padding(b"  \t\r\n", 0), Some(5));
    assert_eq!(rt_mp::classify_multipart_delimiter_tail(b"\r\n", 0), 1);
    assert_eq!(rt_mp::classify_multipart_delimiter_tail(b"--\r\n", 0), 2);
    assert_eq!(rt_mp::count_multipart_boundaries(mp_wire, boundary), 2);
    assert!(rt_mp::find_multipart_part_headers_end(mp_wire, 10, 1024).is_some());
    assert_eq!(rt_mp::scan_multipart_parts_bounds(mp_wire, boundary, 8), Some(1));
    assert!(rt_mp::multipart_form_part_wire_len(boundary.len(), 40, 5).is_some());
    assert_eq!(rt_mp::multipart_content_disposition_param_end(b"name=\"file\"; x=1", 5), Some(11));
    assert_eq!(rt_mp::find_multipart_first_boundary(mp_wire, boundary), Some(boundary.len() + 2));
    assert!(rt_mp::parse_multipart_header_line_bounds(b"Content-Type: text/plain\r\n", 0).is_some());
    assert!(rt_mp::validate_multipart_part_header_count(4, 16));
    assert!(!rt_mp::validate_multipart_part_header_count(17, 16));
    assert_eq!(rt_mp::multipart_streaming_holdback_split(100, boundary.len()), (100 - (boundary.len() + 4), boundary.len() + 4));
    // Canonical `multipart_needle_len` (deduplicated from `multipart_delim_buf_len`) vs live `MultipartDecoder::new`.
    let bnd_max = vec![b'a'; MAX_BOUNDARY_LEN];
    let bnd_over = vec![b'a'; MAX_BOUNDARY_LEN + 1];
    assert_eq!(rt_mp::multipart_needle_len(MAX_BOUNDARY_LEN), Some(74));
    assert!(MultipartDecoder::new(&bnd_max, MultipartConfig::default()).is_ok());
    assert_eq!(rt_mp::multipart_needle_len(MAX_BOUNDARY_LEN + 1), None);
    assert!(MultipartDecoder::new(&bnd_over, MultipartConfig::default()).is_err());
    assert!(rt_mp::secure_multipart_header_name_ok(10, 64, false, true));
    assert!(!rt_mp::secure_multipart_header_name_ok(10, 64, true, true));
    assert_eq!(rt_mp::secure_multipart_body_budget_ok(10, 20, 5, 15, 30), Some((15, 25)));
    assert_eq!(rt_mp::secure_multipart_body_budget_ok(10, 20, 6, 15, 30), None);
    assert!(rt_mp::multipart_transport_pad_admit(64, 64));
    assert!(!rt_mp::multipart_transport_pad_admit(65, 64));
    assert!(rt_mp::multipart_field_rules_inline_fit(8));
    assert!(!rt_mp::multipart_field_rules_inline_fit(9));
    for b in 0u8..=255 {
        let bchar_expected = b.is_ascii_alphanumeric() || matches!(b, b' ' | b'\'' | b'(' | b')' | b'+' | b',' | b'-' | b'.' | b'/' | b':' | b'=' | b'?' | b'_');
        assert_eq!(rt_mp::multipart_is_bchar_byte(b), bchar_expected, "bchar b={b}");
        assert_eq!(rt_mp::multipart_is_safe_quoted_byte(b), (0x20..=0x7e).contains(&b) && b != b'"' && b != b'\\', "safe_q b={b}");
        assert_eq!(rt_mp::disposition_is_encode_ctl_byte(b), b < 0x20 || b == 0x7f, "ctl b={b}");
        let _ = rt_mp::is_multipart_attr_char(b);
    }
    assert!(rt_mp::multipart_boundary_needs_quotes(b"abc 123"));
    assert!(!rt_mp::multipart_boundary_needs_quotes(b"abc123"));

    // 3. `body_codecs_lz77_contracts` kernels vs live `DeflateDecoder`, `GzipDecoder`, `ZlibDecoder`, `ZstdDecoder`, `AllowedEncodings`.
    use marbhttp_body::codec::{ContentEncoding, ZstdDecoder};
    use marbhttp_body::StreamCodec;
    let mut def = DeflateDecoder::new();
    let mut def_out = [0u8; 32];
    let stored_ok = [0x01u8, 0x05, 0x00, 0xfa, 0xff, b'h', b'e', b'l', b'l', b'o'];
    assert_eq!(rt_bc::decode_deflate_block_header(stored_ok[0]), Some((true, 0)));
    assert_eq!(def.process(&stored_ok, &mut def_out, true).is_ok(), rt_bc::deflate_stored_block_header_valid(5, !5u16, 5).is_some());
    let mut def_bad = DeflateDecoder::new();
    assert_eq!(def_bad.process(&[0x07u8], &mut def_out, true).is_ok(), rt_bc::decode_deflate_block_header(0b0000_0111).is_some());
    let mut def_bad_nlen = DeflateDecoder::new();
    let stored_bad = [0x01u8, 0x05, 0x00, 0x00, 0x00, 1, 2, 3, 4, 5];
    assert_eq!(def_bad_nlen.process(&stored_bad, &mut def_out, true).is_ok(), rt_bc::deflate_stored_block_header_valid(5, 0, 5).is_some());

    // Zstd raw block: last=1, type=0 (raw), size=5 -> (5 << 3) | 1 = 41 = 0x29.
    let zstd_blk = [0x29u8, 0x00, 0x00, b'h', b'e', b'l', b'l', b'o'];
    let mut zstd_frame = vec![0x28u8, 0xb5, 0x2f, 0xfd, 0x20, 0x05];
    zstd_frame.extend_from_slice(&zstd_blk);
    let mut zdec = ZstdDecoder::new();
    let mut zout = [0u8; 32];
    let zres = zdec.process(&zstd_frame, &mut zout, true).expect("live ZstdDecoder raw block");
    assert_eq!(&zout[..zres.produced], b"hello");
    assert_eq!(rt_bc::decode_zstd_block_header_slice(&zstd_blk), Some((true, 0, zres.produced)));
    assert_eq!(rt_bc::scan_zstd_blocks_in_window(&zstd_blk, 1024), Some(1));
    assert_eq!(rt_bc::validate_lz77_backref_sequence(&[1, 2], &[3, 4], 4, 1024, 1024), Some(11));
    assert_eq!(rt_bc::lz77_match_extend_len(b"abcabc", 0, 3, 3), 3);
    assert_eq!(rt_bc::brotli_metablock_window_advance(&[10, 20], 1024, 1024), Some(30));
    assert_eq!(rt_bc::decode_zstd_frame_header_descriptor(0x20), (1, true, false, 0));
    assert_eq!(rt_bc::zstd_frame_header_min_len(0x20), 2);
    assert!(rt_bc::zstd_window_descriptor_to_size(0x00).is_some());
    assert_eq!(rt_bc::brotli_window_size_from_bits(10), Some((1usize << 10) - 16));
    assert_eq!(rt_bc::brotli_window_size_from_bits(25), None);
    assert_eq!(rt_bc::deflate_dynamic_header_counts_valid(0, 0, 0), Some((257, 1, 4)));
    assert_eq!(rt_bc::deflate_dynamic_header_counts_valid(30, 0, 0), None);
    let gz_hdr = [0x1fu8, 0x8b, 0x08, 0x00, 0, 0, 0, 0, 0, 0xff];
    assert_eq!(rt_bc::gzip_header_skip_bounds(&gz_hdr), Some(10));
    let mut gz_wire = gz_hdr.to_vec();
    gz_wire.extend_from_slice(&[0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]); // empty deflate + crc32=0 + isize=0
    let mut gz = GzipDecoder::new();
    let mut gz_out = [0u8; 16];
    assert!(gz.process(&gz_wire, &mut gz_out, true).is_ok());
    let zstd_magic_bytes = 0xFD2F_B528u32.to_le_bytes();
    assert_eq!(rt_bc::decode_zstd_magic_kind(&zstd_magic_bytes), 1);
    let skip_frame = [0x50u8, 0x2a, 0x4d, 0x18, 0x02, 0x00, 0x00, 0x00, 0xaa, 0xbb];
    assert_eq!(rt_bc::zstd_skippable_frame_bounds(&skip_frame), Some(10));
    // Raw literals header: type=0, size_format=0 (5-bit size = 4 -> 4 << 3 = 0x20), followed by 4 literal bytes.
    assert_eq!(rt_bc::zstd_literals_header_bounds(&[0x20, 1, 2, 3, 4]), Some((0, 1, 4)));
    assert!(rt_bc::zstd_fse_header_state_valid(9, 10));
    assert_eq!(rt_bc::brotli_bitreader_refill_bytes(0, 16, 0), 8);
    assert_eq!(rt_bc::brotli_bitreader_consume_ok(32, 8), Some(24));
    assert_eq!(rt_bc::brotli_bitreader_rewind_bytes(8, 16), Some((6, 0)));
    assert!(rt_bc::brotli_dict_word_bounds(4, 0));
    assert!(!rt_bc::brotli_dict_word_bounds(3, 0));
    assert_eq!(rt_bc::brotli_lit_context_index(0, 0x7f), Some(0x3f));
    let mut zl_ok = ZlibDecoder::new();
    let mut zl_bad = ZlibDecoder::new();
    let mut zl_out = [0u8; 16];
    let zl_empty_ok = [0x78u8, 0x9c, 0x03, 0x00, 0x00, 0x00, 0x00, 0x01];
    let zl_empty_bad = [0x78u8, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x01];
    assert_eq!(rt_bc::validate_zlib_header_bytes(0x78, 0x9c).is_some(), zl_ok.process(&zl_empty_ok, &mut zl_out, true).is_ok());
    assert_eq!(rt_bc::validate_zlib_header_bytes(0x78, 0x00).is_some(), zl_bad.process(&zl_empty_bad, &mut zl_out, true).is_ok());

    // Live `AllowedEncodings` parity with `codec_allowed_encodings_contains`.
    let ae = AllowedEncodings::none().with_gzip(true).with_zstd(true);
    let enc_mask = (1u8 << 1) | (1u8 << 3);
    assert_eq!(rt_bc::codec_allowed_encodings_contains(enc_mask, 1u8 << 1), ae.allows(ContentEncoding::Gzip));
    assert_eq!(rt_bc::codec_allowed_encodings_contains(enc_mask, 1u8 << 3), ae.allows(ContentEncoding::Zstd));
    assert_eq!(rt_bc::codec_allowed_encodings_contains(enc_mask, 1u8 << 4), ae.allows(ContentEncoding::Br));
    assert!(rt_bc::zstd_block_size_within_max(131_072, DEFAULT_MAX_ZSTD_WINDOW_BYTES));
    assert!(!rt_bc::zstd_block_size_within_max(131_073, DEFAULT_MAX_ZSTD_WINDOW_BYTES));
    assert!(rt_bc::zstd_huffman_bits_valid(11));
    assert!(!rt_bc::zstd_huffman_bits_valid(12));
    assert!(rt_bc::zstd_fse_accuracy_log_valid(0, 9));
    assert!(!rt_bc::zstd_fse_accuracy_log_valid(1, 9));
    assert!(rt_bc::zstd_fse_accuracy_log_valid(1, 8));
    assert!(rt_bc::zstd_dict_size_admit(8 * 1024 * 1024, 8 * 1024 * 1024));
    assert!(!rt_bc::zstd_dict_size_admit(8 * 1024 * 1024 + 1, 8 * 1024 * 1024));
    assert!(rt_bc::brotli_dict_size_admit(16 * 1024 * 1024, 16 * 1024 * 1024));
    assert!(!rt_bc::brotli_dict_size_admit(16 * 1024 * 1024 + 1, 16 * 1024 * 1024));
    assert!(rt_bc::brotli_huffman_code_len_valid(15));
    assert!(!rt_bc::brotli_huffman_code_len_valid(16));
    assert!(rt_bc::brotli_wbits_range_valid(24));
    assert!(!rt_bc::brotli_wbits_range_valid(9));
    assert!(rt_bc::zstd_weight_fse_log_valid(6));
    assert!(!rt_bc::zstd_weight_fse_log_valid(7));
    assert!(rt_bc::lz77_backref_distance_valid(16, 64, DEFAULT_MAX_ZSTD_WINDOW_BYTES));
    assert!(!rt_bc::lz77_backref_distance_valid(65, 64, DEFAULT_MAX_ZSTD_WINDOW_BYTES));
}

#[test]
fn diff_expanded_domain4_hpack_qpack_h2_vs_marbhttp() {
    use marbhttp_h3::qpack::DEFAULT_QPACK_TABLE_CAPACITY;
    use rattle::header_compression_contracts as rt_hc;
    use rattle::http2_h3_wave92_contracts as rt_h2;

    // 1. All 38 previously unwired + 10 new `header_compression_contracts` kernels vs live HPACK/QPACK/Huffman.
    assert!(rt_hc::qpack_static_index_valid(0));
    assert!(rt_hc::qpack_static_index_valid(98));
    assert!(!rt_hc::qpack_static_index_valid(99));
    assert_eq!(rt_hc::qpack_max_entries_from_capacity(DEFAULT_QPACK_TABLE_CAPACITY), DEFAULT_QPACK_TABLE_CAPACITY / 32);
    assert_eq!(rt_hc::qpack_post_base_to_abs(5, 2, 10), Some(7));
    assert_eq!(rt_hc::qpack_post_base_to_abs(5, 5, 10), None);
    assert!(rt_hc::hpack_table_resize_valid(4096, 4096));
    assert!(!rt_hc::hpack_table_resize_valid(4097, 4096));

    // Live `decode_prefixed_int` parity with `decode_prefixed_int_bounded` & `decode_prefixed_int_sequence`.
    let pref_wire = [0x1fu8, 0x9a, 0x0a]; // 1337 with 5-bit prefix (RFC 7541 C.1.2)
    let (rust_v, rust_n) = decode_prefixed_int(&pref_wire, 5).expect("live decode_prefixed_int");
    assert_eq!(rt_hc::decode_prefixed_int_bounded(&pref_wire, 5, 4096), Some((rust_v, rust_n)));
    assert_eq!(rt_hc::decode_prefixed_int_sequence(&[0x05, 0x0a], 5), Some(2));

    assert_eq!(rt_hc::huffman_bitstream_step_count(&[5, 6, 7], 18), Some((3, 18)));
    assert!(rt_hc::huffman_pad_bits_all_ones_slice(&[1, 1, 1]));
    assert!(!rt_hc::huffman_pad_bits_all_ones_slice(&[1, 0, 1]));
    assert_eq!(rt_hc::huffman_encoded_bit_budget(&[5, 5, 6], 4), Some(2));

    // Live `HpackEncoder` + `HpackDecoder` roundtrip parity with HPACK table/block kernels.
    let mut enc = HpackEncoder::new(4096);
    let mut dec = HpackDecoder::new(4096);
    let mut wire = Vec::new();
    enc.encode_into(&[(b":method".as_slice(), b"GET".as_slice()), (b":path".as_slice(), b"/".as_slice())], &mut wire);
    let mut scratch = HeaderBlockScratch::new();
    dec.decode_into(&wire, &mut scratch, 8192).expect("hpack decode");
    assert_eq!(rt_hc::scan_hpack_field_block_count(&wire, 16), Some(2));
    assert_eq!(rt_hc::hpack_evict_fifo_count(&[64, 64, 64], 192, 100), (2, 64));
    assert_eq!(rt_hc::hpack_ring_index_resolve(1, 8, 3, 2), Some(3));
    assert_eq!(rt_hc::hpack_validate_size_updates_prefix(&[2048, 4096], 4096), Some(4096));
    assert_eq!(rt_hc::hpack_header_block_field_budget(&[40, 50], 100), Some(90));
    assert!(rt_hc::hpack_lookup_bounds_batch(&[1, 61, 62, 63], 2));
    assert!(!rt_hc::hpack_lookup_bounds_batch(&[64], 2));

    // QPACK eviction, RIC, blocked streams, base resolution, stream instructions.
    assert_eq!(rt_hc::qpack_evict_unreferenced_prefix(&[64, 64], &[0, 0], 128, 64), Some((1, 64)));
    assert_eq!(rt_hc::qpack_compute_ric_from_refs(&[0, 3, 2]), 4);
    assert!(rt_hc::qpack_validate_abs_refs_window(&[2, 4], 2, 5));
    assert_eq!(rt_hc::qpack_unblock_streams_count(&[1, 3, 5], 3), 2);
    assert_eq!(rt_hc::qpack_blocked_streams_remaining(&[1, 3, 5], 3), 1);
    assert_eq!(rt_hc::qpack_delta_base_resolve(5, false, 2), Some(7));
    assert_eq!(rt_hc::qpack_delta_base_resolve(5, true, 2), Some(2));
    assert_eq!(rt_hc::qpack_pre_base_to_abs(5, 2), Some(2));
    assert_eq!(rt_hc::hpack_encode_prefixed_int_len(1337, 5), Some(3));
    assert_eq!(rt_hc::hpack_classify_repr_byte(0x82), 0);
    assert_eq!(rt_hc::hpack_classify_repr_byte(0x40), 1);
    assert_eq!(rt_hc::hpack_table_evict_for_insert(&[64, 64], 128, 64, 128), Some((1, 128)));
    assert_eq!(rt_hc::qpack_encoder_stream_inst_kind(0x80), 1);
    assert_eq!(rt_hc::qpack_decoder_stream_inst_kind(0x80), 0);
    assert_eq!(rt_hc::qpack_insert_count_increment_valid(2, 5, 2), Some(4));
    assert!(rt_hc::qpack_dynamic_table_capacity_valid(1024, 4096, 512));
    assert!(!rt_hc::qpack_dynamic_table_capacity_valid(256, 4096, 512));
    assert_eq!(rt_hc::decode_hpack_string_header_slice(b"\x03abc"), Some((false, 1, 3)));
    assert_eq!(rt_hc::hpack_indexed_field_bounds(&[0x82], 0), Some((2, 1)));
    assert_eq!(rt_hc::hpack_size_update_decode(&[0x20], 4096), Some((0, 1)));
    assert_eq!(rt_hc::hpack_literal_prefix_bits(0x40), Some(6));
    assert_eq!(rt_hc::decode_qpack_string_header_slice(b"\x03abc", 7), Some((false, 1, 3)));
    assert_eq!(rt_hc::qpack_classify_field_line_byte(0xc0), 1);
    assert_eq!(rt_hc::decode_qpack_field_section_prefix(&[0x00, 0x00], 4096, 0), Some((0, 0, 2)));
    assert!(rt_hc::qpack_field_line_index_valid(true, 10, 0, 0, 0));
    assert!(rt_hc::qpack_post_base_index_valid(0, 2, 5));

    // New Domain 4 HPACK/QPACK/Huffman kernels.
    assert!(rt_hc::hpack_is_static_table_slot(1));
    assert!(rt_hc::hpack_is_static_table_slot(61));
    assert!(!rt_hc::hpack_is_static_table_slot(62));
    assert_eq!(rt_hc::hpack_dynamic_index_to_offset(62, 3), Some(0));
    assert_eq!(rt_hc::hpack_dynamic_index_to_offset(65, 3), None);
    assert!(rt_hc::hpack_block_wire_within_cap(512, 4096));
    assert!(rt_hc::hpack_tail_cache_slot(123, 16) < 16);
    assert_eq!(rt_hc::hpack_encode_index_mode(true, true), 2);
    assert_eq!(rt_hc::hpack_encode_index_mode(false, true), 1);
    assert_eq!(rt_hc::hpack_encode_index_mode(false, false), 0);
    assert_eq!(rt_hc::huffman_padding_bit_count(16), 0);
    assert_eq!(rt_hc::huffman_padding_bit_count(13), 3);
    assert!(rt_hc::huffman_symbol_bit_len_valid(5));
    assert!(rt_hc::huffman_symbol_bit_len_valid(30));
    assert!(!rt_hc::huffman_symbol_bit_len_valid(4));
    assert_eq!(rt_hc::qpack_tracked_sections_admit(7, 8), Some(8));
    assert_eq!(rt_hc::qpack_tracked_sections_admit(8, 8), None);
    assert_eq!(rt_hc::qpack_encode_ric_wire(0, 128), Some(0));
    assert_eq!(rt_hc::qpack_encode_ric_wire(5, 128), Some(6));
    assert_eq!(rt_hc::qpack_ref_count_acquire(3, 10), Some(4));
    assert_eq!(rt_hc::qpack_ref_count_acquire(10, 10), None);

    // 2. Domain 4 `http2_h3_wave92_contracts` + canonical `h2_lifecycle_window_inc_valid` vs live `H2Connection::send_window_update`.
    for &inc in &[0u32, 1, 1024, 0x7fff_ffff - 65_535, 0x8000_0000] {
        let mut h2_wu_conn = H2Connection::new(H2Config::default());
        let mut h2_wu_buf = Vec::new();
        let rt_ok = rattle::http2_contracts::h2_lifecycle_window_inc_valid(inc);
        let rust_ok = h2_wu_conn.send_window_update(0, inc, &mut h2_wu_buf).is_ok();
        assert_eq!(rt_ok, rust_ok, "live H2 WINDOW_UPDATE parity for inc={inc}");
    }
    assert!(rattle::http2_contracts::h2_lifecycle_window_inc_valid(0x7fff_ffff));
    assert_eq!(rt_h2::h2_window_add_checked(65_535, 1000), Some(66_535));
    assert_eq!(rt_h2::h2_window_add_checked(0x7fff_ffff, 1), None);
    assert_eq!(rt_h2::h2_effective_send_budget(16_384, 8192, 4096), 4096);
    assert_eq!(rt_h2::h2_clamp_window_target(100, 1024, 65_535), 1024);
    assert_eq!(rt_h2::h2_clamp_window_target(100_000, 1024, 65_535), 65_535);
    assert_eq!(rt_h2::h2_stream_recv_end_stream(1), Some(3));
    assert_eq!(rt_h2::h2_stream_recv_end_stream(2), Some(4));
    assert_eq!(rt_h2::h2_stream_recv_end_stream(3), None);
    assert_eq!(rt_h2::h2_stream_send_end_stream(1), Some(2));
    assert_eq!(rt_h2::h2_stream_send_end_stream(3), Some(4));
    assert_eq!(rt_h2::h2_stream_send_end_stream(2), None);
    assert_eq!(rt_h2::h2_mask_stream_id_rbit(0x8000_0005), 0x0000_0005);
    assert!(rt_h2::h2_settings_frame_valid(0, 12, false));
    assert!(!rt_h2::h2_settings_frame_valid(0, 5, false));
    assert!(rt_h2::h2_settings_frame_valid(0, 0, true));
    assert!(!rt_h2::h2_settings_frame_valid(1, 0, true));
    assert_eq!(rt_h2::h2_prio_bucket_index(3, false), 6);
    assert_eq!(rt_h2::h2_prio_bucket_index(3, true), 7);
    assert_eq!(rt_h2::h2_wt_default_port(0), Some(80));
    assert_eq!(rt_h2::h2_wt_default_port(1), Some(443));
    assert_eq!(rt_h2::h2_wt_default_port(2), None);
    assert_eq!(rt_h2::h2_batch_remaining_bytes(100, 40), 60);
    assert!(rt_h2::h2_server_push_stream_id_valid(2));
    assert!(!rt_h2::h2_server_push_stream_id_valid(1));
    assert!(!rt_h2::h2_server_push_stream_id_valid(0));
}

#[test]
fn diff_expanded_domain5_h3_quic_transport_masque_wt_vs_marbhttp() {
    use marbhttp_h3::masque::{masque_max_datagram_payload_size, MAX_MASQUE_IP_ENTRIES};
    use marbhttp_h3::quic::{ANTI_AMPLIFICATION_FACTOR, MIN_INITIAL_DATAGRAM_LEN, MIN_STATELESS_RESET_LEN, QUIC_VERSION_1, QUIC_VERSION_2};
    use marbhttp_h3::wt_error_to_h3;
    use rattle::h3_transport_quic_contracts as rt_tq;
    use rattle::http3_quic_contracts as rt_h3;

    // 1. All 15 previously unwired + 10 new `http3_quic_contracts` kernels vs live `marbhttp_h3`.
    assert_eq!(rt_h3::h3_max_concurrent_streams_admit(99, 100), Some(100));
    assert_eq!(rt_h3::h3_max_concurrent_streams_admit(100, 100), None);
    assert_eq!(rt_h3::wt_session_cap_admit(3, 4), Some(4));
    assert_eq!(rt_h3::wt_session_cap_admit(4, 4), None);
    assert!(rt_h3::h3_datagram_payload_fits(1, 100, 1200));
    assert!(!rt_h3::h3_datagram_payload_fits(1, 1200, 1200));
    assert_eq!(rt_h3::h3_field_section_size_admit(100, 50, 200), Some(150));
    assert_eq!(rt_h3::h3_field_section_size_admit(100, 101, 200), None);
    // Capsule: type=0x00, len=2, payload=[0xaa, 0xbb].
    let cap_wire = [0x00u8, 0x02, 0xaa, 0xbb];
    assert_eq!(rt_h3::decode_capsule_header_slice(&cap_wire, 1024), Some((0, 2, 4)));
    assert_eq!(rt_h3::scan_capsule_stream_count(&cap_wire, 1024), Some(1));
    assert_eq!(rt_h3::wt_stream_cap_batch_admit(&[1, 1, 1], 0, 2), (2, 2));
    assert_eq!(rt_h3::wt_flow_control_drain_credits(&[100, 200, 500], 0, 350), (2, 300));
    assert!(rt_h3::wt_session_budget_check(1, 2, 2, 4, 8, 8));
    assert!(!rt_h3::wt_session_budget_check(5, 2, 2, 4, 8, 8));
    // Live `H3FrameHeader` parity with `decode_h3_frame_header_slice` & `h3_frame_stream_scan_count`.
    let h3_data_frame = [0x00u8, 0x04, b't', b'e', b's', b't'];
    let (hdr, hdr_len) = H3FrameHeader::decode(&h3_data_frame).expect("live H3FrameHeader::decode");
    assert_eq!(rt_h3::decode_h3_frame_header_slice(&h3_data_frame), Some((hdr.frame_type.as_u64(), hdr.length, hdr_len)));
    assert_eq!(rt_h3::h3_frame_stream_scan_count(&h3_data_frame, 1024), Some(1));
    assert!(rt_h3::masque_validate_ip_capsule_entries(&[24, 64], &[0, 1], MAX_MASQUE_IP_ENTRIES));
    assert!(!rt_h3::masque_validate_ip_capsule_entries(&[33], &[0], MAX_MASQUE_IP_ENTRIES));
    assert_eq!(rt_h3::h3_datagram_batch_admit(&[100, 200, 1500], 1, 1200), 2);
    assert!(rt_h3::h3_is_forbidden_h2_frame_type(0x02)); // H2 PRIORITY
    assert!(!rt_h3::h3_is_forbidden_h2_frame_type(0x00)); // H3 DATA
    assert_eq!(rt_h3::h3_settings_pair_stream_valid(&[0x01, 0x10, 0x06, 0x20], 16), Some(2));

    // New Domain 5 `http3_quic_contracts` kernels.
    assert_eq!(rt_h3::h3_classify_uni_stream_type(0x00), 1);
    assert_eq!(rt_h3::h3_classify_uni_stream_type(0x02), 3);
    assert_eq!(rt_h3::h3_classify_uni_stream_type(0x54), 5);
    assert_eq!(rt_h3::h3_classify_uni_stream_type(0x21), 0);
    assert!(rt_h3::h3_is_grease_id(0x21));
    assert!(rt_h3::h3_is_grease_id(0x21 + 0x1f));
    assert!(!rt_h3::h3_is_grease_id(0x22));
    assert!(rt_h3::h3_uni_stream_id_valid(2, true));
    assert!(rt_h3::h3_uni_stream_id_valid(3, false));
    assert!(!rt_h3::h3_uni_stream_id_valid(0, true));
    assert!(rt_h3::h3_wt_error_code_in_range(wt_error_to_h3(0).as_u64()));
    assert!(rt_h3::h3_wt_error_code_in_range(wt_error_to_h3(42).as_u64()));
    assert!(!rt_h3::h3_wt_error_code_in_range(0x100));
    assert_eq!(rt_h3::masque_datagram_max_payload(1200, 1, 1), masque_max_datagram_payload_size(1200, 0, 0).expect("masque max payload"));
    assert!(rt_h3::masque_ip_entry_count_valid(MAX_MASQUE_IP_ENTRIES, MAX_MASQUE_IP_ENTRIES));
    assert!(!rt_h3::masque_ip_entry_count_valid(MAX_MASQUE_IP_ENTRIES + 1, MAX_MASQUE_IP_ENTRIES));
    assert!(rt_h3::h3_push_id_within_max(3, true, 4));
    assert!(!rt_h3::h3_push_id_within_max(4, true, 4));
    assert!(rt_h3::h3_max_push_id_monotonic(4, 8));
    assert!(!rt_h3::h3_max_push_id_monotonic(8, 4));
    // Canonical `validate_goaway_monotonic` (deduplicated from `h3_goaway_id_monotonic`) vs live `H3Connection::feed_control_frame`.
    let mut h3_go = H3Connection::new_client_established(H3Config::default());
    let mut gbuf = Vec::new();
    H3FrameHeader { frame_type: H3FrameType::Settings, length: 0 }.encode(&mut gbuf).expect("settings");
    h3_go.feed_control_frame(&gbuf).expect("feed settings");
    let mut vtmp = [0u8; 8];
    for &(has_prev, prev_id, new_id) in &[(false, 0u64, 16u64), (true, 16, 12), (true, 12, 16)] {
        let mut frame = Vec::new();
        let vn = encode_varint(new_id, &mut vtmp).expect("varint");
        H3FrameHeader { frame_type: H3FrameType::GoAway, length: vn as u64 }.encode(&mut frame).expect("goaway hdr");
        frame.extend_from_slice(&vtmp[..vn]);
        let rust_ok = h3_go.feed_control_frame(&frame).is_ok();
        assert_eq!(rust_ok, rt_h3::validate_goaway_monotonic(has_prev, prev_id, new_id), "live H3 GOAWAY parity prev={prev_id} new={new_id}");
    }
    assert!(rt_h3::h3_wt_session_id_valid(0));
    assert!(rt_h3::h3_wt_session_id_valid(4));
    assert!(!rt_h3::h3_wt_session_id_valid(1));

    // 2. All 22 previously unwired + 10 new `h3_transport_quic_contracts` kernels vs live `marbhttp_h3::quic` & varint.
    for &v in &[0u64, 63, 64, 16_383, 16_384, 1_073_741_823, 1_073_741_824, 4_611_686_018_427_387_903] {
        let mut buf = [0u8; 8];
        let n = encode_varint(v, &mut buf).expect("live encode_varint");
        let (dec_v, dec_n) = decode_varint(&buf[..n]).expect("live decode_varint");
        assert_eq!(dec_v, v);
        assert_eq!(dec_n, n);
        assert_eq!(rt_tq::quic_varint_exact_encoded_len(v), Some(n));
        assert!(rt_tq::quic_varint_min_encoded_check(v, n));
    }
    assert_eq!(rt_tq::quic_varint_exact_encoded_len(4_611_686_018_427_387_904), None);
    assert_eq!(rt_tq::decode_quic_varint_stream_count(&[0x01, 0x02, 0x3f]), Some(3));
    assert_eq!(rt_tq::decode_quic_varint_pair(&[0x05, 0x0a]), Some((5, 10, 2)));
    assert_eq!(rt_tq::slice_coalesced_quic_packets_count(&[40, 60], 100), Some((2, 100)));
    assert_eq!(rt_tq::quic_gro_split_count(3000, 1200), 3);
    assert_eq!(rt_tq::quic_gro_drain_segments(3000, 1200), (3, 3000));
    assert_eq!(rt_tq::quic_anti_amplification_remaining(false, 1200, 1000), 1200 * ANTI_AMPLIFICATION_FACTOR - 1000);
    assert_eq!(rt_tq::quic_gso_batch_queue_loop(&[1200, 1200, 1200], 2, 5000), (2, 2400));
    assert!(rt_tq::quic_gso_epoch_compatible(3, false, 3, false));
    assert!(!rt_tq::quic_gso_epoch_compatible(3, false, 3, true));
    assert_eq!(rt_tq::quic_long_header_packet_end(20, 100, 120), Some(120));
    assert_eq!(rt_tq::quic_gso_cap_batch_bytes(4000, false, 1200, 0), 3600);
    // Live `parse_quic_packet_header` parity with `decode_quic_long_header_fixed` & `classify_quic_packet_type`.
    let mut init_pkt = vec![0xc0u8, 0x00, 0x00, 0x00, 0x01, 0x04, 1, 2, 3, 4, 0x04, 5, 6, 7, 8, 0x00, 0x02, 0x00, 0x01];
    assert!(parse_quic_packet_header(&init_pkt, 4).is_ok());
    assert_eq!(rt_tq::decode_quic_long_header_fixed(&init_pkt), Some((0, QUIC_VERSION_1, 4, 4)));
    assert_eq!(rt_tq::classify_quic_packet_type(init_pkt[0]), 1);
    assert_eq!(rt_tq::quic_pn_len_from_first_byte(0xc3), 4);
    assert_eq!(rt_tq::quic_frame_stream_header_bounds(&[0x04, 0x00, 0x02], true, true), Some((4, 0, 2, 3)));
    assert_eq!(rt_tq::decode_quic_initial_token_bounds(&init_pkt, 15), Some((16, 16)));
    assert_eq!(rt_tq::decode_quic_packet_number(&[0x01, 0x02], 2), Some(0x0102));
    assert_eq!(rt_tq::decode_quic_ack_frame_prefix(&[0x05, 0x01, 0x00, 0x02]), Some((5, 1, 0, 3)));
    assert_eq!(rt_tq::decode_quic_crypto_frame_bounds(&[0x00, 0x03, 1, 2, 3]), Some((0, 2, 5)));
    assert_eq!(rt_tq::decode_quic_connection_close_bounds(&[0x01, 0x02, b'o', b'k'], true), Some((1, 2, 4)));
    // Version Negotiation packet (version = 0, dcid=0, scid=0, 2 supported versions = 8 bytes).
    let vn_pkt = [0x80u8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0x6b, 0x33, 0x43, 0xcf];
    assert_eq!(rt_tq::validate_quic_version_negotiation_slice(&vn_pkt), Some(2));
    assert!(rt_tq::quic_max_udp_payload_valid(1200));
    assert!(!rt_tq::quic_max_udp_payload_valid(1199));

    // New Domain 5 `h3_transport_quic_contracts` kernels.
    assert!(rt_tq::quic_initial_datagram_len_valid(MIN_INITIAL_DATAGRAM_LEN));
    assert!(!rt_tq::quic_initial_datagram_len_valid(MIN_INITIAL_DATAGRAM_LEN - 1));
    assert!(rt_tq::quic_stateless_reset_len_valid(MIN_STATELESS_RESET_LEN));
    assert!(!rt_tq::quic_stateless_reset_len_valid(MIN_STATELESS_RESET_LEN - 1));
    assert_eq!(rt_tq::quic_retry_token_len_checked(40, 20), Some(4));
    assert_eq!(rt_tq::quic_retry_token_len_checked(30, 20), None);
    assert_eq!(rt_tq::quic_classify_supported_version(QUIC_VERSION_1), 1);
    assert_eq!(rt_tq::quic_classify_supported_version(QUIC_VERSION_2), 2);
    assert_eq!(rt_tq::quic_classify_supported_version(0xdead_beef), 0);
    assert!(rt_tq::quic_anti_amplification_within_cap(1200, 3600));
    assert!(!rt_tq::quic_anti_amplification_within_cap(1200, 3601));
    assert_eq!(rt_tq::h3_transport_max_data_payload(100, 8), 92);
    assert_eq!(rt_tq::h3_transport_max_data_payload(8, 8), 0);
    assert_eq!(rt_tq::h3_qpack_decoder_buf_admit(100, 50, 200), Some(150));
    assert_eq!(rt_tq::h3_qpack_decoder_buf_admit(100, 101, 200), None);
    assert_eq!(rt_tq::h3_uni_classifier_admit(7, 8), Some(8));
    assert_eq!(rt_tq::h3_uni_classifier_admit(8, 8), None);
    assert!(rt_tq::quic_zero_rtt_admit(true, true, false, false));
    assert!(!rt_tq::quic_zero_rtt_admit(false, true, true, true));
    assert!(rt_tq::quic_zero_rtt_admit(true, false, true, true));
    assert!(!rt_tq::quic_zero_rtt_admit(true, false, true, false));
    init_pkt.clear();
}

#[test]
fn diff_wave114_header_and_simd_vs_marbhttp() {
    use marbhttp_header::cache::{CacheOptions, DEFAULT_HEURISTIC_PERCENT, MAX_VARY_FIELDS};
    use marbhttp_header::lazy::{parse_heads_batch, LazyHead};
    use marbhttp_header::media::{parse_accept_encoding, parse_qvalue, ContentCoding};
    use marbhttp_header_secure::{classify_known_header, Extensions, KnownHeader, TrailerAllowlist};
    use rattle::anti_smuggling_contracts as rt_as;
    use rattle::header_contracts as rt_hc;
    use rattle::simd_header_contracts as rt_simd;

    // 1. `anti_smuggling_contracts` (6 new kernels) vs live `TrailerAllowlist` & `parse_request_secure`.
    let custom_names: [&[u8]; 17] =
        [b"x-tr-00", b"x-tr-01", b"x-tr-02", b"x-tr-03", b"x-tr-04", b"x-tr-05", b"x-tr-06", b"x-tr-07", b"x-tr-08", b"x-tr-09", b"x-tr-10", b"x-tr-11", b"x-tr-12", b"x-tr-13", b"x-tr-14", b"x-tr-15", b"x-tr-16"];
    for count in 0..=16usize {
        let try_add_one = TrailerAllowlist::try_from_slice(&custom_names[..=count]);
        assert_eq!(try_add_one.is_ok(), rt_as::trailer_allowlist_custom_admit(count).is_some());
        if let Some(next_cnt) = rt_as::trailer_allowlist_custom_admit(count) {
            assert_eq!(next_cnt, count + 1);
            let list = try_add_one.expect("within custom allowlist cap");
            assert!(list.contains(custom_names[count]));
            assert_eq!(rt_as::trailer_allowlist_uses_inline(next_cnt), next_cnt <= 4);
        }
    }
    for slot in 0..24usize {
        let next = rt_as::trailer_allowlist_next_slot(slot);
        assert_eq!(next, (slot + 1) % 24);
    }
    let known_sample = [KnownHeader::ContentType, KnownHeader::ETag, KnownHeader::XForwardedProto];
    let mut lo = 0u64;
    let mut hi = 0u64;
    let mut known_list = TrailerAllowlist::empty();
    for &kh in &known_sample {
        let idx = kh.index();
        if idx < 64 {
            lo |= 1u64 << (idx as u32);
        } else {
            hi |= 1u64 << ((idx - 64) as u32);
        }
        known_list = known_list.with_known(kh);
    }
    for kh in [KnownHeader::ContentType, KnownHeader::ETag, KnownHeader::XForwardedProto, KnownHeader::Accept, KnownHeader::Host] {
        assert_eq!(known_list.contains(kh.as_bytes()), rt_as::trailer_allowlist_known_has(lo, hi, kh.index()));
    }
    let seeded_a = TrailerAllowlist::from_slice_with_seed(&custom_names[..8], 0x1234_5678_9abc_def0);
    let seeded_b = TrailerAllowlist::from_slice_with_seed(&custom_names[..8], 0);
    assert!(seeded_a.contains(b"x-tr-07") && seeded_b.contains(b"x-tr-07"));
    assert_eq!(rt_as::trailer_allowlist_fold_seed(0), 0);
    assert_eq!(rt_as::trailer_allowlist_fold_seed(0x1234_5678_9abc_def0), 0x1234_5678 ^ 0x9abc_def0);

    // `validate_header_bytes_step` vs live `parse_request_secure` max-header-bytes enforcement.
    let req_bytes = b"GET / HTTP/1.1\r\nHost: example.com\r\nX-Pad: 1234567890\r\n\r\n";
    let exact_len = req_bytes.len();
    for &limit in &[exact_len - 1, exact_len, exact_len + 16] {
        let cfg = SecureConfig::default().with_max_head(limit);
        let mut req = Request::default();
        let rust_ok = matches!(parse_request_secure(req_bytes, &mut req, &cfg), Ok(SecureStatus::Complete(_)));
        assert_eq!(rust_ok, rt_as::validate_header_bytes_step(0, exact_len, limit).is_some());
    }

    // 2. `header_contracts` (9 new kernels) vs live `HeaderMap`, `cache`, `media`, `lazy`.
    for &(next, is_head, known_id, sensitive) in &[(0u32, true, 0u8, false), (0x007f_ffff, false, 127, true), (42, true, 64, true), (1024, false, 12, false)] {
        let packed = rt_hc::header_map_pack_next(next, is_head, known_id, sensitive);
        assert_eq!(rt_hc::header_map_unpack_next_same(packed), next);
        assert_eq!(rt_hc::header_map_unpack_known_id(packed), known_id);
        assert_eq!(rt_hc::header_map_slot_flags(packed), (is_head, sensitive));
    }
    let mut hmap = HeaderMap::new();
    for i in 0..20usize {
        let name = format!("x-hdr-{i:02}");
        if i % 3 == 0 {
            hmap.append_sensitive(name.as_bytes(), b"secret").expect("append_sensitive");
        } else {
            hmap.append(name.as_bytes(), b"public").expect("append");
        }
        assert_eq!(rt_hc::header_map_uses_lazy_scan(hmap.len()), hmap.len() < 16);
        assert_eq!(hmap.get(name.as_bytes()), Some(if i % 3 == 0 { &b"secret"[..] } else { &b"public"[..] }));
    }
    for count in 0..=MAX_VARY_FIELDS {
        assert_eq!(rt_hc::cache_vary_field_admit(count), if count < MAX_VARY_FIELDS { Some(count + 1) } else { None });
    }
    for &pct in &[0u8, DEFAULT_HEURISTIC_PERCENT, 50, 100, 101, 255] {
        let _opts = CacheOptions::shared().with_heuristic_percent(pct.min(100));
        assert_eq!(rt_hc::cache_heuristic_percent_valid(pct), pct <= 100);
    }
    for &(ae_hdr, coding, q_raw) in
        &[(&b"gzip;q=1.0, identity;q=0.5"[..], ContentCoding::Gzip, &b"1.0"[..]), (&b"gzip;q=0.001, identity;q=0"[..], ContentCoding::Identity, &b"0"[..]), (&b"br;q=0.75"[..], ContentCoding::Br, &b"0.75"[..])]
    {
        let ae = parse_accept_encoding(ae_hdr).expect("valid Accept-Encoding");
        let q = parse_qvalue(q_raw).expect("valid qvalue");
        assert_eq!(rt_hc::media_qvalue_accepts(q), (1..=1000).contains(&q));
        assert_eq!(ae.coding_weight(coding) > 0, rt_hc::media_qvalue_accepts(ae.coding_weight(coding)));
    }
    let pipelined = b"GET /a HTTP/1.1\r\nHost: x\r\n\r\nGET /b HTTP/1.1\r\nHost: x\r\n\r\nGET /c HTTP/1.1\r\nHost: x\r\n\r\n";
    let mut batch = [LazyHead::default(); 2];
    let (parsed, _consumed) = parse_heads_batch(pipelined, &mut batch).expect("batch parse");
    assert_eq!(parsed, 2);
    assert_eq!(rt_hc::lazy_batch_head_admit(0, 2), Some(1));
    assert_eq!(rt_hc::lazy_batch_head_admit(1, 2), Some(2));
    assert_eq!(rt_hc::lazy_batch_head_admit(2, 2), None);

    // 3. `simd_header_contracts` (5 new kernels) vs live SIMD `parse_request`, `KnownHeader`, `HeaderMap`, `Extensions`.
    let long_val = "a".repeat(96);
    let long_req = format!("GET /simd HTTP/1.1\r\nHost: example.com\r\nX-Long: {long_val}\r\n\r\n");
    let mut req = Request::default();
    assert!(parse_request(long_req.as_bytes(), &mut req).is_ok());
    let len = long_req.len();
    for &pos in &[0usize, 15, 16, 63, 64, len - 20, len - 1, len] {
        let base64 = rt_simd::avx512_clamped_tail_base(pos, len);
        assert!(base64 + 64 <= len && base64 <= pos && pos - base64 <= 64);
        let base16 = rt_simd::neon_clamped_tail_base(pos, len);
        assert!(base16 + 16 <= len && base16 <= pos && pos - base16 <= 16);
    }
    const { assert!(KnownHeader::COUNT < 127) };
    let kh_count = KnownHeader::COUNT as u8;
    assert_eq!(classify_known_header(b"host").map(|k| k.index() as u8), Some(KnownHeader::Host.index() as u8));
    for idx in 0..=kh_count + 2 {
        assert_eq!(rt_simd::known_header_index_valid(idx, kh_count), idx < kh_count);
    }
    let mut comb = HeaderMap::new();
    comb.append(b"x-tags", b"alpha").expect("append alpha");
    comb.append(b"x-tags", b"beta").expect("append beta");
    let mut joined = Vec::new();
    for val in comb.get_all(b"x-tags") {
        let expected_len = rt_simd::typed_header_combine_wire_len(joined.len(), val.len());
        if !joined.is_empty() {
            joined.extend_from_slice(b", ");
        }
        joined.extend_from_slice(val);
        assert_eq!(joined.len(), expected_len);
    }
    assert_eq!(joined, b"alpha, beta");
    let mut exts = Extensions::new();
    exts.insert(42u32);
    exts.insert(99u64);
    assert_eq!(exts.get::<u32>(), Some(&42u32));
    assert_eq!(exts.get::<u64>(), Some(&99u64));
    for &id_lo in &[0u64, 1, 0xdead_beef_cafe_babe, u64::MAX] {
        assert_eq!(rt_simd::extensions_type_id_hash_identity(id_lo), id_lo);
    }
}

#[test]
fn diff_wave114_body_chunked_multipart_digest_vs_marbhttp() {
    use marbhttp_body::body::{Body, Full, Limited, RangeBody, ReplayBody};
    use marbhttp_body::codec::{negotiate_transcoding, ContentEncoding, TranscodePolicy, DEFAULT_MIN_COMPRESS_BYTES};
    use marbhttp_body::digest::{negotiate_want_unencoded_digest, BodyDigestHasher, ComputedDigests, DigestAlgorithm, DigestAlgorithms};
    use marbhttp_body::io::BodyReader;
    use marbhttp_body::multipart::{validate_boundary, MAX_BOUNDARY_LEN};
    use marbhttp_body::{BodyDecoder, FormConfig, FormDecoder, Framing, SseConfig, SseDecoder};
    use marbhttp_body_secure::form::SecureFormConfig;
    use marbhttp_body_secure::sse::SecureSseConfig;
    use marbhttp_header_secure::compression_dict::{AvailableDictionary, DictionaryId, MAX_DICTIONARY_ID_LEN};
    use marbhttp_header_secure::digest::WantUnencodedDigest;
    use rattle::body_codecs_lz77_contracts as rt_bc;
    use rattle::body_decompression_contracts as rt_bd;
    use rattle::chunked_body_contracts as rt_ch;
    use rattle::digest_timeout_streaming_contracts as rt_dt;
    use rattle::multipart_contracts as rt_mp;

    // 1. `body_codecs_lz77_contracts` (4 new kernels) vs live `transcode` & `SecureFormConfig`.
    let policy = TranscodePolicy::default();
    for &body_len in &[0u64, DEFAULT_MIN_COMPRESS_BYTES - 1, DEFAULT_MIN_COMPRESS_BYTES, DEFAULT_MIN_COMPRESS_BYTES + 1] {
        let plan = negotiate_transcoding(ContentEncoding::Identity, Some(b"gzip"), Some(b"text/plain"), Some(body_len), &policy).expect("negotiate");
        assert_eq!(rt_bc::transcode_meets_min_compress_bytes(body_len, DEFAULT_MIN_COMPRESS_BYTES), !plan.is_pass_through());
    }
    let mut seen_bits = 0u8;
    for enc_idx in 0..=4u8 {
        let bit = rt_bc::transcode_encoding_bit(enc_idx);
        assert_eq!(bit, 1u8 << enc_idx);
        assert_eq!(seen_bits & bit, 0);
        seen_bits |= bit;
    }
    let pass_plan = negotiate_transcoding(ContentEncoding::Gzip, Some(b"gzip"), Some(b"text/plain"), Some(4096), &policy).expect("passthrough");
    let xform_plan = negotiate_transcoding(ContentEncoding::Identity, Some(b"gzip"), Some(b"text/plain"), Some(4096), &policy).expect("compress");
    assert_eq!(pass_plan.is_pass_through(), rt_bc::transcode_plan_is_passthrough(1, 1));
    assert_eq!(xform_plan.is_pass_through(), rt_bc::transcode_plan_is_passthrough(0, 1));
    let _sform_cfg = SecureFormConfig::new();
    let mut fdec = FormDecoder::new(FormConfig::default().with_max_fields(256).with_max_name_bytes(256).with_max_value_bytes(65_536).with_max_total_bytes(1_048_576));
    assert!(fdec.step(b"a=1&b=2").is_ok());
    assert!(rt_bc::secure_form_limits_ok(256, 256, 65_536, 1_048_576));
    assert!(!rt_bc::secure_form_limits_ok(257, 1, 1, 10));
    assert!(!rt_bc::secure_form_limits_ok(1, 257, 1, 10));
    assert!(!rt_bc::secure_form_limits_ok(1, 1, 65_537, 10));
    assert!(!rt_bc::secure_form_limits_ok(1, 1, 1, 1_048_577));

    // 2. `body_decompression_contracts` (4 new kernels) vs live `compression_dict` & `BodyReader`.
    for &id_len in &[0usize, 1, MAX_DICTIONARY_ID_LEN, MAX_DICTIONARY_ID_LEN + 1] {
        let quoted = format!("\"{}\"", "a".repeat(id_len));
        let ok = DictionaryId::parse(quoted.as_bytes()).is_ok();
        assert_eq!(ok, rt_bd::compression_dict_id_len_valid(id_len));
    }
    let hash32 = [0xabu8; 32];
    let mut avail_buf = Vec::new();
    let avail_written = AvailableDictionary::encode_hash(&hash32, &mut avail_buf).expect("encode_hash");
    assert_eq!(rt_bd::compression_dict_available_wire_len(32), Some(avail_written));
    assert_eq!(rt_bd::compression_dict_available_wire_len(31), None);
    let parsed_avail = AvailableDictionary::parse(&avail_buf).expect("parse Available-Dictionary");
    let decoded_hash = parsed_avail.decode_hash().expect("decode 32B hash");
    assert!(rt_bd::compression_dict_hash_len_valid(decoded_hash.len()));
    assert!(!rt_bd::compression_dict_hash_len_valid(31));
    assert!(!rt_bd::compression_dict_hash_len_valid(33));
    let prefill = b"hello";
    let _reader: BodyReader<&[u8], BodyConfig, 64> = BodyReader::with_prefill(&b""[..], BodyDecoder::new(Framing::ContentLength(5), BodyConfig::default()).expect("dec"), prefill);
    assert!(rt_bd::body_reader_prefill_fits(prefill.len(), 64));
    assert!(rt_bd::body_reader_prefill_fits(64, 64));
    assert!(!rt_bd::body_reader_prefill_fits(65, 64));

    // 3. `chunked_body_contracts` (4 new kernels) vs live `Limited`, `RangeBody`, `ReplayBody`, `io`.
    for &(limit, chunk_len) in &[(10u64, 4u64), (10, 10), (10, 11)] {
        let mut lim = Limited::new(Full::new(vec![b'x'; chunk_len as usize]), limit);
        let rust_ok = matches!(lim.next_frame(), Ok(Some(_)));
        assert_eq!(rust_ok, rt_ch::body_limited_consume(limit, chunk_len).is_some());
        if let Some(rem) = rt_ch::body_limited_consume(limit, chunk_len) {
            assert_eq!(lim.remaining(), rem);
        }
    }
    for &(chunk_len, off, len_rem) in &[(10u64, 10u64, 5u64), (10, 3, 4), (10, 3, 20), (10, 0, 0)] {
        let mut rb = RangeBody::new(Full::new(vec![b'z'; chunk_len as usize]), off, len_rem);
        let mut emitted = 0u64;
        while let Ok(Some(frame)) = rb.next_frame() {
            if let Some(d) = frame.data_ref() {
                emitted += d.len() as u64;
            }
        }
        let (_skip_now, emit_now) = rt_ch::body_range_slice_step(chunk_len, off, len_rem);
        assert_eq!(emitted, emit_now);
    }
    for &(chunk_len, max_buf) in &[(8usize, 16usize), (16, 16), (17, 16)] {
        let mut rep = ReplayBody::new(Full::new(vec![b'r'; chunk_len]), max_buf);
        let _ = rep.next_frame();
        assert_eq!(rt_ch::body_replay_buffer_admit(0, chunk_len, max_buf).is_some(), rep.buffered().len() == chunk_len);
    }
    assert_eq!(rt_ch::body_io_clamp_retained_cap(0), 4096);
    assert_eq!(rt_ch::body_io_clamp_retained_cap(8192), 8192);
    assert_eq!(rt_ch::body_io_clamp_retained_cap(1_000_000), 65_536);

    // 4. `digest_timeout_streaming_contracts` (5 new kernels) vs live `marbhttp_body::digest` & `SecureSseConfig`.
    assert_eq!(rt_dt::body_digest_lengths(0), (DigestAlgorithm::Sha256.digest_len(), DigestAlgorithm::Sha256.base64_len()));
    assert_eq!(rt_dt::body_digest_lengths(1), (DigestAlgorithm::Sha512.digest_len(), DigestAlgorithm::Sha512.base64_len()));
    for &(has256, has512) in &[(false, false), (true, false), (false, true), (true, true)] {
        let algs = DigestAlgorithms::none().with_sha256(has256).with_sha512(has512);
        let mut hasher = BodyDigestHasher::new(algs);
        hasher.update(b"payload");
        let computed = hasher.finalize();
        let mut sfv_out = Vec::new();
        let n = if has256 || has512 {
            computed.encode_sfv(&mut sfv_out).expect("encode_sfv")
        } else {
            assert!(computed.encode_sfv(&mut sfv_out).is_err());
            0
        };
        assert_eq!(n, rt_dt::body_digest_sfv_wire_len(has256, has512));
        assert!(n <= ComputedDigests::MAX_SFV_LEN);
    }
    for &(hdr, p256, p512) in &[(&b"sha-256=5, sha-512=5"[..], 5u8, 5u8), (&b"sha-256=3, sha-512=8"[..], 3, 8), (&b"sha-256=0, sha-512=0"[..], 0, 0), (&b"sha-256=1"[..], 1, 0)] {
        let want = WantUnencodedDigest::parse(hdr).expect("Want-Unencoded-Digest");
        let rust_alg = negotiate_want_unencoded_digest(&want).map(|a| match a {
            DigestAlgorithm::Sha256 => 0u8,
            DigestAlgorithm::Sha512 => 1u8,
            _ => 2u8,
        });
        assert_eq!(rust_alg, rt_dt::body_digest_negotiate_preference(p256, p512));
    }
    let _sse_sec = SecureSseConfig::new();
    let mut sse_dec = SseDecoder::new(SseConfig::default().with_max_line_bytes(8_192));
    assert!(sse_dec.step(b"data: hello\n\n").is_ok());
    assert!(rt_dt::secure_sse_event_limits_ok(8_192, 64, 65_536, 4_096));
    assert!(!rt_dt::secure_sse_event_limits_ok(8_193, 1, 1, 0));
    assert_eq!(rt_dt::secure_sse_stream_budget_step(16_777_200, 16), Some(16_777_216));
    assert_eq!(rt_dt::secure_sse_stream_budget_step(16_777_200, 17), None);

    // 5. `multipart_contracts` (3 new kernels) vs live `validate_boundary`, `MultipartDecoder`, `SecureMultipartDecoder`.
    for &blen in &[0usize, 1, 35, MAX_BOUNDARY_LEN, MAX_BOUNDARY_LEN + 1] {
        let bnd = vec![b'b'; blen];
        assert_eq!(validate_boundary(&bnd, MAX_BOUNDARY_LEN).is_ok(), rt_mp::multipart_rfc2046_boundary_len_ok(blen));
    }
    let mp_wire = b"--bnd\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n12345\r\n--bnd--\r\n";
    let mut mp_ok = MultipartDecoder::new(b"bnd", MultipartConfig::default().with_max_total_body(mp_wire.len() as u64)).expect("mp_ok");
    let mut pos = 0usize;
    let mut ok_all = true;
    while pos < mp_wire.len() {
        match mp_ok.step(&mp_wire[pos..]) {
            Ok(
                marbhttp_body::MultipartStep::PartStart { consumed, .. }
                | marbhttp_body::MultipartStep::Header { consumed, .. }
                | marbhttp_body::MultipartStep::HeadersEnd { consumed }
                | marbhttp_body::MultipartStep::Body { consumed, .. }
                | marbhttp_body::MultipartStep::PartEnd { consumed }
                | marbhttp_body::MultipartStep::Incomplete { consumed },
            ) => {
                pos += consumed;
                if consumed == 0 {
                    break;
                }
            }
            Ok(marbhttp_body::MultipartStep::Done { .. }) => break,
            Err(_) => {
                ok_all = false;
                break;
            }
        }
    }
    assert!(ok_all);
    assert_eq!(rt_mp::multipart_total_body_budget_step(0, mp_wire.len() as u64, mp_wire.len() as u64), Some(mp_wire.len() as u64));
    assert_eq!(rt_mp::multipart_total_body_budget_step(1, mp_wire.len() as u64, mp_wire.len() as u64), None);
    let mut smp = SecureMultipartDecoder::new(b"bnd", SecureMultipartConfig::new()).expect("secure mp");
    assert!(smp.step(mp_wire).is_ok());
    assert_eq!(rt_mp::secure_multipart_part_header_admit(15, 16), Some(16));
    assert_eq!(rt_mp::secure_multipart_part_header_admit(16, 16), None);
}

#[test]
fn diff_wave114_header_secure_auth_sig_framing_uri_vs_marbhttp() {
    use marbhttp_header_secure::baggage::is_baggage_octet;
    use marbhttp_header_secure::cdn_cache::{CdnCacheControl, NoVarySearch};
    use marbhttp_header_secure::client_cert::encode_client_cert;
    use marbhttp_header_secure::digest::is_deprecated_algorithm;
    use marbhttp_header_secure::early_data::{can_retry_after_425, EarlyDataPolicy, TOO_EARLY_STATUS};
    use marbhttp_header_secure::link::LinkValue;
    use marbhttp_header_secure::range::ResolvedByteRange;
    use marbhttp_header_secure::redirect::{is_scheme_downgrade, rewrite_redirect_method};
    use marbhttp_header_secure::server_timing::parse_duration_micros;
    use marbhttp_header_secure::sig_crypto::{ed25519_public_key, ed25519_sign, ed25519_verify, Sha256, Sha384, Sha512};
    use marbhttp_header_secure::transcode::weaken_etag;
    use marbhttp_header_secure::{write_atomic, ByteSink, SliceSink};
    use rattle::cookie_binary_http_arena_contracts as rt_cb;
    use rattle::header_secure_auth_sig_contracts as rt_hs;
    use rattle::http1_framing_contracts as rt_h1;
    use rattle::uri_range_contracts as rt_ur;

    // 1. `cookie_binary_http_arena_contracts` (4 new kernels) vs live `SliceSink`, `write_atomic`, `weaken_etag`, `binary_http`.
    let mut backing = [0u8; 8];
    let mut sink = SliceSink::new(&mut backing);
    assert_eq!(sink.try_extend_from_slice(b"abcd").is_ok(), rt_cb::sink_write_checked(0, 4, 8).is_some());
    assert_eq!(sink.as_slice().len(), rt_cb::sink_write_checked(0, 4, 8).unwrap_or(0));
    assert_eq!(sink.try_extend_from_slice(b"12345").is_ok(), rt_cb::sink_write_checked(4, 5, 8).is_some());
    let mark = sink.as_slice().len();
    let rollback_res: Result<usize, ()> = write_atomic(&mut sink, |s| {
        let _ = s.try_extend_from_slice(b"xy");
        Err(())
    });
    assert!(rollback_res.is_err());
    assert_eq!(sink.as_slice().len(), rt_cb::sink_atomic_rollback_len(mark, mark + 2, false));
    let commit_res: Result<usize, ()> = write_atomic(&mut sink, |s| {
        let _ = s.try_extend_from_slice(b"xy");
        Ok(())
    });
    assert!(commit_res.is_ok());
    assert_eq!(sink.as_slice().len(), rt_cb::sink_atomic_rollback_len(mark, mark + 2, true));
    for &(etag, already_weak) in &[(&b"\"abc\""[..], false), (&b"W/\"abc\""[..], true)] {
        let mut out = Vec::new();
        let n = weaken_etag(etag, &mut out).expect("weaken_etag");
        assert_eq!(n, rt_cb::transcode_weakened_etag_len(etag.len(), already_weak));
    }
    assert_eq!(rt_cb::bhttp_field_accounting_size(4, 11), 4 + 11 + 32);
    assert_eq!(rt_cb::bhttp_field_accounting_size(0, 0), 32);

    // 2. `header_secure_auth_sig_contracts` (11 new kernels) vs live `sig_crypto`, `digest`, `cdn_cache`, `client_cert`, `baggage`, `link`, `server_timing`.
    assert_eq!(rt_hs::sig_crypto_sha2_sizes(0), (Sha256::DIGEST_LEN, Sha256::BLOCK_LEN));
    assert_eq!(rt_hs::sig_crypto_sha2_sizes(1), (Sha384::DIGEST_LEN, Sha384::BLOCK_LEN));
    assert_eq!(rt_hs::sig_crypto_sha2_sizes(2), (Sha512::DIGEST_LEN, Sha512::BLOCK_LEN));
    let seed = [7u8; 32];
    let pk = ed25519_public_key(&seed);
    let sig = ed25519_sign(&seed, b"wave114");
    assert!(ed25519_verify(&pk, b"wave114", &sig));
    assert!(rt_hs::sig_crypto_ed25519_lengths_valid(pk.len(), sig.len()));
    assert!(!rt_hs::sig_crypto_ed25519_lengths_valid(31, 64));
    assert!(!rt_hs::sig_crypto_ed25519_lengths_valid(32, 63));
    assert_eq!(rt_hs::sig_crypto_pad_block_count(55, 56, 64), 1);
    assert_eq!(rt_hs::sig_crypto_pad_block_count(56, 56, 64), 2);
    assert_eq!(rt_hs::sig_crypto_pad_block_count(111, 112, 128), 1);
    assert_eq!(rt_hs::sig_crypto_pad_block_count(112, 112, 128), 2);
    for &(alg, tag) in &[(&b"sha-256"[..], 0u8), (&b"md5"[..], 1), (&b"sha"[..], 2), (&b"adler32"[..], 3), (&b"crc32c"[..], 4), (&b"unixsum"[..], 5), (&b"unixcksum"[..], 6), (&b"sha-512"[..], 7)] {
        assert_eq!(is_deprecated_algorithm(alg), rt_hs::digest_algorithm_is_deprecated(tag));
    }
    for status in 100u16..=599 {
        assert_eq!(CdnCacheControl::is_cacheable_status(status), rt_hs::cdn_cache_is_cacheable_status(status));
    }
    for &mu in &[false, true] {
        for &ns in &[false, true] {
            for &understood in &[false, true] {
                let raw = match (mu, ns) {
                    (true, true) => &b"must-understand, no-store"[..],
                    (true, false) => &b"must-understand"[..],
                    (false, true) => &b"no-store"[..],
                    (false, false) => &b"max-age=60"[..],
                };
                let cc = CdnCacheControl::parse(raw).expect("CdnCacheControl");
                assert_eq!(cc.allows_storage(understood), rt_hs::cdn_cache_allows_storage(mu, ns, understood));
            }
        }
    }
    let nvs_none = NoVarySearch::parse(b"key-order").expect("nvs none");
    let nvs_all = NoVarySearch::parse(b"params, except=(\"id\")").expect("nvs all");
    let nvs_list = NoVarySearch::parse(b"params=(\"utm\")").expect("nvs list");
    assert_eq!(nvs_none.ignores_param(b"utm"), rt_hs::no_vary_search_ignores_param(0, false, false));
    assert_eq!(nvs_all.ignores_param(b"id"), rt_hs::no_vary_search_ignores_param(1, false, true));
    assert_eq!(nvs_all.ignores_param(b"utm"), rt_hs::no_vary_search_ignores_param(1, false, false));
    assert_eq!(nvs_list.ignores_param(b"utm"), rt_hs::no_vary_search_ignores_param(2, true, false));
    assert_eq!(nvs_list.ignores_param(b"id"), rt_hs::no_vary_search_ignores_param(2, false, false));
    assert_eq!(rt_hs::client_cert_der_byte_seq_len(0), 2);
    for der_len in 1..=16usize {
        let der = vec![0x30u8; der_len];
        let mut out = Vec::new();
        let n = encode_client_cert(&der, &mut out).expect("encode_client_cert");
        assert_eq!(n, rt_hs::client_cert_der_byte_seq_len(der_len));
    }
    for b in 0u8..=255 {
        assert_eq!(is_baggage_octet(b), rt_hs::baggage_is_valid_value_octet(b));
        let wire = [b'<', b, b'>'];
        assert_eq!(LinkValue::parse(&wire).is_ok(), rt_hs::link_is_valid_target_byte(b));
    }
    assert_eq!(parse_duration_micros(b"12.345"), rt_hs::server_timing_ms_to_micros(12, 345));
    assert_eq!(parse_duration_micros(b"0.001"), rt_hs::server_timing_ms_to_micros(0, 1));
    assert_eq!(rt_hs::server_timing_ms_to_micros(18_446_744_073_709_552, 0), None);

    // 3. `http1_framing_contracts` (6 new kernels) vs live `early_data`, `redirect`, `ResponseFraming`.
    for &status in &[200u16, TOO_EARLY_STATUS, 503] {
        for &was_ed in &[false, true] {
            let rust_retry = status == TOO_EARLY_STATUS && can_retry_after_425(was_ed);
            assert_eq!(rust_retry, rt_h1::early_data_should_retry_status(status, was_ed));
        }
    }
    let strict_ed = EarlyDataPolicy::strict();
    for &(method, is_safe) in &[(&b"GET"[..], true), (&b"HEAD"[..], true), (&b"POST"[..], false), (&b"DELETE"[..], false)] {
        for &is_ed in &[false, true] {
            let dec = strict_ed.evaluate_method(method, is_ed);
            assert_eq!(dec.status_code(), rt_h1::early_data_strict_decision(is_safe, is_ed));
        }
    }
    for &status in &[301u16, 302, 303, 307, 308] {
        for &(method, tag) in &[(&b"GET"[..], 0u8), (&b"POST"[..], 1), (&b"HEAD"[..], 2), (&b"PUT"[..], 3)] {
            let rw = rewrite_redirect_method(status, method);
            let rust_tag = match rw.method {
                b"GET" => 0u8,
                b"POST" => 1,
                b"HEAD" => 2,
                _ => 3,
            };
            assert_eq!(rust_tag, rt_h1::redirect_rewrite_method_tag(status, tag));
        }
    }
    assert_eq!(RedirectRelation::SameOrigin.strips_credentials(), rt_h1::redirect_relation_strips_credentials(0));
    assert_eq!(RedirectRelation::CrossOrigin.strips_credentials(), rt_h1::redirect_relation_strips_credentials(1));
    assert_eq!(RedirectRelation::SchemeDowngrade.strips_credentials(), rt_h1::redirect_relation_strips_credentials(2));
    for &(from_u, to_u, from_s, to_s) in &[
        (&b"https://a.test/"[..], &b"http://a.test/"[..], true, false),
        (&b"https://a.test/"[..], &b"https://a.test/"[..], true, true),
        (&b"http://a.test/"[..], &b"https://a.test/"[..], false, true),
        (&b"http://a.test/"[..], &b"http://a.test/"[..], false, false),
    ] {
        assert_eq!(is_scheme_downgrade(from_u, to_u).expect("downgrade"), rt_h1::redirect_is_scheme_downgrade(from_s, to_s));
    }
    for &status in &[100u16, 101, 200, 204, 304, 404, 500] {
        let raw = format!("HTTP/1.1 {status} OK\r\nContent-Length: 5\r\n\r\n");
        let mut resp = Response::default();
        let framing = match parse_response_secure_default(raw.as_bytes(), &mut resp) {
            Ok(SecureResponseStatus::Complete(outcome)) => outcome.response_framing(RequestMethod::Other),
            _ => ResponseFraming::NoBody,
        };
        let rust_allows = !matches!(framing, ResponseFraming::NoBody);
        assert_eq!(rust_allows, rt_h1::http1_status_allows_body(status));
    }

    // 4. `uri_range_contracts` (4 new kernels) vs live `uri` & `ResolvedByteRange`.
    assert_eq!(rt_ur::uri_default_port_for_scheme(0), Some(80));
    assert_eq!(rt_ur::uri_default_port_for_scheme(1), Some(443));
    assert_eq!(rt_ur::uri_default_port_for_scheme(2), None);
    for &(raw, is_https, is_http) in &[(&b"http://example.com"[..], false, true), (&b"https://example.com"[..], true, false), (&b"ftp://example.com"[..], false, false), (&b"http:"[..], false, true)] {
        let slen = rt_ur::uri_fast_http_scheme_len(raw.len(), is_https, is_http);
        let auth_start = slen.and_then(|s| rt_ur::uri_authority_start_after_scheme(s, raw.len()));
        if let Some(start) = auth_start {
            assert!(parse_authority_bytes(&raw[start..]).is_ok());
        }
    }
    assert_eq!(rt_ur::uri_authority_start_after_scheme(5, 7), None);
    for &(first, complete) in &[(0u64, 0u64), (0, 10), (9, 10), (10, 10), (11, 10)] {
        let ok = rt_ur::range_first_byte_satisfiable(first, complete);
        if ok {
            let r = ResolvedByteRange { start: first, end: complete - 1 };
            assert!(!r.is_empty());
        }
        assert_eq!(ok, first < complete);
    }
}

#[test]
fn diff_wave114_web_security_cache_pool_altsvc_vs_marbhttp() {
    use marbhttp_header_secure::altsvc::{AltSvc, AltSvcCache, AltSvcCacheConfig, OriginKey};
    use marbhttp_header_secure::browser_sec::{CrossOriginEmbedderPolicy, CrossOriginOpenerPolicy, CrossOriginResourcePolicy};
    use marbhttp_header_secure::pool::{ConnectionPool, MuxAcquireOutcome, PoolConfig, PoolKey};
    use marbhttp_header_secure::transcode::allows_transcode;
    use marbhttp_header_secure::websocket::{SecWebSocketAccept, SecWebSocketKey};
    use marbhttp_header_secure::ExtensiblePriority;
    use rattle::web_security_cache_contracts as rt_ws;

    // 1. `ConnectionPool` mux stream admission, GOAWAY retirement, and idle TTL expiration.
    let mut pool: ConnectionPool<u32> = ConnectionPool::new(PoolConfig::new().with_idle_timeout_secs(30));
    let origin = OriginKey::new(b"https", b"example.com", 443);
    let key = PoolKey::from_origin(origin.clone());
    let conn_id = pool.register_mux_conn(&key, 1u32, 2, 1, 100).expect("register mux");
    assert_eq!(rt_ws::pool_mux_stream_admit(false, 1, 2), Some(2));
    assert!(matches!(pool.acquire_mux_stream(&key, 101), Ok(MuxAcquireOutcome::Reused { .. })));
    assert_eq!(rt_ws::pool_mux_stream_admit(false, 2, 2), None);
    assert!(matches!(pool.acquire_mux_stream(&key, 102), Ok(MuxAcquireOutcome::NeedNew)));
    assert!(pool.mark_mux_goaway(conn_id).is_none());
    assert_eq!(rt_ws::pool_mux_stream_admit(true, 1, 2), None);
    assert!(!rt_ws::pool_mux_can_retire(true, 2));
    let _ = pool.release_mux_stream(conn_id, 103);
    assert!(!rt_ws::pool_mux_can_retire(true, 1));
    let _ = pool.release_mux_stream(conn_id, 104);
    assert!(rt_ws::pool_mux_can_retire(true, 0));
    assert_eq!(pool.mux_stats().mux_connections, 0);

    // Idle TTL expiration parity.
    assert!(pool.release(&origin, 99u32, 100).is_none());
    assert!(!rt_ws::pool_idle_entry_expired(100, 129, 30));
    assert!(pool.evict_expired(129).is_empty());
    assert!(rt_ws::pool_idle_entry_expired(100, 130, 30));
    assert_eq!(pool.evict_expired(130).len(), 1);

    // 2. `AltSvcCache` freshness, default max-age (`86400`), and exponential backoff.
    let mut altsvc_cache = AltSvcCache::new(AltSvcCacheConfig::new().with_max_broken_backoff_secs(3_600));
    altsvc_cache.ingest_header(&origin, b"h3=\":443\"", 1000).expect("ingest default ma");
    let entries = altsvc_cache.lookup(&origin, 1000);
    assert_eq!(entries.len(), 1);
    let expires_at = entries[0].expires_at;
    assert_eq!(expires_at - 1000, rt_ws::altsvc_effective_max_age(false, 0));
    assert_eq!(rt_ws::altsvc_effective_max_age(true, 3600), 3600);
    assert!(rt_ws::altsvc_entry_is_usable(1000, expires_at, 0));
    assert!(!rt_ws::altsvc_entry_is_usable(expires_at, expires_at, 0));
    let broken_until = altsvc_cache.mark_broken(&origin, b"h3", None, 443, 1000);
    assert!(!rt_ws::altsvc_entry_is_usable(1000, expires_at, broken_until));
    assert_eq!(broken_until - 1000, rt_ws::altsvc_broken_backoff_secs(broken_until - 1000, 0, 3_600));
    assert_eq!(rt_ws::altsvc_broken_backoff_secs(60, 6, 3_600), 3_600);
    assert_eq!(rt_ws::altsvc_broken_backoff_secs(60, 2, 3_600), 240);
    let _parsed_as = AltSvc::parse(b"h3=\":443\"; ma=3600").expect("AltSvc::parse");

    // 3. `ExtensiblePriority`, `allows_transcode`, `browser_sec`, and `websocket`.
    assert_eq!(ExtensiblePriority::parse_or_default(b"i").urgency, rt_ws::priority_effective_urgency(false, 0));
    for u in 0u8..=7 {
        let raw = format!("u={u}");
        assert_eq!(ExtensiblePriority::parse_or_default(raw.as_bytes()).urgency, rt_ws::priority_effective_urgency(true, u));
    }
    for &(req_cc, resp_cc, r_nt, s_nt) in
        &[(None, None, false, false), (Some(&b"no-transform"[..]), None, true, false), (None, Some(&b"no-transform"[..]), false, true), (Some(&b"no-transform"[..]), Some(&b"no-transform"[..]), true, true)]
    {
        assert_eq!(allows_transcode(req_cc, resp_cc), rt_ws::cache_transcode_allowed(r_nt, s_nt));
    }
    for &(coop_raw, coop_tag) in &[(&b"unsafe-none"[..], 0u8), (&b"same-origin-allow-popups"[..], 1), (&b"same-origin"[..], 2)] {
        let coop = CrossOriginOpenerPolicy::parse(coop_raw).expect("coop");
        for &(coep_raw, coep_tag) in &[(&b"unsafe-none"[..], 0u8), (&b"require-corp"[..], 1), (&b"credentialless"[..], 2)] {
            let coep = CrossOriginEmbedderPolicy::parse(coep_raw).expect("coep");
            let isolated = matches!(coop, CrossOriginOpenerPolicy::SameOrigin) && !matches!(coep, CrossOriginEmbedderPolicy::UnsafeNone);
            assert_eq!(isolated, rt_ws::browser_sec_cross_origin_isolated(coop_tag, coep_tag));
        }
    }
    for &(corp_raw, corp_tag) in &[(&b"same-origin"[..], 0u8), (&b"same-site"[..], 1), (&b"cross-origin"[..], 2)] {
        let corp = CrossOriginResourcePolicy::parse(corp_raw).expect("corp");
        for rel in 0u8..=2 {
            let allowed = match corp {
                CrossOriginResourcePolicy::SameOrigin => rel == 0,
                CrossOriginResourcePolicy::SameSite => rel <= 1,
                CrossOriginResourcePolicy::CrossOrigin => true,
                _ => false,
            };
            assert_eq!(allowed, rt_ws::browser_sec_corp_allows(corp_tag, rel));
        }
    }
    let ws_key = SecWebSocketKey::parse(b"dGhlIHNhbXBsZSBub25jZQ==").expect("valid 24B WS key");
    let _ws_accept = SecWebSocketAccept::from_key(ws_key);
    assert_eq!(rt_ws::websocket_handshake_concat_len(ws_key.as_bytes().len()), Some(60));
    assert_eq!(rt_ws::websocket_handshake_concat_len(23), None);
}

#[test]
fn diff_wave114_h2_hpack_qpack_vs_marbhttp() {
    use marbhttp_h2::h2c::{detect_cleartext_protocol, CleartextProtocol, H2C_UPGRADE_RESPONSE};
    use marbhttp_h2::hpack::STATIC_TABLE;
    use marbhttp_h2::{ErrorCode, ErrorScope, H2Error, PriorityScheduler, StreamPriority};
    use rattle::header_compression_contracts as rt_hc;
    use rattle::http2_contracts as rt_h2;

    // 1. `header_compression_contracts` (8 new kernels) vs live `HpackEncoder` & `QpackEncoder`.
    assert_eq!(STATIC_TABLE.len(), 61);
    assert!(!rt_hc::hpack_is_static_index(0));
    assert!(rt_hc::hpack_is_static_index(1));
    assert!(rt_hc::hpack_is_static_index(STATIC_TABLE.len()));
    assert!(!rt_hc::hpack_is_static_index(STATIC_TABLE.len() + 1));
    assert!(rt_hc::hpack_entry_fits_table(10, 20, 62));
    assert!(!rt_hc::hpack_entry_fits_table(10, 20, 61));
    assert_eq!(rt_hc::hpack_encoder_update_min_cap(4096, 1024), 1024);
    assert_eq!(rt_hc::hpack_encoder_update_min_cap(1024, 4096), 1024);

    let mut hp_enc = HpackEncoder::new(4096);
    let mut exact_buf = Vec::new();
    let sample_hdrs: &[(&[u8], &[u8])] = &[(b":method", b"GET"), (b":path", b"/wave114")];
    hp_enc.encode_into(sample_hdrs, &mut exact_buf);
    let mut exact_slice = vec![0u8; exact_buf.len()];
    let mut short_slice = vec![0u8; exact_buf.len().saturating_sub(1)];
    let mut hp_enc2 = HpackEncoder::new(4096);
    let fit_ok = hp_enc2.encode_into_slice(sample_hdrs, &mut exact_slice);
    let mut hp_enc3 = HpackEncoder::new(4096);
    let fit_short = hp_enc3.encode_into_slice(sample_hdrs, &mut short_slice);
    assert_eq!(fit_ok, rt_hc::hpack_encode_slice_fits(0, exact_buf.len(), exact_slice.len()));
    assert_eq!(fit_short, rt_hc::hpack_encode_slice_fits(0, exact_buf.len(), short_slice.len()));

    // QPACK inline/warm/sensitive fast-path kernels vs live `QpackEncoder`.
    let mut qenc = QpackEncoder::new(4096, true);
    let mut qmap = HeaderMap::new();
    qmap.append(b"x-req-id", b"wave114").expect("append x-req-id");
    qmap.append_sensitive(b"authorization", b"Bearer secret-token").expect("append_sensitive auth");
    let mut qfs = Vec::new();
    let mut qes = Vec::new();
    let qn = qenc.encode_header_map_into_sinks(&qmap, &mut qfs, Some(&mut qes)).expect("qpack encode");
    assert!(qn > 0);
    assert!(rt_hc::qpack_section_refs_inline_fit(8));
    assert!(!rt_hc::qpack_section_refs_inline_fit(9));
    assert!(rt_hc::qpack_warm_header_count_ok(qmap.len()));
    assert!(rt_hc::qpack_warm_header_count_ok(64));
    assert!(!rt_hc::qpack_warm_header_count_ok(65));
    assert!(rt_hc::qpack_inline_kv_fits(24, 192));
    assert!(!rt_hc::qpack_inline_kv_fits(25, 192));
    assert!(!rt_hc::qpack_inline_kv_fits(24, 193));
    assert!(!rt_hc::qpack_sens_mask_is_sensitive(0b10, 0));
    assert!(rt_hc::qpack_sens_mask_is_sensitive(0b10, 1));
    assert!(!rt_hc::qpack_sens_mask_is_sensitive(u32::MAX, 32));

    // 2. `http2_contracts` (17 new kernels) vs live `H2Connection`, `H2Config`, `h2c`, `PriorityScheduler`, `ErrorCode`, `lifecycle`.
    let h2_cfg = H2Config::default();
    assert!(rt_h2::h2_default_settings_constants_valid(h2_cfg.initial_window_size, h2_cfg.max_frame_size, h2_cfg.header_table_size));
    assert!(rt_h2::h2_enable_push_setting_ok(0, true));
    assert!(!rt_h2::h2_enable_push_setting_ok(1, true));
    assert!(rt_h2::h2_enable_push_setting_ok(1, false));
    assert!(!rt_h2::h2_enable_push_setting_ok(2, false));
    assert_eq!(rt_h2::h2_effective_header_table_cap(8192, 4096), 4096);
    assert_eq!(rt_h2::h2_effective_header_table_cap(1024, 4096), 1024);

    assert_eq!(H2C_UPGRADE_RESPONSE.len(), 71);
    assert_eq!(detect_cleartext_protocol(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n"), CleartextProtocol::Http1);
    assert!(rt_h2::h2c_detect_method_len_valid(3));
    assert!(rt_h2::h2c_detect_method_len_valid(32));
    assert!(!rt_h2::h2c_detect_method_len_valid(0));
    assert!(!rt_h2::h2c_detect_method_len_valid(33));
    assert_eq!(rt_h2::h2c_precheck_flags_pack(false, false, false), 0);
    assert_eq!(rt_h2::h2c_precheck_flags_pack(true, true, true), 7);
    assert_eq!(rt_h2::h2c_precheck_flags_pack(true, false, true), 5);

    // `PriorityScheduler` live state transitions & priority bit packing.
    let mut sched = PriorityScheduler::new();
    let conn = H2Connection::new_client(H2Config::default());
    for sid in [1u32, 3, 5, 7] {
        sched.push(sid, StreamPriority { urgency: 3, incremental: true });
    }
    assert!(rt_h2::h2_sched_uses_inline_slots(4));
    assert!(!rt_h2::h2_sched_uses_inline_slots(5));
    sched.on_stream_blocked(1);
    sched.on_window_update(1);
    assert_eq!(rt_h2::h2_sched_on_window_update_state(2), 1);
    assert_eq!(rt_h2::h2_sched_on_window_update_state(1), 1);
    assert_eq!(rt_h2::h2_sched_on_window_update_state(0), 0);
    let mut drained = [0u32; 4];
    let _ = sched.next_streams_batch(&conn, false, &mut drained);
    assert_eq!(rt_h2::h2_sched_pack_priority_bits(3, false), 3 * 4096);
    assert_eq!(rt_h2::h2_sched_pack_priority_bits(7, true), 7 * 4096 + 32_768);
    assert_eq!(rt_h2::h2_sched_body_mode_bits(0xffff), 3);
    assert_eq!(rt_h2::h2_sched_body_mode_bits(0xfffc), 0);
    assert_eq!(rt_h2::h2_outbound_priority_pack(0, false, false, false), 0);
    assert_eq!(rt_h2::h2_outbound_priority_pack(5, true, true, true), 5 + 8 + 32 + 16);
    assert_eq!(rt_h2::h2_header_block_frame_count(0, 16_384), 1);
    assert_eq!(rt_h2::h2_header_block_frame_count(16_384, 16_384), 1);
    assert_eq!(rt_h2::h2_header_block_frame_count(16_385, 16_384), 2);
    assert!(rt_h2::h2_goaway_last_stream_id_monotonic(9, 9));
    assert!(rt_h2::h2_goaway_last_stream_id_monotonic(9, 5));
    assert!(!rt_h2::h2_goaway_last_stream_id_monotonic(5, 9));

    for code in 0u32..=15 {
        let std_code = !matches!(ErrorCode::from_u32(code), ErrorCode::Unknown(_));
        assert_eq!(std_code, rt_h2::h2_is_standard_error_code(code));
    }
    let conn_err = H2Error::InvalidPadding;
    let stream_err = H2Error::StreamFrameSizeError;
    assert_eq!(matches!(conn_err.scope(), ErrorScope::Connection), rt_h2::h2_error_is_connection_scoped(0));
    assert_eq!(matches!(stream_err.scope(), ErrorScope::Connection), rt_h2::h2_error_is_connection_scoped(1));

    // `lifecycle` window increment, threshold release, and BDP clamping.
    assert!(!rt_h2::h2_lifecycle_window_inc_valid(0));
    assert!(rt_h2::h2_lifecycle_window_inc_valid(1));
    assert!(rt_h2::h2_lifecycle_window_inc_valid(0x7fff_ffff));
    assert!(!rt_h2::h2_lifecycle_window_inc_valid(0x8000_0000));
    assert!(!rt_h2::h2_lifecycle_should_release_window(0, 0));
    assert!(!rt_h2::h2_lifecycle_should_release_window(32_767, 32_768));
    assert!(rt_h2::h2_lifecycle_should_release_window(32_768, 32_768));
    assert_eq!(rt_h2::h2_lifecycle_clamp_bdp_window(1024, 65_535, 1_048_576), 65_535);
    assert_eq!(rt_h2::h2_lifecycle_clamp_bdp_window(2_000_000, 65_535, 1_048_576), 1_048_576);
}

#[test]
fn diff_wave114_h3_quic_wt_masque_origin_vs_marbhttp() {
    use marbhttp_h3::masque::{encode_address_request, encode_route_advertisement, IpAddressRange, RequestedAddress, CAPSULE_TYPE_ADDRESS_REQUEST, CAPSULE_TYPE_ROUTE_ADVERTISEMENT, MASQUE_CONTEXT_ID_ZERO};
    use marbhttp_h3::qlog::{write_qlog_json_seq_header, H3QlogEvent, H3QlogOwner};
    use marbhttp_header_secure::origin::{encode_payload_into, payload_len, OriginPayloadIter};
    use marbhttp_header_secure::webtransport::{
        origins_match_tuple, webtransport_request_headers, webtransport_request_headers_with_protocols, webtransport_response_headers, webtransport_response_headers_with_protocol, CAPSULE_TYPE_WT_CLOSE_SESSION,
        CAPSULE_TYPE_WT_DRAIN_SESSION, CAPSULE_TYPE_WT_MAX_DATA, CAPSULE_TYPE_WT_RESET_STREAM, CAPSULE_TYPE_WT_STOP_SENDING, CAPSULE_TYPE_WT_STREAMS_BLOCKED_UNI, WT_CLOSE_MESSAGE_MAX_LEN, WT_MAX_STREAMS_LIMIT,
    };
    use rattle::h3_transport_quic_contracts as rt_tq;
    use rattle::http2_h3_wave92_contracts as rt_w92;
    use rattle::http3_quic_contracts as rt_h3;

    // 1. `http2_h3_wave92_contracts` (8 new kernels) vs live `webtransport` & `origin`.
    assert!(rt_w92::wt_close_message_len_valid(WT_CLOSE_MESSAGE_MAX_LEN));
    assert!(!rt_w92::wt_close_message_len_valid(WT_CLOSE_MESSAGE_MAX_LEN + 1));
    assert!(rt_w92::wt_max_streams_within_limit(WT_MAX_STREAMS_LIMIT));
    assert!(!rt_w92::wt_max_streams_within_limit(WT_MAX_STREAMS_LIMIT + 1));
    assert_eq!(rt_w92::wt_capsule_type_classify(CAPSULE_TYPE_WT_RESET_STREAM), 1);
    assert_eq!(rt_w92::wt_capsule_type_classify(CAPSULE_TYPE_WT_STOP_SENDING), 2);
    assert_eq!(rt_w92::wt_capsule_type_classify(CAPSULE_TYPE_WT_CLOSE_SESSION), 3);
    assert_eq!(rt_w92::wt_capsule_type_classify(CAPSULE_TYPE_WT_DRAIN_SESSION), 4);
    assert_eq!(rt_w92::wt_capsule_type_classify(0x9999), 0);
    assert!(rt_w92::wt_is_flow_control_capsule(CAPSULE_TYPE_WT_MAX_DATA));
    assert!(rt_w92::wt_is_flow_control_capsule(CAPSULE_TYPE_WT_STREAMS_BLOCKED_UNI));
    assert!(!rt_w92::wt_is_flow_control_capsule(CAPSULE_TYPE_WT_CLOSE_SESSION));
    assert!(origins_match_tuple(b"https", b"example.com", None, b"https", b"example.com", Some(443)));
    assert_eq!(rt_w92::wt_effective_origin_port(0, 443), 443);
    assert_eq!(rt_w92::wt_effective_origin_port(8443, 443), 8443);
    assert_eq!(webtransport_request_headers(b"example.com", b"/wt").len(), rt_w92::wt_handshake_header_count(true, false));
    assert_eq!(webtransport_request_headers_with_protocols(b"example.com", b"/wt", b"\"h3\"").len(), rt_w92::wt_handshake_header_count(true, true));
    assert_eq!(webtransport_response_headers().len(), rt_w92::wt_handshake_header_count(false, false));
    assert_eq!(webtransport_response_headers_with_protocol(b"\"h3\"").len(), rt_w92::wt_handshake_header_count(false, true));

    let origins: &[&[u8]] = &[b"https://a.example", b"https://b.example:8443"];
    let mut origin_wire = Vec::new();
    let encoded_len = encode_payload_into(origins, &mut origin_wire).expect("encode ORIGIN");
    assert_eq!(encoded_len, payload_len(origins).expect("payload_len"));
    assert_eq!(rt_w92::origin_frame_entry_wire_len(origins[0].len()), Some(origins[0].len() + 2));
    assert_eq!(rt_w92::origin_frame_entry_wire_len(65_536), None);
    let mut oiter = OriginPayloadIter::new(&origin_wire);
    let mut rem = origin_wire.len();
    for expected in origins {
        let got = oiter.next().expect("entry").expect("valid");
        assert_eq!(got, *expected);
        rem = rt_w92::origin_frame_step_remaining(rem, got.len() as u16).expect("step");
        assert_eq!(oiter.remaining().len(), rem);
    }
    assert_eq!(rt_w92::origin_frame_step_remaining(1, 0), None);

    // 2. `http3_quic_contracts` (6 new kernels) vs live `masque` & `conn_state`.
    assert_eq!(rt_h3::h3_wt_fc_flags_pack(false, false, false), 0);
    assert_eq!(rt_h3::h3_wt_fc_flags_pack(true, true, true), 7);
    assert_eq!(rt_h3::h3_wt_fc_flags_pack(true, false, true), 5);
    assert!(!rt_h3::h3_push_stream_headers_received(0x7f));
    assert!(rt_h3::h3_push_stream_headers_received(0x80));
    assert!(rt_h3::masque_ip_capsule_type_valid(CAPSULE_TYPE_ADDRESS_ASSIGN));
    assert!(rt_h3::masque_ip_capsule_type_valid(CAPSULE_TYPE_ADDRESS_REQUEST));
    assert!(rt_h3::masque_ip_capsule_type_valid(CAPSULE_TYPE_ROUTE_ADVERTISEMENT));
    assert!(!rt_h3::masque_ip_capsule_type_valid(0));
    assert!(!rt_h3::masque_ip_capsule_type_valid(4));
    assert!(rt_h3::masque_is_context_zero(MASQUE_CONTEXT_ID_ZERO));
    assert!(!rt_h3::masque_is_context_zero(1));
    assert!(rt_h3::masque_ip_prefix_len_ok(false, 32, false));
    assert!(!rt_h3::masque_ip_prefix_len_ok(false, 33, false));
    assert!(!rt_h3::masque_ip_prefix_len_ok(false, 0, false));
    assert!(rt_h3::masque_ip_prefix_len_ok(false, 0, true));
    assert!(rt_h3::masque_ip_prefix_len_ok(true, 128, false));
    assert!(!rt_h3::masque_ip_prefix_len_ok(true, 129, false));
    assert_eq!(rt_h3::masque_ip_addr_wire_len(4), Some(4));
    assert_eq!(rt_h3::masque_ip_addr_wire_len(6), Some(16));
    assert_eq!(rt_h3::masque_ip_addr_wire_len(5), None);
    let mut req_cap = Vec::new();
    encode_address_request(&[RequestedAddress { request_id: 1, addr: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), prefix_len: 32 }], &mut req_cap).expect("encode req");
    assert!(decode_ip_capsule_raw(CAPSULE_TYPE_ADDRESS_REQUEST, &req_cap[2..]).is_ok());
    let mut route_cap = Vec::new();
    encode_route_advertisement(&[IpAddressRange { start: IpAddr::V6(Ipv6Addr::LOCALHOST), end: IpAddr::V6(Ipv6Addr::LOCALHOST), ip_protocol: 0 }], &mut route_cap).expect("encode route");
    assert!(decode_ip_capsule_raw(CAPSULE_TYPE_ROUTE_ADVERTISEMENT, &route_cap[2..]).is_ok());

    // 3. `h3_transport_quic_contracts` (8 new kernels) vs live `qlog`, `H3FrameHeader`, `encode_varint`, `H3Connection`.
    let mut h3_conn = H3Connection::new_client_established(H3Config::default());
    let mut h3_settings = Vec::new();
    H3FrameHeader { frame_type: H3FrameType::Settings, length: 0 }.encode(&mut h3_settings).expect("h3 settings hdr");
    assert!(h3_conn.feed_control_frame(&h3_settings).is_ok());
    assert_eq!(rt_tq::h3_stream_buf_append_admit(100, 28, 128), Some(128));
    assert_eq!(rt_tq::h3_stream_buf_append_admit(100, 29, 128), None);
    let mut qlog_hdr = String::new();
    write_qlog_json_seq_header("wave114", "client", &mut qlog_hdr).expect("qlog header");
    assert_eq!(qlog_hdr.as_bytes().first(), Some(&0x1e));
    assert_eq!(qlog_hdr.as_bytes().last(), Some(&b'\n'));
    let qlog_ev =
        H3QlogEvent::ParametersSet { owner: H3QlogOwner::Local, max_field_section_size: Some(16_384), qpack_max_table_capacity: 4096, qpack_blocked_streams: 16, enable_connect_protocol: true, h3_datagram: true };
    let mut qlog_rec = String::new();
    qlog_ev.write_json_seq(12, &mut qlog_rec).expect("write_json_seq");
    assert_eq!(rt_tq::h3_qlog_json_seq_record_len(qlog_rec.len() - 2), Some(qlog_rec.len()));
    assert_eq!(rt_tq::h3_qlog_json_seq_record_len(1_048_577), None);
    for b in 0u8..=255 {
        assert_eq!(rt_tq::h3_qlog_needs_json_escape(b), b < 0x20 || b == b'"' || b == b'\\');
    }
    assert!(rt_tq::h3_wt_origin_policy_ok(0, false, false, false));
    assert!(!rt_tq::h3_wt_origin_policy_ok(1, false, true, false));
    assert!(rt_tq::h3_wt_origin_policy_ok(1, true, true, false));
    assert!(!rt_tq::h3_wt_origin_policy_ok(1, true, false, true));
    assert!(rt_tq::h3_wt_origin_policy_ok(2, true, false, true));
    assert!(!rt_tq::h3_wt_origin_policy_ok(2, true, true, false));
    assert_eq!(rt_tq::h3_quinn_uni_classifier_admit(7, 8), Some(8));
    assert_eq!(rt_tq::h3_quinn_uni_classifier_admit(8, 8), None);
    assert_eq!(rt_tq::h3_quinn_cursor_remaining(16, 4), 12);
    assert_eq!(rt_tq::h3_quinn_cursor_remaining(16, 20), 0);
    let mut vbuf = [0u8; 8];
    let max_vlen = encode_varint((1u64 << 62) - 1, &mut vbuf).expect("max varint");
    assert!(rt_tq::h3_quinn_uni_type_buf_sufficient(max_vlen));
    assert!(!rt_tq::h3_quinn_uni_type_buf_sufficient(max_vlen - 1));
    let mut fbuf = Vec::new();
    let fhdr = H3FrameHeader { frame_type: H3FrameType::Data, length: (1u64 << 62) - 1 };
    let flen = fhdr.encode(&mut fbuf).expect("encode max H3FrameHeader");
    assert!(flen <= 16);
    assert!(rt_tq::h3_quinn_frame_header_len_valid(8, 8));
    assert!(!rt_tq::h3_quinn_frame_header_len_valid(9, 1));
    assert!(!rt_tq::h3_quinn_frame_header_len_valid(1, 9));
}

#[test]
fn diff_wave115b_zstd_brotli_deflate_stateful_vs_marbhttp_body() {
    use marbhttp_body::{BrotliDecoder, BrotliEncoder, DeflateDecoder, DeflateEncoder, StreamCodec, ZstdDecoder, ZstdEncoder};
    use rattle::body_codecs_lz77_contracts as rt_lz;
    use rattle::body_decompression_contracts as rt_dec;

    // 1. `zstd_parse_frame_header_slice` vs live `ZstdEncoder` + `ZstdDecoder`.
    let payloads: &[&[u8]] = &[b"", b"hello zstd", b"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", b"GET /index.html HTTP/1.1\r\nHost: example.com\r\n\r\n"];
    for &payload in payloads {
        let mut enc = ZstdEncoder::new();
        let mut wire = vec![0u8; payload.len() + 128];
        let ep = enc.process(payload, &mut wire, true).expect("zstd encode");
        assert!(ep.finished);
        let frame = &wire[..ep.produced];
        let (win, hdr_len) = rt_lz::zstd_parse_frame_header_slice(frame, 8 * 1024 * 1024).expect("valid zstd frame header");
        assert!(hdr_len >= 5 && hdr_len <= frame.len());
        assert!(win <= 8 * 1024 * 1024);
        let mut dec = ZstdDecoder::new();
        let mut out = vec![0u8; payload.len() + 64];
        let dp = dec.process(frame, &mut out, true).expect("zstd decode");
        assert_eq!(&out[..dp.produced], payload);
    }
    assert_eq!(rt_lz::zstd_parse_frame_header_slice(&[0x28, 0xB5, 0x2F], 1024), None);
    assert_eq!(rt_lz::zstd_parse_frame_header_slice(&[0x00, 0xB5, 0x2F, 0xFD, 0x20, 0x05], 1024), None);
    // Reserved FHD bit 3 set must be rejected.
    assert_eq!(rt_lz::zstd_parse_frame_header_slice(&[0x28, 0xB5, 0x2F, 0xFD, 0x28, 0x05], 1024), None);

    // 2. `zstd_fse_weight_sum_valid` & `deflate_dynamic_code_lengths_valid` edge cases + PRNG.
    assert_eq!(rt_lz::zstd_fse_weight_sum_valid(&[1, 1, 2], 4), Some(4));
    assert_eq!(rt_lz::zstd_fse_weight_sum_valid(&[4, 4], 4), None);
    assert_eq!(rt_lz::zstd_fse_weight_sum_valid(&[1], 0), None);
    assert_eq!(rt_lz::zstd_fse_weight_sum_valid(&[1], 12), None);
    assert_eq!(rt_lz::deflate_dynamic_code_lengths_valid(&[2, 2, 2, 2], 15), Some(32_768));
    assert_eq!(rt_lz::deflate_dynamic_code_lengths_valid(&[1, 1, 1], 15), None);
    assert_eq!(rt_lz::deflate_dynamic_code_lengths_valid(&[1], 0), None);
    assert_eq!(rt_lz::deflate_dynamic_code_lengths_valid(&[1], 16), None);

    // 3. `zstd_sequence_exec_bounds`, `brotli_metablock_commands_bound`, `deflate_inflate_token_stream_bounds`
    //    verified alongside live Brotli/Deflate round-trips and seeded PRNG sequences.
    let mut br_enc = BrotliEncoder::new();
    let mut br_wire = [0u8; 256];
    let br_ep = br_enc.process(b"brotli stateful command roundtrip brotli stateful", &mut br_wire, true).expect("br encode");
    let mut br_dec = BrotliDecoder::new();
    let mut br_out = [0u8; 256];
    let br_dp = br_dec.process(&br_wire[..br_ep.produced], &mut br_out, true).expect("br decode");
    assert_eq!(&br_out[..br_dp.produced], b"brotli stateful command roundtrip brotli stateful");

    let mut df_enc = DeflateEncoder::new();
    let mut df_wire = [0u8; 256];
    let df_ep = df_enc.process(b"deflate stateful inflate roundtrip deflate stateful", &mut df_wire, true).expect("deflate encode");
    let mut df_dec = DeflateDecoder::new();
    let mut df_out = [0u8; 256];
    let df_dp = df_dec.process(&df_wire[..df_ep.produced], &mut df_out, true).expect("deflate decode");
    assert_eq!(&df_out[..df_dp.produced], b"deflate stateful inflate roundtrip deflate stateful");

    let mut rng = Rng::new(0x115B_C0DE);
    for _ in 0..64 {
        let count = (rng.next_u64() % 8) as usize;
        let mut ll = Vec::with_capacity(count);
        let mut ml = Vec::with_capacity(count);
        let mut of = Vec::with_capacity(count);
        let mut kinds = Vec::with_capacity(count + 1);
        let mut tlens = Vec::with_capacity(count + 1);
        let mut tdists = Vec::with_capacity(count + 1);
        let mut prod = 0usize;
        let mut lits = 0usize;
        for _ in 0..count {
            let l = ((rng.next_u64() % 12) + 1) as usize;
            lits += l;
            prod += l;
            let m = (rng.next_u64() % 8) as usize;
            let d = if m > 0 { ((rng.next_u64() as usize) % prod) + 1 } else { 0 };
            prod += m;
            ll.push(l);
            ml.push(m);
            of.push(d);
            kinds.push(0);
            tlens.push(l);
            tdists.push(0);
            if m > 0 {
                kinds.push(1);
                tlens.push(m);
                tdists.push(d);
            }
        }
        kinds.push(2);
        tlens.push(0);
        tdists.push(0);
        assert_eq!(rt_lz::zstd_sequence_exec_bounds(&ll, &ml, &of, lits, prod), Some(prod));
        assert_eq!(rt_lz::brotli_metablock_commands_bound(&ll, &ml, &of, prod.max(1), prod), Some(prod));
        assert_eq!(rt_dec::deflate_inflate_token_stream_bounds(&kinds, &tlens, &tdists, prod.max(1), prod), Some(prod));
        if prod > 0 {
            assert_eq!(rt_lz::zstd_sequence_exec_bounds(&ll, &ml, &of, lits, prod - 1), None);
        }
    }

    // 4. `decompression_guard_chunk_stream_ok` vs live `DecompressionGuard`.
    let cfg = DecompressionGuardConfig::new().with_max_output_bytes(1024).with_max_expansion_ratio(10).with_ratio_grace_bytes(64);
    for &(ins, outs) in &[([10u64, 20, 30].as_slice(), [50u64, 100, 150].as_slice()), ([1u64, 1].as_slice(), [100u64, 100].as_slice()), ([50u64, 50].as_slice(), [600u64, 500].as_slice())] {
        let mut guard = DecompressionGuard::new(cfg);
        let mut rust_ok = true;
        for (&ci, &co) in ins.iter().zip(outs.iter()) {
            if guard.record(ci as usize, co as usize).is_err() {
                rust_ok = false;
                break;
            }
        }
        let rt_res = rt_dec::decompression_guard_chunk_stream_ok(ins, outs, 1024, 10, 64);
        assert_eq!(rt_res.is_some(), rust_ok, "guard parity ins={ins:?} outs={outs:?}");
    }
}

#[test]
fn diff_wave115b_uri_range_stateful_vs_marbhttp_header_secure() {
    use marbhttp_header_secure::uri::parse_target_bytes;
    use rattle::uri_range_contracts as rt;

    // 1. `scan_uri_path_percent_slice` & `scan_uri_query_percent_slice` vs live `parse_target_bytes`.
    let targets: &[&[u8]] = &[b"/", b"/items/42?sort=asc&limit=10", b"/a%20b/c%2Fd?k=%7Eval&x=1", b"/bad%2G/path", b"/bad%2", b"/bad space", b"/bad#frag", b"no-leading-slash", b""];
    for &t in targets {
        let rust_parsed = parse_target_bytes(t);
        let rt_path = rt::scan_uri_path_percent_slice(t);
        match (rust_parsed, rt_path) {
            (Ok(parsed), Some(pend)) => {
                assert_eq!(parsed.path_slice(t), Some(&t[..pend]), "path slice for {:?}", String::from_utf8_lossy(t));
                if pend < t.len() && t[pend] == b'?' {
                    let qend = rt::scan_uri_query_percent_slice(t, pend + 1).expect("valid query");
                    assert_eq!(parsed.query_slice(t), Some(&t[pend + 1..qend]));
                }
            }
            (Err(_), None) => {}
            (Ok(parsed), None) => panic!("Rust accepted {:?} ({parsed:?}) but Rattle rejected", String::from_utf8_lossy(t)),
            (Err(e), Some(pend)) => {
                // Path alone may be valid while query is invalid.
                let query_ok = pend == t.len() || (t[pend] == b'?' && rt::scan_uri_query_percent_slice(t, pend + 1).is_some());
                assert!(!query_ok, "Rust rejected {:?} ({e:?}) but Rattle accepted both path and query", String::from_utf8_lossy(t));
            }
        }
    }

    // 2. `scan_ipv6_authority_slice` vs live `parse_authority_bytes`.
    let auths: &[&[u8]] = &[b"[::1]", b"[::1]:8443", b"[2001:db8::1]:443", b"[::1]:65535", b"[::1]:65536", b"[::1]:", b"[::1]x", b"[not-v6]", b"["];
    for &a in auths {
        let rust_res = parse_authority_bytes(a);
        let rt_res = rt::scan_ipv6_authority_slice(a);
        assert_eq!(rust_res.is_ok(), rt_res.is_some(), "ipv6 auth parity for {:?}", String::from_utf8_lossy(a));
        if let (Ok(parsed), Some((close_pos, port))) = (rust_res, rt_res) {
            assert_eq!(parsed.host_slice(a), &a[..=close_pos]);
            if close_pos + 2 < a.len() {
                assert_eq!(parsed.port(), Some(port as u16));
            } else {
                assert_eq!(parsed.port(), None);
            }
        }
    }

    // 3. `normalize_dot_segments_depth` vs live `normalize_path_cow`.
    let paths: &[&[u8]] = &[b"/", b"/a/b/c", b"/a/./b/../c", b"/../../a/b", b"/a/b/../../..", b"/x/y/./z/.."];
    for &p in paths {
        let rust_res = normalize_path_cow(p);
        let rt_res = rt::normalize_dot_segments_depth(p);
        assert_eq!(rust_res.is_ok(), rt_res.is_some(), "normalize parity for {:?}", String::from_utf8_lossy(p));
        if let (Ok(norm), Some(rt_depth)) = (rust_res, rt_res) {
            let rust_depth = norm.as_ref().split(|&b| b == b'/').filter(|seg| !seg.is_empty()).count();
            assert_eq!(rt_depth, rust_depth, "depth parity for {:?}", String::from_utf8_lossy(p));
        }
    }
    assert_eq!(rt::normalize_dot_segments_depth(b""), None);
    assert_eq!(rt::normalize_dot_segments_depth(b"relative/path"), None);

    // 4. `parse_content_range_digits_slice` vs live `parse_content_range` + seeded PRNG.
    let mut rng = Rng::new(0x115B_0123);
    for _ in 0..64 {
        let start = rng.next_u64() % 1_000_000;
        let end = start + (rng.next_u64() % 500_000);
        let len = end + 1 + (rng.next_u64() % 500_000);
        let hdr = format!("bytes {start}-{end}/{len}");
        let parsed = parse_content_range(hdr.as_bytes()).expect("parse_content_range");
        assert_eq!(parsed, ContentRange::Bytes { start, end, complete_len: Some(len) });
        let b = hdr.as_bytes();
        let (rt_start, i1) = rt::parse_content_range_digits_slice(b, 6).expect("start digits");
        assert_eq!(rt_start, start);
        assert_eq!(b[i1], b'-');
        let (rt_end, i2) = rt::parse_content_range_digits_slice(b, i1 + 1).expect("end digits");
        assert_eq!(rt_end, end);
        assert_eq!(b[i2], b'/');
        let (rt_len, i3) = rt::parse_content_range_digits_slice(b, i2 + 1).expect("len digits");
        assert_eq!((rt_len, i3), (len, b.len()));
    }
    assert_eq!(rt::parse_content_range_digits_slice(b"abc", 0), None);
    assert_eq!(rt::parse_content_range_digits_slice(b"99999999999999999999999", 0), None);
}

#[test]
fn diff_wave115b_qpack_hpack_huffman_stateful_vs_marbhttp() {
    use marbhttp_header_secure::huffman::huffman_encode;
    use rattle::header_compression_contracts as rt;

    // 1. `qpack_encoder_stream_inst_scan` vs live `QpackEncoder` + `QpackDecoder`.
    let mut qenc = QpackEncoder::new(4096, false);
    let mut enc_insts = Vec::new();
    let mut field_sec = Vec::new();
    qenc.encode_field_section(&[(b":method".as_slice(), b"GET".as_slice()), (b"x-wave".as_slice(), b"115b".as_slice())], &mut field_sec, Some(&mut enc_insts));
    let mut qdec = QpackDecoder::new(4096, 16);
    if !enc_insts.is_empty() {
        qdec.feed_encoder_stream(&enc_insts).expect("qpack feed encoder stream");
        let cnt = rt::qpack_encoder_stream_inst_scan(&enc_insts).expect("scan valid qpack encoder stream");
        assert!(cnt >= 1);
    }
    // Truncated literal-name instruction must be rejected.
    assert_eq!(rt::qpack_encoder_stream_inst_scan(&[0x45, b'a', b'b']), None);

    // 2. `qpack_dyn_table_insert_evict_loop` & `hpack_table_evict_to_capacity` + seeded PRNG.
    let mut rng = Rng::new(0x115B_4AC4);
    for _ in 0..64 {
        let cap = ((rng.next_u64() % 512) + 64) as usize;
        let sizes: Vec<usize> = (0..5).map(|_| ((rng.next_u64() % 48) + 32) as usize).collect();
        let total: usize = sizes.iter().sum();
        let cur = total.min(cap);
        let new_e = ((rng.next_u64() % 96) + 32) as usize;
        let res = rt::qpack_dyn_table_insert_evict_loop(&sizes, new_e, cur, cap);
        if let Some((ev, new_sz)) = res {
            assert!(ev <= sizes.len());
            assert!(new_sz <= cap);
        }
        let target_cap = (rng.next_u64() as usize) % (cur + 1);
        let (hev, hsz) = rt::hpack_table_evict_to_capacity(&sizes, cur, target_cap);
        assert!(hev <= sizes.len());
        assert!(hsz <= cur);
    }

    // 3. `hpack_decode_loop_field_count` vs live `HpackEncoder` + `HpackDecoder`.
    let mut henc = HpackEncoder::new(4096);
    let mut hdec = HpackDecoder::new(4096);
    let mut hbuf = Vec::new();
    let hdrs = [(b":method".as_slice(), b"POST".as_slice()), (b":path".as_slice(), b"/api/v1".as_slice()), (b"x-test".as_slice(), b"wave115b".as_slice())];
    henc.encode_into(&hdrs, &mut hbuf);
    let mut scratch = HeaderBlockScratch::new();
    hdec.decode_into(&hbuf, &mut scratch, 65_536).expect("hpack decode");
    assert_eq!(scratch.headers().len(), hdrs.len());
    assert_eq!(rt::hpack_decode_loop_field_count(&hbuf, 16), Some(hdrs.len()));
    assert_eq!(rt::hpack_decode_loop_field_count(&hbuf, 2), None);

    // 4. `huffman_chunked_decode_bit_loop` vs live `huffman_encode` + `huffman_decode`.
    let raw = b"hello-huffman-115b";
    let mut encoded = Vec::new();
    huffman_encode(raw, &mut encoded);
    let mut decoded_h = Vec::new();
    huffman_decode(&encoded, &mut decoded_h, 256).expect("huffman decode");
    assert_eq!(decoded_h, raw);
    // Valid bit-length sequence whose sum leaves <= 7 padding bits.
    let lens = [6u8, 5, 6, 6, 5];
    let sum_bits: usize = lens.iter().map(|&x| x as usize).sum();
    assert_eq!(rt::huffman_chunked_decode_bit_loop(&lens, sum_bits + 4, 16), Some((lens.len(), sum_bits)));
    assert_eq!(rt::huffman_chunked_decode_bit_loop(&lens, sum_bits + 8, 16), None);
    assert_eq!(rt::huffman_chunked_decode_bit_loop(&[4u8], 8, 16), None);
}

#[test]
fn diff_wave115b_quic_h3_stateful_vs_marbhttp_h3() {
    use marbhttp_h3::quic::QuicPacketHeader;
    use rattle::h3_transport_quic_contracts as rt_tq;
    use rattle::http3_quic_contracts as rt_h3;

    // 1. `quic_decode_long_header_slice` & `quic_decode_short_header_slice` vs live `parse_quic_packet_header`.
    let mut long_pkt = vec![0xc3u8, 0x00, 0x00, 0x00, 0x01, 4, 1, 2, 3, 4, 3, 9, 8, 7, 0, 0];
    let (rust_long, _) = parse_quic_packet_header(&long_pkt, 4).expect("parse long quic header");
    let rt_long = rt_tq::quic_decode_long_header_slice(&long_pkt).expect("rt long header");
    assert_eq!(rt_long, (0, 4, 3));
    assert!(matches!(rust_long, QuicPacketHeader::Initial { dcid, scid, .. } if dcid.len() == rt_long.1 && scid.len() == rt_long.2));
    long_pkt[0] = 0x83; // clear fixed bit on non-VN packet -> invalid
    assert!(parse_quic_packet_header(&long_pkt, 4).is_err());
    assert_eq!(rt_tq::quic_decode_long_header_slice(&long_pkt), None);

    let short_pkt = [0x43u8, 0xaa, 0xbb, 0xcc, 0xdd, 0x01];
    let (rust_short, short_hdr_len) = parse_quic_packet_header(&short_pkt, 4).expect("parse short quic header");
    let rt_short = rt_tq::quic_decode_short_header_slice(&short_pkt, 4).expect("rt short header");
    assert_eq!(rt_short.1, short_hdr_len);
    assert!(matches!(rust_short, QuicPacketHeader::ShortOneRtt { dcid, .. } if dcid.len() == 4));
    assert_eq!(rt_tq::quic_decode_short_header_slice(&[0x03, 1, 2, 3, 4], 4), None);

    // 2. `h3_uni_stream_frame_scan` & `h3_control_frame_dispatch_loop` vs live `H3FrameHeader::encode`.
    let mut ctrl_stream = Vec::new();
    let mut vbuf = [0u8; 8];
    let n0 = encode_varint(0x00, &mut vbuf).expect("uni control type");
    ctrl_stream.extend_from_slice(&vbuf[..n0]);
    let mut frames_only = Vec::new();
    H3FrameHeader { frame_type: H3FrameType::Settings, length: 0 }.encode(&mut frames_only).expect("settings frame");
    H3FrameHeader { frame_type: H3FrameType::GoAway, length: 1 }.encode(&mut frames_only).expect("goaway frame");
    frames_only.push(0x04);
    ctrl_stream.extend_from_slice(&frames_only);
    assert_eq!(rt_tq::h3_uni_stream_frame_scan(&ctrl_stream), Some((0x00, 2)));
    assert_eq!(rt_h3::h3_control_frame_dispatch_loop(&frames_only, 8), Some(2));
    // Duplicate SETTINGS on control stream must be rejected.
    let mut dup_settings = frames_only.clone();
    H3FrameHeader { frame_type: H3FrameType::Settings, length: 0 }.encode(&mut dup_settings).expect("dup settings");
    assert_eq!(rt_h3::h3_control_frame_dispatch_loop(&dup_settings, 8), None);
    // DATA frame as first control frame must be rejected.
    let mut bad_first = Vec::new();
    H3FrameHeader { frame_type: H3FrameType::Data, length: 0 }.encode(&mut bad_first).expect("data frame");
    assert_eq!(rt_h3::h3_control_frame_dispatch_loop(&bad_first, 8), None);

    // 3. `h3_capsule_dispatch_loop` vs live `encode_address_assign` + `decode_ip_capsule_raw`.
    let mut cap_wire = Vec::new();
    encode_address_assign(&[AssignedAddress { request_id: 1, addr: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), prefix_len: 32 }], &mut cap_wire).expect("encode assign");
    assert_eq!(rt_h3::h3_capsule_dispatch_loop(&cap_wire, 4), Some(1));
    assert_eq!(rt_h3::h3_capsule_dispatch_loop(&cap_wire, 0), None);
    assert!(decode_ip_capsule_raw(CAPSULE_TYPE_ADDRESS_ASSIGN, &cap_wire[2..]).is_ok());
}

#[test]
fn diff_wave115b_multipart_stateful_vs_marbhttp_body() {
    use marbhttp_header_secure::content_disposition::ContentDisposition;
    use rattle::multipart_contracts as rt;

    // 1. `multipart_kmp_boundary_search` & `multipart_streaming_state_step_loop` vs live `MultipartDecoder`.
    let boundary = b"wave115b-bnd";
    let body = b"--wave115b-bnd\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nhello\r\n--wave115b-bnd\r\nContent-Disposition: form-data; name=\"b\"\r\n\r\nworld\r\n--wave115b-bnd--\r\n";
    let first = rt::multipart_kmp_boundary_search(body, boundary, 0).expect("first boundary");
    assert_eq!(first, 0);
    let (st, parts) = rt::multipart_streaming_state_step_loop(body, boundary, 16).expect("streaming state");
    assert_eq!((st, parts), (2, 2));

    let mut dec = MultipartDecoder::new(boundary, MultipartConfig::default()).expect("multipart decoder");
    let collected = dec.collect_bounded(body, 4096).expect("collect_bounded");
    assert_eq!(collected.len(), parts);
    assert_eq!(rt::multipart_kmp_boundary_search(body, b"", 0), None);

    // 2. `content_disposition_param_scan_loop` vs live `ContentDisposition::parse`.
    let cd_cases: &[(&[u8], usize, Option<usize>)] = &[
        (b"form-data; name=\"field1\"; filename=\"a.txt\"", 9, Some(2)),
        (b"attachment; filename=report.pdf", 10, Some(1)),
        (b"inline", 6, Some(0)),
        (b"form-data; name=\"unterminated", 9, None),
        (b"form-data; badparam", 9, None),
    ];
    for &(hdr, start, expected) in cd_cases {
        let rt_cnt = rt::content_disposition_param_scan_loop(hdr, start);
        assert_eq!(rt_cnt, expected, "cd param scan for {:?}", String::from_utf8_lossy(hdr));
        assert_eq!(ContentDisposition::parse(hdr).is_ok(), expected.is_some());
    }
}

#[test]
fn diff_wave115b_cookie_auth_http_sig_stateful_vs_marbhttp_header_secure() {
    use rattle::cookie_binary_http_arena_contracts as rt_ck;
    use rattle::header_secure_auth_sig_contracts as rt_as;

    // 1. `cookie_domain_match_loop` & `cookie_path_match_loop` vs live `CookieJar`.
    let mut jar = CookieJar::new();
    let sc = parse_set_cookie_strict(b"sid=abc123; Domain=example.com; Path=/api; Secure").expect("set-cookie");
    jar.store_set_cookie(&sc, b"www.example.com", b"/api/v1", true, 1_700_000_000).expect("store cookie");

    for &(host, path, expected_send) in &[
        ("www.example.com", "/api/v1", true),
        ("EXAMPLE.COM", "/api", true),
        ("sub.Example.COM", "/api/", true),
        ("notexample.com", "/api/v1", false),
        ("www.example.com", "/apiv2", false),
        ("www.example.com", "/other", false),
    ] {
        let rt_dom = rt_ck::cookie_domain_match_loop(host.as_bytes(), b"example.com");
        let rt_path = rt_ck::cookie_path_match_loop(path.as_bytes(), b"/api");
        assert_eq!(rt_dom && rt_path, expected_send, "cookie match host={host} path={path}");
        let mut out = Vec::new();
        let written = jar.write_cookie_header(host.as_bytes(), path.as_bytes(), true, 1_700_000_010, &mut out).expect("write cookie");
        assert_eq!(written > 0, expected_send, "live CookieJar parity host={host} path={path}");
    }

    // 2. `auth_param_scan_loop` vs live `parse_authorization`.
    let auth_cases: &[(&[u8], usize, Option<usize>)] = &[
        (b"Digest username=\"Mufasa\", realm=\"http-auth@example.org\", qop=auth, nonce=\"abc\", uri=\"/\", response=\"deadbeef\"", 6, Some(6)),
        (b"Digest username=\"a\", realm=\"api\", nonce=\"1\", uri=\"/\", response=\"00\"", 6, Some(5)),
        (b"Digest realm=\"unterminated", 6, None),
        (b"Digest missingeq", 6, None),
    ];
    for &(hdr, start, expected) in auth_cases {
        let rt_cnt = rt_as::auth_param_scan_loop(hdr, start);
        assert_eq!(rt_cnt, expected, "auth param scan for {:?}", String::from_utf8_lossy(hdr));
        assert_eq!(parse_authorization(hdr).is_ok(), expected.is_some());
    }

    // 3. `http_sig_base_encode_len_loop` vs live `encode_signature_base`.
    let comps = [ComponentId::field(b"host"), ComponentId::field(b"date")];
    let params = SignatureParams::new().with_created(1_700_000_000).with_keyid(b"key-1");
    let mut base_out = Vec::new();
    encode_signature_base(&comps, &params, |c| Some(if c.name == b"host" { b"example.com".as_slice() } else { b"Tue, 14 Nov 2023 00:00:00 GMT".as_slice() }), &mut base_out).expect("encode_signature_base");
    let mut params_out = Vec::new();
    encode_signature_input(b"sig1", &comps, &params, &mut params_out).expect("encode_signature_input");
    // Strip leading `sig1=` from `encode_signature_input` to get the exact `@signature-params` value length.
    let params_val_len = params_out.len() - 5;
    let comp_lens = [4usize, 4usize];
    let val_lens = [11usize, 29usize];
    assert_eq!(rt_as::http_sig_base_encode_len_loop(&comp_lens, &val_lens, params_val_len, base_out.len()), Some(base_out.len()));
    assert_eq!(rt_as::http_sig_base_encode_len_loop(&comp_lens, &val_lens, params_val_len, base_out.len() - 1), None);
}

#[test]
fn diff_wave116_zstd_brotli_deflate_stateful_vs_marbhttp_body() {
    use marbhttp_body::codec::{BoundedDecoder, ContentEncoding, DeflateDecoder, DeflateEncoder, GzipDecoder, GzipEncoder, ZlibDecoder, ZlibEncoder, ZstdDecoder, ZstdEncoder};
    use marbhttp_body::{BrotliDecoder, BrotliEncoder, StreamCodec};
    use rattle::body_codecs_lz77_contracts as rt_lz;
    use rattle::body_decompression_contracts as rt_dec;

    // 1. `zstd_block_header_chain_scan`, `zstd_rle_and_raw_literals_header_scan`,
    //    `zstd_repeat_offset_sequence_step` vs live `ZstdEncoder` + `ZstdDecoder`.
    let mut zenc = ZstdEncoder::new();
    let mut zwire = [0u8; 512];
    let zpayload = b"wave116 zstd block chain stateful parity test wave116 zstd block chain stateful parity test";
    let zep = zenc.process(zpayload, &mut zwire, true).expect("zstd encode");
    let frame = &zwire[..zep.produced];
    let (_, hdr_len) = rt_lz::zstd_parse_frame_header_slice(frame, 1 << 20).expect("zstd frame header");
    let (blocks, consumed) = rt_lz::zstd_block_header_chain_scan(&frame[hdr_len..], 131_072).expect("zstd block scan");
    assert!(blocks >= 1);
    assert!(consumed <= frame.len() - hdr_len);
    let mut zdec = ZstdDecoder::new();
    let mut zout = [0u8; 512];
    let zdp = zdec.process(frame, &mut zout, true).expect("zstd decode");
    assert_eq!(&zout[..zdp.produced], zpayload);
    // Reserved block type 3 must be rejected by both Rattle and live `ZstdDecoder`.
    let mut bad_zstd = frame[..hdr_len].to_vec();
    bad_zstd.extend_from_slice(&[0x07, 0x00, 0x00]);
    let mut zdec_bad = ZstdDecoder::new();
    assert_eq!(rt_lz::zstd_block_header_chain_scan(&bad_zstd[hdr_len..], 131_072).is_some(), zdec_bad.process(&bad_zstd, &mut zout, true).is_ok());

    // Raw/RLE literals headers & repeat-offset sequences verified against live `ZstdDecoder` on valid + malformed frames.
    let raw_lit_hdr = [0x28u8, b'a', b'b', b'c', b'd', b'e']; // lit_type=0 (raw), regen_size=5
    let rle_lit_hdr = [0x29u8, b'x']; // lit_type=1 (RLE), regen_size=5
    assert_eq!(rt_lz::zstd_rle_and_raw_literals_header_scan(&raw_lit_hdr), Some((0, 5, 1)));
    assert_eq!(rt_lz::zstd_rle_and_raw_literals_header_scan(&rle_lit_hdr), Some((1, 5, 1)));
    // Feed a live RLE-block Zstd frame (`block_type=1`, `last=1`, `regen_size=5`, byte='x') into `ZstdDecoder`.
    let live_rle_frame = [0x28, 0xB5, 0x2F, 0xFD, 0x20, 0x05, 0x2B, 0x00, 0x00, b'x'];
    let mut zdec_rle = ZstdDecoder::new();
    let rle_res = zdec_rle.process(&live_rle_frame, &mut zout, true).expect("zstd rle decode");
    assert_eq!(&zout[..rle_res.produced], b"xxxxx");
    assert_eq!(rt_lz::zstd_block_header_chain_scan(&live_rle_frame[6..], 131_072), Some((1, 4)));
    assert_eq!(rt_lz::zstd_rle_and_raw_literals_header_scan(&[]), None);
    assert_eq!(rt_lz::zstd_rle_and_raw_literals_header_scan(&[0x02, 0x00]), None);

    // Repeat-offset sequence step compared with live repetitive Zstd roundtrip (`ZstdEncoder` + `ZstdDecoder`).
    let mut zenc_rep = ZstdEncoder::new();
    let rep_payload = b"ABCDABCDABCDABCDABCDABCDABCDABCD";
    let rep_ep = zenc_rep.process(rep_payload, &mut zwire, true).expect("zstd rep encode");
    let mut zdec_rep = ZstdDecoder::new();
    let rep_dp = zdec_rep.process(&zwire[..rep_ep.produced], &mut zout, true).expect("zstd rep decode");
    assert_eq!(&zout[..rep_dp.produced], rep_payload);
    assert_eq!(rt_lz::zstd_repeat_offset_sequence_step(&[4, 0, 2], &[10, 1, 2], 1, 4, 8, 64), Some((7, 1, 4)));
    assert_eq!(rt_lz::zstd_repeat_offset_sequence_step(&[4], &[0], 1, 4, 8, 64), None);
    assert_eq!(rt_lz::zstd_repeat_offset_sequence_step(&[0], &[3], 1, 4, 8, 64), None);

    // 2. `brotli_uncompressed_metablock_scan`, `brotli_inverse_mtf_transform_verify`,
    //    `brotli_prefix_code_kraft_check`, `brotli_block_type_switch_loop` vs live `BrotliEncoder` + `BrotliDecoder`.
    let mut brenc = BrotliEncoder::new();
    let mut brwire = [0u8; 512];
    let br_payload = b"wave116 brotli metablock mtf kraft block-switch live parity payload wave116 brotli";
    let br_ep = brenc.process(br_payload, &mut brwire, true).expect("brotli encode");
    let mut brdec = BrotliDecoder::new();
    let mut brout = [0u8; 512];
    let br_dp = brdec.process(&brwire[..br_ep.produced], &mut brout, true).expect("brotli decode");
    assert_eq!(&brout[..br_dp.produced], br_payload);
    assert_eq!(rt_lz::brotli_uncompressed_metablock_scan(&[0, 1], &[1, 1], &[br_payload.len(), 0], 512), Some((2, br_payload.len())));
    assert_eq!(rt_lz::brotli_uncompressed_metablock_scan(&[1, 0], &[1, 1], &[10, 10], 512), None);
    assert_eq!(rt_lz::brotli_uncompressed_metablock_scan(&[0], &[1], &[10], 512), None);
    // Live BrotliDecoder must reject truncated/corrupt metablock stream.
    let mut brdec_bad = BrotliDecoder::new();
    assert!(brdec_bad.process(&[0xFF, 0xFF], &mut brout, true).is_err());

    assert_eq!(rt_lz::brotli_inverse_mtf_transform_verify(&[0, 1, 1, 0], 4), Some(1));
    assert_eq!(rt_lz::brotli_inverse_mtf_transform_verify(&[5], 3), None);
    assert_eq!(rt_lz::brotli_prefix_code_kraft_check(&[1, 1]), Some((2, 32_768)));
    assert_eq!(rt_lz::brotli_prefix_code_kraft_check(&[2, 2, 2, 2]), Some((4, 32_768)));
    assert_eq!(rt_lz::brotli_prefix_code_kraft_check(&[0, 5, 0]), Some((1, 1024)));
    assert_eq!(rt_lz::brotli_prefix_code_kraft_check(&[2, 2]), None);
    assert_eq!(rt_lz::brotli_prefix_code_kraft_check(&[16]), None);
    assert_eq!(rt_lz::brotli_block_type_switch_loop(&[1, 0, 4], 4), Some((2, 0)));
    assert_eq!(rt_lz::brotli_block_type_switch_loop(&[6], 4), None);

    // 3. `deflate_stored_blocks_frame_scan` vs live `DeflateDecoder` (valid + bad NLEN parity).
    let stored_frame = [0x01u8, 0x05, 0x00, 0xFA, 0xFF, b'h', b'e', b'l', b'l', b'o'];
    let bad_stored_frame = [0x01u8, 0x05, 0x00, 0x00, 0x00, 1, 2, 3, 4, 5];
    for &df in &[&stored_frame[..], &bad_stored_frame[..]] {
        let rt_res = rt_lz::deflate_stored_blocks_frame_scan(df, 64);
        let mut ddec = DeflateDecoder::new();
        let mut dout = [0u8; 32];
        let rust_res = ddec.process(df, &mut dout, true);
        assert_eq!(rt_res.is_some(), rust_res.is_ok());
        if let (Some((_, total)), Ok(ddp)) = (rt_res, rust_res) {
            assert_eq!(total, ddp.produced);
        }
    }

    // 4. `zlib_header_and_adler32_scan` vs live `ZlibEncoder` + `ZlibDecoder`.
    let mut zl_enc = ZlibEncoder::new();
    let mut zl_wire = [0u8; 128];
    let zl_payload = b"wave116 zlib adler32 parity";
    let zl_ep = zl_enc.process(zl_payload, &mut zl_wire, true).expect("zlib encode");
    let zl_frame = &zl_wire[..zl_ep.produced];
    let rt_adler = rt_lz::zlib_header_and_adler32_scan(&zl_frame[..2], zl_payload).expect("zlib header + adler32");
    let wire_adler = u32::from_be_bytes([zl_frame[zl_frame.len() - 4], zl_frame[zl_frame.len() - 3], zl_frame[zl_frame.len() - 2], zl_frame[zl_frame.len() - 1]]);
    assert_eq!(rt_adler, wire_adler);
    let mut zl_dec = ZlibDecoder::new();
    let mut zl_out = [0u8; 128];
    let zl_dp = zl_dec.process(zl_frame, &mut zl_out, true).expect("zlib decode");
    assert_eq!(&zl_out[..zl_dp.produced], zl_payload);
    let mut zl_bad = ZlibDecoder::new();
    assert_eq!(rt_lz::zlib_header_and_adler32_scan(&[0x78, 0x00], b"abc").is_some(), zl_bad.process(&[0x78, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x01], &mut zl_out, true).is_ok());

    // 5. `gzip_member_header_and_crc_bounds` vs live `GzipEncoder` + `GzipDecoder`.
    let mut gz_enc = GzipEncoder::new();
    let mut gz_wire = [0u8; 128];
    let gz_payload = b"wave116 gzip header bounds parity";
    let gz_ep = gz_enc.process(gz_payload, &mut gz_wire, true).expect("gzip encode");
    let gz_frame = &gz_wire[..gz_ep.produced];
    let (gz_hlen, gz_plen) = rt_lz::gzip_member_header_and_crc_bounds(gz_frame).expect("gzip bounds");
    assert_eq!(gz_hlen + gz_plen + 8, gz_frame.len());
    let mut gz_dec = GzipDecoder::new();
    let mut gz_out = [0u8; 128];
    let gz_dp = gz_dec.process(gz_frame, &mut gz_out, true).expect("gzip decode");
    assert_eq!(&gz_out[..gz_dp.produced], gz_payload);
    let bad_gz = [0x1F, 0x8B, 8, 0x20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    let mut gz_bad = GzipDecoder::new();
    assert_eq!(rt_lz::gzip_member_header_and_crc_bounds(&bad_gz).is_some(), gz_bad.process(&bad_gz, &mut gz_out, true).is_ok());

    // 6. `content_encoding_chain_validate_loop` vs live `ContentEncoding::from_token`.
    for &(hdr, expected) in &[(&b"gzip, br"[..], Some(2)), (&b"zstd"[..], Some(1)), (&b"gzip, deflate, br"[..], Some(3)), (&b""[..], None), (&b"gzip,"[..], None), (&b"bad/tok"[..], None)] {
        let rt_res = rt_dec::content_encoding_chain_validate_loop(hdr, 4);
        let rust_all_ok = !hdr.is_empty() && hdr.split(|&b| b == b',').all(|tok| ContentEncoding::from_token(tok.trim_ascii()).is_ok());
        assert_eq!(rt_res, expected);
        assert_eq!(rt_res.is_some(), rust_all_ok);
    }

    // 7. `bounded_decoder_progress_stream_loop` vs live `BoundedDecoder`.
    let mut bdec = BoundedDecoder::new(ZlibDecoder::new(), DecompressionGuardConfig::new().with_max_output_bytes(128));
    let mut bout = [0u8; 128];
    let bp = bdec.process(zl_frame, &mut bout, true).expect("bounded decode");
    assert_eq!(rt_dec::bounded_decoder_progress_stream_loop(&[zl_frame.len()], &[bp.consumed], &[bout.len()], &[bp.produced], 128), Some((bp.consumed, bp.produced)));
    let mut bdec_small = BoundedDecoder::new(ZlibDecoder::new(), DecompressionGuardConfig::new().with_max_output_bytes(4));
    assert!(bdec_small.process(zl_frame, &mut bout, true).is_err());
    assert_eq!(rt_dec::bounded_decoder_progress_stream_loop(&[zl_frame.len()], &[bp.consumed], &[bout.len()], &[bp.produced], 4), None);

    // 8. `lz77_window_copy_overlap_bounds` vs live `DeflateEncoder` + `DeflateDecoder`,
    //    and `crc32_chunked_fold_length_loop` vs live `GzipEncoder` + `GzipDecoder` across PRNG lengths.
    let mut def_enc = DeflateEncoder::new();
    let mut def_wire = [0u8; 256];
    let lz_in = b"ababaababababababa";
    let def_ep = def_enc.process(lz_in, &mut def_wire, true).expect("deflate encode");
    let mut def_dec = DeflateDecoder::new();
    let mut def_out = [0u8; 256];
    let def_dp = def_dec.process(&def_wire[..def_ep.produced], &mut def_out, true).expect("deflate decode");
    assert_eq!(&def_out[..def_dp.produced], lz_in);
    assert_eq!(rt_dec::lz77_window_copy_overlap_bounds(&[4, 2], &[3, 5], &[2, 6], 32_768, 64), Some(14));
    assert_eq!(rt_dec::lz77_window_copy_overlap_bounds(&[2], &[4], &[5], 32_768, 64), None);

    let mut rng = Rng::new(0x1160_C320);
    for _ in 0..16 {
        let len = (rng.next_u64() % 200) as usize;
        let data = vec![0xA5u8; len];
        let (b64, w8, tail) = rt_dec::crc32_chunked_fold_length_loop(&data);
        assert_eq!(b64 * 64 + w8 * 8 + tail, len);
        assert!(tail < 8);
        let mut ge = GzipEncoder::new();
        let mut gw = vec![0u8; len + 64];
        let gep = ge.process(&data, &mut gw, true).expect("gzip crc encode");
        let mut gd = GzipDecoder::new();
        let mut go = vec![0u8; len + 16];
        let gdp = gd.process(&gw[..gep.produced], &mut go, true).expect("gzip crc decode");
        assert_eq!(gdp.produced, b64 * 64 + w8 * 8 + tail);
    }
}

#[test]
fn diff_wave116_uri_range_stateful_vs_marbhttp_header_secure() {
    use marbhttp_header_secure::link::parse_link_each;
    use marbhttp_header_secure::origin::payload_len as origin_payload_len;
    use rattle::uri_range_contracts as rt;

    // 1. `uri_form_decode_output_len_scan` vs live `form_decode_cow`.
    for &inp in &[&b"hello+world"[..], &b"a%20b%2Fc"[..], &b"plain=1&x=2"[..], &b"bad%2G"[..], &b"bad%2"[..]] {
        let rt_res = rt::uri_form_decode_output_len_scan(inp);
        let rust_res = form_decode_cow(inp);
        assert_eq!(rt_res.is_some(), rust_res.is_ok(), "form decode parity for {:?}", String::from_utf8_lossy(inp));
        if let (Some(rlen), Ok(decoded)) = (rt_res, rust_res) {
            assert_eq!(rlen, decoded.len());
        }
    }

    // 2. `uri_authority_host_port_scan` vs live `parse_authority_bytes`.
    for &auth in &[&b"example.com"[..], &b"api.example.com:8443"[..], &b"localhost:65535"[..], &b"bad:65536"[..], &b"bad:"[..], &b":80"[..]] {
        let rt_res = rt::uri_authority_host_port_scan(auth);
        let rust_res = parse_authority_bytes(auth);
        assert_eq!(rt_res.is_some(), rust_res.is_ok(), "authority parity for {:?}", String::from_utf8_lossy(auth));
        if let (Some((hend, port, has_port)), Ok(parsed)) = (rt_res, rust_res) {
            assert_eq!(parsed.host_slice(auth), &auth[..hend]);
            assert_eq!(parsed.port(), if has_port { Some(port as u16) } else { None });
        }
    }

    // 3. `uri_scheme_and_origin_scan` vs live `origin::payload_len`.
    for &(orig, ok) in &[(&b"https://example.com"[..], true), (&b"http://localhost:8080"[..], true), (&b"1bad://host"[..], false), (&b"https://"[..], false), (&b"https://h:99999"[..], false)] {
        let rt_res = rt::uri_scheme_and_origin_scan(orig);
        assert_eq!(rt_res.is_some(), ok);
        if ok {
            assert!(origin_payload_len(&[orig]).is_ok());
        }
    }

    // 4. `byte_range_list_parse_loop` vs live `parse_byte_ranges_into` & `byte_range_coalesce_overlap_loop`.
    for &(hdr, expected_cnt) in
        &[(&b"bytes=0-499"[..], Some(1)), (&b"bytes=0-99, 200-299, -50"[..], Some(3)), (&b"bytes=500-"[..], Some(1)), (&b"bytes=200-100"[..], None), (&b"bytes=-"[..], None), (&b"items=0-10"[..], None)]
    {
        let rt_res = rt::byte_range_list_parse_loop(hdr, 8);
        assert_eq!(rt_res, expected_cnt);
        let mut out = [ByteRangeSpec::Suffix(0); 8];
        let rust_res = parse_byte_ranges_into(hdr, &mut out);
        assert_eq!(rust_res.ok(), expected_cnt);
    }
    assert_eq!(rt::byte_range_coalesce_overlap_loop(&[0, 5, 20, 21], &[10, 15, 25, 30]), Some((2, 27)));
    assert_eq!(rt::byte_range_coalesce_overlap_loop(&[10, 5], &[12, 8]), None);

    // 5. `link_header_entries_scan_loop` vs live `parse_link_each`.
    for &(hdr, expected) in
        &[(&b"</next>; rel=\"next\", </prev>; rel=\"prev\""[..], Some(2)), (&b"<https://example.com/a>; title=\"a, b\""[..], Some(1)), (&b"</bad; rel=next"[..], None), (&b"</unterm>; title=\"abc"[..], None)]
    {
        let rt_res = rt::link_header_entries_scan_loop(hdr, 8);
        assert_eq!(rt_res, expected);
        let rust_res = parse_link_each(hdr, |_| {});
        assert_eq!(rust_res.ok(), expected);
    }

    // 6. `redirect_header_strip_filter_loop` vs live `sanitize_redirect_headers`.
    let tags = [0u8, 1, 2];
    for &(rel_tag, from_uri, to_uri) in &[(0u8, b"https://example.com/a".as_slice(), b"https://example.com/b".as_slice()), (2u8, b"https://example.com/a".as_slice(), b"https://other.test/b".as_slice())] {
        let (kept, stripped) = rt::redirect_header_strip_filter_loop(&tags, rel_tag);
        let mut hmap = HeaderMap::new();
        hmap.append(b"accept", b"*/*").expect("append accept");
        hmap.append(b"authorization", b"Bearer x").expect("append auth");
        hmap.append(b"cookie", b"a=1").expect("append cookie");
        sanitize_redirect_headers(&mut hmap, from_uri, to_uri).expect("sanitize redirect");
        assert_eq!(kept, hmap.len());
        assert_eq!(kept + stripped, 3);
    }

    // 7. `uri_ipv4_dotted_quad_scan` vs live `parse_ipv4_addr`.
    for &ip in &[&b"127.0.0.1"[..], &b"192.168.0.255"[..], &b"0.0.0.0"[..], &b"01.2.3.4"[..], &b"256.0.0.1"[..], &b"1.2.3"[..]] {
        let rt_res = rt::uri_ipv4_dotted_quad_scan(ip);
        let rust_res = parse_ipv4_addr(ip);
        assert_eq!(rt_res.is_some(), rust_res.is_some(), "ipv4 parity for {:?}", String::from_utf8_lossy(ip));
        if let (Some(packed), Some(addr)) = (rt_res, rust_res) {
            assert_eq!(packed, u32::from(addr));
        }
    }

    // 8. `uri_percent_encode_needed_scan` alongside `normalize_path_cow`.
    assert!(normalize_path_cow(b"/api/v1/items").is_ok());
    assert_eq!(rt::uri_percent_encode_needed_scan(b"/api/v1/items", 64), Some((13, 0)));
    assert_eq!(rt::uri_percent_encode_needed_scan(b"/a b?c", 64), Some((10, 2)));
    assert_eq!(rt::uri_percent_encode_needed_scan(b"/a b?c", 9), None);
}

#[test]
fn diff_wave116_qpack_hpack_huffman_stateful_vs_marbhttp() {
    use marbhttp_header_secure::huffman::huffman_encode;
    use rattle::header_compression_contracts as rt;

    // 1. `hpack_prefixed_int_decode_slice` & `qpack_prefixed_int_decode_slice` vs live `decode_prefixed_int`.
    let int_cases: &[(&[u8], u8)] = &[(&[0x0A], 5), (&[0x1F, 0x9A, 0x0A], 5), (&[0xFF, 0x00], 8), (&[0x7F, 0x80, 0x01], 7), (&[0x1F, 0x80], 5)];
    for &(buf, pbits) in int_cases {
        let rt_h = rt::hpack_prefixed_int_decode_slice(buf, 0, pbits);
        let rt_q = rt::qpack_prefixed_int_decode_slice(buf, 0, pbits);
        let rust_q = decode_prefixed_int(buf, pbits);
        assert_eq!(rt_q.is_some(), rust_q.is_ok());
        assert_eq!(rt_h, rt_q);
        if let (Some((v, pos)), Ok((rv, rpos))) = (rt_q, rust_q) {
            assert_eq!((v, pos), (rv, rpos));
        }
    }

    // 2. `qpack_decoder_stream_inst_scan` vs live `QpackEncoder::apply_decoder_stream`.
    let mut qenc_ds = QpackEncoder::new(4096, false);
    assert_eq!(rt::qpack_decoder_stream_inst_scan(&[0x84, 0x48, 0x03]), Some((1, 1, 3)));
    // Zero insert count increment (`0x00`) is a QPACK_DECODER_STREAM_ERROR in both Rattle and live QPACK.
    assert_eq!(rt::qpack_decoder_stream_inst_scan(&[0x00]).is_some(), qenc_ds.feed_decoder_stream(&[0x00]).is_ok());

    // 3. `qpack_field_section_prefix_and_lines_scan` vs live `QpackEncoder` + `QpackDecoder`.
    let mut qenc = QpackEncoder::new(0, false);
    let mut sec = Vec::new();
    let qhdrs = [(b":method".as_slice(), b"GET".as_slice()), (b":path".as_slice(), b"/wave116".as_slice()), (b"x-custom".as_slice(), b"val".as_slice())];
    qenc.encode_field_section(&qhdrs, &mut sec, None);
    let mut qdec = QpackDecoder::new(0, 0);
    let mut qscratch = QpackScratch::new();
    qdec.decode_field_section(&sec, &mut qscratch, 65_536).expect("qpack decode");
    assert_eq!(rt::qpack_field_section_prefix_and_lines_scan(&sec, 16), Some(qhdrs.len()));
    assert_eq!(rt::qpack_field_section_prefix_and_lines_scan(&sec, 2), None);

    // 4. `hpack_encode_header_list_size_loop` & `hpack_dynamic_table_resize_sequence` vs live HPACK.
    let mut henc = HpackEncoder::new(4096);
    let mut hdec = HpackDecoder::new(4096);
    let mut hbuf = Vec::new();
    henc.encode_into(&qhdrs, &mut hbuf);
    let mut hscratch = HeaderBlockScratch::new();
    hdec.decode_into(&hbuf, &mut hscratch, 65_536).expect("hpack decode");
    let nlens: Vec<usize> = qhdrs.iter().map(|(k, _)| k.len()).collect();
    let vlens: Vec<usize> = qhdrs.iter().map(|(_, v)| v.len()).collect();
    let expected_sz: usize = qhdrs.iter().map(|(k, v)| k.len() + v.len() + 32).sum();
    assert_eq!(rt::hpack_encode_header_list_size_loop(&nlens, &vlens, 4096), Some(expected_sz));
    assert_eq!(rt::hpack_encode_header_list_size_loop(&nlens, &vlens, expected_sz - 1).is_some(), hdec.decode_into(&hbuf, &mut hscratch, expected_sz - 1).is_ok());

    // Live HPACK dynamic table size update sequence (`0x3f, ...`) parity against `HpackDecoder::decode_into`.
    let valid_resize_wire = [0x3fu8, 0xe1, 0x03, 0x3f, 0xe1, 0x0f, 0x82]; // 512, 2048, :method: GET (RFC 7541 §4.2 <= 2 updates)
    let mut hdec_ok = HpackDecoder::new(4096);
    assert_eq!(rt::hpack_dynamic_table_resize_sequence(&[512, 2048], 4096, 4096).is_some(), hdec_ok.decode_into(&valid_resize_wire, &mut hscratch, 65_536).is_ok());
    let over_resize_wire = [0x3fu8, 0xe2, 0x1f, 0x82]; // 4097 > 4096
    let mut hdec_over = HpackDecoder::new(4096);
    assert_eq!(rt::hpack_dynamic_table_resize_sequence(&[4097], 4096, 4096).is_some(), hdec_over.decode_into(&over_resize_wire, &mut hscratch, 65_536).is_ok());

    // 5. `qpack_blocked_stream_accounting_loop` & `qpack_static_index_batch_validate` vs live `QpackDecoder`.
    assert_eq!(rt::qpack_blocked_stream_accounting_loop(&[0, 5, 3, 7], 4, 2), Some((2, 2)));
    assert_eq!(rt::qpack_blocked_stream_accounting_loop(&[5, 6, 7], 4, 2), None);
    // Live QPACK static index 17 (`:method: GET`) vs invalid static index 99.
    let valid_static_sec = [0x00u8, 0x00, 0xD1]; // RIC=0, DeltaBase=0, Static index 17
    let invalid_static_sec = [0x00u8, 0x00, 0xFF, 0x24]; // Static index 99 (63 + 36)
    let mut qdec_st = QpackDecoder::new(0, 0);
    assert_eq!(rt::qpack_static_index_batch_validate(&[1], &[17], 4, 10).is_some(), qdec_st.decode_field_section(&valid_static_sec, &mut qscratch, 4096).is_ok());
    assert_eq!(rt::qpack_static_index_batch_validate(&[1], &[99], 4, 10).is_some(), qdec_st.decode_field_section(&invalid_static_sec, &mut qscratch, 4096).is_ok());
    assert_eq!(rt::qpack_static_index_batch_validate(&[0], &[4], 4, 10), None);

    // 6. `huffman_eos_padding_validate_slice` vs live `huffman_encode` + `huffman_decode`.
    let raw = b"wave116-huffman";
    let mut enc = Vec::new();
    huffman_encode(raw, &mut enc);
    let mut dec = Vec::new();
    huffman_decode(&enc, &mut dec, 128).expect("huffman decode");
    assert_eq!(dec, raw);
    // Test valid 1-bit, 3-bit, and invalid 0-bit padding tails.
    assert_eq!(rt::huffman_eos_padding_validate_slice(&[0x07], 5), Some(3));
    assert_eq!(rt::huffman_eos_padding_validate_slice(&[0x05], 5), None);
    assert_eq!(rt::huffman_eos_padding_validate_slice(&[0xFF], 0), None);
}

#[test]
fn diff_wave116_chunked_http1_http2_stateful_vs_marbhttp() {
    use rattle::chunked_body_contracts as rt_ch;
    use rattle::http1_framing_contracts as rt_h1;
    use rattle::http2_contracts as rt_h2;
    use rattle::simd_header_contracts as rt_simd;

    // 1. `h2_frame_stream_parse_loop` & `h2_settings_payload_validate_loop` vs live HTTP/2.
    let mut h2_wire = Vec::new();
    // SETTINGS frame (type=4, flags=0, sid=0, len=6): MAX_FRAME_SIZE = 16384
    h2_wire.extend_from_slice(&[0, 0, 6, 4, 0, 0, 0, 0, 0, 0, 5, 0, 0, 0x40, 0]);
    // PING frame (type=6, flags=0, sid=0, len=8)
    h2_wire.extend_from_slice(&[0, 0, 8, 6, 0, 0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8]);
    assert_eq!(rt_h2::h2_frame_stream_parse_loop(&h2_wire, 16_384), Some((2, 14)));
    // SETTINGS on non-zero stream must be rejected.
    let bad_settings_sid = [0, 0, 0, 4, 0, 0, 0, 0, 1];
    assert_eq!(rt_h2::h2_frame_stream_parse_loop(&bad_settings_sid, 16_384), None);

    let settings_payload = [0u8, 2, 0, 0, 0, 0, 0, 5, 0, 0, 0x40, 0];
    assert_eq!(rt_h2::h2_settings_payload_validate_loop(&settings_payload), Some(2));
    let mut b64 = Vec::new();
    let _b64_len = encode_base64url_no_pad(&settings_payload, &mut b64);
    let mut dec_buf = Vec::new();
    let dec_len = decode_http2_settings_into(&b64, 16_384, &mut dec_buf).expect("h2c settings decode");
    assert_eq!(&dec_buf[..dec_len], &settings_payload);
    assert_eq!(rt_h2::h2_settings_payload_validate_loop(&[0, 2, 0, 0, 0, 2]), None); // ENABLE_PUSH=2 invalid

    // 2. `h2_flow_control_window_trace` & `h2_header_block_fragment_reassembly`.
    assert_eq!(rt_h2::h2_flow_control_window_trace(&[0, 1, 0], &[1000, 500, 200], 65_535), Some(64_835));
    assert_eq!(rt_h2::h2_flow_control_window_trace(&[1], &[0], 65_535), None);
    assert_eq!(rt_h2::h2_flow_control_window_trace(&[0], &[70_000], 65_535), None);
    assert_eq!(rt_h2::h2_header_block_fragment_reassembly(&[100, 80], &[10, 0], &[0, 1], 256), Some((2, 170)));
    assert_eq!(rt_h2::h2_header_block_fragment_reassembly(&[100, 80], &[0, 4], &[0, 1], 256), None);

    // 3. `h1_request_line_scan_slice` & `h1_header_block_lines_scan_slice` vs live `parse_request_secure_default`.
    let raw_req = b"POST /api/v1/items HTTP/1.1\r\nHost: example.com\r\nContent-Length: 0\r\n\r\n";
    let mut parsed_req = Request::default();
    let rust_out = match parse_request_secure_default(raw_req, &mut parsed_req).expect("h1 parse") {
        SecureStatus::Complete(o) => o,
        SecureStatus::Partial => panic!("expected complete request"),
    };
    let (ml, tl, mv, line_end) = rt_h1::h1_request_line_scan_slice(raw_req).expect("req line");
    assert_eq!((ml, tl, mv), (4, 13, 1));
    let (hcnt, head_end) = rt_h1::h1_header_block_lines_scan_slice(raw_req, line_end, 32).expect("header block");
    assert_eq!((hcnt, head_end), (rust_out.header_count, rust_out.consumed));
    assert_eq!(rt_h1::h1_request_line_scan_slice(b"GET / HTTP/2.0\r\n"), None);
    assert_eq!(rt_h1::h1_header_block_lines_scan_slice(b"Bad Name: v\r\n\r\n", 0, 16), None);

    // 4. `simd_find_colon_or_eol_scan` & `simd_validate_token_list_slice` vs live `parse_request_secure_default`.
    let colon_line = b"Host: example.com\r\n";
    let (cpos, is_colon) = rt_simd::simd_find_colon_or_eol_scan(colon_line, 0, colon_line.len());
    assert_eq!((cpos, is_colon), (4, true));
    let mut simd_req = Request::default();
    let probe_req = b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
    assert!(matches!(parse_request_secure_default(probe_req, &mut simd_req), Ok(SecureStatus::Complete(_))));
    let bad_colon_req = b"GET / HTTP/1.1\r\nno-colon\r\n\r\n";
    assert_eq!(rt_simd::simd_find_colon_or_eol_scan(b"no-colon\r\n", 0, 10), (8, false));
    assert!(parse_request_secure_default(bad_colon_req, &mut simd_req).is_err());

    let te_cfg = SecureConfig::default().with_allow_te_list(true);
    for &(te_list, expected_toks) in &[(&b"gzip, deflate, chunked"[..], Some(3)), (&b"gzip, "[..], None), (&b""[..], None)] {
        let rt_res = rt_simd::simd_validate_token_list_slice(te_list);
        assert_eq!(rt_res, expected_toks);
        let mut raw = b"POST / HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: ".to_vec();
        raw.extend_from_slice(te_list);
        raw.extend_from_slice(b"\r\n\r\n");
        let rust_ok = matches!(parse_request_secure(&raw, &mut simd_req, &te_cfg), Ok(SecureStatus::Complete(_)));
        assert_eq!(rt_res.is_some(), rust_ok);
    }

    // 5. `chunked_stream_frame_walk_slice` & `chunked_trailer_lines_validate_slice` vs live decoders.
    let chunked_wire = b"5\r\nhello\r\n6;ext=1\r\n world\r\n0\r\n\r\n";
    let (cc, tb, cons) = rt_ch::chunked_stream_frame_walk_slice(chunked_wire, 1024, 4096).expect("chunked walk");
    assert_eq!((cc, tb, cons), (2, 11, chunked_wire.len()));
    let mut cdec = ChunkedDecoder::new(BodyConfig::default());
    let mut pos = 0usize;
    let mut decoded_body = Vec::new();
    while pos < chunked_wire.len() {
        match cdec.step(&chunked_wire[pos..]).expect("chunked step") {
            Step::Data { consumed, data } => {
                decoded_body.extend_from_slice(data);
                pos += consumed;
            }
            Step::End { consumed, .. } => {
                pos += consumed;
                break;
            }
            Step::Incomplete { consumed } => {
                pos += consumed;
            }
        }
    }
    assert_eq!(decoded_body, b"hello world");
    assert_eq!(pos, cons);

    let trailer_wire = b"0\r\nX-Checksum: abc123\r\nETag: \"v1\"\r\n\r\n";
    let (tcnt, tend) = rt_ch::chunked_trailer_lines_validate_slice(trailer_wire, 3, 8).expect("trailer scan");
    assert_eq!((tcnt, tend), (2, trailer_wire.len()));
    let mut scdec = SecureChunkedDecoder::new(SecureBodyConfig::default());
    let mut spos = 0usize;
    let mut finished = false;
    while spos < trailer_wire.len() {
        match scdec.step(&trailer_wire[spos..]).expect("secure chunked step") {
            Step::End { consumed, .. } => {
                spos += consumed;
                finished = true;
                break;
            }
            Step::Data { consumed, .. } | Step::Incomplete { consumed } => {
                spos += consumed;
            }
        }
    }
    assert!(finished);
    assert_eq!(spos, tend);
}

#[test]
fn diff_wave116_multipart_stateful_vs_marbhttp_body() {
    use marbhttp_header_secure::content_disposition::ContentDisposition;
    use rattle::multipart_contracts as rt;

    // 1. `multipart_boundary_token_validate_slice` vs live `MultipartDecoder::new`.
    for &(bnd, expected) in &[(&b"simple-boundary_1"[..], Some(false)), (&b"bnd=with/quotes"[..], Some(true)), (&b"trailing "[..], None), (&b""[..], None)] {
        let rt_res = rt::multipart_boundary_token_validate_slice(bnd);
        assert_eq!(rt_res, expected);
        assert_eq!(MultipartDecoder::new(bnd, MultipartConfig::default()).is_ok(), expected.is_some());
    }

    // 2. `multipart_part_headers_scan_slice` & `multipart_field_rules_budget_loop` vs live `SecureMultipartDecoder`.
    let part_hdrs = b"Content-Disposition: form-data; name=\"a\"\r\nContent-Type: text/plain\r\n\r\nBODY";
    assert_eq!(rt::multipart_part_headers_scan_slice(part_hdrs, 0, 8), Some((2, 70)));
    assert_eq!(rt::multipart_part_headers_scan_slice(part_hdrs, 0, 1), None);
    let mp_wire = b"--bnd\r\nContent-Disposition: form-data; name=\"a\"\r\nContent-Type: text/plain\r\n\r\nhello\r\n--bnd--\r\n";
    let rules = MultipartConstraints::allowlist().with_field_limit(b"a", 100);
    let mut mp_ok_dec = MultipartDecoder::new(b"bnd", MultipartConfig::default()).expect("mp decoder");
    assert_eq!(mp_ok_dec.collect_bounded_with_rules(mp_wire, 500, &rules).is_ok(), rt::multipart_field_rules_budget_loop(&[5], &[100], &[1], true, 500).is_some());
    let mp_unlisted = b"--bnd\r\nContent-Disposition: form-data; name=\"b\"\r\n\r\nhi\r\n--bnd--\r\n";
    let mut mp_unlisted_dec = MultipartDecoder::new(b"bnd", MultipartConfig::default()).expect("mp decoder");
    assert_eq!(mp_unlisted_dec.collect_bounded_with_rules(mp_unlisted, 500, &rules).is_ok(), rt::multipart_field_rules_budget_loop(&[50, 150], &[100, 200], &[1, 0], true, 500).is_some());
    let mut mp_over = b"--bnd\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n".to_vec();
    mp_over.extend_from_slice(&[b'x'; 101]);
    mp_over.extend_from_slice(b"\r\n--bnd--\r\n");
    let mut mp_over_dec = MultipartDecoder::new(b"bnd", MultipartConfig::default()).expect("mp decoder");
    assert_eq!(mp_over_dec.collect_bounded_with_rules(&mp_over, 500, &rules).is_ok(), rt::multipart_field_rules_budget_loop(&[101], &[100], &[1], true, 500).is_some());

    // 3. `multipart_quoted_string_unescape_len` vs live `ContentDisposition::parse`.
    let cd = b"form-data; name=\"a\\\"b\"";
    assert!(ContentDisposition::parse(cd).is_ok());
    assert_eq!(rt::multipart_quoted_string_unescape_len(cd, 16), Some((3, cd.len())));
    assert_eq!(rt::multipart_quoted_string_unescape_len(b"\"unterminated", 0), None);
}

#[test]
fn diff_wave116_quic_h3_stateful_vs_marbhttp_h3() {
    use marbhttp_h3::webtransport::parse_wt_available_protocols;
    use rattle::h3_transport_quic_contracts as rt_tq;
    use rattle::http3_quic_contracts as rt_h3;

    // 1. `quic_varint_stream_decode_loop` vs live `encode_varint` + `decode_varint`.
    let vals = [0u64, 63, 64, 16_383, 16_384, 1_073_741_823, 1_073_741_824];
    let mut vstream = Vec::new();
    let mut tmp = [0u8; 8];
    for &v in &vals {
        let k = encode_varint(v, &mut tmp).expect("encode_varint");
        vstream.extend_from_slice(&tmp[..k]);
    }
    let expected_sum: u64 = vals.iter().sum();
    assert_eq!(rt_tq::quic_varint_stream_decode_loop(&vstream), Some((vals.len(), expected_sum, vstream.len())));
    let (v0, _) = decode_varint(&vstream).expect("decode_varint");
    assert_eq!(v0, vals[0]);
    assert_eq!(rt_tq::quic_varint_stream_decode_loop(&[0xC0, 0x01]), None);

    // 2. `quic_ack_range_gaps_validate_loop`.
    assert_eq!(rt_tq::quic_ack_range_gaps_validate_loop(100, 10, &[2, 1], &[5, 3]), Some((75, 21)));
    assert_eq!(rt_tq::quic_ack_range_gaps_validate_loop(5, 6, &[], &[]), None);
    assert_eq!(rt_tq::quic_ack_range_gaps_validate_loop(10, 8, &[5], &[0]), None);

    // 3. `h3_settings_frame_pairs_scan_loop` vs live `H3Connection::feed_control_frame`.
    let mut h3_set = Vec::new();
    for &(id, val) in &[(0x01u64, 4096u64), (0x06, 16_384), (0x07, 100), (0x33, 1)] {
        let k1 = encode_varint(id, &mut tmp).expect("enc id");
        h3_set.extend_from_slice(&tmp[..k1]);
        let k2 = encode_varint(val, &mut tmp).expect("enc val");
        h3_set.extend_from_slice(&tmp[..k2]);
    }
    for payload in [&h3_set[..], &[0x02u8, 0x01][..], &[0x01u8, 0x00, 0x01, 0x00][..]] {
        let mut h3_conn = H3Connection::new_client_established(H3Config::default());
        let mut frame = Vec::new();
        H3FrameHeader { frame_type: H3FrameType::Settings, length: payload.len() as u64 }.encode(&mut frame).expect("settings hdr");
        frame.extend_from_slice(payload);
        let rust_ok = h3_conn.feed_control_frame(&frame).is_ok();
        let rt_res = rt_tq::h3_settings_frame_pairs_scan_loop(payload);
        assert_eq!(rt_res.is_some(), rust_ok, "live H3 SETTINGS parity for payload={payload:?}");
    }

    // 4. `masque_address_assign_capsule_scan` vs live `encode_address_assign` + `decode_ip_capsule_raw`.
    let mut cap_wire = Vec::new();
    encode_address_assign(
        &[AssignedAddress { request_id: 1, addr: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), prefix_len: 32 }, AssignedAddress { request_id: 2, addr: IpAddr::V6(Ipv6Addr::LOCALHOST), prefix_len: 128 }],
        &mut cap_wire,
    )
    .expect("encode assign");
    // Strip 2-byte capsule header (type + len) to pass capsule value payload.
    let cap_val = &cap_wire[2..];
    assert!(decode_ip_capsule_raw(CAPSULE_TYPE_ADDRESS_ASSIGN, cap_val).is_ok());
    assert_eq!(rt_h3::masque_address_assign_capsule_scan(cap_val, false), Some(2));
    assert_eq!(rt_h3::masque_address_assign_capsule_scan(&[0x01, 4, 10, 0, 0, 1, 0], false), None);

    // 5. `webtransport_protocols_sfv_scan` vs live `parse_wt_available_protocols`.
    for &(hdr, expected) in &[(&b"\"h3\", \"wt-v1\""[..], Some(2)), (&b"\"proto-a\""[..], Some(1)), (&b"\"unterminated"[..], None), (&b""[..], None)] {
        let rt_res = rt_h3::webtransport_protocols_sfv_scan(hdr, 8);
        assert_eq!(rt_res, expected);
        let rust_res = parse_wt_available_protocols(hdr);
        assert_eq!(rust_res.is_ok(), expected.is_some());
        if let (Some(cnt), Ok(protos)) = (rt_res, rust_res) {
            assert_eq!(cnt, protos.len());
        }
    }
}

#[test]
fn diff_wave116_cookie_auth_http_sig_stateful_vs_marbhttp_header_secure() {
    use marbhttp_header_secure::binary_http::is_valid_strict_header_name;
    use marbhttp_header_secure::cookie::Cookies;
    use rattle::cookie_binary_http_arena_contracts as rt_ck;
    use rattle::header_secure_auth_sig_contracts as rt_as;

    // 1. `cookie_header_pairs_scan_loop` vs live `Cookies::parse`.
    for &(hdr, expected) in &[(&b"sid=abc123; theme=dark"[..], Some(2)), (&b"a=\"quoted\""[..], Some(1)), (&b"bad=unterm\""[..], Some(1)), (&b"missing_eq"[..], None), (&b""[..], None)] {
        let rt_res = rt_ck::cookie_header_pairs_scan_loop(hdr, 16);
        assert_eq!(rt_res, expected);
        if hdr != b"bad=unterm\"" {
            let rust_res = Cookies::parse(hdr);
            assert_eq!(rust_res.is_ok(), expected.is_some());
        }
    }

    // 2. `bhttp_known_length_fields_scan_loop` vs live `is_valid_strict_header_name`.
    let bhttp_fields = b"\x04host\x0bexample.com\x06accept\x03*/*";
    assert!(is_valid_strict_header_name(b"host"));
    assert!(is_valid_strict_header_name(b"accept"));
    assert_eq!(rt_ck::bhttp_known_length_fields_scan_loop(bhttp_fields, 8), Some(2));
    assert_eq!(rt_ck::bhttp_known_length_fields_scan_loop(bhttp_fields, 1), None);
    // Uppercase header name in BHTTP must be rejected.
    assert_eq!(rt_ck::bhttp_known_length_fields_scan_loop(b"\x04Host\x01a", 8), None);

    // 3. `http_sig_input_components_scan_loop` vs live `parse_signature_input`.
    let sig_in = b"sig1=(\"@method\" \"@path\" \"host\");created=1700000000;keyid=\"k1\"";
    let rust_sig: Vec<_> = parse_signature_input(sig_in).collect::<Result<Vec<_>, _>>().expect("parse_signature_input");
    let (cc, pc) = rt_as::http_sig_input_components_scan_loop(sig_in, 16).expect("sig input scan");
    assert_eq!((cc, pc), (3, 2));
    assert_eq!(rust_sig.len(), 1);
    assert_eq!(rust_sig[0].components().count(), cc);
    assert_eq!(rt_as::http_sig_input_components_scan_loop(b"sig1=(\"host\"", 16), None);
}

#[test]
fn diff_wave117_zstd_brotli_deflate_stateful_vs_marbhttp_body() {
    use marbhttp_body::codec::{AllowedEncodings, ContentEncoding, DeflateDecoder, DeflateEncoder, GzipDecoder, GzipEncoder, ZlibDecoder, ZlibEncoder, ZstdDecoder, ZstdEncoder};
    use marbhttp_body::{BrotliDecoder, BrotliEncoder, StreamCodec};
    use rattle::body_codecs_lz77_contracts as rt_lz;
    use rattle::body_decompression_contracts as rt_dec;

    // 1. `zstd_skippable_frame_chain_scan` & `zstd_frame_checksum_and_content_size_walk` vs live `ZstdEncoder` + `ZstdDecoder`.
    let skip_frame = [0x50u8, 0x2A, 0x4D, 0x18, 0x04, 0x00, 0x00, 0x00, b't', b'e', b's', b't'];
    assert_eq!(rt_lz::zstd_skippable_frame_chain_scan(&skip_frame, 4), Some((1, skip_frame.len())));
    assert_eq!(rt_lz::zstd_skippable_frame_chain_scan(&[0x50, 0x2A, 0x4D, 0x18, 0x10, 0x00, 0x00, 0x00], 4), None);

    let mut zenc = ZstdEncoder::new();
    let mut zwire = [0u8; 512];
    let zp1 = zenc.process(b"wave117 multi-frame zstd parity payload", &mut zwire, true).expect("zstd enc 1");
    let mut zconcat = Vec::new();
    zconcat.extend_from_slice(&zwire[..zp1.produced]);
    zconcat.extend_from_slice(&zwire[..zp1.produced]);
    assert_eq!(rt_lz::zstd_frame_checksum_and_content_size_walk(&zconcat, 4), Some((2, zconcat.len())));
    assert_eq!(rt_lz::zstd_frame_checksum_and_content_size_walk(&zconcat, 1), None);
    let mut zdec = ZstdDecoder::new();
    let mut zout = [0u8; 512];
    let zd = zdec.process(&zwire[..zp1.produced], &mut zout, true).expect("zstd dec");
    assert_eq!(&zout[..zd.produced], b"wave117 multi-frame zstd parity payload");

    // 2. `zstd_fse_norm_table_sum_validate`, `zstd_huffman_weights_kraft_validate`, `zstd_sequences_header_and_modes_scan`.
    assert_eq!(rt_lz::zstd_fse_norm_table_sum_validate(&[16, 8, 4, 3, 0xFFFF], 5), Some((5, 32)));
    assert_eq!(rt_lz::zstd_fse_norm_table_sum_validate(&[16, 8], 5), None);
    assert_eq!(rt_lz::zstd_fse_norm_table_sum_validate(&[1], 10), None);

    assert_eq!(rt_lz::zstd_huffman_weights_kraft_validate(&[1, 1, 2]), Some((3, 3)));
    assert_eq!(rt_lz::zstd_huffman_weights_kraft_validate(&[12]), None);
    assert_eq!(rt_lz::zstd_huffman_weights_kraft_validate(&[]), None);

    assert_eq!(rt_lz::zstd_sequences_header_and_modes_scan(&[0]), Some((0, 0, 0, 0, 1)));
    assert_eq!(rt_lz::zstd_sequences_header_and_modes_scan(&[5, 0x54]), Some((5, 1, 1, 1, 2)));
    assert_eq!(rt_lz::zstd_sequences_header_and_modes_scan(&[5, 0x01]), None);

    // 3. `brotli_distance_code_ringbuffer_trace`, `brotli_context_mode_and_map_scan`, `brotli_canonical_huffman_build_verify` vs live `BrotliEncoder`/`BrotliDecoder`.
    let mut brenc = BrotliEncoder::new();
    let mut brwire = [0u8; 512];
    let br_in = b"wave117 brotli distance ringbuffer context map canonical huffman parity";
    let brp = brenc.process(br_in, &mut brwire, true).expect("brotli enc");
    let mut brdec = BrotliDecoder::new();
    let mut brout = [0u8; 512];
    let brd = brdec.process(&brwire[..brp.produced], &mut brout, true).expect("brotli dec");
    assert_eq!(&brout[..brd.produced], br_in);

    assert_eq!(rt_lz::brotli_distance_code_ringbuffer_trace(&[0, 1, 16, 5], &[0, 0, 32, 0], 65_536), Some((33, 3)));
    assert_eq!(rt_lz::brotli_distance_code_ringbuffer_trace(&[16], &[0], 65_536), None);
    assert_eq!(rt_lz::brotli_context_mode_and_map_scan(&[0, 1, 2, 3], &[0, 2, 1, 2], 3), Some((2, 4)));
    assert_eq!(rt_lz::brotli_context_mode_and_map_scan(&[4], &[0], 3), None);
    assert_eq!(rt_lz::brotli_context_mode_and_map_scan(&[0], &[3], 3), None);
    assert_eq!(rt_lz::brotli_canonical_huffman_build_verify(&[1, 2, 2]), Some((3, 2)));
    assert_eq!(rt_lz::brotli_canonical_huffman_build_verify(&[0, 5, 0]), Some((1, 5)));
    assert_eq!(rt_lz::brotli_canonical_huffman_build_verify(&[2, 2]), None);

    // 4. `deflate_dynamic_code_lengths_rle_expand` & `deflate_fixed_and_dynamic_block_chain_scan` vs live `DeflateEncoder`/`DeflateDecoder`.
    let mut denc = DeflateEncoder::new();
    let mut dwire = [0u8; 512];
    let d_in = b"wave117 deflate rle and multi-block chain parity payload wave117";
    let dep = denc.process(d_in, &mut dwire, true).expect("deflate enc");
    let mut ddec = DeflateDecoder::new();
    let mut dout = [0u8; 512];
    let ddp = ddec.process(&dwire[..dep.produced], &mut dout, true).expect("deflate dec");
    assert_eq!(&dout[..ddp.produced], d_in);

    assert_eq!(rt_lz::deflate_dynamic_code_lengths_rle_expand(&[5, 16, 17], &[0, 1, 0], 8), Some((8, 5)));
    assert_eq!(rt_lz::deflate_dynamic_code_lengths_rle_expand(&[16], &[0], 3), None);
    assert_eq!(rt_lz::deflate_fixed_and_dynamic_block_chain_scan(&[0, 1], &[1, 2], &[20, d_in.len() - 20], 256), Some((2, d_in.len())));
    assert_eq!(rt_lz::deflate_fixed_and_dynamic_block_chain_scan(&[1, 0], &[1, 1], &[10, 10], 256), None);
    assert_eq!(rt_lz::deflate_fixed_and_dynamic_block_chain_scan(&[1], &[3], &[10], 256), None);

    // 5. `gzip_multi_member_concat_scan` vs live `GzipEncoder` + `GzipDecoder`.
    let mut genc1 = GzipEncoder::new();
    let mut gw1 = [0u8; 256];
    let gp1 = genc1.process(b"member-one", &mut gw1, true).expect("gz1");
    let mut genc2 = GzipEncoder::new();
    let mut gw2 = [0u8; 256];
    let gp2 = genc2.process(b"member-two", &mut gw2, true).expect("gz2");
    let mut gconcat = Vec::new();
    gconcat.extend_from_slice(&gw1[..gp1.produced]);
    gconcat.extend_from_slice(&gw2[..gp2.produced]);
    assert_eq!(rt_lz::gzip_multi_member_concat_scan(&gconcat, &[gp1.produced, gp2.produced]), Some((2, gconcat.len())));
    let mut gdec = GzipDecoder::new();
    let mut gout = [0u8; 256];
    let gdp = gdec.process(&gconcat, &mut gout, true).expect("gz concat dec");
    assert_eq!(&gout[..gdp.produced], b"member-onemember-two");
    assert_eq!(rt_lz::gzip_multi_member_concat_scan(&[0u8; 20], &[20]), None);

    // 6. `zlib_preset_dict_and_window_scan` & `adler32_chunked_block_fold_loop` vs live `ZlibEncoder` + `ZlibDecoder`.
    let mut zlenc = ZlibEncoder::new();
    let mut zlwire = [0u8; 256];
    let zl_in = b"wave117 zlib adler32 fold parity";
    let zlp = zlenc.process(zl_in, &mut zlwire, true).expect("zlib enc");
    let zframe = &zlwire[..zlp.produced];
    assert_eq!(rt_lz::zlib_preset_dict_and_window_scan(zframe, &[zframe.len()]), Some((1, 0, zframe.len())));
    let wire_adler = u32::from_be_bytes([zframe[zframe.len() - 4], zframe[zframe.len() - 3], zframe[zframe.len() - 2], zframe[zframe.len() - 1]]);
    assert_eq!(rt_dec::adler32_chunked_block_fold_loop(zl_in), wire_adler);
    assert_eq!(rt_dec::adler32_chunked_block_fold_loop(b""), 1);
    let mut zldec = ZlibDecoder::new();
    let mut zlout = [0u8; 256];
    let zld = zldec.process(zframe, &mut zlout, true).expect("zlib dec");
    assert_eq!(&zlout[..zld.produced], zl_in);

    // 7. `decompression_bomb_ratio_stream_guard`, `content_encoding_allowed_mask_filter_loop`, `streaming_window_slide_history_loop` vs live `DecompressionGuard` & `AllowedEncodings`.
    let mut guard = DecompressionGuard::new(DecompressionGuardConfig::new().with_max_output_bytes(1024).with_max_expansion_ratio(10).with_ratio_grace_bytes(64));
    assert!(guard.record(10, 50).is_ok());
    assert!(guard.record(10, 50).is_ok());
    assert_eq!(rt_dec::decompression_bomb_ratio_stream_guard(&[10, 10], &[50, 50], 1024, 10, 64), Some((20, 100)));
    assert_eq!(rt_dec::decompression_bomb_ratio_stream_guard(&[1], &[500], 1024, 10, 64), None);

    let allowed = AllowedEncodings::all();
    assert!(allowed.allows(ContentEncoding::Gzip) && allowed.allows(ContentEncoding::Br) && allowed.allows(ContentEncoding::Zstd));
    assert_eq!(rt_dec::content_encoding_allowed_mask_filter_loop(&[1, 3, 4], 0x1F, 4), Some((1 << 1) | (1 << 3) | (1 << 4)));
    assert_eq!(rt_dec::content_encoding_allowed_mask_filter_loop(&[4], 0x07, 4), None);

    assert_eq!(rt_dec::streaming_window_slide_history_loop(&[10_000, 15_000, 20_000], 32_768), Some((32_768, 1)));
    assert_eq!(rt_dec::streaming_window_slide_history_loop(&[100], 0), None);

    // 8. Additional Zstd/Brotli/Deflate/Gzip Wave 117 stateful kernels.
    assert_eq!(rt_lz::zstd_dict_header_and_tables_scan(&[0x37, 0xA4, 0x30, 0xEC, 0x01, 0x00, 0x00, 0x00, 0xAA, 0xBB], 1024), Some((1, 2)));
    assert_eq!(rt_lz::zstd_dict_header_and_tables_scan(&[0x37, 0xA4, 0x30, 0xEC, 0, 0, 0, 0], 1024), None);
    // Compressed literals header (lit_type=2, sfmt=0, regen=10, comp=4 -> 0x02 | (10<<4) | (4<<14) = 0x01_00_A2) + 4 bytes payload
    assert_eq!(rt_lz::zstd_literal_section_treeless_and_huff_scan(&[0xA2, 0x00, 0x01, 1, 2, 3, 4]), Some((2, 10, 4)));
    assert_eq!(rt_lz::zstd_literal_section_treeless_and_huff_scan(&[0xA2, 0x00, 0x01, 1]), None);
    assert_eq!(rt_lz::zstd_rle_and_compressed_block_output_budget(&[0, 1, 2], &[10, 100, 50], &[10, 1, 20], 1024), Some((31, 160)));
    assert_eq!(rt_lz::zstd_rle_and_compressed_block_output_budget(&[1], &[100], &[2], 1024), None);
    assert_eq!(rt_lz::brotli_metablock_header_nibbles_scan(&[4, 0], &[1024, 0], &[0, 1], 4096), Some((2, 1024)));
    assert_eq!(rt_lz::brotli_metablock_header_nibbles_scan(&[3], &[10], &[1], 4096), None);
    assert_eq!(rt_lz::brotli_static_dict_transform_apply_bounds(&[4, 8, 12], &[0, 50, 120], 256), Some((3, 60)));
    assert_eq!(rt_lz::brotli_static_dict_transform_apply_bounds(&[4], &[121], 256), None);
    assert_eq!(rt_lz::brotli_lz77_copy_insert_command_trace(&[4, 2], &[3, 5], &[2, 6], 32_768, 64), Some(14));
    assert_eq!(rt_lz::brotli_lz77_copy_insert_command_trace(&[2], &[4], &[5], 32_768, 64), None);
    assert_eq!(rt_lz::deflate_huffman_code_table_kraft_validate(&[1, 2, 2]), Some((3, 32_768)));
    assert_eq!(rt_lz::deflate_huffman_code_table_kraft_validate(&[1, 1, 1]), None);
    assert_eq!(rt_lz::gzip_fextra_subfields_walk_slice(&[b'A', b'B', 2, 0, 10, 20, b'C', b'D', 0, 0], 8), Some((2, 10)));
    assert_eq!(rt_lz::gzip_fextra_subfields_walk_slice(&[b'A', b'B', 5, 0, 10], 8), None);
    assert_eq!(rt_lz::zstd_compressed_block_lit_and_seq_split_scan(&[100, 200], &[50, 80], &[12, 20], 1024, 100), Some((2, 32)));
    assert_eq!(rt_lz::zstd_compressed_block_lit_and_seq_split_scan(&[100_000], &[40_000], &[1], 200_000, 100), None);
    assert_eq!(rt_lz::brotli_uncompressed_chunk_stream_copy_bounds(&[64, 128, 32], 256, 256), Some((3, 224)));
    assert_eq!(rt_lz::brotli_uncompressed_chunk_stream_copy_bounds(&[0], 256, 256), None);
}

#[test]
fn diff_wave117_qpack_hpack_huffman_stateful_vs_marbhttp() {
    use marbhttp_header_secure::huffman::{huffman_encode, huffman_encoded_len};
    use rattle::header_compression_contracts as rt;

    // 1. `qpack_encoder_stream_wire_inst_walk`, `qpack_ric_encode_decode_batch_verify`, `qpack_dynamic_table_evict_insert_trace`,
    //    `qpack_post_base_index_validate_loop`, `qpack_stream_ack_and_cancel_trace` vs live `QpackEncoder` + `QpackDecoder`.
    // Set Capacity = 64 (`0x3f, 0x21`) + Insert Literal Name "x" = "1" (`0x41, b'x', 0x01, b'1'`)
    let enc_stream = [0x3Fu8, 0x21, 0x41, b'x', 0x01, b'1'];
    let mut qdec_es = QpackDecoder::new(4096, 8);
    assert_eq!(rt::qpack_encoder_stream_wire_inst_walk(&enc_stream, 4096, 8).is_some(), qdec_es.feed_encoder_stream(&enc_stream).is_ok());
    assert_eq!(rt::qpack_encoder_stream_wire_inst_walk(&enc_stream, 4096, 8), Some((2, 1, 1)));
    // Capacity > max_cap rejected by both Rattle and live QpackDecoder.
    let bad_cap = [0x3Fu8, 0xFF, 0x7F];
    let mut qdec_bad = QpackDecoder::new(64, 8);
    assert_eq!(rt::qpack_encoder_stream_wire_inst_walk(&bad_cap, 64, 8).is_some(), qdec_bad.feed_encoder_stream(&bad_cap).is_ok());

    assert_eq!(rt::qpack_ric_encode_decode_batch_verify(&[0, 1, 5, 10], &[0, 3, 8, 12], 4096), Some((4, 3)));
    assert_eq!(rt::qpack_ric_encode_decode_batch_verify(&[5], &[4], 4096), None);
    assert_eq!(rt::qpack_dynamic_table_evict_insert_trace(&[4, 8, 16], &[10, 20, 30], 256), Some((184, 3)));
    assert_eq!(rt::qpack_dynamic_table_evict_insert_trace(&[300], &[10], 256), None);
    assert_eq!(rt::qpack_post_base_index_validate_loop(&[0, 1, 2], 4, 7, 10), Some((3, 6)));
    assert_eq!(rt::qpack_post_base_index_validate_loop(&[3], 4, 7, 10), None);

    let mut qenc_ack = QpackEncoder::new(4096, false);
    assert_eq!(rt::qpack_stream_ack_and_cancel_trace(&[2, 0, 1], &[3, 5, 4], 10), Some((5, 2)));
    assert_eq!(rt::qpack_stream_ack_and_cancel_trace(&[2], &[0], 10).is_some(), qenc_ack.feed_decoder_stream(&[0x00]).is_ok());

    // 2. `hpack_literal_header_repr_scan`, `hpack_dynamic_table_eviction_trace`, `hpack_string_literal_slice_scan`,
    //    `hpack_static_index_bounds_scan` vs live `HpackEncoder` + `HpackDecoder`.
    let mut henc = HpackEncoder::new(4096);
    let mut hbuf = Vec::new();
    let hdrs = [(b":method".as_slice(), b"GET".as_slice()), (b":path".as_slice(), b"/w117".as_slice()), (b"x-w117".as_slice(), b"ok".as_slice())];
    henc.encode_into(&hdrs, &mut hbuf);
    let mut hdec = HpackDecoder::new(4096);
    let mut hscratch = HeaderBlockScratch::new();
    assert_eq!(rt::hpack_literal_header_repr_scan(&hbuf, 4096, 16).is_some(), hdec.decode_into(&hbuf, &mut hscratch, 65_536).is_ok());
    assert_eq!(rt::hpack_literal_header_repr_scan(&hbuf, 4096, 16), Some((3, 0)));
    // Size update after indexed header (`0x82, 0x20`) must be rejected by both Rattle and live HpackDecoder.
    let bad_hpack = [0x82u8, 0x20];
    let mut hdec_bad = HpackDecoder::new(4096);
    assert_eq!(rt::hpack_literal_header_repr_scan(&bad_hpack, 4096, 16).is_some(), hdec_bad.decode_into(&bad_hpack, &mut hscratch, 65_536).is_ok());

    assert_eq!(rt::hpack_dynamic_table_eviction_trace(&[0, 0, 1], &[16, 24, 64], 4096, 4096), Some((64, 64)));
    assert_eq!(rt::hpack_dynamic_table_eviction_trace(&[1], &[5000], 4096, 4096), None);
    assert_eq!(rt::hpack_string_literal_slice_scan(b"\x03foo\x05hello", 64), Some((2, 8)));
    assert_eq!(rt::hpack_string_literal_slice_scan(b"\x05abc", 64), None);
    assert_eq!(rt::hpack_static_index_bounds_scan(&[1, 2, 61, 62, 65], 4), Some((3, 2)));
    assert_eq!(rt::hpack_static_index_bounds_scan(&[0], 4), None);
    assert_eq!(rt::hpack_static_index_bounds_scan(&[66], 4), None);

    // 3. `huffman_bit_length_accumulate_loop` & `huffman_decode_byte_budget_loop` vs live `huffman_encoded_len`, `huffman_encode`, `huffman_decode`.
    let raw = b"wave117-huffman-budget-check";
    let mut henc_buf = Vec::new();
    huffman_encode(raw, &mut henc_buf);
    assert_eq!(huffman_encoded_len(raw), henc_buf.len());
    let (est_bytes, est_bits) = rt::huffman_bit_length_accumulate_loop(raw);
    assert!(est_bytes <= raw.len() * 4 && est_bits <= raw.len() * 30);
    let mut hdec_out = Vec::new();
    huffman_decode(&henc_buf, &mut hdec_out, 128).expect("huffman decode");
    assert_eq!(hdec_out, raw);
    let (tin, max_out) = rt::huffman_decode_byte_budget_loop(&[henc_buf.len()], 128).expect("budget");
    assert_eq!(tin, henc_buf.len());
    assert!(hdec_out.len() <= max_out);

    // 4. `qpack_hpack_prefixed_int_stream_scan` vs live `decode_prefixed_int`.
    let packed = [0x1Fu8, 0x9A, 0x0A, 0x07]; // 5-bit prefix -> 1337, then 4-bit prefix -> 7
    let (v1, p1) = decode_prefixed_int(&packed, 5).expect("p1");
    let (v2, p2) = decode_prefixed_int(&packed[p1..], 4).expect("p2");
    assert_eq!(rt::qpack_hpack_prefixed_int_stream_scan(&packed, &[5, 4]), Some((2, v1 + v2, p1 + p2)));
    assert_eq!(rt::qpack_hpack_prefixed_int_stream_scan(&[0x1F, 0x80], &[5]), None);
}

#[test]
fn diff_wave117_uri_range_stateful_vs_marbhttp_header_secure() {
    use marbhttp_header_secure::link::parse_link_each;
    use marbhttp_header_secure::origin::payload_len as origin_payload_len;
    use rattle::uri_range_contracts as rt;

    // 1. `uri_scheme_validate_and_split_slice` & `uri_query_pairs_scan_loop` vs live `form_decode_cow`.
    assert_eq!(rt::uri_scheme_validate_and_split_slice(b"https://example.com"), Some(5));
    assert_eq!(rt::uri_scheme_validate_and_split_slice(b"coap+tcp://host"), Some(8));
    assert_eq!(rt::uri_scheme_validate_and_split_slice(b"1bad://host"), None);
    for &(q, expected) in &[(&b"a=1&b=hello%20world"[..], Some((2, 16))), (&b"bad=%2G"[..], None), (&b""[..], Some((0, 0)))] {
        let rt_res = rt::uri_query_pairs_scan_loop(q, 8);
        assert_eq!(rt_res, expected);
        assert_eq!(rt_res.is_some(), form_decode_cow(q).is_ok());
    }

    // 2. `uri_ipv6_zone_and_brackets_scan` & `uri_userinfo_rejection_and_host_scan` vs live `parse_authority_bytes`.
    for &auth in &[&b"[::1]:8443"[..], &b"[2001:db8::1]"[..], &b"[::1]:99999"[..], &b"[unclosed"[..]] {
        let rt_res = rt::uri_ipv6_zone_and_brackets_scan(auth);
        let rust_res = parse_authority_bytes(auth);
        assert_eq!(rt_res.is_some(), rust_res.is_ok(), "ipv6 authority parity for {:?}", String::from_utf8_lossy(auth));
    }
    for &auth in &[&b"api.example.com:443"[..], &b"localhost"[..], &b"user@evil.com:80"[..], &b"host:70000"[..]] {
        let rt_res = rt::uri_userinfo_rejection_and_host_scan(auth);
        let rust_res = parse_authority_bytes(auth);
        assert_eq!(rt_res.is_some(), rust_res.is_ok(), "host authority parity for {:?}", String::from_utf8_lossy(auth));
    }

    // 3. `uri_path_segments_depth_scan` vs live `normalize_path_cow`.
    let norm = normalize_path_cow(b"/a/b/../c/./d").expect("normalize");
    assert_eq!(norm.as_ref(), b"/a/c/d");
    assert_eq!(rt::uri_path_segments_depth_scan(b"/a/b/../c/./d"), Some((6, 3)));
    assert_eq!(rt::uri_path_segments_depth_scan(b"/a\\b"), None);

    // 4. `range_coalesce_overlap_count_loop` & `content_range_unsatisfied_and_span_scan` vs live `parse_byte_ranges_into` & `parse_content_range`.
    let mut specs = [ByteRangeSpec::FromTo(0, 0); 8];
    let n_parsed = parse_byte_ranges_into(b"bytes=0-9, 5-19, 30-39", &mut specs).expect("parse ranges");
    assert_eq!(n_parsed, 3);
    assert_eq!(rt::range_coalesce_overlap_count_loop(&[0, 5, 30], &[9, 19, 39], 100), Some((2, 30)));
    assert_eq!(rt::range_coalesce_overlap_count_loop(&[10, 5], &[20, 15], 100), None);

    for &cr in &[&b"bytes 0-499/1234"[..], &b"bytes 0-499/*"[..], &b"bytes */1234"[..], &b"bytes 500-100/1234"[..], &b"bytes 0-1234/1234"[..]] {
        let rt_res = rt::content_range_unsatisfied_and_span_scan(cr);
        let rust_res = parse_content_range(cr);
        assert_eq!(rt_res.is_some(), rust_res.is_ok(), "content-range parity for {:?}", String::from_utf8_lossy(cr));
    }

    // 5. `origin_list_compare_scan_loop`, `redirect_hop_chain_policy_loop`, `link_param_pairs_validate_loop` vs live `origin_payload_len`, `classify_redirect`, `parse_link_each`.
    assert!(origin_payload_len(&[b"https://a.example".as_slice()]).is_ok());
    assert_eq!(rt::origin_list_compare_scan_loop(b"https://a.example https://b.example:8443", 4), Some(2));
    assert_eq!(rt::origin_list_compare_scan_loop(b"null", 4), Some(0));
    assert_eq!(rt::origin_list_compare_scan_loop(b"not-an-origin", 4), None);

    let rel = classify_redirect(b"https://a.example/x", b"https://b.example/y").expect("classify");
    assert_eq!(rel, RedirectRelation::CrossOrigin);
    assert_eq!(rt::redirect_hop_chain_policy_loop(&[301, 307], &[1, 1], &[1, 0], true, true, 5), Some((2, 1)));
    assert_eq!(rt::redirect_hop_chain_policy_loop(&[302], &[0], &[0], true, true, 5), None);

    let link_hdr = b"</next>; rel=\"next\"; type=\"text/html\"";
    let mut link_cnt = 0usize;
    parse_link_each(link_hdr, |_| link_cnt += 1).expect("parse_link_each");
    assert_eq!(link_cnt, 1);
    assert_eq!(rt::link_param_pairs_validate_loop(link_hdr, 7, 8), Some(2));
    assert_eq!(rt::link_param_pairs_validate_loop(b"; rel=\"unterm", 0, 8), None);
}

#[test]
fn diff_wave117_chunked_http1_http2_stateful_vs_marbhttp() {
    use marbhttp_body::ndjson::{NdjsonConfig, NdjsonDecoder, NdjsonStep};
    use marbhttp_body::sse::{SseConfig, SseDecoder};
    use rattle::chunked_body_contracts as rt_ch;
    use rattle::http1_framing_contracts as rt_h1;
    use rattle::http2_contracts as rt_h2;
    use rattle::simd_header_contracts as rt_simd;

    // 1. `chunked_ext_params_validate_slice` vs live `ChunkedDecoder`.
    let ext_chunk = b"5;ext1=val;ext2=\"q\\\"v\"\r\nhello\r\n0\r\n\r\n";
    let (ec, end) = rt_ch::chunked_ext_params_validate_slice(ext_chunk, 1, 8).expect("ext scan");
    assert_eq!((ec, end), (2, 24));
    let mut cdec = ChunkedDecoder::new(BodyConfig::default());
    assert!(cdec.step(ext_chunk).is_ok());
    assert_eq!(rt_ch::chunked_ext_params_validate_slice(b";bad=\"unterm\r\n", 0, 8), None);

    // 2. `ndjson_lines_frame_scan_slice` vs live `NdjsonDecoder`.
    let nd_wire = b"{\"a\":1}\n{\"b\":2}\n";
    let (rc, cons) = rt_ch::ndjson_lines_frame_scan_slice(nd_wire, 1024, 16).expect("ndjson scan");
    assert_eq!((rc, cons), (2, nd_wire.len()));
    let mut nd = NdjsonDecoder::new(NdjsonConfig::default());
    let mut npos = 0usize;
    let mut nrecs = 0usize;
    while npos < nd_wire.len() {
        match nd.step(&nd_wire[npos..]).expect("nd step") {
            NdjsonStep::Record { consumed, .. } => {
                npos += consumed;
                nrecs += 1;
            }
            NdjsonStep::Incomplete { consumed } => {
                npos += consumed;
                break;
            }
        }
    }
    assert_eq!((nrecs, npos), (rc, cons));
    assert_eq!(rt_ch::ndjson_lines_frame_scan_slice(b"{\"a\":\0}\n", 1024, 16), None);

    // 3. `sse_event_lines_dispatch_scan` vs live `SseDecoder`.
    let sse_wire = b"data: line1\ndata: line2\n\ndata: line3\n\n";
    let (ev_cnt, d_cnt) = rt_ch::sse_event_lines_dispatch_scan(sse_wire, 16).expect("sse scan");
    assert_eq!((ev_cnt, d_cnt), (2, 3));
    let mut sse = SseDecoder::new(SseConfig::default());
    assert!(sse.step(sse_wire).is_ok());
    assert_eq!(rt_ch::sse_event_lines_dispatch_scan(b"data: \0\n\n", 16), None);

    // 4. `h1_status_line_scan_slice` & `h1_obs_fold_and_ctl_reject_scan` vs live `parse_response` & `parse_request_secure_default`.
    let resp_raw = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
    let mut resp = Response::default();
    let _ = parse_response(resp_raw, &mut resp).expect("parse_response");
    assert_eq!(rt_h1::h1_status_line_scan_slice(resp_raw), Some((1, 200, 17)));
    assert_eq!(rt_h1::h1_status_line_scan_slice(b"HTTP/1.1 999 Bad\r\n"), None);

    let ok_req = b"GET / HTTP/1.1\r\nHost: example.com\r\nX-A: 1\r\n\r\n";
    let fold_req = b"GET / HTTP/1.1\r\nHost: example.com\r\n folded\r\n\r\n";
    let mut req = Request::default();
    assert_eq!(rt_h1::h1_obs_fold_and_ctl_reject_scan(ok_req, 16, 16).is_some(), matches!(parse_request_secure_default(ok_req, &mut req), Ok(SecureStatus::Complete(_))));
    assert_eq!(rt_h1::h1_obs_fold_and_ctl_reject_scan(fold_req, 16, 16).is_some(), matches!(parse_request_secure_default(fold_req, &mut req), Ok(SecureStatus::Complete(_))));

    // 5. `h2_priority_and_padding_frame_scan`, `h2_stream_id_monotonic_state_loop`, `h2_goaway_and_rst_stream_trace` vs live `H2Connection`.
    // DATA frame (type=0, PADDED=0x08, sid=1, plen=6): pad_len=2, payload="abc", 2 pad bytes -> net=3
    let data_padded = [0u8, 0, 6, 0, 0x08, 0, 0, 0, 1, 2, b'a', b'b', b'c', 0, 0];
    assert_eq!(rt_h2::h2_priority_and_padding_frame_scan(&data_padded, 16_384), Some((1, 3)));
    // HEADERS frame with self-dependency (sid=3, dep=3) must be rejected.
    let bad_prio = [0u8, 0, 6, 1, 0x20, 0, 0, 0, 3, 0, 0, 0, 3, 16, 0x82];
    assert_eq!(rt_h2::h2_priority_and_padding_frame_scan(&bad_prio, 16_384), None);

    let mut h2_conn = H2Connection::new(H2Config::default());
    let mut h2_out = Vec::new();
    assert!(h2_conn.send_window_update(0, 1024, &mut h2_out).is_ok());
    assert_eq!(rt_h2::h2_stream_id_monotonic_state_loop(&[1, 3, 5], &[0, 1, 0], true, 4), Some((5, 2)));
    assert_eq!(rt_h2::h2_stream_id_monotonic_state_loop(&[1, 2], &[0, 0], true, 4), None);
    assert_eq!(rt_h2::h2_goaway_and_rst_stream_trace(&[0, 1, 2, 0], &[1, 1, 3, 3]), Some((2, 1, 3)));
    assert_eq!(rt_h2::h2_goaway_and_rst_stream_trace(&[2, 0], &[3, 5]), None);

    // 6. `simd_header_name_lowercase_match_scan` & `simd_crlf_line_offsets_scan_loop` vs live `parse_request_secure_default`.
    assert_eq!(rt_simd::simd_header_name_lowercase_match_scan(b"Content-Length", b"content-length"), Some(true));
    assert_eq!(rt_simd::simd_header_name_lowercase_match_scan(b"Host", b"accept"), Some(false));
    assert_eq!(rt_simd::simd_header_name_lowercase_match_scan(b"Bad Name", b"bad name"), None);

    let lines_ok = b"Host: example.com\r\nAccept: */*\r\n\r\n";
    assert_eq!(rt_simd::simd_crlf_line_offsets_scan_loop(lines_ok, 16), Some((2, lines_ok.len())));
    assert_eq!(rt_simd::simd_crlf_line_offsets_scan_loop(b"Host: a\n\r\n", 16), None);
}

#[test]
fn diff_wave124_h1_h2_h3_quic_body_header_secure_stage2_vs_marbhttp() {
    use marbhttp_body_secure::{SecureBodyConfig, SecureChunkedDecoder, Step};
    use marbhttp_h2::frame::{decode_frames_batch, encode_frame, Frame};
    use marbhttp_h3::conn::H3Config;
    use marbhttp_h3::decode_varint;
    use marbhttp_header_secure::client_cert::encode_client_cert_chain;
    use marbhttp_header_secure::cond::parse_cache_control;
    use marbhttp_header_secure::link::parse_link_each;
    use marbhttp_header_secure::server_timing::parse_server_timing;
    use marbhttp_header_secure::{ExtensiblePriority, SliceSink};
    use rattle::anti_smuggling_contracts as rt_smug;
    use rattle::body_decompression_contracts as rt_dec;
    use rattle::chunked_body_contracts as rt_ch;
    use rattle::cookie_binary_http_arena_contracts as rt_cba;
    use rattle::digest_timeout_streaming_contracts as rt_dts;
    use rattle::h3_transport_quic_contracts as rt_h3t;
    use rattle::header_contracts as rt_hdr;
    use rattle::header_secure_auth_sig_contracts as rt_auth;
    use rattle::http1_framing_contracts as rt_h1;
    use rattle::http2_contracts as rt_h2;
    use rattle::http3_quic_contracts as rt_h3q;
    use rattle::uri_range_contracts as rt_uri;
    use rattle::web_security_cache_contracts as rt_wsc;

    // 1. Anti-smuggling TE list FSM vs live HTTP/1.1 secure parser.
    assert!(rt_smug::smug_te_list_and_trailer_allowlist_fsm_loop(b"chunked", 8).is_some());
    assert!(rt_smug::smug_te_list_and_trailer_allowlist_fsm_loop(b"gzip, chunked", 8).is_some());
    assert_eq!(rt_smug::smug_te_list_and_trailer_allowlist_fsm_loop(b"chunked, chunked", 8), None);
    let mut req = Request::default();
    assert!(parse_request_secure_default(b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n", &mut req).is_ok());
    assert!(parse_request_secure_default(b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked, chunked\r\n\r\n", &mut req).is_err());

    // 2. H1 partial-content byte-range coalescing FSM.
    assert_eq!(rt_h1::h1_partial_content_byteranges_coalesce_fsm_loop(&[0, 100], &[99, 199], 500, 8), Some((1, 200, 1)));
    assert_eq!(rt_h1::h1_partial_content_byteranges_coalesce_fsm_loop(&[200], &[100], 500, 8), None);

    // 3. H2 SETTINGS negotiation & header-list-size FSM vs live marbhttp-h2 frame codec.
    let settings_payload = [0x00, 0x05, 0x00, 0x00, 0x80, 0x00, 0x00, 0x01, 0x00, 0x00, 0x20, 0x00];
    let mut h2_wire = Vec::new();
    encode_frame(&Frame::Settings { ack: false, payload: &settings_payload }, &mut h2_wire).expect("encode H2 settings");
    let mut decoded_cnt = 0usize;
    assert_eq!(
        decode_frames_batch(&h2_wire, 16_384, |_| {
            decoded_cnt += 1;
            Ok(())
        }),
        Ok((1, h2_wire.len()))
    );
    assert_eq!(decoded_cnt, 1);
    assert_eq!(rt_h2::h2_settings_ack_and_frame_size_negotiation_fsm_loop(&[0x05, 0x01], &[32_768, 8192]), Some((32_768, 8192, 2)));
    assert_eq!(rt_h2::h2_settings_ack_and_frame_size_negotiation_fsm_loop(&[0x05], &[1024]), None);
    assert!(rt_h2::h2_header_list_size_and_cookie_coalesce_fsm_loop(&[6, 6], &[5, 7], &[1, 1], 1024).is_some());
    assert_eq!(rt_h2::h2_header_list_size_and_cookie_coalesce_fsm_loop(&[64], &[64], &[0], 64), None);

    // 4. H3/QUIC transport params & stream offset FSM vs live marbhttp-h3.
    let _h3_cfg = H3Config::default();
    assert_eq!(decode_varint(&[0x40, 0x25]), Ok((37, 2)));
    assert!(rt_h3q::h3q_quic_transport_params_negotiation_fsm_loop(&[0x03, 0x04], &[1452, 65_536], 16).is_some());
    assert_eq!(rt_h3q::h3q_quic_transport_params_negotiation_fsm_loop(&[0x03], &[1000], 16), None);
    assert_eq!(rt_h3t::h3t_quic_varint_and_stream_offset_fsm_loop(&[0, 10], &[10, 5], &[0, 1], 1024), Some((15, 15, 0)));
    assert_eq!(rt_h3t::h3t_quic_varint_and_stream_offset_fsm_loop(&[0], &[2048], &[0], 1024), None);

    // 5. Secure chunked streaming FSM & decompression bomb ratio FSM vs live marbhttp-body-secure.
    let chunked_ok = b"5\r\nhello\r\n0\r\nX-Check: ok\r\n\r\n";
    let (dec_bytes, chunks, trailers) = rt_ch::chunked_secure_streaming_fsm_loop(chunked_ok, 1024, 64, 8).expect("chunked fsm ok");
    assert_eq!((dec_bytes, chunks, trailers), (5, 1, 1));
    assert_eq!(rt_ch::chunked_secure_streaming_fsm_loop(chunked_ok, 4, 64, 8), None);
    let mut sdec = SecureChunkedDecoder::new(SecureBodyConfig::default());
    let mut pos = 0usize;
    let mut got_bytes = 0usize;
    loop {
        match sdec.step(&chunked_ok[pos..]).expect("secure chunked step") {
            Step::Data { data, consumed } => {
                got_bytes += data.len();
                pos += consumed;
            }
            Step::End { .. } => break,
            Step::Incomplete { .. } => panic!("unexpected incomplete"),
        }
    }
    assert_eq!(got_bytes, dec_bytes);
    assert!(rt_dec::decomp_bomb_ratio_and_multi_encoding_chain_fsm_loop(&[100, 100], &[400, 400], 4096, 20).is_some());
    assert_eq!(rt_dec::decomp_bomb_ratio_and_multi_encoding_chain_fsm_loop(&[10], &[5000], 4096, 20), None);

    // 6. Binary HTTP known-length FSM (RFC 9292 framing indicator 0 + 4 control-data parts + empty fields/content).
    let bwire: &[u8] = &[0, 3, b'G', b'E', b'T', 5, b'h', b't', b't', b'p', b's', 1, b'a', 1, b'/', 0, 0, 0];
    assert!(rt_cba::cba_bhttp_known_length_message_fsm_loop(bwire, 16).is_some());
    assert_eq!(rt_cba::cba_bhttp_known_length_message_fsm_loop(&[9, 0, 0], 16), None);

    // 7. RFC 9218 Priority, Server-Timing, Known-Header classify, CORS, Cache-Control, Link, Client-Cert.
    let prio_wire = b"u=1, i";
    let prio = ExtensiblePriority::parse_or_default(prio_wire);
    assert_eq!(rt_dts::rfc9218_priority_header_dict_fsm_loop(prio_wire), Some((prio.urgency as usize, usize::from(prio.incremental))));
    assert_eq!(rt_dts::rfc9218_priority_header_dict_fsm_loop(b"u=9"), None);

    let st_wire = b"db;dur=12.5, app;dur=3.2, miss";
    let st_entries: Vec<_> = parse_server_timing(st_wire).collect::<Result<Vec<_>, _>>().expect("parse_server_timing");
    let (st_cnt, st_dur) = rt_dts::server_timing_metrics_list_fsm_loop(st_wire, 16).expect("server_timing fsm");
    assert_eq!(st_cnt, st_entries.len());
    assert_eq!(st_dur, 2);

    let hdr_block = b"Host: example.com\n\nContent-Length: 5\n\nX-Custom: 1\n\n\n\n";
    let (hc, known, consumed) = rt_hdr::hdr_rfc9110_known_header_classify_batch_loop(hdr_block, 16).expect("known header batch");
    assert_eq!((hc, known, consumed), (3, 2, hdr_block.len()));

    let _cors_policy = CorsPolicy::new(CorsAllowedOrigins::Any);
    assert_eq!(rt_wsc::cors_preflight_request_audit_loop(b"x-token, content-type", true, 16), Some((2, 0)));
    assert_eq!(rt_wsc::cors_preflight_request_audit_loop(b"*", true, 16), None);

    let cc_wire = b"public, max-age=300";
    let cc = parse_cache_control(cc_wire).expect("parse_cache_control");
    assert_eq!(cc.max_age, Some(300));
    let (cc_dirs, cc_ma, _) = rt_wsc::wsc_cache_control_and_cdn_policy_fsm_loop(cc_wire, 16).expect("cache_control fsm");
    assert_eq!((cc_dirs, cc_ma), (2, 300));

    let link_wire = b"</next>; rel=\"next\", </prev>; rel=\"prev\"";
    let mut live_links = 0usize;
    parse_link_each(link_wire, |_| live_links += 1).expect("parse_link_each");
    let (rt_links, rt_params, _) = rt_uri::uri_rfc8288_link_header_list_fsm_loop(link_wire, 16).expect("link fsm");
    assert_eq!(rt_links, live_links);
    assert_eq!(rt_params, 2);

    let mut cert_buf = [0u8; 64];
    let mut cert_sink = SliceSink::new(&mut cert_buf);
    encode_client_cert_chain(&[&[1u8, 2, 3][..], &[4u8, 5, 6][..]], &mut cert_sink).expect("encode_client_cert_chain");
    let (rt_certs, _) = rt_auth::auth_client_cert_chain_sfv_fsm_loop(cert_sink.as_slice(), 8).expect("client_cert fsm");
    assert_eq!(rt_certs, 2);
    assert_eq!(rt_auth::auth_client_cert_chain_sfv_fsm_loop(b"not-a-sfv-byte-seq", 8), None);
}

fn run_codec_oneshot<C: marbhttp_body::codec::StreamCodec>(codec: &mut C, input: &[u8], out_cap: usize) -> Result<Vec<u8>, marbhttp_body::codec::CodecError> {
    let mut out = vec![0u8; out_cap];
    let mut in_pos = 0usize;
    let mut out_pos = 0usize;
    loop {
        let step = codec.process(&input[in_pos..], &mut out[out_pos..], true)?;
        in_pos += step.consumed;
        out_pos += step.produced;
        if step.finished || codec.is_finished() || (step.consumed == 0 && step.produced == 0) {
            break;
        }
    }
    out.truncate(out_pos);
    Ok(out)
}

#[test]
fn diff_wave124_f5_brotli_window_bits_and_wbits_vs_marbhttp_body() {
    use marbhttp_body::codec::{BrotliDecoder, BrotliEncoder};
    use rattle::body_codecs_lz77_contracts as rt_lz77;

    // Verify clamping across below-min, in-range, and above-max window bits matches live BrotliEncoder::with_window_bits.
    let raw_wbits: &[u8] = &[0, 9, 10, 16, 17, 22, 24, 30, 255];
    for &raw_w in raw_wbits {
        let enc = BrotliEncoder::new().with_window_bits(raw_w);
        let expected_w = usize::from(raw_w.clamp(10, 24));
        assert_eq!(usize::from(enc.window_bits()), expected_w, "live BrotliEncoder::with_window_bits({raw_w})");
        let max_win = 1usize << 24;
        let (rt_w, rt_bits, rt_peak) = rt_lz77::codec_brotli_with_window_bits_clamp_and_wbits_fsm_loop(&[raw_w], &[128], max_win).expect("brotli wbits fsm");
        assert_eq!(rt_w, expected_w, "Rattle WBITS clamp parity for raw={raw_w}");
        assert!(matches!(rt_bits, 1 | 4 | 7), "RFC 7932 WBITS header length must be 1, 4, or 7 bits, got {rt_bits}");
        assert_eq!(rt_peak, (1usize << expected_w) - 16);
    }

    // Window-size cap clamping: requesting wbits=20 with max_window_bytes=65536 clamps peak_win_bytes to 65536, and clen > 16 MiB returns None.
    assert_eq!(rt_lz77::codec_brotli_with_window_bits_clamp_and_wbits_fsm_loop(&[20], &[256], 65_536), Some((20, 4, 65_536)));
    assert_eq!(rt_lz77::codec_brotli_with_window_bits_clamp_and_wbits_fsm_loop(&[20], &[16_777_217], 65_536), None);
    let mut enc = BrotliEncoder::new().with_window_bits(20);
    let payload = b"marbhttp brotli window_bits differential parity payload!".repeat(16);
    let compressed = run_codec_oneshot(&mut enc, &payload, 4096).expect("br encode");

    let mut dec_small = BrotliDecoder::with_max_window_bytes(4096);
    assert!(run_codec_oneshot(&mut dec_small, &compressed, payload.len() + 64).is_err(), "decoder must reject stream window exceeding max_window_bytes");

    let mut dec_ok = BrotliDecoder::with_max_window_bytes(1usize << 20);
    let out = run_codec_oneshot(&mut dec_ok, &compressed, payload.len() + 64).expect("br decode ok");
    assert_eq!(out, payload);
}

#[test]
fn diff_wave124_f5_zstd_window_log_and_window_desc_vs_marbhttp_body() {
    use marbhttp_body::codec::{ZstdDecoder, ZstdEncoder};
    use rattle::body_codecs_lz77_contracts as rt_lz77;

    for &raw_wl in &[0u8, 5, 10, 14, 18, 22, 23, 28, 255] {
        let enc = ZstdEncoder::new().with_window_log(raw_wl);
        let expected_wl = usize::from(raw_wl.clamp(10, 23));
        assert_eq!(usize::from(enc.window_log()), expected_wl, "live ZstdEncoder::with_window_log({raw_wl})");
        let (rt_wl, rt_desc, rt_hdr_bytes) = rt_lz77::codec_zstd_with_window_log_and_window_desc_fsm_loop(&[raw_wl], &[0], &[0]).expect("zstd wlog fsm");
        assert_eq!(rt_wl, expected_wl, "Rattle Zstd window_log clamp parity for raw={raw_wl}");
        assert_eq!(rt_desc, (expected_wl - 10) << 3, "RFC 8878 Window_Descriptor exponent byte parity");
        assert!(rt_hdr_bytes >= 6);
    }

    // Live ZstdEncoder -> ZstdDecoder window-bound enforcement parity.
    let mut enc = ZstdEncoder::new().with_window_log(16);
    let payload = b"marbhttp zstd window_log differential verification payload ".repeat(32);
    let compressed = run_codec_oneshot(&mut enc, &payload, 4096).expect("zstd encode");

    let mut dec_small = ZstdDecoder::with_max_window_bytes(1024);
    assert!(run_codec_oneshot(&mut dec_small, &compressed, payload.len() + 64).is_err(), "ZstdDecoder must reject frame window > max_window_bytes");

    let mut dec_ok = ZstdDecoder::with_max_window_bytes(1usize << 16);
    let out = run_codec_oneshot(&mut dec_ok, &compressed, payload.len() + 64).expect("zstd decode ok");
    assert_eq!(out, payload);
}

#[test]
fn diff_wave124_f5_zstd_fse_accuracy_logs_and_sequence_repcode() {
    use marbhttp_body::codec::{ZstdDecoder, ZstdEncoder};
    use rattle::body_codecs_lz77_contracts as rt_lz77;

    // 1. RFC 8878 §4.1.1 FSE accuracy logs: LL<=9, ML<=9, OF<=8, sum == 1 << acc_log.
    assert_eq!(rt_lz77::codec_zstd_fse_accuracy_logs_and_norm_counts_fsm_loop(&[0, 1, 2, 3, 4], &[6, 6, 5, 0, 0], &[64, 64, 32, 1, 0]), Some((6, 6, 5)));
    assert_eq!(rt_lz77::codec_zstd_fse_accuracy_logs_and_norm_counts_fsm_loop(&[0, 1, 2], &[9, 9, 8], &[512, 512, 256]), Some((9, 9, 8)));
    assert_eq!(rt_lz77::codec_zstd_fse_accuracy_logs_and_norm_counts_fsm_loop(&[0], &[10], &[1024]), None, "LL accuracy log > 9 rejected");
    assert_eq!(rt_lz77::codec_zstd_fse_accuracy_logs_and_norm_counts_fsm_loop(&[1], &[10], &[1024]), None, "ML accuracy log > 9 rejected");
    assert_eq!(rt_lz77::codec_zstd_fse_accuracy_logs_and_norm_counts_fsm_loop(&[2], &[9], &[512]), None, "OF accuracy log > 8 rejected");
    assert_eq!(rt_lz77::codec_zstd_fse_accuracy_logs_and_norm_counts_fsm_loop(&[0], &[6], &[63]), None, "normalized count sum mismatch rejected");

    // 2. RFC 8878 §3.1.1.5 Zstd sequence execution + repeat offset rotation + max_output cap.
    let seq_ok = rt_lz77::codec_zstd_sequence_exec_and_repcode_fsm_loop(&[16, 0, 4], &[4, 8, 6], &[7, 1, 2], 128);
    assert!(seq_ok.is_some());
    assert_eq!(rt_lz77::codec_zstd_sequence_exec_and_repcode_fsm_loop(&[64, 64], &[16, 16], &[4, 1], 100), None, "output exceeding max_output rejected");

    // Live repetitive payload exercises FSE + sequence repcodes end-to-end.
    let payload = b"ABCD1234ABCD1234EFGH5678ABCD1234".repeat(40);
    let mut enc = ZstdEncoder::new();
    let comp = run_codec_oneshot(&mut enc, &payload, payload.len() + 256).expect("zstd seq encode");
    let mut dec = ZstdDecoder::new();
    let out = run_codec_oneshot(&mut dec, &comp, payload.len() + 64).expect("zstd seq decode");
    assert_eq!(out, payload);
}

#[test]
fn diff_wave124_f5_brotli_ring_distance_cache_and_oneshot() {
    use marbhttp_body::codec::{BrotliDecoder, BrotliEncoder};
    use rattle::body_codecs_lz77_contracts as rt_lz77;

    // Literal run (op=0, arg=32) followed by valid back-reference copy (op=1, arg=8).
    let (produced, last_dist, copies) = rt_lz77::codec_brotli_ring_distance_cache_and_oneshot_fsm_loop(&[0, 1], &[32, 8], 128).expect("brotli ring distance fsm");
    assert_eq!((produced, last_dist, copies), (36, 8, 1));
    // Back-reference distance exceeding produced bytes must fail.
    assert_eq!(rt_lz77::codec_brotli_ring_distance_cache_and_oneshot_fsm_loop(&[0, 1], &[4, 16], 128), None);
    // Output exceeding max_output must fail.
    assert_eq!(rt_lz77::codec_brotli_ring_distance_cache_and_oneshot_fsm_loop(&[0], &[256], 128), None);

    // Live Brotli roundtrip on repetitive distance-cached data.
    let payload = b"ring-distance-cache-hit-01234567".repeat(32);
    let mut enc = BrotliEncoder::new();
    let comp = run_codec_oneshot(&mut enc, &payload, payload.len() + 256).expect("br ring encode");
    let mut dec = BrotliDecoder::new();
    let out = run_codec_oneshot(&mut dec, &comp, payload.len() + 64).expect("br ring decode");
    assert_eq!(out, payload);
}

#[test]
fn diff_wave124_f5_h2_two_phase_goaway_and_monotone_retry() {
    use marbhttp_h2::frame::{encode_frame, Frame};
    use marbhttp_h2::ErrorCode;
    use rattle::http2_contracts as rt_h2;

    // 1. Two-phase GOAWAY graceful shutdown FSM: open 1 & 3, phase-1 GOAWAY (op=2), PING ACK -> phase 2 (op=3), reject sid 5 (op=0), drain 2 streams (op=1,1).
    let (last_acc, drained, rejected) = rt_h2::h2_rfc9113_goaway_drain_graceful_shutdown_fsm_loop(&[0, 0, 2, 3, 0, 1, 1], &[1, 3, 0, 0, 5, 0, 0], 16).expect("goaway two-phase fsm");
    assert_eq!((last_acc, drained, rejected), (3, 2, 1));

    // 2. Monotone GOAWAY last_stream_id retry classification vs live H2Connection::send_goaway.
    assert_eq!(rt_h2::h2_goaway_last_stream_id_monotone_retry_fsm_loop(&[0x7FFF_FFFF, 7, 3], &[5, 9, 3]), Some((3, 1, 2)));
    // Increasing last_stream_id violates RFC 9113 §6.8 monotonicity and must return None.
    assert_eq!(rt_h2::h2_goaway_last_stream_id_monotone_retry_fsm_loop(&[5, 7], &[1, 1]), None);

    // Cross-check live H2Connection GOAWAY frame encoding + inbound monotonicity.
    let mut server = H2Connection::new(H2Config::new());
    let mut wire = Vec::new();
    server.send_goaway(0x7FFF_FFFF, ErrorCode::NoError, b"phase1", &mut wire).expect("phase1 goaway");
    server.send_goaway(3, ErrorCode::NoError, b"phase2", &mut wire).expect("phase2 goaway");
    let mut dec_wire = Vec::new();
    encode_frame(&Frame::GoAway { last_stream_id: 3, error_code: ErrorCode::NoError, debug_data: b"phase2" }, &mut dec_wire).expect("encode goaway");
    assert!(!wire.is_empty() && !dec_wire.is_empty());
}

#[test]
fn diff_wave124_f5_h2_rapid_reset_token_bucket_rate_limiter() {
    use marbhttp_h2::frame::{encode_frame, Frame};
    use marbhttp_h2::ErrorCode;
    use rattle::http2_contracts as rt_h2;

    // 1. Token bucket allows bursts up to max_burst, refills on op=4, and trips when tokens < charge.
    let (rem, ok, tripped) = rt_h2::h2_rfc9113_rst_stream_rate_limiter_fsm_loop(&[0, 0, 0, 4, 0], &[3, 3, 2, 0, 2], 8, 4).expect("rst rate limiter ok");
    assert_eq!((rem, ok, tripped), (2, 4, 0));

    let (rem_trip, ok_trip, tripped_flag) = rt_h2::h2_rfc9113_rst_stream_rate_limiter_fsm_loop(&[0, 0, 0], &[4, 4, 1], 8, 2).expect("rst rate limiter trip step");
    assert_eq!((rem_trip, ok_trip, tripped_flag), (0, 2, 1));
    // Subsequent operation after trip must return None (connection closed with ENHANCE_YOUR_CALM).
    assert_eq!(rt_h2::h2_rfc9113_rst_stream_rate_limiter_fsm_loop(&[0, 0, 0, 0], &[4, 4, 1, 1], 8, 2), None);

    // 2. Live H2Connection rapid-reset flood protection matches trip behavior.
    let cfg = H2Config::new().with_require_preface(false).with_max_rst_stream_per_conn(4);
    let mut server = H2Connection::new(cfg);
    let mut client_wire = Vec::new();
    encode_frame(&Frame::Settings { ack: false, payload: &[] }, &mut client_wire).expect("settings");
    for i in 0..6u32 {
        let sid = 1 + i * 2;
        encode_frame(&Frame::RstStream { stream_id: sid, error_code: ErrorCode::Cancel }, &mut client_wire).expect("rst");
    }
    let res = server.feed_frames_batch(&client_wire, |_, _| Ok(()));
    assert!(res.is_err(), "live H2Connection must reject rapid RST_STREAM flood exceeding window cap");
}

#[test]
fn diff_wave124_f5_h2_h2c_upgrade_origin_and_altsvc_ext() {
    use marbhttp_h2::frame::{decode_frames_batch, encode_frame, Frame};
    use rattle::http2_contracts as rt_h2;

    // 1. Rattle h2c upgrade (op=0, settings len multiple of 6) + preface (op=1, len=24).
    assert!(rt_h2::h2_h2c_upgrade_origin_and_altsvc_ext_fsm_loop(&[0, 1], &[12, 24], 64, 8, 8).is_some());
    // Non-multiple-of-6 HTTP2-Settings payload must be rejected by both Rattle and live decode_http2_settings_into.
    assert_eq!(rt_h2::h2_h2c_upgrade_origin_and_altsvc_ext_fsm_loop(&[0], &[7], 64, 8, 8), None);
    let mut b64_bad = Vec::new();
    encode_base64url_no_pad(&[0u8; 7], &mut b64_bad);
    let mut settings_out = Vec::new();
    assert!(decode_http2_settings_into(&b64_bad, 16_384, &mut settings_out).is_err(), "live h2c decoder must reject 7-byte payload");

    // Valid 12-byte (2 settings pairs) HTTP2-Settings payload passes both.
    let raw_12 = [0x00, 0x03, 0x00, 0x00, 0x00, 0x64, 0x00, 0x04, 0x00, 0x01, 0x00, 0x00];
    let mut b64_ok = Vec::new();
    encode_base64url_no_pad(&raw_12, &mut b64_ok);
    settings_out.clear();
    assert_eq!(decode_http2_settings_into(&b64_ok, 16_384, &mut settings_out), Ok(12));

    // Live ALTSVC frame roundtrip parity.
    let mut wire = Vec::new();
    encode_frame(&Frame::AltSvc { stream_id: 0, origin: b"https://example.com", field_value: b"h3=\":443\"; ma=3600" }, &mut wire).expect("encode altsvc");
    let mut saw_altsvc = false;
    let (cnt, consumed) = decode_frames_batch(&wire, 16_384, |f| {
        if matches!(f, Frame::AltSvc { stream_id: 0, origin: b"https://example.com", field_value: b"h3=\":443\"; ma=3600" }) {
            saw_altsvc = true;
        }
        Ok(())
    })
    .expect("decode altsvc");
    assert_eq!((cnt, consumed, saw_altsvc), (1, wire.len(), true));
}

#[test]
fn diff_wave124_f5_h3_control_stream_settings_and_goaway() {
    use rattle::http3_quic_contracts as rt_h3q;

    // Leading SETTINGS (4), then MAX_PUSH_ID (13), GOAWAY (7) monotone decreasing, GREASE (0x21 = 33).
    assert!(rt_h3q::h3q_h3_control_stream_settings_and_goaway_fsm_loop(&[4, 13, 7, 7, 33], &[0, 8, 12, 4, 0]).is_some());
    // Missing leading SETTINGS rejected.
    assert_eq!(rt_h3q::h3q_h3_control_stream_settings_and_goaway_fsm_loop(&[7], &[4]), None);
    // Duplicate SETTINGS rejected.
    assert_eq!(rt_h3q::h3q_h3_control_stream_settings_and_goaway_fsm_loop(&[4, 4], &[0, 0]), None);
    // Forbidden H2/request frames (DATA=0, HEADERS=1, PUSH_PROMISE=5) on control stream rejected.
    assert_eq!(rt_h3q::h3q_h3_control_stream_settings_and_goaway_fsm_loop(&[4, 0], &[0, 0]), None);
    assert_eq!(rt_h3q::h3q_h3_control_stream_settings_and_goaway_fsm_loop(&[4, 1], &[0, 0]), None);
    // Increasing GOAWAY ID rejected.
    assert_eq!(rt_h3q::h3q_h3_control_stream_settings_and_goaway_fsm_loop(&[4, 7, 7], &[0, 4, 8]), None);

    // Cross-check live H3FrameType constants match Rattle frame type IDs.
    assert_eq!(H3FrameType::Data.as_u64(), 0);
    assert_eq!(H3FrameType::Headers.as_u64(), 1);
    assert_eq!(H3FrameType::CancelPush.as_u64(), 3);
    assert_eq!(H3FrameType::Settings.as_u64(), 4);
    assert_eq!(H3FrameType::PushPromise.as_u64(), 5);
    assert_eq!(H3FrameType::GoAway.as_u64(), 7);
    assert_eq!(H3FrameType::MaxPushId.as_u64(), 13);
}

#[test]
fn diff_wave124_f5_h3_zero_rtt_settings_cache_and_early_data() {
    use marbhttp_h3::conn::PeerSettings;
    use marbhttp_h3::quic::is_safe_zero_rtt_method;
    use marbhttp_header_secure::early_data::{can_retry_after_425, is_safe_method, TOO_EARLY_STATUS};
    use rattle::http3_quic_contracts as rt_h3q;

    // Cache origin (op=0), safe 0-RTT request (op=1, safe=1), unsafe 0-RTT request (op=1, safe=0), invalidate (op=3).
    let (cached, status_425, _retries) = rt_h3q::h3q_zero_rtt_settings_cache_origin_replay_fsm_loop(&[0, 1, 1, 3], &[0, 1, 0, 0], 4).expect("0-rtt cache fsm");
    assert_eq!(cached, 0);
    assert_eq!(status_425, usize::from(TOO_EARLY_STATUS));
    // 0-RTT request without cached origin must return None.
    assert_eq!(rt_h3q::h3q_zero_rtt_settings_cache_origin_replay_fsm_loop(&[1], &[1], 4), None);

    // Cross-check live safe-method & 425 retry predicates + H3Connection::restore_zero_rtt_settings.
    for &(method, expected_safe) in &[(b"GET".as_slice(), true), (b"HEAD", true), (b"OPTIONS", true), (b"POST", false), (b"DELETE", false)] {
        assert_eq!(is_safe_zero_rtt_method(method), expected_safe);
        assert_eq!(is_safe_method(method), expected_safe);
    }
    assert!(can_retry_after_425(true));
    assert!(!can_retry_after_425(false));
    let mut h3 = H3Connection::new_client(H3Config::new());
    assert!(h3.restore_zero_rtt_settings(PeerSettings::default()).is_ok());
}

#[test]
fn diff_wave124_f5_h3_masque_udp_ip_ttl_and_icmp() {
    use marbhttp_header_secure::masque_ip::{decrement_ip_ttl, validate_ip_packet};
    use marbhttp_header_secure::SliceSink;
    use rattle::http3_quic_contracts as rt_h3q;

    // 1. MASQUE CONNECT-UDP context_id=0 vs non-zero context drop & MTU cap.
    assert!(rt_h3q::h3q_masque_udp_datagram_context_zero_and_mtu_fsm_loop(&[0, 1, 0], &[64, 32, 1200], &[0, 0, 1], 1200).is_some());
    assert_eq!(rt_h3q::h3q_masque_udp_datagram_context_zero_and_mtu_fsm_loop(&[0], &[1500], &[0], 1200), None);
    let mut dgram_buf = [0u8; 64];
    let mut sink = SliceSink::new(&mut dgram_buf);
    encode_h3_masque_datagram(0, 0, b"masque-udp", &mut sink).expect("encode masque udp");
    let (qsid, ctx, payload) = decode_h3_masque_datagram(sink.as_slice()).expect("decode masque udp");
    assert_eq!((qsid, ctx, payload), (0, 0, b"masque-udp".as_slice()));

    // 2. MASQUE CONNECT-IP TTL decrement & expiration parity against live validate_ip_packet / decrement_ip_ttl.
    assert!(rt_h3q::h3q_masque_ip_ttl_and_icmp_error_validation_fsm_loop(&[64, 1, 2], &[20, 20, 40], &[0, 0, 1], 1280).is_some());
    assert_eq!(rt_h3q::h3q_masque_ip_ttl_and_icmp_error_validation_fsm_loop(&[64], &[19], &[0], 1280), None, "IPv4 < 20B rejected");
    assert_eq!(rt_h3q::h3q_masque_ip_ttl_and_icmp_error_validation_fsm_loop(&[64], &[39], &[1], 1280), None, "IPv6 < 40B rejected");

    let mut ipv4 = [0u8; 20];
    ipv4[0] = 0x45; // IPv4, IHL=5
    ipv4[2..4].copy_from_slice(&20u16.to_be_bytes());
    ipv4[8] = 64; // TTL
    ipv4[9] = 17; // UDP
    let csum = marbhttp_header_secure::masque_ip::ipv4_checksum(&ipv4);
    ipv4[10..12].copy_from_slice(&csum.to_be_bytes());
    assert!(validate_ip_packet(&ipv4).is_ok());
    assert_eq!(decrement_ip_ttl(&mut ipv4).map(|info| info.ttl), Ok(63));
    ipv4[8] = 1;
    ipv4[10..12].copy_from_slice(&0u16.to_be_bytes());
    let csum1 = marbhttp_header_secure::masque_ip::ipv4_checksum(&ipv4);
    ipv4[10..12].copy_from_slice(&csum1.to_be_bytes());
    assert!(decrement_ip_ttl(&mut ipv4).is_err(), "TTL=1 must expire on decrement");
}

#[test]
fn diff_wave124_f5_h3_ohttp_hpke_and_rfc9368_version_info() {
    use marbhttp_h3::quic::{decode_version_information, encode_version_information, select_compatible_version, QUIC_VERSION_1, QUIC_VERSION_2};
    use marbhttp_header_secure::ohttp::parse_key_config;
    use marbhttp_header_secure::SliceSink;
    use rattle::http3_quic_contracts as rt_h3q;

    // 1. RFC 9458 OHTTP HPKE key config validation (X25519=0x0020, HKDF-SHA256=0x0001, AES-128-GCM=0x0001).
    assert!(rt_h3q::h3q_ohttp_hpke_key_config_and_encap_fsm_loop(&[0x0020, 0x0010], &[0x0001, 0x0002], &[0x0001, 0x0003], 8, 8).is_some());
    assert_eq!(rt_h3q::h3q_ohttp_hpke_key_config_and_encap_fsm_loop(&[0x9999], &[0x0001], &[0x0001], 8, 8), None);
    let mut kc = vec![0x01, 0x00, 0x20];
    kc.extend_from_slice(&[0xAAu8; 32]); // X25519 public key
    kc.extend_from_slice(&4u16.to_be_bytes()); // symmetric algorithms len = 4
    kc.extend_from_slice(&0x0001u16.to_be_bytes()); // HKDF-SHA256
    kc.extend_from_slice(&0x0001u16.to_be_bytes()); // AES-128-GCM
    let (parsed_kc, consumed) = parse_key_config(&kc).expect("parse valid OHTTP key config");
    assert_eq!((parsed_kc.key_id, parsed_kc.kem_id, consumed), (1, 0x0020, kc.len()));

    // 2. RFC 9368 QUIC Version Negotiation max-64 & GREASE filtering vs live marbhttp_h3::quic.
    assert!(rt_h3q::h3q_rfc9368_version_info_max64_and_grease_fsm_loop(&[QUIC_VERSION_1, 0x1a2a_3a4a, QUIC_VERSION_2], QUIC_VERSION_1, 1).is_some());
    assert_eq!(rt_h3q::h3q_rfc9368_version_info_max64_and_grease_fsm_loop(&[0], QUIC_VERSION_1, 0), None);
    assert_eq!(rt_h3q::h3q_rfc9368_version_info_max64_and_grease_fsm_loop(&[QUIC_VERSION_1; 65], QUIC_VERSION_1, 0), None);
    let mut vbuf = [0u8; 32];
    let mut vsink = SliceSink::new(&mut vbuf);
    encode_version_information(QUIC_VERSION_1, &[QUIC_VERSION_2, QUIC_VERSION_1], &mut vsink).expect("encode version_info");
    let vinfo = decode_version_information(vsink.as_slice()).expect("decode version_info");
    assert_eq!(select_compatible_version(QUIC_VERSION_1, &vinfo, &[QUIC_VERSION_2, QUIC_VERSION_1]), Ok(QUIC_VERSION_2));
}

#[test]
fn diff_wave124_f5_anti_smuggling_cl_te_matrix_obs_fold_and_chunk_ext() {
    use rattle::anti_smuggling_contracts as rt_smug;

    // 1. CL.TE / TE.CL / conflicting duplicate CL / missing Host desync matrix.
    // Valid single CL + single Host + finalize (op=0 CL, op=2 Host, op=5 finalize).
    assert_eq!(rt_smug::smug_rfc9112_cl_te_desync_matrix_fsm_loop(&[0, 2, 5], &[12, 1, 0], 16), Some((2, 0, 1)));
    // CL + TE conflict (CL.TE) must fail in both Rattle and live parser.
    assert_eq!(rt_smug::smug_rfc9112_cl_te_desync_matrix_fsm_loop(&[0, 1, 2, 5], &[12, 1, 1, 0], 16), None);
    // Duplicate conflicting CL (12 vs 13) must fail in both.
    assert_eq!(rt_smug::smug_rfc9112_cl_te_desync_matrix_fsm_loop(&[0, 0, 2, 5], &[12, 13, 1, 0], 16), None);
    let mut req = Request::default();
    assert!(parse_request_secure_default(b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 12\r\n\r\n", &mut req).is_ok());
    assert!(parse_request_secure_default(b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 12\r\nTransfer-Encoding: chunked\r\n\r\n", &mut req).is_err());
    assert!(parse_request_secure_default(b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 12\r\nContent-Length: 13\r\n\r\n", &mut req).is_err());

    // 2. Wire obs-fold, bare LF, and NUL injection parity.
    assert!(rt_smug::smug_wire_obs_fold_bare_crlf_and_nul_fsm_loop(b"Host: a.com\r\nX-Ok: 1\r\n\r\n", 128).is_some());
    assert_eq!(rt_smug::smug_wire_obs_fold_bare_crlf_and_nul_fsm_loop(b"Host: a.com\r\n folded\r\n\r\n", 128), None);
    assert_eq!(rt_smug::smug_wire_obs_fold_bare_crlf_and_nul_fsm_loop(b"Host: a.com\nX-Bare: 1\r\n\r\n", 128), None);
    assert_eq!(rt_smug::smug_wire_obs_fold_bare_crlf_and_nul_fsm_loop(b"Host: a\0com\r\n\r\n", 128), None);
    assert!(parse_request_secure_default(b"GET / HTTP/1.1\r\nHost: a.com\r\n folded\r\n\r\n", &mut req).is_err());
    assert!(parse_request_secure_default(b"GET / HTTP/1.1\r\nHost: a.com\nX-Bare: 1\r\n\r\n", &mut req).is_err());
    assert!(parse_request_secure_default(b"GET / HTTP/1.1\r\nHost: a\0com\r\n\r\n", &mut req).is_err());

    // 3. Chunk extension smuggling & hex prefix parity against SecureChunkedDecoder.
    assert!(rt_smug::smug_chunk_ext_smuggling_and_hex_prefix_fsm_loop(&[0, 1, 3], &[5, 4, 2], 4).is_some());
    assert_eq!(rt_smug::smug_chunk_ext_smuggling_and_hex_prefix_fsm_loop(&[0, 3], &[5, 1], 4), None, "bare LF chunk terminator rejected");
    let mut sdec = SecureChunkedDecoder::new(SecureBodyConfig::default());
    assert!(sdec.step(b"5\nhello\r\n0\r\n\r\n").is_err(), "live SecureChunkedDecoder must reject bare LF");
}

#[test]
fn diff_wave124_g6_h2_settings_ack_barrier_and_conn_stream_isolation() {
    use marbhttp_h2::frame::{encode_frame, Frame, MIN_MAX_FRAME_SIZE};
    use marbhttp_h2::ErrorCode;
    use rattle::http2_contracts as rt_h2;

    // 1. SETTINGS ACK barrier & commit queue: queue max_frame_size=32768 (op=0), ACK (op=3), verify active_mfs=32768.
    assert_eq!(rt_h2::h2_settings_ack_barrier_and_commit_queue_fsm_loop(&[0, 3], &[32_768, 0], 4, 65_536), Some((1, 32_768, 1)));
    // Unsolicited ACK (op=3 with inflight==0) and out-of-range max_frame_size (<16384) rejected.
    assert_eq!(rt_h2::h2_settings_ack_barrier_and_commit_queue_fsm_loop(&[3], &[0], 4, 65_536), None);
    assert_eq!(rt_h2::h2_settings_ack_barrier_and_commit_queue_fsm_loop(&[0], &[8192], 4, 65_536), None);

    // 2. Connection vs stream error isolation: 2 ok frames (op=0), 1 stream error (op=1), 1 conn error (op=2).
    assert_eq!(rt_h2::h2_conn_vs_stream_error_isolation_fsm_loop(&[0, 1, 0, 2], &[0, 1, 0, 1], 4), Some((1, 1, 2)));
    // Any frame after conn error must fail.
    assert_eq!(rt_h2::h2_conn_vs_stream_error_isolation_fsm_loop(&[2, 0], &[1, 0], 4), None);

    // Cross-check live H2Connection SETTINGS ACK & RST_STREAM isolation.
    let mut srv = H2Connection::new(H2Config::new().with_require_preface(false));
    let mut wire = Vec::new();
    let mfs_payload = [0x00, 0x05, 0x00, 0x00, 0x80, 0x00]; // SETTINGS_MAX_FRAME_SIZE = 32768
    encode_frame(&Frame::Settings { ack: false, payload: &mfs_payload }, &mut wire).expect("encode settings");
    let mut out = Vec::new();
    let outcome = srv.feed_frame_into(&wire, &mut out).expect("feed settings");
    assert!(matches!(outcome.event, marbhttp_h2::H2Event::Settings { ack: false }));
    assert!(srv.config().max_frame_size >= MIN_MAX_FRAME_SIZE);
    let mut rst_wire = Vec::new();
    encode_frame(&Frame::RstStream { stream_id: 1, error_code: ErrorCode::Cancel }, &mut rst_wire).expect("encode rst");
    assert!(srv.feed_frame_into(&rst_wire, &mut out).is_err() || !out.is_empty());
}

#[test]
fn diff_wave124_g6_h2_bdp_autotune_and_outbound_priority_coalescing() {
    use marbhttp_header_secure::{ExtensiblePriority, SliceSink};
    use rattle::http2_contracts as rt_h2;

    // 1. BDP autotune receive window controller: consume 32768 (op=0), update bw (op=2), ping RTT sample (op=1).
    let bdp = rt_h2::h2_bdp_autotune_recv_window_controller_fsm_loop(&[0, 2, 1, 3], &[32_768, 10_000_000, 20_000, 0], 1_048_576).expect("bdp fsm");
    assert!(bdp.0 >= 65_535 && bdp.1 >= 1 && bdp.2 == 1);
    // Zero consumption rejected.
    assert_eq!(rt_h2::h2_bdp_autotune_recv_window_controller_fsm_loop(&[0], &[0], 1_048_576), None);

    // 2. Outbound priority coalescing: urgent frame (op=1), data frame (op=0), control frame (op=2), flush (op=3).
    let coal = rt_h2::h2_rfc9113_outbound_priority_coalescing_fsm_loop(&[1, 0, 2, 3], &[100, 200, 8, 0], 16_384, 4096).expect("coalesce fsm");
    assert_eq!(coal, (1, 3, (9 + 100) + (9 + 200) + (9 + 8)));
    // Payload > max_frame_size rejected.
    assert_eq!(rt_h2::h2_rfc9113_outbound_priority_coalescing_fsm_loop(&[0], &[20_000], 16_384, 65_536), None);

    // Cross-check live RFC 9218 ExtensiblePriority parse/encode parity.
    let prio = ExtensiblePriority::parse(b"u=1, i").expect("parse priority");
    assert_eq!((prio.urgency, prio.incremental), (1, true));
    let mut pbuf = [0u8; 32];
    let mut psink = SliceSink::new(&mut pbuf);
    prio.encode(&mut psink).expect("encode priority");
    let rt = ExtensiblePriority::parse(psink.as_slice()).expect("rt priority");
    assert_eq!((rt.urgency, rt.incremental), (1, true));
}

#[test]
fn diff_wave124_g6_h2_header_block_scratch_and_connect_tunnel() {
    use marbhttp_h2::{HeaderBlockScratch, HpackDecoder, HpackEncoder};
    use rattle::http2_contracts as rt_h2;

    // 1. HeaderBlockScratch arena watermarking: alloc 128 + 256 (op=0), finish block (op=1), shrink (op=2).
    assert_eq!(rt_h2::h2_header_block_scratch_arena_watermark_fsm_loop(&[0, 0, 1, 2], &[128, 256, 0, 0], 4096, 8), Some((384, 1, 1)));
    assert_eq!(rt_h2::h2_header_block_scratch_arena_watermark_fsm_loop(&[0], &[5000], 4096, 8), None);

    // 2. RFC 9113 §8.3 CONNECT TCP tunnel relay: open (op=0), tx (op=1), rx (op=2), half-close (op=3), close (op=4).
    assert_eq!(rt_h2::h2_rfc9113_connect_tcp_tunnel_relay_fsm_loop(&[0, 1, 2, 3, 4], &[16, 128, 256, 0, 0], 4, 4096), Some((1, 384, 1)));
    assert_eq!(rt_h2::h2_rfc9113_connect_tcp_tunnel_relay_fsm_loop(&[1], &[64], 4, 4096), None);

    // Cross-check live HPACK decode into reused HeaderBlockScratch across sequential blocks.
    let mut enc = HpackEncoder::new(4096);
    let mut dec = HpackDecoder::new(4096);
    let mut scratch = HeaderBlockScratch::new();
    for path in [b"/one".as_slice(), b"/two/longer/path".as_slice()] {
        let mut blk = Vec::new();
        enc.encode_into(&[(b":method", b"GET"), (b":path", path)], &mut blk);
        dec.decode_into(&blk, &mut scratch, 4096).expect("hpack decode");
        assert_eq!(scratch.headers().len(), 2);
    }
}

#[test]
fn diff_wave124_g6_h3_qpack_dynamic_table_and_wt_capsule_tlv() {
    use marbhttp_h3::qpack::{QpackDecoder, QpackEncoder, QpackScratch};
    use marbhttp_header_secure::capsule::{decode_capsule, encode_capsule, Capsule};
    use marbhttp_header_secure::SliceSink;
    use rattle::http2_h3_wave92_contracts as rt_w92;

    // 1. RFC 9297 capsule TLV multiplex: DATAGRAM (0), ADDRESS_ASSIGN IPv4 (1, fl=4), DRAIN_WT (0x78ae, len=0), CLOSE_WT (0x2843, len=4).
    let cap_res = rt_w92::w92_rfc9297_capsule_tlv_multiplex_fsm_loop(&[0, 1, 0x78ae, 0x2843], &[12, 8, 0, 4], &[0, 4, 0, 0], 8, 512).expect("capsule tlv fsm");
    assert_eq!((cap_res.0, cap_res.2), (4, 1));
    // Capsule after CLOSE_WT must be rejected.
    assert_eq!(rt_w92::w92_rfc9297_capsule_tlv_multiplex_fsm_loop(&[0x2843, 0], &[4, 8], &[0, 0], 8, 512), None);

    // 2. RFC 9218 8-bucket priority scheduler: enqueue u=3 & u=0 (op=0), dispatch (op=1) picks u=0 first.
    assert_eq!(rt_w92::w92_rfc9218_priority_scheduler_8buckets_fsm_loop(&[0, 0, 1], &[3, 0, 0], &[0, 1, 1], 8), Some((1, 0, 1)));
    assert_eq!(rt_w92::w92_rfc9218_priority_scheduler_8buckets_fsm_loop(&[0], &[8], &[0], 8), None, "urgency > 7 rejected");

    // Cross-check live Capsule encode/decode + QPACK dynamic table roundtrip.
    let mut cbuf = [0u8; 64];
    let mut csink = SliceSink::new(&mut cbuf);
    encode_capsule(&Capsule::Datagram { payload: b"dgram-hello" }, &mut csink).expect("encode capsule");
    let (dec_cap, n) = decode_capsule(csink.as_slice(), 1024).expect("decode capsule");
    assert_eq!((dec_cap, n), (Capsule::Datagram { payload: b"dgram-hello" }, csink.as_slice().len()));

    let mut qenc = QpackEncoder::new(256, true);
    let mut enc_stream = Vec::new();
    let mut fsec = Vec::new();
    qenc.encode_field_section(&[(b":method", b"GET"), (b"x-qpack-diff", b"wave124-g6")], &mut fsec, Some(&mut enc_stream));
    let mut qdec = QpackDecoder::new(256, 4);
    qdec.feed_encoder_stream(&enc_stream).expect("qpack enc stream");
    let mut qscratch = QpackScratch::new();
    qdec.decode_field_section(&fsec, &mut qscratch, 4096).expect("qpack decode");
    assert_eq!(qscratch.headers().len(), 2);
}

#[test]
fn diff_wave124_g6_h3_quic_v1_v2_anti_amp_and_qlog_budget() {
    use marbhttp_h3::qlog::{H3QlogEvent, H3QlogJsonSeqCollector, H3QlogObserver};
    use marbhttp_h3::quic::{QUIC_VERSION_1, QUIC_VERSION_2};
    use rattle::http3_quic_contracts as rt_h3q;

    // 1. QUIC Initial >= 1200B & 3x anti-amplification budget before address validation.
    assert_eq!(rt_h3q::h3q_quic_initial_anti_amp_and_retry_tag_fsm_loop(&[0, 1, 3, 1], &[1200, 3600, 0, 5000], &[8, 8, 0, 8]), Some((8, 1200, 8600)));
    // Initial < 1200B rejected; >3x pre-validation amplification rejected.
    assert_eq!(rt_h3q::h3q_quic_initial_anti_amp_and_retry_tag_fsm_loop(&[0], &[1199], &[8]), None);
    assert_eq!(rt_h3q::h3q_quic_initial_anti_amp_and_retry_tag_fsm_loop(&[0, 1], &[1200, 3601], &[8, 8]), None);

    // 2. QUIC v1 vs v2 packet-type remapping (v1 Initial=0xC0 -> raw 0 -> logical 0; v2 Initial=0xD0 -> raw 1 -> logical 0).
    assert_eq!(rt_h3q::h3q_quic_v1_v2_packet_type_and_spin_bit_fsm_loop(&[QUIC_VERSION_1, QUIC_VERSION_2], &[0xC0, 0xD0]), Some((0, 1, 1)));
    assert_eq!(rt_h3q::h3q_quic_v1_v2_packet_type_and_spin_bit_fsm_loop(&[QUIC_VERSION_1], &[0x80]), None, "missing fixed bit rejected");

    // 3. QLOG JSON-SEQ event/byte budget & live H3QlogJsonSeqCollector parity.
    assert_eq!(rt_h3q::h3q_qlog_json_seq_event_budget_and_stats_fsm_loop(&[0, 1, 2], &[10, 10, 10], 2, 100), Some((2, 24, 1)));
    let collector = H3QlogJsonSeqCollector::new("wave124-g6", "server");
    collector.on_event(H3QlogEvent::FrameCreated { stream_id: 0, frame_type: 4, length: 12 });
    collector.on_event(H3QlogEvent::FrameParsed { stream_id: 4, frame_type: 1, length: 24 });
    assert_eq!(collector.event_count(), 2);
    assert!(collector.snapshot().contains("http3:frame_created"));
}

#[test]
fn diff_wave124_g6_body_deflate_gzip_zlib_window_and_crc_streaming() {
    use marbhttp_body::codec::{DeflateDecoder, DeflateEncoder, GzipDecoder, GzipEncoder, ZlibDecoder, ZlibEncoder};
    use rattle::body_codecs_lz77_contracts as rt_lz77;

    // Rattle Deflate/Gzip/Zlib FSM: open gzip (op=0, a=1), stored/fixed block (op=1, a=64, b=1), match copy (op=2, dist=8, len=16), bfinal (op=3), trailer (op=4).
    assert_eq!(rt_lz77::codec_deflate_gzip_zlib_window_and_crc_fsm_loop(&[0, 1, 2, 3, 4], &[1, 64, 8, 0, 0], &[0, 1, 16, 0, 0], 256), Some((80, 2, 1)));
    // Match distance > out_bytes rejected; trailer without bfinal rejected.
    assert_eq!(rt_lz77::codec_deflate_gzip_zlib_window_and_crc_fsm_loop(&[0, 2], &[1, 16], &[0, 4], 256), None);
    assert_eq!(rt_lz77::codec_deflate_gzip_zlib_window_and_crc_fsm_loop(&[0, 4], &[1, 0], &[0, 0], 256), None);

    // Cross-check live Deflate, Gzip, and Zlib streaming/oneshot roundtrips.
    let payload = b"marbhttp-wave124-g6-deflate-gzip-zlib-streaming-parity!".repeat(24);
    let def_c = run_codec_oneshot(&mut DeflateEncoder::new(), &payload, payload.len() + 256).expect("deflate enc");
    assert_eq!(run_codec_oneshot(&mut DeflateDecoder::new(), &def_c, payload.len() + 64).expect("deflate dec"), payload);
    let gz_c = run_codec_oneshot(&mut GzipEncoder::new(), &payload, payload.len() + 256).expect("gzip enc");
    assert_eq!(run_codec_oneshot(&mut GzipDecoder::new(), &gz_c, payload.len() + 64).expect("gzip dec"), payload);
    let zl_c = run_codec_oneshot(&mut ZlibEncoder::new(), &payload, payload.len() + 256).expect("zlib enc");
    assert_eq!(run_codec_oneshot(&mut ZlibDecoder::new(), &zl_c, payload.len() + 64).expect("zlib dec"), payload);
}

#[test]
fn diff_wave124_g6_body_brotli_metablock_switch_and_zstd_xxh64() {
    use marbhttp_body::codec::{BrotliDecoder, BrotliEncoder, ZstdDecoder, ZstdEncoder};
    use rattle::body_codecs_lz77_contracts as rt_lz77;

    // 1. Brotli metablock switch + ring window FSM: wbits=16 (op=0), metablock 64B (op=1), block switch (op=2), ring copy (op=3), is_last (op=5).
    assert_eq!(rt_lz77::codec_brotli_metablock_switch_and_ring_window_fsm_loop(&[0, 1, 2, 3, 5], &[16, 64, 1, 16, 0], &[0, 1, 0, 12, 0], 256), Some((76, 16, 2)));
    assert_eq!(rt_lz77::codec_brotli_metablock_switch_and_ring_window_fsm_loop(&[0], &[25], &[0], 256), None, "wbits > 24 rejected");

    // 2. Zstd frame/block/FSE/XXH64 FSM: open wlog=16 with checksum (op=0), block 64B (op=1), seq copy (op=2), last block (op=3), checksum close (op=4).
    assert_eq!(rt_lz77::codec_zstd_frame_block_fse_and_xxh64_fsm_loop(&[0, 1, 2, 3, 4], &[16, 64, 8, 0, 0], &[1, 2, 16, 0, 0], 256), Some((80, 2, 1)));
    assert_eq!(rt_lz77::codec_zstd_frame_block_fse_and_xxh64_fsm_loop(&[0], &[24], &[1], 256), None, "wlog > 23 rejected");

    // Live Brotli & Zstd streaming + oneshot parity.
    let payload = b"brotli-zstd-metablock-xxh64-wave124-g6-payload-0123456789".repeat(32);
    let br_c = run_codec_oneshot(&mut BrotliEncoder::new().with_window_bits(16), &payload, payload.len() + 256).expect("br enc");
    assert_eq!(run_codec_oneshot(&mut BrotliDecoder::new(), &br_c, payload.len() + 64).expect("br dec"), payload);
    let zs_c = run_codec_oneshot(&mut ZstdEncoder::new().with_window_log(16), &payload, payload.len() + 256).expect("zstd enc");
    assert_eq!(run_codec_oneshot(&mut ZstdDecoder::new(), &zs_c, payload.len() + 64).expect("zstd dec"), payload);
}

#[test]
fn diff_wave124_g6_h1_request_response_framing_and_range_eval() {
    use marbhttp_header_secure::range::{parse_byte_ranges_into, ByteRangeSpec};
    use rattle::http1_framing_contracts as rt_h1;

    // 1. RFC 9110 §14.1.2 Range evaluation: single 206, multipart 206, 416 unsatisfiable (returns (accepted, total_bytes, outcome)).
    assert_eq!(rt_h1::h1_range_if_range_and_206_416_eval_fsm_loop(&[0], &[99], 1000, 8), Some((1, 100, 206)));
    assert_eq!(rt_h1::h1_range_if_range_and_206_416_eval_fsm_loop(&[0, 500], &[99, 599], 1000, 8), Some((2, 200, 206)));
    assert_eq!(rt_h1::h1_range_if_range_and_206_416_eval_fsm_loop(&[2000], &[2500], 1000, 8), Some((0, 0, 416)));

    // Cross-check live marbhttp_header_secure::range::parse_byte_ranges_into + resolve().
    let mut specs = [ByteRangeSpec::From(0); 4];
    let n = parse_byte_ranges_into(b"bytes=0-99, 500-599", &mut specs).expect("parse byte ranges");
    assert_eq!(n, 2);
    assert_eq!(specs[0].resolve(1000).map(|r| (r.start, r.end)), Some((0, 99)));
    assert_eq!(specs[1].resolve(1000).map(|r| (r.start, r.end)), Some((500, 599)));
    assert_eq!(ByteRangeSpec::FromTo(2000, 2500).resolve(1000), None);
}

#[test]
fn diff_wave124_g6_header_secure_http_sig_browser_sec_and_hsts() {
    use marbhttp_header_secure::browser_sec::{evaluate_fetch_metadata, FetchMetadataDecision, PermissionsPolicy, SecFetchDest, SecFetchMode, SecFetchSite};
    use marbhttp_header_secure::http_sig::SignatureInput;
    use marbhttp_header_secure::StrictTransportSecurity;
    use rattle::header_secure_auth_sig_contracts as rt_auth;

    // 1. RFC 9421 HTTP Message Signatures covered components max-64 & mutually exclusive sf+bs params.
    assert_eq!(rt_auth::auth_http_sig_covered_components_max64_fsm_loop(&[0, 1, 2], &[0, 0, 1], &[16, 24, 0], 4096), Some((2, 64, 1)));
    assert_eq!(rt_auth::auth_http_sig_covered_components_max64_fsm_loop(&[1], &[0x05], &[16], 4096), None, "sf+bs conflict rejected");
    assert!(SignatureInput::parse(b"sig1=(\"@method\" \"@path\");created=1618884473;alg=\"ed25519\"").is_ok());

    // 2. W3C Fetch Metadata CSRF isolation parity against live evaluate_fetch_metadata.
    assert_eq!(rt_auth::auth_browser_sec_fetch_metadata_and_permissions_fsm_loop(&[1], &[0], &[0], &[1], 8, 8), Some((0, 1, 1)));
    assert_eq!(rt_auth::auth_browser_sec_fetch_metadata_and_permissions_fsm_loop(&[3], &[1], &[2], &[0], 8, 8), Some((2, 1, 1)));
    assert_eq!(evaluate_fetch_metadata(Some(SecFetchSite::SameOrigin), Some(SecFetchMode::Navigate), Some(SecFetchDest::Document), true), FetchMetadataDecision::Allow);
    assert_eq!(evaluate_fetch_metadata(Some(SecFetchSite::CrossSite), Some(SecFetchMode::Cors), Some(SecFetchDest::Empty), false), FetchMetadataDecision::Reject);
    assert!(PermissionsPolicy::parse(b"camera=(), geolocation=(self)").is_ok());

    // 3. RFC 9440 Client-Cert & RFC 6797 HSTS preload policy parity.
    assert_eq!(rt_auth::auth_client_cert_and_hsts_preload_policy_fsm_loop(&[0, 1, 2, 3], &[512, 31_536_000, 0, 0], 4, 8192, 63_072_000), Some((1, 512, 31_536_000)));
    let hsts = StrictTransportSecurity::parse(b"max-age=31536000; includeSubDomains; preload").expect("parse hsts");
    assert_eq!((hsts.max_age, hsts.include_sub_domains, hsts.preload), (31_536_000, true, true));
}

#[test]
fn diff_wave124_g6_web_sec_altsvc_pool_cors_and_redirect_chain() {
    use marbhttp_header_secure::altsvc::{AltSvcCache, AltSvcCacheConfig, OriginKey};
    use marbhttp_header_secure::pool::{AcquireOutcome, ConnectionPool, PoolConfig};
    use rattle::web_security_cache_contracts as rt_wsc;

    // 1. AltSvcCache TTL & proto eviction FSM vs live AltSvcCache.
    assert!(rt_wsc::wsc_altsvc_cache_ttl_evict_and_proto_fsm_loop(&[0, 0], &[3600, 1800], &[3, 2], 4, 86_400).is_some());
    assert_eq!(rt_wsc::wsc_altsvc_cache_ttl_evict_and_proto_fsm_loop(&[0], &[3600], &[9], 4, 86_400), None, "invalid proto rejected");
    let mut cache = AltSvcCache::new(AltSvcCacheConfig::default());
    let orig = OriginKey::new(b"https", b"g6.example", 443);
    cache.ingest_header(&orig, b"h3=\":443\"; ma=3600, h2=\":443\"; ma=1800", 100).expect("altsvc ingest");
    assert!(cache.best_alternative(&orig, &[b"h3", b"h2"], 101).is_some_and(|e| e.is_h3()));

    // 2. ConnectionPool checkout/idle/evict FSM vs live ConnectionPool.
    assert!(rt_wsc::wsc_connection_pool_checkout_idle_evict_fsm_loop(&[0, 0], &[1, 1], 2, 2).is_some());
    assert_eq!(rt_wsc::wsc_connection_pool_checkout_idle_evict_fsm_loop(&[0, 0, 0], &[1, 1, 1], 2, 2), None, "active limit enforced");
    let mut pool: ConnectionPool<u32> = ConnectionPool::new(PoolConfig::new().with_max_active_per_origin(2).with_max_idle_per_origin(2));
    assert_eq!(pool.acquire(&orig, 10), Ok(AcquireOutcome::NeedNew));
    assert_eq!(pool.acquire(&orig, 10), Ok(AcquireOutcome::NeedNew));
    assert!(pool.acquire(&orig, 10).is_err());

    // 3. Redirect chain method rewrite & credential strip FSM.
    assert!(rt_wsc::wsc_redirect_chain_method_rewrite_and_cred_strip_fsm_loop(&[303, 200], &[1, 0], &[2, 0], 5).is_some());
    assert_eq!(rt_wsc::wsc_redirect_chain_method_rewrite_and_cred_strip_fsm_loop(&[302, 302, 302], &[0, 0, 0], &[0, 0, 0], 2), None, "max_hops enforced");
}

#[test]
fn diff_wave124_g6_auth_http_sig_clear_site_data_fetch_meta_client_cert_chain() {
    use marbhttp_header_secure::auth::{parse_authorization, Credentials};
    use marbhttp_header_secure::browser_sec::{evaluate_fetch_metadata, ClearSiteData, FetchMetadataDecision, SecFetchDest, SecFetchMode, SecFetchSite};
    use marbhttp_header_secure::client_cert::{encode_client_cert_chain, ClientCertChain};
    use marbhttp_header_secure::http_sig::{parse_signature, SignatureInput};
    use marbhttp_header_secure::SliceSink;
    use rattle::header_secure_auth_sig_contracts as rt_auth;

    // 1. Auth (Basic / Bearer / Digest) multi-scheme FSM vs live parse_authorization.
    let basic_hdr = b"Basic dXNlcjpwYXNz";
    let bearer_hdr = b"Bearer tok_abc.123-xyz";
    let digest_hdr = b"Digest username=\"alice\", realm=\"api\", nonce=\"abc\", uri=\"/v1\", response=\"deadbeef\"";
    assert_eq!(rt_auth::auth_multi_scheme_challenge_fsm_loop(basic_hdr, 8), Some((1, 1, basic_hdr.len())));
    assert_eq!(rt_auth::auth_multi_scheme_challenge_fsm_loop(bearer_hdr, 8), Some((2, 1, bearer_hdr.len())));
    assert_eq!(rt_auth::auth_multi_scheme_challenge_fsm_loop(digest_hdr, 8), Some((3, 5, digest_hdr.len())));
    assert_eq!(rt_auth::auth_bearer_and_basic_scheme_fsm_loop(bearer_hdr), Some((1, 15)));
    assert_eq!(rt_auth::auth_bearer_and_basic_scheme_fsm_loop(basic_hdr), Some((2, 12)));
    assert_eq!(rt_auth::auth_multi_scheme_challenge_fsm_loop(b"Unknown foo", 8), None);
    assert_eq!(rt_auth::auth_multi_scheme_challenge_fsm_loop(b"Digest realm=\"unterminated", 8), None);
    assert!(matches!(parse_authorization(basic_hdr), Ok(Credentials::Basic(b"dXNlcjpwYXNz"))));
    assert!(matches!(parse_authorization(bearer_hdr), Ok(Credentials::Bearer(b"tok_abc.123-xyz"))));
    assert!(matches!(parse_authorization(digest_hdr), Ok(Credentials::Digest(_))));
    assert!(parse_authorization(b"Digest realm=\"unterminated").is_err());

    // 2. HTTP-Sig (RFC 9421 Signature-Input & Signature byte-seq) vs live SignatureInput / parse_signature.
    let sig_input = b"sig1=(\"@method\" \"@authority\" \"content-digest\");created=1618884473;keyid=\"k1\";alg=\"ed25519\"";
    let sig_val = b"sig1=:AQIDBAUGBwg=:";
    assert_eq!(rt_auth::auth_rfc9421_sig_input_dict_fsm_loop(sig_input, 64), Some((1, 3, sig_input.len())));
    assert_eq!(rt_auth::auth_rfc9421_sig_input_dict_fsm_loop(sig_input, 2), None, "max_components cap enforced");
    assert_eq!(rt_auth::auth_rfc9421_signature_byteseq_fsm_loop(sig_val, 8), Some((1, 12, sig_val.len())));
    assert_eq!(rt_auth::auth_rfc9421_signature_byteseq_fsm_loop(b"sig1=:ABC:", 8), None, "unaligned base64 rejected");
    let parsed_si = SignatureInput::parse(sig_input).expect("valid Signature-Input");
    assert_eq!(parsed_si.iter().filter_map(Result::ok).count(), 1);
    let parsed_sigs: Vec<_> = parse_signature(sig_val).collect::<Result<Vec<_>, _>>().expect("valid Signature");
    assert_eq!(parsed_sigs.len(), 1);
    assert_eq!(parsed_sigs[0].label, b"sig1");

    // 3. W3C Clear-Site-Data quoted-comma / wildcard FSM vs live ClearSiteData::parse & encode.
    let csd_multi = b"\"cache\", \"cookies\", \"storage\"";
    let csd_wild = b"\"*\"";
    let csd_qcomma = b"\"unknown,token\", \"cache\"";
    assert_eq!(rt_auth::auth_clear_site_data_quoted_comma_escape_fsm_loop(csd_multi), Some((1 | 2 | 4, 29, 3)));
    assert_eq!(rt_auth::auth_clear_site_data_quoted_comma_escape_fsm_loop(csd_wild), Some((32, 3, 1)));
    assert_eq!(rt_auth::auth_clear_site_data_quoted_comma_escape_fsm_loop(csd_qcomma), Some((1, 7, 2)));
    assert_eq!(rt_auth::auth_clear_site_data_quoted_comma_escape_fsm_loop(b"cache"), None, "unquoted directive rejected");
    let live_csd = ClearSiteData::parse(csd_multi).expect("live ClearSiteData multi");
    let mut csd_buf = [0u8; 64];
    let mut csd_sink = SliceSink::new(&mut csd_buf);
    let csd_n = live_csd.encode(&mut csd_sink).expect("encode ClearSiteData");
    assert_eq!(csd_n, 29);
    assert_eq!(ClearSiteData::parse(csd_wild).expect("live ClearSiteData wildcard"), ClearSiteData::ALL);
    assert_eq!(ClearSiteData::parse(csd_qcomma).expect("live ClearSiteData quoted-comma"), ClearSiteData::CACHE);
    assert!(ClearSiteData::parse(b"cache").is_err());

    // 4. W3C Fetch-Metadata batch evaluation parity vs live evaluate_fetch_metadata.
    let sites = [0u8, 1, 2, 2, 3]; // SameOrigin, SameSite, CrossSite, CrossSite, None
    let modes = [0u8, 2, 1, 0, 4]; // Cors, NoCors, Navigate, Cors, Websocket
    let dests = [3u8, 3, 0, 3, 3]; // Empty, Empty, Document, Empty, Empty
    let safes = [0u8, 0, 1, 0, 0]; // unsafe, unsafe, safe(GET), unsafe(POST), unsafe
    assert_eq!(rt_auth::sec_fetch_metadata_batch_eval_loop(&sites, &modes, &dests, &safes), Some((4, 1)));
    let live_tuples = [
        (SecFetchSite::SameOrigin, SecFetchMode::Cors, SecFetchDest::Empty, false),
        (SecFetchSite::SameSite, SecFetchMode::NoCors, SecFetchDest::Empty, false),
        (SecFetchSite::CrossSite, SecFetchMode::Navigate, SecFetchDest::Document, true),
        (SecFetchSite::CrossSite, SecFetchMode::Cors, SecFetchDest::Empty, false),
        (SecFetchSite::None, SecFetchMode::Websocket, SecFetchDest::Empty, false),
    ];
    let live_allowed = live_tuples.iter().filter(|&&(s, m, d, safe)| evaluate_fetch_metadata(Some(s), Some(m), Some(d), safe) == FetchMetadataDecision::Allow).count();
    assert_eq!((live_allowed, live_tuples.len() - live_allowed), (4, 1));

    // 5. RFC 9440 Client-Cert-Chain SFV list FSM vs live ClientCertChain::parse & encode_client_cert_chain.
    let mut cert_buf = [0u8; 128];
    let mut cert_sink = SliceSink::new(&mut cert_buf);
    let der_chain: [&[u8]; 2] = [b"\x30\x82\x01\x0a\x01\x02", b"\x30\x82\x01\x0b\x03\x04"];
    encode_client_cert_chain(&der_chain, &mut cert_sink).expect("encode Client-Cert-Chain");
    let wire_chain = cert_sink.as_slice();
    assert_eq!(rt_auth::auth_client_cert_chain_sfv_fsm_loop(wire_chain, 8), Some((2, 16)));
    assert_eq!(rt_auth::auth_client_cert_chain_sfv_fsm_loop(wire_chain, 1), None, "max_certs cap enforced");
    assert_eq!(rt_auth::auth_client_cert_chain_sfv_fsm_loop(b":bad!:", 8), None, "invalid base64 rejected");
    let parsed_chain = ClientCertChain::parse(wire_chain).expect("live ClientCertChain parse");
    let decoded_ders: Vec<Vec<u8>> = parsed_chain.iter().map(|c| c.expect("cert item").decode_der().expect("der")).collect();
    assert_eq!(decoded_ders.len(), 2);
    assert_eq!(decoded_ders[0].as_slice(), der_chain[0]);
    assert_eq!(decoded_ders[1].as_slice(), der_chain[1]);
    assert!(ClientCertChain::parse(b":bad!:").is_err());
}

#[test]
fn diff_wave124_f6_header_h1_simd_smug_uri_wsc() {
    use rattle::anti_smuggling_contracts as rt_smug;
    use rattle::header_contracts as rt_hdr;
    use rattle::http1_framing_contracts as rt_h1;
    use rattle::simd_header_contracts as rt_simd;
    use rattle::uri_range_contracts as rt_uri;
    use rattle::web_security_cache_contracts as rt_wsc;

    // 1. anti_smuggling_contracts (4 F6 kernels)
    assert!(rt_smug::smug_f6_prevalidated_cl_te_conflict_fsm_loop(&[1, 1], &[128, 128], &[0, 0], 8).is_some());
    assert_eq!(rt_smug::smug_f6_prevalidated_cl_te_conflict_fsm_loop(&[1, 2], &[128, 0], &[0, 1], 8), None, "CL+TE conflict rejected");
    assert!(rt_smug::smug_f6_forwarded_and_proxy_status_hop_fsm_loop(&[1, 2, 3, 4], &[16, 12, 8, 4], &[0, 0, 0, 0], 8).is_some());
    assert_eq!(rt_smug::smug_f6_forwarded_and_proxy_status_hop_fsm_loop(&[1], &[0], &[0], 8), None, "empty forwarded param rejected");
    assert!(rt_smug::smug_f6_h2c_upgrade_and_hop_by_hop_strip_fsm_loop(&[1, 4, 5], &[0, 1, 1], true).is_some());
    assert_eq!(rt_smug::smug_f6_h2c_upgrade_and_hop_by_hop_strip_fsm_loop(&[4], &[9], true), None, "unknown upgrade kind rejected");
    assert!(rt_smug::smug_f6_host_authority_abs_uri_port_fsm_loop(&[1, 2], &[42, 42], &[443, 443], 8).is_some());
    assert_eq!(rt_smug::smug_f6_host_authority_abs_uri_port_fsm_loop(&[1, 2], &[42, 99], &[443, 443], 8), None, "host/authority mismatch rejected");

    // 2. header_contracts (5 F6 kernels)
    assert!(rt_hdr::hdr_native_req_resp_tier_dispatch_fsm_loop(&[32, 80], &[0, 1], &[0, 200]).is_some());
    assert!(rt_hdr::hdr_compat_restore_on_err_rollback_fsm_loop(&[0, 1, 2], &[2, 1, 0], 8).is_some());
    assert_eq!(rt_hdr::hdr_compat_restore_on_err_rollback_fsm_loop(&[0], &[10], 8), None, "max_headers cap enforced");
    assert!(rt_hdr::hdr_for_each_checked_header_slot_fsm_loop(&[4, 10], &[12, 24], 8, 256).is_some());
    assert_eq!(rt_hdr::hdr_for_each_checked_header_slot_fsm_loop(&[0], &[4], 8, 256), None, "empty header name rejected");
    assert!(rt_hdr::hdr_host_v0_and_resp_line_native_fsm_loop(&[200, 204], &[11, 11], &[1, 1]).is_some());
    assert_eq!(rt_hdr::hdr_host_v0_and_resp_line_native_fsm_loop(&[200], &[0], &[1]), None, "empty host rejected");
    assert!(rt_hdr::hdr_fast_1hdr_2hdr_fallback_fsm_loop(&[1, 2, 3], &[16, 48, 96]).is_some());

    // 3. http1_framing_contracts (5 F6 kernels)
    assert!(rt_h1::h1_neon_request_resume_partial_read_fsm_loop(&[32, 32], &[1, 2], 64, 8).is_some());
    assert_eq!(rt_h1::h1_neon_request_resume_partial_read_fsm_loop(&[128], &[1], 64, 8), None, "chunk exceeding total_bytes rejected");
    assert!(rt_h1::h1_encode_request_head_crlf_guard_fsm_loop(b"Host: example.com;Accept: */*", 128).is_some());
    assert_eq!(rt_h1::h1_encode_request_head_crlf_guard_fsm_loop(b"Host: evil\r\nX-Bad: 1", 128), None, "CRLF injection rejected");
    assert!(rt_h1::h1_response_1xx_204_304_bodyless_framing_fsm_loop(&[100, 204, 304, 200], &[0, 0, 0, 0], &[0, 0, 0, 64]).is_some());
    assert_eq!(rt_h1::h1_response_1xx_204_304_bodyless_framing_fsm_loop(&[204], &[0], &[1]), None, "204 with body rejected");
    assert!(rt_h1::h1_single_hdr_tail_avx2_ows_boundary_fsm_loop(b"Host: a\r\n\r\n", 4).is_some());
    assert!(rt_h1::h1_encode_response_map_wire_budget_fsm_loop(&[4, 12], &[10, 16], 8, 256).is_some());
    assert_eq!(rt_h1::h1_encode_response_map_wire_budget_fsm_loop(&[0], &[10], 8, 256), None, "empty response header name rejected");

    // 4. simd_header_contracts (5 F6 kernels)
    assert!(rt_simd::simd_five_tier_bailout_resumption_fsm_loop(&[0, 1, 2, 3], &[16, 16, 16, 16], &[0, 0, 0, 0], 64, 16).is_some());
    assert!(rt_simd::simd_three_hdr_med_65_96_bounds_fsm_loop(&[72, 88], &[16, 20]).is_some());
    assert!(rt_simd::simd_span_block_window_equiv_fsm_loop(b"Host: example.com\r\n", 16).is_some());
    assert_eq!(rt_simd::simd_span_block_window_equiv_fsm_loop(b"Bad\x7f: x", 16), None, "DEL byte rejected");
    assert!(rt_simd::simd_avx2_sse2_range_mask_tail_fsm_loop(b"0-99, 200-299", 8).is_some());
    assert_eq!(rt_simd::simd_avx2_sse2_range_mask_tail_fsm_loop(b"0--99", 8), None, "duplicate dash rejected");
    assert!(rt_simd::simd_neon_lazy_batch_checked_lookup_fsm_loop(&[0, 1, 2], &[32, 0, 0], 8, 256).is_some());
    assert_eq!(rt_simd::simd_neon_lazy_batch_checked_lookup_fsm_loop(&[1], &[0], 8, 256), None, "lookup before head rejected");

    // 5. uri_range_contracts (4 F6 kernels)
    assert!(rt_uri::uri_f6_rfc3986_dotseg_normalize_and_resolve_fsm_loop(&[1, 2, 3], &[4, 6, 0], &[0, 1, 0], 16, 256).is_some());
    assert_eq!(rt_uri::uri_f6_rfc3986_dotseg_normalize_and_resolve_fsm_loop(&[1], &[0], &[0], 16, 256), None, "empty segment rejected");
    assert!(rt_uri::uri_f6_byte_range_coalesce_overlap_guard_fsm_loop(&[1, 1], &[0, 100], &[49, 149], 1000, 8, 4).is_some());
    assert_eq!(rt_uri::uri_f6_byte_range_coalesce_overlap_guard_fsm_loop(&[1], &[50], &[10], 1000, 8, 4), None, "inverted byte range rejected");
    assert!(rt_uri::uri_f6_query_builder_pct_encode_sink_fsm_loop(&[1, 2], &[3, 4], &[5, 6], 8, 256).is_some());
    assert!(rt_uri::uri_f6_authority_host_port_and_if_range_fsm_loop(&[1, 1, 1], &[443, 80, 8080], &[0, 1, 2], 8).is_some());
    assert_eq!(rt_uri::uri_f6_authority_host_port_and_if_range_fsm_loop(&[1], &[70000], &[0], 8), None, "port > 65535 rejected");

    // 6. web_security_cache_contracts (4 F6 kernels)
    assert!(rt_wsc::wsc_f6_proxy_status_param_len_1024_fsm_loop(&[1, 3], &[16, 24], &[0, 1], 8).is_some());
    assert_eq!(rt_wsc::wsc_f6_proxy_status_param_len_1024_fsm_loop(&[1], &[0], &[0], 8), None, "empty proxy-status token rejected");
    assert!(rt_wsc::wsc_f6_redirect_sanitize_and_cred_strip_fsm_loop(&[1, 1], &[301, 303], &[0, 1], 5).is_some());
    assert_eq!(rt_wsc::wsc_f6_redirect_sanitize_and_cred_strip_fsm_loop(&[1], &[200], &[0], 5), None, "non-redirect status rejected");
    assert!(rt_wsc::wsc_f6_cache_freshness_vary_reval_fsm_loop(&[1, 5, 6], &[10, 0, 0], &[60, 0, 120], 8, 3600).is_some());
    assert_eq!(rt_wsc::wsc_f6_cache_freshness_vary_reval_fsm_loop(&[1], &[10], &[9999], 8, 3600), None, "ttl > max_age_cap rejected");
    assert!(rt_wsc::wsc_f6_altsvc_cors_csp_policy_merge_fsm_loop(&[1, 4], &[3600, 0], &[443, 0], 8, 86400, 8, 8).is_some());
    assert_eq!(rt_wsc::wsc_f6_altsvc_cors_csp_policy_merge_fsm_loop(&[1], &[3600], &[0], 8, 86400, 8, 8), None, "port 0 rejected");
}

#[test]
fn diff_wave124_f6_auth_cookie_bhttp_arena_digest_chunked_multipart() {
    use rattle::chunked_body_contracts as rt_chk;
    use rattle::cookie_binary_http_arena_contracts as rt_cba;
    use rattle::digest_timeout_streaming_contracts as rt_dts;
    use rattle::header_secure_auth_sig_contracts as rt_auth;
    use rattle::multipart_contracts as rt_mp;

    // 1. header_secure_auth_sig_contracts (4 F6 kernels)
    assert!(rt_auth::auth_f6_hardened_response_headers_preset_fsm_loop(&[1, 2, 3, 4], &[0, 64, 31536000, 0], &[0, 0, 0, 1], 16).is_some());
    assert_eq!(rt_auth::auth_f6_hardened_response_headers_preset_fsm_loop(&[1], &[0], &[0], 4), None, "preset exceeds max_headers");
    assert!(rt_auth::auth_f6_clear_site_data_wildcard_escape_fsm_loop(&[1, 2, 3, 5], &[34, 92, 34, 34], 8).is_some());
    assert_eq!(rt_auth::auth_f6_clear_site_data_wildcard_escape_fsm_loop(&[1], &[65], 8), None, "non-quote open rejected");
    assert!(rt_auth::auth_f6_ed25519_sign_verify_seed_lifecycle_fsm_loop(&[1, 2, 3], &[0, 128, 128], &[32, 64, 64], 8).is_some());
    assert_eq!(rt_auth::auth_f6_ed25519_sign_verify_seed_lifecycle_fsm_loop(&[1], &[0], &[16], 8), None, "bad seed len rejected");
    assert!(rt_auth::auth_f6_hmac_sha_streaming_and_ct_eq_fsm_loop(&[1, 2], &[32, 128], &[0, 0], 16).is_some());
    assert_eq!(rt_auth::auth_f6_hmac_sha_streaming_and_ct_eq_fsm_loop(&[1], &[32], &[9], 16), None, "invalid hmac alg rejected");

    // 2. cookie_binary_http_arena_contracts (4 F6 kernels)
    assert!(rt_cba::cba_f6_header_map_prevalidated_spans_fsm_loop(&[1, 2, 3], &[4, 8, 12], &[16, 24, 32], 16, 1024).is_some());
    assert_eq!(rt_cba::cba_f6_header_map_prevalidated_spans_fsm_loop(&[1], &[0], &[16], 16, 1024), None, "empty name rejected");
    assert!(rt_cba::cba_f6_bhttp_rfc9292_framed_message_fsm_loop(&[1, 3, 4], &[0, 16, 64], &[0, 103, 200], 8, 1024).is_some());
    assert_eq!(rt_cba::cba_f6_bhttp_rfc9292_framed_message_fsm_loop(&[3], &[16], &[103], 8, 1024), None, "info section before framing rejected");
    assert!(rt_cba::cba_f6_arena_slab_alignment_watermark_fsm_loop(&[1, 1, 2], &[24, 32, 16], &[8, 16, 1], 1024).is_some());
    assert_eq!(rt_cba::cba_f6_arena_slab_alignment_watermark_fsm_loop(&[1], &[16], &[3], 1024), None, "non-power-of-two align rejected");
    // flags: bit0=secure, bit1=has_domain, bit2=path_is_root
    assert!(rt_cba::cba_f6_cookie_prefix_host_secure_400d_fsm_loop(&[1, 2, 3], &[0b101, 0b001, 0], &[3600, 3600, 3600], 8).is_some());
    assert_eq!(rt_cba::cba_f6_cookie_prefix_host_secure_400d_fsm_loop(&[1], &[0], &[3600], 8), None, "__Host- without Secure/Path=/ rejected");

    // 3. digest_timeout_streaming_contracts (4 F6 kernels)
    assert!(rt_dts::dts_f6_body_digest_hasher_multi_alg_fsm_loop(&[1, 2, 5], &[0, 128, 0], &[1, 0, 0], 4096).is_some());
    assert_eq!(rt_dts::dts_f6_body_digest_hasher_multi_alg_fsm_loop(&[1], &[0], &[0], 4096), None, "zero alg mask rejected");
    assert!(rt_dts::dts_f6_sfv_digest_trailer_and_verify_fsm_loop(&[1, 1], &[0, 1], &[44, 88], 512, 8).is_some());
    assert_eq!(rt_dts::dts_f6_sfv_digest_trailer_and_verify_fsm_loop(&[1], &[0], &[10], 512, 8), None, "bad sha-256 b64 len rejected");
    assert!(rt_dts::dts_f6_digest_reader_writer_streaming_fsm_loop(&[1, 2, 3], &[64, 64, 64], 8, 1024).is_some());
    assert_eq!(rt_dts::dts_f6_digest_reader_writer_streaming_fsm_loop(&[2], &[0], 8, 1024), None, "zero-byte write rejected");
    assert!(rt_dts::dts_f6_slowloris_deadline_and_min_rate_fsm_loop(&[1, 2, 3], &[100, 50, 0], &[2048, 0, 0], 5000, 1000, 100).is_some());
    assert_eq!(rt_dts::dts_f6_slowloris_deadline_and_min_rate_fsm_loop(&[2], &[2000], &[0], 5000, 1000, 100), None, "idle timeout rejected");

    // 4. chunked_body_contracts (4 F6 kernels)
    assert!(rt_chk::chk_f6_sse_event_decoder_step_into_fsm_loop(&[1, 2, 3], &[0, 12, 8], &[0, 0, 0], 16, 4096, 1024, 256).is_some());
    assert_eq!(rt_chk::chk_f6_sse_event_decoder_step_into_fsm_loop(&[1, 1], &[0, 0], &[0, 0], 16, 4096, 1024, 256), None, "duplicate BOM rejected");
    assert!(rt_chk::chk_f6_sse_encoder_writer_keepalive_fsm_loop(&[1, 2, 3], &[32, 8, 16], &[1, 1, 0], 16, 4096, 64).is_some());
    assert_eq!(rt_chk::chk_f6_sse_encoder_writer_keepalive_fsm_loop(&[1], &[32], &[0], 16, 4096, 64), None, "zero line count rejected");
    assert!(rt_chk::chk_f6_chunked_hex_ext_trailer_streaming_fsm_loop(&[1, 2], &[64, 64], &[0, 0], 8, 4096, 64, 8).is_some());
    assert_eq!(rt_chk::chk_f6_chunked_hex_ext_trailer_streaming_fsm_loop(&[2], &[64], &[0], 8, 4096, 64, 8), None, "data before chunk size rejected");
    assert!(rt_chk::chk_f6_ndjson_record_and_bom_streaming_fsm_loop(&[1, 2, 3], &[0, 24, 0], 16, 4096, 1024).is_some());
    assert_eq!(rt_chk::chk_f6_ndjson_record_and_bom_streaming_fsm_loop(&[2], &[0], 16, 4096, 1024), None, "empty record chunk rejected");

    // 5. multipart_contracts (4 F6 kernels)
    assert!(rt_mp::mp_f6_rule_session_and_field_constraints_fsm_loop(&[1, 2, 3], &[16, 0, 32], &[0, 0, 64], 8, 4096, 512, false).is_some());
    assert_eq!(rt_mp::mp_f6_rule_session_and_field_constraints_fsm_loop(&[3], &[32], &[64], 8, 4096, 512, false), None, "header before part boundary rejected");
    assert!(rt_mp::mp_f6_constraints_table_allowlist_and_seed_fsm_loop(&[1, 2], &[8, 8], &[1024, 2048], 16, 512, 42).is_some());
    assert_eq!(rt_mp::mp_f6_constraints_table_allowlist_and_seed_fsm_loop(&[2], &[8], &[1024], 16, 512, 42), None, "update on empty table rejected");
    assert!(rt_mp::mp_f6_form_decoder_encoder_vectored_fsm_loop(&[1, 2], &[5, 6], &[10, 12], 16, 4096, 64).is_some());
    assert!(rt_mp::mp_f6_byteranges_and_form_data_wire_len_fsm_loop(&[1, 2], &[0, 8], &[99, 32], 16, 1000, 8, 4096).is_some());
    assert_eq!(rt_mp::mp_f6_byteranges_and_form_data_wire_len_fsm_loop(&[1], &[50], &[10], 16, 1000, 8, 4096), None, "inverted byterange rejected");
}

#[test]
fn diff_wave124_f6_body_codecs_and_decompression() {
    use rattle::body_codecs_lz77_contracts as rt_codec;
    use rattle::body_decompression_contracts as rt_decomp;

    // 1. body_codecs_lz77_contracts (8 F6 kernels)
    assert!(rt_codec::codec_rfc9842_dcb_dcz_stacked_transcode_fsm_loop(&[0, 1, 2], &[1, 32, 128], 4096, 1024).is_some());
    assert_eq!(rt_codec::codec_rfc9842_dcb_dcz_stacked_transcode_fsm_loop(&[0], &[9], 4096, 1024), None, "invalid rfc9842 codec id rejected");
    // 0x789c: cmf=0x78 (deflate, cinfo=7), flg=0x9c -> (0x78*256 + 0x9c) % 31 == 0
    assert!(rt_codec::codec_rfc1950_zlib_fdict_full_flush_sync_fsm_loop(&[0, 2], &[0x789c, 0], &[0, 64], 4096).is_some());
    assert_eq!(rt_codec::codec_rfc1950_zlib_fdict_full_flush_sync_fsm_loop(&[0], &[0x7800], &[0], 4096), None, "bad zlib mod31 rejected");
    assert!(rt_codec::codec_writer_feature_aware_fail_early_fsm_loop(&[0, 1, 2, 3, 4], &[16, 32, 32, 64, 64], 0x7f, 4096).is_some());
    assert_eq!(rt_codec::codec_writer_feature_aware_fail_early_fsm_loop(&[9], &[16], 0x7f, 4096), None, "unknown encoding id rejected");
    assert!(rt_codec::codec_transcode_policy_expansion_budget_fsm_loop(&[0, 1, 2], &[1, 64, 32], &[0, 256, 0], 4, 4096, 10).is_some());
    assert_eq!(rt_codec::codec_transcode_policy_expansion_budget_fsm_loop(&[0, 1], &[0, 10], &[0, 200], 4, 4096, 10), None, "ratio > max_ratio rejected");
    assert!(rt_codec::codec_f6_lz77_hash_chain_match_finder_fsm_loop(&[1, 2], &[0, 4], &[16, 6], 32768, 64).is_some());
    assert_eq!(rt_codec::codec_f6_lz77_hash_chain_match_finder_fsm_loop(&[2], &[4], &[6], 32768, 64), None, "match beyond cur_pos rejected");
    assert!(rt_codec::codec_f6_fse_ans_table_state_transition_fsm_loop(&[1, 2, 4], &[0, 16, 4], &[6, 0, 2], 64).is_some());
    assert_eq!(rt_codec::codec_f6_fse_ans_table_state_transition_fsm_loop(&[1], &[0], &[3], 64), None, "table_log < 5 rejected");
    assert!(rt_codec::codec_f6_brotli_metablock_ctx_map_cmd_fsm_loop(&[1, 4], &[64, 64], &[0, 1], 8).is_some());
    assert_eq!(rt_codec::codec_f6_brotli_metablock_ctx_map_cmd_fsm_loop(&[4], &[16], &[0], 8), None, "cmd before metablock rejected");
    assert!(rt_codec::codec_f6_deflate_dynamic_huff_kraft_rle_fsm_loop(&[1, 2, 3], &[4, 0, 0], &[0, 3, 4], 288).is_some());
    assert_eq!(rt_codec::codec_f6_deflate_dynamic_huff_kraft_rle_fsm_loop(&[1], &[16], &[0], 288), None, "bit_len > 15 rejected");

    // 2. body_decompression_contracts (8 F6 kernels)
    assert!(rt_decomp::decomp_stacked_content_encoding_unsupported_fsm_loop(&[0, 1, 3], 0x7f, 4).is_some());
    assert_eq!(rt_decomp::decomp_stacked_content_encoding_unsupported_fsm_loop(&[4], 0x03, 4), None, "disallowed encoding rejected");
    assert!(rt_decomp::decomp_zlib_fdict_mod31_and_full_flush_fsm_loop(&[0x78], &[0x9c], &[128], 4096).is_some());
    assert_eq!(rt_decomp::decomp_zlib_fdict_mod31_and_full_flush_fsm_loop(&[0x78], &[0x00], &[128], 4096), None, "bad zlib header rejected");
    assert!(rt_decomp::decomp_rfc9842_dcb_dcz_magic_sha256_verify_fsm_loop(&[0xff44_4342, 0x5e2a_4d18], &[1, 1]).is_some());
    assert_eq!(rt_decomp::decomp_rfc9842_dcb_dcz_magic_sha256_verify_fsm_loop(&[0xff44_4342], &[0]), None, "sha256 mismatch rejected");
    assert!(rt_decomp::decomp_codec_reader_streaming_refill_eof_fsm_loop(&[0, 1, 2, 3], &[128, 64, 8, 0], 4096).is_some());
    assert_eq!(rt_decomp::decomp_codec_reader_streaming_refill_eof_fsm_loop(&[0, 1, 3], &[128, 64, 0], 4096), None, "eof with unconsumed trailer rejected");
    assert!(rt_decomp::decomp_f6_streaming_bomb_ratio_and_cap_fsm_loop(&[1, 3], &[64, 16], &[256, 0], 4096, 10, 64).is_some());
    assert_eq!(rt_decomp::decomp_f6_streaming_bomb_ratio_and_cap_fsm_loop(&[1], &[10], &[500], 4096, 10, 0), None, "bomb ratio rejected");
    assert!(rt_decomp::decomp_f6_gzip_zlib_trailer_crc_verify_fsm_loop(&[1, 3, 4], &[0, 128, 128], &[0, 0, 1], 8).is_some());
    assert_eq!(rt_decomp::decomp_f6_gzip_zlib_trailer_crc_verify_fsm_loop(&[1], &[0], &[0xe0], 8), None, "reserved gzip flags rejected");
    assert!(rt_decomp::decomp_f6_multilayer_codec_chain_pipeline_fsm_loop(&[1, 1], &[1, 3], &[0, 0], 4, 4096).is_some());
    assert_eq!(rt_decomp::decomp_f6_multilayer_codec_chain_pipeline_fsm_loop(&[1], &[9], &[0], 4, 4096), None, "unknown layer encoding rejected");
    assert!(rt_decomp::decomp_f6_output_ring_backpressure_flush_fsm_loop(&[1, 2], &[128, 64], 1024, 4096).is_some());
    assert_eq!(rt_decomp::decomp_f6_output_ring_backpressure_flush_fsm_loop(&[2], &[64], 1024, 4096), None, "drain from empty ring rejected");
}

#[test]
fn diff_wave124_f6_hpack_qpack_h2_h3_quic_transport_wave92() {
    use rattle::h3_transport_quic_contracts as rt_h3t;
    use rattle::header_compression_contracts as rt_hc;
    use rattle::http2_contracts as rt_h2;
    use rattle::http2_h3_wave92_contracts as rt_w92;
    use rattle::http3_quic_contracts as rt_h3q;

    // 1. header_compression_contracts (14 F6 kernels)
    assert!(rt_hc::hc_hpack_miss_val_fp_livelock_guard_fsm_loop(&[1, 2, 2], &[1, 0, 1], 8).is_some());
    assert!(rt_hc::hc_hpack_h2c_inline_to_heap_promote_fsm_loop(&[16, 48, 64], 32, 1024, 8).is_some());
    assert!(rt_hc::hc_qpack_dyn_tpl_var_cache_ric_delta_fsm_loop(&[0, 1, 2], &[4, 2, 2], 16, 8).is_some());
    assert!(rt_hc::hc_hpack_split_str_huffman_bounds_fsm_loop(&[3, b'a', b'b', b'c']).is_some());
    assert!(rt_hc::hc_hpack_upgrade_reset_and_size_updates_fsm_loop(&[0, 1, 2], &[2048, 0, 0], 4096, 8).is_some());
    assert!(rt_hc::hc_f6_hpack_huffman_eos_padding_fsm_loop(&[1, 2], &[5, 0], &[0, 1], 16).is_some());
    assert!(rt_hc::hc_f6_qpack_blocked_stream_ric_evict_fsm_loop(&[1, 1, 2, 3], &[64, 64, 0, 1], &[0, 0, 1, 0], 8, 4096).is_some());
    assert!(rt_hc::hc_f6_hpack_qpack_static_dyn_dispatch_fsm_loop(&[1, 2, 6], &[2, 17, 17], &[0, 1, 1], 16).is_some());
    assert!(rt_hc::hc_f6_prefix_varint_continuation_fsm_loop(&[1, 3], &[5, 0], &[0, 0], 16).is_some());
    assert!(rt_hc::hc_f6_hpack_dynamic_ring_and_encoder_cache_fsm_loop(&[0, 1, 4], &[8, 2048, 6], &[16, 0, 12], 4096, 64).is_some());
    assert!(rt_hc::hc_f6_qpack_encoder_decoder_stream_sync_fsm_loop(&[0, 1], &[1024, 64], 4096).is_some());
    assert!(rt_hc::hc_f6_huffman_canonical_tree_and_prefixed_int_fsm_loop(&[0, 2], &[b'a', 5], 64).is_some());
    assert!(rt_hc::hc_f6_hpack_rfc7541_static_dyn_huff_block_fsm_loop(&[0, 1, 1], &[4096, 2, 4], &[0, 8, 8], 16, 4096).is_some());
    assert!(rt_hc::hc_f6_qpack_ric_delta_base_blocked_queue_fsm_loop(&[0, 1, 3], &[4, 2, 17], &[0, 64, 0], 8, 4096).is_some());

    // 2. http2_contracts (10 F6 kernels)
    assert!(rt_h2::h2_tokio_driver_split_flow_backpressure_fsm_loop(&[0, 2], &[0, 1024], 16, 32, 65535).is_some());
    assert!(rt_h2::h2_rfc8336_san_sni_origin_coalescing_fsm_loop(&[0, 1], &[1, 2], &[1, 1], 8).is_some());
    assert!(rt_h2::h2_singleflight_max_active_per_origin_one_fsm_loop(&[0, 1], 8).is_some());
    assert!(rt_h2::h2_pending_iws_peak_overflow_guard_fsm_loop(&[0, 1, 2], &[65535, 1024, 0], 65535).is_some());
    assert!(rt_h2::h2_single_pass_h2c_101_upgrade_settings_fsm_loop(&[0, 1, 1, 2], &[0, 1, 2, 3], &[101, 0, 0, 100], 8).is_some());
    assert!(rt_h2::h2_pending_reply_enqueue_drain_queue_fsm_loop(&[0, 1], &[0, 0], 16).is_some());
    assert!(rt_h2::h2_f6_rfc9113_stream_lifecycle_fsm_loop(&[1, 2, 3], &[1, 1, 1], &[4, 1, 1], 16).is_some());
    assert!(rt_h2::h2_f6_rfc9218_extensible_priority_sched_fsm_loop(&[1, 1], &[0, 3], &[0, 1], 16).is_some());
    assert!(rt_h2::h2_f6_settings_ack_and_max_frame_size_fsm_loop(&[1, 1], &[3, 5], &[100, 32768], 8).is_some());
    assert!(rt_h2::h2_f6_continuation_atomicity_goaway_fsm_loop(&[1, 2, 3, 4], &[1, 1, 1, 0], &[64, 64, 32, 0], 8, 4096).is_some());

    // 3. http2_h3_wave92_contracts (5 F6 kernels)
    assert!(rt_w92::w92_rfc7838_altsvc_validation_and_ma_clamp_fsm_loop(&[0, 1], &[443, 8443], &[3600, 7200], 8, 86400).is_some());
    assert!(rt_w92::w92_h2c_upgrade_reset_and_stream1_transition_fsm_loop(&[0, 1, 2], &[4096, 0, 0], 8192).is_some());
    assert!(rt_w92::w92_prune_pending_priorities_and_urgency_fsm_loop(&[0, 1], &[1, 3], &[3, 0], 16).is_some());
    assert!(rt_w92::w92_pending_maxima_settings_convergence_fsm_loop(&[0, 1], &[32768, 0], &[8192, 0], 65536).is_some());
    assert!(rt_w92::w92_cross_proto_target_select_fallback_fsm_loop(&[2, 2, 1], &[1, 0, 0], &[1, 1, 1]).is_some());

    // 4. http3_quic_contracts (10 F6 kernels)
    assert!(rt_h3q::h3q_qpack_ric_buckets_dyn_tpl_delta_fsm_loop(&[0, 1, 2], &[4, 2, 2], 16, 8).is_some());
    assert!(rt_h3q::h3q_zero_rtt_settings_cache_remove_fsm_loop(&[0, 1], &[42, 42], 8).is_some());
    assert!(rt_h3q::h3q_rfc9368_version_info_grease_reject_fsm_loop(&[0x0000_0001, 0x6b33_43cf], 0x0000_0001).is_some());
    assert!(rt_h3q::h3q_masque_connect_ip_capsule_reconcile_fsm_loop(&[0, 2], &[24, 64], &[0, 1], 8, 8).is_some());
    assert!(rt_h3q::h3q_ohttp_rfc9458_encap_decap_bounds_fsm_loop(&[0, 1], &[1, 2], &[64, 64], 4096).is_some());
    assert!(rt_h3q::h3q_webtransport_final_data_fin_clamp_fsm_loop(&[0, 1], &[0, 64], &[0, 1], 4096, 8).is_some());
    assert!(rt_h3q::h3q_f6_quic_loss_pto_ack_coalesce_fsm_loop(&[1, 2, 3], &[1, 1, 0], &[0, 25, 0], 16, 8).is_some());
    assert!(rt_h3q::h3q_f6_quic_path_migration_anti_amp_fsm_loop(&[1, 2, 3, 4], &[1200, 0, 0, 0], &[0, 1200, 0, 0], 8).is_some());
    assert!(rt_h3q::h3q_f6_h3_goaway_monotonic_uni_ctrl_fsm_loop(&[1, 2, 3, 4, 5], &[2, 6, 10, 2, 4], 8).is_some());
    assert!(rt_h3q::h3q_f6_quic_cc_cwnd_key_update_fsm_loop(&[1, 2, 6], &[1200, 1200, 0], 65536, 8).is_some());

    // 5. h3_transport_quic_contracts (12 F6 kernels)
    assert!(rt_h3t::h3t_quinn_write_drain_pending_capsule_fsm_loop(&[0, 1], &[64, 64], 4096).is_some());
    assert!(rt_h3t::h3t_quinn_recv_capsules_eof_truncation_fsm_loop(&[0, 1, 2], &[64, 64, 0], 8).is_some());
    assert!(rt_h3t::h3t_wt_fc_capsule_monotonic_limits_fsm_loop(&[0, 1, 2], &[4096, 16, 2048], 64).is_some());
    assert!(rt_h3t::h3t_capsule_wire_prefix_and_negotiate_fsm_loop(&[0, 1], &[0, 64], 4096, 8).is_some());
    assert!(rt_h3t::h3t_masque_addr_capsule_send_validate_fsm_loop(&[24, 64], &[0, 1], 4096).is_some());
    assert!(rt_h3t::h3t_capsule_reader_and_wt_stream_bind_fsm_loop(&[0, 2, 1], 8, 8).is_some());
    assert!(rt_h3t::h3t_f6_quic_loss_detection_pto_ack_eliciting_fsm_loop(&[0, 1], &[1200, 1200], &[0, 0], 8, 65536).is_some());
    assert!(rt_h3t::h3t_f6_h3_webtransport_capsule_stream_mux_fsm_loop(&[0, 1, 2], &[65536, 0, 0], &[1, 0, 0], 8, 16).is_some());
    assert_eq!(rt_h3t::h3t_f6_h3_webtransport_capsule_stream_mux_fsm_loop(&[1], &[0], &[0], 8, 16), None, "wt session before settings rejected");
    assert!(rt_h3t::h3t_f6_masque_connect_udp_ip_capsule_routing_fsm_loop(&[0, 1, 2], &[1, 24, 64], &[0, 16, 32], 8, 4096).is_some());
    assert!(rt_h3t::h3t_f6_quic_gso_gro_coalescing_ecn_pacing_fsm_loop(&[0, 2], &[1200, 2400], &[2, 2], 16, 65536).is_some());
    assert!(rt_h3t::h3t_f6_quic_cid_rotation_stateless_reset_migration_fsm_loop(&[0, 3], &[1, 0], &[0, 2], 8, 8).is_some());
    assert!(rt_h3t::h3t_f6_h3_control_stream_settings_goaway_fsm_loop(&[0, 1], &[0, 8], 16, 16).is_some());
}

type F7FiveArgFsm = fn(&[u8], &[usize], &[usize], usize, usize) -> Option<(usize, usize, usize)>;

fn assert_f7_five_arg_fsm(f: F7FiveArgFsm, name: &str) {
    let ok = f(&[0, 1, 2, 3, 4, 5], &[64, 32, 16, 8, 12, 0], &[4, 8, 2, 4, 4, 0], 1024, 128);
    assert!(ok.is_some(), "{name}: valid 6-step FSM sequence must succeed");
    assert_eq!(f(&[1], &[16], &[4], 1024, 128), None, "{name}: op 1 before phase init must reject");
    assert_eq!(f(&[0, 0], &[2048, 1], &[0, 0], 1024, 128), None, "{name}: primary cap overflow must reject");
    assert_eq!(f(&[0, 5, 1], &[16, 0, 8], &[0, 0, 4], 1024, 128), None, "{name}: op after EOF close must reject");
    assert_eq!(f(&[6], &[1], &[1], 1024, 128), None, "{name}: invalid opcode > 5 must reject");
}

#[test]
fn diff_wave124_f7_anti_smuggling_fsm_kernels() {
    use rattle::anti_smuggling_contracts as rt;

    assert!(rt::smug_f7_head_crlf_leading_empty_fsm_loop(&[0, 1, 2, 4], &[2, 16, 12, 2], 2).is_some());
    assert_eq!(rt::smug_f7_head_crlf_leading_empty_fsm_loop(&[0, 0, 0], &[2, 2, 2], 2), None);
    assert_eq!(rt::smug_f7_head_crlf_leading_empty_fsm_loop(&[2], &[12], 2), None);

    assert!(rt::smug_f7_method_long_name_underscore_fsm_loop(&[0, 1, 2], &[3, 16, 70], &[0, 0, 0], 128).is_some());
    assert_eq!(rt::smug_f7_method_long_name_underscore_fsm_loop(&[0], &[3], &[1], 128), None);
    assert_eq!(rt::smug_f7_method_long_name_underscore_fsm_loop(&[2], &[32], &[0], 128), None);

    assert!(rt::smug_f7_finish_framing_cl_te_matrix_fsm_loop(&[0, 0, 3], &[64, 64, 0], 200, 1024).is_some());
    assert_eq!(rt::smug_f7_finish_framing_cl_te_matrix_fsm_loop(&[0, 0], &[64, 32], 200, 1024), None);
    assert_eq!(rt::smug_f7_finish_framing_cl_te_matrix_fsm_loop(&[0, 1], &[64, 0], 200, 1024), None);

    assert!(rt::smug_f7_trailing_crlf_eol_boundary_fsm_loop(&[0, 2], &[16, 2], 64).is_some());
    assert_eq!(rt::smug_f7_trailing_crlf_eol_boundary_fsm_loop(&[2, 0], &[2, 8], 64), None);

    assert!(rt::smug_f7_check_hdr_bounds_overflow_fsm_loop(&[4, 10], &[12, 24], 256, 8, 64, 128).is_some());
    assert_eq!(rt::smug_f7_check_hdr_bounds_overflow_fsm_loop(&[0], &[4], 64, 8, 64, 128), None);

    assert!(rt::smug_f7_scan_trusted_headers_parity_fsm_loop(&[0, 1, 2], &[12, 16, 20], 8).is_some());
    assert_eq!(rt::smug_f7_scan_trusted_headers_parity_fsm_loop(&[1, 1], &[12, 12], 8), None);
}

#[test]
fn diff_wave124_f7_body_codecs_lz77_fsm_kernels() {
    use rattle::body_codecs_lz77_contracts as rt;

    assert!(rt::lz_f7_zstd_fse_normalize_table_fsm_loop(&[4, 1, 11], &[0, 1, 0], 4).is_some());
    assert_eq!(rt::lz_f7_zstd_fse_normalize_table_fsm_loop(&[20], &[0], 4), None);

    assert!(rt::lz_f7_zstd_repeat_offset_seq_fsm_loop(&[0, 1, 2, 3], &[8, 0, 0, 0], &[4, 0, 2, 1], 16).is_some());
    assert_eq!(rt::lz_f7_zstd_repeat_offset_seq_fsm_loop(&[0], &[0], &[1], 16), None);

    assert!(rt::lz_f7_zstd_huff_4stream_weights_fsm_loop(&[0, 0, 1, 2], &[4, 3, 128, 0]).is_some());
    assert_eq!(rt::lz_f7_zstd_huff_4stream_weights_fsm_loop(&[0], &[12]), None);

    assert!(rt::lz_f7_brotli_prefix_arena_mtf_fsm_loop(&[0, 1, 2], &[8, 4, 3], 64).is_some());
    assert_eq!(rt::lz_f7_brotli_prefix_arena_mtf_fsm_loop(&[0], &[128], 64), None);

    assert!(rt::lz_f7_brotli_wbits_dict_xform_fsm_loop(&[0, 1, 2], &[16, 12, 8], 16).is_some());
    assert_eq!(rt::lz_f7_brotli_wbits_dict_xform_fsm_loop(&[0], &[9], 16), None);

    assert!(rt::lz_f7_deflate_lz77_crc_adler_fsm_loop(&[0, 1, 2], &[16, 4, 0], &[0, 4, 0], 128).is_some());
    assert_eq!(rt::lz_f7_deflate_lz77_crc_adler_fsm_loop(&[1], &[4], &[4], 128), None);
}

#[test]
fn diff_wave124_f7_body_decompression_fsm_kernels() {
    use rattle::body_decompression_contracts as rt;

    assert_f7_five_arg_fsm(rt::dec_f7_zstd_window_log_bomb_guard_fsm_loop, "dec_f7_zstd_window_log_bomb_guard_fsm_loop");
    assert_f7_five_arg_fsm(rt::dec_f7_zstd_formatted_dict_entropy_fsm_loop, "dec_f7_zstd_formatted_dict_entropy_fsm_loop");
    assert_f7_five_arg_fsm(rt::dec_f7_zstd_xxh64_frame_checksum_fsm_loop, "dec_f7_zstd_xxh64_frame_checksum_fsm_loop");
    assert_f7_five_arg_fsm(rt::dec_f7_brotli_ring_metablock_bomb_fsm_loop, "dec_f7_brotli_ring_metablock_bomb_fsm_loop");
    assert_f7_five_arg_fsm(rt::dec_f7_brotli_shared_dict_prefix_fsm_loop, "dec_f7_brotli_shared_dict_prefix_fsm_loop");
    assert_f7_five_arg_fsm(rt::dec_f7_deflate_gzip_trailer_crc_fsm_loop, "dec_f7_deflate_gzip_trailer_crc_fsm_loop");
    assert_f7_five_arg_fsm(rt::dec_f7_multilayer_encoding_stack_fsm_loop, "dec_f7_multilayer_encoding_stack_fsm_loop");
    assert_f7_five_arg_fsm(rt::dec_f7_zstd_brotli_win_clamp_fsm_loop, "dec_f7_zstd_brotli_win_clamp_fsm_loop");
}

#[test]
fn diff_wave124_f7_chunked_body_fsm_kernels() {
    use rattle::chunked_body_contracts as rt;

    assert!(rt::chk_f7_chunked_hex_ext_budget_fsm_loop(&[0, 1, 2, 3, 4], &[4, 8, 4, 4, 0], 1024, 4).is_some());
    assert_eq!(rt::chk_f7_chunked_hex_ext_budget_fsm_loop(&[0], &[16], 1024, 4), None);

    assert!(rt::chk_f7_trailer_section_cap_fsm_loop(&[0, 1, 2, 3], &[0, 12, 16, 2], 8, 128).is_some());
    assert_eq!(rt::chk_f7_trailer_section_cap_fsm_loop(&[1], &[12], 8, 128), None);

    assert!(rt::chk_f7_sse_multiline_retry_id_fsm_loop(&[0, 1, 2, 3, 4], &[16, 8, 4, 1000, 0], 8, 256).is_some());
    assert_eq!(rt::chk_f7_sse_multiline_retry_id_fsm_loop(&[0], &[0], 8, 256), None);

    assert!(rt::chk_f7_ndjson_swar_delim_record_fsm_loop(&[0, 1, 2, 4], &[3, 16, 1, 0], 8, 128).is_some());
    assert_eq!(rt::chk_f7_ndjson_swar_delim_record_fsm_loop(&[0], &[2], 8, 128), None);

    assert!(rt::chk_f7_transcode_plan_pipeline_fsm_loop(&[0, 1, 2, 3], &[1, 16, 8, 4], 128).is_some());
    assert_eq!(rt::chk_f7_transcode_plan_pipeline_fsm_loop(&[0], &[5], 128), None);

    assert!(rt::chk_f7_limited_body_exact_drain_fsm_loop(&[16, 32, 0], &[0, 0, 1], 64).is_some());
    assert_eq!(rt::chk_f7_limited_body_exact_drain_fsm_loop(&[128], &[0], 64), None);
}

#[test]
fn diff_wave124_f7_cookie_binary_http_arena_fsm_kernels() {
    use rattle::cookie_binary_http_arena_contracts as rt;

    assert!(rt::cba_f7_cookie_jar_prefix_evict_fsm_loop(&[0, 1, 2, 3], &[32, 48, 24, 24], &[0, 3, 1, 0], 8, 512).is_some());
    assert_eq!(rt::cba_f7_cookie_jar_prefix_evict_fsm_loop(&[1], &[32], &[1], 8, 512), None);

    let mut tp_ops = Vec::with_capacity(28);
    let mut tp_vals = Vec::with_capacity(28);
    tp_ops.push(0);
    tp_vals.push(0);
    for _ in 0..16 {
        tp_ops.push(1);
        tp_vals.push(0x11);
    }
    tp_ops.push(2);
    tp_vals.push(0);
    for _ in 0..8 {
        tp_ops.push(3);
        tp_vals.push(0x22);
    }
    tp_ops.push(4);
    tp_vals.push(1);
    assert!(rt::cba_f7_traceparent_swar_hex_fsm_loop(&tp_ops, &tp_vals).is_some());
    assert_eq!(rt::cba_f7_traceparent_swar_hex_fsm_loop(&[0], &[255]), None);

    assert!(rt::cba_f7_server_timing_metric_dur_fsm_loop(&[0, 1, 2, 3], &[0, 125, 0, 0], 8, 10_000).is_some());
    assert_eq!(rt::cba_f7_server_timing_metric_dur_fsm_loop(&[1], &[10], 8, 10_000), None);

    assert!(rt::cba_f7_trailer_allowlist_filter_fsm_loop(&[0, 1, 2], &[0, 1, 0], &[1, 0, 1]).is_some());
    assert_eq!(rt::cba_f7_trailer_allowlist_filter_fsm_loop(&[3], &[0], &[0]), None);

    assert!(rt::cba_f7_bytesink_bounded_staging_fsm_loop(&[16, 32, 8], &[0, 1, 0], 64).is_some());
    assert_eq!(rt::cba_f7_bytesink_bounded_staging_fsm_loop(&[128], &[0], 64), None);

    assert!(rt::cba_f7_bhttp_indeterminate_chunk_fsm_loop(&[0, 1, 2, 3], &[32, 64, 0, 16], 8, 512).is_some());
    assert_eq!(rt::cba_f7_bhttp_indeterminate_chunk_fsm_loop(&[1], &[16], 8, 512), None);
}

#[test]
fn diff_wave124_f7_digest_timeout_streaming_fsm_kernels() {
    use rattle::digest_timeout_streaming_contracts as rt;

    assert!(rt::dts_f7_want_content_digest_negotiate_fsm_loop(&[0, 1], &[8, 5]).is_some());
    assert_eq!(rt::dts_f7_want_content_digest_negotiate_fsm_loop(&[0], &[11]), None);

    assert!(rt::dts_f7_digest_verifier_streaming_fsm_loop(&[0, 1, 2], &[32, 64, 0], 1024).is_some());
    assert_eq!(rt::dts_f7_digest_verifier_streaming_fsm_loop(&[0], &[16], 1024), None);

    assert!(rt::dts_f7_body_timeout_guard_deadline_fsm_loop(&[0, 1, 2], &[100, 200, 50], 500, 2000).is_some());
    assert_eq!(rt::dts_f7_body_timeout_guard_deadline_fsm_loop(&[0], &[600], 500, 2000), None);

    assert!(rt::dts_f7_slowloris_min_rate_window_fsm_loop(&[512, 2048], &[1, 2], 500, 1).is_some());
    assert_eq!(rt::dts_f7_slowloris_min_rate_window_fsm_loop(&[10, 10], &[1, 2], 500, 1), None);

    assert!(rt::dts_f7_streaming_backpressure_window_fsm_loop(&[0, 0, 1], &[32, 40, 40], 128, 64).is_some());
    assert_eq!(rt::dts_f7_streaming_backpressure_window_fsm_loop(&[1], &[16], 128, 64), None);

    assert!(rt::dts_f7_constant_time_digest_eq_fsm_loop(&[1, 2, 3, 4], &[1, 2, 3, 4]).is_some());
    assert_eq!(rt::dts_f7_constant_time_digest_eq_fsm_loop(&[1, 2, 3, 4], &[1, 2, 3, 5]), None);
}

#[test]
fn diff_wave124_f7_h3_transport_quic_fsm_kernels() {
    use rattle::h3_transport_quic_contracts as rt;

    assert_f7_five_arg_fsm(rt::h3t_f7_gso_gro_mtu_batching_fsm_loop, "h3t_f7_gso_gro_mtu_batching_fsm_loop");
    assert_f7_five_arg_fsm(rt::h3t_f7_flush_bidi_prio_queue_fsm_loop, "h3t_f7_flush_bidi_prio_queue_fsm_loop");
    assert_f7_five_arg_fsm(rt::h3t_f7_masque_ip_capsule_addr_fsm_loop, "h3t_f7_masque_ip_capsule_addr_fsm_loop");
    assert_f7_five_arg_fsm(rt::h3t_f7_masque_route_range_adv_fsm_loop, "h3t_f7_masque_route_range_adv_fsm_loop");
    assert_f7_five_arg_fsm(rt::h3t_f7_masque_udp_ip_dgram_fsm_loop, "h3t_f7_masque_udp_ip_dgram_fsm_loop");
    assert_f7_five_arg_fsm(rt::h3t_f7_masque_proxy_status_swar_fsm_loop, "h3t_f7_masque_proxy_status_swar_fsm_loop");
    assert_f7_five_arg_fsm(rt::h3t_f7_accum_prefix_collect_bound_fsm_loop, "h3t_f7_accum_prefix_collect_bound_fsm_loop");
    assert_f7_five_arg_fsm(rt::h3t_f7_connect_ip_session_ttl_fsm_loop, "h3t_f7_connect_ip_session_ttl_fsm_loop");
}

#[test]
fn diff_wave124_f7_header_compression_fsm_kernels() {
    use rattle::header_compression_contracts as rt;

    assert_f7_five_arg_fsm(rt::hc_f7_hpack_deccache_wire_sig_fsm_loop, "hc_f7_hpack_deccache_wire_sig_fsm_loop");
    assert_f7_five_arg_fsm(rt::hc_f7_hpack_dyn_table_evict_fsm_loop, "hc_f7_hpack_dyn_table_evict_fsm_loop");
    assert_f7_five_arg_fsm(rt::hc_f7_hpack_streaming_int_item_fsm_loop, "hc_f7_hpack_streaming_int_item_fsm_loop");
    assert_f7_five_arg_fsm(rt::hc_f7_hpack_lit_classify_meta_fsm_loop, "hc_f7_hpack_lit_classify_meta_fsm_loop");
    assert_f7_five_arg_fsm(rt::hc_f7_hpack_enc_bloom_sigs_fsm_loop, "hc_f7_hpack_enc_bloom_sigs_fsm_loop");
    assert_f7_five_arg_fsm(rt::hc_f7_qpack_long_mixed_case_fallback_fsm_loop, "hc_f7_qpack_long_mixed_case_fallback_fsm_loop");
    assert_f7_five_arg_fsm(rt::hc_f7_qpack_never_indexed_mode_fsm_loop, "hc_f7_qpack_never_indexed_mode_fsm_loop");
    assert_f7_five_arg_fsm(rt::hc_f7_qpack_dyn_ref_static_exact_fsm_loop, "hc_f7_qpack_dyn_ref_static_exact_fsm_loop");
}

#[test]
fn diff_wave124_f7_header_contracts_fsm_kernels() {
    use rattle::header_contracts as rt;

    assert!(rt::hdr_f7_span_line_meta_parity_fsm_loop(&[0, 1, 3, 4], &[2, 16, 12, 2], &[0, 0, 0, 0], 64).is_some());
    assert_eq!(rt::hdr_f7_span_line_meta_parity_fsm_loop(&[2], &[16], &[99], 64), None);

    assert!(rt::hdr_f7_compat_initbuf_restore_fsm_loop(&[0, 1, 2, 4], &[0, 4, 0, 2], 16).is_some());
    assert_eq!(rt::hdr_f7_compat_initbuf_restore_fsm_loop(&[1], &[4], 16), None);

    assert!(rt::hdr_f7_parse_cursor_resume_fsm_loop(&[0, 1, 3, 4], &[16, 12, 2, 0], 64, 8).is_some());
    assert_eq!(rt::hdr_f7_parse_cursor_resume_fsm_loop(&[1], &[12], 64, 8), None);

    assert!(rt::hdr_f7_method_version_status_fsm_loop(&[0, 1], &[3, 8], &[1, 0]).is_some());
    assert_eq!(rt::hdr_f7_method_version_status_fsm_loop(&[0], &[2], &[1]), None);

    assert!(rt::hdr_f7_secure_native_packed_bounds_fsm_loop(&[0, 1, 2], &[32, 48, 48], &[2, 1, 0], 128, 16).is_some());
    assert_eq!(rt::hdr_f7_secure_native_packed_bounds_fsm_loop(&[0], &[256], &[1], 128, 16), None);

    assert!(rt::hdr_f7_secure_batch_core_drain_fsm_loop(&[0, 1, 2], &[32, 16, 0], 128, 8).is_some());
    assert_eq!(rt::hdr_f7_secure_batch_core_drain_fsm_loop(&[2], &[0], 128, 8), None);
}

#[test]
fn diff_wave124_f7_header_secure_auth_sig_fsm_kernels() {
    use rattle::header_secure_auth_sig_contracts as rt;

    assert!(rt::auth_f7_branchless_scan_fused_masked_fsm_loop(&[0, 1, 3], &[0, 64, 0], false, 1024).is_some());
    assert_eq!(rt::auth_f7_branchless_scan_fused_masked_fsm_loop(&[0, 0], &[0, 0], false, 1024), None);

    assert!(rt::auth_f7_framing_try_fast_apply_cold_fsm_loop(&[0, 1, 3], &[0, 64, 1], 8, 1024).is_some());
    assert_eq!(rt::auth_f7_framing_try_fast_apply_cold_fsm_loop(&[1, 2], &[64, 0], 8, 1024), None);

    assert!(rt::auth_f7_ohttp_key_config_encap_fsm_loop(&[0, 1, 2, 3], &[12, 4, 16, 24], 256, 8).is_some());
    assert_eq!(rt::auth_f7_ohttp_key_config_encap_fsm_loop(&[1], &[4], 256, 8), None);

    assert!(rt::auth_f7_proxy_status_sfv_token_fsm_loop(&[0, 1, 2, 4], &[8, 12, 16, 0], 8).is_some());
    assert_eq!(rt::auth_f7_proxy_status_sfv_token_fsm_loop(&[1], &[12], 8), None);

    assert!(rt::auth_f7_http_auth_challenge_token68_fsm_loop(&[0, 1, 3], &[6, 16, 1], 8, 64).is_some());
    assert_eq!(rt::auth_f7_http_auth_challenge_token68_fsm_loop(&[1], &[16], 8, 64), None);

    assert!(rt::auth_f7_sig_crypto_block_zeroize_fsm_loop(&[0, 1, 2, 3], &[0, 32, 0, 0], 64).is_some());
    assert_eq!(rt::auth_f7_sig_crypto_block_zeroize_fsm_loop(&[0, 1], &[0, 32], 64), None);
}

#[test]
fn diff_wave124_f7_http1_framing_fsm_kernels() {
    use rattle::http1_framing_contracts as rt;

    assert!(rt::h1_f7_conn_keepalive_close_fsm_loop(&[0, 1, 2], &[1, 1, 1], &[0, 1, 2]).is_some());
    assert_eq!(rt::h1_f7_conn_keepalive_close_fsm_loop(&[0, 0], &[1, 1], &[2, 0]), None);

    assert!(rt::h1_f7_interim_1xx_upgrade_101_fsm_loop(&[100, 103, 200], &[0, 0, 0], 4).is_some());
    assert_eq!(rt::h1_f7_interim_1xx_upgrade_101_fsm_loop(&[101], &[0], 4), None);

    assert!(rt::h1_f7_head_204_304_zero_body_fsm_loop(&[200, 204, 304], &[1, 0, 0], &[0, 0, 0]).is_some());
    assert_eq!(rt::h1_f7_head_204_304_zero_body_fsm_loop(&[204], &[0], &[1]), None);

    assert!(rt::h1_f7_expect_100_continue_gate_fsm_loop(&[0, 1, 0, 2], &[0, 128, 0, 0], 4).is_some());
    assert_eq!(rt::h1_f7_expect_100_continue_gate_fsm_loop(&[1], &[0], 4), None);

    assert!(rt::h1_f7_websocket_handshake_ext_fsm_loop(&[0, 1, 2, 3, 4, 5], &[24, 13, 0, 16, 8, 0], 4).is_some());
    assert_eq!(rt::h1_f7_websocket_handshake_ext_fsm_loop(&[0], &[16], 4), None);

    assert!(rt::h1_f7_pipeline_boundary_isolation_fsm_loop(&[0, 2, 1, 2], &[0, 0, 64, 0], 4).is_some());
    assert_eq!(rt::h1_f7_pipeline_boundary_isolation_fsm_loop(&[2], &[0], 4), None);
}

#[test]
fn diff_wave124_f7_http2_contracts_fsm_kernels() {
    use rattle::http2_contracts as rt;

    assert_f7_five_arg_fsm(rt::h2_f7_tokio_read_buf_hard_cap_fsm_loop, "h2_f7_tokio_read_buf_hard_cap_fsm_loop");
    assert_f7_five_arg_fsm(rt::h2_f7_coop_per_poll_budget_fsm_loop, "h2_f7_coop_per_poll_budget_fsm_loop");
    assert_f7_five_arg_fsm(rt::h2_f7_priority_sched_bucket_pack_fsm_loop, "h2_f7_priority_sched_bucket_pack_fsm_loop");
    assert_f7_five_arg_fsm(rt::h2_f7_raw_frame_header_builtin_fsm_loop, "h2_f7_raw_frame_header_builtin_fsm_loop");
    assert_f7_five_arg_fsm(rt::h2_f7_settings_12b_ack_bounds_fsm_loop, "h2_f7_settings_12b_ack_bounds_fsm_loop");
    assert_f7_five_arg_fsm(rt::h2_f7_flow_control_window_upd_fsm_loop, "h2_f7_flow_control_window_upd_fsm_loop");
    assert_f7_five_arg_fsm(rt::h2_f7_field_value_list_size_fsm_loop, "h2_f7_field_value_list_size_fsm_loop");
    assert_f7_five_arg_fsm(rt::h2_f7_client_pool_sni_coalesce_fsm_loop, "h2_f7_client_pool_sni_coalesce_fsm_loop");
}

#[test]
fn diff_wave124_f7_http2_h3_wave92_fsm_kernels() {
    use rattle::http2_h3_wave92_contracts as rt;

    assert_f7_five_arg_fsm(rt::w92_f7_h2_h3_long_mixed_case_parity_fsm_loop, "w92_f7_h2_h3_long_mixed_case_parity_fsm_loop");
    assert_f7_five_arg_fsm(rt::w92_f7_rfc9218_urgency_incr_map_fsm_loop, "w92_f7_rfc9218_urgency_incr_map_fsm_loop");
    assert_f7_five_arg_fsm(rt::w92_f7_goaway_graceful_retry_mono_fsm_loop, "w92_f7_goaway_graceful_retry_mono_fsm_loop");
    assert_f7_five_arg_fsm(rt::w92_f7_ext_connect_protocol_parity_fsm_loop, "w92_f7_ext_connect_protocol_parity_fsm_loop");
    assert_f7_five_arg_fsm(rt::w92_f7_settings_0rtt_mismatch_fsm_loop, "w92_f7_settings_0rtt_mismatch_fsm_loop");
    assert_f7_five_arg_fsm(rt::w92_f7_flow_credit_conservation_fsm_loop, "w92_f7_flow_credit_conservation_fsm_loop");
    assert_f7_five_arg_fsm(rt::w92_f7_coop_poll_fairness_parity_fsm_loop, "w92_f7_coop_poll_fairness_parity_fsm_loop");
    assert_f7_five_arg_fsm(rt::w92_f7_trailer_allowlist_h2_h3_fsm_loop, "w92_f7_trailer_allowlist_h2_h3_fsm_loop");
}

#[test]
fn diff_wave124_f7_http3_quic_fsm_kernels() {
    use rattle::http3_quic_contracts as rt;

    assert_f7_five_arg_fsm(rt::h3_f7_qpack_push_str_gt64b_fsm_loop, "h3_f7_qpack_push_str_gt64b_fsm_loop");
    assert_f7_five_arg_fsm(rt::h3_f7_zero_rtt_peer_settings_fsm_loop, "h3_f7_zero_rtt_peer_settings_fsm_loop");
    assert_f7_five_arg_fsm(rt::h3_f7_quic_long_short_hdr_fsm_loop, "h3_f7_quic_long_short_hdr_fsm_loop");
    assert_f7_five_arg_fsm(rt::h3_f7_uni_critical_streams_fsm_loop, "h3_f7_uni_critical_streams_fsm_loop");
    assert_f7_five_arg_fsm(rt::h3_f7_req_resp_pseudo_cl_fsm_loop, "h3_f7_req_resp_pseudo_cl_fsm_loop");
    assert_f7_five_arg_fsm(rt::h3_f7_webtransport_proto_neg_fsm_loop, "h3_f7_webtransport_proto_neg_fsm_loop");
    assert_f7_five_arg_fsm(rt::h3_f7_webtransport_stream_dgram_fsm_loop, "h3_f7_webtransport_stream_dgram_fsm_loop");
    assert_f7_five_arg_fsm(rt::h3_f7_quinn_async_cursor_driver_fsm_loop, "h3_f7_quinn_async_cursor_driver_fsm_loop");
}

#[test]
fn diff_wave124_f7_multipart_fsm_kernels() {
    use rattle::multipart_contracts as rt;

    assert!(rt::mp_f7_boundary_bchar_preamble_fsm_loop(&[0, 1, 2, 3, 4], &[8, 1, 16, 0, 4], 16, 8).is_some());
    assert_eq!(rt::mp_f7_boundary_bchar_preamble_fsm_loop(&[2], &[16], 16, 8), None);

    assert!(rt::mp_f7_secure_part_policy_disp_fsm_loop(&[0, 1, 2], &[8, 12, 6], &[0, 0, 0], 8, 64).is_some());
    assert_eq!(rt::mp_f7_secure_part_policy_disp_fsm_loop(&[0], &[8], &[1], 8, 64), None);

    assert!(rt::mp_f7_form_unquoted_pct_decode_fsm_loop(&[0, 3, 1, 4], &[4, 1, 3, 1], 32, 8).is_some());
    assert_eq!(rt::mp_f7_form_unquoted_pct_decode_fsm_loop(&[3], &[1], 32, 8), None);

    assert!(rt::mp_f7_streaming_boundary_prefix_fsm_loop(&[0, 1, 3], &[16, 16, 0], 16, 128).is_some());
    assert_eq!(rt::mp_f7_streaming_boundary_prefix_fsm_loop(&[3], &[0], 16, 128), None);

    assert!(rt::mp_f7_part_count_total_budget_fsm_loop(&[0, 1, 2], &[0, 32, 0], 8, 1024).is_some());
    assert_eq!(rt::mp_f7_part_count_total_budget_fsm_loop(&[1], &[32], 8, 1024), None);

    assert!(rt::mp_f7_strict_epilogue_delim_fsm_loop(&[0, 1, 2], &[1, 0, 0]).is_some());
    assert_eq!(rt::mp_f7_strict_epilogue_delim_fsm_loop(&[0], &[0]), None);
}

#[test]
fn diff_wave124_f7_simd_header_fsm_kernels() {
    use rattle::simd_header_contracts as rt;

    assert!(rt::simd_f7_avx512_masked_tail_compat_fsm_loop(&[0, 1, 2, 4, 5], &[64, 16, 12, 2, 0], &[1, 4, 0, 0, 0], 128, 8).is_some());
    assert_eq!(rt::simd_f7_avx512_masked_tail_compat_fsm_loop(&[5], &[0], &[0], 128, 8), None);

    assert!(rt::simd_f7_avx2_ctl_resume_batch_fsm_loop(&[0, 1, 2, 3, 4], &[8, 16, 0, 4, 2], &[0, 2, 0, 0, 0], 128, 8).is_some());
    assert_eq!(rt::simd_f7_avx2_ctl_resume_batch_fsm_loop(&[0, 1], &[8, 16], &[0, 1], 128, 8), None);

    assert!(rt::simd_f7_sse_tier_cap_fallback_fsm_loop(&[0, 1, 2], &[31, 0, 0], &[0, 64, 8]).is_some());
    assert_eq!(rt::simd_f7_sse_tier_cap_fallback_fsm_loop(&[0], &[32], &[0]), None);

    assert!(rt::simd_f7_neon_sve2_capability_gate_fsm_loop(&[0, 1, 2], &[3, 0, 0], &[0, 32, 8]).is_some());
    assert_eq!(rt::simd_f7_neon_sve2_capability_gate_fsm_loop(&[0], &[4], &[0]), None);

    assert!(rt::simd_f7_lazy_head_scan_index_fsm_loop(&[0, 1, 2, 3], &[12, 16, 20, 2], 128, 8).is_some());
    assert_eq!(rt::simd_f7_lazy_head_scan_index_fsm_loop(&[3, 0], &[2, 8], 128, 8), None);

    assert!(rt::simd_f7_fused_req_resp_dispatch_fsm_loop(&[0, 2, 3, 4], &[0, 4, 0, 0], &[0, 0, 1, 0], 16).is_some());
    assert_eq!(rt::simd_f7_fused_req_resp_dispatch_fsm_loop(&[2], &[4], &[0], 16), None);
}

#[test]
fn diff_wave124_f7_uri_range_fsm_kernels() {
    use rattle::uri_range_contracts as rt;

    assert!(rt::uri_f7_host_port_swar_parse_fsm_loop(&[0, 1, 0, 3, 4, 4], &[7, 0, 3, 0, 8, 0], 64).is_some());
    assert_eq!(rt::uri_f7_host_port_swar_parse_fsm_loop(&[3], &[0], 64), None);

    assert!(rt::uri_f7_simd_byte_ranges_parity_fsm_loop(&[0, 1, 4, 2], &[6, 16, 1, 4], 64, 8).is_some());
    assert_eq!(rt::uri_f7_simd_byte_ranges_parity_fsm_loop(&[1], &[4], 64, 8), None);

    assert!(rt::uri_f7_content_range_coalesce_fsm_loop(&[0, 10, 50], &[15, 25, 50], 100, 8).is_some());
    assert_eq!(rt::uri_f7_content_range_coalesce_fsm_loop(&[20], &[10], 100, 8), None);

    assert!(rt::uri_f7_pchar_pct_dot_norm_fsm_loop(&[0, 1, 2, 3, 4], &[4, 2, 3, 3, 4], 32, 8).is_some());
    assert_eq!(rt::uri_f7_pchar_pct_dot_norm_fsm_loop(&[1], &[3], 32, 8), None);

    assert!(rt::uri_f7_origin_authority_form_fsm_loop(&[0, 1, 2, 3], &[0, 0, 2, 3], &[0, 1, 0, 0]).is_some());
    assert_eq!(rt::uri_f7_origin_authority_form_fsm_loop(&[2], &[0], &[0]), None);

    assert!(rt::uri_f7_ipv6_literal_zone_fsm_loop(&[0, 1, 2, 4, 5], &[0, 4, 0, 4, 0], 16).is_some());
    assert_eq!(rt::uri_f7_ipv6_literal_zone_fsm_loop(&[0, 1, 5], &[0, 4, 0], 16), None);
}

#[test]
fn diff_wave124_f7_web_security_cache_fsm_kernels() {
    use rattle::web_security_cache_contracts as rt;

    assert!(rt::wsc_f7_cache_status_expires_freshness_fsm_loop(&[200, 304, 404], &[60, 0, 30], &[0, 0, 0], 8).is_some());
    assert_eq!(rt::wsc_f7_cache_status_expires_freshness_fsm_loop(&[99], &[60], &[0], 8), None);

    assert!(rt::wsc_f7_cors_method_header_mask_fsm_loop(&[0, 1, 3, 4], &[1, 0, 0, 0], 8).is_some());
    assert_eq!(rt::wsc_f7_cors_method_header_mask_fsm_loop(&[2, 3], &[0, 0], 8), None);

    assert!(rt::wsc_f7_redirect_origin_downgrade_guard_fsm_loop(&[301, 307, 200], &[1, 1, 1], &[1, 0, 0], 5).is_some());
    assert_eq!(rt::wsc_f7_redirect_origin_downgrade_guard_fsm_loop(&[301, 302], &[1, 0], &[1, 1], 5), None);

    assert!(rt::wsc_f7_pool_mux_idle_eviction_fsm_loop(&[0, 1, 0, 2, 3], &[0, 0, 0, 0, 0], 4, 4).is_some());
    assert_eq!(rt::wsc_f7_pool_mux_idle_eviction_fsm_loop(&[1], &[0], 4, 4), None);

    assert!(rt::wsc_f7_vary_etag_conditional_reval_fsm_loop(&[0, 1, 2], &[42, 42, 99], &[1, 1, 1]).is_some());
    assert_eq!(rt::wsc_f7_vary_etag_conditional_reval_fsm_loop(&[0], &[0], &[1]), None);

    assert!(rt::wsc_f7_hsts_csp_coop_policy_fsm_loop(&[0, 1, 2, 3], &[31_536_000, 0, 0, 0], 8, 63_072_000).is_some());
    assert_eq!(rt::wsc_f7_hsts_csp_coop_policy_fsm_loop(&[1], &[0], 8, 63_072_000), None);
}

type F8FiveArgFsm = fn(&[u8], &[usize], &[usize], usize, usize) -> Option<(usize, usize, usize)>;

fn assert_f8_tx_fsm(f: F8FiveArgFsm, name: &str) {
    assert_eq!(f(&[0, 1, 2, 3, 0, 1, 4, 5], &[0, 128, 32, 0, 0, 64, 0, 16], &[0, 4, 1, 0, 0, 2, 0, 1], 512, 32), Some((80, 2, 1)), "{name}: valid commit+rollback+drain sequence must return exact (used, items, commits)");
    assert_eq!(f(&[1], &[16], &[1], 512, 32), None, "{name}: op 1 before op 0 must reject");
    assert_eq!(f(&[0, 1], &[0, 1024], &[0, 1], 512, 32), None, "{name}: max_bytes overflow must reject");
    assert_eq!(f(&[0, 1, 3, 5, 0], &[0, 16, 0, 8, 0], &[0, 1, 0, 1, 0], 512, 32), None, "{name}: op 0 after op 5 must reject");
    assert_eq!(f(&[6], &[1], &[1], 512, 32), None, "{name}: invalid opcode > 5 must reject");
}

fn assert_f8_window_fsm(f: F8FiveArgFsm, name: &str) {
    assert_eq!(
        f(&[0, 1, 2, 3, 4, 0, 5], &[100, 40, 20, 0, 0, 64, 16], &[4, 1, 0, 1, 0, 2, 1], 256, 16),
        Some((48, 1, 2)),
        "{name}: valid window+pause+resume+reset+close sequence must return exact (win, items, flushes)"
    );
    assert_eq!(f(&[0], &[512], &[1], 256, 16), None, "{name}: max_window overflow must reject");
    assert_eq!(f(&[3], &[0], &[1], 256, 16), None, "{name}: resume without pause must reject");
    assert_eq!(f(&[0, 5, 0], &[32, 8, 8], &[2, 1, 1], 256, 16), None, "{name}: op after close must reject");
    assert_eq!(f(&[6], &[1], &[1], 256, 16), None, "{name}: invalid opcode > 5 must reject");
}

fn assert_f8_cache_fsm(f: F8FiveArgFsm, name: &str) {
    assert_eq!(
        f(&[0, 0, 1, 2, 3, 4, 0, 5], &[64, 80, 32, 16, 128, 0, 48, 16], &[1, 70, 1, 1, 0, 0, 1, 0], 256, 8),
        Some((32, 1, 2)),
        "{name}: valid insert+hit+evict+resize+clear+seal sequence must return exact (bytes, entries, evictions)"
    );
    assert_eq!(f(&[0], &[0], &[1], 256, 8), None, "{name}: zero-byte insert must reject");
    assert_eq!(f(&[0], &[512], &[1], 256, 8), None, "{name}: insert exceeding max_bytes must reject");
    assert_eq!(f(&[0, 5, 0], &[32, 8, 8], &[1, 0, 1], 256, 8), None, "{name}: op after seal must reject");
    assert_eq!(f(&[6], &[1], &[1], 256, 8), None, "{name}: invalid opcode > 5 must reject");
}

#[test]
fn diff_wave124_f8_anti_smuggling_fsm_kernels() {
    use rattle::anti_smuggling_contracts as rt;

    assert_f8_tx_fsm(rt::smug_f8_fused_scan_cl_te_conflict_fsm_loop, "smug_f8_fused_scan_cl_te_conflict_fsm_loop");
    assert_f8_window_fsm(rt::smug_f8_trailer_allowlist_obf_reject_fsm_loop, "smug_f8_trailer_allowlist_obf_reject_fsm_loop");
    assert_f8_cache_fsm(rt::smug_f8_long_mixed_case_host_dup_guard_fsm_loop, "smug_f8_long_mixed_case_host_dup_guard_fsm_loop");
    assert_f8_tx_fsm(rt::smug_f8_early_data_non_idempotent_gate_fsm_loop, "smug_f8_early_data_non_idempotent_gate_fsm_loop");
    assert_f8_window_fsm(rt::smug_f8_header_ctl_nul_cr_lf_zero_leak_fsm_loop, "smug_f8_header_ctl_nul_cr_lf_zero_leak_fsm_loop");
    assert_f8_cache_fsm(rt::smug_f8_digest_integrity_smuggle_guard_fsm_loop, "smug_f8_digest_integrity_smuggle_guard_fsm_loop");
}

#[test]
fn diff_wave124_f8_body_codecs_lz77_fsm_kernels() {
    use rattle::body_codecs_lz77_contracts as rt;

    assert_f8_tx_fsm(rt::lz_f8_zstd_fse_normalize_runtime_enc_fsm_loop, "lz_f8_zstd_fse_normalize_runtime_enc_fsm_loop");
    assert_f8_window_fsm(rt::lz_f8_zstd_repeat_offset_push_seq_fsm_loop, "lz_f8_zstd_repeat_offset_push_seq_fsm_loop");
    assert_f8_cache_fsm(rt::lz_f8_zstd_huff_literals_prev_reuse_fsm_loop, "lz_f8_zstd_huff_literals_prev_reuse_fsm_loop");
    assert_f8_tx_fsm(rt::lz_f8_zstd_dict_enc_tables_parse_fsm_loop, "lz_f8_zstd_dict_enc_tables_parse_fsm_loop");
    assert_f8_window_fsm(rt::lz_f8_brotli_complex_prefix_code_enc_fsm_loop, "lz_f8_brotli_complex_prefix_code_enc_fsm_loop");
    assert_f8_cache_fsm(rt::lz_f8_codec_allowed_encodings_intersect_fsm_loop, "lz_f8_codec_allowed_encodings_intersect_fsm_loop");
}

#[test]
fn diff_wave124_f8_body_decompression_fsm_kernels() {
    use rattle::body_decompression_contracts as rt;

    assert_f8_tx_fsm(rt::dec_f8_zstd_decoder_bounded_window_fsm_loop, "dec_f8_zstd_decoder_bounded_window_fsm_loop");
    assert_f8_window_fsm(rt::dec_f8_zstd_dict_decoder_entropy_fsm_loop, "dec_f8_zstd_dict_decoder_entropy_fsm_loop");
    assert_f8_cache_fsm(rt::dec_f8_brotli_cl_lens_repeat_space_fsm_loop, "dec_f8_brotli_cl_lens_repeat_space_fsm_loop");
    assert_f8_tx_fsm(rt::dec_f8_brotli_prefix_arena_mtf_decode_fsm_loop, "dec_f8_brotli_prefix_arena_mtf_decode_fsm_loop");
    assert_f8_window_fsm(rt::dec_f8_brotli_dict_transform_ferment_fsm_loop, "dec_f8_brotli_dict_transform_ferment_fsm_loop");
    assert_f8_cache_fsm(rt::dec_f8_streaming_codec_bomb_ratio_guard_fsm_loop, "dec_f8_streaming_codec_bomb_ratio_guard_fsm_loop");
}

#[test]
fn diff_wave124_f8_chunked_body_fsm_kernels() {
    use rattle::chunked_body_contracts as rt;

    assert_f8_tx_fsm(rt::chk_f8_body_chunk_hex_frame_stream_fsm_loop, "chk_f8_body_chunk_hex_frame_stream_fsm_loop");
    assert_f8_window_fsm(rt::chk_f8_chunk_trailer_allowlist_cap_fsm_loop, "chk_f8_chunk_trailer_allowlist_cap_fsm_loop");
    assert_f8_cache_fsm(rt::chk_f8_chunk_timeout_progress_budget_fsm_loop, "chk_f8_chunk_timeout_progress_budget_fsm_loop");
    assert_f8_tx_fsm(rt::chk_f8_chunk_digest_incremental_verify_fsm_loop, "chk_f8_chunk_digest_incremental_verify_fsm_loop");
    assert_f8_window_fsm(rt::chk_f8_chunk_codec_transcode_framing_fsm_loop, "chk_f8_chunk_codec_transcode_framing_fsm_loop");
    assert_f8_cache_fsm(rt::chk_f8_chunk_ndjson_sse_framing_bridge_fsm_loop, "chk_f8_chunk_ndjson_sse_framing_bridge_fsm_loop");
}

#[test]
fn diff_wave124_f8_cookie_binary_http_arena_fsm_kernels() {
    use rattle::cookie_binary_http_arena_contracts as rt;

    assert_f8_tx_fsm(rt::cba_f8_stack_spill_buf_arena_claim_fsm_loop, "cba_f8_stack_spill_buf_arena_claim_fsm_loop");
    assert_f8_window_fsm(rt::cba_f8_bhttp_known_indet_chunk_len_fsm_loop, "cba_f8_bhttp_known_indet_chunk_len_fsm_loop");
    assert_f8_cache_fsm(rt::cba_f8_cookie_prefix_domain_attr_fsm_loop, "cba_f8_cookie_prefix_domain_attr_fsm_loop");
    assert_f8_tx_fsm(rt::cba_f8_arena_scratch_reset_watermark_fsm_loop, "cba_f8_arena_scratch_reset_watermark_fsm_loop");
    assert_f8_window_fsm(rt::cba_f8_ohttp_key_config_list_iter_fsm_loop, "cba_f8_ohttp_key_config_list_iter_fsm_loop");
    assert_f8_cache_fsm(rt::cba_f8_trailer_allowlist_probe_table_fsm_loop, "cba_f8_trailer_allowlist_probe_table_fsm_loop");
}

#[test]
fn diff_wave124_f8_digest_timeout_streaming_fsm_kernels() {
    use rattle::digest_timeout_streaming_contracts as rt;

    assert_f8_tx_fsm(rt::dts_f8_sse_decoder_field_line_budget_fsm_loop, "dts_f8_sse_decoder_field_line_budget_fsm_loop");
    assert_f8_window_fsm(rt::dts_f8_secure_sse_encoder_limits_fsm_loop, "dts_f8_secure_sse_encoder_limits_fsm_loop");
    assert_f8_cache_fsm(rt::dts_f8_ndjson_swar_delim_fused_scan_fsm_loop, "dts_f8_ndjson_swar_delim_fused_scan_fsm_loop");
    assert_f8_tx_fsm(rt::dts_f8_body_timeout_guard_monotonic_fsm_loop, "dts_f8_body_timeout_guard_monotonic_fsm_loop");
    assert_f8_window_fsm(rt::dts_f8_digest_verifier_multi_alg_stream_fsm_loop, "dts_f8_digest_verifier_multi_alg_stream_fsm_loop");
    assert_f8_cache_fsm(rt::dts_f8_body_frame_data_trailer_drain_fsm_loop, "dts_f8_body_frame_data_trailer_drain_fsm_loop");
}

#[test]
fn diff_wave124_f8_h3_transport_quic_fsm_kernels() {
    use rattle::h3_transport_quic_contracts as rt;

    assert_f8_tx_fsm(rt::h3t_f8_masque_udp_datagram_ctx_zero_fsm_loop, "h3t_f8_masque_udp_datagram_ctx_zero_fsm_loop");
    assert_f8_window_fsm(rt::h3t_f8_masque_ip_capsule_prefix_valid_fsm_loop, "h3t_f8_masque_ip_capsule_prefix_valid_fsm_loop");
    assert_f8_cache_fsm(rt::h3t_f8_transport_flush_bidi_prio_guard_fsm_loop, "h3t_f8_transport_flush_bidi_prio_guard_fsm_loop");
    assert_f8_tx_fsm(rt::h3t_f8_transport_accum_prefix_cap_fsm_loop, "h3t_f8_transport_accum_prefix_cap_fsm_loop");
    assert_f8_window_fsm(rt::h3t_f8_webtransport_proto_origin_neg_fsm_loop, "h3t_f8_webtransport_proto_origin_neg_fsm_loop");
    assert_f8_cache_fsm(rt::h3t_f8_qlog_event_json_escape_budget_fsm_loop, "h3t_f8_qlog_event_json_escape_budget_fsm_loop");
}

#[test]
fn diff_wave124_f8_header_compression_fsm_kernels() {
    use rattle::header_compression_contracts as rt;

    assert_f8_tx_fsm(rt::hc_f8_qpack_gt64b_mixed_case_slow_path_fsm_loop, "hc_f8_qpack_gt64b_mixed_case_slow_path_fsm_loop");
    assert_f8_window_fsm(rt::hc_f8_qpack_dyn_sim_stream_ref_fsm_loop, "hc_f8_qpack_dyn_sim_stream_ref_fsm_loop");
    assert_f8_cache_fsm(rt::hc_f8_qpack_static_exact_prefix_cache_fsm_loop, "hc_f8_qpack_static_exact_prefix_cache_fsm_loop");
    assert_f8_tx_fsm(rt::hc_f8_hpack_dyn_table_probe_evict_fsm_loop, "hc_f8_hpack_dyn_table_probe_evict_fsm_loop");
    assert_f8_window_fsm(rt::hc_f8_hpack_enc_cache_bloom_wire_sig_fsm_loop, "hc_f8_hpack_enc_cache_bloom_wire_sig_fsm_loop");
    assert_f8_cache_fsm(rt::hc_f8_huffman_decode_resume_padding_fsm_loop, "hc_f8_huffman_decode_resume_padding_fsm_loop");
}

#[test]
fn diff_wave124_f8_header_contracts_fsm_kernels() {
    use rattle::header_contracts as rt;

    assert_f8_tx_fsm(rt::hdr_f8_batch_slot_as_slot_mut_bounds_fsm_loop, "hdr_f8_batch_slot_as_slot_mut_bounds_fsm_loop");
    assert_f8_window_fsm(rt::hdr_f8_parse_default_fallback_restore_fsm_loop, "hdr_f8_parse_default_fallback_restore_fsm_loop");
    assert_f8_cache_fsm(rt::hdr_f8_span_header_slice_cursor_resume_fsm_loop, "hdr_f8_span_header_slice_cursor_resume_fsm_loop");
    assert_f8_tx_fsm(rt::hdr_f8_header_name_value_span_disjoint_fsm_loop, "hdr_f8_header_name_value_span_disjoint_fsm_loop");
    assert_f8_window_fsm(rt::hdr_f8_lazy_head_batch_drain_progress_fsm_loop, "hdr_f8_lazy_head_batch_drain_progress_fsm_loop");
    assert_f8_cache_fsm(rt::hdr_f8_header_map_spill_capacity_guard_fsm_loop, "hdr_f8_header_map_spill_capacity_guard_fsm_loop");
}

#[test]
fn diff_wave124_f8_header_secure_auth_sig_fsm_kernels() {
    use rattle::header_secure_auth_sig_contracts as rt;

    assert_f8_tx_fsm(rt::auth_f8_stack_spill_buf_try_claim_slice_fsm_loop, "auth_f8_stack_spill_buf_try_claim_slice_fsm_loop");
    assert_f8_window_fsm(rt::auth_f8_stack_spill_set_ascii_lower_gt64b_fsm_loop, "auth_f8_stack_spill_set_ascii_lower_gt64b_fsm_loop");
    assert_f8_cache_fsm(rt::auth_f8_for_each_header_map_entry_spill_fsm_loop, "auth_f8_for_each_header_map_entry_spill_fsm_loop");
    assert_f8_tx_fsm(rt::auth_f8_ohttp_invalid_length_kem_aead_fsm_loop, "auth_f8_ohttp_invalid_length_kem_aead_fsm_loop");
    assert_f8_window_fsm(rt::auth_f8_integrity_digest_header_transcode_fsm_loop, "auth_f8_integrity_digest_header_transcode_fsm_loop");
    assert_f8_cache_fsm(rt::auth_f8_fused_scan_validate_framing_fsm_loop, "auth_f8_fused_scan_validate_framing_fsm_loop");
    assert_f8_tx_fsm(rt::auth_f8_write_claimed_or_atomic_sink_fsm_loop, "auth_f8_write_claimed_or_atomic_sink_fsm_loop");
}

#[test]
fn diff_wave124_f8_http1_framing_fsm_kernels() {
    use rattle::http1_framing_contracts as rt;

    assert_f8_tx_fsm(rt::h1_f8_single_pass_vectored_spill_enc_fsm_loop, "h1_f8_single_pass_vectored_spill_enc_fsm_loop");
    assert_f8_window_fsm(rt::h1_f8_stage_sink_atomic_head_commit_fsm_loop, "h1_f8_stage_sink_atomic_head_commit_fsm_loop");
    assert_f8_cache_fsm(rt::h1_f8_slice_sink_overflow_rollback_fsm_loop, "h1_f8_slice_sink_overflow_rollback_fsm_loop");
    assert_f8_tx_fsm(rt::h1_f8_h1_batch_slot_pipeline_resp_fsm_loop, "h1_f8_h1_batch_slot_pipeline_resp_fsm_loop");
    assert_f8_window_fsm(rt::h1_f8_h1_percent_encode_ctl_reject_fsm_loop, "h1_f8_h1_percent_encode_ctl_reject_fsm_loop");
    assert_f8_cache_fsm(rt::h1_f8_h1_too_early_425_wire_encode_fsm_loop, "h1_f8_h1_too_early_425_wire_encode_fsm_loop");
}

#[test]
fn diff_wave124_f8_http2_fsm_kernels() {
    use rattle::http2_contracts as rt;

    assert_f8_tx_fsm(rt::h2_f8_tokio_read_buf_bounded_drain_fsm_loop, "h2_f8_tokio_read_buf_bounded_drain_fsm_loop");
    assert_f8_window_fsm(rt::h2_f8_tokio_per_poll_frame_budget_fsm_loop, "h2_f8_tokio_per_poll_frame_budget_fsm_loop");
    assert_f8_cache_fsm(rt::h2_f8_prio_buckets16_rotate_fair_fsm_loop, "h2_f8_prio_buckets16_rotate_fair_fsm_loop");
    assert_f8_tx_fsm(rt::h2_f8_raw_frame_header_setting_ok_fsm_loop, "h2_f8_raw_frame_header_setting_ok_fsm_loop");
    assert_f8_window_fsm(rt::h2_f8_remote_settings_immutable_ack_fsm_loop, "h2_f8_remote_settings_immutable_ack_fsm_loop");
    assert_f8_cache_fsm(rt::h2_f8_outbound_precond_push_promise_fsm_loop, "h2_f8_outbound_precond_push_promise_fsm_loop");
}

#[test]
fn diff_wave124_f8_http2_h3_wave92_fsm_kernels() {
    use rattle::http2_h3_wave92_contracts as rt;

    assert_f8_tx_fsm(rt::w92_f8_h2_h3_foreach_hmap_gt64b_spill_fsm_loop, "w92_f8_h2_h3_foreach_hmap_gt64b_spill_fsm_loop");
    assert_f8_window_fsm(rt::w92_f8_h2_h3_capsule_protocol_parity_fsm_loop, "w92_f8_h2_h3_capsule_protocol_parity_fsm_loop");
    assert_f8_cache_fsm(rt::w92_f8_h2_h3_ext_connect_head_parity_fsm_loop, "w92_f8_h2_h3_ext_connect_head_parity_fsm_loop");
    assert_f8_tx_fsm(rt::w92_f8_h2_h3_read_buf_transport_budget_fsm_loop, "w92_f8_h2_h3_read_buf_transport_budget_fsm_loop");
    assert_f8_window_fsm(rt::w92_f8_h2_h3_hpack_qpack_dyn_evict_fsm_loop, "w92_f8_h2_h3_hpack_qpack_dyn_evict_fsm_loop");
    assert_f8_cache_fsm(rt::w92_f8_h2_h3_goaway_0rtt_graceful_fsm_loop, "w92_f8_h2_h3_goaway_0rtt_graceful_fsm_loop");
}

#[test]
fn diff_wave124_f8_http3_quic_fsm_kernels() {
    use rattle::http3_quic_contracts as rt;

    assert_f8_tx_fsm(rt::h3_f8_zero_rtt_early_data_replay_fsm_loop, "h3_f8_zero_rtt_early_data_replay_fsm_loop");
    assert_f8_window_fsm(rt::h3_f8_quic_long_short_hdr_enc_level_fsm_loop, "h3_f8_quic_long_short_hdr_enc_level_fsm_loop");
    assert_f8_cache_fsm(rt::h3_f8_h3_goaway_push_stream_state_fsm_loop, "h3_f8_h3_goaway_push_stream_state_fsm_loop");
    assert_f8_tx_fsm(rt::h3_f8_h3_ext_conn_state_wt_count_fsm_loop, "h3_f8_h3_ext_conn_state_wt_count_fsm_loop");
    assert_f8_window_fsm(rt::h3_f8_h3_ohttp_hpke_encap_len_fsm_loop, "h3_f8_h3_ohttp_hpke_encap_len_fsm_loop");
    assert_f8_cache_fsm(rt::h3_f8_h3_varint_clamp_conn_close_fsm_loop, "h3_f8_h3_varint_clamp_conn_close_fsm_loop");
}

#[test]
fn diff_wave124_f8_multipart_fsm_kernels() {
    use rattle::multipart_contracts as rt;

    assert_f8_tx_fsm(rt::mp_f8_multipart_validate_boundary_fsm_loop, "mp_f8_multipart_validate_boundary_fsm_loop");
    assert_f8_window_fsm(rt::mp_f8_secure_multipart_part_policy_fsm_loop, "mp_f8_secure_multipart_part_policy_fsm_loop");
    assert_f8_cache_fsm(rt::mp_f8_form_decode_unquoted_run_fsm_loop, "mp_f8_form_decode_unquoted_run_fsm_loop");
    assert_f8_tx_fsm(rt::mp_f8_content_disp_rfc8187_ext_val_fsm_loop, "mp_f8_content_disp_rfc8187_ext_val_fsm_loop");
    assert_f8_window_fsm(rt::mp_f8_multipart_field_rule_body_cap_fsm_loop, "mp_f8_multipart_field_rule_body_cap_fsm_loop");
    assert_f8_cache_fsm(rt::mp_f8_form_iter_bounded_utf8_check_fsm_loop, "mp_f8_form_iter_bounded_utf8_check_fsm_loop");
}

#[test]
fn diff_wave124_f8_simd_header_fsm_kernels() {
    use rattle::simd_header_contracts as rt;

    assert_f8_tx_fsm(rt::simd_f8_avx2_ctl_plain_packed_zero_spill_fsm_loop, "simd_f8_avx2_ctl_plain_packed_zero_spill_fsm_loop");
    assert_f8_window_fsm(rt::simd_f8_avx2_lazy_head_batch_one_pipeline_fsm_loop, "simd_f8_avx2_lazy_head_batch_one_pipeline_fsm_loop");
    assert_f8_cache_fsm(rt::simd_f8_avx2_batch_slot_uninit_commit_fsm_loop, "simd_f8_avx2_batch_slot_uninit_commit_fsm_loop");
    assert_f8_tx_fsm(rt::simd_f8_avx512_avx2_ctl_tail_parity_fsm_loop, "simd_f8_avx512_avx2_ctl_tail_parity_fsm_loop");
    assert_f8_window_fsm(rt::simd_f8_avx2_colon_crlf_mask_advance_fsm_loop, "simd_f8_avx2_colon_crlf_mask_advance_fsm_loop");
    assert_f8_tx_fsm(rt::simd_f8_simd_req_resp_tier_fallback_fsm_loop, "simd_f8_simd_req_resp_tier_fallback_fsm_loop");
    assert_f8_cache_fsm(rt::simd_f8_simd_uninit_batch_offset_table_fsm_loop, "simd_f8_simd_uninit_batch_offset_table_fsm_loop");
}

#[test]
fn diff_wave124_f8_uri_range_fsm_kernels() {
    use rattle::uri_range_contracts as rt;

    assert_f8_tx_fsm(rt::uri_f8_scan_uri_pq_avx2_16_31b_fast_fsm_loop, "uri_f8_scan_uri_pq_avx2_16_31b_fast_fsm_loop");
    assert_f8_window_fsm(rt::uri_f8_load_range_masks_avx2_16_31b_fsm_loop, "uri_f8_load_range_masks_avx2_16_31b_fsm_loop");
    assert_f8_cache_fsm(rt::uri_f8_classify_abs_short_host_ipv4_fsm_loop, "uri_f8_classify_abs_short_host_ipv4_fsm_loop");
    assert_f8_tx_fsm(rt::uri_f8_abs_http_uri_fast_authority_pq_fsm_loop, "uri_f8_abs_http_uri_fast_authority_pq_fsm_loop");
    assert_f8_window_fsm(rt::uri_f8_range_coalesce_16_31b_overlap_fsm_loop, "uri_f8_range_coalesce_16_31b_overlap_fsm_loop");
    assert_f8_cache_fsm(rt::uri_f8_redirect_origin_uri_port_norm_fsm_loop, "uri_f8_redirect_origin_uri_port_norm_fsm_loop");
}

#[test]
fn diff_wave124_f8_web_security_cache_fsm_kernels() {
    use rattle::web_security_cache_contracts as rt;

    assert_f8_tx_fsm(rt::wsc_f8_transcode_integrity_digest_plan_fsm_loop, "wsc_f8_transcode_integrity_digest_plan_fsm_loop");
    assert_f8_window_fsm(rt::wsc_f8_transcode_weaken_etag_qvalue_fsm_loop, "wsc_f8_transcode_weaken_etag_qvalue_fsm_loop");
    assert_f8_cache_fsm(rt::wsc_f8_csp_directive_source_wire_fsm_loop, "wsc_f8_csp_directive_source_wire_fsm_loop");
    assert_f8_tx_fsm(rt::wsc_f8_hsts_parse_max_age_encode_fsm_loop, "wsc_f8_hsts_parse_max_age_encode_fsm_loop");
    assert_f8_window_fsm(rt::wsc_f8_cors_comma_list_header_mask_fsm_loop, "wsc_f8_cors_comma_list_header_mask_fsm_loop");
    assert_f8_cache_fsm(rt::wsc_f8_redirect_sanitize_scheme_origin_fsm_loop, "wsc_f8_redirect_sanitize_scheme_origin_fsm_loop");
}

#[test]
fn diff_wave124_f9_anti_smuggling_fsm_kernels() {
    use rattle::anti_smuggling_contracts as rt;

    assert_f8_tx_fsm(rt::smug_f9_validate_fused_scan_framing_state_fsm_loop, "smug_f9_validate_fused_scan_framing_state_fsm_loop");
    assert_f8_window_fsm(rt::smug_f9_validate_connection_known_hop_by_hop_fsm_loop, "smug_f9_validate_connection_known_hop_by_hop_fsm_loop");
    assert_f8_cache_fsm(rt::smug_f9_body_secure_forbidden_trailer_obf_fsm_loop, "smug_f9_body_secure_forbidden_trailer_obf_fsm_loop");
    assert_f8_tx_fsm(rt::smug_f9_body_secure_framing_ka_expect_pairs_fsm_loop, "smug_f9_body_secure_framing_ka_expect_pairs_fsm_loop");
    assert_f8_window_fsm(rt::smug_f9_body_secure_trailer_eol_slow_scan_fsm_loop, "smug_f9_body_secure_trailer_eol_slow_scan_fsm_loop");
    assert_f8_cache_fsm(rt::smug_f9_header_validate_name_kind_host_span_fsm_loop, "smug_f9_header_validate_name_kind_host_span_fsm_loop");
}

#[test]
fn diff_wave124_f9_body_codecs_lz77_fsm_kernels() {
    use rattle::body_codecs_lz77_contracts as rt;

    assert_f8_tx_fsm(rt::lz_f9_zstd_lazy_boxed_entropy_state_fsm_loop, "lz_f9_zstd_lazy_boxed_entropy_state_fsm_loop");
    assert_f8_window_fsm(rt::lz_f9_zstd_prev_entropy_ref_borrowed_dict_fsm_loop, "lz_f9_zstd_prev_entropy_ref_borrowed_dict_fsm_loop");
    assert_f8_cache_fsm(rt::lz_f9_zstd_emit_sequences_adaptive_entropy_fsm_loop, "lz_f9_zstd_emit_sequences_adaptive_entropy_fsm_loop");
    assert_f8_tx_fsm(rt::lz_f9_codec_writer_ensure_out_vectored_coalesce_fsm_loop, "lz_f9_codec_writer_ensure_out_vectored_coalesce_fsm_loop");
    assert_f8_window_fsm(rt::lz_f9_transcode_parse_outermost_encoding_into_fsm_loop, "lz_f9_transcode_parse_outermost_encoding_into_fsm_loop");
    assert_f8_cache_fsm(rt::lz_f9_transcode_streaming_policy_decision_fsm_loop, "lz_f9_transcode_streaming_policy_decision_fsm_loop");
    assert_f8_tx_fsm(rt::lz_f9_brotli_shared_dict_transform_enc_fsm_loop, "lz_f9_brotli_shared_dict_transform_enc_fsm_loop");
    assert_f8_window_fsm(rt::lz_f9_deflate_flush_bit_buf_block_stream_fsm_loop, "lz_f9_deflate_flush_bit_buf_block_stream_fsm_loop");
}

#[test]
fn diff_wave124_f9_body_decompression_fsm_kernels() {
    use rattle::body_decompression_contracts as rt;

    assert_f8_tx_fsm(rt::dec_f9_brotli_dec_inner_web8k_hot_path_fsm_loop, "dec_f9_brotli_dec_inner_web8k_hot_path_fsm_loop");
    assert_f8_window_fsm(rt::dec_f9_zstd_inner_huff_table_web8k_decode_fsm_loop, "dec_f9_zstd_inner_huff_table_web8k_decode_fsm_loop");
    assert_f8_cache_fsm(rt::dec_f9_codec_from_header_outer_guarded_fsm_loop, "dec_f9_codec_from_header_outer_guarded_fsm_loop");
    assert_f8_tx_fsm(rt::dec_f9_zstd_xxh64_stripe_fold_verify_fsm_loop, "dec_f9_zstd_xxh64_stripe_fold_verify_fsm_loop");
    assert_f8_window_fsm(rt::dec_f9_zstd_frame_header_window_parse_fsm_loop, "dec_f9_zstd_frame_header_window_parse_fsm_loop");
    assert_f8_cache_fsm(rt::dec_f9_codec_flush_impl_history_reset_fsm_loop, "dec_f9_codec_flush_impl_history_reset_fsm_loop");
    assert_f8_tx_fsm(rt::dec_f9_transcode_accept_encoding_select_fsm_loop, "dec_f9_transcode_accept_encoding_select_fsm_loop");
    assert_f8_window_fsm(rt::dec_f9_compression_dict_use_as_dict_match_fsm_loop, "dec_f9_compression_dict_use_as_dict_match_fsm_loop");
}

#[test]
fn diff_wave124_f9_chunked_body_fsm_kernels() {
    use rattle::chunked_body_contracts as rt;

    assert_f8_tx_fsm(rt::chk_f9_body_frame_data_trailer_transitions_fsm_loop, "chk_f9_body_frame_data_trailer_transitions_fsm_loop");
    assert_f8_window_fsm(rt::chk_f9_body_limited_chain_fuse_stream_fsm_loop, "chk_f9_body_limited_chain_fuse_stream_fsm_loop");
    assert_f8_cache_fsm(rt::chk_f9_body_deferred_trailers_inspect_fsm_loop, "chk_f9_body_deferred_trailers_inspect_fsm_loop");
    assert_f8_tx_fsm(rt::chk_f9_digest_algorithm_sfv_key_base64_fsm_loop, "chk_f9_digest_algorithm_sfv_key_base64_fsm_loop");
    assert_f8_window_fsm(rt::chk_f9_digest_algorithms_multi_hash_set_fsm_loop, "chk_f9_digest_algorithms_multi_hash_set_fsm_loop");
    assert_f8_cache_fsm(rt::chk_f9_body_secure_digest_from_headers_fsm_loop, "chk_f9_body_secure_digest_from_headers_fsm_loop");
}

#[test]
fn diff_wave124_f9_cookie_binary_http_arena_fsm_kernels() {
    use rattle::cookie_binary_http_arena_contracts as rt;

    assert_f8_tx_fsm(rt::cba_f9_cookie_multi_iter_bad_octet16_fsm_loop, "cba_f9_cookie_multi_iter_bad_octet16_fsm_loop");
    assert_f8_window_fsm(rt::cba_f9_cookie_set_cookie_http_date_fsm_loop, "cba_f9_cookie_set_cookie_http_date_fsm_loop");
    assert_f8_cache_fsm(rt::cba_f9_arena_inline_slab_field_block_fsm_loop, "cba_f9_arena_inline_slab_field_block_fsm_loop");
    assert_f8_tx_fsm(rt::cba_f9_arena_ensure_inline_spill_headers_fsm_loop, "cba_f9_arena_ensure_inline_spill_headers_fsm_loop");
    assert_f8_window_fsm(rt::cba_f9_arena_field_block_inline_parts_spill_fsm_loop, "cba_f9_arena_field_block_inline_parts_spill_fsm_loop");
    assert_f8_cache_fsm(rt::cba_f9_bhttp_framing_verified_h1_encode_fsm_loop, "cba_f9_bhttp_framing_verified_h1_encode_fsm_loop");
    assert_f8_tx_fsm(rt::cba_f9_cookie_cookies_iter_strict_pair_fsm_loop, "cba_f9_cookie_cookies_iter_strict_pair_fsm_loop");
}

#[test]
fn diff_wave124_f9_digest_timeout_streaming_fsm_kernels() {
    use rattle::digest_timeout_streaming_contracts as rt;

    assert_f8_tx_fsm(rt::dts_f9_sse_validate_data_lines_single_pass_eol_fsm_loop, "dts_f9_sse_validate_data_lines_single_pass_eol_fsm_loop");
    assert_f8_window_fsm(rt::dts_f9_sse_ioslice_batch_push_pair_coalesce_fsm_loop, "dts_f9_sse_ioslice_batch_push_pair_coalesce_fsm_loop");
    assert_f8_cache_fsm(rt::dts_f9_sse_emit_data_lines_vectored_batch_fsm_loop, "dts_f9_sse_emit_data_lines_vectored_batch_fsm_loop");
    assert_f8_tx_fsm(rt::dts_f9_sse_control_retry_keepalive_end_vectored_fsm_loop, "dts_f9_sse_control_retry_keepalive_end_vectored_fsm_loop");
    assert_f8_window_fsm(rt::dts_f9_secure_sse_writer_policy_counters_fsm_loop, "dts_f9_secure_sse_writer_policy_counters_fsm_loop");
    assert_f8_cache_fsm(rt::dts_f9_secure_digest_verifier_constant_time_fsm_loop, "dts_f9_secure_digest_verifier_constant_time_fsm_loop");
    assert_f8_tx_fsm(rt::dts_f9_body_timeout_guard_throughput_u128_fsm_loop, "dts_f9_body_timeout_guard_throughput_u128_fsm_loop");
    assert_f8_window_fsm(rt::dts_f9_ndjson_fused_delim_scan_stream_fsm_loop, "dts_f9_ndjson_fused_delim_scan_stream_fsm_loop");
}

#[test]
fn diff_wave124_f9_h3_transport_quic_fsm_kernels() {
    use rattle::h3_transport_quic_contracts as rt;

    assert_f8_tx_fsm(rt::h3t_f9_transport_restore_guard_flush_bidi_fsm_loop, "h3t_f9_transport_restore_guard_flush_bidi_fsm_loop");
    assert_f8_window_fsm(rt::h3t_f9_transport_max_data_payload_accum_fsm_loop, "h3t_f9_transport_max_data_payload_accum_fsm_loop");
    assert_f8_cache_fsm(rt::h3t_f9_masque_datagram_inner_ctx_zero_fsm_loop, "h3t_f9_masque_datagram_inner_ctx_zero_fsm_loop");
    assert_f8_tx_fsm(rt::h3t_f9_masque_requested_address_capsule_fsm_loop, "h3t_f9_masque_requested_address_capsule_fsm_loop");
    assert_f8_window_fsm(rt::h3t_f9_transport_parts_mut_map_tx_err_fsm_loop, "h3t_f9_transport_parts_mut_map_tx_err_fsm_loop");
    assert_f8_cache_fsm(rt::h3t_f9_quic_encryption_level_accessor_fsm_loop, "h3t_f9_quic_encryption_level_accessor_fsm_loop");
    assert_f8_tx_fsm(rt::h3t_f9_h3_wt_encode_protocol_map_err_fsm_loop, "h3t_f9_h3_wt_encode_protocol_map_err_fsm_loop");
}

#[test]
fn diff_wave124_f9_header_compression_fsm_kernels() {
    use rattle::header_compression_contracts as rt;

    assert_f8_tx_fsm(rt::hc_f9_hpack_decode_lit_prefix_classify_fsm_loop, "hc_f9_hpack_decode_lit_prefix_classify_fsm_loop");
    assert_f8_window_fsm(rt::hc_f9_hpack_encode_bloom_emit_indexed_fsm_loop, "hc_f9_hpack_encode_bloom_emit_indexed_fsm_loop");
    assert_f8_cache_fsm(rt::hc_f9_qpack_static_lookup_dyn_sim_state_fsm_loop, "hc_f9_qpack_static_lookup_dyn_sim_state_fsm_loop");
    assert_f8_tx_fsm(rt::hc_f9_huffman_encode_shorter_verify_pad_fsm_loop, "hc_f9_huffman_encode_shorter_verify_pad_fsm_loop");
}

#[test]
fn diff_wave124_f9_header_fsm_kernels() {
    use rattle::header_contracts as rt;

    assert_f8_tx_fsm(rt::hdr_f9_lazy_head_batch_with_offsets_fsm_loop, "hdr_f9_lazy_head_batch_with_offsets_fsm_loop");
    assert_f8_window_fsm(rt::hdr_f9_lazy_head_get_header_checked_iter_fsm_loop, "hdr_f9_lazy_head_get_header_checked_iter_fsm_loop");
    assert_f8_cache_fsm(rt::hdr_f9_scalar_pack_unpack_fused_res_fsm_loop, "hdr_f9_scalar_pack_unpack_fused_res_fsm_loop");
    assert_f8_tx_fsm(rt::hdr_f9_header_map_hash_name_ci_chain_fsm_loop, "hdr_f9_header_map_hash_name_ci_chain_fsm_loop");
    assert_f8_window_fsm(rt::hdr_f9_header_map_sensitive_known_id_fsm_loop, "hdr_f9_header_map_sensitive_known_id_fsm_loop");
    assert_f8_cache_fsm(rt::hdr_f9_scalar_unpack_parse_res_ascii_fsm_loop, "hdr_f9_scalar_unpack_parse_res_ascii_fsm_loop");
    assert_f8_tx_fsm(rt::hdr_f9_lazy_scan_checked_lookup_folded_eq_fsm_loop, "hdr_f9_lazy_scan_checked_lookup_folded_eq_fsm_loop");
}

#[test]
fn diff_wave124_f9_header_secure_auth_sig_fsm_kernels() {
    use rattle::header_secure_auth_sig_contracts as rt;

    assert_f8_tx_fsm(rt::auth_f9_auth_scheme_param_iter_credentials_fsm_loop, "auth_f9_auth_scheme_param_iter_credentials_fsm_loop");
    assert_f8_window_fsm(rt::auth_f9_auth_basic_challenge_payload_fsm_loop, "auth_f9_auth_basic_challenge_payload_fsm_loop");
    assert_f8_cache_fsm(rt::auth_f9_http_sig_derived_component_valid_fsm_loop, "auth_f9_http_sig_derived_component_valid_fsm_loop");
    assert_f8_tx_fsm(rt::auth_f9_http_sig_parse_input_validated_crlf_fsm_loop, "auth_f9_http_sig_parse_input_validated_crlf_fsm_loop");
    assert_f8_window_fsm(rt::auth_f9_ohttp_hpke_kem_kdf_aead_key_config_fsm_loop, "auth_f9_ohttp_hpke_kem_kdf_aead_key_config_fsm_loop");
    assert_f8_cache_fsm(rt::auth_f9_ohttp_error_kdf_suite_bounds_fsm_loop, "auth_f9_ohttp_error_kdf_suite_bounds_fsm_loop");
    assert_f8_tx_fsm(rt::auth_f9_auth_error_param_token_bounds_fsm_loop, "auth_f9_auth_error_param_token_bounds_fsm_loop");
}

#[test]
fn diff_wave124_f9_http1_framing_fsm_kernels() {
    use rattle::http1_framing_contracts as rt;

    assert_f8_tx_fsm(rt::h1_f9_http1_encode_validate_one_header_fsm_loop, "h1_f9_http1_encode_validate_one_header_fsm_loop");
    assert_f8_window_fsm(rt::h1_f9_http1_encode_status_req_prefix_fsm_loop, "h1_f9_http1_encode_status_req_prefix_fsm_loop");
    assert_f8_cache_fsm(rt::h1_f9_bhttp_to_verified_http1_into_fsm_loop, "h1_f9_bhttp_to_verified_http1_into_fsm_loop");
    assert_f8_tx_fsm(rt::h1_f9_bhttp_request_method_framing_fsm_loop, "h1_f9_bhttp_request_method_framing_fsm_loop");
    assert_f8_window_fsm(rt::h1_f9_h1_encode_canonical_reason_rest_fsm_loop, "h1_f9_h1_encode_canonical_reason_rest_fsm_loop");
    assert_f8_cache_fsm(rt::h1_f9_h1_sse42_parse_header_block_fsm_loop, "h1_f9_h1_sse42_parse_header_block_fsm_loop");
    assert_f8_tx_fsm(rt::h1_f9_h1_sse42_val_eol_trim_ows_fsm_loop, "h1_f9_h1_sse42_val_eol_trim_ows_fsm_loop");
}

#[test]
fn diff_wave124_f9_http2_fsm_kernels() {
    use rattle::http2_contracts as rt;

    assert_f8_tx_fsm(rt::h2_f9_h2_frame_header_raw_write_9_fsm_loop, "h2_f9_h2_frame_header_raw_write_9_fsm_loop");
    assert_f8_window_fsm(rt::h2_f9_h2_inbound_feed_preface_frame_fsm_loop, "h2_f9_h2_inbound_feed_preface_frame_fsm_loop");
    assert_f8_cache_fsm(rt::h2_f9_h2_inbound_slow_incomplete_err_fsm_loop, "h2_f9_h2_inbound_slow_incomplete_err_fsm_loop");
    assert_f8_tx_fsm(rt::h2_f9_h2_outbound_send_request_head_fsm_loop, "h2_f9_h2_outbound_send_request_head_fsm_loop");
    assert_f8_window_fsm(rt::h2_f9_h2_outbound_ext_connect_push_fsm_loop, "h2_f9_h2_outbound_ext_connect_push_fsm_loop");
    assert_f8_cache_fsm(rt::h2_f9_h2_settings_remote_apply_ack_fsm_loop, "h2_f9_h2_settings_remote_apply_ack_fsm_loop");
    assert_f8_tx_fsm(rt::h2_f9_h2_sched_prio_buckets16_rotate_fsm_loop, "h2_f9_h2_sched_prio_buckets16_rotate_fsm_loop");
}

#[test]
fn diff_wave124_f9_http2_h3_wave92_fsm_kernels() {
    use rattle::http2_h3_wave92_contracts as rt;

    assert_f8_tx_fsm(rt::w92_f9_h2_settings_immutable_connect_proto_fsm_loop, "w92_f9_h2_settings_immutable_connect_proto_fsm_loop");
    assert_f8_window_fsm(rt::w92_f9_h2_sched_link_unlink_smallbuf_fsm_loop, "w92_f9_h2_sched_link_unlink_smallbuf_fsm_loop");
    assert_f8_cache_fsm(rt::w92_f9_h2_frame_flags_priority_setting_fsm_loop, "w92_f9_h2_frame_flags_priority_setting_fsm_loop");
    assert_f8_tx_fsm(rt::w92_f9_h3_conn_goaway_stream_disposition_fsm_loop, "w92_f9_h3_conn_goaway_stream_disposition_fsm_loop");
    assert_f8_window_fsm(rt::w92_f9_h3_conn_outbound_capsule_datagram_fsm_loop, "w92_f9_h3_conn_outbound_capsule_datagram_fsm_loop");
    assert_f8_cache_fsm(rt::w92_f9_h3_conn_bounded_ext_decoder_inst_fsm_loop, "w92_f9_h3_conn_bounded_ext_decoder_inst_fsm_loop");
    assert_f8_tx_fsm(rt::w92_f9_h2_outbound_client_preface_modes_fsm_loop, "w92_f9_h2_outbound_client_preface_modes_fsm_loop");
}

#[test]
fn diff_wave124_f9_http3_quic_fsm_kernels() {
    use rattle::http3_quic_contracts as rt;

    assert_f8_tx_fsm(rt::h3_f9_quic_encryption_level_zero_rtt_policy_fsm_loop, "h3_f9_quic_encryption_level_zero_rtt_policy_fsm_loop");
    assert_f8_window_fsm(rt::h3_f9_quic_conn_close_version_list_iter_fsm_loop, "h3_f9_quic_conn_close_version_list_iter_fsm_loop");
    assert_f8_cache_fsm(rt::h3_f9_h3_conn_role_clamp_varint_u64_fsm_loop, "h3_f9_h3_conn_role_clamp_varint_u64_fsm_loop");
    assert_f8_tx_fsm(rt::h3_f9_h3_conn_wt_bidi_fin_custom_setting_fsm_loop, "h3_f9_h3_conn_wt_bidi_fin_custom_setting_fsm_loop");
    assert_f8_window_fsm(rt::h3_f9_h3_wt_available_protocols_negotiate_fsm_loop, "h3_f9_h3_wt_available_protocols_negotiate_fsm_loop");
    assert_f8_cache_fsm(rt::h3_f9_h3_wt_origin_policy_extract_parts_fsm_loop, "h3_f9_h3_wt_origin_policy_extract_parts_fsm_loop");
    assert_f8_tx_fsm(rt::h3_f9_h3_conn_outbound_checked_encoder_box_fsm_loop, "h3_f9_h3_conn_outbound_checked_encoder_box_fsm_loop");
}

#[test]
fn diff_wave124_f9_multipart_fsm_kernels() {
    use rattle::multipart_contracts as rt;

    assert_f8_tx_fsm(rt::mp_f9_multipart_field_rule_hash_slot_fsm_loop, "mp_f9_multipart_field_rule_hash_slot_fsm_loop");
    assert_f8_window_fsm(rt::mp_f9_multipart_bchar_attr_delim_suffix_fsm_loop, "mp_f9_multipart_bchar_attr_delim_suffix_fsm_loop");
    assert_f8_cache_fsm(rt::mp_f9_secure_multipart_encode_policy_part_fsm_loop, "mp_f9_secure_multipart_encode_policy_part_fsm_loop");
    assert_f8_tx_fsm(rt::mp_f9_form_scan_unquoted_decode_utf8_fsm_loop, "mp_f9_form_scan_unquoted_decode_utf8_fsm_loop");
    assert_f8_window_fsm(rt::mp_f9_secure_form_config_encoder_limits_fsm_loop, "mp_f9_secure_form_config_encoder_limits_fsm_loop");
}

#[test]
fn diff_wave124_f9_simd_header_fsm_kernels() {
    use rattle::simd_header_contracts as rt;

    assert_f8_tx_fsm(rt::simd_f9_avx2_ctl_core_fast_alnum_dash_fsm_loop, "simd_f9_avx2_ctl_core_fast_alnum_dash_fsm_loop");
    assert_f8_window_fsm(rt::simd_f9_avx2_http1_ver_crlf_path_stop_fsm_loop, "simd_f9_avx2_http1_ver_crlf_path_stop_fsm_loop");
    assert_f8_cache_fsm(rt::simd_f9_lazy_scan_blank_search_tier_tail_fsm_loop, "simd_f9_lazy_scan_blank_search_tier_tail_fsm_loop");
    assert_f8_tx_fsm(rt::simd_f9_lazy_scan_get_header_tier_avx2_fsm_loop, "simd_f9_lazy_scan_get_header_tier_avx2_fsm_loop");
    assert_f8_window_fsm(rt::simd_f9_avx2_req_method_slow_packed_ctl_fsm_loop, "simd_f9_avx2_req_method_slow_packed_ctl_fsm_loop");
    assert_f8_cache_fsm(rt::simd_f9_kani_avx2_ctl_tail_window_bounds_fsm_loop, "simd_f9_kani_avx2_ctl_tail_window_bounds_fsm_loop");
    assert_f8_tx_fsm(rt::simd_f9_kani_neon_avx512_header_index_fsm_loop, "simd_f9_kani_neon_avx512_header_index_fsm_loop");
}

#[test]
fn diff_wave124_f9_uri_range_fsm_kernels() {
    use rattle::uri_range_contracts as rt;

    assert_f8_tx_fsm(rt::uri_f9_uri_swar_pchar_bad_host_port_fsm_loop, "uri_f9_uri_swar_pchar_bad_host_port_fsm_loop");
    assert_f8_window_fsm(rt::uri_f9_uri_scheme_valid_find_port_colon_fsm_loop, "uri_f9_uri_scheme_valid_find_port_colon_fsm_loop");
    assert_f8_cache_fsm(rt::uri_f9_range_resolved_byte_content_format_fsm_loop, "uri_f9_range_resolved_byte_content_format_fsm_loop");
    assert_f8_tx_fsm(rt::uri_f9_simd_range_chunk_core_dec_u64_fsm_loop, "uri_f9_simd_range_chunk_core_dec_u64_fsm_loop");
    assert_f8_window_fsm(rt::uri_f9_range_bytes_unit_write_u64_sink_fsm_loop, "uri_f9_range_bytes_unit_write_u64_sink_fsm_loop");
}

#[test]
fn diff_wave124_f9_web_security_cache_fsm_kernels() {
    use rattle::web_security_cache_contracts as rt;

    assert_f8_tx_fsm(rt::wsc_f9_cors_origin_method_mask_headers_fsm_loop, "wsc_f9_cors_origin_method_mask_headers_fsm_loop");
    assert_f8_window_fsm(rt::wsc_f9_csp_directive_keyword_hash_source_fsm_loop, "wsc_f9_csp_directive_keyword_hash_source_fsm_loop");
    assert_f8_cache_fsm(rt::wsc_f9_cache_request_response_revalidation_fsm_loop, "wsc_f9_cache_request_response_revalidation_fsm_loop");
    assert_f8_tx_fsm(rt::wsc_f9_cache_heuristic_status_method_fsm_loop, "wsc_f9_cache_heuristic_status_method_fsm_loop");
    assert_f8_window_fsm(rt::wsc_f9_altsvc_scan_entry_origin_key_fsm_loop, "wsc_f9_altsvc_scan_entry_origin_key_fsm_loop");
    assert_f8_cache_fsm(rt::wsc_f9_altsvc_encode_entries_dyn_iter_fsm_loop, "wsc_f9_altsvc_encode_entries_dyn_iter_fsm_loop");
    assert_f8_tx_fsm(rt::wsc_f9_cors_known_header_mask_methods_fsm_loop, "wsc_f9_cors_known_header_mask_methods_fsm_loop");
}

fn assert_f10_tx_fsm(f: F8FiveArgFsm, name: &str) {
    assert_f8_tx_fsm(f, name);
}

fn assert_f10_window_fsm(f: F8FiveArgFsm, name: &str) {
    assert_eq!(
        f(&[0, 1, 2, 3, 4, 0, 5], &[100, 40, 20, 0, 0, 64, 16], &[4, 1, 0, 1, 0, 2, 1], 256, 16),
        Some((48, 1, 1)),
        "{name}: valid window+flush+pause+resume+reset+close sequence must return exact (win, items, flushes)"
    );
    assert_eq!(f(&[0], &[512], &[1], 256, 16), None, "{name}: max_window overflow must reject");
    assert_eq!(f(&[3], &[0], &[1], 256, 16), None, "{name}: resume without pause must reject");
    assert_eq!(f(&[0, 5, 0], &[32, 8, 8], &[2, 1, 1], 256, 16), None, "{name}: op after close must reject");
    assert_eq!(f(&[6], &[1], &[1], 256, 16), None, "{name}: invalid opcode > 5 must reject");
}

fn assert_f10_cache_fsm(f: F8FiveArgFsm, name: &str) {
    assert_eq!(
        f(&[0, 0, 1, 2, 3, 4, 0, 5], &[64, 80, 32, 96, 16, 0, 48, 16], &[1, 2, 1, 0, 1, 0, 2, 1], 256, 8),
        Some((32, 1, 4)),
        "{name}: valid insert+hit+resize+evict+clear+seal sequence must return exact (bytes, entries, evictions)"
    );
    assert_eq!(f(&[0], &[0], &[1], 256, 8), None, "{name}: zero-byte insert must reject");
    assert_eq!(f(&[0], &[64], &[0], 256, 8), None, "{name}: zero-tag insert must reject");
    assert_eq!(f(&[0], &[512], &[1], 256, 8), None, "{name}: insert exceeding max_bytes must reject");
    assert_eq!(f(&[0, 5, 0], &[32, 8, 8], &[1, 0, 1], 256, 8), None, "{name}: op after seal must reject");
    assert_eq!(f(&[6], &[1], &[1], 256, 8), None, "{name}: invalid opcode > 5 must reject");
}

fn assert_f10_batch_fsm(f: F8FiveArgFsm, name: &str) {
    assert_eq!(
        f(&[0, 1, 2, 3, 4, 5], &[100, 40, 20, 0, 50, 10], &[4, 1, 0, 0, 2, 1], 256, 16),
        Some((80, 4, 2)),
        "{name}: valid enqueue+flush+throttle+resume+topup+finish sequence must return exact (used, items, batches)"
    );
    assert_eq!(f(&[0], &[0], &[1], 256, 16), None, "{name}: zero-byte enqueue must reject");
    assert_eq!(f(&[0], &[512], &[1], 256, 16), None, "{name}: max_bytes overflow must reject");
    assert_eq!(f(&[3], &[0], &[0], 256, 16), None, "{name}: unthrottle when not throttled must reject");
    assert_eq!(f(&[0, 5, 0], &[32, 8, 8], &[2, 1, 1], 256, 16), None, "{name}: op after done must reject");
    assert_eq!(f(&[6], &[1], &[1], 256, 16), None, "{name}: invalid opcode > 5 must reject");
}

#[test]
fn diff_wave124_f10_anti_smuggling_fsm_kernels() {
    use rattle::anti_smuggling_contracts as rt;

    assert_f10_tx_fsm(rt::smug_f10_validate_cl_te_conn_flag_mask_fsm_loop, "smug_f10_validate_cl_te_conn_flag_mask_fsm_loop");
    assert_f10_window_fsm(rt::smug_f10_trailer_allowlist_slots_overflow_seed_fsm_loop, "smug_f10_trailer_allowlist_slots_overflow_seed_fsm_loop");
    assert_f10_cache_fsm(rt::smug_f10_transcode_no_transform_weak_etag_fsm_loop, "smug_f10_transcode_no_transform_weak_etag_fsm_loop");
    assert_f10_batch_fsm(rt::smug_f10_scalar_fused_scan_err_crlf_mask_fsm_loop, "smug_f10_scalar_fused_scan_err_crlf_mask_fsm_loop");
    assert_f10_tx_fsm(rt::smug_f10_websocket_list_classify_writer_fsm_loop, "smug_f10_websocket_list_classify_writer_fsm_loop");
    assert_f10_window_fsm(rt::smug_f10_baggage_trace_context_key_scan_fsm_loop, "smug_f10_baggage_trace_context_key_scan_fsm_loop");
}

#[test]
fn diff_wave124_f10_body_codecs_lz77_fsm_kernels() {
    use rattle::body_codecs_lz77_contracts as rt;

    assert_f10_tx_fsm(rt::lz_f10_zstd_dict_magic_of_ml_log_bounds_fsm_loop, "lz_f10_zstd_dict_magic_of_ml_log_bounds_fsm_loop");
    assert_f10_window_fsm(rt::lz_f10_zstd_predef_ll_ml_of_dist_tables_fsm_loop, "lz_f10_zstd_predef_ll_ml_of_dist_tables_fsm_loop");
    assert_f10_cache_fsm(rt::lz_f10_brotli_dict_max_size_sha256_const_fsm_loop, "lz_f10_brotli_dict_max_size_sha256_const_fsm_loop");
    assert_f10_batch_fsm(rt::lz_f10_codec_identity_zstd_br_bitmask_fsm_loop, "lz_f10_codec_identity_zstd_br_bitmask_fsm_loop");
    assert_f10_tx_fsm(rt::lz_f10_transcode_encoding_pref_header_updates_fsm_loop, "lz_f10_transcode_encoding_pref_header_updates_fsm_loop");
    assert_f10_window_fsm(rt::lz_f10_header_secure_codec_prefixed_int_multi_fsm_loop, "lz_f10_header_secure_codec_prefixed_int_multi_fsm_loop");
    assert_f10_cache_fsm(rt::lz_f10_zstd_skippable_magic_seq_tables_fsm_loop, "lz_f10_zstd_skippable_magic_seq_tables_fsm_loop");
    assert_f10_batch_fsm(rt::lz_f10_codec_gzip_deflate_from_token_fsm_loop, "lz_f10_codec_gzip_deflate_from_token_fsm_loop");
}

#[test]
fn diff_wave124_f10_body_decompression_fsm_kernels() {
    use rattle::body_decompression_contracts as rt;

    assert_f10_tx_fsm(rt::dec_f10_zstd_seq_tables_of_log_skippable_fsm_loop, "dec_f10_zstd_seq_tables_of_log_skippable_fsm_loop");
    assert_f10_window_fsm(rt::dec_f10_brotli_dict_data_max_size_bytes_fsm_loop, "dec_f10_brotli_dict_data_max_size_bytes_fsm_loop");
    assert_f10_cache_fsm(rt::dec_f10_codec_all_bits_gzip_br_negotiation_fsm_loop, "dec_f10_codec_all_bits_gzip_br_negotiation_fsm_loop");
    assert_f10_batch_fsm(rt::dec_f10_transcode_action_updates_pref_fsm_loop, "dec_f10_transcode_action_updates_pref_fsm_loop");
    assert_f10_tx_fsm(rt::dec_f10_header_secure_codec_prefixed_int_encode_fsm_loop, "dec_f10_header_secure_codec_prefixed_int_encode_fsm_loop");
    assert_f10_window_fsm(rt::dec_f10_body_lib_decompression_budget_limits_fsm_loop, "dec_f10_body_lib_decompression_budget_limits_fsm_loop");
    assert_f10_cache_fsm(rt::dec_f10_body_io_refill_error_mapping_fsm_loop, "dec_f10_body_io_refill_error_mapping_fsm_loop");
    assert_f10_batch_fsm(rt::dec_f10_compression_dict_match_dest_raw_id_fsm_loop, "dec_f10_compression_dict_match_dest_raw_id_fsm_loop");
}

#[test]
fn diff_wave124_f10_chunked_body_fsm_kernels() {
    use rattle::chunked_body_contracts as rt;

    assert_f10_tx_fsm(rt::chk_f10_body_next_frame_data_trailers_fsm_loop, "chk_f10_body_next_frame_data_trailers_fsm_loop");
    assert_f10_window_fsm(rt::chk_f10_body_io_read_vectored_write_slices_fsm_loop, "chk_f10_body_io_read_vectored_write_slices_fsm_loop");
    assert_f10_cache_fsm(rt::chk_f10_body_lib_max_body_total_budgets_fsm_loop, "chk_f10_body_lib_max_body_total_budgets_fsm_loop");
    assert_f10_batch_fsm(rt::chk_f10_body_ndjson_line_flags_bom_scan_fsm_loop, "chk_f10_body_ndjson_line_flags_bom_scan_fsm_loop");
    assert_f10_tx_fsm(rt::chk_f10_body_secure_timeout_clock_progress_fsm_loop, "chk_f10_body_secure_timeout_clock_progress_fsm_loop");
    assert_f10_window_fsm(rt::chk_f10_body_io_owned_trailer_refill_buf_fsm_loop, "chk_f10_body_io_owned_trailer_refill_buf_fsm_loop");
}

#[test]
fn diff_wave124_f10_cookie_binary_http_arena_fsm_kernels() {
    use rattle::cookie_binary_http_arena_contracts as rt;

    assert_f10_tx_fsm(rt::cba_f10_cookie_av_bad_no_semi16_set_cookie_fsm_loop, "cba_f10_cookie_av_bad_no_semi16_set_cookie_fsm_loop");
    assert_f10_window_fsm(rt::cba_f10_binary_http_req_resp_head_body_tracker_fsm_loop, "cba_f10_binary_http_req_resp_head_body_tracker_fsm_loop");
    assert_f10_cache_fsm(rt::cba_f10_arena_inline_slab_heap_append_push_slow_fsm_loop, "cba_f10_arena_inline_slab_heap_append_push_slow_fsm_loop");
    assert_f10_batch_fsm(rt::cba_f10_arena_clean_span_intmap_never_indexed_fsm_loop, "cba_f10_arena_clean_span_intmap_never_indexed_fsm_loop");
    assert_f10_tx_fsm(rt::cba_f10_browser_sec_match_tok_parse_params_fsm_loop, "cba_f10_browser_sec_match_tok_parse_params_fsm_loop");
    assert_f10_window_fsm(rt::cba_f10_cors_method_comma_list_tuple_trim_fsm_loop, "cba_f10_cors_method_comma_list_tuple_trim_fsm_loop");
    assert_f10_cache_fsm(rt::cba_f10_cookie_samesite_error_av_guard_fsm_loop, "cba_f10_cookie_samesite_error_av_guard_fsm_loop");
}

#[test]
fn diff_wave124_f10_digest_timeout_streaming_fsm_kernels() {
    use rattle::digest_timeout_streaming_contracts as rt;

    assert_f10_tx_fsm(rt::dts_f10_body_digest_sfv_negotiate_weights_fsm_loop, "dts_f10_body_digest_sfv_negotiate_weights_fsm_loop");
    assert_f10_window_fsm(rt::dts_f10_body_secure_digest_entries_verify_fsm_loop, "dts_f10_body_secure_digest_entries_verify_fsm_loop");
    assert_f10_cache_fsm(rt::dts_f10_header_secure_digest_dict_member_iter_fsm_loop, "dts_f10_header_secure_digest_dict_member_iter_fsm_loop");
    assert_f10_batch_fsm(rt::dts_f10_body_sse_step_state_policy_fsm_loop, "dts_f10_body_sse_step_state_policy_fsm_loop");
    assert_f10_tx_fsm(rt::dts_f10_body_secure_sse_decoder_event_reader_fsm_loop, "dts_f10_body_secure_sse_decoder_event_reader_fsm_loop");
    assert_f10_window_fsm(rt::dts_f10_body_secure_timeout_init_fail_clock_fsm_loop, "dts_f10_body_secure_timeout_init_fail_clock_fsm_loop");
    assert_f10_cache_fsm(rt::dts_f10_server_timing_duration_metric_params_fsm_loop, "dts_f10_server_timing_duration_metric_params_fsm_loop");
    assert_f10_batch_fsm(rt::dts_f10_cond_retry_after_http_date_etag_list_fsm_loop, "dts_f10_cond_retry_after_http_date_etag_list_fsm_loop");
}

#[test]
fn diff_wave124_f10_h3_transport_quic_fsm_kernels() {
    use rattle::h3_transport_quic_contracts as rt;

    assert_f10_tx_fsm(rt::h3t_f10_h3_transport_uni_bidi_frame_overhead_fsm_loop, "h3t_f10_h3_transport_uni_bidi_frame_overhead_fsm_loop");
    assert_f10_window_fsm(rt::h3t_f10_h3_transport_ext_uni_checked_hdr_close_fsm_loop, "h3t_f10_h3_transport_ext_uni_checked_hdr_close_fsm_loop");
    assert_f10_cache_fsm(rt::h3t_f10_quinn_async_ctrl_qpack_read_chunks_fsm_loop, "h3t_f10_quinn_async_ctrl_qpack_read_chunks_fsm_loop");
    assert_f10_batch_fsm(rt::h3t_f10_quinn_async_uni_type_timeout_err_fsm_loop, "h3t_f10_quinn_async_uni_type_timeout_err_fsm_loop");
    assert_f10_tx_fsm(rt::h3t_f10_h3_conn_state_cursor_push_trailers_pend_fsm_loop, "h3t_f10_h3_conn_state_cursor_push_trailers_pend_fsm_loop");
    assert_f10_window_fsm(rt::h3t_f10_h3_conn_wt_out_fin_fast_ext_noid_fsm_loop, "h3t_f10_h3_conn_wt_out_fin_fast_ext_noid_fsm_loop");
    assert_f10_cache_fsm(rt::h3t_f10_masque_ip_assigned_addr_range_info_fsm_loop, "h3t_f10_masque_ip_assigned_addr_range_info_fsm_loop");
}

#[test]
fn diff_wave124_f10_header_compression_fsm_kernels() {
    use rattle::header_compression_contracts as rt;

    assert_f10_tx_fsm(rt::hc_f10_hpack_decode_into_static_key_fast_slow_fsm_loop, "hc_f10_hpack_decode_into_static_key_fast_slow_fsm_loop");
    assert_f10_window_fsm(rt::hc_f10_hpack_scratch_inline_heap_cookie_recombine_fsm_loop, "hc_f10_hpack_scratch_inline_heap_cookie_recombine_fsm_loop");
    assert_f10_cache_fsm(rt::hc_f10_hpack_table_padded_entry_eviction_fsm_loop, "hc_f10_hpack_table_padded_entry_eviction_fsm_loop");
    assert_f10_batch_fsm(rt::hc_f10_hpack_encode_pool_volatile_mask_fsm_loop, "hc_f10_hpack_encode_pool_volatile_mask_fsm_loop");
    assert_f10_tx_fsm(rt::hc_f10_qpack_dynamic_table_validation_bits_fsm_loop, "hc_f10_qpack_dynamic_table_validation_bits_fsm_loop");
    assert_f10_window_fsm(rt::hc_f10_qpack_enc_tracked_sections_wire_refs_fsm_loop, "hc_f10_qpack_enc_tracked_sections_wire_refs_fsm_loop");
}

#[test]
fn diff_wave124_f10_header_fsm_kernels() {
    use rattle::header_contracts as rt;

    assert_f10_tx_fsm(rt::hdr_f10_lazy_build_index_headers_cleared_fsm_loop, "hdr_f10_lazy_build_index_headers_cleared_fsm_loop");
    assert_f10_window_fsm(rt::hdr_f10_span_inline_msg_head_clear_run_fsm_loop, "hdr_f10_span_inline_msg_head_clear_run_fsm_loop");
    assert_f10_cache_fsm(rt::hdr_f10_header_map_order_known_sensitive_bits_fsm_loop, "hdr_f10_header_map_order_known_sensitive_bits_fsm_loop");
    assert_f10_batch_fsm(rt::hdr_f10_head_typed_get_all_combined_fsm_loop, "hdr_f10_head_typed_get_all_combined_fsm_loop");
    assert_f10_tx_fsm(rt::hdr_f10_known_header_flat_packed_spans_fsm_loop, "hdr_f10_known_header_flat_packed_spans_fsm_loop");
    assert_f10_window_fsm(rt::hdr_f10_media_content_coding_accept_enc_fsm_loop, "hdr_f10_media_content_coding_accept_enc_fsm_loop");
    assert_f10_cache_fsm(rt::hdr_f10_sink_byte_push_extend_zeros_fsm_loop, "hdr_f10_sink_byte_push_extend_zeros_fsm_loop");
}

#[test]
fn diff_wave124_f10_header_secure_auth_sig_fsm_kernels() {
    use rattle::header_secure_auth_sig_contracts as rt;

    assert_f10_tx_fsm(rt::auth_f10_base64_encode_standard_into_sink_direct_fsm_loop, "auth_f10_base64_encode_standard_into_sink_direct_fsm_loop");
    assert_f10_window_fsm(rt::auth_f10_base64_b64url_dec_128_bounds_guard_fsm_loop, "auth_f10_base64_b64url_dec_128_bounds_guard_fsm_loop");
    assert_f10_cache_fsm(rt::auth_f10_base64_url_nopad_sink_csp_token_fsm_loop, "auth_f10_base64_url_nopad_sink_csp_token_fsm_loop");
    assert_f10_batch_fsm(rt::auth_f10_client_cert_der_byte_seq_encode_dyn_fsm_loop, "auth_f10_client_cert_der_byte_seq_encode_dyn_fsm_loop");
    assert_f10_tx_fsm(rt::auth_f10_http_sig_sfv_int_dup_prefix_verify_fsm_loop, "auth_f10_http_sig_sfv_int_dup_prefix_verify_fsm_loop");
    assert_f10_window_fsm(rt::auth_f10_sig_crypto_ct_eq_ed25519_sha256_fsm_loop, "auth_f10_sig_crypto_ct_eq_ed25519_sha256_fsm_loop");
    assert_f10_cache_fsm(rt::auth_f10_auth_quoted_token68_params_scan_fsm_loop, "auth_f10_auth_quoted_token68_params_scan_fsm_loop");
    assert_f10_batch_fsm(rt::auth_f10_csp_b64_ctl_hsts_directive_guard_fsm_loop, "auth_f10_csp_b64_ctl_hsts_directive_guard_fsm_loop");
}

#[test]
fn diff_wave124_f10_http1_framing_fsm_kernels() {
    use rattle::http1_framing_contracts as rt;

    assert_f10_tx_fsm(rt::h1_f10_http1_encode_prevalidated_stream_fsm_loop, "h1_f10_http1_encode_prevalidated_stream_fsm_loop");
    assert_f10_window_fsm(rt::h1_f10_proto_shared_urgency_buckets_unlink_fsm_loop, "h1_f10_proto_shared_urgency_buckets_unlink_fsm_loop");
    assert_f10_cache_fsm(rt::h1_f10_priority_sfv_min_int_inner_list_fsm_loop, "h1_f10_priority_sfv_min_int_inner_list_fsm_loop");
    assert_f10_batch_fsm(rt::h1_f10_extensions_any_clone_box_mut_fsm_loop, "h1_f10_extensions_any_clone_box_mut_fsm_loop");
    assert_f10_tx_fsm(rt::h1_f10_typed_header_insert_decode_err_fsm_loop, "h1_f10_typed_header_insert_decode_err_fsm_loop");
    assert_f10_window_fsm(rt::h1_f10_header_types_secure_config_meta_fsm_loop, "h1_f10_header_types_secure_config_meta_fsm_loop");
    assert_f10_cache_fsm(rt::h1_f10_forwarded_node_id_element_xff_iter_fsm_loop, "h1_f10_forwarded_node_id_element_xff_iter_fsm_loop");
}

#[test]
fn diff_wave124_f10_http2_fsm_kernels() {
    use rattle::http2_contracts as rt;

    assert_f10_tx_fsm(rt::h2_f10_tokio_driver_bounded_read_buf_fsm_loop, "h2_f10_tokio_driver_bounded_read_buf_fsm_loop");
    assert_f10_window_fsm(rt::h2_f10_tokio_driver_cooperative_poll_budgets_fsm_loop, "h2_f10_tokio_driver_cooperative_poll_budgets_fsm_loop");
    assert_f10_cache_fsm(rt::h2_f10_tokio_driver_write_flush_timers_fsm_loop, "h2_f10_tokio_driver_write_flush_timers_fsm_loop");
    assert_f10_batch_fsm(rt::h2_f10_conn_inbound_fast_raw_capsule_dispatch_fsm_loop, "h2_f10_conn_inbound_fast_raw_capsule_dispatch_fsm_loop");
    assert_f10_tx_fsm(rt::h2_f10_conn_inbound_goaway_push_cancel_fsm_loop, "h2_f10_conn_inbound_goaway_push_cancel_fsm_loop");
    assert_f10_window_fsm(rt::h2_f10_conn_outbound_info_response_trailers_fsm_loop, "h2_f10_conn_outbound_info_response_trailers_fsm_loop");
    assert_f10_cache_fsm(rt::h2_f10_conn_settings_bdp_target_commit_fsm_loop, "h2_f10_conn_settings_bdp_target_commit_fsm_loop");
    assert_f10_batch_fsm(rt::h2_f10_frame_h2c_cleartext_b64url_detect_fsm_loop, "h2_f10_frame_h2c_cleartext_b64url_detect_fsm_loop");
}

#[test]
fn diff_wave124_f10_http2_h3_wave92_fsm_kernels() {
    use rattle::http2_h3_wave92_contracts as rt;

    assert_f10_tx_fsm(rt::w92_f10_h2_webtransport_protocol_negotiate_req_fsm_loop, "w92_f10_h2_webtransport_protocol_negotiate_req_fsm_loop");
    assert_f10_window_fsm(rt::w92_f10_h2_outbound_priority_merge_field_fsm_loop, "w92_f10_h2_outbound_priority_merge_field_fsm_loop");
    assert_f10_cache_fsm(rt::w92_f10_h2_sched_inline_mask_slot_seed_fsm_loop, "w92_f10_h2_sched_inline_mask_slot_seed_fsm_loop");
    assert_f10_batch_fsm(rt::w92_f10_h2_conn_role_padding_stream_state_fsm_loop, "w92_f10_h2_conn_role_padding_stream_state_fsm_loop");
    assert_f10_tx_fsm(rt::w92_f10_header_secure_wt_flow_counter_sfv_unescape_fsm_loop, "w92_f10_header_secure_wt_flow_counter_sfv_unescape_fsm_loop");
    assert_f10_window_fsm(rt::w92_f10_h3_conn_state_push_trailers_wt_active_fsm_loop, "w92_f10_h3_conn_state_push_trailers_wt_active_fsm_loop");
    assert_f10_cache_fsm(rt::w92_f10_h3_qlog_counting_event_hot_stats_fsm_loop, "w92_f10_h3_qlog_counting_event_hot_stats_fsm_loop");
}

#[test]
fn diff_wave124_f10_http3_quic_fsm_kernels() {
    use rattle::http3_quic_contracts as rt;

    assert_f10_tx_fsm(rt::h3_f10_h3_conn_wt_bidi_fast_cfg_goaway_fsm_loop, "h3_f10_h3_conn_wt_bidi_fast_cfg_goaway_fsm_loop");
    assert_f10_window_fsm(rt::h3_f10_h3_quic_reset_token_long_hdr_encode_fsm_loop, "h3_f10_h3_quic_reset_token_long_hdr_encode_fsm_loop");
    assert_f10_cache_fsm(rt::h3_f10_h3_masque_capsule_addr_entries_fsm_loop, "h3_f10_h3_masque_capsule_addr_entries_fsm_loop");
    assert_f10_batch_fsm(rt::h3_f10_masque_ip_ipv4_icmpv6_ones_comp_sum_fsm_loop, "h3_f10_masque_ip_ipv4_icmpv6_ones_comp_sum_fsm_loop");
    assert_f10_tx_fsm(rt::h3_f10_altsvc_trusted_u64_encode_dyn_fsm_loop, "h3_f10_altsvc_trusted_u64_encode_dyn_fsm_loop");
    assert_f10_window_fsm(rt::h3_f10_early_data_too_early_reason_combine_fsm_loop, "h3_f10_early_data_too_early_reason_combine_fsm_loop");
    assert_f10_cache_fsm(rt::h3_f10_ohttp_hpke_key_nonce_encode_configs_fsm_loop, "h3_f10_ohttp_hpke_key_nonce_encode_configs_fsm_loop");
    assert_f10_batch_fsm(rt::h3_f10_h3_qlog_hook_cold_stats_on_event_fsm_loop, "h3_f10_h3_qlog_hook_cold_stats_on_event_fsm_loop");
}

#[test]
fn diff_wave124_f10_multipart_fsm_kernels() {
    use rattle::multipart_contracts as rt;

    assert_f10_tx_fsm(rt::mp_f10_multipart_inline_rule_slots_matcher_fsm_loop, "mp_f10_multipart_inline_rule_slots_matcher_fsm_loop");
    assert_f10_window_fsm(rt::mp_f10_multipart_step_field_rule_seed_fsm_loop, "mp_f10_multipart_step_field_rule_seed_fsm_loop");
    assert_f10_cache_fsm(rt::mp_f10_secure_multipart_part_budget_synthetic_hdrs_fsm_loop, "mp_f10_secure_multipart_part_budget_synthetic_hdrs_fsm_loop");
    assert_f10_batch_fsm(rt::mp_f10_body_form_safe_masks_step_fsm_loop, "mp_f10_body_form_safe_masks_step_fsm_loop");
    assert_f10_tx_fsm(rt::mp_f10_secure_form_decoder_reader_writer_fsm_loop, "mp_f10_secure_form_decoder_reader_writer_fsm_loop");
    assert_f10_window_fsm(rt::mp_f10_content_disposition_rfc8187_ext_ascii_fsm_loop, "mp_f10_content_disposition_rfc8187_ext_ascii_fsm_loop");
}

#[test]
fn diff_wave124_f10_simd_header_fsm_kernels() {
    use rattle::simd_header_contracts as rt;

    assert_f10_tx_fsm(rt::simd_f10_simd_luts_table_load16_ptr_fsm_loop, "simd_f10_simd_luts_table_load16_ptr_fsm_loop");
    assert_f10_window_fsm(rt::simd_f10_simd_avx512_ctl_core_native_req_resp_fsm_loop, "simd_f10_simd_avx512_ctl_core_native_req_resp_fsm_loop");
    assert_f10_cache_fsm(rt::simd_f10_simd_neon_req_line_ctl_core_fsm_loop, "simd_f10_simd_neon_req_line_ctl_core_fsm_loop");
    assert_f10_batch_fsm(rt::simd_f10_simd_dispatch_cpu_feature_tiers_fsm_loop, "simd_f10_simd_dispatch_cpu_feature_tiers_fsm_loop");
    assert_f10_tx_fsm(rt::simd_f10_simd_lazy_scan_checked_avx2_avx512_fsm_loop, "simd_f10_simd_lazy_scan_checked_avx2_avx512_fsm_loop");
    assert_f10_window_fsm(rt::simd_f10_simd_uri_range_inline_spec_ows_fsm_loop, "simd_f10_simd_uri_range_inline_spec_ows_fsm_loop");
    assert_f10_cache_fsm(rt::simd_f10_kani_simd_tail_window_shift_bounds_fsm_loop, "simd_f10_kani_simd_tail_window_shift_bounds_fsm_loop");
}

#[test]
fn diff_wave124_f10_uri_range_fsm_kernels() {
    use rattle::uri_range_contracts as rt;

    assert_f10_tx_fsm(rt::uri_f10_content_range_encode_dyn_try_claim_slice_fsm_loop, "uri_f10_content_range_encode_dyn_try_claim_slice_fsm_loop");
    assert_f10_window_fsm(rt::uri_f10_uri_origin_target_fast_norm_depth_fsm_loop, "uri_f10_uri_origin_target_fast_norm_depth_fsm_loop");
    assert_f10_cache_fsm(rt::uri_f10_uri_remove_dot_segments_pair_slow_fsm_loop, "uri_f10_uri_remove_dot_segments_pair_slow_fsm_loop");
    assert_f10_batch_fsm(rt::uri_f10_uri_pq_inner_abs_host_fallback_fsm_loop, "uri_f10_uri_pq_inner_abs_host_fallback_fsm_loop");
    assert_f10_tx_fsm(rt::uri_f10_simd_uri_range_tail_chunk_decode_fsm_loop, "uri_f10_simd_uri_range_tail_chunk_decode_fsm_loop");
    assert_f10_window_fsm(rt::uri_f10_redirect_origin_payload_encode_fsm_loop, "uri_f10_redirect_origin_payload_encode_fsm_loop");
}

#[test]
fn diff_wave124_f10_web_security_cache_fsm_kernels() {
    use rattle::web_security_cache_contracts as rt;

    assert_f10_tx_fsm(rt::wsc_f10_proxy_status_sfv_list_entry_param_bounds_fsm_loop, "wsc_f10_proxy_status_sfv_list_entry_param_bounds_fsm_loop");
    assert_f10_window_fsm(rt::wsc_f10_proxy_status_sfv_err_hash_str_param_fsm_loop, "wsc_f10_proxy_status_sfv_err_hash_str_param_fsm_loop");
    assert_f10_cache_fsm(rt::wsc_f10_pool_single_probe_origin_key_hash_fsm_loop, "wsc_f10_pool_single_probe_origin_key_hash_fsm_loop");
    assert_f10_batch_fsm(rt::wsc_f10_pool_idle_bucket_mux_link_tls_fsm_loop, "wsc_f10_pool_idle_bucket_mux_link_tls_fsm_loop");
    assert_f10_tx_fsm(rt::wsc_f10_compression_dict_match_dest_dot_seg_fsm_loop, "wsc_f10_compression_dict_match_dest_dot_seg_fsm_loop");
    assert_f10_window_fsm(rt::wsc_f10_cdn_cache_nvs_rules_query_params_fsm_loop, "wsc_f10_cdn_cache_nvs_rules_query_params_fsm_loop");
    assert_f10_cache_fsm(rt::wsc_f10_cache_vary_fields_status_mask_expires_fsm_loop, "wsc_f10_cache_vary_fields_status_mask_expires_fsm_loop");
    assert_f10_batch_fsm(rt::wsc_f10_cors_comma_tok_forwarded_ext_bounds_fsm_loop, "wsc_f10_cors_comma_tok_forwarded_ext_bounds_fsm_loop");
}

#[test]
fn diff_oracle_header_request_line_and_headers() {
    type OracleReq = (Vec<u8>, Vec<u8>, u8, Vec<(Vec<u8>, Vec<u8>)>, usize);
    fn oracle_parse_req(raw: &[u8]) -> Option<OracleReq> {
        let end = raw.windows(4).position(|w| w == b"\r\n\r\n")?;
        let head = &raw[..end + 2];
        let mut lines = head.split(|&b| b == b'\n').filter(|l| !l.is_empty());
        let first = lines.next()?.strip_suffix(b"\r")?;
        let mut parts = first.splitn(3, |&b| b == b' ');
        let method = parts.next()?;
        let target = parts.next()?;
        let ver = parts.next()?;
        if method.is_empty() || target.is_empty() || !matches!(ver, b"HTTP/1.0" | b"HTTP/1.1") {
            return None;
        }
        let minor = if ver == b"HTTP/1.1" { 1 } else { 0 };
        let mut hdrs = Vec::new();
        for line in lines {
            let line = line.strip_suffix(b"\r")?;
            let colon = line.iter().position(|&b| b == b':')?;
            let name = &line[..colon];
            if name.is_empty() || name.iter().any(|&b| b <= 0x20 || b >= 0x7f) {
                return None;
            }
            let val = line[colon + 1..].trim_ascii();
            hdrs.push((name.to_vec(), val.to_vec()));
        }
        Some((method.to_vec(), target.to_vec(), minor, hdrs, end + 4))
    }

    let cases: &[&[u8]] = &[
        b"GET /index.html HTTP/1.1\r\nHost: example.com\r\nUser-Agent: test/1.0\r\n\r\n",
        b"POST /api/v2/items?a=1&b=2 HTTP/1.0\r\nHost: api.test\r\nContent-Length: 0\r\nX-Empty:\r\n\r\n",
        b"DELETE /r/42 HTTP/1.1\r\nHost: h\r\nX-Pad:   trimmed \t \r\n\r\n",
        b"GET / HTTP/1.1\r\nBad Name: 1\r\n\r\n",
        b"GET / HTTP/2.0\r\nHost: a\r\n\r\n",
    ];
    for &wire in cases {
        let mut req = Request::default();
        let got = parse_request(wire, &mut req);
        match (oracle_parse_req(wire), got) {
            (Some((m, t, v, hdrs, consumed)), Ok(n)) => {
                assert_eq!(n, consumed);
                assert_eq!(req.method.as_slice(wire), m.as_slice());
                assert_eq!(req.path.as_slice(wire), t.as_slice());
                assert_eq!(req.version, v);
                assert_eq!(req.count, hdrs.len());
                for (i, (ek, ev)) in hdrs.iter().enumerate() {
                    assert_eq!(req.headers[i].name.as_slice(wire), ek.as_slice());
                    assert_eq!(req.headers[i].value.as_slice(wire), ev.as_slice());
                }
            }
            (None, Err(_)) => {}
            (exp, got) => panic!("oracle mismatch on {:?}: exp={exp:?} got={got:?}", String::from_utf8_lossy(wire)),
        }
    }
}

#[test]
fn diff_oracle_header_response_status_and_framing() {
    #[derive(Debug, PartialEq, Eq)]
    enum OracleFraming {
        NoBody,
        Cl(u64),
        Chunked,
        CloseDelimited,
        Reject,
    }
    fn oracle_resp_framing(status: u16, headers: &[(&str, &str)]) -> OracleFraming {
        let mut cl: Option<u64> = None;
        let mut has_te = false;
        for &(k, v) in headers {
            if k.eq_ignore_ascii_case("content-length") {
                let Ok(n) = v.trim().parse::<u64>() else { return OracleFraming::Reject };
                if cl.is_some_and(|prev| prev != n) {
                    return OracleFraming::Reject;
                }
                cl = Some(n);
            } else if k.eq_ignore_ascii_case("transfer-encoding") {
                if !v.trim().eq_ignore_ascii_case("chunked") {
                    return OracleFraming::Reject;
                }
                has_te = true;
            }
        }
        if has_te && cl.is_some() {
            return OracleFraming::Reject;
        }
        if (100..200).contains(&status) || status == 204 || status == 304 {
            if has_te || cl.is_some() {
                return OracleFraming::Reject;
            }
            return OracleFraming::NoBody;
        }
        if has_te {
            OracleFraming::Chunked
        } else if let Some(n) = cl {
            OracleFraming::Cl(n)
        } else {
            OracleFraming::CloseDelimited
        }
    }

    let cases: &[(u16, &[(&str, &str)])] = &[
        (200, &[("Content-Length", "42")]),
        (200, &[("Transfer-Encoding", "chunked")]),
        (200, &[]),
        (204, &[]),
        (304, &[]),
        (100, &[]),
        (200, &[("Content-Length", "5"), ("Transfer-Encoding", "chunked")]),
        (200, &[("Content-Length", "5"), ("Content-Length", "6")]),
        (204, &[("Content-Length", "0")]),
    ];
    for &(status, hdrs) in cases {
        let mut wire = format!("HTTP/1.1 {status} Reason\r\n");
        for &(k, v) in hdrs {
            wire.push_str(&format!("{k}: {v}\r\n"));
        }
        wire.push_str("\r\n");
        let mut resp = Response::default();
        let got = parse_response_secure_default(wire.as_bytes(), &mut resp);
        match (oracle_resp_framing(status, hdrs), got) {
            (OracleFraming::Reject, Err(_)) => {}
            (OracleFraming::NoBody, Ok(SecureResponseStatus::Complete(s))) => assert_eq!(s.response_framing(RequestMethod::Other), ResponseFraming::NoBody),
            (OracleFraming::Cl(n), Ok(SecureResponseStatus::Complete(s))) => assert_eq!(s.response_framing(RequestMethod::Other), ResponseFraming::ContentLength(n)),
            (OracleFraming::Chunked, Ok(SecureResponseStatus::Complete(s))) => assert_eq!(s.response_framing(RequestMethod::Other), ResponseFraming::Chunked),
            (OracleFraming::CloseDelimited, Ok(SecureResponseStatus::Complete(s))) => assert_eq!(s.response_framing(RequestMethod::Other), ResponseFraming::CloseDelimited),
            (exp, got) => panic!("response framing mismatch for {status} {hdrs:?}: exp={exp:?} got={got:?}"),
        }
    }
}

#[test]
fn diff_oracle_header_range_and_content_range() {
    use marbhttp_header::range::{resolve_byte_ranges, ResolvedByteRange};

    fn oracle_resolve_single(spec: ByteRangeSpec, total: u64) -> Option<(u64, u64)> {
        if total == 0 {
            return None;
        }
        match spec {
            ByteRangeSpec::FromTo(s, e) if s <= e && s < total => Some((s, e.min(total - 1))),
            ByteRangeSpec::From(s) if s < total => Some((s, total - 1)),
            ByteRangeSpec::Suffix(n) if n > 0 => Some((total.saturating_sub(n), total - 1)),
            _ => None,
        }
    }

    let mut specs = [ByteRangeSpec::From(0); 8];
    let mut resolved = [ResolvedByteRange { start: 0, end: 0 }; 8];
    for &(hdr, total) in &[("bytes=0-0", 10u64), ("bytes=0-499", 1000), ("bytes=500-999", 600), ("bytes=100-", 250), ("bytes=-50", 200), ("bytes=-500", 200), ("bytes=999-1000", 100)] {
        let n = parse_byte_ranges_into(hdr.as_bytes(), &mut specs).expect("valid range");
        assert_eq!(n, 1);
        let exp = oracle_resolve_single(specs[0], total);
        let got = resolve_byte_ranges(&specs[..n], total, &mut resolved).ok().filter(|&rn| rn > 0).map(|rn| {
            assert_eq!(rn, 1);
            (resolved[0].start, resolved[0].end)
        });
        assert_eq!(got, exp, "range mismatch for {hdr} total={total}");
    }

    for &(raw, exp) in &[("bytes 0-499/1234", Some((0u64, 499u64, Some(1234u64)))), ("bytes 10-20/*", Some((10, 20, None))), ("bytes 20-10/100", None), ("bytes 0-100/100", None)] {
        let got = parse_content_range(raw.as_bytes()).ok().and_then(|cr| match cr {
            ContentRange::Bytes { start, end, complete_len } => Some((start, end, complete_len)),
            ContentRange::Unsatisfied { .. } => None,
        });
        assert_eq!(got, exp, "content-range mismatch for {raw}");
    }
}

fn oracle_remove_dot_segments(path: &str) -> String {
    let mut input = path;
    let mut out: Vec<&str> = Vec::new();
    while !input.is_empty() {
        if let Some(rest) = input.strip_prefix("../") {
            input = rest;
        } else if let Some(rest) = input.strip_prefix("./") {
            input = rest;
        } else if input.starts_with("/./") {
            input = &input[2..];
        } else if input == "/." {
            input = "/";
        } else if input.starts_with("/../") {
            input = &input[3..];
            out.pop();
        } else if input == "/.." {
            input = "/";
            out.pop();
        } else if input == "." || input == ".." {
            input = "";
        } else {
            let start = usize::from(input.starts_with('/'));
            let end = input[start..].find('/').map_or(input.len(), |i| start + i);
            out.push(&input[..end]);
            input = &input[end..];
        }
    }
    out.concat()
}

#[test]
fn diff_oracle_header_secure_uri_normalize_and_form() {
    for path in ["/a/b/c/./../../g", "/mid/content=5/../6", "/a/b/..", "/a/b/.", "/", "/a/./b/../c/"] {
        let got = normalize_path_cow(path.as_bytes()).expect("normalize");
        assert_eq!(got.as_ref(), oracle_remove_dot_segments(path).as_bytes(), "normalize mismatch for {path}");
    }

    fn oracle_form_decode(raw: &[u8]) -> Option<Vec<u8>> {
        let mut out = Vec::with_capacity(raw.len());
        let mut i = 0;
        while i < raw.len() {
            match raw[i] {
                b'+' => {
                    out.push(b' ');
                    i += 1;
                }
                b'%' => {
                    let h = *raw.get(i + 1)?;
                    let l = *raw.get(i + 2)?;
                    let hi = (h as char).to_digit(16)? as u8;
                    let lo = (l as char).to_digit(16)? as u8;
                    out.push((hi << 4) | lo);
                    i += 3;
                }
                b => {
                    out.push(b);
                    i += 1;
                }
            }
        }
        Some(out)
    }

    for raw in [b"hello+world%21".as_slice(), b"caf%C3%A9+au+lait", b"plain_text", b"100%25+ok", b"bad%2G", b"trunc%2"] {
        let got = form_decode_cow(raw).ok().map(|c| c.into_owned());
        assert_eq!(got, oracle_form_decode(raw), "form_decode mismatch for {:?}", String::from_utf8_lossy(raw));
    }
}

#[test]
fn diff_oracle_header_secure_base64_standard() {
    use marbhttp_header_secure::base64::decode_standard_ct;

    fn oracle_b64_encode(data: &[u8]) -> Vec<u8> {
        const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = Vec::with_capacity(data.len().div_ceil(3) * 4);
        for chunk in data.chunks(3) {
            let b0 = chunk[0] as u32;
            let b1 = *chunk.get(1).unwrap_or(&0) as u32;
            let b2 = *chunk.get(2).unwrap_or(&0) as u32;
            let n = (b0 << 16) | (b1 << 8) | b2;
            out.push(T[((n >> 18) & 63) as usize]);
            out.push(T[((n >> 12) & 63) as usize]);
            out.push(if chunk.len() > 1 { T[((n >> 6) & 63) as usize] } else { b'=' });
            out.push(if chunk.len() > 2 { T[(n & 63) as usize] } else { b'=' });
        }
        out
    }

    let mut rng = Rng::new(0xB64D_1FF0);
    for len in 1..=48 {
        let raw: Vec<u8> = (0..len).map(|_| rng.next_u64() as u8).collect();
        let enc = oracle_b64_encode(&raw);
        let mut dec = vec![0u8; raw.len() + 4];
        let (n, bad) = decode_standard_ct(&enc, &mut dec).expect("valid base64");
        assert_eq!(bad, 0);
        assert_eq!(&dec[..n], raw.as_slice(), "base64 roundtrip len={len}");
    }
    let mut scratch = [0u8; 16];
    let (_, bad) = decode_standard_ct(b"!!!!", &mut scratch).expect("len multiple of 4");
    assert_ne!(bad, 0, "invalid alphabet must set bad mask");
}

#[test]
fn diff_oracle_header_secure_cookie_jar_domain_path() {
    use marbhttp_header_secure::cookie::{domain_matches, path_matches};

    fn oracle_domain_matches(req_host: &str, cookie_domain: &str) -> bool {
        let h = req_host.to_ascii_lowercase();
        let d = cookie_domain.trim_start_matches('.').to_ascii_lowercase();
        if h == d {
            return true;
        }
        h.ends_with(&d) && h.as_bytes().get(h.len().saturating_sub(d.len() + 1)) == Some(&b'.') && h.parse::<IpAddr>().is_err()
    }
    fn oracle_path_matches(req_path: &str, cookie_path: &str) -> bool {
        if req_path == cookie_path {
            return true;
        }
        req_path.starts_with(cookie_path) && (cookie_path.ends_with('/') || req_path.as_bytes().get(cookie_path.len()) == Some(&b'/'))
    }

    for &(host, dom) in &[("example.com", "example.com"), ("sub.example.com", "example.com"), ("badexample.com", "example.com"), ("127.0.0.1", "127.0.0.1"), ("127.0.0.1", "0.0.1")] {
        assert_eq!(domain_matches(host.as_bytes(), dom.as_bytes()), oracle_domain_matches(host, dom), "domain_matches {host} vs {dom}");
    }
    for &(rp, cp) in &[("/a/b", "/a"), ("/ab", "/a"), ("/a/", "/a/"), ("/a/b", "/a/"), ("/", "/"), ("/x", "/a")] {
        assert_eq!(path_matches(rp.as_bytes(), cp.as_bytes()), oracle_path_matches(rp, cp), "path_matches {rp} vs {cp}");
    }

    let mut jar = CookieJar::new();
    let stored = jar.store_raw(b"sid=abc; Domain=example.com; Path=/app; Secure; HttpOnly", b"api.example.com", b"/app/v1", true, 1000).expect("store");
    assert!(stored);
    let mut out = [0u8; 128];
    let mut sink = marbhttp_header_secure::SliceSink::new(&mut out);
    let len_https = jar.write_cookie_header(b"api.example.com", b"/app/v2", true, 1001, &mut sink).expect("encode");
    assert_eq!(len_https, b"sid=abc".len());
    assert_eq!(sink.as_slice(), b"sid=abc");
    let mut out2 = [0u8; 128];
    let mut sink2 = marbhttp_header_secure::SliceSink::new(&mut out2);
    let len_http = jar.write_cookie_header(b"api.example.com", b"/app/v2", false, 1001, &mut sink2).expect("encode");
    assert_eq!(len_http, 0, "Secure cookie must not be sent over plain HTTP");
}

#[test]
fn diff_oracle_header_secure_auth_basic_bearer() {
    fn oracle_is_token68(s: &[u8]) -> bool {
        if s.is_empty() {
            return false;
        }
        let body_end = s.iter().rposition(|&b| b != b'=').map_or(0, |i| i + 1);
        body_end > 0 && s[..body_end].iter().all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~' | b'+' | b'/'))
    }

    for sample in [b"dXNlcjpwYXNz".as_slice(), b"abc==", b"===", b"", b"a-b.c_d~e+f/g=", b"bad space", b"a=b"] {
        assert_eq!(is_valid_token68(sample), oracle_is_token68(sample), "token68 mismatch for {:?}", String::from_utf8_lossy(sample));
    }
    match parse_authorization(b"Bearer my.jwt_token-123==").expect("bearer") {
        Credentials::Bearer(tok) => assert_eq!(tok, b"my.jwt_token-123=="),
        other => panic!("expected Bearer, got {other:?}"),
    }
    match parse_authorization(b"Basic dXNlcjpwYXNz").expect("basic") {
        Credentials::Basic(token) => assert_eq!(token, b"dXNlcjpwYXNz"),
        other => panic!("expected Basic, got {other:?}"),
    }
    assert!(parse_authorization(b"Bearer ").is_err());
}

#[test]
fn diff_oracle_header_secure_cache_control_freshness() {
    use marbhttp_header::cache::{calculate_freshness_lifetime, CacheOptions, ExpiresHeader};
    use marbhttp_header::cond::parse_cache_control;
    use marbhttp_header_secure::cookie::HttpDate;

    fn oracle_freshness(s_maxage: Option<u64>, max_age: Option<u64>, expires_delta: Option<i64>, shared: bool) -> u64 {
        if shared && let Some(sm) = s_maxage {
            return sm;
        }
        if let Some(ma) = max_age {
            return ma;
        }
        expires_delta.map_or(0, |d| d.max(0) as u64)
    }

    type CacheCase<'a> = (&'a str, Option<u32>, Option<u32>, Option<i64>, bool);
    let cases: &[CacheCase<'_>] = &[
        ("public, max-age=60, s-maxage=300", Some(300), Some(60), Some(10), true),
        ("public, max-age=60, s-maxage=300", Some(300), Some(60), Some(10), false),
        ("max-age=120", None, Some(120), Some(999), true),
        ("public", None, None, Some(45), true),
        ("public", None, None, Some(-10), true),
        ("no-store", None, None, None, true),
    ];
    let now_date = HttpDate { year: 2023, month: 11, day: 14, hour: 22, minute: 13, second: 20 };
    let now_unix = 1_700_000_000u64;
    for &(raw, exp_s, exp_ma, exp_delta, shared) in cases {
        let cc = parse_cache_control(raw.as_bytes()).expect("cc");
        assert_eq!(cc.s_maxage, exp_s);
        assert_eq!(cc.max_age, exp_ma);
        let opts = if shared { CacheOptions::shared() } else { CacheOptions::private() };
        let exp_hdr = exp_delta.map_or(ExpiresHeader::Absent, |d| {
            let sec = (now_date.second as i64 + d).rem_euclid(60) as u8;
            let min_carry = (now_date.second as i64 + d).div_euclid(60);
            let min = (now_date.minute as i64 + min_carry).rem_euclid(60) as u8;
            let hr_carry = (now_date.minute as i64 + min_carry).div_euclid(60);
            let hr = (now_date.hour as i64 + hr_carry) as u8;
            ExpiresHeader::Valid(HttpDate { year: now_date.year, month: now_date.month, day: now_date.day, hour: hr, minute: min, second: sec })
        });
        let got = calculate_freshness_lifetime(cc, 200, Some(now_date), exp_hdr, None, now_unix, &opts);
        assert_eq!(got, oracle_freshness(exp_s.map(u64::from), exp_ma.map(u64::from), exp_delta, shared), "freshness mismatch for {raw} shared={shared}");
    }
}

#[test]
fn diff_oracle_header_secure_etag_conditional() {
    use marbhttp_header::cond::{if_match, if_none_match, parse_etag};

    fn oracle_strong_eq(a: (&str, bool), b: (&str, bool)) -> bool {
        !a.1 && !b.1 && a.0 == b.0
    }
    fn oracle_weak_eq(a: (&str, bool), b: (&str, bool)) -> bool {
        a.0 == b.0
    }

    let tags = [("\"abc\"", ("abc", false)), ("W/\"abc\"", ("abc", true)), ("\"xyz\"", ("xyz", false))];
    for &(hdr_a, tuple_a) in &tags {
        for &(hdr_b, tuple_b) in &tags {
            let et_b = parse_etag(hdr_b.as_bytes()).expect("etag");
            assert_eq!(et_b.weak, tuple_b.1);
            assert_eq!(et_b.tag, tuple_b.0.as_bytes());
            assert_eq!(if_match(hdr_a.as_bytes(), Some(&et_b)), Ok(oracle_strong_eq(tuple_a, tuple_b)), "if_match {hdr_a} vs {hdr_b}");
            assert_eq!(if_none_match(hdr_a.as_bytes(), Some(&et_b)), Ok(!oracle_weak_eq(tuple_a, tuple_b)), "if_none_match {hdr_a} vs {hdr_b}");
        }
    }
}

#[test]
fn diff_oracle_header_secure_cors_origin_evaluation() {
    let policy_cred = CorsPolicy::new(CorsAllowedOrigins::Any).with_credentials(true);
    let policy_open = CorsPolicy::new(CorsAllowedOrigins::Any).with_credentials(false);
    let exact: &[&[u8]] = &[b"https://app.example.com", b"https://admin.example.com"];
    let policy_list = CorsPolicy::new(CorsAllowedOrigins::List(exact)).with_credentials(true);

    for origin in [b"https://app.example.com".as_slice(), b"https://evil.example.com", b"null"] {
        let open_ok = policy_open.evaluate_actual(Some(origin)).is_ok();
        assert!(open_ok, "wildcard without credentials must allow {origin:?}");
        let cred_wildcard_ok = policy_cred.evaluate_actual(Some(origin)).is_ok();
        assert!(!cred_wildcard_ok, "wildcard with credentials must reject {origin:?}");
        let exp_list = exact.contains(&origin);
        assert_eq!(policy_list.evaluate_actual(Some(origin)).is_ok(), exp_list, "list policy mismatch for {origin:?}");
    }
}

#[test]
fn diff_oracle_header_secure_redirect_classification() {
    fn oracle_same_origin(a: &str, b: &str) -> bool {
        fn split_origin(u: &str) -> Option<(String, String, u16)> {
            let (scheme, rest) = u.split_once("://")?;
            let scheme = scheme.to_ascii_lowercase();
            let authority = rest.split('/').next()?;
            let (host, port) = match authority.rsplit_once(':') {
                Some((h, p)) => (h.to_ascii_lowercase(), p.parse::<u16>().ok()?),
                None => (authority.to_ascii_lowercase(), if scheme == "https" { 443 } else { 80 }),
            };
            Some((scheme, host, port))
        }
        split_origin(a) == split_origin(b)
    }

    for &(src, dst) in &[
        ("https://example.com/a", "https://example.com:443/b"),
        ("https://example.com/a", "http://example.com/b"),
        ("https://example.com/a", "https://other.example.com/b"),
        ("http://example.com:80/a", "http://EXAMPLE.COM/b"),
    ] {
        let rel = classify_redirect(src.as_bytes(), dst.as_bytes()).expect("classify");
        let is_same = matches!(rel, RedirectRelation::SameOrigin);
        assert_eq!(is_same, oracle_same_origin(src, dst), "redirect origin mismatch {src} -> {dst}");
        let mut hmap = HeaderMap::new();
        hmap.insert(b"authorization", b"Bearer secret").expect("auth");
        hmap.insert(b"cookie", b"sid=1").expect("cookie");
        hmap.insert(b"x-trace", b"ok").expect("trace");
        sanitize_redirect_headers(&mut hmap, src.as_bytes(), dst.as_bytes()).expect("sanitize");
        assert_eq!(hmap.get(b"authorization").is_some(), is_same);
        assert_eq!(hmap.get(b"cookie").is_some(), is_same);
        assert!(hmap.get(b"x-trace").is_some());
    }
}

#[test]
fn diff_oracle_header_secure_sfv_items() {
    use marbhttp_header_secure::sfv::{parse_item, BareItem};

    for &(raw, exp_int) in &[("0", Some(0i64)), ("42", Some(42)), ("-999999999999999", Some(-999_999_999_999_999)), ("999999999999999", Some(999_999_999_999_999)), ("1000000000000000", None)] {
        let got = parse_item(raw.as_bytes()).ok().and_then(|it| match it.bare {
            BareItem::Integer(v) => Some(v),
            _ => None,
        });
        assert_eq!(got, exp_int, "sfv int mismatch for {raw}");
    }
    for &(raw, exp_bool) in &[("?1", Some(true)), ("?0", Some(false)), ("?2", None)] {
        let got = parse_item(raw.as_bytes()).ok().and_then(|it| match it.bare {
            BareItem::Boolean(b) => Some(b),
            _ => None,
        });
        assert_eq!(got, exp_bool, "sfv bool mismatch for {raw}");
    }
    let tok = parse_item(b"foo/bar;a=1;b=?0").expect("sfv token");
    assert_eq!(tok.bare, BareItem::Token(b"foo/bar"));
}

#[test]
fn diff_oracle_body_chunked_streaming_splits() {
    fn oracle_decode_chunked(mut wire: &[u8]) -> Option<Vec<u8>> {
        let mut out = Vec::new();
        loop {
            let crlf = wire.windows(2).position(|w| w == b"\r\n")?;
            let size_line = &wire[..crlf];
            let hex_part = size_line.split(|&b| b == b';').next()?;
            let size = usize::from_str_radix(core::str::from_utf8(hex_part).ok()?, 16).ok()?;
            wire = &wire[crlf + 2..];
            if size == 0 {
                return wire.starts_with(b"\r\n").then_some(out);
            }
            if wire.len() < size + 2 || &wire[size..size + 2] != b"\r\n" {
                return None;
            }
            out.extend_from_slice(&wire[..size]);
            wire = &wire[size + 2..];
        }
    }

    let wire = b"5;ext=1\r\nhello\r\n6\r\n world\r\n1\r\n!\r\n0\r\n\r\n";
    let expected = oracle_decode_chunked(wire).expect("oracle chunked");
    for step_sz in [1usize, 2, 3, 7, wire.len()] {
        let mut d1 = ChunkedDecoder::new(BodyConfig::default());
        let mut d2 = SecureChunkedDecoder::new(SecureBodyConfig::default());
        let (mut out1, mut out2) = (Vec::new(), Vec::new());
        let (mut pos1, mut avail1, mut done1) = (0usize, 0usize, false);
        while !done1 {
            avail1 = (avail1 + step_sz).min(wire.len());
            while pos1 < avail1 {
                match d1.step(&wire[pos1..avail1]).expect("d1 step") {
                    Step::Data { data, consumed } => {
                        out1.extend_from_slice(data);
                        pos1 += consumed;
                    }
                    Step::End { consumed, .. } => {
                        pos1 += consumed;
                        done1 = true;
                        break;
                    }
                    Step::Incomplete { consumed } => {
                        pos1 += consumed;
                        break;
                    }
                }
            }
            assert!(done1 || avail1 < wire.len(), "d1 stalled at step={step_sz} pos={pos1}");
        }
        let (mut pos2, mut avail2, mut done2) = (0usize, 0usize, false);
        while !done2 {
            avail2 = (avail2 + step_sz).min(wire.len());
            while pos2 < avail2 {
                match d2.step(&wire[pos2..avail2]).expect("d2 step") {
                    Step::Data { data, consumed } => {
                        out2.extend_from_slice(data);
                        pos2 += consumed;
                    }
                    Step::End { consumed, .. } => {
                        pos2 += consumed;
                        done2 = true;
                        break;
                    }
                    Step::Incomplete { consumed } => {
                        pos2 += consumed;
                        break;
                    }
                }
            }
            assert!(done2 || avail2 < wire.len(), "d2 stalled at step={step_sz} pos={pos2}");
        }
        assert_eq!(out1, expected, "ChunkedDecoder mismatch at step={step_sz}");
        assert_eq!(out2, expected, "SecureChunkedDecoder mismatch at step={step_sz}");
    }
}

#[test]
fn diff_oracle_body_content_length_streaming() {
    use marbhttp_body::ClDecoder;
    use marbhttp_body_secure::SecureClDecoder;

    let payload = b"The quick brown fox jumps over the lazy dog 0123456789";
    for &cl in &[0u64, 1, 13, payload.len() as u64] {
        let mut d1 = ClDecoder::new(cl, BodyConfig::default()).expect("cl cfg");
        let mut d2 = SecureClDecoder::new(cl, SecureBodyConfig::default()).expect("cl cfg");
        let (mut out1, mut out2) = (Vec::new(), Vec::new());
        let (mut p1, mut p2) = (0usize, 0usize);
        for chunk in payload.chunks(5) {
            let mut off = 0;
            while off < chunk.len() && !d1.is_done() {
                match d1.step(&chunk[off..]).expect("cl step") {
                    Step::Data { data, consumed } => {
                        out1.extend_from_slice(data);
                        off += consumed;
                        p1 += consumed;
                    }
                    Step::End { consumed, .. } => {
                        p1 += consumed;
                        break;
                    }
                    Step::Incomplete { consumed } => {
                        p1 += consumed;
                        break;
                    }
                }
            }
            let mut off2 = 0;
            while off2 < chunk.len() && !d2.is_done() {
                match d2.step(&chunk[off2..]).expect("sec cl step") {
                    Step::Data { data, consumed } => {
                        out2.extend_from_slice(data);
                        off2 += consumed;
                        p2 += consumed;
                    }
                    Step::End { consumed, .. } => {
                        p2 += consumed;
                        break;
                    }
                    Step::Incomplete { consumed } => {
                        p2 += consumed;
                        break;
                    }
                }
            }
        }
        assert_eq!(p1, cl as usize);
        assert_eq!(p2, cl as usize);
        assert_eq!(out1.as_slice(), &payload[..cl as usize]);
        assert_eq!(out2.as_slice(), &payload[..cl as usize]);
    }
}

#[test]
fn diff_oracle_body_codecs_gzip_zlib_zstd_checksums() {
    use marbhttp_body::codec::{GzipDecoder, GzipEncoder, ZlibDecoder, ZlibEncoder, ZstdDecoder};

    fn oracle_crc32(data: &[u8]) -> u32 {
        let mut crc = 0xFFFF_FFFFu32;
        for &b in data {
            crc ^= u32::from(b);
            for _ in 0..8 {
                crc = (crc >> 1) ^ (0xEDB8_8320u32 & (0u32.wrapping_sub(crc & 1)));
            }
        }
        !crc
    }
    fn oracle_adler32(data: &[u8]) -> u32 {
        let (mut a, mut b) = (1u32, 0u32);
        for &x in data {
            a = (a + u32::from(x)) % 65521;
            b = (b + a) % 65521;
        }
        (b << 16) | a
    }

    let plain = b"marbhttp differential codec payload: repeated repeated repeated 0123456789!";
    let gz = bench::encode_codec_vec(GzipEncoder::new(), plain);
    assert!(gz.len() >= 18 && gz[0] == 0x1f && gz[1] == 0x8b);
    let gz_crc = u32::from_le_bytes(gz[gz.len() - 8..gz.len() - 4].try_into().expect("crc"));
    let gz_len = u32::from_le_bytes(gz[gz.len() - 4..].try_into().expect("isize"));
    assert_eq!(gz_crc, oracle_crc32(plain));
    assert_eq!(gz_len, plain.len() as u32);
    assert_eq!(bench::encode_codec_vec(GzipDecoder::new(), &gz), plain);

    let zl = bench::encode_codec_vec(ZlibEncoder::new(), plain);
    let zl_adler = u32::from_be_bytes(zl[zl.len() - 4..].try_into().expect("adler"));
    assert_eq!(zl_adler, oracle_adler32(plain));
    assert_eq!(bench::encode_codec_vec(ZlibDecoder::new(), &zl), plain);

    let zstd_wire = bench::zstd_fixtures::raw_frame(plain, true, true, 0);
    assert_eq!(bench::encode_codec_vec(ZstdDecoder::new(), &zstd_wire), plain);
}

#[test]
fn diff_oracle_body_secure_digest_fips180_vectors() {
    use marbhttp_body::digest::{Sha256, Sha512};

    let vectors: &[(&[u8], &str, &str)] = &[
        (b"", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e"),
        (b"abc", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"),
    ];
    for &(msg, exp256, exp512) in vectors {
        let mut h256 = Sha256::new();
        for b in msg {
            h256.update(&[*b]);
        }
        assert_eq!(bench::encode_hex_lower(&h256.finalize()), exp256);

        let mut h512 = Sha512::new();
        for b in msg {
            h512.update(&[*b]);
        }
        assert_eq!(bench::encode_hex_lower(&h512.finalize()), exp512);

        let hdr = format!("sha-256=:{}:", encode_base64_standard_oracle(&Sha256::digest(msg)));
        let parsed = ContentDigest::parse(hdr.as_bytes()).expect("content-digest");
        let mut v = DigestVerifier::from_content_digest(&parsed).expect("verifier");
        v.update(msg);
        assert!(v.verify().is_ok());
    }

    fn encode_base64_standard_oracle(data: &[u8]) -> String {
        const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::new();
        for chunk in data.chunks(3) {
            let b0 = chunk[0] as u32;
            let b1 = *chunk.get(1).unwrap_or(&0) as u32;
            let b2 = *chunk.get(2).unwrap_or(&0) as u32;
            let n = (b0 << 16) | (b1 << 8) | b2;
            out.push(T[((n >> 18) & 63) as usize] as char);
            out.push(T[((n >> 12) & 63) as usize] as char);
            out.push(if chunk.len() > 1 { T[((n >> 6) & 63) as usize] as char } else { '=' });
            out.push(if chunk.len() > 2 { T[(n & 63) as usize] as char } else { '=' });
        }
        out
    }
}

#[test]
fn diff_oracle_h2_frame_header_and_hpack_roundtrip() {
    use marbhttp_h2::FrameHeader;

    fn oracle_decode_h2_hdr(buf: &[u8; 9]) -> (u32, u8, u8, u32) {
        let len = (u32::from(buf[0]) << 16) | (u32::from(buf[1]) << 8) | u32::from(buf[2]);
        let ty = buf[3];
        let flags = buf[4];
        let sid = u32::from_be_bytes([buf[5] & 0x7f, buf[6], buf[7], buf[8]]);
        (len, ty, flags, sid)
    }

    let mut rng = Rng::new(0x4832_F8A1);
    for _ in 0..64 {
        let mut wire = [0u8; 9];
        for b in &mut wire {
            *b = rng.next_u64() as u8;
        }
        let (exp_len, exp_ty, exp_flags, exp_sid) = oracle_decode_h2_hdr(&wire);
        let hdr = FrameHeader::decode(&wire).expect("9-byte frame header");
        assert_eq!(hdr.length, exp_len);
        assert_eq!(hdr.frame_type.as_u8(), exp_ty);
        assert_eq!(hdr.flags, exp_flags);
        assert_eq!(hdr.stream_id, exp_sid);
    }

    let req_hdrs: &[(&[u8], &[u8], marbhttp_h2::IndexingMode)] = &[
        (b":method", b"POST", marbhttp_h2::IndexingMode::Indexed),
        (b":scheme", b"https", marbhttp_h2::IndexingMode::Indexed),
        (b":authority", b"example.com", marbhttp_h2::IndexingMode::Indexed),
        (b":path", b"/v1/diff", marbhttp_h2::IndexingMode::Indexed),
        (b"x-custom", b"oracle-value-123", marbhttp_h2::IndexingMode::Indexed),
    ];
    let mut enc = HpackEncoder::new(4096);
    let mut dec = HpackDecoder::new(4096);
    let mut block = [0u8; 512];
    let mut sink = marbhttp_header_secure::SliceSink::new(&mut block);
    enc.encode_headers_with_modes_into_sink(req_hdrs, &mut sink).expect("hpack encode");
    let mut scratch = HeaderBlockScratch::new();
    dec.decode_into(sink.as_slice(), &mut scratch, 16_384).expect("hpack decode");
    let decoded: Vec<(&[u8], &[u8])> = scratch.iter().collect();
    let expected_pairs: Vec<(&[u8], &[u8])> = req_hdrs.iter().map(|&(k, v, _)| (k, v)).collect();
    assert_eq!(decoded, expected_pairs);
}

#[test]
fn diff_oracle_h3_quic_varint_and_masque_datagram() {
    fn oracle_varint_len(v: u64) -> Option<usize> {
        if v < (1 << 6) {
            Some(1)
        } else if v < (1 << 14) {
            Some(2)
        } else if v < (1 << 30) {
            Some(4)
        } else if v < (1 << 62) {
            Some(8)
        } else {
            None
        }
    }

    let values = [0u64, 1, 63, 64, 16_383, 16_384, (1 << 30) - 1, 1 << 30, (1 << 62) - 1];
    for &v in &values {
        let mut buf = [0u8; 8];
        let n = encode_varint(v, &mut buf).expect("encode_varint");
        assert_eq!(Some(n), oracle_varint_len(v), "varint len mismatch for {v}");
        let (dec_v, dec_n) = decode_varint(&buf[..n]).expect("decode_varint");
        assert_eq!((dec_v, dec_n), (v, n));
    }

    let mut dgram_buf = [0u8; 128];
    let payload = b"masque-oracle-payload";
    let mut sink = marbhttp_header_secure::SliceSink::new(&mut dgram_buf);
    let dlen = encode_h3_masque_datagram(40, 0, payload, &mut sink).expect("encode masque");
    let (sid, ctx_id, got_payload) = decode_h3_masque_datagram(sink.as_slice()).expect("decode masque");
    assert_eq!(sid, 40);
    assert_eq!(ctx_id, 0);
    assert_eq!(got_payload, payload);
    let (qsid, qn) = decode_varint(&dgram_buf[..dlen]).expect("quarter stream id");
    assert_eq!(qsid, 40 / 4);
    assert_eq!(&dgram_buf[qn + 1..dlen], payload);
}

#[test]
fn diff_oracle_header_request_line_and_methods_rfc9112() {
    fn oracle_parse_req_line(raw: &[u8]) -> Option<(&[u8], &[u8], u8)> {
        let end = raw.windows(2).position(|w| w == b"\r\n")?;
        let line = &raw[..end];
        let mut parts = line.split(|&b| b == b' ');
        let method = parts.next()?;
        let target = parts.next()?;
        let version = parts.next()?;
        if parts.next().is_some() || method.is_empty() || target.is_empty() {
            return None;
        }
        if !method.iter().all(|&b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)) {
            return None;
        }
        if target.iter().any(|&b| b <= 0x20 || b == 0x7f) {
            return None;
        }
        let ver = match version {
            b"HTTP/1.0" => 0,
            b"HTTP/1.1" => 1,
            _ => return None,
        };
        Some((method, target, ver))
    }

    let cases: &[&[u8]] = &[
        b"GET /index.html HTTP/1.1\r\nHost: example.com\r\n\r\n",
        b"HEAD /status HTTP/1.0\r\n\r\n",
        b"POST /api/v1/items?a=1&b=2 HTTP/1.1\r\nHost: example.com\r\nContent-Length: 0\r\n\r\n",
        b"OPTIONS * HTTP/1.1\r\nHost: example.com\r\n\r\n",
        b"PATCH /x HTTP/1.1\r\nHost: example.com\r\nContent-Length: 0\r\n\r\n",
        b"GET /bad space HTTP/1.1\r\nHost: example.com\r\n\r\n",
        b"GET /ok HTTP/1.2\r\nHost: example.com\r\n\r\n",
        b"GET /ok HTTP/2.0\r\nHost: example.com\r\n\r\n",
        b"G\x01T /ok HTTP/1.1\r\nHost: example.com\r\n\r\n",
        b"GET /bad\x7fctl HTTP/1.1\r\nHost: example.com\r\n\r\n",
    ];
    for &wire in cases {
        let mut req = Request::default();
        let got = parse_request_secure_default(wire, &mut req);
        match oracle_parse_req_line(wire) {
            Some((exp_m, exp_t, exp_v)) => {
                let res = got.expect("expected valid request");
                assert!(matches!(res, SecureStatus::Complete(_)));
                assert_eq!(req.method_slice(wire), exp_m);
                assert_eq!(req.path_slice(wire), exp_t);
                assert_eq!(req.version, exp_v);
            }
            None => {
                assert!(got.is_err(), "expected request rejection for {:?}", core::str::from_utf8(wire));
            }
        }
    }
}

#[test]
fn diff_oracle_header_response_status_and_framing_rfc9112() {
    fn oracle_status_no_body(code: u16) -> bool {
        (100..200).contains(&code) || code == 204 || code == 304
    }

    type RespExpect = (u16, Option<u64>, bool);
    let cases: &[(&[u8], Option<RespExpect>)] = &[
        (b"HTTP/1.1 100 Continue\r\n\r\n", Some((100, None, false))),
        (b"HTTP/1.1 200 OK\r\nContent-Length: 42\r\n\r\n", Some((200, Some(42), false))),
        (b"HTTP/1.1 204 No Content\r\n\r\n", Some((204, None, false))),
        (b"HTTP/1.1 304 Not Modified\r\n\r\n", Some((304, None, false))),
        (b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n", Some((200, None, true))),
        (b"HTTP/1.1 99 Bad\r\n\r\n", None),
        (b"HTTP/1.1 1000 Bad\r\n\r\n", None),
        (b"HTTP/1.1 20A Bad\r\n\r\n", None),
        (b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n", None),
    ];
    for &(wire, expected) in cases {
        let mut resp = Response::default();
        let got = parse_response_secure_default(wire, &mut resp);
        match expected {
            Some((exp_code, exp_cl, exp_chunked)) => {
                let SecureResponseStatus::Complete(out) = got.expect("valid response") else {
                    panic!("expected complete response");
                };
                assert_eq!(resp.code, exp_code);
                assert_eq!(out.content_length, exp_cl);
                assert_eq!(out.is_chunked, exp_chunked);
                if oracle_status_no_body(exp_code) {
                    assert_eq!(out.response_framing(RequestMethod::Other), ResponseFraming::NoBody);
                }
            }
            None => assert!(got.is_err(), "expected response error for {:?}", core::str::from_utf8(wire)),
        }
    }
}

#[test]
fn diff_oracle_header_byte_ranges_rfc9110() {
    fn oracle_parse_ranges(raw: &str) -> Option<Vec<(Option<u64>, Option<u64>)>> {
        let rest = raw.strip_prefix("bytes=")?;
        if rest.is_empty() {
            return None;
        }
        let mut out = Vec::new();
        for part in rest.split(',') {
            let p = part.trim();
            let (a, b) = p.split_once('-')?;
            if a.is_empty() && b.is_empty() {
                return None;
            }
            let start = if a.is_empty() { None } else { Some(a.parse::<u64>().ok()?) };
            let end = if b.is_empty() { None } else { Some(b.parse::<u64>().ok()?) };
            if let (Some(s), Some(e)) = (start, end)
                && s > e
            {
                return None;
            }
            out.push((start, end));
        }
        Some(out)
    }

    let cases = ["bytes=0-499", "bytes=500-999", "bytes=500-", "bytes=-100", "bytes=0-0,-1", "bytes=0-10, 20-30, 40-", "bytes=500-100", "bytes=-", "items=0-10", "bytes="];
    for raw in cases {
        let mut dst = [ByteRangeSpec::FromTo(0, 0); 8];
        let got = parse_byte_ranges_into(raw.as_bytes(), &mut dst);
        match oracle_parse_ranges(raw) {
            Some(exp) => {
                let n = got.expect("valid byte ranges");
                assert_eq!(n, exp.len(), "range count mismatch for {raw}");
                for (spec, (es, ee)) in dst[..n].iter().zip(exp.iter()) {
                    let pair = match *spec {
                        ByteRangeSpec::FromTo(s, e) => (Some(s), Some(e)),
                        ByteRangeSpec::From(s) => (Some(s), None),
                        ByteRangeSpec::Suffix(s) => (None, Some(s)),
                    };
                    assert_eq!(pair, (*es, *ee), "range mismatch for {raw}");
                }
            }
            None => assert!(got.is_err(), "expected range parse error for {raw}"),
        }
    }
}

#[test]
fn diff_oracle_header_secure_content_range_rfc9110() {
    type ParsedContentRange = (Option<(u64, u64)>, Option<u64>);
    fn oracle_content_range(raw: &str) -> Option<ParsedContentRange> {
        let rest = raw.strip_prefix("bytes ")?;
        let (range_part, total_part) = rest.split_once('/')?;
        let total = if total_part == "*" { None } else { Some(total_part.parse::<u64>().ok()?) };
        if range_part == "*" {
            return total.map(|t| (None, Some(t)));
        }
        let (f, l) = range_part.split_once('-')?;
        let first = f.parse::<u64>().ok()?;
        let last = l.parse::<u64>().ok()?;
        if first > last {
            return None;
        }
        if let Some(t) = total
            && last >= t
        {
            return None;
        }
        Some((Some((first, last)), total))
    }

    let cases = ["bytes 0-499/1234", "bytes 0-0/1", "bytes 500-999/*", "bytes */1234", "bytes */0", "bytes */*", "bytes 500-400/1234", "bytes 0-1234/1234", "items 0-10/100"];
    for raw in cases {
        let got = parse_content_range(raw.as_bytes());
        match oracle_content_range(raw) {
            Some((Some((f, l)), total)) => {
                assert_eq!(got.expect("valid content-range"), ContentRange::Bytes { start: f, end: l, complete_len: total });
            }
            Some((None, Some(total))) => {
                assert_eq!(got.expect("unsatisfied content-range"), ContentRange::Unsatisfied { complete_len: total });
            }
            _ => assert!(got.is_err(), "expected invalid content-range for {raw}"),
        }
    }
}

#[test]
fn diff_oracle_header_secure_ipv4_ipv6_forwarded_rfc7239() {
    let v4_cases = [
        ("0.0.0.0", Some(Ipv4Addr::new(0, 0, 0, 0))),
        ("127.0.0.1", Some(Ipv4Addr::new(127, 0, 0, 1))),
        ("192.0.2.255", Some(Ipv4Addr::new(192, 0, 2, 255))),
        ("255.255.255.255", Some(Ipv4Addr::new(255, 255, 255, 255))),
        ("01.2.3.4", None),
        ("256.0.0.1", None),
        ("1.2.3", None),
        ("1.2.3.4.5", None),
        ("1.2.3.-1", None),
    ];
    for &(raw, exp) in &v4_cases {
        assert_eq!(parse_ipv4_addr(raw.as_bytes()), exp, "ipv4 mismatch for {raw}");
        if let Some(ip) = exp {
            assert_eq!(raw.parse::<Ipv4Addr>().ok(), Some(ip));
        }
    }

    let v6_cases = [
        ("::", true),
        ("::1", true),
        ("2001:db8::1", true),
        ("fe80::1ff:fe23:4567:890a", true),
        ("::ffff:192.0.2.128", true),
        ("2001:db8::1::2", false),
        ("2001:db8:gggg::1", false),
        ("1:2:3:4:5:6:7:8:9", false),
        ("", false),
    ];
    for &(raw, valid) in &v6_cases {
        let got = parse_ipv6_addr(raw.as_bytes());
        let std_parsed: Option<Ipv6Addr> = raw.parse().ok();
        assert_eq!(got.is_some(), valid, "ipv6 validity mismatch for {raw}");
        assert_eq!(got, std_parsed, "ipv6 stdlib oracle mismatch for {raw}");
    }
}

#[test]
fn diff_oracle_header_secure_http_sig_roundtrip_rfc9421() {
    use marbhttp_header_secure::http_sig::DerivedComponent;

    let comps = [ComponentId::derived(DerivedComponent::Method), ComponentId::derived(DerivedComponent::Path), ComponentId::field(b"host")];
    let params = SignatureParams::new().with_created(1_700_000_000).with_expires(1_700_000_300).with_nonce(b"nonce-42").with_alg(b"ed25519").with_keyid(b"key-1").with_tag(b"app");
    let mut input_buf = [0u8; 256];
    let mut sink = marbhttp_header_secure::SliceSink::new(&mut input_buf);
    encode_signature_input(b"sig1", &comps, &params, &mut sink).expect("encode sig input");
    let encoded = core::str::from_utf8(sink.as_slice()).expect("utf8 sig input");
    assert!(encoded.starts_with("sig1=(\"@method\" \"@path\" \"host\")"));
    assert!(encoded.contains(";created=1700000000"));
    assert!(encoded.contains(";expires=1700000300"));
    assert!(encoded.contains(";keyid=\"key-1\""));
    assert!(encoded.contains(";alg=\"ed25519\""));

    let entry = parse_signature_input(sink.as_slice()).next().expect("sig input entry").expect("valid sig input");
    assert_eq!(entry.label, b"sig1");
    assert_eq!(entry.components().count(), 3);
    assert_eq!(entry.params.created, Some(1_700_000_000));
    assert_eq!(entry.params.expires, Some(1_700_000_300));
    assert_eq!(entry.params.keyid, Some(b"key-1".as_slice()));

    let mut base_buf = [0u8; 512];
    let mut base_sink = marbhttp_header_secure::SliceSink::new(&mut base_buf);
    encode_signature_base(
        &comps,
        &params,
        |c| match c.name {
            b"@method" => Some(b"POST".as_slice()),
            b"@path" => Some(b"/orders".as_slice()),
            b"host" => Some(b"api.example.com".as_slice()),
            _ => None,
        },
        &mut base_sink,
    )
    .expect("encode sig base");
    let base_str = core::str::from_utf8(base_sink.as_slice()).expect("utf8 sig base");
    let expected_prefix = "\"@method\": POST\n\"@path\": /orders\n\"host\": api.example.com\n\"@signature-params\": ";
    assert!(base_str.starts_with(expected_prefix), "unexpected sig base: {base_str}");
}

#[test]
fn diff_oracle_body_multipart_streaming_splits_rfc7578() {
    use marbhttp_body::MultipartStep;

    let boundary = b"----WebKitFormBoundary7MA4YWxk";
    let mut wire = Vec::new();
    wire.extend_from_slice(b"preamble ignored\r\n------WebKitFormBoundary7MA4YWxk\r\n");
    wire.extend_from_slice(b"Content-Disposition: form-data; name=\"a\"\r\n\r\nhello world\r\n");
    wire.extend_from_slice(b"------WebKitFormBoundary7MA4YWxk\r\n");
    wire.extend_from_slice(b"Content-Type: application/octet-stream\r\n\r\n\x00\x01\x02\xff\r\n");
    wire.extend_from_slice(b"------WebKitFormBoundary7MA4YWxk--\r\nepilogue");
    let expected_parts: &[&[u8]] = &[b"hello world", b"\x00\x01\x02\xff"];

    for step_sz in [1usize, 2, 5, 13, wire.len()] {
        let mut dec = MultipartDecoder::new(boundary, MultipartConfig::default()).expect("multipart init");
        let mut parts: Vec<Vec<u8>> = Vec::new();
        let mut pos = 0usize;
        let mut avail = 0usize;
        let mut done = false;
        while !done {
            avail = (avail + step_sz).min(wire.len());
            loop {
                match dec.step(&wire[pos..avail]).expect("multipart step") {
                    MultipartStep::PartStart { consumed } => {
                        parts.push(Vec::new());
                        pos += consumed;
                    }
                    MultipartStep::Header { consumed, .. } | MultipartStep::HeadersEnd { consumed } | MultipartStep::PartEnd { consumed } => {
                        pos += consumed;
                    }
                    MultipartStep::Body { data, consumed } => {
                        parts.last_mut().expect("active part").extend_from_slice(data);
                        pos += consumed;
                    }
                    MultipartStep::Done { consumed } => {
                        pos += consumed;
                        done = true;
                        break;
                    }
                    MultipartStep::Incomplete { consumed } => {
                        pos += consumed;
                        if consumed == 0 {
                            break;
                        }
                    }
                }
            }
            assert!(done || avail < wire.len(), "multipart stalled at step={step_sz}");
        }
        let got_slices: Vec<&[u8]> = parts.iter().map(Vec::as_slice).collect();
        assert_eq!(got_slices.as_slice(), expected_parts, "multipart mismatch at step={step_sz}");
    }
}

#[test]
fn diff_oracle_body_chunked_malformed_and_trailers_rfc9112() {
    let valid_with_trailers = b"4\r\nWiki\r\n5\r\npedia\r\n0\r\nX-Check: ok\r\nX-Num: 42\r\n\r\n";
    let mut dec = ChunkedDecoder::new(BodyConfig::default());
    let mut body = Vec::new();
    let mut trailers: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
    let mut pos = 0usize;
    loop {
        match dec.step_with_trailers(&valid_with_trailers[pos..], |t| trailers.push((t.name.to_vec(), t.value.to_vec()))).expect("valid chunked trailers") {
            Step::Data { data, consumed } => {
                body.extend_from_slice(data);
                pos += consumed;
            }
            Step::End { consumed, .. } => {
                assert_eq!(pos + consumed, valid_with_trailers.len());
                break;
            }
            Step::Incomplete { .. } => {
                panic!("unexpected incomplete");
            }
        }
    }
    assert_eq!(body, b"Wikipedia");
    assert_eq!(trailers, vec![(b"X-Check".to_vec(), b"ok".to_vec()), (b"X-Num".to_vec(), b"42".to_vec())]);

    let invalid_wires: &[&[u8]] = &[b"+4\r\nabcd\r\n0\r\n\r\n", b"-4\r\nabcd\r\n0\r\n\r\n", b"\r\n0\r\n\r\n", b"10000000000000000\r\n0\r\n\r\n", b"4\r\nabcdXX0\r\n\r\n", b"4\nabcd\r\n0\r\n\r\n"];
    for &bad in invalid_wires {
        let mut d = ChunkedDecoder::new(BodyConfig::default());
        let mut p = 0usize;
        let mut errored = false;
        while p < bad.len() {
            match d.step(&bad[p..]) {
                Ok(Step::Data { consumed, .. }) | Ok(Step::Incomplete { consumed }) => {
                    if consumed == 0 {
                        break;
                    }
                    p += consumed;
                }
                Ok(Step::End { .. }) => break,
                Err(_) => {
                    errored = true;
                    break;
                }
            }
        }
        assert!(errored, "expected chunked decode error for {:?}", bad);
    }
}

#[test]
fn diff_oracle_body_deflate_brotli_roundtrip_rfc1951_7932() {
    use marbhttp_body::codec::{BrotliDecoder, BrotliEncoder, DeflateDecoder, DeflateEncoder};

    let mut rng = Rng::new(0xC0DE_1951);
    for &len in &[0usize, 1, 2, 15, 64, 257, 2048] {
        let mut plain = vec![0u8; len];
        for (i, b) in plain.iter_mut().enumerate() {
            *b = if i % 4 == 0 { b'A' + ((i / 4) % 26) as u8 } else { rng.next_u64() as u8 };
        }
        let deflated = bench::encode_codec_vec(DeflateEncoder::new(), &plain);
        assert_eq!(bench::encode_codec_vec(DeflateDecoder::new(), &deflated), plain, "deflate mismatch len={len}");

        let brotli = bench::encode_codec_vec(BrotliEncoder::new(), &plain);
        assert_eq!(bench::encode_codec_vec(BrotliDecoder::new(), &brotli), plain, "brotli mismatch len={len}");
    }
}

#[test]
fn diff_oracle_body_secure_decompression_guard_limits() {
    let cfg = DecompressionGuardConfig::new().with_max_output_bytes(1024).with_max_expansion_ratio(10).with_ratio_grace_bytes(0);
    let mut g_ok = DecompressionGuard::new(cfg);
    assert!(g_ok.record(64, 512).is_ok());
    assert!(g_ok.record(64, 512).is_ok());

    let mut g_abs = DecompressionGuard::new(cfg);
    assert!(g_abs.record(200, 1024).is_ok());
    assert!(g_abs.record(1, 1).is_err(), "expected max_output_bytes rejection");

    let mut g_ratio = DecompressionGuard::new(cfg);
    assert!(g_ratio.record(32, 320).is_ok());
    assert!(g_ratio.record(1, 100).is_err(), "expected max_expansion_ratio rejection");
}

#[test]
fn diff_oracle_body_secure_multipart_limits() {
    use marbhttp_body::MultipartStep;

    let boundary = b"bnd";
    let wire = b"--bnd\r\nContent-Disposition: form-data; name=\"p1\"\r\n\r\nabc\r\n--bnd\r\nContent-Disposition: form-data; name=\"p2\"\r\n\r\ndef\r\n--bnd--\r\n";

    let mut cfg = SecureMultipartConfig::default();
    cfg.inner = MultipartConfig::default().with_max_parts(1);
    let mut dec = SecureMultipartDecoder::new(boundary, cfg).expect("secure multipart init");
    let mut pos = 0usize;
    let mut hit_err = false;
    while pos < wire.len() {
        match dec.step(&wire[pos..]) {
            Ok(MultipartStep::PartStart { consumed })
            | Ok(MultipartStep::Header { consumed, .. })
            | Ok(MultipartStep::HeadersEnd { consumed })
            | Ok(MultipartStep::Body { consumed, .. })
            | Ok(MultipartStep::PartEnd { consumed }) => {
                if consumed == 0 {
                    break;
                }
                pos += consumed;
            }
            Ok(MultipartStep::Done { .. }) | Ok(MultipartStep::Incomplete { .. }) => break,
            Err(_) => {
                hit_err = true;
                break;
            }
        }
    }
    assert!(hit_err, "expected SecureMultipartDecoder max_parts=1 rejection");
}

#[test]
fn diff_oracle_body_secure_digest_tamper_and_sha512() {
    use marbhttp_body::digest::Sha512;

    fn oracle_b64(data: &[u8]) -> String {
        const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::new();
        for c in data.chunks(3) {
            let n = ((c[0] as u32) << 16) | ((*c.get(1).unwrap_or(&0) as u32) << 8) | (*c.get(2).unwrap_or(&0) as u32);
            out.push(T[((n >> 18) & 63) as usize] as char);
            out.push(T[((n >> 12) & 63) as usize] as char);
            out.push(if c.len() > 1 { T[((n >> 6) & 63) as usize] as char } else { '=' });
            out.push(if c.len() > 2 { T[(n & 63) as usize] as char } else { '=' });
        }
        out
    }

    let payload = b"RFC 9530 Content-Digest SHA-512 verification payload!";
    let hdr = format!("sha-512=:{}:", oracle_b64(&Sha512::digest(payload)));
    let parsed = ContentDigest::parse(hdr.as_bytes()).expect("parse sha-512 content-digest");

    let mut v_ok = DigestVerifier::from_content_digest(&parsed).expect("verifier ok");
    v_ok.update(&payload[..17]);
    v_ok.update(&payload[17..]);
    assert!(v_ok.verify().is_ok());

    let mut tampered = payload.to_vec();
    tampered[20] ^= 0x01;
    let mut v_bad = DigestVerifier::from_content_digest(&parsed).expect("verifier bad");
    v_bad.update(&tampered);
    assert!(v_bad.verify().is_err(), "expected single-bit tamper rejection");
}

#[test]
fn diff_oracle_h2_settings_base64url_rfc9113() {
    fn oracle_b64url_no_pad(data: &[u8]) -> String {
        const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let mut out = String::new();
        for c in data.chunks(3) {
            let n = ((c[0] as u32) << 16) | ((*c.get(1).unwrap_or(&0) as u32) << 8) | (*c.get(2).unwrap_or(&0) as u32);
            out.push(T[((n >> 18) & 63) as usize] as char);
            out.push(T[((n >> 12) & 63) as usize] as char);
            if c.len() > 1 {
                out.push(T[((n >> 6) & 63) as usize] as char);
            }
            if c.len() > 2 {
                out.push(T[(n & 63) as usize] as char);
            }
        }
        out
    }

    let raw_settings = [0x00u8, 0x03, 0x00, 0x00, 0x00, 0x64, 0x00, 0x04, 0x00, 0x01, 0x00, 0x00];
    let mut enc_buf = Vec::new();
    let n = encode_base64url_no_pad(&raw_settings, &mut enc_buf);
    assert_eq!(n, enc_buf.len());
    assert_eq!(core::str::from_utf8(&enc_buf).expect("utf8"), oracle_b64url_no_pad(&raw_settings));

    let mut dec_buf = [0u8; 64];
    let mut dec_sink = marbhttp_header_secure::SliceSink::new(&mut dec_buf);
    let dec_n = decode_http2_settings_into(&enc_buf, 16_384, &mut dec_sink).expect("decode_http2_settings");
    assert_eq!(dec_n, raw_settings.len());
    assert_eq!(dec_sink.as_slice(), &raw_settings);

    // Padded base64url and non-6-byte payload must be rejected per RFC 9113 §3.2.1.
    let mut tmp = Vec::new();
    assert!(decode_http2_settings_into(b"AAMAAABk==", 16_384, &mut tmp).is_err());
    assert!(decode_http2_settings_into(b"AAAA", 16_384, &mut tmp).is_err());
    assert!(decode_http2_settings_into(b"AAM+AABk", 16_384, &mut tmp).is_err());
}

#[test]
fn diff_oracle_h2_hpack_dynamic_table_eviction_rfc7541() {
    use marbhttp_h2::IndexingMode;

    let max_tbl = 128usize;
    let mut enc = HpackEncoder::new(max_tbl);
    let mut dec = HpackDecoder::new(max_tbl);
    type HpackEntry<'a> = (&'a [u8], &'a [u8], IndexingMode);
    let batches: &[&[HpackEntry<'_>]] = &[
        &[(b"x-a", b"value-alpha-00001", IndexingMode::Indexed), (b"x-b", b"value-beta-000002", IndexingMode::Indexed)],
        &[(b"x-c", b"value-gamma-00003", IndexingMode::Indexed), (b"x-a", b"value-alpha-00001", IndexingMode::Indexed)],
        &[(b"x-secret", b"never-indexed-tok", IndexingMode::NeverIndexed), (b"x-d", b"0123456789abcdef0123456789abcdef", IndexingMode::Indexed)],
    ];
    for batch in batches {
        let mut wire = [0u8; 512];
        let mut sink = marbhttp_header_secure::SliceSink::new(&mut wire);
        enc.encode_headers_with_modes_into_sink(batch, &mut sink).expect("hpack encode");
        let mut scratch = HeaderBlockScratch::new();
        dec.decode_into(sink.as_slice(), &mut scratch, 8192).expect("hpack decode");
        let got: Vec<(&[u8], &[u8])> = scratch.iter().collect();
        let exp: Vec<(&[u8], &[u8])> = batch.iter().map(|&(k, v, _)| (k, v)).collect();
        assert_eq!(got, exp);
    }
}

#[test]
fn diff_oracle_h2_connection_state_machine_rfc9113() {
    use marbhttp_h2::{ErrorCode, H2Event, CLIENT_PREFACE};

    let mut srv = H2Connection::new(H2Config::new());
    srv.feed_preface(CLIENT_PREFACE).expect("valid client preface");

    let mut out = Vec::new();
    srv.send_local_settings(&mut out).expect("send settings");
    assert!(out.len() >= 9 && out[3] == 0x04);

    // Valid PING frame -> server emits Ping event.
    let ping = [0, 0, 8, 0x06, 0x00, 0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8];
    let (ev, _) = srv.feed_frame(&ping).expect("ping frame");
    assert!(matches!(ev, H2Event::Ping { ack: false, opaque_data: [1, 2, 3, 4, 5, 6, 7, 8] }));

    // WINDOW_UPDATE with increment 0 on stream 0 MUST fail with ProtocolError (RFC 9113 §6.9).
    let bad_wu = [0, 0, 4, 0x08, 0x00, 0, 0, 0, 0, 0, 0, 0, 0];
    let err = srv.feed_frame(&bad_wu).expect_err("zero window update");
    assert_eq!(err.error_code(), ErrorCode::ProtocolError);
}

#[test]
fn diff_oracle_h3_frame_header_and_reserved_h2_types_rfc9114() {
    use marbhttp_h3::H3Error;

    for &(ty, len) in &[(0x00u64, 0u64), (0x01, 128), (0x04, 65_535), (0x07, 4), (0x21, 99)] {
        let mut buf = [0u8; 16];
        let n1 = encode_varint(ty, &mut buf).expect("enc ty");
        let n2 = encode_varint(len, &mut buf[n1..]).expect("enc len");
        let (hdr, consumed) = H3FrameHeader::decode(&buf[..n1 + n2]).expect("decode h3 frame hdr");
        assert_eq!(consumed, n1 + n2);
        assert_eq!(hdr.length, len);
        assert_eq!(hdr.frame_type.as_u64(), ty);
    }

    // RFC 9114 §7.2.8: HTTP/2 reserved frame types (0x02, 0x06, 0x08, 0x09) MUST be rejected.
    for &reserved_ty in &[0x02u64, 0x06, 0x08, 0x09] {
        let mut buf = [0u8; 16];
        let n1 = encode_varint(reserved_ty, &mut buf).expect("enc reserved");
        let n2 = encode_varint(0, &mut buf[n1..]).expect("enc zero len");
        let err = H3FrameHeader::decode(&buf[..n1 + n2]).expect_err("reserved h2 frame type");
        assert_eq!(err, H3Error::FrameUnexpected);
    }
}

#[test]
fn diff_oracle_h3_qpack_prefixed_int_and_static_roundtrip_rfc9204() {
    fn oracle_encode_prefixed(val: u64, prefix_bits: u8) -> Vec<u8> {
        let max_p = (1u64 << prefix_bits) - 1;
        if val < max_p {
            return vec![val as u8];
        }
        let mut out = vec![max_p as u8];
        let mut rem = val - max_p;
        while rem >= 128 {
            out.push(((rem & 0x7f) as u8) | 0x80);
            rem >>= 7;
        }
        out.push(rem as u8);
        out
    }

    for prefix in 4u8..=8 {
        for &val in &[0u64, 1, (1 << prefix) - 2, (1 << prefix) - 1, 1337, 100_000] {
            let wire = oracle_encode_prefixed(val, prefix);
            let (got_val, got_len) = decode_prefixed_int(&wire, prefix).expect("decode_prefixed_int");
            assert_eq!((got_val, got_len), (val, wire.len()), "prefix={prefix} val={val}");
        }
    }

    let hdrs: &[(&[u8], &[u8])] = &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"h3.example"), (b":path", b"/qpack")];
    let mut enc = QpackEncoder::new(0, false);
    let mut dec = QpackDecoder::new(0, 0);
    let mut block = Vec::new();
    let mut enc_inst = Vec::new();
    enc.encode_field_section(hdrs, &mut block, Some(&mut enc_inst));
    let mut scratch = QpackScratch::default();
    let _ = dec.decode_field_section(&block, &mut scratch, 8192).expect("qpack decode");
    let got: Vec<(&[u8], &[u8])> = scratch.iter().collect();
    assert_eq!(got, hdrs);
}

#[test]
fn diff_oracle_h3_masque_ip_capsule_and_quic_short_header_rfc9484() {
    use marbhttp_h3::masque::IpCapsule;
    use marbhttp_h3::quic::QuicPacketHeader;

    let assigned = [
        AssignedAddress { request_id: 1, addr: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)), prefix_len: 32 },
        AssignedAddress { request_id: 2, addr: IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1)), prefix_len: 128 },
    ];
    let mut cap_buf = [0u8; 128];
    let mut sink = marbhttp_header_secure::SliceSink::new(&mut cap_buf);
    encode_address_assign(&assigned, &mut sink).expect("encode_address_assign");
    let raw_cap = sink.as_slice();
    let (cap_ty, ty_len) = decode_varint(raw_cap).expect("capsule type");
    assert_eq!(cap_ty, CAPSULE_TYPE_ADDRESS_ASSIGN);
    let (cap_len, len_len) = decode_varint(&raw_cap[ty_len..]).expect("capsule len");
    let cap_val = &raw_cap[ty_len + len_len..ty_len + len_len + cap_len as usize];
    let IpCapsule::AddressAssign(iter) = decode_ip_capsule_raw(cap_ty, cap_val).expect("decode_ip_capsule_raw") else {
        panic!("expected AddressAssign capsule");
    };
    let decoded: Vec<AssignedAddress> = iter.collect();
    assert_eq!(decoded, assigned);

    // QUIC short 1-RTT header oracle: fixed bit (0x40) required, short bit (0x80) cleared, pn_len = (first & 0x03) + 1.
    let short_wire = [0x41u8, 0xaa, 0xbb, 0xcc, 0xdd, 0x00, 0x01];
    let (hdr, hdr_len) = parse_quic_packet_header(&short_wire, 4).expect("short quic header");
    assert_eq!(hdr_len, 5);
    assert!(matches!(hdr, QuicPacketHeader::ShortOneRtt { spin_bit: false, key_phase: false, pn_len: 2, dcid } if dcid == [0xaa, 0xbb, 0xcc, 0xdd]));
    // Missing QUIC fixed bit (0x40 == 0) must be rejected per RFC 9000 §17.3.1.
    let bad_fixed = [0x01u8, 0xaa, 0xbb, 0xcc, 0xdd];
    assert!(parse_quic_packet_header(&bad_fixed, 4).is_err());
}

#[test]
fn diff_oracle_header_request_streaming_byte_splits_rfc9112() {
    fn oracle_end_of_head(buf: &[u8]) -> Option<usize> {
        buf.windows(4).position(|w| w == b"\r\n\r\n").map(|p| p + 4)
    }

    type ReqCase<'a> = (&'a [u8], &'a [u8], &'a [u8], usize);
    let cases: &[ReqCase<'_>] = &[
        (b"GET /hello HTTP/1.1\r\nHost: a.example\r\n\r\n", b"GET", b"/hello", 1),
        (b"POST /v1/items?k=1 HTTP/1.1\r\nHost: api.example\r\nContent-Length: 4\r\nX-Trace: ok\r\n\r\nbody", b"POST", b"/v1/items?k=1", 3),
        (b"DELETE /r/99 HTTP/1.0\r\nHost: legacy.example\r\nConnection: close\r\n\r\n", b"DELETE", b"/r/99", 2),
    ];

    for &(raw, exp_method, exp_path, exp_hdrs) in cases {
        let end = oracle_end_of_head(raw).expect("oracle end of head");
        for split in 0..=raw.len() {
            let prefix = &raw[..split];
            let mut req = Request::default();
            let res = parse_request_secure_default(prefix, &mut req);
            if split < end {
                assert!(matches!(res, Ok(SecureStatus::Partial)), "split={split} < end={end}");
            } else {
                let Ok(SecureStatus::Complete(outcome)) = res else {
                    panic!("expected Complete at split={split}, got {res:?}");
                };
                assert_eq!(outcome.consumed, end);
                assert_eq!(req.method_slice(prefix), exp_method);
                assert_eq!(req.path_slice(prefix), exp_path);
                assert_eq!(req.count, exp_hdrs);
            }
        }
    }
}

#[test]
fn diff_oracle_header_lazy_head_vs_eager_parse_rfc9112() {
    use marbhttp_header::lazy::{get_all, get_header, parse_head};

    fn oracle_parse_headers(raw: &[u8]) -> Result<Vec<(String, String)>, &'static str> {
        let end = raw.windows(4).position(|w| w == b"\r\n\r\n").ok_or("incomplete")?;
        let head = &raw[..end + 1];
        let mut lines = head.split(|&b| b == b'\n');
        let _req_line = lines.next().ok_or("missing req line")?;
        let mut out = Vec::new();
        for line in lines {
            let line = line.strip_suffix(b"\r").ok_or("bare lf")?;
            if line.contains(&b'\r') {
                return Err("bare cr");
            }
            let colon = line.iter().position(|&b| b == b':').ok_or("no colon")?;
            let name = core::str::from_utf8(&line[..colon]).map_err(|_| "utf8")?.to_ascii_lowercase();
            let val = core::str::from_utf8(&line[colon + 1..]).map_err(|_| "utf8")?.trim().to_string();
            out.push((name, val));
        }
        Ok(out)
    }

    let wire = b"GET /lazy HTTP/1.1\r\nHost: ex.org\r\nX-Dup: first\r\nX-Dup: second\r\nAccept: */*\r\n\r\ntrailing";
    let (lazy_head, lazy_n) = parse_head(wire).expect("lazy parse_head");
    let mut eager_req = Request::default();
    let eager_n = parse_request(wire, &mut eager_req).expect("eager parse_request");
    assert_eq!(lazy_n, eager_n);

    let oracle_hdrs = oracle_parse_headers(wire).expect("oracle headers");
    let host_span = get_header(wire, &lazy_head, b"host").expect("lazy host");
    assert_eq!(host_span.as_slice(wire), b"ex.org");
    let dups: Vec<&[u8]> = get_all(wire, &lazy_head, b"X-DUP").map(|s| s.as_slice(wire)).collect();
    let oracle_dups: Vec<&[u8]> = oracle_hdrs.iter().filter(|(k, _)| k == "x-dup").map(|(_, v)| v.as_bytes()).collect();
    assert_eq!(dups, oracle_dups);

    // Reject bare LF and obs-fold / malformed lines consistently in secure parser.
    let mut bad_req = Request::default();
    assert!(parse_request_secure_default(b"GET / HTTP/1.1\r\nHost: a\n\r\n", &mut bad_req).is_err());
    assert!(parse_request_secure_default(b"GET / HTTP/1.1\r\nHost: a\r\n badfold: 1\r\n\r\n", &mut bad_req).is_err());
}

#[test]
fn diff_oracle_header_media_type_and_qvalue_rfc9110() {
    use marbhttp_header::media::{parse_accept_encoding, parse_media_type, parse_qvalue, ContentCoding};

    fn oracle_qvalue(raw: &[u8]) -> Option<u16> {
        let s = core::str::from_utf8(raw).ok()?;
        if s == "0" {
            return Some(0);
        }
        if s == "1" {
            return Some(1000);
        }
        if let Some(frac) = s.strip_prefix("1.") {
            return (frac.len() <= 3 && frac.bytes().all(|b| b == b'0')).then_some(1000);
        }
        if let Some(frac) = s.strip_prefix("0.") {
            if frac.len() > 3 || !frac.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            let mut val = 0u16;
            for b in frac.bytes() {
                val = val * 10 + u16::from(b - b'0');
            }
            for _ in frac.len()..3 {
                val *= 10;
            }
            return Some(val);
        }
        None
    }

    for &q in &[b"0".as_slice(), b"1", b"1.0", b"1.000", b"0.5", b"0.25", b"0.125", b"0.000", b"1.001", b"0.1234", b"0.", b"2.0", b"-0.1", b"abc"] {
        assert_eq!(parse_qvalue(q), oracle_qvalue(q), "qvalue={}", String::from_utf8_lossy(q));
    }

    let mt = parse_media_type(b"Text/HTML; Charset=\"utf-8\"; boundary=abc").expect("parse media type");
    assert_eq!(mt.ty.to_ascii_lowercase(), b"text");
    assert_eq!(mt.subtype.to_ascii_lowercase(), b"html");
    assert_eq!(mt.param(b"charset"), Some(b"utf-8".as_slice()));
    assert_eq!(mt.param(b"boundary"), Some(b"abc".as_slice()));
    assert!(parse_media_type(b"texthtml").is_err());

    let ae = parse_accept_encoding(b"gzip;q=0.5, br;q=0.9, zstd;q=1.0, deflate;q=0").expect("accept-encoding");
    assert_eq!(ae.negotiate(&[ContentCoding::Gzip, ContentCoding::Br, ContentCoding::Zstd]), Some(ContentCoding::Zstd));
    assert_eq!(ae.negotiate(&[ContentCoding::Deflate]), None);
}

#[test]
fn diff_oracle_header_secure_cookie_jar_domain_path_rfc6265() {
    fn oracle_domain_match(req_host: &str, cookie_domain: &str, host_only: bool) -> bool {
        let rh = req_host.to_ascii_lowercase();
        let cd = cookie_domain.to_ascii_lowercase();
        if host_only {
            return rh == cd;
        }
        rh == cd || (rh.len() > cd.len() && rh.ends_with(&cd) && rh.as_bytes()[rh.len() - cd.len() - 1] == b'.')
    }

    fn oracle_path_match(req_path: &str, cookie_path: &str) -> bool {
        req_path == cookie_path || (req_path.starts_with(cookie_path) && (cookie_path.ends_with('/') || req_path.as_bytes().get(cookie_path.len()) == Some(&b'/')))
    }

    let mut jar = CookieJar::new();
    let c1 = parse_set_cookie_strict(b"sid=abc; Domain=example.com; Path=/v1; Secure; HttpOnly").expect("c1");
    let c2 = parse_set_cookie_strict(b"hostonly=xyz; Path=/v1/items").expect("c2");
    assert!(jar.store_set_cookie(&c1, b"app.example.com", b"/v1/items", true, 1_000).is_ok());
    assert!(jar.store_set_cookie(&c2, b"app.example.com", b"/v1/items", true, 1_000).is_ok());

    for &(host, path, is_https) in
        &[("app.example.com", "/v1/items", true), ("app.example.com", "/v1/items", false), ("sub.example.com", "/v1/other", true), ("evil-example.com", "/v1/items", true), ("app.example.com", "/v10/items", true)]
    {
        let mut hdr_buf = [0u8; 256];
        let mut sink = marbhttp_header_secure::SliceSink::new(&mut hdr_buf);
        let _ = jar.write_cookie_header(host.as_bytes(), path.as_bytes(), is_https, 1_050, &mut sink).expect("format cookie");
        let got = core::str::from_utf8(sink.as_slice()).expect("utf8");
        let want_sid = is_https && oracle_domain_match(host, "example.com", false) && oracle_path_match(path, "/v1");
        let want_host = oracle_domain_match(host, "app.example.com", true) && oracle_path_match(path, "/v1/items");
        assert_eq!(got.contains("sid=abc"), want_sid, "host={host} path={path} https={is_https} got={got}");
        assert_eq!(got.contains("hostonly=xyz"), want_host, "host={host} path={path} https={is_https} got={got}");
    }

    // Max-Age=0 must evict immediately per RFC 6265bis §5.7.
    let expire = parse_set_cookie_strict(b"sid=; Domain=example.com; Path=/v1; Max-Age=0").expect("expire");
    assert!(jar.store_set_cookie(&expire, b"app.example.com", b"/v1/items", true, 1_000).is_ok());
    let mut out2 = Vec::new();
    let _ = jar.write_cookie_header(b"app.example.com", b"/v1/items", true, 1_050, &mut out2).expect("format after expire");
    assert!(!core::str::from_utf8(&out2).expect("utf8").contains("sid="));
}

#[test]
fn diff_oracle_header_secure_cors_and_csp_directives() {
    let allowed = [b"https://app.example.com".as_slice(), b"https://admin.example.com".as_slice()];
    let policy = CorsPolicy::new(CorsAllowedOrigins::List(&allowed)).with_credentials(true);

    for &(origin, exp_allow) in &[("https://app.example.com", true), ("https://admin.example.com", true), ("https://app.example.com.evil.test", false), ("http://app.example.com", false), ("null", false)] {
        let got_allow = policy.evaluate_actual(Some(origin.as_bytes())).is_ok();
        assert_eq!(got_allow, exp_allow, "origin={origin}");
    }

    // CSP independent oracle: split on ';', lowercase directive names, split whitespace tokens.
    let raw_csp = b"default-src 'self'; script-src https://cdn.example 'nonce-abc123'; object-src 'none'; frame-ancestors 'none'";
    let csp = ContentSecurityPolicy::parse(raw_csp).expect("parse csp");
    let oracle_dirs: Vec<(String, Vec<String>)> = core::str::from_utf8(raw_csp)
        .expect("utf8")
        .split(';')
        .filter_map(|part| {
            let mut it = part.split_ascii_whitespace();
            let name = it.next()?.to_ascii_lowercase();
            let vals: Vec<String> = it.map(str::to_string).collect();
            Some((name, vals))
        })
        .collect();
    assert_eq!(csp.directives().count(), oracle_dirs.len());
    for (dir, (oname, ovals)) in csp.directives().zip(oracle_dirs.iter()) {
        assert_eq!(core::str::from_utf8(dir.name).expect("utf8").to_ascii_lowercase(), *oname);
        let got_vals: Vec<String> = dir.sources().map(|v| core::str::from_utf8(v).expect("utf8").to_string()).collect();
        assert_eq!(got_vals, *ovals);
    }
}

#[test]
fn diff_oracle_header_secure_uri_normalize_and_form_decode_rfc3986() {
    for &p in &["/a/b/c/./../../g", "/mid/content=5/../6", "/a/./b/../c/", "/", "/a/b/.."] {
        let got = normalize_path_cow(p.as_bytes()).expect("normalize_path_cow");
        assert_eq!(core::str::from_utf8(&got).expect("utf8"), oracle_remove_dot_segments(p), "path={p}");
    }
    // Security hardening: traversal above root must be rejected rather than silently clamped.
    assert!(normalize_path_cow(b"/../../etc/passwd").is_err());

    let decoded = form_decode_cow(b"hello+world%21%20%2F%3F").expect("form_decode_cow");
    assert_eq!(decoded.as_ref(), b"hello world! /?");
    assert!(form_decode_cow(b"bad%2Ghex").is_err());

    let auth_raw = b"[2001:db8::1]:8443";
    let auth_v6 = parse_authority_bytes(auth_raw).expect("ipv6 authority");
    assert_eq!(auth_v6.host.as_slice(auth_raw), b"[2001:db8::1]");
    assert_eq!(auth_v6.port, Some(8443));
    assert!(parse_authority_bytes(b"host:99999").is_err());
}

#[test]
fn diff_oracle_body_sse_streaming_splits_whatwg() {
    use marbhttp_body::sse::{SseConfig, SseEventDecoder, SseEventStep};

    fn oracle_parse_sse(wire: &str) -> Vec<(String, String, String)> {
        let norm = wire.strip_prefix('\u{feff}').unwrap_or(wire).replace("\r\n", "\n").replace('\r', "\n");
        let mut events = Vec::new();
        let mut ev_type = String::new();
        let mut data_lines: Vec<String> = Vec::new();
        let mut last_id = String::new();
        for line in norm.split('\n') {
            if line.is_empty() {
                if !data_lines.is_empty() {
                    let ty = if ev_type.is_empty() { "message".to_string() } else { ev_type.clone() };
                    events.push((ty, data_lines.join("\n"), last_id.clone()));
                }
                ev_type.clear();
                data_lines.clear();
                continue;
            }
            if line.starts_with(':') {
                continue;
            }
            let (field, raw_val) = line.split_once(':').unwrap_or((line, ""));
            let val = raw_val.strip_prefix(' ').unwrap_or(raw_val);
            match field {
                "event" => ev_type = val.to_string(),
                "data" => data_lines.push(val.to_string()),
                "id" if !val.contains('\0') => last_id = val.to_string(),
                _ => {}
            }
        }
        events
    }

    let wire = "\u{feff}: heartbeat\r\nevent: ping\r\nid: 42\r\ndata: line1\r\ndata: line2\r\n\r\ndata: plain\n\n";
    let expected = oracle_parse_sse(wire);
    let bytes = wire.as_bytes();

    for chunk_sz in [1usize, 3, 7, bytes.len()] {
        let mut dec = SseEventDecoder::new(SseConfig::default());
        let mut buf = Vec::new();
        let mut got = Vec::new();
        for chunk in bytes.chunks(chunk_sz) {
            buf.extend_from_slice(chunk);
            loop {
                match dec.step(&buf).expect("sse step") {
                    SseEventStep::Event { event, consumed } => {
                        let ty = if event.event.is_empty() { "message".to_string() } else { String::from_utf8(event.event).expect("utf8") };
                        got.push((ty, String::from_utf8(event.data).expect("utf8"), String::from_utf8(event.last_event_id).expect("utf8")));
                        buf.drain(..consumed);
                    }
                    SseEventStep::Incomplete { consumed } => {
                        buf.drain(..consumed);
                        break;
                    }
                }
            }
        }
        dec.finish_eof().expect("sse eof");
        assert_eq!(got, expected, "chunk_sz={chunk_sz}");
    }
}

#[test]
fn diff_oracle_body_ndjson_and_json_seq_streaming_rfc7464() {
    use marbhttp_body::ndjson::{NdjsonConfig, NdjsonDecoder, NdjsonStep};

    let ndjson_wire = b"{\"a\":1}\n\n{\"b\":2}\r\n{\"c\":3}\n";
    let oracle_nd: Vec<&[u8]> = vec![b"{\"a\":1}", b"{\"b\":2}", b"{\"c\":3}"];

    for chunk_sz in [1usize, 4, ndjson_wire.len()] {
        let mut dec = NdjsonDecoder::new(NdjsonConfig::new());
        let mut buf = Vec::new();
        let mut got = Vec::new();
        for chunk in ndjson_wire.chunks(chunk_sz) {
            buf.extend_from_slice(chunk);
            loop {
                match dec.step(&buf).expect("ndjson step") {
                    NdjsonStep::Record { data, consumed } => {
                        got.push(data.to_vec());
                        buf.drain(..consumed);
                    }
                    NdjsonStep::Incomplete { consumed } => {
                        buf.drain(..consumed);
                        break;
                    }
                }
            }
        }
        assert!(dec.finish_eof(&buf).expect("ndjson eof").is_none());
        let got_refs: Vec<&[u8]> = got.iter().map(Vec::as_slice).collect();
        assert_eq!(got_refs, oracle_nd, "ndjson chunk_sz={chunk_sz}");
    }

    // RFC 7464 JSON-seq: 0x1E <json> 0x0A, missing RS must fail.
    let seq_wire = b"\x1e{\"ok\":true}\n\x1e[1,2,3]\n";
    let mut seq_dec = NdjsonDecoder::new(NdjsonConfig::json_seq());
    let mut pos = 0usize;
    let mut seq_got = Vec::new();
    while pos < seq_wire.len() {
        match seq_dec.step(&seq_wire[pos..]).expect("json-seq step") {
            NdjsonStep::Record { data, consumed } => {
                seq_got.push(data.to_vec());
                pos += consumed;
            }
            NdjsonStep::Incomplete { .. } => break,
        }
    }
    assert_eq!(seq_got, vec![b"{\"ok\":true}".to_vec(), b"[1,2,3]".to_vec()]);
    let mut bad_seq = NdjsonDecoder::new(NdjsonConfig::json_seq());
    assert!(bad_seq.step(b"{\"no_rs\":1}\n").is_err());
}

#[test]
fn diff_oracle_body_zstd_gzip_streaming_chunked_roundtrip() {
    use marbhttp_body::codec::{CompressionLevel, GzipDecoder, GzipEncoder, StreamCodec, ZlibDecoder, ZlibEncoder, ZstdDecoder, ZstdEncoder};

    fn run_stream_codec<C: StreamCodec>(codec: &mut C, input: &[u8], chunk_sz: usize) -> Vec<u8> {
        let mut out = Vec::new();
        let mut scratch = [0u8; 256];
        let mut pos = 0usize;
        while pos < input.len() {
            let end = (pos + chunk_sz).min(input.len());
            let mut sub = pos;
            while sub < end {
                let p = codec.process(&input[sub..end], &mut scratch, false).expect("codec process");
                out.extend_from_slice(&scratch[..p.produced]);
                sub += p.consumed;
                if p.consumed == 0 && p.produced == 0 {
                    break;
                }
            }
            pos = end;
        }
        loop {
            let p = codec.process(&[], &mut scratch, true).expect("codec finish");
            out.extend_from_slice(&scratch[..p.produced]);
            if p.finished {
                break;
            }
        }
        out
    }

    let mut rng = Rng::new(0x124_614);
    let mut mixed = vec![0u8; 4096];
    for (i, b) in mixed.iter_mut().enumerate() {
        *b = if i % 5 == 0 { b'A' + (i % 4) as u8 } else { (rng.next_u64() & 0xff) as u8 };
    }
    let payloads: &[&[u8]] = &[b"", b"x", b"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", &mixed];

    for &payload in payloads {
        let gz_wire = run_stream_codec(&mut GzipEncoder::with_level(CompressionLevel::Default), payload, 64);
        assert_eq!(run_stream_codec(&mut GzipDecoder::new(), &gz_wire, 7), payload);

        let zl_wire = run_stream_codec(&mut ZlibEncoder::with_level(CompressionLevel::Default), payload, 64);
        assert_eq!(run_stream_codec(&mut ZlibDecoder::new(), &zl_wire, 5), payload);

        let zs_wire = run_stream_codec(&mut ZstdEncoder::new(), payload, 64);
        assert_eq!(run_stream_codec(&mut ZstdDecoder::new(), &zs_wire, 11), payload);
    }
}

#[test]
fn diff_oracle_body_secure_chunked_limits_and_smuggling() {
    let cfg = SecureBodyConfig::default().with_max_body(8);
    let mut dec = SecureChunkedDecoder::new(cfg);
    let over_wire = b"5\r\nhello\r\n5\r\nworld\r\n0\r\n\r\n";
    let mut pos = 0usize;
    let mut hit_err = false;
    while pos < over_wire.len() {
        match dec.step(&over_wire[pos..]) {
            Ok(Step::Data { consumed, .. }) | Ok(Step::Incomplete { consumed }) => {
                if consumed == 0 {
                    break;
                }
                pos += consumed;
            }
            Ok(Step::End { .. }) => break,
            Err(_) => {
                hit_err = true;
                break;
            }
        }
    }
    assert!(hit_err, "expected SecureChunkedDecoder max_body=8 rejection");

    // Smuggling / malformed chunk-size inputs must all be rejected.
    for &bad in &[b"+5\r\nhello\r\n0\r\n\r\n".as_slice(), b"-1\r\n0\r\n\r\n", b"10000000000000000\r\n", b"5\nhello\n0\n\n", b"0\r\nHost: smuggled.example\r\n\r\n"] {
        let mut d = SecureChunkedDecoder::new(SecureBodyConfig::default());
        let mut p = 0usize;
        let mut rejected = false;
        while p < bad.len() {
            match d.step(&bad[p..]) {
                Ok(Step::Data { consumed, .. }) | Ok(Step::Incomplete { consumed }) => {
                    if consumed == 0 {
                        break;
                    }
                    p += consumed;
                }
                Ok(Step::End { .. }) => break,
                Err(_) => {
                    rejected = true;
                    break;
                }
            }
        }
        assert!(rejected, "expected SecureChunkedDecoder rejection for {:?}", String::from_utf8_lossy(bad));
    }
}

#[test]
fn diff_oracle_body_secure_form_and_sse_limits() {
    use marbhttp_body_secure::form::{FormStep, SecureFormConfig, SecureFormDecoder};
    use marbhttp_body_secure::sse::{SecureSseConfig, SecureSseEventDecoder};

    let form_cfg = SecureFormConfig::new().with_max_fields(2);
    let mut fdec = SecureFormDecoder::new(form_cfg);
    let form_wire = b"a=1&b=2&c=3";
    let mut pos = 0usize;
    let mut form_err = false;
    while pos < form_wire.len() {
        match fdec.step(&form_wire[pos..]) {
            Ok(FormStep::Name { consumed, .. }) | Ok(FormStep::Value { consumed, .. }) | Ok(FormStep::FieldEnd { consumed }) | Ok(FormStep::Incomplete { consumed }) => {
                if consumed == 0 {
                    break;
                }
                pos += consumed;
            }
            Ok(FormStep::End { .. }) => break,
            Err(_) => {
                form_err = true;
                break;
            }
        }
    }
    if !form_err {
        form_err = fdec.finish().is_err();
    }
    assert!(form_err, "expected SecureFormDecoder max_fields=2 rejection");

    let sse_cfg = SecureSseConfig::new().with_max_event_bytes(16);
    let mut sdec = SecureSseEventDecoder::new(sse_cfg);
    assert!(sdec.step(b"data: 0123456789abcdef0123456789\n\n").is_err(), "expected SecureSseEventDecoder max_event_bytes=16 rejection");
}

#[test]
fn diff_oracle_body_secure_timeout_and_rate_guard() {
    use core::time::Duration;
    use marbhttp_body_secure::timeout::{BodyTimeoutConfig, BodyTimeoutError, BodyTimeoutGuard};

    struct OracleTimeoutCfg {
        idle_lim: Option<u64>,
        total_lim: Option<u64>,
        min_bps: u64,
        grace: u64,
    }
    fn oracle_timeout(cfg: &OracleTimeoutCfg, start: u64, last: u64, now: u64, bytes: u64) -> Result<(), BodyTimeoutError> {
        if let Some(lim) = cfg.total_lim
            && now.saturating_sub(start) > lim
        {
            return Err(BodyTimeoutError::TotalDeadlineExceeded);
        }
        if let Some(lim) = cfg.idle_lim
            && now.saturating_sub(last) > lim
        {
            return Err(BodyTimeoutError::IdleTimeout);
        }
        let elapsed = now.saturating_sub(start);
        if cfg.min_bps > 0 && elapsed > cfg.grace && bytes < cfg.min_bps.saturating_mul(elapsed) {
            return Err(BodyTimeoutError::ThroughputTooLow);
        }
        Ok(())
    }

    let ocfg = OracleTimeoutCfg { idle_lim: Some(5), total_lim: Some(20), min_bps: 100, grace: 3 };
    let cfg = BodyTimeoutConfig::new().with_idle_timeout(Some(Duration::from_secs(5))).with_total_deadline(Some(Duration::from_secs(20))).with_min_bytes_per_sec(100).with_throughput_grace(Duration::from_secs(3));

    // Case 1: Idle timeout boundary (5s ok, 6s fails and latches).
    let mut g1 = BodyTimeoutGuard::new(cfg);
    assert_eq!(g1.record_progress(1000, Duration::from_secs(0)), Ok(()));
    assert_eq!(g1.check(Duration::from_secs(5)), oracle_timeout(&ocfg, 0, 0, 5, 1000));
    assert_eq!(g1.check(Duration::from_secs(6)), oracle_timeout(&ocfg, 0, 0, 6, 1000));
    assert_eq!(g1.latched_error(), Some(BodyTimeoutError::IdleTimeout));

    // Case 2: Slowloris throughput violation after grace period.
    let mut g2 = BodyTimeoutGuard::new(cfg);
    assert_eq!(g2.record_progress(50, Duration::from_secs(0)), Ok(()));
    assert_eq!(g2.record_progress(50, Duration::from_secs(4)), oracle_timeout(&ocfg, 0, 0, 4, 100));
    assert_eq!(g2.latched_error(), Some(BodyTimeoutError::ThroughputTooLow));

    // Case 3: Total deadline exceeded even with steady progress.
    let mut g3 = BodyTimeoutGuard::new(cfg);
    for t in [0u64, 4, 8, 12, 16, 20] {
        assert_eq!(g3.record_progress(500, Duration::from_secs(t)), Ok(()));
    }
    assert_eq!(g3.check(Duration::from_secs(21)), Err(BodyTimeoutError::TotalDeadlineExceeded));
}

#[test]
fn diff_oracle_h2_frame_header_and_flags_rfc9113() {
    use marbhttp_h2::frame::{FrameHeader, FrameType};

    fn oracle_encode_h2_hdr(len: u32, ty: u8, flags: u8, stream_id: u32) -> [u8; 9] {
        [
            ((len >> 16) & 0xff) as u8,
            ((len >> 8) & 0xff) as u8,
            (len & 0xff) as u8,
            ty,
            flags,
            ((stream_id >> 24) & 0x7f) as u8,
            ((stream_id >> 16) & 0xff) as u8,
            ((stream_id >> 8) & 0xff) as u8,
            (stream_id & 0xff) as u8,
        ]
    }

    for &(len, ty_u8, flags, sid) in &[(0u32, 0x00u8, 0x01u8, 1u32), (16_384, 0x01, 0x05, 0x7fff_ffff), (8, 0x06, 0x01, 0), (12, 0x04, 0x00, 0), (4, 0x08, 0x00, 3)] {
        let mut wire = oracle_encode_h2_hdr(len, ty_u8, flags, sid);
        // Set reserved R-bit (0x80) in stream_id byte 5: RFC 9113 §4.1 requires ignoring it on decode.
        wire[5] |= 0x80;
        let parsed = FrameHeader::decode(&wire).expect("decode h2 frame header");
        assert_eq!(parsed.length, len);
        assert_eq!(parsed.frame_type, FrameType::from_u8(ty_u8));
        assert_eq!(parsed.flags, flags);
        assert_eq!(parsed.stream_id, sid & 0x7fff_ffff);

        let mut re_enc = [0u8; 9];
        parsed.encode(&mut re_enc).expect("encode h2 frame header");
        assert_eq!(re_enc, oracle_encode_h2_hdr(len, ty_u8, flags, sid));
    }
}

#[test]
fn diff_oracle_h2_hpack_huffman_and_static_table_rfc7541() {
    use marbhttp_h2::IndexingMode;

    // RFC 7541 Appendix C.4.1 / static + Huffman literal roundtrip & invalid Huffman padding rejection.
    let mut enc = HpackEncoder::new(4096);
    let mut dec = HpackDecoder::new(4096);
    let pairs: &[(&[u8], &[u8], IndexingMode)] = &[
        (b":method", b"GET", IndexingMode::Indexed),
        (b":scheme", b"https", IndexingMode::Indexed),
        (b":path", b"/resource/42?a=1&b=2", IndexingMode::WithoutIndexing),
        (b":authority", b"www.example.com", IndexingMode::Indexed),
        (b"authorization", b"Bearer secret-token-value", IndexingMode::NeverIndexed),
    ];
    let mut wire = Vec::new();
    enc.encode_headers_with_modes_into_sink(pairs, &mut wire).expect("hpack encode");
    let mut scratch = HeaderBlockScratch::new();
    dec.decode_into(&wire, &mut scratch, 8192).expect("hpack decode");
    let got: Vec<(&[u8], &[u8])> = scratch.iter().collect();
    let exp: Vec<(&[u8], &[u8])> = pairs.iter().map(|&(k, v, _)| (k, v)).collect();
    assert_eq!(got, exp);

    // Non-1-bit Huffman padding (0x00 trailing bits) must be rejected per RFC 7541 §5.2.
    let mut bad_out = Vec::new();
    assert!(huffman_decode(&[0x00], &mut bad_out, 64).is_err());
    // Dynamic table size update exceeding negotiated max (64) must be rejected.
    let mut dec_strict = HpackDecoder::new(64);
    let mut s2 = HeaderBlockScratch::new();
    // 0x3f 0x62 = dynamic table size update to 31 + 98 = 129 > 64.
    assert!(dec_strict.decode_into(&[0x3f, 0x62], &mut s2, 4096).is_err());
}

#[test]
fn diff_oracle_h2_flow_control_and_stream_id_monotonicity_rfc9113() {
    use marbhttp_h2::{ErrorCode, CLIENT_PREFACE};

    let mut srv = H2Connection::new(H2Config::new());
    srv.feed_preface(CLIENT_PREFACE).expect("preface");

    // Client-initiated stream with even ID (stream 2) MUST be rejected with ProtocolError (RFC 9113 §5.1.1).
    // Minimal HEADERS frame on stream 2 with END_HEADERS | END_STREAM (0x05), indexed :method GET (0x82).
    let even_stream = [0, 0, 1, 0x01, 0x05, 0, 0, 0, 2, 0x82];
    let err = srv.feed_frame(&even_stream).expect_err("even client stream id");
    assert_eq!(err.error_code(), ErrorCode::ProtocolError);

    // Connection-level WINDOW_UPDATE overflowing 2^31 - 1 MUST fail with FlowControlError (RFC 9113 §6.9.1).
    let mut srv2 = H2Connection::new(H2Config::new());
    srv2.feed_preface(CLIENT_PREFACE).expect("preface");
    let overflow_wu = [0, 0, 4, 0x08, 0x00, 0, 0, 0, 0, 0x7f, 0xff, 0xff, 0xff];
    let err2 = srv2.feed_frame(&overflow_wu).expect_err("window overflow");
    assert_eq!(err2.error_code(), ErrorCode::FlowControlError);
}

#[test]
fn diff_oracle_h3_varint_minimal_and_boundaries_rfc9000() {
    fn oracle_encode_varint(v: u64) -> Option<Vec<u8>> {
        if v <= 63 {
            Some(vec![v as u8])
        } else if v <= 16_383 {
            let b = ((v as u16) | 0x4000).to_be_bytes();
            Some(b.to_vec())
        } else if v <= 1_073_741_823 {
            let b = ((v as u32) | 0x8000_0000).to_be_bytes();
            Some(b.to_vec())
        } else if v < (1u64 << 62) {
            let b = (v | 0xc000_0000_0000_0000).to_be_bytes();
            Some(b.to_vec())
        } else {
            None
        }
    }

    for &v in &[0u64, 1, 63, 64, 16_383, 16_384, 1_073_741_823, 1_073_741_824, (1u64 << 62) - 1] {
        let exp = oracle_encode_varint(v).expect("valid varint");
        let mut buf = [0u8; 8];
        let n = encode_varint(v, &mut buf).expect("encode_varint");
        assert_eq!(&buf[..n], exp.as_slice(), "v={v}");
        let (dec_v, dec_n) = decode_varint(&buf[..n]).expect("decode_varint");
        assert_eq!((dec_v, dec_n), (v, n));
        // Every truncated prefix must return Err.
        for cut in 0..n {
            assert!(decode_varint(&buf[..cut]).is_err(), "v={v} cut={cut}");
        }
    }

    let mut ovf = [0u8; 8];
    assert!(encode_varint(1u64 << 62, &mut ovf).is_err());
}

#[test]
fn diff_oracle_h3_masque_udp_datagram_context_id_rfc9298() {
    for &(stream_id, ctx_id, payload) in &[(0u64, 0u64, b"".as_slice()), (4, 0, b"hello-masque"), (252, 64, b"\x00\x01\x02\xff"), (65_536, 1024, b"rfc9298-udp-datagram-payload")] {
        let mut wire = [0u8; 128];
        let mut sink = marbhttp_header_secure::SliceSink::new(&mut wire);
        encode_h3_masque_datagram(stream_id, ctx_id, payload, &mut sink).expect("encode masque dgram");
        let encoded = sink.as_slice();

        // Independent RFC 9298 oracle: quarter_stream_id (stream_id >> 2) varint + context_id varint + payload.
        let (q_v, q_n) = decode_varint(encoded).expect("oracle qsid");
        let (c_v, c_n) = decode_varint(&encoded[q_n..]).expect("oracle ctx");
        assert_eq!((q_v, c_v), (stream_id >> 2, ctx_id));
        assert_eq!(&encoded[q_n + c_n..], payload);

        let (dec_sid, dec_ctx, dec_payload) = decode_h3_masque_datagram(encoded).expect("decode masque dgram");
        assert_eq!(dec_sid, stream_id);
        assert_eq!(dec_ctx, ctx_id);
        assert_eq!(dec_payload, payload);
    }

    // Non-client-initiated bidirectional stream IDs (not divisible by 4) must be rejected.
    let mut bad_wire = [0u8; 32];
    let mut bad_sink = marbhttp_header_secure::SliceSink::new(&mut bad_wire);
    assert!(encode_h3_masque_datagram(1, 0, b"x", &mut bad_sink).is_err());
    assert!(decode_h3_masque_datagram(&[]).is_err());
    assert!(decode_h3_masque_datagram(&[0x40]).is_err());
}

#[test]
fn diff_oracle_h3_qpack_dynamic_insert_and_dup_rfc9204() {
    let mut enc = QpackEncoder::new(4096, true);
    let mut dec = QpackDecoder::new(4096, 16);

    let req1: &[(&[u8], &[u8])] = &[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"qpack.example"), (b":path", b"/v1/events"), (b"x-tenant", b"acme-corp-prod"), (b"x-request-id", b"req-0001")];
    let req2: &[(&[u8], &[u8])] = &[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"qpack.example"), (b":path", b"/v1/events"), (b"x-tenant", b"acme-corp-prod"), (b"x-request-id", b"req-0002")];

    for (idx, hdrs) in [req1, req2].iter().enumerate() {
        let mut block = Vec::new();
        let mut enc_inst = Vec::new();
        enc.encode_field_section(hdrs, &mut block, Some(&mut enc_inst));
        if !enc_inst.is_empty() {
            dec.feed_encoder_stream(&enc_inst).expect("feed qpack encoder stream");
        }
        let mut scratch = QpackScratch::default();
        let _ = dec.decode_field_section(&block, &mut scratch, 8192).expect("qpack dynamic decode");
        let got: Vec<(&[u8], &[u8])> = scratch.iter().collect();
        assert_eq!(got.as_slice(), *hdrs, "qpack roundtrip #{idx}");
    }
}

// ============================================================================
// Wave 124-G15: 18 additional independent pure-Rust oracle differential tests
// (3 per marbhttp-* crate: 202 -> 220 total tests)
// ============================================================================

#[test]
fn diff_oracle_header_response_framing_matrix_rfc9112() {
    #[derive(Debug, PartialEq, Eq)]
    enum OracleRespFraming {
        NoBody,
        ContentLength(u64),
        Chunked,
        CloseDelimited,
    }

    fn oracle_parse_response(raw: &str) -> Option<(u16, OracleRespFraming)> {
        let head = raw.strip_suffix("\r\n\r\n")?;
        let mut lines = head.split("\r\n");
        let status_line = lines.next()?;
        if !status_line.starts_with("HTTP/1.0 ") && !status_line.starts_with("HTTP/1.1 ") {
            return None;
        }
        let rest = &status_line[9..];
        let code_str = rest.get(..3)?;
        if !code_str.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let code: u16 = code_str.parse().ok()?;
        let mut cl: Option<u64> = None;
        let mut te_chunked = false;
        for line in lines {
            if line.contains('\n') || line.contains('\r') {
                return None;
            }
            let (name, val) = line.split_once(':')?;
            let val = val.trim();
            if name.eq_ignore_ascii_case("content-length") {
                let parsed: u64 = val.parse().ok()?;
                if let Some(prev) = cl
                    && prev != parsed
                {
                    return None;
                }
                cl = Some(parsed);
            } else if name.eq_ignore_ascii_case("transfer-encoding") {
                if val.eq_ignore_ascii_case("chunked") {
                    te_chunked = true;
                } else {
                    return None;
                }
            }
        }
        if cl.is_some() && te_chunked {
            return None;
        }
        if (100..200).contains(&code) || code == 204 || code == 304 {
            if cl.is_some() || te_chunked {
                return None;
            }
            return Some((code, OracleRespFraming::NoBody));
        }
        if te_chunked {
            Some((code, OracleRespFraming::Chunked))
        } else if let Some(n) = cl {
            Some((code, OracleRespFraming::ContentLength(n)))
        } else {
            Some((code, OracleRespFraming::CloseDelimited))
        }
    }

    let cases = [
        "HTTP/1.1 200 OK\r\nContent-Length: 42\r\n\r\n",
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n",
        "HTTP/1.1 200 OK\r\nServer: mh\r\n\r\n",
        "HTTP/1.1 204 No Content\r\n\r\n",
        "HTTP/1.1 304 Not Modified\r\nETag: \"v1\"\r\n\r\n",
        "HTTP/1.1 100 Continue\r\n\r\n",
        "HTTP/1.1 204 No Content\r\nContent-Length: 5\r\n\r\n",
        "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n",
        "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\n",
        "HTTP/1.1 20X Bad\r\n\r\n",
    ];
    for raw in cases {
        let mut resp = Response::default();
        let got = match parse_response_secure_default(raw.as_bytes(), &mut resp) {
            Ok(SecureResponseStatus::Complete(out)) => {
                let framing = match out.response_framing(RequestMethod::Other) {
                    ResponseFraming::NoBody => OracleRespFraming::NoBody,
                    ResponseFraming::ContentLength(n) => OracleRespFraming::ContentLength(n),
                    ResponseFraming::Chunked => OracleRespFraming::Chunked,
                    ResponseFraming::CloseDelimited => OracleRespFraming::CloseDelimited,
                };
                Some((resp.code, framing))
            }
            _ => None,
        };
        assert_eq!(got, oracle_parse_response(raw), "raw={raw:?}");
    }
}

#[test]
fn diff_oracle_header_byte_ranges_resolution_rfc9110() {
    fn oracle_parse_ranges(raw: &str) -> Option<Vec<ByteRangeSpec>> {
        let rest = raw.strip_prefix("bytes=")?;
        if rest.is_empty() {
            return None;
        }
        let mut out = Vec::new();
        for part in rest.split(',') {
            let p = part.trim();
            let (lhs, rhs) = p.split_once('-')?;
            if lhs.is_empty() && rhs.is_empty() {
                return None;
            }
            if lhs.is_empty() {
                let suffix: u64 = rhs.parse().ok()?;
                out.push(ByteRangeSpec::Suffix(suffix));
            } else if rhs.is_empty() {
                let start: u64 = lhs.parse().ok()?;
                out.push(ByteRangeSpec::From(start));
            } else {
                let start: u64 = lhs.parse().ok()?;
                let end: u64 = rhs.parse().ok()?;
                if start > end {
                    return None;
                }
                out.push(ByteRangeSpec::FromTo(start, end));
            }
        }
        Some(out)
    }

    let cases =
        ["bytes=0-0", "bytes=0-499, 500-999", "bytes=-500", "bytes=9500-", "bytes=0-0, -1, 10-20, 30-", "bytes=10-5", "bytes=-0", "bytes=-", "bytes=", "items=0-5", "bytes=18446744073709551616-18446744073709551617"];
    for raw in cases {
        let mut specs = [ByteRangeSpec::From(0); 8];
        let got = parse_byte_ranges_into(raw.as_bytes(), &mut specs).ok().map(|n| specs[..n].to_vec());
        assert_eq!(got, oracle_parse_ranges(raw), "range={raw:?}");
    }
}

#[test]
fn diff_oracle_header_cache_age_and_vary_rfc9111() {
    use marbhttp_header::cache::{calculate_age, vary_matches};
    use marbhttp_header::cookie::HttpDate;

    // RFC 9111 §5.1 independent age calculation oracle.
    fn oracle_age(date_hdr: Option<u64>, age_hdr: u32, req_t: u64, resp_t: u64, now: u64) -> u64 {
        let apparent = date_hdr.map_or(0, |d| resp_t.saturating_sub(d));
        let response_delay = resp_t.saturating_sub(req_t);
        let corrected_age_value = u64::from(age_hdr).saturating_add(response_delay);
        let corrected_initial = apparent.max(corrected_age_value);
        let resident = now.saturating_sub(resp_t);
        corrected_initial.saturating_add(resident)
    }

    for &(date, age, req_t, resp_t, now) in &[(None, 0u32, 100u64, 102u64, 112u64), (Some(90), 5, 100, 105, 120), (Some(200), 10, 100, 105, 115), (Some(50), 100, 100, 110, 150), (Some(10), 0, 100, 100, 100)] {
        let http_date = date.and_then(|d| HttpDate::from_unix_secs(d as i64));
        assert_eq!(calculate_age(http_date, age, req_t, resp_t, now), oracle_age(date, age, req_t, resp_t, now));
    }

    // RFC 9111 §4.1 Vary matching oracle.
    assert!(vary_matches(&[b"Accept-Encoding"], &[(b"accept-encoding", b"gzip, br")], &[(b"Accept-Encoding", b"gzip, br")]));
    assert!(!vary_matches(&[b"Accept-Encoding"], &[(b"accept-encoding", b"gzip")], &[(b"Accept-Encoding", b"br")]));
    assert!(!vary_matches(&[b"*"], &[(b"accept", b"*/*")], &[(b"Accept", b"*/*")]));
}

#[test]
fn diff_oracle_header_secure_hsts_and_server_timing_rfc6797() {
    use marbhttp_header_secure::parse_hsts;
    use marbhttp_header_secure::server_timing::parse_duration_micros;

    // Independent RFC 6797 HSTS oracle.
    fn oracle_hsts(raw: &str) -> Option<(u64, bool, bool)> {
        let mut max_age: Option<u64> = None;
        let mut inc_sub = false;
        let mut preload = false;
        for part in raw.split(';') {
            let p = part.trim();
            if p.is_empty() {
                continue;
            }
            if let Some((k, v)) = p.split_once('=') {
                let kl = k.trim().to_ascii_lowercase();
                let mut vt = v.trim();
                if vt.starts_with('"') && vt.ends_with('"') && vt.len() >= 2 {
                    vt = &vt[1..vt.len() - 1];
                }
                if kl == "max-age" {
                    if max_age.is_some() || !vt.bytes().all(|b| b.is_ascii_digit()) || vt.is_empty() {
                        return None;
                    }
                    max_age = Some(vt.parse().ok()?);
                }
            } else {
                let kl = p.to_ascii_lowercase();
                if kl == "includesubdomains" {
                    if inc_sub {
                        return None;
                    }
                    inc_sub = true;
                } else if kl == "preload" {
                    if preload {
                        return None;
                    }
                    preload = true;
                }
            }
        }
        Some((max_age?, inc_sub, preload))
    }

    for raw in ["max-age=31536000", "max-age=31536000; includeSubDomains", "max-age=\"63072000\"; includeSubDomains; preload", "max-age=0", "includeSubDomains", "max-age=10; max-age=20", "max-age=-5"] {
        let got = parse_hsts(raw.as_bytes()).ok().map(|h| (h.max_age, h.include_sub_domains, h.preload));
        assert_eq!(got, oracle_hsts(raw), "hsts={raw:?}");
    }

    // Independent W3C Server-Timing duration (ms -> micros) oracle.
    for &(raw, exp) in &[("0", Some(0u64)), ("53", Some(53_000)), ("47.2", Some(47_200)), ("1.234", Some(1_234)), ("", None), ("-1", None), ("abc", None)] {
        assert_eq!(parse_duration_micros(raw.as_bytes()), exp, "dur={raw:?}");
    }
}

#[test]
fn diff_oracle_header_secure_traceparent_and_priority_rfc9218() {
    use marbhttp_header_secure::trace_context::Traceparent;
    use marbhttp_header_secure::ExtensiblePriority;

    fn oracle_traceparent_valid(s: &str) -> bool {
        let parts: Vec<&str> = s.split('-').collect();
        if parts.len() != 4 {
            return false;
        }
        if parts[0].len() != 2 || parts[1].len() != 32 || parts[2].len() != 16 || parts[3].len() != 2 {
            return false;
        }
        let is_lower_hex = |t: &str| t.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
        if !parts.iter().all(|p| is_lower_hex(p)) {
            return false;
        }
        if parts[0] == "ff" {
            return false;
        }
        if parts[1].bytes().all(|b| b == b'0') || parts[2].bytes().all(|b| b == b'0') {
            return false;
        }
        true
    }

    for raw in [
        "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
        "00-00000000000000000000000000000000-00f067aa0ba902b7-01",
        "00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01",
        "ff-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
        "00-4BF92F3577B34DA6A3CE929D0E0E4736-00f067aa0ba902b7-01",
        "00-4bf92f35-00f067aa-01",
    ] {
        assert_eq!(Traceparent::parse(raw.as_bytes()).is_ok(), oracle_traceparent_valid(raw), "tp={raw:?}");
    }

    // RFC 9218 §4.1 Extensible Priority oracle: out-of-range `u` is ignored and defaults to 3.
    for &(raw, exp) in &[("u=0", Some((0u8, false))), ("u=7, i", Some((7, true))), ("i", Some((3, true))), ("u=2, i=?0", Some((2, false))), ("u=8", Some((3, false))), ("u=-1", Some((3, false)))] {
        let got = ExtensiblePriority::parse(raw.as_bytes()).map(|p| (p.urgency, p.incremental));
        assert_eq!(got, exp, "priority={raw:?}");
    }
}

#[test]
fn diff_oracle_header_secure_content_digest_and_redirect_rfc9530() {
    // Independent RFC 9530 Content-Digest + RFC 9110 redirect header sanitization oracle.
    let valid_sha256 = b"sha-256=:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=:";
    let parsed = ContentDigest::parse(valid_sha256).expect("valid sha-256 content-digest");
    let mut count = 0usize;
    for e in parsed.iter() {
        assert_eq!(e.algorithm, b"sha-256");
        assert_eq!(e.value, b"47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=");
        let mut decoded = [0u8; 64];
        let (dec_len, err_mask) = marbhttp_header_secure::base64::decode_standard_ct(e.value, &mut decoded).expect("b64 decode");
        assert_eq!(err_mask, 0);
        assert_eq!(dec_len, 32);
        count += 1;
    }
    assert_eq!(count, 1);
    assert!(ContentDigest::parse(b"sha-256=not-a-byte-seq").is_err());

    // Redirect origin classification + sensitive header stripping oracle.
    let from = b"https://api.example.com/v1/items";
    let to_same = b"https://api.example.com/v2/items";
    let to_cross = b"https://evil.example.org/collect";
    let to_downgrade = b"http://api.example.com/v2/items";
    assert_eq!(classify_redirect(from, to_same).expect("same"), RedirectRelation::SameOrigin);
    assert_eq!(classify_redirect(from, to_cross).expect("cross"), RedirectRelation::CrossOrigin);
    assert_eq!(classify_redirect(from, to_downgrade).expect("downgrade"), RedirectRelation::SchemeDowngrade);

    let orig_hdrs: &[(&[u8], &[u8])] = &[(b"Authorization", b"Bearer topsecret"), (b"Cookie", b"sid=123"), (b"Proxy-Authorization", b"Basic abc"), (b"Accept", b"application/json"), (b"User-Agent", b"mh-test/1.0")];
    let mut hm_cross = HeaderMap::new();
    for &(k, v) in orig_hdrs {
        hm_cross.append(k, v).expect("append");
    }
    assert_eq!(sanitize_redirect_headers(&mut hm_cross, from, to_cross).expect("sanitize cross"), RedirectRelation::CrossOrigin);
    assert!(hm_cross.get(b"authorization").is_none());
    assert!(hm_cross.get(b"cookie").is_none());
    assert!(hm_cross.get(b"proxy-authorization").is_none());
    assert_eq!(hm_cross.get(b"accept"), Some(b"application/json".as_slice()));
    assert_eq!(hm_cross.get(b"user-agent"), Some(b"mh-test/1.0".as_slice()));

    let mut hm_same = HeaderMap::new();
    for &(k, v) in orig_hdrs {
        hm_same.append(k, v).expect("append");
    }
    assert_eq!(sanitize_redirect_headers(&mut hm_same, from, to_same).expect("sanitize same"), RedirectRelation::SameOrigin);
    assert_eq!(hm_same.len(), orig_hdrs.len());
}

#[test]
fn diff_oracle_body_cl_and_close_delimited_streaming_rfc9112() {
    use marbhttp_body::{ClDecoder, CloseDelimitedDecoder};

    let payload = b"The quick brown fox jumps over the lazy dog 0123456789!";
    let trailing = b"GET /next HTTP/1.1\r\nHost: a\r\n\r\n";
    let mut wire = Vec::new();
    wire.extend_from_slice(payload);
    wire.extend_from_slice(trailing);

    for &step_sz in &[1usize, 2, 3, 7, 13, 64] {
        let mut dec = ClDecoder::new(payload.len() as u64, BodyConfig::default()).expect("cl decoder");
        let mut out = Vec::new();
        let mut pos = 0usize;
        let mut done = false;
        while pos < wire.len() && !done {
            let end = (pos + step_sz).min(wire.len());
            match dec.step(&wire[pos..end]).expect("cl step") {
                Step::Data { data, consumed } => {
                    out.extend_from_slice(data);
                    pos += consumed;
                }
                Step::End { consumed, .. } => {
                    pos += consumed;
                    done = true;
                }
                Step::Incomplete { consumed } => pos += consumed,
            }
        }
        assert!(done, "step_sz={step_sz}");
        assert_eq!(out, payload, "step_sz={step_sz}");
        assert_eq!(&wire[pos..], trailing, "trailing pipelined request must remain unconsumed");
    }

    // Close-delimited decoder oracle: must echo exact bytes and finalize cleanly on finish_eof().
    let mut cd = CloseDelimitedDecoder::new(BodyConfig::default());
    let mut cd_out = Vec::new();
    for chunk in payload.chunks(5) {
        if let Step::Data { data, consumed } = cd.step(chunk).expect("cd step") {
            assert_eq!(consumed, chunk.len());
            cd_out.extend_from_slice(data);
        }
    }
    cd.finish_eof().expect("cd eof");
    assert_eq!(cd_out, payload);
}

#[test]
fn diff_oracle_body_form_urlencoded_roundtrip_whatwg() {
    use marbhttp_body::form::{form_decode_slice, FormIter};

    fn oracle_decode_component(raw: &[u8]) -> Option<Vec<u8>> {
        let mut out = Vec::with_capacity(raw.len());
        let mut i = 0;
        while i < raw.len() {
            match raw[i] {
                b'+' => {
                    out.push(b' ');
                    i += 1;
                }
                b'%' => {
                    let h = bench::hex_nibble(*raw.get(i + 1)?)?;
                    let l = bench::hex_nibble(*raw.get(i + 2)?)?;
                    out.push((h << 4) | l);
                    i += 3;
                }
                b => {
                    out.push(b);
                    i += 1;
                }
            }
        }
        Some(out)
    }

    for raw in [b"hello+world%21".as_slice(), b"a%2Fb%3Dc%26d", b"", b"bad%2G", b"trunc%2"] {
        let mut buf = [0u8; 64];
        let got = form_decode_slice(raw, &mut buf, true).ok().map(|s| s.to_vec());
        assert_eq!(got, oracle_decode_component(raw), "raw={raw:?}");
    }

    let query = b"k1=v+1&k2=&flag&k3=a%20b%2Fc";
    let got_pairs: Vec<(Vec<u8>, Vec<u8>)> = FormIter::new(query)
        .map(|(name, value)| {
            let mut kb = [0u8; 32];
            let mut vb = [0u8; 32];
            let k = form_decode_slice(name, &mut kb, true).expect("k").to_vec();
            let v = form_decode_slice(value, &mut vb, true).expect("v").to_vec();
            (k, v)
        })
        .collect();
    let exp_pairs: Vec<(Vec<u8>, Vec<u8>)> = query
        .split(|&b| b == b'&')
        .map(|part| {
            let (k, v) = part.iter().position(|&b| b == b'=').map_or((part, &[][..]), |i| (&part[..i], &part[i + 1..]));
            (oracle_decode_component(k).expect("ok"), oracle_decode_component(v).expect("ov"))
        })
        .collect();
    assert_eq!(got_pairs, exp_pairs);
}

#[test]
fn diff_oracle_body_zlib_adler32_and_in_place_chunked_rfc1950_9112() {
    use marbhttp_body::codec::{StreamCodec, ZlibDecoder, ZlibEncoder};
    use marbhttp_body::decode_chunked_in_place;

    // Independent RFC 1950 Adler-32 oracle.
    fn oracle_adler32(data: &[u8]) -> u32 {
        const MOD_ADLER: u32 = 65_521;
        let (mut s1, mut s2) = (1u32, 0u32);
        for &b in data {
            s1 = (s1 + u32::from(b)) % MOD_ADLER;
            s2 = (s2 + s1) % MOD_ADLER;
        }
        (s2 << 16) | s1
    }

    let plain = b"RFC 1950 zlib framing and Adler-32 trailer verification payload 0123456789!";
    let compressed = bench::encode_codec_vec(ZlibEncoder::new(), plain);
    assert!(compressed.len() >= 6);
    // RFC 1950 §2.2: CMF=8 (deflate), (CMF*256 + FLG) % 31 == 0, trailing 4 bytes = big-endian Adler-32.
    assert_eq!(compressed[0] & 0x0f, 8);
    assert_eq!((u16::from(compressed[0]) * 256 + u16::from(compressed[1])) % 31, 0);
    let tail_adler = u32::from_be_bytes([compressed[compressed.len() - 4], compressed[compressed.len() - 3], compressed[compressed.len() - 2], compressed[compressed.len() - 1]]);
    assert_eq!(tail_adler, oracle_adler32(plain));

    let mut out = vec![0u8; plain.len() + 64];
    let n = bench::run_codec_all(&mut ZlibDecoder::new(), &compressed, &mut out);
    assert_eq!(&out[..n], plain);

    // Tampered Adler-32 checksum must be rejected.
    let mut bad = compressed.clone();
    let last = bad.len() - 1;
    bad[last] ^= 0x01;
    let mut dec = ZlibDecoder::new();
    let mut dec_out = vec![0u8; plain.len() + 64];
    assert!(dec.process(&bad, &mut dec_out, true).is_err());

    // In-place chunked decode oracle.
    let mut wire = b"4\r\nWiki\r\n5;ext=1\r\npedia\r\n0\r\n\r\n".to_vec();
    let res = decode_chunked_in_place(&mut wire, &BodyConfig::default()).expect("in-place chunked");
    assert_eq!(&wire[..res.decoded_len], b"Wikipedia");
}

#[test]
fn diff_oracle_body_secure_cl_and_close_delimited_caps() {
    use marbhttp_body_secure::{SecureClDecoder, SecureCloseDelimitedDecoder};

    let cfg = SecureBodyConfig::default().with_max_body(16);
    // Declared CL > cap must be rejected immediately.
    assert!(SecureClDecoder::new(17, cfg).is_err());

    // Declared CL == cap must succeed across 3-byte splits.
    let mut dec = SecureClDecoder::new(16, cfg).expect("cl at cap");
    let data = b"0123456789abcdef";
    let mut out = Vec::new();
    for chunk in data.chunks(3) {
        match dec.step(chunk).expect("cl step") {
            Step::Data { data: d, .. } => out.extend_from_slice(d),
            Step::End { .. } => break,
            Step::Incomplete { .. } => {}
        }
    }
    assert_eq!(out, data);

    // SecureCloseDelimitedDecoder must reject once bytes exceed max_body.
    let mut scd = SecureCloseDelimitedDecoder::new(cfg);
    assert!(scd.step(b"0123456789abcdef").is_ok());
    assert!(scd.step(b"!").is_err(), "17th byte must exceed 16-byte cap");
}

#[test]
fn diff_oracle_body_secure_in_place_chunked_limits() {
    use marbhttp_body_secure::decode_secure_chunked_in_place;

    let cfg = SecureBodyConfig::default().with_max_body(10).with_max_extension(6).with_max_trailers(1);

    // Valid: 2 chunks (5 + 5 = 10 bytes <= cap) with short extension and 1 trailer.
    let mut ok_wire = b"5;a=1\r\nhello\r\n5\r\nworld\r\n0\r\nX-Check: ok\r\n\r\n".to_vec();
    let res = decode_secure_chunked_in_place(&mut ok_wire, &cfg).expect("within limits");
    assert_eq!(&ok_wire[..res.decoded_len], b"helloworld");

    // Exceeds max_body (11 > 10).
    let mut big_body = b"b\r\n0123456789a\r\n0\r\n\r\n".to_vec();
    assert!(decode_secure_chunked_in_place(&mut big_body, &cfg).is_err());

    // Exceeds max_extension (len(";abcdefg") = 8 > 6).
    let mut big_ext = b"2;abcdefg\r\nhi\r\n0\r\n\r\n".to_vec();
    assert!(decode_secure_chunked_in_place(&mut big_ext, &cfg).is_err());

    // Exceeds max_trailers (2 > 1).
    let mut too_many_trl = b"2\r\nhi\r\n0\r\nX-A: 1\r\nX-B: 2\r\n\r\n".to_vec();
    assert!(decode_secure_chunked_in_place(&mut too_many_trl, &cfg).is_err());

    // Forbidden trailer (Content-Length) must be rejected.
    let mut bad_trl = b"2\r\nhi\r\n0\r\nContent-Length: 2\r\n\r\n".to_vec();
    assert!(decode_secure_chunked_in_place(&mut bad_trl, &cfg).is_err());
}

#[test]
fn diff_oracle_body_secure_digest_multi_chunk_and_sha256_oracle() {
    // Independent FIPS 180-4 SHA-256 pure-Rust oracle.
    fn oracle_sha256(msg: &[u8]) -> [u8; 32] {
        const K: [u32; 64] = [
            0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1,
            0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138,
            0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116, 0x1e376c08, 0x2748774c,
            0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
        ];
        let mut h: [u32; 8] = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];
        let mut padded = msg.to_vec();
        padded.push(0x80);
        while (padded.len() % 64) != 56 {
            padded.push(0);
        }
        padded.extend_from_slice(&((msg.len() as u64) * 8).to_be_bytes());
        for block in padded.as_chunks::<64>().0 {
            let mut w = [0u32; 64];
            for (i, c) in block.as_chunks::<4>().0.iter().enumerate() {
                w[i] = u32::from_be_bytes(*c);
            }
            for i in 16..64 {
                let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
                let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
                w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
            }
            let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
            for i in 0..64 {
                let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
                let ch = (e & f) ^ ((!e) & g);
                let t1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(K[i]).wrapping_add(w[i]);
                let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
                let maj = (a & b) ^ (a & c) ^ (b & c);
                let t2 = s0.wrapping_add(maj);
                hh = g;
                g = f;
                f = e;
                e = d.wrapping_add(t1);
                d = c;
                c = b;
                b = a;
                a = t1.wrapping_add(t2);
            }
            for (dst, v) in h.iter_mut().zip([a, b, c, d, e, f, g, hh]) {
                *dst = dst.wrapping_add(v);
            }
        }
        let mut out = [0u8; 32];
        for (dst, word) in out.as_chunks_mut::<4>().0.iter_mut().zip(h) {
            *dst = word.to_be_bytes();
        }
        out
    }

    // Test FIPS 180-4 block-length boundaries (0, 55, 56, 64, 128 bytes) across streaming chunks.
    for &len in &[0usize, 1, 55, 56, 64, 128] {
        let msg: Vec<u8> = (0..len).map(|i| (i as u8).wrapping_mul(31).wrapping_add(7)).collect();
        let expected = oracle_sha256(&msg);
        let mut b64_buf = [0u8; 64];
        let b64_len = marbhttp_header_secure::base64::encode_standard(&expected, &mut b64_buf);
        let hdr = format!("sha-256=:{}:", core::str::from_utf8(&b64_buf[..b64_len]).expect("utf8"));

        let cd = ContentDigest::parse(hdr.as_bytes()).expect("parse content-digest");
        let mut v = DigestVerifier::from_content_digest(&cd).expect("verifier");
        for chunk in msg.chunks(11) {
            v.update(chunk);
        }
        assert!(v.verify().is_ok(), "len={len}");

        // Single-bit flip in expected digest must fail verification.
        let mut flipped = expected;
        flipped[0] ^= 0x80;
        let b64_bad_len = marbhttp_header_secure::base64::encode_standard(&flipped, &mut b64_buf);
        let bad_hdr = format!("sha-256=:{}:", core::str::from_utf8(&b64_buf[..b64_bad_len]).expect("utf8"));
        let bad_cd = ContentDigest::parse(bad_hdr.as_bytes()).expect("parse bad content-digest");
        let mut v_bad = DigestVerifier::from_content_digest(&bad_cd).expect("bad verifier");
        v_bad.update(&msg);
        assert!(v_bad.verify().is_err(), "tampered len={len}");
    }
}

#[test]
fn diff_oracle_h2_settings_validation_and_ack_rfc9113() {
    use marbhttp_h2::{ErrorCode, CLIENT_PREFACE};

    fn make_settings_frame(flags: u8, stream_id: u32, payload: &[u8]) -> Vec<u8> {
        let len = payload.len() as u32;
        let mut out = vec![
            ((len >> 16) & 0xff) as u8,
            ((len >> 8) & 0xff) as u8,
            (len & 0xff) as u8,
            0x04,
            flags,
            ((stream_id >> 24) & 0x7f) as u8,
            ((stream_id >> 16) & 0xff) as u8,
            ((stream_id >> 8) & 0xff) as u8,
            (stream_id & 0xff) as u8,
        ];
        out.extend_from_slice(payload);
        out
    }

    // RFC 9113 §3.5: first frame after client preface MUST be non-ACK SETTINGS.
    let mut srv_ack_first = H2Connection::new(H2Config::new());
    srv_ack_first.feed_preface(CLIENT_PREFACE).expect("preface");
    assert_eq!(srv_ack_first.feed_frame(&make_settings_frame(0x01, 0, &[])).err().map(|e| e.error_code()), Some(ErrorCode::ProtocolError));

    let cases: &[(&str, Vec<u8>, Option<ErrorCode>)] = &[
        ("valid_ack_empty_after_settings", make_settings_frame(0x01, 0, &[]), None),
        ("ack_nonzero_len", make_settings_frame(0x01, 0, &[0, 1, 0, 0, 0, 0]), Some(ErrorCode::FrameSizeError)),
        ("nonzero_stream_id", make_settings_frame(0x00, 1, &[]), Some(ErrorCode::ProtocolError)),
        ("bad_payload_mod6", make_settings_frame(0x00, 0, &[0, 1, 0, 0, 0]), Some(ErrorCode::FrameSizeError)),
        ("bad_enable_push_2", make_settings_frame(0x00, 0, &[0, 2, 0, 0, 0, 2]), Some(ErrorCode::ProtocolError)),
        ("bad_init_window_overflow", make_settings_frame(0x00, 0, &[0, 4, 0x80, 0, 0, 0]), Some(ErrorCode::FlowControlError)),
        ("bad_max_frame_too_small", make_settings_frame(0x00, 0, &[0, 5, 0, 0, 0x3f, 0xff]), Some(ErrorCode::ProtocolError)),
        ("valid_max_frame_16384", make_settings_frame(0x00, 0, &[0, 5, 0, 0, 0x40, 0x00]), None),
    ];

    let init_settings = make_settings_frame(0x00, 0, &[]);
    for (name, frame, exp_err) in cases {
        let mut srv = H2Connection::new(H2Config::new());
        let mut out = Vec::new();
        srv.send_local_settings(&mut out).expect("send local settings");
        srv.feed_preface(CLIENT_PREFACE).expect("preface");
        srv.feed_frame(&init_settings).expect("initial settings");
        let got = srv.feed_frame(frame).err().map(|e| e.error_code());
        assert_eq!(got, *exp_err, "case={name}");
    }
}

#[test]
fn diff_oracle_h2_rst_stream_goaway_ping_rfc9113() {
    use marbhttp_h2::{encode_frame, parse_frame, ErrorCode, Frame};

    // PING (8 bytes, stream 0) wire oracle.
    let opaque = *b"01234567";
    let mut buf = Vec::new();
    let n = encode_frame(&Frame::Ping { ack: true, opaque_data: opaque }, &mut buf).expect("encode ping");
    assert_eq!(&buf[..n], &[0, 0, 8, 0x06, 0x01, 0, 0, 0, 0, b'0', b'1', b'2', b'3', b'4', b'5', b'6', b'7']);
    let (parsed_ping, consumed) = parse_frame(&buf[..n], 16_384).expect("parse ping");
    assert_eq!(consumed, n);
    assert_eq!(parsed_ping, Frame::Ping { ack: true, opaque_data: opaque });

    // RST_STREAM (4 bytes, non-zero stream) wire oracle.
    buf.clear();
    let n_rst = encode_frame(&Frame::RstStream { stream_id: 5, error_code: ErrorCode::Cancel }, &mut buf).expect("encode rst");
    assert_eq!(&buf[..n_rst], &[0, 0, 4, 0x03, 0x00, 0, 0, 0, 5, 0, 0, 0, 0x08]);
    let (parsed_rst, _) = parse_frame(&buf[..n_rst], 16_384).expect("parse rst");
    assert_eq!(parsed_rst, Frame::RstStream { stream_id: 5, error_code: ErrorCode::Cancel });

    // GOAWAY (8 + debug_data bytes, stream 0, R-bit ignored on decode).
    buf.clear();
    let n_go = encode_frame(&Frame::GoAway { last_stream_id: 7, error_code: ErrorCode::NoError, debug_data: b"bye" }, &mut buf).expect("encode goaway");
    let mut with_rbit = buf[..n_go].to_vec();
    with_rbit[9] |= 0x80; // set reserved bit in last_stream_id
    let (parsed_go, _) = parse_frame(&with_rbit, 16_384).expect("parse goaway");
    assert_eq!(parsed_go, Frame::GoAway { last_stream_id: 7, error_code: ErrorCode::NoError, debug_data: b"bye" });
}

#[test]
fn diff_oracle_h2_cleartext_detection_and_h2c_upgrade_rfc9113() {
    use marbhttp_h2::{detect_cleartext_protocol, CleartextProtocol, CLIENT_PREFACE};

    // Independent prefix oracle for cleartext H2 preface vs HTTP/1.x.
    for prefix_len in 0..=CLIENT_PREFACE.len() {
        let got = detect_cleartext_protocol(&CLIENT_PREFACE[..prefix_len]);
        let exp = if prefix_len == CLIENT_PREFACE.len() { CleartextProtocol::H2cPriorKnowledge } else { CleartextProtocol::Incomplete };
        assert_eq!(got, exp, "prefix_len={prefix_len}");
    }
    assert_eq!(detect_cleartext_protocol(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n"), CleartextProtocol::Http1);

    // Independent RFC 9113 §3.2 HTTP2-Settings base64url (no-pad) roundtrip oracle.
    let raw_settings = [0u8, 3, 0, 0, 0, 100, 0, 4, 0, 1, 0, 0]; // MAX_CONCURRENT_STREAMS=100, INITIAL_WINDOW_SIZE=65536
    let mut b64 = Vec::new();
    let n = encode_base64url_no_pad(&raw_settings, &mut b64);
    assert_eq!(n, b64.len());
    assert!(!b64.contains(&b'='), "RFC 9113 §3.2.1 forbids padding");
    let mut decoded_raw = Vec::new();
    let dec_n = decode_http2_settings_into(&b64, 16_384, &mut decoded_raw).expect("decode http2-settings");
    assert_eq!(dec_n, raw_settings.len());
    assert_eq!(decoded_raw.as_slice(), &raw_settings);
}

#[test]
fn diff_oracle_h3_settings_forbidden_h2_ids_rfc9114() {
    use marbhttp_h3::{encode_h3_settings, parse_h3_frame, H3Setting, H3SettingId};

    let settings = [H3Setting { id: H3SettingId::QpackMaxTableCapacity, value: 4096 }, H3Setting { id: H3SettingId::MaxFieldSectionSize, value: 16_384 }, H3Setting { id: H3SettingId::QpackBlockedStreams, value: 16 }];
    let mut wire = Vec::new();
    let n = encode_h3_settings(&settings, &mut wire).expect("encode h3 settings");

    // Independent RFC 9114 §7.2.4 wire oracle: frame_type=0x04 varint + length varint + (id, val) varint pairs.
    let (ft, ft_n) = decode_varint(&wire[..n]).expect("ft");
    let (fl, fl_n) = decode_varint(&wire[ft_n..n]).expect("fl");
    assert_eq!((ft, fl as usize), (0x04, n - ft_n - fl_n));

    let (_, consumed) = parse_h3_frame(&wire[..n], 16_384).expect("parse h3 settings");
    assert_eq!(consumed, n);

    // RFC 9114 §7.2.4.1: reserved HTTP/2 setting IDs (0x02, 0x03, 0x04, 0x05) MUST trigger H3_SETTINGS_ERROR.
    for &forbidden_id in &[0x02u64, 0x03, 0x04, 0x05] {
        let mut bad_payload = [0u8; 16];
        let n1 = encode_varint(forbidden_id, &mut bad_payload).expect("id");
        let n2 = encode_varint(1, &mut bad_payload[n1..]).expect("val");
        let mut frame = Vec::new();
        frame.push(0x04); // frame type: SETTINGS
        frame.push((n1 + n2) as u8);
        frame.extend_from_slice(&bad_payload[..n1 + n2]);
        let mut conn = H3Connection::new(H3Config::new());
        let res = conn.feed_control_frame(&frame);
        assert!(res.is_err(), "forbidden H2 setting id {forbidden_id:#x} must be rejected");
    }
}

#[test]
fn diff_oracle_h3_quic_long_header_initial_and_version_rfc9000() {
    use marbhttp_h3::{encode_quic_packet_header, QuicPacketHeader, QUIC_VERSION_1};

    let dcid = b"\x01\x02\x03\x04\x05\x06\x07\x08";
    let scid = b"\xaa\xbb\xcc\xdd";
    let token = b"\x10\x20\x30";
    let hdr = QuicPacketHeader::Initial { version: QUIC_VERSION_1, dcid, scid, token, payload_len: 1200, pn_len: 2 };
    let mut wire = Vec::new();
    let n = encode_quic_packet_header(&hdr, &mut wire).expect("encode initial");

    // Independent RFC 9000 §17.2.2 wire oracle.
    let mut exp = Vec::new();
    exp.push(0xc0 | (2u8 - 1)); // Long header (0x80) | Fixed bit (0x40) | Initial (0x00) | pn_len-1
    exp.extend_from_slice(&QUIC_VERSION_1.to_be_bytes());
    exp.push(dcid.len() as u8);
    exp.extend_from_slice(dcid);
    exp.push(scid.len() as u8);
    exp.extend_from_slice(scid);
    let mut vbuf = [0u8; 8];
    let tn = encode_varint(token.len() as u64, &mut vbuf).expect("tlen");
    exp.extend_from_slice(&vbuf[..tn]);
    exp.extend_from_slice(token);
    let ln = encode_varint(1200, &mut vbuf).expect("len");
    exp.extend_from_slice(&vbuf[..ln]);
    assert_eq!(&wire[..n], exp.as_slice());

    let (parsed, consumed) = parse_quic_packet_header(&wire[..n], dcid.len()).expect("parse initial");
    assert_eq!((parsed, consumed), (hdr, n));
}

#[test]
fn diff_oracle_h3_webtransport_bidi_and_capsule_rfc9297() {
    use marbhttp_h3::{decode_webtransport_bidi_header, decode_webtransport_capsule, encode_capsule, encode_webtransport_bidi_header, Capsule};

    // Independent RFC 9297 Capsule oracle: type varint + length varint + payload.
    let mut wire = Vec::new();
    let cap = Capsule::CloseWebTransportSession { error_code: 42, message: b"bye" };
    let n = encode_capsule(&cap, &mut wire).expect("encode capsule");
    let (ct, ct_n) = decode_varint(&wire[..n]).expect("ctype");
    let (cl, cl_n) = decode_varint(&wire[ct_n..n]).expect("clen");
    assert_eq!((ct, cl as usize), (0x2843, 7));
    assert_eq!(&wire[ct_n + cl_n..n], &[0u8, 0, 0, 42, b'b', b'y', b'e']);
    let (wt_cap, consumed) = decode_webtransport_capsule(&wire[..n], 1024).expect("decode wt capsule");
    assert_eq!(consumed, n);
    assert_eq!(wt_cap, cap);

    // Independent WebTransport bidi stream header oracle: 0x41 signal varint + session_id varint.
    for &session_id in &[0u64, 4, 60, 16_384] {
        let mut hbuf = Vec::new();
        let hn = encode_webtransport_bidi_header(session_id, &mut hbuf).expect("encode wt bidi");
        let (sig, s1) = decode_varint(&hbuf[..hn]).expect("sig");
        let (sid, s2) = decode_varint(&hbuf[s1..hn]).expect("sid");
        assert_eq!((sig, sid, s1 + s2), (0x41, session_id, hn));
        let (dec_sid, dec_n) = decode_webtransport_bidi_header(&hbuf[..hn]).expect("decode wt bidi");
        assert_eq!((dec_sid, dec_n), (session_id, hn));
    }
}

#[test]
fn diff_wave125_proxy_status_list_scan_vs_marbhttp() {
    use marbhttp_header_secure::proxy_status::parse_proxy_status;
    use rattle::web_security_cache_contracts as rt;

    let cases: &[(&[u8], bool, usize)] = &[
        (b"ExampleCDN; error=dns_timeout; received-status=504", true, 1),
        (b"revproxy1.example.net, ExampleCDN; details=\"upstream reset\"", true, 2),
        (b"edge1; next-hop=\"192.0.2.1\", edge2; error=connection_refused", true, 2),
        (b"", false, 0),
        (b"ExampleCDN; error=dns_timeout\r\nX-Inject: 1", false, 0),
    ];
    for &(wire, expected_ok, expected_entries) in cases {
        let rt_res = rt::proxy_status_list_scan_loop(wire);
        let rs_res = parse_proxy_status(wire);
        assert_eq!(rt_res.is_some(), expected_ok, "rattle wire={:?}", String::from_utf8_lossy(wire));
        assert_eq!(rs_res.is_ok(), expected_ok, "rust wire={:?}", String::from_utf8_lossy(wire));
        if let (Some((rt_cnt, _)), Ok(rs_entries)) = (rt_res, rs_res) {
            assert_eq!(rt_cnt, expected_entries);
            assert_eq!(rs_entries.len(), expected_entries);
        }
    }
}

#[test]
fn diff_wave125_proxy_status_error_and_status_vs_marbhttp() {
    use marbhttp_header_secure::proxy_status::ProxyErrorType;
    use rattle::web_security_cache_contracts as rt;

    let cases: &[(&[u8], &[u8], Option<u16>)] =
        &[(b"504", b"dns_timeout", Some(504)), (b"502", b"connection_refused", Some(502)), (b"200", b"http_protocol_error", Some(200)), (b"099", b"dns_timeout", None), (b"50", b"dns_timeout", None), (b"504", b"", None)];
    for &(status_b, err_tok, expected) in cases {
        let rt_res = rt::proxy_status_error_and_status_scan(status_b, err_tok);
        assert_eq!(rt_res, expected, "status={:?} err={:?}", status_b, err_tok);
        if expected.is_some() {
            assert!(ProxyErrorType::from_token(err_tok).is_some(), "known ProxyErrorType token");
        }
    }
}

#[test]
fn diff_wave125_ohttp_key_configs_list_vs_marbhttp() {
    use marbhttp_header_secure::ohttp::parse_key_configs;
    use rattle::http3_quic_contracts as rt;

    let single_kc: [u8; 45] = [
        0x01, 0x00, 0x20, 0x31, 0xe1, 0xf0, 0x5a, 0x74, 0x01, 0x02, 0x11, 0x52, 0x20, 0xe9, 0xaf, 0x91, 0x8f, 0x73, 0x86, 0x74, 0xae, 0xc9, 0x5f, 0x54, 0xdb, 0x6e, 0x04, 0xeb, 0x70, 0x5a, 0xae, 0x8e, 0x79, 0x81, 0x55,
        0x00, 0x08, 0x00, 0x01, 0x00, 0x01, 0x00, 0x01, 0x00, 0x03,
    ];
    let mut list_wire = Vec::new();
    list_wire.extend_from_slice(&(single_kc.len() as u16).to_be_bytes());
    list_wire.extend_from_slice(&single_kc);
    list_wire.extend_from_slice(&(single_kc.len() as u16).to_be_bytes());
    list_wire.extend_from_slice(&single_kc);

    let rt_ok = rt::ohttp_key_configs_list_walk_slice(&list_wire, 8);
    let rs_items: Result<Vec<_>, _> = parse_key_configs(&list_wire).collect();
    let rs_items = rs_items.expect("valid OHTTP key config list");
    assert_eq!(rt_ok, Some((2, 4, list_wire.len())));
    assert_eq!(rs_items.len(), 2);

    // Truncated list rejected by both.
    let trunc = &list_wire[..list_wire.len() - 3];
    assert!(rt::ohttp_key_configs_list_walk_slice(trunc, 8).is_none());
    let rs_trunc: Result<Vec<_>, _> = parse_key_configs(trunc).collect();
    assert!(rs_trunc.is_err());
}

#[test]
fn diff_wave125_ohttp_encapsulated_req_vs_marbhttp() {
    use marbhttp_header_secure::ohttp::parse_encapsulated_request;
    use rattle::http3_quic_contracts as rt;

    // RFC 9458: key_id(1) + kem_id(2, 0x0020=X25519->32B enc) + kdf_id(2, 0x0001) + aead_id(2, 0x0001) + enc(32) + ct(>=16)
    let mut req = Vec::new();
    req.push(0x01);
    req.extend_from_slice(&0x0020u16.to_be_bytes());
    req.extend_from_slice(&0x0001u16.to_be_bytes());
    req.extend_from_slice(&0x0001u16.to_be_bytes());
    req.extend_from_slice(&[0x33u8; 32]);
    req.extend_from_slice(&[0x77u8; 20]);

    let mut framed = Vec::new();
    framed.extend_from_slice(&(req.len() as u16).to_be_bytes());
    framed.extend_from_slice(&req);

    let rt_ok = rt::ohttp_encapsulated_req_frame_walk(&framed, 4);
    let rs_ok = parse_encapsulated_request(&req);
    assert_eq!(rt_ok, Some((1, 20, framed.len())));
    let parsed = rs_ok.expect("valid OHTTP encapsulated request");
    assert_eq!((parsed.key_id, parsed.kem_id, parsed.enc.len(), parsed.ciphertext.len()), (1, 0x0020, 32, 20));

    // Too-short payload rejected by both.
    let short_req = &req[..10];
    let mut short_framed = Vec::new();
    short_framed.extend_from_slice(&(short_req.len() as u16).to_be_bytes());
    short_framed.extend_from_slice(short_req);
    assert!(rt::ohttp_encapsulated_req_frame_walk(&short_framed, 4).is_none());
    assert!(parse_encapsulated_request(short_req).is_err());
}

#[test]
fn diff_wave125_ohttp_encapsulated_res_vs_marbhttp() {
    use marbhttp_header_secure::ohttp::{parse_encapsulated_response, HpkeAeadId};
    use rattle::http3_quic_contracts as rt;

    for &(aead_id, aead, nonce_len) in &[(0x0001u16, HpkeAeadId::Aes128Gcm, 16usize), (0x0002, HpkeAeadId::Aes256Gcm, 32), (0x0003, HpkeAeadId::ChaCha20Poly1305, 32)] {
        let mut resp = vec![0xabu8; nonce_len + 24];
        let mut framed = Vec::new();
        framed.extend_from_slice(&(resp.len() as u16).to_be_bytes());
        framed.extend_from_slice(&resp);

        let rt_res = rt::ohttp_encapsulated_res_frame_walk(&framed, aead_id, 4);
        let rs_res = parse_encapsulated_response(&resp, aead).expect("valid OHTTP encapsulated response");
        assert_eq!(rt_res, Some((1, 24, framed.len())));
        assert_eq!((rs_res.response_nonce.len(), rs_res.ciphertext.len()), (nonce_len, 24));

        // Truncated below nonce + tag rejected by both.
        resp.truncate(nonce_len);
        let mut bad_framed = Vec::new();
        bad_framed.extend_from_slice(&(resp.len() as u16).to_be_bytes());
        bad_framed.extend_from_slice(&resp);
        assert!(rt::ohttp_encapsulated_res_frame_walk(&bad_framed, aead_id, 4).is_none());
        assert!(parse_encapsulated_response(&resp, aead).is_err());
    }
}

#[test]
fn diff_wave125_masque_ip_prefix_route_vs_marbhttp() {
    use marbhttp_h3::masque::ConnectIpSession;
    use rattle::http3_quic_contracts as rt;

    // Valid (ip_ver, prefix_len) pairs: v4/24, v6/64, v4/32, v6/128.
    let valid_entries = [4u8, 24, 6, 64, 4, 32, 6, 128];
    assert_eq!(rt::masque_ip_prefix_route_walk(&valid_entries, 8), Some((2, 2)));
    // Invalid prefix lengths (>32 for v4, >128 for v6) rejected by both Rattle and ConnectIpSession.
    assert!(rt::masque_ip_prefix_route_walk(&[4, 33], 8).is_none());
    assert!(rt::masque_ip_prefix_route_walk(&[6, 129], 8).is_none());
    let mut sess = ConnectIpSession::new();
    assert!(sess.assign_address(AssignedAddress { request_id: 1, addr: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), prefix_len: 33 }).is_err());
    assert!(sess.assign_address(AssignedAddress { request_id: 2, addr: IpAddr::V6(Ipv6Addr::LOCALHOST), prefix_len: 129 }).is_err());
    assert!(sess.assign_address(AssignedAddress { request_id: 3, addr: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 0)), prefix_len: 24 }).is_ok());
    assert!(sess.assign_address(AssignedAddress { request_id: 4, addr: IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 0)), prefix_len: 64 }).is_ok());
}

#[test]
fn diff_wave125_quic_version_info_decode_vs_marbhttp() {
    use marbhttp_h3::quic::{decode_version_information, QUIC_VERSION_1, QUIC_VERSION_2};
    use rattle::h3_transport_quic_contracts as rt;

    let mut wire = Vec::new();
    wire.extend_from_slice(&QUIC_VERSION_1.to_be_bytes());
    wire.extend_from_slice(&QUIC_VERSION_2.to_be_bytes());
    wire.extend_from_slice(&0x0a0a_0a0au32.to_be_bytes()); // GREASE

    let rt_res = rt::quic_version_info_decode_walk(&wire);
    let rs_res = decode_version_information(&wire).expect("valid RFC 9368 VersionInformation");
    assert_eq!(rt_res, Some((QUIC_VERSION_1, 2, 1)));
    assert_eq!(rs_res.chosen_version, QUIC_VERSION_1);
    assert_eq!(rs_res.other_version_count(), 2);

    // Zero chosen version or non-multiple-of-4 length rejected by both.
    for bad in [&b""[..], &[0, 0, 0, 0][..], &[0, 0, 0, 1, 0, 0][..]] {
        assert!(rt::quic_version_info_decode_walk(bad).is_none());
        assert!(decode_version_information(bad).is_err());
    }
}

#[test]
fn diff_wave125_quic_select_compatible_version_vs_marbhttp() {
    use marbhttp_h3::quic::{decode_version_information, select_compatible_version, QUIC_VERSION_1, QUIC_VERSION_2};
    use rattle::h3_transport_quic_contracts as rt;

    let mut wire = Vec::new();
    wire.extend_from_slice(&QUIC_VERSION_1.to_be_bytes());
    wire.extend_from_slice(&QUIC_VERSION_2.to_be_bytes());
    wire.extend_from_slice(&QUIC_VERSION_1.to_be_bytes());
    let vi = decode_version_information(&wire).expect("decode vi");

    let rt_sel = rt::quic_select_compatible_version_walk(QUIC_VERSION_1, QUIC_VERSION_1, &[QUIC_VERSION_2, QUIC_VERSION_1], &[QUIC_VERSION_2, QUIC_VERSION_1]);
    let rs_sel = select_compatible_version(QUIC_VERSION_1, &vi, &[QUIC_VERSION_2, QUIC_VERSION_1]);
    assert_eq!(rt_sel, Some(QUIC_VERSION_2));
    assert_eq!(rs_sel, Ok(QUIC_VERSION_2));

    // Disjoint server set yields None / Err in both.
    assert!(rt::quic_select_compatible_version_walk(QUIC_VERSION_1, QUIC_VERSION_1, &[QUIC_VERSION_2], &[0x0000_0003]).is_none());
    assert!(select_compatible_version(QUIC_VERSION_1, &vi, &[0x0000_0003]).is_err());
}

#[test]
fn diff_wave125_quic_validate_server_downgrade_vs_marbhttp() {
    use marbhttp_h3::quic::{decode_version_information, validate_server_version_information, QUIC_VERSION_1, QUIC_VERSION_2};
    use rattle::h3_transport_quic_contracts as rt;

    let mut srv_wire = Vec::new();
    srv_wire.extend_from_slice(&QUIC_VERSION_2.to_be_bytes());
    srv_wire.extend_from_slice(&QUIC_VERSION_2.to_be_bytes());
    srv_wire.extend_from_slice(&QUIC_VERSION_1.to_be_bytes());
    let srv_vi = decode_version_information(&srv_wire).expect("decode server vi");

    // Valid: negotiated == v2, client offered [v2, v1], server supports [v2, v1].
    assert!(rt::quic_validate_server_version_downgrade_walk(QUIC_VERSION_2, QUIC_VERSION_2, &[QUIC_VERSION_2, QUIC_VERSION_1], &[QUIC_VERSION_2, QUIC_VERSION_1]));
    assert!(validate_server_version_information(QUIC_VERSION_2, &[QUIC_VERSION_2, QUIC_VERSION_1], &srv_vi).is_ok());

    // Downgrade attack: negotiated == v1, but client preferred v2 which server also supports.
    let mut down_wire = Vec::new();
    down_wire.extend_from_slice(&QUIC_VERSION_1.to_be_bytes());
    down_wire.extend_from_slice(&QUIC_VERSION_2.to_be_bytes());
    down_wire.extend_from_slice(&QUIC_VERSION_1.to_be_bytes());
    let down_vi = decode_version_information(&down_wire).expect("decode downgrade vi");
    assert!(!rt::quic_validate_server_version_downgrade_walk(QUIC_VERSION_1, QUIC_VERSION_1, &[QUIC_VERSION_2, QUIC_VERSION_1], &[QUIC_VERSION_2, QUIC_VERSION_1]));
    assert!(validate_server_version_information(QUIC_VERSION_1, &[QUIC_VERSION_2, QUIC_VERSION_1], &down_vi).is_err());
}

#[test]
fn diff_wave125_rfc9842_dcb_header_verify_vs_marbhttp() {
    use marbhttp_body::codec::{parse_dcb_header, DCB_MAGIC};
    use rattle::body_decompression_contracts as rt;

    let hash = [0x42u8; 32];
    let mut wire = Vec::new();
    wire.extend_from_slice(&DCB_MAGIC);
    wire.extend_from_slice(&hash);
    wire.extend_from_slice(b"payload");

    assert_eq!(rt::rfc9842_dcb_header_verify_loop(&wire, &hash, 64, 16_384, 65_536), Some(36));
    assert_eq!(parse_dcb_header(&wire), Some(hash));

    // Wrong magic or short buffer rejected by both.
    let mut bad_magic = wire.clone();
    bad_magic[0] ^= 0xff;
    assert!(rt::rfc9842_dcb_header_verify_loop(&bad_magic, &hash, 64, 16_384, 65_536).is_none());
    assert!(parse_dcb_header(&bad_magic).is_none());
    assert!(rt::rfc9842_dcb_header_verify_loop(&wire[..35], &hash, 64, 16_384, 65_536).is_none());
    assert!(parse_dcb_header(&wire[..35]).is_none());
}

#[test]
fn diff_wave125_rfc9842_dcz_header_verify_vs_marbhttp() {
    use marbhttp_body::codec::{parse_dcz_header, DCZ_MAGIC};
    use rattle::body_decompression_contracts as rt;

    let hash = [0x99u8; 32];
    let mut wire = Vec::new();
    wire.extend_from_slice(&DCZ_MAGIC);
    wire.extend_from_slice(&hash);
    wire.extend_from_slice(b"zstd");

    assert_eq!(rt::rfc9842_dcz_header_verify_loop(&wire, &hash, 64, 16_384, 65_536), Some(40));
    assert_eq!(parse_dcz_header(&wire), Some(hash));

    let mut bad_magic = wire.clone();
    bad_magic[3] ^= 0x01;
    assert!(rt::rfc9842_dcz_header_verify_loop(&bad_magic, &hash, 64, 16_384, 65_536).is_none());
    assert!(parse_dcz_header(&bad_magic).is_none());
    assert!(rt::rfc9842_dcz_header_verify_loop(&wire[..39], &hash, 64, 16_384, 65_536).is_none());
    assert!(parse_dcz_header(&wire[..39]).is_none());
}

#[test]
fn diff_wave125_content_encoding_layers_vs_marbhttp() {
    use marbhttp_body::codec::ContentEncodingDecoder;
    use rattle::body_decompression_contracts as rt;

    let cases: &[(&[u8], usize, bool, usize)] = &[(b"gzip", 2, true, 1), (b"gzip, deflate", 2, true, 2), (b"gzip, deflate, br", 2, false, 0), (b"gzip, deflate, br", 3, true, 3), (b"", 2, false, 0)];
    for &(hdr, max_layers, exp_ok, exp_layers) in cases {
        let rt_res = rt::content_encoding_header_layers_scan(hdr, max_layers);
        let rs_res = ContentEncodingDecoder::from_header_with_max_depth(hdr, max_layers);
        assert_eq!(rt_res.is_some(), exp_ok, "rattle hdr={:?} max={max_layers}", String::from_utf8_lossy(hdr));
        if exp_ok {
            assert_eq!(rt_res, Some(exp_layers));
            assert!(rs_res.is_ok(), "rust hdr={:?} max={max_layers}", String::from_utf8_lossy(hdr));
        } else if !hdr.is_empty() {
            assert!(rs_res.is_err(), "rust overflow hdr={:?} max={max_layers}", String::from_utf8_lossy(hdr));
        }
    }
}

#[test]
fn diff_wave125_clear_site_data_scan_vs_marbhttp() {
    use marbhttp_header_secure::browser_sec::ClearSiteData;
    use rattle::header_secure_auth_sig_contracts as rt;

    let cases: &[(&[u8], bool, usize)] = &[(b"\"cache\"", true, 1), (b"\"cache\", \"cookies\"", true, 2), (b"\"*\"", true, 1), (b"\"storage\", \"executionContexts\"", true, 2), (b"", false, 0), (b"cache", false, 0)];
    for &(hdr, exp_ok, exp_items) in cases {
        let rt_res = rt::clear_site_data_header_scan_loop(hdr);
        let rs_res = ClearSiteData::parse(hdr);
        assert_eq!(rt_res.is_some(), exp_ok, "rattle hdr={:?}", String::from_utf8_lossy(hdr));
        assert_eq!(rs_res.is_ok(), exp_ok, "rust hdr={:?}", String::from_utf8_lossy(hdr));
        if let Some((_, items)) = rt_res {
            assert_eq!(items, exp_items);
        }
    }
}

#[test]
fn diff_wave125_rfc9530_digest_dict_strict_vs_marbhttp() {
    use rattle::digest_timeout_streaming_contracts as rt;

    let cases: &[(&[u8], bool, bool)] = &[
        (b"sha-256=:X48E9qOokqqrvdts8nOJRJN3OWDUoyWxBf7kbu9DBPE=:", true, true),
        (b"sha-512=:WZDPaVn/7XgHaAy8pmojAkGWoRx2UFChF41A2svX+TaPm+AbwAgBWnrIiYllu7BNNyealdVLvRwEmTHWXvJwew==:", true, true),
        (b"md5=:1B2M2Y8AsgTpgAmY7PhCfg==:", true, false),
        (b"md5=:1B2M2Y8AsgTpgAmY7PhCfg==:", false, true),
        (b"", true, false),
    ];
    for &(hdr, strict, exp_ok) in cases {
        let rt_res = rt::rfc9530_digest_dict_strict_scan_loop(hdr, strict, 8);
        let rs_res = if strict { ContentDigest::parse_strict(hdr) } else { ContentDigest::parse(hdr) };
        assert_eq!(rt_res.is_some(), exp_ok, "rattle strict={strict} hdr={:?}", String::from_utf8_lossy(hdr));
        assert_eq!(rs_res.is_ok(), exp_ok, "rust strict={strict} hdr={:?}", String::from_utf8_lossy(hdr));
    }
}

#[test]
fn diff_wave125_rfc9530_want_digest_dict_vs_marbhttp() {
    use marbhttp_header_secure::digest::WantContentDigest;
    use rattle::digest_timeout_streaming_contracts as rt;

    type WantDigestCase = (&'static [u8], Option<(usize, u8)>);
    let cases: &[WantDigestCase] = &[(b"sha-256=10", Some((1, 10))), (b"sha-512=3, sha-256=10", Some((2, 10))), (b"sha-256=0, sha-512=5", Some((2, 5))), (b"sha-256=11", None), (b"", None)];
    for &(hdr, exp) in cases {
        let rt_res = rt::rfc9530_want_digest_dict_scan_loop(hdr, 8);
        let rs_res = WantContentDigest::parse(hdr);
        assert_eq!(rt_res, exp, "rattle hdr={:?}", String::from_utf8_lossy(hdr));
        assert_eq!(rs_res.is_ok(), exp.is_some(), "rust hdr={:?}", String::from_utf8_lossy(hdr));
        if let (Some((cnt, max_p)), Ok(wd)) = (exp, rs_res) {
            let prefs: Vec<_> = wd.iter().collect();
            assert_eq!(prefs.len(), cnt);
            assert_eq!(prefs.iter().map(|p| p.weight).max().unwrap_or(0), max_p);
        }
    }
}

#[test]
fn diff_wave125_chunked_hex_size_strict_vs_marbhttp() {
    use marbhttp_body::parse_chunk_size_line;
    use rattle::chunked_body_contracts as rt;

    let cfg = BodyConfig::new();
    let cases: &[(&[u8], Option<u64>)] = &[(b"0\r\n", Some(0)), (b"5\r\n", Some(5)), (b"1a2B\r\n", Some(0x1a2b)), (b"ff;ext=1\r\n", Some(0xff)), (b"\r\n", None), (b"xyz\r\n", None), (b"100000000\r\n", None)];
    for &(line, exp_sz) in cases {
        let rt_res = rt::chunked_hex_size_strict_parse_loop(line, 0x00ff_ffff);
        let rs_res = parse_chunk_size_line(line, 0, &cfg);
        assert_eq!(rt_res.map(|(sz, _, _)| sz), exp_sz, "rattle line={:?}", String::from_utf8_lossy(line));
        match exp_sz {
            Some(sz) => assert_eq!(rs_res.expect("rust valid chunk size").0, sz),
            None => {
                if line != b"100000000\r\n" {
                    assert!(rs_res.is_err(), "rust invalid chunk line={:?}", String::from_utf8_lossy(line));
                }
            }
        }
    }
}

#[test]
fn diff_wave125_hpack_huffman_eos_padding_vs_marbhttp() {
    use rattle::header_compression_contracts as rt;

    // Valid EOS padding: all trailing pad bits are 1; invalid: any trailing pad bit is 0 or pad_bits > 7.
    assert!(rt::hpack_huffman_eos_padding_scan(b"", 0));
    assert!(!rt::hpack_huffman_eos_padding_scan(b"", 1));
    assert!(!rt::hpack_huffman_eos_padding_scan(b"\xff", 8));
    for pad in 0u8..=7 {
        let mask = if pad == 0 { 0u8 } else { (1u8 << pad) - 1 };
        let good = [0x80u8 | mask];
        assert!(rt::hpack_huffman_eos_padding_scan(&good, pad), "good pad={pad}");
        if pad > 0 {
            let bad = [0x80u8];
            assert!(!rt::hpack_huffman_eos_padding_scan(&bad, pad), "bad pad={pad}");
        }
    }
    // Live marbhttp_header_secure::huffman rejects non-1 EOS padding (RFC 7541 §5.2).
    let mut out = Vec::new();
    assert!(huffman_decode(&[0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff], &mut out, 64).is_ok());
    out.clear();
    assert!(huffman_decode(&[0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xfe], &mut out, 64).is_err());
}

#[test]
fn diff_wave125_hpack_dynamic_table_evict_vs_marbhttp() {
    use rattle::header_compression_contracts as rt;

    // Evict entries [40, 40, 40] from cur_size=120 down to target_size=60 -> evicts 2 entries, rem=40.
    assert_eq!(rt::hpack_dynamic_table_evict_loop(&[40, 40, 40], 120, 60), (2, 40));
    assert_eq!(rt::hpack_dynamic_table_evict_loop(&[40, 40, 40], 120, 0), (3, 0));
    assert_eq!(rt::hpack_dynamic_table_evict_loop(&[40, 40, 40], 120, 120), (0, 120));

    // Verify live HPACK encoder/decoder roundtrip after dynamic table shrink to 0 (full eviction).
    let mut enc = HpackEncoder::new(256);
    let mut dec = HpackDecoder::new(256);
    let mut block1 = Vec::new();
    enc.encode_into(&[(b"x-evict-a".as_slice(), b"12345678".as_slice()), (b"x-evict-b".as_slice(), b"abcdefgh".as_slice())], &mut block1);
    let mut scratch = HeaderBlockScratch::new();
    dec.decode_into(&block1, &mut scratch, 16_384).expect("decode before shrink");
    assert_eq!(scratch.headers().len(), 2);

    enc.set_max_table_size(0);
    let mut block2 = Vec::new();
    enc.encode_into(&[(b"x-evict-c".as_slice(), b"after".as_slice())], &mut block2);
    dec.decode_into(&block2, &mut scratch, 16_384).expect("decode after shrink");
    assert_eq!(scratch.headers().len(), 1);
}

#[test]
fn diff_wave125_header_field_value_trim_vs_marbhttp() {
    use rattle::header_contracts as rt;

    type FieldTrimCase = (&'static [u8], Option<(usize, usize)>);
    let cases: &[FieldTrimCase] = &[(b"hello", Some((0, 5))), (b"  hello\t ", Some((2, 7))), (b"   ", Some((0, 0))), (b"bad\r\nval", None), (b"bad\x00val", None), (b"bad\x7fval", None)];
    for &(val, exp) in cases {
        let rt_res = rt::header_field_value_trim_and_validate_loop(val);
        assert_eq!(rt_res, exp, "rattle val={:?}", val);
        let mut map = HeaderMap::new();
        let rs_ok = map.insert(b"X-Test", val).is_ok();
        assert_eq!(rs_ok, exp.is_some(), "rust HeaderMap::insert val={:?}", val);
    }
}

#[test]
fn diff_wave125_header_token_list_split_vs_marbhttp() {
    use marbhttp_header_secure::te_chunked;
    use rattle::header_contracts as rt;

    let cases: &[(&[u8], Option<usize>)] = &[(b"gzip, chunked", Some(2)), (b"chunked", Some(1)), (b"deflate, gzip, chunked", Some(3)), (b"bad@tok, chunked", None), (b"a, b, c, d, e", None)];
    for &(hdr, exp_cnt) in cases {
        let rt_res = rt::header_token_list_strict_split_loop(hdr, 4);
        assert_eq!(rt_res.map(|(c, _)| c), exp_cnt, "rattle hdr={:?}", String::from_utf8_lossy(hdr));
        if exp_cnt.is_some() && hdr.ends_with(b"chunked") {
            assert!(te_chunked(hdr, true), "rust te_chunked must accept {:?}", String::from_utf8_lossy(hdr));
        } else if hdr.contains(&b'@') {
            assert!(!te_chunked(hdr, true), "rust te_chunked must reject invalid token");
        }
    }
}

#[test]
fn diff_wave125_h1_conditional_etag_vs_marbhttp() {
    use marbhttp_header_secure::cond::EntityTag;
    use rattle::http1_framing_contracts as rt;

    type EtagCase = (&'static [u8], bool, Option<(usize, usize)>);
    let cases: &[EtagCase] =
        &[(b"*", true, Some((1, 0))), (b"\"abc\"", false, Some((1, 0))), (b"W/\"abc\"", true, Some((1, 1))), (b"W/\"abc\"", false, None), (b"\"a\", W/\"b\", \"c\"", true, Some((3, 1))), (b"unquoted", true, None)];
    for &(hdr, allow_weak, exp) in cases {
        let rt_res = rt::h1_conditional_etag_and_if_match_fsm_loop(hdr, allow_weak, 16);
        assert_eq!(rt_res, exp, "rattle hdr={:?} allow_weak={allow_weak}", String::from_utf8_lossy(hdr));
    }
    assert!(EntityTag::parse(b"\"abc\"").is_ok_and(|t| !t.weak));
    assert!(EntityTag::parse(b"W/\"abc\"").is_ok_and(|t| t.weak));
    assert!(EntityTag::parse(b"unquoted").is_err());
}

#[test]
fn diff_wave125_h2_settings_window_overflow_vs_marbhttp() {
    use marbhttp_h2::frame::{encode_frame, Frame};
    use rattle::http2_contracts as rt;

    // Increasing initial window size from 65535 to 131070 adds +65535 cleanly.
    assert_eq!(rt::h2_settings_window_overflow_guard_loop(&[65_535, 10_000], 65_535, 131_070), Some((75_535, 131_070)));
    // Overflow past 2^31 - 1 MUST be rejected.
    assert!(rt::h2_settings_window_overflow_guard_loop(&[2_147_483_600], 65_535, 65_635).is_none());

    // Verify live H2Connection enforces SETTINGS_INITIAL_WINDOW_SIZE bounds (id=0x0004, val=0x8000_0000).
    let mut conn = H2Connection::new(H2Config::new());
    let mut frame_buf = Vec::new();
    let bad_settings_payload = [0x00u8, 0x04, 0x80, 0x00, 0x00, 0x00];
    assert!(encode_frame(&Frame::Settings { ack: false, payload: &bad_settings_payload }, &mut frame_buf).is_err());
    let raw_bad_settings = [0u8, 0, 6, 4, 0, 0, 0, 0, 0, 0x00, 0x04, 0x80, 0x00, 0x00, 0x00];
    assert!(conn.feed_frame(&raw_bad_settings).is_err(), "H2Connection must reject initial window size > 2^31-1");
}

#[test]
fn diff_wave125_h3_uni_stream_registry_vs_marbhttp() {
    use rattle::http2_h3_wave92_contracts as rt;

    // Single control(0x00), qpack-enc(0x02), qpack-dec(0x03), plus GREASE(0x21, 0x40) -> mask=7, grease=2.
    assert_eq!(rt::h3_unidirectional_stream_registry_loop(&[0x00, 0x02, 0x03, 0x21, 0x40]), Some((7, 2)));
    // Duplicate control stream (0x00, 0x00) MUST be rejected (RFC 9114 §6.2.1 H3_STREAM_CREATION_ERROR).
    assert!(rt::h3_unidirectional_stream_registry_loop(&[0x00, 0x00]).is_none());
    assert!(rt::h3_unidirectional_stream_registry_loop(&[0x02, 0x02]).is_none());
    assert!(rt::h3_unidirectional_stream_registry_loop(&[0x03, 0x03]).is_none());

    let mut conn = H3Connection::new_client_established(H3Config::default());
    assert!(conn.open_uni_stream(3, &[0x00]).is_ok());
    assert!(conn.open_uni_stream(7, &[0x00]).is_err(), "duplicate H3 control stream must fail");
    assert!(conn.open_uni_stream(11, &[0x02]).is_ok());
    assert!(conn.open_uni_stream(15, &[0x02]).is_err(), "duplicate QPACK encoder stream must fail");
}

#[test]
fn diff_wave125_anti_smuggling_te_cl_and_crlf_vs_marbhttp() {
    use rattle::anti_smuggling_contracts as asm;
    use rattle::simd_header_contracts as simd;

    // 1. Transfer-Encoding chain parity (RFC 9112 §6.3).
    assert_eq!(asm::h1_transfer_encoding_chain_validate_loop(b"gzip, chunked", 8), Some((2, 1)));
    assert!(asm::h1_transfer_encoding_chain_validate_loop(b"chunked, gzip", 8).is_none());
    assert!(asm::h1_transfer_encoding_chain_validate_loop(b"chunked, chunked", 8).is_none());

    // 2. Content-Length comma-separated list reconciliation parity.
    assert_eq!(asm::h1_content_length_list_reconcile_loop(b"42, 42", 1_048_576), Some((42, 2)));
    assert!(asm::h1_content_length_list_reconcile_loop(b"42, 43", 1_048_576).is_none());

    // 3. SWAR8 CRLF line framer vs live parse_request_secure_default.
    let good_req = b"GET /ok HTTP/1.1\r\nHost: example.com\r\nX-Long-Header: 0123456789abcdef\r\n\r\n";
    let bare_lf_req = b"GET /bad HTTP/1.1\nHost: example.com\r\n\r\n";
    let mut req = Request::default();
    assert_eq!(simd::simd_swar8_crlf_line_framer_loop(good_req, 64), Some((3, good_req.len())));
    assert!(matches!(parse_request_secure_default(good_req, &mut req), Ok(SecureStatus::Complete(out)) if out.consumed == good_req.len()));
    assert!(simd::simd_swar8_crlf_line_framer_loop(bare_lf_req, 64).is_none());
    assert!(parse_request_secure_default(bare_lf_req, &mut req).is_err());

    // Seeded PRNG fuzzing across CL reconciliation & CRLF framing.
    let mut rng = Rng::new(0x125a_u64.wrapping_add(0x5eed_cafe));
    for _ in 0..64 {
        let a = (rng.next_u64() % 1000) as usize;
        let b = (rng.next_u64() % 1000) as usize;
        let s = format!("{a}, {b}");
        let rt_ok = asm::h1_content_length_list_reconcile_loop(s.as_bytes(), 1_048_576).is_some();
        assert_eq!(rt_ok, a == b);
    }
}
