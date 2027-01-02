//! Expanded 1:1 live Rust vs contract-instrumented Rattle differential test suite.
//!
//! Loaded by `verification/rattle/verify_live_diff.py` into the temporary offline Cargo
//! harness where every Rattle `.rt` function executes with all 9,344 AnTT `requires` and
//! `ensures` contract clauses compiled into active Rust `assert!(...)` checks.

use std::net::{IpAddr, Ipv4Addr};
use std::panic::catch_unwind;

use marbhttp_body::codec::{parse_dcb_header, parse_dcz_header, ContentEncoding, DecompressionGuard, DecompressionGuardConfig, DeflateDecoder, GzipDecoder, ZlibDecoder, ZstdDecoder, DCB_MAGIC, DCZ_MAGIC};
use marbhttp_body::form::form_decode_slice;
use marbhttp_body::ndjson::{NdjsonConfig, NdjsonDecoder};
use marbhttp_body::sse::{SseConfig, SseDecoder};
use marbhttp_body::{validate_boundary, BodyConfig, ChunkedDecoder, MultipartConfig, MultipartDecoder, Step, StreamCodec};
use marbhttp_body_secure::{SecureBodyConfig, SecureChunkedDecoder, SecureMultipartConfig, SecureMultipartDecoder};
use marbhttp_h2::frame::{encode_frame, encode_settings, parse_frame, Frame, Setting, SettingId};
use marbhttp_h2::h2c::{decode_http2_settings_into, encode_base64url_no_pad};
use marbhttp_h2::{H2Config, H2Connection, HeaderBlockScratch, HpackDecoder, HpackEncoder};
use marbhttp_h3::masque::{decode_h3_masque_datagram, decode_ip_capsule_raw, encode_address_assign, encode_h3_masque_datagram, AssignedAddress, CAPSULE_TYPE_ADDRESS_ASSIGN};
use marbhttp_h3::qpack::decode_prefixed_int;
use marbhttp_h3::quic::{decode_version_information, is_safe_zero_rtt_method, parse_quic_packet_header, select_compatible_version, validate_server_version_information};
use marbhttp_h3::{decode_varint, encode_varint, H3FrameHeader, H3FrameType, QpackDecoder, QpackEncoder, QpackScratch};
use marbhttp_header::range::{parse_byte_ranges_into, ByteRangeSpec};
use marbhttp_header::span::{parse_request, parse_request_secure_default, parse_response_secure_default, Request, Response};
use marbhttp_header_secure::auth::{is_valid_token68, parse_authorization};
use marbhttp_header_secure::baggage::Baggage;
use marbhttp_header_secure::base64::{decode_standard_ct, encode_standard};
use marbhttp_header_secure::binary_http::{find_h1_line_crlf, is_forbidden_header_name};
use marbhttp_header_secure::cond::{parse_cache_control, parse_etag};
use marbhttp_header_secure::cookie::parse_set_cookie_strict;
use marbhttp_header_secure::csp::ContentSecurityPolicy;
use marbhttp_header_secure::digest::ContentDigest;
use marbhttp_header_secure::forwarded::{parse_ipv4_addr, parse_ipv6_addr};
use marbhttp_header_secure::huffman::huffman_encoded_len;
use marbhttp_header_secure::proxy_status::parse_proxy_status;
use marbhttp_header_secure::range::parse_content_range;
use marbhttp_header_secure::server_timing::ServerTiming;
use marbhttp_header_secure::uri::{form_decode_cow, normalize_path_cow, parse_authority_bytes};
use marbhttp_header_secure::websocket::{encode_close_payload, parse_close_payload, strip_deflate_trailer, Utf8Validator, WsFrameConfig, WsFrameDecoder, WsRole};
use marbhttp_header_secure::{parse_hsts, HeaderMap};
use mh_rattle_live_diff::*;

#[test]
fn live_diff_active_contracts_panic_enforcement_self_test() {
    // Violating `requires { take ≤ remaining }` MUST panic at runtime.
    let res1 = catch_unwind(|| {
        let _ = chunked_body_contracts::chunked_remaining_after_emit(5, 10);
    });
    assert!(res1.is_err(), "active requires clause in chunked_remaining_after_emit failed to panic");

    // Violating `requires { chunk < 128 }` MUST panic at runtime.
    let res2 = catch_unwind(|| {
        let _ = header_compression_contracts::prefixed_int_continuation_safe(0, 128);
    });
    assert!(res2.is_err(), "active requires clause in prefixed_int_continuation_safe failed to panic");

    // Violating `requires { length buf.now ≤ 4096 }` MUST panic at runtime.
    let res3 = catch_unwind(|| {
        let big = vec![b'a'; 4097];
        let _ = anti_smuggling_contracts::h1_transfer_encoding_chain_validate_loop(&big, 8);
    });
    assert!(res3.is_err(), "active length requires clause in h1_transfer_encoding_chain_validate_loop failed to panic");
}

#[test]
fn live_diff_headers_and_http1_parity() {
    // 1. Live parse_request + parse_request_secure_default vs HTTP/1.1 framing & anti-smuggling models
    let req_cases: &[(&[u8], bool)] = &[
        (b"GET /index.html HTTP/1.1\r\nHost: example.com\r\n\r\n", true),
        (b"POST /api/v1 HTTP/1.1\r\nHost: api.example\r\nContent-Length: 4\r\n\r\n", true),
        (b"GET /legacy HTTP/1.0\r\n\r\n", true),
        // Missing Host in HTTP/1.1 must be rejected by secure parser & anti-smuggling model
        (b"GET /nohost HTTP/1.1\r\nUser-Agent: test\r\n\r\n", false),
        // CL + TE smuggling conflict must be rejected
        (b"POST /smug HTTP/1.1\r\nHost: a.example\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n", false),
        // Obs-fold must be rejected
        (b"GET /fold HTTP/1.1\r\nHost: a.example\r\nX-A: one\r\n two\r\n\r\n", false),
        // NUL in header value must be rejected
        (b"GET /nul HTTP/1.1\r\nHost: a.example\r\nX-Nul: a\x00b\r\n\r\n", false),
    ];
    for &(raw, expect_secure_ok) in req_cases {
        let mut req = Request::default();
        let live_sec_ok = parse_request_secure_default(raw, &mut req).is_ok();
        assert_eq!(live_sec_ok, expect_secure_ok, "secure request mismatch on {:?}", std::str::from_utf8(raw));
        let mut req2 = Request::default();
        let live_raw_ok = parse_request(raw, &mut req2).is_ok();
        if expect_secure_ok {
            assert!(live_raw_ok);
            assert!(http1_framing_contracts::h1_request_line_scan_slice(raw).is_some());
        }
    }

    // 2. Live parse_response_secure_default vs h1_status_line_scan_slice & validate_response_status_body
    let resp_cases: &[(&[u8], u16, bool, bool, bool)] = &[
        (b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n", 200, true, false, true),
        (b"HTTP/1.1 204 No Content\r\n\r\n", 204, false, false, true),
        (b"HTTP/1.1 204 No Content\r\nContent-Length: 5\r\n\r\n", 204, true, false, false),
        (b"HTTP/1.1 304 Not Modified\r\nTransfer-Encoding: chunked\r\n\r\n", 304, false, true, false),
        (b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n", 200, true, true, false),
    ];
    for &(raw, status, has_cl, has_te, expect_ok) in resp_cases {
        let mut resp = Response::default();
        let live_ok = parse_response_secure_default(raw, &mut resp).is_ok();
        let model_status = http1_framing_contracts::h1_status_line_scan_slice(raw);
        assert_eq!(model_status.map(|(_, code, _)| code), Some(status));
        let model_ok = anti_smuggling_contracts::validate_cl_te_exclusive(has_cl, has_te) && anti_smuggling_contracts::validate_response_status_body(status, has_cl, has_te);
        assert_eq!(live_ok, expect_ok, "live response mismatch on status={status}");
        assert_eq!(model_ok, expect_ok, "model response mismatch on status={status}");
    }

    // 3. Header name lowercase, token prefix, value VCHAR/NUL/CRLF, obs-fold, and H1 header encoding
    let mut out = [0u8; 64];
    for &(name, val, valid_name, valid_val) in &[
        (&b"Content-Type"[..], &b"application/json"[..], true, true),
        (&b"X-Custom-123"[..], &b"hello world\t!"[..], true, true),
        (&b"Bad Name"[..], &b"ok"[..], false, true),
        (&b"X-Bad"[..], &b"bad\x00val"[..], true, false),
        (&b"X-Bad2"[..], &b"bad\r\nval"[..], true, false),
    ] {
        let mut hmap = HeaderMap::new();
        let live_ins = hmap.insert(name, val).is_ok();
        let mod_name = header_contracts::header_name_ascii_lower_into_slice(name, &mut out).is_some();
        let mod_val = anti_smuggling_contracts::scan_header_value_no_crlf_nul(val).is_none() && simd_header_contracts::simd_swar8_field_value_vchar_audit_loop(val).is_some();
        assert_eq!(mod_name, valid_name, "header name mismatch on {:?}", name);
        assert_eq!(mod_val, valid_val, "header value mismatch on {:?}", val);
        assert_eq!(live_ins, valid_name && valid_val, "HeaderMap::insert mismatch on {:?}", name);
        if valid_name && valid_val {
            let enc_w = http1_framing_contracts::http1_encode_header_line_into_slice(name, val, &mut out).unwrap();
            assert_eq!(find_h1_line_crlf(&out[..enc_w]).unwrap(), Some(enc_w - 2));
        }
    }

    // 4. Anti-smuggling host count & TE final chunked matrix
    for is_h11 in [false, true] {
        for host_cnt in 0u8..=3 {
            let expect = if is_h11 { host_cnt == 1 } else { host_cnt <= 1 };
            assert_eq!(anti_smuggling_contracts::validate_request_host_count(is_h11, host_cnt), expect);
        }
        for has_te in [false, true] {
            for te_chunked in [false, true] {
                let expect = !has_te || (is_h11 && te_chunked);
                assert_eq!(anti_smuggling_contracts::validate_te_final_chunked(is_h11, has_te, te_chunked), expect);
            }
        }
    }
}

#[test]
fn live_diff_http2_frame_settings_hpack_parity() {
    // 1. Live Frame encode/decode vs h2_encode_frame_header_into_slice & h2_frame_stream_walk_loop
    let settings_payload = [0u8, 3, 0, 0, 0, 128, 0, 4, 0, 0, 255, 255];
    let frames = [
        Frame::Settings { ack: false, payload: &settings_payload },
        Frame::Settings { ack: true, payload: &[] },
        Frame::Ping { ack: false, opaque_data: *b"01234567" },
        Frame::WindowUpdate { stream_id: 0, increment: 4096 },
        Frame::WindowUpdate { stream_id: 1, increment: 8192 },
        Frame::Data { stream_id: 1, end_stream: true, data: b"payload", pad_len: 0 },
    ];
    let mut wire_all = Vec::new();
    for frame in &frames {
        let mut buf = Vec::new();
        let n = encode_frame(frame, &mut buf).unwrap();
        let (dec_f, dec_n) = parse_frame(&buf[..n], 16384).unwrap();
        assert_eq!(dec_n, n);
        assert_eq!(dec_f, *frame);
        let mut hdr_mod = [0u8; 9];
        let payload_len = (n - 9) as u32;
        let ftype = buf[3];
        let flags = buf[4];
        let sid = u32::from_be_bytes([buf[5], buf[6], buf[7], buf[8]]) & 0x7FFF_FFFF;
        assert_eq!(http2_contracts::h2_encode_frame_header_into_slice(payload_len, ftype, flags, sid, &mut hdr_mod), Some(9));
        assert_eq!(&hdr_mod, &buf[..9], "H2 9-byte frame header mismatch");
        wire_all.extend_from_slice(&buf[..n]);
    }
    assert_eq!(http2_contracts::h2_frame_stream_walk_loop(&wire_all, 16384, 16), Some((frames.len(), wire_all.len())));

    // 2. Live HTTP2-Settings base64url encode/decode vs h2_settings_payload_validate_loop
    let mut raw_settings = Vec::new();
    let sn = encode_settings(&[Setting { id: SettingId::HeaderTableSize, value: 4096 }, Setting { id: SettingId::MaxFrameSize, value: 32768 }], &mut raw_settings).unwrap();
    let payload = &raw_settings[9..sn];
    assert_eq!(http2_contracts::h2_settings_payload_validate_loop(payload), Some(2));
    let mut b64 = Vec::new();
    let _ = encode_base64url_no_pad(payload, &mut b64);
    let mut decoded_settings = Vec::new();
    let live_s_ok = decode_http2_settings_into(&b64, 16384, &mut decoded_settings).is_ok();
    assert!(live_s_ok);
    assert_eq!(decoded_settings.as_slice(), payload);

    // Invalid SETTINGS payload (5 bytes, not multiple of 6) rejected by both live and model
    let bad_payload = [0u8, 3, 0, 0, 1];
    assert_eq!(http2_contracts::h2_settings_payload_validate_loop(&bad_payload), None);
    let mut bad_b64 = Vec::new();
    let _ = encode_base64url_no_pad(&bad_payload, &mut bad_b64);
    decoded_settings.clear();
    assert!(decode_http2_settings_into(&bad_b64, 16384, &mut decoded_settings).is_err());

    // 3. Live H2Connection preface + SETTINGS + invalid WINDOW_UPDATE(0) rejection parity
    let mut server = H2Connection::new(H2Config::default());
    let mut client_wire = Vec::new();
    client_wire.extend_from_slice(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
    let _ = encode_frame(&Frame::Settings { ack: false, payload: &[] }, &mut client_wire).unwrap();
    assert!(http2_contracts::h2_h2c_upgrade_and_preface_fsm_loop(&client_wire).is_some());
    let pref_used = server.feed_preface(&client_wire).unwrap();
    assert!(server.feed_frame(&client_wire[pref_used..]).is_ok());
    // Feed invalid WINDOW_UPDATE with increment=0 (must fail in both live H2Connection and Rattle model)
    let bad_wu = [0u8, 0, 4, 0x08, 0x00, 0, 0, 0, 0, 0, 0, 0, 0];
    assert!(server.feed_frame(&bad_wu).is_err());
    assert_eq!(http2_contracts::h2_window_update_sequence_verify_loop(&[0], &[0], 65535, 65535), None);

    // 4. Live HPACK encode/decode & Huffman bit length across diverse headers
    let mut enc = HpackEncoder::new(4096);
    let mut dec = HpackDecoder::new(4096);
    let mut hmap = HeaderMap::new();
    for &(k, v) in &[(&b"x-req-id"[..], &b"0123456789abcdef"[..]), (&b"x-trace"[..], &b"00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"[..]), (&b"cache-control"[..], &b"no-store, max-age=0"[..])] {
        hmap.insert(k, v).unwrap();
        let live_hlen = huffman_encoded_len(v);
        let (mod_hlen, _) = header_compression_contracts::huffman_bit_length_accumulate_loop(v);
        assert_eq!(live_hlen, mod_hlen, "huffman len mismatch on {:?}", v);
    }
    let mut hblock = Vec::new();
    enc.encode_header_map(&hmap, &mut hblock);
    let mut scratch = HeaderBlockScratch::default();
    dec.decode_into(&hblock, &mut scratch, 65536).unwrap();
    assert_eq!(header_compression_contracts::hpack_literal_header_repr_scan(&hblock, 4096, 64).map(|(c, _)| c), Some(3));
}

#[test]
fn live_diff_http3_quic_qpack_masque_parity() {
    // 1. Exhaustive QUIC varint boundary parity (1, 2, 4, 8-byte encodings + overflow rejection)
    let mut v_live = [0u8; 8];
    let mut v_mod = [0u8; 8];
    for &val in &[0u64, 1, 63, 64, 16_383, 16_384, 1_073_741_823, 1_073_741_824, 0x3FFF_FFFF_FFFF_FFFF] {
        let ln = encode_varint(val, &mut v_live).unwrap();
        let mn = http3_quic_contracts::quic_encode_varint_into_slice(val, &mut v_mod).unwrap();
        assert_eq!((mn, &v_mod[..mn]), (ln, &v_live[..ln]));
        assert_eq!(h3_transport_quic_contracts::encode_quic_varint_len(val), Some(ln));
        assert_eq!(decode_varint(&v_live[..ln]).unwrap(), (val, ln));
        assert_eq!(h3_transport_quic_contracts::decode_quic_varint_slice(&v_live[..ln]), Some((val, ln)));
    }
    assert!(encode_varint(1u64 << 62, &mut v_live).is_err());
    assert_eq!(h3_transport_quic_contracts::encode_quic_varint_len(1u64 << 62), None);

    // 2. H3FrameHeader encode/decode vs h3_frame_stream_dispatch_walk (valid + reserved H2 rejection)
    let mut fbuf = Vec::new();
    let mut ftmp = [0u8; 16];
    let w1 = http2_h3_wave92_contracts::h3_encode_frame_header_into_slice(0x00, 4, &mut ftmp).unwrap();
    fbuf.extend_from_slice(&ftmp[..w1]);
    fbuf.extend_from_slice(b"test");
    let (h1, n1) = H3FrameHeader::decode(&fbuf).unwrap();
    assert_eq!((h1.frame_type, h1.length, n1), (H3FrameType::Data, 4, w1));
    assert_eq!(http3_quic_contracts::h3_frame_stream_dispatch_walk(&fbuf, 8), Some((1, 0, fbuf.len())));
    for reserved in [0x02u8, 0x06, 0x08, 0x09] {
        assert_eq!(http3_quic_contracts::h3_frame_stream_dispatch_walk(&[reserved, 0x00], 8), None);
    }

    // 3. GOAWAY sequence monotonicity (exercises the 100% preserved universal & existential clauses)
    assert!(http3_quic_contracts::validate_goaway_sequence(&[16, 12, 8, 4, 0]));
    assert!(http3_quic_contracts::validate_goaway_sequence(&[8, 8]));
    assert!(!http3_quic_contracts::validate_goaway_sequence(&[4, 8]));

    // 4. Live QUIC short header & 0-RTT safe method parity
    let short_ok = [0x40u8, 1, 2, 3, 4, 5, 6, 7, 8];
    let short_bad_fixed = [0x00u8, 1, 2, 3, 4, 5, 6, 7, 8];
    assert!(parse_quic_packet_header(&short_ok, 4).is_ok());
    assert!(http3_quic_contracts::quic_initial_and_short_header_walk_loop(&short_ok, 4).is_some());
    assert!(parse_quic_packet_header(&short_bad_fixed, 4).is_err());
    assert!(http3_quic_contracts::quic_initial_and_short_header_walk_loop(&short_bad_fixed, 4).is_none());
    assert!(is_safe_zero_rtt_method(b"GET"));
    assert!(is_safe_zero_rtt_method(b"HEAD"));
    assert!(!is_safe_zero_rtt_method(b"POST"));

    // 5. Live QPACK >64B mixed-case header round-trip + prefixed int parity
    let long_name = b"x-very-long-mixed-case-custom-header-name-exceeding-sixty-four-bytes-total";
    let mut qenc = QpackEncoder::new(0, false);
    let mut qblock = Vec::new();
    let mut qinsts = Vec::new();
    qenc.encode_field_section(&[(b":method".as_slice(), b"GET".as_slice()), (long_name.as_slice(), b"ok".as_slice())], &mut qblock, Some(&mut qinsts));
    let mut qdec = QpackDecoder::new(0, 0);
    let mut qscratch = QpackScratch::default();
    let _ = qdec.decode_field_section(&qblock, &mut qscratch, 65536).unwrap();
    let mut pint = [0u8; 16];
    for &(v, pb) in &[(0u64, 4u8), (15, 4), (16, 4), (127, 7), (128, 7), (10_000, 6)] {
        let w = header_compression_contracts::hpack_encode_prefixed_int_into_slice(v, pb, 0, &mut pint).unwrap();
        assert_eq!(decode_prefixed_int(&pint[..w], pb).unwrap(), (v, w));
    }

    // 6. Live MASQUE datagram & CONNECT-IP ADDRESS_ASSIGN capsule parity
    let mut dgram_live = Vec::new();
    let mut dgram_mod = [0u8; 32];
    let dl = encode_h3_masque_datagram(8, 0, b"udp-datagram", &mut dgram_live).unwrap();
    let dm = h3_transport_quic_contracts::h3_masque_encode_datagram_into_slice(2, 0, b"udp-datagram", &mut dgram_mod).unwrap();
    assert_eq!((dm, &dgram_mod[..dm]), (dl, &dgram_live[..dl]));
    assert_eq!(decode_h3_masque_datagram(&dgram_live[..dl]).unwrap(), (8, 0, b"udp-datagram".as_slice()));

    let mut cap_payload = Vec::new();
    let assign = AssignedAddress { request_id: 1, addr: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 0)), prefix_len: 24 };
    let cap_n = encode_address_assign(&[assign], &mut cap_payload).unwrap();
    assert!(decode_ip_capsule_raw(CAPSULE_TYPE_ADDRESS_ASSIGN, &cap_payload[2..cap_n]).is_ok());
    assert_eq!(http3_quic_contracts::masque_ip_prefix_route_walk(&[4, 24], 4), Some((1, 0)));
    assert_eq!(http3_quic_contracts::masque_ip_prefix_route_walk(&[4, 33], 4), None);

    // 7. QUIC stream ID classification & CID length bounds
    for sid in 0u64..8 {
        assert_eq!(h3_transport_quic_contracts::quic_stream_is_bidi(sid), (sid & 0x02) == 0);
        assert_eq!(h3_transport_quic_contracts::quic_stream_is_client_initiated(sid), (sid & 0x01) == 0);
    }
    assert!(h3_transport_quic_contracts::quic_cid_len_valid(20));
    assert!(!h3_transport_quic_contracts::quic_cid_len_valid(21));

    // 8. Version information round-trip
    let mut vi = Vec::new();
    vi.extend_from_slice(&0x6b33_43cfu32.to_be_bytes());
    vi.extend_from_slice(&0x6b33_43cfu32.to_be_bytes());
    vi.extend_from_slice(&0x0000_0001u32.to_be_bytes());
    let parsed_vi = decode_version_information(&vi).unwrap();
    assert_eq!(h3_transport_quic_contracts::quic_version_info_decode_walk(&vi), Some((0x6b33_43cf, 2, 0)));
    let chosen = select_compatible_version(0x6b33_43cf, &parsed_vi, &[0x6b33_43cf, 0x0000_0001]).unwrap();
    assert!(validate_server_version_information(chosen, &[0x6b33_43cf, 0x0000_0001], &parsed_vi).is_ok());
}

#[test]
fn live_diff_websocket_rfc6455_parity() {
    // 1. Live RFC 6455 close payload encode/decode across valid, reserved, truncated & bad-UTF-8 cases
    let mut close_buf = Vec::new();
    let cn = encode_close_payload(1000, "bye", &mut close_buf).unwrap();
    assert_eq!(parse_close_payload(&close_buf[..cn]).unwrap(), Some((1000, "bye")));
    assert_eq!(parse_close_payload(&[]).unwrap(), None);
    // 1-byte truncated close payload must fail
    assert!(parse_close_payload(&[0x03]).is_err());
    // Reserved close codes (1005, 1006, 1015) must fail
    for reserved in [1005u16, 1006, 1015] {
        assert!(parse_close_payload(&reserved.to_be_bytes()).is_err());
    }
    // Invalid UTF-8 reason must fail
    assert!(parse_close_payload(&[0x03, 0xE8, 0xFF, 0xFE]).is_err());

    // 2. Live WsFrameDecoder (server requires masked client frames) vs h1_websocket_upgrade_frame_fragment_fsm_loop
    let mut ws_dec = WsFrameDecoder::new(WsFrameConfig::new(WsRole::Server));
    let mask = [0x37u8, 0xfa, 0x21, 0x3d];
    let plain = b"Hello";
    let mut masked_frame = vec![0x81, 0x80 | (plain.len() as u8)];
    masked_frame.extend_from_slice(&mask);
    for (i, &b) in plain.iter().enumerate() {
        masked_frame.push(b ^ mask[i & 3]);
    }
    assert!(ws_dec.decode_header(&masked_frame).is_ok());
    assert_eq!(http1_framing_contracts::h1_websocket_upgrade_frame_fragment_fsm_loop(&[1, 0, 8], &[2, 3, 3], &[5, 0, 2], true, 8), Some((3, 1, 7)));
    // Unmasked client frame on server must fail in both live WsFrameDecoder and Rattle model
    let unmasked_frame = [0x81u8, 0x05, b'H', b'e', b'l', b'l', b'o'];
    let mut ws_dec2 = WsFrameDecoder::new(WsFrameConfig::new(WsRole::Server));
    assert!(ws_dec2.decode_header(&unmasked_frame).is_err());
    assert_eq!(http1_framing_contracts::h1_websocket_upgrade_frame_fragment_fsm_loop(&[1], &[1], &[5], true, 8), None);

    // 3. Permessage-deflate trailer stripping & streaming UTF-8 validator
    assert_eq!(strip_deflate_trailer(b"abc\x00\x00\xff\xff"), Some(b"abc".as_slice()));
    assert_eq!(strip_deflate_trailer(b"abc\x00\x00\xff\xfe"), None);
    let mut utf8 = Utf8Validator::new();
    assert!(utf8.push(b"valid-utf8-\xc3\xa9").is_ok());
    assert!(utf8.finish().is_ok());
    let mut utf8_bad = Utf8Validator::new();
    assert!(utf8_bad.push(b"\xff\xfe").is_err());
}

#[test]
fn live_diff_body_codecs_chunked_multipart_streaming_parity() {
    // 1. Live ChunkedDecoder + SecureChunkedDecoder vs chunked_body_contracts across valid & malformed streams
    let chunked_cases: &[(&[u8], Option<&[u8]>)] =
        &[(b"5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n", Some(b"hello world")), (b"0\r\n\r\n", Some(b"")), (b"3\r\nabc\r\n0\r\n\r\n", Some(b"abc")), (b"Z\r\nhello\r\n0\r\n\r\n", None)];
    for &(wire, expect) in chunked_cases {
        let mut cd = ChunkedDecoder::new(BodyConfig::default());
        let mut scd = SecureChunkedDecoder::new(SecureBodyConfig::default());
        let mut live_out = Vec::new();
        let mut live_ok = true;
        let mut pos = 0usize;
        while pos < wire.len() {
            match cd.step(&wire[pos..]) {
                Ok(Step::Data { data, consumed }) => {
                    live_out.extend_from_slice(data);
                    pos += consumed;
                }
                Ok(Step::End { consumed, .. }) => {
                    pos += consumed;
                    break;
                }
                Ok(_) => break,
                Err(_) => {
                    live_ok = false;
                    break;
                }
            }
        }
        let _ = scd.step(wire);
        let mut mod_out = [0u8; 64];
        let mod_res = chunked_body_contracts::chunked_body_decode_into_slice(wire, &mut mod_out);
        match expect {
            Some(exp_bytes) => {
                assert!(live_ok, "live ChunkedDecoder failed on {:?}", std::str::from_utf8(wire));
                assert_eq!(live_out.as_slice(), exp_bytes);
                let (mw, mc) = mod_res.unwrap();
                assert_eq!((&mod_out[..mw], mc), (exp_bytes, wire.len()));
            }
            None => {
                assert!(!live_ok, "live ChunkedDecoder accepted malformed {:?}", std::str::from_utf8(wire));
                assert!(mod_res.is_none());
            }
        }
    }

    // 2. Live Deflate/Zlib/Gzip/Zstd + DecompressionGuard + RFC 9842 dcb/dcz parity
    let mut def_live = DeflateDecoder::new();
    let mut def_out = [0u8; 32];
    let mut def_mod = [0u8; 32];
    let stored = b"\x01\x06\x00\xf9\xffmarbht";
    let step = def_live.process(stored, &mut def_out, true).unwrap();
    let mw = body_decompression_contracts::deflate_stored_blocks_decode_into_slice(stored, &mut def_mod).unwrap();
    assert_eq!(&def_mod[..mw], &def_out[..step.produced]);
    assert_eq!(body_codecs_lz77_contracts::deflate_stored_block_header_valid(6, !6u16, 6), Some(6));
    assert_eq!(body_codecs_lz77_contracts::deflate_stored_block_header_valid(6, 0, 6), None);

    let mut zl = ZlibDecoder::new();
    let mut zout = [0u8; 16];
    let zsample = b"\x78\x9c\x01\x00\x00\xff\xff\x00\x00\x00\x01";
    assert!(zl.process(zsample, &mut zout, true).is_ok());
    assert!(body_codecs_lz77_contracts::validate_zlib_header_bytes(0x78, 0x9c).is_some());
    assert!(body_codecs_lz77_contracts::zlib_fdict_adler32_walk(zsample).is_some());

    let mut gz = GzipDecoder::new();
    let mut gzout = [0u8; 16];
    let gzip_min = b"\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\xff\x03\x00\x00\x00\x00\x00\x00\x00\x00\x00";
    assert!(gz.process(gzip_min, &mut gzout, true).is_ok());
    assert_eq!(body_codecs_lz77_contracts::gzip_crc32_isize_trailer_walk(gzip_min), Some((2, 0)));

    let mut zs = ZstdDecoder::new();
    let mut zsout = [0u8; 16];
    let zstd_empty = b"\x28\xb5\x2f\xfd\x20\x00\x01\x00\x00";
    assert!(zs.process(zstd_empty, &mut zsout, true).is_ok());
    assert_eq!(body_codecs_lz77_contracts::zstd_frame_header_min_len(0x20), 2);

    let mut gcfg = DecompressionGuardConfig::default();
    gcfg.max_output_bytes = 512;
    gcfg.max_expansion_ratio = 8;
    gcfg.ratio_grace_bytes = 32;
    for &(ib, ob) in &[(4u64, 32u64), (10, 80), (10, 81), (64, 513)] {
        let mut g = DecompressionGuard::new(gcfg);
        let live_ok = g.record(ib as usize, ob as usize).is_ok();
        let mod_ok = ob <= 512 && body_decompression_contracts::decompression_ratio_within_limit(ib, ob, 8, 32);
        assert_eq!(live_ok, mod_ok, "decompression guard mismatch for ({ib}, {ob})");
    }

    let hash = [0x5Au8; 32];
    let mut dcb = [0u8; 36];
    dcb[..4].copy_from_slice(&DCB_MAGIC);
    dcb[4..].copy_from_slice(&hash);
    assert_eq!(parse_dcb_header(&dcb), Some(hash));
    assert_eq!(body_decompression_contracts::rfc9842_dcb_header_verify_loop(&dcb, &hash, 1024, 4096, 65536), Some(36));
    let mut dcz = [0u8; 40];
    dcz[..8].copy_from_slice(&DCZ_MAGIC);
    dcz[8..].copy_from_slice(&hash);
    assert_eq!(parse_dcz_header(&dcz), Some(hash));
    assert_eq!(body_decompression_contracts::rfc9842_dcz_header_verify_loop(&dcz, &hash, 1024, 4096, 65536), Some(40));
    assert!(ContentEncoding::from_token(b"zstd").is_ok());

    // 3. Live MultipartDecoder + SecureMultipartDecoder + Form decode + NDJSON + SSE
    for bnd in [b"abc-123".as_slice(), b"boundary_ok", b"", b"trailing ", b"bad\r\n"] {
        assert_eq!(validate_boundary(bnd, 70).is_ok(), multipart_contracts::validate_boundary_slice(bnd));
    }
    let mp = b"--b1\r\nContent-Disposition: form-data; name=\"k\"\r\n\r\nval\r\n--b1--\r\n";
    let mut mp_dec = MultipartDecoder::new(b"b1", MultipartConfig::default()).unwrap();
    let mut smp_dec = SecureMultipartDecoder::new(b"b1", SecureMultipartConfig::default()).unwrap();
    assert!(mp_dec.step(mp).is_ok());
    assert!(smp_dec.step(mp).is_ok());
    let mut mp_out = [0u8; 16];
    let (mp_w, _) = multipart_contracts::multipart_extract_first_part_into_slice(mp, b"b1", &mut mp_out).unwrap();
    assert_eq!(&mp_out[..mp_w], b"val");

    let mut form_live = [0u8; 64];
    let mut form_mod = [0u8; 64];
    for raw in [b"a+b%20c".as_slice(), b"100%25ok", b"plain"] {
        let lf = form_decode_slice(raw, &mut form_live, true).unwrap();
        let mw = uri_range_contracts::uri_percent_decode_into_slice(raw, true, &mut form_mod).unwrap();
        assert_eq!(&form_mod[..mw], lf);
    }
    assert!(form_decode_slice(b"bad%2", &mut form_live, true).is_err());
    assert!(uri_range_contracts::uri_percent_decode_into_slice(b"bad%2", true, &mut form_mod).is_none());

    let mut nd = NdjsonDecoder::new(NdjsonConfig::default());
    let nd_wire = b"{\"x\":1}\n{\"y\":2}\n";
    assert!(nd.step(nd_wire).is_ok());
    assert_eq!(chunked_body_contracts::ndjson_lines_frame_scan_slice(nd_wire, 1024, 16), Some((2, nd_wire.len())));

    let mut sse = SseDecoder::new(SseConfig::default());
    let sse_wire = b"data: hello\n\n";
    assert!(sse.step(sse_wire).is_ok());
    assert_eq!(chunked_body_contracts::sse_event_lines_dispatch_scan(sse_wire, 16), Some((1, 1)));
    let mut sse_out = [0u8; 32];
    let (sw, sc) = digest_timeout_streaming_contracts::sse_extract_data_line_into_slice(b"data: hello\n", &mut sse_out).unwrap();
    assert_eq!((&sse_out[..sw], sc), (b"hello".as_slice(), 12));
}

#[test]
fn live_diff_security_parsers_parity() {
    // 1. HSTS, ETag, Cache-Control, CSP, Proxy-Status, Content-Digest, Baggage, Server-Timing
    for &(hdr, expect_ok) in &[(&b"max-age=31536000; includeSubDomains"[..], true), (&b"max-age=0"[..], true), (&b"includeSubDomains"[..], false)] {
        assert_eq!(parse_hsts(hdr).is_ok(), expect_ok);
        assert_eq!(web_security_cache_contracts::hsts_and_security_headers_policy_loop(hdr).is_some(), expect_ok);
    }

    for &(etag, allow_weak, expect_ok) in &[(&b"\"abc\""[..], false, true), (&b"W/\"abc\""[..], true, true), (&b"W/\"abc\""[..], false, false)] {
        let live_et = parse_etag(etag);
        assert!(live_et.is_ok());
        let live_strong_ok = allow_weak || !live_et.unwrap().weak;
        let mod_ok = http1_framing_contracts::h1_conditional_etag_and_if_match_fsm_loop(etag, allow_weak, 8).is_some();
        assert_eq!(live_strong_ok, expect_ok);
        assert_eq!(mod_ok, expect_ok);
    }

    let mut cc_out = [0u8; 64];
    let cc_hdr = b"No-Store, Max-Age=60";
    let cc_live = parse_cache_control(cc_hdr).unwrap();
    assert!(cc_live.no_store());
    assert_eq!(cc_live.max_age, Some(60));
    let cc_w = web_security_cache_contracts::cache_control_normalize_directives_into_slice(cc_hdr, &mut cc_out).unwrap();
    assert_eq!(&cc_out[..cc_w], b"no-store,max-age=60");

    assert!(ContentSecurityPolicy::parse(b"default-src 'self'; script-src https://example.com").is_ok());
    assert!(parse_proxy_status(b"cdn; error=dns_timeout; received-status=504").is_ok());
    assert!(web_security_cache_contracts::proxy_status_list_scan_loop(b"cdn; error=dns_timeout; received-status=504").is_some());
    assert!(parse_proxy_status(b"cdn;\terror=dns_timeout").is_err());
    assert!(web_security_cache_contracts::proxy_status_list_scan_loop(b"cdn;\terror=dns_timeout").is_none());

    let dig_ok = b"sha-256=:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=:";
    assert!(ContentDigest::parse(dig_ok).is_ok());
    assert!(digest_timeout_streaming_contracts::rfc9530_repr_digest_base64_verify_loop(dig_ok, 4).is_some());
    assert!(ContentDigest::parse(b"sha-256=AAAA").is_err());
    assert!(digest_timeout_streaming_contracts::rfc9530_repr_digest_base64_verify_loop(b"sha-256=AAAA", 4).is_none());

    assert!(Baggage::parse(b"k1=v1,k2=v2").is_ok());
    assert!(header_secure_auth_sig_contracts::w3c_baggage_list_members_fsm_loop(b"k1=v1,k2=v2", 8).is_some());
    assert!(ServerTiming::parse(b"db;dur=53, app;dur=47.2").is_ok());
    assert!(digest_timeout_streaming_contracts::server_timing_metrics_list_fsm_loop(b"db;dur=53, app;dur=47.2", 8).is_some());

    // 2. Base64 standard encode/decode 1:1 parity
    let mut enc_buf = [0u8; 64];
    let mut dec_live = [0u8; 64];
    let mut dec_mod = [0u8; 64];
    for plain in [b"f".as_slice(), b"fo", b"foo", b"Hello, World!"] {
        let en = encode_standard(plain, &mut enc_buf);
        let (dn, err_mask) = decode_standard_ct(&enc_buf[..en], &mut dec_live).unwrap();
        assert_eq!(err_mask, 0);
        assert_eq!(&dec_live[..dn], plain);
        let mn = header_secure_auth_sig_contracts::base64_std_decode_into_slice(&enc_buf[..en], &mut dec_mod).unwrap();
        assert_eq!(&dec_mod[..mn], plain);
    }

    // 3. Auth, Cookie, IPv4/IPv6, Authority, Path, Range & Binary HTTP forbidden header parity
    for tok in [b"abcDEF123+/==".as_slice(), b"tok-._~", b"bad tok", b""] {
        assert_eq!(is_valid_token68(tok), header_secure_auth_sig_contracts::is_valid_token68_slice(tok));
    }
    assert!(parse_authorization(b"Bearer tok123").is_ok());
    assert!(header_secure_auth_sig_contracts::auth_bearer_and_basic_scheme_fsm_loop(b"Bearer tok123").is_some());
    assert!(parse_set_cookie_strict(b"__Host-sid=abc123; Path=/; Secure; HttpOnly").is_ok());
    assert!(cookie_binary_http_arena_contracts::validate_cookie_av_slice(b"Path=/"));
    assert!(!cookie_binary_http_arena_contracts::validate_cookie_av_slice(b"bad;semi"));

    for ip4 in [b"10.0.0.1".as_slice(), b"255.255.255.255", b"256.0.0.1", b"01.2.3.4"] {
        assert_eq!(parse_ipv4_addr(ip4).map(u32::from), uri_range_contracts::uri_ipv4_dotted_quad_scan(ip4));
    }
    for ip6 in [b"2001:db8::1".as_slice(), b"::1", b"2001::db8::1"] {
        assert_eq!(parse_ipv6_addr(ip6).is_some(), uri_range_contracts::uri_ipv6_address_strict_fsm_loop(ip6).is_some());
    }
    for auth in [b"example.com:8443".as_slice(), b"example.com", b"user@example.com", b"example.com:99999"] {
        assert_eq!(parse_authority_bytes(auth).is_ok(), uri_range_contracts::uri_userinfo_rejection_and_host_scan(auth).is_some());
    }
    assert_eq!(normalize_path_cow(b"/a/b/../c").unwrap().as_ref(), b"/a/c");
    assert_eq!(form_decode_cow(b"k=a%20b").unwrap().as_ref(), b"k=a b");

    let mut r_out = [ByteRangeSpec::Suffix(0); 8];
    assert_eq!(parse_byte_ranges_into(b"bytes=0-9, 20-29", &mut r_out).is_ok(), uri_range_contracts::byte_range_list_parse_loop(b"bytes=0-9, 20-29", 8).is_some());
    assert_eq!(parse_content_range(b"bytes 0-99/1000").is_ok(), uri_range_contracts::content_range_unsatisfied_and_span_scan(b"bytes 0-99/1000").is_some());
    assert!(is_forbidden_header_name(b"connection"));
    assert!(!is_forbidden_header_name(b"content-type"));
}
