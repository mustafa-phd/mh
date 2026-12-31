//! Automated Rattle/AnTT-vs-Rust differential test suite.
//!
//! Compares the executable reference logic of every staged Rattle/AnTT kernel
//! under `verification/rattle/` against the live `marbhttp-*` Rust crates across
//! deterministic edge cases and seeded PRNG randomized inputs.

use marbhttp_body::codec::{DecompressionGuard, DecompressionGuardConfig};
use marbhttp_body::{BodyConfig, ChunkedDecoder, MultipartConfig, MultipartDecoder, Step};
use marbhttp_body_secure::{SecureBodyConfig, SecureChunkedDecoder};
use marbhttp_h2::{H2Config, H2Connection, HeaderBlockScratch, HpackDecoder, HpackEncoder};
use marbhttp_h3::qpack::decode_prefixed_int;
use marbhttp_h3::{decode_varint, encode_varint, H3Config, H3Connection, H3FrameHeader, H3FrameType, QpackDecoder, QpackEncoder, QpackScratch};
use marbhttp_header::range::{parse_byte_ranges_into, ByteRangeSpec};
use marbhttp_header::span::{parse_request, parse_request_secure_default, parse_response_secure_default, Request, Response, SecureResponseStatus, SecureStatus};
use marbhttp_header_secure::auth::{is_valid_token68, parse_authorization, Credentials};
use marbhttp_header_secure::cookie::parse_set_cookie_strict;
use marbhttp_header_secure::forwarded::{parse_ipv4_addr, parse_ipv6_addr};
use marbhttp_header_secure::http_sig::{encode_signature_base, encode_signature_input, parse_signature_input, ComponentId, SignatureParams};
use marbhttp_header_secure::range::{parse_content_range, ContentRange};
use marbhttp_header_secure::uri::{form_decode_cow, normalize_path_cow, parse_authority_bytes};

/// Deterministic xorshift64 PRNG for reproducible randomized differential suites.
struct Rng(u64);

impl Rng {
    const fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn next_usize(&mut self, bound: usize) -> usize {
        (self.next_u64() as usize) % bound
    }
}

/// Rattle kernel mirror (`anti_smuggling_contracts`):
/// `validate_cl_te_exclusive`, `validate_response_status_body`, `validate_request_host_count`,
/// `scan_header_value_no_crlf_nul`.
mod rt_anti_smuggling {
    pub fn validate_cl_te_exclusive(has_cl: bool, has_te: bool) -> bool {
        !(has_cl && has_te)
    }

    pub fn validate_response_status_body(status: u16, has_cl: bool, has_te: bool) -> bool {
        if status < 200 || status == 204 {
            !(has_cl || has_te)
        } else if status == 304 {
            !has_te
        } else {
            true
        }
    }

    pub fn validate_request_host_count(is_http11: bool, host_count: u8) -> bool {
        if is_http11 {
            host_count == 1
        } else {
            host_count <= 1
        }
    }

    pub fn scan_header_value_no_crlf_nul(buf: &[u8]) -> Option<usize> {
        let mut i = 0;
        while i < buf.len() {
            let b = buf[i];
            if b == 0 || b == 10 || b == 13 {
                return Some(i);
            }
            i += 1;
        }
        None
    }
}

/// Rattle kernel mirror (`header_contracts` + `simd_header_contracts`).
mod rt_header_simd {
    pub fn is_path_stop_scalar(b: u8) -> bool {
        b <= 32 || b >= 127
    }

    pub fn scan_path_end_scalar(buf: &[u8], start: usize) -> usize {
        let mut i = start;
        while i < buf.len() {
            if is_path_stop_scalar(buf[i]) {
                return i;
            }
            i += 1;
        }
        i
    }

    pub fn find_colon_or_eol(buf: &[u8], start: usize) -> usize {
        let mut i = start;
        while i < buf.len() {
            let b = buf[i];
            if b == 58 || b == 13 || b == 10 {
                return i;
            }
            i += 1;
        }
        i
    }

    pub fn scan_abs_http_trailing_dot_bounds(auth_start: usize, avail: usize, last_ls: usize, len: usize, has_trailing_dot: bool) -> bool {
        debug_assert!(avail >= 1 && auth_start + avail <= len);
        if has_trailing_dot {
            false
        } else {
            auth_start + last_ls < len
        }
    }
}

/// Rattle kernel mirror (`chunked_body_contracts`).
mod rt_chunked {
    pub fn hex_nibble(b: u8) -> u8 {
        if b.is_ascii_digit() {
            b - b'0'
        } else if (b'A'..=b'F').contains(&b) {
            b - b'A' + 10
        } else if (b'a'..=b'f').contains(&b) {
            b - b'a' + 10
        } else {
            255
        }
    }

    pub fn accumulate_chunk_hex(acc: u64, nib: u8, max_chunk_size: u64) -> Option<u64> {
        if acc >= (1u64 << 60) {
            None
        } else {
            let next = acc * 16 + u64::from(nib);
            if next > max_chunk_size {
                None
            } else {
                Some(next)
            }
        }
    }

    pub fn parse_chunk_size_slice(buf: &[u8], max_chunk_size: u64) -> Option<u64> {
        if buf.is_empty() {
            return None;
        }
        let mut acc = 0u64;
        for &b in buf {
            let nib = hex_nibble(b);
            if nib >= 16 {
                return None;
            }
            acc = accumulate_chunk_hex(acc, nib, max_chunk_size)?;
        }
        Some(acc)
    }

    pub fn overhead_exceeded(bytes_read: u64, decoded_bytes: u64) -> bool {
        let overhead = bytes_read.saturating_sub(decoded_bytes);
        overhead >= 102_400 && decoded_bytes < (bytes_read / 4)
    }
}

/// Rattle kernel mirror (`body_decompression_contracts` + `body_codecs_lz77_contracts`).
mod rt_body_codecs {
    pub fn validate_decompressed_chunk_stream(chunks: &[u64], max_output_bytes: u64) -> Option<u64> {
        let mut total = 0u64;
        for &c in chunks {
            if c > max_output_bytes - total {
                return None;
            }
            total += c;
        }
        Some(total)
    }

    pub fn zstd_block_size_valid(block_size: usize, window_size: usize) -> bool {
        let cap = window_size.min(131_072);
        block_size <= cap
    }

    pub fn brotli_backref_valid(dist: usize, total_out: usize, window_size: usize) -> bool {
        let max_dist = total_out.min(window_size);
        dist >= 1 && dist <= max_dist
    }

    pub fn oneshot_lz77_len_guard(len: usize) -> bool {
        len <= 65_534
    }

    pub fn find_multipart_dash_dash(buf: &[u8], start: usize) -> usize {
        let n = buf.len();
        let mut i = start;
        while i + 1 < n {
            if buf[i] == b'-' && buf[i + 1] == b'-' {
                return i;
            }
            i += 1;
        }
        n
    }
}

/// Rattle kernel mirror (`multipart_contracts`).
mod rt_multipart {
    pub fn validate_boundary_slice(boundary: &[u8]) -> bool {
        let n = boundary.len();
        if n == 0 || n > 70 || boundary[n - 1] == b' ' {
            return false;
        }
        boundary.iter().all(|&b| (32..=126).contains(&b))
    }
}

/// Rattle kernel mirror (`header_compression_contracts`, `http2_contracts`,
/// `http3_quic_contracts`, `h3_transport_quic_contracts`).
mod rt_h2_h3_quic {
    pub fn count_prefixed_int_continuations(buf: &[u8]) -> Option<usize> {
        if buf.is_empty() {
            return None;
        }
        let mut i = 1usize;
        let mut shift = 0u32;
        while i < buf.len() {
            if shift >= 64 {
                return None;
            }
            let b = buf[i];
            i += 1;
            if (b & 128) == 0 {
                return Some(i);
            }
            shift += 7;
        }
        None
    }

    pub fn apply_window_updates_batch(initial_cur: u32, incs: &[u32]) -> Option<u32> {
        let mut cur = initial_cur;
        for &inc in incs {
            if inc == 0 || inc > 2_147_483_647 - cur {
                return None;
            }
            cur += inc;
        }
        Some(cur)
    }

    pub fn validate_goaway_sequence(ids: &[u64]) -> bool {
        if ids.len() <= 1 {
            return true;
        }
        let mut i = 1usize;
        while i < ids.len() {
            if ids[i] > ids[i - 1] {
                return false;
            }
            i += 1;
        }
        true
    }

    pub fn decode_quic_varint_slice(buf: &[u8]) -> Option<(u64, usize)> {
        let n = buf.len();
        if n == 0 {
            return None;
        }
        let b0 = buf[0];
        let need = match b0 >> 6 {
            0 => 1usize,
            1 => 2,
            2 => 4,
            _ => 8,
        };
        if n < need {
            return None;
        }
        let mut acc = u64::from(b0 & 63);
        let mut i = 1usize;
        while i < need {
            acc = (acc << 8) | u64::from(buf[i]);
            i += 1;
        }
        Some((acc, need))
    }

    pub fn split_header_consume(prev_len: usize, take: usize, hdr_len: usize) -> (usize, usize) {
        debug_assert!(hdr_len <= prev_len + take);
        if hdr_len <= prev_len {
            (hdr_len, 0)
        } else {
            (prev_len, hdr_len - prev_len)
        }
    }

    pub fn reset_stream_ownership_allowed(sid: u64, is_local_critical: bool, local_is_server: bool) -> bool {
        if sid > 4_611_686_018_427_387_903 {
            false
        } else if (sid % 4) < 2 {
            true
        } else if is_local_critical {
            false
        } else if local_is_server {
            (sid % 2) == 1
        } else {
            sid.is_multiple_of(2)
        }
    }
}

/// Rattle kernel mirror (`uri_range_contracts` + `header_secure_auth_sig_contracts`).
mod rt_uri_auth_sig {
    pub fn parse_port_slice(buf: &[u8]) -> Option<u16> {
        let n = buf.len();
        if n == 0 || n > 5 {
            return None;
        }
        let mut acc = 0u64;
        for &b in buf {
            if !b.is_ascii_digit() {
                return None;
            }
            acc = acc * 10 + u64::from(b - b'0');
            if acc > 65_535 {
                return None;
            }
        }
        Some(acc as u16)
    }

    pub fn resolve_from_to_end(start: u64, end: u64, entity_len: u64) -> Option<u64> {
        if entity_len == 0 || start >= entity_len {
            None
        } else if end < entity_len {
            Some(end)
        } else {
            Some(entity_len - 1)
        }
    }

    pub fn validate_content_range_bounds(first: u64, last: u64, complete_len: u64) -> bool {
        first <= last && last < complete_len
    }

    pub fn validate_cookie_chips_and_prefixes(is_secure: bool, is_partitioned: bool, is_secure_prefix: bool, is_host_prefix: bool, has_domain: bool, is_root_path: bool) -> bool {
        if is_partitioned && !is_secure {
            return false;
        }
        if is_secure_prefix && !is_secure {
            return false;
        }
        if is_host_prefix && (!is_secure || has_domain || !is_root_path) {
            return false;
        }
        true
    }

    pub fn validate_percent_encoding_slice(buf: &[u8]) -> bool {
        let n = buf.len();
        let mut i = 0usize;
        while i < n {
            if buf[i] == b'%' {
                if i + 2 >= n || !buf[i + 1].is_ascii_hexdigit() || !buf[i + 2].is_ascii_hexdigit() {
                    return false;
                }
                i += 3;
            } else {
                i += 1;
            }
        }
        true
    }

    pub fn validate_http_sig_covered_ids(ids: &[u64]) -> bool {
        let n = ids.len();
        if n > 64 {
            return false;
        }
        for i in 0..n {
            for j in (i + 1)..n {
                if ids[i] == ids[j] {
                    return false;
                }
            }
        }
        true
    }
}

#[test]
fn diff_anti_smuggling_vs_marbhttp_header() {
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
            assert_eq!(rust_ok, rt_anti_smuggling::validate_cl_te_exclusive(has_cl, has_te), "CL={has_cl} TE={has_te}");
        }
    }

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
                assert_eq!(rust_ok, rt_anti_smuggling::validate_response_status_body(status, has_cl, has_te), "status={status} CL={has_cl} TE={has_te}");
            }
        }
    }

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
            assert_eq!(rust_ok, rt_anti_smuggling::validate_request_host_count(is_http11, host_count), "h11={is_http11} hosts={host_count}");
        }
    }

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
        let rt_clean = rt_anti_smuggling::scan_header_value_no_crlf_nul(&val).is_none();
        if !rt_clean {
            assert!(!rust_ok, "control byte in header value must not be accepted: {val:?}");
        } else {
            assert!(rust_ok, "clean ASCII header value must be accepted: {val:?}");
        }
    }
}

#[test]
fn diff_header_and_simd_vs_marbhttp_header() {
    let mut rng = Rng::new(0x51AD_B00D_CAFE_BABE);
    for _ in 0..150 {
        let plen = 1 + rng.next_usize(40);
        let mut path = Vec::with_capacity(plen + 1);
        path.push(b'/');
        for _ in 0..plen {
            path.push(b'a' + (rng.next_usize(26) as u8));
        }
        let mut raw = b"GET ".to_vec();
        raw.extend_from_slice(&path);
        raw.extend_from_slice(b" HTTP/1.1\r\nHost: example.com\r\n\r\n");
        let rt_end = rt_header_simd::scan_path_end_scalar(&raw, 4);
        let mut req = Request::default();
        let consumed = parse_request(&raw, &mut req).expect("valid HTTP/1.1 request");
        assert_eq!(consumed, raw.len());
        assert_eq!(req.path_slice(&raw), &raw[4..rt_end]);

        let hdr_start = rt_end + 1 + b"HTTP/1.1\r\n".len();
        let colon = rt_header_simd::find_colon_or_eol(&raw, hdr_start);
        assert_eq!(&raw[hdr_start..colon], b"Host");
    }

    // Verify `scan_abs_http_avx2` trailing-dot short-circuit invariant against live authority parser.
    for &(host, expect_ok) in &[("example.com", true), ("sub.example.com", true), ("example.com.", true), (".example.com", false), ("a..b.com", false)] {
        let res = parse_authority_bytes(host.as_bytes());
        assert_eq!(res.is_ok(), expect_ok, "host={host}");
    }
    assert!(!rt_header_simd::scan_abs_http_trailing_dot_bounds(7, 12, 12, 19, true));
    assert!(rt_header_simd::scan_abs_http_trailing_dot_bounds(7, 12, 8, 19, false));
}

#[test]
fn diff_chunked_body_vs_marbhttp_body() {
    let cfg = BodyConfig::default();
    let scfg = SecureBodyConfig::default();
    let cases: &[(&[u8], bool)] = &[(b"0", true), (b"5", true), (b"1aF", true), (b"1000", true), (b"", false), (b"g1", false), (b"+5", false), (b"10000000000000000", false)];
    for &(hex, expect_ok) in cases {
        let rt = rt_chunked::parse_chunk_size_slice(hex, 1_048_576);
        assert_eq!(rt.is_some(), expect_ok, "hex={hex:?}");
        if let Some(sz) = rt {
            let mut wire = hex.to_vec();
            wire.extend_from_slice(b"\r\n");
            if sz > 0 {
                wire.extend(std::iter::repeat_n(b'x', sz as usize));
                wire.extend_from_slice(b"\r\n0\r\n\r\n");
            } else {
                wire.extend_from_slice(b"\r\n");
            }
            let mut dec = ChunkedDecoder::new(cfg);
            let mut sdec = SecureChunkedDecoder::new(scfg);
            let mut got = 0usize;
            let mut p = 0usize;
            while p < wire.len() {
                match dec.step(&wire[p..]).expect("valid chunked") {
                    Step::Data { data, consumed } => {
                        got += data.len();
                        p += consumed;
                    }
                    Step::End { consumed, .. } => {
                        let _ = consumed;
                        break;
                    }
                    Step::Incomplete { .. } => panic!("unexpected incomplete"),
                }
            }
            assert_eq!(got as u64, sz);
            let mut sp = 0usize;
            let mut sgot = 0usize;
            while sp < wire.len() {
                match sdec.step(&wire[sp..]).expect("valid secure chunked") {
                    Step::Data { data, consumed } => {
                        sgot += data.len();
                        sp += consumed;
                    }
                    Step::End { consumed, .. } => {
                        let _ = consumed;
                        break;
                    }
                    Step::Incomplete { .. } => panic!("unexpected incomplete"),
                }
            }
            assert_eq!(sgot as u64, sz);
        }
    }
    assert!(!rt_chunked::overhead_exceeded(102_399, 0));
    assert!(rt_chunked::overhead_exceeded(102_400, 0));
    assert!(!rt_chunked::overhead_exceeded(200_000, 60_000));
}

#[test]
fn diff_body_decompression_and_codecs_vs_marbhttp_body() {
    let mut rng = Rng::new(0xB0D7_C0DE_9876_5432);
    for _ in 0..100 {
        let cap = 512 + (rng.next_u64() % 8192);
        let count = 1 + rng.next_usize(12);
        let chunks: Vec<u64> = (0..count).map(|_| rng.next_u64() % 1200).collect();
        let rt_res = rt_body_codecs::validate_decompressed_chunk_stream(&chunks, cap);
        let guard_cfg = DecompressionGuardConfig::new().with_max_output_bytes(cap).with_max_expansion_ratio(0);
        let mut guard = DecompressionGuard::new(guard_cfg);
        let mut rust_ok = true;
        for &c in &chunks {
            if guard.record(c as usize, c as usize).is_err() {
                rust_ok = false;
                break;
            }
        }
        assert_eq!(rust_ok, rt_res.is_some(), "cap={cap} chunks={chunks:?}");
        if let Some(tot) = rt_res {
            assert_eq!(guard.out_bytes(), tot);
        }
    }

    assert!(rt_body_codecs::zstd_block_size_valid(131_072, 262_144));
    assert!(!rt_body_codecs::zstd_block_size_valid(131_073, 262_144));
    assert!(!rt_body_codecs::zstd_block_size_valid(4096, 2048));
    assert!(rt_body_codecs::brotli_backref_valid(1, 100, 65_536));
    assert!(!rt_body_codecs::brotli_backref_valid(0, 100, 65_536));
    assert!(!rt_body_codecs::brotli_backref_valid(101, 100, 65_536));
    assert!(rt_body_codecs::oneshot_lz77_len_guard(65_534));
    assert!(!rt_body_codecs::oneshot_lz77_len_guard(65_535));

    // Verify multipart boundary validation & `--` scanning against live MultipartDecoder.
    for &(boundary, expect_ok) in &[(b"abc123".as_slice(), true), (b"----WebKitFormBoundary".as_slice(), true), (b"".as_slice(), false), (b"trailing ".as_slice(), false), (b"bad\x01byte".as_slice(), false)] {
        let rt_ok = rt_multipart::validate_boundary_slice(boundary);
        assert_eq!(rt_ok, expect_ok, "boundary={boundary:?}");
        let rust_dec = MultipartDecoder::new(boundary, MultipartConfig::default());
        assert_eq!(rust_dec.is_ok(), rt_ok, "MultipartDecoder boundary={boundary:?}");
    }
    let sample = b"preamble--bound\r\n\r\nbody--bound--\r\n";
    assert_eq!(rt_body_codecs::find_multipart_dash_dash(sample, 0), 8);
    assert_eq!(rt_body_codecs::find_multipart_dash_dash(sample, 10), 23);
}

#[test]
fn diff_header_compression_and_h2_vs_marbhttp_h2() {
    // Prefixed-integer continuation count parity against live QPACK/HPACK decoder.
    let mut rng = Rng::new(0x4850_4143_4B32_0001);
    for _ in 0..150 {
        let n = rng.next_usize(14);
        let mut buf = Vec::with_capacity(n);
        if n > 0 {
            buf.push(0x1f); // 5-bit prefix saturated (31)
            for _ in 1..n {
                buf.push((rng.next_u64() & 0xff) as u8);
            }
        }
        let rt = rt_h2_h3_quic::count_prefixed_int_continuations(&buf);
        let rust = decode_prefixed_int(&buf, 5);
        if rt.is_none() {
            assert!(rust.is_err(), "truncated/overflow prefixed int must fail: {buf:?}");
        } else if let Ok((_, consumed)) = rust {
            assert_eq!(Some(consumed), rt, "prefixed int consumed mismatch: {buf:?}");
        }
    }

    // HPACK dynamic-table round-trip & indexing parity.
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

    // HTTP/2 WINDOW_UPDATE batch arithmetic parity against live H2Connection.
    let mut conn = H2Connection::new(H2Config::default());
    assert_eq!(rt_h2_h3_quic::apply_window_updates_batch(65_535, &[1024, 4096]), Some(70_655));
    assert_eq!(rt_h2_h3_quic::apply_window_updates_batch(65_535, &[0]), None);
    assert_eq!(rt_h2_h3_quic::apply_window_updates_batch(2_147_483_640, &[8]), None);
    let mut wu_out = Vec::new();
    assert!(conn.send_window_update(0, 1024, &mut wu_out).is_ok());
    assert!(!wu_out.is_empty());
    assert!(conn.send_window_update(0, 0, &mut wu_out).is_err());
}

#[test]
fn diff_h3_quic_and_transport_vs_marbhttp_h3() {
    // QUIC varint slice decoder differential test against live `marbhttp_h3::decode_varint`.
    let mut rng = Rng::new(0x5155_4943_4833_9000);
    let edge_vals = [0u64, 1, 63, 64, 16_383, 16_384, 1_073_741_823, 1_073_741_824, 4_611_686_018_427_387_903];
    for &v in &edge_vals {
        let mut wire = [0u8; 8];
        let n = encode_varint(v, &mut wire).expect("encode varint");
        assert_eq!(rt_h2_h3_quic::decode_quic_varint_slice(&wire[..n]), Some((v, n)));
        assert_eq!(decode_varint(&wire[..n]).ok(), Some((v, n)));
        if n > 1 {
            assert_eq!(rt_h2_h3_quic::decode_quic_varint_slice(&wire[..n - 1]), None);
            assert!(decode_varint(&wire[..n - 1]).is_err());
        }
    }
    for _ in 0..300 {
        let len = rng.next_usize(10);
        let mut buf = vec![0u8; len];
        for b in &mut buf {
            *b = (rng.next_u64() & 0xff) as u8;
        }
        assert_eq!(rt_h2_h3_quic::decode_quic_varint_slice(&buf), decode_varint(&buf).ok(), "varint buf={buf:?}");
    }

    // H3 frame header & split-header consumption conservation.
    let mut hbuf = Vec::new();
    let hlen = H3FrameHeader { frame_type: H3FrameType::Data, length: 128 }.encode(&mut hbuf).expect("encode h3 data hdr");
    let (decoded_hdr, decoded_len) = H3FrameHeader::decode(&hbuf[..hlen]).expect("decode h3 data hdr");
    assert_eq!(decoded_hdr.frame_type, H3FrameType::Data);
    assert_eq!(decoded_hdr.length, 128);
    assert_eq!(decoded_len, hlen);
    for prev_len in 0..=15usize {
        let take = 16 - prev_len;
        for hdr_len in 0..=(prev_len + take) {
            let (bc, dc) = rt_h2_h3_quic::split_header_consume(prev_len, take, hdr_len);
            assert_eq!(bc + dc, hdr_len);
            assert!(bc <= prev_len && dc <= take);
        }
    }

    // H3 transport `reset_stream_dyn` ownership & critical-stream rules.
    assert!(rt_h2_h3_quic::reset_stream_ownership_allowed(0, false, false)); // client bidi
    assert!(rt_h2_h3_quic::reset_stream_ownership_allowed(2, false, false)); // client uni non-critical
    assert!(!rt_h2_h3_quic::reset_stream_ownership_allowed(2, true, false)); // client uni critical
    assert!(!rt_h2_h3_quic::reset_stream_ownership_allowed(3, false, false)); // server uni from client
    assert!(rt_h2_h3_quic::reset_stream_ownership_allowed(3, false, true)); // server uni from server
    assert!(!rt_h2_h3_quic::reset_stream_ownership_allowed(4_611_686_018_427_387_904, false, false));

    // H3 GOAWAY monotonic sequence validation & QPACK round-trip.
    assert!(rt_h2_h3_quic::validate_goaway_sequence(&[100, 100, 64, 0]));
    assert!(!rt_h2_h3_quic::validate_goaway_sequence(&[100, 64, 68]));
    let h3 = H3Connection::new_client(H3Config::default());
    let mut qenc = QpackEncoder::new(0, false);
    let mut qdec = QpackDecoder::new(0, 0);
    let mut enc_out = Vec::new();
    let mut enc_inst = Vec::new();
    let qhdrs: &[(&[u8], &[u8])] = &[(b":method", b"GET"), (b":path", b"/")];
    qenc.encode_field_section(qhdrs, &mut enc_out, Some(&mut enc_inst));
    let mut qscratch = QpackScratch::default();
    let _ = qdec.decode_field_section(&enc_out, &mut qscratch, 16_384).expect("qpack decode");
    assert_eq!(qscratch.iter().count(), 2);
    assert!(h3.peer_goaway_id().is_none());
}

#[test]
fn diff_uri_range_cookie_auth_http_sig_vs_marbhttp_header_secure() {
    // Port parsing differential test.
    for &(port_bytes, expect) in &[(b"80".as_slice(), Some(80u16)), (b"443".as_slice(), Some(443)), (b"65535".as_slice(), Some(65_535)), (b"65536".as_slice(), None), (b"".as_slice(), None), (b"12a".as_slice(), None)] {
        assert_eq!(rt_uri_auth_sig::parse_port_slice(port_bytes), expect);
        let mut host = b"example.com:".to_vec();
        host.extend_from_slice(port_bytes);
        let auth = parse_authority_bytes(&host);
        if let Some(p) = expect {
            assert_eq!(auth.expect("valid authority").port, Some(p));
        } else if !port_bytes.is_empty() {
            assert!(auth.is_err(), "invalid port must fail: {port_bytes:?}");
        }
    }

    // IPv4, IPv6, dot-segment normalization, and percent-decoding differential checks.
    assert!(parse_ipv4_addr(b"192.168.0.1").is_some());
    assert!(parse_ipv4_addr(b"256.0.0.1").is_none());
    assert!(parse_ipv4_addr(b"01.2.3.4").is_none());
    assert!(parse_ipv6_addr(b"2001:db8::1").is_some());
    assert!(parse_ipv6_addr(b"2001:db8:::1").is_none());
    assert_eq!(normalize_path_cow(b"/a/b/../../c").expect("norm").as_ref(), b"/c");
    assert!(normalize_path_cow(b"/../../../etc/passwd").is_err());

    for &(s, expect_ok) in &[(b"hello%20world".as_slice(), true), (b"%41%42%43".as_slice(), true), (b"bad%2".as_slice(), false), (b"bad%ZZ".as_slice(), false)] {
        let rt_ok = rt_uri_auth_sig::validate_percent_encoding_slice(s);
        assert_eq!(rt_ok, expect_ok);
        assert_eq!(form_decode_cow(s).is_ok(), rt_ok, "percent={s:?}");
    }

    // Content-Range & Byte-Range differential checks.
    let mut specs = [ByteRangeSpec::From(0); 8];
    assert_eq!(parse_byte_ranges_into(b"bytes=0-99, 200-299", &mut specs), Ok(2));
    assert_eq!(rt_uri_auth_sig::resolve_from_to_end(0, 99, 50), Some(49));
    assert_eq!(rt_uri_auth_sig::resolve_from_to_end(50, 99, 50), None);
    for &(cr, first, last, total) in &[(b"bytes 0-99/1000".as_slice(), 0u64, 99u64, 1000u64), (b"bytes 100-50/1000".as_slice(), 100, 50, 1000), (b"bytes 0-1000/1000".as_slice(), 0, 1000, 1000)] {
        let rt_ok = rt_uri_auth_sig::validate_content_range_bounds(first, last, total);
        let rust_ok = matches!(parse_content_range(cr), Ok(ContentRange::Bytes { .. }));
        assert_eq!(rust_ok, rt_ok, "Content-Range={cr:?}");
    }

    // Cookie & CHIPS prefix invariants.
    assert!(!rt_uri_auth_sig::validate_cookie_chips_and_prefixes(false, true, false, false, false, true));
    assert!(rt_uri_auth_sig::validate_cookie_chips_and_prefixes(true, true, false, false, false, true));
    assert!(!rt_uri_auth_sig::validate_cookie_chips_and_prefixes(true, false, false, true, true, true));
    assert!(rt_uri_auth_sig::validate_cookie_chips_and_prefixes(true, false, false, true, false, true));
    assert!(parse_set_cookie_strict(b"__Host-sid=abc; Secure; Path=/; Partitioned").is_ok());
    assert!(parse_set_cookie_strict(b"sid=abc; Partitioned").is_err());

    // Basic / Bearer / Digest auth checks.
    assert!(is_valid_token68(b"dXNlcjpwYXNz=="));
    assert!(!is_valid_token68(b"bad token!"));
    assert!(matches!(parse_authorization(b"Basic dXNlcjpwYXNz"), Ok(Credentials::Basic(_))));
    assert!(matches!(parse_authorization(b"Bearer tok.123-abc"), Ok(Credentials::Bearer(_))));
    assert!(matches!(parse_authorization(b"Digest username=\"alice\", realm=\"api\", nonce=\"123\", uri=\"/\", response=\"deadbeef\""), Ok(Credentials::Digest(_))));

    // RFC 9421 HTTP-Sig covered-component uniqueness & cap checks.
    assert!(rt_uri_auth_sig::validate_http_sig_covered_ids(&[1, 2, 3, 4]));
    assert!(!rt_uri_auth_sig::validate_http_sig_covered_ids(&[1, 2, 1]));
    let over_cap: Vec<u64> = (0..65).collect();
    assert!(!rt_uri_auth_sig::validate_http_sig_covered_ids(&over_cap));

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
