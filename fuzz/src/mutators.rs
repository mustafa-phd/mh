//! Deterministic, bounded, ABNF/structure-aware custom mutators for `marbhttp` fuzz targets.
//!
//! Every mutator enforces an O(1) per-input ceiling (`MAX_MUTATED_BYTES`) and never exceeds
//! `max_size.min(data.len())`.

/// Hard upper bound on mutated output length to guarantee O(1) per-input resource usage.
pub const MAX_MUTATED_BYTES: usize = 16_384;

/// Deterministic xorshift64 PRNG seeded from libFuzzer's `u32` mutation seed.
#[derive(Clone, Copy, Debug)]
pub struct MutRng(u64);

impl MutRng {
    /// Creates a non-zero PRNG state from a 32-bit seed.
    pub const fn new(seed: u32) -> Self {
        let mixed = (seed as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ 0xA076_1D64_78BD_642F;
        Self(if mixed == 0 { 0x517C_C1B7_2722_0A95 } else { mixed })
    }

    /// Returns the next pseudo-random `u64`.
    pub fn next_u64(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    /// Returns a pseudo-random index in `0..bound` (or `0` if `bound == 0`).
    pub fn below(&mut self, bound: usize) -> usize {
        if bound <= 1 {
            0
        } else {
            (self.next_u64() as usize) % bound
        }
    }

    /// Picks a random element from a non-empty slice.
    pub fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        &items[self.below(items.len())]
    }
}

/// Returns `true` 75% of the time so libFuzzer combines grammar-aware mutation with raw mutation.
pub const fn should_use_grammar_mutator(seed: u32) -> bool {
    (seed & 3) != 0
}

fn effective_max(data: &[u8], max_size: usize) -> usize {
    data.len().min(max_size).min(MAX_MUTATED_BYTES)
}

fn write_mutated(data: &mut [u8], max_size: usize, src: &[u8]) -> usize {
    let limit = effective_max(data, max_size);
    let len = src.len().min(limit);
    data[..len].copy_from_slice(&src[..len]);
    len
}

fn splice_token(rng: &mut MutRng, buf: &mut Vec<u8>, tokens: &[&[u8]], limit: usize) {
    if limit == 0 {
        buf.clear();
        return;
    }
    let tok = *rng.pick(tokens);
    let pos = rng.below(buf.len() + 1);
    buf.splice(pos..pos, tok.iter().copied());
    if buf.len() > limit {
        buf.truncate(limit);
    }
}

fn light_byte_tweak(rng: &mut MutRng, buf: &mut Vec<u8>, limit: usize) {
    if buf.is_empty() {
        if limit > 0 {
            buf.push(rng.next_u64() as u8);
        }
        return;
    }
    match rng.below(4) {
        0 => {
            let idx = rng.below(buf.len());
            buf[idx] ^= 1u8 << (rng.next_u64() & 7);
        }
        1 => {
            let idx = rng.below(buf.len());
            buf[idx] = rng.next_u64() as u8;
        }
        2 if buf.len() > 1 => {
            let idx = rng.below(buf.len());
            buf.remove(idx);
        }
        _ if buf.len() < limit => {
            let idx = rng.below(buf.len() + 1);
            buf.insert(idx, rng.next_u64() as u8);
        }
        _ => {}
    }
}

/// Encodes a QUIC/HTTP/3 RFC 9000 §16 variable-length integer into `out`.
pub fn push_quic_varint(out: &mut Vec<u8>, val: u64) {
    let v = val & 0x3FFF_FFFF_FFFF_FFFF;
    if v < (1 << 6) {
        out.push(v as u8);
    } else if v < (1 << 14) {
        out.extend_from_slice(&((v as u16) | 0x4000).to_be_bytes());
    } else if v < (1 << 30) {
        out.extend_from_slice(&((v as u32) | 0x8000_0000).to_be_bytes());
    } else {
        out.extend_from_slice(&(v | 0xC000_0000_0000_0000).to_be_bytes());
    }
}

/// Encodes an HTTP/2 9-byte frame header plus payload into `out`.
pub fn push_h2_frame(out: &mut Vec<u8>, frame_type: u8, flags: u8, stream_id: u32, payload: &[u8]) {
    let len = payload.len().min(16_384) as u32;
    out.push(((len >> 16) & 0xFF) as u8);
    out.push(((len >> 8) & 0xFF) as u8);
    out.push((len & 0xFF) as u8);
    out.push(frame_type);
    out.push(flags);
    out.extend_from_slice(&(stream_id & 0x7FFF_FFFF).to_be_bytes());
    out.extend_from_slice(&payload[..len as usize]);
}

/// Encodes a channel-tagged record for `fuzz_wt_h3_wire_stateful`.
pub fn push_wt_h3_record(out: &mut Vec<u8>, channel: u8, sid_hint: u8, payload: &[u8]) {
    let len = payload.len().min(4096);
    out.push(channel);
    out.push(sid_hint);
    out.extend_from_slice(&(len as u16).to_be_bytes());
    out.extend_from_slice(&payload[..len]);
}

const HTTP1_METHODS: &[&[u8]] = &[b"GET", b"POST", b"PUT", b"DELETE", b"HEAD", b"OPTIONS", b"CONNECT", b"PATCH", b"TRACE", b"PRI", b"BAD\x00M"];
const HTTP1_TARGETS: &[&[u8]] = &[b"/", b"/v1/items?a=1&b=2", b"http://example.com/a", b"example.com:443", b"*", b"/%2e%2e/etc/passwd", b"/ws"];
const HTTP1_VERSIONS: &[&[u8]] = &[b"HTTP/1.1", b"HTTP/1.0", b"HTTP/1.9", b"HTTP/2.0", b"HTTP/0.9"];
const HTTP1_STATUS_LINES: &[&[u8]] =
    &[b"HTTP/1.1 200 OK", b"HTTP/1.1 100 Continue", b"HTTP/1.1 101 Switching Protocols", b"HTTP/1.1 204 No Content", b"HTTP/1.1 304 Not Modified", b"HTTP/1.0 400 Bad Request", b"HTTP/1.1 503 Service Unavailable"];
const HTTP1_HEADER_LINES: &[&[u8]] = &[
    b"Host: example.com\r\n",
    b"Host: evil.example\r\n",
    b"Content-Length: 5\r\n",
    b"Content-Length: 7\r\n",
    b"Content-Length: +5\r\n",
    b"Transfer-Encoding: chunked\r\n",
    b"Transfer-Encoding: gzip, chunked\r\n",
    b"Transfer-Encoding: chunked, chunked\r\n",
    b"Connection: keep-alive\r\n",
    b"Connection: Upgrade, HTTP2-Settings\r\n",
    b"Upgrade: h2c\r\n",
    b"Upgrade: websocket\r\n",
    b"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n",
    b"Sec-WebSocket-Version: 13\r\n",
    b"Sec-WebSocket-Extensions: permessage-deflate; client_max_window_bits=15\r\n",
    b"HTTP2-Settings: AAMAAABkAAQCAAAAAAIAAAAA\r\n",
    b" Content-Length: 5\r\n",
    b"X-Space : 1\r\n",
    b"X-Tab\t: 1\r\n",
    b"X-Nul: a\x00b\r\n",
    b"X-Bare-LF: 1\n",
    b"Expect: 100-continue\r\n",
];

/// ABNF-aware HTTP/1.1 request/response mutator (RFC 9112 + smuggling edge cases).
pub fn mutate_http1(data: &mut [u8], size: usize, max_size: usize, seed: u32) -> usize {
    let limit = effective_max(data, max_size);
    if limit == 0 {
        return 0;
    }
    let mut rng = MutRng::new(seed);
    let mut buf = data[..size.min(data.len()).min(limit)].to_vec();
    if buf.is_empty() || rng.below(10) == 0 {
        buf.clear();
        if rng.below(2) == 0 {
            buf.extend_from_slice(rng.pick(HTTP1_METHODS));
            buf.push(b' ');
            buf.extend_from_slice(rng.pick(HTTP1_TARGETS));
            buf.push(b' ');
            buf.extend_from_slice(rng.pick(HTTP1_VERSIONS));
            buf.extend_from_slice(b"\r\n");
        } else {
            buf.extend_from_slice(rng.pick(HTTP1_STATUS_LINES));
            buf.extend_from_slice(b"\r\n");
        }
        for _ in 0..1 + rng.below(4) {
            buf.extend_from_slice(rng.pick(HTTP1_HEADER_LINES));
        }
        buf.extend_from_slice(b"\r\n");
        return write_mutated(data, max_size, &buf);
    }

    match rng.below(5) {
        0 => {
            // Mutate start line (method/target/version or status line).
            if let Some(eol) = buf.windows(2).position(|w| w == b"\r\n") {
                let mut head = Vec::with_capacity(64);
                if buf.starts_with(b"HTTP/") && rng.below(3) != 0 {
                    head.extend_from_slice(rng.pick(HTTP1_STATUS_LINES));
                } else {
                    head.extend_from_slice(rng.pick(HTTP1_METHODS));
                    head.push(b' ');
                    head.extend_from_slice(rng.pick(HTTP1_TARGETS));
                    head.push(b' ');
                    head.extend_from_slice(rng.pick(HTTP1_VERSIONS));
                }
                buf.splice(..eol, head);
            } else {
                splice_token(&mut rng, &mut buf, HTTP1_HEADER_LINES, limit);
            }
        }
        1 => {
            // Insert an RFC 9112 or smuggling header line before the header terminator.
            let insert_at = buf.windows(4).position(|w| w == b"\r\n\r\n").map_or(buf.len(), |p| p + 2);
            let hdr = *rng.pick(HTTP1_HEADER_LINES);
            buf.splice(insert_at..insert_at, hdr.iter().copied());
        }
        2 => {
            // Duplicate or remove a header line.
            let crlfs: Vec<usize> = buf.windows(2).enumerate().filter_map(|(i, w)| (w == b"\r\n").then_some(i + 2)).collect();
            if crlfs.len() >= 2 {
                let idx = rng.below(crlfs.len() - 1);
                let (s, e) = (crlfs[idx], crlfs[idx + 1]);
                if rng.below(2) == 0 && e > s {
                    let line = buf[s..e].to_vec();
                    buf.splice(e..e, line);
                } else {
                    buf.drain(s..e);
                }
            }
        }
        3 => {
            // Toggle CRLF <-> bare LF or inject obs-fold.
            if let Some(pos) = buf.windows(2).position(|w| w == b"\r\n") {
                if rng.below(2) == 0 {
                    buf.remove(pos);
                } else {
                    buf.insert(pos + 2, b' ');
                }
            }
        }
        _ => light_byte_tweak(&mut rng, &mut buf, limit),
    }

    write_mutated(data, max_size, &buf)
}

const BODY_TOKENS: &[&[u8]] = &[
    b"0\r\n\r\n",
    b"5\r\nhello\r\n",
    b"4;ext=1\r\nWiki\r\n",
    b"ffffffffffffffff\r\n\r\n",
    b"10000000000000000\r\n\r\n",
    b"Content-Length: 5\r\n",
    b"Transfer-Encoding: chunked\r\n",
    b"X-Trailer: ok\r\n",
    b"\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\x03",
    b"\x78\x9c",
    b"\x28\xb5\x2f\xfd",
    b"\x50\x2a\x4d\x18\x00\x00\x00\x00",
    b"\xff\x44\x43\x42",
    b"\x5e\x2a\x4d\x18\x20\x00\x00\x00",
    b"--bnd\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nval\r\n--bnd--\r\n",
    b"event: msg\ndata: hi\nid: 1\nretry: 500\n\n",
    b"a=1&b=hello+world%21&c=%GG",
    b"\x81\x85\x37\xfa\x21\x3d\x7f\x9f\x4d\x51\x58",
    b"\x88\x02\x03\xe8",
    b"\xc1\x03\x02\x00\x00",
];

/// Structure-aware mutator for chunked framing, compression codecs (including RFC 9842 `dcb`/`dcz`), multipart/form/SSE, and WebSocket frames.
pub fn mutate_body(data: &mut [u8], size: usize, max_size: usize, seed: u32) -> usize {
    let limit = effective_max(data, max_size);
    if limit == 0 {
        return 0;
    }
    let mut rng = MutRng::new(seed);
    let mut buf = data[..size.min(data.len()).min(limit)].to_vec();
    match rng.below(6) {
        0 => {
            // Build or prepend a valid/adversarial chunked frame sequence.
            let chunk_len = rng.below(24);
            let mut out = format!("{chunk_len:x}").into_bytes();
            if rng.below(3) == 0 {
                out.extend_from_slice(b";ext=\"v\"");
            }
            out.extend_from_slice(b"\r\n");
            for i in 0..chunk_len {
                out.push(b'a' + ((i as u8) % 26));
            }
            out.extend_from_slice(b"\r\n");
            out.extend_from_slice(&buf);
            if !out.ends_with(b"0\r\n\r\n") && rng.below(2) == 0 {
                out.extend_from_slice(b"0\r\n\r\n");
            }
            buf = out;
        }
        1 => {
            // Construct or mutate a WebSocket RFC 6455 frame (masked/unmasked/close/permessage-deflate).
            let opcodes = [0x0u8, 0x1, 0x2, 0x8, 0x9, 0xa, 0x3];
            let fin = if rng.below(3) == 0 { 0x00 } else { 0x80 };
            let rsv1 = if rng.below(4) == 0 { 0x40 } else { 0x00 };
            let opcode = *rng.pick(&opcodes);
            let masked = rng.below(2) == 0;
            let plen = buf.len().min(64);
            let mut frame = Vec::with_capacity(plen + 10);
            frame.push(fin | rsv1 | opcode);
            frame.push((if masked { 0x80 } else { 0 }) | (plen as u8));
            if masked {
                let mask = [0x37, 0xfa, 0x21, 0x3d];
                frame.extend_from_slice(&mask);
                for (i, &b) in buf[..plen].iter().enumerate() {
                    frame.push(b ^ mask[i & 3]);
                }
            } else {
                frame.extend_from_slice(&buf[..plen]);
            }
            buf = frame;
        }
        2 => {
            // Construct or mutate an RFC 9842 dcb (36B header) or dcz (40B header) wire frame.
            let is_dcb = rng.below(2) == 0;
            let mut sha = bench::diff_oracle::fuzz_rfc9842_dict_sha256();
            let mut frame = Vec::with_capacity(40 + buf.len().min(256));
            if is_dcb {
                frame.extend_from_slice(b"\xffDCB");
            } else {
                frame.extend_from_slice(b"\x5e\x2a\x4d\x18\x20\x00\x00\x00");
            }
            match rng.below(4) {
                0 => {
                    // Valid magic + matching dictionary SHA-256 + mutated body payload.
                    frame.extend_from_slice(&sha);
                    frame.extend_from_slice(&buf[..buf.len().min(256)]);
                }
                1 => {
                    // Flip a hash bit to exercise SHA-256 mismatch rejection.
                    let bit_idx = rng.below(32);
                    sha[bit_idx] ^= 1u8 << (rng.next_u64() & 7);
                    frame.extend_from_slice(&sha);
                    frame.extend_from_slice(&buf[..buf.len().min(128)]);
                }
                2 => {
                    // Flip a magic byte to exercise invalid magic rejection.
                    frame[0] ^= 0x01;
                    frame.extend_from_slice(&sha);
                    frame.extend_from_slice(&buf[..buf.len().min(128)]);
                }
                _ => {
                    // Truncated header before full 32-byte SHA-256 hash.
                    let cut = rng.below(32);
                    frame.extend_from_slice(&sha[..cut]);
                }
            }
            buf = frame;
        }
        3 | 4 => splice_token(&mut rng, &mut buf, BODY_TOKENS, limit),
        _ => light_byte_tweak(&mut rng, &mut buf, limit),
    }
    write_mutated(data, max_size, &buf)
}

const HEADER_TOKENS: &[&[u8]] = &[
    b", ",
    b"; ",
    b"=",
    b"\"",
    b"W/\"v1\"",
    b"max-age=3600, stale-while-revalidate=60",
    b"__Host-sid=1; Path=/; Secure; HttpOnly; SameSite=None; Partitioned",
    b"bytes=0-499, 500-999, -100",
    b"bytes=18446744073709551615-",
    b"https://[::1]:8443/v1/../a?k=%2e%2e#frag",
    b"http://evil.com\\@good.com/",
    b"Thu, 29 Feb 2024 23:59:60 GMT",
    b"permessage-deflate; client_max_window_bits=15; server_no_context_takeover",
    b"dGhlIHNhbXBsZSBub25jZQ==",
    b"sha-256=:X48E9qOokqqrvdts8nOJRJN3OWDUoyWxBf7kbu9DBPE=:",
    b"sig1=(\"@method\" \"@path\");created=1618884473;keyid=\"k1\";alg=\"ed25519\"",
    b"u=0, i",
    b"h3=\":443\"; ma=86400; persist=1",
    b"for=192.0.2.60;proto=https;by=\"[2001:db8::1]\"",
    b"OriginCache; hit; ttl=45, \"CDN\"; fwd=miss; stored",
    b"default-src 'self'; script-src 'nonce-abc'",
    b"00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
    b"attachment; filename*=UTF-8''hello%20world.txt",
    b"match=\"/app/*.js\", id=\"v1\", type=raw",
];

/// ABNF-guided mutator for HTTP header, cookie, range, URI, SFV, signature, digest, and WebSocket parsers.
pub fn mutate_headers(data: &mut [u8], size: usize, max_size: usize, seed: u32) -> usize {
    let limit = effective_max(data, max_size);
    if limit == 0 {
        return 0;
    }
    let mut rng = MutRng::new(seed);
    let mut buf = data[..size.min(data.len()).min(limit)].to_vec();
    match rng.below(4) {
        0 => {
            buf.clear();
            buf.extend_from_slice(rng.pick(HEADER_TOKENS));
        }
        1 | 2 => splice_token(&mut rng, &mut buf, HEADER_TOKENS, limit),
        _ => light_byte_tweak(&mut rng, &mut buf, limit),
    }
    write_mutated(data, max_size, &buf)
}

const HPACK_SNIPPETS: &[&[u8]] = &[
    b"\x82\x86\x84\x41\x8c\xf1\xe3\xc2\xe5\xf2\x3a\x6b\xa0\xab\x90\xf4\xff",
    b"\x20\x3f\xe1\x1f\x82\x87\x84",
    b"\x88\x5f\x04text",
    b"\x40\x06x-fuzz\x05value\xbe",
    b"\x00\x07:method\x07CONNECT\x40\x09:protocol\x0cwebtransport\x87\x84\x41\x0alocal.test",
];

/// Structure-aware HTTP/2 frame and HPACK block mutator.
pub fn mutate_h2(data: &mut [u8], size: usize, max_size: usize, seed: u32) -> usize {
    let limit = effective_max(data, max_size);
    if limit == 0 {
        return 0;
    }
    let mut rng = MutRng::new(seed);
    let mut buf = data[..size.min(data.len()).min(limit)].to_vec();
    if buf.len() < 9 || rng.below(4) == 0 {
        buf.clear();
        let ftype = *rng.pick(&[0x00u8, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x10]);
        let flags = match ftype {
            0x01 => *rng.pick(&[0x04u8, 0x05, 0x00, 0x0c, 0x24]),
            0x04 | 0x06 => *rng.pick(&[0x00u8, 0x01]),
            0x09 => *rng.pick(&[0x00u8, 0x04]),
            _ => *rng.pick(&[0x00u8, 0x01, 0x08]),
        };
        let sid = match ftype {
            0x04 | 0x06 | 0x07 => 0,
            0x08 => *rng.pick(&[0u32, 1, 3]),
            _ => *rng.pick(&[1u32, 3, 5, 2, 0]),
        };
        let payload: Vec<u8> = match ftype {
            0x01 | 0x09 => (*rng.pick(HPACK_SNIPPETS)).to_vec(),
            0x03 => 0x0000_0008u32.to_be_bytes().to_vec(),
            0x04 if flags == 0 => vec![0x00, 0x01, 0x00, 0x00, 0x10, 0x00, 0x00, 0x04, 0x00, 0x01, 0x00, 0x00],
            0x04 => Vec::new(),
            0x06 => b"12345678".to_vec(),
            0x07 => vec![0, 0, 0, 1, 0, 0, 0, 0, b'o', b'k'],
            0x08 => (*rng.pick(&[0u32, 1, 4096, 0x7FFF_FFFF])).to_be_bytes().to_vec(),
            0x10 => {
                let mut p = 1u32.to_be_bytes().to_vec();
                p.extend_from_slice(b"u=0, i");
                p
            }
            _ => b"hello".to_vec(),
        };
        push_h2_frame(&mut buf, ftype, flags, sid, &payload);
        return write_mutated(data, max_size, &buf);
    }

    // Mutate payload and keep the 24-bit HTTP/2 length header synchronized (unless intentionally testing framing).
    if rng.below(3) == 0 && buf.len() >= 9 {
        buf[3] = *rng.pick(&[0x00u8, 0x01, 0x03, 0x04, 0x06, 0x07, 0x08, 0x09, 0x10]);
        buf[4] ^= 1u8 << rng.below(6);
    } else {
        light_byte_tweak(&mut rng, &mut buf, limit);
    }
    if buf.len() >= 9 && rng.below(5) != 0 {
        let plen = (buf.len() - 9).min(16_384) as u32;
        buf[0] = ((plen >> 16) & 0xFF) as u8;
        buf[1] = ((plen >> 8) & 0xFF) as u8;
        buf[2] = (plen & 0xFF) as u8;
    }
    write_mutated(data, max_size, &buf)
}

const QPACK_ENC_SNIPPETS: &[&[u8]] = &[b"\x3f\xe1\x1f", b"\xc0\x05hello", b"\x46x-fuzz\x04test", b"\x00", b"\x3f\x00"];
const QPACK_DEC_SNIPPETS: &[&[u8]] = &[b"\x80", b"\x84", b"\x40", b"\x01", b"\x3f\x01"];
const QPACK_FIELD_SECTIONS: &[&[u8]] = &[b"\x00\x00\xd1\xd7\x50\x0bexample.com\xc1", b"\x00\x00\xd9", b"\x02\x00\x80\xd1\xd7\xc1", b"\x00\x00\xd1\xd7\x50\x0afuzz.local\xc1\x27\x02:protocol\x0cwebtransport"];

/// Structure-aware HTTP/3, QPACK, and WebTransport capsule/datagram mutator.
pub fn mutate_h3_wt(data: &mut [u8], size: usize, max_size: usize, seed: u32) -> usize {
    let limit = effective_max(data, max_size);
    if limit == 0 {
        return 0;
    }
    let mut rng = MutRng::new(seed);
    let mut buf = data[..size.min(data.len()).min(limit)].to_vec();
    match rng.below(5) {
        0 => {
            // Length-prefixed HTTP/3 frame (DATA / HEADERS / SETTINGS / GOAWAY / CANCEL_PUSH / MAX_PUSH_ID / PRIORITY_UPDATE).
            let mut out = Vec::with_capacity(64);
            let ftype = *rng.pick(&[0x00u64, 0x01, 0x03, 0x04, 0x07, 0x0d, 0x0f0700]);
            let mut payload = Vec::new();
            match ftype {
                0x00 => payload.extend_from_slice(b"h3data"),
                0x01 => payload.extend_from_slice(rng.pick(QPACK_FIELD_SECTIONS)),
                0x04 => {
                    push_quic_varint(&mut payload, 0x01);
                    push_quic_varint(&mut payload, 4096);
                    push_quic_varint(&mut payload, 0x07);
                    push_quic_varint(&mut payload, 8);
                    push_quic_varint(&mut payload, 0x08);
                    push_quic_varint(&mut payload, 1);
                    push_quic_varint(&mut payload, 0x33);
                    push_quic_varint(&mut payload, 1);
                    push_quic_varint(&mut payload, 0x2b60_3742);
                    push_quic_varint(&mut payload, 4);
                }
                0x03 | 0x07 | 0x0d => push_quic_varint(&mut payload, rng.below(16) as u64),
                _ => {
                    push_quic_varint(&mut payload, 0);
                    payload.extend_from_slice(b"u=1, i");
                }
            }
            push_quic_varint(&mut out, ftype);
            push_quic_varint(&mut out, payload.len() as u64);
            out.extend_from_slice(&payload);
            buf = out;
        }
        1 => {
            // RFC 9297 / WebTransport capsule.
            let mut out = Vec::with_capacity(48);
            let ctype = *rng.pick(&[0x00u64, 0x2843, 0x78ae, 0x190b_4d39, 0x190b_4d3a, 0x190b_4d3b, 0x190b_4d3d, 0x190b_4d3e, 0x190b_4d3f]);
            let mut payload = Vec::new();
            match ctype {
                0x00 => payload.extend_from_slice(b"dgram"),
                0x2843 => {
                    payload.extend_from_slice(&0u32.to_be_bytes());
                    payload.extend_from_slice(b"bye");
                }
                0x78ae => {}
                0x190b_4d3b => {
                    push_quic_varint(&mut payload, 0);
                    payload.extend_from_slice(b"wt-stream");
                }
                _ => push_quic_varint(&mut payload, 1024),
            }
            push_quic_varint(&mut out, ctype);
            push_quic_varint(&mut out, payload.len() as u64);
            out.extend_from_slice(&payload);
            buf = out;
        }
        2 => {
            // QPACK encoder or decoder stream instruction.
            let snippet = if rng.below(2) == 0 { rng.pick(QPACK_ENC_SNIPPETS) } else { rng.pick(QPACK_DEC_SNIPPETS) };
            buf.extend_from_slice(snippet);
        }
        3 => {
            // HTTP/3 Datagram with quarter-stream-id varint prefix.
            let mut out = Vec::with_capacity(32);
            push_quic_varint(&mut out, rng.below(8) as u64);
            out.extend_from_slice(b"wt-dgram");
            buf = out;
        }
        _ => light_byte_tweak(&mut rng, &mut buf, limit),
    }
    write_mutated(data, max_size, &buf)
}

/// Multi-frame raw HTTP/2 wire-stream mutator for `fuzz_h2_wire_stateful`.
pub fn mutate_wire_h2(data: &mut [u8], size: usize, max_size: usize, seed: u32) -> usize {
    let limit = effective_max(data, max_size);
    if limit == 0 {
        return 0;
    }
    let mut rng = MutRng::new(seed);
    let mut buf = data[..size.min(data.len()).min(limit)].to_vec();
    if buf.len() < 10 || rng.below(6) == 0 {
        buf.clear();
        let mode_byte = (rng.next_u64() as u8) & 0x0F;
        buf.push(mode_byte);
        if (mode_byte & 0x02) == 0 && (mode_byte & 0x01) == 0 {
            buf.extend_from_slice(marbhttp_h2::CLIENT_PREFACE);
            push_h2_frame(&mut buf, 0x04, 0x00, 0, &[]);
        }
        let mut frame_buf = [0u8; 256];
        for i in 0..1 + rng.below(4) {
            let n = mutate_h2(&mut frame_buf, 0, 256, seed.wrapping_add(i as u32 * 31 + 1));
            buf.extend_from_slice(&frame_buf[..n]);
        }
        return write_mutated(data, max_size, &buf);
    }

    match rng.below(4) {
        0 => {
            // Flip harness mode bits (role, pre-seed preface/settings, feed_frame_into, WT).
            buf[0] ^= 1u8 << rng.below(4);
        }
        1 => {
            // Append a valid or adversarial HTTP/2 frame (or HEADERS+CONTINUATION pair).
            let mut frame_buf = [0u8; 256];
            let n = mutate_h2(&mut frame_buf, 0, 256, seed.wrapping_add(7));
            if rng.below(3) == 0 && n > 12 && frame_buf[3] == 0x01 {
                let sid = u32::from_be_bytes([frame_buf[5], frame_buf[6], frame_buf[7], frame_buf[8]]);
                let body = &frame_buf[9..n];
                let mid = (body.len() / 2).max(1);
                push_h2_frame(&mut buf, 0x01, frame_buf[4] & !0x04, sid, &body[..mid]);
                push_h2_frame(&mut buf, 0x09, 0x04, sid, &body[mid..]);
            } else {
                buf.extend_from_slice(&frame_buf[..n]);
            }
        }
        2 => {
            // Append a WebTransport-over-H2 capsule inside a DATA frame on stream 1.
            let mut cap = Vec::with_capacity(32);
            let mut cap_buf = [0u8; 64];
            let n = mutate_h3_wt(&mut cap_buf, 0, 64, seed.wrapping_add(13));
            cap.extend_from_slice(&cap_buf[..n]);
            push_h2_frame(&mut buf, 0x00, 0x00, 1, &cap);
        }
        _ => light_byte_tweak(&mut rng, &mut buf, limit),
    }

    write_mutated(data, max_size, &buf)
}

/// Multi-channel raw WebTransport/HTTP/3 wire-stream mutator for `fuzz_wt_h3_wire_stateful`.
pub fn mutate_wire_wt_h3(data: &mut [u8], size: usize, max_size: usize, seed: u32) -> usize {
    let limit = effective_max(data, max_size);
    if limit == 0 {
        return 0;
    }
    let mut rng = MutRng::new(seed);
    let mut buf = data[..size.min(data.len()).min(limit)].to_vec();
    if buf.len() < 5 || rng.below(6) == 0 {
        buf.clear();
        buf.push((rng.next_u64() as u8) & 0x03);
        let mut scratch = [0u8; 128];
        for i in 0..1 + rng.below(5) {
            let ch = rng.below(10) as u8;
            let sid_hint = rng.below(8) as u8;
            let n = mutate_h3_wt(&mut scratch, 0, 128, seed.wrapping_add(i as u32 * 41 + 3));
            push_wt_h3_record(&mut buf, ch, sid_hint, &scratch[..n]);
        }
        return write_mutated(data, max_size, &buf);
    }

    match rng.below(4) {
        0 => buf[0] ^= 1u8 << rng.below(2),
        1 => {
            // Append a grammar-valid channel record (control, QPACK enc/dec, request, capsule, datagram, WT bidi/uni).
            let ch = rng.below(10) as u8;
            let sid_hint = rng.below(8) as u8;
            let mut payload = Vec::with_capacity(64);
            match ch {
                0 => {
                    push_quic_varint(&mut payload, *rng.pick(&[0x00u64, 0x02, 0x03, 0x54]));
                    if payload[0] == 0x54 {
                        push_quic_varint(&mut payload, 0);
                        payload.extend_from_slice(b"wt-uni");
                    }
                }
                2 => payload.extend_from_slice(rng.pick(QPACK_ENC_SNIPPETS)),
                3 => payload.extend_from_slice(rng.pick(QPACK_DEC_SNIPPETS)),
                8 => {
                    push_quic_varint(&mut payload, 0x41);
                    push_quic_varint(&mut payload, 0);
                }
                _ => {
                    let mut scratch = [0u8; 128];
                    let n = mutate_h3_wt(&mut scratch, 0, 128, seed.wrapping_add(19));
                    payload.extend_from_slice(&scratch[..n]);
                }
            }
            push_wt_h3_record(&mut buf, ch, sid_hint, &payload);
        }
        2 => {
            // Duplicate a slice of existing records to exercise repeated state transitions.
            let tail_start = 1 + rng.below(buf.len() - 1);
            let dup = buf[tail_start..].to_vec();
            buf.extend_from_slice(&dup);
        }
        _ => light_byte_tweak(&mut rng, &mut buf, limit),
    }

    write_mutated(data, max_size, &buf)
}

/// Structure-aware mutator for opcode-driven stateful protocol fuzz targets (`fuzz_stateful_*`).
pub fn mutate_stateful_ops(data: &mut [u8], size: usize, max_size: usize, seed: u32) -> usize {
    let limit = effective_max(data, max_size);
    if limit == 0 {
        return 0;
    }
    let mut rng = MutRng::new(seed);
    let mut buf = data[..size.min(data.len()).min(limit)].to_vec();
    if buf.is_empty() {
        for i in 0..16.min(limit) {
            buf.push((i as u8).wrapping_mul(3).wrapping_add(seed as u8));
        }
        return write_mutated(data, max_size, &buf);
    }
    match rng.below(4) {
        0 => {
            // Append a short burst of valid low-range opcodes to extend state sequences.
            for _ in 0..1 + rng.below(8) {
                buf.push(rng.below(16) as u8);
            }
        }
        1 if buf.len() >= 4 => {
            // Swap two op segments to explore different transition orderings.
            let a = rng.below(buf.len() - 1);
            let b = rng.below(buf.len() - 1);
            buf.swap(a, b);
        }
        2 if buf.len() >= 4 => {
            // Duplicate a short op subsequence.
            let start = rng.below(buf.len());
            let end = (start + 1 + rng.below(8)).min(buf.len());
            let seg = buf[start..end].to_vec();
            let ins = rng.below(buf.len() + 1);
            buf.splice(ins..ins, seg);
        }
        _ => light_byte_tweak(&mut rng, &mut buf, limit),
    }
    write_mutated(data, max_size, &buf)
}
