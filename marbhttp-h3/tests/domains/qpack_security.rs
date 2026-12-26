use marbhttp_h3::*;

fn encode_lit_static_name(out: &mut Vec<u8>, static_idx: usize, val: &[u8]) {
    if static_idx < 15 {
        out.push(0x50 | (static_idx as u8));
    } else {
        out.push(0x5f);
        out.push((static_idx - 15) as u8);
    }
    assert!(val.len() < 127);
    out.push(val.len() as u8);
    out.extend_from_slice(val);
}

fn encode_lit_literal_name(out: &mut Vec<u8>, name: &[u8], val: &[u8]) {
    assert!(name.len() < 127 && val.len() < 127);
    if name.len() < 7 {
        out.push(0x20 | (name.len() as u8));
    } else {
        out.push(0x27);
        out.push((name.len() - 7) as u8);
    }
    out.extend_from_slice(name);
    out.push(val.len() as u8);
    out.extend_from_slice(val);
}

fn seed_dynamic_entry(enc_table_cap: usize, name: &[u8], val: &[u8]) -> Vec<u8> {
    let mut enc = QpackEncoder::new(enc_table_cap, false);
    let mut inst = Vec::new();
    enc.set_max_table_capacity(enc_table_cap, Some(&mut inst));
    enc.set_max_blocked_streams(16);
    let mut dummy_fs = Vec::new();
    enc.encode_field_section_for_stream(0, &[(name, val)], &mut dummy_fs, Some(&mut inst));
    inst
}

fn mk_headers_frame(fs: &[u8]) -> Vec<u8> {
    let mut wire = Vec::new();
    encode_h3_frame(&H3Frame::Headers { encoded_field_section: fs }, &mut wire).unwrap();
    wire
}

#[test]
fn qpack_ric_nonzero_rejects_crlf_in_literal_method_and_scheme() {
    let inst = seed_dynamic_entry(4096, b"x-seed", b"1");

    // All pseudo-headers precede the dynamic regular header (0x80 = x-seed:1) so rejection is
    // strictly due to CRLF injection in the literal pseudo-header value (not header ordering).

    // 1. Literal :method via static name reference (idx 15) with CRLF injection.
    let mut fs_method_ref = vec![0x02, 0x00]; // RIC=1, Base=1
    encode_lit_static_name(&mut fs_method_ref, 15, b"GET\r\nX-Injected: 1");
    fs_method_ref.push(0xc0 | 23); // :scheme: https
    encode_lit_static_name(&mut fs_method_ref, 0, b"sec.example");
    fs_method_ref.push(0xc0 | 1); // :path: /
    fs_method_ref.push(0x80); // dyn[0] = x-seed: 1

    // 2. Literal :scheme via static name reference (idx 22) with CRLF injection.
    let mut fs_scheme_ref = vec![0x02, 0x00];
    fs_scheme_ref.push(0xc0 | 17); // :method: GET
    encode_lit_static_name(&mut fs_scheme_ref, 22, b"https\r\nX-Injected: 1");
    encode_lit_static_name(&mut fs_scheme_ref, 0, b"sec.example");
    fs_scheme_ref.push(0xc0 | 1); // :path: /
    fs_scheme_ref.push(0x80);

    // 3. Literal :method via literal name with CRLF injection.
    let mut fs_method_lit = vec![0x02, 0x00];
    encode_lit_literal_name(&mut fs_method_lit, b":method", b"POST\r\nX-Bad: 1");
    fs_method_lit.push(0xc0 | 23); // :scheme: https
    encode_lit_static_name(&mut fs_method_lit, 0, b"sec.example");
    fs_method_lit.push(0xc0 | 1); // :path: /
    fs_method_lit.push(0x80);

    // 4. Literal :scheme via literal name with CRLF injection.
    let mut fs_scheme_lit = vec![0x02, 0x00];
    fs_scheme_lit.push(0xc0 | 17); // :method: GET
    encode_lit_literal_name(&mut fs_scheme_lit, b":scheme", b"http\r\nX-Bad: 1");
    encode_lit_static_name(&mut fs_scheme_lit, 0, b"sec.example");
    fs_scheme_lit.push(0xc0 | 1); // :path: /
    fs_scheme_lit.push(0x80);

    for (i, fs) in [&fs_method_ref, &fs_scheme_ref, &fs_method_lit, &fs_scheme_lit].into_iter().enumerate() {
        let mut srv = H3Connection::new_established(H3Config::new().with_qpack_max_table_capacity(4096).with_qpack_blocked_streams(16));
        srv.feed_qpack_encoder_stream(&inst).unwrap();
        let frame = mk_headers_frame(fs);
        let res = srv.feed_request_frame((i as u64) * 4, &frame, true);
        assert!(res.is_err(), "case {i}: CRLF in literal pseudo-header with RIC>=1 must be rejected, got {res:?}");
    }
}

#[test]
fn qpack_ric_nonzero_rejects_literal_connect_with_scheme_and_path() {
    let inst = seed_dynamic_entry(4096, b"x-seed", b"1");

    // Both static-name-ref literal :method=CONNECT and literal-name :method=CONNECT
    // paired with :scheme and :path (and no :protocol) MUST be rejected per RFC 9114 §4.4.
    let mut fs_ref = vec![0x02, 0x00];
    encode_lit_static_name(&mut fs_ref, 15, b"CONNECT");
    fs_ref.push(0xc0 | 23); // :scheme: https
    encode_lit_static_name(&mut fs_ref, 0, b"proxy.example:443");
    fs_ref.push(0xc0 | 1); // :path: /
    fs_ref.push(0x80);

    let mut fs_lit = vec![0x02, 0x00];
    encode_lit_literal_name(&mut fs_lit, b":method", b"CONNECT");
    fs_lit.push(0xc0 | 23); // :scheme: https
    encode_lit_static_name(&mut fs_lit, 0, b"proxy.example:443");
    fs_lit.push(0xc0 | 1); // :path: /
    fs_lit.push(0x80);

    for (i, fs) in [&fs_ref, &fs_lit].into_iter().enumerate() {
        let mut srv = H3Connection::new_established(H3Config::new().with_qpack_max_table_capacity(4096).with_qpack_blocked_streams(16));
        srv.feed_qpack_encoder_stream(&inst).unwrap();
        let frame = mk_headers_frame(fs);
        let res = srv.feed_request_frame(0, &frame, false);
        assert_eq!(res, Err(H3Error::InvalidPseudoHeader), "case {i}: literal CONNECT with :scheme/:path must fail");
    }
}

#[test]
fn qpack_ric_nonzero_enforces_head_framing_for_literal_head() {
    let inst = seed_dynamic_entry(4096, b"x-seed", b"1");

    let mut fs_ref = vec![0x02, 0x00];
    encode_lit_static_name(&mut fs_ref, 15, b"HEAD");
    fs_ref.push(0xc0 | 23); // :scheme: https
    encode_lit_static_name(&mut fs_ref, 0, b"head.example");
    fs_ref.push(0xc0 | 1); // :path: /
    fs_ref.push(0x80);

    let mut fs_lit = vec![0x02, 0x00];
    encode_lit_literal_name(&mut fs_lit, b":method", b"HEAD");
    fs_lit.push(0xc0 | 23); // :scheme: https
    encode_lit_static_name(&mut fs_lit, 0, b"head.example");
    fs_lit.push(0xc0 | 1); // :path: /
    fs_lit.push(0x80);

    for (i, fs) in [&fs_ref, &fs_lit].into_iter().enumerate() {
        let cfg = H3Config::new().with_qpack_max_table_capacity(4096).with_qpack_blocked_streams(16);
        let mut drv = H3TransportDriver::new(H3Connection::new_established(cfg));
        let mut tr = crate::common::MockTransport::default();
        drv.connection_mut().feed_qpack_encoder_stream(&inst).unwrap();

        let frame = mk_headers_frame(fs);
        drv.process_event(&mut tr, TransportEvent::BidiStreamData { stream_id: 0, data: &frame, fin: true }, |_, _| {}).unwrap();
        // HEAD response with Content-Length > 0 and no body must succeed.
        drv.send_response(&mut tr, 0, &[(b":status", b"200"), (b"content-length", b"4096")], None, true).unwrap();

        // HEAD response with non-empty body must be rejected with ContentLengthMismatch.
        drv.process_event(&mut tr, TransportEvent::BidiStreamData { stream_id: 4, data: &frame, fin: true }, |_, _| {}).unwrap();
        assert_eq!(
            drv.send_response(&mut tr, 4, &[(b":status", b"200"), (b"content-length", b"5")], Some(b"hello"), true),
            Err(H3Error::ContentLengthMismatch),
            "case {i}: literal HEAD must reject non-empty response body"
        );
    }
}

#[test]
fn qpack_indexed_dynamic_pseudo_headers_succeed_and_preserve_is_head() {
    // Emit raw QPACK encoder instructions: Set Dynamic Table Capacity = 4096,
    // Insert With Name Reference (static :method idx 15) = "HEAD" -> abs_idx 0,
    // Insert With Name Reference (static :scheme idx 22) = "https" -> abs_idx 1.
    let mut enc = QpackEncoder::new(4096, false);
    let mut inst = Vec::new();
    enc.set_max_table_capacity(4096, Some(&mut inst));
    inst.push(0xc0 | 15); // Insert With Name Reference (T=1, idx=15 = :method)
    inst.push(4);
    inst.extend_from_slice(b"HEAD");
    inst.push(0xc0 | 22); // Insert With Name Reference (T=1, idx=22 = :scheme)
    inst.push(5);
    inst.extend_from_slice(b"https");

    // Dynamic table now has abs_idx 0 = (:method, HEAD), abs_idx 1 = (:scheme, https).
    // With RIC=2, Base=2: encoded RIC = (2 % 256) + 1 = 3, Delta Base = 0 -> [0x03, 0x00].
    // rel_idx 1 (0x81) => abs_idx 0 (:method=HEAD), rel_idx 0 (0x80) => abs_idx 1 (:scheme=https).
    let mut fs = vec![0x03, 0x00, 0x81, 0x80];
    encode_lit_static_name(&mut fs, 0, b"dyn-head.example");
    fs.push(0xc0 | 1); // :path: /

    let cfg = H3Config::new().with_qpack_max_table_capacity(4096).with_qpack_blocked_streams(16);
    let mut drv = H3TransportDriver::new(H3Connection::new_established(cfg));
    let mut tr = crate::common::MockTransport::default();
    drv.connection_mut().feed_qpack_encoder_stream(&inst).unwrap();

    let frame = mk_headers_frame(&fs);
    let mut saw_head = false;
    drv.process_event(&mut tr, TransportEvent::BidiStreamData { stream_id: 0, data: &frame, fin: true }, |ev, c| {
        if let H3Event::RequestHeaders { stream_id: 0, head, .. } = ev {
            let sc = c.header_scratch();
            assert_eq!(head.method(sc), b"HEAD");
            assert_eq!(head.scheme(sc), Some(b"https".as_slice()));
            saw_head = true;
        }
    })
    .unwrap();
    assert!(saw_head);

    // Confirm is_head was preserved through the indexed dynamic fast path.
    drv.send_response(&mut tr, 0, &[(b":status", b"200"), (b"content-length", b"2048")], None, true).unwrap();
    drv.process_event(&mut tr, TransportEvent::BidiStreamData { stream_id: 4, data: &frame, fin: true }, |_, _| {}).unwrap();
    assert_eq!(drv.send_response(&mut tr, 4, &[(b":status", b"200"), (b"content-length", b"4")], Some(b"body"), true), Err(H3Error::ContentLengthMismatch));
}
