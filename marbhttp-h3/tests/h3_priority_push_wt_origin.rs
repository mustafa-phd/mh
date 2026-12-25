use marbhttp_h3::*;

/// Legacy transport implementing only `send_uni_stream` (no `send_uni_stream_fin` override)
/// to verify backwards compatibility of the `QuicTransport` trait.
#[derive(Default)]
struct LegacyMockTransport {
    uni: Vec<(u64, Vec<u8>)>,
    bidi: Vec<(u64, Vec<u8>, bool)>,
}

impl QuicTransport for LegacyMockTransport {
    type Error = ();

    fn send_uni_stream(&mut self, stream_id: u64, data: &[u8]) -> Result<usize, Self::Error> {
        self.uni.push((stream_id, data.to_vec()));
        Ok(data.len())
    }

    fn send_bidi_stream(&mut self, stream_id: u64, data: &[u8], fin: bool) -> Result<usize, Self::Error> {
        self.bidi.push((stream_id, data.to_vec(), fin));
        Ok(data.len())
    }

    fn close_connection(&mut self, _error_code: H3ErrorCode, _reason: &[u8]) -> Result<(), Self::Error> {
        Ok(())
    }
}

/// Full-featured mock transport supporting unidirectional FIN and configurable per-call write caps.
#[derive(Default)]
struct FinMockTransport {
    uni: Vec<(u64, Vec<u8>, bool)>,
    bidi: Vec<(u64, Vec<u8>, bool)>,
    write_budget: Option<usize>,
    closed: Option<H3ErrorCode>,
}

impl FinMockTransport {
    fn uni_stream(&self, sid: u64) -> (Vec<u8>, bool) {
        let mut out = Vec::new();
        let mut fin = false;
        for (id, data, f) in &self.uni {
            if *id == sid {
                out.extend_from_slice(data);
                fin |= *f;
            }
        }
        (out, fin)
    }

    fn bidi_stream(&self, sid: u64) -> (Vec<u8>, bool) {
        let mut out = Vec::new();
        let mut fin = false;
        for (id, data, f) in &self.bidi {
            if *id == sid {
                out.extend_from_slice(data);
                fin |= *f;
            }
        }
        (out, fin)
    }

    fn bidi_write_order(&self) -> Vec<u64> {
        self.bidi.iter().map(|(id, _, _)| *id).collect()
    }
}

impl QuicTransport for FinMockTransport {
    type Error = ();

    fn send_uni_stream(&mut self, stream_id: u64, data: &[u8]) -> Result<usize, Self::Error> {
        self.send_uni_stream_fin(stream_id, data, false)
    }

    fn send_uni_stream_fin(&mut self, stream_id: u64, data: &[u8], fin: bool) -> Result<usize, Self::Error> {
        let limit = self.write_budget.unwrap_or(usize::MAX);
        if limit == 0 {
            return Ok(0);
        }
        let n = data.len().min(limit);
        if let Some(b) = self.write_budget.as_mut() {
            *b -= n;
        }
        let done_fin = fin && n == data.len();
        if n > 0 || done_fin {
            self.uni.push((stream_id, data[..n].to_vec(), done_fin));
        }
        Ok(n)
    }

    fn send_uni_fin(&mut self, stream_id: u64) -> Result<bool, Self::Error> {
        if self.write_budget == Some(0) {
            return Ok(false);
        }
        self.uni.push((stream_id, Vec::new(), true));
        Ok(true)
    }

    fn send_bidi_stream(&mut self, stream_id: u64, data: &[u8], fin: bool) -> Result<usize, Self::Error> {
        let limit = self.write_budget.unwrap_or(usize::MAX);
        if limit == 0 {
            return Ok(0);
        }
        let n = data.len().min(limit);
        if let Some(b) = self.write_budget.as_mut() {
            *b -= n;
        }
        let done_fin = fin && n == data.len();
        if n > 0 || done_fin {
            self.bidi.push((stream_id, data[..n].to_vec(), done_fin));
        }
        Ok(n)
    }

    fn send_bidi_fin(&mut self, stream_id: u64) -> Result<bool, Self::Error> {
        if self.write_budget == Some(0) {
            return Ok(false);
        }
        self.bidi.push((stream_id, Vec::new(), true));
        Ok(true)
    }

    fn close_connection(&mut self, error_code: H3ErrorCode, _reason: &[u8]) -> Result<(), Self::Error> {
        self.closed = Some(error_code);
        Ok(())
    }
}

fn setup_driver_pair(cfg: H3Config) -> (H3TransportDriver, FinMockTransport, H3TransportDriver, FinMockTransport) {
    let mut cdrv = H3TransportDriver::new(H3Connection::new_client_established(cfg));
    let mut sdrv = H3TransportDriver::new(H3Connection::new_established(cfg));
    let (mut ctr, mut str_tr) = (FinMockTransport::default(), FinMockTransport::default());

    cdrv.open_local_control_stream(&mut ctr, 2).unwrap();
    sdrv.open_local_control_stream(&mut str_tr, 3).unwrap();
    let (c_ctrl, _) = ctr.uni_stream(2);
    let (s_ctrl, _) = str_tr.uni_stream(3);
    sdrv.process_event(&mut str_tr, TransportEvent::UniStreamData { stream_id: 2, data: &c_ctrl, fin: false }, |_, _| {}).unwrap();
    cdrv.process_event(&mut ctr, TransportEvent::UniStreamData { stream_id: 3, data: &s_ctrl, fin: false }, |_, _| {}).unwrap();
    (cdrv, ctr, sdrv, str_tr)
}

#[test]
fn server_priority_override_reprioritization_and_rfc9218_response_merging() {
    let (mut cdrv, mut ctr, mut sdrv, mut str_tr) = setup_driver_pair(H3Config::new());

    // Client sends two requests: stream 0 with u=5, i; stream 4 with u=2
    let req0 = [(b":method".as_slice(), b"GET".as_slice()), (b":scheme", b"https"), (b":authority", b"prio.example.com"), (b":path", b"/a"), (b"priority", b"u=5, i")];
    let req4 = [(b":method".as_slice(), b"GET".as_slice()), (b":scheme", b"https"), (b":authority", b"prio.example.com"), (b":path", b"/b"), (b"priority", b"u=2")];
    cdrv.send_request(&mut ctr, 0, &req0, None, true).unwrap();
    cdrv.send_request(&mut ctr, 4, &req4, None, true).unwrap();
    let (r0, f0) = ctr.bidi_stream(0);
    let (r4, f4) = ctr.bidi_stream(4);
    sdrv.process_event(&mut str_tr, TransportEvent::BidiStreamData { stream_id: 0, data: &r0, fin: f0 }, |_, _| {}).unwrap();
    sdrv.process_event(&mut str_tr, TransportEvent::BidiStreamData { stream_id: 4, data: &r4, fin: f4 }, |_, _| {}).unwrap();
    assert_eq!(sdrv.connection().stream_priority(0), H3Priority::new(5, true));
    assert_eq!(sdrv.connection().stream_priority(4), H3Priority::new(2, false));

    // Stall writes so both responses queue into BidiOutQueue
    str_tr.write_budget = Some(0);
    // Response on stream 0 merges `priority: u=1` onto client `u=5, i` -> `u=1, i=true` (preserves `i`!)
    // Also includes malformed `priority` header that MUST be ignored per RFC 9218 §4 without failing or clobbering.
    let resp0 = [(b":status".as_slice(), b"200".as_slice()), (b"priority", b"u=1"), (b"priority", b"u=9"), (b"priority", b"!!!invalid")];
    sdrv.send_response(&mut str_tr, 0, &resp0, Some(b"resp0"), true).unwrap();
    assert_eq!(sdrv.connection().stream_priority(0), H3Priority::new(1, true));

    // Response on stream 4 uses `send_response_with_priority` with explicit `u=6, i=false`
    // even though headers contain `priority: u=0, i` — explicit argument takes precedence.
    let resp4 = [(b":status".as_slice(), b"200".as_slice()), (b"priority", b"u=0, i")];
    sdrv.send_response_with_priority(&mut str_tr, 4, &resp4, Some(b"resp4"), true, H3Priority::new(6, false)).unwrap();
    assert_eq!(sdrv.connection().stream_priority(4), H3Priority::new(6, false));

    // Now dynamically promote stream 4 to u=0 via `H3TransportDriver::set_stream_priority`
    sdrv.set_stream_priority(4, H3Priority::new(0, false));
    assert_eq!(sdrv.connection().stream_priority(4), H3Priority::new(0, false));

    // Unstall and flush: stream 4 (u=0) MUST drain before stream 0 (u=1)
    str_tr.write_budget = None;
    sdrv.flush_pending(&mut str_tr).unwrap();
    let order = str_tr.bidi_write_order();
    assert!(!order.is_empty());
    assert_eq!(order[0], 4);
    assert!(order.contains(&0));

    // Verify send_response_with_modes merges `i=?0` onto existing client `u=1, i=true` -> `u=1, i=false`
    sdrv.connection_mut().set_stream_priority(8, H3Priority::new(1, true));
    let resp8 = [(b":status".as_slice(), b"200".as_slice(), IndexingMode::Indexed), (b"priority", b"i=?0", IndexingMode::NeverIndexed)];
    sdrv.send_response_with_modes(&mut str_tr, 8, &resp8, None, false).unwrap();
    assert_eq!(sdrv.connection().stream_priority(8), H3Priority::new(1, false));

    // Verify send_response_with_modes_and_priority
    let resp12 = [(b":status".as_slice(), b"200".as_slice(), IndexingMode::Indexed), (b"priority", b"u=7", IndexingMode::NeverIndexed)];
    sdrv.send_response_with_modes_and_priority(&mut str_tr, 12, &resp12, None, false, H3Priority::new(2, true)).unwrap();
    assert_eq!(sdrv.connection().stream_priority(12), H3Priority::new(2, true));
}

#[test]
fn push_priority_storage_cancel_push_clearing_and_bounded_eviction() {
    let mut srv = H3Connection::new_established(H3Config::new().with_max_concurrent_streams(4));
    let mut cli = H3Connection::new_client_established(H3Config::new());

    let mut s_wire = Vec::new();
    encode_h3_settings(&[], &mut s_wire).unwrap();
    srv.feed_control_frame(&s_wire).unwrap();
    cli.feed_control_frame(&s_wire).unwrap();

    // Negotiate MAX_PUSH_ID = 200
    let mut max_wire = Vec::new();
    cli.encode_max_push_id(200, &mut max_wire).unwrap();
    srv.feed_control_frame(&max_wire).unwrap();

    // Default push priority is DEFAULT
    assert_eq!(srv.push_priority(1), H3Priority::DEFAULT);

    // Client sends PRIORITY_UPDATE for push_id = 1
    let mut pu_wire = Vec::new();
    cli.encode_priority_update(true, 1, b"u=1, i", &mut pu_wire).unwrap();
    let (ev, _) = srv.feed_control_frame(&pu_wire).unwrap();
    assert_eq!(ev, H3Event::PriorityUpdate { is_push: true, element_id: 1, priority_field_value: b"u=1, i" });
    assert_eq!(srv.push_priority(1), H3Priority::new(1, true));

    // Direct setter & clearer
    srv.set_push_priority(2, H3Priority::new(0, false));
    assert_eq!(srv.push_priority(2), H3Priority::new(0, false));
    srv.clear_push_priority(2);
    assert_eq!(srv.push_priority(2), H3Priority::DEFAULT);

    // CANCEL_PUSH clears stored push priority
    let mut cancel_wire = Vec::new();
    cli.encode_cancel_push(1, &mut cancel_wire).unwrap();
    srv.feed_control_frame(&cancel_wire).unwrap();
    assert_eq!(srv.push_priority(1), H3Priority::DEFAULT);

    // Bounded eviction: metadata_cap() = max(4 * 2, 64) = 64. Insert 80 push priorities -> earliest evicted.
    for pid in 10..90u64 {
        let mut w = Vec::new();
        cli.encode_priority_update(true, pid, b"u=2", &mut w).unwrap();
        srv.feed_control_frame(&w).unwrap();
    }
    assert_eq!(srv.push_priority(10), H3Priority::DEFAULT);
    assert_eq!(srv.push_priority(89), H3Priority::new(2, false));
}

#[test]
fn outbound_push_end_to_end_fin_backpressure_and_legacy_transport_compat() {
    // 1. Legacy QuicTransport without send_uni_stream_fin still compiles and sends push headers
    let mut legacy_srv = H3TransportDriver::new(H3Connection::new_established(H3Config::new()));
    let mut legacy_tr = LegacyMockTransport::default();
    let mut settings_w = Vec::new();
    encode_h3_settings(&[], &mut settings_w).unwrap();
    let mut max_w = Vec::new();
    encode_h3_frame(&H3Frame::MaxPushId { push_id: 4 }, &mut max_w).unwrap();
    let mut c_ctrl = Vec::new();
    UniStreamType::Control.encode(&mut c_ctrl).unwrap();
    c_ctrl.extend_from_slice(&settings_w);
    c_ctrl.extend_from_slice(&max_w);
    legacy_srv.process_event(&mut legacy_tr, TransportEvent::UniStreamData { stream_id: 2, data: &c_ctrl, fin: false }, |_, _| {}).unwrap();
    legacy_srv.open_push_stream(&mut legacy_tr, 7, 0).unwrap();
    assert!(!legacy_tr.uni.is_empty());

    // 2. H3Connection push header encoder guards
    let mut srv_conn = H3Connection::new_established(H3Config::new());
    let mut cli_conn = H3Connection::new_client_established(H3Config::new());
    let ok_resp = [(b":status".as_slice(), b"200".as_slice())];
    assert_eq!(srv_conn.encode_headers(7, &ok_resp, &mut Vec::new(), None), Err(H3Error::IdError));
    assert_eq!(srv_conn.encode_push_headers(0, &ok_resp, &mut Vec::new(), None), Err(H3Error::IdError));
    assert_eq!(cli_conn.encode_push_headers(7, &ok_resp, &mut Vec::new(), None), Err(H3Error::FrameUnexpected));
    assert!(srv_conn.encode_push_headers(7, &ok_resp, &mut Vec::new(), None).unwrap() > 0);
    assert!(srv_conn.encode_push_trailers(7, &[(b"x-sum", b"ok")], &mut Vec::new(), None).unwrap() > 0);

    // 3. Full end-to-end outbound push (103 + 200 + DATA + trailers + FIN) with flow-control backpressure
    let (mut cdrv, mut ctr, mut sdrv, mut str_tr) = setup_driver_pair(H3Config::new().with_max_uni_streams(2));
    let c_ctrl_before = ctr.uni_stream(2).0.len();
    cdrv.send_max_push_id(&mut ctr, 4).unwrap();
    let c_ctrl_delta = &ctr.uni_stream(2).0[c_ctrl_before..];
    sdrv.process_event(&mut str_tr, TransportEvent::UniStreamData { stream_id: 2, data: c_ctrl_delta, fin: false }, |_, _| {}).unwrap();

    // Stall writes after 4 bytes to test buffering, buffered_stream_bytes, has_pending_writes, and flush_pending
    str_tr.write_budget = Some(4);
    sdrv.open_push_stream(&mut str_tr, 7, 1).unwrap();
    sdrv.send_push_response(&mut str_tr, 7, &[(b":status", b"103"), (b"link", b"</a.css>; rel=preload")], None, false).unwrap();
    sdrv.send_push_response_with_modes(
        &mut str_tr,
        7,
        &[(b":status", b"200", IndexingMode::Indexed), (b"content-length", b"11", IndexingMode::NeverIndexed), (b"content-type", b"text/plain", IndexingMode::Indexed)],
        Some(b"hello "),
        false,
    )
    .unwrap();
    // Content-length mismatch on push data rejected
    assert_eq!(sdrv.send_push_data(&mut str_tr, 7, b"world!!", true), Err(H3Error::ContentLengthMismatch));
    sdrv.send_push_data(&mut str_tr, 7, b"world", false).unwrap();
    sdrv.send_push_trailers(&mut str_tr, 7, &[(b"x-digest", b"sha256")]).unwrap();
    assert!(sdrv.has_pending_writes());
    assert!(sdrv.buffered_stream_bytes() > 0);

    // Unstall and flush all pending push bytes + FIN
    str_tr.write_budget = None;
    sdrv.flush_pending(&mut str_tr).unwrap();
    assert!(!sdrv.has_pending_writes());
    assert_eq!(sdrv.buffered_stream_bytes(), 0);

    // Deliver push stream 7 to client driver and verify all events + FIN
    let (push_wire, push_fin) = str_tr.uni_stream(7);
    assert!(push_fin);
    let mut events = Vec::new();
    cdrv.process_event(&mut ctr, TransportEvent::UniStreamData { stream_id: 7, data: &push_wire, fin: push_fin }, |ev, _| match ev {
        H3Event::PushHeaders { stream_id, push_id, head, fin } => events.push((stream_id, push_id, "hdr", head.status, Vec::new(), fin)),
        H3Event::PushData { stream_id, push_id, data, fin } => events.push((stream_id, push_id, "data", 0, data.to_vec(), fin)),
        H3Event::PushTrailers { stream_id, push_id } => events.push((stream_id, push_id, "trl", 0, Vec::new(), false)),
        other => panic!("unexpected event: {other:?}"),
    })
    .unwrap();

    assert_eq!(events.len(), 5);
    assert_eq!((events[0].0, events[0].1, events[0].2, events[0].3, events[0].5), (7, 1, "hdr", 103, false));
    assert_eq!((events[1].0, events[1].1, events[1].2, events[1].3, events[1].5), (7, 1, "hdr", 200, false));
    assert_eq!((events[2].2, events[2].4.as_slice()), ("data", b"hello ".as_slice()));
    assert_eq!((events[3].2, events[3].4.as_slice()), ("data", b"world".as_slice()));
    assert_eq!((events[4].0, events[4].1, events[4].2), (7, 1, "trl"));
}

#[test]
fn outbound_webtransport_uni_bidi_streams_and_capsules_roundtrip() {
    let wt_cfg = H3Config::new().with_enable_connect_protocol(true).with_enable_h3_datagram(true).with_enable_webtransport(true).with_webtransport_max_sessions(4);
    let (mut cdrv, mut ctr, mut sdrv, mut str_tr) = setup_driver_pair(wt_cfg);

    // Establish WebTransport session on stream 0 via Extended CONNECT
    let wt_req = [(b":method".as_slice(), b"CONNECT".as_slice()), (b":protocol", b"webtransport"), (b":scheme", b"https"), (b":authority", b"wt.example.com"), (b":path", b"/session")];
    cdrv.send_request(&mut ctr, 0, &wt_req, None, false).unwrap();
    let (req_wire, _) = ctr.bidi_stream(0);
    sdrv.process_event(&mut str_tr, TransportEvent::BidiStreamData { stream_id: 0, data: &req_wire, fin: false }, |_, _| {}).unwrap();
    assert!(sdrv.connection().is_webtransport_session(0));

    sdrv.send_response(&mut str_tr, 0, &[(b":status", b"200")], None, false).unwrap();
    let (resp_wire, _) = str_tr.bidi_stream(0);
    cdrv.process_event(&mut ctr, TransportEvent::BidiStreamData { stream_id: 0, data: &resp_wire, fin: false }, |_, _| {}).unwrap();
    assert!(cdrv.connection().is_webtransport_session(0));

    // Parity & unknown session guards
    assert_eq!(cdrv.open_webtransport_uni_stream(&mut ctr, 7, 0), Err(H3Error::IdError));
    assert_eq!(cdrv.open_webtransport_uni_stream(&mut ctr, 6, 4), Err(H3Error::IdError));
    assert_eq!(cdrv.open_webtransport_bidi_stream(&mut ctr, 5, 0), Err(H3Error::IdError));
    assert_eq!(sdrv.open_webtransport_bidi_stream(&mut str_tr, 4, 0), Err(H3Error::IdError));

    // Client opens outbound WT uni stream 6 with backpressure and sends data + FIN
    ctr.write_budget = Some(3);
    cdrv.open_webtransport_uni_stream(&mut ctr, 6, 0).unwrap();
    cdrv.send_webtransport_uni_data(&mut ctr, 6, b"hello-wt-uni", true).unwrap();
    assert!(cdrv.has_pending_writes());
    ctr.write_budget = None;
    cdrv.flush_pending(&mut ctr).unwrap();
    assert!(!cdrv.has_pending_writes());

    let (wt_uni_wire, wt_uni_fin) = ctr.uni_stream(6);
    assert!(wt_uni_fin);
    let mut rx_uni = Vec::new();
    sdrv.process_event(&mut str_tr, TransportEvent::UniStreamData { stream_id: 6, data: &wt_uni_wire, fin: wt_uni_fin }, |ev, _| {
        if let H3Event::WebTransportUniData { stream_id, session_id, data, fin } = ev {
            rx_uni.push((stream_id, session_id, data.to_vec(), fin));
        }
    })
    .unwrap();
    assert_eq!(rx_uni, vec![(6, 0, b"hello-wt-uni".to_vec(), true)]);

    // Client opens outbound WT bidi stream 4, sends request, server receives and replies on stream 4
    cdrv.open_webtransport_bidi_stream(&mut ctr, 4, 0).unwrap();
    cdrv.send_webtransport_bidi_data(&mut ctr, 4, b"ping-bidi", false).unwrap();
    let (wt_bidi_wire, wt_bidi_fin) = ctr.bidi_stream(4);
    assert!(!wt_bidi_fin);
    let mut rx_bidi = Vec::new();
    sdrv.process_event(&mut str_tr, TransportEvent::BidiStreamData { stream_id: 4, data: &wt_bidi_wire, fin: false }, |ev, _| {
        if let H3Event::WebTransportBidiData { stream_id, session_id, data, fin } = ev {
            rx_bidi.push((stream_id, session_id, data.to_vec(), fin));
        }
    })
    .unwrap();
    assert_eq!(rx_bidi, vec![(4, 0, b"ping-bidi".to_vec(), false)]);

    // Server opens its own WT bidi stream 1 (server-initiated bidi: 1 % 4 == 1) and sends payload + FIN
    sdrv.open_webtransport_bidi_stream(&mut str_tr, 1, 0).unwrap();
    sdrv.send_webtransport_bidi_data(&mut str_tr, 1, b"srv-bidi", true).unwrap();
    let (srv_bidi_wire, srv_bidi_fin) = str_tr.bidi_stream(1);
    assert!(srv_bidi_fin);
    let mut cli_rx_bidi = Vec::new();
    cdrv.process_event(&mut ctr, TransportEvent::BidiStreamData { stream_id: 1, data: &srv_bidi_wire, fin: srv_bidi_fin }, |ev, _| {
        if let H3Event::WebTransportBidiData { stream_id, session_id, data, fin } = ev {
            cli_rx_bidi.push((stream_id, session_id, data.to_vec(), fin));
        }
    })
    .unwrap();
    assert_eq!(cli_rx_bidi, vec![(1, 0, b"srv-bidi".to_vec(), true)]);

    // RFC 9297 Capsules via H3TransportDriver::send_capsule on Extended CONNECT stream 0
    let large_dg = [0xab; 300];
    let c_bidi0_before = ctr.bidi_stream(0).0.len();
    cdrv.send_capsule(&mut ctr, 0, &Capsule::Datagram { payload: b"dgram-1" }, false).unwrap();
    cdrv.send_capsule(&mut ctr, 0, &Capsule::Datagram { payload: &large_dg }, false).unwrap();
    cdrv.send_capsule(&mut ctr, 0, &Capsule::DrainWebTransportSession, false).unwrap();
    cdrv.send_capsule(&mut ctr, 0, &Capsule::CloseWebTransportSession { error_code: 7, message: b"bye" }, true).unwrap();

    // Non-CONNECT stream rejects send_capsule with FrameUnexpected
    assert_eq!(cdrv.send_capsule(&mut ctr, 8, &Capsule::DrainWebTransportSession, false), Err(H3Error::FrameUnexpected));

    // Deliver stream 0 DATA frames to server and decode with CapsuleReader
    let (c_bidi0_all, c_bidi0_fin) = ctr.bidi_stream(0);
    assert!(c_bidi0_fin);
    let mut reader = CapsuleReader::new(1024);
    let mut decoded_caps = Vec::new();
    sdrv.process_event(&mut str_tr, TransportEvent::BidiStreamData { stream_id: 0, data: &c_bidi0_all[c_bidi0_before..], fin: true }, |ev, _| {
        if let H3Event::Data { data, .. } = ev {
            reader
                .feed(data, |cap| match cap {
                    Capsule::Datagram { payload } => decoded_caps.push((0u64, 0u32, payload.to_vec())),
                    Capsule::DrainWebTransportSession => decoded_caps.push((CAPSULE_TYPE_DRAIN_WEBTRANSPORT_SESSION, 0, Vec::new())),
                    Capsule::CloseWebTransportSession { error_code, message } => {
                        decoded_caps.push((CAPSULE_TYPE_CLOSE_WEBTRANSPORT_SESSION, error_code, message.to_vec()));
                    }
                    Capsule::Unknown { capsule_type, value } => decoded_caps.push((capsule_type, 0, value.to_vec())),
                })
                .unwrap();
        }
    })
    .unwrap();
    reader.finish().unwrap();
    assert_eq!(decoded_caps, vec![(0, 0, b"dgram-1".to_vec()), (0, 0, large_dg.to_vec()), (CAPSULE_TYPE_DRAIN_WEBTRANSPORT_SESSION, 0, Vec::new()), (CAPSULE_TYPE_CLOSE_WEBTRANSPORT_SESSION, 7, b"bye".to_vec()),]);
}

#[test]
fn rfc9412_origin_frame_codec_iterator_driver_and_error_guards() {
    // 1. Empty ORIGIN frame round-trip
    let mut empty_wire = Vec::new();
    encode_h3_origin(&[], &mut empty_wire).unwrap();
    let (frame, n) = parse_h3_frame(&empty_wire, 1024).unwrap();
    assert_eq!((frame, n), (H3Frame::Origin { payload: &[] }, empty_wire.len()));
    assert_eq!(H3OriginIter::new(&[]).count(), 0);

    // 2. Multi-origin round-trip & wire order
    let origins: [&[u8]; 2] = [b"https://example.com", b"https://cdn.example.com:8443"];
    let mut origin_wire = Vec::new();
    encode_h3_origin(&origins, &mut origin_wire).unwrap();
    let (frame, n) = parse_h3_frame(&origin_wire, 1024).unwrap();
    assert_eq!(n, origin_wire.len());
    let H3Frame::Origin { payload } = frame else { panic!("expected Origin frame") };
    let parsed: Vec<&[u8]> = H3OriginIter::new(payload).collect::<Result<Vec<_>, _>>().unwrap();
    assert_eq!(parsed, origins);

    // Round-trip via encode_h3_frame
    let mut reencoded = Vec::new();
    encode_h3_frame(&H3Frame::Origin { payload }, &mut reencoded).unwrap();
    assert_eq!(reencoded, origin_wire);

    // 3. Reject origin > u16::MAX on encode
    let oversized = vec![b'a'; (u16::MAX as usize) + 1];
    assert_eq!(encode_h3_origin(&[&oversized], &mut Vec::new()), Err(H3Error::FrameError));

    // 4. Reject truncated length prefix and truncated entry in H3OriginIter
    assert_eq!(H3OriginIter::new(&[0x00]).next(), Some(Err(H3Error::FrameError)));
    assert_eq!(H3OriginIter::new(&[0x00, 0x05, b'a', b'b']).next(), Some(Err(H3Error::FrameError)));

    // 5. Server-only encode_origin / send_origin and client receive via H3TransportDriver
    let (mut cdrv, mut ctr, mut sdrv, mut str_tr) = setup_driver_pair(H3Config::new());
    assert_eq!(cdrv.connection().encode_origin(&origins, &mut Vec::new()), Err(H3Error::FrameUnexpected));
    assert_eq!(cdrv.send_origin(&mut ctr, &origins), Err(H3Error::FrameUnexpected));

    let s_ctrl_before = str_tr.uni_stream(3).0.len();
    sdrv.send_origin(&mut str_tr, &origins).unwrap();
    let s_ctrl_delta = &str_tr.uni_stream(3).0[s_ctrl_before..];

    let mut received_origins = Vec::new();
    cdrv.process_event(&mut ctr, TransportEvent::UniStreamData { stream_id: 3, data: s_ctrl_delta, fin: false }, |ev, _| {
        assert_eq!(ev.stream_id(), None);
        let H3Event::Origin { payload } = ev else { panic!("expected H3Event::Origin, got {ev:?}") };
        for o in H3OriginIter::new(payload) {
            received_origins.push(o.unwrap().to_vec());
        }
    })
    .unwrap();
    assert_eq!(received_origins, vec![b"https://example.com".to_vec(), b"https://cdn.example.com:8443".to_vec()]);

    // 6. Client-to-server ORIGIN on control stream MUST fail with FrameUnexpected
    let err = sdrv.connection_mut().feed_control_frame(&origin_wire).unwrap_err();
    assert_eq!((err, err.h3_error_code()), (H3Error::FrameUnexpected, H3ErrorCode::FrameUnexpected));

    // 7. Malformed ORIGIN payload on client control stream MUST fail with FrameError
    let mut bad_origin = Vec::new();
    encode_h3_frame(&H3Frame::Origin { payload: &[0x00, 0x05, b'h', b'i'] }, &mut bad_origin).unwrap();
    assert_eq!(cdrv.connection_mut().feed_control_frame(&bad_origin), Err(H3Error::FrameError));

    // 8. ORIGIN on bidirectional request stream MUST fail with FrameUnexpected (both H3Connection and H3TransportDriver)
    let req_err = sdrv.connection_mut().feed_request_frame(0, &origin_wire, false).unwrap_err();
    assert_eq!((req_err, req_err.h3_error_code()), (H3Error::FrameUnexpected, H3ErrorCode::FrameUnexpected));
    let drv_err = sdrv.process_event(&mut str_tr, TransportEvent::BidiStreamData { stream_id: 0, data: &origin_wire, fin: false }, |_, _| {}).unwrap_err();
    assert_eq!((drv_err, drv_err.h3_error_code()), (H3Error::FrameUnexpected, H3ErrorCode::FrameUnexpected));

    // 9. ORIGIN on push stream MUST fail with FrameUnexpected
    let mut cli_push = H3Connection::new_client_established(H3Config::new());
    let mut sw = Vec::new();
    encode_h3_settings(&[], &mut sw).unwrap();
    cli_push.feed_control_frame(&sw).unwrap();
    cli_push.encode_max_push_id(2, &mut Vec::new()).unwrap();
    let mut p_hdr = Vec::new();
    UniStreamType::Push.encode(&mut p_hdr).unwrap();
    encode_varint_vec(0, &mut p_hdr).unwrap();
    let (_, n0) = cli_push.open_uni_stream(7, &p_hdr).unwrap();
    cli_push.bind_push_stream(7, &p_hdr[n0..]).unwrap();
    let push_err = cli_push.feed_push_frame(7, &origin_wire, false).unwrap_err();
    assert_eq!((push_err, push_err.h3_error_code()), (H3Error::FrameUnexpected, H3ErrorCode::FrameUnexpected));
}
