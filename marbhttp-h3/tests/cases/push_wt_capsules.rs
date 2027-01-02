use crate::common;
use crate::wt;

use common::{req4, req5};
use wt::{wt_settings, DriverPair};

fn ext_connect_req<'a>(proto: &'a [u8], auth: &'a [u8], path: &'a [u8]) -> [(&'a [u8], &'a [u8]); 5] {
    [(b":method", b"CONNECT"), (b":protocol", proto), (b":scheme", b"https"), (b":authority", auth), (b":path", path)]
}
fn mk_raw_cap(ty: u64, len: u64, body: &[u8]) -> Vec<u8> {
    let mut o = Vec::new();
    marbhttp_h3::encode_varint_vec(ty, &mut o).unwrap();
    marbhttp_h3::encode_varint_vec(len, &mut o).unwrap();
    o.extend_from_slice(body);
    o
}

fn attach_wt_children(p: &mut DriverPair, session_id: u64) {
    p.c.open_webtransport_uni_stream(&mut p.ct, 6, session_id).unwrap();
    p.c.send_webtransport_uni_data(&mut p.ct, 6, b"c-uni", false).unwrap();
    common::feed_uni_ok(&mut p.s, &mut p.st, 6, &common::uni_bytes(&p.ct.uni, 6), false).unwrap();
    p.s.open_webtransport_uni_stream(&mut p.st, 7, session_id).unwrap();
    p.s.send_webtransport_uni_data(&mut p.st, 7, b"s-uni", false).unwrap();
    common::feed_uni_ok(&mut p.c, &mut p.ct, 7, &common::uni_bytes(&p.st.uni, 7), false).unwrap();
    p.c.open_webtransport_bidi_stream(&mut p.ct, 4, session_id).unwrap();
    p.c.send_webtransport_bidi_data(&mut p.ct, 4, b"c-bidi", false).unwrap();
    p.c2s_bidi(4, false);
    p.s.open_webtransport_bidi_stream(&mut p.st, 1, session_id).unwrap();
    p.s.send_webtransport_bidi_data(&mut p.st, 1, b"s-bidi", false).unwrap();
    p.s2c_bidi(1, false);
    for tr in [&mut p.ct, &mut p.st] {
        tr.resets.clear();
        tr.stopped.clear();
    }
}
fn assert_wt_children_aborted(tr: &common::MockTransport, gone: marbhttp_h3::H3ErrorCode, is_server: bool) {
    let (stopped_uni, reset_uni) = if is_server { (6, 7) } else { (7, 6) };
    assert!([stopped_uni, 4, 1].into_iter().all(|s| tr.stopped.contains(&(s, gone))) && [reset_uni, 4, 1].into_iter().all(|s| tr.resets.contains(&(s, gone))));
}
fn bidi_write_order(tr: &common::MockTransport) -> Vec<u64> {
    tr.bidi.iter().map(|(id, _, _)| *id).collect()
}
fn mk_wt(bidi: bool, session_id: u64, payload: &[u8]) -> Vec<u8> {
    let mut o = Vec::new();
    if bidi {
        marbhttp_h3::encode_webtransport_bidi_header(session_id, &mut o).unwrap()
    } else {
        marbhttp_h3::encode_webtransport_uni_header(session_id, &mut o).unwrap()
    };
    o.extend_from_slice(payload);
    o
}
fn mk_wt_uni(session_id: u64, payload: &[u8]) -> Vec<u8> {
    mk_wt(false, session_id, payload)
}
fn mk_wt_bidi(session_id: u64, payload: &[u8]) -> Vec<u8> {
    mk_wt(true, session_id, payload)
}
fn mk_push_uni(push_id: u64, frames: &[&[u8]]) -> Vec<u8> {
    let mut o = common::mk_uni(marbhttp_h3::UniStreamType::Push, &[]);
    marbhttp_h3::encode_varint_vec(push_id, &mut o).unwrap();
    frames.iter().for_each(|f| o.extend_from_slice(f));
    o
}
fn mk_raw_setting_frame(id: marbhttp_h3::H3SettingId, val: u64) -> Vec<u8> {
    let mut p = Vec::new();
    marbhttp_h3::encode_varint_vec(id.as_u64(), &mut p).unwrap();
    marbhttp_h3::encode_varint_vec(val, &mut p).unwrap();
    common::mk_frame(&marbhttp_h3::H3Frame::Settings { payload: &p })
}
fn collect_wt(bidi: bool, d: &mut marbhttp_h3::H3TransportDriver, t: &mut common::MockTransport, stream_id: u64, data: &[u8], fin: bool) -> Vec<(u64, u64, Vec<u8>, bool)> {
    let mut got = Vec::new();
    let cb = |ev: marbhttp_h3::H3Event<'_>, _: &marbhttp_h3::H3Connection| match ev {
        marbhttp_h3::H3Event::WebTransportBidiData { stream_id, session_id, data, fin } if bidi => got.push((stream_id, session_id, data.to_vec(), fin)),
        marbhttp_h3::H3Event::WebTransportUniData { stream_id, session_id, data, fin } if !bidi => got.push((stream_id, session_id, data.to_vec(), fin)),
        _ => {}
    };
    if bidi {
        common::feed_bidi(d, t, stream_id, data, fin, cb).unwrap()
    } else {
        common::feed_uni(d, t, stream_id, data, fin, cb).unwrap()
    };
    got
}
fn collect_wt_bidi(d: &mut marbhttp_h3::H3TransportDriver, t: &mut common::MockTransport, stream_id: u64, data: &[u8], fin: bool) -> Vec<(u64, u64, Vec<u8>, bool)> {
    collect_wt(true, d, t, stream_id, data, fin)
}
fn collect_wt_uni(d: &mut marbhttp_h3::H3TransportDriver, t: &mut common::MockTransport, stream_id: u64, data: &[u8], fin: bool) -> Vec<(u64, u64, Vec<u8>, bool)> {
    collect_wt(false, d, t, stream_id, data, fin)
}
fn feed_wt_capsules(reader: &mut marbhttp_h3::CapsuleReader, data: &[u8], out: &mut Vec<(u64, u32, Vec<u8>)>) {
    use marbhttp_h3::{Capsule, CAPSULE_TYPE_CLOSE_WEBTRANSPORT_SESSION, CAPSULE_TYPE_DRAIN_WEBTRANSPORT_SESSION};
    reader
        .feed_webtransport(data, |cap| match cap {
            Capsule::Datagram { payload } => out.push((0, 0, payload.to_vec())),
            Capsule::DrainWebTransportSession => out.push((CAPSULE_TYPE_DRAIN_WEBTRANSPORT_SESSION, 0, Vec::new())),
            Capsule::CloseWebTransportSession { error_code, message } => out.push((CAPSULE_TYPE_CLOSE_WEBTRANSPORT_SESSION, error_code, message.to_vec())),
            Capsule::Unknown { capsule_type, value } => out.push((capsule_type, 0, value.to_vec())),
            other => panic!("unexpected capsule: {other:?}"),
        })
        .unwrap();
}
type PushEv = (u64, u64, &'static str, u16, Vec<u8>, bool);
fn collect_push_events(d: &mut marbhttp_h3::H3TransportDriver, t: &mut common::MockTransport, stream_id: u64, data: &[u8], fin: bool, out: &mut Vec<PushEv>) {
    common::feed_uni(d, t, stream_id, data, fin, |ev, _| match ev {
        marbhttp_h3::H3Event::PushHeaders { stream_id, push_id, head, fin } => out.push((stream_id, push_id, "hdr", head.status, Vec::new(), fin)),
        marbhttp_h3::H3Event::PushData { stream_id, push_id, data, fin } => out.push((stream_id, push_id, "data", 0, data.to_vec(), fin)),
        marbhttp_h3::H3Event::PushTrailers { stream_id, push_id } => out.push((stream_id, push_id, "trl", 0, Vec::new(), false)),
        other => panic!("unexpected event on push stream: {other:?}"),
    })
    .unwrap();
}

mod priority_origin {
    use super::{bidi_write_order, collect_push_events, collect_wt_bidi, collect_wt_uni, feed_wt_capsules, DriverPair};
    use crate::common::{bidi_stream, cli, feed_bidi, feed_bidi_ok, feed_uni, feed_uni_ok, srv, MockTransport};
    use crate::wt::wt_cfg;
    use marbhttp_h3::*;

    #[test]
    fn server_priority_override_reprioritization_and_rfc9218_response_merging() {
        let mut p = DriverPair::new(crate::common::h3_cfg());
        for (sid, path, pri) in [(0u64, b"/a".as_slice(), b"u=5, i".as_slice()), (4, b"/b", b"u=2")] {
            p.c.send_request(&mut p.ct, sid, &super::req5(b"GET", b"prio.example.com", path, b"priority", pri), None, true).unwrap();
            p.c2s_bidi(sid, true);
        }
        assert_eq!((p.s.connection().stream_priority(0), p.s.connection().stream_priority(4)), (H3Priority::new(5, true), H3Priority::new(2, false)));
        p.st.budget = Some(0);
        p.s.send_response(&mut p.st, 0, &[(b":status", b"200"), (b"priority", b"u=1"), (b"priority", b"u=9"), (b"priority", b"!!!invalid")], Some(b"resp0"), true).unwrap();
        assert_eq!(p.s.connection().stream_priority(0), H3Priority::new(1, true));
        p.s.send_response_with_priority(&mut p.st, 4, &[(b":status", b"200"), (b"priority", b"u=0, i")], Some(b"resp4"), true, H3Priority::new(6, false)).unwrap();
        assert_eq!(p.s.connection().stream_priority(4), H3Priority::new(6, false));
        p.s.set_stream_priority(4, H3Priority::new(0, false));
        assert_eq!(p.s.connection().stream_priority(4), H3Priority::new(0, false));
        p.st.budget = None;
        p.s.flush_pending(&mut p.st).unwrap();
        let order = bidi_write_order(&p.st);
        assert!(!order.is_empty() && order[0] == 4 && order.contains(&0));
        p.s.connection_mut().set_stream_priority(8, H3Priority::new(1, true));
        p.s.send_response_with_modes(&mut p.st, 8, &[(b":status", b"200", IndexingMode::Indexed), (b"priority", b"i=?0", IndexingMode::NeverIndexed)], None, false).unwrap();
        assert_eq!(p.s.connection().stream_priority(8), H3Priority::new(1, false));
        p.s.send_response_with_modes_and_priority(&mut p.st, 12, &[(b":status", b"200", IndexingMode::Indexed), (b"priority", b"u=7", IndexingMode::NeverIndexed)], None, false, H3Priority::new(2, true)).unwrap();
        assert_eq!(p.s.connection().stream_priority(12), H3Priority::new(2, true));
    }

    #[test]
    fn push_priority_storage_cancel_push_clearing_and_bounded_eviction() {
        let (mut srv, mut cli, mut s_wire, mut max_wire, mut pu_wire, mut cancel_wire) =
            (H3Connection::new_established(crate::common::h3_cfg().with_max_concurrent_streams(4)), cli(), Vec::new(), Vec::new(), Vec::new(), Vec::new());
        encode_h3_settings(&[], &mut s_wire).unwrap();
        srv.feed_control_frame(&s_wire).unwrap();
        cli.feed_control_frame(&s_wire).unwrap();
        cli.encode_max_push_id(200, &mut max_wire).unwrap();
        srv.feed_control_frame(&max_wire).unwrap();
        assert_eq!(srv.push_priority(1), H3Priority::DEFAULT);
        cli.encode_priority_update(true, 1, b"u=1, i", &mut pu_wire).unwrap();
        assert_eq!(srv.feed_control_frame(&pu_wire).unwrap().0, H3Event::PriorityUpdate { is_push: true, element_id: 1, priority_field_value: b"u=1, i" });
        assert_eq!(srv.push_priority(1), H3Priority::new(1, true));
        srv.set_push_priority(2, H3Priority::new(0, false));
        assert_eq!(srv.push_priority(2), H3Priority::new(0, false));
        srv.clear_push_priority(2);
        assert_eq!(srv.push_priority(2), H3Priority::DEFAULT);
        cli.encode_cancel_push(1, &mut cancel_wire).unwrap();
        srv.feed_control_frame(&cancel_wire).unwrap();
        assert_eq!(srv.push_priority(1), H3Priority::DEFAULT);
        for pid in 10..90u64 {
            let mut w = Vec::new();
            cli.encode_priority_update(true, pid, b"u=2", &mut w).unwrap();
            srv.feed_control_frame(&w).unwrap();
        }
        assert_eq!((srv.push_priority(10), srv.push_priority(89)), (H3Priority::DEFAULT, H3Priority::new(2, false)));
    }

    #[test]
    fn outbound_push_end_to_end_fin_backpressure_and_legacy_transport_compat() {
        let (mut legacy_srv, mut legacy_tr, mut c_ctrl) = (H3TransportDriver::new(srv()), MockTransport { legacy_uni_fallback: true, ..Default::default() }, Vec::new());
        UniStreamType::Control.encode(&mut c_ctrl).unwrap();
        encode_h3_settings(&[], &mut c_ctrl).unwrap();
        encode_h3_frame(&H3Frame::MaxPushId { push_id: 4 }, &mut c_ctrl).unwrap();
        feed_uni_ok(&mut legacy_srv, &mut legacy_tr, 2, &c_ctrl, false).unwrap();
        legacy_srv.open_push_stream(&mut legacy_tr, 7, 0).unwrap();
        assert!(!legacy_tr.uni.is_empty());
        let (mut srv_conn, mut cli_conn, ok_resp) = (srv(), cli(), [(b":status".as_slice(), b"200".as_slice())]);
        assert_eq!(
            (srv_conn.encode_headers(7, &ok_resp, &mut Vec::new(), None), srv_conn.encode_push_headers(0, &ok_resp, &mut Vec::new(), None), cli_conn.encode_push_headers(7, &ok_resp, &mut Vec::new(), None)),
            (Err(H3Error::IdError), Err(H3Error::IdError), Err(H3Error::FrameUnexpected))
        );
        assert!(srv_conn.encode_push_headers(7, &ok_resp, &mut Vec::new(), None).unwrap() > 0 && srv_conn.encode_push_trailers(7, &[(b"x-sum", b"ok")], &mut Vec::new(), None).unwrap() > 0);
        let mut p = DriverPair::new(crate::common::h3_cfg().with_max_uni_streams(2));
        let c_ctrl_before = bidi_stream(&p.ct.uni_fin, 2).0.len();
        p.c.send_max_push_id(&mut p.ct, 4).unwrap();
        feed_uni_ok(&mut p.s, &mut p.st, 2, &bidi_stream(&p.ct.uni_fin, 2).0[c_ctrl_before..], false).unwrap();
        p.st.budget = Some(4);
        p.s.open_push_stream(&mut p.st, 7, 1).unwrap();
        p.s.send_push_response(&mut p.st, 7, &[(b":status", b"103"), (b"link", b"</a.css>; rel=preload")], None, false).unwrap();
        let modes = [(b":status".as_slice(), b"200".as_slice(), IndexingMode::Indexed), (b"content-length", b"11", IndexingMode::NeverIndexed), (b"content-type", b"text/plain", IndexingMode::Indexed)];
        p.s.send_push_response_with_modes(&mut p.st, 7, &modes, Some(b"hello "), false).unwrap();
        assert_eq!(p.s.send_push_data(&mut p.st, 7, b"world!!", true), Err(H3Error::ContentLengthMismatch));
        p.s.send_push_data(&mut p.st, 7, b"world", false).unwrap();
        p.s.send_push_trailers(&mut p.st, 7, &[(b"x-digest", b"sha256")]).unwrap();
        assert!(p.s.has_pending_writes() && p.s.buffered_stream_bytes() > 0);
        p.st.budget = None;
        p.s.flush_pending(&mut p.st).unwrap();
        assert_eq!((p.s.has_pending_writes(), p.s.buffered_stream_bytes()), (false, 0));
        let (push_wire, push_fin) = bidi_stream(&p.st.uni_fin, 7);
        assert!(push_fin);
        let mut events = Vec::new();
        collect_push_events(&mut p.c, &mut p.ct, 7, &push_wire, push_fin, &mut events);
        assert_eq!(
            (events.len(), (events[0].0, events[0].1, events[0].2, events[0].3, events[0].5), (events[1].0, events[1].1, events[1].2, events[1].3, events[1].5)),
            (5, (7, 1, "hdr", 103, false), (7, 1, "hdr", 200, false))
        );
        assert_eq!((events[2].2, events[2].4.as_slice(), events[3].2, events[3].4.as_slice(), events[4].0, events[4].1, events[4].2), ("data", b"hello ".as_slice(), "data", b"world".as_slice(), 7, 1, "trl"));
    }

    #[test]
    fn outbound_webtransport_uni_bidi_streams_and_capsules_roundtrip() {
        let mut p = DriverPair::new(wt_cfg(4));
        p.open_wt(0, b"wt.example.com", b"/session");
        assert!(p.s.connection().is_webtransport_session(0) && p.c.connection().is_webtransport_session(0));
        assert_eq!(
            (p.c.open_webtransport_uni_stream(&mut p.ct, 7, 0), p.c.open_webtransport_uni_stream(&mut p.ct, 6, 4), p.c.open_webtransport_bidi_stream(&mut p.ct, 5, 0), p.s.open_webtransport_bidi_stream(&mut p.st, 4, 0)),
            (Err(H3Error::IdError), Err(H3Error::IdError), Err(H3Error::IdError), Err(H3Error::IdError))
        );
        p.ct.budget = Some(3);
        p.c.open_webtransport_uni_stream(&mut p.ct, 6, 0).unwrap();
        p.c.send_webtransport_uni_data(&mut p.ct, 6, b"hello-wt-uni", true).unwrap();
        assert!(p.c.has_pending_writes());
        p.ct.budget = None;
        p.c.flush_pending(&mut p.ct).unwrap();
        assert!(!p.c.has_pending_writes());
        let (wt_uni_wire, wt_uni_fin) = bidi_stream(&p.ct.uni_fin, 6);
        assert!(wt_uni_fin);
        assert_eq!(collect_wt_uni(&mut p.s, &mut p.st, 6, &wt_uni_wire, wt_uni_fin), vec![(6, 0, b"hello-wt-uni".to_vec(), true)]);
        let mut rx_bidi = Vec::new();
        for (sid, is_srv, data, fin) in [(4u64, false, b"ping-bidi".as_slice(), false), (1, true, b"srv-bidi", true)] {
            let (tx_d, tx_t, rx_d, rx_t) = if is_srv { (&mut p.s, &mut p.st, &mut p.c, &mut p.ct) } else { (&mut p.c, &mut p.ct, &mut p.s, &mut p.st) };
            tx_d.open_webtransport_bidi_stream(tx_t, sid, 0).unwrap();
            tx_d.send_webtransport_bidi_data(tx_t, sid, data, fin).unwrap();
            let (w, f) = bidi_stream(&tx_t.bidi, sid);
            assert_eq!(f, fin);
            rx_bidi.extend(collect_wt_bidi(rx_d, rx_t, sid, &w, f));
        }
        assert_eq!(rx_bidi, vec![(4, 0, b"ping-bidi".to_vec(), false), (1, 0, b"srv-bidi".to_vec(), true)]);
        let (large_dg, c_bidi0_before) = ([0xab; 300], bidi_stream(&p.ct.bidi, 0).0.len());
        for (cap, fin) in [
            (Capsule::Datagram { payload: b"dgram-1" }, false),
            (Capsule::Datagram { payload: &large_dg }, false),
            (Capsule::DrainWebTransportSession, false),
            (Capsule::CloseWebTransportSession { error_code: 7, message: b"bye" }, true),
        ] {
            p.c.send_capsule(&mut p.ct, 0, &cap, fin).unwrap();
        }
        assert_eq!(p.c.send_capsule(&mut p.ct, 8, &Capsule::DrainWebTransportSession, false), Err(H3Error::FrameUnexpected));
        let (c_bidi0_all, c_bidi0_fin) = bidi_stream(&p.ct.bidi, 0);
        assert!(c_bidi0_fin);
        let (mut reader, mut decoded_caps) = (CapsuleReader::new(1024), Vec::new());
        feed_bidi(&mut p.s, &mut p.st, 0, &c_bidi0_all[c_bidi0_before..], true, |ev, _| {
            if let H3Event::Data { data, .. } = ev {
                feed_wt_capsules(&mut reader, data, &mut decoded_caps);
            }
        })
        .unwrap();
        reader.finish().unwrap();
        assert_eq!(decoded_caps, vec![(0, 0, b"dgram-1".to_vec()), (0, 0, large_dg.to_vec()), (CAPSULE_TYPE_DRAIN_WEBTRANSPORT_SESSION, 0, Vec::new()), (CAPSULE_TYPE_CLOSE_WEBTRANSPORT_SESSION, 7, b"bye".to_vec())]);
    }

    #[test]
    fn rfc9412_origin_frame_codec_iterator_driver_and_error_guards() {
        let mut empty_wire = Vec::new();
        encode_h3_origin(&[], &mut empty_wire).unwrap();
        assert_eq!((parse_h3_frame(&empty_wire, 1024).unwrap(), H3OriginIter::new(&[]).count()), ((H3Frame::Origin { payload: &[] }, empty_wire.len()), 0));
        let (origins, mut origin_wire, mut reencoded): ([&[u8]; 2], Vec<u8>, Vec<u8>) = ([b"https://example.com", b"https://cdn.example.com:8443"], Vec::new(), Vec::new());
        encode_h3_origin(&origins, &mut origin_wire).unwrap();
        let (H3Frame::Origin { payload }, n) = parse_h3_frame(&origin_wire, 1024).unwrap() else { panic!("expected Origin") };
        assert_eq!((n, H3OriginIter::new(payload).collect::<Result<Vec<_>, _>>().unwrap()), (origin_wire.len(), origins.to_vec()));
        encode_h3_frame(&H3Frame::Origin { payload }, &mut reencoded).unwrap();
        assert_eq!(reencoded, origin_wire);
        assert_eq!(encode_h3_origin(&[&vec![b'a'; (u16::MAX as usize) + 1]], &mut Vec::new()), Err(H3Error::FrameError));
        for bad in [&[0x00u8][..], &[0x00, 0x05, b'a', b'b']] {
            assert_eq!(H3OriginIter::new(bad).next(), Some(Err(H3Error::FrameError)));
        }
        let mut p = DriverPair::new(crate::common::h3_cfg());
        assert_eq!((p.c.connection().encode_origin(&origins, &mut Vec::new()), p.c.send_origin(&mut p.ct, &origins)), (Err(H3Error::FrameUnexpected), Err(H3Error::FrameUnexpected)));
        let s_ctrl_before = bidi_stream(&p.st.uni_fin, 3).0.len();
        p.s.send_origin(&mut p.st, &origins).unwrap();
        let mut received_origins = Vec::new();
        feed_uni(&mut p.c, &mut p.ct, 3, &bidi_stream(&p.st.uni_fin, 3).0[s_ctrl_before..], false, |ev, _| {
            assert_eq!(ev.stream_id(), None);
            let H3Event::Origin { payload } = ev else { panic!("expected Origin, got {ev:?}") };
            received_origins.extend(H3OriginIter::new(payload).map(|o| o.unwrap().to_vec()));
        })
        .unwrap();
        assert_eq!(received_origins, origins.iter().map(|o| o.to_vec()).collect::<Vec<_>>());
        for err in [
            p.s.connection_mut().feed_control_frame(&origin_wire).unwrap_err(),
            p.s.connection_mut().feed_request_frame(0, &origin_wire, false).unwrap_err(),
            feed_bidi_ok(&mut p.s, &mut p.st, 0, &origin_wire, false).unwrap_err(),
        ] {
            assert_eq!((err, err.h3_error_code()), (H3Error::FrameUnexpected, H3ErrorCode::FrameUnexpected));
        }
        let mut bad_origin = Vec::new();
        encode_h3_frame(&H3Frame::Origin { payload: &[0x00, 0x05, b'h', b'i'] }, &mut bad_origin).unwrap();
        assert_eq!(p.c.connection_mut().feed_control_frame(&bad_origin), Err(H3Error::FrameError));
        let (mut cli_push, mut sw, mut p_hdr) = (cli(), Vec::new(), Vec::new());
        encode_h3_settings(&[], &mut sw).unwrap();
        cli_push.feed_control_frame(&sw).unwrap();
        cli_push.encode_max_push_id(2, &mut Vec::new()).unwrap();
        UniStreamType::Push.encode(&mut p_hdr).unwrap();
        encode_varint_vec(0, &mut p_hdr).unwrap();
        let (_, n0) = cli_push.open_uni_stream(7, &p_hdr).unwrap();
        cli_push.bind_push_stream(7, &p_hdr[n0..]).unwrap();
        let push_err = cli_push.feed_push_frame(7, &origin_wire, false).unwrap_err();
        assert_eq!((push_err, push_err.h3_error_code()), (H3Error::FrameUnexpected, H3ErrorCode::FrameUnexpected));
    }
}

mod push_wt {
    use super::{collect_push_events, collect_wt_bidi, collect_wt_uni, feed_wt_capsules, mk_push_uni, mk_raw_setting_frame, mk_wt_bidi, mk_wt_uni, wt_settings};
    use crate::common::{bidi_stream, cli, cli_cfg, drv_tr, feed_bidi, feed_bidi_ok, feed_uni, feed_uni_ok, mk_frame, mk_hdrs as mk_headers_frame, mk_settings as mk_settings_frame, setting, srv, srv_cfg, uni_bytes};
    use crate::wt::{wt_cfg, wt_req_hdrs};
    use marbhttp_h3::*;
    fn mk_push_promise_frame(push_id: u64, h: &[(&[u8], &[u8])]) -> Vec<u8> {
        let (mut e, mut o) = (crate::common::qenc(0, true), Vec::new());
        e.encode_field_section(h, &mut o, None);
        mk_frame(&H3Frame::PushPromise { push_id, encoded_field_section: &o })
    }

    #[test]
    fn push_promise_lifecycle_validation_and_error_guards() {
        let (mut client, mut server, settings) = (cli(), srv(), mk_settings_frame(&[]));
        client.feed_control_frame(&settings).unwrap();
        server.feed_control_frame(&settings).unwrap();
        let promised_req = super::req4(b"GET", b"cdn.example.com", b"/assets/app.js");
        assert_eq!(server.encode_push_promise(0, 0, &promised_req, &mut Vec::new(), None), Err(H3Error::IdError));
        let err = client.feed_request_frame(0, &mk_push_promise_frame(0, &promised_req), false).unwrap_err();
        assert_eq!((err, err.h3_error_code()), (H3Error::IdError, H3ErrorCode::IdError));
        assert_eq!(server.encode_max_push_id(2, &mut Vec::new()), Err(H3Error::FrameUnexpected));
        let mut max_push_wire = Vec::new();
        client.encode_max_push_id(2, &mut max_push_wire).unwrap();
        assert_eq!((client.local_max_push_id(), client.encode_max_push_id(1, &mut Vec::new())), (Some(2), Err(H3Error::IdError)));
        assert_eq!((server.feed_control_frame(&max_push_wire).unwrap().0, server.peer_max_push_id()), (H3Event::MaxPushId { push_id: 2 }, Some(2)));
        let mut pp_wire = Vec::new();
        server.encode_push_promise(0, 1, &promised_req, &mut pp_wire, None).unwrap();
        for bad_pid in [1u64, 3] {
            assert_eq!(server.encode_push_promise(0, bad_pid, &promised_req, &mut Vec::new(), None), Err(H3Error::IdError));
        }
        let (ev, consumed) = client.feed_request_frame(0, &pp_wire, false).unwrap();
        let H3Event::PushPromise { stream_id, push_id, head } = ev else { panic!("expected PushPromise, got {ev:?}") };
        assert_eq!(
            (consumed, stream_id, push_id, head.method(client.header_scratch()), head.path(client.header_scratch()), head.authority(client.header_scratch())),
            (pp_wire.len(), 0, 1, b"GET".as_slice(), Some(b"/assets/app.js".as_slice()), Some(b"cdn.example.com".as_slice()))
        );
        for bad_wire in [&pp_wire[..], &mk_push_promise_frame(3, &promised_req)] {
            let e = client.feed_request_frame(0, bad_wire, false).unwrap_err();
            assert_eq!((e, e.h3_error_code()), (H3Error::IdError, H3ErrorCode::IdError));
        }
        let bad_req = super::req5(b"GET", b"cdn.example.com", b"/bad", b"connection", b"keep-alive");
        assert_eq!(client.feed_request_frame(0, &mk_push_promise_frame(2, &bad_req), false).unwrap_err().h3_error_code(), H3ErrorCode::MessageError);
        let srv_err = server.feed_request_frame(0, &pp_wire, false).unwrap_err();
        assert_eq!((srv_err, srv_err.h3_error_code()), (H3Error::FrameUnexpected, H3ErrorCode::FrameUnexpected));
    }

    #[test]
    fn incoming_push_uni_stream_headers_data_trailers_and_guards() {
        let (mut client, mut server, settings, mut max_wire, mut push_wire) = (cli(), srv(), mk_settings_frame(&[]), Vec::new(), Vec::new());
        client.feed_control_frame(&settings).unwrap();
        server.feed_control_frame(&settings).unwrap();
        client.encode_max_push_id(4, &mut max_wire).unwrap();
        server.feed_control_frame(&max_wire).unwrap();
        server.encode_push_stream_header(2, &mut push_wire).unwrap();
        assert_eq!(
            (server.encode_push_stream_header(2, &mut Vec::new()), server.encode_push_stream_header(5, &mut Vec::new()), server.open_uni_stream(2, &push_wire)),
            (Err(H3Error::IdError), Err(H3Error::IdError), Err(H3Error::StreamCreationError))
        );
        for f in [
            mk_headers_frame(&[(b":status", b"103")]),
            mk_headers_frame(&[(b":status", b"200"), (b"content-length", b"5"), (b"content-type", b"text/plain")]),
            mk_frame(&H3Frame::Data { payload: b"hello" }),
            mk_headers_frame(&[(b"x-digest", b"sha256=ok")]),
        ] {
            push_wire.extend_from_slice(&f);
        }
        let (mut cdrv, mut ctr, mut events) = (H3TransportDriver::new(client), crate::common::MockTransport::default(), Vec::new());
        for (idx, chunk) in push_wire.chunks(1).enumerate() {
            collect_push_events(&mut cdrv, &mut ctr, 7, chunk, idx + 1 == push_wire.len(), &mut events);
        }
        assert_eq!((events.len(), events[0].0, events[0].1, events[0].2, events[0].3, events[1].3, events[2].2, events[2].4.as_slice(), events[3].2), (4, 7, 2, "hdr", 103, 200, "data", b"hello".as_slice(), "trl"));
        for (sid, pid) in [(11u64, 2u64), (15, 5)] {
            let err = feed_uni_ok(&mut cdrv, &mut ctr, sid, &mk_push_uni(pid, &[]), false).unwrap_err();
            assert_eq!((err, err.h3_error_code()), (H3Error::IdError, H3ErrorCode::IdError));
        }
    }

    #[test]
    fn transport_driver_outbound_push_apis_and_cancel_push_guards() {
        let mut p = super::DriverPair::new(crate::common::h3_cfg());
        let ctrl_before = uni_bytes(&p.ct.uni, 2).len();
        p.c.send_max_push_id(&mut p.ct, 3).unwrap();
        p.c.send_cancel_push(&mut p.ct, 2).unwrap();
        assert_eq!(p.c.send_cancel_push(&mut p.ct, 4), Err(H3Error::IdError));
        let mut ctrl_evs = Vec::new();
        feed_uni(&mut p.s, &mut p.st, 2, &uni_bytes(&p.ct.uni, 2)[ctrl_before..], false, |ev, _| match ev {
            H3Event::MaxPushId { push_id } => ctrl_evs.push(("max", push_id)),
            H3Event::CancelPush { push_id } => ctrl_evs.push(("cancel", push_id)),
            other => panic!("unexpected control event: {other:?}"),
        })
        .unwrap();
        assert_eq!(ctrl_evs, vec![("max", 3), ("cancel", 2)]);
        let promised_req = super::req4(b"GET", b"push.example.com", b"/style.css");
        assert_eq!((p.s.send_push_promise(&mut p.st, 0, 2, &promised_req), p.s.open_push_stream(&mut p.st, 7, 2)), (Err(H3Error::IdError), Err(H3Error::IdError)));
        p.s.send_push_promise(&mut p.st, 0, 1, &promised_req).unwrap();
        p.s.open_push_stream(&mut p.st, 7, 1).unwrap();
        assert_eq!(p.s.open_push_stream(&mut p.st, 6, 0), Err(H3Error::IdError));
        let mut got_pp = None;
        feed_bidi(&mut p.c, &mut p.ct, 0, &bidi_stream(&p.st.bidi, 0).0, false, |ev, _| {
            if let H3Event::PushPromise { stream_id, push_id, .. } = ev {
                got_pp = Some((stream_id, push_id));
            }
        })
        .unwrap();
        assert_eq!(got_pp, Some((0, 1)));
        let (mut init_cli, mut init_srv) = (H3Connection::new_client(crate::common::h3_cfg()), H3Connection::new(crate::common::h3_cfg()));
        assert_eq!((init_cli.encode_max_push_id(1, &mut Vec::new()), init_srv.encode_push_stream_header(0, &mut Vec::new())), (Err(H3Error::InvalidEncryptionState), Err(H3Error::InvalidEncryptionState)));
    }

    #[test]
    fn webtransport_settings_negotiation_and_zero_rtt_guards() {
        let cfg = wt_cfg(4);
        let (srv, mut cli, mut srv_ctrl) = (srv_cfg(cfg), cli_cfg(cfg), Vec::new());
        assert!(srv.local_enable_webtransport() && srv.local_webtransport_max_sessions() == 4 && !srv.webtransport_enabled());
        srv.encode_local_control_stream(&mut srv_ctrl).unwrap();
        let (ty, n0) = cli.open_uni_stream(3, &srv_ctrl).unwrap();
        let (H3Event::Settings(ps), _) = cli.feed_control_frame(&srv_ctrl[n0..]).unwrap() else { panic!("expected Settings") };
        assert_eq!((ty, ps.enable_connect_protocol, ps.h3_datagram, ps.enable_webtransport, ps.webtransport_max_sessions), (UniStreamType::Control, true, true, true, 4));
        assert_eq!((cli.peer_enable_webtransport(), cli.webtransport_enabled(), cli.peer_webtransport_max_sessions()), (true, true, 4));
        assert_eq!(encode_h3_settings(&[setting(H3SettingId::EnableWebTransport, 2)], &mut Vec::new()), Err(H3Error::SettingsError));
        let mut c2 = cli_cfg(cfg);
        assert_eq!(c2.feed_control_frame(&mk_raw_setting_frame(H3SettingId::EnableWebTransport, 2)), Err(H3Error::SettingsError));
        assert_eq!(c2.feed_control_frame(&mk_settings_frame(&[setting(H3SettingId::WebTransportMaxSessions, 2), setting(H3SettingId::WebTransportMaxSessions, 4)])), Err(H3Error::SettingsError));
        let mut zcli = cli_cfg(cfg);
        zcli.restore_zero_rtt_settings(PeerSettings::new().with_enable_webtransport(true).with_webtransport_max_sessions(4)).unwrap();
        assert_eq!(zcli.feed_control_frame(&mk_settings_frame(&[setting(H3SettingId::EnableWebTransport, 1), setting(H3SettingId::WebTransportMaxSessions, 2)])), Err(H3Error::SettingsError));
    }

    #[test]
    fn webtransport_uni_and_bidi_stream_framing_and_session_routing() {
        assert_eq!((UNI_STREAM_WEBTRANSPORT, BIDI_STREAM_WEBTRANSPORT), (0x54, 0x41));
        let (uni_hdr, bidi_hdr) = (mk_wt_uni(0, b""), mk_wt_bidi(12, b""));
        assert_eq!((decode_webtransport_uni_header(&uni_hdr).unwrap(), decode_webtransport_bidi_header(&bidi_hdr).unwrap()), ((0, uni_hdr.len()), (12, bidi_hdr.len())));
        assert_eq!((encode_webtransport_uni_header(1, &mut Vec::new()), encode_webtransport_bidi_header(2, &mut Vec::new())), (Err(H3Error::IdError), Err(H3Error::IdError)));
        assert_eq!((decode_webtransport_uni_header(&bidi_hdr), decode_webtransport_bidi_header(&uni_hdr)), (Err(H3Error::StreamCreationError), Err(H3Error::FrameUnexpected)));
        let (mut sdrv, mut str_tr) = drv_tr(srv_cfg(crate::common::h3_cfg().with_enable_connect_protocol(true).with_enable_h3_datagram(true).with_webtransport_max_sessions(1)));
        let wt_connect = mk_headers_frame(&wt_req_hdrs(b"wt.example.com", b"/echo"));
        feed_bidi_ok(&mut sdrv, &mut str_tr, 0, &wt_connect, false).unwrap();
        assert_eq!((sdrv.connection().is_webtransport_session(0), sdrv.connection().active_webtransport_session_count()), (false, 0));
        sdrv.send_response(&mut str_tr, 0, &[(b":status", b"200")], None, false).unwrap();
        assert_eq!((sdrv.connection().is_webtransport_session(0), sdrv.connection().active_webtransport_session_count()), (true, 1));
        assert_eq!(feed_bidi_ok(&mut sdrv, &mut str_tr, 4, &wt_connect, false), Err(H3Error::MaxConcurrentStreamsExceeded));
        let (wt_uni, mut rx_uni) = (mk_wt_uni(0, b"wt-uni-msg"), Vec::new());
        for (i, b) in wt_uni.chunks(1).enumerate() {
            rx_uni.extend(collect_wt_uni(&mut sdrv, &mut str_tr, 6, b, i + 1 == wt_uni.len()));
        }
        assert_eq!(rx_uni.iter().flat_map(|e| e.2.iter().copied()).collect::<Vec<_>>(), b"wt-uni-msg");
        assert!(rx_uni.iter().all(|e| e.0 == 6 && e.1 == 0) && rx_uni.last().unwrap().3);
        let (wt_bidi, mut rx_bidi) = (mk_wt_bidi(0, b"wt-bidi-msg"), Vec::new());
        for (i, b) in wt_bidi.chunks(2).enumerate() {
            rx_bidi.extend(collect_wt_bidi(&mut sdrv, &mut str_tr, 8, b, (i + 1) * 2 >= wt_bidi.len()));
        }
        assert_eq!(rx_bidi.iter().flat_map(|e| e.2.iter().copied()).collect::<Vec<_>>(), b"wt-bidi-msg");
        assert!(rx_bidi.iter().all(|e| e.0 == 8 && e.1 == 0) && rx_bidi.last().unwrap().3);
        str_tr.resets.clear();
        str_tr.stopped.clear();
        let closed_before = str_tr.closed.len();
        feed_uni_ok(&mut sdrv, &mut str_tr, 10, &mk_wt_uni(4, b""), false).unwrap();
        feed_bidi_ok(&mut sdrv, &mut str_tr, 12, &mk_wt_bidi(4, b""), false).unwrap();
        let wt_rej = H3ErrorCode::Unknown(WT_BUFFERED_STREAM_REJECTED);
        assert_eq!((str_tr.stopped.as_slice(), str_tr.resets.as_slice(), str_tr.closed.len()), (&[(10, wt_rej), (12, wt_rej)][..], &[(12, wt_rej)][..], closed_before));
        feed_bidi_ok(&mut sdrv, &mut str_tr, 0, &[], true).unwrap();
        assert_eq!((sdrv.connection().is_webtransport_session(0), sdrv.connection().active_webtransport_session_count()), (false, 0));
    }

    #[test]
    fn webtransport_session_capsules_codec_streaming_and_bounds() {
        assert_eq!((CAPSULE_TYPE_CLOSE_WEBTRANSPORT_SESSION, CAPSULE_TYPE_DRAIN_WEBTRANSPORT_SESSION), (0x2843, 0x78ae));
        let mut wire = Vec::new();
        encode_drain_webtransport_session(&mut wire).unwrap();
        encode_close_webtransport_session(42, b"graceful shutdown", &mut wire).unwrap();
        encode_capsule(&Capsule::Datagram { payload: b"dg" }, &mut wire).unwrap();
        let (c0, n0) = decode_webtransport_capsule(&wire, 2048).unwrap();
        let (c1, n1) = decode_webtransport_capsule(&wire[n0..], 2048).unwrap();
        let (c2, n2) = decode_webtransport_capsule(&wire[n0 + n1..], 2048).unwrap();
        assert_eq!((c0, c1, c2, n0 + n1 + n2), (Capsule::DrainWebTransportSession, Capsule::CloseWebTransportSession { error_code: 42, message: b"graceful shutdown" }, Capsule::Datagram { payload: b"dg" }, wire.len()));
        let (mut reader, mut decoded) = (CapsuleReader::new(2048), Vec::new());
        for b in wire.chunks(1) {
            feed_wt_capsules(&mut reader, b, &mut decoded);
        }
        reader.finish().unwrap();
        assert_eq!(decoded, vec![(0x78ae, 0, Vec::new()), (0x2843, 42, b"graceful shutdown".to_vec()), (0x00, 0, b"dg".to_vec())]);
        assert_eq!((decode_close_webtransport_session(&[0, 1, 2]), decode_close_webtransport_session(&[0, 0, 0, 1, 0xff, 0xfe])), (Err(H3Error::FrameError), Err(H3Error::FrameError)));
        assert_eq!(
            (encode_close_webtransport_session(1, &[0xff, 0xfe], &mut Vec::new()), encode_close_webtransport_session(1, &[b'a'; MAX_WEBTRANSPORT_CLOSE_MSG_LEN + 1], &mut Vec::new())),
            (Err(H3Error::FrameError), Err(H3Error::FrameError))
        );
        let bad_drain = super::mk_raw_cap(CAPSULE_TYPE_DRAIN_WEBTRANSPORT_SESSION, 1, &[0x00]);
        assert_eq!((decode_webtransport_capsule(&bad_drain, 64), CapsuleReader::new(64).feed_webtransport(&bad_drain, |_| {})), (Err(H3Error::FrameError), Err(H3Error::FrameError)));
    }

    #[test]
    fn wt_capsule_error_scoping_post_close_and_child_purge() {
        assert_eq!((H3Error::CapsuleError.h3_error_code(), H3Error::CapsuleError.scope()), (H3ErrorCode::MessageError, H3ErrorScope::Stream));
        let (cfg, wt_sw) = (wt_cfg(4), wt_settings(4));
        let mut srv = srv_cfg(cfg);
        srv.feed_control_frame(&wt_sw).unwrap();
        let req = mk_headers_frame(&wt_req_hdrs(b"wt.example", b"/wt"));
        srv.feed_request_frame(0, &req, false).unwrap();
        let mut resp = Vec::new();
        srv.encode_headers(0, &[(b":status".as_slice(), b"200".as_slice())], &mut resp, None).unwrap();
        assert!(srv.is_webtransport_session(0));
        let bad_drain = super::mk_raw_cap(CAPSULE_TYPE_DRAIN_WEBTRANSPORT_SESSION, 1, &[0]);
        assert_eq!(srv.feed_capsule_data(0, &bad_drain, false, |_, _| {}), Err(H3Error::CapsuleError));
        let mut close_plus_trail = Vec::new();
        encode_close_webtransport_session(0, b"bye", &mut close_plus_trail).unwrap();
        encode_drain_webtransport_session(&mut close_plus_trail).unwrap();
        assert_eq!(srv.feed_capsule_data(0, &close_plus_trail, false, |_, _| {}), Err(H3Error::CapsuleError));
        srv.feed_request_frame(4, &req, false).unwrap();
        resp.clear();
        srv.encode_headers(4, &[(b":status".as_slice(), b"200".as_slice())], &mut resp, None).unwrap();
        let (mut close_only, mut saw_close) = (Vec::new(), false);
        encode_close_webtransport_session(7, b"ok", &mut close_only).unwrap();
        srv.feed_capsule_data(4, &close_only, false, |ev, _| saw_close |= matches!(ev, H3Event::WebTransportSessionClose { session_id: 4, error_code: 7, .. })).unwrap();
        assert!(saw_close && srv.feed_capsule_data(4, b"nope", false, |_, _| {}) == Err(H3Error::CapsuleError) && srv.feed_capsule_data(4, b"", true, |_, _| {}).is_ok());
        let (mut sdrv, mut str_tr) = drv_tr(srv_cfg(cfg));
        sdrv.connection_mut().feed_control_frame(&wt_sw).unwrap();
        feed_bidi_ok(&mut sdrv, &mut str_tr, 0, &req, false).unwrap();
        sdrv.send_response(&mut str_tr, 0, &[(b":status", b"200")], None, false).unwrap();
        sdrv.open_webtransport_uni_stream(&mut str_tr, 15, 0).unwrap();
        sdrv.reset_bidi_stream(0);
        assert_eq!(sdrv.connection().webtransport_uni_session(15), None);
    }

    #[test]
    fn push_goaway_bounds_and_extended_connect_protocol_gating() {
        let ws_req = mk_headers_frame(&super::ext_connect_req(b"websocket", b"ws.example", b"/chat"));
        assert_eq!(srv().feed_request_frame(0, &ws_req, false), Err(H3Error::InvalidPseudoHeader));

        let mut s = srv();
        s.feed_control_frame(&mk_settings_frame(&[])).unwrap();
        s.feed_control_frame(&mk_frame(&H3Frame::MaxPushId { push_id: 10 })).unwrap();
        s.feed_control_frame(&mk_frame(&H3Frame::GoAway { id: 3 })).unwrap();
        assert_eq!(s.encode_push_stream_header(3, &mut Vec::new()), Err(H3Error::RequestRejected));
        assert!(s.encode_push_stream_header(2, &mut Vec::new()).is_ok());

        let mut c = cli();
        c.feed_control_frame(&mk_settings_frame(&[])).unwrap();
        c.encode_max_push_id(10, &mut Vec::new()).unwrap();
        c.encode_goaway(4, &mut Vec::new()).unwrap();
        assert_eq!(c.open_uni_stream(15, &[0x01, 4]).unwrap().0, UniStreamType::Push);
        assert_eq!(c.bind_push_stream(15, &[4]), Err(H3Error::RequestRejected));
        let pp_wire = mk_push_promise_frame(4, &crate::common::req4(b"GET", b"ex.com", b"/p"));
        c.encode_headers(0, &crate::common::req4(b"GET", b"ex.com", b"/"), &mut Vec::new(), None).unwrap();
        assert_eq!(c.feed_response_frame(0, &pp_wire, false), Err(H3Error::RequestRejected));
    }
}

mod wt_robustness {
    use crate::common::{bidi_stream, drv_tr, feed_bidi_ok, mk_data, mk_hdrs as mk_headers_frame, mk_req, srv, srv_cfg};
    use marbhttp_h3::*;

    #[test]
    fn a0016f45_server_head_responses_allow_content_length_without_body() {
        let (mut sdrv, mut tr) = drv_tr(srv());
        let head_req = mk_req(b"HEAD", b"example.com", b"/asset.bin");
        let resp_200 = [(b":status".as_slice(), b"200".as_slice()), (b"content-length", b"1234")];
        feed_bidi_ok(&mut sdrv, &mut tr, 0, &head_req, true).unwrap();
        assert!(sdrv.send_response(&mut tr, 0, &resp_200, None, true).unwrap() > 0 && bidi_stream(&tr.bidi, 0).1);

        feed_bidi_ok(&mut sdrv, &mut tr, 4, &head_req, false).unwrap();
        feed_bidi_ok(&mut sdrv, &mut tr, 4, &mk_data(b""), true).unwrap();
        sdrv.send_response(&mut tr, 4, &[(b":status", b"100")], None, false).unwrap();
        assert!(sdrv.send_response(&mut tr, 4, &[(b":status", b"200"), (b"content-length", b"4096")], None, true).unwrap() > 0);

        feed_bidi_ok(&mut sdrv, &mut tr, 8, &head_req, true).unwrap();
        assert_eq!(sdrv.send_response(&mut tr, 8, &[(b":status", b"200"), (b"content-length", b"5")], Some(b"hello"), true), Err(H3Error::ContentLengthMismatch));

        feed_bidi_ok(&mut sdrv, &mut tr, 12, &mk_req(b"GET", b"example.com", b"/asset.bin"), true).unwrap();
        assert_eq!(sdrv.send_response(&mut tr, 12, &resp_200, None, true), Err(H3Error::ContentLengthMismatch));
    }

    #[test]
    fn a0016f45_peer_opened_wt_bidi_preserves_mapping_on_inbound_fin() {
        let cfg = crate::common::h3_cfg().with_enable_connect_protocol(true).with_enable_h3_datagram(true).with_enable_webtransport(true);
        let (mut sdrv, mut tr) = drv_tr(srv_cfg(cfg));
        let wt_connect = mk_headers_frame(&crate::wt::wt_req_hdrs(b"wt.example.com", b"/echo"));
        feed_bidi_ok(&mut sdrv, &mut tr, 0, &wt_connect, false).unwrap();
        sdrv.send_response(&mut tr, 0, &[(b":status", b"200")], None, false).unwrap();
        assert!(sdrv.connection().is_webtransport_session(0));

        let (wt_hdr, wt_open) = (super::mk_wt_bidi(0, b""), super::mk_wt_bidi(0, b"ping"));
        assert_eq!(super::collect_wt_bidi(&mut sdrv, &mut tr, 4, &wt_open, true), vec![(4, 0, b"ping".to_vec(), true)]);
        assert_eq!(sdrv.connection().webtransport_bidi_session(4), Some(0));
        assert_eq!(sdrv.send_webtransport_bidi_data(&mut tr, 4, b"pong", true).unwrap(), 4);
        assert_eq!(bidi_stream(&tr.bidi, 4), (b"pong".to_vec(), true));
        assert_eq!((sdrv.connection().webtransport_bidi_session(4), sdrv.send_webtransport_bidi_data(&mut tr, 4, b"extra", true)), (None, Err(H3Error::IdError)));

        feed_bidi_ok(&mut sdrv, &mut tr, 8, &wt_hdr, false).unwrap();
        feed_bidi_ok(&mut sdrv, &mut tr, 8, b"req", true).unwrap();
        assert_eq!(sdrv.connection().webtransport_bidi_session(8), Some(0));
        assert_eq!((sdrv.send_webtransport_bidi_data(&mut tr, 8, b"res-", false).unwrap(), sdrv.send_webtransport_bidi_data(&mut tr, 8, b"ok", true).unwrap()), (4, 2));
        assert_eq!((bidi_stream(&tr.bidi, 8).0, sdrv.connection().webtransport_bidi_session(8)), (b"res-ok".to_vec(), None));

        feed_bidi_ok(&mut sdrv, &mut tr, 12, &wt_hdr, false).unwrap();
        assert_eq!((sdrv.send_webtransport_bidi_data(&mut tr, 12, b"early-fin", true), sdrv.send_webtransport_bidi_data(&mut tr, 12, b"dup", false)), (Ok(9), Err(H3Error::IdError)));
        assert_eq!(sdrv.connection().webtransport_bidi_session(12), Some(0));
        assert_eq!(super::collect_wt_bidi(&mut sdrv, &mut tr, 12, b"tail", true), vec![(12, 0, b"tail".to_vec(), true)]);
        assert_eq!(sdrv.connection().webtransport_bidi_session(12), None);

        feed_bidi_ok(&mut sdrv, &mut tr, 16, &wt_open, true).unwrap();
        feed_bidi_ok(&mut sdrv, &mut tr, 0, &[], true).unwrap();
        assert!(!sdrv.connection().is_webtransport_session(0));
        assert_eq!(sdrv.send_webtransport_bidi_data(&mut tr, 16, b"late", true), Err(H3Error::IdError));
    }

    #[test]
    fn a0016f45_webtransport_enable_sets_nonzero_default_session_cap() {
        let default_wt = crate::common::h3_cfg().with_enable_webtransport(true);
        assert_eq!((default_wt.enable_webtransport, default_wt.webtransport_max_sessions), (true, 64));
        for (cfg, exp) in [
            (crate::common::h3_cfg().with_enable_webtransport(true).with_webtransport_max_sessions(2), 2),
            (crate::common::h3_cfg().with_webtransport_max_sessions(3).with_enable_webtransport(true), 3),
            (crate::common::h3_cfg().with_enable_webtransport(true).with_webtransport_max_sessions(0), 0),
            (crate::common::h3_cfg().with_enable_webtransport(false), 0),
        ] {
            assert_eq!(cfg.webtransport_max_sessions, exp);
        }
        let mut conn = srv_cfg(default_wt);
        for i in 0..64u64 {
            conn.register_webtransport_session(i * 4).unwrap();
        }
        assert_eq!((conn.active_webtransport_session_count(), conn.register_webtransport_session(64 * 4)), (64, Err(H3Error::MaxConcurrentStreamsExceeded)));
    }
}

mod wt_capsules_parity {
    use super::{assert_wt_children_aborted, DriverPair};
    use crate::common::{bidi_stream, cli_cfg, drv_tr, feed_bidi, feed_bidi_ok, feed_uni, feed_uni_ok, mk_data, mk_frame, mk_hdrs_raw, mk_settings, mk_uni, req4};
    use crate::wt::wt_cfg;
    use marbhttp_h3::*;

    fn mk_blocked_cli(cfg: H3Config, max_push: u64) -> H3Connection {
        let mut c = cli_cfg(cfg);
        c.feed_control_frame(&mk_settings(&[])).unwrap();
        c.encode_max_push_id(max_push, &mut Vec::new()).unwrap();
        c
    }
    fn mk_blocked_cdrv(cfg: H3Config, max_push: u64) -> (H3TransportDriver, crate::common::MockTransport) {
        let (mut d, mut t) = drv_tr(cli_cfg(cfg));
        d.open_local_control_stream(&mut t, 2).unwrap();
        d.set_local_qpack_decoder_stream(10);
        d.send_max_push_id(&mut t, max_push).unwrap();
        feed_uni_ok(&mut d, &mut t, 3, &mk_uni(UniStreamType::Control, &mk_settings(&[])), false).unwrap();
        (d, t)
    }

    #[test]
    fn qpack_blocked_push_promise_conn_and_driver() {
        let cfg = crate::common::h3_cfg().with_qpack_max_table_capacity(4096).with_qpack_blocked_streams(4);
        let mut client = mk_blocked_cli(cfg, 8);
        let (mut enc, mut es, mut pp_fs, mut resp_fs) = (crate::common::qenc(4096, true), Vec::new(), Vec::new(), Vec::new());
        enc.encode_field_section(&super::req5(b"GET", b"cdn.blocked.test", b"/style.css", b"x-push-tag", b"v42"), &mut pp_fs, Some(&mut es));
        enc.encode_field_section(&[(b":status", b"200"), (b"x-resp-tag", b"ok99")], &mut resp_fs, Some(&mut es));
        let (pp_wire, resp_wire) = (mk_frame(&H3Frame::PushPromise { push_id: 0, encoded_field_section: &pp_fs }), mk_hdrs_raw(&resp_fs));
        assert!(matches!(client.feed_response_frame(0, &pp_wire, false).unwrap().0, H3Event::HeadersBlocked { stream_id: 0 }));
        assert!(client.is_stream_blocked(0));
        assert!(matches!(client.feed_response_frame(0, &resp_wire, true).unwrap().0, H3Event::HeadersBlocked { stream_id: 0 }));
        client.feed_qpack_encoder_stream(&es).unwrap();
        match client.poll_unblocked().unwrap().unwrap() {
            H3Event::PushPromise { stream_id: 0, push_id: 0, head } => {
                assert_eq!(head.path(client.header_scratch()), Some(b"/style.css".as_slice()));
                assert!(client.header_scratch().iter().any(|(k, v)| k == b"x-push-tag" && v == b"v42"));
            }
            other => panic!("expected PushPromise, got {other:?}"),
        }
        assert!(matches!(client.poll_unblocked().unwrap().unwrap(), H3Event::Response { stream_id: 0, head, fin: true } if head.status == 200));
        assert!(client.poll_unblocked().is_none() && !client.is_stream_blocked(0) && !client.take_decoder_stream_bytes().is_empty());

        let mut no_blk = mk_blocked_cli(crate::common::h3_cfg().with_qpack_max_table_capacity(4096).with_qpack_blocked_streams(0), 4);
        assert_eq!(no_blk.feed_response_frame(0, &pp_wire, false), Err(H3Error::QpackBlockedStreamLimit));

        let (mut cdrv, mut ctr) = mk_blocked_cdrv(cfg, 8);
        let mut combined = [pp_wire.as_slice(), resp_wire.as_slice(), &mk_data(b"body-ok")].concat();
        let mut order = Vec::new();
        feed_bidi(&mut cdrv, &mut ctr, 0, &combined, true, |ev, _| match ev {
            H3Event::HeadersBlocked { stream_id: 0 } => order.push("blocked"),
            other => panic!("unexpected: {other:?}"),
        })
        .unwrap();
        combined.clear();
        assert_eq!(order, vec!["blocked"]);
        feed_uni(&mut cdrv, &mut ctr, 7, &mk_uni(UniStreamType::QpackEncoder, &es), false, |ev, _| match ev {
            H3Event::PushPromise { stream_id: 0, push_id: 0, .. } => order.push("pp"),
            H3Event::Response { stream_id: 0, head, fin: false } if head.status == 200 => order.push("resp"),
            H3Event::Data { stream_id: 0, data: b"body-ok", fin: true } => order.push("data"),
            other => panic!("unexpected: {other:?}"),
        })
        .unwrap();
        assert_eq!(order, vec!["blocked", "pp", "resp", "data"]);
        assert!(ctr.uni.iter().any(|(id, _)| *id == 10));
    }

    #[test]
    fn qpack_blocked_push_stream_conn_and_driver() {
        let cfg = crate::common::h3_cfg().with_qpack_max_table_capacity(4096).with_qpack_blocked_streams(4);
        let mut client = mk_blocked_cli(cfg, 8);
        let mut pp_static = Vec::new();
        crate::common::qenc(0, true).encode_field_section(&req4(b"GET", b"cdn.test", b"/a.js"), &mut pp_static, None);
        client.feed_response_frame(0, &mk_frame(&H3Frame::PushPromise { push_id: 0, encoded_field_section: &pp_static }), false).unwrap();
        assert_eq!(client.bind_push_stream(15, &[0]).unwrap(), (0, 1));
        let (mut enc, mut es1, mut hdr_fs, mut es2, mut trl_fs) = (crate::common::qenc(4096, true), Vec::new(), Vec::new(), Vec::new(), Vec::new());
        enc.encode_field_section(&[(b":status", b"200"), (b"x-push-hdr", b"dyn-val")], &mut hdr_fs, Some(&mut es1));
        enc.encode_field_section(&[(b"x-push-trailer", b"done")], &mut trl_fs, Some(&mut es2));
        assert!(matches!(client.feed_push_frame(15, &mk_hdrs_raw(&hdr_fs), false).unwrap().0, H3Event::HeadersBlocked { stream_id: 15 }) && client.is_stream_blocked(15));
        client.feed_qpack_encoder_stream(&es1).unwrap();
        assert!(
            matches!(client.poll_unblocked().unwrap().unwrap(), H3Event::PushHeaders { stream_id: 15, push_id: 0, head, fin: false } if head.status == 200)
                && client.header_scratch().iter().any(|(k, v)| k == b"x-push-hdr" && v == b"dyn-val")
        );
        assert!(matches!(client.feed_push_frame(15, &mk_data(b"js-body"), false).unwrap().0, H3Event::PushData { stream_id: 15, push_id: 0, data: b"js-body", fin: false }));
        assert!(matches!(client.feed_push_frame(15, &mk_hdrs_raw(&trl_fs), true).unwrap().0, H3Event::HeadersBlocked { stream_id: 15 }));
        client.feed_qpack_encoder_stream(&es2).unwrap();
        assert!(matches!(client.poll_unblocked().unwrap().unwrap(), H3Event::PushTrailers { stream_id: 15, push_id: 0 }));
        client.encode_goaway(1, &mut Vec::new()).unwrap();
        assert!(client.is_drained());
        let (mut cdrv, mut ctr) = mk_blocked_cdrv(cfg, 8);
        feed_bidi_ok(&mut cdrv, &mut ctr, 0, &mk_frame(&H3Frame::PushPromise { push_id: 1, encoded_field_section: &pp_static }), false).unwrap();
        let (mut enc_drv, mut es_all, mut h103, mut h200, mut trl) = (crate::common::qenc(4096, true), Vec::new(), Vec::new(), Vec::new(), Vec::new());
        enc_drv.encode_field_section(&[(b":status", b"103"), (b"link", b"</x.css>; rel=preload")], &mut h103, Some(&mut es_all));
        enc_drv.encode_field_section(&[(b":status", b"200"), (b"x-cdn", b"edge-1")], &mut h200, Some(&mut es_all));
        enc_drv.encode_field_section(&[(b"x-digest", b"sha256")], &mut trl, Some(&mut es_all));
        let (push_wire, mut events) = (super::mk_push_uni(1, &[&mk_hdrs_raw(&h103), &mk_hdrs_raw(&h200), &mk_data(b"hello push"), &mk_hdrs_raw(&trl)]), Vec::new());
        feed_uni(&mut cdrv, &mut ctr, 19, &push_wire, true, |ev, _| match ev {
            H3Event::HeadersBlocked { stream_id: 19 } => events.push("blocked"),
            other => panic!("unexpected: {other:?}"),
        })
        .unwrap();
        assert_eq!(events, vec!["blocked"]);
        feed_uni(&mut cdrv, &mut ctr, 7, &mk_uni(UniStreamType::QpackEncoder, &es_all), false, |ev, _| match ev {
            H3Event::PushHeaders { stream_id: 19, push_id: 1, head, fin: false } if head.status == 103 => events.push("103"),
            H3Event::PushHeaders { stream_id: 19, push_id: 1, head, fin: false } if head.status == 200 => events.push("200"),
            H3Event::PushData { stream_id: 19, push_id: 1, data: b"hello push", fin: false } => events.push("data"),
            H3Event::PushTrailers { stream_id: 19, push_id: 1 } => events.push("trailers"),
            other => panic!("unexpected: {other:?}"),
        })
        .unwrap();
        assert_eq!(events, vec!["blocked", "103", "200", "data", "trailers"]);
        let (mut es_c, mut fs_c) = (Vec::new(), Vec::new());
        enc_drv.encode_field_section(&[(b":status", b"200"), (b"x-cancel", b"yes")], &mut fs_c, Some(&mut es_c));
        assert!(!es_c.is_empty());
        feed_bidi_ok(&mut cdrv, &mut ctr, 0, &mk_frame(&H3Frame::PushPromise { push_id: 2, encoded_field_section: &pp_static }), false).unwrap();
        feed_uni_ok(&mut cdrv, &mut ctr, 23, &super::mk_push_uni(2, &[&mk_hdrs_raw(&fs_c)]), false).unwrap();
        assert!(cdrv.connection().is_stream_blocked(23));
        cdrv.process_event(&mut ctr, TransportEvent::UniStreamClosed { stream_id: 23 }, |_, _| {}).unwrap();
        cdrv.send_goaway(&mut ctr, 3).unwrap();
        assert!(!cdrv.connection().is_stream_blocked(23) && cdrv.connection().is_drained());
    }

    #[test]
    fn wt_session_close_cleanup_all_four_paths() {
        let gone = H3ErrorCode::Unknown(WT_SESSION_GONE);
        let check_srv_drained = |p: &mut DriverPair| {
            p.s.send_goaway(&mut p.st, 4).unwrap();
            assert!(p.s.connection().is_drained());
        };
        let mut p = DriverPair::wt(4);
        super::attach_wt_children(&mut p, 0);
        p.s.close_webtransport_session(&mut p.st, 0);
        assert_wt_children_aborted(&p.st, gone, true);
        assert!(!p.s.connection().is_webtransport_session(0));
        let mut saw_orphan_ev = false;
        feed_uni(&mut p.s, &mut p.st, 6, b"orphan-uni", true, |_, _| saw_orphan_ev = true).unwrap();
        feed_bidi(&mut p.s, &mut p.st, 4, b"orphan-bidi", true, |_, _| saw_orphan_ev = true).unwrap();
        assert!(!saw_orphan_ev);
        feed_bidi_ok(&mut p.s, &mut p.st, 0, &[], true).unwrap();
        check_srv_drained(&mut p);

        let mut p = DriverPair::wt(4);
        super::attach_wt_children(&mut p, 0);
        p.c.send_capsule(&mut p.ct, 0, &Capsule::CloseWebTransportSession { error_code: 7, message: b"bye" }, true).unwrap();
        assert_wt_children_aborted(&p.ct, gone, false);
        assert!(!p.c.connection().is_webtransport_session(0));
        let ((close_wire, close_fin), mut saw_close) = (bidi_stream(&p.ct.bidi, 0), None);
        feed_bidi(&mut p.s, &mut p.st, 0, &close_wire, close_fin, |ev, _| {
            if let H3Event::WebTransportSessionClose { session_id, error_code, message } = ev {
                saw_close = Some((session_id, error_code, message.to_vec()));
            }
        })
        .unwrap();
        assert_eq!(saw_close, Some((0, 7, b"bye".to_vec())));
        assert_wt_children_aborted(&p.st, gone, true);
        check_srv_drained(&mut p);

        for mode in 0..3u8 {
            let mut p = DriverPair::wt(4);
            super::attach_wt_children(&mut p, 0);
            match mode {
                0 => feed_bidi_ok(&mut p.s, &mut p.st, 0, &[], true).unwrap(),
                1 => p.s.process_event(&mut p.st, TransportEvent::BidiStreamReset { stream_id: 0, error_code: H3ErrorCode::RequestCancelled }, |_, _| {}).unwrap(),
                _ => p.s.process_event(&mut p.st, TransportEvent::BidiStreamStopSending { stream_id: 0, error_code: H3ErrorCode::RequestCancelled }, |_, _| {}).unwrap(),
            }
            assert!(!p.s.connection().is_webtransport_session(0));
            assert_wt_children_aborted(&p.st, gone, true);
            if mode < 2 {
                check_srv_drained(&mut p);
            }
        }
    }

    #[test]
    fn wt_locally_opened_bidi_replies_and_child_resets() {
        let mut p = DriverPair::wt(4);
        p.c.open_webtransport_bidi_stream(&mut p.ct, 4, 0).unwrap();
        p.c.send_webtransport_bidi_data(&mut p.ct, 4, b"ping", false).unwrap();
        assert_eq!(super::collect_wt_bidi(&mut p.s, &mut p.st, 4, &bidi_stream(&p.ct.bidi, 4).0, false), vec![(4, 0, b"ping".to_vec(), false)]);
        p.s.send_webtransport_bidi_data(&mut p.st, 4, b"pong", true).unwrap();
        let (wire_s, fin_s) = bidi_stream(&p.st.bidi, 4);
        assert!(fin_s);
        assert_eq!(super::collect_wt_bidi(&mut p.c, &mut p.ct, 4, &wire_s, true), vec![(4, 0, b"pong".to_vec(), true)]);
        p.c.send_webtransport_bidi_data(&mut p.ct, 4, b"", true).unwrap();
        feed_bidi_ok(&mut p.s, &mut p.st, 4, &[], true).unwrap();

        p.s.open_webtransport_bidi_stream(&mut p.st, 1, 0).unwrap();
        p.s.send_webtransport_bidi_data(&mut p.st, 1, b"hello-cli", false).unwrap();
        assert_eq!(super::collect_wt_bidi(&mut p.c, &mut p.ct, 1, &bidi_stream(&p.st.bidi, 1).0, false), vec![(1, 0, b"hello-cli".to_vec(), false)]);
        p.c.send_webtransport_bidi_data(&mut p.ct, 1, b"ack-srv", false).unwrap();
        assert_eq!(super::collect_wt_bidi(&mut p.s, &mut p.st, 1, &bidi_stream(&p.ct.bidi, 1).0, false), vec![(1, 0, b"ack-srv".to_vec(), false)]);
        p.s.process_event(&mut p.st, TransportEvent::BidiStreamReset { stream_id: 1, error_code: H3ErrorCode::RequestCancelled }, |_, _| {}).unwrap();
        p.st.resets.clear();
        p.st.stopped.clear();
        p.s.close_webtransport_session(&mut p.st, 0);
        assert!(p.st.resets.is_empty() && p.st.stopped.is_empty());
    }

    #[test]
    fn inbound_extended_connect_capsules_conn_and_driver() {
        let mut p = DriverPair::new(crate::common::h3_cfg().with_enable_connect_protocol(true).with_enable_h3_datagram(true));
        let udp_req = super::ext_connect_req(b"connect-udp", b"masque.example.com", b"/.well-known/masque/udp/192.0.2.6/443/");
        p.c.send_request(&mut p.ct, 0, &udp_req, None, false).unwrap();
        p.c2s_bidi(0, false);
        assert!(p.s.connection().is_extended_connect_stream(0));
        p.s.send_response(&mut p.st, 0, &[(b":status", b"200"), (b"capsule-protocol", b"?1")], None, false).unwrap();
        p.s2c_bidi(0, false);
        assert!(p.c.connection().is_extended_connect_stream(0));
        p.clear_io();
        p.c.send_capsule(&mut p.ct, 0, &Capsule::Datagram { payload: b"udp-payload-1" }, false).unwrap();
        p.c.send_capsule(&mut p.ct, 0, &Capsule::Unknown { capsule_type: 0x1234, value: b"ext-data" }, false).unwrap();
        let mut got_caps = Vec::new();
        for b in bidi_stream(&p.ct.bidi, 0).0.chunks(1) {
            feed_bidi(&mut p.s, &mut p.st, 0, b, false, |ev, _| {
                if let H3Event::Capsule { stream_id: 0, capsule } = ev {
                    match capsule {
                        Capsule::Datagram { payload } => got_caps.push((0u64, payload.to_vec())),
                        Capsule::Unknown { capsule_type, value } => got_caps.push((capsule_type, value.to_vec())),
                        other => panic!("unexpected: {other:?}"),
                    }
                }
            })
            .unwrap();
        }
        assert_eq!(got_caps, vec![(0, b"udp-payload-1".to_vec()), (0x1234, b"ext-data".to_vec())]);
        p.s.send_capsule(&mut p.st, 0, &Capsule::Datagram { payload: b"udp-reply" }, true).unwrap();
        let ((reply_wire, reply_fin), mut cli_caps) = (bidi_stream(&p.st.bidi, 0), Vec::new());
        feed_bidi(&mut p.c, &mut p.ct, 0, &reply_wire, reply_fin, |ev, _| {
            if let H3Event::Capsule { stream_id: 0, capsule: Capsule::Datagram { payload } } = ev {
                cli_caps.push(payload.to_vec());
            }
        })
        .unwrap();
        assert_eq!(cli_caps, vec![b"udp-reply".to_vec()]);

        p.ct.bidi.clear();
        let cust_req =
            [(b":method".as_slice(), b"CONNECT".as_slice()), (b":protocol", b"x-custom-tunnel"), (b":scheme", b"https"), (b":authority", b"custom.example.com"), (b":path", b"/tun"), (b"capsule-protocol", b"?1")];
        p.c.send_request(&mut p.ct, 4, &cust_req, None, false).unwrap();
        p.c2s_bidi(4, false);
        assert!(p.s.connection().is_extended_connect_stream(4));
        let (mut raw_cap, mut direct_seen) = (Vec::new(), Vec::new());
        encode_capsule(&Capsule::Datagram { payload: b"direct-dgram" }, &mut raw_cap).unwrap();
        p.s.connection_mut().feed_capsule_data(4, &raw_cap[..4], false, |_, _| {}).unwrap();
        p.s.connection_mut()
            .feed_capsule_data(4, &raw_cap[4..], false, |ev, _| {
                if let H3Event::Capsule { stream_id: 4, capsule: Capsule::Datagram { payload } } = ev {
                    direct_seen.push(payload.to_vec());
                }
            })
            .unwrap();
        assert_eq!(direct_seen, vec![b"direct-dgram".to_vec()]);
        assert_eq!(p.s.connection_mut().feed_capsule_data(4, &raw_cap[..3], true, |_, _| {}), Err(H3Error::CapsuleError));
        assert_eq!(p.s.connection_mut().feed_capsule_data(8, &raw_cap, false, |_, _| {}), Err(H3Error::FrameUnexpected));

        let mut wt = DriverPair::wt(4);
        wt.c.send_capsule(&mut wt.ct, 0, &Capsule::Datagram { payload: b"wt-cap-dgram" }, false).unwrap();
        wt.c.send_capsule(&mut wt.ct, 0, &Capsule::DrainWebTransportSession, false).unwrap();
        let (mut saw_dgram, mut saw_drain) = (false, false);
        feed_bidi(&mut wt.s, &mut wt.st, 0, &bidi_stream(&wt.ct.bidi, 0).0, false, |ev, _| match ev {
            H3Event::Capsule { stream_id: 0, capsule: Capsule::Datagram { payload: b"wt-cap-dgram" } } => saw_dgram = true,
            H3Event::WebTransportSessionDrain { session_id: 0 } => saw_drain = true,
            _ => {}
        })
        .unwrap();
        assert!(saw_dgram && saw_drain);
    }

    #[test]
    fn wt_locally_opened_bidi_replies_resets_and_limit_enforcement() {
        let mut p = DriverPair::wt(4);
        assert_eq!((p.c.open_webtransport_bidi_stream(&mut p.ct, 5, 0), p.s.open_webtransport_bidi_stream(&mut p.st, 4, 0)), (Err(H3Error::IdError), Err(H3Error::IdError)));
        p.c.open_webtransport_bidi_stream(&mut p.ct, 4, 0).unwrap();
        assert_eq!(p.c.open_webtransport_bidi_stream(&mut p.ct, 4, 0), Err(H3Error::IdError));
        p.c.send_webtransport_bidi_data(&mut p.ct, 4, b"req", true).unwrap();
        assert_eq!(p.c.send_webtransport_bidi_data(&mut p.ct, 4, b"late", false), Err(H3Error::IdError));
        let (wire_c, fin_c) = bidi_stream(&p.ct.bidi, 4);
        assert!(fin_c);
        assert_eq!(super::collect_wt_bidi(&mut p.s, &mut p.st, 4, &wire_c, true), vec![(4, 0, b"req".to_vec(), true)]);
        p.s.send_webtransport_bidi_data(&mut p.st, 4, b"rep-1-", false).unwrap();
        p.s.send_webtransport_bidi_data(&mut p.st, 4, b"rep-2", true).unwrap();
        let mut c_rx = (Vec::new(), false);
        for (_, chunk, fin) in p.st.bidi.drain(..).filter(|(id, _, _)| *id == 4) {
            for (_, _, d, f) in super::collect_wt_bidi(&mut p.c, &mut p.ct, 4, &chunk, fin) {
                c_rx.0.extend_from_slice(&d);
                c_rx.1 |= f;
            }
        }
        assert_eq!((c_rx, p.c.connection().webtransport_bidi_session(4)), ((b"rep-1-rep-2".to_vec(), true), None));

        p.c.open_webtransport_bidi_stream(&mut p.ct, 8, 0).unwrap();
        p.c.send_webtransport_bidi_data(&mut p.ct, 8, b"half", false).unwrap();
        let mut saw_stop = false;
        p.c.process_event(&mut p.ct, TransportEvent::BidiStreamStopSending { stream_id: 8, error_code: H3ErrorCode::RequestCancelled }, |ev, _| {
            saw_stop |= matches!(ev, H3Event::StreamStopSending { stream_id: 8, error_code: H3ErrorCode::RequestCancelled })
        })
        .unwrap();
        assert!(saw_stop);
        assert_eq!(p.c.send_webtransport_bidi_data(&mut p.ct, 8, b"blocked", false), Err(H3Error::IdError));
        assert_eq!(super::collect_wt_bidi(&mut p.c, &mut p.ct, 8, b"server-reply", true), vec![(8, 0, b"server-reply".to_vec(), true)]);
        assert_eq!(p.c.connection().webtransport_bidi_session(8), None);

        let mut p2 = DriverPair::new(wt_cfg(4).with_max_concurrent_streams(8));
        p2.open_wt(0, b"wt.example", b"/lim");
        for i in 1..=64u64 {
            p2.c.open_webtransport_bidi_stream(&mut p2.ct, i * 4, 0).unwrap();
        }
        assert_eq!(p2.c.open_webtransport_bidi_stream(&mut p2.ct, 65 * 4, 0), Err(H3Error::MaxConcurrentStreamsExceeded));
        p2.c.reset_stream(&mut p2.ct, 4, H3ErrorCode::RequestCancelled).unwrap();
        assert_eq!(p2.c.connection().webtransport_bidi_session(4), None);
        p2.c.open_webtransport_bidi_stream(&mut p2.ct, 65 * 4, 0).unwrap();
        assert_eq!(p2.c.connection().webtransport_bidi_session(65 * 4), Some(0));
    }
}

mod security_dos_and_uni_isolation {
    use super::{assert_wt_children_aborted, DriverPair};
    use crate::common::{bidi_stream, cli, cli_cfg, drv_tr, feed_bidi, feed_bidi_ok, feed_uni, feed_uni_ok, mk_data, mk_hdrs, mk_hdrs_raw, mk_req, mk_settings, mk_uni, req4, setting, srv, srv_cfg, uni_bytes};
    use crate::wt::{wt_cfg, wt_req_hdrs};
    use marbhttp_h3::*;

    #[test]
    fn aggregate_capsule_buffered_bytes_enforced_tracked_and_drained() {
        let (mut drv, mut tr) = drv_tr(srv_cfg(wt_cfg(4).with_max_total_buffered_bytes(1024)));
        let wt_req = mk_hdrs(&wt_req_hdrs(b"cap.example", b"/wt"));
        for sid in [0u64, 4, 8] {
            feed_bidi_ok(&mut drv, &mut tr, sid, &wt_req, false).unwrap();
            drv.send_response(&mut tr, sid, &[(b":status", b"200")], None, false).unwrap();
        }
        assert_eq!((drv.connection().capsule_buffered_bytes(), drv.buffered_stream_bytes()), (0, 0));
        let partial_data_frame = mk_data(&super::mk_raw_cap(0x00, 500, &[0xaa; 400]));
        feed_bidi_ok(&mut drv, &mut tr, 0, &partial_data_frame, false).unwrap();
        assert_eq!((drv.connection().capsule_buffered_bytes(), drv.buffered_stream_bytes()), (400, 400));
        feed_bidi_ok(&mut drv, &mut tr, 4, &partial_data_frame, false).unwrap();
        assert_eq!((drv.connection().capsule_buffered_bytes(), drv.buffered_stream_bytes()), (800, 800));
        assert_eq!(feed_bidi_ok(&mut drv, &mut tr, 8, &partial_data_frame, false), Err(H3Error::FrameTooLarge));
        assert!(drv.connection().capsule_buffered_bytes() <= 1024);
        let mut saw_cap = false;
        feed_bidi(&mut drv, &mut tr, 0, &mk_data(&[0xbb; 100]), false, |ev, _| {
            if let H3Event::Capsule { stream_id: 0, capsule: Capsule::Datagram { payload } } = ev {
                assert_eq!(payload.len(), 500);
                saw_cap = true;
            }
        })
        .unwrap();
        assert!(saw_cap);
        assert_eq!((drv.connection().capsule_buffered_bytes(), drv.buffered_stream_bytes()), (400, 400));
        drv.process_event(&mut tr, TransportEvent::BidiStreamReset { stream_id: 4, error_code: H3ErrorCode::RequestCancelled }, |_, _| {}).unwrap();
        assert_eq!((drv.connection().capsule_buffered_bytes(), drv.buffered_stream_bytes()), (0, 0));
    }

    #[test]
    fn server_wt_session_promotion_on_2xx_and_rejection_cleanup_both_encoders() {
        let wt_req = mk_hdrs(&wt_req_hdrs(b"wt.example", b"/sess"));
        for dyn_cap in [0usize, 4096] {
            let mut s = srv_cfg(wt_cfg(1).with_qpack_max_table_capacity(dyn_cap));
            let (mut out, mut enc_inst) = (Vec::new(), Vec::new());
            s.feed_request_frame(0, &wt_req, false).unwrap();
            assert!(!s.is_webtransport_session(0) && s.active_webtransport_session_count() == 0 && s.is_extended_connect_stream(0));
            assert_eq!(s.feed_request_frame(4, &wt_req, false), Err(H3Error::MaxConcurrentStreamsExceeded));
            s.encode_headers(0, &[(b":status", b"103")], &mut out, Some(&mut enc_inst)).unwrap();
            assert!(!s.is_webtransport_session(0) && s.is_extended_connect_stream(0));
            out.clear();
            s.encode_headers(0, &[(b":status", b"403")], &mut out, Some(&mut enc_inst)).unwrap();
            assert!(!s.is_webtransport_session(0) && s.active_webtransport_session_count() == 0 && !s.is_extended_connect_stream(0) && s.capsule_buffered_bytes() == 0);
            s.feed_request_frame(8, &wt_req, false).unwrap();
            assert!(!s.is_webtransport_session(8));
            out.clear();
            s.encode_headers(8, &[(b":status", b"200")], &mut out, Some(&mut enc_inst)).unwrap();
            assert!(s.is_webtransport_session(8) && s.active_webtransport_session_count() == 1 && s.is_extended_connect_stream(8));
        }
    }

    #[test]
    fn webtransport_id_varint_single_bind_initiator_and_collision_guards() {
        let cfg = wt_cfg(4).with_qpack_max_table_capacity(4096).with_qpack_blocked_streams(4);
        let (mut s, over, wt_bidi_hdr) = (srv_cfg(cfg), 1u64 << 62, [0x40, 0x41, 0x00]);
        assert_eq!(s.register_webtransport_session(over), Err(H3Error::IdError));
        s.register_webtransport_session(0).unwrap();
        assert_eq!((s.bind_webtransport_uni_stream(over | 2, &[0x00]), s.bind_webtransport_uni_stream(3, &[0x00])), (Err(H3Error::IdError), Err(H3Error::IdError)));
        s.bind_webtransport_uni_stream(6, &[0x00]).unwrap();
        assert_eq!(s.bind_webtransport_uni_stream(6, &[0x00]), Err(H3Error::IdError));
        for bad in [over, 1, 0] {
            assert_eq!(s.feed_webtransport_bidi_header(bad, &wt_bidi_hdr), Err(H3Error::IdError));
        }
        s.feed_request_frame(4, &mk_req(b"GET", b"a.example", b"/"), false).unwrap();
        assert_eq!(s.feed_webtransport_bidi_header(4, &wt_bidi_hdr), Err(H3Error::IdError));
        s.feed_request_frame(8, &mk_hdrs(&wt_req_hdrs(b"a.example", b"/wt")), false).unwrap();
        assert_eq!(s.feed_webtransport_bidi_header(8, &wt_bidi_hdr), Err(H3Error::IdError));
        assert_eq!(s.feed_request_frame(12, &mk_hdrs_raw(&[0x02, 0x00, 0x80]), false).unwrap().0, H3Event::HeadersBlocked { stream_id: 12 });
        assert_eq!(s.feed_webtransport_bidi_header(12, &wt_bidi_hdr), Err(H3Error::IdError));
        assert_eq!(s.feed_webtransport_bidi_header(16, &wt_bidi_hdr).unwrap(), (0, 3));
        assert_eq!(s.feed_webtransport_bidi_header(16, &wt_bidi_hdr), Err(H3Error::IdError));
        let mut c = cli_cfg(cfg);
        c.register_webtransport_session(0).unwrap();
        assert_eq!(c.feed_webtransport_bidi_header(4, &wt_bidi_hdr), Err(H3Error::IdError));
        assert_eq!(c.feed_webtransport_bidi_header(1, &wt_bidi_hdr).unwrap(), (0, 3));
    }

    #[test]
    fn wt_session_stream_stopped_closes_session_and_aborts_all_children() {
        let (cfg, wt_gone) = (wt_cfg(4), H3ErrorCode::from_u64(0x170d7b68));
        let (wt_req, uni_hdr, bidi_hdr) = (mk_hdrs(&wt_req_hdrs(b"wt.example", b"/a")), super::mk_wt_uni(0, b""), super::mk_wt_bidi(0, b""));
        let mk_srv = |extra_children: bool| {
            let (mut sdrv, mut tr) = drv_tr(srv_cfg(cfg));
            feed_bidi_ok(&mut sdrv, &mut tr, 0, &wt_req, false).unwrap();
            sdrv.send_response(&mut tr, 0, &[(b":status", b"200")], None, false).unwrap();
            feed_bidi_ok(&mut sdrv, &mut tr, 4, &bidi_hdr, false).unwrap();
            if extra_children {
                feed_uni_ok(&mut sdrv, &mut tr, 6, &uni_hdr, false).unwrap();
                sdrv.open_webtransport_bidi_stream(&mut tr, 1, 0).unwrap();
            }
            tr.stall_uni_id = Some(7);
            sdrv.open_webtransport_uni_stream(&mut tr, 7, 0).unwrap();
            sdrv.send_webtransport_uni_data(&mut tr, 7, b"queued-uni-payload", false).unwrap();
            (sdrv, tr)
        };
        let (mut sdrv, mut tr) = mk_srv(true);
        assert!(sdrv.has_pending_writes());
        tr.fail_bidi_stream_id = Some(0);
        assert_eq!(sdrv.send_capsule(&mut tr, 0, &Capsule::DrainWebTransportSession, false), Err(H3Error::StreamStopped));
        assert!(!sdrv.connection().is_webtransport_session(0) && sdrv.connection().active_webtransport_session_count() == 0 && !sdrv.has_pending_writes());
        assert_wt_children_aborted(&tr, wt_gone, true);

        let (mut sdrv, mut tr) = mk_srv(false);
        tr.budget = Some(1);
        sdrv.send_capsule(&mut tr, 0, &Capsule::DrainWebTransportSession, false).unwrap();
        assert!(sdrv.has_pending_writes());
        tr.budget = None;
        tr.fail_bidi_stream_id = Some(0);
        assert_eq!(sdrv.flush_pending(&mut tr), Err(H3Error::StreamStopped));
        assert!(!sdrv.connection().is_webtransport_session(0) && !sdrv.has_pending_writes() && tr.resets.contains(&(7, wt_gone)) && tr.resets.contains(&(4, wt_gone)) && tr.stopped.contains(&(4, wt_gone)));
    }

    #[test]
    fn push_stream_errors_isolated_and_trailing_critical_bytes_ignored() {
        let cfg = crate::common::h3_cfg().with_max_uni_streams(4).with_max_body(8).with_qpack_max_table_capacity(4096).with_qpack_blocked_streams(4);
        let (mut cdrv, mut tr) = drv_tr(cli_cfg(cfg));
        cdrv.open_local_control_stream(&mut tr, 2).unwrap();
        cdrv.set_local_qpack_encoder_stream(6);
        cdrv.set_local_qpack_decoder_stream(10);
        cdrv.send_max_push_id(&mut tr, 10).unwrap();
        let (mut srv_enc, mut enc_inst, mut dyn_bad_fs) = (crate::common::qenc(4096, false), Vec::new(), Vec::new());
        srv_enc.set_max_table_capacity(4096, Some(&mut enc_inst));
        srv_enc.set_max_blocked_streams(4);
        srv_enc.encode_field_section_for_stream(7, &[(b"x-no-status", b"dyn-val")], &mut dyn_bad_fs, Some(&mut enc_inst));
        feed_uni_ok(&mut cdrv, &mut tr, 3, &mk_uni(UniStreamType::QpackEncoder, &enc_inst), false).unwrap();

        let bad_push_hdr = super::mk_push_uni(0, &[&mk_hdrs_raw(&dyn_bad_fs)]);
        assert_eq!(feed_uni_ok(&mut cdrv, &mut tr, 7, &bad_push_hdr, false), Err(H3Error::InvalidPseudoHeader));
        assert!(tr.closed.is_empty() && tr.stopped.iter().any(|&(sid, _)| sid == 7) && tr.uni.iter().any(|(sid, bytes)| *sid == 10 && !bytes.is_empty()));
        for b in [0x00u8, 0x02, 0x03] {
            feed_uni_ok(&mut cdrv, &mut tr, 7, &[b, 0x01, 0x02], false).unwrap();
        }
        feed_uni_ok(&mut cdrv, &mut tr, 7, &[0x00], true).unwrap();

        let push11 = super::mk_push_uni(1, &[&mk_hdrs(&[(b":status", b"200")]), &mk_data(b"0123456789")]);
        assert_eq!(feed_uni_ok(&mut cdrv, &mut tr, 11, &push11, false), Err(H3Error::BodyTooLarge));
        assert!(tr.closed.is_empty() && tr.stopped.iter().any(|&(sid, _)| sid == 11));
        feed_uni_ok(&mut cdrv, &mut tr, 11, &[0x00, 0x02, 0x03], true).unwrap();

        enc_inst.clear();
        let mut blocked_bad_fs = Vec::new();
        srv_enc.encode_field_section_for_stream(15, &[(b"x-dyn-bad", b"no-status-blocked")], &mut blocked_bad_fs, Some(&mut enc_inst));
        feed_uni_ok(&mut cdrv, &mut tr, 15, &super::mk_push_uni(2, &[&mk_hdrs_raw(&blocked_bad_fs)]), false).unwrap();
        assert_eq!(cdrv.connection().qpack().blocked_stream_count(), 1);
        feed_uni_ok(&mut cdrv, &mut tr, 3, &enc_inst, false).unwrap();
        assert!(tr.stopped.iter().any(|&(sid, _)| sid == 15));
        feed_uni_ok(&mut cdrv, &mut tr, 15, &[0x00, 0x02, 0x03], true).unwrap();
    }

    #[test]
    fn direct_feed_push_frame_aborts_push_stream_on_data_errors() {
        let mut c = cli_cfg(crate::common::h3_cfg().with_max_body(4));
        c.encode_max_push_id(10, &mut Vec::new()).unwrap();
        c.bind_push_stream(7, &[0x00]).unwrap();
        c.feed_push_frame(7, &mk_hdrs(&[(b":status", b"200")]), false).unwrap();
        assert_eq!(c.feed_push_frame(7, &mk_data(b"12345"), false), Err(H3Error::BodyTooLarge));
        assert_eq!(c.feed_push_frame(7, &mk_data(b"a"), true), Err(H3Error::IdError));
        c.bind_push_stream(11, &[0x01]).unwrap();
        c.feed_push_frame(11, &mk_hdrs(&[(b":status", b"200"), (b"content-length", b"3")]), false).unwrap();
        assert_eq!(c.feed_push_frame(11, &mk_data(b"ab"), true), Err(H3Error::ContentLengthMismatch));
        assert_eq!(c.feed_push_frame(11, &mk_data(b"c"), true), Err(H3Error::IdError));
    }

    #[test]
    fn p1_push_id_set_monotonic_compaction_and_high_id_retention() {
        let mut c = cli_cfg(crate::common::h3_cfg().with_max_concurrent_streams(2));
        c.encode_max_push_id(500, &mut Vec::new()).unwrap();
        c.bind_push_stream(7, &[0x02]).unwrap();
        c.bind_push_stream(11, &[0x01]).unwrap();
        assert_eq!(c.tracked_push_id_count(), 2);
        c.bind_push_stream(15, &[0x00]).unwrap();
        assert_eq!(c.tracked_push_id_count(), 0);
        assert_eq!((c.bind_push_stream(19, &[0x00]), c.bind_push_stream(23, &[0x02])), (Err(H3Error::IdError), Err(H3Error::IdError)));
        let mut p100 = Vec::new();
        encode_varint_vec(100, &mut p100).unwrap();
        c.bind_push_stream(27, &p100).unwrap();
        c.release_uni_stream_state(27);
        for (idx, pid) in (3u64..=75).enumerate() {
            let (mut v, sid) = (Vec::new(), 31 + (idx as u64) * 4);
            encode_varint_vec(pid, &mut v).unwrap();
            c.bind_push_stream(sid, &v).unwrap();
            c.release_uni_stream_state(sid);
        }
        assert_eq!((c.tracked_push_id_count(), c.bind_push_stream(403, &p100)), (1, Err(H3Error::IdError)));
    }

    #[test]
    fn p1_server_wt_200_with_fin_does_not_promote_session() {
        let (cfg, wt_req) = (wt_cfg(1), wt_req_hdrs(b"wt-fin.example", b"/session"));
        for use_modes in [false, true] {
            let mut p = DriverPair::new(cfg);
            p.c.send_request(&mut p.ct, 0, &wt_req, None, false).unwrap();
            p.c2s_bidi(0, false);
            if use_modes {
                p.s.send_response_with_modes(&mut p.st, 0, &[(b":status", b"200", IndexingMode::Indexed)], None, true).unwrap();
            } else {
                p.s.send_response(&mut p.st, 0, &[(b":status", b"200")], None, true).unwrap();
            }
            assert!(!p.s.connection().is_webtransport_session(0) && p.s.connection().active_webtransport_session_count() == 0 && bidi_stream(&p.st.bidi, 0).1);
            if !use_modes {
                p.s2c_bidi(0, true);
                p.c.send_request(&mut p.ct, 4, &wt_req, None, false).unwrap();
                p.c2s_bidi(4, false);
                p.s.send_response(&mut p.st, 4, &[(b":status", b"200")], None, false).unwrap();
                assert!(p.s.connection().is_webtransport_session(4) && p.s.connection().active_webtransport_session_count() == 1);
            }
        }
    }

    #[test]
    fn p1_client_is_drained_waits_for_pending_wt_and_ext_connect() {
        let (cfg, sw) = (wt_cfg(4), super::wt_settings(4));
        let mk_pending = |hdrs: &[(&[u8], &[u8])]| {
            let mut c = cli_cfg(cfg);
            c.feed_control_frame(&sw).unwrap();
            c.encode_headers(0, hdrs, &mut Vec::new(), None).unwrap();
            c.encode_goaway(0, &mut Vec::new()).unwrap();
            assert!(!c.is_drained());
            c
        };
        let mut cli_wt = mk_pending(&wt_req_hdrs(b"wt.example", b"/wt"));
        cli_wt.feed_request_frame(0, &mk_hdrs(&[(b":status", b"403")]), true).unwrap();
        assert!(cli_wt.is_drained());

        let mut cli_ext = mk_pending(&super::ext_connect_req(b"connect-udp", b"udp.example", b"/.well-known/masque/udp/192.0.2.6/443/"));
        cli_ext.reset_request_stream(0);
        assert!(cli_ext.is_drained());
    }

    #[test]
    fn server_wt_bidi_stream_1_succeeds_after_client_stream_0_finishes() {
        let mut p = DriverPair::new(wt_cfg(4));
        p.c.send_request(&mut p.ct, 0, &req4(b"GET", b"wt-collide.example", b"/"), None, true).unwrap();
        p.c2s_bidi(0, true);
        p.s.send_response(&mut p.st, 0, &[(b":status", b"200")], Some(b"ok"), true).unwrap();
        p.s2c_bidi(0, true);
        p.open_wt(4, b"wt-collide.example", b"/wt");

        p.s.open_webtransport_bidi_stream(&mut p.st, 1, 4).unwrap();
        p.s.send_webtransport_bidi_data(&mut p.st, 1, b"server-wt-hello", true).unwrap();
        let (s1_wire, s1_fin) = bidi_stream(&p.st.bidi, 1);
        assert_eq!((super::collect_wt_bidi(&mut p.c, &mut p.ct, 1, &s1_wire, s1_fin), p.c.open_webtransport_bidi_stream(&mut p.ct, 0, 4)), (vec![(1, 4, b"server-wt-hello".to_vec(), true)], Err(H3Error::IdError)));
    }

    #[test]
    fn push_and_wt_public_api_coverage() {
        let mut p = DriverPair::new(wt_cfg(4));
        p.open_wt(0, b"drain.example", b"/s");
        assert!(!p.s.connection().is_webtransport_session_draining(0));
        p.s.connection_mut().drain_webtransport_session(0);
        assert!(p.s.connection().is_webtransport_session_draining(0));

        let (mut s, mut c, mut max_push_wire) = (srv(), cli(), Vec::new());
        s.feed_control_frame(&mk_settings(&[])).unwrap();
        c.encode_max_push_id(8, &mut max_push_wire).unwrap();
        s.feed_control_frame(&max_push_wire).unwrap();
        let push_hdrs: &[(&[u8], &[u8], IndexingMode)] = &[(b":status", b"200", IndexingMode::Indexed), (b"content-length", b"4", IndexingMode::WithoutIndexing), (b"x-secret", b"tok", IndexingMode::NeverIndexed)];
        let push_trls: &[(&[u8], &[u8], IndexingMode)] = &[(b"x-checksum", b"abc", IndexingMode::NeverIndexed)];
        assert_eq!(
            (c.encode_push_headers_with_modes(7, push_hdrs, &mut Vec::new(), None), c.encode_push_trailers_with_modes(7, push_trls, &mut Vec::new(), None)),
            (Err(H3Error::FrameUnexpected), Err(H3Error::FrameUnexpected))
        );
        let (mut hdr_wire, mut data_wire, mut trl_wire) = (Vec::new(), Vec::new(), Vec::new());
        assert!(s.encode_push_headers_with_modes(7, push_hdrs, &mut hdr_wire, None).unwrap() > 0);
        s.encode_data(b"body", &mut data_wire).unwrap();
        assert!(s.encode_push_trailers_with_modes(7, push_trls, &mut trl_wire, None).unwrap() > 0);
        assert_eq!(c.push_stream_id(7), None);
        c.open_uni_stream(7, &[0x01]).unwrap();
        c.bind_push_stream(7, &[0x00]).unwrap();
        assert_eq!(c.push_stream_id(7), Some(0));
        assert!(matches!(c.feed_push_frame(7, &hdr_wire, false).unwrap().0, H3Event::PushHeaders { stream_id: 7, push_id: 0, .. }));
        assert_eq!(c.clone().finish_push_stream(7), Err(H3Error::ContentLengthMismatch));
        assert!(matches!(c.feed_push_frame(7, &data_wire, false).unwrap().0, H3Event::PushData { stream_id: 7, push_id: 0, data: b"body", fin: false }));
        assert!(matches!(c.feed_push_frame(7, &trl_wire, false).unwrap().0, H3Event::PushTrailers { stream_id: 7, push_id: 0 }));
        c.finish_push_stream(7).unwrap();
        assert_eq!(c.push_stream_id(7), None);
    }

    #[test]
    fn direct_registered_wt_session_accepts_empty_fin_after_close_capsule() {
        let mut srv = srv_cfg(crate::common::h3_cfg().with_enable_connect_protocol(true).with_enable_webtransport(true).with_webtransport_max_sessions(4));
        srv.register_webtransport_session(0).unwrap();
        assert!(srv.is_webtransport_session(0));
        let (mut close_wire, mut saw_close) = (Vec::new(), false);
        encode_close_webtransport_session(99, b"done", &mut close_wire).unwrap();
        srv.feed_capsule_data(0, &close_wire, false, |ev, _| saw_close |= matches!(ev, H3Event::WebTransportSessionClose { session_id: 0, error_code: 99, message: b"done" })).unwrap();
        assert!(saw_close && !srv.is_webtransport_session(0));
        assert_eq!(
            (srv.feed_capsule_data(0, b"extra", false, |_, _| {}), srv.feed_capsule_data(0, b"", true, |_, _| {}), srv.feed_capsule_data(4, b"", true, |_, _| {})),
            (Err(H3Error::CapsuleError), Ok(()), Err(H3Error::FrameUnexpected))
        );
    }

    #[test]
    fn wt_draft15_settings_protocol_capsules_and_flow_control() {
        assert_eq!(
            (H3SettingId::WtEnabled.as_u64(), H3SettingId::WtMaxSessions.as_u64(), H3SettingId::WtInitialMaxData.as_u64(), H3SettingId::WtInitialMaxStreamsUni.as_u64(), H3SettingId::WtInitialMaxStreamsBidi.as_u64()),
            (0x2c7c_f000, 0x14e9_cd29, 0x2b61, 0x2b64, 0x2b65)
        );
        let d15_cfg = crate::common::h3_cfg()
            .with_enable_connect_protocol(true)
            .with_enable_h3_datagram(true)
            .with_wt_enabled(true)
            .with_wt_max_sessions(4)
            .with_wt_initial_max_data(16)
            .with_wt_initial_max_streams_uni(1)
            .with_wt_initial_max_streams_bidi(1);
        let (srv_c, mut cli_c, mut s_ctrl) = (srv_cfg(d15_cfg), cli_cfg(d15_cfg), Vec::new());
        srv_c.encode_local_control_stream(&mut s_ctrl).unwrap();
        let (_, n0) = cli_c.open_uni_stream(3, &s_ctrl).unwrap();
        let (H3Event::Settings(ps), _) = cli_c.feed_control_frame(&s_ctrl[n0..]).unwrap() else { panic!("expected Settings") };
        assert_eq!((ps.wt_enabled, ps.wt_max_sessions, ps.wt_initial_max_data, ps.wt_initial_max_streams_uni, ps.wt_initial_max_streams_bidi), (true, 4, 16, 1, 1));
        assert!(cli_c.webtransport_enabled());
        for (id, exp) in [(H3SettingId::WtEnabled, 1), (H3SettingId::WtMaxSessions, 4), (H3SettingId::WtInitialMaxData, 16), (H3SettingId::WtInitialMaxStreamsUni, 1), (H3SettingId::WtInitialMaxStreamsBidi, 1)] {
            assert_eq!(cli_c.peer_setting(id.as_u64()), Some(exp));
        }
        assert_eq!(encode_h3_settings(&[setting(H3SettingId::WtEnabled, 2)], &mut Vec::new()), Err(H3Error::SettingsError));
        assert_eq!(cli_cfg(d15_cfg).feed_control_frame(&super::mk_raw_setting_frame(H3SettingId::WtEnabled, 2)), Err(H3Error::SettingsError));
        assert_eq!(cli_cfg(d15_cfg).feed_control_frame(&mk_settings(&[setting(H3SettingId::WtInitialMaxData, 16), setting(H3SettingId::WtInitialMaxData, 32)])), Err(H3Error::SettingsError));
        let mut zc = cli_cfg(d15_cfg);
        zc.restore_zero_rtt_settings(PeerSettings::new().with_wt_enabled(true).with_wt_max_sessions(4).with_wt_initial_max_data(32).with_wt_initial_max_streams_uni(2).with_wt_initial_max_streams_bidi(2)).unwrap();
        let down = mk_settings(&[
            setting(H3SettingId::WtEnabled, 1),
            setting(H3SettingId::WtMaxSessions, 4),
            setting(H3SettingId::WtInitialMaxData, 16),
            setting(H3SettingId::WtInitialMaxStreamsUni, 2),
            setting(H3SettingId::WtInitialMaxStreamsBidi, 2),
        ]);
        assert_eq!(zc.feed_control_frame(&down), Err(H3Error::SettingsError));
        let caps = [
            Capsule::WtMaxData { max_data: 4096 },
            Capsule::WtMaxStreamsBidi { max_streams: 12 },
            Capsule::WtMaxStreamsUni { max_streams: 8 },
            Capsule::WtDataBlocked { limit: 4096 },
            Capsule::WtStreamsBlockedBidi { limit: 12 },
            Capsule::WtStreamsBlockedUni { limit: 8 },
        ];
        let (mut cap_wire, mut pos) = (Vec::new(), 0);
        caps.iter().for_each(|c| {
            encode_capsule(c, &mut cap_wire).unwrap();
        });
        for exp in &caps {
            let (got, n) = decode_webtransport_capsule(&cap_wire[pos..], 1024).unwrap();
            assert_eq!(got, *exp);
            pos += n;
        }
        assert_eq!((pos, decode_webtransport_capsule(&super::mk_raw_cap(CAPSULE_TYPE_WT_MAX_DATA, 2, &[0x01, 0xff]), 64)), (cap_wire.len(), Err(H3Error::CapsuleError)));
        for h2_id in [0x190b_4d3eu64, 0x190b_4d42] {
            let (h2_wire, mut reenc) = (super::mk_raw_cap(h2_id, 0, &[]), Vec::new());
            assert_eq!((decode_webtransport_capsule(&h2_wire, 64), decode_capsule(&h2_wire, 64).unwrap().0), (Err(H3Error::CapsuleError), Capsule::Unknown { capsule_type: h2_id, value: b"" }));
            encode_capsule(&Capsule::Unknown { capsule_type: h2_id, value: b"" }, &mut reenc).unwrap();
            assert_eq!(reenc, h2_wire);
        }
        let mut p = DriverPair::new(d15_cfg);
        p.c.send_request(&mut p.ct, 0, &super::ext_connect_req(b"webtransport-h3", b"wt15.example", b"/s"), None, false).unwrap();
        p.c2s_bidi(0, false);
        p.s.send_response(&mut p.st, 0, &[(b":status", b"200")], None, false).unwrap();
        p.s2c_bidi(0, false);
        assert!(p.s.connection().is_webtransport_session(0) && p.c.connection().is_webtransport_session(0) && p.c.connection().webtransport_flow_control(0).map(|f| f.peer_max_data) == Some(16));
        p.c.open_webtransport_uni_stream(&mut p.ct, 6, 0).unwrap();
        assert_eq!(p.c.open_webtransport_uni_stream(&mut p.ct, 10, 0), Err(H3Error::MaxConcurrentStreamsExceeded));
        p.c.send_webtransport_uni_data(&mut p.ct, 6, b"0123456789ab", false).unwrap();
        assert_eq!(p.c.send_webtransport_uni_data(&mut p.ct, 6, b"overflow", false), Err(H3Error::BodyTooLarge));
        let s0_before = bidi_stream(&p.st.bidi, 0).0.len();
        for cap in [Capsule::WtMaxStreamsUni { max_streams: 2 }, Capsule::WtMaxData { max_data: 64 }, Capsule::WtMaxData { max_data: 32 }, Capsule::WtDataBlocked { limit: 16 }] {
            p.s.send_capsule(&mut p.st, 0, &cap, false).unwrap();
        }
        let mut fc_events = Vec::new();
        feed_bidi(&mut p.c, &mut p.ct, 0, &bidi_stream(&p.st.bidi, 0).0[s0_before..], false, |ev, _| match ev {
            H3Event::WebTransportMaxStreamsUni { session_id: 0, max_streams } => fc_events.push(("uni", max_streams)),
            H3Event::WebTransportMaxData { session_id: 0, max_data } => fc_events.push(("data", max_data)),
            H3Event::WebTransportDataBlocked { session_id: 0, limit } => fc_events.push(("blocked", limit)),
            _ => {}
        })
        .unwrap();
        assert_eq!(fc_events, vec![("uni", 2), ("data", 64), ("data", 32), ("blocked", 16)]);
        assert_eq!(p.c.connection().webtransport_flow_control(0).map(|f| (f.peer_max_data, f.peer_max_streams_uni)), Some((64, 2)));
        p.c.open_webtransport_uni_stream(&mut p.ct, 10, 0).unwrap();
        p.c.send_webtransport_uni_data(&mut p.ct, 6, b"overflow", true).unwrap();
        let c0_before = bidi_stream(&p.ct.bidi, 0).0.len();
        p.c.send_capsule(&mut p.ct, 0, &Capsule::CloseWebTransportSession { error_code: 0, message: b"" }, true).unwrap();
        feed_bidi_ok(&mut p.s, &mut p.st, 0, &bidi_stream(&p.ct.bidi, 0).0[c0_before..], true).unwrap();
        assert_eq!((p.c.connection().webtransport_flow_control(0), p.s.connection().webtransport_flow_control(0)), (None, None));
    }

    #[test]
    fn server_push_head_allows_content_length_without_body_and_rejects_body_conn_and_driver() {
        let mut p = DriverPair::new(crate::common::h3_cfg());
        let ctrl_before = uni_bytes(&p.ct.uni, 2).len();
        p.c.send_max_push_id(&mut p.ct, 8).unwrap();
        feed_uni_ok(&mut p.s, &mut p.st, 2, &uni_bytes(&p.ct.uni, 2)[ctrl_before..], false).unwrap();

        let (head_promise, resp_cl) = (req4(b"HEAD", b"cdn.example", b"/meta"), [(b":status".as_slice(), b"200".as_slice()), (b"content-length", b"123")]);
        p.s.send_push_promise(&mut p.st, 0, 0, &head_promise).unwrap();
        let mut saw_pp = false;
        feed_bidi(&mut p.c, &mut p.ct, 0, &bidi_stream(&p.st.bidi, 0).0, false, |ev, conn| {
            if let H3Event::PushPromise { push_id: 0, head, .. } = ev {
                assert_eq!(head.method(conn.header_scratch()), b"HEAD");
                saw_pp = true;
            }
        })
        .unwrap();
        assert!(saw_pp);

        p.s.open_push_stream(&mut p.st, 7, 0).unwrap();
        assert_eq!(p.s.send_push_response(&mut p.st, 7, &resp_cl, Some(b"x"), true), Err(H3Error::ContentLengthMismatch));
        p.s.send_push_response(&mut p.st, 7, &resp_cl, None, true).unwrap();
        let mut got_push_hdrs = None;
        feed_uni(&mut p.c, &mut p.ct, 7, &uni_bytes(&p.st.uni, 7), true, |ev, _| {
            if let H3Event::PushHeaders { stream_id: 7, push_id: 0, head, fin } = ev {
                got_push_hdrs = Some((head.status, head.content_length, fin));
            }
        })
        .unwrap();
        assert_eq!(got_push_hdrs, Some((200, Some(123), true)));

        let s0_before = bidi_stream(&p.st.bidi, 0).0.len();
        p.s.send_push_promise(&mut p.st, 0, 1, &head_promise).unwrap();
        feed_bidi_ok(&mut p.c, &mut p.ct, 0, &bidi_stream(&p.st.bidi, 0).0[s0_before..], false).unwrap();
        let raw_push = super::mk_push_uni(1, &[&mk_hdrs(&resp_cl), &mk_data(b"boom")]);
        assert_eq!(feed_uni_ok(&mut p.c, &mut p.ct, 11, &raw_push, true), Err(H3Error::ContentLengthMismatch));
    }

    #[test]
    fn wt_early_reordered_stream_buffering_promotion_and_rejection_isolation() {
        let mut p = DriverPair::new(wt_cfg(4).with_wt_max_buffered_streams(2));
        let wt_rej = H3ErrorCode::Unknown(WT_BUFFERED_STREAM_REJECTED);

        let (u6, b8, u10) = (super::mk_wt_uni(0, b"early-uni"), super::mk_wt_bidi(0, b"early-bidi"), super::mk_wt_uni(0, b"overflow-uni"));
        feed_uni(&mut p.s, &mut p.st, 6, &u6[..5], false, |ev, _| panic!("unexpected early: {ev:?}")).unwrap();
        feed_uni(&mut p.s, &mut p.st, 6, &u6[5..], true, |ev, _| panic!("unexpected early: {ev:?}")).unwrap();
        feed_bidi(&mut p.s, &mut p.st, 8, &b8, false, |ev, _| panic!("unexpected early: {ev:?}")).unwrap();
        assert_eq!((p.s.buffered_webtransport_stream_count(), p.s.buffered_webtransport_stream_count_for_session(0)), (2, 2));
        feed_uni_ok(&mut p.s, &mut p.st, 10, &u10, false).unwrap();
        assert!(p.s.buffered_webtransport_stream_count() == 2 && p.st.stopped.contains(&(10, wt_rej)) && p.st.closed.is_empty());
        let connect_req = wt_req_hdrs(b"wt.example", b"/early");
        p.c.send_request(&mut p.ct, 0, &connect_req, None, false).unwrap();
        p.c2s_bidi(0, false);
        assert_eq!(p.s.buffered_webtransport_stream_count(), 2);
        p.s.send_response(&mut p.st, 0, &[(b":status", b"200")], None, false).unwrap();
        let push_wt = |out: &mut Vec<(&'static str, u64, u64, Vec<u8>, bool)>, ev: H3Event<'_>| match ev {
            H3Event::WebTransportUniData { stream_id, session_id, data, fin } => out.push(("uni", stream_id, session_id, data.to_vec(), fin)),
            H3Event::WebTransportBidiData { stream_id, session_id, data, fin } => out.push(("bidi", stream_id, session_id, data.to_vec(), fin)),
            _ => {}
        };
        let mut promoted = Vec::new();
        let count = p.s.drain_buffered_webtransport_streams(&mut p.st, 0, |ev, _| push_wt(&mut promoted, ev)).unwrap();
        assert_eq!((count, p.s.buffered_webtransport_stream_count()), (2, 0));
        assert_eq!(promoted, vec![("uni", 6, 0, b"early-uni".to_vec(), true), ("bidi", 8, 0, b"early-bidi".to_vec(), false)]);
        assert_eq!(super::collect_wt_bidi(&mut p.s, &mut p.st, 8, b"-tail", true), vec![(8, 0, b"-tail".to_vec(), true)]);
        feed_uni(&mut p.c, &mut p.ct, 7, &super::mk_wt_uni(0, b"srv-uni"), true, |_, _| panic!("must buffer until 200")).unwrap();
        feed_bidi(&mut p.c, &mut p.ct, 1, &super::mk_wt_bidi(0, b"srv-bidi"), true, |_, _| panic!("must buffer until 200")).unwrap();
        assert_eq!(p.c.buffered_webtransport_stream_count_for_session(0), 2);
        let ((resp0_wire, _), mut cli_promoted) = (bidi_stream(&p.st.bidi, 0), Vec::new());
        feed_bidi(&mut p.c, &mut p.ct, 0, &resp0_wire, false, |ev, _| push_wt(&mut cli_promoted, ev)).unwrap();
        assert_eq!((p.c.buffered_webtransport_stream_count(), cli_promoted), (0, vec![("uni", 7, 0, b"srv-uni".to_vec(), true), ("bidi", 1, 0, b"srv-bidi".to_vec(), true)]));
        feed_uni_ok(&mut p.s, &mut p.st, 14, &super::mk_wt_uni(4, b"orphan-u"), false).unwrap();
        feed_bidi_ok(&mut p.s, &mut p.st, 12, &super::mk_wt_bidi(4, b"orphan-b"), false).unwrap();
        assert_eq!(p.s.buffered_webtransport_stream_count_for_session(4), 2);
        p.c.send_request(&mut p.ct, 4, &connect_req, None, false).unwrap();
        p.c2s_bidi(4, false);
        (p.st.resets, p.st.stopped) = (Vec::new(), Vec::new());
        p.s.send_response(&mut p.st, 4, &[(b":status", b"403")], None, true).unwrap();
        assert!(
            p.s.buffered_webtransport_stream_count_for_session(4) == 0 && p.st.stopped.contains(&(14, wt_rej)) && p.st.resets.contains(&(12, wt_rej)) && p.st.stopped.contains(&(12, wt_rej)) && p.st.closed.is_empty()
        );
        feed_uni_ok(&mut p.s, &mut p.st, 18, &super::mk_wt_uni(4, b""), true).unwrap();
        assert!(p.st.stopped.contains(&(18, wt_rej)) && p.st.closed.is_empty() && p.s.connection().is_webtransport_session(0));
    }

    #[test]
    fn p1_wt_drain_flow_control_error_purges_remaining_buffered_streams() {
        let cfg = wt_cfg(4).with_wt_enabled(true).with_wt_max_sessions(4).with_wt_initial_max_data(5).with_wt_max_buffered_streams(4);
        let mut p = DriverPair::new(cfg);
        let wt_rej = H3ErrorCode::Unknown(WT_BUFFERED_STREAM_REJECTED);

        // Buffer 3 early streams for session 0: first uni stream exceeds initial_max_data (5B),
        // followed by a non-FIN uni stream and a non-FIN bidi stream.
        feed_uni_ok(&mut p.s, &mut p.st, 6, &super::mk_wt_uni(0, b"0123456789"), false).unwrap();
        feed_uni_ok(&mut p.s, &mut p.st, 10, &super::mk_wt_uni(0, b"rem-uni"), false).unwrap();
        feed_bidi_ok(&mut p.s, &mut p.st, 8, &super::mk_wt_bidi(0, b"rem-bidi"), false).unwrap();
        assert_eq!((p.s.buffered_webtransport_stream_count(), p.s.buffered_webtransport_stream_count_for_session(0)), (3, 3));
        assert!(p.s.buffered_stream_bytes() > 0);

        // Establish session 0 via Extended CONNECT + 200 OK.
        let connect_req = wt_req_hdrs(b"wt.example", b"/fc-purge");
        p.c.send_request(&mut p.ct, 0, &connect_req, None, false).unwrap();
        p.c2s_bidi(0, false);
        p.s.send_response(&mut p.st, 0, &[(b":status", b"200")], None, false).unwrap();
        (p.st.resets, p.st.stopped) = (Vec::new(), Vec::new());

        // Draining session 0 fails on stream 6 with BodyTooLarge (WT flow control) and MUST purge streams 10 and 8.
        let err = p.s.drain_buffered_webtransport_streams(&mut p.st, 0, |_, _| {}).unwrap_err();
        assert_eq!(err, H3Error::BodyTooLarge);
        assert_eq!((p.s.buffered_webtransport_stream_count(), p.s.buffered_webtransport_stream_count_for_session(0), p.s.buffered_stream_bytes()), (0, 0, 0));
        assert!(p.st.stopped.contains(&(10, wt_rej)), "remaining uni stream 10 must receive STOP_SENDING(WT_BUFFERED_STREAM_REJECTED)");
        assert!(p.st.stopped.contains(&(8, wt_rej)) && p.st.resets.contains(&(8, wt_rej)), "remaining bidi stream 8 must receive RESET_STREAM + STOP_SENDING(WT_BUFFERED_STREAM_REJECTED)");

        // Late non-FIN data on rejected streams 10 and 8 does not re-buffer or leak bytes.
        feed_uni_ok(&mut p.s, &mut p.st, 10, b"late-uni", false).unwrap();
        feed_bidi_ok(&mut p.s, &mut p.st, 8, b"late-bidi", false).unwrap();
        assert_eq!(p.s.buffered_webtransport_stream_count(), 0);

        // Subsequent early streams for a new session 4 are admitted up to wt_max_buffered_streams.
        feed_uni_ok(&mut p.s, &mut p.st, 14, &super::mk_wt_uni(4, b"ok-u"), false).unwrap();
        feed_bidi_ok(&mut p.s, &mut p.st, 12, &super::mk_wt_bidi(4, b"ok-b"), false).unwrap();
        assert_eq!((p.s.buffered_webtransport_stream_count(), p.s.buffered_webtransport_stream_count_for_session(4)), (2, 2));
    }

    #[test]
    fn wt_early_stream_reset_cycles_no_unbounded_leak() {
        let cfg = wt_cfg(4).with_wt_enabled(true).with_wt_max_sessions(4).with_wt_max_buffered_streams(1);
        let mut p = DriverPair::new(cfg);

        // 1,000 early stream open-and-reset cycles on the same session and across many distinct sessions
        // with wt_max_buffered_streams = 1 must unlink in O(1) and leave zero retained counts or bytes.
        for i in 0..1000u64 {
            let sid = if i < 500 { 0 } else { (i - 499) * 4 };
            if (i & 1) == 0 {
                let uni_id = 6 + i * 4;
                feed_uni_ok(&mut p.s, &mut p.st, uni_id, &super::mk_wt_uni(sid, b"early-u"), false).unwrap();
                assert_eq!((p.s.buffered_webtransport_stream_count(), p.s.buffered_webtransport_stream_count_for_session(sid)), (1, 1));
                p.s.process_event(&mut p.st, TransportEvent::UniStreamReset { stream_id: uni_id, error_code: H3ErrorCode::NoError }, |_, _| {}).unwrap();
            } else {
                let bidi_id = 4 + i * 4;
                feed_bidi_ok(&mut p.s, &mut p.st, bidi_id, &super::mk_wt_bidi(sid, b"early-b"), false).unwrap();
                assert_eq!((p.s.buffered_webtransport_stream_count(), p.s.buffered_webtransport_stream_count_for_session(sid)), (1, 1));
                p.s.process_event(&mut p.st, TransportEvent::BidiStreamReset { stream_id: bidi_id, error_code: H3ErrorCode::NoError }, |_, _| {}).unwrap();
            }
            assert_eq!((p.s.buffered_webtransport_stream_count(), p.s.buffered_webtransport_stream_count_for_session(sid), p.s.buffered_stream_bytes()), (0, 0, 0));
        }

        // Verify normal early stream buffering and promotion still work after 1,000 reset cycles.
        feed_uni_ok(&mut p.s, &mut p.st, 100_006, &super::mk_wt_uni(0, b"after-resets"), true).unwrap();
        assert_eq!((p.s.buffered_webtransport_stream_count(), p.s.buffered_webtransport_stream_count_for_session(0)), (1, 1));
        let connect_req = wt_req_hdrs(b"wt.example", b"/after-reset-cycles");
        p.c.send_request(&mut p.ct, 0, &connect_req, None, false).unwrap();
        p.c2s_bidi(0, false);
        p.s.send_response(&mut p.st, 0, &[(b":status", b"200")], None, false).unwrap();
        let mut promoted = Vec::new();
        let count =
            p.s.drain_buffered_webtransport_streams(&mut p.st, 0, |ev, _| {
                if let H3Event::WebTransportUniData { stream_id, session_id, data, fin } = ev {
                    promoted.push((stream_id, session_id, data.to_vec(), fin));
                }
            })
            .unwrap();
        assert_eq!((count, p.s.buffered_webtransport_stream_count(), p.s.buffered_webtransport_stream_count_for_session(0), p.s.buffered_stream_bytes()), (1, 0, 0, 0));
        assert_eq!(promoted, vec![(100_006, 0, b"after-resets".to_vec(), true)]);
    }

    #[test]
    fn webtransport_subprotocol_negotiation_and_extended_connect_builders() {
        use marbhttp_h3::{
            decode_wt_protocol, encode_wt_available_protocols, encode_wt_protocol, negotiate_wt_protocol, parse_wt_available_protocols, webtransport_request_headers, webtransport_request_headers_with_protocols,
            webtransport_response_headers, webtransport_response_headers_with_protocol, SliceSink, PROTOCOL_WEBTRANSPORT, WT_AVAILABLE_PROTOCOLS_HEADER, WT_PROTOCOL_HEADER,
        };
        assert_eq!((PROTOCOL_WEBTRANSPORT, WT_AVAILABLE_PROTOCOLS_HEADER, WT_PROTOCOL_HEADER), (b"webtransport".as_slice(), b"wt-available-protocols".as_slice(), b"wt-protocol".as_slice()));
        let (mut offered, mut selected) = (Vec::new(), Vec::new());
        encode_wt_available_protocols(&[b"proto/v2", br#"escaped"quote\slash"#, b"proto/v1"], &mut offered).unwrap();
        assert_eq!(parse_wt_available_protocols(&offered).unwrap(), vec![b"proto/v2".to_vec(), br#"escaped"quote\slash"#.to_vec(), b"proto/v1".to_vec()]);
        for (hdr, supp, exp) in [
            (offered.as_slice(), &[b"proto/v1".as_slice(), b"proto/v2"][..], Some(b"proto/v2".as_slice())),
            (&offered, &[br#"escaped"quote\slash"#], Some(br#"escaped"quote\slash"#.as_slice())),
            (&offered, &[b"other"], None),
            (br#""a";foo=1, "b";bar=?1"#, &[b"b"], Some(b"b".as_slice())),
        ] {
            assert_eq!(negotiate_wt_protocol(hdr, supp).unwrap(), exp);
        }
        encode_wt_protocol(br#"escaped"quote\slash"#, &mut selected).unwrap();
        assert_eq!((decode_wt_protocol(&selected).unwrap(), decode_wt_protocol(br#""proto/v2";v=2"#).unwrap()), (br#"escaped"quote\slash"#.to_vec(), b"proto/v2".to_vec()));
        assert_eq!(
            (encode_wt_available_protocols(&[], &mut Vec::new()), encode_wt_available_protocols(&[b"bad\x01"], &mut Vec::new()), encode_wt_protocol(b"bad\r\n", &mut Vec::new())),
            (Err(H3Error::InvalidHeaderValue), Err(H3Error::InvalidHeaderValue), Err(H3Error::InvalidHeaderValue))
        );
        for bad in [b"".as_slice(), b"token", b"(\"a\" \"b\")", b"123", br#""unterminated"#, br#""a", 42"#] {
            assert_eq!((parse_wt_available_protocols(bad), negotiate_wt_protocol(bad, &[b"a"])), (Err(H3Error::InvalidHeaderValue), Err(H3Error::InvalidHeaderValue)));
        }
        for bad in [b"".as_slice(), b"token", b"123", br#""unterminated"#] {
            assert_eq!(decode_wt_protocol(bad), Err(H3Error::InvalidHeaderValue));
        }
        let mut tiny = [0u8; 4];
        assert_eq!(encode_wt_available_protocols(&[b"long-protocol"], &mut SliceSink::new(&mut tiny)), Err(H3Error::BufferTooSmall));
        assert_eq!(encode_wt_protocol(b"long-protocol", &mut SliceSink::new(&mut tiny)), Err(H3Error::BufferTooSmall));

        let cfg = wt_cfg(4).with_wt_enabled(true).with_wt_max_sessions(4);
        let (mut cli, mut srv, mut cc, mut sc) = (cli_cfg(cfg), srv_cfg(cfg), Vec::new(), Vec::new());
        cli.encode_local_control_stream(&mut cc).unwrap();
        srv.encode_local_control_stream(&mut sc).unwrap();
        srv.feed_control_frame(&cc[1..]).unwrap();
        cli.feed_control_frame(&sc[1..]).unwrap();
        let (mut req_wire, mut resp_proto, mut resp_wire) = (Vec::new(), Vec::new(), Vec::new());
        cli.encode_headers(0, &webtransport_request_headers_with_protocols(b"wt.example", b"/chat", &offered), &mut req_wire, None).unwrap();
        let (H3Event::RequestHeaders { stream_id: 0, head, .. }, _) = srv.feed_request_frame(0, &req_wire, false).unwrap() else { panic!("expected RequestHeaders") };
        assert_eq!(head.protocol(srv.header_scratch()), Some(PROTOCOL_WEBTRANSPORT));
        let offered_hdr = srv.header_scratch().iter().find(|(k, _)| *k == WT_AVAILABLE_PROTOCOLS_HEADER).unwrap().1;
        let chosen = negotiate_wt_protocol(offered_hdr, &[b"proto/v1", b"proto/v2"]).unwrap().unwrap();
        assert_eq!(chosen, b"proto/v2");
        encode_wt_protocol(chosen, &mut resp_proto).unwrap();
        srv.encode_headers(0, &webtransport_response_headers_with_protocol(&resp_proto), &mut resp_wire, None).unwrap();
        let (H3Event::Response { stream_id: 0, head, .. }, _) = cli.feed_response_frame(0, &resp_wire, false).unwrap() else { panic!("expected Response") };
        assert_eq!((head.status, decode_wt_protocol(cli.header_scratch().iter().find(|(k, _)| *k == WT_PROTOCOL_HEADER).unwrap().1).unwrap()), (200, b"proto/v2".to_vec()));
        assert!(cli.is_webtransport_session(0) && srv.is_webtransport_session(0));
        assert_eq!((webtransport_request_headers(b"wt.example", b"/plain").len(), webtransport_response_headers()), (5, [(b":status".as_slice(), b"200".as_slice())]));
    }

    #[test]
    fn webtransport_request_validation_and_origin_policy() {
        // 1. Direct check_same_origin cases (case-insensitive scheme/host, default port normalization, IPv6, null/cross-origin rejection).
        assert!(check_same_origin(b"https://wt.example", b"https", b"wt.example"));
        assert!(check_same_origin(b"HTTPS://WT.EXAMPLE:443", b"https", b"wt.example"));
        assert!(check_same_origin(b"https://wt.example", b"https", b"wt.example:443"));
        assert!(check_same_origin(b"http://wt.example:80", b"http", b"wt.example"));
        assert!(check_same_origin(b"https://[::1]:8443", b"https", b"[::1]:8443"));
        assert!(!check_same_origin(b"https://evil.example", b"https", b"wt.example"));
        assert!(!check_same_origin(b"https://wt.example:8443", b"https", b"wt.example"));
        assert!(!check_same_origin(b"http://wt.example", b"https", b"wt.example"));
        assert!(!check_same_origin(b"null", b"https", b"wt.example"));
        assert!(!check_same_origin(b"not-an-origin", b"https", b"wt.example"));

        let cfg = wt_cfg(32).with_wt_enabled(true).with_wt_max_sessions(32).with_max_concurrent_streams(32);
        let (mut cli, mut srv, mut cc, mut sc) = (cli_cfg(cfg), srv_cfg(cfg), Vec::new(), Vec::new());
        srv.set_wt_origin_policy(H3OriginPolicy::AllowAny);
        cli.encode_local_control_stream(&mut cc).unwrap();
        srv.encode_local_control_stream(&mut sc).unwrap();
        srv.feed_control_frame(&cc[1..]).unwrap();
        cli.feed_control_frame(&sc[1..]).unwrap();

        let mut offered = Vec::new();
        encode_wt_available_protocols(&[b"chat-v2", b"chat-v1"], &mut offered).unwrap();

        // 2. Valid same-origin WebTransport request with subprotocol negotiation.
        let mut wire = Vec::new();
        cli.encode_headers(
            0,
            &[
                (b":method", b"CONNECT"),
                (b":protocol", PROTOCOL_WEBTRANSPORT),
                (b":scheme", b"https"),
                (b":authority", b"wt.example:443"),
                (b":path", b"/session"),
                (ORIGIN_HEADER, b"https://wt.example"),
                (WT_AVAILABLE_PROTOCOLS_HEADER, &offered),
            ],
            &mut wire,
            None,
        )
        .unwrap();
        let (H3Event::RequestHeaders { head, .. }, _) = srv.feed_request_frame(0, &wire, false).unwrap() else { panic!("expected RequestHeaders") };
        let parsed = parse_webtransport_request(&head, srv.header_scratch(), OriginPolicy::default(), &[b"chat-v1", b"chat-v2"]).unwrap();
        assert_eq!(parsed.scheme, b"https");
        assert_eq!(parsed.authority, b"wt.example:443");
        assert_eq!(parsed.path, b"/session");
        assert_eq!(parsed.origin, Some(b"https://wt.example".as_slice()));
        assert_eq!(parsed.negotiated_protocol, Some(b"chat-v2".as_slice()));

        // 3. Cross-origin request rejected under SameOrigin, accepted under AllowList and Custom and AllowAny.
        wire.clear();
        cli.encode_headers(
            4,
            &[(b":method", b"CONNECT"), (b":protocol", PROTOCOL_WEBTRANSPORT), (b":scheme", b"https"), (b":authority", b"wt.example"), (b":path", b"/session"), (ORIGIN_HEADER, b"https://app.partner.example")],
            &mut wire,
            None,
        )
        .unwrap();
        let (H3Event::RequestHeaders { head, .. }, _) = srv.feed_request_frame(4, &wire, false).unwrap() else { panic!("expected RequestHeaders") };
        assert_eq!(parse_webtransport_request(&head, srv.header_scratch(), OriginPolicy::SameOrigin, &[]), Err(H3Error::RequestRejected));
        assert_eq!(parse_webtransport_request(&head, srv.header_scratch(), OriginPolicy::AllowList(&[b"https://other.example"]), &[]), Err(H3Error::RequestRejected));
        let ok_allow = parse_webtransport_request(&head, srv.header_scratch(), OriginPolicy::AllowList(&[b"https://app.partner.example:443"]), &[]).unwrap();
        assert_eq!(ok_allow.origin, Some(b"https://app.partner.example".as_slice()));
        let pred = |o: Option<&[u8]>| o == Some(b"https://app.partner.example".as_slice());
        assert!(parse_webtransport_request(&head, srv.header_scratch(), OriginPolicy::Custom(&pred), &[]).is_ok());
        assert!(parse_webtransport_request(&head, srv.header_scratch(), OriginPolicy::AllowAny, &[]).is_ok());

        // 4. Non-browser request without Origin accepted under SameOrigin, rejected under AllowList.
        wire.clear();
        cli.encode_headers(8, &webtransport_request_headers(b"wt.example", b"/native"), &mut wire, None).unwrap();
        let (H3Event::RequestHeaders { head, .. }, _) = srv.feed_request_frame(8, &wire, false).unwrap() else { panic!("expected RequestHeaders") };
        assert!(parse_webtransport_request(&head, srv.header_scratch(), OriginPolicy::SameOrigin, &[]).is_ok());
        assert_eq!(parse_webtransport_request(&head, srv.header_scratch(), OriginPolicy::AllowList(&[b"https://wt.example"]), &[]), Err(H3Error::RequestRejected));

        // 5. Reject non-CONNECT method, wrong :protocol, duplicate Origin, malformed Origin, and malformed WT-Available-Protocols.
        wire.clear();
        cli.encode_headers(12, &req4(b"GET", b"wt.example", b"/"), &mut wire, None).unwrap();
        let (H3Event::RequestHeaders { head, .. }, _) = srv.feed_request_frame(12, &wire, true).unwrap() else { panic!("expected RequestHeaders") };
        assert_eq!(parse_webtransport_request(&head, srv.header_scratch(), OriginPolicy::AllowAny, &[]), Err(H3Error::InvalidPseudoHeader));

        wire.clear();
        cli.encode_headers(16, &[(b":method", b"CONNECT"), (b":protocol", b"connect-udp"), (b":scheme", b"https"), (b":authority", b"wt.example"), (b":path", b"/udp")], &mut wire, None).unwrap();
        let (H3Event::RequestHeaders { head, .. }, _) = srv.feed_request_frame(16, &wire, false).unwrap() else { panic!("expected RequestHeaders") };
        assert_eq!(parse_webtransport_request(&head, srv.header_scratch(), OriginPolicy::AllowAny, &[]), Err(H3Error::InvalidPseudoHeader));

        wire.clear();
        cli.encode_headers(
            20,
            &[
                (b":method", b"CONNECT"),
                (b":protocol", PROTOCOL_WEBTRANSPORT),
                (b":scheme", b"https"),
                (b":authority", b"wt.example"),
                (b":path", b"/dup"),
                (ORIGIN_HEADER, b"https://wt.example"),
                (ORIGIN_HEADER, b"https://wt.example"),
            ],
            &mut wire,
            None,
        )
        .unwrap();
        assert_eq!(srv.feed_request_frame(20, &wire, false), Err(H3Error::InvalidHeaderValue));

        // 6. Malformed Origin rejected with InvalidHeaderValue under both SameOrigin and AllowList.
        for (idx, bad_origin) in [b"not-a-valid-origin".as_slice(), b"://missing-scheme", b"https://"].into_iter().enumerate() {
            let sid = 24 + (idx as u64) * 4;
            wire.clear();
            cli.encode_headers(
                sid,
                &[(b":method", b"CONNECT"), (b":protocol", PROTOCOL_WEBTRANSPORT), (b":scheme", b"https"), (b":authority", b"wt.example"), (b":path", b"/bad-origin"), (ORIGIN_HEADER, bad_origin)],
                &mut wire,
                None,
            )
            .unwrap();
            let (H3Event::RequestHeaders { head, .. }, _) = srv.feed_request_frame(sid, &wire, false).unwrap() else { panic!("expected RequestHeaders") };
            assert_eq!(parse_webtransport_request(&head, srv.header_scratch(), OriginPolicy::SameOrigin, &[]), Err(H3Error::InvalidHeaderValue));
            assert_eq!(parse_webtransport_request(&head, srv.header_scratch(), OriginPolicy::AllowList(&[b"https://wt.example"]), &[]), Err(H3Error::InvalidHeaderValue));
        }

        // 7. Opaque Origin: null rejected with RequestRejected under both SameOrigin and AllowList (even if AllowList includes "null").
        wire.clear();
        cli.encode_headers(
            36,
            &[(b":method", b"CONNECT"), (b":protocol", PROTOCOL_WEBTRANSPORT), (b":scheme", b"https"), (b":authority", b"wt.example"), (b":path", b"/null-origin"), (ORIGIN_HEADER, b"null")],
            &mut wire,
            None,
        )
        .unwrap();
        let (H3Event::RequestHeaders { head, .. }, _) = srv.feed_request_frame(36, &wire, false).unwrap() else { panic!("expected RequestHeaders") };
        assert_eq!(parse_webtransport_request(&head, srv.header_scratch(), OriginPolicy::SameOrigin, &[]), Err(H3Error::RequestRejected));
        assert_eq!(parse_webtransport_request(&head, srv.header_scratch(), OriginPolicy::AllowList(&[b"https://wt.example", b"null"]), &[]), Err(H3Error::RequestRejected));

        // 8. Malformed WT-Available-Protocols rejected with InvalidHeaderValue.
        for (idx, bad_proto) in [b"123".as_slice(), br#""unterminated"#, b"bare-token"].into_iter().enumerate() {
            let sid = 40 + (idx as u64) * 4;
            wire.clear();
            cli.encode_headers(
                sid,
                &[(b":method", b"CONNECT"), (b":protocol", PROTOCOL_WEBTRANSPORT), (b":scheme", b"https"), (b":authority", b"wt.example"), (b":path", b"/bad-proto"), (WT_AVAILABLE_PROTOCOLS_HEADER, bad_proto)],
                &mut wire,
                None,
            )
            .unwrap();
            let (H3Event::RequestHeaders { head, .. }, _) = srv.feed_request_frame(sid, &wire, false).unwrap() else { panic!("expected RequestHeaders") };
            assert_eq!(parse_webtransport_request(&head, srv.header_scratch(), OriginPolicy::AllowAny, &[b"chat-v1"]), Err(H3Error::InvalidHeaderValue));
        }

        // 9. Multiple WT-Available-Protocols headers: picks first match across headers, and still rejects if a later header is malformed.
        wire.clear();
        cli.encode_headers(
            52,
            &[
                (b":method", b"CONNECT"),
                (b":protocol", PROTOCOL_WEBTRANSPORT),
                (b":scheme", b"https"),
                (b":authority", b"wt.example"),
                (b":path", b"/multi-proto-ok"),
                (WT_AVAILABLE_PROTOCOLS_HEADER, br#""other-v1""#),
                (WT_AVAILABLE_PROTOCOLS_HEADER, br#""chat-v2", "rpc""#),
            ],
            &mut wire,
            None,
        )
        .unwrap();
        let (H3Event::RequestHeaders { head, .. }, _) = srv.feed_request_frame(52, &wire, false).unwrap() else { panic!("expected RequestHeaders") };
        let req_multi = parse_webtransport_request(&head, srv.header_scratch(), OriginPolicy::AllowAny, &[b"chat-v2", b"rpc"]).unwrap();
        assert_eq!(req_multi.negotiated_protocol, Some(b"chat-v2".as_slice()));

        wire.clear();
        cli.encode_headers(
            56,
            &[
                (b":method", b"CONNECT"),
                (b":protocol", PROTOCOL_WEBTRANSPORT),
                (b":scheme", b"https"),
                (b":authority", b"wt.example"),
                (b":path", b"/multi-proto-bad"),
                (WT_AVAILABLE_PROTOCOLS_HEADER, br#""chat-v2""#),
                (WT_AVAILABLE_PROTOCOLS_HEADER, b"123"),
            ],
            &mut wire,
            None,
        )
        .unwrap();
        let (H3Event::RequestHeaders { head, .. }, _) = srv.feed_request_frame(56, &wire, false).unwrap() else { panic!("expected RequestHeaders") };
        assert_eq!(parse_webtransport_request(&head, srv.header_scratch(), OriginPolicy::AllowAny, &[b"chat-v2"]), Err(H3Error::InvalidHeaderValue));

        // 10. OriginPolicy::Custom(false) and invalid OriginPolicy::AllowList entries.
        wire.clear();
        cli.encode_headers(
            60,
            &[(b":method", b"CONNECT"), (b":protocol", PROTOCOL_WEBTRANSPORT), (b":scheme", b"https"), (b":authority", b"wt.example"), (b":path", b"/policy"), (ORIGIN_HEADER, b"https://wt.example")],
            &mut wire,
            None,
        )
        .unwrap();
        let (H3Event::RequestHeaders { head, .. }, _) = srv.feed_request_frame(60, &wire, false).unwrap() else { panic!("expected RequestHeaders") };
        assert_eq!(parse_webtransport_request(&head, srv.header_scratch(), OriginPolicy::Custom(&|_| false), &[]), Err(H3Error::RequestRejected));
        assert_eq!(parse_webtransport_request(&head, srv.header_scratch(), OriginPolicy::AllowList(&[b"not-an-origin", b"null", b"://bad"]), &[]), Err(H3Error::RequestRejected));
        assert!(parse_webtransport_request(&head, srv.header_scratch(), OriginPolicy::AllowList(&[b"not-an-origin", b"null", b"https://wt.example"]), &[]).is_ok());
    }

    #[test]
    fn webtransport_typed_driver_helpers() {
        let mut p = DriverPair::wt(4);
        super::attach_wt_children(&mut p, 0);

        // 1. reset_webtransport_stream and stop_sending_webtransport_stream map u32 via wt_error_to_h3 (including GREASE-skipping boundary 0x1e).
        let code_reset = 0x1eu32;
        let code_stop = 0x1234_5678u32;
        p.c.reset_webtransport_stream(&mut p.ct, 6, code_reset).unwrap();
        assert!(p.ct.resets.contains(&(6, wt_error_to_h3(code_reset))));
        p.s.stop_sending_webtransport_stream(&mut p.st, 4, code_stop).unwrap();
        assert!(p.st.stopped.contains(&(4, wt_error_to_h3(code_stop))));
        // Also supports peer-initiated uni WebTransport stream stop_sending.
        p.c.stop_sending_webtransport_stream(&mut p.ct, 7, 42).unwrap();
        assert!(p.ct.stopped.contains(&(7, wt_error_to_h3(42))));

        // 2. drain_webtransport_session sends DRAIN_WEBTRANSPORT_SESSION capsule and marks session draining.
        let mut p2 = DriverPair::wt(4);
        super::attach_wt_children(&mut p2, 0);
        p2.s.drain_webtransport_session(&mut p2.st, 0).unwrap();
        assert!(p2.s.connection().is_webtransport_session_draining(0));
        let mut cap_reader = CapsuleReader::new(4096);
        let mut caps = Vec::new();
        let (drain_wire, drain_fin) = bidi_stream(&p2.st.bidi, 0);
        assert!(!drain_fin);
        feed_bidi(&mut p2.c, &mut p2.ct, 0, &drain_wire, drain_fin, |ev, _| {
            if let H3Event::Data { data, .. } = ev {
                super::feed_wt_capsules(&mut cap_reader, data, &mut caps);
            }
        })
        .unwrap();
        assert_eq!(caps, vec![(CAPSULE_TYPE_DRAIN_WEBTRANSPORT_SESSION, 0, Vec::new())]);
        assert!(p2.c.connection().is_webtransport_session_draining(0));

        // 3. close_webtransport_session_with_error sends CLOSE_WEBTRANSPORT_SESSION with fin=true and aborts children.
        p2.st.bidi.clear();
        caps.clear();
        p2.s.close_webtransport_session_with_error(&mut p2.st, 0, 77, b"app shutdown").unwrap();
        assert!(!p2.s.connection().is_webtransport_session(0));
        super::assert_wt_children_aborted(&p2.st, H3ErrorCode::Unknown(WT_SESSION_GONE), true);
        let (close_wire, close_fin) = bidi_stream(&p2.st.bidi, 0);
        assert!(close_fin);
        let mut saw_fin = false;
        feed_bidi(&mut p2.c, &mut p2.ct, 0, &close_wire, close_fin, |ev, _| {
            if let H3Event::Data { data, fin, .. } = ev {
                super::feed_wt_capsules(&mut cap_reader, data, &mut caps);
                saw_fin |= fin;
            }
        })
        .unwrap();
        assert!(saw_fin);
        assert_eq!(caps, vec![(CAPSULE_TYPE_CLOSE_WEBTRANSPORT_SESSION, 77, b"app shutdown".to_vec())]);
        assert!(!p2.c.connection().is_webtransport_session(0));
    }

    #[test]
    fn webtransport_stop_sending_rejects_local_uni_streams() {
        let mut p = DriverPair::wt(4);
        super::attach_wt_children(&mut p, 0);

        // Client role: reject locally initiated uni streams (opened 6, unopened 10, local control 2) without mutating state or emitting STOP_SENDING.
        for local_uni in [6u64, 10, 2] {
            assert_eq!(p.c.stop_sending_webtransport_stream(&mut p.ct, local_uni, 42), Err(H3Error::IdError));
        }
        assert!(p.ct.stopped.is_empty());
        assert!(p.c.send_webtransport_uni_data(&mut p.ct, 6, b"client-still-open", true).is_ok());

        // Server role: reject locally initiated uni streams (opened 7, unopened 11, local control 3) without mutating state or emitting STOP_SENDING.
        for local_uni in [7u64, 11, 3] {
            assert_eq!(p.s.stop_sending_webtransport_stream(&mut p.st, local_uni, 99), Err(H3Error::IdError));
        }
        assert!(p.st.stopped.is_empty());
        assert!(p.s.send_webtransport_uni_data(&mut p.st, 7, b"server-still-open", true).is_ok());

        // Peer-initiated critical uni streams remain rejected with ClosedCriticalStream and emit no STOP_SENDING.
        assert_eq!(p.c.stop_sending_webtransport_stream(&mut p.ct, 3, 1), Err(H3Error::ClosedCriticalStream));
        assert_eq!(p.s.stop_sending_webtransport_stream(&mut p.st, 2, 1), Err(H3Error::ClosedCriticalStream));
        assert!(p.ct.stopped.is_empty() && p.st.stopped.is_empty());

        // Peer-initiated uni streams and both client-/server-initiated bidi streams continue to be accepted.
        p.c.stop_sending_webtransport_stream(&mut p.ct, 7, 43).unwrap();
        p.c.stop_sending_webtransport_stream(&mut p.ct, 4, 44).unwrap();
        p.c.stop_sending_webtransport_stream(&mut p.ct, 1, 45).unwrap();
        assert_eq!(p.ct.stopped, vec![(7, wt_error_to_h3(43)), (4, wt_error_to_h3(44)), (1, wt_error_to_h3(45))]);

        p.s.stop_sending_webtransport_stream(&mut p.st, 6, 100).unwrap();
        p.s.stop_sending_webtransport_stream(&mut p.st, 4, 101).unwrap();
        p.s.stop_sending_webtransport_stream(&mut p.st, 1, 102).unwrap();
        assert_eq!(p.st.stopped, vec![(6, wt_error_to_h3(100)), (4, wt_error_to_h3(101)), (1, wt_error_to_h3(102))]);
    }

    #[test]
    fn webtransport_reset_stream_rejects_peer_uni_streams() {
        let mut p = DriverPair::wt(4);
        super::attach_wt_children(&mut p, 0);

        // Client role: reject peer-initiated uni streams (opened 7, unopened 11, peer control 3) without mutating state or emitting RESET_STREAM.
        for peer_uni in [7u64, 11, 3] {
            assert_eq!(p.c.reset_stream(&mut p.ct, peer_uni, H3ErrorCode::RequestCancelled), Err(H3Error::IdError));
            assert_eq!(p.c.reset_webtransport_stream(&mut p.ct, peer_uni, 42), Err(H3Error::IdError));
        }
        assert!(p.ct.resets.is_empty());

        // Server role: reject peer-initiated uni streams (opened 6, unopened 10, peer control 2) without mutating state or emitting RESET_STREAM.
        for peer_uni in [6u64, 10, 2] {
            assert_eq!(p.s.reset_stream(&mut p.st, peer_uni, H3ErrorCode::RequestCancelled), Err(H3Error::IdError));
            assert_eq!(p.s.reset_webtransport_stream(&mut p.st, peer_uni, 99), Err(H3Error::IdError));
        }
        assert!(p.st.resets.is_empty());

        // Peer-initiated uni streams remain intact and still deliver incoming data.
        p.clear_io();
        p.s.send_webtransport_uni_data(&mut p.st, 7, b"server-still-readable", true).unwrap();
        let s_uni7 = uni_bytes(&p.st.uni, 7);
        let mut cli_got = Vec::new();
        p.c.process_event(&mut p.ct, TransportEvent::UniStreamData { stream_id: 7, data: &s_uni7, fin: true }, |ev, _| {
            if let H3Event::WebTransportUniData { stream_id: 7, data, .. } = ev {
                cli_got.extend_from_slice(data);
            }
        })
        .unwrap();
        assert_eq!(cli_got, b"server-still-readable");

        p.c.send_webtransport_uni_data(&mut p.ct, 6, b"client-still-readable", true).unwrap();
        let c_uni6 = uni_bytes(&p.ct.uni, 6);
        let mut srv_got = Vec::new();
        p.s.process_event(&mut p.st, TransportEvent::UniStreamData { stream_id: 6, data: &c_uni6, fin: true }, |ev, _| {
            if let H3Event::WebTransportUniData { stream_id: 6, data, .. } = ev {
                srv_got.extend_from_slice(data);
            }
        })
        .unwrap();
        assert_eq!(srv_got, b"client-still-readable");

        // Locally initiated critical uni streams remain rejected with ClosedCriticalStream and emit no RESET_STREAM.
        assert_eq!(p.c.reset_stream(&mut p.ct, 2, H3ErrorCode::NoError), Err(H3Error::ClosedCriticalStream));
        assert_eq!(p.c.reset_webtransport_stream(&mut p.ct, 2, 1), Err(H3Error::ClosedCriticalStream));
        assert_eq!(p.s.reset_stream(&mut p.st, 3, H3ErrorCode::NoError), Err(H3Error::ClosedCriticalStream));
        assert_eq!(p.s.reset_webtransport_stream(&mut p.st, 3, 1), Err(H3Error::ClosedCriticalStream));
        assert!(p.ct.resets.is_empty() && p.st.resets.is_empty());

        // Locally initiated non-critical uni streams and both client-/server-initiated bidi streams continue to be accepted.
        p.c.reset_webtransport_stream(&mut p.ct, 6, 43).unwrap();
        p.c.reset_webtransport_stream(&mut p.ct, 4, 44).unwrap();
        p.c.reset_webtransport_stream(&mut p.ct, 1, 45).unwrap();
        assert_eq!(p.ct.resets, vec![(6, wt_error_to_h3(43)), (4, wt_error_to_h3(44)), (1, wt_error_to_h3(45))]);

        p.s.reset_webtransport_stream(&mut p.st, 7, 100).unwrap();
        p.s.reset_webtransport_stream(&mut p.st, 4, 101).unwrap();
        p.s.reset_webtransport_stream(&mut p.st, 1, 102).unwrap();
        assert_eq!(p.st.resets, vec![(7, wt_error_to_h3(100)), (4, wt_error_to_h3(101)), (1, wt_error_to_h3(102))]);
    }

    #[test]
    fn wt_datagram_rfc_security_bounds() {
        // 1. RFC 9220 Extended CONNECT must be explicitly negotiated before accepting WebTransport CONNECT.
        let mut srv_no_ext = srv_cfg(crate::common::h3_cfg().with_enable_webtransport(true).with_wt_enabled(true));
        let wt_req_wire = mk_hdrs(&webtransport_request_headers(b"wt.example", b"/s"));
        assert_eq!(srv_no_ext.feed_request_frame(0, &wt_req_wire, false), Err(H3Error::InvalidPseudoHeader));
        let mut cli_no_ext = cli_cfg(crate::common::h3_cfg().with_enable_connect_protocol(true).with_enable_webtransport(true));
        cli_no_ext.feed_control_frame(&mk_settings(&[setting(H3SettingId::EnableWebTransport, 1), setting(H3SettingId::WebTransportMaxSessions, 4)])).unwrap();
        assert_eq!(cli_no_ext.encode_headers(0, &webtransport_request_headers(b"wt.example", b"/s"), &mut Vec::new(), None), Err(H3Error::InvalidPseudoHeader));

        // 2. RFC 9297 H3 Datagram requires negotiated SETTINGS; datagrams for inactive/closed streams are silently dropped per RFC 9297 §2.1.
        let mut srv_dg = srv_cfg(crate::common::h3_cfg().with_enable_h3_datagram(true));
        let mut dg0 = Vec::new();
        encode_h3_datagram(0, b"hello", &mut dg0).unwrap();
        assert_eq!(srv_dg.feed_datagram(&dg0), Err(H3Error::SettingsError));
        srv_dg.feed_control_frame(&mk_settings(&[setting(H3SettingId::H3Datagram, 1)])).unwrap();
        assert_eq!(srv_dg.feed_datagram(&dg0), Ok(H3Event::DatagramDropped { stream_id: 0 }));
        srv_dg.feed_request_frame(0, &mk_hdrs(&req4(b"GET", b"dg.example", b"/")), false).unwrap();
        assert_eq!(srv_dg.feed_datagram(&dg0).unwrap(), H3Event::Datagram { stream_id: 0, payload: b"hello" });
        srv_dg.encode_headers(0, &[(b":status", b"200")], &mut Vec::new(), None).unwrap();
        srv_dg.reset_request_stream(0);
        assert_eq!(srv_dg.feed_datagram(&dg0), Ok(H3Event::DatagramDropped { stream_id: 0 }));

        // 3. WebTransport draft-15 zero initial limits strictly enforce 0 (never default to unlimited).
        let zero_fc_cfg = wt_cfg(4).with_wt_enabled(true).with_wt_initial_max_data(0).with_wt_initial_max_streams_uni(0).with_wt_initial_max_streams_bidi(0);
        let mut p_fc = DriverPair::new(zero_fc_cfg);
        p_fc.c.send_request(&mut p_fc.ct, 0, &wt_req_hdrs(b"wt.example", b"/zero"), None, false).unwrap();
        p_fc.c2s_bidi(0, false);
        p_fc.s.send_response(&mut p_fc.st, 0, &[(b":status", b"200")], None, false).unwrap();
        let fc = p_fc.s.connection().webtransport_flow_control(0).unwrap();
        assert!(fc.is_local_data_enforced() && fc.is_local_streams_bidi_enforced() && fc.is_local_streams_uni_enforced());
        assert_eq!((fc.local_max_data, fc.local_max_streams_bidi, fc.local_max_streams_uni), (0, 0, 0));
        assert_eq!(feed_uni_ok(&mut p_fc.s, &mut p_fc.st, 6, &super::mk_wt_uni(0, b"x"), false), Err(H3Error::RequestRejected));
        let mut p_fc_data = DriverPair::new(wt_cfg(4).with_wt_enabled(true).with_wt_initial_max_data(0).with_wt_initial_max_streams_uni(2).with_wt_initial_max_streams_bidi(2));
        p_fc_data.c.send_request(&mut p_fc_data.ct, 0, &wt_req_hdrs(b"wt.example", b"/zero-data"), None, false).unwrap();
        p_fc_data.c2s_bidi(0, false);
        p_fc_data.s.send_response(&mut p_fc_data.st, 0, &[(b":status", b"200")], None, false).unwrap();
        assert_eq!(feed_uni_ok(&mut p_fc_data.s, &mut p_fc_data.st, 6, &super::mk_wt_uni(0, b"1"), false), Err(H3Error::BodyTooLarge));

        // 4. RFC 9297 capsule flood bounds against control-frame streaks.
        let mut srv_cap = srv_cfg(wt_cfg(4).with_max_control_frames(4));
        srv_cap.feed_request_frame(0, &wt_req_wire, false).unwrap();
        srv_cap.encode_headers(0, &[(b":status", b"200")], &mut Vec::new(), None).unwrap();
        let mut burst = Vec::new();
        for _ in 0..5 {
            encode_capsule(&Capsule::Unknown { capsule_type: 0x21, value: b"" }, &mut burst).unwrap();
        }
        assert_eq!(srv_cap.feed_capsule_data(0, &burst, false, |_, _| {}), Err(H3Error::ControlFrameLimitExceeded));

        // 5. Early stream buffering restricted to WT-eligible sessions with per-session caps and non-WT rejection.
        let wt_rej = H3ErrorCode::Unknown(WT_BUFFERED_STREAM_REJECTED);
        let (mut no_wt_drv, mut no_wt_tr) = drv_tr(srv_cfg(crate::common::h3_cfg()));
        assert_eq!(feed_uni_ok(&mut no_wt_drv, &mut no_wt_tr, 6, &super::mk_wt_uni(0, b"nope"), false), Err(H3Error::StreamCreationError));
        assert_eq!(no_wt_drv.buffered_webtransport_stream_count(), 0);
        let (mut no_ext_drv, mut no_ext_tr) = drv_tr(srv_cfg(crate::common::h3_cfg().with_enable_webtransport(true)));
        feed_uni_ok(&mut no_ext_drv, &mut no_ext_tr, 6, &super::mk_wt_uni(0, b"nope"), false).unwrap();
        assert_eq!(no_ext_drv.buffered_webtransport_stream_count(), 0);
        assert!(no_ext_tr.stopped.contains(&(6, wt_rej)));

        let mut p_buf = DriverPair::new(wt_cfg(4).with_wt_max_buffered_streams(8).with_wt_max_buffered_streams_per_session(2));
        feed_uni_ok(&mut p_buf.s, &mut p_buf.st, 6, &super::mk_wt_uni(0, b"a"), false).unwrap();
        feed_uni_ok(&mut p_buf.s, &mut p_buf.st, 10, &super::mk_wt_uni(0, b"b"), false).unwrap();
        feed_uni_ok(&mut p_buf.s, &mut p_buf.st, 14, &super::mk_wt_uni(0, b"c"), false).unwrap();
        assert_eq!(p_buf.s.buffered_webtransport_stream_count_for_session(0), 2);
        assert!(p_buf.st.stopped.contains(&(14, wt_rej)));
        // Sending a regular non-WT GET on stream 0 immediately rejects buffered early WT streams for stream 0.
        p_buf.c.send_request(&mut p_buf.ct, 0, &req4(b"GET", b"wt.example", b"/plain"), None, false).unwrap();
        p_buf.c2s_bidi(0, false);
        assert_eq!(p_buf.s.buffered_webtransport_stream_count_for_session(0), 0);
        assert!(p_buf.st.stopped.contains(&(6, wt_rej)) && p_buf.st.stopped.contains(&(10, wt_rej)));

        // 6. H3Connection built-in H3OriginPolicy enforcement (SameOrigin default, AllowList, AllowAny).
        let mut srv_orig = srv_cfg(wt_cfg(4));
        let cross_origin_hdrs: &[(&[u8], &[u8])] =
            &[(b":method", b"CONNECT"), (b":protocol", PROTOCOL_WEBTRANSPORT), (b":scheme", b"https"), (b":authority", b"wt.example"), (b":path", b"/session"), (ORIGIN_HEADER, b"https://evil.example")];
        assert_eq!(srv_orig.feed_request_frame(0, &mk_hdrs(cross_origin_hdrs), false), Err(H3Error::RequestRejected));
        srv_orig.set_wt_origin_policy(H3OriginPolicy::AllowList(vec![b"https://partner.example".to_vec()]));
        assert_eq!(srv_orig.feed_request_frame(4, &mk_hdrs(cross_origin_hdrs), false), Err(H3Error::RequestRejected));
        let partner_hdrs: &[(&[u8], &[u8])] =
            &[(b":method", b"CONNECT"), (b":protocol", PROTOCOL_WEBTRANSPORT), (b":scheme", b"https"), (b":authority", b"wt.example"), (b":path", b"/session"), (ORIGIN_HEADER, b"https://partner.example:443")];
        assert!(srv_orig.feed_request_frame(8, &mk_hdrs(partner_hdrs), false).is_ok());

        // 7. Capsule streak sets FAST_HAS_STREAK so a subsequent normal request resets the streak.
        let mut srv_reset = srv_cfg(wt_cfg(4).with_max_control_frames(4));
        srv_reset.feed_request_frame(0, &wt_req_wire, false).unwrap();
        srv_reset.encode_headers(0, &[(b":status", b"200")], &mut Vec::new(), None).unwrap();
        let mut burst3 = Vec::new();
        for _ in 0..3 {
            encode_capsule(&Capsule::Unknown { capsule_type: 0x21, value: b"" }, &mut burst3).unwrap();
        }
        srv_reset.feed_capsule_data(0, &burst3, false, |_, _| {}).unwrap();
        // Normal request on stream 4 must clear the capsule streak even when eligible for fast-path decode.
        let plain_req = mk_hdrs(&req4(b"GET", b"wt.example", b"/ok"));
        srv_reset.feed_request_frame(4, &plain_req, true).unwrap();
        srv_reset.feed_capsule_data(0, &burst3, false, |_, _| {}).unwrap();
    }

    #[test]
    fn p1_webtransport_origin_disabled_and_zero_rtt_hardening() {
        use marbhttp_h3::quic::{QuicPacketHeader, ZeroRttPolicy, QUIC_VERSION_1};

        // 1. Even under AllowAny, non-https scheme and duplicate Origin must be rejected.
        let mut srv = srv_cfg(wt_cfg(4));
        srv.set_wt_origin_policy(H3OriginPolicy::AllowAny);
        let http_scheme_wt =
            mk_hdrs(&[(b":method", b"CONNECT"), (b":protocol", PROTOCOL_WEBTRANSPORT), (b":scheme", b"http"), (b":authority", b"wt.example"), (b":path", b"/session"), (ORIGIN_HEADER, b"https://wt.example")]);
        assert_eq!(srv.feed_request_frame(0, &http_scheme_wt, false), Err(H3Error::InvalidPseudoHeader));
        let dup_origin_wt = mk_hdrs(&[
            (b":method", b"CONNECT"),
            (b":protocol", PROTOCOL_WEBTRANSPORT),
            (b":scheme", b"https"),
            (b":authority", b"wt.example"),
            (b":path", b"/session"),
            (ORIGIN_HEADER, b"https://wt.example"),
            (ORIGIN_HEADER, b"https://other.example"),
        ]);
        assert_eq!(srv.feed_request_frame(4, &dup_origin_wt, false), Err(H3Error::InvalidHeaderValue));

        // 2. Disabled WebTransport must NOT fall through to a capsule stream when :protocol=webtransport.
        let mut srv_no_wt = srv_cfg(crate::common::h3_cfg().with_enable_connect_protocol(true).with_enable_webtransport(false));
        let wt_req = mk_hdrs(&[(b":method", b"CONNECT"), (b":protocol", PROTOCOL_WEBTRANSPORT), (b":scheme", b"https"), (b":authority", b"wt.example"), (b":path", b"/session"), (b"capsule-protocol", b"?1")]);
        srv_no_wt.feed_request_frame(0, &wt_req, false).unwrap();
        assert!(!srv_no_wt.is_webtransport_session(0));
        srv_no_wt.encode_headers(0, &[(b":status", b"200")], &mut Vec::new(), None).unwrap();
        assert!(!srv_no_wt.is_webtransport_session(0));
        let mut cap = Vec::new();
        encode_capsule(&Capsule::Datagram { payload: b"hi" }, &mut cap).unwrap();
        assert_eq!(srv_no_wt.feed_capsule_data(0, &cap, false, |_, _| {}), Err(H3Error::FrameUnexpected));

        // 3. 0-RTT is rejected on datagrams and WT uni/bidi streams under Disabled and RejectNonIdempotent.
        for policy in [ZeroRttPolicy::Disabled, ZeroRttPolicy::RejectNonIdempotent] {
            let mut c = H3Connection::new(wt_cfg(4).with_role(H3Role::Server).with_zero_rtt_policy(policy));
            c.lifecycle_mut().on_handshake_alpn(b"h3").unwrap();
            if policy != ZeroRttPolicy::Disabled {
                c.lifecycle_mut().on_zero_rtt_packet(&QuicPacketHeader::ZeroRtt { version: QUIC_VERSION_1, dcid: b"\x01\x02", scid: b"\x03", payload_len: 4, pn_len: 1 }).unwrap();
                assert_eq!(c.feed_datagram(&[0x00, 0xaa]), Err(H3Error::ZeroRttReplayRejected));
                assert_eq!(c.bind_webtransport_uni_stream(2, &[0x00]), Err(H3Error::ZeroRttReplayRejected));
                assert_eq!(c.feed_webtransport_bidi_header(4, &[0x41, 0x00]), Err(H3Error::ZeroRttReplayRejected));
            }
        }
    }

    #[test]
    fn wt_session_close_cleans_datagram_streams_preserves_fin_tombstone_and_clamps_max_streams() {
        // 1. H3Config clamps wt_initial_max_streams_uni/bidi to 2^60.
        const MAX_WT_STREAMS: u64 = 1u64 << 60;
        let cfg = H3Config::new().with_wt_initial_max_streams_uni(u64::MAX).with_wt_initial_max_streams_bidi(MAX_WT_STREAMS + 1);
        assert_eq!(cfg.wt_initial_max_streams_uni, MAX_WT_STREAMS);
        assert_eq!(cfg.wt_initial_max_streams_bidi, MAX_WT_STREAMS);

        // 2. WT_STREAMS_BLOCKED capsules with limit > 2^60 are rejected.
        for ctype in [CAPSULE_TYPE_WT_STREAMS_BLOCKED_BIDI, CAPSULE_TYPE_WT_STREAMS_BLOCKED_UNI] {
            let mut raw = Vec::new();
            let mut val = Vec::new();
            encode_varint_into(MAX_WT_STREAMS + 1, &mut val).unwrap();
            encode_varint_into(ctype, &mut raw).unwrap();
            encode_varint_into(val.len() as u64, &mut raw).unwrap();
            raw.extend_from_slice(&val);
            assert_eq!(decode_webtransport_capsule(&raw, 1024), Err(H3Error::CapsuleError));
        }

        // 3. >200 sequential WT sessions opened and closed (via close_webtransport_session and FIN capsule)
        // must remove closed sessions from active_datagram_streams and preserve closed tombstones on FIN.
        let mut srv = srv_cfg(wt_cfg(8));
        let mut peer_ctrl = Vec::new();
        H3Connection::with_role_established(wt_cfg(8), H3Role::Client).encode_local_control_stream(&mut peer_ctrl).unwrap();
        srv.feed_control_frame(&peer_ctrl[1..]).unwrap();
        let wt_req = mk_hdrs(&[(b":method", b"CONNECT"), (b":protocol", PROTOCOL_WEBTRANSPORT), (b":scheme", b"https"), (b":authority", b"wt.example"), (b":path", b"/wt"), (b"capsule-protocol", b"?1")]);
        let mut close_cap = Vec::new();
        encode_capsule(&Capsule::CloseWebTransportSession { error_code: 0, message: b"bye" }, &mut close_cap).unwrap();
        for i in 0..210u64 {
            let sid = i * 4;
            srv.feed_request_frame(sid, &wt_req, false).unwrap();
            srv.encode_headers(sid, &[(b":status", b"200")], &mut Vec::new(), None).unwrap();
            assert!(srv.is_webtransport_session(sid));
            assert!(srv.is_active_datagram_stream(sid));
            if i % 2 == 0 {
                // Close via explicit close_webtransport_session, then deliver FIN on capsule stream.
                srv.close_webtransport_session(sid);
                assert!(!srv.is_webtransport_session(sid));
                assert!(!srv.is_active_datagram_stream(sid), "closed WT session {sid} must be removed from active_datagram_streams");
                srv.feed_capsule_data(sid, &[], true, |_, _| {}).unwrap();
                assert!(!srv.is_webtransport_session(sid));
                assert!(!srv.is_active_datagram_stream(sid));
                // Attempting to bind a late uni stream to the closed session must fail immediately (tombstone preserved on FIN).
                let mut uni_hdr = Vec::new();
                encode_varint_into(sid, &mut uni_hdr).unwrap();
                assert_eq!(srv.bind_webtransport_uni_stream(2 + i * 4, &uni_hdr), Err(H3Error::IdError));
            } else {
                // Close via peer CLOSE_WEBTRANSPORT_SESSION capsule with FIN.
                srv.feed_capsule_data(sid, &close_cap, true, |_, _| {}).unwrap();
                assert!(!srv.is_webtransport_session(sid));
                assert!(!srv.is_active_datagram_stream(sid));
            }
            // Release the H3 request stream slot on FIN as the transport driver does.
            let _ = srv.finish_request_stream(sid);
            // Datagrams for closed sessions must be dropped.
            let mut dg = Vec::new();
            encode_h3_datagram(sid, b"stale", &mut dg).unwrap();
            assert!(matches!(srv.feed_datagram(&dg).unwrap(), H3Event::DatagramDropped { stream_id } if stream_id == sid));
        }
    }
}
