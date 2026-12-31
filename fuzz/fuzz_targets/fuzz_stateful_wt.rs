#![no_main]

use libfuzzer_sys::fuzz_target;
use marbhttp_h3::{
    decode_webtransport_capsule, encode_capsule, encode_varint,
    transport::{H3TransportDriver, QuicTransport, TransportEvent},
    Capsule, H3Config, H3Connection, H3ErrorCode, H3Role,
};

#[derive(Default)]
struct WtMemTransport {
    uni: Vec<(u64, Vec<u8>, bool)>,
    bidi: Vec<(u64, Vec<u8>, bool)>,
    dgrams: Vec<Vec<u8>>,
}

impl WtMemTransport {
    fn is_empty(&self) -> bool {
        self.uni.is_empty() && self.bidi.is_empty() && self.dgrams.is_empty()
    }

    fn drain_to(&mut self, dst: &mut H3TransportDriver, dst_tx: &mut Self) {
        for (sid, data, fin) in std::mem::take(&mut self.uni) {
            let _ = dst.process_event(dst_tx, TransportEvent::UniStreamData { stream_id: sid, data: &data, fin }, |_, _| {});
        }
        for (sid, data, fin) in std::mem::take(&mut self.bidi) {
            let _ = dst.process_event(dst_tx, TransportEvent::BidiStreamData { stream_id: sid, data: &data, fin }, |_, _| {});
        }
        for dg in std::mem::take(&mut self.dgrams) {
            let _ = dst.process_event(dst_tx, TransportEvent::Datagram { data: &dg }, |_, _| {});
        }
    }
}

fn drain_pair(cli: &mut H3TransportDriver, cli_tx: &mut WtMemTransport, srv: &mut H3TransportDriver, srv_tx: &mut WtMemTransport) {
    for _ in 0..8 {
        if cli_tx.is_empty() && srv_tx.is_empty() {
            break;
        }
        if !cli_tx.is_empty() {
            cli_tx.drain_to(srv, srv_tx);
        }
        if !srv_tx.is_empty() {
            srv_tx.drain_to(cli, cli_tx);
        }
    }
}

impl QuicTransport for WtMemTransport {
    type Error = ();
    fn send_uni_stream(&mut self, stream_id: u64, data: &[u8]) -> Result<usize, ()> {
        self.uni.push((stream_id, data.to_vec(), false));
        Ok(data.len())
    }
    fn send_uni_stream_fin(&mut self, stream_id: u64, data: &[u8], fin: bool) -> Result<usize, ()> {
        self.uni.push((stream_id, data.to_vec(), fin));
        Ok(data.len())
    }
    fn send_bidi_stream(&mut self, stream_id: u64, data: &[u8], fin: bool) -> Result<usize, ()> {
        self.bidi.push((stream_id, data.to_vec(), fin));
        Ok(data.len())
    }
    fn close_connection(&mut self, _: H3ErrorCode, _: &[u8]) -> Result<(), ()> {
        Ok(())
    }
    fn send_datagram(&mut self, data: &[u8]) -> Result<usize, ()> {
        self.dgrams.push(data.to_vec());
        Ok(data.len())
    }
    fn max_datagram_size(&self) -> Option<usize> {
        Some(1200)
    }
}

fn wt_cfg(role: H3Role) -> H3Config {
    H3Config::new()
        .with_role(role)
        .with_enable_connect_protocol(true)
        .with_enable_h3_datagram(true)
        .with_enable_webtransport(true)
        .with_webtransport_max_sessions(3)
        .with_wt_enabled(true)
        .with_wt_max_sessions(3)
        .with_wt_initial_max_data(256)
        .with_wt_initial_max_streams_uni(3)
        .with_wt_initial_max_streams_bidi(3)
        .with_wt_max_buffered_streams(4)
        .with_wt_max_buffered_streams_per_session(2)
        .with_max_total_buffered_bytes(8192)
}

fn assert_invariants(tag: &str, drv: &H3TransportDriver, cfg: &H3Config, sessions: &[u64]) {
    let conn = drv.connection();
    let max_sess = cfg.webtransport_max_sessions.max(cfg.wt_max_sessions) as usize;
    assert!(conn.active_webtransport_session_count() <= max_sess, "{tag}: active_webtransport_session_count exceeded");
    assert!(drv.buffered_webtransport_stream_count() <= cfg.wt_max_buffered_streams, "{tag}: buffered_webtransport_stream_count exceeded");
    assert!(drv.buffered_stream_bytes() <= cfg.max_total_buffered_bytes, "{tag}: buffered_stream_bytes exceeded");
    for &sid in sessions {
        if let Some(fc) = conn.webtransport_flow_control(sid) {
            if fc.enforced_local {
                assert!(fc.local_data_recv <= fc.local_max_data && fc.local_streams_uni_recv <= fc.local_max_streams_uni && fc.local_streams_bidi_recv <= fc.local_max_streams_bidi);
            }
            if fc.enforced_peer {
                assert!(fc.peer_data_sent <= fc.peer_max_data && fc.peer_streams_uni_sent <= fc.peer_max_streams_uni && fc.peer_streams_bidi_sent <= fc.peer_max_streams_bidi);
            }
        }
    }
}

fuzz_target!(|data: &[u8]| {
    let cli_cfg = wt_cfg(H3Role::Client);
    let srv_cfg = wt_cfg(H3Role::Server);
    let mut cli = H3TransportDriver::new(H3Connection::new(cli_cfg));
    let mut srv = H3TransportDriver::new(H3Connection::new(srv_cfg));
    let (mut cli_tx, mut srv_tx) = (WtMemTransport::default(), WtMemTransport::default());

    for (d, tx) in [(&mut cli, &mut cli_tx), (&mut srv, &mut srv_tx)] {
        let _ = d.process_event(tx, TransportEvent::HandshakeAlpn { alpn: b"h3" }, |_, _| {});
        let _ = d.process_event(tx, TransportEvent::HandshakeConfirmed, |_, _| {});
    }
    let _ = cli.open_local_control_stream(&mut cli_tx, 2);
    let _ = srv.open_local_control_stream(&mut srv_tx, 3);
    drain_pair(&mut cli, &mut cli_tx, &mut srv, &mut srv_tx);

    let mut sessions = Vec::new();
    let (mut next_bidi_sid, mut next_uni_sid) = (0u64, 6u64);
    let mut cap_wire = Vec::with_capacity(128);
    let mut i = 0usize;

    while i < data.len() {
        let b = data[i];
        i += 1;
        match b & 0x07 {
            0 => {
                let sid = next_bidi_sid;
                next_bidi_sid = next_bidi_sid.saturating_add(4);
                let wt_req: &[(&[u8], &[u8])] = &[(b":method", b"CONNECT"), (b":protocol", b"webtransport"), (b":scheme", b"https"), (b":authority", b"wt.local"), (b":path", b"/session")];
                if cli.send_request(&mut cli_tx, sid, wt_req, None, false).is_ok() {
                    drain_pair(&mut cli, &mut cli_tx, &mut srv, &mut srv_tx);
                    if srv.send_response(&mut srv_tx, sid, &[(b":status", b"200")], None, false).is_ok() {
                        drain_pair(&mut cli, &mut cli_tx, &mut srv, &mut srv_tx);
                        sessions.push(sid);
                    }
                }
            }
            1 => {
                if let Some(&sess) = sessions.last() {
                    let usid = next_uni_sid;
                    next_uni_sid = next_uni_sid.saturating_add(4);
                    let _ = cli.open_webtransport_uni_stream(&mut cli_tx, usid, sess);
                    let plen = ((b >> 3) as usize).min(data.len().saturating_sub(i));
                    let payload = &data[i..i + plen];
                    i += plen;
                    let _ = cli.send_webtransport_uni_data(&mut cli_tx, usid, payload, (b & 0x80) != 0);
                    drain_pair(&mut cli, &mut cli_tx, &mut srv, &mut srv_tx);
                }
            }
            2 => {
                if let Some(&sess) = sessions.last() {
                    let bsid = next_bidi_sid;
                    next_bidi_sid = next_bidi_sid.saturating_add(4);
                    let _ = cli.open_webtransport_bidi_stream(&mut cli_tx, bsid, sess);
                    let plen = ((b >> 3) as usize).min(data.len().saturating_sub(i));
                    let payload = &data[i..i + plen];
                    i += plen;
                    let _ = cli.send_webtransport_bidi_data(&mut cli_tx, bsid, payload, (b & 0x80) != 0);
                    drain_pair(&mut cli, &mut cli_tx, &mut srv, &mut srv_tx);
                }
            }
            3 => {
                cap_wire.clear();
                let cap = match (b >> 3) & 0x03 {
                    0 => Capsule::Datagram { payload: b"wt-cap-dg" },
                    1 => Capsule::WtMaxData { max_data: 512 + u64::from(b) * 8 },
                    2 => Capsule::WtMaxStreamsUni { max_streams: 4 + u64::from(b & 0x03) },
                    _ => Capsule::WtMaxStreamsBidi { max_streams: 4 + u64::from(b & 0x03) },
                };
                if encode_capsule(&cap, &mut cap_wire).is_ok() {
                    let (dec, n) = decode_webtransport_capsule(&cap_wire, 65_536).expect("wt capsule roundtrip");
                    assert_eq!((dec, n), (cap, cap_wire.len()));
                    if let Some(&sess) = sessions.last() {
                        let _ = cli.send_capsule(&mut cli_tx, sess, &cap, false);
                        drain_pair(&mut cli, &mut cli_tx, &mut srv, &mut srv_tx);
                    }
                }
            }
            4 => {
                let future_sess = next_bidi_sid.saturating_add(4);
                let usid = next_uni_sid;
                next_uni_sid = next_uni_sid.saturating_add(4);
                let mut raw_hdr = Vec::with_capacity(24);
                let mut vbuf = [0u8; 8];
                if let Ok(n) = encode_varint(0x54, &mut vbuf) {
                    raw_hdr.extend_from_slice(&vbuf[..n]);
                }
                if let Ok(n) = encode_varint(future_sess, &mut vbuf) {
                    raw_hdr.extend_from_slice(&vbuf[..n]);
                }
                raw_hdr.extend_from_slice(b"early");
                let _ = cli_tx.send_uni_stream(usid, &raw_hdr);
                drain_pair(&mut cli, &mut cli_tx, &mut srv, &mut srv_tx);
            }
            5 => {
                if let Some(&sess) = sessions.last() {
                    let _ = cli.send_datagram(&mut cli_tx, sess, b"wt-dgram");
                    drain_pair(&mut cli, &mut cli_tx, &mut srv, &mut srv_tx);
                }
            }
            6 => {
                if let Some(&sess) = sessions.first() {
                    let _ = srv.drain_webtransport_session(&mut srv_tx, sess);
                    drain_pair(&mut cli, &mut cli_tx, &mut srv, &mut srv_tx);
                }
            }
            _ => {
                if let Some(sess) = sessions.first().copied() {
                    let _ = cli.close_webtransport_session_with_error(&mut cli_tx, sess, u32::from(b), b"close");
                    drain_pair(&mut cli, &mut cli_tx, &mut srv, &mut srv_tx);
                    cli.close_webtransport_session(&mut cli_tx, sess);
                    srv.close_webtransport_session(&mut srv_tx, sess);
                    drain_pair(&mut cli, &mut cli_tx, &mut srv, &mut srv_tx);
                    sessions.remove(0);
                }
            }
        }

        assert_invariants("wt_cli", &cli, &cli_cfg, &sessions);
        assert_invariants("wt_srv", &srv, &srv_cfg, &sessions);
    }
});
