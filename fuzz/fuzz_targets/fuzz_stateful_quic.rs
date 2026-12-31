#![no_main]

use libfuzzer_sys::fuzz_target;
use marbhttp_h3::{
    detect_stateless_reset, encode_connection_close, encode_quic_packet_header, iter_coalesced_quic_packets, parse_connection_close, parse_quic_packet_header, ConnectionCloseFrame, EncryptionLevel, H3Error,
    QuicGsoBatcher, QuicLifecycle, QuicPacketHeader, ZeroRttPolicy,
};

fuzz_target!(|data: &[u8]| {
    let Some((&first, rest)) = data.split_first() else {
        return;
    };
    let policy = match first % 3 {
        0 => ZeroRttPolicy::Disabled,
        1 => ZeroRttPolicy::RejectNonIdempotent,
        _ => ZeroRttPolicy::AllowAll,
    };
    let mut ql = QuicLifecycle::new(policy);
    let mut gso = QuicGsoBatcher::new(4);
    let (mut recv_pre_val, mut sent_pre_val) = (0u64, 0u64);
    let dcid = *b"quicdcid";
    let scid = *b"quicscid";
    let mut pkt = Vec::with_capacity(256);
    let mut i = 0usize;

    while i < rest.len() {
        let b = rest[i];
        i += 1;
        pkt.clear();

        match b & 0x07 {
            0 => {
                let hdr = QuicPacketHeader::Initial { version: 1, dcid: &dcid, scid: &scid, token: &[], payload_len: 16, pn_len: 2 };
                let big_len = 1200 + usize::from(b >> 3);
                if ql.on_client_initial(big_len, &hdr).is_ok() && !ql.address_validated() {
                    recv_pre_val = recv_pre_val.saturating_add(big_len as u64);
                }
            }
            1 => {
                let raw_len = ((b >> 3) as usize).min(rest.len().saturating_sub(i));
                let raw = &rest[i..i + raw_len];
                i += raw_len;
                let mut consumed = 0usize;
                for item in iter_coalesced_quic_packets(raw, dcid.len()) {
                    match item {
                        Ok(cp) => {
                            consumed += cp.raw.len();
                            let (re_hdr, _) = parse_quic_packet_header(cp.raw, dcid.len()).expect("coalesced packet reparse");
                            assert_eq!(re_hdr, cp.header);
                        }
                        Err(_) => break,
                    }
                }
                assert!(consumed <= raw.len());
            }
            2 => {
                let h_0rtt = QuicPacketHeader::ZeroRtt { version: 1, dcid: &dcid, scid: &scid, payload_len: 8, pn_len: 2 };
                let _ = ql.on_zero_rtt_packet(&h_0rtt);
                let safe_ok = ql.check_method_allowed_at_level(EncryptionLevel::ZeroRtt, b"GET").is_ok();
                let unsafe_ok = ql.check_method_allowed_at_level(EncryptionLevel::ZeroRtt, b"POST").is_ok();
                match policy {
                    ZeroRttPolicy::Disabled => assert!(!safe_ok && !unsafe_ok),
                    ZeroRttPolicy::RejectNonIdempotent => assert!(safe_ok && !unsafe_ok),
                    ZeroRttPolicy::AllowAll => assert!(safe_ok && unsafe_ok),
                }
            }
            3 => {
                if !ql.address_validated() {
                    let rx = 100 + usize::from(b);
                    ql.record_received_bytes(rx);
                    recv_pre_val = recv_pre_val.saturating_add(rx as u64);
                    let expected = recv_pre_val.saturating_mul(3).saturating_sub(sent_pre_val);
                    assert_eq!(ql.remaining_amplification_budget(), expected);
                    let send_ok = (expected as usize).min(64);
                    if !ql.is_closed() && send_ok > 0 && ql.record_sent_bytes(send_ok).is_ok() {
                        sent_pre_val = sent_pre_val.saturating_add(send_ok as u64);
                    }
                } else {
                    assert_eq!(ql.remaining_amplification_budget(), u64::MAX);
                }
            }
            4 => {
                if !ql.is_closed() {
                    assert!(ql.on_handshake_alpn(b"h2").is_err());
                    let _ = ql.on_handshake_alpn(b"h3");
                    let h_hs = QuicPacketHeader::Handshake { version: 1, dcid: &dcid, scid: &scid, payload_len: 4, pn_len: 1 };
                    let _ = ql.on_client_handshake(&h_hs);
                    let _ = ql.confirm_handshake();
                }
            }
            5 => {
                let kp = (b & 0x08) != 0;
                let h_1rtt = QuicPacketHeader::ShortOneRtt { spin_bit: false, key_phase: kp, pn_len: 1, dcid: &dcid };
                let _ = ql.on_short_header_with_pn(&h_1rtt, (i as u64) + 1);
                let _ = gso.try_push(&[0x40; 32], EncryptionLevel::OneRtt, kp, Some(&ql));
                if !gso.is_empty() && (b & 0x10) != 0 {
                    let was_unval = !ql.address_validated();
                    if let Ok(Some(drained)) = gso.drain_with(Some(&mut ql), |seg| Ok::<_, H3Error>(seg.data.len()))
                        && was_unval
                        && !ql.address_validated()
                    {
                        sent_pre_val = sent_pre_val.saturating_add(drained as u64);
                        assert_eq!(ql.remaining_amplification_budget(), recv_pre_val.saturating_mul(3).saturating_sub(sent_pre_val));
                    }
                }
            }
            6 => {
                if !ql.is_closed() {
                    if ql.on_path_challenge().is_ok() {
                        recv_pre_val = 0;
                        sent_pre_val = 0;
                    }
                    if (b & 0x08) != 0 {
                        ql.validate_address();
                        let _ = ql.on_path_response_migrated();
                    }
                }
            }
            _ => {
                let cc = ConnectionCloseFrame::Application { error_code: u64::from(b), reason: b"fuzz" };
                if encode_connection_close(&cc, &mut pkt).is_ok() {
                    let (dec, n) = parse_connection_close(&pkt).expect("CONNECTION_CLOSE roundtrip");
                    assert_eq!((dec, n), (cc, pkt.len()));
                }
                let mut reset_dg = [0x41u8; 32];
                let tok = [b; 16];
                reset_dg[16..].copy_from_slice(&tok);
                assert!(detect_stateless_reset(&reset_dg, &tok));
                if (b & 0x08) != 0 {
                    ql.on_connection_close(&cc);
                    assert!(ql.is_closed());
                    ql = QuicLifecycle::new(policy);
                    gso.clear();
                    recv_pre_val = 0;
                    sent_pre_val = 0;
                } else {
                    let h = QuicPacketHeader::ShortOneRtt { spin_bit: false, key_phase: false, pn_len: 1, dcid: &dcid };
                    pkt.clear();
                    let _ = encode_quic_packet_header(&h, &mut pkt);
                }
            }
        }
    }
});
