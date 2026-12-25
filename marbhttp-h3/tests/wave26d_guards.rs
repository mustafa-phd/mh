marbhttp_header_secure::compact_items! {
#[path = "common/settings.rs"]
mod settings;
}

use core::{fmt::Debug, hash::Hash};
use marbhttp_h3::*;
use marbhttp_header_secure::{SecureConfig, SecureError};
use settings::mk_settings;

#[test]
fn wave26d_outbound_request_validation_delegation_parity() {
    let mut cli = H3Connection::new_client_established(H3Config::new().with_role(H3Role::Client));
    let mut out = Vec::new();

    // OPTIONS * is exempt from require_authority_or_host on HTTP/3.
    assert!(cli.encode_headers(0, &[(b":method", b"OPTIONS"), (b":scheme", b"https"), (b":path", b"*")], &mut out, None).is_ok());

    // Regular GET / without :authority or host must fail with MissingHost.
    out.clear();
    assert_eq!(cli.encode_headers(4, &[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/")], &mut out, None), Err(H3Error::HeaderSecurity(SecureError::MissingHost)));

    // Standard CONNECT requires authority with port and forbids :scheme, :path, and content-length.
    out.clear();
    assert!(cli.encode_headers(8, &[(b":method", b"CONNECT"), (b":authority", b"tunnel.example:443")], &mut out, None).is_ok());
    out.clear();
    assert_eq!(cli.encode_headers(12, &[(b":method", b"CONNECT"), (b":authority", b"tunnel.example")], &mut out, None), Err(H3Error::HeaderSecurity(SecureError::MalformedHost)));
    out.clear();
    assert_eq!(cli.encode_headers(12, &[(b":method", b"CONNECT"), (b":authority", b"tunnel.example:443"), (b":path", b"/")], &mut out, None), Err(H3Error::InvalidPseudoHeader));
    out.clear();
    assert_eq!(cli.encode_headers(12, &[(b":method", b"CONNECT"), (b":authority", b"tunnel.example:443"), (b"content-length", b"10")], &mut out, None), Err(H3Error::HeaderSecurity(SecureError::UnexpectedBody)));

    // Extended CONNECT / WebTransport gating via peer SETTINGS.
    out.clear();
    assert_eq!(
        cli.encode_headers(12, &[(b":method", b"CONNECT"), (b":protocol", b"webtransport"), (b":scheme", b"https"), (b":authority", b"wt.example"), (b":path", b"/wt")], &mut out, None),
        Err(H3Error::InvalidPseudoHeader),
    );

    // Enable WebTransport only (not general Extended CONNECT): webtransport allowed, websocket rejected.
    let wt_settings = mk_settings(&[H3Setting { id: H3SettingId::EnableWebTransport, value: 1 }, H3Setting { id: H3SettingId::H3Datagram, value: 1 }, H3Setting { id: H3SettingId::WebTransportMaxSessions, value: 4 }]);
    cli.feed_control_frame(&wt_settings).unwrap();
    out.clear();
    assert!(cli.encode_headers(12, &[(b":method", b"CONNECT"), (b":protocol", b"webtransport"), (b":scheme", b"https"), (b":authority", b"wt.example"), (b":path", b"/wt")], &mut out, None).is_ok());
    out.clear();
    assert_eq!(
        cli.encode_headers(16, &[(b":method", b"CONNECT"), (b":protocol", b"websocket"), (b":scheme", b"https"), (b":authority", b"ws.example"), (b":path", b"/ws")], &mut out, None),
        Err(H3Error::InvalidPseudoHeader),
    );
    // Extended CONNECT with content-length or host/authority mismatch must fail.
    out.clear();
    assert_eq!(
        cli.encode_headers(16, &[(b":method", b"CONNECT"), (b":protocol", b"webtransport"), (b":scheme", b"https"), (b":authority", b"wt.example"), (b":path", b"/wt"), (b"content-length", b"0")], &mut out, None),
        Err(H3Error::HeaderSecurity(SecureError::UnexpectedBody)),
    );
    out.clear();
    assert_eq!(
        cli.encode_headers(16, &[(b":method", b"CONNECT"), (b":protocol", b"webtransport"), (b":scheme", b"https"), (b":authority", b"wt.example"), (b":path", b"/wt"), (b"host", b"evil.example")], &mut out, None),
        Err(H3Error::HeaderSecurity(SecureError::HostAuthorityMismatch)),
    );

    // max_headers counts :protocol in Extended CONNECT (5 pseudo-headers require max_headers >= 5).
    let mut tight = H3Connection::new_client_established(H3Config::new().with_role(H3Role::Client).with_header_security(SecureConfig::new().with_max_headers(4)));
    tight.feed_control_frame(&wt_settings).unwrap();
    out.clear();
    assert_eq!(
        tight.encode_headers(0, &[(b":method", b"CONNECT"), (b":protocol", b"webtransport"), (b":scheme", b"https"), (b":authority", b"wt.example"), (b":path", b"/wt")], &mut out, None),
        Err(H3Error::HeaderSecurity(SecureError::TooLarge)),
    );
}

#[test]
fn wave26d_outbound_response_and_trailer_validation_delegation_parity() {
    let mut srv = H3Connection::new_established(H3Config::new());
    let mut out = Vec::new();

    // Missing, duplicate, 101, and malformed :status must fail.
    assert_eq!(srv.encode_headers(0, &[(b"content-type", b"text/plain")], &mut out, None), Err(H3Error::InvalidPseudoHeader));
    assert_eq!(srv.encode_headers(0, &[(b":status", b"101")], &mut out, None), Err(H3Error::InvalidPseudoHeader));
    assert_eq!(srv.encode_headers(0, &[(b":status", b"200"), (b":status", b"200")], &mut out, None), Err(H3Error::InvalidPseudoHeader));
    assert_eq!(srv.encode_headers(0, &[(b":status", b"20\r\n")], &mut out, None), Err(H3Error::InvalidHeaderValue));

    // Trailers reject pseudo-headers and forbidden trailer fields, accept clean trailers.
    assert_eq!(srv.encode_trailers(0, &[(b":status", b"200")], &mut out, None), Err(H3Error::InvalidPseudoHeader));
    assert_eq!(srv.encode_trailers(0, &[(b"content-length", b"5")], &mut out, None), Err(H3Error::ForbiddenHeader));
    assert_eq!(srv.encode_trailers(0, &[(b"host", b"example.com")], &mut out, None), Err(H3Error::ForbiddenHeader));
    assert!(srv.encode_trailers(0, &[(b"x-checksum", b"sha256=abc")], &mut out, None).is_ok());
}

#[test]
fn wave26d_qpack_set_capacity_try_evict_to_is_atomic_on_referenced_entry() {
    let mut enc = QpackEncoder::new(256, true);
    enc.set_max_blocked_streams(4);
    let mut enc_inst = Vec::new();
    let mut wire = Vec::new();

    // Insert entry 0 ("x-first": "1") and entry 1 ("x-second": "2"), then reference only entry 1.
    enc.encode_field_section_for_stream(0, &[(b"x-first", b"1")], &mut wire, Some(&mut enc_inst));
    enc.feed_decoder_stream(&[0x80]).unwrap(); // SectionAck(0) releases ref on entry 0.
    wire.clear();
    enc.encode_field_section_for_stream(4, &[(b"x-second", b"2")], &mut wire, Some(&mut enc_inst));

    let before_len = enc.dynamic_table().len();
    let before_dropped = enc.dynamic_table().dropped_count();
    assert_eq!(before_len, 2);

    // Shrinking capacity to 0 would require evicting referenced entry 1 -> must fail atomically
    // without evicting unreferenced entry 0.
    let mut tbl = enc.dynamic_table().clone();
    assert_eq!(tbl.set_capacity(0), Err(H3Error::QpackEncoderStreamError));
    assert_eq!(tbl.len(), before_len);
    assert_eq!(tbl.dropped_count(), before_dropped);

    // Once stream 4 is acknowledged, shrinking capacity to 0 succeeds and evicts both entries.
    enc.feed_decoder_stream(&[0x84]).unwrap(); // SectionAck(4)
    let mut tbl2 = enc.dynamic_table().clone();
    assert!(tbl2.set_capacity(0).is_ok());
    assert!(tbl2.is_empty());
}

#[test]
fn wave26d_public_trait_harmonization_hash_and_debug() {
    fn assert_hash_debug<T: Hash + Debug>() {}
    fn assert_debug<T: Debug>() {}

    assert_hash_debug::<H3Error>();
    assert_hash_debug::<H3ErrorCode>();
    assert_hash_debug::<QuicTransportErrorCode>();
    assert_hash_debug::<H3ErrorScope>();
    assert_hash_debug::<H3FrameType>();
    assert_hash_debug::<H3SettingId>();
    assert_hash_debug::<UniStreamType>();
    assert_hash_debug::<H3FrameHeader>();
    assert_hash_debug::<H3Setting>();
    assert_hash_debug::<H3Frame<'_>>();
    assert_hash_debug::<Capsule<'_>>();
    assert_hash_debug::<EncryptionLevel>();
    assert_hash_debug::<ZeroRttPolicy>();
    assert_hash_debug::<QuicPacketHeader<'_>>();
    assert_hash_debug::<ConnectionCloseFrame<'_>>();
    assert_hash_debug::<QpackEncoderInstruction>();
    assert_hash_debug::<QpackDecoderInstruction>();
    assert_hash_debug::<QpackDecodeStatus>();
    assert_hash_debug::<H3Role>();
    assert_hash_debug::<PeerSettings>();

    assert_debug::<H3Config>();
    assert_debug::<H3Connection>();
    assert_debug::<QpackScratch>();
    assert_debug::<QpackDynamicTable>();
    assert_debug::<QpackDecoder>();
    assert_debug::<QpackEncoder>();
    assert_debug::<QuicLifecycle>();
    assert_debug::<H3SettingsIter<'_>>();
    assert_debug::<H3OriginIter<'_>>();
    assert_debug::<CapsuleReader>();
    assert_debug::<VersionListIter<'_>>();
    assert_debug::<H3RequestHead>();
    assert_debug::<H3ResponseHead>();
    assert_debug::<H3TransportDriver>();
}
