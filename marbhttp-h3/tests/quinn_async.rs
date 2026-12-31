#![cfg(feature = "quinn")]

use marbhttp_h3::{
    encode_h3_frame, encode_h3_settings, encode_varint, H3Config, H3Connection, H3Error, H3ErrorCode, H3Frame, H3FrameHeader, H3FrameType, H3Priority, H3Role, H3Setting, H3SettingId, QuinnH3Connection, QuinnH3Error,
    QuinnH3StreamFrame, QuinnH3UniStream, UniStreamType,
};
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use quinn::rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use quinn::rustls::crypto::{CryptoProvider, GetRandomFailed, KeyProvider, SecureRandom, WebPkiSupportedAlgorithms};
use quinn::rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use quinn::rustls::sign::SigningKey;
use quinn::rustls::{DigitallySignedStruct, Error as RustlsError, SignatureScheme};
use quinn::{ClientConfig, Endpoint, ServerConfig, TransportConfig};
use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

const TEST_CERT_B64: &str = concat!(
    "MIIBgjCCASmgAwIBAgIUYaLh6RLDI4oRGSVIzhW9NM2V8PgwCgYIKoZIzj0EAwIw",
    "FjEUMBIGA1UEAwwLZXhhbXBsZS5jb20wIBcNMjYxMjI2MDMxOTQyWhgPMjEyNjEy",
    "MDIwMzE5NDJaMBYxFDASBgNVBAMMC2V4YW1wbGUuY29tMFkwEwYHKoZIzj0CAQYI",
    "KoZIzj0DAQcDQgAEszb9UyjAvp18Jn005tOBaLXREtJoJ1xV8uJ6YyrEUYhXpXLq",
    "x3yUYPSHBFTFMwOxDz9ICV/0rprET1/VYxQFtaNTMFEwHQYDVR0OBBYEFEbqGiHQ",
    "My7dLQXvmmDY8mKKjf9WMB8GA1UdIwQYMBaAFEbqGiHQMy7dLQXvmmDY8mKKjf9W",
    "MA8GA1UdEwEB/wQFMAMBAf8wCgYIKoZIzj0EAwIDRwAwRAIgQh4UYrRqL0nTW0dZ",
    "j4kLX3Hgomn1hHsxPJCC4DpFgBkCIDo+ruCeC6ylYJFE8ZoX2KayyL48yWroY/65",
    "jxx1eK6n"
);

const TEST_KEY_B64: &str =
    concat!("MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQg6r7HVPuKgxlzkTQH", "GBzoBrwFp3QT/y8ldnHhfKPLKMShRANCAASzNv1TKMC+nXwmfTTm04FotdES0mgn", "XFXy4npjKsRRiFelcurHfJRg9IcEVMUzA7EPP0gJX/SumsRPX9VjFAW1");

fn decode_b64(input: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len() * 3 / 4);
    let mut buf = 0u32;
    let mut bits = 0u8;
    for b in input.bytes() {
        let val = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'=' | b'\n' | b'\r' | b' ' => continue,
            other => panic!("unexpected base64 byte {other}"),
        };
        buf = (buf << 6) | u32::from(val);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((buf >> bits) as u8);
        }
    }
    out
}

#[derive(Debug)]
struct TestRingProvider;

impl SecureRandom for TestRingProvider {
    fn fill(&self, buf: &mut [u8]) -> Result<(), GetRandomFailed> {
        static COUNTER: AtomicU64 = AtomicU64::new(1);
        for chunk in buf.chunks_mut(8) {
            let mut h = RandomState::new().build_hasher();
            h.write_u64(COUNTER.fetch_add(1, Ordering::Relaxed));
            let bytes = h.finish().to_ne_bytes();
            chunk.copy_from_slice(&bytes[..chunk.len()]);
        }
        Ok(())
    }
}

impl KeyProvider for TestRingProvider {
    fn load_private_key(&self, key_der: PrivateKeyDer<'static>) -> Result<Arc<dyn SigningKey>, RustlsError> {
        quinn::rustls::crypto::ring::sign::any_supported_type(&key_der)
    }
}

fn test_crypto_provider() -> Arc<CryptoProvider> {
    Arc::new(CryptoProvider {
        cipher_suites: quinn::rustls::crypto::ring::DEFAULT_CIPHER_SUITES.to_vec(),
        kx_groups: quinn::rustls::crypto::ring::DEFAULT_KX_GROUPS.to_vec(),
        signature_verification_algorithms: WebPkiSupportedAlgorithms { all: &[], mapping: &[] },
        secure_random: &TestRingProvider,
        key_provider: &TestRingProvider,
    })
}

#[derive(Debug)]
struct PinnedCertVerifier {
    expected: Vec<u8>,
}

impl ServerCertVerifier for PinnedCertVerifier {
    fn verify_server_cert(&self, end_entity: &CertificateDer<'_>, _intermediates: &[CertificateDer<'_>], _server_name: &ServerName<'_>, _ocsp_response: &[u8], _now: UnixTime) -> Result<ServerCertVerified, RustlsError> {
        if end_entity.as_ref() == self.expected.as_slice() {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(RustlsError::InvalidCertificate(quinn::rustls::CertificateError::UnknownIssuer))
        }
    }

    fn verify_tls12_signature(&self, _message: &[u8], _cert: &CertificateDer<'_>, _dss: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, RustlsError> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(&self, _message: &[u8], _cert: &CertificateDer<'_>, _dss: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, RustlsError> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ECDSA_NISTP256_SHA256, SignatureScheme::ECDSA_NISTP384_SHA384, SignatureScheme::ED25519]
    }
}

async fn make_quinn_pair(alpn: &[u8], enable_datagrams: bool) -> (Endpoint, Endpoint, quinn::Connection, quinn::Connection) {
    let provider = test_crypto_provider();
    let cert_der = decode_b64(TEST_CERT_B64);
    let key_der = decode_b64(TEST_KEY_B64);

    let mut tls_server = quinn::rustls::ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(&[&quinn::rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![CertificateDer::from(cert_der.clone())], PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_der)))
        .unwrap();
    tls_server.alpn_protocols = vec![alpn.to_vec()];

    let mut transport = TransportConfig::default();
    if enable_datagrams {
        transport.datagram_receive_buffer_size(Some(65_536));
        transport.datagram_send_buffer_size(65_536);
    }
    let transport = Arc::new(transport);

    let mut server_cfg = ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(tls_server).unwrap()));
    server_cfg.transport_config(Arc::clone(&transport));

    let mut tls_client = quinn::rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&quinn::rustls::version::TLS13])
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(PinnedCertVerifier { expected: cert_der }))
        .with_no_client_auth();
    tls_client.alpn_protocols = vec![alpn.to_vec()];

    let mut client_cfg = ClientConfig::new(Arc::new(QuicClientConfig::try_from(tls_client).unwrap()));
    client_cfg.transport_config(transport);

    let bind_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    let server_ep = Endpoint::server(server_cfg, bind_addr).unwrap();
    let server_addr = server_ep.local_addr().unwrap();

    let mut client_ep = Endpoint::client(bind_addr).unwrap();
    client_ep.set_default_client_config(client_cfg);

    let connect_fut = async { client_ep.connect(server_addr, "example.com").unwrap().await.unwrap() };
    let accept_fut = async { server_ep.accept().await.unwrap().await.unwrap() };
    let (client_conn, server_conn) = tokio::time::timeout(Duration::from_secs(5), async { tokio::join!(connect_fut, accept_fut) }).await.unwrap();
    (client_ep, server_ep, client_conn, server_conn)
}

async fn join_driver(handle: tokio::task::JoinHandle<Result<(), QuinnH3Error>>) {
    let joined = tokio::time::timeout(Duration::from_secs(2), handle).await.expect("driver task timed out").expect("driver task panicked");
    assert!(joined.is_ok(), "driver task exited with unexpected error: {joined:?}");
}

#[tokio::test]
async fn quinn_loopback_h3_request_response_body_trailers_and_1xx() {
    let (_cep, _sep, c_raw, s_raw) = make_quinn_pair(b"h3", false).await;

    let client = QuinnH3Connection::new_client(c_raw, H3Config::new()).unwrap();
    let server = QuinnH3Connection::new_server(s_raw, H3Config::new()).unwrap();

    let c_ctrl = client.open_control_streams().await.unwrap();
    let s_ctrl = server.open_control_streams().await.unwrap();
    assert_eq!(c_ctrl & 0x03, 0x02);
    assert_eq!(s_ctrl & 0x03, 0x03);

    let c_uni = tokio::spawn({
        let c = client.clone();
        async move { c.drive_uni_streams().await }
    });
    let s_uni = tokio::spawn({
        let s = server.clone();
        async move { s.drive_uni_streams().await }
    });

    let server_task = tokio::spawn({
        let s = server.clone();
        async move {
            let mut stream = s.accept_request_stream().await.unwrap();
            let req = match stream.recv_frame().await.unwrap().unwrap() {
                QuinnH3StreamFrame::RequestHeaders(h) => h,
                other => panic!("expected RequestHeaders, got {other:?}"),
            };
            assert_eq!(req.method, b"POST");
            assert_eq!(req.scheme, b"https");
            assert_eq!(req.authority, b"example.com");
            assert_eq!(req.path, b"/v1/echo");
            assert_eq!(req.content_length, Some(11));
            assert!(!req.fin);

            let body = match stream.recv_frame().await.unwrap().unwrap() {
                QuinnH3StreamFrame::Data { data, fin } => {
                    assert!(!fin);
                    data
                }
                other => panic!("expected Data, got {other:?}"),
            };
            assert_eq!(body, b"hello quinn");

            let trailers = match stream.recv_frame().await.unwrap().unwrap() {
                QuinnH3StreamFrame::Trailers { headers } => headers,
                other => panic!("expected Trailers, got {other:?}"),
            };
            assert_eq!(trailers, vec![(b"x-checksum".to_vec(), b"ok".to_vec())]);
            assert_eq!(stream.recv_frame().await.unwrap(), None);

            stream.send_response(&[(b":status", b"103"), (b"link", b"</style.css>; rel=preload")], false).await.unwrap();
            stream.send_response(&[(b":status", b"200"), (b"content-length", b"12")], false).await.unwrap();
            stream.send_data(b"pong from h3", true).await.unwrap();
        }
    });

    let mut req_stream = client.open_request_stream().await.unwrap();
    req_stream.set_priority(H3Priority { urgency: 1, incremental: true }).unwrap();
    req_stream.send_request(&[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"example.com"), (b":path", b"/v1/echo"), (b"content-length", b"11")], false).await.unwrap();
    req_stream.send_data(b"hello quinn", false).await.unwrap();
    req_stream.send_trailers(&[(b"x-checksum", b"ok")]).await.unwrap();

    let (status_1xx, hdrs_1xx) = match tokio::time::timeout(Duration::from_secs(5), req_stream.recv_frame()).await.unwrap().unwrap().unwrap() {
        QuinnH3StreamFrame::InformationalResponse { status, headers } => (status, headers),
        other => panic!("expected InformationalResponse, got {other:?}"),
    };
    assert_eq!(status_1xx, 103);
    assert!(hdrs_1xx.iter().any(|(k, v)| k == b"link" && v == b"</style.css>; rel=preload"));

    let resp = match tokio::time::timeout(Duration::from_secs(5), req_stream.recv_frame()).await.unwrap().unwrap().unwrap() {
        QuinnH3StreamFrame::ResponseHeaders(h) => h,
        other => panic!("expected ResponseHeaders, got {other:?}"),
    };
    assert_eq!(resp.status, 200);
    assert_eq!(resp.content_length, Some(12));
    assert!(!resp.fin);

    let resp_body = match tokio::time::timeout(Duration::from_secs(5), req_stream.recv_frame()).await.unwrap().unwrap().unwrap() {
        QuinnH3StreamFrame::Data { data, .. } => data,
        other => panic!("expected Data, got {other:?}"),
    };
    assert_eq!(resp_body, b"pong from h3");
    assert_eq!(req_stream.recv_frame().await.unwrap(), None);

    server_task.await.unwrap();

    // Wait briefly for SETTINGS exchange if not yet observed on both sides.
    tokio::time::timeout(Duration::from_secs(2), async {
        while !client.peer_settings_received() || !server.peer_settings_received() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    assert!(client.stats().frames_recv > 0);
    assert!(server.stats().frames_recv > 0);

    client.close(H3ErrorCode::NoError, b"done");
    join_driver(c_uni).await;
    join_driver(s_uni).await;
}

#[tokio::test]
async fn quinn_loopback_h3_datagram_roundtrip() {
    let (_cep, _sep, c_raw, s_raw) = make_quinn_pair(b"h3", true).await;
    let cfg = H3Config::new().with_enable_h3_datagram(true);
    let client = QuinnH3Connection::new_client(c_raw, cfg).unwrap();
    let server = QuinnH3Connection::new_server(s_raw, cfg).unwrap();

    assert!(client.max_datagram_size().is_some());
    assert!(server.max_datagram_size().is_some());

    // Pre-SETTINGS datagrams must be rejected with SettingsError before wire allocation.
    assert!(matches!(client.send_datagram(0, b"too-early"), Err(QuinnH3Error::H3(H3Error::SettingsError))));
    assert!(matches!(server.recv_datagram().await, Err(QuinnH3Error::H3(H3Error::SettingsError))));

    client.open_control_streams().await.unwrap();
    server.open_control_streams().await.unwrap();
    let c_uni = tokio::spawn({
        let c = client.clone();
        async move { c.drive_uni_streams().await }
    });
    let s_uni = tokio::spawn({
        let s = server.clone();
        async move { s.drive_uni_streams().await }
    });
    tokio::time::timeout(Duration::from_secs(2), async {
        while !(client.peer_settings_received() && server.peer_settings_received()) {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();

    // Inactive stream IDs must be rejected with RequestRejected.
    assert!(matches!(client.send_datagram(0, b"no-stream"), Err(QuinnH3Error::H3(H3Error::RequestRejected))));

    // Open two request streams (0 and 4 -> quarter_stream_id 0 and 1) to verify no double-shift bug.
    let mut c_s0 = client.open_request_stream().await.unwrap();
    c_s0.send_request(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"dg.example"), (b":path", b"/0")], false).await.unwrap();
    let mut s_s0 = server.accept_request_stream().await.unwrap();
    assert!(matches!(s_s0.recv_frame().await.unwrap(), Some(QuinnH3StreamFrame::RequestHeaders(_))));

    let mut c_s4 = client.open_request_stream().await.unwrap();
    assert_eq!(c_s4.stream_id(), 4);
    c_s4.send_request(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"dg.example"), (b":path", b"/4")], false).await.unwrap();
    let mut s_s4 = server.accept_request_stream().await.unwrap();
    assert!(matches!(s_s4.recv_frame().await.unwrap(), Some(QuinnH3StreamFrame::RequestHeaders(_))));

    // Oversized datagram must be rejected with FrameTooLarge before allocation.
    let max_payload = client.max_datagram_payload_size(1).unwrap();
    assert!(matches!(client.send_datagram(1, &vec![0u8; max_payload + 1]), Err(QuinnH3Error::H3(H3Error::FrameTooLarge))));

    // quarter_stream_id = 0 -> stream_id = 0, quarter_stream_id = 1 -> stream_id = 4.
    client.send_datagram(0, b"h3-dgram-payload").unwrap();
    let (sid, payload) = tokio::time::timeout(Duration::from_secs(5), server.recv_datagram()).await.unwrap().unwrap();
    assert_eq!((sid, payload.as_slice()), (0, b"h3-dgram-payload".as_slice()));

    client.send_datagram(1, b"h3-dgram-stream-4").unwrap();
    let (sid4, payload4) = tokio::time::timeout(Duration::from_secs(5), server.recv_datagram()).await.unwrap().unwrap();
    assert_eq!((sid4, payload4.as_slice()), (4, b"h3-dgram-stream-4".as_slice()));

    server.send_datagram(1, b"h3-dgram-ack-4").unwrap();
    let (sid2, payload2) = tokio::time::timeout(Duration::from_secs(5), client.recv_datagram()).await.unwrap().unwrap();
    assert_eq!((sid2, payload2.as_slice()), (4, b"h3-dgram-ack-4".as_slice()));

    client.close(H3ErrorCode::NoError, b"done");
    join_driver(c_uni).await;
    join_driver(s_uni).await;
}

#[tokio::test]
async fn quinn_loopback_graceful_shutdown_and_close() {
    let (_cep, _sep, c_raw, s_raw) = make_quinn_pair(b"h3", false).await;
    let client = QuinnH3Connection::new_client(c_raw, H3Config::new()).unwrap();
    let server = QuinnH3Connection::new_server(s_raw, H3Config::new()).unwrap();

    client.open_control_streams().await.unwrap();
    server.open_control_streams().await.unwrap();

    let c_uni = tokio::spawn({
        let c = client.clone();
        async move { c.drive_uni_streams().await }
    });
    let s_uni = tokio::spawn({
        let s = server.clone();
        async move { s.drive_uni_streams().await }
    });

    server.begin_graceful_shutdown().await.unwrap();
    tokio::time::timeout(Duration::from_secs(2), async {
        while client.peer_goaway_id().is_none() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(client.peer_goaway_id(), Some(marbhttp_h3::MAX_CLIENT_BIDI_STREAM_ID));

    server.finish_graceful_shutdown().await.unwrap();
    tokio::time::timeout(Duration::from_secs(2), async {
        while client.peer_goaway_id() != Some(0) {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(client.peer_goaway_id(), Some(0));

    server.close(H3ErrorCode::NoError, b"graceful");
    let closed_err = tokio::time::timeout(Duration::from_secs(2), client.closed()).await.unwrap();
    match closed_err {
        quinn::ConnectionError::ApplicationClosed(ac) => {
            assert_eq!(ac.error_code.into_inner(), H3ErrorCode::NoError.as_u64());
            assert_eq!(ac.reason.as_ref(), b"graceful");
        }
        other => panic!("expected ApplicationClosed, got {other:?}"),
    }

    join_driver(c_uni).await;
    join_driver(s_uni).await;
}

#[tokio::test]
async fn quinn_loopback_rejects_non_h3_alpn() {
    let (_cep, _sep, c_raw, s_raw) = make_quinn_pair(b"hq-29", false).await;
    let c_err = QuinnH3Connection::new_client(c_raw, H3Config::new()).unwrap_err();
    let s_err = QuinnH3Connection::new_server(s_raw, H3Config::new()).unwrap_err();
    assert!(matches!(c_err, QuinnH3Error::H3(H3Error::InvalidAlpn)));
    assert!(matches!(s_err, QuinnH3Error::H3(H3Error::InvalidAlpn)));
}

#[tokio::test]
async fn quinn_loopback_closed_critical_stream_closes_connection() {
    let (_cep, _sep, c_raw, s_raw) = make_quinn_pair(b"h3", false).await;
    let server = QuinnH3Connection::new_server(s_raw, H3Config::new()).unwrap();

    // Client opens Control stream, sends SETTINGS, and illegally closes it with FIN.
    let mut ctrl = c_raw.open_uni().await.unwrap();
    let mut wire = Vec::new();
    UniStreamType::Control.encode(&mut wire).unwrap();
    encode_h3_settings(&[H3Setting { id: H3SettingId::MaxFieldSectionSize, value: 65_536 }], &mut wire).unwrap();
    ctrl.write_all(&wire).await.unwrap();
    ctrl.finish().unwrap();

    let uni = tokio::time::timeout(Duration::from_secs(2), server.accept_uni()).await.unwrap().unwrap();
    let err = match uni {
        QuinnH3UniStream::Control { stream_id, recv, buffered } => tokio::time::timeout(Duration::from_secs(2), server.drive_control_stream(stream_id, recv, buffered)).await.unwrap().unwrap_err(),
        other => panic!("expected Control stream, got {other:?}"),
    };
    assert!(matches!(err, QuinnH3Error::H3(H3Error::ClosedCriticalStream)));

    let client_closed = tokio::time::timeout(Duration::from_secs(2), c_raw.closed()).await.unwrap();
    match client_closed {
        quinn::ConnectionError::ApplicationClosed(ac) => {
            assert_eq!(ac.error_code.into_inner(), H3ErrorCode::ClosedCriticalStream.as_u64());
        }
        other => panic!("expected ApplicationClosed(ClosedCriticalStream), got {other:?}"),
    }
}

async fn send_client_control_settings(c_raw: &quinn::Connection) -> quinn::SendStream {
    let mut ctrl = c_raw.open_uni().await.unwrap();
    let mut wire = Vec::new();
    UniStreamType::Control.encode(&mut wire).unwrap();
    encode_h3_settings(&[H3Setting { id: H3SettingId::MaxFieldSectionSize, value: 65_536 }], &mut wire).unwrap();
    ctrl.write_all(&wire).await.unwrap();
    ctrl
}

#[tokio::test]
async fn quinn_uni_stalled_stream_does_not_block_control_stream() {
    let (_cep, _sep, c_raw, s_raw) = make_quinn_pair(b"h3", false).await;
    let server = QuinnH3Connection::new_server(s_raw, H3Config::new()).unwrap();
    let s_uni = tokio::spawn({
        let s = server.clone();
        async move { s.drive_uni_streams().await }
    });

    // Unauthenticated peer opens a stalled uni stream with a partial 2-byte varint and never finishes it.
    let mut stalled = c_raw.open_uni().await.unwrap();
    stalled.write_all(&[0x40]).await.unwrap();

    // Legitimate Control stream opened afterward must still be accepted and processed immediately.
    let _ctrl = send_client_control_settings(&c_raw).await;
    tokio::time::timeout(Duration::from_secs(2), async {
        while !server.peer_settings_received() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(server.peer_settings().max_field_section_size, Some(65_536));
    assert!(!s_uni.is_finished());

    server.close(H3ErrorCode::NoError, b"done");
    join_driver(s_uni).await;
}

#[tokio::test]
async fn quinn_uni_reset_before_type_does_not_exit_drive_loop() {
    let (_cep, _sep, c_raw, s_raw) = make_quinn_pair(b"h3", false).await;
    let server = QuinnH3Connection::new_server(s_raw, H3Config::new()).unwrap();
    let s_uni = tokio::spawn({
        let s = server.clone();
        async move { s.drive_uni_streams().await }
    });

    // Peer opens an unclassified uni stream and immediately resets it with RESET_STREAM.
    let mut reset_uni = c_raw.open_uni().await.unwrap();
    reset_uni.reset(quinn::VarInt::from_u32(0x0100)).unwrap();

    // drive_uni_streams must treat the per-stream reset as non-fatal and continue accepting Control.
    let _ctrl = send_client_control_settings(&c_raw).await;
    tokio::time::timeout(Duration::from_secs(2), async {
        while !server.peer_settings_received() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(server.peer_settings().max_field_section_size, Some(65_536));
    assert!(!s_uni.is_finished());

    server.close(H3ErrorCode::NoError, b"done");
    join_driver(s_uni).await;
}

#[tokio::test]
async fn quinn_uni_empty_fin_before_type_does_not_abort_connection() {
    let (_cep, _sep, c_raw, s_raw) = make_quinn_pair(b"h3", false).await;
    let server = QuinnH3Connection::new_server(s_raw, H3Config::new()).unwrap();
    let s_uni = tokio::spawn({
        let s = server.clone();
        async move { s.drive_uni_streams().await }
    });

    // Peer opens an unclassified uni stream and immediately closes it with FIN (0 bytes) per RFC 9114 §6.2.
    let mut empty_uni = c_raw.open_uni().await.unwrap();
    empty_uni.finish().unwrap();

    // Connection must remain open and process the subsequent Control stream cleanly.
    let _ctrl = send_client_control_settings(&c_raw).await;
    tokio::time::timeout(Duration::from_secs(2), async {
        while !server.peer_settings_received() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(server.peer_settings().max_field_section_size, Some(65_536));
    assert!(c_raw.close_reason().is_none());
    assert!(!s_uni.is_finished());

    server.close(H3ErrorCode::NoError, b"done");
    join_driver(s_uni).await;
}

#[tokio::test]
async fn quinn_loopback_webtransport_uni_bidi_and_capsules() {
    let (_cep, _sep, c_raw, s_raw) = make_quinn_pair(b"h3", true).await;
    let cfg = H3Config::new().with_enable_connect_protocol(true).with_enable_h3_datagram(true).with_enable_webtransport(true).with_wt_enabled(true);
    let client = QuinnH3Connection::new_client(c_raw, cfg).unwrap();
    let server = QuinnH3Connection::new_server(s_raw, cfg).unwrap();

    client.open_control_streams().await.unwrap();
    server.open_control_streams().await.unwrap();
    let c_uni = tokio::spawn({
        let c = client.clone();
        async move { c.drive_uni_streams().await }
    });
    let s_uni = tokio::spawn({
        let s = server.clone();
        async move { s.drive_uni_streams().await }
    });
    tokio::time::timeout(Duration::from_secs(2), async {
        while !(client.peer_settings_received() && server.peer_settings_received()) {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();

    // Establish WebTransport session on stream 0 via Extended CONNECT.
    let mut c_sess = client.open_request_stream().await.unwrap();
    let session_id = c_sess.stream_id();
    c_sess.send_request(&marbhttp_h3::webtransport_request_headers(b"wt.example", b"/wt"), false).await.unwrap();

    let mut s_sess = server.accept_request_stream().await.unwrap();
    let req = s_sess.recv_frame().await.unwrap().unwrap();
    assert!(matches!(req, QuinnH3StreamFrame::RequestHeaders(ref h) if h.protocol.as_deref() == Some(b"webtransport")));
    s_sess.send_response(&[(b":status", b"200")], false).await.unwrap();
    let resp = c_sess.recv_frame().await.unwrap().unwrap();
    assert!(matches!(resp, QuinnH3StreamFrame::ResponseHeaders(ref r) if r.status == 200));

    // 1. WebTransport unidirectional stream: client -> server via drive_uni_streams + accept_webtransport_uni.
    let mut c_wt_uni = client.open_webtransport_uni(session_id).await.unwrap();
    c_wt_uni.write(b"hello-wt-uni").await.unwrap();
    c_wt_uni.finish().unwrap();
    let mut s_wt_uni = tokio::time::timeout(Duration::from_secs(5), server.accept_webtransport_uni()).await.unwrap().unwrap().unwrap();
    assert_eq!(s_wt_uni.session_id(), session_id);
    let mut uni_buf = vec![0u8; 64];
    let n = s_wt_uni.read(&mut uni_buf).await.unwrap().unwrap();
    assert_eq!(&uni_buf[..n], b"hello-wt-uni");
    assert_eq!(s_wt_uni.read(&mut uni_buf).await.unwrap(), None);

    // 2. WebTransport bidirectional stream: client <-> server.
    let mut c_wt_bidi = client.open_webtransport_bidi(session_id).await.unwrap();
    c_wt_bidi.write(b"wt-bidi-ping").await.unwrap();
    c_wt_bidi.finish().unwrap();
    let mut s_wt_bidi = tokio::time::timeout(Duration::from_secs(5), server.accept_webtransport_bidi()).await.unwrap().unwrap();
    assert_eq!(s_wt_bidi.session_id(), session_id);
    let mut bidi_buf = vec![0u8; 64];
    let bn = s_wt_bidi.read(&mut bidi_buf).await.unwrap().unwrap();
    assert_eq!(&bidi_buf[..bn], b"wt-bidi-ping");
    s_wt_bidi.write(b"wt-bidi-pong").await.unwrap();
    s_wt_bidi.finish().unwrap();
    let rn = c_wt_bidi.read(&mut bidi_buf).await.unwrap().unwrap();
    assert_eq!(&bidi_buf[..rn], b"wt-bidi-pong");

    // 3. WebTransport capsules on the session stream.
    c_sess.send_capsule(&marbhttp_h3::Capsule::DrainWebTransportSession, false).await.unwrap();
    let caps = tokio::time::timeout(Duration::from_secs(5), s_sess.recv_capsules()).await.unwrap().unwrap().unwrap();
    assert_eq!(caps, vec![marbhttp_h3::QuinnH3Capsule::DrainWebTransportSession]);

    s_sess.send_capsule(&marbhttp_h3::Capsule::CloseWebTransportSession { error_code: 42, message: b"bye" }, true).await.unwrap();
    let close_caps = tokio::time::timeout(Duration::from_secs(5), c_sess.recv_capsules()).await.unwrap().unwrap().unwrap();
    assert_eq!(close_caps, vec![marbhttp_h3::QuinnH3Capsule::CloseWebTransportSession { error_code: 42, message: b"bye".to_vec() }]);

    client.close(H3ErrorCode::NoError, b"done");
    join_driver(c_uni).await;
    join_driver(s_uni).await;
}

#[tokio::test]
async fn quinn_concurrent_qpack_encoder_inserts_and_goaway_ordering() {
    let (_cep, _sep, c_raw, s_raw) = make_quinn_pair(b"h3", false).await;
    let cfg = H3Config::new().with_qpack_max_table_capacity(4096).with_qpack_blocked_streams(16);
    let client = QuinnH3Connection::new_client(c_raw, cfg).unwrap();
    let server = QuinnH3Connection::new_server(s_raw, cfg).unwrap();

    client.open_control_streams().await.unwrap();
    server.open_control_streams().await.unwrap();
    let c_uni = tokio::spawn({
        let c = client.clone();
        async move { c.drive_uni_streams().await }
    });
    let s_uni = tokio::spawn({
        let s = server.clone();
        async move { s.drive_uni_streams().await }
    });

    tokio::time::timeout(Duration::from_secs(2), async {
        while !(client.peer_settings_received() && server.peer_settings_received()) {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();

    const NUM_REQS: usize = 16;
    let server_task = tokio::spawn({
        let s = server.clone();
        async move {
            let mut handles = Vec::with_capacity(NUM_REQS);
            for _ in 0..NUM_REQS {
                let mut stream = s.accept_request_stream().await.unwrap();
                handles.push(tokio::spawn(async move {
                    let req = match tokio::time::timeout(Duration::from_secs(5), stream.recv_frame()).await.unwrap().unwrap().unwrap() {
                        QuinnH3StreamFrame::RequestHeaders(h) => h,
                        other => panic!("expected RequestHeaders, got {other:?}"),
                    };
                    let custom = req.headers.iter().find(|(k, _)| k == b"x-req-id").map(|(_, v)| v.clone()).unwrap();
                    stream.send_response(&[(b":status", b"200"), (b"x-echo-id", custom.as_slice())], true).await.unwrap();
                }));
            }
            for h in handles {
                h.await.unwrap();
            }
        }
    });

    let mut client_handles = Vec::with_capacity(NUM_REQS);
    for i in 0..NUM_REQS {
        let c = client.clone();
        client_handles.push(tokio::spawn(async move {
            let mut stream = c.open_request_stream().await.unwrap();
            let path = format!("/item/{i}");
            let val = format!("dynamic-value-{i:04}-payload");
            stream.send_request(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"qpack.example"), (b":path", path.as_bytes()), (b"x-req-id", val.as_bytes())], true).await.unwrap();
            let resp = match tokio::time::timeout(Duration::from_secs(5), stream.recv_frame()).await.unwrap().unwrap().unwrap() {
                QuinnH3StreamFrame::ResponseHeaders(h) => h,
                other => panic!("expected ResponseHeaders, got {other:?}"),
            };
            assert_eq!(resp.status, 200);
            let echoed = resp.headers.iter().find(|(k, _)| k == b"x-echo-id").map(|(_, v)| v.clone()).unwrap();
            assert_eq!(echoed, val.as_bytes());
        }));
    }
    for h in client_handles {
        h.await.unwrap();
    }
    server_task.await.unwrap();

    // Concurrent GOAWAY calls under contention must never reorder frames on the wire.
    let ids: [u64; 8] = [400, 320, 240, 160, 120, 80, 40, 4];
    let mut goaway_handles = Vec::with_capacity(ids.len());
    for id in ids {
        let s = server.clone();
        goaway_handles.push(tokio::spawn(async move { s.send_goaway(id).await }));
    }
    let mut min_sent = u64::MAX;
    for (id, h) in ids.into_iter().zip(goaway_handles) {
        match h.await.unwrap() {
            Ok(()) => min_sent = min_sent.min(id),
            Err(QuinnH3Error::H3(H3Error::IdError)) => {}
            Err(other) => panic!("unexpected GOAWAY error for id {id}: {other:?}"),
        }
    }
    assert_ne!(min_sent, u64::MAX);
    tokio::time::timeout(Duration::from_secs(2), async {
        while client.peer_goaway_id() != Some(min_sent) {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    assert!(client.quic_connection().close_reason().is_none());

    client.close(H3ErrorCode::NoError, b"done");
    join_driver(c_uni).await;
    join_driver(s_uni).await;
}

#[tokio::test]
async fn quinn_pre_init_qpack_encoder_bytes_buffered_and_flushed_on_open() {
    let (_cep, _sep, c_raw, s_raw) = make_quinn_pair(b"h3", false).await;
    let cfg = H3Config::new().with_qpack_max_table_capacity(4096).with_qpack_blocked_streams(8);
    let client = QuinnH3Connection::new_client(c_raw, cfg).unwrap();
    let server = QuinnH3Connection::new_server(s_raw, cfg).unwrap();

    // Server opens control streams and starts driving uni streams.
    server.open_control_streams().await.unwrap();
    let c_uni = tokio::spawn({
        let c = client.clone();
        async move { c.drive_uni_streams().await }
    });
    let s_uni = tokio::spawn({
        let s = server.clone();
        async move { s.drive_uni_streams().await }
    });

    // Wait for client to learn server's dynamic QPACK settings before client calls open_control_streams().
    tokio::time::timeout(Duration::from_secs(2), async {
        while !client.peer_settings_received() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();

    // Send a request with dynamic-table headers BEFORE client.open_control_streams().
    let mut c_stream = client.open_request_stream().await.unwrap();
    c_stream.send_request(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"preinit.example"), (b":path", b"/buffered"), (b"x-preinit-token", b"must-not-be-dropped-before-open")], true).await.unwrap();

    // Now open client control/QPACK streams: buffered encoder bytes must be flushed on the encoder stream.
    client.open_control_streams().await.unwrap();

    let mut s_stream = tokio::time::timeout(Duration::from_secs(5), server.accept_request_stream()).await.unwrap().unwrap();
    let req = match tokio::time::timeout(Duration::from_secs(5), s_stream.recv_frame()).await.unwrap().unwrap().unwrap() {
        QuinnH3StreamFrame::RequestHeaders(h) => h,
        other => panic!("expected RequestHeaders, got {other:?}"),
    };
    assert_eq!(req.path, b"/buffered");
    assert!(req.headers.iter().any(|(k, v)| k == b"x-preinit-token" && v == b"must-not-be-dropped-before-open"));

    s_stream.send_response(&[(b":status", b"200")], true).await.unwrap();
    let resp = match tokio::time::timeout(Duration::from_secs(5), c_stream.recv_frame()).await.unwrap().unwrap().unwrap() {
        QuinnH3StreamFrame::ResponseHeaders(h) => h,
        other => panic!("expected ResponseHeaders, got {other:?}"),
    };
    assert_eq!(resp.status, 200);

    client.close(H3ErrorCode::NoError, b"done");
    join_driver(c_uni).await;
    join_driver(s_uni).await;
}

#[tokio::test]
async fn quinn_dynamic_qpack_blocked_request_wakes_on_encoder_stream() {
    let (_cep, _sep, c_raw, s_raw) = make_quinn_pair(b"h3", false).await;
    let cfg = H3Config::new().with_qpack_max_table_capacity(4096).with_qpack_blocked_streams(8);
    let server = QuinnH3Connection::new_server(s_raw, cfg).unwrap();
    server.open_control_streams().await.unwrap();
    let s_uni = tokio::spawn({
        let s = server.clone();
        async move { s.drive_uni_streams().await }
    });

    // Build a raw client H3Connection that knows server's QPACK capacity/blocked settings so it emits
    // dynamic-table-referencing HEADERS + encoder stream instructions separately.
    let mut raw_client_h3 = H3Connection::new(cfg.with_role(H3Role::Client));
    raw_client_h3.lifecycle_mut().on_handshake_alpn(b"h3").unwrap();
    raw_client_h3.lifecycle_mut().confirm_handshake().unwrap();
    let mut server_settings_wire = Vec::new();
    encode_h3_settings(&[H3Setting { id: H3SettingId::QpackMaxTableCapacity, value: 4096 }, H3Setting { id: H3SettingId::QpackBlockedStreams, value: 8 }], &mut server_settings_wire).unwrap();
    raw_client_h3.feed_control_frame(&server_settings_wire).unwrap();

    // Open raw client Control stream with SETTINGS.
    let _c_ctrl = send_client_control_settings(&c_raw).await;

    // Encode request HEADERS referencing a dynamic table insert, capturing encoder stream bytes separately.
    let (mut c_send, mut c_recv) = c_raw.open_bi().await.unwrap();
    let sid = u64::from(c_send.id());
    let mut hdr_wire = Vec::new();
    let mut enc_wire = Vec::new();
    raw_client_h3
        .send_headers(sid, &[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"blocked.example"), (b":path", b"/wake"), (b"x-dynamic-secret", b"unblock-me-cleanly")], &mut hdr_wire, Some(&mut enc_wire))
        .unwrap();
    assert!(!enc_wire.is_empty(), "expected QPACK encoder stream inserts for dynamic header");

    let mut data_wire = Vec::new();
    encode_h3_frame(&H3Frame::Data { payload: b"after-unblock" }, &mut data_wire).unwrap();

    // Send HEADERS + DATA + FIN BEFORE opening/writing the QPACK encoder stream!
    c_send.write_all(&hdr_wire).await.unwrap();
    c_send.write_all(&data_wire).await.unwrap();
    c_send.finish().unwrap();

    let server_req_task = tokio::spawn({
        let s = server.clone();
        async move {
            let mut stream = s.accept_request_stream().await.unwrap();
            let req = match stream.recv_frame().await.unwrap().unwrap() {
                QuinnH3StreamFrame::RequestHeaders(h) => h,
                other => panic!("expected unblocked RequestHeaders, got {other:?}"),
            };
            assert_eq!(req.path, b"/wake");
            assert!(req.headers.iter().any(|(k, v)| k == b"x-dynamic-secret" && v == b"unblock-me-cleanly"));
            let body = match stream.recv_frame().await.unwrap().unwrap() {
                QuinnH3StreamFrame::Data { data, .. } => data,
                other => panic!("expected Data after unblocked headers, got {other:?}"),
            };
            assert_eq!(body, b"after-unblock");
            assert_eq!(stream.recv_frame().await.unwrap(), None);
            stream.send_response(&[(b":status", b"200")], true).await.unwrap();
        }
    });

    // Give the server task time to receive HEADERS and block on QPACK dynamic table.
    tokio::time::sleep(Duration::from_millis(40)).await;
    assert!(!server_req_task.is_finished(), "server stream should still be blocked awaiting QPACK encoder stream");

    // Now open the QPACK encoder stream and send the dynamic table insert instructions.
    let mut c_enc = c_raw.open_uni().await.unwrap();
    let mut enc_stream_bytes = Vec::new();
    UniStreamType::QpackEncoder.encode(&mut enc_stream_bytes).unwrap();
    enc_stream_bytes.extend_from_slice(&enc_wire);
    c_enc.write_all(&enc_stream_bytes).await.unwrap();

    // Server must wake up, decode the blocked request, and send the 200 response.
    tokio::time::timeout(Duration::from_secs(5), server_req_task).await.unwrap().unwrap();
    let mut resp_buf = vec![0u8; 256];
    let n = tokio::time::timeout(Duration::from_secs(2), c_recv.read(&mut resp_buf)).await.unwrap().unwrap().unwrap();
    assert!(n > 0);

    server.close(H3ErrorCode::NoError, b"done");
    join_driver(s_uni).await;
}

#[tokio::test]
async fn quinn_125_reset_aborted_and_early_dropped_streams_do_not_exhaust_slots() {
    let (_cep, _sep, c_raw, s_raw) = make_quinn_pair(b"h3", false).await;
    let cfg = H3Config::new().with_max_concurrent_streams(64);
    let client = QuinnH3Connection::new_client(c_raw, cfg).unwrap();
    let server = QuinnH3Connection::new_server(s_raw, cfg).unwrap();

    client.open_control_streams().await.unwrap();
    server.open_control_streams().await.unwrap();
    let c_uni = tokio::spawn({
        let c = client.clone();
        async move { c.drive_uni_streams().await }
    });
    let s_uni = tokio::spawn({
        let s = server.clone();
        async move { s.drive_uni_streams().await }
    });

    const TOTAL_ABORTS: usize = 130;
    let (hdr_ack_tx, mut hdr_ack_rx) = tokio::sync::mpsc::unbounded_channel::<usize>();
    let server_task = tokio::spawn({
        let s = server.clone();
        async move {
            for i in 0..TOTAL_ABORTS {
                let mut stream = s.accept_request_stream().await.unwrap();
                let req = stream.recv_frame().await.unwrap().unwrap();
                assert!(matches!(req, QuinnH3StreamFrame::RequestHeaders(_)));
                let _ = hdr_ack_tx.send(i);
                match i % 4 {
                    0 => {
                        // Peer resets stream after server has registered HEADERS -> recv_frame returns ReadError::Reset.
                        let err = stream.recv_frame().await.unwrap_err();
                        assert!(matches!(err, QuinnH3Error::Read(quinn::ReadError::Reset(_))));
                    }
                    1 => {
                        // Server explicitly stops receive stream.
                        stream.stop(H3ErrorCode::RequestCancelled).unwrap();
                    }
                    2 => {
                        // Server drops stream handle early without reading to EOF or calling stop().
                        drop(stream);
                    }
                    _ => {
                        // Server sends response headers, then peer stops/resets.
                        let _ = stream.send_response(&[(b":status", b"200")], false).await;
                        let _ = stream.reset(H3ErrorCode::RequestCancelled);
                        drop(stream);
                    }
                }
            }

            // Final healthy request after 130 aborts must succeed cleanly (proving zero slot leaks).
            let mut final_stream = s.accept_request_stream().await.unwrap();
            let req = match final_stream.recv_frame().await.unwrap().unwrap() {
                QuinnH3StreamFrame::RequestHeaders(h) => h,
                other => panic!("expected final RequestHeaders, got {other:?}"),
            };
            assert_eq!(req.path, b"/after-130-aborts");
            assert_eq!(final_stream.recv_frame().await.unwrap(), None);
            final_stream.send_response(&[(b":status", b"200")], true).await.unwrap();
        }
    });

    for i in 0..TOTAL_ABORTS {
        let mut stream = client.open_request_stream().await.unwrap();
        let path = format!("/abort/{i}");
        stream.send_request(&[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"slots.example"), (b":path", path.as_bytes())], false).await.unwrap();
        // Wait until server has accepted and registered the stream slot in H3Connection before resetting/dropping.
        let acked = tokio::time::timeout(Duration::from_secs(2), hdr_ack_rx.recv()).await.unwrap().unwrap();
        assert_eq!(acked, i);
        match i % 4 {
            0 => {
                stream.reset(H3ErrorCode::RequestCancelled).unwrap();
            }
            1 => {
                let _ = stream.recv_frame().await;
            }
            2 => {
                drop(stream);
            }
            _ => {
                stream.stop(H3ErrorCode::RequestCancelled).unwrap();
                stream.reset(H3ErrorCode::RequestCancelled).unwrap();
            }
        }
    }

    let mut final_req = client.open_request_stream().await.unwrap();
    final_req.send_request(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"slots.example"), (b":path", b"/after-130-aborts")], true).await.unwrap();
    let resp = match tokio::time::timeout(Duration::from_secs(5), final_req.recv_frame()).await.unwrap().unwrap().unwrap() {
        QuinnH3StreamFrame::ResponseHeaders(h) => h,
        other => panic!("expected final ResponseHeaders, got {other:?}"),
    };
    assert_eq!(resp.status, 200);
    server_task.await.unwrap();

    client.close(H3ErrorCode::NoError, b"done");
    join_driver(c_uni).await;
    join_driver(s_uni).await;
}

#[tokio::test]
async fn quinn_24_unhandled_extension_uni_streams_do_not_exhaust_uni_limit() {
    let (_cep, _sep, c_raw, s_raw) = make_quinn_pair(b"h3", false).await;
    let mut s_h3 = H3Connection::new(H3Config::new().with_role(H3Role::Server));
    s_h3.lifecycle_mut().on_handshake_alpn(b"h3").unwrap();
    s_h3.lifecycle_mut().confirm_handshake().unwrap();
    s_h3.register_extension_uni_stream_type(0x42).unwrap();
    let server = QuinnH3Connection::from_parts(s_raw, s_h3);

    let s_uni = tokio::spawn({
        let s = server.clone();
        async move { s.drive_uni_streams().await }
    });

    // Open 24 registered-but-unhandled extension uni-streams (exceeding default 16 max_uni_streams limit).
    let mut type_buf = [0u8; 8];
    let type_len = encode_varint(0x42, &mut type_buf).unwrap();
    for _ in 0..24 {
        let mut uni = c_raw.open_uni().await.unwrap();
        uni.write_all(&type_buf[..type_len]).await.unwrap();
        let _ = tokio::time::timeout(Duration::from_secs(2), uni.stopped()).await.unwrap();
    }

    // Connection must remain healthy and still accept Control SETTINGS afterward.
    let _ctrl = send_client_control_settings(&c_raw).await;
    tokio::time::timeout(Duration::from_secs(2), async {
        while !server.peer_settings_received() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    assert!(c_raw.close_reason().is_none());
    assert!(!s_uni.is_finished());

    server.close(H3ErrorCode::NoError, b"done");
    join_driver(s_uni).await;
}

#[tokio::test]
async fn quinn_truncated_uni_stream_and_critical_stream_errors() {
    // 1. Truncated stream type varint + FIN must return FrameError and close with H3_FRAME_ERROR.
    {
        let (_cep, _sep, c_raw, s_raw) = make_quinn_pair(b"h3", false).await;
        let server = QuinnH3Connection::new_server(s_raw, H3Config::new()).unwrap();

        let mut trunc = c_raw.open_uni().await.unwrap();
        trunc.write_all(&[0x40]).await.unwrap();
        trunc.finish().unwrap();

        let err = tokio::time::timeout(Duration::from_secs(2), server.accept_uni()).await.unwrap().unwrap_err();
        assert!(matches!(err, QuinnH3Error::H3(H3Error::FrameError)), "expected FrameError, got {err:?}");

        let closed = tokio::time::timeout(Duration::from_secs(2), c_raw.closed()).await.unwrap();
        match closed {
            quinn::ConnectionError::ApplicationClosed(ac) => {
                assert_eq!(ac.error_code.into_inner(), H3ErrorCode::FrameError.as_u64());
            }
            other => panic!("expected ApplicationClosed(FrameError), got {other:?}"),
        }
    }

    // 2. Truncated QPACK encoder critical stream + FIN must return ClosedCriticalStream.
    {
        let (_cep, _sep, c_raw, s_raw) = make_quinn_pair(b"h3", false).await;
        let server = QuinnH3Connection::new_server(s_raw, H3Config::new()).unwrap();

        let mut enc = c_raw.open_uni().await.unwrap();
        let mut wire = Vec::new();
        UniStreamType::QpackEncoder.encode(&mut wire).unwrap();
        // Partial Set Dynamic Table Capacity instruction (truncated varint).
        wire.push(0x3f);
        enc.write_all(&wire).await.unwrap();
        enc.finish().unwrap();

        let uni = tokio::time::timeout(Duration::from_secs(2), server.accept_uni()).await.unwrap().unwrap();
        let err = match uni {
            QuinnH3UniStream::QpackEncoder { stream_id, recv, buffered } => tokio::time::timeout(Duration::from_secs(2), server.drive_qpack_encoder_stream(stream_id, recv, buffered)).await.unwrap().unwrap_err(),
            other => panic!("expected QpackEncoder stream, got {other:?}"),
        };
        assert!(matches!(err, QuinnH3Error::H3(H3Error::ClosedCriticalStream)));

        let closed = tokio::time::timeout(Duration::from_secs(2), c_raw.closed()).await.unwrap();
        match closed {
            quinn::ConnectionError::ApplicationClosed(ac) => {
                assert_eq!(ac.error_code.into_inner(), H3ErrorCode::ClosedCriticalStream.as_u64());
            }
            other => panic!("expected ApplicationClosed(ClosedCriticalStream), got {other:?}"),
        }
    }
}

#[tokio::test]
async fn quinn_large_data_frame_streams_without_spurious_rejection_and_detects_truncation() {
    let (_cep, _sep, c_raw, s_raw) = make_quinn_pair(b"h3", false).await;
    // Set max_frame_payload_size to 64 KiB to prove single DATA frames >> max_frame_payload_size stream cleanly.
    let cfg = H3Config::new().with_max_frame_payload_size(64 * 1024);
    let server = QuinnH3Connection::new_server(s_raw, cfg).unwrap();
    server.open_control_streams().await.unwrap();
    let s_uni = tokio::spawn({
        let s = server.clone();
        async move { s.drive_uni_streams().await }
    });

    let _c_ctrl = send_client_control_settings(&c_raw).await;

    // 1. Single raw 256 KiB DATA frame (4x max_frame_payload_size) + 2 MiB response via send_data.
    const SINGLE_FRAME_LEN: usize = 256 * 1024;
    const MULTI_MIB_LEN: usize = 2 * 1024 * 1024;
    let payload: Vec<u8> = (0..SINGLE_FRAME_LEN).map(|i| (i % 251) as u8).collect();
    let resp_payload: Vec<u8> = (0..MULTI_MIB_LEN).map(|i| ((i * 7) % 251) as u8).collect();

    let mut raw_client_h3 = H3Connection::new(cfg.with_role(H3Role::Client));
    raw_client_h3.lifecycle_mut().on_handshake_alpn(b"h3").unwrap();
    raw_client_h3.lifecycle_mut().confirm_handshake().unwrap();

    let (mut c_send, mut c_recv) = c_raw.open_bi().await.unwrap();
    let sid = u64::from(c_send.id());
    let mut hdr_wire = Vec::new();
    let cl_str = SINGLE_FRAME_LEN.to_string();
    raw_client_h3.send_headers(sid, &[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"large.example"), (b":path", b"/upload"), (b"content-length", cl_str.as_bytes())], &mut hdr_wire, None).unwrap();
    let mut data_hdr = Vec::new();
    H3FrameHeader { frame_type: H3FrameType::Data, length: SINGLE_FRAME_LEN as u64 }.encode(&mut data_hdr).unwrap();

    let expected_req = payload.clone();
    let expected_resp = resp_payload.clone();
    let server_task = tokio::spawn({
        let s = server.clone();
        async move {
            let mut stream = s.accept_request_stream().await.unwrap();
            let req = match stream.recv_frame().await.unwrap().unwrap() {
                QuinnH3StreamFrame::RequestHeaders(h) => h,
                other => panic!("expected RequestHeaders, got {other:?}"),
            };
            assert_eq!(req.content_length, Some(SINGLE_FRAME_LEN as u64));

            let mut received = Vec::with_capacity(SINGLE_FRAME_LEN);
            while let Some(frame) = stream.recv_frame().await.unwrap() {
                match frame {
                    QuinnH3StreamFrame::Data { data, .. } => received.extend_from_slice(&data),
                    other => panic!("expected Data chunk, got {other:?}"),
                }
            }
            assert_eq!(received.len(), SINGLE_FRAME_LEN);
            assert_eq!(received, expected_req);

            let cl_resp = MULTI_MIB_LEN.to_string();
            stream.send_response(&[(b":status", b"200"), (b"content-length", cl_resp.as_bytes())], false).await.unwrap();
            stream.send_data(&expected_resp, true).await.unwrap();
        }
    });

    c_send.write_all(&hdr_wire).await.unwrap();
    c_send.write_all(&data_hdr).await.unwrap();
    c_send.write_all(&payload).await.unwrap();
    c_send.finish().unwrap();

    // Read full 2 MiB response back on client raw stream and verify total bytes received.
    let raw_resp = tokio::time::timeout(Duration::from_secs(10), c_recv.read_to_end(MULTI_MIB_LEN + 65_536)).await.unwrap().unwrap();
    assert!(raw_resp.len() > MULTI_MIB_LEN);
    server_task.await.unwrap();

    // 2. Truncated large DATA frame (declares 100_000 bytes, sends 1_000 bytes + FIN) must return FrameError.
    let (mut t_send, _t_recv) = c_raw.open_bi().await.unwrap();
    let t_sid = u64::from(t_send.id());
    let mut t_hdr = Vec::new();
    raw_client_h3.send_headers(t_sid, &[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"large.example"), (b":path", b"/trunc")], &mut t_hdr, None).unwrap();
    let mut t_data_hdr = Vec::new();
    H3FrameHeader { frame_type: H3FrameType::Data, length: 100_000 }.encode(&mut t_data_hdr).unwrap();
    t_send.write_all(&t_hdr).await.unwrap();
    t_send.write_all(&t_data_hdr).await.unwrap();
    t_send.write_all(&vec![0xaa; 1000]).await.unwrap();
    t_send.finish().unwrap();

    let mut s_trunc = tokio::time::timeout(Duration::from_secs(2), server.accept_request_stream()).await.unwrap().unwrap();
    assert!(matches!(s_trunc.recv_frame().await.unwrap(), Some(QuinnH3StreamFrame::RequestHeaders(_))));
    let got_err = loop {
        match s_trunc.recv_frame().await {
            Ok(Some(QuinnH3StreamFrame::Data { .. })) => {}
            Ok(other) => panic!("expected truncation FrameError, got {other:?}"),
            Err(err) => break err,
        }
    };
    assert!(matches!(got_err, QuinnH3Error::H3(H3Error::FrameError)), "expected FrameError on truncated DATA frame, got {got_err:?}");

    join_driver(s_uni).await;
}

#[tokio::test]
async fn quinn_h3_early_data_425_and_vectored_bytes_data() {
    use bytes::Bytes;
    use marbhttp_h3::{EarlyDataDecision, EarlyDataPolicy, TooEarlyReason, TOO_EARLY_STATUS};

    let (_c_ep, _s_ep, c_raw, s_raw) = make_quinn_pair(b"h3", false).await;
    let cfg = H3Config::new().with_max_frame_payload_size(4096);
    let server = QuinnH3Connection::new_server(s_raw, cfg).unwrap();
    let client = QuinnH3Connection::new_client(c_raw, cfg).unwrap();

    server.open_control_streams().await.unwrap();
    client.open_control_streams().await.unwrap();
    let s_uni = tokio::spawn({
        let s = server.clone();
        async move { s.drive_uni_streams().await }
    });
    let c_uni = tokio::spawn({
        let c = client.clone();
        async move { c.drive_uni_streams().await }
    });

    let large_body: Vec<u8> = (0..10_000).map(|i| ((i * 31 + 7) & 0xff) as u8).collect();
    let expected_body = large_body.clone();

    let server_task = tokio::spawn(async move {
        // Stream 1: POST with Early-Data: 1 -> auto-rejected with 425 Too Early.
        let mut s1 = server.accept_request_stream().await.unwrap();
        let Some(QuinnH3StreamFrame::RequestHeaders(req1)) = s1.recv_frame().await.unwrap() else {
            panic!("expected RequestHeaders on stream 1");
        };
        assert!(req1.has_early_data_header());
        assert_eq!(server.evaluate_early_data(&req1, false, &EarlyDataPolicy::new()), EarlyDataDecision::RejectTooEarly(TooEarlyReason::UnsafeMethod));
        let dec1 = s1.reject_if_too_early(&req1, false, &EarlyDataPolicy::new()).await.unwrap();
        assert_eq!(dec1, EarlyDataDecision::RejectTooEarly(TooEarlyReason::UnsafeMethod));

        // Stream 2: GET with query string in simulated 0-RTT -> rejected under strict policy.
        let mut s2 = server.accept_request_stream().await.unwrap();
        let Some(QuinnH3StreamFrame::RequestHeaders(req2)) = s2.recv_frame().await.unwrap() else {
            panic!("expected RequestHeaders on stream 2");
        };
        let dec2 = s2.reject_if_too_early(&req2, true, &EarlyDataPolicy::strict()).await.unwrap();
        assert_eq!(dec2, EarlyDataDecision::RejectTooEarly(TooEarlyReason::QueryStringDisallowed));

        // Stream 3: GET /ok with Authorization in simulated 0-RTT -> allowed under default policy, responds via send_data_bytes (> max_frame_payload_size).
        let mut s3 = server.accept_request_stream().await.unwrap();
        let Some(QuinnH3StreamFrame::RequestHeaders(req3)) = s3.recv_frame().await.unwrap() else {
            panic!("expected RequestHeaders on stream 3");
        };
        assert!(req3.has_credentials());
        let dec3 = s3.reject_if_too_early(&req3, true, &EarlyDataPolicy::new()).await.unwrap();
        assert_eq!(dec3, EarlyDataDecision::AllowAndForwardHeader);
        let cl = expected_body.len().to_string();
        s3.send_response(&[(b":status", b"200"), (b"content-length", cl.as_bytes())], false).await.unwrap();
        let written = s3.send_data_bytes(Bytes::from(expected_body), true).await.unwrap();
        assert!(written > 10_000);
    });

    // Request 1: POST /orders with early-data: 1 -> expect 425 Too Early with content-length: 0.
    let mut c1 = client.open_request_stream().await.unwrap();
    c1.send_request(&[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"early.example"), (b":path", b"/orders"), (b"early-data", b"1")], true).await.unwrap();
    let Some(QuinnH3StreamFrame::ResponseHeaders(resp1)) = c1.recv_frame().await.unwrap() else {
        panic!("expected 425 ResponseHeaders on stream 1");
    };
    assert_eq!((resp1.status, resp1.content_length), (TOO_EARLY_STATUS, Some(0)));
    if !resp1.fin {
        assert!(c1.recv_frame().await.unwrap().is_none());
    }

    // Request 2: GET /search?q=1 -> expect 425 Too Early.
    let mut c2 = client.open_request_stream().await.unwrap();
    c2.send_request(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"early.example"), (b":path", b"/search?q=1")], true).await.unwrap();
    let Some(QuinnH3StreamFrame::ResponseHeaders(resp2)) = c2.recv_frame().await.unwrap() else {
        panic!("expected 425 ResponseHeaders on stream 2");
    };
    assert_eq!((resp2.status, resp2.content_length), (TOO_EARLY_STATUS, Some(0)));
    if !resp2.fin {
        assert!(c2.recv_frame().await.unwrap().is_none());
    }

    // Request 3: GET /ok with authorization -> expect 200 + full 10_000-byte body from send_data_bytes.
    let mut c3 = client.open_request_stream().await.unwrap();
    c3.send_request(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"early.example"), (b":path", b"/ok"), (b"authorization", b"Bearer tok")], true).await.unwrap();
    let Some(QuinnH3StreamFrame::ResponseHeaders(resp3)) = c3.recv_frame().await.unwrap() else {
        panic!("expected 200 ResponseHeaders on stream 3");
    };
    assert_eq!((resp3.status, resp3.content_length), (200, Some(10_000)));
    let mut got_body = Vec::with_capacity(10_000);
    while let Some(frame) = c3.recv_frame().await.unwrap() {
        match frame {
            QuinnH3StreamFrame::Data { data, .. } => got_body.extend_from_slice(&data),
            other => panic!("unexpected frame {other:?}"),
        }
    }
    assert_eq!(got_body, large_body);

    server_task.await.unwrap();
    client.close(H3ErrorCode::NoError, b"done");
    join_driver(s_uni).await;
    join_driver(c_uni).await;
}

#[tokio::test]
async fn quinn_h3_webtransport_drain_close_and_piggybacked_stream_payloads() {
    use marbhttp_h3::webtransport::{webtransport_request_headers, webtransport_response_headers};

    let (_c_ep, _s_ep, c_raw, s_raw) = make_quinn_pair(b"h3", true).await;
    let cfg = H3Config::new()
        .with_enable_connect_protocol(true)
        .with_enable_h3_datagram(true)
        .with_enable_webtransport(true)
        .with_webtransport_max_sessions(4)
        .with_wt_enabled(true)
        .with_wt_initial_max_data(16_384)
        .with_wt_initial_max_streams_uni(8)
        .with_wt_initial_max_streams_bidi(8);
    let server = QuinnH3Connection::new_server(s_raw, cfg).unwrap();
    let client = QuinnH3Connection::new_client(c_raw, cfg).unwrap();

    server.open_control_streams().await.unwrap();
    client.open_control_streams().await.unwrap();
    let s_uni = tokio::spawn({
        let s = server.clone();
        async move { s.drive_uni_streams().await }
    });
    let c_uni = tokio::spawn({
        let c = client.clone();
        async move { c.drive_uni_streams().await }
    });

    tokio::time::timeout(Duration::from_secs(3), async {
        while !(client.peer_settings_received() && server.peer_settings_received()) {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("WT settings negotiation timed out");

    let srv_handle = tokio::spawn({
        let server = server.clone();
        async move {
            let mut sess = server.accept_request_stream().await.unwrap();
            let sid = sess.stream_id();
            let Some(QuinnH3StreamFrame::RequestHeaders(_req)) = sess.recv_frame().await.unwrap() else {
                panic!("expected WT CONNECT request");
            };
            sess.send_response(&webtransport_response_headers(), false).await.unwrap();

            // Accept WT uni stream with payload bytes arriving immediately after the session ID header.
            let mut wt_uni = server.accept_webtransport_uni().await.unwrap().expect("expected WT uni stream");
            assert_eq!(wt_uni.session_id(), sid);
            let mut uni_got = Vec::new();
            let mut buf = [0u8; 64];
            while let Some(n) = wt_uni.read(&mut buf).await.unwrap() {
                uni_got.extend_from_slice(&buf[..n]);
            }
            assert_eq!(uni_got, b"uni-piggyback-payload");

            // Accept WT bidi stream and echo payload back.
            let mut wt_bidi = server.accept_webtransport_bidi().await.unwrap();
            assert_eq!(wt_bidi.session_id(), sid);
            let mut bidi_got = Vec::new();
            while let Some(n) = wt_bidi.read(&mut buf).await.unwrap() {
                bidi_got.extend_from_slice(&buf[..n]);
            }
            assert_eq!(bidi_got, b"bidi-piggyback-payload");
            wt_bidi.write(b"bidi-ack").await.unwrap();
            wt_bidi.finish().unwrap();

            // Send drain then close via ergonomic session helpers.
            sess.drain_webtransport_session().await.unwrap();
            sess.close_webtransport_session(42, b"bye").await.unwrap();
        }
    });

    let mut c_sess = client.open_request_stream().await.unwrap();
    let sid = c_sess.stream_id();
    c_sess.send_request(&webtransport_request_headers(b"wt.example", b"/ergo"), false).await.unwrap();
    let Some(QuinnH3StreamFrame::ResponseHeaders(resp)) = c_sess.recv_frame().await.unwrap() else {
        panic!("expected 200 WT response");
    };
    assert_eq!(resp.status, 200);

    let mut wt_uni = client.open_webtransport_uni(sid).await.unwrap();
    wt_uni.write(b"uni-piggyback-payload").await.unwrap();
    wt_uni.finish().unwrap();

    let mut wt_bidi = client.open_webtransport_bidi(sid).await.unwrap();
    wt_bidi.write(b"bidi-piggyback-payload").await.unwrap();
    wt_bidi.finish().unwrap();
    let mut ack = Vec::new();
    let mut buf = [0u8; 64];
    while let Some(n) = wt_bidi.read(&mut buf).await.unwrap() {
        ack.extend_from_slice(&buf[..n]);
    }
    assert_eq!(ack, b"bidi-ack");

    let mut got_drain = false;
    let mut got_close = None;
    while let Some(caps) = c_sess.recv_capsules().await.unwrap() {
        for cap in caps {
            match cap {
                marbhttp_h3::QuinnH3Capsule::DrainWebTransportSession => {
                    got_drain = true;
                }
                marbhttp_h3::QuinnH3Capsule::CloseWebTransportSession { error_code, message } => {
                    got_close = Some((error_code, message));
                }
                other => panic!("unexpected capsule {other:?}"),
            }
        }
    }
    assert!(got_drain);
    assert_eq!(got_close, Some((42, b"bye".to_vec())));

    srv_handle.await.unwrap();
    client.close(H3ErrorCode::NoError, b"done");
    join_driver(s_uni).await;
    join_driver(c_uni).await;
}
