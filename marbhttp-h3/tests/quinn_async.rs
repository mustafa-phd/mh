#![cfg(feature = "quinn")]

use marbhttp_h3::{encode_h3_settings, H3Config, H3Error, H3ErrorCode, H3Priority, H3Setting, H3SettingId, QuinnH3Connection, QuinnH3Error, QuinnH3StreamFrame, QuinnH3UniStream, UniStreamType};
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
    let _ = tokio::time::timeout(Duration::from_secs(2), c_uni).await;
    let _ = tokio::time::timeout(Duration::from_secs(2), s_uni).await;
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
    let _ = tokio::time::timeout(Duration::from_secs(2), c_uni).await;
    let _ = tokio::time::timeout(Duration::from_secs(2), s_uni).await;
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

    let _ = tokio::time::timeout(Duration::from_secs(2), c_uni).await;
    let _ = tokio::time::timeout(Duration::from_secs(2), s_uni).await;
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
    let _ = tokio::time::timeout(Duration::from_secs(2), s_uni).await;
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
    let _ = tokio::time::timeout(Duration::from_secs(2), s_uni).await;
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
    let _ = tokio::time::timeout(Duration::from_secs(2), s_uni).await;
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
    let _ = tokio::time::timeout(Duration::from_secs(2), c_uni).await;
    let _ = tokio::time::timeout(Duration::from_secs(2), s_uni).await;
}
