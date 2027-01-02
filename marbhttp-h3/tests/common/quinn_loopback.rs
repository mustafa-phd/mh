//! Async Quinn + `QuinnH3Connection` loopback harness for `quinn` integration tests.

use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use marbhttp_h3::webtransport::{webtransport_request_headers, webtransport_response_headers};
use marbhttp_h3::{H3Config, H3ErrorCode, QuinnH3BidiStream, QuinnH3Connection, QuinnH3Error, QuinnH3StreamFrame};
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use quinn::rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use quinn::rustls::crypto::{CryptoProvider, GetRandomFailed, KeyProvider, SecureRandom, WebPkiSupportedAlgorithms};
use quinn::rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use quinn::rustls::sign::SigningKey;
use quinn::rustls::{DigitallySignedStruct, Error as RustlsError, SignatureScheme};
use quinn::{ClientConfig, Endpoint, ServerConfig, TransportConfig};

use crate::test_cert::{TEST_CERT_B64, TEST_KEY_B64};

fn decode_b64(input: &str) -> Vec<u8> {
    let clean: Vec<u8> = input.bytes().filter(|b| !matches!(b, b'\n' | b'\r' | b' ')).collect();
    let mut out = vec![0u8; clean.len() * 3 / 4];
    let (n, bad) = marbhttp_header_secure::base64::decode_standard_ct(&clean, &mut out).expect("valid base64");
    assert_eq!(bad, 0, "invalid base64 byte");
    out.truncate(n);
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

pub async fn make_quinn_pair(alpn: &[u8], enable_datagrams: bool) -> (Endpoint, Endpoint, quinn::Connection, quinn::Connection) {
    let mut transport = TransportConfig::default();
    if enable_datagrams {
        transport.datagram_receive_buffer_size(Some(65_536));
        transport.datagram_send_buffer_size(65_536);
    }
    let transport = Arc::new(transport);
    make_quinn_pair_with_transport(alpn, Arc::clone(&transport), transport).await
}

pub async fn make_quinn_pair_with_transport(alpn: &[u8], server_transport: Arc<TransportConfig>, client_transport: Arc<TransportConfig>) -> (Endpoint, Endpoint, quinn::Connection, quinn::Connection) {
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

    let mut server_cfg = ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(tls_server).unwrap()));
    server_cfg.transport_config(server_transport);

    let mut tls_client = quinn::rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&quinn::rustls::version::TLS13])
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(PinnedCertVerifier { expected: cert_der }))
        .with_no_client_auth();
    tls_client.alpn_protocols = vec![alpn.to_vec()];

    let mut client_cfg = ClientConfig::new(Arc::new(QuicClientConfig::try_from(tls_client).unwrap()));
    client_cfg.transport_config(client_transport);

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

pub async fn make_quinn_0rtt_endpoints(alpn: &[u8], server_accepts_0rtt: bool) -> (Endpoint, Endpoint, SocketAddr) {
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
    tls_server.max_early_data_size = if server_accepts_0rtt { u32::MAX } else { 0 };
    let server_cfg = ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(tls_server).unwrap()));

    let mut tls_client = quinn::rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&quinn::rustls::version::TLS13])
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(PinnedCertVerifier { expected: cert_der }))
        .with_no_client_auth();
    tls_client.alpn_protocols = vec![alpn.to_vec()];
    tls_client.enable_early_data = true;
    let client_cfg = ClientConfig::new(Arc::new(QuicClientConfig::try_from(tls_client).unwrap()));

    let bind_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    let server_ep = Endpoint::server(server_cfg, bind_addr).unwrap();
    let server_addr = server_ep.local_addr().unwrap();
    let mut client_ep = Endpoint::client(bind_addr).unwrap();
    client_ep.set_default_client_config(client_cfg);
    (client_ep, server_ep, server_addr)
}

pub async fn join_driver(handle: tokio::task::JoinHandle<Result<(), QuinnH3Error>>) {
    let joined = tokio::time::timeout(Duration::from_secs(2), handle).await.expect("driver task timed out").expect("driver task panicked");
    assert!(joined.is_ok(), "driver task exited with unexpected error: {joined:?}");
}

pub fn spawn_uni(conn: &QuinnH3Connection) -> tokio::task::JoinHandle<Result<(), QuinnH3Error>> {
    let c = conn.clone();
    tokio::spawn(async move { c.drive_uni_streams().await })
}

pub async fn wait_peer_settings(conns: &[&QuinnH3Connection]) {
    tokio::time::timeout(Duration::from_secs(3), async {
        while !conns.iter().all(|c| c.peer_settings_received()) {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
}

pub struct QuinnH3Pair {
    _client_ep: Endpoint,
    _server_ep: Endpoint,
    pub client: QuinnH3Connection,
    pub server: QuinnH3Connection,
    pub c_uni: tokio::task::JoinHandle<Result<(), QuinnH3Error>>,
    pub s_uni: tokio::task::JoinHandle<Result<(), QuinnH3Error>>,
}

impl QuinnH3Pair {
    pub async fn established(client_cfg: H3Config, server_cfg: H3Config, enable_datagrams: bool) -> Self {
        let (client_ep, server_ep, c_raw, s_raw) = make_quinn_pair(b"h3", enable_datagrams).await;
        let client = QuinnH3Connection::new_client(c_raw, client_cfg).unwrap();
        let server = QuinnH3Connection::new_server(s_raw, server_cfg).unwrap();
        client.open_control_streams().await.unwrap();
        server.open_control_streams().await.unwrap();
        let c_uni = spawn_uni(&client);
        let s_uni = spawn_uni(&server);
        wait_peer_settings(&[&client, &server]).await;
        Self { _client_ep: client_ep, _server_ep: server_ep, client, server, c_uni, s_uni }
    }

    pub async fn close_and_join(self) {
        self.client.close(H3ErrorCode::NoError, b"done");
        join_driver(self.c_uni).await;
        join_driver(self.s_uni).await;
    }
}

pub fn wt_async_cfg(max_data: u64, max_uni: u64, max_bidi: u64) -> H3Config {
    H3Config::new()
        .with_enable_connect_protocol(true)
        .with_enable_h3_datagram(true)
        .with_enable_webtransport(true)
        .with_webtransport_max_sessions(4)
        .with_wt_enabled(true)
        .with_wt_initial_max_data(max_data)
        .with_wt_initial_max_streams_uni(max_uni)
        .with_wt_initial_max_streams_bidi(max_bidi)
}

pub async fn open_wt_session(client: &QuinnH3Connection, authority: &[u8], path: &[u8]) -> (QuinnH3BidiStream, u64) {
    let mut sess = client.open_request_stream().await.unwrap();
    let sid = sess.stream_id();
    sess.send_request(&webtransport_request_headers(authority, path), false).await.unwrap();
    match sess.recv_frame().await.unwrap().unwrap() {
        QuinnH3StreamFrame::ResponseHeaders(r) => assert_eq!(r.status, 200),
        other => panic!("expected 200 WT response, got {other:?}"),
    }
    (sess, sid)
}

pub async fn accept_wt_session(server: &QuinnH3Connection) -> (QuinnH3BidiStream, u64) {
    let mut sess = server.accept_request_stream().await.unwrap();
    let sid = sess.stream_id();
    match sess.recv_frame().await.unwrap().unwrap() {
        QuinnH3StreamFrame::RequestHeaders(r) => assert_eq!(r.protocol(), Some(b"webtransport".as_slice())),
        other => panic!("expected WT CONNECT request, got {other:?}"),
    }
    sess.send_response(&webtransport_response_headers(), false).await.unwrap();
    (sess, sid)
}
