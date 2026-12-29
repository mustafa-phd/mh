//! Deterministic in-memory `quiche` client + server loopback harness for `TokioQuicheTransport` tests.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use tokio_quiche::buf_factory::BufFactory;
use tokio_quiche::quic::QuicheConnection;
use tokio_quiche::quiche;

const TEST_CERT_PEM: &str = "\
-----BEGIN CERTIFICATE-----
MIIBgjCCASmgAwIBAgIUYaLh6RLDI4oRGSVIzhW9NM2V8PgwCgYIKoZIzj0EAwIw
FjEUMBIGA1UEAwwLZXhhbXBsZS5jb20wIBcNMjYxMjI2MDMxOTQyWhgPMjEyNjEy
MDIwMzE5NDJaMBYxFDASBgNVBAMMC2V4YW1wbGUuY29tMFkwEwYHKoZIzj0CAQYI
KoZIzj0DAQcDQgAEszb9UyjAvp18Jn005tOBaLXREtJoJ1xV8uJ6YyrEUYhXpXLq
x3yUYPSHBFTFMwOxDz9ICV/0rprET1/VYxQFtaNTMFEwHQYDVR0OBBYEFEbqGiHQ
My7dLQXvmmDY8mKKjf9WMB8GA1UdIwQYMBaAFEbqGiHQMy7dLQXvmmDY8mKKjf9W
MA8GA1UdEwEB/wQFMAMBAf8wCgYIKoZIzj0EAwIDRwAwRAIgQh4UYrRqL0nTW0dZ
j4kLX3Hgomn1hHsxPJCC4DpFgBkCIDo+ruCeC6ylYJFE8ZoX2KayyL48yWroY/65
jxx1eK6n
-----END CERTIFICATE-----
";

const TEST_KEY_PEM: &str = "\
-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQg6r7HVPuKgxlzkTQH
GBzoBrwFp3QT/y8ldnHhfKPLKMShRANCAASzNv1TKMC+nXwmfTTm04FotdES0mgn
XFXy4npjKsRRiFelcurHfJRg9IcEVMUzA7EPP0gJX/SumsRPX9VjFAW1
-----END PRIVATE KEY-----
";

pub struct TempPemGuard {
    pub cert: PathBuf,
    pub key: PathBuf,
}

impl TempPemGuard {
    pub fn new() -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir();
        let pid = std::process::id();
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let cert = dir.join(format!("marbhttp_h3_test_cert_{pid}_{seq}.pem"));
        let key = dir.join(format!("marbhttp_h3_test_key_{pid}_{seq}.pem"));
        std::fs::write(&cert, TEST_CERT_PEM).unwrap();
        std::fs::write(&key, TEST_KEY_PEM).unwrap();
        Self { cert, key }
    }
}

impl Drop for TempPemGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.cert);
        let _ = std::fs::remove_file(&self.key);
    }
}

pub fn make_client_config_with_alpn(alpn: &[&[u8]], enable_early_data: bool) -> quiche::Config {
    let mut cfg = quiche::Config::new(quiche::PROTOCOL_VERSION).unwrap();
    cfg.set_application_protos(alpn).unwrap();
    cfg.verify_peer(false);
    cfg.enable_dgram(true, 32, 32);
    cfg.set_initial_max_data(10_000_000);
    cfg.set_initial_max_stream_data_bidi_local(1_000_000);
    cfg.set_initial_max_stream_data_bidi_remote(1_000_000);
    cfg.set_initial_max_stream_data_uni(1_000_000);
    cfg.set_initial_max_streams_bidi(32);
    cfg.set_initial_max_streams_uni(32);
    if enable_early_data {
        cfg.enable_early_data();
    }
    cfg
}

pub fn make_client_config(enable_early_data: bool) -> quiche::Config {
    make_client_config_with_alpn(&[b"h3"], enable_early_data)
}

pub fn make_server_config_with_alpn_and_pem_paths(alpn: &[&[u8]], enable_early_data: bool) -> (quiche::Config, [PathBuf; 2]) {
    let pem = TempPemGuard::new();
    let paths = [pem.cert.clone(), pem.key.clone()];
    let mut cfg = make_client_config_with_alpn(alpn, enable_early_data);
    cfg.load_cert_chain_from_pem_file(&pem.cert.to_string_lossy()).unwrap();
    cfg.load_priv_key_from_pem_file(&pem.key.to_string_lossy()).unwrap();
    drop(pem);
    (cfg, paths)
}

pub fn make_server_config_with_alpn(alpn: &[&[u8]], enable_early_data: bool) -> quiche::Config {
    make_server_config_with_alpn_and_pem_paths(alpn, enable_early_data).0
}

pub fn make_server_config(enable_early_data: bool) -> quiche::Config {
    make_server_config_with_alpn(&[b"h3"], enable_early_data)
}

pub struct QuicheLoopback {
    pub client: QuicheConnection,
    pub server: QuicheConnection,
    client_addr: SocketAddr,
    server_addr: SocketAddr,
}

impl QuicheLoopback {
    pub fn with_configs(client_cfg: &mut quiche::Config, server_cfg: &mut quiche::Config, session: Option<&[u8]>) -> Self {
        let client_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 44330);
        let server_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 44331);
        let c_scid = quiche::ConnectionId::from_ref(&[0x11; 8]);
        let s_scid = quiche::ConnectionId::from_ref(&[0x22; 8]);
        let mut client = quiche::connect_with_buffer_factory::<BufFactory>(Some("example.com"), &c_scid, client_addr, server_addr, client_cfg).unwrap();
        if let Some(sess) = session {
            client.set_session(sess).unwrap();
        }
        let server = quiche::accept_with_buf_factory::<BufFactory>(&s_scid, None, server_addr, client_addr, server_cfg).unwrap();
        Self { client, server, client_addr, server_addr }
    }

    pub fn new_with_pem_paths(enable_early_data: bool) -> (Self, [PathBuf; 2]) {
        let mut ccfg = make_client_config(enable_early_data);
        let (mut scfg, paths) = make_server_config_with_alpn_and_pem_paths(&[b"h3"], enable_early_data);
        (Self::with_configs(&mut ccfg, &mut scfg, None), paths)
    }

    pub fn new(enable_early_data: bool) -> Self {
        Self::new_with_pem_paths(enable_early_data).0
    }

    /// Pumps packets in one direction from `src` to `dst`, returning the number of packets delivered.
    pub fn pump_c2s(&mut self) -> usize {
        Self::pump(&mut self.client, &mut self.server, self.client_addr, self.server_addr)
    }

    pub fn pump_s2c(&mut self) -> usize {
        Self::pump(&mut self.server, &mut self.client, self.server_addr, self.client_addr)
    }

    fn pump(src: &mut QuicheConnection, dst: &mut QuicheConnection, from: SocketAddr, to: SocketAddr) -> usize {
        let mut buf = [0u8; 1350];
        let mut count = 0;
        for _ in 0..64 {
            match src.send(&mut buf) {
                Ok((len, _)) => {
                    let info = quiche::RecvInfo { from, to };
                    let _ = dst.recv(&mut buf[..len], info);
                    count += 1;
                }
                Err(quiche::Error::Done) => break,
                Err(_) => break,
            }
        }
        count
    }

    /// Exchanges packets in both directions until neither peer has packets left to send.
    pub fn exchange(&mut self) {
        for _ in 0..32 {
            let n1 = self.pump_c2s();
            let n2 = self.pump_s2c();
            if n1 == 0 && n2 == 0 {
                break;
            }
        }
    }

    /// Drives the TLS 1.3 handshake to completion on both peers.
    pub fn handshake(&mut self) {
        self.exchange();
        assert!(self.client.is_established(), "client handshake did not complete");
        assert!(self.server.is_established(), "server handshake did not complete");
    }
}
