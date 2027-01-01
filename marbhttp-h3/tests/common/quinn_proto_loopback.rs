//! In-memory `quinn-proto` loopback harness (`NoopCrypto`, `NoopSession`, `QuinnPair`) for sans-I/O H3 transport tests.

use std::any::Any;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::BytesMut;
use marbhttp_h3::{H3Config, H3Connection, H3Error, H3Event, H3TransportDriver, QuinnProtoTransport};
use quinn_proto::{
    crypto::{self, AeadKey, CryptoError, ExportKeyingMaterialError, HandshakeTokenKey, HeaderKey, HmacKey, KeyPair, Keys, PacketKey, Session, UnsupportedVersion},
    transport_parameters::TransportParameters,
    ClientConfig, Connection, ConnectionId, Dir, Endpoint, EndpointConfig, ServerConfig, Side, TransportConfig, TransportError, TransportErrorCode,
};

#[derive(Clone)]
pub struct NoopCrypto {
    pub alpn: Option<Vec<u8>>,
    pub enable_0rtt: bool,
    pub fail_server_hs_transport: bool,
    pub use_rustls_handshake_data: bool,
}

impl Default for NoopCrypto {
    fn default() -> Self {
        Self { alpn: Some(b"h3".to_vec()), enable_0rtt: false, fail_server_hs_transport: false, use_rustls_handshake_data: false }
    }
}

impl HeaderKey for NoopCrypto {
    fn decrypt(&self, _: usize, _: &mut [u8]) {}
    fn encrypt(&self, _: usize, _: &mut [u8]) {}
    fn sample_size(&self) -> usize {
        16
    }
}

impl PacketKey for NoopCrypto {
    fn encrypt(&self, _: u64, _: &mut [u8], _: usize) {}
    fn decrypt(&self, _: u64, _: &[u8], payload: &mut BytesMut) -> Result<(), CryptoError> {
        let n = payload.len().checked_sub(16).ok_or(CryptoError)?;
        payload.truncate(n);
        Ok(())
    }
    fn tag_len(&self) -> usize {
        16
    }
    fn confidentiality_limit(&self) -> u64 {
        u64::MAX
    }
    fn integrity_limit(&self) -> u64 {
        u64::MAX
    }
}

fn noop_keys() -> Keys {
    Keys { header: KeyPair { local: Box::new(NoopCrypto::default()), remote: Box::new(NoopCrypto::default()) }, packet: KeyPair { local: Box::new(NoopCrypto::default()), remote: Box::new(NoopCrypto::default()) } }
}

impl HmacKey for NoopCrypto {
    fn sign(&self, _: &[u8], out: &mut [u8]) {
        out.fill(0x5a);
    }
    fn signature_len(&self) -> usize {
        16
    }
    fn verify(&self, _: &[u8], sig: &[u8]) -> Result<(), CryptoError> {
        if sig.len() == 16 && sig.iter().all(|&b| b == 0x5a) {
            Ok(())
        } else {
            Err(CryptoError)
        }
    }
}

impl AeadKey for NoopCrypto {
    fn seal(&self, _: &mut Vec<u8>, _: &[u8]) -> Result<(), CryptoError> {
        Ok(())
    }
    fn open<'a>(&self, data: &'a mut [u8], _: &[u8]) -> Result<&'a mut [u8], CryptoError> {
        Ok(data)
    }
}

impl HandshakeTokenKey for NoopCrypto {
    fn aead_from_hkdf(&self, _: &[u8]) -> Box<dyn AeadKey> {
        Box::new(NoopCrypto::default())
    }
}

struct NoopSession {
    side: Side,
    local_params: Vec<u8>,
    rx_buf: Vec<u8>,
    peer_params: Option<TransportParameters>,
    early_params: Option<TransportParameters>,
    phase: u8,
    got_peer_hs: bool,
    done: bool,
    alpn: Option<Vec<u8>>,
    enable_0rtt: bool,
    fail_server_hs_transport: bool,
    use_rustls_handshake_data: bool,
}

impl NoopSession {
    fn new(side: Side, params: &TransportParameters, cfg: &NoopCrypto) -> Self {
        let mut raw = Vec::new();
        params.write(&mut raw);
        let mut local_params = Vec::with_capacity(2 + raw.len());
        local_params.extend_from_slice(&(raw.len() as u16).to_be_bytes());
        local_params.extend_from_slice(&raw);
        let early_params = (cfg.enable_0rtt && side == Side::Client).then_some(*params);
        Self {
            side,
            local_params,
            rx_buf: Vec::new(),
            peer_params: None,
            early_params,
            phase: 0,
            got_peer_hs: false,
            done: false,
            alpn: cfg.alpn.clone(),
            enable_0rtt: cfg.enable_0rtt,
            fail_server_hs_transport: cfg.fail_server_hs_transport,
            use_rustls_handshake_data: cfg.use_rustls_handshake_data,
        }
    }
}

impl Session for NoopSession {
    fn initial_keys(&self, _: &ConnectionId, _: Side) -> Keys {
        noop_keys()
    }
    fn handshake_data(&self) -> Option<Box<dyn Any>> {
        self.peer_params.as_ref().map(|_| {
            #[cfg(feature = "quinn-proto-ring")]
            if self.use_rustls_handshake_data {
                return Box::new(quinn_proto::crypto::rustls::HandshakeData { protocol: self.alpn.clone(), server_name: None }) as Box<dyn Any>;
            }
            let _ = self.use_rustls_handshake_data;
            Box::new(self.alpn.clone()) as Box<dyn Any>
        })
    }
    fn peer_identity(&self) -> Option<Box<dyn Any>> {
        None
    }
    fn early_crypto(&self) -> Option<(Box<dyn HeaderKey>, Box<dyn PacketKey>)> {
        self.enable_0rtt.then(|| (Box::new(NoopCrypto::default()) as Box<dyn HeaderKey>, Box::new(NoopCrypto::default()) as Box<dyn PacketKey>))
    }
    fn early_data_accepted(&self) -> Option<bool> {
        self.enable_0rtt.then_some(true)
    }
    fn is_handshaking(&self) -> bool {
        !self.done
    }
    fn read_handshake(&mut self, buf: &[u8]) -> Result<bool, TransportError> {
        self.rx_buf.extend_from_slice(buf);
        let mut newly_ready = false;
        if self.peer_params.is_none() && self.rx_buf.len() >= 2 {
            let len = u16::from_be_bytes([self.rx_buf[0], self.rx_buf[1]]) as usize;
            if self.rx_buf.len() >= 2 + len {
                if self.side == Side::Server && self.fail_server_hs_transport {
                    return Err(TransportError { code: TransportErrorCode::PROTOCOL_VIOLATION, frame: None, reason: "injected transport error".into() });
                }
                let mut slice = &self.rx_buf[2..2 + len];
                let tp = TransportParameters::read(self.side, &mut slice).map_err(|_| TransportError { code: TransportErrorCode::TRANSPORT_PARAMETER_ERROR, frame: None, reason: "bad params".into() })?;
                self.rx_buf.drain(..2 + len);
                self.peer_params = Some(tp);
                self.got_peer_hs = true;
                newly_ready = true;
            }
        }
        if self.peer_params.is_some() && !self.rx_buf.is_empty() {
            self.rx_buf.clear();
            self.done = true;
        }
        Ok(newly_ready)
    }
    fn transport_parameters(&self) -> Result<Option<TransportParameters>, TransportError> {
        Ok(self.peer_params.or(self.early_params))
    }
    fn write_handshake(&mut self, buf: &mut Vec<u8>) -> Option<Keys> {
        match (self.side, self.phase) {
            (Side::Client, 0) => {
                buf.extend_from_slice(&self.local_params);
                self.phase = 1;
                None
            }
            (Side::Client, 1) if self.got_peer_hs => {
                self.phase = 2;
                Some(noop_keys())
            }
            (Side::Client, 2) if self.done => {
                buf.push(0x01);
                self.phase = 3;
                Some(noop_keys())
            }
            (Side::Server, 0) if self.got_peer_hs => {
                buf.extend_from_slice(&self.local_params);
                self.phase = 1;
                Some(noop_keys())
            }
            (Side::Server, 1) => {
                buf.push(0x02);
                self.phase = 2;
                Some(noop_keys())
            }
            _ => None,
        }
    }
    fn next_1rtt_keys(&mut self) -> Option<KeyPair<Box<dyn PacketKey>>> {
        Some(KeyPair { local: Box::new(NoopCrypto::default()), remote: Box::new(NoopCrypto::default()) })
    }
    fn is_valid_retry(&self, _: &ConnectionId, _: &[u8], _: &[u8]) -> bool {
        true
    }
    fn export_keying_material(&self, out: &mut [u8], _: &[u8], _: &[u8]) -> Result<(), ExportKeyingMaterialError> {
        out.fill(0);
        Ok(())
    }
}

impl crypto::ClientConfig for NoopCrypto {
    fn start_session(self: Arc<Self>, _: u32, _: &str, params: &TransportParameters) -> Result<Box<dyn Session>, quinn_proto::ConnectError> {
        Ok(Box::new(NoopSession::new(Side::Client, params, &self)))
    }
}

impl crypto::ServerConfig for NoopCrypto {
    fn initial_keys(&self, _: u32, _: &ConnectionId) -> Result<Keys, UnsupportedVersion> {
        Ok(noop_keys())
    }
    fn retry_tag(&self, _: u32, _: &ConnectionId, _: &[u8]) -> [u8; 16] {
        [0; 16]
    }
    fn start_session(self: Arc<Self>, _: u32, params: &TransportParameters) -> Box<dyn Session> {
        Box::new(NoopSession::new(Side::Server, params, &self))
    }
}

fn pump_dir(now: Instant, src: &mut Connection, src_addr: SocketAddr, dst_ep: &mut Endpoint, buf: &mut Vec<u8>, mut on_ev: impl FnMut(&mut Endpoint, quinn_proto::DatagramEvent)) -> bool {
    let mut moved = false;
    loop {
        buf.clear();
        let Some(t) = src.poll_transmit(now, 1, buf) else { break };
        moved = true;
        if let Some(ev) = dst_ep.handle(now, src_addr, None, t.ecn, BytesMut::from(&buf[..t.size]).split(), &mut Vec::new()) {
            on_ev(dst_ep, ev);
        }
    }
    moved
}

fn pump_quinn_pair(now: &mut Instant, c_ep: &mut Endpoint, c_conn: &mut Connection, s_ep: &mut Endpoint, s_conn: &mut Option<Connection>, c_addr: SocketAddr, s_addr: SocketAddr) {
    let (mut buf, mut resp_buf) = (Vec::with_capacity(2048), Vec::with_capacity(2048));
    for _ in 0..16 {
        *now += Duration::from_millis(1);
        let mut accept_resps = Vec::new();
        let mut moved = pump_dir(*now, c_conn, c_addr, s_ep, &mut buf, |ep, ev| match ev {
            quinn_proto::DatagramEvent::NewConnection(inc) => {
                resp_buf.clear();
                match ep.accept(inc, *now, &mut resp_buf, None) {
                    Ok((_, conn)) => *s_conn = Some(conn),
                    Err(ae) => {
                        if let Some(t) = ae.response {
                            accept_resps.push((t.ecn, BytesMut::from(&resp_buf[..t.size])));
                        }
                    }
                }
            }
            quinn_proto::DatagramEvent::ConnectionEvent(_, ce) => {
                if let Some(sc) = s_conn.as_mut() {
                    sc.handle_event(ce);
                }
            }
            quinn_proto::DatagramEvent::Response(_) => {}
        });
        for (ecn, pkt) in accept_resps {
            moved = true;
            if let Some(quinn_proto::DatagramEvent::ConnectionEvent(_, ce)) = c_ep.handle(*now, s_addr, None, ecn, pkt, &mut Vec::new()) {
                c_conn.handle_event(ce);
            }
        }
        if let Some(sc) = s_conn.as_mut() {
            moved |= pump_dir(*now, sc, s_addr, c_ep, &mut buf, |_, ev| {
                if let quinn_proto::DatagramEvent::ConnectionEvent(_, ce) = ev {
                    c_conn.handle_event(ce);
                }
            });
        }
        if !moved {
            break;
        }
    }
}

pub struct QuinnPair {
    pub now: Instant,
    pub c_ep: Endpoint,
    pub c_conn: Connection,
    pub s_ep: Endpoint,
    pub s_conn: Option<Connection>,
    pub c_addr: SocketAddr,
    pub s_addr: SocketAddr,
}

impl QuinnPair {
    pub fn new(c_crypto: NoopCrypto, s_crypto: NoopCrypto) -> Self {
        let (now, c_addr, s_addr) = (Instant::now(), SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 41001), SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 41002));
        let mut transport_cfg = TransportConfig::default();
        transport_cfg.datagram_receive_buffer_size(Some(65_536)).datagram_send_buffer_size(65_536);
        let transport_cfg = Arc::new(transport_cfg);
        let (mut c_cfg, mut s_cfg) = (ClientConfig::new(Arc::new(c_crypto)), ServerConfig::new(Arc::new(s_crypto), Arc::new(NoopCrypto::default())));
        c_cfg.transport_config(transport_cfg.clone());
        s_cfg.transport_config(transport_cfg);
        let (mut c_ep, s_ep) = (
            Endpoint::new(Arc::new(EndpointConfig::new(Arc::new(NoopCrypto::default()))), None, false, None),
            Endpoint::new(Arc::new(EndpointConfig::new(Arc::new(NoopCrypto::default()))), Some(Arc::new(s_cfg)), false, None),
        );
        let (_, c_conn) = c_ep.connect(now, c_cfg, s_addr, "localhost").unwrap();
        Self { now, c_ep, c_conn, s_ep, s_conn: None, c_addr, s_addr }
    }

    pub fn pump(&mut self) {
        pump_quinn_pair(&mut self.now, &mut self.c_ep, &mut self.c_conn, &mut self.s_ep, &mut self.s_conn, self.c_addr, self.s_addr);
    }

    pub fn c_tr(&mut self) -> QuinnProtoTransport<'_> {
        QuinnProtoTransport::new(&mut self.c_conn, self.now)
    }

    pub fn s_tr(&mut self) -> QuinnProtoTransport<'_> {
        QuinnProtoTransport::new(self.s_conn.as_mut().expect("server accepted"), self.now)
    }

    pub fn established(cfg: H3Config) -> (Self, H3TransportDriver, H3TransportDriver) {
        let mut p = Self::new(NoopCrypto::default(), NoopCrypto::default());
        p.pump();
        let (mut cdrv, mut sdrv) = (H3TransportDriver::new(H3Connection::new_client(cfg)), H3TransportDriver::new(H3Connection::new(cfg)));
        p.s_tr().sync_lifecycle(&mut sdrv).unwrap();
        p.c_tr().sync_lifecycle(&mut cdrv).unwrap();
        (p, cdrv, sdrv)
    }

    pub fn send_req(&mut self, cdrv: &mut H3TransportDriver, hdrs: &[(&[u8], &[u8])], body: Option<&[u8]>, fin: bool) -> u64 {
        let mut ctr = self.c_tr();
        let sid = ctr.open_stream(Dir::Bi).unwrap();
        cdrv.send_request(&mut ctr, sid, hdrs, body, fin).unwrap();
        sid
    }

    pub fn poll_s(&mut self, sdrv: &mut H3TransportDriver, f: impl FnMut(H3Event<'_>, &H3Connection)) {
        self.s_tr().poll_events(sdrv, f).unwrap();
    }

    pub fn poll_c(&mut self, cdrv: &mut H3TransportDriver, f: impl FnMut(H3Event<'_>, &H3Connection)) {
        self.c_tr().poll_events(cdrv, f).unwrap();
    }

    pub fn pump_client_flight(&mut self) {
        let mut buf = Vec::with_capacity(2048);
        pump_dir(self.now, &mut self.c_conn, self.c_addr, &mut self.s_ep, &mut buf, |ep, ev| match ev {
            quinn_proto::DatagramEvent::NewConnection(inc) => self.s_conn = Some(ep.accept(inc, self.now, &mut Vec::new(), None).unwrap().1),
            quinn_proto::DatagramEvent::ConnectionEvent(_, ce) => {
                if let Some(sc) = self.s_conn.as_mut() {
                    sc.handle_event(ce);
                }
            }
            quinn_proto::DatagramEvent::Response(_) => {}
        });
    }

    pub fn assert_closed(drv: &H3TransportDriver, code: u64, is_app: bool) {
        let lc = drv.connection().lifecycle();
        assert_eq!((lc.is_closed(), lc.close_error_code(), lc.close_is_application()), (true, Some(code), Some(is_app)));
    }

    pub fn assert_bad_alpn(use_rustls_handshake_data: bool) {
        for bad_alpn in [Some(b"h2".to_vec()), None] {
            let crypto = NoopCrypto { alpn: bad_alpn, use_rustls_handshake_data, ..NoopCrypto::default() };
            let mut p = Self::new(crypto.clone(), crypto);
            p.pump();
            let (mut sdrv, mut cdrv) = (H3TransportDriver::new(H3Connection::new(H3Config::new())), H3TransportDriver::new(H3Connection::new_client(H3Config::new())));
            assert_eq!(p.s_tr().sync_lifecycle(&mut sdrv), Err(H3Error::InvalidAlpn));
            if !use_rustls_handshake_data {
                assert_eq!(p.c_tr().sync_lifecycle(&mut cdrv), Err(H3Error::InvalidAlpn));
            }
        }
    }
}
