//! Opt-in async Tokio transport driver for [`crate::H2Connection`] (enabled via the `tokio-async` feature).
//!
//! Provides ergonomic async framing, stream handles, flow-control window release, keepalive `PING` scheduling,
//! and graceful `GOAWAY` connection lifecycle management on top of any [`tokio::io::AsyncRead`] + [`tokio::io::AsyncWrite`] stream.
//!
//! ```
//! use marbhttp_h2::{tokio_async::TokioH2Driver, H2Config, H2Role};
//! tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async {
//!     let (c_io, s_io) = tokio::io::duplex(4096);
//!     let (mut c, s) = (TokioH2Driver::new(c_io, H2Config::new().with_role(H2Role::Client)), TokioH2Driver::new(s_io, H2Config::new()));
//!     c.handshake().await.unwrap();
//!     assert_eq!(s.conn().role(), H2Role::Server);
//! });
//! ```

mod conn;
mod driver;
mod pool;
mod stream;

pub use conn::TokioH2Connection;
pub use driver::{TokioH2Driver, TokioH2Error, TokioH2Event, TokioH2Stream};
#[doc(hidden)]
pub use marbhttp_header_secure::pool::{coalesced_sni_compatible, parse_https_origin_host_port};
pub use pool::{TokioH2ClientPool, TokioH2PoolError};
pub use stream::{FlowControl, TokioH2ControlEvent, TokioH2ControlEvents, TokioH2FlowControl, TokioH2Handle, TokioH2PeerSettings, TokioH2RecvStream, TokioH2SendStream, TokioH2ServerAccept, TokioH2ServerRequest};

const MAX_POLL_ITERS: usize = 32;
const MAX_FRAMES_PER_POLL: usize = 64;
const MAX_READ_BYTES_PER_POLL: usize = 65_536;
const DEFAULT_CMD_QUEUE_CAP: usize = 64;
const DEFAULT_STREAM_RECV_QUEUE_CAP: usize = 32;
const DEFAULT_SERVER_ACCEPT_QUEUE_CAP: usize = 64;
const DEFAULT_CONTROL_EVENT_CAP: usize = 64;
const MAX_STREAM_PENDING_EVENTS: usize = 256;
const LIVENESS_ALIVE: u8 = 0;
const LIVENESS_DRAINING: u8 = 1;
const LIVENESS_DEAD: u8 = 2;
const PEER_FLAG_HAS_MCS: u8 = 1 << 0;
const PEER_FLAG_HAS_MHLS: u8 = 1 << 1;
const PEER_FLAG_CONNECT_PROTO: u8 = 1 << 2;
const PEER_FLAG_WT_NEGOTIATED: u8 = 1 << 3;
