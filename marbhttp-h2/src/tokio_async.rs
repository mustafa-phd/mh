//! Opt-in async Tokio transport driver for [`crate::H2Connection`] (enabled via the `tokio-async` feature).
//!
//! Provides ergonomic async framing, stream handles, flow-control window release, keepalive `PING` scheduling,
//! and graceful `GOAWAY` connection lifecycle management on top of any [`tokio::io::AsyncRead`] + [`tokio::io::AsyncWrite`] stream.

use crate::{ErrorCode, H2Config, H2Connection, H2Error, H2Event, H2Role, CLIENT_PREFACE};
use alloc::vec::Vec;
use core::{fmt, time::Duration};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Unified error returned by [`TokioH2Driver`] operations.
#[derive(Debug)]
pub enum TokioH2Error {
    /// Underlying async I/O transport error.
    Io(std::io::Error),
    /// Protocol or state-machine error from [`H2Connection`].
    H2(H2Error),
}

impl fmt::Display for TokioH2Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "H2 transport I/O error: {e}"),
            Self::H2(e) => write!(f, "H2 protocol error: {e}"),
        }
    }
}

impl std::error::Error for TokioH2Error {}

impl From<std::io::Error> for TokioH2Error {
    #[inline]
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

impl From<H2Error> for TokioH2Error {
    #[inline]
    fn from(e: H2Error) -> Self {
        Self::H2(e)
    }
}

/// Owned event emitted by [`TokioH2Driver::next_event`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TokioH2Event {
    /// Inbound request headers on `stream_id`.
    RequestHeaders {
        /// Stream identifier.
        stream_id: u32,
        /// Decoded `(name, value)` header pairs.
        headers: Vec<(Vec<u8>, Vec<u8>)>,
        /// Whether `END_STREAM` was set on the request headers.
        end_stream: bool,
    },
    /// Inbound response headers on `stream_id`.
    ResponseHeaders {
        /// Stream identifier.
        stream_id: u32,
        /// Decoded `(name, value)` header pairs.
        headers: Vec<(Vec<u8>, Vec<u8>)>,
        /// Whether `END_STREAM` was set on the response headers.
        end_stream: bool,
    },
    /// Inbound `DATA` payload bytes on `stream_id`.
    Data {
        /// Stream identifier.
        stream_id: u32,
        /// Payload bytes received.
        data: Vec<u8>,
        /// Whether `END_STREAM` was set on this `DATA` frame.
        end_stream: bool,
    },
    /// Peer reset `stream_id` with `error_code`.
    Reset {
        /// Stream identifier.
        stream_id: u32,
        /// Wire error code.
        error_code: ErrorCode,
    },
    /// Peer sent `GOAWAY`.
    GoAway {
        /// Highest peer-processed stream ID.
        last_stream_id: u32,
        /// Wire error code.
        error_code: ErrorCode,
    },
    /// Peer acknowledged a keepalive `PING`.
    PingAck([u8; 8]),
    /// Peer acknowledged our `SETTINGS` frame.
    SettingsAck,
}

/// Lightweight handle referencing an HTTP/2 stream managed by [`TokioH2Driver`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct TokioH2Stream {
    stream_id: u32,
}

impl TokioH2Stream {
    /// Creates a handle for an existing `stream_id`.
    #[inline]
    pub const fn new(stream_id: u32) -> Self {
        Self { stream_id }
    }

    /// Returns the HTTP/2 stream identifier.
    #[inline]
    pub const fn stream_id(self) -> u32 {
        self.stream_id
    }

    /// Sends up to the available flow-control window of `data` on this stream and flushes to the transport.
    pub async fn send_data<IO: AsyncRead + AsyncWrite + Unpin>(self, driver: &mut TokioH2Driver<IO>, data: &[u8], end_stream: bool) -> Result<usize, TokioH2Error> {
        driver.send_data(self.stream_id, data, end_stream).await
    }

    /// Releases `bytes` of receive flow-control capacity for this stream (and connection) and flushes.
    pub async fn release_capacity<IO: AsyncRead + AsyncWrite + Unpin>(self, driver: &mut TokioH2Driver<IO>, bytes: u32) -> Result<(), TokioH2Error> {
        driver.release_capacity(self.stream_id, bytes).await
    }

    /// Resets this stream with `error_code` and flushes.
    pub async fn reset<IO: AsyncRead + AsyncWrite + Unpin>(self, driver: &mut TokioH2Driver<IO>, error_code: ErrorCode) -> Result<(), TokioH2Error> {
        driver.reset_stream(self.stream_id, error_code).await
    }
}

/// Async Tokio transport driver wrapping [`H2Connection`] over any [`AsyncRead`] + [`AsyncWrite`] I/O stream.
pub struct TokioH2Driver<IO> {
    io: IO,
    conn: H2Connection,
    read_buf: Vec<u8>,
    read_pos: usize,
    write_buf: Vec<u8>,
    preface_done: bool,
    keepalive_interval: Option<Duration>,
    next_ping_seq: u64,
}

impl<IO: AsyncRead + AsyncWrite + Unpin> TokioH2Driver<IO> {
    /// Creates a new async HTTP/2 driver from `io` and `config`.
    pub fn new(io: IO, config: H2Config) -> Self {
        Self::from_conn(io, H2Connection::new(config))
    }

    /// Wraps an existing [`H2Connection`] and async I/O transport.
    pub fn from_conn(io: IO, conn: H2Connection) -> Self {
        let preface_done = conn.role() != H2Role::Server;
        Self { io, conn, read_buf: Vec::with_capacity(8192), read_pos: 0, write_buf: Vec::with_capacity(4096), preface_done, keepalive_interval: None, next_ping_seq: 1 }
    }

    /// Enables periodic keepalive `PING` emission when [`Self::next_event`] is idle for `interval`.
    #[inline]
    pub const fn with_keepalive(mut self, interval: Duration) -> Self {
        self.keepalive_interval = Some(interval);
        self
    }

    /// Returns a shared reference to the underlying [`H2Connection`].
    #[inline]
    pub const fn conn(&self) -> &H2Connection {
        &self.conn
    }

    /// Returns a mutable reference to the underlying [`H2Connection`].
    #[inline]
    pub fn conn_mut(&mut self) -> &mut H2Connection {
        &mut self.conn
    }

    /// Consumes the driver and returns the underlying `(io, conn)` pair.
    #[inline]
    pub fn into_inner(self) -> (IO, H2Connection) {
        (self.io, self.conn)
    }

    /// Writes the initial client preface (when in [`H2Role::Client`] role) and local `SETTINGS` frame, then flushes.
    pub async fn handshake(&mut self) -> Result<(), TokioH2Error> {
        if self.conn.role() == H2Role::Client {
            self.write_buf.extend_from_slice(CLIENT_PREFACE);
        }
        self.conn.send_local_settings(&mut self.write_buf)?;
        self.flush().await
    }

    /// Flushes all queued outbound HTTP/2 wire bytes to the underlying transport.
    pub async fn flush(&mut self) -> Result<(), TokioH2Error> {
        if !self.write_buf.is_empty() {
            self.io.write_all(&self.write_buf).await?;
            self.write_buf.clear();
            self.io.flush().await?;
        }
        Ok(())
    }

    /// Opens a new client request stream with `headers` and returns its [`TokioH2Stream`] handle.
    pub async fn open_stream(&mut self, headers: &[(&[u8], &[u8])], end_stream: bool) -> Result<TokioH2Stream, TokioH2Error> {
        let sid = self.conn.send_request(headers, end_stream, &mut self.write_buf)?;
        self.flush().await?;
        Ok(TokioH2Stream::new(sid))
    }

    /// Sends response `headers` on `stream_id` and flushes.
    pub async fn send_response(&mut self, stream_id: u32, headers: &[(&[u8], &[u8])], end_stream: bool) -> Result<(), TokioH2Error> {
        self.conn.send_response(stream_id, headers, end_stream, &mut self.write_buf)?;
        self.flush().await
    }

    /// Sends up to the available flow-control window of `data` on `stream_id` and flushes, returning payload bytes sent.
    pub async fn send_data(&mut self, stream_id: u32, data: &[u8], end_stream: bool) -> Result<usize, TokioH2Error> {
        let (sent, _) = self.conn.send_data_partial(stream_id, data, end_stream, &mut self.write_buf)?;
        self.flush().await?;
        Ok(sent)
    }

    /// Releases `bytes` of receive flow-control capacity for `stream_id` (emitting `WINDOW_UPDATE` frames as needed) and flushes.
    pub async fn release_capacity(&mut self, stream_id: u32, bytes: u32) -> Result<(), TokioH2Error> {
        self.conn.release_capacity(stream_id, bytes, &mut self.write_buf)?;
        self.flush().await
    }

    /// Sends an `RST_STREAM` frame for `stream_id` with `error_code` and flushes.
    pub async fn reset_stream(&mut self, stream_id: u32, error_code: ErrorCode) -> Result<(), TokioH2Error> {
        self.conn.send_rst_stream(stream_id, error_code, &mut self.write_buf)?;
        self.flush().await
    }

    /// Emits a keepalive `PING` frame and flushes, returning the 8-byte opaque payload.
    pub async fn send_keepalive_ping(&mut self) -> Result<[u8; 8], TokioH2Error> {
        let opaque = self.next_ping_seq.to_be_bytes();
        self.next_ping_seq = self.next_ping_seq.wrapping_add(1);
        self.conn.send_ping(opaque, false, &mut self.write_buf)?;
        self.flush().await?;
        Ok(opaque)
    }

    /// Initiates graceful shutdown by emitting a `GOAWAY` frame and flushing.
    pub async fn shutdown_graceful(&mut self, error_code: ErrorCode, debug_data: &[u8]) -> Result<(), TokioH2Error> {
        let last_sid = self.conn.last_remote_stream_id;
        self.conn.send_goaway(last_sid, error_code, debug_data, &mut self.write_buf)?;
        self.flush().await
    }

    /// Reads and processes incoming frames until the next high-level [`TokioH2Event`] is ready, or returns `Ok(None)` on clean EOF.
    ///
    /// Automatically flushes protocol replies (`SETTINGS ACK`, `PING ACK`) and emits keepalive `PING`s when configured.
    pub async fn next_event(&mut self) -> Result<Option<TokioH2Event>, TokioH2Error> {
        loop {
            if !self.preface_done {
                let avail = &self.read_buf[self.read_pos..];
                if avail.len() >= CLIENT_PREFACE.len() {
                    let used = self.conn.feed_preface(avail)?;
                    self.read_pos += used;
                    self.preface_done = true;
                    self.compact_read_buf();
                    continue;
                }
            } else if self.read_pos < self.read_buf.len() {
                match self.conn.feed_frame_into(&self.read_buf[self.read_pos..], &mut self.write_buf) {
                    Ok(outcome) => {
                        let out = self.convert_event(outcome.event);
                        self.read_pos += outcome.consumed;
                        self.compact_read_buf();
                        if !self.write_buf.is_empty() {
                            self.flush().await?;
                        }
                        if let Some(mapped) = out {
                            return Ok(Some(mapped));
                        }
                        continue;
                    }
                    Err(e) if e.error == H2Error::Incomplete => {}
                    Err(e) => {
                        if !self.write_buf.is_empty() {
                            let _ = self.flush().await;
                        }
                        return Err(TokioH2Error::H2(e.error));
                    }
                }
            }
            let mut tmp = [0u8; 4096];
            let n = match self.keepalive_interval {
                Some(interval) => match tokio::time::timeout(interval, self.io.read(&mut tmp)).await {
                    Ok(res) => res?,
                    Err(_) => {
                        self.send_keepalive_ping().await?;
                        continue;
                    }
                },
                None => self.io.read(&mut tmp).await?,
            };
            if n == 0 {
                return Ok(None);
            }
            self.read_buf.extend_from_slice(&tmp[..n]);
        }
    }

    fn compact_read_buf(&mut self) {
        if self.read_pos >= self.read_buf.len() {
            self.read_buf.clear();
            self.read_pos = 0;
        } else if self.read_pos >= 4096 {
            self.read_buf.drain(..self.read_pos);
            self.read_pos = 0;
        }
    }

    fn convert_event(&self, ev: H2Event<'_>) -> Option<TokioH2Event> {
        let scratch = self.conn.header_scratch();
        match ev {
            H2Event::RequestHeaders { stream_id, end_stream, .. } => {
                let headers = scratch.iter().map(|(k, v)| (k.to_vec(), v.to_vec())).collect();
                Some(TokioH2Event::RequestHeaders { stream_id, headers, end_stream })
            }
            H2Event::Response { stream_id, end_stream, .. } => {
                let headers = scratch.iter().map(|(k, v)| (k.to_vec(), v.to_vec())).collect();
                Some(TokioH2Event::ResponseHeaders { stream_id, headers, end_stream })
            }
            H2Event::Data { stream_id, data, end_stream } => Some(TokioH2Event::Data { stream_id, data: data.to_vec(), end_stream }),
            H2Event::RstStream { stream_id, error_code } => Some(TokioH2Event::Reset { stream_id, error_code }),
            H2Event::GoAway { last_stream_id, error_code, .. } => Some(TokioH2Event::GoAway { last_stream_id, error_code }),
            H2Event::Ping { opaque_data, ack: true } => Some(TokioH2Event::PingAck(opaque_data)),
            H2Event::Settings { ack: true } => Some(TokioH2Event::SettingsAck),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokio_h2_driver_request_response_flow_control_and_keepalive() {
        let rt = tokio::runtime::Builder::new_current_thread().enable_time().build().unwrap();
        rt.block_on(async {
            let (client_io, server_io) = tokio::io::duplex(16_384);
            let mut client = TokioH2Driver::new(client_io, H2Config::new().with_role(H2Role::Client)).with_keepalive(Duration::from_secs(30));
            let mut server = TokioH2Driver::new(server_io, H2Config::new());

            client.handshake().await.unwrap();
            server.handshake().await.unwrap();

            let stream = client.open_stream(&[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"example.com"), (b":path", b"/echo")], false).await.unwrap();
            let ping_opaque = client.send_keepalive_ping().await.unwrap();
            let sent = stream.send_data(&mut client, b"hello tokio h2", true).await.unwrap();
            assert_eq!(sent, 14);

            let mut got_req = false;
            let mut got_data = Vec::new();
            while !got_req || got_data.len() < 14 {
                match server.next_event().await.unwrap().unwrap() {
                    TokioH2Event::RequestHeaders { stream_id, headers, end_stream } => {
                        assert_eq!(stream_id, stream.stream_id());
                        assert!(!end_stream);
                        assert!(headers.iter().any(|(k, v)| k == b":path" && v == b"/echo"));
                        got_req = true;
                    }
                    TokioH2Event::Data { stream_id, data, end_stream } => {
                        assert_eq!(stream_id, stream.stream_id());
                        got_data.extend_from_slice(&data);
                        server.release_capacity(stream_id, data.len() as u32).await.unwrap();
                        if end_stream {
                            server.send_response(stream_id, &[(b":status", b"200")], true).await.unwrap();
                        }
                    }
                    _ => {}
                }
            }
            assert_eq!(got_data, b"hello tokio h2");

            let mut got_resp = false;
            let mut got_ping_ack = false;
            while !got_resp || !got_ping_ack {
                match client.next_event().await.unwrap().unwrap() {
                    TokioH2Event::ResponseHeaders { stream_id, end_stream, .. } => {
                        assert_eq!(stream_id, stream.stream_id());
                        assert!(end_stream);
                        got_resp = true;
                    }
                    TokioH2Event::PingAck(op) => {
                        assert_eq!(op, ping_opaque);
                        got_ping_ack = true;
                    }
                    _ => {}
                }
            }
            client.shutdown_graceful(ErrorCode::NoError, b"done").await.unwrap();
        });
    }
}
