//! Zero-dependency QUIC transport integration trait (`QuicTransport`) and driver
//! for plugging `marbhttp-h3` into `tokio-quiche`, `quiche`, or custom QUIC stacks.
//!
//! # Integrating with `tokio-quiche`
//! In an online environment with BoringSSL build prerequisites (`cmake`, `clang`, `perl`, `go`),
//! implement [`QuicTransport`] for your `tokio-quiche` connection/stream wrapper:
//! - Map incoming QUIC stream reads to [`TransportEvent::UniStreamData`] / [`TransportEvent::BidiStreamData`].
//! - Map QUIC `STREAM` FIN notifications to `fin: true` or [`TransportEvent::UniStreamClosed`].
//! - Forward `send_uni_stream` / `send_bidi_stream` / `close_connection` calls directly to the
//!   underlying `quiche::Connection` or `tokio_quiche` stream handles.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use crate::conn::{H3Connection, H3Event};
use crate::error::{H3Error, H3ErrorCode};
use crate::frame::UniStreamType;

/// Stream-level transport event delivered from a QUIC implementation into [`H3TransportDriver`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TransportEvent<'a> {
    /// Bytes received on a peer-initiated unidirectional stream (`stream_id % 4 == 2`).
    UniStreamData {
        /// QUIC unidirectional stream ID.
        stream_id: u64,
        /// Payload bytes read from the QUIC stream.
        data: &'a [u8],
        /// Whether the stream reached `FIN`.
        fin: bool,
    },
    /// Peer-initiated unidirectional stream was closed or reset.
    UniStreamClosed {
        /// QUIC unidirectional stream ID.
        stream_id: u64,
    },
    /// Bytes received on a peer-initiated bidirectional request stream (`stream_id % 4 == 0`).
    BidiStreamData {
        /// QUIC bidirectional stream ID.
        stream_id: u64,
        /// Payload bytes read from the QUIC stream.
        data: &'a [u8],
        /// Whether the stream reached `FIN`.
        fin: bool,
    },
}

/// Zero-dependency abstraction over a QUIC transport (e.g. `tokio-quiche`, `quiche`, or in-memory mock).
pub trait QuicTransport {
    /// Transport-specific I/O error type.
    type Error;

    /// Writes `data` to a local unidirectional QUIC stream (e.g. Control or QPACK Decoder stream).
    fn send_uni_stream(&mut self, stream_id: u64, data: &[u8]) -> Result<usize, Self::Error>;

    /// Writes `data` to a bidirectional QUIC stream, optionally setting `FIN`.
    fn send_bidi_stream(&mut self, stream_id: u64, data: &[u8], fin: bool) -> Result<usize, Self::Error>;

    /// Closes the QUIC connection with an HTTP/3 application error code and reason phrase.
    fn close_connection(&mut self, error_code: H3ErrorCode, reason: &[u8]) -> Result<(), Self::Error>;
}

/// High-level driver that routes [`TransportEvent`]s from any [`QuicTransport`] into an [`H3Connection`].
#[derive(Clone, Debug)]
pub struct H3TransportDriver {
    conn: H3Connection,
    uni_types: BTreeMap<u64, UniStreamType>,
    local_qpack_decoder_stream_id: Option<u64>,
}

impl H3TransportDriver {
    /// Wraps an [`H3Connection`] in a transport driver.
    pub fn new(conn: H3Connection) -> Self {
        Self { conn, uni_types: BTreeMap::new(), local_qpack_decoder_stream_id: None }
    }

    /// Sets the local QPACK decoder unidirectional stream ID used to flush `SectionAck` instructions.
    #[inline]
    pub fn set_local_qpack_decoder_stream(&mut self, stream_id: u64) {
        self.local_qpack_decoder_stream_id = Some(stream_id);
    }

    /// Returns a shared reference to the underlying [`H3Connection`].
    #[inline]
    pub const fn connection(&self) -> &H3Connection {
        &self.conn
    }

    /// Returns a mutable reference to the underlying [`H3Connection`].
    #[inline]
    pub fn connection_mut(&mut self) -> &mut H3Connection {
        &mut self.conn
    }

    /// Processes a [`TransportEvent`], invoking `on_event` for every decoded [`H3Event`]
    /// and flushing any generated QPACK decoder instructions to `transport`.
    pub fn process_event<T, F>(&mut self, transport: &mut T, event: TransportEvent<'_>, mut on_event: F) -> Result<(), H3Error>
    where
        T: QuicTransport,
        F: FnMut(H3Event<'_>, &H3Connection),
    {
        match event {
            TransportEvent::UniStreamClosed { stream_id } => {
                self.conn.close_uni_stream(stream_id)?;
                self.uni_types.remove(&stream_id);
                Ok(())
            }
            TransportEvent::UniStreamData { stream_id, data, fin } => {
                let mut pos = 0;
                let stream_type = if let Some(&ty) = self.uni_types.get(&stream_id) {
                    ty
                } else {
                    let (ty, n) = self.conn.open_uni_stream(stream_id, data)?;
                    self.uni_types.insert(stream_id, ty);
                    pos += n;
                    ty
                };

                let rem = &data[pos..];
                match stream_type {
                    UniStreamType::Control => {
                        let mut offset = 0;
                        while offset < rem.len() {
                            let (ev, n) = self.conn.feed_control_frame(&rem[offset..])?;
                            on_event(ev, &self.conn);
                            offset += n;
                        }
                    }
                    UniStreamType::QpackEncoder => {
                        let _ = self.conn.feed_qpack_encoder_stream(rem)?;
                    }
                    UniStreamType::QpackDecoder => {
                        let _ = self.conn.feed_qpack_decoder_stream(rem)?;
                    }
                    UniStreamType::Push | UniStreamType::Unknown(_) => {}
                }

                if fin {
                    self.conn.close_uni_stream(stream_id)?;
                    self.uni_types.remove(&stream_id);
                }
                Ok(())
            }
            TransportEvent::BidiStreamData { stream_id, data, fin } => {
                let mut offset = 0;
                while offset < data.len() {
                    let (ev, n) = self.conn.feed_request_frame(stream_id, &data[offset..], fin)?;
                    on_event(ev, &self.conn);
                    offset += n;
                }
                if data.is_empty() && fin {
                    self.conn.finish_request_stream(stream_id)?;
                }
                let ack_bytes: Vec<u8> = self.conn.take_decoder_stream_bytes();
                if !ack_bytes.is_empty() {
                    if let Some(dec_stream_id) = self.local_qpack_decoder_stream_id {
                        let _ = transport.send_uni_stream(dec_stream_id, &ack_bytes);
                    }
                }
                Ok(())
            }
        }
    }
}
