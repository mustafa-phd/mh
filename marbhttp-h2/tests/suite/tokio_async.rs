use core::future::Future;
use core::pin::Pin;
use core::task::{Context, Poll};
use marbhttp_h2::tokio_async::{TokioH2Driver, TokioH2Error, TokioH2Event};
use marbhttp_h2::{encode_frame, ErrorCode, Frame, H2Config, H2Connection, H2Role, HpackEncoder};
use std::io;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};

const MAX_STREAM_ID: u32 = 0x7FFF_FFFF;

fn block_on<F: Future>(f: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(f)
}

struct TrickleWriter<IO> {
    inner: IO,
    max_chunk: usize,
    pending_after_first: bool,
    writes: usize,
}

impl<IO: AsyncRead + Unpin> AsyncRead for TrickleWriter<IO> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<IO: AsyncWrite + Unpin> AsyncWrite for TrickleWriter<IO> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        if self.pending_after_first && self.writes == 1 {
            self.pending_after_first = false;
            return Poll::Pending;
        }
        let n = buf.len().min(self.max_chunk);
        match Pin::new(&mut self.inner).poll_write(cx, &buf[..n]) {
            Poll::Ready(Ok(k)) => {
                self.writes += 1;
                Poll::Ready(Ok(k))
            }
            other => other,
        }
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[test]
fn tokio_driver_cancellation_safe_flush_and_trailers_roundtrip() {
    block_on(async {
        let (cli_io, srv_io) = tokio::io::duplex(4096);
        let cli_io = TrickleWriter { inner: cli_io, max_chunk: 7, pending_after_first: true, writes: 0 };
        let mut cli = TokioH2Driver::from_conn(cli_io, H2Connection::new_client(H2Config::new()));
        let mut srv = TokioH2Driver::new(srv_io, H2Config::new());

        // Cancel handshake mid-flush after the first 7-byte write using a zero-duration timeout, then resume flush cleanly.
        let _ = tokio::time::timeout(core::time::Duration::from_millis(5), cli.handshake()).await;
        cli.flush().await.unwrap();
        srv.handshake().await.unwrap();

        assert_eq!(srv.next_event().await.unwrap(), Some(TokioH2Event::Settings));
        srv.flush().await.unwrap();

        // Client sends POST + data + trailers.
        let stream = cli.open_stream(&[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"ex"), (b":path", b"/t")], false).await.unwrap();
        let sent = stream.send_data(&mut cli, b"hello", false).await.unwrap();
        assert_eq!(sent, 5);
        stream.send_trailers(&mut cli, &[(b"x-digest", b"ok")]).await.unwrap();

        let ev1 = srv.next_event().await.unwrap();
        assert!(matches!(ev1, Some(TokioH2Event::RequestHeaders { stream_id: 1, end_stream: false, .. })));
        let ev2 = srv.next_event().await.unwrap();
        assert_eq!(ev2, Some(TokioH2Event::Data { stream_id: 1, data: b"hello".to_vec(), end_stream: false }));
        let ev3 = srv.next_event().await.unwrap();
        assert_eq!(ev3, Some(TokioH2Event::Trailers { stream_id: 1, headers: vec![(b"x-digest".to_vec(), b"ok".to_vec())] }));
    });
}

#[test]
fn tokio_driver_advances_consumed_bytes_on_stream_error() {
    block_on(async {
        let mut enc = HpackEncoder::default();
        let mut bad_blk = Vec::new();
        enc.encode_into(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"ex"), (b":path", b"/bad"), (b"X-Bad", b"1")], &mut bad_blk);
        let mut good_blk = Vec::new();
        enc.encode_into(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"ex"), (b":path", b"/good")], &mut good_blk);

        let mut wire = Vec::new();
        encode_frame(&Frame::Settings { ack: false, payload: &[] }, &mut wire).unwrap();
        encode_frame(&Frame::Headers { stream_id: 1, end_stream: true, end_headers: true, priority: None, header_block: &bad_blk, pad_len: 0 }, &mut wire).unwrap();
        encode_frame(&Frame::Headers { stream_id: 3, end_stream: true, end_headers: true, priority: None, header_block: &good_blk, pad_len: 0 }, &mut wire).unwrap();

        let (mut cli_io, srv_io) = tokio::io::duplex(4096);
        let mut srv = TokioH2Driver::new(srv_io, H2Config::new());
        cli_io.write_all(marbhttp_h2::CLIENT_PREFACE).await.unwrap();
        cli_io.write_all(&wire).await.unwrap();
        cli_io.shutdown().await.unwrap();

        assert_eq!(srv.next_event().await.unwrap(), Some(TokioH2Event::Settings));
        let err = srv.next_event().await.unwrap_err();
        assert!(matches!(err, TokioH2Error::H2(e) if e.is_stream_error()));
        let ev = srv.next_event().await.unwrap();
        assert!(matches!(ev, Some(TokioH2Event::RequestHeaders { stream_id: 3, end_stream: true, .. })));
        assert_eq!(srv.next_event().await.unwrap(), None);
    });
}

#[test]
fn tokio_driver_truncated_eof_returns_unexpected_eof() {
    block_on(async {
        let (mut cli_io, srv_io) = tokio::io::duplex(4096);
        let mut srv = TokioH2Driver::new(srv_io, H2Config::new());
        cli_io.write_all(marbhttp_h2::CLIENT_PREFACE).await.unwrap();
        cli_io.write_all(&[0, 0, 4, 0]).await.unwrap();
        cli_io.shutdown().await.unwrap();

        let err = srv.next_event().await.unwrap_err();
        assert!(matches!(err, TokioH2Error::Io(e) if e.kind() == io::ErrorKind::UnexpectedEof));
    });
}

#[test]
fn tokio_driver_two_phase_graceful_shutdown() {
    block_on(async {
        let (cli_io, srv_io) = tokio::io::duplex(4096);
        let mut cli = TokioH2Driver::from_conn(cli_io, H2Connection::new_client(H2Config::new()));
        let mut srv = TokioH2Driver::new(srv_io, H2Config::new());
        cli.handshake().await.unwrap();
        srv.handshake().await.unwrap();

        assert_eq!(srv.next_event().await.unwrap(), Some(TokioH2Event::Settings));
        srv.flush().await.unwrap();
        assert_eq!(cli.next_event().await.unwrap(), Some(TokioH2Event::Settings));
        assert_eq!(cli.next_event().await.unwrap(), Some(TokioH2Event::SettingsAck));
        cli.flush().await.unwrap();
        assert_eq!(srv.next_event().await.unwrap(), Some(TokioH2Event::SettingsAck));

        let _s1 = cli.open_stream(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"ex"), (b":path", b"/1")], true).await.unwrap();
        assert!(matches!(srv.next_event().await.unwrap(), Some(TokioH2Event::RequestHeaders { stream_id: 1, .. })));

        srv.shutdown_graceful(ErrorCode::NoError, &[]).await.unwrap();
        assert_eq!(cli.next_event().await.unwrap(), Some(TokioH2Event::GoAway { last_stream_id: MAX_STREAM_ID, error_code: ErrorCode::NoError }));
        let ping_ev = cli.next_event().await.unwrap();
        assert!(matches!(ping_ev, Some(TokioH2Event::Ping(_))));
        cli.flush().await.unwrap();

        assert!(matches!(srv.next_event().await.unwrap(), Some(TokioH2Event::PingAck(_))));
        srv.flush().await.unwrap();
        assert_eq!(cli.next_event().await.unwrap(), Some(TokioH2Event::GoAway { last_stream_id: 1, error_code: ErrorCode::NoError }));
        assert_eq!(srv.conn().role(), H2Role::Server);
    });
}

#[test]
fn tokio_h2_error_display_and_source() {
    use std::error::Error;
    let io_err = TokioH2Error::from(io::Error::new(io::ErrorKind::BrokenPipe, "pipe closed"));
    assert!(format!("{io_err}").contains("pipe closed"));
    assert!(io_err.source().is_some_and(|s| s.to_string().contains("pipe closed")));

    let h2_err = TokioH2Error::from(marbhttp_h2::H2Error::ProtocolError);
    assert!(format!("{h2_err}").contains(&format!("{}", marbhttp_h2::H2Error::ProtocolError)));
    assert_eq!(h2_err.source().map(ToString::to_string), Some(format!("{}", marbhttp_h2::H2Error::ProtocolError)));
}
