use super::common::block_on;
use core::pin::Pin;
use core::task::{Context, Poll};
use marbhttp_h2::tokio_async::{TokioH2Driver, TokioH2Error, TokioH2Event};
use marbhttp_h2::{encode_frame, ErrorCode, Frame, H2Config, H2Connection, H2Role, HpackEncoder};
use std::io;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};

const MAX_STREAM_ID: u32 = 0x7FFF_FFFF;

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

#[test]
fn tokio_driver_enforces_settings_ack_timeout() {
    block_on(async {
        let (mut cli_io, srv_io) = tokio::io::duplex(4096);
        let cfg = H2Config::new().with_settings_ack_timeout_us(30_000);
        let mut srv = TokioH2Driver::new(srv_io, cfg);

        cli_io.write_all(marbhttp_h2::CLIENT_PREFACE).await.unwrap();
        let mut wire = Vec::new();
        encode_frame(&Frame::Settings { ack: false, payload: &[] }, &mut wire).unwrap();
        cli_io.write_all(&wire).await.unwrap();

        srv.handshake().await.unwrap();
        assert_eq!(srv.next_event().await.unwrap(), Some(TokioH2Event::Settings));
        // Peer never sends SETTINGS ACK; driver must enforce settings_ack_timeout_us.
        let res = tokio::time::timeout(core::time::Duration::from_secs(2), srv.next_event()).await.expect("settings timeout should fire promptly");
        assert!(matches!(res, Err(TokioH2Error::H2(marbhttp_h2::H2Error::SettingsTimeout))));
    });
}

#[test]
fn tokio_driver_keepalive_ping_ack_timeout_and_ack_clears_deadline() {
    block_on(async {
        // 1. Dead peer: ignores keepalive PING -> KeepAliveTimeout.
        let (mut cli_io, srv_io) = tokio::io::duplex(4096);
        let cfg = H2Config::new().with_keep_alive_timeout_us(30_000);
        let mut srv = TokioH2Driver::new(srv_io, cfg).with_keepalive(core::time::Duration::from_millis(20));
        cli_io.write_all(marbhttp_h2::CLIENT_PREFACE).await.unwrap();
        let mut wire = Vec::new();
        encode_frame(&Frame::Settings { ack: false, payload: &[] }, &mut wire).unwrap();
        encode_frame(&Frame::Settings { ack: true, payload: &[] }, &mut wire).unwrap();
        cli_io.write_all(&wire).await.unwrap();

        srv.handshake().await.unwrap();
        assert_eq!(srv.next_event().await.unwrap(), Some(TokioH2Event::Settings));
        assert_eq!(srv.next_event().await.unwrap(), Some(TokioH2Event::SettingsAck));
        let res = tokio::time::timeout(core::time::Duration::from_secs(2), srv.next_event()).await.expect("keepalive timeout should fire promptly");
        assert!(matches!(res, Err(TokioH2Error::H2(marbhttp_h2::H2Error::KeepAliveTimeout))));

        // 2. Live peer: replies to keepalive PING with PING ACK -> no timeout.
        let (cli_io2, srv_io2) = tokio::io::duplex(4096);
        let mut cli2 = TokioH2Driver::from_conn(cli_io2, H2Connection::new_client(H2Config::new()));
        let cfg2 = H2Config::new().with_keep_alive_timeout_us(200_000);
        let mut srv2 = TokioH2Driver::new(srv_io2, cfg2).with_keepalive(core::time::Duration::from_millis(20));
        cli2.handshake().await.unwrap();
        srv2.handshake().await.unwrap();
        assert_eq!(srv2.next_event().await.unwrap(), Some(TokioH2Event::Settings));
        assert_eq!(cli2.next_event().await.unwrap(), Some(TokioH2Event::Settings));
        assert_eq!(cli2.next_event().await.unwrap(), Some(TokioH2Event::SettingsAck));
        assert_eq!(srv2.next_event().await.unwrap(), Some(TokioH2Event::SettingsAck));

        let cli_handle = tokio::spawn(async move { cli2.next_event().await });
        let srv_ev = srv2.next_event().await;
        let cli_ev = cli_handle.await.unwrap();
        assert!(matches!(cli_ev.unwrap(), Some(TokioH2Event::Ping(_))));
        assert!(matches!(srv_ev.unwrap(), Some(TokioH2Event::PingAck(_))));
    });
}

#[test]
fn tokio_driver_auto_flushes_control_replies_before_returning_events() {
    block_on(async {
        let (cli_io, srv_io) = tokio::io::duplex(4096);
        let mut cli = TokioH2Driver::from_conn(cli_io, H2Connection::new_client(H2Config::new()));
        let mut srv = TokioH2Driver::new(srv_io, H2Config::new());

        cli.handshake().await.unwrap();
        srv.handshake().await.unwrap();
        // Server processes client SETTINGS WITHOUT calling srv.flush() manually;
        // SETTINGS ACK must already be flushed so client receives it.
        assert_eq!(srv.next_event().await.unwrap(), Some(TokioH2Event::Settings));
        assert_eq!(cli.next_event().await.unwrap(), Some(TokioH2Event::Settings));
        assert_eq!(cli.next_event().await.unwrap(), Some(TokioH2Event::SettingsAck));
        // Client's next_event also auto-flushed its SETTINGS ACK.
        assert_eq!(srv.next_event().await.unwrap(), Some(TokioH2Event::SettingsAck));

        // Raw peer sends PING; server's next_event auto-flushes PING ACK without manual flush.
        let (mut raw_cli, srv_io2) = tokio::io::duplex(4096);
        let mut srv2 = TokioH2Driver::new(srv_io2, H2Config::new());
        let mut wire = marbhttp_h2::CLIENT_PREFACE.to_vec();
        encode_frame(&Frame::Ping { ack: false, opaque_data: *b"pingtest" }, &mut wire).unwrap();
        raw_cli.write_all(&wire).await.unwrap();
        assert_eq!(srv2.next_event().await.unwrap(), Some(TokioH2Event::Ping(*b"pingtest")));
        let mut ack_buf = [0u8; 17];
        tokio::io::AsyncReadExt::read_exact(&mut raw_cli, &mut ack_buf).await.unwrap();
        let (decoded, _) = marbhttp_h2::parse_frame(&ack_buf, marbhttp_h2::MIN_MAX_FRAME_SIZE).unwrap();
        assert_eq!(decoded, Frame::Ping { ack: true, opaque_data: *b"pingtest" });
    });
}

#[test]
fn tokio_driver_fails_fast_on_short_invalid_preface() {
    block_on(async {
        let (mut cli_io, srv_io) = tokio::io::duplex(4096);
        let mut srv = TokioH2Driver::new(srv_io, H2Config::new());
        // Write only 5 invalid bytes and keep the stream open (no shutdown).
        cli_io.write_all(b"GET /").await.unwrap();
        let res = tokio::time::timeout(core::time::Duration::from_millis(500), srv.next_event()).await.expect("short invalid preface must fail fast without waiting for 24 bytes");
        assert!(matches!(res, Err(TokioH2Error::H2(marbhttp_h2::H2Error::InvalidPreface))));
        drop(cli_io);
    });
}

#[test]
fn tokio_driver_large_burst_read_write_roundtrip() {
    block_on(async {
        let (cli_io, srv_io) = tokio::io::duplex(128 * 1024);
        let cfg = H2Config::new().with_initial_window_size(256 * 1024).with_max_body(256 * 1024);
        let mut cli = TokioH2Driver::from_conn(cli_io, H2Connection::new_client(cfg));
        let mut srv = TokioH2Driver::new(srv_io, cfg);

        cli.handshake().await.unwrap();
        srv.handshake().await.unwrap();
        assert_eq!(srv.next_event().await.unwrap(), Some(TokioH2Event::Settings));
        assert_eq!(cli.next_event().await.unwrap(), Some(TokioH2Event::Settings));
        assert_eq!(cli.next_event().await.unwrap(), Some(TokioH2Event::SettingsAck));
        assert_eq!(srv.next_event().await.unwrap(), Some(TokioH2Event::SettingsAck));

        let payload = vec![b'Z'; 48 * 1024];
        let payload_clone = payload.clone();
        let cli_handle = tokio::spawn(async move {
            let s = cli.open_stream(&[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"ex"), (b":path", b"/big")], false).await.unwrap();
            let mut off = 0usize;
            while off < payload_clone.len() {
                let end = (off + 8192).min(payload_clone.len());
                let n = s.send_data(&mut cli, &payload_clone[off..end], end == payload_clone.len()).await.unwrap();
                off += n;
            }
            cli
        });
        let mut got = Vec::new();
        loop {
            match srv.next_event().await.unwrap() {
                Some(TokioH2Event::RequestHeaders { stream_id: 1, .. }) => {}
                Some(TokioH2Event::Data { stream_id: 1, data, end_stream }) => {
                    got.extend_from_slice(&data);
                    if end_stream {
                        break;
                    }
                }
                Some(TokioH2Event::WindowUpdate { .. }) => {}
                other => panic!("unexpected event: {other:?}"),
            }
        }
        let _cli = cli_handle.await.unwrap();
        assert_eq!(got.len(), payload.len());
        assert_eq!(got, payload);
    });
}

#[test]
fn tokio_split_slow_receiver_backpressure_never_drops_frames() {
    block_on(async {
        let (cli_io, srv_io) = tokio::io::duplex(256 * 1024);
        let srv_drv = TokioH2Driver::new(srv_io, H2Config::new().with_initial_window_size(256 * 1024)).with_split_capacities(64, 2, 16);
        let (srv_handle, mut accept, srv_conn) = srv_drv.split_server();
        let srv_task = tokio::spawn(srv_conn);
        let cli_drv = TokioH2Driver::new(cli_io, H2Config::new().with_role(H2Role::Client));
        let (cli_handle, cli_conn) = cli_drv.split();
        let cli_task = tokio::spawn(cli_conn);

        const FRAMES: u32 = 320;
        let sender = tokio::spawn(async move {
            let (mut send, _recv) = cli_handle.open_stream(&[(b":method".as_slice(), b"POST".as_slice()), (b":scheme", b"https"), (b":authority", b"ex"), (b":path", b"/bp")], false).await.unwrap();
            for i in 0..FRAMES {
                send.send_data(&i.to_be_bytes(), i + 1 == FRAMES).await.unwrap();
            }
            drop(send);
            cli_handle
        });

        let mut req = accept.accept_request().await.unwrap();
        // Stall receiver long enough for the 2-slot channel and pending queue to saturate.
        tokio::time::sleep(core::time::Duration::from_millis(25)).await;
        let mut received = Vec::with_capacity((FRAMES as usize) * 4);
        while let Some(ev) = req.recv.recv_event().await {
            if let TokioH2Event::Data { data, end_stream, .. } = ev.unwrap() {
                received.extend_from_slice(&data);
                if end_stream {
                    break;
                }
            }
        }
        assert_eq!(received.len(), (FRAMES as usize) * 4);
        for (i, &chunk) in received.as_chunks::<4>().0.iter().enumerate() {
            assert_eq!(u32::from_be_bytes(chunk), i as u32);
        }

        let cli_handle = sender.await.unwrap();
        drop((req, accept, srv_handle, cli_handle));
        let _ = (srv_task.await, cli_task.await);
    });
}

#[test]
fn tokio_split_peer_eof_fails_open_streams_with_unexpected_eof() {
    block_on(async {
        let (cli_io, mut srv_io) = tokio::io::duplex(16 * 1024);
        let (cli_handle, cli_conn) = TokioH2Driver::new(cli_io, H2Config::new().with_role(H2Role::Client)).split();
        let cli_task = tokio::spawn(cli_conn);

        // Server writes its SETTINGS frame, reads the client preface + SETTINGS + HEADERS + SETTINGS ACK, then closes its write half at a clean frame boundary.
        let srv_task = tokio::spawn(async move {
            let mut settings = Vec::new();
            encode_frame(&Frame::Settings { ack: false, payload: &[] }, &mut settings).unwrap();
            srv_io.write_all(&settings).await.unwrap();
            let mut buf = [0u8; 512];
            let mut read = 0usize;
            while read < marbhttp_h2::CLIENT_PREFACE.len() + 27 {
                let n = tokio::io::AsyncReadExt::read(&mut srv_io, &mut buf[read..]).await.unwrap();
                if n == 0 {
                    break;
                }
                read += n;
            }
            // Wait briefly so client finishes flushing its SETTINGS ACK, then send clean TCP FIN (EOF).
            tokio::time::sleep(core::time::Duration::from_millis(10)).await;
            srv_io.shutdown().await.unwrap();
            tokio::time::sleep(core::time::Duration::from_millis(20)).await;
        });

        let (_send, mut recv) = cli_handle.open_stream(&[(b":method".as_slice(), b"GET".as_slice()), (b":scheme", b"https"), (b":authority", b"ex"), (b":path", b"/eof")], true).await.unwrap();
        let err = recv.recv_event().await.expect("must deliver UnexpectedEof, not silent None").unwrap_err();
        assert!(matches!(err, TokioH2Error::Io(ref e) if e.kind() == io::ErrorKind::UnexpectedEof), "unexpected err: {err:?}");
        srv_task.await.unwrap();
        drop(cli_handle);
        let conn_res = cli_task.await.unwrap();
        assert!(matches!(conn_res, Err(TokioH2Error::Io(ref e)) if e.kind() == io::ErrorKind::UnexpectedEof), "unexpected conn_res: {conn_res:?}");
    });
}

#[test]
fn tokio_split_full_channel_delivers_stream_reset_goaway_and_conn_error() {
    block_on(async {
        // Subtest A: Full 1-slot stream channel on GOAWAY(last_stream_id=1) eviction still delivers terminal error on stream 3.
        let (cli_io, mut srv_io) = tokio::io::duplex(64 * 1024);
        let (cli_handle, cli_conn) = TokioH2Driver::new(cli_io, H2Config::new().with_role(H2Role::Client)).with_split_capacities(32, 1, 8).split();
        let cli_task = tokio::spawn(cli_conn);

        let srv_logic = tokio::spawn(async move {
            let mut enc = HpackEncoder::default();
            let mut resp_blk = Vec::new();
            enc.encode_into(&[(b":status", b"200")], &mut resp_blk);
            let mut wire = Vec::new();
            encode_frame(&Frame::Settings { ack: false, payload: &[] }, &mut wire).unwrap();
            srv_io.write_all(&wire).await.unwrap();
            // Read client preface + SETTINGS + HEADERS(1) + HEADERS(3).
            let mut buf = [0u8; 1024];
            let mut read = 0usize;
            while read < marbhttp_h2::CLIENT_PREFACE.len() + 30 {
                let n = tokio::io::AsyncReadExt::read(&mut srv_io, &mut buf[read..]).await.unwrap();
                if n == 0 {
                    break;
                }
                read += n;
            }
            tokio::time::sleep(core::time::Duration::from_millis(10)).await;
            let mut burst = Vec::new();
            encode_frame(&Frame::Headers { stream_id: 3, end_stream: false, end_headers: true, priority: None, header_block: &resp_blk, pad_len: 0 }, &mut burst).unwrap();
            encode_frame(&Frame::Data { stream_id: 3, end_stream: false, data: b"chunk-1", pad_len: 0 }, &mut burst).unwrap();
            encode_frame(&Frame::Data { stream_id: 3, end_stream: false, data: b"chunk-2", pad_len: 0 }, &mut burst).unwrap();
            // Evict stream 3 (> last_stream_id=1) while its 1-slot client channel is full!
            encode_frame(&Frame::GoAway { last_stream_id: 1, error_code: ErrorCode::NoError, debug_data: b"" }, &mut burst).unwrap();
            srv_io.write_all(&burst).await.unwrap();
            tokio::time::sleep(core::time::Duration::from_millis(30)).await;
        });

        let (_s1, _r1) = cli_handle.open_stream(&[(b":method".as_slice(), b"GET".as_slice()), (b":scheme", b"https"), (b":authority", b"ex"), (b":path", b"/1")], true).await.unwrap();
        let (_s3, mut r3) = cli_handle.open_stream(&[(b":method".as_slice(), b"GET".as_slice()), (b":scheme", b"https"), (b":authority", b"ex"), (b":path", b"/3")], true).await.unwrap();
        tokio::time::sleep(core::time::Duration::from_millis(25)).await;
        let mut saw_err = None;
        while let Some(item) = r3.recv_event().await {
            if let Err(e) = item {
                saw_err = Some(e);
                break;
            }
        }
        assert!(matches!(saw_err, Some(TokioH2Error::H2(_))), "expected terminal H2 error after full channel on GOAWAY eviction, got {saw_err:?}");
        srv_logic.await.unwrap();
        drop(cli_handle);
        let _ = cli_task.await;

        // Subtest B: Full 1-slot stream channel on stream error (RST_STREAM / protocol violation) delivers error after buffered events.
        let (cli_io2, srv_io2) = tokio::io::duplex(64 * 1024);
        let (cli_handle2, cli_conn2) = TokioH2Driver::new(cli_io2, H2Config::new().with_role(H2Role::Client)).with_split_capacities(32, 1, 8).split();
        let cli_task2 = tokio::spawn(cli_conn2);
        let (srv_handle2, mut accept2, srv_conn2) = TokioH2Driver::new(srv_io2, H2Config::new()).split_server();
        let srv_task2 = tokio::spawn(srv_conn2);

        let srv_logic2 = tokio::spawn(async move {
            let mut r1 = accept2.accept_request().await.unwrap();
            r1.send.send_response(&[(b":status".as_slice(), b"200".as_slice())], false).await.unwrap();
            r1.send.send_data(b"fill-slot-1", false).await.unwrap();
            r1.send.send_data(b"fill-slot-2", false).await.unwrap();
            r1.send.reset(ErrorCode::InternalError).await.unwrap();
            drop((r1, accept2, srv_handle2));
        });

        let (_s, mut r) = cli_handle2.open_stream(&[(b":method".as_slice(), b"GET".as_slice()), (b":scheme", b"https"), (b":authority", b"ex"), (b":path", b"/rst")], true).await.unwrap();
        tokio::time::sleep(core::time::Duration::from_millis(20)).await;
        let mut saw_rst = false;
        while let Some(item) = r.recv_event().await {
            if let Ok(TokioH2Event::Reset { error_code: ErrorCode::InternalError, .. }) = item {
                saw_rst = true;
                break;
            }
        }
        assert!(saw_rst, "must deliver Reset even when 1-slot channel was full");
        srv_logic2.await.unwrap();
        drop(cli_handle2);
        let _ = (cli_task2.await, srv_task2.await);
    });
}

#[test]
fn tokio_send_closing_error_and_cancel_still_rsts_on_drop() {
    block_on(async {
        // Subtest A: send_trailers returns Err on invalid pseudo-header -> dropping TokioH2SendStream still sends RST_STREAM(CANCEL).
        let (cli_io, srv_io) = tokio::io::duplex(64 * 1024);
        let (cli_handle, cli_conn) = TokioH2Driver::new(cli_io, H2Config::new().with_role(H2Role::Client)).split();
        let cli_task = tokio::spawn(cli_conn);
        let (srv_handle, mut accept, srv_conn) = TokioH2Driver::new(srv_io, H2Config::new()).split_server();
        let srv_task = tokio::spawn(srv_conn);

        let srv_check = tokio::spawn(async move {
            let mut r1 = accept.accept_request().await.unwrap();
            let mut saw_cancel_1 = false;
            while let Some(ev) = r1.recv.recv_event().await {
                if matches!(ev, Ok(TokioH2Event::Reset { error_code: ErrorCode::Cancel, .. })) {
                    saw_cancel_1 = true;
                    break;
                }
            }
            assert!(saw_cancel_1, "stream 1 drop after failed send_trailers must emit RST_STREAM(CANCEL)");

            let mut r3 = accept.accept_request().await.unwrap();
            let mut saw_cancel_3 = false;
            while let Some(ev) = r3.recv.recv_event().await {
                if matches!(ev, Ok(TokioH2Event::Reset { error_code: ErrorCode::Cancel, .. })) {
                    saw_cancel_3 = true;
                    break;
                }
            }
            assert!(saw_cancel_3, "stream 3 drop after cancelled send_data(end_stream=true) must emit RST_STREAM(CANCEL)");
            drop((r1, r3, accept, srv_handle));
        });

        let (mut s1, _r1) = cli_handle.open_stream(&[(b":method".as_slice(), b"POST".as_slice()), (b":scheme", b"https"), (b":authority", b"ex"), (b":path", b"/bad-tr")], false).await.unwrap();
        let err = s1.send_trailers(&[(b":status".as_slice(), b"200".as_slice())]).await.unwrap_err();
        assert!(matches!(err, TokioH2Error::H2(_)));
        drop(s1);

        // Subtest B: Exhaust 65_535-byte flow-control window, cancel send_data(end_stream=true) via timeout, then drop.
        let (mut s3, _r3) = cli_handle.open_stream(&[(b":method".as_slice(), b"POST".as_slice()), (b":scheme", b"https"), (b":authority", b"ex"), (b":path", b"/cancel")], false).await.unwrap();
        s3.send_data(&vec![b'A'; 65_535], false).await.unwrap();
        let timed_out = tokio::time::timeout(core::time::Duration::from_millis(15), s3.send_data(b"blocked-tail", true)).await;
        assert!(timed_out.is_err(), "send_data must block when flow-control window is exhausted");
        drop(s3);

        srv_check.await.unwrap();
        drop(cli_handle);
        let _ = (cli_task.await, srv_task.await);
    });
}
