#![cfg(feature = "tokio-async")]

use marbhttp_h2::{encode_frame, Frame, FrameHeader, FrameType, H2Config, H2Role, HpackEncoder, TokioH2Driver, TokioH2Error, TokioH2Event, CLIENT_PREFACE, FRAME_HEADER_LEN};
use tokio::io::AsyncWriteExt;

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap()
}

fn encode_raw_frame_header(length: u32, frame_type: FrameType, flags: u8, stream_id: u32) -> [u8; FRAME_HEADER_LEN] {
    let mut out = [0u8; FRAME_HEADER_LEN];
    FrameHeader { length, frame_type, flags, stream_id }.encode(&mut out).unwrap();
    out
}

#[test]
fn default_and_custom_max_read_buf_size_bounds() {
    runtime().block_on(async {
        let (a, _b) = tokio::io::duplex(64);
        let cfg = H2Config::new();
        let d = TokioH2Driver::new(a, cfg);
        let min_frame = FRAME_HEADER_LEN + cfg.max_frame_size as usize;
        assert!(d.max_read_buf_size() >= min_frame);
        assert!(d.max_read_buf_size() <= min_frame + 256 * 1024);

        let d_small = d.with_max_read_buf_size(1);
        assert_eq!(d_small.max_read_buf_size(), FRAME_HEADER_LEN);

        let (c, _d) = tokio::io::duplex(64);
        let d_custom = TokioH2Driver::new(c, cfg).with_max_read_buf_size(1024);
        assert_eq!(d_custom.max_read_buf_size(), 1024);
    });
}

#[test]
fn driver_next_event_rejects_incomplete_frame_exceeding_read_buf_cap() {
    runtime().block_on(async {
        let (mut peer, server_io) = tokio::io::duplex(64 * 1024);
        let cfg = H2Config::new().with_max_frame_size(32_768);
        let mut server = TokioH2Driver::new(server_io, cfg).with_max_read_buf_size(1024);

        let writer = tokio::spawn(async move {
            peer.write_all(CLIENT_PREFACE).await.unwrap();
            // Frame declares 2048-byte payload (valid under max_frame_size=32768),
            // but exceeds max_read_buf_size=1024. Send incomplete payload bytes.
            let hdr = encode_raw_frame_header(2048, FrameType::Headers, 0x04, 1);
            peer.write_all(&hdr).await.unwrap();
            let chunk = [0x82u8; 512];
            for _ in 0..4 {
                if peer.write_all(&chunk).await.is_err() {
                    break;
                }
            }
        });

        let err = server.next_event().await.unwrap_err();
        match err {
            TokioH2Error::ReadBufferLimitExceeded { buffered, limit } => {
                assert_eq!(limit, 1024);
                assert_eq!(buffered, 1024);
            }
            other => panic!("expected ReadBufferLimitExceeded, got {other:?}"),
        }
        let _ = writer.await;
    });
}

#[test]
fn driver_next_event_with_rejects_slow_drip_partial_headers_exceeding_cap() {
    runtime().block_on(async {
        let (mut peer, server_io) = tokio::io::duplex(4096);
        let cfg = H2Config::new().with_max_frame_size(16_384);
        let mut server = TokioH2Driver::new(server_io, cfg).with_max_read_buf_size(256);

        let writer = tokio::spawn(async move {
            peer.write_all(CLIENT_PREFACE).await.unwrap();
            // Slow-drip an incomplete HEADERS frame whose declared length is 1024 (> 256 cap).
            let hdr = encode_raw_frame_header(1024, FrameType::Headers, 0x00, 1);
            peer.write_all(&hdr).await.unwrap();
            for _ in 0..64 {
                if peer.write_all(&[0x40; 16]).await.is_err() {
                    break;
                }
                tokio::task::yield_now().await;
            }
        });

        let err = server.next_event_with(|_, _| ()).await.unwrap_err();
        assert!(matches!(err, TokioH2Error::ReadBufferLimitExceeded { buffered: 256, limit: 256 }));
        let _ = writer.await;
    });
}

#[test]
fn connection_poll_rejects_incomplete_frame_exceeding_read_buf_cap() {
    runtime().block_on(async {
        let (mut peer, client_io) = tokio::io::duplex(64 * 1024);
        let cfg = H2Config::new().with_role(H2Role::Client).with_max_frame_size(32_768);
        let (handle, conn) = TokioH2Driver::new(client_io, cfg).with_max_read_buf_size(512).split();
        let drv = tokio::spawn(conn.drive());

        // Peer sends an incomplete DATA/HEADERS frame exceeding the 512-byte read buffer cap.
        let hdr = encode_raw_frame_header(4096, FrameType::Headers, 0x04, 1);
        peer.write_all(&hdr).await.unwrap();
        let _ = peer.write_all(&[0x82u8; 1024]).await;

        let err = drv.await.unwrap().unwrap_err();
        assert!(matches!(err, TokioH2Error::ReadBufferLimitExceeded { buffered: 512, limit: 512 }));
        assert!(!handle.is_alive());
    });
}

#[test]
fn connection_poll_handles_pipelined_burst_larger_than_read_buf_cap_via_backpressure() {
    runtime().block_on(async {
        let (mut peer, client_io) = tokio::io::duplex(128 * 1024);
        let cfg = H2Config::new().with_role(H2Role::Client).with_max_frame_size(16_384);
        // Intentionally tiny read buffer cap (512 bytes) while peer pipelines ~12 KiB of valid frames!
        let (handle, conn) = TokioH2Driver::new(client_io, cfg).with_max_read_buf_size(512).split();
        let drv = tokio::spawn(conn.drive());

        let (mut _send, mut recv) = handle.open_stream(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"example.com"), (b":path", b"/burst")], true).await.unwrap();

        let sid = recv.stream_id();
        let mut wire = Vec::new();
        let mut enc = HpackEncoder::default();
        let mut hblk = Vec::new();
        enc.encode_into(&[(b":status", b"200")], &mut hblk);
        encode_frame(&Frame::Settings { ack: false, payload: &[] }, &mut wire).unwrap();
        encode_frame(&Frame::Headers { stream_id: sid, end_stream: false, end_headers: true, priority: None, header_block: &hblk, pad_len: 0 }, &mut wire).unwrap();
        // Pipeline 64 DATA frames of 192 bytes each (~12.8 KiB total >> 512-byte cap) in one write.
        let chunk = [b'x'; 192];
        for i in 0..64 {
            encode_frame(&Frame::Data { stream_id: sid, end_stream: i == 63, data: &chunk, pad_len: 0 }, &mut wire).unwrap();
        }
        assert!(wire.len() > 12_000);
        peer.write_all(&wire).await.unwrap();

        let mut received_bytes = 0usize;
        let mut saw_headers = false;
        while let Some(ev) = recv.recv_event().await {
            match ev.unwrap() {
                TokioH2Event::ResponseHeaders { .. } => saw_headers = true,
                TokioH2Event::Data { data, end_stream, .. } => {
                    received_bytes += data.len();
                    if end_stream {
                        break;
                    }
                }
                _ => {}
            }
        }
        assert!(saw_headers);
        assert_eq!(received_bytes, 64 * 192);
        drop(peer);
        drop(handle);
        drv.await.unwrap().unwrap();
    });
}

#[test]
fn driver_rejects_slow_drip_continuation_flood_without_unbounded_read_buf() {
    runtime().block_on(async {
        let (mut peer, server_io) = tokio::io::duplex(4096);
        let cfg = H2Config::new().with_max_continuation_frames(2).with_max_header_list_size(1024);
        let mut server = TokioH2Driver::new(server_io, cfg).with_max_read_buf_size(512);

        let writer = tokio::spawn(async move {
            peer.write_all(CLIENT_PREFACE).await.unwrap();
            let mut enc = HpackEncoder::new(0);
            let mut hblk = Vec::new();
            enc.encode_into(&[(b":method", b"GET"), (b":scheme", b"https")], &mut hblk);
            let mut w = Vec::new();
            encode_frame(&Frame::Headers { stream_id: 1, end_stream: false, end_headers: false, priority: None, header_block: &hblk, pad_len: 0 }, &mut w).unwrap();
            for _ in 0..4 {
                encode_frame(&Frame::Continuation { stream_id: 1, end_headers: false, header_block: &[0x82] }, &mut w).unwrap();
            }
            for chunk in w.chunks(7) {
                if peer.write_all(chunk).await.is_err() {
                    break;
                }
                tokio::task::yield_now().await;
            }
        });

        let err = server.next_event().await.unwrap_err();
        assert!(matches!(err, TokioH2Error::H2(marbhttp_h2::H2Error::ContinuationLimitExceeded)));
        let _ = writer.await;
    });
}
