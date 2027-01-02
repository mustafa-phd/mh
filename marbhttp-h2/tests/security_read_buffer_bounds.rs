#![cfg(feature = "tokio-async")]

use core::{
    future::Future,
    pin::Pin,
    task::{Context, Poll, Waker},
};
use marbhttp_h2::{
    encode_frame,
    frame::{FRAME_HEADER_LEN, MIN_MAX_FRAME_SIZE},
    tokio_async::{TokioH2Driver, TokioH2Error},
    Frame, FrameHeader, FrameType, H2Config, H2Error, CLIENT_PREFACE,
};
use std::sync::{
    atomic::{AtomicBool, AtomicUsize, Ordering},
    Arc,
};
use std::task::Wake;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

struct FloodIo {
    prefix: Vec<u8>,
    prefix_pos: usize,
    flood_remaining: usize,
    fill_byte: u8,
    bytes_read: Arc<AtomicUsize>,
    max_buf_offered: Arc<AtomicUsize>,
    read_calls: Arc<AtomicUsize>,
}

impl FloodIo {
    fn new(prefix: Vec<u8>, flood_bytes: usize, fill_byte: u8) -> (Self, Arc<AtomicUsize>, Arc<AtomicUsize>, Arc<AtomicUsize>) {
        let bytes_read = Arc::new(AtomicUsize::new(0));
        let max_buf_offered = Arc::new(AtomicUsize::new(0));
        let read_calls = Arc::new(AtomicUsize::new(0));
        let io = Self { prefix, prefix_pos: 0, flood_remaining: flood_bytes, fill_byte, bytes_read: Arc::clone(&bytes_read), max_buf_offered: Arc::clone(&max_buf_offered), read_calls: Arc::clone(&read_calls) };
        (io, bytes_read, max_buf_offered, read_calls)
    }
}

impl AsyncRead for FloodIo {
    fn poll_read(mut self: Pin<&mut Self>, _cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<std::io::Result<()>> {
        let rem = buf.remaining();
        self.read_calls.fetch_add(1, Ordering::Relaxed);
        self.max_buf_offered.fetch_max(rem, Ordering::Relaxed);
        if rem == 0 {
            return Poll::Ready(Ok(()));
        }
        let mut written = 0usize;
        if self.prefix_pos < self.prefix.len() {
            let take = (self.prefix.len() - self.prefix_pos).min(rem);
            buf.put_slice(&self.prefix[self.prefix_pos..self.prefix_pos + take]);
            self.prefix_pos += take;
            written += take;
        }
        let space = rem - written;
        if space > 0 && self.flood_remaining > 0 {
            let take = self.flood_remaining.min(space);
            let fill = self.fill_byte;
            let dst = buf.initialize_unfilled_to(take);
            dst.fill(fill);
            buf.advance(take);
            self.flood_remaining -= take;
            written += take;
        }
        self.bytes_read.fetch_add(written, Ordering::Relaxed);
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for FloodIo {
    fn poll_write(self: Pin<&mut Self>, _cx: &mut Context<'_>, buf: &[u8]) -> Poll<std::io::Result<usize>> {
        Poll::Ready(Ok(buf.len()))
    }
    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

struct RepeatingFramesIo {
    prefix: Vec<u8>,
    prefix_pos: usize,
    frame: Vec<u8>,
    frame_pos: usize,
    bytes_read: Arc<AtomicUsize>,
    max_buf_offered: Arc<AtomicUsize>,
}

impl AsyncRead for RepeatingFramesIo {
    fn poll_read(mut self: Pin<&mut Self>, _cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<std::io::Result<()>> {
        let rem = buf.remaining();
        self.max_buf_offered.fetch_max(rem, Ordering::Relaxed);
        if rem == 0 {
            return Poll::Ready(Ok(()));
        }
        let mut written = 0usize;
        if self.prefix_pos < self.prefix.len() {
            let take = (self.prefix.len() - self.prefix_pos).min(rem);
            buf.put_slice(&self.prefix[self.prefix_pos..self.prefix_pos + take]);
            self.prefix_pos += take;
            written += take;
        }
        while written < rem {
            let take = (self.frame.len() - self.frame_pos).min(rem - written);
            buf.put_slice(&self.frame[self.frame_pos..self.frame_pos + take]);
            self.frame_pos = (self.frame_pos + take) % self.frame.len();
            written += take;
        }
        self.bytes_read.fetch_add(written, Ordering::Relaxed);
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for RepeatingFramesIo {
    fn poll_write(self: Pin<&mut Self>, _cx: &mut Context<'_>, buf: &[u8]) -> Poll<std::io::Result<usize>> {
        Poll::Ready(Ok(buf.len()))
    }
    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

struct FlagWaker(AtomicBool);
impl Wake for FlagWaker {
    fn wake(self: Arc<Self>) {
        self.0.store(true, Ordering::Release);
    }
    fn wake_by_ref(self: &Arc<Self>) {
        self.0.store(true, Ordering::Release);
    }
}

fn block_on<F: Future>(f: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(f)
}

#[test]
fn pre_preface_flood_bounded_read_and_immediate_rejection() {
    block_on(async {
        let (io, bytes_read, max_buf_offered, read_calls) = FloodIo::new(Vec::new(), 8 * 1024 * 1024, b'A');
        let (_handle, conn) = TokioH2Driver::new(io, H2Config::secure()).split();
        let err = conn.drive().await.expect_err("unauthenticated pre-preface flood must fail immediately");
        assert!(matches!(err, TokioH2Error::H2(H2Error::InvalidPreface)), "expected InvalidPreface, got {err:?}");
        assert!(bytes_read.load(Ordering::Relaxed) <= CLIENT_PREFACE.len(), "read {} bytes before preface rejection", bytes_read.load(Ordering::Relaxed));
        assert!(max_buf_offered.load(Ordering::Relaxed) <= CLIENT_PREFACE.len(), "offered {} byte buffer pre-preface", max_buf_offered.load(Ordering::Relaxed));
        assert_eq!(read_calls.load(Ordering::Relaxed), 1);
    });
}

#[test]
fn post_preface_oversized_frame_flood_bounded_and_rejected() {
    block_on(async {
        let mut prefix = CLIENT_PREFACE.to_vec();
        encode_frame(&Frame::Settings { ack: false, payload: &[] }, &mut prefix).unwrap();
        let mut oversized_hdr = [0u8; FRAME_HEADER_LEN];
        FrameHeader { length: 1_000_000, frame_type: FrameType::Data, flags: 0, stream_id: 1 }.encode(&mut oversized_hdr).unwrap();
        prefix.extend_from_slice(&oversized_hdr);

        let (io, bytes_read, max_buf_offered, _) = FloodIo::new(prefix, 8 * 1024 * 1024, b'B');
        let (_handle, conn) = TokioH2Driver::new(io, H2Config::secure()).split();
        let err = conn.drive().await.expect_err("oversized frame flood must fail with FrameSizeError");
        assert!(matches!(err, TokioH2Error::H2(H2Error::FrameSizeError)), "expected FrameSizeError, got {err:?}");
        let max_wire_frame = FRAME_HEADER_LEN + MIN_MAX_FRAME_SIZE as usize;
        assert!(max_buf_offered.load(Ordering::Relaxed) <= max_wire_frame, "buffer exceeded max_frame_size: {}", max_buf_offered.load(Ordering::Relaxed));
        assert!(bytes_read.load(Ordering::Relaxed) <= CLIENT_PREFACE.len() + max_wire_frame, "read {} bytes on oversized frame flood", bytes_read.load(Ordering::Relaxed));
    });
}

#[test]
fn continuous_valid_frame_stream_yields_cooperatively_without_starving_executor() {
    block_on(async {
        let mut prefix = CLIENT_PREFACE.to_vec();
        encode_frame(&Frame::Settings { ack: false, payload: &[] }, &mut prefix).unwrap();
        let mut wu = Vec::new();
        encode_frame(&Frame::WindowUpdate { stream_id: 0, increment: 1 }, &mut wu).unwrap();

        let bytes_read = Arc::new(AtomicUsize::new(0));
        let max_buf_offered = Arc::new(AtomicUsize::new(0));
        let io = RepeatingFramesIo { prefix, prefix_pos: 0, frame: wu, frame_pos: 0, bytes_read: Arc::clone(&bytes_read), max_buf_offered: Arc::clone(&max_buf_offered) };
        let (_handle, mut conn) = TokioH2Driver::new(io, H2Config::secure()).split();
        let flag = Arc::new(FlagWaker(AtomicBool::new(false)));
        let waker = Waker::from(Arc::clone(&flag));
        let mut cx = Context::from_waker(&waker);

        let poll = Pin::new(&mut conn).poll(&mut cx);
        assert!(matches!(poll, Poll::Pending), "expected cooperative Poll::Pending yield, got {poll:?}");
        assert!(flag.0.load(Ordering::Acquire), "cooperative yield must schedule waker");
        let max_wire_frame = FRAME_HEADER_LEN + MIN_MAX_FRAME_SIZE as usize;
        assert!(max_buf_offered.load(Ordering::Relaxed) <= max_wire_frame);
        assert!(bytes_read.load(Ordering::Relaxed) <= 65_536 + CLIENT_PREFACE.len());
    });
}

#[test]
fn driver_next_event_pre_preface_flood_bounded() {
    block_on(async {
        let (io, bytes_read, max_buf_offered, read_calls) = FloodIo::new(Vec::new(), 8 * 1024 * 1024, b'Z');
        let mut driver = TokioH2Driver::new(io, H2Config::secure());
        let err = driver.next_event().await.expect_err("driver next_event must reject pre-preface garbage");
        assert!(matches!(err, TokioH2Error::H2(H2Error::InvalidPreface)), "expected InvalidPreface, got {err:?}");
        assert!(bytes_read.load(Ordering::Relaxed) <= CLIENT_PREFACE.len());
        assert!(max_buf_offered.load(Ordering::Relaxed) <= CLIENT_PREFACE.len());
        assert_eq!(read_calls.load(Ordering::Relaxed), 1);
    });
}
