#![cfg(feature = "std")]

use std::io::{self, Cursor, ErrorKind, Read};

use marbhttp_body::{BodyConfig, BodyDecoder, BodyReader, Framing};

struct DripReader<'a> {
    data: &'a [u8],
    pos: usize,
    step: usize,
}

impl<'a> DripReader<'a> {
    fn new(data: &'a [u8], step: usize) -> Self {
        Self { data, pos: 0, step }
    }
}

impl Read for DripReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.pos >= self.data.len() {
            return Ok(0);
        }
        let n = (self.data.len() - self.pos).min(self.step).min(buf.len());
        buf[..n].copy_from_slice(&self.data[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}

fn collect_remaining<R: Read, P: marbhttp_body::BodyPolicy, const BUF: usize>(reader: BodyReader<R, P, BUF>) -> Vec<u8> {
    let mut rem = reader.buffered().to_vec();
    let (mut inner, _) = reader.into_inner();
    inner.read_to_end(&mut rem).unwrap();
    rem
}

#[test]
fn body_reader_preserves_trailers_and_take_trailers() {
    let wire = b"5\r\nhello\r\n0\r\nX-Digest: sha256=abc\r\nServer-Timing: db;dur=5\r\n\r\nGET /next HTTP/1.1\r\n";
    let dec = BodyDecoder::new(Framing::Chunked, BodyConfig::new()).unwrap();
    let mut reader: BodyReader<_> = BodyReader::new(DripReader::new(wire, 7), dec);

    let mut body = Vec::new();
    reader.read_to_end(&mut body).unwrap();
    assert_eq!(body, b"hello");
    assert_eq!(reader.trailers(), &[(b"X-Digest".to_vec(), b"sha256=abc".to_vec()), (b"Server-Timing".to_vec(), b"db;dur=5".to_vec())]);

    let taken = reader.take_trailers();
    assert_eq!(taken.len(), 2);
    assert!(reader.trailers().is_empty());
    assert_eq!(collect_remaining(reader), b"GET /next HTTP/1.1\r\n");
}

#[test]
fn body_reader_spills_valid_8kib_trailer_line_and_16kib_block_with_default_4k_buf() {
    // Single 8192-byte trailer line: "X-Big: " (7B) + 8185 'a' = 8192 bytes (policy default max_trailer_line = 8192).
    let val1 = vec![b'a'; 8185];
    let val2 = vec![b'b'; 8180];
    let mut wire = Vec::new();
    wire.extend_from_slice(b"3\r\nabc\r\n0\r\n");
    wire.extend_from_slice(b"X-Big: ");
    wire.extend_from_slice(&val1);
    wire.extend_from_slice(b"\r\n");
    wire.extend_from_slice(b"X-Two: ");
    wire.extend_from_slice(&val2);
    wire.extend_from_slice(b"\r\n\r\nNEXT");

    // 8192 + 2 + 8187 + 2 = 16383 <= 16384 (default max_total_trailer_bytes).
    let dec = BodyDecoder::new(Framing::Chunked, BodyConfig::new()).unwrap();
    let mut reader: BodyReader<_> = BodyReader::new(Cursor::new(wire), dec);

    let mut body = Vec::new();
    reader.read_to_end(&mut body).unwrap();
    assert_eq!(body, b"abc");
    assert_eq!(reader.trailers().len(), 2);
    assert_eq!(reader.trailers()[0], (b"X-Big".to_vec(), val1));
    assert_eq!(reader.trailers()[1], (b"X-Two".to_vec(), val2));
    assert_eq!(collect_remaining(reader), b"NEXT");
}

#[test]
fn body_reader_rejects_trailer_line_over_policy_limit() {
    // 8193 bytes exceeds default max_trailer_line = 8192.
    let mut wire = Vec::new();
    wire.extend_from_slice(b"0\r\nX-Big: ");
    wire.extend_from_slice(&vec![b'z'; 8186]);
    wire.extend_from_slice(b"\r\n\r\n");

    let dec = BodyDecoder::new(Framing::Chunked, BodyConfig::new()).unwrap();
    let mut reader: BodyReader<_> = BodyReader::new(Cursor::new(wire), dec);
    let mut body = Vec::new();
    let err = reader.read_to_end(&mut body).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::InvalidData);
}

#[test]
fn body_reader_with_prefill_le_and_gt_buf_preserves_order() {
    // Case 1: prefill <= BUF (using small BUF = 16).
    let dec = BodyDecoder::new(Framing::ContentLength(10), BodyConfig::new()).unwrap();
    let mut reader = BodyReader::<_, BodyConfig, 16>::with_prefill(Cursor::new(b"worldPIPELINED".as_slice()), dec, b"hello");
    let mut out = Vec::new();
    reader.read_to_end(&mut out).unwrap();
    assert_eq!(out, b"helloworld");
    assert!(reader.buffered().is_empty());
    assert_eq!(collect_remaining(reader), b"PIPELINED");

    // Case 2: prefill > BUF (BUF = 8, prefill = 32 bytes containing body + pipelined bytes).
    let prefill = b"5\r\nhello\r\n5\r\nworld\r\n0\r\n\r\nGET /2 ";
    let dec2 = BodyDecoder::new(Framing::Chunked, BodyConfig::new()).unwrap();
    let mut reader2 = BodyReader::<_, BodyConfig, 8>::with_prefill(Cursor::new(b"HTTP/1.1\r\n".as_slice()), dec2, prefill);
    let mut out2 = Vec::new();
    reader2.read_to_end(&mut out2).unwrap();
    assert_eq!(out2, b"helloworld");
    assert_eq!(reader2.buffered(), b"GET /2 ");

    // Case 3: prefill > BUF where body continues into inner reader.
    let prefill3 = b"10\r\n0123456789"; // 14 bytes > BUF = 8
    let rest3 = b"abcdef\r\n0\r\n\r\nTAIL";
    let dec3 = BodyDecoder::new(Framing::Chunked, BodyConfig::new()).unwrap();
    let mut reader3 = BodyReader::<_, BodyConfig, 8>::with_prefill(Cursor::new(rest3.as_slice()), dec3, prefill3);
    let mut out3 = Vec::new();
    reader3.read_to_end(&mut out3).unwrap();
    assert_eq!(out3, b"0123456789abcdef");
    assert_eq!(collect_remaining(reader3), b"TAIL");
}

#[test]
fn body_reader_drain_keep_alive_pipelined_and_edge_cases() {
    // Drain remaining chunked body after partial read, preserving pipelined next request.
    let wire = b"5\r\nhello\r\n5\r\nworld\r\n0\r\nX-T: 1\r\n\r\nGET /keepalive HTTP/1.1\r\n";
    let dec = BodyDecoder::new(Framing::Chunked, BodyConfig::new()).unwrap();
    let mut reader: BodyReader<_> = BodyReader::new(DripReader::new(wire, 9), dec);
    let mut first = [0u8; 3];
    assert_eq!(reader.read(&mut first).unwrap(), 3);
    assert_eq!(&first, b"hel");

    assert!(reader.drain(128).unwrap());
    assert!(reader.decoder().can_keep_alive());
    // Buffered + remaining inner bytes must reconstruct exact pipelined bytes.
    let mut pipelined = reader.buffered().to_vec();
    let (mut inner, _) = reader.into_inner();
    inner.read_to_end(&mut pipelined).unwrap();
    assert_eq!(pipelined, b"GET /keepalive HTTP/1.1\r\n");

    // Budget exhaustion returns Ok(false).
    let dec_budget = BodyDecoder::new(Framing::ContentLength(100), BodyConfig::new()).unwrap();
    let mut reader_budget: BodyReader<_> = BodyReader::new(Cursor::new(vec![b'x'; 100]), dec_budget);
    assert!(!reader_budget.drain(16).unwrap());
    assert!(!reader_budget.decoder().is_done());

    // Close-delimited returns Ok(false) without draining to EOF.
    let dec_close = BodyDecoder::new(Framing::CloseDelimited, BodyConfig::new()).unwrap();
    let mut reader_close: BodyReader<_> = BodyReader::new(Cursor::new(b"abc".as_slice()), dec_close);
    assert!(!reader_close.drain(64).unwrap());

    // Already-errored decoder returns Ok(false).
    let dec_err = BodyDecoder::new(Framing::Chunked, BodyConfig::new()).unwrap();
    let mut reader_err: BodyReader<_> = BodyReader::new(Cursor::new(b"ZZZ\r\n".as_slice()), dec_err);
    let mut tmp = [0u8; 8];
    assert!(reader_err.read(&mut tmp).is_err());
    assert!(!reader_err.drain(64).unwrap());
}

struct FlakyIntrReader<'a> {
    data: &'a [u8],
    pos: usize,
    intr_every: usize,
    calls: usize,
}

impl<'a> FlakyIntrReader<'a> {
    fn new(data: &'a [u8], intr_every: usize) -> Self {
        Self { data, pos: 0, intr_every, calls: 0 }
    }
}

impl Read for FlakyIntrReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.calls += 1;
        if self.intr_every > 0 && self.calls % self.intr_every == 1 {
            return Err(io::Error::new(ErrorKind::Interrupted, "simulated EINTR"));
        }
        if self.pos >= self.data.len() {
            return Ok(0);
        }
        let n = (self.data.len() - self.pos).min(buf.len());
        buf[..n].copy_from_slice(&self.data[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}

#[test]
fn body_reader_slice_window_and_direct_read_bypass_boundaries() {
    // 1. Large caller buffer (out.len() >= BUF) triggers guarded direct-read bypass on CL,
    //    preserving pipelined bytes in inner and retrying ErrorKind::Interrupted.
    let mut payload = Vec::new();
    for i in 0..64u8 {
        payload.extend_from_slice(&[i; 64]);
    }
    let mut wire = payload.clone();
    wire.extend_from_slice(b"GET /next HTTP/1.1\r\n");
    let dec = BodyDecoder::new(Framing::ContentLength(payload.len() as u64), BodyConfig::new()).unwrap();
    let mut reader = BodyReader::<_, BodyConfig, 64>::new(FlakyIntrReader::new(&wire, 2), dec);
    let mut out = vec![0u8; 128];
    let mut got = Vec::new();
    loop {
        let n = reader.read(&mut out).unwrap();
        if n == 0 {
            break;
        }
        got.extend_from_slice(&out[..n]);
    }
    assert_eq!(got, payload);
    assert!(reader.buffered().is_empty());
    assert_eq!(collect_remaining(reader), b"GET /next HTTP/1.1\r\n");

    // 2. Exact-fit tail read (direct <= out.len() while out.len() < BUF) reads directly without over-reading.
    let dec_tail = BodyDecoder::new(Framing::ContentLength(5), BodyConfig::new()).unwrap();
    let mut reader_tail = BodyReader::<_, BodyConfig, 64>::new(Cursor::new(b"helloPIPELINED".as_slice()), dec_tail);
    let mut small_out = [0u8; 8];
    assert_eq!(reader_tail.read(&mut small_out).unwrap(), 5);
    assert_eq!(&small_out[..5], b"hello");
    assert_eq!(reader_tail.read(&mut small_out).unwrap(), 0);
    assert!(reader_tail.buffered().is_empty());
    assert_eq!(collect_remaining(reader_tail), b"PIPELINED");

    // 3. Premature EOF on direct read returns InvalidData for both CL and Chunked PS::Data.
    let dec_eof = BodyDecoder::new(Framing::ContentLength(32), BodyConfig::new()).unwrap();
    let mut reader_eof = BodyReader::<_, BodyConfig, 16>::new(Cursor::new(b"short".as_slice()), dec_eof);
    let mut big = [0u8; 32];
    assert_eq!(reader_eof.read(&mut big).unwrap(), 5);
    assert_eq!(reader_eof.read(&mut big).unwrap_err().kind(), ErrorKind::InvalidData);

    // Chunked header in prefill leaves decoder in PS::Data with empty buffer, hitting direct read on chunk body.
    let dec_ch = BodyDecoder::new(Framing::Chunked, BodyConfig::new()).unwrap();
    let mut reader_ch = BodyReader::<_, BodyConfig, 16>::with_prefill(Cursor::new(b"0123456789abcdef\r\n0\r\n\r\nNEXT".as_slice()), dec_ch, b"10\r\n");
    let mut big_ch = [0u8; 32];
    assert_eq!(reader_ch.read(&mut big_ch).unwrap(), 16);
    assert_eq!(&big_ch[..16], b"0123456789abcdef");
    assert_eq!(reader_ch.read(&mut big_ch).unwrap(), 0);
    assert_eq!(collect_remaining(reader_ch), b"NEXT");

    // 4. Pending-free slice window over scratch (prefill > BUF) with tiny reads and mid-window drain.
    let prefill = b"10\r\n0123456789abcdef\r\n0\r\n\r\nPIPE";
    let dec_win = BodyDecoder::new(Framing::Chunked, BodyConfig::new()).unwrap();
    let mut r_win = BodyReader::<_, BodyConfig, 8>::with_prefill(Cursor::new(b"".as_slice()), dec_win, prefill);
    let mut tiny = [0u8; 3];
    let mut decoded = Vec::new();
    loop {
        let n = r_win.read(&mut tiny).unwrap();
        if n == 0 {
            break;
        }
        decoded.extend_from_slice(&tiny[..n]);
    }
    assert_eq!(decoded, b"0123456789abcdef");
    assert_eq!(r_win.buffered(), b"PIPE");

    // Mid-window drain when scratch holds unread slice window clears scratch cleanly.
    let dec_mid = BodyDecoder::new(Framing::Chunked, BodyConfig::new()).unwrap();
    let mut r_mid = BodyReader::<_, BodyConfig, 8>::with_prefill(Cursor::new(b"".as_slice()), dec_mid, b"10\r\n0123456789abcdef\r\n0\r\n\r\n");
    assert_eq!(r_mid.read(&mut tiny).unwrap(), 3);
    assert_eq!(&tiny, b"012");
    assert!(r_mid.drain(64).unwrap());
    assert!(r_mid.buffered().is_empty());
}

#[test]
fn body_reader_close_delimited_max_body_exact_and_overflow() {
    // Exact max_body followed by clean EOF succeeds.
    let cfg = BodyConfig::new().with_max_body(10);
    let dec_ok = BodyDecoder::new(Framing::CloseDelimited, cfg).unwrap();
    let mut r_ok = BodyReader::<_, BodyConfig, 4>::new(Cursor::new(b"0123456789".as_slice()), dec_ok);
    let mut out = Vec::new();
    r_ok.read_to_end(&mut out).unwrap();
    assert_eq!(out, b"0123456789");
    assert!(r_ok.decoder().is_done());

    // max_body + 1 byte must fall back to buffered path when direct_read_limit() == 0 and error with BodyTooLarge.
    let dec_ov = BodyDecoder::new(Framing::CloseDelimited, cfg).unwrap();
    let mut r_ov = BodyReader::<_, BodyConfig, 4>::new(Cursor::new(b"0123456789X".as_slice()), dec_ov);
    let mut buf = [0u8; 16];
    assert_eq!(r_ov.read(&mut buf).unwrap(), 10);
    assert_eq!(&buf[..10], b"0123456789");
    assert_eq!(r_ov.read(&mut buf).unwrap_err().kind(), ErrorKind::InvalidData);
    assert!(r_ov.decoder().is_errored());
}

#[test]
fn body_decoder_step_variable_chunks_partial_trailers_overhead_and_latching() {
    use marbhttp_body::{BodyError, Step};

    // Variable-size chunks (64B..512B) fed in both full and partial slices.
    let sizes = [64usize, 128, 73, 256, 19, 512, 100, 333];
    let mut wire = Vec::new();
    let mut expected = Vec::new();
    for (idx, &sz) in sizes.iter().enumerate() {
        let byte = b'a' + (idx as u8 % 26);
        let chunk = vec![byte; sz];
        wire.extend_from_slice(format!("{sz:x}\r\n").as_bytes());
        wire.extend_from_slice(&chunk);
        wire.extend_from_slice(b"\r\n");
        expected.extend_from_slice(&chunk);
    }
    wire.extend_from_slice(b"0\r\nX-Check: ok\r\n\r\n");

    for split in [wire.len(), 37, 113, 256] {
        let mut dec = BodyDecoder::new(Framing::Chunked, BodyConfig::new()).unwrap();
        let mut pos = 0;
        let mut out = Vec::new();
        let mut trailers = Vec::new();
        while !dec.is_done() {
            let end = (pos + split).min(wire.len());
            match dec.step(&wire[pos..end]).unwrap() {
                Step::Data { data, consumed } => {
                    out.extend_from_slice(data);
                    pos += consumed;
                }
                Step::End { trailers: t, consumed } => {
                    trailers.extend_from_slice(t);
                    pos += consumed;
                }
                Step::Incomplete { consumed } => {
                    pos += consumed;
                    assert!(end < wire.len(), "unexpected Incomplete at end of buffer");
                }
            }
        }
        assert_eq!(out, expected);
        assert_eq!(trailers, b"X-Check: ok\r\n");
        assert_eq!(pos, wire.len());
    }

    // Error latching via BodyDecoder::step_slow: once an error occurs, subsequent calls return the latched error.
    let mut dec_err = BodyDecoder::new(Framing::Chunked, BodyConfig::new()).unwrap();
    assert_eq!(dec_err.step(b"GG\r\n"), Err(BodyError::MalformedChunkSize));
    assert_eq!(dec_err.step(b"5\r\nhello\r\n0\r\n\r\n"), Err(BodyError::MalformedChunkSize));
    assert!(dec_err.is_errored());
}
