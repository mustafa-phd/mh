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
    assert_eq!(reader.buffered(), b"PIPELINED");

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

#[test]
fn body_reader_direct_read_and_scratch_pending_invariants() {
    // 1. Direct-read CL (out.len() >= BUF) preserves pipelined bytes without over-reading.
    let mut wire = vec![b'A'; 40];
    wire.extend_from_slice(b"NEXT");
    let dec = BodyDecoder::new(Framing::ContentLength(40), BodyConfig::new()).unwrap();
    let mut r = BodyReader::<_, BodyConfig, 16>::new(Cursor::new(wire.as_slice()), dec);
    let mut big = [0u8; 64];
    assert_eq!(r.read(&mut big).unwrap(), 40);
    assert_eq!(&big[..40], &[b'A'; 40]);
    assert_eq!(r.read(&mut big).unwrap(), 0);
    assert_eq!(collect_remaining(r), b"NEXT");

    // 2. Direct-read CloseDelimited enforces max_body overflow cleanly.
    let dec_cd = BodyDecoder::new(Framing::CloseDelimited, BodyConfig::new().with_max_body(20)).unwrap();
    let mut r_cd = BodyReader::<_, BodyConfig, 16>::new(Cursor::new([b'B'; 21].as_slice()), dec_cd);
    let err = r_cd.read(&mut big).unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);

    // 3. Zero-alloc pending inside scratch (prefill > BUF, tiny out reads) + drain mid-pending.
    let prefill = b"a\r\n0123456789\r\n0\r\n\r\nPIPE";
    let dec_sc = BodyDecoder::new(Framing::Chunked, BodyConfig::new()).unwrap();
    let mut r_sc = BodyReader::<_, BodyConfig, 8>::with_prefill(Cursor::new(b"".as_slice()), dec_sc, prefill);
    let mut tiny = [0u8; 3];
    assert_eq!(r_sc.read(&mut tiny).unwrap(), 3);
    assert_eq!(&tiny, b"012");
    assert_eq!(r_sc.buffered(), b"0\r\n\r\nPIPE");
    assert!(r_sc.drain(64).unwrap());
    assert_eq!(r_sc.buffered(), b"PIPE");
}
