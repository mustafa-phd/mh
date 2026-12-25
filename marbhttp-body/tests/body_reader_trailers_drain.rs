#![cfg(feature = "std")]

use std::io::{self, Cursor, ErrorKind, Read};

use marbhttp_body::{BodyConfig, BodyDecoder, BodyError, BodyReader, Framing, Step};
use marbhttp_header_secure::compact_items;

compact_items! {
    struct DripReader<'a> { data: &'a [u8], pos: usize, step: usize }
    impl<'a> DripReader<'a> { fn new(data: &'a [u8], step: usize) -> Self { Self { data, pos: 0, step } } }
    impl Read for DripReader<'_> { fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> { if self.pos >= self.data.len() { return Ok(0); } let n = (self.data.len() - self.pos).min(self.step).min(buf.len()); buf[..n].copy_from_slice(&self.data[self.pos..self.pos + n]); self.pos += n; Ok(n) } }
    fn collect_remaining<R: Read, P: marbhttp_body::BodyPolicy, const BUF: usize>(reader: BodyReader<R, P, BUF>) -> Vec<u8> { let mut rem = reader.buffered().to_vec(); let (mut inner, _) = reader.into_inner(); inner.read_to_end(&mut rem).unwrap(); rem }
    struct FlakyIntrReader<'a> { data: &'a [u8], pos: usize, intr_every: usize, calls: usize }
    impl<'a> FlakyIntrReader<'a> { fn new(data: &'a [u8], intr_every: usize) -> Self { Self { data, pos: 0, intr_every, calls: 0 } } }
    impl Read for FlakyIntrReader<'_> { fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> { self.calls += 1; if self.intr_every > 0 && self.calls % self.intr_every == 1 { return Err(io::Error::new(ErrorKind::Interrupted, "simulated EINTR")); } else if self.pos >= self.data.len() { return Ok(0); } let n = (self.data.len() - self.pos).min(buf.len()); buf[..n].copy_from_slice(&self.data[self.pos..self.pos + n]); self.pos += n; Ok(n) } }

    #[test] fn body_reader_preserves_trailers_and_take_trailers() {
        let wire = b"5\r\nhello\r\n0\r\nX-Digest: sha256=abc\r\nServer-Timing: db;dur=5\r\n\r\nGET /next HTTP/1.1\r\n";
        let mut reader: BodyReader<_> = BodyReader::new(DripReader::new(wire, 7), BodyDecoder::new(Framing::Chunked, BodyConfig::new()).unwrap());
        let mut body = Vec::new(); reader.read_to_end(&mut body).unwrap();
        assert_eq!(body, b"hello");
        assert_eq!(reader.trailers(), &[(b"X-Digest".to_vec(), b"sha256=abc".to_vec()), (b"Server-Timing".to_vec(), b"db;dur=5".to_vec())]);
        let taken = reader.take_trailers(); assert!(taken.len() == 2 && reader.trailers().is_empty());
        assert_eq!(collect_remaining(reader), b"GET /next HTTP/1.1\r\n");
    }

    #[test] fn body_reader_spills_valid_8kib_trailer_line_and_16kib_block_with_default_4k_buf() {
        let (val1, val2) = (vec![b'a'; 8185], vec![b'b'; 8180]);
        let wire = [b"3\r\nabc\r\n0\r\nX-Big: ".as_slice(), &val1, b"\r\nX-Two: ", &val2, b"\r\n\r\nNEXT"].concat();
        let mut reader: BodyReader<_> = BodyReader::new(Cursor::new(wire), BodyDecoder::new(Framing::Chunked, BodyConfig::new()).unwrap());
        let mut body = Vec::new(); reader.read_to_end(&mut body).unwrap();
        assert_eq!((body.as_slice(), reader.trailers().len()), (b"abc".as_slice(), 2));
        assert_eq!((&reader.trailers()[0], &reader.trailers()[1]), (&(b"X-Big".to_vec(), val1), &(b"X-Two".to_vec(), val2)));
        assert_eq!(collect_remaining(reader), b"NEXT");
    }

    #[test] fn body_reader_rejects_trailer_line_over_policy_limit() {
        let wire = [b"0\r\nX-Big: ".as_slice(), &vec![b'z'; 8186], b"\r\n\r\n"].concat();
        let mut reader: BodyReader<_> = BodyReader::new(Cursor::new(wire), BodyDecoder::new(Framing::Chunked, BodyConfig::new()).unwrap());
        let mut body = Vec::new(); assert_eq!(reader.read_to_end(&mut body).unwrap_err().kind(), ErrorKind::InvalidData);
    }

    #[test] fn body_reader_with_prefill_le_and_gt_buf_preserves_order() {
        let mut r1 = BodyReader::<_, BodyConfig, 16>::with_prefill(Cursor::new(b"worldPIPELINED".as_slice()), BodyDecoder::new(Framing::ContentLength(10), BodyConfig::new()).unwrap(), b"hello");
        let mut o1 = Vec::new(); r1.read_to_end(&mut o1).unwrap();
        assert!(o1 == b"helloworld" && r1.buffered().is_empty() && collect_remaining(r1) == b"PIPELINED");
        let mut r2 = BodyReader::<_, BodyConfig, 8>::with_prefill(Cursor::new(b"HTTP/1.1\r\n".as_slice()), BodyDecoder::new(Framing::Chunked, BodyConfig::new()).unwrap(), b"5\r\nhello\r\n5\r\nworld\r\n0\r\n\r\nGET /2 ");
        let mut o2 = Vec::new(); r2.read_to_end(&mut o2).unwrap();
        assert_eq!((o2.as_slice(), r2.buffered()), (b"helloworld".as_slice(), b"GET /2 ".as_slice()));
        let mut r3 = BodyReader::<_, BodyConfig, 8>::with_prefill(Cursor::new(b"abcdef\r\n0\r\n\r\nTAIL".as_slice()), BodyDecoder::new(Framing::Chunked, BodyConfig::new()).unwrap(), b"10\r\n0123456789");
        let mut o3 = Vec::new(); r3.read_to_end(&mut o3).unwrap();
        assert_eq!((o3.as_slice(), collect_remaining(r3).as_slice()), (b"0123456789abcdef".as_slice(), b"TAIL".as_slice()));
    }

    #[test] fn body_reader_drain_keep_alive_pipelined_and_edge_cases() {
        let wire = b"5\r\nhello\r\n5\r\nworld\r\n0\r\nX-T: 1\r\n\r\nGET /keepalive HTTP/1.1\r\n";
        let mut reader: BodyReader<_> = BodyReader::new(DripReader::new(wire, 9), BodyDecoder::new(Framing::Chunked, BodyConfig::new()).unwrap());
        let mut first = [0u8; 3]; assert_eq!((reader.read(&mut first).unwrap(), &first), (3, b"hel"));
        assert!(reader.drain(128).unwrap() && reader.decoder().can_keep_alive() && collect_remaining(reader) == b"GET /keepalive HTTP/1.1\r\n");
        let mut r_b: BodyReader<_> = BodyReader::new(Cursor::new(vec![b'x'; 100]), BodyDecoder::new(Framing::ContentLength(100), BodyConfig::new()).unwrap());
        assert!(!r_b.drain(16).unwrap() && !r_b.decoder().is_done());
        let mut r_c: BodyReader<_> = BodyReader::new(Cursor::new(b"abc".as_slice()), BodyDecoder::new(Framing::CloseDelimited, BodyConfig::new()).unwrap());
        assert!(!r_c.drain(64).unwrap());
        let mut r_e: BodyReader<_> = BodyReader::new(Cursor::new(b"ZZZ\r\n".as_slice()), BodyDecoder::new(Framing::Chunked, BodyConfig::new()).unwrap());
        assert!(r_e.read(&mut [0u8; 8]).is_err() && !r_e.drain(64).unwrap());
    }

    #[test] fn body_reader_slice_window_and_direct_read_bypass_boundaries() {
        let mut payload = Vec::new(); for i in 0..64u8 { payload.extend_from_slice(&[i; 64]); }
        let mut wire = payload.clone(); wire.extend_from_slice(b"GET /next HTTP/1.1\r\n");
        let mut reader = BodyReader::<_, BodyConfig, 64>::new(FlakyIntrReader::new(&wire, 2), BodyDecoder::new(Framing::ContentLength(payload.len() as u64), BodyConfig::new()).unwrap());
        let (mut out, mut got) = (vec![0u8; 128], Vec::new());
        loop { let n = reader.read(&mut out).unwrap(); if n == 0 { break; } got.extend_from_slice(&out[..n]); }
        assert!(got == payload && reader.buffered().is_empty() && collect_remaining(reader) == b"GET /next HTTP/1.1\r\n");

        let mut rt = BodyReader::<_, BodyConfig, 64>::new(Cursor::new(b"helloPIPELINED".as_slice()), BodyDecoder::new(Framing::ContentLength(5), BodyConfig::new()).unwrap());
        let mut sm = [0u8; 8]; assert_eq!(rt.read(&mut sm).unwrap(), 5); assert_eq!(&sm[..5], b"hello"); assert_eq!(rt.read(&mut sm).unwrap(), 0);
        assert!(rt.buffered().is_empty() && collect_remaining(rt) == b"PIPELINED");

        let mut re = BodyReader::<_, BodyConfig, 16>::new(Cursor::new(b"short".as_slice()), BodyDecoder::new(Framing::ContentLength(32), BodyConfig::new()).unwrap());
        let mut big = [0u8; 32]; assert_eq!((re.read(&mut big).unwrap(), re.read(&mut big).unwrap_err().kind()), (5, ErrorKind::InvalidData));

        let mut rc = BodyReader::<_, BodyConfig, 16>::with_prefill(Cursor::new(b"0123456789abcdef\r\n0\r\n\r\nNEXT".as_slice()), BodyDecoder::new(Framing::Chunked, BodyConfig::new()).unwrap(), b"10\r\n");
        let mut bc = [0u8; 32]; assert_eq!(rc.read(&mut bc).unwrap(), 16); assert_eq!(&bc[..16], b"0123456789abcdef"); assert_eq!(rc.read(&mut bc).unwrap(), 0);
        assert_eq!(collect_remaining(rc), b"NEXT");

        let mut rw = BodyReader::<_, BodyConfig, 8>::with_prefill(Cursor::new(b"".as_slice()), BodyDecoder::new(Framing::Chunked, BodyConfig::new()).unwrap(), b"10\r\n0123456789abcdef\r\n0\r\n\r\nPIPE");
        let (mut tiny, mut dec_out) = ([0u8; 3], Vec::new());
        loop { let n = rw.read(&mut tiny).unwrap(); if n == 0 { break; } dec_out.extend_from_slice(&tiny[..n]); }
        assert_eq!((dec_out.as_slice(), rw.buffered()), (b"0123456789abcdef".as_slice(), b"PIPE".as_slice()));

        let mut rm = BodyReader::<_, BodyConfig, 8>::with_prefill(Cursor::new(b"".as_slice()), BodyDecoder::new(Framing::Chunked, BodyConfig::new()).unwrap(), b"10\r\n0123456789abcdef\r\n0\r\n\r\n");
        assert_eq!((rm.read(&mut tiny).unwrap(), &tiny), (3, b"012"));
        assert!(rm.drain(64).unwrap() && rm.buffered().is_empty());
    }

    #[test] fn body_reader_close_delimited_max_body_exact_and_overflow() {
        let cfg = BodyConfig::new().with_max_body(10);
        let mut r_ok = BodyReader::<_, BodyConfig, 4>::new(Cursor::new(b"0123456789".as_slice()), BodyDecoder::new(Framing::CloseDelimited, cfg).unwrap());
        let mut out = Vec::new(); r_ok.read_to_end(&mut out).unwrap();
        assert!(out == b"0123456789" && r_ok.decoder().is_done());
        let mut r_ov = BodyReader::<_, BodyConfig, 4>::new(Cursor::new(b"0123456789X".as_slice()), BodyDecoder::new(Framing::CloseDelimited, cfg).unwrap());
        let mut buf = [0u8; 16]; assert_eq!((r_ov.read(&mut buf).unwrap(), &buf[..10]), (10, b"0123456789".as_slice()));
        assert!(r_ov.read(&mut buf).unwrap_err().kind() == ErrorKind::InvalidData && r_ov.decoder().is_errored());
    }

    #[test] fn body_decoder_step_variable_chunks_partial_trailers_overhead_and_latching() {
        let (mut wire, mut expected) = (Vec::new(), Vec::new());
        for (idx, &sz) in [64usize, 128, 73, 256, 19, 512, 100, 333].iter().enumerate() {
            let chunk = vec![b'a' + (idx as u8 % 26); sz];
            wire.extend_from_slice(format!("{sz:x}\r\n").as_bytes()); wire.extend_from_slice(&chunk); wire.extend_from_slice(b"\r\n"); expected.extend_from_slice(&chunk);
        }
        wire.extend_from_slice(b"0\r\nX-Check: ok\r\n\r\n");
        for split in [wire.len(), 37, 113, 256] {
            let (mut dec, mut pos, mut out, mut trailers) = (BodyDecoder::new(Framing::Chunked, BodyConfig::new()).unwrap(), 0, Vec::new(), Vec::new());
            while !dec.is_done() {
                let end = (pos + split).min(wire.len());
                match dec.step(&wire[pos..end]).unwrap() {
                    Step::Data { data, consumed } => { out.extend_from_slice(data); pos += consumed; }
                    Step::End { trailers: t, consumed } => { trailers.extend_from_slice(t); pos += consumed; }
                    Step::Incomplete { consumed } => { pos += consumed; assert!(end < wire.len(), "unexpected Incomplete at end of buffer"); }
                }
            }
            assert_eq!((out.as_slice(), trailers.as_slice(), pos), (expected.as_slice(), b"X-Check: ok\r\n".as_slice(), wire.len()));
        }
        let mut dec_err = BodyDecoder::new(Framing::Chunked, BodyConfig::new()).unwrap();
        assert_eq!((dec_err.step(b"GG\r\n"), dec_err.step(b"5\r\nhello\r\n0\r\n\r\n"), dec_err.is_errored()), (Err(BodyError::MalformedChunkSize), Err(BodyError::MalformedChunkSize), true));
    }
}
