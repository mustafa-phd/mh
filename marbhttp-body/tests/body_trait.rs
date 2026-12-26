#[path = "common/hash.rs"]
mod hash_util;
use hash_util::assert_hash_eq;
use marbhttp_body::{Body, BodyFrame, Empty, Full, LengthLimitError, Limited, LimitedError, MapFrame, SizeHint};
use marbhttp_header_secure::compact_items;

compact_items! {
    type TrailerSlice<'a> = &'a [(&'a [u8], &'a [u8])];
    struct MultiFrameBody<'a> { frames: &'a [BodyFrame<&'a [u8], TrailerSlice<'a>>], idx: usize }
    impl<'a> Body for MultiFrameBody<'a> {
        type Data = &'a [u8]; type Trailers = TrailerSlice<'a>; type Error = &'static str;
        fn next_frame(&mut self) -> Result<Option<BodyFrame<Self::Data, Self::Trailers>>, Self::Error> { let Some(&f) = self.frames.get(self.idx) else { return Ok(None); }; self.idx += 1; Ok(Some(f)) }
        fn is_end_stream(&self) -> bool { self.idx >= self.frames.len() }
        fn size_hint(&self) -> SizeHint { SizeHint::with_exact(self.frames[self.idx..].iter().map(|f| match f { BodyFrame::Data(d) => d.len() as u64, BodyFrame::Trailers(_) => 0 }).sum()) }
    }

    #[test] fn body_empty_full_limited_and_map_frame_no_std_core() {
        let mut empty: Empty<&[u8], ()> = Empty::new();
        assert!(empty.is_end_stream() && empty.size_hint() == SizeHint::with_exact(0) && empty.next_frame() == Ok(None));
        let mut full = Full::new(b"hello world".as_slice());
        assert!(!full.is_end_stream() && full.size_hint() == SizeHint::with_exact(11));
        assert_eq!(full.next_frame(), Ok(Some(BodyFrame::Data(b"hello world".as_slice()))));
        assert!(full.is_end_stream() && full.size_hint() == SizeHint::with_exact(0) && full.next_frame() == Ok(None));
        let mut empty_full = Full::new(b"".as_slice());
        assert!(empty_full.is_end_stream() && empty_full.next_frame() == Ok(None));

        let trls: &[(&[u8], &[u8])] = &[(b"X-Sig", b"ok")];
        let frames = [BodyFrame::Data(b"hel".as_slice()), BodyFrame::Data(b"lo".as_slice()), BodyFrame::Trailers(trls)];
        let mut lim_ok = Limited::new(MultiFrameBody { frames: &frames, idx: 0 }, 5);
        assert_eq!((lim_ok.size_hint(), lim_ok.next_frame(), lim_ok.remaining()), (SizeHint::with_exact(5), Ok(Some(BodyFrame::Data(b"hel".as_slice()))), 2));
        assert_eq!((lim_ok.next_frame(), lim_ok.remaining(), lim_ok.next_frame(), lim_ok.next_frame()), (Ok(Some(BodyFrame::Data(b"lo".as_slice()))), 0, Ok(Some(BodyFrame::Trailers(trls))), Ok(None)));

        let mut lim_over = Limited::new(MultiFrameBody { frames: &frames, idx: 0 }, 4);
        assert_eq!((lim_over.size_hint().upper, lim_over.next_frame(), lim_over.next_frame()), (Some(4), Ok(Some(BodyFrame::Data(b"hel".as_slice()))), Err(LimitedError::LimitExceeded(LengthLimitError { limit: 4 }))));

        let mut mapped = MapFrame::new(Full::new(b"abc".as_slice()), |f: BodyFrame<&'static [u8], ()>| match f { BodyFrame::Data(d) => BodyFrame::Data(&d[..2]), BodyFrame::Trailers(()) => BodyFrame::Trailers(()) });
        assert_eq!((mapped.size_hint(), mapped.next_frame(), mapped.next_frame()), (SizeHint::with_exact(3), Ok(Some(BodyFrame::Data(b"ab".as_slice()))), Ok(None)));

        assert_hash_eq(LengthLimitError { limit: 10 }); assert_hash_eq(LimitedError::<u8>::LimitExceeded(LengthLimitError { limit: 10 }));
        assert_hash_eq(BodyFrame::<&[u8], ()>::Data(b"x")); assert_hash_eq(Empty::<&[u8], ()>::new()); assert_hash_eq(Full::new(b"hi".as_slice()));

        let df: BodyFrame<&[u8], TrailerSlice<'_>> = BodyFrame::Data(b"chunk");
        assert!(df.is_data() && !df.is_trailers() && df.data_ref() == Some(&b"chunk".as_slice()) && df.trailers_ref().is_none() && df.into_data() == Ok(b"chunk".as_slice()) && df.into_trailers() == Err(df));
        let tf: BodyFrame<&[u8], TrailerSlice<'_>> = BodyFrame::Trailers(trls);
        assert!(!tf.is_data() && tf.is_trailers() && tf.data_ref().is_none() && tf.trailers_ref() == Some(&trls) && tf.into_trailers() == Ok(trls) && tf.into_data() == Err(tf));

        let mut lim_mut = Limited::new(MultiFrameBody { frames: &frames, idx: 0 }, 10); lim_mut.get_mut().idx = 1;
        assert_eq!(lim_mut.next_frame(), Ok(Some(BodyFrame::Data(b"lo".as_slice()))));
        let mut map_mut = MapFrame::new(MultiFrameBody { frames: &frames, idx: 0 }, |f| f); map_mut.get_mut().idx = 2;
        assert_eq!(map_mut.next_frame(), Ok(Some(BodyFrame::Trailers(trls))));

        struct FailingBody;
        impl Body for FailingBody { type Data = &'static [u8]; type Trailers = (); type Error = &'static str; fn next_frame(&mut self) -> Result<Option<BodyFrame<Self::Data, Self::Trailers>>, Self::Error> { Err("boom") } }
        assert_eq!(Limited::new(FailingBody, 16).next_frame(), Err(LimitedError::Inner("boom")));
    }

    #[cfg(feature = "alloc")] #[test] fn body_collect_combinator_collects_data_and_trailers() {
        let trls: &[(&[u8], &[u8])] = &[(b"X-Digest", b"sha256"), (b"X-Note", b"done")];
        let frames = [BodyFrame::Data(b"hello ".as_slice()), BodyFrame::Data(b"world".as_slice()), BodyFrame::Trailers(trls)];
        let collected = MultiFrameBody { frames: &frames, idx: 0 }.collect().collect().unwrap();
        assert_eq!((collected.body.as_slice(), collected.trailers.as_slice()), (b"hello world".as_slice(), [(b"X-Digest".to_vec(), b"sha256".to_vec()), (b"X-Note".to_vec(), b"done".to_vec())].as_slice()));
        assert_hash_eq(collected);
        let full_col = Full::new(b"exact".as_slice()).collect().collect().unwrap();
        assert!(full_col.body == b"exact" && full_col.trailers.is_empty());
        let empty_col = Empty::<&[u8], ()>::new().collect().collect().unwrap();
        assert!(empty_col.body.is_empty() && empty_col.trailers.is_empty());
    }

    #[cfg(feature = "std")] #[test] fn body_reader_implements_body_and_collect_bounded_preserving_pipelined_wire() {
        use marbhttp_body::{BodyConfig, BodyDecoder, BodyReader, Framing};
        use std::io::Cursor;
        let wire = b"5\r\nhello\r\n6\r\n world\r\n0\r\nX-Check: ok\r\n\r\nGET /next HTTP/1.1\r\n";
        let mut reader = BodyReader::<_, _, 64>::new(Cursor::new(&wire[..]), BodyDecoder::new(Framing::Chunked, BodyConfig::new()).unwrap());
        let collected = reader.collect_bounded(64).unwrap();
        assert_eq!((collected.body.as_slice(), collected.trailers.as_slice(), reader.remaining_wire()), (b"hello world".as_slice(), [(b"X-Check".to_vec(), b"ok".to_vec())].as_slice(), b"GET /next HTTP/1.1\r\n".as_slice()));
        let mut reader2 = BodyReader::<_, _, 64>::new(Cursor::new(&wire[..]), BodyDecoder::new(Framing::Chunked, BodyConfig::new()).unwrap());
        assert!(matches!(reader2.collect_bounded(4), Err(LimitedError::LimitExceeded(LengthLimitError { limit: 4 }))));
        let mut cl_reader = BodyReader::<_, _, 32>::new(Cursor::new(b"0123456789PIPE".as_slice()), BodyDecoder::new(Framing::ContentLength(10), BodyConfig::new()).unwrap());
        assert_eq!(cl_reader.size_hint(), SizeHint::with_exact(10));
        let cl_col = Limited::new(&mut cl_reader, 10).collect().collect().unwrap();
        assert!(cl_col.body == b"0123456789" && cl_col.trailers.is_empty() && cl_reader.remaining_wire() == b"PIPE");
    }

    #[cfg(feature = "std")] #[test] fn body_writer_finish_with_trailers_small_large_and_invalid() {
        use marbhttp_body::{decode_chunked_with_trailers, BodyConfig, BodyEncoder, BodyWriter, Framing, TrailerIter};
        use std::io::Write;
        let mut w = BodyWriter::new(Vec::new(), BodyEncoder::new(Framing::Chunked));
        w.write_all(b"hello").unwrap();
        let wire = w.finish_with_trailers([(b"X-Sig".as_slice(), b"abc".as_slice())]).unwrap();
        let mut body = Vec::new();
        let dec = decode_chunked_with_trailers(&wire, &BodyConfig::new(), |c| body.extend_from_slice(c)).unwrap();
        let trls: Vec<_> = TrailerIter::new(dec.trailers, BodyConfig::new()).map(|r| r.unwrap()).collect();
        assert!(body == b"hello" && trls.len() == 1 && (trls[0].name, trls[0].value) == (b"X-Sig".as_slice(), b"abc".as_slice()));

        let big_val = vec![b'x'; 3000];
        let mut w_big = BodyWriter::new(Vec::new(), BodyEncoder::new(Framing::Chunked));
        w_big.write_all(b"hi").unwrap();
        let wire_big = w_big.finish_with_trailers([(b"X-Big-1".as_slice(), big_val.as_slice()), (b"X-Big-2".as_slice(), big_val.as_slice())]).unwrap();
        let mut body_big = Vec::new();
        let dec_big = decode_chunked_with_trailers(&wire_big, &BodyConfig::new(), |c| body_big.extend_from_slice(c)).unwrap();
        let trls_big: Vec<_> = TrailerIter::new(dec_big.trailers, BodyConfig::new()).map(|r| r.unwrap()).collect();
        assert!(body_big == b"hi" && trls_big.len() == 2 && trls_big[0].value.len() == 3000 && trls_big[1].value.len() == 3000);

        let mut w_bad = BodyWriter::new(Vec::new(), BodyEncoder::new(Framing::Chunked));
        w_bad.write_all(b"ok").unwrap();
        assert_eq!(w_bad.finish_with_trailers([(b"Bad Name".as_slice(), b"v".as_slice())]).unwrap_err().kind(), std::io::ErrorKind::InvalidInput);
    }

    #[test] fn limited_latches_after_limit_exceeded_without_repolling_inner() {
        struct CountingBody { polls: usize }
        impl Body for CountingBody {
            type Data = &'static [u8]; type Trailers = (); type Error = &'static str;
            fn next_frame(&mut self) -> Result<Option<BodyFrame<Self::Data, Self::Trailers>>, Self::Error> { self.polls += 1; Ok(Some(BodyFrame::Data(b"12345"))) }
        }
        let mut lim = Limited::new(CountingBody { polls: 0 }, 3);
        assert_eq!(lim.next_frame(), Err(LimitedError::LimitExceeded(LengthLimitError { limit: 3 })));
        assert_eq!(lim.get_ref().polls, 1);
        assert_eq!(lim.next_frame(), Err(LimitedError::LimitExceeded(LengthLimitError { limit: 3 })));
        assert_eq!(lim.get_ref().polls, 1, "Limited must stay latched and not re-poll inner after LimitExceeded");
        assert!(!lim.is_end_stream());
    }

    #[test] fn body_combinators_map_err_and_either_no_std() {
        use marbhttp_body::{Either, MapErr};
        struct ErrBody;
        impl Body for ErrBody {
            type Data = &'static [u8]; type Trailers = (); type Error = u32;
            fn next_frame(&mut self) -> Result<Option<BodyFrame<Self::Data, Self::Trailers>>, Self::Error> { Err(42) }
        }
        let mut mapped = ErrBody.map_err(|e| e + 1);
        assert_eq!(mapped.next_frame(), Err(43));
        let mut ok_mapped = MapErr::new(Full::new(b"hi".as_slice()), |_| 0u8);
        assert_eq!((ok_mapped.size_hint(), ok_mapped.next_frame(), ok_mapped.is_end_stream()), (SizeHint::with_exact(2), Ok(Some(BodyFrame::Data(b"hi".as_slice()))), true));

        let mut left: Either<Full<&[u8]>, Empty<&[u8], ()>> = Either::Left(Full::new(b"left".as_slice()));
        let mut right: Either<Full<&[u8]>, Empty<&[u8], ()>> = Either::Right(Empty::new());
        assert_eq!((left.size_hint(), left.next_frame(), left.is_end_stream()), (SizeHint::with_exact(4), Ok(Some(BodyFrame::Data(b"left".as_slice()))), true));
        assert_eq!((right.size_hint(), right.next_frame(), right.is_end_stream()), (SizeHint::with_exact(0), Ok(None), true));
    }

    #[cfg(feature = "alloc")] #[test] fn box_body_type_erasure_and_collect() {
        use marbhttp_body::BoxBody;
        let boxed: BoxBody<&'static [u8], (), &'static str> = Full::new(b"boxed".as_slice()).map_err(|never| match never {}).boxed();
        assert_eq!(boxed.size_hint(), SizeHint::with_exact(5));
        let collected = boxed.collect().collect().unwrap();
        assert!(collected.body == b"boxed" && collected.trailers.is_empty());
        let empty_boxed: BoxBody<&'static [u8], (), &'static str> = Empty::<&'static [u8], ()>::new().map_err(|never| match never {}).boxed();
        assert!(empty_boxed.is_end_stream());
    }

    #[cfg(feature = "std")] #[test] fn body_writer_finish_with_trailers_is_atomic_above_2048_bytes() {
        use marbhttp_body::{BodyEncoder, BodyWriter, Framing};
        use std::io::{ErrorKind, Write};
        let mut out = Vec::new();
        let mut w = BodyWriter::new(&mut out, BodyEncoder::new(Framing::Chunked));
        w.write_all(b"ok").unwrap();
        let before_len = w.encoder().wire_written() as usize;
        let big_ok = vec![b'a'; 3000];
        let err = w.finish_with_trailers([(b"X-Large".as_slice(), big_ok.as_slice()), (b"Bad Name".as_slice(), b"v".as_slice())]).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert_eq!(out.len(), before_len, "0 bytes of trailer block may reach inner writer on validation error even when >2048B");
    }

    #[cfg(feature = "std")] #[test] fn body_writer_write_body_streams_data_trailers_and_errors() {
        use marbhttp_body::{decode_chunked_with_trailers, BodyConfig, BodyDecoder, BodyEncoder, BodyReader, BodyWriter, Framing, TrailerIter};
        use std::io::{self, Cursor, ErrorKind};

        // Stream a chunked BodyReader (with data + trailers) directly into a chunked BodyWriter.
        let src_wire = b"5\r\nhello\r\n6\r\n world\r\n0\r\nX-Sig: sha256\r\n\r\n";
        let reader = BodyReader::<_, _, 64>::new(Cursor::new(&src_wire[..]), BodyDecoder::new(Framing::Chunked, BodyConfig::new()).unwrap());
        let wire = BodyWriter::new(Vec::new(), BodyEncoder::new(Framing::Chunked)).write_body(reader).unwrap();
        let mut body = Vec::new();
        let dec = decode_chunked_with_trailers(&wire, &BodyConfig::new(), |c| body.extend_from_slice(c)).unwrap();
        let trls: Vec<_> = TrailerIter::new(dec.trailers, BodyConfig::new()).map(|r| r.unwrap()).collect();
        assert_eq!((body.as_slice(), trls.len(), trls[0].name, trls[0].value), (b"hello world".as_slice(), 1, b"X-Sig".as_slice(), b"sha256".as_slice()));

        // Stream Full into Content-Length BodyWriter.
        let cl_wire = BodyWriter::new(Vec::new(), BodyEncoder::new(Framing::ContentLength(5))).write_body(Full::new(b"exact".as_slice())).unwrap();
        assert_eq!(cl_wire, b"exact");

        // Propagate io::Error kind from inner Body.
        struct IoErrBody;
        impl Body for IoErrBody {
            type Data = Vec<u8>; type Trailers = (); type Error = io::Error;
            fn next_frame(&mut self) -> Result<Option<BodyFrame<Self::Data, Self::Trailers>>, Self::Error> { Err(io::Error::new(ErrorKind::BrokenPipe, "pipe")) }
        }
        let err = BodyWriter::new(Vec::new(), BodyEncoder::new(Framing::Chunked)).write_body(IoErrBody).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::BrokenPipe);
    }

    #[cfg(feature = "std")]
    #[test]
    fn wave36a_body_reader_and_writer_hot_paths() {
        use marbhttp_body::{BodyConfig, BodyDecoder, BodyEncoder, BodyReader, BodyWriter, Framing};
        use std::io::{self, Cursor, Read, Write};
        use std::sync::atomic::{AtomicUsize, Ordering};

        // 1. BodyReader::collect_bounded rejects Content-Length > max_bytes BEFORE doing any I/O.
        struct PanicOnRead;
        impl Read for PanicOnRead {
            fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
                panic!("collect_bounded must reject oversized Content-Length before reading");
            }
        }
        let mut r = BodyReader::<_, _, 64>::new(PanicOnRead, BodyDecoder::new(Framing::ContentLength(100), BodyConfig::new()).unwrap());
        let err = r.collect_bounded(50).unwrap_err();
        assert!(matches!(err, LimitedError::LimitExceeded(_)));

        // 2. BodyReader::read coalesces multiple already-buffered small chunks into one read() call.
        let chunked = b"2\r\nab\r\n2\r\ncd\r\n2\r\nef\r\n0\r\n\r\n";
        let mut r2 = BodyReader::<_, _, 64>::new(Cursor::new(&chunked[..]), BodyDecoder::new(Framing::Chunked, BodyConfig::new()).unwrap());
        let mut out = [0u8; 16];
        let n = r2.read(&mut out).unwrap();
        assert_eq!(&out[..n], b"abcdef");
        assert_eq!(r2.read(&mut out).unwrap(), 0);

        // 3. BodyReader::read_to_end direct-reads Content-Length payload into destination Vec.
        let payload = vec![b'x'; 5000];
        let mut r3 = BodyReader::<_, _, 64>::new(Cursor::new(payload.as_slice()), BodyDecoder::new(Framing::ContentLength(5000), BodyConfig::new()).unwrap());
        let mut dst = Vec::new();
        assert_eq!(r3.read_to_end(&mut dst).unwrap(), 5000);
        assert_eq!(dst, payload);

        // 4. BodyWriter counts underlying write calls: non-chunked, small chunked, and single-frame write_body coalescing.
        struct CountingWriter {
            buf: Vec<u8>,
            writes: AtomicUsize,
        }
        impl CountingWriter {
            fn new() -> Self { Self { buf: Vec::new(), writes: AtomicUsize::new(0) } }
        }
        impl Write for CountingWriter {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                self.writes.fetch_add(1, Ordering::Relaxed);
                self.buf.extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> io::Result<()> { Ok(()) }
        }

        // Small chunked write (<=116 and <=500) coalesces into a single underlying write call.
        let mut cw = BodyWriter::new(CountingWriter::new(), BodyEncoder::new(Framing::Chunked));
        cw.write_all(b"hello").unwrap();
        assert_eq!(cw.get_ref().writes.load(Ordering::Relaxed), 1);
        cw.write_all(&[b'y'; 200]).unwrap();
        assert_eq!(cw.get_ref().writes.load(Ordering::Relaxed), 2);
        let inner = cw.finish().unwrap();
        assert_eq!(inner.writes.load(Ordering::Relaxed), 3);

        // Single-frame Full body into chunked BodyWriter coalesces chunk + final 0\r\n\r\n into 1 write!
        let cw2 = BodyWriter::new(CountingWriter::new(), BodyEncoder::new(Framing::Chunked))
            .write_body(Full::new(b"single-frame".as_slice()))
            .unwrap();
        assert_eq!(cw2.writes.load(Ordering::Relaxed), 1);
        assert_eq!(cw2.buf, b"c\r\nsingle-frame\r\n0\r\n\r\n");

        // Non-chunked Content-Length BodyWriter writes directly in 1 call.
        let mut cw3 = BodyWriter::new(CountingWriter::new(), BodyEncoder::new(Framing::ContentLength(5)));
        cw3.write_all(b"exact").unwrap();
        assert_eq!(cw3.get_ref().writes.load(Ordering::Relaxed), 1);
        assert_eq!(cw3.finish().unwrap().buf, b"exact");
    }
}
