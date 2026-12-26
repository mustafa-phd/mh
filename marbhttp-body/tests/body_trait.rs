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
        assert_eq!((mapped.size_hint(), mapped.next_frame(), mapped.size_hint(), mapped.next_frame()), (SizeHint::default(), Ok(Some(BodyFrame::Data(b"ab".as_slice()))), SizeHint::with_exact(0), Ok(None)));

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
        let bad_err = w_bad.finish_with_trailers([(b"Bad Name".as_slice(), b"v".as_slice())]).unwrap_err();
        assert_eq!(bad_err.kind(), std::io::ErrorKind::InvalidInput);
        assert_eq!(bad_err.get_ref().and_then(|e| e.downcast_ref::<marbhttp_body::EncodeError>()), Some(&marbhttp_body::EncodeError::InvalidTrailerName));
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

        // Finite single-chunk body whose inner becomes exhausted when its oversized frame is rejected.
        let mut lim_full = Limited::new(Full::new(b"12345".as_slice()), 3);
        assert_eq!(lim_full.next_frame(), Err(LimitedError::LimitExceeded(LengthLimitError { limit: 3 })));
        assert!(lim_full.get_ref().is_end_stream());
        assert!(!lim_full.is_end_stream(), "Limited must not report is_end_stream() after LimitExceeded");
        assert_eq!(lim_full.next_frame(), Err(LimitedError::LimitExceeded(LengthLimitError { limit: 3 })));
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
        assert!(left.is_left() && !left.is_right() && right.is_right() && !right.is_left());
        assert_eq!((left.size_hint(), left.next_frame(), left.is_end_stream()), (SizeHint::with_exact(4), Ok(Some(BodyFrame::Data(b"left".as_slice()))), true));
        assert_eq!((right.size_hint(), right.next_frame(), right.is_end_stream()), (SizeHint::with_exact(0), Ok(None), true));

        let lim_err: LimitedError<marbhttp_body::BodyError> = LimitedError::LimitExceeded(LengthLimitError { limit: 12 });
        let inner_err: LimitedError<marbhttp_body::BodyError> = LimitedError::Inner(marbhttp_body::BodyError::Incomplete);
        assert!(core::error::Error::source(&lim_err).and_then(|e| e.downcast_ref::<LengthLimitError>()) == Some(&LengthLimitError { limit: 12 }));
        assert!(core::error::Error::source(&inner_err).and_then(|e| e.downcast_ref::<marbhttp_body::BodyError>()) == Some(&marbhttp_body::BodyError::Incomplete));
        assert!(!format!("{lim_err}").is_empty() && !format!("{inner_err}").is_empty() && format!("{lim_err}") != format!("{lim_err:?}") && format!("{inner_err}") != format!("{inner_err:?}"));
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
        assert_eq!(err.get_ref().and_then(|e| e.downcast_ref::<marbhttp_body::EncodeError>()), Some(&marbhttp_body::EncodeError::InvalidTrailerName));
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
        assert!(matches!(err, LimitedError::LimitExceeded(LengthLimitError { limit: 50 })));
        // BodyReader::drain also rejects oversized Content-Length BEFORE reading.
        assert!(!r.drain(50).unwrap());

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

    #[test]
    fn no_std_combinators_with_trailers_iter_chain_fuse_inspect_and_dyn() {
        use marbhttp_body::{BodyDataIter, BodyFrames, Chain, Fuse, InspectErr, InspectFrame, IterBody, MergeTrailers, WithTrailers};

        // 1. WithTrailers appends trailers to Full and Empty without re-polling inner after EOF.
        let trl_slice: TrailerSlice<'_> = &[(b"X-Sig", b"v1")];
        let mut wt: WithTrailers<Full<&'static [u8]>, TrailerSlice<'_>> = Full::new(b"hello".as_slice()).with_trailers(trl_slice);
        assert!(!wt.is_end_stream() && wt.size_hint() == SizeHint::with_exact(5));
        assert_eq!(wt.next_frame(), Ok(Some(BodyFrame::Data(b"hello".as_slice()))));
        assert!(!wt.is_end_stream(), "WithTrailers must report is_end_stream == false while trailers remain");
        assert_eq!(wt.next_frame(), Ok(Some(BodyFrame::Trailers(trl_slice))));
        assert!(wt.is_end_stream() && wt.size_hint() == SizeHint::with_exact(0) && wt.next_frame() == Ok(None));

        let mut wt_empty = Empty::<&'static [u8], ()>::new().with_trailers(trl_slice);
        assert!(!wt_empty.is_end_stream());
        assert_eq!(wt_empty.next_frame(), Ok(Some(BodyFrame::Trailers(trl_slice))));
        assert!(wt_empty.is_end_stream() && wt_empty.next_frame() == Ok(None));

        // Custom no_std MergeTrailers merging inner trailers + appended trailers into one frame.
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        struct TrlTag(u8);
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        struct PairTrl(u8, u8);
        impl MergeTrailers for TrlTag {
            type Output = PairTrl;
            fn merge_trailers(self, extra: Self) -> PairTrl { PairTrl(self.0, extra.0) }
            fn from_extra(extra: Self) -> PairTrl { PairTrl(0, extra.0) }
            fn into_output(self) -> Option<PairTrl> { Some(PairTrl(self.0, 0)) }
        }
        let inner_iter = IterBody::new([Ok::<_, ()>(BodyFrame::Data(b"a".as_slice())), Ok(BodyFrame::Trailers(TrlTag(1)))].into_iter());
        let mut merged = inner_iter.with_trailers(TrlTag(2));
        assert_eq!(merged.next_frame(), Ok(Some(BodyFrame::Data(b"a".as_slice()))));
        assert_eq!(merged.next_frame(), Ok(Some(BodyFrame::Trailers(PairTrl(1, 2)))));
        assert_eq!(merged.next_frame(), Ok(None));

        // 2. IterBody + BodyFrames + BodyDataIter.
        let src = [Ok::<_, &'static str>(BodyFrame::Data(b"ab".as_slice())), Ok(BodyFrame::Trailers(trl_slice)), Ok(BodyFrame::Data(b"cd".as_slice())), Err("io")];
        let mut frames_it: BodyFrames<_> = IterBody::new(src.into_iter()).into_frames();
        assert_eq!(frames_it.next(), Some(Ok(BodyFrame::Data(b"ab".as_slice()))));
        assert_eq!(frames_it.next(), Some(Ok(BodyFrame::Trailers(trl_slice))));
        assert_eq!(frames_it.next(), Some(Ok(BodyFrame::Data(b"cd".as_slice()))));
        assert_eq!(frames_it.next(), Some(Err("io")));
        assert_eq!(frames_it.next(), None);

        let mut data_it: BodyDataIter<_> = IterBody::new(src.into_iter()).into_data_iter();
        assert_eq!(data_it.next(), Some(Ok(b"ab".as_slice())));
        assert_eq!(data_it.next(), Some(Ok(b"cd".as_slice())));
        assert_eq!(data_it.next(), Some(Err("io")));
        assert_eq!(data_it.next(), None);

        // 3. Chain concatenates frames and adds SizeHint safely (including upper overflow).
        let mut chained: Chain<Full<&'static [u8]>, Full<&'static [u8]>> = Full::new(b"foo".as_slice()).chain(Full::new(b"bar".as_slice()));
        assert_eq!((chained.first_ref().size_hint(), chained.second_ref().size_hint()), (SizeHint::with_exact(3), SizeHint::with_exact(3)));
        *chained.first_mut() = Full::new(b"FOO".as_slice());
        *chained.second_mut() = Full::new(b"BAR".as_slice());
        assert_eq!(chained.size_hint(), SizeHint::with_exact(6));
        assert_eq!(chained.next_frame(), Ok(Some(BodyFrame::Data(b"FOO".as_slice()))));
        assert_eq!(chained.size_hint(), SizeHint::with_exact(3));
        assert_eq!(chained.next_frame(), Ok(Some(BodyFrame::Data(b"BAR".as_slice()))));
        assert!(chained.is_end_stream() && chained.next_frame() == Ok(None));

        struct HugeHintBody;
        impl Body for HugeHintBody {
            type Data = &'static [u8]; type Trailers = (); type Error = ();
            fn next_frame(&mut self) -> Result<Option<BodyFrame<Self::Data, Self::Trailers>>, Self::Error> { Ok(None) }
            fn size_hint(&self) -> SizeHint { SizeHint::with_exact(u64::MAX) }
        }
        let overflow_chain = HugeHintBody.chain(HugeHintBody);
        assert_eq!(overflow_chain.size_hint(), SizeHint::new(u64::MAX, None));

        // 4. Fuse stops polling inner after Ok(None).
        struct FlakyAfterEof { polls: usize }
        impl Body for FlakyAfterEof {
            type Data = &'static [u8]; type Trailers = (); type Error = &'static str;
            fn next_frame(&mut self) -> Result<Option<BodyFrame<Self::Data, Self::Trailers>>, Self::Error> {
                self.polls += 1;
                match self.polls { 1 => Ok(Some(BodyFrame::Data(b"x"))), 2 => Ok(None), _ => Err("polled after eof") }
            }
        }
        let mut fused: Fuse<FlakyAfterEof> = FlakyAfterEof { polls: 0 }.fuse();
        assert_eq!(fused.next_frame(), Ok(Some(BodyFrame::Data(b"x".as_slice()))));
        assert_eq!(fused.next_frame(), Ok(None));
        assert!(fused.is_end_stream() && fused.size_hint() == SizeHint::with_exact(0));
        assert_eq!(fused.next_frame(), Ok(None));
        assert_eq!(fused.get_ref().polls, 2);

        // 5. InspectFrame and InspectErr.
        let mut seen_bytes = 0usize;
        let mut insp: InspectFrame<_, _> = Full::new(b"1234".as_slice()).inspect_frame(|f| if let Some(d) = f.data_ref() { seen_bytes += d.len(); });
        assert_eq!(insp.next_frame(), Ok(Some(BodyFrame::Data(b"1234".as_slice()))));
        assert_eq!(insp.next_frame(), Ok(None));
        assert_eq!(seen_bytes, 4);

        let mut seen_err = 0u32;
        let mut insp_err: InspectErr<_, _> = IterBody::new([Err::<BodyFrame<&'static [u8], ()>, u32>(7)].into_iter()).inspect_err(|&e| seen_err = e);
        assert_eq!(insp_err.next_frame(), Err(7));
        assert_eq!(seen_err, 7);

        // 6. Body remains 100% dyn-compatible.
        let mut concrete = Full::new(b"dyn".as_slice());
        let dyn_body: &mut dyn Body<Data = &'static [u8], Trailers = (), Error = core::convert::Infallible> = &mut concrete;
        assert_eq!(dyn_body.size_hint(), SizeHint::with_exact(3));
        assert_eq!(dyn_body.next_frame(), Ok(Some(BodyFrame::Data(b"dyn".as_slice()))));
        assert!(dyn_body.is_end_stream());
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn alloc_local_and_sync_box_body_and_with_trailers_merge() {
        extern crate alloc;
        use alloc::rc::Rc;
        use marbhttp_body::{IterBody, LocalBoxBody, SyncBoxBody};

        // !Send body holding Rc<Vec<u8>> erased into LocalBoxBody.
        struct RcBody(Option<Rc<alloc::vec::Vec<u8>>>);
        impl Body for RcBody {
            type Data = alloc::vec::Vec<u8>; type Trailers = (); type Error = &'static str;
            fn next_frame(&mut self) -> Result<Option<BodyFrame<Self::Data, Self::Trailers>>, Self::Error> { Ok(self.0.take().map(|rc| BodyFrame::Data((*rc).clone()))) }
            fn is_end_stream(&self) -> bool { self.0.is_none() }
            fn size_hint(&self) -> SizeHint { SizeHint::with_exact(self.0.as_ref().map_or(0, |v| v.len() as u64)) }
        }
        let local: LocalBoxBody<alloc::vec::Vec<u8>, (), &'static str> = RcBody(Some(Rc::new(b"local-rc".to_vec()))).boxed_local();
        assert_eq!(local.size_hint(), SizeHint::with_exact(8));
        let col_local = local.collect().collect().unwrap();
        assert_eq!(col_local.body.as_slice(), b"local-rc");

        // SyncBoxBody satisfies Send + Sync.
        fn assert_send_sync<T: Send + Sync>(_: &T) {}
        let sync_box: SyncBoxBody<&'static [u8], (), &'static str> = Full::new(b"sync-box".as_slice()).map_err(|never| match never {}).boxed_sync();
        assert_send_sync(&sync_box);
        assert_eq!(sync_box.size_hint(), SizeHint::with_exact(8));
        let col_sync = sync_box.collect().collect().unwrap();
        assert_eq!(col_sync.body.as_slice(), b"sync-box");

        // WithTrailers merges Vec<OwnedTrailer> inner trailers with appended trailers into ONE frame.
        let inner_trls = alloc::vec![(b"X-Inner".to_vec(), b"1".to_vec())];
        let extra_trls = alloc::vec![(b"X-Extra".to_vec(), b"2".to_vec())];
        let mut merged = IterBody::new([Ok::<_, ()>(BodyFrame::Data(b"body".as_slice())), Ok(BodyFrame::Trailers(inner_trls))].into_iter()).with_trailers(extra_trls);
        assert_eq!(merged.next_frame(), Ok(Some(BodyFrame::Data(b"body".as_slice()))));
        assert_eq!(
            merged.next_frame(),
            Ok(Some(BodyFrame::Trailers(alloc::vec![(b"X-Inner".to_vec(), b"1".to_vec()), (b"X-Extra".to_vec(), b"2".to_vec())])))
        );
        assert_eq!(merged.next_frame(), Ok(None));

        // WithTrailers merging Vec<OwnedTrailer> with borrowed slice trailers.
        let slice_extra: &[(&[u8], &[u8])] = &[(b"X-Slice", b"3")];
        let col_merged = IterBody::new([Ok::<_, ()>(BodyFrame::Data(b"hi".as_slice())), Ok(BodyFrame::Trailers(alloc::vec![(b"X-A".to_vec(), b"1".to_vec())]))].into_iter())
            .with_trailers(slice_extra)
            .collect()
            .collect()
            .unwrap();
        assert_eq!(col_merged.body.as_slice(), b"hi");
        assert_eq!(col_merged.trailers.as_slice(), [(b"X-A".to_vec(), b"1".to_vec()), (b"X-Slice".to_vec(), b"3".to_vec())].as_slice());
    }

    #[cfg(feature = "std")]
    #[test]
    fn std_read_body_with_trailers_into_body_writer() {
        use marbhttp_body::{decode_chunked_with_trailers, BodyConfig, BodyEncoder, BodyWriter, Framing, ReadBody, TrailerIter};
        use std::io::Cursor;

        // ReadBody with small 4-byte chunks + WithTrailers -> BodyWriter::write_body -> valid chunked wire + trailers.
        let rb = ReadBody::<_, 4>::with_exact_len(Cursor::new(b"hello world".as_slice()), 11);
        assert_eq!(rb.size_hint(), SizeHint::with_exact(11));
        let trailers: &[(&[u8], &[u8])] = &[(b"X-Digest", b"sha256"), (b"X-End", b"ok")];
        let wire = BodyWriter::new(Vec::new(), BodyEncoder::new(Framing::Chunked)).write_body(rb.with_trailers(trailers)).unwrap();
        let mut decoded = Vec::new();
        let dec = decode_chunked_with_trailers(&wire, &BodyConfig::new(), |c| decoded.extend_from_slice(c)).unwrap();
        let trls: Vec<_> = TrailerIter::new(dec.trailers, BodyConfig::new()).map(|r| r.unwrap()).collect();
        assert_eq!(decoded.as_slice(), b"hello world");
        assert_eq!(trls.len(), 2);
        assert_eq!((trls[0].name, trls[0].value, trls[1].name, trls[1].value), (b"X-Digest".as_slice(), b"sha256".as_slice(), b"X-End".as_slice(), b"ok".as_slice()));

        // ReadBody exact-len rejects excess trailing bytes and premature EOF instead of silently truncating.
        let mut rb_excess = ReadBody::<_, 3>::with_exact_len(Cursor::new(b"abcdef".as_slice()), 4);
        assert_eq!(rb_excess.next_frame().unwrap(), Some(BodyFrame::Data(b"abc".to_vec())));
        assert_eq!(rb_excess.size_hint(), SizeHint::with_exact(1));
        assert_eq!(rb_excess.next_frame().unwrap(), Some(BodyFrame::Data(b"d".to_vec())));
        assert!(!rb_excess.is_end_stream() && rb_excess.size_hint() == SizeHint::with_exact(0));
        let excess_err = rb_excess.next_frame().unwrap_err();
        assert_eq!(excess_err.kind(), std::io::ErrorKind::InvalidData);
        assert_eq!(excess_err.get_ref().and_then(|e| e.downcast_ref::<marbhttp_body::BodyError>()), Some(&marbhttp_body::BodyError::BodyTooLarge));
        assert!(rb_excess.is_end_stream() && rb_excess.next_frame().unwrap().is_none());

        let mut rb_short = ReadBody::<_, 4>::with_exact_len(Cursor::new(b"ab".as_slice()), 5);
        assert_eq!(rb_short.next_frame().unwrap(), Some(BodyFrame::Data(b"ab".to_vec())));
        let short_err = rb_short.next_frame().unwrap_err();
        assert_eq!(short_err.kind(), std::io::ErrorKind::UnexpectedEof);
        assert_eq!(short_err.get_ref().and_then(|e| e.downcast_ref::<marbhttp_body::BodyError>()), Some(&marbhttp_body::BodyError::Incomplete));
        assert!(rb_short.is_end_stream() && rb_short.next_frame().unwrap().is_none());

        let mut rb_zero_ok = ReadBody::<_, 8>::with_exact_len(Cursor::new(b"".as_slice()), 0);
        assert_eq!(rb_zero_ok.size_hint(), SizeHint::with_exact(0));
        assert!(rb_zero_ok.next_frame().unwrap().is_none() && rb_zero_ok.is_end_stream());

        let mut rb_zero_excess = ReadBody::<_, 8>::with_exact_len(Cursor::new(b"unused".as_slice()), 0);
        let zero_err = rb_zero_excess.next_frame().unwrap_err();
        assert_eq!(zero_err.kind(), std::io::ErrorKind::InvalidData);
        assert_eq!(zero_err.get_ref().and_then(|e| e.downcast_ref::<marbhttp_body::BodyError>()), Some(&marbhttp_body::BodyError::BodyTooLarge));
        assert!(rb_zero_excess.is_end_stream());
    }

    #[cfg(feature = "std")]
    #[test]
    fn std_body_stream_reader_streams_limited_body_reader_and_captures_trailers() {
        use marbhttp_body::{BodyConfig, BodyDecoder, BodyReader, BodyStreamReader, Framing};
        use std::io::{BufRead, Cursor, Read};

        let wire = b"5\r\nhello\r\n6\r\n world\r\n0\r\nX-Check: ok\r\nX-Two: 2\r\n\r\n";
        let reader = BodyReader::<_, _, 16>::new(Cursor::new(&wire[..]), BodyDecoder::new(Framing::Chunked, BodyConfig::new()).unwrap());
        let mut stream_reader: BodyStreamReader<_> = reader.limited(32).into_reader();

        // Incremental 3-byte Read + BufRead without whole-body buffering.
        let mut out = Vec::new();
        let mut small = [0u8; 3];
        let first = stream_reader.read(&mut small).unwrap();
        out.extend_from_slice(&small[..first]);
        loop {
            let chunk = stream_reader.fill_buf().unwrap();
            if chunk.is_empty() { break; }
            let n = chunk.len().min(4);
            out.extend_from_slice(&chunk[..n]);
            stream_reader.consume(n);
        }
        assert_eq!(out.as_slice(), b"hello world");
        assert_eq!(stream_reader.trailers(), [(b"X-Check".to_vec(), b"ok".to_vec()), (b"X-Two".to_vec(), b"2".to_vec())].as_slice());
        assert_eq!(stream_reader.take_trailers().len(), 2);
        assert!(stream_reader.trailers().is_empty());

        // LimitedError::LimitExceeded propagates cleanly as std::io::Error.
        let reader_over = BodyReader::<_, _, 16>::new(Cursor::new(&wire[..]), BodyDecoder::new(Framing::Chunked, BodyConfig::new()).unwrap());
        let mut limited_reader = reader_over.limited(4).into_reader();
        let mut sink = Vec::new();
        let err = limited_reader.read_to_end(&mut sink).unwrap_err();
        let inner = err.get_ref().and_then(|e| e.downcast_ref::<LimitedError<std::io::Error>>());
        assert!(matches!(inner, Some(LimitedError::LimitExceeded(LengthLimitError { limit: 4 }))));
    }

    #[cfg(feature = "std")]
    #[test]
    fn std_channel_and_sender_backpressure_ordering_and_abort() {
        use marbhttp_body::{Channel, Sender};
        use std::io::{self, ErrorKind};
        use std::sync::mpsc::TrySendError;

        // 1. Bounded backpressure with try_send_data and try_send_trailers.
        let (tx, mut ch): (Sender, Channel) = Channel::new(2);
        assert!(tx.try_send_data(b"1".to_vec()).is_ok());
        assert!(tx.try_send_trailers(vec![(b"X-T".to_vec(), b"1".to_vec())]).is_ok());
        assert_eq!(tx.try_send_data(b"3".to_vec()), Err(TrySendError::Full(())));
        assert_eq!(tx.try_send_trailers(vec![(b"X-T2".to_vec(), b"2".to_vec())]), Err(TrySendError::Full(())));
        assert_eq!(ch.next_frame().unwrap(), Some(BodyFrame::Data(b"1".to_vec())));
        assert!(tx.try_send_data(b"3".to_vec()).is_ok());
        drop(tx);
        assert_eq!(ch.next_frame().unwrap(), Some(BodyFrame::Trailers(vec![(b"X-T".to_vec(), b"1".to_vec())])));
        assert_eq!(ch.next_frame().unwrap(), Some(BodyFrame::Data(b"3".to_vec())));
        assert_eq!(ch.next_frame().unwrap(), None);
        assert!(ch.is_end_stream() && ch.size_hint() == SizeHint::with_exact(0));
        let (tx_disc, ch_disc): (Sender, Channel) = Channel::new(1);
        drop(ch_disc);
        assert_eq!(tx_disc.try_send_trailers(vec![(b"X-D".to_vec(), b"0".to_vec())]), Err(TrySendError::Disconnected(())));

        // 2. Cross-thread streaming of data frames + trailers in order.
        let (tx2, ch2): (Sender, Channel) = Channel::new(2);
        let producer = std::thread::spawn(move || {
            tx2.send_data(b"chunk-1-".to_vec()).unwrap();
            tx2.send_data(b"chunk-2-".to_vec()).unwrap();
            tx2.send_data(b"chunk-3".to_vec()).unwrap();
            tx2.send_trailers(vec![(b"X-Done".to_vec(), b"yes".to_vec())]).unwrap();
        });
        let collected = ch2.collect().collect().unwrap();
        producer.join().unwrap();
        assert_eq!(collected.body.as_slice(), b"chunk-1-chunk-2-chunk-3");
        assert_eq!(collected.trailers.as_slice(), [(b"X-Done".to_vec(), b"yes".to_vec())].as_slice());

        // 3. Explicit abort error delivered in order after queued frames.
        let (tx3, mut ch3): (Sender, Channel) = Channel::new(4);
        tx3.send_data(b"before-abort".to_vec()).unwrap();
        tx3.abort(io::Error::new(ErrorKind::BrokenPipe, "upstream reset")).unwrap();
        assert_eq!(ch3.next_frame().unwrap(), Some(BodyFrame::Data(b"before-abort".to_vec())));
        let abort_err = ch3.next_frame().unwrap_err();
        assert_eq!(abort_err.kind(), ErrorKind::BrokenPipe);
        assert!(ch3.is_end_stream() && ch3.next_frame().unwrap().is_none());
    }

    #[cfg(feature = "alloc")] #[test] fn bounded_vec_sink_reexport() {
        use marbhttp_body::BoundedVecSink;
        use marbhttp_header_secure::ByteSink;
        let mut buf = Vec::new();
        let mut sink = BoundedVecSink::new(&mut buf, 8);
        sink.try_extend_from_slice(b"body").unwrap();
        assert_eq!(sink.as_slice(), b"body");
    }

    #[cfg(feature = "std")] #[test] fn body_reader_collect_bounded_direct_read_syncs_decoder_on_errors_and_eof() {
        use marbhttp_body::{BodyConfig, BodyDecoder, BodyReader, Framing};
        use std::io::{self, ErrorKind, Read};

        struct ScriptedReader { steps: std::collections::VecDeque<io::Result<Vec<u8>>> }
        impl Read for ScriptedReader {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                let Some(step) = self.steps.pop_front() else { return Ok(0); };
                match step {
                    Ok(chunk) => {
                        let n = chunk.len().min(buf.len());
                        buf[..n].copy_from_slice(&chunk[..n]);
                        if n < chunk.len() { self.steps.push_front(Ok(chunk[n..].to_vec())); }
                        Ok(n)
                    }
                    Err(e) => Err(e),
                }
            }
        }

        // 1. Partial 4B read then WouldBlock on ContentLength(10) with pipelined follow-up request:
        // decoder counters must advance by 4 so retrying does not over-read into pipelined bytes.
        let mut r_wb = BodyReader::<_, _, 64>::new(
            ScriptedReader { steps: std::collections::VecDeque::from([Ok(b"0123".to_vec()), Err(io::Error::new(ErrorKind::WouldBlock, "wait")), Ok(b"456789GET /next HTTP/1.1\r\n".to_vec())]) },
            BodyDecoder::new(Framing::ContentLength(10), BodyConfig::new()).unwrap(),
        );
        let err_wb = r_wb.collect_bounded(64).unwrap_err();
        assert!(matches!(err_wb, LimitedError::Inner(ref e) if e.kind() == ErrorKind::WouldBlock));
        assert_eq!((r_wb.decoder().remaining(), r_wb.decoder().total_decoded(), r_wb.decoder().wire_read()), (Some(6), 4, 4));
        let rest = r_wb.collect_bounded(64).unwrap();
        assert_eq!((rest.body.as_slice(), r_wb.decoder().remaining(), r_wb.decoder().total_decoded(), r_wb.decoder().wire_read()), (b"456789".as_slice(), Some(0), 10, 10));
        let mut pipelined = r_wb.remaining_wire().to_vec();
        let (mut inner, _) = r_wb.into_inner();
        inner.read_to_end(&mut pipelined).unwrap();
        assert_eq!(pipelined, b"GET /next HTTP/1.1\r\n");

        // 2. Partial read then non-transient ConnectionReset: decoder reflects exact bytes read.
        let mut r_rst = BodyReader::<_, _, 64>::new(
            ScriptedReader { steps: std::collections::VecDeque::from([Ok(b"abcd".to_vec()), Err(io::Error::new(ErrorKind::ConnectionReset, "reset"))]) },
            BodyDecoder::new(Framing::ContentLength(10), BodyConfig::new()).unwrap(),
        );
        let err_rst = r_rst.collect_bounded(64).unwrap_err();
        assert!(matches!(err_rst, LimitedError::Inner(ref e) if e.kind() == ErrorKind::ConnectionReset));
        assert_eq!((r_rst.decoder().remaining(), r_rst.decoder().total_decoded(), r_rst.decoder().wire_read()), (Some(6), 4, 4));

        // 3. Premature EOF after 4B on ContentLength(10): decoder reflects exact bytes read and InvalidData(BodyError::Incomplete).
        let mut r_eof = BodyReader::<_, _, 64>::new(
            ScriptedReader { steps: std::collections::VecDeque::from([Ok(b"wxyz".to_vec())]) },
            BodyDecoder::new(Framing::ContentLength(10), BodyConfig::new()).unwrap(),
        );
        let err_eof = r_eof.collect_bounded(64).unwrap_err();
        assert!(matches!(err_eof, LimitedError::Inner(ref e) if e.kind() == ErrorKind::InvalidData && e.get_ref().and_then(|s| s.downcast_ref::<marbhttp_body::BodyError>()) == Some(&marbhttp_body::BodyError::Incomplete)));
        assert_eq!((r_eof.decoder().remaining(), r_eof.decoder().total_decoded(), r_eof.decoder().wire_read(), r_eof.decoder().is_errored()), (Some(0), 4, 4, true));
    }

    #[cfg(feature = "std")] #[test] fn body_writer_write_body_no_body_close_delimited_and_empty_final_chunk() {
        use marbhttp_body::{BodyEncoder, BodyWriter, Framing};
        use std::io::ErrorKind;

        let no_body_ok = BodyWriter::new(Vec::new(), BodyEncoder::new(Framing::NoBody)).write_body(Empty::<&[u8], ()>::new()).unwrap();
        assert!(no_body_ok.is_empty());
        let no_body_err = BodyWriter::new(Vec::new(), BodyEncoder::new(Framing::NoBody)).write_body(Full::new(b"x".as_slice())).unwrap_err();
        assert_eq!(no_body_err.kind(), ErrorKind::InvalidInput);
        assert_eq!(no_body_err.get_ref().and_then(|e| e.downcast_ref::<marbhttp_body::EncodeError>()), Some(&marbhttp_body::EncodeError::LengthOverflow));

        let close_wire = BodyWriter::new(Vec::new(), BodyEncoder::new(Framing::CloseDelimited)).write_body(Full::new(b"eof-stream".as_slice())).unwrap();
        assert_eq!(close_wire, b"eof-stream");

        struct EmptyFinalDataBody { yielded: bool }
        impl Body for EmptyFinalDataBody {
            type Data = &'static [u8]; type Trailers = (); type Error = core::convert::Infallible;
            fn next_frame(&mut self) -> Result<Option<BodyFrame<Self::Data, Self::Trailers>>, Self::Error> {
                if self.yielded { return Ok(None); }
                self.yielded = true;
                Ok(Some(BodyFrame::Data(b"")))
            }
            fn is_end_stream(&self) -> bool { self.yielded }
        }
        let chunked_empty_final = BodyWriter::new(Vec::new(), BodyEncoder::new(Framing::Chunked)).write_body(EmptyFinalDataBody { yielded: false }).unwrap();
        assert_eq!(chunked_empty_final, b"0\r\n\r\n");
    }

    #[test] fn limited_eof_latching_map_frame_size_hint_and_combinator_accessors() {
        use marbhttp_body::{BodyDataIter, BodyFrames, Chain, Fuse, InspectErr, InspectFrame, IterBody, MapErr, WithTrailers};

        // 1. Limited latches EOF without re-polling a non-fusing inner body.
        struct NonFusingBody { polls: usize }
        impl Body for NonFusingBody {
            type Data = &'static [u8]; type Trailers = (); type Error = &'static str;
            fn next_frame(&mut self) -> Result<Option<BodyFrame<Self::Data, Self::Trailers>>, Self::Error> {
                self.polls += 1;
                match self.polls { 1 => Ok(Some(BodyFrame::Data(b"ok"))), 2 => Ok(None), _ => Err("polled after eof") }
            }
        }
        let mut lim = Limited::new(NonFusingBody { polls: 0 }, 10);
        assert_eq!(lim.limit(), 10);
        assert_eq!(lim.next_frame(), Ok(Some(BodyFrame::Data(b"ok".as_slice()))));
        assert_eq!(lim.remaining(), 8);
        assert_eq!(lim.next_frame(), Ok(None));
        assert!(lim.is_end_stream() && lim.size_hint() == SizeHint::with_exact(0));
        assert_eq!(lim.next_frame(), Ok(None));
        assert_eq!(lim.get_ref().polls, 2, "Limited must stay latched at EOF without re-polling inner");
        assert_eq!(lim.into_inner().polls, 2);

        // 2. MapFrame::size_hint returns unbounded before EOF (even if mapper expands/shrinks/converts frames) and exact(0) at EOF.
        let mut expanded = Full::new(b"a".as_slice()).map_frame(|f| match f {
            BodyFrame::Data(_) => BodyFrame::data(b"expanded-payload".as_slice()),
            BodyFrame::Trailers(()) => BodyFrame::trailers(()),
        });
        assert_eq!(expanded.size_hint(), SizeHint::default());
        assert_eq!(expanded.get_ref().size_hint(), SizeHint::with_exact(1));
        assert_eq!(expanded.next_frame(), Ok(Some(BodyFrame::data(b"expanded-payload".as_slice()))));
        assert!(expanded.is_end_stream() && expanded.size_hint() == SizeHint::with_exact(0));
        assert!(expanded.into_inner().is_end_stream());

        // 3. Previously untested public constructors & accessors on BodyFrame, Empty, Full, MapErr, WithTrailers, IterBody, Chain, Fuse, InspectFrame, InspectErr, BodyFrames, BodyDataIter.
        assert_eq!(BodyFrame::<&[u8], u8>::data(b"d"), BodyFrame::Data(b"d".as_slice()));
        assert_eq!(BodyFrame::<&[u8], u8>::trailers(9), BodyFrame::Trailers(9));
        let mut empty_def: Empty<&[u8], ()> = Empty::default();
        let mut full_def: Full<&[u8], ()> = Full::default();
        assert!(empty_def.is_end_stream() && empty_def.next_frame() == Ok(None));
        assert!(full_def.is_end_stream() && full_def.next_frame() == Ok(None));

        let mut me = MapErr::new(Full::new(b"m".as_slice()), |n: core::convert::Infallible| match n {});
        assert_eq!(me.get_ref().size_hint(), SizeHint::with_exact(1));
        assert_eq!(me.get_mut().size_hint(), SizeHint::with_exact(1));
        assert_eq!(me.into_inner().size_hint(), SizeHint::with_exact(1));

        let mut wt = WithTrailers::new(Full::new(b"w".as_slice()), ());
        assert_eq!(wt.get_ref().size_hint(), SizeHint::with_exact(1));
        assert_eq!(wt.get_mut().size_hint(), SizeHint::with_exact(1));
        assert_eq!(wt.into_inner().size_hint(), SizeHint::with_exact(1));

        let mut ib = IterBody::new([Ok::<_, ()>(BodyFrame::<_, ()>::Data(b"i".as_slice()))].into_iter());
        assert_eq!(ib.get_ref().len(), 1);
        assert_eq!(ib.get_mut().len(), 1);
        assert_eq!(ib.into_inner().len(), 1);

        let mut ch = Chain::new(Full::new(b"aa".as_slice()), Full::new(b"bbb".as_slice()));
        assert_eq!((ch.first_ref().size_hint(), ch.second_ref().size_hint()), (SizeHint::with_exact(2), SizeHint::with_exact(3)));
        assert_eq!((ch.first_mut().size_hint(), ch.second_mut().size_hint()), (SizeHint::with_exact(2), SizeHint::with_exact(3)));
        let (f1, f2) = ch.into_inner();
        assert_eq!((f1.size_hint(), f2.size_hint()), (SizeHint::with_exact(2), SizeHint::with_exact(3)));

        let mut fz = Fuse::new(Full::new(b"f".as_slice()));
        assert_eq!(fz.get_mut().size_hint(), SizeHint::with_exact(1));
        assert_eq!(fz.into_inner().size_hint(), SizeHint::with_exact(1));

        let mut inf = InspectFrame::new(Full::new(b"if".as_slice()), |_: &BodyFrame<&[u8], ()>| {});
        assert!(!inf.is_end_stream() && inf.size_hint() == SizeHint::with_exact(2));
        assert_eq!((inf.get_ref().size_hint(), inf.get_mut().size_hint()), (SizeHint::with_exact(2), SizeHint::with_exact(2)));
        assert_eq!(inf.into_inner().size_hint(), SizeHint::with_exact(2));

        let mut ine = InspectErr::new(Full::new(b"ie".as_slice()), |_: &core::convert::Infallible| {});
        assert!(!ine.is_end_stream() && ine.size_hint() == SizeHint::with_exact(2));
        assert_eq!((ine.get_ref().size_hint(), ine.get_mut().size_hint()), (SizeHint::with_exact(2), SizeHint::with_exact(2)));
        assert_eq!(ine.into_inner().size_hint(), SizeHint::with_exact(2));

        let mut bf = BodyFrames::new(Full::new(b"bf".as_slice()));
        assert_eq!((bf.get_ref().size_hint(), bf.get_mut().size_hint()), (SizeHint::with_exact(2), SizeHint::with_exact(2)));
        assert_eq!(bf.into_inner().size_hint(), SizeHint::with_exact(2));

        let mut bd = BodyDataIter::new(Full::new(b"bd".as_slice()));
        assert_eq!((bd.get_ref().size_hint(), bd.get_mut().size_hint()), (SizeHint::with_exact(2), SizeHint::with_exact(2)));
        assert_eq!(bd.into_inner().size_hint(), SizeHint::with_exact(2));
    }

    #[cfg(feature = "std")] #[test] fn std_io_adapter_accessors_and_sender_try_send_trailers() {
        use marbhttp_body::{BodyStreamReader, Channel, ReadBody, Sender};
        use std::io::Cursor;
        use std::sync::mpsc::TrySendError;

        let mut rb = ReadBody::<_, 8>::new(Cursor::new(b"hi".as_slice()));
        assert_eq!(rb.get_ref().position(), 0);
        rb.get_mut().set_position(1);
        assert_eq!(rb.into_inner().position(), 1);

        let mut bsr = BodyStreamReader::new(Full::new(b"sr".as_slice()));
        assert_eq!((bsr.get_ref().size_hint(), bsr.get_mut().size_hint()), (SizeHint::with_exact(2), SizeHint::with_exact(2)));
        assert_eq!(bsr.into_inner().size_hint(), SizeHint::with_exact(2));

        let (tx, mut ch): (Sender, Channel) = Channel::new(1);
        let tx_clone = tx.clone();
        assert!(tx.try_send_trailers(vec![(b"X-T".to_vec(), b"1".to_vec())]).is_ok());
        assert_eq!(tx_clone.try_send_trailers(vec![]), Err(TrySendError::Full(())));
        assert_eq!(ch.next_frame().unwrap(), Some(BodyFrame::Trailers(vec![(b"X-T".to_vec(), b"1".to_vec())])));
        drop(ch);
        assert_eq!(tx_clone.try_send_trailers(vec![]), Err(TrySendError::Disconnected(())));
    }
}
