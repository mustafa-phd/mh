use marbhttp_body_secure::{Body, BodyFrame, Empty, Full, Limited, MapFrame, SizeHint};
use marbhttp_header_secure::compact_items;

compact_items! {
    #[test] fn secure_crate_reexports_body_trait_and_combinators() {
        let mut empty: Empty<&[u8], ()> = Empty::new();
        assert!(empty.is_end_stream() && empty.next_frame().unwrap().is_none());
        let mut full = Limited::new(Full::new(b"secure".as_slice()), 6);
        assert_eq!((full.size_hint(), full.next_frame(), full.next_frame()), (SizeHint::with_exact(6), Ok(Some(BodyFrame::Data(b"secure".as_slice()))), Ok(None)));
        let mut mapped = MapFrame::new(Full::new(b"abc".as_slice()), |f: BodyFrame<&'static [u8], ()>| match f { BodyFrame::Data(d) => BodyFrame::Data(&d[..2]), BodyFrame::Trailers(()) => BodyFrame::Trailers(()) });
        assert_eq!(mapped.next_frame(), Ok(Some(BodyFrame::Data(b"ab".as_slice()))));
    }

    #[cfg(feature = "std")] #[test] fn secure_body_reader_implements_body_and_collect_bounded() {
        use marbhttp_body_secure::{LengthLimitError, LimitedError, SecureBodyConfig, SecureBodyDecoder, SecureBodyReader, SecureFraming};
        use std::io::{Cursor, ErrorKind};
        let wire = b"6\r\nsecure\r\n5\r\n body\r\n0\r\nX-Digest: sha256\r\n\r\nGET /next HTTP/1.1\r\n";
        let mut reader = SecureBodyReader::<_, 64>::new(Cursor::new(&wire[..]), SecureBodyDecoder::new(SecureFraming::Chunked, SecureBodyConfig::new()).unwrap());
        let collected = reader.collect_bounded(64).unwrap();
        assert_eq!((collected.body.as_slice(), collected.trailers.as_slice(), reader.remaining_wire()), (b"secure body".as_slice(), [(b"X-Digest".to_vec(), b"sha256".to_vec())].as_slice(), b"GET /next HTTP/1.1\r\n".as_slice()));
        let mut reader_lim = SecureBodyReader::<_, 64>::new(Cursor::new(&wire[..]), SecureBodyDecoder::new(SecureFraming::Chunked, SecureBodyConfig::new()).unwrap());
        assert!(matches!(reader_lim.collect_bounded(5), Err(LimitedError::LimitExceeded(LengthLimitError { limit: 5 }))));
        let mut bad_reader = SecureBodyReader::<_, 64>::new(Cursor::new(b"2\r\nhi\r\n0\r\nHost: evil.com\r\n\r\n".as_slice()), SecureBodyDecoder::new(SecureFraming::Chunked, SecureBodyConfig::new()).unwrap());
        match bad_reader.collect_bounded(64) {
            Err(LimitedError::Inner(e)) => {
                assert_eq!(e.kind(), ErrorKind::InvalidData);
                assert_eq!(e.get_ref().and_then(|s| s.downcast_ref::<marbhttp_body_secure::SecureBodyError>()), Some(&marbhttp_body_secure::SecureBodyError::TrailerFramingHeader));
            }
            other => panic!("expected Inner(InvalidData(TrailerFramingHeader)), got {other:?}"),
        }
    }

    #[test] fn secure_crate_reexports_map_err_either_and_box_body() {
        use marbhttp_body_secure::{Either, MapErr};
        let mut e: Either<Full<&[u8]>, Empty<&[u8], ()>> = Either::Left(Full::new(b"ok".as_slice()));
        assert_eq!(e.next_frame(), Ok(Some(BodyFrame::Data(b"ok".as_slice()))));
        let mut m = MapErr::new(Full::new(b"z".as_slice()), |never| match never {});
        assert_eq!(m.next_frame(), Ok(Some(BodyFrame::Data(b"z".as_slice()))));
        #[cfg(feature = "alloc")] {
            use marbhttp_body_secure::BoxBody;
            let boxed: BoxBody<&'static [u8], (), &'static str> = Full::new(b"sec".as_slice()).map_err(|never| match never {}).boxed();
            let col = boxed.collect().collect().unwrap();
            assert_eq!(col.body.as_slice(), b"sec");
        }
    }

    #[cfg(feature = "std")] #[test] fn secure_body_writer_write_body_and_atomic_large_trailer_rollback() {
        use marbhttp_body_secure::{Framing, SecureAllowlistEncodePolicy, SecureBodyConfig, SecureBodyDecoder, SecureBodyEncoder, SecureBodyReader, TrailerAllowlist};
        use std::io::{Cursor, ErrorKind, Write};

        let wire = b"4\r\ndata\r\n0\r\nX-Ok: yes\r\n\r\n";
        let reader = SecureBodyReader::<_, 64>::new(Cursor::new(&wire[..]), SecureBodyDecoder::new(Framing::Chunked, SecureBodyConfig::new()).unwrap());
        let out_wire = SecureBodyEncoder::new(Framing::Chunked).into_writer(Vec::new()).write_body(reader).unwrap();
        assert_eq!(out_wire, wire);

        // CompactSecureBodyWriter enforces allowlist during write_body.
        let allow = TrailerAllowlist::from_slice(&[b"X-Allowed"]);
        let pol = SecureAllowlistEncodePolicy::with_allowlist(SecureBodyConfig::new(), &allow);
        let reader_bad = SecureBodyReader::<_, 64>::new(Cursor::new(&wire[..]), SecureBodyDecoder::new(Framing::Chunked, SecureBodyConfig::new()).unwrap());
        let err = pol.body_writer(Vec::new(), Framing::Chunked).write_body(reader_bad).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert_eq!(err.get_ref().and_then(|e| e.downcast_ref::<marbhttp_body_secure::EncodeError>()), Some(&marbhttp_body_secure::EncodeError::ForbiddenTrailer));

        // Atomic >2048B trailer rollback on forbidden trailer.
        let mut sink = Vec::new();
        let mut w = SecureBodyEncoder::new(Framing::Chunked).into_writer(&mut sink);
        w.write_all(b"hi").unwrap();
        let before = w.encoder().wire_written() as usize;
        let big = vec![b'a'; 3000];
        let err2 = w.finish_with_trailers([(b"X-Big".as_slice(), big.as_slice()), (b"Host".as_slice(), b"evil".as_slice())]).unwrap_err();
        assert_eq!(err2.kind(), ErrorKind::InvalidInput);
        assert_eq!(err2.get_ref().and_then(|e| e.downcast_ref::<marbhttp_body_secure::EncodeError>()), Some(&marbhttp_body_secure::EncodeError::ForbiddenTrailer));
        assert_eq!(sink.len(), before);
    }

    #[test]
    fn secure_crate_reexports_full_streaming_body_parity() {
        use marbhttp_body_secure::{BodyDataIter, BodyFrames, Chain, Fuse, InspectErr, InspectFrame, IterBody, WithTrailers};
        type TrlSlice<'a> = &'a [(&'a [u8], &'a [u8])];
        let trls: TrlSlice<'_> = &[(b"X-Sec", b"1")];
        let chained: Chain<Full<&'static [u8]>, Full<&'static [u8]>> = Full::new(b"a".as_slice()).chain(Full::new(b"b".as_slice()));
        let wt: WithTrailers<_, TrlSlice<'_>> = chained.with_trailers(trls);
        let mut count = 0usize;
        let fused: Fuse<InspectFrame<_, _>> = wt.inspect_frame(|_| count += 1).fuse();
        let mut frames: BodyFrames<_> = fused.into_frames();
        assert_eq!(frames.next(), Some(Ok(BodyFrame::Data(b"a".as_slice()))));
        assert_eq!(frames.next(), Some(Ok(BodyFrame::Data(b"b".as_slice()))));
        assert_eq!(frames.next(), Some(Ok(BodyFrame::Trailers(trls))));
        assert_eq!(frames.next(), None);
        assert_eq!(count, 3);

        let mut errs = 0usize;
        let mut data_it: BodyDataIter<InspectErr<IterBody<_>, _>> = IterBody::new([Ok(BodyFrame::<&[u8], ()>::Data(b"z".as_slice())), Err("e")].into_iter()).inspect_err(|_| errs += 1).into_data_iter();
        assert_eq!((data_it.next(), data_it.next(), errs), (Some(Ok(b"z".as_slice())), Some(Err("e")), 1));

        #[cfg(feature = "alloc")]
        {
            use marbhttp_body_secure::{LocalBoxBody, SyncBoxBody};
            let lb: LocalBoxBody<&'static [u8], (), &'static str> = Full::new(b"lb".as_slice()).map_err(|never| match never {}).boxed_local();
            let sb: SyncBoxBody<&'static [u8], (), &'static str> = Full::new(b"sb".as_slice()).map_err(|never| match never {}).boxed_sync();
            assert_eq!(lb.collect().collect().unwrap().body.as_slice(), b"lb");
            assert_eq!(sb.collect().collect().unwrap().body.as_slice(), b"sb");
        }

        #[cfg(feature = "std")]
        {
            use marbhttp_body_secure::{BodyStreamReader, Channel, ReadBody, Sender};
            use std::io::{Cursor, Read};
            let mut reader: BodyStreamReader<ReadBody<Cursor<&[u8]>, 4>> = ReadBody::<_, 4>::new(Cursor::new(b"stream".as_slice())).into_reader();
            let mut out = Vec::new();
            reader.read_to_end(&mut out).unwrap();
            assert_eq!(out.as_slice(), b"stream");

            let (tx, ch): (Sender, Channel) = Channel::new(2);
            tx.send_data(b"chan".to_vec()).unwrap();
            drop(tx);
            assert_eq!(ch.collect().collect().unwrap().body.as_slice(), b"chan");
        }
    }

    #[cfg(feature = "alloc")] #[test] fn bounded_vec_sink_reexport() {
        use marbhttp_body_secure::BoundedVecSink;
        use marbhttp_header_secure::ByteSink;
        let mut buf = Vec::new();
        let mut sink = BoundedVecSink::new(&mut buf, 16);
        sink.try_extend_from_slice(b"secure").unwrap();
        assert_eq!(sink.as_slice(), b"secure");
    }
}
