use marbhttp_body_secure::{Body, BodyFrame, Empty, Full, Limited, MapFrame, SizeHint};
#[test]
fn secure_crate_reexports_body_trait_and_combinators() {
    let mut empty: Empty<&[u8], ()> = Empty::new();
    assert!(empty.is_end_stream() && empty.next_frame().unwrap().is_none());
    let mut full = Limited::new(Full::new(b"secure".as_slice()), 6);
    assert_eq!((full.size_hint(), full.next_frame(), full.next_frame()), (SizeHint::with_exact(6), Ok(Some(BodyFrame::Data(b"secure".as_slice()))), Ok(None)));
    let mut mapped = MapFrame::new(Full::new(b"abc".as_slice()), |f: BodyFrame<&'static [u8], ()>| match f {
        BodyFrame::Data(d) => BodyFrame::Data(&d[..2]),
        BodyFrame::Trailers(()) => BodyFrame::Trailers(()),
    });
    assert_eq!(mapped.next_frame(), Ok(Some(BodyFrame::Data(b"ab".as_slice()))));
}

#[cfg(feature = "std")]
fn mk_sec_reader(wire: &[u8]) -> marbhttp_body_secure::SecureBodyReader<std::io::Cursor<&[u8]>, 64> {
    marbhttp_body_secure::SecureBodyReader::new(
        std::io::Cursor::new(wire),
        marbhttp_body_secure::SecureBodyDecoder::new(marbhttp_body_secure::SecureFraming::Chunked, marbhttp_body_secure::SecureBodyConfig::new()).unwrap(),
    )
}

#[cfg(feature = "std")]
#[test]
fn secure_body_reader_implements_body_and_collect_bounded() {
    use marbhttp_body_secure::{LengthLimitError, LimitedError};
    use std::io::ErrorKind;
    let wire = b"6\r\nsecure\r\n5\r\n body\r\n0\r\nX-Digest: sha256\r\n\r\nGET /next HTTP/1.1\r\n";
    let mut reader = mk_sec_reader(wire);
    let collected = reader.collect_bounded(64).unwrap();
    assert_eq!(
        (collected.body.as_slice(), collected.trailers.as_slice(), reader.remaining_wire()),
        (b"secure body".as_slice(), [(b"X-Digest".to_vec(), b"sha256".to_vec())].as_slice(), b"GET /next HTTP/1.1\r\n".as_slice())
    );
    assert!(matches!(mk_sec_reader(wire).collect_bounded(5), Err(LimitedError::LimitExceeded(LengthLimitError { limit: 5 }))));
    match mk_sec_reader(b"2\r\nhi\r\n0\r\nHost: evil.com\r\n\r\n").collect_bounded(64) {
        Err(LimitedError::Inner(e)) => crate::common::io::assert_io_err(&e, ErrorKind::InvalidData, &marbhttp_body_secure::SecureBodyError::TrailerFramingHeader),
        other => panic!("expected Inner(InvalidData(TrailerFramingHeader)), got {other:?}"),
    }
}

#[test]
fn secure_crate_reexports_map_err_either_and_box_body() {
    use marbhttp_body_secure::{Either, MapErr};
    let mut e: Either<Full<&[u8]>, Empty<&[u8], ()>> = Either::Left(Full::new(b"ok".as_slice()));
    assert_eq!(e.next_frame(), Ok(Some(BodyFrame::Data(b"ok".as_slice()))));
    let mut m = MapErr::new(Full::new(b"z".as_slice()), |never| match never {});
    assert_eq!(m.next_frame(), Ok(Some(BodyFrame::Data(b"z".as_slice()))));
    #[cfg(feature = "alloc")]
    {
        use marbhttp_body_secure::BoxBody;
        let boxed: BoxBody<&'static [u8], (), &'static str> = Full::new(b"sec".as_slice()).map_err(|never| match never {}).boxed();
        assert_eq!(boxed.collect().collect().unwrap().body.as_slice(), b"sec");
    }
}

#[cfg(feature = "std")]
#[test]
fn secure_body_writer_write_body_and_atomic_large_trailer_rollback() {
    use marbhttp_body_secure::{Framing, SecureAllowlistEncodePolicy, SecureBodyConfig, SecureBodyEncoder, TrailerAllowlist};
    use std::io::{ErrorKind, Write};

    let wire = b"4\r\ndata\r\n0\r\nX-Ok: yes\r\n\r\n";
    assert_eq!(SecureBodyEncoder::new(Framing::Chunked).into_writer(Vec::new()).write_body(mk_sec_reader(wire)).unwrap(), wire);

    // CompactSecureBodyWriter enforces allowlist during write_body.
    let allow = TrailerAllowlist::from_slice(&[b"X-Allowed"]);
    let err = SecureAllowlistEncodePolicy::with_allowlist(SecureBodyConfig::new(), &allow).body_writer(Vec::new(), Framing::Chunked).write_body(mk_sec_reader(wire)).unwrap_err();
    crate::common::io::assert_io_err(&err, ErrorKind::InvalidInput, &marbhttp_body_secure::EncodeError::ForbiddenTrailer);

    // Atomic >2048B trailer rollback on forbidden trailer.
    let mut sink = Vec::new();
    let mut w = SecureBodyEncoder::new(Framing::Chunked).into_writer(&mut sink);
    w.write_all(b"hi").unwrap();
    let before = w.encoder().wire_written() as usize;
    let big = vec![b'a'; 3000];
    let err2 = w.finish_with_trailers([(b"X-Big".as_slice(), big.as_slice()), (b"Host".as_slice(), b"evil".as_slice())]).unwrap_err();
    crate::common::io::assert_io_err(&err2, ErrorKind::InvalidInput, &marbhttp_body_secure::EncodeError::ForbiddenTrailer);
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

#[cfg(feature = "alloc")]
#[test]
fn bounded_vec_sink_reexport() {
    use marbhttp_body_secure::BoundedVecSink;
    use marbhttp_header_secure::ByteSink;
    let mut buf = Vec::new();
    let mut sink = BoundedVecSink::new(&mut buf, 16);
    sink.try_extend_from_slice(b"secure").unwrap();
    assert_eq!(sink.as_slice(), b"secure");
}

#[test]
fn body_timeout_guard_packed_ns_and_extreme_durations() {
    use core::time::Duration;
    use marbhttp_body_secure::{BodyTimeoutConfig, BodyTimeoutError, BodyTimeoutGuard};

    fn assert_timeout_boundaries(cfg: BodyTimeoutConfig, base: Duration, progress_bytes: usize) {
        let mut g = BodyTimeoutGuard::new(cfg);
        assert_eq!((g.check(base), g.check(base + Duration::from_secs(3))), (Ok(()), Ok(())));
        let mut g_idle = BodyTimeoutGuard::new(cfg);
        assert_eq!(g_idle.check(base), Ok(()));
        assert_eq!(g_idle.check(base + Duration::from_secs(3) + Duration::from_nanos(1)), Err(BodyTimeoutError::IdleTimeout));
        for sec in [3, 6, 9] {
            g.record_progress(progress_bytes, base + Duration::from_secs(sec)).unwrap();
        }
        assert_eq!(g.check(base + Duration::from_secs(10)), Ok(()));
        assert_eq!(g.check(base + Duration::from_secs(10) + Duration::from_nanos(1)), Err(BodyTimeoutError::TotalDeadlineExceeded));
    }

    // Exact boundary: elapsed == limit is allowed, limit + 1ns is rejected; total takes priority over idle.
    let cfg = BodyTimeoutConfig::new().with_total_deadline(Some(Duration::from_secs(10))).with_idle_timeout(Some(Duration::from_secs(3))).with_min_bytes_per_sec(100).with_throughput_grace(Duration::from_secs(4));
    assert_timeout_boundaries(cfg, Duration::from_secs(5), 1000);
    // Extreme timestamps exceeding u64::MAX nanoseconds (> ~584 years) fall back to exact Duration arithmetic.
    assert_timeout_boundaries(cfg, Duration::from_secs(u64::MAX - 100), 500);

    // Transition from packed-ns start into huge now_ns triggers slow path cleanly.
    let mut trans = BodyTimeoutGuard::new(cfg);
    assert_eq!(trans.check(Duration::from_secs(1)), Ok(()));
    assert_eq!(trans.check(Duration::MAX), Err(BodyTimeoutError::TotalDeadlineExceeded));
}

#[cfg(feature = "std")]
#[test]
fn secure_body_writer_reader_vectored_and_next_frame_edges() {
    use marbhttp_body_secure::{Body, SecureBodyConfig, SecureBodyDecoder, SecureBodyEncoder, SecureBodyError, SecureBodyReader, SecureFraming};
    use std::io::{Cursor, ErrorKind, IoSlice, IoSliceMut, Read, Write};

    // 1. SecureBodyWriter::write_vectored + finish_with_trailers (valid trailers).
    let mut w = SecureBodyEncoder::new(SecureFraming::Chunked).into_writer(Vec::new());
    let n = w.write_vectored(&[IoSlice::new(b""), IoSlice::new(b"secure "), IoSlice::new(b"vectored")]).unwrap();
    assert_eq!(n, 15);
    let wire = w.finish_with_trailers([(b"X-Sig".as_slice(), b"ok".as_slice())]).unwrap();

    // 2. SecureBodyReader::read_vectored on the chunked wire.
    let mut r = SecureBodyReader::<_, 16>::new(Cursor::new(wire.as_slice()), SecureBodyDecoder::new(SecureFraming::Chunked, SecureBodyConfig::default()).unwrap());
    let (mut a, mut b) = ([0u8; 6], [0u8; 16]);
    let mut got = Vec::new();
    loop {
        let k = r.read_vectored(&mut [IoSliceMut::new(&mut a), IoSliceMut::new(&mut b)]).unwrap();
        if k == 0 {
            break;
        }
        let f = k.min(a.len());
        got.extend_from_slice(&a[..f]);
        if k > f {
            got.extend_from_slice(&b[..k - f]);
        }
    }
    assert_eq!(got.as_slice(), b"secure vectored");
    assert_eq!(r.trailers(), &[(b"X-Sig".to_vec(), b"ok".to_vec())]);

    // 3. SecureBodyWriter::finish_with_trailers rejects forbidden RFC 9110 trailer atomically.
    let mut w_bad = SecureBodyEncoder::new(SecureFraming::Chunked).into_writer(Vec::new());
    w_bad.write_all(b"ok").unwrap();
    let bad_err = w_bad.finish_with_trailers([(b"Host".as_slice(), b"evil.example".as_slice())]).unwrap_err();
    crate::common::io::assert_io_err(&bad_err, ErrorKind::InvalidInput, &marbhttp_body_secure::EncodeError::ForbiddenTrailer);

    // 4. SecureBodyReader::next_frame direct-to-Vec path + max_body enforcement + pipelined remaining_wire.
    let payload: Vec<u8> = (0..48u8).collect();
    let cfg = SecureBodyConfig::default().with_max_body(24);
    let mut r_cd = SecureBodyReader::<_, 16>::new(Cursor::new(payload.as_slice()), SecureBodyDecoder::new(SecureFraming::CloseDelimited, cfg).unwrap());
    assert_eq!(r_cd.next_frame().unwrap().unwrap().data_ref().unwrap().as_slice(), &payload[..16]);
    let err = r_cd.next_frame().unwrap_err();
    assert_eq!(err.kind(), ErrorKind::InvalidData);
    assert_eq!(err.get_ref().and_then(|e| e.downcast_ref::<SecureBodyError>()), Some(&SecureBodyError::BodyTooLarge));

    let mut r_pipe = SecureBodyReader::<_, 32>::new(Cursor::new(b"0123456789NEXT".as_slice()), SecureBodyDecoder::new(SecureFraming::ContentLength(10), SecureBodyConfig::default()).unwrap());
    assert_eq!(r_pipe.next_frame().unwrap().unwrap().data_ref().unwrap().as_slice(), b"0123456789");
    assert!(r_pipe.next_frame().unwrap().is_none());
    assert_eq!(r_pipe.remaining_wire(), b"NEXT");
}
