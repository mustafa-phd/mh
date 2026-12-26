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
        match bad_reader.collect_bounded(64) { Err(LimitedError::Inner(e)) => assert_eq!(e.kind(), ErrorKind::InvalidData), other => panic!("expected Inner(InvalidData), got {other:?}") }
    }
}
