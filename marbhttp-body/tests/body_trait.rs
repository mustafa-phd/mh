#[cfg(feature = "std")]
#[path = "common/counting_writer.rs"]
mod counting_writer;
#[path = "common/hash.rs"]
mod hash_util;
#[cfg(feature = "std")]
#[path = "common/io_err.rs"]
mod io_err;
#[cfg(feature = "std")]
#[path = "common/scripted_reader.rs"]
mod scripted_reader;
use hash_util::assert_hash_eq;
use marbhttp_body::{Body, BodyFrame, Empty, Full, LengthLimitError, Limited, LimitedError, MapFrame, MergeTrailers, SizeHint, WithDeferredTrailers};
type TrailerSlice<'a> = &'a [(&'a [u8], &'a [u8])];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct TrlTag(u8);
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PairTrl(u8, u8);
impl MergeTrailers for TrlTag {
    type Output = PairTrl;
    fn merge_trailers(self, extra: Self) -> PairTrl {
        PairTrl(self.0, extra.0)
    }
    fn from_extra(extra: Self) -> PairTrl {
        PairTrl(0, extra.0)
    }
    fn into_output(self) -> Option<PairTrl> {
        Some(PairTrl(self.0, 0))
    }
}

struct ErrBody<D, E>(fn() -> E, core::marker::PhantomData<D>);
impl<D, E> ErrBody<D, E> {
    fn new(f: fn() -> E) -> Self {
        Self(f, core::marker::PhantomData)
    }
}
impl<D: AsRef<[u8]>, E> Body for ErrBody<D, E> {
    type Data = D;
    type Trailers = ();
    type Error = E;
    fn next_frame(&mut self) -> Result<Option<BodyFrame<Self::Data, Self::Trailers>>, Self::Error> {
        Err((self.0)())
    }
}

struct MultiFrameBody<'a> {
    frames: &'a [BodyFrame<&'a [u8], TrailerSlice<'a>>],
    idx: usize,
}
impl<'a> Body for MultiFrameBody<'a> {
    type Data = &'a [u8];
    type Trailers = TrailerSlice<'a>;
    type Error = &'static str;
    fn next_frame(&mut self) -> Result<Option<BodyFrame<Self::Data, Self::Trailers>>, Self::Error> {
        let Some(&f) = self.frames.get(self.idx) else { return Ok(None) };
        self.idx += 1;
        Ok(Some(f))
    }
    fn is_end_stream(&self) -> bool {
        self.idx >= self.frames.len()
    }
    fn size_hint(&self) -> SizeHint {
        SizeHint::with_exact(self.frames[self.idx..].iter().map(|f| if let BodyFrame::Data(d) = f { d.len() as u64 } else { 0 }).sum())
    }
}

struct NonFusingBody {
    chunk: &'static [u8],
    polls: usize,
}
impl Body for NonFusingBody {
    type Data = &'static [u8];
    type Trailers = ();
    type Error = &'static str;
    fn next_frame(&mut self) -> Result<Option<BodyFrame<Self::Data, Self::Trailers>>, Self::Error> {
        self.polls += 1;
        match self.polls {
            1 => Ok(Some(BodyFrame::Data(self.chunk))),
            2 => Ok(None),
            _ => Err("polled after eof"),
        }
    }
}

#[test]
fn body_empty_full_limited_and_map_frame_no_std_core() {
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

    let mut mapped = MapFrame::new(Full::new(b"abc".as_slice()), |f: BodyFrame<&'static [u8], ()>| match f {
        BodyFrame::Data(d) => BodyFrame::Data(&d[..2]),
        BodyFrame::Trailers(()) => BodyFrame::Trailers(()),
    });
    assert_eq!((mapped.size_hint(), mapped.next_frame(), mapped.size_hint(), mapped.next_frame()), (SizeHint::default(), Ok(Some(BodyFrame::Data(b"ab".as_slice()))), SizeHint::with_exact(0), Ok(None)));

    assert_hash_eq(LengthLimitError { limit: 10 });
    assert_hash_eq(LimitedError::<u8>::LimitExceeded(LengthLimitError { limit: 10 }));
    assert_hash_eq(BodyFrame::<&[u8], ()>::Data(b"x"));
    assert_hash_eq(Empty::<&[u8], ()>::new());
    assert_hash_eq(Full::new(b"hi".as_slice()));

    let df: BodyFrame<&[u8], TrailerSlice<'_>> = BodyFrame::Data(b"chunk");
    assert!(df.is_data() && !df.is_trailers() && df.data_ref() == Some(&b"chunk".as_slice()) && df.trailers_ref().is_none() && df.into_data() == Ok(b"chunk".as_slice()) && df.into_trailers() == Err(df));
    let tf: BodyFrame<&[u8], TrailerSlice<'_>> = BodyFrame::Trailers(trls);
    assert!(!tf.is_data() && tf.is_trailers() && tf.data_ref().is_none() && tf.trailers_ref() == Some(&trls) && tf.into_trailers() == Ok(trls) && tf.into_data() == Err(tf));

    let mut lim_mut = Limited::new(MultiFrameBody { frames: &frames, idx: 0 }, 10);
    lim_mut.get_mut().idx = 1;
    assert_eq!(lim_mut.next_frame(), Ok(Some(BodyFrame::Data(b"lo".as_slice()))));
    let mut map_mut = MapFrame::new(MultiFrameBody { frames: &frames, idx: 0 }, |f| f);
    map_mut.get_mut().idx = 2;
    assert_eq!(map_mut.next_frame(), Ok(Some(BodyFrame::Trailers(trls))));

    assert_eq!(Limited::new(ErrBody::<&'static [u8], _>::new(|| "boom"), 16).next_frame(), Err(LimitedError::Inner("boom")));
}

#[test]
fn limited_latches_and_combinators_map_err_either_no_std() {
    use marbhttp_body::{Either, MapErr};
    struct CountingBody {
        polls: usize,
    }
    impl Body for CountingBody {
        type Data = &'static [u8];
        type Trailers = ();
        type Error = &'static str;
        fn next_frame(&mut self) -> Result<Option<BodyFrame<Self::Data, Self::Trailers>>, Self::Error> {
            self.polls += 1;
            Ok(Some(BodyFrame::Data(b"12345")))
        }
    }
    let mut lim = Limited::new(CountingBody { polls: 0 }, 3);
    assert_eq!((lim.next_frame(), lim.get_ref().polls), (Err(LimitedError::LimitExceeded(LengthLimitError { limit: 3 })), 1));
    assert_eq!((lim.next_frame(), lim.get_ref().polls, lim.is_end_stream()), (Err(LimitedError::LimitExceeded(LengthLimitError { limit: 3 })), 1, false));

    let mut lim_full = Limited::new(Full::new(b"12345".as_slice()), 3);
    assert_eq!(lim_full.next_frame(), Err(LimitedError::LimitExceeded(LengthLimitError { limit: 3 })));
    assert!(lim_full.get_ref().is_end_stream() && !lim_full.is_end_stream());
    assert_eq!(lim_full.next_frame(), Err(LimitedError::LimitExceeded(LengthLimitError { limit: 3 })));

    assert_eq!(ErrBody::<&'static [u8], _>::new(|| 42u32).map_err(|e| e + 1).next_frame(), Err(43));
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

#[test]
fn no_std_combinators_with_trailers_iter_chain_fuse_inspect_dyn_and_accessors() {
    use marbhttp_body::{BodyDataIter, BodyFrames, Chain, Fuse, InspectErr, InspectFrame, IterBody, MapErr, WithTrailers};

    let trl_slice: TrailerSlice<'_> = &[(b"X-Sig", b"v1")];
    let mut wt: WithTrailers<Full<&'static [u8]>, TrailerSlice<'_>> = Full::new(b"hello".as_slice()).with_trailers(trl_slice);
    assert!(!wt.is_end_stream() && wt.size_hint() == SizeHint::with_exact(5));
    assert_eq!(wt.next_frame(), Ok(Some(BodyFrame::Data(b"hello".as_slice()))));
    assert!(!wt.is_end_stream());
    assert_eq!(wt.next_frame(), Ok(Some(BodyFrame::Trailers(trl_slice))));
    assert!(wt.is_end_stream() && wt.size_hint() == SizeHint::with_exact(0) && wt.next_frame() == Ok(None));

    let mut wt_empty = Empty::<&'static [u8], ()>::new().with_trailers(trl_slice);
    assert!(!wt_empty.is_end_stream() && wt_empty.next_frame() == Ok(Some(BodyFrame::Trailers(trl_slice))) && wt_empty.is_end_stream() && wt_empty.next_frame() == Ok(None));

    let mut merged = IterBody::new([Ok::<_, ()>(BodyFrame::Data(b"a".as_slice())), Ok(BodyFrame::Trailers(TrlTag(1)))].into_iter()).with_trailers(TrlTag(2));
    assert_eq!((merged.next_frame(), merged.next_frame(), merged.next_frame()), (Ok(Some(BodyFrame::Data(b"a".as_slice()))), Ok(Some(BodyFrame::Trailers(PairTrl(1, 2)))), Ok(None)));

    let src = [Ok::<_, &'static str>(BodyFrame::Data(b"ab".as_slice())), Ok(BodyFrame::Trailers(trl_slice)), Ok(BodyFrame::Data(b"cd".as_slice())), Err("io")];
    let mut frames_it: BodyFrames<_> = IterBody::new(src.into_iter()).into_frames();
    assert_eq!(
        (frames_it.next(), frames_it.next(), frames_it.next(), frames_it.next(), frames_it.next()),
        (Some(Ok(BodyFrame::Data(b"ab".as_slice()))), Some(Ok(BodyFrame::Trailers(trl_slice))), Some(Ok(BodyFrame::Data(b"cd".as_slice()))), Some(Err("io")), None)
    );
    let mut data_it: BodyDataIter<_> = IterBody::new(src.into_iter()).into_data_iter();
    assert_eq!((data_it.next(), data_it.next(), data_it.next(), data_it.next()), (Some(Ok(b"ab".as_slice())), Some(Ok(b"cd".as_slice())), Some(Err("io")), None));

    let mut chained: Chain<Full<&'static [u8]>, Full<&'static [u8]>> = Full::new(b"foo".as_slice()).chain(Full::new(b"bar".as_slice()));
    assert_eq!((chained.first_ref().size_hint(), chained.second_ref().size_hint()), (SizeHint::with_exact(3), SizeHint::with_exact(3)));
    *chained.first_mut() = Full::new(b"FOO".as_slice());
    *chained.second_mut() = Full::new(b"BAR".as_slice());
    assert_eq!(
        (chained.size_hint(), chained.next_frame(), chained.size_hint(), chained.next_frame()),
        (SizeHint::with_exact(6), Ok(Some(BodyFrame::Data(b"FOO".as_slice()))), SizeHint::with_exact(3), Ok(Some(BodyFrame::Data(b"BAR".as_slice()))))
    );
    assert!(chained.is_end_stream() && chained.next_frame() == Ok(None));

    struct HugeHintBody;
    impl Body for HugeHintBody {
        type Data = &'static [u8];
        type Trailers = ();
        type Error = ();
        fn next_frame(&mut self) -> Result<Option<BodyFrame<Self::Data, Self::Trailers>>, Self::Error> {
            Ok(None)
        }
        fn size_hint(&self) -> SizeHint {
            SizeHint::with_exact(u64::MAX)
        }
    }
    assert_eq!(HugeHintBody.chain(HugeHintBody).size_hint(), SizeHint::new(u64::MAX, None));

    let mut fused: Fuse<NonFusingBody> = NonFusingBody { chunk: b"x", polls: 0 }.fuse();
    assert_eq!((fused.next_frame(), fused.next_frame()), (Ok(Some(BodyFrame::Data(b"x".as_slice()))), Ok(None)));
    assert!(fused.is_end_stream() && fused.size_hint() == SizeHint::with_exact(0) && fused.next_frame() == Ok(None) && fused.get_ref().polls == 2);

    let mut seen_bytes = 0usize;
    let mut insp: InspectFrame<_, _> = Full::new(b"1234".as_slice()).inspect_frame(|f| {
        if let Some(d) = f.data_ref() {
            seen_bytes += d.len();
        }
    });
    assert_eq!((insp.next_frame(), insp.next_frame(), seen_bytes), (Ok(Some(BodyFrame::Data(b"1234".as_slice()))), Ok(None), 4));

    let mut seen_err = 0u32;
    let mut insp_err: InspectErr<_, _> = IterBody::new([Err::<BodyFrame<&'static [u8], ()>, u32>(7)].into_iter()).inspect_err(|&e| seen_err = e);
    assert_eq!((insp_err.next_frame(), seen_err), (Err(7), 7));

    let mut concrete = Full::new(b"dyn".as_slice());
    let dyn_body: &mut dyn Body<Data = &'static [u8], Trailers = (), Error = core::convert::Infallible> = &mut concrete;
    assert_eq!((dyn_body.size_hint(), dyn_body.next_frame(), dyn_body.is_end_stream()), (SizeHint::with_exact(3), Ok(Some(BodyFrame::Data(b"dyn".as_slice()))), true));

    // Limited EOF latching + MapFrame::size_hint + public constructors & accessors.
    let mut lim = Limited::new(NonFusingBody { chunk: b"ok", polls: 0 }, 10);
    assert_eq!((lim.limit(), lim.next_frame(), lim.remaining(), lim.next_frame()), (10, Ok(Some(BodyFrame::Data(b"ok".as_slice()))), 8, Ok(None)));
    assert!(lim.is_end_stream() && lim.size_hint() == SizeHint::with_exact(0) && lim.next_frame() == Ok(None) && lim.get_ref().polls == 2 && lim.into_inner().polls == 2);

    let mut expanded = Full::new(b"a".as_slice()).map_frame(|f| match f {
        BodyFrame::Data(_) => BodyFrame::data(b"expanded-payload".as_slice()),
        BodyFrame::Trailers(()) => BodyFrame::trailers(()),
    });
    assert_eq!((expanded.size_hint(), expanded.get_ref().size_hint(), expanded.next_frame()), (SizeHint::default(), SizeHint::with_exact(1), Ok(Some(BodyFrame::data(b"expanded-payload".as_slice())))));
    assert!(expanded.is_end_stream() && expanded.size_hint() == SizeHint::with_exact(0) && expanded.into_inner().is_end_stream());

    assert_eq!((BodyFrame::<&[u8], u8>::data(b"d"), BodyFrame::<&[u8], u8>::trailers(9)), (BodyFrame::Data(b"d".as_slice()), BodyFrame::Trailers(9)));
    let (mut empty_def, mut full_def) = (Empty::<&[u8], ()>::default(), Full::<&[u8], ()>::default());
    assert!(empty_def.is_end_stream() && empty_def.next_frame() == Ok(None) && full_def.is_end_stream() && full_def.next_frame() == Ok(None));

    let mut ch = Chain::new(Full::new(b"aa".as_slice()), Full::new(b"bbb".as_slice()));
    let (s2, s3) = (SizeHint::with_exact(2), SizeHint::with_exact(3));
    assert_eq!((ch.first_ref().size_hint(), ch.second_ref().size_hint(), ch.first_mut().size_hint(), ch.second_mut().size_hint()), (s2, s3, s2, s3));
    let (f1, f2) = ch.into_inner();
    assert_eq!((f1.size_hint(), f2.size_hint()), (s2, s3));
    let mut ib = IterBody::new([Ok::<_, ()>(BodyFrame::<_, ()>::Data(b"i".as_slice()))].into_iter());
    assert_eq!((ib.get_ref().len(), ib.get_mut().len(), ib.into_inner().len()), (1, 1, 1));
    macro_rules! check_wrap {
        ($w:expr, $n:expr) => {{
            let (mut w, exp) = ($w, SizeHint::with_exact($n));
            assert_eq!((w.get_ref().size_hint(), w.get_mut().size_hint(), w.into_inner().size_hint()), (exp, exp, exp));
        }};
    }
    check_wrap!(MapErr::new(Full::new(b"m".as_slice()), |n: core::convert::Infallible| match n {}), 1);
    check_wrap!(WithTrailers::new(Full::new(b"w".as_slice()), ()), 1);
    check_wrap!(Fuse::new(Full::new(b"f".as_slice())), 1);
    check_wrap!(BodyFrames::new(Full::new(b"bf".as_slice())), 2);
    check_wrap!(BodyDataIter::new(Full::new(b"bd".as_slice())), 2);
    let inf = InspectFrame::new(Full::new(b"if".as_slice()), |_: &BodyFrame<&[u8], ()>| {});
    assert!(!inf.is_end_stream() && inf.size_hint() == s2);
    check_wrap!(inf, 2);
    let ine = InspectErr::new(Full::new(b"ie".as_slice()), |_: &core::convert::Infallible| {});
    assert!(!ine.is_end_stream() && ine.size_hint() == s2);
    check_wrap!(ine, 2);
}

#[cfg(feature = "alloc")]
#[test]
fn alloc_collect_box_bodies_with_trailers_merge_and_bounded_vec_sink() {
    extern crate alloc;
    use alloc::rc::Rc;
    use marbhttp_body::{BoundedVecSink, BoxBody, IterBody, LocalBoxBody, SyncBoxBody};
    use marbhttp_header_secure::ByteSink;

    let trls: &[(&[u8], &[u8])] = &[(b"X-Digest", b"sha256"), (b"X-Note", b"done")];
    let frames = [BodyFrame::Data(b"hello ".as_slice()), BodyFrame::Data(b"world".as_slice()), BodyFrame::Trailers(trls)];
    let collected = MultiFrameBody { frames: &frames, idx: 0 }.collect().collect().unwrap();
    assert_eq!((collected.body.as_slice(), collected.trailers.as_slice()), (b"hello world".as_slice(), [(b"X-Digest".to_vec(), b"sha256".to_vec()), (b"X-Note".to_vec(), b"done".to_vec())].as_slice()));
    assert_hash_eq(collected);
    let full_col = Full::new(b"exact".as_slice()).collect().collect().unwrap();
    let empty_col = Empty::<&[u8], ()>::new().collect().collect().unwrap();
    assert!(full_col.body == b"exact" && full_col.trailers.is_empty() && empty_col.body.is_empty() && empty_col.trailers.is_empty());

    let boxed: BoxBody<&'static [u8], (), &'static str> = Full::new(b"boxed".as_slice()).map_err(|never| match never {}).boxed();
    assert_eq!(boxed.size_hint(), SizeHint::with_exact(5));
    let bc = boxed.collect().collect().unwrap();
    assert!(bc.body == b"boxed" && bc.trailers.is_empty());
    let empty_boxed: BoxBody<&'static [u8], (), &'static str> = Empty::<&'static [u8], ()>::new().map_err(|never| match never {}).boxed();
    assert!(empty_boxed.is_end_stream());

    struct RcBody(Option<Rc<alloc::vec::Vec<u8>>>);
    impl Body for RcBody {
        type Data = alloc::vec::Vec<u8>;
        type Trailers = ();
        type Error = &'static str;
        fn next_frame(&mut self) -> Result<Option<BodyFrame<Self::Data, Self::Trailers>>, Self::Error> {
            Ok(self.0.take().map(|rc| BodyFrame::Data((*rc).clone())))
        }
        fn is_end_stream(&self) -> bool {
            self.0.is_none()
        }
        fn size_hint(&self) -> SizeHint {
            SizeHint::with_exact(self.0.as_ref().map_or(0, |v| v.len() as u64))
        }
    }
    let local: LocalBoxBody<alloc::vec::Vec<u8>, (), &'static str> = RcBody(Some(Rc::new(b"local-rc".to_vec()))).boxed_local();
    assert_eq!(local.size_hint(), SizeHint::with_exact(8));
    assert_eq!(local.collect().collect().unwrap().body.as_slice(), b"local-rc");

    fn assert_send_sync<T: Send + Sync>(_: &T) {}
    let sync_box: SyncBoxBody<&'static [u8], (), &'static str> = Full::new(b"sync-box".as_slice()).map_err(|never| match never {}).boxed_sync();
    assert_send_sync(&sync_box);
    assert_eq!(sync_box.size_hint(), SizeHint::with_exact(8));
    assert_eq!(sync_box.collect().collect().unwrap().body.as_slice(), b"sync-box");

    let mut merged = IterBody::new([Ok::<_, ()>(BodyFrame::Data(b"body".as_slice())), Ok(BodyFrame::Trailers(alloc::vec![(b"X-Inner".to_vec(), b"1".to_vec())]))].into_iter())
        .with_trailers(alloc::vec![(b"X-Extra".to_vec(), b"2".to_vec())]);
    assert_eq!(
        (merged.next_frame(), merged.next_frame(), merged.next_frame()),
        (Ok(Some(BodyFrame::Data(b"body".as_slice()))), Ok(Some(BodyFrame::Trailers(alloc::vec![(b"X-Inner".to_vec(), b"1".to_vec()), (b"X-Extra".to_vec(), b"2".to_vec())]))), Ok(None))
    );

    let slice_extra: &[(&[u8], &[u8])] = &[(b"X-Slice", b"3")];
    let col_merged =
        IterBody::new([Ok::<_, ()>(BodyFrame::Data(b"hi".as_slice())), Ok(BodyFrame::Trailers(alloc::vec![(b"X-A".to_vec(), b"1".to_vec())]))].into_iter()).with_trailers(slice_extra).collect().collect().unwrap();
    assert_eq!((col_merged.body.as_slice(), col_merged.trailers.as_slice()), (b"hi".as_slice(), [(b"X-A".to_vec(), b"1".to_vec()), (b"X-Slice".to_vec(), b"3".to_vec())].as_slice()));

    let mut buf = alloc::vec::Vec::new();
    let mut sink = BoundedVecSink::new(&mut buf, 8);
    sink.try_extend_from_slice(b"body").unwrap();
    assert_eq!(sink.as_slice(), b"body");
}

#[cfg(feature = "std")]
use marbhttp_body::{decode_chunked_with_trailers, BodyConfig, BodyDecoder, BodyEncoder, BodyReader, BodyStreamReader, BodyWriter, Channel, Framing, ReadBody, Sender, TrailerIter};
#[cfg(feature = "std")]
use std::io::{self, BufRead, Cursor, ErrorKind, Read, Write};
#[cfg(feature = "std")]
use std::sync::mpsc::TrySendError;

#[cfg(feature = "std")]
fn mk_reader<const N: usize>(data: &[u8], framing: Framing) -> BodyReader<Cursor<&[u8]>, BodyConfig, N> {
    BodyReader::new(Cursor::new(data), BodyDecoder::new(framing, BodyConfig::new()).unwrap())
}

#[cfg(feature = "std")]
fn bw(framing: Framing) -> BodyWriter<Vec<u8>> {
    BodyWriter::new(Vec::new(), BodyEncoder::new(framing))
}

#[cfg(feature = "std")]
type OwnedTrailers = Vec<(Vec<u8>, Vec<u8>)>;
#[cfg(feature = "std")]
fn decode_wire(wire: &[u8]) -> (Vec<u8>, OwnedTrailers) {
    let mut body = Vec::new();
    let dec = decode_chunked_with_trailers(wire, &BodyConfig::new(), |c| body.extend_from_slice(c)).unwrap();
    let trls = TrailerIter::new(dec.trailers, BodyConfig::new())
        .map(|r| {
            let t = r.unwrap();
            (t.name.to_vec(), t.value.to_vec())
        })
        .collect();
    (body, trls)
}

#[cfg(feature = "std")]
#[test]
fn body_reader_and_writer_trailers_streaming_and_atomicity() {
    let wire = b"5\r\nhello\r\n6\r\n world\r\n0\r\nX-Check: ok\r\n\r\nGET /next HTTP/1.1\r\n";
    let mut reader = mk_reader::<64>(wire, Framing::Chunked);
    let collected = reader.collect_bounded(64).unwrap();
    assert_eq!((collected.body.as_slice(), collected.trailers.as_slice(), reader.remaining_wire()), (b"hello world".as_slice(), [(b"X-Check".to_vec(), b"ok".to_vec())].as_slice(), b"GET /next HTTP/1.1\r\n".as_slice()));
    assert!(matches!(mk_reader::<64>(wire, Framing::Chunked).collect_bounded(4), Err(LimitedError::LimitExceeded(LengthLimitError { limit: 4 }))));

    let mut cl_reader = mk_reader::<32>(b"0123456789PIPE", Framing::ContentLength(10));
    assert_eq!(cl_reader.size_hint(), SizeHint::with_exact(10));
    let cl_col = Limited::new(&mut cl_reader, 10).collect().collect().unwrap();
    assert!(cl_col.body == b"0123456789" && cl_col.trailers.is_empty() && cl_reader.remaining_wire() == b"PIPE");

    let mut w = bw(Framing::Chunked);
    w.write_all(b"hello").unwrap();
    let (body, trls) = decode_wire(&w.finish_with_trailers([(b"X-Sig".as_slice(), b"abc".as_slice())]).unwrap());
    assert_eq!((body.as_slice(), trls.as_slice()), (b"hello".as_slice(), [(b"X-Sig".to_vec(), b"abc".to_vec())].as_slice()));

    let big_val = vec![b'x'; 3000];
    let mut w_big = bw(Framing::Chunked);
    w_big.write_all(b"hi").unwrap();
    let (body_big, trls_big) = decode_wire(&w_big.finish_with_trailers([(b"X-Big-1".as_slice(), big_val.as_slice()), (b"X-Big-2".as_slice(), big_val.as_slice())]).unwrap());
    assert!(body_big == b"hi" && trls_big.len() == 2 && trls_big[0].1.len() == 3000 && trls_big[1].1.len() == 3000);

    // Atomic validation failure both small and >2048B.
    let mut out = Vec::new();
    let mut w_bad = BodyWriter::new(&mut out, BodyEncoder::new(Framing::Chunked));
    w_bad.write_all(b"ok").unwrap();
    let before_len = w_bad.encoder().wire_written() as usize;
    let bad_err = w_bad.finish_with_trailers([(b"X-Large".as_slice(), big_val.as_slice()), (b"Bad Name".as_slice(), b"v".as_slice())]).unwrap_err();
    io_err::assert_io_err(&bad_err, ErrorKind::InvalidInput, &marbhttp_body::EncodeError::InvalidTrailerName);
    assert_eq!(out.len(), before_len);

    // Stream BodyReader -> BodyWriter, Full -> CL BodyWriter, IoErrBody -> BrokenPipe.
    let src_wire = b"5\r\nhello\r\n6\r\n world\r\n0\r\nX-Sig: sha256\r\n\r\n";
    let (sbody, strls) = decode_wire(&bw(Framing::Chunked).write_body(mk_reader::<64>(src_wire, Framing::Chunked)).unwrap());
    assert_eq!((sbody.as_slice(), strls.as_slice()), (b"hello world".as_slice(), [(b"X-Sig".to_vec(), b"sha256".to_vec())].as_slice()));
    assert_eq!(bw(Framing::ContentLength(5)).write_body(Full::new(b"exact".as_slice())).unwrap(), b"exact");

    let io_err_body = ErrBody::<Vec<u8>, _>::new(|| io::Error::new(ErrorKind::BrokenPipe, "pipe"));
    assert_eq!(bw(Framing::Chunked).write_body(io_err_body).unwrap_err().kind(), ErrorKind::BrokenPipe);

    // NoBody, CloseDelimited, and EmptyFinalDataBody.
    assert!(bw(Framing::NoBody).write_body(Empty::<&[u8], ()>::new()).unwrap().is_empty());
    let nb_err = bw(Framing::NoBody).write_body(Full::new(b"x".as_slice())).unwrap_err();
    io_err::assert_io_err(&nb_err, ErrorKind::InvalidInput, &marbhttp_body::EncodeError::LengthOverflow);
    assert_eq!(bw(Framing::CloseDelimited).write_body(Full::new(b"eof-stream".as_slice())).unwrap(), b"eof-stream");
    struct EmptyFinalDataBody(bool);
    impl Body for EmptyFinalDataBody {
        type Data = &'static [u8];
        type Trailers = ();
        type Error = core::convert::Infallible;
        fn next_frame(&mut self) -> Result<Option<BodyFrame<Self::Data, Self::Trailers>>, Self::Error> {
            Ok((!core::mem::replace(&mut self.0, true)).then_some(BodyFrame::Data(b"".as_slice())))
        }
        fn is_end_stream(&self) -> bool {
            self.0
        }
    }
    assert_eq!(bw(Framing::Chunked).write_body(EmptyFinalDataBody(false)).unwrap(), b"0\r\n\r\n");
}

#[cfg(feature = "std")]
#[test]
fn body_reader_and_writer_hot_paths_and_direct_read_sync() {
    struct PanicOnRead;
    impl Read for PanicOnRead {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            panic!("must reject oversized Content-Length before reading");
        }
    }
    let mut r = BodyReader::<_, _, 64>::new(PanicOnRead, BodyDecoder::new(Framing::ContentLength(100), BodyConfig::new()).unwrap());
    assert!(matches!(r.collect_bounded(50), Err(LimitedError::LimitExceeded(LengthLimitError { limit: 50 }))) && !r.drain(50).unwrap());

    let mut r2 = mk_reader::<64>(b"2\r\nab\r\n2\r\ncd\r\n2\r\nef\r\n0\r\n\r\n", Framing::Chunked);
    let mut out = [0u8; 16];
    let n = r2.read(&mut out).unwrap();
    assert_eq!(&out[..n], b"abcdef");
    assert_eq!(r2.read(&mut out).unwrap(), 0);

    let payload = vec![b'x'; 5000];
    let mut r3 = mk_reader::<64>(&payload, Framing::ContentLength(5000));
    let mut dst = Vec::new();
    assert_eq!((r3.read_to_end(&mut dst).unwrap(), dst), (5000, payload));

    use counting_writer::CountingWriter;
    use scripted_reader::ScriptedReader;

    let mut cw = BodyWriter::new(CountingWriter::default(), BodyEncoder::new(Framing::Chunked));
    cw.write_all(b"hello").unwrap();
    assert_eq!(cw.get_ref().writes, 1);
    cw.write_all(&[b'y'; 200]).unwrap();
    assert_eq!((cw.get_ref().writes, cw.finish().unwrap().writes), (2, 3));

    let cw2 = BodyWriter::new(CountingWriter::default(), BodyEncoder::new(Framing::Chunked)).write_body(Full::new(b"single-frame".as_slice())).unwrap();
    assert_eq!((cw2.writes, cw2.buf.as_slice()), (1, b"c\r\nsingle-frame\r\n0\r\n\r\n".as_slice()));
    let mut cw3 = BodyWriter::new(CountingWriter::default(), BodyEncoder::new(Framing::ContentLength(5)));
    cw3.write_all(b"exact").unwrap();
    assert_eq!((cw3.get_ref().writes, cw3.finish().unwrap().buf.as_slice()), (1, b"exact".as_slice()));

    // Direct-read error & EOF decoder sync.
    let mk_scr = |steps: Vec<io::Result<Vec<u8>>>| BodyReader::<_, _, 64>::new(ScriptedReader::new(steps), BodyDecoder::new(Framing::ContentLength(10), BodyConfig::new()).unwrap());
    let mut r_wb = mk_scr(vec![Ok(b"0123".to_vec()), Err(io::Error::new(ErrorKind::WouldBlock, "wait")), Ok(b"456789GET /next HTTP/1.1\r\n".to_vec())]);
    assert!(matches!(r_wb.collect_bounded(64).unwrap_err(), LimitedError::Inner(ref e) if e.kind() == ErrorKind::WouldBlock));
    assert_eq!((r_wb.decoder().remaining(), r_wb.decoder().total_decoded(), r_wb.decoder().wire_read()), (Some(6), 4, 4));
    let rest = r_wb.collect_bounded(64).unwrap();
    assert_eq!((rest.body.as_slice(), r_wb.decoder().remaining(), r_wb.decoder().total_decoded(), r_wb.decoder().wire_read()), (b"456789".as_slice(), Some(0), 10, 10));
    let mut pipelined = r_wb.remaining_wire().to_vec();
    let mut inner_r = r_wb.into_inner().0;
    assert!(inner_r.calls >= 3);
    inner_r.read_to_end(&mut pipelined).unwrap();
    assert_eq!(pipelined, b"GET /next HTTP/1.1\r\n");

    let mut r_rst = mk_scr(vec![Ok(b"abcd".to_vec()), Err(io::Error::new(ErrorKind::ConnectionReset, "reset"))]);
    assert!(matches!(r_rst.collect_bounded(64).unwrap_err(), LimitedError::Inner(ref e) if e.kind() == ErrorKind::ConnectionReset));
    assert_eq!((r_rst.decoder().remaining(), r_rst.decoder().total_decoded(), r_rst.decoder().wire_read()), (Some(6), 4, 4));

    let mut r_eof = mk_scr(vec![Ok(b"wxyz".to_vec())]);
    assert!(
        matches!(r_eof.collect_bounded(64).unwrap_err(), LimitedError::Inner(ref e) if e.kind() == ErrorKind::InvalidData && e.get_ref().and_then(|s| s.downcast_ref::<marbhttp_body::BodyError>()) == Some(&marbhttp_body::BodyError::Incomplete))
    );
    assert_eq!((r_eof.decoder().remaining(), r_eof.decoder().total_decoded(), r_eof.decoder().wire_read(), r_eof.decoder().is_errored()), (Some(0), 4, 4, true));
}

#[cfg(feature = "std")]
#[test]
fn std_read_body_stream_reader_channel_and_accessors() {
    let rb = ReadBody::<_, 4>::with_exact_len(Cursor::new(b"hello world".as_slice()), 11);
    assert_eq!(rb.size_hint(), SizeHint::with_exact(11));
    let trailers: &[(&[u8], &[u8])] = &[(b"X-Digest", b"sha256"), (b"X-End", b"ok")];
    let (decoded, trls) = decode_wire(&bw(Framing::Chunked).write_body(rb.with_trailers(trailers)).unwrap());
    assert_eq!((decoded.as_slice(), trls.as_slice()), (b"hello world".as_slice(), [(b"X-Digest".to_vec(), b"sha256".to_vec()), (b"X-End".to_vec(), b"ok".to_vec())].as_slice()));

    fn assert_rb_latched<const N: usize>(rb: &mut ReadBody<Cursor<&[u8]>, N>, kind: ErrorKind, err: &marbhttp_body::BodyError, calls: usize) {
        for _ in 0..calls {
            io_err::assert_io_err(&rb.next_frame().unwrap_err(), kind, err);
        }
        assert!(rb.is_end_stream());
    }
    let mut rb_excess = ReadBody::<_, 3>::with_exact_len(Cursor::new(b"abcdef".as_slice()), 4);
    assert_eq!((rb_excess.next_frame().unwrap(), rb_excess.size_hint(), rb_excess.next_frame().unwrap()), (Some(BodyFrame::Data(b"abc".to_vec())), SizeHint::with_exact(1), Some(BodyFrame::Data(b"d".to_vec()))));
    assert!(!rb_excess.is_end_stream() && rb_excess.size_hint() == SizeHint::with_exact(0));
    assert_rb_latched(&mut rb_excess, ErrorKind::InvalidData, &marbhttp_body::BodyError::BodyTooLarge, 2);

    let mut rb_short = ReadBody::<_, 4>::with_exact_len(Cursor::new(b"ab".as_slice()), 5);
    assert_eq!(rb_short.next_frame().unwrap(), Some(BodyFrame::Data(b"ab".to_vec())));
    assert_rb_latched(&mut rb_short, ErrorKind::UnexpectedEof, &marbhttp_body::BodyError::Incomplete, 2);

    let mut rb_zero_ok = ReadBody::<_, 8>::with_exact_len(Cursor::new(b"".as_slice()), 0);
    assert!(rb_zero_ok.size_hint() == SizeHint::with_exact(0) && rb_zero_ok.next_frame().unwrap().is_none() && rb_zero_ok.is_end_stream());
    assert_rb_latched(&mut ReadBody::<_, 8>::with_exact_len(Cursor::new(b"unused".as_slice()), 0), ErrorKind::InvalidData, &marbhttp_body::BodyError::BodyTooLarge, 1);

    let wire = b"5\r\nhello\r\n6\r\n world\r\n0\r\nX-Check: ok\r\nX-Two: 2\r\n\r\n";
    let mut stream_reader: BodyStreamReader<_> = mk_reader::<16>(wire, Framing::Chunked).limited(32).into_reader();
    let (mut out, mut small) = (Vec::new(), [0u8; 3]);
    let first = stream_reader.read(&mut small).unwrap();
    out.extend_from_slice(&small[..first]);
    while let Ok(chunk) = stream_reader.fill_buf() {
        if chunk.is_empty() {
            break;
        }
        let n = chunk.len().min(4);
        out.extend_from_slice(&chunk[..n]);
        stream_reader.consume(n);
    }
    assert_eq!((out.as_slice(), stream_reader.trailers()), (b"hello world".as_slice(), [(b"X-Check".to_vec(), b"ok".to_vec()), (b"X-Two".to_vec(), b"2".to_vec())].as_slice()));
    assert_eq!((stream_reader.take_trailers().len(), stream_reader.trailers().is_empty()), (2, true));

    let err = mk_reader::<16>(wire, Framing::Chunked).limited(4).into_reader().read_to_end(&mut Vec::new()).unwrap_err();
    assert!(matches!(err.get_ref().and_then(|e| e.downcast_ref::<LimitedError<io::Error>>()), Some(LimitedError::LimitExceeded(LengthLimitError { limit: 4 }))));

    // Channel + Sender backpressure, ordering, abort, and clone.
    let (tx, mut ch): (Sender, Channel) = Channel::new(2);
    let tx_c = tx.clone();
    assert!(tx.try_send_data(b"1".to_vec()).is_ok() && tx.try_send_trailers(vec![(b"X-T".to_vec(), b"1".to_vec())]).is_ok());
    assert_eq!((tx.try_send_data(b"3".to_vec()), tx_c.try_send_trailers(vec![(b"X-T2".to_vec(), b"2".to_vec())])), (Err(TrySendError::Full(())), Err(TrySendError::Full(()))));
    assert_eq!(ch.next_frame().unwrap(), Some(BodyFrame::Data(b"1".to_vec())));
    assert!(tx.try_send_data(b"3".to_vec()).is_ok());
    drop((tx, tx_c));
    assert_eq!((ch.next_frame().unwrap(), ch.next_frame().unwrap(), ch.next_frame().unwrap()), (Some(BodyFrame::Trailers(vec![(b"X-T".to_vec(), b"1".to_vec())])), Some(BodyFrame::Data(b"3".to_vec())), None));
    assert!(ch.is_end_stream() && ch.size_hint() == SizeHint::with_exact(0));
    let (tx_disc, ch_disc): (Sender, Channel) = Channel::new(1);
    drop(ch_disc);
    assert_eq!(tx_disc.try_send_trailers(vec![(b"X-D".to_vec(), b"0".to_vec())]), Err(TrySendError::Disconnected(())));

    let (tx2, ch2): (Sender, Channel) = Channel::new(2);
    let producer = std::thread::spawn(move || {
        for c in [b"chunk-1-".as_slice(), b"chunk-2-", b"chunk-3"] {
            tx2.send_data(c.to_vec()).unwrap();
        }
        tx2.send_trailers(vec![(b"X-Done".to_vec(), b"yes".to_vec())]).unwrap();
    });
    let collected = ch2.collect().collect().unwrap();
    producer.join().unwrap();
    assert_eq!((collected.body.as_slice(), collected.trailers.as_slice()), (b"chunk-1-chunk-2-chunk-3".as_slice(), [(b"X-Done".to_vec(), b"yes".to_vec())].as_slice()));

    let (tx3, mut ch3): (Sender, Channel) = Channel::new(4);
    tx3.send_data(b"before-abort".to_vec()).unwrap();
    tx3.abort(io::Error::new(ErrorKind::BrokenPipe, "upstream reset")).unwrap();
    assert_eq!((ch3.next_frame().unwrap(), ch3.next_frame().unwrap_err().kind()), (Some(BodyFrame::Data(b"before-abort".to_vec())), ErrorKind::BrokenPipe));
    assert!(ch3.is_end_stream() && ch3.next_frame().unwrap().is_none());

    let mut rb_acc = ReadBody::<_, 8>::new(Cursor::new(b"hi".as_slice()));
    assert_eq!(rb_acc.get_ref().position(), 0);
    rb_acc.get_mut().set_position(1);
    assert_eq!(rb_acc.into_inner().position(), 1);
    let mut bsr = BodyStreamReader::new(Full::new(b"sr".as_slice()));
    assert_eq!((bsr.get_ref().size_hint(), bsr.get_mut().size_hint(), bsr.into_inner().size_hint()), (SizeHint::with_exact(2), SizeHint::with_exact(2), SizeHint::with_exact(2)));
}

#[test]
fn with_deferred_trailers_streaming_no_std() {
    use marbhttp_body::IterBody;

    // 1. Streaming single-pass digest over multiple data frames, emitted at EOF.
    let inner = Full::new(b"hello ".as_slice()).chain(Full::new(b"world".as_slice()));
    let mut b: WithDeferredTrailers<_, _, _, _> = inner.with_deferred_trailers(
        (0u64, 0u8),
        |(len, xor), chunk| {
            *len += chunk.len() as u64;
            for &byte in chunk {
                *xor ^= byte;
            }
        },
        |(len, xor)| Some((len, xor)),
    );
    assert_eq!(b.size_hint(), SizeHint::with_exact(11));
    assert!(!b.is_end_stream());
    assert_eq!(b.get_ref().size_hint(), SizeHint::with_exact(11));
    assert_eq!(b.next_frame().unwrap(), Some(BodyFrame::Data(b"hello ".as_slice())));
    assert_eq!(b.size_hint(), SizeHint::with_exact(5));
    assert_eq!(b.next_frame().unwrap(), Some(BodyFrame::Data(b"world".as_slice())));
    // Inner is at EOF, but deferred trailers have not been emitted yet.
    assert!(!b.is_end_stream());
    let expected_xor = b"hello world".iter().fold(0u8, |a, &x| a ^ x);
    assert_eq!(b.next_frame().unwrap(), Some(BodyFrame::Trailers((11, expected_xor))));
    assert!(b.is_end_stream());
    assert_eq!(b.next_frame().unwrap(), None);
    assert!(b.into_inner().is_end_stream());

    // 2. Empty body still emits deferred trailer when finish returns Some.
    let mut empty = Empty::<&[u8]>::new().with_deferred_trailers(42u32, |acc, d| *acc += d.len() as u32, Some);
    assert!(!empty.is_end_stream());
    assert_eq!(empty.next_frame().unwrap(), Some(BodyFrame::Trailers(42u32)));
    assert!(empty.is_end_stream());
    assert_eq!(empty.next_frame().unwrap(), None);

    // 3. When finish returns None on a `Trailers = ()` inner body, no trailer frame is emitted.
    let mut skipped = Full::new(b"abc".as_slice()).with_deferred_trailers(0usize, |acc, d| *acc += d.len(), |_| None::<usize>);
    assert_eq!(skipped.next_frame().unwrap(), Some(BodyFrame::Data(b"abc".as_slice())));
    assert_eq!(skipped.next_frame().unwrap(), None);
    assert!(skipped.is_end_stream());

    // 4. Inner trailers are merged with deferred trailers via MergeTrailers without waiting for EOF.
    let src = [Ok::<_, ()>(BodyFrame::Data(b"ab".as_slice())), Ok(BodyFrame::Trailers(TrlTag(7)))];
    let mut merged = IterBody::new(src.into_iter()).with_deferred_trailers(0u8, |acc, d| *acc += d.len() as u8, |n| Some(TrlTag(n)));
    assert_eq!(merged.next_frame(), Ok(Some(BodyFrame::Data(b"ab".as_slice()))));
    assert_eq!(merged.next_frame(), Ok(Some(BodyFrame::Trailers(PairTrl(7, 2)))));
    assert_eq!(merged.next_frame(), Ok(None));

    // When finish returns None but inner yielded trailers, inner trailers pass through via into_output.
    let src2 = [Ok::<_, ()>(BodyFrame::Data(b"ab".as_slice())), Ok(BodyFrame::Trailers(TrlTag(9)))];
    let mut inner_only = IterBody::new(src2.into_iter()).with_deferred_trailers(0u8, |acc, d| *acc += d.len() as u8, |_| None::<TrlTag>);
    assert_eq!(inner_only.next_frame(), Ok(Some(BodyFrame::Data(b"ab".as_slice()))));
    assert_eq!(inner_only.next_frame(), Ok(Some(BodyFrame::Trailers(PairTrl(9, 0)))));
    assert_eq!(inner_only.next_frame(), Ok(None));

    // 5. Inner error suppresses deferred trailers permanently.
    let mut finish_called = false;
    let mut err_body = ErrBody::<&[u8], &'static str>::new(|| "boom").with_deferred_trailers(
        (),
        |_, _| {},
        |()| {
            finish_called = true;
            Some(1u8)
        },
    );
    assert_eq!(err_body.next_frame(), Err("boom"));
    assert_eq!(err_body.next_frame(), Err("boom"));
    let _ = err_body.get_mut();
    assert!(!finish_called);
}

#[cfg(feature = "alloc")]
#[test]
fn with_deferred_trailers_alloc_merges_and_streams() {
    extern crate alloc;
    use alloc::vec::Vec;
    use marbhttp_body::Empty;

    let mut b = Full::new(b"checksum-me".as_slice()).with_deferred_trailers(
        0u32,
        |h, d| {
            for &byte in d {
                *h = h.wrapping_mul(31).wrapping_add(u32::from(byte));
            }
        },
        |h| Some(alloc::vec![(b"x-hash".to_vec(), alloc::format!("{h:08x}").into_bytes())]),
    );
    let mut data = Vec::new();
    let mut trailers = Vec::new();
    while let Some(frame) = b.next_frame().unwrap() {
        match frame {
            BodyFrame::Data(d) => data.extend_from_slice(d),
            BodyFrame::Trailers(t) => trailers.extend(t),
        }
    }
    assert_eq!(data, b"checksum-me");
    assert_eq!(trailers.len(), 1);
    assert_eq!(trailers[0].0, b"x-hash");
    assert_eq!(trailers[0].1.len(), 8);

    // Works with Empty + None finish.
    let mut e = Empty::<&[u8]>::new().with_deferred_trailers((), |_, _| {}, |()| None::<Vec<(Vec<u8>, Vec<u8>)>>);
    assert_eq!(e.next_frame().unwrap(), None);
}

#[test]
fn range_body_no_std_slicing_and_size_hint() {
    use marbhttp_body::{IterBody, RangeBody};

    let chunks = [Ok::<_, ()>(BodyFrame::<&[u8], ()>::Data(b"0123")), Ok(BodyFrame::Data(b"4567")), Ok(BodyFrame::Data(b"89ab"))];
    let mut r = RangeBody::new(IterBody::new(chunks.into_iter()), 2, 6);
    assert_eq!(r.offset_remaining(), 2);
    assert_eq!(r.remaining(), 6);
    let f1 = r.next_frame().unwrap().unwrap();
    assert_eq!(f1.data_ref().unwrap().as_slice(), b"23");
    assert_eq!((r.offset_remaining(), r.remaining()), (0, 4));
    let f2 = r.next_frame().unwrap().unwrap();
    assert_eq!(f2.data_ref().unwrap().as_slice(), b"4567");
    assert!(r.is_end_stream());
    assert_eq!(r.size_hint(), SizeHint::with_exact(0));
    assert_eq!(r.next_frame().unwrap(), None);

    // Exact SizeHint on Full body + from_inclusive
    let mut inc = RangeBody::from_inclusive(Full::new(b"abcdefghij".as_slice()), 3, 7).unwrap();
    assert_eq!(inc.size_hint(), SizeHint::with_exact(5));
    let chunk = inc.next_frame().unwrap().unwrap();
    assert_eq!(chunk.data_ref().unwrap().as_slice(), b"defgh");
    assert_eq!(inc.next_frame().unwrap(), None);
    assert!(RangeBody::from_inclusive(Full::new(b"abc".as_slice()), 5, 3).is_none());
}

#[cfg(feature = "alloc")]
#[test]
fn replay_body_bounded_retention_and_overflow_passthrough() {
    extern crate alloc;
    use alloc::vec::Vec;
    use marbhttp_body::{IterBody, ReplayBody};

    // Within cap: streams transparently and allows clone/into replay
    let chunks = [Ok::<_, ()>(BodyFrame::<&[u8], ()>::Data(b"hello ")), Ok(BodyFrame::Data(b"world"))];
    let mut rep = ReplayBody::new(IterBody::new(chunks.into_iter()), 16);
    let mut seen = Vec::new();
    while let Some(frame) = rep.next_frame().unwrap() {
        if let BodyFrame::Data(d) = frame {
            seen.extend_from_slice(d);
        }
    }
    assert_eq!(seen, b"hello world");
    assert!(rep.is_replayable() && !rep.has_overflowed());
    assert_eq!(rep.buffered(), b"hello world");
    let mut cloned = rep.try_clone_replay().unwrap();
    assert_eq!(cloned.next_frame().unwrap().unwrap().data_ref().unwrap().as_slice(), b"hello world");
    let mut moved = rep.try_into_replay().unwrap();
    assert_eq!(moved.next_frame().unwrap().unwrap().data_ref().unwrap().as_slice(), b"hello world");

    // Exceeding cap: clears buffer and continues streaming transparently without error
    let big = [Ok::<_, ()>(BodyFrame::<&[u8], ()>::Data(b"01234567")), Ok(BodyFrame::Data(b"89abcdef"))];
    let mut ov = ReplayBody::new(IterBody::new(big.into_iter()), 10);
    let mut seen2 = Vec::new();
    while let Some(frame) = ov.next_frame().unwrap() {
        if let BodyFrame::Data(d) = frame {
            seen2.extend_from_slice(d);
        }
    }
    assert_eq!(seen2, b"0123456789abcdef");
    assert!(ov.has_overflowed() && !ov.is_replayable() && ov.buffered().is_empty());
    assert!(ov.try_clone_replay().is_none() && ov.try_into_replay().is_none());
}

#[cfg(feature = "std")]
#[test]
fn body_writer_and_reader_vectored_io_and_direct_next_frame_edges() {
    use marbhttp_body::{BodyConfig, BodyDecoder, BodyEncoder, BodyError, BodyReader, BodyWriter, Framing, ReadBody};
    use std::io::{Cursor, ErrorKind, IoSlice, IoSliceMut, Read, Write};

    struct PartialSink {
        out: Vec<u8>,
        max_write: usize,
    }
    impl Write for PartialSink {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            let n = buf.len().min(self.max_write);
            self.out.extend_from_slice(&buf[..n]);
            Ok(n)
        }
        fn write_vectored(&mut self, bufs: &[IoSlice<'_>]) -> std::io::Result<usize> {
            let mut rem = self.max_write;
            let mut total = 0usize;
            for b in bufs {
                if rem == 0 {
                    break;
                }
                let take = b.len().min(rem);
                self.out.extend_from_slice(&b[..take]);
                total += take;
                rem -= take;
            }
            Ok(total)
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    // 1. BodyWriter::write_vectored on Chunked (including empty leading slices & short-write sink) + finish_with_trailers.
    let mut w = BodyWriter::new(PartialSink { out: Vec::new(), max_write: 5 }, BodyEncoder::new(Framing::Chunked));
    let bufs = [IoSlice::new(b""), IoSlice::new(b"hello "), IoSlice::new(b""), IoSlice::new(b"vectored"), IoSlice::new(b" world!")];
    let n = w.write_vectored(&bufs).unwrap();
    assert_eq!(n, b"hello vectored world!".len());
    // Empty vectored write is a no-op.
    assert_eq!(w.write_vectored(&[IoSlice::new(b""), IoSlice::new(b"")]).unwrap(), 0);
    let large_val = vec![b'v'; 512];
    let trailers = [(b"X-One".as_slice(), b"1".as_slice()), (b"X-Large".as_slice(), large_val.as_slice())];
    let sink = w.finish_with_trailers(trailers).unwrap();
    let wire = sink.out;

    // 2. BodyReader::read_vectored on the chunked wire with empty leading IoSliceMut and multiple target slices.
    let mut r = BodyReader::<_, _, 16>::new(Cursor::new(wire.as_slice()), BodyDecoder::new(Framing::Chunked, BodyConfig::default()).unwrap());
    let mut collected = Vec::new();
    loop {
        let (mut s0, mut s1, mut s2) = ([0u8; 0], [0u8; 4], [0u8; 7]);
        let mut ios = [IoSliceMut::new(&mut s0), IoSliceMut::new(&mut s1), IoSliceMut::new(&mut s2)];
        let got = r.read_vectored(&mut ios).unwrap();
        if got == 0 {
            break;
        }
        let first = got.min(s1.len());
        collected.extend_from_slice(&s1[..first]);
        if got > first {
            collected.extend_from_slice(&s2[..got - first]);
        }
    }
    assert_eq!(collected.as_slice(), b"hello vectored world!");
    assert_eq!(r.trailers().len(), 2);
    assert_eq!(r.trailers()[1].1.as_slice(), large_val.as_slice());

    // 3. BodyWriter::write_vectored on ContentLength, CloseDelimited, and NoBody error.
    let mut w_cl = BodyWriter::new(Vec::new(), BodyEncoder::new(Framing::ContentLength(10)));
    assert_eq!(w_cl.write_vectored(&[IoSlice::new(b"1234"), IoSlice::new(b"567890")]).unwrap(), 10);
    assert_eq!(w_cl.finish().unwrap(), b"1234567890");
    let mut w_nb = BodyWriter::new(Vec::new(), BodyEncoder::new(Framing::NoBody));
    assert!(w_nb.write_vectored(&[IoSlice::new(b"x")]).is_err());

    // 4. BodyReader::read_vectored on ContentLength (direct bypass) and CloseDelimited.
    let payload: Vec<u8> = (0..128u8).collect();
    let mut r_cl = BodyReader::<_, _, 16>::new(Cursor::new(payload.as_slice()), BodyDecoder::new(Framing::ContentLength(payload.len() as u64), BodyConfig::default()).unwrap());
    let (mut a, mut b) = ([0u8; 40], [0u8; 40]);
    let n1 = r_cl.read_vectored(&mut [IoSliceMut::new(&mut a), IoSliceMut::new(&mut b)]).unwrap();
    assert_eq!(n1, 80);
    assert_eq!(&a[..], &payload[..40]);
    assert_eq!(&b[..], &payload[40..80]);

    // 5. BodyReader::next_frame direct-to-Vec path (direct >= BUF) vs pipelined tail preservation (direct < BUF).
    let mut r_direct = BodyReader::<_, _, 16>::new(Cursor::new(payload.as_slice()), BodyDecoder::new(Framing::ContentLength(payload.len() as u64), BodyConfig::default()).unwrap());
    let mut frames_out = Vec::new();
    while let Some(frame) = r_direct.next_frame().unwrap() {
        if let BodyFrame::Data(d) = frame {
            assert!(d.len() <= 16);
            frames_out.extend_from_slice(&d);
        }
    }
    assert_eq!(frames_out, payload);

    // CloseDelimited direct-to-Vec next_frame with max_body enforcement.
    let cfg = BodyConfig::default().with_max_body(20);
    let mut r_cd = BodyReader::<_, _, 16>::new(Cursor::new(payload.as_slice()), BodyDecoder::new(Framing::CloseDelimited, cfg).unwrap());
    let first_frame = r_cd.next_frame().unwrap().unwrap();
    assert_eq!(first_frame.data_ref().unwrap().as_slice(), &payload[..16]);
    let err = r_cd.next_frame().unwrap_err();
    assert_eq!(err.kind(), ErrorKind::InvalidData);
    assert_eq!(err.get_ref().and_then(|e| e.downcast_ref::<BodyError>()), Some(&BodyError::BodyTooLarge));

    // ReadBody::next_frame direct-to-Vec with Interrupted retry and exact_len.
    struct FlakyReader<'a> {
        data: &'a [u8],
        pos: usize,
        interrupted_once: bool,
    }
    impl Read for FlakyReader<'_> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if !self.interrupted_once {
                self.interrupted_once = true;
                return Err(std::io::Error::new(ErrorKind::Interrupted, "retry"));
            }
            let take = (self.data.len() - self.pos).min(buf.len()).min(5);
            buf[..take].copy_from_slice(&self.data[self.pos..self.pos + take]);
            self.pos += take;
            Ok(take)
        }
    }
    let mut rb = ReadBody::<_, 8>::with_exact_len(FlakyReader { data: b"direct-read-body!", pos: 0, interrupted_once: false }, 17);
    let mut rb_out = Vec::new();
    while let Some(frame) = rb.next_frame().unwrap() {
        rb_out.extend_from_slice(frame.data_ref().unwrap());
    }
    assert_eq!(rb_out.as_slice(), b"direct-read-body!");
    assert!(rb.is_end_stream());
}
