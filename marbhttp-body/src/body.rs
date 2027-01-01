//! Zero-overhead, `no_std` synchronous [`Body`] trait, [`BodyFrame`] enum, and streaming combinators.
//!
//! ```rust
//! use marbhttp_body::{Body, BodyFrame, Empty, Full};
//! let mut empty = Empty::<&[u8]>::new();
//! assert!(empty.is_end_stream() && empty.next_frame().unwrap().is_none());
//! let mut full = Full::new(b"hello".as_slice());
//! assert_eq!(full.size_hint().exact(), Some(5));
//! assert_eq!(full.next_frame().unwrap(), Some(BodyFrame::Data(b"hello".as_slice())));
//! assert!(full.next_frame().unwrap().is_none());
//! ```

use core::convert::Infallible;
use core::fmt;
use core::marker::PhantomData;

#[cfg(feature = "alloc")]
use crate::CollectedBody;
use crate::SizeHint;

#[doc = "One streaming HTTP body frame: either payload [`Self::Data`] or trailing headers [`Self::Trailers`]."]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum BodyFrame<D, T = ()> {
    #[doc = "Payload data chunk."]
    Data(D),
    #[doc = "Trailing HTTP header block."]
    Trailers(T),
}
impl<D, T> BodyFrame<D, T> {
    #[doc = "Creates a [`Self::Data`] frame."]
    #[inline(always)]
    pub const fn data(buf: D) -> Self {
        Self::Data(buf)
    }
    #[doc = "Creates a [`Self::Trailers`] frame."]
    #[inline(always)]
    pub const fn trailers(trailers: T) -> Self {
        Self::Trailers(trailers)
    }
    #[doc = "Returns `true` if this frame is [`Self::Data`]."]
    #[inline(always)]
    pub const fn is_data(&self) -> bool {
        matches!(self, Self::Data(_))
    }
    #[doc = "Returns `true` if this frame is [`Self::Trailers`]."]
    #[inline(always)]
    pub const fn is_trailers(&self) -> bool {
        matches!(self, Self::Trailers(_))
    }
    #[doc = "Returns a reference to the data payload if this frame is [`Self::Data`]."]
    #[inline(always)]
    pub const fn data_ref(&self) -> Option<&D> {
        match self {
            Self::Data(d) => Some(d),
            Self::Trailers(_) => None,
        }
    }
    #[doc = "Returns a reference to the trailers if this frame is [`Self::Trailers`]."]
    #[inline(always)]
    pub const fn trailers_ref(&self) -> Option<&T> {
        match self {
            Self::Trailers(t) => Some(t),
            Self::Data(_) => None,
        }
    }
    #[doc = "Unwraps the data payload, or returns `Err(self)` if this frame is trailers."]
    #[inline(always)]
    pub fn into_data(self) -> Result<D, Self> {
        match self {
            Self::Data(d) => Ok(d),
            other => Err(other),
        }
    }
    #[doc = "Unwraps the trailers, or returns `Err(self)` if this frame is data."]
    #[inline(always)]
    pub fn into_trailers(self) -> Result<T, Self> {
        match self {
            Self::Trailers(t) => Ok(t),
            other => Err(other),
        }
    }
}
#[doc = "Result returned by [`Body::next_frame`]."]
pub type NextFrame<D, T, E> = Result<Option<BodyFrame<D, T>>, E>;
type EmptyMarker<D, T, E> = PhantomData<fn() -> (D, T, E)>;
#[doc = "Zero-overhead synchronous streaming HTTP body trait yielding [`BodyFrame`] items and [`SizeHint`] bounds."]
pub trait Body {
    #[doc = "Payload chunk type yielded by [`BodyFrame::Data`]."]
    type Data: AsRef<[u8]>;
    #[doc = "Trailer block type yielded by [`BodyFrame::Trailers`]."]
    type Trailers;
    #[doc = "Error type returned if reading the next frame fails."]
    type Error;
    #[doc = "Pulls the next [`BodyFrame`] from this body, returning `Ok(None)` when exhausted."]
    fn next_frame(&mut self) -> NextFrame<Self::Data, Self::Trailers, Self::Error>;
    #[doc = "Returns `true` when the body is known to yield no more frames."]
    #[inline]
    fn is_end_stream(&self) -> bool {
        false
    }
    #[doc = "Returns remaining payload size bounds (`lower`..=`upper`)."]
    #[inline]
    fn size_hint(&self) -> SizeHint {
        SizeHint::default()
    }
    #[doc = "Wraps this body in a [`Limited`] combinator rejecting payloads exceeding `limit` bytes."]
    #[inline(always)]
    fn limited(self, limit: u64) -> Limited<Self>
    where
        Self: Sized,
    {
        Limited::new(self, limit)
    }
    #[doc = "Wraps this body in a [`MapFrame`] combinator transforming each yielded [`BodyFrame`]."]
    #[inline(always)]
    fn map_frame<F, D2, T2>(self, f: F) -> MapFrame<Self, F>
    where
        Self: Sized,
        D2: AsRef<[u8]>,
        F: FnMut(BodyFrame<Self::Data, Self::Trailers>) -> BodyFrame<D2, T2>,
    {
        MapFrame::new(self, f)
    }
    #[doc = "Wraps this body in a [`MapErr`] combinator transforming any yielded error."]
    #[inline(always)]
    fn map_err<F, E2>(self, f: F) -> MapErr<Self, F>
    where
        Self: Sized,
        F: FnMut(Self::Error) -> E2,
    {
        MapErr::new(self, f)
    }
    #[doc = "Wraps this body in a [`WithTrailers`] combinator appending or merging `trailers` after the inner body finishes."]
    #[inline]
    fn with_trailers<T>(self, trailers: T) -> WithTrailers<Self, T>
    where
        Self: Sized,
        Self::Trailers: MergeTrailers<T>,
    {
        WithTrailers::new(self, trailers)
    }
    #[doc = "Wraps this body in a [`WithDeferredTrailers`] combinator folding streamed data slices into `state` via `on_data` and emitting optional computed trailers at EOF via `finish`."]
    #[inline]
    fn with_deferred_trailers<S, O, F, T>(self, state: S, on_data: O, finish: F) -> WithDeferredTrailers<Self, S, O, F>
    where
        Self: Sized,
        Self::Data: AsRef<[u8]>,
        O: FnMut(&mut S, &[u8]),
        F: FnOnce(S) -> Option<T>,
        Self::Trailers: MergeTrailers<T>,
    {
        WithDeferredTrailers::new(self, state, on_data, finish)
    }
    #[doc = "Chains `other` immediately after this body finishes."]
    #[inline(always)]
    fn chain<B>(self, other: B) -> Chain<Self, B>
    where
        Self: Sized,
        B: Body<Data = Self::Data, Trailers = Self::Trailers, Error = Self::Error>,
    {
        Chain::new(self, other)
    }
    #[doc = "Wraps this body in a [`Fuse`] combinator that stops polling once `Ok(None)` is observed."]
    #[inline(always)]
    fn fuse(self) -> Fuse<Self>
    where
        Self: Sized,
    {
        Fuse::new(self)
    }
    #[doc = "Wraps this body in an [`InspectFrame`] combinator invoking `f` on every yielded [`BodyFrame`]."]
    #[inline(always)]
    fn inspect_frame<F>(self, f: F) -> InspectFrame<Self, F>
    where
        Self: Sized,
        F: FnMut(&BodyFrame<Self::Data, Self::Trailers>),
    {
        InspectFrame::new(self, f)
    }
    #[doc = "Wraps this body in an [`InspectErr`] combinator invoking `f` on every yielded error."]
    #[inline(always)]
    fn inspect_err<F>(self, f: F) -> InspectErr<Self, F>
    where
        Self: Sized,
        F: FnMut(&Self::Error),
    {
        InspectErr::new(self, f)
    }
    #[doc = "Adapts this body into a [`BodyFrames`] iterator yielding `Result<BodyFrame<_, _>, _>` items."]
    #[inline(always)]
    fn into_frames(self) -> BodyFrames<Self>
    where
        Self: Sized,
    {
        BodyFrames::new(self)
    }
    #[doc = "Adapts this body into a [`BodyDataIter`] iterator yielding `Result<Self::Data, Self::Error>` items (skipping trailers)."]
    #[inline(always)]
    fn into_data_iter(self) -> BodyDataIter<Self>
    where
        Self: Sized,
    {
        BodyDataIter::new(self)
    }
    #[cfg(feature = "alloc")]
    #[doc = "Erases this body's concrete type behind a heap-allocated `Send` [`BoxBody`]."]
    #[inline(always)]
    fn boxed(self) -> BoxBody<Self::Data, Self::Trailers, Self::Error>
    where
        Self: Sized + Send + 'static,
    {
        BoxBody::new(self)
    }
    #[cfg(feature = "alloc")]
    #[doc = "Erases this body's concrete type behind a heap-allocated `!Send` [`LocalBoxBody`]."]
    #[inline(always)]
    fn boxed_local(self) -> LocalBoxBody<Self::Data, Self::Trailers, Self::Error>
    where
        Self: Sized + 'static,
    {
        LocalBoxBody::new(self)
    }
    #[cfg(feature = "alloc")]
    #[doc = "Erases this body's concrete type behind a heap-allocated `Send + Sync` [`SyncBoxBody`]."]
    #[inline(always)]
    fn boxed_sync(self) -> SyncBoxBody<Self::Data, Self::Trailers, Self::Error>
    where
        Self: Sized + Send + Sync + 'static,
    {
        SyncBoxBody::new(self)
    }
    #[cfg(feature = "alloc")]
    #[doc = "Wraps this body in a [`Collect`] combinator that gathers all data and trailers into a [`CollectedBody`]."]
    #[inline(always)]
    fn collect(self) -> Collect<Self>
    where
        Self: Sized,
        Self::Trailers: IntoCollectedTrailers,
    {
        Collect::new(self)
    }
    #[cfg(feature = "std")]
    #[doc = "Adapts this body into a streaming [`crate::BodyStreamReader`] implementing [`std::io::Read`] and [`std::io::BufRead`]."]
    #[inline(always)]
    fn into_reader(self) -> crate::io::BodyStreamReader<Self>
    where
        Self: Sized,
        Self::Trailers: IntoCollectedTrailers,
        Self::Error: core::error::Error + Send + Sync + 'static,
    {
        crate::io::BodyStreamReader::new(self)
    }
}
impl<B: Body + ?Sized> Body for &mut B {
    type Data = B::Data;
    type Trailers = B::Trailers;
    type Error = B::Error;
    #[inline(always)]
    fn next_frame(&mut self) -> NextFrame<Self::Data, Self::Trailers, Self::Error> {
        (**self).next_frame()
    }
    #[inline(always)]
    fn is_end_stream(&self) -> bool {
        (**self).is_end_stream()
    }
    #[inline(always)]
    fn size_hint(&self) -> SizeHint {
        (**self).size_hint()
    }
}
#[doc = "A [`Body`] that is always empty and yields no frames."]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Empty<D = &'static [u8], T = (), E = Infallible> {
    _marker: EmptyMarker<D, T, E>,
}
impl<D, T, E> Empty<D, T, E> {
    #[doc = "Creates a new empty body."]
    #[inline(always)]
    pub const fn new() -> Self {
        Self { _marker: PhantomData }
    }
}
impl<D, T, E> Default for Empty<D, T, E> {
    #[inline(always)]
    fn default() -> Self {
        Self::new()
    }
}
impl<D: AsRef<[u8]>, T, E> Body for Empty<D, T, E> {
    type Data = D;
    type Trailers = T;
    type Error = E;
    #[inline(always)]
    fn next_frame(&mut self) -> NextFrame<D, T, E> {
        Ok(None)
    }
    #[inline(always)]
    fn is_end_stream(&self) -> bool {
        true
    }
    #[inline(always)]
    fn size_hint(&self) -> SizeHint {
        SizeHint::with_exact(0)
    }
}
#[doc = "A [`Body`] consisting of a single complete payload chunk."]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Full<D, T = (), E = Infallible> {
    data: Option<D>,
    _marker: PhantomData<fn() -> (T, E)>,
}
impl<D: AsRef<[u8]>> Full<D, (), Infallible> {
    #[doc = "Creates a new single-chunk body (empty input yields no frames)."]
    #[inline(always)]
    pub fn new(data: D) -> Self {
        Self { data: (!data.as_ref().is_empty()).then_some(data), _marker: PhantomData }
    }
}
impl<D: AsRef<[u8]>, T, E> Default for Full<D, T, E> {
    #[inline(always)]
    fn default() -> Self {
        Self { data: None, _marker: PhantomData }
    }
}
impl<D: AsRef<[u8]>, T, E> Body for Full<D, T, E> {
    type Data = D;
    type Trailers = T;
    type Error = E;
    #[inline(always)]
    fn next_frame(&mut self) -> NextFrame<D, T, E> {
        Ok(self.data.take().map(BodyFrame::Data))
    }
    #[inline(always)]
    fn is_end_stream(&self) -> bool {
        self.data.is_none()
    }
    #[inline(always)]
    fn size_hint(&self) -> SizeHint {
        SizeHint::with_exact(self.data.as_ref().map_or(0, |d| d.as_ref().len() as u64))
    }
}
#[doc = "Error returned when a [`Limited`] body exceeds its configured maximum byte limit."]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct LengthLimitError {
    #[doc = "Configured maximum payload byte limit that was exceeded."]
    pub limit: u64,
}
impl fmt::Display for LengthLimitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "body length limit exceeded (max {} bytes)", self.limit)
    }
}
impl core::error::Error for LengthLimitError {}
#[doc = "Error returned by [`Limited`]: either an inner body error or a [`LengthLimitError`]."]
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum LimitedError<E> {
    #[doc = "Error produced by the wrapped inner [`Body`]."]
    Inner(E),
    #[doc = "Body payload exceeded the configured byte limit."]
    LimitExceeded(LengthLimitError),
}
impl<E: fmt::Display> fmt::Display for LimitedError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Inner(e) => fmt::Display::fmt(e, f),
            Self::LimitExceeded(e) => fmt::Display::fmt(e, f),
        }
    }
}
impl<E: core::error::Error + 'static> core::error::Error for LimitedError<E> {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Inner(e) => Some(e),
            Self::LimitExceeded(e) => Some(e),
        }
    }
}
const LIM_ACTIVE: u8 = 0;
const LIM_EOF: u8 = 1;
const LIM_EXCEEDED: u8 = 2;
#[doc = "Streaming [`Body`] combinator enforcing a hard upper bound on cumulative payload bytes."]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Limited<B> {
    inner: B,
    limit: u64,
    remaining: u64,
    state: u8,
}
impl<B> Limited<B> {
    #[doc = "Wraps `inner` with a maximum payload byte budget of `limit`."]
    #[inline(always)]
    pub const fn new(inner: B, limit: u64) -> Self {
        Self { inner, limit, remaining: limit, state: LIM_ACTIVE }
    }
    #[doc = "Returns the configured maximum byte limit."]
    #[inline(always)]
    pub const fn limit(&self) -> u64 {
        self.limit
    }
    #[doc = "Returns remaining allowed payload bytes."]
    #[inline(always)]
    pub const fn remaining(&self) -> u64 {
        self.remaining
    }
    impl_inner_accessors!(B);
}
impl<B: Body> Body for Limited<B> {
    type Data = B::Data;
    type Trailers = B::Trailers;
    type Error = LimitedError<B::Error>;
    #[inline]
    fn next_frame(&mut self) -> NextFrame<Self::Data, Self::Trailers, Self::Error> {
        match self.state {
            LIM_EOF => return Ok(None),
            LIM_EXCEEDED => return Err(LimitedError::LimitExceeded(LengthLimitError { limit: self.limit })),
            _ => {}
        }
        match self.inner.next_frame().map_err(LimitedError::Inner)? {
            Some(BodyFrame::Data(d)) => {
                let len = d.as_ref().len() as u64;
                if len > self.remaining {
                    self.state = LIM_EXCEEDED;
                    return Err(LimitedError::LimitExceeded(LengthLimitError { limit: self.limit }));
                }
                self.remaining -= len;
                Ok(Some(BodyFrame::Data(d)))
            }
            Some(BodyFrame::Trailers(t)) => Ok(Some(BodyFrame::Trailers(t))),
            None => {
                self.state = LIM_EOF;
                Ok(None)
            }
        }
    }
    #[inline(always)]
    fn is_end_stream(&self) -> bool {
        self.state == LIM_EOF || (self.state == LIM_ACTIVE && self.inner.is_end_stream())
    }
    #[inline(always)]
    fn size_hint(&self) -> SizeHint {
        if self.state == LIM_EOF {
            return SizeHint::with_exact(0);
        }
        let h = self.inner.size_hint();
        SizeHint::new(h.lower.min(self.remaining), Some(h.upper.map_or(self.remaining, |u| u.min(self.remaining))))
    }
}
macro_rules! def_fn_combinator {
    ($name:ident, $doc:literal, $ndoc:literal) => {
        #[doc = $doc]
        #[derive(Clone, Copy, Debug)]
        pub struct $name<B, F> {
            inner: B,
            f: F,
        }
        impl<B, F> $name<B, F> {
            #[doc = $ndoc]
            #[inline(always)]
            pub const fn new(inner: B, f: F) -> Self {
                Self { inner, f }
            }
            impl_inner_accessors!(B);
        }
    };
}
def_fn_combinator!(MapFrame, "Streaming [`Body`] combinator applying a mapping closure `F` to every yielded [`BodyFrame`].", "Creates a new [`MapFrame`] combinator over `inner` and mapping function `f`.");
impl<B: Body, F: FnMut(BodyFrame<B::Data, B::Trailers>) -> BodyFrame<D2, T2>, D2: AsRef<[u8]>, T2> Body for MapFrame<B, F> {
    type Data = D2;
    type Trailers = T2;
    type Error = B::Error;
    #[inline]
    fn next_frame(&mut self) -> NextFrame<D2, T2, B::Error> {
        self.inner.next_frame().map(|o| o.map(&mut self.f))
    }
    #[inline(always)]
    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }
    #[inline(always)]
    fn size_hint(&self) -> SizeHint {
        if self.inner.is_end_stream() {
            SizeHint::with_exact(0)
        } else {
            SizeHint::default()
        }
    }
}
macro_rules! impl_forward_body_meta {
    () => {
        #[inline(always)]
        fn is_end_stream(&self) -> bool {
            self.inner.is_end_stream()
        }
        #[inline(always)]
        fn size_hint(&self) -> SizeHint {
            self.inner.size_hint()
        }
    };
}
def_fn_combinator!(MapErr, "Streaming [`Body`] combinator applying a mapping closure `F` to any yielded error.", "Creates a new [`MapErr`] combinator over `inner` and error-mapping function `f`.");
impl<B: Body, F: FnMut(B::Error) -> E2, E2> Body for MapErr<B, F> {
    type Data = B::Data;
    type Trailers = B::Trailers;
    type Error = E2;
    #[inline]
    fn next_frame(&mut self) -> NextFrame<B::Data, B::Trailers, E2> {
        self.inner.next_frame().map_err(&mut self.f)
    }
    impl_forward_body_meta!();
}
def_fn_combinator!(InspectFrame, "Streaming [`Body`] combinator invoking an inspection closure `F` on every yielded [`BodyFrame`].", "Creates a new [`InspectFrame`] combinator over `inner` and inspection closure `f`.");
impl<B: Body, F: FnMut(&BodyFrame<B::Data, B::Trailers>)> Body for InspectFrame<B, F> {
    type Data = B::Data;
    type Trailers = B::Trailers;
    type Error = B::Error;
    #[inline]
    fn next_frame(&mut self) -> NextFrame<B::Data, B::Trailers, B::Error> {
        let frame = self.inner.next_frame()?;
        if let Some(ref f) = frame {
            (self.f)(f);
        }
        Ok(frame)
    }
    impl_forward_body_meta!();
}
def_fn_combinator!(InspectErr, "Streaming [`Body`] combinator invoking an inspection closure `F` on every yielded error.", "Creates a new [`InspectErr`] combinator over `inner` and error-inspection closure `f`.");
impl<B: Body, F: FnMut(&B::Error)> Body for InspectErr<B, F> {
    type Data = B::Data;
    type Trailers = B::Trailers;
    type Error = B::Error;
    #[inline]
    fn next_frame(&mut self) -> NextFrame<B::Data, B::Trailers, B::Error> {
        let res = self.inner.next_frame();
        if let Err(ref e) = res {
            (self.f)(e);
        }
        res
    }
    impl_forward_body_meta!();
}
#[doc = "Static-dispatch sum [`Body`] delegating to either a [`Self::Left`] or [`Self::Right`] body."]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Either<L, R> {
    #[doc = "Left body variant."]
    Left(L),
    #[doc = "Right body variant."]
    Right(R),
}
impl<L, R> Either<L, R> {
    #[doc = "Returns `true` if this value is [`Self::Left`]."]
    #[inline(always)]
    pub const fn is_left(&self) -> bool {
        matches!(self, Self::Left(_))
    }
    #[doc = "Returns `true` if this value is [`Self::Right`]."]
    #[inline(always)]
    pub const fn is_right(&self) -> bool {
        matches!(self, Self::Right(_))
    }
}
impl<L: Body, R: Body<Data = L::Data, Trailers = L::Trailers, Error = L::Error>> Body for Either<L, R> {
    type Data = L::Data;
    type Trailers = L::Trailers;
    type Error = L::Error;
    #[inline]
    fn next_frame(&mut self) -> NextFrame<L::Data, L::Trailers, L::Error> {
        match self {
            Self::Left(l) => l.next_frame(),
            Self::Right(r) => r.next_frame(),
        }
    }
    #[inline(always)]
    fn is_end_stream(&self) -> bool {
        match self {
            Self::Left(l) => l.is_end_stream(),
            Self::Right(r) => r.is_end_stream(),
        }
    }
    #[inline(always)]
    fn size_hint(&self) -> SizeHint {
        match self {
            Self::Left(l) => l.size_hint(),
            Self::Right(r) => r.size_hint(),
        }
    }
}
#[doc = "Trait for merging an inner [`Body::Trailers`] block with appended trailers in [`WithTrailers`]."]
pub trait MergeTrailers<T = Self>: Sized {
    #[doc = "Resulting trailer type emitted by [`WithTrailers`]."]
    type Output;
    #[doc = "Merges `extra` trailers into an inner trailer block `self`."]
    fn merge_trailers(self, extra: T) -> Self::Output;
    #[doc = "Converts appended trailers `extra` into [`Self::Output`] when the inner body yielded no trailers."]
    fn from_extra(extra: T) -> Self::Output;
    #[doc = "Converts a subsequent inner trailer block after appended trailers were already emitted (`None` skips empty unit trailers)."]
    fn into_output(self) -> Option<Self::Output>;
}
impl<T> MergeTrailers<T> for () {
    type Output = T;
    #[inline(always)]
    fn merge_trailers(self, extra: T) -> T {
        extra
    }
    #[inline(always)]
    fn from_extra(extra: T) -> T {
        extra
    }
    #[inline(always)]
    fn into_output(self) -> Option<T> {
        None
    }
}
#[cfg(feature = "alloc")]
type OwnedTrailers = alloc::vec::Vec<(alloc::vec::Vec<u8>, alloc::vec::Vec<u8>)>;
#[cfg(feature = "alloc")]
impl MergeTrailers<OwnedTrailers> for OwnedTrailers {
    type Output = Self;
    #[inline]
    fn merge_trailers(mut self, extra: Self) -> Self {
        extra.extend_trailers(&mut self);
        self
    }
    #[inline(always)]
    fn from_extra(extra: Self) -> Self {
        extra
    }
    #[inline(always)]
    fn into_output(self) -> Option<Self> {
        Some(self)
    }
}
#[cfg(feature = "alloc")]
impl MergeTrailers<&[(&[u8], &[u8])]> for OwnedTrailers {
    type Output = Self;
    #[inline]
    fn merge_trailers(mut self, extra: &[(&[u8], &[u8])]) -> Self {
        extra.extend_trailers(&mut self);
        self
    }
    #[inline]
    fn from_extra(extra: &[(&[u8], &[u8])]) -> Self {
        Self::new().merge_trailers(extra)
    }
    #[inline(always)]
    fn into_output(self) -> Option<Self> {
        Some(self)
    }
}
#[doc = "Streaming [`Body`] combinator appending or merging trailing headers after the inner body finishes."]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct WithTrailers<B, T> {
    inner: B,
    trailers: Option<T>,
    inner_done: bool,
}
impl<B, T> WithTrailers<B, T> {
    #[doc = "Wraps `inner` to emit or merge `trailers` at the end of the stream."]
    #[inline(always)]
    pub const fn new(inner: B, trailers: T) -> Self {
        Self { inner, trailers: Some(trailers), inner_done: false }
    }
    impl_inner_accessors!(B);
}
#[inline]
fn poll_with_extra_trailers<B: Body, S, T>(
    inner: &mut B, inner_done: &mut bool, extra_state: &mut S, mut on_data: impl FnMut(&mut S, &B::Data), mut take_extra: impl FnMut(&mut S) -> Option<T>, mut on_err: impl FnMut(&mut S),
) -> NextFrame<B::Data, <B::Trailers as MergeTrailers<T>>::Output, B::Error>
where
    B::Trailers: MergeTrailers<T>,
{
    while !*inner_done {
        match inner.next_frame() {
            Ok(Some(BodyFrame::Data(d))) => {
                on_data(extra_state, &d);
                return Ok(Some(BodyFrame::Data(d)));
            }
            Ok(Some(BodyFrame::Trailers(t))) => {
                if let Some(extra) = take_extra(extra_state) {
                    return Ok(Some(BodyFrame::Trailers(t.merge_trailers(extra))));
                } else if let Some(out) = t.into_output() {
                    return Ok(Some(BodyFrame::Trailers(out)));
                }
            }
            Ok(None) => *inner_done = true,
            Err(e) => {
                on_err(extra_state);
                return Err(e);
            }
        }
    }
    Ok(take_extra(extra_state).map(|t| BodyFrame::Trailers(B::Trailers::from_extra(t))))
}
#[inline(always)]
fn size_hint_if_done<B: Body>(done: bool, inner: &B) -> SizeHint {
    if done {
        SizeHint::with_exact(0)
    } else {
        inner.size_hint()
    }
}
impl<B: Body, T> Body for WithTrailers<B, T>
where
    B::Trailers: MergeTrailers<T>,
{
    type Data = B::Data;
    type Trailers = <B::Trailers as MergeTrailers<T>>::Output;
    type Error = B::Error;
    #[inline]
    fn next_frame(&mut self) -> NextFrame<Self::Data, Self::Trailers, Self::Error> {
        poll_with_extra_trailers(&mut self.inner, &mut self.inner_done, &mut self.trailers, |_, _| {}, Option::take, |_| {})
    }
    #[inline(always)]
    fn is_end_stream(&self) -> bool {
        (self.inner_done || self.inner.is_end_stream()) && self.trailers.is_none()
    }
    #[inline(always)]
    fn size_hint(&self) -> SizeHint {
        size_hint_if_done(self.inner_done, &self.inner)
    }
}
#[doc = "Streaming [`Body`] combinator folding data slices into caller state in a single pass and emitting optional computed trailers at EOF."]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct WithDeferredTrailers<B, S, O, F> {
    inner: B,
    on_data: O,
    deferred: Option<(S, F)>,
    inner_done: bool,
}
impl<B, S, O, F> WithDeferredTrailers<B, S, O, F> {
    #[doc = "Wraps `inner` with initial fold `state`, per-chunk observer `on_data`, and EOF trailer finalizer `finish`."]
    #[inline(always)]
    pub const fn new(inner: B, state: S, on_data: O, finish: F) -> Self {
        Self { inner, on_data, deferred: Some((state, finish)), inner_done: false }
    }
    impl_inner_accessors!(B);
}
impl<B, S, O, F, T> Body for WithDeferredTrailers<B, S, O, F>
where
    B: Body,
    B::Data: AsRef<[u8]>,
    O: FnMut(&mut S, &[u8]),
    F: FnOnce(S) -> Option<T>,
    B::Trailers: MergeTrailers<T>,
{
    type Data = B::Data;
    type Trailers = <B::Trailers as MergeTrailers<T>>::Output;
    type Error = B::Error;
    #[inline]
    fn next_frame(&mut self) -> NextFrame<Self::Data, Self::Trailers, Self::Error> {
        let on_data = &mut self.on_data;
        poll_with_extra_trailers(
            &mut self.inner,
            &mut self.inner_done,
            &mut self.deferred,
            |deferred, d| {
                if let Some((ref mut state, _)) = *deferred {
                    on_data(state, d.as_ref());
                }
            },
            |deferred| deferred.take().and_then(|(state, finish)| finish(state)),
            |deferred| *deferred = None,
        )
    }
    #[inline(always)]
    fn is_end_stream(&self) -> bool {
        (self.inner_done || self.inner.is_end_stream()) && self.deferred.is_none()
    }
    #[inline(always)]
    fn size_hint(&self) -> SizeHint {
        size_hint_if_done(self.inner_done, &self.inner)
    }
}
#[doc = "Adapter turning any [`Iterator`] yielding `Result<BodyFrame<D, T>, E>` into a synchronous [`Body`]."]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct IterBody<I> {
    inner: I,
}
impl<I> IterBody<I> {
    #[doc = "Creates a new [`IterBody`] wrapping `inner`."]
    #[inline(always)]
    pub const fn new(inner: I) -> Self {
        Self { inner }
    }
    impl_inner_accessors!(I);
}
impl<I: Iterator<Item = Result<BodyFrame<D, T>, E>>, D: AsRef<[u8]>, T, E> Body for IterBody<I> {
    type Data = D;
    type Trailers = T;
    type Error = E;
    #[inline]
    fn next_frame(&mut self) -> NextFrame<D, T, E> {
        self.inner.next().transpose()
    }
}
#[doc = "Streaming [`Body`] combinator concatenating two bodies sequentially."]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Chain<A, B> {
    first: A,
    second: B,
    first_done: bool,
}
impl<A, B> Chain<A, B> {
    #[doc = "Creates a new [`Chain`] yielding all frames from `first`, followed by all frames from `second`."]
    #[inline(always)]
    pub const fn new(first: A, second: B) -> Self {
        Self { first, second, first_done: false }
    }
    #[doc = "Returns a shared reference to the first body."]
    #[inline(always)]
    pub const fn first_ref(&self) -> &A {
        &self.first
    }
    #[doc = "Returns a mutable reference to the first body."]
    #[inline(always)]
    pub const fn first_mut(&mut self) -> &mut A {
        &mut self.first
    }
    #[doc = "Returns a shared reference to the second body."]
    #[inline(always)]
    pub const fn second_ref(&self) -> &B {
        &self.second
    }
    #[doc = "Returns a mutable reference to the second body."]
    #[inline(always)]
    pub const fn second_mut(&mut self) -> &mut B {
        &mut self.second
    }
    #[doc = "Unwraps and returns `(first, second)`."]
    #[inline(always)]
    pub fn into_inner(self) -> (A, B) {
        (self.first, self.second)
    }
}
impl<A: Body, B: Body<Data = A::Data, Trailers = A::Trailers, Error = A::Error>> Body for Chain<A, B> {
    type Data = A::Data;
    type Trailers = A::Trailers;
    type Error = A::Error;
    #[inline]
    fn next_frame(&mut self) -> NextFrame<Self::Data, Self::Trailers, Self::Error> {
        if !self.first_done {
            match self.first.next_frame()? {
                Some(f) => return Ok(Some(f)),
                None => self.first_done = true,
            }
        }
        self.second.next_frame()
    }
    #[inline(always)]
    fn is_end_stream(&self) -> bool {
        (self.first_done || self.first.is_end_stream()) && self.second.is_end_stream()
    }
    #[inline]
    fn size_hint(&self) -> SizeHint {
        if self.first_done {
            return self.second.size_hint();
        }
        let (a, b) = (self.first.size_hint(), self.second.size_hint());
        SizeHint::new(
            a.lower.saturating_add(b.lower),
            match (a.upper, b.upper) {
                (Some(au), Some(bu)) => au.checked_add(bu),
                _ => None,
            },
        )
    }
}
#[doc = "Streaming [`Body`] combinator that stops polling the inner body once `Ok(None)` has been observed."]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Fuse<B> {
    inner: B,
    done: bool,
}
impl<B> Fuse<B> {
    #[doc = "Creates a new [`Fuse`] combinator wrapping `inner`."]
    #[inline(always)]
    pub const fn new(inner: B) -> Self {
        Self { inner, done: false }
    }
    impl_inner_accessors!(B);
}
impl<B: Body> Body for Fuse<B> {
    type Data = B::Data;
    type Trailers = B::Trailers;
    type Error = B::Error;
    #[inline]
    fn next_frame(&mut self) -> NextFrame<B::Data, B::Trailers, B::Error> {
        if self.done {
            return Ok(None);
        }
        let frame = self.inner.next_frame()?;
        if frame.is_none() {
            self.done = true;
        }
        Ok(frame)
    }
    #[inline(always)]
    fn is_end_stream(&self) -> bool {
        self.done || self.inner.is_end_stream()
    }
    #[inline(always)]
    fn size_hint(&self) -> SizeHint {
        if self.done {
            SizeHint::with_exact(0)
        } else {
            self.inner.size_hint()
        }
    }
}
#[doc = "Iterator adapter yielding `Result<BodyFrame<B::Data, B::Trailers>, B::Error>` from any [`Body`]."]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct BodyFrames<B> {
    inner: B,
}
impl<B> BodyFrames<B> {
    #[doc = "Creates a new [`BodyFrames`] iterator wrapping `inner`."]
    #[inline(always)]
    pub const fn new(inner: B) -> Self {
        Self { inner }
    }
    impl_inner_accessors!(B);
}
impl<B: Body> Iterator for BodyFrames<B> {
    type Item = Result<BodyFrame<B::Data, B::Trailers>, B::Error>;
    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        self.inner.next_frame().transpose()
    }
}
#[doc = "Iterator adapter yielding `Result<B::Data, B::Error>` payload chunks from any [`Body`], skipping trailers."]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct BodyDataIter<B> {
    inner: B,
}
impl<B> BodyDataIter<B> {
    #[doc = "Creates a new [`BodyDataIter`] iterator wrapping `inner`."]
    #[inline(always)]
    pub const fn new(inner: B) -> Self {
        Self { inner }
    }
    impl_inner_accessors!(B);
}
impl<B: Body> Iterator for BodyDataIter<B> {
    type Item = Result<B::Data, B::Error>;
    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        loop {
            match self.inner.next_frame() {
                Ok(Some(BodyFrame::Data(d))) => return Some(Ok(d)),
                Ok(Some(BodyFrame::Trailers(_))) => continue,
                Ok(None) => return None,
                Err(e) => return Some(Err(e)),
            }
        }
    }
}
#[cfg(feature = "alloc")]
macro_rules! define_box_body {
    ($($doc:literal, $new_doc:literal, $name:ident $(+ $bound:path)*;)*) => {
        $(
            #[cfg(feature = "alloc")]
            #[doc = $doc]
            pub struct $name<D, T = (), E = Infallible> {
                inner: alloc::boxed::Box<dyn Body<Data = D, Trailers = T, Error = E> $(+ $bound)* + 'static>,
            }
            #[cfg(feature = "alloc")]
            impl<D, T, E> fmt::Debug for $name<D, T, E> {
                fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                    f.debug_struct(stringify!($name)).finish_non_exhaustive()
                }
            }
            #[cfg(feature = "alloc")]
            impl<D: AsRef<[u8]>, T, E> $name<D, T, E> {
                #[doc = $new_doc]
                #[inline]
                pub fn new<B: Body<Data = D, Trailers = T, Error = E> $(+ $bound)* + 'static>(body: B) -> Self {
                    Self { inner: alloc::boxed::Box::new(body) }
                }
            }
            #[cfg(feature = "alloc")]
            impl<D: AsRef<[u8]>, T, E> Body for $name<D, T, E> {
                type Data = D;
                type Trailers = T;
                type Error = E;
                #[inline]
                fn next_frame(&mut self) -> NextFrame<D, T, E> {
                    self.inner.next_frame()
                }
                #[inline]
                fn is_end_stream(&self) -> bool {
                    self.inner.is_end_stream()
                }
                #[inline]
                fn size_hint(&self) -> SizeHint {
                    self.inner.size_hint()
                }
            }
        )*
    };
}
#[cfg(feature = "alloc")]
define_box_body!(
    "Type-erased, heap-allocated [`Body`] backed by dynamic dispatch.", "Boxes any compatible `Send + 'static` [`Body`] behind dynamic dispatch.", BoxBody + Send;
    "Type-erased, heap-allocated `!Send` [`Body`] for single-threaded dynamic dispatch.", "Boxes any compatible `'static` [`Body`] (including `!Send` bodies) behind dynamic dispatch.", LocalBoxBody;
    "Type-erased, heap-allocated `Send + Sync` [`Body`] backed by dynamic dispatch.", "Boxes any compatible `Send + Sync + 'static` [`Body`] behind dynamic dispatch.", SyncBoxBody + Send + Sync;
);
#[cfg(feature = "alloc")]
#[doc = "Conversion trait for appending [`Body::Trailers`] frames into a [`CollectedBody`]."]
pub trait IntoCollectedTrailers {
    #[doc = "Appends all trailers from `self` into `out`."]
    fn extend_trailers(self, out: &mut OwnedTrailers);
}
#[cfg(feature = "alloc")]
impl IntoCollectedTrailers for () {
    #[inline(always)]
    fn extend_trailers(self, _: &mut OwnedTrailers) {}
}
#[cfg(feature = "alloc")]
impl IntoCollectedTrailers for OwnedTrailers {
    #[inline]
    fn extend_trailers(mut self, out: &mut OwnedTrailers) {
        if out.is_empty() {
            *out = self;
        } else {
            out.append(&mut self);
        }
    }
}
#[cfg(feature = "alloc")]
impl IntoCollectedTrailers for &[(&[u8], &[u8])] {
    #[inline]
    fn extend_trailers(self, out: &mut OwnedTrailers) {
        out.reserve(self.len());
        for &(k, v) in self {
            out.push((k.to_vec(), v.to_vec()));
        }
    }
}
#[cfg(feature = "alloc")]
#[doc = "Streaming [`Body`] combinator collecting all data frames and trailers into a [`CollectedBody`]."]
#[derive(Clone, Debug)]
pub struct Collect<B> {
    inner: B,
}
#[cfg(feature = "alloc")]
impl<B: Body> Collect<B>
where
    B::Trailers: IntoCollectedTrailers,
{
    #[doc = "Creates a new [`Collect`] combinator over `inner`."]
    #[inline(always)]
    pub const fn new(inner: B) -> Self {
        Self { inner }
    }
    #[doc = "Drives the inner [`Body`] to completion and returns the [`CollectedBody`] containing all payload bytes and trailers."]
    pub fn collect(mut self) -> Result<CollectedBody, B::Error> {
        let mut out = CollectedBody { body: alloc::vec::Vec::new(), trailers: alloc::vec::Vec::new() };
        while let Some(frame) = self.inner.next_frame()? {
            match frame {
                BodyFrame::Data(d) => {
                    let bytes = d.as_ref();
                    if !bytes.is_empty() {
                        if out.body.is_empty() {
                            let sh = self.inner.size_hint();
                            let hint = if let Some(exact) = sh.exact() {
                                (bytes.len() as u64).saturating_add(exact).min(16 * 1024 * 1024) as usize
                            } else {
                                (bytes.len() as u64).saturating_add(sh.lower).min(64 * 1024) as usize
                            };
                            out.body.reserve(hint);
                        }
                        out.body.extend_from_slice(bytes);
                    }
                }
                BodyFrame::Trailers(t) => t.extend_trailers(&mut out.trailers),
            }
        }
        Ok(out)
    }
}

/// Zero-copy sliced chunk yielded by [`RangeBody`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct RangeChunk<D> {
    data: D,
    start: usize,
    end: usize,
}
impl<D: AsRef<[u8]>> RangeChunk<D> {
    /// Returns the sliced byte view of this chunk.
    #[inline(always)]
    pub fn as_slice(&self) -> &[u8] {
        &self.data.as_ref()[self.start..self.end]
    }
    /// Returns the underlying un-sliced chunk together with `(start, end)` byte bounds.
    #[inline(always)]
    pub fn into_parts(self) -> (D, usize, usize) {
        (self.data, self.start, self.end)
    }
}
impl<D: AsRef<[u8]>> AsRef<[u8]> for RangeChunk<D> {
    #[inline(always)]
    fn as_ref(&self) -> &[u8] {
        self.as_slice()
    }
}
impl<D: AsRef<[u8]>> core::ops::Deref for RangeChunk<D> {
    type Target = [u8];
    #[inline(always)]
    fn deref(&self) -> &[u8] {
        self.as_slice()
    }
}

/// Zero-copy `no_std` byte-range slicing [`Body`] adapter for RFC 9110 §14 `206 Partial Content`.
///
/// Skips `offset` payload bytes from `inner`, yields at most `len` payload bytes via [`RangeChunk`],
/// and stops cleanly at range end with an accurate [`SizeHint`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct RangeBody<B> {
    inner: B,
    skip: u64,
    remaining: u64,
    eof: bool,
}
impl<B> RangeBody<B> {
    /// Wraps `inner` to emit up to `len` payload bytes starting at byte `offset`.
    #[inline(always)]
    pub const fn new(inner: B, offset: u64, len: u64) -> Self {
        Self { inner, skip: offset, remaining: len, eof: len == 0 }
    }
    /// Wraps `inner` for an RFC 9110 inclusive byte range `start..=end_inclusive`, returning `None` if `start > end_inclusive`.
    #[inline(always)]
    pub fn from_inclusive(inner: B, start: u64, end_inclusive: u64) -> Option<Self> {
        if start > end_inclusive {
            return None;
        }
        let len = (end_inclusive - start).checked_add(1)?;
        Some(Self::new(inner, start, len))
    }
    /// Returns the number of leading payload bytes still to be skipped before emitting data.
    #[inline(always)]
    pub const fn offset_remaining(&self) -> u64 {
        self.skip
    }
    /// Returns the remaining number of payload bytes left to emit in this range.
    #[inline(always)]
    pub const fn remaining(&self) -> u64 {
        self.remaining
    }
    impl_inner_accessors!(B);
}
impl<B: Body> Body for RangeBody<B> {
    type Data = RangeChunk<B::Data>;
    type Trailers = B::Trailers;
    type Error = B::Error;
    #[inline]
    fn next_frame(&mut self) -> NextFrame<Self::Data, Self::Trailers, Self::Error> {
        if self.remaining == 0 || self.eof {
            return Ok(None);
        }
        loop {
            match self.inner.next_frame()? {
                None => {
                    self.eof = true;
                    return Ok(None);
                }
                Some(BodyFrame::Trailers(t)) => return Ok(Some(BodyFrame::Trailers(t))),
                Some(BodyFrame::Data(d)) => {
                    let bytes = d.as_ref();
                    let n = bytes.len() as u64;
                    if n == 0 {
                        continue;
                    }
                    if self.skip >= n {
                        self.skip -= n;
                        continue;
                    }
                    let start = self.skip as usize;
                    self.skip = 0;
                    let avail = (bytes.len() - start) as u64;
                    let take = avail.min(self.remaining) as usize;
                    self.remaining -= take as u64;
                    return Ok(Some(BodyFrame::Data(RangeChunk { data: d, start, end: start + take })));
                }
            }
        }
    }
    #[inline(always)]
    fn is_end_stream(&self) -> bool {
        self.remaining == 0 || self.eof || self.inner.is_end_stream()
    }
    #[inline]
    fn size_hint(&self) -> SizeHint {
        if self.remaining == 0 || self.eof {
            return SizeHint::with_exact(0);
        }
        let sh = self.inner.size_hint();
        let lower = sh.lower.saturating_sub(self.skip).min(self.remaining);
        let upper = Some(sh.upper.map_or(self.remaining, |u| u.saturating_sub(self.skip).min(self.remaining)));
        SizeHint { lower, upper }
    }
}

#[cfg(feature = "alloc")]
/// Bounded replayable/retry [`Body`] wrapper for HTTP 307/308 redirects and idempotent request retries.
///
/// Streams frames transparently from `inner` while retaining up to `max_buffer_bytes` of payload
/// bytes. If the streamed payload exceeds `max_buffer_bytes`, the retained buffer is cleared and
/// streaming continues transparently without failing; [`Self::try_clone_replay`] and
/// [`Self::try_into_replay`] then return `None`.
#[derive(Clone, Debug)]
pub struct ReplayBody<B> {
    inner: B,
    max_buffer_bytes: usize,
    buffer: alloc::vec::Vec<u8>,
    overflowed: bool,
    finished: bool,
}
#[cfg(feature = "alloc")]
impl<B> ReplayBody<B> {
    /// Wraps `inner`, retaining up to `max_buffer_bytes` of streamed payload bytes for replay.
    #[inline]
    pub const fn new(inner: B, max_buffer_bytes: usize) -> Self {
        Self { inner, max_buffer_bytes, buffer: alloc::vec::Vec::new(), overflowed: false, finished: false }
    }
    /// Returns the configured maximum replay buffer capacity in bytes.
    #[inline(always)]
    pub const fn max_buffer_bytes(&self) -> usize {
        self.max_buffer_bytes
    }
    /// Returns the payload bytes retained so far (empty if the body overflowed `max_buffer_bytes`).
    #[inline(always)]
    pub fn buffered(&self) -> &[u8] {
        &self.buffer
    }
    /// Returns `true` if the streamed body exceeded `max_buffer_bytes` and can no longer be replayed.
    #[inline(always)]
    pub const fn has_overflowed(&self) -> bool {
        self.overflowed
    }
    /// Returns `true` if the body has finished streaming within `max_buffer_bytes` and can be replayed.
    #[inline(always)]
    pub const fn is_replayable(&self) -> bool {
        self.finished && !self.overflowed
    }
    /// Clones the retained payload into a replayable [`Full`] body if the stream completed within `max_buffer_bytes`.
    #[inline]
    pub fn try_clone_replay(&self) -> Option<Full<alloc::vec::Vec<u8>>> {
        self.is_replayable().then(|| Full::new(self.buffer.clone()))
    }
    /// Moves the retained payload into a replayable [`Full`] body without copying if the stream completed within `max_buffer_bytes`.
    #[inline]
    pub fn try_into_replay(self) -> Option<Full<alloc::vec::Vec<u8>>> {
        self.is_replayable().then(|| Full::new(self.buffer))
    }
    impl_inner_accessors!(B);
}
#[cfg(feature = "alloc")]
impl<B: Body> Body for ReplayBody<B> {
    type Data = B::Data;
    type Trailers = B::Trailers;
    type Error = B::Error;
    #[inline]
    fn next_frame(&mut self) -> NextFrame<Self::Data, Self::Trailers, Self::Error> {
        let frame = self.inner.next_frame()?;
        match &frame {
            Some(BodyFrame::Data(d)) => {
                if !self.overflowed {
                    let bytes = d.as_ref();
                    if self.buffer.len().checked_add(bytes.len()).is_some_and(|n| n <= self.max_buffer_bytes) {
                        self.buffer.extend_from_slice(bytes);
                    } else {
                        self.overflowed = true;
                        self.buffer.clear();
                    }
                }
            }
            Some(BodyFrame::Trailers(_)) => {}
            None => self.finished = true,
        }
        Ok(frame)
    }
    #[inline(always)]
    fn is_end_stream(&self) -> bool {
        self.finished || self.inner.is_end_stream()
    }
    #[inline(always)]
    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

#[cfg(feature = "alloc")]
pub(crate) enum PullRefillError<E> {
    Body(E),
    BufferFull,
}

#[cfg(feature = "alloc")]
impl<E> PullRefillError<E> {
    #[inline(always)]
    pub(crate) fn map_into<T>(self, on_src: impl FnOnce(E) -> T, on_full: impl FnOnce() -> T) -> T {
        match self {
            Self::Body(e) => on_src(e),
            Self::BufferFull => on_full(),
        }
    }
}

#[cfg(feature = "alloc")]
pub(crate) trait PullByteSource {
    type SourceError;
    fn base_and_buffered(&self) -> (usize, &[u8]);
    fn buffered(&self) -> &[u8];
    fn slice_range(&self, start: usize, end: usize) -> &[u8];
    fn maybe_reset(&mut self);
    fn advance(&mut self, n: usize, compact: bool);
    fn refill(&mut self, max_buf: usize, prealloc_hint: usize) -> Result<bool, PullRefillError<Self::SourceError>>;
}

#[cfg(feature = "alloc")]
pub(crate) struct BodyPullBuf<B: Body> {
    body: B,
    current: Option<B::Data>,
    cur_pos: usize,
    buf: alloc::vec::Vec<u8>,
    pos: usize,
    eof: bool,
}

#[cfg(feature = "alloc")]
impl<B: Body> BodyPullBuf<B> {
    #[inline(always)]
    pub(crate) const fn new(body: B) -> Self {
        Self { body, current: None, cur_pos: 0, buf: alloc::vec::Vec::new(), pos: 0, eof: false }
    }
    #[inline(always)]
    pub(crate) const fn body(&self) -> &B {
        &self.body
    }
    #[inline(always)]
    pub(crate) const fn body_mut(&mut self) -> &mut B {
        &mut self.body
    }
    #[inline(always)]
    pub(crate) fn into_body(self) -> B {
        self.body
    }
    #[inline(always)]
    pub(crate) const fn has_current(&self) -> bool {
        self.current.is_some()
    }
    #[inline(always)]
    pub(crate) fn buf_len(&self) -> usize {
        self.buf.len()
    }
    #[inline(always)]
    pub(crate) fn active_slice(&self) -> &[u8] {
        if self.pos < self.buf.len() {
            &self.buf[self.pos..]
        } else if let Some(ref cur) = self.current {
            &cur.as_ref()[self.cur_pos..]
        } else {
            &[]
        }
    }
    #[inline(always)]
    pub(crate) fn base_and_buffered(&self) -> (usize, &[u8]) {
        if self.pos < self.buf.len() {
            (self.buf.as_ptr().addr(), &self.buf[self.pos..])
        } else if let Some(ref cur) = self.current {
            let s = cur.as_ref();
            (s.as_ptr().addr(), &s[self.cur_pos..])
        } else {
            (0, &[])
        }
    }
    #[inline(always)]
    pub(crate) fn slice_range(&self, start: usize, end: usize) -> &[u8] {
        if !self.buf.is_empty() {
            &self.buf[start..end]
        } else if let Some(ref cur) = self.current {
            &cur.as_ref()[start..end]
        } else {
            &[]
        }
    }
    #[inline(always)]
    pub(crate) fn clear_if_empty(&mut self) {
        if self.pos >= self.buf.len() {
            self.buf.clear();
            self.pos = 0;
        }
        if let Some(ref cur) = self.current
            && self.cur_pos >= cur.as_ref().len()
        {
            self.current = None;
            self.cur_pos = 0;
        }
    }
    #[inline(always)]
    pub(crate) fn advance(&mut self, n: usize, compact: bool) {
        if self.pos < self.buf.len() {
            self.pos += n;
            if compact && self.pos >= self.buf.len() {
                self.buf.clear();
                self.pos = 0;
            }
        } else if self.current.is_some() {
            self.cur_pos += n;
            if compact {
                self.clear_if_empty();
            }
        }
    }
    pub(crate) fn refill(&mut self, max_buf: usize, prealloc_hint: usize) -> Result<bool, PullRefillError<B::Error>> {
        if self.pos > 0 {
            if self.pos >= self.buf.len() {
                self.buf.clear();
            } else {
                self.buf.copy_within(self.pos.., 0);
                self.buf.truncate(self.buf.len() - self.pos);
            }
            self.pos = 0;
        }
        // Spill unread bytes from `current` into `buf` (enforcing `max_buf` before copying).
        if let Some(cur) = self.current.take() {
            let rem = &cur.as_ref()[self.cur_pos..];
            if !rem.is_empty() {
                let was_empty = self.buf.is_empty();
                if (was_empty && rem.len() >= max_buf) || self.buf.len() >= max_buf {
                    self.current = Some(cur);
                    return Err(PullRefillError::BufferFull);
                }
                if was_empty && self.buf.capacity() == 0 && prealloc_hint > 0 {
                    self.buf.reserve(prealloc_hint.min(max_buf).max(rem.len()));
                }
                let take = rem.len().min(max_buf - self.buf.len());
                self.buf.extend_from_slice(&rem[..take]);
                if take < rem.len() {
                    self.cur_pos += take;
                    self.current = Some(cur);
                } else {
                    self.cur_pos = 0;
                }
                if !was_empty {
                    return Ok(true);
                }
            } else {
                self.cur_pos = 0;
            }
        }
        if self.buf.len() >= max_buf {
            return Err(PullRefillError::BufferFull);
        }
        if self.eof {
            return Ok(false);
        }
        loop {
            match self.body.next_frame().map_err(PullRefillError::Body)? {
                Some(BodyFrame::Data(chunk)) => {
                    let s = chunk.as_ref();
                    if s.is_empty() {
                        continue;
                    }
                    if self.buf.is_empty() {
                        // Zero-copy fast path: hold chunk directly without copying into heap Vec.
                        self.current = Some(chunk);
                        self.cur_pos = 0;
                        return Ok(true);
                    }
                    let room = max_buf - self.buf.len();
                    if self.buf.capacity() == 0 && prealloc_hint > 0 {
                        self.buf.reserve(prealloc_hint.min(max_buf).max(s.len().min(room)));
                    }
                    if s.len() <= room {
                        self.buf.extend_from_slice(s);
                    } else {
                        self.buf.extend_from_slice(&s[..room]);
                        self.current = Some(chunk);
                        self.cur_pos = room;
                    }
                    return Ok(true);
                }
                Some(BodyFrame::Trailers(_)) => {}
                None => {
                    self.eof = true;
                    return Ok(false);
                }
            }
        }
    }
}

#[cfg(feature = "alloc")]
impl<B: Body + core::fmt::Debug> core::fmt::Debug for BodyPullBuf<B> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("BodyPullBuf")
            .field("body", &self.body)
            .field("has_current", &self.current.is_some())
            .field("cur_pos", &self.cur_pos)
            .field("buf_len", &self.buf.len())
            .field("pos", &self.pos)
            .field("eof", &self.eof)
            .finish()
    }
}

#[cfg(feature = "alloc")]
impl<B: Body> PullByteSource for BodyPullBuf<B>
where
    B::Data: AsRef<[u8]>,
{
    type SourceError = B::Error;
    #[inline(always)]
    fn base_and_buffered(&self) -> (usize, &[u8]) {
        BodyPullBuf::base_and_buffered(self)
    }
    #[inline(always)]
    fn buffered(&self) -> &[u8] {
        self.active_slice()
    }
    #[inline(always)]
    fn slice_range(&self, start: usize, end: usize) -> &[u8] {
        BodyPullBuf::slice_range(self, start, end)
    }
    #[inline(always)]
    fn maybe_reset(&mut self) {
        self.clear_if_empty();
    }
    #[inline(always)]
    fn advance(&mut self, n: usize, compact: bool) {
        BodyPullBuf::advance(self, n, compact);
    }
    #[inline]
    fn refill(&mut self, max_buf: usize, prealloc_hint: usize) -> Result<bool, PullRefillError<Self::SourceError>> {
        BodyPullBuf::refill(self, max_buf, prealloc_hint)
    }
}
