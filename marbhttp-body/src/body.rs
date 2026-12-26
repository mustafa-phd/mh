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

use marbhttp_header_secure::compact_items;

#[cfg(feature = "alloc")]
use crate::CollectedBody;
use crate::SizeHint;

compact_items! {
    #[doc = "One streaming HTTP body frame: either payload [`Self::Data`] or trailing headers [`Self::Trailers`]."]
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub enum BodyFrame<D, T = ()> { #[doc = "Payload data chunk."] Data(D), #[doc = "Trailing HTTP header block."] Trailers(T) }

    impl<D, T> BodyFrame<D, T> {
        #[doc = "Creates a [`Self::Data`] frame."] #[inline(always)] pub const fn data(buf: D) -> Self { Self::Data(buf) }
        #[doc = "Creates a [`Self::Trailers`] frame."] #[inline(always)] pub const fn trailers(trailers: T) -> Self { Self::Trailers(trailers) }
        #[doc = "Returns `true` if this frame is [`Self::Data`]."] #[inline(always)] pub const fn is_data(&self) -> bool { matches!(self, Self::Data(_)) }
        #[doc = "Returns `true` if this frame is [`Self::Trailers`]."] #[inline(always)] pub const fn is_trailers(&self) -> bool { matches!(self, Self::Trailers(_)) }
        #[doc = "Returns a reference to the data payload if this frame is [`Self::Data`]."] #[inline(always)] pub const fn data_ref(&self) -> Option<&D> { match self { Self::Data(d) => Some(d), Self::Trailers(_) => None } }
        #[doc = "Returns a reference to the trailers if this frame is [`Self::Trailers`]."] #[inline(always)] pub const fn trailers_ref(&self) -> Option<&T> { match self { Self::Trailers(t) => Some(t), Self::Data(_) => None } }
        #[doc = "Unwraps the data payload, or returns `Err(self)` if this frame is trailers."] #[inline(always)] pub fn into_data(self) -> Result<D, Self> { match self { Self::Data(d) => Ok(d), other => Err(other) } }
        #[doc = "Unwraps the trailers, or returns `Err(self)` if this frame is data."] #[inline(always)] pub fn into_trailers(self) -> Result<T, Self> { match self { Self::Trailers(t) => Ok(t), other => Err(other) } }
    }

    #[doc = "Result returned by [`Body::next_frame`]."] pub type NextFrame<D, T, E> = Result<Option<BodyFrame<D, T>>, E>;
    type EmptyMarker<D, T, E> = PhantomData<fn() -> (D, T, E)>;

    #[doc = "Zero-overhead synchronous streaming HTTP body trait yielding [`BodyFrame`] items and [`SizeHint`] bounds."]
    pub trait Body {
        #[doc = "Payload chunk type yielded by [`BodyFrame::Data`]."] type Data: AsRef<[u8]>;
        #[doc = "Trailer block type yielded by [`BodyFrame::Trailers`]."] type Trailers;
        #[doc = "Error type returned if reading the next frame fails."] type Error;
        #[doc = "Pulls the next [`BodyFrame`] from this body, returning `Ok(None)` when exhausted."] fn next_frame(&mut self) -> NextFrame<Self::Data, Self::Trailers, Self::Error>;
        #[doc = "Returns `true` when the body is known to yield no more frames."] #[inline] fn is_end_stream(&self) -> bool { false }
        #[doc = "Returns remaining payload size bounds (`lower`..=`upper`)."] #[inline] fn size_hint(&self) -> SizeHint { SizeHint::default() }
        #[doc = "Wraps this body in a [`Limited`] combinator rejecting payloads exceeding `limit` bytes."] #[inline(always)] fn limited(self, limit: u64) -> Limited<Self> where Self: Sized { Limited::new(self, limit) }
        #[doc = "Wraps this body in a [`MapFrame`] combinator transforming each yielded [`BodyFrame`]."] #[inline(always)] fn map_frame<F, D2, T2>(self, f: F) -> MapFrame<Self, F> where Self: Sized, D2: AsRef<[u8]>, F: FnMut(BodyFrame<Self::Data, Self::Trailers>) -> BodyFrame<D2, T2> { MapFrame::new(self, f) }
        #[doc = "Wraps this body in a [`MapErr`] combinator transforming any yielded error."] #[inline(always)] fn map_err<F, E2>(self, f: F) -> MapErr<Self, F> where Self: Sized, F: FnMut(Self::Error) -> E2 { MapErr::new(self, f) }
        #[cfg(feature = "alloc")] #[doc = "Erases this body's concrete type behind a heap-allocated [`BoxBody`]."] #[inline(always)] fn boxed(self) -> BoxBody<Self::Data, Self::Trailers, Self::Error> where Self: Sized + Send + 'static { BoxBody::new(self) }
        #[cfg(feature = "alloc")] #[doc = "Wraps this body in a [`Collect`] combinator that gathers all data and trailers into a [`CollectedBody`]."] #[inline(always)] fn collect(self) -> Collect<Self> where Self: Sized, Self::Trailers: IntoCollectedTrailers { Collect::new(self) }
    }

    impl<B: Body + ?Sized> Body for &mut B {
        type Data = B::Data; type Trailers = B::Trailers; type Error = B::Error;
        #[inline(always)] fn next_frame(&mut self) -> NextFrame<Self::Data, Self::Trailers, Self::Error> { (**self).next_frame() }
        #[inline(always)] fn is_end_stream(&self) -> bool { (**self).is_end_stream() }
        #[inline(always)] fn size_hint(&self) -> SizeHint { (**self).size_hint() }
    }

    #[doc = "A [`Body`] that is always empty and yields no frames."]
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)] pub struct Empty<D = &'static [u8], T = (), E = Infallible> { _marker: EmptyMarker<D, T, E> }
    impl<D, T, E> Empty<D, T, E> { #[doc = "Creates a new empty body."] #[inline(always)] pub const fn new() -> Self { Self { _marker: PhantomData } } }
    impl<D, T, E> Default for Empty<D, T, E> { #[inline(always)] fn default() -> Self { Self::new() } }
    impl<D: AsRef<[u8]>, T, E> Body for Empty<D, T, E> {
        type Data = D; type Trailers = T; type Error = E;
        #[inline(always)] fn next_frame(&mut self) -> NextFrame<Self::Data, Self::Trailers, Self::Error> { Ok(None) }
        #[inline(always)] fn is_end_stream(&self) -> bool { true }
        #[inline(always)] fn size_hint(&self) -> SizeHint { SizeHint::with_exact(0) }
    }

    #[doc = "A [`Body`] consisting of a single complete payload chunk."]
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)] pub struct Full<D, T = (), E = Infallible> { data: Option<D>, _marker: PhantomData<fn() -> (T, E)> }
    impl<D: AsRef<[u8]>> Full<D, (), Infallible> { #[doc = "Creates a new single-chunk body (empty input yields no frames)."] #[inline(always)] pub fn new(data: D) -> Self { Self { data: (!data.as_ref().is_empty()).then_some(data), _marker: PhantomData } } }
    impl<D: AsRef<[u8]>, T, E> Default for Full<D, T, E> { #[inline(always)] fn default() -> Self { Self { data: None, _marker: PhantomData } } }
    impl<D: AsRef<[u8]>, T, E> Body for Full<D, T, E> {
        type Data = D; type Trailers = T; type Error = E;
        #[inline(always)] fn next_frame(&mut self) -> Result<Option<BodyFrame<Self::Data, Self::Trailers>>, Self::Error> { Ok(self.data.take().map(BodyFrame::Data)) }
        #[inline(always)] fn is_end_stream(&self) -> bool { self.data.is_none() }
        #[inline(always)] fn size_hint(&self) -> SizeHint { SizeHint::with_exact(self.data.as_ref().map_or(0, |d| d.as_ref().len() as u64)) }
    }

    #[doc = "Error returned when a [`Limited`] body exceeds its configured maximum byte limit."]
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)] pub struct LengthLimitError { #[doc = "Configured maximum payload byte limit that was exceeded."] pub limit: u64 }
    impl fmt::Display for LengthLimitError { fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { write!(f, "body length limit exceeded (max {} bytes)", self.limit) } }
    impl core::error::Error for LengthLimitError {}

    #[doc = "Error returned by [`Limited`]: either an inner body error or a [`LengthLimitError`]."]
    #[non_exhaustive] #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub enum LimitedError<E> { #[doc = "Error produced by the wrapped inner [`Body`]."] Inner(E), #[doc = "Body payload exceeded the configured byte limit."] LimitExceeded(LengthLimitError) }
    impl<E: fmt::Display> fmt::Display for LimitedError<E> { fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { match self { Self::Inner(e) => fmt::Display::fmt(e, f), Self::LimitExceeded(e) => fmt::Display::fmt(e, f) } } }
    impl<E: core::error::Error + 'static> core::error::Error for LimitedError<E> { fn source(&self) -> Option<&(dyn core::error::Error + 'static)> { match self { Self::Inner(e) => Some(e), Self::LimitExceeded(e) => Some(e) } } }

    macro_rules! impl_inner_accessors { () => {
        #[doc = "Returns a shared reference to the inner body."] #[inline(always)] pub const fn get_ref(&self) -> &B { &self.inner }
        #[doc = "Returns a mutable reference to the inner body."] #[inline(always)] pub const fn get_mut(&mut self) -> &mut B { &mut self.inner }
        #[doc = "Unwraps and returns the inner body."] #[inline(always)] pub fn into_inner(self) -> B { self.inner }
    }; }

    #[doc = "Streaming [`Body`] combinator enforcing a hard upper bound on cumulative payload bytes."]
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)] pub struct Limited<B> { inner: B, limit: u64, remaining: u64, exceeded: bool }
    impl<B> Limited<B> {
        #[doc = "Wraps `inner` with a maximum payload byte budget of `limit`."] #[inline(always)] pub const fn new(inner: B, limit: u64) -> Self { Self { inner, limit, remaining: limit, exceeded: false } }
        #[doc = "Returns the configured maximum byte limit."] #[inline(always)] pub const fn limit(&self) -> u64 { self.limit }
        #[doc = "Returns remaining allowed payload bytes."] #[inline(always)] pub const fn remaining(&self) -> u64 { self.remaining }
        impl_inner_accessors!();
    }
    impl<B: Body> Body for Limited<B> {
        type Data = B::Data; type Trailers = B::Trailers; type Error = LimitedError<B::Error>;
        #[inline] fn next_frame(&mut self) -> Result<Option<BodyFrame<Self::Data, Self::Trailers>>, Self::Error> {
            if self.exceeded { return Err(LimitedError::LimitExceeded(LengthLimitError { limit: self.limit })); }
            match self.inner.next_frame().map_err(LimitedError::Inner)? {
                Some(BodyFrame::Data(d)) => { let len = d.as_ref().len() as u64; if len > self.remaining { self.exceeded = true; return Err(LimitedError::LimitExceeded(LengthLimitError { limit: self.limit })); } self.remaining -= len; Ok(Some(BodyFrame::Data(d))) }
                Some(BodyFrame::Trailers(t)) => Ok(Some(BodyFrame::Trailers(t))),
                None => Ok(None),
            }
        }
        #[inline(always)] fn is_end_stream(&self) -> bool { self.inner.is_end_stream() }
        #[inline(always)] fn size_hint(&self) -> SizeHint { let h = self.inner.size_hint(); SizeHint::new(h.lower.min(self.remaining), Some(h.upper.map_or(self.remaining, |u| u.min(self.remaining)))) }
    }

    #[doc = "Streaming [`Body`] combinator applying a mapping closure `F` to every yielded [`BodyFrame`]."]
    #[derive(Clone, Copy, Debug)] pub struct MapFrame<B, F> { inner: B, f: F }
    impl<B, F> MapFrame<B, F> {
        #[doc = "Creates a new [`MapFrame`] combinator over `inner` and mapping function `f`."] #[inline(always)] pub const fn new(inner: B, f: F) -> Self { Self { inner, f } }
        impl_inner_accessors!();
    }
    impl<B: Body, F: FnMut(BodyFrame<B::Data, B::Trailers>) -> BodyFrame<D2, T2>, D2: AsRef<[u8]>, T2> Body for MapFrame<B, F> {
        type Data = D2; type Trailers = T2; type Error = B::Error;
        #[inline] fn next_frame(&mut self) -> Result<Option<BodyFrame<Self::Data, Self::Trailers>>, Self::Error> { self.inner.next_frame().map(|opt| opt.map(&mut self.f)) }
        #[inline(always)] fn is_end_stream(&self) -> bool { self.inner.is_end_stream() }
        #[inline(always)] fn size_hint(&self) -> SizeHint { self.inner.size_hint() }
    }

    #[doc = "Streaming [`Body`] combinator applying a mapping closure `F` to any yielded error."]
    #[derive(Clone, Copy, Debug)] pub struct MapErr<B, F> { inner: B, f: F }
    impl<B, F> MapErr<B, F> {
        #[doc = "Creates a new [`MapErr`] combinator over `inner` and error-mapping function `f`."] #[inline(always)] pub const fn new(inner: B, f: F) -> Self { Self { inner, f } }
        impl_inner_accessors!();
    }
    impl<B: Body, F: FnMut(B::Error) -> E2, E2> Body for MapErr<B, F> {
        type Data = B::Data; type Trailers = B::Trailers; type Error = E2;
        #[inline] fn next_frame(&mut self) -> Result<Option<BodyFrame<Self::Data, Self::Trailers>>, Self::Error> { self.inner.next_frame().map_err(&mut self.f) }
        #[inline(always)] fn is_end_stream(&self) -> bool { self.inner.is_end_stream() }
        #[inline(always)] fn size_hint(&self) -> SizeHint { self.inner.size_hint() }
    }

    #[doc = "Static-dispatch sum [`Body`] delegating to either a [`Self::Left`] or [`Self::Right`] body."]
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub enum Either<L, R> { #[doc = "Left body variant."] Left(L), #[doc = "Right body variant."] Right(R) }
    impl<L, R> Either<L, R> {
        #[doc = "Returns `true` if this value is [`Self::Left`]."] #[inline(always)] pub const fn is_left(&self) -> bool { matches!(self, Self::Left(_)) }
        #[doc = "Returns `true` if this value is [`Self::Right`]."] #[inline(always)] pub const fn is_right(&self) -> bool { matches!(self, Self::Right(_)) }
    }
    impl<L: Body, R: Body<Data = L::Data, Trailers = L::Trailers, Error = L::Error>> Body for Either<L, R> {
        type Data = L::Data; type Trailers = L::Trailers; type Error = L::Error;
        #[inline] fn next_frame(&mut self) -> NextFrame<Self::Data, Self::Trailers, Self::Error> { match self { Self::Left(l) => l.next_frame(), Self::Right(r) => r.next_frame() } }
        #[inline(always)] fn is_end_stream(&self) -> bool { match self { Self::Left(l) => l.is_end_stream(), Self::Right(r) => r.is_end_stream() } }
        #[inline(always)] fn size_hint(&self) -> SizeHint { match self { Self::Left(l) => l.size_hint(), Self::Right(r) => r.size_hint() } }
    }

    #[cfg(feature = "alloc")] #[doc = "Type-erased, heap-allocated [`Body`] backed by dynamic dispatch."]
    pub struct BoxBody<D, T = (), E = Infallible> { inner: alloc::boxed::Box<dyn Body<Data = D, Trailers = T, Error = E> + Send + 'static> }
    #[cfg(feature = "alloc")] impl<D, T, E> fmt::Debug for BoxBody<D, T, E> { fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.debug_struct("BoxBody").finish_non_exhaustive() } }
    #[cfg(feature = "alloc")] impl<D: AsRef<[u8]>, T, E> BoxBody<D, T, E> {
        #[doc = "Boxes any compatible `Send + 'static` [`Body`] behind dynamic dispatch."] #[inline] pub fn new<B: Body<Data = D, Trailers = T, Error = E> + Send + 'static>(body: B) -> Self { Self { inner: alloc::boxed::Box::new(body) } }
    }
    #[cfg(feature = "alloc")] impl<D: AsRef<[u8]>, T, E> Body for BoxBody<D, T, E> {
        type Data = D; type Trailers = T; type Error = E;
        #[inline] fn next_frame(&mut self) -> NextFrame<Self::Data, Self::Trailers, Self::Error> { self.inner.next_frame() }
        #[inline] fn is_end_stream(&self) -> bool { self.inner.is_end_stream() }
        #[inline] fn size_hint(&self) -> SizeHint { self.inner.size_hint() }
    }

    #[cfg(feature = "alloc")] #[doc = "Conversion trait for appending [`Body::Trailers`] frames into a [`CollectedBody`]."]
    pub trait IntoCollectedTrailers { #[doc = "Appends all trailers from `self` into `out`."] fn extend_trailers(self, out: &mut alloc::vec::Vec<(alloc::vec::Vec<u8>, alloc::vec::Vec<u8>)>); }
    #[cfg(feature = "alloc")] impl IntoCollectedTrailers for () { #[inline(always)] fn extend_trailers(self, _: &mut alloc::vec::Vec<(alloc::vec::Vec<u8>, alloc::vec::Vec<u8>)>) {} }
    #[cfg(feature = "alloc")] impl IntoCollectedTrailers for alloc::vec::Vec<(alloc::vec::Vec<u8>, alloc::vec::Vec<u8>)> { #[inline] fn extend_trailers(mut self, out: &mut alloc::vec::Vec<(alloc::vec::Vec<u8>, alloc::vec::Vec<u8>)>) { if out.is_empty() { *out = self; } else { out.append(&mut self); } } }
    #[cfg(feature = "alloc")] impl IntoCollectedTrailers for &[(&[u8], &[u8])] { #[inline] fn extend_trailers(self, out: &mut alloc::vec::Vec<(alloc::vec::Vec<u8>, alloc::vec::Vec<u8>)>) { out.reserve(self.len()); for &(k, v) in self { out.push((k.to_vec(), v.to_vec())); } } }

    #[cfg(feature = "alloc")] #[doc = "Streaming [`Body`] combinator collecting all data frames and trailers into a [`CollectedBody`]."]
    #[derive(Clone, Debug)] pub struct Collect<B> { inner: B }
    #[cfg(feature = "alloc")] impl<B: Body> Collect<B> where B::Trailers: IntoCollectedTrailers {
        #[doc = "Creates a new [`Collect`] combinator over `inner`."] #[inline(always)] pub const fn new(inner: B) -> Self { Self { inner } }
        #[doc = "Drives the inner [`Body`] to completion and returns the [`CollectedBody`] containing all payload bytes and trailers."]
        pub fn collect(mut self) -> Result<CollectedBody, B::Error> {
            let mut out = CollectedBody { body: alloc::vec::Vec::with_capacity(self.inner.size_hint().lower.min(64 * 1024) as usize), trailers: alloc::vec::Vec::new() };
            while let Some(frame) = self.inner.next_frame()? { match frame { BodyFrame::Data(d) => out.body.extend_from_slice(d.as_ref()), BodyFrame::Trailers(t) => t.extend_trailers(&mut out.trailers) } }
            Ok(out)
        }
    }
}
