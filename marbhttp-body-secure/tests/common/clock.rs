use core::cell::Cell;
use core::time::Duration;

use marbhttp_body_secure::timeout::BodyClock;
use marbhttp_body_secure::{Body, BodyFrame};

pub struct CountingClock {
    pub now: Cell<Duration>,
    pub reads: Cell<usize>,
}

impl CountingClock {
    pub fn new(secs: u64) -> Self {
        Self { now: Cell::new(Duration::from_secs(secs)), reads: Cell::new(0) }
    }

    pub fn advance(&self, delta: Duration) {
        self.now.set(self.now.get() + delta);
    }
}

impl BodyClock for &CountingClock {
    fn now(&self) -> Duration {
        self.reads.set(self.reads.get() + 1);
        self.now.get()
    }
}

pub struct FnBody<F> {
    pub polls: usize,
    f: F,
}

impl<F> FnBody<F> {
    pub fn new(f: F) -> Self {
        Self { polls: 0, f }
    }
}

impl<E, F: FnMut(usize) -> Result<Option<BodyFrame<&'static [u8], ()>>, E>> Body for FnBody<F> {
    type Data = &'static [u8];
    type Trailers = ();
    type Error = E;

    fn next_frame(&mut self) -> Result<Option<BodyFrame<Self::Data, Self::Trailers>>, Self::Error> {
        let idx = self.polls;
        self.polls += 1;
        (self.f)(idx)
    }
}
