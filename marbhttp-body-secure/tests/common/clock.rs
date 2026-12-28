use core::cell::Cell;
use core::time::Duration;

use marbhttp_body_secure::timeout::BodyClock;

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
