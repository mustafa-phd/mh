use std::collections::VecDeque;
use std::io::{self, Read};

pub struct ScriptedReader {
    steps: VecDeque<io::Result<Vec<u8>>>,
    pub calls: usize,
}

impl ScriptedReader {
    pub fn new(steps: impl Into<VecDeque<io::Result<Vec<u8>>>>) -> Self {
        Self { steps: steps.into(), calls: 0 }
    }

    pub fn drip(data: &[u8], step: usize) -> Self {
        Self::new(data.chunks(step).map(|c| Ok(c.to_vec())).collect::<Vec<_>>())
    }
}

impl Read for ScriptedReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.calls += 1;
        let Some(step) = self.steps.pop_front() else {
            return Ok(0);
        };
        let chunk = step?;
        let n = chunk.len().min(buf.len());
        buf[..n].copy_from_slice(&chunk[..n]);
        if n < chunk.len() {
            self.steps.push_front(Ok(chunk[n..].to_vec()));
        }
        Ok(n)
    }
}
