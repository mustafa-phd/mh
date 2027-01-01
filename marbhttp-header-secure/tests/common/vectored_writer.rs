use std::collections::VecDeque;
use std::io::{self, ErrorKind, IoSlice, Write};

pub struct ScriptedVectoredWriter {
    pub out: Vec<u8>,
    /// Script of outcomes per `write_vectored` call:
    /// - `Some(Ok(limit))` writes up to `limit` bytes across the provided slices (0 => WriteZero).
    /// - `Some(Err(kind))` returns an io::Error of `kind`.
    /// - `None` (or exhausted script) writes all bytes in one call.
    script: VecDeque<Result<usize, ErrorKind>>,
    pub vectored_calls: usize,
    pub max_slices_seen: usize,
}

impl ScriptedVectoredWriter {
    pub fn new(script: impl IntoIterator<Item = Result<usize, ErrorKind>>) -> Self {
        Self { out: Vec::new(), script: script.into_iter().collect(), vectored_calls: 0, max_slices_seen: 0 }
    }
}

impl Write for ScriptedVectoredWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.out.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn write_vectored(&mut self, bufs: &[IoSlice<'_>]) -> io::Result<usize> {
        self.vectored_calls += 1;
        self.max_slices_seen = self.max_slices_seen.max(bufs.len());
        let limit = match self.script.pop_front() {
            Some(Err(kind)) => return Err(io::Error::new(kind, "scripted error")),
            Some(Ok(lim)) => lim,
            None => usize::MAX,
        };
        if limit == 0 {
            return Ok(0);
        }
        let mut written = 0usize;
        for b in bufs {
            if written >= limit {
                break;
            }
            let take = (limit - written).min(b.len());
            self.out.extend_from_slice(&b[..take]);
            written += take;
        }
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
