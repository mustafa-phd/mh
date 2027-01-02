use core::error::Error;
use core::fmt::Debug;
use std::collections::VecDeque;
use std::io::{self, Cursor, ErrorKind, IoSlice, Read, Write};

use marbhttp_body::{BodyConfig, BodyDecoder, BodyEncoder, BodyReader, BodyWriter, Framing};

#[derive(Default)]
pub struct CountingWriter {
    pub buf: Vec<u8>,
    pub writes: usize,
}

impl Write for CountingWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.writes += 1;
        self.buf.extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[derive(Default)]
pub struct CountingVectoredWriter {
    pub buf: Vec<u8>,
    pub write_calls: usize,
    pub vectored_calls: usize,
    pub total_slices: usize,
}

impl Write for CountingVectoredWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.write_calls += 1;
        self.buf.extend_from_slice(buf);
        Ok(buf.len())
    }
    fn write_vectored(&mut self, bufs: &[IoSlice<'_>]) -> io::Result<usize> {
        self.vectored_calls += 1;
        self.total_slices += bufs.len();
        let mut n = 0;
        for b in bufs {
            self.buf.extend_from_slice(b);
            n += b.len();
        }
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[derive(Debug)]
pub struct FailReader {
    kind: ErrorKind,
    msg: &'static str,
}

impl FailReader {
    pub const fn new(kind: ErrorKind, msg: &'static str) -> Self {
        Self { kind, msg }
    }
}

impl Read for FailReader {
    fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
        Err(io::Error::new(self.kind, self.msg))
    }
}

pub struct FailOnceWriter {
    failed: bool,
    kind: ErrorKind,
    msg: &'static str,
    pub out: Vec<u8>,
}

impl FailOnceWriter {
    pub const fn new(kind: ErrorKind, msg: &'static str) -> Self {
        Self { failed: false, kind, msg, out: Vec::new() }
    }
}

impl Write for FailOnceWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if !self.failed {
            self.failed = true;
            return Err(io::Error::new(self.kind, self.msg));
        }
        self.out.extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

pub fn assert_io_err<E: Error + PartialEq + Debug + 'static>(err: &io::Error, kind: ErrorKind, expected: &E) {
    assert_eq!(err.kind(), kind);
    assert_eq!(err.get_ref().and_then(|e| e.downcast_ref::<E>()), Some(expected));
}

pub fn read_to_vec(mut r: impl Read) -> Vec<u8> {
    let mut out = Vec::new();
    r.read_to_end(&mut out).unwrap();
    out
}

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

pub struct ShortWriter {
    pub out: Vec<u8>,
    pub max_write: usize,
    pub interrupt_every: usize,
    pub interrupt_once: bool,
    calls: usize,
}

impl ShortWriter {
    pub const fn new(max_write: usize) -> Self {
        Self { out: Vec::new(), max_write, interrupt_every: 0, interrupt_once: false, calls: 0 }
    }

    fn maybe_interrupt(&mut self) -> io::Result<()> {
        if self.interrupt_once {
            self.interrupt_once = false;
            return Err(io::Error::new(ErrorKind::Interrupted, "simulated eintr"));
        }
        if self.interrupt_every > 0 {
            self.calls += 1;
            if self.calls % self.interrupt_every == 1 {
                return Err(io::Error::new(ErrorKind::Interrupted, "simulated eintr"));
            }
        }
        Ok(())
    }
}

impl Write for ShortWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.max_write == 0 {
            return Ok(0);
        }
        self.maybe_interrupt()?;
        let n = buf.len().min(self.max_write);
        self.out.extend_from_slice(&buf[..n]);
        Ok(n)
    }

    fn write_vectored(&mut self, bufs: &[IoSlice<'_>]) -> io::Result<usize> {
        if self.max_write == 0 {
            return Ok(0);
        }
        self.maybe_interrupt()?;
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

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

pub fn bw<W: Write>(w: W, f: Framing) -> BodyWriter<W> {
    BodyWriter::new(w, BodyEncoder::new(f))
}

pub fn mk_br<R: Read, const N: usize>(r: R, f: Framing, cfg: BodyConfig) -> BodyReader<R, BodyConfig, N> {
    BodyReader::new(r, BodyDecoder::new(f, cfg).unwrap())
}

pub fn mk_br_cursor<T: AsRef<[u8]>, const N: usize>(data: T, f: Framing, cfg: BodyConfig) -> BodyReader<Cursor<T>, BodyConfig, N> {
    mk_br(Cursor::new(data), f, cfg)
}

#[test]
fn common_io_helpers_smoke() {
    let (mut cw, mut cvw, mut fw, mut sw) = (CountingWriter::default(), CountingVectoredWriter::default(), FailOnceWriter::new(ErrorKind::BrokenPipe, "once"), ShortWriter::new(2));
    assert_eq!(cw.write(b"ab").unwrap(), 2);
    assert_eq!(cvw.write_vectored(&[IoSlice::new(b"a"), IoSlice::new(b"b")]).unwrap(), 2);
    assert!(cvw.vectored_calls == 1 && cvw.total_slices == 2 && cvw.buf == b"ab");
    assert_eq!(fw.write(b"x").unwrap_err().kind(), ErrorKind::BrokenPipe);
    assert!(fw.write(b"x").unwrap() == 1 && fw.out == b"x");
    sw.interrupt_once = true;
    assert_eq!(sw.write(b"ab").unwrap_err().kind(), ErrorKind::Interrupted);
    assert!(sw.write(b"ab").unwrap() == 2 && sw.out == b"ab");
    let wire = bw(Vec::new(), Framing::ContentLength(2)).finish().unwrap_err();
    assert_eq!(wire.kind(), ErrorKind::InvalidInput);
    assert_eq!(read_to_vec(mk_br_cursor::<_, 16>(b"ok".as_slice(), Framing::ContentLength(2), BodyConfig::new())), b"ok");
}
