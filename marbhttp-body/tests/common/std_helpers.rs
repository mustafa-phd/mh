use marbhttp_body::{BodyConfig, BodyDecoder, BodyEncoder, BodyReader, BodyWriter, Framing};
use std::io::{Cursor, Read, Write};

pub fn bw<W: Write>(w: W, f: Framing) -> BodyWriter<W> {
    BodyWriter::new(w, BodyEncoder::new(f))
}

pub fn mk_br<R: Read, const N: usize>(r: R, f: Framing, cfg: BodyConfig) -> BodyReader<R, BodyConfig, N> {
    BodyReader::new(r, BodyDecoder::new(f, cfg).unwrap())
}

pub fn mk_br_cursor<T: AsRef<[u8]>, const N: usize>(data: T, f: Framing, cfg: BodyConfig) -> BodyReader<Cursor<T>, BodyConfig, N> {
    mk_br(Cursor::new(data), f, cfg)
}
