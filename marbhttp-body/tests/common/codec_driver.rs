use alloc::vec;
use alloc::vec::Vec;

use marbhttp_body::codec::{CodecError, StreamCodec};

pub fn run_codec_chunked<C: StreamCodec>(codec: &mut C, input: &[u8], in_step: usize, out_step: usize) -> Result<Vec<u8>, CodecError> {
    let (mut out, mut tmp, mut pos) = (Vec::new(), vec![0u8; out_step], 0usize);
    loop {
        let end = (pos + in_step).min(input.len());
        let is_eof = end == input.len();
        let p = codec.process(&input[pos..end], &mut tmp, is_eof)?;
        pos += p.consumed;
        out.extend_from_slice(&tmp[..p.produced]);
        if p.finished {
            return Ok(out);
        }
        if p.consumed == 0 && p.produced == 0 && is_eof {
            return Err(CodecError::UnexpectedEof);
        }
    }
}

pub fn codec_all<C: StreamCodec>(mut codec: C, input: &[u8]) -> Result<Vec<u8>, CodecError> {
    run_codec_chunked(&mut codec, input, input.len().max(1), 256)
}
