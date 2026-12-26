mod frame;
mod headers;

pub use frame::enc_frame;
pub use headers::enc_headers;
use marbhttp_h2::Frame;

pub fn hdr_f(sid: u32, es: bool, eh: bool, blk: &[u8]) -> Vec<u8> {
    enc_frame(&Frame::Headers { stream_id: sid, end_stream: es, end_headers: eh, priority: None, header_block: blk, pad_len: 0 })
}
