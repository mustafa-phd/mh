use super::common::enc_frame;
use marbhttp_h2::{ErrorCode, Frame};

pub fn data_f(stream_id: u32, end_stream: bool, data: &[u8]) -> Vec<u8> {
    enc_frame(&Frame::Data { stream_id, end_stream, data, pad_len: 0 })
}

pub fn rst_f(stream_id: u32) -> Vec<u8> {
    enc_frame(&Frame::RstStream { stream_id, error_code: ErrorCode::Cancel })
}
