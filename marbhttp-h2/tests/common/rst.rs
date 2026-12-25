use marbhttp_h2::{ErrorCode, Frame};

pub fn rst_f(sid: u32) -> Vec<u8> {
    crate::common::enc_frame(&Frame::RstStream { stream_id: sid, error_code: ErrorCode::Cancel })
}

pub fn std_req(method: &[u8], authority: &[u8], path: &[u8]) -> Vec<u8> {
    crate::common::enc_headers(&[(b":method", method), (b":scheme", b"https"), (b":authority", authority), (b":path", path)], 0)
}
