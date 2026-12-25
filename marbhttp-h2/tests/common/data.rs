use marbhttp_h2::Frame;

pub fn data_f(sid: u32, es: bool, data: &[u8]) -> Vec<u8> {
    crate::common::enc_frame(&Frame::Data { stream_id: sid, end_stream: es, data, pad_len: 0 })
}
