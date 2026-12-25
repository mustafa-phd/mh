use marbhttp_h2::{encode_frame, Frame, HpackEncoder};

pub fn enc_frame(frame: &Frame<'_>) -> Vec<u8> {
    let mut out = Vec::new();
    encode_frame(frame, &mut out).unwrap();
    out
}

pub fn enc_headers(headers: &[(&[u8], &[u8])], table_size: usize) -> Vec<u8> {
    let (mut enc, mut out) = (HpackEncoder::new(table_size), Vec::new());
    enc.encode_into(headers, &mut out);
    out
}

pub fn hdr_f(sid: u32, es: bool, eh: bool, blk: &[u8]) -> Vec<u8> {
    enc_frame(&Frame::Headers { stream_id: sid, end_stream: es, end_headers: eh, priority: None, header_block: blk, pad_len: 0 })
}
