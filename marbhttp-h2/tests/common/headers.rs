use marbhttp_h2::HpackEncoder;

pub fn enc_headers(headers: &[(&[u8], &[u8])], table_size: usize) -> Vec<u8> {
    let (mut enc, mut out) = (HpackEncoder::new(table_size), Vec::new());
    enc.encode_into(headers, &mut out);
    out
}
