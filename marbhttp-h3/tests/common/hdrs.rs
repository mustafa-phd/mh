use marbhttp_h3::{encode_h3_frame, H3Frame, QpackEncoder};
pub fn mk_hdrs(headers: &[(&[u8], &[u8])]) -> Vec<u8> {
    let (mut e, mut fs, mut o) = (QpackEncoder::new(0, true), Vec::new(), Vec::new());
    e.encode_field_section(headers, &mut fs, None);
    encode_h3_frame(&H3Frame::Headers { encoded_field_section: &fs }, &mut o).unwrap();
    o
}
