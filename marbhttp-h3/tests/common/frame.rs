use marbhttp_h3::{encode_h3_frame, H3Frame};
pub fn mk_frame(f: &H3Frame<'_>) -> Vec<u8> {
    let mut o = Vec::new();
    encode_h3_frame(f, &mut o).unwrap();
    o
}
