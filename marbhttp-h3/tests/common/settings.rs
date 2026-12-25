use marbhttp_h3::{encode_h3_settings, H3Setting};
pub fn mk_settings(s: &[H3Setting]) -> Vec<u8> {
    let mut o = Vec::new();
    encode_h3_settings(s, &mut o).unwrap();
    o
}
