use marbhttp_h2::{encode_settings, Setting};

pub fn set_f(settings: &[Setting]) -> Vec<u8> {
    let mut out = Vec::new();
    encode_settings(settings, &mut out).unwrap();
    out
}
