mod core;
pub use core::*;

use marbhttp_h3::{encode_h3_settings, H3Frame, H3Setting, H3SettingId, UniStreamType};

pub fn mk_data(payload: &[u8]) -> Vec<u8> {
    mk_frame(&H3Frame::Data { payload })
}
pub fn req5<'a>(m: &'a [u8], a: &'a [u8], p: &'a [u8], k: &'a [u8], v: &'a [u8]) -> [(&'a [u8], &'a [u8]); 5] {
    [(b":method", m), (b":scheme", b"https"), (b":authority", a), (b":path", p), (k, v)]
}
pub fn setting(id: H3SettingId, value: u64) -> H3Setting {
    H3Setting { id, value }
}
pub fn mk_settings(s: &[H3Setting]) -> Vec<u8> {
    let mut o = Vec::new();
    encode_h3_settings(s, &mut o).unwrap();
    o
}
pub fn mk_uni(ty: UniStreamType, payload: &[u8]) -> Vec<u8> {
    let mut o = Vec::new();
    ty.encode(&mut o).unwrap();
    o.extend_from_slice(payload);
    o
}
pub fn uni_bytes(uni: &[(u64, Vec<u8>)], id: u64) -> Vec<u8> {
    uni.iter().filter(|(s, _)| *s == id).flat_map(|(_, b)| b.iter().copied()).collect()
}
