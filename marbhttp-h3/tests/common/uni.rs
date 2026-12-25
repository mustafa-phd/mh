use marbhttp_h3::UniStreamType;
pub fn mk_uni(ty: UniStreamType, payload: &[u8]) -> Vec<u8> {
    let mut o = Vec::new();
    ty.encode(&mut o).unwrap();
    o.extend_from_slice(payload);
    o
}
