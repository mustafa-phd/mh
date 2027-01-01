pub fn with_sink<const N: usize, R>(f: impl FnOnce(&mut marbhttp_header::SliceSink<'_>) -> R) -> (R, Vec<u8>) {
    let mut buf = [0u8; N];
    let mut sink = marbhttp_header::SliceSink::new(&mut buf);
    let r = f(&mut sink);
    (r, sink.as_slice().to_vec())
}

pub fn enc_ok<const N: usize, E: core::fmt::Debug>(f: impl FnOnce(&mut marbhttp_header::SliceSink<'_>) -> Result<usize, E>) -> Vec<u8> {
    let (res, out) = with_sink::<N, _>(f);
    assert_eq!(res.unwrap(), out.len());
    out
}

pub fn hash_of<T: core::hash::Hash>(v: &T) -> u64 {
    use core::hash::Hasher;
    let mut h = std::collections::hash_map::DefaultHasher::new();
    v.hash(&mut h);
    h.finish()
}
