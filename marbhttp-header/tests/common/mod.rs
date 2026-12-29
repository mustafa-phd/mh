pub fn with_sink<const N: usize, R>(f: impl FnOnce(&mut marbhttp_header::SliceSink<'_>) -> R) -> (R, Vec<u8>) {
    let mut buf = [0u8; N];
    let mut sink = marbhttp_header::SliceSink::new(&mut buf);
    let r = f(&mut sink);
    (r, sink.as_slice().to_vec())
}
