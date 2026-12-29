use marbhttp_header_secure::SliceSink;

pub fn enc_with<T, E: core::fmt::Debug>(cap: usize, f: impl FnOnce(&mut SliceSink<'_>) -> Result<T, E>) -> Vec<u8> {
    let mut buf = vec![0u8; cap];
    let mut sink = SliceSink::new(&mut buf);
    f(&mut sink).expect("encode should succeed");
    sink.as_slice().to_vec()
}
