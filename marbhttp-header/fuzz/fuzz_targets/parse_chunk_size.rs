#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let config = marbhttp_body::BodyConfig::default();
    if let Ok((size, consumed)) = marbhttp_body::parse_chunk_size_line(data, 0, &config) {
        assert!(consumed > 0 && consumed <= data.len());
        let digits = &data[..consumed];
        let _ = size;
        let _ = digits;
    }
});
