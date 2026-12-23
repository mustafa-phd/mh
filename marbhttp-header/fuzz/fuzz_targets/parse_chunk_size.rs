#![no_main]
use libfuzzer_sys::fuzz_target;
fuzz_target!(|data: &[u8]| {
    if let Ok((_, consumed)) = marbhttp_body::parse_chunk_size_line(data, 0, &marbhttp_body::BodyConfig::default()) {
        assert!(consumed > 0 && consumed <= data.len());
    }
});
