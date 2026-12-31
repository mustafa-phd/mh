#![no_main]

use bench::stateful_fuzz::fuzz_quic_bytes;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Err(e) = fuzz_quic_bytes(data) {
        panic!("fuzz_stateful_quic failed: {e}");
    }
});
