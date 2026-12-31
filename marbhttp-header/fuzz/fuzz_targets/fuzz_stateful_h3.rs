#![no_main]

use bench::stateful_fuzz::fuzz_h3_bytes;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Err(e) = fuzz_h3_bytes(data) {
        panic!("fuzz_stateful_h3 failed: {e}");
    }
});
