#![no_main]

use bench::stateful_fuzz::fuzz_h2_bytes;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Err(e) = fuzz_h2_bytes(data) {
        panic!("fuzz_stateful_h2 failed: {e}");
    }
});
