#![no_main]

use bench::stateful_fuzz::fuzz_wt_bytes;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Err(e) = fuzz_wt_bytes(data) {
        panic!("fuzz_stateful_wt failed: {e}");
    }
});
