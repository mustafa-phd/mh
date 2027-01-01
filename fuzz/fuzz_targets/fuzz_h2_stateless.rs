#![no_main]

use bench::diff_oracle::ORACLE_MODES;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Err(e) = (ORACLE_MODES[8].verify)(data) {
        panic!("fuzz_h2_stateless failed: {e}");
    }
});
