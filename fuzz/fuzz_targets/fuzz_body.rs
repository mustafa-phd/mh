#![no_main]

use bench::diff_oracle::ORACLE_MODES;
use libfuzzer_sys::fuzz_target;

const MODES: [usize; 2] = [3, 4];

fuzz_target!(|data: &[u8]| {
    for &idx in &MODES {
        if let Err(e) = (ORACLE_MODES[idx].verify)(data) {
            panic!("fuzz_body mode {} failed: {e}", ORACLE_MODES[idx].name);
        }
    }
});
