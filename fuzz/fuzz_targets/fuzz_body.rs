#![no_main]

use bench::diff_oracle::ORACLE_MODES;
use libfuzzer_sys::fuzz_target;

const MODES: [usize; 2] = [3, 4];

fuzz_target!(|data: &[u8]| {
    if let Some((&sel, rest)) = data.split_first() {
        let idx = MODES[(sel as usize) % MODES.len()];
        if let Err(e) = (ORACLE_MODES[idx].verify)(rest) {
            panic!("fuzz_body mode {} failed: {e}", ORACLE_MODES[idx].name);
        }
    }
});
