#![no_main]

use bench::diff_oracle::ORACLE_MODES;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Some((&sel, rest)) = data.split_first() {
        let mode = (sel as usize) % ORACLE_MODES.len();
        if let Err(e) = (ORACLE_MODES[mode].verify)(rest) {
            panic!("fuzz_all mode {mode} ({}) failed: {e}", ORACLE_MODES[mode].name);
        }
    }
});
