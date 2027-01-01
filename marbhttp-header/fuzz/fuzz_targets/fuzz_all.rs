#![no_main]

use bench::diff_oracle::ORACLE_MODES;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if data.len() <= 1024 {
        for (mode, entry) in ORACLE_MODES.iter().enumerate() {
            if let Err(e) = (entry.verify)(data) {
                panic!("fuzz_all mode {mode} ({}) failed: {e}", entry.name);
            }
        }
    } else {
        let mut h = 0x811c_9dc5u32;
        for &b in &data[..64] {
            h = (h ^ u32::from(b)).wrapping_mul(0x0100_0193);
        }
        let selected = (h as usize) % ORACLE_MODES.len();
        for mode in [0usize, 1, selected] {
            if let Err(e) = (ORACLE_MODES[mode].verify)(data) {
                panic!("fuzz_all mode {mode} ({}) failed: {e}", ORACLE_MODES[mode].name);
            }
        }
    }
});
