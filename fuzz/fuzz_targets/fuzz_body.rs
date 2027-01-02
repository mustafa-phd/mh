#![no_main]

use bench::diff_oracle::ORACLE_MODES;
use libfuzzer_sys::{fuzz_mutator, fuzz_target, fuzzer_mutate};
use marbhttp_workspace_fuzz::mutators::{mutate_body, should_use_grammar_mutator};

const MODES: [usize; 2] = [3, 4];

fuzz_target!(|data: &[u8]| {
    for &idx in &MODES {
        if let Err(e) = (ORACLE_MODES[idx].verify)(data) {
            panic!("fuzz_body mode {} failed: {e}", ORACLE_MODES[idx].name);
        }
    }
});

fuzz_mutator!(|data: &mut [u8], size: usize, max_size: usize, seed: u32| {
    if should_use_grammar_mutator(seed) {
        mutate_body(data, size, max_size, seed)
    } else {
        fuzzer_mutate(data, size, max_size)
    }
});
