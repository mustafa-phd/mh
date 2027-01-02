#![no_main]

use bench::diff_oracle::ORACLE_MODES;
use libfuzzer_sys::{fuzz_mutator, fuzz_target, fuzzer_mutate};
use marbhttp_workspace_fuzz::mutators::{mutate_h3_wt, should_use_grammar_mutator};

fuzz_target!(|data: &[u8]| {
    if let Err(e) = (ORACLE_MODES[9].verify)(data) {
        panic!("fuzz_h3_stateless failed: {e}");
    }
});

fuzz_mutator!(|data: &mut [u8], size: usize, max_size: usize, seed: u32| {
    if should_use_grammar_mutator(seed) {
        mutate_h3_wt(data, size, max_size, seed)
    } else {
        fuzzer_mutate(data, size, max_size)
    }
});
