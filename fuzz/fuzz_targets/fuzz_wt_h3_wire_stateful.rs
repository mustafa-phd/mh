#![no_main]

use libfuzzer_sys::{fuzz_mutator, fuzz_target, fuzzer_mutate};
use marbhttp_workspace_fuzz::{
    mutators::{mutate_wire_wt_h3, should_use_grammar_mutator},
    wire_stateful::fuzz_wt_h3_wire_stateful,
};

fuzz_target!(|data: &[u8]| {
    if let Err(e) = fuzz_wt_h3_wire_stateful(data) {
        panic!("fuzz_wt_h3_wire_stateful failed: {e}");
    }
});

fuzz_mutator!(|data: &mut [u8], size: usize, max_size: usize, seed: u32| {
    if should_use_grammar_mutator(seed) {
        mutate_wire_wt_h3(data, size, max_size, seed)
    } else {
        fuzzer_mutate(data, size, max_size)
    }
});
