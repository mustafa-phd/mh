#![no_main]

use bench::stateful_fuzz::fuzz_quic_bytes;
use libfuzzer_sys::{fuzz_mutator, fuzz_target, fuzzer_mutate};
use marbhttp_workspace_fuzz::mutators::{mutate_stateful_ops, should_use_grammar_mutator};

fuzz_target!(|data: &[u8]| {
    if let Err(e) = fuzz_quic_bytes(data) {
        panic!("fuzz_stateful_quic failed: {e}");
    }
});

fuzz_mutator!(|data: &mut [u8], size: usize, max_size: usize, seed: u32| {
    if should_use_grammar_mutator(seed) {
        mutate_stateful_ops(data, size, max_size, seed)
    } else {
        fuzzer_mutate(data, size, max_size)
    }
});
