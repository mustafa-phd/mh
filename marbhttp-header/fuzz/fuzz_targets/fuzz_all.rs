#![no_main]

use bench::diff_oracle::{
    verify_body_framing_parity, verify_chunked_parity, verify_cond_invariants, verify_h2_invariants, verify_h3_invariants, verify_header_map_invariants, verify_http_message_oracle, verify_range_parity,
    verify_request_oracle_and_validate_headers, verify_uri_invariants, ResponseOracle,
};
use libfuzzer_sys::fuzz_target;

type OracleFn = fn(&[u8]) -> Result<(), String>;

// Aligned 1:1 with `bench/src/bin/fuzz_all.rs` (10 canonical modes):
// - Mode 0 covers HTTP/1.x request oracle + header security validation (`verify_validate_headers_secure`).
// - Mode 4 covers HTTP/1.x body framing/IO parity, Wave 36a body APIs, and `CompactSecure*` outbound encoders.
// - Mode 9 covers HTTP/3 framing, QPACK, QUIC, WebTransport, Capsules, and Server Push (`send_push_promise`).
const MODES: [OracleFn; 10] = [
    verify_request_oracle_and_validate_headers,
    verify_http_message_oracle::<ResponseOracle>,
    verify_header_map_invariants,
    verify_chunked_parity,
    verify_body_framing_parity,
    verify_range_parity,
    verify_uri_invariants,
    verify_cond_invariants,
    verify_h2_invariants,
    verify_h3_invariants,
];

fuzz_target!(|data: &[u8]| {
    if let Some((&sel, rest)) = data.split_first() {
        let mode = (sel as usize) % MODES.len();
        if let Err(e) = MODES[mode](rest) {
            panic!("fuzz_all mode {mode} failed: {e}");
        }
    }
});
