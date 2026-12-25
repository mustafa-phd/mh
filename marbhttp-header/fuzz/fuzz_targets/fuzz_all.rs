#![no_main]

use bench::diff_oracle::{
    verify_body_framing_parity, verify_body_io_parity, verify_chunked_parity, verify_cond_invariants, verify_h2_invariants, verify_h3_invariants, verify_h3_transport_and_wt_invariants, verify_header_map_invariants,
    verify_http_message_oracle, verify_range_parity, verify_uri_invariants, verify_validate_headers_secure, RequestOracle, ResponseOracle,
};
use libfuzzer_sys::fuzz_target;

type OracleFn = fn(&[u8]) -> Result<(), String>;

const MODES: [OracleFn; 13] = [
    verify_http_message_oracle::<RequestOracle>,
    verify_http_message_oracle::<ResponseOracle>,
    verify_validate_headers_secure,
    verify_header_map_invariants,
    verify_chunked_parity,
    verify_body_framing_parity,
    verify_body_io_parity,
    verify_range_parity,
    verify_uri_invariants,
    verify_cond_invariants,
    verify_h2_invariants,
    verify_h3_invariants,
    verify_h3_transport_and_wt_invariants,
];

fuzz_target!(|data: &[u8]| {
    if let Some((&sel, rest)) = data.split_first() {
        let mode = (sel as usize) % MODES.len();
        if let Err(e) = MODES[mode](rest) {
            panic!("fuzz_all mode {mode} failed: {e}");
        }
    }
});
