#![forbid(unsafe_code)]
//! RFC 9111 HTTP caching codecs re-exported from [`marbhttp_header_secure::cache`].

pub use marbhttp_header_secure::cache::*;
pub use marbhttp_header_secure::cache::{calculate_age, DEFAULT_HEURISTIC_PERCENT, DEFAULT_MAX_STORED_BYTES, MAX_VARY_FIELDS};
