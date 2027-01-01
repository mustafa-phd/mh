#![forbid(unsafe_code)]
//! RFC 9111 HTTP caching codecs re-exported from [`marbhttp_header_secure::cache`].
//!
//! ```
//! use marbhttp_header::cache::{calculate_age, vary_matches};
//!
//! assert_eq!(calculate_age(None, 10, 100, 105, 115), 25);
//! assert!(vary_matches(&[b"Accept-Encoding"], &[(b"accept-encoding", b"gzip")], &[(b"Accept-Encoding", b"gzip")]));
//! ```

pub use marbhttp_header_secure::cache::*;
pub use marbhttp_header_secure::cache::{calculate_age, DEFAULT_HEURISTIC_PERCENT, DEFAULT_MAX_STORED_BYTES, MAX_VARY_FIELDS};
