mod common;

#[path = "cases/browser_sec_and_cors.rs"]
mod browser_sec_and_cors;
#[path = "cases/compact_framing_validator.rs"]
mod compact_framing_validator;
#[path = "cases/competitor_parity.rs"]
mod competitor_parity;
#[cfg(feature = "alloc")]
#[path = "cases/cookie_jar.rs"]
mod cookie_jar;
#[path = "cases/cors_forwarded_auth.rs"]
mod cors_forwarded_auth;
#[path = "cases/coverage_and_contracts.rs"]
mod coverage_and_contracts;
#[path = "cases/csp_and_codecs.rs"]
mod csp_and_codecs;
#[path = "cases/foundations_q01.rs"]
mod foundations_q01;
#[path = "cases/hardening_perf_rfcs.rs"]
mod hardening_perf_rfcs;
#[path = "cases/header_map_and_sfv.rs"]
mod header_map_and_sfv;
#[cfg(feature = "alloc")]
#[path = "cases/header_map_retain.rs"]
mod header_map_retain;
#[path = "cases/hot_paths_and_avx2.rs"]
mod hot_paths_and_avx2;
#[path = "cases/parity_codecs.rs"]
mod parity_codecs;
#[cfg(feature = "alloc")]
#[path = "cases/pool.rs"]
mod pool;
#[path = "cases/security_and_unwind_regressions.rs"]
mod security_and_unwind_regressions;
#[path = "cases/sfv_zeroize_and_api_coverage.rs"]
mod sfv_zeroize_and_api_coverage;
#[path = "cases/shared_primitives.rs"]
mod shared_primitives;
#[path = "cases/suite.rs"]
mod suite;
#[path = "cases/transcode.rs"]
mod transcode;
#[path = "cases/uri_cookie_sink.rs"]
mod uri_cookie_sink;
