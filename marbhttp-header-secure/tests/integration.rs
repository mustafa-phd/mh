mod common;

#[cfg(all(feature = "proto-h2-h3", feature = "crypto", feature = "extensions"))]
#[path = "cases/browser_sec_and_cors.rs"]
mod browser_sec_and_cors;
#[path = "cases/compact_framing_validator.rs"]
mod compact_framing_validator;
#[path = "cases/competitor_parity.rs"]
mod competitor_parity;
#[cfg(feature = "alloc")]
#[path = "cases/cookie_jar.rs"]
mod cookie_jar;
#[cfg(feature = "extensions")]
#[path = "cases/cors_forwarded_auth.rs"]
mod cors_forwarded_auth;
#[cfg(all(feature = "proto-h2-h3", feature = "crypto", feature = "extensions"))]
#[path = "cases/coverage_and_contracts.rs"]
mod coverage_and_contracts;
#[cfg(all(feature = "proto-h2-h3", feature = "extensions"))]
#[path = "cases/csp_and_codecs.rs"]
mod csp_and_codecs;
#[path = "cases/foundations_q01.rs"]
mod foundations_q01;
#[path = "cases/h1_conn.rs"]
mod h1_conn;
#[cfg(all(feature = "proto-h2-h3", feature = "crypto", feature = "extensions"))]
#[path = "cases/hardening_perf_rfcs.rs"]
mod hardening_perf_rfcs;
#[cfg(all(feature = "proto-h2-h3", feature = "crypto", feature = "extensions"))]
#[path = "cases/header_map_and_sfv.rs"]
mod header_map_and_sfv;
#[cfg(feature = "alloc")]
#[path = "cases/header_map_retain.rs"]
mod header_map_retain;
#[cfg(all(feature = "proto-h2-h3", feature = "crypto", feature = "extensions"))]
#[path = "cases/hot_paths_and_avx2.rs"]
mod hot_paths_and_avx2;
#[cfg(all(feature = "proto-h2-h3", feature = "crypto", feature = "extensions"))]
#[path = "cases/parity_codecs.rs"]
mod parity_codecs;
#[cfg(all(feature = "alloc", feature = "pool"))]
#[path = "cases/pool.rs"]
mod pool;
#[cfg(all(feature = "proto-h2-h3", feature = "crypto", feature = "extensions"))]
#[path = "cases/security_and_unwind_regressions.rs"]
mod security_and_unwind_regressions;
#[cfg(all(feature = "proto-h2-h3", feature = "crypto", feature = "extensions"))]
#[path = "cases/sfv_zeroize_and_api_coverage.rs"]
mod sfv_zeroize_and_api_coverage;
#[cfg(all(feature = "proto-h2-h3", feature = "crypto", feature = "extensions"))]
#[path = "cases/shared_primitives.rs"]
mod shared_primitives;
#[cfg(feature = "proto-h2-h3")]
#[path = "cases/suite.rs"]
mod suite;
#[cfg(all(feature = "proto-h2-h3", feature = "crypto", feature = "extensions"))]
#[path = "cases/transcode.rs"]
mod transcode;
#[cfg(feature = "extensions")]
#[path = "cases/uri_cookie_sink.rs"]
mod uri_cookie_sink;
#[path = "cases/ws_framing.rs"]
mod ws_framing;
