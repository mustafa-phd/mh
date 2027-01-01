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
#[path = "cases/security_and_unwind_regressions.rs"]
mod security_and_unwind_regressions;
#[path = "cases/shared_primitives.rs"]
mod shared_primitives;
#[path = "cases/suite.rs"]
mod suite;
#[path = "cases/uri_cookie_sink.rs"]
mod uri_cookie_sink;
#[path = "cases/wave100_rfc_and_perf.rs"]
mod wave100_rfc_and_perf;
#[path = "cases/wave101_early_data_altsvc_pool.rs"]
mod wave101_early_data_altsvc_pool;
#[path = "cases/wave107_2_unification.rs"]
mod wave107_2_unification;
#[path = "cases/wave110_vectored_pool_perf.rs"]
mod wave110_vectored_pool_perf;
#[path = "cases/wave111a_perf_compaction.rs"]
mod wave111a_perf_compaction;
#[path = "cases/wave112d_pool_altsvc_transcode.rs"]
mod wave112d_pool_altsvc_transcode;
#[path = "cases/wave112i_pool_security_and_simd.rs"]
mod wave112i_pool_security_and_simd;
#[path = "cases/wave114e_pool_transcode_uniformity.rs"]
mod wave114e_pool_transcode_uniformity;
