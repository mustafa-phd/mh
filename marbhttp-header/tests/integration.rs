mod common;
#[path = "common/tiers.rs"]
mod tiers;

#[path = "cases/api_and_perf.rs"]
mod api_and_perf;
#[path = "cases/avx2_uri_range_security_parity.rs"]
mod avx2_uri_range_security_parity;
#[path = "cases/batch_and_simd_opt.rs"]
mod batch_and_simd_opt;
#[path = "cases/builders.rs"]
mod builders;
#[path = "cases/cache_policy.rs"]
mod cache_policy;
#[path = "cases/cache_policy_alloc.rs"]
mod cache_policy_alloc;
#[path = "cases/content_and_preconditions.rs"]
mod content_and_preconditions;
#[path = "cases/fused_secure_and_errors_parity.rs"]
mod fused_secure_and_errors_parity;
#[path = "cases/hot_path_opt_tests.rs"]
mod hot_path_opt_tests;
#[path = "cases/parsers_uri_resume.rs"]
mod parsers_uri_resume;
#[path = "cases/perf_security_opt.rs"]
mod perf_security_opt;
#[path = "cases/safety_simd_perf_regression.rs"]
mod safety_simd_perf_regression;
#[path = "cases/simd_cliffs_regression.rs"]
mod simd_cliffs_regression;
#[path = "cases/simd_parity.rs"]
mod simd_parity;
#[path = "cases/suite.rs"]
mod suite;
#[path = "cases/wave_111_113_simd_boundaries.rs"]
mod wave_111_113_simd_boundaries;
