#[cfg(feature = "alloc")]
extern crate alloc;

#[path = "common/clock.rs"]
mod clock;
#[path = "../../marbhttp-body/tests/common/mod.rs"]
mod common;
mod mp_common;

#[path = "cases/api_coverage.rs"]
mod api_coverage;
#[path = "cases/body_trait.rs"]
mod body_trait;
#[path = "cases/chunked.rs"]
mod chunked;
#[path = "cases/competitor_parity.rs"]
mod competitor_parity;
#[path = "cases/decompression_policy.rs"]
mod decompression_policy;
#[path = "cases/digest_verify.rs"]
mod digest_verify;
#[path = "cases/multipart.rs"]
mod multipart;
#[cfg(feature = "alloc")]
#[path = "cases/secure_transcode.rs"]
mod secure_transcode;
#[path = "cases/sse_form.rs"]
mod sse_form;
#[path = "cases/streaming_secure.rs"]
mod streaming_secure;
