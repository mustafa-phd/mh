#[cfg(feature = "alloc")]
extern crate alloc;

#[cfg(feature = "alloc")]
#[path = "../../marbhttp-body/tests/common/body_drain.rs"]
mod body_drain;
#[path = "common/clock.rs"]
mod clock;
#[cfg(feature = "alloc")]
#[path = "../../marbhttp-body/tests/common/codec_driver.rs"]
mod codec_driver;
#[path = "../../marbhttp-body/tests/common/mod.rs"]
mod common;
#[cfg(feature = "std")]
#[path = "../../marbhttp-body/tests/common/fail_reader.rs"]
mod fail_reader;
#[path = "../../marbhttp-body/tests/common/form_driver.rs"]
mod form_driver;
#[cfg(feature = "std")]
#[path = "../../marbhttp-body/tests/common/gzip_fixtures.rs"]
mod gzip_fixtures;
#[path = "../../marbhttp-body/tests/common/hash.rs"]
mod hash_util;
#[cfg(feature = "std")]
#[path = "../../marbhttp-body/tests/common/io_err.rs"]
mod io_err;
mod mp_common;
#[cfg(feature = "std")]
#[path = "../../marbhttp-body/tests/common/scripted_reader.rs"]
mod scripted_reader;
#[path = "../../marbhttp-body/tests/common/test_sink.rs"]
mod test_sink;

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
#[path = "cases/wave107_2_unencoded_digest.rs"]
mod wave107_2_unencoded_digest;
