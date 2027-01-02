#[cfg(feature = "alloc")]
extern crate alloc;

mod common;
#[path = "../../marbhttp-header-secure/tests/common/counting_sink.rs"]
mod counting_sink;
mod mp_common;

#[path = "cases/api_coverage.rs"]
mod api_coverage;
#[path = "cases/body_trait.rs"]
mod body_trait;
#[cfg(feature = "brotli")]
#[path = "cases/brotli_conformance.rs"]
mod brotli_conformance;
#[path = "cases/chunked.rs"]
mod chunked;
#[cfg(feature = "alloc")]
#[path = "cases/codec_parity_transcode.rs"]
mod codec_parity_transcode;
#[path = "cases/competitor_parity.rs"]
mod competitor_parity;
#[path = "cases/digest.rs"]
mod digest;
#[path = "cases/gzip_zstd_brotli.rs"]
mod gzip_zstd_brotli;
#[path = "cases/multipart.rs"]
mod multipart;
#[path = "cases/sse_form.rs"]
mod sse_form;
#[path = "cases/streaming_codecs.rs"]
mod streaming_codecs;
#[cfg(feature = "deflate")]
#[path = "cases/ws_deflate.rs"]
mod ws_deflate;
#[path = "cases/zstd_conformance.rs"]
mod zstd_conformance;
#[cfg(feature = "zstd")]
#[path = "cases/zstd_dict.rs"]
mod zstd_dict;
