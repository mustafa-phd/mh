#[cfg(feature = "alloc")]
extern crate alloc;

#[cfg(feature = "alloc")]
#[path = "common/bit_writer.rs"]
mod bit_writer;
#[cfg(feature = "alloc")]
#[path = "common/body_drain.rs"]
mod body_drain;
#[cfg(feature = "alloc")]
#[path = "common/codec_driver.rs"]
mod codec_driver;
#[cfg(feature = "alloc")]
#[path = "common/codec_helpers.rs"]
mod codec_helpers;
mod common;
#[path = "../../marbhttp-header-secure/tests/common/counting_sink.rs"]
mod counting_sink;
#[cfg(feature = "std")]
#[path = "common/counting_writer.rs"]
mod counting_writer;
#[cfg(feature = "std")]
#[path = "common/fail_reader.rs"]
mod fail_reader;
#[cfg(feature = "std")]
#[path = "common/fail_writer.rs"]
mod fail_writer;
#[path = "common/form_driver.rs"]
mod form_driver;
#[cfg(feature = "alloc")]
#[path = "common/gzip_fixtures.rs"]
mod gzip_fixtures;
#[path = "common/hash.rs"]
mod hash_util;
#[cfg(feature = "std")]
#[path = "common/io_err.rs"]
mod io_err;
mod mp_common;
#[cfg(feature = "std")]
#[path = "common/scripted_reader.rs"]
mod scripted_reader;
#[cfg(feature = "std")]
#[path = "common/short_writer.rs"]
mod short_writer;
#[cfg(feature = "std")]
#[path = "common/std_helpers.rs"]
mod std_helpers;
#[path = "common/test_sink.rs"]
mod test_sink;

#[path = "cases/api_coverage.rs"]
mod api_coverage;
#[path = "cases/body_trait.rs"]
mod body_trait;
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
#[path = "cases/wave112a.rs"]
mod wave112a;
#[path = "cases/zstd_conformance.rs"]
mod zstd_conformance;
#[cfg(feature = "alloc")]
#[path = "cases/zstd_dict.rs"]
mod zstd_dict;
