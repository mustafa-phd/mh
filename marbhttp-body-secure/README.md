# marbhttp-body-secure

Secure HTTP/1.1 body decoder and encoder. Zero external runtime
dependencies (depends only on `marbhttp-body` and `marbhttp-header-secure`),
MSRV 1.89, `#![forbid(unsafe_code)]`, and `#![no_std]` compatible (Cargo
features: `default = ["std", "deflate", "brotli", "zstd"]`, `alloc`,
`deflate = ["alloc", "marbhttp-body/deflate"]`,
`brotli = ["alloc", "marbhttp-body/brotli"]`,
`zstd = ["alloc", "marbhttp-body/zstd"]`, `std`; alloc-free core when both
`std` and `alloc` features are off (including `RangeBody` / `RangeChunk`); `alloc` enables `BoxBody`, `LocalBoxBody`,
`SyncBoxBody`, `ReplayBody`, `Collect`, `CollectedBody`, `collect_secure_body_bounded`,
`collect_multipart_bounded_with_rules`, `MultipartConstraints`, `MultipartBodyBuilder`,
`MultipartBody`, `BoundedVecSink`, `SecureSseEventDecoder`, `SecureBodySse`, `SecureSseBody`, `SseBodyItem`, `collect_form_bounded`,
and `SecureDecompressionConfig::decoder_for_encoding`/`body_for_encoding`;
`std` (which enables `marbhttp-body/std` including `deflate`, `brotli`, and
`zstd` codecs) enables `SecureBodyReader`, `SecureBodyWriter`, `CompactSecureBodyWriter`,
`BodyStreamReader`, `ReadBody`, `Channel`, `Sender`, `StdMonotonicClock`,
`TimeoutReader`, `SecureMultipartReader`, `SecureMultipartField`,
`SecureMultipartWriter` (with `IoSlice` vectored `write_body_vectored` /
`write_body_with_prefix_vectored`), `RandomBoundaryEncoder`, `SecureFormReader`,
`SecureFormWriter`, `SecureSseReader`, `SecureSseWriter` (with `write_event_vectored`),
`SecureNdjsonWriter` (with vectored `write_record` / `write_records_vectored`),
and `SecureDecompressionConfig::reader_for_encoding`/`gzip_reader`/`zlib_reader`/
`deflate_reader`/`zstd_reader`/`br_reader`).

## Quickstart

```rust
use marbhttp_body_secure::{decode_secure_chunked_with_trailers, SecureBodyConfig};

let cfg = SecureBodyConfig::new().with_max_body(1 << 20);
let wire = b"5\r\nhello\r\n6\r\n world\r\n0\r\nX-Digest: sha256=ok\r\n\r\n";
let mut body = Vec::new();
let res = decode_secure_chunked_with_trailers(wire, &cfg, |chunk| body.extend_from_slice(chunk)).unwrap();
assert_eq!(body, b"hello world");
assert_eq!(res.trailers, b"X-Digest: sha256=ok\r\n");

// Smuggled framing headers in trailers are rejected.
assert!(decode_secure_chunked_with_trailers(b"0\r\nContent-Length: 5\r\n\r\n", &cfg, |_| {}).is_err());
```

## What it is

The Secure analogue of `marbhttp-body`. It takes a
`SecureOutcome` (from `marbhttp-header-secure`) plus the original
buffer and applies ALL secure body checks. Secure logic lives
ONLY here: the chunk syntax loop is shared by dependency on
`marbhttp-body` (one scanner, one verdict), not forked, and
trailer validation is shared with secure head primitives
(tchar table, value control, both underscore-obscured-name
models).

## API

- `Framing` (re-exported from `marbhttp-body`, with `pub type SecureFraming = Framing;`):
  unified framing enum (`NoBody`, `ContentLength(u64)`, `Chunked`, `CloseDelimited`).
- `framing_from_secure_outcome(outcome)`:
  `NoBody` / `ContentLength(u64)` / `Chunked`. A hand-built
  outcome with both CL and chunked is `FramingConflict`
  (a real secure head outcome can never carry both).
- `framing_from_secure_response(content_length, is_chunked, status, method)` and
  `framing_from_secure_response_outcome(outcome, method)`:
  RFC 9112 section 6.3: `HEAD`, `2xx` `CONNECT`, and `1xx`/`204`/`304` are
  `NoBody` (status/method wins); else `Chunked`, else `ContentLength`, else
  `CloseDelimited`.
- `SecureBodyDecoder`: unified, stack-allocated streaming secure decoder
  (`new`, `from_secure_outcome`, `from_secure_response_outcome`,
  `step`, `finish_eof(&mut self)`, and config-preserving `reset`).
- `decode_secure_cl(buf, content_length, config)`: exact
  length, short is `Incomplete`, over `max_body` is
  `BodyTooLarge`.
- `decode_secure_chunked_with(buf, config, f)` / `decode_secure_chunked_with_trailers(buf, config, f)`:
  eager secure chunked decode; trailers validated at the last chunk.
  The shared chunked overhead guard applies here too
  (`OverheadTooLarge` at 100 KiB overhead with data below a
  quarter of input).
  Precedence is byte order: a chunk-size/extension/
  terminator error beats a trailer error; `BodyTooLarge` at a
  size line beats a trailer error.
- `decode_secure_chunked_in_place(buf, config)` / `SecureInPlaceChunkedDecoder`:
  zero-allocation in-place secure chunked decoders with identical trailer
  validation and overhead enforcement.
- `SecureClDecoder`: zero-copy streaming/pull Content-Length
  decoder (`new`, `reset`, `step`, `finish_eof(&mut self)`, `remaining`,
  `total_decoded`, `is_done`). Returns `Result<Step<'a>, SecureBodyError>` so
  every non-fatal arm carries `consumed` directly. Enforces `max_body` up
  front and never presents a truncated body as `End`.
- `SecureCloseDelimitedDecoder`: zero-copy streaming decoder for
  close-delimited HTTP response bodies (`new`, `reset`, `step`,
  `finish_eof(&mut self)`, `total_decoded`, `is_done`). Enforces `max_body`
  incrementally and completes on explicit `finish_eof()`.
- `SecureChunkedDecoder`: zero-copy streaming/pull chunked
  decoder (`new`, `reset`, `step`, `finish_eof(&mut self)`,
  `total_decoded`, `wire_read`, `is_done`), matching
  `marbhttp-body`'s buffer contract while enforcing all
  `SecureBodyConfig` invariants incrementally (strict CRLF,
  16-digit chunk size overflow, `max_body`, `max_extension`,
  `max_trailers`, `max_trailer_line`, `overhead_exceeded`, O(N)
  incremental trailer cursor, and SWAR framing/tchar/control
  trailer validation before returning `Step::End`).
- `Step`: re-exported from `marbhttp-body` (`#[must_use]` with
  `Data { data, consumed }`, `End { trailers, consumed }`, and
  `Incomplete { consumed }`). `SecureBodyError` and `SecureBodyConfig` are
  `#[non_exhaustive]`.
- `SecureBodyConfig::new().with_*()`: `const fn` fluent builders
  (`with_max_body`, `with_max_extension`, `with_max_total_ext_bytes`,
  `with_strict_crlf`, `with_strict_no_underscores`, `with_max_trailers`,
  `with_max_trailer_line`, `with_max_total_trailer_bytes`,
  `with_max_trailer_name`, `with_allow_te_list`)
  alongside existing public fields and `Default`.
- `SecureTrailerIter::new(raw, config)` and `validate_trailers(raw, config)`:
  the shared SWAR-accelerated secure trailer iterator and validator. Per line: 8-byte SWAR scan for CRLF, colon,
  and printable ASCII control filtering; colon with non-empty
  name (else `MalformedTrailer`), line/count limits (else
  `MalformedTrailer`), framing names rejected
  (`TrailerFramingHeader`, checked under exact, `_` -> `-`,
  and `_` -stripping models, BEFORE the underscore rule, so
  an obscured framing name is rejected even in lenient mode),
  `_` rejected when strict (`TrailerUnderscore`), every name
  byte tchar (`TrailerMalformedName`, so a continuation line
  fails tchar and obs-fold is rejected, not unfolded), value
  control-free (`TrailerMalformedValue`). Duplicate
  non-framing trailer names are ALLOWED per RFC 9110 section
  7.1.2 (only framing/routing/request-modifier/auth headers
  are forbidden in trailers); a framing trailer is rejected
  at its first occurrence.
- **Composable `body` trait layer (re-exported from `marbhttp-body`)**:
  `body` module, `Body`, `BodyFrame`, `SizeHint`, `Empty`, `Full`, `Limited`,
  `LimitedError`, `LengthLimitError`, `MapFrame`, `MapErr`, `Either`, `Chain`,
  `Fuse`, `InspectFrame`, `InspectErr`, `IterBody`, `MergeTrailers`, `WithTrailers`,
  (`alloc`/`std`) `BoxBody`, `LocalBoxBody`, `SyncBoxBody`, `Collect`, and
  `IntoCollectedTrailers`, plus (`std`) `Channel`, `Sender`, `ReadBody`, and
  `BodyStreamReader`.
- **Hardened streaming `multipart` decoder & encoder** (`multipart` module,
  with `SecureMultipartConfig`, `SecureMultipartDecoder`,
  `SecureMultipartEncoder`, `MultipartConstraints`,
  `collect_multipart_bounded_with_rules`, and `RandomBoundaryEncoder`
  re-exported at crate root):
  - Delegates to `marbhttp_body::multipart` with secure-by-default part,
    header, and CRLF enforcement, optional per-field caps/allowlists via
    `MultipartFieldRules` / `FieldRule` or `alloc`-backed `MultipartConstraints`
    (with `with_seed` on `no_std`) and `collect_multipart_bounded_with_rules`,
    `std`-gated `SecureMultipartReader` / `SecureMultipartField`,
    `SecureMultipartWriter` / `SecureMultipartPartWriter` (`MultipartWriteError`),
    and CSPRNG `RandomBoundaryEncoder`, plus re-exports `ContentDisposition`,
    `ContentRange`, `MultipartConfig`, `MultipartError`, `MultipartStep`,
    `extract_multipart_boundary`, `parse_content_disposition`,
    `validate_boundary`, `decode_rfc8187_utf8`, `unescape_quoted_string`,
    `FormPartSpec`, and `byteranges_wire_len`.
- **Hardened `form` & `sse` codecs** (`form` and `sse` modules, re-exported at crate root):
  - `SecureFormConfig`, `SecureFormDecoder`, `SecureFormEncoder`, `no_std`
    `FormStreamDecoder` / `FormStreamEncoder`, `alloc` `collect_form_bounded`, and `std`
    `SecureFormReader` (`FormReadError`) / `SecureFormWriter` (`FormWriteError`) with conservative DoS caps, strict `%XX`,
    NUL rejection, and UTF-8 validation by default.
  - `SecureSseConfig`, `SecureSseDecoder`, `SecureSseEncoder`, `alloc`
    `SecureSseEventDecoder`, and `std` `SecureSseReader` (`SseReadError`) /
    `SecureSseWriter` (`SseWriteError`) with conservative line, field, event,
    comment, and stream limits and CR/LF/NUL injection rejection.
- **Hardened `ndjson` & decompression-bomb guards** (`ndjson` and `codec` modules re-exported from `marbhttp-body`, plus crate-root security wrappers):
  - `SecureNdjsonConfig`, `SecureNdjsonEncoder`, and `std` `SecureNdjsonWriter`
    with conservative record/count/stream caps, strict UTF-8, and trailing-LF
    enforcement for NDJSON and RFC 7464 JSON-seq.
  - `SecureDecompressionConfig` (`with_max_output_bytes`, `with_max_expansion_ratio`,
    `with_ratio_grace_bytes`, `with_max_encoding_depth`, `with_max_zstd_window_bytes`,
    `with_max_brotli_window_bytes`, `with_limits`, `wrap`, `alloc`
    `decoder_for_encoding` / `body_for_encoding`, and `std` `reader_for_encoding` /
    `gzip_reader` / `zlib_reader` / `deflate_reader` / `zstd_reader` / `br_reader`)
    enforcing conservative output (`8` MiB), expansion-ratio (`50x` after `8` KiB
    grace), encoding-stack depth (`4`), RFC 8878 Zstandard window (`8` MiB), and
    RFC 7932 Brotli window (`16` MiB) caps around streaming compression codecs.
  - `SecureTranscodeConfig` and `SecureContentTranscoder` (`alloc`/`std`):
    compression-bomb-safe streaming content transcoding pairing
    `SecureDecompressionConfig` limits with `marbhttp_body::transcode`.
- **Secure outbound encoders, `std::io` adapters, & bounded `alloc` collection**:
  - Compact encoders (recommended for default/hot-path usage, `<= 96B` chunked / `<= 104B` body / `<= 192B` resumable trailers): construct directly from `SecureBodyConfig` (`chunked_encoder`, `body_encoder`, `for_response`, `for_request`, `resumable_trailers`, and `std` `body_writer`) or with a borrowed O(1) `TrailerAllowlist` via `SecureAllowlistEncodePolicy` (`CompactSecureChunkedEncoder`, `CompactSecureBodyEncoder`, `CompactSecureBodyWriter` with `write_body`).
  - Owned-allowlist compatibility encoders: `SecureBodyEncoder` (`BodyEncoder`), `SecureChunkedEncoder` (`ChunkedEncoder`), `SecureEncodePolicy`, and `std`-gated `SecureBodyWriter` (`BodyWriter<W, SecureEncodePolicy>`, supporting `write_body`).
  - Inbound O(1) `TrailerAllowlist` (`parse_trailer_header`, `SecureAllowlistConfig`, `validate_trailers_with_allowlist`), sharing the compiled bitmask + seeded open-addressed table implementation from `marbhttp-header-secure`.
  - **Streaming digest verification (`digest` module, re-exported at crate root)**: `constant_time_eq`, `DigestVerifier`, `VerifyDigestBody`, `DigestVerifyError`, `VerifyDigestBodyError`, and (`std`) `VerifyDigestReader`.
  - `std`-gated `SecureBodyReader` (`BodyReader<R, SecureBodyConfig, BUF>`), plus `BodyReader` / `BodyWriter` re-exports.
  - `alloc`-gated `CollectedBody`, `collect_secure_body_bounded`, `BoundedVecSink`, and `SecureSseEventDecoder`.
- **Slow-body / trickle-read timeout guards** (`timeout` module, re-exported at crate root):
  - `no_std`, zero-allocation `BodyClock`, `BodyTimeoutConfig` (defaults: `15s` idle timeout, `60s` total deadline, `1024 B/s` minimum throughput after `5s` grace period; plus `BodyTimeoutConfig::disabled()`), `BodyTimeoutError` (`IdleTimeout`, `TotalDeadlineExceeded`, `ThroughputTooLow`), `BodyTimeoutGuard` (`check`, `record_progress`, `bytes_received`, `latched_error`, `reset`), `TimeoutBody`, `TimeoutBodyError`, and `SecureTimeoutConfig` (`SecureBodyConfig::with_timeout`, `guard`, `wrap_body`).
  - `std`-gated `StdMonotonicClock` (`TimeoutBody::with_std_clock`, `SecureTimeoutConfig::wrap_body_std`) and `TimeoutReader` (`TimeoutReader::new`, `TimeoutReader::with_clock`, `SecureTimeoutConfig::wrap_reader`, `SecureTimeoutConfig::wrap_reader_with_clock`).

## Defaults (`SecureBodyConfig`)

`max_body` 16 MiB, `max_extension` 1024, `max_total_ext_bytes` 16 KiB,
`strict_crlf` true, `strict_no_underscores` true, `max_trailers` 64,
`max_trailer_line` 8192 (excluding line terminator), `max_total_trailer_bytes`
16 KiB, `max_trailer_name` 256 (mirroring secure head `max_name`),
`allow_te_list` false. Nothing is unlimited.

## Eager & Streaming Decoding

Both eager buffered (`decode_secure_cl` /
`decode_secure_chunked_with`) and zero-copy streaming/pull
(`SecureClDecoder` / `SecureChunkedDecoder`) APIs are provided
with identical security verdicts.

## Tests

Integration suites are consolidated via `tests/integration.rs` across
`tests/cases/api_coverage.rs`, `tests/cases/body_trait.rs`,
`tests/cases/chunked.rs`, `tests/cases/competitor_parity.rs`,
`tests/cases/decompression_policy.rs`, `tests/cases/digest_verify.rs`,
`tests/cases/multipart.rs`, `tests/cases/secure_transcode.rs`,
`tests/cases/sse_form.rs`, and `tests/cases/streaming_secure.rs`, covering: `Body` trait
integration and `write_body`, secure CL exact/short/over-limit, unified
`SecureBodyDecoder` + `reset`, in-place secure chunked decoding,
`SecureTrailerIter` parity, trailer CL/TE/Host rejection, obscured framing
rejection under both models and in lenient mode, underscore strict vs lenient,
trailer tchar/value control, trailer folding rejection, duplicate non-framing
trailers allowed, End-implies-valid trailers, precedence (extension beats
trailer, over-limit beats trailer), chunk overflow and strict CRLF, framing
from request and response outcomes (including `HEAD` / `CONNECT`), compact
secure encoders, lazy trailer error at End only, lazy finish truncated,
multipart (`SecureMultipartReader`/`SecureMultipartWriter`/`MultipartBodyBuilder`),
form (`SecureFormReader`/`SecureFormWriter`), SSE (`SecureSseReader`/`SecureSseWriter`),
hardened NDJSON (`SecureNdjsonConfig`/`SecureNdjsonEncoder`/`SecureNdjsonWriter`),
decompression-bomb guards (`SecureDecompressionConfig` including gzip/zlib/deflate/zstd/br
window and depth bounds), and slow-body timeout guards (`BodyTimeoutGuard`/
`TimeoutBody`/`TimeoutReader`/`SecureTimeoutConfig`).
