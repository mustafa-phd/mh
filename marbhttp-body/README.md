# marbhttp-body

Body decoder and encoder for `marbhttp-header`. Zero external runtime
dependencies (depends only on `marbhttp-header-secure`), MSRV 1.89,
`#![forbid(unsafe_code)]`, and `#![no_std]` compatible (Cargo features:
`default = ["std", "deflate", "brotli", "zstd"]`, `alloc`,
`deflate = ["alloc"]`, `brotli = ["alloc"]`, `zstd = ["alloc"]`,
`std = ["alloc", "marbhttp-header-secure/std", "deflate", "brotli", "zstd"]`;
the core `no_std` decoders, encoders,
and `Body` trait combinators (including `RangeBody` / `RangeChunk` for RFC 9110
`206 Partial Content` and `parse_dcb_header` / `parse_dcz_header` for RFC 9842)
are allocation-free; `alloc` enables `BoxBody`,
`LocalBoxBody`, `SyncBoxBody`, `ReplayBody`, `Collect`, `CollectedBody`, `collect_body_bounded`,
`collect_multipart_bounded_with_rules`, `MultipartConstraints`, `MultipartBodyBuilder`,
`MultipartBody`, `BodySse`, `SseBody`, `SseBodyItem`, `BoundedVecSink`,
`ContentEncoding`, `ContentEncodingDecoder`, `ContentEncodingEncoder`,
`CompressionLevel`, `CodecBody`, and streaming event/form decoders; individual
codec features gate `deflate` (`DeflateDecoder`/`ZlibDecoder`/`GzipDecoder`,
`DeflateEncoder`/`ZlibEncoder`/`GzipEncoder`, `GzipHeader`/`GzipHeaderBuilder`),
`brotli` (`BrotliDecoder`/`BrotliEncoder`, RFC 9842 `DcbDecoder`/`DcbEncoder`),
and `zstd` (`ZstdDecoder`/`ZstdEncoder`, RFC 9842 `DczDecoder`/`DczEncoder`);
`std` enables `BodyReader`, `BodyWriter`, `BodyStreamReader`, `ReadBody`,
`Channel`, `Sender`, `CodecReader`, lazy stack-staged `CodecWriter`,
`MultipartReader`, `MultipartWriter`, `RandomBoundaryEncoder`, `FormReader`,
`FormWriter`, `SseReader`, `SseWriter`, `NdjsonReader`, and `NdjsonWriter`).

## Quickstart

```rust
use marbhttp_body::digest::{encode_digest_sha256, Sha256};
use marbhttp_body::{BodyConfig, BodyDecoder, ChunkedEncoder, Framing, SliceSink, Step, TrailerIter};

let digest = Sha256::digest(b"hello");
let mut digest_hdr = [0u8; 64];
let mut digest_sink = SliceSink::new(&mut digest_hdr);
let digest_len = encode_digest_sha256(&digest, &mut digest_sink).unwrap();
let digest_val = &digest_hdr[..digest_len];

let mut wire = [0u8; 128];
let mut sink = SliceSink::new(&mut wire);
let mut enc = ChunkedEncoder::new();
enc.write_chunk(b"hello", &mut sink).unwrap();
enc.finish_with_trailers([(b"Content-Digest".as_slice(), digest_val)], &mut sink).unwrap();
let encoded = sink.as_slice();

let cfg = BodyConfig::new().with_max_body(1024);
let mut dec = BodyDecoder::new(Framing::Chunked, cfg).unwrap();
let Step::Data { data, consumed } = dec.step(encoded).unwrap() else { unreachable!() };
assert_eq!(data, b"hello");
let Step::End { trailers, .. } = dec.step(&encoded[consumed..]).unwrap() else { unreachable!() };
let trailer = TrailerIter::new(trailers, cfg).next().unwrap().unwrap();
assert_eq!((trailer.name, trailer.value), (b"Content-Digest".as_slice(), digest_val));
```

## Why marbhttp-only

Tight coupling is the point: this crate takes `marbhttp_header_secure::Header`
spans (or any `IntoHeaderPair` iterator / `Framing` decided from them) plus
the original buffer and NEVER re-parses headers, never re-searches for
CL/TE/Host, never copies body bytes unless the caller asks. A
parser-agnostic design would pay a header re-scan or a copy on
every body; the measured coupling gain is reported in the
workspace bench notes (CL slice is O(1) span math; chunked
decode touches only framing bytes plus the data slices it
yields).

## API

- `framing_from_request_span_headers(buf, headers, version)` /
  `framing_from_response_span_headers(buf, headers, version, code, method)` and
  `framing_from_request_headers(headers, version)` /
  `framing_from_response_headers(headers, version, code, method)` (plus
  `framing_from_headers`, `framing_from_span_headers`, and `_with_config`
  variants): scan parsed spans or header pairs once. Duplicate CL, CL+TE,
  duplicate TE, or non-chunked TE is `FramingConflict`; malformed CL is
  `MalformedContentLength`.
- `BodyDecoder`: unified, stack-allocated streaming decoder across `NoBody`,
  `ContentLength`, `Chunked`, and `CloseDelimited` (`new`,
  `from_request_span_headers`, `from_response_span_headers`,
  `from_request_headers`, `from_response_headers`, `from_secure_outcome`,
  `from_secure_response_outcome`, `step`, `step_with_trailers`, `finish_eof`,
  `drain`, and config-preserving `reset`).
- `decode_cl(buf, content_length, config)` (alias `cl_slice`):
  exactly the first `content_length` bytes; short buffer is
  `Incomplete`, never a truncated body; over `max_body` is
  `BodyTooLarge` before any byte is returned.
- `decode_chunked_with(buf, config, f)` / `decode_chunked_with_trailers(buf, config, f)`:
  buffered chunked decode (including split-buffer chunked decoding), one zero-copy data slice per `f` call, returning total
  consumed (and raw trailer slice for `_with_trailers`).
- `decode_chunked_in_place(buf, config)` / `InPlaceChunkedDecoder`:
  zero-allocation in-place chunked decoders compacting payloads into `&buf[..decoded_len]`
  while preserving trailers and pipelined bytes.
- `ChunkedDecoder` / `ClDecoder` / `CloseDelimitedDecoder`: mode-specific pull (lazy) decoders, the
  Normal lazy body API. Entry points are `step(buf)` returning
  `Result<Step<'a>, BodyError>` (`#[must_use]`), where every non-fatal variant
  (`Step::Data { data, consumed }`, `Step::End { trailers, consumed }`,
  `Step::Incomplete { consumed }`) carries the exact input byte count to
  advance the caller's cursor by, and `finish_eof(&mut self)` to finalize at
  EOF (standardized across all decoders). Keep ONE contiguous input buffer,
  pass `&buf[cursor..]`, and advance by `consumed` after each step
  (including `Incomplete`). State is explicit scalars only: chunk remaining,
  total decoded, trailer progress. Chunk data advances by the available
  slice; only small frames rescan (size line bounded by
  16 + 1 + `max_extension` + CRLF; terminator 2 bytes;
  trailer lines bounded by `max_trailers` x
  `max_trailer_line`). A chunk declaring more than the
  remaining `max_body` allowance is `BodyTooLarge` at its size
  line. No empty Data frame is ever yielded.
- `Step<'a>`: pull API output enum (`#[must_use]`, carrying `consumed: usize`
  on every variant). `BodyError` and `BodyConfig` are `#[non_exhaustive]`.
- `BodyConfig::new().with_*()`: `const fn` fluent builders
  (`with_max_body`, `with_max_extension`, `with_max_total_ext_bytes`,
  `with_strict_crlf`, `with_max_trailers`, `with_max_trailer_line`,
  `with_max_total_trailer_bytes`, `with_allow_te_list`) alongside the
  existing public fields and `Default`.
- `parse_chunk_size_line(buf, pos, config)`: the ONE shared
  chunk-size scanner (buffered, pull, and secure decoders all
  use it): 1-16 hex digits, overflow rejected, no `+`/`-`, no
  spaces inside the number, extensions after `;` with a
  configurable max length (default 1024, longer rejected),
  blank space or tab allowed between the digits and `;` (or
  the CRLF), bounded by `max_extension`, strict CRLF by default.
- Overhead guard, shared by all three chunked loops: framing
  overhead reaching 100 KiB while decoded data stays below a
  quarter of input is `OverheadTooLarge` (per-piece caps bound
  each extension and trailer; this bounds their total).
- `TrailerIter::new(raw, config)`:
  zero-allocation iterator over a raw trailer block (syntax-level:
  colon, non-empty name, OWS trimming, line and count limits). Secure trailer
  policy lives in `marbhttp-body-secure`, not here.
- **Composable `body` trait layer (`body` module, re-exported at crate root)**:
  - `no_std` alloc-free streaming body abstraction: `Body`, `BodyFrame` (`Data` / `Trailers`),
    `SizeHint`, `Empty`, `Full`, `Limited` (`LimitedError`, `LengthLimitError`),
    `MapFrame`, `MapErr`, `Either`, `Chain`, `Fuse`, `InspectFrame`, `InspectErr`,
    `IterBody`, `MergeTrailers`, `WithTrailers`, `BodyFrames`, and `BodyDataIter`.
  - Under `alloc` / `std`: type-erased `BoxBody`, `LocalBoxBody`, `SyncBoxBody`,
    `Collect`, and `IntoCollectedTrailers`.
  - Under `std`: `Channel` / `Sender` (bounded sync mpsc streaming body),
    `ReadBody` (`std::io::Read` -> `Body`), and `BodyStreamReader` (`Body` -> `std::io::Read`).
- **Outbound HTTP/1.1 body encoders** (`encode` module, re-exported at crate root):
  - `BodyEncoder` (unified across `NoBody`, `ContentLength`, `Chunked`, and
    `CloseDelimited`, with `write`, `finish`, `finish_with_trailers`, and `reset`),
    `ChunkedEncoder` (`write_chunk`, `finish`, `finish_with_trailers`, `reset`),
    `ClEncoder` (`write`, `finish`, `reset`), `ResumableTrailerEncoder`, and
    zero-copy vectored framing (`VectoredChunk`, `VectoredTrailer`,
    `frame_chunk_vectored`, `frame_final_chunk_vectored`).
  - Stateless helpers `encode_chunk`, `encode_chunk_end`,
    `encode_chunk_end_with_trailers`, and `chunk_encoded_len`.
  - Generic over `ByteSink` (re-exported alongside `SliceSink`, `SinkOverflow`,
    and `alloc` `BoundedVecSink`), supporting both fixed stack buffers (`SliceSink`)
    in alloc-free `no_std` and `Vec<u8>` when `alloc`/`std` is enabled.
- **Streaming `multipart` decoder & encoder** (`multipart` module, re-exported at crate root):
  - Zero-copy, stack-allocated, `no_std` RFC 2046 / RFC 7578 multipart
    decoding and encoding via `MultipartDecoder`, `MultipartEncoder`,
    `MultipartConfig`, `MultipartStep`, `MultipartError`, and optional
    per-field caps/allowlists via `MultipartFieldRules` / `FieldRule`
    (`with_field_rules`, `step_with_rules`) or `alloc`-backed O(1)
    `MultipartConstraints` (with `with_seed` on `no_std`) and
    `collect_multipart_bounded_with_rules`.
  - `alloc`-gated `MultipartBodyBuilder` and `MultipartBody`: pull-based streaming
    multipart `Body` builder supporting both `multipart/form-data` (`field`, `file`,
    `file_utf8`, `stream_part`, `stream_part_utf8`) and `multipart/byteranges`
    (`byterange_bytes`, `byterange_stream`) with exact `SizeHint` when part sizes are known.
  - `std`-gated `MultipartReader` (`std::io::Read` streaming part reader),
    `MultipartWriter` / `MultipartPartWriter` (`MultipartWriteError`) for
    streaming `std::io::Write` multipart encoding with `IoSlice` vectored writes
    (`write_body_vectored`, `write_body_with_prefix_vectored`), and
    `RandomBoundaryEncoder` for CSPRNG-generated multipart boundaries.
  - Helpers for boundary validation, `Content-Disposition` parsing, and
    `multipart/byteranges` length calculation: `validate_boundary`,
    `extract_multipart_boundary`, `parse_content_disposition` (`ContentDisposition`),
    `decode_rfc8187_utf8`, `unescape_quoted_string`, `FormPartSpec`, and
    `byteranges_wire_len`.
- **Streaming compression & decompression codecs** (`codec` module):
  - `no_std` `StreamCodec`, `CodecProgress`, `CodecError`, `IdentityCodec`,
    `ContentEncoding`, `DecompressionGuard` / `DecompressionGuardConfig` /
    `BoundedDecoder`, `DEFAULT_MAX_ENCODING_DEPTH` (`4`),
    `DEFAULT_MAX_ZSTD_WINDOW_BYTES` (`8` MiB), `DEFAULT_MAX_BROTLI_WINDOW_BYTES`
    (`16` MiB), `crc32_update`, and `adler32_update`.
  - Feature-gated (`deflate`, `brotli`, `zstd`, each implying `alloc`) zero-dependency streaming decoders & encoders:
    - RFC 1951 / 1950 / 1952 (`feature = "deflate"`): `DeflateDecoder`, `ZlibDecoder`, `GzipDecoder`,
      `DeflateEncoder`, `ZlibEncoder`, `GzipEncoder`, and `CompressionLevel`.
    - RFC 1952 gzip header metadata (`feature = "deflate"`): `GzipHeader` & `GzipHeaderBuilder`
      (`mtime`, `os`, `extra`, `filename`, `comment`, `xfl`, `fhcrc`),
      `GzipDecoder::header()` / `with_max_header_bytes`, and
      `GzipEncoder::with_header` / `try_with_header`.
    - RFC 8878 Zstandard & RFC 9842 `dcz` (`feature = "zstd"`): `ZstdDecoder` (`with_max_window_bytes`, default
      `8` MiB), `ZstdEncoder` (`with_level`, `with_checksum`, `with_content_size`),
      `DczDecoder`, and `DczEncoder`.
    - RFC 7932 Brotli & RFC 9842 `dcb` (`feature = "brotli"`): `BrotliDecoder` (`with_max_window_bytes`, default
      `16` MiB), `BrotliEncoder` (`with_level`), `DcbDecoder`, and `DcbEncoder`.
    - Stacked `Content-Encoding` dispatch (`feature = "alloc"`): `parse_content_encoding`,
      `ContentEncodingDecoder` (enforcing `DEFAULT_MAX_ENCODING_DEPTH`),
      `ContentEncodingEncoder`, and streaming `Body` adapter `CodecBody`
      (`from_content_encoding`, `from_content_encoding_with_max_depth`,
      `encode`, `encode_with_level`).
  - `std`-gated `CodecReader` (`std::io::Read`, with `encode` /
    `encode_with_level`) and lazy stack-staged `CodecWriter` (`std::io::Write`,
    with `from_encoding` / `from_encoding_with_level`, deferring heap staging
    allocation until first write/finish).
- **Streaming content transcoding (`transcode` module, `alloc`/`std`)**:
  - `AcceptEncoding` (`#[repr(transparent)]` wrapper with zero-cost `from_inner` / `as_inner` / `into_inner` and bidirectional `From` conversions for `marbhttp_header_secure::transcode::AcceptEncoding`), `TranscodePolicy`, `ContentTranscoder`, and `TranscodeBody`
    for RFC 9110 / RFC 9842 negotiated streaming transcoding across identity,
    gzip, deflate, brotli, and zstd encodings.
- **Streaming `form` (`application/x-www-form-urlencoded`) codec** (`form` module, re-exported at crate root):
  - Zero-allocation `no_std` WHATWG URL §5 pull decoder (`FormDecoder`, `FormConfig`,
    `FormStep`, `FormError`, `FormStreamDecoder`), slice iterator (`FormIter`), stateless decoders
    (`form_decode_into`, `form_decode_slice`), encoder (`FormEncoder`, `FormStreamEncoder`),
    `alloc` `collect_form_bounded`, and `std` `FormReader` (`FormReadError`) / `FormWriter` (`FormWriteError`).
- **Streaming `sse` (`text/event-stream`) codec** (`sse` module, re-exported at crate root):
  - Zero-copy `no_std` WHATWG HTML §9.2 pull decoder (`SseDecoder`, `SseConfig`,
    `SseStep`, `SseError`), injection-safe encoder (`SseEncoder`),
    `alloc` `SseStreamDecoder`, and `std` `SseReader` (`SseReadError`) / `SseWriter`
    (`SseWriteError`, with `write_event_vectored` `IoSlice` writes).
- **Streaming `ndjson` (`application/x-ndjson` & RFC 7464 `application/json-seq`) codec** (`ndjson` module, re-exported at crate root):
  - Zero-copy, stack-allocated `no_std` pull decoder (`NdjsonDecoder`, `NdjsonConfig`,
    `NdjsonFormat`, `NdjsonStep`, `NdjsonError`), delimiter-safe encoder (`NdjsonEncoder`,
    `NdjsonStreamEncoder`), and `std` `NdjsonReader` (`NdjsonReadError`) / `NdjsonWriter`
    (`NdjsonWriteError`, with `IoSlice` vectored `write_record` and `write_records_vectored`).
- **`std::io` adapters & bounded `alloc` collection** (`io` module under `feature = "std"`, `CollectedBody` under `feature = "alloc"`):
  - `BodyReader<R, P, BUF>` (`std::io::Read` + `BufRead` with pipelined-byte preservation,
    `drain`, `trailers`/`take_trailers`, and `into_parts`) and `BodyWriter<W, P>`
    (`std::io::Write` using vectored chunk framing, plus `BodyWriter::write_body`
    to stream any `Body` implementation directly to `W`).
  - `CollectedBody` and `collect_body_bounded` / `BodyDecoder::collect_bounded` for
    bounded one-shot collection of body payload and trailers.

## Defaults (`BodyConfig`)

`max_body` 16 MiB (heads default 64 KiB, bodies legitimately
exceed heads; 16 MiB bounds decode work while fitting typical
API bodies), `max_extension` 1024, `max_total_ext_bytes` 16 KiB,
`strict_crlf` true, `max_trailers` 64, `max_trailer_line` 8192
(excluding line terminator), `max_total_trailer_bytes` 16 KiB,
`allow_te_list` false. Nothing is
unlimited. `strict_crlf = false` allows bare LF; it exists
only for a controlled peer, never for untrusted input.

## Security contract (Normal = syntax-level)

This crate checks framing shape (exact lengths, chunk
grammar, terminators, extension limits), NOT secure policy:
trailer framing headers, trailer tchar/underscore/value
rules, and secure EOF verdicts live ONLY in
`marbhttp-body-secure`. Do not use this crate alone for
untrusted bodies.

## Tests

Integration suites are consolidated via `tests/integration.rs` across
`tests/cases/api_coverage.rs`, `tests/cases/body_trait.rs`,
`tests/cases/brotli_conformance.rs`, `tests/cases/chunked.rs`,
`tests/cases/codec_parity_transcode.rs`, `tests/cases/competitor_parity.rs`,
`tests/cases/digest.rs`, `tests/cases/gzip_zstd_brotli.rs`,
`tests/cases/multipart.rs`, `tests/cases/sse_form.rs`,
`tests/cases/streaming_codecs.rs`, `tests/cases/zstd_conformance.rs`, and
`tests/cases/zstd_dict.rs`, covering: `Body` trait
combinators (`Empty`, `Full`, `Limited`, `MapFrame`, `MapErr`, `Either`,
`BoxBody`, `Collect`, `BodyWriter::write_body`), CL exact/short/over-limit,
CL pull slices, chunked simple/extensions/trailers, in-place chunked decoding,
`TrailerIter` parity, unified `BodyDecoder` + `reset`, `CloseDelimitedDecoder`,
byte-by-byte pull matching buffered decode, chunk error variants, LF-only and
bare-CR rejection, extension over-limit, trailer without colon, declared-over-`max_body`,
split data across buffers, framing from request and response spans, chunk-size
parity with strict `parse_chunk_size`, multipart (`MultipartReader`/`MultipartWriter`/
`MultipartBodyBuilder`), form (`FormReader`/`FormWriter`), SSE (`SseReader`/`SseWriter`),
NDJSON/JSON-seq (`NdjsonReader`/`NdjsonWriter`), and streaming compression codecs
(`DeflateDecoder`/`ZlibDecoder`/`GzipDecoder`/`ZstdDecoder`/`BrotliDecoder`,
`DeflateEncoder`/`ZlibEncoder`/`GzipEncoder`/`ZstdEncoder`/`BrotliEncoder`,
`GzipHeader`/`GzipHeaderBuilder`, `ContentEncodingDecoder`/`ContentEncodingEncoder`,
`CodecBody`, `CodecReader`, `CodecWriter`, and `DecompressionGuard`).
