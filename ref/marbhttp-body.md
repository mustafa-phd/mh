# `marbhttp-body` — Technical Reference

`marbhttp-body` is a pure-safe (`#![forbid(unsafe_code)]`), `#![no_std]`-capable HTTP/1.1 body framing, feature-gated streaming compression, structured payload, vectored I/O, and digest crate with zero external runtime dependencies beyond `marbhttp-header-secure` (`12` source modules + `brotli_dict.bin`, `32,818` LOC at `HEAD` `72b1327a`).

- **Crate root**: `marbhttp-body/src/lib.rs`
- **Safety & Attributes**: `#![cfg_attr(not(feature = "std"), no_std)]`, `#![forbid(unsafe_code)]`, `#![deny(missing_docs)]`
- **Dependencies**: `marbhttp-header-secure` (`default-features = false`) only.
- **Features (`marbhttp-body/Cargo.toml`)**:
  - `default = ["std", "deflate", "brotli", "zstd"]`
  - `alloc = ["marbhttp-header-secure/alloc"]`
  - `deflate = ["alloc"]` (gates RFC 1951/1950/1952 `Deflate*`/`Zlib*`/`Gzip*` codecs)
  - `brotli = ["alloc"]` (gates RFC 7932 `Brotli*` and RFC 9842 `Dcb*` codecs)
  - `zstd = ["alloc"]` (gates RFC 8878 `Zstd*` and RFC 9842 `Dcz*` codecs)
  - `std = ["alloc", "marbhttp-header-secure/std", "deflate", "brotli", "zstd"]`

---

## Part 1: Structure, Module Hierarchy & Cross-Crate Communication

### Directory & File Tree (`12` source modules, `32,818` LOC at `HEAD` `72b1327a`)

```text
marbhttp-body/
├── Cargo.toml
├── README.md
├── examples/chunked_roundtrip.rs     # Self-contained chunked encode/decode roundtrip example
├── src/
│   ├── lib.rs          (4,886 lines) # Chunked (pull/buffered/in-place/split), CL, CloseDelimited, BodyDecoder,
│   │                                 # ChunkedEncoder, BodyEncoder, VectoredChunk, encode mod, CollectedBody
│   ├── body.rs         (1,525 lines) # Body trait, BodyFrame, Empty, Full, Limited, Either, WithTrailers, IterBody, PullByteSource
│   ├── codec.rs        (6,707 lines) # StreamCodec, DecompressionGuard, BoundedDecoder, CRC32/Adler32, feature-gated
│   │                                 # Deflate/Zlib/Gzip + RFC 9842 dcb/dcz, CodecReader, lazy stack-staged CodecWriter
│   ├── brotli.rs       (4,352 lines) # Feature `brotli`: RFC 7932 BrotliDecoder, BrotliEncoder, BrotliSharedDictionary
│   ├── brotli_dict.bin               # Embedded RFC 7932 static dictionary (122,784 bytes)
│   ├── zstd.rs         (3,859 lines) # Feature `zstd`: RFC 8878 ZstdDecoder, ZstdEncoder, ZstdDecoderDictionary/EncoderDictionary
│   ├── multipart.rs    (4,644 lines) # Multipart streaming decoder/encoder (shared PullByteSource + vectored IoSlice writes), builders
│   ├── form.rs         (1,063 lines) # application/x-www-form-urlencoded decoder/encoder, FormIter, FormWriter
│   ├── sse.rs          (1,813 lines) # WHATWG Server-Sent Events SseDecoder/SseEncoder/SseEvent, vectored SseWriter, SseBody
│   ├── ndjson.rs         (800 lines) # NDJSON & RFC 7464 json-seq decoder/encoder/reader, vectored NdjsonWriter
│   ├── digest.rs         (680 lines) # RFC 9530 Digest negotiation + re-exports Sha256/Sha384/Sha512 from marbhttp-header-secure::sig_crypto
│   ├── io.rs           (1,588 lines) # std::io BodyReader/BodyWriter (vectored I/O), BufferedReaderCore (PullByteSource)/WriterCore
│   └── transcode.rs      (901 lines) # Streaming Content-Encoding negotiation (zero-cost AcceptEncoding wrapper), ContentTranscoder, TranscodeBody
└── tests/
    ├── integration.rs                # Consolidated integration test binary
    ├── common/ (4 files)             # mod.rs, codec.rs, drivers.rs, io.rs
    ├── mp_common/ (2 files)          # mod.rs, driver.rs
    └── cases/ (13 case modules)      # api_coverage.rs, body_trait.rs, brotli_conformance.rs, chunked.rs,
                                      # codec_parity_transcode.rs, competitor_parity.rs, digest.rs, gzip_zstd_brotli.rs,
                                      # multipart.rs, sse_form.rs, streaming_codecs.rs, zstd_conformance.rs, zstd_dict.rs
```

### Policy-Parameterized Architecture (Shared with `marbhttp-body-secure`)

Rather than duplicating parser state machines, `marbhttp-body` parameterizes its decoders and encoders over lightweight policy traits (`P = BodyConfig` / `P = ()` by default):
- `BodyDecoder<P>`, `ClDecoder<P>`, `CloseDelimitedDecoder<P>`, `ChunkedEncoder<P>`, `BodyEncoder<P>`
- `MultipartDecoder<P>` / `MultipartPolicy`, `FormDecoder<P>` / `FormPolicy`, `SseDecoder<P>` / `SsePolicy`, `NdjsonEncoder<P>` / `NdjsonEncodePolicy`

`marbhttp-body-secure` plugs fail-closed security policies into these exact state machines with zero code duplication.

```text
marbhttp-header-secure (ByteSink, Span, KnownHeader, TrailerAllowlist, ResponseFraming)
          │
          ▼
    marbhttp-body (core state machines + feature-gated codecs + transcode + Body trait + vectored std::io adapters)
          │
          ▼
  marbhttp-body-secure (fail-closed policies, bomb guards, secure transcoding, timeout guards, digest verification)
```

---

## Part 2: Module-by-Module Deep Reference

### 1. `src/lib.rs` (4,886 lines) — HTTP/1.1 Body Framing & Encoding
- **Decoders**:
  - `ChunkedDecoder<P>` (`lib.rs:1710`) & `InPlaceChunkedDecoder<P>` (`lib.rs:1725`): Pull, buffered, and zero-copy in-place chunked transfer-encoding decoders using SWAR line/hex scanning. Supports chunk extensions and trailer sections.
  - `ClDecoder<P>` (`lib.rs:4143`): Exact `Content-Length` byte counter.
  - `CloseDelimitedDecoder<P>` (`lib.rs:4238`): EOF-delimited HTTP/1.x body decoder.
  - `BodyDecoder<P>` (`lib.rs:4320`): Unified state machine dispatching `NoBody`, `ContentLength`, `Chunked`, or `CloseDelimited` framing (including vectored batch decode `decode_batch_slices` / `decode_batch_io_slices` at `lib.rs:1552`).
  - `CollectedBody` (`lib.rs:4858`, `alloc`): Bounded body + trailers collection result.
- **Encoders (`pub mod encode`, `lib.rs:452`)**:
  - `ChunkedEncoder<P>` & `BodyEncoder<P>`: `ByteSink`-backed streaming encoders (`frame_chunk`, `frame_final_chunk`, `finish_with_trailers`, `chunk_encoded_len`, `outbound_request_framing`, `outbound_response_framing`).
  - `VectoredChunk<'a>` (`lib.rs:557`): Zero-copy scatter-gather framing (`prefix`, `payload`, `suffix`, `slices`, `io_slices`, `advance`, `frame_chunk_vectored`, `frame_final_chunk_vectored`) avoiding payload copies into a staging buffer.

### 2. `src/body.rs` (1,525 lines) — Composable `Body` Trait, Combinators & `PullByteSource`
- **`BodyFrame<D, T>`** (`body.rs:23`) & **`Body` trait** (`body.rs:87`): Pull-based `no_std` body abstraction yielding `NextFrame<D, T, E>` (`BodyFrame::Data(D)` or `BodyFrame::Trailers(T)`).
- **`PullByteSource` trait** (`body.rs:1297`): Shared pull-source abstraction implemented for both `BodyPullBuf<B>` (`body.rs:1496`) and `io::BufferedReaderCore<R, BUF>` (`io.rs:216`), eliminating duplicate `Body` vs `std::io::Read` refill/drain loops across `multipart.rs` and streaming decoders.
- **Combinators**: `Empty`, `Full`, `Limited<B>`, `Either<L, R>`, `MergeTrailers`, `WithTrailers<B, T>`, `WithDeferredTrailers`, `IterBody<I>`, `RangeBody`.

### 3. `src/codec.rs` (6,707 lines) — Feature-Gated Streaming/Oneshot Codecs, RFC 9842 `dcb`/`dcz` & Lazy `CodecWriter`
- **Unified Streaming Abstraction**:
  - `StreamCodec` (`codec.rs:335`), `DecompressionGuard` (`codec.rs:357`), `BoundedDecoder<C>`, `ContentEncoding`, `AllowedEncodings`, `IdentityCodec`.
- **Checksums & Feature-Gated Codecs**:
  - 4-way interleaved slice-by-8 CRC32 (`crc32_update` at `codec.rs:647`) and Adler-32 (`adler32_update`).
  - `#[cfg(feature = "deflate")]`: `DeflateDecoder` (`codec.rs:2415`), `ZlibDecoder`, `GzipDecoder` (`codec.rs:3293`, RFC 1952 `GzipHeader`), `DeflateEncoder`, `ZlibEncoder`, `GzipEncoder`.
  - `#[cfg(feature = "brotli")]` / `#[cfg(feature = "zstd")]`: RFC 9842 Compression Dictionary Transport wire framing (`parse_dcb_header` at `codec.rs:6433`, `DcbEncoder` at `codec.rs:6594`, `DcbDecoder`, `DczEncoder`, `DczDecoder`, `parse_dcz_header`).
- **Lazy `CodecWriter` Staging & `CodecReader` (`std`, `codec.rs:6106–6235`)**:
  - `CodecWriter<W, C, const BUF: usize = 8192>` (`codec.rs:6106`): `const fn new` (`codec.rs:6114`) starts with an empty `out: Vec<u8>` (zero upfront heap allocation). For `BUF <= 8192` while `out` is empty, `drain_loop` (`codec.rs:6133–6150`) and `Write::write` (`codec.rs:6173–6193`) stage compressed/decoded output in a 4 KiB stack buffer (`[0u8; 4096]`), avoiding heap allocation entirely on standard buffer sizes and lazily resizing `self.out` (`ensure_out` at `codec.rs:6127`) only when `BUF > 8192`.
  - `CodecReader<R, C, const BUF: usize = 8192>` (`codec.rs:6235`): Streaming `std::io::Read` codec adapter.

### 4. `src/brotli.rs` (4,352 lines, `#[cfg(feature = "brotli")]`) — Pure-Safe RFC 7932 Brotli
- **Embedded Static Dictionary & Shared Dictionaries**: Embedded `brotli_dict.bin` (`122,784` bytes), 121 RFC 7932 word transforms, and `BrotliSharedDictionary` (`brotli.rs:44`, RFC 9842).
- **Streaming & Oneshot Codec**: `BrotliDecoder` (`brotli.rs:2830`, configurable `max_window_bytes`) and `BrotliEncoder` (`brotli.rs:4129`, configurable `level` and dictionary), both implementing `StreamCodec` (perf and `.text` optimized in PR `#959`).

### 5. `src/zstd.rs` (3,859 lines, `#[cfg(feature = "zstd")]`) — Pure-Safe RFC 8878 Zstandard
- **Wire Constants & Dictionaries**: `ZSTD_MAGIC` (`zstd.rs:6`), `ZstdDecoderDictionary` (`zstd.rs:1077`), and `ZstdEncoderDictionary` (`zstd.rs:2559`), supporting raw prefix and formatted dictionaries.
- **Streaming & Oneshot Codec**: `ZstdDecoder` (`zstd.rs:1755`, enforces `max_window_bytes`) and `ZstdEncoder` (`zstd.rs:3550`, configurable `level`, `checksum`, `content_size`, `dictionary`), implementing `StreamCodec`.

### 6. `src/multipart.rs` (4,644 lines) — RFC 7578 / RFC 2046 Multipart & Vectored I/O
- **Boundary & Rules**: `MAX_BOUNDARY_LEN` (`multipart.rs:27`, `70`), `validate_boundary`, `FieldRule<'a>`, `MultipartFieldRules<'a>`, `MultipartConstraints` (`alloc`).
- **Streaming Decoder, Single-Pass Encoder & Vectored `IoSlice` Writers**:
  - `MultipartDecoder<P>` (`multipart.rs:1066`), `MultipartEncoder<P>` (`multipart.rs:2149`), `MultipartBodyBuilder` (`multipart.rs:4228`).
  - **Vectored I/O (`std`, PR `#959`)**: `MultipartStreamEncoder::write_body_vectored` (`multipart.rs:3666`) and `write_body_with_prefix_vectored` (`multipart.rs:3685`) write part headers + payload slices directly via `std::io::IoSlice` without intermediate copies, backing `MultipartWriter` (`multipart.rs:3899`, `field` helper at `multipart.rs:4071`) and `MultipartPartWriter::write_vectored` (`multipart.rs:4122`).

### 7. `src/form.rs` (1,063 lines) — `application/x-www-form-urlencoded`
- **Core**: `form_decode_into` (`form.rs:173`), `form_decode_slice`, `FormIter<'a>`.
- **Streaming**: `FormDecoder<P>` (`form.rs:312`), `FormEncoder<P>` (`form.rs:674`), `FormStreamDecoder`, `FormStreamEncoder`, `collect_form_bounded`, `FormWriter<W, E>` (`form.rs:936`, `std`).

### 8. `src/sse.rs` (1,813 lines) — Server-Sent Events (WHATWG) & Vectored I/O
- **Streaming**: `SseDecoder<P>` (`sse.rs:120`), `SseEncoder<P>` (`sse.rs:405`), `SseBodyItem` (`sse.rs:1689`, `alloc`), `SseBody<I, E>` (`sse.rs:1726`, `alloc`).
- **Vectored `IoSlice` Writer (`std`, PR `#959`)**: `SseStreamEncoder::write_event_vectored` (`sse.rs:796`) and `SseWriter<W, E>` (`sse.rs:1452`) emit SSE framing fields and payload slices with zero-copy `IoSlice` vectored writes.

### 9. `src/ndjson.rs` (800 lines) — NDJSON & RFC 7464 JSON Text Sequences & Vectored I/O
- **Core**: `NdjsonFormat` (`ndjson.rs:17`), `NdjsonDecoder` (`ndjson.rs:176`), `NdjsonEncoder<P>` (`ndjson.rs:426`), `NdjsonReader<R>` (`ndjson.rs:665`, `std`, with `next_record_into_sink` at `ndjson.rs:700`).
- **Vectored `IoSlice` Writer (`std`, PR `#959`)**: `NdjsonWriter<W, E>` (`ndjson.rs:763`) implements `write_record` (`ndjson.rs:775`) and coalesced `write_records_vectored` (`ndjson.rs:781`) using zero-copy `std::io::IoSlice` gathers.

### 10. `src/digest.rs` (680 lines) — RFC 9530 Digests & `sig_crypto` Delegation
- **Hashers (`digest.rs:26`)**: Re-exports `Sha256`, `Sha384`, and `Sha512` directly from `marbhttp_header_secure::sig_crypto`.
- **RFC 9530 Helpers**: `DigestAlgorithm` (`digest.rs:35`), `DigestAlgorithms`, `DigestHeaderKind`, `negotiate_want_content_digest` (`digest.rs:213`), `negotiate_want_repr_digest`.

### 11. `src/io.rs` (1,588 lines, `std`) — `std::io` Streaming & Vectored Adapters
- **Shared Core**: `BufferedReaderCore<R, const BUF: usize>` (`io.rs:167`, implements `PullByteSource` at `io.rs:216`), `BufferedWriterCore<W>`, `VecFlushSink<'a, W>`, `read_no_intr`.
- **Adapters**: `BodyReader<R, P, const BUF: usize = 4096>` (`io.rs:461`), `BodyWriter<W, P>` (`io.rs:1051`, driven by `write_vectored_frame` at `io.rs:1156`).

### 12. `src/transcode.rs` (901 lines) — Streaming `Content-Encoding` Negotiation & Transcoding
- **Zero-Cost `AcceptEncoding` Interop (`transcode.rs:41–119`)**: `#[repr(transparent)] pub struct AcceptEncoding(marbhttp_header_secure::transcode::AcceptEncoding)` (`transcode.rs:43`) exposes `from_inner` (`transcode.rs:49`), `as_inner` (`transcode.rs:54`), `into_inner` (`transcode.rs:59`), and bidirectional `From` impls (`transcode.rs:108–119`) so parsed `marbhttp-header-secure::transcode::AcceptEncoding` values flow directly into body transcoding with zero re-parsing.
- **Negotiation & Streaming Pipeline**: `negotiate_transcoding_request` (`transcode.rs:368`), `ContentTranscoder` (`transcode.rs:518`, implements `StreamCodec`, supports guarded decode for `marbhttp-body-secure`), and `TranscodeBody<B, C, OUT>` (`transcode.rs:766`, zero-copy pass-through when `plan.is_pass_through()`).

---

## Bloat, Hotspot & Duplication Audit
- **Policy parameterization**: Zero parser state-machine duplication between `marbhttp-body` and `marbhttp-body-secure`.
- **Feature-gated compilation & `.text` reduction (PR `#959`)**: Splitting `deflate`, `brotli`, and `zstd` into independent Cargo features (each implying `alloc`) allows callers to drop unused compression codecs and `.rodata` tables (e.g., the 122 KiB `brotli_dict.bin`) while keeping `default` and `std` battery-included.
- **Largest modules (`HEAD` `72b1327a`)**: `codec.rs` (`6,707`L), `lib.rs` (`4,886`L), `multipart.rs` (`4,644`L), `brotli.rs` (`4,352`L), and `zstd.rs` (`3,859`L) — all share `StreamCodec`, `DecompressionGuard`, `PullByteSource`, and `ByteSink` with zero external dependencies.
- **Test consolidation**: `tests/integration.rs` consolidates all `13` `tests/cases/*.rs` modules with `4` shared helpers in `tests/common/{mod.rs, codec.rs, drivers.rs, io.rs}` and `2` in `tests/mp_common/{mod.rs, driver.rs}`.
