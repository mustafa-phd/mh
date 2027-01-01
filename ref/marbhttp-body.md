# `marbhttp-body` — Technical Reference

`marbhttp-body` is a pure-safe (`#![forbid(unsafe_code)]`), `#![no_std]`-capable HTTP/1.1 body framing, streaming compression, structured payload, and digest crate with zero external runtime dependencies beyond `marbhttp-header-secure`.

- **Crate root**: `marbhttp-body/src/lib.rs`
- **Safety & Attributes**: `#![cfg_attr(not(feature = "std"), no_std)]`, `#![forbid(unsafe_code)]`, `#![deny(missing_docs)]`
- **Dependencies**: `marbhttp-header-secure` (`default-features = false`) only.
- **Features**: `default = ["std"]`, `alloc` (enables `alloc` on `marbhttp-header-secure`), `std` (`alloc`, enables `std` on `marbhttp-header-secure`).

---

## Part 1: Structure, Module Hierarchy & Cross-Crate Communication

### Directory & File Tree (12 source modules, 30,554 LOC)

```text
marbhttp-body/
├── Cargo.toml
├── examples/chunked_roundtrip.rs
├── src/
│   ├── lib.rs          (4,838 lines) # Chunked (pull/buffered/in-place/split), CL, CloseDelimited, BodyDecoder,
│   │                                 # ChunkedEncoder, BodyEncoder, VectoredChunk, encode mod, CollectedBody
│   ├── body.rs         (1,540 lines) # Body trait, BodyFrame, Empty, Full, Limited, Either, WithTrailers, IterBody, PullByteSource (PR #913)
│   ├── codec.rs        (6,262 lines) # StreamCodec trait, DecompressionGuard, BoundedDecoder, CRC32/Adler32,
│   │                                 # GzipHeader, Deflate/Zlib/Gzip streaming & oneshot codecs, RFC 9842 dcb/dcz
│   ├── brotli.rs       (3,687 lines) # RFC 7932 BrotliDecoder, BrotliEncoder, BrotliSharedDictionary (.rodata compacted PR #909)
│   ├── brotli_dict.bin               # Embedded RFC 7932 static dictionary (122,784 bytes)
│   ├── zstd.rs         (3,568 lines) # RFC 8878 ZstdDecoder, ZstdEncoder, ZstdDecoderDictionary/EncoderDictionary (.rodata compacted PR #909)
│   ├── multipart.rs    (4,426 lines) # Multipart streaming decoder/encoder (shared PullByteSource, PR #913), builders
│   ├── form.rs         (1,057 lines) # application/x-www-form-urlencoded decoder/encoder, FormIter, FormWriter
│   ├── sse.rs          (1,440 lines) # WHATWG Server-Sent Events SseDecoder/SseEncoder/SseEvent
│   ├── ndjson.rs         (696 lines) # NDJSON & RFC 7464 application/json-seq decoder/encoder/reader/writer
│   ├── digest.rs         (680 lines) # RFC 9530 Digest negotiation + re-exports Sha256/Sha384/Sha512 from marbhttp-header-secure::sig_crypto
│   ├── io.rs           (1,591 lines) # std::io BodyReader/BodyWriter (vectored I/O), BufferedReaderCore (PullByteSource)/WriterCore
│   └── transcode.rs      (769 lines) # Streaming Content-Encoding negotiation, ContentTranscoder, TranscodeBody
└── tests/
    ├── integration.rs                # Consolidated integration test binary (PR #818)
    ├── cases/ (13 case modules)      # api_coverage, body_trait, brotli_conformance, chunked, codec_parity_transcode,
    │                                 # competitor_parity, digest, gzip_zstd_brotli, multipart, sse_form,
    │                                 # streaming_codecs, zstd_conformance, zstd_dict
    ├── common/ & mp_common/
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
    marbhttp-body (core state machines + codecs + transcode + Body trait + std::io adapters)
          │
          ▼
  marbhttp-body-secure (fail-closed policies, bomb guards, secure transcoding, timeout guards, digest verification)
```

---

## Part 2: Module-by-Module Deep Reference

### 1. `src/lib.rs` (4,838 lines) — HTTP/1.1 Body Framing & Encoding
- **Decoders**:
  - `ClDecoder<P>`: Exact `Content-Length` byte counter.
  - `CloseDelimitedDecoder<P>`: EOF-delimited HTTP/1.x body decoder.
  - `ChunkedDecoder<P>` & `InPlaceChunkedDecoder<P>`: Pull, buffered, and zero-copy in-place chunked transfer-encoding decoders using SWAR line/hex scanning (`SWAR_LO`, `SWAR_LT_0E`, `SWAR_HI`, `SWAR_0X60`, `CRLF_U16`). Supports chunk extensions and trailer sections.
  - `BodyDecoder<P>`: Unified enum/state machine dispatching `NoBody`, `ContentLength`, `Chunked`, or `CloseDelimited` framing.
  - `CollectedBody` (`alloc`): Bounded body + trailers collection result.
- **Encoders (`pub mod encode`)**:
  - `ChunkedEncoder<P>` & `BodyEncoder<P>`: `ByteSink`-backed streaming encoders (`frame_chunk`, `frame_final_chunk`, `finish_with_trailers`, `chunk_encoded_len`, `outbound_request_framing`, `outbound_response_framing`).
  - `VectoredChunk<'a>`: Zero-copy scatter-gather framing (`prefix`, `payload`, `suffix`, `slices`, `io_slices`, `advance`, `frame_chunk_vectored`, `frame_final_chunk_vectored`) avoiding payload copies into a staging buffer.

### 2. `src/body.rs` (1,540 lines) — Composable `Body` Trait, Combinators & `PullByteSource`
- **`Body` trait**: Pull-based `no_std` body abstraction yielding `NextFrame<D, T, E>` (`BodyFrame::Data(D)` or `BodyFrame::Trailers(T)`).
- **`PullByteSource` trait (`body.rs:1312`, PR `#913`)**: Shared pull-source abstraction implemented for both `BodyPullBuf<B>` (`body.rs:1511`) and `io::BufferedReaderCore<R, BUF>` (`io.rs:216`), eliminating duplicate `Body` vs `std::io::Read` refill/drain loops across `multipart.rs` (`mp_refill`, `mp_next_field_meta`, `mp_pull_chunk_range`, `mp_collect_all`) and streaming decoders.
- **Combinators**: `Empty`, `Full`, `Limited<B>` (with `LengthLimitError`, `LimitedError<E>`, latched states `LIM_ACTIVE`/`LIM_EOF`/`LIM_EXCEEDED`), `Either<L, R>`, `MergeTrailers`, `WithTrailers<B, T>`, `WithDeferredTrailers`, `IterBody<I>`.

### 3. `src/codec.rs` (6,262 lines) — Streaming & Oneshot Deflate/Zlib/Gzip + RFC 9842 `dcb`/`dcz` + Guards
- **Defaults & Constants**:
  - `DEFAULT_MAX_ENCODING_DEPTH` (chained `Content-Encoding` depth cap)
  - `DEFAULT_MAX_ZSTD_WINDOW_BYTES`, `DEFAULT_MAX_BROTLI_WINDOW_BYTES`, `DEFAULT_MAX_GZIP_HEADER_BYTES`
- **Unified Streaming Abstraction**:
  - `StreamCodec` trait returning `CodecProgress`.
  - `ContentEncoding` (`Identity`, `Gzip`, `Deflate`, `Zstd`, `Br`), `AllowedEncodings` bitmask (`IDENTITY_BIT..BR_BIT`), `IdentityCodec`.
  - `DecompressionGuard` & `BoundedDecoder<C>`: Enforces max output bytes and max expansion ratio, latching errors permanently (`latched_error`).
- **Checksums & Codecs**:
  - 4-way interleaved slice-by-8 CRC32 (`CRC32_TABLES`, `crc32_fold_512`, `crc32_update`) and Adler-32 (`ADLER_W64`, `MOD = 65521`, `adler32_update`).
  - `DeflateDecoder`, `ZlibDecoder`, `GzipDecoder` (RFC 1952 `GzipHeader` metadata with header-size cap), `DeflateEncoder`, `ZlibEncoder`, `GzipEncoder` (with `u16`-guarded one-shot LZ77 scan).
  - RFC 9842 Compression Dictionary Transport wire framing: `DcbEncoder`, `DcbDecoder`, `DczEncoder`, `DczDecoder`, `parse_dcb_header`, `parse_dcz_header`.

### 4. `src/brotli.rs` (3,687 lines) — Pure-Safe RFC 7932 Brotli
- **Embedded Static Dictionary**: `DICT_DATA` (`include_bytes!("brotli_dict.bin")`), `DICT_SIZE_BITS`, `DICT_OFFSETS`, 121 RFC 7932 word transforms (`TRANSFORM_SPEC`, `TRANSFORM_BYTES`, `TRANSFORMS`), context LUTs (`CTX_LUT0..2`), and insert/copy length tables (`INSERT_BASE`, `COPY_BASE`, `BLEN_BASE`).
- **Shared Dictionaries (RFC 9842)**: `BrotliSharedDictionary` (bounded by `DEFAULT_MAX_BROTLI_DICT_BYTES`, `.sha256()`).
- **Streaming & Oneshot Codec**: `BrotliDecoder` (configurable `max_window_bytes` and optional dictionary) and `BrotliEncoder` (configurable compression `level`, one-shot encoder reuse, and dictionary), both implementing `StreamCodec`.

### 5. `src/zstd.rs` (3,568 lines) — Pure-Safe RFC 8878 Zstandard
- **Wire Constants & Tables**: `ZSTD_MAGIC`, `ZSTD_DICT_MAGIC`, `SKIPPABLE_MAGIC_MASK`/`BASE`, `MAX_BLOCK_SIZE` (`128 KiB`), `MAX_HUFF_BITS`, `MAX_LL_LOG`/`MAX_OF_LOG`/`MAX_ML_LOG`/`MAX_WEIGHT_FSE_LOG`, predefined FSE distributions (`PREDEF_LL_DIST`, `PREDEF_ML_DIST`, `PREDEF_OF_DIST`), and XXHash64 primes (`PRIME64_1`, `PRIME64_2`) for content checksums.
- **Dictionaries**: `ZstdDecoderDictionary` and `ZstdEncoderDictionary`, supporting both raw prefix and formatted dictionaries with `DEFAULT_MAX_ZSTD_DICT_BYTES`.
- **Streaming & Oneshot Codec**: `ZstdDecoder` (enforces `max_window_bytes` to prevent window-size memory bombs) and `ZstdEncoder` (configurable `level`, `checksum`, `content_size`, `dictionary`, optimized one-shot encoder), implementing `StreamCodec`.

### 6. `src/multipart.rs` (4,426 lines) — RFC 7578 / RFC 2046 Multipart
- **Boundary & Rules**: `MAX_BOUNDARY_LEN` (`70`), `validate_boundary`, `FieldRule<'a>`, `MultipartFieldRules<'a>` (inline open-addressed slots `MAX_INLINE_FIELD_RULES` / `INLINE_RULE_SLOTS` with `DEFAULT_FIELD_RULE_SEED`), `MultipartConstraints` (`alloc`, allowlist + per-field max body size).
- **Streaming Decoder & Single-Pass Encoder**: `MultipartDecoder<P>` (`MultipartPolicy`, `MultipartRuleSession`), `MultipartEncoder<P>` (single-pass UTF-8 filename encoding directly into `ByteSink` without temporary allocations, deduplicated pull-stream/encoder logic), `MultipartBodyBuilder`. Tracks per-part headers (`MP_FLG_US`, `MP_FLG_ALLOWED`, `MP_FLG_SEEN_CD`, etc.).

### 7. `src/form.rs` (1,057 lines) — `application/x-www-form-urlencoded`
- **Core**: `FORM_SAFE_LO`/`FORM_SAFE_HI` bitmasks, `form_decode_into<S: ByteSink + ?Sized>`, `form_decode_slice`, `FormIter<'a>`.
- **Streaming**: `FormDecoder<P>` (`FormPolicy`), `FormEncoder<P>` (`FormEncodePolicy`), `FormStreamDecoder`, `FormStreamEncoder`, `collect_form_bounded`, `FormWriter<W, E>` (`std`).

### 8. `src/sse.rs` (1,440 lines) — Server-Sent Events (WHATWG)
- **Streaming**: `SseDecoder<P>` (`SsePolicy`, `step`, `finish_eof`, `into_event_decoder`), `SseEvent<'a>` (`data`, `event`, `id`, `retry`, `comment`), `SseEncoder<P>` (`SseEncodePolicy`, `keep_alive`, `end_event`, `encode_event`).

### 9. `src/ndjson.rs` (696 lines) — NDJSON & RFC 7464 JSON Text Sequences
- **Types**: `NdjsonFormat` (NDJSON vs `json_seq` with `RS = 0x1E`), `NdjsonDecoder` (SWAR line scan tracking `LINE_NON_ASCII`, `LINE_SAW_RS`, `LINE_SAW_BOM`), `NdjsonEncoder<P>`, `NdjsonReader<R>`, `NdjsonWriter<W, E>`.

### 10. `src/digest.rs` (680 lines) — RFC 9530 Digests & `sig_crypto` Delegation
- **Hashers (`digest.rs:26`)**: Re-exports `Sha256`, `Sha384`, and `Sha512` directly from `marbhttp_header_secure::sig_crypto` (eliminating ~640 lines of duplicated SHA-256/512 compression loops while remaining zero-dependency, `#![forbid(unsafe_code)]`, and `no_std`).
- **RFC 9530 Helpers**: `DigestAlgorithm`, `DigestAlgorithms` bitmask, `DigestHeaderKind`, `negotiate_want_content_digest`, `negotiate_want_repr_digest`, `MAX_SFV_LEN`.

### 11. `src/io.rs` (1,591 lines, `std`) — `std::io` Streaming Adapters
- **Shared Core**: `BufferedReaderCore<R, const BUF: usize>` (implements `PullByteSource` at `io.rs:216`), `BufferedWriterCore<W>`, `VecFlushSink<'a, W>` (with `RETAINED_CAP` / `MAX_RETAINED_CAP` buffer reuse), `read_no_intr` (`EINTR` retry loop).
- **Adapters**: `BodyReader<R, const BUF: usize = 4096>`, `BodyWriter<W>`, `OwnedTrailer`, plus multipart/form/SSE/NDJSON `std::io` wrappers.

### 12. `src/transcode.rs` (769 lines) — Streaming `Content-Encoding` Negotiation & Transcoding
- **Negotiation & Policy**:
  - `AcceptEncoding` (parses RFC 9110 §12.5.3 `Accept-Encoding` quality values and `*` wildcard), `TranscodePolicy` (with `DEFAULT_ENCODING_PREFERENCE` and `DEFAULT_MIN_COMPRESS_BYTES` to skip compressing tiny or already-compressed media types), `TranscodeAction` (`PassThrough`, `Encode`, `Decode`, `Transcode`), `HeaderUpdates` (`Content-Encoding`, `Vary`, `ETag` weakening, `Content-Length` stripping), `TranscodePlan`, `negotiate_transcoding`.
- **Streaming Pipeline**:
  - `ContentTranscoder` (implements `StreamCodec`, supports guarded decode via `from_plan_with_guard` and `from_guarded_decoder` so `marbhttp-body-secure` can inject full bomb protection).
  - `TranscodeData` & `TranscodeBody<B, C>`: Zero-copy pass-through when `plan.is_pass_through()` and bounded streaming transcode otherwise.

---

## Bloat & Duplication Audit
- **Policy parameterization**: Zero parser state-machine duplication between `marbhttp-body` and `marbhttp-body-secure`.
- **Consolidated test binary**: PR `#818` consolidated 13 separate integration test executables into a single `tests/integration.rs` harness with `tests/cases/*.rs`, reducing link overhead.
- **PR `#909`–`#913` compaction**: Reduced total `marbhttp-body` LOC from `33,060` to `30,554` (`-2,506` LOC) via `.rodata` table compaction in `brotli.rs`/`zstd.rs`/`codec.rs` (PR `#909`), `digest.rs` delegation to `marbhttp-header-secure::sig_crypto`, and `PullByteSource` deduplication across `body.rs`, `io.rs`, and `multipart.rs` (PR `#913`).
- **Large codec files**: `codec.rs` (`6,262`L), `lib.rs` (`4,838`L), `multipart.rs` (`4,426`L), `brotli.rs` (`3,687`L), and `zstd.rs` (`3,568`L) remain substantial due to pure-Rust LZ77/FSE/Huffman/Brotli encoders+decoders; all share `StreamCodec`, `DecompressionGuard`, `PullByteSource`, and `ByteSink` without external dependencies.
