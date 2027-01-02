# `marbhttp-body` — Technical Reference

`marbhttp-body` is a pure-safe (`#![forbid(unsafe_code)]`), `#![no_std]`-capable HTTP/1.1 body framing, feature-gated streaming compression (including RFC 7692 `ws_deflate`), structured payload, vectored I/O, and digest crate with zero external runtime dependencies beyond `marbhttp-header-secure` (`12` `.rs` source modules + `marbhttp-body/src/brotli_dict.bin`, `31,060` LOC at `HEAD` `4a204342`, post-PR `#1113`; `18` total source modules together with `marbhttp-body-secure`).

- **Crate root**: `marbhttp-body/src/lib.rs` (audited at `HEAD` `4a204342`; re-exports `ws_deflate` codecs from `codec.rs`)
- **Safety & Attributes**: `#![cfg_attr(not(feature = "std"), no_std)]`, `#![forbid(unsafe_code)]`, `#![deny(missing_docs)]`
- **Dependencies**: `marbhttp-header-secure` (`default-features = false`) only.
- **Features (`marbhttp-body/Cargo.toml`)**:
  - `default = ["std", "deflate", "brotli", "zstd"]`
  - `alloc = ["marbhttp-header-secure/alloc"]`
  - `deflate = ["alloc"]` (gates RFC 1951/1950/1952 `Deflate*`/`Zlib*`/`Gzip*` and RFC 7692 `ws_deflate` codecs)
  - `brotli = ["alloc"]` (gates RFC 7932 `Brotli*` and RFC 9842 `Dcb*` codecs)
  - `zstd = ["alloc"]` (gates RFC 8878 `Zstd*` and RFC 9842 `Dcz*` codecs)
  - `std = ["alloc", "marbhttp-header-secure/std", "deflate", "brotli", "zstd"]`

---

## Part 1: Structure, Module Hierarchy & Cross-Crate Communication

### Directory & File Tree (`12` `.rs` source modules + `brotli_dict.bin`, `31,060` LOC at `HEAD` `4a204342` — `0` Omitted)

```text
marbhttp-body/
├── marbhttp-body/Cargo.toml
├── marbhttp-body/LICENSE-APACHE (201L) / marbhttp-body/LICENSE-MIT (20L)
├── marbhttp-body/README.md (271L)
├── marbhttp-body/examples/chunked_roundtrip.rs (49L) # Self-contained chunked encode/decode roundtrip example
├── src/
│   ├── marbhttp-body/src/lib.rs            (4,671 lines) # Chunked (pull/buffered/in-place/split), CL, CloseDelimited, BodyDecoder, ChunkedEncoder, BodyEncoder, VectoredChunk, encode, CollectedBody, ws_deflate re-exports
│   ├── marbhttp-body/src/body.rs           (1,323 lines) # Body trait, BodyFrame, Empty, Full, Limited, Either, WithTrailers, IterBody, PullByteSource
│   ├── marbhttp-body/src/codec.rs          (6,748 lines) # StreamCodec, DecompressionGuard, BoundedDecoder, Aligned64 CRC32/Adler32 & Huffman tables, Deflate/Zlib/Gzip + ws_deflate (RFC 7692) + RFC 9842 dcb/dcz, CodecWriter/Reader
│   ├── marbhttp-body/src/brotli.rs         (3,908 lines) # Feature `brotli`: RFC 7932 BrotliDecoder, BrotliEncoder, BrotliSharedDictionary, lazy BROTLI_STATIC_DICT_INDEX, Aligned64 LUTs
│   ├── marbhttp-body/src/brotli_dict.bin     (431 lines) # Embedded RFC 7932 static dictionary (122,784 bytes)
│   ├── marbhttp-body/src/zstd.rs           (3,927 lines) # Feature `zstd`: RFC 8878 ZstdDecoder, ZstdEncoder, ZstdDecoderDictionary/EncoderDictionary, Aligned64 FSE/code tables
│   ├── marbhttp-body/src/multipart.rs      (4,083 lines) # Multipart streaming decoder/encoder (is_tchar_byte, PullByteSource, vectored IoSlice writes), builders
│   ├── marbhttp-body/src/form.rs           (1,048 lines) # application/x-www-form-urlencoded decoder/encoder, FormIter, FormWriter
│   ├── marbhttp-body/src/sse.rs            (1,664 lines) # WHATWG Server-Sent Events SseDecoder/SseEncoder/SseEvent, IoSliceBatch vectored SseWriter, SseBody
│   ├── marbhttp-body/src/ndjson.rs           (719 lines) # NDJSON & RFC 7464 json-seq decoder/encoder/reader, IoSliceBatch vectored NdjsonWriter
│   ├── marbhttp-body/src/digest.rs           (596 lines) # RFC 9530 Digest negotiation + re-exports Sha256/Sha384/Sha512 from marbhttp-header-secure::sig_crypto
│   ├── marbhttp-body/src/io.rs             (1,362 lines) # std::io IoSliceBatch, BodyReader/BodyWriter (vectored I/O), BufferedReaderCore (PullByteSource)/WriterCore
│   └── marbhttp-body/src/transcode.rs      (1,011 lines) # Streaming Content-Encoding negotiation (zero-cost AcceptEncoding wrapper), ContentTranscoder, TranscodeBody
└── tests/ (20 files — complete index)
    ├── marbhttp-body/tests/integration.rs (40L)
    ├── common/ (4 files): marbhttp-body/tests/common/mod.rs (121L), marbhttp-body/tests/common/codec.rs (205L), marbhttp-body/tests/common/drivers.rs (281L), marbhttp-body/tests/common/io.rs (230L)
    ├── mp_common/ (2 files): marbhttp-body/tests/mp_common/mod.rs (22L), marbhttp-body/tests/mp_common/driver.rs (63L)
    └── cases/ (13 case modules):
        marbhttp-body/tests/cases/api_coverage.rs (924L), marbhttp-body/tests/cases/body_trait.rs (835L),
        marbhttp-body/tests/cases/brotli_conformance.rs (497L), marbhttp-body/tests/cases/chunked.rs (2,046L),
        marbhttp-body/tests/cases/codec_parity_transcode.rs (945L), marbhttp-body/tests/cases/competitor_parity.rs (607L),
        marbhttp-body/tests/cases/digest.rs, marbhttp-body/tests/cases/gzip_zstd_brotli.rs (961L),
        marbhttp-body/tests/cases/multipart.rs (1,700L), marbhttp-body/tests/cases/sse_form.rs (739L),
        marbhttp-body/tests/cases/streaming_codecs.rs (1,860L), marbhttp-body/tests/cases/zstd_conformance.rs (895L),
        marbhttp-body/tests/cases/zstd_dict.rs (322L)
```

### Policy-Parameterized Architecture (Shared with `marbhttp-body-secure`)

Rather than duplicating parser state machines, `marbhttp-body` parameterizes its decoders and encoders over lightweight policy traits (`P = BodyConfig` / `P = ()` by default):
- `BodyDecoder<P>`, `ClDecoder<P>`, `CloseDelimitedDecoder<P>`, `ChunkedEncoder<P>`, `BodyEncoder<P>`
- `MultipartDecoder<P>` / `MultipartPolicy`, `FormDecoder<P>` / `FormPolicy`, `SseDecoder<P>` / `SsePolicy`, `NdjsonEncoder<P>` / `NdjsonEncodePolicy`

`marbhttp-body-secure` (`6` source modules, `2,796` LOC; total `18` source modules across both body crates) plugs fail-closed security policies into these exact state machines with zero code duplication.

```text
marbhttp-header-secure (ByteSink, Span, KnownHeader, TrailerAllowlist, ResponseFraming, Aligned64, is_tchar_byte)
          │
          ▼
    marbhttp-body (core state machines + feature-gated codecs + transcode + Body trait + IoSliceBatch vectored std::io)
          │
          ▼
  marbhttp-body-secure (fail-closed policies, bomb guards, secure transcoding, timeout guards, digest verification)
```

---

## Part 2: Module-by-Module Deep Reference

### 1. `src/lib.rs` (`marbhttp-body/src/lib.rs:1-4667`) — HTTP/1.1 Body Framing & Encoding
- **Decoders**:
  - `ChunkedDecoder<P>` (`lib.rs:1559`) & `InPlaceChunkedDecoder<P>` (`lib.rs:1574`, `InPlaceStep` at `lib.rs:1428`): Pull, buffered, and zero-copy in-place chunked transfer-encoding decoders using SWAR line/hex scanning. Supports chunk extensions and trailer sections.
  - `ClDecoder<P>` (`lib.rs:3988`): Exact `Content-Length` byte counter.
  - `CloseDelimitedDecoder<P>` (`lib.rs:4078`): EOF-delimited HTTP/1.x body decoder.
  - `BodyDecoder<P>` (`lib.rs:4155`): Unified state machine dispatching `NoBody`, `ContentLength`, `Chunked`, or `CloseDelimited` framing (including vectored batch decode `decode_batch_slices` at `lib.rs:4349`).
  - `CollectedBody` (`lib.rs:4642`, `alloc`): Bounded body + trailers collection result.
- **Encoders (`pub mod encode`, `lib.rs:432`)**:
  - `ChunkedEncoder<P>` & `BodyEncoder<P>`: `ByteSink`-backed streaming encoders (`frame_chunk`, `frame_final_chunk`, `finish_with_trailers`, `chunk_encoded_len`, `outbound_request_framing`, `outbound_response_framing`).
  - `VectoredChunk<'a>` (`lib.rs:526`): Zero-copy scatter-gather framing (`prefix`, `payload`, `suffix`, `slices`, `io_slices`, `advance`, `frame_chunk_vectored`, `frame_final_chunk_vectored`) avoiding payload copies into a staging buffer.

### 2. `src/body.rs` (`marbhttp-body/src/body.rs:1-1323`) — Composable `Body` Trait, Combinators & `PullByteSource`
- **`BodyFrame<D, T>`** (`body.rs:21`) & **`Body` trait** (`body.rs:77`): Pull-based `no_std` body abstraction yielding `NextFrame<D, T, E>` (`BodyFrame::Data(D)` or `BodyFrame::Trailers(T)`).
- **`PullByteSource` trait** (`body.rs:1132`, re-exported at `body.rs:1323`): Shared pull-source abstraction implemented for both `BodyPullBuf<B>` (`body.rs:1141, 1199`) and `io::BufferedReaderCore<R, BUF>` (`io.rs:223, 262`), eliminating duplicate `Body` vs `std::io::Read` refill/drain loops across `multipart.rs` and streaming decoders.
- **Combinators**: `Empty`, `Full`, `Limited<B>`, `Either<L, R>`, `MergeTrailers`, `WithTrailers<B, T>`, `WithDeferredTrailers`, `IterBody<I>`, `RangeBody`.

### 3. `src/codec.rs` (`marbhttp-body/src/codec.rs:1-6354`) — Feature-Gated Streaming/Oneshot Codecs, Shared Huffman Helpers, 64B Table Alignment & Lazy `CodecWriter`
- **Unified Streaming Abstraction**: `StreamCodec` (`codec.rs:332`), `DecompressionGuard` (`codec.rs:350`), `BoundedDecoder<C>`, `ContentEncoding`, `AllowedEncodings`, `IdentityCodec`.
- **64-Byte Cache-Line Aligned Tables (`Aligned64`, `codec.rs:498`)**: Re-uses `marbhttp_header_secure::Aligned64` across `CRC32_TABLES` (`codec.rs:499`), `CRC32_COMBINE_{64,256,1024}_NIB` (`codec.rs:573-575`), `ADLER_W64` (`codec.rs:631`), `FIXED_LIT_FAST` (`codec.rs:2171`), and `FIXED_DIST_FAST` (`codec.rs:2195`), eliminating false cache-line splits in hot checksum and Huffman lookup loops.
- **Shared Canonical Huffman Builders (`codec.rs:1604-1620`)**:
  - `canonical_next_codes` (`codec.rs:1604`) and `fill_huff_stride` (`codec.rs:1615`) provide single-source canonical Huffman code-assignment and strided fast-table population shared directly by both Deflate (`codec.rs`) and Brotli (`brotli.rs:481, 492, 527, 828, 836`).
- **Checksums & Feature-Gated Codecs**:
  - 4-way interleaved slice-by-8 CRC32 (`crc32_update` at `codec.rs:614`) and Adler-32 (`adler32_update`).
  - `#[cfg(feature = "deflate")]`: `DeflateDecoder` (`codec.rs:2369`), `ZlibDecoder`, `GzipDecoder` (`codec.rs:3241`, RFC 1952 `GzipHeader`), `DeflateEncoder`, `ZlibEncoder`, `GzipEncoder`.
  - `#[cfg(feature = "brotli")]` / `#[cfg(feature = "zstd")]`: RFC 9842 Compression Dictionary Transport wire framing (`parse_dcb_header` at `codec.rs:6111`, `DcbEncoder` at `codec.rs:6251`, `DcbDecoder`, `DczEncoder`, `DczDecoder`, `parse_dcz_header`).
- **Lazy `CodecWriter` Staging & `CodecReader` (`std`, `codec.rs:5801-5920`)**:
  - `CodecWriter<W, C, const BUF: usize = 8192>` (`codec.rs:5801`) starts with an empty `out: Vec<u8>`, staging output in a 4 KiB stack buffer via `drain_loop` (`codec.rs:5825`) and lazily growing `self.out` (`ensure_out` at `codec.rs:5819`) only when `BUF > 8192`.
  - `CodecReader<R, C, const BUF: usize = 8192>` (`codec.rs:5906`): Streaming `std::io::Read` codec adapter.

### 4. `src/brotli.rs` (`marbhttp-body/src/brotli.rs:1-3775`, `#[cfg(feature = "brotli")]`) — Pure-Safe RFC 7932 Brotli
- **Embedded Static Dictionary, Lazy Index & Shared Dictionaries**: Embedded `brotli_dict.bin` (`122,784` bytes), 121 RFC 7932 word transforms, and `BrotliSharedDictionary` (`brotli.rs:42`, RFC 9842). Under `std`, `BROTLI_STATIC_DICT_INDEX` (`brotli.rs:2927`, `OnceLock<Box<Aligned64<BrotliStaticDictIndex>>>`) lazily constructs and caches the static-dictionary hash index once per process; under `no_std`, per-encoder boxed lazy init (`brotli.rs:3296, 3407, 3529`) avoids upfront heap cost.
- **64-Byte Table Alignment & Shared Huffman**: Aligns `CTX_LUT{0,1,2}` (`brotli.rs:154-166`), `BR_IAC_LUT` (`brotli.rs:203`), `INSERT_SMALL_CODE` / `COPY_SMALL_CODE` (`brotli.rs:2574-2587`), and internal decode/encode structs (`#[repr(C, align(64))]` at `brotli.rs:172, 804, 2745`), while delegating canonical Huffman code generation and strided table fills to `codec::{canonical_next_codes, fill_huff_stride}` (`brotli.rs:481, 492, 527, 828, 836`).
- **Streaming & Oneshot Codec**: `BrotliDecoder` (`brotli.rs:2285`, configurable `max_window_bytes`) and `BrotliEncoder` (`brotli.rs:3611`, configurable `level` and dictionary), both implementing `StreamCodec`.

### 5. `src/zstd.rs` (`marbhttp-body/src/zstd.rs:1-3824`, `#[cfg(feature = "zstd")]`) — Pure-Safe RFC 8878 Zstandard
- **Wire Constants, 64B Table Alignment & Dictionaries**: `ZSTD_MAGIC` (`zstd.rs:6`), `Aligned64` predefined FSE sequence tables (`PREDEF_{LL,OF,ML}_SEQ_TABLE` at `zstd.rs:436-450`), `LL_SMALL_CODE`/`ML_SMALL_CODE` (`zstd.rs:2396-2409`), `#[repr(C, align(64))]` hot tables (`zstd.rs:18, 2259, 2464`), `ZstdDecoderDictionary` (`zstd.rs:1059`), and `ZstdEncoderDictionary` (`zstd.rs:2506`).
- **Streaming & Oneshot Codec**: `ZstdDecoder` (`zstd.rs:1748`, enforces `max_window_bytes`) and `ZstdEncoder` (`zstd.rs:3543`, configurable `level`, `checksum`, `content_size`, `dictionary`), implementing `StreamCodec`.

### 6. `src/multipart.rs` (`marbhttp-body/src/multipart.rs:1-4083`) — RFC 7578 / RFC 2046 Multipart & Vectored I/O
- **Boundary & Token Classification**: `MAX_BOUNDARY_LEN` (`multipart.rs:27`, `70`), `validate_boundary`, `FieldRule<'a>`, `MultipartFieldRules<'a>`, `MultipartConstraints` (`alloc`). Imports `is_tchar_byte` from `marbhttp-header-secure` (`multipart.rs:22, 34, 45, 1416`), replacing the legacy local `TE_TOKEN_CHARS_STATIC` table.
- **Streaming Decoder, Single-Pass Encoder & Vectored `IoSlice` Writers**:
  - `MultipartDecoder<P>` (`multipart.rs:966`), `MultipartEncoder<P>` (`multipart.rs:1941`), `MultipartWriter<W, E>` (`multipart.rs:3416`), `MultipartBodyBuilder` (`multipart.rs:3729`, `field` helper at `multipart.rs:3893`).
  - **Vectored I/O (`std`)**: `MultipartStreamEncoder::write_body_vectored` (`multipart.rs:3284`) and `write_body_with_prefix_vectored` (`multipart.rs:3296`) write part headers + payload slices directly via `std::io::IoSlice` without intermediate copies.

### 7. `src/form.rs` (`marbhttp-body/src/form.rs:1-1048`) — `application/x-www-form-urlencoded`
- **Core & Streaming**: `form_decode_into` (`form.rs:167`), `form_decode_slice`, `FormIter<'a>`, `FormDecoder<P>` (`form.rs:299`), `FormEncoder<P>` (`form.rs:640`), `FormStreamDecoder`, `FormStreamEncoder`, `collect_form_bounded`, `FormWriter<W, E>` (`form.rs:928`, `std`).

### 8. `src/sse.rs` (`marbhttp-body/src/sse.rs:1-1656`) — Server-Sent Events (WHATWG) & `IoSliceBatch` Vectored I/O
- **Streaming**: `SseDecoder<P>` (`sse.rs:113`), `SseEncoder<P>` (`sse.rs:362`), `SseBodyItem` (`sse.rs:1537`, `alloc`), `SseBody<I, E>` (`sse.rs:1567`, `alloc`).
- **Vectored `IoSliceBatch` Writer (`std`)**: `SseStreamEncoder::write_event_vectored` (`sse.rs:749, 1047`) and `SseWriter<W, E>` (`sse.rs:1374`) coalesce SSE framing fields and payload slices into `crate::io::IoSliceBatch` (`sse.rs:848, 880, 980, 1017, 1028`) for zero-copy `write_vectored` emission.

### 9. `src/ndjson.rs` (`marbhttp-body/src/ndjson.rs:1-719`) — NDJSON & RFC 7464 JSON Text Sequences & `IoSliceBatch`
- **Core**: `NdjsonFormat` (`ndjson.rs:17`), `NdjsonDecoder` (`ndjson.rs:168`), `NdjsonEncoder<P>` (`ndjson.rs:388`, `write_record` at `ndjson.rs:508`), `NdjsonReader<R>` (`ndjson.rs:598`, `std`, with `next_record_into_sink` at `ndjson.rs:627`).
- **Vectored `IoSliceBatch` Writer (`std`)**: `NdjsonWriter<W, E>` (`ndjson.rs:686`) implements `write_record` (`ndjson.rs:695`) and coalesced `write_records_vectored` (`ndjson.rs:700`, backed by `crate::io::IoSliceBatch::<32>` at `ndjson.rs:553`).

### 10. `src/digest.rs` (`marbhttp-body/src/digest.rs:1-596`) — RFC 9530 Digests & `sig_crypto` Delegation
- **Hashers (`digest.rs:26`)**: Re-exports `Sha256`, `Sha384`, and `Sha512` directly from `marbhttp_header_secure::sig_crypto`.
- **RFC 9530 Helpers**: `DigestAlgorithm` (`digest.rs:35`), `DigestAlgorithms`, `DigestHeaderKind`, `negotiate_want_content_digest` (`digest.rs:193`), `negotiate_want_repr_digest`.

### 11. `src/io.rs` (`marbhttp-body/src/io.rs:1-1313`, `std`) — `std::io` Streaming, `IoSliceBatch` & Vectored Adapters
- **Shared Core**: `IoSliceBatch<'a, const N: usize>` (`io.rs:77`, stack-allocated fixed-capacity `IoSlice` gather batch shared by `io.rs:1008`, `sse.rs:848`, and `ndjson.rs:553`), `BufferedReaderCore<R, const BUF: usize>` (`io.rs:223`, implements `PullByteSource` at `io.rs:262`), `BufferedWriterCore<W>`, `VecFlushSink<'a, W>`, `read_no_intr`.
- **Adapters**: `BodyReader<R, P, const BUF: usize = 4096>` (`io.rs:465`), `BodyWriter<W, P>` (`io.rs:884`, driven by `write_vectored_frame` at `io.rs:933`).

### 12. `src/transcode.rs` (`marbhttp-body/src/transcode.rs:1-908`) — Streaming `Content-Encoding` Negotiation & Transcoding
- **Zero-Cost `AcceptEncoding` Interop (`transcode.rs:44-106`)**: `#[repr(transparent)] pub struct AcceptEncoding(marbhttp_header_secure::transcode::AcceptEncoding)` (`transcode.rs:44`) exposes `from_inner` (`transcode.rs:49`), `as_inner` (`transcode.rs:53`), `into_inner` (`transcode.rs:57`), and bidirectional `From` impls (`transcode.rs:97-106`) so parsed `marbhttp-header-secure::transcode::AcceptEncoding` values flow directly into body transcoding with zero re-parsing.
- **Negotiation & Streaming Pipeline**: `negotiate_transcoding_request` (`transcode.rs:419`), `ContentTranscoder` (`transcode.rs:571`, implements `StreamCodec`, supports guarded decode for `marbhttp-body-secure`), and `TranscodeBody<B, C, OUT>` (`transcode.rs:801`, zero-copy pass-through when `plan.is_pass_through()`).

---

## Bloat, Hotspot & Duplication Audit
- **Policy parameterization**: Zero parser state-machine duplication between `marbhttp-body` (`12` modules, `30,266` LOC) and `marbhttp-body-secure` (`6` modules, `2,734` LOC; `18` source modules combined).
- **Consolidations (`HEAD` `640119ef`)**: Unified `IoSliceBatch` in `io.rs:77` across `io.rs`, `sse.rs`, and `ndjson.rs`; shared `canonical_next_codes`/`fill_huff_stride` across `codec.rs` and `brotli.rs`; replaced `TE_TOKEN_CHARS_STATIC` with `marbhttp_header_secure::is_tchar_byte` in `multipart.rs`; lazy `BROTLI_STATIC_DICT_INDEX` (`OnceLock`); and 64-byte `Aligned64` table alignment across `codec.rs`, `brotli.rs`, and `zstd.rs`.
- **Largest modules (`HEAD` `640119ef`)**: `codec.rs` (`6,354`L), `lib.rs` (`4,667`L), `multipart.rs` (`4,083`L), `zstd.rs` (`3,824`L), and `brotli.rs` (`3,775`L) — down `-2,552` LOC from `32,818`L with zero external dependencies.
- **Test consolidation**: `tests/integration.rs` consolidates all `13` `tests/cases/*.rs` modules with `4` shared helpers in `tests/common/{mod.rs, codec.rs, drivers.rs, io.rs}` and `2` in `tests/mp_common/{mod.rs, driver.rs}`.
