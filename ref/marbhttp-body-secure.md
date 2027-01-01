# `marbhttp-body-secure` — Technical Reference

`marbhttp-body-secure` provides fail-closed, DoS-hardened HTTP/1.1 body decoders, encoders, decompression-bomb guards, hardened `Content-Encoding` transcoders, slow-body timeout guards, and constant-time RFC 9530 digest verifiers layered directly over `marbhttp-body` and `marbhttp-header-secure`.

- **Crate root**: `marbhttp-body-secure/src/lib.rs`
- **Safety & Attributes**: `#![cfg_attr(not(feature = "std"), no_std)]`, `#![forbid(unsafe_code)]`, `#![deny(missing_docs)]`
- **Dependencies**: `marbhttp-body` (`default-features = false`), `marbhttp-header-secure` (`default-features = false`). Zero external runtime dependencies.
- **Features**: `default = ["std"]`, `alloc`, `std`.

---

## Part 1: Structure, Module Hierarchy & Threat Model

### Directory & File Tree (6 source modules, 2,738 LOC)

```text
marbhttp-body-secure/
├── Cargo.toml
├── src/
│   ├── lib.rs       (1,374 lines) # SecureBodyConfig, SecureAllowlistConfig, TrailerAllowlist wrapper,
│   │                              # SecureDecompressionConfig, SecureTranscodeConfig, SecureContentTranscoder,
│   │                              # Secure*Decoder/Encoder/Reader/Writer aliases
│   ├── multipart.rs   (312 lines) # SecureMultipartConfig, SecureMultipartEncodePolicy, random boundary gen
│   ├── form.rs         (93 lines) # SecureFormConfig, SecureFormDecoder/Encoder/Reader/Writer
│   ├── sse.rs         (125 lines) # SecureSseConfig, SecureSseEncodePolicy, SecureSseDecoder/Encoder/Reader/Writer
│   ├── timeout.rs     (485 lines) # BodyClock, StdMonotonicClock, BodyTimeoutGuard (inline u64 fast path), TimeoutBody/Reader
│   └── digest.rs      (349 lines) # constant_time_eq, DigestVerifier, VerifyDigestBody, VerifyDigestReader
└── tests/
    ├── integration.rs             # Consolidated integration test binary (PR #818)
    ├── cases/ (10 case modules)   # api_coverage, body_trait, chunked, competitor_parity, decompression_policy,
    │                              # digest_verify, multipart, secure_transcode, sse_form, streaming_secure
    ├── common/ & mp_common/
```

### Cross-Crate Architecture & Policy Injection

```text
marbhttp-header-secure (TrailerAllowlist, forbidden trailer rules, ByteSink, Span)
          │
          ▼
    marbhttp-body (policy-parameterized framing/multipart/form/SSE/NDJSON/codec/transcode state machines)
          │
          ▼
  marbhttp-body-secure (fail-closed policies, bomb guards, secure transcode, timeout guards, CT digest verify)
```

`marbhttp-body-secure` reuses 100% of the parser/encoder state machines in `marbhttp-body` via zero-sized or compact policy types (`SecureBodyConfig`, `SecureAllowlistConfig<'a>`, `SecureMultipartConfig`, `SecureFormConfig`, `SecureSseConfig`), guaranteeing that hardened and core parsers can never drift in framing semantics.

### Threat Model & Mitigations

| Attack Class | Mitigation in `marbhttp-body-secure` | Module |
|---|---|---|
| **Decompression bombs** (zip/gzip/brotli/zstd 1000:1 expansion, huge windows, nested encodings) | `SecureDecompressionConfig` enforces max output bytes, max expansion ratio, max Zstd/Brotli window size, max Gzip header bytes, max encoding chain depth, and `AllowedEncodings` allowlist | `lib.rs` (+ `marbhttp-body::codec`) |
| **Transcode amplification / disallowed origin encoding** | `SecureTranscodeConfig` & `SecureContentTranscoder` enforce `allowed_encodings` during negotiation and wrap every `Decode`/`Transcode` pipeline's decode stage with `SecureDecompressionConfig` bomb guards | `lib.rs` (+ `marbhttp-body::transcode`) |
| **Chunked / Trailer smuggling** (bare LF, huge chunk extensions, forbidden framing/auth trailers, underscore headers) | `SecureChunkedDecoder`, `SecureInPlaceChunkedDecoder`, `validate_trailers`, `validate_trailers_with_allowlist`, `TrailerAllowlist` (blocks RFC 9110 §6.5.1 forbidden trailers & `_` names) | `lib.rs` |
| **Slowloris / Slow-body DoS** (trickling 1 byte/sec to pin connections) | `BodyTimeoutGuard`, `SecureTimeoutConfig`, `TimeoutBody`, `TimeoutReader` enforce total body deadline, idle read timeout, and minimum byte-rate threshold | `timeout.rs` |
| **Multipart DoS & boundary spoofing** (unbounded parts/headers/epilogue, predictable boundaries, CRLF injection) | `SecureMultipartConfig`, `SecureMultipartEncodePolicy`, `SecureMultipartEncoder::with_random_boundary` / `from_random_bytes` | `multipart.rs` |
| **Form / SSE memory exhaustion & injection** (huge keys/values/events, CR/LF injection in SSE fields) | `SecureFormConfig`, `SecureSseConfig`, `SecureSseEncodePolicy` | `form.rs`, `sse.rs` |
| **Payload tampering / timing side-channels** | `DigestVerifier`, `VerifyDigestBody`, `VerifyDigestReader` using pure-safe `constant_time_eq` | `digest.rs` |

---

## Part 2: Module-by-Module Deep Reference

### 1. `src/lib.rs` (1,374 lines) — Secure Body Framing, Trailers, Decompression & Transcoding Guards
- **Framing & Decoder Aliases** (`lib.rs:140–165`):
  - `SecureFraming`, `SecureTrailerIter<'a>`
  - `SecureChunkedDecoder`, `SecureInPlaceChunkedDecoder`, `SecureClDecoder`, `SecureCloseDelimitedDecoder`, `SecureBodyDecoder`
  - `SecureBodyReader<R, const BUF: usize = 4096>`, `SecureBodyWriter<W, P>` (`std`)
  - `CompactSecureChunkedEncoder<'a>`, `CompactSecureBodyEncoder<'a>`, `CompactSecureBodyWriter<'a, W>`: Compact bit-packed outbound policy using `OUTBOUND_MAX_TRAILERS_MASK`, `OUTBOUND_FLAG_STRICT_US`, and `OUTBOUND_FLAG_HAS_ALLOWLIST` (`lib.rs:592–594`) with `SecureAllowlistEncodePolicy` (`lib.rs:664`).
- **Trailer Validation** (`lib.rs:348–492`):
  - `validate_trailers` (`lib.rs:348`) and `validate_trailers_with_allowlist` (`lib.rs:353`) reject RFC 9110 §6.5.1 forbidden trailer names (framing, routing, authentication, conditional headers) and underscore names by default.
  - `TrailerAllowlist<'a>` (`lib.rs:375`): Wraps `marbhttp_header_secure::TrailerAllowlist` (`empty`, `with_known`, `from_slice`, `try_from_slice`, `from_trailer_header`, `extend_from_trailer_header`, `contains`, `is_overflowed`, `ALLOWLIST_INLINE_MAX`).
  - `SecureAllowlistConfig<'a>` (`lib.rs:477`): Binds a `TrailerAllowlist` into `chunked_encoder` / `body_encoder`.
- **Decompression Bomb Protection (`SecureDecompressionConfig`, `lib.rs:1019–1173`)**:
  - Wraps `marbhttp_body::codec::{DecompressionConfig, AllowedEncodings, BoundedDecoder, CodecChain}` with conservative fail-closed defaults:
    - Bounded output byte limit and expansion ratio (prevents 42.zip-style amplification).
    - Bounded `max_zstd_window_bytes` and `max_brotli_window_bytes` (prevents multi-GiB window allocation).
    - Bounded `max_gzip_header_bytes` (prevents unbounded RFC 1952 `FEXTRA`/`FNAME`/`FCOMMENT` header streams).
    - Bounded `max_encoding_depth` (prevents nested `gzip, gzip, gzip, ...` chains).
    - Explicit `AllowedEncodings` bitmask and `std::io` guarded reader factories (`gzip_reader`, `zlib_reader`, `deflate_reader`, `zstd_reader`, `br_reader` at `lib.rs:1145–1173`).
- **Hardened Streaming `Content-Encoding` Transcoding (`lib.rs:1175–1307`, PR `#811`)**:
  - `SecureTranscodeConfig` (`lib.rs:1180`): Combines `decompression: SecureDecompressionConfig` with `policy: TranscodePolicy`.
    - `negotiate` (`lib.rs:1215`): Rejects non-identity origin encodings not permitted by `self.decompression.allowed_encodings` with `CodecError::UnsupportedEncoding` before delegating to `negotiate_transcoding`.
    - `transcoder_for_plan` (`lib.rs:1226`, `alloc`): Builds a `SecureContentTranscoder`.
    - `body_for_plan` (`lib.rs:1232`, `alloc`): Returns zero-copy `TranscodeBody::pass_through` when `plan.is_pass_through()`, or wraps the body in `TranscodeBody::with_codec` with a hardened `SecureContentTranscoder`.
  - `SecureContentTranscoder` (`lib.rs:1244`, `alloc`):
    - `from_plan` (`lib.rs:1251`): Constructs `ContentTranscoder::from_plan_with_guard` for `PassThrough`/`Encode`, and constructs a bomb-guarded decoder via `config.decompression.decoder_for_encoding` + `ContentTranscoder::from_guarded_decoder` for `Decode` and `Transcode`.
    - Implements `StreamCodec` (`process`, `sync_flush`, `is_finished`, `reset` at `lib.rs:1287–1307`) and exposes `is_pass_through`, `origin`, and `target`.

### 2. `src/multipart.rs` (312 lines) — Hardened Multipart Decoding & Encoding
- **`SecureMultipartConfig`**: Fail-closed limits (`with_limits`, `with_strict_no_underscores`, `with_max_header_name`) plugged into `SecureMultipartDecoder`, bounding part count, per-part headers, header bytes, preamble/epilogue bytes, and total body size.
- **`SecureMultipartEncodePolicy`** (`CHARGE_SYNTHETIC_HEADERS`): Enforces header/part/body bounds and CRLF-injection checks on outbound multipart streams, sharing pull-stream and encoder helpers with `marbhttp-body::multipart`.
- **`SecureMultipartEncoder`**: Supports deterministic or CSPRNG boundaries (`from_random_bytes`, `try_from_random_bytes`, `with_random_boundary`, `try_with_random_boundary`), wire-length precomputation (`form_data_wire_len`, `byteranges_wire_len`), and `std::io` conversion (`into_writer`).
- **Adapters**: `SecureMultipartReader`, `SecureMultipartField`, `SecureMultipartWriter`, `SecureMultipartPartWriter`, `MultipartBody`, `SecureMultipartBodyBuilder`, `SecureBodyMultipart`, `SecureBodyMultipartField`.

### 3. `src/form.rs` (93 lines) — Hardened URL-Encoded Forms
- **`SecureFormConfig`**: Fail-closed field count, key/value byte length, and total body limits (`new`, `with_limits`) preventing hash/allocation DoS on `application/x-www-form-urlencoded` payloads.
- **Types**: `SecureFormDecoder`, `SecureFormEncoder` (`into_inner`, `into_writer`), `SecureFormReader<R, const BUF: usize = 4096>`, `SecureFormWriter<W>`.

### 4. `src/sse.rs` (125 lines) — Hardened Server-Sent Events
- **`SecureSseConfig`**: Bounds line length, event byte size, field count, and total stream bytes (`new`, `with_limits`).
- **`SecureSseEncodePolicy`** & **`SecureSseEncoder`**: Rejects embedded CR/LF/NUL injection in outbound SSE `event:` / `id:` fields so untrusted values cannot forge synthetic SSE events.
- **Types**: `SecureSseDecoder`, `SecureSseEventDecoder`, `SecureSseReader`, `SecureBodySse`, `SecureSseBody`, `SecureSseWriter`.

### 5. `src/timeout.rs` (485 lines) — Slow-Body DoS Protection
- **Clock Abstraction (`no_std` compatible)**:
  - `BodyClock` trait returning monotonic elapsed timestamps (`Duration`), enabling deterministic unit testing without wall-clock sleeps.
  - `StdMonotonicClock` (`std`): Backed by `std::time::Instant`.
- **State Machine**:
  - `BodyTimeoutGuard` (`UNINIT_SUBSEC` sentinel): Tracks total elapsed time, per-read idle duration, and rolling minimum throughput with an inline `u64` throughput fast path (`check`, `record_progress`, `bytes_received`, `latched_error`, `reset`). Latches timeout errors permanently once triggered so callers cannot bypass a tripped guard by retrying.
  - `SecureTimeoutConfig`: Builder & factory (`guard`, `wrap_body`, `wrap_body_std`, `wrap_reader`).
- **Wrappers**: `TimeoutBody<B, C>` (`TimeoutBodyError<E>`) and `TimeoutReader<R, C = StdMonotonicClock>`.

### 6. `src/digest.rs` (349 lines) — Constant-Time RFC 9530 Digest Verification
- **`constant_time_eq(a: &[u8], b: &[u8]) -> bool`**: Delegates constant-time comparison to `marbhttp_header_secure::sig_crypto::ct_eq` / pure-safe bitwise XOR accumulation preventing timing side-channels when comparing SHA-256 / SHA-384 / SHA-512 digests.
- **`DigestVerifier`**: Constructed via `from_content_digest`, `from_repr_digest`, or `from_entries`; streams bytes through `update` and validates all expected digests on `verify` (`DigestVerifyError`).
- **Streaming Wrappers**: `VerifyDigestBody<B>` (`VerifyDigestBodyError<E>`) and `VerifyDigestReader<R>` (`std`) verify integrity automatically on EOF before returning completion, failing closed on any mismatch or truncated digest header.

---

## Bloat & Duplication Audit
- **Lean wrapper design (PR `#913`)**: Compacted from `2,883` to `2,738` LOC (`-145` LOC) across 6 modules by simplifying `timeout.rs` (`618`L -> `485`L) and `digest.rs` (`434`L -> `349`L) wrappers over `marbhttp-body::body::PullByteSource` and `marbhttp-header-secure::sig_crypto` without duplicating any framing, compression, multipart, form, SSE, or transcoding state machine from `marbhttp-body`.
- **Shared test helpers (PR `#916`)**: Common test fixtures and helpers are consolidated under `tests/common/` alongside the single `tests/integration.rs` + `tests/cases/*.rs` (`10` case modules) harness, eliminating per-binary link duplication.
- **Safety & provenance**: Enforces `#![forbid(unsafe_code)]`, `#![deny(missing_docs)]`, `0` pointer-to-integer casts, and workspace clippy lints across all feature combinations (`--no-default-features`, `alloc`, `std`).
- **Doctest & rustdoc hygiene**: All public modules pass `RUSTDOCFLAGS="-D warnings" cargo doc --no-deps -p marbhttp-body-secure` and `cargo test --doc -p marbhttp-body-secure`.
- **Verification parity**: Exercised by `bench/src/bin/sec_diff.rs`, `bench/src/bin/difffuzz.rs`, `bench/tests/rattle_differential.rs` (`body_framing_contracts`, `codec_guards_contracts`, `security_parsers_contracts`), and `bench/verify/run_security_verify.sh`.
