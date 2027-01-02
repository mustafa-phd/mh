# `marbhttp-body-secure` — Technical Reference

`marbhttp-body-secure` provides fail-closed, DoS-hardened HTTP/1.1 body decoders, encoders, decompression-bomb guards, hardened `Content-Encoding` transcoders, slow-body timeout guards, and constant-time RFC 9530 digest verifiers layered directly over `marbhttp-body` and `marbhttp-header-secure` (`6` source modules, `2,796` LOC at `HEAD` `4a204342`, post-PR `#1113`; `18` total source modules together with `marbhttp-body`).

- **Crate root**: `marbhttp-body-secure/src/lib.rs` (audited at `HEAD` `4a204342`)
- **Safety & Attributes**: `#![cfg_attr(not(feature = "std"), no_std)]`, `#![forbid(unsafe_code)]`, `#![deny(missing_docs)]`
- **Dependencies**: `marbhttp-body` (`default-features = false`), `marbhttp-header-secure` (`default-features = false`). Zero external runtime dependencies.
- **Features (`marbhttp-body-secure/Cargo.toml`)**: `default = ["std", "deflate", "brotli", "zstd"]`, `alloc = ["marbhttp-body/alloc", "marbhttp-header-secure/alloc"]`, `std = ["alloc", "marbhttp-body/std", "marbhttp-header-secure/std", "deflate", "brotli", "zstd"]`, `deflate = ["alloc", "marbhttp-body/deflate"]`, `brotli = ["alloc", "marbhttp-body/brotli"]`, `zstd = ["alloc", "marbhttp-body/zstd"]`. Single-codec `no_std` builds (`--no-default-features --features deflate|brotli|zstd`) are independently verified in `scripts/run_no_std_tests.sh` and `.githooks/pre-push`.

---

## Part 1: Structure, Module Hierarchy & Threat Model

### Directory & File Tree (`6` source modules, `2,796` LOC at `HEAD` `4a204342` — `0` Omitted)

```text
marbhttp-body-secure/
├── marbhttp-body-secure/Cargo.toml
├── marbhttp-body-secure/LICENSE-APACHE (201L) / marbhttp-body-secure/LICENSE-MIT (20L)
├── marbhttp-body-secure/README.md (222L)
├── marbhttp-body-secure/examples/secure_chunked.rs (16L) # Self-contained secure chunked + trailer validation example
├── src/
│   ├── marbhttp-body-secure/src/lib.rs       (1,555 lines) # SecureBodyConfig, SecureAllowlistConfig, TrailerAllowlist wrapper, SecureNdjsonConfig, SecureDecompressionConfig, SecureTranscodeConfig, SecureContentTranscoder, Secure*Decoder/Encoder/Reader/Writer aliases
│   ├── marbhttp-body-secure/src/multipart.rs   (278 lines) # SecureMultipartConfig, SecureMultipartEncodePolicy, random boundary gen
│   ├── marbhttp-body-secure/src/form.rs         (93 lines) # SecureFormConfig, SecureFormDecoder/Encoder/Reader/Writer
│   ├── marbhttp-body-secure/src/sse.rs         (116 lines) # SecureSseConfig, SecureSseEncodePolicy, SecureSseDecoder/Encoder/Reader/Writer
│   ├── marbhttp-body-secure/src/timeout.rs     (434 lines) # BodyClock, StdMonotonicClock, BodyTimeoutGuard (inline u64 fast path), TimeoutBody/Reader
│   └── marbhttp-body-secure/src/digest.rs      (320 lines) # constant_time_eq, DigestVerifier, VerifyDigestBody, VerifyDigestReader
└── tests/ (13 files — complete index)
    ├── marbhttp-body-secure/tests/integration.rs (30L)
    ├── marbhttp-body-secure/tests/common/clock.rs (50L)
    ├── marbhttp-body-secure/tests/mp_common/mod.rs
    └── cases/ (10 case modules):
        marbhttp-body-secure/tests/cases/api_coverage.rs (240L), marbhttp-body-secure/tests/cases/body_trait.rs (217L),
        marbhttp-body-secure/tests/cases/chunked.rs, marbhttp-body-secure/tests/cases/competitor_parity.rs (288L),
        marbhttp-body-secure/tests/cases/decompression_policy.rs, marbhttp-body-secure/tests/cases/digest_verify.rs,
        marbhttp-body-secure/tests/cases/multipart.rs (580L), marbhttp-body-secure/tests/cases/secure_transcode.rs (374L),
        marbhttp-body-secure/tests/cases/sse_form.rs (346L), marbhttp-body-secure/tests/cases/streaming_secure.rs (477L)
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

`marbhttp-body-secure` reuses 100% of the parser/encoder state machines in `marbhttp-body` via zero-sized or compact policy types (`SecureBodyConfig`, `SecureAllowlistConfig<'a>`, `SecureMultipartConfig`, `SecureFormConfig`, `SecureSseConfig`, `SecureNdjsonConfig`), guaranteeing that hardened and core parsers can never drift in framing semantics.

### Threat Model & Mitigations

| Attack Class | Mitigation in `marbhttp-body-secure` | Module |
|---|---|---|
| **Decompression bombs** (zip/gzip/brotli/zstd 1000:1 expansion, huge windows, nested encodings) | `SecureDecompressionConfig` enforces max output bytes, max expansion ratio, max Zstd/Brotli window size, max Gzip header bytes, max encoding chain depth, and `AllowedEncodings` allowlist | `lib.rs` (+ `marbhttp-body::codec`) |
| **Transcode amplification / disallowed origin encoding** | `SecureTranscodeConfig` & `SecureContentTranscoder` enforce `allowed_encodings` during negotiation and wrap every `Decode`/`Transcode` pipeline's decode stage with `SecureDecompressionConfig` bomb guards | `lib.rs` (+ `marbhttp-body::transcode`) |
| **Chunked / Trailer smuggling** (bare LF, huge chunk extensions, forbidden framing/auth trailers, underscore headers) | `SecureChunkedDecoder`, `SecureInPlaceChunkedDecoder`, `validate_trailers`, `validate_trailers_with_allowlist`, `TrailerAllowlist` (blocks RFC 9110 §6.5.1 forbidden trailers & `_` names) | `lib.rs` |
| **Slowloris / Slow-body DoS** (trickling 1 byte/sec to pin connections) | `BodyTimeoutGuard`, `SecureTimeoutConfig`, `TimeoutBody`, `TimeoutReader` enforce total body deadline, idle read timeout, and minimum byte-rate threshold | `timeout.rs` |
| **Multipart DoS & boundary spoofing** (unbounded parts/headers/epilogue, predictable boundaries, CRLF injection) | `SecureMultipartConfig`, `SecureMultipartEncodePolicy`, `SecureMultipartEncoder::with_random_boundary` / `from_random_bytes` | `multipart.rs` |
| **Form / SSE / NDJSON memory exhaustion & injection** (huge keys/values/events, CR/LF injection) | `SecureFormConfig`, `SecureSseConfig`, `SecureSseEncodePolicy`, `SecureNdjsonConfig` | `form.rs`, `sse.rs`, `lib.rs` |
| **Payload tampering / timing side-channels** | `DigestVerifier`, `VerifyDigestBody`, `VerifyDigestReader` using pure-safe `constant_time_eq` | `digest.rs` |

---

## Part 2: Module-by-Module Deep Reference

### 1. `src/lib.rs` (`marbhttp-body-secure/src/lib.rs:1-1493`) — Secure Body Framing, Trailers, NDJSON, Decompression & Transcoding Guards
- **Framing & Decoder Aliases** (`lib.rs:150`):
  - `SecureFraming` (`lib.rs:150`), `SecureTrailerIter<'a>`, `SecureChunkedDecoder`, `SecureInPlaceChunkedDecoder`, `SecureClDecoder`, `SecureCloseDelimitedDecoder`, `SecureBodyDecoder`, `SecureBodyReader<R, const BUF: usize = 4096>`, `SecureBodyWriter<W, P>` (`std`).
  - `CompactSecureChunkedEncoder<'a>`, `CompactSecureBodyEncoder<'a>`, `CompactSecureBodyWriter<'a, W>`: Compact bit-packed outbound policy using `OUTBOUND_MAX_TRAILERS_MASK` (`lib.rs:617`) with `SecureAllowlistEncodePolicy` (`lib.rs:466`).
- **Trailer Validation** (`lib.rs:345-525`):
  - `validate_trailers` (`lib.rs:345`) and `validate_trailers_with_allowlist` (`lib.rs:350`) reject RFC 9110 §6.5.1 forbidden trailer names and underscore names by default.
  - `TrailerAllowlist<'a>` (`lib.rs:371`): Wraps `marbhttp_header_secure::TrailerAllowlist`.
  - `SecureAllowlistConfig<'a>` (`lib.rs:459`, `validate_trailers` at `lib.rs:521`): Binds a `TrailerAllowlist` into `chunked_encoder` / `body_encoder`.
- **Hardened NDJSON (`SecureNdjsonConfig`, `lib.rs:1204`)**:
  - Conservative record count, record byte size, stream caps, strict UTF-8, and trailing-LF enforcement wrapping `marbhttp-body::ndjson` (including `IoSliceBatch`-backed vectored `SecureNdjsonWriter`).
- **Decompression Bomb Protection (`SecureDecompressionConfig`, `lib.rs:1262-1361`)**:
  - Wraps `marbhttp_body::codec::{DecompressionConfig, AllowedEncodings, BoundedDecoder, CodecChain}` with conservative fail-closed defaults (output byte cap, expansion ratio, Zstd/Brotli window caps, Gzip header cap, encoding depth, and `std::io` guarded reader factories such as `gzip_reader` at `lib.rs:1335`).
- **Hardened Streaming `Content-Encoding` Transcoding (`lib.rs:1362-1493`)**:
  - `SecureTranscodeConfig` (`lib.rs:1363`): Combines `decompression: SecureDecompressionConfig` with `policy: TranscodePolicy`:
    - `negotiate` (`lib.rs:1376`): Rejects non-identity origin encodings not permitted by `self.decompression.allowed_encodings` with `CodecError::UnsupportedEncoding`.
    - `transcoder_for_plan` (`lib.rs:1393`, `alloc`): Builds a `SecureContentTranscoder`.
    - `body_for_plan` (`lib.rs:1438`, `alloc`): Zero-copy `TranscodeBody::pass_through` when `plan.is_pass_through()`, or guarded `TranscodeBody::with_codec`.
  - `SecureContentTranscoder` (`lib.rs:1453`, `from_plan_with_levels` at `lib.rs:1459`, `alloc`): Implements `StreamCodec` over bomb-guarded decode/transcode pipelines.

### 2. `src/multipart.rs` (`marbhttp-body-secure/src/multipart.rs:1-278`) — Hardened Multipart Decoding & Encoding
- **`SecureMultipartConfig`** (`multipart.rs:27`): Fail-closed limits plugged into `SecureMultipartDecoder`.
- **`SecureMultipartEncodePolicy`** (`multipart.rs:105`) & **`SecureMultipartEncoder`** (`multipart.rs:195`, `MultipartBodyBuilder` alias at `multipart.rs:272`): Enforces header/part/body bounds, CRLF-injection checks, and CSPRNG boundaries (`from_random_bytes`, `with_random_boundary`), delegating vectored `IoSlice` writes to `marbhttp-body::multipart`.

### 3. `src/form.rs` (`marbhttp-body-secure/src/form.rs:1-93`) — Hardened URL-Encoded Forms
- **`SecureFormConfig`** (`form.rs:22`) & **`SecureFormDecoder`** (`form.rs:65`): Fail-closed field count, key/value byte length, strict `%XX`, NUL rejection, UTF-8 validation, and `SecureFormEncoder` / `SecureFormReader` / `SecureFormWriter`.

### 4. `src/sse.rs` (`marbhttp-body-secure/src/sse.rs:1-116`) — Hardened Server-Sent Events
- **`SecureSseConfig`** (`sse.rs:22`) & **`SecureSseEncodePolicy`** (`sse.rs:57`): Bounds line/event/field/stream sizes and rejects embedded CR/LF/NUL injection in outbound SSE `event:` / `id:` fields across `SecureSseDecoder`, `SecureSseEncoder`, `SecureSseReader`, `SecureBodySse`, `SecureSseBody`, and `IoSliceBatch`-backed vectored `SecureSseWriter`.

### 5. `src/timeout.rs` (`marbhttp-body-secure/src/timeout.rs:1-434`) — Slow-Body DoS Protection
- **Clock Abstraction**: `BodyClock` (`timeout.rs:28`, `no_std`) and `StdMonotonicClock` (`timeout.rs:40`, `std`).
- **State Machine & Wrappers**: `BodyTimeoutGuard` (`timeout.rs:112`, inline `u64` throughput fast path + permanent error latching), `TimeoutBody<B, C>` (`timeout.rs:271`), `TimeoutReader<R, C>` (`timeout.rs:342`, `std`), and `SecureTimeoutConfig` (`timeout.rs:379`).

### 6. `src/digest.rs` (`marbhttp-body-secure/src/digest.rs:1-320`) — Constant-Time RFC 9530 Digest Verification
- **`constant_time_eq`** (`digest.rs:38`): Delegates constant-time comparison to `marbhttp_header_secure::sig_crypto::ct_eq`.
- **`DigestVerifier`** (`digest.rs:61`), **`VerifyDigestBody<B>`** (`digest.rs:177`), & **`VerifyDigestReader<R>`** (`digest.rs:245`, `std`): Streams bytes and verifies all expected digests on EOF before returning completion, failing closed on any mismatch or truncated digest header.

---

## Bloat & Duplication Audit
- **Lean wrapper design (`HEAD` `640119ef`)**: `2,734` LOC across `6` modules with zero framing, compression, multipart, form, SSE, NDJSON, or transcoding state-machine duplication from `marbhttp-body`.
- **Shared test helpers**: `tests/common/clock.rs` and `tests/mp_common/mod.rs` serve all `10` `tests/cases/*.rs` modules under the single `tests/integration.rs` harness.
- **Safety & provenance**: Enforces `#![forbid(unsafe_code)]`, `#![deny(missing_docs)]`, `0` pointer-to-integer casts, and warning-free `rustdoc` across `--no-default-features`, `alloc`, and `std`.
