# `marbhttp-body-secure` — Technical Reference

`marbhttp-body-secure` provides fail-closed, DoS-hardened HTTP/1.1 body decoders, encoders, decompression-bomb guards, hardened `Content-Encoding` transcoders, slow-body timeout guards, and constant-time RFC 9530 digest verifiers layered directly over `marbhttp-body` and `marbhttp-header-secure` (`6` source modules, `2,830` LOC at `HEAD` `72b1327a`).

- **Crate root**: `marbhttp-body-secure/src/lib.rs`
- **Safety & Attributes**: `#![cfg_attr(not(feature = "std"), no_std)]`, `#![forbid(unsafe_code)]`, `#![deny(missing_docs)]`
- **Dependencies**: `marbhttp-body` (`default-features = false`), `marbhttp-header-secure` (`default-features = false`). Zero external runtime dependencies.
- **Features (`marbhttp-body-secure/Cargo.toml`)**: `default = ["std", "deflate", "brotli", "zstd"]`, `alloc = ["marbhttp-body/alloc", "marbhttp-header-secure/alloc"]`, `std = ["alloc", "marbhttp-body/std", "marbhttp-header-secure/std", "deflate", "brotli", "zstd"]`, `deflate = ["alloc", "marbhttp-body/deflate"]`, `brotli = ["alloc", "marbhttp-body/brotli"]`, `zstd = ["alloc", "marbhttp-body/zstd"]`. Single-codec `no_std` builds (`--no-default-features --features deflate|brotli|zstd`) are independently verified in `.githooks/pre-push`.

---

## Part 1: Structure, Module Hierarchy & Threat Model

### Directory & File Tree (`6` source modules, `2,830` LOC at `HEAD` `72b1327a`)

```text
marbhttp-body-secure/
├── Cargo.toml
├── README.md
├── examples/secure_chunked.rs     # Self-contained secure chunked + trailer validation example
├── src/
│   ├── lib.rs       (1,455 lines) # SecureBodyConfig, SecureAllowlistConfig, TrailerAllowlist wrapper,
│   │                              # SecureNdjsonConfig, SecureDecompressionConfig, SecureTranscodeConfig,
│   │                              # SecureContentTranscoder, Secure*Decoder/Encoder/Reader/Writer aliases
│   ├── multipart.rs   (314 lines) # SecureMultipartConfig, SecureMultipartEncodePolicy, random boundary gen
│   ├── form.rs        (100 lines) # SecureFormConfig, SecureFormDecoder/Encoder/Reader/Writer
│   ├── sse.rs         (126 lines) # SecureSseConfig, SecureSseEncodePolicy, SecureSseDecoder/Encoder/Reader/Writer
│   ├── timeout.rs     (485 lines) # BodyClock, StdMonotonicClock, BodyTimeoutGuard (inline u64 fast path), TimeoutBody/Reader
│   └── digest.rs      (350 lines) # constant_time_eq, DigestVerifier, VerifyDigestBody, VerifyDigestReader
└── tests/
    ├── integration.rs             # Consolidated integration test binary
    ├── common/clock.rs            # Deterministic BodyClock test mock
    ├── mp_common/mod.rs           # Shared multipart test fixture helpers
    └── cases/ (10 case modules)   # api_coverage.rs, body_trait.rs, chunked.rs, competitor_parity.rs,
                                   # decompression_policy.rs, digest_verify.rs, multipart.rs,
                                   # secure_transcode.rs, sse_form.rs, streaming_secure.rs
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

### 1. `src/lib.rs` (1,455 lines) — Secure Body Framing, Trailers, NDJSON, Decompression & Transcoding Guards
- **Framing & Decoder Aliases** (`lib.rs:150`):
  - `SecureFraming` (`lib.rs:150`), `SecureTrailerIter<'a>`, `SecureChunkedDecoder`, `SecureInPlaceChunkedDecoder`, `SecureClDecoder`, `SecureCloseDelimitedDecoder`, `SecureBodyDecoder`, `SecureBodyReader<R, const BUF: usize = 4096>`, `SecureBodyWriter<W, P>` (`std`).
  - `CompactSecureChunkedEncoder<'a>`, `CompactSecureBodyEncoder<'a>`, `CompactSecureBodyWriter<'a, W>`: Compact bit-packed outbound policy using `OUTBOUND_MAX_TRAILERS_MASK` (`lib.rs:604`) with `SecureAllowlistEncodePolicy` (`lib.rs:710`).
- **Trailer Validation** (`lib.rs:346–475`):
  - `validate_trailers` (`lib.rs:346`) and `validate_trailers_with_allowlist` (`lib.rs:351`) reject RFC 9110 §6.5.1 forbidden trailer names and underscore names by default.
  - `TrailerAllowlist<'a>` (`lib.rs:373`): Wraps `marbhttp_header_secure::TrailerAllowlist`.
  - `SecureAllowlistConfig<'a>` (`lib.rs:475`): Binds a `TrailerAllowlist` into `chunked_encoder` / `body_encoder`.
- **Hardened NDJSON (`SecureNdjsonConfig`, `lib.rs:1171`)**:
  - Conservative record count, record byte size, stream caps, strict UTF-8, and trailing-LF enforcement wrapping `marbhttp-body::ndjson` (including vectored `SecureNdjsonWriter`).
- **Decompression Bomb Protection (`SecureDecompressionConfig`, `lib.rs:1237–1349`)**:
  - Wraps `marbhttp_body::codec::{DecompressionConfig, AllowedEncodings, BoundedDecoder, CodecChain}` with conservative fail-closed defaults (output byte cap, expansion ratio, Zstd/Brotli window caps, Gzip header cap, encoding depth, and `std::io` guarded reader factories such as `gzip_reader` at `lib.rs:1317`).
- **Hardened Streaming `Content-Encoding` Transcoding (`lib.rs:1350–1455`)**:
  - `SecureTranscodeConfig` (`lib.rs:1350`): Combines `decompression: SecureDecompressionConfig` with `policy: TranscodePolicy`:
    - `negotiate` (`lib.rs:1357`): Rejects non-identity origin encodings not permitted by `self.decompression.allowed_encodings` with `CodecError::UnsupportedEncoding`.
    - `transcoder_for_plan` (`lib.rs:1383`, `alloc`): Builds a `SecureContentTranscoder`.
    - `body_for_plan` (`lib.rs:1393`, `alloc`): Zero-copy `TranscodeBody::pass_through` when `plan.is_pass_through()`, or guarded `TranscodeBody::with_codec`.
  - `SecureContentTranscoder` (`lib.rs:1412`, `alloc`): Implements `StreamCodec` over bomb-guarded decode/transcode pipelines.

### 2. `src/multipart.rs` (314 lines) — Hardened Multipart Decoding & Encoding
- **`SecureMultipartConfig`** (`multipart.rs:27`): Fail-closed limits plugged into `SecureMultipartDecoder`.
- **`SecureMultipartEncodePolicy`** (`multipart.rs:113`) & **`SecureMultipartEncoder`** (`multipart.rs:215`): Enforces header/part/body bounds, CRLF-injection checks, and CSPRNG boundaries (`from_random_bytes`, `with_random_boundary`), delegating vectored `IoSlice` writes to `marbhttp-body::multipart`.

### 3. `src/form.rs` (100 lines) — Hardened URL-Encoded Forms
- **`SecureFormConfig`** (`form.rs:22`) & **`SecureFormDecoder`** (`form.rs:69`): Fail-closed field count, key/value byte length, strict `%XX`, NUL rejection, UTF-8 validation, and `SecureFormEncoder` / `SecureFormReader` / `SecureFormWriter`.

### 4. `src/sse.rs` (126 lines) — Hardened Server-Sent Events
- **`SecureSseConfig`** (`sse.rs:22`) & **`SecureSseEncodePolicy`** (`sse.rs:59`): Bounds line/event/field/stream sizes and rejects embedded CR/LF/NUL injection in outbound SSE `event:` / `id:` fields across `SecureSseDecoder`, `SecureSseEncoder`, `SecureSseReader`, `SecureBodySse`, `SecureSseBody`, and vectored `SecureSseWriter`.

### 5. `src/timeout.rs` (485 lines) — Slow-Body DoS Protection
- **Clock Abstraction**: `BodyClock` (`timeout.rs:28`, `no_std`) and `StdMonotonicClock` (`timeout.rs:41`, `std`).
- **State Machine & Wrappers**: `BodyTimeoutGuard` (`timeout.rs:120`, inline `u64` throughput fast path + permanent error latching), `TimeoutBody<B, C>` (`timeout.rs:291`), `TimeoutReader<R, C>` (`timeout.rs:378`, `std`), and `SecureTimeoutConfig` (`timeout.rs:420`).

### 6. `src/digest.rs` (350 lines) — Constant-Time RFC 9530 Digest Verification
- **`constant_time_eq`** (`digest.rs:38`): Delegates constant-time comparison to `marbhttp_header_secure::sig_crypto::ct_eq`.
- **`DigestVerifier`** (`digest.rs:69`), **`VerifyDigestBody<B>`** (`digest.rs:200`), & **`VerifyDigestReader<R>`** (`digest.rs:273`, `std`): Streams bytes and verifies all expected digests on EOF before returning completion, failing closed on any mismatch or truncated digest header.

---

## Bloat & Duplication Audit
- **Lean wrapper design**: `2,830` LOC across `6` modules with zero framing, compression, multipart, form, SSE, NDJSON, or transcoding state-machine duplication from `marbhttp-body`.
- **Shared test helpers**: `tests/common/clock.rs` and `tests/mp_common/mod.rs` serve all `10` `tests/cases/*.rs` modules under the single `tests/integration.rs` harness.
- **Safety & provenance**: Enforces `#![forbid(unsafe_code)]`, `#![deny(missing_docs)]`, `0` pointer-to-integer casts, and warning-free `rustdoc` across `--no-default-features`, `alloc`, and `std`.
