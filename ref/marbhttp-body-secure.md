# `marbhttp-body-secure` — Technical Reference

`marbhttp-body-secure` provides fail-closed, DoS-hardened HTTP/1.1 body decoders, encoders, decompression-bomb guards, slow-body timeout guards, and constant-time RFC 9530 digest verifiers layered directly over `marbhttp-body` and `marbhttp-header-secure`.

- **Crate root**: `marbhttp-body-secure/src/lib.rs`
- **Safety & Attributes**: `#![cfg_attr(not(feature = "std"), no_std)]`, `#![forbid(unsafe_code)]`, `#![deny(missing_docs)]`
- **Dependencies**: `marbhttp-body` (`default-features = false`), `marbhttp-header-secure` (`default-features = false`). Zero external runtime dependencies.
- **Features**: `default = ["std"]`, `alloc`, `std`.

---

## Part 1: Structure, Module Hierarchy & Threat Model

### Directory & File Tree

```text
marbhttp-body-secure/
├── Cargo.toml
├── src/
│   ├── lib.rs       (1,154 lines) # SecureBodyConfig, SecureAllowlistConfig, TrailerAllowlist wrapper,
│   │                              # SecureDecompressionConfig, Secure*Decoder/Encoder/Reader/Writer aliases
│   ├── multipart.rs   (367 lines) # SecureMultipartConfig, SecureMultipartEncodePolicy, random boundary gen
│   ├── form.rs        (110 lines) # SecureFormConfig, SecureFormDecoder/Encoder/Reader/Writer
│   ├── sse.rs         (160 lines) # SecureSseConfig, SecureSseEncodePolicy, SecureSseDecoder/Encoder/Reader/Writer
│   ├── timeout.rs     (577 lines) # BodyClock, StdMonotonicClock, BodyTimeoutGuard, TimeoutBody, TimeoutReader
│   └── digest.rs      (409 lines) # constant_time_eq, DigestVerifier, VerifyDigestBody, VerifyDigestReader
└── tests/ (7 integration test files + common/ + mp_common/)
```

### Threat Model & Mitigations

| Attack Class | Mitigation in `marbhttp-body-secure` | Module |
|---|---|---|
| **Decompression bombs** (zip/gzip/brotli/zstd 1000:1 expansion, huge windows, nested encodings) | `SecureDecompressionConfig` enforces max output bytes, max expansion ratio, max Zstd/Brotli window size, max Gzip header bytes, max encoding chain depth, and allowed encodings allowlist | `lib.rs` (+ `marbhttp-body::codec`) |
| **Chunked / Trailer smuggling** (bare LF, huge chunk extensions, forbidden framing/auth trailers, underscore headers) | `SecureChunkedDecoder`, `SecureInPlaceChunkedDecoder`, `validate_trailers`, `validate_trailers_with_allowlist`, `TrailerAllowlist` (blocks RFC 9110 §6.5.1 forbidden trailers & `_` names) | `lib.rs` |
| **Slowloris / Slow-body DoS** (trickling 1 byte/sec to pin connections) | `BodyTimeoutGuard`, `SecureTimeoutConfig`, `TimeoutBody`, `TimeoutReader` enforce total body deadline, idle read timeout, and minimum byte-rate threshold | `timeout.rs` |
| **Multipart DoS & boundary spoofing** (unbounded parts/headers/epilogue, predictable boundaries, CRLF injection) | `SecureMultipartConfig`, `SecureMultipartEncodePolicy`, `SecureMultipartEncoder::with_random_boundary` / `from_random_bytes` | `multipart.rs` |
| **Form / SSE memory exhaustion & injection** (huge keys/values/events, CR/LF injection in SSE fields) | `SecureFormConfig`, `SecureSseConfig`, `SecureSseEncodePolicy` | `form.rs`, `sse.rs` |
| **Payload tampering / timing side-channels** | `DigestVerifier`, `VerifyDigestBody`, `VerifyDigestReader` using pure-safe `constant_time_eq` | `digest.rs` |

---

## Part 2: Module-by-Module Deep Reference

### 1. `src/lib.rs` (1,154 lines) — Secure Body Framing, Trailers & Decompression Guards
- **Framing & Decoder Aliases** (`lib.rs:122–147`):
  - `SecureFraming`, `SecureTrailerIter<'a>`
  - `SecureChunkedDecoder`, `SecureInPlaceChunkedDecoder`, `SecureClDecoder`, `SecureCloseDelimitedDecoder`, `SecureBodyDecoder`
  - `SecureBodyReader<R, const BUF: usize = 4096>`, `SecureBodyWriter<W, P>` (`std`)
  - `CompactSecureChunkedEncoder<'a>`, `CompactSecureBodyEncoder<'a>`, `CompactSecureBodyWriter<'a, W>` (compact bit-packed outbound policy using `OUTBOUND_MAX_TRAILERS_MASK`, `OUTBOUND_FLAG_STRICT_US`, `OUTBOUND_FLAG_HAS_ALLOWLIST` at `lib.rs:574–576`).
- **Trailer Validation** (`lib.rs:330–474`):
  - `validate_trailers`, `validate_trailers_with_allowlist`.
  - `TrailerAllowlist<'a>` (`lib.rs:357`): Wraps `marbhttp_header_secure::TrailerAllowlist` (`empty`, `with_known`, `from_slice`, `try_from_slice`, `from_trailer_header`, `extend_from_trailer_header`, `contains`, `is_overflowed`, `ALLOWLIST_INLINE_MAX`).
  - `SecureAllowlistConfig<'a>` (`lib.rs:459`): Binds a `TrailerAllowlist` into `chunked_encoder` / `body_encoder`.
- **Decompression Bomb Protection (`SecureDecompressionConfig`, `lib.rs:1001+`)**:
  - Wraps `marbhttp_body::codec::{DecompressionConfig, AllowedEncodings, BoundedDecoder, CodecChain}` with conservative fail-closed defaults:
    - Bounded output byte limit and expansion ratio (prevents 42.zip-style amplification).
    - Bounded `max_zstd_window_bytes` and `max_brotli_window_bytes` (prevents multi-GiB window allocation).
    - Bounded `max_gzip_header_bytes` (prevents unbounded RFC 1952 `FEXTRA`/`FNAME`/`FCOMMENT` header streams).
    - Bounded `max_encoding_depth` (prevents nested `gzip, gzip, gzip, ...` chains).
    - Explicit `AllowedEncodings` bitmask.

### 2. `src/multipart.rs` (367 lines) — Hardened Multipart Decoding & Encoding
- **`SecureMultipartConfig`** (`multipart.rs:27`): Fail-closed limits (`with_limits`, `with_strict_no_underscores`, `with_max_header_name`) plugged into `SecureMultipartDecoder`.
- **`SecureMultipartEncodePolicy`** (`multipart.rs:113`, `CHARGE_SYNTHETIC_HEADERS`): Enforces header/part/body bounds and CRLF-injection checks on outbound multipart streams.
- **`SecureMultipartEncoder`** (`multipart.rs:215`): Supports deterministic or CSPRNG boundaries (`from_random_bytes`, `try_from_random_bytes`, `with_random_boundary`, `try_with_random_boundary`), wire-length precomputation (`form_data_wire_len`, `byteranges_wire_len`), and `std::io` conversion (`into_writer`).
- **Adapters**: `SecureMultipartReader`, `SecureMultipartField`, `SecureMultipartWriter`, `SecureMultipartPartWriter`, `MultipartBody`, `SecureMultipartBodyBuilder`, `SecureBodyMultipart`, `SecureBodyMultipartField`.

### 3. `src/form.rs` (110 lines) — Hardened URL-Encoded Forms
- **`SecureFormConfig`** (`form.rs:22`): Fail-closed field count, key/value byte length, and total body limits (`new`, `with_limits`).
- **Types**: `SecureFormDecoder`, `SecureFormEncoder` (`into_inner`, `into_writer`), `SecureFormReader<R, const BUF: usize = 4096>`, `SecureFormWriter<W>`.

### 4. `src/sse.rs` (160 lines) — Hardened Server-Sent Events
- **`SecureSseConfig`** (`sse.rs:22`): Bounds line length, event byte size, field count, and total stream bytes (`new`, `with_limits`).
- **`SecureSseEncodePolicy`** (`sse.rs:53`) & **`SecureSseEncoder`** (`sse.rs:84`): Rejects embedded CR/LF/NUL injection in SSE `event:` / `id:` fields.
- **Types**: `SecureSseDecoder`, `SecureSseEventDecoder`, `SecureSseReader`, `SecureBodySse`, `SecureSseBody`, `SecureSseWriter`.

### 5. `src/timeout.rs` (577 lines) — Slow-Body DoS Protection
- **Clock Abstraction (`no_std` compatible)**:
  - `BodyClock` trait (`timeout.rs:30`) returning monotonic elapsed timestamps.
  - `StdMonotonicClock` (`timeout.rs:45`, `std`): Backed by `std::time::Instant`.
- **State Machine**:
  - `BodyTimeoutGuard` (`timeout.rs:140`, `UNINIT_SUBSEC` sentinel): Tracks total elapsed time, per-read idle duration, and rolling minimum throughput (`check`, `record_progress`, `bytes_received`, `latched_error`, `reset`). Latches timeout errors permanently once triggered.
  - `SecureTimeoutConfig` (`timeout.rs:516`): Factory (`guard`, `wrap_body`, `wrap_body_std`, `wrap_reader`).
- **Wrappers**: `TimeoutBody<B, C>` (`TimeoutBodyError<E>`) and `TimeoutReader<R, C = StdMonotonicClock>`.

### 6. `src/digest.rs` (409 lines) — Constant-Time RFC 9530 Digest Verification
- **`constant_time_eq(a: &[u8], b: &[u8]) -> bool`** (`digest.rs:61`): Pure-safe bitwise XOR accumulator preventing timing side-channels when comparing SHA-256 / SHA-512 digests.
- **`DigestVerifier`** (`digest.rs:101`): Constructed via `from_content_digest`, `from_repr_digest`, or `from_entries`; streams bytes through `update` and validates all expected digests on `verify` (`DigestVerifyError`).
- **Streaming Wrappers**: `VerifyDigestBody<B>` (`VerifyDigestBodyError<E>`) and `VerifyDigestReader<R>` (`std`) verify integrity automatically on EOF before returning completion.
