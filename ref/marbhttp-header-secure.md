# `marbhttp-header-secure` — Technical Reference

`marbhttp-header-secure` is the zero-dependency, `#![forbid(unsafe_code)]`, `#![no_std]`-capable security, header storage, HTTP caching, content negotiation, connection-pool, scheduling, cryptographic, OHTTP, MASQUE IP/ICMP, Proxy-Status, and RFC wire-codec foundation shared by all other crates in `mustafa-phd/mh` (**52** source modules, **53,750** LOC at `HEAD` `72b1327a`).

- **Crate root**: `marbhttp-header-secure/src/lib.rs`
- **Safety & Attributes**: `#![cfg_attr(not(feature = "std"), no_std)]`, `#![forbid(unsafe_code)]`, `#![deny(missing_docs)]`
- **Dependencies**: **Zero** external runtime dependencies.
- **Features**: `default = ["std"]`, `alloc`, `std` (`["alloc"]`).
- **Provenance**: `0` pointer-to-integer casts across the entire crate and workspace (`verify_guardrails.sh --strict-provenance-zero` = `0`).

Because the crate spans **52 modules**, detailed file-by-file symbol and line-level documentation is split into two companion documents:
- **[`ref/marbhttp-header-secure-core.md`](./marbhttp-header-secure-core.md)** — **14 Core Modules**: RFC 9110/9112 anti-smuggling & framing validation (`validate.rs`, `types.rs` with strict fail-closed defaults, `lib.rs`), O(1) header dispatch (`known_header.rs`), `HeaderMap` + `KeyValTable<V>`/`FieldBlock` (`header_map.rs` with `_is_h2_h3_connection_clean`, `arena.rs` compacted to `1,816` LOC), `RequestHead`/`ResponseHead` (`head.rs`), `Extensions` (`extensions.rs`), `ByteSink`/`StageSink`/`StackSpillBuf`/`OffsetVecSink` (`sink.rs`), `TypedHeader` (`typed.rs`), RFC 3986 `uri.rs`, injection-safe + `IoSlice`-vectored `http1_encode.rs`, `trailer_allowlist.rs`, and `range.rs`.
- **[`ref/marbhttp-header-secure-ext.md`](./marbhttp-header-secure-ext.md)** — **38 Security, Caching, Negotiation, Extension, Pool, Crypto, OHTTP, MASQUE, Proxy-Status, WebTransport & Shared Wire-Codec Modules**: `cache.rs`, `cond.rs`, `media.rs`, `auth.rs` (with `ZeroizeBuf`), `cookie.rs`, `cors.rs`, `csp.rs`, `browser_sec.rs`, `hsts.rs`, `redirect.rs`, `http_sig.rs` (RFC 9421), `sig_crypto.rs` (pure-Rust SHA-256/512, HMAC-SHA256/512 & hardened RFC 8032 Ed25519), `digest.rs` (RFC 9530 + `Unencoded-Digest`), `forwarded.rs` (RFC 7239 + CIDR), `client_cert.rs` (RFC 9440), `transcode.rs` (RFC 9110/9111), `proxy_status.rs` (RFC 9209 `Proxy-Status`), `masque_ip.rs` (RFC 9484 IP/ICMP), `ohttp.rs` (RFC 9458 Oblivious HTTP), `trace_context.rs`, `baggage.rs`, `server_timing.rs`, `cdn_cache.rs` (RFC 9213/9211 + `No-Vary-Search`), `altsvc.rs` (RFC 7838), `link.rs` (RFC 8288), `content_disposition.rs` (RFC 6266/8187), `compression_dict.rs` (RFC 9842), `early_data.rs` (RFC 8470), `pool.rs` (sans-IO `ConnectionPool<T>` & `MuxConnectionPool<T>` with bounded RFC 8336/9412 ORIGIN coalescing), `priority.rs` (RFC 9218 + RFC 9651 `sfv`), `websocket.rs` (RFC 6455), `webtransport.rs` (shared WebTransport Extended CONNECT, subprotocol negotiation, flow-control state, capsules & Origin validation), `origin.rs` (RFC 8336/9412), `binary_http.rs`, `proto_shared.rs` (shared H2/H3 `SlabPriorityScheduler<K>`, `Lru4SectionArena`, `ValWireTable`, `TemplateSet`, `CursorBuf`, `SeededDirectDir`, `HeaderMap` stack helpers), `codec.rs` (`prefixed_int`/`varint`/`capsule`), `base64.rs`, and `huffman.rs`.

---

## Part 1: Architecture & Cross-Crate Communication

### Shared Primitives Exported to Downstream Crates

```text
marbhttp-header-secure (0 external deps, #![forbid(unsafe_code)], core-only or +alloc/+std)
  ├── Span, Header, HeadMeta, SecureConfig, SecureError, FramingState, FusedScan, _swar,
  │   cache, cond, media, range, uri, content_disposition
  │     └──► marbhttp-header (SIMD fused secure parsing & validation; unsafe isolated to simd/)
  ├── ByteSink, SliceSink, BoundedVecSink, StageSink, DynSinkRef, write_atomic,
  │   TrailerAllowlist, KnownHeader, sig_crypto::{Sha256, Sha512}, transcode::AcceptEncoding
  │     └──► marbhttp-body & marbhttp-body-secure (zero-alloc encoding, digests, zero-cost AcceptEncoding & trailer allowlists)
  ├── binary_http, huffman, codec::{prefixed_int, varint, capsule}, origin, priority::ExtensiblePriority,
  │   early_data, base64, webtransport, proxy_status, masque_ip, ohttp, pool,
  │   proto_shared::{SlabPriorityScheduler, SchedState, UrgencyBuckets, CursorBuf, SeededDirectDir,
  │                  BlockedQueue, Lru4SectionArena, ValWireTable, TemplateSet, with_header_map_stack},
  │   arena::{FieldBlock, KeyValTable}, HeaderMap (_is_h2_h3_connection_clean), RequestHead, ResponseHead, Extensions
  │     └──► marbhttp-h2 (RFC 9113/7541/8441/8470/9209/9218/9297 + TokioH2ClientPool)
  │     └──► marbhttp-h3 (RFC 9114/9204/9209/9220/9297/9298/9368/9484/8470 + QuinnH3ClientPool)
  └── All 38 typed security/caching/extension/pool/crypto/OHTTP/MASQUE/Proxy-Status/WebTransport codecs
        └──► Re-exported by marbhttp-header and exercised by bench/ (httpbin_mh, rfc_conformance, sec_diff)
```

### Complete 52-Module Inventory (`marbhttp-header-secure/src/`, `HEAD` `72b1327a`)

| Group | Modules (exact `HEAD` `72b1327a` LOC) | Companion Reference |
|---|---|---|
| **Core Framing, Validation & Dispatch (4)** | `lib.rs` (2,365), `types.rs` (336), `validate.rs` (1,493), `known_header.rs` (424) | [`marbhttp-header-secure-core.md`](./marbhttp-header-secure-core.md) |
| **Core Storage, Sinks, URI & Encoding (10)** | `arena.rs` (1,816), `header_map.rs` (2,269), `head.rs` (603), `extensions.rs` (420), `sink.rs` (828), `typed.rs` (469), `uri.rs` (3,216), `http1_encode.rs` (747), `trailer_allowlist.rs` (387), `range.rs` (652) | [`marbhttp-header-secure-core.md`](./marbhttp-header-secure-core.md) |
| **Caching, Conditionals & Media Negotiation (3)** | `cache.rs` (2,159), `cond.rs` (696), `media.rs` (2,194) | [`marbhttp-header-secure-ext.md`](./marbhttp-header-secure-ext.md) |
| **Auth, Cookies & Browser Security (7)** | `auth.rs` (964), `cookie.rs` (2,699), `cors.rs` (1,640), `csp.rs` (772), `browser_sec.rs` (753), `hsts.rs` (227), `redirect.rs` (395) | [`marbhttp-header-secure-ext.md`](./marbhttp-header-secure-ext.md) |
| **Integrity, Signatures, Crypto, Proxies, OHTTP & Transcode (9)** | `http_sig.rs` (1,232), `sig_crypto.rs` (1,208), `digest.rs` (418), `forwarded.rs` (1,132), `client_cert.rs` (251), `transcode.rs` (951), `proxy_status.rs` (772), `masque_ip.rs` (797), `ohttp.rs` (551) | [`marbhttp-header-secure-ext.md`](./marbhttp-header-secure-ext.md) |
| **Observability, Caching, Dicts, 0-RTT & Pool (10)** | `trace_context.rs` (390), `baggage.rs` (366), `server_timing.rs` (528), `cdn_cache.rs` (1,110), `altsvc.rs` (938), `link.rs` (423), `content_disposition.rs` (657), `compression_dict.rs` (1,033), `early_data.rs` (299), `pool.rs` (2,059) | [`marbhttp-header-secure-ext.md`](./marbhttp-header-secure-ext.md) |
| **Priorities, Upgrades, WebTransport & Origins (4)** | `priority.rs` (1,799), `websocket.rs` (888), `webtransport.rs` (591), `origin.rs` (140) | [`marbhttp-header-secure-ext.md`](./marbhttp-header-secure-ext.md) |
| **Binary HTTP & Shared H2/H3 Wire Primitives (5)** | `binary_http.rs` (2,155), `proto_shared.rs` (2,068), `codec.rs` (1,016), `base64.rs` (445), `huffman.rs` (1,009) | [`marbhttp-header-secure-ext.md`](./marbhttp-header-secure-ext.md) |

---

## Part 2: Architectural Consolidations & Hardening (Wave 122-B)

### 1. Shared H2/H3 Protocol Primitives (`src/proto_shared.rs`, 2,068 LOC) & `arena.rs` Cleanup (`1,816` LOC)
- **Location**: `marbhttp-header-secure/src/proto_shared.rs` (`alloc`).
- **Role**: Extracted `SlabPriorityScheduler<K>` (`proto_shared.rs:146`), `SchedState` (`proto_shared.rs:124`), and `UrgencyBuckets<K>` (`proto_shared.rs:25`) out of `arena.rs` (reducing `arena.rs` from `2,701`L to `1,816`L), and unified shared H2/H3 state/cache structures: `CursorBuf` (`proto_shared.rs:458`), `SeededDirectDir` (`proto_shared.rs:602`), `BlockedQueue<T>` (`proto_shared.rs:726`), `InactiveLruTable<T>` (`proto_shared.rs:817`), `Lru4SectionArena` (`proto_shared.rs:1005`), `swar_match_u16x4` / `swar_set_u16x4` (`proto_shared.rs:1173–1181`), `ValWireTable` (`proto_shared.rs:1698`), `EncSecSlot` (`proto_shared.rs:1413`), `TemplateSet<T>` (`proto_shared.rs:1882`), and zero-copy `HeaderMap` stack iteration (`for_each_header_map_entry` at `proto_shared.rs:1991`, `with_header_map_stack` at `proto_shared.rs:2025`).
- **Zero-Copy `HeaderMap` Integration**: `HeaderMap::_is_h2_h3_connection_clean` (`header_map.rs:931`) provides an O(1) bitmask fast-check guaranteeing absence of HTTP/1.1 connection-specific headers (`connection`, `transfer-encoding`, `upgrade`, `te`, `keep-alive`, `proxy-connection`) during H2/H3 encoding.

### 2. Extracted RFC 9209 `Proxy-Status`, RFC 9484 `masque_ip`, & RFC 9458 `ohttp`
- **`src/proxy_status.rs` (`772` LOC)**: Canonical RFC 9209 `Proxy-Status` SFV codec (`PROXY_STATUS_HEADER` at `proxy_status.rs:35`, `ProxyStatusError` at `proxy_status.rs:48`, `ProxyId` at `proxy_status.rs:171`, `ProxyStatusEntry` at `proxy_status.rs:192`, `encode_proxy_status` at `proxy_status.rs:411`, `parse_proxy_status` at `proxy_status.rs:762`) with explicit DoS caps (`MAX_PROXY_STATUS_ENTRIES = 64`, `MAX_PROXY_STATUS_HEADER_LEN = 8192`, `MAX_PROXY_STATUS_PARAMS = 16`, `MAX_PROXY_STATUS_PARAM_LEN = 1024`), reused by HTTP/1.1, HTTP/2, and `marbhttp-h3/src/masque.rs:380–410`.
- **`src/masque_ip.rs` (`797` LOC)**: Canonical RFC 9484 `CONNECT-IP` IP packet & ICMPv4/ICMPv6 validation/construction (`AssignedAddress` at `masque_ip.rs:24`, `IpAddressRange` at `masque_ip.rs:35`, `IpPacketInfo` at `masque_ip.rs:99`, `ipv4_checksum` at `masque_ip.rs:172`, `icmpv6_checksum` at `masque_ip.rs:183`, `build_icmpv4_error` at `masque_ip.rs:290`, `build_icmpv6_error` at `masque_ip.rs:321`, `validate_ip_packet` at `masque_ip.rs:404`, `decrement_ip_ttl` at `masque_ip.rs:410`), re-exported by `marbhttp-h3/src/masque.rs:117`.
- **`src/ohttp.rs` (`551` LOC)**: Pure-safe `no_std` RFC 9458 Oblivious HTTP (OHTTP) wire codec (`MEDIA_TYPE_OHTTP_REQ`/`RES`/`KEYS` at `ohttp.rs:36–40`, `HpkeKemId`/`HpkeKdfId`/`HpkeAeadId` at `ohttp.rs:106–189`, `OhttpKeyConfig` + `parse_key_config`/`encode_key_config`/`parse_key_configs`/`encode_key_configs` at `ohttp.rs:293–428`, `OhttpEncapsulatedRequest`/`OhttpEncapsulatedResponse` + `encode_request_info` at `ohttp.rs:434–549`).

### 3. Shared WebTransport Module (`src/webtransport.rs`, 591 LOC)
- **Location**: `marbhttp-header-secure/src/webtransport.rs`.
- **Role**: Consolidates WebTransport over HTTP/2 and HTTP/3 protocol helpers and flow-control state (`PROTOCOL_WEBTRANSPORT` at `webtransport.rs:30`, 14 capsule type IDs, `encode_wt_available_protocols` at `webtransport.rs:111`, `origins_match_tuple` at `webtransport.rs:219`, `WebTransportStreamDir`/`WebTransportSessionState` at `webtransport.rs:337–346`, `WtFlowControlState` at `webtransport.rs:418`), reused directly by `marbhttp-h2/src/webtransport.rs` and `marbhttp-h3/src/{webtransport.rs, conn_state.rs}`.

### 4. Connection Pool & Bounded RFC 8336 / 9412 ORIGIN Coalescing (`src/pool.rs`, 2,059 LOC)
- **Location**: `marbhttp-header-secure/src/pool.rs`.
- **Role**: Sans-IO per-origin `ConnectionPool<T>` (`pool.rs:700`) plus multiplexed HTTP/2 & HTTP/3 connection pooling (backing `TokioH2ClientPool` in `marbhttp-h2/src/tokio_async.rs:617` and `QuinnH3ClientPool` in `marbhttp-h3/src/quinn_async.rs:2985`).
- **Hardening**: Bounds RFC 8336 / RFC 9412 `ORIGIN`-frame connection coalescing maps via `PoolConfig::max_coalesced_origins_per_conn` (`pool.rs:296`, default `64`) and `PoolConfig::max_total_coalesced_origins` (`pool.rs:298`, default `1,024`).

### 5. HTTP/1.1 Vectored Head + Body Encoding (`src/http1_encode.rs:588–746`) & Shared Crypto
- **`http1_encode.rs` (`747` LOC)**: `write_vectored_head_and_body` (`http1_encode.rs:588`), `write_http1_request_vectored` (`http1_encode.rs:691`), `write_http1_response_vectored` (`http1_encode.rs:704`) emit validated heads + `&[IoSlice<'_>]` body buffers via `Write::write_vectored`.
- **Pure-Rust `sig_crypto.rs` (`1,208` LOC)**: Constant-time `ct_eq` (`sig_crypto.rs:26`), streaming `Sha256`/`Sha512` (with SHA-2 buffer zeroization), `hmac_sha256`/`hmac_sha512`, and hardened RFC 8032 Ed25519 (`ed25519_verify` at `sig_crypto.rs:1185`).

---

## Part 3: Safety, Provenance & Hygiene Audit

### Guardrails & Invariants
| Check | Status at `HEAD` (`72b1327a`) | Mechanism |
|---|---|---|
| `unsafe` blocks in `marbhttp-header-secure/src/` | **`0`** (`#![forbid(unsafe_code)]`) | Compiler-enforced crate attribute (`marbhttp-header-secure/src/lib.rs`) |
| Pointer-to-integer casts in `marbhttp-header-secure/src/` | **`0`** | `scripts/verify_guardrails.sh --strict-provenance-zero` |
| External runtime dependencies | **`0`** | `marbhttp-header-secure/Cargo.toml` |
| Public modules with runnable doctests | **100%** | `cargo test --doc -p marbhttp-header-secure` |
| Rustdoc warnings (`-D warnings`) | **`0`** | `RUSTDOCFLAGS="-D warnings" cargo doc --no-deps -p marbhttp-header-secure` |
| Examples & integration test suite | `examples/validate_request.rs` + **20** case modules + **4** `tests/common/*` helpers under `tests/integration.rs` + `tests/wave122b_tests.rs` | `cargo test -p marbhttp-header-secure` |

### Feature Matrix (`marbhttp-header-secure/Cargo.toml`)
| Feature | Enables | Target Environment |
|---|---|---|
| `--no-default-features` | Core-only (`#![no_std]`), zero allocation, all parsers/validators, `ByteSink`/`SliceSink`/`StageSink`, `KnownHeader`, `cache::CachePolicyMeta`, `cond`, `media`, `sig_crypto`, `ohttp`, `masque_ip`, `proxy_status`, `huffman`, `base64`, `codec`, `webtransport` | Embedded / kernel / bare-metal / Wasm |
| `alloc` | `HeaderMap`, `FieldBlock`, `KeyValTable<V>`, `proto_shared` (`SlabPriorityScheduler<K>`, `Lru4SectionArena`, `ValWireTable`), `RequestHead`/`ResponseHead`, `Extensions`, `BoundedVecSink`/`OffsetVecSink`, `ConnectionPool<T>`, `CookieJar`, `cache::CachePolicy`, `binary_http` owned encoders | `no_std` + allocator environments |
| `std` (default) | `alloc` + `std::error::Error` impls, `std::io::Write` sink adapters, `http1_encode` `IoSlice` vectored writers, `SystemTime` helpers | Standard servers, proxies, and clients |

### Key Cross-Crate Entry Points & Line Anchors (`HEAD` `72b1327a`)
| File | Key Symbols & Anchors | Purpose |
|---|---|---|
| `marbhttp-header-secure/src/lib.rs` | `_swar` (`lib.rs:328`), `INTMAP_SEED` (`lib.rs:345`), `SEC_LEN_MASK_REQ` (`lib.rs:611`), `CHAR_FLAGS_CONST` (`lib.rs:862`), `TE_TOKEN_CHARS` (`lib.rs:1204`) | Public API facade, SWAR helpers & shared `.rodata` LUTs |
| `marbhttp-header-secure/src/types.rs` | `SecureConfig` (`types.rs:6`), `HeadMeta` (`types.rs:32`), `Span` (`types.rs:59`), `ResponseFraming` (`types.rs:97`), `ConnectionSignals` (`types.rs:104`), `max_leading_empty_lines = 0` (`types.rs:307`) | Fail-closed framing defaults & error taxonomy |
| `marbhttp-header-secure/src/validate.rs` | `FusedScan` (`validate.rs:13`), `FramingState` (`validate.rs:91`), `validate_response_headers` (`validate.rs:1248`), `validate_request_headers_strict` (`validate.rs:1265`) | RFC 9110/9112 anti-smuggling validator |
| `marbhttp-header-secure/src/arena.rs` | `FieldBlock` (`arena.rs:48`), `KeyValTable<V>` (`arena.rs:942`) | Compact inline-or-heap byte arena & unified keyed hash table (`1,816` LOC) |
| `marbhttp-header-secure/src/header_map.rs` | `HeaderKey` (`header_map.rs:34`), `HeaderMap` (`header_map.rs:198`), `_is_h2_h3_connection_clean` (`header_map.rs:931`) | Keyed `HeaderMap` with O(1) H2/H3 connection-header cleanliness check |
| `marbhttp-header-secure/src/proto_shared.rs` | `UrgencyBuckets` (`proto_shared.rs:25`), `SchedState` (`proto_shared.rs:124`), `SlabPriorityScheduler<K>` (`proto_shared.rs:146`), `Lru4SectionArena` (`proto_shared.rs:1005`), `ValWireTable` (`proto_shared.rs:1698`), `with_header_map_stack` (`proto_shared.rs:2025`) | Shared H2/H3 RFC 9218 scheduler, 4-way LRU/wire caches & zero-copy `HeaderMap` helpers |
| `marbhttp-header-secure/src/proxy_status.rs` | `PROXY_STATUS_HEADER` (`proxy_status.rs:35`), `ProxyStatusEntry` (`proxy_status.rs:192`), `encode_proxy_status` (`proxy_status.rs:411`), `parse_proxy_status` (`proxy_status.rs:762`) | RFC 9209 `Proxy-Status` header codec with DoS caps |
| `marbhttp-header-secure/src/masque_ip.rs` | `AssignedAddress` (`masque_ip.rs:24`), `IpAddressRange` (`masque_ip.rs:35`), `build_icmpv4_error` (`masque_ip.rs:290`), `validate_ip_packet` (`masque_ip.rs:404`) | RFC 9484 `CONNECT-IP` IP/ICMP validation & error builder |
| `marbhttp-header-secure/src/ohttp.rs` | `MEDIA_TYPE_OHTTP_REQ` (`ohttp.rs:36`), `OhttpKeyConfig` (`ohttp.rs:293`), `parse_encapsulated_request` (`ohttp.rs:450`), `parse_encapsulated_response` (`ohttp.rs:521`) | RFC 9458 Oblivious HTTP (OHTTP) wire codec |
| `marbhttp-header-secure/src/http1_encode.rs` | `encode_http1_request_head` (`http1_encode.rs:388`), `write_vectored_head_and_body` (`http1_encode.rs:588`), `write_http1_request_vectored` (`http1_encode.rs:691`), `write_http1_response_vectored` (`http1_encode.rs:704`) | Injection-safe HTTP/1.1 head & vectored `IoSlice` head+body encoding |
| `marbhttp-header-secure/src/pool.rs` | `max_coalesced_origins_per_conn` (`pool.rs:296`), `max_total_coalesced_origins` (`pool.rs:298`), `ConnectionPool<T>` (`pool.rs:700`) | Bounded RFC 8336/9412 ORIGIN coalescing + HTTP/1.1 & H2/H3 mux pools |
| `marbhttp-header-secure/src/webtransport.rs` | `PROTOCOL_WEBTRANSPORT` (`webtransport.rs:30`), `encode_wt_available_protocols` (`webtransport.rs:111`), `origins_match_tuple` (`webtransport.rs:219`), `WtFlowControlState` (`webtransport.rs:418`) | Canonical WebTransport handshake, capsule, flow-control & Origin helpers for H2 & H3 |
| `marbhttp-header-secure/src/sig_crypto.rs` | `ct_eq` (`sig_crypto.rs:26`), `ed25519_verify` (`sig_crypto.rs:1185`) | Pure-Rust constant-time SHA-256/512, HMAC & Ed25519 |

### Integration Test Suite & Example Inventory
- **Example**: `marbhttp-header-secure/examples/validate_request.rs`.
- **Harness & Shared Helpers (`tests/`)**: `tests/integration.rs`, `tests/wave122b_tests.rs`, `tests/common/{mod.rs, counting_sink.rs, no_claim.rs, vectored_writer.rs}`.
- **20 Case Modules (`tests/cases/`)**:
  - **Core Framing, Map, URI & Sinks**: `compact_framing_validator.rs`, `foundations_q01.rs`, `header_map_and_sfv.rs`, `header_map_retain.rs`, `hot_paths_and_avx2.rs`, `shared_primitives.rs`, `sfv_zeroize_and_api_coverage.rs`, `suite.rs`, `uri_cookie_sink.rs`.
  - **Security & Browser Codecs**: `browser_sec_and_cors.rs`, `cookie_jar.rs`, `cors_forwarded_auth.rs`, `csp_and_codecs.rs`, `security_and_unwind_regressions.rs`.
  - **Pool, Transcoding, RFC Hardening & Parity**: `pool.rs`, `transcode.rs`, `hardening_perf_rfcs.rs`, `parity_codecs.rs`, `competitor_parity.rs`, `coverage_and_contracts.rs`.

### Line-Level Audit & Bloat / Hotspot Map
- **Largest modules (`HEAD` `72b1327a`)**: `uri.rs` (`3,216` LOC), `cookie.rs` (`2,699` LOC), `lib.rs` (`2,365` LOC), `header_map.rs` (`2,269` LOC), `media.rs` (`2,194` LOC), `cache.rs` (`2,159` LOC), `binary_http.rs` (`2,155` LOC), `proto_shared.rs` (`2,068` LOC), `pool.rs` (`2,059` LOC), and `arena.rs` (`1,816` LOC — compacted by `-885` LOC after moving `SlabPriorityScheduler` into `proto_shared.rs`).
- **Zero-provenance-violation hygiene**: `0` pointer-to-integer casts across all 52 modules (`verify_guardrails.sh --strict-provenance-zero`).
- **Zero-panic hot paths**: Only 1 audited cold panic site in `extensions.rs`, capped by `scripts/verify_guardrails.sh`.
- **Companion deep dives**: See [`ref/marbhttp-header-secure-core.md`](./marbhttp-header-secure-core.md) (14 core modules) and [`ref/marbhttp-header-secure-ext.md`](./marbhttp-header-secure-ext.md) (38 security, caching, negotiation, extension, pool, crypto, OHTTP, MASQUE, Proxy-Status, WebTransport, and shared wire-codec modules).
