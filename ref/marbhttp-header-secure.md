# `marbhttp-header-secure` — Technical Reference

`marbhttp-header-secure` is the zero-dependency, `#![forbid(unsafe_code)]`, `#![no_std]`-capable security, header storage, HTTP caching, content negotiation, connection-pool, scheduling, cryptographic, OHTTP, MASQUE IP/ICMP, Proxy-Status, WebSocket (RFC 6455/7692), WebTransport, and RFC wire-codec foundation shared by all other crates in `mustafa-phd/mh` (**52** source modules, **48,773** LOC across `86` tracked crate files at `HEAD` `4a204342`, post-PR `#1113`).

- **Crate root**: `marbhttp-header-secure/src/lib.rs` (audited at `HEAD` `4a204342`; includes `seed_intmap_entropy` for `no_std` keyed-hash entropy seeding)
- **Safety & Attributes**: `#![cfg_attr(not(feature = "std"), no_std)]`, `#![forbid(unsafe_code)]`, `#![deny(missing_docs)]`
- **Dependencies**: **Zero** external runtime dependencies.
- **Features (`marbhttp-header-secure/Cargo.toml`)**:
  - `default = ["std", "proto-h2-h3", "crypto", "extensions", "pool"]`
  - `alloc = []`
  - `std = ["alloc"]`
  - `proto-h2-h3 = []` (gates `early_data`, `masque_ip`, `proto_shared` (+ `alloc`), `proxy_status`, `webtransport`)
  - `crypto = []` (gates `client_cert`, `http_sig`, `ohttp`)
  - `extensions = []` (gates `baggage`, `compression_dict`, `server_timing`)
  - `pool = ["proto-h2-h3"]` (gates `pool` (+ `alloc`))
- **Provenance**: `0` pointer-to-integer casts across the entire crate and workspace (`verify_guardrails.sh --strict-provenance-zero` = `0`).
- **Crate Root, Docs, Examples & Tests (`86` tracked files — `0` Omitted)**:
  - Root/docs/examples: `marbhttp-header-secure/Cargo.toml`, `marbhttp-header-secure/LICENSE-APACHE` (`201`L), `marbhttp-header-secure/LICENSE-MIT` (`20`L), `marbhttp-header-secure/README.md` (`371`L), `marbhttp-header-secure/examples/validate_request.rs` (`27`L).
  - Integration tests (`marbhttp-header-secure/tests/`): `marbhttp-header-secure/tests/integration.rs` (`63`L), `marbhttp-header-secure/tests/common/mod.rs` (`112`L), `marbhttp-header-secure/tests/common/counting_sink.rs` (`32`L), `marbhttp-header-secure/tests/common/no_claim.rs` (`38`L), `marbhttp-header-secure/tests/common/vectored_writer.rs` (`53`L), `marbhttp-header-secure/tests/cases/browser_sec_and_cors.rs` (`1,190`L), `marbhttp-header-secure/tests/cases/competitor_parity.rs` (`449`L), `marbhttp-header-secure/tests/cases/coverage_and_contracts.rs` (`782`L), `marbhttp-header-secure/tests/cases/csp_and_codecs.rs` (`374`L), `marbhttp-header-secure/tests/cases/foundations_q01.rs` (`366`L), `marbhttp-header-secure/tests/cases/h1_conn.rs` (`280`L), `marbhttp-header-secure/tests/cases/header_map_retain.rs` (`270`L), `marbhttp-header-secure/tests/cases/hot_paths_and_avx2.rs` (`762`L), `marbhttp-header-secure/tests/cases/parity_codecs.rs` (`355`L), `marbhttp-header-secure/tests/cases/pool.rs` (`1,056`L), `marbhttp-header-secure/tests/cases/security_and_unwind_regressions.rs` (`436`L), `marbhttp-header-secure/tests/cases/sfv_zeroize_and_api_coverage.rs` (`400`L), `marbhttp-header-secure/tests/cases/shared_primitives.rs` (`606`L), `marbhttp-header-secure/tests/cases/suite.rs` (`3,609`L), `marbhttp-header-secure/tests/cases/transcode.rs` (`676`L), `marbhttp-header-secure/tests/cases/ws_framing.rs` (`757`L).

Because the crate spans **52 modules**, detailed file-by-file symbol and line-level documentation is split into two companion documents:
- **[`ref/marbhttp-header-secure-core.md`](./marbhttp-header-secure-core.md)** — **14 Core Modules**: RFC 9110/9112 anti-smuggling & framing validation (`validate.rs`, `types.rs` with strict fail-closed defaults, `lib.rs` with `seed_intmap_entropy`), O(1) header dispatch (`known_header.rs`), `HeaderMap` + `KeyValTable<V>`/`FieldBlock` (`header_map.rs` with `_is_h2_h3_connection_clean`, `arena.rs`), `RequestHead`/`ResponseHead` (`head.rs`), `Extensions` (`extensions.rs`), `ByteSink`/`StageSink`/`StackSpillBuf`/`OffsetVecSink` (`sink.rs`), `TypedHeader` (`typed.rs`), RFC 3986 `uri.rs`, injection-safe + `IoSlice`-vectored `http1_encode.rs`, `trailer_allowlist.rs`, and `range.rs`.
- **[`ref/marbhttp-header-secure-ext.md`](./marbhttp-header-secure-ext.md)** — **38 Security, Caching, Negotiation, Extension, Pool, Crypto, OHTTP, MASQUE, Proxy-Status, WebSocket, WebTransport & Shared Wire-Codec Modules**: `cache.rs`, `cond.rs`, `media.rs`, `auth.rs`, `cookie.rs`, `cors.rs`, `csp.rs`, `browser_sec.rs`, `hsts.rs`, `redirect.rs`, `http_sig.rs` (RFC 9421), `sig_crypto.rs` (pure-Rust SHA-256/384/512, HMAC-SHA256/512 & hardened RFC 8032 Ed25519), `digest.rs` (RFC 9530 + `Unencoded-Digest`), `forwarded.rs` (RFC 7239 + CIDR), `client_cert.rs` (RFC 9440), `transcode.rs` (RFC 9110/9111), `proxy_status.rs` (RFC 9209 SWAR `Proxy-Status`), `masque_ip.rs` (RFC 9484 IP/ICMP + `expand_connect_udp_template`), `ohttp.rs` (RFC 9458 Oblivious HTTP), `trace_context.rs`, `baggage.rs`, `server_timing.rs`, `cdn_cache.rs` (RFC 9213/9211 + `No-Vary-Search`), `altsvc.rs` (RFC 7838), `link.rs` (RFC 8288), `content_disposition.rs` (RFC 6266/8187), `compression_dict.rs` (RFC 9842), `early_data.rs` (RFC 8470), `pool.rs` (sans-IO `ConnectionPool<T>` & `MuxClientPoolCore<C>` / `MuxLiveness` with bounded RFC 8336/9412 ORIGIN coalescing & zero-port rejection), `priority.rs` (RFC 9218 + RFC 9651 `sfv`), `websocket.rs` (RFC 6455 framing/SWAR masking, `WsCloseHandshake` & RFC 7692 `permessage-deflate`), `webtransport.rs`, `origin.rs` (RFC 8336/9412), `binary_http.rs`, `proto_shared.rs`, `codec.rs` (`prefixed_int`/`varint`/`capsule`), `base64.rs`, and `huffman.rs`.

---

## Part 1: Architecture & Cross-Crate Communication

### Shared Primitives Exported to Downstream Crates

```text
marbhttp-header-secure (0 external deps, #![forbid(unsafe_code)], core-only or +alloc/+std/+proto-h2-h3/+crypto/+extensions/+pool)
  ├── Span, Header, HeadMeta, SecureConfig, SecureError, FramingState, FusedScan, _swar,
  │   cache, cond, media, range, uri, content_disposition
  │     └──► marbhttp-header (SIMD fused secure parsing & validation; unsafe isolated to simd/)
  ├── ByteSink, SliceSink, BoundedVecSink, StageSink, DynSinkRef, write_atomic, Aligned64, is_tchar_byte,
  │   TrailerAllowlist, KnownHeader, sig_crypto::{Sha256, Sha384, Sha512}, transcode::AcceptEncoding
  │     └──► marbhttp-body & marbhttp-body-secure (zero-alloc encoding, digests, zero-cost AcceptEncoding & trailer allowlists)
  ├── binary_http (validate_*, StageBuf, IntMap), huffman, codec::{prefixed_int, varint, capsule}, origin,
  │   priority::ExtensiblePriority, early_data, base64, webtransport, proxy_status, masque_ip, ohttp,
  │   pool::{ConnectionPool, MuxClientPoolCore, MuxLiveness, MuxPollStep},
  │   proto_shared::{SlabPriorityScheduler, SchedState, UrgencyBuckets, CursorBuf, SeededDirectDir,
  │                  BlockedQueue, Lru4SectionArena, ValWireTable, TemplateSet, with_header_map_stack},
  │   arena::{FieldBlock, KeyValTable}, HeaderMap (_is_h2_h3_connection_clean), RequestHead, ResponseHead, Extensions
  │     └──► marbhttp-h2 (RFC 9113/7541/8441/8470/9218/9297 + TokioH2ClientPool)
  │     └──► marbhttp-h3 (RFC 9114/9204/9209/9220/9297/9298/9368/9484/8470 + QuinnH3ClientPool)
  └── All 38 typed security/caching/extension/pool/crypto/OHTTP/MASQUE/Proxy-Status/WebSocket/WebTransport codecs
        └──► Re-exported by marbhttp-header and exercised by bench/ (httpbin_mh, rfc_conformance, sec_diff)
```

### Complete 52-Module Inventory (`marbhttp-header-secure/src/`, `48,773` LOC at `HEAD` `4a204342`)

| Group | Modules (exact `HEAD` `4a204342` paths & LOC) | Feature Gate(s) | Companion Reference |
|---|---|---|---|
| **Core Framing, Validation & Dispatch (4)** | `marbhttp-header-secure/src/lib.rs` (2,316), `marbhttp-header-secure/src/types.rs` (274), `marbhttp-header-secure/src/validate.rs` (2,040), `marbhttp-header-secure/src/known_header.rs` (367) | Core (`no_std`) | [`marbhttp-header-secure-core.md`](./marbhttp-header-secure-core.md) |
| **Core Storage, Sinks, URI & Encoding (10)** | `marbhttp-header-secure/src/arena.rs` (1,606, `alloc`), `marbhttp-header-secure/src/header_map.rs` (1,974, `alloc`), `marbhttp-header-secure/src/head.rs` (491, `alloc`), `marbhttp-header-secure/src/extensions.rs` (354, `alloc`), `marbhttp-header-secure/src/sink.rs` (915), `marbhttp-header-secure/src/typed.rs` (407), `marbhttp-header-secure/src/uri.rs` (2,873), `marbhttp-header-secure/src/http1_encode.rs` (636), `marbhttp-header-secure/src/trailer_allowlist.rs` (345), `marbhttp-header-secure/src/range.rs` (597) | Core / `alloc` / `std` (vectored) | [`marbhttp-header-secure-core.md`](./marbhttp-header-secure-core.md) |
| **Caching, Conditionals & Media Negotiation (3)** | `marbhttp-header-secure/src/cache.rs` (1,583), `marbhttp-header-secure/src/cond.rs` (576), `marbhttp-header-secure/src/media.rs` (1,887) | Core (`no_std`) | [`marbhttp-header-secure-ext.md`](./marbhttp-header-secure-ext.md) |
| **Auth, Cookies & Browser Security (7)** | `marbhttp-header-secure/src/auth.rs` (868), `marbhttp-header-secure/src/cookie.rs` (2,250), `marbhttp-header-secure/src/cors.rs` (1,393), `marbhttp-header-secure/src/csp.rs` (670), `marbhttp-header-secure/src/browser_sec.rs` (716), `marbhttp-header-secure/src/hsts.rs` (197), `marbhttp-header-secure/src/redirect.rs` (341) | Core (`no_std`; `CookieJar` `alloc`) | [`marbhttp-header-secure-ext.md`](./marbhttp-header-secure-ext.md) |
| **Integrity, Signatures, Crypto, Proxies, OHTTP & Transcode (9)** | `marbhttp-header-secure/src/http_sig.rs` (1,090, `crypto`), `marbhttp-header-secure/src/sig_crypto.rs` (1,234), `marbhttp-header-secure/src/digest.rs` (363), `marbhttp-header-secure/src/forwarded.rs` (968), `marbhttp-header-secure/src/client_cert.rs` (195, `crypto`), `marbhttp-header-secure/src/transcode.rs` (693), `marbhttp-header-secure/src/proxy_status.rs` (655, `proto-h2-h3`), `marbhttp-header-secure/src/masque_ip.rs` (720, `proto-h2-h3`), `marbhttp-header-secure/src/ohttp.rs` (423, `crypto`) | Core / `crypto` / `proto-h2-h3` | [`marbhttp-header-secure-ext.md`](./marbhttp-header-secure-ext.md) |
| **Observability, Caching, Dicts, 0-RTT & Pool (10)** | `marbhttp-header-secure/src/trace_context.rs` (350), `marbhttp-header-secure/src/baggage.rs` (319, `extensions`), `marbhttp-header-secure/src/server_timing.rs` (447, `extensions`), `marbhttp-header-secure/src/cdn_cache.rs` (975), `marbhttp-header-secure/src/altsvc.rs` (807), `marbhttp-header-secure/src/link.rs` (343), `marbhttp-header-secure/src/content_disposition.rs` (560), `marbhttp-header-secure/src/compression_dict.rs` (632, `extensions`), `marbhttp-header-secure/src/early_data.rs` (233, `proto-h2-h3`), `marbhttp-header-secure/src/pool.rs` (1,757, `alloc + pool`) | Core / `extensions` / `proto-h2-h3` / `alloc+pool` | [`marbhttp-header-secure-ext.md`](./marbhttp-header-secure-ext.md) |
| **Priorities, WebSocket, WebTransport & Origins (4)** | `marbhttp-header-secure/src/priority.rs` (1,643), `marbhttp-header-secure/src/websocket.rs` (2,319), `marbhttp-header-secure/src/webtransport.rs` (415, `proto-h2-h3`), `marbhttp-header-secure/src/origin.rs` (115) | Core / `proto-h2-h3` | [`marbhttp-header-secure-ext.md`](./marbhttp-header-secure-ext.md) |
| **Binary HTTP & Shared H2/H3 Wire Primitives (5)** | `marbhttp-header-secure/src/binary_http.rs` (1,880), `marbhttp-header-secure/src/proto_shared.rs` (1,610, `alloc + proto-h2-h3`), `marbhttp-header-secure/src/codec.rs` (944), `marbhttp-header-secure/src/base64.rs` (476), `marbhttp-header-secure/src/huffman.rs` (931) | Core / `alloc+proto-h2-h3` | [`marbhttp-header-secure-ext.md`](./marbhttp-header-secure-ext.md) |

---

## Part 2: Architectural Consolidations & Hardening (`HEAD` `640119ef`)

### 1. Shared H2/H3 Protocol Primitives (`src/proto_shared.rs`, `1,610` LOC, `alloc + proto-h2-h3`)
- **Role**: Unifies shared H2/H3 scheduling and wire-cache structures: `UrgencyBuckets<K>` (`proto_shared.rs:13`), `SchedState` (`proto_shared.rs:85`), `SlabPriorityScheduler<K>` (`proto_shared.rs:102`), `CursorBuf` (`proto_shared.rs:364`), `SeededDirectDir` (`proto_shared.rs:436`), `BlockedQueue<T>` (`proto_shared.rs:543`), `InactiveLruTable<T>` (`proto_shared.rs:618`), `Lru4SectionArena` (`proto_shared.rs:767`), `swar_set_u16x4` (`proto_shared.rs:895`), `EncSecSlot` (`proto_shared.rs:1070`), `ValWireTable` (`proto_shared.rs:1312`), `TemplateSet<T>` (`proto_shared.rs:1467`), and zero-copy `HeaderMap` stack iteration (`for_each_header_map_entry` at `proto_shared.rs:1537`, `with_header_map_stack` at `proto_shared.rs:1594`).
- **Zero-Copy `HeaderMap` Integration**: `HeaderMap::_is_h2_h3_connection_clean` (`header_map.rs:1021`) provides an O(1) bitmask fast-check guaranteeing absence of HTTP/1.1 connection-specific headers during H2/H3 encoding.

### 2. RFC 6455 WebSocket Framing & RFC 7692 `permessage-deflate` (`src/websocket.rs`, `1,903` LOC)
- **RFC 6455 Wire Framing & SWAR Masking (`websocket.rs:769-1216`)**: Pure-safe `#![forbid(unsafe_code)]` WebSocket data framing (`WsFrameError` at `L769`, `WsFrameConfig` at `L838` with `allow_rsv1` at `L840`, `WsFrameDecoder` at `L1114`) with O(n/8) 64-bit SWAR in-place XOR masking (`websocket.rs:972`), verified by `tests/cases/ws_framing.rs`.
- **RFC 7692 `permessage-deflate` Negotiation (`websocket.rs:1217-1550`)**: `PERMESSAGE_DEFLATE` (`L1218`), `PerMessageDeflateOffer` (`L1284`), `PerMessageDeflatePolicy` (`L1382`), `PerMessageDeflateConfig` (`L1423`), validating `server_no_context_takeover`, `client_no_context_takeover`, and `8..=15` window-bit parameters with strict RSV1 frame enforcement.

### 3. Connection Pool, `MuxClientPoolCore` & `MuxLiveness` (`src/pool.rs`, `1,756` LOC, `alloc + pool`)
- **HTTP/1.x & Multiplexed Pooling**: Sans-IO `ConnectionPool<T>` (`pool.rs:498`) with bounded RFC 8336/9412 `ORIGIN` coalescing (`max_coalesced_origins_per_conn = 64` at `pool.rs:208`, `max_total_coalesced_origins = 1024` at `pool.rs:209`).
- **Shared Async Multiplexed Pool Core (`pool.rs:1143, 1537-1756`)**: `MuxLiveness` (`Alive | Draining | Dead` at `pool.rs:1537`, used in `acquire_mux_stream_with_liveness` at `pool.rs:1143`) and `MuxClientPoolCore<C>` (`pool.rs:1587`, `poll_acquire_step` at `pool.rs:1705`) unify H2 (`marbhttp-h2::TokioH2ClientPool`) and H3 (`marbhttp-h3::QuinnH3ClientPool`) connection reuse, GOAWAY draining, `Alt-Svc` discovery, and single-flight dial deduplication.

### 4. SWAR RFC 9209 `Proxy-Status`, RFC 9484 `masque_ip`, & RFC 9458 `ohttp`
- **`src/proxy_status.rs` (`612` LOC, `proto-h2-h3`)**: RFC 9209 `Proxy-Status` SFV codec (`PROXY_STATUS_HEADER` at `L31`, `ProxyStatusError` at `L42`, `ProxyId` at `L146`, `ProxyStatusEntry` at `L162`, `encode_proxy_status_entry` at `L280`, `encode_proxy_status` at `L286`, `parse_proxy_status_with` at `L593`, `parse_proxy_status` at `L607`) accelerated by 8-byte SWAR quoted-string scanning (`swar_bad_qstr` at `proxy_status.rs:439`, `parse_proxy_status_fast` at `proxy_status.rs:486`), reused by `marbhttp-h3/src/masque.rs:23, 332-387`.
- **`src/masque_ip.rs` (`720` LOC, `proto-h2-h3`)**: RFC 9484 `CONNECT-IP` IP packet & ICMPv4/ICMPv6 validation/construction (`AssignedAddress` `L9`, `IpAddressRange` `L18`, `ipv4_checksum` `L74`, `icmpv6_checksum` `L76`, `validate_ip_packet` `L77`, `IpPacketInfo` `L83`, `build_icmpv4_error` `L246`, `build_icmpv6_error` `L277`, `decrement_ip_ttl` `L354`).
- **`src/ohttp.rs` (`423` LOC, `crypto`)**: Pure-safe `no_std` RFC 9458 OHTTP wire codec (`MEDIA_TYPE_OHTTP_REQ` `L30`, `HpkeKemId` `L79`, `OhttpKeyConfig` `L213`, `parse_key_config` `L238`, `OhttpEncapsulatedRequest` `L351`, `parse_encapsulated_request` `L361`, `encode_request_info` `L390`, `parse_encapsulated_response` `L410`).

### 5. Shared WebTransport (`src/webtransport.rs`, `415` LOC, `proto-h2-h3`), Vectored HTTP/1.1 & Pure-Rust Crypto
- **`webtransport.rs`**: `PROTOCOL_WEBTRANSPORT` (`L28`), `encode_wt_available_protocols` (`L73`), `origins_match_tuple` (`L172`), `WebTransportStreamDir` (`L257`), `WebTransportSessionState` (`L265`), and `WtFlowControlState` (`L293`).
- **`http1_encode.rs` (`600` LOC)**: `encode_http1_request_head` (`L363`), `write_vectored_head_and_body` (`L532`), `write_http1_request_vectored` (`L563`), `write_http1_response_vectored` (`L571`).
- **`sig_crypto.rs` (`1,226` LOC)**: Constant-time `ct_eq` (`L21`), streaming `Sha256`/`Sha384`/`Sha512`, `hmac_sha256`/`hmac_sha512`, and hardened RFC 8032 Ed25519 (`ed25519_verify` at `L1224`).

---

## Part 3: Safety, Provenance & Hygiene Audit

### Guardrails & Invariants
| Check | Status at `HEAD` (`640119ef`) | Mechanism |
|---|---|---|
| `unsafe` blocks in `marbhttp-header-secure/src/` | **`0`** (`#![forbid(unsafe_code)]`) | Compiler-enforced crate attribute (`marbhttp-header-secure/src/lib.rs`) |
| Pointer-to-integer casts in `marbhttp-header-secure/src/` | **`0`** | `scripts/verify_guardrails.sh --strict-provenance-zero` |
| External runtime dependencies | **`0`** | `marbhttp-header-secure/Cargo.toml` |
| Public modules with runnable doctests | **100%** | `cargo test --doc -p marbhttp-header-secure` |
| Rustdoc warnings (`-D warnings`) | **`0`** | `RUSTDOCFLAGS="-D warnings" cargo doc --no-deps -p marbhttp-header-secure` |
| Examples & integration test suite | `examples/validate_request.rs` + **22** case modules (incl. `h1_conn.rs`, `ws_framing.rs`) + **4** `tests/common/*` helpers under `tests/integration.rs` + `tests/wave122b_tests.rs` | `cargo test -p marbhttp-header-secure` |

### Feature Matrix (`marbhttp-header-secure/Cargo.toml`)
| Feature | Enables | Target Environment |
|---|---|---|
| `--no-default-features` | Core-only (`#![no_std]`, zero alloc): `validate`, `types`, `known_header`, `sink`, `typed`, `uri`, `http1_encode`, `trailer_allowlist`, `range`, `cache`, `cond`, `media`, `auth`, `cookie`, `cors`, `csp`, `browser_sec`, `hsts`, `redirect`, `sig_crypto`, `digest`, `forwarded`, `transcode`, `trace_context`, `cdn_cache`, `altsvc`, `link`, `content_disposition`, `priority`/`sfv`, `websocket`, `origin`, `binary_http`, `codec`, `base64`, `huffman` | Embedded / kernel / bare-metal / Wasm |
| `alloc = []` | `arena`, `header_map`, `head`, `extensions`, `BoundedVecSink`/`OffsetVecSink`, `CookieJar`, `cache::CachePolicy`, owned encoders | `no_std` + allocator environments |
| `proto-h2-h3 = []` | `early_data`, `masque_ip`, `proxy_status`, `webtransport`, plus `proto_shared` (when combined with `alloc`) | HTTP/2 & HTTP/3 protocol crates |
| `crypto = []` | `client_cert` (RFC 9440), `http_sig` (RFC 9421), `ohttp` (RFC 9458) | Signed / Oblivious HTTP & mTLS headers |
| `extensions = []` | `baggage`, `compression_dict` (RFC 9842), `server_timing` | Telemetry & shared-dictionary HTTP extensions |
| `pool = ["proto-h2-h3"]` | `pool` (`ConnectionPool<T>`, `MuxClientPoolCore<C>`, `MuxLiveness`; requires `alloc`) | HTTP/1.1, HTTP/2 & HTTP/3 client pools |
| `std = ["alloc"]` | `std::error::Error` impls, `std::io::Write` sink adapters, `http1_encode` `IoSlice` vectored writers, `SystemTime` helpers | Standard servers, proxies, and clients |

### Key Cross-Crate Entry Points & Line Anchors (`HEAD` `640119ef`)
| File | Key Symbols & Anchors | Purpose |
|---|---|---|
| `marbhttp-header-secure/src/lib.rs` | `_swar` (`L487`), `INTMAP_SEED` (`L503`), `SEC_LEN_MASK_REQ` (`L807`), `CHAR_FLAGS_CONST` (`L927`), `TE_TOKEN_CHARS` (`L1441`) | Public API facade, SWAR helpers & shared `.rodata` LUTs |
| `marbhttp-header-secure/src/types.rs` | `SecureConfig` (`L6`), `HeadMeta` (`L31`), `Span` (`L49`), `ResponseFraming` (`L87`), `ConnectionSignals` (`L94`), `max_leading_empty_lines = 0` (`L243`) | Fail-closed framing defaults & error taxonomy |
| `marbhttp-header-secure/src/validate.rs` | `FusedScan` (`L12`), `FramingState` (`L60`), `validate_response_headers` (`L1190`), `validate_request_headers_strict` (`L1207`) | RFC 9110/9112 anti-smuggling validator |
| `marbhttp-header-secure/src/arena.rs` | `FieldBlock` (`L49`), `KeyValTable<V>` (`L803`) | Compact inline-or-heap byte arena & unified keyed hash table (`1,606` LOC) |
| `marbhttp-header-secure/src/header_map.rs` | `HeaderMap` (`L185`), `_is_h2_h3_connection_clean` (`L1021`) | Keyed `HeaderMap` with O(1) H2/H3 connection-header cleanliness check |
| `marbhttp-header-secure/src/proto_shared.rs` | `UrgencyBuckets` (`L13`), `SchedState` (`L85`), `SlabPriorityScheduler<K>` (`L102`), `Lru4SectionArena` (`L767`), `ValWireTable` (`L1312`), `with_header_map_stack` (`L1594`) | Shared H2/H3 RFC 9218 scheduler, 4-way LRU/wire caches & zero-copy `HeaderMap` helpers |
| `marbhttp-header-secure/src/proxy_status.rs` | `PROXY_STATUS_HEADER` (`L31`), `ProxyStatusEntry` (`L162`), `encode_proxy_status` (`L286`), `swar_bad_qstr` (`L439`), `parse_proxy_status_fast` (`L486`), `parse_proxy_status` (`L607`) | SWAR-accelerated RFC 9209 `Proxy-Status` header codec with DoS caps |
| `marbhttp-header-secure/src/masque_ip.rs` | `AssignedAddress` (`L9`), `IpAddressRange` (`L18`), `validate_ip_packet` (`L77`), `build_icmpv4_error` (`L246`), `decrement_ip_ttl` (`L354`) | RFC 9484 `CONNECT-IP` IP/ICMP validation & error builder |
| `marbhttp-header-secure/src/ohttp.rs` | `MEDIA_TYPE_OHTTP_REQ` (`L30`), `OhttpKeyConfig` (`L213`), `parse_encapsulated_request` (`L361`), `parse_encapsulated_response` (`L410`) | RFC 9458 Oblivious HTTP (OHTTP) wire codec |
| `marbhttp-header-secure/src/http1_encode.rs` | `encode_http1_request_head` (`L363`), `write_vectored_head_and_body` (`L532`), `write_http1_request_vectored` (`L563`), `write_http1_response_vectored` (`L571`) | Injection-safe HTTP/1.1 head & vectored `IoSlice` head+body encoding |
| `marbhttp-header-secure/src/pool.rs` | `max_coalesced_origins_per_conn` (`L208`), `max_total_coalesced_origins` (`L209`), `ConnectionPool<T>` (`L498`), `MuxLiveness` (`L1537`), `MuxClientPoolCore<C>` (`L1587`) | Bounded RFC 8336/9412 ORIGIN coalescing + HTTP/1.1 & shared H2/H3 mux pool core |
| `marbhttp-header-secure/src/websocket.rs` | `WsFrameError` (`L769`), `WsFrameConfig` (`L838`), `WsFrameDecoder` (`L1114`), `PERMESSAGE_DEFLATE` (`L1218`), `PerMessageDeflateOffer` (`L1284`), `PerMessageDeflateConfig` (`L1423`) | RFC 6455 framing/SWAR masking + RFC 7692 `permessage-deflate` negotiation |
| `marbhttp-header-secure/src/webtransport.rs` | `PROTOCOL_WEBTRANSPORT` (`L28`), `encode_wt_available_protocols` (`L73`), `origins_match_tuple` (`L172`), `WtFlowControlState` (`L293`) | Canonical WebTransport handshake, capsule, flow-control & Origin helpers for H2 & H3 |
| `marbhttp-header-secure/src/sig_crypto.rs` | `ct_eq` (`L21`), `ed25519_verify` (`L1224`) | Pure-Rust constant-time SHA-256/384/512, HMAC & Ed25519 |

### Line-Level Audit & Bloat / Hotspot Map
- **Compaction (`HEAD` `640119ef`)**: Total `marbhttp-header-secure/src` LOC compacted to **`48,024`** across `52` modules (down `-5,726` LOC from `53,750`). Largest modules: `uri.rs` (`2,779`), `lib.rs` (`2,279`), `cookie.rs` (`2,250`), `validate.rs` (`1,981`), `header_map.rs` (`1,974`), `websocket.rs` (`1,903`, expanded with RFC 6455 framing & RFC 7692 `permessage-deflate`), `media.rs` (`1,887`), `binary_http.rs` (`1,880`), `pool.rs` (`1,756`), `priority.rs` (`1,616`), `proto_shared.rs` (`1,610`), `arena.rs` (`1,606`), `cache.rs` (`1,583`).
- **Companion deep dives**: See [`ref/marbhttp-header-secure-core.md`](./marbhttp-header-secure-core.md) (14 core modules) and [`ref/marbhttp-header-secure-ext.md`](./marbhttp-header-secure-ext.md) (38 extension/security/protocol modules).
