# Technologies, Architecture, Standards, Verification & Reference Inventory (`TECH_AND_STANDARDS.md`)

Comprehensive, code-grounded catalog of every technology, architecture pattern, SIMD/SWAR/OS primitive,
protocol/RFC/W3C/WHATWG standard, security certification/compliance framework, formal verification/sanitizer/fuzzing
tool, test type/suite/corpus, benchmark/profiling harness, guardrail/linter/hook, and competitor/reference
repository evaluated or used in `mustafa-phd/mh` (`marbhttp`).

## Maintenance Policy

1. **Mandatory updates**: Every automated Loop and human contributor MUST update this file whenever a new
   technology, SIMD/OS primitive, RFC/W3C/WHATWG standard, security certification, formal/fuzzing tool, test
   suite/corpus, or competitor/reference repository is adopted or evaluated.
2. **Unambiguous status**: Every entry MUST use **`Used`** or **`Not Used`** in the **Status** column.
3. **Traceable locations & concrete rationale**:
   - Every **`Used`** item MUST cite its exact crate, module, script, harness, or corpus path in `mustafa-phd/mh`.
   - Every **`Not Used`** item MUST record a concrete technical reason why it is not used (e.g., violates
     `no_std` / zero-dep policy, requires `unsafe`/C FFI in a `#![forbid(unsafe_code)]` crate, superseded by a
     native Rust/SWAR/SIMD implementation, platform/toolchain constraint, or out-of-scope layer).
4. **Formatting & verification**: Keep all lines `<= 220` characters and ensure every cited path exists on `HEAD`.
   See `ref/standards/README.md` for detailed clause-to-code matrices and `ref/README.md` for crate deep dives.

---

## 1. Architecture & Core Design Patterns

| Item / Name | Status | Location (if Used) / Reason Not Used (if Not Used) |
|---|---|---|
| Zero-copy `Span` / borrowed slices | **Used** | `marbhttp-header-secure/src/types.rs`, `marbhttp-header/src/span.rs`, `marbhttp-header/src/lazy.rs` |
| `no_std` core + decoupled `alloc`/`std` | **Used** | All 6 `marbhttp-*` library crates (`--no-default-features` & `--features alloc`); `scripts/run_no_std_tests.sh` |
| `#![forbid(unsafe_code)]` boundary | **Used** | 5/6 library crates (`header-secure`, `body`, `body-secure`, `h2`, `h3`); `unsafe` isolated to `marbhttp-header/src/simd.rs` + `marbhttp-header/src/simd/` |
| Zero external runtime dependencies | **Used** | All 6 `marbhttp-*` crates have 0 default runtime deps (`tokio-async` in `marbhttp-h2` and `quinn*`/`tokio-quiche` in `marbhttp-h3` are opt-in) |
| O(1) lookup tables (`KnownHeader`, LUTs) | **Used** | `marbhttp-header-secure/src/known_header.rs`, `marbhttp-header-secure/src/arena.rs` (`KeyValTable`), `marbhttp-body/src/codec.rs` (`CRC32_TABLES`) |
| Slab & intrusive-list O(1) schedulers | **Used** | `marbhttp-header-secure/src/proto_shared.rs` (`SlabPriorityScheduler`, `Lru4SectionArena`), `marbhttp-h2/src/sched.rs`, `marbhttp-h3/src/conn_state.rs` |
| O(1) generational connection slab | **Used** | `bench/src/conn_slab.rs` (`ConnSlab`), `bench/src/httpbin_mh/mod.rs` (`ConnStatePool`) |
| Sans-IO state machines | **Used** | `marbhttp-header/src/span.rs`, `marbhttp-body/src/lib.rs`, `marbhttp-body-secure/src/lib.rs`, `marbhttp-h2/src/conn/mod.rs`, `marbhttp-h3/src/{conn.rs,transport.rs}` |
| Single-pass parsing & resumable cursors | **Used** | `marbhttp-header/src/span.rs` (`ParseCursor`, `parse_request_secure_default_resume`), `marbhttp-header-secure/src/{validate.rs,http_sig.rs}` |
| `ByteSink` / `SliceSink` / `StageBufN` | **Used** | `marbhttp-header-secure/src/sink.rs` (`ByteSink`), `marbhttp-header-secure/src/codec.rs` (`StageBufN`), `bench/verify/check_bytesink_bloat.sh` |
| `IoSliceBatch` vectored gather batching | **Used** | `marbhttp-body/src/io.rs` (`IoSliceBatch`), `marbhttp-header-secure/src/http1_encode.rs`, `marbhttp-h2/src/frame.rs`, `marbhttp-h3/src/lib.rs` |
| `MuxClientPoolCore` multiplexed pool | **Used** | `marbhttp-header-secure/src/pool.rs` (`MuxClientPoolCore`), `marbhttp-h3/src/quinn_async.rs` (`QuinnH3ClientPool`) |
| `Aligned64` 64-byte cache-line alignment | **Used** | `marbhttp-header-secure/src/lib.rs` (`Aligned64`), `marbhttp-body/src/codec.rs`, `marbhttp-body/src/zstd.rs` |
| `InitBuf` / `RestoreGuard` RAII guards | **Used** | `marbhttp-header/src/simd.rs` (`InitBuf`, `RestoreGuard`), `marbhttp-h3/src/transport.rs` (`RestoreGuard`) |
| Fat LTO + single codegen unit release | **Used** | `Cargo.toml` (`lto = "fat"`, `codegen-units = 1`), `bench/competitors_ext/e2e_servers/Cargo.toml`, `bench/competitors_ext/codecs/Cargo.toml` |
| PGO + LLVM BOLT + PMU regression gates | **Used** | `scripts/pgo_bolt_gate.sh` (`-Cprofile-generate/use`, `llvm-profdata`, `llvm-bolt`), `scripts/perf_stat_gate.sh` |
| `mimalloc` allocator (opt-in bench-only) | **Used** | `bench/Cargo.toml` (`mimalloc` feature), `bench/competitors_ext/codecs/Cargo.toml`; excluded from library crates to preserve 0-dep `no_std` policy |
| `jemalloc` allocator | **Not Used** | Library crates are 0-dep `no_std` (H1 alloc-free; H2/H3 arena-reusing); `bench/` already provides opt-in `mimalloc` without adding a second C allocator |
| Embedded async runtime in core crates | **Not Used** | Violates `no_std` & 0-dep invariants; core crates stay sans-IO (`tokio` is opt-in: `marbhttp-h2/src/tokio_async.rs`, `marbhttp-h3/src/quinn_async.rs`) |
| Public Suffix List (PSL) in cookies | **Not Used** | Violates 0-dep `no_std` minimal-footprint policy; `marbhttp-header-secure/src/cookie.rs` delegates PSL domain checks to the application layer |

---

## 2. SIMD, Hardware & OS Primitives

| Item / Name | Status | Location (if Used) / Reason Not Used (if Not Used) |
|---|---|---|
| x86_64 SSE2 (`sse2`, 128-bit) | **Used** | `marbhttp-header/src/simd/lazy_scan.rs` (`Sse2Block`), `marbhttp-header/src/simd/uri_range.rs` (`load_range_masks_sse2`, `scan_reason_fast_sse2`, `host_valid_fast_sse2`) |
| x86_64 SSSE3 (`ssse3`, `pshufb`) | **Used** | `marbhttp-header/src/simd/uri_range.rs` (`nibble_lut_bad_128`) and SSE4.2 nibble-LUT paths in `marbhttp-header/src/simd/sse.rs` |
| x86_64 SSE4.2 (`sse4.2`, `x86-64-v2`) | **Used** | `marbhttp-header/src/simd/sse.rs` (`sse42_parse_headers_into`, `parse_header_block_sse42`, `checked_lookup_sse42`), `marbhttp-header/src/simd/uri_range.rs` |
| x86_64 AVX2 (`avx2`, 256-bit) | **Used** | `marbhttp-header/src/simd/avx2.rs`, `marbhttp-header/src/simd/lazy_scan.rs` (`Avx2Block`), `marbhttp-header/src/simd/uri_range.rs` |
| x86_64 BMI1 / BMI2 (`bmi1`, `bmi2`) | **Used** | `marbhttp-header/src/simd/dispatch.rs`, `marbhttp-header/src/simd/avx2.rs` (`x86-64-v3` tier + non-BMI AVX2 fallback verified in `.githooks/pre-push`) |
| x86_64 AVX-512F / BW / VL (`avx512bw`) | **Used** | `marbhttp-header/src/simd/avx512.rs`, `marbhttp-header/src/simd/lazy_scan.rs` (`Avx512Block`), `marbhttp-header/src/simd/uri_range.rs` (MSRV 1.89) |
| x86_64 AVX-512 VBMI (`VPERMB`) | **Not Used** | Existing 2-nibble `vpshufb` AVX-512BW LUTs cover 64B scanning on broader AVX-512 CPUs; tracked as a future option in `ref/standards/perf-and-simd-tech.md` |
| x86_64 GFNI (`VGF2P8AFFINEQB`) | **Not Used** | Requires Ice Lake+/Zen 4+ CPUs and extra dispatch complexity; current AVX2/AVX-512BW LUTs meet throughput targets without a 6th x86_64 tier |
| ARM64 NEON (`aarch64` `neon`, 128-bit) | **Used** | `marbhttp-header/src/simd/{neon.rs,uri_range.rs,lazy_scan.rs}` (`NeonBlock`); `88` `aarch64` `cfg` blocks & `6` NEON fns audited by `scripts/verify_guardrails.sh` |
| ARM SVE2 (`aarch64` `sve2` tier) | **Used** | `marbhttp-header/src/simd/{dispatch.rs,neon.rs}` (`FEAT_SVE2`, `allow_sve2_fast`, `parse_request_sve2`: NEON body under `sve2` tier; scalable intrinsics post-1.89) |
| SWAR (64-bit word-at-a-time portable) | **Used** | `marbhttp-header/src/scalar.rs`, `marbhttp-header/src/simd/dispatch.rs`, `marbhttp-header-secure/src/{lib.rs,websocket.rs,proxy_status.rs}` |
| `PCLMULQDQ` / `VPCLMULQDQ` / HW CRC32 | **Not Used** | `marbhttp-body` enforces `#![forbid(unsafe_code)]`; uses pure-safe 4-way slice-by-8 `CRC32_TABLES` (`marbhttp-body/src/codec.rs`) instead of `unsafe` intrinsics |
| x86 SHA-NI / ARMv8 SHA2 extensions | **Not Used** | `marbhttp-header-secure/src/sig_crypto.rs` and `marbhttp-body/src/digest.rs` enforce `#![forbid(unsafe_code)]`; portable FIPS 180-4 SHA-256/512 is used |
| Runtime CPU feature dispatch | **Used** | `marbhttp-header/src/simd/dispatch.rs` (`is_x86_feature_detected!` + cached atomic tier selection + `simd-tier-override` test feature) |
| GNU IFUNC dynamic dispatch | **Not Used** | ELF/glibc-only mechanism requiring `unsafe` linker attrs and incompatible with `no_std`/macOS/Windows; superseded by portable `dispatch.rs` atomic dispatch |
| Linux `epoll` non-blocking I/O | **Used** | `bench/src/epoll_util.rs` (`Epoll`, `EpollEvent`), `bench/src/httpbin_mh/mod.rs` (`serve_epoll`), `bench/src/bin/e2e_bench.rs` |
| Linux `io_uring` async ring I/O | **Not Used** | Core `marbhttp-*` crates are sans-IO `no_std` (no OS syscalls); bench servers use portable `epoll`/`kqueue` to avoid kernel/seccomp restrictions |
| BSD / macOS `kqueue` event loop | **Used** | `bench/src/httpbin_mh/kqueue.rs` (`serve_kqueue`), `bench/src/httpbin_mh/mod.rs` |
| `SO_REUSEPORT` multi-worker sockets | **Used** | `bench/src/epoll_util.rs` (`bind_reuseport_listener`), `bench/src/httpbin_mh/kqueue.rs`, `bench/src/httpbin_mh/mod.rs` (`--workers`) |
| `UDP_SEGMENT` (GSO) & `UDP_GRO` | **Used** | `marbhttp-h3/src/quic.rs` (`QuicGsoBatcher`, `QuicGroIter`), `marbhttp-h3/src/transport.rs`, `bench/src/bin/e2e_bench.rs` (`UdpOffloadSocket`), opt-in `quinn` |
| `writev` / `IoSlice` vectored I/O | **Used** | `marbhttp-header-secure/src/http1_encode.rs`, `marbhttp-body/src/{io.rs,lib.rs,multipart.rs,sse.rs,ndjson.rs}`, `marbhttp-h2/src/frame.rs`, `marbhttp-h3/src/lib.rs` |
| `eBPF` / `XDP` NIC filtering | **Not Used** | Out of scope for userspace sans-IO Rust libraries; requires privileged kernel loader; documented as an edge layer in `ref/standards/perf-and-simd-tech.md` |

---

## 3. Protocols & IETF / W3C / WHATWG Standards

### 3.1 Core HTTP, QUIC & Compression RFCs

| Item / Name | Status | Location (if Used) / Reason Not Used (if Not Used) |
|---|---|---|
| RFC 9110 — HTTP Semantics | **Used** | `marbhttp-header-secure/src/{validate.rs,types.rs,head.rs,range.rs,known_header.rs,trailer_allowlist.rs,redirect.rs,media.rs,cache.rs}`, `marbhttp-body/src/transcode.rs` |
| RFC 9111 — HTTP Caching | **Used** | `marbhttp-header-secure/src/cache.rs`, `marbhttp-header/src/cache.rs`, `bench/src/bin/rfc_conformance.rs` (`run_cache_tests_corpus`, `run_wpt_cache_corpus`) |
| RFC 9112 — HTTP/1.1 | **Used** | `marbhttp-header/src/{span.rs,simd.rs,lazy.rs}`, `marbhttp-header-secure/src/{validate.rs,http1_encode.rs}`, `marbhttp-body/src/lib.rs`, `marbhttp-body-secure/src/lib.rs` |
| RFC 9113 — HTTP/2 | **Used** | `marbhttp-h2/src/{lib.rs,frame.rs,lifecycle.rs,outbound.rs,h2c.rs,sched.rs}`, `marbhttp-h2/src/conn/{mod.rs,inbound.rs,outbound.rs,settings.rs}` |
| RFC 7540 — Legacy H2 Priority Trees | **Not Used** | Deprecated by RFC 9113 §5.3; superseded by RFC 9218 Extensible Prioritization (`marbhttp-h2/src/sched.rs`, `marbhttp-header-secure/src/priority.rs`) |
| RFC 7541 — HPACK Header Compression | **Used** | `marbhttp-h2/src/hpack/{decode.rs,encode.rs,table.rs}`, `marbhttp-header-secure/src/huffman.rs`, `bench/src/bin/rfc_conformance.rs` (`run_hpack_test_case_corpus`) |
| RFC 9114 — HTTP/3 | **Used** | `marbhttp-h3/src/{lib.rs,conn.rs,conn_state.rs,transport.rs,quinn_async.rs}`, `bench/src/bin/rfc_conformance.rs` (`run_rfc9114_h3spec_qpack`) |
| RFC 9204 — QPACK Header Compression | **Used** | `marbhttp-h3/src/{qpack.rs,qpack_enc.rs}`, `marbhttp-header-secure/src/{codec.rs,huffman.rs}`, `bench/src/bin/rfc_conformance.rs` (`run_qifs_corpus`) |
| RFC 9000 — QUIC Transport Framing | **Used** | `marbhttp-h3/src/{quic.rs,transport.rs}` (varints, packet headers, Initial 1200B & 3x anti-amplification, GSO/GRO coalescing) |
| RFC 9001 / 9002 — QUIC TLS & Loss Rec. | **Used** | Delegated via opt-in `marbhttp-h3/src/{transport.rs,quinn_async.rs}` (`quinn-proto`, `quinn`, `tokio-quiche`); core crate stays 0-dep `no_std` |
| RFC 1950 / 1951 / 1952 — Zlib/Deflate/Gzip | **Used** | `marbhttp-body/src/codec.rs`, `marbhttp-body-secure/src/lib.rs` (pure-safe streaming & one-shot codecs with bomb/ratio guards) |
| RFC 7932 — Brotli Compressed Data | **Used** | `marbhttp-body/src/brotli.rs` (embedded Appendix A static dictionary), `marbhttp-body-secure/src/lib.rs` |
| RFC 8878 — Zstandard Compression | **Used** | `marbhttp-body/src/zstd.rs` (FSE, Huffman, XXHash64, dictionaries), `marbhttp-body-secure/src/lib.rs` |

### 3.2 Modern HTTP Extensions, Proxying & Security RFCs

| Item / Name | Status | Location (if Used) / Reason Not Used (if Not Used) |
|---|---|---|
| RFC 3986 — URI Generic Syntax | **Used** | `marbhttp-header-secure/src/uri.rs`, `marbhttp-header/src/simd/uri_range.rs`, `bench/src/bin/rfc_conformance.rs` (`run_wpt_url_corpus`) |
| RFC 6265 / 6265bis — HTTP Cookies | **Used** | `marbhttp-header-secure/src/cookie.rs` (`CookieIter`, `SetCookie`, `SameSite`, `Partitioned`, `CookieJar`), `bench/src/bin/rfc_conformance.rs` |
| RFC 6266 / 8187 — `Content-Disposition` | **Used** | `marbhttp-header-secure/src/content_disposition.rs` (`filename*` ext-value decoding/encoding) |
| RFC 6455 / 7692 — WebSocket & Deflate | **Used** | `marbhttp-header-secure/src/websocket.rs` (Upgrade, §5 framing + SWAR mask, `WsCloseHandshake`), `marbhttp-body/src/{lib.rs,codec.rs}` (`ws_deflate`) |
| RFC 6797 — HSTS | **Used** | `marbhttp-header-secure/src/hsts.rs` (`Strict-Transport-Security`) |
| RFC 7239 — `Forwarded` Extension | **Used** | `marbhttp-header-secure/src/forwarded.rs` |
| RFC 7578 — `multipart/form-data` | **Used** | `marbhttp-body/src/multipart.rs`, `marbhttp-body-secure/src/multipart.rs` |
| RFC 7838 — `Alt-Svc` / H2 `ALTSVC` | **Used** | `marbhttp-header-secure/src/altsvc.rs`, `marbhttp-h2/src/conn/inbound.rs` |
| RFC 8288 — Web Linking (`Link`) | **Used** | `marbhttp-header-secure/src/link.rs` |
| RFC 8336 / 9412 — H2 & H3 `ORIGIN` Frame | **Used** | `marbhttp-header-secure/src/origin.rs`, `marbhttp-h2/src/conn/inbound.rs`, `marbhttp-h3/src/conn.rs` |
| RFC 8441 / 9220 — Extended `CONNECT` | **Used** | `marbhttp-h2/src/conn/outbound.rs` (`send_extended_connect_head`), `marbhttp-h3/src/conn.rs` (`with_enable_connect_protocol`) |
| RFC 8470 — Early Data (`425 Too Early`) | **Used** | `marbhttp-header-secure/src/early_data.rs`, `marbhttp-h2/src/lib.rs`, `marbhttp-h3/src/{lib.rs,quic.rs,conn.rs,transport.rs,quinn_async.rs}` |
| RFC 9209 — `Proxy-Status` Header | **Used** | `marbhttp-header-secure/src/proxy_status.rs`, `marbhttp-h3/src/masque.rs`, `bench/src/bin/rfc_conformance.rs` (`run_rfc9209_proxy_status_corpus`) |
| RFC 9211 / 9213 — `Cache-Status` / CDN | **Used** | `marbhttp-header-secure/src/cdn_cache.rs` (`CdnCacheControl`, `CacheStatusEntry`) |
| RFC 9218 — Extensible Prioritization | **Used** | `marbhttp-header-secure/src/priority.rs`, `marbhttp-h2/src/sched.rs`, `marbhttp-h3/src/conn.rs` |
| RFC 9221 — QUIC Unreliable Datagrams | **Used** | `marbhttp-h3/src/{transport.rs,conn.rs}` (underlying datagram framing for RFC 9297 H3 Datagrams; wire transport delegated to QUIC adapter) |
| RFC 9292 — Binary HTTP (`message/bhttp`) | **Used** | `marbhttp-header-secure/src/binary_http.rs` |
| RFC 9297 — HTTP Datagrams & Capsules | **Used** | `marbhttp-header-secure/src/codec.rs` (`capsule`), `marbhttp-h2/src/conn/inbound.rs`, `marbhttp-h3/src/{lib.rs,conn.rs,quinn_async.rs}` |
| RFC 9298 — MASQUE `connect-udp` | **Used** | `marbhttp-h3/src/masque.rs` (`ConnectUdpTarget`, `parse_connect_udp_request`), `marbhttp-header-secure/src/masque_ip.rs` (`expand_connect_udp_template`) |
| RFC 9368 — QUIC Compatible Version Neg. | **Used** | `marbhttp-h3/src/quic.rs` (`VersionInformation`, `select_compatible_version`), `bench/src/bin/rfc_conformance.rs` (`run_rfc9368_quic_cvn_corpus`) |
| RFC 9421 — HTTP Message Signatures | **Used** | `marbhttp-header-secure/src/http_sig.rs` (§2.5 signature-base), `marbhttp-header-secure/src/sig_crypto.rs` (pure-Rust HMAC-SHA256/512 & Ed25519) |
| RFC 9440 — `Client-Cert` Header Field | **Used** | `marbhttp-header-secure/src/client_cert.rs` (`ClientCert`, `ClientCertChain`) |
| RFC 9458 — Oblivious HTTP (OHTTP) | **Used** | `marbhttp-header-secure/src/ohttp.rs` (`OhttpKeyConfig`, `OhttpEncapsulatedRequest`, `OhttpEncapsulatedResponse`), `bench/src/bin/rfc_conformance.rs` |
| RFC 9180 — HPKE AEAD Cryptography | **Not Used** | Zero-dep `no_std` policy excludes HPKE AEAD crypto; `marbhttp-header-secure/src/ohttp.rs` handles RFC 9458 wire framing and delegates RFC 9180 AEAD to caller |
| RFC 9484 — MASQUE `connect-ip` + ICMP | **Used** | `marbhttp-header-secure/src/masque_ip.rs` (IP/ICMP validation & builders), `marbhttp-h3/src/masque.rs` (`ConnectIpSession`, `IpCapsule`) |
| RFC 9530 — Digest Fields (`Content-Digest`) | **Used** | `marbhttp-header-secure/src/digest.rs`, `marbhttp-body/src/digest.rs`, `marbhttp-body-secure/src/digest.rs` (SHA-256/512 + `Unencoded-Digest`) |
| RFC 9651 — Structured Field Values (obsoletes RFC 8941) | **Used** | `marbhttp-header-secure/src/priority.rs` (`pub mod sfv`), `bench/src/bin/rfc_conformance.rs` (`run_structured_fields_corpus`) |
| RFC 9842 — Compression Dict Transport | **Used** | `marbhttp-header-secure/src/compression_dict.rs`, `marbhttp-body/src/codec.rs` (`dcb`/`dcz`), `marbhttp-body/src/{brotli.rs,zstd.rs}` |
| `draft-ietf-httpbis-unencoded-digest` | **Used** | `marbhttp-header-secure/src/digest.rs` (`UnencodedDigest`, `WantUnencodedDigest`), `marbhttp-body/src/digest.rs` |
| `draft-ietf-webtrans-http3` (Draft-15) | **Used** | `marbhttp-h3/src/{webtransport.rs,conn.rs,conn_state.rs,transport.rs,quinn_async.rs}` |
| `draft-ietf-webtrans-http2` | **Used** | `marbhttp-h2/src/webtransport.rs` (`WtCapsule`, `WebTransportSession`, `OriginPolicy`) |
| `draft-ietf-quic-qlog-main-schema` & `draft-ietf-quic-qlog-h3-events` | **Used** | `marbhttp-h3/src/qlog.rs` (`H3QlogObserver`), `bench/src/bin/proto_harness.rs` (`--emit-qlog`, `--emit-h3i-qlog`) |
| `draft-ietf-masque-connect-udp-listen` / `connect-ethernet` / `quic-proxy` | **Not Used** | Pre-RFC drafts not yet finalized; `marbhttp-h3/src/masque.rs` implements published RFC 9298 & RFC 9484 |
| `draft-ietf-httpbis-resumable-upload` / `incremental` / `safe-method-w-body` | **Not Used** | Pre-RFC `httpbis` drafts without finalized typed headers (`QUERY` parses as generic token); `ref/standards/README.md` |
| `draft-ietf-quic-multipath` | **Not Used** | Transport-layer packet scheduling belongs in QUIC transport adapters (`quinn`/`tokio-quiche`), not in sans-IO `marbhttp-h3` |

### 3.3 W3C & WHATWG Web Standards

| Item / Name | Status | Location (if Used) / Reason Not Used (if Not Used) |
|---|---|---|
| WHATWG Fetch (Headers, CORS, Metadata) | **Used** | `marbhttp-header-secure/src/{cors.rs,origin.rs,browser_sec.rs,validate.rs}`, `bench/src/bin/rfc_conformance.rs` (WPT `cors`/`fetch-headers`/`fetch-metadata`) |
| W3C Content Security Policy (CSP) | **Used** | `marbhttp-header-secure/src/csp.rs`, `bench/src/bin/rfc_conformance.rs` (`run_wpt_csp_corpus`) |
| W3C Subresource Integrity (SRI) | **Not Used** | HTML element attribute enforced by browsers, not an HTTP wire header; HTTP integrity uses RFC 9530 (`marbhttp-header-secure/src/digest.rs`) |
| W3C Permissions-Policy | **Used** | `marbhttp-header-secure/src/browser_sec.rs` (`PermissionsPolicy`), `bench/src/bin/rfc_conformance.rs` (`run_wpt_permissions_policy_corpus`) |
| COOP / COEP / CORP / `Sec-Fetch-*` | **Used** | `marbhttp-header-secure/src/browser_sec.rs` (`CrossOriginOpenerPolicy`, `CrossOriginEmbedderPolicy`, `CrossOriginResourcePolicy`, `SecFetch*`) |
| W3C Referrer-Policy & `Clear-Site-Data` | **Used** | `marbhttp-header-secure/src/browser_sec.rs` (`ReferrerPolicy`, `ClearSiteData`), `bench/src/bin/rfc_conformance.rs` |
| WHATWG MIME Sniffing | **Used** | `marbhttp-header-secure/src/media.rs`, `marbhttp-header-secure/src/browser_sec.rs` (`XContentTypeOptions`), `bench/src/bin/rfc_conformance.rs` |
| W3C Trace Context & Baggage | **Used** | `marbhttp-header-secure/src/trace_context.rs` (`traceparent`/`tracestate`), `marbhttp-header-secure/src/baggage.rs`, `bench/src/bin/rfc_conformance.rs` |
| W3C Server-Timing | **Used** | `marbhttp-header-secure/src/server_timing.rs`, `bench/src/bin/rfc_conformance.rs` (`run_wpt_server_timing_corpus`) |
| WHATWG Server-Sent Events (SSE) | **Used** | `marbhttp-body/src/sse.rs`, `marbhttp-body-secure/src/sse.rs`, `bench/src/bin/rfc_conformance.rs` (`run_wpt_eventsource_corpus`) |
| WHATWG `application/x-www-form-urlencoded` | **Used** | `marbhttp-body/src/form.rs`, `marbhttp-body-secure/src/form.rs` |
| NDJSON streaming framing | **Used** | `marbhttp-body/src/ndjson.rs` |
| WHATWG URL IDNA / Punycode quirks | **Not Used** | Unicode IDNA tables violate 0-dep `no_std` footprint goals; `marbhttp-header-secure/src/uri.rs` enforces strict RFC 3986 ASCII/percent-encoded syntax |

---

## 4. Security Certifications, Compliance & Threat Models

| Item / Name | Status | Location (if Used) / Reason Not Used (if Not Used) |
|---|---|---|
| OWASP ASVS 5.0 (`V1.2.6`, `V2.2.1`, `V3.3/3.4`, `V4`, `V11`, `V13.4.1`, `V14.2.2`, `V15`) | **Used** | `ref/standards/{certifications-and-security.md,compliance-traceability.md}`, `scripts/verify_guardrails.sh` |
| OWASP ASVS 4.0.3 (legacy IDs) | **Not Used** | Explicitly deprecated & banned from `owasp_asvs_5` JSON fields (asserted absent by `rfc_conformance.rs` and `run_security_verify.sh --self-test`) |
| OWASP API Security Top 10 (2023) | **Used** | Protocol controls (`API2`, `API4`, `API7`, `API8`) mapped in `ref/standards/certifications-and-security.md` across `header-secure`, `body-secure`, `h2`, `h3` |
| CWE-444 — HTTP Request Smuggling | **Used** | `marbhttp-header-secure/src/validate.rs`, `marbhttp-body-secure/src/lib.rs`, `verification/rattle/anti_smuggling_contracts/src/lib.rt`, `bench/src/bin/sec_diff.rs` |
| CWE-113 — CRLF / Header Injection | **Used** | `marbhttp-header-secure/src/{header_map.rs,typed.rs,http1_encode.rs,cookie.rs,redirect.rs,cors.rs,csp.rs,browser_sec.rs}`, `bench/src/kani_proofs.rs` |
| CWE-400/409/770 (`CVE-2023-44487`) — DoS & Bombs | **Used** | `marbhttp-body/src/codec.rs`, `marbhttp-body-secure/src/{lib.rs,timeout.rs}`, `marbhttp-h2/src/conn/`, `marbhttp-h3/src/{conn.rs,qpack.rs,quic.rs}` |
| CWE-755 — Panic / Crash DoS on Malformed Wire Input | **Used** | `scripts/verify_guardrails.sh` (0 `.unwrap()`/`todo!` in `marbhttp-*/src/` & 0 hot-path panics), `bench/src/bin/{difffuzz.rs,fuzz_all.rs}` |
| CWE-918 — SSRF (URI/redirect layer) | **Used** | `marbhttp-header-secure/src/{uri.rs,redirect.rs}` (rejects backslash/userinfo confusion, port overflow, traversal); egress CIDR/DNS checks stay app-layer |
| CWE-20 (Input) & CWE-208 (Timing) | **Used** | `marbhttp-header-secure/src/{validate.rs,base64.rs,sig_crypto.rs}`, `marbhttp-body-secure/src/digest.rs` (`constant_time_eq`) |
| NIST SP 800-53 Rev. 5 (`SI-10/16`, `SC-5/13`) & SP 800-90 | **Used** | `ref/standards/certifications-and-security.md`, `marbhttp-header-secure/src/lib.rs` (`seed_intmap_entropy`), `scripts/verify_guardrails.sh` |
| NIST SSDF (SP 800-218 v1.1 `PW.4/6/7/8`) | **Used** | Zero-dep supply chain, locked `Cargo.lock`, `.githooks/{pre-commit,pre-push}`, `scripts/verify_guardrails.sh`, `ref/standards/compliance-traceability.md` |
| ISO/IEC/IEEE 29119-2 / 29119-4 Testing | **Used** | `ref/standards/certifications-and-security.md`, `scripts/verify_guardrails.sh`, `bench/src/bin/rfc_conformance.rs`, `bench/verify/run_security_verify.sh` |
| FIPS 140-3 & FIPS 180-4 (SHA-256/512, CT, Zeroize) | **Used** | `marbhttp-body/src/digest.rs`, `marbhttp-body-secure/src/digest.rs` (`constant_time_eq`), `marbhttp-header-secure/src/{sig_crypto.rs,base64.rs,auth.rs}` |
| Full FIPS 140-3 CMVP & `write_volatile` | **Not Used** | `#![forbid(unsafe_code)]` bans `write_volatile` and 0-dep `no_std` excludes TLS/AEAD; pair `marbhttp-*` with `aws-lc-rs`/`BoringSSL` at app boundary |
| RFC MUST/MUST NOT Traceability & JSON | **Used** | `ref/standards/{README.md,compliance-traceability.md}`, `scripts/verify_guardrails.sh`, `bench/src/bin/rfc_conformance.rs`, `bench/verify/run_security_verify.sh` |

---

## 5. Formal Verification, Sanitizers & Fuzzing Tools

| Item / Name | Status | Location (if Used) / Reason Not Used (if Not Used) |
|---|---|---|
| Stage 1 AnTT (`anthropics/rattle` `antt`) | **Used** | `verification/antt/src/` (`21` `.antt` modules, `5,723` LOC, `537` `pub` decls), `verification/antt/setup_antt.sh`, `verification/antt/antt-project.json` |
| Stage 2 Rattle + Bazel (`verification/rattle/`) | **Used** | `verification/rattle/` (`18` crates, `3,020` specs, `2,842` kernels, `54` `.antt`, `9,344/9,344` live diff, `antt_contracts_to_rust.py`) |
| Kani Rust Verifier (`cargo-kani`) | **Used** | `bench/src/kani_proofs.rs` (`102` harnesses) + `marbhttp-header/src/kani_proofs.rs` (`40` harnesses = `142` total), audited by `scripts/verify_guardrails.sh` |
| Miri + Strict Provenance (`-Zmiri-strict-provenance`) | **Used** | `scripts/miri_verify.sh` (`--check-targets`, `--quick`, `--full`), `scripts/verify_guardrails.sh` (`--strict-provenance-zero`), `.githooks/pre-push` |
| CBMC (C Bounded Model Checker) | **Used** | `bench/verify/c_abi_oracle.c` (`cbmc_harness_quic_varint`, `cbmc_harness_h1_request_head`), wired in `bench/verify/run_security_verify.sh` |
| Valgrind (`--leak-check=full`) | **Used** | `bench/verify/run_security_verify.sh` (runs `proto_harness --self-test` and `c_abi_oracle` when installed) |
| `libFuzzer` / `cargo-fuzz` (`libfuzzer-sys`) | **Used** | `fuzz/` (`11` targets, `5` dicts, `132` seeds incl. `89` RFC, `fuzz/src/{mutators.rs,wire_stateful.rs}`) + `marbhttp-header/fuzz/` (`1` target = `12` total) |
| ASan (`-Zsanitizer=address`) | **Used** | `bench/verify/run_security_verify.sh` (nightly ASan + libFuzzer runs) and `README.md` local sanitizer command |
| UBSan (`-fsanitize=undefined`) | **Used** | `bench/verify/run_security_verify.sh` (C ABI oracle `bench/verify/c_abi_oracle.c` & native harnesses when Clang/GCC UBSan is installed) |
| MSan (`-Zsanitizer=memory`) | **Not Used** | Requires full instrumented `std`/libc rebuild on nightly; uninitialized-memory soundness (`InitBuf`/SIMD) is verified by Miri + Kani (`marbhttp-header/src/kani_proofs.rs`) |
| TSan (`-Zsanitizer=thread`) | **Not Used** | All 6 core `marbhttp-*` crates are single-threaded sans-IO state machines; atomic SIMD dispatch ordering is verified under Miri in `scripts/miri_verify.sh` |
| LSan (`-Zsanitizer=leak`) | **Not Used** | `#![forbid(unsafe_code)]` in 5/6 crates, Miri on `marbhttp-header` SIMD, ASan/UBSan, and Valgrind `--leak-check=full` (`bench/verify/run_security_verify.sh`) |
| `Loom` / `Shuttle` (concurrency checkers) | **Not Used** | Core `marbhttp-*` crates are sans-IO single-threaded state machines without locks/threads; only atomic SIMD cache in `marbhttp-header/src/simd/dispatch.rs` |
| `Proptest` / `QuickCheck` / `Bolero` (property testing) | **Not Used** | Zero-dep core crates; property coverage uses `difffuzz`, `fuzz_all`, `sec_diff`, `12` `cargo-fuzz` targets, and `142` Kani harnesses |
| `cargo-mutants` (mutation testing) | **Not Used** | Correctness is verified via AnTT/Rattle `2,842` differential kernels, `142` Kani proofs, `350+` RFC checks, and `35` official corpora rather than mutation runs |
| Verus (`verus-lang/verus`) | **Not Used** | Deductive proofs are standardized on Staged AnTT + Rattle (`verification/`) and Kani (`142` harnesses); a parallel Verus toolchain would duplicate specs |
| Prusti (`viperproject/prusti-dev`) | **Not Used** | Superseded by AnTT/Rattle + Kani; Prusti lacks support for Rust edition 2024 / MSRV 1.89 and low-level SIMD intrinsics |
| DaeDaLus (`GaloisInc/daedalus`) | **Not Used** | Generates external C++/Haskell parsers rather than verifying hand-tuned zero-dep `no_std` Rust SIMD parsers |
| EverParse (`project-everest/everparse`) | **Not Used** | Targets F*/Low*-generated C parsers; incompatible with `marbhttp-*`'s pure-safe Rust (`#![forbid(unsafe_code)]`) and SIMD architecture |
| Hammer / Nail (parser combinators/gens) | **Not Used** | C-based parser-combinator / binary-format frameworks unsuitable for zero-dep `#![forbid(unsafe_code)]` Rust crates |
| KLEE (LLVM symbolic execution) | **Not Used** | Targets C/LLVM bitcode with heavy libc modeling; Rust bounded model checking is covered by Kani (`142` harnesses) and CBMC on `c_abi_oracle.c` |
| Frama-C (ACSL C analyzer) | **Not Used** | C-only static/deductive verifier; `marbhttp-*` is pure Rust (C usage is limited to the 218-line CBMC oracle `bench/verify/c_abi_oracle.c`) |
| AFL++ (`cargo-afl` / `afl-fuzz`) | **Not Used** | Detected only in `bench/verify/run_security_verify.sh`; coverage fuzzing uses `cargo-fuzz`/`libFuzzer` (`12` targets) + deterministic `difffuzz`/`fuzz_all` |
| `honggfuzz` (`cargo-hfuzz`) | **Not Used** | Detected only in `bench/verify/run_security_verify.sh`; superseded by the `12`-target `cargo-fuzz`/`libFuzzer` suite to avoid duplicating fuzz manifests |
| LibAFL / LibAFLstar | **Not Used** | Inventory-only in `run_security_verify.sh`; custom mutation/stateful fuzzing uses `fuzz/src/{mutators.rs,wire_stateful.rs}`, `bench/src/{diff_oracle.rs,stateful_fuzz.rs}` |
| Nautilus / GrammarMutator / Gramatron / `dippy_gram` | **Not Used** | Inventory-only in `run_security_verify.sh`; grammar fuzzing uses `fuzz/src/mutators.rs`, `fuzz/dict/`, `bench/verify/http_grammar.abnf` |
| AFLNet / StateAFL / NSFuzz / ChatAFL / ProFuzzBench | **Not Used** | Inventory-only in `run_security_verify.sh`; heavy stacks avoided; stateful fuzzing uses `bench/src/stateful_fuzz.rs` & `fuzz/src/wire_stateful.rs` |
| QuicDrawH3 / QUIC-Fuzz / QUIC-Ivy / QUIC-Tracker | **Not Used** | Inventory-only in `run_security_verify.sh`; academic QUIC fuzzers not bundled; vectors run in `sec_diff`, `fuzz_stateful_quic`, `rfc_conformance` |
| ClusterFuzz / OSS-Fuzz | **Not Used** | External Google cloud infrastructure outside the local repo; the `12` `cargo-fuzz` targets in `fuzz/` and `marbhttp-header/fuzz/` are OSS-Fuzz ready |
| Peach Fuzzer / Black Duck Defensics | **Not Used** | Commercial/proprietary closed-source fuzzing platforms incompatible with open-source, self-contained local verification |

---

## 6. Test Types, Conformance Harnesses & Official Corpora

### 6.1 Test Types & Verification Tiers

| Item / Name | Status | Location (if Used) / Reason Not Used (if Not Used) |
|---|---|---|
| Unit tests (`cargo test --lib`, `#[cfg(test)]`) | **Used** | Workspace `cargo test --lib` across all 6 library crates + `bench/src/{lib.rs,bytesink_mono.rs,kani_proofs.rs,parser_competitors.rs,httpbin_mh/,bin/}` |
| Integration tests (`tests/`) | **Used** | `marbhttp-header/tests/{integration.rs,cases/}`, `marbhttp-{header-secure,body,body-secure,h2,h3}/tests/`, `bench/tests/` |
| Doc tests (`cargo test --doc`) | **Used** | Parallel merged `rustdoc --test` across all 6 library crates in `scripts/test_debug_fast.sh` (`--doc-only`) & `scripts/run_no_std_tests.sh` |
| Fast parallel debug test runner | **Used** | `scripts/test_debug_fast.sh` (single `--no-run` build + LPT parallel test execution + content-hashed doctest cache; wired in `.githooks/pre-push`) |
| `no_std` tests (`--no-default-features`) | **Used** | `scripts/run_no_std_tests.sh`, `.githooks/pre-push` (split H1 vs H2/H3 `--no-default-features` + `--features alloc` + `--doc-only --no-default-features`) |
| Isolated feature-matrix tests | **Used** | `scripts/run_no_std_tests.sh`, `.githooks/pre-push` (`tokio-async`, `quinn`, `quinn-proto`, `tokio-quiche`, `simd-tier-override`, `h3-quic`, `mimalloc`) |
| Pairwise codec & feature tests | **Used** | `scripts/_compliance_common.sh` & `scripts/run_no_std_tests.sh` (`deflate,brotli`, `deflate,zstd`, `brotli,zstd` on `body*`; pairwise `header-secure` features) |
| Pairwise codec roundtrip/interop tests | **Used** | `bench/competitors_ext/codecs/`, `bench/competitors_ext/run_codecs.sh` (`marbhttp-body` vs `flate2`/`zlib-ng`, `brotli`, `zstd`) |
| SIMD tier-parity & boundary-length tests | **Used** | `marbhttp-header/tests/{common/tiers.rs,cases/simd_parity.rs,cases/simd_tier_parity_and_bailout.rs}`, `.githooks/pre-push` (Scalar/SSE4.2/AVX2/AVX-512/NEON) |
| Harness & tooling self-tests | **Used** | `bench/competitors_ext/test_*.sh`, `bench/competitors_ext/test_merge_report.py`, `bench/rattle-benchmark/tools/{run_tests.py,test_tools.py}` |

### 6.2 Built-in Conformance, Differential & Parity Harnesses

| Item / Name | Status | Location (if Used) / Reason Not Used (if Not Used) |
|---|---|---|
| `rfc_conformance` (`350+` checks + `35` corpora) | **Used** | `bench/src/bin/rfc_conformance.rs` (built-in RFC suites, loopback H1/`h2c`/UDP H3/WT, `--corpora-dir`, `--strict`, `--json`) |
| `rattle_differential` (`244/244` tests) | **Used** | `bench/tests/rattle_differential.rs`, `bench/build.rs` (compiles all `18` `.rt` crates and diffs `2,842` kernels vs live `marbhttp-*`) |
| `sec_diff` (anti-smuggling differential oracle) | **Used** | `bench/src/bin/sec_diff.rs`, `bench/src/diff_oracle.rs` (10 `ORACLE_MODES` monotonicity & smuggling parity) |
| `difffuzz` (seeded grammar/byte diff-fuzzer) | **Used** | `bench/src/bin/difffuzz.rs`, `bench/src/diff_oracle.rs` |
| `fuzz_all` (stateful fuzz + Kani replay) | **Used** | `bench/src/bin/fuzz_all.rs`, `bench/src/stateful_fuzz.rs`, `bench/src/kani_proofs.rs` |
| `proto_harness` (H1/h2c/H3/QUIC/qlog harness) | **Used** | `bench/src/bin/proto_harness.rs` (`--tcp-server`, `--h2-tcp-server`, `--h3-quic-server`, `--quic-interop-endpoint`, `--emit-h3i-qlog`) |
| `httpbin_mh` & `httpbin` (`122` tests) | **Used** | `bench/src/bin/httpbin_mh.rs`, `bench/src/httpbin_mh/`, `bench/tests/{httpbin_mh_smoke.rs,httpbin_mh_parity.rs}`, `bench/rattle-benchmark/test_httpbin.py` |
| `judge.py` parity corpus (`505+505`) | **Used** | `bench/rattle-benchmark/{corpus.jsonl,corpus-holdout.jsonl,tools/judge.py}`, driven by `scripts/_compliance_common.sh` |
| `go-httpbin` (`mccutchen/go-httpbin`) | **Used** | `scripts/_compliance_common.sh` (`mh_resolve_go_httpbin_bin`, `HTTPBIN_REF_BACKEND=go-httpbin`), `bench/verify/run_security_verify.sh` (live diff backend) |
| `h2spec` (`summerwind/h2spec`) | **Used** | `bench/src/bin/rfc_conformance.rs` (`run_external_h2spec`), `bench/src/bin/proto_harness.rs` (`--h2-tcp-server`), `bench/verify/run_security_verify.sh` |
| `h3spec` (`kazu-yamamoto/h3spec`) | **Used** | Pinned corpus in `bench/verify/fetch_official_corpora.sh` + `rfc_conformance.rs` (`run_h3spec_corpus`); live QUIC runner in `bench/verify/run_security_verify.sh` |
| `h3i` (`cloudflare/quiche` interactive H3) | **Used** | Wired in `bench/verify/run_security_verify.sh` (`run_h3i_against_server`) against `proto_harness --h3-quic-server` with `--emit-h3i-qlog` |
| `h1spec` & H1 wire oracle (RFC 9112 TCP probe) | **Used** | `bench/src/bin/rfc_conformance.rs` (`run_rfc9110_9111_9112_h1spec`) + `bench/verify/run_security_verify.sh` (`run_h1_wire_conformance_oracle` & `h1spec`) |
| `ls-qpack` (`interop-decode` wire oracle) | **Used** | Wired in `bench/verify/run_security_verify.sh` (`LS_QPACK_ORACLE`) + built-in QPACK differential coverage in `bench/src/bin/rfc_conformance.rs` |
| QUIC / WebTransport Interop Runner | **Used** | `bench/src/bin/proto_harness.rs` (`--quic-interop-endpoint`) + `prepare_quic_interop_adapter` in `bench/verify/run_security_verify.sh` |
| `qlog` / `qvis` trace emission | **Used** | `marbhttp-h3/src/qlog.rs` (`H3QlogObserver`), `bench/src/bin/proto_harness.rs` (`--emit-qlog`, `--emit-h3i-qlog`) |

### 6.3 Thirty-Five Synchronized Official Upstream Corpora (`bench/verify/fetch_official_corpora.sh`)

All 34 pinned fetches (35 synchronized suites, expanding `wpt-cookies-cors` into `wpt-cookies` + `wpt-cors`) are
fetched by `bench/verify/fetch_official_corpora.sh`, executed by `bench/src/bin/rfc_conformance.rs --corpora-dir`,
and 1:1 verified by `scripts/verify_guardrails.sh`:

| # | Official Corpus / Suite | Status | Location in `mustafa-phd/mh` |
|---|---|---|---|
| 1 | `http2jp/hpack-test-case` (RFC 7541) | **Used** | `bench/verify/fetch_official_corpora.sh`, `bench/src/bin/rfc_conformance.rs` (`run_hpack_test_case_corpus`) |
| 2 | `httpwg/structured-field-tests` (RFC 9651/9218) | **Used** | `bench/verify/fetch_official_corpora.sh`, `bench/src/bin/rfc_conformance.rs` (`run_structured_fields_corpus`) |
| 3 | WPT `urltestdata.json` (`wpt-url`) | **Used** | `bench/verify/fetch_official_corpora.sh`, `bench/src/bin/rfc_conformance.rs` (`run_wpt_url_corpus`) |
| 4 | `qpackers/qifs` (RFC 9204 QPACK vectors) | **Used** | `bench/verify/fetch_official_corpora.sh`, `bench/src/bin/rfc_conformance.rs` (`run_qifs_corpus`) |
| 5 | `narfindustries/http-garden` (smuggling corpus) | **Used** | `bench/verify/fetch_official_corpora.sh`, `bench/src/bin/rfc_conformance.rs` (`run_http_garden_corpus`) |
| 6 | `nodejs/llhttp` (HTTP/1.1 parser fixtures) | **Used** | `bench/verify/fetch_official_corpora.sh`, `bench/src/bin/rfc_conformance.rs` (`run_llhttp_corpus`) |
| 7 | WPT `eventsource/resources/` (`wpt-eventsource`) | **Used** | `bench/verify/fetch_official_corpora.sh`, `bench/src/bin/rfc_conformance.rs` (`run_wpt_eventsource_corpus`) |
| 8 | `kazu-yamamoto/h3spec` (H3/QPACK vectors) | **Used** | `bench/verify/fetch_official_corpora.sh`, `bench/src/bin/rfc_conformance.rs` (`run_h3spec_corpus`) |
| 9a | WPT `cookies/` (`wpt-cookies`) | **Used** | `bench/verify/fetch_official_corpora.sh`, `bench/src/bin/rfc_conformance.rs` (`run_wpt_cookies_corpus`) |
| 9b | WPT `cors/` (`wpt-cors`) | **Used** | `bench/verify/fetch_official_corpora.sh`, `bench/src/bin/rfc_conformance.rs` (`run_wpt_cors_corpus`) |
| 10 | `http-tests/cache-tests` (RFC 9111 caching) | **Used** | `bench/verify/fetch_official_corpora.sh`, `bench/src/bin/rfc_conformance.rs` (`run_cache_tests_corpus`) |
| 11 | WPT `fetch/api/headers/` (`wpt-fetch-headers`) | **Used** | `bench/verify/fetch_official_corpora.sh`, `bench/src/bin/rfc_conformance.rs` (`run_wpt_fetch_headers_corpus`) |
| 12 | WPT `mimesniff/mime-types/resources/` | **Used** | `bench/verify/fetch_official_corpora.sh`, `bench/src/bin/rfc_conformance.rs` (`run_wpt_mimesniff_corpus`) |
| 13 | WPT `fetch/range/` (`wpt-range`) | **Used** | `bench/verify/fetch_official_corpora.sh`, `bench/src/bin/rfc_conformance.rs` (`run_wpt_range_corpus`) |
| 14 | WPT `fetch/http-cache/` (`wpt-cache`) | **Used** | `bench/verify/fetch_official_corpora.sh`, `bench/src/bin/rfc_conformance.rs` (`run_wpt_cache_corpus`) |
| 15 | WPT `content-security-policy/` (`wpt-csp`) | **Used** | `bench/verify/fetch_official_corpora.sh`, `bench/src/bin/rfc_conformance.rs` (`run_wpt_csp_corpus`) |
| 16 | WPT `referrer-policy/` (`wpt-referrer`) | **Used** | `bench/verify/fetch_official_corpora.sh`, `bench/src/bin/rfc_conformance.rs` (`run_wpt_referrer_corpus`) |
| 17 | `w3c/trace-context` (`w3c-trace-context`) | **Used** | `bench/verify/fetch_official_corpora.sh`, `bench/src/bin/rfc_conformance.rs` (`run_w3c_trace_context_corpus`) |
| 18 | WPT `clear-site-data/` (`wpt-clear-site-data`) | **Used** | `bench/verify/fetch_official_corpora.sh`, `bench/src/bin/rfc_conformance.rs` (`run_wpt_clear_site_data_corpus`) |
| 19 | WPT `html/cross-origin-opener-policy/` (`coop`) | **Used** | `bench/verify/fetch_official_corpora.sh`, `bench/src/bin/rfc_conformance.rs` (`run_wpt_coop_corpus`) |
| 20 | WPT `html/cross-origin-embedder-policy/` (`coep`) | **Used** | `bench/verify/fetch_official_corpora.sh`, `bench/src/bin/rfc_conformance.rs` (`run_wpt_coep_corpus`) |
| 21 | WPT `fetch/metadata/` (`wpt-fetch-metadata`) | **Used** | `bench/verify/fetch_official_corpora.sh`, `bench/src/bin/rfc_conformance.rs` (`run_wpt_fetch_metadata_corpus`) |
| 22 | WPT `permissions-policy/` | **Used** | `bench/verify/fetch_official_corpora.sh`, `bench/src/bin/rfc_conformance.rs` (`run_wpt_permissions_policy_corpus`) |
| 23 | WPT `server-timing/` (`wpt-server-timing`) | **Used** | `bench/verify/fetch_official_corpora.sh`, `bench/src/bin/rfc_conformance.rs` (`run_wpt_server_timing_corpus`) |
| 24 | WPT `websockets/` (`wpt-websockets`) | **Used** | `bench/verify/fetch_official_corpora.sh`, `bench/src/bin/rfc_conformance.rs` (`run_wpt_websockets_corpus`) |
| 25 | WPT `fetch/compression-dictionary/` | **Used** | `bench/verify/fetch_official_corpora.sh`, `bench/src/bin/rfc_conformance.rs` (`run_wpt_compression_dictionary_corpus`) |
| 26 | WPT `urlpattern/resources/` (`wpt-urlpattern`) | **Used** | `bench/verify/fetch_official_corpora.sh`, `bench/src/bin/rfc_conformance.rs` (`run_wpt_urlpattern_corpus`) |
| 27 | WPT `fetch/nosniff/` (`wpt-nosniff`) | **Used** | `bench/verify/fetch_official_corpora.sh`, `bench/src/bin/rfc_conformance.rs` (`run_wpt_nosniff_corpus`) |
| 28 | WPT `fetch/content-length/` (`wpt-content-length`) | **Used** | `bench/verify/fetch_official_corpora.sh`, `bench/src/bin/rfc_conformance.rs` (`run_wpt_content_length_corpus`) |
| 29 | WPT `fetch/content-type/` (`wpt-content-type`) | **Used** | `bench/verify/fetch_official_corpora.sh`, `bench/src/bin/rfc_conformance.rs` (`run_wpt_content_type_corpus`) |
| 30 | WPT `fetch/stale-while-revalidate/` | **Used** | `bench/verify/fetch_official_corpora.sh`, `bench/src/bin/rfc_conformance.rs` (`run_wpt_stale_while_revalidate_corpus`) |
| 31 | WPT `fetch/content-disposition/` | **Used** | `bench/verify/fetch_official_corpora.sh`, `bench/src/bin/rfc_conformance.rs` (`run_wpt_content_disposition_corpus`) |
| 32 | IETF RFC 9458 (`rfc9458-ohttp`) | **Used** | `bench/verify/fetch_official_corpora.sh`, `bench/src/bin/rfc_conformance.rs` (`run_rfc9458_ohttp_corpus`) |
| 33 | IETF RFC 9368 (`rfc9368-quic-cvn`) | **Used** | `bench/verify/fetch_official_corpora.sh`, `bench/src/bin/rfc_conformance.rs` (`run_rfc9368_quic_cvn_corpus`) |
| 34 | IETF RFC 9209 (`rfc9209-proxy-status`) | **Used** | `bench/verify/fetch_official_corpora.sh`, `bench/src/bin/rfc_conformance.rs` (`run_rfc9209_proxy_status_corpus`) |

### 6.4 Evaluated External Differential Parser & Smuggling/Desync Suites Not Directly Executed

| Item / Name | Status | Location (if Used) / Reason Not Used (if Not Used) |
|---|---|---|
| `Http11Probe` | **Not Used** | Inventory-only in `bench/verify/run_security_verify.sh`; equivalent RFC 9112 edge-case vectors run in `bench/src/bin/rfc_conformance.rs` |
| `quic-go/qpack` vectors | **Not Used** | Inventory-only in `run_security_verify.sh`; QPACK interop uses pinned `qpackers/qifs` + `ls-qpack` (`interop-decode`) without a Go toolchain dep |
| PortSwigger HTTP Request Smuggler | **Not Used** | Burp Suite GUI extension not runnable headless; equivalent CL.TE/TE.CL/TE.TE/H2 vectors run in `bench/src/bin/sec_diff.rs` and `http-garden` |
| `aws/http-desync-guardian` | **Not Used** | External proxy binary (inventory-only in `run_security_verify.sh`); equivalent desync invariants run in `marbhttp-header-secure/src/validate.rs` & `sec_diff` |
| `BishopFox/h2csmuggler` | **Not Used** | External Python exploit script targeting live proxies; `h2c` upgrade/smuggling invariants run in `marbhttp-h2/src/h2c.rs` and `sec_diff` |
| `neex/http2smugl` / `c0nrad/http2fuzz` | **Not Used** | External live-target H2 tools (inventory-only in `run_security_verify.sh`); covered in-process by `sec_diff` and `fuzz/fuzz_targets/fuzz_stateful_h2.rs` |
| `HTTPWookiee` / `smugglex` / `Smuggler` | **Not Used** | External black-box H1 smuggling scanners (inventory-only in `run_security_verify.sh`); equivalent vectors run deterministically in `sec_diff` and `http-garden` |
| FRAMESHIFTER / T-Reqs / HDiff / Mecone | **Not Used** | Academic proxy differential fuzzers needing live proxy farms (inventory-only in `run_security_verify.sh`); covered by `http-garden`, `sec_diff`, `difffuzz` |
| Gudifu / Prism / HDHUNTER / Narcissus / PulseParse | **Not Used** | Academic parser-differential prototypes not packaged for Rust CI (inventory-only in `run_security_verify.sh`); covered by `bench/src/diff_oracle.rs` |
| Grammar-Aware Differential Fuzzing of URL Parsers | **Not Used** | Research tool (inventory-only in `run_security_verify.sh`); URL diff testing runs via `wpt-url`, `sec_diff`, and `proto_harness --stdin uri` |
| `awesome-network-protocol-fuzzing` / `awesome-stateful-fuzzers` / `Awesome-HTTPRequestSmuggling` | **Not Used** | Curated bibliographies (not executable suites); consulted only as literature sources |

---

## 7. Benchmarks & Profiling Tools

| Item / Name | Status | Location (if Used) / Reason Not Used (if Not Used) |
|---|---|---|
| `allbench` (HTTP/1.x header microbench) | **Used** | `bench/src/bin/allbench.rs`, `bench/src/lib.rs` (cycle/ns harness with `--save-baseline`/`--compare-baseline` & `--json`) |
| `competitors` (HTTP/1.x & parser-lib bench) | **Used** | `bench/src/bin/competitors.rs`, `bench/src/parser_competitors.rs` (`httparse`, `ntex-httparse`, `nom`, `winnow`, `pest`, `chumsky`, `http-range-header`) |
| `bodybench` (chunked, deflate/brotli/zstd) | **Used** | `bench/src/bin/bodybench.rs` (streaming & one-shot body framing, compression, SSE, multipart, NDJSON microbench) |
| `framingbench` (H1/H2/H3 framing bench) | **Used** | `bench/src/bin/framingbench.rs` (cross-protocol framing & wire-codec microbenchmark) |
| `h2bench` (HTTP/2 & HPACK microbench) | **Used** | `bench/src/bin/h2bench.rs` (RFC 9113 frame + RFC 7541 HPACK microbenchmark) |
| `h3bench` (HTTP/3, QPACK & QUIC microbench) | **Used** | `bench/src/bin/h3bench.rs` (RFC 9114 frame, RFC 9204 QPACK, QUIC varint & multistream stress microbenchmark) |
| `e2e_bench` (loopback TCP/UDP/WS E2E bench) | **Used** | `bench/src/bin/e2e_bench.rs` (`epoll` + `writev` + UDP GSO/GRO loopback HTTP/1.1, `h2c`, WebSocket/deflate, HTTP/3 & baseline gating) |
| `e2e_servers` (`run_e2e.sh`) | **Used** | `bench/competitors_ext/e2e_servers/`, `bench/competitors_ext/run_e2e.sh` (`--uwebsockets`, `--quiche`, `--baseline`), `bench/competitors_ext/test_e2e_harness.sh` |
| `quiche_e2e` (live HTTP/3 E2E server harness) | **Used** | `bench/competitors_ext/quiche_e2e/`, `bench/competitors_ext/run_e2e.sh` (`--quiche`: live `cloudflare/quiche` QUIC + TLS 1.3 HTTP/3 E2E comparison) |
| `codecs` (`run_codecs.sh`) | **Used** | `bench/competitors_ext/codecs/`, `bench/competitors_ext/run_codecs.sh`, `bench/competitors_ext/test_codecs_harness.sh` (`zlib-ng`, `flate2`, `brotli`, `zstd`) |
| `run_all.sh` & `run_h2_h3.sh` | **Used** | `bench/competitors_ext/run_all.sh` (H1 external competitors), `bench/competitors_ext/run_h2_h3.sh` (H2/H3/QUIC external competitors) |
| `merge_report.py` (benchmark aggregator) | **Used** | `bench/competitors_ext/merge_report.py`, `bench/competitors_ext/test_merge_report.py` |
| `oha` (`hatoo/oha`) HTTP load generator | **Used** | `bench/rattle-benchmark/tools/{bench.py,tail.py,test_tools.py}` (throughput & tail-latency load driver for `httpbin_mh` vs `axum`) |
| `psutil` / `PeakMemorySampler` (RSS) | **Used** | `bench/rattle-benchmark/tools/{bench.py,tail.py,test_tools.py}` (in-load peak RSS sampling during `oha` runs) |
| `rattle-benchmark` runner suite | **Used** | `bench/rattle-benchmark/tools/{bench.py,tail.py,builds.py,results.py,proofs.sh}` |
| `perf stat` PMU counter gate | **Used** | `scripts/perf_stat_gate.sh`, `scripts/_bench_gate_common.sh` (IPC, branches, branch-misses, L1/LLC cache-miss regression gate) |
| PGO + LLVM BOLT profiling gate | **Used** | `scripts/pgo_bolt_gate.sh`, `scripts/_bench_gate_common.sh` (`-Cprofile-generate/use`, `llvm-profdata`, `llvm-bolt`) |
| `wrk`/`wrk2`/`h2load`/`h3load`/`vegeta`/`k6`/`autocannon`/`hey`/`bombardier` | **Not Used** | Load & tail-latency benches standardize on `oha` (`bench/rattle-benchmark/tools/`) and native `e2e_bench`/`quiche_e2e` |
| `criterion` / `divan` / `iai-callgrind` (`gungraun`) | **Not Used** | Custom zero-overhead median/IQR harness in `bench/src/lib.rs` (`--save-baseline`/`--compare-baseline`/`--json`) avoids external harness deps |

---

## 8. Guardrails, Linters, Hooks & CI

| Item / Name | Status | Location (if Used) / Reason Not Used (if Not Used) |
|---|---|---|
| `scripts/verify_guardrails.sh` | **Used** | `scripts/verify_guardrails.sh` (10 sweeps: attrs, provenance, formal, Rattle, symbols, Kani, `ref/standards/` + `TECH_AND_STANDARDS.md` + `35` corpora, NEON) |
| `scripts/_compliance_common.sh` | **Used** | `scripts/_compliance_common.sh` (shared POSIX `sh` crate/feature matrices, lockfile checks, standards doc checks, conformance/httpbin/bloat helpers) |
| `cargo clippy` matrices (`-D warnings`) | **Used** | `.githooks/pre-push` (workspace, `no_std`/`alloc`, `tokio-async`, `quinn`, `tokio-quiche`, `bench --all-features`, `fuzz/`, `marbhttp-header/fuzz/`) |
| `rustdoc` (`RUSTDOCFLAGS="-D warnings"`) | **Used** | `.githooks/pre-push` (`cargo doc --no-deps` across workspace + 4 `no_std`/`alloc`/`quinn` feature matrices; `deny(missing_docs)` across library crates) |
| `cargo fmt` / `rustfmt` (`rustfmt.toml`) | **Used** | `rustfmt.toml` (`edition = "2024"`, `max_width = 220`), checked on workspace, `bench/competitors_ext/`, `fuzz/`, `marbhttp-header/fuzz/` in `.githooks/pre-push` |
| `.githooks/pre-commit` | **Used** | `.githooks/pre-commit` (`mh_check_standards_docs`, `scripts/verify_guardrails.sh --pre-commit --strict-provenance`) |
| `.githooks/pre-push` | **Used** | `.githooks/pre-push` (lockfiles, guardrails, fast/release tests, conformance, `httpbin_mh`, bloat, fuzz/diff, docs, `no_std`/codecs, 5 SIMD tiers + `aarch64`, Miri, competitors) |
| `check_bytesink_bloat.sh` | **Used** | `bench/verify/check_bytesink_bloat.sh` (`ByteSink` monomorphization / code-size bloat gate, wired in `.githooks/pre-push` & `scripts/_compliance_common.sh`) |
| `.github/workflows/instant-merge.yml` | **Used** | `.github/workflows/instant-merge.yml` (GitHub Actions PR instant-merge automation) |
| `cargo-audit` | **Not Used** | All 6 `marbhttp-*` library crates have 0 external default runtime deps with locked `Cargo.lock`; advisory scanning is not wired in `.githooks/` or `.github/workflows/` |
| `cargo-deny` | **Not Used** | No `deny.toml` in repo; zero-dep library policy and locked `Cargo.lock` integrity are enforced by `mh_check_lockfiles` in `scripts/_compliance_common.sh` |
| `cargo-semver-checks` | **Not Used** | Pre-1.0 workspace not published to crates.io; public API & cited-symbol stability are enforced by `rattle_differential`, `verify_guardrails.sh`, and integration tests |
| `cargo-vet` | **Not Used** | All 6 `marbhttp-*` library crates have 0 external default runtime deps; locked `Cargo.lock` integrity is enforced by `mh_check_lockfiles` in `scripts/_compliance_common.sh` |
| `cargo-geiger` | **Not Used** | `#![forbid(unsafe_code)]` is enforced in 5/6 crates and audited by `scripts/verify_guardrails.sh`, with `unsafe` strictly isolated to `marbhttp-header/src/simd/` |
| `cargo-tarpaulin` / `cargo-llvm-cov` | **Not Used** | Correctness & branch coverage are verified via `2,842` Rattle differential kernels, `142` Kani proofs, `350+` RFC checks, and `35` official corpora |
| `cargo-nextest` | **Not Used** | Superseded by zero-install `scripts/test_debug_fast.sh` (single `--no-run` build + LPT parallel execution + content-hashed doctest cache) |
| `cargo-bloat` | **Not Used** | Superseded by `bench/verify/check_bytesink_bloat.sh` (`ByteSink` monomorphization / code-size regression gate wired in `.githooks/pre-push`) |
| GitHub Actions Miri / test CI workflow | **Not Used** | `.github/workflows/` contains only `instant-merge.yml`; Miri (`scripts/miri_verify.sh`) and full test/clippy/SIMD matrices run locally via `.githooks/pre-push` |

---

## 9. Competitor & Reference Repositories

### 9.1 In-Workspace Rust Competitor & Parser Crates (`bench/Cargo.toml`)

| Item / Name | Status | Location (if Used) / Reason Not Used (if Not Used) |
|---|---|---|
| `seanmonstar/httparse` (`1.10.1`) | **Used** | `bench/Cargo.toml`, `bench/src/bin/allbench.rs`, `bench/src/bin/competitors.rs` (HTTP/1.x parser baseline) |
| `ntex-rs/ntex-httparse` (`2.2.0`) | **Used** | `bench/Cargo.toml`, `bench/src/bin/competitors.rs` (HTTP/1.x parser baseline) |
| `MarcusGrass/http-range-header` (`1.1.0`) | **Used** | `bench/Cargo.toml`, `bench/src/bin/competitors.rs` (RFC 9110 Range header baseline) |
| `rust-bakery/nom` (`8.0.0`) | **Used** | `bench/Cargo.toml`, `bench/src/parser_competitors.rs`, `bench/src/bin/competitors.rs` |
| `winnow-rs/winnow` (`1.0.5`) | **Used** | `bench/Cargo.toml`, `bench/src/parser_competitors.rs`, `bench/src/bin/competitors.rs` |
| `pest-parser/pest` (`2.9.7`) | **Used** | `bench/Cargo.toml`, `bench/src/parser_competitors.rs`, `bench/src/http1_request.pest`, `bench/src/bin/competitors.rs` |
| `zesterer/chumsky` (`0.12.0`) | **Used** | `bench/Cargo.toml`, `bench/src/parser_competitors.rs`, `bench/src/bin/competitors.rs` |

### 9.2 External Pinned Competitor Harnesses (`bench/competitors_ext/`)

| Item / Name | Status | Location (if Used) / Reason Not Used (if Not Used) |
|---|---|---|
| `h2o/picohttpparser` | **Used** | `bench/competitors_ext/sources.json`, `bench/competitors_ext/picohttpparser/` (C SSE4.2 HTTP/1.x baseline) |
| `picohttpparser-avx2` (`vkrasnov/picohttpparser`) | **Used** | `bench/competitors_ext/sources.json`, `bench/competitors_ext/picohttpparser/`, `bench/competitors_ext/test_picohttpparser_avx2_pin.sh` |
| `nodejs/llhttp` (`release/v9.5.0`) | **Used** | `bench/competitors_ext/sources.json`, `bench/competitors_ext/llhttp/`, `bench/competitors_ext/test_llhttp_sha256.sh`, plus corpus in `rfc_conformance.rs` |
| `c9s/h3` (C HTTP/1.x parser) | **Used** | `bench/competitors_ext/sources.json`, `bench/competitors_ext/h3/` |
| `nikneym/hparse` (Zig SIMD HTTP/1.x) | **Used** | `bench/competitors_ext/sources.json`, `bench/competitors_ext/hparse/`, `bench/competitors_ext/test_hparse_timing_contract.sh` |
| `uNetworking/uWebSockets` (H1 + live WS E2E) | **Used** | `bench/competitors_ext/sources.json`, `bench/competitors_ext/uWebSockets/{bench.cpp,e2e_server.cpp}`, `bench/competitors_ext/run_e2e.sh` (`--uwebsockets`) |
| `faf` (`errantmind/faf` / `TechEmpower` `Rust/faf`) | **Used** | `bench/competitors_ext/sources.json`, `bench/competitors_ext/faf/` (SSE4.2 HTTP/1.x fast-scan baseline) |
| `TechEmpower/FrameworkBenchmarks` (`مصادر.txt`) | **Used** | Upstream ref for `errantmind/faf` (`bench/competitors_ext/faf/`) and HTTP plaintext/JSON server bench patterns (`bench/competitors_ext/e2e_servers/`) |
| `nghttp2/nghttp2` | **Used** | `bench/competitors_ext/sources.json`, `bench/competitors_ext/nghttp2/` (C HTTP/2 & HPACK baseline) |
| `h2o/h2o` (HTTP/2 & HTTP/3 codecs) | **Used** | `bench/competitors_ext/sources.json`, `bench/competitors_ext/h2o/`, `bench/competitors_ext/h2o-h3/` |
| `litespeedtech/ls-hpack` | **Used** | `bench/competitors_ext/sources.json`, `bench/competitors_ext/ls-hpack/` (C HPACK baseline) |
| `hyperium/h2` | **Used** | `bench/competitors_ext/sources.json`, `bench/competitors_ext/hyperium-h2/` (Rust HTTP/2 & HPACK baseline) |
| `ntex-rs/ntex-h2` | **Used** | `bench/competitors_ext/sources.json`, `bench/competitors_ext/ntex-h2/` (Rust HTTP/2 & HPACK baseline) |
| `HFQR/xitca-web` (`fakeshadow/xitca-web`) | **Used** | `bench/competitors_ext/sources.json`, `bench/competitors_ext/xitca-web/`, `bench/competitors_ext/e2e_servers/Cargo.toml` |
| `cloudflare/pingora` | **Used** | `bench/competitors_ext/e2e_servers/Cargo.toml` (E2E proxy bench); H2 microbench deferred in `sources.json` because Pingora delegates H2 to `hyperium/h2` |
| `cloudflare/quiche` & `tokio-quiche` | **Used** | `bench/competitors_ext/sources.json`, `bench/competitors_ext/quiche/`, `bench/competitors_ext/quiche_e2e/`, opt-in `marbhttp-h3 --features tokio-quiche` |
| `ngtcp2/nghttp3` & `ngtcp2/ngtcp2` | **Used** | `bench/competitors_ext/sources.json`, `bench/competitors_ext/nghttp3/`, `bench/competitors_ext/ngtcp2/` |
| `litespeedtech/lsquic` & `litespeedtech/ls-qpack` | **Used** | `bench/competitors_ext/sources.json`, `bench/competitors_ext/lsquic/`, `bench/competitors_ext/ls-qpack/` |
| `h2o/quicly` | **Used** | `bench/competitors_ext/sources.json`, `bench/competitors_ext/quicly/` |
| `hyperium/h3` | **Used** | `bench/competitors_ext/sources.json`, `bench/competitors_ext/hyperium-h3/` |
| `quinn-rs/quinn` | **Used** | `bench/competitors_ext/sources.json`, `bench/competitors_ext/quinn/`, opt-in `marbhttp-h3 --features quinn*`, `bench --features h3-quic` |
| `aws/s2n-quic` | **Used** | `bench/competitors_ext/sources.json`, `bench/competitors_ext/s2n-quic/` |
| `microsoft/msquic` | **Used** | `bench/competitors_ext/sources.json`, `bench/competitors_ext/msquic/` |
| `zlib-ng/zlib-ng` & `flate2` | **Used** | `bench/competitors_ext/sources.json`, `bench/competitors_ext/codecs/Cargo.toml`, `bench/competitors_ext/run_codecs.sh` |
| `google/brotli` (`v1.1.0`) & `brotli` crate | **Used** | `bench/competitors_ext/sources.json`, `bench/competitors_ext/codecs/Cargo.toml`, `bench/competitors_ext/run_codecs.sh` |
| `facebook/zstd` & `zstd` crate | **Used** | `bench/competitors_ext/sources.json`, `bench/competitors_ext/codecs/Cargo.toml`, `bench/competitors_ext/run_codecs.sh` |
| `tokio-rs/axum` (`rust-axum`) | **Used** | `bench/competitors_ext/e2e_servers/Cargo.toml` (E2E server bench) and `bench/rattle-benchmark/tools/{bench.py,tail.py,builds.py}` |
| `JacksonDuvan/engineerexe-demos` (`rattle-benchmark`) | **Used** | `bench/rattle-benchmark/` (vendored `test_httpbin.py`, `corpus*.jsonl`, `tools/{judge.py,bench.py,tail.py,builds.py,results.py}`) |

### 9.3 Deferred / Evaluated Competitor Repositories Not Built in Workspace

| Item / Name | Status | Location (if Used) / Reason Not Used (if Not Used) |
|---|---|---|
| `google-quiche` (`google/quiche`) | **Not Used** | Deferred in `bench/competitors_ext/sources.json`: requires Bazel, Abseil, BoringSSL, and a heavy C++20 build graph incompatible with lightweight harnesses |
| `meta/proxygen` | **Not Used** | Deferred in `bench/competitors_ext/sources.json`: requires C++20, `folly`, `fizz`, `wangle`, and a heavy CMake/OpenSSL stack |
| `meta/mvfst` | **Not Used** | Deferred in `bench/competitors_ext/sources.json`: requires C++20, `folly`, `fizz`, and Meta's heavy C++ build toolchain |
| `uWebSockets-h2` (`uNetworking/uWebSockets` H2) | **Not Used** | Deferred in `bench/competitors_ext/sources.json`: delegates H2 framing & HPACK to `nghttp2`, already benchmarked in `bench/competitors_ext/nghttp2/` |
| `httpbin-rattle` / `httpbin-go` | **Not Used** | Optional external ports in `bench/rattle-benchmark/tools/{bench.py,tail.py,builds.py}`; not vendored in-tree (only `httpbin_mh` is built here) |
