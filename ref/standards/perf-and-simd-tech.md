# High-Performance HTTP Server, Parser & Transport Technologies

Code-grounded engineering reference on modern CPU SIMD, kernel I/O, allocator, binary layout, and edge filtering technologies for `mustafa-phd/mh` — explicitly separating **what `mh` already implements** from **architecturally clean next-phase opportunities** that respect `no_std`, zero third-party runtime dependencies, and `#![forbid(unsafe_code)]` on 5 of 6 library crates.

---

## 1. Current Baseline vs Next-Phase Summary Matrix

| Technology | Status in `mustafa-phd/mh` | Exact Current Code / Tooling | Next-Phase Opportunity & Architectural Boundary |
|---|---|---|---|
| **AVX-512 (`avx512f`/`bw`/`vl`)** | **Implemented** (22 intrinsics) | `marbhttp-header/src/simd.rs` (`923` lines) + `marbhttp-header/src/simd/{avx512.rs, dispatch.rs, uri_range.rs, lazy_scan.rs}` (64-byte scanning, masked loads `_mm512_maskz_loadu_epi8`, `_mm512_shuffle_epi8`, `_mm512_cmpeq_epi8_mask`, modular SIMD tiers & `InitBuf` `unsafe` isolation; MSRV `1.89`) | Expand to `AVX-512 VBMI` (`VPERMB`) and `GFNI` (`VGF2P8AFFINEQB`) for single-instruction byte-class lookup & ASCII case-folding; keep gated behind runtime CPUID + MSRV checks. |
| **AVX-512 `VPCLMULQDQ` / `PCLMULQDQ`** | **Not Implemented** | `marbhttp-body/src/codec.rs` uses pure-safe 4-way interleaved slice-by-8 CRC32 (`CRC32_TABLES: Aligned64<[[u32; 256]; 8]>`, `crc32_fold_512`) due to `#![forbid(unsafe_code)]` | Architectural trade-off: `VPCLMULQDQ`/`PCLMULQDQ` CRC32 folding yields 4–8x gzip CRC32 throughput, but requires `unsafe` intrinsics — keep `marbhttp-body` `#![forbid(unsafe_code)]` unless an explicit opt-in SIMD backend or safe LLVM auto-vectorization path is approved. |
| **ARM NEON** | **Implemented** (`88` `aarch64` `cfg` blocks, `6` NEON fns verified by `scripts/verify_guardrails.sh`) | `marbhttp-header/src/simd/{neon.rs, uri_range.rs, lazy_scan.rs}` (`17` unique intrinsics incl. `vld1q_u8`, `vqtbl1q_u8`, `vceqq_u8`, `vcltq_u8`, `vmaxvq_u8`, `vaddv_u8`) + `scripts/verify_guardrails.sh` aarch64 cross-compile (`--lib --tests`) & QEMU NEON test visibility | Keep `aarch64-unknown-linux-gnu` + `qemu-aarch64` installed on release/CI hosts to execute full NEON test parity alongside the 5 x86-64 SIMD tiers. |
| **ARM SVE2** | **Dispatch Tier Implemented** (`target_feature(enable = "sve2")`, NEON body) | `marbhttp-header/src/simd/{dispatch.rs, neon.rs}` (`FEAT_SVE2`, `allow_sve2_fast`, `parse_request_sve2`, `parse_response_sve2` compiling NEON kernels under `#[target_feature(enable = "sve2")]`) | Scalable vector length intrinsics (`cntb`, `whilelt` predication) remain post-MSRV `1.89` until Rust stabilizes `std::arch::aarch64` SVE2 intrinsics. |
| **`IoSlice` Vectored I/O** | **Implemented** (H1 head+body, chunked, multipart/SSE/NDJSON + H2 + H3) | `marbhttp-header-secure/src/http1_encode.rs` (`write_vectored_head_and_body`, `write_http1_request_vectored`, `write_http1_response_vectored`, `write_http1_request_map_vectored`, `write_http1_response_map_vectored`), `marbhttp-body/src/lib.rs` (`VectoredChunk::io_slices`), `marbhttp-body/src/io.rs` (`IoSliceBatch`, `write_vectored_frame`), `marbhttp-body/src/{multipart.rs, sse.rs, ndjson.rs}` (`write_body_vectored`, `write_event_vectored`, `write_records_vectored`), `marbhttp-h2/src/frame.rs` (`FrameSegments::as_io_slices`, `write_vectored_all`, PR `#802`), `marbhttp-h3/src/lib.rs` (`as_io_slices`, `write_h3_data_vectored`, PR `#805`) | Pair existing HTTP/1.1, body, H2, and H3 `IoSlice` gather helpers with `io_uring` `IORING_OP_WRITEV` / `IORING_OP_SEND_ZC` in downstream server runtimes. |
| **`PGO + BOLT` + Hardware PMU Gates** | **Implemented** | `scripts/pgo_bolt_gate.sh` (automated baseline → `-Cprofile-generate` → `llvm-profdata merge` → `-Cprofile-use` → optional `perf record` + `perf2bolt` + `llvm-bolt -reorder-blocks=ext-tsp -reorder-functions=hfsort -split-functions`), `scripts/perf_stat_gate.sh` (cycles/IPC/L1/branch/LLC regression gate), root `Cargo.toml` (`lto = "fat"`, `codegen-units = 1`) | Run `pgo_bolt_gate.sh` on bare-metal CI/release hosts with PMU/LBR (`-j any,u`) enabled to measure and lock in I-cache & branch-predictor gains for `allbench`/`bodybench`/`h2bench`/`h3bench`. |
| **`io_uring`** | **Out-of-Scope for Core Crates** | Core `marbhttp-*` crates are sans-IO & `no_std`; async runtime only in optional `marbhttp-h3 --features quinn` (`tokio`) | Clean integration point: server binaries (`bench` or downstream servers) can feed registered `io_uring` fixed buffers (`IORING_OP_RECV_MULTISHOT` / `IORING_OP_SEND_ZC`) directly into zero-copy `span::parse_request_secure_default_resume` and `VectoredChunk::io_slices()`. |
| **UDP GSO / GRO** | **Implemented** (sans-IO batching + QUIC adapters) | `marbhttp-h3/src/quic.rs` (`QuicGsoBatcher`, `QuicGsoSegment`, `QuicGsoPushOutcome`, `QuicGroIter`, `split_gro_datagrams`, `CoalescedQuicPacketIter`, `iter_coalesced_quic_packets`, PR `#789`), plus `quinn` (`quinn-udp` `UDP_SEGMENT`/`UDP_GRO`) & `tokio-quiche` adapters | Pair `QuicGsoBatcher` / `split_gro_datagrams` with Linux `sendmsg(UDP_SEGMENT)` / `recvmmsg(UDP_GRO)` in custom `mio`/`io_uring` event loops driving `H3TransportDriver`. |
| **`mimalloc` / `jemalloc`** | **Not Bundled (By Design)** | Library crates are zero-dep `no_std` (HTTP/1.x core is alloc-free; H2/H3 use `alloc` with arena/slab reuse) | Application/server binaries and benchmark harnesses can opt into `mimalloc` or `jemalloc` as `#[global_allocator]` without touching library crates; keep measuring allocator-neutral hot paths via `HeaderMap` arena + scratch buffer reuse. |
| **`eBPF / XDP` Fast-Path Filtering** | **Out-of-Scope for Core Crates** | None in workspace | Complementary edge/kernel defense-in-depth layer: drop malformed L3/L4 floods, QUIC Initial `< 1200`-byte amplification probes, and non-HTTP garbage at NIC driver level before packets reach `marbhttp-*` userspace parsers. |

---

## 2. Deep-Dive Engineering Reference

### 2.1 x86-64 SIMD Tiers & Next-Gen Extensions (`AVX-512`, `VPCLMULQDQ`, `VPERMB`, `GFNI`)

**What `mustafa-phd/mh` already does (`marbhttp-header/src/simd.rs` + `marbhttp-header/src/simd/{dispatch.rs, sse.rs, avx2.rs, avx512.rs, neon.rs, uri_range.rs, lazy_scan.rs}`)**:
- Implements 5 verified x86-64 compilation/dispatch tiers (tested on every push by `.githooks/pre-push` and `bench/verify/run_security_verify.sh`):
  1. `scalar` (`-sse4.2,-avx2`, SWAR 64-bit fallback)
  2. `x86-64-v2` (SSE4.2 — 13 `_mm_*` intrinsics including `_mm_shuffle_epi8`, `_mm_movemask_epi8`, `_mm_testz_si128`)
  3. `x86-64-v3` (AVX2 + BMI1 + BMI2 — 22 `_mm256_*` intrinsics)
  4. Non-BMI AVX2 (`+avx2,-bmi1,-bmi2`)
  5. `AVX-512` (`+avx512f,+avx512bw,+avx512vl,+avx2,+bmi1,+bmi2` — 22 `_mm512_*` intrinsics, including masked loads `_mm512_maskz_loadu_epi8` that avoid cross-page read hazards without scalar tail loops)
- Uses 64-byte (`AVX-512`), 32-byte (`AVX2`), and 16-byte (`SSE4.2`/`NEON`) nibble-LUT classification (`pshufb` / `vpshufb` / `vqtbl1q_u8`) to validate `tchar`, `field-vchar`, URI bytes, and locate `\r\n` / `:` delimiters in parallel.

**Next-phase x86-64 SIMD opportunities**:
- **`AVX-512 VBMI` (`VPERMB` / `_mm512_permutexvar_epi8`)**: Replaces two-nibble `vpshufb` + bitwise-AND lookups with a single 64-entry byte-indexable table lookup (or 128-entry via `vpermi2b`), ideal for full ASCII `tchar` / `field-vchar` / URI-character validation and lowercase folding in 1–2 instructions per 64 bytes.
- **`GFNI` (`VGF2P8AFFINEQB`)**: Performs arbitrary 8-bit affine transformations (bit-reversal, case-folding, base64/percent-encoding bit checks, Huffman bit-stream helpers) across 16/32/64 bytes in a single cycle on Intel Ice Lake+ and AMD Zen 4+.
- **`VPCLMULQDQ` / `PCLMULQDQ` (Carry-Less Multiplication)**:
  - Primary target: Gzip CRC32 (`marbhttp-body/src/codec.rs::crc32_update`, currently pure-safe 4-way interleaved slice-by-8 using `CRC32_TABLES` + `crc32_fold_512`) and RFC 9110/9297 framing checksums.
  - **Architectural constraint**: `marbhttp-body` enforces `#![forbid(unsafe_code)]`. Introducing `VPCLMULQDQ` inside `marbhttp-body` would violate that invariant; any future hardware CRC32 acceleration must either remain in an opt-in external/adapter layer or rely on safe LLVM auto-vectorization.
- **Frequency-throttling note**: On modern Intel (Ice Lake / Sapphire Rapids / Granite Rapids) and AMD Zen 4/5 CPUs, 512-bit integer (`avx512bw`/`vl`) instructions no longer incur the severe Skylake-X frequency cliffs, especially when short inputs (`len < 64`) already dispatch cleanly to 32-byte AVX2 / 16-byte SSE4.2 (as `marbhttp-header/src/simd.rs` already does via `simd_cfg_dispatch!`).

### 2.2 ARM SIMD (`NEON` & `SVE2`)

- **Current NEON coverage**: `marbhttp-header/src/simd/{neon.rs, uri_range.rs, lazy_scan.rs}` implements `aarch64` NEON paths (`88` `aarch64` `cfg` blocks & `6` NEON fns audited by `scripts/verify_guardrails.sh`) using 17 unique intrinsics (`vld1q_u8`, `vqtbl1q_u8`, `vceqq_u8`, `vcltq_u8`, `vmaxvq_u8`, `vaddv_u8`, `vandq_u8`, `vorrq_u8`, `vmvnq_u8`, `vdupq_n_u8`, `vshrq_n_u8`, `vget_low_u8`, `vget_high_u8`, etc.), giving 16-byte table-driven classification without x86-style `movemask` overhead.
- **ARM SVE2 status**: `marbhttp-header/src/simd/{dispatch.rs, neon.rs}` detects `is_aarch64_feature_detected!("sve2")` (`FEAT_SVE2`, `allow_sve2_fast`) and dispatches to `parse_request_sve2*` / `parse_response_sve2*` compiled under `#[target_feature(enable = "sve2")]` (running the NEON body with SVE2 codegen enabled). Explicit scalable SVE2 vector intrinsics (`whilelt`, `MATCH`/`NMATCH`) remain a post-MSRV `1.89` target once Rust stabilizes `std::arch::aarch64` SVE2 intrinsics.

### 2.3 Kernel & Network I/O (`IoSlice`, `io_uring`, `UDP GSO/GRO`, `eBPF/XDP`)

1. **`IoSlice` Vectored I/O (Gather/Scatter)**:
   - **Already implemented**:
     - `marbhttp-header-secure/src/http1_encode.rs` provides `write_vectored_head_and_body`, `write_http1_request_vectored` / `write_http1_request_vectored_with`, `write_http1_response_vectored` / `write_http1_response_vectored_with`, and `HeaderMap`-backed `write_http1_request_map_vectored*` / `write_http1_response_map_vectored*` helpers to dispatch HTTP/1.1 head + body in a single `writev` with short-write cursor advancement.
     - `marbhttp-body/src/lib.rs` provides `VectoredChunk::io_slices() -> [std::io::IoSlice<'_>; 3]` (chunk-size hex + payload + `\r\n`) and 5-slice variants (`[std::io::IoSlice<'a>; 5]`), driven by `marbhttp-body/src/io.rs::write_vectored_frame` and `IoSliceBatch` with cursor advancement across short `write_vectored` syscalls — zero payload copy.
     - `marbhttp-body/src/{multipart.rs, sse.rs, ndjson.rs}` provide `IoSlice` vectored writers (`write_body_vectored`, `write_body_with_prefix_vectored`, `write_event_vectored`, `write_record`, `write_records_vectored`), mirrored by `marbhttp-body-secure/src/{multipart.rs, sse.rs, lib.rs}`.
     - `marbhttp-h2/src/frame.rs` provides `FrameSegments` (`encode_data_segments`, `encode_headers_segments`, `as_io_slices`, `write_vectored_all`, PR `#802`) emitting 9-byte H2 frame headers + borrowed payloads via `IoSlice`.
     - `marbhttp-h3/src/lib.rs` provides `as_io_slices` and `write_h3_data_vectored` (PR `#805`) emitting H3 varint frame headers + borrowed payloads via `IoSlice`.
   - **Next-phase**: Pair these `IoSlice` gather helpers directly with `io_uring` `IORING_OP_WRITEV` / `IORING_OP_SEND_ZC` in downstream server runtimes.
2. **`io_uring` (Linux Async Ring I/O)**:
   - `marbhttp-*` library crates are intentionally **sans-IO** (`no_std`), which is the *ideal* architecture for `io_uring` (no hidden `std::io` syscalls, no forced heap allocations).
   - Server integrations should pair `IORING_OP_RECV_MULTISHOT` (registered buffer rings) with `marbhttp_header::span::parse_request_secure_default_resume` (`ParseCursor`) for zero-rescan incremental head parsing, and `IORING_OP_SEND_ZC` / `IORING_OP_WRITEV` with `VectoredChunk::io_slices()` for zero-copy responses.
3. **UDP GSO (`UDP_SEGMENT`) & GRO (`UDP_GRO`) for HTTP/3 / QUIC**:
   - Single-datagram `sendmsg`/`recvmsg` syscalls are the #1 CPU bottleneck for high-throughput HTTP/3 servers.
   - `marbhttp-h3/src/quic.rs` now provides zero-dep, `no_std + alloc` sans-IO **`QuicGsoBatcher`** (`QuicGsoSegment`, `QuicGsoPushOutcome`, `DEFAULT_GSO_MAX_SEGMENTS = 64`), **`QuicGroIter`** (`split_gro_datagrams`), and **`CoalescedQuicPacketIter`** (`iter_coalesced_quic_packets`) (PR `#789`), complementing the optional `quinn` (`quinn-udp` Linux `UDP_SEGMENT`/`UDP_GRO`) and `tokio-quiche` adapters.
4. **`eBPF / XDP` Fast-Path Filtering**:
   - Operates at the NIC driver layer *before* `sk_buff` allocation, complementing `marbhttp-*` userspace validation:
     - Drop volumetric L3/L4 SYN/UDP floods and QUIC Initial packets `< 1200` bytes (mirroring `marbhttp-h3`'s RFC 9000 §14.1 check at line rate).
     - Steer QUIC Connection IDs (DCID) to the owning worker core via `XDP_REDIRECT` / `SO_REUSEPORT` eBPF programs so `H3Connection` state stays CPU-local without cross-core locks.

### 2.4 Memory Allocators (`mimalloc`, `jemalloc`) & Allocation Avoidance

- **Core design**: All 4 HTTP/1.x crates (`marbhttp-header`, `marbhttp-header-secure`, `marbhttp-body`, `marbhttp-body-secure`) are **100% allocation-free** in `no_std` mode; `marbhttp-h2` and `marbhttp-h3` minimize allocations via reusable scratch buffers (`HeaderBlockScratch`, `QpackScratch`), intrusive lists, and `ByteSink`/`SliceSink`.
- **Binary-level allocator guidance**: Never add `mimalloc` or `jemalloc` as dependencies of any `marbhttp-*` library crate (violates zero-dep invariant). In downstream HTTP/2 & HTTP/3 servers (or optional benchmark profiles), `mimalloc` or `jemalloc` reduces multi-threaded contention for per-connection `HeaderMap` / `H2Connection` / `H3Connection` dynamic-table allocations compared to glibc `ptmalloc2`.

### 2.5 `PGO + BOLT` Layout Optimization & Hardware PMU Regression Gating

**Already automated in `mustafa-phd/mh`**:
- **Release profile (`Cargo.toml`)**: `lto = "fat"` and `codegen-units = 1` maximize cross-crate inlining between `marbhttp-header-secure` and `marbhttp-header`/`marbhttp-body`/`marbhttp-h2`/`marbhttp-h3`.
- **Automated PGO + BOLT pipeline (`scripts/pgo_bolt_gate.sh`)**:
  1. Builds baseline `--release` binaries (`allbench`, `bodybench`, `h2bench`, `h3bench`) and records JSON baselines.
  2. Builds `-Cprofile-generate` instrumented binaries, runs representative H1/H2/H3/body training workloads, and merges `.profraw` via `llvm-profdata merge`.
  3. Rebuilds with `-Cprofile-use` (plus `-Clink-arg=-Wl,--emit-relocs` when BOLT is available).
  4. When `perf`, `perf2bolt`, and `llvm-bolt` are installed, collects LBR branch profiles (`perf record -e cycles:u -j any,u`) and runs `llvm-bolt -reorder-blocks=ext-tsp -reorder-functions=hfsort -split-functions -dyno-stats`.
  5. Compares geomean speedup and fails non-zero on regressions exceeding `--max-regression-pct` (default `5.0%`) and `--min-delta-ns` (default `1.5 ns`).
- **Hardware PMU regression gate (`scripts/perf_stat_gate.sh`)**: Tracks `cycles`, `instructions`, derived `IPC`, `L1-dcache-load-misses`, `branch-misses`, and `LLC-load-misses` with JSON baseline save/compare and graceful degradation in virtualized containers without PMU access.
- **Code-size bloat gate (`bench/verify/check_bytesink_bloat.sh`)**: Guards against `.text` monomorphization bloat across `ByteSink` implementations so hot parser loops remain I-cache resident.
