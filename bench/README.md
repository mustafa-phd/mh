# `bench` — marbhttp Benchmark Suite

Workspace benchmark binaries for `marbhttp` (`marbhttp-header`, `marbhttp-header-secure`, `marbhttp-body`, `marbhttp-body-secure`, `marbhttp-h2`, `marbhttp-h3`).

## Built-in Rust Benchmarks

```bash
# Head-to-head against published Rust competitors (httparse, ntex-httparse, http-range-header)
cargo run --release --bin competitors -p bench

# Additional internal benches
cargo run --release --bin allbench -p bench
cargo run --release --bin bodybench -p bench
cargo run --release --bin h2bench -p bench -- --json
cargo run --release --bin h3bench -p bench -- --tsv
```

`competitors` also supports:
- `--export-payloads <dir>`: writes the exact 8 HTTP/1.x request head payloads (`head_*.bin`), 2 trailer-free chunked payloads (`chunk_small.bin`, `chunk_large.bin`), and `manifest.tsv` to `<dir>`.
- `--tsv`: emits structured TSV rows instead of Markdown tables.

`h2bench` and `h3bench` also support `--save-baseline <path>` and `--compare-baseline <path>` regression gating (`h2bench` supports `--json`; `h3bench` supports `--tsv` and `--json`).

## Opt-in Multi-Language Competitor Runner (`bench/competitors_ext/`)

To benchmark `marbhttp` against all 10 elite HTTP/1.x parsers tracked in `مصادر.txt` (`httparse`, `ntex-httparse`, `http-range-header`, `picohttpparser`, `picohttpparser-avx2`, `llhttp`, `h3`, `uWebSockets`, `hparse`, and `faf`) as well as pinned HTTP/2 (`nghttp2`, `ls-hpack`, `h2o`, `hyperium-h2` from `مصادر2.txt`) and HTTP/3 (`nghttp3`, `ls-qpack`, `quiche`, `hyperium-h3` from `مصادر3.txt`) competitors without adding native build dependencies to Cargo:

```bash
# Full HTTP/1.x run (fetches pinned sources into gitignored target/competitors-cache/)
./bench/competitors_ext/run_all.sh

# Filter to a subset of external competitors
./bench/competitors_ext/run_all.sh --only picohttpparser,picohttpparser-avx2,llhttp

# Reuse cached sources completely offline after an initial fetch
./bench/competitors_ext/run_all.sh --offline

# HTTP/2 and HTTP/3 head-to-head runner
./bench/competitors_ext/run_h2_h3.sh --protocol all --offline
```

### Toolchain Notes
- **C harnesses** (`picohttpparser`, `picohttpparser-avx2`, `llhttp`, `h3`): requires `gcc` or `clang` (`-O3 -march=native`). `llhttp` uses its pinned pre-generated C release archive (no Node.js required).
- **C++20 harness** (`uWebSockets`): requires `g++` or `clang++` with `-std=c++20`.
- **Zig harness** (`hparse`): `nikneym/hparse` is implemented in Zig; requires `zig` (`>= 0.15`). If `zig` is not installed, `run_all.sh` logs a clear diagnostic and skips `hparse` while running all other competitors.
- **Rust harness** (`faf`): standalone crate excluded from the root Cargo workspace, built inside `target/competitors-cache/` using the sparse-checked-out `frameworks/Rust/faf` + `errantmind/faf` SSE4.2 parser.
- All fetched sources, build outputs, and intermediate TSVs stay inside gitignored `target/competitors-cache/` so `git status` remains clean.
