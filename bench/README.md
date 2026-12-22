# `bench` — marbhttp Benchmark Suite

Workspace benchmark binaries for `marbhttp` (`marbhttp-header`, `marbhttp-header-secure`, `marbhttp-body`, `marbhttp-body-secure`).

## Built-in Rust Benchmarks

```bash
# Head-to-head against published Rust competitors (httparse, ntex-httparse, http-range-header)
cargo run --release --bin competitors -p bench

# Additional internal benches
cargo run --release --bin allbench -p bench
cargo run --release --bin bodybench -p bench
```

`competitors` also supports:
- `--export-payloads <dir>`: writes the exact 8 HTTP/1.x request head payloads (`head_*.bin`), 2 trailer-free chunked payloads (`chunk_small.bin`, `chunk_large.bin`), and `manifest.tsv` to `<dir>`.
- `--tsv`: emits structured TSV rows instead of Markdown tables.

## Opt-in Multi-Language Competitor Runner (`bench/competitors_ext/`)

To benchmark `marbhttp` against all 10 elite HTTP parsers tracked in `مصادر.txt` (`httparse`, `ntex-httparse`, `http-range-header`, `picohttpparser`, `picohttpparser-avx2`, `llhttp`, `h3`, `uWebSockets`, `hparse`, and `faf`) without adding native build dependencies to Cargo:

```bash
# Full run (fetches pinned sources into gitignored target/competitors-cache/)
./bench/competitors_ext/run_all.sh

# Filter to a subset of external competitors
./bench/competitors_ext/run_all.sh --only picohttpparser,picohttpparser-avx2,llhttp

# Reuse cached sources completely offline after an initial fetch
./bench/competitors_ext/run_all.sh --offline
```

### Toolchain Notes
- **C harnesses** (`picohttpparser`, `picohttpparser-avx2`, `llhttp`, `h3`): requires `gcc` or `clang` (`-O3 -march=native`). `llhttp` uses its pinned pre-generated C release archive (no Node.js required).
- **C++20 harness** (`uWebSockets`): requires `g++` or `clang++` with `-std=c++20`.
- **Zig harness** (`hparse`): `nikneym/hparse` is implemented in Zig; requires `zig` (`>= 0.15`). If `zig` is not installed, `run_all.sh` logs a clear diagnostic and skips `hparse` while running all other competitors.
- **Rust harness** (`faf`): standalone crate excluded from the root Cargo workspace, built inside `target/competitors-cache/` using the sparse-checked-out `frameworks/Rust/faf` + `errantmind/faf` SSE4.2 parser.
- All fetched sources, build outputs, and intermediate TSVs stay inside gitignored `target/competitors-cache/` so `git status` remains clean.
