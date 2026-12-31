# `rattle-benchmark` Suite for `httpbin_mh`

Vendored test, differential judge, corpus, and benchmarking tools from
[`JacksonDuvan/engineerexe-demos`](https://github.com/JacksonDuvan/engineerexe-demos)
(`rattle-benchmark/tools/*`, `rust-rewrite/bench/corpus.jsonl`,
`rust-rewrite/bench/corpus-holdout.jsonl`, and `httpbin-py/test_httpbin.py`),
adapted so `mustafa-phd/mh`'s `httpbin_mh` (`target/release/httpbin_mh`) is a
first-class target.

See [`LICENSE`](LICENSE) for the MIT License (`JacksonDuvan/engineerexe-demos`)
and ISC License notice (`test_httpbin.py`, Kenneth Reitz).

## Contents

| Path | Description |
| --- | --- |
| `test_httpbin.py` | 122 runnable HTTP integration tests (130 total, 8 WSGI-local-only skipped over HTTP). |
| `corpus.jsonl` | 505 deterministic HTTP differential-judge requests across 46 endpoint families. |
| `corpus-holdout.jsonl` | 505 independent holdout requests across 46 endpoint families. |
| `tools/run_tests.py` | Runs `test_httpbin.py` against a live server and records pass rate. |
| `tools/judge.py` | Replays `corpus.jsonl` or `corpus-holdout.jsonl` against reference `httpbin-py` (`--a`) and `httpbin_mh` (`--b`) and reports per-family and per-fingerprint diffs. |
| `tools/bench.py` | Closed-loop max RPS, open-loop p50/p99 latency, CPU/1k req, and idle/peak RSS/PSS benchmarks (via `oha` + `psutil`). |
| `tools/tail.py` | 64 KB JSON `POST /post` open-loop tail-latency benchmark (`p50`/`p99`/`p99.9`/`p99.99`/`max`). |
| `tools/builds.py` | Clean & incremental edit build-time measurements (`httpbin_mh`, plus optional comparison ports). |
| `tools/proofs.sh` | Formal proof timing script (configurable via `PROOF_DIR`). |
| `tools/results.py` | Aggregates `bench.json`, `tail.json`, `builds.json`, and `proofs.jsonl` into `results.json`. |

## Quick Start

### 1. Build `httpbin_mh`

```bash
cargo build --release -p bench --bin httpbin_mh
```

### 2. Run the 122-test `test_httpbin.py` suite

Requires `requests` and `werkzeug` (e.g. via `uv`):

```bash
BIND=127.0.0.1:18082 ./target/release/httpbin_mh &
MH_PID=$!

uv run --with requests --with werkzeug \
  python3 bench/rattle-benchmark/tools/run_tests.py \
    --target http://127.0.0.1:18082 \
    --label httpbin_mh \
    --no-log

kill $MH_PID
```

### 3. Run the 505 + 505 Differential Judge (`judge.py`)

Start reference `httpbin-py` on port `18081` (e.g. `gunicorn -b 127.0.0.1:18081 httpbin:app -k gevent`)
and `httpbin_mh` on port `18082`:

```bash
# Primary 505-request corpus
uv run --with brotli --with backports.zstd \
  python3 bench/rattle-benchmark/tools/judge.py \
    --a http://127.0.0.1:18081 \
    --b http://127.0.0.1:18082 \
    --label httpbin_mh-corpus \
    --corpus bench/rattle-benchmark/corpus.jsonl

# 505-request holdout corpus
uv run --with brotli --with backports.zstd \
  python3 bench/rattle-benchmark/tools/judge.py \
    --a http://127.0.0.1:18081 \
    --b http://127.0.0.1:18082 \
    --label httpbin_mh-holdout \
    --corpus bench/rattle-benchmark/corpus-holdout.jsonl
```

### 4. Throughput, Tail Latency, and Build Benchmarks

Requires [`oha`](https://github.com/hatoo/oha) on `PATH` and `psutil`:

```bash
# Throughput + open-loop latency + RSS/PSS
uv run --with psutil \
  python3 bench/rattle-benchmark/tools/bench.py \
    --variants httpbin_mh --rounds 3 --duration 10 --rate 400

# 64 KB JSON POST /post tail latency
uv run --with psutil \
  python3 bench/rattle-benchmark/tools/tail.py \
    --variants httpbin_mh --rounds 3 --duration 30 --rate 1000

# Clean & edit-main build timings
python3 bench/rattle-benchmark/tools/builds.py \
  --variants httpbin_mh --slow-rounds 3

# Summarize collected JSON outputs
python3 bench/rattle-benchmark/tools/results.py \
  --data bench/rattle-benchmark/results
```
