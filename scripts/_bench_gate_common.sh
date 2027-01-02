#!/usr/bin/env bash
# Shared CLI/target validation helpers for benchmark gate scripts
# (`scripts/perf_stat_gate.sh` and `scripts/pgo_bolt_gate.sh`).

DEFAULT_BINS="allbench,bodybench,h2bench,h3bench,framingbench,e2e_bench"
SUPPORTED_BINS="allbench,bodybench,h2bench,h3bench,framingbench,e2e_bench,httpbin_mh"

gate_require_val() {
    local tag="$1"
    local opt="$2"
    local val="${3:-}"
    if [ -z "$val" ]; then
        printf '[%s] ERROR: %s requires a non-empty value\n' "$tag" "$opt" >&2
        exit 2
    fi
}

gate_require_pos_int() {
    local tag="$1"
    local opt="$2"
    local val="${3:-}"
    if ! [[ "$val" =~ ^[1-9][0-9]*$ ]]; then
        printf '[%s] ERROR: %s expects a positive integer >= 1, got: %s\n' "$tag" "$opt" "$val" >&2
        exit 2
    fi
}

gate_require_nonneg_float() {
    local tag="$1"
    local opt="$2"
    local val="${3:-}"
    if ! [[ "$val" =~ ^[0-9]+(\.[0-9]+)?$ ]]; then
        printf '[%s] ERROR: %s expects a non-negative finite number, got: %s\n' "$tag" "$opt" "$val" >&2
        exit 2
    fi
}

# Parses comma-separated benchmark binary names into the caller's `BINS` array
# and validates every entry against the supported hot-benchmark allowlist.
gate_parse_bins() {
    local tag="$1"
    local csv="$2"
    IFS=',' read -r -a BINS <<< "$csv"
    if [ "${#BINS[@]}" -eq 0 ]; then
        printf '[%s] ERROR: --bins cannot be empty\n' "$tag" >&2
        exit 2
    fi
    local b
    for b in "${BINS[@]}"; do
        case "$b" in
            allbench|bodybench|h2bench|h3bench|framingbench|e2e_bench|httpbin_mh) ;;
            *)
                printf '[%s] ERROR: unsupported benchmark binary: %s (expected one of %s)\n' \
                    "$tag" "$b" "$SUPPORTED_BINS" >&2
                exit 2
                ;;
        esac
    done
}

# Populates `GATE_FEATURE_ARGS` array with `--features h3-quic` whenever any
# H3/QUIC-capable target (`h3bench` or `e2e_bench`) is in the provided bin list.
gate_bench_feature_args() {
    GATE_FEATURE_ARGS=()
    local b
    for b in "$@"; do
        case "$b" in
            h3bench|e2e_bench)
                GATE_FEATURE_ARGS=(--features h3-quic)
                return 0
                ;;
        esac
    done
}

# Averages multiple `perf stat -x ,` CSV files into a single `perf stat -x ,`
# CSV file, preserving event order and hybrid PMU rows while ignoring
# `<not counted>` / `<not supported>` when any repetition has a numeric value.
gate_average_perf_csvs() {
    local out_csv="$1"
    shift
    python3 -B - "$out_csv" "$@" <<'PY'
import sys

out_path = sys.argv[1]
csv_paths = sys.argv[2:]
order = []
meta = {}
nums = {}
fallback = {}

for path in csv_paths:
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        for raw in fh:
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            parts = [p.strip() for p in line.split(",")]
            if len(parts) < 3:
                continue
            ev = parts[2]
            if ev not in meta:
                order.append(ev)
                meta[ev] = (parts[1], parts[3] if len(parts) > 3 else "", parts[4] if len(parts) > 4 else "")
                nums[ev] = []
            try:
                nums[ev].append(float(parts[0]))
            except ValueError:
                fallback.setdefault(ev, parts[0])

with open(out_path, "w", encoding="utf-8") as out:
    for ev in order:
        unit, running, pct = meta[ev]
        if nums[ev]:
            avg = sum(nums[ev]) / len(nums[ev])
            val_str = f"{avg:.6f}"
        else:
            val_str = fallback.get(ev, "<not counted>")
        out.write(f"{val_str},{unit},{ev},{running},{pct}\n")
PY
}

_gate_run_httpbin_workload_once() {
    local bin_path="$1"
    local iters="$2"
    local json_out="$3"
    local perf_csv_out="${4:-}"
    local perf_events="${5:-cycles,instructions,L1-dcache-load-misses,branch-misses,LLC-load-misses}"
    local prof_file="${6:-}"
    local perf_record_out="${7:-}"
    local perf_record_lbr="${8:-0}"
    local perf_bin="${9:-perf}"

    (
        local port srv_pid=""
        port="$(python3 -B -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()')"
        _cleanup_httpbin() {
            if [ -n "$srv_pid" ]; then
                kill -TERM "$srv_pid" 2>/dev/null || true
                local w=0
                while kill -0 "$srv_pid" 2>/dev/null && [ "$w" -lt 100 ]; do
                    sleep 0.05
                    w=$((w + 1))
                done
                if kill -0 "$srv_pid" 2>/dev/null; then
                    kill -KILL "$srv_pid" 2>/dev/null || true
                fi
                wait "$srv_pid" 2>/dev/null || true
                srv_pid=""
            fi
        }
        trap '_cleanup_httpbin' EXIT INT TERM

        if [ -n "$perf_record_out" ]; then
            if [ "$perf_record_lbr" = "1" ]; then
                BIND="127.0.0.1:${port}" WORKERS=1 "$perf_bin" record -e cycles:u -j any,u -o "$perf_record_out" -- "$bin_path" >/dev/null 2>&1 &
            else
                BIND="127.0.0.1:${port}" WORKERS=1 "$perf_bin" record -e cycles:u -o "$perf_record_out" -- "$bin_path" >/dev/null 2>&1 &
            fi
        elif [ -n "$perf_csv_out" ]; then
            BIND="127.0.0.1:${port}" WORKERS=1 "$perf_bin" stat -x , -e "$perf_events" -o "$perf_csv_out" -- "$bin_path" >/dev/null 2>&1 &
        elif [ -n "$prof_file" ]; then
            BIND="127.0.0.1:${port}" WORKERS=1 LLVM_PROFILE_FILE="$prof_file" "$bin_path" >/dev/null 2>&1 &
        else
            BIND="127.0.0.1:${port}" WORKERS=1 "$bin_path" >/dev/null 2>&1 &
        fi
        srv_pid=$!

        local i=0 ready=0
        while [ "$i" -lt 100 ]; do
            if ! kill -0 "$srv_pid" 2>/dev/null; then
                echo "[bench-gate] ERROR: httpbin_mh exited before listening on 127.0.0.1:${port}" >&2
                exit 1
            fi
            if python3 -B -c "import socket, sys; s=socket.create_connection(('127.0.0.1', int(sys.argv[1])), timeout=0.1); s.close()" "$port" 2>/dev/null; then
                ready=1
                break
            fi
            sleep 0.05
            i=$((i + 1))
        done
        if [ "$ready" -ne 1 ]; then
            echo "[bench-gate] ERROR: timed out waiting for httpbin_mh on 127.0.0.1:${port}" >&2
            exit 1
        fi

        python3 -B - "$port" "$iters" "$json_out" <<'PY'
import json, socket, sys, threading, time

port = int(sys.argv[1])
iters = int(sys.argv[2])
out_path = sys.argv[3]

small_json = json.dumps(
    {"user": "ana", "items": [1, 2, 3], "note": "hola mundo", "nested": {"k": True}},
    separators=(",", ":"),
).encode("utf-8")

items_64k = []
idx = 0
while len(json.dumps(items_64k, separators=(",", ":"))) < 64 * 1024:
    items_64k.append({
        "id": idx,
        "name": f"item-{idx}",
        "tags": ["a", "b", "c"],
        "price": idx * 1.5,
        "ok": (idx % 2) == 0,
    })
    idx += 1
large_json = json.dumps({"items": items_64k}, separators=(",", ":")).encode("utf-8")

def post_req(body: bytes) -> bytes:
    return (
        f"POST /post HTTP/1.1\r\nHost: 127.0.0.1\r\n"
        f"Content-Type: application/json\r\nContent-Length: {len(body)}\r\n"
        f"Connection: keep-alive\r\n\r\n"
    ).encode("ascii") + body

large_iters = max(16, iters // 8)
cases = [
    ("httpbin_mh_get", b"GET /get?bench=1 HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: keep-alive\r\n\r\n", iters),
    ("httpbin_mh_headers", b"GET /headers HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Custom: valor\r\nAccept-Language: en-US\r\nConnection: keep-alive\r\n\r\n", iters),
    ("httpbin_mh_bytes_4k", b"GET /bytes/4096?seed=42 HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: keep-alive\r\n\r\n", iters),
    ("httpbin_mh_gzip", b"GET /gzip HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: keep-alive\r\n\r\n", iters),
    ("httpbin_mh_brotli", b"GET /brotli HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: keep-alive\r\n\r\n", iters),
    ("httpbin_mh_zstd", b"GET /zstd HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: keep-alive\r\n\r\n", iters),
    ("httpbin_mh_post_json", post_req(small_json), iters),
    ("httpbin_mh_post_json_64k", post_req(large_json), large_iters),
]

def recv_response(sock, buf):
    while b"\r\n\r\n" not in buf:
        chunk = sock.recv(65536)
        if not chunk:
            raise RuntimeError("unexpected EOF reading headers")
        buf += chunk
    head_end = buf.index(b"\r\n\r\n") + 4
    cl = 0
    for line in buf[:head_end - 4].split(b"\r\n")[1:]:
        if line.lower().startswith(b"content-length:"):
            cl = int(line.split(b":", 1)[1].strip())
            break
    total = head_end + cl
    while len(buf) < total:
        chunk = sock.recv(65536)
        if not chunk:
            raise RuntimeError("unexpected EOF reading body")
        buf += chunk
    return buf[total:]

results = []
with socket.create_connection(("127.0.0.1", port), timeout=10.0) as sock:
    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    buf = bytearray()
    for key, req, n_iters in cases:
        for _ in range(min(16, n_iters)):
            sock.sendall(req)
            buf = recv_response(sock, buf)
        t0 = time.perf_counter_ns()
        for _ in range(n_iters):
            sock.sendall(req)
            buf = recv_response(sock, buf)
        dt = max(1, time.perf_counter_ns() - t0)
        results.append({
            "key": key,
            "payload_bytes": len(req),
            "ns_per_iter": round(dt / n_iters, 3),
            "requests": n_iters,
            "role": "gated",
        })

# Concurrent multi-connection pass so PGO/BOLT profiles exercise epoll multiplexing.
conc_workers = 4
conc_per_worker = max(16, iters // 4)
conc_req = b"GET /get?bench=concurrent HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: keep-alive\r\n\r\n"
conc_errors = []

def conc_worker():
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=10.0) as s:
            s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            b = bytearray()
            for _ in range(conc_per_worker):
                s.sendall(conc_req)
                b = recv_response(s, b)
    except Exception as exc:
        conc_errors.append(exc)

t0 = time.perf_counter_ns()
threads = [threading.Thread(target=conc_worker) for _ in range(conc_workers)]
for t in threads:
    t.start()
for t in threads:
    t.join()
if conc_errors:
    raise conc_errors[0]
conc_total = conc_workers * conc_per_worker
conc_dt = max(1, time.perf_counter_ns() - t0)
results.append({
    "key": "httpbin_mh_concurrent_get",
    "payload_bytes": len(conc_req),
    "ns_per_iter": round(conc_dt / conc_total, 3),
    "requests": conc_total,
    "role": "gated",
})

doc = {"binary": "httpbin_mh", "schema_version": 1, "results": results}
if out_path == "-":
    sys.stdout.write(json.dumps(doc) + "\n")
else:
    with open(out_path, "w", encoding="utf-8") as fh:
        json.dump(doc, fh)
        fh.write("\n")
PY
        _cleanup_httpbin
    )
}

# Records a `perf.data` profile of `httpbin_mh` under the full training workload
# for BOLT optimization. Tries LBR sampling (`-j any,u`) first and falls back to
# basic cycles sampling (`--no-lbr`), populating `GATE_PERF2BOLT_ARGS`.
gate_perf_record_httpbin_workload() {
    local bin_path="$1"
    local iters="$2"
    local perf_data_out="$3"
    local perf_bin="${4:-perf}"

    GATE_PERF2BOLT_ARGS=()
    rm -f "$perf_data_out"
    if _gate_run_httpbin_workload_once "$bin_path" "$iters" "/dev/null" "" "" "" "$perf_data_out" "1" "$perf_bin" 2>/dev/null \
        && [ -s "$perf_data_out" ]; then
        return 0
    fi
    rm -f "$perf_data_out"
    GATE_PERF2BOLT_ARGS=(--no-lbr)
    _gate_run_httpbin_workload_once "$bin_path" "$iters" "/dev/null" "" "" "" "$perf_data_out" "0" "$perf_bin"
}

# Runs a deterministic fixed-iteration HTTP/1.1 keep-alive workload against a
# local `httpbin_mh` binary, writing schema_version=1 benchmark JSON to `json_out`.
# When `perf_csv_out` is non-empty, wraps the `httpbin_mh` server under `perf stat`
# and repeats `repeat` times (averaging per-event counts into `perf_csv_out`).
gate_run_httpbin_workload() {
    local bin_path="$1"
    local iters="$2"
    local json_out="$3"
    local perf_csv_out="${4:-}"
    local perf_events="${5:-cycles,instructions,L1-dcache-load-misses,branch-misses,LLC-load-misses}"
    local prof_file="${6:-}"
    local repeat="${7:-1}"

    if [ "$repeat" -le 1 ] || [ -z "$perf_csv_out" ]; then
        local rep=1
        while [ "$rep" -le "$repeat" ]; do
            _gate_run_httpbin_workload_once "$bin_path" "$iters" "$json_out" "$perf_csv_out" "$perf_events" "$prof_file"
            rep=$((rep + 1))
        done
        return 0
    fi

    local rep_dir rep=1
    local rep_csvs=()
    rep_dir="$(mktemp -d "${TMPDIR:-/tmp}/mh_httpbin_rep.XXXXXX")"
    while [ "$rep" -le "$repeat" ]; do
        local rep_csv="${rep_dir}/rep_${rep}.csv"
        if ! _gate_run_httpbin_workload_once "$bin_path" "$iters" "$json_out" "$rep_csv" "$perf_events" "$prof_file"; then
            rm -rf "$rep_dir"
            return 1
        fi
        rep_csvs+=("$rep_csv")
        rep=$((rep + 1))
    done
    gate_average_perf_csvs "$perf_csv_out" "${rep_csvs[@]}"
    local rc=$?
    rm -rf "$rep_dir"
    return "$rc"
}

# Ensures `-C target-cpu=native` is enabled for hardware/PGO benchmark builds
# unless the caller already supplied an explicit `target-cpu=` or
# `target-feature=` flag in RUSTFLAGS.
gate_native_rustflags() {
    local base="${1:-}"
    case " $base " in
        *"target-cpu="*|*"target-feature="*)
            printf '%s\n' "$base"
            ;;
        *)
            if [ -n "$base" ]; then
                printf '%s -C target-cpu=native\n' "$base"
            else
                printf '%s\n' "-C target-cpu=native"
            fi
            ;;
    esac
}
