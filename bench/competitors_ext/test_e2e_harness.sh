#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
E2E_DIR="${SCRIPT_DIR}/e2e_servers"

CHECK_FEATURES=0
CHECK_FEATURES_LIST="axum,xitca-web,pingora"
while [[ $# -gt 0 ]]; do
    case "$1" in
        --check-features)
            CHECK_FEATURES=1
            if [[ $# -ge 2 && "$2" != -* ]]; then
                CHECK_FEATURES_LIST="$2"
                shift 2
            else
                shift
            fi
            ;;
        --check-features=*)
            CHECK_FEATURES=1
            CHECK_FEATURES_LIST="${1#--check-features=}"
            shift
            ;;
        -h|--help)
            echo "Usage: test_e2e_harness.sh [--check-features [feat1,feat2,...]]"
            exit 0
            ;;
        *)
            echo "Unknown option: $1" >&2
            exit 2
            ;;
    esac
done

pass() { echo "[PASS] $*"; }
fail() { echo "[FAIL] $*" >&2; exit 1; }

# 1. Verify standalone workspace isolation and required competitor feature flags
[[ -f "${E2E_DIR}/Cargo.toml" ]] || fail "missing ${E2E_DIR}/Cargo.toml"
[[ -f "${E2E_DIR}/src/main.rs" ]] || fail "missing ${E2E_DIR}/src/main.rs"
[[ -f "${SCRIPT_DIR}/run_e2e.sh" ]] || fail "missing ${SCRIPT_DIR}/run_e2e.sh"

grep -q '^\[workspace\]' "${E2E_DIR}/Cargo.toml" || fail "e2e_servers/Cargo.toml must declare [workspace]"
for feat in axum xitca-web pingora; do
    grep -q "^${feat} = " "${E2E_DIR}/Cargo.toml" || fail "e2e_servers/Cargo.toml missing feature: ${feat}"
    grep -q "feature = \"${feat}\"" "${E2E_DIR}/src/main.rs" || fail "e2e_servers/src/main.rs missing cfg for: ${feat}"
done
grep -q '^pingora-core = { version = "0\.9"' "${E2E_DIR}/Cargo.toml" || fail "e2e_servers/Cargo.toml must pin http-1 compatible pingora-core 0.9"
grep -q '^pingora-proxy = { version = "0\.9"' "${E2E_DIR}/Cargo.toml" || fail "e2e_servers/Cargo.toml must include pingora-proxy 0.9"
if grep -qE '^(pingora-http|bytes)\s*=' "${E2E_DIR}/Cargo.toml"; then
    fail "e2e_servers/Cargo.toml must not declare unused pingora-http or bytes dependencies"
fi
grep -q 'Response<Vec<u8>>' "${E2E_DIR}/src/main.rs" || fail "e2e_servers pingora ServeHttp must return http::Response<Vec<u8>>"
grep -q '"xitca-web-h2c"' "${E2E_DIR}/src/main.rs" || fail "e2e_servers missing xitca-web-h2c HTTP/2 prior-knowledge server mode"
grep -q 'HttpServiceBuilder::h2()' "${E2E_DIR}/src/main.rs" || fail "e2e_servers xitca-web-h2c must configure xitca_http::HttpServiceBuilder::h2()"
grep -q '"pingora-proxy"' "${E2E_DIR}/src/main.rs" || fail "e2e_servers missing realistic pingora-proxy upstream workload"
grep -q 'fn serve_pingora_proxy' "${E2E_DIR}/src/main.rs" || fail "e2e_servers missing serve_pingora_proxy implementation"
grep -q 'impl ProxyHttp for' "${E2E_DIR}/src/main.rs" || fail "e2e_servers pingora-proxy must implement real pingora_proxy::ProxyHttp"
grep -q 'http_proxy_service' "${E2E_DIR}/src/main.rs" || fail "e2e_servers pingora-proxy must use pingora_proxy::http_proxy_service"
[[ -f "${SCRIPT_DIR}/uWebSockets/e2e_server.cpp" ]] || fail "missing live uWebSockets/e2e_server.cpp harness"
grep -q -- '--server-threads' "${SCRIPT_DIR}/uWebSockets/e2e_server.cpp" || fail "uWebSockets/e2e_server.cpp must support --server-threads"
grep -q '"/ws"' "${SCRIPT_DIR}/uWebSockets/e2e_server.cpp" || fail "uWebSockets/e2e_server.cpp must expose /ws echo endpoint"
grep -q '"/ws-deflate"' "${SCRIPT_DIR}/uWebSockets/e2e_server.cpp" || fail "uWebSockets/e2e_server.cpp must expose /ws-deflate permessage-deflate endpoint"
grep -q 'uWS::SHARED_COMPRESSOR' "${SCRIPT_DIR}/uWebSockets/e2e_server.cpp" || fail "uWebSockets/e2e_server.cpp must enable uWS::SHARED_COMPRESSOR for permessage-deflate"
if grep -q -- '-DUWS_NO_ZLIB' "${SCRIPT_DIR}/run_e2e.sh"; then
    fail "run_e2e.sh must not pass -DUWS_NO_ZLIB when building uWebSockets (breaks permessage-deflate)"
fi
[[ -f "${SCRIPT_DIR}/quiche_e2e/Cargo.toml" ]] || fail "missing standalone quiche_e2e/Cargo.toml"
[[ -f "${SCRIPT_DIR}/quiche_e2e/src/main.rs" ]] || fail "missing standalone quiche_e2e/src/main.rs"
grep -q '^\[workspace\]' "${SCRIPT_DIR}/quiche_e2e/Cargo.toml" || fail "quiche_e2e/Cargo.toml must declare [workspace]"
grep -q '^quiche = ' "${SCRIPT_DIR}/quiche_e2e/Cargo.toml" || fail "quiche_e2e/Cargo.toml must depend on quiche"
python3 -B - "${SCRIPT_DIR}/quiche_e2e/src/main.rs" <<'PY' || fail "quiche_e2e must stop elapsed timer before mem_sampler.finish_all()"
import sys
src = open(sys.argv[1], "r", encoding="utf-8").read()
elapsed_idx = src.find("let elapsed = measured_start.map_or(")
finish_idx = src.find("mem_sampler.finish_all()")
assert elapsed_idx != -1 and finish_idx != -1, "missing elapsed or finish_all in quiche_e2e"
assert elapsed_idx < finish_idx, "elapsed must be computed before mem_sampler.finish_all()"
PY
if grep -q 'fn response_body' "${E2E_DIR}/src/main.rs"; then
    fail "e2e_servers pingora must not implement nonexistent ServeHttp::response_body"
fi
if grep -qE 'run_all\.sh.*uWebSockets|run_h2_h3\.sh.*quiche' "${SCRIPT_DIR}/run_e2e.sh"; then
    fail "run_e2e.sh must never substitute parser microbenchmarks for live uWebSockets or quiche E2E servers"
fi
if grep -q 'git clone.*uWebSockets' "${SCRIPT_DIR}/run_e2e.sh"; then
    fail "run_e2e.sh must pin uWebSockets to sources.json commit SHA instead of unpinned git clone"
fi
grep -q 'load_git_source_spec "uWebSockets"' "${SCRIPT_DIR}/run_e2e.sh" || fail "run_e2e.sh must load uWebSockets pin from sources.json"
grep -q -- '--features h3-quic' "${SCRIPT_DIR}/run_e2e.sh" || fail "run_e2e.sh must enable --features h3-quic for live encrypted HTTP/3 in e2e_bench"
pass "e2e_servers standalone crate declares [workspace], axum/xitca-web/pingora/real pingora-proxy, pinned multi-threaded uWebSockets, and quiche_e2e"

# 2. Verify zero forbidden lint/test-suppression attributes
if grep -rnE '#!?\[(allow|ignore|rustfmt::skip)' "${E2E_DIR}/src" "${SCRIPT_DIR}/quiche_e2e/src"; then
    fail "forbidden attribute found in ${E2E_DIR}/src or ${SCRIPT_DIR}/quiche_e2e/src"
fi
pass "e2e_servers and quiche_e2e have zero forbidden attributes"

# 3. Verify run_e2e.sh syntax, --help output, and shared gate_native_rustflags() SIMD contract
bash -n "${REPO_ROOT}/scripts/_bench_gate_common.sh" "${SCRIPT_DIR}/common.sh" "${SCRIPT_DIR}/run_e2e.sh" || fail "bash -n failed for gate/common/run_e2e.sh"
grep -q '_bench_gate_common\.sh' "${SCRIPT_DIR}/run_e2e.sh" || fail "run_e2e.sh must source scripts/_bench_gate_common.sh"
grep -q 'gate_native_rustflags' "${SCRIPT_DIR}/run_e2e.sh" || fail "run_e2e.sh must reuse gate_native_rustflags"
help_out="$(bash "${SCRIPT_DIR}/run_e2e.sh" --help)"
for token in e2e_bench --target-rps --rattle-benchmark --httpbin-head-to-head --httpbin-variants --httpbin-suites --uwebsockets --quiche; do
    echo "${help_out}" | grep -q -- "${token}" || fail "run_e2e.sh --help missing ${token}"
done
(
    source "${SCRIPT_DIR}/run_e2e.sh"
    [[ "$(gate_native_rustflags "")" == "-C target-cpu=native" ]] || fail "gate_native_rustflags('') mismatch"
    [[ "$(gate_native_rustflags "-D warnings")" == "-D warnings -C target-cpu=native" ]] || fail "gate_native_rustflags('-D warnings') mismatch"
    [[ "$(gate_native_rustflags "-C target-cpu=x86-64-v3")" == "-C target-cpu=x86-64-v3" ]] || fail "gate_native_rustflags target-cpu override mismatch"
    [[ "$(gate_native_rustflags "-C target-feature=+avx2")" == "-C target-feature=+avx2" ]] || fail "gate_native_rustflags target-feature override mismatch"
) || fail "run_e2e.sh gate_native_rustflags contract check failed"
pass "run_e2e.sh syntax, --help, and gate_native_rustflags() verified"

# 4. Offline stub-cargo RUSTFLAGS propagation test for run_e2e.sh
TMP_WORK="$(mktemp -d /tmp/e2e_harness_test_XXXXXX)"
TMP_BIN="${TMP_WORK}/e2e_servers_ext"
cleanup_all() { rm -rf "${TMP_WORK}"; }
trap cleanup_all EXIT

mkdir -p "${TMP_WORK}/bin"
cat > "${TMP_WORK}/bin/cargo" <<'EOF'
#!/usr/bin/env bash
printf '%s\t%s\t%s\n' "$PWD" "${RUSTFLAGS:-}" "$*" >> "${STUB_CARGO_LOG}"
EOF
chmod +x "${TMP_WORK}/bin/cargo"

check_e2e_rustflags() {
    local in_rf="$1" expected_rf="$2"
    local log_file="${TMP_WORK}/cargo.log"
    : > "${log_file}"
    STUB_CARGO_LOG="${log_file}" PATH="${TMP_WORK}/bin:${PATH}" RUSTFLAGS="${in_rf}" \
        bash "${SCRIPT_DIR}/run_e2e.sh" --iters 2 --concurrency 1 --features pingora >/dev/null
    local line_count
    line_count="$(wc -l < "${log_file}" | tr -d '[:space:]')"
    [[ "${line_count}" == "2" ]] || fail "expected 2 stub cargo calls for run_e2e.sh, got ${line_count}"
    local line1 line2
    line1="$(sed -n '1p' "${log_file}")"
    line2="$(sed -n '2p' "${log_file}")"
    [[ "${line1}" == "${REPO_ROOT}"$'\t'"${expected_rf}"$'\t'*e2e_bench* ]] || fail "run_e2e.sh e2e_bench RUSTFLAGS mismatch: got '${line1}', expected '${expected_rf}'"
    [[ "${line2}" == "${E2E_DIR}"$'\t'"${expected_rf}"$'\t'*--features\ pingora* ]] || fail "run_e2e.sh e2e_servers RUSTFLAGS mismatch: got '${line2}', expected '${expected_rf}'"
}

check_e2e_rustflags "" "-C target-cpu=native"
check_e2e_rustflags "-D warnings" "-D warnings -C target-cpu=native"
check_e2e_rustflags "-C target-cpu=x86-64-v3" "-C target-cpu=x86-64-v3"
check_e2e_rustflags "-C target-feature=+avx2" "-C target-feature=+avx2"

# 4b. Verify --target-rps forwarding to both e2e_bench and e2e_servers, plus invalid value rejection
rps_log="${TMP_WORK}/rps_cargo.log"
: > "${rps_log}"
STUB_CARGO_LOG="${rps_log}" PATH="${TMP_WORK}/bin:${PATH}" \
    bash "${SCRIPT_DIR}/run_e2e.sh" --iters 2 --concurrency 1 --target-rps 500 --features pingora >/dev/null
rps_line1="$(sed -n '1p' "${rps_log}")"
rps_line2="$(sed -n '2p' "${rps_log}")"
[[ "${rps_line1}" == *"--target-rps 500"* ]] || fail "run_e2e.sh did not forward --target-rps 500 to e2e_bench: ${rps_line1}"
[[ "${rps_line2}" == *"--target-rps 500"* ]] || fail "run_e2e.sh did not forward --target-rps 500 to e2e_servers: ${rps_line2}"

for bad_rps in 0 abc; do
    rc=0
    PATH="${TMP_WORK}/bin:${PATH}" bash "${SCRIPT_DIR}/run_e2e.sh" --target-rps "${bad_rps}" >/dev/null 2>&1 || rc=$?
    [[ "${rc}" -eq 2 ]] || fail "expected exit 2 for --target-rps ${bad_rps}, got ${rc}"
done
rc=0
PATH="${TMP_WORK}/bin:${PATH}" bash "${SCRIPT_DIR}/run_e2e.sh" --target-rps >/dev/null 2>&1 || rc=$?
[[ "${rc}" -eq 2 ]] || fail "expected exit 2 for missing --target-rps value, got ${rc}"
pass "run_e2e.sh offline stub-cargo RUSTFLAGS and --target-rps forwarding/validation verified"

# 4c. Verify --self-test does NOT forward full-run default --iters 200 / --concurrency 4 unless explicitly passed
st_log="${TMP_WORK}/selftest_cargo.log"
: > "${st_log}"
STUB_CARGO_LOG="${st_log}" PATH="${TMP_WORK}/bin:${PATH}" \
    bash "${SCRIPT_DIR}/run_e2e.sh" --self-test --features pingora >/dev/null
st_line1="$(sed -n '1p' "${st_log}")"
st_line2="$(sed -n '2p' "${st_log}")"
[[ "${st_line1}" == *"--self-test"* ]] || fail "run_e2e.sh --self-test did not forward --self-test to e2e_bench: ${st_line1}"
[[ "${st_line1}" != *"--iters"* ]] || fail "run_e2e.sh --self-test must not forward default --iters to e2e_bench: ${st_line1}"
[[ "${st_line1}" != *"--concurrency"* ]] || fail "run_e2e.sh --self-test must not forward default --concurrency to e2e_bench: ${st_line1}"
[[ "${st_line2}" == *"--iters 32 --concurrency 2"* ]] || fail "run_e2e.sh --self-test must use fast 32x2 defaults for e2e_servers: ${st_line2}"

: > "${st_log}"
STUB_CARGO_LOG="${st_log}" PATH="${TMP_WORK}/bin:${PATH}" \
    bash "${SCRIPT_DIR}/run_e2e.sh" --self-test --iters 8 --concurrency 1 >/dev/null
st_override="$(sed -n '1p' "${st_log}")"
[[ "${st_override}" == *"--iters 8 --concurrency 1 --self-test"* ]] || fail "run_e2e.sh --self-test explicit overrides not forwarded: ${st_override}"

: > "${st_log}"
STUB_CARGO_LOG="${st_log}" PATH="${TMP_WORK}/bin:${PATH}" \
    bash "${SCRIPT_DIR}/run_e2e.sh" >/dev/null
st_full="$(sed -n '1p' "${st_log}")"
[[ "${st_full}" == *"--iters 200 --concurrency 4"* ]] || fail "run_e2e.sh full-run defaults mismatch: ${st_full}"
pass "run_e2e.sh --self-test fast-iteration default contract verified"

# 5. Offline compile, unit tests, and smoke run of default std-tcp-baseline target (zero external crates needed)
TMP_TEST_BIN="${TMP_WORK}/e2e_servers_tests"
rustc --edition 2024 --test "${E2E_DIR}/src/main.rs" -o "${TMP_TEST_BIN}" || fail "rustc offline --test compile failed for e2e_servers/src/main.rs"
"${TMP_TEST_BIN}" >/dev/null || fail "e2e_servers offline unit tests failed"
rustc --edition 2024 -O "${E2E_DIR}/src/main.rs" -o "${TMP_BIN}" || fail "rustc offline compile failed for e2e_servers/src/main.rs"
"${TMP_BIN}" --iters 4 --concurrency 2 --json | python3 -B -c '
import json, sys
doc = json.load(sys.stdin)
assert doc["schema_version"] == 1
assert len(doc["stacks"]) == 1
s = doc["stacks"][0]
assert s["stack"] == "std-tcp-baseline"
assert s["load_mode"] == "closed-loop"
assert s["isolation"] == "subprocess"
assert s["requests"] == 8
assert s["rps"] > 0
assert "pss_kib" in s and "p999_us" in s and "max_us" in s
assert "server_rss_kib" in s and "server_pss_kib" in s
assert "client_rss_kib" in s and "client_pss_kib" in s
assert s["max_us"] >= s["p999_us"] >= s["p99_us"]
' || fail "e2e_servers offline smoke run failed"
"${TMP_BIN}" --iters=4 --concurrency=2 --target-rps=200 --json | python3 -B -c '
import json, sys
doc = json.load(sys.stdin)
s = doc["stacks"][0]
assert s["load_mode"] == "open-loop"
assert s["isolation"] == "subprocess"
assert s["requests"] == 8
assert s["max_us"] >= s["p999_us"] >= s["p99_us"] >= s["p95_us"]
' || fail "e2e_servers open-loop --flag=value smoke run failed"
"${TMP_BIN}" --iters 4 --concurrency 2 --protocol all --h2-in-flight 4 --json | python3 -B -c '
import json, sys
doc = json.load(sys.stdin)
assert doc["schema_version"] == 1
assert len(doc["stacks"]) == 2, f"expected h1 + h2c stacks, got {doc}"
protos = [s["protocol"] for s in doc["stacks"]]
assert protos == ["http/1.1", "http/2"], f"unexpected protocols: {protos}"
for s in doc["stacks"]:
    assert s["requests"] == 8
    assert s["rps"] > 0
' || fail "e2e_servers --protocol all HTTP/1.1 + HTTP/2 smoke run failed"
for bad_args in "--iters 0" "--iters=0" "--concurrency 0" "--concurrency=0" "--target-rps 0" "--target-rps=0"; do
    rc=0
    # shellcheck disable=SC2086
    "${TMP_BIN}" ${bad_args} >/dev/null 2>&1 || rc=$?
    [[ "${rc}" -ne 0 ]] || fail "e2e_servers must reject '${bad_args}' with non-zero exit"
done
python3 -B - "${SCRIPT_DIR}/sources.json" <<'PY' || fail "sources.json missing required server/codec competitor pins"
import json, re, sys
data = json.load(open(sys.argv[1], "r", encoding="utf-8"))
by_name = {c["name"]: c for c in data.get("competitors", [])}
for req in ("uWebSockets", "quiche", "zlib-ng", "brotli", "zstd", "rattle-benchmark"):
    assert req in by_name, f"missing competitor in sources.json: {req}"
    assert re.fullmatch(r"[0-9a-f]{40}", by_name[req].get("ref", "")), f"invalid sha for {req}"
PY
pass "e2e_servers offline build, subprocess isolation, open-loop latency, and sources.json pins verified"

# 5b. Verify live/SKIP uWebSockets & quiche E2E modes (never substituting parser microbenchmarks)
uws_skip_log="${TMP_WORK}/uws_skip_cargo.log"
: > "${uws_skip_log}"
uws_skip_err="$(STUB_CARGO_LOG="${uws_skip_log}" PATH="${TMP_WORK}/bin:${PATH}" \
    COMPETITORS_CACHE_DIR="${TMP_WORK}/empty_cache" \
    bash "${SCRIPT_DIR}/run_e2e.sh" --self-test --offline --uwebsockets --quiche 2>&1 >/dev/null)"
echo "${uws_skip_err}" | grep -q '\[SKIP\] uWebSockets live E2E server unavailable' || fail "missing uWebSockets offline [SKIP] diagnostic: ${uws_skip_err}"
echo "${uws_skip_err}" | grep -q 'refusing to substitute parser microbench' || fail "uWebSockets [SKIP] missing parser-microbench refusal"
echo "${uws_skip_err}" | grep -q '\[SKIP\] quiche live HTTP/3 E2E server unavailable' || fail "missing quiche offline [SKIP] diagnostic: ${uws_skip_err}"

# Verify live uWebSockets E2E path using a real loopback HTTP/1.1 server stub + compiled e2e_servers client
cat > "${TMP_WORK}/bin/stub_uws_server" <<EOF
#!/usr/bin/env bash
exec "${TMP_BIN}" --serve std-tcp-baseline
EOF
chmod +x "${TMP_WORK}/bin/stub_uws_server"

cat > "${TMP_WORK}/bin/stub_quiche_e2e" <<'EOF'
#!/usr/bin/env bash
echo "{\"schema_version\":1,\"stack\":\"quiche-h3-e2e\",\"args\":\"$*\"}"
EOF
chmod +x "${TMP_WORK}/bin/stub_quiche_e2e"

live_out="$(STUB_CARGO_LOG="${uws_skip_log}" PATH="${TMP_WORK}/bin:${PATH}" \
    UWS_E2E_BIN="${TMP_WORK}/bin/stub_uws_server" \
    QUICHE_E2E_BIN="${TMP_WORK}/bin/stub_quiche_e2e" \
    E2E_SERVERS_BIN="${TMP_BIN}" \
    bash "${SCRIPT_DIR}/run_e2e.sh" --iters 4 --warmup 2 --concurrency 2 --h2-in-flight 6 --workload h3-1rtt,h3-0rtt,h3-dgram,wt --uwebsockets --quiche --json)"
echo "${live_out}" | python3 -B -m json.tool >/dev/null || fail "run_e2e.sh --json --uwebsockets --quiche did not emit a single valid JSON document: ${live_out}"
echo "${live_out}" | python3 -B -c '
import json, sys
doc = json.load(sys.stdin)
assert doc["schema_version"] == 1, doc
docs = doc["runs"]
assert len(docs) == 2, f"expected 2 merged JSON runs (uwebsockets + quiche), got {len(docs)}"
uws = docs[0]["stacks"][0]
assert uws["stack"] == "uwebsockets", uws
assert uws["isolation"] == "external", uws
assert uws["requests"] == 8, uws
assert uws["rps"] > 0, uws
assert docs[1]["stack"] == "quiche-h3-e2e", docs[1]
assert "--iters 4" in docs[1]["args"] and "--warmup 2" in docs[1]["args"], docs[1]
assert "--h3-in-flight 6" in docs[1]["args"], f"expected --h2-in-flight fallback to --h3-in-flight: {docs[1]}"
assert "--workload h3-1rtt,h3-0rtt,h3-dgram,wt" in docs[1]["args"], f"expected --workload forwarding: {docs[1]}"
' || fail "live uWebSockets/quiche E2E runner verification failed: ${live_out}"

quiche_override_out="$(STUB_CARGO_LOG="${uws_skip_log}" PATH="${TMP_WORK}/bin:${PATH}" \
    QUICHE_E2E_BIN="${TMP_WORK}/bin/stub_quiche_e2e" \
    bash "${SCRIPT_DIR}/run_e2e.sh" --iters 4 --concurrency 2 --h2-in-flight 6 --h3-in-flight 12 --workload wt --quiche --json)"
echo "${quiche_override_out}" | python3 -B -c '
import json, sys
doc = json.load(sys.stdin)
q = doc["runs"][0]
assert "--h3-in-flight 12" in q["args"] and "--workload wt" in q["args"], q
' || fail "run_e2e.sh --h3-in-flight override verification failed: ${quiche_override_out}"

# Verify mixed H3 + WebSocket --workload strips WS items before invoking quiche_e2e_bench,
# and WebSocket-only --workload skips quiche cleanly with a [SKIP] diagnostic.
quiche_mixed_out="$(STUB_CARGO_LOG="${uws_skip_log}" PATH="${TMP_WORK}/bin:${PATH}" \
    QUICHE_E2E_BIN="${TMP_WORK}/bin/stub_quiche_e2e" \
    bash "${SCRIPT_DIR}/run_e2e.sh" --iters 4 --concurrency 2 --workload h3-1rtt,ws,wt,ws-deflate --quiche --json)"
echo "${quiche_mixed_out}" | python3 -B -c '
import json, sys
doc = json.load(sys.stdin)
assert len(doc["runs"]) == 1, doc
q = doc["runs"][0]
assert q["stack"] == "quiche-h3-e2e", q
assert "--workload h3-1rtt,wt" in q["args"], f"expected WS items filtered out for quiche: {q}"
assert "ws" not in q["args"], f"WebSocket workload leaked to quiche_e2e_bench: {q}"
' || fail "run_e2e.sh quiche mixed workload filtering failed: ${quiche_mixed_out}"

quiche_ws_only_err="${TMP_WORK}/quiche_ws_only.err"
quiche_ws_only_out="$(STUB_CARGO_LOG="${uws_skip_log}" PATH="${TMP_WORK}/bin:${PATH}" \
    QUICHE_E2E_BIN="${TMP_WORK}/bin/stub_quiche_e2e" \
    bash "${SCRIPT_DIR}/run_e2e.sh" --iters 4 --concurrency 2 --workload ws,ws-deflate --quiche --json 2>"${quiche_ws_only_err}")"
grep -q '\[SKIP\] quiche live HTTP/3 E2E skipped' "${quiche_ws_only_err}" \
    || fail "missing [SKIP] diagnostic for quiche with WebSocket-only workload: $(cat "${quiche_ws_only_err}")"
echo "${quiche_ws_only_out}" | python3 -B -c '
import json, sys
doc = json.load(sys.stdin)
assert doc["schema_version"] == 1 and doc["runs"] == [], f"expected empty runs for skipped quiche WS-only workload: {doc}"
' || fail "run_e2e.sh quiche WebSocket-only skip JSON failed: ${quiche_ws_only_out}"

# Verify --h3-in-flight, --workload, and baseline flags are forwarded to e2e_bench too
h3_wl_log="${TMP_WORK}/h3_wl_cargo.log"
: > "${h3_wl_log}"
STUB_CARGO_LOG="${h3_wl_log}" PATH="${TMP_WORK}/bin:${PATH}" \
    bash "${SCRIPT_DIR}/run_e2e.sh" --iters 4 --concurrency 2 --h3-in-flight 12 --workload h3-1rtt,ws,ws-deflate \
    --save-baseline "${TMP_WORK}/base.json" --baseline "${TMP_WORK}/ref.json" --max-regression-pct 7.5 --min-delta-ns 2.0 --gate-all >/dev/null
h3_wl_line="$(sed -n '1p' "${h3_wl_log}")"
for tok in "--h3-in-flight 12" "--workload h3-1rtt,ws,ws-deflate" "--save-baseline ${TMP_WORK}/base.json" "--baseline ${TMP_WORK}/ref.json" "--max-regression-pct 7.5" "--min-delta-ns 2.0" "--gate-all"; do
    [[ "${h3_wl_line}" == *"${tok}"* ]] || fail "run_e2e.sh did not forward '${tok}' to e2e_bench: ${h3_wl_line}"
done

# Verify uWebSockets --workload ws,ws-deflate forwards --bench-ws-addr to E2E_BENCH_BIN
cat > "${TMP_WORK}/bin/stub_e2e_bench" <<'EOF'
#!/usr/bin/env bash
echo "{\"schema_version\":1,\"stack\":\"uwebsockets-ws\",\"args\":\"$*\"}"
EOF
chmod +x "${TMP_WORK}/bin/stub_e2e_bench"
uws_ws_out="$(STUB_CARGO_LOG="${uws_skip_log}" PATH="${TMP_WORK}/bin:${PATH}" \
    UWS_E2E_BIN="${TMP_WORK}/bin/stub_uws_server" \
    E2E_BENCH_BIN="${TMP_WORK}/bin/stub_e2e_bench" \
    bash "${SCRIPT_DIR}/run_e2e.sh" --iters 4 --concurrency 2 --workload ws,ws-deflate --uwebsockets --json)"
echo "${uws_ws_out}" | python3 -B -c '
import json, sys
doc = json.load(sys.stdin)
assert len(doc["runs"]) == 1, doc
r = doc["runs"][0]
assert r["stack"] == "uwebsockets-ws", r
assert "--bench-ws-addr 127.0.0.1:" in r["args"] and "--stack-name uwebsockets" in r["args"] and "--workload ws,ws-deflate" in r["args"], r
' || fail "run_e2e.sh uWebSockets WebSocket forwarding failed: ${uws_ws_out}"
rc=0
PATH="${TMP_WORK}/bin:${PATH}" bash "${SCRIPT_DIR}/run_e2e.sh" --workload bogus >/dev/null 2>&1 || rc=$?
[[ "${rc}" -eq 2 ]] || fail "expected exit 2 for invalid --workload, got ${rc}"

# 5c. Verify run_e2e.sh --json --features merges e2e_bench + e2e_servers into a single valid JSON document
mkdir -p "${TMP_WORK}/bin_json"
cat > "${TMP_WORK}/bin_json/cargo" <<'EOF'
#!/usr/bin/env bash
if [[ "$*" == *"e2e_bench"* ]]; then
    echo '{"schema_version":1,"benchmarks":[{"name":"h1_keepalive_get","rps":1000.0}]}'
else
    echo '{"schema_version":1,"stacks":[{"stack":"pingora","rps":900.0}]}'
fi
EOF
chmod +x "${TMP_WORK}/bin_json/cargo"
merged_json_out="$(PATH="${TMP_WORK}/bin_json:${PATH}" bash "${SCRIPT_DIR}/run_e2e.sh" --self-test --features pingora --json)"
echo "${merged_json_out}" | python3 -B -m json.tool >/dev/null || fail "run_e2e.sh --json --features did not emit a single valid JSON document: ${merged_json_out}"
echo "${merged_json_out}" | python3 -B -c '
import json, sys
doc = json.load(sys.stdin)
assert doc["schema_version"] == 1, doc
assert len(doc["runs"]) == 2, doc
assert doc["runs"][0]["benchmarks"][0]["name"] == "h1_keepalive_get", doc
assert doc["runs"][1]["stacks"][0]["stack"] == "pingora", doc
' || fail "run_e2e.sh --json --features merged JSON content mismatch: ${merged_json_out}"

single_json_out="$(PATH="${TMP_WORK}/bin_json:${PATH}" bash "${SCRIPT_DIR}/run_e2e.sh" --self-test --json)"
echo "${single_json_out}" | python3 -B -c '
import json, sys
doc = json.load(sys.stdin)
assert doc["schema_version"] == 1, doc
assert "runs" in doc and len(doc["runs"]) == 1, f"single-runner --json must use consistent runs[] schema: {doc}"
assert doc["runs"][0]["benchmarks"][0]["name"] == "h1_keepalive_get", doc
' || fail "run_e2e.sh single-runner --json schema mismatch: ${single_json_out}"

# 5d. Verify timed-out uWebSockets server process is killed and reaped (zero leaked processes)
cat > "${TMP_WORK}/bin/hung_uws_server" <<EOF
#!/usr/bin/env bash
echo "\$\$" > "${TMP_WORK}/hung_uws.pid"
sleep 30
EOF
chmod +x "${TMP_WORK}/bin/hung_uws_server"
timeout_err="$(STUB_CARGO_LOG="${uws_skip_log}" PATH="${TMP_WORK}/bin:${PATH}" \
    UWS_E2E_BIN="${TMP_WORK}/bin/hung_uws_server" \
    UWS_READY_TIMEOUT_MS=200 \
    bash "${SCRIPT_DIR}/run_e2e.sh" --self-test --uwebsockets 2>&1 >/dev/null)"
echo "${timeout_err}" | grep -q 'timed out waiting for READY line' || fail "missing timeout diagnostic for hung uWebSockets server: ${timeout_err}"
if [[ -f "${TMP_WORK}/hung_uws.pid" ]]; then
    hung_pid="$(cat "${TMP_WORK}/hung_uws.pid")"
    if kill -0 "${hung_pid}" 2>/dev/null; then
        kill -KILL "${hung_pid}" 2>/dev/null || true
        fail "timed-out uWebSockets server process ${hung_pid} leaked"
    fi
fi
pass "run_e2e.sh live uWebSockets/quiche E2E runners, consistent JSON schema, timed-out server cleanup, and offline [SKIP] diagnostics verified"

# 5e. Verify --httpbin-head-to-head offline [SKIP], invalid suite rejection, and merged --json output
h2h_skip_err="$(STUB_CARGO_LOG="${uws_skip_log}" PATH="${TMP_WORK}/bin:${PATH}" \
    COMPETITORS_CACHE_DIR="${TMP_WORK}/empty_cache" \
    RATTLE_BENCHMARK_COMPETITORS_DIR="" \
    bash "${SCRIPT_DIR}/run_e2e.sh" --self-test --offline --httpbin-head-to-head 2>&1 >/dev/null)"
echo "${h2h_skip_err}" | grep -q '\[SKIP\] httpbin head-to-head benchmark unavailable' \
    || fail "missing --httpbin-head-to-head offline [SKIP] diagnostic: ${h2h_skip_err}"

rc=0
PATH="${TMP_WORK}/bin:${PATH}" bash "${SCRIPT_DIR}/run_e2e.sh" --httpbin-head-to-head --httpbin-suites bogus >/dev/null 2>&1 || rc=$?
[[ "${rc}" -eq 2 ]] || fail "expected exit 2 for invalid --httpbin-suites, got ${rc}"

cat > "${TMP_WORK}/bin/stub_httpbin_h2h" <<'EOF'
#!/usr/bin/env bash
echo "{\"schema_version\":1,\"stack\":\"httpbin-head-to-head\",\"args\":\"$*\"}"
EOF
chmod +x "${TMP_WORK}/bin/stub_httpbin_h2h"
h2h_json_out="$(PATH="${TMP_WORK}/bin_json:${PATH}" \
    HTTPBIN_H2H_RUNNER="${TMP_WORK}/bin/stub_httpbin_h2h" \
    bash "${SCRIPT_DIR}/run_e2e.sh" --self-test --httpbin-head-to-head --httpbin-variants httpbin_mh,rust-axum,go --httpbin-suites bench,tail --json)"
echo "${h2h_json_out}" | python3 -B -c '
import json, sys
doc = json.load(sys.stdin)
assert doc["schema_version"] == 1 and len(doc["runs"]) == 2, doc
assert doc["runs"][1]["stack"] == "httpbin-head-to-head", doc
assert "--variants httpbin_mh,rust-axum,go" in doc["runs"][1]["args"], doc
assert "--suites bench,tail" in doc["runs"][1]["args"], doc
' || fail "run_e2e.sh --httpbin-head-to-head --json merge verification failed: ${h2h_json_out}"
pass "run_e2e.sh --httpbin-head-to-head offline [SKIP], CLI validation, and JSON merging verified"

# 6. Optional online/cached feature compile check (--check-features)
if [[ "${CHECK_FEATURES}" -eq 1 ]]; then
    had_lock=0
    [[ -f "${E2E_DIR}/Cargo.lock" ]] && had_lock=1
    IFS=',' read -r -a feats <<< "${CHECK_FEATURES_LIST}"
    for feat in "${feats[@]}"; do
        [[ -n "${feat}" ]] || continue
        (cd "${E2E_DIR}" && cargo check --target-dir "${TMP_WORK}/target" --features "${feat}") || {
            [[ "${had_lock}" -eq 0 ]] && rm -f "${E2E_DIR}/Cargo.lock"
            fail "cargo check --features ${feat} failed for e2e_servers"
        }
        pass "e2e_servers --check-features verified: ${feat}"
    done
    [[ "${had_lock}" -eq 0 ]] && rm -f "${E2E_DIR}/Cargo.lock"
fi
