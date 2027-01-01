#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# Source helper functions without executing main()
# shellcheck source=bench/competitors_ext/run_h2_h3.sh
source "${SCRIPT_DIR}/run_h2_h3.sh"

# Test 1: sources.json pins valid 40-hex commit SHAs for all H2 & H3 competitors
EXPECTED_H2=(nghttp2 ls-hpack h2o hyperium-h2 ntex-h2 xitca-web)
EXPECTED_H3=(nghttp3 ls-qpack quiche hyperium-h3 h2o-h3 quicly ngtcp2 lsquic quinn s2n-quic msquic)

for comp in "${EXPECTED_H2[@]}" "${EXPECTED_H3[@]}"; do
    src_key="${comp}"
    [[ "${comp}" == "h2o-h3" ]] && src_key="h2o"
    spec="$(load_git_source_spec "${src_key}" "${SCRIPT_DIR}/sources.json")"
    IFS=$'\t' read -r url sha <<< "${spec}"
    if [[ ! "${url}" =~ ^https://github\.com/.+\.git$ ]]; then
        fail "sources.json invalid GitHub URL for ${comp}: '${url}'"
    fi
    if [[ ! "${sha}" =~ ^[0-9a-f]{40}$ ]]; then
        fail "sources.json ref for ${comp} must be a pinned 40-hex commit SHA, got '${sha}'"
    fi
    pass "sources.json pins ${comp} (source=${src_key}) to ${sha:0:12}"
done

# Test 1b: sources.json documents deferred H2 and Wave-2 H3 competitors
python3 -B - "${SCRIPT_DIR}/sources.json" <<'PY'
import json, sys
data = json.load(open(sys.argv[1], "r", encoding="utf-8"))
deferred = {d["name"]: d for d in data.get("deferred_competitors", [])}
for req in ("pingora", "uWebSockets-h2", "google-quiche", "proxygen", "mvfst"):
    assert req in deferred, f"missing deferred_competitors entry: {req}"
    assert deferred[req].get("reason") and deferred[req].get("notes"), f"incomplete deferral rationale for {req}"
assert "s2n-quic" not in deferred, "s2n-quic should be promoted out of deferred_competitors"
assert "msquic" not in deferred, "msquic should be promoted out of deferred_competitors"
PY
pass "sources.json documents explicit deferral rationale for H2 & Wave-2 H3 stacks"

# Test 2: C and Rust harness sources exist and cover codec + frame benchmarks
for harness in ls-hpack/bench.c nghttp2/bench.c h2o/bench.c ls-qpack/bench.c nghttp3/bench.c; do
    if [[ ! -f "${SCRIPT_DIR}/${harness}" ]]; then
        fail "missing expected C harness: ${harness}"
    fi
    if ! grep -q 'bench_run_codec_suite_loaded' "${SCRIPT_DIR}/${harness}"; then
        fail "C harness ${harness} must use shared bench_run_codec_suite_loaded helper"
    fi
    pass "C harness uses shared runner: ${harness}"
done

for harness in nghttp2/bench.c h2o/bench.c nghttp3/bench.c h2o-h3/bench.c quicly/bench.c ngtcp2/bench.c lsquic/bench.c msquic/bench.c; do
    if [[ ! -f "${SCRIPT_DIR}/${harness}" ]]; then
        fail "missing expected C harness: ${harness}"
    fi
    if ! grep -q 'bench_run_named_payload_loaded' "${SCRIPT_DIR}/${harness}"; then
        fail "C harness ${harness} must benchmark named payloads via bench_run_named_payload_loaded"
    fi
    pass "C harness includes named payload benchmark: ${harness}"
done

if grep -qE 'bench_run_(named_payload|codec_suite)\s*\(' "${SCRIPT_DIR}/common/bench_common.h"; then
    fail "bench_common.h must not retain dead bench_run_named_payload or bench_run_codec_suite wrappers"
fi
if ! grep -q 'bench_parse_kv_headers' "${SCRIPT_DIR}/common/bench_common.h" || \
   ! grep -q 'bench_unpack_varied' "${SCRIPT_DIR}/common/bench_common.h" || \
   ! grep -q 'bench_run_timing_varied' "${SCRIPT_DIR}/common/bench_common.h" || \
   ! grep -q 'bench_run_varied_payload' "${SCRIPT_DIR}/common/bench_common.h" || \
   ! grep -q 'bench_run_varied_codec_loaded' "${SCRIPT_DIR}/common/bench_common.h" || \
   ! grep -q 'bench_emit_skipped_varied' "${SCRIPT_DIR}/common/bench_common.h"; then
    fail "bench_common.h must provide bench_parse_kv_headers and shared varied batch helpers"
fi
pass "bench_common.h removes dead wrappers and provides bench_parse_kv_headers + varied batch helpers"

for harness in nghttp2/bench.c ls-hpack/bench.c common/h2_harness.rs; do
    if ! grep -q 'h2-encode' "${SCRIPT_DIR}/${harness}"; then
        fail "H2 harness ${harness} must benchmark h2-encode HPACK encoding payloads"
    fi
done
for harness in hyperium-h2/src/main.rs ntex-h2/src/main.rs xitca-web/src/main.rs; do
    if ! grep -q 'define_h2_harness!' "${SCRIPT_DIR}/${harness}"; then
        fail "H2 harness ${harness} must use shared common/h2_harness.rs define_h2_harness!"
    fi
done
if ! grep -q 'common/h2_harness.rs' "${SCRIPT_DIR}/run_h2_h3.sh"; then
    fail "run_h2_h3.sh must copy common/h2_harness.rs into standalone H2-fork crates"
fi
if grep -q 'h2o_hpack_flatten_request' "${SCRIPT_DIR}/h2o/bench.c" || ! grep -q 'framed_request_only' "${SCRIPT_DIR}/h2o/bench.c"; then
    fail "h2o/bench.c must exclude framed h2o_hpack_flatten_request() from raw h2-encode rows"
fi
if grep -q 'bench_run_named_payload_loaded.*"h2-frame-decode"' "${SCRIPT_DIR}/nghttp2/bench.c"; then
    fail "nghttp2/bench.c must not run stateful nghttp2_session_mem_recv2() on stateless h2-frame-decode"
fi
if ! grep -q 'hpack_validate' "${SCRIPT_DIR}/nghttp2/bench.c"; then
    fail "nghttp2/bench.c must benchmark hpack_validate"
fi
for harness in nghttp2/bench.c ls-hpack/bench.c h2o/bench.c common/h2_harness.rs; do
    if ! grep -q 'h2-varied' "${SCRIPT_DIR}/${harness}" || \
       ! grep -q 'h2-encode-varied' "${SCRIPT_DIR}/${harness}" || \
       ! grep -q 'h2-conn-varied' "${SCRIPT_DIR}/${harness}"; then
        fail "H2 harness ${harness} must cover h2-varied, h2-encode-varied, and h2-conn-varied payloads"
    fi
done
for harness in nghttp3/bench.c ls-qpack/bench.c quiche/src/main.rs hyperium-h3/src/main.rs h2o-h3/bench.c; do
    if ! grep -q 'h3-encode' "${SCRIPT_DIR}/${harness}" || \
       ! grep -q 'h3-varied' "${SCRIPT_DIR}/${harness}" || \
       ! grep -q 'h3-encode-varied' "${SCRIPT_DIR}/${harness}" || \
       ! grep -q 'h3-conn-varied' "${SCRIPT_DIR}/${harness}"; then
        fail "H3 harness ${harness} must cover h3-encode, h3-varied, h3-encode-varied, and h3-conn-varied payloads"
    fi
done
for harness in nghttp3/bench.c ls-qpack/bench.c quiche/src/main.rs hyperium-h3/src/main.rs; do
    if ! grep -q 'h3-validate' "${SCRIPT_DIR}/${harness}"; then
        fail "H3 harness ${harness} must cover h3-validate parity rows"
    fi
done
for harness in ls-qpack/bench.c quiche/src/main.rs hyperium-h3/src/main.rs; do
    if ! grep -q 'h3-conn' "${SCRIPT_DIR}/${harness}"; then
        fail "H3 harness ${harness} must cover h3-conn parity rows"
    fi
done
for harness in h2o/bench.c common/h2_harness.rs; do
    if ! grep -q 'frame_header_decode' "${SCRIPT_DIR}/${harness}"; then
        fail "H2 harness ${harness} must benchmark 9-byte frame_header_decode"
    fi
    if ! grep -q 'frame_header_encode' "${SCRIPT_DIR}/${harness}"; then
        fail "H2 harness ${harness} must benchmark 9-byte frame_header_encode"
    fi
done
if ! grep -q 'h2o_http2_encode_frame_header' "${SCRIPT_DIR}/h2o/bench.c"; then
    fail "h2o/bench.c must invoke upstream h2o_http2_encode_frame_header for frame_header_encode"
fi
if ! grep -q 'h2o_hpack_parse_request' "${SCRIPT_DIR}/h2o/bench.c" || ! grep -q 'e2e_h2_conn' "${SCRIPT_DIR}/h2o/bench.c" || ! grep -q 'h2_stress_multistream' "${SCRIPT_DIR}/h2o/bench.c"; then
    fail "h2o/bench.c must benchmark e2e_h2_conn and h2_stress_multistream via upstream h2o_hpack_parse_request"
fi
if ! grep -q 'e2e_h2_conn' "${SCRIPT_DIR}/common/h2_harness.rs" || ! grep -q 'h2_stress_multistream' "${SCRIPT_DIR}/common/h2_harness.rs"; then
    fail "common/h2_harness.rs must benchmark e2e_h2_conn and h2_stress_multistream across Rust H2 competitors"
fi
if ! grep -q 'hpack_codec_only' "${SCRIPT_DIR}/ls-hpack/bench.c"; then
    fail "ls-hpack/bench.c must emit explicit skipped:hpack_codec_only rows for h2-conn workloads"
fi
if grep -q '16_384' "${SCRIPT_DIR}/hyperium-h2/src/main.rs"; then
    fail "hyperium-h2/src/main.rs must not pass 16_384 HeaderMap capacity to frame::Headers::load"
fi
if ! grep -q 'h2-validate' "${SCRIPT_DIR}/common/h2_harness.rs" || ! grep -q 'val_hpack' "${SCRIPT_DIR}/common/h2_harness.rs"; then
    fail "common/h2_harness.rs must route h2-validate / hpack_validate through RFC 9113 validator"
fi
for harness in hyperium-h2/src/main.rs ntex-h2/src/main.rs xitca-web/src/main.rs; do
    if ! grep -q 'load_hpack' "${SCRIPT_DIR}/${harness}"; then
        fail "H2 harness ${harness} must invoke upstream load_hpack for RFC 9113 hpack_validate parity"
    fi
done
for harness in quiche/src/main.rs quinn/src/main.rs quicly/bench.c ngtcp2/bench.c lsquic/bench.c s2n-quic/src/main.rs msquic/bench.c; do
    if ! grep -q 'quic_initial_header_decode' "${SCRIPT_DIR}/${harness}" || ! grep -q 'quic_short_header_decode' "${SCRIPT_DIR}/${harness}"; then
        fail "QUIC harness ${harness} must benchmark quic_initial_header_decode and quic_short_header_decode"
    fi
done
if ! grep -q 'lsqpack_enc_decoder_in' "${SCRIPT_DIR}/ls-qpack/bench.c" || ! grep -q 'LSQPACK_ENC_OPT_STAGE_2' "${SCRIPT_DIR}/ls-qpack/bench.c"; then
    fail "ls-qpack/bench.c must enable LSQPACK_ENC_OPT_STAGE_2 dynamic indexing and acknowledge warmup stream via lsqpack_enc_decoder_in"
fi
if grep -q 'LSQPACK_ENC_OPT_IX_AGGR' "${SCRIPT_DIR}/ls-qpack/bench.c"; then
    fail "ls-qpack/bench.c must not force LSQPACK_ENC_OPT_IX_AGGR (bypasses history filter and distorts varied dynamic encoding)"
fi
if ! grep -q 'cid_encryptor' "${SCRIPT_DIR}/quicly/bench.c" || ! grep -q 'encrypted.len != 8' "${SCRIPT_DIR}/quicly/bench.c"; then
    fail "quicly/bench.c must wire cid_encryptor and assert 8-byte DCID decoding"
fi
if ! grep -q 'DATA_FRAME_TYPE_ID => payload.len()' "${SCRIPT_DIR}/quiche/src/main.rs"; then
    fail "quiche/src/main.rs must decode DATA_FRAME_TYPE_ID zero-copy without Frame::from_bytes heap allocation"
fi
if ! grep -q 'QuicVarIntDecode' "${SCRIPT_DIR}/msquic/bench.c" || ! grep -q 'QuicPacketValidateLongHeaderV1' "${SCRIPT_DIR}/msquic/bench.c"; then
    fail "msquic/bench.c must invoke upstream QuicVarIntDecode and QuicPacketValidate* validators"
fi
if grep -q 'fn decode_header(' "${SCRIPT_DIR}/quinn/src/main.rs" || ! grep -q 'packet_hdr::Header::decode' "${SCRIPT_DIR}/quinn/src/main.rs"; then
    fail "quinn/src/main.rs must invoke upstream packet_hdr::Header::decode (no hand-written stub)"
fi
if ! grep -q 'lsquic_ietf_v1_parse_packet_in_long_begin' "${SCRIPT_DIR}/lsquic/bench.c" || \
   ! grep -q 'lsquic_ietf_v1_parse_packet_in_short_begin' "${SCRIPT_DIR}/lsquic/bench.c"; then
    fail "lsquic/bench.c must invoke upstream lsquic_ietf_v1_parse_packet_in_{long,short}_begin"
fi
for harness in quinn/src/main.rs ngtcp2/bench.c; do
    if ! grep -q 'quic_varint_encode' "${SCRIPT_DIR}/${harness}" || \
       ! grep -q 'quic_initial_header_encode' "${SCRIPT_DIR}/${harness}" || \
       ! grep -q 'quic_short_header_encode' "${SCRIPT_DIR}/${harness}"; then
        fail "QUIC harness ${harness} must benchmark quic_varint_encode, quic_initial_header_encode, and quic_short_header_encode"
    fi
done
if grep -q 'bench_run_named_payload_loaded.*"marb-h3-frame-data-large"' "${SCRIPT_DIR}/nghttp3/bench.c"; then
    fail "nghttp3/bench.c must not run stateful nghttp3_conn_read_stream2() on stateless marb-h3-frame-data-large"
fi
if ! grep -q 'h3_frame_header_decode' "${SCRIPT_DIR}/nghttp3/bench.c"; then
    fail "nghttp3/bench.c must benchmark stateless h3_frame_header_decode"
fi
if grep -q 'next_stream_id >= 1024' "${SCRIPT_DIR}/nghttp3/bench.c"; then
    fail "nghttp3/bench.c must not destroy and recreate nghttp3_conn every 256 iterations inside timed loops"
fi
if ! grep -q 'h2o_http3_read_frame' "${SCRIPT_DIR}/h2o-h3/bench.c" || ! grep -q '"h3-validate"' "${SCRIPT_DIR}/h2o-h3/bench.c"; then
    fail "h2o-h3/bench.c must use upstream h2o_http3_read_frame and restrict h2o_qpack_parse_request to h3-validate"
fi
if grep -q 'h2o_qpack_flatten_request' "${SCRIPT_DIR}/h2o-h3/bench.c" || ! grep -q 'framed_request_only' "${SCRIPT_DIR}/h2o-h3/bench.c"; then
    fail "h2o-h3/bench.c must exclude framed h2o_qpack_flatten_request() from raw h3-encode rows"
fi
if grep -qE 'free\s*\([^)]*enc_buf\.entries' "${SCRIPT_DIR}/h2o-h3/bench.c"; then
    fail "h2o-h3/bench.c must never call free() on pool-allocated enc_buf.entries"
fi
if grep -A 4 'encode_hdrs_once(' "${SCRIPT_DIR}/ls-qpack/bench.c" | grep -q 'ensure_lsqpack_enc'; then
    fail "ls-qpack/bench.c must initialize encoder before timing rather than calling ensure_lsqpack_enc inside encode_hdrs_once"
fi
if ! grep -q '(end - p) < need' "${SCRIPT_DIR}/ngtcp2/bench.c"; then
    fail "ngtcp2/bench.c must bounds-check varint width before calling ngtcp2_get_varint"
fi
if ! grep -q 'VarInt::decode' "${SCRIPT_DIR}/s2n-quic/src/main.rs" || ! grep -q 'ProtectedPacket::decode' "${SCRIPT_DIR}/s2n-quic/src/main.rs"; then
    fail "s2n-quic/src/main.rs must invoke upstream VarInt::decode and ProtectedPacket::decode"
fi
pass "H2/H3 harnesses enforce workload parity, anti-stub checks, and cover encode, frame header, and QUIC header rows"

# Test 2a: All standalone Rust harnesses match root [profile.release] (opt-level=3, lto="fat", codegen-units=1)
for comp in quiche hyperium-h3 hyperium-h2 ntex-h2 xitca-web quinn s2n-quic; do
    if [[ ! -f "${SCRIPT_DIR}/${comp}/Cargo.toml" || ! -f "${SCRIPT_DIR}/${comp}/src/main.rs" ]]; then
        fail "missing standalone Rust harness files for ${comp}"
    fi
    if ! grep -q 'opt-level = 3' "${SCRIPT_DIR}/${comp}/Cargo.toml" || \
       ! grep -q 'lto = "fat"' "${SCRIPT_DIR}/${comp}/Cargo.toml" || \
       ! grep -q 'codegen-units = 1' "${SCRIPT_DIR}/${comp}/Cargo.toml"; then
        fail "${comp}/Cargo.toml must align [profile.release] with root Cargo.toml (opt-level = 3, lto = \"fat\", codegen-units = 1)"
    fi
    pass "Rust standalone harness present with fat LTO profile parity: ${comp}"
done

# Test 2a2: hyperium-h2 copies full upstream src/frame and calls upstream payload decoders
if ! grep -q 'cp -R "${src}/src/frame" "${proj}/src/frame"' "${SCRIPT_DIR}/run_h2_h3.sh"; then
    fail "run_h2_h3.sh must copy full upstream hyperium/h2 src/frame directory"
fi
for sym in 'frame::Data::load' 'frame::Headers::load' 'frame::Settings::load' 'frame::WindowUpdate::load'; do
    if ! grep -q "${sym}" "${SCRIPT_DIR}/hyperium-h2/src/main.rs"; then
        fail "hyperium-h2/src/main.rs must invoke upstream ${sym}"
    fi
done
pass "hyperium-h2 copies and invokes upstream frame payload decoders"

# Test 2a3: h2bench exports hpack_dyn_eviction, hpack_validate & frame_header_encode; h3bench exports qpack_req_secure_raw & h3-validate
if ! grep -q '"hpack_dyn_eviction"' "${SCRIPT_DIR}/../src/bin/h2bench.rs" || \
   ! grep -q '"hpack_validate"' "${SCRIPT_DIR}/../src/bin/h2bench.rs" || \
   ! grep -q '"frame_header_encode"' "${SCRIPT_DIR}/../src/bin/h2bench.rs" || \
   ! grep -q '"hpack_varied_decode_lit"' "${SCRIPT_DIR}/../src/bin/h2bench.rs" || \
   ! grep -q '"hpack_varied_decode_dyn"' "${SCRIPT_DIR}/../src/bin/h2bench.rs" || \
   ! grep -q '"hpack_varied_encode_lit"' "${SCRIPT_DIR}/../src/bin/h2bench.rs" || \
   ! grep -q '"hpack_varied_encode_dyn"' "${SCRIPT_DIR}/../src/bin/h2bench.rs" || \
   ! grep -q '"e2e_h2_conn_varied"' "${SCRIPT_DIR}/../src/bin/h2bench.rs"; then
    fail "h2bench.rs must export hpack_dyn_eviction, hpack_validate, frame_header_encode, and all 5 varied H2 payloads"
fi
if ! grep -q '"qpack_req_secure_raw"' "${SCRIPT_DIR}/../src/bin/h3bench.rs" || \
   ! grep -q '"marb-h3-qpack-req-secure"' "${SCRIPT_DIR}/../src/bin/h3bench.rs" || \
   ! grep -q '"h3-validate"' "${SCRIPT_DIR}/../src/bin/h3bench.rs" || \
   ! grep -q '"marb-h3-frame-data-large"' "${SCRIPT_DIR}/../src/bin/h3bench.rs" || \
   ! grep -q '"qpack_varied_decode_lit"' "${SCRIPT_DIR}/../src/bin/h3bench.rs" || \
   ! grep -q '"qpack_varied_decode_dyn"' "${SCRIPT_DIR}/../src/bin/h3bench.rs" || \
   ! grep -q '"qpack_varied_encode_lit"' "${SCRIPT_DIR}/../src/bin/h3bench.rs" || \
   ! grep -q '"qpack_varied_encode_dyn"' "${SCRIPT_DIR}/../src/bin/h3bench.rs" || \
   ! grep -q '"e2e_h3_conn_varied"' "${SCRIPT_DIR}/../src/bin/h3bench.rs"; then
    fail "h3bench.rs must export qpack_req_secure_raw, marb-h3-qpack-req-secure, marb-h3-frame-data-large, and all 5 varied H3 payloads"
fi
if ! python3 -B - "${SCRIPT_DIR}/../src/bin/h3bench.rs" <<'PY'
import sys

with open(sys.argv[1], "r", encoding="utf-8") as fh:
    src = fh.read()

marker = 'r.run("qpack_varied_encode_dyn"'
pos = src.find(marker)
if pos < 0:
    sys.exit(1)
paren_start = src.find("(", pos)
if paren_start < 0:
    sys.exit(1)
depth = 0
end = paren_start
for idx in range(paren_start, len(src)):
    ch = src[idx]
    if ch == "(":
        depth += 1
    elif ch == ")":
        depth -= 1
        if depth == 0:
            end = idx + 1
            break
call_block = src[paren_start:end]
sys.exit(0 if "Some(&mut enc_dyn_stream)" in call_block else 1)
PY
then
    fail "h3bench.rs must pass Some(&mut enc_dyn_stream) in qpack_varied_encode_dyn for dynamic QPACK parity"
fi
pass "h2bench.rs and h3bench.rs export required parity payloads"

CC_BIN="$(detect_c_compiler)"
if [[ -n "${CC_BIN}" ]]; then
    "${CC_BIN}" -fsyntax-only -Wall -Wextra -x c "${SCRIPT_DIR}/common/bench_common.h"
    pass "bench_common.h passes ${CC_BIN} -fsyntax-only -Wall -Wextra"
fi

# Test 2b: convert_marb_proto_json uses exact manifest wire_bytes (no float approximation)
tmp_dir="$(mktemp -d)"
trap 'rm -rf "${tmp_dir}"' EXIT
cat > "${tmp_dir}/manifest.tsv" <<'EOF'
kind	name	filename	wire_bytes	expected_count
h3-frame	marb-h3-frame-data-large	h3_frame_data_large.bin	65780	7
quic	quic_initial_header_decode	quic_initial_hdr.bin	1200	1
quic	quic_short_header_decode	quic_short_hdr.bin	29	1
EOF
cat > "${tmp_dir}/h3.json" <<'EOF'
{"suite":"h3bench","results":[{"key":"marb-h3-frame-data-large","payload_bytes":65780,"ns_per_iter":46.4,"gib_s":1319.26,"role":"candidate"},{"key":"quic_varint_decode","payload_bytes":4,"ns_per_iter":4.3,"gib_s":0.87,"role":"candidate"},{"key":"quic_initial_header_decode","payload_bytes":26,"ns_per_iter":5.0,"gib_s":4.84,"role":"candidate"},{"key":"quic_short_header_decode","payload_bytes":9,"ns_per_iter":1.0,"gib_s":8.38,"role":"candidate"}]}
EOF
convert_marb_proto_json "h3" "marb-h3" "${tmp_dir}/h3.json" "${tmp_dir}/manifest.tsv" "${tmp_dir}/out.tsv"
if ! grep -q $'^h3\tmarb-h3-frame-data-large\tmarb-h3\t65780\t' "${tmp_dir}/out.tsv"; then
    fail "convert_marb_proto_json did not preserve exact wire_bytes 65780"
fi
if ! grep -q $'^h3\tquic_varint_decode\tmarb-h3\t4\t' "${tmp_dir}/out.tsv"; then
    fail "convert_marb_proto_json did not preserve exact JSON payload_bytes 4"
fi
if ! grep -q $'^h3\tquic_initial_header_decode\tmarb-h3\t26\t' "${tmp_dir}/out.tsv" || ! grep -q $'^h3\tquic_short_header_decode\tmarb-h3\t9\t' "${tmp_dir}/out.tsv"; then
    fail "convert_marb_proto_json must use parsed QUIC header bytes (26/9) instead of padded manifest sizes (1200/29)"
fi
cat > "${tmp_dir}/ext.tsv" <<'EOF'
kind	payload	parser	wire_bytes	ns_per_iter	m_req_s	gib_s	status
h3	quic_initial_header_decode	quicly	1200	10.000	100.0000	111.7587	ok
h3	quic_short_header_decode	quicly	29	2.000	500.0000	13.5042	ok
h3	quic_initial_header_encode	ngtcp2	1200	10.000	100.0000	111.7587	ok
h3	quic_short_header_encode	ngtcp2	29	2.000	500.0000	13.5042	ok
EOF
normalize_quic_header_tsv "${tmp_dir}/ext.tsv"
if ! grep -q $'^h3\tquic_initial_header_decode\tquicly\t26\t10.000\t100.0000\t2.4214\tok$' "${tmp_dir}/ext.tsv" || \
   ! grep -q $'^h3\tquic_short_header_decode\tquicly\t9\t2.000\t500.0000\t4.1910\tok$' "${tmp_dir}/ext.tsv" || \
   ! grep -q $'^h3\tquic_initial_header_encode\tngtcp2\t26\t10.000\t100.0000\t2.4214\tok$' "${tmp_dir}/ext.tsv" || \
   ! grep -q $'^h3\tquic_short_header_encode\tngtcp2\t9\t2.000\t500.0000\t4.1910\tok$' "${tmp_dir}/ext.tsv"; then
    fail "normalize_quic_header_tsv did not normalize padded QUIC header wire_bytes and GiB/s"
fi
pass "convert_marb_proto_json and normalize_quic_header_tsv preserve exact parsed QUIC header bytes (26B/9B)"

# Test 2c: run_h2_h3.sh builds marb h2bench/h3bench with -C target-cpu=native parity
if ! grep -q 'target-cpu=native' "${SCRIPT_DIR}/run_h2_h3.sh"; then
    fail "run_h2_h3.sh must compile marb baselines with -C target-cpu=native"
fi
pass "run_h2_h3.sh compiles marb baselines with -C target-cpu=native"

# Test 2d: skip_h2_h3 emits well-formed 8-column skipped TSV rows and tracks offline skips
OFFLINE_SKIPPED_COUNT=0
skip_h2_h3 "h3" "quiche" "offline_cache_missing" "test skip" "${tmp_dir}/skip.tsv" 2>/dev/null
if ! grep -q $'^h3\tmarb-h3-frame-data-large\tquiche\t0\t0.000\t0.0000\t0.0000\tskipped:offline_cache_missing$' "${tmp_dir}/skip.tsv"; then
    fail "skip_h2_h3 did not emit expected skipped TSV row"
fi
if [[ ${OFFLINE_SKIPPED_COUNT} -ne 1 ]]; then
    fail "skip_h2_h3 did not increment OFFLINE_SKIPPED_COUNT on offline_cache_missing"
fi
if ! grep -q 'Pre-warm' "${SCRIPT_DIR}/run_h2_h3.sh"; then
    fail "run_h2_h3.sh must emit actionable cache pre-warm hint on offline_cache_missing"
fi
pass "skip_h2_h3 emits structured skipped TSV rows and pre-warm hint is wired"

# Test 3: run_h2_h3.sh --help exits 0 and advertises required flags
help_out="$(bash "${SCRIPT_DIR}/run_h2_h3.sh" --help)"
for flag in --protocol --only --offline --save-baseline --compare-baseline --max-regression-pct --min-delta-ns --gate-all; do
    if [[ "${help_out}" != *"${flag}"* ]]; then
        fail "run_h2_h3.sh --help missing flag '${flag}'"
    fi
done
pass "run_h2_h3.sh --help documents all CLI flags"

# Test 4: CLI validation fails closed with exit code 2
assert_cmd_fails "unknown flag was unexpectedly accepted" bash "${SCRIPT_DIR}/run_h2_h3.sh" --does-not-exist
pass "run_h2_h3.sh rejects unknown flag"

assert_cmd_fails "invalid --protocol was unexpectedly accepted" bash "${SCRIPT_DIR}/run_h2_h3.sh" --protocol http9
pass "run_h2_h3.sh rejects invalid --protocol"

assert_cmd_fails "unknown --only competitor was unexpectedly accepted" bash "${SCRIPT_DIR}/run_h2_h3.sh" --only nonexistent-h2
pass "run_h2_h3.sh rejects unknown --only competitor"

assert_cmd_fails "missing --compare-baseline value was unexpectedly accepted" bash "${SCRIPT_DIR}/run_h2_h3.sh" --compare-baseline
pass "run_h2_h3.sh rejects --compare-baseline without path"

# Test 5: C and Rust runner functions complete cleanly in HTTP/2 mode under set -euo pipefail
mock_dir="${tmp_dir}/mock_h2"
mkdir -p "${mock_dir}/bin" "${mock_dir}/src/ls-hpack" "${mock_dir}/src/ntex-h2/src/frame" "${mock_dir}/src/ntex-h2/src/hpack" \
         "${mock_dir}/build" "${mock_dir}/payloads/h2" "${mock_dir}/results"
cat > "${mock_dir}/bin/mock_cc" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
out=""
while [[ $# -gt 0 ]]; do
    if [[ "$1" == "-o" ]]; then out="$2"; shift 2; else shift; fi
done
cat > "${out}" <<'BIN'
#!/usr/bin/env bash
printf 'kind\tpayload\tparser\twire_bytes\tns_per_iter\tm_req_s\tgib_s\tstatus\n'
printf 'h2\thpack-decode-req\tls-hpack\t128\t100.000\t10.0000\t1.1921\tok\n'
BIN
chmod +x "${out}"
EOF
chmod +x "${mock_dir}/bin/mock_cc"

cat > "${mock_dir}/bin/cargo" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
mkdir -p "${CARGO_TARGET_DIR}/release"
cat > "${CARGO_TARGET_DIR}/release/ntex-h2-bench" <<'BIN'
#!/usr/bin/env bash
printf 'kind\tpayload\tparser\twire_bytes\tns_per_iter\tm_req_s\tgib_s\tstatus\n'
printf 'h2\thpack-decode-req\tntex-h2\t128\t95.000\t10.5263\t1.2548\tok\n'
BIN
chmod +x "${CARGO_TARGET_DIR}/release/ntex-h2-bench"
EOF
chmod +x "${mock_dir}/bin/cargo"

(
    set -euo pipefail
    SRC_DIR="${mock_dir}/src"
    BUILD_DIR="${mock_dir}/build"
    PAYLOAD_DIR="${mock_dir}/payloads"
    CC_BIN="${mock_dir}/bin/mock_cc"
    OFFLINE=1
    build_and_run_c_h2_h3 "ls-hpack" "h2" "${mock_dir}/results/10_ls-hpack.tsv" 2>/dev/null
    PATH="${mock_dir}/bin:${PATH}" build_and_run_rust_h2_h3 "ntex-h2" "h2" "${mock_dir}/results/10_ntex-h2.tsv" 2>/dev/null
)
if ! grep -q $'^h2\thpack-decode-req\tls-hpack\t128\t100.000\t' "${mock_dir}/results/10_ls-hpack.tsv"; then
    fail "build_and_run_c_h2_h3 did not produce expected H2 TSV output"
fi
if ! grep -q $'^h2\thpack-decode-req\tntex-h2\t128\t95.000\t' "${mock_dir}/results/10_ntex-h2.tsv"; then
    fail "build_and_run_rust_h2_h3 did not produce expected H2 TSV output"
fi
pass "build_and_run_c_h2_h3 and build_and_run_rust_h2_h3 complete cleanly in mocked HTTP/2 mode"

# Test 6: run_h2_h3.sh must surface Rust compiler failures instead of silently skipping them
if grep -q '"build_failed"' "${SCRIPT_DIR}/run_h2_h3.sh"; then
    fail "run_h2_h3.sh must not silently swallow standalone Rust build failures behind skipped:build_failed"
fi

cat > "${mock_dir}/bin/cargo_compile_err" <<'EOF'
#!/usr/bin/env bash
cat >&2 <<'ERR'
error[E0308]: mismatched types
 --> src/main.rs:47:78
error: could not compile `ntex-h2-bench` (bin "ntex-h2-bench") due to 1 previous error
ERR
exit 101
EOF
chmod +x "${mock_dir}/bin/cargo_compile_err"

cat > "${mock_dir}/bin/cargo_offline_miss" <<'EOF'
#!/usr/bin/env bash
cat >&2 <<'ERR'
error: no matching package named `bytes` found
location searched: crates.io index
note: offline mode (via `--offline`) can sometimes cause surprising resolution failures
ERR
exit 101
EOF
chmod +x "${mock_dir}/bin/cargo_offline_miss"

mkdir -p "${mock_dir}/bin_err" "${mock_dir}/bin_miss"
ln -sf "${mock_dir}/bin/cargo_compile_err" "${mock_dir}/bin_err/cargo"
ln -sf "${mock_dir}/bin/cargo_offline_miss" "${mock_dir}/bin_miss/cargo"

assert_cmd_fails "build_and_run_rust_h2_h3 must fail on compiler error in online mode" bash -c '
    set -euo pipefail
    source "'"${SCRIPT_DIR}"'/run_h2_h3.sh"
    SRC_DIR="'"${mock_dir}"'/src"
    BUILD_DIR="'"${mock_dir}"'/build"
    PAYLOAD_DIR="'"${mock_dir}"'/payloads"
    OFFLINE=0
    PATH="'"${mock_dir}"'/bin_err:${PATH}" build_and_run_rust_h2_h3 "ntex-h2" "h2" "'"${mock_dir}"'/results/err_online.tsv"
'
if [[ "${LAST_ERR_OUT}" != *"[error] ntex-h2: standalone Rust build failed"* ]]; then
    fail "online Rust compile failure did not emit clear [error] diagnostic: ${LAST_ERR_OUT}"
fi
if [[ -f "${mock_dir}/results/err_online.tsv" ]]; then
    fail "online Rust compile failure must not emit a silent skip TSV"
fi

assert_cmd_fails "build_and_run_rust_h2_h3 must fail on compiler error even in --offline mode" bash -c '
    set -euo pipefail
    source "'"${SCRIPT_DIR}"'/run_h2_h3.sh"
    SRC_DIR="'"${mock_dir}"'/src"
    BUILD_DIR="'"${mock_dir}"'/build"
    PAYLOAD_DIR="'"${mock_dir}"'/payloads"
    OFFLINE=1
    PATH="'"${mock_dir}"'/bin_err:${PATH}" build_and_run_rust_h2_h3 "ntex-h2" "h2" "'"${mock_dir}"'/results/err_offline.tsv"
'
if [[ "${LAST_ERR_OUT}" != *"[error] ntex-h2: standalone Rust build failed"* ]]; then
    fail "offline Rust compile failure did not emit clear [error] diagnostic: ${LAST_ERR_OUT}"
fi
if [[ -f "${mock_dir}/results/err_offline.tsv" ]]; then
    fail "offline Rust compile failure must not be misclassified as skipped:offline_cache_missing"
fi

(
    set -euo pipefail
    SRC_DIR="${mock_dir}/src"
    BUILD_DIR="${mock_dir}/build"
    PAYLOAD_DIR="${mock_dir}/payloads"
    OFFLINE=1
    PATH="${mock_dir}/bin_miss:${PATH}" build_and_run_rust_h2_h3 "ntex-h2" "h2" "${mock_dir}/results/offline_miss.tsv" 2>/dev/null
)
if ! grep -q $'^h2\thpack-decode-req\tntex-h2\t0\t0.000\t0.0000\t0.0000\tskipped:offline_cache_missing$' "${mock_dir}/results/offline_miss.tsv"; then
    fail "offline missing Cargo cache should still emit skipped:offline_cache_missing"
fi
pass "build_and_run_rust_h2_h3 surfaces compiler errors in online/offline modes while preserving offline cache skips"

# Test 7: Offline rustc type-check of quiche and hyperium-h3 harnesses against real bench/src/timing.rs
if command -v rustc >/dev/null 2>&1; then
    qdir="${tmp_dir}/check_quiche"
    mkdir -p "${qdir}/src/h3"
    cp "${SCRIPT_DIR}/quiche/src/main.rs" "${qdir}/src/main.rs"
    cp "${SCRIPT_DIR}/../src/timing.rs" "${qdir}/src/timing.rs"
    cp "${SCRIPT_DIR}/common/h3_harness.rs" "${qdir}/src/h3_harness.rs"
    cat > "${qdir}/octets.rs" <<'RS'
#[derive(Clone, Debug, PartialEq, Eq)] pub struct BufferTooShortError;
pub struct Octets<'a>(&'a [u8]);
impl<'a> Octets<'a> {
    pub fn with_slice(b: &'a [u8]) -> Self { Self(b) }
    pub fn cap(&self) -> usize { self.0.len() }
    pub fn off(&self) -> usize { 0 }
    pub fn get_varint(&mut self) -> Result<u64, BufferTooShortError> { Ok(0) }
    pub fn get_bytes(&mut self, _n: usize) -> Result<Octets<'a>, BufferTooShortError> { Ok(Octets(&[])) }
    pub fn len(&self) -> usize { self.0.len() }
}
impl AsRef<[u8]> for Octets<'_> { fn as_ref(&self) -> &[u8] { self.0 } }
RS
    cat > "${qdir}/src/h3/frame.rs" <<'RS'
pub const DATA_FRAME_TYPE_ID: u64 = 0x0;
pub const HEADERS_FRAME_TYPE_ID: u64 = 0x1;
pub const CANCEL_PUSH_FRAME_TYPE_ID: u64 = 0x3;
pub const SETTINGS_FRAME_TYPE_ID: u64 = 0x4;
pub const PUSH_PROMISE_FRAME_TYPE_ID: u64 = 0x5;
pub const GOAWAY_FRAME_TYPE_ID: u64 = 0x7;
pub const MAX_PUSH_FRAME_TYPE_ID: u64 = 0xd;
pub enum Frame { Data { payload: Vec<u8> }, Headers { header_block: Vec<u8> }, Other }
impl Frame { pub fn from_bytes(_ty: u64, _len: u64, _b: &[u8]) -> super::Result<Self> { Ok(Self::Other) } }
RS
    cat > "${qdir}/src/h3/qpack.rs" <<'RS'
pub struct Decoder;
impl Decoder {
    pub fn new() -> Self { Self }
    pub fn decode(&mut self, _b: &[u8], _max: u64) -> super::Result<Vec<super::Header>> { Ok(Vec::new()) }
}
pub struct Encoder;
impl Encoder {
    pub fn new() -> Self { Self }
    pub fn encode<T: super::NameValue>(&mut self, _h: &[T], _out: &mut [u8]) -> super::Result<usize> { Ok(0) }
}
RS
    cat > "${qdir}/src/quic_hdr.rs" <<'RS'
pub struct Header { pub version: u32, pub dcid: Vec<u8>, pub scid: Vec<u8> }
impl Header { pub fn from_slice(_b: &mut [u8], _dcid_len: usize) -> Result<Self, ()> { Ok(Self { version: 1, dcid: Vec::new(), scid: Vec::new() }) } }
RS
    rustc --edition 2021 --crate-name octets --crate-type lib -A warnings "${qdir}/octets.rs" -o "${qdir}/liboctets.rlib"
    rustc --edition 2021 --crate-name quiche_bench --crate-type bin --emit=metadata -A warnings \
        --extern "octets=${qdir}/liboctets.rlib" "${qdir}/src/main.rs" -o "${qdir}/quiche_bench.rmeta"
    pass "quiche/src/main.rs type-checks cleanly against bench/src/timing.rs"

    hdir="${tmp_dir}/check_hyperium_h3"
    mkdir -p "${hdir}/src/proto"
    cp "${SCRIPT_DIR}/hyperium-h3/src/main.rs" "${hdir}/src/main.rs"
    cp "${SCRIPT_DIR}/../src/timing.rs" "${hdir}/src/timing.rs"
    cp "${SCRIPT_DIR}/common/h3_harness.rs" "${hdir}/src/h3_harness.rs"
    cat > "${hdir}/bytes.rs" <<'RS'
pub trait Buf { fn remaining(&self) -> usize; fn has_remaining(&self) -> bool { self.remaining() > 0 } fn advance(&mut self, cnt: usize); }
pub trait BufMut {}
#[derive(Clone)] pub struct Bytes(Vec<u8>);
impl Bytes { pub fn copy_from_slice(s: &[u8]) -> Self { Self(s.to_vec()) } }
impl Buf for Bytes { fn remaining(&self) -> usize { self.0.len() } fn advance(&mut self, _cnt: usize) {} }
impl<T: AsRef<[u8]>> Buf for std::io::Cursor<T> { fn remaining(&self) -> usize { 0 } fn advance(&mut self, _cnt: usize) {} }
impl BufMut for Vec<u8> {}
RS
    cat > "${hdir}/src/proto/coding.rs" <<'RS'
use bytes::{Buf, BufMut};
pub struct UnexpectedEnd;
pub trait Decode: Sized { fn decode<B: Buf>(buf: &mut B) -> Result<Self, UnexpectedEnd>; }
pub trait Encode { fn encode<B: BufMut>(&self, buf: &mut B); }
RS
    cat > "${hdir}/src/proto/varint.rs" <<'RS'
use super::coding::{Decode, Encode, UnexpectedEnd};
use bytes::{Buf, BufMut};
#[derive(Copy, Clone)] pub struct VarInt(u64);
impl VarInt {
    pub fn from_u64(v: u64) -> Result<Self, ()> { Ok(Self(v)) }
    pub fn into_inner(self) -> u64 { self.0 }
}
impl Decode for VarInt { fn decode<B: Buf>(_buf: &mut B) -> Result<Self, UnexpectedEnd> { Ok(Self(0)) } }
impl Encode for VarInt { fn encode<B: BufMut>(&self, _buf: &mut B) {} }
RS
    cat > "${hdir}/src/proto/frame.rs" <<'RS'
use bytes::Buf;
pub struct PayloadLen(pub u64);
pub enum FrameError { UnknownFrame { ty: u64, len: u64 }, Other }
pub enum Frame<T> { Data(T), Headers(Vec<u8>), Other }
impl Frame<PayloadLen> { pub fn decode<B: Buf>(_buf: &mut B) -> Result<Self, FrameError> { Ok(Self::Other) } }
RS
    : > "${hdir}/src/proto/push.rs"
    : > "${hdir}/src/proto/stream.rs"
    cat > "${hdir}/src/qpack.rs" <<'RS'
use bytes::Buf;
pub struct HeaderField { pub name: Vec<u8>, pub value: Vec<u8> }
impl HeaderField { pub fn new(n: &[u8], v: &[u8]) -> Self { Self { name: n.to_vec(), value: v.to_vec() } } }
pub struct Decoded { pub fields: Vec<HeaderField> }
pub fn decode_stateless<R: Buf>(_r: &mut R, _max: u64) -> Result<Decoded, ()> { Ok(Decoded { fields: Vec::new() }) }
pub fn encode_stateless<W: bytes::BufMut>(_w: &mut W, _h: &[HeaderField]) -> Result<(), ()> { Ok(()) }
RS
    rustc --edition 2021 --crate-name bytes --crate-type lib -A warnings "${hdir}/bytes.rs" -o "${hdir}/libbytes.rlib"
    rustc --edition 2021 --crate-name hyperium_h3_bench --crate-type bin --emit=metadata -A warnings \
        --extern "bytes=${hdir}/libbytes.rlib" "${hdir}/src/main.rs" -o "${hdir}/hyperium_h3_bench.rmeta"
    pass "hyperium-h3/src/main.rs type-checks cleanly against bench/src/timing.rs"

    h2dir="${tmp_dir}/check_h2_harness"
    mkdir -p "${h2dir}/src"
    cp "${SCRIPT_DIR}/common/h2_harness.rs" "${h2dir}/src/h2_harness.rs"
    cp "${SCRIPT_DIR}/../src/timing.rs" "${h2dir}/src/timing.rs"
    for mode in cursor_cf bytes; do
        cb_ret="()"
        [[ "${mode}" == "cursor_cf" ]] && cb_ret="std::ops::ControlFlow<()>"
        cat > "${h2dir}/src/main_${mode}.rs" <<RS
#[macro_use]
mod h2_harness;
mod timing;
#[derive(Clone)] pub struct MockBytes(Vec<u8>);
impl MockBytes {
    pub fn copy_from_slice(s: &[u8]) -> Self { Self(s.to_vec()) }
    pub fn len(&self) -> usize { self.0.len() }
    pub fn slice(&self, r: std::ops::Range<usize>) -> Self { Self(self.0[r].to_vec()) }
}
impl std::ops::Deref for MockBytes { type Target = [u8]; fn deref(&self) -> &[u8] { &self.0 } }
pub struct MockBytesMut(Vec<u8>);
impl MockBytesMut {
    pub fn with_capacity(n: usize) -> Self { Self(Vec::with_capacity(n)) }
    pub fn clear(&mut self) { self.0.clear(); }
    pub fn extend_from_slice(&mut self, s: &[u8]) { self.0.extend_from_slice(s); }
    pub fn len(&self) -> usize { self.0.len() }
}
impl std::ops::Index<usize> for MockBytesMut { type Output = u8; fn index(&self, i: usize) -> &u8 { &self.0[i] } }
#[derive(Clone)] pub struct MockStr(String);
impl MockStr { pub fn as_str(&self) -> &str { &self.0 } pub fn len(&self) -> usize { self.0.len() } }
pub struct MockHead;
impl MockHead {
    pub fn parse(_b: &[u8]) -> Self { Self }
    pub fn stream_id(&self) -> u32 { 1 }
    pub fn flag(&self) -> u8 { 0 }
    pub fn encode(&self, _len: usize, dst: &mut MockBytesMut) { dst.extend_from_slice(&[0u8; 9]); }
}
pub struct MockPseudo { pub method: Option<()>, pub scheme: Option<()>, pub authority: Option<()>, pub path: Option<()>, pub status: Option<()>, pub protocol: Option<()> }
pub mod hpack {
    use super::{MockBytes, MockBytesMut, MockStr};
    #[derive(Clone)] pub enum Header<T = MockStr> { Field { name: T, value: MockStr }, Authority(MockStr), Method(MockStr), Scheme(MockStr), Path(MockStr), Protocol(MockStr), Status(u16) }
    pub struct Decoder;
    impl Decoder {
        pub fn new(_s: usize) -> Self { Self }
        pub fn decode<B, F>(&mut self, _b: &mut B, _f: F) -> Result<(), ()> where F: FnMut(Header<MockStr>) -> ${cb_ret} { Ok(()) }
    }
    pub struct Encoder;
    impl Encoder {
        pub fn new(_a: usize, _b: usize) -> Self { Self }
        pub fn encode<I: IntoIterator<Item = Header<Option<MockStr>>>>(&mut self, _i: I, dst: &mut MockBytesMut) { dst.extend_from_slice(&[1]); }
    }
}
define_h2_harness! {
    parser: "mock-h2", bytes: MockBytes, bytes_mut: MockBytesMut, header_name: MockStr, head_parse: MockHead::parse, decode_mode: ${mode},
    new_header: |_k, _v| Ok::<_, ()>(hpack::Header::Field { name: MockStr(String::new()), value: MockStr(String::new()) }),
    load_frame: |_fh, _ps, _pb, fl| Some(fl),
    validate_hpack: |_vd, _vr, _vs| Some((MockPseudo { method: Some(()), scheme: Some(()), authority: None, path: Some(()), status: None, protocol: None }, Vec::<u8>::new())),
}
RS
        rustc --edition 2021 --crate-name "mock_h2_${mode}" --crate-type bin --emit=metadata -A warnings \
            "${h2dir}/src/main_${mode}.rs" -o "${h2dir}/mock_h2_${mode}.rmeta"
    done
    pass "common/h2_harness.rs type-checks cleanly in cursor_cf and bytes modes against bench/src/timing.rs"
fi

echo "All ${pass_count} H2/H3 competitor offline tests passed."
