#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
CACHE_DIR="${REPO_ROOT}/target/competitors-h2-h3-cache"
PAYLOAD_DIR="${CACHE_DIR}/payloads"
SRC_DIR="${CACHE_DIR}/src"
BUILD_DIR="${CACHE_DIR}/build"
RESULT_DIR="${CACHE_DIR}/results"

H2_COMPETITORS=(nghttp2 ls-hpack h2o hyperium-h2)
H3_COMPETITORS=(nghttp3 ls-qpack quiche hyperium-h3)
ALL_COMPETITORS=("${H2_COMPETITORS[@]}" "${H3_COMPETITORS[@]}")

PROTOCOL="all"
SELECTED_COMPETITORS=()
OFFLINE=0

usage() {
    cat <<'EOF'
Usage: bench/competitors_ext/run_h2_h3.sh [OPTIONS]

Benchmarks marbhttp-h2 and marbhttp-h3 head-to-head against pinned HTTP/2 and HTTP/3
competitors from مصادر2.txt and مصادر3.txt. All fetched sources and build
artifacts are stored under gitignored target/competitors-h2-h3-cache/.

Options:
  --protocol <h2|h3|all>      Protocol suite to run (default: all).
  --only <csv>                Comma-separated subset of external competitors.
                              Valid H2: nghttp2,ls-hpack,h2o,hyperium-h2
                              Valid H3: nghttp3,ls-qpack,quiche,hyperium-h3
  --offline                   Reuse previously fetched sources without network access.
  --save-baseline <path>      Write deterministic JSON baseline snapshot to <path>.
  --compare-baseline <path>   Compare current run against baseline JSON at <path>.
  --max-regression-pct <f64>  Max allowed % slowdown before failing (default: 5.0).
  --min-delta-ns <f64>        Min absolute ns slowdown floor before failing (default: 1.5).
  --gate-all                  Also gate external competitor reference rows against thresholds.
  -h, --help                  Show this help message.
EOF
}

# shellcheck source=bench/competitors_ext/common.sh
source "${SCRIPT_DIR}/common.sh"

competitor_protocol() {
    case "$1" in
        nghttp2|ls-hpack|h2o|hyperium-h2) echo "h2" ;;
        nghttp3|ls-qpack|quiche|hyperium-h3) echo "h3" ;;
        *) return 1 ;;
    esac
}

emit_skipped_h2_h3() {
    local kind="$1"
    local parser="$2"
    local reason="$3"
    local out_tsv="$4"
    {
        echo -e "kind\tpayload\tparser\twire_bytes\tns_per_iter\tm_req_s\tgib_s\tstatus"
        if [[ "${kind}" == "h2" ]]; then
            echo -e "h2\th2-frame-decode\t${parser}\t0\t0.000\t0.0000\t0.0000\tskipped:${reason}"
            echo -e "h2\thpack-decode-req\t${parser}\t0\t0.000\t0.0000\t0.0000\tskipped:${reason}"
        else
            echo -e "h3\tmarb-h3-qpack-req-secure\t${parser}\t0\t0.000\t0.0000\t0.0000\tskipped:${reason}"
            echo -e "h3\tmarb-h3-frame-data-large\t${parser}\t0\t0.000\t0.0000\t0.0000\tskipped:${reason}"
        fi
    } > "${out_tsv}"
}

skip_h2_h3() {
    local proto="$1"
    local parser="$2"
    local reason="$3"
    local message="$4"
    local out_tsv="$5"
    echo "[skip] ${parser}: ${message}" >&2
    emit_skipped_h2_h3 "${proto}" "${parser}" "${reason}" "${out_tsv}"
}

# Convert h2bench/h3bench JSON output to unified 8-column TSV using exact wire_bytes
# from the exported manifest.tsv (falling back to exact JSON payload_bytes for non-exported rows).
convert_marb_proto_json() {
    local proto="$1"
    local parser="$2"
    local src_json="$3"
    local manifest_tsv="$4"
    local dst_tsv="$5"
    local py_bin="${PYTHON_BIN:-$(command -v python3 || true)}"
    "${py_bin}" - "${proto}" "${parser}" "${src_json}" "${manifest_tsv}" "${dst_tsv}" <<'PY'
import json
import os
import sys

proto, parser, src_json, manifest_tsv, dst_tsv = sys.argv[1:6]

manifest_bytes = {}
if manifest_tsv and os.path.isfile(manifest_tsv):
    with open(manifest_tsv, "r", encoding="utf-8") as mf:
        for idx, raw in enumerate(mf):
            line = raw.strip()
            if not line or (idx == 0 and line.startswith("kind\t")):
                continue
            parts = line.split("\t")
            if len(parts) >= 4:
                manifest_bytes[parts[1]] = int(parts[3])

with open(src_json, "r", encoding="utf-8") as fh:
    data = json.load(fh)

with open(dst_tsv, "w", encoding="utf-8") as out:
    out.write("kind\tpayload\tparser\twire_bytes\tns_per_iter\tm_req_s\tgib_s\tstatus\n")
    for entry in data["results"]:
        key = entry["key"]
        ns = float(entry["ns_per_iter"])
        wb = manifest_bytes.get(key, int(entry["payload_bytes"]))
        m_ops = 1000.0 / ns if ns > 0 else 0.0
        gibs = (wb / (ns * 1.073741824)) if ns > 0 else 0.0
        out.write(f"{proto}\t{key}\t{parser}\t{wb}\t{ns:.3f}\t{m_ops:.4f}\t{gibs:.4f}\tok\n")
PY
}

# Build and run marbhttp-h2 / marbhttp-h3 baseline with -C target-cpu=native
# for fair CPU-feature parity against gcc -O3 -march=native C competitors.
run_marb_proto_baseline() {
    local proto="$1"
    local bin_name="$2"
    local parser="$3"
    local out_tsv="$4"
    local pdir="${PAYLOAD_DIR}/${proto}"
    local out_json="${RESULT_DIR}/${bin_name}.json"
    local native_target="${BUILD_DIR}/marb-native-target"

    echo "[step] Building and running ${bin_name} (-C target-cpu=native) and exporting ${proto^^} payloads..." >&2
    CARGO_TARGET_DIR="${native_target}" \
    RUSTFLAGS="${RUSTFLAGS:+${RUSTFLAGS} }-C target-cpu=native" \
        cargo build "${CARGO_FLAGS[@]}" --bin "${bin_name}" >&2
    "${native_target}/release/${bin_name}" --export-payloads "${pdir}" --json > "${out_json}"
    convert_marb_proto_json "${proto}" "${parser}" "${out_json}" "${pdir}/manifest.tsv" "${out_tsv}"
}

build_litespeed_codec() {
    local comp="$1"
    local src_c="$2"
    local extra_ld="$3"
    local src="$4"
    local bin="$5"
    local extra_src=()
    [[ -f "${src}/deps/xxhash/xxhash.c" ]] && extra_src+=("${src}/deps/xxhash/xxhash.c")
    local extra_flags=()
    [[ -n "${extra_ld}" ]] && extra_flags+=("${extra_ld}")

    echo "[build] ${comp} (${CC_BIN} -O3 -march=native)..." >&2
    "${CC_BIN}" -O3 -march=native \
        -DXXH_HEADER_NAME='"xxhash.h"' \
        -include stddef.h \
        -I"${SCRIPT_DIR}/common" \
        -I"${src}" \
        -I"${src}/deps/xxhash" \
        "${SCRIPT_DIR}/${comp}/bench.c" \
        "${src}/${src_c}" \
        "${extra_src[@]}" \
        "${extra_flags[@]}" \
        -o "${bin}"
}

build_and_run_c_h2_h3() {
    local comp="$1"
    local proto="$2"
    local out_tsv="$3"
    local src="${SRC_DIR}/${comp}"
    local bin="${BUILD_DIR}/${comp}_bench"
    local pdir="${PAYLOAD_DIR}/${proto}"

    if [[ -z "${CC_BIN}" ]]; then
        skip_h2_h3 "${proto}" "${comp}" "missing_c_compiler" "no C compiler (gcc/clang) found in PATH" "${out_tsv}"
        return 0
    fi

    case "${comp}" in
        ls-hpack)
            build_litespeed_codec "ls-hpack" "lshpack.c" "" "${src}" "${bin}"
            ;;
        ls-qpack)
            build_litespeed_codec "ls-qpack" "lsqpack.c" "-lm" "${src}" "${bin}"
            ;;
        h2o)
            echo "[build] h2o (${CC_BIN} -O3 -march=native)..." >&2
            "${CC_BIN}" -O3 -march=native \
                -I"${SCRIPT_DIR}/common" \
                -I"${src}/include" \
                -I"${src}/deps/klib" \
                -I"${src}/deps/picotls/include" \
                -I"${src}/deps/quicly/include" \
                -I"${src}/deps/picohttpparser" \
                -I"${src}/deps/yrmcds" \
                -I"${src}/deps/cloexec" \
                -I"${src}/deps/golombset" \
                "${SCRIPT_DIR}/h2o/bench.c" \
                "${src}/lib/http2/hpack.c" \
                "${src}/lib/http2/frame.c" \
                "${src}/lib/common/memory.c" \
                "${src}/lib/common/string.c" \
                "${src}/lib/common/token.c" \
                "${src}/lib/common/url.c" \
                "${src}/lib/common/file.c" \
                "${src}/lib/core/headers.c" \
                -o "${bin}"
            ;;
        nghttp2|nghttp3)
            if [[ -z "${CMAKE_BIN}" ]]; then
                skip_h2_h3 "${proto}" "${comp}" "missing_cmake" "'cmake' not found in PATH" "${out_tsv}"
                return 0
            fi
            local bdir="${BUILD_DIR}/${comp}-cmake"
            local lib_a="${bdir}/lib/lib${comp}.a"
            if [[ ! -f "${lib_a}" ]]; then
                if [[ "${comp}" == "nghttp3" && -f "${src}/.gitmodules" && ! -f "${src}/lib/sfparse/sfparse.c" ]]; then
                    if [[ ${OFFLINE} -eq 1 ]]; then
                        skip_h2_h3 "${proto}" "${comp}" "offline_cache_missing" "--offline specified and lib/sfparse submodule is missing" "${out_tsv}"
                        return 0
                    fi
                    echo "[fetch] nghttp3 submodule lib/sfparse..." >&2
                    git -C "${src}" submodule update --init --depth 1 lib/sfparse >&2
                fi
                echo "[build] ${comp} static library via cmake..." >&2
                "${CMAKE_BIN}" -S "${src}" -B "${bdir}" \
                    -DCMAKE_BUILD_TYPE=Release \
                    -DCMAKE_C_FLAGS="-O3 -march=native" \
                    -DENABLE_LIB_ONLY=ON \
                    -DENABLE_DOC=OFF \
                    -DBUILD_TESTING=OFF \
                    -DBUILD_SHARED_LIBS=OFF \
                    -DBUILD_STATIC_LIBS=ON \
                    -DENABLE_SHARED_LIB=OFF \
                    -DENABLE_STATIC_LIB=ON >&2
                "${CMAKE_BIN}" --build "${bdir}" --parallel >&2
            fi
            echo "[build] ${comp} harness (${CC_BIN} -O3 -march=native)..." >&2
            "${CC_BIN}" -O3 -march=native \
                -I"${SCRIPT_DIR}/common" \
                -I"${bdir}/lib/includes" \
                -I"${src}/lib/includes" \
                "${SCRIPT_DIR}/${comp}/bench.c" \
                "${lib_a}" \
                -o "${bin}"
            ;;
    esac

    echo "[run]   ${comp}..." >&2
    "${bin}" "${pdir}" > "${out_tsv}"
}

build_and_run_rust_h2_h3() {
    local comp="$1"
    local proto="$2"
    local out_tsv="$3"
    local src="${SRC_DIR}/${comp}"
    local proj="${BUILD_DIR}/${comp}-proj"
    local target_dir="${BUILD_DIR}/${comp}-target"
    local pdir="${PAYLOAD_DIR}/${proto}"
    local bin_name="${comp}-bench"

    rm -rf "${proj}"
    mkdir -p "${proj}/src"
    cp "${SCRIPT_DIR}/${comp}/Cargo.toml" "${proj}/Cargo.toml"
    cp "${SCRIPT_DIR}/${comp}/src/main.rs" "${proj}/src/main.rs"
    cp "${SCRIPT_DIR}/../src/timing.rs" "${proj}/src/timing.rs"

    local cargo_extra=()
    case "${comp}" in
        quiche)
            mkdir -p "${proj}/octets" "${proj}/src/h3"
            cat > "${proj}/octets/Cargo.toml" <<'EOF'
[package]
name = "octets"
version = "0.3.7"
edition = "2021"

[features]
huffman_hpack = []
EOF
            cp -R "${src}/octets/src" "${proj}/octets/src"
            cp "${src}/quiche/src/h3/frame.rs" "${proj}/src/h3/frame.rs"
            cp -R "${src}/quiche/src/h3/qpack" "${proj}/src/h3/qpack"
            "${PYTHON_BIN}" - "${src}/quiche/src/packet.rs" "${proj}/src/quic_hdr.rs" <<'PY'
import sys

src_path, dst_path = sys.argv[1], sys.argv[2]
with open(src_path, "r", encoding="utf-8") as fh:
    text = fh.read()

start = text.index("    #[inline]\n    pub fn from_slice<")
end = text.index("\n    pub(crate) fn to_bytes(", start)
methods = text[start:end]

module = f"""// Auto-extracted from pinned quiche/quiche/src/packet.rs (Header::from_slice / from_bytes)
// with zero BoringSSL dependencies.
use std::ops::Deref;

const FORM_BIT: u8 = 0x80;
const TYPE_MASK: u8 = 0x30;
pub const MAX_CID_LEN: u8 = 20;

struct RetryAlg;
impl RetryAlg {{
    const fn tag_len(&self) -> usize {{ 16 }}
}}
const RETRY_AEAD_ALG: RetryAlg = RetryAlg;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {{
    BufferTooShort,
    InvalidPacket,
}}

impl From<octets::BufferTooShortError> for Error {{
    fn from(_: octets::BufferTooShortError) -> Self {{
        Error::BufferTooShort
    }}
}}

pub type Result<T> = std::result::Result<T, Error>;

mod crate_shim {{
    pub fn version_is_supported(version: u32) -> bool {{
        version == 0x0000_0001 || version == 0x6b33_43cf
    }}
}}
use crate_shim as crate_ver;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Type {{
    Initial,
    Retry,
    Handshake,
    ZeroRTT,
    VersionNegotiation,
    Short,
}}

#[derive(Clone, Default, Debug, PartialEq, Eq)]
pub struct ConnectionId<'a>(std::borrow::Cow<'a, [u8]>);

impl<'a> From<Vec<u8>> for ConnectionId<'a> {{
    fn from(v: Vec<u8>) -> Self {{
        Self(std::borrow::Cow::Owned(v))
    }}
}}

impl Deref for ConnectionId<'_> {{
    type Target = [u8];
    fn deref(&self) -> &[u8] {{
        &self.0
    }}
}}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Header<'a> {{
    pub ty: Type,
    pub version: u32,
    pub dcid: ConnectionId<'a>,
    pub scid: ConnectionId<'a>,
    pub pkt_num: u64,
    pub pkt_num_len: usize,
    pub token: Option<Vec<u8>>,
    pub versions: Option<Vec<u32>>,
    pub key_phase: bool,
}}

impl<'a> Header<'a> {{
    fn is_long(b: u8) -> bool {{
        b & FORM_BIT != 0
    }}

{methods.replace("crate::version_is_supported", "crate_ver::version_is_supported")}
}}
"""

with open(dst_path, "w", encoding="utf-8") as out:
    out.write(module)
PY
            cargo_extra+=(--offline)
            ;;
        hyperium-h3)
            mkdir -p "${proj}/src/proto"
            cp "${src}/h3/src/proto/coding.rs" "${proj}/src/proto/coding.rs"
            cp "${src}/h3/src/proto/frame.rs" "${proj}/src/proto/frame.rs"
            cp "${src}/h3/src/proto/push.rs" "${proj}/src/proto/push.rs"
            cp "${src}/h3/src/proto/stream.rs" "${proj}/src/proto/stream.rs"
            cp "${src}/h3/src/proto/varint.rs" "${proj}/src/proto/varint.rs"
            cp -R "${src}/h3/src/qpack" "${proj}/src/qpack"
            [[ ${OFFLINE} -eq 1 ]] && cargo_extra+=(--offline)
            ;;
        hyperium-h2)
            mkdir -p "${proj}/src/frame"
            cp "${src}/src/ext.rs" "${proj}/src/ext.rs"
            cp "${src}/src/frame/head.rs" "${proj}/src/frame/head.rs"
            cp "${src}/src/frame/stream_id.rs" "${proj}/src/frame/stream_id.rs"
            cp -R "${src}/src/hpack" "${proj}/src/hpack"
            [[ ${OFFLINE} -eq 1 ]] && cargo_extra+=(--offline)
            ;;
    esac

    echo "[build] ${comp} (standalone Rust crate -C target-cpu=native)..." >&2
    if ! CARGO_TARGET_DIR="${target_dir}" \
        RUSTFLAGS="-C target-cpu=native -A warnings" \
        cargo build --release "${cargo_extra[@]}" --manifest-path "${proj}/Cargo.toml" >&2; then
        if [[ ${OFFLINE} -eq 1 ]]; then
            skip_h2_h3 "${proto}" "${comp}" "offline_cache_missing" "--offline specified and Cargo crate dependencies are not cached" "${out_tsv}"
            return 0
        fi
        skip_h2_h3 "${proto}" "${comp}" "build_failed" "standalone Rust build failed" "${out_tsv}"
        return 0
    fi

    echo "[run]   ${comp}..." >&2
    "${target_dir}/release/${bin_name}" "${pdir}" > "${out_tsv}"
}

main() {
    local MERGE_ARGS=()
    local CONSUMED_SHIFT=0
    while [[ $# -gt 0 ]]; do
        if consume_merge_flag "$@"; then
            shift "${CONSUMED_SHIFT}"
            continue
        fi
        case "$1" in
            --protocol)
                if [[ $# -lt 2 || -z "$2" ]]; then
                    echo "error: --protocol requires one of h2, h3, all" >&2
                    exit 2
                fi
                PROTOCOL="$2"
                shift 2
                ;;
            --only)
                if [[ $# -lt 2 || -z "$2" ]]; then
                    echo "error: --only requires a comma-separated list" >&2
                    exit 2
                fi
                IFS=',' read -r -a SELECTED_COMPETITORS <<< "$2"
                shift 2
                ;;
            --offline)
                OFFLINE=1
                shift
                ;;
            -h|--help)
                usage
                exit 0
                ;;
            *)
                echo "error: unknown option '$1'" >&2
                usage >&2
                exit 2
                ;;
        esac
    done

    case "${PROTOCOL}" in
        h2|h3|all) ;;
        *)
            echo "error: invalid --protocol '${PROTOCOL}' (expected h2, h3, or all)" >&2
            exit 2
            ;;
    esac

    if [[ ${#SELECTED_COMPETITORS[@]} -eq 0 ]]; then
        if [[ "${PROTOCOL}" == "h2" ]]; then
            SELECTED_COMPETITORS=("${H2_COMPETITORS[@]}")
        elif [[ "${PROTOCOL}" == "h3" ]]; then
            SELECTED_COMPETITORS=("${H3_COMPETITORS[@]}")
        else
            SELECTED_COMPETITORS=("${ALL_COMPETITORS[@]}")
        fi
    else
        validate_competitor_list "${SELECTED_COMPETITORS[@]}" -- "${ALL_COMPETITORS[@]}"
    fi

    CC_BIN="$(detect_c_compiler)"
    CMAKE_BIN="$(command -v cmake || true)"
    require_base_tools

    mkdir -p "${PAYLOAD_DIR}/h2" "${PAYLOAD_DIR}/h3" "${SRC_DIR}" "${BUILD_DIR}" "${RESULT_DIR}"
    rm -f "${RESULT_DIR}"/*.tsv

    CARGO_FLAGS=(--release -p bench --manifest-path "${REPO_ROOT}/Cargo.toml")
    if [[ ${OFFLINE} -eq 1 ]]; then
        CARGO_FLAGS+=(--offline)
    fi

    if [[ "${PROTOCOL}" == "h2" || "${PROTOCOL}" == "all" ]]; then
        run_marb_proto_baseline "h2" "h2bench" "marb-h2" "${RESULT_DIR}/00_marb_h2.tsv"
    fi

    if [[ "${PROTOCOL}" == "h3" || "${PROTOCOL}" == "all" ]]; then
        run_marb_proto_baseline "h3" "h3bench" "marb-h3" "${RESULT_DIR}/01_marb_h3.tsv"
    fi

    for comp in "${SELECTED_COMPETITORS[@]}"; do
        local proto
        proto="$(competitor_protocol "${comp}")"
        if [[ "${PROTOCOL}" != "all" && "${PROTOCOL}" != "${proto}" ]]; then
            continue
        fi
        local out_tsv="${RESULT_DIR}/10_${comp}.tsv"
        local fetch_rc=0
        fetch_git_from_sources "${comp}" || fetch_rc=$?
        if [[ ${fetch_rc} -eq 2 ]]; then
            skip_h2_h3 "${proto}" "${comp}" "offline_cache_missing" "--offline specified and cached source is missing" "${out_tsv}"
            continue
        elif [[ ${fetch_rc} -ne 0 ]]; then
            skip_h2_h3 "${proto}" "${comp}" "fetch_unavailable" "source fetch unavailable (rc=${fetch_rc})" "${out_tsv}"
            continue
        fi
        case "${comp}" in
            ls-hpack|ls-qpack|h2o|nghttp2|nghttp3)
                build_and_run_c_h2_h3 "${comp}" "${proto}" "${out_tsv}"
                ;;
            quiche|hyperium-h3|hyperium-h2)
                build_and_run_rust_h2_h3 "${comp}" "${proto}" "${out_tsv}"
                ;;
        esac
    done

    echo "[step] Merging H2/H3 benchmark report..." >&2
    local merge_rc=0
    run_merge_report || merge_rc=$?
    exit "${merge_rc}"
}

if [[ "${BASH_SOURCE[0]}" == "${0}" ]]; then
    main "$@"
fi
