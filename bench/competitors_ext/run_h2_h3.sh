#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
CACHE_DIR="${REPO_ROOT}/target/competitors-h2-h3-cache"
PAYLOAD_DIR="${CACHE_DIR}/payloads"
SRC_DIR="${CACHE_DIR}/src"
BUILD_DIR="${CACHE_DIR}/build"
RESULT_DIR="${CACHE_DIR}/results"

H2_COMPETITORS=(nghttp2 ls-hpack h2o hyperium-h2 ntex-h2 xitca-web)
H3_COMPETITORS=(nghttp3 ls-qpack quiche hyperium-h3 h2o-h3 quicly ngtcp2 lsquic quinn s2n-quic msquic)
ALL_COMPETITORS=("${H2_COMPETITORS[@]}" "${H3_COMPETITORS[@]}")

PROTOCOL="all"
SELECTED_COMPETITORS=()
OFFLINE=0
OFFLINE_SKIPPED_COUNT=0

usage() {
    cat <<'EOF'
Usage: bench/competitors_ext/run_h2_h3.sh [OPTIONS]

Benchmarks marbhttp-h2 and marbhttp-h3 head-to-head against pinned HTTP/2 and HTTP/3
competitors from مصادر2.txt and مصادر3.txt. All fetched sources and build
artifacts are stored under gitignored target/competitors-h2-h3-cache/.

Options:
  --protocol <h2|h3|all>      Protocol suite to run (default: all).
  --only <csv>                Comma-separated subset of external competitors.
                              Valid H2: nghttp2,ls-hpack,h2o,hyperium-h2,ntex-h2,xitca-web
                              Valid H3: nghttp3,ls-qpack,quiche,hyperium-h3,h2o-h3,quicly,ngtcp2,lsquic,quinn,s2n-quic,msquic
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

native_rustflags() {
    local base="${1:-}"
    case " ${base} " in
        *"target-cpu="*|*"target-feature="*)
            printf '%s' "${base}"
            ;;
        *)
            if [[ -n "${base}" ]]; then
                printf '%s -C target-cpu=native' "${base}"
            else
                printf '%s' "-C target-cpu=native"
            fi
            ;;
    esac
}

competitor_protocol() {
    case "$1" in
        nghttp2|ls-hpack|h2o|hyperium-h2|ntex-h2|xitca-web) echo "h2" ;;
        nghttp3|ls-qpack|quiche|hyperium-h3|h2o-h3|quicly|ngtcp2|lsquic|quinn|s2n-quic|msquic) echo "h3" ;;
        *) return 1 ;;
    esac
}

skip_h2_h3() {
    local proto="$1" parser="$2" reason="$3" message="$4" out_tsv="$5"
    if [[ "${reason}" == "offline_cache_missing" ]]; then
        OFFLINE_SKIPPED_COUNT=$((OFFLINE_SKIPPED_COUNT + 1))
    fi
    echo "[skip] ${parser}: ${message}" >&2
    {
        echo -e "kind\tpayload\tparser\twire_bytes\tns_per_iter\tm_req_s\tgib_s\tstatus"
        if [[ "${proto}" == "h2" ]]; then
            echo -e "h2\th2-frame-decode\t${parser}\t0\t0.000\t0.0000\t0.0000\tskipped:${reason}"
            echo -e "h2\thpack-decode-req\t${parser}\t0\t0.000\t0.0000\t0.0000\tskipped:${reason}"
        else
            echo -e "h3\tmarb-h3-qpack-req-secure\t${parser}\t0\t0.000\t0.0000\t0.0000\tskipped:${reason}"
            echo -e "h3\tmarb-h3-frame-data-large\t${parser}\t0\t0.000\t0.0000\t0.0000\tskipped:${reason}"
        fi
    } > "${out_tsv}"
}

# Convert h2bench/h3bench JSON output to unified 8-column TSV using exact parsed
# payload_bytes from JSON when present (preventing padded QUIC packet lengths
# in manifest.tsv from inflating quic_initial/short_header_decode GiB/s).
convert_marb_proto_json() {
    local proto="$1" parser="$2" src_json="$3" manifest_tsv="$4" dst_tsv="$5"
    local py_bin="${PYTHON_BIN:-$(command -v python3 || true)}"
    "${py_bin}" - "${proto}" "${parser}" "${src_json}" "${manifest_tsv}" "${dst_tsv}" <<'PY'
import json, os, sys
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
        key, ns = entry["key"], float(entry["ns_per_iter"])
        json_wb = int(entry.get("payload_bytes", 0))
        wb = json_wb if json_wb > 0 else manifest_bytes.get(key, 0)
        m_ops = 1000.0 / ns if ns > 0 else 0.0
        gibs = (wb / (ns * 1.073741824)) if ns > 0 else 0.0
        out.write(f"{proto}\t{key}\t{parser}\t{wb}\t{ns:.3f}\t{m_ops:.4f}\t{gibs:.4f}\tok\n")
PY
}

# Normalize QUIC header rows in external TSV outputs to parsed header byte lengths
# (Initial = 26B, Short = 9B) rather than padded UDP datagram sizes (1200B / 29B).
normalize_quic_header_tsv() {
    local tsv_path="$1"
    local py_bin="${PYTHON_BIN:-$(command -v python3 || true)}"
    "${py_bin}" - "${tsv_path}" <<'PY'
import sys
path = sys.argv[1]
HEADER_BYTES = {
    "quic_initial_header_decode": 26,
    "quic_initial_header_encode": 26,
    "quic_short_header_decode": 9,
    "quic_short_header_encode": 9,
}
lines = open(path, "r", encoding="utf-8").readlines()
out = []
for idx, raw in enumerate(lines):
    if idx == 0 or not raw.strip():
        out.append(raw)
        continue
    parts = raw.rstrip("\n").split("\t")
    if len(parts) >= 8 and parts[7] == "ok" and parts[1] in HEADER_BYTES:
        wb = HEADER_BYTES[parts[1]]
        ns = float(parts[4])
        gibs = (wb / (ns * 1.073741824)) if ns > 0 else 0.0
        parts[3] = str(wb)
        parts[6] = f"{gibs:.4f}"
        out.append("\t".join(parts) + "\n")
    else:
        out.append(raw)
open(path, "w", encoding="utf-8").writelines(out)
PY
}

# Build and run marbhttp-h2 / marbhttp-h3 baseline with -C target-cpu=native
# for fair CPU-feature parity against gcc -O3 -march=native C competitors.
run_marb_proto_baseline() {
    local proto="$1" bin_name="$2" parser="$3" out_tsv="$4"
    local pdir="${PAYLOAD_DIR}/${proto}" out_json="${RESULT_DIR}/${bin_name}.json" native_target="${BUILD_DIR}/marb-native-target"
    local native_rf
    native_rf="$(native_rustflags "${RUSTFLAGS:-}")"
    echo "[step] Building and running ${bin_name} (-C target-cpu=native) and exporting ${proto^^} payloads..." >&2
    CARGO_TARGET_DIR="${native_target}" RUSTFLAGS="${native_rf}" \
        cargo build "${CARGO_FLAGS[@]}" --bin "${bin_name}" >&2
    "${native_target}/release/${bin_name}" --export-payloads "${pdir}" --json > "${out_json}"
    convert_marb_proto_json "${proto}" "${parser}" "${out_json}" "${pdir}/manifest.tsv" "${out_tsv}"
}

build_litespeed_codec() {
    local comp="$1" src_c="$2" extra_ld="$3" src="$4" bin="$5"
    local extra_src=() extra_flags=()
    [[ -f "${src}/deps/xxhash/xxhash.c" ]] && extra_src+=("${src}/deps/xxhash/xxhash.c")
    [[ -n "${extra_ld}" ]] && extra_flags+=("${extra_ld}")
    echo "[build] ${comp} (${CC_BIN} -O3 -march=native)..." >&2
    "${CC_BIN}" -O3 -march=native -DXXH_HEADER_NAME='"xxhash.h"' -include stddef.h \
        -I"${SCRIPT_DIR}/common" -I"${src}" -I"${src}/deps/xxhash" \
        "${SCRIPT_DIR}/${comp}/bench.c" "${src}/${src_c}" "${extra_src[@]}" "${extra_flags[@]}" -o "${bin}"
}

build_and_run_c_h2_h3() {
    local comp="$1" proto="$2" out_tsv="$3"
    local src="${SRC_DIR}/${comp}" bin="${BUILD_DIR}/${comp}_bench" pdir="${PAYLOAD_DIR}/${proto}"
    [[ "${comp}" == "h2o-h3" ]] && src="${SRC_DIR}/h2o"
    if [[ -z "${CC_BIN}" ]]; then
        skip_h2_h3 "${proto}" "${comp}" "missing_c_compiler" "no C compiler (gcc/clang) found in PATH" "${out_tsv}"
        return 0
    fi
    case "${comp}" in
        ls-hpack) build_litespeed_codec "ls-hpack" "lshpack.c" "" "${src}" "${bin}" ;;
        ls-qpack) build_litespeed_codec "ls-qpack" "lsqpack.c" "-lm" "${src}" "${bin}" ;;
        h2o)
            echo "[build] h2o (${CC_BIN} -O3 -march=native)..." >&2
            "${CC_BIN}" -O3 -march=native -I"${SCRIPT_DIR}/common" -I"${src}/include" \
                -I"${src}/deps/klib" -I"${src}/deps/picotls/include" -I"${src}/deps/quicly/include" \
                -I"${src}/deps/picohttpparser" -I"${src}/deps/yrmcds" -I"${src}/deps/cloexec" -I"${src}/deps/golombset" \
                "${SCRIPT_DIR}/h2o/bench.c" "${src}/lib/http2/hpack.c" "${src}/lib/http2/frame.c" \
                "${src}/lib/common/memory.c" "${src}/lib/common/string.c" "${src}/lib/common/token.c" \
                "${src}/lib/common/url.c" "${src}/lib/common/file.c" "${src}/lib/core/headers.c" -o "${bin}"
            ;;
        h2o-h3)
            local ptls_qint="${BUILD_DIR}/h2o_ptls_quicint.c"
            local h3_frame_c="${BUILD_DIR}/h2o_h3_read_frame.c"
            "${PYTHON_BIN}" - "${src}/deps/picotls/lib/picotls.c" "${ptls_qint}" "${src}/lib/http3/common.c" "${h3_frame_c}" <<'PY'
import sys
ptext = open(sys.argv[1], "r", encoding="utf-8").read()
pstart = ptext.index("uint64_t ptls_decode_quicint(")
pend = ptext.index("\n}\n", pstart) + 3
open(sys.argv[2], "w", encoding="utf-8").write(f'#include "picotls.h"\n{ptext[pstart:pend]}')
ctext = open(sys.argv[3], "r", encoding="utf-8").read()
fstart = ctext.index("int h2o_http3_read_frame(")
fend = ctext.index("\n}\n", fstart) + 3
open(sys.argv[4], "w", encoding="utf-8").write(
    '#include "h2o/http3_common.h"\n'
    '#include "picotls.h"\n'
    '#include "quicly.h"\n'
    '#define H2O_PROBE(...) ((void)0)\n'
    '#undef PTLS_LOG\n'
    '#define PTLS_LOG(...) ((void)0)\n'
    'const char h2o_http3_err_frame_too_large[] = "HTTP/3 frame is too large";\n'
    + ctext[fstart:fend]
)
PY
            echo "[build] h2o-h3 (${CC_BIN} -O3 -march=native)..." >&2
            "${CC_BIN}" -O3 -march=native -I"${SCRIPT_DIR}/common" -I"${src}/include" \
                -I"${src}/deps/klib" -I"${src}/deps/picotls/include" -I"${src}/deps/quicly/include" \
                -I"${src}/deps/picohttpparser" -I"${src}/deps/yrmcds" -I"${src}/deps/cloexec" -I"${src}/deps/golombset" \
                "${SCRIPT_DIR}/h2o-h3/bench.c" "${ptls_qint}" "${h3_frame_c}" "${src}/lib/http3/qpack.c" "${src}/lib/http2/hpack.c" \
                "${src}/lib/http2/frame.c" "${src}/lib/common/memory.c" "${src}/lib/common/string.c" \
                "${src}/lib/common/token.c" "${src}/lib/common/url.c" "${src}/lib/common/file.c" \
                "${src}/lib/core/headers.c" -o "${bin}"
            ;;
        quicly)
            local ptls_root="${src}/deps/picotls"
            if [[ ! -f "${ptls_root}/include/picotls.h" && -f "${SRC_DIR}/h2o/deps/picotls/include/picotls.h" ]]; then
                ptls_root="${SRC_DIR}/h2o/deps/picotls"
            elif [[ ! -f "${ptls_root}/include/picotls.h" ]]; then
                if [[ ${OFFLINE} -eq 1 ]]; then
                    skip_h2_h3 "${proto}" "${comp}" "offline_cache_missing" "--offline specified and quicly deps/picotls submodule is missing" "${out_tsv}"
                    return 0
                fi
                echo "[fetch] quicly submodule deps/picotls..." >&2
                git -C "${src}" submodule update --init --depth 1 deps/picotls >&2
            fi
            local ptls_inc="${ptls_root}/include"
            local qstub="${BUILD_DIR}/quicly_decode_only.c"
            "${PYTHON_BIN}" - "${src}/lib/quicly.c" "${ptls_root}/lib/picotls.c" "${qstub}" <<'PY'
import sys
text = open(sys.argv[1], "r", encoding="utf-8").read()
start = text.index("size_t quicly_decode_packet(")
end = text.index("\n}\n", start) + 3
ptext = open(sys.argv[2], "r", encoding="utf-8").read()
pstart = ptext.index("uint64_t ptls_decode_quicint(")
pend = ptext.index("\n}\n", pstart) + 3
stub = f"""/* Auto-extracted quicly_decode_packet from pinned h2o/quicly (zero BoringSSL/OpenSSL deps). */
#include <assert.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include "picotls.h"
#include "quicly.h"
#include "quicly/defaults.h"
quicly_cid_plaintext_t quicly_cid_plaintext_invalid = {{0}};
{ptext[pstart:pend]}
{text[start:end]}
"""
open(sys.argv[3], "w", encoding="utf-8").write(stub)
PY
            echo "[build] quicly (${CC_BIN} -O3 -march=native)..." >&2
            "${CC_BIN}" -O3 -march=native -I"${SCRIPT_DIR}/common" -I"${src}/include" -I"${ptls_inc}" \
                "${SCRIPT_DIR}/quicly/bench.c" "${qstub}" -o "${bin}"
            ;;
        ngtcp2)
            local ng_inc="${BUILD_DIR}/ngtcp2-inc"
            mkdir -p "${ng_inc}/ngtcp2"
            if [[ ! -f "${ng_inc}/ngtcp2/version.h" ]]; then
                sed -e 's/@PACKAGE_VERSION@/1.0.0/g' -e 's/@PACKAGE_VERSION_NUM@/0x010000/g' \
                    "${src}/lib/includes/ngtcp2/version.h.in" > "${ng_inc}/ngtcp2/version.h"
            fi
            echo "[build] ngtcp2 (${CC_BIN} -O3 -march=native)..." >&2
            "${CC_BIN}" -O3 -march=native -I"${SCRIPT_DIR}/common" -I"${ng_inc}" \
                -I"${src}/lib/includes" -I"${src}/lib" \
                "${SCRIPT_DIR}/ngtcp2/bench.c" "${src}/lib/ngtcp2_pkt.c" "${src}/lib/ngtcp2_conv.c" \
                "${src}/lib/ngtcp2_cid.c" "${src}/lib/ngtcp2_str.c" "${src}/lib/ngtcp2_buf.c" \
                "${src}/lib/ngtcp2_mem.c" "${src}/lib/ngtcp2_path.c" "${src}/lib/ngtcp2_addr.c" \
                "${src}/lib/ngtcp2_pcg.c" "${src}/lib/ngtcp2_unreachable.c" "${src}/lib/ngtcp2_vec.c" -o "${bin}"
            ;;
        lsquic)
            local lsquic_hdr_c="${BUILD_DIR}/lsquic_ietf_v1_hdr.c"
            "${PYTHON_BIN}" - "${src}/src/liblsquic/lsquic_parse_ietf_v1.c" "${lsquic_hdr_c}" <<'PY'
import sys
text = open(sys.argv[1], "r", encoding="utf-8").read()
b2h_start = text.index("static const enum header_type bits2ht[4]")
b2h_end = text.index("\n};\n", text.index("static const enum header_type bits2ht_v2[4]", b2h_start)) + 4
long_start = text.index("int\nlsquic_ietf_v1_parse_packet_in_long_begin")
long_end = text.index("\n}\n", long_start) + 3
short_start = text.index("int\nlsquic_ietf_v1_parse_packet_in_short_begin")
short_end = text.index("\n}\n", short_start) + 3
out = f"""/* Auto-extracted from pinned litespeedtech/lsquic (lsquic_parse_ietf_v1.c), zero BoringSSL deps. */
#include <assert.h>
#include <stdint.h>
#include <string.h>
#include <sys/queue.h>
#include "lsquic.h"
#include "lsquic_types.h"
#include "lsquic_int_types.h"
#include "lsquic_packet_common.h"
#include "lsquic_packet_ietf.h"
#include "lsquic_packet_in.h"
#include "lsquic_parse.h"
#include "lsquic_parse_common.h"
#include "lsquic_varint.h"
#include "lsquic_version.h"
#define MIN_INITIAL_DCID_LEN 8
#define vint_read lsquic_varint_read
{text[b2h_start:b2h_end]}
{text[long_start:long_end]}
{text[short_start:short_end]}
"""
open(sys.argv[2], "w", encoding="utf-8").write(out)
PY
            echo "[build] lsquic (${CC_BIN} -O3 -march=native)..." >&2
            "${CC_BIN}" -O3 -march=native -I"${SCRIPT_DIR}/common" -I"${src}/src/liblsquic" -I"${src}/include" \
                "${SCRIPT_DIR}/lsquic/bench.c" "${lsquic_hdr_c}" "${src}/src/liblsquic/lsquic_varint.c" \
                "${src}/src/liblsquic/lsquic_version.c" -o "${bin}"
            ;;
        msquic)
            local msq_inc="${BUILD_DIR}/msquic-inc"
            local msq_pkt_c="${BUILD_DIR}/msquic_packet_only.c"
            mkdir -p "${msq_inc}"
            cat > "${msq_inc}/msquic_packet_shim.h" <<'EOF'
#pragma once
#include <stdint.h>
#include <stddef.h>
#include <string.h>

typedef uint8_t BOOLEAN;
#ifndef TRUE
#define TRUE 1
#endif
#ifndef FALSE
#define FALSE 0
#endif

#define QUIC_INLINE static inline
#define _In_
#define _Out_
#define _Inout_
#define _In_range_(a, b)
#define _In_reads_bytes_(n)
#define _Out_writes_bytes_(n)
#define _Outptr_result_buffer_maybenull_(n)
#define _Deref_in_range_(a, b)
#define _Deref_out_range_(a, b)
#define _Post_equal_to_(x)
#define _When_(c, x)
#define _Success_(x)
#define _IRQL_requires_max_(x)
#define CXPLAT_DBG_ASSERT(x) ((void)0)
#define CXPLAT_ANALYSIS_ASSERT(x) ((void)0)
#define CxPlatByteSwapUint16(x) __builtin_bswap16(x)
#define CxPlatByteSwapUint32(x) __builtin_bswap32(x)
#define CxPlatByteSwapUint64(x) __builtin_bswap64(x)
#define QuicPacketLogDrop(o, p, m) ((void)0)
#define QuicPacketLogDropWithValue(o, p, m, v) ((void)0)

#include "quic_var_int.h"

#define QUIC_VERSION_2 0xcf43336bU
#define QUIC_INITIAL_V1 0
#define QUIC_0_RTT_PROTECTED_V1 1
#define QUIC_HANDSHAKE_V1 2
#define QUIC_RETRY_V1 3
#define QUIC_RETRY_V2 0
#define QUIC_INITIAL_V2 1
#define QUIC_0_RTT_PROTECTED_V2 2
#define QUIC_HANDSHAKE_V2 3
#define QUIC_MAX_CONNECTION_ID_LENGTH_V1 20
#define QUIC_MIN_INITIAL_PACKET_LENGTH 1200

#pragma pack(push, 1)
typedef struct QUIC_HEADER_INVARIANT {
    union {
        struct {
            uint8_t VARIANT : 7;
            uint8_t IsLongHeader : 1;
        };
        struct {
            uint8_t VARIANT : 7;
            uint8_t IsLongHeader : 1;
            uint32_t Version;
            uint8_t DestCidLength;
            uint8_t DestCid[0];
        } LONG_HDR;
        struct {
            uint8_t VARIANT : 7;
            uint8_t IsLongHeader : 1;
            uint8_t DestCid[0];
        } SHORT_HDR;
    };
} QUIC_HEADER_INVARIANT;

typedef struct QUIC_LONG_HEADER_V1 {
    uint8_t PnLength : 2;
    uint8_t Reserved : 2;
    uint8_t Type : 2;
    uint8_t FixedBit : 1;
    uint8_t IsLongHeader : 1;
    uint32_t Version;
    uint8_t DestCidLength;
    uint8_t DestCid[0];
} QUIC_LONG_HEADER_V1;

typedef struct QUIC_SHORT_HEADER_V1 {
    uint8_t PnLength : 2;
    uint8_t KeyPhase : 1;
    uint8_t Reserved : 2;
    uint8_t SpinBit : 1;
    uint8_t FixedBit : 1;
    uint8_t IsLongHeader : 1;
    uint8_t DestCid[0];
} QUIC_SHORT_HEADER_V1;
#pragma pack(pop)

#define MIN_INV_LONG_HDR_LENGTH (sizeof(QUIC_HEADER_INVARIANT) + sizeof(uint8_t))
#define MIN_INV_SHORT_HDR_LENGTH sizeof(uint8_t)

typedef struct QUIC_RX_PACKET {
    union {
        const uint8_t *AvailBuffer;
        const QUIC_HEADER_INVARIANT *Invariant;
        const QUIC_LONG_HEADER_V1 *LH;
        const QUIC_SHORT_HEADER_V1 *SH;
    };
    uint16_t AvailBufferLength;
    uint16_t HeaderLength;
    uint16_t PayloadLength;
    uint8_t DestCidLen;
    uint8_t SourceCidLen;
    const uint8_t *DestCid;
    const uint8_t *SourceCid;
    BOOLEAN IsShortHeader;
    BOOLEAN ValidatedHeaderInv;
    BOOLEAN ValidatedHeaderVer;
} QUIC_RX_PACKET;

typedef struct {
    uint8_t CidTotalLength;
} MSQUIC_LIB_SHIM;

extern MSQUIC_LIB_SHIM MsQuicLib;

BOOLEAN QuicPacketValidateInvariant(const void *Owner, QUIC_RX_PACKET *Packet, BOOLEAN IsBindingShared);
BOOLEAN QuicPacketValidateLongHeaderV1(const void *Owner, BOOLEAN IsServer, QUIC_RX_PACKET *Packet, const uint8_t **Token, uint16_t *TokenLength, BOOLEAN IgnoreFixedBit);
BOOLEAN QuicPacketValidateShortHeaderV1(const void *Owner, QUIC_RX_PACKET *Packet, BOOLEAN IgnoreFixedBit);
EOF
            "${PYTHON_BIN}" - "${src}/src/core/packet.c" "${msq_pkt_c}" <<'PY'
import sys
text = open(sys.argv[1], "r", encoding="utf-8").read()
tbl_start = text.index("const BOOLEAN QUIC_HEADER_TYPE_ALLOWED_V1[2][4]")
tbl_end = text.index("\nconst uint16_t QuicMinPacketLengths[2]", tbl_start)
min_end = text.index("\n", tbl_end + 1) + 1
inv_start = text.index("BOOLEAN\nQuicPacketValidateInvariant(")
inv_end = text.index("\n}\n", inv_start) + 3
lh_start = text.index("BOOLEAN\nQuicPacketValidateLongHeaderV1(")
lh_end = text.index("\n}\n", lh_start) + 3
sh_start = text.index("BOOLEAN\nQuicPacketValidateShortHeaderV1(")
sh_end = text.index("\n}\n", sh_start) + 3
out = f"""/* Auto-extracted from pinned microsoft/msquic (src/core/packet.c), zero CMake/TLS deps. */
#include "msquic_packet_shim.h"
MSQUIC_LIB_SHIM MsQuicLib = {{ .CidTotalLength = 8 }};
{text[tbl_start:min_end]}
{text[inv_start:inv_end]}
{text[lh_start:lh_end]}
{text[sh_start:sh_end]}
"""
open(sys.argv[2], "w", encoding="utf-8").write(out)
PY
            echo "[build] msquic (${CC_BIN} -O3 -march=native)..." >&2
            "${CC_BIN}" -O3 -march=native -I"${SCRIPT_DIR}/common" -I"${msq_inc}" -I"${src}/src/inc" \
                "${SCRIPT_DIR}/msquic/bench.c" "${msq_pkt_c}" -o "${bin}"
            ;;
        nghttp2|nghttp3)
            if [[ -z "${CMAKE_BIN}" ]]; then
                skip_h2_h3 "${proto}" "${comp}" "missing_cmake" "'cmake' not found in PATH" "${out_tsv}"
                return 0
            fi
            local bdir="${BUILD_DIR}/${comp}-cmake" lib_a="${BUILD_DIR}/${comp}-cmake/lib/lib${comp}.a"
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
                "${CMAKE_BIN}" -S "${src}" -B "${bdir}" -DCMAKE_BUILD_TYPE=Release -DCMAKE_C_FLAGS="-O3 -march=native" \
                    -DENABLE_LIB_ONLY=ON -DENABLE_DOC=OFF -DBUILD_TESTING=OFF -DBUILD_SHARED_LIBS=OFF \
                    -DBUILD_STATIC_LIBS=ON -DENABLE_SHARED_LIB=OFF -DENABLE_STATIC_LIB=ON >&2
                "${CMAKE_BIN}" --build "${bdir}" --parallel >&2
            fi
            echo "[build] ${comp} harness (${CC_BIN} -O3 -march=native)..." >&2
            "${CC_BIN}" -O3 -march=native -I"${SCRIPT_DIR}/common" -I"${bdir}/lib/includes" -I"${src}/lib/includes" \
                "${SCRIPT_DIR}/${comp}/bench.c" "${lib_a}" -o "${bin}"
            ;;
    esac
    echo "[run]   ${comp}..." >&2
    "${bin}" "${pdir}" > "${out_tsv}"
    if [[ "${proto}" == "h3" ]]; then
        normalize_quic_header_tsv "${out_tsv}"
    fi
}

is_cargo_offline_cache_error() {
    local log_file="$1"
    if grep -qE '^error\[E[0-9]+\]:|^error: (could not compile |aborting due to )' "${log_file}"; then
        return 1
    fi
    grep -qE 'offline mode \(via `--offline`\)|but --offline was (specified|passed)|no matching package named|failed to select a version for|failed to get `[^`]+` as a dependency' "${log_file}"
}

build_and_run_rust_h2_h3() {
    local comp="$1" proto="$2" out_tsv="$3"
    local src="${SRC_DIR}/${comp}" proj="${BUILD_DIR}/${comp}-proj" target_dir="${BUILD_DIR}/${comp}-target"
    local pdir="${PAYLOAD_DIR}/${proto}" bin_name="${comp}-bench" cargo_extra=()

    rm -rf "${proj}" && mkdir -p "${proj}/src"
    cp "${SCRIPT_DIR}/${comp}/Cargo.toml" "${proj}/Cargo.toml"
    cp "${SCRIPT_DIR}/${comp}/src/main.rs" "${proj}/src/main.rs"
    cp "${SCRIPT_DIR}/../src/timing.rs" "${proj}/src/timing.rs"

    case "${comp}" in
        quiche)
            cp "${SCRIPT_DIR}/common/h3_harness.rs" "${proj}/src/h3_harness.rs"
            mkdir -p "${proj}/octets" "${proj}/src/h3"
            printf '[package]\nname = "octets"\nversion = "0.3.7"\nedition = "2021"\n\n[features]\nhuffman_hpack = []\n' > "${proj}/octets/Cargo.toml"
            cp -R "${src}/octets/src" "${proj}/octets/src"
            cp "${src}/quiche/src/h3/frame.rs" "${proj}/src/h3/frame.rs"
            cp -R "${src}/quiche/src/h3/qpack" "${proj}/src/h3/qpack"
            "${PYTHON_BIN}" - "${src}/quiche/src/packet.rs" "${proj}/src/quic_hdr.rs" <<'PY'
import sys
text = open(sys.argv[1], "r", encoding="utf-8").read()
start = text.index("    #[inline]\n    pub fn from_slice<")
end = text.index("\n    pub(crate) fn to_bytes(", start)
methods = text[start:end].replace("crate::version_is_supported", "crate_ver::version_is_supported")
module = f"""// Auto-extracted from pinned quiche/quiche/src/packet.rs (Header::from_slice / from_bytes), zero BoringSSL deps.
use std::ops::Deref;
const FORM_BIT: u8 = 0x80; const TYPE_MASK: u8 = 0x30; pub const MAX_CID_LEN: u8 = 20;
struct RetryAlg; impl RetryAlg {{ const fn tag_len(&self) -> usize {{ 16 }} }}
const RETRY_AEAD_ALG: RetryAlg = RetryAlg;
#[derive(Clone, Copy, Debug, PartialEq, Eq)] pub enum Error {{ BufferTooShort, InvalidPacket }}
impl From<octets::BufferTooShortError> for Error {{ fn from(_: octets::BufferTooShortError) -> Self {{ Error::BufferTooShort }} }}
pub type Result<T> = std::result::Result<T, Error>;
mod crate_ver {{ pub fn version_is_supported(v: u32) -> bool {{ v == 0x0000_0001 || v == 0x6b33_43cf }} }}
#[derive(Clone, Copy, Debug, PartialEq, Eq)] pub enum Type {{ Initial, Retry, Handshake, ZeroRTT, VersionNegotiation, Short }}
#[derive(Clone, Default, Debug, PartialEq, Eq)] pub struct ConnectionId<'a>(std::borrow::Cow<'a, [u8]>);
impl<'a> From<Vec<u8>> for ConnectionId<'a> {{ fn from(v: Vec<u8>) -> Self {{ Self(std::borrow::Cow::Owned(v)) }} }}
impl Deref for ConnectionId<'_> {{ type Target = [u8]; fn deref(&self) -> &[u8] {{ &self.0 }} }}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Header<'a> {{ pub ty: Type, pub version: u32, pub dcid: ConnectionId<'a>, pub scid: ConnectionId<'a>, pub pkt_num: u64, pub pkt_num_len: usize, pub token: Option<Vec<u8>>, pub versions: Option<Vec<u32>>, pub key_phase: bool }}
impl<'a> Header<'a> {{
    fn is_long(b: u8) -> bool {{ b & FORM_BIT != 0 }}
{methods}
}}
"""
open(sys.argv[2], "w", encoding="utf-8").write(module)
PY
            cargo_extra+=(--offline)
            ;;
        hyperium-h3)
            cp "${SCRIPT_DIR}/common/h3_harness.rs" "${proj}/src/h3_harness.rs"
            mkdir -p "${proj}/src/proto"
            for f in coding.rs frame.rs push.rs stream.rs varint.rs; do cp "${src}/h3/src/proto/${f}" "${proj}/src/proto/${f}"; done
            cp -R "${src}/h3/src/qpack" "${proj}/src/qpack"
            [[ ${OFFLINE} -eq 1 ]] && cargo_extra+=(--offline)
            ;;
        hyperium-h2)
            cp "${SCRIPT_DIR}/common/h2_harness.rs" "${proj}/src/h2_harness.rs"
            cp "${src}/src/ext.rs" "${proj}/src/ext.rs"
            cp -R "${src}/src/frame" "${proj}/src/frame"
            cp -R "${src}/src/hpack" "${proj}/src/hpack"
            [[ ${OFFLINE} -eq 1 ]] && cargo_extra+=(--offline)
            ;;
        ntex-h2)
            cp "${SCRIPT_DIR}/common/h2_harness.rs" "${proj}/src/h2_harness.rs"
            cp -R "${src}/src/frame" "${proj}/src/frame"
            cp -R "${src}/src/hpack" "${proj}/src/hpack"
            [[ ${OFFLINE} -eq 1 ]] && cargo_extra+=(--offline)
            ;;
        xitca-web)
            cp "${SCRIPT_DIR}/common/h2_harness.rs" "${proj}/src/h2_harness.rs"
            mkdir -p "${proj}/src/proto" "${proj}/xitca-io/src" "${proj}/xitca-unsafe-collection/src/bytes"
            cp "${src}/http/src/h2/proto/error.rs" "${proj}/src/proto/error.rs"
            cp "${src}/http/src/h2/proto/frame.rs" "${proj}/src/proto/frame.rs"
            cp "${src}/http/src/h2/proto/hpack.rs" "${proj}/src/proto/hpack.rs"
            cp -R "${src}/http/src/h2/proto/frame" "${proj}/src/proto/frame"
            cp -R "${src}/http/src/h2/proto/hpack" "${proj}/src/proto/hpack"
            printf '[package]\nname = "xitca-io"\nversion = "0.1.0"\nedition = "2021"\n[dependencies]\nbytes = "1"\n' > "${proj}/xitca-io/Cargo.toml"
            printf 'pub use bytes;\n' > "${proj}/xitca-io/src/lib.rs"
            printf '[package]\nname = "xitca-unsafe-collection"\nversion = "0.1.0"\nedition = "2021"\n[dependencies]\nbytes = "1"\n' > "${proj}/xitca-unsafe-collection/Cargo.toml"
            cp "${src}/unsafe_collection/src/bytes/byte_str.rs" "${proj}/xitca-unsafe-collection/src/bytes/byte_str.rs"
            printf 'extern crate alloc;\npub mod bytes { mod byte_str; pub use byte_str::BytesStr; }\n' > "${proj}/xitca-unsafe-collection/src/lib.rs"
            [[ ${OFFLINE} -eq 1 ]] && cargo_extra+=(--offline)
            ;;
        quinn)
            cp "${src}/quinn-proto/src/coding.rs" "${proj}/src/coding.rs"
            cp "${src}/quinn-proto/src/varint.rs" "${proj}/src/varint.rs"
            "${PYTHON_BIN}" - "${src}/quinn-proto/src/packet.rs" "${proj}/src/packet_hdr.rs" <<'PY'
import sys
text = open(sys.argv[1], "r", encoding="utf-8").read()
hdr_enc_start = text.index("    pub(crate) fn encode(&self, w: &mut Vec<u8>) -> PartialEncode {")
hdr_enc_end = text.index("\n    /// Whether the packet is encrypted on the wire", hdr_enc_start)
hdr_encode_impl = text[hdr_enc_start:hdr_enc_end].replace("use Header::*;", "use EncodeHeader::*;").replace("pub(crate) fn encode(", "pub fn encode(")
hdr_dec_start = text.index("    /// Decode a plain header from given buffer")
hdr_dec_end = text.index("\n/// Header of an Initial packet, before decryption", hdr_dec_start)
hdr_decode_impl = text[hdr_dec_start:hdr_dec_end]
pih_start = hdr_dec_end
pih_end = text.index("\n#[derive(Clone, Debug)]\npub(crate) struct InitialHeader", pih_start)
pih_struct = text[pih_start:pih_end]
cid_parser_start = text.index("pub struct FixedLengthConnectionIdParser")
cid_parser_end = text.index("\n/// Long packet type including non-uniform cases", cid_parser_start)
cid_parser_block = text[cid_parser_start:cid_parser_end]
lht_start = cid_parser_end
lht_end = text.index("\n/// Packet decode error", lht_start)
lht_block = text[lht_start:lht_end]
module = f"""// Auto-extracted upstream QUIC header decode & encode from pinned quinn-rs/quinn (quinn-proto/src/packet.rs), zero TLS deps.
use std::io;
use std::ops::{{Deref, Range}};
use bytes::{{Buf, BufMut, Bytes}};
use crate::coding::{{BufExt, BufMutExt, UnexpectedEnd}};

const LONG_HEADER_FORM: u8 = 0x80;
const FIXED_BIT: u8 = 0x40;
const SPIN_BIT: u8 = 0x20;
const KEY_PHASE_BIT: u8 = 0x04;
const MAX_CID_SIZE: usize = 20;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ConnectionId {{
    len: u8,
    bytes: [u8; MAX_CID_SIZE],
}}
impl Deref for ConnectionId {{
    type Target = [u8];
    fn deref(&self) -> &[u8] {{ &self.bytes[..self.len as usize] }}
}}
impl ConnectionId {{
    pub fn len(&self) -> usize {{ self.len as usize }}
    pub fn from_buf(buf: &mut dyn Buf, len: usize) -> Self {{
        debug_assert!(len <= MAX_CID_SIZE);
        let mut res = Self {{ len: len as u8, bytes: [0; MAX_CID_SIZE] }};
        buf.copy_to_slice(&mut res.bytes[..len]);
        res
    }}
    pub fn decode_long(r: &mut impl Buf) -> Option<Self> {{
        let len = usize::from(r.get::<u8>().ok()?);
        if len > MAX_CID_SIZE || r.remaining() < len {{
            return None;
        }}
        Some(Self::from_buf(r, len))
    }}
    pub fn encode_long(&self, w: &mut impl BufMut) {{
        w.write(self.len);
        w.put_slice(&self.bytes[..self.len as usize]);
    }}
}}

#[derive(Debug, Clone, Eq, PartialEq)]
pub enum PacketDecodeError {{
    UnsupportedVersion {{ src_cid: ConnectionId, dst_cid: ConnectionId, version: u32 }},
    InvalidHeader(&'static str),
}}
impl From<UnexpectedEnd> for PacketDecodeError {{
    fn from(_: UnexpectedEnd) -> Self {{ Self::InvalidHeader("unexpected end of packet") }}
}}

#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub enum PacketNumber {{ U8(u8), U16(u16), U24(u32), U32(u32) }}
impl PacketNumber {{
    pub fn len(self) -> usize {{ match self {{ Self::U8(_) => 1, Self::U16(_) => 2, Self::U24(_) => 3, Self::U32(_) => 4 }} }}
    pub fn tag(self) -> u8 {{ match self {{ Self::U8(_) => 0b00, Self::U16(_) => 0b01, Self::U24(_) => 0b10, Self::U32(_) => 0b11 }} }}
    pub fn encode<W: BufMut>(self, w: &mut W) {{ match self {{ Self::U8(x) => w.write(x), Self::U16(x) => w.write(x), Self::U24(x) => w.put_uint(u64::from(x), 3), Self::U32(x) => w.write(x) }} }}
}}

#[derive(Clone, Debug)]
pub struct InitialHeader {{ pub dst_cid: ConnectionId, pub src_cid: ConnectionId, pub token: Bytes, pub number: PacketNumber, pub version: u32 }}

pub struct PartialEncode {{ pub start: usize, pub header_len: usize, pn: Option<(usize, bool)> }}

#[derive(Clone, Debug)]
pub enum EncodeHeader {{
    Initial(InitialHeader),
    Long {{ ty: LongType, dst_cid: ConnectionId, src_cid: ConnectionId, number: PacketNumber, version: u32 }},
    Retry {{ dst_cid: ConnectionId, src_cid: ConnectionId, version: u32 }},
    Short {{ spin: bool, key_phase: bool, dst_cid: ConnectionId, number: PacketNumber }},
    VersionNegotiate {{ random: u8, src_cid: ConnectionId, dst_cid: ConnectionId }},
}}
impl EncodeHeader {{
{hdr_encode_impl}
}}

#[derive(Clone, Debug)]
pub enum Header {{
    Initial(ProtectedInitialHeader),
    Long {{ ty: LongType, dst_cid: ConnectionId, src_cid: ConnectionId, len: u64, version: u32 }},
    Retry {{ dst_cid: ConnectionId, src_cid: ConnectionId, version: u32 }},
    Short {{ spin: bool, dst_cid: ConnectionId }},
    VersionNegotiate {{ random: u8, dst_cid: ConnectionId, src_cid: ConnectionId }},
}}

impl Header {{
{hdr_decode_impl}
{pih_struct}
{cid_parser_block}
{lht_block}
"""
open(sys.argv[2], "w", encoding="utf-8").write(module)
PY
            [[ ${OFFLINE} -eq 1 ]] && cargo_extra+=(--offline)
            ;;
        s2n-quic)
            mkdir -p "${proj}/common" "${proj}/quic"
            cp -R "${src}/common/s2n-codec" "${proj}/common/s2n-codec"
            cp -R "${src}/quic/s2n-quic-core" "${proj}/quic/s2n-quic-core"
            [[ ${OFFLINE} -eq 1 ]] && cargo_extra+=(--offline)
            ;;
    esac

    echo "[build] ${comp} (standalone Rust crate -C target-cpu=native)..." >&2
    local build_log="${BUILD_DIR}/${comp}-build.log" build_rc=0 native_rf
    native_rf="$(native_rustflags "${RUSTFLAGS:-}")"
    CARGO_TARGET_DIR="${target_dir}" RUSTFLAGS="${native_rf} -A warnings" \
        cargo build --release "${cargo_extra[@]}" --manifest-path "${proj}/Cargo.toml" >"${build_log}" 2>&1 || build_rc=$?
    cat "${build_log}" >&2
    if [[ ${build_rc} -ne 0 ]]; then
        if [[ ${OFFLINE} -eq 1 ]] && is_cargo_offline_cache_error "${build_log}"; then
            skip_h2_h3 "${proto}" "${comp}" "offline_cache_missing" "--offline specified and Cargo crate dependencies are not cached" "${out_tsv}"
            return 0
        fi
        echo "[error] ${comp}: standalone Rust build failed (exit ${build_rc}); see compiler diagnostics above" >&2
        return "${build_rc}"
    fi
    echo "[run]   ${comp}..." >&2
    "${target_dir}/release/${bin_name}" "${pdir}" > "${out_tsv}"
    if [[ "${proto}" == "h3" ]]; then
        normalize_quic_header_tsv "${out_tsv}"
    fi
}

main() {
    local MERGE_ARGS=() CONSUMED_SHIFT=0 ONLY_CSV=""
    while [[ $# -gt 0 ]]; do
        if consume_merge_flag "$@"; then
            shift "${CONSUMED_SHIFT}"
            continue
        fi
        case "$1" in
            --protocol)
                [[ $# -ge 2 && -n "$2" ]] || { echo "error: --protocol requires one of h2, h3, all" >&2; exit 2; }
                PROTOCOL="$2"; shift 2 ;;
            --protocol=*)
                PROTOCOL="${1#*=}"
                [[ -n "${PROTOCOL}" ]] || { echo "error: --protocol requires one of h2, h3, all" >&2; exit 2; }
                shift ;;
            *)
                echo "error: unknown option '$1'" >&2; usage >&2; exit 2 ;;
        esac
    done

    [[ -n "${ONLY_CSV}" ]] && IFS=',' read -r -a SELECTED_COMPETITORS <<< "${ONLY_CSV}"
    case "${PROTOCOL}" in
        h2|h3|all) ;;
        *) echo "error: invalid --protocol '${PROTOCOL}' (expected h2, h3, or all)" >&2; exit 2 ;;
    esac

    if [[ ${#SELECTED_COMPETITORS[@]} -eq 0 ]]; then
        if [[ "${PROTOCOL}" == "h2" ]]; then SELECTED_COMPETITORS=("${H2_COMPETITORS[@]}")
        elif [[ "${PROTOCOL}" == "h3" ]]; then SELECTED_COMPETITORS=("${H3_COMPETITORS[@]}")
        else SELECTED_COMPETITORS=("${ALL_COMPETITORS[@]}")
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
    [[ ${OFFLINE} -eq 1 ]] && CARGO_FLAGS+=(--offline)

    [[ "${PROTOCOL}" == "h2" || "${PROTOCOL}" == "all" ]] && run_marb_proto_baseline "h2" "h2bench" "marb-h2" "${RESULT_DIR}/00_marb_h2.tsv"
    [[ "${PROTOCOL}" == "h3" || "${PROTOCOL}" == "all" ]] && run_marb_proto_baseline "h3" "h3bench" "marb-h3" "${RESULT_DIR}/01_marb_h3.tsv"

    for comp in "${SELECTED_COMPETITORS[@]}"; do
        local proto out_tsv="${RESULT_DIR}/10_${comp}.tsv" fetch_rc=0 src_key="${comp}"
        proto="$(competitor_protocol "${comp}")"
        [[ "${PROTOCOL}" != "all" && "${PROTOCOL}" != "${proto}" ]] && continue
        [[ "${comp}" == "h2o-h3" ]] && src_key="h2o"
        fetch_git_from_sources "${src_key}" "${src_key}" || fetch_rc=$?
        if [[ ${fetch_rc} -eq 2 ]]; then
            skip_h2_h3 "${proto}" "${comp}" "offline_cache_missing" "--offline specified and cached source is missing" "${out_tsv}"
            continue
        elif [[ ${fetch_rc} -ne 0 ]]; then
            skip_h2_h3 "${proto}" "${comp}" "fetch_unavailable" "source fetch unavailable (rc=${fetch_rc})" "${out_tsv}"
            continue
        fi
        case "${comp}" in
            ls-hpack|ls-qpack|h2o|h2o-h3|nghttp2|nghttp3|quicly|ngtcp2|lsquic|msquic) build_and_run_c_h2_h3 "${comp}" "${proto}" "${out_tsv}" ;;
            quiche|hyperium-h3|hyperium-h2|ntex-h2|xitca-web|quinn|s2n-quic) build_and_run_rust_h2_h3 "${comp}" "${proto}" "${out_tsv}" ;;
        esac
    done

    if [[ ${OFFLINE} -eq 1 && ${OFFLINE_SKIPPED_COUNT} -gt 0 ]]; then
        echo "[hint] ${OFFLINE_SKIPPED_COUNT} competitor(s) skipped due to offline_cache_missing." >&2
        echo "[hint] Pre-warm ${CACHE_DIR} while online with: bash bench/competitors_ext/run_h2_h3.sh --protocol ${PROTOCOL}" >&2
    fi

    echo "[step] Merging H2/H3 benchmark report..." >&2
    local merge_rc=0
    run_merge_report || merge_rc=$?
    exit "${merge_rc}"
}

if [[ "${BASH_SOURCE[0]}" == "${0}" ]]; then
    main "$@"
fi
