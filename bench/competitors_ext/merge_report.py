#!/usr/bin/env python3
"""Merge TSV benchmark outputs from Rust `competitors --tsv` and external harnesses
into a unified Markdown comparison report, with optional JSON baseline export and gating."""

import argparse
import json
import math
import os
import sys
from collections import OrderedDict

BINARY_NAME = "competitors_ext"
SCHEMA_VERSION = 1
DEFAULT_MAX_REGRESSION_PCT = 5.0
DEFAULT_MIN_DELTA_NS = 1.5

HEAD_PAYLOAD_ORDER = ["tiny", "small", "med", "b430", "browser", "pico", "hdr40", "big"]
CHUNK_PAYLOAD_ORDER = ["chunk-small", "chunk-large"]
RANGE_PAYLOAD_ORDER = ["range-req", "range-val"]
URI_PAYLOAD_ORDER = ["uri-origin", "uri-abs", "uri-ipv6"]
H2_PAYLOAD_ORDER = [
    "hpack-decode-req", "hpack_static", "hpack_literal_huffman", "hpack_warm_dyn", "hpack_dyn_eviction",
    "hpack_encode_literal_huffman", "hpack_encode_warm_dyn", "hpack_validate",
    "h2-frame-decode", "frame_header_decode", "frame_header_encode", "e2e_h2_conn", "h2_stress_multistream",
]
H3_PAYLOAD_ORDER = [
    "marb-h3-qpack-req-secure", "qpack_req_secure_raw", "qpack_static", "qpack_literal_huffman", "qpack_warm_dyn",
    "qpack_encode_literal_huffman", "qpack_encode_warm_dyn", "qpack_validate",
    "qpack_varied_decode_lit", "qpack_varied_decode_dyn", "qpack_varied_encode_lit", "qpack_varied_encode_dyn",
    "marb-h3-frame-data-large", "h3_frame_header_decode",
    "quic_varint_decode", "quic_initial_header_decode", "quic_short_header_decode", "e2e_h3_conn", "e2e_h3_conn_varied", "h3_stress_multistream",
]

HEAD_PARSER_ORDER = [
    "marb-normal", "marb-lazy", "marb-lazy+Host", "marb-secure",
    "httparse", "ntex-httparse", "nom", "winnow", "pest", "chumsky",
    "picohttpparser", "picohttpparser-avx2",
    "llhttp", "h3", "uWebSockets", "hparse", "faf",
]
CHUNK_PARSER_ORDER = [
    "marb-body-eager", "marb-body-lazy", "marb-body-secure", "marb-body-sec-pull",
    "httparse-chunked", "ntex-chunked", "llhttp-chunked",
]
RANGE_PARSER_ORDER = [
    "marb-norm+range", "marb-lazy+range", "httparse+range",
    "marb-range", "http-range-header", "nom-range", "winnow-range", "pest-range", "chumsky-range",
]
URI_PARSER_ORDER = ["marb-uri", "marb-uri-sec", "nom-uri", "winnow-uri", "pest-uri", "chumsky-uri"]
H2_PARSER_ORDER = ["marb-h2", "nghttp2", "ls-hpack", "h2o", "hyperium-h2", "ntex-h2", "xitca-web"]
H3_PARSER_ORDER = ["marb-h3", "nghttp3", "ls-qpack", "quiche", "hyperium-h3", "h2o-h3", "quicly", "ngtcp2", "lsquic", "quinn", "s2n-quic", "msquic"]

KIND_ORDER = ["head", "chunked", "range", "uri", "h2", "h3"]
PAYLOAD_ORDERS = {"head": HEAD_PAYLOAD_ORDER, "chunked": CHUNK_PAYLOAD_ORDER, "range": RANGE_PAYLOAD_ORDER, "uri": URI_PAYLOAD_ORDER, "h2": H2_PAYLOAD_ORDER, "h3": H3_PAYLOAD_ORDER}
PARSER_ORDERS = {"head": HEAD_PARSER_ORDER, "chunked": CHUNK_PARSER_ORDER, "range": RANGE_PARSER_ORDER, "uri": URI_PARSER_ORDER, "h2": H2_PARSER_ORDER, "h3": H3_PARSER_ORDER}


def load_tsv_files(paths):
    rows = []
    for path in paths:
        with open(path, "r", encoding="utf-8") as fh:
            for idx, raw in enumerate(fh):
                line = raw.strip()
                if not line or (idx == 0 and line.startswith("kind\t")):
                    continue
                parts = line.split("\t")
                if len(parts) < 8:
                    continue
                rows.append({
                    "kind": parts[0], "payload": parts[1], "parser": parts[2],
                    "wire_bytes": int(parts[3]), "ns_per_iter": float(parts[4]),
                    "m_req_s": float(parts[5]), "gib_s": float(parts[6]), "status": parts[7],
                })
    return rows


def sort_parsers(parsers, preferred_order):
    rank = {name: i for i, name in enumerate(preferred_order)}
    return sorted(parsers, key=lambda p: (rank.get(p, 999), p))


def classify_role(parser):
    return "gated" if parser.startswith("marb-") else "reference"


def build_json_report(rows):
    by_key = {}
    for r in rows:
        if r["status"] != "ok":
            continue
        ns, wb = float(r["ns_per_iter"]), int(r["wire_bytes"])
        if not math.isfinite(ns) or ns < 0.0:
            raise ValueError(f"invalid ns_per_iter for '{r['kind']}/{r['payload']}/{r['parser']}': {ns}")
        if wb < 0:
            raise ValueError(f"invalid wire_bytes for '{r['kind']}/{r['payload']}/{r['parser']}': {wb}")
        key = (r["kind"], r["payload"], r["parser"])
        ns_r = round(ns, 3)
        if key in by_key:
            prev_wb, prev_ns = by_key[key]
            if prev_wb != wb:
                raise ValueError(f"conflicting wire_bytes for '{r['kind']}/{r['payload']}/{r['parser']}': {prev_wb} vs {wb}")
            by_key[key] = (wb, min(prev_ns, ns_r))
        else:
            by_key[key] = (wb, ns_r)

    kind_rank = {k: i for i, k in enumerate(KIND_ORDER)}

    def sort_key(item):
        kind, payload, parser = item[0]
        p_rank = {p: i for i, p in enumerate(PAYLOAD_ORDERS.get(kind, []))}
        c_rank = {c: i for i, c in enumerate(PARSER_ORDERS.get(kind, []))}
        return (kind_rank.get(kind, 999), kind, p_rank.get(payload, 999), payload, c_rank.get(parser, 999), parser)

    results = [
        {"key": f"{k}/{p}/{c}", "payload_bytes": wb, "ns_per_iter": ns, "role": classify_role(c)}
        for (k, p, c), (wb, ns) in sorted(by_key.items(), key=sort_key)
    ]
    return {"binary": BINARY_NAME, "schema_version": SCHEMA_VERSION, "results": results}


def format_json_report(report):
    return json.dumps(report, indent=2, allow_nan=False) + "\n"


def save_baseline(path, report):
    parent = os.path.dirname(path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(format_json_report(report))


def parse_baseline_json(text):
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ValueError(f"invalid JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise ValueError("top-level baseline JSON must be an object")
    unknown_top = set(data.keys()) - {"binary", "schema_version", "results"}
    if unknown_top:
        raise ValueError(f"unknown top-level field(s): {', '.join(sorted(unknown_top))}")

    binary, sv, raw_results = data.get("binary"), data.get("schema_version"), data.get("results")
    if not isinstance(binary, str) or not binary:
        raise ValueError("missing or empty required field 'binary'")
    if isinstance(sv, bool) or not isinstance(sv, int):
        raise ValueError("missing or invalid required field 'schema_version'")
    if sv != SCHEMA_VERSION:
        raise ValueError(f"unsupported schema_version {sv} (expected {SCHEMA_VERSION})")
    if not isinstance(raw_results, list):
        raise ValueError("missing or invalid required field 'results'")

    seen, entries = set(), []
    for entry in raw_results:
        if not isinstance(entry, dict):
            raise ValueError("result entry must be a JSON object")
        unknown_e = set(entry.keys()) - {"key", "payload_bytes", "ns_per_iter", "role"}
        if unknown_e:
            raise ValueError(f"unknown field(s) in result entry: {', '.join(sorted(unknown_e))}")
        key, pb, ns, role = entry.get("key"), entry.get("payload_bytes"), entry.get("ns_per_iter"), entry.get("role", "gated")
        if not isinstance(key, str) or not key:
            raise ValueError("result entry 'key' must be a non-empty string")
        if key in seen:
            raise ValueError(f"duplicate benchmark key '{key}'")
        seen.add(key)
        if isinstance(pb, bool) or not isinstance(pb, int) or pb < 0:
            raise ValueError(f"invalid payload_bytes for '{key}'")
        if isinstance(ns, bool) or not isinstance(ns, (int, float)):
            raise ValueError(f"invalid ns_per_iter for '{key}'")
        ns_f = float(ns)
        if not math.isfinite(ns_f) or ns_f < 0.0:
            raise ValueError(f"invalid ns_per_iter value for '{key}': {ns}")
        if role not in ("gated", "reference"):
            raise ValueError(f"invalid role '{role}' for '{key}'")
        entries.append({"key": key, "payload_bytes": pb, "ns_per_iter": ns_f, "role": role})
    return {"binary": binary, "schema_version": sv, "results": entries}


def load_baseline(path):
    try:
        with open(path, "r", encoding="utf-8") as fh:
            content = fh.read()
    except OSError as exc:
        raise ValueError(f"failed to read baseline '{path}': {exc}") from exc
    try:
        return parse_baseline_json(content)
    except ValueError as exc:
        raise ValueError(f"malformed baseline '{path}': {exc}") from exc


def compare_reports(baseline, current, max_regression_pct, min_delta_ns, gate_all=False):
    if baseline["binary"] != current["binary"]:
        raise ValueError(f"baseline binary mismatch: expected '{current['binary']}', found '{baseline['binary']}'")
    base_map = {e["key"]: e for e in baseline["results"]}
    curr_keys = {e["key"] for e in current["results"]}
    rows, missing_in_baseline = [], []
    for curr in current["results"]:
        base = base_map.get(curr["key"])
        if base is None:
            missing_in_baseline.append(curr["key"])
            continue
        if base["payload_bytes"] != curr["payload_bytes"]:
            raise ValueError(
                f"payload_bytes mismatch for workload '{curr['key']}': "
                f"baseline={base['payload_bytes']} bytes, current={curr['payload_bytes']} bytes"
            )
        delta_ns = curr["ns_per_iter"] - base["ns_per_iter"]
        delta_pct = (delta_ns / base["ns_per_iter"]) * 100.0 if base["ns_per_iter"] > 0.0 else (math.inf if delta_ns > 0.0 else 0.0)
        is_gated = gate_all or curr["role"] == "gated"
        rows.append({
            "key": curr["key"], "payload_bytes": curr["payload_bytes"],
            "baseline_ns": base["ns_per_iter"], "current_ns": curr["ns_per_iter"],
            "delta_ns": delta_ns, "delta_pct": delta_pct, "role": curr["role"],
            "regressed": is_gated and (delta_pct > max_regression_pct) and (delta_ns > min_delta_ns),
        })
    if not rows:
        raise ValueError(
            f"baseline comparison for '{current['binary']}' matched zero overlapping workloads "
            f"(baseline={len(baseline['results'])}, current={len(current['results'])})"
        )
    gated_count = len(rows) if gate_all else sum(1 for r in rows if r["role"] == "gated")
    if gated_count == 0:
        raise ValueError(
            f"baseline comparison for '{current['binary']}' matched zero overlapping gated workloads "
            f"({len(rows)} reference-only)"
        )
    missing_in_current = [b["key"] for b in baseline["results"] if b["key"] not in curr_keys]
    regressed_rows = [r for r in rows if r["regressed"]]
    return {
        "binary": current["binary"], "max_regression_pct": max_regression_pct,
        "min_delta_ns": min_delta_ns, "gate_all": gate_all, "rows": rows,
        "missing_in_baseline": missing_in_baseline, "missing_in_current": missing_in_current,
        "gated_count": gated_count, "regressed_rows": regressed_rows,
        "passed": gated_count > 0 and not regressed_rows,
    }


def format_comparison_summary(cmp_report):
    mode_str = ", gate_all=true" if cmp_report["gate_all"] else ""
    lines = [
        f"\n### Baseline Comparison ({cmp_report['binary']}; "
        f"max_regression_pct={cmp_report['max_regression_pct']:.2f}%, "
        f"min_delta_ns={cmp_report['min_delta_ns']:.2f}ns{mode_str})",
        f"| {'Workload':<42} | {'Base (ns)':>10} | {'Curr (ns)':>10} | {'Delta (ns)':>10} | {'Delta %':>9} | {'Status':<10} |",
        f"|{'-' * 44}|{'-' * 12}|{'-' * 12}|{'-' * 12}|{'-' * 11}|{'-' * 12}|",
    ]
    for row in cmp_report["rows"]:
        status = "REGRESSION" if row["regressed"] else ("REF" if (not cmp_report["gate_all"] and row["role"] != "gated") else "OK")
        pct_str = f"{row['delta_pct']:+.2f}%" if math.isfinite(row["delta_pct"]) else "+inf%"
        lines.append(
            f"| {row['key']:<42} | {row['baseline_ns']:>10.3f} | {row['current_ns']:>10.3f} | "
            f"{row['delta_ns']:>+10.3f} | {pct_str:>9} | {status:<10} |"
        )
    if cmp_report["missing_in_baseline"]:
        lines.append(f"Note: {len(cmp_report['missing_in_baseline'])} workload(s) not present in baseline: " + ", ".join(cmp_report["missing_in_baseline"]))
    if cmp_report["missing_in_current"]:
        lines.append(f"Note: {len(cmp_report['missing_in_current'])} baseline workload(s) not present in current run: " + ", ".join(cmp_report["missing_in_current"]))
    gated_count, regressed = cmp_report["gated_count"], cmp_report["regressed_rows"]
    ref_count = len(cmp_report["rows"]) - gated_count
    if not regressed:
        lines.append(f"Baseline check PASSED ({len(cmp_report['rows'])} compared, {gated_count} gated, {ref_count} ref, 0 regressions).")
    else:
        lines.append(f"Baseline check FAILED ({len(regressed)} regression(s) out of {gated_count} gated; {len(cmp_report['rows'])} compared):")
        for row in regressed:
            lines.append(f"  - {row['key']}: {row['baseline_ns']:.3f}ns -> {row['current_ns']:.3f}ns ({row['delta_ns']:+.3f}ns, {row['delta_pct']:+.2f}%)")
    return "\n".join(lines) + "\n"


def print_detail_table(title, payload_rows, baseline_parser, baseline_label, preferred_order):
    by_parser = {}
    for r in payload_rows:
        prev = by_parser.get(r["parser"])
        if prev is None or (r["status"] == "ok" and (prev["status"] != "ok" or r["ns_per_iter"] < prev["ns_per_iter"])):
            by_parser[r["parser"]] = r
    base_row = by_parser.get(baseline_parser)
    base_ns = base_row["ns_per_iter"] if (base_row and base_row["status"] == "ok") else None
    print(f"\n### {title}")
    print(f"| {'Parser':<22} | {'ns/iter':>10} | {'M req/s':>10} | {'GiB/s':>8} | {f'vs {baseline_label}':>18} |")
    print(f"|{'-' * 24}|{'-' * 12}|{'-' * 12}|{'-' * 10}|{'-' * 20}|")
    for parser in sort_parsers(list(by_parser.keys()), preferred_order):
        r = by_parser[parser]
        if r["status"] != "ok":
            print(f"| {parser:<22} | {'-':>10} | {'-':>10} | {'-':>8} | {r['status'].replace('skipped:', 'skip: '):>18} |")
            continue
        ratio_str = "-" if (base_ns is None or base_ns <= 0) else ("1.00x (base)" if parser == baseline_parser else f"{r['ns_per_iter'] / base_ns:.2f}x")
        print(f"| {parser:<22} | {r['ns_per_iter']:>10.1f} | {r['m_req_s']:>10.2f} | {r['gib_s']:>8.2f} | {ratio_str:>18} |")


def group_rows_by_payload(rows, preferred_order):
    by_payload = OrderedDict()
    for p in preferred_order:
        matched = [r for r in rows if r["payload"] == p]
        if matched:
            by_payload[p] = matched
    pre_grouped = set(by_payload.keys())
    for r in rows:
        if r["payload"] not in pre_grouped:
            by_payload.setdefault(r["payload"], []).append(r)
    return by_payload


def print_markdown_report(rows):
    print("# marbhttp Unified Competitor Benchmark")
    print(
        "Methodology: 30ms warmup + 5 rounds x 60ms (64-call inner batching, lower-quartile ns/iter). "
        "Ratio = competitor / marb (>1.00x means marbhttp is faster)."
    )

    head_rows = [r for r in rows if r["kind"] == "head"]
    if head_rows:
        print("\n## 1. HTTP/1.x Request Head Parsing")
        by_payload = group_rows_by_payload(head_rows, HEAD_PAYLOAD_ORDER)
        for payload, prows in by_payload.items():
            print_detail_table(f"{payload} ({prows[0]['wire_bytes']}B)", prows, "marb-normal", "marb-normal", HEAD_PARSER_ORDER)
        all_parsers = sort_parsers(list({r["parser"] for r in head_rows}), HEAD_PARSER_ORDER)
        summary_competitors = [p for p in all_parsers if p not in ("marb-normal", "marb-lazy", "marb-lazy+Host")]
        print("\n### HTTP/1.x Head Speedup Summary (competitor / marb-normal)")
        header_cols = ["Payload", "Bytes", "marb-normal"] + summary_competitors
        print("| " + " | ".join(f"{c:<12}" if i == 0 else f"{c:>12}" for i, c in enumerate(header_cols)) + " |")
        print("|" + "|".join("-" * 14 for _ in header_cols) + "|")
        for payload, prows in by_payload.items():
            by_p = {r["parser"]: r for r in prows}
            base_r = by_p.get("marb-normal")
            base_ns = base_r["ns_per_iter"] if (base_r and base_r["status"] == "ok") else None
            cells = [f"{payload:<12}", f"{prows[0]['wire_bytes']:>12}", f"{base_ns:>10.1f}ns" if base_ns else f"{'-':>12}"]
            for comp in summary_competitors:
                r = by_p.get(comp)
                if not r or r["status"] != "ok" or not base_ns:
                    cells.append(f"{'skip':>12}")
                elif comp == "marb-secure":
                    cells.append(f"{r['ns_per_iter']:>10.1f}ns")
                else:
                    cells.append(f"{r['ns_per_iter'] / base_ns:>11.2f}x")
            print("| " + " | ".join(cells) + " |")

    chunk_rows = [r for r in rows if r["kind"] == "chunked"]
    if chunk_rows:
        print("\n## 2. Chunked Body Decoding (Trailer-Free)")
        for payload, prows in group_rows_by_payload(chunk_rows, CHUNK_PAYLOAD_ORDER).items():
            print_detail_table(f"{payload} (wire={prows[0]['wire_bytes']}B)", prows, "marb-body-eager", "marb-body", CHUNK_PARSER_ORDER)

    range_rows = [r for r in rows if r["kind"] == "range"]
    if range_rows:
        print("\n## 3. Range Request Parsing (marbhttp vs httparse + http-range-header)")
        for payload, prows in group_rows_by_payload(range_rows, RANGE_PAYLOAD_ORDER).items():
            wb = prows[0]["wire_bytes"]
            if payload in ("range-val", "range-header") or (
                any(r["parser"] == "marb-range" for r in prows)
                and not any(r["parser"] == "marb-norm+range" for r in prows)
            ):
                print_detail_table(f"Range Header Value Parsing ({wb}B)", prows, "marb-range", "marb-range", RANGE_PARSER_ORDER)
            else:
                print_detail_table(f"Range Request Parsing ({wb}B)", prows, "marb-norm+range", "marb-norm+range", RANGE_PARSER_ORDER)

    for kind, heading, base_p, p_order, c_order in (
        ("uri", "## 3b. URI / Authority Parsing (marbhttp vs nom / winnow / pest / chumsky)", "marb-uri", URI_PAYLOAD_ORDER, URI_PARSER_ORDER),
        ("h2", "## 4. HTTP/2 Frame & HPACK Decoding", "marb-h2", H2_PAYLOAD_ORDER, H2_PARSER_ORDER),
        ("h3", "## 5. HTTP/3 Frame & QPACK Decoding", "marb-h3", H3_PAYLOAD_ORDER, H3_PARSER_ORDER),
    ):
        proto_rows = [r for r in rows if r["kind"] == kind]
        if proto_rows:
            print(f"\n{heading}")
            for payload, prows in group_rows_by_payload(proto_rows, p_order).items():
                print_detail_table(f"{payload} ({prows[0]['wire_bytes']}B)", prows, base_p, base_p, c_order)

    skipped = [r for r in rows if r["status"] != "ok"]
    if skipped:
        print("\n## Notes & Skipped Cases")
        grouped = OrderedDict()
        for r in skipped:
            grouped.setdefault((r["parser"], r["status"]), [])
            if r["payload"] not in grouped[(r["parser"], r["status"])]:
                grouped[(r["parser"], r["status"])].append(r["payload"])
        for (parser, status), payloads in grouped.items():
            if len(payloads) == len(HEAD_PAYLOAD_ORDER):
                print(f"- `{parser}` (all {len(payloads)} head payloads): `{status}`")
            else:
                print(f"- `{parser}` on {', '.join(f'`{p}`' for p in payloads)}: `{status}`")


def _non_negative_float(value):
    try:
        parsed = float(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"expects a finite non-negative number, got '{value}'") from exc
    if not math.isfinite(parsed) or parsed < 0.0:
        raise argparse.ArgumentTypeError(f"expects a finite non-negative number, got '{value}'")
    return parsed


def _non_empty_path(value):
    if not value:
        raise argparse.ArgumentTypeError("path cannot be empty")
    return value


def parse_args(argv):
    parser = argparse.ArgumentParser(
        prog="merge_report.py",
        description="Merge TSV benchmark outputs into a unified Markdown report with optional baseline gating.",
    )
    parser.add_argument("--save-baseline", type=_non_empty_path, default=None, help="Write deterministic JSON baseline snapshot to <path>.")
    parser.add_argument("--compare-baseline", type=_non_empty_path, default=None, help="Compare current run against baseline JSON at <path>.")
    parser.add_argument("--max-regression-pct", type=_non_negative_float, default=DEFAULT_MAX_REGRESSION_PCT, help=f"Max allowed %% slowdown before failing (default: {DEFAULT_MAX_REGRESSION_PCT}).")
    parser.add_argument("--min-delta-ns", type=_non_negative_float, default=DEFAULT_MIN_DELTA_NS, help=f"Min absolute ns slowdown floor before failing (default: {DEFAULT_MIN_DELTA_NS}).")
    parser.add_argument("--gate-all", action="store_true", help="Also gate external competitor reference rows against thresholds.")
    parser.add_argument("tsv_files", nargs="+", help="Input TSV benchmark result files.")
    return parser.parse_args(argv)


def main(argv=None):
    args = parse_args(sys.argv[1:] if argv is None else argv)
    try:
        rows = load_tsv_files(args.tsv_files)
    except OSError as exc:
        sys.stderr.write(f"error: {exc}\n")
        return 2
    if not rows:
        sys.stderr.write("error: no benchmark rows loaded\n")
        return 1

    baseline = None
    try:
        if args.compare_baseline is not None:
            baseline = load_baseline(args.compare_baseline)
        print_markdown_report(rows)
        current_report = build_json_report(rows) if (args.save_baseline is not None or baseline is not None) else None
        if args.save_baseline is not None:
            try:
                save_baseline(args.save_baseline, current_report)
            except OSError as exc:
                raise ValueError(f"failed to write baseline '{args.save_baseline}': {exc}") from exc
            sys.stderr.write(f"Saved {current_report['binary']} baseline ({len(current_report['results'])} workloads) to {args.save_baseline}\n")
        if baseline is not None:
            cmp_report = compare_reports(baseline, current_report, args.max_regression_pct, args.min_delta_ns, gate_all=args.gate_all)
            sys.stdout.write(format_comparison_summary(cmp_report))
            if not cmp_report["passed"]:
                return 1
    except ValueError as exc:
        sys.stderr.write(f"error: {exc}\n")
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
