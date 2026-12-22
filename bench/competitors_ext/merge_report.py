#!/usr/bin/env python3
"""Merge TSV benchmark outputs from Rust `competitors --tsv` and external harnesses
into a unified Markdown comparison report."""

import sys
from collections import OrderedDict


HEAD_PAYLOAD_ORDER = ["tiny", "small", "med", "b430", "browser", "pico", "hdr40", "big"]
CHUNK_PAYLOAD_ORDER = ["chunk-small", "chunk-large"]

HEAD_PARSER_ORDER = [
    "marb-normal",
    "marb-lazy",
    "marb-lazy+Host",
    "marb-secure",
    "httparse",
    "ntex-httparse",
    "picohttpparser",
    "picohttpparser-avx2",
    "llhttp",
    "h3",
    "uWebSockets",
    "hparse",
    "faf",
]

CHUNK_PARSER_ORDER = [
    "marb-body-eager",
    "marb-body-lazy",
    "marb-body-secure",
    "marb-body-sec-pull",
    "httparse-chunked",
    "ntex-chunked",
    "llhttp-chunked",
]


def load_tsv_files(paths):
    rows = []
    for path in paths:
        with open(path, "r", encoding="utf-8") as fh:
            for idx, raw in enumerate(fh):
                line = raw.strip()
                if not line:
                    continue
                if idx == 0 and line.startswith("kind\t"):
                    continue
                parts = line.split("\t")
                if len(parts) < 8:
                    continue
                rows.append(
                    {
                        "kind": parts[0],
                        "payload": parts[1],
                        "parser": parts[2],
                        "wire_bytes": int(parts[3]),
                        "ns_per_iter": float(parts[4]),
                        "m_req_s": float(parts[5]),
                        "gib_s": float(parts[6]),
                        "status": parts[7],
                    }
                )
    return rows


def sort_parsers(parsers, preferred_order):
    rank = {name: i for i, name in enumerate(preferred_order)}
    return sorted(parsers, key=lambda p: (rank.get(p, 999), p))


def print_detail_table(title, payload_rows, baseline_parser, baseline_label, preferred_order):
    by_parser = {r["parser"]: r for r in payload_rows}
    base_row = by_parser.get(baseline_parser)
    base_ns = base_row["ns_per_iter"] if (base_row and base_row["status"] == "ok") else None

    print(f"\n### {title}")
    print(
        f"| {'Parser':<22} | {'ns/iter':>10} | {'M req/s':>10} | {'GiB/s':>8} | {f'vs {baseline_label}':>18} |"
    )
    print(f"|{'-' * 24}|{'-' * 12}|{'-' * 12}|{'-' * 10}|{'-' * 20}|")

    for parser in sort_parsers(list(by_parser.keys()), preferred_order):
        r = by_parser[parser]
        if r["status"] != "ok":
            reason = r["status"].replace("skipped:", "skip: ")
            print(f"| {parser:<22} | {'-':>10} | {'-':>10} | {'-':>8} | {reason:>18} |")
            continue
        if base_ns is None or base_ns <= 0:
            ratio_str = "-"
        elif parser == baseline_parser:
            ratio_str = "1.00x (base)"
        else:
            ratio_str = f"{r['ns_per_iter'] / base_ns:.2f}x"
        print(
            f"| {parser:<22} | {r['ns_per_iter']:>10.1f} | {r['m_req_s']:>10.2f} | {r['gib_s']:>8.2f} | {ratio_str:>18} |"
        )


def main():
    if len(sys.argv) < 2:
        sys.stderr.write("Usage: merge_report.py <tsv1> [tsv2 ...]\n")
        sys.exit(2)

    rows = load_tsv_files(sys.argv[1:])
    if not rows:
        sys.stderr.write("error: no benchmark rows loaded\n")
        sys.exit(1)

    print("# marbhttp vs All 10 Competitors Unified Benchmark")
    print(
        "Methodology: 30ms warmup + 5 rounds x 60ms (64-call inner batching, median ns/iter). "
        "Ratio = competitor / marb (>1.00x means marbhttp is faster)."
    )

    # 1. HTTP/1.x Request Head Parsing
    head_rows = [r for r in rows if r["kind"] == "head"]
    if head_rows:
        print("\n## 1. HTTP/1.x Request Head Parsing")
        by_payload = OrderedDict()
        for p in HEAD_PAYLOAD_ORDER:
            matched = [r for r in head_rows if r["payload"] == p]
            if matched:
                by_payload[p] = matched
        for r in head_rows:
            if r["payload"] not in by_payload:
                by_payload.setdefault(r["payload"], []).append(r)

        for payload, prows in by_payload.items():
            wb = prows[0]["wire_bytes"]
            print_detail_table(
                f"{payload} ({wb}B)",
                prows,
                "marb-normal",
                "marb-normal",
                HEAD_PARSER_ORDER,
            )

        # Unified head speedup summary across all parsers
        all_parsers = sort_parsers(list({r["parser"] for r in head_rows}), HEAD_PARSER_ORDER)
        summary_competitors = [
            p for p in all_parsers if p not in ("marb-normal", "marb-lazy", "marb-lazy+Host")
        ]
        print("\n### HTTP/1.x Head Speedup Summary (competitor / marb-normal)")
        header_cols = ["Payload", "Bytes", "marb-normal"] + summary_competitors
        print("| " + " | ".join(f"{c:<12}" if i == 0 else f"{c:>12}" for i, c in enumerate(header_cols)) + " |")
        print("|" + "|".join("-" * 14 for _ in header_cols) + "|")
        for payload, prows in by_payload.items():
            by_p = {r["parser"]: r for r in prows}
            wb = prows[0]["wire_bytes"]
            base_r = by_p.get("marb-normal")
            base_ns = base_r["ns_per_iter"] if (base_r and base_r["status"] == "ok") else None
            cells = [f"{payload:<12}", f"{wb:>12}"]
            cells.append(f"{base_ns:>10.1f}ns" if base_ns else f"{'-':>12}")
            for comp in summary_competitors:
                r = by_p.get(comp)
                if not r or r["status"] != "ok" or not base_ns:
                    cells.append(f"{'skip':>12}")
                elif comp == "marb-secure":
                    cells.append(f"{r['ns_per_iter']:>10.1f}ns")
                else:
                    cells.append(f"{r['ns_per_iter'] / base_ns:>11.2f}x")
            print("| " + " | ".join(cells) + " |")

    # 2. Chunked Body Decoding (Trailer-Free)
    chunk_rows = [r for r in rows if r["kind"] == "chunked"]
    if chunk_rows:
        print("\n## 2. Chunked Body Decoding (Trailer-Free)")
        for payload in CHUNK_PAYLOAD_ORDER:
            prows = [r for r in chunk_rows if r["payload"] == payload]
            if not prows:
                continue
            wb = prows[0]["wire_bytes"]
            print_detail_table(
                f"{payload} (wire={wb}B)",
                prows,
                "marb-body-eager",
                "marb-body",
                CHUNK_PARSER_ORDER,
            )

    # 3. Range Request Parsing
    range_rows = [r for r in rows if r["kind"] == "range"]
    if range_rows:
        print("\n## 3. Range Request Parsing (marbhttp vs httparse + http-range-header)")
        print_detail_table(
            "Range Request Parsing",
            range_rows,
            "marb-norm+range",
            "marb-range",
            ["marb-norm+range", "marb-lazy+range", "httparse+range", "http-range-header"],
        )

    # 4. Notes & Skipped Targets
    skipped = [r for r in rows if r["status"] != "ok"]
    if skipped:
        print("\n## Notes & Skipped Cases")
        grouped = OrderedDict()
        for r in skipped:
            key = (r["parser"], r["status"])
            grouped.setdefault(key, [])
            if r["payload"] not in grouped[key]:
                grouped[key].append(r["payload"])
        for (parser, status), payloads in grouped.items():
            if len(payloads) == len(HEAD_PAYLOAD_ORDER):
                print(f"- `{parser}` (all {len(payloads)} head payloads): `{status}`")
            else:
                plist = ", ".join(f"`{p}`" for p in payloads)
                print(f"- `{parser}` on {plist}: `{status}`")


if __name__ == "__main__":
    main()
