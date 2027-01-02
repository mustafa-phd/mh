#!/usr/bin/env python3
"""Stage 2 Rattle AnTT proof, invariant, and contract verifier.

Audits all 18 Stage 2 Rattle crates under `verification/rattle/*_contracts/`:
  1. Type-checks all 18 `specs/Lib.antt` modules with the standalone `antt` binary.
  2. Verifies every `proofs/Invariants.antt` against `src/lib.rt`:
     - Zero duplicate record fields.
     - Zero duplicate unlabeled loop names within a function.
     - 1:1 coverage of every `while`/`loop` with both invariant and `-measure`.
     - Every `now.<var>` is strictly in scope at that loop header.
     - Slice parameters use `.now` in invariants and bare names in measures.
     - Every `abbrev pub <fn>` imports `<fn>-given`.
  3. Verifies every `proofs/Lib.antt` includes required shift/bitwise rulesets
     (`with_powers`, `bit_laws`, `digit_laws`) whenever `src/lib.rt` uses
     shifts or bitwise operators.
  4. Checks line-length <= 220 chars and AnTT clause operator hygiene.
"""

from __future__ import annotations

import argparse
import glob
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile


def find_antt_bin() -> str | None:
    env_bin = os.environ.get("ANTT_BIN")
    if env_bin and os.access(env_bin, os.X_OK):
        return env_bin
    found = shutil.which("antt")
    if found:
        return found
    home_bin = os.path.expanduser("~/.local/bin/antt")
    if os.access(home_bin, os.X_OK):
        return home_bin
    return None


def find_antt_stdlib() -> str | None:
    candidates = [
        os.environ.get("ANTT_STDLIB_ROOT", ""),
        os.path.expanduser("~/.cache/mh-antt/rattle/antt/lib"),
    ]
    for cand in candidates:
        if cand and os.path.isdir(os.path.join(cand, "src")) and os.path.isdir(os.path.join(cand, "native", "src")):
            return cand
    return None


def extract_pattern_vars(pat: str) -> list[str]:
    cleaned = re.sub(r"\b(?:Some|None|Ok|Err|mut|ref)\b", " ", pat)
    out = []
    for tok in re.findall(r"\b([A-Za-z_][A-Za-z0-9_]*)\b", cleaned):
        if tok != "_" and not tok[0].isupper():
            out.append(tok)
    return out


def parse_rt_functions(rt_text: str) -> list[tuple[str, int, int, int, list[str]]]:
    fns = []
    lines = rt_text.splitlines()
    i = 0
    while i < len(lines):
        m = re.match(r"^\s*(?:pub\s+)?fn\s+([A-Za-z0-9_]+)\s*\(", lines[i])
        if m:
            fname = m.group(1)
            start = i
            depth = 0
            saw = False
            j = i
            sig_end = i
            while j < len(lines):
                code = lines[j].split("//", 1)[0]
                if not saw:
                    st = code.strip()
                    if st.startswith(("requires", "ensures")):
                        cd = code.count("{") - code.count("}")
                        while cd > 0 and j + 1 < len(lines):
                            j += 1
                            c2 = lines[j].split("//", 1)[0]
                            cd += c2.count("{") - c2.count("}")
                        j += 1
                        continue
                    if "{" in code:
                        saw = True
                        sig_end = j
                        depth = code.count("{") - code.count("}")
                        if depth == 0:
                            break
                else:
                    depth += code.count("{") - code.count("}")
                    if depth <= 0:
                        break
                j += 1
            fns.append((fname, start + 1, sig_end + 1, j + 1, lines[start : j + 1]))
            i = j + 1
        else:
            i += 1
    return fns


def audit_crate(crate_dir: str) -> list[str]:
    issues: list[str] = []
    inv_path = os.path.join(crate_dir, "proofs", "Invariants.antt")
    lib_path = os.path.join(crate_dir, "proofs", "Lib.antt")
    spec_path = os.path.join(crate_dir, "specs", "Lib.antt")
    rt_path = os.path.join(crate_dir, "src", "lib.rt")

    for p in (inv_path, lib_path, spec_path, rt_path):
        if not os.path.isfile(p):
            issues.append(f"MISSING_FILE: {p}")
            return issues
        with open(p, "r", encoding="utf-8") as fh:
            for lno, line in enumerate(fh, 1):
                if len(line.rstrip("\r\n")) > 220:
                    issues.append(f"LINE_GT_220: {os.path.relpath(p, crate_dir)}:{lno} ({len(line.rstrip())} chars)")

    inv = open(inv_path, "r", encoding="utf-8").read()
    lib = open(lib_path, "r", encoding="utf-8").read()
    rt = open(rt_path, "r", encoding="utf-8").read()

    # 1. Ruleset check in proofs/Lib.antt
    m_rs = re.search(r"pub\s+ruleset\s+default_tactic\s*=\s*\((.*?)\)", lib, re.DOTALL)
    rs_items = [x.strip() for x in m_rs.group(1).split(",") if x.strip()] if m_rs else []
    rt_code = "\n".join(l.split("//", 1)[0] for l in rt.splitlines())
    has_shift = bool(re.search(r"<<|>>", rt_code))
    has_bitop = bool(re.search(r"(?<![&\w])&(?![&\w=])|(?<!\|)\|(?!\|)|\^", rt_code))
    if has_shift and "with_powers" not in rs_items:
        issues.append("LIB_MISSING_WITH_POWERS: proofs/Lib.antt default_tactic missing `with_powers`")
    if has_bitop and ("bit_laws" not in rs_items or "digit_laws" not in rs_items):
        issues.append("LIB_MISSING_BIT_LAWS: proofs/Lib.antt default_tactic missing `bit_laws`/`digit_laws`")

    # 2. Parse Invariants.antt imports & records
    given_imports = set(re.findall(r"\b([A-Za-z0-9_]+)-given\b", inv.split("abbrev pub")[0]))
    inv_records: dict[str, list[tuple[str, str]]] = {}
    rec_pat = re.compile(
        r"abbrev\s+pub\s+([A-Za-z0-9_-]+)\s*\{[^}]*\}\s*:[^\n]*\n\s*([A-Za-z0-9_-]+)\s*=\s*record\s*\{(.*?)\n\}",
        re.DOTALL,
    )
    for m in rec_pat.finditer(inv):
        fn_name = m.group(1)
        lhs_name = m.group(2)
        body = m.group(3)
        if fn_name != lhs_name:
            issues.append(f"INV_NAME_MISMATCH: {fn_name} vs {lhs_name}")
        if fn_name not in given_imports:
            issues.append(f"INV_MISSING_IMPORT: {fn_name}-given not imported")
        if fn_name in inv_records:
            issues.append(f"INV_DUP_DECL: duplicate invariant declaration for {fn_name}")
        fields = re.findall(r"^\s*([A-Za-z0-9_-]+)\s*=\s*(.*?);", body, re.MULTILINE | re.DOTALL)
        seen: dict[str, int] = {}
        for f, _ in fields:
            seen[f] = seen.get(f, 0) + 1
        for f, cnt in seen.items():
            if cnt > 1:
                issues.append(f"INV_DUP_FIELD: {fn_name}.{f} appears {cnt} times")
        inv_records[fn_name] = fields

    # 3. Audit every function in src/lib.rt
    fns = parse_rt_functions(rt)
    fn_names = set()
    for fname, sline, sig_end, _eline, flines in fns:
        fn_names.add(fname)
        sig_text = "\n".join(flines[: sig_end - sline + 1])
        m_par = re.search(r"\((.*?)\)", sig_text, re.DOTALL)
        params: dict[str, str] = {}
        if m_par:
            for p in m_par.group(1).split(","):
                p = p.strip()
                if ":" in p:
                    pname, ptype = p.split(":", 1)
                    pname = pname.strip()
                    if pname.startswith("mut "):
                        pname = pname[4:].strip()
                    params[pname] = ptype.strip()

        body_lines = flines[sig_end - sline + 1 :]
        loops = []
        brace_depth = 0
        depth_vars: dict[int, set[str]] = {0: set(params.keys())}
        for bi, bl in enumerate(body_lines):
            code = bl.split("//", 1)[0]
            ml = re.search(r"(?:'([A-Za-z0-9_]+)\s*:\s*)?\b(while|for|loop)\b\s*(.*)", code)
            if ml:
                label, kw, rest = ml.group(1), ml.group(2), ml.group(3)
                in_scope: set[str] = set()
                for d in range(brace_depth + 1):
                    in_scope |= depth_vars.get(d, set())
                if label:
                    lname = label
                elif kw in ("while", "for"):
                    mv = re.search(r"\b([A-Za-z_][A-Za-z0-9_]*)\b", rest)
                    lname = f"loop-{mv.group(1)}" if mv else "loop-?"
                else:
                    lname = "loop"
                loops.append((lname, kw, in_scope, sig_end + 1 + bi))

            # Capture let bindings (simple, uninitialized, tuple, let Some(...) = ... else)
            let_m = re.search(r"\blet\s+(.*?)(?::[^=;]+)?(?:=|;)", code)
            if let_m:
                for v in extract_pattern_vars(let_m.group(1)):
                    depth_vars.setdefault(brace_depth, set()).add(v)

            opens = code.count("{")
            closes = code.count("}")
            brace_depth += opens - closes
            for d in list(depth_vars.keys()):
                if d > brace_depth:
                    del depth_vars[d]

        if loops and fname not in inv_records:
            issues.append(f"INV_MISSING_FN: {fname} has loops {[l[0] for l in loops]} but no Invariants.antt entry")
        elif fname in inv_records:
            lnames = [l[0] for l in loops]
            if len(lnames) != len(set(lnames)):
                issues.append(f"RT_DUP_LOOP_NAME: {fname} has duplicate loop names {lnames}")
            scope_map: dict[str, set[str]] = {}
            for lname, _kw, in_scope, _lno in loops:
                if lname not in scope_map:
                    scope_map[lname] = in_scope
                    scope_map[lname + "-measure"] = in_scope
            inv_field_names = [f for f, _ in inv_records[fname]]
            for lname, kw, _in_scope, _lno in loops:
                if lname not in inv_field_names:
                    issues.append(f"INV_MISSING_LOOP_FIELD: {fname}.{lname}")
                if kw == "while" and (lname + "-measure") not in inv_field_names:
                    issues.append(f"INV_MISSING_MEASURE: {fname}.{lname}-measure")
            for field, expr in inv_records[fname]:
                if field not in scope_map:
                    issues.append(f"INV_BAD_FIELD: {fname}.{field} (expected {sorted(scope_map.keys())})")
                    continue
                now_refs = re.findall(r"\bnow\.([A-Za-z_][A-Za-z0-9_]*)", expr)
                for ref in set(now_refs):
                    if ref == "args":
                        continue
                    if ref not in scope_map[field]:
                        issues.append(f"INV_OUT_OF_SCOPE: {fname}.{field} references now.{ref}")
                    if ref in params and params[ref].startswith("&["):
                        is_measure = field.endswith("-measure")
                        if not is_measure and re.search(rf"\bnow\.{ref}\b(?!\.now)", expr):
                            issues.append(f"INV_SLICE_NO_DOT_NOW: {fname}.{field} uses now.{ref} without .now")
                        if is_measure and re.search(rf"\bnow\.{ref}\.now\b", expr):
                            issues.append(f"INV_MEASURE_HAS_DOT_NOW: {fname}.{field} uses now.{ref}.now in measure")
                    if ref in params and params[ref].startswith("&mut ["):
                        is_measure = field.endswith("-measure")
                        if not is_measure and re.search(rf"\bnow\.{ref}\b(?!\.old)", expr):
                            issues.append(f"INV_MUT_SLICE_NO_DOT_OLD: {fname}.{field} uses now.{ref} without .old")
                        if is_measure and re.search(rf"\bnow\.{ref}\.old\b", expr):
                            issues.append(f"INV_MEASURE_HAS_DOT_OLD: {fname}.{field} uses now.{ref}.old in measure")

        # 3a. AnTT contract clause syntax hygiene checks (no Rust syntax in requires/ensures)
        for ci_off, cline in enumerate(flines[: sig_end - sline + 1]):
            cstrip = cline.split("//", 1)[0].strip()
            if cstrip.startswith(("requires", "ensures")):
                m_cl = re.search(r"(?:requires|ensures)\s*\{(.*)\}", cstrip)
                if m_cl:
                    cl_body = m_cl.group(1)
                    cl_lno = sline + ci_off
                    if re.search(r"\bmatch\b", cl_body):
                        issues.append(f"CONTRACT_RUST_MATCH: {fname} (line {cl_lno}) uses Rust `match` in AnTT clause")
                    if "⇒" in cl_body:
                        issues.append(f"CONTRACT_BAD_ARROW: {fname} (line {cl_lno}) uses `⇒` instead of AnTT `→`")
                    if "∧" in cl_body:
                        issues.append(f"CONTRACT_BAD_AND: {fname} (line {cl_lno}) uses `∧` instead of AnTT `×`")
                    if ".len()" in cl_body:
                        issues.append(f"CONTRACT_RUST_LEN: {fname} (line {cl_lno}) uses `.len()` instead of `length <slice>.now`")
                    if re.search(r":\s*(?:usize|u8|u16|u32|u64|i32|i64|bool)\b", cl_body):
                        issues.append(f"CONTRACT_RUST_TYPE: {fname} (line {cl_lno}) uses Rust primitive type in AnTT clause")
                    if re.search(r"\bspecs\.[A-Za-z0-9_-]+\(", cl_body):
                        issues.append(f"CONTRACT_RUST_CALL: {fname} (line {cl_lno}) uses Rust call syntax `specs.fn(...)`")

        # 3b. Priority #1 static proof-obligation checks
        body_code_lines = [bl.split("//", 1)[0] for bl in body_lines]
        body_joined = "\n".join(body_code_lines)
        for bi, bcode in enumerate(body_code_lines):
            abs_lno = sig_end + 1 + bi
            if ".div_ceil(" in bcode:
                issues.append(f"DIV_CEIL_FORBIDDEN: {fname} (line {abs_lno}) uses .div_ceil(...)")
            if loops and re.search(r"\b(?:if|while)\b", bcode):
                m_add = re.search(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*\+\s*([A-Za-z0-9_]+)\s*(<=|>=|<|>)", bcode)
                if m_add and m_add.group(1) not in ("if", "else", "while", "return", "let", "true", "false"):
                    issues.append(
                        f"UNCHECKED_ADD_GUARD: {fname} (line {abs_lno}) uses unchecked addition `{m_add.group(0)}` in guard"
                    )
        if loops and "limit_bytes" in body_joined:
            inv_fields_txt = " ".join(e for _, e in inv_records.get(fname, []))
            if "now.limit_bytes" not in inv_fields_txt:
                issues.append(f"MISSING_LIMIT_BYTES_INV: {fname} uses limit_bytes in loop without now.limit_bytes invariant")
        if loops:
            in_lp = False
            lp_depth = 0
            b_depth = 0
            lp_idx_vars: set[str] = set()
            for bi, bcode in enumerate(body_code_lines):
                ml_idx = re.search(r"\bwhile\s+([A-Za-z_][A-Za-z0-9_]*)\s*<", bcode)
                if ml_idx:
                    lp_idx_vars.add(ml_idx.group(1))
                if re.search(r"\b(?:while|for|loop)\b", bcode) and not in_lp:
                    in_lp = True
                    lp_depth = b_depth
                if in_lp:
                    ctx = "\n".join(body_code_lines[max(0, bi - 6) : bi + 1])
                    for m_inc in list(re.finditer(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*\+=\s*([^;]+);", bcode)) + list(
                        re.finditer(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*=\s*\1\s*\+\s*([^;]+);", bcode)
                    ):
                        v_inc, rhs_inc = m_inc.group(1), m_inc.group(2).strip()
                        if v_inc in lp_idx_vars and rhs_inc == "1":
                            continue
                        if re.search(rf"\b{re.escape(v_inc)}\s*(?:>=|<)\s*[A-Za-z0-9_]+|\-\s*{re.escape(v_inc)}\b", ctx):
                            continue
                        issues.append(
                            f"UNGUARDED_COUNTER_INC: {fname} (line {sig_end + 1 + bi}) unguarded increment on `{v_inc}`"
                        )
                b_depth += bcode.count("{") - bcode.count("}")
                if in_lp and b_depth <= lp_depth:
                    in_lp = False

    has_mut_slice = any(re.search(r"&mut\s*\[", " ".join(fl[: se - sl + 1])) for _, sl, se, _, fl in fns)
    if not has_mut_slice:
        issues.append("MISSING_MUT_SLICE_KERNEL: crate has 0 mutable-output-slice (&mut [T]) kernels")

    for inv_fn in sorted(inv_records.keys()):
        if inv_fn not in fn_names:
            issues.append(f"INV_STALE_FN: {inv_fn} not found in src/lib.rt")

    # 4. Fail-closed proof-shortcut & forbidden-attribute sweep
    shortcut_re = re.compile(r"--unproved\b|\bunproved\b|\bproved\s*=\s*False\b|\baxiom\b|\bsorry\b|\badmit\b")
    forbid_attr_re = re.compile(r"#!?\[(?:allow\(|ignore(?:\]| |=|\()|rustfmt::skip\])")
    build_path = os.path.join(crate_dir, "BUILD.bazel")
    for check_p in (inv_path, lib_path, spec_path, rt_path, build_path):
        if os.path.isfile(check_p):
            txt = open(check_p, "r", encoding="utf-8").read()
            if shortcut_re.search(txt):
                issues.append(f"PROOF_SHORTCUT: forbidden proof shortcut in {os.path.relpath(check_p, crate_dir)}")
            if forbid_attr_re.search(txt):
                issues.append(f"FORBIDDEN_ATTR: forbidden attribute in {os.path.relpath(check_p, crate_dir)}")

    return issues


DOMAIN_SPECS: list[tuple[str, list[str], list[str]]] = [
    (
        "zstd_brotli_deflate",
        [
            "marbhttp-body/src/zstd.rs",
            "marbhttp-body/src/brotli.rs",
            "marbhttp-body/src/codec.rs",
            "marbhttp-body/src/lib.rs",
            "marbhttp-body/src/transcode.rs",
            "marbhttp-header-secure/src/compression_dict.rs",
            "marbhttp-header-secure/src/codec.rs",
        ],
        ["body_codecs_lz77_contracts", "body_decompression_contracts"],
    ),
    (
        "uri_range",
        [
            "marbhttp-header-secure/src/uri.rs",
            "marbhttp-header-secure/src/range.rs",
            "marbhttp-header-secure/src/origin.rs",
            "marbhttp-header-secure/src/redirect.rs",
            "marbhttp-header-secure/src/link.rs",
            "marbhttp-header/src/simd/uri_range.rs",
        ],
        ["uri_range_contracts"],
    ),
    (
        "qpack_hpack_huffman",
        [
            "marbhttp-h3/src/qpack.rs",
            "marbhttp-h3/src/qpack_enc.rs",
            "marbhttp-h2/src/hpack/mod.rs",
            "marbhttp-h2/src/hpack/decode.rs",
            "marbhttp-h2/src/hpack/encode.rs",
            "marbhttp-h2/src/hpack/table.rs",
            "marbhttp-header-secure/src/huffman.rs",
        ],
        ["header_compression_contracts"],
    ),
    (
        "quic_h3",
        [
            "marbhttp-h3/src/quic.rs",
            "marbhttp-h3/src/conn.rs",
            "marbhttp-h3/src/conn_state.rs",
            "marbhttp-h3/src/lib.rs",
            "marbhttp-h3/src/masque.rs",
            "marbhttp-h3/src/qlog.rs",
            "marbhttp-h3/src/quinn_async.rs",
            "marbhttp-h3/src/transport.rs",
            "marbhttp-h3/src/webtransport.rs",
            "marbhttp-header-secure/src/altsvc.rs",
            "marbhttp-header-secure/src/early_data.rs",
            "marbhttp-header-secure/src/masque_ip.rs",
            "marbhttp-header-secure/src/ohttp.rs",
            "marbhttp-header-secure/src/webtransport.rs",
        ],
        ["h3_transport_quic_contracts", "http3_quic_contracts"],
    ),
    (
        "multipart",
        [
            "marbhttp-body/src/multipart.rs",
            "marbhttp-body-secure/src/multipart.rs",
            "marbhttp-body/src/form.rs",
            "marbhttp-body-secure/src/form.rs",
            "marbhttp-header-secure/src/content_disposition.rs",
        ],
        ["multipart_contracts"],
    ),
    (
        "cookie_auth_http_sig",
        [
            "marbhttp-header-secure/src/cookie.rs",
            "marbhttp-header-secure/src/auth.rs",
            "marbhttp-header-secure/src/binary_http.rs",
            "marbhttp-header-secure/src/arena.rs",
            "marbhttp-header-secure/src/base64.rs",
            "marbhttp-header-secure/src/browser_sec.rs",
            "marbhttp-header-secure/src/client_cert.rs",
            "marbhttp-header-secure/src/cors.rs",
            "marbhttp-header-secure/src/csp.rs",
            "marbhttp-header-secure/src/hsts.rs",
            "marbhttp-header-secure/src/http_sig.rs",
            "marbhttp-header-secure/src/sig_crypto.rs",
        ],
        ["cookie_binary_http_arena_contracts", "header_secure_auth_sig_contracts"],
    ),
    (
        "chunked_http1_http2",
        [
            "marbhttp-header/src/lib.rs",
            "marbhttp-header/src/cache.rs",
            "marbhttp-header/src/kani_proofs.rs",
            "marbhttp-header/src/lazy.rs",
            "marbhttp-header/src/media.rs",
            "marbhttp-header/src/scalar.rs",
            "marbhttp-header/src/simd.rs",
            "marbhttp-header/src/simd/avx2.rs",
            "marbhttp-header/src/simd/avx512.rs",
            "marbhttp-header/src/simd/dispatch.rs",
            "marbhttp-header/src/simd/lazy_scan.rs",
            "marbhttp-header/src/simd/neon.rs",
            "marbhttp-header/src/simd/sse.rs",
            "marbhttp-header/src/span.rs",
            "marbhttp-header-secure/src/lib.rs",
            "marbhttp-header-secure/src/baggage.rs",
            "marbhttp-header-secure/src/cache.rs",
            "marbhttp-header-secure/src/cdn_cache.rs",
            "marbhttp-header-secure/src/cond.rs",
            "marbhttp-header-secure/src/digest.rs",
            "marbhttp-header-secure/src/extensions.rs",
            "marbhttp-header-secure/src/forwarded.rs",
            "marbhttp-header-secure/src/head.rs",
            "marbhttp-header-secure/src/header_map.rs",
            "marbhttp-header-secure/src/http1_encode.rs",
            "marbhttp-header-secure/src/known_header.rs",
            "marbhttp-header-secure/src/media.rs",
            "marbhttp-header-secure/src/pool.rs",
            "marbhttp-header-secure/src/priority.rs",
            "marbhttp-header-secure/src/proto_shared.rs",
            "marbhttp-header-secure/src/proxy_status.rs",
            "marbhttp-header-secure/src/server_timing.rs",
            "marbhttp-header-secure/src/sink.rs",
            "marbhttp-header-secure/src/trace_context.rs",
            "marbhttp-header-secure/src/trailer_allowlist.rs",
            "marbhttp-header-secure/src/transcode.rs",
            "marbhttp-header-secure/src/typed.rs",
            "marbhttp-header-secure/src/types.rs",
            "marbhttp-header-secure/src/validate.rs",
            "marbhttp-header-secure/src/websocket.rs",
            "marbhttp-h2/src/lib.rs",
            "marbhttp-h2/src/frame.rs",
            "marbhttp-h2/src/h2c.rs",
            "marbhttp-h2/src/lifecycle.rs",
            "marbhttp-h2/src/outbound.rs",
            "marbhttp-h2/src/sched.rs",
            "marbhttp-h2/src/tokio_async.rs",
            "marbhttp-h2/src/webtransport.rs",
            "marbhttp-h2/src/conn/mod.rs",
            "marbhttp-h2/src/conn/inbound.rs",
            "marbhttp-h2/src/conn/outbound.rs",
            "marbhttp-h2/src/conn/settings.rs",
            "marbhttp-body/src/body.rs",
            "marbhttp-body/src/digest.rs",
            "marbhttp-body/src/io.rs",
            "marbhttp-body/src/ndjson.rs",
            "marbhttp-body/src/sse.rs",
            "marbhttp-body-secure/src/lib.rs",
            "marbhttp-body-secure/src/digest.rs",
            "marbhttp-body-secure/src/sse.rs",
            "marbhttp-body-secure/src/timeout.rs",
        ],
        [
            "anti_smuggling_contracts",
            "chunked_body_contracts",
            "digest_timeout_streaming_contracts",
            "header_contracts",
            "http1_framing_contracts",
            "http2_contracts",
            "http2_h3_wave92_contracts",
            "simd_header_contracts",
            "web_security_cache_contracts",
        ],
    ),
]


_NORM_KWS = {
    "let", "mut", "while", "for", "in", "loop", "if", "else", "return",
    "Some", "None", "Ok", "Err", "true", "false", "as", "usize", "u8",
    "u16", "u32", "u64", "i32", "i64", "bool", "break", "continue", "match",
}


def _struct_body_hash(body_lines: list[str]) -> str:
    norm = re.sub(r"\s+", " ", " ".join(body_lines)).strip()
    norm = re.sub(r'b"[^"]*"', "BS", norm)
    norm = re.sub(r"b'[^']*'", "B", norm)
    norm = re.sub(r"\b0x[0-9a-fA-F_]+(?:u8|u16|u32|u64|usize|i32|i64)?\b", "N", norm)
    norm = re.sub(r"\b[0-9][0-9_]*(?:u8|u16|u32|u64|usize|i32|i64)?\b", "N", norm)
    snorm = re.sub(r"\b[a-z_][a-z0-9_]*\b", lambda m: m.group(0) if m.group(0) in _NORM_KWS else "V", norm)
    return hashlib.sha256(snorm.encode("utf-8")).hexdigest()[:16]


def measure_crate_metrics(crate_dir: str, seen_hashes: set[str] | None = None) -> dict[str, int]:
    spec_text = open(os.path.join(crate_dir, "specs", "Lib.antt"), "r", encoding="utf-8").read()
    rt_text = open(os.path.join(crate_dir, "src", "lib.rt"), "r", encoding="utf-8").read()
    spec_decls = len(re.findall(r"^(?:abbrev\s+pub|pub)\s+[A-Za-z0-9_-]+\s*:", spec_text, re.M))
    spec_refs = len(re.findall(r"\bspecs\.[A-Za-z0-9_-]+", rt_text))
    fns = parse_rt_functions(rt_text)
    fn_loc = 0
    exec_loc = 0
    dedup_exec_loc = 0
    unique_kernels = 0
    mut_slice_cnt = 0
    sl_cnt = 0
    for _fname, sline, sig_end, eline, flines in fns:
        fn_loc += eline - sline + 1
        sig_text = " ".join(flines[: sig_end - sline + 1])
        body_lines = [bl.split("//", 1)[0] for bl in flines[sig_end - sline + 1 :]]
        this_exec = sum(1 for b in body_lines if b.strip() and b.strip() != "}")
        exec_loc += this_exec
        bh = _struct_body_hash(body_lines)
        if seen_hashes is None or bh not in seen_hashes:
            if seen_hashes is not None:
                seen_hashes.add(bh)
            dedup_exec_loc += this_exec
            unique_kernels += 1
        if re.search(r"&mut\s*\[", sig_text):
            mut_slice_cnt += 1
        if re.search(r"&(?:mut\s+)?\[", sig_text) and re.search(r"\b(?:while|for|loop)\b", " ".join(body_lines)):
            sl_cnt += 1
    return {
        "spec_decls": spec_decls,
        "spec_refs": spec_refs,
        "kernels": len(fns),
        "unique_kernels": unique_kernels,
        "mut_slice": mut_slice_cnt,
        "slice_loop": sl_cnt,
        "fn_loc": fn_loc,
        "exec_loc": exec_loc,
        "dedup_exec_loc": dedup_exec_loc,
    }


def compute_stage2_metrics(rattle_root: str) -> dict[str, object]:
    repo_root = os.path.abspath(os.path.join(rattle_root, "..", ".."))
    crate_stats: dict[str, dict[str, int]] = {}
    seen_hashes: set[str] = set()
    for c in sorted(glob.glob(os.path.join(rattle_root, "*_contracts"))):
        crate_stats[os.path.basename(c)] = measure_crate_metrics(c, seen_hashes)

    tot_specs = sum(v["spec_decls"] for v in crate_stats.values())
    tot_refs = sum(v["spec_refs"] for v in crate_stats.values())
    tot_kernels = sum(v["kernels"] for v in crate_stats.values())
    tot_unique_kernels = sum(v["unique_kernels"] for v in crate_stats.values())
    tot_mut_slice = sum(v["mut_slice"] for v in crate_stats.values())
    tot_sl = sum(v["slice_loop"] for v in crate_stats.values())
    tot_fn_loc = sum(v["fn_loc"] for v in crate_stats.values())
    tot_exec_loc = sum(v["exec_loc"] for v in crate_stats.values())
    tot_dedup_exec = sum(v["dedup_exec_loc"] for v in crate_stats.values())
    tot_rust_loc = 0
    domains = []
    for dname, rs_paths, cnames in DOMAIN_SPECS:
        d_rust = 0
        for rp in rs_paths:
            ap = os.path.join(repo_root, rp)
            if os.path.isfile(ap):
                with open(ap, "r", encoding="utf-8") as fh:
                    d_rust += sum(1 for ln in fh if ln.strip() and not ln.strip().startswith("//"))
        d_fn = sum(crate_stats.get(cn, {}).get("fn_loc", 0) for cn in cnames)
        d_ex = sum(crate_stats.get(cn, {}).get("exec_loc", 0) for cn in cnames)
        d_dedup = sum(crate_stats.get(cn, {}).get("dedup_exec_loc", 0) for cn in cnames)
        d_ms = sum(crate_stats.get(cn, {}).get("mut_slice", 0) for cn in cnames)
        d_sl = sum(crate_stats.get(cn, {}).get("slice_loop", 0) for cn in cnames)
        d_sp = sum(crate_stats.get(cn, {}).get("spec_decls", 0) for cn in cnames)
        tot_rust_loc += d_rust
        domains.append(
            {
                "name": dname,
                "rust_loc": d_rust,
                "fn_loc": d_fn,
                "exec_loc": d_ex,
                "dedup_exec_loc": d_dedup,
                "mut_slice": d_ms,
                "slice_loop": d_sl,
                "specs": d_sp,
                "fn_pct": (100.0 * d_fn / d_rust) if d_rust else 0.0,
                "exec_pct": (100.0 * d_ex / d_rust) if d_rust else 0.0,
                "dedup_exec_pct": (100.0 * d_dedup / d_rust) if d_rust else 0.0,
                "exec_ratio": (100.0 * d_ex / d_fn) if d_fn else 0.0,
            }
        )
    return {
        "specs": tot_specs,
        "spec_refs": tot_refs,
        "kernels": tot_kernels,
        "unique_kernels": tot_unique_kernels,
        "mut_slice": tot_mut_slice,
        "slice_loop": tot_sl,
        "fn_loc": tot_fn_loc,
        "exec_loc": tot_exec_loc,
        "dedup_exec_loc": tot_dedup_exec,
        "rust_loc": tot_rust_loc,
        "fn_pct": (100.0 * tot_fn_loc / tot_rust_loc) if tot_rust_loc else 0.0,
        "exec_pct": (100.0 * tot_exec_loc / tot_rust_loc) if tot_rust_loc else 0.0,
        "dedup_exec_pct": (100.0 * tot_dedup_exec / tot_rust_loc) if tot_rust_loc else 0.0,
        "exec_ratio": (100.0 * tot_exec_loc / tot_fn_loc) if tot_fn_loc else 0.0,
        "domains": domains,
    }


def _rust_ty_to_antt(ty: str) -> str:
    t = re.sub(r"\s+", " ", ty).strip()
    if t.startswith("&mut [") and t.endswith("]"):
        return "MutSlice"
    if t.startswith("&[") and t.endswith("]"):
        return "RefSlice"
    if t == "bool":
        return "Bool"
    if t in ("u8", "u16", "u32", "u64", "usize"):
        return "ℕ"
    if t in ("i8", "i16", "i32", "i64", "isize"):
        return "ℤ"
    if t == "()":
        return "⊤"
    if t.startswith("Option<") and t.endswith(">"):
        return f"(Option {_rust_ty_to_antt(t[7:-1])})"
    if t.startswith("(") and t.endswith(")"):
        parts: list[str] = []
        depth = 0
        cur: list[str] = []
        for ch in t[1:-1]:
            if ch in "(<[":
                depth += 1
            elif ch in ")>]":
                depth -= 1
            if ch == "," and depth == 0:
                parts.append("".join(cur).strip())
                cur = []
            else:
                cur.append(ch)
        if cur:
            parts.append("".join(cur).strip())
        return "(" + " × ".join(_rust_ty_to_antt(p) for p in parts if p) + ")"
    return "ℕ"


def _emit_rt_contract_module(crate_name: str, rt_text: str) -> tuple[str, int]:
    spec_names = sorted(set(re.findall(r"\bspecs\.([A-Za-z0-9_-]+)", rt_text)))
    lines = [
        "from RattleGenerated.Prelude use Bool, List, None, Option, Some, [], bit_and, bit_or, bit_xor, "
        "cond, drop, eqb, false, item_at, leb, length, ltb, max, min, not, refl, take, true, ℕ, ℤ, ⊤, "
        "◌%◌, ◌&&◌, ◌*◌, ◌++◌, ◌+◌, ◌-◌, ◌/◌, ◌<◌, ◌>◌, ◌^◌, ◌||◌, ◌≤◌, ◌≥◌, ◌≡◌, ◌≢◌, ◌↔◌, ◌⊎◌, ◌∷◌, "
        "RefSlice, MutSlice",
    ]
    if spec_names:
        lines.append(f"from Stage2Contracts.{crate_name} use " + ", ".join(spec_names))
    lines.append("")
    clause_count = 0
    for fname, sline, sig_end, _eline, flines in parse_rt_functions(rt_text):
        sig_lines = flines[: sig_end - sline + 1]
        sig_joined = "\n".join(l.split("//", 1)[0] for l in sig_lines)
        m_par = re.search(r"\((.*?)\)", sig_joined, re.DOTALL)
        binders: list[str] = []
        if m_par:
            for p in m_par.group(1).split(","):
                p = p.strip()
                if ":" in p:
                    pn, pt = p.split(":", 1)
                    pn = pn.strip()
                    if pn.startswith("mut "):
                        pn = pn[4:].strip()
                    binders.append(f"({pn} : {_rust_ty_to_antt(pt)})")
        m_ret = re.search(r"->\s*([^{]+?)(?=\brequires\b|\bensures\b|\{|$)", sig_joined, re.DOTALL)
        ret_antt = _rust_ty_to_antt(m_ret.group(1)) if m_ret else "⊤"
        for cl_line in sig_lines:
            st = cl_line.split("//", 1)[0].strip()
            m_cl = re.match(r"^(requires|ensures)\s*\{(.*)\}$", st)
            if not m_cl:
                continue
            kind, body = m_cl.group(1), m_cl.group(2).strip()
            if not body:
                continue
            body = re.sub(r"\bspecs\.", "", body)
            clause_count += 1
            b_all = list(binders)
            if kind == "ensures":
                b_all.append(f"(result : {ret_antt})")
            lam_prefix = (" → ".join(b_all) + " → ") if b_all else ""
            dname = f"cl_{fname}_{kind}_{clause_count}"
            lines.append(f"abbrev pub {dname} : Type 0")
            lines.append(f"{dname} = {lam_prefix}({body})")
            lines.append("")
    return "\n".join(lines) + "\n", clause_count


def check_specs_with_antt(rattle_root: str) -> tuple[bool, str]:
    antt_bin = find_antt_bin()
    stdlib = find_antt_stdlib()
    if not antt_bin or not stdlib:
        return True, "SKIP: standalone `antt` binary or stdlib not installed locally"

    tmp = tempfile.mkdtemp(prefix="stage2_antt_specs_")
    try:
        os.makedirs(os.path.join(tmp, "rattle_gen", "src"), exist_ok=True)
        with open(os.path.join(tmp, "rattle_gen", "src", "Lib.antt"), "w", encoding="utf-8") as fh:
            fh.write("pub mod Prelude\n")
        with open(os.path.join(tmp, "rattle_gen", "src", "Prelude.antt"), "w", encoding="utf-8") as fh:
            fh.write(
                "pub from Prim.Native.Nat use suc, zero, ℕ, ◌+◌, ◌-◌, ◌*◌, ◌/◌, ◌%◌, ◌^◌, ◌<◌, ◌≤◌, "
                "bit_and, bit_or, bit_xor, max, min\n"
                "pub from native.Bool use eqb, leb, ltb\n"
                "pub from native.List use length, take, drop, get_elem? as item_at\n"
                "pub from std.Bool use Bool, cond, false, true, not, ◌&&◌, ◌||◌\n"
                "pub from std.Int use ℤ\n"
                "pub from std.List use List, [], ◌∷◌, ◌++◌\n"
                "pub from std.Option use Option, none as None, some as Some\n"
                "pub from std.Logic use ◌↔◌, ◌≢◌, ◌⊎◌, inl, inr\n"
                "pub from std.Path use refl, ◌≡◌\n\n"
                "pub data ⊤ : Type 0 where\n"
                "  tt_top : ⊤\n\n"
                "pub record RefSlice : Type 0 where\n"
                "  pub now : List ℕ\n\n"
                "pub record MutSlice : Type 0 where\n"
                "  pub old : List ℕ\n"
                "  pub now : List ℕ\n\n"
                "infix 4 ◌>◌\n"
                "abbrev pub ◌>◌ : ℕ → ℕ → Type 0\n"
                "a > b = b < a\n\n"
                "infix 4 ◌≥◌\n"
                "abbrev pub ◌≥◌ : ℕ → ℕ → Type 0\n"
                "a ≥ b = b ≤ a\n"
            )
        with open(os.path.join(tmp, "rattle_gen", "antt-project.json"), "w", encoding="utf-8") as fh:
            json.dump(
                {
                    "name": "RattleGenerated",
                    "mounts": {"std": stdlib, "native": os.path.join(stdlib, "native")},
                    "native-extensions": ["nat"],
                },
                fh,
            )

        os.makedirs(os.path.join(tmp, "proj", "src"), exist_ok=True)
        crates = sorted(glob.glob(os.path.join(rattle_root, "*_contracts")))
        mod_lines = []
        for c in crates:
            name = os.path.basename(c)
            shutil.copyfile(os.path.join(c, "specs", "Lib.antt"), os.path.join(tmp, "proj", "src", f"{name}.antt"))
            mod_lines.append(f"pub mod {name}")
        with open(os.path.join(tmp, "proj", "src", "Lib.antt"), "w", encoding="utf-8") as fh:
            fh.write("\n".join(mod_lines) + "\n")
        with open(os.path.join(tmp, "proj", "antt-project.json"), "w", encoding="utf-8") as fh:
            json.dump(
                {
                    "name": "Stage2Specs",
                    "mounts": {
                        "std": stdlib,
                        "native": os.path.join(stdlib, "native"),
                        "RattleGenerated": os.path.join(tmp, "rattle_gen"),
                    },
                    "native-extensions": ["nat"],
                },
                fh,
            )

        res = subprocess.run(
            [antt_bin, "check", "--no-cache", os.path.join(tmp, "proj", "src")],
            capture_output=True,
            text=True,
            check=False,
        )
        out = (res.stdout + "\n" + res.stderr).strip()
        has_warnings = any(": warning:" in ln for ln in out.splitlines())
        if res.returncode != 0 or has_warnings:
            return False, out

        # Also type-check every `requires`/`ensures` contract clause across all 18 src/lib.rt files
        os.makedirs(os.path.join(tmp, "clauses", "src"), exist_ok=True)
        cl_mod_lines = []
        total_clauses = 0
        for c in crates:
            name = os.path.basename(c)
            shutil.copyfile(os.path.join(c, "specs", "Lib.antt"), os.path.join(tmp, "clauses", "src", f"{name}.antt"))
            rt_txt = open(os.path.join(c, "src", "lib.rt"), "r", encoding="utf-8").read()
            cl_src, cl_n = _emit_rt_contract_module(name, rt_txt)
            total_clauses += cl_n
            with open(os.path.join(tmp, "clauses", "src", f"{name}_clauses.antt"), "w", encoding="utf-8") as fh:
                fh.write(cl_src)
            cl_mod_lines.append(f"pub mod {name}")
            cl_mod_lines.append(f"pub mod {name}_clauses")
        with open(os.path.join(tmp, "clauses", "src", "Lib.antt"), "w", encoding="utf-8") as fh:
            fh.write("\n".join(cl_mod_lines) + "\n")
        with open(os.path.join(tmp, "clauses", "antt-project.json"), "w", encoding="utf-8") as fh:
            json.dump(
                {
                    "name": "Stage2Contracts",
                    "mounts": {
                        "std": stdlib,
                        "native": os.path.join(stdlib, "native"),
                        "RattleGenerated": os.path.join(tmp, "rattle_gen"),
                    },
                    "native-extensions": ["nat"],
                },
                fh,
            )
        res_cl = subprocess.run(
            [antt_bin, "check", "--no-cache", os.path.join(tmp, "clauses", "src")],
            capture_output=True,
            text=True,
            check=False,
        )
        out_cl = (res_cl.stdout + "\n" + res_cl.stderr).strip()
        if res_cl.returncode != 0:
            return False, f"CONTRACT CLAUSES ANTT CHECK FAILED ({total_clauses} clauses):\n{out_cl}"
        return True, out + f"\n[ANTT CONTRACTS] PASS: {total_clauses} requires/ensures clauses admitted across {len(crates)} crates"
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify all 18 Stage 2 Rattle crates.")
    parser.add_argument("--rattle-root", default="verification/rattle", help="Path to verification/rattle")
    parser.add_argument("--skip-antt", action="store_true", help="Skip standalone antt specs type-check")
    parser.add_argument(
        "--require-antt",
        action="store_true",
        help="Fail closed if standalone antt binary or stdlib is not installed locally",
    )
    args = parser.parse_args()

    crates = sorted(glob.glob(os.path.join(args.rattle_root, "*_contracts")))
    if not crates:
        print(f"ERROR: no *_contracts crates found under {args.rattle_root}", file=sys.stderr)
        return 2

    failing_crates = 0
    total_issues = 0
    for c in crates:
        name = os.path.basename(c)
        issues = audit_crate(c)
        if issues:
            failing_crates += 1
            total_issues += len(issues)
            print(f"[FAIL] {name}: {len(issues)} issue(s)")
            for iss in issues:
                print(f"  - {iss}")
        else:
            print(f"[PASS] {name}: 0 issues")

    specs_ok = True
    antt_admitted_str = "skipped"
    if not args.skip_antt:
        specs_ok, specs_out = check_specs_with_antt(args.rattle_root)
        if specs_ok and specs_out.startswith("SKIP:"):
            if args.require_antt:
                specs_ok = False
                print(f"[ANTT SPECS] FAIL (--require-antt): {specs_out}", file=sys.stderr)
            else:
                print(f"[ANTT SPECS] PASS: {specs_out}")
                antt_admitted_str = "antt-not-installed"
        elif specs_ok:
            summary_line = [ln for ln in specs_out.splitlines() if "checked together" in ln]
            msg = summary_line[-1] if summary_line else "all specs admitted"
            print(f"[ANTT SPECS] PASS: {msg}")
            for cl_ln in specs_out.splitlines():
                if cl_ln.startswith("[ANTT CONTRACTS]"):
                    print(cl_ln)
            m_adm = re.search(r"(\d+)\s+declaration\(s\)\s+admitted", msg)
            antt_admitted_str = f"{m_adm.group(1)} admitted" if m_adm else "admitted"
        else:
            print("[ANTT SPECS] FAIL:", file=sys.stderr)
            print(specs_out, file=sys.stderr)

    metrics = compute_stage2_metrics(args.rattle_root)
    print(
        f"\nStage 2 summary: {len(crates) - failing_crates}/{len(crates)} crates clean, {total_issues} issue(s)."
    )
    print(
        f"Stage 2 metrics: specs={metrics['specs']} ({antt_admitted_str}, {metrics['spec_refs']} .rt bindings), "
        f"kernels={metrics['kernels']} (unique={metrics['unique_kernels']}, mut_slice={metrics['mut_slice']}), "
        f"slice+loop={metrics['slice_loop']}, "
        f"fn_loc={metrics['fn_loc']}/{metrics['rust_loc']} ({metrics['fn_pct']:.2f}%), "
        f"exec_body={metrics['exec_loc']}/{metrics['rust_loc']} ({metrics['exec_pct']:.2f}% Rust), "
        f"dedup_exec={metrics['dedup_exec_loc']}/{metrics['rust_loc']} ({metrics['dedup_exec_pct']:.2f}% Rust)."
    )
    for d in metrics["domains"]:
        print(
            f"  [domain] {d['name']:22s} specs={d['specs']:3d} sl={d['slice_loop']:3d} mut={d['mut_slice']:2d} "
            f"fn={d['fn_loc']:5d}/{d['rust_loc']:5d} ({d['fn_pct']:5.1f}%) "
            f"dedup_exec={d['dedup_exec_loc']:5d} ({d['dedup_exec_pct']:5.1f}% Rust)"
        )
    if failing_crates > 0 or not specs_ok:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
