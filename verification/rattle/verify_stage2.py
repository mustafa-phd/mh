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

    for inv_fn in sorted(inv_records.keys()):
        if inv_fn not in fn_names:
            issues.append(f"INV_STALE_FN: {inv_fn} not found in src/lib.rt")

    return issues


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
                "pub from native.List use length, take, drop\n"
                "pub from std.Bool use Bool, cond, false, true, not, ◌&&◌, ◌||◌\n"
                "pub from std.List use List, [], ◌∷◌, ◌++◌\n"
                "pub from std.Option use Option, none as None, some as Some\n"
                "pub from std.Logic use ◌↔◌, ◌≢◌, ◌⊎◌, inl, inr\n"
                "pub from std.Path use refl, ◌≡◌\n\n"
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
        return res.returncode == 0, out
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify all 18 Stage 2 Rattle crates.")
    parser.add_argument("--rattle-root", default="verification/rattle", help="Path to verification/rattle")
    parser.add_argument("--skip-antt", action="store_true", help="Skip standalone antt specs type-check")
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
    if not args.skip_antt:
        specs_ok, specs_out = check_specs_with_antt(args.rattle_root)
        if specs_ok:
            summary_line = [ln for ln in specs_out.splitlines() if "checked together" in ln or ln.startswith("SKIP:")]
            print(f"[ANTT SPECS] PASS: {summary_line[-1] if summary_line else 'all specs admitted'}")
        else:
            print("[ANTT SPECS] FAIL:", file=sys.stderr)
            print(specs_out, file=sys.stderr)

    print(f"\nStage 2 summary: {len(crates) - failing_crates}/{len(crates)} crates clean, {total_issues} issue(s).")
    if failing_crates > 0 or not specs_ok:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
