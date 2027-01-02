#!/usr/bin/env python3
"""Compile Stage 2 Rattle AnTT specs (`specs/Lib.antt`) and `.rt` `requires`/`ensures`
contract clauses into active, panic-on-violation Rust assertions.

Preserves AnTT Nat semantics (saturating subtraction, total div/mod) and translates:
  - Pure & recursive `specs/Lib.antt` functions into `pub mod __rattle_specs`
  - All `requires` / `ensures` clauses: chained implications `→`, disjunction `⊎`,
    conjunction `×`, biconditional `↔`, negation `¬`/`not`, `&&`/`||`, `leb`/`ltb`/`eqb`,
    `cond`, `min`/`max`, `bit_and`/`bit_or`/`bit_xor`, `^`, `suc`, `length`, `item_at`/
    `get_elem?`, `take`/`drop`, `Option` destructuring, and bounded `ℕ` quantifiers.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple

SCALAR_INT_TYPES = {"u8", "u16", "u32", "u64", "usize", "i8", "i16", "i32", "i64", "isize"}
RUST_RESERVED_KWS = {"gen", "type", "match", "ref", "in", "mod", "fn", "let", "loop", "where", "async", "await", "try"}


def _rs_ident(name: str) -> str:
    return f"r#{name}" if name in RUST_RESERVED_KWS else name

ANTT_PRELUDE_RS = """
pub mod __antt_rt {
    #[inline]
    pub fn sub(a: i128, b: i128) -> i128 {
        if a > b { a - b } else { 0 }
    }
    #[inline]
    pub fn div(a: i128, b: i128) -> i128 {
        if b == 0 { 0 } else { a / b }
    }
    #[inline]
    pub fn rem(a: i128, b: i128) -> i128 {
        if b == 0 { a } else { a % b }
    }
    #[inline]
    pub fn pow(a: i128, b: i128) -> i128 {
        if b <= 0 { 1 } else if b >= 126 { i128::MAX } else { a.saturating_pow(b as u32) }
    }
    #[inline]
    pub fn item_at_i128(xs: &[i128], idx: i128) -> Option<i128> {
        if idx < 0 { None } else { xs.get(idx as usize).copied() }
    }
    #[inline]
    pub fn slice_to_i128<T: Copy + Into<i128>>(xs: &[T]) -> Vec<i128> {
        xs.iter().copied().map(Into::into).collect()
    }
    #[inline]
    pub fn usize_slice_to_i128(xs: &[usize]) -> Vec<i128> {
        xs.iter().map(|&x| x as i128).collect()
    }
    #[inline]
    pub fn take_i128(n: i128, xs: &[i128]) -> Vec<i128> {
        let k = if n <= 0 { 0 } else { (n as usize).min(xs.len()) };
        xs[..k].to_vec()
    }
    #[inline]
    pub fn drop_i128(n: i128, xs: &[i128]) -> Vec<i128> {
        let k = if n <= 0 { 0 } else { (n as usize).min(xs.len()) };
        xs[k..].to_vec()
    }
    #[inline]
    pub fn cons_i128(head: i128, tail: &[i128]) -> Vec<i128> {
        let mut out = Vec::with_capacity(1 + tail.len());
        out.push(head);
        out.extend_from_slice(tail);
        out
    }
    #[inline]
    pub fn reverse_i128(xs: &[i128]) -> Vec<i128> {
        let mut out = xs.to_vec();
        out.reverse();
        out
    }
}
"""

# ---------------------------------------------------------------------------
# Tokenizer & Recursive-Descent Parser for AnTT expressions
# ---------------------------------------------------------------------------

_TOK_RE = re.compile(
    r"""
    \s*(?:
        (?P<OP>↔|→|↦|⊎|×|&&|\|\||≡|≢|≤|≥|<|>|\+\+|::|∷|[+\-*/%^,=()\[\]:|])
      | (?P<NUM>\d[\d_]*)
      | (?P<IDENT>[A-Za-z_][A-Za-z0-9_?'.-]*)
    )
    """,
    re.VERBOSE,
)

BIN_PREC: Dict[str, Tuple[int, bool]] = {
    "↔": (1, False),
    "→": (2, True),
    "⊎": (3, False),
    "×": (4, False),
    "||": (5, False),
    "&&": (6, False),
    "≡": (7, False),
    "≢": (7, False),
    "≤": (7, False),
    "≥": (7, False),
    "<": (7, False),
    ">": (7, False),
    "++": (8, False),
    "∷": (8, True),
    "+": (9, False),
    "-": (9, False),
    "*": (10, False),
    "/": (10, False),
    "%": (10, False),
    "^": (11, True),
}

BUILTIN_ARITY: Dict[str, int] = {
    "not": 1,
    "suc": 1,
    "length": 1,
    "reverse": 1,
    "Some": 1,
    "eqb": 2,
    "leb": 2,
    "ltb": 2,
    "min": 2,
    "max": 2,
    "bit_and": 2,
    "bit_or": 2,
    "bit_xor": 2,
    "take": 2,
    "drop": 2,
    "item_at": 2,
    "get_elem?": 2,
    "cond": 3,
}


@dataclass
class SpecSig:
    name: str
    arg_types: List[str]
    ret_type: str


def _tokenize(src: str) -> Optional[List[Tuple[str, str]]]:
    tokens: List[Tuple[str, str]] = []
    pos = 0
    n = len(src)
    while pos < n:
        if src[pos].isspace():
            pos += 1
            continue
        if src[pos] == "¬":
            tokens.append(("OP", "¬"))
            pos += 1
            continue
        if src[pos] in ("ℕ", "ℤ", "⊤"):
            tokens.append(("IDENT", src[pos]))
            pos += 1
            continue
        m = _TOK_RE.match(src, pos)
        if not m:
            return None
        kind = m.lastgroup
        val = m.group(kind)
        if kind == "IDENT" and val in ("let", "in", "if", "then", "else", "elim"):
            tokens.append(("KW", val))
        else:
            tokens.append((kind, val))
        pos = m.end()
    return tokens


class _Parser:
    def __init__(self, tokens: List[Tuple[str, str]], arity_map: Dict[str, int]):
        self.toks = tokens
        self.pos = 0
        self.arity = arity_map

    def peek(self) -> Optional[Tuple[str, str]]:
        return self.toks[self.pos] if self.pos < len(self.toks) else None

    def pop(self) -> Tuple[str, str]:
        t = self.toks[self.pos]
        self.pos += 1
        return t

    def accept(self, kind: str, val: Optional[str] = None) -> bool:
        t = self.peek()
        if t and t[0] == kind and (val is None or t[1] == val):
            self.pos += 1
            return True
        return False

    def parse_expr(self, min_prec: int = 1):
        # Handle `elim scrut [ pat ↦ body | ... ]`
        if self.accept("KW", "elim"):
            scrut = self.parse_atom()
            if scrut is None or not self.accept("OP", "["):
                return None
            arms = []
            while True:
                pat_toks: List[str] = []
                while self.peek() is not None and self.peek() != ("OP", "↦"):
                    pat_toks.append(self.pop()[1])
                if not self.accept("OP", "↦"):
                    return None
                body = self.parse_expr(1)
                if body is None:
                    return None
                arms.append((" ".join(pat_toks).strip(), body))
                if not self.accept("OP", "|"):
                    break
            if not self.accept("OP", "]"):
                return None
            return ("elim", scrut, arms)

        # Handle `let name = e1 in e2`
        if self.accept("KW", "let"):
            nt = self.peek()
            if not nt or nt[0] != "IDENT":
                return None
            var = self.pop()[1]
            if not self.accept("OP", "="):
                return None
            val = self.parse_expr(1)
            if val is None or not self.accept("KW", "in"):
                return None
            body = self.parse_expr(1)
            if body is None:
                return None
            return ("let", var, val, body)

        # Handle `if c then t else e`
        if self.accept("KW", "if"):
            c = self.parse_expr(1)
            if c is None or not self.accept("KW", "then"):
                return None
            t = self.parse_expr(1)
            if t is None or not self.accept("KW", "else"):
                return None
            e = self.parse_expr(1)
            if e is None:
                return None
            return ("app", "cond", [c, t, e])

        # Handle `(v1 v2 ... : Type) → body` or `(v1 ... : Type) × body`
        qvars = self._match_quantifier()
        if qvars is not None:
            vars_list, qtype, sep, end_pos = qvars
            self.pos = end_pos
            body = self.parse_expr(1)
            if body is None:
                return None
            tag = "quant" if sep == "→" else "exists"
            res = body
            for v in reversed(vars_list):
                res = (tag, v, qtype, res)
            return res

        lhs = self.parse_unary()
        if lhs is None:
            return None

        while True:
            t = self.peek()
            if not t or t[0] != "OP" or t[1] not in BIN_PREC:
                break
            op = t[1]
            prec, right_assoc = BIN_PREC[op]
            if prec < min_prec:
                break
            self.pop()
            next_min = prec if right_assoc else prec + 1
            rhs = self.parse_expr(next_min)
            if rhs is None:
                return None
            lhs = ("bin", op, lhs, rhs)
        return lhs

    def _match_quantifier(self) -> Optional[Tuple[List[str], str, str, int]]:
        if self.pos >= len(self.toks) or self.toks[self.pos] != ("OP", "("):
            return None
        j = self.pos + 1
        vars_list: List[str] = []
        while j < len(self.toks) and self.toks[j][0] == "IDENT":
            vars_list.append(self.toks[j][1])
            j += 1
        if not vars_list or j + 3 >= len(self.toks):
            return None
        if (
            self.toks[j] == ("OP", ":")
            and self.toks[j + 1][0] == "IDENT"
            and self.toks[j + 2] == ("OP", ")")
            and self.toks[j + 3][0] == "OP"
            and self.toks[j + 3][1] in ("→", "×")
        ):
            return vars_list, self.toks[j + 1][1], self.toks[j + 3][1], j + 4
        return None

    def parse_unary(self):
        if self.accept("OP", "¬"):
            sub = self.parse_unary()
            return ("not", sub) if sub is not None else None
        return self.parse_app()

    def parse_app(self):
        head = self.parse_atom()
        if head is None:
            return None
        # Only greedily apply arguments if head is a known callable or `specs.*`
        if head[0] == "ident":
            name = head[1]
            clean = name[6:] if name.startswith("specs.") else name
            n_args = self.arity.get(clean)
            if n_args is not None and n_args > 0:
                args = []
                for _ in range(n_args):
                    a = self.parse_atom()
                    if a is None:
                        return None
                    args.append(a)
                return ("app", name, args)
        return head

    def parse_atom(self):
        t = self.peek()
        if t is None:
            return None
        kind, val = t
        if kind == "NUM":
            self.pop()
            return ("num", int(val.replace("_", "")))
        if kind == "IDENT":
            self.pop()
            if val in ("true", "false"):
                return ("bool", val == "true")
            if val == "None":
                return ("none",)
            return ("ident", val)
        if kind == "OP" and val == "(":
            self.pop()
            if self.accept("OP", ")"):
                return ("unit",)
            first = self.parse_expr(1)
            if first is None:
                return None
            if self.accept("OP", ","):
                elems = [first]
                while True:
                    e = self.parse_expr(1)
                    if e is None:
                        return None
                    elems.append(e)
                    if not self.accept("OP", ","):
                        break
                if not self.accept("OP", ")"):
                    return None
                return ("tuple", elems)
            if not self.accept("OP", ")"):
                return None
            return first
        if kind == "OP" and val == "[":
            self.pop()
            elems = []
            if not self.accept("OP", "]"):
                while True:
                    e = self.parse_expr(1)
                    if e is None:
                        return None
                    elems.append(e)
                    if not self.accept("OP", ","):
                        break
                if not self.accept("OP", "]"):
                    return None
            return ("list", elems)
        return None


def _parse_antt(expr: str, arity_map: Dict[str, int]):
    toks = _tokenize(expr)
    if not toks:
        return None
    p = _Parser(toks, arity_map)
    ast = p.parse_expr(1)
    if ast is None or p.pos != len(toks):
        return None
    return ast


# ---------------------------------------------------------------------------
# Type-aware Rust emitter for AnTT ASTs
# ---------------------------------------------------------------------------

def _rust_type_kind(ty: str) -> str:
    t = re.sub(r"\s+", " ", ty).strip()
    if t == "bool":
        return "bool"
    if t in SCALAR_INT_TYPES:
        return "nat"
    if t.startswith("&mut [") or t.startswith("&["):
        elem = t.split("[", 1)[1].rstrip("]").strip()
        return f"slice:{elem}"
    if t.startswith("Option<") and t.endswith(">"):
        inner = _rust_type_kind(t[7:-1])
        return f"opt:{inner}"
    if t.startswith("(") and t.endswith(")"):
        parts = _split_tuple_types(t[1:-1])
        return "tuple:" + ",".join(_rust_type_kind(p) for p in parts)
    return "other"


def _split_tuple_types(s: str) -> List[str]:
    parts: List[str] = []
    depth = 0
    buf: List[str] = []
    for ch in s:
        if ch in "(<[":
            depth += 1
        elif ch in ")>]":
            depth -= 1
        if ch == "," and depth == 0:
            parts.append("".join(buf).strip())
            buf = []
        else:
            buf.append(ch)
    tail = "".join(buf).strip()
    if tail:
        parts.append(tail)
    return parts


def _antt_ty_to_kind(ty: str) -> str:
    t = ty.strip()
    while t.startswith("(") and t.endswith(")"):
        t = t[1:-1].strip()
    if t in ("Bool", "Type 0"):
        return "bool"
    if t in ("ℕ", "ℤ"):
        return "nat"
    if t == "List ℕ":
        return "list_nat"
    if t.startswith("Option "):
        return "opt:" + _antt_ty_to_kind(t[7:])
    if "×" in t:
        return "tuple:" + ",".join(_antt_ty_to_kind(p) for p in t.split("×"))
    return "nat"


def _kind_to_rust_ty(kind: str, is_param: bool = False) -> str:
    if kind == "bool":
        return "bool"
    if kind == "nat":
        return "i128"
    if kind == "list_nat":
        return "&[i128]" if is_param else "Vec<i128>"
    if kind.startswith("opt:"):
        return f"Option<{_kind_to_rust_ty(kind[4:], False)}>"
    if kind.startswith("tuple:"):
        elems = kind[6:].split(",")
        return "(" + ", ".join(_kind_to_rust_ty(e, False) for e in elems) + ")"
    return "i128"


def _cast_to_i128_opt(val_expr: str, kind: str) -> str:
    if kind == "nat":
        return f"({val_expr} as i128)"
    if kind == "bool":
        return val_expr
    if kind.startswith("tuple:"):
        elems = kind[6:].split(",")
        parts = [_cast_to_i128_opt(f"__v.{idx}", ek) for idx, ek in enumerate(elems)]
        return f"({{ let __v = {val_expr}; ({', '.join(parts)}) }})"
    if kind.startswith("opt:"):
        inner = kind[4:]
        return f"{val_expr}.map(|__o| {_cast_to_i128_opt('__o', inner)})"
    return val_expr


class _Emitter:
    def __init__(
        self,
        env_types: Dict[str, str],
        spec_sigs: Dict[str, SpecSig],
        spec_prefix: str = "self::__rattle_specs::",
        res_var: str = "__rattle_res",
        ret_kind: str = "nat",
    ):
        self.env = dict(env_types)
        self.specs = spec_sigs
        self.spec_prefix = spec_prefix
        self.res_var = res_var
        self.ret_kind = ret_kind

    def emit(self, node) -> Optional[Tuple[str, str]]:
        tag = node[0]

        if tag == "num":
            return f"{node[1]}_i128", "nat"
        if tag == "bool":
            return ("true" if node[1] else "false"), "bool"
        if tag == "none":
            return "None", "opt:any"
        if tag == "unit":
            return "()", "unit"

        if tag == "list":
            items = []
            for e in node[1]:
                er = self.emit(e)
                if er is None:
                    return None
                items.append(er[0])
            return f"vec![{', '.join(items)}]", "list_nat"

        if tag == "tuple":
            rs_items = []
            kinds = []
            for e in node[1]:
                er = self.emit(e)
                if er is None:
                    return None
                rs_items.append(er[0])
                kinds.append(er[1])
            return "(" + ", ".join(rs_items) + ")", "tuple:" + ",".join(kinds)

        if tag == "ident":
            return self._emit_ident(node[1])

        if tag == "not":
            sub = self.emit(node[1])
            if sub is None or sub[1] != "bool":
                return None
            return f"(!({sub[0]}))", "bool"

        if tag == "let":
            _, var, val_node, body_node = node
            vr = self.emit(val_node)
            if vr is None:
                return None
            old = self.env.get(var)
            self.env[var] = vr[1]
            br = self.emit(body_node)
            if old is None:
                self.env.pop(var, None)
            else:
                self.env[var] = old
            if br is None:
                return None
            return f"({{ let {var} = {vr[0]}; {br[0]} }})", br[1]

        if tag == "elim":
            return self._emit_elim(node[1], node[2])

        if tag == "exists":
            return self._emit_exists(node)

        if tag == "quant":
            return self._emit_quant(node)

        if tag == "app":
            return self._emit_app(node[1], node[2])

        if tag == "bin":
            return self._emit_bin(node[1], node[2], node[3])

        return None

    def _emit_ident(self, name: str) -> Optional[Tuple[str, str]]:
        # Strip .now / .old / .new for slice references
        m_slice = re.fullmatch(r"([A-Za-z_][A-Za-z0-9_]*)\.(?:now|old|new)", name)
        if m_slice:
            base = m_slice.group(1)
            k = self.env.get(base)
            if k and (k.startswith("slice:") or k == "list_nat"):
                return base, k
            return None

        # Handle result.0, result.1, ...
        m_res_tup = re.fullmatch(r"result\.(\d+)", name)
        if m_res_tup:
            idx = int(m_res_tup.group(1))
            if not self.ret_kind.startswith("tuple:"):
                return None
            elems = self.ret_kind[6:].split(",")
            if idx >= len(elems):
                return None
            ek = elems[idx]
            if ek == "nat":
                return f"({self.res_var}.{idx} as i128)", "nat"
            if ek == "bool":
                return f"({self.res_var}.{idx})", "bool"
            return None

        if name == "result":
            if self.ret_kind == "nat":
                return f"({self.res_var} as i128)", "nat"
            if self.ret_kind == "bool":
                return f"({self.res_var})", "bool"
            if self.ret_kind.startswith("opt:") or self.ret_kind.startswith("tuple:"):
                return _cast_to_i128_opt(self.res_var, self.ret_kind), self.ret_kind
            return None

        # Zero-arg spec reference?
        clean = name[6:] if name.startswith("specs.") else name
        if clean in self.specs and len(self.specs[clean].arg_types) == 0:
            sig = self.specs[clean]
            return f"{self.spec_prefix}{clean}()", _antt_ty_to_kind(sig.ret_type)

        k = self.env.get(name)
        if k is None:
            return None
        rname = _rs_ident(name)
        if k == "nat":
            return f"({rname} as i128)", "nat"
        if k == "nat_i128":
            return rname, "nat"
        if k == "bool":
            return rname, "bool"
        if k == "list_nat" or k.startswith("slice:"):
            return rname, k
        return None

    def _as_i128_slice_expr(self, expr_rs: str, kind: str) -> Optional[str]:
        if kind == "list_nat":
            return f"&{expr_rs}" if not expr_rs.startswith("&") else expr_rs
        if kind.startswith("slice:"):
            elem = kind.split(":", 1)[1]
            if elem == "usize":
                return f"&crate::__antt_rt::usize_slice_to_i128({expr_rs})"
            if elem in ("u8", "u16", "u32", "u64", "i8", "i16", "i32", "i64"):
                return f"&crate::__antt_rt::slice_to_i128({expr_rs})"
        return None

    def _emit_app(self, name: str, args: List) -> Optional[Tuple[str, str]]:
        clean = name[6:] if name.startswith("specs.") else name

        if clean == "not" and len(args) == 1:
            a = self.emit(args[0])
            if a is None or a[1] != "bool":
                return None
            return f"(!({a[0]}))", "bool"

        if clean == "suc" and len(args) == 1:
            a = self.emit(args[0])
            if a is None or a[1] != "nat":
                return None
            return f"(({a[0]}) + 1_i128)", "nat"

        if clean == "length" and len(args) == 1:
            a = self.emit(args[0])
            if a is None or not (a[1].startswith("slice:") or a[1] == "list_nat"):
                return None
            return f"({a[0]}.len() as i128)", "nat"

        if clean == "reverse" and len(args) == 1:
            a = self.emit(args[0])
            if a is None:
                return None
            sl = self._as_i128_slice_expr(a[0], a[1])
            if sl is None:
                return None
            return f"crate::__antt_rt::reverse_i128({sl})", "list_nat"

        if clean == "Some" and len(args) == 1:
            a = self.emit(args[0])
            if a is None:
                return None
            return f"Some({a[0]})", f"opt:{a[1]}"

        if clean in ("eqb", "leb", "ltb") and len(args) == 2:
            a = self.emit(args[0])
            b = self.emit(args[1])
            if a is None or b is None:
                return None
            op = {"eqb": "==", "leb": "<=", "ltb": "<"}[clean]
            return f"(({a[0]}) {op} ({b[0]}))", "bool"

        if clean in ("min", "max") and len(args) == 2:
            a = self.emit(args[0])
            b = self.emit(args[1])
            if a is None or b is None:
                return None
            return f"({a[0]}).{clean}({b[0]})", "nat"

        if clean in ("bit_and", "bit_or", "bit_xor") and len(args) == 2:
            a = self.emit(args[0])
            b = self.emit(args[1])
            if a is None or b is None:
                return None
            op = {"bit_and": "&", "bit_or": "|", "bit_xor": "^"}[clean]
            return f"(({a[0]}) {op} ({b[0]}))", "nat"

        if clean in ("item_at", "get_elem?") and len(args) == 2:
            s = self.emit(args[0])
            idx = self.emit(args[1])
            if s is None or idx is None:
                return None
            if s[1] == "list_nat":
                return f"crate::__antt_rt::item_at_i128(&{s[0]}, {idx[0]})", "opt:nat"
            if s[1].startswith("slice:"):
                return (
                    f"({{ let __i = {idx[0]}; if __i < 0 {{ None }} "
                    f"else {{ {s[0]}.get(__i as usize).copied().map(|__v| __v as i128) }} }})"
                ), "opt:nat"
            return None

        if clean in ("take", "drop") and len(args) == 2:
            n_arg = self.emit(args[0])
            s_arg = self.emit(args[1])
            if n_arg is None or s_arg is None:
                return None
            sl = self._as_i128_slice_expr(s_arg[0], s_arg[1])
            if sl is None:
                return None
            return f"crate::__antt_rt::{clean}_i128({n_arg[0]}, {sl})", "list_nat"

        if clean == "cond" and len(args) == 3:
            c = self.emit(args[0])
            t = self.emit(args[1])
            e = self.emit(args[2])
            if c is None or t is None or e is None or c[1] != "bool":
                return None
            rk = t[1] if t[1] != "opt:any" else e[1]
            return f"(if {c[0]} {{ {t[0]} }} else {{ {e[0]} }})", rk

        if clean in self.specs:
            sig = self.specs[clean]
            if len(args) != len(sig.arg_types):
                return None
            rs_args = []
            for a_node, a_ty in zip(args, sig.arg_types):
                ar = self.emit(a_node)
                if ar is None:
                    return None
                ak = _antt_ty_to_kind(a_ty)
                if ak == "list_nat":
                    sl = self._as_i128_slice_expr(ar[0], ar[1])
                    if sl is None:
                        return None
                    rs_args.append(sl)
                else:
                    rs_args.append(ar[0])
            return f"{self.spec_prefix}{clean}({', '.join(rs_args)})", _antt_ty_to_kind(sig.ret_type)

        return None

    def _emit_bin(self, op: str, lhs_n, rhs_n) -> Optional[Tuple[str, str]]:
        if op == "→":
            l = self.emit(lhs_n)
            r = self.emit(rhs_n)
            if l is None or r is None or l[1] != "bool" or r[1] != "bool":
                return None
            return f"(!({l[0]}) || ({r[0]}))", "bool"

        if op == "↔":
            l = self.emit(lhs_n)
            r = self.emit(rhs_n)
            if l is None or r is None or l[1] != "bool" or r[1] != "bool":
                return None
            return f"(({l[0]}) == ({r[0]}))", "bool"

        if op in ("×", "&&"):
            l = self.emit(lhs_n)
            r = self.emit(rhs_n)
            if l is None or r is None or l[1] != "bool" or r[1] != "bool":
                return None
            return f"(({l[0]}) && ({r[0]}))", "bool"

        if op in ("⊎", "||"):
            l = self.emit(lhs_n)
            r = self.emit(rhs_n)
            if l is None or r is None or l[1] != "bool" or r[1] != "bool":
                return None
            return f"(({l[0]}) || ({r[0]}))", "bool"

        if op in ("≡", "≢", "≤", "≥", "<", ">"):
            l = self.emit(lhs_n)
            r = self.emit(rhs_n)
            if l is None or r is None:
                return None
            rs_op = {"≡": "==", "≢": "!=", "≤": "<=", "≥": ">=", "<": "<", ">": ">"}[op]
            l_rs, r_rs = l[0], r[0]
            if l[1] == "list_nat" or r[1] == "list_nat" or l[1].startswith("slice:") or r[1].startswith("slice:"):
                l_sl = self._as_i128_slice_expr(l_rs, l[1])
                r_sl = self._as_i128_slice_expr(r_rs, r[1])
                if l_sl and r_sl:
                    return f"(({l_sl}) {rs_op} ({r_sl}))", "bool"
                return None
            return f"(({l_rs}) {rs_op} ({r_rs}))", "bool"

        if op == "∷":
            l = self.emit(lhs_n)
            r = self.emit(rhs_n)
            if l is None or r is None:
                return None
            r_sl = self._as_i128_slice_expr(r[0], r[1])
            if r_sl is None:
                return None
            return f"crate::__antt_rt::cons_i128({l[0]}, {r_sl})", "list_nat"

        if op == "++":
            l = self.emit(lhs_n)
            r = self.emit(rhs_n)
            if l is None or r is None:
                return None
            l_sl = self._as_i128_slice_expr(l[0], l[1])
            r_sl = self._as_i128_slice_expr(r[0], r[1])
            if l_sl is None or r_sl is None:
                return None
            return f"[({l_sl}), ({r_sl})].concat()", "list_nat"

        if op in ("+", "-", "*", "/", "%", "^"):
            l = self.emit(lhs_n)
            r = self.emit(rhs_n)
            if l is None or r is None:
                return None
            if op == "-":
                return f"crate::__antt_rt::sub({l[0]}, {r[0]})", "nat"
            if op == "/":
                return f"crate::__antt_rt::div({l[0]}, {r[0]})", "nat"
            if op == "%":
                return f"crate::__antt_rt::rem({l[0]}, {r[0]})", "nat"
            if op == "^":
                return f"crate::__antt_rt::pow({l[0]}, {r[0]})", "nat"
            return f"(({l[0]}) {op} ({r[0]}))", "nat"

        return None

    def _emit_elim(self, scrut_node, arms: List[Tuple[str, object]]) -> Optional[Tuple[str, str]]:
        sc = self.emit(scrut_node)
        if sc is None:
            return None
        sc_rs, sc_kind = sc
        is_list = sc_kind == "list_nat" or sc_kind.startswith("slice:")
        if is_list:
            sl = self._as_i128_slice_expr(sc_rs, sc_kind)
            if sl is None:
                return None
            sc_rs = f"({sl})[..]"
            sc_rs = f"&{sc_rs}"
        arm_strs: List[str] = []
        res_kind: Optional[str] = None
        for pat_str, body_node in arms:
            saved = dict(self.env)
            if is_list:
                pat_rs, binds = _compile_list_pat(pat_str, sc_rs)
                for bv, bk in binds:
                    self.env[bv] = bk
            elif pat_str.startswith("Some "):
                vname = pat_str[5:].strip()
                pat_rs = f"Some({vname})"
                if vname != "_":
                    self.env[vname] = "nat_i128"
            elif pat_str in ("None", "_"):
                pat_rs = pat_str
            else:
                self.env = saved
                return None
            br = self.emit(body_node)
            self.env = saved
            if br is None:
                return None
            res_kind = br[1]
            arm_strs.append(f"{pat_rs} => {br[0]}")
        if res_kind is None:
            return None
        return f"match {sc_rs} {{ {', '.join(arm_strs)} }}", res_kind

    def _emit_exists(self, node) -> Optional[Tuple[str, str]]:
        # Collect consecutive `(v : T) × ...` existential binders
        binders: List[Tuple[str, str]] = []
        cur = node
        while cur[0] == "exists":
            binders.append((cur[1], cur[2]))
            cur = cur[3]

        # Flatten top-level `×` conjuncts
        conj: List = []

        def _flat(n):
            if n[0] == "bin" and n[1] == "×":
                _flat(n[2])
                _flat(n[3])
            else:
                conj.append(n)

        _flat(cur)

        # Build nested match / .any() over binders in order
        def _build(idx: int, rem: List) -> Optional[str]:
            if idx == len(binders):
                if not rem:
                    return "true"
                rs_parts = []
                for c in rem:
                    cr = self.emit(c)
                    if cr is None or cr[1] != "bool":
                        return None
                    rs_parts.append(f"({cr[0]})")
                return " && ".join(rs_parts)

            bv, _bt = binders[idx]
            # Check for `SCRUT ≡ Some bv`
            for ci, c in enumerate(rem):
                if (
                    c[0] == "bin"
                    and c[1] == "≡"
                    and c[3][0] == "app"
                    and c[3][1] == "Some"
                    and c[3][2][0] == ("ident", bv)
                ):
                    sc = self.emit(c[2])
                    if sc and sc[1].startswith("opt:"):
                        old = self.env.get(bv)
                        self.env[bv] = "nat_i128"
                        inner = _build(idx + 1, rem[:ci] + rem[ci + 1 :])
                        if old is None:
                            self.env.pop(bv, None)
                        else:
                            self.env[bv] = old
                        if inner is not None:
                            return f"match {sc[0]} {{ Some({_rs_ident(bv)}) => ({inner}), None => false }}"
            # Check for `bv + 1 < UPPER` or `bv < UPPER`
            for ci, c in enumerate(rem):
                if c[0] == "bin" and c[1] == "<":
                    hi_sub = 0
                    if c[2] == ("ident", bv):
                        hi_node = c[3]
                    elif (
                        c[2][0] == "bin"
                        and c[2][1] == "+"
                        and c[2][2] == ("ident", bv)
                        and c[2][3] == ("num", 1)
                    ):
                        hi_node = c[3]
                        hi_sub = 1
                    else:
                        continue
                    hr = self.emit(hi_node)
                    if hr and hr[1] == "nat":
                        hi_rs = f"crate::__antt_rt::sub({hr[0]}, 1_i128)" if hi_sub else hr[0]
                        old = self.env.get(bv)
                        self.env[bv] = "nat_i128"
                        inner = _build(idx + 1, rem[:ci] + rem[ci + 1 :])
                        if old is None:
                            self.env.pop(bv, None)
                        else:
                            self.env[bv] = old
                        if inner is not None:
                            return f"(0_i128..({hi_rs})).any(|{_rs_ident(bv)}| {inner})"
            return None

        rs = _build(0, conj)
        return (rs, "bool") if rs is not None else None

    def _emit_quant(self, node) -> Optional[Tuple[str, str]]:
        # Collect consecutive `(v : T) → ...` binders
        binders: List[Tuple[str, str]] = []
        cur = node
        while cur[0] == "quant":
            binders.append((cur[1], cur[2]))
            cur = cur[3]

        # Pattern 1a-multi: Chained Option destructuring:
        # `(a b : ℕ) → SCRUT1 ≡ Some a → SCRUT2 ≡ Some b → body`
        if (
            len(binders) == 2
            and cur[0] == "bin"
            and cur[1] == "→"
            and cur[2][0] == "bin"
            and cur[2][1] == "≡"
            and cur[2][3][0] == "app"
            and cur[2][3][1] == "Some"
            and cur[2][3][2][0] == ("ident", binders[0][0])
            and cur[3][0] == "bin"
            and cur[3][1] == "→"
            and cur[3][2][0] == "bin"
            and cur[3][2][1] == "≡"
            and cur[3][2][3][0] == "app"
            and cur[3][2][3][1] == "Some"
            and cur[3][2][3][2][0] == ("ident", binders[1][0])
        ):
            qa, qb = binders[0][0], binders[1][0]
            s1 = self.emit(cur[2][2])
            s2 = self.emit(cur[3][2][2])
            if s1 and s2 and s1[1].startswith("opt:") and s2[1].startswith("opt:"):
                old_a, old_b = self.env.get(qa), self.env.get(qb)
                self.env[qa] = "nat_i128"
                self.env[qb] = "nat_i128"
                br = self.emit(cur[3][3])
                if old_a is None:
                    self.env.pop(qa, None)
                else:
                    self.env[qa] = old_a
                if old_b is None:
                    self.env.pop(qb, None)
                else:
                    self.env[qb] = old_b
                if br and br[1] == "bool":
                    return (
                        f"match ({s1[0]}, {s2[0]}) {{ "
                        f"(Some({_rs_ident(qa)}), Some({_rs_ident(qb)})) => ({br[0]}), _ => true }}"
                    ), "bool"

        # Pattern 1a: Generalized Option destructuring:
        # `(a ... : T) → [optional_guard →] SCRUT ≡ Some pat → body`
        guard_node = None
        opt_cur = cur
        if (
            opt_cur[0] == "bin"
            and opt_cur[1] == "→"
            and not (
                opt_cur[2][0] == "bin"
                and opt_cur[2][1] == "≡"
                and opt_cur[2][3][0] == "app"
                and opt_cur[2][3][1] == "Some"
            )
            and opt_cur[3][0] == "bin"
            and opt_cur[3][1] == "→"
            and opt_cur[3][2][0] == "bin"
            and opt_cur[3][2][1] == "≡"
            and opt_cur[3][2][3][0] == "app"
            and opt_cur[3][2][3][1] == "Some"
        ):
            guard_node = opt_cur[2]
            opt_cur = opt_cur[3]

        if (
            opt_cur[0] == "bin"
            and opt_cur[1] == "→"
            and opt_cur[2][0] == "bin"
            and opt_cur[2][1] == "≡"
            and opt_cur[2][3][0] == "app"
            and opt_cur[2][3][1] == "Some"
        ):
            scrut_node = opt_cur[2][2]
            pat_node = opt_cur[2][3][2][0]
            body_node = opt_cur[3]
            pat_names = _extract_pat_vars(pat_node)
            if pat_names is not None:
                is_result = scrut_node == ("ident", "result")
                if is_result:
                    if not self.ret_kind.startswith("opt:"):
                        return None
                    scrut_rs = self.res_var
                    inner_kind = self.ret_kind[4:]
                else:
                    sc = self.emit(scrut_node)
                    if sc is None or not sc[1].startswith("opt:"):
                        return None
                    scrut_rs = sc[0]
                    inner_kind = sc[1][4:]
                saved = {v: self.env.get(v) for v, _ in binders}
                inner_kinds = inner_kind[6:].split(",") if inner_kind.startswith("tuple:") else [inner_kind]
                if len(pat_names) == len(inner_kinds):
                    for pv, pk in zip(pat_names, inner_kinds):
                        self.env[pv] = "bool" if pk == "bool" else ("nat_i128" if not is_result else "nat")
                else:
                    for v, vt in binders:
                        self.env[v] = "bool" if vt == "Bool" else ("nat_i128" if not is_result else "nat")
                body_rs = self.emit(body_node)
                for v, old in saved.items():
                    if old is None:
                        self.env.pop(v, None)
                    else:
                        self.env[v] = old
                if body_rs is not None and body_rs[1] == "bool":
                    pat_rs = _render_pat(pat_node)
                    match_rs = f"match {scrut_rs} {{ Some({pat_rs}) => ({body_rs[0]}), None => true }}"
                    if guard_node is not None:
                        gr = self.emit(guard_node)
                        if gr is None or gr[1] != "bool":
                            return None
                        return f"(!({gr[0]}) || ({match_rs}))", "bool"
                    return match_rs, "bool"

        # Pattern 1b: Tuple destructuring: `(a b ... : _) → result ≡ (a, b, ...) → body`
        if (
            cur[0] == "bin"
            and cur[1] == "→"
            and cur[2][0] == "bin"
            and cur[2][1] == "≡"
            and cur[2][2] == ("ident", "result")
            and cur[2][3][0] == "tuple"
        ):
            if not self.ret_kind.startswith("tuple:"):
                return None
            pat_node = cur[2][3]
            body_node = cur[3]
            pat_names = _extract_pat_vars(pat_node)
            inner_kinds = self.ret_kind[6:].split(",")
            if pat_names is None or len(pat_names) != len(inner_kinds):
                return None
            saved = {v: self.env.get(v) for v, _ in binders}
            for pv, pk in zip(pat_names, inner_kinds):
                self.env[pv] = "bool" if pk == "bool" else "nat"
            body_rs = self.emit(body_node)
            for v, old in saved.items():
                if old is None:
                    self.env.pop(v, None)
                else:
                    self.env[v] = old
            if body_rs is None or body_rs[1] != "bool":
                return None
            pat_rs = _render_pat(pat_node)
            return f"({{ let {pat_rs} = {self.res_var}; ({body_rs[0]}) }})", "bool"

        # Pattern 2a: Two-variable bounded quantifier: `(i j : ℕ) → i < j → j < UPPER → body`
        if (
            len(binders) == 2
            and binders[0][1] == "ℕ"
            and binders[1][1] == "ℕ"
            and cur[0] == "bin"
            and cur[1] == "→"
            and cur[2][0] == "bin"
            and cur[2][1] == "<"
            and cur[2][2] == ("ident", binders[0][0])
            and cur[2][3] == ("ident", binders[1][0])
            and cur[3][0] == "bin"
            and cur[3][1] == "→"
            and cur[3][2][0] == "bin"
            and cur[3][2][1] == "<"
            and cur[3][2][2] == ("ident", binders[1][0])
        ):
            qi, qj = binders[0][0], binders[1][0]
            hr = self.emit(cur[3][2][3])
            if hr and hr[1] == "nat":
                old_i, old_j = self.env.get(qi), self.env.get(qj)
                self.env[qi] = "nat_i128"
                self.env[qj] = "nat_i128"
                br = self.emit(cur[3][3])
                if old_i is None:
                    self.env.pop(qi, None)
                else:
                    self.env[qi] = old_i
                if old_j is None:
                    self.env.pop(qj, None)
                else:
                    self.env[qj] = old_j
                if br and br[1] == "bool":
                    return f"(0_i128..({hr[0]})).all(|{qj}| (0_i128..{qj}).all(|{qi}| {br[0]}))", "bool"

        # Pattern 2b: Bounded universal quantifier over ℕ:
        # `(j : ℕ) → j < UPPER → body` or `(j : ℕ) → LOWER ≤ j → j < UPPER → body`
        if len(binders) == 1 and binders[0][1] == "ℕ":
            qv = binders[0][0]
            lo_rs = "0_i128"
            hi_rs: Optional[str] = None
            body_node = None

            # Case 2a: `j < UPPER → body` or `j + 1 < UPPER → body`
            if cur[0] == "bin" and cur[1] == "→":
                prem = cur[2]
                rest = cur[3]
                if prem[0] == "bin" and prem[1] == "<" and prem[2] == ("ident", qv):
                    hr = self.emit(prem[3])
                    if hr and hr[1] == "nat":
                        hi_rs = hr[0]
                        body_node = rest
                elif (
                    prem[0] == "bin"
                    and prem[1] == "<"
                    and prem[2][0] == "bin"
                    and prem[2][1] == "+"
                    and prem[2][2] == ("ident", qv)
                    and prem[2][3] == ("num", 1)
                ):
                    hr = self.emit(prem[3])
                    if hr and hr[1] == "nat":
                        hi_rs = f"crate::__antt_rt::sub({hr[0]}, 1_i128)"
                        body_node = rest
                # Case 2b: `LOWER ≤ j → j < UPPER → body`
                elif (
                    prem[0] == "bin"
                    and prem[1] == "≤"
                    and prem[3] == ("ident", qv)
                    and rest[0] == "bin"
                    and rest[1] == "→"
                    and rest[2][0] == "bin"
                    and rest[2][1] == "<"
                    and rest[2][2] == ("ident", qv)
                ):
                    lr = self.emit(prem[2])
                    hr = self.emit(rest[2][3])
                    if lr and hr and lr[1] == "nat" and hr[1] == "nat":
                        lo_rs = lr[0]
                        hi_rs = hr[0]
                        body_node = rest[3]
                # Case 2c: `(LOWER ≤ j) × (j < UPPER) → body`
                elif prem[0] == "bin" and prem[1] == "×":
                    p1, p2 = prem[2], prem[3]
                    if (
                        p1[0] == "bin" and p1[1] == "≤" and p1[3] == ("ident", qv)
                        and p2[0] == "bin" and p2[1] == "<" and p2[2] == ("ident", qv)
                    ):
                        lr = self.emit(p1[2])
                        hr = self.emit(p2[3])
                        if lr and hr and lr[1] == "nat" and hr[1] == "nat":
                            lo_rs = lr[0]
                            hi_rs = hr[0]
                            body_node = rest

            if hi_rs is not None and body_node is not None:
                old = self.env.get(qv)
                self.env[qv] = "nat_i128"
                br = self.emit(body_node)
                if old is None:
                    self.env.pop(qv, None)
                else:
                    self.env[qv] = old
                if br and br[1] == "bool":
                    return f"(({lo_rs})..({hi_rs})).all(|{qv}| {br[0]})", "bool"

        return None


def _extract_pat_vars(node) -> Optional[List[str]]:
    if node[0] == "ident":
        return [node[1]]
    if node[0] == "tuple":
        out: List[str] = []
        for e in node[1]:
            if e[0] != "ident":
                return None
            out.append(e[1])
        return out
    return None


def _render_pat(node) -> str:
    if node[0] == "ident":
        return _rs_ident(node[1])
    if node[0] == "tuple":
        return "(" + ", ".join(_render_pat(e) for e in node[1]) + ")"
    return "_"


# ---------------------------------------------------------------------------
# Compile `specs/Lib.antt` -> Rust `pub mod __rattle_specs`
# ---------------------------------------------------------------------------

def _split_lhs_patterns(lhs: str) -> List[str]:
    """Split function LHS arguments respecting `(...)` and `[...]` nesting."""
    parts: List[str] = []
    depth = 0
    buf: List[str] = []
    for ch in lhs.strip():
        if ch in "([":
            depth += 1
            buf.append(ch)
        elif ch in ")]":
            depth -= 1
            buf.append(ch)
        elif ch.isspace() and depth == 0:
            if buf:
                parts.append("".join(buf))
                buf = []
        else:
            buf.append(ch)
    if buf:
        parts.append("".join(buf))
    return parts


def _compile_list_pat(pat: str, target_expr: str) -> Tuple[str, List[Tuple[str, str]]]:
    """Compile an AnTT list pattern (`[]`, `[a]`, `(a ∷ b ∷ rest)`, `xs`, `_`) into a Rust slice pattern."""
    p = pat.strip()
    while p.startswith("(") and p.endswith(")"):
        p = p[1:-1].strip()
    if p == "[]":
        return "&[]", []
    if p.startswith("[") and p.endswith("]"):
        inner = p[1:-1].strip()
        if not inner:
            return "&[]", []
        elems = [e.strip() for e in inner.split(",")]
        binds: List[Tuple[str, str]] = []
        rs_elems = []
        for e in elems:
            if e == "_":
                rs_elems.append("_")
            else:
                rs_elems.append(e)
                binds.append((e, "nat_i128"))
        return "&[" + ", ".join(rs_elems) + "]", binds
    if "∷" in p:
        parts = [x.strip() for x in p.split("∷")]
        heads = parts[:-1]
        tail = parts[-1]
        binds = []
        rs_parts = []
        for h in heads:
            if h == "_":
                rs_parts.append("_")
            else:
                rs_parts.append(h)
                binds.append((h, "nat_i128"))
        if tail == "_":
            rs_parts.append("..")
        else:
            rs_parts.append(f"ref {tail} @ ..")
            binds.append((tail, "list_nat"))
        return "&[" + ", ".join(rs_parts) + "]", binds
    if p == "_":
        return "_", []
    return p, [(p, "list_nat")]


def compile_specs_antt(specs_text: str) -> Tuple[str, Dict[str, SpecSig]]:
    """Parse `specs/Lib.antt` and emit Rust `pub mod __rattle_specs { ... }`."""
    lines = specs_text.splitlines()
    # Pass 1: collect signatures and raw equations
    sig_order: List[str] = []
    sigs: Dict[str, SpecSig] = {}
    raw_eqs: Dict[str, List[Tuple[str, str]]] = {}

    i = 0
    n = len(lines)
    while i < n:
        ln = lines[i]
        m = re.match(r"^(?:abbrev\s+pub|pub)\s+([A-Za-z0-9_]+)\s*:\s*(.+)$", ln)
        if m:
            name = m.group(1)
            ty_str = m.group(2).strip()
            parts = [p.strip() for p in ty_str.split("→")]
            sigs[name] = SpecSig(name=name, arg_types=parts[:-1], ret_type=parts[-1])
            sig_order.append(name)
            raw_eqs[name] = []
            i += 1
            continue
        # Match equation line starting at column 0
        m_eq = re.match(r"^([A-Za-z0-9_]+)\b(.*?)=(.*)$", ln)
        if m_eq and m_eq.group(1) in sigs:
            name = m_eq.group(1)
            lhs = m_eq.group(2).strip()
            rhs_parts = [m_eq.group(3).strip()]
            j = i + 1
            while j < n and (lines[j].startswith("  ") or lines[j].startswith("\t")):
                stripped = lines[j].split("--", 1)[0].strip()
                if stripped:
                    rhs_parts.append(stripped)
                j += 1
            raw_eqs[name].append((lhs, " ".join(p for p in rhs_parts if p)))
            i = j
            continue
        i += 1

    arity_map = dict(BUILTIN_ARITY)
    for name, sig in sigs.items():
        arity_map[name] = len(sig.arg_types)

    compiled_sigs: Dict[str, SpecSig] = {}
    fn_blocks: List[str] = []

    for name in sig_order:
        sig = sigs[name]
        eqs = raw_eqs.get(name, [])
        if not eqs:
            continue
        ret_kind = _antt_ty_to_kind(sig.ret_type)
        ret_rs = _kind_to_rust_ty(ret_kind, False)
        arg_kinds = [_antt_ty_to_kind(t) for t in sig.arg_types]

        if len(eqs) == 1:
            lhs, rhs = eqs[0]
            pats = _split_lhs_patterns(lhs)
            if len(pats) != len(arg_kinds):
                continue
            # Check if simple identifier / wildcard params
            if all(re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", p) for p in pats):
                params_rs = []
                env: Dict[str, str] = {}
                for idx, (p, ak) in enumerate(zip(pats, arg_kinds)):
                    pname = f"__p{idx}" if p == "_" else p
                    params_rs.append(f"{pname}: {_kind_to_rust_ty(ak, True)}")
                    if p != "_":
                        env[p] = "nat_i128" if ak == "nat" else ak
                ast = _parse_antt(rhs, arity_map)
                if ast is None:
                    continue
                em = _Emitter(env, sigs, spec_prefix="self::", ret_kind=ret_kind)
                body_res = em.emit(ast)
                if body_res is None:
                    continue
                fn_blocks.append(
                    f"    pub fn {name}({', '.join(params_rs)}) -> {ret_rs} {{\n"
                    f"        {body_res[0]}\n"
                    f"    }}"
                )
                compiled_sigs[name] = sig
                continue

        # Multi-equation or pattern-matching function
        params_rs = [f"__a{idx}: {_kind_to_rust_ty(ak, True)}" for idx, ak in enumerate(arg_kinds)]
        arms_rs: List[str] = []
        all_ok = True
        for lhs, rhs in eqs:
            pats = _split_lhs_patterns(lhs)
            if len(pats) != len(arg_kinds):
                all_ok = False
                break
            pat_rs_list: List[str] = []
            env = {}
            for idx, (p, ak) in enumerate(zip(pats, arg_kinds)):
                if ak == "list_nat":
                    prs, binds = _compile_list_pat(p, f"__a{idx}")
                    pat_rs_list.append(prs)
                    for bv, bk in binds:
                        env[bv] = bk
                elif p == "_":
                    pat_rs_list.append("_")
                elif p.isdigit():
                    pat_rs_list.append(f"{p}_i128")
                elif p in ("true", "false"):
                    pat_rs_list.append(p)
                elif re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", p):
                    pat_rs_list.append(p)
                    env[p] = "nat_i128" if ak == "nat" else ak
                else:
                    all_ok = False
                    break
            if not all_ok:
                break
            ast = _parse_antt(rhs, arity_map)
            if ast is None:
                all_ok = False
                break
            em = _Emitter(env, sigs, spec_prefix="self::", ret_kind=ret_kind)
            body_res = em.emit(ast)
            if body_res is None:
                all_ok = False
                break
            match_pat = pat_rs_list[0] if len(pat_rs_list) == 1 else "(" + ", ".join(pat_rs_list) + ")"
            arms_rs.append(f"            {match_pat} => {body_res[0]},")

        if all_ok and arms_rs:
            scrut = "__a0" if len(arg_kinds) == 1 else "(" + ", ".join(f"__a{i}" for i in range(len(arg_kinds))) + ")"
            fn_blocks.append(
                f"    pub fn {name}({', '.join(params_rs)}) -> {ret_rs} {{\n"
                f"        match {scrut} {{\n"
                + "\n".join(arms_rs)
                + "\n        }\n    }"
            )
            compiled_sigs[name] = sig

    mod_rs = "pub mod __rattle_specs {\n" + "\n".join(fn_blocks) + "\n}\n"
    return mod_rs, compiled_sigs


def translate_clause_to_rust(
    clause: str,
    param_types: Dict[str, str],
    ret_type: str,
    spec_sigs: Dict[str, SpecSig],
    res_var: str = "__rattle_res",
    spec_prefix: str = "self::__rattle_specs::",
) -> Optional[str]:
    """Translate a single AnTT `requires`/`ensures` clause to a Rust boolean expression."""
    arity_map = dict(BUILTIN_ARITY)
    for name, sig in spec_sigs.items():
        arity_map[name] = len(sig.arg_types)
    for pname in param_types:
        arity_map.pop(pname, None)

    ast = _parse_antt(clause.strip(), arity_map)
    if ast is None:
        return None
    env = {pname: _rust_type_kind(pty) for pname, pty in param_types.items()}
    ret_kind = _rust_type_kind(ret_type)
    em = _Emitter(env, spec_sigs, spec_prefix=spec_prefix, res_var=res_var, ret_kind=ret_kind)
    res = em.emit(ast)
    if res is None or res[1] != "bool":
        return None
    return res[0]
