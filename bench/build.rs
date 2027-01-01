//! Build script that directly translates every staged Rattle model under
//! `verification/rattle/*/src/lib.rt` into callable Rust modules in
//! `$OUT_DIR/rattle_models.rs` by stripping Rattle-only verification clauses
//! (`#![targets(...)]`, `#[total]`, `ghost { ... };`, `requires ... { ... }`,
//! `ensures ... { ... }`). This eliminates hand-copied drift between the
//! verified `.rt` sources and `bench/tests/rattle_differential.rs`.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};

fn is_ident_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn skip_ws(bytes: &[u8], mut i: usize) -> usize {
    while i < bytes.len() && bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    i
}

fn skip_balanced_braces(bytes: &[u8], start: usize) -> usize {
    let mut i = start;
    if i >= bytes.len() || bytes[i] != b'{' {
        return i;
    }
    let mut depth = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'{' => {
                depth += 1;
                i += 1;
            }
            b'}' => {
                depth -= 1;
                i += 1;
                if depth == 0 {
                    return i;
                }
            }
            b'/' if i + 1 < bytes.len() && bytes[i + 1] == b'/' => {
                i += 2;
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
            }
            _ => i += 1,
        }
    }
    i
}

fn starts_with_kw(bytes: &[u8], i: usize, kw: &[u8]) -> bool {
    if i + kw.len() > bytes.len() || &bytes[i..i + kw.len()] != kw {
        return false;
    }
    let prev_ok = i == 0 || !is_ident_char(bytes[i - 1]);
    let next_ok = i + kw.len() == bytes.len() || !is_ident_char(bytes[i + kw.len()]);
    prev_ok && next_ok
}

fn parse_fn_param_names(sig: &str) -> Vec<String> {
    let mut names = Vec::new();
    let Some(open) = sig.find('(') else {
        return names;
    };
    let Some(close) = sig.rfind(')') else {
        return names;
    };
    if close <= open + 1 {
        return names;
    }
    for part in sig[open + 1..close].split(',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        if let Some(colon) = part.find(':') {
            let lhs = part[..colon].trim();
            let ident = lhs.trim_start_matches("mut ").trim();
            if !ident.is_empty() && ident.bytes().all(is_ident_char) {
                names.push(ident.to_string());
            }
        }
    }
    names
}

fn strip_rattle_contracts(src: &str) -> String {
    let bytes = src.as_bytes();
    let mut out = String::with_capacity(src.len());
    let mut i = 0usize;
    let mut pending_params: Option<Vec<String>> = None;
    let mut brace_depth = 0usize;
    while i < bytes.len() {
        // Preserve line comments verbatim so doc-comments stay valid and keywords inside comments are untouched.
        if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            let start = i;
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            if i < bytes.len() {
                i += 1;
            }
            out.push_str(&src[start..i]);
            continue;
        }

        // Strip `#![targets(...)]` and `#[total]`.
        if bytes[i] == b'#' {
            if src[i..].starts_with("#![targets(") {
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
                if i < bytes.len() {
                    i += 1;
                }
                continue;
            }
            if src[i..].starts_with("#[total]") {
                i += "#[total]".len();
                while i < bytes.len() && (bytes[i] == b' ' || bytes[i] == b'\t' || bytes[i] == b'\r' || bytes[i] == b'\n') {
                    i += 1;
                }
                continue;
            }
        }

        // Strip `ghost { ... };`.
        if starts_with_kw(bytes, i, b"ghost") {
            let j = skip_ws(bytes, i + b"ghost".len());
            if j < bytes.len() && bytes[j] == b'{' {
                let mut end = skip_balanced_braces(bytes, j);
                end = skip_ws(bytes, end);
                if end < bytes.len() && bytes[end] == b';' {
                    end += 1;
                }
                while end < bytes.len() && (bytes[end] == b' ' || bytes[end] == b'\t' || bytes[end] == b'\r' || bytes[end] == b'\n') {
                    end += 1;
                }
                i = end;
                continue;
            }
        }

        // Capture top-level `fn ...(...)` parameter names so contract-only parameters are bound cleanly.
        if brace_depth == 0 && starts_with_kw(bytes, i, b"fn") {
            let mut j = i + 2;
            while j < bytes.len() && bytes[j] != b'(' && bytes[j] != b'{' {
                j += 1;
            }
            if j < bytes.len() && bytes[j] == b'(' {
                let mut pdepth = 0usize;
                let mut k = j;
                while k < bytes.len() {
                    match bytes[k] {
                        b'(' => pdepth += 1,
                        b')' => {
                            pdepth -= 1;
                            if pdepth == 0 {
                                pending_params = Some(parse_fn_param_names(&src[j..=k]));
                                break;
                            }
                        }
                        _ => {}
                    }
                    k += 1;
                }
            }
        }

        // Strip `requires [label] { ... }` and `ensures [label] { ... }`.
        let kw_len = if starts_with_kw(bytes, i, b"requires") {
            Some(b"requires".len())
        } else if starts_with_kw(bytes, i, b"ensures") {
            Some(b"ensures".len())
        } else {
            None
        };
        if let Some(klen) = kw_len {
            let mut j = skip_ws(bytes, i + klen);
            // Optional clause label identifier before `{`.
            if j < bytes.len() && (bytes[j].is_ascii_alphabetic() || bytes[j] == b'_') {
                while j < bytes.len() && is_ident_char(bytes[j]) {
                    j += 1;
                }
                j = skip_ws(bytes, j);
            }
            if j < bytes.len() && bytes[j] == b'{' {
                let mut end = skip_balanced_braces(bytes, j);
                while end < bytes.len() && (bytes[end] == b' ' || bytes[end] == b'\t' || bytes[end] == b'\r' || bytes[end] == b'\n') {
                    end += 1;
                }
                i = end;
                continue;
            }
        }

        if bytes[i] == b'{' {
            out.push('{');
            if brace_depth == 0
                && let Some(params) = pending_params.take()
                && !params.is_empty()
            {
                out.push_str("\n    let _ = (");
                for (idx, p) in params.iter().enumerate() {
                    if idx > 0 {
                        out.push_str(", ");
                    }
                    out.push_str(p);
                }
                out.push_str(",);");
            }
            brace_depth += 1;
            i += 1;
            continue;
        }
        if bytes[i] == b'}' {
            brace_depth = brace_depth.saturating_sub(1);
            out.push('}');
            i += 1;
            continue;
        }

        let ch = src[i..].chars().next().expect("valid UTF-8 char");
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn parse_ident(s: &str) -> Option<(&str, &str)> {
    let s = s.trim_start();
    let bytes = s.as_bytes();
    if bytes.is_empty() || !(bytes[0].is_ascii_alphabetic() || bytes[0] == b'_') {
        return None;
    }
    let mut i = 1;
    while i < bytes.len() && is_ident_char(bytes[i]) {
        i += 1;
    }
    Some((&s[..i], &s[i..]))
}

fn parse_uint(s: &str) -> Option<(&str, &str)> {
    let s = s.trim_start();
    let bytes = s.as_bytes();
    if bytes.is_empty() || !bytes[0].is_ascii_digit() {
        return None;
    }
    let mut i = 1;
    if bytes[0] == b'0' && bytes.len() > 2 && (bytes[1] == b'x' || bytes[1] == b'X') {
        i = 2;
        while i < bytes.len() && (bytes[i].is_ascii_hexdigit() || bytes[i] == b'_') {
            i += 1;
        }
        return Some((&s[..i], &s[i..]));
    }
    while i < bytes.len() && (bytes[i].is_ascii_digit() || bytes[i] == b'_') {
        i += 1;
    }
    Some((&s[..i], &s[i..]))
}

fn parse_bound(s: &str) -> Option<(&str, &str)> {
    let s = s.trim_start();
    let bytes = s.as_bytes();
    if bytes.len() >= 4 && bytes[0] == b'b' && bytes[1] == b'\'' {
        let mut i = 2;
        while i < bytes.len() {
            if bytes[i] == b'\\' && i + 1 < bytes.len() {
                i += 2;
                continue;
            }
            if bytes[i] == b'\'' {
                return Some((&s[..=i], &s[i + 1..]));
            }
            i += 1;
        }
        return None;
    }
    parse_uint(s)
}

fn format_inclusive_range_check(var: &str, lo: &str, hi: &str, negated: bool) -> String {
    let prefix = if negated { "!" } else { "" };
    match (lo, hi) {
        ("b'0'", "b'9'") => format!("{prefix}{var}.is_ascii_digit()"),
        ("b'a'", "b'z'") => format!("{prefix}{var}.is_ascii_lowercase()"),
        ("b'A'", "b'Z'") => format!("{prefix}{var}.is_ascii_uppercase()"),
        _ => format!("{prefix}({lo}..={hi}).contains(&{var})"),
    }
}

fn is_expr_boundary(s: &str) -> bool {
    let t = s.trim_start();
    t.is_empty() || t.starts_with("&&") || t.starts_with("||") || matches!(t.as_bytes()[0], b')' | b'{' | b'}' | b';' | b',')
}

/// Rewrites semantics-equivalent Rattle idioms (which lack `.is_empty()`,
/// `.is_multiple_of()`, `.saturating_sub()`, and `Range::contains`) into
/// clippy-clean Rust without suppressing any lints.
fn normalize_rattle_for_clippy(src: &str) -> String {
    let mut cur = src
        .replace(".len() == 0", ".is_empty()")
        .replace("(total_bits + 7) / 8", "total_bits.div_ceil(8)")
        .replace("((cmf << 8) + flg) % 31 != 0", "!((cmf << 8) + flg).is_multiple_of(31)")
        .replace("((cmf * 256) + flg) % 31 != 0", "!((cmf * 256) + flg).is_multiple_of(31)")
        .replace("let off = r2;\n                r2 = r1;\n                r1 = off;\n                off", "std::mem::swap(&mut r2, &mut r1);\n                r1")
        .replace("let off = r2;\n            r2 = r1;\n            r1 = off;\n            off", "std::mem::swap(&mut r2, &mut r1);\n            r1")
        .replace("if depth > 0 {\n                    depth -= 1;\n                }", "depth = depth.saturating_sub(1);")
        .replace(
            "if c >= win_size {\n            fill = win_size;\n            slides += 1;\n        } else if fill + c > win_size {\n            fill = win_size;\n            slides += 1;",
            "if c >= win_size || fill + c > win_size {\n            fill = win_size;\n            slides += 1;",
        )
        .replace(
            "if val_end > val_start && buf[val_start] == b'\"' {\n            if val_end - val_start < 2 || buf[val_end - 1] != b'\"' {\n                return None;\n            }\n        }",
            "if val_end > val_start && buf[val_start] == b'\"' && (val_end - val_start < 2 || buf[val_end - 1] != b'\"') {\n            return None;\n        }",
        )
        .replace(
            "else if segment_size == 0 {\n        1\n    } else {\n        let q = total_len / segment_size;\n        let r = total_len % segment_size;\n        if r == 0 { q } else { q + 1 }\n    }",
            "else if let Some(q) = total_len.checked_div(segment_size) {\n        let r = total_len % segment_size;\n        if r == 0 { q } else { q + 1 }\n    } else {\n        1\n    }",
        );
    let mut out = String::with_capacity(cur.len());
    let bytes = cur.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        // Preserve line comments verbatim so keywords inside comments are untouched.
        if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            let start = i;
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            out.push_str(&cur[start..i]);
            continue;
        }

        // 0. `match <expr> { Some(<v>) => <v>, None => return None, }` -> `<expr>?`
        //    `match <expr> { Some(<v>) => { <lhs> = <v>; } None => return None, }` -> `<lhs> = <expr>?;`
        if starts_with_kw(bytes, i, b"match") {
            let after_kw = &cur[i + 5..];
            if let Some(brace_rel) = after_kw.find('{') {
                let expr = after_kw[..brace_rel].trim();
                let b_start = cur.len() - after_kw.len() + brace_rel;
                let b_end = skip_balanced_braces(bytes, b_start);
                if b_end > b_start + 1 {
                    let body = cur[b_start + 1..b_end - 1].trim();
                    if let Some(after_some) = body.strip_prefix("Some(")
                        && let Some(close_paren) = after_some.find(')')
                    {
                        let var = after_some[..close_paren].trim();
                        let after_arrow = after_some[close_paren + 1..].trim_start();
                        if let Some(rhs_all) = after_arrow.strip_prefix("=>") {
                            let rhs_t = rhs_all.trim_start();
                            if let Some(after_var) = rhs_t.strip_prefix(var)
                                && let Some(after_comma) = after_var.trim_start().strip_prefix(',')
                                && after_comma.trim().trim_end_matches(',').trim() == "None => return None"
                            {
                                out.push_str(expr);
                                out.push('?');
                                i = b_end;
                                continue;
                            }
                            if rhs_t.starts_with('{') {
                                let rhs_in_body = body.len() - rhs_t.len();
                                let arm_end = skip_balanced_braces(body.as_bytes(), rhs_in_body);
                                if arm_end > rhs_in_body + 1 && arm_end <= body.len() {
                                    let arm_body = body[rhs_in_body + 1..arm_end - 1].trim();
                                    let rest_arms = body[arm_end..].trim().trim_start_matches(',').trim().trim_end_matches(',').trim();
                                    if rest_arms == "None => return None"
                                        && let Some(assign_lhs) = arm_body.strip_suffix(&format!("= {var};"))
                                    {
                                        out.push_str(assign_lhs.trim());
                                        out.push_str(" = ");
                                        out.push_str(expr);
                                        out.push_str("?;");
                                        i = b_end;
                                        continue;
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        // 0b. `let Some(<pat>) = <expr> else { return None; };` -> `let <pat> = <expr>?;`
        if starts_with_kw(bytes, i, b"let") {
            let after_let = cur[i + 3..].trim_start();
            if let Some(after_some) = after_let.strip_prefix("Some(") {
                let mut pdepth = 1usize;
                let mut close_pat = None;
                for (off, ch) in after_some.char_indices() {
                    match ch {
                        '(' => pdepth += 1,
                        ')' => {
                            pdepth -= 1;
                            if pdepth == 0 {
                                close_pat = Some(off);
                                break;
                            }
                        }
                        _ => {}
                    }
                }
                if let Some(cp) = close_pat {
                    let pat = after_some[..cp].trim();
                    let after_eq = after_some[cp + 1..].trim_start();
                    if let Some(rhs_and_rest) = after_eq.strip_prefix('=')
                        && let Some(else_pos) = rhs_and_rest.find(" else ")
                    {
                        let expr = rhs_and_rest[..else_pos].trim();
                        let after_else = rhs_and_rest[else_pos + 6..].trim_start();
                        if after_else.starts_with('{') {
                            let b_start = cur.len() - after_else.len();
                            let b_end = skip_balanced_braces(bytes, b_start);
                            if b_end > b_start + 1 && cur[b_start + 1..b_end - 1].trim() == "return None;" && cur[b_end..].starts_with(';') {
                                out.push_str("let ");
                                out.push_str(pat);
                                out.push_str(" = ");
                                out.push_str(expr);
                                out.push_str("?;");
                                i = b_end + 1;
                                continue;
                            }
                        }
                    }
                }
            }
        }

        // 1. `if <a> <= <b> { 0 } else { <a> - <b> }` / `if <a> < <b> { 0 } else { <a> - <b> }`
        //    `if <a> >= <b> { <a> - <b> } else { 0 }` / `if <a> > <b> { <a> - <b> } else { 0 }`
        if starts_with_kw(bytes, i, b"if") {
            let rest = &cur[i + 2..];
            if let Some((lhs, r1)) = parse_ident(rest) {
                let r1t = r1.trim_start();
                let (op, r2) = if let Some(r) = r1t.strip_prefix("<=") {
                    ("<=", r)
                } else if let Some(r) = r1t.strip_prefix(">=") {
                    (">=", r)
                } else if let Some(r) = r1t.strip_prefix('<') {
                    ("<", r)
                } else if let Some(r) = r1t.strip_prefix('>') {
                    (">", r)
                } else {
                    ("", r1t)
                };
                if !op.is_empty()
                    && let Some((rhs, r3)) = parse_ident(r2)
                {
                    let r3t = r3.trim_start();
                    if r3t.starts_with('{') {
                        let b1_start = cur.len() - r3t.len();
                        let b1_end = skip_balanced_braces(bytes, b1_start);
                        let after_b1 = cur[b1_end..].trim_start();
                        if let Some(after_else) = after_b1.strip_prefix("else") {
                            let after_else_t = after_else.trim_start();
                            if after_else_t.starts_with('{') {
                                let b2_start = cur.len() - after_else_t.len();
                                let b2_end = skip_balanced_braces(bytes, b2_start);
                                let body1 = cur[b1_start + 1..b1_end - 1].trim();
                                let body2 = cur[b2_start + 1..b2_end - 1].trim();
                                let sub_expr = format!("{lhs} - {rhs}");
                                let sub_expr_rev = format!("{rhs} - {lhs}");
                                let is_sat_sub = ((op == "<=" || op == "<") && body1 == "0" && body2 == sub_expr) || ((op == ">=" || op == ">") && body1 == sub_expr && body2 == "0");
                                let is_sat_sub_rev = ((op == ">=" || op == ">") && body1 == "0" && body2 == sub_expr_rev) || ((op == "<=" || op == "<") && body1 == sub_expr_rev && body2 == "0");
                                if is_sat_sub {
                                    out.push_str(&format!("{lhs}.saturating_sub({rhs})"));
                                    i = b2_end;
                                    continue;
                                }
                                if is_sat_sub_rev {
                                    out.push_str(&format!("{rhs}.saturating_sub({lhs})"));
                                    i = b2_end;
                                    continue;
                                }
                            }
                        }
                    }
                }
            }
        }

        // 1b. `else if <c1> { false } else if <c2> { false } else { true }` -> `else { !((<c1>) || (<c2>)) }`
        if starts_with_kw(bytes, i, b"else") {
            let after_else1 = cur[i + 4..].trim_start();
            if let Some(after_if1) = after_else1.strip_prefix("if")
                && after_if1.starts_with(|c: char| c.is_ascii_whitespace())
                && let Some(brace1_rel) = after_if1.find('{')
            {
                let c1 = after_if1[..brace1_rel].trim();
                let b1_start = cur.len() - after_if1.len() + brace1_rel;
                let b1_end = skip_balanced_braces(bytes, b1_start);
                let body1 = cur[b1_start + 1..b1_end - 1].trim();
                if body1 == "false" {
                    let after_b1 = cur[b1_end..].trim_start();
                    if let Some(after_else2) = after_b1.strip_prefix("else") {
                        let after_else2_t = after_else2.trim_start();
                        if let Some(after_if2) = after_else2_t.strip_prefix("if")
                            && after_if2.starts_with(|c: char| c.is_ascii_whitespace())
                            && let Some(brace2_rel) = after_if2.find('{')
                        {
                            let c2 = after_if2[..brace2_rel].trim();
                            let b2_start = cur.len() - after_if2.len() + brace2_rel;
                            let b2_end = skip_balanced_braces(bytes, b2_start);
                            let body2 = cur[b2_start + 1..b2_end - 1].trim();
                            if body2 == "false" {
                                let after_b2 = cur[b2_end..].trim_start();
                                if let Some(after_else3) = after_b2.strip_prefix("else") {
                                    let after_else3_t = after_else3.trim_start();
                                    if after_else3_t.starts_with('{') {
                                        let b3_start = cur.len() - after_else3_t.len();
                                        let b3_end = skip_balanced_braces(bytes, b3_start);
                                        let body3 = cur[b3_start + 1..b3_end - 1].trim();
                                        if body3 == "true" {
                                            out.push_str(&format!("else {{ !({c1} || ({c2})) }}"));
                                            i = b3_end;
                                            continue;
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        // 2. `(x % N) == 0` / `(x % N) != 0` / `(x % N == 0)` / `(x % N != 0)`
        if bytes[i] == b'(' {
            let rest = &cur[i + 1..];
            if let Some((var, r1)) = parse_ident(rest)
                && let Some(r2) = r1.trim_start().strip_prefix('%')
                && let Some((num, r3)) = parse_uint(r2)
            {
                let r3t = r3.trim_start();
                if let Some(r4) = r3t.strip_prefix(")") {
                    let r4t = r4.trim_start();
                    if let Some(r5) = r4t.strip_prefix("==")
                        && let Some(("0", r6)) = parse_uint(r5)
                    {
                        out.push_str(&format!("{var}.is_multiple_of({num})"));
                        i = cur.len() - r6.len();
                        continue;
                    }
                    if let Some(r5) = r4t.strip_prefix("!=")
                        && let Some(("0", r6)) = parse_uint(r5)
                    {
                        out.push_str(&format!("!{var}.is_multiple_of({num})"));
                        i = cur.len() - r6.len();
                        continue;
                    }
                }
                if let Some(r4) = r3t.strip_prefix("==")
                    && let Some(("0", r5)) = parse_uint(r4)
                    && let Some(r6) = r5.trim_start().strip_prefix(')')
                {
                    out.push_str(&format!("{var}.is_multiple_of({num})"));
                    i = cur.len() - r6.len();
                    continue;
                }
                if let Some(r4) = r3t.strip_prefix("!=")
                    && let Some(("0", r5)) = parse_uint(r4)
                    && let Some(r6) = r5.trim_start().strip_prefix(')')
                {
                    out.push_str(&format!("!{var}.is_multiple_of({num})"));
                    i = cur.len() - r6.len();
                    continue;
                }
            }
        }

        // 3. `x % N != 0` or range comparisons starting at an identifier.
        if (bytes[i].is_ascii_alphabetic() || bytes[i] == b'_') && (i == 0 || !is_ident_char(bytes[i - 1])) {
            let rest = &cur[i..];
            if let Some((var, r1)) = parse_ident(rest) {
                let r1t = r1.trim_start();
                if let Some(r2) = r1t.strip_prefix('%')
                    && let Some((num, r3)) = parse_uint(r2)
                    && let Some(r4) = r3.trim_start().strip_prefix("!=")
                    && let Some(("0", r5)) = parse_uint(r4)
                {
                    out.push_str(&format!("!{var}.is_multiple_of({num})"));
                    i = cur.len() - r5.len();
                    continue;
                }
                // `var >= lo && var <= hi` -> `(lo..=hi).contains(&var)`
                // `var >= lo && var < hi`  -> `(lo..hi).contains(&var)`
                if let Some(r2) = r1t.strip_prefix(">=")
                    && let Some((lo, r3)) = parse_bound(r2)
                    && let Some(r4) = r3.trim_start().strip_prefix("&&")
                    && let Some((var2, r5)) = parse_ident(r4)
                    && var2 == var
                {
                    let r5t = r5.trim_start();
                    if let Some(r6) = r5t.strip_prefix("<=")
                        && let Some((hi, r7)) = parse_bound(r6)
                        && is_expr_boundary(r7)
                    {
                        out.push_str(&format_inclusive_range_check(var, lo, hi, false));
                        i = cur.len() - r7.len();
                        continue;
                    }
                    if let Some(r6) = r5t.strip_prefix('<')
                        && !r6.starts_with('=')
                        && let Some((hi, r7)) = parse_bound(r6)
                        && is_expr_boundary(r7)
                    {
                        out.push_str(&format!("({lo}..{hi}).contains(&{var})"));
                        i = cur.len() - r7.len();
                        continue;
                    }
                }
                // `var < lo || var > hi` -> `!(lo..=hi).contains(&var)`
                // `var < lo || var >= hi` -> `!(lo..hi).contains(&var)`
                if let Some(r2) = r1t.strip_prefix('<')
                    && !r2.starts_with('=')
                    && let Some((lo, r3)) = parse_bound(r2)
                    && let Some(r4) = r3.trim_start().strip_prefix("||")
                    && let Some((var2, r5)) = parse_ident(r4)
                    && var2 == var
                {
                    let r5t = r5.trim_start();
                    if let Some(r6) = r5t.strip_prefix(">=")
                        && let Some((hi, r7)) = parse_bound(r6)
                        && is_expr_boundary(r7)
                    {
                        out.push_str(&format!("!({lo}..{hi}).contains(&{var})"));
                        i = cur.len() - r7.len();
                        continue;
                    }
                    if let Some(r6) = r5t.strip_prefix('>')
                        && !r6.starts_with('=')
                        && let Some((hi, r7)) = parse_bound(r6)
                        && is_expr_boundary(r7)
                    {
                        out.push_str(&format_inclusive_range_check(var, lo, hi, true));
                        i = cur.len() - r7.len();
                        continue;
                    }
                }
            }
        }

        let ch = cur[i..].chars().next().expect("valid UTF-8 char");
        out.push(ch);
        i += ch.len_utf8();
    }
    cur = out;
    cur = cur
        .replace("((cmf * 256 + flg) % 31) != 0", "!(cmf * 256 + flg).is_multiple_of(31)")
        .replace("let tmp = r2;\n                r2 = r1;\n                r1 = tmp;\n                tmp", "std::mem::swap(&mut r2, &mut r1);\n                r1")
        .replace("if b == b' ' {\n                    il_i += 1;\n                } else if b == b'*' {\n                    il_i += 1;", "if b == b' ' || b == b'*' {\n                    il_i += 1;");
    cur
}

fn collect_rattle_crates(rattle_root: &Path) -> Vec<(String, PathBuf)> {
    let mut crates = Vec::new();
    let entries = fs::read_dir(rattle_root).expect("read verification/rattle directory");
    for entry in entries {
        let entry = entry.expect("dir entry");
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        let lib_rt = path.join("src").join("lib.rt");
        if lib_rt.is_file() {
            let name = entry.file_name().into_string().expect("UTF-8 Rattle crate directory name");
            crates.push((name, lib_rt));
        }
    }
    crates.sort_by(|a, b| a.0.cmp(&b.0));
    crates
}

fn main() {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let rattle_root = manifest_dir.join("..").join("verification").join("rattle");
    println!("cargo:rerun-if-changed={}", rattle_root.display());

    let crates = collect_rattle_crates(&rattle_root);
    assert!(!crates.is_empty(), "expected staged Rattle crates under {}", rattle_root.display());

    let mut generated = String::new();
    generated.push_str("// Auto-generated by bench/build.rs from verification/rattle/*/src/lib.rt.\n");
    generated.push_str("// Do not edit manually.\n\n");
    generated.push_str(&format!("pub const RATTLE_CRATE_COUNT: usize = {};\n", crates.len()));
    generated.push_str("pub const RATTLE_CRATES: &[&str] = &[\n");
    for (name, _) in &crates {
        generated.push_str(&format!("    \"{name}\",\n"));
    }
    generated.push_str("];\n\n");

    for (name, lib_rt) in &crates {
        println!("cargo:rerun-if-changed={}", lib_rt.display());
        let raw = fs::read_to_string(lib_rt).expect("read Rattle lib.rt");
        let stripped = normalize_rattle_for_clippy(&strip_rattle_contracts(&raw));
        generated.push_str(&format!("pub mod {name} {{\n"));
        generated.push_str(&stripped);
        generated.push_str("\n}\n\n");
    }

    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    let out_file = out_dir.join("rattle_models.rs");
    fs::write(&out_file, generated).expect("write rattle_models.rs");
}
