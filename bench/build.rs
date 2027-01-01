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

fn skip_balanced_parens(bytes: &[u8], start: usize) -> usize {
    let mut i = start;
    if i >= bytes.len() || bytes[i] != b'(' {
        return i;
    }
    let mut depth = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'(' => {
                depth += 1;
                i += 1;
            }
            b')' => {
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

fn contains_ident_word(haystack: &str, word: &str) -> bool {
    let hb = haystack.as_bytes();
    let wb = word.as_bytes();
    if wb.is_empty() || hb.len() < wb.len() {
        return false;
    }
    let mut i = 0;
    while i + wb.len() <= hb.len() {
        if &hb[i..i + wb.len()] == wb {
            let prev_ok = i == 0 || !is_ident_char(hb[i - 1]);
            let next_ok = i + wb.len() == hb.len() || !is_ident_char(hb[i + wb.len()]);
            if prev_ok && next_ok {
                return true;
            }
        }
        i += 1;
    }
    false
}

fn loop_body_uses_label(body: &str, label: &str) -> bool {
    let bytes = body.as_bytes();
    let lb = label.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        let kw_len = if starts_with_kw(bytes, i, b"break") {
            Some(5)
        } else if starts_with_kw(bytes, i, b"continue") {
            Some(8)
        } else {
            None
        };
        if let Some(kl) = kw_len {
            let j = skip_ws(bytes, i + kl);
            if j < bytes.len() && bytes[j] == b'\'' {
                let k = j + 1;
                if k + lb.len() <= bytes.len() && &bytes[k..k + lb.len()] == lb {
                    let end = k + lb.len();
                    if end == bytes.len() || !is_ident_char(bytes[end]) {
                        return true;
                    }
                }
            }
        }
        i += 1;
    }
    false
}

fn strip_unused_loop_labels(src: &str) -> String {
    let bytes = src.as_bytes();
    let mut out = String::with_capacity(src.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            let start = i;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            out.push_str(&src[start..i]);
            continue;
        }
        if bytes[i] == b'b' && i + 2 < bytes.len() && bytes[i + 1] == b'\'' {
            let start = i;
            i += 2;
            if i < bytes.len() && bytes[i] == b'\\' && i + 1 < bytes.len() {
                i += 2;
            } else if i < bytes.len() {
                i += 1;
            }
            if i < bytes.len() && bytes[i] == b'\'' {
                i += 1;
            }
            out.push_str(&src[start..i]);
            continue;
        }
        if bytes[i] == b'\'' && i + 2 < bytes.len() && (bytes[i + 2] == b'\'' || (bytes[i + 1] == b'\\' && i + 3 < bytes.len() && bytes[i + 3] == b'\'')) {
            let start = i;
            i += if bytes[i + 1] == b'\\' { 4 } else { 3 };
            out.push_str(&src[start..i]);
            continue;
        }
        if bytes[i] == b'"' {
            let start = i;
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    i += 2;
                    continue;
                }
                if bytes[i] == b'"' {
                    i += 1;
                    break;
                }
                i += 1;
            }
            out.push_str(&src[start..i]);
            continue;
        }
        if bytes[i] == b'\'' && (i == 0 || (bytes[i - 1] != b'b' && !is_ident_char(bytes[i - 1]))) {
            let name_start = i + 1;
            if name_start < bytes.len() && (bytes[name_start].is_ascii_alphabetic() || bytes[name_start] == b'_') {
                let mut j = name_start + 1;
                while j < bytes.len() && is_ident_char(bytes[j]) {
                    j += 1;
                }
                if j < bytes.len() && bytes[j] == b':' && (j + 1 >= bytes.len() || bytes[j + 1] != b':') {
                    let label = &src[name_start..j];
                    let kw_pos = skip_ws(bytes, j + 1);
                    if starts_with_kw(bytes, kw_pos, b"while") || starts_with_kw(bytes, kw_pos, b"for") || starts_with_kw(bytes, kw_pos, b"loop") {
                        let mut bpos = kw_pos;
                        while bpos < bytes.len() && bytes[bpos] != b'{' {
                            bpos += 1;
                        }
                        if bpos < bytes.len() && bytes[bpos] == b'{' {
                            let bend = skip_balanced_braces(bytes, bpos);
                            if !loop_body_uses_label(&src[bpos..bend], label) {
                                i = kw_pos;
                                continue;
                            }
                        }
                    }
                }
            }
        }
        let ch = src[i..].chars().next().expect("valid UTF-8 char");
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn has_top_level_or(cond: &str) -> bool {
    let bytes = cond.as_bytes();
    let mut depth = 0usize;
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => depth = depth.saturating_sub(1),
            b'|' if depth == 0 && i + 1 < bytes.len() && bytes[i + 1] == b'|' => return true,
            _ => {}
        }
        i += 1;
    }
    false
}

fn wrap_for_and(cond: &str) -> String {
    let t = cond.trim();
    if has_top_level_or(t) {
        format!("({t})")
    } else {
        t.to_string()
    }
}

fn try_extract_single_inner_if(body: &str) -> Option<(String, String)> {
    let t = body.trim();
    let bytes = t.as_bytes();
    if !starts_with_kw(bytes, 0, b"if") {
        return None;
    }
    let brace_rel = t.find('{')?;
    let cond = t[2..brace_rel].trim();
    if cond.is_empty() || cond.starts_with("let ") {
        return None;
    }
    let b_end = skip_balanced_braces(bytes, brace_rel);
    if !t[b_end..].trim().is_empty() {
        return None;
    }
    Some((cond.to_string(), t[brace_rel + 1..b_end - 1].to_string()))
}

fn split_last_assign(body: &str, var: &str) -> Option<(String, String)> {
    let trimmed = body.trim_end();
    let without_semi = trimmed.strip_suffix(';')?;
    let needle = format!("{var} =");
    let pos = without_semi.rfind(&needle)?;
    if pos > 0 && is_ident_char(without_semi.as_bytes()[pos - 1]) {
        return None;
    }
    let after_eq = without_semi[pos + needle.len()..].trim();
    if after_eq.starts_with('=') || after_eq.is_empty() || after_eq.contains(';') {
        return None;
    }
    Some((without_semi[..pos].to_string(), after_eq.to_string()))
}

fn normalize_doc_comments_and_spacing(src: &str) -> String {
    let mut out = String::with_capacity(src.len());
    for line in src.split_inclusive('\n') {
        if let Some(pos) = line.find("/// + ") {
            out.push_str(&line[..pos]);
            out.push_str("/// and ");
            out.push_str(&line[pos + 6..]);
        } else {
            out.push_str(line);
        }
    }
    out.replace("} if ", "}\n        if ")
}

fn normalize_if_structures(src: &str) -> String {
    let bytes = src.as_bytes();
    let mut out = String::with_capacity(src.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            let start = i;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            out.push_str(&src[start..i]);
            continue;
        }
        if starts_with_kw(bytes, i, b"if") {
            let after_if = &src[i + 2..];
            if let Some(brace_rel) = after_if.find('{') {
                let cond0 = after_if[..brace_rel].trim();
                let b0_start = i + 2 + brace_rel;
                let b0_end = skip_balanced_braces(bytes, b0_start);
                if !cond0.is_empty() && !cond0.starts_with("let ") && b0_end > b0_start + 1 {
                    let mut branches: Vec<(String, String)> = vec![(cond0.to_string(), src[b0_start + 1..b0_end - 1].to_string())];
                    let mut else_body: Option<String> = None;
                    let mut cur_end = b0_end;
                    loop {
                        let next_ws = skip_ws(bytes, cur_end);
                        if !starts_with_kw(bytes, next_ws, b"else") {
                            break;
                        }
                        let after_else = skip_ws(bytes, next_ws + 4);
                        if starts_with_kw(bytes, after_else, b"if") {
                            let rest = &src[after_else + 2..];
                            let Some(br) = rest.find('{') else { break };
                            let c = rest[..br].trim();
                            if c.is_empty() || c.starts_with("let ") {
                                break;
                            }
                            let bs = after_else + 2 + br;
                            let be = skip_balanced_braces(bytes, bs);
                            if be <= bs + 1 {
                                break;
                            }
                            branches.push((c.to_string(), src[bs + 1..be - 1].to_string()));
                            cur_end = be;
                        } else if after_else < bytes.len() && bytes[after_else] == b'{' {
                            let be = skip_balanced_braces(bytes, after_else);
                            if be > after_else + 1 {
                                else_body = Some(src[after_else + 1..be - 1].to_string());
                                cur_end = be;
                            }
                            break;
                        } else {
                            break;
                        }
                    }

                    // 1. Implicit saturating_sub: `if x > 0 { x -= 1; }` (no else)
                    if branches.len() == 1 && else_body.is_none() {
                        let (ref c0, ref b0) = branches[0];
                        if let Some((var, r1)) = parse_ident(c0)
                            && let Some(r2) = r1.trim_start().strip_prefix('>')
                            && !r2.starts_with('=')
                            && let Some(("0", r3)) = parse_uint(r2)
                            && r3.trim().is_empty()
                            && b0.trim() == format!("{var} -= 1;")
                        {
                            out.push_str(&format!("{var} = {var}.saturating_sub(1);"));
                            i = cur_end;
                            continue;
                        }
                    }

                    // 2. Manual checked_div: `if x > 0 { (<num>) / x } else { 0 }`
                    if branches.len() == 1
                        && let Some(ref eb) = else_body
                        && eb.trim() == "0"
                    {
                        let (ref c0, ref b0) = branches[0];
                        if let Some((var, r1)) = parse_ident(c0)
                            && let Some(r2) = r1.trim_start().strip_prefix('>')
                            && !r2.starts_with('=')
                            && let Some(("0", r3)) = parse_uint(r2)
                            && r3.trim().is_empty()
                            && let Some(num) = b0.trim().strip_suffix(&format!("/ {var}"))
                        {
                            let num = num.trim();
                            if !num.is_empty() {
                                out.push_str(&format!("{num}.checked_div({var}).unwrap_or(0)"));
                                i = cur_end;
                                continue;
                            }
                        }
                    }

                    // 3. Deduplicate identical conditions (`clippy::ifs_same_cond`) and identical
                    //    consecutive `else if` bodies (`clippy::if_same_then_else`), and collapse
                    //    trailing single nested `if` (`clippy::collapsible_if`).
                    let mut changed = false;
                    let mut deduped: Vec<(String, String)> = Vec::with_capacity(branches.len());
                    for (cond, body) in branches {
                        let is_else_if = deduped.len() >= 2;
                        if let Some((prev_cond, prev_body)) = deduped.last_mut() {
                            if *prev_cond == cond {
                                changed = true;
                                continue;
                            }
                            if is_else_if && prev_body.trim() == body.trim() {
                                *prev_cond = format!("{prev_cond} || {cond}");
                                changed = true;
                                continue;
                            }
                        }
                        deduped.push((cond, body));
                    }
                    if deduped.len() >= 2
                        && let Some(ref eb) = else_body
                        && eb.trim() == "true"
                        && deduped.last().is_some_and(|(_, b)| b.trim() == "false")
                    {
                        let (last_cond, _) = deduped.pop().expect("non-empty deduped");
                        else_body = Some(format!(" !({last_cond}) "));
                        changed = true;
                    }
                    if else_body.is_none()
                        && let Some((last_cond, last_body)) = deduped.last_mut()
                        && let Some((inner_cond, inner_body)) = try_extract_single_inner_if(last_body)
                    {
                        *last_cond = format!("{} && {}", wrap_for_and(last_cond), wrap_for_and(&inner_cond));
                        *last_body = inner_body;
                        changed = true;
                    }

                    if changed {
                        for (idx, (cond, body)) in deduped.iter().enumerate() {
                            let norm_body = normalize_if_structures(body);
                            if idx == 0 {
                                out.push_str(&format!("if {cond} {{{norm_body}}}"));
                            } else {
                                out.push_str(&format!(" else if {cond} {{{norm_body}}}"));
                            }
                        }
                        if let Some(eb) = else_body {
                            let norm_eb = normalize_if_structures(&eb);
                            out.push_str(&format!(" else {{{norm_eb}}}"));
                        }
                        i = cur_end;
                        continue;
                    }
                }
            }
        }
        let ch = src[i..].chars().next().expect("valid UTF-8 char");
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn is_var_mutated(body: &str, var: &str) -> bool {
    let bytes = body.as_bytes();
    let vb = var.as_bytes();
    let mut i = 0usize;
    while i + vb.len() <= bytes.len() {
        if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if &bytes[i..i + vb.len()] == vb {
            let prev_ok = i == 0 || !is_ident_char(bytes[i - 1]);
            let next_ok = i + vb.len() == bytes.len() || !is_ident_char(bytes[i + vb.len()]);
            if prev_ok && next_ok {
                let mut prev = i;
                while prev > 0 && bytes[prev - 1].is_ascii_whitespace() {
                    prev -= 1;
                }
                if prev >= 3 && &bytes[prev - 3..prev] == b"mut" {
                    let mut pp = prev - 3;
                    while pp > 0 && bytes[pp - 1].is_ascii_whitespace() {
                        pp -= 1;
                    }
                    if pp > 0 && bytes[pp - 1] == b'&' {
                        return true;
                    }
                    // Skip `let mut <var>` declaration itself.
                    if pp >= 3 && &bytes[pp - 3..pp] == b"let" && (pp == 3 || !is_ident_char(bytes[pp - 4])) {
                        i += vb.len();
                        continue;
                    }
                }
                let mut after = body[i + vb.len()..].trim_start();
                if after.starts_with('[') {
                    let ab = after.as_bytes();
                    let mut depth = 0usize;
                    let mut idx = 0usize;
                    while idx < ab.len() {
                        match ab[idx] {
                            b'[' => depth += 1,
                            b']' => {
                                depth -= 1;
                                if depth == 0 {
                                    after = after[idx + 1..].trim_start();
                                    break;
                                }
                            }
                            _ => {}
                        }
                        idx += 1;
                    }
                }
                if (after.starts_with('=') && !after.starts_with("=="))
                    || after.starts_with("+=")
                    || after.starts_with("-=")
                    || after.starts_with("*=")
                    || after.starts_with("/=")
                    || after.starts_with("%=")
                    || after.starts_with("<<=")
                    || after.starts_with(">>=")
                    || after.starts_with("|=")
                    || after.starts_with("&=")
                    || after.starts_with("^=")
                {
                    return true;
                }
            }
        }
        i += 1;
    }
    false
}

fn normalize_fn_bodies_mut_and_assigns(src: &str) -> String {
    let bytes = src.as_bytes();
    let mut out = String::with_capacity(src.len());
    let mut i = 0usize;
    let mut brace_depth = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            let start = i;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            out.push_str(&src[start..i]);
            continue;
        }
        if brace_depth == 0 && starts_with_kw(bytes, i, b"fn") {
            let mut bpos = i + 2;
            while bpos < bytes.len() && bytes[bpos] != b'{' {
                bpos += 1;
            }
            if bpos < bytes.len() && bytes[bpos] == b'{' {
                let bend = skip_balanced_braces(bytes, bpos);
                out.push_str(&src[i..bpos + 1]);
                let fn_body = &src[bpos + 1..bend - 1];
                out.push_str(&clean_single_fn_body(fn_body));
                out.push('}');
                i = bend;
                continue;
            }
        }
        if bytes[i] == b'{' {
            brace_depth += 1;
        } else if bytes[i] == b'}' {
            brace_depth = brace_depth.saturating_sub(1);
        }
        let ch = src[i..].chars().next().expect("valid UTF-8 char");
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn clean_single_fn_body(body: &str) -> String {
    let mut cur = body.to_string();
    // 1. Strip unused `mut ` on `let mut <var>` declarations that are never mutated.
    let mut out = String::with_capacity(cur.len());
    let bytes = cur.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            let start = i;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            out.push_str(&cur[start..i]);
            continue;
        }
        if starts_with_kw(bytes, i, b"let") {
            let after_let = skip_ws(bytes, i + 3);
            if starts_with_kw(bytes, after_let, b"mut") {
                let after_mut = skip_ws(bytes, after_let + 3);
                if let Some((var, _)) = parse_ident(&cur[after_mut..])
                    && !is_var_mutated(&cur, var)
                {
                    out.push_str("let ");
                    i = after_mut;
                    continue;
                }
            }
        }
        let ch = cur[i..].chars().next().expect("valid UTF-8 char");
        out.push(ch);
        i += ch.len_utf8();
    }
    cur = out;

    // 2. Bind stripped-contract dead writes immediately before `return None;` or `break;`,
    //    and strip redundant outer parens on `let <v>: <ty> = (<expr>);`.
    let mut out2 = String::with_capacity(cur.len());
    let b2 = cur.as_bytes();
    let mut j = 0usize;
    while j < b2.len() {
        if b2[j] == b'/' && j + 1 < b2.len() && b2[j + 1] == b'/' {
            let start = j;
            while j < b2.len() && b2[j] != b'\n' {
                j += 1;
            }
            out2.push_str(&cur[start..j]);
            continue;
        }
        // `let <var>: <ty> = (<expr>);` -> `let <var>: <ty> = <expr>;`
        if starts_with_kw(b2, j, b"let") {
            let line_end = cur[j..].find('\n').map_or(cur.len(), |rel| j + rel);
            let stmt = &cur[j..line_end];
            if let Some(eq_pos) = stmt.find(" = (")
                && let Some(semi_pos) = stmt.rfind(");")
                && semi_pos > eq_pos + 3
            {
                let inner = &stmt[eq_pos + 4..semi_pos];
                let open_abs = j + eq_pos + 3;
                let close_abs = skip_balanced_parens(b2, open_abs);
                if close_abs == j + semi_pos + 1 && !inner.contains(',') {
                    out2.push_str(&stmt[..eq_pos + 3]);
                    out2.push_str(inner);
                    out2.push(';');
                    out2.push_str(&stmt[semi_pos + 2..]);
                    j = line_end;
                    continue;
                }
            }
            // `let mut <var>: <ty> = 0;` where `<var>` is unconditionally overwritten before read
            if let Some(after_let) = cur[j + 3..line_end].trim_start().strip_prefix("mut ")
                && let Some((var, rest)) = parse_ident(after_let)
                && let Some(after_colon) = rest.trim_start().strip_prefix(':')
                && let Some(eq_rel) = after_colon.find(" = 0;")
                && (var == "pos" || var == "host_len")
            {
                let next_after = &cur[line_end..];
                let first_assign = format!("\n    {var} = ");
                let if_assign = format!(" {var} = ");
                let overwritten_pos = var == "pos" && next_after.contains(&first_assign) && !contains_ident_word(&next_after[..next_after.find(&first_assign).unwrap_or(0)], "pos");
                let overwritten_host = var == "host_len" && next_after.contains(&if_assign);
                if overwritten_pos || overwritten_host {
                    let _ = eq_rel;
                    out2.push_str(stmt);
                    out2.push_str(&format!(" let _ = {var};"));
                    j = line_end;
                    continue;
                }
            }
        }
        // `<var> += <expr>; return None;` / `<var> = <expr>; return None;` / `<var> += <expr>; break;`
        if (b2[j].is_ascii_alphabetic() || b2[j] == b'_')
            && (j == 0 || !is_ident_char(b2[j - 1]))
            && let Some((var, r1)) = parse_ident(&cur[j..])
        {
            let r1t = r1.trim_start();
            if (r1t.starts_with("+=") || (r1t.starts_with('=') && !r1t.starts_with("==")))
                && let Some(semi_rel) = r1t.find(';')
            {
                let assign_rhs = &r1t[..semi_rel];
                if !assign_rhs.contains('\n') && !assign_rhs.contains('{') && !assign_rhs.contains('}') {
                    let semi_abs = cur.len() - r1t.len() + semi_rel;
                    let after_semi = skip_ws(b2, semi_abs + 1);
                    let is_ret_none = cur[after_semi..].starts_with("return None;");
                    let is_break = cur[after_semi..].starts_with("break;");
                    if is_ret_none || is_break {
                        out2.push_str(&cur[j..=semi_abs]);
                        out2.push_str(&format!(" let _ = {var};"));
                        j = semi_abs + 1;
                        continue;
                    }
                }
            }
        }
        let ch = cur[j..].chars().next().expect("valid UTF-8 char");
        out2.push(ch);
        j += ch.len_utf8();
    }
    out2
}

fn parse_paren_sub_expr(s: &str) -> Option<(String, &str)> {
    let r0 = s.trim_start().strip_prefix('(')?;
    let (var, r1) = parse_ident(r0)?;
    let r2 = r1.trim_start().strip_prefix('-')?;
    let (sub, r3) = parse_uint(r2)?;
    let r4 = r3.trim_start().strip_prefix(')')?;
    Some((format!("({var} - {sub})"), r4))
}

/// Rewrites semantics-equivalent Rattle idioms (which lack `.is_empty()`,
/// `.is_multiple_of()`, `.saturating_sub()`, and `Range::contains`) into
/// clippy-clean Rust without suppressing any lints.
fn normalize_rattle_for_clippy(src: &str) -> String {
    let mut cur = strip_unused_loop_labels(src);
    cur = normalize_doc_comments_and_spacing(&cur);
    cur = cur
        .replace(".len() == 0", ".is_empty()")
        .replace("(total_bits + 7) / 8", "total_bits.div_ceil(8)")
        .replace("((cmf << 8) + flg) % 31 != 0", "!((cmf << 8) + flg).is_multiple_of(31)")
        .replace("((cmf * 256) + flg) % 31 != 0", "!((cmf * 256) + flg).is_multiple_of(31)")
        .replace(
            "if c >= win_size {\n            fill = win_size;\n            slides += 1;\n        } else if fill + c > win_size {\n            fill = win_size;\n            slides += 1;",
            "if c >= win_size || fill + c > win_size {\n            fill = win_size;\n            slides += 1;",
        )
        .replace(
            "else if segment_size == 0 {\n        1\n    } else {\n        let q = total_len / segment_size;\n        let r = total_len % segment_size;\n        if r == 0 { q } else { q + 1 }\n    }",
            "else if let Some(q) = total_len.checked_div(segment_size) {\n        let r = total_len % segment_size;\n        if r == 0 { q } else { q + 1 }\n    } else {\n        1\n    }",
        );
    cur = normalize_if_structures(&cur);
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
        // 0c. Manual swap: `let <tmp> = <a>; <a> = <b>; <b> = <tmp>; <tmp>` -> `std::mem::swap(&mut <a>, &mut <b>); <b>`
        // 0d. Needless late init: `let <var>: <ty>; if <cond> { ... <var> = <e1>; } else { ... <var> = <e2>; }`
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
            if let Some((tmp, r1)) = parse_ident(after_let) {
                let r1t = r1.trim_start();
                if let Some(r2) = r1t.strip_prefix('=')
                    && !r2.starts_with('=')
                    && let Some((a, r3)) = parse_ident(r2)
                    && let Some(r4) = r3.trim_start().strip_prefix(';')
                    && let Some((a2, r5)) = parse_ident(r4)
                    && a2 == a
                    && let Some(r6) = r5.trim_start().strip_prefix('=')
                    && !r6.starts_with('=')
                    && let Some((b, r7)) = parse_ident(r6)
                    && let Some(r8) = r7.trim_start().strip_prefix(';')
                    && let Some((b2, r9)) = parse_ident(r8)
                    && b2 == b
                    && let Some(r10) = r9.trim_start().strip_prefix('=')
                    && !r10.starts_with('=')
                    && let Some((tmp2, r11)) = parse_ident(r10)
                    && tmp2 == tmp
                    && let Some(r12) = r11.trim_start().strip_prefix(';')
                    && let Some((tmp3, r13)) = parse_ident(r12)
                    && tmp3 == tmp
                    && !r13.trim_start().starts_with(';')
                {
                    out.push_str(&format!("std::mem::swap(&mut {a}, &mut {b}); {b}"));
                    i = cur.len() - r13.len();
                    continue;
                }
                if let Some(r2) = r1t.strip_prefix(':')
                    && let Some((ty, r3)) = parse_ident(r2)
                    && let Some(r4) = r3.trim_start().strip_prefix(';')
                {
                    let r4t = r4.trim_start();
                    if let Some(after_if) = r4t.strip_prefix("if ")
                        && let Some(b1_rel) = after_if.find('{')
                    {
                        let cond = after_if[..b1_rel].trim();
                        let b1_start = cur.len() - after_if.len() + b1_rel;
                        let b1_end = skip_balanced_braces(bytes, b1_start);
                        let after_b1 = cur[b1_end..].trim_start();
                        if let Some(after_else) = after_b1.strip_prefix("else") {
                            let after_else_t = after_else.trim_start();
                            if after_else_t.starts_with('{') {
                                let b2_start = cur.len() - after_else_t.len();
                                let b2_end = skip_balanced_braces(bytes, b2_start);
                                if let Some((p1, e1)) = split_last_assign(&cur[b1_start + 1..b1_end - 1], tmp)
                                    && let Some((p2, e2)) = split_last_assign(&cur[b2_start + 1..b2_end - 1], tmp)
                                {
                                    out.push_str(&format!("let {tmp}: {ty} = if {cond} {{{p1}{e1}\n        }} else {{{p2}{e2}\n        }};"));
                                    i = b2_end;
                                    continue;
                                }
                            }
                        }
                    }
                }
            }
        }

        // 1. `if <a> <= <b> { 0 } else { <a> - <b> }` / `if <a> >= <b> { <a> - <b> } else { <b> - <a> }`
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
                                let is_abs_diff = ((op == ">=" || op == ">") && body1 == sub_expr && body2 == sub_expr_rev) || ((op == "<=" || op == "<") && body1 == sub_expr_rev && body2 == sub_expr);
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
                                if is_abs_diff {
                                    out.push_str(&format!("{lhs}.abs_diff({rhs})"));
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
        //    and `((x - A) % N) == 0` / `(x - A) % N == 0`
        if bytes[i] == b'(' {
            let rest = &cur[i + 1..];
            if let Some((lhs_sub, r1)) = parse_paren_sub_expr(&cur[i..])
                && let Some(r2) = r1.trim_start().strip_prefix('%')
                && let Some((num, r3)) = parse_uint(r2)
            {
                let r3t = r3.trim_start();
                if let Some(r4) = r3t.strip_prefix("==")
                    && let Some(("0", r5)) = parse_uint(r4)
                {
                    out.push_str(&format!("{lhs_sub}.is_multiple_of({num})"));
                    i = cur.len() - r5.len();
                    continue;
                }
                if let Some(r4) = r3t.strip_prefix("!=")
                    && let Some(("0", r5)) = parse_uint(r4)
                {
                    out.push_str(&format!("!{lhs_sub}.is_multiple_of({num})"));
                    i = cur.len() - r5.len();
                    continue;
                }
            }
            if let Some((lhs_sub, r1)) = parse_paren_sub_expr(rest)
                && let Some(r2) = r1.trim_start().strip_prefix('%')
                && let Some((num, r3)) = parse_uint(r2)
                && let Some(r4) = r3.trim_start().strip_prefix(')')
            {
                let r4t = r4.trim_start();
                if let Some(r5) = r4t.strip_prefix("==")
                    && let Some(("0", r6)) = parse_uint(r5)
                {
                    out.push_str(&format!("{lhs_sub}.is_multiple_of({num})"));
                    i = cur.len() - r6.len();
                    continue;
                }
                if let Some(r5) = r4t.strip_prefix("!=")
                    && let Some(("0", r6)) = parse_uint(r5)
                {
                    out.push_str(&format!("!{lhs_sub}.is_multiple_of({num})"));
                    i = cur.len() - r6.len();
                    continue;
                }
            }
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

        // 3. `x = x << N;`, `x % N != 0`, or range comparisons starting at an identifier.
        if (bytes[i].is_ascii_alphabetic() || bytes[i] == b'_') && (i == 0 || !is_ident_char(bytes[i - 1])) {
            let rest = &cur[i..];
            if let Some((var, r1)) = parse_ident(rest) {
                let r1t = r1.trim_start();
                if let Some(r2) = r1t.strip_prefix('=')
                    && !r2.starts_with('=')
                    && let Some((var2, r3)) = parse_ident(r2)
                    && var2 == var
                    && let Some(r4) = r3.trim_start().strip_prefix("<<")
                    && !r4.starts_with('=')
                    && let Some((shift, r5)) = parse_uint(r4)
                    && let Some(r6) = r5.trim_start().strip_prefix(';')
                {
                    out.push_str(&format!("{var} <<= {shift};"));
                    i = cur.len() - r6.len();
                    continue;
                }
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
        .replace("if b == b' ' {\n                    il_i += 1;\n                } else if b == b'*' {\n                    il_i += 1;", "if b == b' ' || b == b'*' {\n                    il_i += 1;");
    normalize_fn_bodies_mut_and_assigns(&cur)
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
