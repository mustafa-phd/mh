//! Build script that directly translates every staged Rattle model under
//! `verification/rattle/*/src/lib.rt` into callable Rust modules in
//! `$OUT_DIR/rattle_models.rs` by stripping Rattle-only verification clauses
//! (`#![targets(...)]`, `#[total]`, `ghost { ... };`, `requires ... { ... }`,
//! `ensures ... { ... }`). This eliminates hand-copied drift between the
//! verified `.rt` sources and `bench/tests/rattle_differential.rs`.

use std::collections::HashSet;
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

fn has_top_level_or(cond: &str) -> bool {
    let bytes = cond.as_bytes();
    let mut depth = 0usize;
    let mut i = 0;
    while i + 1 < bytes.len() {
        match bytes[i] {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => depth = depth.saturating_sub(1),
            b'|' if depth == 0 && bytes[i + 1] == b'|' => return true,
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

fn wrap_method_receiver(expr: &str) -> String {
    let t = expr.trim();
    let bytes = t.as_bytes();
    let is_simple_ident = !bytes.is_empty() && (bytes[0].is_ascii_alphabetic() || bytes[0] == b'_') && bytes.iter().all(|&b| is_ident_char(b));
    let is_parenthesized = bytes.starts_with(b"(") && skip_balanced_parens(bytes, 0) == bytes.len();
    if is_simple_ident || is_parenthesized {
        t.to_string()
    } else {
        format!("({t})")
    }
}

fn has_lower_than_add_op_at_top_level(expr: &str) -> bool {
    let bytes = expr.as_bytes();
    let mut depth = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => depth = depth.saturating_sub(1),
            b'|' | b'^' | b'&' | b'<' | b'>' | b'=' if depth == 0 => return true,
            b'!' if depth == 0 && i + 1 < bytes.len() && bytes[i + 1] == b'=' => return true,
            _ => {}
        }
        i += 1;
    }
    false
}

fn parse_u128_literal(s: &str) -> Option<u128> {
    let clean: String = s.chars().filter(|&c| c != '_').collect();
    if let Some(hex) = clean.strip_prefix("0x").or_else(|| clean.strip_prefix("0X")) {
        u128::from_str_radix(hex, 16).ok()
    } else {
        clean.parse::<u128>().ok()
    }
}

fn find_last_top_level_char(s: &str, target: u8) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut depth = 0usize;
    let mut last = None;
    for (idx, &b) in bytes.iter().enumerate() {
        match b {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => depth = depth.saturating_sub(1),
            _ if depth == 0 && b == target => last = Some(idx),
            _ => {}
        }
    }
    last
}

/// Matches `<lhs> + <d-1>` for `( <lhs> + <d-1> ) / <d>` -> `<lhs>.div_ceil(<d>)`.
fn try_parse_div_ceil_inner_const(inner: &str, d: u128) -> Option<&str> {
    if d < 2 {
        return None;
    }
    let plus_pos = find_last_top_level_char(inner, b'+')?;
    let lhs = inner[..plus_pos].trim();
    let rhs = inner[plus_pos + 1..].trim();
    if lhs.is_empty() || has_lower_than_add_op_at_top_level(lhs) {
        return None;
    }
    let (k_str, rest) = parse_uint(rhs)?;
    if !rest.trim().is_empty() {
        return None;
    }
    if parse_u128_literal(k_str)? == d - 1 {
        Some(lhs)
    } else {
        None
    }
}

/// Matches `<lhs> + <d_ident> - 1` for `( <lhs> + <d_ident> - 1 ) / <d_ident>` -> `<lhs>.div_ceil(<d_ident>)`.
fn try_parse_div_ceil_inner_ident<'a>(inner: &'a str, d_ident: &str) -> Option<&'a str> {
    let minus_pos = find_last_top_level_char(inner, b'-')?;
    let after_minus = inner[minus_pos + 1..].trim();
    let (one_str, rest) = parse_uint(after_minus)?;
    if one_str != "1" || !rest.trim().is_empty() {
        return None;
    }
    let before_minus = inner[..minus_pos].trim();
    let plus_pos = find_last_top_level_char(before_minus, b'+')?;
    let lhs = before_minus[..plus_pos].trim();
    let mid = before_minus[plus_pos + 1..].trim();
    if lhs.is_empty() || mid != d_ident || has_lower_than_add_op_at_top_level(lhs) {
        return None;
    }
    Some(lhs)
}

/// Splits a comparison condition without top-level `&&`/`||` into `(lhs, op, rhs)`.
fn split_single_top_level_cmp(cond: &str) -> Option<(&str, &'static str, &str)> {
    let bytes = cond.as_bytes();
    let mut depth = 0usize;
    let mut found: Option<(usize, &'static str)> = None;
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => depth = depth.saturating_sub(1),
            b'&' if depth == 0 && i + 1 < bytes.len() && bytes[i + 1] == b'&' => return None,
            b'|' if depth == 0 && i + 1 < bytes.len() && bytes[i + 1] == b'|' => return None,
            b'<' if depth == 0 => {
                if i + 1 < bytes.len() && bytes[i + 1] == b'<' {
                    i += 2;
                    continue;
                }
                let op = if i + 1 < bytes.len() && bytes[i + 1] == b'=' { "<=" } else { "<" };
                if found.is_some() {
                    return None;
                }
                found = Some((i, op));
                i += op.len();
                continue;
            }
            b'>' if depth == 0 => {
                if i + 1 < bytes.len() && bytes[i + 1] == b'>' {
                    i += 2;
                    continue;
                }
                if i > 0 && (bytes[i - 1] == b'-' || bytes[i - 1] == b'=') {
                    i += 1;
                    continue;
                }
                let op = if i + 1 < bytes.len() && bytes[i + 1] == b'=' { ">=" } else { ">" };
                if found.is_some() {
                    return None;
                }
                found = Some((i, op));
                i += op.len();
                continue;
            }
            _ => {}
        }
        i += 1;
    }
    let (pos, op) = found?;
    let lhs = cond[..pos].trim();
    let rhs = cond[pos + op.len()..].trim();
    if lhs.is_empty() || rhs.is_empty() {
        return None;
    }
    Some((lhs, op, rhs))
}

fn rhs_safe_for_assign_op(op: &str, rhs: &str) -> bool {
    let bytes = rhs.as_bytes();
    let mut depth = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => depth = depth.saturating_sub(1),
            b if depth == 0 => {
                let two = if i + 1 < bytes.len() { &bytes[i..i + 2] } else { &bytes[i..i + 1] };
                if matches!(two, b"&&" | b"||" | b"==" | b"!=" | b"<=" | b">=") {
                    return false;
                }
                if matches!(two, b"<<" | b">>") {
                    if !matches!(op, "|" | "^" | "&") {
                        return false;
                    }
                    i += 2;
                    continue;
                }
                match b {
                    b'=' | b'<' | b'>' => return false,
                    b'|' if op != "|" => return false,
                    b'^' if !matches!(op, "|" | "^") => return false,
                    b'&' | b'-' if !matches!(op, "|" | "^" | "&") => return false,
                    b'+' if !matches!(op, "|" | "^" | "&" | "+") => return false,
                    b'*' if !matches!(op, "|" | "^" | "&" | "+" | "-" | "*") => return false,
                    b'/' | b'%' if !matches!(op, "|" | "^" | "&" | "+" | "-") => return false,
                    _ => {}
                }
            }
            _ => {}
        }
        i += 1;
    }
    true
}

/// Strips loop labels (`'label: while|for|loop`) that are never referenced by
/// `break 'label` or `continue 'label` within the module.
fn strip_unused_loop_labels(src: &str) -> String {
    let bytes = src.as_bytes();
    let mut used = HashSet::new();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            i += 2;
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
        if let Some(klen) = kw_len {
            let j = skip_ws(bytes, i + klen);
            if j + 1 < bytes.len() && bytes[j] == b'\'' && (bytes[j + 1].is_ascii_alphabetic() || bytes[j + 1] == b'_') {
                let mut k = j + 2;
                while k < bytes.len() && is_ident_char(bytes[k]) {
                    k += 1;
                }
                if k == bytes.len() || bytes[k] != b'\'' {
                    used.insert(src[j..k].to_string());
                }
                i = k;
                continue;
            }
        }
        i += 1;
    }

    let mut out = String::with_capacity(src.len());
    i = 0;
    while i < bytes.len() {
        if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            let start = i;
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            out.push_str(&src[start..i]);
            continue;
        }
        if bytes[i] == b'\'' && (i == 0 || (!is_ident_char(bytes[i - 1]) && bytes[i - 1] != b'&')) && i + 1 < bytes.len() && (bytes[i + 1].is_ascii_alphabetic() || bytes[i + 1] == b'_') {
            let mut k = i + 2;
            while k < bytes.len() && is_ident_char(bytes[k]) {
                k += 1;
            }
            if k < bytes.len() && bytes[k] == b':' && (k + 1 == bytes.len() || bytes[k + 1] != b':') {
                let after_colon = skip_ws(bytes, k + 1);
                let is_loop = starts_with_kw(bytes, after_colon, b"while") || starts_with_kw(bytes, after_colon, b"for") || starts_with_kw(bytes, after_colon, b"loop");
                if is_loop && !used.contains(&src[i..k]) {
                    i = after_colon;
                    continue;
                }
            }
        }
        let ch = src[i..].chars().next().expect("valid UTF-8 char");
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

/// Indents doc-comment lines that immediately follow a Markdown bullet item
/// (`/// + ...`, `/// - ...`, `/// * ...`) so `clippy::doc_lazy_continuation` stays clean.
fn fix_doc_lazy_continuations(src: &str) -> String {
    let mut out = String::with_capacity(src.len() + 64);
    let mut in_list_item = false;
    for line in src.split_inclusive('\n') {
        let trimmed = line.trim_start();
        if let Some(rest) = trimmed.strip_prefix("///") {
            let is_bullet = rest.starts_with(" + ") || rest.starts_with(" - ") || rest.starts_with(" * ");
            let is_blank = rest.trim().is_empty();
            if is_bullet {
                in_list_item = true;
                out.push_str(line);
            } else if is_blank {
                in_list_item = false;
                out.push_str(line);
            } else if in_list_item && rest.starts_with(' ') && !rest.starts_with("   ") {
                let prefix_len = line.len() - trimmed.len() + 3;
                out.push_str(&line[..prefix_len]);
                out.push_str("  ");
                out.push_str(&line[prefix_len..]);
            } else {
                out.push_str(line);
            }
        } else {
            in_list_item = false;
            out.push_str(line);
        }
    }
    out
}

fn is_var_mutated_in(body: &str, var: &str) -> bool {
    let bytes = body.as_bytes();
    let vbytes = var.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if starts_with_kw(bytes, i, vbytes) {
            // Check `&mut <var>` before `i`.
            let before = body[..i].trim_end();
            if before.ends_with("&mut") || before.ends_with("& mut") {
                return true;
            }
            let after = body[i + vbytes.len()..].trim_start();
            // Skip `let mut <var> = ...`
            if !before.ends_with("mut") {
                if (after.starts_with('=') && !after.starts_with("=="))
                    || after.starts_with("+=")
                    || after.starts_with("-=")
                    || after.starts_with("*=")
                    || after.starts_with("/=")
                    || after.starts_with("%=")
                    || after.starts_with("|=")
                    || after.starts_with("&=")
                    || after.starts_with("^=")
                    || after.starts_with("<<=")
                    || after.starts_with(">>=")
                {
                    return true;
                }
                if after.starts_with('[')
                    && let Some(close_b) = after.find(']')
                {
                    let post = after[close_b + 1..].trim_start();
                    if (post.starts_with('=') && !post.starts_with("==")) || post.starts_with("+=") || post.starts_with("-=") {
                        return true;
                    }
                }
            }
            i += vbytes.len();
            continue;
        }
        i += 1;
    }
    false
}

fn is_var_used_in(body: &str, var: &str) -> bool {
    let bytes = body.as_bytes();
    let vbytes = var.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        let preceded_by_field_dot = i > 0 && bytes[i - 1] == b'.' && !(i >= 2 && bytes[i - 2] == b'.');
        if starts_with_kw(bytes, i, vbytes) && !preceded_by_field_dot {
            return true;
        }
        i += 1;
    }
    false
}

/// Removes `mut` from `let mut <v>` bindings that are never mutated in their
/// enclosing top-level function, prefixes unused immutable `let <v>` bindings
/// with `_`, and emits `let _ = <v>;` after `let mut <v>` initializers or
/// assignments leading into `return None;` / `break;` so `unused_mut`,
/// `unused_variables`, and `unused_assignments` stay clean without `#[allow]`.
fn clean_mut_and_dead_assigns(src: &str) -> String {
    let bytes = src.as_bytes();
    let mut out = String::with_capacity(src.len() + 256);
    let mut i = 0usize;
    let mut fn_end = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            let start = i;
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            out.push_str(&src[start..i]);
            continue;
        }
        if i >= fn_end
            && starts_with_kw(bytes, i, b"fn")
            && let Some(brace_rel) = src[i..].find('{')
        {
            fn_end = skip_balanced_braces(bytes, i + brace_rel);
        }
        if i < fn_end && starts_with_kw(bytes, i, b"let") {
            let after_let = &src[i + 3..];
            let ws_len = after_let.len() - after_let.trim_start().len();
            let after_ws = &after_let[ws_len..];
            if let Some(after_mut) = after_ws.strip_prefix("mut")
                && after_mut.starts_with(|c: char| c.is_ascii_whitespace())
                && let Some((var, rest)) = parse_ident(after_mut)
            {
                let rest_trim = rest.trim_start();
                let is_typed_or_assigned = rest_trim.starts_with(':') || rest_trim.starts_with('=');
                if is_typed_or_assigned {
                    let fn_tail = &src[i..fn_end];
                    if !is_var_mutated_in(fn_tail, var) {
                        let unused = rest.find(';').is_some_and(|semi_rel| {
                            let stmt_end = src.len() - rest.len() + semi_rel + 1;
                            !var.starts_with('_') && src[i..stmt_end].contains('=') && !is_var_used_in(&src[stmt_end..fn_end], var)
                        });
                        if unused {
                            out.push_str("let _");
                        } else {
                            out.push_str("let ");
                        }
                        out.push_str(var);
                        i = src.len() - rest.len();
                        continue;
                    }
                    // Bind initial value cleanly so overwritten initializers do not trigger `unused_assignments`.
                    if let Some(semi_rel) = rest.find(';') {
                        let stmt_end = src.len() - rest.len() + semi_rel + 1;
                        if src[i..stmt_end].contains('=') && !src[i..stmt_end].contains('\n') {
                            out.push_str(&src[i..stmt_end]);
                            out.push_str(&format!(" let _ = {var};"));
                            i = stmt_end;
                            continue;
                        }
                    }
                }
            } else if let Some((var, rest)) = parse_ident(after_ws)
                && !var.starts_with('_')
                && var != "mut"
            {
                let rest_trim = rest.trim_start();
                let is_typed_or_assigned = rest_trim.starts_with(':') || rest_trim.starts_with('=');
                if is_typed_or_assigned && let Some(semi_rel) = rest.find(';') {
                    let stmt_end = src.len() - rest.len() + semi_rel + 1;
                    if src[i..stmt_end].contains('=') && !is_var_used_in(&src[stmt_end..fn_end], var) {
                        out.push_str("let _");
                        out.push_str(var);
                        i = src.len() - rest.len();
                        continue;
                    }
                }
            }
        }
        // `<var> <op>= <expr>; ... return None;` or `<var> <op>= <expr>; ... break;` -> insert `let _ = <var>;`
        if i < fn_end && (bytes[i].is_ascii_alphabetic() || bytes[i] == b'_') && (i == 0 || !is_ident_char(bytes[i - 1])) {
            let before = src[..i].trim_end_matches([' ', '\t']);
            let stmt_start_ok = before.is_empty() || matches!(before.as_bytes()[before.len() - 1], b';' | b'{' | b'}' | b'\n');
            if stmt_start_ok && let Some((var, r1)) = parse_ident(&src[i..]) {
                let r1t = r1.trim_start();
                let is_assign = (r1t.starts_with('=') && !r1t.starts_with("==")) || r1t.starts_with("+=") || r1t.starts_with("-=");
                if is_assign && let Some(semi_rel) = r1t.find(';') {
                    let assign_end = src.len() - r1t.len() + semi_rel + 1;
                    if !src[i..assign_end].contains('\n') {
                        let mut look = src[assign_end..].trim_start();
                        let mut leads_to_exit = false;
                        for _ in 0..8 {
                            if look.starts_with("return None;") || look.starts_with("break;") {
                                leads_to_exit = true;
                                break;
                            }
                            if let Some(after_brace) = look.strip_prefix('}') {
                                look = after_brace.trim_start();
                                continue;
                            }
                            if starts_with_kw(look.as_bytes(), 0, b"if")
                                && let Some(brace_rel) = look.find('{')
                                && !look[..brace_rel].contains('\n')
                            {
                                let end = skip_balanced_braces(look.as_bytes(), brace_rel);
                                if end > brace_rel + 1 && !look[..end].contains('\n') {
                                    look = look[end..].trim_start();
                                    continue;
                                }
                            }
                            if let Some((_, next_r)) = parse_ident(look) {
                                let nrt = next_r.trim_start();
                                let next_is_assign = (nrt.starts_with('=') && !nrt.starts_with("==")) || nrt.starts_with("+=") || nrt.starts_with("-=");
                                if next_is_assign && let Some(next_semi) = nrt.find(';') {
                                    let stmt_slice = &nrt[..next_semi];
                                    if !stmt_slice.contains('\n') && !stmt_slice.contains('{') && !stmt_slice.contains('}') {
                                        look = nrt[next_semi + 1..].trim_start();
                                        continue;
                                    }
                                }
                            }
                            break;
                        }
                        if leads_to_exit {
                            out.push_str(&src[i..assign_end]);
                            out.push_str(&format!(" let _ = {var};"));
                            i = assign_end;
                            continue;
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

fn strip_trailing_assign<'a>(body: &'a str, var: &str) -> Option<(&'a str, &'a str)> {
    let trimmed = body.trim_end();
    let without_semi = trimmed.strip_suffix(';')?;
    let line_start = without_semi.rfind('\n').map_or(0, |p| p + 1);
    let last_stmt = without_semi[line_start..].trim_start();
    let after_var = last_stmt.strip_prefix(var)?;
    if after_var.starts_with(|c: char| is_ident_char(c as u8)) {
        return None;
    }
    let after_eq = after_var.trim_start().strip_prefix('=')?;
    if after_eq.starts_with('=') {
        return None;
    }
    let expr = after_eq.trim();
    Some((&without_semi[..line_start], expr))
}

/// Collapses nested `if <c1> { if <c2> { <body> } }` (when no `else` follows either `if`),
/// merges adjacent `if`/`else if` branches with identical bodies, and drops dead `else if`
/// branches with identical conditions.
fn normalize_if_chains(src: &str) -> String {
    let mut cur = src.to_string();
    for _ in 0..4 {
        let bytes = cur.as_bytes();
        let mut out = String::with_capacity(cur.len());
        let mut i = 0usize;
        let mut changed = false;
        while i < bytes.len() {
            if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
                let start = i;
                i += 2;
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
                out.push_str(&cur[start..i]);
                continue;
            }
            if starts_with_kw(bytes, i, b"if") {
                let after_if = &cur[i + 2..];
                if let Some(brace_rel) = after_if.find('{') {
                    let c1 = after_if[..brace_rel].trim();
                    let b1_start = cur.len() - after_if.len() + brace_rel;
                    let b1_end = skip_balanced_braces(bytes, b1_start);
                    if b1_end > b1_start + 1 && !c1.is_empty() && !c1.contains(';') {
                        let body1 = cur[b1_start + 1..b1_end - 1].trim();
                        let after_b1 = cur[b1_end..].trim_start();
                        let has_else = after_b1.starts_with("else") && after_b1[4..].starts_with(|c: char| c.is_ascii_whitespace() || c == '{');

                        // A. Collapsible `if c1 { if c2 { inner } }` (only when no `else` follows outer `if`).
                        if !has_else && body1.starts_with("if") && body1[2..].starts_with(|c: char| c.is_ascii_whitespace()) {
                            let inner_after_if = &body1[2..];
                            if let Some(ib_rel) = inner_after_if.find('{') {
                                let c2 = inner_after_if[..ib_rel].trim();
                                let ib_start = body1.len() - inner_after_if.len() + ib_rel;
                                let ib_end = skip_balanced_braces(body1.as_bytes(), ib_start);
                                if ib_end == body1.len() && !c2.is_empty() && !c2.contains(';') && !c1.starts_with("let ") && !c2.starts_with("let ") {
                                    let inner_body = &body1[ib_start + 1..ib_end - 1];
                                    let w1 = wrap_for_and(c1);
                                    let w2 = wrap_for_and(c2);
                                    out.push_str(&format!("if {w1} && {w2} {{{inner_body}}}"));
                                    i = b1_end;
                                    changed = true;
                                    continue;
                                }
                            }
                        }

                        // B. Adjacent `if c1 { b1 } else if c2 { b2 }`: same condition or same body.
                        if has_else {
                            let after_else = after_b1[4..].trim_start();
                            if after_else.starts_with("if") && after_else[2..].starts_with(|c: char| c.is_ascii_whitespace()) {
                                let after_if2 = &after_else[2..];
                                if let Some(b2_rel) = after_if2.find('{') {
                                    let c2 = after_if2[..b2_rel].trim();
                                    let b2_start = cur.len() - after_if2.len() + b2_rel;
                                    let b2_end = skip_balanced_braces(bytes, b2_start);
                                    if b2_end > b2_start + 1 && !c2.is_empty() && !c2.contains(';') {
                                        let body2 = cur[b2_start + 1..b2_end - 1].trim();
                                        if c1 == c2 {
                                            out.push_str(&cur[i..b1_end]);
                                            i = b2_end;
                                            changed = true;
                                            continue;
                                        }
                                        if !body1.is_empty() && body1 == body2 && !c1.starts_with("let ") && !c2.starts_with("let ") {
                                            out.push_str(&format!("if {c1} || {c2} {{ {body1} }}"));
                                            i = b2_end;
                                            changed = true;
                                            continue;
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            let ch = cur[i..].chars().next().expect("valid UTF-8 char");
            out.push(ch);
            i += ch.len_utf8();
        }
        cur = out;
        if !changed {
            break;
        }
    }
    cur
}

/// Rewrites semantics-equivalent Rattle idioms (which lack `.is_empty()`,
/// `.is_multiple_of()`, `.saturating_sub()`, and `Range::contains`) into
/// clippy-clean Rust without suppressing any lints.
fn normalize_rattle_for_clippy(src: &str) -> String {
    let mut cur = fix_doc_lazy_continuations(&strip_unused_loop_labels(src))
        .replace(".len() == 0", ".is_empty()")
        .replace("((cmf << 8) + flg) % 31 != 0", "!((cmf << 8) + flg).is_multiple_of(31)")
        .replace("((cmf * 256) + flg) % 31 != 0", "!((cmf * 256) + flg).is_multiple_of(31)")
        .replace("return (err << 40) | 0;", "return err << 40;")
        .replace("let pid = (id_b & 0x3F) as u8;", "let pid = id_b & 0x3F;")
        .replace("} else if token[0] == 116 {\n        502 // tls_*\n    } else if token[0] == 104 {\n        502 // http_*", "} else if token[0] == 116 || token[0] == 104 {\n        502 // tls_* / http_*")
        .replace("(y % 4 == 0 && y % 100 != 0) || y % 400 == 0", "(y.is_multiple_of(4) && !y.is_multiple_of(100)) || y.is_multiple_of(400)")
        .replace(
            "if c >= win_size {\n            fill = win_size;\n            slides += 1;\n        } else if fill + c > win_size {\n            fill = win_size;\n            slides += 1;",
            "if c >= win_size || fill + c > win_size {\n            fill = win_size;\n            slides += 1;",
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

        // Split `} if ` on the same line to avoid `clippy::possible_missing_else`.
        if bytes[i] == b'}' && cur[i + 1..].starts_with(" if ") {
            out.push_str("}\n        if ");
            i += 5;
            continue;
        }

        // Strip redundant outer parens around assigned values: `= (<expr>);` -> `= <expr>;`
        if bytes[i] == b'=' && (i == 0 || !matches!(bytes[i - 1], b'=' | b'!' | b'<' | b'>')) && cur[i + 1..].starts_with(" (") {
            let p_start = i + 2;
            let p_end = skip_balanced_parens(bytes, p_start);
            if p_end > p_start + 2 && cur[p_end..].starts_with(';') {
                let inner = &cur[p_start + 1..p_end - 1];
                if !inner.contains(',') {
                    out.push_str("= ");
                    out.push_str(inner);
                    out.push(';');
                    i = p_end + 1;
                    continue;
                }
            }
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
        // 0c. `let <tmp> = <a>; <a> = <b>; <b> = <tmp>; [<tmp>]` -> `std::mem::swap(&mut <a>, &mut <b>); [<b>]`
        // 0d. `let <v>: <ty>; if <cond> { ... <v> = <e1>; } else { ... <v> = <e2>; }` -> `let <v>: <ty> = if ...;`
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
                // 0c. Manual swap pattern.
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
                {
                    out.push_str(&format!("std::mem::swap(&mut {a}, &mut {b});"));
                    if let Some((ret_tmp, r13)) = parse_ident(r12)
                        && ret_tmp == tmp
                        && is_expr_boundary(r13)
                    {
                        out.push(' ');
                        out.push_str(b);
                        i = cur.len() - r13.len();
                    } else {
                        i = cur.len() - r12.len();
                    }
                    continue;
                }
                // 0d. Needless late init: `let <v>: <ty>; if <c1> { ... <v> = <e1>; } [else if <ci> { ... <v> = <ei>; }]* else { ... <v> = <en>; }`
                if let Some(after_colon) = r1t.strip_prefix(':')
                    && let Some(semi_rel) = after_colon.find(';')
                {
                    let ty = after_colon[..semi_rel].trim();
                    let after_semi = after_colon[semi_rel + 1..].trim_start();
                    if !ty.is_empty()
                        && !ty.contains('=')
                        && after_semi.starts_with("if")
                        && after_semi[2..].starts_with(|c: char| c.is_ascii_whitespace())
                        && let Some(b1_rel) = after_semi[2..].find('{')
                    {
                        let cond1 = after_semi[2..2 + b1_rel].trim();
                        let b1_start = cur.len() - after_semi.len() + 2 + b1_rel;
                        let b1_end = skip_balanced_braces(bytes, b1_start);
                        if !cond1.is_empty()
                            && !cond1.contains(';')
                            && !cond1.starts_with("let ")
                            && b1_end > b1_start + 1
                            && let Some((pre1, e1)) = strip_trailing_assign(&cur[b1_start + 1..b1_end - 1], tmp)
                        {
                            let mut branches: Vec<(&str, &str, &str, &str)> = vec![("if", cond1, pre1, e1)];
                            let mut pos = b1_end;
                            let mut closed_else = false;
                            while let Some(after_else) = cur[pos..].trim_start().strip_prefix("else") {
                                let after_else_t = after_else.trim_start();
                                if let Some(after_if) = after_else_t.strip_prefix("if")
                                    && after_if.starts_with(|c: char| c.is_ascii_whitespace())
                                    && let Some(bi_rel) = after_if.find('{')
                                {
                                    let ci = after_if[..bi_rel].trim();
                                    let bi_start = cur.len() - after_if.len() + bi_rel;
                                    let bi_end = skip_balanced_braces(bytes, bi_start);
                                    if !ci.is_empty()
                                        && !ci.contains(';')
                                        && !ci.starts_with("let ")
                                        && bi_end > bi_start + 1
                                        && let Some((pre_i, ei)) = strip_trailing_assign(&cur[bi_start + 1..bi_end - 1], tmp)
                                    {
                                        branches.push(("else if", ci, pre_i, ei));
                                        pos = bi_end;
                                        continue;
                                    }
                                    break;
                                }
                                if after_else_t.starts_with('{') {
                                    let bn_start = cur.len() - after_else_t.len();
                                    let bn_end = skip_balanced_braces(bytes, bn_start);
                                    if bn_end > bn_start + 1
                                        && let Some((pre_n, en)) = strip_trailing_assign(&cur[bn_start + 1..bn_end - 1], tmp)
                                    {
                                        branches.push(("else", "", pre_n, en));
                                        pos = bn_end;
                                        closed_else = true;
                                    }
                                }
                                break;
                            }
                            if closed_else {
                                out.push_str(&format!("let {tmp}: {ty} = "));
                                for (idx, (kw, cond, pre, expr)) in branches.iter().enumerate() {
                                    if idx > 0 {
                                        out.push(' ');
                                    }
                                    if cond.is_empty() {
                                        out.push_str(&format!("{kw} {{{pre}{expr}\n        }}"));
                                    } else {
                                        out.push_str(&format!("{kw} {cond} {{{pre}{expr}\n        }}"));
                                    }
                                }
                                out.push(';');
                                i = pos;
                                continue;
                            }
                        }
                    }
                }
            }
        }

        // 1. `if <a> <= <b> { 0 } else { <a> - <b> }` -> `<a>.saturating_sub(<b>)`
        //    `if <a> >= <b> { <a> - <b> } else { <b> - <a> }` -> `<a>.abs_diff(<b>)`
        //    `if <v> > 0 { <v> -= 1; }` -> `<v> = <v>.saturating_sub(1);`
        //    `if <v> > 0 { (<expr>) / <v> } else { 0 }` -> `(<expr>).checked_div(<v>).unwrap_or(0)`
        if starts_with_kw(bytes, i, b"if") {
            let rest = &cur[i + 2..];
            if let Some((lhs, r1)) = parse_ident(rest) {
                let r1t = r1.trim_start();
                // 1a. `if <v> > 0 { <v> -= 1; }` or `if <v> > 0 { <num> / <v> } else { 0 }`
                if let Some(after_gt) = r1t.strip_prefix('>')
                    && !after_gt.starts_with('=')
                    && let Some(("0", r3)) = parse_uint(after_gt)
                {
                    let r3t = r3.trim_start();
                    if r3t.starts_with('{') {
                        let b1_start = cur.len() - r3t.len();
                        let b1_end = skip_balanced_braces(bytes, b1_start);
                        let body1 = cur[b1_start + 1..b1_end - 1].trim();
                        let after_b1 = cur[b1_end..].trim_start();
                        let has_else = after_b1.starts_with("else") && after_b1[4..].starts_with(|c: char| c.is_ascii_whitespace() || c == '{');
                        if !has_else && body1 == format!("{lhs} -= 1;") {
                            let prev_trim = out.trim_end();
                            let after_else = prev_trim.ends_with("else") && prev_trim.strip_suffix("else").is_none_or(|p| p.is_empty() || !is_ident_char(p.as_bytes()[p.len() - 1]));
                            if after_else {
                                out.push_str(&format!("{{ {lhs} = {lhs}.saturating_sub(1); }}"));
                            } else {
                                out.push_str(&format!("{lhs} = {lhs}.saturating_sub(1);"));
                            }
                            i = b1_end;
                            continue;
                        }
                        // `if <lhs> > 0 { let <v> = <num> / <lhs>; <rest> } [else ...]` -> `if let Some(<v>) = <num>.checked_div(<lhs>) { <rest> } [else ...]`
                        if let Some(after_let) = body1.strip_prefix("let ")
                            && let Some((v, r_v)) = parse_ident(after_let)
                            && let Some(r_eq) = r_v.trim_start().strip_prefix('=')
                            && !r_eq.starts_with('=')
                            && let Some(semi_pos) = r_eq.find(';')
                            && let Some(num_expr) = r_eq[..semi_pos].trim().strip_suffix(&format!("/ {lhs}"))
                        {
                            let num_t = wrap_method_receiver(num_expr.trim());
                            let rest_body = &r_eq[semi_pos + 1..];
                            out.push_str(&format!("if let Some({v}) = {num_t}.checked_div({lhs}) {{{rest_body}\n                }}"));
                            i = b1_end;
                            continue;
                        }
                        if has_else && let Some(num_expr) = body1.strip_suffix(&format!("/ {lhs}")) {
                            let after_else_t = after_b1[4..].trim_start();
                            if after_else_t.starts_with('{') {
                                let b2_start = cur.len() - after_else_t.len();
                                let b2_end = skip_balanced_braces(bytes, b2_start);
                                if cur[b2_start + 1..b2_end - 1].trim() == "0" {
                                    out.push_str(&format!("{}.checked_div({lhs}).unwrap_or(0)", num_expr.trim()));
                                    i = b2_end;
                                    continue;
                                }
                            }
                        }
                    }
                }
                // 1a2. `if <v> == 0 { 1 } else if <v> > <hi> { <hi> } else { <v> }`
                //      or `if <v> < <lo> { <lo> } else if <v> > <hi> { <hi> } else { <v> }` -> `<v>.clamp(<lo_val>, <hi>)`
                let clamp_lo = if let Some(after_eq) = r1t.strip_prefix("==")
                    && let Some(("0", r3)) = parse_uint(after_eq)
                {
                    Some(("1", r3))
                } else if let Some(after_lt) = r1t.strip_prefix('<')
                    && !after_lt.starts_with('=')
                    && let Some((lo, r3)) = parse_uint(after_lt)
                {
                    Some((lo, r3))
                } else {
                    None
                };
                if let Some((lo_val, r3)) = clamp_lo {
                    let r3t = r3.trim_start();
                    if r3t.starts_with('{') {
                        let b1_start = cur.len() - r3t.len();
                        let b1_end = skip_balanced_braces(bytes, b1_start);
                        if cur[b1_start + 1..b1_end - 1].trim() == lo_val
                            && let Some(after_e1) = cur[b1_end..].trim_start().strip_prefix("else")
                            && let Some(after_if2) = after_e1.trim_start().strip_prefix("if")
                            && after_if2.starts_with(|c: char| c.is_ascii_whitespace())
                            && let Some((lhs2, r4)) = parse_ident(after_if2)
                            && lhs2 == lhs
                            && let Some(after_gt2) = r4.trim_start().strip_prefix('>')
                            && !after_gt2.starts_with('=')
                            && let Some((hi_val, r5)) = parse_uint(after_gt2)
                        {
                            let r5t = r5.trim_start();
                            if r5t.starts_with('{') {
                                let b2_start = cur.len() - r5t.len();
                                let b2_end = skip_balanced_braces(bytes, b2_start);
                                if cur[b2_start + 1..b2_end - 1].trim() == hi_val
                                    && let Some(after_e2) = cur[b2_end..].trim_start().strip_prefix("else")
                                {
                                    let after_e2t = after_e2.trim_start();
                                    if after_e2t.starts_with('{') {
                                        let b3_start = cur.len() - after_e2t.len();
                                        let b3_end = skip_balanced_braces(bytes, b3_start);
                                        if cur[b3_start + 1..b3_end - 1].trim() == lhs {
                                            out.push_str(&format!("{lhs}.clamp({lo_val}, {hi_val})"));
                                            i = b3_end;
                                            continue;
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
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
            // 1a3. General implicit saturating_sub / abs_diff for arbitrary expressions and numeric bounds,
            //      plus tail `if <cond> { return Some(true); } Some(false)` -> `Some(<cond>)` (`clippy::needless_bool`).
            if let Some(brace_rel) = rest.find('{') {
                let cond = rest[..brace_rel].trim();
                let b1_start = cur.len() - rest.len() + brace_rel;
                let b1_end = skip_balanced_braces(bytes, b1_start);
                if b1_end > b1_start + 1 && !cond.is_empty() && !cond.contains(';') && !cond.starts_with("let ") {
                    let body1 = cur[b1_start + 1..b1_end - 1].trim();
                    let after_b1 = cur[b1_end..].trim_start();
                    let prev_trim = out.trim_end();
                    let preceded_by_else = prev_trim.ends_with("else") && prev_trim.strip_suffix("else").is_none_or(|p| p.is_empty() || !is_ident_char(p.as_bytes()[p.len() - 1]));
                    if !preceded_by_else {
                        let tail_rewrite = match body1 {
                            "return Some(true);" => after_b1.strip_prefix("Some(false)").map(|r| (format!("Some({cond})"), r)),
                            "return Some(false);" => after_b1.strip_prefix("Some(true)").map(|r| (format!("Some(!({cond}))"), r)),
                            "return true;" => after_b1.strip_prefix("false").map(|r| (cond.to_string(), r)),
                            "return false;" => after_b1.strip_prefix("true").map(|r| (format!("!({cond})"), r)),
                            _ => None,
                        };
                        if let Some((replacement, after_tail)) = tail_rewrite
                            && after_tail.trim_start().starts_with('}')
                        {
                            out.push_str(&replacement);
                            i = cur.len() - after_tail.len();
                            continue;
                        }
                    }
                    if let Some((lhs, op, rhs)) = split_single_top_level_cmp(cond)
                        && let Some(after_else) = after_b1.strip_prefix("else")
                    {
                        let after_else_t = after_else.trim_start();
                        if after_else_t.starts_with('{') {
                            let b2_start = cur.len() - after_else_t.len();
                            let b2_end = skip_balanced_braces(bytes, b2_start);
                            let body2 = cur[b2_start + 1..b2_end - 1].trim();
                            let sub_expr = format!("{lhs} - {rhs}");
                            let sub_expr_rev = format!("{rhs} - {lhs}");
                            let is_sat_sub = ((op == "<=" || op == "<") && body1 == "0" && body2 == sub_expr) || ((op == ">=" || op == ">") && body1 == sub_expr && body2 == "0");
                            let is_sat_sub_rev = ((op == ">=" || op == ">") && body1 == "0" && body2 == sub_expr_rev) || ((op == "<=" || op == "<") && body1 == sub_expr_rev && body2 == "0");
                            let is_abs_diff = ((op == ">=" || op == ">") && body1 == sub_expr && body2 == sub_expr_rev) || ((op == "<=" || op == "<") && body1 == sub_expr_rev && body2 == sub_expr);
                            if is_sat_sub && !lhs.as_bytes()[0].is_ascii_digit() {
                                out.push_str(&format!("{}.saturating_sub({rhs})", wrap_method_receiver(lhs)));
                                i = b2_end;
                                continue;
                            }
                            if is_sat_sub_rev && !rhs.as_bytes()[0].is_ascii_digit() {
                                out.push_str(&format!("{}.saturating_sub({lhs})", wrap_method_receiver(rhs)));
                                i = b2_end;
                                continue;
                            }
                            if is_abs_diff && !lhs.as_bytes()[0].is_ascii_digit() {
                                out.push_str(&format!("{}.abs_diff({rhs})", wrap_method_receiver(lhs)));
                                i = b2_end;
                                continue;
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
        //    and `((<expr>) % N) == 0` / `(<expr>) % N == 0`
        //    and `(<lhs> + <N-1>) / <N>` / `(<lhs> + <d> - 1) / <d>` -> `<lhs>.div_ceil(<d>)`
        if bytes[i] == b'(' {
            let p_end = skip_balanced_parens(bytes, i);
            if p_end > i + 2 {
                let after_p = cur[p_end..].trim_start();
                // Case 2-div-ceil: `(<lhs> + <N-1>) / <N>` or `(<lhs> + <d> - 1) / <d>`
                if let Some(after_div) = after_p.strip_prefix('/')
                    && !after_div.starts_with(['=', '/', '*'])
                {
                    let inner = cur[i + 1..p_end - 1].trim();
                    if let Some((d_str, r_after_d)) = parse_uint(after_div)
                        && !r_after_d.trim_start().starts_with("as ")
                        && let Some(d_val) = parse_u128_literal(d_str)
                        && let Some(lhs) = try_parse_div_ceil_inner_const(inner, d_val)
                        && !lhs.as_bytes()[0].is_ascii_digit()
                    {
                        out.push_str(&format!("{}.div_ceil({d_str})", wrap_method_receiver(lhs)));
                        i = cur.len() - r_after_d.len();
                        continue;
                    }
                    if let Some((d_ident, r_after_d)) = parse_ident(after_div)
                        && !r_after_d.trim_start().starts_with(['(', '[', '.'])
                        && !r_after_d.trim_start().starts_with("::")
                        && !r_after_d.trim_start().starts_with("as ")
                        && let Some(lhs) = try_parse_div_ceil_inner_ident(inner, d_ident)
                        && !lhs.as_bytes()[0].is_ascii_digit()
                    {
                        out.push_str(&format!("{}.div_ceil({d_ident})", wrap_method_receiver(lhs)));
                        i = cur.len() - r_after_d.len();
                        continue;
                    }
                }
                // Case 2a: `(<expr>) % N == 0` / `!= 0`
                if let Some(r2) = after_p.strip_prefix('%')
                    && let Some((num, r3)) = parse_uint(r2)
                {
                    let r3t = r3.trim_start();
                    if let Some(r4) = r3t.strip_prefix("==")
                        && let Some(("0", r5)) = parse_uint(r4)
                    {
                        out.push_str(&format!("{}.is_multiple_of({num})", &cur[i..p_end]));
                        i = cur.len() - r5.len();
                        continue;
                    }
                    if let Some(r4) = r3t.strip_prefix("!=")
                        && let Some(("0", r5)) = parse_uint(r4)
                    {
                        out.push_str(&format!("!{}.is_multiple_of({num})", &cur[i..p_end]));
                        i = cur.len() - r5.len();
                        continue;
                    }
                }
                // Case 2b: `((<expr>) % N) == 0` / `!= 0`
                if cur[i + 1..].trim_start().starts_with('(') {
                    let inner_start = i + 1 + (cur[i + 1..].len() - cur[i + 1..].trim_start().len());
                    let inner_end = skip_balanced_parens(bytes, inner_start);
                    if inner_end < p_end {
                        let between = cur[inner_end..p_end - 1].trim();
                        if let Some(r2) = between.strip_prefix('%')
                            && let Some((num, r3)) = parse_uint(r2)
                            && r3.trim().is_empty()
                        {
                            if let Some(r4) = after_p.strip_prefix("==")
                                && let Some(("0", r5)) = parse_uint(r4)
                            {
                                out.push_str(&format!("{}.is_multiple_of({num})", &cur[inner_start..inner_end]));
                                i = cur.len() - r5.len();
                                continue;
                            }
                            if let Some(r4) = after_p.strip_prefix("!=")
                                && let Some(("0", r5)) = parse_uint(r4)
                            {
                                out.push_str(&format!("!{}.is_multiple_of({num})", &cur[inner_start..inner_end]));
                                i = cur.len() - r5.len();
                                continue;
                            }
                        }
                    }
                }
            }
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

        // 3. `x % N != 0`, `x = x << N;`, or range comparisons starting at an identifier.
        if (bytes[i].is_ascii_alphabetic() || bytes[i] == b'_') && (i == 0 || !is_ident_char(bytes[i - 1])) {
            let rest = &cur[i..];
            if let Some((var, r1)) = parse_ident(rest) {
                let r1t = r1.trim_start();
                // 3a. General `x = x <op> <rhs>;` -> `x <op>= <rhs>;`
                let before_stmt = cur[..i].trim_end_matches([' ', '\t']);
                let stmt_start_ok = before_stmt.is_empty() || matches!(before_stmt.as_bytes()[before_stmt.len() - 1], b';' | b'{' | b'}' | b'\n');
                if stmt_start_ok
                    && let Some(r2) = r1t.strip_prefix('=')
                    && !r2.starts_with('=')
                    && let Some((var2, r3)) = parse_ident(r2)
                    && var2 == var
                {
                    let r3t = r3.trim_start();
                    let op_match: Option<(&str, &str)> = if let Some(r) = r3t.strip_prefix("<<") {
                        (!r.starts_with('=')).then_some(("<<", r))
                    } else if let Some(r) = r3t.strip_prefix(">>") {
                        (!r.starts_with('=')).then_some((">>", r))
                    } else if let Some(r) = r3t.strip_prefix('|') {
                        (!r.starts_with(['|', '='])).then_some(("|", r))
                    } else if let Some(r) = r3t.strip_prefix('&') {
                        (!r.starts_with(['&', '='])).then_some(("&", r))
                    } else if let Some(r) = r3t.strip_prefix('^') {
                        (!r.starts_with('=')).then_some(("^", r))
                    } else if let Some(r) = r3t.strip_prefix('+') {
                        (!r.starts_with('=')).then_some(("+", r))
                    } else if let Some(r) = r3t.strip_prefix('-') {
                        (!r.starts_with(['=', '>'])).then_some(("-", r))
                    } else if let Some(r) = r3t.strip_prefix('*') {
                        (!r.starts_with('=')).then_some(("*", r))
                    } else if let Some(r) = r3t.strip_prefix('/') {
                        (!r.starts_with(['=', '/', '*'])).then_some(("/", r))
                    } else if let Some(r) = r3t.strip_prefix('%') {
                        (!r.starts_with('=')).then_some(("%", r))
                    } else {
                        None
                    };
                    if let Some((op, r4)) = op_match
                        && let Some(semi_pos) = r4.find(';')
                    {
                        let rhs = r4[..semi_pos].trim();
                        if !rhs.is_empty() && !rhs.contains('\n') && !rhs.contains('{') && !rhs.contains('}') && rhs_safe_for_assign_op(op, rhs) {
                            out.push_str(&format!("{var} {op}= {rhs};"));
                            i = cur.len() - r4.len() + semi_pos + 1;
                            continue;
                        }
                    }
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
    cur = normalize_if_chains(&out);
    cur = clean_mut_and_dead_assigns(&cur);
    cur = bundle_too_many_arguments(&cur);
    cur
}

fn snake_to_pascal(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    for part in name.split('_') {
        let mut chars = part.chars();
        if let Some(first) = chars.next() {
            out.push(first.to_ascii_uppercase());
            out.push_str(chars.as_str());
        }
    }
    out
}

fn split_top_level_commas(s: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let bytes = s.as_bytes();
    let mut depth = 0usize;
    let mut start = 0usize;
    for (idx, &b) in bytes.iter().enumerate() {
        match b {
            b'(' | b'[' | b'{' | b'<' => depth += 1,
            b')' | b']' | b'}' | b'>' => depth = depth.saturating_sub(1),
            b',' if depth == 0 => {
                let slice = s[start..idx].trim();
                if !slice.is_empty() {
                    parts.push(slice);
                }
                start = idx + 1;
            }
            _ => {}
        }
    }
    let tail = s[start..].trim();
    if !tail.is_empty() {
        parts.push(tail);
    }
    parts
}

fn parse_typed_fn_params(params_str: &str) -> Option<Vec<(bool, String, String)>> {
    let mut params = Vec::new();
    for part in split_top_level_commas(params_str) {
        let colon = part.find(':')?;
        let lhs = part[..colon].trim();
        let ty = part[colon + 1..].trim();
        let (is_mut, ident) = if let Some(rest) = lhs.strip_prefix("mut ") { (true, rest.trim()) } else { (false, lhs) };
        if ident.is_empty() || !ident.bytes().all(is_ident_char) || ty.is_empty() {
            return None;
        }
        params.push((is_mut, ident.to_string(), ty.to_string()));
    }
    Some(params)
}

/// Structurally bundles non-reference parameters of any function with > 7
/// arguments into a typed `<FnName>Args` parameter struct so
/// `clippy::too_many_arguments` stays clean without `#[allow(...)]`.
fn bundle_too_many_arguments(src: &str) -> String {
    let bytes = src.as_bytes();
    let mut out = String::with_capacity(src.len() + 256);
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            let start = i;
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            out.push_str(&src[start..i]);
            continue;
        }
        if starts_with_kw(bytes, i, b"fn")
            && let Some((fn_name, after_name)) = parse_ident(&src[i + 2..])
            && after_name.trim_start().starts_with('(')
        {
            let p_start = src.len() - after_name.trim_start().len();
            let p_end = skip_balanced_parens(bytes, p_start);
            if p_end > p_start + 2
                && let Some(params) = parse_typed_fn_params(&src[p_start + 1..p_end - 1])
                && params.len() > 7
            {
                let mut value_params = Vec::new();
                let mut ref_params = Vec::new();
                for p in &params {
                    if p.2.contains('&') {
                        ref_params.push(p);
                    } else {
                        value_params.push(p);
                    }
                }
                if value_params.len() >= 2
                    && ref_params.len() < 7
                    && let Some(brace_rel) = src[p_end..].find('{')
                    && !src[p_end..p_end + brace_rel].contains(';')
                {
                    let brace_pos = p_end + brace_rel;
                    let ret_sig = &src[p_end..brace_pos];
                    let struct_name = format!("{}Args", snake_to_pascal(fn_name));

                    // Determine visibility and indentation from what was already emitted in `out`.
                    let line_start = out.rfind('\n').map_or(0, |p| p + 1);
                    let line_prefix = &out[line_start..];
                    let indent_len = line_prefix.len() - line_prefix.trim_start_matches([' ', '\t']).len();
                    let indent = line_prefix[..indent_len].to_string();
                    let vis_prefix = line_prefix[indent_len..].trim();
                    let struct_vis = if vis_prefix.starts_with("pub") { format!("{vis_prefix} ") } else { String::new() };

                    // Insert the parameter struct before any immediately preceding `///` doc-comment lines.
                    let mut insert_pos = line_start;
                    while insert_pos > 0 {
                        let prev_nl = out[..insert_pos - 1].rfind('\n').map_or(0, |p| p + 1);
                        if out[prev_nl..insert_pos].trim_start().starts_with("///") {
                            insert_pos = prev_nl;
                        } else {
                            break;
                        }
                    }

                    let mut struct_def = String::new();
                    struct_def.push_str(&format!("{indent}{struct_vis}struct {struct_name} {{\n"));
                    for (_, pname, pty) in &value_params {
                        struct_def.push_str(&format!("{indent}    pub {pname}: {pty},\n"));
                    }
                    struct_def.push_str(&format!("{indent}}}\n"));
                    out.insert_str(insert_pos, &struct_def);

                    // Emit rewritten function signature and body destructuring.
                    out.push_str(&format!("fn {fn_name}(\n{indent}    args: {struct_name},\n"));
                    for (is_mut, pname, pty) in &ref_params {
                        let mut_kw = if *is_mut { "mut " } else { "" };
                        out.push_str(&format!("{indent}    {mut_kw}{pname}: {pty},\n"));
                    }
                    out.push_str(&format!("{indent}){ret_sig}{{\n{indent}    let {struct_name} {{\n"));
                    for (is_mut, pname, _) in &value_params {
                        let mut_kw = if *is_mut { "mut " } else { "" };
                        out.push_str(&format!("{indent}        {mut_kw}{pname},\n"));
                    }
                    out.push_str(&format!("{indent}    }} = args;"));
                    i = brace_pos + 1;
                    continue;
                }
            }
        }
        let ch = src[i..].chars().next().expect("valid UTF-8 char");
        out.push(ch);
        i += ch.len_utf8();
    }
    out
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
